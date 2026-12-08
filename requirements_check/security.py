"""Async client for the OSV.dev vulnerability database."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field, replace
from typing import Any

import httpx
from packaging.version import Version

from .models import Dependency, UpdateLevel, Vulnerability
from .osv_match import evaluate
from .pypi import DEFAULT_TIMEOUT

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{id}"
DETAILS_UNAVAILABLE = "details unavailable (OSV.dev request failed)"


@dataclass
class VulnerabilityLookup:
    """The outcome of an OSV.dev lookup.

    `vulnerabilities` maps a dependency name to what was found for it. A name
    in `failures` could not be answered at all (with the reason); its empty
    entry elsewhere must not be read as "clean". `source` says where the data
    came from, when that is not OSV.dev itself.
    """

    vulnerabilities: dict[str, list[Vulnerability]] = field(default_factory=dict)
    failures: dict[str, str] = field(default_factory=dict)
    source: str | None = None


def _describe_failure(exc: httpx.HTTPError) -> str:
    if isinstance(exc, httpx.HTTPStatusError):
        return f"OSV.dev returned HTTP {exc.response.status_code}"
    return "OSV.dev request failed"


def _fix_level_for(pinned: Version, fixed_version: str | None) -> UpdateLevel | None:
    if fixed_version is None:
        return None
    fixed = Version(fixed_version)
    if fixed.major != pinned.major:
        return UpdateLevel.MAJOR
    if fixed.minor != pinned.minor:
        return UpdateLevel.MINOR
    return UpdateLevel.PATCH


def _find_root(parent: dict[str, str], node: str) -> str:
    while parent.get(node, node) != node:
        node = parent[node]
    return node


def merge_aliased(vulns: list[Vulnerability]) -> list[Vulnerability]:
    """Merge records that alias each other.

    OSV lists the same advisory under multiple IDs, e.g. a GHSA-* and a
    PYSEC-* entry for the same issue.
    """
    known_ids = {vuln.id for vuln in vulns}
    parent: dict[str, str] = {}
    for vuln in vulns:
        for alias in vuln.aliases:
            if alias in known_ids:
                parent[_find_root(parent, vuln.id)] = _find_root(parent, alias)

    groups: dict[str, list[Vulnerability]] = {}
    for vuln in vulns:
        groups.setdefault(_find_root(parent, vuln.id), []).append(vuln)

    deduped = []
    for group in groups.values():
        canonical = next((v for v in group if v.id.startswith("GHSA-")), group[0])
        merged_aliases = sorted(
            {alias for v in group for alias in (*v.aliases, v.id)} - {canonical.id},
        )
        deduped.append(replace(canonical, aliases=merged_aliases))
    return deduped


def vulnerability_from_record(
    data: dict[str, Any],
    name: str,
    pinned: Version,
) -> Vulnerability | None:
    """Build a `Vulnerability` from an OSV record, as it applies to `name==pinned`.

    Returns None for a withdrawn record: its advisory was retracted. (OSV.dev's
    query API still returns such records, so this must be checked here.)
    """
    if data.get("withdrawn"):
        return None

    severity = None
    severities = data.get("severity") or []
    if severities:
        severity = severities[0].get("score")

    fixed_version = evaluate(data, name, pinned).fixed_version
    return Vulnerability(
        id=data["id"],
        summary=(data.get("summary") or data.get("details") or "")[:200],
        severity=severity,
        aliases=data.get("aliases", []),
        fixed_version=fixed_version,
        fix_level=_fix_level_for(pinned, fixed_version),
    )


async def _fetch_record(
    client: httpx.AsyncClient,
    vuln_id: str,
    *,
    timeout: float,
) -> dict[str, Any] | None:
    try:
        response = await client.get(OSV_VULN_URL.format(id=vuln_id), timeout=timeout)
        response.raise_for_status()
    except httpx.HTTPError:
        return None
    record: dict[str, Any] = response.json()
    record.setdefault("id", vuln_id)
    return record


def _vulnerabilities_for(
    dep: Dependency,
    ids: list[str],
    records: dict[str, dict[str, Any] | None],
) -> list[Vulnerability]:
    if dep.pinned_version is None:  # pragma: no cover
        return []  # unreachable: only dependencies with a pinned version are queried
    pinned = Version(dep.pinned_version)
    found: list[Vulnerability] = []
    for vuln_id in ids:
        record = records[vuln_id]
        if record is None:
            # The batch answer already says the pinned version is affected by
            # this ID; a detail request that fails must not turn that into
            # "clean". The advisory stays, only its description is missing.
            found.append(
                Vulnerability(id=vuln_id, summary=DETAILS_UNAVAILABLE, severity=None),
            )
            continue
        vulnerability = vulnerability_from_record(record, dep.name, pinned)
        if vulnerability is not None:
            found.append(vulnerability)
    return merge_aliased(found)


async def check_vulnerabilities(
    client: httpx.AsyncClient,
    dependencies: list[Dependency],
    *,
    timeout: float = DEFAULT_TIMEOUT,
) -> VulnerabilityLookup:
    """Look up known vulnerabilities for each dependency's pinned version via OSV.dev."""
    eligible = [dep for dep in dependencies if dep.pinned_version]
    if not eligible:
        return VulnerabilityLookup()

    queries = [
        {
            "package": {"name": dep.name, "ecosystem": "PyPI"},
            "version": dep.pinned_version,
        }
        for dep in eligible
    ]

    try:
        response = await client.post(
            OSV_BATCH_URL,
            json={"queries": queries},
            timeout=timeout,
        )
        response.raise_for_status()
    except httpx.HTTPError as exc:
        reason = _describe_failure(exc)
        return VulnerabilityLookup(failures={dep.name: reason for dep in eligible})

    results = response.json().get("results", [])

    per_dep_ids: dict[str, list[str]] = {}
    for dep, result in zip(eligible, results, strict=True):
        ids = [vuln["id"] for vuln in result.get("vulns", [])]
        if ids:
            per_dep_ids[dep.name] = ids

    unique_ids = sorted({vuln_id for ids in per_dep_ids.values() for vuln_id in ids})
    fetched = await asyncio.gather(
        *(_fetch_record(client, vuln_id, timeout=timeout) for vuln_id in unique_ids),
    )
    records = dict(zip(unique_ids, fetched, strict=True))

    by_name = {dep.name: dep for dep in eligible}
    found = {
        name: _vulnerabilities_for(by_name[name], ids, records)
        for name, ids in per_dep_ids.items()
    }
    return VulnerabilityLookup(
        vulnerabilities={name: vulns for name, vulns in found.items() if vulns},
    )
