"""Async client for the PyPI JSON API."""

from __future__ import annotations

from dataclasses import dataclass, field
from http import HTTPStatus
from typing import Any

import httpx
from packaging.version import InvalidVersion, Version

# The default index -- overridable via Analyzer(index_url=...)/--index-url,
# like pip's own --index-url. Unlike pip, this always needs the *richer*
# PyPI JSON API (/pypi/{name}/json, /pypi/{name}/{version}/json) for
# requires_dist/license/per-release requires_python, not just the Simple
# Repository API (/simple/{name}/) pip itself relies on -- a mirror must
# actually serve that API shape at the configured URL, e.g. a Warehouse-
# compatible internal PyPI (devpi, a self-hosted Warehouse instance).
DEFAULT_INDEX_URL = "https://pypi.org"
DEFAULT_TIMEOUT = 10.0
_JSON_PATH = "/pypi/{name}/json"
_JSON_VERSION_PATH = "/pypi/{name}/{version}/json"
_MAX_INLINE_LICENSE_LENGTH = 100


def _index_auth(index_url: str) -> httpx.BasicAuth | None:
    """Extract HTTP Basic Auth credentials embedded in `index_url`, if any.

    httpx parses userinfo (`user:pass@host`) out of a URL automatically but
    does *not* send it as an `Authorization` header on its own -- that has
    to be requested explicitly, and only for the index requests, never
    client-wide: the same `httpx.AsyncClient` is also used for the
    unrelated OSV.dev vulnerability check (see analyzer.py), and a
    client-wide `Authorization` header would leak these credentials there
    too.
    """
    parsed = httpx.URL(index_url)
    if not parsed.username:
        return None
    return httpx.BasicAuth(parsed.username, parsed.password)


def _strip_auth(index_url: str) -> str:
    """Remove embedded userinfo from `index_url` before building request URLs."""
    return str(httpx.URL(index_url).copy_with(username=None, password=None))


def _json_url(index_url: str, name: str) -> str:
    return _strip_auth(index_url).rstrip("/") + _JSON_PATH.format(name=name)


def _json_version_url(index_url: str, name: str, version: str) -> str:
    return _strip_auth(index_url).rstrip("/") + _JSON_VERSION_PATH.format(
        name=name,
        version=version,
    )


@dataclass
class ReleaseInfo:
    """A single available release of a package."""

    version: Version
    requires_python: str | None


@dataclass
class PackageInfo:
    """All available, non-yanked, non-prerelease releases of a package."""

    name: str
    releases: list[ReleaseInfo] = field(default_factory=list)
    license: str | None = None
    requires_dist: list[str] = field(default_factory=list)
    # Every version the index has files for -- yanked and pre-releases
    # included, since pinning one of those is legitimate. `releases` above is
    # only the subset worth suggesting as an update.
    known_versions: frozenset[Version] = frozenset()
    error: str | None = None


def _is_available(files: list[dict[str, Any]]) -> bool:
    return bool(files) and any(not file.get("yanked", False) for file in files)


def _requires_python(files: list[dict[str, Any]]) -> str | None:
    return next(
        (file["requires_python"] for file in files if file.get("requires_python")),
        None,
    )


def _extract_license(info: dict[str, Any]) -> str | None:
    # PyPI's `license` field is inconsistently populated: sometimes a short
    # SPDX-like identifier ("MIT"), sometimes the full license text, sometimes
    # empty. Fall back to the "License ::" trove classifier when it's unusable.
    raw_license = info.get("license")
    if (
        isinstance(raw_license, str)
        and raw_license
        and len(raw_license) < _MAX_INLINE_LICENSE_LENGTH
        and "\n" not in raw_license
    ):
        return raw_license.strip()
    for classifier in info.get("classifiers", []):
        if isinstance(classifier, str) and classifier.startswith("License :: "):
            return classifier.rsplit(" :: ", 1)[-1]
    return None


def _parse_releases(
    raw_releases: dict[str, list[dict[str, Any]]],
) -> tuple[list[ReleaseInfo], frozenset[Version]]:
    """Split the `releases` object into suggestable releases and every known version."""
    releases: list[ReleaseInfo] = []
    known_versions: set[Version] = set()
    for version_str, files in raw_releases.items():
        try:
            version = Version(version_str)
        except InvalidVersion:
            continue
        if files:
            known_versions.add(version)
        if not _is_available(files):
            continue
        if version.is_prerelease or version.is_devrelease:
            continue
        releases.append(
            ReleaseInfo(version=version, requires_python=_requires_python(files)),
        )
    return releases, frozenset(known_versions)


async def _fetch_pinned_info(
    client: httpx.AsyncClient,
    name: str,
    version: str,
    *,
    index_url: str,
    timeout: float,
) -> dict[str, Any] | None:
    """Fetch the `info` object for one exact release (not the latest)."""
    try:
        response = await client.get(
            _json_version_url(index_url, name, version),
            auth=_index_auth(index_url),
            timeout=timeout,
        )
    except httpx.HTTPError:
        return None
    if response.status_code != HTTPStatus.OK:
        return None
    result: dict[str, Any] = response.json().get("info", {})
    return result


async def fetch_versions(
    client: httpx.AsyncClient,
    name: str,
    pinned_version: str | None = None,
    *,
    index_url: str = DEFAULT_INDEX_URL,
    timeout: float = DEFAULT_TIMEOUT,
) -> PackageInfo:
    """Fetch all available releases of `name` from the PyPI JSON API.

    `license` and `requires_dist` describe `pinned_version` specifically when
    given (a separate request, since PyPI's unversioned endpoint always
    reflects the *latest* release, not the one actually in use) — falling
    back to the latest release's metadata otherwise.

    `index_url` defaults to PyPI itself; pointed at a mirror, it must serve
    the same JSON API shape (see `DEFAULT_INDEX_URL`'s comment). Embedded
    `user:pass@` credentials are sent as HTTP Basic Auth on index requests
    only (see `_index_auth`'s comment for why not client-wide).
    """
    try:
        response = await client.get(
            _json_url(index_url, name),
            auth=_index_auth(index_url),
            timeout=timeout,
        )
    except httpx.HTTPError as exc:
        return PackageInfo(name=name, error=str(exc))

    if response.status_code == HTTPStatus.NOT_FOUND:
        return PackageInfo(name=name, error="Package not found on PyPI")
    if response.status_code != HTTPStatus.OK:
        return PackageInfo(
            name=name,
            error=f"PyPI returned HTTP {response.status_code}",
        )

    data = response.json()
    releases, known_versions = _parse_releases(data.get("releases", {}))

    info = data.get("info", {})
    if pinned_version:
        pinned_info = await _fetch_pinned_info(
            client,
            name,
            pinned_version,
            index_url=index_url,
            timeout=timeout,
        )
        if pinned_info is not None:
            info = pinned_info

    return PackageInfo(
        name=name,
        releases=releases,
        license=_extract_license(info),
        requires_dist=info.get("requires_dist") or [],
        known_versions=known_versions,
    )
