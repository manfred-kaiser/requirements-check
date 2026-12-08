"""A downloaded OSV database, for checking without a connection to OSV.dev.

OSV.dev publishes every record of an ecosystem as one archive (for PyPI:
https://storage.googleapis.com/osv-vulnerabilities/PyPI/all.zip). A copy of
that archive -- or a directory of the extracted `*.json` records -- is enough
to answer "which advisories affect name==version" locally; see `osv_match`
for how a version is matched against a record.

A stale database silently turns "vulnerable" into "clean", so the database
reports how fresh it is (the newest `modified` timestamp among its records,
which a plain file copy cannot fake) and `check_age` refuses one that is too
old.
"""

from __future__ import annotations

import json
import re
import zipfile
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx
from packaging.utils import canonicalize_name
from packaging.version import Version

from .osv_match import evaluate
from .pypi import _index_auth, _strip_auth
from .security import (
    VulnerabilityLookup,
    merge_aliased,
    vulnerability_from_record,
)

if TYPE_CHECKING:
    from collections.abc import Collection, Iterator

    from .models import Dependency, Vulnerability

DEFAULT_DATABASE_URL = "https://storage.googleapis.com/osv-vulnerabilities/PyPI/all.zip"
DEFAULT_MAX_AGE_DAYS = 7.0

_TIMESTAMP = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d+)?(?:Z|\+00:00)?$")


class OsvDatabaseError(Exception):
    """The OSV database could not be read, updated, or is too old to trust."""


@dataclass
class OsvDatabase:
    """The records of a downloaded OSV database that matter for a run.

    `records` maps a canonical package name to the non-withdrawn records that
    affect it; `as_of` is the newest `modified` timestamp of the whole
    database.
    """

    path: Path
    as_of: datetime
    records: dict[str, list[dict[str, Any]]] = field(default_factory=dict)

    def describe(self) -> str:
        """Name the data source for reports."""
        return f"local OSV database {self.path} (records up to {self.as_of:%Y-%m-%d})"

    def check_age(self, max_age: timedelta | None, now: datetime | None = None) -> None:
        """Raise `OsvDatabaseError` if the database is older than `max_age`."""
        if max_age is None:
            return
        age = (now or datetime.now(UTC)) - self.as_of
        if age > max_age:
            msg = (
                f"{self.path} is out of date: its newest record was modified "
                f"{self.as_of:%Y-%m-%d} ({age.days} days ago, limit "
                f"{max_age.days} days); update it (--osv-db-update) or raise "
                "--osv-db-max-age"
            )
            raise OsvDatabaseError(msg)

    def lookup(self, dependencies: list[Dependency]) -> VulnerabilityLookup:
        """Find the vulnerabilities of each dependency's pinned version."""
        vulnerabilities: dict[str, list[Vulnerability]] = {}
        failures: dict[str, str] = {}
        for dep in dependencies:
            if not dep.pinned_version:
                continue
            pinned = Version(dep.pinned_version)
            found: list[Vulnerability] = []
            for record in self.records.get(canonicalize_name(dep.name), []):
                match = evaluate(record, dep.name, pinned)
                if match.affected:
                    vulnerability = vulnerability_from_record(record, dep.name, pinned)
                    if vulnerability is not None:
                        found.append(vulnerability)
                elif match.undecidable and dep.name not in failures:
                    failures[dep.name] = (
                        f"{record['id']} cannot be evaluated: "
                        f"{match.undecidable!r} is not a PEP 440 version"
                    )
            if found:
                vulnerabilities[dep.name] = merge_aliased(found)
        return VulnerabilityLookup(
            vulnerabilities=vulnerabilities,
            failures=failures,
            source=self.describe(),
        )


def _read_members(path: Path) -> Iterator[tuple[str, bytes]]:
    if path.is_dir():
        for member in sorted(path.rglob("*.json")):
            yield str(member), member.read_bytes()
        return
    try:
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                if info.filename.endswith(".json"):
                    yield info.filename, archive.read(info)
    except zipfile.BadZipFile as exc:
        msg = f"{path} is neither a directory nor a valid zip archive"
        raise OsvDatabaseError(msg) from exc


def _parse_timestamp(value: object) -> datetime | None:
    found = _TIMESTAMP.match(str(value))
    if found is None:
        return None
    return datetime.fromisoformat(found.group(1)).replace(tzinfo=UTC)


def _affected_names(record: dict[str, Any]) -> set[str]:
    return {
        canonicalize_name(str(entry["package"]["name"]))
        for entry in record.get("affected", [])
        if entry.get("package", {}).get("ecosystem") == "PyPI"
        and entry.get("package", {}).get("name")
    }


def load_database(path: str | Path, names: Collection[str]) -> OsvDatabase:
    """Read the OSV database at `path`, keeping the records for `names`.

    `path` is an `all.zip` archive or a directory of OSV `*.json` records.
    Raises `OsvDatabaseError` if it is missing, unreadable, or holds no
    record: an empty database would report everything as clean.
    """
    source = Path(path)
    if not source.exists():
        msg = f"{source} not found"
        raise OsvDatabaseError(msg)

    wanted = {canonicalize_name(name) for name in names}
    newest: datetime | None = None
    records: dict[str, list[dict[str, Any]]] = {}
    count = 0
    try:
        for member, raw in _read_members(source):
            try:
                record = json.loads(raw)
                record_id = record["id"]
            except (ValueError, KeyError, TypeError) as exc:
                msg = f"{member} in {source} is not an OSV record"
                raise OsvDatabaseError(msg) from exc
            count += 1
            modified = _parse_timestamp(record.get("modified"))
            if modified is not None and (newest is None or modified > newest):
                newest = modified
            if record.get("withdrawn") or not record_id:
                continue
            for name in _affected_names(record) & wanted:
                records.setdefault(name, []).append(record)
    except OSError as exc:
        msg = f"cannot read {source}: {exc}"
        raise OsvDatabaseError(msg) from exc

    if count == 0 or newest is None:
        msg = f"{source} contains no OSV records with a modification date"
        raise OsvDatabaseError(msg)
    return OsvDatabase(path=source, as_of=newest, records=records)


def _sidecar(target: Path) -> Path:
    return target.with_name(target.name + ".meta")


def _conditional_headers(target: Path) -> dict[str, str]:
    try:
        meta = json.loads(_sidecar(target).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not target.exists():
        return {}
    headers = {}
    if meta.get("etag"):
        headers["If-None-Match"] = meta["etag"]
    if meta.get("last_modified"):
        headers["If-Modified-Since"] = meta["last_modified"]
    return headers


async def download_database(
    client: httpx.AsyncClient,
    url: str,
    target: Path,
    *,
    timeout: float,
) -> bool:
    """Download the database archive at `url` to `target`; True if it changed.

    The download is conditional (ETag / Last-Modified, remembered next to
    `target`), written to a temporary file and only moved into place once it
    is a complete, valid zip archive, so an interrupted download never
    replaces a working database. `user:pass@` in `url` is sent as HTTP Basic
    Auth, like for `--index-url`.
    """
    partial = target.with_name(target.name + ".part")
    try:
        async with client.stream(
            "GET",
            _strip_auth(url),
            headers=_conditional_headers(target),
            auth=_index_auth(url),
            timeout=timeout,
            follow_redirects=True,
        ) as response:
            if response.status_code == httpx.codes.NOT_MODIFIED:
                return False
            response.raise_for_status()
            with partial.open("wb") as handle:
                async for chunk in response.aiter_bytes():
                    handle.write(chunk)
            meta = {
                "etag": response.headers.get("etag"),
                "last_modified": response.headers.get("last-modified"),
            }
    except (httpx.HTTPError, OSError) as exc:
        partial.unlink(missing_ok=True)
        msg = f"download of {_strip_auth(url)} failed: {exc}"
        raise OsvDatabaseError(msg) from exc

    try:
        with zipfile.ZipFile(partial) as archive:
            broken = archive.testzip()
    except zipfile.BadZipFile:
        broken = "(not a zip archive)"
    if broken is not None:
        partial.unlink(missing_ok=True)
        msg = f"download of {_strip_auth(url)} is not a valid archive: {broken}"
        raise OsvDatabaseError(msg)

    partial.replace(target)
    _sidecar(target).write_text(json.dumps(meta), encoding="utf-8")
    return True
