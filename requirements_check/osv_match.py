"""Decide locally whether a PyPI version is affected by an OSV record.

OSV.dev answers "which advisories affect name==version" on its server. With a
downloaded database that decision has to be made here, following the
evaluation rules of the OSV schema: an `affected` entry applies if the version
is listed in `versions` or lies inside an interval of an ECOSYSTEM/SEMVER
range (`introduced` opens an interval, `fixed`/`last_affected`/`limit` close
it). GIT ranges describe commits, not releases, and are ignored.

The same evaluation yields the fixed version for a vulnerability fetched from
OSV.dev: one range can hold several intervals (`introduced 1.11, fixed 1.11.29,
introduced 2.2, fixed 2.2.11`), and the fix is the end of the interval that
contains the pinned version, not simply the last `fixed` event of the range.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

_RANGE_TYPES = ("ECOSYSTEM", "SEMVER")
_CLOSING_EVENTS = ("fixed", "last_affected", "limit")
_ECOSYSTEM = "PyPI"


@dataclass(frozen=True)
class Match:
    """The outcome of evaluating one OSV record for one package version.

    `undecidable` names a version string the evaluation could not parse; it
    is only set when the record did not match otherwise, i.e. when the answer
    "not affected" cannot be trusted.
    """

    affected: bool
    fixed_version: str | None = None
    undecidable: str | None = None


@dataclass(frozen=True)
class _Interval:
    start: Version | None  # None: from the first release on
    end: Version | None  # None: no end, every later version is affected
    end_inclusive: bool
    end_is_fix: bool

    def contains(self, version: Version) -> bool:
        """Return whether `version` lies inside this interval."""
        if self.start is not None and version < self.start:
            return False
        if self.end is None:
            return True
        if self.end_inclusive:
            return version <= self.end
        return version < self.end


def _parse_version(value: object) -> Version | None:
    try:
        return Version(str(value))
    except InvalidVersion:
        return None


def _event_sort_key(event: tuple[str, Version | None]) -> tuple[int, Version, int]:
    kind, version = event
    # "introduced: 0" sorts first; at one version a closing event comes before
    # an opening one, so `fixed 1.0` + `introduced 1.0` read as two intervals.
    if version is None:
        return (0, Version("0"), 0)
    return (1, version, 0 if kind in _CLOSING_EVENTS else 1)


def _parse_events(
    events: list[dict[str, Any]],
) -> tuple[list[tuple[str, Version | None]], str | None]:
    parsed: list[tuple[str, Version | None]] = []
    for event in events:
        for kind in ("introduced", *_CLOSING_EVENTS):
            if kind not in event:
                continue
            raw = str(event[kind])
            if kind == "introduced" and raw == "0":
                parsed.append((kind, None))
                continue
            version = _parse_version(raw)
            if version is None:
                return [], raw
            parsed.append((kind, version))
    return parsed, None


def _range_intervals(
    events: list[dict[str, Any]],
) -> tuple[list[_Interval], str | None]:
    """Turn a range's events into intervals; report an unparsable version.

    A range with an unparsable version is dropped as a whole (its intervals
    could be wrong), and the offending string is returned instead.
    """
    parsed, unparsable = _parse_events(events)
    if unparsable is not None:
        return [], unparsable

    intervals: list[_Interval] = []
    opened = False
    start: Version | None = None
    for kind, version in sorted(parsed, key=_event_sort_key):
        if kind == "introduced":
            if not opened:
                opened, start = True, version
        elif opened:
            intervals.append(
                _Interval(
                    start=start,
                    end=version,
                    end_inclusive=kind == "last_affected",
                    end_is_fix=kind == "fixed",
                ),
            )
            opened = False
        elif kind == "last_affected":
            # A closing event with nothing open: PYSEC records list one
            # `last_affected` per affected release behind the first interval.
            # OSV.dev matches exactly that release (checked against its API);
            # a stray `fixed` carries no meaning and is ignored.
            intervals.append(
                _Interval(version, version, end_inclusive=True, end_is_fix=False),
            )
    if opened:
        intervals.append(_Interval(start, None, end_inclusive=False, end_is_fix=False))
    return intervals, None


def _listed(entry: dict[str, Any], pinned: Version) -> bool:
    return any(_parse_version(raw) == pinned for raw in entry.get("versions", []))


def _next_fix(intervals: list[_Interval], pinned: Version) -> Version | None:
    """Return the smallest fix above `pinned`, for a version only listed in `versions`."""
    fixes = [
        interval.end
        for interval in intervals
        if interval.end_is_fix and interval.end is not None and interval.end > pinned
    ]
    return min(fixes) if fixes else None


def _evaluate_entry(
    entry: dict[str, Any],
    pinned: Version,
) -> tuple[bool, Version | None, str | None]:
    """Return (affected, fixed version, unparsable version) for one entry."""
    intervals: list[_Interval] = []
    unparsable: str | None = None
    for version_range in entry.get("ranges", []):
        if version_range.get("type") not in _RANGE_TYPES:
            continue
        found, bad = _range_intervals(version_range.get("events", []))
        intervals.extend(found)
        unparsable = unparsable or bad

    hits = [interval for interval in intervals if interval.contains(pinned)]
    if hits:
        # Affected until the last of the overlapping intervals ends; one that
        # never ends (or ends at `last_affected`) means there is no fix.
        ends = [hit.end if hit.end_is_fix else None for hit in hits]
        fixes = [end for end in ends if end is not None]
        return True, (max(fixes) if len(fixes) == len(ends) else None), None
    if _listed(entry, pinned):
        return True, _next_fix(intervals, pinned), None
    return False, None, unparsable


def evaluate(record: dict[str, Any], name: str, pinned: Version) -> Match:
    """Evaluate an OSV `record` for the PyPI package `name` at `pinned`."""
    wanted = canonicalize_name(name)
    fixes: list[Version | None] = []
    undecidable: str | None = None
    for entry in record.get("affected", []):
        package = entry.get("package", {})
        if package.get("ecosystem") != _ECOSYSTEM:
            continue
        if canonicalize_name(str(package.get("name", ""))) != wanted:
            continue
        affected, fixed, bad = _evaluate_entry(entry, pinned)
        if affected:
            fixes.append(fixed)
        undecidable = undecidable or bad

    if not fixes:
        return Match(affected=False, undecidable=undecidable)
    known = [fix for fix in fixes if fix is not None]
    if len(known) != len(fixes):
        return Match(affected=True)
    return Match(affected=True, fixed_version=str(max(known)))
