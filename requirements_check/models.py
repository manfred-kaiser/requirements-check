"""Data models for requirements-check: dependencies, vulnerabilities, and results."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class UpdateLevel(StrEnum):
    """How far a dependency (or a fix for one of its vulnerabilities) is behind."""

    NONE = "none"
    PATCH = "patch"
    MINOR = "minor"
    MAJOR = "major"
    UNPINNED = "unpinned"
    UNSUPPORTED = "unsupported"
    NOT_FOUND = "not_found"
    NO_FIX = "no_fix"
    NOT_CHECKED = "not_checked"


@dataclass
class Vulnerability:
    """A single known vulnerability affecting a dependency's pinned version."""

    id: str
    summary: str
    severity: str | None
    aliases: list[str] = field(default_factory=list)
    fixed_version: str | None = None
    fix_level: UpdateLevel | None = None


@dataclass
class Dependency:
    """One requirements.txt entry, with its update and vulnerability status."""

    name: str
    raw_line: str
    pinned_version: str | None
    line_number: int | None = None
    license: str | None = None
    latest_patch: str | None = None
    latest_minor: str | None = None
    latest_major: str | None = None
    update_level: UpdateLevel = UpdateLevel.NONE
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    minimum_safe_version: str | None = None
    vulnerability_fix_level: UpdateLevel | None = None
    constraint: str | None = None
    best_within_constraint: str | None = None
    locked_to: str | None = None
    locked_by: str | None = None
    sources: list[str] = field(default_factory=list)
    source_specifiers: dict[str, str] = field(default_factory=dict)
    error: str | None = None
    # Why the vulnerability check could not give an answer for this entry (no
    # pinned version, version unknown to the index, a failed lookup, ...).
    # None means "checked" -- or that the check was switched off altogether.
    unchecked_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of this dependency."""
        return {
            "name": self.name,
            "pinned_version": self.pinned_version,
            "line_number": self.line_number,
            "license": self.license,
            "latest_patch": self.latest_patch,
            "latest_minor": self.latest_minor,
            "latest_major": self.latest_major,
            "constraint": self.constraint,
            "best_within_constraint": self.best_within_constraint,
            "locked_to": self.locked_to,
            "locked_by": self.locked_by,
            "sources": self.sources,
            "source_specifiers": self.source_specifiers,
            "update_level": self.update_level.value,
            "vulnerabilities": [
                {
                    "id": vuln.id,
                    "summary": vuln.summary,
                    "severity": vuln.severity,
                    "aliases": vuln.aliases,
                    "fixed_version": vuln.fixed_version,
                    "fix_level": vuln.fix_level.value if vuln.fix_level else None,
                }
                for vuln in self.vulnerabilities
            ],
            "minimum_safe_version": self.minimum_safe_version,
            "vulnerability_fix_level": (
                self.vulnerability_fix_level.value
                if self.vulnerability_fix_level
                else None
            ),
            "error": self.error,
            "unchecked_reason": self.unchecked_reason,
        }


@dataclass
class AnalysisResult:
    """The full result of analyzing a requirements.txt file."""

    dependencies: list[Dependency]
    missing_transitive_dependencies: list[str] = field(default_factory=list)
    # Where the vulnerability data came from ("OSV.dev", or the local database
    # with its date); None if the vulnerability check was switched off.
    vulnerability_source: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of this result."""
        return {
            "dependencies": [dep.to_dict() for dep in self.dependencies],
            "missing_transitive_dependencies": self.missing_transitive_dependencies,
            "vulnerability_source": self.vulnerability_source,
        }

    @property
    def has_vulnerabilities(self) -> bool:
        """Whether any dependency has at least one known vulnerability."""
        return any(dep.vulnerabilities for dep in self.dependencies)

    @property
    def has_unchecked(self) -> bool:
        """Whether any dependency could not be checked for vulnerabilities."""
        return any(dep.unchecked_reason for dep in self.dependencies)
