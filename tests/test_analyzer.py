"""Unit tests for requirements_check.analyzer, with mocked HTTP responses."""

import json
import shutil
import subprocess
import zipfile
from datetime import timedelta

import httpx
import pytest
from packaging.version import Version

from requirements_check.analyzer import (
    Analyzer,
    DatabaseOptions,
    NetworkOptions,
    _best_suggestions,
    _declared_runtime_dependencies,
    _is_compatible,
    _is_unknown_version,
    _marker_applies,
)
from requirements_check.models import UpdateLevel
from requirements_check.osvdb import OsvDatabaseError
from requirements_check.pypi import PackageInfo


def _write(tmp_path, content):
    path = tmp_path / "requirements.txt"
    path.write_text(content)
    return path


def _write_pyproject(tmp_path, content):
    path = tmp_path / "pyproject.toml"
    path.write_text(content)
    return path


def _releases(*versions, requires_python=None):
    return {
        version: [{"yanked": False, "requires_python": requires_python}]
        for version in versions
    }


def _mock_pypi(httpx_mock, name, json_body, pinned_version=None):
    """Register both the unversioned and (when given) version-specific PyPI
    endpoints with the same body — `fetch_versions()` calls the version-specific
    one for `info` (license/requires_dist) whenever a pinned version is known."""
    httpx_mock.add_response(url=f"https://pypi.org/pypi/{name}/json", json=json_body)
    if pinned_version:
        httpx_mock.add_response(
            url=f"https://pypi.org/pypi/{name}/{pinned_version}/json",
            json=json_body,
        )


async def test_analyze_suggests_patch_minor_and_major_updates(tmp_path, httpx_mock):
    path = _write(tmp_path, "foo==1.0.0\nbar==2.0.0\n")

    _mock_pypi(
        httpx_mock,
        "foo",
        {"releases": _releases("1.0.0", "1.0.1", "1.1.0", "2.0.0")},
        pinned_version="1.0.0",
    )
    _mock_pypi(
        httpx_mock,
        "bar",
        {"releases": _releases("2.0.0")},
        pinned_version="2.0.0",
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": [{"id": "OSV-1"}]}, {"vulns": []}]},
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/vulns/OSV-1",
        json={
            "id": "OSV-1",
            "summary": "example vulnerability",
            "severity": [{"type": "CVSS_V3", "score": "9.0"}],
            "affected": [
                {
                    "package": {"ecosystem": "PyPI", "name": "foo"},
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "0"}, {"fixed": "1.0.1"}],
                        },
                    ],
                },
            ],
        },
    )

    result = await Analyzer(path).analyze()
    by_name = {dep.name: dep for dep in result.dependencies}

    foo = by_name["foo"]
    assert foo.update_level == UpdateLevel.MAJOR
    assert foo.latest_patch == "1.0.1"
    assert foo.latest_minor == "1.1.0"
    assert foo.latest_major == "2.0.0"
    assert len(foo.vulnerabilities) == 1
    assert foo.vulnerabilities[0].id == "OSV-1"
    assert foo.vulnerabilities[0].fixed_version == "1.0.1"
    assert foo.vulnerabilities[0].fix_level == UpdateLevel.PATCH
    assert foo.minimum_safe_version == "1.0.1"
    assert foo.vulnerability_fix_level == UpdateLevel.PATCH

    bar = by_name["bar"]
    assert bar.update_level == UpdateLevel.NONE
    assert bar.latest_patch is None
    assert bar.vulnerabilities == []
    assert bar.vulnerability_fix_level is None
    assert result.has_vulnerabilities is True


async def test_analyze_marks_missing_package_as_not_found(tmp_path, httpx_mock):
    path = _write(tmp_path, "doesnotexist==1.0.0\n")

    httpx_mock.add_response(
        url="https://pypi.org/pypi/doesnotexist/json",
        status_code=404,
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": []}]},
    )

    result = await Analyzer(path).analyze()
    dep = result.dependencies[0]

    assert dep.update_level == UpdateLevel.NOT_FOUND
    assert dep.error is not None
    assert dep.unchecked_reason == "Package not found on PyPI"


async def test_analyze_skips_security_check_when_disabled(tmp_path, httpx_mock):
    path = _write(tmp_path, "foo==1.0.0\n")

    _mock_pypi(
        httpx_mock, "foo", {"releases": _releases("1.0.0")}, pinned_version="1.0.0"
    )

    result = await Analyzer(path, check_security=False).analyze()

    assert result.dependencies[0].update_level == UpdateLevel.NONE
    assert result.dependencies[0].vulnerabilities == []
    # no check was asked for, so nothing was "left unchecked"
    assert result.dependencies[0].unchecked_reason is None
    assert not result.has_unchecked


async def test_analyze_leaves_unsupported_requirements_unchecked(tmp_path, httpx_mock):
    path = _write(tmp_path, "git+https://github.com/example/foo.git#egg=foo\n")

    result = await Analyzer(path).analyze()

    assert result.dependencies[0].update_level == UpdateLevel.UNSUPPORTED
    assert result.dependencies[0].unchecked_reason == "unsupported requirement"


async def test_analyze_skips_incompatible_python_versions(tmp_path, httpx_mock):
    path = _write(tmp_path, "foo==1.0.0\n")

    _mock_pypi(
        httpx_mock,
        "foo",
        {
            "releases": {
                "1.0.0": [{"yanked": False, "requires_python": None}],
                "2.0.0": [{"yanked": False, "requires_python": ">=4.0"}],
            },
        },
        pinned_version="1.0.0",
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": []}]},
    )

    result = await Analyzer(path, python_version="3.12").analyze()
    dep = result.dependencies[0]

    assert dep.update_level == UpdateLevel.NONE
    assert dep.latest_major is None


async def test_analyze_vulnerability_fix_level_is_the_worst_of_all_fixes(
    tmp_path,
    httpx_mock,
):
    path = _write(tmp_path, "foo==1.0.0\n")

    _mock_pypi(
        httpx_mock,
        "foo",
        {"releases": _releases("1.0.0", "1.0.1", "2.0.0")},
        pinned_version="1.0.0",
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": [{"id": "OSV-1"}, {"id": "OSV-2"}]}]},
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/vulns/OSV-1",
        json={
            "id": "OSV-1",
            "summary": "fixed in a patch release",
            "affected": [
                {
                    "package": {"ecosystem": "PyPI", "name": "foo"},
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "0"}, {"fixed": "1.0.1"}],
                        },
                    ],
                },
            ],
        },
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/vulns/OSV-2",
        json={
            "id": "OSV-2",
            "summary": "only fixed in a major release",
            "affected": [
                {
                    "package": {"ecosystem": "PyPI", "name": "foo"},
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "0"}, {"fixed": "2.0.0"}],
                        },
                    ],
                },
            ],
        },
    )

    result = await Analyzer(path).analyze()
    dep = result.dependencies[0]

    assert dep.minimum_safe_version == "2.0.0"
    assert dep.vulnerability_fix_level == UpdateLevel.MAJOR


async def test_analyze_no_fix_yet_when_osv_reports_no_fixed_version(
    tmp_path,
    httpx_mock,
):
    path = _write(tmp_path, "foo==1.0.0\n")

    _mock_pypi(
        httpx_mock, "foo", {"releases": _releases("1.0.0")}, pinned_version="1.0.0"
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": [{"id": "OSV-1"}]}]},
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/vulns/OSV-1",
        json={
            "id": "OSV-1",
            "summary": "still unpatched",
            "affected": [
                {
                    "package": {"ecosystem": "PyPI", "name": "foo"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
                },
            ],
        },
    )

    result = await Analyzer(path).analyze()
    dep = result.dependencies[0]

    assert dep.vulnerabilities[0].fixed_version is None
    assert dep.vulnerability_fix_level == UpdateLevel.NO_FIX
    assert dep.minimum_safe_version is None


async def test_analyze_detects_missing_transitive_dependencies(tmp_path, httpx_mock):
    path = _write(tmp_path, "foo==1.0.0\n")

    _mock_pypi(
        httpx_mock,
        "foo",
        {
            "releases": _releases("1.0.0"),
            "info": {
                "requires_dist": [
                    "bar>=1.0",
                    "baz ; extra == 'dev'",  # optional extra, should be ignored
                ],
            },
        },
        pinned_version="1.0.0",
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": []}]},
    )

    result = await Analyzer(path).analyze()

    assert result.missing_transitive_dependencies == ["bar"]


async def test_analyze_can_disable_transitive_check(tmp_path, httpx_mock):
    path = _write(tmp_path, "foo==1.0.0\n")

    _mock_pypi(
        httpx_mock,
        "foo",
        {
            "releases": _releases("1.0.0"),
            "info": {"requires_dist": ["bar>=1.0"]},
        },
        pinned_version="1.0.0",
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": []}]},
    )

    result = await Analyzer(path, check_transitive=False).analyze()

    assert result.missing_transitive_dependencies == []


async def test_analyze_ignores_dependency_only_declared_for_other_python_versions(
    tmp_path,
    httpx_mock,
):
    path = _write(tmp_path, "foo==1.0.0\n")

    _mock_pypi(
        httpx_mock,
        "foo",
        {
            "releases": _releases("1.0.0"),
            "info": {"requires_dist": ['bar ; python_version < "3.8"']},
        },
        pinned_version="1.0.0",
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": []}]},
    )

    result = await Analyzer(path, python_version="3.12").analyze()

    assert result.missing_transitive_dependencies == []


async def test_analyze_does_not_auto_detect_a_sibling_in_file(tmp_path, httpx_mock):
    # No implicit directory scanning for a same-named `.in` file, matching
    # pip's own `-c`/`--constraint`, which is always named explicitly and
    # never guessed -- see _load_constraints()'s comment for the rationale.
    path = _write(tmp_path, "foo==1.0.0\n")
    (tmp_path / "requirements.in").write_text("foo<1.5\n")

    _mock_pypi(
        httpx_mock,
        "foo",
        {"releases": _releases("1.0.0", "1.2.0", "2.0.0")},
        pinned_version="1.0.0",
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": []}]},
    )

    result = await Analyzer(path).analyze()
    dep = result.dependencies[0]

    assert dep.constraint is None
    assert dep.best_within_constraint is None


async def test_analyze_does_not_auto_detect_a_sibling_pyproject_toml(
    tmp_path,
    httpx_mock,
):
    path = _write(tmp_path, "foo==1.0.0\n")
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "example"\ndependencies = ["foo<1.5"]\n',
    )

    _mock_pypi(
        httpx_mock,
        "foo",
        {"releases": _releases("1.0.0", "1.2.0", "2.0.0")},
        pinned_version="1.0.0",
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": []}]},
    )

    result = await Analyzer(path).analyze()
    dep = result.dependencies[0]

    assert dep.constraint is None


async def test_analyze_uses_explicit_constraints_path(tmp_path, httpx_mock):
    path = _write(tmp_path, "foo==1.0.0\n")
    constraints_path = tmp_path / "custom-constraints.in"
    constraints_path.write_text("foo<1.5\n")

    _mock_pypi(
        httpx_mock,
        "foo",
        {"releases": _releases("1.0.0", "1.2.0", "2.0.0")},
        pinned_version="1.0.0",
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": []}]},
    )

    result = await Analyzer(path, constraints_path=constraints_path).analyze()
    dep = result.dependencies[0]

    assert dep.constraint == "<1.5"
    assert dep.best_within_constraint == "1.2.0"


async def test_analyze_ignores_an_explicit_constraints_path_that_does_not_exist(
    tmp_path,
    httpx_mock,
):
    path = _write(tmp_path, "foo==1.0.0\n")

    _mock_pypi(
        httpx_mock,
        "foo",
        {"releases": _releases("1.0.0")},
        pinned_version="1.0.0",
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": []}]},
    )

    result = await Analyzer(
        path,
        constraints_path=tmp_path / "does-not-exist.in",
    ).analyze()
    dep = result.dependencies[0]

    assert dep.constraint is None


async def test_analyze_suggests_latest_for_unpinned_dependency(tmp_path, httpx_mock):
    path = _write(tmp_path, "foo>=1.0\n")

    _mock_pypi(httpx_mock, "foo", {"releases": _releases("1.0.0", "1.5.0")})

    result = await Analyzer(path).analyze()
    dep = result.dependencies[0]

    assert dep.update_level == UpdateLevel.UNPINNED
    assert dep.latest_major == "1.5.0"


async def test_analyze_vulnerability_fix_level_is_minor_when_fix_is_a_minor_bump(
    tmp_path,
    httpx_mock,
):
    path = _write(tmp_path, "foo==1.0.0\n")

    _mock_pypi(
        httpx_mock,
        "foo",
        {"releases": _releases("1.0.0", "1.1.0")},
        pinned_version="1.0.0",
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": [{"id": "OSV-1"}]}]},
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/vulns/OSV-1",
        json={
            "id": "OSV-1",
            "summary": "fixed in a minor release",
            "affected": [
                {
                    "package": {"ecosystem": "PyPI", "name": "foo"},
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "0"}, {"fixed": "1.1.0"}],
                        },
                    ],
                },
            ],
        },
    )

    result = await Analyzer(path).analyze()
    dep = result.dependencies[0]

    assert dep.minimum_safe_version == "1.1.0"
    assert dep.vulnerability_fix_level == UpdateLevel.MINOR


def test_is_compatible_treats_invalid_specifier_as_compatible():
    assert _is_compatible("not a valid specifier!!", Version("1.0.0")) is True


def test_best_suggestions_treats_invalid_pinned_version_as_no_update():
    result = _best_suggestions("not-a-version", [Version("1.0.0")])
    assert result == (None, None, None, UpdateLevel.NONE)


def test_best_suggestions_detects_minor_update():
    _patch, minor, _major, level = _best_suggestions(
        "1.0.0",
        [Version("1.0.0"), Version("1.1.0")],
    )
    assert minor == "1.1.0"
    assert level == UpdateLevel.MINOR


def test_best_suggestions_detects_patch_update():
    patch, _minor, _major, level = _best_suggestions(
        "1.0.0",
        [Version("1.0.0"), Version("1.0.1")],
    )
    assert patch == "1.0.1"
    assert level == UpdateLevel.PATCH


def test_marker_applies_treats_an_unevaluable_marker_as_applying():
    class _ExplodingMarker:
        def evaluate(self, environment=None):  # noqa: ARG002
            raise ValueError("boom")

    assert _marker_applies(_ExplodingMarker(), {}) is True


def test_declared_runtime_dependencies_skips_unparsable_requirement_strings():
    declared = _declared_runtime_dependencies(
        ["not a valid requirement !!!", "bar>=1.0"],
        Version("3.12"),
    )
    assert declared == {"bar": "bar"}


async def test_analyze_flags_a_sibling_hard_pinned_dependency_as_locked(
    tmp_path,
    httpx_mock,
):
    path = _write(tmp_path, "wrapper==1.0.0\ncore==2.0.0\n")

    _mock_pypi(
        httpx_mock,
        "wrapper",
        {
            "releases": _releases("1.0.0"),
            # "other>=1.0" is a range, not a hard pin, and should be ignored
            # by the lock check (only exact `==` pins count as a lock).
            "info": {"requires_dist": ["core==2.0.0", "other>=1.0"]},
        },
        pinned_version="1.0.0",
    )
    _mock_pypi(
        httpx_mock,
        "core",
        {"releases": _releases("2.0.0", "2.1.0")},
        pinned_version="2.0.0",
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": []}, {"vulns": []}]},
    )

    result = await Analyzer(path).analyze()
    core = next(dep for dep in result.dependencies if dep.name == "core")

    assert core.latest_minor == "2.1.0"
    assert core.locked_to == "2.0.0"
    assert core.locked_by == "wrapper==1.0.0"


async def test_analyze_does_not_flag_a_lock_that_does_not_cap_anything(
    tmp_path,
    httpx_mock,
):
    path = _write(tmp_path, "wrapper==1.0.0\ncore==2.0.0\n")

    _mock_pypi(
        httpx_mock,
        "wrapper",
        {
            "releases": _releases("1.0.0"),
            "info": {"requires_dist": ["core==2.0.0"]},
        },
        pinned_version="1.0.0",
    )
    _mock_pypi(
        httpx_mock,
        "core",
        {"releases": _releases("2.0.0")},
        pinned_version="2.0.0",
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": []}, {"vulns": []}]},
    )

    result = await Analyzer(path).analyze()
    core = next(dep for dep in result.dependencies if dep.name == "core")

    assert core.locked_to is None
    assert core.locked_by is None


async def test_analyze_self_applies_pyproject_toml_dependencies_as_constraints(
    tmp_path,
    httpx_mock,
):
    path = tmp_path / "pyproject.toml"
    path.write_text('[project]\nname = "example"\ndependencies = ["foo<1.5,>=1.0"]\n')

    _mock_pypi(httpx_mock, "foo", {"releases": _releases("1.0.0", "1.2.0", "2.0.0")})

    result = await Analyzer(path).analyze()
    dep = result.dependencies[0]

    assert dep.constraint is not None
    assert ">=1.0" in dep.constraint
    assert "<1.5" in dep.constraint
    assert dep.best_within_constraint == "1.2.0"
    assert dep.latest_major == "2.0.0"


async def test_analyze_skips_transitive_check_for_pyproject_toml_input(
    tmp_path,
    httpx_mock,
):
    path = tmp_path / "pyproject.toml"
    path.write_text('[project]\nname = "example"\ndependencies = ["foo"]\n')

    _mock_pypi(
        httpx_mock,
        "foo",
        {
            "releases": _releases("1.0.0"),
            "info": {"requires_dist": ["bar>=1.0"]},
        },
    )

    result = await Analyzer(path).analyze()

    assert result.missing_transitive_dependencies == []


async def test_analyze_shows_source_specifier_for_a_single_source_extra_dependency(
    tmp_path,
    httpx_mock,
):
    path = _write_pyproject(
        tmp_path,
        """
        [project]
        name = "example"
        dependencies = ["httpx>=0.20"]

        [project.optional-dependencies]
        docs = ["sphinx>=7.0,<8.0"]
        """,
    )

    _mock_pypi(httpx_mock, "httpx", {"releases": _releases("0.20.0")})
    _mock_pypi(httpx_mock, "sphinx", {"releases": _releases("7.5.0")})

    result = await Analyzer(path, extras=["docs"], check_security=False).analyze()
    by_name = {dep.name: dep for dep in result.dependencies}

    sphinx_dep = by_name["sphinx"]
    assert sphinx_dep.sources == ["docs"]
    assert "docs" in sphinx_dep.source_specifiers
    assert ">=7.0" in sphinx_dep.source_specifiers["docs"]
    assert "<8.0" in sphinx_dep.source_specifiers["docs"]


async def test_analyze_merges_a_package_required_by_multiple_extras(
    tmp_path,
    httpx_mock,
):
    path = _write_pyproject(
        tmp_path,
        """
        [project]
        name = "example"
        dependencies = ["httpx>=0.20"]

        [project.optional-dependencies]
        docs = ["httpx<0.28", "sphinx"]
        """,
    )

    _mock_pypi(
        httpx_mock, "httpx", {"releases": _releases("0.20.0", "0.27.0", "0.28.0")}
    )
    _mock_pypi(httpx_mock, "sphinx", {"releases": _releases("7.0.0")})

    result = await Analyzer(path, extras=["docs"]).analyze()
    by_name = {dep.name: dep for dep in result.dependencies}

    httpx_dep = by_name["httpx"]
    assert sorted(httpx_dep.sources) == ["dependencies", "docs"]
    assert httpx_dep.error is None
    assert ">=0.20" in httpx_dep.source_specifiers["dependencies"]
    assert "<0.28" in httpx_dep.source_specifiers["docs"]
    assert by_name["sphinx"].sources == ["docs"]
    assert by_name["sphinx"].source_specifiers == {}


async def test_analyze_shows_a_range_from_one_group_alongside_a_pin_from_another(
    tmp_path,
    httpx_mock,
):
    # Mirrors a real-world pattern: a loose range in the core dependencies
    # (e.g. paramiko>=4.0,<6.0) plus an exact pin from a "production" extra
    # pointing at a fully resolved requirements.txt.
    path = _write_pyproject(
        tmp_path,
        """
        [project]
        name = "example"
        dependencies = ["paramiko>=4.0,<6.0"]

        [project.optional-dependencies]
        production = ["paramiko==5.0.0"]
        """,
    )

    _mock_pypi(
        httpx_mock,
        "paramiko",
        {"releases": _releases("5.0.0")},
        pinned_version="5.0.0",
    )

    result = await Analyzer(
        path,
        extras=["production"],
        check_security=False,
    ).analyze()
    dep = result.dependencies[0]

    assert dep.pinned_version == "5.0.0"
    assert "production" not in dep.source_specifiers  # bare pin, redundant with Pinned
    assert ">=4.0" in dep.source_specifiers["dependencies"]
    assert "<6.0" in dep.source_specifiers["dependencies"]


async def test_analyze_flags_conflicting_pinned_versions_across_extras(
    tmp_path,
    httpx_mock,
):
    path = _write_pyproject(
        tmp_path,
        """
        [project]
        name = "example"
        dependencies = ["httpx==1.0.0"]

        [project.optional-dependencies]
        test = ["httpx==2.0.0"]
        """,
    )

    result = await Analyzer(path, extras=["test"], check_security=False).analyze()
    dep = result.dependencies[0]

    assert dep.update_level == UpdateLevel.UNSUPPORTED
    assert "conflicting pinned versions" in dep.error
    assert sorted(dep.sources) == ["dependencies", "test"]


async def test_analyze_flags_an_unresolvable_range_conflict_across_extras(
    tmp_path,
    httpx_mock,
):
    path = _write_pyproject(
        tmp_path,
        """
        [project]
        name = "example"
        dependencies = ["httpx>=0.20"]

        [project.optional-dependencies]
        legacy = ["httpx<0.10"]
        """,
    )

    _mock_pypi(
        httpx_mock, "httpx", {"releases": _releases("0.5.0", "0.20.0", "0.27.0")}
    )

    result = await Analyzer(path, extras=["legacy"], check_security=False).analyze()
    dep = result.dependencies[0]

    assert dep.error is not None
    assert "conflicting version requirements" in dep.error


async def test_analyze_reports_a_url_requirement_across_extras_as_a_conflict(
    tmp_path,
    httpx_mock,
):
    # A URL requirement parses fine (so its name matches the other group's
    # entry, triggering a merge) but is itself unsupported/unversionable.
    path = _write_pyproject(
        tmp_path,
        """
        [project]
        name = "example"
        dependencies = ["httpx>=0.20"]

        [project.optional-dependencies]
        broken = ["httpx @ https://example.com/httpx.whl"]
        """,
    )

    result = await Analyzer(path, extras=["broken"], check_security=False).analyze()
    dep = result.dependencies[0]

    assert dep.name == "httpx"
    assert dep.update_level == UpdateLevel.UNSUPPORTED
    assert "unparsable requirement" in dep.error


async def test_analyze_leaves_a_single_source_url_requirement_unsupported(
    tmp_path,
    httpx_mock,
):
    # A URL requirement in an extra, for a package not present in any other
    # group — goes through the single-entry passthrough, not the merge path.
    path = _write_pyproject(
        tmp_path,
        """
        [project]
        name = "example"
        dependencies = ["httpx>=0.20"]

        [project.optional-dependencies]
        broken = ["foo @ https://example.com/foo.whl"]
        """,
    )

    _mock_pypi(httpx_mock, "httpx", {"releases": _releases("0.20.0")})

    result = await Analyzer(path, extras=["broken"], check_security=False).analyze()
    dep = next(d for d in result.dependencies if d.name == "foo")

    assert dep.update_level == UpdateLevel.UNSUPPORTED
    assert dep.sources == ["broken"]
    assert dep.source_specifiers == {}


async def test_analyze_uses_a_custom_index_url(tmp_path, httpx_mock):
    path = _write(tmp_path, "foo==1.0.0\n")

    httpx_mock.add_response(
        url="https://internal.example.com/pypi/foo/json",
        json={"info": {}, "releases": _releases("1.0.0")},
    )
    httpx_mock.add_response(
        url="https://internal.example.com/pypi/foo/1.0.0/json",
        json={"info": {}, "releases": _releases("1.0.0")},
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": []}]},
    )

    result = await Analyzer(
        path,
        network=NetworkOptions(index_url="https://internal.example.com"),
    ).analyze()

    assert result.dependencies[0].error is None


async def test_analyze_never_sends_client_cert_to_osv(
    tmp_path, httpx_mock, monkeypatch
):
    # A TLS client cert is only ever *presented* if the server requests one
    # during the handshake, but it's still kept off the client that talks
    # to OSV.dev on principle -- verified structurally here (two distinct
    # httpx.AsyncClient constructions, `cert` set on exactly one), since a
    # mocked transport bypasses the real TLS handshake entirely and
    # wouldn't observably differ either way.
    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip("openssl not available to generate a throwaway test cert")
    key_path = tmp_path / "key.pem"
    cert_path = tmp_path / "cert.pem"
    subprocess.run(  # noqa: S603
        [
            openssl,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=test",
        ],
        check=True,
        capture_output=True,
    )
    combined_path = tmp_path / "client.pem"
    combined_path.write_text(key_path.read_text() + cert_path.read_text())

    path = _write(tmp_path, "foo==1.0.0\n")
    _mock_pypi(
        httpx_mock, "foo", {"releases": _releases("1.0.0")}, pinned_version="1.0.0"
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": []}]},
    )

    seen_certs = []
    real_init = httpx.AsyncClient.__init__

    def spying_init(self, *args, cert=None, **kwargs):
        seen_certs.append(cert)
        real_init(self, *args, cert=cert, **kwargs)

    monkeypatch.setattr(httpx.AsyncClient, "__init__", spying_init)

    await Analyzer(
        path,
        network=NetworkOptions(client_cert=str(combined_path)),
    ).analyze()

    assert len(seen_certs) == 2  # noqa: PLR2004
    assert str(combined_path) in seen_certs
    assert None in seen_certs


async def test_analyze_uses_a_custom_timeout(tmp_path, httpx_mock):
    path = _write(tmp_path, "foo==1.0.0\n")

    _mock_pypi(
        httpx_mock, "foo", {"releases": _releases("1.0.0")}, pinned_version="1.0.0"
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": []}]},
    )

    result = await Analyzer(path, network=NetworkOptions(timeout=42.0)).analyze()

    assert result.dependencies[0].error is None


async def test_analyze_flags_a_pinned_version_the_index_does_not_know(
    tmp_path,
    httpx_mock,
):
    path = _write(tmp_path, "foo==99.0.0\n")

    _mock_pypi(
        httpx_mock,
        "foo",
        {"releases": _releases("1.0.0", "1.1.0")},
        pinned_version="99.0.0",
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": []}]},
    )

    result = await Analyzer(path).analyze()
    dep = result.dependencies[0]

    assert dep.update_level == UpdateLevel.NOT_FOUND
    assert dep.error == "version 99.0.0 not found on PyPI"
    assert dep.unchecked_reason == "version 99.0.0 not found on PyPI"
    assert result.has_unchecked


async def test_analyze_accepts_pinned_yanked_and_prerelease_versions(
    tmp_path,
    httpx_mock,
):
    path = _write(tmp_path, "foo==1.0.1\nbar==2.0.0rc1\n")

    _mock_pypi(
        httpx_mock,
        "foo",
        {
            "releases": {
                "1.0.0": [{"yanked": False, "requires_python": None}],
                "1.0.1": [{"yanked": True, "requires_python": None}],
            },
        },
        pinned_version="1.0.1",
    )
    _mock_pypi(
        httpx_mock,
        "bar",
        {"releases": {"2.0.0rc1": [{"yanked": False, "requires_python": None}]}},
        pinned_version="2.0.0rc1",
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": []}, {"vulns": []}]},
    )

    result = await Analyzer(path).analyze()

    assert [dep.unchecked_reason for dep in result.dependencies] == [None, None]
    assert not any(
        dep.update_level == UpdateLevel.NOT_FOUND for dep in result.dependencies
    )


async def test_analyze_marks_an_unpinned_requirement_as_unchecked(tmp_path, httpx_mock):
    path = _write(tmp_path, "foo\n")

    httpx_mock.add_response(
        url="https://pypi.org/pypi/foo/json",
        json={"releases": _releases("1.0.0")},
    )

    result = await Analyzer(path).analyze()

    assert result.dependencies[0].unchecked_reason == "no pinned version"


async def test_analyze_marks_dependencies_unchecked_when_osv_fails(
    tmp_path,
    httpx_mock,
):
    path = _write(tmp_path, "foo==1.0.0\n")

    _mock_pypi(
        httpx_mock,
        "foo",
        {"releases": _releases("1.0.0")},
        pinned_version="1.0.0",
    )
    httpx_mock.add_response(url="https://api.osv.dev/v1/querybatch", status_code=503)

    result = await Analyzer(path).analyze()
    dep = result.dependencies[0]

    assert dep.vulnerabilities == []
    assert dep.unchecked_reason == "OSV.dev returned HTTP 503"


async def test_analyze_leaves_a_checked_dependency_without_unchecked_reason(
    tmp_path,
    httpx_mock,
):
    path = _write(tmp_path, "foo==1.0.0\n")

    _mock_pypi(
        httpx_mock,
        "foo",
        {"releases": _releases("1.0.0")},
        pinned_version="1.0.0",
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": []}]},
    )

    result = await Analyzer(path).analyze()

    assert result.dependencies[0].unchecked_reason is None
    assert not result.has_unchecked


def test_is_unknown_version_cannot_judge_an_unparsable_pin():
    assert _is_unknown_version("not-a-version", PackageInfo(name="foo")) is False


def _osv_archive(tmp_path, *records, modified="2099-01-01T00:00:00Z"):
    """Write an OSV database archive holding `records` (id, package, events)."""
    path = tmp_path / "all.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(
            "ANCHOR-1.json",
            json.dumps({"id": "ANCHOR-1", "modified": modified}),
        )
        for vuln_id, name, events in records:
            archive.writestr(
                f"{vuln_id}.json",
                json.dumps(
                    {
                        "id": vuln_id,
                        "modified": modified,
                        "summary": "a flaw",
                        "affected": [
                            {
                                "package": {"name": name, "ecosystem": "PyPI"},
                                "ranges": [{"type": "ECOSYSTEM", "events": events}],
                            },
                        ],
                    },
                ),
            )
    return path


_FIXED_IN_2 = [{"introduced": "0"}, {"fixed": "2.0"}]


async def test_analyze_checks_vulnerabilities_against_a_local_database(
    tmp_path,
    httpx_mock,
):
    path = _write(tmp_path, "foo==1.0.0\n")
    archive = _osv_archive(tmp_path, ("PYSEC-1", "foo", _FIXED_IN_2))
    _mock_pypi(
        httpx_mock,
        "foo",
        {"releases": _releases("1.0.0", "2.0.0")},
        pinned_version="1.0.0",
    )

    result = await Analyzer(path, database=DatabaseOptions(archive)).analyze()

    dep = result.dependencies[0]
    assert [v.id for v in dep.vulnerabilities] == ["PYSEC-1"]
    assert dep.minimum_safe_version == "2.0"
    assert dep.latest_major == "2.0.0"
    assert result.vulnerability_source.startswith("local OSV database ")
    assert [r.url.host for r in httpx_mock.get_requests()] == ["pypi.org", "pypi.org"]


async def test_analyze_offline_makes_no_request_and_skips_update_information(
    tmp_path,
    httpx_mock,
):
    path = _write(tmp_path, "foo==1.0.0\nbar==3.0.0\nbaz\n")
    archive = _osv_archive(tmp_path, ("PYSEC-1", "foo", _FIXED_IN_2))

    result = await Analyzer(
        path,
        database=DatabaseOptions(archive, offline=True),
    ).analyze()
    foo, bar, baz = result.dependencies

    assert httpx_mock.get_requests() == []
    assert [v.id for v in foo.vulnerabilities] == ["PYSEC-1"]
    assert bar.vulnerabilities == []
    assert foo.update_level == bar.update_level == UpdateLevel.NOT_CHECKED
    assert foo.latest_major is None
    assert foo.unchecked_reason is None
    assert baz.unchecked_reason == "no pinned version"
    assert result.missing_transitive_dependencies == []


async def test_analyze_refuses_a_database_that_is_too_old(tmp_path):
    path = _write(tmp_path, "foo==1.0.0\n")
    archive = _osv_archive(tmp_path, modified="2020-01-01T00:00:00Z")

    analyzer = Analyzer(
        path,
        database=DatabaseOptions(archive, max_age=timedelta(days=7), offline=True),
    )

    with pytest.raises(OsvDatabaseError, match="out of date"):
        await analyzer.analyze()


async def test_analyze_marks_a_dependency_unchecked_when_the_database_cannot_judge_it(
    tmp_path,
):
    path = _write(tmp_path, "foo==1.0.0\n")
    archive = _osv_archive(
        tmp_path,
        ("PYSEC-1", "foo", [{"introduced": "0"}, {"fixed": "2.0-weird"}]),
    )

    result = await Analyzer(
        path,
        database=DatabaseOptions(archive, offline=True),
    ).analyze()

    assert "PYSEC-1 cannot be evaluated" in result.dependencies[0].unchecked_reason


def test_offline_mode_needs_the_vulnerability_check(tmp_path):
    path = _write(tmp_path, "foo==1.0.0\n")
    archive = _osv_archive(tmp_path)

    with pytest.raises(ValueError, match="offline mode only checks vulnerabilities"):
        Analyzer(
            path, check_security=False, database=DatabaseOptions(archive, offline=True)
        )


async def test_analyze_names_osv_dev_as_the_source_unless_the_check_is_off(
    tmp_path,
    httpx_mock,
):
    path = _write(tmp_path, "foo==1.0.0\n")
    _mock_pypi(
        httpx_mock,
        "foo",
        {"releases": _releases("1.0.0")},
        pinned_version="1.0.0",
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": []}]},
    )
    assert (await Analyzer(path).analyze()).vulnerability_source == "OSV.dev"

    _mock_pypi(
        httpx_mock,
        "foo",
        {"releases": _releases("1.0.0")},
        pinned_version="1.0.0",
    )
    result = await Analyzer(path, check_security=False).analyze()
    assert result.vulnerability_source is None
