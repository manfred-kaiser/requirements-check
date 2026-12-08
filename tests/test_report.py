"""Unit tests for requirements_check.report."""

import json

from rich.console import Console

from requirements_check.models import (
    AnalysisResult,
    Dependency,
    UpdateLevel,
    Vulnerability,
)
from requirements_check.report import (
    render_html,
    render_json,
    render_table,
    render_vulnerability_details,
)


def _result():
    return AnalysisResult(
        dependencies=[
            Dependency(
                name="foo",
                raw_line="foo==1.0.0",
                pinned_version="1.0.0",
                latest_patch="1.0.1",
                latest_minor="1.1.0",
                latest_major="2.0.0",
                update_level=UpdateLevel.MAJOR,
                vulnerabilities=[
                    Vulnerability(
                        id="OSV-1",
                        summary="bad",
                        severity="9.0",
                        fixed_version="1.0.1",
                        fix_level=UpdateLevel.PATCH,
                        aliases=["CVE-2026-0001"],
                    ),
                ],
                minimum_safe_version="1.0.1",
                vulnerability_fix_level=UpdateLevel.PATCH,
            ),
            Dependency(
                name="bar",
                raw_line="bar==1.0.0",
                pinned_version="1.0.0",
                update_level=UpdateLevel.NONE,
            ),
        ],
    )


def test_render_json_round_trips_dependency_data():
    data = json.loads(render_json(_result()))
    names = {dep["name"] for dep in data["dependencies"]}
    assert names == {"foo", "bar"}

    foo = next(dep for dep in data["dependencies"] if dep["name"] == "foo")
    assert foo["update_level"] == "major"
    assert foo["vulnerabilities"][0]["id"] == "OSV-1"


def test_render_table_does_not_raise():
    console = Console(record=True, width=120)
    render_table(_result(), console=console)
    output = console.export_text()
    assert "foo" in output
    assert "bar" in output


def test_render_vulnerability_details_lists_each_vulnerability():
    console = Console(record=True, width=120)
    render_vulnerability_details(_result(), console=console)
    output = console.export_text()
    assert "OSV-1" in output
    assert "CVE-2026-0001" in output
    assert "1.0.1" in output


def test_render_vulnerability_details_handles_no_vulnerabilities():
    console = Console(record=True, width=120)
    clean_result = AnalysisResult(
        dependencies=[
            Dependency(
                name="bar",
                raw_line="bar==1.0.0",
                pinned_version="1.0.0",
                update_level=UpdateLevel.NONE,
            ),
        ],
    )
    render_vulnerability_details(clean_result, console=console)
    assert "No known vulnerabilities" in console.export_text()


def test_render_html_is_self_contained_and_includes_dependency_data():
    html = render_html(_result())
    assert html.strip().startswith("<!DOCTYPE html>") or "<html" in html
    assert "foo" in html
    assert "bar" in html
    assert "<style" in html or "style=" in html


def test_render_html_includes_vulnerability_details_when_requested():
    html = render_html(_result(), list_vulnerabilities=True)
    assert "OSV-1" in html
    assert "CVE-2026-0001" in html


def test_render_table_warns_about_missing_transitive_dependencies():
    result = _result()
    result.missing_transitive_dependencies = ["urllib3", "certifi"]

    console = Console(record=True, width=120)
    render_table(result, console=console)
    output = console.export_text()

    assert "urllib3" in output
    assert "certifi" in output
    assert "pip-compile" in output


def test_render_table_note_shows_label_and_error_for_a_not_found_package():
    result = AnalysisResult(
        dependencies=[
            Dependency(
                name="doesnotexist",
                raw_line="doesnotexist==1.0.0",
                pinned_version="1.0.0",
                update_level=UpdateLevel.NOT_FOUND,
                error="Package not found on PyPI",
            ),
        ],
    )

    console = Console(record=True, width=200)
    render_table(result, console=console)
    output = console.export_text()

    assert "not found" in output
    assert "Package not found on PyPI" in output


def test_render_table_flags_unpinned_dependencies_as_not_checked_for_vulnerabilities():
    result = AnalysisResult(
        dependencies=[
            Dependency(
                name="httpx",
                raw_line="httpx>=0.25",
                pinned_version=None,
                latest_major="0.28.1",
                update_level=UpdateLevel.UNPINNED,
            ),
        ],
    )

    console = Console(record=True, width=200)
    render_table(result, console=console)
    output = console.export_text()

    assert "not checked" in output
    assert "no pinned version" in output


def test_render_table_does_not_claim_not_checked_for_a_not_found_package():
    # A NOT_FOUND package has no pinned_version either way, but "not
    # checked" would be a meaningless thing to say — "not found" already
    # explains the empty Vulnerabilities column.
    result = AnalysisResult(
        dependencies=[
            Dependency(
                name="doesnotexist",
                raw_line="doesnotexist>=1.0",
                pinned_version=None,
                update_level=UpdateLevel.NOT_FOUND,
                error="Package not found on PyPI",
            ),
        ],
    )

    console = Console(record=True, width=200)
    render_table(result, console=console)
    output = console.export_text()

    assert "not checked" not in output


def test_render_table_blanks_out_columns_that_repeat_the_prior_column():
    result = AnalysisResult(
        dependencies=[
            Dependency(
                # No further minor/major beyond the patch release.
                name="patch-only",
                raw_line="patch-only==1.0.0",
                pinned_version="1.0.0",
                latest_patch="1.0.1",
                latest_minor="1.0.1",
                latest_major="1.0.1",
                update_level=UpdateLevel.PATCH,
            ),
            Dependency(
                # No minor bump within the pinned major; only a major jump.
                name="major-jump",
                raw_line="major-jump==1.0.0",
                pinned_version="1.0.0",
                latest_patch="1.0.1",
                latest_minor="1.0.1",
                latest_major="2.0.0",
                update_level=UpdateLevel.MAJOR,
            ),
        ],
    )

    console = Console(record=True, width=200)
    render_table(result, console=console)
    output = console.export_text()

    patch_only_row = next(line for line in output.splitlines() if "patch-only" in line)
    assert patch_only_row.count("1.0.1") == 1

    major_jump_row = next(line for line in output.splitlines() if "major-jump" in line)
    assert major_jump_row.count("1.0.1") == 1
    assert "2.0.0" in major_jump_row


def test_render_table_note_shows_sibling_lock():
    result = AnalysisResult(
        dependencies=[
            Dependency(
                name="pydantic-core",
                raw_line="pydantic-core==2.46.4",
                pinned_version="2.46.4",
                latest_minor="2.47.0",
                update_level=UpdateLevel.MINOR,
                locked_to="2.46.4",
                locked_by="pydantic==2.13.4",
            ),
        ],
    )

    console = Console(record=True, width=200)
    render_table(result, console=console)
    output = console.export_text()

    assert "locked to 2.46.4 by pydantic==2.13.4" in output


def test_render_table_source_cell_shows_each_group_on_its_own_line_with_its_range():
    result = AnalysisResult(
        dependencies=[
            Dependency(
                name="httpx",
                raw_line="httpx>=0.20 / httpx<0.28",
                pinned_version=None,
                latest_major="0.28.1",
                update_level=UpdateLevel.UNPINNED,
                sources=["dependencies", "docs"],
                source_specifiers={"dependencies": ">=0.20", "docs": "<0.28"},
            ),
        ],
    )

    console = Console(record=True, width=200)
    render_table(result, console=console)
    output = console.export_text()

    assert "dependencies (>=0.20)" in output
    assert "docs (<0.28)" in output


def test_render_table_source_cell_omits_parens_for_a_group_without_its_own_range():
    result = AnalysisResult(
        dependencies=[
            Dependency(
                name="sphinx",
                raw_line="sphinx",
                pinned_version=None,
                latest_major="7.5.0",
                update_level=UpdateLevel.UNPINNED,
                sources=["docs"],
            ),
        ],
    )

    console = Console(record=True, width=200)
    render_table(result, console=console)
    output = console.export_text()

    assert "docs" in output
    assert "docs (" not in output


def test_render_table_source_cell_is_a_dash_for_a_row_without_sources():
    # The Source column is shown once ANY row has sources, but an individual
    # row without any (e.g. mixed input) should still render sensibly.
    result = AnalysisResult(
        dependencies=[
            Dependency(
                name="sphinx",
                raw_line="sphinx",
                pinned_version=None,
                update_level=UpdateLevel.UNPINNED,
                sources=["docs"],
            ),
            Dependency(
                name="foo",
                raw_line="foo==1.0.0",
                pinned_version="1.0.0",
                update_level=UpdateLevel.NONE,
            ),
        ],
    )

    console = Console(record=True, width=200)
    render_table(result, console=console)
    output = console.export_text()

    foo_row = next(line for line in output.splitlines() if "foo" in line)
    assert "-" in foo_row


def test_render_table_shows_source_column_only_when_a_dependency_has_sources():
    result = AnalysisResult(
        dependencies=[
            Dependency(
                name="foo",
                raw_line="foo==1.0.0",
                pinned_version="1.0.0",
                update_level=UpdateLevel.NONE,
                sources=["dependencies", "docs"],
            ),
        ],
    )

    console = Console(record=True, width=200)
    render_table(result, console=console)
    output = console.export_text()

    assert "Source" in output
    assert "dependencies" in output
    assert "docs" in output


def test_render_table_omits_source_column_when_no_dependency_has_sources():
    console = Console(record=True, width=200)
    render_table(_result(), console=console)
    output = console.export_text()

    assert "Source" not in output


def test_render_table_note_shows_constraint_cap():
    result = AnalysisResult(
        dependencies=[
            Dependency(
                name="foo",
                raw_line="foo==1.0.0",
                pinned_version="1.0.0",
                latest_major="2.0.0",
                update_level=UpdateLevel.MAJOR,
                constraint="<1.5",
                best_within_constraint="1.2.0",
            ),
        ],
    )

    console = Console(record=True, width=200)
    render_table(result, console=console)
    output = console.export_text()

    assert "<1.5" in output
    assert "1.2.0" in output


def test_render_table_says_why_a_dependency_was_not_checked():
    result = AnalysisResult(
        dependencies=[
            Dependency(
                name="foo",
                raw_line="foo==1.0.0",
                pinned_version="1.0.0",
                unchecked_reason="OSV.dev returned HTTP 503",
            ),
        ],
    )
    console = Console(record=True, width=200)

    render_table(result, console=console)

    assert "not checked (OSV.dev returned HTTP 503)" in console.export_text()
    assert json.loads(render_json(result))["dependencies"][0]["unchecked_reason"] == (
        "OSV.dev returned HTTP 503"
    )
