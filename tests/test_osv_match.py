"""Unit tests for requirements_check.osv_match.

The cases marked "OSV.dev" were found by comparing this evaluation with the
answers of the OSV.dev API for thousands of real package versions.
"""

import pytest
from packaging.version import Version

from requirements_check.osv_match import Match, evaluate


def _record(
    events, *, versions=None, name="foo", ecosystem="PyPI", range_type="ECOSYSTEM"
):
    entry = {
        "package": {"name": name, "ecosystem": ecosystem},
        "ranges": [{"type": range_type, "events": events}]
        if events is not None
        else [],
    }
    if versions is not None:
        entry["versions"] = versions
    return {"id": "X-1", "affected": [entry]}


def _evaluate(record, version, name="foo"):
    return evaluate(record, name, Version(version))


def test_a_version_below_the_fix_is_affected_and_reports_the_fix():
    record = _record([{"introduced": "0"}, {"fixed": "1.2.0"}])
    assert _evaluate(record, "1.1.9") == Match(affected=True, fixed_version="1.2.0")


def test_the_fixed_version_itself_and_later_ones_are_not_affected():
    record = _record([{"introduced": "0"}, {"fixed": "1.2.0"}])
    assert not _evaluate(record, "1.2.0").affected
    assert not _evaluate(record, "2.0").affected


def test_a_version_before_the_introduced_one_is_not_affected():
    record = _record([{"introduced": "2.0"}, {"fixed": "3.0"}])
    assert not _evaluate(record, "1.9").affected


def test_the_fix_is_the_end_of_the_interval_that_contains_the_version():
    # One range, three interval pairs: the last `fixed` event is not the fix
    # for a version in an earlier interval.
    record = _record(
        [
            {"introduced": "1.11"},
            {"fixed": "1.11.29"},
            {"introduced": "2.2"},
            {"fixed": "2.2.11"},
            {"introduced": "3.0"},
            {"fixed": "3.0.4"},
        ],
    )
    assert _evaluate(record, "1.11.5") == Match(affected=True, fixed_version="1.11.29")
    assert _evaluate(record, "2.2.5") == Match(affected=True, fixed_version="2.2.11")
    assert _evaluate(record, "3.0.3") == Match(affected=True, fixed_version="3.0.4")
    assert not _evaluate(record, "2.0").affected
    assert not _evaluate(record, "3.0.4").affected


def test_an_interval_that_starts_where_the_previous_one_ends_is_a_new_interval():
    record = _record(
        [
            {"introduced": "1.0"},
            {"fixed": "2.0"},
            {"introduced": "2.0"},
            {"fixed": "3.0"},
        ],
    )
    assert _evaluate(record, "2.0") == Match(affected=True, fixed_version="3.0")


def test_events_are_sorted_by_version_not_by_position():
    record = _record([{"fixed": "2.0"}, {"introduced": "0"}])
    assert _evaluate(record, "1.0") == Match(affected=True, fixed_version="2.0")


def test_an_interval_without_end_has_no_fix():
    record = _record([{"introduced": "1.0"}])
    assert _evaluate(record, "5.0") == Match(affected=True)


def test_last_affected_is_inclusive_and_offers_no_fix():
    record = _record([{"introduced": "0"}, {"last_affected": "1.5"}])
    assert _evaluate(record, "1.5") == Match(affected=True)
    assert not _evaluate(record, "1.5.1").affected


def test_limit_ends_an_interval_exclusively():
    record = _record([{"introduced": "0"}, {"limit": "2.0"}])
    assert _evaluate(record, "1.9") == Match(affected=True)
    assert not _evaluate(record, "2.0").affected


def test_osv_dev_matches_later_last_affected_events_as_single_releases():
    # PYSEC records list one `last_affected` per affected release behind the
    # first interval. OSV.dev matches exactly those releases.
    record = _record(
        [
            {"introduced": "0"},
            {"last_affected": "19.0.0"},
            {"last_affected": "21.0.1"},
            {"last_affected": "25.0.1"},
        ],
    )
    assert _evaluate(record, "25.0.1") == Match(affected=True)
    assert _evaluate(record, "21.0.1") == Match(affected=True)
    assert _evaluate(record, "10.0") == Match(affected=True)
    assert not _evaluate(record, "21.0.0").affected
    assert not _evaluate(record, "25.0.2").affected


def test_osv_dev_ignores_a_stray_fixed_event_after_a_closed_interval():
    record = _record(
        [
            {"introduced": "6.2.0"},
            {"fixed": "6.2.2"},
            {"fixed": "6.2.6"},
            {"fixed": "5.0.46"},
        ],
    )
    assert not _evaluate(record, "6.2.2").affected
    assert not _evaluate(record, "6.2.5").affected
    assert _evaluate(record, "6.2.1") == Match(affected=True, fixed_version="6.2.2")


def test_a_closing_event_without_any_introduced_event_is_ignored():
    assert not _evaluate(_record([{"fixed": "2.0"}]), "1.0").affected


def test_a_listed_version_is_affected_with_the_next_fix_above_it():
    record = _record(
        [
            {"introduced": "5.0"},
            {"fixed": "5.1"},
            {"introduced": "7.0"},
            {"fixed": "7.1"},
        ],
        versions=["6.0"],
    )
    assert _evaluate(record, "6.0") == Match(affected=True, fixed_version="7.1")


def test_a_listed_version_without_a_fix_above_it_has_no_fix():
    record = _record(None, versions=["1.0", "not-a-version"])
    assert _evaluate(record, "1.0.0") == Match(affected=True)
    assert not _evaluate(record, "1.1").affected


def test_git_ranges_are_ignored_and_semver_ranges_are_evaluated():
    git = _record([{"introduced": "0"}, {"fixed": "abc123"}], range_type="GIT")
    assert not _evaluate(git, "1.0").affected
    semver = _record([{"introduced": "0"}, {"fixed": "2.0.0"}], range_type="SEMVER")
    assert _evaluate(semver, "1.0.0") == Match(affected=True, fixed_version="2.0.0")


def test_other_ecosystems_and_other_packages_are_ignored():
    events = [{"introduced": "0"}, {"fixed": "9.9"}]
    assert not _evaluate(_record(events, ecosystem="npm"), "1.0").affected
    assert not _evaluate(_record(events, name="bar"), "1.0").affected
    assert not evaluate(
        {"id": "X", "affected": [{"ranges": []}]}, "foo", Version("1")
    ).affected
    assert not evaluate({"id": "X"}, "foo", Version("1")).affected


def test_package_names_are_compared_in_canonical_form():
    record = _record([{"introduced": "0"}, {"fixed": "2"}], name="Foo_Bar.baz")
    assert _evaluate(record, "1", name="foo-bar-baz").affected


def test_overlapping_intervals_end_with_the_last_of_them():
    record = _record(
        [{"introduced": "0"}, {"fixed": "2.0"}],
    )
    record["affected"][0]["ranges"].append(
        {"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"fixed": "3.0"}]},
    )
    assert _evaluate(record, "1.5") == Match(affected=True, fixed_version="3.0")


def test_one_interval_without_a_fix_removes_the_fix_of_an_overlapping_one():
    record = _record([{"introduced": "0"}, {"fixed": "2.0"}])
    record["affected"][0]["ranges"].append(
        {"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}]},
    )
    assert _evaluate(record, "1.5") == Match(affected=True)


def test_several_entries_for_one_package_need_all_their_fixes():
    record = _record([{"introduced": "0"}, {"fixed": "2.0"}])
    record["affected"].append(
        _record([{"introduced": "0"}, {"fixed": "3.0"}])["affected"][0]
    )
    assert _evaluate(record, "1.0") == Match(affected=True, fixed_version="3.0")
    record["affected"].append(_record([{"introduced": "0"}])["affected"][0])
    assert _evaluate(record, "1.0") == Match(affected=True)


@pytest.mark.parametrize("bad", ["7.2.0-12.1", "0.9-stable"])
def test_an_unparsable_version_makes_the_record_undecidable(bad):
    record = _record([{"introduced": "0"}, {"fixed": bad}])
    assert _evaluate(record, "1.0") == Match(affected=False, undecidable=bad)


def test_an_unparsable_range_does_not_hide_a_match_from_another_range():
    record = _record([{"introduced": "0"}, {"fixed": "2.0-bad"}], versions=["1.0"])
    assert _evaluate(record, "1.0") == Match(affected=True)
