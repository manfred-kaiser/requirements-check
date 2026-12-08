"""Unit tests for requirements_check.security."""

import httpx
from packaging.version import Version

from requirements_check.models import UpdateLevel, Vulnerability
from requirements_check.parser import parse_requirements
from requirements_check.security import (
    DETAILS_UNAVAILABLE,
    VulnerabilityLookup,
    _fix_level_for,
    check_vulnerabilities,
    merge_aliased,
)


def _write(tmp_path, content):
    path = tmp_path / "requirements.txt"
    path.write_text(content)
    return path


def testmerge_aliased_merges_ghsa_and_pysec_entries_for_the_same_issue():
    ghsa = Vulnerability(
        id="GHSA-aaaa-bbbb-cccc",
        summary="same issue via GHSA",
        severity="HIGH",
        aliases=["CVE-2026-1234", "PYSEC-2026-1"],
    )
    pysec = Vulnerability(
        id="PYSEC-2026-1",
        summary="same issue via PYSEC",
        severity=None,
        aliases=["CVE-2026-1234", "GHSA-aaaa-bbbb-cccc"],
    )

    deduped = merge_aliased([ghsa, pysec])

    assert len(deduped) == 1
    assert deduped[0].id == "GHSA-aaaa-bbbb-cccc"
    assert set(deduped[0].aliases) == {"CVE-2026-1234", "PYSEC-2026-1"}


def testmerge_aliased_keeps_unrelated_vulnerabilities_separate():
    first = Vulnerability(id="GHSA-1", summary="a", severity=None)
    second = Vulnerability(id="GHSA-2", summary="b", severity=None)

    deduped = merge_aliased([first, second])

    assert {vuln.id for vuln in deduped} == {"GHSA-1", "GHSA-2"}


async def test_check_vulnerabilities_deduplicates_aliased_osv_results(
    tmp_path,
    httpx_mock,
):
    path = _write(tmp_path, "foo==1.0.0\n")
    dependencies = parse_requirements(path)

    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": [{"id": "GHSA-x"}, {"id": "PYSEC-2026-9"}]}]},
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/vulns/GHSA-x",
        json={
            "id": "GHSA-x",
            "summary": "dup issue",
            "aliases": ["PYSEC-2026-9"],
        },
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/vulns/PYSEC-2026-9",
        json={
            "id": "PYSEC-2026-9",
            "summary": "dup issue",
            "aliases": ["GHSA-x"],
        },
    )

    async with httpx.AsyncClient() as client:
        result = await check_vulnerabilities(client, dependencies)

    assert len(result.vulnerabilities["foo"]) == 1
    assert result.vulnerabilities["foo"][0].id == "GHSA-x"
    assert result.vulnerabilities["foo"][0].fix_level is None
    assert result.failures == {}


async def test_check_vulnerabilities_reports_every_dependency_when_batch_request_fails(
    tmp_path,
    httpx_mock,
):
    path = _write(tmp_path, "foo==1.0.0\nbar==2.0.0\n")
    dependencies = parse_requirements(path)

    httpx_mock.add_response(url="https://api.osv.dev/v1/querybatch", status_code=500)

    async with httpx.AsyncClient() as client:
        result = await check_vulnerabilities(client, dependencies)

    assert result.vulnerabilities == {}
    assert result.failures == {
        "foo": "OSV.dev returned HTTP 500",
        "bar": "OSV.dev returned HTTP 500",
    }


async def test_check_vulnerabilities_reports_an_unreachable_service(
    tmp_path,
    httpx_mock,
):
    path = _write(tmp_path, "foo==1.0.0\n")
    dependencies = parse_requirements(path)

    httpx_mock.add_exception(httpx.ConnectError("boom"))

    async with httpx.AsyncClient() as client:
        result = await check_vulnerabilities(client, dependencies)

    assert result.failures == {"foo": "OSV.dev request failed"}


async def test_check_vulnerabilities_returns_nothing_without_pinned_dependencies(
    tmp_path,
):
    path = _write(tmp_path, "foo\n")
    dependencies = parse_requirements(path)

    async with httpx.AsyncClient() as client:
        result = await check_vulnerabilities(client, dependencies)

    assert result == VulnerabilityLookup()


async def test_check_vulnerabilities_keeps_an_advisory_whose_detail_fails_to_fetch(
    tmp_path,
    httpx_mock,
):
    path = _write(tmp_path, "foo==1.0.0\n")
    dependencies = parse_requirements(path)

    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": [{"id": "GHSA-x"}]}]},
    )
    httpx_mock.add_response(url="https://api.osv.dev/v1/vulns/GHSA-x", status_code=500)

    async with httpx.AsyncClient() as client:
        result = await check_vulnerabilities(client, dependencies)

    assert result.failures == {}
    assert [(v.id, v.summary) for v in result.vulnerabilities["foo"]] == [
        ("GHSA-x", DETAILS_UNAVAILABLE),
    ]


def test_fix_level_for_minor_bump():
    assert _fix_level_for(Version("1.0.0"), "1.1.0") == UpdateLevel.MINOR


def _osv_record(vuln_id, packages, **extra):
    """An OSV record affecting `packages`, a mapping of name -> events."""
    return {
        "id": vuln_id,
        "summary": f"{vuln_id} summary",
        "affected": [
            {
                "package": {"name": name, "ecosystem": "PyPI"},
                "ranges": [{"type": "ECOSYSTEM", "events": events}],
            }
            for name, events in packages.items()
        ],
        **extra,
    }


async def test_check_vulnerabilities_reports_the_fix_of_the_interval_with_the_pin(
    tmp_path,
    httpx_mock,
):
    dependencies = parse_requirements(_write(tmp_path, "foo==1.11.5\n"))
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": [{"id": "PYSEC-1"}]}]},
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/vulns/PYSEC-1",
        json=_osv_record(
            "PYSEC-1",
            {
                "foo": [
                    {"introduced": "1.11"},
                    {"fixed": "1.11.29"},
                    {"introduced": "3.0"},
                    {"fixed": "3.0.4"},
                ],
            },
        ),
    )

    async with httpx.AsyncClient() as client:
        result = await check_vulnerabilities(client, dependencies)

    [vulnerability] = result.vulnerabilities["foo"]
    assert vulnerability.fixed_version == "1.11.29"
    assert vulnerability.fix_level == UpdateLevel.PATCH


async def test_check_vulnerabilities_drops_withdrawn_advisories(tmp_path, httpx_mock):
    dependencies = parse_requirements(_write(tmp_path, "foo==1.0.0\n"))
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": [{"id": "PYSEC-1"}]}]},
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/vulns/PYSEC-1",
        json=_osv_record(
            "PYSEC-1", {"foo": [{"introduced": "0"}]}, withdrawn="2026-01-01T00:00:00Z"
        ),
    )

    async with httpx.AsyncClient() as client:
        result = await check_vulnerabilities(client, dependencies)

    assert result.vulnerabilities == {}
    assert result.failures == {}


async def test_check_vulnerabilities_computes_each_dependencys_fix_for_a_shared_advisory(
    tmp_path,
    httpx_mock,
):
    dependencies = parse_requirements(_write(tmp_path, "foo==1.0.0\nbar==2.5.0\n"))
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={
            "results": [{"vulns": [{"id": "GHSA-s"}]}, {"vulns": [{"id": "GHSA-s"}]}]
        },
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/vulns/GHSA-s",
        json=_osv_record(
            "GHSA-s",
            {
                "foo": [{"introduced": "0"}, {"fixed": "1.1.0"}],
                "bar": [{"introduced": "0"}, {"fixed": "3.0.0"}],
            },
        ),
    )

    async with httpx.AsyncClient() as client:
        result = await check_vulnerabilities(client, dependencies)

    assert result.vulnerabilities["foo"][0].fixed_version == "1.1.0"
    assert result.vulnerabilities["bar"][0].fixed_version == "3.0.0"
