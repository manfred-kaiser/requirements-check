"""Unit tests for requirements_check.osvdb."""

import io
import json
import zipfile
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from requirements_check.osvdb import (
    OsvDatabase,
    OsvDatabaseError,
    download_database,
    load_database,
)
from requirements_check.parser import parse_requirements

NOW = datetime(2026, 12, 8, tzinfo=UTC)


def _record(
    vuln_id, name="foo", events=None, modified="2026-12-07T10:00:00.123456789Z", **extra
):
    return {
        "id": vuln_id,
        "modified": modified,
        "summary": f"{vuln_id} summary",
        "affected": [
            {
                "package": {"name": name, "ecosystem": "PyPI"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": events or [{"introduced": "0"}, {"fixed": "2.0"}],
                    },
                ],
            },
        ],
        **extra,
    }


def _zip_bytes(records, extra_files=None):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for record in records:
            archive.writestr(f"{record['id']}.json", json.dumps(record))
        for name, content in (extra_files or {}).items():
            archive.writestr(name, content)
    return buffer.getvalue()


def _archive(tmp_path, records, **kwargs):
    path = tmp_path / "all.zip"
    path.write_bytes(_zip_bytes(records, **kwargs))
    return path


def _dependencies(tmp_path, content):
    path = tmp_path / "requirements.txt"
    path.write_text(content)
    return parse_requirements(path)


def test_load_database_keeps_only_the_records_for_the_wanted_packages(tmp_path):
    path = _archive(
        tmp_path,
        [_record("A-1"), _record("B-1", name="bar"), _record("C-1", name="Foo_Two")],
        extra_files={"README.txt": "not a record"},
    )

    database = load_database(path, ["foo", "foo-two"])

    assert sorted(database.records) == ["foo", "foo-two"]
    assert [record["id"] for record in database.records["foo"]] == ["A-1"]


def test_load_database_skips_withdrawn_records_but_counts_their_date(tmp_path):
    path = _archive(
        tmp_path,
        [
            _record("A-1", modified="2026-12-01T00:00:00Z"),
            _record(
                "W-1",
                modified="2026-12-06T00:00:00+00:00",
                withdrawn="2026-12-06T00:00:00Z",
            ),
            _record("O-1", name="other", modified="2026-12-02T00:00:00Z"),
        ],
    )

    database = load_database(path, ["foo"])

    assert [record["id"] for record in database.records["foo"]] == ["A-1"]
    assert database.as_of == datetime(2026, 12, 6, tzinfo=UTC)


def test_load_database_reads_a_directory_of_records(tmp_path):
    folder = tmp_path / "PyPI" / "nested"
    folder.mkdir(parents=True)
    (folder / "A-1.json").write_text(json.dumps(_record("A-1")))
    (tmp_path / "PyPI" / "notes.txt").write_text("ignored")

    database = load_database(tmp_path, ["foo"])

    assert [record["id"] for record in database.records["foo"]] == ["A-1"]


def test_load_database_rejects_a_missing_path(tmp_path):
    with pytest.raises(OsvDatabaseError, match="not found"):
        load_database(tmp_path / "missing.zip", ["foo"])


def test_load_database_rejects_a_file_that_is_not_a_zip_archive(tmp_path):
    path = tmp_path / "all.zip"
    path.write_text("not a zip")
    with pytest.raises(OsvDatabaseError, match="valid zip"):
        load_database(path, ["foo"])


def test_load_database_rejects_an_empty_database(tmp_path):
    with pytest.raises(OsvDatabaseError, match="no OSV records"):
        load_database(_archive(tmp_path, []), ["foo"])


def test_load_database_rejects_records_without_a_modification_date(tmp_path):
    record = _record("A-1")
    del record["modified"]
    with pytest.raises(OsvDatabaseError, match="no OSV records"):
        load_database(_archive(tmp_path, [record]), ["foo"])


@pytest.mark.parametrize("content", ["{broken", "[]", '{"summary": "no id"}'])
def test_load_database_rejects_a_member_that_is_not_an_osv_record(tmp_path, content):
    path = _archive(tmp_path, [_record("A-1")], extra_files={"bad.json": content})
    with pytest.raises(OsvDatabaseError, match=r"bad\.json .* is not an OSV record"):
        load_database(path, ["foo"])


def test_load_database_reports_an_unreadable_record_file(tmp_path):
    (tmp_path / "broken.json").mkdir()
    with pytest.raises(OsvDatabaseError, match="cannot read"):
        load_database(tmp_path, ["foo"])


def test_check_age_accepts_a_fresh_database_and_rejects_an_old_one(tmp_path):
    database = OsvDatabase(path=tmp_path / "all.zip", as_of=NOW - timedelta(days=3))

    database.check_age(timedelta(days=7), now=NOW)
    database.check_age(None, now=NOW)
    with pytest.raises(
        OsvDatabaseError, match=r"out of date.*3 days ago, limit 2 days"
    ):
        database.check_age(timedelta(days=2), now=NOW)


def test_check_age_uses_the_current_time_by_default(tmp_path):
    old = OsvDatabase(path=tmp_path / "all.zip", as_of=datetime(2020, 1, 1, tzinfo=UTC))
    with pytest.raises(OsvDatabaseError, match="out of date"):
        old.check_age(timedelta(days=7))


def test_lookup_finds_vulnerable_pins_and_their_fix(tmp_path):
    path = _archive(
        tmp_path, [_record("A-1"), _record("A-2", events=[{"introduced": "5"}])]
    )
    dependencies = _dependencies(tmp_path, "foo==1.0\nbar==1.0\nbaz\nfoo-two==1\n")
    database = load_database(path, [dep.name for dep in dependencies])

    lookup = database.lookup(dependencies)

    [vulnerability] = lookup.vulnerabilities["foo"]
    assert (vulnerability.id, vulnerability.fixed_version) == ("A-1", "2.0")
    assert vulnerability.summary == "A-1 summary"
    assert set(lookup.vulnerabilities) == {"foo"}
    assert lookup.failures == {}
    assert lookup.source == database.describe()
    assert "records up to 2026-12-07" in lookup.source


def test_lookup_reports_a_pin_that_is_not_affected_as_clean(tmp_path):
    path = _archive(tmp_path, [_record("A-1")])
    dependencies = _dependencies(tmp_path, "foo==2.0\n")

    lookup = load_database(path, ["foo"]).lookup(dependencies)

    assert lookup.vulnerabilities == {}
    assert lookup.failures == {}


def test_lookup_merges_records_that_alias_each_other(tmp_path):
    path = _archive(
        tmp_path,
        [
            _record("GHSA-1", aliases=["PYSEC-1"]),
            _record("PYSEC-1", aliases=["GHSA-1"]),
        ],
    )
    dependencies = _dependencies(tmp_path, "foo==1.0\n")

    lookup = load_database(path, ["foo"]).lookup(dependencies)

    assert [v.id for v in lookup.vulnerabilities["foo"]] == ["GHSA-1"]


def test_lookup_marks_a_package_unchecked_when_a_record_cannot_be_evaluated(tmp_path):
    path = _archive(
        tmp_path,
        [_record("A-1", events=[{"introduced": "0"}, {"fixed": "7.2.0-12.1"}])],
    )
    dependencies = _dependencies(tmp_path, "foo==1.0\n")

    lookup = load_database(path, ["foo"]).lookup(dependencies)

    assert lookup.vulnerabilities == {}
    assert lookup.failures == {
        "foo": "A-1 cannot be evaluated: '7.2.0-12.1' is not a PEP 440 version"
    }


def test_lookup_reports_the_first_unevaluable_record_only(tmp_path):
    bad = [{"introduced": "0"}, {"fixed": "x-1"}]
    path = _archive(tmp_path, [_record("A-1", events=bad), _record("A-2", events=bad)])
    dependencies = _dependencies(tmp_path, "foo==1.0\n")

    lookup = load_database(path, ["foo"]).lookup(dependencies)

    assert list(lookup.failures) == ["foo"]


def _response(body, **kwargs):
    return httpx.Response(200, content=body, **kwargs)


async def test_download_database_writes_the_archive_and_remembers_the_version(
    tmp_path,
    httpx_mock,
):
    target = tmp_path / "all.zip"
    httpx_mock.add_response(
        url="https://mirror.example/all.zip",
        content=_zip_bytes([_record("A-1")]),
        headers={"ETag": '"abc"', "Last-Modified": "Mon, 07 Dec 2026 10:00:00 GMT"},
    )

    async with httpx.AsyncClient() as client:
        changed = await download_database(
            client, "https://mirror.example/all.zip", target, timeout=5
        )

    assert changed is True
    assert load_database(target, ["foo"]).records["foo"][0]["id"] == "A-1"
    assert not (tmp_path / "all.zip.part").exists()
    assert json.loads((tmp_path / "all.zip.meta").read_text()) == {
        "etag": '"abc"',
        "last_modified": "Mon, 07 Dec 2026 10:00:00 GMT",
    }


async def test_download_database_asks_conditionally_and_keeps_the_file_on_not_modified(
    tmp_path,
    httpx_mock,
):
    target = _archive(tmp_path, [_record("A-1")])
    (tmp_path / "all.zip.meta").write_text(
        json.dumps({"etag": '"abc"', "last_modified": "Mon, 07 Dec 2026 10:00:00 GMT"}),
    )
    before = target.read_bytes()
    httpx_mock.add_response(
        url="https://mirror.example/all.zip",
        status_code=304,
        match_headers={
            "If-None-Match": '"abc"',
            "If-Modified-Since": "Mon, 07 Dec 2026 10:00:00 GMT",
        },
    )

    async with httpx.AsyncClient() as client:
        changed = await download_database(
            client, "https://mirror.example/all.zip", target, timeout=5
        )

    assert changed is False
    assert target.read_bytes() == before


async def test_download_database_ignores_remembered_headers_without_a_file(
    tmp_path,
    httpx_mock,
):
    target = tmp_path / "all.zip"
    (tmp_path / "all.zip.meta").write_text(json.dumps({"etag": '"abc"'}))
    httpx_mock.add_response(
        url="https://mirror.example/all.zip",
        content=_zip_bytes([_record("A-1")]),
    )

    async with httpx.AsyncClient() as client:
        await download_database(
            client, "https://mirror.example/all.zip", target, timeout=5
        )

    assert "if-none-match" not in httpx_mock.get_requests()[0].headers


async def test_download_database_survives_a_damaged_remembered_version(
    tmp_path,
    httpx_mock,
):
    target = _archive(tmp_path, [_record("A-1")])
    (tmp_path / "all.zip.meta").write_text("{broken")
    httpx_mock.add_response(
        url="https://mirror.example/all.zip",
        content=_zip_bytes([_record("A-2")]),
    )

    async with httpx.AsyncClient() as client:
        await download_database(
            client, "https://mirror.example/all.zip", target, timeout=5
        )

    assert load_database(target, ["foo"]).records["foo"][0]["id"] == "A-2"


async def test_download_database_sends_embedded_credentials_as_basic_auth(
    tmp_path,
    httpx_mock,
):
    httpx_mock.add_response(
        url="https://mirror.example/all.zip",
        content=_zip_bytes([_record("A-1")]),
    )

    async with httpx.AsyncClient() as client:
        await download_database(
            client,
            "https://user:secret@mirror.example/all.zip",
            tmp_path / "all.zip",
            timeout=5,
        )

    request = httpx_mock.get_requests()[0]
    assert request.headers["authorization"].startswith("Basic ")
    assert "secret" not in str(request.url)


async def test_a_failed_download_keeps_the_existing_database(tmp_path, httpx_mock):
    target = _archive(tmp_path, [_record("A-1")])
    before = target.read_bytes()
    httpx_mock.add_response(url="https://mirror.example/all.zip", status_code=503)

    async with httpx.AsyncClient() as client:
        with pytest.raises(
            OsvDatabaseError, match="download of https://mirror.example/all.zip failed"
        ):
            await download_database(
                client, "https://mirror.example/all.zip", target, timeout=5
            )

    assert target.read_bytes() == before
    assert not (tmp_path / "all.zip.part").exists()


async def test_a_download_that_is_not_a_zip_archive_is_rejected(tmp_path, httpx_mock):
    target = _archive(tmp_path, [_record("A-1")])
    before = target.read_bytes()
    httpx_mock.add_response(
        url="https://mirror.example/all.zip", content=b"<html>login</html>"
    )

    async with httpx.AsyncClient() as client:
        with pytest.raises(OsvDatabaseError, match="not a valid archive"):
            await download_database(
                client, "https://mirror.example/all.zip", target, timeout=5
            )

    assert target.read_bytes() == before
    assert not (tmp_path / "all.zip.part").exists()


async def test_a_download_with_a_corrupt_member_is_rejected(tmp_path, httpx_mock):
    data = bytearray(_zip_bytes([_record("A-1")]))
    data[40] ^= 0xFF  # inside the stored member data
    httpx_mock.add_response(url="https://mirror.example/all.zip", content=bytes(data))

    async with httpx.AsyncClient() as client:
        with pytest.raises(OsvDatabaseError, match="not a valid archive"):
            await download_database(
                client,
                "https://mirror.example/all.zip",
                tmp_path / "all.zip",
                timeout=5,
            )

    assert not (tmp_path / "all.zip").exists()
