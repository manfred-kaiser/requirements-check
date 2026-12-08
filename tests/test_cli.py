"""Unit tests for requirements_check.cli."""

import json
import zipfile

import pytest

from requirements_check.cli import (
    EXIT_UNCHECKED_FOUND,
    EXIT_USAGE_ERROR,
    EXIT_VULNERABILITY_FOUND,
    main,
)


def _write(tmp_path, content):
    path = tmp_path / "requirements.txt"
    path.write_text(content)
    return path


def _mock_pypi(httpx_mock, name, json_body, pinned_version=None):
    httpx_mock.add_response(url=f"https://pypi.org/pypi/{name}/json", json=json_body)
    if pinned_version:
        httpx_mock.add_response(
            url=f"https://pypi.org/pypi/{name}/{pinned_version}/json",
            json=json_body,
        )


def test_main_exits_with_usage_error_when_file_is_missing(tmp_path, capsys):
    missing = tmp_path / "does-not-exist.txt"

    with pytest.raises(SystemExit) as exc_info:
        main([str(missing)])

    assert exc_info.value.code == EXIT_USAGE_ERROR
    assert "not found" in capsys.readouterr().err


def test_main_exits_with_usage_error_for_binary_input(tmp_path, capsys):
    # A file that isn't valid UTF-8 (e.g. a genuinely binary file passed by
    # mistake) can't be any supported format -- format auto-detection reads
    # every candidate format as text, so this must surface as a clean usage
    # error, not an unhandled UnicodeDecodeError traceback.
    path = tmp_path / "not-text.bin"
    path.write_bytes(b"\x89PNG\x0d\x0a\x1a\x0a\x00\x01\x02\xff\xfe")

    with pytest.raises(SystemExit) as exc_info:
        main([str(path)])

    assert exc_info.value.code == EXIT_USAGE_ERROR
    assert "not valid UTF-8" in capsys.readouterr().err


def test_main_exits_with_usage_error_for_a_non_requirements_file(tmp_path, capsys):
    path = _write(tmp_path, "This is not a requirements file at all.\n")

    with pytest.raises(SystemExit) as exc_info:
        main([str(path)])

    assert exc_info.value.code == EXIT_USAGE_ERROR
    err = capsys.readouterr().err
    assert "not a valid requirement" in err
    assert "This is not a requirements file at all." in err


def test_main_exits_with_usage_error_for_dynamic_pyproject_dependencies(
    tmp_path,
    capsys,
):
    path = tmp_path / "pyproject.toml"
    path.write_text('[project]\nname = "example"\ndynamic = ["dependencies"]\n')

    with pytest.raises(SystemExit) as exc_info:
        main([str(path)])

    assert exc_info.value.code == EXIT_USAGE_ERROR
    assert "dynamically computed" in capsys.readouterr().err


def test_main_prints_json_output(tmp_path, httpx_mock, capsys):
    path = _write(tmp_path, "foo==1.0.0\n")

    _mock_pypi(
        httpx_mock,
        "foo",
        {"releases": {"1.0.0": [{"yanked": False, "requires_python": None}]}},
        pinned_version="1.0.0",
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": []}]},
    )

    main([str(path), "--json"])

    data = json.loads(capsys.readouterr().out)
    assert data["dependencies"][0]["name"] == "foo"


def test_main_exits_with_vulnerability_status_when_fail_flag_set(
    tmp_path,
    httpx_mock,
    capsys,
):
    path = _write(tmp_path, "foo==1.0.0\n")

    _mock_pypi(
        httpx_mock,
        "foo",
        {"releases": {"1.0.0": [{"yanked": False, "requires_python": None}]}},
        pinned_version="1.0.0",
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": [{"id": "GHSA-x"}]}]},
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/vulns/GHSA-x",
        json={"id": "GHSA-x", "summary": "bad"},
    )

    with pytest.raises(SystemExit) as exc_info:
        main([str(path), "--fail-on-vulnerability", "--no-color"])

    assert exc_info.value.code == EXIT_VULNERABILITY_FOUND
    assert "foo" in capsys.readouterr().out


def test_main_prints_sbom_output(tmp_path, httpx_mock, capsys):
    path = _write(tmp_path, "foo==1.0.0\n")

    _mock_pypi(
        httpx_mock,
        "foo",
        {"releases": {"1.0.0": [{"yanked": False, "requires_python": None}]}},
        pinned_version="1.0.0",
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": []}]},
    )

    main([str(path), "--sbom"])

    bom = json.loads(capsys.readouterr().out)
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["components"][0]["name"] == "foo"


def test_main_prints_html_output(tmp_path, httpx_mock, capsys):
    path = _write(tmp_path, "foo==1.0.0\n")

    _mock_pypi(
        httpx_mock,
        "foo",
        {"releases": {"1.0.0": [{"yanked": False, "requires_python": None}]}},
        pinned_version="1.0.0",
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": []}]},
    )

    main([str(path), "--html"])

    output = capsys.readouterr().out
    assert "<html" in output
    assert "foo" in output


def test_main_writes_json_to_output_file_instead_of_stdout(
    tmp_path,
    httpx_mock,
    capsys,
):
    path = _write(tmp_path, "foo==1.0.0\n")
    out_file = tmp_path / "report.json"

    _mock_pypi(
        httpx_mock,
        "foo",
        {"releases": {"1.0.0": [{"yanked": False, "requires_python": None}]}},
        pinned_version="1.0.0",
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": []}]},
    )

    main([str(path), "--json", "--output", str(out_file)])

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Wrote report to" in captured.err

    data = json.loads(out_file.read_text())
    assert data["dependencies"][0]["name"] == "foo"


def test_main_prints_sarif_output(tmp_path, httpx_mock, capsys):
    path = _write(tmp_path, "foo==1.0.0\n")

    _mock_pypi(
        httpx_mock,
        "foo",
        {"releases": {"1.0.0": [{"yanked": False, "requires_python": None}]}},
        pinned_version="1.0.0",
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": [{"id": "GHSA-x"}]}]},
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/vulns/GHSA-x",
        json={"id": "GHSA-x", "summary": "bad"},
    )

    main([str(path), "--sarif"])

    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"][0]["ruleId"] == "GHSA-x"
    assert sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
        "artifactLocation"
    ]["uri"] == str(path)


def test_main_reads_cyclonedx_sbom_as_input(tmp_path, httpx_mock, capsys):
    sbom_path = tmp_path / "sbom.json"
    sbom_path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [
                    {
                        "type": "library",
                        "purl": "pkg:pypi/foo@1.0.0",
                        "name": "foo",
                        "version": "1.0.0",
                    },
                ],
            },
        ),
    )

    _mock_pypi(
        httpx_mock,
        "foo",
        {"releases": {"1.0.0": [{"yanked": False, "requires_python": None}]}},
        pinned_version="1.0.0",
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": []}]},
    )

    main([str(sbom_path), "--json"])

    data = json.loads(capsys.readouterr().out)
    assert data["dependencies"][0]["name"] == "foo"
    assert data["dependencies"][0]["pinned_version"] == "1.0.0"


def test_main_lists_vulnerability_details_alongside_the_table(
    tmp_path,
    httpx_mock,
    capsys,
):
    path = _write(tmp_path, "foo==1.0.0\n")

    _mock_pypi(
        httpx_mock,
        "foo",
        {"releases": {"1.0.0": [{"yanked": False, "requires_python": None}]}},
        pinned_version="1.0.0",
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": [{"id": "GHSA-x"}]}]},
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/vulns/GHSA-x",
        json={"id": "GHSA-x", "summary": "bad"},
    )

    main([str(path), "--list-vulnerabilities", "--no-color"])

    output = capsys.readouterr().out
    assert "requirements-check" in output
    assert "Vulnerability details" in output
    assert "GHSA-x" in output


def test_main_writes_table_to_output_file(tmp_path, httpx_mock, capsys):
    path = _write(tmp_path, "foo==1.0.0\n")
    out_file = tmp_path / "report.txt"

    _mock_pypi(
        httpx_mock,
        "foo",
        {"releases": {"1.0.0": [{"yanked": False, "requires_python": None}]}},
        pinned_version="1.0.0",
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": []}]},
    )

    main([str(path), "-o", str(out_file)])

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "foo" in out_file.read_text()


def test_main_exits_with_usage_error_when_extra_used_without_pyproject_toml(
    tmp_path,
    capsys,
):
    path = _write(tmp_path, "foo==1.0.0\n")

    with pytest.raises(SystemExit) as exc_info:
        main([str(path), "--extra", "docs"])

    assert exc_info.value.code == EXIT_USAGE_ERROR
    assert "--extra" in capsys.readouterr().err


def test_main_exits_with_usage_error_for_an_unknown_extra(tmp_path, capsys):
    path = tmp_path / "pyproject.toml"
    path.write_text(
        '[project]\nname = "example"\ndependencies = ["foo==1.0.0"]\n',
    )

    with pytest.raises(SystemExit) as exc_info:
        main([str(path), "--extra", "docs"])

    assert exc_info.value.code == EXIT_USAGE_ERROR
    assert "docs" in capsys.readouterr().err


def test_main_checks_a_named_extra_and_shows_the_source_column(
    tmp_path,
    httpx_mock,
    capsys,
):
    path = tmp_path / "pyproject.toml"
    path.write_text(
        '[project]\nname = "example"\ndependencies = ["foo==1.0.0"]\n\n'
        '[project.optional-dependencies]\ndocs = ["bar==2.0.0"]\n',
    )

    _mock_pypi(
        httpx_mock,
        "foo",
        {"releases": {"1.0.0": [{"yanked": False, "requires_python": None}]}},
        pinned_version="1.0.0",
    )
    _mock_pypi(
        httpx_mock,
        "bar",
        {"releases": {"2.0.0": [{"yanked": False, "requires_python": None}]}},
        pinned_version="2.0.0",
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": []}, {"vulns": []}]},
    )

    main([str(path), "--extra", "docs", "--no-color"])

    output = capsys.readouterr().out
    assert "Source" in output
    assert "docs" in output

    _mock_pypi(
        httpx_mock,
        "foo",
        {"releases": {"1.0.0": [{"yanked": False, "requires_python": None}]}},
        pinned_version="1.0.0",
    )
    _mock_pypi(
        httpx_mock,
        "bar",
        {"releases": {"2.0.0": [{"yanked": False, "requires_python": None}]}},
        pinned_version="2.0.0",
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": []}, {"vulns": []}]},
    )

    main([str(path), "--extra", "docs", "--json"])
    data = json.loads(capsys.readouterr().out)
    by_name = {dep["name"]: dep for dep in data["dependencies"]}
    assert sorted(by_name["foo"]["sources"]) == ["dependencies"]
    assert sorted(by_name["bar"]["sources"]) == ["docs"]


def test_main_exits_with_unchecked_status_for_an_unpinned_dependency(
    tmp_path,
    httpx_mock,
    capsys,
):
    path = _write(tmp_path, "foo\n")
    httpx_mock.add_response(
        url="https://pypi.org/pypi/foo/json",
        json={"releases": {"1.0.0": [{"yanked": False, "requires_python": None}]}},
    )

    with pytest.raises(SystemExit) as exc_info:
        main([str(path), "--fail-on-unchecked", "--json"])

    assert exc_info.value.code == EXIT_UNCHECKED_FOUND
    dependency = json.loads(capsys.readouterr().out)["dependencies"][0]
    assert dependency["unchecked_reason"] == "no pinned version"


def test_main_does_not_fail_on_unchecked_unless_asked(tmp_path, httpx_mock):
    path = _write(tmp_path, "foo\n")
    httpx_mock.add_response(
        url="https://pypi.org/pypi/foo/json",
        json={"releases": {"1.0.0": [{"yanked": False, "requires_python": None}]}},
    )

    main([str(path), "--no-color"])


def test_main_passes_fail_on_unchecked_when_everything_was_checked(
    tmp_path,
    httpx_mock,
):
    path = _write(tmp_path, "foo==1.0.0\n")
    _mock_pypi(
        httpx_mock,
        "foo",
        {"releases": {"1.0.0": [{"yanked": False, "requires_python": None}]}},
        pinned_version="1.0.0",
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": []}]},
    )

    main([str(path), "--fail-on-unchecked", "--no-color"])


def test_main_reports_a_vulnerability_before_unchecked_dependencies(
    tmp_path,
    httpx_mock,
):
    path = _write(tmp_path, "foo==1.0.0\nbar\n")
    _mock_pypi(
        httpx_mock,
        "foo",
        {"releases": {"1.0.0": [{"yanked": False, "requires_python": None}]}},
        pinned_version="1.0.0",
    )
    httpx_mock.add_response(
        url="https://pypi.org/pypi/bar/json",
        json={"releases": {"1.0.0": [{"yanked": False, "requires_python": None}]}},
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/querybatch",
        json={"results": [{"vulns": [{"id": "GHSA-x"}]}]},
    )
    httpx_mock.add_response(
        url="https://api.osv.dev/v1/vulns/GHSA-x",
        json={"id": "GHSA-x", "summary": "bad"},
    )

    with pytest.raises(SystemExit) as exc_info:
        main(
            [
                str(path),
                "--fail-on-vulnerability",
                "--fail-on-unchecked",
                "--no-color",
            ],
        )

    assert exc_info.value.code == EXIT_VULNERABILITY_FOUND


def test_main_rejects_fail_on_unchecked_without_a_security_check(
    tmp_path,
    capsys,
):
    path = _write(tmp_path, "foo==1.0.0\n")

    with pytest.raises(SystemExit) as exc_info:
        main([str(path), "--fail-on-unchecked", "--no-security"])

    assert exc_info.value.code == EXIT_USAGE_ERROR
    assert "--no-security" in capsys.readouterr().err


def _osv_archive(tmp_path, modified="2099-01-01T00:00:00Z", name="all.zip"):
    path = tmp_path / name
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(
            "PYSEC-1.json",
            json.dumps(
                {
                    "id": "PYSEC-1",
                    "modified": modified,
                    "summary": "a flaw",
                    "affected": [
                        {
                            "package": {"name": "foo", "ecosystem": "PyPI"},
                            "ranges": [
                                {
                                    "type": "ECOSYSTEM",
                                    "events": [{"introduced": "0"}, {"fixed": "2.0"}],
                                },
                            ],
                        },
                    ],
                },
            ),
        )
    return path


def test_main_offline_checks_against_the_database_without_any_request(
    tmp_path,
    httpx_mock,
    capsys,
):
    path = _write(tmp_path, "foo==1.0.0\n")
    archive = _osv_archive(tmp_path)

    with pytest.raises(SystemExit) as exc_info:
        main(
            [
                str(path),
                "--osv-db",
                str(archive),
                "--offline",
                "--json",
                "--fail-on-vulnerability",
            ],
        )

    assert exc_info.value.code == EXIT_VULNERABILITY_FOUND
    assert httpx_mock.get_requests() == []
    output = json.loads(capsys.readouterr().out)
    assert output["vulnerability_source"].startswith("local OSV database ")
    assert output["dependencies"][0]["vulnerabilities"][0]["id"] == "PYSEC-1"
    assert output["dependencies"][0]["update_level"] == "not_checked"


def test_main_table_names_the_vulnerability_source(tmp_path, capsys):
    path = _write(tmp_path, "foo==2.0.0\n")
    archive = _osv_archive(tmp_path)

    main([str(path), "--osv-db", str(archive), "--offline", "--no-color"])

    output = capsys.readouterr().out
    assert "Vulnerability data:" in output
    assert "offline" in output


def test_main_refuses_a_stale_database_unless_the_limit_is_lifted(tmp_path, capsys):
    path = _write(tmp_path, "foo==2.0.0\n")
    archive = _osv_archive(tmp_path, modified="2020-01-01T00:00:00Z")

    with pytest.raises(SystemExit) as exc_info:
        main([str(path), "--osv-db", str(archive), "--offline"])
    assert exc_info.value.code == EXIT_USAGE_ERROR
    assert "out of date" in capsys.readouterr().err

    main([str(path), "--osv-db", str(archive), "--offline", "--osv-db-max-age", "0"])


def test_main_reports_a_database_that_cannot_be_read(tmp_path, capsys):
    path = _write(tmp_path, "foo==1.0.0\n")

    with pytest.raises(SystemExit) as exc_info:
        main([str(path), "--osv-db", str(tmp_path / "missing.zip"), "--offline"])

    assert exc_info.value.code == EXIT_USAGE_ERROR
    assert "missing.zip not found" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        (["--offline"], "--offline needs --osv-db"),
        (["--osv-db-update"], "need --osv-db"),
        (["--osv-db-url", "https://x.example/a.zip"], "need --osv-db"),
        (["--osv-db", "DB", "--no-security"], "cannot be combined with --no-security"),
        (
            ["--osv-db", "DB", "--osv-db-url", "https://x.example/a.zip"],
            "only applies together",
        ),
        (
            ["--osv-db", "DB", "--offline", "--osv-db-update"],
            "cannot be combined with --osv-db-update",
        ),
        (["--osv-db", "DIR", "--osv-db-update"], "not a directory"),
        (["--osv-db", "DB", "--osv-db-max-age", "-1"], "cannot be negative"),
    ],
)
def test_main_rejects_inconsistent_database_options(
    tmp_path, capsys, arguments, message
):
    path = _write(tmp_path, "foo==1.0.0\n")
    arguments = [
        str(_osv_archive(tmp_path)) if a == "DB" else str(tmp_path) if a == "DIR" else a
        for a in arguments
    ]

    with pytest.raises(SystemExit) as exc_info:
        main([str(path), *arguments])

    assert exc_info.value.code == EXIT_USAGE_ERROR
    assert message in capsys.readouterr().err


def test_main_updates_the_database_before_checking(tmp_path, httpx_mock, capsys):
    path = _write(tmp_path, "foo==1.0.0\n")
    source = _osv_archive(tmp_path, name="source.zip")
    target = tmp_path / "all.zip"
    httpx_mock.add_response(
        url="https://mirror.example/osv/all.zip",
        content=source.read_bytes(),
    )
    _mock_pypi(
        httpx_mock,
        "foo",
        {"releases": {"1.0.0": [{"yanked": False, "requires_python": None}]}},
        pinned_version="1.0.0",
    )

    with pytest.raises(SystemExit) as exc_info:
        main(
            [
                str(path),
                "--osv-db",
                str(target),
                "--osv-db-update",
                "--osv-db-url",
                "https://mirror.example/osv/all.zip",
                "--fail-on-vulnerability",
                "--no-color",
            ],
        )

    assert exc_info.value.code == EXIT_VULNERABILITY_FOUND
    assert f"Updated {target}" in capsys.readouterr().err
    assert target.exists()


def test_main_reports_an_already_current_database(tmp_path, httpx_mock, capsys):
    path = _write(tmp_path, "foo==2.0.0\n")
    target = _osv_archive(tmp_path)
    (tmp_path / "all.zip.meta").write_text(json.dumps({"etag": '"abc"'}))
    httpx_mock.add_response(
        url="https://storage.googleapis.com/osv-vulnerabilities/PyPI/all.zip",
        status_code=304,
    )
    _mock_pypi(
        httpx_mock,
        "foo",
        {"releases": {"2.0.0": [{"yanked": False, "requires_python": None}]}},
        pinned_version="2.0.0",
    )

    main([str(path), "--osv-db", str(target), "--osv-db-update", "--no-color"])

    assert "Already current:" in capsys.readouterr().err


def test_main_keeps_the_existing_database_when_the_update_fails(
    tmp_path,
    httpx_mock,
    capsys,
):
    path = _write(tmp_path, "foo==2.0.0\n")
    target = _osv_archive(tmp_path)
    httpx_mock.add_response(
        url="https://storage.googleapis.com/osv-vulnerabilities/PyPI/all.zip",
        status_code=503,
    )
    _mock_pypi(
        httpx_mock,
        "foo",
        {"releases": {"2.0.0": [{"yanked": False, "requires_python": None}]}},
        pinned_version="2.0.0",
    )

    main([str(path), "--osv-db", str(target), "--osv-db-update", "--no-color"])

    assert "warning: download of" in capsys.readouterr().err


def test_main_fails_when_the_first_download_of_the_database_fails(
    tmp_path,
    httpx_mock,
    capsys,
):
    path = _write(tmp_path, "foo==2.0.0\n")
    httpx_mock.add_response(
        url="https://storage.googleapis.com/osv-vulnerabilities/PyPI/all.zip",
        status_code=503,
    )

    with pytest.raises(SystemExit) as exc_info:
        main([str(path), "--osv-db", str(tmp_path / "new.zip"), "--osv-db-update"])

    assert exc_info.value.code == EXIT_USAGE_ERROR
    assert "error: download of" in capsys.readouterr().err
