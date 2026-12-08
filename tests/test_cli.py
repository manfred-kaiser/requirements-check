"""Unit tests for requirements_check.cli."""

import json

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
