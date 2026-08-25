"""Unit tests for requirements_check.parser."""

import json

import pytest
from packaging.requirements import Requirement

from requirements_check.models import UpdateLevel
from requirements_check.parser import (
    DynamicDependenciesError,
    RequirementsFileError,
    UnknownExtraError,
    is_cyclonedx_sbom,
    is_pylock_toml,
    is_pyproject_toml,
    parse_constraints,
    parse_cyclonedx_sbom,
    parse_dependencies,
    parse_pylock_toml,
    parse_pyproject_extra,
    parse_pyproject_toml,
    parse_requirements,
)


def _write(tmp_path, content):
    path = tmp_path / "requirements.txt"
    path.write_text(content)
    return path


def test_pinned_requirement(tmp_path):
    path = _write(tmp_path, "requests==2.31.0\n")
    deps = parse_requirements(path)
    assert len(deps) == 1
    assert deps[0].name == "requests"
    assert deps[0].pinned_version == "2.31.0"
    assert deps[0].update_level == UpdateLevel.NONE


def test_blank_lines_and_comments_are_skipped(tmp_path):
    path = _write(
        tmp_path,
        "\n# full line comment\nrequests==2.31.0  # inline comment\n\n",
    )
    deps = parse_requirements(path)
    assert len(deps) == 1
    assert deps[0].name == "requests"
    assert deps[0].pinned_version == "2.31.0"


def test_option_lines_are_skipped(tmp_path):
    path = _write(
        tmp_path,
        "-r other.txt\n--index-url https://example.com/simple\n-e .\nrequests==2.31.0\n",
    )
    deps = parse_requirements(path)
    assert len(deps) == 1
    assert deps[0].name == "requests"


def test_extras_are_stripped_from_name(tmp_path):
    path = _write(tmp_path, "requests[security]==2.31.0\n")
    deps = parse_requirements(path)
    assert deps[0].name == "requests"
    assert deps[0].pinned_version == "2.31.0"


def test_unpinned_requirement_has_no_pinned_version(tmp_path):
    path = _write(tmp_path, "numpy>=1.20\n")
    deps = parse_requirements(path)
    assert deps[0].name == "numpy"
    assert deps[0].pinned_version is None


def test_bare_requirement_without_specifier(tmp_path):
    path = _write(tmp_path, "click\n")
    deps = parse_requirements(path)
    assert deps[0].name == "click"
    assert deps[0].pinned_version is None


def test_direct_url_requirement_is_unsupported(tmp_path):
    path = _write(tmp_path, "foo @ https://example.com/foo-1.0.0-py3-none-any.whl\n")
    deps = parse_requirements(path)
    assert deps[0].update_level == UpdateLevel.UNSUPPORTED


def test_vcs_requirement_is_unsupported(tmp_path):
    path = _write(tmp_path, "git+https://github.com/example/foo.git#egg=foo\n")
    deps = parse_requirements(path)
    assert deps[0].update_level == UpdateLevel.UNSUPPORTED


def test_parse_constraints_captures_version_ranges(tmp_path):
    path = tmp_path / "requirements.in"
    path.write_text("flask<3.0,>=2.0\nrequests\n# comment\nclick~=8.0\n")

    constraints = parse_constraints(path)

    assert str(constraints["flask"]) == "<3.0,>=2.0" or ">=2.0" in str(
        constraints["flask"],
    )
    assert "requests" not in constraints  # unconstrained, no specifier
    assert "click" in constraints


def test_parse_constraints_raises_on_an_illegitimate_line(tmp_path):
    # Constraints files follow the same requirements-file grammar as any
    # other requirements.txt (pip's own docs: their "syntax and contents is
    # a subset of Requirements Files") -- genuinely unparseable content is
    # a hard error here too, not silently dropped.
    path = tmp_path / "requirements.in"
    path.write_text("not a valid requirement !!!\nbar<2.0\n")

    with pytest.raises(RequirementsFileError) as exc_info:
        parse_constraints(path)

    assert "not a valid requirement !!!" in str(exc_info.value)


def test_parse_constraints_skips_urls_and_options(tmp_path):
    path = tmp_path / "requirements.in"
    path.write_text("-r base.in\nfoo @ https://example.com/foo.whl\nbar<2.0\n")

    constraints = parse_constraints(path)

    assert "foo" not in constraints
    assert "bar" in constraints


def test_parse_constraints_skips_a_bare_archive_url_without_a_name(tmp_path):
    # A bare (non-wheel) archive URL is legitimate requirements-file syntax
    # (parse_requirements() accepts it, unsupported/no pinned version) but
    # isn't a valid PEP 508 string on its own -- _constraints_from_requirement_strings()
    # re-parses every candidate string and must tolerate that failure too.
    path = tmp_path / "requirements.in"
    path.write_text("https://example.com/archives/foo-1.0.0.tar.gz\nbar<2.0\n")

    constraints = parse_constraints(path)

    assert "foo" not in constraints
    assert "bar" in constraints


def test_line_numbers_are_tracked(tmp_path):
    path = _write(
        tmp_path,
        "# comment\n\nfoo==1.0.0\nbar>=2.0\ngit+https://example.com/baz.git#egg=baz\n",
    )
    deps = parse_requirements(path)

    by_name = {dep.name: dep for dep in deps}
    assert by_name["foo"].line_number == 3
    assert by_name["bar"].line_number == 4
    assert deps[2].line_number == 5  # the unsupported VCS line


def test_parse_requirements_raises_on_content_that_is_not_a_requirements_file(
    tmp_path,
):
    # Prose, not a single line of which is a requirement, option, or archive
    # reference -- e.g. a wrong file passed to FILE by mistake.
    path = _write(
        tmp_path,
        "# Notes\n\nThis is not a requirements file at all.\nJust prose.\n",
    )
    with pytest.raises(RequirementsFileError) as exc_info:
        parse_requirements(path)

    message = str(exc_info.value)
    assert str(path) in message
    assert ":3:" in message
    assert "This is not a requirements file at all." in message


def test_parse_requirements_raises_on_an_unrecognized_option_flag(tmp_path):
    path = _write(tmp_path, "--totally-made-up-option value\nrequests==2.31.0\n")

    with pytest.raises(RequirementsFileError) as exc_info:
        parse_requirements(path)

    assert "--totally-made-up-option value" in str(exc_info.value)


def test_parse_requirements_accepts_every_documented_global_option(tmp_path):
    # Every option pip's own requirements-file-format docs list, plus the
    # doc's own --find-links example (used twice, each on its own line).
    path = _write(
        tmp_path,
        "\n".join(
            [
                "-i https://example.com/simple",
                "--index-url https://example.com/simple",
                "--extra-index-url https://example.com/extra",
                "--no-index",
                "-c constraints.txt",
                "--constraint constraints.txt",
                "-r other-requirements.txt",
                "--requirement other-requirements.txt",
                "-e .",
                "--editable .",
                "-f /my/local/archives",
                "--find-links /my/local/archives",
                "--find-links http://some.archives.com/archives",
                "--no-binary :all:",
                "--only-binary :all:",
                "--prefer-binary",
                "--require-hashes",
                "--no-require-hashes",
                "--pre",
                "--all-releases",
                "--only-final",
                "--trusted-host example.com",
                "--use-feature fast-deps",
                "requests==2.31.0",
                "",
            ],
        ),
    )

    deps = parse_requirements(path)

    assert len(deps) == 1
    assert deps[0].name == "requests"


def test_parse_requirements_extracts_name_and_version_from_a_local_wheel_path(
    tmp_path,
):
    # pip's own doc example verbatim.
    path = _write(tmp_path, "./downloads/numpy-1.9.2-cp34-none-win32.whl\n")

    deps = parse_requirements(path)

    assert len(deps) == 1
    assert deps[0].name == "numpy"
    assert deps[0].pinned_version == "1.9.2"
    assert deps[0].update_level == UpdateLevel.NONE


def test_parse_requirements_extracts_name_and_version_from_a_wheel_url(tmp_path):
    # pip's own doc example verbatim.
    path = _write(
        tmp_path,
        "http://wxpython.org/Phoenix/snapshot-builds/"
        "wxPython_Phoenix-3.0.3.dev1820+49a8884-cp34-none-win_amd64.whl\n",
    )

    deps = parse_requirements(path)

    assert len(deps) == 1
    assert deps[0].name == "wxpython-phoenix"
    assert deps[0].pinned_version == "3.0.3.dev1820+49a8884"


def test_parse_requirements_flags_a_non_wheel_archive_url_as_unsupported(tmp_path):
    path = _write(tmp_path, "https://example.com/archives/foo-1.0.0.tar.gz\n")

    deps = parse_requirements(path)

    assert len(deps) == 1
    assert deps[0].pinned_version is None
    assert deps[0].update_level == UpdateLevel.UNSUPPORTED
    assert "not version-checkable" in deps[0].error


def test_parse_requirements_flags_a_malformed_wheel_filename_as_unsupported(
    tmp_path,
):
    # Ends in .whl but doesn't follow the PEP 427/600 filename convention
    # (missing python/abi/platform tags) -- parse_wheel_filename() itself
    # rejects it, falls back to the generic unsupported/no-version case.
    path = _write(tmp_path, "./downloads/not-a-valid-wheel.whl\n")

    deps = parse_requirements(path)

    assert len(deps) == 1
    assert deps[0].pinned_version is None
    assert deps[0].update_level == UpdateLevel.UNSUPPORTED


def test_parse_requirements_flags_a_bare_vcs_url_as_unsupported(tmp_path):
    # A pip-specific VCS URL, valid per pip's own grammar but not a PEP 508
    # requirement string on its own -- unlike `name @ git+https://...`.
    path = _write(tmp_path, "git+https://github.com/example/foo.git#egg=foo\n")

    deps = parse_requirements(path)

    assert len(deps) == 1
    assert deps[0].update_level == UpdateLevel.UNSUPPORTED
    assert "not version-checkable" in deps[0].error


def test_parse_requirements_tolerates_an_environment_variable_in_an_option_value(
    tmp_path,
):
    path = _write(tmp_path, "--index-url ${PRIVATE_INDEX_URL}\nrequests==2.31.0\n")

    deps = parse_requirements(path)

    assert len(deps) == 1
    assert deps[0].name == "requests"


def test_hash_pinned_requirement_with_continuation_line_is_parsed(tmp_path):
    # The `pip-compile --generate-hashes` / `pip lock` hash-format: a
    # requirement followed by one or more indented `--hash=...`
    # continuation lines, joined onto the requirement with a backslash.
    path = _write(
        tmp_path,
        "requests==2.31.0 \\\n"
        "    --hash=sha256:942c5a758f98d790eaed1a29cb6eefc7ffb0d1cf7af05c3d2791656dbd6ad1e1\n",
    )
    deps = parse_requirements(path)
    assert len(deps) == 1
    assert deps[0].name == "requests"
    assert deps[0].pinned_version == "2.31.0"
    assert deps[0].update_level == UpdateLevel.NONE


def test_hash_pinned_requirement_with_multiple_hashes_is_parsed(tmp_path):
    path = _write(
        tmp_path,
        "requests==2.31.0 \\\n"
        "    --hash=sha256:942c5a758f98d790eaed1a29cb6eefc7ffb0d1cf7af05c3d2791656dbd6ad1e1 \\\n"
        "    --hash=sha256:64299f4909223da747622c030b781c0d7f5d5b25d3fd0b7a7c1c6e2e5a11b6e\n",
    )
    deps = parse_requirements(path)
    assert len(deps) == 1
    assert deps[0].name == "requests"
    assert deps[0].pinned_version == "2.31.0"


def test_hash_pinned_file_with_multiple_requirements_and_line_numbers(tmp_path):
    path = _write(
        tmp_path,
        "#\n"
        "# autogenerated\n"
        "#\n"
        "foo==1.0.0 \\\n"
        "    --hash=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "bar==2.0.0 \\\n"
        "    --hash=sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n",
    )
    deps = parse_requirements(path)
    assert [dep.name for dep in deps] == ["foo", "bar"]
    assert [dep.pinned_version for dep in deps] == ["1.0.0", "2.0.0"]
    # each logical entry is reported at the line where it *starts*, not
    # where its continuation line(s) land
    assert deps[0].line_number == 4
    assert deps[1].line_number == 6


def test_hash_pinned_requirement_raw_line_is_reparseable(tmp_path):
    # raw_line is re-parsed elsewhere (e.g. analyzer._dependency_specifier
    # when merging a pyproject.toml's dynamic extras) -- it must be a plain,
    # valid PEP 508 string, not the original multi-line/--hash-suffixed text.
    path = _write(
        tmp_path,
        "requests==2.31.0 \\\n"
        "    --hash=sha256:942c5a758f98d790eaed1a29cb6eefc7ffb0d1cf7af05c3d2791656dbd6ad1e1\n",
    )
    deps = parse_requirements(path)
    assert Requirement(deps[0].raw_line).specifier is not None


def test_parse_constraints_from_a_hash_pinned_file(tmp_path):
    # `--constraints` (or a hatch-requirements-txt-hook dynamic extra) may
    # point at a hash-pinned requirements.txt, not just a loose `.in` file.
    path = tmp_path / "requirements.txt"
    path.write_text(
        "bar==2.0.0 \\\n"
        "    --hash=sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n",
    )
    constraints = parse_constraints(path)
    assert "bar" in constraints
    assert "2.0.0" in str(constraints["bar"])


def _write_sbom(tmp_path, components):
    path = tmp_path / "sbom.json"
    path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": components,
            },
        ),
    )
    return path


def test_is_cyclonedx_sbom_detects_valid_sbom(tmp_path):
    path = _write_sbom(tmp_path, [])
    assert is_cyclonedx_sbom(path) is True


def test_is_cyclonedx_sbom_rejects_plain_requirements_txt(tmp_path):
    path = _write(tmp_path, "foo==1.0.0\n")
    assert is_cyclonedx_sbom(path) is False


def test_parse_cyclonedx_sbom_extracts_pypi_components(tmp_path):
    path = _write_sbom(
        tmp_path,
        [
            {
                "type": "library",
                "purl": "pkg:pypi/foo@1.0.0",
                "name": "foo",
                "version": "1.0.0",
            },
            {
                "type": "library",
                "purl": "pkg:npm/not-python@2.0.0",
                "name": "not-python",
                "version": "2.0.0",
            },
            {
                "type": "library",
                "purl": "pkg:pypi/bar@2.5.0",
                "name": "bar",
                "version": "2.5.0",
            },
        ],
    )

    deps = parse_cyclonedx_sbom(path)

    assert {dep.name for dep in deps} == {"foo", "bar"}
    foo = next(dep for dep in deps if dep.name == "foo")
    assert foo.pinned_version == "1.0.0"
    assert foo.line_number is None


def test_parse_cyclonedx_sbom_skips_components_missing_name_or_version(tmp_path):
    path = _write_sbom(
        tmp_path,
        [
            {"type": "library", "purl": "pkg:pypi/foo@1.0.0", "version": "1.0.0"},
            {"type": "library", "purl": "pkg:pypi/bar@2.0.0", "name": "bar"},
            {
                "type": "library",
                "purl": "pkg:pypi/baz@3.0.0",
                "name": "baz",
                "version": "3.0.0",
            },
        ],
    )

    deps = parse_cyclonedx_sbom(path)

    assert {dep.name for dep in deps} == {"baz"}


def test_parse_dependencies_auto_detects_sbom_vs_requirements(tmp_path):
    sbom_path = _write_sbom(
        tmp_path,
        [
            {
                "type": "library",
                "purl": "pkg:pypi/foo@1.0.0",
                "name": "foo",
                "version": "1.0.0",
            }
        ],
    )
    txt_path = _write(tmp_path, "bar==2.0.0\n")

    assert [dep.name for dep in parse_dependencies(sbom_path)] == ["foo"]
    assert [dep.name for dep in parse_dependencies(txt_path)] == ["bar"]


def _write_pylock(tmp_path, content):
    path = tmp_path / "pylock.toml"
    path.write_text(content)
    return path


def test_is_pylock_toml_detects_a_valid_pylock(tmp_path):
    path = _write_pylock(
        tmp_path,
        """
        lock-version = "1.0"
        created-by = "pip"

        [[packages]]
        name = "foo"
        version = "1.0.0"
        """,
    )
    assert is_pylock_toml(path) is True


def test_is_pylock_toml_rejects_a_pyproject_toml(tmp_path):
    path = tmp_path / "pyproject.toml"
    path.write_text(
        """
        [project]
        name = "example"
        dependencies = []
        """,
    )
    assert is_pylock_toml(path) is False


def test_is_pylock_toml_rejects_a_plain_requirements_txt(tmp_path):
    path = _write(tmp_path, "foo==1.0.0\n")
    assert is_pylock_toml(path) is False


def test_is_pylock_toml_rejects_malformed_toml(tmp_path):
    path = tmp_path / "broken.toml"
    path.write_text("this is not [valid toml")
    assert is_pylock_toml(path) is False


def test_is_pylock_toml_rejects_a_missing_file(tmp_path):
    assert is_pylock_toml(tmp_path / "does-not-exist.toml") is False


def test_is_pylock_toml_rejects_binary_content(tmp_path):
    path = tmp_path / "not-text.bin"
    path.write_bytes(b"\x89PNG\x0d\x0a\x1a\x0a\x00\x01\x02\xff\xfe")
    assert is_pylock_toml(path) is False


def test_parse_pylock_toml_extracts_pinned_packages(tmp_path):
    path = _write_pylock(
        tmp_path,
        """
        lock-version = "1.0"
        created-by = "pip"

        [[packages]]
        name = "requests"
        version = "2.31.0"

        [[packages.wheels]]
        name = "requests-2.31.0-py3-none-any.whl"

        [packages.wheels.hashes]
        sha256 = "942c5a758f98d790eaed1a29cb6eefc7ffb0d1cf7af05c3d2791656dbd6ad1e1"
        """,
    )
    deps = parse_pylock_toml(path)
    assert len(deps) == 1
    assert deps[0].name == "requests"
    assert deps[0].pinned_version == "2.31.0"
    assert deps[0].update_level == UpdateLevel.NONE
    assert deps[0].raw_line == "requests==2.31.0"


def test_parse_pylock_toml_handles_multiple_packages(tmp_path):
    path = _write_pylock(
        tmp_path,
        """
        lock-version = "1.0"
        created-by = "pip"

        [[packages]]
        name = "foo"
        version = "1.0.0"

        [[packages]]
        name = "bar"
        version = "2.0.0"
        """,
    )
    deps = parse_pylock_toml(path)
    assert [dep.name for dep in deps] == ["foo", "bar"]
    assert [dep.pinned_version for dep in deps] == ["1.0.0", "2.0.0"]


def test_parse_pylock_toml_skips_packages_without_a_name(tmp_path):
    path = _write_pylock(
        tmp_path,
        """
        lock-version = "1.0"
        created-by = "pip"

        [[packages]]
        version = "1.0.0"
        """,
    )
    assert parse_pylock_toml(path) == []


def test_parse_pylock_toml_flags_vcs_source_as_unsupported(tmp_path):
    path = _write_pylock(
        tmp_path,
        """
        lock-version = "1.0"
        created-by = "pip"

        [[packages]]
        name = "mytool"

        [packages.vcs]
        type = "git"
        url = "https://github.com/example/mytool.git"
        commit-id = "abcdef1234567890abcdef1234567890abcdef12"
        """,
    )
    deps = parse_pylock_toml(path)
    assert len(deps) == 1
    assert deps[0].name == "mytool"
    assert deps[0].pinned_version is None
    assert deps[0].update_level == UpdateLevel.UNSUPPORTED
    assert "VCS" in deps[0].error
    assert deps[0].raw_line == "mytool @ https://github.com/example/mytool.git"


def test_parse_pylock_toml_flags_vcs_source_without_url_using_path(tmp_path):
    path = _write_pylock(
        tmp_path,
        """
        lock-version = "1.0"
        created-by = "pip"

        [[packages]]
        name = "mytool"

        [packages.vcs]
        type = "git"
        path = "../mytool-checkout"
        commit-id = "abcdef1234567890abcdef1234567890abcdef12"
        """,
    )
    deps = parse_pylock_toml(path)
    assert deps[0].raw_line == "mytool @ ../mytool-checkout"


def test_parse_pylock_toml_flags_local_directory_source_as_unsupported(tmp_path):
    path = _write_pylock(
        tmp_path,
        """
        lock-version = "1.0"
        created-by = "pip"

        [[packages]]
        name = "localpkg"

        [packages.directory]
        path = "../localpkg"
        """,
    )
    deps = parse_pylock_toml(path)
    assert len(deps) == 1
    assert deps[0].update_level == UpdateLevel.UNSUPPORTED
    assert "local directory" in deps[0].error
    assert deps[0].raw_line == "localpkg @ ../localpkg"


def test_parse_pylock_toml_flags_archive_source_without_version_as_unsupported(
    tmp_path,
):
    path = _write_pylock(
        tmp_path,
        """
        lock-version = "1.0"
        created-by = "pip"

        [[packages]]
        name = "archived"

        [packages.archive]
        url = "https://example.com/archived.tar.gz"
        """,
    )
    deps = parse_pylock_toml(path)
    assert deps[0].update_level == UpdateLevel.UNSUPPORTED
    assert "archive" in deps[0].error
    assert deps[0].raw_line == "archived @ https://example.com/archived.tar.gz"


def test_parse_pylock_toml_handles_a_version_less_package_without_a_known_source(
    tmp_path,
):
    path = _write_pylock(
        tmp_path,
        """
        lock-version = "1.0"
        created-by = "pip"

        [[packages]]
        name = "mystery"
        """,
    )
    deps = parse_pylock_toml(path)
    assert len(deps) == 1
    assert deps[0].name == "mystery"
    assert deps[0].pinned_version is None
    assert deps[0].update_level == UpdateLevel.UNSUPPORTED
    assert deps[0].raw_line == "mystery"


def test_parse_dependencies_auto_detects_pylock_toml(tmp_path):
    pylock_path = _write_pylock(
        tmp_path,
        """
        lock-version = "1.0"
        created-by = "pip"

        [[packages]]
        name = "foo"
        version = "1.0.0"
        """,
    )
    txt_path = _write(tmp_path, "bar==2.0.0\n")

    assert [dep.name for dep in parse_dependencies(pylock_path)] == ["foo"]
    assert [dep.name for dep in parse_dependencies(txt_path)] == ["bar"]


def _write_pyproject(tmp_path, content):
    path = tmp_path / "pyproject.toml"
    path.write_text(content)
    return path


def test_is_pyproject_toml_detects_a_project_table(tmp_path):
    path = _write_pyproject(tmp_path, '[project]\nname = "example"\n')
    assert is_pyproject_toml(path) is True


def test_is_pyproject_toml_rejects_a_plain_requirements_txt(tmp_path):
    path = _write(tmp_path, "foo==1.0.0\n")
    assert is_pyproject_toml(path) is False


def test_is_pyproject_toml_rejects_toml_without_a_project_table(tmp_path):
    path = _write_pyproject(tmp_path, '[build-system]\nrequires = ["hatchling"]\n')
    assert is_pyproject_toml(path) is False


def test_is_pyproject_toml_rejects_malformed_toml(tmp_path):
    path = _write_pyproject(tmp_path, "not valid [[[ toml")
    assert is_pyproject_toml(path) is False


def test_is_pyproject_toml_rejects_binary_content(tmp_path):
    path = tmp_path / "not-text.bin"
    path.write_bytes(b"\x89PNG\x0d\x0a\x1a\x0a\x00\x01\x02\xff\xfe")
    assert is_pyproject_toml(path) is False


def test_is_pyproject_toml_rejects_a_missing_file(tmp_path):
    assert is_pyproject_toml(tmp_path / "does-not-exist.toml") is False


def test_parse_pyproject_toml_extracts_direct_dependencies(tmp_path):
    path = _write_pyproject(
        tmp_path,
        """
        [project]
        name = "example"
        dependencies = ["httpx>=0.25", "packaging==24.0"]
        """,
    )

    deps = parse_pyproject_toml(path)

    by_name = {dep.name: dep for dep in deps}
    assert by_name["httpx"].pinned_version is None
    assert by_name["httpx"].update_level == UpdateLevel.NONE
    assert by_name["packaging"].pinned_version == "24.0"
    assert all(dep.line_number is None for dep in deps)


def test_parse_pyproject_toml_returns_empty_list_when_no_dependencies_declared(
    tmp_path,
):
    path = _write_pyproject(tmp_path, '[project]\nname = "example"\n')
    assert parse_pyproject_toml(path) == []


def test_parse_pyproject_toml_flags_unparsable_entries_as_unsupported(tmp_path):
    path = _write_pyproject(
        tmp_path,
        """
        [project]
        name = "example"
        dependencies = ["not a valid requirement !!!"]
        """,
    )

    deps = parse_pyproject_toml(path)

    assert deps[0].update_level == UpdateLevel.UNSUPPORTED


def test_parse_pyproject_toml_raises_when_dependencies_are_dynamic_and_unresolvable(
    tmp_path,
):
    path = _write_pyproject(
        tmp_path,
        """
        [project]
        name = "example"
        dynamic = ["dependencies"]
        """,
    )

    with pytest.raises(DynamicDependenciesError):
        parse_pyproject_toml(path)


def test_parse_pyproject_toml_resolves_dynamic_dependencies_via_hatch_requirements_txt_hook(
    tmp_path,
):
    (tmp_path / "reqs.txt").write_text("foo>=1.0\nbar==2.0.0\n")
    path = _write_pyproject(
        tmp_path,
        """
        [project]
        name = "example"
        dynamic = ["dependencies"]

        [tool.hatch.metadata.hooks.requirements_txt]
        files = ["reqs.txt"]
        """,
    )

    deps = parse_pyproject_toml(path)

    by_name = {dep.name: dep for dep in deps}
    assert by_name["foo"].pinned_version is None
    assert by_name["bar"].pinned_version == "2.0.0"


def test_parse_pyproject_toml_raises_on_a_dynamic_file_that_is_not_a_requirements_file(
    tmp_path,
):
    # A hatch-requirements-txt-hook file gets the same strict treatment as
    # FILE itself -- it *is* the primary dependency list, just referenced
    # indirectly. Regression test: this previously came back as a full
    # table of `unsupported` rows instead of raising.
    (tmp_path / "reqs.txt").write_text("This is not a requirements file at all.\n")
    path = _write_pyproject(
        tmp_path,
        """
        [project]
        name = "example"
        dynamic = ["dependencies"]

        [tool.hatch.metadata.hooks.requirements_txt]
        files = ["reqs.txt"]
        """,
    )

    with pytest.raises(RequirementsFileError) as exc_info:
        parse_pyproject_toml(path)

    assert "This is not a requirements file at all." in str(exc_info.value)


def test_parse_pyproject_toml_raises_when_dynamic_and_no_hook_files_configured(
    tmp_path,
):
    path = _write_pyproject(
        tmp_path,
        """
        [project]
        name = "example"
        dynamic = ["dependencies"]

        [tool.hatch.metadata.hooks.requirements_txt]
        """,
    )

    with pytest.raises(DynamicDependenciesError):
        parse_pyproject_toml(path)


def test_parse_dependencies_auto_detects_pyproject_toml(tmp_path):
    path = _write_pyproject(
        tmp_path,
        """
        [project]
        name = "example"
        dependencies = ["httpx>=0.25"]
        """,
    )

    assert [dep.name for dep in parse_dependencies(path)] == ["httpx"]


def test_parse_constraints_extracts_ranges_from_pyproject_toml(tmp_path):
    path = _write_pyproject(
        tmp_path,
        """
        [project]
        name = "example"
        dependencies = ["flask<3.0,>=2.0", "requests"]
        """,
    )

    constraints = parse_constraints(path)

    assert "flask" in constraints
    assert "requests" not in constraints  # unconstrained, no specifier


def test_parse_constraints_propagates_dynamic_dependencies_error(tmp_path):
    path = _write_pyproject(
        tmp_path,
        """
        [project]
        name = "example"
        dynamic = ["dependencies"]
        """,
    )

    with pytest.raises(DynamicDependenciesError):
        parse_constraints(path)


def test_parse_pyproject_extra_extracts_a_static_extra(tmp_path):
    path = _write_pyproject(
        tmp_path,
        """
        [project]
        name = "example"
        dependencies = ["httpx>=0.25"]

        [project.optional-dependencies]
        docs = ["sphinx>=7.0", "sphinx-copybutton"]
        """,
    )

    deps = parse_pyproject_extra(path, "docs")

    assert {dep.name for dep in deps} == {"sphinx", "sphinx-copybutton"}


def test_parse_pyproject_extra_raises_for_an_unknown_static_extra(tmp_path):
    path = _write_pyproject(
        tmp_path,
        """
        [project]
        name = "example"
        dependencies = ["httpx>=0.25"]

        [project.optional-dependencies]
        docs = ["sphinx>=7.0"]
        """,
    )

    with pytest.raises(UnknownExtraError):
        parse_pyproject_extra(path, "test")


def test_parse_pyproject_extra_resolves_via_hatch_requirements_txt_hook(tmp_path):
    (tmp_path / "doc-requirements.txt").write_text("sphinx>=7.0\n")
    path = _write_pyproject(
        tmp_path,
        """
        [project]
        name = "example"
        dynamic = ["dependencies", "optional-dependencies"]

        [tool.hatch.metadata.hooks.requirements_txt]
        files = ["reqs.txt"]

        [tool.hatch.metadata.hooks.requirements_txt.optional-dependencies]
        docs = ["doc-requirements.txt"]
        """,
    )
    (tmp_path / "reqs.txt").write_text("httpx>=0.25\n")

    deps = parse_pyproject_extra(path, "docs")

    assert [dep.name for dep in deps] == ["sphinx"]


def test_parse_pyproject_extra_raises_for_an_unknown_dynamic_extra(tmp_path):
    (tmp_path / "reqs.txt").write_text("httpx>=0.25\n")
    path = _write_pyproject(
        tmp_path,
        """
        [project]
        name = "example"
        dynamic = ["dependencies", "optional-dependencies"]

        [tool.hatch.metadata.hooks.requirements_txt]
        files = ["reqs.txt"]
        """,
    )

    with pytest.raises(UnknownExtraError):
        parse_pyproject_extra(path, "docs")
