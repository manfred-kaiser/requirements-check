# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).


## [Unreleased]

### Added

- Python 3.15 is tested in CI and listed as supported.
- **`--fail-on-unchecked`** (and the `fail-on-unchecked` action input) exits with
  status 3 when a dependency could not be checked for vulnerabilities, so a CI
  gate no longer turns green on a check that did not happen. It cannot be
  combined with `--no-security`.
- **`unchecked_reason`** in the JSON output, and `not checked (<reason>)` in
  the table, say why a dependency's vulnerability status is unknown: no pinned
  version, a pinned version the index has no release for, a package PyPI does
  not know, an OSV.dev request that failed, or an unsupported requirement.

- **Offline vulnerability check** with a downloaded OSV database:
  `--osv-db PATH` (the PyPI `all.zip` or a directory of records),
  `--osv-db-update` / `--osv-db-url` to download it (conditionally, replaced
  only by a valid archive, from OSV's bucket or a mirror such as an Artifactory
  generic remote repository), `--osv-db-max-age` (default 7 days, measured by
  the records' own `modified` dates) so a stale database is refused, and
  `--offline` for no network request at all. The report names its data source
  (`vulnerability_source`). See "Offline use" in the README.

### Fixed

- **CI lint passes with current ruff again**: the copyright-notice rule
  (`CPY001`) that newer ruff versions enable is ignored, since the copyright is
  stated in `LICENSE`.
- **The fix for a vulnerability is the end of the interval that contains the
  pinned version.** One OSV range can hold several `introduced`/`fixed` pairs
  (Django: 1.11, 2.2, 3.0 in one range); the last pair was used for every
  version, so a pin in an earlier interval had no fixed version.
- **Withdrawn advisories are no longer reported.** OSV.dev's query API still
  returns them.
- **A shared advisory gets the right fix for each dependency.** When two
  dependencies were affected by the same advisory, both got the fix computed
  for one of them.
- **A pinned version the index does not know is reported** (`not found`,
  `version X not found on PyPI`) instead of showing up as an ordinary row of
  dashes, which looked exactly like "checked, no vulnerabilities". Yanked and
  pre-release pins are known versions and are not flagged.
- **An OSV.dev request that fails no longer reads as "no vulnerabilities".** A
  failed batch request is reported per dependency, and an advisory whose detail
  record cannot be fetched stays in the result (summary `details unavailable`)
  instead of being dropped.

### Changed

- **`--constraints` is never auto-detected** from a sibling `.in` file or a
  neighboring `pyproject.toml` — it must be given explicitly, matching
  pip's own `-c`/`--constraint`. The one exception isn't a guess at a
  *different* file: `pyproject.toml` given directly as `FILE` is still
  automatically its own constraints source (its own declared ranges are
  already right there). Without `--constraints`, a `requirements.txt`
  simply gets no constraint cross-check, rather than silently picking up
  whatever `.in`/`pyproject.toml` happens to sit in the same directory —
  which could be unrelated to the file actually being checked.
- **`_requirement_lines_from_file()` (backing `--constraints` and a
  `hatch-requirements-txt`-hook dynamic `pyproject.toml` extra) now goes
  through the same strict `parse_requirements()` every other
  `requirements.txt` input does**, instead of its own separate, silently
  tolerant line reader. Concretely: a referenced file that isn't a
  legitimate requirements.txt now raises `RequirementsFileError` here too
  — previously, `requirements-check pyproject.toml --extra NAME` against a
  garbled `hatch-requirements-txt`-referenced file came back as a full
  table of `unsupported` rows with exit code 0, the exact same silent
  failure already fixed for `FILE` directly. A `--constraints`/`.in` file
  gets the identical treatment now too, matching pip's own documented
  constraints-file semantics (see above) rather than a separate, more
  lenient invented format.

### Added

- **`--index-url`, `--client-cert`, `--timeout`**: query a PyPI JSON API-
  compatible mirror instead of `pypi.org`, like pip's own `--index-url` —
  the target must still serve the *JSON* API (`/pypi/{name}/json`), not
  just the Simple Repository API `pip install` needs. Embedded
  `user:pass@` credentials in `--index-url` are sent as HTTP Basic Auth,
  but only on index requests — httpx parses userinfo out of a URL but
  doesn't send it as a header on its own, and it's requested explicitly
  here rather than client-wide, since the same client would otherwise leak
  it to the unrelated OSV.dev vulnerability check too. `--client-cert`
  (like pip's own: one PEM file with both key and certificate) is for a
  private index requiring mTLS; httpx only accepts `cert` at client-
  construction time (no per-request override, unlike `auth`/`timeout`), so
  the index now gets a dedicated `httpx.AsyncClient` instead of sharing
  one with OSV.dev — kept separate on principle even though a TLS client
  cert is only ever presented if the server actually requests one, so
  OSV.dev couldn't observe it regardless. `--timeout` (default: 10s)
  replaces the previously hardcoded per-request timeouts for both the
  index and OSV.dev. `Analyzer`'s network-related constructor keywords
  (`proxy`, `ca_bundle`, `index_url`, `client_cert`, `timeout`) are now
  bundled into a single `NetworkOptions` dataclass instead of five
  separate parameters, to keep growing without hitting an arguments-count
  lint ceiling.

- **`pylock.toml` support**: reads a [PEP 751](https://peps.python.org/pep-0751/)
  `pylock.toml` lock file as `FILE`, auto-detected by content (a string
  `lock-version` plus a `packages` array), no flag needed — same as the
  existing CycloneDX SBOM and `pyproject.toml` auto-detection. Each
  `[[packages]]` entry becomes one row, keyed on `packages.name`/
  `packages.version`. A package resolved from a VCS or local-directory
  source tree has no recorded version per the spec and is reported
  `unsupported`, the same treatment a plain `requirements.txt` gives a
  VCS/direct-URL requirement.

- **`requirements.txt` parsing now recognizes pip's full requirements-file
  grammar**, not just `name==version`: read through pip's own
  [Requirements File Format](https://pip.pypa.io/en/stable/reference/requirements-file-format/)
  docs to cover it properly. `parse_requirements()` now validates every
  global option (`-i`/`--index-url`, `-r`/`--requirement`,
  `-e`/`--editable`, `--find-links`, `--pre`, `--trusted-host`, ... — the
  full documented list, not just "starts with `-`") and recognizes a bare
  `<archive url/path>` per pip's grammar — a URL or local path with no
  `name @ ` prefix (pip's own doc example, `./downloads/numpy-1.9.2-cp34-
  none-win32.whl`), which isn't a valid PEP 508 string on its own and
  previously came back `unsupported (Could not parse requirement line)`. A
  `.whl` archive is now parsed for its exact name/version and checked like
  any other pinned dependency; any other archive (sdist, VCS checkout, bare
  directory) is `unsupported`, same as an unparseable `name @ url`.

### Fixed

- **A `requirements.txt` line that matches none of the above — not a
  comment, a recognized option, a parseable requirement, or an archive
  reference — now raises `RequirementsFileError` immediately**, naming the
  file, line number, and the exact content that didn't fit, instead of
  being silently reinterpreted and coming back as a full table of
  `unsupported` rows with exit code 0. A file that isn't a requirements.txt
  at all (wrong file passed by mistake, a corrupted/truncated one, ...) now
  fails loudly and immediately instead of looking like a clean, if
  pointless, run.
- `is_pyproject_toml()` raised an unhandled `UnicodeDecodeError` (instead of
  returning `False`) on a file that isn't valid UTF-8 — e.g. a binary file
  passed to `FILE` by mistake — surfacing as a raw Python traceback instead
  of a clean CLI error. `main()` now catches it and prints
  `error: FILE is not valid UTF-8 text`. Found while verifying the new
  `pylock.toml` detector's own error handling.
- Hash-pinned `requirements.txt` files (`pip-compile --generate-hashes`, or
  `pip lock`'s hash-format conversion) were silently unparseable: every
  package came back `unsupported (Could not parse requirement line)`, with
  no error surfaced beyond that per-row note. The parser read the file line
  by line and never joined a requirement's backslash-continued `--hash=...`
  line(s) back onto it, so neither half was a valid PEP 508 string on its
  own. `parse_requirements()` and `_requirement_lines_from_file()` (used for
  `--constraints` and for resolving a `hatch-requirements-txt`-hook dynamic
  extra) now join continuation lines into one logical line per requirement
  and strip the `--hash=...` option(s) before parsing.

## [0.1.0] - 2026-07-21

Initial release.

### Added

- **Update checks**: scans a `requirements.txt` file and reports, per pinned dependency, the best available patch/minor/major update, by querying the PyPI JSON API directly — no installed environment needed; the table blanks out a column when it repeats the value shown to its left, so a package with no separate minor release doesn't show the same version twice
- **Vulnerability checks**: cross-checks every pinned version against [OSV.dev](https://osv.dev), including the fix level needed (patch/minor/major/no known fix yet) and deduplication of advisories listed under multiple IDs (e.g. GHSA + PYSEC for the same issue); an unpinned dependency is explicitly reported as `not checked (no pinned version)` rather than a blank result, since OSV needs an exact version and an unchecked dependency isn't the same as a clean one
- **Coverage awareness**: warns when pinned packages declare dependencies not listed in the file (a sign it isn't fully resolved), and cross-checks against a loose `.in` source or a `pyproject.toml` (auto-detected) to flag when your own version constraints — not just PyPI availability — are capping an update
- **Sibling-locked dependencies**: flags when a checked package's own update is blocked by another checked, pinned package hard-requiring an exact version of it (e.g. `pydantic` pinning `pydantic-core` in lockstep) — a newer release existing on PyPI doesn't mean it's actually installable
- **`pyproject.toml` support**: reads a [PEP 621](https://peps.python.org/pep-0621/) `pyproject.toml`'s direct `[project.dependencies]` as a standalone input (update-checkable, unpinned) or as a constraints source against a real lock file (auto-detected as a sibling, same as a `.in` file); resolves `dynamic = ["dependencies"]` via the `hatch-requirements-txt` plugin's convention where present
- **`--extra NAME`**: also checks a `[project.optional-dependencies]` extra from a `pyproject.toml` (repeatable); a package required by several groups is merged into one row with a per-group range breakdown, or reported as an error if no release satisfies all of them
- **Output formats**: table (default), `--json`, `--sbom` (CycloneDX 1.6, schema-validated, both export and auto-detected import), `--html` (self-contained report), `--sarif` (SARIF 2.1.0, schema-validated, with per-line locations for GitHub/Azure code scanning), and `--list-vulnerabilities` for a full per-CVE breakdown
- **CLI ergonomics**: `--output`/`-o` to write to a file, `--no-color`, `--fail-on-vulnerability` with distinct exit codes, `--python-version`/`--proxy`/`--ca-bundle`/`--constraints` for environment control
- Usable as a library via `requirements_check.Analyzer` (async `analyze()` and sync `analyze_sync()`), ships a `py.typed` marker
- **GitHub Action** (`action.yml`): composite action wrapping the CLI, with automatic SARIF upload to code scanning
- Documented CI pipeline integration, network access, and current limitations; `examples/` directory with generated sample reports

[Unreleased]: https://github.com/manfred-kaiser/requirements-check/compare/0.1.0...main
[0.1.0]: https://github.com/manfred-kaiser/requirements-check/releases/tag/0.1.0
