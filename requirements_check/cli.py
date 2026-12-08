"""Command-line interface for requirements-check."""

from __future__ import annotations

import argparse
import asyncio
import sys
from datetime import timedelta
from pathlib import Path
from typing import TYPE_CHECKING

import httpx
from rich.console import Console

from .analyzer import Analyzer, DatabaseOptions, NetworkOptions
from .osvdb import (
    DEFAULT_DATABASE_URL,
    DEFAULT_MAX_AGE_DAYS,
    OsvDatabaseError,
    download_database,
)
from .parser import PyprojectTomlError, RequirementsFileError, is_pyproject_toml
from .pypi import DEFAULT_INDEX_URL, DEFAULT_TIMEOUT
from .report import render_html, render_json, render_table, render_vulnerability_details
from .sarif import render_sarif
from .sbom import render_cyclonedx

if TYPE_CHECKING:
    from .models import AnalysisResult

EXIT_VULNERABILITY_FOUND = 1
EXIT_USAGE_ERROR = 2
EXIT_UNCHECKED_FOUND = 3


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="requirements-check",
        description="Check a requirements.txt file for outdated dependencies and known vulnerabilities.",
    )
    parser.add_argument(
        "file",
        nargs="?",
        default="requirements.txt",
        help="Path to requirements.txt",
    )
    output_format = parser.add_mutually_exclusive_group()
    output_format.add_argument(
        "--json",
        action="store_true",
        help="Output machine-readable JSON",
    )
    output_format.add_argument(
        "--sbom",
        action="store_true",
        help="Output a CycloneDX 1.6 JSON SBOM instead of a table",
    )
    output_format.add_argument(
        "--html",
        action="store_true",
        help="Output a self-contained HTML report instead of a table",
    )
    output_format.add_argument(
        "--sarif",
        action="store_true",
        help="Output a SARIF 2.1.0 log of known vulnerabilities, for GitHub/Azure code scanning",
    )
    parser.add_argument(
        "--no-security",
        action="store_true",
        help="Skip the OSV.dev vulnerability check",
    )
    parser.add_argument(
        "--no-transitive-check",
        action="store_true",
        help="Skip warning about dependencies declared by your pinned packages "
        "that aren't listed in this file",
    )
    parser.add_argument(
        "--list-vulnerabilities",
        action="store_true",
        help="List each known vulnerability individually (ID, severity, fix, summary)",
    )
    parser.add_argument(
        "--fail-on-vulnerability",
        action="store_true",
        help="Exit with status 1 if any known vulnerability is found",
    )
    parser.add_argument(
        "--fail-on-unchecked",
        action="store_true",
        help="Exit with status 3 if any dependency could not be checked for "
        "vulnerabilities (no pinned version, a version the index does not know, "
        "a failed OSV.dev lookup, an unsupported requirement); with "
        "--fail-on-vulnerability too, a known vulnerability exits with 1 first",
    )
    parser.add_argument(
        "--constraints",
        help="Path to a loose, unresolved requirements file (a pip-compile .in "
        "source, or a pyproject.toml's [project.dependencies]) to cross-check "
        "suggestions against your own version ceilings; defaults to FILE with "
        "a .in extension, if present, or to FILE itself when FILE is a "
        "pyproject.toml",
    )
    parser.add_argument(
        "--extra",
        action="append",
        metavar="NAME",
        help="Also check a [project.optional-dependencies] extra from a pyproject.toml "
        "FILE (repeatable); a package required by several groups is merged into one "
        "row, or reported as a conflict if no release satisfies all of them",
    )
    parser.add_argument(
        "--python-version",
        help="Target Python version (e.g. 3.11) for requires-python compatibility "
        "checks; defaults to the running interpreter's version",
    )
    parser.add_argument(
        "--index-url",
        help="Base URL of a PyPI JSON API-compatible index to query instead "
        "of pypi.org (like pip's own --index-url, but the target must serve "
        "the same JSON API shape, not just the Simple Repository API)",
    )
    parser.add_argument(
        "--proxy",
        help="HTTP(S) proxy URL to use for PyPI/OSV requests "
        "(overrides HTTP_PROXY/HTTPS_PROXY env vars)",
    )
    parser.add_argument(
        "--ca-bundle",
        help="Path to a custom CA bundle file for TLS verification "
        "(e.g. for corporate TLS-intercepting proxies)",
    )
    parser.add_argument(
        "--client-cert",
        help="Path to a client SSL certificate for --index-url (like pip's "
        "own --client-cert: a single file containing both the private key "
        "and certificate in PEM format), for a private index requiring "
        "mTLS; never sent to the separate OSV.dev vulnerability check",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"Socket timeout in seconds for PyPI/OSV requests (default: {DEFAULT_TIMEOUT})",
    )
    parser.add_argument(
        "--osv-db",
        metavar="PATH",
        help="Check vulnerabilities against a downloaded OSV database instead "
        "of querying OSV.dev: the PyPI all.zip archive "
        f"({DEFAULT_DATABASE_URL}) or a directory of extracted OSV *.json records",
    )
    parser.add_argument(
        "--osv-db-update",
        action="store_true",
        help="Download or refresh the --osv-db archive first (conditional "
        "request; a failed update keeps the existing file)",
    )
    parser.add_argument(
        "--osv-db-url",
        metavar="URL",
        help="Where --osv-db-update downloads from, e.g. a mirror or an "
        "Artifactory remote repository for the OSV bucket "
        f"(default: {DEFAULT_DATABASE_URL}); user:pass@ is sent as HTTP Basic Auth",
    )
    parser.add_argument(
        "--osv-db-max-age",
        type=float,
        default=DEFAULT_MAX_AGE_DAYS,
        metavar="DAYS",
        help="Refuse an --osv-db whose newest record is older than this many "
        f"days, since an old database reports vulnerable versions as clean "
        f"(default: {DEFAULT_MAX_AGE_DAYS:g}; 0 turns the check off)",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Make no network request at all: needs --osv-db, checks "
        "vulnerabilities only (no update information, no transitive check)",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored/styled table output (also honors the NO_COLOR env var)",
    )
    parser.add_argument(
        "--output",
        "-o",
        help="Write the report to this file instead of stdout",
    )
    return parser


def _render_content(result: AnalysisResult, args: argparse.Namespace) -> str | None:
    """Render json/sbom/html/sarif to a string, or None if the table format applies."""
    if args.json:
        return render_json(result)
    if args.sbom:
        return render_cyclonedx(result)
    if args.html:
        return render_html(result, list_vulnerabilities=args.list_vulnerabilities)
    if args.sarif:
        return render_sarif(result, args.file)
    return None


def _render_table_to_console(
    result: AnalysisResult,
    args: argparse.Namespace,
    console: Console,
) -> None:
    render_table(result, console=console)
    if args.list_vulnerabilities:
        render_vulnerability_details(result, console=console)


def _write_output(
    result: AnalysisResult,
    args: argparse.Namespace,
    output_path: Path | None,
) -> None:
    content = _render_content(result, args)

    if content is not None:
        if output_path:
            output_path.write_text(content, encoding="utf-8")
        else:
            print(content)
    elif output_path:
        with output_path.open("w", encoding="utf-8") as handle:
            _render_table_to_console(
                result,
                args,
                Console(no_color=args.no_color, file=handle),
            )
    else:
        _render_table_to_console(result, args, Console(no_color=args.no_color))

    if output_path:
        print(f"Wrote report to {output_path}", file=sys.stderr)


def _database_option_error(args: argparse.Namespace) -> str | None:
    """Describe an invalid combination of the OSV-database options, if any."""
    has_db = args.osv_db is not None
    problems = (
        (not has_db and args.offline, "--offline needs --osv-db"),
        (
            not has_db and (args.osv_db_update or args.osv_db_url),
            "--osv-db-update and --osv-db-url need --osv-db",
        ),
        (has_db and args.no_security, "--osv-db cannot be combined with --no-security"),
        (
            args.osv_db_url and not args.osv_db_update,
            "--osv-db-url only applies together with --osv-db-update",
        ),
        (
            args.offline and args.osv_db_update,
            "--offline cannot be combined with --osv-db-update (it downloads)",
        ),
        (
            args.osv_db_update and has_db and Path(args.osv_db).is_dir(),
            "--osv-db-update needs --osv-db to be an archive file, not a directory",
        ),
        (args.osv_db_max_age < 0, "--osv-db-max-age cannot be negative"),
    )
    return next((message for failed, message in problems if failed), None)


async def _update_database(args: argparse.Namespace) -> bool:
    verify: str | bool = args.ca_bundle or True
    async with httpx.AsyncClient(proxy=args.proxy, verify=verify) as client:
        return await download_database(
            client,
            args.osv_db_url or DEFAULT_DATABASE_URL,
            Path(args.osv_db),
            timeout=args.timeout,
        )


def _refresh_database(args: argparse.Namespace) -> None:
    """Run --osv-db-update; keep working with the existing file if it fails."""
    try:
        updated = asyncio.run(_update_database(args))
    except OsvDatabaseError as exc:
        if not Path(args.osv_db).exists():
            print(f"error: {exc}", file=sys.stderr)
            raise SystemExit(EXIT_USAGE_ERROR) from None
        print(
            f"warning: {exc}; using the existing {args.osv_db}",
            file=sys.stderr,
        )
        return
    print(
        f"{'Updated' if updated else 'Already current:'} {args.osv_db}",
        file=sys.stderr,
    )


def _prepare_database(args: argparse.Namespace) -> None:
    """Validate the OSV-database options and run --osv-db-update."""
    error = _database_option_error(args)
    if error:
        print(f"error: {error}", file=sys.stderr)
        raise SystemExit(EXIT_USAGE_ERROR)
    if args.osv_db_update:
        _refresh_database(args)


def _database_options(args: argparse.Namespace) -> DatabaseOptions | None:
    if args.osv_db is None:
        return None
    return DatabaseOptions(
        path=Path(args.osv_db),
        max_age=timedelta(days=args.osv_db_max_age) if args.osv_db_max_age else None,
        offline=args.offline,
    )


def main(argv: list[str] | None = None) -> None:
    """Parse CLI arguments, run the analysis, and print the report."""
    args = _build_parser().parse_args(argv)

    if args.extra and not is_pyproject_toml(args.file):
        print(
            "error: --extra can only be used when FILE is a pyproject.toml",
            file=sys.stderr,
        )
        raise SystemExit(EXIT_USAGE_ERROR)

    if args.fail_on_unchecked and args.no_security:
        print(
            "error: --fail-on-unchecked cannot be combined with --no-security "
            "(no vulnerability check is made, so nothing can be left unchecked)",
            file=sys.stderr,
        )
        raise SystemExit(EXIT_USAGE_ERROR)

    _prepare_database(args)

    network = NetworkOptions(
        proxy=args.proxy,
        ca_bundle=args.ca_bundle,
        timeout=args.timeout,
        index_url=args.index_url or DEFAULT_INDEX_URL,
        client_cert=args.client_cert,
    )
    analyzer = Analyzer(
        args.file,
        check_security=not args.no_security,
        check_transitive=not args.no_transitive_check,
        constraints_path=args.constraints,
        python_version=args.python_version,
        extras=args.extra,
        network=network,
        database=_database_options(args),
    )
    try:
        result = analyzer.analyze_sync()
    except FileNotFoundError:
        print(f"error: {args.file} not found", file=sys.stderr)
        raise SystemExit(EXIT_USAGE_ERROR) from None
    except (PyprojectTomlError, RequirementsFileError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(EXIT_USAGE_ERROR) from None
    except OsvDatabaseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(EXIT_USAGE_ERROR) from None
    except UnicodeDecodeError:
        print(f"error: {args.file} is not valid UTF-8 text", file=sys.stderr)
        raise SystemExit(EXIT_USAGE_ERROR) from None

    output_path = Path(args.output) if args.output else None
    _write_output(result, args, output_path)

    if args.fail_on_vulnerability and result.has_vulnerabilities:
        raise SystemExit(EXIT_VULNERABILITY_FOUND)
    if args.fail_on_unchecked and result.has_unchecked:
        raise SystemExit(EXIT_UNCHECKED_FOUND)


if __name__ == "__main__":
    main()
