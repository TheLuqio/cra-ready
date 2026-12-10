"""The `craready` command. The composition root (decision D24): the one place that creates
the real HTTP client and cache and passes them in. Exit codes: decision D27."""

import json
import sqlite3
import time
from dataclasses import replace
from enum import StrEnum
from pathlib import Path
from typing import Annotated, NoReturn

import typer

from craready.cache import ResponseCache
from craready.config import (
    CACHE_PATH,
    EXIT_FAIL_ON,
    EXIT_INCOMPLETE,
    EXIT_INVALID_INPUT,
    EXIT_OK,
    REPORT_FILE_STEM,
    SBOM_FILE_NAME,
)
from craready.fetch import make_client
from craready.models import ScanOutput, ScanResult, Severity
from craready.report.render import render_html, render_json
from craready.scanner import InputError, find_inputs, scan_project
from craready.scoring import (
    count_by_severity,
    failing_findings,
    malicious_findings,
    unknown_findings,
)

# "\b" stops Click from rewrapping the table into one paragraph.
EXIT_CODES_HELP = f"""\b
Exit codes:
  {EXIT_OK}  scan finished; no --fail-on, or nothing meets it
  {EXIT_FAIL_ON}  --fail-on triggered: a finding on the CISA KEV list, or one at or
     above the threshold; with medium, UNKNOWN severity fails too
  {EXIT_INVALID_INPUT}  invalid usage or input: bad arguments, no dependency file, an
     unreadable or unsupported file, or output that cannot be written
  {EXIT_INCOMPLETE}  --fail-on given and the scan is incomplete (1 wins if both apply)"""

app = typer.Typer(add_completion=False, no_args_is_help=True, rich_markup_mode=None)


class ReportFormat(StrEnum):
    HTML = "html"
    JSON = "json"


class FailOn(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"


@app.callback()
def main() -> None:
    """Scan dependencies, build a CycloneDX SBOM and report EU Cyber Resilience Act
    readiness."""


@app.command(epilog=EXIT_CODES_HELP)
def scan(
    path: Annotated[
        Path, typer.Argument(help="A project folder, or a requirements.txt or package-lock.json.")
    ],
    report_format: Annotated[
        ReportFormat, typer.Option("--format", help="Format of the report file.")
    ] = ReportFormat.HTML,
    fail_on: Annotated[
        FailOn | None,
        typer.Option("--fail-on", help="Exit with code 1 when findings reach this severity."),
    ] = None,
    output_dir: Annotated[
        Path, typer.Option("--output-dir", help="Folder for sbom.cdx.json and the report.")
    ] = Path("."),
) -> None:
    """Scan PATH and write sbom.cdx.json and the report into the output folder."""
    threshold = Severity(fail_on.upper()) if fail_on else None
    try:
        output = _run_scan(path)
    except InputError as error:
        _stop(str(error))

    if report_format is ReportFormat.HTML:
        report = render_html(output.result, threshold)
    else:
        report = render_json(output.result, threshold)
    report_path = output_dir / f"{REPORT_FILE_STEM}.{report_format.value}"
    sbom_path = output_dir / SBOM_FILE_NAME
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        _write(sbom_path, json.dumps(output.sbom, indent=2, ensure_ascii=False) + "\n")
        _write(report_path, report)
    except OSError as error:
        _stop(f"{output_dir}: cannot write the output files ({error.strerror or error})")

    code = exit_code(output.result, threshold)
    typer.echo(console_summary(output.result, threshold, sbom_path, report_path, code))
    raise typer.Exit(code)


def exit_code(result: ScanResult, threshold: Severity | None) -> int:
    """0, or with --fail-on: 1 if findings fail the gate (D20), else 3 if incomplete."""
    if threshold is None:
        return EXIT_OK
    if failing_findings(result.findings, threshold):
        return EXIT_FAIL_ON
    if not result.is_complete:
        return EXIT_INCOMPLETE
    return EXIT_OK


def console_summary(
    result: ScanResult,
    threshold: Severity | None,
    sbom_path: Path,
    report_path: Path,
    code: int,
) -> str:
    """The short text printed after a scan. Plain ASCII, so every console can show it."""
    counts = count_by_severity(result.findings)
    severities = ", ".join(f"{n} {s.value.lower()}" for s, n in counts.items())
    malicious = len(malicious_findings(result.findings))
    if malicious:
        severities = f"{malicious} malicious, {severities}"
    kev = sum(f.in_kev for f in result.findings)
    lines = [
        f"Verdict: {result.verdict.value} ({result.project_name})",
        f"Findings: {severities}; {kev} on the CISA KEV list",
        "Checks: " + ", ".join(f"{c.check_id} {c.status.value}" for c in result.checks),
        f"Wrote {sbom_path} and {report_path}",
    ]
    if result.errors:
        lines.append(
            f"Warning: the scan is incomplete "
            f"({_plural(len(result.errors), 'failed lookup', 'failed lookups')}); "
            "see Scan errors in the report."
        )
    if result.warnings:
        lines.append(
            f"Warning: {_plural(len(result.warnings), 'parse warning', 'parse warnings')}; "
            "some input was skipped "
            "(see Parse warnings in the report)."
        )
    lines.extend(f"Notice: {notice}" for notice in result.notices)
    if threshold is not None:
        lines.extend(_gate_lines(result, threshold, code))
    return "\n".join(lines)


def _gate_lines(result: ScanResult, threshold: Severity, code: int) -> list[str]:
    gate = f"--fail-on {threshold.value.lower()}"
    lines = []
    unknown = unknown_findings(result.findings)
    if unknown and threshold in (Severity.HIGH, Severity.CRITICAL):
        lines.append(
            f"Warning: {_plural(len(unknown), 'finding has', 'findings have')} no severity "
            "rating and do not fail "
            f"{gate}; review them in the report."
        )
    if code == EXIT_FAIL_ON:
        failing = len(failing_findings(result.findings, threshold))
        failing_text = _plural(failing, "finding fails", "findings fail")
        lines.append(f"{gate}: {failing_text} the build (exit code {code}).")
    elif code == EXIT_INCOMPLETE:
        lines.append(f"{gate}: the scan is incomplete, so it cannot pass (exit code {code}).")
    else:
        lines.append(f"{gate}: passed.")
    return lines


def _run_scan(path: Path) -> ScanOutput:
    find_inputs(path)  # fail on bad input before the cache file is created or opened
    cache, notice = _open_cache()
    with cache, make_client() as client:
        output = scan_project(path, client, cache, sleep=_pause)
    if notice is None:
        return output
    return replace(output, result=replace(output.result, notices=(notice,)))


def _open_cache() -> tuple[ResponseCache, str | None]:
    """The cache file, or an in-memory cache with a notice if the file cannot be used."""
    try:
        return ResponseCache(CACHE_PATH), None
    except (sqlite3.Error, OSError) as error:
        notice = (
            f"The cache file {CACHE_PATH} could not be used ({error}), so this scan used no "
            "stored results and stored nothing for later scans. Delete the file to reset it."
        )
        return ResponseCache(None), notice


def _pause(seconds: float) -> None:
    """The wait before a retry. A function of this module, so tests can replace it."""
    time.sleep(seconds)


def _plural(number: int, singular: str, plural: str) -> str:
    return f"{number} {singular if number == 1 else plural}"


def _write(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8", newline="\n")


def _stop(message: str) -> NoReturn:
    typer.echo(f"Error: {message}", err=True)
    raise typer.Exit(EXIT_INVALID_INPUT)
