"""The `craready` command, run with Typer's test runner against the fake servers."""

import json
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from fakes import FakeInternet
from typer.testing import CliRunner, Result

from craready import cli
from craready.models import (
    Component,
    Ecosystem,
    Finding,
    Provenance,
    ScanResult,
    Severity,
    Verdict,
    Vulnerability,
)
from craready.sbom import validate_sbom

PROJECTS = Path(__file__).parent / "fixtures" / "projects"
OSV_DOWN = {"/v1/querybatch": [httpx.Response(503), httpx.Response(503)]}


@pytest.fixture
def internet(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> FakeInternet:
    """Point the CLI's real client and cache at the fake servers and a temporary file."""
    fake = FakeInternet()
    monkeypatch.setattr(cli, "make_client", fake.client)
    monkeypatch.setattr(cli, "CACHE_PATH", tmp_path / "cache" / "cache.sqlite3")
    monkeypatch.setattr(cli, "_pause", lambda seconds: None)  # retries never wait in tests
    return fake


def run(*args: str | Path) -> Result:
    return CliRunner().invoke(cli.app, [str(a) for a in args], prog_name="craready")


def scan(project: str, out: Path, *options: str) -> Result:
    return run("scan", PROJECTS / project, "--output-dir", out, *options)


# --- Normal scans ---


def test_html_scan_writes_valid_files(internet: FakeInternet, tmp_path: Path) -> None:
    out = tmp_path / "a" / "b"  # created if needed

    result = scan("python_app", out)

    assert result.exit_code == 0
    assert result.output.splitlines() == [
        "Verdict: NOT READY (python_app)",
        "Findings: 0 critical, 9 high, 7 medium, 0 low, 0 unknown; 0 on the CISA KEV list",
        "Checks: C1 PASS, C2 PASS, C3 FAIL, C4 FAIL, C5 FAIL",
        f"Wrote {out / 'sbom.cdx.json'} and {out / 'report.html'}",
        "Warning: 1 parse warning; some input was skipped (see Parse warnings in the report).",
    ]
    assert validate_sbom(json.loads((out / "sbom.cdx.json").read_text(encoding="utf-8"))) == ()
    assert "Verdict: NOT READY" in (out / "report.html").read_text(encoding="utf-8")
    assert not (out / "report.json").exists()
    for name in ("sbom.cdx.json", "report.html"):
        assert b"\r\n" not in (out / name).read_bytes()  # LF line endings


def test_json_scan_and_the_cache(internet: FakeInternet, tmp_path: Path) -> None:
    scan("clean", tmp_path, "--format", "json")
    requests = internet.request_count()

    result = scan("clean", tmp_path, "--format", "json")

    assert result.exit_code == 0
    assert internet.request_count() == requests  # the second scan sent nothing
    report = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert (report["report_format"], report["verdict"]) == (1, "READY")
    assert report["provenance"]["cached_results"] == 2


# --- --fail-on and exit codes 0, 1 and 3 ---


@pytest.mark.parametrize(
    ("project", "options", "failures", "code", "lines"),
    [
        ("node_app", [], {}, 0, ["Verdict: NOT READY (node_app)"]),  # findings alone: 0
        (
            "node_app",
            ["--fail-on", "high"],
            {},
            1,
            ["--fail-on high: 13 findings fail the build (exit code 1)."],
        ),
        ("clean", ["--fail-on", "medium"], {}, 0, ["--fail-on medium: passed."]),
        (
            "clean",
            ["--fail-on", "high"],
            OSV_DOWN,
            3,
            [
                "Warning: the scan is incomplete (1 failed lookup)",
                "the scan is incomplete, so it cannot pass (exit code 3)",
            ],
        ),
        (
            "clean",
            [],
            OSV_DOWN,
            0,
            ["Verdict: ACTION NEEDED (clean)", "Warning: the scan is incomplete"],
        ),
    ],
)
def test_exit_codes(
    internet: FakeInternet,
    tmp_path: Path,
    project: str,
    options: list[str],
    failures: dict,
    code: int,
    lines: list[str],
) -> None:
    internet.osv.failures.update({path: list(answers) for path, answers in failures.items()})

    result = scan(project, tmp_path, *options)

    assert result.exit_code == code
    for line in lines:
        assert line in result.output
    assert (tmp_path / "report.html").is_file()  # the report is written in every case


def test_failing_findings_win_over_an_incomplete_scan(
    internet: FakeInternet, tmp_path: Path
) -> None:
    # The KEV list is unavailable, but the fixable high findings are still known.
    internet.cisa.queued = [httpx.Response(503), httpx.Response(503)]

    assert scan("node_app", tmp_path, "--fail-on", "high").exit_code == 1


# --- Exit code 2: invalid usage or input; nothing is written ---


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["scan", "nowhere"], "Error: nowhere: no such file or folder"),
        (["scan", PROJECTS / "clean", "--format", "pdf"], "Invalid value for '--format'"),
        (["scan", PROJECTS / "clean", "--fail-on", "low"], "Invalid value for '--fail-on'"),
        (["scan"], "Missing argument"),
        (["scan", PROJECTS / "clean", "--unknown"], "No such option"),
    ],
)
def test_invalid_usage_exits_2(
    internet: FakeInternet, args: list[str | Path], message: str
) -> None:
    result = run(*args)

    assert result.exit_code == 2
    assert message in result.output
    assert internet.request_count() == 0


@pytest.mark.parametrize(
    ("name", "text", "message"),
    [
        ("Pipfile.lock", "{}", "Pipfile.lock: unsupported file"),
        ("package-lock.json", "{broken", "Error: package-lock.json: "),
    ],
)
def test_bad_input_file_exits_2(
    internet: FakeInternet, tmp_path: Path, name: str, text: str, message: str
) -> None:
    (tmp_path / name).write_text(text, encoding="utf-8")

    result = run("scan", tmp_path / name, "--output-dir", tmp_path / "out")

    assert result.exit_code == 2
    assert message in result.output
    assert not (tmp_path / "out").exists()


def test_output_that_cannot_be_written_exits_2(internet: FakeInternet, tmp_path: Path) -> None:
    blocker = tmp_path / "not-a-folder"
    blocker.write_text("a file where the output folder should be", encoding="utf-8")

    result = scan("clean", blocker)

    assert result.exit_code == 2
    assert result.output.startswith(f"Error: {blocker}: cannot write the output files")


# --- Cache file that cannot be used ---


def test_damaged_cache_falls_back_to_memory_with_a_notice(
    internet: FakeInternet, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    damaged = tmp_path / "damaged.sqlite3"
    damaged.write_bytes(b"not a database " * 100)
    monkeypatch.setattr(cli, "CACHE_PATH", damaged)

    result = scan("clean", tmp_path / "out", "--format", "json")

    assert result.exit_code == 0
    assert f"Notice: The cache file {damaged} could not be used" in result.output
    report = json.loads((tmp_path / "out" / "report.json").read_text(encoding="utf-8"))
    assert report["verdict"] == "READY"  # the scan itself is complete
    assert report["notices"][0].startswith(f"The cache file {damaged} could not be used")
    assert damaged.read_bytes() == b"not a database " * 100  # left untouched


def test_help_lists_every_exit_code() -> None:
    result = run("scan", "--help")

    assert result.exit_code == 0
    for line in [
        "0  scan finished; no --fail-on, or nothing meets it",
        "1  --fail-on triggered",
        "2  invalid usage or input",
        "3  --fail-on given and the scan is incomplete (1 wins if both apply)",
    ]:
        assert line in result.output


def test_pause_waits_for_the_given_time(monkeypatch: pytest.MonkeyPatch) -> None:
    waits: list[float] = []
    monkeypatch.setattr(cli.time, "sleep", waits.append)

    cli._pause(2.0)

    assert waits == [2.0]


# --- exit_code() and the console summary, on synthetic results ---


def synthetic(*severities: Severity, errors: tuple[str, ...] = (), kev: bool = False) -> ScanResult:
    component = Component("demo-pkg", "1.0.0", Ecosystem.PYPI, is_direct=True)
    findings = tuple(
        Finding(component, Vulnerability(f"S-{i}", (), "", s, None, (), ()), kev)
        for i, s in enumerate(severities)
    )
    provenance = Provenance("0.1.0", ("requirements.txt",), "OSV.dev", None, 0, 0)
    return ScanResult(
        "demo", (component,), findings, (), Verdict.ACTION_NEEDED,
        datetime(2026, 12, 9, tzinfo=UTC), provenance, errors=errors,
    )  # fmt: skip


def malicious_result() -> ScanResult:
    """One finding like MAL-2023-462: a malicious package with no severity (D30)."""
    component = Component("fsevents", "1.2.9", Ecosystem.NPM, is_direct=False)
    vulnerability = Vulnerability("MAL-2023-462", (), "", Severity.UNKNOWN, None, (), ())
    return replace(
        synthetic(), components=(component,), findings=(Finding(component, vulnerability),)
    )


@pytest.mark.parametrize(
    ("result", "threshold", "code"),
    [
        (synthetic(Severity.CRITICAL), None, 0),
        (synthetic(Severity.CRITICAL), Severity.HIGH, 1),
        (synthetic(Severity.MEDIUM), Severity.HIGH, 0),
        (synthetic(Severity.LOW, kev=True), Severity.CRITICAL, 1),
        (synthetic(Severity.UNKNOWN), Severity.MEDIUM, 1),
        (synthetic(Severity.UNKNOWN), Severity.HIGH, 0),
        (synthetic(errors=("OSV down",)), Severity.HIGH, 3),
        (synthetic(errors=("OSV down",)), None, 0),
        (synthetic(Severity.HIGH, errors=("OSV down",)), Severity.HIGH, 1),
        (malicious_result(), Severity.CRITICAL, 1),
        (malicious_result(), Severity.HIGH, 1),
        (malicious_result(), Severity.MEDIUM, 1),
        (malicious_result(), None, 0),
    ],
)
def test_exit_code(result: ScanResult, threshold: Severity | None, code: int) -> None:
    assert cli.exit_code(result, threshold) == code


@pytest.mark.parametrize(
    ("result", "threshold", "present", "absent"),
    [
        (
            synthetic(Severity.UNKNOWN, Severity.UNKNOWN),
            Severity.HIGH,
            [
                "Warning: 2 findings have no severity rating and do not fail --fail-on high; "
                "review them in the report.",
                "--fail-on high: passed.",
            ],
            [],
        ),
        (replace(synthetic(), notices=("Cache unusable.",)), None, ["Notice: Cache unusable."], []),
        (
            malicious_result(),
            Severity.HIGH,
            ["Findings: 1 malicious, 0 critical, 0 high, 0 medium, 0 low, 0 unknown;"],
            ["no severity rating"],  # malicious packages are never called unknown
        ),
    ],
)
def test_console_summary(
    tmp_path: Path,
    result: ScanResult,
    threshold: Severity | None,
    present: list[str],
    absent: list[str],
) -> None:
    text = cli.console_summary(result, threshold, tmp_path / "s", tmp_path / "r", 0)

    assert all(line in text for line in present)
    assert not any(line in text for line in absent)
