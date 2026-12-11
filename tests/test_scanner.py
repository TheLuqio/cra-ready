"""End-to-end scans of the fixture projects, against fake OSV and CISA servers (offline)."""

from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

import httpx
import pytest
from fakes import FakeInternet

from craready.cache import ResponseCache
from craready.models import Ecosystem, ScanOutput, Verdict
from craready.sbom import validate_sbom
from craready.scanner import InputError, find_inputs, scan_project

PROJECTS = Path(__file__).parent / "fixtures" / "projects"
SCANNED_AT = datetime(2026, 12, 9, 10, 30, tzinfo=UTC)
SERIAL = UUID("3e671687-395b-41f5-a30f-a58921a69b79")


@pytest.fixture
def internet() -> FakeInternet:
    return FakeInternet()


@pytest.fixture
def cache(tmp_path: Path) -> Iterator[ResponseCache]:
    with ResponseCache(tmp_path / "cache.sqlite3") as response_cache:
        yield response_cache


def scan(path: Path, internet: FakeInternet, cache: ResponseCache) -> ScanOutput:
    return scan_project(
        path,
        internet.client(),
        cache,
        sleep=lambda _: None,
        scanned_at=SCANNED_AT,
        serial_number=SERIAL,
    )


def statuses(output: ScanOutput) -> str:
    return " ".join(check.status.value for check in output.result.checks)


# --- Whole scans of the fixture projects ---


@pytest.mark.parametrize(
    ("path", "verdict", "checks", "inputs", "findings"),
    [
        ("clean", Verdict.READY, "PASS PASS PASS PASS PASS", ("requirements.txt",), 0),
        # Duplicates are merged (D15); C5 fails on the unpinned line.
        ("python_app", Verdict.NOT_READY, "PASS PASS FAIL FAIL FAIL", ("requirements.txt",), 16),
        ("node_app", Verdict.NOT_READY, "PASS FAIL FAIL FAIL PASS", ("package-lock.json",), 17),
        (
            "mixed_app",
            Verdict.NOT_READY,
            "PASS PASS FAIL FAIL PASS",
            ("requirements.txt", "package-lock.json"),
            5,
        ),
        (  # a single file; the five findings are all in the lockfile
            "mixed_app/package-lock.json",
            Verdict.NOT_READY,
            "PASS PASS FAIL FAIL PASS",
            ("package-lock.json",),
            5,
        ),
    ],
)
def test_fixture_projects(
    path: str,
    verdict: Verdict,
    checks: str,
    inputs: tuple[str, ...],
    findings: int,
    internet: FakeInternet,
    cache: ResponseCache,
) -> None:
    output = scan(PROJECTS / path, internet, cache)
    result = output.result

    assert (result.verdict, statuses(output)) == (verdict, checks)
    assert (result.provenance.input_files, len(result.findings)) == (inputs, findings)
    assert result.project_name == path.split("/")[0]  # a file's project is its folder
    assert result.is_complete
    assert validate_sbom(output.sbom) == ()
    ranks = [f.vulnerability.severity.rank for f in result.findings if not f.in_kev]
    assert ranks == sorted(ranks, reverse=True)  # the most urgent first (D19)


def test_details_of_the_recorded_projects(internet: FakeInternet, cache: ResponseCache) -> None:
    python = scan(PROJECTS / "python_app", internet, cache).result
    node = scan(PROJECTS / "node_app", internet, cache).result
    mixed = scan(PROJECTS / "mixed_app", internet, cache).result

    assert {f.component.name for f in python.findings} == {"requests", "urllib3"}
    (warning,) = python.warnings
    assert (warning.source, warning.line) == ("requirements.txt", 7)
    assert "-e ." in warning.message
    exploited = node.findings[0]  # KEV findings are ranked first
    assert (exploited.vulnerability.id, exploited.in_kev) == ("GHSA-2m8v-572m-ff2v", True)
    assert "CVE-2021-21315" in exploited.vulnerability.aliases
    assert {c.ecosystem for c in mixed.components} == {Ecosystem.PYPI, Ecosystem.NPM}


def test_sbom_provenance_and_cache(internet: FakeInternet, cache: ResponseCache) -> None:
    first = scan(PROJECTS / "clean", internet, cache)
    requests = internet.request_count()
    second = scan(PROJECTS / "clean", internet, cache).result

    assert first.sbom["serialNumber"] == f"urn:uuid:{SERIAL}"
    assert first.sbom["metadata"]["timestamp"] == "2026-12-09T10:30:00Z"
    provenance = first.result.provenance
    assert (provenance.tool_version, provenance.vulnerability_source) == ("0.1.0", "OSV.dev")
    assert provenance.kev_catalog_version == "2026.12.08"
    # One OSV query result for packaging, plus the KEV catalogue.
    assert (provenance.cached_results, provenance.fetched_results) == (0, 2)
    assert first.result.scanned_at == SCANNED_AT
    assert internet.request_count() == requests  # the second scan sent nothing
    assert (second.provenance.cached_results, second.provenance.fetched_results) == (2, 0)
    assert second.findings == first.result.findings


# --- Network failures make the scan incomplete, never READY ---


def test_osv_outage_without_findings_is_action_needed(
    internet: FakeInternet, cache: ResponseCache
) -> None:
    # Both attempts fail, so nothing is known about the clean project's dependencies.
    internet.osv.failures["/v1/querybatch"] = [httpx.Response(503), httpx.Response(503)]

    output = scan(PROJECTS / "clean", internet, cache)

    assert (output.result.findings, output.result.is_complete) == ((), False)
    assert "OSV lookup failed for 1 component(s) (packaging 24.1)" in output.result.errors[0]
    assert statuses(output) == "PASS NOT CHECKED NOT CHECKED NOT CHECKED PASS"
    assert output.result.verdict is Verdict.ACTION_NEEDED
    assert validate_sbom(output.sbom) == ()  # the SBOM is still produced
    assert scan(PROJECTS / "clean", internet, cache).result.verdict is Verdict.READY  # not cached


def test_kev_outage_keeps_findings_but_cannot_check_c2(
    internet: FakeInternet, cache: ResponseCache
) -> None:
    internet.cisa.queued = [httpx.ConnectError("refused"), httpx.ConnectError("refused")]

    output = scan(PROJECTS / "node_app", internet, cache)
    result = output.result

    assert result.errors == (
        "Could not load the CISA KEV catalogue: "
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json:"
        " ConnectError: refused (after one retry)",
    )
    assert result.provenance.kev_catalog_version is None
    assert output.result.checks[1].status.value == "NOT CHECKED"
    assert not any(f.in_kev for f in result.findings)
    assert result.verdict is Verdict.NOT_READY  # the fixable high findings are still known


# --- Input problems raise InputError (the CLI turns it into exit code 2) ---


@pytest.mark.parametrize(
    ("files", "target", "message"),
    [
        ({}, "nowhere", "no such file or folder"),
        (
            {"requirements-dev.txt": "flask==3.0.0\n"},
            "requirements-dev.txt",
            "requirements-dev.txt: unsupported file; expected requirements.txt or",
        ),
        ({"README.md": "hello\n"}, ".", "no requirements.txt or package-lock.json found"),
        ({"backend/requirements.txt": "flask==3.0.0\n"}, ".", "found in this folder"),
    ],
)
def test_find_inputs_rejects(tmp_path: Path, files: dict, target: str, message: str) -> None:
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(exist_ok=True)
        (tmp_path / name).write_text(text, encoding="utf-8")

    with pytest.raises(InputError, match=message):
        find_inputs(tmp_path / target)


@pytest.mark.parametrize(
    ("name", "content", "message"),
    [
        ("requirements.txt", b"flask==3.0.0 \xff\xfe\n", "requirements.txt: not a UTF-8 text file"),
        ("package-lock.json", b"{not json", "^package-lock.json: "),
    ],
)
def test_unreadable_files_send_nothing(
    tmp_path: Path,
    internet: FakeInternet,
    cache: ResponseCache,
    name: str,
    content: bytes,
    message: str,
) -> None:
    (tmp_path / name).write_bytes(content)

    with pytest.raises(InputError, match=message):
        scan(tmp_path, internet, cache)
    assert internet.request_count() == 0


def test_file_that_cannot_be_read(
    tmp_path: Path, internet: FakeInternet, cache: ResponseCache, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "requirements.txt").write_text("flask==3.0.0\n", encoding="utf-8")

    def refuse(*args: object, **kwargs: object) -> str:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(Path, "read_text", refuse)

    with pytest.raises(InputError, match=r"requirements.txt: cannot be read \(Permission denied\)"):
        scan(tmp_path, internet, cache)
