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


def statuses(output: ScanOutput) -> dict[str, str]:
    return {check.check_id: check.status.value for check in output.result.checks}


# --- Whole scans of the fixture projects ---


def test_clean_project_is_ready(internet: FakeInternet, cache: ResponseCache) -> None:
    output = scan(PROJECTS / "clean", internet, cache)
    result = output.result

    assert result.verdict is Verdict.READY
    assert set(statuses(output).values()) == {"PASS"}
    assert result.project_name == "clean"
    assert result.findings == ()
    assert result.is_complete


def test_python_project_with_fixable_high_findings_is_not_ready(
    internet: FakeInternet, cache: ResponseCache
) -> None:
    output = scan(PROJECTS / "python_app", internet, cache)
    result = output.result

    assert result.verdict is Verdict.NOT_READY
    assert statuses(output) == {
        "C1": "PASS",
        "C2": "PASS",
        "C3": "FAIL",
        "C4": "FAIL",
        "C5": "FAIL",
    }
    assert {f.component.name for f in result.findings} == {"requests", "urllib3"}
    # Duplicates are merged (D15) and the most urgent finding comes first (D19).
    assert len(result.findings) == 16
    assert result.findings[0].vulnerability.severity.rank >= (
        result.findings[-1].vulnerability.severity.rank
    )


def test_parse_warnings_name_their_file(internet: FakeInternet, cache: ResponseCache) -> None:
    result = scan(PROJECTS / "python_app", internet, cache).result

    (warning,) = result.warnings
    assert warning.source == "requirements.txt"
    assert warning.line == 7
    assert "-e ." in warning.message


def test_npm_project_with_kev_finding_is_not_ready(
    internet: FakeInternet, cache: ResponseCache
) -> None:
    result = scan(PROJECTS / "node_app", internet, cache).result

    assert result.verdict is Verdict.NOT_READY
    (exploited,) = [f for f in result.findings if f.in_kev]
    assert exploited.vulnerability.id == "GHSA-2m8v-572m-ff2v"
    assert "CVE-2021-21315" in exploited.vulnerability.aliases
    assert result.findings[0] == exploited  # KEV findings are ranked first


def test_folder_with_both_files_scans_both(internet: FakeInternet, cache: ResponseCache) -> None:
    result = scan(PROJECTS / "mixed_app", internet, cache).result

    assert result.provenance.input_files == ("requirements.txt", "package-lock.json")
    assert {c.ecosystem for c in result.components} == {Ecosystem.PYPI, Ecosystem.NPM}


def test_a_single_file_can_be_scanned(internet: FakeInternet, cache: ResponseCache) -> None:
    result = scan(PROJECTS / "mixed_app" / "package-lock.json", internet, cache).result

    assert result.provenance.input_files == ("package-lock.json",)
    assert result.project_name == "mixed_app"
    assert {c.ecosystem for c in result.components} == {Ecosystem.NPM}


# --- SBOM and provenance ---


def test_sbom_is_returned_valid_and_uses_the_given_time_and_serial(
    internet: FakeInternet, cache: ResponseCache
) -> None:
    sbom = scan(PROJECTS / "mixed_app", internet, cache).sbom

    assert validate_sbom(sbom) == ()
    assert sbom["serialNumber"] == f"urn:uuid:{SERIAL}"
    assert sbom["metadata"]["timestamp"] == "2026-12-09T10:30:00Z"
    assert len(sbom["components"]) == 2


def test_provenance_of_a_fresh_scan(internet: FakeInternet, cache: ResponseCache) -> None:
    result = scan(PROJECTS / "clean", internet, cache).result

    provenance = result.provenance
    assert provenance.tool_version == "0.1.0"
    assert provenance.vulnerability_source == "OSV.dev"
    assert provenance.kev_catalog_version == "2026.12.08"
    # One OSV query result for packaging, plus the KEV catalogue.
    assert (provenance.cached_results, provenance.fetched_results) == (0, 2)
    assert result.scanned_at == SCANNED_AT


def test_second_scan_comes_from_the_cache(internet: FakeInternet, cache: ResponseCache) -> None:
    first = scan(PROJECTS / "node_app", internet, cache).result
    requests_after_first = internet.request_count()

    second = scan(PROJECTS / "node_app", internet, cache).result

    assert internet.request_count() == requests_after_first  # nothing new was sent
    assert second.findings == first.findings
    assert second.provenance.fetched_results == 0
    assert second.provenance.cached_results == first.provenance.fetched_results


# --- Network failures make the scan incomplete, never READY ---


def test_osv_outage_without_findings_is_action_needed_not_ready(
    internet: FakeInternet, cache: ResponseCache
) -> None:
    # Both attempts (the request and its one retry) fail, so nothing is known about the
    # project's dependencies. The clean project would otherwise be READY.
    internet.osv.failures["/v1/querybatch"] = [httpx.Response(503), httpx.Response(503)]

    output = scan(PROJECTS / "clean", internet, cache)
    result = output.result

    assert result.findings == ()
    assert not result.is_complete
    assert "OSV lookup failed for 1 component(s) (packaging 24.1)" in result.errors[0]
    assert statuses(output) == {
        "C1": "PASS",
        "C2": "NOT CHECKED",
        "C3": "NOT CHECKED",
        "C4": "NOT CHECKED",
        "C5": "PASS",
    }
    assert result.verdict is Verdict.ACTION_NEEDED
    assert validate_sbom(output.sbom) == ()  # the SBOM is still produced


def test_failures_are_not_cached(internet: FakeInternet, cache: ResponseCache) -> None:
    internet.osv.failures["/v1/querybatch"] = [httpx.Response(503), httpx.Response(503)]
    scan(PROJECTS / "clean", internet, cache)

    retried = scan(PROJECTS / "clean", internet, cache).result

    assert retried.is_complete
    assert retried.verdict is Verdict.READY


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
    assert statuses(output)["C2"] == "NOT CHECKED"
    assert not any(f.in_kev for f in result.findings)
    # The fixable high findings are still known, so the verdict stays NOT READY.
    assert result.verdict is Verdict.NOT_READY


# --- Input problems raise InputError (the CLI turns it into exit code 2) ---


def test_missing_path(tmp_path: Path) -> None:
    with pytest.raises(InputError, match="no such file or folder"):
        find_inputs(tmp_path / "nowhere")


def test_unsupported_file_name(tmp_path: Path) -> None:
    other = tmp_path / "requirements-dev.txt"
    other.write_text("flask==3.0.0\n", encoding="utf-8")

    with pytest.raises(
        InputError, match=r"requirements-dev.txt: unsupported file; expected requirements.txt or"
    ):
        find_inputs(other)


def test_folder_without_dependency_files(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("hello\n", encoding="utf-8")

    with pytest.raises(InputError, match="no requirements.txt or package-lock.json found"):
        find_inputs(tmp_path)


def test_subfolders_are_not_searched(tmp_path: Path) -> None:
    (tmp_path / "backend").mkdir()
    (tmp_path / "backend" / "requirements.txt").write_text("flask==3.0.0\n", encoding="utf-8")

    with pytest.raises(InputError, match="found in this folder"):
        find_inputs(tmp_path)


def test_file_that_is_not_utf8(
    tmp_path: Path, internet: FakeInternet, cache: ResponseCache
) -> None:
    (tmp_path / "requirements.txt").write_bytes(b"flask==3.0.0 \xff\xfe\n")

    with pytest.raises(InputError, match="requirements.txt: not a UTF-8 text file"):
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


def test_broken_lockfile(tmp_path: Path, internet: FakeInternet, cache: ResponseCache) -> None:
    (tmp_path / "package-lock.json").write_text("{not json", encoding="utf-8")

    with pytest.raises(InputError, match="^package-lock.json: "):
        scan(tmp_path, internet, cache)
    assert internet.request_count() == 0
