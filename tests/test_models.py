import dataclasses
from datetime import UTC, datetime

import pytest

from craready.models import (
    CheckResult,
    CheckStatus,
    Component,
    Ecosystem,
    Finding,
    KevCatalog,
    OsvLookup,
    ParseResult,
    ParseWarning,
    Provenance,
    ScanResult,
    Severity,
    Verdict,
    Vulnerability,
)

PROVENANCE = Provenance(
    tool_version="0.1.0",
    input_files=("requirements.txt",),
    vulnerability_source="OSV.dev",
    kev_catalog_version="2026.12.08",
    cached_results=0,
    fetched_results=3,
)


def make_vulnerability() -> Vulnerability:
    return Vulnerability(
        id="GHSA-xxxx-yyyy-zzzz",
        aliases=("CVE-2024-0001",),
        summary="Example issue",
        severity=Severity.HIGH,
        cvss_score=7.5,
        fixed_versions=("2.32.0",),
        references=("https://example.org/advisory",),
    )


def test_pypi_purl() -> None:
    component = Component("requests", "2.31.0", Ecosystem.PYPI, is_direct=True)
    assert component.purl == "pkg:pypi/requests@2.31.0"


def test_npm_purl() -> None:
    component = Component("lodash", "4.17.21", Ecosystem.NPM, is_direct=False)
    assert component.purl == "pkg:npm/lodash@4.17.21"


def test_scoped_npm_purl_encodes_the_at_sign() -> None:
    component = Component("@babel/core", "7.24.0", Ecosystem.NPM, is_direct=True)
    assert component.purl == "pkg:npm/%40babel/core@7.24.0"


def test_unpinned_purl_has_no_version() -> None:
    component = Component("flask", None, Ecosystem.PYPI, is_direct=True)
    assert component.purl == "pkg:pypi/flask"


def test_purl_encodes_special_characters_in_version() -> None:
    component = Component("torch", "2.1.0+cpu", Ecosystem.PYPI, is_direct=True)
    assert component.purl == "pkg:pypi/torch@2.1.0%2Bcpu"


def test_models_are_frozen() -> None:
    component = Component("requests", "2.31.0", Ecosystem.PYPI, is_direct=True)
    with pytest.raises(dataclasses.FrozenInstanceError):
        component.version = "9.9.9"  # type: ignore[misc]


def test_enums_compare_equal_to_their_strings() -> None:
    assert Ecosystem.PYPI == "PyPI"
    assert Severity.CRITICAL == "CRITICAL"
    assert Verdict.NOT_READY == "NOT READY"


def test_parse_result_defaults_to_no_warnings() -> None:
    result = ParseResult(components=())
    assert result.warnings == ()


def test_scan_result_holds_all_parts() -> None:
    component = Component("requests", "2.31.0", Ecosystem.PYPI, is_direct=True)
    finding = Finding(component, make_vulnerability(), in_kev=True)
    check = CheckResult(
        "C2",
        "Known exploited",
        "Reporting of actively exploited vulnerabilities",
        CheckStatus.FAIL,
        "1 vulnerability is on the CISA KEV list",
    )
    warning = ParseWarning(line=3, message="could not parse line")

    result = ScanResult(
        project_name="demo",
        components=(component,),
        findings=(finding,),
        checks=(check,),
        verdict=Verdict.NOT_READY,
        scanned_at=datetime(2026, 12, 7, tzinfo=UTC),
        provenance=PROVENANCE,
        warnings=(warning,),
    )

    assert result.findings[0].in_kev is True
    assert result.findings[0].component.purl == "pkg:pypi/requests@2.31.0"
    assert result.warnings[0].line == 3


def test_finding_is_not_in_kev_by_default() -> None:
    component = Component("requests", "2.31.0", Ecosystem.PYPI, is_direct=True)
    assert Finding(component, make_vulnerability()).in_kev is False


def test_scan_result_is_complete_without_errors() -> None:
    result = ScanResult(
        project_name="demo",
        components=(),
        findings=(),
        checks=(),
        verdict=Verdict.READY,
        scanned_at=datetime(2026, 12, 8, tzinfo=UTC),
        provenance=PROVENANCE,
    )

    assert result.errors == ()
    assert result.is_complete


def test_scan_result_with_errors_is_incomplete() -> None:
    result = ScanResult(
        project_name="demo",
        components=(),
        findings=(),
        checks=(),
        verdict=Verdict.READY,
        scanned_at=datetime(2026, 12, 8, tzinfo=UTC),
        provenance=PROVENANCE,
        errors=("OSV lookup failed for 3 components",),
    )

    assert not result.is_complete


def test_osv_lookup_defaults_to_no_errors() -> None:
    assert OsvLookup(findings=()).errors == ()


def test_kev_catalog_defaults() -> None:
    catalog = KevCatalog(cve_ids=frozenset({"CVE-2021-44228"}))

    assert "CVE-2021-44228" in catalog.cve_ids
    assert catalog.catalog_version is None
    assert catalog.error is None


# --- Malicious packages (decision D30) ---


def test_a_mal_id_marks_a_malicious_package() -> None:
    malicious = dataclasses.replace(make_vulnerability(), id="MAL-2023-462", aliases=())
    assert malicious.is_malicious


def test_a_mal_alias_marks_a_malicious_package_in_any_case() -> None:
    vulnerability = dataclasses.replace(make_vulnerability(), aliases=(" mal-2023-462",))
    assert vulnerability.is_malicious


def test_ordinary_advisories_are_not_malicious() -> None:
    assert not make_vulnerability().is_malicious
