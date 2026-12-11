import dataclasses
from datetime import UTC, datetime

import pytest

from craready.models import (
    Component,
    Ecosystem,
    Finding,
    KevCatalog,
    OsvLookup,
    ParseResult,
    Provenance,
    ScanResult,
    Severity,
    Verdict,
    Vulnerability,
)

VULNERABILITY = Vulnerability(
    id="GHSA-xxxx-yyyy-zzzz",
    aliases=("CVE-2024-0001",),
    summary="Example issue",
    severity=Severity.HIGH,
    cvss_score=7.5,
    fixed_versions=("2.32.0",),
    references=("https://example.org/advisory",),
)


@pytest.mark.parametrize(
    ("name", "version", "ecosystem", "purl"),
    [
        ("requests", "2.31.0", Ecosystem.PYPI, "pkg:pypi/requests@2.31.0"),
        ("lodash", "4.17.21", Ecosystem.NPM, "pkg:npm/lodash@4.17.21"),
        ("@babel/core", "7.24.0", Ecosystem.NPM, "pkg:npm/%40babel/core@7.24.0"),
        ("flask", None, Ecosystem.PYPI, "pkg:pypi/flask"),
        ("torch", "2.1.0+cpu", Ecosystem.PYPI, "pkg:pypi/torch@2.1.0%2Bcpu"),
    ],
)
def test_purl(name: str, version: str | None, ecosystem: Ecosystem, purl: str) -> None:
    assert Component(name, version, ecosystem, is_direct=True).purl == purl


def test_models_are_frozen_and_enums_are_strings() -> None:
    component = Component("requests", "2.31.0", Ecosystem.PYPI, is_direct=True)
    with pytest.raises(dataclasses.FrozenInstanceError):
        component.version = "9.9.9"  # type: ignore[misc]
    assert (Ecosystem.PYPI, Severity.CRITICAL, Verdict.NOT_READY) == (
        "PyPI",
        "CRITICAL",
        "NOT READY",
    )


def test_defaults() -> None:
    component = Component("requests", "2.31.0", Ecosystem.PYPI, is_direct=True)
    catalog = KevCatalog(cve_ids=frozenset({"CVE-2021-44228"}))

    assert ParseResult(components=()).warnings == ()
    assert OsvLookup(findings=()).errors == ()
    assert Finding(component, VULNERABILITY).in_kev is False
    assert (catalog.catalog_version, catalog.error) == (None, None)


@pytest.mark.parametrize(("errors", "complete"), [((), True), (("OSV lookup failed",), False)])
def test_scan_result_is_complete_only_without_errors(errors: tuple, complete: bool) -> None:
    provenance = Provenance("0.1.0", ("requirements.txt",), "OSV.dev", "2026.12.08", 0, 3)
    result = ScanResult(
        "demo",
        (),
        (),
        (),
        Verdict.READY,
        datetime(2026, 12, 8, tzinfo=UTC),
        provenance,
        errors=errors,
    )

    assert result.is_complete is complete


# --- Malicious packages (decision D30) ---


@pytest.mark.parametrize(
    ("changes", "malicious"),
    [
        ({"id": "MAL-2023-462", "aliases": ()}, True),
        ({"aliases": (" mal-2023-462",)}, True),  # an alias, in any case
        ({}, False),
    ],
)
def test_malicious_packages_are_marked_by_mal_ids(changes: dict, malicious: bool) -> None:
    assert dataclasses.replace(VULNERABILITY, **changes).is_malicious is malicious
