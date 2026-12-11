import json
from pathlib import Path

import pytest

from craready.cra_checks import run_checks, verdict
from craready.models import (
    CheckResult,
    Component,
    Ecosystem,
    Finding,
    KevCatalog,
    Severity,
    Verdict,
    Vulnerability,
)
from craready.osv_records import merge_duplicates, vulnerability_from_osv
from craready.scoring import score_findings

FIXTURES = Path(__file__).parent / "fixtures"
KEV = KevCatalog(frozenset({"CVE-2021-21315"}), "2026.12.08")
NO_KEV = KevCatalog(frozenset(), "2026.12.08")
KEV_DOWN = KevCatalog(frozenset(), error="Could not load")
PINNED = Component("demo-pkg", "1.0.0", Ecosystem.PYPI, is_direct=True)
FLASK = Component("flask", None, Ecosystem.PYPI, is_direct=True)
NUMPY = Component("numpy", None, Ecosystem.PYPI, is_direct=True)
LODASH = Component("lodash", "4.17.21", Ecosystem.NPM, is_direct=True)


def finding(
    severity: Severity,
    *,
    fixed: tuple[str, ...] = (),
    in_kev: bool = False,
    advisory_id: str = "SYNTHETIC-1",
) -> Finding:
    vulnerability = Vulnerability(advisory_id, (), "", severity, None, fixed, ())
    return Finding(PINNED, vulnerability, in_kev)


def malicious(fixed: tuple[str, ...] = ()) -> Finding:
    vulnerability = Vulnerability(
        "MAL-2023-462", ("GHSA-xv2f-5jw4-v95m",), "Malicious code in fsevents",
        Severity.UNKNOWN, None, fixed, (),
    )  # fmt: skip
    return Finding(Component("fsevents", "1.2.9", Ecosystem.NPM, is_direct=False), vulnerability)


def checks(
    findings: list[Finding] = (),  # type: ignore[assignment]
    *,
    components: list[Component] = (PINNED,),  # type: ignore[assignment]
    sbom_problems: tuple[str, ...] = (),
    kev: KevCatalog = NO_KEV,
    complete: bool = True,
    parse_warnings: int = 0,
) -> dict[str, CheckResult]:
    results = run_checks(components, findings, sbom_problems, kev, complete, parse_warnings)
    return {result.check_id: result for result in results}


def statuses(results: dict[str, CheckResult]) -> str:
    return " ".join(result.status.value for result in results.values())


def test_clean_project_titles_themes_and_details() -> None:
    results = checks()

    assert statuses(results) == "PASS PASS PASS PASS PASS"
    assert verdict(results.values()) is Verdict.READY
    assert [(r.title, r.obligation_theme) for r in results.values()] == [
        (
            "Component inventory",
            "Identify and document components in an SBOM (Annex I, Part II, point (1))",
        ),
        ("Known exploited", "Reporting of actively exploited vulnerabilities (Article 14)"),
        (
            "Critical / high",
            "No known exploitable vulnerabilities; remediate without delay "
            "(Annex I, Part I, point (2)(a), and Annex I, Part II, point (2))",
        ),
        ("Remaining vulnerabilities", "Remediate without delay (Annex I, Part II, point (2))"),
        ("Pinned versions", "Supports component documentation (Annex I, Part II, point (1))"),
    ]
    assert results["C1"].details == (
        "An SBOM of 1 component was generated and passes CycloneDX 1.5 schema validation."
    )
    assert results["C3"].details == (
        "No malicious package, and no critical or high vulnerability with a fixed version "
        "available."
    )
    assert results["C5"].details == "The only Python dependency is pinned."


# Each case: the inputs, the five statuses, the verdict, and (check, expected details).
CASES = {
    "SBOM schema problems block": (
        {"sbom_problems": ("bomFormat: 'SPDX' is not one of ['CycloneDX']", "x: y")},
        "FAIL PASS PASS PASS PASS",
        Verdict.NOT_READY,
        ("C1", "with 2 problems. First: bomFormat:"),
    ),
    "parse warnings are mentioned without failing": (
        {"parse_warnings": 2},
        "PASS PASS PASS PASS PASS",
        Verdict.READY,
        ("C1", "Some input was skipped (2 parse warnings); see the parse warnings."),
    ),
    "a KEV finding blocks": (
        {"findings": [finding(Severity.LOW, in_kev=True)], "kev": KEV},
        "PASS FAIL PASS FAIL PASS",
        Verdict.NOT_READY,
        ("C2", "1 vulnerability on the CISA KEV list: SYNTHETIC-1 in demo-pkg 1.0.0."),
    ),
    "C2 names at most three findings": (
        {"findings": [finding(Severity.LOW, in_kev=True, advisory_id=f"S-{i}") for i in range(5)]},
        "PASS FAIL PASS FAIL PASS",
        Verdict.NOT_READY,
        ("C2", "S-2 in demo-pkg 1.0.0 and 2 more."),
    ),
    "a missing KEV list alone gives ACTION NEEDED": (
        {"kev": KEV_DOWN},
        "PASS NOT CHECKED PASS PASS PASS",
        Verdict.ACTION_NEEDED,
        ("C2", "The CISA KEV list could not be loaded."),
    ),
    "a failed lookup without findings is not READY": (
        {"complete": False},
        "PASS NOT CHECKED NOT CHECKED NOT CHECKED PASS",
        Verdict.ACTION_NEEDED,
        ("C5", "The only Python dependency is pinned."),
    ),
    "a KEV finding fails even when data is incomplete": (
        {"findings": [finding(Severity.HIGH, in_kev=True)], "complete": False},
        "PASS FAIL NOT CHECKED FAIL PASS",
        Verdict.NOT_READY,
        ("C2", "1 vulnerability on the CISA KEV list"),
    ),
    "a blocking failure wins over NOT CHECKED": (
        {"findings": [finding(Severity.HIGH, fixed=("1.0.1",))], "complete": False},
        "PASS NOT CHECKED FAIL NOT CHECKED PASS",
        Verdict.NOT_READY,
        ("C3", "1 critical or high vulnerability with a fixed version available:"),
    ),
    "a fixable critical finding blocks": (
        {"findings": [finding(Severity.CRITICAL, fixed=("1.0.1",))]},
        "PASS PASS FAIL PASS PASS",
        Verdict.NOT_READY,
        ("C3", "1 critical or high vulnerability with a fixed version available:"),
    ),
    "a fixable high finding blocks": (
        {"findings": [finding(Severity.HIGH, fixed=("1.0.1",))]},
        "PASS PASS FAIL PASS PASS",
        Verdict.NOT_READY,
        ("C3", "1 critical or high vulnerability with a fixed version available:"),
    ),
    "a fix on an older release line is no fix": (
        {"findings": [finding(Severity.HIGH, fixed=("0.9.5",))]},
        "PASS PASS PASS FAIL PASS",
        Verdict.ACTION_NEEDED,
        ("C4", "1 remaining vulnerability: 1 critical or high with no fix available yet."),
    ),
    "C4 covers medium findings": (
        {"findings": [finding(Severity.MEDIUM, fixed=("1.0.1",))]},
        "PASS PASS PASS FAIL PASS",
        Verdict.ACTION_NEEDED,
        ("C4", "1 remaining vulnerability: 1 medium."),
    ),
    "C4 covers low findings": (
        {"findings": [finding(Severity.LOW)]},
        "PASS PASS PASS FAIL PASS",
        Verdict.ACTION_NEEDED,
        ("C4", "1 remaining vulnerability: 1 low."),
    ),
    "C4 lists each group": (
        {
            "findings": [
                finding(Severity.MEDIUM),
                finding(Severity.MEDIUM),
                finding(Severity.LOW),
                finding(Severity.UNKNOWN),
                finding(Severity.HIGH),
                finding(Severity.HIGH, fixed=("2.0.0",)),  # fixable: C3, not C4
            ]
        },
        "PASS PASS FAIL FAIL PASS",
        Verdict.NOT_READY,
        (
            "C4",
            "5 remaining vulnerabilities: 2 medium, 1 low, 1 of unknown severity, "
            "1 critical or high with no fix available yet.",
        ),
    ),
    "unpinned Python dependencies": (
        {"components": [PINNED, FLASK, NUMPY]},
        "PASS PASS PASS PASS FAIL",
        Verdict.ACTION_NEEDED,
        (
            "C5",
            "2 Python dependencies not pinned, so the installed versions cannot be verified: "
            "flask, numpy.",
        ),
    ),
    "one unpinned dependency": (
        {"components": [PINNED, FLASK]},
        "PASS PASS PASS PASS FAIL",
        Verdict.ACTION_NEEDED,
        (
            "C5",
            "1 Python dependency not pinned, so the installed version cannot be verified: flask.",
        ),
    ),
    "only npm dependencies": (
        {"components": [LODASH]},
        "PASS PASS PASS PASS PASS",
        Verdict.READY,
        ("C5", "No Python dependencies; npm lockfiles always pin exact versions."),
    ),
    "no dependencies": (
        {"components": []},
        "PASS PASS PASS PASS PASS",
        Verdict.READY,
        ("C5", "No dependencies were found."),
    ),
    "all pinned": (
        {"components": [PINNED, Component("flask", "3.0.0", Ecosystem.PYPI, True), LODASH]},
        "PASS PASS PASS PASS PASS",
        Verdict.READY,
        ("C5", "All 2 Python dependencies are pinned."),
    ),
    "a malicious package blocks, with or without a fix (D30)": (
        {"findings": [malicious()]},
        "PASS PASS FAIL PASS PASS",
        Verdict.NOT_READY,
        (
            "C3",
            "1 malicious package release, to remove or replace: MAL-2023-462 in fsevents 1.2.9.",
        ),
    ),
    "C3 names malicious packages and fixable serious findings": (
        {"findings": [malicious(fixed=("1.2.11",)), finding(Severity.HIGH, fixed=("2.0.0",))]},
        "PASS PASS FAIL PASS PASS",
        Verdict.NOT_READY,
        (
            "C3",
            "1 malicious package release, to remove or replace: MAL-2023-462 in fsevents 1.2.9. "
            "1 critical or high vulnerability with a fixed version available: "
            "SYNTHETIC-1 in demo-pkg 1.0.0.",
        ),
    ),
    "C4 leaves malicious packages to C3": (
        {"findings": [malicious(), finding(Severity.UNKNOWN)]},
        "PASS PASS FAIL FAIL PASS",
        Verdict.NOT_READY,
        ("C4", "1 remaining vulnerability: 1 of unknown severity."),
    ),
}


@pytest.mark.parametrize(("inputs", "expected", "result", "details"), CASES.values(), ids=CASES)
def test_checks_and_verdict(
    inputs: dict, expected: str, result: Verdict, details: tuple[str, str]
) -> None:
    results = checks(**inputs)
    check_id, text = details

    assert statuses(results) == expected
    assert verdict(results.values()) is result
    assert text in results[check_id].details


def test_recorded_systeminformation_is_not_ready() -> None:
    component = Component("systeminformation", "5.3.0", Ecosystem.NPM, is_direct=True)
    osv = FIXTURES / "osv"
    response = json.loads((osv / "querybatch_kev_response.json").read_text(encoding="utf-8"))
    records = [
        json.loads((osv / "vulns" / f"{v['id']}.json").read_text(encoding="utf-8"))
        for v in response["results"][0]["vulns"]
    ]
    vulnerabilities = merge_duplicates(vulnerability_from_osv(r, component) for r in records)
    findings = score_findings([Finding(component, v) for v in vulnerabilities], KEV)

    results = checks(list(findings), components=[component], kev=KEV)

    assert results["C2"].details.startswith(
        "1 vulnerability on the CISA KEV list: GHSA-2m8v-572m-ff2v in systeminformation 5.3.0"
    )
    assert statuses(results) == "PASS FAIL FAIL FAIL PASS"
    assert verdict(results.values()) is Verdict.NOT_READY
