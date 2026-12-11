import json
from pathlib import Path

import pytest

from craready.cra_checks import run_checks, verdict
from craready.models import (
    CheckResult,
    CheckStatus,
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
PINNED = Component("demo-pkg", "1.0.0", Ecosystem.PYPI, is_direct=True)


def finding(
    severity: Severity,
    *,
    fixed: tuple[str, ...] = (),
    in_kev: bool = False,
    advisory_id: str = "SYNTHETIC-1",
) -> Finding:
    vulnerability = Vulnerability(advisory_id, (), "", severity, None, fixed, ())
    return Finding(PINNED, vulnerability, in_kev)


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


def status(results: dict[str, CheckResult]) -> dict[str, str]:
    return {check_id: result.status.value for check_id, result in results.items()}


# --- A clean project ---


def test_clean_project_passes_everything_and_is_ready() -> None:
    results = checks()

    assert status(results) == {"C1": "PASS", "C2": "PASS", "C3": "PASS", "C4": "PASS", "C5": "PASS"}
    assert verdict(results.values()) is Verdict.READY


def test_titles_and_themes_follow_the_specification() -> None:
    results = checks()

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


# --- C1 Component inventory ---


def test_c1_counts_components() -> None:
    assert checks()["C1"].details == (
        "An SBOM of 1 component was generated and passes CycloneDX 1.5 schema validation."
    )


def test_c1_fails_on_schema_problems_and_blocks() -> None:
    results = checks(sbom_problems=("bomFormat: 'SPDX' is not one of ['CycloneDX']", "x: y"))

    assert results["C1"].status is CheckStatus.FAIL
    assert "with 2 problems. First: bomFormat:" in results["C1"].details
    assert verdict(results.values()) is Verdict.NOT_READY


def test_c1_mentions_parse_warnings_without_failing() -> None:
    result = checks(parse_warnings=2)["C1"]

    assert result.status is CheckStatus.PASS
    assert result.details.endswith(
        "Some input was skipped (2 parse warnings); see the parse warnings."
    )


# --- C2 Known exploited ---


def test_c2_fails_on_kev_finding_and_blocks() -> None:
    results = checks([finding(Severity.LOW, in_kev=True)], kev=KEV)

    assert results["C2"].status is CheckStatus.FAIL
    assert (
        results["C2"].details
    ) == "1 vulnerability on the CISA KEV list: SYNTHETIC-1 in demo-pkg 1.0.0."
    assert verdict(results.values()) is Verdict.NOT_READY


def test_c2_not_checked_when_kev_list_missing() -> None:
    results = checks(kev=KevCatalog(frozenset(), error="Could not load"))

    assert results["C2"].status is CheckStatus.NOT_CHECKED
    assert results["C2"].details == "The CISA KEV list could not be loaded."


def test_c2_not_checked_when_vulnerability_data_incomplete() -> None:
    assert checks(complete=False)["C2"].status is CheckStatus.NOT_CHECKED


def test_c2_kev_finding_fails_even_when_data_incomplete() -> None:
    results = checks([finding(Severity.HIGH, in_kev=True)], complete=False)

    assert results["C2"].status is CheckStatus.FAIL


def test_c2_lists_at_most_three_findings() -> None:
    many = [finding(Severity.LOW, in_kev=True, advisory_id=f"SYNTHETIC-{i}") for i in range(5)]

    assert checks(many)["C2"].details.endswith("SYNTHETIC-2 in demo-pkg 1.0.0 and 2 more.")


# --- C3 Critical / high ---


@pytest.mark.parametrize("severity", [Severity.CRITICAL, Severity.HIGH])
def test_c3_fails_on_fixable_serious_finding(severity: Severity) -> None:
    results = checks([finding(severity, fixed=("1.0.1",))])

    assert results["C3"].status is CheckStatus.FAIL
    assert results["C3"].details.startswith(
        "1 critical or high vulnerability with a fixed version available:"
    )
    assert verdict(results.values()) is Verdict.NOT_READY


def test_c3_ignores_serious_finding_without_fix() -> None:
    assert checks([finding(Severity.CRITICAL)])["C3"].status is CheckStatus.PASS


def test_c3_ignores_fix_on_an_older_release_line() -> None:
    # Installed 1.0.0; the only "fix" is 0.9.5, which is not an upgrade.
    assert checks([finding(Severity.HIGH, fixed=("0.9.5",))])["C3"].status is CheckStatus.PASS


def test_c3_not_checked_when_data_incomplete() -> None:
    assert checks(complete=False)["C3"].status is CheckStatus.NOT_CHECKED


# --- C4 Remaining vulnerabilities (widened, decision D21) ---


@pytest.mark.parametrize("severity", [Severity.MEDIUM, Severity.LOW, Severity.UNKNOWN])
def test_c4_fails_on_lower_or_unknown_severity(severity: Severity) -> None:
    results = checks([finding(severity, fixed=("1.0.1",))])

    assert results["C4"].status is CheckStatus.FAIL
    assert results["C3"].status is CheckStatus.PASS
    assert verdict(results.values()) is Verdict.ACTION_NEEDED


def test_c4_includes_serious_finding_without_fix() -> None:
    # Without the widened C4 this project would be READY despite a known critical issue.
    results = checks([finding(Severity.CRITICAL)])

    assert results["C4"].status is CheckStatus.FAIL
    assert results["C4"].details == (
        "1 remaining vulnerability: 1 critical or high with no fix available yet."
    )
    assert verdict(results.values()) is Verdict.ACTION_NEEDED


def test_c4_details_list_each_group() -> None:
    findings = [
        finding(Severity.MEDIUM),
        finding(Severity.MEDIUM),
        finding(Severity.LOW),
        finding(Severity.UNKNOWN),
        finding(Severity.HIGH),
        finding(Severity.HIGH, fixed=("2.0.0",)),  # fixable: counted by C3, not C4
    ]

    assert checks(findings)["C4"].details == (
        "5 remaining vulnerabilities: 2 medium, 1 low, 1 of unknown severity, "
        "1 critical or high with no fix available yet."
    )


def test_c4_not_checked_when_data_incomplete() -> None:
    assert checks(complete=False)["C4"].status is CheckStatus.NOT_CHECKED


# --- C5 Pinned versions ---


def test_c5_fails_on_unpinned_python_dependencies() -> None:
    unpinned = [
        Component("flask", None, Ecosystem.PYPI, is_direct=True),
        Component("numpy", None, Ecosystem.PYPI, is_direct=True),
    ]
    results = checks(components=[PINNED, *unpinned])

    assert results["C5"].status is CheckStatus.FAIL
    assert results["C5"].details == (
        "2 Python dependencies not pinned, so the installed versions cannot be verified: "
        "flask, numpy."
    )
    assert verdict(results.values()) is Verdict.ACTION_NEEDED


def test_c5_with_one_unpinned_dependency_is_singular() -> None:
    flask = Component("flask", None, Ecosystem.PYPI, is_direct=True)

    assert checks(components=[PINNED, flask])["C5"].details == (
        "1 Python dependency not pinned, so the installed version cannot be verified: flask."
    )


def test_c5_without_python_dependencies_says_so() -> None:
    npm = Component("lodash", "4.17.21", Ecosystem.NPM, is_direct=True)

    result = checks(components=[npm])["C5"]

    assert result.status is CheckStatus.PASS
    assert result.details == "No Python dependencies; npm lockfiles always pin exact versions."


def test_c5_without_any_dependencies() -> None:
    assert checks(components=[])["C5"].details == "No dependencies were found."


def test_c5_counts_pinned_python_dependencies() -> None:
    other = Component("flask", "3.0.0", Ecosystem.PYPI, is_direct=True)
    npm = Component("lodash", "4.17.21", Ecosystem.NPM, is_direct=True)

    assert checks()["C5"].details == "The only Python dependency is pinned."
    assert checks(components=[PINNED, other, npm])["C5"].details == (
        "All 2 Python dependencies are pinned."
    )


# --- Verdict ---


def test_failed_osv_lookup_without_findings_is_action_needed_not_ready() -> None:
    # The OSV lookup failed and found nothing: "no findings" must not read as "no problems".
    results = checks([], complete=False)

    assert status(results) == {
        "C1": "PASS",
        "C2": "NOT CHECKED",
        "C3": "NOT CHECKED",
        "C4": "NOT CHECKED",
        "C5": "PASS",
    }
    assert verdict(results.values()) is Verdict.ACTION_NEEDED


def test_missing_kev_list_alone_gives_action_needed() -> None:
    results = checks(kev=KevCatalog(frozenset(), error="down"))

    assert verdict(results.values()) is Verdict.ACTION_NEEDED


def test_blocking_failure_wins_over_not_checked() -> None:
    results = checks([finding(Severity.HIGH, fixed=("1.0.1",))], complete=False)

    assert verdict(results.values()) is Verdict.NOT_READY


# --- End to end on recorded data ---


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
    assert results["C3"].status is CheckStatus.FAIL
    assert verdict(results.values()) is Verdict.NOT_READY


# --- Malicious packages (decision D30) ---


def malicious(fixed: tuple[str, ...] = ()) -> Finding:
    vulnerability = Vulnerability(
        "MAL-2023-462", ("GHSA-xv2f-5jw4-v95m",), "Malicious code in fsevents",
        Severity.UNKNOWN, None, fixed, (),
    )  # fmt: skip
    return Finding(Component("fsevents", "1.2.9", Ecosystem.NPM, is_direct=False), vulnerability)


def test_a_malicious_package_without_a_fix_fails_c3_and_is_not_ready() -> None:
    results = checks([malicious()])

    assert status(results) == {
        "C1": "PASS", "C2": "PASS", "C3": "FAIL", "C4": "PASS", "C5": "PASS"
    }  # fmt: skip
    assert results["C3"].details == (
        "1 malicious package release, to remove or replace: MAL-2023-462 in fsevents 1.2.9."
    )
    assert verdict(results.values()) is Verdict.NOT_READY


def test_c3_names_malicious_packages_and_fixable_serious_findings() -> None:
    results = checks([malicious(fixed=("1.2.11",)), finding(Severity.HIGH, fixed=("2.0.0",))])

    assert results["C3"].details == (
        "1 malicious package release, to remove or replace: MAL-2023-462 in fsevents 1.2.9. "
        "1 critical or high vulnerability with a fixed version available: "
        "SYNTHETIC-1 in demo-pkg 1.0.0."
    )


def test_c4_leaves_malicious_packages_to_c3() -> None:
    results = checks([malicious(), finding(Severity.UNKNOWN)])

    assert results["C4"].details == "1 remaining vulnerability: 1 of unknown severity."


def test_c3_pass_mentions_malicious_packages() -> None:
    assert checks()["C3"].details == (
        "No malicious package, and no critical or high vulnerability with a fixed version "
        "available."
    )
