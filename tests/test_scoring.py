import json
from pathlib import Path

import pytest

from craready.models import Component, Ecosystem, Finding, KevCatalog, Severity, Vulnerability
from craready.osv_records import merge_duplicates, vulnerability_from_osv
from craready.scoring import (
    count_by_severity,
    failing_findings,
    has_fix,
    malicious_findings,
    mark_kev,
    meets_threshold,
    rank_findings,
    score_findings,
    severity_label,
    unknown_findings,
    upgrade_target,
)

FIXTURES = Path(__file__).parent / "fixtures"
SYSTEMINFORMATION = Component("systeminformation", "5.3.0", Ecosystem.NPM, is_direct=True)
URLLIB3 = Component("urllib3", "1.26.4", Ecosystem.PYPI, is_direct=False)


def recorded_kev() -> KevCatalog:
    feed = json.loads((FIXTURES / "kev" / "kev_trimmed.json").read_text(encoding="utf-8"))
    return KevCatalog(frozenset(v["cveID"] for v in feed["vulnerabilities"]), "2026.12.08")


def recorded_findings(component: Component, response_file: str) -> list[Finding]:
    """The merged findings for `component` from a recorded querybatch, without HTTP."""
    osv = FIXTURES / "osv"
    request = json.loads((osv / response_file.replace("response", "request")).read_text())
    response = json.loads((osv / response_file).read_text())
    for query, result in zip(request["queries"], response["results"], strict=True):
        if query["package"]["name"] == component.name:
            records = [
                json.loads((osv / "vulns" / f"{v['id']}.json").read_text(encoding="utf-8"))
                for v in result.get("vulns", [])
            ]
            vulnerabilities = [vulnerability_from_osv(r, component) for r in records]
            merged = merge_duplicates(v for v in vulnerabilities if v is not None)
            return [Finding(component, v) for v in merged]
    raise AssertionError(f"{component.name} not recorded")


def finding(
    advisory_id: str = "SYNTHETIC-1",
    *,
    aliases: tuple[str, ...] = (),
    severity: Severity = Severity.MEDIUM,
    score: float | None = None,
    fixed: tuple[str, ...] = (),
    name: str = "demo-pkg",
    version: str | None = "1.0.0",
    in_kev: bool = False,
) -> Finding:
    vulnerability = Vulnerability(advisory_id, aliases, "", severity, score, fixed, ())
    return Finding(Component(name, version, Ecosystem.PYPI, is_direct=True), vulnerability, in_kev)


# --- KEV marking ---


def test_real_kev_match_by_alias() -> None:
    findings = recorded_findings(SYSTEMINFORMATION, "querybatch_kev_response.json")

    marked = mark_kev(findings, recorded_kev())

    assert [f.vulnerability.id for f in marked if f.in_kev] == ["GHSA-2m8v-572m-ff2v"]
    assert sum(f.in_kev for f in marked) == 1


def test_match_by_id_when_the_id_is_a_cve() -> None:
    # Synthetic finding whose own id is the CVE of the recorded KEV pair.
    (marked,) = mark_kev([finding("CVE-2021-21315")], recorded_kev())

    assert marked.in_kev


def test_match_ignores_case_and_spaces() -> None:
    # Synthetic finding with the recorded KEV pair's CVE written untidily.
    (marked,) = mark_kev([finding(aliases=(" cve-2021-21315",))], recorded_kev())

    assert marked.in_kev


def test_empty_catalogue_marks_nothing() -> None:
    findings = recorded_findings(SYSTEMINFORMATION, "querybatch_kev_response.json")

    assert not any(f.in_kev for f in mark_kev(findings, KevCatalog(frozenset(), error="down")))


def test_marking_does_not_change_the_input() -> None:
    original = finding(aliases=("CVE-2021-21315",))

    mark_kev([original], recorded_kev())

    assert original.in_kev is False


# --- Fix available ---


def test_upgrade_target_on_recorded_data() -> None:
    # GHSA-v845: fixed in 2.0.6 and 1.26.17; 1.26.4 is installed.
    findings = recorded_findings(URLLIB3, "querybatch_response.json")
    cookie_leak = next(f for f in findings if f.vulnerability.id == "GHSA-v845-jxx5-vc9f")

    assert upgrade_target(cookie_leak) == "1.26.17"
    assert has_fix(cookie_leak)


def test_lowest_newer_version_is_chosen() -> None:
    assert upgrade_target(finding(fixed=("2.0.0", "1.2.0", "1.10.0"))) == "1.2.0"


def test_fix_on_an_older_release_line_is_not_a_fix() -> None:
    # Installed 2.0.3; the only fix is in the 1.x line, so upgrading cannot help.
    stuck = finding(version="2.0.3", fixed=("1.26.17",))

    assert upgrade_target(stuck) is None
    assert not has_fix(stuck)


def test_no_fixed_versions_means_no_fix() -> None:
    assert not has_fix(finding(fixed=()))


def test_npm_style_versions_compare_correctly() -> None:
    assert upgrade_target(finding(version="4.17.15", fixed=("4.17.9", "4.17.21"))) == "4.17.21"


def test_uncomparable_version_counts_as_possible_fix() -> None:
    assert upgrade_target(finding(version="1.0.0", fixed=("not-a-version",))) == "not-a-version"
    assert upgrade_target(finding(version="weird-build", fixed=("1.0.1",))) == "1.0.1"


def test_unpinned_component_treats_every_fixed_version_as_possible() -> None:
    assert upgrade_target(finding(version=None, fixed=("1.4.0", "1.2.0"))) == "1.2.0"


def test_comparable_versions_are_preferred_over_uncomparable() -> None:
    assert upgrade_target(finding(fixed=("zzz-unknown", "1.5.0"))) == "1.5.0"


# --- Ranking ---


def test_ranking_order() -> None:
    kev_low = finding("SYNTHETIC-KEV-LOW", severity=Severity.LOW, in_kev=True)
    critical = finding("SYNTHETIC-CRITICAL", severity=Severity.CRITICAL, score=9.8)
    high_8 = finding("SYNTHETIC-HIGH-8", severity=Severity.HIGH, score=8.1)
    high_7 = finding("SYNTHETIC-HIGH-7", severity=Severity.HIGH, score=7.5)
    high_label_only = finding("SYNTHETIC-HIGH-LABEL", severity=Severity.HIGH, score=None)
    unknown = finding("SYNTHETIC-UNKNOWN", severity=Severity.UNKNOWN)

    ranked = rank_findings([unknown, high_label_only, high_7, critical, kev_low, high_8])

    assert [f.vulnerability.id for f in ranked] == [
        "SYNTHETIC-KEV-LOW",
        "SYNTHETIC-CRITICAL",
        "SYNTHETIC-HIGH-8",
        "SYNTHETIC-HIGH-7",
        "SYNTHETIC-HIGH-LABEL",
        "SYNTHETIC-UNKNOWN",
    ]


def test_ties_are_broken_by_package_then_version_then_id() -> None:
    b = finding("SYNTHETIC-1", name="bbb")
    a2 = finding("SYNTHETIC-2", name="aaa", version="2.0")
    a1_z = finding("SYNTHETIC-Z", name="aaa", version="1.0")
    a1_a = finding("SYNTHETIC-A", name="aaa", version="1.0")

    ranked = rank_findings([b, a2, a1_z, a1_a])

    assert [f.vulnerability.id for f in ranked] == [
        "SYNTHETIC-A",
        "SYNTHETIC-Z",
        "SYNTHETIC-2",
        "SYNTHETIC-1",
    ]


def test_score_findings_marks_then_ranks_recorded_data() -> None:
    findings = recorded_findings(SYSTEMINFORMATION, "querybatch_kev_response.json")

    scored = score_findings(findings, recorded_kev())

    assert scored[0].vulnerability.id == "GHSA-2m8v-572m-ff2v"
    assert scored[0].in_kev
    assert scored[1].vulnerability.severity is Severity.CRITICAL


# --- Counting ---


def test_counts_include_every_severity_in_order() -> None:
    counts = count_by_severity([finding(severity=Severity.HIGH), finding(severity=Severity.HIGH)])

    assert list(counts.items()) == [
        (Severity.CRITICAL, 0),
        (Severity.HIGH, 2),
        (Severity.MEDIUM, 0),
        (Severity.LOW, 0),
        (Severity.UNKNOWN, 0),
    ]


def test_counts_on_recorded_data() -> None:
    counts = count_by_severity(recorded_findings(URLLIB3, "querybatch_response.json"))

    assert sum(counts.values()) == 11
    assert counts[Severity.UNKNOWN] == 0  # every PYSEC twin without a score got its GHSA score


# --- Thresholds ---


@pytest.mark.parametrize(
    ("severity", "threshold", "expected"),
    [
        (Severity.CRITICAL, Severity.CRITICAL, True),
        (Severity.HIGH, Severity.CRITICAL, False),
        (Severity.CRITICAL, Severity.HIGH, True),
        (Severity.HIGH, Severity.HIGH, True),
        (Severity.MEDIUM, Severity.HIGH, False),
        (Severity.MEDIUM, Severity.MEDIUM, True),
        (Severity.LOW, Severity.MEDIUM, False),
        (Severity.UNKNOWN, Severity.MEDIUM, False),
        (Severity.UNKNOWN, Severity.UNKNOWN, False),
    ],
)
def test_meets_threshold(severity: Severity, threshold: Severity, expected: bool) -> None:
    assert meets_threshold(severity, threshold) is expected


# --- The --fail-on gate (decision D20) ---


@pytest.mark.parametrize(
    ("severity", "threshold", "fails"),
    [
        (Severity.CRITICAL, Severity.HIGH, True),
        (Severity.HIGH, Severity.HIGH, True),
        (Severity.MEDIUM, Severity.HIGH, False),
        (Severity.LOW, Severity.MEDIUM, False),
        (Severity.UNKNOWN, Severity.MEDIUM, True),  # strict threshold: unrated fails
        (Severity.UNKNOWN, Severity.LOW, True),
        (Severity.UNKNOWN, Severity.HIGH, False),  # only warned about in the report
        (Severity.UNKNOWN, Severity.CRITICAL, False),
    ],
)
def test_failing_findings_by_severity(severity: Severity, threshold: Severity, fails: bool) -> None:
    candidate = finding(severity=severity)

    assert failing_findings([candidate], threshold) == ((candidate,) if fails else ())


@pytest.mark.parametrize("severity", [Severity.LOW, Severity.UNKNOWN])
def test_kev_finding_always_fails(severity: Severity) -> None:
    exploited = finding(severity=severity, in_kev=True)

    assert failing_findings([exploited], Severity.CRITICAL) == (exploited,)


def test_failing_findings_keep_their_order() -> None:
    first = finding("SYNTHETIC-1", severity=Severity.CRITICAL)
    passing = finding("SYNTHETIC-2", severity=Severity.LOW)
    second = finding("SYNTHETIC-3", severity=Severity.HIGH)

    assert failing_findings([first, passing, second], Severity.HIGH) == (first, second)


def test_unknown_findings_are_listed() -> None:
    unrated = finding("SYNTHETIC-1", severity=Severity.UNKNOWN)
    rated = finding("SYNTHETIC-2", severity=Severity.HIGH)

    assert unknown_findings([rated, unrated]) == (unrated,)


# --- Malicious packages (decision D30) ---


def malicious(**changes: object) -> Finding:
    """Like MAL-2023-462: no severity, no CVSS score, a GHSA alias."""
    settings: dict = {"severity": Severity.UNKNOWN, "name": "fsevents", **changes}
    return finding("MAL-2023-462", aliases=("GHSA-xv2f-5jw4-v95m",), **settings)


def test_malicious_packages_rank_first_ahead_of_kev_and_critical() -> None:
    kev = finding("KEV-1", severity=Severity.LOW, in_kev=True)
    critical = finding("CRIT-1", severity=Severity.CRITICAL, score=9.8)

    ranked = rank_findings([critical, kev, malicious()])

    assert [f.vulnerability.id for f in ranked] == ["MAL-2023-462", "KEV-1", "CRIT-1"]


def test_malicious_packages_are_counted_apart_from_the_severities() -> None:
    findings = [malicious(), finding(severity=Severity.UNKNOWN)]

    assert count_by_severity(findings)[Severity.UNKNOWN] == 1
    assert sum(count_by_severity(findings).values()) == 1
    assert malicious_findings(findings) == (findings[0],)


def test_malicious_packages_are_labelled_malicious_never_unknown() -> None:
    assert severity_label(malicious()) == "MALICIOUS"
    assert severity_label(finding(severity=Severity.UNKNOWN)) == "UNKNOWN"
    assert severity_label(finding(severity=Severity.HIGH)) == "HIGH"


@pytest.mark.parametrize("threshold", [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM])
def test_malicious_packages_fail_every_threshold(threshold: Severity) -> None:
    assert failing_findings([malicious()], threshold) == (malicious(),)


def test_malicious_packages_fail_even_with_a_severity_below_the_threshold() -> None:
    low = malicious(severity=Severity.LOW)
    assert failing_findings([low], Severity.CRITICAL) == (low,)


def test_malicious_packages_are_not_reported_as_unknown_severity() -> None:
    unknown = finding(severity=Severity.UNKNOWN)
    assert unknown_findings([malicious(), unknown]) == (unknown,)
