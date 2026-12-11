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


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def recorded_kev() -> KevCatalog:
    feed = load(FIXTURES / "kev" / "kev_trimmed.json")
    return KevCatalog(frozenset(v["cveID"] for v in feed["vulnerabilities"]), "2026.12.08")


def recorded_findings(component: Component, batch: str) -> list[Finding]:
    """The merged findings for `component` from a recorded querybatch, without HTTP."""
    osv = FIXTURES / "osv"
    queries = load(osv / f"{batch}_request.json")["queries"]
    results = load(osv / f"{batch}_response.json")["results"]
    for query, result in zip(queries, results, strict=True):
        if query["package"]["name"] == component.name:
            records = [load(osv / "vulns" / f"{v['id']}.json") for v in result.get("vulns", [])]
            converted = (vulnerability_from_osv(r, component) for r in records)
            return [Finding(component, v) for v in merge_duplicates(v for v in converted if v)]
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


def malicious(severity: Severity = Severity.UNKNOWN) -> Finding:
    """Like MAL-2023-462: no severity, no CVSS score, a GHSA alias."""
    return finding(
        "MAL-2023-462", aliases=("GHSA-xv2f-5jw4-v95m",), severity=severity, name="fsevents"
    )


def ids(findings: tuple[Finding, ...] | list[Finding]) -> list[str]:
    return [f.vulnerability.id for f in findings]


# --- KEV marking ---


def test_recorded_kev_match_by_alias() -> None:
    findings = recorded_findings(SYSTEMINFORMATION, "querybatch_kev")

    assert ids([f for f in mark_kev(findings, recorded_kev()) if f.in_kev]) == [
        "GHSA-2m8v-572m-ff2v"
    ]
    assert not any(f.in_kev for f in mark_kev(findings, KevCatalog(frozenset(), error="down")))


@pytest.mark.parametrize(
    "candidate",
    [finding("CVE-2021-21315"), finding(aliases=(" cve-2021-21315",))],
    ids=["by id", "by alias, case and spaces ignored"],
)
def test_kev_match_by_id_or_alias(candidate: Finding) -> None:
    (marked,) = mark_kev([candidate], recorded_kev())

    assert marked.in_kev
    assert candidate.in_kev is False  # the input is not changed


# --- Fix available ---


def test_upgrade_target_on_recorded_data() -> None:
    # GHSA-v845: fixed in 2.0.6 and 1.26.17; 1.26.4 is installed.
    findings = recorded_findings(URLLIB3, "querybatch")
    cookie_leak = next(f for f in findings if f.vulnerability.id == "GHSA-v845-jxx5-vc9f")

    assert upgrade_target(cookie_leak) == "1.26.17"
    assert has_fix(cookie_leak)


@pytest.mark.parametrize(
    ("version", "fixed", "target"),
    [
        ("1.0.0", ("2.0.0", "1.2.0", "1.10.0"), "1.2.0"),  # the lowest newer version
        ("2.0.3", ("1.26.17",), None),  # a fix on an older release line is no fix
        ("1.0.0", (), None),
        ("4.17.15", ("4.17.9", "4.17.21"), "4.17.21"),
        ("1.0.0", ("not-a-version",), "not-a-version"),  # uncomparable: a possible fix
        ("weird-build", ("1.0.1",), "1.0.1"),
        (None, ("1.4.0", "1.2.0"), "1.2.0"),  # unpinned: every fixed version is possible
        ("1.0.0", ("zzz-unknown", "1.5.0"), "1.5.0"),  # comparable versions preferred
    ],
)
def test_upgrade_target(version: str | None, fixed: tuple[str, ...], target: str | None) -> None:
    candidate = finding(version=version, fixed=fixed)

    assert upgrade_target(candidate) == target
    assert has_fix(candidate) is (target is not None)


# --- Ranking and counting ---


def test_ranking_order() -> None:
    findings = [
        finding("UNKNOWN", severity=Severity.UNKNOWN),
        finding("HIGH-LABEL", severity=Severity.HIGH),
        finding("HIGH-7", severity=Severity.HIGH, score=7.5),
        finding("CRITICAL", severity=Severity.CRITICAL, score=9.8),
        finding("KEV-LOW", severity=Severity.LOW, in_kev=True),
        finding("HIGH-8", severity=Severity.HIGH, score=8.1),
        malicious(),
    ]

    assert ids(rank_findings(findings)) == [
        "MAL-2023-462",
        "KEV-LOW",
        "CRITICAL",
        "HIGH-8",
        "HIGH-7",
        "HIGH-LABEL",
        "UNKNOWN",
    ]


def test_ties_are_broken_by_package_then_version_then_id() -> None:
    findings = [
        finding("SYNTHETIC-1", name="bbb"),
        finding("SYNTHETIC-2", name="aaa", version="2.0"),
        finding("SYNTHETIC-Z", name="aaa", version="1.0"),
        finding("SYNTHETIC-A", name="aaa", version="1.0"),
    ]

    assert ids(rank_findings(findings)) == [
        "SYNTHETIC-A",
        "SYNTHETIC-Z",
        "SYNTHETIC-2",
        "SYNTHETIC-1",
    ]


def test_score_findings_marks_then_ranks_recorded_data() -> None:
    scored = score_findings(recorded_findings(SYSTEMINFORMATION, "querybatch_kev"), recorded_kev())

    assert (scored[0].vulnerability.id, scored[0].in_kev) == ("GHSA-2m8v-572m-ff2v", True)
    assert scored[1].vulnerability.severity is Severity.CRITICAL


def test_counts() -> None:
    findings = [finding(severity=Severity.HIGH), finding(severity=Severity.HIGH), malicious()]

    assert list(count_by_severity(findings).items()) == [
        (Severity.CRITICAL, 0),
        (Severity.HIGH, 2),
        (Severity.MEDIUM, 0),
        (Severity.LOW, 0),
        (Severity.UNKNOWN, 0),  # the malicious finding is counted apart
    ]
    assert malicious_findings(findings) == (findings[2],)
    recorded = count_by_severity(recorded_findings(URLLIB3, "querybatch"))
    assert sum(recorded.values()) == 11
    assert recorded[Severity.UNKNOWN] == 0  # every PYSEC twin without a score got its GHSA score


def test_labels_and_unknown_findings() -> None:
    unknown, high = finding(severity=Severity.UNKNOWN), finding(severity=Severity.HIGH)

    assert [severity_label(f) for f in (malicious(), unknown, high)] == [
        "MALICIOUS",
        "UNKNOWN",
        "HIGH",
    ]
    assert unknown_findings([high, malicious(), unknown]) == (unknown,)


# --- Thresholds and the --fail-on gate (decision D20) ---


@pytest.mark.parametrize(
    ("severity", "threshold", "expected"),
    [
        (Severity.CRITICAL, Severity.CRITICAL, True),
        (Severity.HIGH, Severity.CRITICAL, False),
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


@pytest.mark.parametrize(
    ("candidate", "threshold", "fails"),
    [
        (finding(severity=Severity.CRITICAL), Severity.HIGH, True),
        (finding(severity=Severity.HIGH), Severity.HIGH, True),
        (finding(severity=Severity.MEDIUM), Severity.HIGH, False),
        (finding(severity=Severity.LOW), Severity.MEDIUM, False),
        (finding(severity=Severity.UNKNOWN), Severity.MEDIUM, True),  # strict: unrated fails
        (finding(severity=Severity.UNKNOWN), Severity.LOW, True),
        (finding(severity=Severity.UNKNOWN), Severity.HIGH, False),  # only warned about
        (finding(severity=Severity.UNKNOWN), Severity.CRITICAL, False),
        (finding(severity=Severity.LOW, in_kev=True), Severity.CRITICAL, True),  # KEV: always
        (finding(severity=Severity.UNKNOWN, in_kev=True), Severity.CRITICAL, True),
        (malicious(), Severity.CRITICAL, True),  # malicious: always (D30)
        (malicious(), Severity.HIGH, True),
        (malicious(), Severity.MEDIUM, True),
        (malicious(Severity.LOW), Severity.CRITICAL, True),
    ],
)
def test_failing_findings(candidate: Finding, threshold: Severity, fails: bool) -> None:
    assert failing_findings([candidate], threshold) == ((candidate,) if fails else ())


def test_failing_findings_keep_their_order() -> None:
    first = finding("SYNTHETIC-1", severity=Severity.CRITICAL)
    passing = finding("SYNTHETIC-2", severity=Severity.LOW)
    second = finding("SYNTHETIC-3", severity=Severity.HIGH)

    assert failing_findings([first, passing, second], Severity.HIGH) == (first, second)
