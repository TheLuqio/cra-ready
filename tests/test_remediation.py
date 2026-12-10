from dataclasses import replace
from pathlib import Path

import pytest
from fakes import FakeInternet
from packaging.version import Version

from craready.cache import ResponseCache
from craready.models import Component, Ecosystem, Finding, FixAdvice, Severity, Vulnerability
from craready.remediation import fixes, what_to_fix_first
from craready.scanner import scan_project

PROJECTS = Path(__file__).parent / "fixtures" / "projects"
URLLIB3 = Component("urllib3", "1.26.4", Ecosystem.PYPI, is_direct=True)


def finding(
    fixed: tuple[str, ...],
    *,
    component: Component = URLLIB3,
    severity: Severity = Severity.HIGH,
    in_kev: bool = False,
    advisory_id: str = "SYNTHETIC-1",
) -> Finding:
    vulnerability = Vulnerability(advisory_id, (), "", severity, None, fixed, ())
    return Finding(component, vulnerability, in_kev)


def recorded_findings(project: str, tmp_path: Path) -> tuple[Finding, ...]:
    with ResponseCache(tmp_path / "cache.sqlite3") as cache:
        output = scan_project(
            PROJECTS / project, FakeInternet().client(), cache, sleep=lambda _: None
        )
    return output.result.findings


def summary(advice: FixAdvice) -> tuple[str, str | None, int, int, int, bool]:
    return (
        advice.component.name,
        advice.upgrade_to,
        advice.fixed,
        advice.findings,
        advice.kev_fixed,
        advice.crosses_major,
    )


# --- On the recorded data ---


def test_recorded_node_app(tmp_path: Path) -> None:
    advice = what_to_fix_first(recorded_findings("node_app", tmp_path))

    # systeminformation has the KEV finding, so it comes first.
    assert [summary(a) for a in advice] == [
        ("systeminformation", "5.33.16", 12, 12, 1, False),
        ("lodash", "4.18.0", 5, 5, 0, False),
    ]
    assert advice[0].kev_findings == 1
    assert advice[0].highest_severity is Severity.CRITICAL


def test_recorded_python_app(tmp_path: Path) -> None:
    advice = what_to_fix_first(recorded_findings("python_app", tmp_path))

    # Both have HIGH findings; urllib3 has more, so it comes first. Its fixes are on the
    # 2.x line, so the upgrade crosses a major version.
    assert [summary(a) for a in advice] == [
        ("urllib3", "2.8.0", 11, 11, 0, True),
        ("requests", "2.33.0", 5, 5, 0, False),
    ]


# --- When does a version fix a finding ---


@pytest.mark.parametrize(
    ("target", "fixed"),
    [
        ("1.26.18", True),  # the fix on its own line
        ("1.26.20", True),
        ("1.26.17", False),  # below the fix on its own line
        ("2.0.6", False),  # above 1.26.18, but its own line is fixed only in 2.0.7
        ("2.0.7", True),
        ("2.8.0", True),  # no fix named for 2.8, and it is above the 2.0.7 fix
    ],
)
def test_fix_on_each_release_line(target: str, fixed: bool) -> None:
    two_lines = finding(("2.0.7", "1.26.18"))

    assert fixes(Version(target), two_lines) is fixed


def test_a_version_older_than_the_installed_one_is_no_fix() -> None:
    # 1.25.11 is a fix on an older line; it is not newer than the installed 1.26.4.
    assert not fixes(Version("1.30.0"), finding(("1.25.11",)))


# --- Choosing the target ---


def test_the_target_fixing_the_most_findings_wins() -> None:
    findings = [
        finding(("1.26.5",), advisory_id="SYNTHETIC-1"),
        finding(("1.26.18",), advisory_id="SYNTHETIC-2"),
        finding(("2.6.0",), advisory_id="SYNTHETIC-3"),
    ]

    (advice,) = what_to_fix_first(findings)

    assert (advice.upgrade_to, advice.fixed, advice.crosses_major) == ("2.6.0", 3, True)


def test_a_tie_keeps_the_smaller_upgrade() -> None:
    # Both 1.26.18 and 2.0.7 fix both findings; the smaller upgrade is suggested.
    findings = [
        finding(("1.26.18",), advisory_id="SYNTHETIC-1"),
        finding(("1.26.18", "2.0.7"), advisory_id="SYNTHETIC-2"),
    ]
    assert fixes(Version("2.0.7"), findings[0]) and fixes(Version("2.0.7"), findings[1])

    (advice,) = what_to_fix_first(findings)

    assert (advice.upgrade_to, advice.fixed, advice.crosses_major) == ("1.26.18", 2, False)


def test_partly_fixed_package() -> None:
    findings = [
        finding(("1.26.5",), advisory_id="SYNTHETIC-1"),
        finding((), advisory_id="SYNTHETIC-2"),
    ]

    (advice,) = what_to_fix_first(findings)

    assert (advice.upgrade_to, advice.fixed, advice.findings) == ("1.26.5", 1, 2)


def test_no_known_fix() -> None:
    (advice,) = what_to_fix_first([finding(())])

    assert (advice.upgrade_to, advice.fixed, advice.crosses_major) == (None, 0, False)


def test_uncomparable_fixed_versions_are_skipped() -> None:
    (advice,) = what_to_fix_first([finding(("not-a-version", "1.26.5"))])

    assert advice.upgrade_to == "1.26.5"


def test_the_advisory_spelling_of_the_version_is_kept() -> None:
    package = Component("left-pad", "1.0.0", Ecosystem.NPM, is_direct=True)

    (advice,) = what_to_fix_first([finding(("1.1.0-beta.1",), component=package)])

    assert advice.upgrade_to == "1.1.0-beta.1"  # not packaging's "1.1.0b1"


def test_kev_finding_not_fixed_by_the_target() -> None:
    findings = [
        finding(("1.26.5",), advisory_id="SYNTHETIC-1"),
        finding(("1.26.6",), advisory_id="SYNTHETIC-2"),
        finding((), in_kev=True, advisory_id="SYNTHETIC-3"),
    ]

    (advice,) = what_to_fix_first(findings)

    assert (advice.kev_fixed, advice.kev_findings) == (0, 1)


# --- Order ---


def test_kev_packages_come_before_more_severe_ones() -> None:
    low_kev = replace(URLLIB3, name="aaa")
    critical = replace(URLLIB3, name="bbb")
    findings = [
        finding(("2.0.0",), component=critical, severity=Severity.CRITICAL),
        finding(("2.0.0",), component=low_kev, severity=Severity.LOW, in_kev=True),
    ]

    assert [a.component.name for a in what_to_fix_first(findings)] == ["aaa", "bbb"]


def test_then_by_severity_then_by_number_of_findings_then_name() -> None:
    medium = replace(URLLIB3, name="medium")
    high_one = replace(URLLIB3, name="high-one")
    high_two = replace(URLLIB3, name="high-two")
    also_two = replace(URLLIB3, name="also-two")
    findings = [
        finding(("2.0.0",), component=medium, severity=Severity.MEDIUM),
        finding(("2.0.0",), component=high_one),
        *[finding(("2.0.0",), component=high_two, advisory_id=f"S-{i}") for i in range(2)],
        *[finding(("2.0.0",), component=also_two, advisory_id=f"S-{i}") for i in range(2)],
    ]

    assert [a.component.name for a in what_to_fix_first(findings)] == [
        "also-two",
        "high-two",
        "high-one",
        "medium",
    ]


def test_no_findings_no_advice() -> None:
    assert what_to_fix_first([]) == ()


# --- Malicious packages (decision D30) ---


def test_packages_with_a_malicious_release_come_first() -> None:
    fsevents = Component("fsevents", "1.2.9", Ecosystem.NPM, is_direct=False)
    malicious = Finding(
        fsevents,
        Vulnerability("MAL-2023-462", (), "", Severity.UNKNOWN, None, ("1.2.11",), ()),
    )
    kev = finding(("1.26.5",), severity=Severity.CRITICAL, in_kev=True)

    advice = what_to_fix_first([kev, malicious])

    assert [a.component.name for a in advice] == ["fsevents", "urllib3"]
    assert (advice[0].malicious_findings, advice[1].malicious_findings) == (1, 0)
    assert advice[0].upgrade_to == "1.2.11"
