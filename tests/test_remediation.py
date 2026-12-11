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


def numbered(*fixed: tuple[str, ...], **options: object) -> list[Finding]:
    """One finding per fixed-version tuple, with ids SYNTHETIC-0, SYNTHETIC-1, ..."""
    return [finding(f, advisory_id=f"SYNTHETIC-{i}", **options) for i, f in enumerate(fixed)]  # type: ignore[arg-type]


def summary(advice: FixAdvice) -> tuple[str, str | None, int, int, int, bool]:
    return (
        advice.component.name,
        advice.upgrade_to,
        advice.fixed,
        advice.findings,
        advice.kev_fixed,
        advice.crosses_major,
    )


@pytest.mark.parametrize(
    ("project", "expected"),
    [
        # systeminformation has the KEV finding, so it comes first.
        (
            "node_app",
            [
                ("systeminformation", "5.33.16", 12, 12, 1, False),
                ("lodash", "4.18.0", 5, 5, 0, False),
            ],
        ),
        # Both have HIGH findings; urllib3 has more. Its fixes are on the 2.x line.
        (
            "python_app",
            [("urllib3", "2.8.0", 11, 11, 0, True), ("requests", "2.33.0", 5, 5, 0, False)],
        ),
    ],
)
def test_recorded_projects(project: str, expected: list[tuple], tmp_path: Path) -> None:
    with ResponseCache(tmp_path / "cache.sqlite3") as cache:
        output = scan_project(
            PROJECTS / project, FakeInternet().client(), cache, sleep=lambda _: None
        )

    advice = what_to_fix_first(output.result.findings)

    assert [summary(a) for a in advice] == expected
    assert (advice[0].kev_findings, advice[0].highest_severity) == (
        (1, Severity.CRITICAL) if project == "node_app" else (0, Severity.HIGH)
    )


@pytest.mark.parametrize(
    ("target", "installed_fixed", "fixed"),
    [
        ("1.26.18", ("2.0.7", "1.26.18"), True),  # the fix on its own line
        ("1.26.20", ("2.0.7", "1.26.18"), True),
        ("1.26.17", ("2.0.7", "1.26.18"), False),  # below the fix on its own line
        ("2.0.6", ("2.0.7", "1.26.18"), False),  # its own line is fixed only in 2.0.7
        ("2.0.7", ("2.0.7", "1.26.18"), True),
        ("2.8.0", ("2.0.7", "1.26.18"), True),  # no fix named for 2.8, but above 2.0.7
        ("1.30.0", ("1.25.11",), False),  # a fix older than the installed 1.26.4
    ],
)
def test_fixes(target: str, installed_fixed: tuple[str, ...], fixed: bool) -> None:
    assert fixes(Version(target), finding(installed_fixed)) is fixed


@pytest.mark.parametrize(
    ("findings", "expected"),
    [
        # The target fixing the most findings wins.
        (numbered(("1.26.5",), ("1.26.18",), ("2.6.0",)), ("2.6.0", 3, 3, True)),
        # A tie keeps the smaller upgrade: 2.0.7 would also fix both.
        (numbered(("1.26.18",), ("1.26.18", "2.0.7")), ("1.26.18", 2, 2, False)),
        (numbered(("1.26.5",), ()), ("1.26.5", 1, 2, False)),  # partly fixed
        (numbered(()), (None, 0, 1, False)),  # no known fix
        (numbered(("not-a-version", "1.26.5")), ("1.26.5", 1, 1, False)),
    ],
)
def test_choosing_the_target(findings: list[Finding], expected: tuple) -> None:
    (advice,) = what_to_fix_first(findings)

    assert (advice.upgrade_to, advice.fixed, advice.findings, advice.crosses_major) == expected


def test_the_advisory_spelling_of_the_version_is_kept() -> None:
    package = Component("left-pad", "1.0.0", Ecosystem.NPM, is_direct=True)

    (advice,) = what_to_fix_first([finding(("1.1.0-beta.1",), component=package)])

    assert advice.upgrade_to == "1.1.0-beta.1"  # not packaging's "1.1.0b1"


def test_kev_finding_not_fixed_by_the_target() -> None:
    findings = [*numbered(("1.26.5",), ("1.26.6",)), finding((), in_kev=True, advisory_id="K")]

    (advice,) = what_to_fix_first(findings)

    assert (advice.kev_fixed, advice.kev_findings) == (0, 1)


def test_order_malicious_then_kev_then_severity_then_count_then_name() -> None:
    def package(name: str) -> Component:
        return replace(URLLIB3, name=name)

    fsevents = Component("fsevents", "1.2.9", Ecosystem.NPM, is_direct=False)
    malicious = Finding(
        fsevents, Vulnerability("MAL-2023-462", (), "", Severity.UNKNOWN, None, ("1.2.11",), ())
    )
    findings = [
        finding(("2.0.0",), component=package("medium"), severity=Severity.MEDIUM),
        finding(("2.0.0",), component=package("high-one")),
        *numbered(("2.0.0",), ("2.0.0",), component=package("high-two")),
        *numbered(("2.0.0",), ("2.0.0",), component=package("also-two")),
        finding(("2.0.0",), component=package("critical"), severity=Severity.CRITICAL),
        finding(("2.0.0",), component=package("low-kev"), severity=Severity.LOW, in_kev=True),
        malicious,
    ]

    advice = what_to_fix_first(findings)

    assert [a.component.name for a in advice] == [
        "fsevents",
        "low-kev",
        "critical",
        "also-two",
        "high-two",
        "high-one",
        "medium",
    ]
    assert [a.malicious_findings for a in advice[:2]] == [1, 0]
    assert advice[0].upgrade_to == "1.2.11"
    assert what_to_fix_first([]) == ()
