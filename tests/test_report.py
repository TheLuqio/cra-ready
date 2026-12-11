import json
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest
from fakes import FakeInternet

from craready.cache import ResponseCache
from craready.cra_checks import run_checks, verdict
from craready.models import (
    Component,
    Ecosystem,
    Finding,
    FixAdvice,
    KevCatalog,
    ParseWarning,
    Provenance,
    ScanResult,
    Severity,
    Vulnerability,
)
from craready.report.render import (
    DISCLAIMER,
    cache_summary,
    fix_summary,
    reference_links,
    render_html,
    render_json,
    report_data,
    web_links,
)
from craready.scanner import scan_project

PROJECTS = Path(__file__).parent / "fixtures" / "projects"
SCANNED_AT = datetime(2026, 12, 9, 10, 30, tzinfo=UTC)
PROVENANCE = Provenance(
    tool_version="0.1.0",
    input_files=("requirements.txt",),
    vulnerability_source="OSV.dev",
    kev_catalog_version="2026.12.08",
    cached_results=0,
    fetched_results=2,
)
DEMO = Component("demo-pkg", "1.0.0", Ecosystem.PYPI, is_direct=True)


def vulnerability(**changes: object) -> Vulnerability:
    base = Vulnerability(
        id="SYNTHETIC-1",
        aliases=(),
        summary="A synthetic issue",
        severity=Severity.MEDIUM,
        cvss_score=None,
        fixed_versions=(),
        references=(),
    )
    return replace(base, **changes)  # type: ignore[arg-type]


def result_for(
    findings: tuple[Finding, ...] = (),
    components: tuple[Component, ...] = (DEMO,),
    **changes: object,
) -> ScanResult:
    """A ScanResult whose checks and verdict really follow from its contents."""
    checks = run_checks(components, findings, (), KevCatalog(frozenset(), "2026.12.08"), True)
    base = ScanResult(
        project_name="demo",
        components=components,
        findings=findings,
        checks=checks,
        verdict=verdict(checks),
        scanned_at=SCANNED_AT,
        provenance=PROVENANCE,
    )
    return replace(base, **changes)  # type: ignore[arg-type]


@pytest.fixture
def node_app(tmp_path: Path) -> Iterator[ScanResult]:
    """A real scan of the npm fixture project, which has the recorded KEV match."""
    with ResponseCache(tmp_path / "cache.sqlite3") as cache:
        output = scan_project(
            PROJECTS / "node_app",
            FakeInternet().client(),
            cache,
            sleep=lambda _: None,
            scanned_at=SCANNED_AT,
        )
    yield output.result


# --- JSON ---


def test_json_structure() -> None:
    data = json.loads(render_json(result_for()))

    assert list(data) == [
        "report_format",
        "tool",
        "project",
        "scanned_at",
        "verdict",
        "complete",
        "disclaimer",
        "fail_on",
        "unknown_severity_warning",
        "notices",
        "checks",
        "fix_first",
        "severity_counts",
        "malicious_findings",
        "findings",
        "unpinned_components",
        "parse_warnings",
        "scan_errors",
        "components",
        "provenance",
    ]
    assert data["report_format"] == 1
    assert data["tool"] == {"name": "craready", "version": "0.1.0"}
    assert data["disclaimer"] == DISCLAIMER


def test_json_of_a_recorded_scan(node_app: ScanResult) -> None:
    data = json.loads(render_json(node_app))

    assert data["verdict"] == "NOT READY"
    assert data["complete"] is True
    assert [c["status"] for c in data["checks"]] == ["PASS", "FAIL", "FAIL", "FAIL", "PASS"]
    first = data["findings"][0]
    assert first["id"] == "GHSA-2m8v-572m-ff2v"
    assert "CVE-2021-21315" in first["aliases"]
    assert first["in_kev"] is True
    assert first["package"]["purl"] == "pkg:npm/systeminformation@5.3.0"
    assert first["upgrade_to"] is not None
    assert sum(data["severity_counts"].values()) == len(data["findings"]) == 17


def test_json_check_entries_use_the_spec_wording() -> None:
    c1 = json.loads(render_json(result_for()))["checks"][0]

    assert c1 == {
        "id": "C1",
        "title": "Component inventory",
        "obligation_theme": "Identify and document components in an SBOM "
        "(Annex I, Part II, point (1))",
        "status": "PASS",
        "details": "An SBOM of 1 component was generated and passes CycloneDX 1.5 "
        "schema validation.",
    }


def test_json_time_is_utc() -> None:
    later_in_berlin = datetime(2026, 12, 9, 11, 30, 15, 123, tzinfo=timezone(timedelta(hours=1)))

    data = report_data(result_for(scanned_at=later_in_berlin))

    assert data["scanned_at"] == "2026-12-09T10:30:15Z"


def test_json_keeps_unicode_and_ends_with_newline() -> None:
    finding = Finding(DEMO, vulnerability(summary="Überlauf in “parser”"))

    text = render_json(result_for((finding,)))

    assert "Überlauf in “parser”" in text
    assert text.endswith("}\n")


def test_json_fail_on_is_written_as_typed() -> None:
    assert report_data(result_for(), Severity.HIGH)["fail_on"] == "high"
    assert report_data(result_for())["fail_on"] is None


def test_json_lists_skipped_and_failed_parts() -> None:
    flask = Component("flask", None, Ecosystem.PYPI, is_direct=True)
    result = result_for(
        components=(DEMO, flask),
        warnings=(ParseWarning(7, "Option not followed: -e .", "requirements.txt"),),
        errors=("OSV lookup failed for 1 component(s) (demo-pkg 1.0.0): HTTP 503",),
    )

    data = report_data(result)

    assert data["unpinned_components"] == [
        {
            "name": "flask",
            "version": None,
            "ecosystem": "PyPI",
            "purl": "pkg:pypi/flask",
            "direct": True,
        }
    ]
    assert data["parse_warnings"] == [
        {"file": "requirements.txt", "line": 7, "message": "Option not followed: -e ."}
    ]
    assert data["scan_errors"] == [
        "OSV lookup failed for 1 component(s) (demo-pkg 1.0.0): HTTP 503"
    ]
    assert data["complete"] is False


# --- The UNKNOWN warning (decision D20) ---


@pytest.mark.parametrize("threshold", [Severity.HIGH, Severity.CRITICAL])
def test_unknown_findings_are_warned_about_at_high_and_critical(threshold: Severity) -> None:
    unrated = Finding(DEMO, vulnerability(severity=Severity.UNKNOWN))

    warning = report_data(result_for((unrated,)), threshold)["unknown_severity_warning"]

    assert warning == {
        "message": f"1 finding has no severity rating. With --fail-on {threshold.lower()} "
        "they do not fail the build, so review them by hand.",
        "findings": ["SYNTHETIC-1 in demo-pkg 1.0.0"],
    }


@pytest.mark.parametrize("threshold", [None, Severity.MEDIUM])
def test_no_unknown_warning_when_unknown_findings_fail_or_no_gate(
    threshold: Severity | None,
) -> None:
    # At medium UNKNOWN fails the build; without --fail-on there is no build to fail.
    unrated = Finding(DEMO, vulnerability(severity=Severity.UNKNOWN))

    assert report_data(result_for((unrated,)), threshold)["unknown_severity_warning"] is None


def test_no_unknown_warning_without_unknown_findings() -> None:
    rated = Finding(DEMO, vulnerability(severity=Severity.LOW))

    assert report_data(result_for((rated,)), Severity.HIGH)["unknown_severity_warning"] is None


def test_unknown_warning_counts_in_the_plural() -> None:
    unrated = tuple(
        Finding(DEMO, vulnerability(id=f"SYNTHETIC-{i}", severity=Severity.UNKNOWN))
        for i in range(2)
    )

    warning = report_data(result_for(unrated), Severity.HIGH)["unknown_severity_warning"]

    assert warning["message"].startswith("2 findings have no severity rating.")


# --- Provenance ---


@pytest.mark.parametrize(
    ("cached", "fetched", "sentence"),
    [
        (
            0,
            2,
            "Lookup results: 2 fetched during this scan, 0 reused from the local cache, "
            "which keeps results for up to 24 hours.",
        ),
        (
            5,
            0,
            "Lookup results: 0 fetched during this scan, 5 reused from the local cache, "
            "which keeps results for up to 24 hours.",
        ),
        (0, 0, "No lookup results were available, from the cache or from the network."),
    ],
)
def test_cache_summary(cached: int, fetched: int, sentence: str) -> None:
    provenance = replace(PROVENANCE, cached_results=cached, fetched_results=fetched)

    assert cache_summary(provenance) == sentence


def test_html_provenance_section() -> None:
    html = render_html(result_for(), Severity.HIGH)
    provenance = html[html.index("<h2>Provenance</h2>") :]

    assert "2026-12-09 10:30:00 UTC" in provenance
    assert "craready 0.1.0" in provenance
    assert "requirements.txt" in provenance
    assert "OSV.dev" in provenance
    assert "2026.12.08" in provenance
    assert cache_summary(PROVENANCE) in provenance
    assert "--fail-on high" in provenance


def test_html_provenance_without_kev_version() -> None:
    result = result_for(provenance=replace(PROVENANCE, kev_catalog_version=None))

    assert "<th>CISA KEV catalogue version</th><td>Not available</td>" in render_html(result)


# --- HTML content ---


def test_html_shows_verdict_disclaimer_and_checks(node_app: ScanResult) -> None:
    html = render_html(node_app)

    assert '<p class="verdict not-ready">Verdict: NOT READY</p>' in html
    assert DISCLAIMER in html
    for title, theme in [
        (
            "C1 Component inventory",
            "Identify and document components in an SBOM (Annex I, Part II, point (1))",
        ),
        ("C2 Known exploited", "Reporting of actively exploited vulnerabilities (Article 14)"),
        (
            "C3 Critical / high",
            "No known exploitable vulnerabilities; remediate without delay "
            "(Annex I, Part I, point (2)(a), and Annex I, Part II, point (2))",
        ),
        ("C4 Remaining vulnerabilities", "Remediate without delay (Annex I, Part II, point (2))"),
        ("C5 Pinned versions", "Supports component documentation (Annex I, Part II, point (1))"),
    ]:
        assert f"<td>{title}</td>\n    <td>{theme}</td>" in html
    assert "it is not a CRA obligation itself." in DISCLAIMER
    assert "On the CISA KEV list" in html


def test_advisory_ids_do_not_wrap(node_app: ScanResult) -> None:
    html = render_html(node_app)

    assert ".id { white-space: nowrap; word-break: normal; }" in html
    assert '<code class="id">GHSA-2m8v-572m-ff2v</code>' in html
    assert '<span class="id">CVE-2021-21315</span>' in html


def test_disclaimer_comes_before_the_results() -> None:
    html = render_html(result_for())

    assert html.index(DISCLAIMER) < html.index("<h2>Checks</h2>")


def test_empty_sections_still_appear_and_say_none() -> None:
    html = render_html(result_for())

    for heading in ["Unpinned packages", "Parse warnings", "Scan errors"]:
        section = html[html.index(f">{heading}</h2>") :]
        section = section[: section.index("<h2")]
        assert '<p class="none">None.</p>' in section
    assert "No known vulnerabilities were found." in html


def test_skipped_and_failed_parts_are_listed() -> None:
    flask = Component("flask", None, Ecosystem.PYPI, is_direct=True)
    result = result_for(
        components=(DEMO, flask),
        warnings=(ParseWarning(7, "Option not followed: -e .", "requirements.txt"),),
        errors=("OSV lookup failed: HTTP 503",),
    )

    html = render_html(result)

    assert "<li>flask (PyPI)</li>" in html
    assert "<tr><td>requirements.txt</td><td>7</td><td>Option not followed: -e .</td></tr>" in html
    assert "<li>OSV lookup failed: HTTP 503</li>" in html
    assert "The scan is incomplete." in html
    assert "No known vulnerabilities were found in the lookups that succeeded." in html


def test_complete_scan_has_no_incomplete_notice() -> None:
    assert "The scan is incomplete." not in render_html(result_for())


def test_unknown_warning_is_shown_in_html() -> None:
    unrated = Finding(DEMO, vulnerability(severity=Severity.UNKNOWN))

    html = render_html(result_for((unrated,)), Severity.CRITICAL)

    assert "Findings without a severity rating." in html
    assert "<li>SYNTHETIC-1 in demo-pkg 1.0.0</li>" in html
    assert "Findings without a severity rating." not in render_html(result_for((unrated,)))


def test_fix_column() -> None:
    fixable = Finding(DEMO, vulnerability(id="SYNTHETIC-1", fixed_versions=("1.2.0",)))
    unfixed = Finding(DEMO, vulnerability(id="SYNTHETIC-2"))

    html = render_html(result_for((fixable, unfixed)))

    assert "Upgrade to 1.2.0" in html
    assert "No fix available yet: monitor or mitigate" in html


def test_cvss_source_shown_only_when_from_a_twin_advisory() -> None:
    own = Finding(DEMO, vulnerability(id="SYNTHETIC-1", cvss_score=7.5, cvss_source="SYNTHETIC-1"))
    twin = Finding(DEMO, vulnerability(id="SYNTHETIC-2", cvss_score=8.1, cvss_source="PYSEC-X"))

    html = render_html(result_for((own, twin)))

    assert "CVSS 7.5</small>" in html
    assert "CVSS 8.1 (from PYSEC-X)</small>" in html


def test_template_renders_with_no_components_at_all() -> None:
    html = render_html(result_for(components=()))

    assert "The 0 components in the SBOM." in html


# --- HTML safety (decision D25) ---


def test_advisory_text_is_escaped() -> None:
    hostile = vulnerability(
        id="SYNTHETIC-<i>1</i>",
        summary='<script>alert("x")</script><img src=x onerror=alert(1)>',
    )
    component = Component("<b>evil</b>", "1.0.0", Ecosystem.NPM, is_direct=True)

    html = render_html(result_for((Finding(component, hostile),), components=(component,)))

    assert "<script" not in html
    assert "<img" not in html
    assert "&lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt;" in html
    assert "&lt;b&gt;evil&lt;/b&gt;" in html
    assert "SYNTHETIC-&lt;i&gt;1&lt;/i&gt;" in html


def test_only_web_links_become_links() -> None:
    references = (
        "javascript:alert(1)",
        "JavaScript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "https://github.com/advisories/GHSA-2m8v-572m-ff2v",
    )
    finding = Finding(DEMO, vulnerability(references=references))

    html = render_html(result_for((finding,)))

    assert html.count("<a href=") == 1
    assert '<a href="https://github.com/advisories/GHSA-2m8v-572m-ff2v"' in html
    assert "javascript:" not in html.lower()


def test_quotes_in_a_link_cannot_break_out_of_the_attribute() -> None:
    finding = Finding(DEMO, vulnerability(references=('https://example.com/"onmouseover="x',)))

    html = render_html(result_for((finding,)))

    assert '"onmouseover' not in html
    assert 'href="https://example.com/&#34;onmouseover=&#34;x"' in html


def test_at_most_two_labelled_links_per_finding() -> None:
    references = (
        "https://example.com/blog",
        "https://github.com/lodash/lodash/commit/c4847eb",
        "https://nvd.nist.gov/vuln/detail/CVE-2020-8203",
        "https://github.com/advisories/GHSA-p6mc-m468-83gw",
        "https://www.snyk.io/vuln/SNYK-JS-LODASH-590103",
    )

    html = render_html(result_for((Finding(DEMO, vulnerability(references=references)),)))

    assert html.count("<a href=") == 2
    github = (
        '<a href="https://github.com/advisories/GHSA-p6mc-m468-83gw" '
        'rel="noopener noreferrer">GitHub advisory</a> · '
    )
    nvd = (
        '<a href="https://nvd.nist.gov/vuln/detail/CVE-2020-8203" rel="noopener noreferrer">NVD</a>'
    )
    assert github in html
    assert html.index(github) < html.index(nvd)
    assert " · 3 more in the JSON report" in html


def test_json_keeps_every_reference() -> None:
    references = tuple(f"https://example.com/{i}" for i in range(5)) + ("javascript:x",)

    data = report_data(result_for((Finding(DEMO, vulnerability(references=references)),)))

    assert data["findings"][0]["references"] == list(references)


@pytest.mark.parametrize(
    ("url", "label"),
    [
        ("https://github.com/advisories/GHSA-2m8v-572m-ff2v", "GitHub advisory"),
        ("https://nvd.nist.gov/vuln/detail/CVE-2021-21315", "NVD"),
        (
            "https://github.com/psf/requests/security/advisories/GHSA-9hjg-9r4m-mvj7",
            "Project advisory",
        ),
        ("https://github.com/urllib3/urllib3/releases/tag/2.8.0", "Release notes"),
        ("https://github.com/urllib3/urllib3/commit/c19571de", "Commit"),
        ("https://github.com/psf/requests", "github.com"),
        ("https://www.oracle.com/security-alerts/cpuoct2021.html", "oracle.com"),
        ("https://access.redhat.com/errata/RHSA-2019:2035", "access.redhat.com"),
    ],
)
def test_link_labels(url: str, label: str) -> None:
    assert reference_links([url]) == {"shown": [{"label": label, "url": url}], "more": 0}


def test_duplicate_and_unsafe_references_are_not_counted() -> None:
    url = "https://github.com/advisories/GHSA-1"

    assert reference_links([url, url, "javascript:x"]) == {
        "shown": [{"label": "GitHub advisory", "url": url}],
        "more": 0,
    }


@pytest.mark.parametrize(
    ("url", "allowed"),
    [
        ("https://osv.dev/vulnerability/GHSA-1", True),
        ("http://example.com/advisory", True),
        ("javascript:alert(1)", False),
        ("JAVASCRIPT:alert(1)", False),
        ("data:text/html,hi", False),
        ("vbscript:msgbox", False),
        ("ftp://example.com/file", False),
        ("//example.com/no-scheme", False),
        ("https://", False),
        (" https://example.com/leading-space", False),
        ("java\tscript:alert(1)", False),
        ("https://example.com/\nnext", False),
        ("relative/path", False),
    ],
)
def test_web_links(url: str, allowed: bool) -> None:
    assert web_links([url]) == ([url] if allowed else [])


def test_html_is_self_contained(node_app: ScanResult) -> None:
    html = render_html(node_app)

    assert "<script" not in html
    assert "<link" not in html
    assert " src=" not in html
    assert "@import" not in html
    assert "url(" not in html
    assert (
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'\">"
    ) in html


# --- What to fix first (decision D26) ---


def advice(**changes: object) -> FixAdvice:
    base = FixAdvice(
        component=Component("urllib3", "1.26.4", Ecosystem.PYPI, is_direct=True),
        upgrade_to="1.26.18",
        fixed=3,
        findings=3,
        kev_fixed=0,
        kev_findings=0,
        malicious_findings=0,
        highest_severity=Severity.HIGH,
        crosses_major=False,
    )
    return replace(base, **changes)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("changes", "line"),
    [
        ({}, "urllib3 1.26.4: upgrade to 1.26.18. Fixes all 3 findings."),
        (
            {"fixed": 1, "findings": 1},
            "urllib3 1.26.4: upgrade to 1.26.18. Fixes its only finding.",
        ),
        ({"fixed": 2}, "urllib3 1.26.4: upgrade to 1.26.18. Fixes 2 of 3 findings."),
        (
            {"kev_fixed": 1, "kev_findings": 1},
            "urllib3 1.26.4: upgrade to 1.26.18. Fixes all 3 findings, "
            "including 1 finding on the CISA KEV list.",
        ),
        (
            {"fixed": 2, "kev_findings": 1},
            "urllib3 1.26.4: upgrade to 1.26.18. Fixes 2 of 3 findings. "
            "It does not fix 1 finding on the CISA KEV list.",
        ),
        (
            {"upgrade_to": "2.8.0", "crosses_major": True},
            "urllib3 1.26.4: upgrade to 2.8.0. Fixes all 3 findings. "
            "Major version change (1.x to 2.x): check for breaking changes.",
        ),
        (
            {"upgrade_to": None, "fixed": 0, "findings": 2},
            "urllib3 1.26.4: no fixed version is known yet for its 2 findings; "
            "monitor or mitigate.",
        ),
    ],
)
def test_fix_summary(changes: dict[str, object], line: str) -> None:
    assert fix_summary(advice(**changes)) == line


def test_fix_first_section_follows_the_checks(node_app: ScanResult) -> None:
    html = render_html(node_app)
    section = html[
        html.index("<h2>What to fix first</h2>") : html.index("<h2>Vulnerabilities</h2>")
    ]

    assert html.index("<h2>Checks</h2>") < html.index("<h2>What to fix first</h2>")
    assert section.count("<li>") == 2
    assert section.index("systeminformation 5.3.0") < section.index("lodash 4.17.15")
    assert (
        "<li>systeminformation 5.3.0: upgrade to 5.33.16. Fixes all 12 findings, "
        "including 1 finding on the CISA KEV list.</li>"
    ) in section


def test_fix_first_intro_states_the_order(node_app: ScanResult) -> None:
    text = " ".join(render_html(node_app).split())

    assert (
        "Packages with a malicious release come first, then those with findings on the "
        "CISA KEV list, then those with the most severe findings."
    ) in text


def test_fix_first_in_json(node_app: ScanResult) -> None:
    first = report_data(node_app)["fix_first"][0]

    assert first["package"]["name"] == "systeminformation"
    assert (first["upgrade_to"], first["fixed"], first["kev_fixed"]) == ("5.33.16", 12, 1)
    assert first["summary"].startswith("systeminformation 5.3.0: upgrade to 5.33.16.")


def test_fix_first_without_findings() -> None:
    assert "Nothing to fix: no known vulnerabilities were found." in render_html(result_for())


def test_notices_are_shown_in_both_formats() -> None:
    result = result_for(notices=("The cache file could not be opened.",))

    assert report_data(result)["notices"] == ["The cache file could not be opened."]
    assert (
        '<div class="box warning"><strong>Notice.</strong> '
        "The cache file could not be opened.</div>"
    ) in render_html(result)
    assert "<strong>Notice.</strong>" not in render_html(result_for())


# --- Malicious packages (decision D30) ---

FSEVENTS = Component("fsevents", "1.2.9", Ecosystem.NPM, is_direct=False)


def malicious_result() -> ScanResult:
    """A result with MAL-2023-462: no severity, no CVSS score, a fixed version."""
    malicious = vulnerability(
        id="MAL-2023-462",
        aliases=("GHSA-xv2f-5jw4-v95m",),
        summary="Malicious code in fsevents",
        severity=Severity.UNKNOWN,
        fixed_versions=("1.2.11",),
    )
    return result_for((Finding(FSEVENTS, malicious),), components=(FSEVENTS,))


def test_json_labels_malicious_packages_and_counts_them_apart() -> None:
    data = json.loads(render_json(malicious_result(), Severity.HIGH))

    finding = data["findings"][0]
    assert (finding["severity"], finding["malicious"]) == ("MALICIOUS", True)
    assert data["malicious_findings"] == 1
    assert data["severity_counts"]["UNKNOWN"] == 0
    assert data["unknown_severity_warning"] is None  # it fails the gate, so no warning


def test_json_of_an_ordinary_finding_is_not_malicious() -> None:
    data = json.loads(render_json(result_for((Finding(DEMO, vulnerability()),))))

    assert (data["findings"][0]["malicious"], data["malicious_findings"]) == (False, 0)


def test_what_to_fix_first_says_to_remove_or_replace_a_malicious_release() -> None:
    first = json.loads(render_json(malicious_result()))["fix_first"][0]

    assert first["highest_severity"] == "MALICIOUS"
    assert first["malicious_findings"] == 1
    assert first["summary"] == (
        "fsevents 1.2.9: upgrade to 1.2.11. Fixes its only finding. "
        "This release is reported as a malicious package: remove or replace it."
    )


def test_what_to_fix_first_without_a_fix_still_says_to_remove_it() -> None:
    line = fix_summary(advice(upgrade_to=None, fixed=0, malicious_findings=1))

    assert line.endswith(
        "monitor or mitigate. This release is reported as a malicious package: "
        "remove or replace it."
    )


def test_html_marks_malicious_packages() -> None:
    html = render_html(malicious_result())

    assert '<span class="malicious">Malicious: 1</span>' in html
    assert '<span class="malicious">Malicious package</span>' in html
    assert "MALICIOUS" in html
