import json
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
PROVENANCE = Provenance("0.1.0", ("requirements.txt",), "OSV.dev", "2026.12.08", 0, 2)
DEMO = Component("demo-pkg", "1.0.0", Ecosystem.PYPI, is_direct=True)
FLASK = Component("flask", None, Ecosystem.PYPI, is_direct=True)
FSEVENTS = Component("fsevents", "1.2.9", Ecosystem.NPM, is_direct=False)


def vulnerability(**changes: object) -> Vulnerability:
    base = Vulnerability("SYNTHETIC-1", (), "A synthetic issue", Severity.MEDIUM, None, (), ())
    return replace(base, **changes)  # type: ignore[arg-type]


def result_for(
    findings: tuple[Finding, ...] = (),
    components: tuple[Component, ...] = (DEMO,),
    **changes: object,
) -> ScanResult:
    """A ScanResult whose checks and verdict really follow from its contents."""
    checks = run_checks(components, findings, (), KevCatalog(frozenset(), "2026.12.08"), True)
    base = ScanResult("demo", components, findings, checks, verdict(checks), SCANNED_AT, PROVENANCE)
    return replace(base, **changes)  # type: ignore[arg-type]


def with_references(*references: str) -> ScanResult:
    return result_for((Finding(DEMO, vulnerability(references=references)),))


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


@pytest.fixture(scope="module")
def node_app(tmp_path_factory: pytest.TempPathFactory) -> ScanResult:
    """A real scan of the npm fixture project, which has the recorded KEV match."""
    path = tmp_path_factory.mktemp("cache") / "cache.sqlite3"
    with ResponseCache(path) as cache:
        output = scan_project(
            PROJECTS / "node_app", FakeInternet().client(), cache, sleep=lambda _: None,
            scanned_at=SCANNED_AT,
        )  # fmt: skip
    return output.result


def section(html: str, heading: str) -> str:
    start = html.index(f">{heading}</h2>")
    end = html.find("<h2", start)
    return html[start : end if end != -1 else len(html)]


# --- The recorded scan, in both formats ---


def test_json_of_the_recorded_scan(node_app: ScanResult) -> None:
    data = json.loads(render_json(node_app))

    assert (data["verdict"], data["complete"]) == ("NOT READY", True)
    assert [c["status"] for c in data["checks"]] == ["PASS", "FAIL", "FAIL", "FAIL", "PASS"]
    first = data["findings"][0]
    assert (first["id"], first["in_kev"], first["malicious"]) == (
        "GHSA-2m8v-572m-ff2v",
        True,
        False,
    )
    assert "CVE-2021-21315" in first["aliases"]
    assert first["package"]["purl"] == "pkg:npm/systeminformation@5.3.0"
    assert sum(data["severity_counts"].values()) == len(data["findings"]) == 17
    fix = data["fix_first"][0]
    assert (fix["package"]["name"], fix["upgrade_to"], fix["fixed"], fix["kev_fixed"]) == (
        "systeminformation",
        "5.33.16",
        12,
        1,
    )
    assert data["malicious_findings"] == 0


def test_html_of_the_recorded_scan(node_app: ScanResult) -> None:
    html = render_html(node_app)
    fix_first = section(html, "What to fix first")

    assert '<p class="verdict not-ready">Verdict: NOT READY</p>' in html
    assert html.index(DISCLAIMER) < html.index("<h2>Checks</h2>") < html.index(fix_first)
    for check in node_app.checks:  # the wording itself is tested in test_cra_checks.py
        assert (
            f"<td>{check.check_id} {check.title}</td>\n    <td>{check.obligation_theme}</td>"
            in html
        )
    assert "it is not a CRA obligation itself." in DISCLAIMER
    assert "On the CISA KEV list" in html
    # Advisory ids do not wrap.
    assert ".id { white-space: nowrap; word-break: normal; }" in html
    assert '<code class="id">GHSA-2m8v-572m-ff2v</code>' in html
    assert '<span class="id">CVE-2021-21315</span>' in html
    # What to fix first: one line per package, in order, with the order explained.
    assert fix_first.count("<li>") == 2
    assert (
        "<li>systeminformation 5.3.0: upgrade to 5.33.16. Fixes all 12 findings, "
        "including 1 finding on the CISA KEV list.</li>"
    ) in fix_first
    assert fix_first.index("systeminformation") < fix_first.index("lodash 4.17.15")
    assert (
        "Packages with a malicious release come first, then those with findings on the "
        "CISA KEV list, then those with the most severe findings."
    ) in " ".join(fix_first.split())
    # Self-contained (D25).
    for loaded in ("<script", "<link", " src=", "@import", "url("):
        assert loaded not in html
    assert (
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'\">"
    ) in html


# --- JSON ---


def test_json_structure_and_values() -> None:
    later_in_berlin = datetime(2026, 12, 9, 11, 30, 15, 123, tzinfo=timezone(timedelta(hours=1)))
    finding = Finding(DEMO, vulnerability(summary="Überlauf in “parser”"))

    text = render_json(result_for((finding,), scanned_at=later_in_berlin), Severity.HIGH)
    data = json.loads(text)

    assert list(data) == [
        "report_format", "tool", "project", "scanned_at", "verdict", "complete", "disclaimer",
        "fail_on", "unknown_severity_warning", "notices", "checks", "fix_first",
        "severity_counts", "malicious_findings", "findings", "unpinned_components",
        "parse_warnings", "scan_errors", "components", "provenance",
    ]  # fmt: skip
    assert data["report_format"] == 1
    assert data["tool"] == {"name": "craready", "version": "0.1.0"}
    assert (data["disclaimer"], data["fail_on"]) == (DISCLAIMER, "high")
    assert data["scanned_at"] == "2026-12-09T10:30:15Z"  # in UTC
    assert "Überlauf in “parser”" in text and text.endswith("}\n")
    assert data["checks"][0] == {
        "id": "C1",
        "title": "Component inventory",
        "obligation_theme": "Identify and document components in an SBOM "
        "(Annex I, Part II, point (1))",
        "status": "PASS",
        "details": "An SBOM of 1 component was generated and passes CycloneDX 1.5 "
        "schema validation.",
    }
    assert report_data(result_for())["fail_on"] is None


def test_skipped_and_failed_parts_in_both_formats() -> None:
    result = result_for(
        components=(DEMO, FLASK),
        warnings=(ParseWarning(7, "Option not followed: -e .", "requirements.txt"),),
        errors=("OSV lookup failed: HTTP 503",),
        notices=("The cache file could not be opened.",),
    )

    data, html = report_data(result), render_html(result)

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
    assert (data["scan_errors"], data["complete"]) == (["OSV lookup failed: HTTP 503"], False)
    assert data["notices"] == ["The cache file could not be opened."]
    assert "<li>flask (PyPI)</li>" in html
    assert "<tr><td>requirements.txt</td><td>7</td><td>Option not followed: -e .</td></tr>" in html
    assert "<li>OSV lookup failed: HTTP 503</li>" in html
    assert "The scan is incomplete." in html
    assert "No known vulnerabilities were found in the lookups that succeeded." in html
    assert (
        '<div class="box warning"><strong>Notice.</strong> '
        "The cache file could not be opened.</div>"
    ) in html


def test_a_clean_result_shows_every_section() -> None:
    html = render_html(result_for())

    for heading in ["Unpinned packages", "Parse warnings", "Scan errors"]:
        assert '<p class="none">None.</p>' in section(html, heading)
    assert "No known vulnerabilities were found." in html
    assert "Nothing to fix: no known vulnerabilities were found." in html
    assert "The scan is incomplete." not in html
    assert "<strong>Notice.</strong>" not in html
    assert "The 0 components in the SBOM." in render_html(result_for(components=()))


# --- The UNKNOWN warning (decision D20) ---


@pytest.mark.parametrize(
    ("severities", "threshold", "message"),
    [
        (
            [Severity.UNKNOWN],
            Severity.HIGH,
            "1 finding has no severity rating. With --fail-on high",
        ),
        (
            [Severity.UNKNOWN],
            Severity.CRITICAL,
            "1 finding has no severity rating. With --fail-on critical",
        ),
        ([Severity.UNKNOWN] * 2, Severity.HIGH, "2 findings have no severity rating."),
        ([Severity.UNKNOWN], Severity.MEDIUM, None),  # at medium, UNKNOWN fails the build
        ([Severity.UNKNOWN], None, None),  # no build to fail
        ([Severity.LOW], Severity.HIGH, None),
    ],
)
def test_unknown_severity_warning(
    severities: list[Severity], threshold: Severity | None, message: str | None
) -> None:
    findings = tuple(
        Finding(DEMO, vulnerability(id=f"SYNTHETIC-{i}", severity=s))
        for i, s in enumerate(severities)
    )
    result = result_for(findings)

    warning = report_data(result, threshold)["unknown_severity_warning"]
    html = render_html(result, threshold)

    if message is None:
        assert warning is None
        assert "Findings without a severity rating." not in html
    else:
        assert warning["message"].startswith(message)
        assert warning["message"].endswith("they do not fail the build, so review them by hand.")
        assert warning["findings"][0] == "SYNTHETIC-0 in demo-pkg 1.0.0"
        assert "<li>SYNTHETIC-0 in demo-pkg 1.0.0</li>" in html


# --- Provenance ---


@pytest.mark.parametrize(
    ("cached", "fetched", "sentence"),
    [
        (0, 2, "Lookup results: 2 fetched during this scan, 0 reused from the local cache, "
               "which keeps results for up to 24 hours."),
        (5, 0, "Lookup results: 0 fetched during this scan, 5 reused from the local cache, "
               "which keeps results for up to 24 hours."),
        (0, 0, "No lookup results were available, from the cache or from the network."),
    ],
)  # fmt: skip
def test_cache_summary(cached: int, fetched: int, sentence: str) -> None:
    provenance = replace(PROVENANCE, cached_results=cached, fetched_results=fetched)

    assert cache_summary(provenance) == sentence


def test_html_provenance_section() -> None:
    provenance = section(render_html(result_for(), Severity.HIGH), "Provenance")
    without_kev = result_for(provenance=replace(PROVENANCE, kev_catalog_version=None))

    for text in ("2026-12-09 10:30:00 UTC", "craready 0.1.0", "requirements.txt", "OSV.dev",
                 "2026.12.08", cache_summary(PROVENANCE), "--fail-on high"):  # fmt: skip
        assert text in provenance
    assert "<th>CISA KEV catalogue version</th><td>Not available</td>" in render_html(without_kev)


# --- Findings in HTML ---


def test_fix_and_cvss_columns() -> None:
    findings = (
        Finding(
            DEMO,
            vulnerability(fixed_versions=("1.2.0",), cvss_score=7.5, cvss_source="SYNTHETIC-1"),
        ),
        Finding(DEMO, vulnerability(id="SYNTHETIC-2", cvss_score=8.1, cvss_source="PYSEC-X")),
    )

    html = render_html(result_for(findings))

    assert "Upgrade to 1.2.0" in html
    assert "No fix available yet: monitor or mitigate" in html
    assert "CVSS 7.5</small>" in html  # the source is shown only when it is a twin advisory
    assert "CVSS 8.1 (from PYSEC-X)</small>" in html


# --- HTML safety (decision D25) ---


def test_advisory_text_is_escaped() -> None:
    hostile = vulnerability(
        id="SYNTHETIC-<i>1</i>",
        summary='<script>alert("x")</script><img src=x onerror=alert(1)>',
    )
    component = Component("<b>evil</b>", "1.0.0", Ecosystem.NPM, is_direct=True)

    html = render_html(result_for((Finding(component, hostile),), components=(component,)))

    assert "<script" not in html and "<img" not in html
    assert "&lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt;" in html
    assert "&lt;b&gt;evil&lt;/b&gt;" in html
    assert "SYNTHETIC-&lt;i&gt;1&lt;/i&gt;" in html


def test_only_safe_web_links_become_links() -> None:
    html = render_html(
        with_references(
            "javascript:alert(1)",
            "JavaScript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "https://github.com/advisories/GHSA-2m8v-572m-ff2v",
        )
    )
    quoted = render_html(with_references('https://example.com/"onmouseover="x'))

    assert html.count("<a href=") == 1
    assert '<a href="https://github.com/advisories/GHSA-2m8v-572m-ff2v"' in html
    assert "javascript:" not in html.lower()
    assert '"onmouseover' not in quoted  # quotes cannot break out of the attribute
    assert 'href="https://example.com/&#34;onmouseover=&#34;x"' in quoted


def test_at_most_two_labelled_links_but_every_reference_in_json() -> None:
    references = (
        "https://example.com/blog",
        "https://github.com/lodash/lodash/commit/c4847eb",
        "https://nvd.nist.gov/vuln/detail/CVE-2020-8203",
        "https://github.com/advisories/GHSA-p6mc-m468-83gw",
        "https://www.snyk.io/vuln/SNYK-JS-LODASH-590103",
        "javascript:x",
    )

    html = render_html(with_references(*references))

    assert html.count("<a href=") == 2
    github = (
        '<a href="https://github.com/advisories/GHSA-p6mc-m468-83gw" '
        'rel="noopener noreferrer">GitHub advisory</a> · '
    )
    nvd = (
        '<a href="https://nvd.nist.gov/vuln/detail/CVE-2020-8203" rel="noopener noreferrer">NVD</a>'
    )
    assert html.index(github) < html.index(nvd)
    assert " · 3 more in the JSON report" in html
    assert report_data(with_references(*references))["findings"][0]["references"] == list(
        references
    )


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
    # Duplicates and unsafe references are not counted.
    assert reference_links([url, url, "javascript:x"])["more"] == 0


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


MALICIOUS_NOTE = " This release is reported as a malicious package: remove or replace it."


@pytest.mark.parametrize(
    ("changes", "line"),
    [
        ({}, "upgrade to 1.26.18. Fixes all 3 findings."),
        ({"fixed": 1, "findings": 1}, "upgrade to 1.26.18. Fixes its only finding."),
        ({"fixed": 2}, "upgrade to 1.26.18. Fixes 2 of 3 findings."),
        (
            {"kev_fixed": 1, "kev_findings": 1},
            "upgrade to 1.26.18. Fixes all 3 findings, including 1 finding on the CISA KEV list.",
        ),
        (
            {"fixed": 2, "kev_findings": 1},
            "upgrade to 1.26.18. Fixes 2 of 3 findings. "
            "It does not fix 1 finding on the CISA KEV list.",
        ),
        (
            {"upgrade_to": "2.8.0", "crosses_major": True},
            "upgrade to 2.8.0. Fixes all 3 findings. "
            "Major version change (1.x to 2.x): check for breaking changes.",
        ),
        (
            {"upgrade_to": None, "fixed": 0, "findings": 2},
            "no fixed version is known yet for its 2 findings; monitor or mitigate.",
        ),
        (
            {"upgrade_to": None, "fixed": 0, "malicious_findings": 1},
            "no fixed version is known yet for its 3 findings; monitor or mitigate."
            + MALICIOUS_NOTE,
        ),
    ],
)
def test_fix_summary(changes: dict[str, object], line: str) -> None:
    assert fix_summary(advice(**changes)) == "urllib3 1.26.4: " + line


# --- Malicious packages (decision D30) ---


def test_malicious_packages_in_both_formats() -> None:
    data = json.loads(render_json(malicious_result(), Severity.HIGH))
    html = render_html(malicious_result())

    finding = data["findings"][0]
    assert (finding["severity"], finding["malicious"]) == ("MALICIOUS", True)
    assert (data["malicious_findings"], data["severity_counts"]["UNKNOWN"]) == (1, 0)
    assert data["unknown_severity_warning"] is None  # it fails the gate, so no warning
    first = data["fix_first"][0]
    assert (first["highest_severity"], first["malicious_findings"]) == ("MALICIOUS", 1)
    assert first["summary"] == (
        "fsevents 1.2.9: upgrade to 1.2.11. Fixes its only finding." + MALICIOUS_NOTE
    )
    assert '<span class="malicious">Malicious: 1</span>' in html
    assert '<span class="malicious">Malicious package</span>' in html
