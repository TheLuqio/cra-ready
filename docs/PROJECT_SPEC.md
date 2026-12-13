# CRA Ready — Project Specification

## 1. Problem

The EU Cyber Resilience Act (Regulation (EU) 2024/2847) applies to software and hardware
products sold on the EU market. Vulnerability and incident reporting has applied since
11 September 2026. The remaining obligations, including SBOMs, vulnerability handling and
security updates, apply from 11 December 2027.

Small software companies usually have no security team. They need to know three things:

1. What third-party components are inside our product?
2. Do any of them have known vulnerabilities, and are any actively exploited?
3. Are we on track for the CRA, and what should we fix first?

Existing tools (pip-audit, npm audit, Trivy, Grype, OWASP Dependency-Check) answer
question 2 well, but their output is written for security engineers. None of them gives a
team lead a plain verdict tied to CRA obligations.

## 2. Goal

A command-line tool that scans a project's dependency files and produces:

- a **CycloneDX SBOM** (JSON) of all components
- a **vulnerability list** from the OSV.dev database, ranked by severity
- a flag for vulnerabilities on the **CISA Known Exploited Vulnerabilities (KEV)** list,
  which matter most for CRA reporting
- a **CRA readiness report** (HTML) with a verdict: READY / ACTION NEEDED / NOT READY
- an exit code that lets a **CI pipeline fail the build** on critical findings

## 3. Scope

### In scope

- Inputs: Python `requirements.txt` and Node `package-lock.json` (lockfile v2 and v3)
- `package-lock.json` gives the full dependency tree, including transitive dependencies
- In `requirements.txt`, pinned versions (`==`) are checked; unpinned ones are reported
  as a finding ("version not pinned, cannot verify")
- SBOM output: CycloneDX 1.5, JSON
- Vulnerability data: OSV.dev API (`/v1/querybatch` and `/v1/vulns/{id}`)
- Exploited vulnerabilities: CISA KEV JSON feed, matched by CVE alias
- Severity: CVSS v3 base score where a vector exists, else the advisory's own severity
  label, else UNKNOWN
  *(Changed: CVSS v4 vectors are scored too, and the highest score wins. See D14 in
  `docs/decisions.md`.)*
- Local SQLite cache for API responses (24-hour expiry) so repeated scans are fast
- HTML report via Jinja2, plus a JSON report for machines
- CLI: `craready scan <path> [--format html|json] [--fail-on critical|high|medium]`
  *(Changed: adds `--output-dir DIR` and exit codes 0-3. See D27 in `docs/decisions.md`.)*
- GitHub Actions: CI for the tool itself, and an example workflow that uses it as a gate

### Out of scope (future work)

- Other ecosystems (Maven, Go, Cargo, `poetry.lock`)
- Resolving transitive dependencies for `requirements.txt` without a lockfile
- Container image scanning
- Automatic fixes or pull requests
- Legal advice: the report states what the tool checked, not whether a product is compliant
- Follow `-r` / `--requirement` includes in `requirements.txt` (D8)
- Add the dependency graph (which package depends on which) to the SBOM (D10)
- "What to fix first": also suggest the best upgrade that stays on the current major
  version (for urllib3 1.26.4 the best is 2.8.0, which fixes all 11 findings; staying on
  1.26 fixes 4 of them)
- Let Dependabot keep the pinned GitHub Actions up to date (D28)
- Fetch advisory details in parallel or in bulk: a cold scan sends one request per
  advisory (see `docs/evaluation.md`)
- Report the vue-i18n range error found in the evaluation (GHSA-mp7h-j8pr-w35w) to the
  GitHub Advisory Database (see `docs/evaluation.md`)

## 4. CRA readiness checks

Each check maps to an obligation theme in the CRA. The references below were verified
against the official text of Regulation (EU) 2024/2847.

| Check | What the tool tests | Obligation theme |
|---|---|---|
| C1 Component inventory | An SBOM could be generated and passes schema validation | Identify and document components in an SBOM (Annex I, Part II, point (1)) |
| C2 Known exploited | No dependency matches the CISA KEV list | Reporting of actively exploited vulnerabilities (Article 14) |
| C3 Critical / high | No critical or high vulnerability that has a fixed version available | No known exploitable vulnerabilities; remediate without delay (Annex I, Part I, point (2)(a), and Annex I, Part II, point (2)) |
| C4 Medium / low | Count of medium and low vulnerabilities | Remediate without delay (Annex I, Part II, point (2)) |
| C5 Pinned versions | All Python dependencies pinned | Supports component documentation (Annex I, Part II, point (1)) |

Pinning versions (C5) is good practice that supports component documentation; it is not a
CRA obligation itself.

Verdict rules:

- **NOT READY**: C1 fails, or C2 fails, or C3 fails
- **ACTION NEEDED**: C4 has findings, or C5 fails
- **READY**: everything passes

> Note: C4 is widened and renamed "Remaining vulnerabilities" so that unfixed critical or
> high findings and findings of unknown severity are covered; see `docs/decisions.md` D21.
> Checks can also be NOT CHECKED when data is missing, which gives at most ACTION NEEDED;
> see D22. C3 also fails on any malicious-package record (`MAL-` ids); see D30.

## 5. Architecture

```
            ┌─────────────┐
 files ───▶ │   parsers   │  requirements.txt, package-lock.json
            └──────┬──────┘
                   ▼  list[Component]
            ┌─────────────┐
            │    sbom     │ ──▶ sbom.cdx.json
            └──────┬──────┘
                   ▼
            ┌─────────────┐     ┌────────────┐
            │ osv_client  │ ◀──▶│ SQLite     │
            │ kev         │ ◀──▶│ cache      │
            └──────┬──────┘     └────────────┘
                   ▼  list[Finding]
            ┌─────────────┐
            │  scoring    │  severity, fix available, KEV flag
            │  cra_checks │  C1–C5, verdict
            └──────┬──────┘
                   ▼  ScanResult
            ┌─────────────┐
            │   report    │ ──▶ report.html / report.json, exit code
            └─────────────┘
```

Layers only depend downwards. Parsers and scoring are pure functions with no network
access, so they are easy to test. All network access sits in `osv_client.py` and `kev.py`.
*(Changed: OSV records are converted to `Vulnerability` objects, including their severity,
in the pure module `osv_records.py`. See D13 in `docs/decisions.md`.)*
*(Changed: only `osv_client.py` and `kev.py` touch the network, through `fetch.py`; `cli.py`
may import only `fetch.make_client`, to create the client; no other module may import
`fetch.py`. See D16 and D24 in `docs/decisions.md`.)*

### Core data models (`models.py`)

- `Component`: name, version (or None if unpinned), ecosystem (`PyPI` / `npm`), purl,
  is_direct
- `Vulnerability`: id, aliases (CVE ids), summary, severity label, cvss_score,
  fixed_versions, references
- `Finding`: component + vulnerability + in_kev flag
- `CheckResult`: check id, passed, details *(Changed: a status of PASS, FAIL or NOT CHECKED
  replaces `passed`, and the title and obligation theme are included. See D22.)*
- `ScanResult`: project name, components, findings, checks, verdict, scanned_at
  *(Changed: also provenance, parse warnings and scan errors, for the report. See D23.)*

## 6. Repository layout

```
cra-ready/
├── README.md
├── pyproject.toml
├── src/craready/
│   ├── cli.py
│   ├── config.py           # (added: all constants in one place)
│   ├── models.py
│   ├── parsers/
│   │   ├── requirements_txt.py
│   │   └── npm_lock.py
│   ├── sbom.py
│   ├── osv_records.py      # (added: OSV record conversion, see D13)
│   ├── osv_client.py
│   ├── fetch.py            # (added: HTTP transport with one retry, see D16)
│   ├── kev.py
│   ├── cache.py
│   ├── scoring.py
│   ├── cra_checks.py
│   ├── scanner.py          # (added: the scan pipeline, see D23)
│   ├── remediation.py      # (added: "What to fix first", see D26)
│   ├── schemas/            # (added: official CycloneDX 1.5 schemas, see D4)
│   └── report/
│       ├── render.py
│       └── templates/report.html.j2
├── scripts/                # (added: the evaluation, see docs/evaluation.md)
├── tests/
│   ├── fixtures/          # sample dependency files, recorded API responses
│   └── test_*.py
├── docs/
│   ├── PROJECT_SPEC.md
│   ├── decisions.md        # (added: design decisions D1-D30)
│   ├── architecture.md
│   └── evaluation.md
├── examples/
│   └── github-action-gate.yml
└── .github/workflows/ci.yml
```

## 7. Evaluation plan (for the report)

1. Scan 5–10 real open-source projects, mixing Python and Node, including at least one
   older project likely to have known vulnerabilities.
2. For each, record: components found, findings by severity, KEV matches, verdict, scan time
   with and without cache.
3. Compare findings with `pip-audit` (Python) or `npm audit` (Node) on the same projects.
   Explain any differences.
4. Record results in `docs/evaluation.md` and take screenshots of the HTML report.

## 8. Timeline

- **Day 1**: models, both parsers, SBOM generation, tests with fixtures
- **Day 2**: OSV client, KEV matching, SQLite cache, scoring, tests with recorded responses
- **Day 3**: CRA checks, HTML/JSON report, CLI, exit codes, GitHub Actions
- **Day 4**: run the evaluation, README, architecture doc, write the report

## 9. Report outline

1. Introduction: the CRA, its deadlines, why small companies struggle
2. Related tools and the gap this project fills
3. Requirements and scope
4. Architecture and design decisions (CycloneDX, OSV, KEV, caching, layering)
5. Implementation highlights, with code screenshots
6. Testing approach
7. Evaluation results and comparison with existing tools
8. Limitations and future work
9. Conclusion
10. GitHub repository link
