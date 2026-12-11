# CRA Ready

CRA Ready is a command-line tool that scans a software project's dependency files, generates
a CycloneDX SBOM, checks the components against OSV.dev and the CISA Known Exploited
Vulnerabilities list, and produces a readiness report for the EU Cyber Resilience Act.

The report states what the tool checked. It is not legal advice and does not say whether a
product is compliant.

![The top of an HTML report: verdict, checks and "What to fix first"](docs/images/report-example.png)

*The top of the HTML report (verdict, checks and "What to fix first"), from a real scan of the `node_app` fixture project.*

Full specification: [`docs/PROJECT_SPEC.md`](docs/PROJECT_SPEC.md).
Design decisions: [`docs/decisions.md`](docs/decisions.md).
Architecture: [`docs/architecture.md`](docs/architecture.md).
Evaluation on real projects: [`docs/evaluation.md`](docs/evaluation.md).

## How it works

A scan runs in one pipeline, from the dependency files to the report:

1. **Parse.** `requirements.txt` and `package-lock.json` are read into a list of
   components (name, version, ecosystem). Lines the tool cannot use are kept as parse
   warnings instead of being dropped silently.
2. **SBOM.** The components become a CycloneDX 1.5 SBOM, which is validated against the
   official schema that ships with the tool.
3. **OSV.dev.** Every pinned component is looked up on OSV.dev. Duplicate advisories for
   the same problem (for example a GitHub and a PyPI advisory) are merged, and each gets a
   severity from its highest CVSS score, or from its label when there is no score.
4. **KEV.** The CISA Known Exploited Vulnerabilities catalogue is downloaded, and every
   finding whose CVE is on it is marked as known to be exploited.
5. **Scoring.** Findings are ranked (malicious packages first, then KEV, then by
   severity), and for each one the
   tool works out whether a fixed version newer than the installed one exists.
6. **Checks.** Checks C1 to C5 turn the results into PASS, FAIL or NOT CHECKED, and
   the checks decide the verdict: READY, ACTION NEEDED or NOT READY.
7. **Report.** The result is written as an HTML or JSON report next to the SBOM, and the
   exit code tells a CI pipeline whether to fail the build.

Network responses are cached for 24 hours. A failed request is retried once; if it fails
again, the scan carries on, is marked incomplete, and cannot be READY. The reasons behind
each of these choices are recorded in [`docs/decisions.md`](docs/decisions.md).

## Status

All four days of the plan in the specification (section 8) are done, apart from the
written report: the tool works end to end, CI passes on GitHub on Python 3.11, 3.12 and
3.13, it has been evaluated on nine real projects against `pip-audit` and `npm audit`
([`docs/evaluation.md`](docs/evaluation.md)), and its structure is described in
[`docs/architecture.md`](docs/architecture.md). What it contains:

- Project setup (`pyproject.toml`, src layout)
- Data models (`src/craready/models.py`)
- `requirements.txt` parser (`src/craready/parsers/requirements_txt.py`)
- `package-lock.json` parser, lockfile v2 and v3 (`src/craready/parsers/npm_lock.py`)
- CycloneDX 1.5 SBOM generation and validation against the official schema, which ships
  with the tool (`src/craready/sbom.py`)
- SQLite response cache with 24-hour expiry (`src/craready/cache.py`)
- OSV record conversion: severity from CVSS v3/v4 or the advisory label, fixed versions,
  and merging of duplicate advisories (`src/craready/osv_records.py`)
- OSV.dev client with batching, pagination, caching and one retry on network errors
  (`src/craready/osv_client.py`, `src/craready/fetch.py`)
- CISA KEV catalogue loader with caching (`src/craready/kev.py`)
- Scoring: KEV marking, fix availability, ranking, counts, severity thresholds and the
  `--fail-on` rules (`src/craready/scoring.py`)
- CRA readiness checks C1-C5 with PASS / FAIL / NOT CHECKED, and the verdict
  (`src/craready/cra_checks.py`)
- Scan pipeline: finds the input files, runs every step above and records provenance
  (`src/craready/scanner.py`), tested end to end on fixture projects against fake OSV.dev
  and CISA servers
- JSON and HTML reports (`src/craready/report/`): verdict, disclaimer, checks, findings,
  unpinned packages, parse warnings, scan errors, components and provenance. The HTML page
  is self-contained: inline CSS, no scripts, nothing loaded from elsewhere
- "What to fix first": per package, the one upgrade that fixes the most findings
  (`src/craready/remediation.py`)
- Command line: `craready scan PATH [--format html|json] [--fail-on critical|high|medium]
  [--output-dir DIR]`, with exit codes 0-3 (see `craready scan --help`) and a fallback
  to an in-memory cache when the cache file cannot be used (`src/craready/cli.py`)
- GitHub Actions: CI for the tool on Python 3.11-3.13 (`.github/workflows/ci.yml`),
  passing on GitHub, and an example build gate for other projects
  (`examples/github-action-gate.yml`), checked locally but not yet run in another project
- Malicious-package records (`MAL-` IDs) block the build and the verdict (decision D30)
- An architecture test that keeps every module importing only from lower layers
  (`tests/test_layers.py`)
- Evaluation scripts that fetch the nine projects, run all tools and print the tables
  (`scripts/evaluate.py`, `scripts/comparison.py`)

## Installation

Requires Python 3.11 or newer. The tool is not published on PyPI; install it from a
checkout of this repository:

```bash
python -m venv .venv
# Windows (PowerShell)
.\.venv\Scripts\Activate.ps1
# macOS / Linux
source .venv/bin/activate        # Git Bash on Windows: source .venv/Scripts/activate

pip install .            # the tool only
pip install -e ".[dev]"  # for development: editable, with pytest and ruff
```

## Usage

```text
craready scan PATH [--format html|json] [--fail-on critical|high|medium] [--output-dir DIR]
```

| Argument or option | Meaning | Default |
|---|---|---|
| `PATH` | A project folder, or a single `requirements.txt` or `package-lock.json` | (required) |
| `--format` | Format of the report file: `html` or `json` | `html` |
| `--fail-on` | Exit with code 1 when findings reach this severity; see below | not used |
| `--output-dir` | Folder for the output files; created if needed | current folder |

**Inputs.** For a folder, the tool reads `requirements.txt` and `package-lock.json`
(lockfile version 2 or 3) at its top level; subfolders are not searched. A file is read
if it has one of those two names. Only exactly pinned Python requirements (`==` or
`===`, no wildcard) are looked up; unpinned ones are listed in the report and fail
check C5.

**Outputs.** Every finished scan writes two files into the output folder, and prints a
short summary:

- `sbom.cdx.json`: the CycloneDX 1.5 SBOM, validated against the official schema
- `report.html` or `report.json`: the readiness report

**Network and cache.** The tool sends the component names and versions to OSV.dev and
downloads the CISA KEV catalogue. Results are kept for 24 hours in
`~/.cache/craready/cache.sqlite3`, so a repeated scan of the same dependencies is fast
and needs no network within that time. If the cache file cannot be used, the scan runs without it and the report
says so; deleting the file resets it. A failed lookup is retried once and then reported
as a scan error: the scan is then incomplete, and its verdict cannot be READY.

### Examples

```bash
craready scan .                                     # HTML report in the current folder
craready scan path/to/project --format json --output-dir out
craready scan requirements.txt --fail-on high       # build gate: see exit codes below
```

Console output for the `node_app` fixture project, scanned with `--fail-on high`
against the recorded data in `tests/fixtures/` (live results today may differ):

```text
Verdict: NOT READY (node_app)
Findings: 1 critical, 12 high, 3 medium, 1 low, 0 unknown; 1 on the CISA KEV list
Checks: C1 PASS, C2 FAIL, C3 FAIL, C4 FAIL, C5 PASS
Wrote out/sbom.cdx.json and out/report.json
--fail-on high: 13 findings fail the build (exit code 1).
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Scan finished; no `--fail-on`, or nothing meets it |
| 1 | `--fail-on` triggered: a malicious package or a finding on the CISA KEV list (always), or a finding at or above the threshold. With `--fail-on medium`, findings of unknown severity fail too |
| 2 | Invalid usage or input: bad arguments, no dependency file, an unreadable or unsupported file, a broken lockfile, or output files that cannot be written. Nothing is written |
| 3 | `--fail-on` given and the scan is incomplete (OSV.dev or the KEV list could not be reached). If findings also fail the gate, the exit code is 1 |

Without `--fail-on` the exit code is 0 even for an incomplete scan; the console and the
report then say that the results are incomplete. With `--fail-on high` or `critical`,
findings of unknown severity do not fail the build, but the report lists them in a
warning. The reasons are in decisions D20, D27 and D30.

## Using it in CI

[`examples/github-action-gate.yml`](examples/github-action-gate.yml) is a GitHub Actions
workflow for another project: it installs CRA Ready, runs
`craready scan . --fail-on high`, and uploads the report and the SBOM as an artifact even
when the gate fails. Replace `COMMIT_SHA` in its install step with a commit of this
repository that you have reviewed. The example has not yet been run in another project.

## The report

The HTML report is one self-contained page (inline CSS, no scripts, nothing loaded from
elsewhere), so it opens offline and can be kept as a CI artifact. Its sections:

1. **Verdict** and a **disclaimer**: the report states what the tool checked, not
   whether the product complies with the CRA, and is not legal advice
2. **Notices**, when the scan is incomplete, when the cache could not be used, or when
   findings of unknown severity do not fail the chosen `--fail-on` threshold
3. **Checks** C1 to C5, with their obligation theme and status
4. **What to fix first**: per package, the one upgrade that fixes the most findings,
   packages with a malicious release first, then those with KEV findings; upgrades that
   cross a major version are flagged
5. **Vulnerabilities**: every finding with its advisory, severity, CVSS score, fix and
   up to two labelled links
6. **Unpinned packages**, **Parse warnings** and **Scan errors**, each shown even when
   empty, so nothing that was skipped is hidden
7. **Components**: the SBOM inventory
8. **Provenance**: scan date and time, tool version, input files, OSV.dev as the source,
   the KEV catalogue version, cache use, and the build gate

The JSON report has the same content, with `"report_format": 1` and every reference
link. An excerpt from the same scan:

```json
{
  "report_format": 1,
  "project": "node_app",
  "verdict": "NOT READY",
  "complete": true,
  "fail_on": "high",
  "checks": [
    {
      "id": "C2",
      "title": "Known exploited",
      "obligation_theme": "Reporting of actively exploited vulnerabilities (Article 14)",
      "status": "FAIL",
      "details": "1 vulnerability on the CISA KEV list: GHSA-2m8v-572m-ff2v in systeminformation 5.3.0."
    }
  ],
  "fix_first": [
    {
      "upgrade_to": "5.33.16",
      "fixed": 12,
      "findings": 12,
      "kev_fixed": 1,
      "kev_findings": 1,
      "malicious_findings": 0,
      "highest_severity": "CRITICAL",
      "crosses_major": false,
      "summary": "systeminformation 5.3.0: upgrade to 5.33.16. Fixes all 12 findings, including 1 finding on the CISA KEV list."
    }
  ]
}
```

### Checks and verdict

Each check is PASS, FAIL, or NOT CHECKED when the data it needs could not be fetched.

| Check | What the tool tests | Obligation theme |
|---|---|---|
| C1 Component inventory | An SBOM could be generated and passes schema validation | Identify and document components in an SBOM (Annex I, Part II, point (1)) |
| C2 Known exploited | No dependency matches the CISA KEV list | Reporting of actively exploited vulnerabilities (Article 14) |
| C3 Critical / high | No critical or high vulnerability that has a fixed version available, and no malicious package | No known exploitable vulnerabilities; remediate without delay (Annex I, Part I, point (2)(a), and Annex I, Part II, point (2)) |
| C4 Remaining vulnerabilities | No other known vulnerability: medium, low, unknown severity, or critical / high without a fix yet (malicious packages belong to C3) | Remediate without delay (Annex I, Part II, point (2)) |
| C5 Pinned versions | All Python dependencies pinned | Supports component documentation (Annex I, Part II, point (1)) |

- **NOT READY**: C1, C2 or C3 fails
- **ACTION NEEDED**: otherwise, if any check fails or is NOT CHECKED
- **READY**: every check passes

The obligation themes show which area of Regulation (EU) 2024/2847 a check relates to;
they are not a legal assessment. Pinning versions (C5) is good practice that supports
component documentation; it is not a CRA obligation itself.

### Limits

- Only `requirements.txt` and `package-lock.json` are read, and only at the top level of
  the folder; `-r` includes are reported, not followed.
- Unpinned Python requirements cannot be looked up, so their vulnerabilities are unknown.
- Findings are only as complete as OSV.dev's data at the time of the scan.
- "What to fix first" works from the fixed versions named in the advisories; it cannot
  see a vulnerability that was introduced again later (decision D26).

## Development

```bash
pytest --cov=craready                  # tests, with coverage
ruff check . && ruff format --check .  # lint and formatting
```

The tests never use the network or the real cache: a fixture in `tests/conftest.py`
blocks the real HTTP client and redirects the cache for every test, and the run fails if
the real cache file changed (decision D29). Sample dependency files, fixture projects and
recorded OSV.dev and CISA KEV responses live in `tests/fixtures/`; see
[`tests/fixtures/README.md`](tests/fixtures/README.md). The official CycloneDX 1.5 schemas
ship with the tool in `src/craready/schemas/`, with their source, version and licence.

## Future work

Ideas outside the current scope (see also section 3 of the specification):

- Follow `-r` / `--requirement` includes in `requirements.txt` (see decision D8).
- Add the dependency graph (which package depends on which) to the SBOM (see decision D10).
- "What to fix first": also suggest the best upgrade that stays on the current major
  version, when the best overall one crosses a major version (for urllib3 1.26.4 the
  best is 2.8.0, which fixes all 11 findings; staying on 1.26 fixes 4 of them).
- Let Dependabot keep the pinned GitHub Actions up to date (see decision D28).
- Fetch advisory details in parallel or in bulk: a cold scan sends one request per
  advisory, so a project with many advisories is slow (see `docs/evaluation.md`).
- Report the vue-i18n range error found in the evaluation (GHSA-mp7h-j8pr-w35w) to the
  GitHub Advisory Database: its unpatched range `< 9.0.0` should end at `<= 8.28.2`, so
  that OSV.dev stops matching fixed versions (see `docs/evaluation.md`).
