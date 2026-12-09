# CRA Ready

CRA Ready is a command-line tool that scans a software project's dependency files, generates
a CycloneDX SBOM, checks the components against OSV.dev and the CISA Known Exploited
Vulnerabilities list, and produces a readiness report for the EU Cyber Resilience Act.

The report states what the tool checked. It is not legal advice and does not say whether a
product is compliant.

Full specification: [`docs/PROJECT_SPEC.md`](docs/PROJECT_SPEC.md).
Design decisions: [`docs/decisions.md`](docs/decisions.md).

## Status

Work in progress (Day 3 of 4). Done so far:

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
- GitHub Actions: CI for the tool on Python 3.11-3.13 (`.github/workflows/ci.yml`), and
  an example build gate for other projects (`examples/github-action-gate.yml`). Neither
  has run on GitHub yet; they are checked locally (valid YAML, pinned actions)

The `craready` command does not exist yet. It arrives with the CLI on Day 3.

## Setup

Requires Python 3.11 or newer.

```bash
python -m venv .venv
# Windows (PowerShell)
.\.venv\Scripts\Activate.ps1
# macOS / Linux / Git Bash
source .venv/bin/activate        # Git Bash on Windows: source .venv/Scripts/activate

pip install -e ".[dev]"
```

## Running the tests

```bash
pytest --cov=craready
```

The tests never use the network. Sample dependency files and recorded data live in
`tests/fixtures/`. The official CycloneDX 1.5 schemas used to validate generated SBOMs ship
with the tool in `src/craready/schemas/`, with their source, version and licence.
Recorded OSV.dev and CISA KEV responses are described in [`tests/fixtures/README.md`](tests/fixtures/README.md).

## Linting

```bash
ruff check . && ruff format --check .
```

## Planned work

Agreed for a later day of the current plan:

- **Day 3:** full usage documentation in this README.

## Future work

Ideas outside the current scope (see also section 3 of the specification):

- Follow `-r` / `--requirement` includes in `requirements.txt` (see decision D8).
- Add the dependency graph (which package depends on which) to the SBOM (see decision D10).
- "What to fix first": also suggest the best upgrade that stays on the current major
  version, when the best overall one crosses a major version (for urllib3 1.26.4 the
  best is 2.8.0, which fixes all 11 findings; staying on 1.26 fixes 4 of them).
- Let Dependabot keep the pinned GitHub Actions up to date (see decision D28).
