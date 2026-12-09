# CRA Ready

CRA Ready is a command-line tool that scans a software project's dependency files, generates
a CycloneDX SBOM, checks the components against OSV.dev and the CISA Known Exploited
Vulnerabilities list, and produces a readiness report for the EU Cyber Resilience Act.

The report states what the tool checked. It is not legal advice and does not say whether a
product is compliant.

Full specification: [`docs/PROJECT_SPEC.md`](docs/PROJECT_SPEC.md).
Design decisions: [`docs/decisions.md`](docs/decisions.md).

## Status

Work in progress (Day 2 of 4). Done so far:

- Project setup (`pyproject.toml`, src layout)
- Data models (`src/craready/models.py`)
- `requirements.txt` parser (`src/craready/parsers/requirements_txt.py`)
- `package-lock.json` parser, lockfile v2 and v3 (`src/craready/parsers/npm_lock.py`)
- CycloneDX 1.5 SBOM generation (`src/craready/sbom.py`), validated in the tests against
  the official schema
- SQLite response cache with 24-hour expiry (`src/craready/cache.py`)
- OSV record conversion: severity from CVSS v3/v4 or the advisory label, fixed versions,
  and merging of duplicate advisories (`src/craready/osv_records.py`)
- OSV.dev client with batching, pagination, caching and one retry on network errors
  (`src/craready/osv_client.py`, `src/craready/fetch.py`)
- CISA KEV catalogue loader with caching (`src/craready/kev.py`)
- Scoring: KEV marking, fix availability, ranking, counts and severity thresholds
  (`src/craready/scoring.py`)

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

- **Day 3, CLI:** if the cache file cannot be opened (for example it is corrupt and
  `ResponseCache` raises `sqlite3.DatabaseError`), scan without a cache and add a warning
  to the report.

## Future work

Ideas outside the current scope (see also section 3 of the specification):

- Follow `-r` / `--requirement` includes in `requirements.txt` (see decision D8).
- Add the dependency graph (which package depends on which) to the SBOM (see decision D10).
