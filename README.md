# CRA Ready

CRA Ready is a command-line tool that scans a software project's dependency files, generates
a CycloneDX SBOM, checks the components against OSV.dev and the CISA Known Exploited
Vulnerabilities list, and produces a readiness report for the EU Cyber Resilience Act.

The report states what the tool checked. It is not legal advice and does not say whether a
product is compliant.

Full specification: [`docs/PROJECT_SPEC.md`](docs/PROJECT_SPEC.md).
Design decisions: [`docs/decisions.md`](docs/decisions.md).

## Status

Work in progress (Day 1 of 4). Done so far:

- Project setup (`pyproject.toml`, src layout)
- Data models (`src/craready/models.py`)
- `requirements.txt` parser (`src/craready/parsers/requirements_txt.py`)
- `package-lock.json` parser, lockfile v2 and v3 (`src/craready/parsers/npm_lock.py`)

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
`tests/fixtures/`.

## Linting

```bash
ruff check . && ruff format --check .
```

## Future work

Ideas outside the current scope (see also section 3 of the specification):

- Follow `-r` / `--requirement` includes in `requirements.txt` (see decision D8).
