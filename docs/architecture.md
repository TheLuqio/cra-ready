# Architecture

This document describes how CRA Ready is built: its layers and modules, how data moves
through a scan, how it uses the network and the cache, and how it is tested. The reasons
behind each choice are recorded in [`decisions.md`](decisions.md) (D1 to D30); the
specification is [`PROJECT_SPEC.md`](PROJECT_SPEC.md).

## Overview

CRA Ready is a command-line tool written in Python. One command, `craready scan PATH`,
reads a project's dependency files, builds a CycloneDX SBOM, looks up every component on
OSV.dev, checks the findings against the CISA KEV catalogue, runs five readiness checks and
writes the SBOM and a report. Three design rules shape the code:

1. **Layers depend only downwards.** A module imports only from lower layers.
2. **Most of the code is pure.** Parsing, SBOM building, scoring, the checks, the
   remediation advice and the report rendering use no network and write no files, so they
   are tested with plain inputs and outputs.
3. **The network sits at the edge.** Only `osv_client.py` and `kev.py` send requests, and
   only through `fetch.py`. Every response goes through the cache, and a network error
   never crashes a scan: it makes the scan incomplete, and the report says so.

## Layers and modules

All modules are in `src/craready/`. Each layer may import only from the layers above it in
this table; `tests/test_layers.py` checks this for every module.

| Layer | Module | Responsibility | Pure |
|---|---|---|---|
| 0. Constants | `config.py` | Every tunable value: API URLs, cache expiry, CVSS bands, exit codes | yes |
| 1. Data | `models.py` | The frozen dataclasses and enums that move between layers (D1) | yes |
| 2. Building blocks | `parsers/requirements_txt.py`, `parsers/npm_lock.py` | Dependency files to components and parse warnings (D2, D5, D7 to D9) | yes |
| | `sbom.py` | Build the CycloneDX 1.5 SBOM and validate it against the bundled schema (D3, D4, D10) | yes |
| | `osv_records.py` | OSV.dev advisory records to `Vulnerability` objects: severity, CVSS, fixed versions, merging duplicates (D13 to D15) | yes |
| | `scoring.py` | KEV marking, fix availability, ranking, counting, the `--fail-on` gate, malicious packages (D19, D20, D30) | yes |
| | `cache.py` | SQLite cache of API responses, 24 hours (D11) | no: a local file |
| | `fetch.py` | HTTP transport: JSON requests with one retry (D16) | no: network |
| 3. Services and rules | `osv_client.py` | Look up components on OSV.dev, through the cache (D17) | no: network |
| | `kev.py` | Load the CISA KEV catalogue, through the cache (D18) | no: network |
| | `cra_checks.py` | Checks C1 to C5 and the verdict (D21, D22, D30) | yes |
| | `remediation.py` | "What to fix first": one upgrade per package (D26) | yes |
| 4. Pipeline and output | `scanner.py` | One scan from start to finish (D23) | no: reads the input files |
| | `report/render.py` and `report/templates/report.html.j2` | The JSON and HTML reports (D25) | yes: returns strings |
| 5. Entry point | `cli.py` | The `craready` command; creates the client and the cache, writes the files, sets the exit code (D24, D27) | no |

Two rules go beyond the layers and are checked by `tests/test_architecture.py`:

- Only `osv_client.py` and `kev.py` import `fetch.py`. `cli.py` may import only
  `fetch.make_client`, to create the client (D16, D24).
- Only `fetch.py`, `osv_client.py` and `kev.py` import `httpx`, plus `scanner.py`, which
  uses it only to name the type of the client it passes on (D23).

Two folders of the package hold data, not code: `report/templates/` holds the HTML
template, and `schemas/` holds the official CycloneDX 1.5 JSON schemas with their licence
(D4). Both are installed with the package.

## Data flow of one scan

`scanner.scan_project()` runs these steps in order. Each arrow carries one of the
dataclasses from `models.py`.

```mermaid
flowchart TD
    input["requirements.txt / package-lock.json"] --> parse["parsers: parse each file"]
    parse -- "Component, ParseWarning" --> sbom["sbom: build and validate the SBOM"]
    parse -- "Component" --> osv["osv_client: look up OSV.dev"]
    osv -- "Finding (OsvLookup)" --> score["scoring: mark KEV, rank"]
    kev["kev: load the CISA KEV catalogue"] -- "KevCatalog" --> score
    sbom -- "schema problems" --> checks["cra_checks: C1 to C5, verdict"]
    score -- "Finding" --> checks
    checks -- "CheckResult, Verdict" --> result["ScanResult"]
    result --> render["report.render: JSON or HTML"]
    result --> gate["cli: console summary and exit code"]
    osv <--> cache[("cache: SQLite")]
    kev <--> cache
```

1. **Find the inputs.** `find_inputs()` accepts a folder (it looks for
   `requirements.txt` and `package-lock.json` at the top level) or one of those files. A
   missing path, an unsupported name or no input at all raises `InputError`, which the CLI
   turns into exit code 2 before the cache is opened.
2. **Parse.** Each file is parsed into `Component` objects. Lines or entries the parser
   cannot use become `ParseWarning`s, tagged with the file name, instead of stopping the
   scan (D2). A file that is not valid at all (broken JSON, an unsupported lockfile
   version, not UTF-8) raises `InputError`.
3. **SBOM.** `build_sbom()` turns the components into a CycloneDX 1.5 document; the serial
   number and timestamp are passed in, so the function stays pure (D3). `validate_sbom()`
   checks it against the official schema.
4. **Look up vulnerabilities.** `find_vulnerabilities()` sends one `querybatch` request per
   1000 pinned components to learn which advisories affect each one, then fetches each
   advisory once. `osv_records.py` converts the records into `Vulnerability` objects and
   merges advisories that share an identifier (D15, D17).
5. **KEV.** `load_kev_catalog()` downloads the CISA catalogue and keeps only its version and
   the set of CVE ids (D18).
6. **Score.** `score_findings()` marks findings whose id or alias is on the KEV list, and
   `rank_findings()` sorts them: malicious packages, then KEV, then severity, then CVSS
   score (D19, D30).
7. **Check.** `run_checks()` evaluates C1 to C5; `verdict()` derives READY, ACTION NEEDED
   or NOT READY. A check whose data could not be fetched is NOT CHECKED, never PASS, so an
   incomplete scan is never READY (D22).
8. **Result.** Everything is collected in a `ScanResult`, with a `Provenance` record (tool
   version, input files, data source, KEV catalogue version, cache use) and any scan
   errors. `scan_project()` returns it with the SBOM as a `ScanOutput`.

The CLI then renders the report, writes the SBOM and the report to the output folder,
prints a short summary and exits with 0, 1, 2 or 3 (D27).

## Data models

All models are frozen dataclasses, so a value cannot change after it is made (D1).

| Model | Holds |
|---|---|
| `Component` | name, version (None if unpinned), ecosystem, whether it is a direct dependency; the purl is computed (D6) |
| `ParseWarning`, `ParseResult` | what a parser could not use; the parser's output |
| `Vulnerability` | id, aliases, summary, severity, CVSS score, vector and source, fixed versions, references; `is_malicious` is computed (D30) |
| `Finding` | a component, a vulnerability and whether it is on the KEV list |
| `OsvLookup`, `KevCatalog` | what the two network services return, including their errors |
| `CheckResult` | check id, title, obligation theme, status (PASS, FAIL, NOT CHECKED) and details |
| `FixAdvice` | the "What to fix first" line for one package |
| `Provenance` | where the result came from |
| `ScanResult`, `ScanOutput` | the whole result; the result plus the SBOM |

Enums: `Ecosystem` (PyPI, npm), `Severity` (CRITICAL to LOW, and UNKNOWN), `CheckStatus`
and `Verdict`.

## Network, cache and failures

- **Transport.** `fetch.py` makes JSON requests with the User-Agent `craready/0.1.0` and a
  30-second timeout. A connection error, a timeout, HTTP 429 or HTTP 5xx is retried once
  after two seconds; anything else fails at once (D16).
- **Cache.** Every response is stored in one SQLite table in
  `~/.cache/craready/cache.sqlite3` for 24 hours: OSV queries keyed by purl, advisories
  by id, and the reduced KEV catalogue (D11, D17, D18). Failures are never cached. If the
  cache file cannot be opened, the CLI uses an in-memory cache and the report says so.
- **Failures.** A failed batch makes its components unchecked; a failed advisory is left
  out; a failed KEV download leaves C2 NOT CHECKED. Each failure becomes one readable line
  in the report's scan errors, the scan counts as incomplete, and the verdict cannot be
  READY. With `--fail-on`, an incomplete scan exits with code 3 unless findings already
  fail the gate (D27).
- **Composition root.** `cli.py` is the only place that creates the real HTTP client and
  the real cache; `scan_project()` receives both (D23, D24). This is what lets every test
  run the full pipeline against fake servers and a temporary cache.

## Reports

`report/render.py` builds one dictionary, `report_data()`, from the `ScanResult`. The JSON
report is that dictionary; the HTML report is the same dictionary passed to a Jinja2
template, so the two formats cannot disagree. The HTML page is self-contained: inline CSS,
no scripts, nothing loaded from elsewhere, a Content Security Policy that allows only
inline styles, autoescaping, and links only for `http` and `https` addresses (D25). The
JSON carries `report_format: 1`, to be increased if its structure changes in a way that
could break its readers.

## Testing

The tests are in `tests/` and run with `pytest --cov=craready`; line coverage of the
package is 100%.

- **Recorded data.** `tests/fixtures/` holds real OSV.dev responses, a trimmed CISA KEV
  feed, sample dependency files for every parser case (normal, empty, comments and blank
  lines, unpinned, malformed) and four small fixture projects (D12). Its README lists the
  origin of every file and the date of the recordings.
- **Fakes, not the network.** `tests/fakes.py` provides fake OSV.dev and CISA servers
  behind `httpx.MockTransport`. An automatic fixture blocks the real HTTP client and
  redirects the cache for every test, and the run fails if the real cache file changed
  (D29).
- **Levels.** Pure modules are tested with plain values; `scanner.py` and the CLI are tested
  end to end on the fixture projects, including failed lookups, retries and every exit
  code.
- **Architecture.** `test_architecture.py` checks the network rule and `test_layers.py`
  the layer rule, both by reading the imports of every module.
- **CI.** GitHub Actions runs ruff and the tests on Python 3.11, 3.12 and 3.13, with every
  action pinned by commit SHA (D28).
- **Evaluation.** `scripts/evaluate.py` and `scripts/comparison.py` scan nine real projects
  and compare the findings with pip-audit and npm audit; they are not part of the package.
  The results are in [`evaluation.md`](evaluation.md).

## Decisions

| Id | Decision |
|---|---|
| D1 | Frozen dataclasses and enums for the data models |
| D2 | Parsers skip malformed lines and report warnings |
| D3 | `sbom.py` is pure, with the serial number and timestamp passed in |
| D4 | The official CycloneDX 1.5 schemas are committed to the repository |
| D5 | The `packaging` library parses `requirements.txt` lines |
| D6 | The package URL (purl) is computed, not stored |
| D7 | Only an exact, single version counts as pinned |
| D8 | `-r` and `-e` lines are reported, not followed |
| D9 | How the npm parser reads the dependency tree |
| D10 | What goes into the SBOM |
| D11 | The response cache is one SQLite table of JSON values |
| D12 | Recorded API responses are stored unmodified, the KEV feed trimmed |
| D13 | OSV records are converted in a pure module, `osv_records.py` |
| D14 | When sources disagree, the highest severity wins |
| D15 | Advisories that share an identifier are merged into one vulnerability |
| D16 | Network requests go through `fetch.py`, with one retry |
| D17 | How the OSV client looks up components |
| D18 | The KEV catalogue is reduced to its CVE ids before caching |
| D19 | Scoring rules: KEV marking, fix availability, ranking and thresholds |
| D20 | Which findings fail the build with `--fail-on` |
| D21 | Check C4 covers every finding that C3 does not |
| D22 | Checks have three states, and missing data is never a pass |
| D23 | One scan pipeline in `scanner.py`, which receives the client and the cache |
| D24 | `cli.py` is the composition root |
| D25 | Report contents, JSON format and HTML safety |
| D26 | "What to fix first": one upgrade per package |
| D27 | Command line, output files and exit codes |
| D28 | GitHub Actions: CI and an example gate, with actions pinned by commit SHA |
| D29 | Tests never touch the real cache or the real network |
| D30 | Malicious-package records are flagged, fail C3 and the gate, and rank first |
