# CRA Ready

[![CI](https://github.com/TheLuqio/cra-ready/actions/workflows/ci.yml/badge.svg)](https://github.com/TheLuqio/cra-ready/actions/workflows/ci.yml)

CRA Ready scans a project's `requirements.txt` and `package-lock.json`, generates a
CycloneDX 1.5 SBOM, checks every component against OSV.dev and the CISA Known Exploited
Vulnerabilities list, and writes an HTML or JSON readiness report for the EU Cyber
Resilience Act with checks C1-C5 and a verdict. It is not legal advice.

![The top of an HTML report: verdict, checks and "What to fix first"](docs/images/report-example.png)

*The top of the HTML report, from a real scan of the `node_app` fixture project.*

## Installation

Requires Python 3.11 or newer. From a checkout of this repository:

```bash
pip install .  # or, for development with pytest and ruff: pip install -e ".[dev]"
```

## Usage

```bash
craready scan path/to/project --format json --fail-on high --output-dir out
```

This writes `out/sbom.cdx.json` and `out/report.json` and prints a summary. The path may
also be a single dependency file; the defaults are `--format html` and the current folder.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Scan finished; no `--fail-on`, or nothing meets it |
| 1 | `--fail-on` triggered: a malicious package, a finding on the CISA KEV list, or a finding at or above the threshold |
| 2 | Invalid usage or input; nothing is written |
| 3 | `--fail-on` given and the scan is incomplete (1 wins if both apply) |

## Documentation

[Specification](docs/PROJECT_SPEC.md) · [Architecture](docs/architecture.md) ·
[Design decisions](docs/decisions.md) · [Evaluation on nine real projects](docs/evaluation.md)
