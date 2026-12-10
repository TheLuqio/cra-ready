# Evaluation

This document records how CRA Ready performs on real projects (specification, section 7):
what it finds, how long a scan takes, and how its findings compare with `pip-audit` for
Python projects and `npm audit` for Node projects.

## Projects

Nine public projects, each pinned to a commit so the run can be repeated. Their dependency
files are downloaded from GitHub at that commit; they are not part of this repository.

| Key | Project | Branch or tag | Commit | Dependency file | Components | Why it is included |
|---|---|---|---|---|---|---|
| `pygoat` | [adeyosemanputra/pygoat](https://github.com/adeyosemanputra/pygoat) | master | [`2aa4cc14f251`](https://github.com/adeyosemanputra/pygoat/tree/2aa4cc14f251e4a780e94e200aed6b36a5b15c21) | requirements.txt | 32 | deliberately vulnerable |
| `dvpwa` | [anxolerd/dvpwa](https://github.com/anxolerd/dvpwa) | master | [`4a8f4a43fafc`](https://github.com/anxolerd/dvpwa/tree/4a8f4a43fafcc1b304f1b97d0f0a8dea755a7756) | requirements.txt | 20 | deliberately vulnerable |
| `healthchecks` | [healthchecks/healthchecks](https://github.com/healthchecks/healthchecks) | master | [`486b7b191127`](https://github.com/healthchecks/healthchecks/tree/486b7b1911277690937a81568a7751dead47e1d2) | requirements.txt | 15 | well maintained, small |
| `netbox-2.10` | [netbox-community/netbox](https://github.com/netbox-community/netbox) | v2.10.0 | [`91ea12344c73`](https://github.com/netbox-community/netbox/tree/91ea12344c73797fdd9767fd518b842c3efdb62e) | requirements.txt | 23 | old release (December 2020) |
| `netbox-main` | [netbox-community/netbox](https://github.com/netbox-community/netbox) | main | [`4e1cc5dbb988`](https://github.com/netbox-community/netbox/tree/4e1cc5dbb988bed76a0f2eb0d6a660ad29c8112c) | requirements.txt | 45 | the same project today |
| `nodegoat` | [OWASP/NodeGoat](https://github.com/OWASP/NodeGoat) | master | [`c5cb68a7084e`](https://github.com/OWASP/NodeGoat/tree/c5cb68a7084e4ae7dcc60e6a98768720a81841e8) | package-lock.json (v2) | 1091 | deliberately vulnerable |
| `juice-shop` | [juice-shop/juice-shop](https://github.com/juice-shop/juice-shop) | master | [`9fdb1f8f09d1`](https://github.com/juice-shop/juice-shop/tree/9fdb1f8f09d13bf12b18219ace3d8f7c3d77222f) | package-lock.json (v3) | 1104 | deliberately vulnerable, actively maintained |
| `uptime-kuma-1.10` | [louislam/uptime-kuma](https://github.com/louislam/uptime-kuma) | 1.10.0 | [`124c98ce766a`](https://github.com/louislam/uptime-kuma/tree/124c98ce766a0d0ccc45f239fd94e3d61222cf60) | package-lock.json (v2) | 1060 | old release (October 2021) |
| `uptime-kuma-master` | [louislam/uptime-kuma](https://github.com/louislam/uptime-kuma) | master | [`d8e08ffb17a8`](https://github.com/louislam/uptime-kuma/tree/d8e08ffb17a8ce7bfffaf362e303fb4f60be2048) | package-lock.json (v3) | 1182 | the same project today |

Components are counted by CRA Ready's parsers. Every file parses without warnings, and
every Python dependency is pinned. The two pairs (`netbox`, `uptime-kuma`) show what years
of updates change in the same project. One candidate, appsecco/dvna, was left out because
it has no `package-lock.json`.

## Method

The script [`scripts/evaluate.py`](../scripts/evaluate.py) runs every step, so the numbers
below can be reproduced: `fetch` downloads the dependency files, `run` scans the projects
with all tools and saves the results in `evaluation-runs/` (ignored by git), and `summary`
prints the tables below. The comparison itself is in
[`scripts/comparison.py`](../scripts/comparison.py). The comparison tools are installed in
a separate virtual environment; they are not dependencies of CRA Ready.

- **CRA Ready** scans each project with `--format json`. The home folder of every run
  points at a new temporary folder, so each run has its own cache and the user's cache is
  not touched.
- **Scan times:** three runs with an empty cache (cold) and then three runs with the cache
  filled by the last cold run (warm). The tables give the median. Times are wall-clock
  times of the whole command, including Python's start-up.
- **pip-audit** audits exactly the pinned list, without installing anything:
  `pip-audit -r requirements.txt --no-deps --disable-pip --format json`. It runs twice per
  project: with its default service (PyPI) and with `--vulnerability-service osv`. The OSV
  run uses the same data source as CRA Ready, so a difference there comes from the tools'
  logic; a difference that appears only in the PyPI run comes from the data source.
- **npm audit** reads the lockfile without installing anything:
  `npm audit --package-lock-only --json`. It sends the dependency tree to the npm
  registry, which answers from the GitHub Advisory Database.
- **Comparison per finding:** a finding is a (package, vulnerability) pair. Findings of the
  two tools for the same package are the same vulnerability if they share a CVE or GHSA ID,
  aliases included; a finding with neither is matched by its own ID. A package that is
  installed in several versions counts once per vulnerability, because `npm audit` reports
  per package name. Each project then has three counts: found by both tools, found only by
  CRA Ready, and found only by the other tool. Every difference is explained below.

## Run details

- Scan date: 2026-12-10
- CRA Ready: 0.1.0
- Python: 3.13.4
- pip-audit: 2.10.1
- npm: 11.8.0
- Node.js: 24.13.1
- CISA KEV catalogue: 2026.12.09
- Machine: Windows 11; the projects were scanned one after the other

## Results

The tables are printed by `python scripts/evaluate.py summary`.

### Findings and verdicts

| Project | Components | Critical | High | Medium | Low | Unknown | KEV | Verdict |
|---|---|---|---|---|---|---|---|---|
| `pygoat` | 32 | 18 | 93 | 67 | 12 | 0 | 0 | NOT READY |
| `dvpwa` | 20 | 0 | 0 | 0 | 0 | 0 | 0 | READY |
| `healthchecks` | 15 | 0 | 0 | 0 | 0 | 0 | 0 | READY |
| `netbox-2.10` | 23 | 16 | 57 | 31 | 5 | 1 | 1 | NOT READY |
| `netbox-main` | 45 | 0 | 0 | 1 | 0 | 0 | 0 | ACTION NEEDED |
| `nodegoat` | 1091 | 39 | 209 | 100 | 14 | 1 | 0 | NOT READY |
| `juice-shop` | 1104 | 11 | 88 | 59 | 7 | 0 | 0 | NOT READY |
| `uptime-kuma-1.10` | 1060 | 10 | 122 | 96 | 16 | 0 | 1 | NOT READY |
| `uptime-kuma-master` | 1182 | 4 | 27 | 17 | 1 | 0 | 0 | NOT READY |

The severity columns count CRA Ready's findings, one per installed version of a package;
the comparison below counts (package, vulnerability) pairs.

### Scan times (median of three runs, seconds)

| Project | Cold cache | Warm cache | Requests on warm runs | Runs agree |
|---|---|---|---|---|
| `pygoat` | 84.2 | 1.2 | 0 | yes |
| `dvpwa` | 1.7 | 1.3 | 0 | yes |
| `healthchecks` | 1.8 | 1.3 | 0 | yes |
| `netbox-2.10` | 42.6 | 1.1 | 0 | yes |
| `netbox-main` | 2.4 | 1.1 | 0 | yes |
| `nodegoat` | 53.6 | 2.1 | 0 | yes |
| `juice-shop` | 40.3 | 2.1 | 0 | yes |
| `uptime-kuma-1.10` | 50.3 | 2.1 | 0 | yes |
| `uptime-kuma-master` | 21.1 | 2.0 | 0 | yes |

### Comparison per (package, vulnerability)

| Project | Compared with | Both | Only CRA Ready | Only the other tool | Skipped |
|---|---|---|---|---|---|
| `pygoat` | pip-audit (pypi) | 187 | 3 | 0 | 0 |
| `pygoat` | pip-audit (osv) | 190 | 0 | 0 | 0 |
| `dvpwa` | pip-audit (pypi) | 0 | 0 | 0 | 0 |
| `dvpwa` | pip-audit (osv) | 0 | 0 | 0 | 0 |
| `healthchecks` | pip-audit (pypi) | 0 | 0 | 0 | 0 |
| `healthchecks` | pip-audit (osv) | 0 | 0 | 0 | 0 |
| `netbox-2.10` | pip-audit (pypi) | 110 | 0 | 0 | 0 |
| `netbox-2.10` | pip-audit (osv) | 110 | 0 | 0 | 0 |
| `netbox-main` | pip-audit (pypi) | 1 | 0 | 0 | 0 |
| `netbox-main` | pip-audit (osv) | 1 | 0 | 0 | 0 |
| `nodegoat` | npm audit | 219 | 0 | 0 | 0 |
| `juice-shop` | npm audit | 135 | 1 | 0 | 0 |
| `uptime-kuma-1.10` | npm audit | 221 | 0 | 0 | 0 |
| `uptime-kuma-master` | npm audit | 44 | 1 | 0 | 0 |

"Skipped" counts the packages the other tool could not audit; there were none.

### Differences

Five (package, vulnerability) pairs were found by one tool only; all five were found by CRA
Ready and not by the other tool. Each is explained here.

| Project | Compared with | Package | Vulnerability | Explanation |
|---|---|---|---|---|
| `pygoat` | pip-audit (pypi) | oauthlib | GHSA-7984-qgvg-3j9c (CVE-2026-118669) | to be explained |
| `pygoat` | pip-audit (pypi) | oauthlib | GHSA-hj66-6f7g-4r5v (CVE-2026-49264, PYSEC-2026-4113) | to be explained |
| `pygoat` | pip-audit (pypi) | pillow | GHSA-rfgq-q3w2-pmv2 (CVE-2026-112898) | to be explained |
| `juice-shop` | npm audit | messageformat | GHSA-xfqm-j7pc-xrfc (CVE-2025-57349) | to be explained |
| `uptime-kuma-master` | npm audit | vue-i18n | GHSA-mp7h-j8pr-w35w (CVE-2026-144409) | to be explained |
