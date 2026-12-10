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

**These results predate decision D30.** All nine projects come from the same run, made
before D30 changed how malicious-package records (`MAL-` IDs) are shown; they were not
scanned again. D30 changes one row: for `nodegoat`, the Unknown column would be 0 and its
one malicious finding (fsevents 1.2.9, MAL-2023-462) would be counted as malicious instead.
Its verdict stays NOT READY. No other project has a `MAL-` finding, so their rows, the scan
times and the comparison are unchanged.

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
Ready and not by the other tool. Each was checked against its entry in the GitHub Advisory
Database (looked up on 2026-12-10): the affected range, the dates and the review status.
All five advisories are reviewed and none is withdrawn. In short: three true findings that
pip-audit's PyPI service did not have yet, one false positive caused by the data, and one
advisory that contradicts itself. None of the five comes from an error in CRA Ready's logic.

| Project | Compared with | Package | Vulnerability | Explanation |
|---|---|---|---|---|
| `pygoat` | pip-audit (pypi) | oauthlib | GHSA-7984-qgvg-3j9c (CVE-2026-118669) | **True finding.** The advisory is reviewed (published 2026-10-30) and its range, `< 4.0.0`, includes the installed version 3.2.2. pip-audit finds it with the OSV service but not with the PyPI service, so it is a difference in data source: PyPI's vulnerability data did not list it at the time of the scan. |
| `pygoat` | pip-audit (pypi) | oauthlib | GHSA-hj66-6f7g-4r5v (CVE-2026-49264, PYSEC-2026-4113) | **True finding.** The advisory is reviewed (published 2026-09-29, updated 10-13) and its range, `>= 0.6.1, <= 3.3.1`, includes the installed version 3.2.2. pip-audit finds it with the OSV service but not with the PyPI service, so it is a difference in data source: PyPI's vulnerability data did not list it at the time of the scan. |
| `pygoat` | pip-audit (pypi) | pillow | GHSA-rfgq-q3w2-pmv2 (CVE-2026-112898) | **True finding.** The advisory is reviewed (published 2026-10-21) and its range, `>= 9.1.0, < 13.0.0`, includes the installed version 12.1.0. pip-audit finds it with the OSV service but not with the PyPI service, so it is a difference in data source: PyPI's vulnerability data did not list it at the time of the scan. |
| `juice-shop` | npm audit | messageformat | GHSA-xfqm-j7pc-xrfc (CVE-2025-57349) | **Not decided: the advisory contradicts itself.** Its range is `< 2.3.0`, which excludes the installed 2.3.0, but its first patched version is 3.0.0-beta.0, which implies 2.3.0 is affected. In the OSV record the range is `introduced: 0, fixed: 3.0.0-beta.0`, so OSV.dev reports 2.3.0; npm audit follows the range. CRA Ready reports what OSV.dev returns; whether 2.3.0 is really affected can only be settled from the package's fix. |
| `uptime-kuma-master` | npm audit | vue-i18n | GHSA-mp7h-j8pr-w35w (CVE-2026-144409) | **False positive, caused by the data source.** The installed 11.4.24 is not affected (see the evidence below). OSV.dev reports it as affected because of how the advisory's unpatched range is stored, not because of CRA Ready's logic. |

#### Evidence for the vue-i18n false positive

The GitHub Advisory Database lists three ranges for `vue-i18n` (looked up on 2026-12-10):

| Range | First patched version |
|---|---|
| `>= 7.0.0, < 9.0.0` | none |
| `>= 9.0.0, <= 11.4.13` | 11.4.14 |
| `>= 12.0.0-alpha.1, <= 12.0.0-alpha.4` | 12.0.0-alpha.5 |

The installed 11.4.24 is in none of them. The OSV record (`api.osv.dev`, modified
2026-12-05) stores the first range as a single event, `{"introduced": "7.0.0"}`, with no
end. The upper bound `< 9.0.0` appears only in `database_specific.last_known_affected_version_range`,
a field that OSV.dev's matching does not use. So OSV.dev treats every version from 7.0.0
upwards as affected. npm audit reads GitHub's ranges directly and does not report it.

CRA Ready deliberately does not work around this. It asks OSV.dev which advisories affect
each installed version (decision D17) and does not evaluate version ranges itself, so it
reports the finding. Adding its own range logic for one data error would make it disagree
with its data source in ways that are hard to test.

The data error was identified and is documented here. Reporting it upstream is future work:
the suggested correction is to give the unpatched range an explicit last affected version,
`<= 8.28.2` (the last 8.x release) instead of `< 9.0.0`, so that the OSV record can end the
range with a `last_affected` event, as the same advisory already does for
`vue-i18n-bridge`.

### KEV matches

Two findings matched the CISA KEV catalogue (version 2026.12.09):

- `netbox-2.10`: pillow 8.0.1, advisory GHSA-j7hp-h8jx-5ppr, matched through its alias
  CVE-2023-4863 (also listed as CVE-2023-5129). The advisory's summary is "libwebp: OOB
  write in BuildHuffmanTable"; older Pillow wheels bundle libwebp. Fixed in Pillow 10.0.1.
- `uptime-kuma-1.10`: vite 2.6.13, advisory GHSA-4r4m-qw57-chr8, CVE-2025-31125. The
  advisory's summary is "Vite has a `server.fs.deny` bypassed for `inline` and `raw` with
  `?import` query". Fixed in 4.5.11, 5.4.16, 6.0.13, 6.1.3 and 6.2.4. npm audit reports the
  same advisory.

### Findings without a severity

- `netbox-2.10`: pillow 8.0.1, PYSEC-2023-175. The record says that Pillow before 10.0.1
  bundles a vulnerable libwebp (CVE-2023-5129, previously CVE-2023-4863). It has no CVSS
  vector and no severity label, so CRA Ready rates it UNKNOWN. It also lists no aliases: the
  CVEs are named only in its text and links. So CRA Ready cannot tell that it is the same
  problem as the KEV finding above (GHSA-j7hp-h8jx-5ppr), and reports both. pip-audit reports
  both too.
- `nodegoat`: fsevents 1.2.9, MAL-2023-462 (alias GHSA-xv2f-5jw4-v95m): "Malicious code in
  fsevents". Records of malicious packages (`MAL-` IDs) describe a compromised release, not a
  weakness, and carry no CVSS score or severity, so the finding is UNKNOWN. npm audit reports
  the same advisory.

  This finding led to decision D30, made after the run: a `MAL-` record is now shown as
  MALICIOUS instead of UNKNOWN, fails check C3 and `--fail-on` at every threshold, and ranks
  first. As noted under the results table, the tables predate D30. `nodegoat` is NOT READY
  either way, because of its critical and high findings.

## Threats to validity

- **Shared data sources.** pip-audit with `--vulnerability-service osv` uses the same data
  source as CRA Ready, and OSV.dev imports the GitHub Advisory Database, which npm audit uses.
  Agreement therefore shows that CRA Ready's logic (parsing, querying, matching, merging
  aliases) is right; it says much less about whether the data itself is complete. Only the
  PyPI service of pip-audit is a partly independent source.
- **Sample.** Nine projects, chosen by hand, in two ecosystems, and scanned on one day. The
  results describe these projects on 2026-12-10; advisories are added and changed daily, so
  a later run will give different numbers.
- **Timing.** Cold-cache times depend on the network and on OSV.dev's response times at the
  moment of the run; they were measured on one machine and one connection. The medians of
  three runs reduce, but do not remove, this noise. Warm-cache times use no network and are
  more stable.
- **Matching.** Findings are matched by CVE and GHSA IDs. Two records for the same problem
  that share no such ID (like PYSEC-2023-175 above) count as two vulnerabilities, in both
  tools.

## Limits found

- **Cold scans grow with the number of advisories.** CRA Ready sends one request per advisory
  to fetch its details, one after the other. `pygoat` has 32 components but 190 advisories,
  and its cold scan takes 84 seconds; `netbox-main` has 45 components and one advisory and
  takes 2.4 seconds. Fetching the details in parallel, or in bulk, is future work.
