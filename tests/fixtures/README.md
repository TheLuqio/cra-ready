# Test fixtures

Tests never use the network. Everything they read is in this folder.

| Folder | What it is | Origin |
|---|---|---|
| `requirements/` | Sample `requirements.txt` files | Written by hand |
| `npm/` | Sample `package-lock.json` files | Written by hand |
| `osv/` | OSV.dev API responses | Recorded, unmodified; see below |
| `kev/` | CISA KEV catalogue | Recorded, trimmed; see below |
| `projects/` | Small projects for end-to-end scans (`clean`, `python_app`, `node_app`, `mixed_app`) | Written by hand; see below |

The official CycloneDX 1.5 schemas are not fixtures: they ship with the tool in
[`src/craready/schemas/`](../../src/craready/schemas/README.md) and the tests use that copy.

## Recorded API responses

Recorded on **2026-12-08** with one round of real requests, sent with the User-Agent
`craready/0.1.0` and no other identifying data. Advisory data changes over time, so live
results today may differ from these files; the tests depend only on the files.

### `osv/`: OSV.dev

- **Source:** `https://api.osv.dev/v1/querybatch` and `https://api.osv.dev/v1/vulns/{id}`
- `querybatch_request.json` is the exact body sent to `querybatch`, and
  `querybatch_response.json` is the response. It asks about `requests 2.19.0`,
  `urllib3 1.26.4`, npm `lodash 4.17.15` (all with known vulnerabilities) and
  `packaging 24.1` (no known vulnerabilities on that date).
- `querybatch_kev_request.json` / `querybatch_kev_response.json` ask about npm
  `systeminformation 5.3.0`. One of its advisories, `GHSA-2m8v-572m-ff2v`, has the alias
  `CVE-2021-21315`, which is on the KEV list. This gives a real KEV match on real data.
- `vulns/` holds one `GET /v1/vulns/{id}` response for every advisory id in both
  `querybatch` responses (49 files).
- **All files are unmodified responses.**
- **Licence:** the advisories come from two databases, both under the
  [Creative Commons Attribution 4.0](https://creativecommons.org/licenses/by/4.0/) licence,
  as listed on the [OSV data sources page](https://google.github.io/osv.dev/data/) and in
  each database's own `LICENSE` file:
  - `GHSA-*`: [GitHub Advisory Database](https://github.com/github/advisory-database), CC-BY 4.0
  - `PYSEC-*`: [Python Packaging Advisory Database](https://github.com/pypa/advisory-database)
    (listed by OSV as the Python Software Foundation Database), CC-BY 4.0

### `kev/`: CISA Known Exploited Vulnerabilities catalogue

- **Source:** `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
- **Version:** `catalogVersion` `2026.12.08`, `dateReleased` `2026-12-08T17:37:16.9325Z`,
  1815 entries in the full catalogue.
- **Trimmed:** `kev_trimmed.json` keeps the original header fields and five of the
  original entries, with every field value unchanged: `CVE-2021-21315` (the npm
  `systeminformation` match above), `CVE-2021-44228` and `CVE-2021-45046` (Log4j),
  `CVE-2017-5638` (Apache Struts) and `CVE-2014-6271` (Bash). Two things differ from the
  original: `count` is set to 5 to match the trimmed list, and the file is re-serialised
  with the same 4-space indentation.
- **Licence:** [CC0 1.0](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt),
  public domain, as stated by CISA and in the
  [`cisagov/kev-data`](https://github.com/cisagov/kev-data) repository. Use of the data does
  not imply endorsement by CISA or DHS.

## Synthetic fixtures

Fixtures written by hand to cover cases the recorded data does not contain are kept
separate from the recorded ones and listed here. Every advisory id in them starts with
`SYNTHETIC-`, and URLs point to `example.org`, so they cannot be mistaken for real data.

| File | Covers |
|---|---|
| `osv/synthetic/label_only.json` | Severity label `MODERATE` without a CVSS vector; package name spelled `Demo_Pkg` |
| `osv/synthetic/invalid_vector.json` | Only a malformed CVSS vector, plus a non-CVSS severity type; falls back to the label |
| `osv/synthetic/chain.json` | Three advisories linked A-B and B-C only, for merging alias chains (decision D15) |

A few one-line records are also written inline in the tests themselves, and
`tests/test_osv_client.py` simulates a paginated `querybatch` answer (token
`SYNTHETIC-TOKEN`), because the recorded responses have no pagination.
`tests/test_kev.py` serves a few inline KEV feeds with malformed entries, marked
with the catalogue version `SYNTHETIC`.

## `projects/`: end-to-end scans

Each project uses only packages and versions whose OSV.dev answers are in the recordings,
so a scan never relies on a made-up "no vulnerabilities" answer. `tests/fakes.py` serves
the recordings; anything not recorded counts as "no advisories", so new projects must stay
within the recorded packages.

| Project | Contents | Expected verdict |
|---|---|---|
| `clean/` | `packaging==24.1` | READY |
| `python_app/` | `requests==2.19.0`, `urllib3==1.26.4`, unpinned `flask`, and `-e .` (a parse warning) | NOT READY (C3) |
| `node_app/` | npm `lodash 4.17.15` and `systeminformation 5.3.0` (the KEV match) | NOT READY (C2, C3) |
| `mixed_app/` | `packaging==24.1` and npm `lodash 4.17.15`, one file each | NOT READY (C3) |
