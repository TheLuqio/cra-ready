# Design decisions

One short entry per decision: what was decided, why, and what else was considered.

## D1. Frozen dataclasses and enums for the data models

- **Decision:** every model in `models.py` is a frozen dataclass; fixed value sets (ecosystem,
  severity, verdict) are `StrEnum`s, and collections inside models are tuples.
- **Reason:** no layer can change data another layer relies on, a misspelt `"NOT READY"` fails
  where it is written, and `StrEnum` values still serialise as plain strings.
- **Alternative:** plain dicts (typos go unnoticed) or Pydantic (validation we do not need).

## D2. Parsers skip malformed lines and report warnings

- **Decision:** a parser skips a line it cannot read and returns a warning with its line number
  in `ParseResult`; only a file broken as a whole raises `ParseError`.
- **Reason:** one bad line should not stop the scan of every other dependency, and the report
  still lists what was skipped.
- **Alternative:** stop at the first bad line (simpler, but blocks the whole scan).

## D3. `sbom.py` is pure, with the serial number and timestamp passed in

- **Decision:** `build_sbom()` receives the serial number and timestamp and returns a dict; it
  reads no clock, generates no random values and writes no files.
- **Reason:** the same input always gives the same output, so tests compare exact results.
- **Alternative:** generate both inside the function (tests would need mocking).

## D4. The official CycloneDX 1.5 schemas are committed to the repository

- **Decision:** the official CycloneDX 1.5 schema and the two it references (tag `1.5`, commit
  `c320fc0`) ship unmodified in `src/craready/schemas/`, with their licence and checksums.
  Check C1 validates every SBOM against them at run time. *(Changed: they first lived in
  `tests/fixtures/schemas/`, for the tests only.)* The `date-time` and `uri` formats are not
  checked, as that needs extra packages.
- **Reason:** validation works offline and the schema version cannot change under the tool.
- **Alternative:** fetch the schema when needed (needs the network) or partial own checks.

## D5. The `packaging` library parses `requirements.txt` lines

- **Decision:** each line is parsed with `packaging.requirements.Requirement` and names are
  normalised with `canonicalize_name`; `InvalidRequirement` marks the line malformed (D2).
- **Reason:** `packaging` is the reference implementation of PEP 508 and already handles
  extras, markers and specifiers correctly.
- **Alternative:** a hand-written regex (no dependency, but less reliable and more to test).

## D6. The package URL (purl) is computed, not stored

- **Decision:** `Component.purl` is a read-only property built from name, version and ecosystem.
- **Reason:** one source of truth: a computed purl cannot disagree with the fields beside it.
- **Alternative:** a stored `purl` filled in by each parser (duplicated logic, possible drift).

## D7. Only an exact, single version counts as pinned

- **Decision:** a requirement is pinned only with exactly one `==` or `===` specifier and no
  wildcard; `==1.*`, `>=2.0` and `>=2,<3` give `version=None`.
- **Reason:** lookups need one exact version; a range could install many.
- **Alternative:** check the lowest version a range allows (a guess at what is installed).

## D8. `-r` and `-e` lines are reported, not followed

- **Decision:** `-r`, `-e` and direct URL requirements produce a warning and are not parsed;
  other pip options such as `--hash` are ignored silently.
- **Reason:** parsers are pure and read no other files; the warning says what was not checked.
- **Alternative:** follow `-r` files recursively (file access in the parser; future work).

## D9. How the npm parser reads the dependency tree

- **Decision:** only the `packages` map of a v2/v3 lockfile is read. Top-level entries listed in
  the root's dependency fields are direct; workspace paths and links are skipped; aliases use
  the real package name; repeated name and version pairs become one component.
- **Reason:** `packages` is the full installed tree in v2 and v3, so one code path covers both.
- **Alternative:** also read the v1 `dependencies` section (npm 6 and older; v1 is rejected).

## D10. What goes into the SBOM

- **Decision:** each component is a CycloneDX `library` with its purl as `bom-ref`; npm scopes
  become `group`; unpinned components have no version; no `dependencies` graph.
- **Reason:** the purl is a stable unique key, and the component list is what C1 needs.
- **Alternative:** write the dependency graph (needs parent links; future work).

## D11. The response cache is one SQLite table of JSON values

- **Decision:** `ResponseCache` stores each response as JSON with its fetch time in one SQLite
  table; entries are fresh for 24 hours, and the clock is passed in.
- **Reason:** `sqlite3` is in the standard library and keeps one file; JSON stays readable, and
  a passed-in clock lets tests check expiry exactly.
- **Alternative:** one file per response, or `requests-cache` (hides what came from the cache).

## D12. Recorded API responses are stored unmodified, the KEV feed trimmed

- **Decision:** OSV.dev responses recorded on 2026-12-08 are stored byte for byte; the KEV feed
  is trimmed to five real entries. Synthetic fixtures are kept apart and listed as such.
- **Reason:** real recordings test the code against what the API really returns, including
  twin advisories and commit hashes among fixed versions.
- **Alternative:** hand-written responses only (they test our assumptions, not the format).

## D13. OSV records are converted in a pure module, `osv_records.py` (deviation from the specification)

- **Decision:** `osv_records.py` turns OSV records into `Vulnerability` objects, with the
  severity rules (D14) and merging (D15); `osv_client.py` only fetches and calls it.
- **Reason:** the client must hand over finished models without importing the higher `scoring`
  layer, and the conversion can be tested on recorded files.
- **Alternative:** store raw vectors and let `scoring` fill in severity (half-finished objects).

## D14. When sources disagree, the highest severity wins (deviation from the specification)

- **Decision:** every CVSS v3 and v4 vector of an advisory is scored and the highest wins, then
  the label, else UNKNOWN; merged twins also take the highest. The source and vector are kept.
- **Reason:** recorded scores of one issue fall in different bands; understating can give a
  false READY, while overstating only causes extra review.
- **Alternative:** v3 first, as the spec says (understates both recorded cases), or v4 first.

## D15. Advisories that share an identifier are merged into one vulnerability

- **Decision:** within one component, advisories linked by ids or aliases become one
  vulnerability, with the GitHub advisory's id when there is one and every other id as alias.
- **Reason:** OSV returns GHSA and PYSEC twins, which would double every count.
- **Alternative:** merge only on a shared CVE, drop the twin, or do not merge.

## D16. Network requests go through `fetch.py`, with one retry

- **Decision:** `fetch.py` is the shared transport of `osv_client.py` and `kev.py`. Connection
  errors, timeouts, 429 and 5xx are retried once; then `FetchError` becomes a scan error. The
  client and the pause are passed in. *(Narrowed by D24.)*
- **Reason:** one retry rule, tested once; tests use `httpx.MockTransport` and never wait.
- **Alternative:** copy the code into both modules, or use `tenacity` (a dependency).

## D17. How the OSV client looks up components

- **Decision:** `querybatch` gives advisory ids per component (following page tokens), then each
  unique id is fetched once. Both steps are cached; failures are reported, never cached.
- **Reason:** `querybatch` returns only ids; per-batch errors say exactly what was not checked.
- **Alternative:** one `/v1/query` per component, or fail the whole scan on the first error.

## D18. The KEV catalogue is reduced to its CVE ids before caching

- **Decision:** only the catalogue version and its set of valid CVE ids are cached; a malformed
  entry is skipped, and a failed or broken feed gives an empty catalogue with `error` set.
- **Reason:** about 1,800 ids instead of 1.9 MB keep cache hits fast, and the error lets the
  report say "not checked" instead of "nothing exploited".
- **Alternative:** cache the raw feed, or reject the whole feed for one bad entry.

## D19. Scoring rules: KEV marking, fix availability, ranking and thresholds

- **Decision:** an id or alias in the catalogue marks a finding `in_kev`; a fix is the lowest
  fixed version newer than the installed one; findings rank by KEV, severity, score, then name.
  *(Changed by D30: malicious findings rank first and have no severity count.)*
- **Reason:** a fix on an older release line cannot be applied; a fixed order keeps output stable.
- **Alternative:** "any fixed version listed" (wrong across release lines), or a semver library.

## D20. Which findings fail the build with `--fail-on`

- **Decision:** a finding fails the gate if it is on the KEV list, meets the threshold, or is
  UNKNOWN with the threshold at `medium`; at `high` and `critical` UNKNOWN findings are listed
  in a warning instead. *(Changed by D30: malicious findings always fail.)*
- **Reason:** the gate must not pass what the verdict calls NOT READY, and an unrated finding
  could be anything, but failing on all of them would make the strict thresholds unusable.
- **Alternative:** UNKNOWN never fails, or always fails; KEV follows the threshold.

## D21. Check C4 covers every finding that C3 does not

- **Decision:** C4, "Remaining vulnerabilities", fails on any finding C3 does not cover:
  MEDIUM, LOW, UNKNOWN, or CRITICAL/HIGH without a fix. *(Changed by D30.)*
- **Reason:** otherwise an unfixed critical or unrated finding would pass every check and READY.
- **Alternative:** keep the spec's C4 (leaves that gap), or fail C3 for unfixed findings.

## D22. Checks have three states, and missing data is never a pass

- **Decision:** a check is PASS, FAIL or NOT CHECKED; it is NOT CHECKED only when its data is
  missing and nothing found fails it. NOT READY if C1, C2 or C3 fails; otherwise ACTION NEEDED
  if any check is not PASS; otherwise READY.
- **Reason:** an offline scan must never show READY, and one failed request must not hide a
  finding that was found.
- **Alternative:** pass/fail plus an "incomplete" flag (cannot show which checks it affects).

## D23. One scan pipeline in `scanner.py`, which receives the client and the cache

- **Decision:** `scan_project(path, client, cache)` runs the whole pipeline and returns the
  result and the SBOM; bad input raises `InputError` before any request is sent.
- **Reason:** the pipeline stays apart from argument handling and runs offline in tests.
- **Alternative:** the pipeline inside `cli.py`, or a scanner that creates its own client.

## D24. `cli.py` is the composition root

- **Decision:** only `cli.py` creates the real client (`fetch.make_client()`) and cache; it may
  import nothing else from `fetch.py`, and the architecture test enforces it.
- **Reason:** real network and disk access start in one obvious place; all else uses fakes.
- **Alternative:** re-export `make_client` from `osv_client.py`, or build the client in `cli.py`.

## D25. Report contents, JSON format and HTML safety

- **Decision:** `report_data()` builds one view rendered as JSON (`report_format: 1`) or HTML.
  Themes carry their verified place in Regulation (EU) 2024/2847. *(Changed: no article numbers
  at first.)* The page escapes all text, links only `http(s)`, loads nothing, and sets a CSP.
- **Reason:** one view keeps both formats consistent; advisory text comes from outside the tool.
- **Alternative:** separate code per format, or CSS and scripts from a CDN.

## D26. "What to fix first": one upgrade per package

- **Decision:** one line per package: the fixed version that fixes the most findings, lowest on
  a tie, with KEV and major-version notes. A fix on the target's own release line must be met.
- **Reason:** says what to do, exploited problems first; recorded urllib3 has two fix lines.
- **Alternative:** suggest the highest fixed version, or one line per finding.

## D27. Command line, output files and exit codes

- **Decision:** `craready scan PATH [--format] [--fail-on] [--output-dir]` writes the SBOM and
  the report and prints a summary. Exits: 0 done, 1 gate failed, 2 invalid input, 3 incomplete
  under `--fail-on`. An unusable cache file falls back to memory, with a notice.
- **Reason:** 2 is Click's code for bad usage, and CI can tell "fix it" (1) from "retry" (3).
- **Alternative:** exit 0 for incomplete scans, or one code for every failure.

## D28. GitHub Actions: CI and an example gate, with actions pinned by commit SHA

- **Decision:** CI runs ruff and pytest on Python 3.11 to 3.14; an example gate runs `craready
  scan . --fail-on high`. Actions are pinned by commit SHA, the token is read-only, and
  checkout keeps no credentials. The pins and the permissions are checked by review, not by a test.
- **Reason:** a tag can move to other code, a SHA cannot.
- **Alternative:** version tags such as `@v7`, or Dependabot (future work).

## D29. Tests never touch the real cache or the real network

- **Decision:** an automatic fixture gives every test a temporary cache and a client that raises
  `RealNetworkBlocked`, which is not an `httpx` error. *(Changed: a session-wide check of the
  real cache file was removed.)*
- **Reason:** a test that forgot the fakes fails loudly instead of writing to the user's cache.
- **Alternative:** redirect the cache only where needed, or set the home folder by variable.

## D30. Malicious-package records are flagged, fail C3 and the gate, and rank first

- **Decision:** an id or alias starting with `MAL-` marks a finding malicious: it fails C3 and
  the gate at every threshold, ranks first, says "remove or replace it", and is shown as
  MALICIOUS with its own count. Only `MAL-` records are detected.
- **Reason:** attacker code is as urgent as an exploited flaw, but has no score and often no fix.
- **Alternative:** rate it CRITICAL (an invented band that may still pass), or a check C6.
