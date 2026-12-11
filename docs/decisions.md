# Design decisions

One short entry per decision: what was decided, why, and what else was considered.

## D1. Frozen dataclasses and enums for the data models

- **Decision:** Every model in `models.py` is a `@dataclass(frozen=True)`. Fixed value sets
  (ecosystems, severity labels, the verdict) are `StrEnum`s. Collections inside models are
  tuples, not lists, so they cannot be changed either.
- **Reason:** Data passes through several layers. Frozen objects cannot be changed on the
  way, so a bug in one layer cannot silently corrupt data another layer relies on. Enums
  turn a misspelled `"NOT READY"` into an error at the point it is written, and `StrEnum`
  values still serialise to plain strings in JSON.
- **Alternative considered:** Plain dicts (no type checking, typos go unnoticed) or Pydantic
  models (validation we do not need, plus an extra dependency).

## D2. Parsers skip malformed lines and report warnings

- **Decision:** A parser skips a line it cannot read and records a warning with the line
  number. Parsers return `ParseResult(components, warnings)`. Only a file that is broken as a
  whole (invalid JSON, unsupported lockfile version) raises `ParseError`.
- **Reason:** One bad line should not stop a whole scan. The report can still list the
  warnings, so nothing is hidden from the user.
- **Alternative considered:** Raise an error on the first bad line. Simpler, but a single
  unusual line would block the scan of every other dependency.

## D3. `sbom.py` is pure, with the serial number and timestamp passed in

- **Decision:** `build_sbom()` takes the serial number (UUID) and timestamp as arguments and
  returns a dict. It does not generate random values, read the clock or write files.
- **Reason:** The same input always gives the same output, so tests can compare exact
  results. Writing the file is the job of a higher layer, which keeps the layering rules in
  the project specification (section 5).
- **Alternative considered:** Generate the UUID and timestamp inside the function. Then tests
  would need mocking or would have to ignore those fields.

## D4. The official CycloneDX 1.5 schemas are committed to the repository

- **Decision:** `bom-1.5.schema.json` and the two schemas it references
  (`spdx.schema.json`, `jsf-0.82.schema.json`) are downloaded once from the CycloneDX
  specification repository at tag `1.5` (commit `c320fc0`) and stored unmodified in
  `tests/fixtures/schemas/`, with the Apache 2.0 licence and SHA-256 checksums in a README.
- **Reason:** Tests validate every generated SBOM against the official schema without any
  network access, and the schema version is fixed so results do not change over time.
- **Limitation:** `jsonschema` checks the `date-time` and `uri` formats only if extra
  packages are installed, so those two formats are not checked. The SBOM timestamp format
  is covered by its own exact-output test instead.
- **Alternative considered:** Fetch the schema during tests (breaks the no-network rule and
  fails offline), or write our own partial checks (weaker than the official schema).
- **Changed on Day 3:** check C1 requires every generated SBOM to pass schema validation
  when the tool runs, not only in the tests. The schemas, their licence and their README
  therefore moved from `tests/fixtures/schemas/` to `src/craready/schemas/` and ship as
  package data; `jsonschema` and `referencing` became runtime dependencies. The pure
  function `sbom.validate_sbom()` loads them with `importlib.resources` (no network, no file
  writes) and returns one readable message per problem. The tests use the same copy, so
  there is only one.

## D5. The `packaging` library parses `requirements.txt` lines

- **Decision:** Each requirement line is parsed with `packaging.requirements.Requirement`.
  Names are normalised with `packaging.utils.canonicalize_name`. An `InvalidRequirement`
  error marks the line as malformed (see D2).
- **Reason:** `packaging` is the reference implementation of the Python requirement format
  (PEP 508), maintained by the Python Packaging Authority. It already handles extras,
  environment markers and version specifiers correctly, which a hand-written regex would
  get wrong in edge cases.
- **Alternative considered:** A custom regex. No extra dependency, but more code to test and
  explain, and less reliable.

## D6. The package URL (purl) is computed, not stored

- **Decision:** `Component.purl` is a read-only property built from the name, version and
  ecosystem, following the purl specification (for example `pkg:npm/%40babel/core@7.24.0`).
- **Reason:** One source of truth. A stored purl could disagree with the name or version
  beside it; a computed one cannot. Both parsers and the SBOM get the same format for free.
- **Alternative considered:** A `purl` field filled in by each parser, as first sketched in
  the specification. That duplicates the formatting logic and allows inconsistent data.

## D7. Only an exact, single version counts as pinned

- **Decision:** A `requirements.txt` line is pinned only if it has exactly one specifier and
  that specifier is `==` or `===` without a wildcard. `==1.*`, `>=2.0` and `>=2,<3` are all
  unpinned (`version=None`).
- **Reason:** Vulnerability lookups need one exact version. Any range could install many
  versions, so the tool cannot say which one is in use and reports it as unpinned instead.
- **Alternative considered:** Check the lowest version a range allows. That guesses at what
  is installed and could report vulnerabilities in a version nobody uses.

## D8. `-r` and `-e` lines are reported, not followed

- **Decision:** `-r`/`--requirement` and `-e`/`--editable` lines, and direct URL
  requirements, produce a warning and are not parsed further. Other pip options such as
  `--index-url` and `--hash` are ignored silently.
- **Reason:** Parsers are pure and do not read other files (see the layering rules in the
  specification). The warning makes sure the user knows some dependencies were not checked.
- **Alternative considered:** Open the referenced file and parse it recursively. Useful, but
  it means file access inside the parser; listed as future work.

## D9. How the npm parser reads the dependency tree

- **Decision:** Only the `packages` map of a v2/v3 lockfile is read. A component is direct
  if it sits at the top level (`node_modules/<name>`) and the root entry lists it under
  `dependencies`, `devDependencies`, `optionalDependencies` or `peerDependencies`. Paths
  outside `node_modules/` (the project and its workspace packages) and `"link": true`
  entries are skipped. For an alias such as `npm:lodash@4.17.21` the real package name from
  the entry's `name` field is used. The same name and version found at several paths
  becomes one component, which is direct if any copy is direct.
- **Reason:** `packages` is the full installed tree in both v2 and v3, so one code path
  covers both. Workspace packages are the user's own code, not third-party components.
  Vulnerability databases know packages by their real name, not the alias.
- **Alternative considered:** Read the older `dependencies` section as well, which would
  add lockfile v1 support. v1 is only written by npm 6 and older, so it is rejected with a
  message asking the user to regenerate the lockfile.

## D10. What goes into the SBOM

- **Decision:** Each component becomes a CycloneDX `library` with `bom-ref` set to its purl.
  A scoped npm name is split into `group` and `name` (`@babel` and `core`). An unpinned
  component has no `version` field and a purl without a version. Repeated purls appear
  once. The SBOM lists components only, without the `dependencies` graph.
- **Reason:** The purl is already unique per package and version, so it makes a stable
  `bom-ref`. Splitting the scope follows the CycloneDX convention used by the official npm
  tooling. Leaving out an unknown version is more honest than inventing one, and the schema
  allows it. The component list is what check C1 needs.
- **Alternative considered:** Also write the `dependencies` graph (which package pulls in
  which). It needs parent links the parsers do not collect yet, so it is future work.

## D11. The response cache is one SQLite table of JSON values

- **Decision:** `ResponseCache` stores each API response as JSON text in one table
  (`key`, `value`, `fetched_at`). An entry is fresh while it is less than 24 hours old
  (`CACHE_MAX_AGE_SECONDS`); an expired entry counts as a miss and is overwritten on the
  next fetch. The default file is `~/.cache/craready/cache.sqlite3`. The clock is passed in,
  and `None` cannot be stored because `get()` returns `None` for a miss.
- **Reason:** `sqlite3` is in the standard library, keeps everything in one file and
  handles concurrent reads safely. JSON keeps stored values readable for debugging. Passing
  the clock in lets tests check expiry exactly without waiting or mocking `time`.
- **Alternative considered:** One JSON file per response (many small files, no atomic
  writes), or a caching library such as `requests-cache` / `hishel` (another dependency,
  and HTTP-level caching would hide from the report whether data came from the cache).

## D12. Recorded API responses are stored unmodified, the KEV feed trimmed

- **Decision:** OSV.dev responses were recorded once (2026-12-08) and are stored byte for
  byte, with the request bodies that produced them. The 1.9 MB KEV feed is trimmed to its
  header and five real entries, values unchanged. KEV matching is tested on a real pair:
  npm `systeminformation` 5.3.0 has advisory `GHSA-2m8v-572m-ff2v`, alias `CVE-2021-21315`,
  which is on the KEV list. Hand-written fixtures for cases the real data lacks are kept
  apart and listed as synthetic in `tests/fixtures/README.md`. A test checks that the
  recorded files agree with each other.
- **Reason:** Unmodified recordings test the code against what the API really returns,
  including surprises such as GHSA and PYSEC advisories for the same CVE, and git commit
  hashes among "fixed" versions. Trimming KEV keeps the repository small without changing
  any entry.
- **Alternative considered:** Hand-written OSV responses only (small, but they test our
  assumptions instead of the real format), or a synthetic KEV entry for the match test
  (approved as a fallback, not needed once a real overlap was found).

## D13. OSV records are converted in a pure module, `osv_records.py` (deviation from the specification)

- **Decision:** A new module, `osv_records.py`, turns OSV JSON records into `Vulnerability`
  objects, including the severity rules (D14) and merging duplicates (D15). It sits at the
  same level as the parsers: pure, no network, no files. `osv_client.py` only fetches data
  through the cache and calls it. `scoring.py` keeps the KEV flag, fix availability,
  ranking and severity thresholds. Section 5 of the specification places severity in
  `scoring`; a note there points to this entry.
- **Reason:** `osv_client` must hand over finished `Vulnerability` objects (rule: data moves
  between layers as models), and those already contain the severity. If `osv_client`
  imported `scoring`, a lower layer would import a higher one. A separate pure module keeps
  the layering rule and makes the conversion testable on recorded files without HTTP.
- **Alternative considered:** Store the raw vector and label in `Vulnerability` and let
  `scoring` fill in the severity later. That creates half-finished objects and changes the
  specification's model more than this does.

## D14. When sources disagree, the highest severity wins (deviation from the specification)

- **Decision:** Within one advisory, every CVSS v3 and v4 vector is scored and the highest
  base score is used, mapped to the v3.1 bands (CRITICAL from 9.0, HIGH from 7.0, MEDIUM
  from 4.0, otherwise LOW). If no vector can be scored, the advisory's label is used
  (`MODERATE` means MEDIUM), else UNKNOWN. When duplicates are merged (D15), the highest
  result in the group wins. `Vulnerability` stores the score's `cvss_vector` and its
  `cvss_source` (the advisory id), so a report can show "8.1 HIGH (from PYSEC-2023-192,
  CVSS:3.1/…)". Section 3 of the specification says "CVSS v3 base score where a vector
  exists"; a note there points to this entry.
- **Reason:** In the recorded data, v3 and v4 scores of one advisory fall in different
  bands (`GHSA-qccp-gfcp-xxvc`: v3 5.3 MEDIUM, v4 8.2 HIGH), and twin advisories disagree
  (CVE-2023-43804: GitHub v3 5.9 MEDIUM, PyPA v3 8.1 HIGH). A v3-first rule would rate both
  MEDIUM, while check C3 fails only on HIGH or CRITICAL. One rule ("highest wins") covers
  both situations and is easy to explain.
- **Trade-off:** Highest-wins can **overstate** a risk when sources disagree, for example
  when one source scored an advisory more pessimistically than the others. We accept this
  because for a compliance check, understating is the worse failure: a missed HIGH
  vulnerability can produce a false READY verdict, while an overstated one only causes
  extra review. The stored `cvss_source` and `cvss_vector` make every score traceable, so
  a reader can see where it came from and judge it.
- **Alternative considered:** v3 first, as the specification states (understates both
  cases above); v4 first, as GitHub does (needs a second rule for twins); the preferred
  advisory's score only (loses the higher PyPA score above).

## D15. Advisories that share an identifier are merged into one vulnerability

- **Decision:** Within one component's results, advisories connected through their ids or
  aliases (A lists B, or both list the same CVE; chains A-B-C included) become one
  `Vulnerability`. Its `id` is the GitHub advisory if there is one
  (`PREFERRED_ADVISORY_PREFIXES` in `config.py`), else the alphabetically first id. All
  other ids and aliases are kept in `aliases`; fixed versions and references are joined;
  the summary is the preferred advisory's, or the first non-empty one; severity follows
  D14. Advisories for different components are never merged.
- **Reason:** OSV returns a GitHub (GHSA) and a PyPA (PYSEC) advisory for most Python
  vulnerabilities, each listing the other as an alias. Without merging, `requests 2.19.0`
  shows 10 findings instead of 5 and `urllib3 1.26.4` 22 instead of 11, which would
  double the counts in check C4 and the report. The same CVE in two different packages
  (such as `lodash` and `lodash-es`) needs two fixes, so it stays as two findings.
- **Alternative considered:** Merge only on a shared CVE (misses advisories without one),
  keep only the GitHub advisory and drop its twin (loses information such as the higher
  PyPA score in D14), or do not merge (double counting).

## D16. Network requests go through `fetch.py`, with one retry

- **Decision:** `fetch.py` holds the HTTP transport shared by `osv_client.py` and `kev.py`:
  `get_json`, `post_json` and `make_client()` (User-Agent `craready/0.1.0`, 30-second
  timeout). A connection error, timeout, HTTP 429 or HTTP 5xx is retried once after
  `RETRY_DELAY_SECONDS`; any other HTTP error is not retried, because sending the same
  request again will not change the answer. A second failure, a non-retried error or a body
  that is not JSON raises `FetchError`, which the callers turn into an entry in `errors`.
  The project rule "only `osv_client.py` and `kev.py` touch the network" is read
  as: `fetch.py` is their transport, it decides nothing about what to fetch, and no other
  module imports it. The HTTP client and the pause function are passed in, so tests use
  `httpx.MockTransport` and never wait or touch the network. *(Narrowed by D24: `cli.py`
  may import `make_client` to create the client.)*
- **Reason:** Both network modules need the same retry rule. One copy is easier to test and
  to explain than two.
- **Alternative considered:** Copy the retry code into both modules (duplication), or a
  retry library such as `tenacity` (another dependency for about 25 lines of code).

## D17. How the OSV client looks up components

- **Decision:** `find_vulnerabilities()` works in two steps. First, one `querybatch` request
  per `OSV_BATCH_SIZE` components returns the advisory ids for each component; pagination
  tokens are followed for the queries that return one. Second, every unique advisory id is
  fetched once with `GET /v1/vulns/{id}`, converted (D13, D14) and merged per component
  (D15). Both steps go through the cache: queries keyed by purl, advisories by id. Unpinned
  components are skipped (check C5 reports them) and duplicate purls are queried once. A
  failed batch makes its components unchecked; a failed advisory is left out. Each failure
  adds one readable line to `errors`, and failures are never cached, so the next scan tries
  again.
- **Reason:** `querybatch` returns only ids, so the second step is needed for severity and
  fixed versions. Fetching each advisory once and caching both steps keeps repeated scans
  fast. Reporting failures per batch or per advisory, instead of failing the whole scan,
  follows the "network errors never crash a scan" rule and tells the user exactly what was
  not checked.
- **Alternative considered:** One `POST /v1/query` per component (returns full records but
  needs one request per component), or failing the whole scan on the first error.

## D18. The KEV catalogue is reduced to its CVE ids before caching

- **Decision:** `load_kev_catalog()` downloads the CISA feed through `fetch.py`, extracts the
  catalogue version and the set of CVE ids (trimmed, upper-case, shaped `CVE-YYYY-NNNN…`),
  and caches only those two values for 24 hours. A malformed entry is skipped; a feed without
  a `vulnerabilities` list, or a failed download, gives an empty `KevCatalog` with `error`
  set, and nothing is cached. Matching findings against the catalogue happens in
  `scoring.py` (step 7), not here.
- **Reason:** The tool only needs to know whether an id is on the list. Caching about 1800
  ids instead of the 1.9 MB feed keeps cache hits fast. Skipping single bad entries means
  one broken record cannot hide all the others. An empty catalogue with an error lets the
  report say "KEV could not be checked" instead of silently claiming that nothing is
  exploited.
- **Alternative considered:** Cache the raw feed (larger, parsed again on every scan), or
  treat the whole feed as broken when one entry is malformed.

## D19. Scoring rules: KEV marking, fix availability, ranking and thresholds

- **Decision:** `scoring.py` is pure and works on finished findings.
  - **KEV:** a finding is marked `in_kev` if its id or any alias, trimmed and upper-cased,
    is in the catalogue. Merging (D15) keeps every alias, so the CVE of a twin advisory
    still matches.
  - **Fix available:** `upgrade_target()` returns the lowest fixed version that is newer
    than the installed one; `has_fix()` is true when there is one. Versions are compared
    with `packaging.version.Version`, which also reads npm-style versions. A version that
    cannot be compared is treated as a possible fix.
  - **Ranking:** KEV findings first, then severity, then CVSS score (findings without a
    score after those with one), then package name, version and advisory id, so the order
    is always the same.
  - **Counting:** `count_by_severity()` always returns every severity, most severe first.
  - **Thresholds:** `meets_threshold()` compares severity ranks; UNKNOWN never meets a
    threshold.
- **Reason:** A fixed version on an older release line (installed 2.0.3, fixed only in
  1.26.17) is not a fix the user can apply, and counting it would make check C3 report a
  fix that does not exist. Treating uncomparable versions as possible fixes leans towards
  reporting rather than hiding, as in D14. A fully determined order keeps reports and tests
  stable. UNKNOWN cannot be judged against a severity threshold; whether such findings
  should fail a build is decided with the `--fail-on` option on Day 3.
- **Alternative considered:** "Any fixed version listed" for fix availability (wrong in the
  release-line case), or a full semantic-versioning library for npm versions (another
  dependency; `packaging` handles the versions in the recorded data).
- **Changed by D30:** malicious-package findings now rank before KEV findings and are not
  counted under any severity.

## D20. Which findings fail the build with `--fail-on`

- **Decision:** With `--fail-on <threshold>`, a finding fails the build if any of these holds:
  1. it is on the KEV list, whatever its severity and whatever the threshold;
  2. its severity meets the threshold (`meets_threshold()`, D19);
  3. its severity is UNKNOWN and the threshold is `medium` or lower.

  With `--fail-on high` or `--fail-on critical`, UNKNOWN findings do not fail the build,
  but the report shows a clear warning that lists every UNKNOWN finding.
- **Reason:** A KEV finding is being exploited in the wild and already makes the verdict
  NOT READY (check C2), so a CI gate that let it pass would contradict the report. An
  UNKNOWN finding cannot be placed against a threshold. At `medium` the user has asked to
  be strict, and an unrated vulnerability could be anything, so failing is in line with
  D14 (understating is the worse failure). At `high` or `critical` the user has asked to
  be stopped only by serious, rated findings; failing on every unrated one would make
  those thresholds unusable, so the warning makes sure the findings are not overlooked.
- **Alternative considered:** UNKNOWN never fails (an unrated critical issue could pass
  every gate silently), or UNKNOWN always fails (makes `high` and `critical` too strict to
  use), or KEV findings follow the threshold like any other (a LOW-rated KEV finding would
  pass `--fail-on high` although the verdict is NOT READY).
  Implemented as `failing_findings()` and `unknown_findings()` in `scoring.py`.
- **Changed by D30:** a malicious-package finding also always fails, at every threshold,
  and is never listed among the UNKNOWN findings.

## D21. Check C4 covers every finding that C3 does not

- **Decision:** C4 is named "Remaining vulnerabilities" instead of "Medium / low". It fails
  when there is any MEDIUM, LOW or UNKNOWN finding, or any CRITICAL or HIGH finding with no
  fixed version available. Its details count each of these groups separately. C3 is
  unchanged: CRITICAL or HIGH findings with a fix available.
- **Reason:** The spec's C3 covers only fixable serious findings and C4 only medium and
  low ones, so a project with an unfixed critical vulnerability, or an unrated one, would
  pass every check and be READY. With this change every finding is covered by exactly one
  of C3 and C4, so READY really means no known vulnerability at all. The new name says
  what the check now covers. An unfixed critical finding gives ACTION NEEDED rather than
  NOT READY, because the spec ties NOT READY to fixes that are available but not applied.
- **Alternative considered:** Keep the spec's C4 (leaves the gap above), or make unfixed
  critical findings fail C3 (contradicts the spec's wording of C3 and gives the user a
  NOT READY verdict that no upgrade can resolve).
- **Changed by D30:** malicious-package findings belong to C3, whatever their severity and
  whether or not a fix exists, so C4 leaves them out.

## D22. Checks have three states, and missing data is never a pass

- **Decision:** Each check is PASS, FAIL or NOT CHECKED (`CheckStatus`). A check is NOT
  CHECKED when the data it needs is missing: C2 when the KEV list could not be loaded or
  the OSV data is incomplete, and C2 to C4 when the OSV data is incomplete. A confirmed
  problem is FAIL even when other data is missing. C1 and C5 need no network, so they are
  always PASS or FAIL. The verdict is NOT READY if C1, C2 or C3 fails; otherwise ACTION
  NEEDED if any check fails or is NOT CHECKED; otherwise READY. Each `CheckResult` carries
  the spec's title and obligation theme, so reports show the same wording everywhere.
  Parse warnings do not change any status; C1's details count the skipped lines and the
  report lists them in their own section.
- **Reason:** A plain pass/fail cannot express "not checked", and treating it as a pass
  would let an offline or failed scan show READY. Keeping confirmed problems as FAIL
  means one failed request cannot hide a KEV finding that was found. Parse warnings often
  come from harmless lines such as `-e .` (the project itself), so failing C1 for them
  would mostly cause false alarms.
- **Alternative considered:** `passed: bool` plus a scan-level "incomplete" flag (the
  report could not show which checks were affected), or failing checks that could not run
  (would claim a problem that was never found).

## D23. One scan pipeline in `scanner.py`, which receives the client and the cache

- **Decision:** `scanner.scan_project(path, client, cache)` runs the whole scan: find the
  input files, parse them, build and validate the SBOM, look up OSV.dev and the KEV list,
  score, check, and decide the verdict. It returns the `ScanResult` and the SBOM. The HTTP
  client and the cache are passed in; the scanner only hands the client on, so all
  requests are still made by `osv_client.py` and `kev.py`. It imports `httpx` only to name
  the client's type, and the architecture test allows exactly that.
  - **Inputs:** a file is accepted if its name is `requirements.txt` or
    `package-lock.json`; a folder is searched at the top level only, for both names.
    Anything else, an unreadable or non-UTF-8 file, or a `ParseError` raises
    `InputError` before any request is sent (the CLI turns it into exit code 2).
  - **Provenance:** the result records the tool version, the input files, OSV.dev as the
    source, the KEV catalogue version, and how many lookup results were reused from the
    cache and how many were fetched. `ResponseCache` counts its hits and stores for this.
  - **Parse warnings** name the file they came from, filled in by the scanner.
- **Reason:** the spec has no module that joins the steps. Doing it in `cli.py` would mix
  the pipeline with argument handling and output files, and it could only be tested
  through the command line. Passing the client and cache in lets the tests run real scans
  of the fixture projects offline, including network outages.
- **Alternative considered:** the pipeline inside `cli.py` (harder to test, see above), or
  the scanner creating its own client (it would have to import `fetch.py`, which the
  network rule forbids, and the tests could not substitute the fake servers).

## D24. `cli.py` is the composition root

- **Decision:** `cli.py` is the one place that creates the real HTTP client (with
  `fetch.make_client()`) and the real cache (`ResponseCache` at `CACHE_PATH`), and passes
  them into `scanner.scan_project()`. Every module below it receives them as arguments
  and creates neither. The network rule becomes: only `osv_client.py` and `kev.py` touch
  the network, through `fetch.py`; `cli.py` may import only `fetch.make_client`, to create
  the client; no other module may import `fetch.py`. The architecture test enforces each
  part, including that `cli.py` imports no other name from `fetch.py`.
- **Reason:** someone has to create the client. Creating it at the top, in one place,
  keeps every other module testable with fakes (D23) and makes it obvious where real
  network and disk access start. Allowing only `make_client` keeps `get_json` and
  `post_json`, which actually send requests, limited to the two network modules.
- **Alternative considered:** `osv_client.py` passing on `make_client` for the CLI (keeps
  the old wording but hides where the client comes from), or `cli.py` building an
  `httpx.Client` itself (a second place that knows the User-Agent and timeout).

## D25. Report contents, JSON format and HTML safety

- **Decision:** `report/render.py` builds one plain-data view of a scan (`report_data()`),
  and both formats are rendered from it: `render_json()` writes it as JSON with
  `"report_format": 1`, and `render_html()` fills the Jinja2 template
  `report/templates/report.html.j2`. Both functions are pure and return strings.
  - **Contents, in this order:** the verdict; a visible disclaimer (the report states
    what the tool checked, not whether the product complies with the CRA, and is not
    legal advice); a notice when the scan is incomplete; the D20 warning listing UNKNOWN
    findings when `--fail-on` is `high` or `critical`; the checks with the spec's titles
    and obligation themes; the findings; then separate sections for unpinned packages,
    parse warnings and scan errors, which appear even when empty and then say "None";
    the component inventory; and provenance (scan date and time in UTC, tool version,
    input files, OSV.dev as the vulnerability source, KEV catalogue version, how many
    lookup results came from the cache and how many were fetched, and the build gate).
  - **References:** the report uses the obligation themes from the spec, each with its
    place in Regulation (EU) 2024/2847 (an article, or an Annex I part and point), as
    verified against the official text. *(Changed: at first it named no article numbers,
    until the references had been verified.)*
  - **HTML safety:** advisory text comes from outside the tool, so autoescaping is on
    for the whole template. Only plain `http`/`https` URLs become links, because
    escaping does not stop a `javascript:` link. The page has inline CSS only, no
    scripts and no external resources, and a Content-Security-Policy that blocks
    scripts and remote content as a second line of defence. Links carry
    `rel="noopener noreferrer"` and the page sets `no-referrer`, so opening an advisory
    does not tell its site where the report was viewed.
  - The HTML shows at most two links per finding, with short labels ("GitHub
    advisory", "NVD", "Project advisory", "Release notes", "Commit", otherwise the site
    name), picked in that order, and says how many more there are; the JSON keeps every
    reference.
- **Reason:** one data view keeps the two formats consistent and lets the tests check the
  content once. A version field lets readers of the JSON detect format changes. Showing
  empty sections makes it visible that nothing was skipped silently. A self-contained
  page opens offline, can be archived as CI output, and loads nothing from third parties.
- **Alternative considered:** separate code for each format (they would drift apart), or
  a report that loads a CSS framework or scripts from a CDN (needs a network connection,
  and gives a third party a way into the page).

## D26. "What to fix first": one upgrade per package

- **Decision:** the report gets a "What to fix first" section, right under the checks.
  The pure function `remediation.what_to_fix_first(findings)` gives one line per package
  with findings: the single upgrade target that fixes the most of them, how many it
  fixes, whether findings on the CISA KEV list are among them, and whether the target
  crosses a major version. Packages with KEV findings come first, then by their most
  severe finding, then by number of findings, then by name.
  - **Candidates** are the fixed versions named in the package's advisories that are
    newer than the installed version. When two fix the same number of findings, the
    lower one is suggested, as the smaller upgrade.
  - **When a version fixes a finding:** advisories can name one fix per release line,
    such as urllib3's 1.26.18 and 2.0.7. If one of the fixes is on the target's own line
    (same major.minor), the target must be at least that fix; otherwise it must be at
    least one fix newer than the installed version. So 2.0.6 does not count as fixed by
    the 1.26.18 fix, but 2.8.0 counts as fixed by the 2.0.7 one.
  - Versions that `packaging` cannot compare are skipped. The suggested version keeps
    the advisory's spelling (npm `1.1.0-beta.1`, not `1.1.0b1`).
- **Reason:** the findings table lists each vulnerability separately, which does not
  say what to do; one upgrade per package does, and puts the actively exploited
  problems first. Flagging major-version changes warns about likely breaking changes.
  The release-line rule is needed because the recorded urllib3 data has fixes on two
  lines, and the simpler "at least one newer fix" rule would wrongly call 2.0.6 fixed.
- **Limits:** the rule is a heuristic based on the fixed versions alone. It does not
  read the full OSV version ranges, so it cannot see a vulnerability that was
  introduced again later. It does not offer an alternative upgrade that stays on the
  current major version.
- **Alternative considered:** suggest the highest fixed version (often a bigger upgrade
  than needed), or one line per finding (repeats the findings table).

## D27. Command line, output files and exit codes

- **Decision:** `craready scan PATH [--format html|json] [--fail-on critical|high|medium]
  [--output-dir DIR]`. The report format defaults to `html` and the output folder to the
  current one, which is created if needed. Every finished scan writes `sbom.cdx.json`
  and `report.html` or `report.json` (UTF-8, LF line endings), and prints a short plain
  text summary: verdict, counts, checks, file paths, warnings and the gate result.
  Exit codes, also listed in `craready scan --help`:

  | Code | Meaning |
  |---|---|
  | 0 | Scan finished; no `--fail-on`, or nothing meets it |
  | 1 | `--fail-on` triggered (D20): a KEV finding, or one at or above the threshold |
  | 2 | Invalid usage or input: bad arguments, no dependency file, an unreadable or unsupported file, a `ParseError`, or output files that cannot be written |
  | 3 | `--fail-on` given and the scan is incomplete; 1 wins if both apply |

  Without `--fail-on` an incomplete scan exits with 0, and the console and the report
  both say it is incomplete. Error messages go to standard error. Input errors are found
  before the cache is opened and before any request is sent, so nothing is written, not
  even the cache file.
  - **Cache file that cannot be used:** if opening it raises `sqlite3.Error` or
    `OSError` (for example a damaged file), the scan uses an in-memory cache instead,
    leaves the file untouched, and adds a notice to the console and the report. The
    results are still complete, so this does not change the verdict or the exit code.
  - **`--output-dir`** is not in the spec; without it the files could only ever be
    written into the folder the tool runs from.
- **Reason:** 2 is the code Typer and Click already use for bad arguments, so all
  invalid usage shares one code, distinct from the two outcomes a CI pipeline acts on: 1
  means confirmed problems, 3 means the tool could not check everything. Writing the
  files before exiting means a failed gate still leaves the report to look at.
- **Alternative considered:** exit 0 for incomplete scans with `--fail-on` (a failed
  lookup would pass the gate, the understating failure D14 and D20 avoid), or one
  non-zero code for every failure (CI could not tell "fix your dependencies" from "try
  again later").

## D28. GitHub Actions: CI and an example gate, with actions pinned by commit SHA

- **Decision:** `.github/workflows/ci.yml` runs ruff (check and format) and pytest with
  coverage on Python 3.11, 3.12 and 3.13 for every push to `main` and every pull
  request. `examples/github-action-gate.yml` shows another project how to use the tool:
  install it, run `craready scan . --fail-on high`, and upload the report and the SBOM as
  an artifact even when the gate fails. In both files:
  - third-party actions are pinned to a full commit SHA with the release tag in a
    comment (`actions/checkout` v7.0.1, `actions/setup-python` v7.1.0,
    `actions/upload-artifact` v7.0.2, looked up with `git ls-remote` on 2026-12-09);
  - the workflow token may only read the repository (`permissions: contents: read`),
    and checkout does not keep credentials (`persist-credentials: false`).

  The pins and the permissions are checked by review, not by a test. The example
  installs the tool from its Git repository
  (`github.com/TheLuqio/cra-ready`) at a `COMMIT_SHA` placeholder, because the tool is
  not published on PyPI.
- **Reason:** a tag can be moved to different code, a commit SHA cannot; for a tool
  about supply-chain risk, its own pipeline should not trust movable references. Read
  only permissions limit what a compromised step could do. Uploading the report with
  `if: always()` keeps the evidence of a failed gate.
- **Limits:** CI has run on GitHub and passes on all three Python versions. The example
  gate is checked locally only (valid YAML, the expected jobs and steps, pinned actions);
  it has not yet run in another project. Pinned actions do not update themselves;
  updating them is a manual step.
- **Alternative considered:** pin to version tags such as `@v7` (simpler, but the code
  behind a tag can change), or let Dependabot manage the pins (worth adding once the
  repository is on GitHub; listed under Future work).

## D29. Tests never touch the real cache or the real network

- **Decision:** an automatic fixture in `tests/conftest.py` applies to every test: it
  points the default cache path at a temporary file and replaces `make_client()` with a
  client that refuses every request by raising `RealNetworkBlocked`. Tests that need
  answers pass in the fakes from `tests/fakes.py`, as before. *(Changed: a session-wide
  check that compared the real cache file's size and modification time before and after
  the run was removed to keep the test setup small; the temporary cache and the blocked
  client already keep every test away from it.)*
- **Reason:** before this, only the CLI tests that used the fake servers redirected the
  cache, by convention. A new CLI test that forgot them would have written to the
  user's cache and sent real requests. `RealNetworkBlocked` is deliberately not an
  `httpx` error: otherwise `fetch.py` would treat it as a network failure, retry it, and
  the test would see a quiet "incomplete" result instead of an error.
- **Alternative considered:** redirect the cache only in the tests that need it (the
  old convention, easy to forget), or set the home folder through an environment
  variable (the cache path is computed when `config.py` is imported, so it would have
  to happen before any import).

## D30. Malicious-package records are flagged, fail C3 and the gate, and rank first

- **Decision:** a vulnerability is malicious if its id or any alias starts with `MAL-`
  (`Vulnerability.is_malicious`, computed from the ids like the purl in D6). OSV.dev
  publishes reports of malicious package releases under these ids, for example
  MAL-2023-462 for fsevents 1.2.9. A malicious finding:
  - fails check C3, with or without a fixed version, so the verdict is NOT READY; C4
    leaves it out;
  - fails `--fail-on` at every threshold, like a KEV finding;
  - ranks first, before KEV findings, in the vulnerability list and in "What to fix
    first", whose line adds "remove or replace it";
  - is shown as MALICIOUS, never UNKNOWN: it is not counted under any severity, has its
    own count (`malicious_findings` in the JSON, "N malicious" in the console) and is
    never listed in the UNKNOWN warning. In the JSON its `severity` is `"MALICIOUS"` and
    `malicious` is `true`.
- **Reason:** these records report code written by an attacker, not a weakness, and carry
  no CVSS score or severity label, so they used to be UNKNOWN: they failed only C4 and
  only `--fail-on medium`, and appeared among findings to "review by hand". A malicious
  package already in the build is at least as urgent as an exploited vulnerability, so it
  ranks first and blocks the verdict and the gate. It must be removed or replaced even
  when no fixed version exists, which is why C3's "fix available" condition does not
  apply to it.
- **Limits:** only records that carry a `MAL-` id or alias are detected. A GitHub malware
  advisory that OSV.dev does not link to a `MAL-` id is treated like any other advisory.
  C3 keeps its title "Critical / high", although it now also covers malicious packages.
- **Alternative considered:** rate malicious records as CRITICAL. That invents a CVSS
  band for records without a score, mixes them into the severity counts, and still lets
  them through: C3 fails only critical findings that have a fix, and a malicious package
  often has none (the whole package is malware), so the verdict could stay ACTION NEEDED.
  A separate check C6 was also considered; it would add a check outside the
  specification's five.
