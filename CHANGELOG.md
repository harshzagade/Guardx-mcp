# Changelog

All notable changes to GuardX are recorded here. Entries are based on the
actual git history — no invented features.

## [Unreleased]

### Added
- `audit_dependencies`: `pnpm-lock.yaml` support — v6 (`lockfileVersion: '6.0'`) and v9 (`lockfileVersion: '9.0'`) lockfiles are parsed line-by-line without a YAML library; the `packages:` section yields registry packages (scoped names, peer suffixes stripped, aliased `@npm:` keys resolved to the real package), the `importers:` section yields direct dependencies from `dependencies:` / `devDependencies:` / `optionalDependencies:` groups (resolved `version:` lines only; `specifier:` lines never leak in), and the `snapshots:` section is ignored to prevent double-counting; `file:`, `link:`, `git+`, and `http(s):` entries are skipped in both sections; exact `(name, version)` duplicates across sections are yielded once; a lockfile with no `packages:` section still yields direct deps from `importers:`.
- `tests/test_pnpm_lock.py`: 9 unit tests (v6 `packages:` parsing incl. scoped names and peer suffixes, v9 snapshot deduplication, `importers:` direct deps with `specifier:` exclusion, importers-only lockfile, `file:`/`link:` skipping, cross-section deduplication, empty/nonsense input, aliased `@npm:` key resolution, and a full audit-level test with a faked OSV client).
- `audit_dependencies`: `yarn.lock` support — both v1 (classic yarn) and Berry v2/3/4 (metadata `version: 6` / `version: 8`) lockfiles are parsed; `npm:` protocol descriptors are audited, `workspace:`, `patch:`, `file:`, and `link:` entries are skipped; scoped packages (`@scope/name`) resolve correctly; exact `(name, version)` duplicates across entries are yielded once.
- `tests/test_yarn_lock.py`: 8 unit tests (v1 multi-descriptor entries, scoped names, missing-version-line skipping, Berry v6/v8 parsing, workspace/patch skip, deduplication, empty/garbage input, and a full audit-level test with a faked OSV client).
- `audit_dependencies`: `json_output` mode — the report is emitted as structured JSON (`tool`, `path`, `ecosystems`, `dependencies_checked`, `vulnerable_packages`, `cache_hits`, `lookups_failed`, `findings` with id, aliases, CVSS band and score, summary and fixed-version guidance), with `min_severity`/`filtered_out` only when a filter is set and `worst_severity_by_package` only when findings exist; error paths return `{"error": ...}` objects, and `json_output` cannot be combined with `sarif_output`.
- `tests/test_json_dependencies.py`: 8 unit tests (JSON shape for a mixed two-vuln manifest incl. an unscored finding with no guidance; clean scan omits the rollup; worst-first rollup; `min_severity` filtering with `filtered_out`; duplicate-package cache hits; failed-lookup count on a 500 batch; json+sarif conflict error object; JSON error objects for missing file, unsupported manifest, and no pinned deps).
- `check_pwned_passwords_file(path)`: audits a text file with one password per line against HIBP via the batch check — blank lines are skipped and not counted, and the report keeps the batch format (header with breached/clean/error counts, one numbered summary line per password) so no password ever appears in the output; a missing/unreadable file or a file with no passwords returns an `Error: ...` string.
- `tests/test_pwned_password_file.py`: 6 unit tests (breached+clean mix with exact header and blank lines skipped, passwords absent from output; two passwords sharing a SHA-1 prefix cost one range request; missing file, directory path, blanks-only file, and empty path errors).
- `scan_secrets` / `generate_baseline`: `max_file_bytes` override — a `[scan_secrets] max_file_bytes` value in `.guardx.toml` (positive integer, default 1,000,000) raises or lowers the large-file skip bar, and an explicit `max_file_bytes=` argument wins over the config; invalid values (zero, negative, non-integer, boolean) are errors. The text header shows the effective limit (`Skipped (over 2 MB): N`, still exactly `Skipped (over 1 MB): N` at the default), and the JSON `config` object carries the effective `max_file_bytes`.
- `tests/test_max_file_bytes.py`: 8 unit tests (default skips over 1 MB with the exact header; config raises the limit and a 1.5 MB file with a secret is scanned; explicit argument wins over config in both directions with the formatted header; invalid config values and invalid explicit arguments error in text and JSON modes; `generate_baseline` honours the limit; JSON config carries the 1,000,000 default).
- `audit_dependencies`: per-package severity rollup — when at least one
  vulnerable package is found, the text header gains a "Worst severity
  per package" block listing each package's highest CVSS band and score,
  sorted worst-first (CRITICAL before HIGH before MEDIUM before LOW
  before UNKNOWN), ties broken alphabetically; `sarif_output=True`
  carries the same data as `worstSeverityByPackage` in the SARIF run
  `properties`, a dict mapping `"name==version"` to `{"label": label}`
  plus `"score": score` when scored. Clean scans carry neither.
- `tests/test_severity_rollup.py`: 17 unit tests (rollup ordering and
  UNKNOWN handling via `_worst_severity_per_package` directly; two-package
  text report worst-first; unscored-only package no parentheses; multi-vuln
  rollup to single worst; alphabetical tie-break; clean scan no block;
  `min_severity` fully-filtered package absent; partially-filtered package
  shows kept band; rollup block before filter line; SARIF
  `worstSeverityByPackage` present and correct; SARIF unscored entry has no
  `score` key; clean SARIF has no key; filtered SARIF reflects kept band).
- `scan_secrets`: AWS session-token pattern — STS session tokens (the `FQoGZXIvYXdz...` base64 form, 52+ chars) are flagged HIGH, so a committed temporary credential is caught alongside the access-key and secret-key patterns; truncated examples and wrong-prefix lookalikes stay clean.
- `tests/test_pattern_suite.py`: 2 new cases for the AWS session-token pattern (quoted assignment + bare `export` forms as true positives; a truncated 22-char token and a wrong-prefix string as false positives).
- `audit_dependencies`: SARIF output mode — `sarif_output=True` emits the
  report as SARIF 2.1.0 JSON (one rule per vulnerability id with an
  osv.dev help link, one result per package+vulnerability,
  CRITICAL/HIGH as `error`, MEDIUM as `warning`, LOW/UNKNOWN as `note`,
  each result pointing at the manifest file on the dependency's
  declaration line, with the package, version, ecosystem, aliases,
  CVSS score and fixed-version guidance in `properties`; run
  properties carry the audit counts), mirroring the `scan_secrets`
  SARIF mode so dependency vulns land in GitHub code scanning too. The
  `min_severity` filter applies first, so the SARIF carries only the
  vulnerabilities the text report would show; a clean scan is a valid
  empty SARIF, and error paths (missing file, unsupported manifest,
  invalid filter) stay plain-text errors.
- `tests/test_sarif_dependencies.py`: 7 unit tests (SARIF shape, levels
  and locations, one rule per vuln id across packages, clean-scan empty
  SARIF, `min_severity` filter in SARIF, fixed-version guidance in the
  message and properties, error paths stay text, text report unchanged
  without the flag).
- `audit_dependencies`: Pipenv support — `Pipfile.lock` (`default` +
  `develop` sections, `==` pins only; unpinned, editable, and
  git/path entries skipped) and `Pipfile` (`[packages]` /
  `[dev-packages]` entries with an exact `==` pin, as plain strings
  or `{version = "==x.y.z"}` tables) are audited against OSV's PyPI
  ecosystem, so Pipenv projects no longer need a `requirements.txt`
  export to be checked. Both parsers are stdlib-only (the `Pipfile`
  reader is a small TOML subset, since `tomllib` needs Python 3.11
  while GuardX supports 3.10); malformed inputs yield nothing instead
  of breaking the audit.
- `tests/test_pipenv.py`: 13 unit tests (Pipfile.lock default/develop
  parsing, unpinned/editable/git entries skipped, duplicate pins
  deduped, malformed JSON; Pipfile string/table pins, `*` and git
  entries skipped, non-package sections ignored; audit-level PyPI
  queries for both files; unsupported-manifest message lists both).
- `scan_secrets`: severity gate for CI — `fail_on="HIGH"` (also
  `"MEDIUM"`/`"MED"` or `"LOW"`, any case) adds a verdict to the
  report: FAIL when any finding sits at or above the gate, PASS
  otherwise. The text header carries a `Verdict: FAIL — N finding(s)
  at or above HIGH` line (or `Verdict: PASS — no findings at or above
  HIGH`), JSON output carries `fail_on` + `verdict`, and SARIF carries
  `failOn` + `verdict` in the run properties, so a pipeline can block
  on real secrets without grepping the finding list. An invalid value
  is an error naming the valid values; CRITICAL is rejected, since no
  scan finding is ever graded CRITICAL and it would be a gate that
  can never fire.
- `tests/test_fail_on.py`: 17 unit tests (text/JSON/SARIF verdicts at
  every gate, clean-scan PASS, gate counts, MEDIUM alias and
  case-insensitivity, no gate means no verdict, invalid and
  non-string values, CRITICAL rejected).
- `audit_dependencies`: SPDX 2.x SBOM input — a JSON file with
  `spdxVersion: SPDX-2.x`, or named `spdx.json` / `*.spdx.json`, is
  audited alongside CycloneDX SBOMs: each package is identified by the
  `purl` entry in its `externalRefs`, so one SBOM can mix Maven, npm,
  PyPI, Go, and crates.io packages and each is queried against its own
  ecosystem (one querybatch call per ecosystem; the header lists
  them all). Packages named in `documentDescribes` are the audited
  project itself and are skipped, exactly like CycloneDX's
  `metadata.component`; packages without a purl, with an unsupported
  purl type, or without a version are skipped rather than guessed at.
- `tests/test_spdx_sbom.py`: 11 unit tests (multi-ecosystem purl
  parsing, `documentDescribes` skip, CPE-only packages skipped,
  `spdxVersion`/filename detection, SPDX-3.x not claimed, per-ecosystem
  querybatch wiring, vuln reporting with fixed-version guidance,
  unsupported-JSON message).
- `audit_dependencies`: Gradle dependency support — `build.gradle` /
  `build.gradle.kts` build scripts are parsed for pinned
  `group:artifact:version` declarations (Groovy and Kotlin DSL, quoted
  GAV strings and single-line map notation) and queried against OSV's
  Maven ecosystem, so Java/Gradle projects are audited the same way
  `pom.xml` projects are. Version-catalog references (`libs.*`),
  `project(...)` / `files(...)` / `platform(...)` entries, dynamic
  versions (`1.+`, `latest.release`) and interpolated versions
  (`${...}`) are skipped rather than queried with a placeholder.
- `tests/test_gradle.py`: 13 unit tests (Groovy + Kotlin DSL parsing,
  map notation, catalog/platform/project/dynamic/interpolated skips,
  commented-out lines, buildscript `classpath`, Maven-ecosystem
  querybatch wiring, vuln reporting, clean-file message, unsupported
  manifest message).
- `audit_dependencies`: `requirements.txt` extras/markers parsing — a
  pinned line may carry extras (`requests[security]==2.28.0`) or an
  environment marker (`package==1.0; python_version > "3.8"`); both are
  stripped and the bare name + pinned version are audited, where the
  strict `==` regex used to skip the line entirely. Ranges, bare names
  and `-r`/option lines are still skipped.
- `tests/test_requirements_extras.py`: 11 unit tests (extras, spaced and
  multi-name extras, markers with and without spaces, extras + marker,
  plain pin, unpinned/option lines skipped, trailing comment) plus an
  audit-level test proving extras/marker lines reach OSV's querybatch.
- `scan_secrets`: same-secret-same-file collapse — the same secret
  pasted on several lines of one file is now a single finding listing
  every line number (text `file:1, 4, 9`, JSON `lines` array, SARIF
  `lines` property), so a key committed ten times in one file is one
  finding to rotate, not ten. `line` stays the first line for existing
  consumers; in history mode the collapse is per commit. `max_findings`
  counts distinct findings, so a folded duplicate never eats the cap.
- `tests/test_same_secret_collapse.py`: 8 unit tests (text/JSON/SARIF
  line lists, different secrets stay separate, same secret in two files
  stays two findings, cap counts collapsed findings once, history
  collapse within one commit only).
- `scan_secrets`: `.npmrc` / `.pypirc` join the config-credential
  heuristic — a `.pypirc` `password = ...` line and an `.npmrc`
  `//registry.npmjs.org/:_authToken=...` line (including scoped
  registries, `//host/@scope/:_authToken=...`, and bare `_authToken=...`)
  are MED "Config Credential" findings, so live registry credentials
  are caught the same way `.env` passwords are. `${NPM_TOKEN}`
  placeholders and plain `registry=` lines stay clean; the key/value
  verdict is now shared by the generic and npmrc forms.
- `tests/test_config_credentials.py`: 9 new tests for the registry
  credential files (scoped `_authToken`/`password`, scoped-registry
  path, bare `_authToken`, placeholder skip, `registry=` clean,
  `.pypirc` password/username, JSON masking).
- `scan_secrets`: scan duration in the report — the text header carries
  a `Scan duration: 0.123s` line (seconds, 3 decimals), JSON output
  carries `duration_seconds`, and SARIF carries `durationSeconds` in
  the run properties, so a slow CI scan can be profiled per run. Only
  the collection phase is timed; config/baseline loading is not.
- `tests/test_scan_duration.py`: 6 unit tests (text header on clean and
  finding scans, JSON field on both, SARIF property, both formats
  report a non-negative float).
- `scan_secrets(entropy_threshold=...)`: the high-entropy bar is now
  tunable per run — a number between 0 (exclusive) and 8, default 4.0 —
  so a noisy codebase can raise it (e.g. `4.5`) instead of disabling the
  check outright, or lower it (e.g. `3.0`) to catch shorter, less random
  tokens. An explicit value always wins over `.guardx.toml`; an invalid
  value is an error naming the valid range, in text and JSON output.
  The JSON/SARIF `config` object carries the effective threshold, and
  `generate_baseline` accepts the same argument so a baseline generated
  for a raised bar matches the scan that uses it.
- `tests/test_entropy_threshold.py`: 9 unit tests (default threshold
  unchanged, raised bar suppresses a 4.322-entropy string, lowered bar
  catches a 3.322-entropy string, invalid values rejected in text and
  JSON modes, boundary values 0.1/8 accepted, explicit argument beats
  the config file, JSON `config` object reports the effective
  threshold, `generate_baseline` honours the argument).
- `scan_secrets`: `.guardx.toml` config file — a `[scan_secrets]` section
  at the scan root (or an explicit `config=` path) holds repo-level
  defaults for `exclude` (comma-separated string or list of strings),
  `entropy_threshold` (a number between 0 and 8, default 4.0) and
  `baseline` (a path resolved relative to the config file's directory),
  so CI runs stop repeating the same flags; explicit `exclude=` /
  `baseline=` arguments always win, a malformed config is an error, and
  unknown keys/sections are ignored. The config file itself is never
  scanned; the text header notes `Config: .guardx.toml` when one is
  loaded, JSON output carries a `config` object with the effective
  settings, and SARIF run properties carry the config path.
- `tests/test_config_file.py`: 17 unit tests (string/list excludes,
  explicit-arg precedence, config baseline + missing baseline error,
  entropy threshold raised/lowered/invalid, malformed config, missing
  explicit config path, explicit config path with config-relative
  baseline, config file not scanned, unknown keys ignored, JSON config
  shape, no-config case, single-file config discovery).
- `generate_baseline(path)`: new tool returning the finding hashes for
  the current scan — one SHA-256 hash per line, sorted and deduplicated,
  ready to write to `.guardx-baseline` — so a team can acknowledge a
  reviewed batch without hand-computing hashes. It reuses the scan
  collection phase via a new shared `_collect_secret_findings()`
  internal (extracted from `scan_secrets` with no behaviour change;
  full suite still green), so generation and scanning can never drift
  apart. No baseline is applied while generating, so a regenerated
  baseline stays complete; the config file's `exclude` and
  `entropy_threshold` still apply, its `baseline` setting is ignored.
- `tests/test_generate_baseline.py`: 12 unit tests (hash values, same
  secret collapsing in one file, same secret in two files, clean scan,
  write-then-scan round trip, existing baseline not hiding generation,
  exclude, config exclude + entropy threshold, history mode, missing
  path, history+since rejection, max_findings cap).
- `scan_secrets`: skipped-large-files count — files over 1 MB are skipped
  unread (as before), but the header now reports how many were skipped
  (`Skipped (over 1 MB): N`, only when nonzero) and JSON output carries
  `skipped_large_files`, so a huge vendored file is never mistaken for
  scanned; a file exactly at the 1 MB limit is still scanned.
- `tests/test_skipped_large_files.py`: 6 unit tests (oversized file
  skipped and counted, multiple oversized files, no skipped line when
  none are large, JSON count, exactly-at-limit file still scanned,
  single oversized file scan).
- `scan_secrets`: SARIF 2.1.0 output mode (`sarif_output=True`) — one
  rule per finding type, one result per finding with file, line, masked
  match and severity (HIGH→error, MED→warning, LOW→note), locations
  relative to the scan root, history findings carry their commit
  short-SHA, and run properties carry the scan counts; cannot be
  combined with `json_output`.
- `tests/test_sarif_output.py`: 6 unit tests (shape/levels/locations,
  one rule per type, clean empty SARIF, json+sarif conflict, skipped
  large files in run properties, history commit in result properties).
- `scan_secrets`: "Unique secrets by file" listing — the header now maps
  each distinct secret value (masked preview) to the files it appears in
  with its finding count, most-copied secret first, so a key committed in
  twelve files is one line to rotate instead of twelve; mirrored as
  `unique_secret_files` in JSON output. Grouping is on the raw value, so
  two secrets that mask identically still list separately.
- `tests/test_unique_secret_files.py`: 7 unit tests (shared secret lists
  both files, most-copied first, same file listed once, identical masks
  stay separate, clean scans carry no block, JSON shape + empty case).
- Pre-commit hook example: `examples/pre-commit` scans staged files
  with `scan_secrets` and blocks the commit on any HIGH finding (file,
  line, type and masked match in the error); MED/LOW findings only warn
  unless `GUARDX_STRICT=1`. Finds GuardX via `$GUARDX_HOME` (or
  `~/guardx-mcp`), stubs `httpx`/`mcp` when they are not installed so
  the hook stays stdlib-only, honours `.guardx-baseline`, and scans only
  staged files. End-to-end verified in a scratch repo: a staged GitHub
  token blocks the commit, a clean file commits.
- `tests/test_pre_commit_hook.py`: 8 unit tests (clean pass, HIGH blocks
  and names the file, unstaged secret ignored, MED warns, strict mode
  blocks MED, nothing staged, missing server, non-repo skip).
- `scan_secrets`: "Credential in URL" pattern — a HIGH finding for
  `scheme://user:password@host` strings (`https`, `ftp`, `ssh`,
  `postgres`/`postgresql`, `mysql`, `mongodb`/`mongodb+srv`, `redis`,
  `amqp`), a credential form no earlier pattern covered. Plain URLs,
  userinfo without a password (`https://user@host`), and host:port
  forms stay clean.
- `tests/test_pattern_suite.py`: true-positive cases (Postgres,
  HTTPS git remote, MongoDB+SRV) and false-positive cases (userinfo
  without password, host:port, plain URL) for the new pattern, plus a
  scan-level test in `tests/test_scan_secrets.py` proving the finding
  is reported HIGH end to end.
- In-memory HIBP prefix cache: successful `check_pwned_password` /
  `check_pwned_passwords` range responses are cached per SHA-1 prefix
  for 5 minutes (`HIBP_CACHE_TTL_SECONDS`), so repeated checks of
  passwords sharing a prefix skip the network entirely until the
  entry expires; error responses are never cached. In-memory only, so
  a server restart starts cold.
- `tests/test_hibp_cache.py`: 6 unit tests (repeat check served from
  cache, distinct prefixes each fetched once, pre-seeded fresh entry
  honoured, expired entry refetched, 503 not cached, batch lookup
  reused by a later single check).
- `audit_dependencies`: CycloneDX SBOM input — a JSON file with
  `bomFormat: CycloneDX`, or named `sbom.json`, `cyclonedx.json`,
  `bom.json`, or `*.cdx.json`, is audited from its `components`:
  each component is identified by its package URL (`pkg:maven/...`,
  `pkg:npm/...`, `pkg:pypi/...`, `pkg:golang/...`, `pkg:cargo/...`),
  so one SBOM can mix ecosystems and each component is queried
  against its own (one querybatch call per ecosystem; the header
  lists them all as `Ecosystems:`). Components without a purl, with
  an unsupported purl type, or without a version are skipped rather
  than guessed at, and the SBOM's own root component
  (`metadata.component`) is not audited. All inputs now normalise to
  (name, version, ecosystem) triples, so the multi-ecosystem path
  shares the single-ecosystem query/report code.
- `tests/test_cyclonedx_sbom.py`: 13 unit tests (mixed-ecosystem
  parsing, scoped npm names, Go `v` prefix, purl qualifiers/subpath,
  root-component exclusion, bad-purl rejection, SBOM detection by
  `bomFormat` and by filename, per-ecosystem querybatch calls, vuln
  reporting with fixed-version guidance, empty-SBOM message,
  non-SBOM JSON and malformed JSON rejection).
- `audit_dependencies`: Maven support — a `pom.xml` is parsed for its
  `<dependencies>` (groupId:artifactId:version, the OSV Maven package
  name) and queried against the Maven ecosystem. Versions written as
  `${property}` references are resolved from the POM's `<properties>`
  block when possible; unresolvable references, unversioned entries,
  and `<dependencyManagement>` declarations are skipped rather than
  queried with a placeholder, and malformed XML yields no dependencies.
- `tests/test_maven_pom.py`: 11 unit tests (namespaced and
  namespace-free POMs, property resolution, dependencyManagement /
  unversioned / unresolvable skipping, malformed XML, Maven-ecosystem
  querybatch payload, vuln reporting, empty-POM message, unsupported
  manifest message naming `pom.xml`).
- `audit_dependencies`: fixed-version guidance — each reported
  vulnerability now reads "upgrade to >= X" (the lowest version that
  closes every OSV `affected` range for the queried version) or "no
  fixed version released" when an affected range has no fix yet
  (`last_affected` with no `fixed` event, or a reintroduced range).
  Ranges are walked event by event (`introduced` opens the window,
  `fixed` closes it, `last_affected`/`limit` bound it; a range with
  no `introduced` event counts as affected from the start), and
  entries for other ecosystems or without `ranges` are skipped, so
  the guidance never names a fix for a version the query already
  passed. A small best-effort version comparator (numeric runs sort
  numerically, a trailing pre-release tag sorts below the bare
  release) decides whether the queried version sits below a fix.
- `tests/test_fixed_versions.py`: 17 unit tests (version comparison:
  numeric runs, `v` prefix, pre-release, prefix ordering;
  fixed-version extraction: single/multiple/mixed ranges,
  already-fixed, before-introduced, fixed-gap, reintroduced,
  `last_affected`-only, no-`affected`, no-`ranges`, other-ecosystem;
  report lines for guided, unfixed, and range-less findings).
- `scan_secrets`: git-history scan (`history=True`) — streams
  `git log -p` for the path and scans added lines, so a secret
  committed and later removed is still found (it stays in history
  until the history is rewritten). Each finding names its commit
  short-SHA; the header reports commits scanned, capped at the 500
  most recent (the header says so when the cap cuts the log); JSON
  output carries a `history` object plus a `commit` per finding.
  The diff stream is parsed line by line (commit/file/hunk
  boundaries, new-file line numbers from hunk headers), so a huge
  history never lands in memory whole; removed lines are never
  scanned, binary extensions are skipped, and IaC block context is
  tracked per commit. `.gitignore` is deliberately not applied in
  history mode — a committed-then-ignored file is exactly what it is
  for — while `exclude` patterns and the baseline still apply, and
  `history` rejects `since=`.
- `tests/test_history_scan.py`: 10 unit tests (secret removed from
  HEAD still found with the right commit, attribution across
  commits, clean repo, non-repo error, `history`+`since` conflict,
  JSON shape, 500-commit truncation, `exclude`, single-file path,
  secrets across files and commits).
- `scan_secrets`: IaC credential scan — in Terraform (`.tf`,
  `.tfvars`), CloudFormation, and ARM files, a hardcoded credential
  assignment inside a sensitive resource block (`aws_db_instance` /
  `aws_rds_*` / `azurerm_sql_*` / `AWS::RDS::DBInstance` /
  `Microsoft.Sql/servers`, and similar database/SQL types) is a HIGH
  "IaC Credential" finding. Terraform blocks are tracked by brace
  depth so the context ends when the block closes; CloudFormation/ARM
  context lasts until the next `Type:` declaration; `.tfvars` files
  are treated as deployment values throughout. The same assignment
  outside a sensitive block is left to the generic/config heuristics,
  and placeholder values, `${var...}` interpolations, and
  `var.`/`local.` references stay clean.
- `tests/test_iac_credentials.py`: 12 unit tests (Terraform sensitive
  vs non-sensitive blocks, block-close context end, reference and
  placeholder skipping, Azure key forms, non-credential keys, tfvars
  without a block, code-file exclusion, CloudFormation RDS vs S3,
  ARM SQL server, JSON masking).
- `audit_dependencies`: OSV querybatch — all distinct dependencies are
  now queried in a single `POST /v1/querybatch` call instead of one
  query per package, with results aligned to queries by position
  (entries without a `vulns` key mean no known vulnerabilities). The
  batch keeps the single-query 429 retry behaviour (honouring
  `Retry-After`, else exponential backoff, clamped); a non-429 failure,
  network error, or truncated response counts every affected dep as a
  lookup failure instead of claiming it clean. `_osv_query` is kept
  for single-package callers. Existing OSV test fakes were updated to
  the batch contract (one batch post per audit, queries inspected
  instead of per-package payloads).
- `tests/test_osv_querybatch.py`: 6 unit tests (single batch call and
  payload shape, position alignment incl. vuln-less entries, 429
  retry with `Retry-After`, non-429 and network failures counted as
  lookup failures, truncated-results tail counted as a failure).
- `check_pwned_passwords`: batch breached-password check — one call
  audits a list of passwords with the same k-anonymity model as the
  single check (only SHA-1 hash prefixes sent, matching done
  locally). Passwords sharing a hash prefix are looked up once, so a
  batch costs one range request per distinct prefix; each password
  gets one numbered summary line (passwords never appear in the
  output) and the header carries breached/clean/error counts, while a
  per-prefix network or HTTP failure is reported on that prefix's
  lines instead of failing the whole batch. The single check now
  shares the same `_hibp_suffix_counts` lookup helper, with no change
  to its output or retry behaviour.
- `tests/test_batch_passwords.py`: 6 unit tests (empty list, one line
  per password in input order, shared-prefix queried once, empty
  entry without a request, per-prefix failure isolation, non-200
  status per line).
- `audit_this_codebase_prompt`: MCP prompt template chaining
  `scan_secrets` + `audit_dependencies` into a one-shot audit with a
  remediation summary (secrets to rotate first, HIGH before MED/LOW,
  then dependencies to upgrade, then suspected false positives). It
  registers via `mcp.prompt()` when the SDK supports prompts and
  otherwise stays a plain importable function returning the same
  text, so it is testable without a running server; the template
  forbids pasting real secrets and requires tool failures to be
  reported instead of claimed clean.
- `tests/test_audit_prompt.py`: 5 unit tests (tool chaining order,
  defaults, secrets-before-dependencies ordering, masked-preview and
  read-only rules, failure-reporting rule).
- `audit_dependencies`: `min_severity` filter — an optional severity
  floor (`LOW`, `MEDIUM`/`MED`, `HIGH`, `CRITICAL`, any case) hides
  vulnerabilities below the floor from the report and counts them in
  the header, so noisy dependency trees can be triaged by severity.
  Each reported vulnerability is tagged with its CVSS band and score
  (e.g. `[HIGH 7.5]`, from the highest score when a vuln carries
  several); unscored vulnerabilities are tagged `[UNKNOWN]` and are
  hidden by any filter, since they cannot be shown to meet the floor.
  A package whose vulnerabilities are all filtered out is not counted
  as vulnerable, and an unknown filter value is an error naming the
  valid values.
- `tests/test_min_severity.py`: 8 unit tests (CVSS band boundaries,
  highest-score selection, filter hiding + hidden count, fully
  filtered package reporting clean, no-filter behaviour keeping
  unscored vulnerabilities, `MED` alias + case-insensitivity, invalid
  value error).
- `audit_dependencies`: per-run OSV response cache — the same
  package@version is queried only once per run, even when several
  manifest entries reference it (a repeated pin, or the same package
  in both `dependencies` and `devDependencies`). Duplicate entries are
  dropped in first-seen order before querying, so the report lists
  each package once; `Dependencies checked` counts distinct packages
  and the header gains an `OSV cache hits` line when duplicates were
  served from the cache. The cache lives for one run only — OSV data
  changes, so nothing is persisted across runs.
- `tests/test_osv_cache.py`: 5 unit tests (dedupe order + hit count,
  no-duplicate behaviour, duplicate pin queried once and reported
  once, same name with different versions still queried separately,
  no cache line without duplicates).
- `audit_dependencies`: lockfile support — `package-lock.json` (npm),
  `poetry.lock` (PyPI), and `Cargo.lock` (crates.io) now resolve
  transitive dependencies instead of direct manifests only, so a
  vulnerability in a dependency-of-a-dependency is caught. The npm
  parser handles the v2/v3 `packages` map (scoped and nested
  `node_modules` paths, root entry skipped, exact duplicates
  deduped) and the legacy v1 `dependencies` tree; the TOML parser
  reads `[[package]]` name/version lines without a TOML library
  (stdlib `tomllib` only exists from Python 3.11, GuardX supports
  3.10), ignoring sources, checksums, dependency lists, and
  `[package.dependencies]` sub-tables. The unsupported-manifest
  error now lists the lockfile names.
- `tests/test_lockfiles.py`: 12 unit tests (packages-map parsing,
  scoped/nested names, root/versionless skipping, dedupe, v1 tree,
  bad-JSON tolerance, poetry/Cargo TOML parsing, npm/PyPI/crates.io
  audit wiring, empty-lock message, unsupported-manifest message).
- `scan_secrets`: incremental scan mode via `since=` — a git ref
  (e.g. `HEAD~1`, a branch, a commit SHA) scans only files changed
  since that ref in the scan path's repository (staged/unstaged edits
  plus untracked files), and a date/timestamp (ISO date/datetime or
  epoch seconds) scans only files modified after that time, so CI runs
  on large repos stay fast. Unchanged files are not counted as
  scanned; the report header notes the incremental selector and JSON
  output carries it as `since`. A value that is neither a resolvable
  ref nor a parseable date is an error.
- `tests/test_incremental_scan.py`: 8 unit tests (modified-file-only
  scan since HEAD, clean-tree no-op, untracked new file included,
  JSON `since` field, timestamp mode, date fallback inside a git
  repo, invalid-`since` error in text and JSON, timestamp parser
  variants).
- `scan_secrets`: `.guardx-baseline` allowlist — a baseline file at the
  scan root (or an explicit `baseline=` path) suppresses acknowledged
  findings by SHA-256 hash (relative path + finding type + secret
  value; line numbers excluded so suppression survives edits, and the
  raw secret never lands in the baseline file). Suppressed findings
  are counted in the report header and as `suppressed_count` in JSON
  output, so CI runs stay green on reviewed false positives while new
  findings still surface. A missing explicit baseline path is an
  error; a missing auto-discovered file means no suppression. The
  baseline file itself is never scanned.
- `tests/test_baseline.py`: 9 unit tests (suppression + count, unlisted
  findings still reported, line-shift stability, JSON
  `suppressed_count`, explicit path + missing-path error, comment /
  blank / malformed line tolerance, no-baseline behaviour, single-file
  scans, baseline file excluded from the scan).
- `scan_secrets`: config-file credential heuristic — in `.env`, `.ini`,
  YAML, JSON, TOML, and `.properties` files, a credential-named key
  (last `-`/`_` split token `password`/`secret`/`token`/…) with a
  non-placeholder value is a MED "Config Credential" finding, catching
  unquoted values and `:` assignments the generic pattern misses.
  Runs only after the known patterns miss, only in config files, and
  skips placeholders (`changeme`, `${VAR}` references, masked values)
  and non-credential names (`password_length`, `secret_santa`).
- `tests/test_config_credentials.py`: 9 unit tests (.env / YAML / JSON /
  INI positives, code-file exclusion, placeholder and reference
  skipping, non-credential names clean, known-pattern precedence,
  JSON masking).
- `scan_secrets`: entropy-based LOW findings — lines no known pattern
  matches are checked for long high-entropy quoted strings (at least
  20 characters, Shannon entropy at least 4.0 bits/char), reported as
  "High-Entropy String" findings for custom token formats. Kept
  separate from `_match_line` so the pattern suite's false-positive
  cases stay valid; a known pattern always wins and the
  one-finding-per-line rule is preserved. Plain English and pure hex
  hashes stay below the threshold by design.
- `tests/test_entropy.py`: 9 unit tests (custom token is LOW and
  masked, helper/pattern separation, known-pattern precedence,
  low-entropy / hex-hash / short / repeated strings stay clean, one
  finding per line, JSON finding masked).
- `scan_secrets`: per-file finding counts in the report header — when
  findings exist, the header lists each affected file with its count
  ("Per-file findings"), most-affected file first, so triage starts
  where the findings cluster; the same map is exposed as
  `per_file_counts` in `json_output` mode. Clean scans carry no
  per-file block.
- `tests/test_scan_secrets.py`: 5 unit tests (header lists per-file
  counts, most-affected file first, clean scan has no block, JSON
  `per_file_counts` agrees with the text header, single-file scan).
- `tests/test_pattern_suite.py`: true-positive / false-positive coverage for
  the entire `scan_secrets` pattern suite — every one of the 14 patterns in
  `SECRET_PATTERNS` now has realistic true-positive lines (asserting the
  pattern fires with the right name and severity) and near-miss
  false-positive lines (asserting the whole line is clean, so each case
  also guards the other patterns against over-matching). A meta-test
  asserts the case table covers all 14 patterns, so a future pattern added
  without cases fails the suite.
- `check_pwned_password`: retry transient network failures — an
  `httpx.RequestError` now retries twice (initial attempt + 2 retries) with
  full-jitter backoff (`random.uniform(0, 1)` then `random.uniform(0, 2)`
  seconds) before reporting the error. HTTP error statuses are not
  retried. Docstring documents the retry behavior.
- `tests/test_pwned_password.py`: 3 new unit tests (flaky-then-success,
  give-up after two retries, jittered growing backoff); the network-failure
  test now also asserts the 3-attempt count and zeroes the backoff so the
  suite stays fast.
- `scan_secrets`: repo-wide secret dedup — the report header now carries a
  "Unique secrets" count (distinct secret values across the whole scan),
  so a key committed in many files is reported once per location but
  counts as one unique secret. Deduplication compares raw values, not
  masked previews, and per-file findings are unchanged. The clean-scan
  header reports `Unique secrets: 0`.
- `tests/test_scan_secrets.py`: 5 unit tests (same secret in two files /
  twice in one file counts once, different secrets each count, masked
  previews are not the dedup key, clean scan reports zero).
- `scan_secrets`: `json_output` parameter — returns the report as
  machine-readable JSON instead of text (for CI pipelines): the path,
  files scanned, finding count, unique-secrets count, per-severity
  counts, and a findings array of {file, line, type, severity, match}
  with masked previews; path errors become {"error": ...} objects.
- `tests/test_scan_secrets.py`: 6 unit tests (valid JSON shape, masked
  previews never leak raw values, dedup count in JSON, clean-scan JSON,
  error-as-JSON, default output still text).
- `audit_dependencies`: OSV rate-limit backoff — HTTP 429 responses from
  OSV.dev are now retried (up to 3 retries per package) instead of being
  reported as lookup failures. A `Retry-After` response header is honored
  (delta-seconds form, clamped to 60s; the HTTP-date form falls back to
  the exponential 1s/2s/4s backoff), so a rate-limited burst no longer
  blanks the whole report.
- `tests/test_osv_backoff.py`: 10 unit tests (Retry-After honored, backoff
  fallback, 60s clamp, malformed header, give-up after max attempts,
  non-429 failure fast-path, network-error path, end-to-end audit retry).
- `audit_dependencies`: Go module support — `go.mod` manifests are now
  audited against OSV's Go ecosystem. Both block-form and single-line
  `require` directives are parsed (versions keep their `v` prefix, which
  OSV normalises); other directives (`replace`, `retract`, `exclude`,
  ...) are ignored. README feature list, tool reference, and
  contributing notes updated.
- `tests/test_go_mod.py`: 9 unit tests (block/single-line parsing,
  `// indirect` comment stripping, directive exclusion, empty files,
  `v`-prefix retention, Go-ecosystem query payloads, end-to-end vuln
  report, unsupported-manifest message).
- `scan_secrets`: honours a `.gitignore` at the scan root — basename
  patterns match at any depth, patterns with an interior/leading `/` are
  root-anchored, trailing `/` restricts to directories, `!` negates, and
  the last matching pattern wins; matched directories are pruned from the
  walk so their contents are never read. Applies to directory scans and to
  single-file scans (via the file's own directory).
- `tests/test_gitignore.py`: 13 unit tests (blank/comment lines ignored,
  basename wildcards at any depth, dir pruning, nested-dir matching,
  root-anchored vs bare trailing-slash patterns, `!` negation, last-match
  wins, `**` spanning, hard-coded dirs still applied, single-file honoring).
- `scan_secrets`: `exclude` parameter — comma-separated glob patterns for
  noisy paths (e.g. `"*.min.js,fixtures/*"`); bare patterns match any path
  segment, patterns with `/` are path-anchored, matched directories are
  pruned from the walk. Stacks on top of `.gitignore` and the built-in
  ignore dirs.
- `tests/test_gitignore.py`: 7 unit tests for `--exclude` semantics (bare
  pattern at any depth, path-anchored `fixtures/*`, comma-separated list,
  dir pruning, empty string no-op, single-file exclusion, stacking with
  `.gitignore`). Full suite: 43 green.
- `scan_secrets`: long lines are now scanned with a sliding window instead
  of being skipped — minified bundles are chunked into overlapping
  2000-char windows (1500-char stride), so secrets buried past the old
  2000-char cutoff, including ones straddling a window boundary, are
  caught; still at most one finding per line.
- `scan_secrets`: severity-graded findings — every pattern is now marked
  HIGH (live credentials, private key blocks), MED (generic secret
  assignments), or LOW; each finding carries its `[SEV]` tag and the
  report header prints per-severity counts
  (`Findings: N (HIGH: x, MED: y, LOW: z)`).
- `tests/test_scan_secrets.py`: 7 unit tests for the severity grading
  (HIGH/MED tags, header counts, clean-report zeros, masking intact).
  Stub installation is now idempotent across test modules via a
  process-wide sentinel so `tests/` run green together; each module loads
  `server.py` under its own name to avoid clobbering `sys.modules`.
- `tests/test_pwned_password.py`: 10 unit tests for `check_pwned_password`
  (breached/clean verdicts, count formatting, prefix-only transmission,
  case-insensitive suffix match, network/HTTP error paths, `Add-Padding`
  and User-Agent headers, malformed-line tolerance). Runs with stdlib-only
  pytest via `mcp`/`httpx` stubs — no third-party installs needed.

### Fixed
- `requirements.txt`: pinned `mcp` to `>=1.2.0,<2` — the unpinned
  `mcp>=1.2.0` pulled mcp 2.x on fresh installs, whose stub
  `fastmcp.py` raises and breaks `server.py`. The pin matches the
  README's Troubleshooting guidance (verified: a fresh venv now
  resolves to mcp 1.30.0 and `server.py` imports cleanly).

### Added
- `scan_secrets`: 5 new detection patterns — Stripe Restricted Key
  (`rk_live_`), Discord Bot Token (classic `M…`/`N…` and `mfa.` forms),
  Slack Incoming Webhook URL, GitLab Personal Access Token (`glpat-`),
  and SendGrid API Key (`SG.…`).

### Docs
- README: added a **Sample output** section with real output captured from
  all three tools (`scan_secrets`, `audit_dependencies` against
  `requests==2.28.0` / `urllib3==1.26.0` via OSV.dev, and
  `check_pwned_password` against Have I Been Pwned).
- README: added a **Data sources** section documenting the CVE source
  (OSV.dev, queried live per run — no local DB to refresh) and the HIBP
  k-anonymity model.
- README: added a **Troubleshooting** section (pin `mcp<2` — the 2.x SDK
  renamed `FastMCP`; internet required for the audit and password tools).
- README: fixed the local folder name in the clone instructions
  (`cd Guardx-mcp`, matching what `git clone` actually creates).
- Added this CHANGELOG.

### Docs
- README **Data sources**: documented refresh cadence for both data sources
  (OSV ingestion freshness caveat; HIBP corpus is refreshed by HIBP as new
  breaches are added — counts reflect the corpus at query time) and the
  `Add-Padding: true` privacy detail in the k-anonymity section.

## 2026-06-22 — docs: MCP client setup

- Setup guides for five clients: Claude Code (CLI), Claude Desktop (app),
  Gemini CLI, OpenAI Codex (CLI + IDE), Cursor / VS Code.
- Clone URL documented as `harshzagade/Guardx-mcp`.

## 2026-06-22 — rebrand: GuardX (guardx-mcp)

- Project renamed to GuardX; framed as the blue-team companion to red-team
  tooling (inspects your own code, never probes live targets).

## 2026-06-22 — docs: professional README pass

- Badges (Python 3.10+, MCP-compatible, MIT, no API keys, defensive only).
- Real terminal screenshots for all three tools under `assets/`.
- Defensive-use-only disclaimer and tool reference table.

## 2026-06-22 — Initial commit

- `scan_secrets(path, max_findings=200)`: recursive scan for 9 secret
  patterns (AWS key ID / secret, GitHub and Slack tokens, Google API key,
  Stripe secret key, private key blocks, generic secret assignments, JWTs).
  Findings are masked; binaries, common ignore dirs, and files over 1 MB
  are skipped.
- `audit_dependencies(path)`: audits `requirements.txt` (PyPI) and
  `package.json` (npm) against the OSV.dev vulnerability database.
  Only pinned versions are checked.
- `check_pwned_password(password)`: checks against Have I Been Pwned via
  k-anonymity — only the first 5 characters of the SHA-1 hash are sent.
- Keyless: no API keys or accounts needed; MIT license.
