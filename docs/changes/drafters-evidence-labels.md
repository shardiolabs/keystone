# Status: Explicit `not measured` and comparison-status labels in drafter catalog output — 2026-12-21 (branch `feat/drafters-evidence-labels`)

Owner direction (2026-12-21): surface explicit `not measured` labels for
unobserved catalogs, entries, and filtered scopes, and classify each comparison
row's pairing status without calling measured baselines "not measured"
([SPEC](../SPEC.md#17-observability-and-benchmark-evidence) §17, §20 T51, §21;
[ADR 0042](../design/adr/0042-drafter-catalog.md#amendment-a1-owner-direction-2026-12-21-explicit-not-measured-and-comparison-status-labels) A1).

What changed:
- Added an additive `"comparison"` field to each row returned by
  `Catalog::comparisons` in `crates/keystone-config/src/drafters.rs`:
  `"paired"`, `"baseline"` (`method: none` with no baseline), `"unpaired"`
  (drafter without baseline), `"not_comparable"` (non-speculative launch
  settings differ), or `"no_common_metric"` (neither `decode_tps` nor
  `aggregate_tps` present on both). JSON `comparisons(Some(&scope))` remains
  `[]` on zero matches, and existing `outcome` / `reason` fields are unchanged.
- Updated `show_drafters` and `compare_drafters` in
  `crates/keystone-cli/src/views.rs`:
  - `show drafters` prints `Measurements: not measured (no recorded
    observations in this catalog)` when a catalog has no observations, and
    lists unmeasured entries in a `Detail` section (`Entries without
    observations (not measured)`) so every entry ID passes through `one_line`
    control-character sanitization on its own row.
  - `compare drafters` distinguishes an empty catalog
    (`Measurements: not measured ...`) from an unmatched `--scope` filter
    (`Filtered scope: not measured ...`), prints a `Comparison` row on every
    observation (preserving unknown/unrecognized strings without masking),
    keeps absent metrics and missing baselines labeled `unknown`, and emits no
    recommendation line.
- Updated `docs/design/adr/0042-drafter-catalog.md` (Amendment A1),
  `docs/SPEC.md` (§17, T51, §21, plus T67 `--hf-overrides` clause from PR #506
  follow-up), and `docs/guide/deploy.md`.
- Added T51 tests in `crates/keystone-config/src/drafters.rs` and
  `crates/keystone-cli/tests/drafters_cli.rs` (including ANSI ESC / newline
  terminal-injection coverage). The new tests fail against `origin/main`
  (`e2b9fd0a`) because empty/unmatched views printed blank, rows carried no
  `comparison` field, and unmeasured entries were unlisted; all pass on this
  branch.

Verification (CPU and Fake-engine tests only; not live qualification):
- `scripts/ci-local.sh` passed all 9 steps (`fmt`, `name`, `clippy`, `unit`,
  `runtime`, `shellcheck`, `installer`, `changes`, `web`).
- Targeted suites passed: `keystone-config` (`--lib drafters`, 18 passed),
  `keystone-cli` (`--test drafters_cli`, 8 passed; `--test wording_gate`,
  5 passed; `--lib views`, 19 passed).
- Deep suites (`scripts/ci-local.sh --only core` and `--only workspace`):
  5,586 passed with no new failures against `origin/main` (`e2b9fd0a`); all 42
  failures are pre-existing on `origin/main` or from local umask (`lmcache`
  env order, `vllm_frozen`, 8 `keystone-config` integration golden fingerprint
  tests, 4 `keystone-protocol` `protocol_v2` probe tests, and `keystone-cli`
  temp-dir mode 775 checks).
- Output-only offline CLI/config change; no live GPU row is needed, and CPU
  tests do not qualify any engine or drafter recipe.

# Release note: Engines

- **`show drafters` and `compare drafters` now label unobserved catalogs,
  entries, and `--scope` filters explicitly as `not measured`, and classify
  each comparison row's pairing status.** Empty catalogs, unmeasured entries,
  and unmatched `--scope` filters print `not measured` in default text output
  instead of a blank section, and each comparison row reports `Comparison`
  (`paired`, `baseline`, `unpaired (no baseline)`, `not comparable`, or
  `no common throughput metric`) without making recommendations.
