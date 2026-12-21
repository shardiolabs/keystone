# Status: Explicit `not measured` evidence labels in drafter catalog output — 2026-12-21 (branch `feat/drafters-evidence-labels`)

Owner direction (2026-12-21): surface explicit `not measured` evidence labels
in offline drafter catalog views so unobserved catalogs, entries, or filtered
scopes never appear silently blank
([SPEC](../SPEC.md#17-observability-and-measurement-discipline) §17, T51;
[ADR 0042](../design/adr/0042-drafter-catalog.md) §4).

What changed:
- Added an additive `"evidence"` field (`"measured"` or `"not_measured"`) to
  each row returned by `Catalog::comparisons` in
  `crates/keystone-config/src/drafters.rs`, reflecting whether a paired
  throughput comparison against a matching no-drafter baseline backs `outcome`.
  JSON `comparisons(Some(&scope))` continues to return `[]` when no observation
  matches `scope`, and existing `outcome` / `reason` fields are unchanged.
- Updated `show_drafters` and `compare_drafters` in
  `crates/keystone-cli/src/views.rs`:
  - `show drafters` prints `Measurements: not measured` when a catalog has no
    observations and lists any entries without observations under
    `Unmeasured entries (not measured)`.
  - `compare drafters` prints `Scope status: not measured` when no observations
    match (empty catalog or unmatched `--scope`) and prints an `Evidence` row
    (`measured` or `not measured`) on every comparison entry, while keeping
    absent metrics and missing baselines labeled `unknown` and emitting no
    recommendation line.
- Updated `docs/SPEC.md` (§17, T51, and T67 `--hf-overrides` clause from PR
  #506 follow-up) and `docs/guide/deploy.md`.
- Added T51 tests in `crates/keystone-config/src/drafters.rs` and
  `crates/keystone-cli/tests/drafters_cli.rs`.

Verification (CPU and Fake-engine tests only; not live qualification):
- `scripts/ci-local.sh` passed all 9 steps (`fmt`, `name`, `clippy`, `unit`,
  `runtime`, `shellcheck`, `installer`, `changes`, `web`).
- Targeted suites passed: `keystone-config` (`drafters`, 18 passed),
  `keystone-cli` (`--test drafters_cli`, 8 passed; `--test wording_gate`,
  5 passed; `--lib views`, 19 passed).
- Output-only offline CLI/config change; no live GPU row is needed, and CPU
  tests do not qualify any engine or drafter recipe.

# Release note: Engines

- **`show drafters` and `compare drafters` now label unmeasured scopes and
  entries explicitly as `not measured`.** Empty catalogs, unmeasured catalog
  entries, and `--scope` filters with no matching observations print
  `not measured` in default text output instead of a blank section, and each
  comparison row labels its evidence as `measured` or `not measured` without
  making recommendations.
