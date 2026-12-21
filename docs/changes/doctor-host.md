# Status: Wire up non-destructive `keystone doctor host` — 2026-12-21 (branch `feat/doctor-host`)

Owner direction (2026-12-21): wire up `keystone doctor host <host>`
([SPEC](../SPEC.md#42-preparation-is-not-deployment) §4.2,
[SPEC](../SPEC.md#14-action-first-cli-and-interfaces) §14, T07) as a
read-only, non-destructive host health and readiness report on both server and
standalone roles.

What changed:
- Added `crates/keystone-cli/src/doctor.rs` (`evaluate` and `render`) to
  compose existing read-only `/management/v1/hosts` and `/management/v1/engines`
  inventory into a structured diagnostic report (`schema_version: 1`, `status`,
  `summary`, `host`, `domains`, `engines`, `checks` with `id`, `category`,
  `status`, `summary`, and shell-safe `next_command`):
  - Checks enrollment/revocation, connectivity/reconciliation/drain/eligibility,
    version skew and missing capabilities (ADR 0017), development-controls
    exposure, memory domains (capacity, warnings, outside GPU processes),
    registered engine profiles (missing profiles, drifted/unmeasured
    fingerprints, retiring state, invalid custom manifests, missing `deep_park`
    capability), group peer networking findings (when configured), and tracing
    export health (when enabled).
  - Falls back to host session profiles with an explicit `engine_inventory`
    warning if `/engines` is unavailable.
  - Sanitizes all displayed text through `Detail` / `one_line` and restricts
    interpolated `next_command` targets to safe identifier characters.
- Wired `Command::Doctor { host }` through `crates/keystone-cli/src/remote_roles.rs`
  (sharing the exact role target resolution and host lookup used by `list hosts`
  and `inspect host`), routed default text output through `doctor::render` in
  `crates/keystone-cli/src/views.rs`, and updated the CLI help description in
  `crates/keystone-cli/src/grammar.rs` (removing "Not available in this
  release").
- Documented `keystone doctor host <name>` in `docs/guide/several-machines.md`.
- Added unit tests in `crates/keystone-cli/src/doctor.rs` and an end-to-end
  standalone management router test in
  `crates/keystone-cli/tests/standalone_inventory.rs`. Before this change,
  `keystone doctor host` failed as unsupported; all new tests pass on this
  branch.

Verification (CPU and Fake-engine tests only; not live qualification):
- `scripts/ci-local.sh` passed all 9 steps (`fmt`, `name`, `clippy`, `unit`,
  `runtime`, `shellcheck`, `installer`, `changes`, `web`).
- Targeted suites passed: `keystone-cli` (`--lib doctor`, 6 passed; `--lib views`,
  19 passed; `--test grammar`, 37 passed; `--test standalone_inventory`, 1
  passed; `--test wording_gate`, 5 passed).
- Deep suites (`scripts/ci-local.sh --deep`) pending final review pass before
  merge.
- CPU and Fake-engine tests are not live qualification; live checks on one
  discrete-GPU host and one unified-memory host remain owed.

# Release note: CLI

- **Added `keystone doctor host <name>`.** Runs non-destructive readiness and
  health checks against a host's inventory (enrollment, connectivity, version
  compatibility, development controls, memory domains, outside GPU holders,
  engine registration fingerprints, group peer networking, and tracing) in
  human-readable text by default or JSON with `--format json`, with exact
  follow-up commands for warnings and failures.
