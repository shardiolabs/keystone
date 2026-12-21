# Status: Wire up non-destructive `keystone doctor host` — 2026-12-21 (branch `feat/doctor-host`)

Implemented `keystone doctor host <host>`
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
    version skew and missing capabilities (ADR 0017; only `PLACEMENT_REQUIRED`
    capability gaps fail `version_compatibility`, while optional missing
    capabilities warn), development-controls exposure, memory domains (distinct
    unreadable-capacity vs zero-available warnings, policy warnings, offline
    stale-session guard, and diagnostic-only outside GPU process notes that do
    not fail healthy desktop/laptop GPUs), registered engine profiles (missing
    profiles, drifted/unmeasured fingerprints, LMCache drift, retiring state,
    invalid custom manifests, missing `deep_park` capability, combining both
    failures and warnings), group peer networking findings, and tracing export
    health.
  - Propagates retryable (`429`/`503`), auth, and transport errors from
    `/engines`; falls back to host session profiles (with `null` for
    unavailable fields and an explicit `engine_inventory` warning) only when an
    older server returns `not_found` or `unsupported` for `/engines`.
  - Relationship to `crates/keystone-agent/src/doctor.rs`: the agent helper
    performs local on-host `--version` and memory checks without a running
    role; the CLI command reads published server/standalone inventory without
    spawning processes.
  - Exit-code contract: exits `0` whenever the diagnostic report succeeds
    (matching `status` and `inspect`, even on `warn`/`fail`; scripts inspect
    `--format json` `.status`), and exits non-zero when the host is not found
    (`not_found`, exit 2) or the management API fails.
- Sanitized keys as well as values through `one_line` in
  `crates/keystone-cli/src/detail.rs` (`Detail::row`) so all displayed text in
  `doctor::render` strips control characters, and restricted interpolated
  `next_command` targets to safe identifier characters.
- Wired `Command::Doctor { host }` through `crates/keystone-cli/src/remote_roles.rs`
  (preferring exact `host_id` match before `name`, returning `not_found` when
  absent), routed default text output through `doctor::render` in
  `crates/keystone-cli/src/views.rs`, and updated the CLI help description in
  `crates/keystone-cli/src/grammar.rs` (removing "Not available in this
  release").
- Documented `keystone doctor host <name>` with sample output and exit-code
  behavior in `docs/guide/several-machines.md`.
- Added unit tests in `crates/keystone-cli/src/doctor.rs` (including a real
  serialized `HostSessionView`, control-character sanitization on keys and
  values, and every degraded host state) and end-to-end standalone router and
  CLI exit-code tests in `crates/keystone-cli/tests/standalone_inventory.rs`.
  Before this change, `keystone doctor host` failed as unsupported; all new
  tests pass on this branch.

Verification (CPU and Fake-engine tests only; not live qualification):
- `scripts/ci-local.sh` passed all 9 steps (`fmt`, `name`, `clippy`, `unit`,
  `runtime`, `shellcheck`, `installer`, `changes`, `web`).
- Targeted suites passed: `keystone-cli` (`--lib doctor`, 9 passed; `--lib views`,
  19 passed; `--test grammar`, 37 passed; `--test standalone_inventory`, 1
  passed covering real router, CLI exit codes 0 and 2, and `/engines` 503/404
  handling; `--test wording_gate`, 5 passed).
- Deep suites (`scripts/ci-local.sh --only core` and `--only workspace`):
  5,594 passed with no new failures against `origin/main` (`bb4877d2`); all 43
  failures are pre-existing on `origin/main` or from local umask/temp-dir mode
  775 (`lmcache` env order, `vllm_frozen`, 8 `keystone-config` integration
  golden fingerprint tests, 4 `keystone-protocol` `protocol_v2` probe tests,
  and `keystone-cli` temp-dir/role-shutdown checks).
- CPU and Fake-engine tests are not live qualification; live checks on one
  discrete-GPU host and one unified-memory host remain owed.

# Release note: CLI

- **Added `keystone doctor host <name>`.** Runs non-destructive readiness and
  health checks against a host's inventory (enrollment, connectivity, version
  compatibility, development controls, memory domains, outside GPU holders,
  engine registration fingerprints, group peer networking, and tracing) in
  human-readable text by default or JSON with `--format json`, with exact
  follow-up commands for warnings and failures.
