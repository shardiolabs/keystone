# Status: Lifecycle model state-count pin, isolation/bundle hardening, and `doctor host` polish — 2026-12-22 (branch `chore/hygiene-followups`)

Addressed non-blocking follow-up items across recent 0.5.0 feature slices (PR #512, PR #516, PR #518, and `keystone doctor host`).

What changed:
- **Lifecycle formal model parity (`crates/keystone-store/tests/lifecycle_model.rs`):** Pinned `assert_eq!(visited.len(), 61_020)` so any drift between the Rust BFS model checker and TLC's exact reachable state count fails immediately.
- **Engine isolation (`crates/keystone-adapters/src/isolation_manifest.rs`):** Rejected `Component::ParentDir` (`..`) in `default_kernel_cache_plan` overrides and added a unit test verifying `/tmp/keystone-cache/../..` fails closed with `engine_isolation_policy_invalid`.
- **Bundles & install preview hardening (`crates/keystone-agent/src/bundles.rs`, `crates/keystone-config/src/bundle.rs`, `crates/keystone-store/src/bundles.rs`, `crates/keystone-management/src/{host_admin.rs,bundles.rs}`, tests):**
  - Age-gated `sweep_stale_staging_dirs` (1 hour) so concurrent imports never remove an active staging directory, and restricted corrupt-snapshot replacement to `bundle_snapshot_corrupt` errors rather than transient I/O errors.
  - Replaced substring `..` check in `check_portable_local_path` with `Component::ParentDir` + backslash check so names like `qwen-v1..2` stay portable while `../` escapes remain refused.
  - Added atomic `Store::consume_bundle_install_preview` enforcing 24-hour preview TTL, all binding columns, and single-use deletion inside one `Immediate` transaction before dispatch; routed bundle install preview/start through `host_admin::execute_value` so session revocation ends waits and start returns `202 Accepted`.
  - Updated `build_bundle_plan` missing-approvals comparison to honor trailing-`*` globs in `approved_env` and directory prefixes in `approved_paths`.
- **`keystone doctor host` polish (`crates/keystone-cli/src/{doctor.rs,remote_roles.rs}`, `crates/keystone-cli/tests/standalone_inventory.rs`, `docs/guide/several-machines.md`):** Documented complete sample output and HTTP 503 exit code (`13`), pinned `report["status"] == "warn"` in `standalone_inventory`, and removed a dead `err.retry_after_ms.is_none()` condition in `management_call_optional`.

Verification: all 11 steps of `scripts/ci-local.sh --deep` passed with zero failures (`fmt`, `name`, `clippy`, `runtime`, `shellcheck`, `installer`, `changes` pass; `unit`: 2,673 passed, 0 failed, 5 ignored; `web`: 415 passed across 19 files, 0 failed, `eslint`/`svelte-check`/`tsc`/`vite build` clean; `core`: 2,594 distinct passed excluding the 1 nested `owned_state` summary, 0 failed, 0 ignored; `workspace`: 3,192 passed, 0 failed, 5 ignored). CPU, SQLite, and Fake-engine tests are not qualification.

# Release note: none
