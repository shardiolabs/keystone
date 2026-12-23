# Status: Lifecycle model state-count pin, isolation/bundle hardening, and `doctor host` polish — 2026-12-22 (branch `chore/hygiene-followups`)

Addressed non-blocking follow-up items across recent 0.5.0 feature slices (PR #512, PR #516, PR #518, and `keystone doctor host`).

What changed:
- **Lifecycle formal model parity (`crates/keystone-store/tests/lifecycle_model.rs`):** Pinned `assert_eq!(visited.len(), 61_020)` so any drift between the Rust BFS model checker and TLC's exact reachable state count fails immediately.
- **Engine isolation (`crates/keystone-adapters/src/isolation_manifest.rs`):** Rejected `Component::ParentDir` (`..`) in `default_kernel_cache_plan` overrides and added a unit test verifying `/tmp/keystone-cache/../..` fails closed with `engine_isolation_policy_invalid`.
- **Bundles & install preview hardening (`crates/keystone-agent/src/bundles.rs`, `crates/keystone-config/src/bundle.rs`, `crates/keystone-store/src/bundles.rs`, `crates/keystone-management/src/{host_admin.rs,bundles.rs}`, tests):**
  - Age-gated `sweep_stale_staging_dirs` (1 hour) so concurrent imports never remove an active staging directory; separated `verify_and_read_snapshot` open-path I/O errors (`snapshot_io_error`) from structural corruption (`bundle_snapshot_corrupt`) and classified recoverable corruption codes so flipped/deleted/injected/missing snapshot files still recover cleanly on re-import while transient I/O errors never delete a live snapshot.
  - Replaced substring `..` check in `check_portable_local_path` with `Component::ParentDir` + backslash check so names like `qwen-v1..2` stay portable while `../` escapes remain refused.
  - Replaced separate preview get/delete with atomic `Store::consume_bundle_install_preview` enforcing 24-hour preview TTL, all binding columns (rolling back on mismatch), and single-use deletion inside one `Immediate` transaction before dispatch (so concurrent starts cannot race and any subsequent dispatch failure requires a fresh preview, matching the Web UI contract); routed bundle install preview/start through `host_admin::execute_value` so session revocation ends waits and start returns `202 Accepted`.
  - Updated `build_bundle_plan` missing-approvals comparison to honor trailing-`*` globs in `approved_env` while refusing Keystone-owned names via `engine_env::is_owned`, and rejecting `Component::ParentDir` in `approved_paths`.
- **`keystone doctor host` polish (`crates/keystone-cli/src/doctor.rs`, `crates/keystone-cli/tests/standalone_inventory.rs`, `docs/guide/several-machines.md`):** Documented exact `doctor::render` sample output and HTTP 503 exit code (`13`), and pinned `report["status"] == "warn"` in `standalone_inventory`.

Verification: all 11 steps of `scripts/ci-local.sh --deep` passed with zero failures (`fmt`, `name`, `clippy`, `runtime`, `shellcheck`, `installer`, `changes` pass; `unit`: 2,674 passed, 0 failed, 5 ignored; `web`: 415 passed across 19 files, 0 failed, `eslint`/`svelte-check`/`tsc`/`vite build` clean; `core`: 2,595 distinct passed excluding the 1 nested `owned_state` summary, 0 failed, 0 ignored; `workspace`: 3,193 passed, 0 failed, 5 ignored on clean re-run after one transient startup flake in `keystone-cli --test startup_ownership`). CPU, SQLite, and Fake-engine tests are not qualification.

# Release note: none
