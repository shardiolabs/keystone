# Status: Reconcile `main` with `release/0.5` (`v0.5.6`) and move `main` to `0.6.0-dev` — 2026-12-23 (branch `build/reconcile-0.6.0-dev`)

`release/0.5` has advanced through `v0.5.6` (`2503c982`), while `main` still built as `0.5.0`, lacked `docs/operations/release-notes-0.5.{3..6}.md`, retained already-released `docs/changes/` files for `0.5.1` and `0.5.2`, and listed `0.4.0` as the latest release in `AGENTS.md`.

- **Version.** Moved the workspace version in `Cargo.toml`, `Cargo.lock`, `web/package.json`, and `web/package-lock.json` from `0.5.0` to `0.6.0-dev` so development builds from `main` report `"prerelease": true` and are distinct from `0.5.x` releases.
- **Release notes & runbook reconciliation.** Synced `docs/operations/release-notes-0.5.{3,4,5,6}.md` and the `0.5.1`/`0.5.2` runbook entries in `docs/runbooks/f2-current-status.md` from `origin/release/0.5`, and removed the already-shipped `docs/changes/container-gpu-inventory-scoping.md` and `docs/changes/tensorfold-cache-salt.md` files. All code fixes from `0.5.1`–`0.5.6` were already present on `main`.
- **Working agreement.** Updated `AGENTS.md` to name `0.5.6` on `release/0.5` as the latest release and `0.6.0` as the work on `main`.
- **Verification:** `scripts/ci-local.sh --deep` passed all 11 steps (`fmt`, `name`, `clippy`, `unit`: 2,675 passed / 0 failed / 5 ignored, `runtime`: 444 passed, `shellcheck`, `installer`, `changes`, `web`: 415 passed across 19 files, `core`: 2,596 distinct passed excluding the nested `owned_state` child summary / 0 failed / 0 ignored after retrying one transient `compose` startup timeout, and `workspace`: 3,193 passed / 0 failed / 5 ignored; 5,789 distinct Rust tests across `core` + `workspace`). `scripts/assemble-changes.sh --dry-run 0.6.0` passed cleanly. No runtime behavior changes. CPU and Fake-engine tests are not qualification.

# Release note: none
