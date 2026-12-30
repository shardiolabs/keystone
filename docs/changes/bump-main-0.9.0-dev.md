# Status: Move `main` to `0.9.0-dev` and sync `0.8.1` release docs — 2026-12-30 (branch `chore/bump-main-0.9.0-dev`)

Post-`v0.8.1` housekeeping on `main`:

- **Development version (`Cargo.toml`, `Cargo.lock`, `web/package.json`, `web/package-lock.json`, `AGENTS.md`):**
  Moved `main` from `0.8.0` to `0.9.0-dev` so builds from `main` report
  `"prerelease": true` and remain distinct from `release/0.8` (`v0.8.0` /
  `v0.8.1`).
- **Release docs sync (`docs/operations/release-notes-0.8.1.md`, `docs/runbooks/f2-current-status.md`, `docs/guide/index.md`):**
  Synced the published `0.8.1` release notes, runbook entry, and guide index
  link from `v0.8.1`, removing the already-released
  `docs/changes/cache-install-github-wheel.md`.

# Release note: none
