# Status: Move `main` to `0.7.0-dev` and fix multi-line keyword check in LMCache salt inspection — 2026-12-25 (branch `chore/bump-0.7.0-dev-and-p2-fix`)

Post-`v0.6.0` development version bump and Fable review follow-up:

- **Development version (`Cargo.toml`, `Cargo.lock`, `web/package.json`, `web/package-lock.json`, `AGENTS.md`):**
  Moved `main` from `0.6.0` to `0.7.0-dev` so builds from `main` report
  `"prerelease": true` and remain distinct from `release/0.6` (`v0.6.0`).
  Updated `AGENTS.md` to list `0.6.0` on `release/0.6` as the previous release
  and record the 2026-12-25 owner-approved laptop live qualification
  environments.
- **LMCache `assigns_identifier` multi-line depth fix (`crates/keystone-agent/src/lmcache_install.rs`, `tests/lmcache_install.rs`):**
  Carried bracket depth across lines in `assigns_identifier` so multi-line
  keyword arguments (`cache_salt=ipc_key.cache_salt,` inside `for_chunks(` and
  `cache_salt=cache_salt,` inside `cls(`) are not falsely flagged as local
  rebindings, and added positive keyword-form test coverage across vLLM and
  SGLang.
- **Doc cleanups (`crates/keystone-config/src/tensorfold_native.rs`, `docs/guide/engine-flags.md`, `docs/changes/engine-compat-hardening.md`):**
  Updated `validate_args` doc comment to name `--dsv41-assets` and
  `--dsv41-engram-dir`, noted `engine_isolation: files` directory scope in
  `docs/guide/engine-flags.md`, and completed the qualification note in
  `docs/changes/engine-compat-hardening.md`.

CPU and Fake-engine tests are not qualification; live GPU qualification of the
December 2026 engine releases remains separate.

# Release note: none
