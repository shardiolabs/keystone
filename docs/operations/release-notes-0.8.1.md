# Shardio Keystone 0.8.1

Shardio Keystone 0.8.1 is a patch release on the `0.8` line that fixes
`keystone cache install` and `keystone cache add` against real published
`shardiokv` GitHub Release assets and multi-engine Python wheels (ADR 0060
Amendment A1, backported from #554).

## Remarks for people upgrading to 0.8.1

- **Store schema and wire protocol unchanged from `0.8.0`.**
  No store migrations were added (`git diff v0.8.0..HEAD --
  crates/keystone-store/src/schema.rs crates/keystone-store/src/migrations.rs`
  is empty; store stamp remains **78** and agent `JOURNAL_SCHEMA_VERSION`
  remains **5**). `0.8.0` and `0.8.1` open each other's state directories
  cleanly.
- **Per-hop SSRF-screened HTTPS redirects for `cache install` only.**
  `keystone cache install` now follows up to 5 HTTPS redirects under a single
  shared 3600 s download deadline spanning DNS resolution and all hops,
  re-running HTTPS-only, zero-credential, zero-fragment, DNS-pinned public-IP
  SSRF screening and `no_proxy()` on every hop so GitHub Releases CDN redirects
  work without weakening SSRF defenses. `keystone engine install` remains
  strict no-redirect (`max_redirects = 0`).
- **Unified `bin/shardiokv` binary preference and real wheel extraction.**
  Both `keystone cache install` and `keystone cache add` now prefer
  `bin/shardiokv` over the `bin/shardiokv-daemon` wrapper script. Wheel
  extraction strips `*.dist-info/` including `entry_points.txt` (still refusing
  executable `.py`/`.so`/`.pyd`/`.pth` files inside `.dist-info/` and enforcing
  `METADATA` `Version:` parity) and validates/skips known non-connector sibling
  packages (`shardiokv_calibrate`, `shardiokv_llamacpp`, `shardiokv_mlx`,
  `shardiokv_tensorfold`, `shardiokv_trtllm`) so `connector/` exposes only
  `shardiokv_vllm` and `shardiokv_sglang`.
- **Verification scope.** Verified by `./scripts/ci-local.sh --deep` on `#554`
  (`11/11` pass) and hosted CI (`CPU checks`, `Web checks`), plus live
  end-to-end `keystone cache install` against the published `shardiokv v0.8.0`
  GitHub Release. CPU and Fake-engine tests are not live GPU qualification; all
  live qualification boundaries from [0.8.0](release-notes-0.8.0.md) still
  apply.
- **What to report.** File issues with `keystone version --json`, host OS,
  kernel and glibc versions, GPU model, and redacted command or log output.

## Fixes

- **`keystone cache install` and `cache add` now work with GitHub Release
  redirects, unified `bin/shardiokv` tarballs, and multi-engine `shardiokv`
  wheels.** Artifact-only cache installs follow up to 5 per-hop DNS-pinned,
  SSRF-screened HTTPS redirects within a shared deadline, prefer `bin/shardiokv`
  over the `bin/shardiokv-daemon` wrapper (also updating the `cache add`
  default), strip `.dist-info/` metadata including `entry_points.txt`, and
  extract only `shardiokv_vllm` and `shardiokv_sglang` from the official
  `shardiokv` wheel.
