# Status: Fix `keystone cache install` for real GitHub Releases redirects and multi-engine `shardiokv` wheels — 2026-12-30 (branch `fix/cache-install-github-wheel`)

Fixes three real-world issues found while running the published `keystone 0.8.0`
binary against the published `shardiokv v0.8.0` GitHub Release assets:

- **Per-hop SSRF-screened HTTPS redirects (`HttpInputs::with_https_redirects`):**
  `keystone cache install` now follows up to 5 HTTPS redirects (such as GitHub
  Releases `302` redirects to `release-assets.githubusercontent.com`), running
  the full DNS-pinned public-IP / no-credentials / HTTPS-only / no-proxy
  validation on every hop while keeping `engine_install` strict no-redirect
  (`max_redirects = 0`).
- **Real `shardiokv` wheel extraction:** strips all `*.dist-info/` entries
  including `entry_points.txt` (still refusing executable `.py`/`.so`/`.pyd`/`.pth`
  files inside `.dist-info/` and verifying `METADATA` `Version:` parity), and
  skips known non-connector sibling pure-Python packages (`shardiokv_calibrate`,
  `shardiokv_llamacpp`, `shardiokv_mlx`, `shardiokv_tensorfold`,
  `shardiokv_trtllm`) after checking them for forbidden binaries/hooks so the
  installed `connector/` directory exposes only `shardiokv_vllm` and
  `shardiokv_sglang`.
- **Prefer unified `bin/shardiokv` binary over `bin/shardiokv-daemon` wrapper:**
  Official `shardiokv >= 0.3.0` tarballs ship the real ELF binary at
  `bin/shardiokv` and a 48-byte `bin/shardiokv-daemon` wrapper script that
  `exec`s `$(dirname "$0")/shardiokv`. Both `keystone cache install` and
  `keystone cache add` now select `bin/shardiokv` first and fall back to
  `bin/shardiokv-daemon` only when `bin/shardiokv` is absent.
- **Verification:** added unit tests covering real-shape `shardiokv` wheel
  extraction (`.dist-info/entry_points.txt` stripped, sibling packages skipped,
  native `.so` in sibling and `.dist-info/*.py` refused), dual-binary
  (`shardiokv` vs `shardiokv-daemon`) preference in zip/tar.gz/`cache add`,
  and HTTPS redirect validation (fragment/credential/HTTP/hop-0 query refusal);
  verified with `./scripts/ci-local.sh` and live end-to-end `keystone cache
  install` against the published `shardiokv v0.8.0` GitHub Release. **CPU and
  Fake-engine tests are not live GPU qualification.**

# Release note: Fixes

- **`keystone cache install` and `cache add` now work with GitHub Release
  redirects, unified `bin/shardiokv` tarballs, and multi-engine `shardiokv`
  wheels.** Artifact-only cache installs follow up to 5 per-hop DNS-pinned,
  SSRF-screened HTTPS redirects within a shared deadline, prefer `bin/shardiokv`
  over the `bin/shardiokv-daemon` wrapper (also updating the `cache add`
  default), strip `.dist-info/` metadata including `entry_points.txt`, and
  extract only `shardiokv_vllm` and `shardiokv_sglang` from the official
  `shardiokv` wheel.
