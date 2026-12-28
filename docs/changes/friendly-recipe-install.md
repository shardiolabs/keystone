# Status: Friendly recipe deployment and bundle CLI ergonomics — 2026-12-28 (branch `feat/friendly-recipe-install`)

Added CLI and registry usability improvements while preserving the ADR 0044 and
ADR 0045 confirmation and data-only safety boundaries:

- `keystone deploy model` now accepts `--file -` to read a bounded (1 MiB)
  deployment YAML from standard input and `--url <HTTPS_URL>` (mutually
  exclusive with `--file`) with optional `--sha256 <DIGEST>` and `--yes`.
  Remote fetches require clean HTTPS URLs, screen resolved addresses against
  loopback/private/link-local targets, refuse redirects explicitly, enforce the
  1 MiB streaming cap, and require either a matching `--sha256` pin, an
  interactive terminal confirmation after displaying the fetched summary and
  digest, or explicit `--yes` before contacting the model hub or submitting a
  deployment.
- `keystone registry add <source> --name <name> [--ref <REF>] [--path <PATH>]`
  and `keystone-agent::bundles::{scan_git_registry_at, scan_local_registry_at}`
  now scope Git and local directory-tree registry scans (and `bundle add
  --path` Git tree inspection) to a validated relative subdirectory without
  failing on unrelated symlinks or deep directories elsewhere in the repository.
  The scoped subpath is retained inside `RegistryDiscoverySnapshot` with no
  SQLite schema migration and reused on `registry refresh`.
- `keystone bundle pack [DIR] [--check]` provides a pure local, data-only
  authoring command that walks a bundle directory under the ADR 0045 safety
  bounds, validates `bundle.yaml`, embedded `engine.yaml`, `deployment.yaml`,
  and optional evidence, and either writes strictly sorted `content.json`
  atomically or (`--check`) verifies `content.json` is up to date without
  writing.
- `keystone bundle setup <SELECTOR>` provides an interactive terminal wizard
  that guides import, variant selection, read-only planning, optional engine
  installation, registration/approval, and deployment in one session while
  enforcing all three separate confirmation gates (typed `<engine>:<bundle_id>`
  for installation, explicit registration/approvals, and fresh `deploy_digest`
  for deployment) and refusing non-interactive execution.
- Updated [Deploy a model](../guide/deploy.md), [The web UI](../guide/web-ui.md),
  [Exit codes and errors](../guide/errors.md), [ADR 0045](../design/adr/0045-bundles-and-registries.md),
  and the Web UI `/ui/bundles` registry form (optional subdirectory `path`),
  and recorded a follow-up design note in
  [ADR 0044](../design/adr/0044-engine-installation.md) documenting
  standard-mode minimum build-tool version floors (e.g. `cmake`) for portable
  source-build bundles.

Verification: unit and CLI integration tests cover bounded stdin/URL fetching,
SSRF/redirect/size/digest refusals, TTY/`--yes`/`--sha256` confirmation,
scoped Git/local registry scanning, `bundle pack` / `--check`, and `bundle
setup` non-interactive refusal and variant/approval helpers, plus full
`scripts/ci-local.sh` checks. CPU and Fake-engine tests are not qualification;
end-to-end remote Git registry refreshes, real CMake/wheel bundle installs, and
live model activation remain live checks.

# Release note: CLI

- **Deploy directly from `--url` or stdin (`--file -`).** `keystone deploy
  model` now accepts `--file -` for piped YAML and `--url <https://...>` for
  direct HTTPS deployment files, with public-IP screening, no-redirect bounded
  fetching, optional `--sha256` pinning, and interactive summary confirmation
  (or `--yes`).
- **Scoped `--path` for registries, `bundle pack`, and interactive `bundle
  setup`.** `keystone registry add` now accepts `--path <subdir>` to scan a
  subdirectory of a Git or local repository; `keystone bundle pack [DIR]
  [--check]` generates or checks `content.json` and validates local bundles
  offline; and `keystone bundle setup <SELECTOR>` walks interactively through
  import, planning, optional engine install/registration, and deployment while
  preserving all three separate confirmation steps.
