# Status: Friendly recipe deployment and bundle CLI ergonomics — 2026-12-28 (branch `feat/friendly-recipe-install`)

Added CLI, registry, Web UI, and operator-guide improvements while preserving
the ADR 0044 and ADR 0045 confirmation and data-only safety boundaries:

- `keystone deploy model` now accepts `--file -` to read a bounded (1 MiB)
  deployment YAML from standard input and `--url <HTTPS_URL>` (mutually
  exclusive with `--file`) with optional `--sha256 <DIGEST>` and `--yes`.
  Remote fetches require clean HTTPS URLs, bypass ambient HTTP proxies, screen
  resolved addresses with Keystone's shared public-origin policy (blocking
  loopback, private, link-local, CGNAT, NAT64, 6to4, and reserved ranges), pin
  resolved addresses, refuse redirects explicitly, enforce the 1 MiB streaming
  cap, strip URLs from transport errors, and require either a matching
  `--sha256` pin, an interactive stdin+stderr terminal confirmation after
  displaying the fetched summary and YAML preview, or explicit `--yes` before
  contacting the model hub or submitting a deployment.
- `keystone registry add <source> --name <name> [--ref <REF>] [--path <PATH>]`
  and `keystone-agent::bundles::{scan_git_registry_at, scan_local_registry_at}`
  now scope Git and local directory-tree registry scans (and `bundle add
  --path` Git tree inspection) to a validated relative subdirectory without
  failing on unrelated symlinks or deep directories elsewhere in the repository,
  while keeping combined bundle paths within the depth-8 bound. Both CLI and
  Web UI omit `path` from the request body when unset for wire compatibility
  with older management roles. Stored registries with `subpath` set use an
  additive optional field inside `RegistryDiscoverySnapshot` (`deny_unknown_fields`
  in older binaries means a store containing a subpath-scoped registry cannot be
  downgraded to a pre-0.7.0 binary). Local scoped registries retain their root
  directory and subpath separately so `registry refresh` preserves `observed_head`
  and root-relative bundle paths.
- `keystone bundle pack [DIR] [--check]` provides a pure local, data-only
  authoring command that walks a bundle directory under ADR 0045 safety bounds,
  validates `bundle.yaml`, embedded `engine.yaml`, `deployment.yaml`, derived
  approvals, and optional evidence, and either writes strictly sorted
  `content.json` atomically through the opened directory descriptor
  (`openat`/`renameat`, preserving existing file mode) or (`--check`) verifies
  `content.json` is up to date without writing.
- `keystone bundle setup <SELECTOR>` provides an interactive terminal wizard
  (requiring both stdin and stderr terminals and treating EOF as `declined`)
  that guides import (or reuse/replace, including already-imported
  `publisher/slug` IDs), variant selection, read-only planning, optional engine
  installation (displaying the complete install plan and standard-mode
  disclosure before typed `<engine>:<bundle_id>` confirmation, polling with
  transient-error tolerance and a deadline, and reading `registration_path`
  from completed installation status), separate registration/approval
  (POSIX-quoting and terminal-sanitizing every argument), and deployment
  (displaying licence, model, fit warnings, approval gaps, and `deploy_digest`,
  defaulting activation to No).
- Updated [Deploy a model](../guide/deploy.md), [The web UI](../guide/web-ui.md),
  [Exit codes and errors](../guide/errors.md),
  [ADR 0045](../design/adr/0045-bundles-and-registries.md), and the Web UI
  `/ui/bundles` registry form (optional subdirectory `path`), and wrote a
  separate design note for standard-mode minimum build-tool version floors in
  [Standard-mode minimum tool versions](../specs/2026-12-28-standard-tool-min-version.md)
  (linked from [ADR 0044](../design/adr/0044-engine-installation.md)).

Verification: unit and integration tests cover bounded stdin/URL fetching,
public-origin IP table screening (IPv4/IPv6/NAT64/6to4/CGNAT/loopback),
redirect/size/digest refusals, TTY/`--yes`/`--sha256` confirmation, scoped
Git/local registry scanning, `bundle pack` / `--check`, end-to-end mock-server
`bundle setup` flows (imported `publisher/slug` lookup, full Gate 1 plan
display, install polling + `registration_path`, remote quoted handoff, Gate 3
decision summary + deploy), Web UI `path` form/serialization tests, and full
`scripts/ci-local.sh` / `--deep` verification. CPU, SQLite, Vitest, and
Fake-engine tests are not qualification; end-to-end remote Git registry
refreshes, real CMake/wheel bundle installs, and live GPU model activation
remain live checks.

# Release note: CLI

- **Deploy directly from `--url` or stdin (`--file -`).** `keystone deploy
  model` now accepts `--file -` for piped YAML and `--url <https://...>` for
  direct HTTPS deployment files, with public-origin IP screening, proxy bypass,
  no-redirect bounded fetching, optional `--sha256` pinning, and interactive
  document preview and confirmation (or `--yes`).
- **Scoped `--path` for registries, `bundle pack`, and interactive `bundle
  setup`.** `keystone registry add` and the Web UI `/ui/bundles` page now
  accept an optional subdirectory `path` to scope discovery within a Git or
  local repository; `keystone bundle pack [DIR] [--check]` generates or checks
  `content.json` and validates local bundles offline; and `keystone bundle
  setup <SELECTOR>` walks interactively through import, planning, optional
  engine install/registration, and deployment while preserving all three separate
  confirmation steps.
