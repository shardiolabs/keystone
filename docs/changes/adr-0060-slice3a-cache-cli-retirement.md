# Status: ADR 0060 Slice 3a: `keystone cache` CLI, artifact-only installer, standalone `caches.yaml` merge, and live two-phase cache retirement — 2026-12-29 (branch `feat/adr-0060-slice3a-cache-cli-retirement`)

Implemented Slice 3a of [ADR 0060](../design/adr/0060-decoupled-cache-components.md)
(first-class decoupled cache component lifecycle and CLI):

- **Artifact-only cache installer (`keystone-agent/src/cache_install.rs`, ADR 0060 §1 amendment):**
  added `preview_cache_install`, `cache_install_confirmation_digest`
  (`keystone-cache-install-v1`), `install_cache`, and `read_prefix_receipt`.
  Reuses `engine_install::HttpInputs` (DNS-pinned, HTTPS-only, no-redirect,
  private-IP-refusing transport) and `engine_install::archive::extract` plus a
  hardened, bounded CRC-32-verified ZIP/wheel reader (single-disk EOCD, exact
  LFH/CD parity, non-overlapping slices, Unix/macOS symlink refusal) with zero
  build execution. Verifies exact artifact sizes, SHA-256 digests, and wheel
  `*.dist-info/METADATA` `Version:` parity before extraction, strips standard
  `*.dist-info/` metadata (refusing `entry_points.txt`, `.so`, `.pyd`, `.pth`,
  `.pyc`, `__pycache__`, symlinks, and unexpected top-level modules), uses
  `O_NOFOLLOW | O_DIRECTORY` leaf directory creation with `fchmod`/`fchown`
  (mode `0700` for fresh `state_dir`, effective-user-owned `0700` staging and
  download scratch directories), and embeds the measured `build_fingerprint` in
  `install_receipt.json` before re-verifying the final prefix.
- **Host-local cache administration (`keystone-agent/src/host_admin/caches.rs`):**
  added `add_cache`, `install_and_register_cache`, `list_caches`, `show_cache`
  (with live drift inspection), and resumable `remove_cache` sharing
  `engines.yaml.lock` and the 32 KiB combined host publication ceiling with
  `engines.yaml` and `custom-engines.yaml`. Refuses leaf symlinks before
  canonicalization, validates `install_receipt.json` path/metadata/fingerprint
  binding, probes daemon versions asynchronously with a bounded 5 s
  process-group timeout, preserves `caches.yaml` + prefix on uncertain/offline
  publish while rolling back on `publish_rejected`, and maps unanswered
  control-socket replies to `outcome_unknown`.
- **Two-phase live cache profile retirement (`management.proto`, `capabilities.rs`, `migrations.rs`, `profile_retirement.rs`, `host_publication.rs`, `placement.rs`, `agent_sessions.rs`, `engines.rs`, `control_socket.rs`, `session.rs`, `host_control.rs`):**
  added additive `RetireProfile.is_cache = 4` gated on `cache_profile_v1` in
  `SessionReady.capabilities`, added `cache_profile_retirement_stops` and
  `embedded_host_cache_publications` tables, atomic
  `publish_embedded_all_profiles` for standalone reload/start, exact snapshot
  vs `mode: on` source matching in `cache_profile_of`, wired
  `cache_profile_placeable` into placement, routed `ControlRequest::RemoveCache`
  through `HostControl` and `StandaloneControl` into
  `StoreRetirements::{begin_cache, poll_cache}`, and expired abandoned cache
  retirements alongside runtime retirements.
- **Standalone `caches.yaml` merge & `keystone cache` CLI (`roles.rs`, `standalone_engines.rs`, `cache.rs`, `grammar.rs`, `views.rs`, `main.rs`):**
  standalone now loads and merges `<state_dir>/caches.yaml` with
  `host.cache_profiles` at startup and on live reload, records embedded cache
  publications, and exposes `keystone cache install|add|list|show|remove` with
  both human-readable text (default, ADR 0021) and `--json` output.
- **Verification:** added unit tests for artifact-only cache installation
  (verified wheel stripping, native `.so`/`.pth`/`entry_points.txt`/SHA-256
  refusals), cache profile administration and drift detection, two-phase cache
  profile retirement and placement gating, and `keystone cache` CLI grammar;
  verified with `./scripts/assemble-changes.sh 0.8.0 --dry-run`,
  `./scripts/check-name.sh`, and `./scripts/ci-local.sh --deep`. **CPU and
  Fake-engine tests are not live GPU qualification.**

# Release note: Memory

- **Decoupled cache CLI, artifact-only installer, and live two-phase retirement (ADR 0060):** Added `keystone cache install|add|list|show|remove`, an artifact-only SHA-256-verified installer with strict pure-Python connector extraction and `install_receipt.json`, standalone `<state_dir>/caches.yaml` merge and live reload, and two-phase live cache profile retirement (`--drain`) gated on `cache_profile_v1`. Live GPU qualification is still pending.
