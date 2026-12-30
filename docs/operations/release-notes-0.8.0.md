# Shardio Keystone 0.8.0

Shardio Keystone 0.8.0 introduces decoupled external KV cache components and
three-part **Model + Engine + Cache** bundle composition (ADR 0060), together
with bounded-TTL RAM-only Shardio KV caching under `retention: zero`
(ADR 0059 Amendment A3). It also includes the portable-bundle `shardiokv`
security check first shipped in [0.7.1](release-notes-0.7.1.md).

## Remarks for people upgrading to 0.8.0

- **Back up stopped role state before upgrading.** 0.8.0 advances the SQLite
  store schema from **stamp 76** (`0.7.0`–`0.7.1`) to **stamp 78**
  (`binary.store_max: 78`, adding `cache_profile_retirements`,
  `cache_profile_retirement_stops`, and `embedded_host_cache_publications`).
  Agent `JOURNAL_SCHEMA_VERSION` remains **5**. Forward migrations are
  one-way: once a `0.8.0` binary opens a state directory, older `0.7.x`
  binaries will refuse it until you restore your pre-upgrade backup. Existing
  deployments, `EffectiveDeployment` snapshots, and legacy `shardiokv:`
  fingerprints stay byte-identical when `cache:` is not enabled.
- **Additive host capabilities (`cache_profile_v1` and `shardiokv_zero_v1`).**
  0.8.0 adds two `ServerToHost` capabilities (ADR 0017 / ADR 0060 / ADR 0059 A3):
  - `cache_profile_v1`: required to place deployments using the new generic
    `cache:` block or to retire cache profiles (`keystone cache remove --drain`).
  - `shardiokv_zero_v1`: required in addition to `cache_profile_v1` when a
    `cache:` deployment runs on Shardio KV under `retention: zero`
    (`--retention memory-only`, requiring `shardiokv >= 0.8.0`,
    `vllm >= 0.30.0`, `api: chat`, and non-empty `cache_salt` on every chat
    request).
  In mixed-version clusters, placing such a deployment on a `0.7.x` host is
  refused cleanly at placement with `host_capability_missing:*` before any
  source download or launch. Deployments without `cache:` (including legacy
  `shardiokv:`) are unaffected.
- **Standalone Phase 1 scope for `keystone cache install --bundle`.**
  In 0.8.0, `keystone cache install --bundle BUNDLE_ID` installs and registers
  a bundle's cache spec on **standalone** roles (and refuses server-only or
  host-only targets with `unsupported`). In multi-host clusters, operators
  fetch the verified `cache.yaml` via `GET /management/v1/bundles/{id}/cache-inputs`
  and run `keystone cache install <cache.yaml>` locally on each target host;
  server-dispatched `--host` remote install is deferred to Phase 2 (ADR 0060 §4).
- **Qualification scope — what is NOT yet verified live.**
  **CPU, SQLite, Vitest, daemon-only, and Fake-engine tests are not native
  engine qualification.** Every new 0.8.0 feature below (decoupled `cache:`
  profiles, sealed `sys.path` connector injection, launch-time prefix drift
  verification, `--retention memory-only` ZDR supervision and router
  `cache_salt_required` enforcement, `keystone cache install|add|list|show|remove`,
  live `--drain` retirement, and Bundle `schema_version: 2`) has been verified
  with Rust/Python/Vitest CPU and daemon integration suites only. Live GPU
  qualification of these features, as well as the existing live qualification
  gaps listed in [0.7.0](release-notes-0.7.0.md), remains pending.
- **What to report.** File issues with `keystone version --json`, host OS,
  kernel and glibc versions, GPU model, and redacted command or log output.

## Memory

- **Decoupled cache components and generic `cache:` deployment block
  (ADR 0060).**
  - Added artifact-only `cache.yaml` install specifications, measured
    `<state_dir>/caches.yaml` and declarative host `cache_profiles:`
    registration (sharing the 32 KiB host publication ceiling with
    `engines.yaml` / `custom-engines.yaml`), and slab-aware host RAM
    accounting.
  - Added a generic `cache:` deployment block (mutually exclusive with legacy
    `shardiokv:` while keeping `0.7.0` `EffectiveDeployment.shardiokv`
    snapshots byte-identical), launch-time prefix fingerprint and canonical
    ancestor verification (`cache_profile_drifted`), and sealed `sys.path`
    connector injection at the tail of `vllm_entry.py` and `sglang_entry.py`
    (never via `PYTHONPATH`).
- **Bounded-TTL RAM-only Shardio KV under `retention: zero`
  (ADR 0059 Amendment A3).**
  - Deployments using `cache:` with Shardio KV under `retention: zero`
    (scoped to `vllm >= 0.30.0`, `api: chat`, bounded `max_ttl_secs`
    `60..=3600` defaulting to `1800` s, forbidding L2 disk and peers) launch
    `shardiokv serve --retention memory-only` (`shardiokv >= 0.8.0`) with
    in-memory daemon log relay, `hello_ack` retention/TTL attestation, and
    pre-`SIGTERM` UDS `PURGE("all")` on stop/teardown.
  - The inference router enforces per-binding `cache_salt_required` (HTTP `400`
    for unsalted streaming/non-streaming `/v1/chat/completions` and
    `/v1/batches`, including pre-activation checks on cold/parked bindings)
    while resolving per-host and multi-GPU `device_set` effective snapshots
    fail-closed.
  - Live GPU qualification is still pending.

## CLI & Bundles

- **Cache management CLI, artifact-only installer, and live two-phase
  retirement (ADR 0060).**
  - Added `keystone cache install|add|list|show|remove`: an artifact-only,
    SHA-256-verified installer with strict pure-Python wheel `METADATA`
    validation/stripping, `install_receipt.json`, `euid`-owned `0700` staging
    for `sudo` `.tar.gz` extraction, standalone `<state_dir>/caches.yaml`
    atomic merge/reload, and two-phase live cache profile retirement
    (`--drain`) gated on `cache_profile_v1`.
  - Live GPU qualification is still pending.
- **Three-part Bundle `schema_version: 2` (Model + Engine + Cache, ADR 0060 /
  ADR 0045).**
  - Added optional top-level `cache: { spec: cache.yaml }` under
    `schema_version: 2` (preserving full `schema_version: 1` lock
    compatibility), bounded `cache.yaml` parsing (256 KiB / depth 64),
    `GET /management/v1/bundles/{id}/cache-inputs`, `keystone bundle pack
    --cache-spec`, `keystone cache install --bundle` (standalone Phase 1),
    `keystone bundle plan|deploy --cache NAME | --no-cache`, receipt-matched
    cache planning with cache-aware fit checks, and domain-separated v2
    confirmation digests (`keystone-bundle-plan-v2`,
    `keystone-bundle-deploy-v2`, `keystone-bundle-cache-install-v1`).
  - Live GPU qualification is still pending.

## Fixes

- **Portable bundle security check for `shardiokv` (first shipped in
  [0.7.1](release-notes-0.7.1.md)).** Portable model bundles (ADR 0045) refuse
  host-specific `shardiokv` executables, local paths, and peer/TLS network
  settings (`daemon_bin`, `l2_dir`, `calib_path`, `peer_listen`, `peers`,
  `peer_token_file`, `peer_timeout_ms`, `peer_promote`, `peer_tls_*`, and
  `codec: kvtc`) as well as unknown `shardiokv` keys.
