# ADR 0060 — First-class decoupled cache components, generic `cache:` deployment policy, and Bundle v2

**Status:** Accepted (owner decisions 2026-12-29).
**Amends:** [ADR 0018](0018-engine-registration.md) (shared registration lock and published-config ceiling), [ADR 0045](0045-bundles-and-registries.md) (Bundle `schema_version: 2` optional cache spec and confirmation digests), and [ADR 0059](0059-shardiokv.md) (migrates Shardio KV into the generic cache architecture while preserving `0.7.0` compatibility).
**Related:** [ADR 0008](0008-engine-installations-and-runtime-types.md), [ADR 0017](0017-version-skew-and-capability-gating.md), [ADR 0044](0044-engine-installation.md), [ADR 0051](0051-engine-isolation.md), [ADR 0059 Amendment A3](0059-shardiokv.md#amendment-a3--bounded-ttl-memory-only-zdr-retention-zero-shardiokv-v080-2026-12-29).

## Context

In Keystone `0.7.0`, engines and models are decoupled through measured registrations ([ADR 0018](0018-engine-registration.md)), declarative engine installs ([ADR 0044](0044-engine-installation.md)), and inert model bundles ([ADR 0045](0045-bundles-and-registries.md)), while external KV caching remains coupled to engine environments and deployment-local paths:

1. **No first-class cache registration:** `shardiokv` has no `cache.yaml` install spec, no measured registration receipt (`caches.yaml`), and no `keystone cache add`. Deployments either rely on ambient `PATH` or embed host-local `daemon_bin` paths (which portable bundles refuse).
2. **Engine-venv coupling:** Operators must manually install pure-Python connector packages inside every vLLM or SGLang virtual environment and re-touch those environments whenever the cache upgrades.
3. **Backend-specific deployment block:** Embedding only a top-level `shardiokv:` block makes onboarding additional external KV caching frameworks require new top-level deployment sections instead of a single extensible `cache:` contract.
4. **Bundle gap:** `bundle.yaml` (`schema_version: 1`) carries `engine: { spec }` and `deployment`, with no independent `cache: { spec }` pillar so Keystone can install, measure, and compose **Model + Engine + Cache** together.

Zero-ABI cache architectures (such as Shardio KV: a standalone native daemon binary plus pure-Python connectors with no compiled PyTorch/CUDA extensions, or an HTTP proxy for engines such as `llama.cpp`) allow Keystone to treat **Cache** as an independent component alongside **Engine** and **Model**.

## Decision

### 1. First-class Cache installation and registration (`caches.yaml`)

Keystone adds a first-class, measured **Cache** resource mirroring ADR 0018 and ADR 0044, while staying strictly **artifact-only**:

- **Declarative `cache.yaml` (no build execution):**
  - Distinct from `EngineInstall` (no `pip`, no `cmake`, no source-build scripts, no patches).
  - Pins one matched tuple per architecture: `kind` (initially `shardiokv`), `version`, `arch`, `attachment_mode: connector | http_proxy`, supported engines/APIs, `supports_memory_only_zdr` flag, and SHA-256-verified artifact downloads (daemon archive + pure-Python connector wheel/archive when `attachment_mode: connector`). Mixed binary/connector versions are refused.
- **`keystone cache install`:**
  - Downloads and verifies both artifacts against their pinned SHA-256 digests, unpacks the daemon binary and a strictly trimmed connector directory into an owner-protected (`0755`/`0644`, no symlinks) cache prefix under Keystone's state tree, and writes an `install_receipt` carrying `spec_digest`.
  - Connector extraction rejects any native extensions (`.so`, `.pyd`), `.pth` files, entry-point hooks (`entry_points.txt`), symlinks, or unexpected top-level modules. For standard Python wheels (`.whl`), `*.dist-info/METADATA` is checked for `Version:` parity against `spec.version` and `*.dist-info/` metadata is stripped during extraction so zero `*.dist-info` directory lands in the extracted connector root. For `shardiokv`, the connector root contains **only** the allowlisted pure-Python packages (`shardiokv_vllm/` and `shardiokv_sglang/`, since `shardiokv_sglang` imports `shardiokv_vllm.client`).
- **`keystone cache add <prefix> --name <name> [--drift refuse]`:**
  - Measures and fingerprints both the daemon binary and every `.py` file under the connector root, recording a `CacheProfile` with its measured `build_fingerprint`, `revision`, `kind`, `version`, `attachment_mode`, and supported engine/API/ZDR capabilities.
  - Matching never relies on bare profile names or version strings: receipt matching requires `install_receipt.spec_digest` equality and `state == "measured"` (never `unmeasured` or `drifted`).
  - **Every setting three ways (ADR 0018 A1):** Alongside `<state_dir>/caches.yaml` (`keystone cache add|list|show|remove`), hosts and standalone roles accept declarative `cache_profiles:` in their role document and a CLI/env override so immutable container images can declare pre-verified read-only cache prefixes without mutating state first.
  - **Shared host publication ceiling & two-phase retirement:** `engines.yaml`, `custom-engines.yaml`, and `caches.yaml` share one registration lock and validate their **combined** published `HostConfig` size against `MAX_PUBLISHED_BYTES` (`32,768` bytes). Removing a registered cache profile uses the same two-phase live retirement (`RetireCacheProfile` / `--drain`, refusing active deployments) as `engine remove`.
  - **Launch-time drift verification:** Before every launch, the target host re-verifies owner-only permissions (no symlinks, no group/world write) and re-hashes the daemon binary and connector `.py` tree against the registered `build_fingerprint` (running Python with `-B` / `PYTHONDONTWRITEBYTECODE=1` so bytecode writes never mutate the measured tree). Remote hosts always measure and approve their own cache profiles; a control-host receipt never attests a remote host.

### 2. Generic `cache:` deployment block (preserving `0.7.0` snapshot compatibility)

To support multiple caching frameworks over time without breaking persisted `0.7.0` revisions (`decode_effective_snapshot` requires byte-exact round-trip equality):

- **Raw deployment YAML / JSON:**
  - Adds a closed, generic top-level `cache:` block carrying the model-specific cache policy and optional profile binding:
    ```yaml
    cache:
      mode: off | on                  # default: off
      profile: shardiokv-070          # optional registered cache profile name (or bound via `bundle deploy --cache`)
      profile_revision: 1             # optional pinned profile revision
      kind: shardiokv                 # optional when inferred from `profile`; required if unbound
      scope: launch                   # Phase 1: `launch` only (`host` reserved for Phase 2)
      codec: fp8                      # backend-specific tuning (validated by `kind`)
      pool_mib: 4096
      per_salt_mib: 1024
      chunk_blocks: 4
      max_ttl_secs: 1800              # optional TTL bound (required/defaulted under ZDR)
      l2_disk: false
      l2_max_mib: 4096
      l2_durable: false
      # Host-local fields (`l2_dir`, `calib_path`, `peer_*`, `daemon_bin`) remain
      # operator/host-only and are refused in portable bundles.
    ```
  - Legacy `shardiokv:` remains accepted for backwards compatibility and is **mutually exclusive** with `cache:` (refused if both are set). Raw `daemon_bin` is mutually exclusive with `cache.profile`.
- **Persisted `EffectiveDeployment` snapshot:**
  - Keeps the existing `shardiokv: Option<EffectiveShardioKv>` field untouched (`skip_serializing_if = "Option::is_none"`) so every `0.7.0` SQLite revision and journaled launch plan decodes and round-trips byte-for-byte identically.
  - Adds a new generic, tagged `cache: Option<EffectiveCache>` field (`#[serde(default, skip_serializing_if = "Option::is_none")]`, e.g. `EffectiveCache::ShardioKv(EffectiveShardioKvCache)`), freezing the resolved `CacheProfile` snapshot (`name`, `revision`, `kind`, `version`, `attachment_mode`, `daemon_bin`, `connector_dir`, `build_fingerprint`, capabilities) inside the effective revision so an accepted revision never re-reads mutable registry state.
- **Command vs. recipe identity:**
  - `deployment_command_fingerprint` runs with no host in hand and hashes **only** the declared cache block (`profile` name, optional `profile_revision`, and declared policy).
  - `recipe_fingerprint` and `startup::evidence_key` hash the **resolved** host cache registration (`revision`, `daemon_bin`, `connector_dir`, measured `build_fingerprint`) so upgrading a cache profile triggers an auditable rollout.

### 3. Sealed entrypoint connector injection (no `PYTHONPATH`)

`PYTHONPATH` cannot deliver connectors safely across Keystone's engines: SGLang launches Python with `-BIS` (`-I` ignores `PYTHONPATH`), vLLM sets `PYTHONPATH` only for sleep-mode head ranks (`dev_mode && !headless`), and `PYTHONPATH` prepends ahead of stdlib and `site-packages` (enabling top-level module shadowing).

Instead, for `attachment_mode: connector`:
- Keystone passes the verified, host-measured `connector_dir` through each adapter's **sealed launch settings** (not ambient environment variables).
- Both `sglang_entry.py` (in `_compose_search_path()`) and `vllm_entry.py` append `connector_dir` at the **tail** of `sys.path` (strictly after stdlib and `site-packages`), propagate the verified path to engine worker subprocesses where the connector factory imports it, and verify that the imported connector module's `__file__` resolves inside `connector_dir` before serving.
- Engine virtual environments require zero modification (`pip install` inside engine venvs is not needed for registered cache profiles).

### 4. Three-part Bundle composition (`bundle.yaml` `schema_version: 2`, extends ADR 0045)

- **Schema versioning:** Existing `schema_version: 1` bundles remain unchanged and byte-identical. Bundles declaring a top-level `cache: { spec: cache.yaml }` use `schema_version: 2` (Phase 1 supports top-level `cache:` only; per-variant cache specs are deferred).
- **`BundleLock` compatibility:** New optional fields on `BundleLock` (`cache_spec`, resolved cache digest) carry `#[serde(default, skip_serializing_if = "Option::is_none")]` so previously retained `schema_version: 1` locks pass exact equality verification on restart.
- **Portable deployment rules:**
  - Host-local paths, executables, peer endpoints, and TLS credential paths (`daemon_bin`, `l2_dir`, `calib_path`, `peer_listen`, `peers`, `peer_token_file`, `peer_timeout_ms`, `peer_promote`, `peer_tls_*`) are unconditionally refused in portable bundle deployments (for both `cache:` and legacy `shardiokv:`).
  - Portable deployments setting `l2_durable: true` must also specify an explicit `l2_max_mib` disk cap so untrusted bundles cannot create unbounded persistent storage.
  - Portable `kvtc` calibration artifacts are deferred from Phase 1; when added, they will resolve as a relative `calib_file` inside `model.source` on the target host (mirroring `llamacpp.gguf_file`), never inside server-only bundle metadata.
- **Independent planning and separate confirmations:**
  - `bundle plan BUNDLE_ID --host HOST [--variant VARIANT] [--engine NAME] [--cache NAME | --no-cache]` verifies model fit, engine receipt match, cache receipt match, and full host RAM admission independently.
  - `keystone cache install --bundle BUNDLE_ID [--name NAME] [--confirm DIGEST]` preserves ADR 0044 §3's separate confirmation boundary (artifact-only install still states source provenance and unsigned bundle status and uses a dedicated confirmation domain `keystone-bundle-cache-install-v1`). In Phase 1, `--bundle` targets a local standalone role directly (and refuses server-only or host-only machines so it can never install on the wrong host); remote hosts fetch `cache.yaml` via `GET /management/v1/bundles/{id}/cache-inputs` and run `keystone cache install <cache.yaml>` locally on the target host. Server-dispatched `--host HOST` remote cache installation is deferred to Phase 2.
  - `bundle plan` and `bundle deploy` bind `(cache_profile, cache_revision, cache_build_fingerprint, no_cache)` into new domain-separated confirmation digests (`keystone-bundle-plan-v2`, `keystone-bundle-deploy-v2`) so swapping or reinstalling a cache invalidates stale confirmations (`confirmation_stale`).

### 5. RAM accounting, isolation, and protocol version skew

- **Full host RAM charge:** Admission and placement charge `pool_mib` + `64 MiB` daemon base RSS + an explicit engine-side `memfd` transfer-slab reservation (bounded by configured slab bank size × attention groups × local ranks) on the host `system` memory domain, and reconcile `restart_only` park accounting so parked allocations match actual resident memory.
- **Landlock (`engine_isolation: files`, ADR 0051):** Remains explicitly refused with external caches in Phase 1 (`engine_isolation_sidecar_unsupported`); lifting it in a later phase requires `SpawnRole::Cache` plus explicit read-only Landlock grants for `connector_dir` and `<launch_dir>/launch.token`.
- **Protocol capabilities (ADR 0017):** Mixed-version clusters gate new behavior with dedicated capabilities rather than overloading `0.7.0`'s `shardiokv_v1`:
  - `cache_profile_v1` — required by placements using registered `cache:` profiles and sealed connector injection (`host_capability_missing:cache_profile_v1`).
  - `shardiokv_zero_v1` — required by placements combining `retention: zero` with memory-only external KV caching ([ADR 0059 A3](0059-shardiokv.md#amendment-a3--bounded-ttl-memory-only-zdr-retention-zero-shardiokv-v080-2026-12-29), `host_capability_missing:shardiokv_zero_v1`).

### 6. Phased rollout

- **Phase 1 (this ADR's initial implementation):** Artifact-only `cache.yaml`, `keystone cache install|add|list|show|remove`, `caches.yaml` + declarative host/standalone config, generic `cache:` deployment block (with `shardiokv:` compatibility and byte-identical `0.7.0` snapshots), sealed `sys.path.append` connector delivery for vLLM and SGLang, Bundle `schema_version: 2` top-level `cache:`, `cache_profile_v1` gating, and full slab-aware RAM admission.
- **Phase 2 (deferred; schema hooks reserved in Phase 1):**
  - `attachment_mode: http_proxy` for engines such as `llama.cpp` (`shardiokv proxy --engine llamacpp`), where Keystone routes inference through the registered proxy sitting in front of the engine.
  - Optional `scope: host` shared host-level cache service (reserved in host `resource_policy` rather than per-deployment launch cgroups, explicitly excluded from `retention: zero` unless separately audited and qualified).

## Qualification boundary

Unit tests, snapshot round-trip tests, bundle validation tests, and Fake-engine lifecycle tests do **not** constitute native engine qualification. Live GPU qualification is required to prove sealed connector loading across vLLM worker subprocesses and SGLang `-BIS` launches, drift refusal on tampered connector files, memory admission accuracy, and end-to-end bundle install → register → deploy → inference flows on real GPU hardware.

## Amendment A1 — Real-world artifact transport, unified `bin/shardiokv` selection, and multi-engine wheel extraction (2026-12-30)

Live testing of the published `0.8.0` binary against the published `shardiokv v0.8.0` GitHub Release assets revealed four compatibility requirements between §1 and real release artifacts:

1. **Per-hop SSRF-screened HTTPS redirects for cache installs only (`HttpInputs::with_https_redirects(5)`):** GitHub Releases responds with HTTP `302` redirects to signed CDN URLs (`release-assets.githubusercontent.com`) carrying query parameters. `keystone cache install` follows at most `5` HTTPS redirects within one shared `3600 s` transfer deadline, re-running HTTPS-only, zero-credential, zero-fragment, DNS-pinned public-IP SSRF screening and `no_proxy()` on every hop while hop `0` continues to reject query strings and fragments in `cache.yaml`. `engine_install` (`ADR 0044`) keeps `max_redirects = 0`.
2. **Prefer unified `bin/shardiokv` over `bin/shardiokv-daemon`:** Official `shardiokv >= 0.3.0` tarballs ship the ELF binary at `bin/shardiokv` alongside a 48-byte `bin/shardiokv-daemon` wrapper script that delegates to `$(dirname "$0")/shardiokv`. Both `keystone cache install` and `keystone cache add` default resolution select `bin/shardiokv` ahead of `bin/shardiokv-daemon` (falling back to `bin/shardiokv-daemon` only when `bin/shardiokv` is absent).
3. **Strip `*.dist-info/` including `entry_points.txt`:** Official `shardiokv` wheels include `<pkg>.dist-info/entry_points.txt` for console scripts and engine plugins. Because `*.dist-info/` is stripped completely during extraction and never reaches `connector/`, `entry_points.txt` is accepted and discarded alongside `RECORD`/`WHEEL`, while executable code (`.py`, `.so`, `.pyd`, `.pth`) inside `*.dist-info/` remains refused and `METADATA` `Version:` parity against `spec.version` remains enforced.
4. **Filter known multi-engine `shardiokv` wheel siblings:** Official `shardiokv` wheels ship seven pure-Python packages (`shardiokv_vllm`, `shardiokv_sglang`, `shardiokv_calibrate`, `shardiokv_llamacpp`, `shardiokv_mlx`, `shardiokv_tensorfold`, `shardiokv_trtllm`). During wheel extraction, the five non-connector sibling packages are still screened against native extensions (`.so`/`.pyd`/`.dll`/`.dylib`), `.pth` hooks, `__pycache__`, bytecode, non-`.py` files, and zip/byte bounds, then skipped without writing so `connector/` on disk continues to expose **only** `shardiokv_vllm/` and `shardiokv_sglang/`. Arbitrary unknown top-level modules remain refused with `unsafe_connector_artifact`.
