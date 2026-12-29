# ADR 0059 — Opt-in external KV cache offload with Shardio KV

**Status:** Proposed (2026-12-26).
**Amends:** `docs/operations/data-retention.md` (adds opt-in Shardio KV external cache and its `retention: zero` refusal).
**Related:** [ADR 0014](0014-deployment-engine-configuration.md), [ADR 0033](0033-lmcache.md), [ADR 0034](0034-lmcache-through-sleep.md), [ADR 0050](0050-named-inference-keys.md), [ADR 0058](0058-conversation-recall.md).

## Context

LMCache (ADR 0033, ADR 0034) gives vLLM and SGLang deployments a private external KV cache server, but it is distributed as a Python package compiled against a specific PyTorch and OpenTelemetry dependency window. Engine upgrades routinely break wheel compatibility or block paired releases (for example, LMCache 0.5.8 capping `opentelemetry-api` below vLLM 0.34.0's requirement), and uncompressed host-RAM KV storage caps how many contexts fit on a single prosumer machine.

**Shardio KV (`shardiokv`)** is a standalone, engine-independent Rust daemon (`shardiokv-daemon`, Apache-2.0) paired with zero-ABI pure-Python connector shims (`shardiokv_vllm` for vLLM `KVConnectorBase_V1` and `shardiokv_sglang` for SGLang `HiCacheStorage`). It moves KV blocks over a private Unix domain socket and Linux `memfd` (`SCM_RIGHTS`) shared-memory slabs, applies native Rust compression (`TurboQuant35` data-oblivious 3.5-bit rotated quantization with per-head centering and K-side QJL, `KvtcPerLayer` calibrated PCA + entropy coding with CPU default or optional runtime-loaded cuBLAS GPU acceleration, or lossless `Passthrough`), keeps attention sinks (`chunk 0`) and recurrent SSM/GDN states lossless, scopes keys by model, layout, channel, codec, tokens, and `cache_salt` (SHA-256 in the zero-ABI Python shims; BLAKE3 in the Rust core/C-ABI; note that SGLang 1.0.1 currently provides deployment-scoped caching with `cache_salt_supported: false` until SGLang exposes per-request salts), enforces hard per-salt quotas, and optionally spills compressed chunks to `0600` NVMe L2 storage.

## Decision

### 1. Opt-in deployment configuration (`shardiokv`)

A closed `shardiokv` mapping is added to deployment documents, **off by default**:

```yaml
shardiokv:
  mode: off | on                           # default: off
  codec: turboquant35 | kvtc | passthrough # default: turboquant35
  pool_mib: 1024                           # L1 host RAM budget in MiB (default: 1024, 64..=1048576)
  per_salt_mib: 512                        # optional hard per-salt quota in MiB (1..=pool_mib)
  chunk_blocks: 4                          # vLLM blocks per chunk (default: 4, 1..=64)
  l2_disk: false                           # opt-in 0600 NVMe L2 spill inside launch dir (default: false)
  calib_path: /abs/path/model.skvcalib     # required iff codec: kvtc; refused otherwise
  daemon_bin: /abs/path/shardiokv-daemon   # optional explicit daemon binary path (must be absolute)
```

Validation rules:
- Unknown keys inside `shardiokv` are refused (closed schema).
- When `shardiokv` is omitted or `mode: off`, serialized `EffectiveDeployment` omits `shardiokv` entirely (`skip_serializing_if = "Option::is_none"`) so existing frozen snapshots and digests remain byte-identical.
- `shardiokv.mode: on` is accepted only for `vllm` and `sglang` profiles (`shardiokv_unsupported_engine`).
- `shardiokv.mode: on` is accepted only for generative APIs (`chat`, `decisions`, `extractions`) and refused for `embeddings` and `videos` (`shardiokv_unsupported_api`).
- `shardiokv.mode: on` is refused when the deployment or host sets `retention: zero` (`retention_zero:shardiokv`), matching ADR 0033 and ADR 0058. `mode: off` remains allowed under `retention: zero`.
- Mutual exclusion with LMCache and custom connectors:
  - `shardiokv.mode: on` with `lmcache: required` is refused (`shardiokv_lmcache_conflict`).
  - `shardiokv.mode: on` with `lmcache: auto` suppresses LMCache on that deployment so Shardio KV owns the external KV connector slot.
  - `shardiokv.mode: on` on vLLM is refused if the deployment or profile already passes `--kv-transfer-config` (`shardiokv_kv_transfer_conflict`).
- `pool_mib` must be in `64..=1_048_576`; `per_salt_mib`, if set, must be in `1..=pool_mib`; `chunk_blocks` must be in `1..=64`. When `mode: on`, `pool_mib` plus 64 MiB daemon base RSS is charged to the host system domain (`host_kv_bytes` and `bytes`) during effective deployment resolution so placement and host admission account for it.
- `shardiokv.mode: on` is refused under `engine_isolation: files` (ADR 0051, `ENGINE_ISOLATION_SIDECAR_UNSUPPORTED`) because the sibling UDS daemon runs outside the engine's Landlock root.
- Under Keystone supervision, `codec: kvtc` defaults to `--kvtc-device cpu` so the daemon never pins a CUDA context on GPU 0 during engine deep-park.
- `calib_path` is required and must be an absolute path when `codec: kvtc`, and is refused for `turboquant35` and `passthrough`.
- `daemon_bin`, if set, must be an absolute path.

### 2. Daemon supervision and security boundary

Each launch using `shardiokv.mode: on` supervises a private `shardiokv-daemon` process under a launch-scoped directory (`<log_dir>/shardiokv/<incarnation>`) spawned through Keystone's `OwnedProcessLaunch` journal (`spawn_lmcache`, with its output written to `<incarnation>.shardiokv.log`):

1. **Private launch directory (`0700`):** created with `0700` permissions and verified to be a non-symlink directory owned by the current effective UID before placing any socket or token inside it.
2. **Authentication:** Keystone generates a 256-bit random launch token and writes it to `launch.token` (`0600`) inside the launch directory. The token is **never** passed on argv and is redacted from all `Debug` output and logs. `shardiokv-daemon` enforces both `SO_PEERCRED` same-UID verification and constant-time token comparison on `HELLO`.
3. **Socket and L2 spill:** `shardiokv-daemon` binds `shardiokv.sock` (`0600`) inside the launch directory. When `l2_disk: true`, Keystone creates an `l2` (`0700`) subdirectory inside the launch directory and passes `--l2-dir`; chunk files are written `0600` with `POSIX_FADV_DONTNEED`.
4. **Readiness probe:** Before handing connector configuration to the engine, the supervisor connects to `shardiokv.sock` and completes an authenticated wire-v1 `HELLO` followed by `METRICS` within a bounded timeout. If the daemon exits or fails readiness, the launch fails cleanly and removes its runtime files.
5. **Bounded teardown:** Stopping the daemon validates PID ownership (`pid > 1`), sends `SIGTERM`, waits up to 5 seconds, escalates to `SIGKILL` if still alive, reaps the child, and removes `shardiokv.sock` and `launch.token`.

### 3. Engine connector rendering

Keystone renders the connector configuration directly from the supervised daemon's socket path, token file path, and resolved `EffectiveShardioKv` settings:

- **vLLM (`--kv-transfer-config`):**
  ```json
  {
    "kv_connector": "ShardioKVConnector",
    "kv_connector_module_path": "shardiokv_vllm.connector",
    "kv_role": "kv_both",
    "kv_connector_extra_config": {
      "socket_path": "<launch_dir>/shardiokv.sock",
      "token_file": "<launch_dir>/launch.token",
      "codec": "TurboQuant35 | KvtcPerLayer | Passthrough",
      "chunk_blocks": 4
    }
  }
  ```
- **SGLang 1.0.1 (`--hicache-storage-backend dynamic --hicache-storage-backend-extra-config`):**
  ```json
  {
    "backend_name": "shardiokv",
    "module_path": "shardiokv_sglang.hicache",
    "class_name": "ShardioHiCacheStorage",
    "socket_path": "<launch_dir>/shardiokv.sock",
    "token_file": "<launch_dir>/launch.token",
    "codec": "TurboQuant35 | KvtcPerLayer | Passthrough"
  }
  ```

### 4. Qualification status

CPU unit tests, snapshot round-trip tests, and Rust-to-Rust daemon supervision tests verify configuration validation, security invariants, wire readiness, and connector rendering, **not** native engine qualification. Live GPU qualification requires executing real vLLM and SGLang workloads through the Keystone-rendered connector configuration on idle GPU hardware (such as the maintainer's discrete-GPU laptop and the lab hosts) with verified recall, latency, and `cache_salt` isolation receipts.

---

## Amendment A1 — Shardio KV `v0.6.0` (`fp8`, durable NVMe L2, peer KV pool, unified `shardiokv` binary) (2026-12-28)

Extends the closed `shardiokv` deployment configuration and supervision contract for Shardio KV `v0.6.0` while keeping existing `EffectiveDeployment` snapshots backwards-compatible and byte-identical when the new fields are omitted:

```yaml
shardiokv:
  mode: off | on
  codec: turboquant35 | fp8 | turboquant25 | kvtc | passthrough
  pool_mib: 1024
  per_salt_mib: 512
  chunk_blocks: 4
  l2_disk: false
  l2_max_mib: 4096                         # optional NVMe L2 cap in MiB (1..=16777216; requires L2 enabled)
  l2_durable: false                        # optional durable L2 WAL + manifest.v2.bin across restarts
  l2_dir: /abs/path/shardiokv-l2           # optional explicit 0700 L2 directory (implies l2_disk: true)
  peer_listen: 10.0.0.1:19850              # optional TCP bind ip:port for multi-host peer KV pool
  peers: ["10.0.0.2:19850"]                # optional repeatable host:port peer daemons (max 64, unique)
  peer_token_file: /abs/path/cluster.token # required (0600, owner-only, non-symlink) iff peer_listen or peers is set
  peer_timeout_ms: 2000                    # optional per-RPC peer timeout in ms (100..=60000)
  peer_promote: true                       # optional; false passes --no-peer-promote
  calib_path: /abs/path/model.skvcalib     # required iff codec: kvtc
  daemon_bin: /abs/path/shardiokv          # optional explicit binary path (defaults to `shardiokv`, falling back to `shardiokv-daemon`)
```

Additional invariants:
- **Unified binary resolution:** When `daemon_bin` is omitted, Keystone searches `PATH` for an executable `shardiokv` (`v0.3+`) first and falls back to an executable legacy `shardiokv-daemon`.
- **Durable and explicit L2 lifecycle:** When `l2_durable: true` and `l2_dir` is omitted, Keystone places L2 in a deployment-and-instance-scoped `0700` directory (`<log_dir>/shardiokv-durable/<safe_deployment_id>/i<instance_index>`) outside the per-incarnation launch directory so `launch_gone` removes only the retired socket and launch token without wiping persisted `.skv` chunks or `manifest.v2.bin`, subsequent managed starts (which allocate fresh `binding_id` and `incarnation` ULIDs) recover the persisted cache, and concurrent deployments/instances on the same host never collide. When `l2_dir` is explicitly configured, Keystone refuses any path (or symlink alias) that overlaps the launch or runtime socket directory, refuses an existing directory with permissions other than `0700` without modifying its mode, and for non-durable launches (`l2_durable: false`) exclusively creates an incarnation-scoped child directory whose cleanup derives the child path directly from the persisted `EffectiveDeployment`'s trusted `l2_dir` base (surviving controller and agent restarts without trusting disk markers) only after verified process termination. Standalone, adopted, and remote-agent termination paths compute `SIGTERM` grace at execution time, expanding up to 23 s for durable launches while reserving 7 s (5 s post-kill proof + 2 s commit margin) inside the operation's remaining timeout budget (failing uncertain before dispatch if fewer than 8 s remain) so `shardiokv` can complete its 20 s L1→L2 flush window cleanly.
- **Peer TCP pool security:** Peer pooling requires an explicit `peer_token_file` verified before spawn as a regular, non-symlink file owned by the current UID with exact mode `0600`; Keystone's per-launch random `launch.token` is never reused for cluster peer auth. Without peer TLS (Amendment A2 below), peer TCP is authenticated plaintext and must run only on loopback, private VLANs, or WireGuard/Tailscale/TLS tunnels. When `peers` is non-empty, supervisor `purge_salt` / `purge_all` sets `"propagate": true` and fails closed if `failed_peers` is non-empty or malformed.
- **CUDA deep-park safety:** `use_cuda_ipc` remains intentionally disabled under Keystone supervision (alongside `--kvtc-device cpu`) so the sidecar daemon never pins a CUDA context that could interfere with engine `cumem` deep-park.

---

## Amendment A2 — Built-in Peer TLS / mTLS (`shardiokv v0.7.0`) (2026-12-29)

Adds four optional closed fields under `shardiokv` (omitted from `EffectiveDeployment` snapshots when unset so existing snapshots remain byte-identical) for `shardiokv v0.7.0`'s built-in pure-Rust `rustls` peer TLS and mutual TLS:

```yaml
shardiokv:
  peer_tls_cert: /abs/path/node.crt        # optional PEM certificate (paired with peer_tls_key; required for TLS listener)
  peer_tls_key: /abs/path/node.key         # optional PEM private key (exact 0600 or 0400, owner-only, non-symlink)
  peer_tls_ca: /abs/path/ca.crt            # optional PEM CA bundle (required for outbound peer TLS; enables mTLS on listener)
  peer_tls_server_name: peer.internal      # optional TLS SNI/SAN override for outbound peers (requires peers + peer_tls_ca)
```

Invariants:
- Any `peer_tls_*` field requires `peer_listen` or `peers` (plus `peer_token_file`, which continues to authenticate peers inside the TLS tunnel).
- `peer_tls_cert` and `peer_tls_key` must be set together; enabling TLS with `peer_listen` requires cert+key; enabling TLS with outbound `peers` requires `peer_tls_ca`; `peer_tls_server_name` requires outbound `peers` and `peer_tls_ca`.
- `peer_tls_server_name` (and each derived peer host when `peer_tls_server_name` is omitted under outbound TLS) is validated with the exact `rustls-pki-types` `ServerName` DNS/IP rules.
- Before spawning `shardiokv`, Keystone opens every configured peer token/PEM file once with `O_NOFOLLOW | O_NONBLOCK` and checks `fstat` metadata (non-empty regular file; exact `0600` and current-UID ownership for `peer_token_file`; 1 B..=4 MiB, exact `0o7777`-masked `0600` or `0400`, and current-UID ownership for `peer_tls_key`; 1 B..=4 MiB, owned by root or current UID, and not group- or world-writable for `peer_tls_cert` and `peer_tls_ca`).
- Enabled `shardiokv` configuration (including A1 and A2 fields) participates in `deployment_command_fingerprint`, `recipe_fingerprint`, and startup `evidence_key` (omitted when off so pre-existing fingerprints stay byte-identical), and remote placement requires host capability `shardiokv_v1` (`host_capability_missing:shardiokv_v1`).

---

## Amendment A3 — Bounded-TTL Memory-Only ZDR (`retention: zero`, `shardiokv v0.8.0+`) (2026-12-29)

**Status:** Accepted (owner decisions 2026-12-29).
**Depends on:** Companion `shardiokv v0.8.0` `--retention memory-only` daemon/connector release and [ADR 0060](0060-decoupled-cache-components.md).
**Amends:** `docs/operations/data-retention.md` (documents the narrow memory-only, account-salted, bounded-TTL carve-out under `retention: zero`).

### Context

Under `retention: zero`, Keystone previously blanket-refused `shardiokv.mode: on` (`retention_zero:shardiokv`), mirroring LMCache (ADR 0033). Unlike LMCache (which exposes unauthenticated loopback HTTP ports and `0666` `/dev/shm` sockets), Shardio KV communicates strictly over a private `0700` launch directory (`0600` UDS with `SO_PEERCRED` and a 256-bit launch token) and anonymous Linux `memfd` slabs.

Multi-tenant zero-data-retention deployments that explicitly permit temporary, per-account isolated in-memory caching with no disk persistence can safely benefit from RAM-only external KV caching — **only** when every disk, network, cross-tenant, core-dump, swap, and unbounded-lifetime vector is closed across Keystone, the connector, and the daemon.

### Decision

1. **Companion `shardiokv v0.8.0` `--retention memory-only` mode (required minimum version):**
   - Existing `shardiokv` `RetentionMode::Zero` stays forbidden for backwards compatibility.
   - `shardiokv v0.8.0` adds `--retention memory-only` on `shardiokv serve`, enforced inside the daemon itself:
     - Unconditionally refuses `--l2-dir`, `--l2-durable`, `--l2-max-mib`, `--peer-listen`, and `--peer`.
     - Rejects empty / zero-length `cache_salt` on `BatchExists`, `StartLoad`, and `StartSave` (and in `ChunkKey::derive`).
     - Enforces a mandatory bounded TTL (`--max-ttl-secs`, default `1800` s, valid `60..=3600` s) on both lookups and periodic sweeps so idle cached KV cannot live indefinitely in RAM.
     - Hardens process memory on Linux: sets `RLIMIT_CORE = 0`, `PR_SET_DUMPABLE = 0`, applies `MADV_DONTDUMP` to L1 arena buffers, zeroes L1 payload memory on eviction, purge, and shutdown, and enforces swap protection (`mlock` or startup refusal when host swap is active in `/proc/swaps`).
   - Keystone records `supports_memory_only_zdr` on the measured cache registration (ADR 0060) and passes `--retention memory-only --max-ttl-secs <N>` whenever deployment or host `retention == zero`.

2. **Fail-closed Keystone admission under `retention: zero`:**
   - Memory-only external caching under `retention: zero` is permitted **only** when all of the following hold; every other combination is refused explicitly:
     - **Engine & API:** `engine: vllm` (on a version supporting `cache_salt`, `v0.30.0+`) and `api: chat` only. `sglang` remains refused (`retention_zero:shardiokv_salt_unsupported` — SGLang 1.0.1 hashes `cache_salt` into HiCache keys, but the Shardio KV SGLang shim currently records only a deployment-default salt, so per-salt quota and purge do not isolate tenants). Non-chat APIs (`decisions`, `extractions`, `embeddings`, `videos`), which do not carry per-request `cache_salt`, are refused (`retention_zero:shardiokv_api_unsupported`).
     - **RAM-only (no disk):** `l2_disk: false`, `l2_durable: false`, `l2_dir: None`, `l2_max_mib: None` (refused `retention_zero:shardiokv_disk`).
     - **Local host only (no peer network):** `peer_listen: None`, `peers: []`, and all `peer_*` fields unset (refused `retention_zero:shardiokv_peers`).
     - **Launch-scoped only:** `scope: launch` only (host-shared daemons are refused under `retention: zero`).
     - **Measured capability & host gate:** Registered cache profile must advertise `supports_memory_only_zdr: true`, and remote placement requires host capability `shardiokv_zero_v1` (`host_capability_missing:shardiokv_zero_v1`).
     - **No sidecar log files or core dumps:** Production launches run through `OwnedProcessLaunch` (`SpawnPolicy` with `no_core_dumps: true` and `memory_logs: true`); `ShardioKvSupervisor::start()` (which writes a disk log file directly) is restricted to `#[cfg(test)]`.

3. **Defense-in-depth `cache_salt` enforcement (closing the empty-salt bucket):**
   - **Router (`keystone-router` / `forward.rs`):** When a deployment runs under `retention: zero` with external KV caching enabled, any external inference request omitting a non-empty `cache_salt` is refused with **HTTP 400 `cache_salt_required`**. Internal loopback readiness and wake canary probes either bypass external KV caching or supply an ephemeral random per-probe salt.
   - **Connector (`shardiokv_vllm`):** Under memory-only ZDR mode, treats missing or empty `cache_salt` as cache bypass (`0` matched tokens, `skip_save`).
   - **Daemon (`shardiokv`):** Rejects empty salt digests at the wire/arena boundary.

4. **Park / Wake and Stop lifecycle (Owner decision 2026-12-29: Option B — bounded TTL across park):**
   - While a deployment runs or is **parked**, its RAM-only, salt-partitioned L1 pool may remain resident in non-dumpable, swap-protected host RAM up to its configured `max_ttl_secs` bound so waking from sleep can recover warm tenant prefixes without touching disk.
   - On **Stop** (operator stop, idle stop, eviction/switch, deletion, or revision replacement), Keystone sends UDS `PURGE("all")`, terminates the daemon, and verifies process exit so all L1 memory is zeroed and released.
   - `docs/operations/data-retention.md` will be updated alongside implementation to document this exact bounded-TTL, RAM-only, account-salted contract under `retention: zero`.

### Required live GPU qualification before claiming ZDR support

CPU and Fake-engine tests do **not** qualify this amendment. Before claiming live ZDR support, live GPU qualification on idle hardware must verify:
1. Cross-salt tenant isolation (`0` cross-tenant hits).
2. Missing-salt refusal (`400 cache_salt_required` at router + connector bypass + daemon refusal).
3. Bounded TTL expiry and Park → Wake recovery within TTL vs. miss after TTL expiry.
4. Explicit Stop purge and memory release, plus daemon crash mid-serve behavior.
5. Zero disk writes and swap/core-dump guard enforcement (`MADV_DONTDUMP`, `PR_SET_DUMPABLE=0`, active swap refusal/mlock check).
