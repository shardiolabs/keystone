# Status: Opt-in Shardio KV external KV cache offload (ADR 0059) — 2026-12-26 (branch `feat/shardiokv-adr0059`)

Adds opt-in deployment configuration and daemon supervision for **Shardio KV**
([ADR 0059](../design/adr/0059-shardiokv.md)), an engine-independent Rust KV
cache daemon (`shardiokv-daemon`) paired with pure-Python connector shims for
vLLM (`ShardioKVConnector`) and SGLang (`ShardioHiCacheStorage`).

- **Configuration (`keystone-config`):** adds a closed `shardiokv` block
  (`mode`, `codec`, `pool_mib`, `per_salt_mib`, `chunk_blocks`, `l2_disk`,
  `calib_path`, `daemon_bin`), `off` by default. Omitting `shardiokv` or
  setting `mode: off` omits it from serialized `EffectiveDeployment` so existing
  frozen revisions and fingerprints remain byte-identical. Enforces
  `retention: zero` refusal (`retention_zero:shardiokv`), engine allowlist
  (`vllm`, `sglang`), generative API allowlist (`chat`, `decisions`,
  `extractions`), `lmcache: required` and `--kv-transfer-config` conflict
  refusal, and LMCache suppression under `lmcache: auto` when `shardiokv.mode`
  is `on`. Updates [data retention](../operations/data-retention.md).
- **Supervision & connector rendering (`keystone-adapters`):** adds
  `ShardioKvPlan`, `ShardioKvSupervisor` (`0700` owner-only non-symlink launch
  directory, `0600` 256-bit `launch.token` never passed on argv, redacted
  `Debug`, authenticated UDS `HELLO` + `METRICS` readiness probe, bounded
  `SIGTERM`→`SIGKILL` teardown), `vllm_kv_transfer_config`, and
  `sglang_hicache_config`.
- **Verification:** CPU unit tests, snapshot round-trip tests, and Rust-to-Rust
  daemon supervision tests cover schema validation, permission enforcement,
  token rejection, and clean teardown. **CPU and Fake-engine tests are not
  qualification.** A live single-GPU check on the maintainer's discrete-GPU
  laptop (RTX 4090 Laptop GPU, vLLM 0.36.0, `Qwen/Qwen3-1.7B`, `TurboQuant35`,
  `enable_prefix_caching=False`, Keystone-rendered `--kv-transfer-config` and
  daemon arguments with dynamic `slot_bytes`/layout negotiation) passed cold,
  warm, and cross-salt requests: exact `SHARDIO-849201` recall on all three,
  364/364 warm external hits, 0 cross-salt hits (`raw_bytes_stored` doubled
  from 95.42 MB to 190.84 MB across two salts, 58.04 MB stored = 3.29x overall
  including verbatim chunk-0 sinks), and clean teardown. Multi-host and
  lab-host qualification remains queued separately.

# Release note: Memory

- **Opt-in Shardio KV external cache (ADR 0059).** vLLM and SGLang deployments
  can now opt into a private supervised `shardiokv-daemon` (`shardiokv.mode:
  on`) for compressed or verbatim external KV offload (`turboquant35`, `kvtc`,
  or `passthrough`) with per-salt quotas, optional `0600` NVMe L2 spill, and
  `retention: zero` enforcement. Off by default; deployments without it are
  unchanged.
