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
- **Supervision, runtime wiring & connector rendering (`keystone-adapters`, `keystone-agent`, `runtime/`):** adds
  `ShardioKvPlan`, journaled `OwnedProcessLaunch` daemon startup (`start_owned`),
  standalone `ShardioKvSupervisor` (`0700` owner-only non-symlink launch
  directory, `0600` 256-bit `launch.token` never passed on argv, redacted
  `Debug`, `<incarnation>.shardiokv.log`, `--kvtc-device cpu` default,
  authenticated UDS `HELLO` + `METRICS` readiness probe, synchronous
  `purge_salt` / `purge_all` revocation helpers, bounded `SIGTERM`→`SIGKILL`
  teardown), host RAM admission charging (`pool_mib` + 64 MiB daemon overhead),
  Landlock `engine_isolation: files` refusal, end-to-end wiring into
  `keystone-agent` (`NativeHostExecution`), vLLM `initialize.rs`
  (`--kv-transfer-config`), and SGLang `initialize.rs` + protected
  `runtime/sglang_entry.py` / `runtime/sglang_server_args.py` dynamic HiCache
  pinning.
- **Verification:** CPU unit tests, snapshot round-trip tests, and Rust-to-Rust
  daemon supervision tests cover schema validation, permission enforcement,
  token rejection, live `purge_salt`/`purge_all`, and clean teardown. **CPU and
  Fake-engine tests are not qualification.** Live single-GPU qualification on
  the maintainer's discrete-GPU laptop (RTX 4090 Laptop GPU) passed across:
  (1) vLLM 0.36.0 `Qwen/Qwen3-1.7B` BF16 `TurboQuant35` (364/364 hits, 3.29x
  incl. verbatim sink, 0 cross-salt leaks) and `kv_cache_dtype=fp8` (224/224
  bit-exact hits, 112 MB, 0 cross-salt leaks); (2) vLLM 0.36.0 `KvtcPerLayer`
  + `0600` NVMe L2 spill (`--l1-mib 8`, 196/196 hits, 19.35x on non-sink
  chunks / 5.34x overall, 148 `0600` L2 files, 0 leaks); (3) vLLM 0.36.0
  `cumem` deep-park (`sleep` freed 8.12 GiB → `wake_up` 0.33s → 196/196 warm
  hits + exact recall → `purge_salt` removed 196 chunks, 0 post-purge hits);
  (4) stock SGLang 1.0.1 `HiCacheStorage` dynamic backend on `Qwen/Qwen3-1.7B`
  BF16 (`4.33x`, 21/21 L3 hits after `/flush_cache`) and `fp8_e4m3` (35/35
  bit-exact hits, 126 MB). Multi-host qualification remains queued separately.

# Release note: Memory

- **Opt-in Shardio KV external cache (ADR 0059).** vLLM and SGLang deployments
  can now opt into a private supervised `shardiokv-daemon` (`shardiokv.mode:
  on`) for compressed or verbatim external KV offload (`turboquant35`, `kvtc`,
  or `passthrough`) with per-salt quotas, optional `0600` NVMe L2 spill, and
  `retention: zero` enforcement. Off by default; deployments without it are
  unchanged.
