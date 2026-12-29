# Status: ADR 0060 / 0059 A3 Slice 2: sealed connector injection, ZDR daemon supervision, and router `cache_salt_required` — 2026-12-29 (branch `feat/adr-0060-slice2-runtime-zdr`)

Implemented Slice 2 of ADR 0060 (decoupled cache components) and ADR 0059
Amendment A3 (bounded-TTL memory-only ZDR external KV caching) across
`keystone-config`, `keystone-store`, `keystone-adapters`, `keystone-controller`,
`keystone-agent`, `keystone-router`, and the protected Python entrypoints
(`runtime/sglang_entry.py`, `runtime/vllm_entry.py`):

- **Deterministic prefix measurement & drift check (`keystone-config/src/cache.rs`, `keystone-adapters/src/shardiokv.rs`):**
  added `measure_cache_prefix` (`O_NOFOLLOW | O_NONBLOCK`, root/euid ownership,
  no group/world write, executable `daemon_bin`, strictly allowlisted `.py`
  connector packages, refusing symlinks, `.so`, `.pyd`, `.pth`, `.pyc`,
  `__pycache__`, and `*.dist-info`). `shardiokv::start_owned` re-verifies the
  expected `build_fingerprint` before spawning (`cache_profile_drifted` on
  mismatch), passes `--retention memory-only` and `--max-ttl-secs <N>` under
  ZDR, omits `KEYSTONE_ENGINE_LOG` under ZDR, and requires `hello_ack` to
  attest `retention: "memory_only"`, `l2_enabled: false`, and matching
  `max_ttl_secs` (`shardiokv_zdr_unverified` otherwise). Gated test-only
  `ShardioKvSupervisor` under `#[cfg(test)]`.
- **Sealed entrypoint connector injection (`runtime/sglang_entry.py`, `runtime/vllm_entry.py`, `vllm/{args,initialize}.rs`, `sglang/{args,initialize}.rs`):**
  SGLang receives `cache_connector_dir` inside the protected descriptor; vLLM
  receives `KEYSTONE_CACHE_CONNECTOR_DIR` (never `PYTHONPATH`, popped before
  serving, gated on a reserved `--kv-transfer-config`). Both entrypoints
  validate ownership/mode/layout, append `connector_dir` at the tail of
  `sys.path` (inheritable by spawned multiprocessing children), and verify
  connector module origins strictly inside `connector_dir`
  (`cache_connector_origin_mismatch` on shadowing by an engine-venv wheel).
- **Live retirement, retained launch, and stop-purge wiring (`registration.rs`, `host_publication.rs`, `host_control.rs`, `engine_bindings.rs`, `worker.rs`, `native_failure.rs`, `native_execution.rs`, `journal.rs`):**
  enforced confirmed retirement (`cache:<name>`) before live republication or
  offline reload drops a cache profile; verified active `cache.profile` in
  `retained_profile`; wired both `effective.cache` and `effective.shardiokv`
  into embedded/remote `shardiokv_plan`, host-RAM charge, durable shutdown
  grace, ephemeral L2 cleanup (fixing raw `deployment_config` parsing in
  `journal.rs` and `native_execution.rs`), and best-effort synchronous UDS
  `PURGE("all")` immediately before `SIGTERM` under ZDR; flipped
  `RUNTIME_EXECUTION_IMPLEMENTED = true` so agents advertise
  `cache_profile_v1` and `shardiokv_zero_v1`.
- **Router HTTP 400 `cache_salt_required` (`forward.rs`, `traits.rs`, `deployments.rs`, `port.rs`, `coordinator_port.rs`, `forwarders.rs`, `chat.rs`):**
  added `RuntimeEndpoint.require_cache_salt`, `CacheSalt::RequiredNamespaced`,
  and `AdapterError::CacheSaltRequired` -> HTTP 400 `cache_salt_required` on
  both streaming and non-streaming chat when `retention: zero` is combined with
  external KV caching, refusing unsalted or null-salt requests before anything
  reaches the engine.
- **Docs:** updated `docs/operations/data-retention.md` and
  `docs/operations/configuration.md`.

Verified with focused Python runtime tests, Rust crate tests, and
`scripts/ci-local.sh --deep`. **CPU and Fake-engine tests are not live GPU
qualification**; live GPU qualification of decoupled `cache_profiles` and
memory-only ZDR remains required before claiming live support.

# Release note: Memory

- **Decoupled external KV cache runtime & ZDR memory-only enforcement (ADR 0060, ADR 0059 A3):** Keystone now verifies cache prefix fingerprints before spawn (`cache_profile_drifted`), injects verified connector directories at the tail of `sys.path` via sealed vLLM/SGLang entrypoints (never `PYTHONPATH`), enforces `--retention memory-only` with `hello_ack` attestation and pre-`SIGTERM` UDS `PURGE("all")` under `retention: zero`, requires HTTP `400 cache_salt_required` on unsalted ZDR requests, and advertises `cache_profile_v1` and `shardiokv_zero_v1` host capabilities. Live GPU qualification is still pending.
