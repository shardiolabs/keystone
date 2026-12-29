# Status: ADR 0060 / 0059 A3 Slice 2: sealed connector injection, ZDR daemon supervision, and router `cache_salt_required` — 2026-12-29 (branch `feat/adr-0060-slice2-runtime-zdr`)

Implemented Slice 2 of ADR 0060 (decoupled cache components) and ADR 0059
Amendment A3 (bounded-TTL memory-only ZDR external KV caching) across
`keystone-config`, `keystone-store`, `keystone-adapters`, `keystone-protocol`,
`keystone-management`, `keystone-controller`, `keystone-agent`,
`keystone-router`, `web`, and the protected Python entrypoints
(`runtime/sglang_entry.py`, `runtime/vllm_entry.py`):

- **Deterministic prefix measurement & drift check (`keystone-config/src/cache.rs`, `keystone-adapters/src/shardiokv.rs`):**
  added `measure_cache_prefix` (`O_NOFOLLOW | O_NONBLOCK`, canonical ancestor
  chain verification refusing symlinked ancestors and non-sticky
  group/world-writable parents, root/euid ownership, no group/world write,
  executable `daemon_bin`, strictly allowlisted `.py` connector packages,
  refusing symlinks, `.so`, `.pyd`, `.pth`, `.pyc`, `__pycache__`, and
  `*.dist-info`). `shardiokv::start_owned` re-verifies `expected_build_fingerprint`
  before spawning (`cache_profile_drifted` on mismatch), passes `--retention
  memory-only` and `--max-ttl-secs <N>` under ZDR, keeps daemon output strictly
  in memory via `SpawnPolicy.memory_logs: true` (zero disk file while preserving
  startup-failure diagnostics such as swap/`RLIMIT_MEMLOCK` refusals), requires
  `hello_ack` to attest `retention: "memory_only"`, `l2_enabled: false`, and
  matching `max_ttl_secs` (`shardiokv_zdr_unverified` otherwise), and cleans up
  the launch directory on early failure. Gated test-only `ShardioKvSupervisor`
  under `#[cfg(test)]`.
- **Sealed entrypoint connector injection (`runtime/sglang_entry.py`, `runtime/vllm_entry.py`, `vllm/{args,initialize}.rs`, `sglang/{args,initialize}.rs`):**
  SGLang receives `cache_connector_dir` inside the protected descriptor; vLLM
  receives `KEYSTONE_CACHE_CONNECTOR_DIR` (never `PYTHONPATH`, popped before
  serving, gated on a Keystone-rendered reserved `--kv-transfer-config` naming
  `ShardioKVConnector` that neither `fixed` nor approved `extra` arguments may
  overwrite). Both entrypoints verify the canonical ancestor chain, root/euid
  ownership, mode, and top-level package allowlist, append `connector_dir` at
  the tail of `sys.path` (inheritable by spawned multiprocessing children), and
  verify connector module origins strictly inside `connector_dir`
  (`cache_connector_origin_mismatch` on shadowing by an engine-venv wheel).
- **Host republication guard, retained launches, capability gating, and stop-purge wiring (`registration.rs`, `migrations.rs`, `host_publication.rs`, `host_control.rs`, `capabilities.rs`, `configuration.rs`, `engine_bindings.rs`, `worker.rs`, `native_failure.rs`, `native_execution.rs`, `journal.rs`):**
  added `cache_profile_retirements` and refused dropping a published cache
  profile during live republication or offline reload (full two-phase live
  retirement via `RetireCacheProfile` / `keystone cache remove` lands in Slice
  3; restart the host role to drop a cache profile in the meantime); verified
  active `cache.profile` in `retained_profile`; wired `cache_profile_v1` and
  `shardiokv_zero_v1` into `keystone-management` deploy-time target resolution
  and host-inherited ZDR into `shardiokv_zero_required`; wired both
  `effective.cache` and `effective.shardiokv` into embedded/remote
  `shardiokv_plan`, host-RAM charge, durable shutdown grace, ephemeral L2
  cleanup (fixing raw `deployment_config` parsing and `l2_dir`-implies-`l2_disk`
  on remote hosts), and bounded 3-second best-effort synchronous UDS
  `PURGE("all")` strictly after fencing and immediately before `SIGTERM` under
  ZDR; flipped `RUNTIME_EXECUTION_IMPLEMENTED = true` so agents advertise
  `cache_profile_v1` and `shardiokv_zero_v1`.
- **Router HTTP `400 cache_salt_required` (`forward.rs`, `traits.rs`, `deployments.rs`, `port.rs`, `coordinator_port.rs`, `forwarders.rs`, `chat.rs`, `stream.rs`, `lib.rs`, `web/src/lib/vocabulary.ts`):**
  added per-binding host/device-aware `binding_require_cache_salt` (failing
  closed on missing/corrupt managed snapshots), pre-activation
  `deployment_always_requires_cache_salt` (refusing unsalted requests before
  waking cold/parked all-ZDR deployments), pre-SSE-header `check_request_body`
  enforcement returning HTTP `400 cache_salt_required` on both streaming and
  non-streaming chat, non-retryable SSE error classification, empty-salt guard,
  and Web UI error vocabulary for `cache_salt_required`.
- **Docs:** updated `docs/operations/data-retention.md` and
  `docs/operations/configuration.md` (including swap/`RLIMIT_MEMLOCK`
  requirements).

Verified with focused Python runtime tests, Rust crate tests, and
`scripts/ci-local.sh --deep`. **CPU and Fake-engine tests are not live GPU
qualification**; live GPU qualification of decoupled `cache_profiles` and
memory-only ZDR remains required before claiming live support.

# Release note: Memory

- **Decoupled external KV cache runtime & ZDR memory-only enforcement (ADR 0060, ADR 0059 A3):** Keystone now verifies cache prefix fingerprints and canonical ancestor directories before spawn (`cache_profile_drifted`), injects verified connector directories at the tail of `sys.path` via sealed vLLM/SGLang entrypoints (never `PYTHONPATH`), enforces `--retention memory-only` with in-memory daemon log relay, `hello_ack` attestation, and pre-`SIGTERM` UDS `PURGE("all")` under `retention: zero`, returns HTTP `400 cache_salt_required` on unsalted ZDR streaming and non-streaming chat requests, and advertises `cache_profile_v1` and `shardiokv_zero_v1` host capabilities. Live GPU qualification is still pending.
