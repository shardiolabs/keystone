# Status: Engine compatibility updates for LMCache 0.6.0rc2, vLLM 0.36.0, SGLang 1.0.1, llama.cpp 1.2.0, TensorFold 1.4.10, and torch-memory-saver 0.0.10 — 2026-12-25 (branch `chore/engine-compat-2026-12`)

Audited upstream releases published through 2026-12-25 against Keystone's
patches, launch-time shape checks, runtime guards, and deploy-time policy
tables ([ADR 0018](../design/adr/0018-engine-registration.md#amendment-a11-vllm-0360-and-sglang-101-source-audits-2026-12-25),
[ADR 0029](../design/adr/0029-llamacpp-engine.md#amendment-a4-of-2026-12-25-v111-and-v120-source-audit),
[ADR 0034](../design/adr/0034-lmcache-by-default.md#amendment-a7-of-2026-12-25-lmcache-059-and-060rc2-source-audit),
[ADR 0039](../design/adr/0039-tensorfold-1.md#amendment-a6-2026-12-25-native-1481410-compatibility-audit-not-certification)):

- **LMCache 0.6.0rc2 (`crates/keystone-agent/src/lmcache_install.rs`, `tests/lmcache_install.rs`, `tests/fixtures/lmcache/lmcache-0.6.0rc2/`):**
  Followed `lmcache.v1.common.identity.ObjectKeyIdentity` when imported by
  `lmcache/v1/distributed/api.py` (failing closed if shadowed by a local
  class), stripped comments and triple-quoted docstrings before matching calls,
  and verified the recognized `ObjectKeyIdentity.for_chunks` → every
  `cls(..., cache_salt, ...)` → `_with_chunk` → every keyword-only
  `ObjectKey(identity=<ident>, ...)` chain fail-closed across both vLLM and
  SGLang, with a `0.6.0rc2` source-excerpt fixture (`identity.py` verbatim) and
  salt-drop mutation tests. Refreshed `scripts/live/v020/lmcache-lc12.patch` and
  `scripts/live/v020/lmcache-lc18.patch` line offsets.
- **`torch-memory-saver` 0.0.10 observer patch (`runtime/patches/torch-memory-saver-0.0.10-observer.patch`, `runtime/memory_saver_observer.py`, `runtime/patches/README.md`, `runtime/tests/memory_saver_stub/`, `runtime/tests/test_memory_saver_observer.py`, `CONTRIBUTING.md`, `scripts/ci-local.sh`, `.github/workflows/ci.yml`):**
  Added a `--fuzz=0` observer patch for `torch_memory_saver-0.0.10` exporting
  the same 104-byte `tms_snapshot_v1` ABI layout (`allocation_size`,
  `CpuBackupSlot`, `TMS_RETAIN_CPU_BACKUP`, `TMS_SNAPSHOT_UNSUPPORTED` on
  ROCm/XPU/`enable_disk_backup`) alongside `0.0.9.post1`, and updated
  `memory_saver_observer.observe_saver` to accept `0 < backup_bytes <= size_bytes`
  for VMM-granularity-aligned allocations (covered by a 2 MiB granularity stub
  test). Both archives are checksum-pinned, fail hard when missing, and compile
  with `-Wall -Wextra -Werror` against CPU stubs in CI.
- **vLLM 0.36.0 (`crates/keystone-config/src/{engine_policy.rs,engine_env.rs}`, `runtime/vllm_entry.py`):**
  Reserved `--model-share-config` (TCP weight-sharing listener and `token_file`)
  at deploy and launch time; owned `VLLM_USE_RUST_FRONTEND` and
  `VLLM_RUST_FRONTEND_PATH` and pinned `VLLM_USE_RUST_FRONTEND=0` in
  `vllm_entry.py` so the protected Python ASGI middleware stays active.
- **SGLang 1.0.1 (`crates/keystone-config/src/{engine_policy.rs,engine_env.rs}`, `runtime/{sglang_server_args.py,sglang_saver_residency.py,sglang_scheduler_observer.py}`):**
  Reserved and pinned `dense_dwdp_size`, `shared_experts_dwdp_size`,
  `lm_head_vp_size` (also enforced in saver observation topology),
  `allow_private_media_hosts`, `allowed_local_media_paths`,
  `weight_cache_transport`, `checkpoint_prepare_on_startup`,
  `cuda_graph_persistence`, `cuda_graph_persistence_config`, and
  `watermark_algorithm`; added `--hi-engram-config` to `SGLANG_SHAPED`; added
  `SGLANG_HICACHE_NIXL_BACKEND_PLUGIN`, `SGLANG_ENABLE_EXTERNAL_ENCODER_HANDOFF`,
  and `SGLANG_EXPERT_PACK_PATH` to `OWNED_NAMES`,
  `SGLANG_ENABLE_REQUEST_TRACE_LEVEL` to `TRACING_RESERVED_NAMES`, and
  `SGLANG_RUST_REQUEST_LOG_FULL_BUFFER`, `TMS_DISK_BACKUP_DIR`, and
  `TMS_DISK_BACKUP_CHUNK_MB` to `DUMP_RESERVED_NAMES`.
- **llama.cpp 1.1.1 & 1.2.0 (`crates/keystone-config/src/llamacpp.rs`, `tests/fixtures/llama-server-1.2.0-options.txt`):**
  Added `1.1.1` (`1579b025`) and `1.2.0` (`7b923e60`) to `RELEASE_COMMITS` and
  reserved `--service-sock` in `RESERVED_NEVER_RENDERED`.
- **TensorFold native 1.4.8–1.4.10 (`crates/keystone-config/src/tensorfold_native.rs`, `crates/keystone-testkit/src/tensorfold_native.rs`, `crates/keystone-adapters/tests/tensorfold_native.rs`):**
  Reserved `--allow-myelin-install` and `--auto-serve-tuner`, added 9
  release-scoped 1.4.10 peer, SSD-spill, external-loader, and ANE-cache
  environment variables to `REFUSED_ENV`, and added `NativeRelease::V1_4_10` /
  `FLAGS_1_4_10` testkit coverage.
- **Operator docs (`docs/guide/{engine-flags,install-engines,engines}.md`):**
  Documented the new reserved/ordinary options and audited versions.

CPU and Fake-engine tests are not qualification. None of vLLM 0.36.0, SGLang
1.0.1, llama.cpp 1.1.1/1.2.0, TensorFold 1.4.8–1.4.10, LMCache 0.5.9/0.6.0rc2,
or `torch-memory-saver` 0.0.10 enters `VERIFIED`, `CERTIFICATIONS`, or
`QUALIFIED_PARKING`; live GPU qualification of each new engine version remains
owed.

# Release note: Engines

- **Compatibility updates for December 2026 engine releases (uncertified until live-qualified).** Keystone now recognizes LMCache `0.6.0rc2`'s relocated `ObjectKeyIdentity.for_chunks` `cache_salt` path, adds a `torch-memory-saver` `0.0.10` observer patch alongside `0.0.9.post1`, recognizes `llama.cpp` `1.1.1` and `1.2.0` tag commits, and closes new listener, disk-persistence, media, and environment surfaces introduced in vLLM `0.36.0` (`--model-share-config`, `VLLM_USE_RUST_FRONTEND`), SGLang `1.0.1` (DWDP/vocab-parallel fields, `--allow-private-media-hosts`, `--allowed-local-media-paths`, `--weight-cache-transport`, `--checkpoint-prepare-on-startup`, `--cuda-graph-persistence*`, `--watermark-algorithm`), `llama.cpp` `1.2.0` (`--service-sock`), and TensorFold `1.4.10` (`--allow-myelin-install`, `--auto-serve-tuner`, and new peer/SSD-spill/loader environment variables).
