# Shardio Keystone 0.7.0

Shardio Keystone 0.7.0 adds direct URL and stdin model deployment
(`keystone deploy model --url` / `--file -`), subdirectory-scoped local and Git
bundle registries (`--path`, CLI and Web UI), local bundle authoring
(`keystone bundle pack`), and interactive guided bundle setup
(`keystone bundle setup`); opt-in router-level conversation recall
(`recall.mode: prompt`, ADR 0058); opt-in external KV-cache offload with
Keystone-supervised Shardio KV (`shardiokv`, ADR 0059) including `v0.6.0` codecs,
durable NVMe L2, multi-host peer pools, and `v0.7.0` built-in `rustls` peer
TLS/mTLS; December 2026 engine compatibility updates and hardening (vLLM `0.36.0`,
SGLang `1.0.1`, LMCache `0.6.0rc2`, `torch-memory-saver 0.0.10`, `llama.cpp`
`1.1.1`/`1.2.0`, and TensorFold `1.4.8`–`1.4.10`); and a fix allowing
`hf_quant_config.json` in portable bundle deployments.

## Remarks for people upgrading to 0.7.0

- **Back up stopped role state before upgrading.** 0.7.0 keeps the store schema
  at **stamp 76** (`binary.store_max: 76`, unchanged from `0.6.0`) and agent
  `JOURNAL_SCHEMA_VERSION` at **5**. Existing stores, deployments, snapshots,
  and fingerprints that do not enable the new opt-in features stay
  byte-identical. However, once a store records a subdirectory-scoped registry
  (`registry add --path`, which populates `subpath` in
  `RegistryDiscoverySnapshot`) or a deployment with `recall` or `shardiokv`
  enabled, those records carry fields that `0.6.0`'s strict `deny_unknown_fields`
  decoders cannot read; downgrading after using those features requires restoring
  your pre-upgrade backup.
- **Additive host capability for Shardio KV (`shardiokv_v1`).** 0.7.0 adds the
  `shardiokv_v1` (`ServerToHost`) capability (ADR 0059 / ADR 0017). In a
  mixed-version cluster, placing a deployment with `shardiokv.mode: on` on a
  `0.6.0` host is refused cleanly at deploy/placement with
  `host_capability_missing:shardiokv_v1` before any source download or launch.
  Deployments without `shardiokv` (or with `mode: off`) are unaffected.
- **Scoped `--path` wire compatibility.** Both the CLI (`keystone registry add`)
  and the Web UI omit `path` from the request payload when unset, so adding an
  unscoped registry continues to work against a `0.6.0` management role.
- **What was checked live before this release.** CPU, SQLite, Vitest,
  daemon-only, and Fake-engine tests are not native engine qualification.
  - **2026-12-25 discrete-GPU laptop session (`0.7.0-dev` `77b3193e`, 1× NVIDIA
    GeForce RTX 4090 Laptop GPU 16 GiB, driver `620.70.10`, x86-64 Linux,
    cgroup v2 host RAM 61.4 GiB):** registered and ran single-model checks across
    five December 2026 engine environments:
    - vLLM `0.36.0` (`Qwen/Qwen3-0.6B`, `residency: deep`,
      `vllm.priority_scheduling: true`): cold start `2,755 MiB` VRAM ready
      (`gpu0` peak `3,026,190,336 B`), verified `VLLM_USE_RUST_FRONTEND=0`,
      authenticated chat, and ADR 0057 interactive/batch priority + `/v1/files`
      + `/v1/batches`.
    - vLLM `0.36.0` + LMCache `0.6.0rc2` (`Qwen/Qwen3-0.6B`, `residency: deep`,
      `lmcache: required`): passed the relocated `ObjectKeyIdentity.for_chunks`
      `cache_salt` source check, stored and prefetched 256 prefix tokens across
      deep park (`3,004 MiB` → `754 MiB` → `3,008 MiB` wake).
    - SGLang `1.0.1` + `torch-memory-saver 0.0.10` (`Qwen/Qwen3-0.6B`,
      `residency: deep`, `sglang.priority_scheduling: true`): deep park
      (`3,625 MiB` → `1,345 MiB` → `3,625 MiB` wake) and ADR 0057
      interactive/batch priority + `/v1/files` + `/v1/batches`.
    - `llama.cpp 1.2.0` (`7b923e60a`, `Qwen3-0.6B-Q8_0.gguf`): verified
      `--service-sock` refusal and authenticated chat (`1,467 MiB` VRAM).
    - TensorFold native `1.4.10` (`mlx-community/Qwen3.5-0.8B-4bit`): verified
      unapproved `--dsv41-assets` / `--dsv41-engram-dir` refusal and
      authenticated chat (`1,337 MiB` VRAM).
  - **2026-12-26 Shardio KV single-GPU laptop checks (RTX 4090 Laptop GPU,
    `Qwen/Qwen3-1.7B`):** verified vLLM `0.36.0` (`TurboQuant35` BF16 364/364
    hits, `fp8` 224/224 bit-exact hits, `KvtcPerLayer` + `0600` NVMe L2 196/196
    hits, `cumem` deep-park sleep/wake + `purge_salt`, 0 cross-salt leaks) and
    stock SGLang `1.0.1` dynamic HiCache (`BF16` 21/21 L3 hits, `fp8_e4m3` 35/35
    bit-exact hits).
  - **Local daemon-only mTLS check (2026-12-29):** verified two
    Keystone-supervised `shardiokv` daemons over `rustls` mTLS with
    `peer_tls_server_name` SNI override and propagated `PURGE`
    (`live_v070_two_node_peer_mtls_roundtrip`). This is a local CPU daemon test,
    not live two-host GPU qualification.
  - Single-GPU, single-model laptop checks do **not** promote any December 2026
    engine version into `VERIFIED`, `CERTIFICATIONS`, or `QUALIFIED_PARKING`.
- **What is NOT yet verified live (and must not be treated as qualified).**
  CPU, SQLite, Vitest, daemon-only, and Fake-engine tests are not qualification:
  - Live qualification of the core 0.2 features and full multi-row qualification
    of the December 2026 engine releases remain incomplete.
  - Multi-host live GPU qualification of Shardio KV `v0.6.0`/`v0.7.0` peer pools,
    durable NVMe L2 failover, and peer mTLS (ADR 0059 A1–A2).
  - Live end-to-end conversation recall (`recall.mode: prompt`, ADR 0058)
    sustained multi-turn traffic across real engines.
  - Live end-to-end remote Git registry refreshes, real CMake/wheel bundle
    installs via `keystone bundle setup`, and live GPU activation through the
    new CLI wizard.
- **What to report.** File issues with `keystone version --json`, host OS,
  kernel and glibc versions, GPU model, and redacted command or log output.

## CLI

- **Deploy directly from `--url` or stdin (`--file -`).** `keystone deploy
  model` now accepts `--file -` for piped YAML and `--url <https://...>` for
  direct HTTPS deployment files, with public-origin IP screening, proxy bypass,
  no-redirect bounded fetching (1 MiB cap), optional `--sha256` pinning, and
  interactive document preview and confirmation (or `--yes`).
- **Scoped `--path` for registries, `bundle pack`, and interactive `bundle
  setup`.** `keystone registry add` and the Web UI `/ui/bundles` page now
  accept an optional subdirectory `path` to scope discovery within a Git or
  local repository; `keystone bundle pack [DIR] [--check]` generates or checks
  `content.json` and validates local bundles offline; and `keystone bundle
  setup <SELECTOR>` walks interactively through import, planning, optional
  engine install/registration, and deployment while preserving all three
  separate confirmation steps.

## Memory

- **Opt-in Shardio KV external cache (ADR 0059).** vLLM and SGLang deployments
  can now opt into a private supervised `shardiokv` daemon (`shardiokv.mode:
  on`) for compressed or verbatim external KV offload (`turboquant35`, `fp8`,
  `turboquant25`, `kvtc`, or `passthrough`) with per-salt quotas, bounded and
  durable `0600`/`0700` NVMe L2 spill (`l2_disk`, `l2_max_mib`, `l2_durable`,
  `l2_dir`), opt-in multi-host peer KV pools (`peer_listen`, `peers`,
  `peer_token_file`, `peer_timeout_ms`, `peer_promote`), built-in `rustls` peer
  TLS and mutual TLS (`peer_tls_cert`, `peer_tls_key` exact `0600`/`0400`,
  `peer_tls_ca`, `peer_tls_server_name`), unified `shardiokv` binary discovery
  with `shardiokv-daemon` fallback, and `retention: zero` / `engine_isolation:
  files` enforcement. Off by default; deployments without it are unchanged.

## Requests

- **Opt-in conversation recall (`recall.mode: prompt`, ADR 0058).** Interactive
  chat deployments can now opt in to router-level retrieval-augmented prompt
  trimming to keep long conversations within a bounded `budget_tokens` window
  across any engine. Off by default; runs statelessly per request unless an
  authenticated caller supplies `X-Keystone-Conversation`; persists across
  restarts under `store: files`; purges on key revocation and deployment
  stop/delete; refused under `retention: zero`.

## Engines

- **Compatibility updates for December 2026 engine releases (uncertified until
  live-qualified).** Keystone now recognizes LMCache `0.6.0rc2`'s relocated
  `ObjectKeyIdentity.for_chunks` `cache_salt` path, adds a `torch-memory-saver`
  `0.0.10` observer patch alongside `0.0.9.post1`, recognizes `llama.cpp`
  `1.1.1` and `1.2.0` tag commits, and closes new listener, disk-persistence,
  media, and environment surfaces introduced in vLLM `0.36.0`
  (`--model-share-config`, `VLLM_USE_RUST_FRONTEND`), SGLang `1.0.1`
  (DWDP/vocab-parallel fields, `--allow-private-media-hosts`,
  `--allowed-local-media-paths`, `--weight-cache-transport`,
  `--checkpoint-prepare-on-startup`, `--cuda-graph-persistence*`,
  `--watermark-algorithm`), `llama.cpp` `1.2.0` (`--service-sock`), and
  TensorFold `1.4.10` (`--allow-myelin-install`, `--auto-serve-tuner`, and new
  peer/SSD-spill/loader environment variables).
- **TensorFold native `--dsv41-assets` and `--dsv41-engram-dir` path approval.**
  Both 1.4.10 external directory options now require explicit
  `security.approved_options` approval, `security.approved_paths` containment,
  and launch-time symlink verification, matching `--drafter`.

## Fixes

- **Portable bundle validation accepts `hf_quant_config.json`.** ModelOpt and
  NVFP4 portable bundle deployments listing `hf_quant_config.json` are no
  longer refused as embedded Hugging Face tokens, while `hf_` and `hf_oauth_`
  access tokens remain rejected.
