# Status: Live discrete-GPU laptop checks for Dec 2026 engine releases and ADR 0057 priority/batch — 2026-12-25 (branch `docs/live-gpu-checks-2026-12-25`)

Ran an isolated standalone live GPU session on Keystone `0.7.0-dev` (`77b3193e`)
on the maintainer's discrete-GPU laptop (1× NVIDIA GeForce RTX 4090 Laptop GPU,
16,376 MiB VRAM, driver `620.70.10`, x86-64 Linux, cgroup v2 host RAM
`61,448,257,536 B`, idle baseline `109 MiB` used / `15,887 MiB` free) using the
five 2026-12-25 owner-approved home-directory environments and a private
state/model directory removed after the session. These single-GPU, single-model
laptop checks exercise the December 2026 engine compatibility updates (#532,
#533, #535) and ADR 0057 priority scheduling + standalone Batch API on real GPU
hardware; they are discrete-GPU laptop evidence and do not promote any engine
version into `VERIFIED`, `CERTIFICATIONS`, or `QUALIFIED_PARKING` (full
multi-row qualification remains owed).

- **Host readiness & registration (`keystone doctor host` + `keystone engine add`):**
  `doctor host` reported `5 pass, 1 warn, 0 fail` (expected `development_controls`
  warning with deep parking enabled) with 1 device domain (`gpu0`, `16.0 GiB`)
  and 1 cgroup v2 host domain (`system`). All five installations registered and
  measured cleanly:
  - `vllm-0360` (`vllm 0.36.0`, `sha256:01b4ad81…`, `deep_park_probe: available`)
  - `vllm-0360-lmcache` (`vllm 0.36.0`, `lmcache 0.6.0rc2` `sha256:a4febdcc…`,
    `deep_park_probe: available` — real PyPI `lmcache==0.6.0rc2` passed the new
    `ObjectKeyIdentity.for_chunks` `cache_salt` source check)
  - `sglang-101` (`sglang 1.0.1`, `torch==2.15.0`, `torch-memory-saver==0.0.10`,
    `sha256:dc0759d2…`, `deep_park_probe: available`)
  - `llamacpp-120` (`llama-server` `1.2.0-dev+7b923e60a`, `sha256:37b11bea…`,
    recognized as `1.2.0` from `RELEASE_COMMITS`)
  - `tensorfold-1410` (`tensorfold-native 1.4.10`, `line: native`,
    `checksums_verified: true`, `sha256:69a4f135…`, uncertified notice present)
- **vLLM `0.36.0` (`Qwen/Qwen3-0.6B`, `residency: deep`, `vllm.priority_scheduling: true`):**
  Cold start measured `gpu0` peak `3,026,190,336 B` and `system` peak
  `3,294,375,936 B` (`2,755 MiB` VRAM ready); verified `VLLM_USE_RUST_FRONTEND=0`
  and `VLLM_SERVER_DEV_MODE=1` in the spawned vLLM child process environment;
  served authenticated `/v1/chat/completions` (`HTTP 200`); passed
  `scripts/live/batch-priority-check.sh` (`interactive: 4/4 ok, ttft_p50=42.4ms`
  vs `batch: 4/4 ok, ttft_p50=68.5ms`, plus `/v1/files` and `/v1/batches`
  end-to-end); stop released GPU VRAM back to `109 MiB`.
- **vLLM `0.36.0` + LMCache `0.6.0rc2` (`Qwen/Qwen3-0.6B`, `residency: deep`, `lmcache: required`):**
  Cold start measured `gpu0` peak `2,803,892,224 B` and `system` peak
  `3,010,478,080 B` (`3,004 MiB` VRAM ready) with `lmcache.state: on`,
  `server: running` on loopback gRPC (`pool_bytes: 4,294,967,296`). Dual named
  keys served `463`-token prefix requests (`HTTP 200`), and the LMCache server
  logged `Stored 256 tokens in 0.228 seconds`. Awaited deep park transitioned to
  `parked` in `1s` and dropped VRAM from `3,004 MiB` to `754 MiB`
  (`measured: 658,505,728 B`, `within_limit`). On-demand wake served `HTTP 200`
  (`3,008 MiB`), with the LMCache server logging
  `Prefetch request completed (L1+L2): 1/1 retained keys (1 L1, 0 L2) in 2.2 ms`
  and `Retrieved 256 tokens in 0.202 seconds`. Stop returned VRAM to `109 MiB`.
- **SGLang `1.0.1` + `torch-memory-saver 0.0.10` (`Qwen/Qwen3-0.6B`, `residency: deep`, `sglang.priority_scheduling: true`):**
  Cold start measured `gpu0` peak `3,688,890,368 B` and `system` peak
  `2,253,168,640 B` (`3,625 MiB` VRAM ready); served authenticated chat
  (`HTTP 200`). Awaited deep park transitioned to `parked` in `1s` and dropped
  VRAM from `3,625 MiB` to `1,345 MiB` (`measured: 1,289,748,480 B`,
  `within_limit`) through `torch-memory-saver 0.0.10` VMM sleep/wake and
  `sglang_saver_residency`. On-demand wake served `HTTP 200` (`3,625 MiB`).
  Passed `scripts/live/batch-priority-check.sh` (`interactive: 4/4 ok,
  ttft_p50=37.2ms` vs `batch: 4/4 ok, ttft_p50=199.3ms`, plus `/v1/files` and
  `/v1/batches` end-to-end). Stop returned VRAM to `109 MiB`.
- **llama.cpp `1.2.0` (`7b923e60a`, `Qwen3-0.6B-Q8_0.gguf`, `residency: restart_only`):**
  Verified live deployment refusal of reserved `--service-sock`; cold start on
  `CUDA0` reached `ready` (`1,467 MiB` VRAM, `gpu0` peak `249,561,088 B`,
  `system` peak `289,050,624 B`), served authenticated chat (`HTTP 200`), and
  stopped cleanly (`109 MiB` VRAM).
- **TensorFold native `1.4.10` (`mlx-community/Qwen3.5-0.8B-4bit`, `qwen3_5` `mlx-q4g64`, `residency: restart_only`):**
  Verified live deployment refusal of unapproved `--dsv41-assets` and
  `--dsv41-engram-dir` (`security.approved_options`); cold start on CUDA
  `nvidia-sm89` (`resources: {gpu: 4GiB, ram: 4GiB}`) reached `ready`
  (`1,337 MiB` VRAM), served authenticated chat (`HTTP 200`), and stopped
  cleanly (`109 MiB` VRAM). Note from live `capabilities --json`: 1.4.10 also
  lists experimental `TF_DSV41_ENGRAM_DIR` (`deepseek_v41`, `redact: true`),
  worth tracking alongside `TF_DSV41_SSD_EXPERTS_DIR` in the next TensorFold
  audit.

# Release note: none
