# ADR 0057 — Priority scheduling and standalone Batch inference (`/v1/files`, `/v1/batches`)

**Status:** Accepted (2026-12-22).
**Related:** [ADR 0014](0014-deployment-engine-configuration.md), [ADR 0032](0032-cancelled-request-settlement.md), [ADR 0050](0050-named-inference-keys.md), [ADR 0053](0053-video-generation.md).

## Context

Offline workloads (evaluations, bulk classification, extraction sweeps, and large embedding jobs) benefit from asynchronous batch execution while sharing the same GPU hosts as interactive traffic. Without priority tiering, queued batch work can delay interactive requests behind long FIFO queues or saturate waiting-queue bounds.

## Decision

### 1. Router priority scheduling (`X-Keystone-Priority`)

- Public inference endpoints (`/v1/chat/completions`, `/v1/embeddings`, `/v1/systemone`) accept an optional `X-Keystone-Priority` header with closed values:
  - `interactive` or `normal` (default): interactive tier.
  - `batch` or `low`: background batch tier.
  - Any other value or duplicate headers are refused with HTTP `400 invalid_request`; callers may volunteer lower priority but can never escalate above interactive.
- The per-deployment slot queue splits into two FIFO tiers (`interactive` and `batch`). Interactive requests always acquire freed slots ahead of queued batch requests while preserving FIFO ordering within each tier. Multi-slot deployments (`max >= 2`) reserve 1 concurrent slot for interactive headroom on both fast-path and queued admission; single-slot deployments remain usable by batch when idle.
- The waiting queue caps batch waiters at half of the per-deployment/aggregate waiting counts and half of the aggregate buffered-body byte budget (when at least 2) so background bursts preserve interactive waiting headroom.
- Caller-supplied JSON `"priority"` fields remain refused on all request contracts (SPEC §10 / T19, T21).

### 2. Opt-in engine priority scheduling (`vllm.priority_scheduling`, `sglang.priority_scheduling`)

- Deployments targeting vLLM or SGLang may opt in via `engine_config.vllm.priority_scheduling: true` (rendering `--scheduling-policy priority`) or `engine_config.sglang.priority_scheduling: true` (rendering `enable_priority_scheduling = True` and `schedule_low_priority_values_first = True` so SGLang matches vLLM's lower-value-first polarity, reserving both flags in `SGLANG_TYPED_OPTIONS`).
- Upgrade compatibility: `--scheduling-policy`, `--enable-priority-scheduling`, and `--schedule-low-priority-values-first` move from `extra_args` to typed fields; existing frozen deployments carrying any of these flags in `extra_args` must migrate to `priority_scheduling: true` before their next launch.
- When omitted or `false`, nothing changes in frozen snapshots, command fingerprints, or forwarded request bodies.
- When enabled on a direct chat launch, Keystone injects engine priority `0` for interactive requests and `100` for batch requests (exceeding SGLang's default preemption threshold of `10`) after request validation. Embeddings, System One, and host-ingress lanes rely on router-tier priority queueing.

### 3. Standalone Files (`/v1/files`) and Batch (`/v1/batches`) API

- Reuses ADR 0053's private staging (`0700` directory, `0600` files, atomic rename, SHA-256 verification, bounded disk quota, TTL sweeper) under `<state_dir>/batch_files/` and SQLite metadata tables (`batch_files`, `batches`, `batch_items`, migration v76).
- Prompt and response bodies never enter SQLite; `batch_items` addresses them by byte offset inside private staged JSONL files, purged on deletion or TTL expiry. Active batches protect their input files from deletion and TTL expiry, and batch items preserve exact raw JSON bytes (key order, numeric literals, duplicate-key rejection, and shared router body limits).
- Exposes OpenAI-compatible Files endpoints (`POST/GET /v1/files`, `GET/DELETE /v1/files/{id}`, `GET /v1/files/{id}/content` streamed) and Batch endpoints (`POST/GET /v1/batches`, `GET/DELETE /v1/batches/{id}`, `GET /v1/batches/{id}/results` byte-bounded, `POST /v1/batches/{id}/cancel`).
- `POST /v1/batches` supports both OpenAI JSONL file submission (`input_file_id`) and inline request arrays (`requests`), refuses `stream: true`, enforces named inference key isolation (ADR 0050), executes items at `RequestPriority::Batch` under a service-wide concurrency bound with `queue_full` retries across the 24-hour completion window, and supports opt-in SSRF-hardened completion callbacks (`callback_url`) reusing ADR 0053's egress policy.
- **Restart and shutdown semantics:** Batches do not resume mid-flight across controller restarts. On graceful shutdown, active batch runners stop dispatching new items, commit any already-staged `output_file` and `error_file` independently, mark remaining unexecuted items `errored` (`controller_restarted`), and finalize the batch as `failed` with its partial output preserved before draining pending callbacks. After an unclean crash, startup sweeps orphan `.tmp` files, reconciles interrupted batches/items to terminal status (clearing uncommitted staging offsets so `/results` never serves stale offsets), and re-queues any `pending` callbacks on terminal batches.

## Qualification note

CPU, SQLite, and Fake-engine tests are not live qualification. Live qualification of `vllm.priority_scheduling` and `sglang.priority_scheduling` on real GPUs with concurrent interactive and batch traffic remains required before claiming native engine priority preemption qualified.
