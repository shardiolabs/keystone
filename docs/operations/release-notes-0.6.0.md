# Shardio Keystone 0.6.0

Shardio Keystone 0.6.0 adds advance read-only start-admission queries
(`keystone check deployment` / `check deployments`, ADR 0048), held starts and
explicit resume (`--hold` / `keystone resume`, ADR 0047), kernel compilation as
a first-class phase of `Start` (ADR 0049), required opt-in Landlock filesystem
confinement for engines (`engine_isolation: files`, ADR 0051), model bundles
and local/Git directory-tree registries across the CLI, API, and Web UI
(ADR 0045), two-tier router/engine priority scheduling and a standalone Files
and Batch API (`/v1/files`, `/v1/batches`, ADR 0057), video role configuration
and a multimodal Web UI Playground, non-destructive host diagnostics
(`keystone doctor host`), pre-launch draft tokenizer mismatch refusal, drafter
comparison labels and read-only engine speculation counters (ADR 0042 A1–A2),
native TensorFold 1.4.7 policy and closed-environment hardening (ADR 0039 A4),
expanded vLLM speculative decoding tunables and TensorFold native external
drafters, and a bounded TLA+ lifecycle model with the `reverify_*_dispatch`
open-run race fix (ADR 0009 A1).

## Remarks for people upgrading to 0.6.0

- **Back up stopped role state before upgrading.** 0.6.0 advances the store
  schema from **stamp 72** (`0.5.0`–`0.5.7`) to **stamp 76**, adding migration
  73 (`kernel_build` build slots and checkpoints, ADR 0049), migration 74
  (`engine_isolation` confinement receipts, ADR 0051), migration 75
  (`bundles` registries and immutable bundle metadata, ADR 0045), and migration
  76 (`batch_jobs` durable batch files, batches, and items, ADR 0057).
  `keystone preflight --state-dir DIRECTORY --role standalone --json` reports
  `binary.store_max: 76`. Migrations are forward-only: once opened by 0.6.0, a
  store cannot be reopened by any `0.5.x` binary without restoring the
  pre-upgrade backup. Agent `JOURNAL_SCHEMA_VERSION` stays **5** (adding
  `launch_isolation_receipts` idempotently).
- **Priority-scheduling flags moved out of `extra_args`.** `--scheduling-policy`,
  `--enable-priority-scheduling`, and `--schedule-low-priority-values-first`
  are now typed settings (`vllm.priority_scheduling` /
  `sglang.priority_scheduling`) and are refused in `extra_args`. Deployments
  that previously passed those flags in `extra_args` must switch to
  `priority_scheduling: true` before re-launching.
- **Additive protocol capabilities for mixed-version hosts.** 0.6.0 introduces
  `draft_incompatible`, `load_speculation`, `held_start_v1`,
  `kernel_build_phase_v1`, and `engine_isolation_v1` (alongside
  `host_staged_tables`, first shipped in `0.5.7`). Servers negotiate these per
  host and refuse incompatible features by name before dispatch rather than
  sending unknown fields or refusal codes to older peers.
- **Opt-in Landlock filesystem confinement (`engine_isolation: files`) limits.**
  Engine isolation defaults to `off` and requires Linux 6.2+ with Landlock
  ABI 3+. When requested, it is fail-closed: launches that cannot satisfy
  `files` (including LMCache sidecars or older hosts without
  `engine_isolation_v1`) are refused by name without falling back to `off`. In
  live RTX 4090 testing under Landlock ABI 4, real vLLM `0.35.0` V1
  `EngineCoreProc` failed closed when calling `multiprocessing.Lock()` against
  `/dev/shm/sem.*` (denied per ADR 0051 §3); **vLLM `0.35.0` is not qualified
  for `engine_isolation: files`**.
- **What was checked live before this release.** CPU, SQLite, Vitest, and
  Fake-engine tests are not native engine qualification. On 2026-12-23, a
  single-tuple smoke check ran on one NVIDIA GeForce RTX 4090 24 GiB
  (`x86-64`, Linux 6.8.0 Landlock ABI 4, single-GPU container `/dev/nvidia1` on
  a 3-GPU host, driver `615.71.09`, vLLM `0.35.0`, `torch 2.14.0+cu130`,
  `Qwen/Qwen2.5-0.5B-Instruct`) against `0.6.0-dev`:
  - Verified container GPU inventory scoping (`1` device domain observed from
    `/dev/nvidia1`), `engine add` fingerprint probing, and `keystone doctor host`
    (`5 pass, 1 warn, 0 fail`).
  - Verified `keystone check deployment` returning `verdict: "fits"` on fresh
    observations and exit `6` (`admission_evidence_stale`) once observations
    aged past the 2,000 ms TTL.
  - Verified cold start with measured startup peaks (`gpu0: 6,182,404,096 B`,
    `system: 2,554,753,024 B`), authenticated `/v1/chat/completions`,
    standalone restart adoption and dispatch re-verification, deep park
    (`5,822 MiB` -> `636 MiB`, `within_limit`), on-demand wake (`5,762 MiB`),
    and clean stop (`1 MiB`).
  - Verified `keystone start standalone --hold` refusing starts and inference
    (`startup_held`) and `keystone resume` unblocking GPU startup and serving.
  - Verified pre-launch `draft_incompatible:tokenizer` refusal before vLLM
    started, local registry and bundle import/plan/confirm/deploy serving
    through vLLM `0.35.0`, and Landlock ABI 4 confinement on a custom engine
    (blocking role credential reads and model writes while allowing weight
    reads and `/dev/nvidia1`) alongside the fail-closed vLLM `0.35.0` `/dev/shm`
    refusal noted above.
  - These single-tuple smoke checks on one small model are **not** full
    qualification of any engine recipe.
- **What is NOT yet verified live (and must not be treated as qualified).**
  CPU, SQLite, Vitest, and Fake-engine tests are not qualification:
  - Live qualification of the core 0.2 features remains incomplete.
  - Multi-host / distributed live checks for held starts and resume (ADR 0047),
    start-admission eviction projections (ADR 0048), multi-minute remote kernel
    compilation pause and inactivity limits (ADR 0049), and Landlock `files`
    confinement across built-in engines (ADR 0051).
  - Remote Git registries and live browser-to-agent bundle install/registration
    flows in the Web UI (ADR 0045).
  - Live GPU qualification of vLLM/SGLang priority scheduling and sustained
    batch + interactive coexistence under `/v1/files` and `/v1/batches`
    (ADR 0057).
  - Live speculation counter collection across vLLM, llama.cpp, and native
    TensorFold (ADR 0042 A2), native TensorFold 1.4.7 and native external
    drafters (ADR 0039 A4), expanded vLLM `--speculative-config` tunables,
    host-staged PLE table accounting on discrete GPUs (first shipped in
    `0.5.7`), and multimodal Web UI Playground / video role settings.
- **What to report.** File issues with `keystone version --json`, host OS,
  kernel and glibc versions, GPU model, and redacted command or log output.

## Operations

- **Held starts and explicit resume (`--hold` and `keystone resume`).** You can
  now start `standalone`, `server`, or `host` with `--hold` (never persisted
  across restarts) to recover ownership and accounting while withholding engine
  launches, wakes, probes, checkpoint hashing, model downloads, installation
  jobs, and inference dispatch (returning HTTP 409 `startup_held`,
  `retryable: false`). Inspect waiting work, surviving processes, registration
  matches, and participating hosts with `keystone status standalone|server|host`
  or `GET /management/v1/hold`, keep `stop` / `delete` / cleanup available, and
  approve waiting work explicitly with `keystone resume [--snapshot <fingerprint>]`
  or the Resume control in the signed-in web UI.

## Lifecycle

- **Kernel compilation as a phase of Start (ADR 0049).** Cold vLLM, SGLang and
  Python TensorFold starts (and `restart_only` wakes) now pause the non-build
  start timer while observed owned compiler workers compile kernels, tracked by
  a progress-sensitive inactivity limit (`timeouts.kernel_build_no_progress`,
  default 10 m, failure `kernel_build_stalled`) and an absolute build safety
  bound (`timeouts.kernel_build`, default 8 h, failure `kernel_build_timeout`),
  bounded per host by `resource_policy.kernel_build.max_duration` and
  `max_no_progress`. One startup build or engine installation runs per physical
  compiler-memory pool at a time (`waiting_for_build_slot` /
  `kernel_build_pool_busy`). Inference requests to a building model receive
  HTTP 503 `model_building_kernels` with `Retry-After: 5` without cancelling
  the start, while `status deployment`, `start --wait`, desktop status and the
  web UI report live build progress.

## Memory

- **Advance start-admission query (`keystone check deployment` /
  `check deployments`) and `startup.estimate`.** Operators can now query
  `GET /management/v1/deployments/<id>/admission` and
  `GET /management/v1/deployments/admission` (or run
  `keystone check deployment <model>` and `keystone check deployments`) to see
  whether accepted deployments can start beside current residents — including
  raw pre-measurement per-domain loading estimates (`startup.estimate`),
  blocking owners, and a separate `--evict` projection — without reserving,
  stopping, downloading, or starting anything. `check deployments` evaluates
  each deployment independently against the same snapshot and is not a
  joint-residency planner.

## Requests

- **Priority scheduling and asynchronous Batch API.** Send
  `X-Keystone-Priority: batch` (or `low`) on background requests so interactive
  traffic jumps ahead in the slot queue, optionally opt in to engine-level
  priority scheduling (`vllm.priority_scheduling` /
  `sglang.priority_scheduling`), and run asynchronous jobs through `/v1/files`
  and `/v1/batches` (file-based JSONL or inline `requests`, with
  `/v1/batches/{id}/results`, cancellation, and opt-in signed callbacks).

## Security

- **Required, opt-in Landlock filesystem confinement for engines
  (`engine_isolation: files`).** Operators can opt into per-launch Landlock
  ABI 3+ (Linux 6.2+) filesystem confinement at the host or deployment level
  (`engine_isolation: off|files`, default `off`, with typed `isolation_paths`
  on custom engine manifests). Confined engines run in place through Keystone's
  single-threaded isolation shim (same PID and process group, closed file
  descriptors, private `HOME`/`XDG_CONFIG_HOME`/`TMPDIR`, `PR_SET_NO_NEW_PRIVS`,
  and shared kernel/compiler caches) and record a durable confinement receipt;
  starts that cannot satisfy `files` (including LMCache sidecars or older hosts
  lacking `engine_isolation_v1`) are refused by name without falling back to
  `off`. Status, desktop status, CLI and the web UI report the requested,
  effective (`files`, `off`, or `not_recorded`), Landlock ABI, handled rights,
  policy digest, `restart_required`, and `"Files confined; network allowed;
  kernel cache shared"`.

## Bundles and registries

- **Model bundles and local or Git registries.** Added
  `keystone registry add|refresh|list|remove`,
  `keystone bundle list|show|add|plan|deploy|remove`,
  `keystone engine install --bundle`, and matching `/management/v1/registries`
  and `/management/v1/bundles` endpoints. Registries are explicitly owner-added
  unsigned local directory trees or commit-pinned Git repositories read as data
  only. Imported bundles are stored in owner-protected immutable snapshots;
  engine installation, registration with approvals, and managed deployment
  remain three separately confirmed steps with explicit standard-mode host-user
  risk disclosure.
- **Web UI for registries and bundles.** Added the Bundles screen (`/ui/bundles`)
  to manage owner-added unsigned Git registries, browse local/Git registry
  listings and cross-registry collisions, import or explicitly replace Git
  bundle snapshots, inspect read-only plans and evidence limitations, and run
  engine installation, engine registration/approval, and deployment as three
  separately confirmed steps.

## Engines

- **Updated native TensorFold policy tables for 1.4.7.** Keystone now reserves
  1.4.7's model-switching (`--allow-switch`), auto-fit, stall-exit, check-mode,
  peer/remote-prefill, and Myelin control flags; refuses 1.4.7's new
  disk-writing flags (`--workspace`, `--workspace-state`, `--handover`,
  `--media-jobs-dir`, `--record-lens`, `--spill-max-age`, `--slide-forget`)
  under `retention: zero`; and blocks 51 content-logging, disk-trace/cache,
  external-loader, carveout, idle, and peer/TP environment variables in the
  closed launch environment.
- **Closed remaining native TensorFold peer, learning, credential, and loader
  environment escapes.** Keystone's native TensorFold closed environment now
  also refuses `TF_SLIDE_AUTO_ALL`, `TF_DRM_CARD`, `TF_HEAT_ROOT`, `GLM_EP`,
  `HF_TOKEN`, `HUGGING_FACE_HUB_TOKEN`, `HF_TOKEN_PATH`, `DYLD_LIBRARY_PATH`,
  `DYLD_FALLBACK_LIBRARY_PATH`, the `TF_STAGE_*` pipeline-ring family, and the
  remaining `TF_TP_*` peer-fabric variables even under wildcard approvals.
- **`show drafters` and `compare drafters` now label unobserved catalogs,
  entries, and `--scope` filters explicitly as `not measured`, and classify
  each comparison row's pairing status.** Empty catalogs, unmeasured entries,
  and unmatched `--scope` filters print `not measured` in default text output
  instead of a blank section, and each comparison row reports `Comparison`
  (`paired`, `baseline`, `unpaired (no baseline)`, `not comparable`, or
  `no common throughput metric`) without making recommendations.
- **Read-only speculation counters in deployment status and load metrics.**
  When a vLLM, llama.cpp, or native TensorFold launch exports cumulative
  speculative decoding counters on its loopback `/metrics`,
  `GET /management/v1/metrics/load` now includes `sample.speculation`
  (`draft_tokens`, `accepted_tokens`, `drafts`) and
  `keystone status deployment` displays a per-instance `Speculation` summary
  line. Engines that do not export cumulative speculation counters (including
  SGLang and custom engines) keep the field absent rather than showing zero.
- **Host-staged PLE table accounting on discrete GPUs (first shipped in
  `0.5.7`).** Checkpoints with per-layer n-gram embedding tables
  (`ple_embedding.ngram_embedding.shard_<n>.*`, such as Qwen4-35B-A3B) deduct
  host-staged table bytes from discrete GPU VRAM and charge them to the
  distinct `system` host RAM domain for vLLM and SGLang, with additive
  `host_staged_tables` wire capability gating.

## Speculative decoding

- **vLLM batch-schedule and GPU suffix-decoding tunables.**
  `--speculative-config` now admits `num_speculative_tokens_per_batch_size`,
  `suffix_decoding_max_tree_depth`, `suffix_decoding_max_cached_requests`, and
  `suffix_decoding_corpus_tokens` with strict per-key type checks in both
  deploy-time and launch-time validation.
- **TensorFold native external drafters (1.1.5+).** Native builds advertising
  `--drafter` (1.1.5+) now admit `model.draft` (rendered as `--drafter <dir>`,
  sized with weights, and confined read-only under `engine_isolation: files`)
  and approval-gated `--drafter <dir>` inside `security.approved_paths`. Native
  1.0.0 continues to refuse drafters with `capability_missing`, and launches
  without a drafter still omit `--drafter`.

## Models

- **Draft-model launches now refuse proven tokenizer or vocabulary-size
  mismatches before starting the engine.** Keystone checks target and draft
  GGUF tokenizer headers for `llama.cpp` (`--spec-type draft-simple`) and
  `config.json` `vocab_size` for `vLLM` (`--speculative-config` with explicit
  `"method": "draft_model"`) offline before launch and fails closed with
  `draft_incompatible:tokenizer` when both declare incompatible values. Absent
  metadata, omitted method selectors, and specialized drafter methods (EAGLE,
  MTP, DFlash, DSpark, LiLiCorr, n-gram) remain unaffected.

## Video

- **Role settings for video artifacts and callbacks.** Server and standalone
  documents now accept `video_artifacts` (TTL, per-artifact size cap and total
  storage quota) and `video_callbacks` (opt-in completion webhook allowlist,
  timeouts, retries and HMAC signing secret file), including `--set`,
  `KEYSTONE_SET__…`, preflight validation and `keystone config show`
  ([Configuration](../operations/configuration.md#video-artifacts-and-callbacks)).
- **Mandatory input hints for custom video engines.** Custom `api: videos`
  manifests can now declare optional `required_inputs` (a subset of `inputs`),
  validated before job creation and highlighted in the Web UI Playground.
- **Multimodal Web UI Playground.** **Playground** now groups models by task
  (**Chat**, **Create**, **Analyze**) and supports all five Keystone APIs:
  chat (with live collapsible thinking panels, safe Markdown rendering, and a
  Stop control), decisions, embeddings (with cosine similarity), structured
  extractions (text, up to 4 images, or PDF), and videos (drag-and-drop
  image/audio/video attachments with previews, microphone recording over HTTPS
  or `localhost`, resilient progress polling, session-tracked recent jobs,
  inline MP4 playback, download, cancel and delete)
  ([The web UI](../guide/web-ui.md#what-you-can-do)).

## CLI

- **Added `keystone doctor host <name>`.** Runs non-destructive readiness and
  health checks against a host's inventory (enrollment, connectivity, version
  compatibility, development controls, memory domains, outside GPU holders,
  engine registration fingerprints, group peer networking, and tracing) in
  human-readable text by default or JSON with `--format json`, with exact
  follow-up commands for warnings and failures.

## Fixes

- **Prevented late readiness probes from reopening dispatch during a park or
  stop.** `reverify_local_dispatch` and `reverify_remote_dispatch` now re-check
  inside their database transaction that no lifecycle run (`park`, `restore`, or
  `stop`) is queued, running, or uncertain on the instance before clearing a
  host-session closure or reopening dispatch.
