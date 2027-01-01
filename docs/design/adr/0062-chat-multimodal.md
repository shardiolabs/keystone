# ADR 0062 — Explicit Multimodal Input Contract for `api: chat` (`engine_config.multimodal`)

**Status:** Accepted (owner decisions A1, A2, and Q1–Q3 recorded 2026-12-31 in §12;
target release `0.10.0`). Slices 1–3 implemented and verified by unit/integration
tests; live GPU qualification rows `MM1`–`MM10` remain owed.
**Amends (with the implementation):** `SPEC.md` §§10 (closed chat multimodal input
grammar, pre-activation and pre-forward gating on `/v1/chat/completions` and `/v1/batches`,
and `keystone.inputs` / `keystone.max_images_per_prompt` on `GET /v1/models` for
`api: chat`), 13.3 (media-source and batch zero-retention closure), 14 / 15.1 / 16
(`engine_config.multimodal` schema), and 20 (new conformance row `T84`);
[ADR 0014](0014-deployment-engine-configuration.md) §2 (`engine_config.multimodal` typed
block, conditional option ownership, and interaction with `language_model_only`);
[ADR 0017](0017-version-skew-and-capability-gating.md) (staged host capability
`chat_multimodal_v1`);
[ADR 0029](0029-llamacpp-engine.md) §§5–6, 9 (explicit `--no-mmproj` when `images: false`,
conditional ownership of `--image-min-tokens` / `--image-max-tokens` / `--mmproj-auto`,
and updated argv verification);
[ADR 0030](0030-decision-models.md) §5 (`GET /v1/models` discovery shape for `api: chat`);
[ADR 0057](0057-batch-inference.md) (batch submission/dispatch gating and zero-retention
interaction for image-bearing chat batches);
and [ADR 0061](0061-magnitude-engine.md) §4 (binding `magnitude.mmproj_file` to
`engine_config.multimodal`).
**Related:** [ADR 0008](0008-engine-installations-and-runtime-types.md),
[ADR 0014](0014-deployment-engine-configuration.md),
[ADR 0017](0017-version-skew-and-capability-gating.md),
[ADR 0024](0024-parser-defaults-by-model-family.md),
[ADR 0028](0028-multi-node-engine-groups.md),
[ADR 0029](0029-llamacpp-engine.md),
[ADR 0031](0031-custom-engines.md),
[ADR 0041](0041-extraction-models.md),
[ADR 0045](0045-bundles-and-registries.md),
[ADR 0051](0051-engine-isolation.md),
[ADR 0053](0053-video-generation.md),
[ADR 0057](0057-batch-inference.md),
[ADR 0061](0061-magnitude-engine.md).

## Context

Keystone serves vision-language checkpoints on `api: chat` across four built-in engines
(`vllm`, `sglang`, `llamacpp`, `magnitude`), and already models explicit input modalities
for `api: extractions` ([ADR 0041](0041-extraction-models.md)) and `api: videos`
([ADR 0053](0053-video-generation.md)). However, multimodal configuration on `api: chat`
is currently asymmetric, implicit, and unenforced at Keystone's router and ingress:

1. **Positive vs. negative engine declarations:**
   - `llamacpp` and `magnitude` declare vision positively through `mmproj_file`.
     Magnitude renders `--no-projector` when `mmproj_file` is absent
     (`crates/keystone-adapters/src/magnitude/args.rs`), whereas `llamacpp` omits
     `--mmproj` without passing `--no-mmproj`
     (`crates/keystone-adapters/src/llamacpp/args.rs`).
   - `vllm` and `sglang` only expose the negative switch `engine_config.language_model_only`.
     When omitted (`false`), neither Keystone, `GET /v1/models`, portable bundles, nor
     downstream control planes can tell whether a deployment is a text-only model or a
     vision-language model serving images.
   - Worse, omitting `--language-model-only` does not even guarantee multimodal is enabled
     on SGLang: SGLang `1.0.1` (`sglang/srt/configs/model_config.py`) defaults native
     Inkling 2 architectures to multimodal **disabled** unless `--enable-multimodal` is
     explicitly passed.
2. **Untyped engine image limits and raw-arg drift:**
   - On `llamacpp`, `--image-min-tokens` and `--image-max-tokens` live in raw `extra_args`
     instead of typed fields.
   - On `vllm` and `sglang`, `--limit-mm-per-prompt` and `--limit-mm-data-per-request`
     live in raw `extra_args` (note: `--limit-mm-per-prompt` and `--mm-processor-kwargs`
     are currently ordinary options in `extra_args_policy.py` rather than sensitive
     options; moving them globally into typed/reserved tables would break existing
     deployments).
3. **No closed chat content validation, discovery, or media-source closure:**
   - `GET /v1/models` (`crates/keystone-router/src/lib.rs`) advertises `keystone.inputs`
     for `extractions` and `videos`, but emits nothing for `chat`.
   - `crates/keystone-adapters/src/forward.rs` and `crates/keystone-agent/src/ingress.rs`
     validate top-level chat fields and forward nested `messages[*].content` largely
     unchanged. Upstream engines accept non-canonical media shapes (vLLM recognizes
     direct media fields without `type`, embedding representations, and UUID media
     references) and may fetch remote image URLs depending on version defaults — and
     `SPEC.md` §13.3 explicitly notes that `HF_HUB_OFFLINE=1` / `TRANSFORMERS_OFFLINE=1`
     are library settings, not network isolation.

## Decision

### 1. Deployment schema (`engine_config.multimodal`)

`engine_config` gains one optional, unified typed block, `multimodal`, valid on
`api: chat` deployments for built-in chat engines (`vllm`, `sglang`, `llamacpp`,
`magnitude`):

```yaml
# Shorthand form (boolean):
engine_config:
  multimodal:
    images: true        # or false (explicit text-only)

# Full object form (with typed bounds):
engine_config:
  multimodal:
    images:
      enabled: true     # required boolean
      max_per_prompt: 4 # optional integer in 1..=64; router + engine bound
      min_tokens: 64    # optional integer in 1..=16384 (llamacpp only in v1)
      max_tokens: 8192  # optional integer in 1..=16384, >= min_tokens (llamacpp only in v1)
```

Schema and validation rules (closed schema, `deny_unknown_fields`):

- `engine_config.multimodal` is a struct containing required field `images` (v1 closes the
  struct to `images`; future `audio` / `video` chat inputs extend it additively without
  changing existing fingerprints).
- `images` accepts either a scalar boolean (`true` / `false`, normalized to
  `{ enabled: true/false }` with all bounds `None`, matching `cuda_graphs`'s
  `ScalarOrStruct` pattern in `crates/keystone-config/src/schema.rs`) or a struct with
  required `enabled: bool` and optional `max_per_prompt`, `min_tokens`, `max_tokens`.
- When `images.enabled == false`, setting any of `max_per_prompt`, `min_tokens`, or
  `max_tokens` is refused (`invalid_config`).
- When `min_tokens` and `max_tokens` are both set, `min_tokens <= max_tokens` is
  enforced; both are bounded to `1..=16_384`.
- `max_per_prompt`, when set, must be in `1..=64`.
- **Supported APIs and engines:** `DeploymentApi` currently contains `chat`, `decisions`,
  `embeddings`, `extractions`, and `videos` (`crates/keystone-config/src/effective.rs`).
  `engine_config.multimodal` is accepted **only** on `api: chat` and refused on all other
  `DeploymentApi` values (`invalid_config`, detail naming the API). It is refused on
  `engine: custom` (ADR 0031 §4) and `engine: tensorfold` in v1 (`invalid_config`, detail
  naming the engine, until TensorFold vision is separately qualified).
- **Contradictions with `language_model_only`:**
  - `engine_config.language_model_only: true` remains restricted to `vllm` and `sglang`
    only — on `llamacpp` and `magnitude`, `language_model_only: true` continues to be
    refused (`invalid_config`, preserving `crates/keystone-config/src/effective/engine_config.rs`).
  - On `vllm` and `sglang`:
    - `images.enabled: true` + `language_model_only: true` → refused (`invalid_config`).
    - `images.enabled: false` + `language_model_only: false` (explicitly stated) → refused
      (`invalid_config`), avoiding ambiguous precedence.
    - `images.enabled: false` with `language_model_only` omitted or `true` → accepted;
      effective `language_model_only` resolves to `true` while preserving declared vs.
      derived provenance in `declared_engine_config()` and frozen-snapshot round trips.
  - On `llamacpp` and `magnitude`: `images.enabled: false` (with `language_model_only`
    omitted) renders `--no-mmproj` / `--no-projector` without setting or accepting
    `language_model_only: true`.

### 2. Strict backward compatibility when omitted (Owner decisions A2, Q1, Q3)

When `engine_config.multimodal` is **omitted**:

- `CommonEngineSettings` (`crates/keystone-domain/src/launch.rs`) carries
  `#[serde(skip_serializing_if = "Option::is_none")] pub multimodal: Option<MultimodalSettings>`.
- `declared_engine_config()` (`crates/keystone-config/src/effective/engine_config.rs`)
  omits the `multimodal` key completely (matching `safetensors_load_strategy`,
  `priority_scheduling`, `ple_file`, and `draft_gguf_file`).
- Every existing deployment revision keeps its exact command fingerprint, recipe identity,
  rendered argv (including legacy `llamacpp` omitting `--no-mmproj`, Q3), and raw
  `extra_args` acceptance (including legacy raw `--limit-mm-per-prompt`,
  `--image-min-tokens`, `--image-max-tokens`, and `--enable-multimodal`).
  *(Note: Keystone command fingerprints stay identical on upgrade, but downstream control
  planes such as Shardio that bind recipe-parking qualifications to the Keystone archive
  and outer image digests still require parking requalification whenever the binary/image
  version changes.)*
- Placement does **not** require `chat_multimodal_v1` (§8), so existing deployments
  continue placing on `0.9.x` hosts during rolling upgrades.
- `GET /v1/models` omits `keystone.inputs` and `keystone.max_images_per_prompt` for
  legacy `api: chat` deployments (§5).
- **Legacy `language_model_only: true` without `multimodal` (Q1):** Router request
  forwarding remains unchanged for legacy deployments that omit `engine_config.multimodal`,
  even if they set `language_model_only: true`, strictly preserving A2. Operators adopt
  router-level pre-activation refusal by declaring `multimodal: { images: false }`.

### 3. Conditional option ownership & per-engine rendering

**Conditional ownership invariant (preserving A2):** None of the newly managed raw flags
below (`--limit-mm-per-prompt`, `--enable-multimodal`, `--disable-multimodal`,
`--limit-mm-data-per-request`, `--no-mmproj`, `--mmproj-auto`, `--no-mmproj-auto`,
`--image-min-tokens`, `--image-max-tokens`) are added unconditionally to global
typed/reserved tables. Instead, ownership is **conditional on `engine_config.multimodal`
being declared** — enforced consistently across:
1. Rust deployment validation (`crates/keystone-config/src/engine_policy.rs`, `llamacpp.rs`),
2. host-fixed arguments and frozen-snapshot re-resolution (`snapshot.rs`),
3. adapter rendered-argv final rechecks (`vllm/args.rs`, `llamacpp/args.rs`, `magnitude/args.rs`), and
4. protected Python entry scripts (`runtime/vllm_entry.py`, `runtime/sglang_entry.py`,
   `runtime/sglang_server_args.py`), which check a launch-descriptor boolean/settings flag
   (`multimodal_declared`) before enforcing the conditional `TYPED` / forbidden destinations.
   For **vLLM** specifically, because typed arguments and host-fixed arguments share one
   parser block (`vllm/args.rs`) and `vllm_entry.py` compares that combined baseline
   against extras, conditional `TYPED` alone cannot prove the baseline itself matches the
   declaration: Keystone passes a protected expected-policy payload
   (`KEYSTONE_MULTIMODAL_EXPECTED`, matching `KEYSTONE_GROUP_EXPECTED` /
   `KEYSTONE_TP_EXPECTED`) and `vllm_entry.py` verifies **both** the baseline parse and
   the final parse against those expected values (covering dotted/alternate spellings such
   as `--limit-mm-per-prompt.image` and conditional `--mm-processor-kwargs` approvals),
   refusing drift with `effective_args_mismatch` / `sensitive_option_refused`.

Legacy deployments omitting `engine_config.multimodal` keep exact existing option
classification and launch behavior.

Per-engine rendering when `engine_config.multimodal` **is** declared:

| Engine | `images.enabled: true` | `images.enabled: false` | Conditional ownership, bounds & conflicts |
|---|---|---|---|
| **vLLM** | Forbids `language_model_only: true` and `--language-model-only`. Renders `--limit-mm-per-prompt` in the typed block (before host extras) as JSON: `{"image": N, "video": 0, "audio": 0}` when `max_per_prompt: N` is set, or `{"video": 0, "audio": 0}` when `max_per_prompt` is omitted (constraining vLLM 0.35.0's default `999` limit on unsupported modalities; adapter probes/handles older vLLM parser syntax or omits keys unsupported by the installed model/parser cleanly). | Sets effective `language_model_only = true` (`--language-model-only`). | Refuses `min_tokens` / `max_tokens` (`invalid_config`). Conditionally owns `--limit-mm-per-prompt` (`limit_mm_per_prompt` in `vllm_entry.py`) and refuses `--mm-processor-kwargs` / embedding-input overrides unless explicitly approved. Keeps `--allowed-local-media-path` sensitive/closed. |
| **SGLang** | Forbids `language_model_only: true`, `--language-model-only`, `--disable-multimodal`, and `--json-model-override-args` containing `language_model_only: true`. Explicitly passes `enable_multimodal: true` in the closed settings payload (`sglang/args.rs` → `sglang_entry.py` → `sglang_server_args.py`), setting `enable_multimodal=True` on SGLang builds that define it (required so architectures like Inkling 2 on SGLang 1.0.1 do not silently stay text-only). If `max_per_prompt: N` is set and the installed SGLang exposes `limit_mm_data_per_request`, renders `limit_mm_data_per_request={"image": N, "video": 0, "audio": 0}` (while keeping the router authoritative). | Sets effective `language_model_only = true` (`language_model_only=True` in `sglang_server_args.py`), and refuses `--enable-multimodal`. | Refuses `min_tokens` / `max_tokens` (`invalid_config`). Conditionally owns `--enable-multimodal`, `--disable-multimodal`, and `--limit-mm-data-per-request` (`enable_multimodal`, `disable_multimodal`, `limit_mm_data_per_request` in `sglang_server_args.py`). Keeps `--mm-process-config` and `--allowed-media-domains` sensitive/closed. |
| **llama.cpp** | **Requires** `llamacpp.mmproj_file` (`invalid_config` if absent). Renders `--mmproj <abs_path>`. Renders `--image-min-tokens <N>` / `--image-max-tokens <N>` when `min_tokens` / `max_tokens` are set (effective on dynamic-resolution models). Router enforces `max_per_prompt`. | Refuses `llamacpp.mmproj_file` (`invalid_config`). Explicitly renders `--no-mmproj` so `llama-server` cannot auto-discover a sibling `mmproj*.gguf` in the checkpoint directory. | Conditionally owns `--mmproj-auto` / `--no-mmproj` / `--no-mmproj-auto` (one option's three aliases) and `--image-min-tokens` / `--image-max-tokens`. Updates `llamacpp/args.rs` (`RENDERED_AT_MOST_ONCE` and final argv recheck) to verify exact positive (`--mmproj`) vs. negative (`--no-mmproj`) projector exclusivity and at-most-once token bounds when `multimodal` is declared. |
| **Magnitude** | **Requires** `magnitude.mmproj_file` (`invalid_config` if absent). Renders `--projector <abs_path>`. Router enforces `max_per_prompt`. | Refuses `magnitude.mmproj_file` (`invalid_config`). Renders `--no-projector` (matching ADR 0061 §4). | Refuses `min_tokens` / `max_tokens` in v1 (`invalid_config`). Preserves existing `--projector` / `--no-projector` ownership and mutual-exclusivity checks (`magnitude/args.rs`). |

### 4. Checkpoint multimodal verification (bounded, evidence-based)

Checkpoint verification runs **after materialization** on standalone hosts and on **every
participating member of a multi-node group** (ADR 0028), via the existing digest /
pre-launch refusal hooks (`crates/keystone-controller/src/checkpoint_digests.rs` and
`crates/keystone-agent/src/native_execution/refusal.rs`), with re-verification on wake
after replacement:

- **GGUF engines (`llamacpp`, `magnitude`):**
  - Validate `mmproj_file` through Keystone's digest-protected model-store traversal
    (enforcing symlink confinement inside the materialized checkpoint root — not lexical
    path checks alone), and explicitly reject aliasing where `mmproj_file` resolves to the
    same file as `gguf_file` (or any model shard).
- **Safetensors engines (`vllm`, `sglang`) when `images.enabled == true`:**
  - Read **only** bounded local JSON files (`<= 4 MiB` each; no code execution, no remote
    fetches) using the effective target configuration (accounting for `--hf-config-path`,
    `--hf-overrides`, and SGLang `--json-model-override-args` when present):
    1. Parse effective `config.json`:
       - If the effective config explicitly sets `language_model_only: true`, record
         internal evidence `language_model_only_checkpoint` and fail closed
         (`checkpoint_unusable`).
       - Check for positive multimodal architecture/config evidence: a non-null object at
         `vision_config`, `visual`, or `vision_tower`, OR a recognized multimodal
         `architectures` / `model_type` carrying a vision tower config. If `config.json`
         contains **no** multimodal config evidence at all (definite text-only model),
         record internal evidence `no_multimodal_config` and fail closed
         (`checkpoint_unusable`).
    2. Processor metadata handling (avoiding false negatives on real checkpoints such as
       the pinned Qwen4 SGLang NVFP4 packs, which omit `processor_config.json` and
       `preprocessor_config.json` while supplying `config.json` + tokenizer + engine
       built-in defaults):
       - If `processor_config.json` or `preprocessor_config.json` is present, validate it
         is bounded valid JSON (refuse malformed JSON as `checkpoint_unusable` with
         internal evidence `malformed_processor_config`).
       - Absence of `processor_config.json` / `preprocessor_config.json` is **not** a hard
         refusal by itself when `config.json` affirmatively declares a vision tower —
         instead it is recorded in checkpoint evidence (`processor_config: absent`) so
         operators and downstream control planes can distinguish explicit processor pins
         from engine-default processor configs.
  - Because checkpoint inspection runs after materialization (and before engine spawn),
    any of the fail-closed conditions above maps to public management error
    `checkpoint_unusable` (with the internal evidence reason in status details) and a
    single closed remote protocol refusal code `checkpoint_not_multimodal` registered in
    `crates/keystone-protocol/src/execution.rs`. Following ADR 0017's server-side
    negotiation (`crates/keystone-protocol/src/capabilities.rs`), a host emits
    `checkpoint_not_multimodal` only when the server advertised `chat_multimodal_v1` in
    `SessionReady`, downgrading cleanly to an existing baseline refusal code otherwise.
    Refusal before initial reservation applies only when the checkpoint is already
    materialized/measured at deploy time.

### 5. Closed chat content grammar, discovery & pre-activation / pre-forward gating

#### Closed v1 chat content grammar (for deployments declaring `engine_config.multimodal`)

Because upstream engines accept alternate media fields and may fetch remote URLs under
default settings, every deployment declaring `engine_config.multimodal` is enforced by a
**closed v1 chat content grammar** with **revision fencing across activation and every
lease**:
- `keystone-router` pre-activation (`crates/keystone-router/src/lib.rs`, preserving
  `unknown_model` and `api_mismatch`), validating against the deployment's current
  revision before waking a cold or parked deployment;
- `keystone-router` post-activation and per-lease fencing (`crates/keystone-router/src/chat.rs`,
  `stream.rs`): because activation resolves by `deployment_id` and `stream.rs` can retry
  after HTTP 200 SSE headers commit, every acquired lease carries the instance's frozen
  revision and multimodal contract and revalidates before forwarding:
  - **Before HTTP response headers commit** (pre-activation, post-activation recheck, or
    pre-header retry on a new revision) → return HTTP `400` (`input_unsupported`,
    `image_limit_exceeded`, `image_source_unsupported`, or `invalid_request`).
  - **After SSE response headers commit** (mid-stream retry in `stream.rs` encountering a
    revision replacement whose multimodal contract now refuses the request) → emit a
    **terminal, non-retryable in-band SSE error** (content-free) and close the stream
    immediately without further retries.
- Remote host ingress (`crates/keystone-agent/src/ingress.rs`), which independently
  verifies the selected launch's frozen multimodal policy before forwarding to the local
  engine.

Grammar rules for `messages[*]` on opted-in deployments (duplicate JSON keys already
rejected; existing `inference_body_limit` / `MAX_BODY_BYTES` reused):

1. **Allowed `message.content` shapes:**
   - `string` (ordinary text),
   - `null` (or omitted) on `assistant` messages carrying `tool_calls` (preserving
     standard OpenAI tool-call replay), or
   - JSON array of typed content-part objects.
   - Any other JSON type or direct non-typed media fields on a message/part (e.g.
     bare `image`, `video`, `audio`, `image_embeds`, `audio_embeds`, `video_embeds`,
     `uuid`, `file`) → HTTP `400 input_unsupported` (never echoing media payloads in
     errors or logs).
2. **Allowed content-part objects inside `message.content` arrays:**
   - `{"type": "text", "text": "<string>"}` (closed keys: only `type`, `text`).
   - `{"type": "image_url", "image_url": {"url": "<string>", "detail"?: "auto"}}`
     (closed keys on part and `image_url`; **only** allowed on `role == "user"` messages;
     any `detail` other than omitted or `"auto"` → HTTP `400 input_unsupported`; any
     extra/unknown keys such as `uuid`, `image_embeds`, or processor overrides → HTTP
     `400 input_unsupported`).
   - Any other part `type` (including `input_audio`, `audio_url`, `video_url`, `video`,
     `input_video`, `image`, `input_image`, `file`, `image_embeds`, or unknown types) →
     HTTP `400 input_unsupported`.
3. **Enforcement against the deployment's frozen multimodal contract:**
   - **`images.enabled == false`:** any `image_url` part (regardless of URL scheme or
     payload) → HTTP `400 input_unsupported` before activation (modality refusal takes
     precedence over `image_source_unsupported`; cold/parked deployments are not woken).
   - **`images.enabled == true`:**
     - **Media source closure (Q2, independent of `retention: zero`):** every
       `image_url.url` **must** be a strict inline data URI matching
       `data:(image/png|image/jpeg);base64,<strict_nonempty_base64>` (no `http:`, `https:`,
       `file:`, local paths, non-base64 data URIs, `image/jpg`, SVG, WebP, GIF, or other
       MIMEs). Non-`data:` URLs and unsupported schemes → HTTP `400 image_source_unsupported`;
       malformed data URIs, invalid base64, empty payloads, or unsupported MIMEs → HTTP
       `400 invalid_request`.
     - **Bounded image decoding/header verification:** verify decoded byte count
       (total decoded image bytes across the request `<= 6 MiB` by default, bounded within
       `inference_body_limit`) and image header dimensions (PNG IHDR / JPEG SOF0/SOF2:
       width & height in `32..=4096`, aspect ratio `<= 32:1`, total pixels across all
       images `<= 8,388,608`; reject APNG/CMYK/corrupt headers) before waking or
       forwarding. Never log or include image bytes/URIs in diagnostics.
     - **Count bound:** if `max_per_prompt` is configured and total `image_url` parts
       across all `messages` exceeds `max_per_prompt` → HTTP `400 image_limit_exceeded`
       before activation.
4. **Error vocabulary & content-free upstream error mapping:** Register
   `input_unsupported`, `image_limit_exceeded`, and `image_source_unsupported` as HTTP
   `400 Bad Request` in both router error helpers (`crates/keystone-router/src/lib.rs`
   and `crates/keystone-router/src/chat.rs`), and keep `check_pre_activation_cache_salt`
   intact alongside the multimodal check.
   - **Content-free error mapping (preventing media echo leaks):** Existing adapters
     (`forward.rs`), remote ingress (`ingress.rs`), and batches (`batches.rs` SQLite
     rows and error JSONL) copy raw upstream engine error messages — and HTTP `200` SSE
     responses carrying upstream error events go through a separate SSE parser in
     `forward.rs` while remote `ingress.rs` streams successful HTTP response bytes
     directly — which could echo image data URIs or prompt text if an engine rejects a
     header-valid image during decode. For any **image-bearing request on an opted-in
     deployment**, Keystone **must not** forward, log, or persist raw engine error text
     across collected responses, HTTP `200` in-band SSE error events, remote ingress
     responses (both non-2xx and streamed 200 SSE error events), or batch
     SQLite/error-JSONL records — upstream engine failures map to closed, content-free
     Keystone error codes and fixed generic messages.

#### Public & management discovery (`GET /v1/models` and status)

- **Projection without a new SQLite column:** `PublicRoute` projects an optional
  `chat_multimodal: Option<ChatMultimodalSummary>` directly from the current revision's
  `effective_json` (both `deployments.rs` and `snapshot.rs` route sources; keeping
  existing `PublicRoute.inputs` for extractions untouched).
- **`GET /v1/models`** (lists enabled routes without activation — **never** implies
  runtime readiness or visual quality):
  - `images.enabled == true` → `"keystone": { "api": "chat", "inputs": ["text", "image"], ... }`
    plus `"max_images_per_prompt": N` when `max_per_prompt` is configured.
  - `images.enabled == false` → `"keystone": { "api": "chat", "inputs": ["text"] }`.
  - `multimodal` omitted (legacy) → omits `inputs` and `max_images_per_prompt` (exact
    existing response shape).
- **Management reads (`DeploymentSnapshot` / `keystone status deployment`):** always
  expose the complete normalized `multimodal` block (including `enabled`, `max_per_prompt`,
  `min_tokens`, `max_tokens`) whenever declared, plus observed checkpoint processor
  evidence.

### 6. Batch inference (`ADR 0057`) and `retention: zero`

Keystone's batch subsystem (`crates/keystone-router/src/batches.rs`) persists uploaded
Files and materializes inline batches as JSONL on disk (default 29-day retention) before
item dispatch. Accordingly, synchronous chat and asynchronous batch retention guarantees
are defined separately:

- **Synchronous `/v1/chat/completions`:** image bytes remain strictly in transient request
  memory inside `keystone-router` and `keystone-agent` ingress, are never logged or
  written to disk, and are never indexed by conversation recall
  (`crates/keystone-router/src/recall/mod.rs`).
- **Asynchronous `/v1/batches` and `/v1/files` (scoped strictly to opted-in deployments,
  preserving A2):**
  - **Legacy deployments omitting `engine_config.multimodal`:** Batch submission and
    dispatch behavior remain **unchanged** (strictly preserving A2).
  - **Opted-in deployments (`engine_config.multimodal` declared) with zero-retention
    placements:** A deployment is treated as zero-retention for batch image gating when
    the deployment or **any** eligible/target host placement carries `retention: zero`
    (covering both host-only and mixed-retention placements, `deployments.rs`, failing
    closed whenever any candidate host requires zero retention). Image-bearing chat batch
    work targeting such a deployment is **refused** in v1:
    - Inline batch submission returns HTTP `400 input_unsupported` **before** writing any
      item payload to disk.
    - File-backed batch creation validates uploaded chat items against the target
      deployment and refuses creation (HTTP `400 input_unsupported`), and item dispatch
      revalidates against the current revision and current placement retention (failing
      any non-compliant item with a content-free item-level `400`).
    - Generic `POST /v1/files` uploads remain durable before any deployment is selected —
      ADR 0062 explicitly documents that batch-creation or dispatch refusal cannot undo
      prior `/v1/files` persistence, so zero-retention callers must not upload image
      prompts to `/v1/files`.
  - **Opted-in deployments on all-non-zero-retention placements:** Apply the closed chat
    content grammar (§5) **only to chat batch items** (never embeddings, decisions, or
    extractions), validating at submission where the target deployment is known (HTTP
    `400` on invalid inline submission) and revalidating at item dispatch against the
    target deployment's current revision (producing a content-free item-level `400` if
    the revision changed between submission and dispatch).

### 7. Memory accounting (honest baseline, no speculative deductions)

- **llama.cpp / Magnitude:** `mmproj_file` file bytes are already included in checkpoint
  weight sizing (`context_fit/llamacpp.rs`) and explicit `resources` (Magnitude).
- **vLLM / SGLang:** Vision tower tensors inside safetensors shards are already counted
  as unsharded whole tensors in `checkpoint_layout::sharded_layer()` (`MULTIMODAL`).
  SGLang's `STATIC_OVERHEAD_BYTES` (`3 GiB`, `context_fit/sglang_pool.rs`) is an empirical
  NVFP4 estimate and `DISCRETE_BASELINE_ALLOWANCE_BYTES` (`1 GiB`) notes SGLang's
  `100 MiB` `SGLANG_VLM_CACHE_SIZE_MB` in the discrete baseline discussion — neither is a
  formal model of concurrent vision-encoder activation peaks.
- **No optimistic deduction in v1:** `images: false` (`language_model_only: true`) keeps
  conservative sizing until measured per architecture. Live qualification (§10) must
  explicitly measure concurrent maximum-size images, processor caches, startup peaks, and
  tensor-parallel (`TP > 1`) placement within declared `resources`.

### 8. Host capability gating (ADR 0017) and portable bundles (ADR 0045)

- **Staged capability `chat_multimodal_v1`:** Defined in
  `crates/keystone-protocol/src/capabilities.rs` in Slice 1, **not advertised** by
  `agent_capabilities()` until Slices 1–3 are complete and passing conformance. Keep it
  out of global baseline placement requirements so unmigrated deployments remain
  unaffected.
- **Placement & wire gating:** Required whenever a deployment's frozen revision declares
  `engine_config.multimodal` (both `images: true` and `images: false`):
  - Single-host placement (`remote_execution.rs`) and multi-node group preflight
    (`group_activation.rs`) require `chat_multimodal_v1` on every participating host
    **before materialization**, refusing older hosts with
    `host_capability_missing:chat_multimodal_v1`.
  - Wire-level command gating verifies `chat_multimodal_v1` before emitting any command
    carrying the new multimodal fields.
  - Rolling upgrade order: upgrade servers before hosts; `0.9.x` deployments omitting
    `multimodal` continue placing on both `0.9.x` and `0.10.0` hosts.
- **Portable bundles (`bundle.yaml`, ADR 0045):** `engine_config.multimodal` round-trips
  cleanly through portable bundles with zero host `approved_options` required for
  `max_per_prompt`, `min_tokens`, or `max_tokens`.

### 9. Boundary & downstream rollout contract (Shardio platform)

Keystone distinguishes three independent states that must never be conflated:
1. **Declared** (`engine_config.multimodal` in frozen revision; visible on `/v1/models`
   without waking the engine),
2. **Successfully launched** (checkpoint verified, engine started and passed readiness),
   and
3. **Visually qualified** (verified end-to-end visual understanding and metering).

Keystone owns (1) and (2) plus runtime input/source/count enforcement. Downstream
multi-tenant gateways such as Shardio still independently own (3) and billing truth.
Rolling this contract out in `shardioai/platform` (after Keystone `0.10.0`) requires four
explicit downstream deliverables (none of which are automatic from a Keystone bump):

1. **Carry affirmative intent end-to-end & migrate `serves_images()`:** Add a catalog
   build multimodal declaration, validation, manifest projection (`node_actions.py`,
   `machines/documents.py`), both election snapshot copies, launch-identity coverage, and
   worker translation (`worker/keystone/render.py`, `machines/execution.py`) converting
   raw `--image-min/max-tokens` and `--enable-multimodal` into typed
   `engine_config.multimodal` without duplicates, plus regenerated vendored flag tables
   and parity tests. Explicitly migrate `serves_images()`
   (`packages/schema/src/shardio_schema/catalog.py`) — which drives both routing
   eligibility (`hotpath/catalog.py`) and visual qualification (`canary/vision.py`) —
   from its current llama.cpp-only raw-flag check (`--mmproj`, `--parallel 1`, exact
   token bounds) to reading the normalized build multimodal intent while preserving
   per-engine qualification constraints (e.g., keeping `--parallel 1` on llama.cpp builds
   where mixed image/text occupancy is uncalibrated).
2. **Advertise and require worker support:** Shardio constructs its own resource
   capability list (`machines/reconciler.py`, `node_actions.py`); Keystone's
   `chat_multimodal_v1` does not appear there automatically. The worker must advertise its
   own capability and require it across every participating machine before electing a
   multimodal build.
3. **Align image-count limits & batch forwarding paths:** Shardio's gateway currently
   enforces byte/pixel budgets rather than an independent image-count cap (`hotpath/images.py`),
   while its blind visual canary (`canary/vision.py`) runs an **ordered two-image probe**
   — meaning any Shardio vision recipe setting `max_per_prompt` **must set
   `max_per_prompt >= 2`** (a limit of `1` can never pass visual qualification). Effective
   count limits must also be carried through candidate selection, spill, and retry before
   billing admission. Note also that Shardio's asynchronous batch executor forwards items
   to hosts as **batch-priority synchronous chat requests** (`apps/node-agent/src/serve.rs`
   with `X-Keystone-Priority: batch` on `/v1/chat/completions`, transient in Keystone),
   which is distinct from Keystone's own durable `/v1/batches` API (§6).
4. **Keep per-family metering & visual qualification independent:** `hotpath/images.py`
   and `canary/vision.py` currently hardcode `qwen-vl-still-v1`. Enabling vision on
   `qwen4-35b-a3b` (SGLang), `muse-glimmer-1.5-30b` (SGLang), `hy4.1-flash` (llama.cpp),
   `inkling-2-mini` (SGLang/vLLM), or `gemma4-26b-a4b` (vLLM) each requires its own
   verified visual-token profile, forbidden-marker set, prompt-token parity check, and
   pair-level visual qualification bound to the effective launch fingerprint.

### 10. Qualification matrix (`T84`, live rows `MM1`–`MM10`)

**CPU, SQLite, and Fake-engine tests are not qualification.** Before marking `T84`
qualified for `0.10.0`, run live checks across real engines:

| Row | Live check |
|---|---|
| `MM1` | **SGLang vision ON (`images: { enabled: true, max_per_prompt: 4 }`):** verify both a processor-pinned VLM (e.g. Muse-Glimmer-1.5-30B) and an Inkling-2-class VLM requiring `enable_multimodal=True`, plus a Qwen4 SGLang pack omitting `processor_config.json`. `GET /v1/models` reports `keystone.inputs: ["text", "image"]` and `max_images_per_prompt: 4`; valid inline PNG/JPEG chat succeeds with visual comprehension; 5-image request returns `400 image_limit_exceeded` pre-activation; concurrent max-size images stay within `resources` (including `TP > 1`). |
| `MM2` | **SGLang explicit text-only (`images: false`):** renders `language_model_only=True`; `GET /v1/models` reports `keystone.inputs: ["text"]`; image chat (both non-streaming and `stream: true`) returns pre-SSE `400 input_unsupported` without waking a stopped deployment. |
| `MM3` | **vLLM vision ON (`images: { enabled: true, max_per_prompt: 2 }`):** renders `--limit-mm-per-prompt {"image":2,"video":0,"audio":0}` with zero `approved_options` and passes `KEYSTONE_MULTIMODAL_EXPECTED` baseline+final checks; valid 2-image request succeeds with demonstrated visual comprehension on a contrasting PNG check; 3-image request returns `400 image_limit_exceeded` pre-activation; video/audio parts return `400 input_unsupported`. |
| `MM4` | **vLLM explicit text-only (`images: false`):** renders `--language-model-only`; refuses image inputs pre-activation (`400 input_unsupported`). |
| `MM5` | **llama.cpp vision ON (`images: { enabled: true, max_per_prompt: 4, min_tokens: 64, max_tokens: 8192 }` + `mmproj_file`):** renders `--mmproj`, `--image-min-tokens 64`, `--image-max-tokens 8192`; valid inline PNG succeeds with visual comprehension. |
| `MM6` | **llama.cpp explicit text-only (`images: false`)** in a checkpoint directory that also contains an `mmproj*.gguf`: renders `--no-mmproj`, does not load the projector, and refuses image requests pre-activation (`400 input_unsupported`). |
| `MM7` | **Magnitude vision ON / OFF:** `images: true` + `mmproj_file` renders `--projector` and passes real visual comprehension on a contrasting PNG check; `images: false` renders `--no-projector` and refuses image requests pre-activation (`400 input_unsupported`). |
| `MM8` | **Router, ingress & content-free error closure:** malformed/alternate media shapes (typeless `image`, `image_embeds`, `uuid`, `video_url`, `input_audio`, non-`auto` `detail`, corrupt PNG/JPEG headers, oversized pixels/bytes) and remote `https://`/`file://` `image_url.url` are refused at both `keystone-router` and remote host `ingress.rs` (including pre-header HTTP 400 and post-header terminal non-retryable SSE errors on revision replacement). Sentinel tests using an engine that echoes request content in both HTTP 400/500 error bodies **and** HTTP 200 SSE error events confirm zero sentinel bytes leak into collected HTTP responses, SSE frames, remote ingress streams/replies, logs, batch SQLite rows, or batch error JSONL. |
| `MM9` | **Batch & `retention: zero`:** on opted-in `multimodal` deployments with host-only or mixed-host `retention: zero` placements, image-bearing inline batch submissions are refused before disk persistence (HTTP 400), and file-backed batch creation (after `/v1/files` upload) is refused with dispatch-time item-level 400 revalidation on revision/retention changes; on all-non-zero-retention opted-in deployments, chat batches validate at submission and revalidate at dispatch; legacy deployments omitting `multimodal` and non-chat batch items remain unaffected. |
| `MM10` | **Upgrade safety, skew, groups & bundles:** `images: true` on a text-only safetensors checkpoint fails with `checkpoint_unusable` (`checkpoint_not_multimodal`); `images: true` + `language_model_only: true` and `images: false` + `language_model_only: false` fail with `invalid_config`; legacy `0.9.0` deployments with raw `--limit-mm-per-prompt`, `--image-min-tokens`, `--image-max-tokens`, and `--enable-multimodal` keep identical command fingerprints and launch cleanly on both `0.9.0` and `0.10.0` hosts; mixed-version multi-node groups refuse `multimodal` deployments pre-materialization with `host_capability_missing:chat_multimodal_v1`; `bundle.yaml` round-trips `engine_config.multimodal` with zero host approvals. |

### 11. Phased implementation plan (after owner acceptance)

- **Slice 1 (schema, config, conditional policy & staged capability):** Add
  `MultimodalSettings` to `CommonEngineSettings`, `engine_config.multimodal` to
  `schema.rs` and `effective/engine_config.rs` (with declared vs. derived provenance and
  exact frozen-snapshot round trips), conditional option ownership across
  `engine_policy.rs` and `llamacpp.rs`, staged `chat_multimodal_v1` in
  `keystone-protocol/src/capabilities.rs` (not yet advertised, and keep runtime execution
  of opted-in `engine_config.multimodal` deployments disabled on **standalone** as well
  as remote hosts until Slice 3's closed content grammar and error-mapping protections
  land), and legacy raw-option + fingerprint-preservation unit tests.
- **Slice 2 (checkpoint verification & engine adapters):** Add bounded safetensors
  multimodal config verification, server-negotiated `checkpoint_not_multimodal` refusal,
  and digest-confined / anti-aliasing GGUF projector checks to `checkpoint_layout.rs` /
  `checkpoint_digests.rs` / `native_execution/refusal.rs`; wire conditional flag rendering
  and protected entry-script enforcement across `vllm` (`vllm/args.rs`,
  `KEYSTONE_MULTIMODAL_EXPECTED` baseline+final checks in `vllm_entry.py`), `sglang`
  (`sglang/args.rs`, `sglang_entry.py`, `sglang_server_args.py`), `llamacpp`
  (`llamacpp/args.rs` final argv recheck), and `magnitude`; add adapter + entry-script
  unit tests.
- **Slice 3 (discovery, closed content grammar, ingress, batch & capability cutover):**
  Project `chat_multimodal` from `effective_json` into `PublicRoute` and
  `DeploymentSnapshot`; emit `keystone.inputs` and `keystone.max_images_per_prompt` on
  `GET /v1/models`; implement the closed v1 chat content grammar, image header/source
  validator, revision-fenced lease rechecks (pre-header HTTP 400 / post-header terminal
  SSE error), and content-free upstream error mapping across `keystone-router` (sync chat,
  streaming retries, and opted-in batches with host/mixed `retention: zero` refusal) and
  `keystone-agent/src/ingress.rs`; wire single-host, group, and wire capability gating,
  then advertise `chat_multimodal_v1` in `agent_capabilities()`; add Fake-engine
  integration tests including media-echo sentinel tests across all four error paths.
- **Slice 4 (live qualification, docs & Shardio follow-up):** Run `MM1`–`MM10` on live
  hardware, update `SPEC.md` (`T84`) and operator guides, cut Keystone `0.10.0`, then
  execute the four Shardio deliverables (§9) and update `shardiolabs/recipes` +
  `infra/recipes/keystone-pack.json`.

### 12. Owner decisions (2026-12-31)

- **A1 (Schema location):** Accepted — unified `engine_config.multimodal` block deriving
  `keystone.inputs` (and `keystone.max_images_per_prompt`) on `GET /v1/models`.
- **A2 (Omitted field behavior):** Accepted — omitting `engine_config.multimodal`
  preserves existing behavior, command fingerprints, and raw `extra_args` acceptance
  identically on upgrade.
- **Q1 (Legacy `language_model_only: true` router gating):** **No** — keep forwarding
  unchanged on legacy deployments omitting `engine_config.multimodal` to preserve A2
  strictly.
- **Q2 (Remote `image_url` refusal at router & ingress):** **Always refuse** non-`data:`
  image URLs (`400 image_source_unsupported`) when `multimodal.images.enabled: true`,
  independent of `retention: zero` (when `images.enabled: false`, `400 input_unsupported`
  takes precedence for any `image_url` part).
- **Q3 (Legacy `llamacpp` `--no-mmproj`):** **Preserve omission** — render `--no-mmproj`
  only when `engine_config.multimodal.images: false` is explicitly declared.
