# Keystone 0.10.0

Released 2027-01-01.

## Remarks

- **What changed.** `0.10.0` adds the explicit chat multimodal image input
  contract (`engine_config.multimodal`,
  [ADR 0062](../design/adr/0062-chat-multimodal.md), `SPEC.md` §20 row `T84`)
  for `api: chat` deployments on vLLM, SGLang, llama.cpp, and Magnitude. It
  adds fail-closed multimodal checkpoint verification, `/v1/models` capability
  discovery without waking stopped deployments, closed v1 chat content-part
  validation with strict inline PNG/JPEG `data:` URI header checks across
  router and remote host ingress, zero-retention batch image refusal before
  disk persistence, content-free upstream error mapping on image-bearing
  requests, and `chat_multimodal_v1` mixed-version capability gating.
- **Store schema and upgrade compatibility.** The SQLite store schema is
  unchanged from [0.9.0](release-notes-0.9.0.md) and
  [0.8.1](release-notes-0.8.1.md) (schema stamp `78`; zero new migrations).
  Existing deployments omitting `engine_config.multimodal` keep their exact
  behavior, option rules, and command fingerprints unchanged. Deployments
  declaring `engine_config.multimodal` require hosts advertising
  `chat_multimodal_v1` (`0.10.0` or later); upgrading servers before hosts
  refuses multimodal starts on pre-`0.10.0` hosts pre-materialization with
  `400 invalid_config` (`host_capability_missing:chat_multimodal_v1`) and
  re-pins pending provisional digests once a capable resolved host connects.
- **Known limits (Chat multimodal v1).**
  - Opted-in chat deployments accept text and inline base64 PNG/JPEG `data:`
    URIs only (default `max_per_prompt: 4`, 6 MiB encoded / 4 MiB decoded per
    image, up to 4096×4096 / 16 MP). Remote `http(s)://` and `file://` URLs
    are refused (`400 image_source_unsupported`); `video_url`, `input_audio`,
    `image_embeds`, non-`auto` `detail`, and unrecognized content part types
    are refused (`400 input_unsupported`).
  - Supported on `api: chat` with built-in engines `vllm`, `sglang`,
    `llamacpp`, and `magnitude` (not `tensorfold`, custom engines, or non-chat
    APIs).
  - On SGLang `1.0.1`, `--language-model-only` (emitted when
    `multimodal.images: false`) is gated by SGLang's upstream
    `LANGUAGE_MODEL_ONLY_ARCHITECTURES` allowlist; architectures outside that
    allowlist (such as `Qwen3_5ForConditionalGeneration`) fail at SGLang
    startup if configured with `images: false`.
  - Under `host.retention: zero` (standalone, host-only, or mixed-host
    placements), durable `/v1/batches` requests containing images are refused
    with `400 input_unsupported` before disk persistence on opted-in
    deployments.
- **Qualification scope — what is verified live and what is NOT.**
  **CPU, SQLite, Vitest, daemon-only, and Fake-engine tests are not native
  engine qualification.** Single-GPU live qualification completed on 2027-01-01
  across `MM1`–`MM10` on 1× NVIDIA RTX PRO 4500 Blackwell (`32,623 MiB` VRAM,
  SM `12.0`, driver `615.71.09`) against SGLang `1.0.1` (`Qwen/Qwen3.5-4B`
  vision ON, `google/gemma-4-E2B-it` vision OFF), vLLM `0.36.0`
  (`Qwen/Qwen3.5-4B` vision ON and OFF with zero host `approved_options`),
  llama.cpp `1.2.0-dev+7b923e60a` (`Qwen3.5-4B-Q4_K_M.gguf` + `mmproj-BF16.gguf`
  vision ON and OFF), Magnitude `0.1.0+1691bf50` (vision ON and OFF), remote
  mTLS host ingress, standard vs `retention: zero` `/v1/batches`, and a live
  `0.10.0-dev` server / `0.9.0` host control plane (the live `0.9.0` skew
  refusal was observed at `c31de758`; the follow-up `check_multimodal_capability`
  pre-digest `400 invalid_config` gate, mixed-fleet canonical host selection,
  and rolling-upgrade digest re-pinning are verified by store, controller, and
  CLI unit tests).
  **Residual live qualification sub-clauses still owed on multi-GPU/live rigs**
  (verified in CPU, SQLite, and Fake-engine suites, not yet exercised live):
  `MM1` processor-pinned VLM, looped-architecture VLM, max-size concurrent
  images, and `TP > 1`; `MM2` cold-wake pre-activation refusal; `MM3`
  video/audio part refusal and live `KEYSTONE_MULTIMODAL_EXPECTED` mismatch
  refusal; `MM8` live typeless `image`, `uuid`, corrupt headers, oversized
  images, `file://`, post-header SSE on revision replacement, and live
  echo-sentinel runs; `MM9` remote host-only and mixed-host `retention: zero`
  and dispatch-time revalidation; and `MM10` live mixed-version group refusal
  and cross-version legacy raw-flag fingerprint verification. Existing live
  qualification gaps listed in [0.9.0](release-notes-0.9.0.md),
  [0.8.0](release-notes-0.8.0.md), and [0.7.0](release-notes-0.7.0.md) remain
  unchanged.
- **What to report.** File issues with `keystone version --json`, host OS,
  kernel and glibc versions, GPU model, and redacted command or log output.

## Requests

- **Explicit multimodal image input contract for chat
  (`engine_config.multimodal`, [ADR 0062](../design/adr/0062-chat-multimodal.md),
  [requests guide](../guide/requests.md#images-in-chat)).** `api: chat`
  deployments on vLLM, SGLang, llama.cpp, and Magnitude can now declare
  `engine_config.multimodal.images` (`true`, `false`, or
  `{ enabled, max_per_prompt, min_tokens, max_tokens }`), surfacing
  `keystone.inputs` and optional `keystone.max_images_per_prompt` on
  `GET /v1/models` without waking stopped deployments, enforcing strict inline
  PNG/JPEG `data:` URIs with bounded header checks across router pre-activation,
  revision-fenced leases, and remote host ingress, failing closed on
  zero-retention `/v1/batches` image submissions before persistence, and mapping
  upstream engine errors on image-bearing requests to content-free responses.
  Existing deployments omitting `engine_config.multimodal` keep their exact
  behavior and command fingerprints unchanged.

## Engines and Compatibility

- **Fail-closed multimodal checkpoint verification and conditional engine
  rendering ([ADR 0062](../design/adr/0062-chat-multimodal.md)).** Added
  fail-closed checkpoint verification (`checkpoint_unusable:
  checkpoint_not_multimodal`) covering GGUF projector confinement and
  anti-aliasing plus safetensors effective `config.json` and optional processor
  configuration checks; wired conditional engine rendering for vLLM
  (`--limit-mm-per-prompt` with `KEYSTONE_MULTIMODAL_EXPECTED` verification in
  `runtime/vllm_entry.py`, requiring zero host `approved_options`), SGLang
  (`enable_multimodal`, `language_model_only`, `limit_mm_data_per_request` in
  `runtime/sglang_entry.py`), llama.cpp (`--mmproj` / `--no-mmproj`,
  `--image-min-tokens`, `--image-max-tokens`), and Magnitude (`--projector` /
  `--no-projector`).
- **Mixed-version `chat_multimodal_v1` capability gating.** Added
  `chat_multimodal_v1` negotiation across placement, multi-node preflight,
  remote materialization/digest commands, and standalone execution, refusing
  provisional starts on incapable hosts pre-materialization with
  `400 invalid_config` (`host_capability_missing:chat_multimodal_v1`),
  preferring capable hosts for canonical digest measurement in mixed fleets,
  and atomically re-pinning pending provisional digests when a capable resolved
  host connects during rolling upgrades.
