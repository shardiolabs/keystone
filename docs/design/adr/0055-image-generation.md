# ADR 0055 — Image generation and editing models (`api: images`)

**Status:** Proposed — awaiting owner decision.
Nothing here is implemented yet; existing behavior, wire protocols, and durable schemas are unchanged.
**Related:** [ADR 0013](0013-deployment-instances-and-placement.md), [ADR 0017](0017-version-skew-and-capability-gating.md), [ADR 0031](0031-custom-engines.md), [ADR 0040](0040-web-ui.md), [ADR 0041](0041-extraction-models.md), [ADR 0050](0050-named-inference-keys.md), [ADR 0053](0053-video-generation.md).

## Context

Local image generation and editing models (FLUX, Qwen-Image, Stable Diffusion 3.5, and similar diffusion pipelines) compete for the same GPU memory pool as chat, decision, embedding, extraction, and video models. Today Keystone has no image-output API: vision inputs inside chat remain part of `api: chat` (`/v1/chat/completions`), while generating or editing standalone images requires a dedicated contract.

Across the ecosystem, OpenAI-compatible image inference uses two endpoints:

1. `POST /v1/images/generations` (`application/json`) — text-to-image generation returning base64-encoded PNG/JPEG/WebP payloads (`b64_json`).
2. `POST /v1/images/edits` (`multipart/form-data`) — image-to-image editing with one or more source images, an optional transparency mask, and a prompt.

Unlike multi-minute video renders (ADR 0053), single-image diffusion on prosumer GPUs typically completes in 2 to 60 seconds, so a synchronous request lease bounded by `request_deadline` is the right primary primitive, with no server-side image gallery persistence required by default.

## Proposed Decision

### 1. Deployment declaration (`api: images`) and custom-engine-first scope

- Add `DeploymentApi::Images` (`api: images`), part of the frozen revision and its identity. Existing revisions keep their fingerprints.
- Initial scope is **custom-engine only** (ADR 0031) with host capability `images_v1` (ADR 0017), single-machine placement, `residency: restart_only`, explicit `resources`, and LMCache off. Built-in engines are refused with `capability_missing:images` until separately audited and live-qualified.

### 2. Custom engine manifest and capability metadata

An `api: images` custom engine manifest requires:

- `api: images`
- `health: <path>` (readiness probe; never runs diffusion during startup)
- `operations`: non-empty subset of `[generate, edit]` (canonical order)
- `inputs`: non-empty subset of `[text, image, mask]`
- `required_inputs` (optional): per-operation or global mandatory subset of `inputs`
- Optional bounded `max_images_per_request` (`1..=8`, default `4`)

The snapshot projects `image_operations`, `image_inputs`, and `image_required_inputs` additively (`skip_serializing_if = "Vec::is_empty"`).

### 3. Router endpoints, bounds, and retention

- `POST /v1/images/generations` (`application/json`): validated against `operations` containing `generate`. Forces or defaults `response_format: "b64_json"` (never returning unverified external URLs or engine-local filesystem paths).
- `POST /v1/images/edits` (`multipart/form-data`): validated against `operations` containing `edit`, subject to the host's negotiated `inference_body_limit` (default `64 MiB`, ceiling `512 MiB`).
- Responses are bounded by a dedicated response ceiling (proposed `64 MiB`) and never written to Keystone's database, journal, or role logs, preserving zero-content server retention.
- If a future model requires multi-minute batch generation, asynchronous job staging should reuse ADR 0053's private `0700`/`0600` bounded artifact store rather than introducing a second storage subsystem.

### 4. Web UI Playground and security boundary

- Management proxy adds `POST /management/v1/playground/images/generations` (JSON) and `POST /management/v1/playground/images/edits` (added to `compose.rs`'s explicit `multipart/form-data` CSRF allowlist alongside `/management/v1/playground/videos`, still enforcing `X-Keystone-UI: 1`, same-origin `Origin`, and `Sec-Fetch-Site: same-origin`, plus KTD7 revocation cancellation).
- Web UI CSP already permits `img-src 'self' data: blob:` so the Playground decodes returned `b64_json` into revocable `blob:` URLs for preview and download.
- Playground groups `api: images` under **Create** alongside **Video**, reusing the shared `AttachmentBar` for source image and mask uploads and keeping recent session thumbnails strictly in browser memory with object URLs revoked on disposal.

## Open questions for owner decision

1. Should `v1` keep `api: images` strictly synchronous (`request_deadline`-bounded, zero disk staging), or allow opt-in async job staging from day one?
2. Should `response_format: "url"` always be refused with `unsupported_parameter` so Keystone never relays opaque engine-local URLs?
3. What default `max_response_bytes` cap (`32 MiB` vs `64 MiB`) fits multi-image (`n=4`) PNG replies?
