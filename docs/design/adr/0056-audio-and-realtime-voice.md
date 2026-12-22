# ADR 0056 — Audio and realtime voice models (`api: audio`)

**Status:** Proposed — awaiting owner decision.
Nothing here is implemented yet; existing behavior, wire protocols, and durable schemas are unchanged.
**Related:** [ADR 0013](0013-deployment-instances-and-placement.md), [ADR 0017](0017-version-skew-and-capability-gating.md), [ADR 0031](0031-custom-engines.md), [ADR 0032](0032-cancelled-request-settlement.md), [ADR 0040](0040-web-ui.md), [ADR 0050](0050-named-inference-keys.md), [ADR 0053](0053-video-generation.md).

## Context

Voice models span three distinct workloads that operators run on local GPUs alongside LLMs:

1. **Text-to-speech (TTS):** synchronous or streaming binary audio synthesis (`POST /v1/audio/speech`), e.g. Kokoro, Fish Audio S2, Orpheus, Chatterbox.
2. **Speech-to-text (STT):** multipart audio upload returning JSON/text transcripts and optional timestamps (`POST /v1/audio/transcriptions`), e.g. Whisper, Parakeet, Qwen-ASR.
3. **Full-duplex / realtime voice conversation:** low-latency bidirectional audio streaming with interruption (barge-in), e.g. Fish Audio Realtime1-Mini, Moshi, Qwen-Omni duplex stacks.

TTS and STT fit HTTP request leases with bounded bodies and streaming responses. Duplex voice requires a bidirectional transport (WebSocket) and introduces browser authentication, CSRF, revocation, and secure-context constraints that ordinary HTTP Playground forwards do not face.

## Proposed Decision

### 1. Deployment declaration (`api: audio`) and capabilities

- Add `DeploymentApi::Audio` (`api: audio`), initially **custom-engine only** (ADR 0031) with host capability `audio_v1` (ADR 0017), single-machine placement, `residency: restart_only`, explicit `resources`, and LMCache off.
- The custom manifest declares `modes` (non-empty subset of `[speech, transcriptions, realtime]`):
  - `speech`: enables `POST /v1/audio/speech`, optional `voices` list and `output_formats` (default `[wav, mp3, opus]`).
  - `transcriptions`: enables `POST /v1/audio/transcriptions`, optional `input_formats` and `timestamps: true|false`.
  - `realtime`: enables `GET /v1/audio/realtime` WebSocket upgrade, bounded `max_concurrent_sessions` (`1..=8`, default `1`), and `session_timeout` (default `15m`).
- `DeploymentSnapshot` projects `audio_modes` and `audio_voices` additively (`skip_serializing_if = "Vec::is_empty"`).

### 2. HTTP endpoints (TTS and STT — Phase 3A & 3B)

- **`POST /v1/audio/speech`** (`application/json`): returns streaming binary audio (`audio/wav`, `audio/mpeg`, `audio/ogg`, or `audio/pcm`) with `Cache-Control: no-store`. Uses the same streaming cut, idle-settlement, and revocation rules as chat/embeddings (ADR 0032, KTD7).
- **`POST /v1/audio/transcriptions`** (`multipart/form-data`): accepts `file`, `model`, optional `language`, `prompt`, and `response_format` (`json`, `verbose_json`, `text`), bounded by `inference_body_limit` (default `64 MiB`).
- Management Playground forwards:
  - `POST /management/v1/playground/audio/speech` (JSON)
  - `POST /management/v1/playground/audio/transcriptions` (added to `compose.rs`'s explicit `multipart/form-data` CSRF allowlist alongside `/management/v1/playground/videos`, still enforcing `X-Keystone-UI: 1`, exact `Origin`, and `Sec-Fetch-Site: same-origin`).
- No audio uploads, synthesized speech, or transcripts are persisted in Keystone's database, journal, or role logs.

### 3. Realtime / duplex WebSocket transport (Phase 3C)

Browser `new WebSocket(...)` **cannot attach custom headers** such as `X-Keystone-UI: 1`. To preserve ADR 0040 §4's CSRF guarantees without relaxing cookie checks:

1. **Ticket issuance (CSRF-protected POST):** The browser calls `POST /management/v1/playground/audio/realtime/ticket` (`application/json`, `X-Keystone-UI: 1`, `Origin`, `Sec-Fetch-Site: same-origin`, `keystone_session` cookie). Keystone mints a random, **single-use, 30-second, session-bound** ticket stored only in memory (SHA-256 hashed) bound to `(session_id, deployment_id)`.
2. **WebSocket upgrade:** The browser connects to `GET /management/v1/playground/audio/realtime?ticket=<token>` (or via `Sec-WebSocket-Protocol`). Keystone verifies:
   - Exact same-origin `Origin` match (`own || public_address`),
   - Valid unrevoked `keystone_session` cookie matching the ticket's `session_id`,
   - Atomically consumes the single-use ticket (replay is refused `401`).
3. **Revocation and resource bounds (KTD7):**
   - Subscribes to `principal.revoked()` for the full socket lifetime; revoking the browser session closes the WebSocket and cancels the engine session within 1 second.
   - Enforces per-frame size limits (proposed `256 KiB`), bounded inbound/outbound queues (backpressure closes slow clients cleanly), `max_concurrent_sessions`, and `session_timeout`.
   - On the inference listener (`GET /v1/audio/realtime`), clients authenticate with a standard `Authorization: Bearer <inference_key>` header.

### 4. Web UI Playground UX and browser constraints

- Playground groups `api: audio` under **Voice** (**Read aloud**, **Transcribe**, **Conversation**), showing only modes declared by installed deployments.
- **Browser microphone (`getUserMedia`) requires a secure context (`https://` or `localhost`).** Accessing the UI over plain `http://<tailscale-ip>:7443` disables live microphone capture in browsers. The UI detects `window.isSecureContext` and `navigator.mediaDevices?.getUserMedia`:
  - Over HTTPS (for example via Tailscale Serve with `public_address` set) or `localhost`: enables live microphone recording (STT) and duplex voice controls (mute, interrupt, reconnect, end session).
  - Over plain HTTP: explains the HTTPS requirement in plain English and offers file upload fallback for STT (and keeps TTS fully usable).
- CSP already allows `media-src 'self' blob:` for TTS playback; `connect-src` should explicitly permit same-origin `ws:`/`wss:` upgrades only when realtime endpoints are served.

## Open questions for owner decision

1. Should TTS + STT (`speech`, `transcriptions`) ship first as `audio_http_v1`, with realtime WebSocket (`audio_realtime_v1`) gated behind a separate capability?
2. Should realtime audio wire framing follow OpenAI Realtime API events (`session.update`, `input_audio_buffer.append`, `response.audio.delta`), or allow custom engines to expose raw PCM binary frames + JSON control envelopes?
3. Should a single deployment be allowed to declare both `api: chat` and `speech`/`transcriptions`, or stay one deployment per `DeploymentApi` (matching SPEC §1.2)?
