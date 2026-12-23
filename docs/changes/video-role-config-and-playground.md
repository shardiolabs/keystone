# Status: Video role configuration, multimodal Playground, and Image/Voice ADRs — 2026-12-22 (branch `feat/video-role-config-and-ui`)

Completes server/standalone role configuration for video models (ADR 0053),
evolves the Web UI Playground to cover all five current Keystone APIs cleanly
with shared media primitives (ADR 0040 §12), and drafts proposed ADRs for
future Image (`api: images`) and Audio/Voice (`api: audio`) APIs.

- **Role configuration for `video_artifacts` and `video_callbacks`:** Added
  `video_artifacts` (`ttl_seconds`, `max_artifact_bytes`, `max_total_bytes`)
  and `video_callbacks` (`enabled`, `allowed_hosts`, `allow_http_loopback`,
  `timeout_seconds`, `max_attempts`, `max_concurrent`, `signing_secret_file`)
  to the server and standalone role schemas, `ServerConfig::parse`,
  `keystone config show` defaults, `--set` / `KEYSTONE_SET__…` overrides, and
  standalone preflight validation, and wired the parsed policies into
  `VideoServiceConfig` in both standalone and server startup (replacing
  `VideoServiceConfig::default()`). Enforced `max_concurrent` callback delivery
  limits, fail-closed private `signing_secret_file` validation, CIDR/IPv6
  allowlist validation, terminal callback scheduling across all failure paths,
  clearing `callback_url` after terminal delivery, and code-keyed public video
  errors. Reconciled `docs/operations/data-retention.md` and
  `docs/operations/configuration.md` with the actual `512 MiB` default / `2 GiB`
  per-artifact ceiling / `4 GiB` default total quota / 24h max TTL limits and
  the `--set` CLI exclusion for `signing_secret_file` (allowed in the role
  document or via `KEYSTONE_SET__…`).
- **Explicit `required_inputs` and snapshot capabilities:** Added optional
  `required_inputs` to `api: videos` custom manifests (canonicalized, verified
  subset of `inputs`, enforced by the video router before activation), and
  projected `video_inputs`, `video_required_inputs`, `extraction_inputs`, and
  `extraction_field_types` additively onto `DeploymentSnapshot` (omitted when
  empty so existing snapshots stay unchanged).
- **Playground proxy, CSRF, and CSP:** Added browser-session proxy routes for
  `/management/v1/playground/videos*` and `/management/v1/playground/embeddings`
  with strict job ID validation and KTD7 session-revocation cancellation;
  allowed `multipart/form-data` exclusively on
  `POST /management/v1/playground/videos` in `compose.rs` while keeping
  `X-Keystone-UI: 1`, `Origin`, and `Sec-Fetch-Site: same-origin` enforced;
  and updated the Web UI CSP to allow `img-src 'self' data: blob:` and
  `media-src 'self' blob:` for attachment previews and inline video playback.
- **Unified Web UI Playground:** Grouped the model selector by task (**Chat**,
  **Create**, **Analyze**), routed all five APIs explicitly (`chat`,
  `decisions`, `embeddings`, `extractions`, `videos`, plus an unsupported-API
  fallback), added shared `AttachmentBar` (drag-and-drop + inline image/audio/
  video previews + required badges), `AudioRecorder` (mic capture over HTTPS /
  `localhost` with upload fallback), and `videoJobs.ts` (session-persisted
  active/recent jobs), upgraded `Video.svelte` (fixed numeric duration parsing,
  `cancelling` tracking, transient poll backoff + manual refresh, required-input
  validation), and added `Embeddings.svelte` (batch vectors + cosine similarity)
  and `Extraction.svelte` (field builder + text/image/PDF inputs). Upgraded
  `Chat.svelte` and `streamChat` with collapsible live thinking/reasoning
  panels (`reasoning_content`, `reasoning`, and leading `<think>...</think>`
  fallback, stored locally for display and never sent back in follow-up turns),
  a zero-dependency AST Markdown renderer (no `{@html}`, raw HTML kept literal,
  safe link allowlist, fenced code copy buttons, and scrollable tables), and a
  **Stop** button during streaming.
- **Non-parking model action hints:** Aligned snapshot `actions` hints in
  `keystone-management::action_hints` with `ordinary_lifecycle::park` and
  `desktop.rs` so `restart_only` / non-parking revisions mark `park` unavailable
  with `unsupported_capability`; updated `ActionBar.svelte` to promote **Stop**
  as the primary button for ready models that do not park and explain `"This
  model stops instead of parking."` in the overflow menu.
- **Proposed ADRs:** Added [ADR 0055](../design/adr/0055-image-generation.md)
  (`api: images`) and [ADR 0056](../design/adr/0056-audio-and-realtime-voice.md)
  (`api: audio` TTS, STT, and realtime duplex voice) for owner review.
- **Tests:** Added Rust tests in `keystone-config`, `keystone-management`, and
  `keystone-webui`, plus Web UI Vitest coverage in `web/tests/markdown.test.ts`,
  `web/tests/playground.test.ts`, and `web/tests/vocabulary.test.ts`.
- **Qualification note:** CPU, Fake-engine, and jsdom tests are not live
  qualification. Live browser testing was exercised against a real GB10
  Vidu-S3 Avatar Mini deployment for the video upload/poll/stage/playback flow;
  full live qualification across all five APIs (including `embeddings`,
  `extractions`, and `video_callbacks`) remains needed.

# Release note: Video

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
  Stop control), decisions, embeddings (with cosine similarity), structured extractions
  (text, up to 4 images, or PDF), and videos (drag-and-drop image/audio/video
  attachments with previews, microphone recording over HTTPS or `localhost`,
  resilient progress polling, session-tracked recent jobs, inline MP4 playback,
  download, cancel and delete) ([The web UI](../guide/web-ui.md#what-you-can-do)).
