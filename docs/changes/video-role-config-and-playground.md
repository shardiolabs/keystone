# Status: Video role configuration and Web UI Playground — 2026-12-22 (branch `feat/video-role-config-and-ui`)

Completes the role-configuration and Web UI Playground integration for
asynchronous custom-engine video models (ADR 0053, ADR 0040 §12).

- **Role configuration for `video_artifacts` and `video_callbacks`:** Added
  `video_artifacts` (`ttl_seconds`, `max_artifact_bytes`, `max_total_bytes`)
  and `video_callbacks` (`enabled`, `allowed_hosts`, `allow_http_loopback`,
  `timeout_seconds`, `max_attempts`, `max_concurrent`, `signing_secret_file`)
  to the server and standalone role schemas, `ServerConfig::parse`,
  `keystone config show` defaults, `--set` / `KEYSTONE_SET__…` overrides, and
  standalone preflight validation, and wired the parsed policies into
  `VideoServiceConfig` in both standalone and server startup (replacing
  `VideoServiceConfig::default()`).
- **Snapshot metadata and Playground video proxy:** Added optional
  `video_inputs` to `DeploymentSnapshot` (omitted for non-video deployments so
  existing snapshot payloads stay unchanged) and added browser-session
  Playground proxy routes (`POST /management/v1/playground/videos`,
  `GET/DELETE /management/v1/playground/videos/{id}`, and
  `GET /management/v1/playground/videos/{id}/content`) with strict job ID
  validation and session-revocation cancellation.
- **Web UI Video Playground:** Added `Video.svelte` and `playground.ts`
  helpers (`submitVideo`, `pollVideo`, `deleteVideo`, `fetchVideoBlob`) routed
  from `Playground.svelte` when `deployment.api === 'videos'`. Supports JSON
  and multipart file uploads (`image`, `audio`, `video` inputs shown only when
  declared by the custom engine), progress polling, cancellation, inline MP4
  playback, download, artifact deletion, and user-facing video refusal wording
  in `vocabulary.ts`.
- **Tests:** Added Rust unit/integration tests in `keystone-config`
  (`server_and_standalone_role_config_parse_video_artifacts_and_callbacks`) and
  `keystone-management`
  (`browser_session_proxies_video_lifecycle_and_rejects_bad_ids`), plus Web UI
  Vitest coverage in `web/tests/playground.test.ts` and
  `web/tests/vocabulary.test.ts`.
- **Qualification note:** CPU, Fake-engine and jsdom tests are not live
  qualification. A live browser session check against a real `api: videos`
  custom engine on a GPU host (verifying multipart upload, polling, playback
  and `video_artifacts` / `video_callbacks` role settings end-to-end) remains
  needed.

# Release note: Video

- **Role settings for video artifacts and callbacks.** Server and standalone
  documents now accept `video_artifacts` (TTL, per-artifact size cap and total
  storage quota) and `video_callbacks` (opt-in completion webhook allowlist,
  timeouts, retries and HMAC signing secret file), including `--set`,
  `KEYSTONE_SET__…`, preflight validation and `keystone config show`
  ([Configuration](../operations/configuration.md#video-artifacts-and-callbacks)).
- **Video Playground in the web UI.** Selecting an `api: videos` model in
  **Playground** lets a signed-in browser upload the image, audio or video
  inputs the engine declares, track generation progress, cancel a running job,
  play or download the finished MP4, and delete the staged artifact
  ([The web UI](../guide/web-ui.md#what-you-can-do)).
