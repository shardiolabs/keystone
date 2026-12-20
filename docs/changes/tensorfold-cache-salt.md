# Status: Launch-time `cache_salt` capability check for native TensorFold — 2026-12-19 (branch `feat/tensorfold-cache-salt`)

Extended the launch-time `cache_salt` check introduced for llama.cpp in PR #477
to native TensorFold (ADR 0039 Amendment A3). Upstream TensorFold 1.3.4 added
per-request `cache_salt` prompt-cache isolation and publishes per-model
`capabilities.cache_salt` on `GET /v1/models` from the same loaded engine flag
that governs request admission. This amends SPEC §10's previous blanket refusal
for TensorFold while preserving its requirement to refuse salted requests when
cache isolation cannot be established.

What changed:
- Added `model_entries` in `keystone-adapters::tensorfold::http` to parse
  `capabilities.cache_salt` from `GET /v1/models` during native readiness while
  leaving Python 0.6 `models()` untouched. Carried `cache_salt_supported` on
  `NativeReadiness::Ready`, failing closed unless every `/v1/models` entry
  matching the served model explicitly reports boolean `true`. TensorFold 0.6
  ignores the advertised capability and always records
  `cache_salt_supported = false`.
- Forwarded `cache_salt_supported` from `tensorfold::initialize` in
  `EffectObservation`, and clamped `cache_salt_supported` in
  `keystone-controller` (`coordinator::worker`) to eligible launch profiles
  (`llamacpp` and native `tensorfold`), writing the resolved boolean
  unconditionally to `launch_cache_salt` so a binding cannot retain a stale
  `true` row or trust a remote flag on TensorFold 0.6.
- Extended `CacheSalt::for_verified_launch` in `keystone-adapters::forward` to
  accept native `tensorfold` launches with advertised support alongside
  `llamacpp`, while keeping `engine_honours_cache_salt(Some("tensorfold"))`
  `false` and keeping unverified `tensorfold`, `llamacpp`, `custom`, and
  unknown families fail-closed (`CacheSalt::Refused`). Added
  `TensorfoldAdapter::with_cache_salt` matching `LlamacppAdapter`.
- Added `cache_salt_supported` to `LiveForwarders`'s `CacheKey` in
  `keystone-router` so a forwarder cached before capability persistence commits
  is never reused with a stale policy on the same incarnation.
- Updated `FakeTensorfoldNative` to toggle `capabilities.cache_salt` and refuse
  salted chat requests with HTTP 400 when `capabilities.cache_salt` is `false`.
- Fixed the stale `effective_cache_salt` expected digest in
  `keystone-router/tests/router_core.rs` (`cache_salt_reaches_vllm_and_sglang_as_the_effective_salt`),
  which still carried the pre-rename domain digest after PR #486.
- Amended [SPEC §10](../SPEC.md) and [ADR 0039](../design/adr/0039-tensorfold-1.md),
  and updated [Requests](../guide/requests.md#keep-tenants-prompt-caches-apart).

Residual:
- The capability is read once at readiness; if a native engine later changes to
  a backend that does not isolate by salt, only the engine's own HTTP 400
  protects salted requests.

Verification (CPU and Fake-engine tests only; not live qualification):
- `cache_salt_reaches_vllm_and_sglang_as_the_effective_salt` in
  `keystone-router::router_core` failed before the stale digest vector fix and
  passed after updating it to match `keystone/cache-salt/v1`.
- `scripts/ci-local.sh` passed all 9 CI steps (`fmt`, `name`, `clippy`, `unit`,
  `runtime`, `shellcheck`, `installer`, `changes`, `web`).
- Passed integration and unit suites: `keystone-router` (`--all-targets`, all
  tests passed including `router_core::tensorfold_cache_salt_requires_verified_launch_capability`
  and same-incarnation `LiveForwarders` cache invalidation),
  `keystone-adapters` (`forward::tests::a_forwarder_for_an_engine_ignoring_cache_salt_refuses_it_before_sending`,
  `tensorfold_native_adapter`, `tensorfold_adapter`), `keystone-controller`
  (`coordinator::worker::tests::probed_cache_salt_clamps_to_eligible_engines_and_updates_store_roundtrip`
  and full `core` suite), `keystone-store`, `keystone-management`, `harness`,
  and `keystone-protocol::protocol_v2::cache_salt_supported_roundtrips_and_requires_usable_launch`.
- Note: three unrelated `keystone-adapters` integration tests in `core`
  (`llamacpp_args::the_environment_is_closed`,
  `lmcache::the_server_env_is_exactly_its_names_with_telemetry_off`, and
  `vllm_frozen::a_recorded_vllm_plan_decodes_and_renders_with_precise_utilization`)
  failed on pre-existing rename drift from PR #486 (left untouched to keep this
  change scoped).

Live qualification (2026-12-20, RTX 4090 Laptop GPU CUDA `sm_89`, standalone Keystone `0c82a531`, native TensorFold `1.4.7`, `mlx-community/Qwen3.5-0.8B-4bit` at `da28692b5f13`):
- With prompt cache enabled (`--prompt-cache-gib=4`), native TensorFold advertised `capabilities.cache_salt: true` on `GET /v1/models` and Keystone recorded `launch_cache_salt.supported = 1`. Through Keystone's router (`/v1/chat/completions`, `prompt_tokens = 6680/6710`), repeating a multi-turn prompt with the same `cache_salt` (`tenant-alpha`) reused cached prefix state (`cached_tokens = 4096`), switching to another salt (`tenant-beta`) or omitting `cache_salt` prevented reuse (`cached_tokens = 0`), and returning to `tenant-alpha` hit again (`cached_tokens = 4096`).
- With prompt cache disabled (`--prompt-cache-gib=0`), native TensorFold advertised `capabilities.cache_salt: false` and Keystone recorded `launch_cache_salt.supported = 0`. Keystone rejected a salted chat request with HTTP `400 cache_salt_unsupported` before forwarding it, while serving an unsalted request (`HTTP 200`).

First shipped in patch release `0.5.2` (see [0.5.2 release notes](../operations/release-notes-0.5.2.md)).

# Release note: Requests

- **Native TensorFold can now isolate prompt caches by `cache_salt` (first
  shipped in `0.5.2`).** Keystone accepts salted chat requests when the served
  model advertises support at launch. TensorFold 0.6 and native launches
  without verified support still reject these requests with
  `400 cache_salt_unsupported`.
