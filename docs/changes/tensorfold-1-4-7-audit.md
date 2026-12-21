# Status: Native TensorFold 1.4.7 source audit and option/environment policy update — 2026-12-21 (branch `feat/tensorfold-1.4.7-audit`)

Audited upstream [TensorFold v1.4.7](https://github.com/ashhart/TensorFold/tree/v1.4.7)
(`beb7f1f4e40e79d7f48c9b83ca36cf10a0d9a082`) against `v1.3.7` across
`zig/src/server/cli.zig`, its twelve flag sub-tables, `main.zig`, `serve.zig`,
`routes.zig`, `status_routes.zig`, `video_jobs.zig`,
`docs/environment-names.md`, `docs/environment-names/runtime-a.md`,
`docs/environment-names/runtime-b.md`, and `docs/api.md`, and recorded the
policy update as
[ADR 0039 Amendment A4](../design/adr/0039-tensorfold-1.md#amendment-a4-2026-12-21-native-147-compatibility-audit-not-certification).

What changed:
- Added 15 new `1.4.7` ownership, lifecycle, auth, topology, and mutable
  control-route flags to `RESERVED_FLAGS` in
  `crates/keystone-config/src/tensorfold_native.rs`: `--allow-switch`,
  `--require-api-key`, `--confidential-keep-seconds`, `--stall-exit`,
  `--stall-seconds`, `--auto-fit`, `--check-request`, `--rank-secret`,
  `--prefill-from`, `--mcdma-link`, `--mcdma-produce`, `--myelin`,
  `--myelin-cache-dir`, `--myelin-day0`, and `--myelin-no-cache`.
- Added 7 new disk-writing / conversation-persistence flags to
  `ENGINE_DISK_OPTIONS` (refused `retention_zero:engine_disk` under
  `retention: zero`): `--workspace`, `--workspace-state`, `--handover`,
  `--media-jobs-dir`, `--record-lens`, `--spill-max-age`, and `--slide-forget`
  (`--learn-reclaim-others` and Linux `--fsr-route-trace` were already covered).
- Added 51 release-scoped variables (49 new across `docs/environment-names.md`,
  `runtime-a.md`, and `runtime-b.md`, plus `TF_CUDA_CARVEOUT` and
  `TF_CUDA_CARVEOUT_MIB` from `1.3.7`) to `REFUSED_ENV`, covering content
  logging, disk traces/caches, external loaders, CLI-flag twins, model
  switching, idle overrides, GPU carveout, and peer/TP groups.
- Added `NativeRelease::V1_4_7` and `FLAGS_1_4_7` to
  `crates/keystone-testkit/src/tensorfold_native.rs`, added `1.4.7` parse and
  adapter tests (`release_147_ordinary_options_render_and_parse`,
  `release_147_readiness_models_and_metrics_follow_native_contract`), and
  extended the `keystone-config` zero-retention test (the existing table-driven
  `RESERVED_FLAGS` and `REFUSED_ENV` loops cover every newly added entry).
- Updated [Engine flags](../guide/engine-flags.md#tensorfold-native-100-and-115)
  with the `1.4.7` reserved, zero-retention, ordinary, and closed-environment
  rules.

Verification (CPU and Fake-engine tests only; not live qualification):
- `scripts/ci-local.sh` passed all 9 CI steps (`fmt`, `name`, `clippy`, `unit`,
  `runtime`, `shellcheck`, `installer`, `changes`, `web`).
- Passed targeted suites: `keystone-config` `tensorfold_native` unit tests (7
  passed; full lib 241 passed), `keystone-testkit` `tensorfold_native` unit
  tests (full lib 23 passed), `keystone-adapters --test tensorfold_native` (16
  passed, including `release_147_ordinary_options_render_and_parse`), and
  `keystone-adapters --test tensorfold_native_adapter` (10 passed, including
  `release_147_readiness_models_and_metrics_follow_native_contract`).
- Ran `scripts/ci-local.sh --only core` and `--only workspace` (5,329 passed
  across both deep suites, including all `keystone-controller`,
  `keystone-store`, `keystone-management`, `keystone-router`, `harness`, and
  TensorFold suites). Pre-existing unrelated failures on `origin/main`
  (`9506b9da`) remain untouched to keep this change scoped: 2 in `core`
  (`lmcache::the_server_env_is_exactly_its_names_with_telemetry_off` and
  `vllm_frozen::a_recorded_vllm_plan_decodes_and_renders_with_precise_utilization`)
  and pre-existing integration failures in `keystone-config` (8 tests across 7
  files), `keystone-protocol` (`protocol_v2`, 4 tests), and `keystone-cli`
  (`engine_exit`, `errors`, `harness_setup`, `management_remote`,
  `role_config_env`, `role_shutdown`).
- CPU and Fake-engine tests are not live qualification. This audit updates
  source-backed compatibility tables only; live TF1–TF14 qualification on the
  compiled `1.4.7` release archives remains required before `1.4.7` joins the
  certified set.

# Release note: Engines

- **Updated native TensorFold policy tables for 1.4.7.** Keystone now reserves
  1.4.7's model-switching (`--allow-switch`), auto-fit, stall-exit, check-mode,
  peer/remote-prefill, and Myelin control flags; refuses 1.4.7's new
  disk-writing flags (`--workspace`, `--workspace-state`, `--handover`,
  `--media-jobs-dir`, `--record-lens`, `--spill-max-age`, `--slide-forget`)
  under `retention: zero`; and blocks 51 content-logging, disk-trace/cache,
  external-loader, carveout, idle, and peer/TP environment variables in the
  closed launch environment.
