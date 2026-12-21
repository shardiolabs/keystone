# Status: Native TensorFold 1.4.7 source audit and option/environment policy update — 2026-12-21 (branch `feat/tensorfold-1.4.7-audit`)

Audited upstream [TensorFold v1.4.7](https://github.com/ashhart/TensorFold/tree/v1.4.7)
(`beb7f1f4e40e79d7f48c9b83ca36cf10a0d9a082`) against `v1.3.7` across
`zig/src/server/cli.zig`, its twelve flag sub-tables, `main.zig`, `serve.zig`,
`routes.zig`, `status_routes.zig`, `video_jobs.zig`, `docs/environment-names.md`,
and `docs/api.md`, and recorded the policy update as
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
- Added 21 new release-scoped `logs-content`, external-loader (`loads`),
  switch-drain, GPU-carveout, and peer-group environment variables to
  `REFUSED_ENV`.
- Added `NativeRelease::V1_4_7` and `FLAGS_1_4_7` to
  `crates/keystone-testkit/src/tensorfold_native.rs` and added `1.4.7`
  ordinary-flag, reserved-flag, zero-retention, and closed-environment unit
  and adapter tests in `keystone-config` and `keystone-adapters`.

Verification (CPU and Fake-engine tests only; not live qualification):
- `scripts/ci-local.sh` passed all 9 CI steps (`fmt`, `name`, `clippy`, `unit`,
  `runtime`, `shellcheck`, `installer`, `changes`, `web`).
- Passed targeted suites: `keystone-config` unit tests (241 passed, including
  `tensorfold_native::tests::*`), `keystone-testkit` unit tests (23 passed),
  and `keystone-adapters` (`--test tensorfold_native`: 16 passed including
  `release_147_ordinary_options_render_and_parse`; `--test
  tensorfold_native_adapter`: 9 passed).
- Note: 7 unrelated `keystone-config` integration tests (`decisions`,
  `disk_tables`, `draft_model`, `effective`, `effective_snapshot`,
  `extractions`, `group_member_weights`) fail on pre-existing
  `recipe_fingerprint` golden drift from PR #486 (`keystone default` rename),
  left untouched to keep this change scoped.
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
  under `retention: zero`; and blocks 21 new content-logging, external-loader,
  carveout, and peer environment variables in the closed launch environment.
