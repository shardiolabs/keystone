# Status: Speculative config allowlist expansion and TensorFold native drafter support — 2026-12-22 (branch `feat/speculative-policy`)

Owner decision (2026-12-22; [ADR 0018 Amendment A10](../design/adr/0018-engine-registration.md#amendment-a10-vllm---speculative-config-batch-schedule-and-gpu-suffix-decoding-keys-owner-decision-2026-12-22), [ADR 0039 Amendment A5](../design/adr/0039-tensorfold-1.md#amendment-a5-2026-12-22-external-drafters-modeldraft-and---drafter-on-native-115-owner-decision)) closes two speculative-decoding policy gaps:

1. **vLLM `--speculative-config` allowlist & per-key type validation (ADR 0014 §8 Amendment A3, ADR 0018 Amendment A10).**
   - Verified against `vllm-project/vllm` tag `v0.35.0` (`4cc0dd4c`, `vllm/config/speculative.py:565-597`) and `main`: added the four active non-path keys `num_speculative_tokens_per_batch_size`, `suffix_decoding_max_tree_depth`, `suffix_decoding_max_cached_requests`, and `suffix_decoding_corpus_tokens` to `SPECULATIVE_CONFIG_KEYS` (`crates/keystone-config/src/engine_policy.rs`), `SPECULATIVE_KEYS` (`runtime/extra_args_policy.py`), and [the engine flag table](../guide/engine-flags.md).
   - Enforced strict per-key value validation in both Rust and Python gates (`num_speculative_tokens_per_batch_size` as non-empty list of 3 non-negative integer tuples; `suffix_decoding_max_tree_depth` as integer `>= 1`; `suffix_decoding_max_cached_requests` and `suffix_decoding_corpus_tokens` as integer `>= 0`), and aligned Python's `_check_speculative` with Rust by rejecting `null`, `NaN`, and `Infinity`.
   - Added a parity test in `crates/keystone-config/tests/engine_flag_table.rs` enforcing identical key sets across Rust, Python, and `docs/guide/engine-flags.md`.

2. **TensorFold native `--drafter` and `model.draft` with 1.1.5+ capability gate (ADR 0008, ADR 0039 Amendment A5, SPEC T41).**
   - `NativeRegistration` records optional `drafter_supported: Option<bool>` from `capabilities --json` `serve.flags` (`engine add` / `check_native_release`), falling back to `build_fingerprint >= 1.1.5` when absent (preserving existing snapshot fingerprints).
   - Native builds without `--drafter` (such as `1.0.0`, or `drafter_supported: Some(false)`) continue to refuse `model.draft` and `--drafter` at resolution and planning with `capability_missing`.
   - Native builds advertising `--drafter` (`1.1.5+`, verified in `ashhart/TensorFold` `v1.1.5` `zig/src/server/cli.zig:101,210,395` and `v1.4.7` `zig/src/server/cli.zig:120,451,514`) admit `model.draft` (materialized, weight-sized, rendered as `--drafter <dir>`, and granted read-only under `engine_isolation: files`) and approval-gated `--drafter <dir>` in `extra_args` (requiring `approved_options: ["--drafter"]`, lexical `approved_paths`, and launch-time symlink containment).
   - Native launches without `model.draft` or `--drafter` continue to omit `--drafter` completely, keeping `1.0.0` compatibility intact.
   - Updated authoritative docs (`docs/SPEC.md`, `docs/design/adr/0014-deployment-engine-configuration.md`, `docs/design/adr/0018-engine-registration.md`, `docs/design/adr/0023-tensorfold-engine.md`, `docs/design/adr/0039-tensorfold-1.md`, `docs/design/adr/0042-drafter-catalog.md`, `docs/guide/engine-flags.md`, `docs/guide/engines.md`, `docs/guide/errors.md`, `docs/operations/configuration.md`).

Tests (failing before the change, passing after; CPU and Fake-engine tests are not qualification):

- `crates/keystone-config/tests/engine_config.rs` (`speculative_config_is_admitted_key_by_key` — positive + negative per-key type validation for the four new keys)
- `crates/keystone-config/tests/engine_flag_table.rs` (`speculative_config_keys_match_python_and_docs`)
- `runtime/tests/test_extra_args_policy.py` (`test_speculative_config_is_checked_key_by_key` — positive + negative type/NaN/None checks)
- `crates/keystone-config/src/tensorfold_native.rs` (`a_drafter_requires_approval_and_approved_path_and_no_drafts_is_ordinary`, `supports_drafter_prefers_registration_then_version`)
- `crates/keystone-config/tests/tensorfold_native.rs` (`native_drafter_requires_approval_and_admits_declared_draft`, 1.0.0 refusal + 1.1.5+ acceptance, `drafter_location` sizing, `=value`, duplicates, `speculation: off`)
- `crates/keystone-adapters/tests/tensorfold_native.rs` (`never_a_default_drafter_a_kv_dtype_or_idle_unload`, symlink escape, Fake-engine `parse_serve` on `V1_0_0` vs `V1_1_5`)
- `crates/keystone-adapters/tests/draft_model.rs` (`tensorfold_native_renders_declared_drafter_and_omits_when_absent`, Landlock read-only rule)
- `crates/keystone-agent/tests/engines.rs` (`check_native_release` records `drafter_supported`)
- Full `scripts/ci-local.sh --deep` suite.

Live checks still needed:

- Run a live vLLM 0.35/0.36 deployment using `num_speculative_tokens_per_batch_size` and `method: "suffix"` with `suffix_decoding_*` keys through Keystone's protected entry.
- Run ADR 0039 live rows `TF15` (native 1.1.5+ with `model.draft` and `engine_isolation: files`) and `TF16` (native 1.0.0 refusal).

# Release note: Speculative decoding

- **vLLM batch-schedule and GPU suffix-decoding tunables.** `--speculative-config`
  now admits `num_speculative_tokens_per_batch_size`,
  `suffix_decoding_max_tree_depth`, `suffix_decoding_max_cached_requests`, and
  `suffix_decoding_corpus_tokens` with strict per-key type checks in both
  deploy-time and launch-time validation.
- **TensorFold native external drafters (1.1.5+).** Native builds advertising
  `--drafter` (1.1.5+) now admit `model.draft` (rendered as `--drafter <dir>`,
  sized with weights, and confined read-only under `engine_isolation: files`)
  and approval-gated `--drafter <dir>` inside `security.approved_paths`. Native
  1.0.0 continues to refuse drafters with `capability_missing`, and launches
  without a drafter still omit `--drafter`.
