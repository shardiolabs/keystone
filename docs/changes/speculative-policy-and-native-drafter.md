# Status: Speculative config allowlist expansion and TensorFold native drafter support — 2026-12-22 (branch `feat/speculative-policy`)

Two policy gaps for speculative decoding recipes are closed:

1. **vLLM `--speculative-config` scalar keys (ADR 0014 §8, ADR 0018).** Added
   `disable_by_batch_size`, `suffix_decoding_max_tree_depth`,
   `suffix_decoding_corpus_tokens`, `suffix_decoding_min_token_prob`, and
   `suffix_decoding_max_cached_requests` to `SPECULATIVE_CONFIG_KEYS` in
   `crates/keystone-config/src/engine_policy.rs`, `SPECULATIVE_KEYS` in
   `runtime/extra_args_policy.py`, and [the engine flag table](../guide/engine-flags.md).
   All five are scalar batch-threshold or suffix-tree tunables; `model` remains
   the only path key and unknown/nested keys remain refused.
2. **TensorFold native `--drafter` and `model.draft` (ADR 0008, ADR 0039 §6 amended).**
   Unblocked external drafters on TensorFold native (`1.4.7+` / PR `#10942`):
   - `model.draft` now resolves and renders `--drafter <dir>` on native profiles,
     sharing the same draft-weight sizing and `--drafter`/`--no-drafts`/`speculation: off`
     conflict checks as Python TensorFold.
   - Explicit `--drafter <dir>` in native `extra_args` is now class `approval`
     (requiring `approved_options: ["--drafter"]` and a path inside `approved_paths`,
     plus launch-time symlink containment in `tensorfold::plan_from_effective`).
   - Native launches without `model.draft` or `--drafter` continue to omit
     `--drafter` completely, keeping 1.0/1.1.5 compatibility intact.

Tests (CPU-only; CPU and Fake-engine tests are not qualification):

- `crates/keystone-config/tests/engine_config.rs` (`speculative_config_is_admitted_key_by_key`)
- `runtime/tests/test_extra_args_policy.py` (`test_speculative_config_is_checked_key_by_key`)
- `crates/keystone-config/src/tensorfold_native.rs` (`a_drafter_requires_approval_and_approved_path_and_no_drafts_is_ordinary`)
- `crates/keystone-config/tests/tensorfold_native.rs` (`native_drafter_requires_approval_and_admits_declared_draft`)
- `crates/keystone-adapters/tests/tensorfold_native.rs` (`never_a_default_drafter_a_kv_dtype_or_idle_unload`)
- `crates/keystone-adapters/tests/draft_model.rs` (`tensorfold_native_renders_declared_drafter_and_omits_when_absent`)
- `crates/keystone-config/tests/engine_flag_table.rs` (doc/code parity)

Live check still needed:

- Run a live vLLM 0.35/0.36 deployment using `disable_by_batch_size` and
  `method: "suffix"` with `suffix_decoding_*` keys through Keystone's protected
  entry to confirm launch-time approval and runtime behavior.
- Run a live TensorFold native `1.4.7+` deployment with `model.draft` to qualify
  external drafter loading on GPU.

# Release note: Speculative decoding

- **vLLM batch-threshold and suffix-decoding tunables.** `--speculative-config`
  now admits `disable_by_batch_size`, `suffix_decoding_max_tree_depth`,
  `suffix_decoding_corpus_tokens`, `suffix_decoding_min_token_prob`, and
  `suffix_decoding_max_cached_requests` in both deploy-time and launch-time
  validation.
- **TensorFold native external drafters.** Deployments on TensorFold native can
  now declare `model.draft` (rendered as `--drafter <dir>`) or pass an approved
  `--drafter <dir>` path inside `security.approved_paths`. Launches without a
  drafter still omit `--drafter` to stay compatible with 1.0/1.1.5 builds.
