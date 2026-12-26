# Status: Tighten TensorFold 1.4.10 directory flags and harden LMCache salt inspection — 2026-12-25 (branch `fix/engine-compat-hardening`)

Follow-up hardening to PR #532:

- **TensorFold native `--dsv41-assets` and `--dsv41-engram-dir` (`crates/keystone-config/src/tensorfold_native.rs`, `crates/keystone-adapters/src/tensorfold/frozen.rs`, `docs/design/adr/0039-tensorfold-1.md`, `docs/guide/engine-flags.md`):**
  Per owner decision (2026-12-25), tightened both 1.4.10 external directory
  options from ordinary `extra_args` to explicit `security.approved_options`
  approval, lexical `security.approved_paths` containment at resolution, and
  canonical symlink containment at launch (`tensorfold::plan_from_effective`),
  matching `--drafter`.
- **LMCache `cache_salt` source inspection (`crates/keystone-agent/src/lmcache_install.rs`, `tests/lmcache_install.rs`):**
  Hardened `object_key_identity_source`, `identity_for_chunks_preserves_salt`,
  `copies_salt_via_for_chunks`, and `call_has_argument_value` to fail closed on
  import-alias and top-level assignment shadowing of `ObjectKeyIdentity`, local
  `cache_salt` rebinding or `replace(...)`/`ObjectKeyIdentity(...)`
  reconstruction inside `for_chunks` and `api.py`, and comment-only legacy
  `ObjectKey(cache_salt=...)` lines. Added mutation tests covering partial
  `cls(...)`, local rebinding, `replace(...)` pre-rebinding, alias/assignment
  shadowing, and legacy comment bypass across vLLM and SGLang.

CPU and Fake-engine tests are not qualification; live GPU qualification of the
December 2026 engine releases and real-wheel LMCache `0.6.0rc2` / TensorFold
`1.4.10` checks remains needed.

# Release note: Engines

- **TensorFold native `--dsv41-assets` and `--dsv41-engram-dir` path approval.** Both 1.4.10 external directory options now require explicit `security.approved_options` approval, `security.approved_paths` containment, and launch-time symlink verification, matching `--drafter`.
