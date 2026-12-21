# Status: Pre-launch draft tokenizer and vocabulary mismatch refusal (`draft_incompatible:tokenizer`) — 2026-12-21 (branch `feat/draft-tokenizer-mismatch`)

Owner direction (2026-12-21): add an offline,
fail-closed negative compatibility check before launch for `draft-model`
speculative pairs, gated by a version-skew server capability
([SPEC](../SPEC.md#133-local-authority-and-security) §13.3, T67;
[ADR 0017](../design/adr/0017-version-skew-and-capability-gating.md);
[ADR 0029](../design/adr/0029-llamacpp-engine.md) §8;
[ADR 0042](../design/adr/0042-drafter-catalog.md)).

What changed:
- Extended `crates/keystone-config/src/gguf.rs` to keep bounded
  `tokenizer.ggml.model` strings (at most 256 bytes), read
  `tokenizer.ggml.add_bos_token` / `add_eos_token`, and record the count of
  `tokenizer.ggml.tokens` string arrays without allocating vocabulary strings.
  Added `LlamaVocabType` (`llama_vocab_type`) and
  `GgufHeader::tokenizer_facts()` / `GgufTokenizerFacts::mismatches`,
  mirroring pinned llama.cpp v1.1.0 (`17152752`, `common/speculative.cpp:32,
  108-167` and `src/llama-vocab.cpp:2293-2447, 3003-3022`): refuses only
  differing mapped `llama_vocab_type`, token-count differences over
  `SPEC_VOCAB_MAX_SIZE_DIFFERENCE` (128), or differing BOS/EOS IDs when both
  headers explicitly set the corresponding `add_bos_token`/`add_eos_token`
  flag to true.
- Added `DRAFT_TOKENIZER_MISMATCH = "draft_incompatible:tokenizer"` and
  `check_draft_tokenizer_compatibility` in
  `crates/keystone-config/src/local_source.rs` (invoked by `check_effective`
  on both embedded and remote hosts before engine launch):
  - **llama.cpp (pinned v1.1.0 `17152752`):** runs only when `--spec-type`
    explicitly enables `draft-simple` (splitting comma-separated lists across
    repeated flags and honoring `"none"` per-flag resets per
    `common/arg.cpp:4345-4352` and `common/speculative.cpp:285, 2955-2965,
    3366`), comparing target and draft GGUF `tokenizer_facts` via Keystone's
    confined GGUF pickers.
  - **vLLM (pinned `v0.35.0`):** runs only when `--speculative-config` is a
    JSON object explicitly declaring `"method": "draft_model"`
    (`vllm/config/speculative.py:2063-2078`,
    `vllm/v1/worker/gpu/spec_decode/standalone_ar/config.py:11, 15`), comparing
    `config.json` `vocab_size` (preferring `text_config.vocab_size` on
    multimodal targets per `vllm/config/model.py:1875`, honoring local
    `--hf-config-path` overrides, and skipping when `--hf-overrides` is set).
  - **SGLang:** intentionally omitted until pinned upstream source confirms an
    unconditional `vocab_size` rejection for `STANDALONE`.
  - Strictly a negative check: unreadable files, missing metadata, omitted
    method selectors, and specialized drafter methods (EAGLE, MTP, DFlash,
    DSpark, LiLiCorr, n-gram) stay allowed and never imply compatibility.
- Added protocol capability `DRAFT_INCOMPATIBLE` (`draft_incompatible`) in
  `crates/keystone-protocol/src/capabilities.rs` and wired
  `draft_incompatible:tokenizer` into `POLICY_REFUSALS`, `keystone-domain`
  operator diagnostics, `keystone-agent` version-skew fallback, CLI hint
  rendering, SPEC §13.3/§20 (T67)/§21, ADR 0017, ADR 0029 §8, and operator
  guides (`docs/guide/errors.md`, `docs/operations/configuration.md`,
  `docs/guide/engines.md`).

Verification (CPU and Fake-engine tests only; not live qualification):
- `scripts/ci-local.sh` passed all 9 steps (`fmt`, `name`, `clippy`, `unit`,
  `runtime`, `shellcheck`, `installer`, `changes`, `web`).
- Targeted suites passed: `keystone-config` (`gguf`, `local_source`),
  `keystone-protocol` (`--test version_skew`), `keystone-domain` (`diagnostics`),
  `keystone-agent` (`a_mismatched_draft_model_is_refused_by_name_with_capability_gating`),
  `keystone-controller` (`the_embedded_gate_refuses_a_mismatched_draft_model_by_name`),
  and `keystone-cli` (`an_incomplete_source_refusal_is_named_with_its_hint`,
  `site_errors_page`, `wording_gate`).
- Deep suites (`scripts/ci-local.sh --only core` and `--only workspace`):
  5,584 passed with no new failures against `origin/main` (`0ae83f44`); all 42
  failures are pre-existing on `origin/main` or from local umask (`lmcache`
  env order, `vllm_frozen`, 8 `keystone-config` integration golden fingerprint
  tests, 4 `keystone-protocol` `protocol_v2` probe tests, and `keystone-cli`
  temp-dir mode 775 checks).
- CPU and Fake-engine tests are not live qualification; live verification on
  both `llama.cpp` (`--spec-type draft-simple`) and `vLLM`
  (`method: "draft_model"`) — one mismatched pair refused before launch and
  one compatible pair unchanged on each engine — remains owed.

# Release note: Models

- **Draft-model launches now refuse proven tokenizer or vocabulary-size
  mismatches before starting the engine.** Keystone checks target and draft
  GGUF tokenizer headers for `llama.cpp` (`--spec-type draft-simple`) and
  `config.json` `vocab_size` for `vLLM` (`--speculative-config` with explicit
  `"method": "draft_model"`) offline before launch and fails closed with
  `draft_incompatible:tokenizer` when both declare incompatible values. Absent
  metadata, omitted method selectors, and specialized drafter methods (EAGLE,
  MTP, DFlash, DSpark, LiLiCorr, n-gram) remain unaffected.
