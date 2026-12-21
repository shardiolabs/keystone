# Status: Pre-launch draft tokenizer mismatch refusal (`draft_incompatible:tokenizer`) — 2026-12-21 (branch `feat/draft-tokenizer-mismatch`)

Added an offline, fail-closed negative compatibility check before launch for
`draft-model` speculative pairs across `llama.cpp`, `vLLM`, and `SGLang`
([ADR 0029](../design/adr/0029-llamacpp-engine.md) §8,
[ADR 0042](../design/adr/0042-drafter-catalog.md),
[ADR 0017](../design/adr/0017-version-skew-and-capability-gating.md)).

What changed:
- Extended `crates/keystone-config/src/gguf.rs` to keep bounded
  `tokenizer.ggml.model` strings (at most 256 bytes) and record the count of
  `tokenizer.ggml.tokens` string arrays without allocating vocabulary strings,
  exposing `GgufHeader::tokenizer_facts()` (`model`, `vocab_size`,
  `bos_token_id`, `eos_token_id`) and `GgufTokenizerFacts::mismatches`.
- Added `DRAFT_TOKENIZER_MISMATCH = "draft_incompatible:tokenizer"` and
  `check_draft_tokenizer_compatibility` in
  `crates/keystone-config/src/local_source.rs` (invoked by `check_effective`
  on both embedded and remote hosts before engine launch):
  - **llama.cpp:** compares target and draft GGUF `tokenizer_facts` (using
    Keystone's confined GGUF pickers) only when `--spec-type` is absent or a
    `draft`/`draft-model`/`draft-max` method and the draft GGUF architecture is
    not a specialized feature-tap drafter (`dflash`, `eagle`, `eagle3`).
  - **vLLM & SGLang:** compares `config.json` `vocab_size` (top-level or
    `text_config.vocab_size`) only for vLLM `draft_model` (or omitted method)
    and SGLang `STANDALONE`, skipping EAGLE/MTP/NEXTN/DFlash/n-gram methods.
  - Strictly a negative check: unreadable files or missing fields remain
    unknown and allowed, never inferring training lineage or claiming
    compatibility.
- Added protocol capability `DRAFT_INCOMPATIBLE` (`draft_incompatible`) in
  `crates/keystone-protocol/src/capabilities.rs` and added
  `draft_incompatible:tokenizer` to `POLICY_REFUSALS`, `keystone-domain`
  operator diagnostics, `keystone-agent` version-skew fallback, and CLI hint
  rendering.

Verification (CPU and Fake-engine tests only; not live qualification):
- `scripts/ci-local.sh` passed all 9 steps (`fmt`, `name`, `clippy`, `unit`,
  `runtime`, `shellcheck`, `installer`, `changes`, `web`).
- Targeted suites passed: `keystone-config` (`local_source`, `gguf`),
  `keystone-protocol` (`--test version_skew`), `keystone-domain` (`diagnostics`),
  and `keystone-cli` (`an_incomplete_source_refusal_is_named_with_its_hint`).
- CPU and Fake-engine tests are not live qualification; one mismatched pair
  refused before launch and one compatible pair unchanged on a live llama.cpp
  host remain owed for live verification.

# Release note: Models

- **Draft-model launches now refuse proven tokenizer or vocabulary mismatches
  before starting the engine.** Keystone checks target and draft GGUF tokenizer
  headers (`llama.cpp`) and `config.json` `vocab_size` (`vLLM` `draft_model`,
  `SGLang` `STANDALONE`) offline before launch and fails closed with
  `draft_incompatible:tokenizer` when both declare conflicting values. Absent
  metadata and specialized drafter methods (EAGLE, MTP, DFlash, n-gram) remain
  unaffected.
