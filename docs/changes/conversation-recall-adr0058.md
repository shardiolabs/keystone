# Status: Opt-in router-level conversation recall (ADR 0058) — 2026-12-24 (branch `feat/conversation-recall-adr0058`)

Added ADR 0058 (`docs/design/adr/0058-conversation-recall.md`) and implemented opt-in,
engine-agnostic conversation recall (retrieval-augmented prompt trimming) in the
router for `api: chat` deployments:

- **Configuration (`keystone-config`):** Added closed `recall:` block (`mode: off | prompt`,
  `budget_tokens`, `keep_recent_turns`, `top_k`, `store: memory | files`, `ttl`, `max_bytes`),
  off by default and omitted from serialized `EffectiveDeployment` when off so existing frozen
  snapshots remain byte-identical. Refuses non-chat APIs, `budget_tokens > context_length`, and
  `store: files` under `retention: zero`. Restores `recall` in `decode_effective_snapshot` for
  exact-equality frozen revision verification.
- **Byte-preserving splice (`keystone-adapters`):** Added `InferenceRequest::with_member_replaced`
  to replace only top-level `messages` in place while keeping every other member byte-identical.
- **Scoped recall store and BM25 retrieval (`keystone-router::recall`):** Added deterministic
  pure-Rust BM25 with identifier-preserving tokenization and recency boost, SHA-256 scoping over
  `(deployment_id, revision, owner_key_id, X-Keystone-Conversation / cache_salt, chain_hash)`,
  tool-call pair boundary preservation, recent-window eviction indexing, multimodal image
  exclusion, private `0700`/`0600` file staging under `<state_dir>/recall/` with LRU quota and
  TTL expiry, fail-open error handling, content-free counters, and `X-Keystone-Recall: applied`
  response header across both streaming and non-streaming `/v1/chat/completions`.
- **Retention docs:** Documented opt-in `recall.store: files` in `../operations/data-retention.md`.
- **Tests:** `scripts/ci-local.sh` passed all 9 steps (`fmt`, `name`, `clippy`, `unit`, `runtime`,
  `shellcheck`, `installer`, `changes`, `web`); `scripts/ci-local.sh --deep --only core` passed;
  6 `keystone-config` recall unit tests (including snapshot round-trip), 1 `keystone-adapters`
  splice test, 9 `keystone-router::recall` unit tests, and 3 HTTP Fake-engine integration tests in
  `crates/keystone-router/tests/recall.rs` pass.
- **Live GB10 verification (2026-12-24):** Measured live through Keystone 0.6.0 standalone on 1×
  NVIDIA DGX Spark GB10 with `Qwen4-35B-A3B` EXLR8 (`k4-small`, `4×16k` Full-KV custom engine,
  `recall.mode: prompt`, `budget_tokens: 12000`): `6/6` core `verify_chat_contract.py` pass
  (`99.5%` prefix cache), `24/24` (`100%`) multi-needle interior NIAH across `22.8k–250.8k` real
  input tokens (`736–870 ms` flat TTFT), `24/24` (`100%`) multi-turn variable tracking with
  supersession across `21.1k–235.0k` tokens (`0` stale ports, `359–405 ms` flat TTFT), and `4/4`
  own-code recall with `0` leaks in `C4` concurrent mixed-session isolation (`X-Keystone-Recall:
  applied` on all 4 sessions). Full GSM8K/Tools short-context parity and `store: files` restart
  qualification remain before promoting beyond experimental.

# Release note: Requests

- **Opt-in conversation recall (`recall.mode: prompt`, ADR 0058).** Chat deployments can now
  opt in to router-level retrieval-augmented prompt trimming to keep long conversations within a
  bounded `budget_tokens` window across any engine. Off by default; scoped per deployment,
  revision, inference key, and conversation (`X-Keystone-Conversation` or `cache_salt`); refuses
  disk persistence (`store: files`) under `retention: zero`.
