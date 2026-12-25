# Status: Opt-in router-level conversation recall (ADR 0058) — 2026-12-24 (branch `feat/conversation-recall-adr0058`)

Added ADR 0058 (`docs/design/adr/0058-conversation-recall.md`) and implemented opt-in,
engine-agnostic conversation recall (retrieval-augmented prompt trimming) in the
router for interactive `api: chat` deployments:

- **Configuration (`keystone-config`):** Added closed `recall:` block (`mode: off | prompt`,
  `budget_tokens`, `keep_recent_turns`, `top_k`, `store: memory | files`, `ttl`, `max_bytes`),
  off by default and omitted from serialized `EffectiveDeployment` when off so existing frozen
  snapshots remain byte-identical. Refuses non-chat APIs, `budget_tokens > context_length`, and
  `recall.mode: prompt` (both `memory` and `files`) under `retention: zero`
  (`retention_zero:recall`). Restores `recall` in `decode_effective_snapshot` for exact-equality
  frozen revision verification.
- **Byte-preserving splice (`keystone-adapters`):** Added `InferenceRequest::with_member_replaced`
  to replace only top-level `messages` in place while keeping every other member byte-identical.
- **Scoped recall store and BM25 retrieval (`keystone-router::recall`):** Added deterministic
  pure-Rust BM25 with identifier-preserving tokenization and mild recency tie-breaking, strict
  authenticated scoping over `(deployment_id, revision, owner_key_id, X-Keystone-Conversation /
  cache_salt)` with purely stateless per-request recall when no explicit tag or key is present,
  per-deployment `max_bytes` O(log N) LRU quotas with bounded chunks/scopes, non-blocking
  `spawn_blocking` execution with disk I/O outside the mutex, strict-alternation message splicing
  with delimiter-spoofing neutralization, tool-call pair boundary preservation, multimodal image
  exclusion, private `0700`/`0600` file staging under `<state_dir>/recall/` with startup orphan/
  corrupt/expired cleanup, supervised 60s TTL sweeping, immediate purge on key revocation and
  deployment stop/deletion, fail-open error handling, content-free counters exported on
  `GET /management/v1/metrics/load`, and `X-Keystone-Recall: applied` across streaming and
  non-streaming `/v1/chat/completions`.
- **Retention docs:** Documented opt-in conversation recall and its `retention: zero` refusal in
  `../operations/data-retention.md`.
- **Tests:** `scripts/ci-local.sh` passed all 9 steps; `scripts/ci-local.sh --deep --only core`
  passed; unit tests across `keystone-config`, `keystone-adapters`, and `keystone-router::recall`
  plus HTTP Fake-engine integration tests in `crates/keystone-router/tests/recall.rs` pass.
- **Live GB10 verification (2026-12-24):** Measured live through Keystone 0.6.0 standalone on 1×
  NVIDIA DGX Spark GB10 with `Qwen4-35B-A3B` EXLR8 (`4×16k` Full-KV custom engine,
  `recall.mode: prompt`, `budget_tokens: 12000`): `6/6` core `verify_chat_contract.py` pass
  (`99.5%` prefix cache), `24/24` (`100%`) multi-needle interior NIAH across `22.8k–250.8k` real
  input tokens (`736–870 ms` flat TTFT), `24/24` (`100%`) multi-turn variable tracking with
  supersession across `21.1k–235.0k` tokens (`0` stale ports, `359–405 ms` flat TTFT), and `4/4`
  own-code recall with `0` leaks in `C4` concurrent mixed-session isolation (`X-Keystone-Recall:
  applied` on all 4 sessions). Full GSM8K/Tools short-context parity and `store: files` restart
  qualification remain before promoting beyond experimental.

# Release note: Requests

- **Opt-in conversation recall (`recall.mode: prompt`, ADR 0058).** Interactive chat deployments
  can now opt in to router-level retrieval-augmented prompt trimming to keep long conversations
  within a bounded `budget_tokens` window across any engine. Off by default; runs statelessly
  per request unless an authenticated caller supplies `X-Keystone-Conversation` or `cache_salt`;
  purges on key revocation and deployment stop/delete; refused under `retention: zero`.
