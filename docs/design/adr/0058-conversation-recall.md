# ADR 0058 — Opt-in conversation recall for long chat histories

**Status:** Proposed (2026-12-24).
**Amends:** `docs/operations/data-retention.md` (adds opt-in router conversation recall and its `retention: zero` refusal).
**Related:** [ADR 0014](0014-deployment-engine-configuration.md), [ADR 0033](0033-lmcache.md), [ADR 0050](0050-named-inference-keys.md), [ADR 0053](0053-video-generation.md), [ADR 0057](0057-batch-inference.md).

## Context

Long multi-turn chat sessions routinely exceed an inference deployment's configured `context_length` or saturate unified/GPU KV cache memory. While some specialized engines experiment with lossy KV-cache compaction inside the engine process, Keystone sits outside the engine boundary and serves multiple engines (vLLM, SGLang, llama.cpp, TensorFold, and custom engines) over HTTP.

A router-level, engine-agnostic **conversation recall** layer lets opted-in chat deployments accept conversations longer than a bounded engine prompt budget by indexing older turns, retrieving relevant excerpts for the current user turn, and splicing a bounded `messages` array before forwarding.

**Terminology.** This feature is **retrieval-augmented prompt trimming** ("conversation recall"). It does not compress an engine's internal KV cache for a single prompt beyond what prompt trimming removes, and documentation, metrics, and headers must describe it honestly as recall rather than KV compression.

## Decision

### 1. Opt-in deployment configuration (`recall`)

A closed `recall` mapping is added to deployment documents, **off by default**:

```yaml
recall:
  mode: off | prompt          # default: off
  budget_tokens: 16384        # target prompt budget sent to the engine; default: 16384
  keep_recent_turns: 6        # recent turns kept verbatim before the last user message (default: 6)
  top_k: 8                    # max retrieved chunks injected into the recall block (default: 8)
  store: memory | files       # default: memory; both refused under retention: zero
  ttl: 24h                    # record time-to-live (default: 24h, max: 7d)
  max_bytes: 2GiB             # store byte bound per deployment (default: 2GiB)
```

Validation rules:
- Unknown keys inside `recall` are refused (closed schema).
- When `recall` is omitted or `mode: off`, serialized `EffectiveDeployment` omits `recall` entirely so existing frozen snapshots and digests remain unchanged.
- `recall.mode: prompt` is refused on non-chat APIs (`decisions`, `extractions`, `embeddings`, `videos`).
- `budget_tokens` must be at least `512` and, when `engine_config.context_length` is declared, must be `<= context_length`.
- `recall.mode: prompt` (both `store: memory` and `store: files`) is refused when the deployment or host sets `retention: zero` (`retention_zero:recall`), matching LMCache's zero-retention rule.

### 2. Tenant isolation and scoping

Cross-request recall storage is **only** used when **both** conditions hold:
1. the caller authenticated with an inference key (`owner_key_id` is present; ADR 0050), **and**
2. the caller supplied an explicit `X-Keystone-Conversation` request header.

In that case, records are isolated by a length-prefixed SHA-256 scope key over `(deployment_id, revision, owner_key_id, conversation_tag)`. Records are **never** shared across different inference keys, different `X-Keystone-Conversation` values, or different deployments/revisions.

`cache_salt` is intentionally **not** used for persistent recall storage because multi-user applications frequently share a `cache_salt` per tenant or application rather than per conversation. When `X-Keystone-Conversation` is absent, or when the caller is unauthenticated (keyless listener or Playground), Keystone runs **purely stateless per-request recall** over only the chunks derived from the current request's own `messages`, without reading from or writing to the cross-request store. Two users sharing one inference key (and even the same `cache_salt`) without explicit `X-Keystone-Conversation` headers can never see each other's turns.

Revoking an inference key purges all scoped recall records belonging to that key; administratively stopping or deleting a deployment purges all scoped recall records belonging to that deployment.

### 3. Retrieval and byte-preserving request rewrite

In interactive `/v1/chat/completions` requests (both streaming and non-streaming; `/v1/batches` items are outside scope in this revision), after request validation and admission:

1. If `recall.mode` is `off`, `X-Keystone-Conversation` is ignored and the request is forwarded untouched. If `recall.mode: prompt` is active and the estimated prompt tokens fit within `budget_tokens`, Keystone forwards the original `InferenceRequest` unchanged (byte-for-byte identical).
2. Otherwise, Keystone runs recall off the Tokio worker threads (`spawn_blocking`) and partitions `messages`:
   - **Pinned messages:** leading `system` / `developer` messages (preserved verbatim in order).
   - **Recent turns:** up to `keep_recent_turns` messages before the final `user` message, shrunk as needed before considering any truncation of the final `user` message. Partitioning never splits an `assistant` message carrying `tool_calls` from its immediately following `role: "tool"` (or legacy `role: "function"`) result messages.
   - **Fixed overflow:** if pinned messages, trailing assistant/tool messages after the final `user` message, and `tools` definitions alone exceed `budget_tokens`, Keystone leaves the request unchanged rather than truncating the user turn or falsely claiming recall succeeded.
   - **Older turns:** everything between pinned and kept recent messages (plus the overflow prefix of an oversized final plain-string `user` message if it alone exceeds the remaining budget). Text content is chunked and indexed; multimodal non-text parts (`image_url`, base64 data) and older `tool_calls` arguments are not indexed.
   - **Query:** the text of the final `user` message.
3. Keystone retrieves up to `top_k` chunks using deterministic pure-Rust BM25 scoring with identifier-preserving tokenization (`-`, `_`, `.`, `:`, `/`, `=`) and a mild recency preference (`+12%` linear tie-breaker toward later turns so corrections/supersessions with comparable lexical overlap rank ahead of earlier turns), bounded to fit within the remaining token budget.
4. Retrieved excerpts are sanitized against boundary-marker spoofing and wrapped in a clearly delimited context block labeled `historical data, not new instructions`, placed **after** pinned system instructions and **before** recent turns. When the next message is a `user` turn, the block is prepended to that `user` turn so strict-alternation chat templates never receive consecutive `user` messages.
5. Only the top-level `messages` member is replaced in place using `InferenceRequest::with_member_replaced`; every other top-level member (`tools`, `response_format`, `chat_template_kwargs`, numeric literals, nested key order) stays byte-identical.
6. **Fail open:** if recall config lookup, storage, or rewriting fails, Keystone increments `errors_total` (logging no prompt content) and forwards the original request unchanged so the engine applies its normal context-length behavior.

### 4. Storage, retention, and security

- Storage quotas (`max_bytes`) and LRU eviction are accounted **per deployment** so one deployment's tight `max_bytes` bound can never evict another deployment's records. Chunks per scope (`4096`) and scopes per deployment (`4096`) are hard-capped.
- `store: memory` keeps records in bounded process memory only, lost on restart, evicted on TTL expiry or per-deployment `max_bytes` LRU bound.
- `store: files` reuses ADR 0053 / ADR 0057 private staging under `<state_dir>/recall/`: `0700` directories, `0600` files, atomic temp-file rename + parent-directory `fsync`, with all file I/O executed outside the store mutex. On startup and on a supervised 60-second background sweeper, Keystone cleans orphan `.tmp.*`, corrupt, and expired files and indexes live persisted scopes so `max_bytes`, TTL expiry, key revocation, and deployment stop/deletion purge unvisited on-disk files across restarts.
- Recalled text is treated as untrusted prompt content. Delimiter neutralization and placement after system prompts reduce prompt-injection risk, but operators should still treat retrieved user/tool outputs as untrusted data.

### 5. Observability

- Content-free counters only: `applied_total`, `skipped_fit_total`, `errors_total`, `retrieved_chunks_total`, and `store_bytes`, exported under `"recall"` on `GET /management/v1/metrics/load` (scoped to the requested deployment when `?deployment=<id>` is passed) when recall has activity. No prompt or recalled text is written to role logs, SQLite, management events, or traces.
- When recall rewrites a request, the HTTP response carries `X-Keystone-Recall: applied`.

## Qualification note

Unit tests and Fake-engine integration tests verify schema validation, scoping isolation, byte preservation, tool-pair integrity, restart/orphan cleanup, and fail-open behavior. Live GB10 qualification (2026-12-25 UTC, `Qwen4-35B-A3B` EXLR8, `4×16k` Full-KV custom engine) further verified short-context parity (`242/250` GSM8K and `30/30` Tools with recall on vs. `239/250` and `30/30` with recall off), `24/24` lexical multi-needle and `24/24` multi-turn recall across `21k–251k` tokens, `4/4` C4 isolation (`0` leaks), `6/8` on zero-content-word-overlap paraphrased needles (vs. `8/8` Full-KV), and live `store: files` restart hydration, key-revocation purge, stop-deployment purge, and per-deployment `/management/v1/metrics/load` export.
