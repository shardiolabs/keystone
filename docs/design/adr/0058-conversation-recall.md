# ADR 0058 — Opt-in conversation recall for long chat histories

**Status:** Proposed (2026-12-24).
**Amends:** `docs/operations/data-retention.md` (when `recall.store: files` is opted in on a deployment).
**Related:** [ADR 0014](0014-deployment-engine-configuration.md), [ADR 0033](0033-lmcache.md), [ADR 0050](0050-named-inference-keys.md), [ADR 0053](0053-video-generation.md), [ADR 0057](0057-batch-inference.md).

## Context

Long multi-turn chat sessions routinely exceed an inference deployment's configured `context_length` or saturate unified/GPU KV cache memory. While some specialized engines experiment with lossy KV-cache compaction inside the engine process, Keystone sits outside the engine boundary and serves multiple engines (vLLM, SGLang, llama.cpp, TensorFold, and custom engines) over HTTP.

A router-level, engine-agnostic **conversation recall** layer lets opted-in chat deployments accept conversations longer than a bounded engine prompt budget by indexing older turns into a tenant-scoped recall store, retrieving relevant excerpts for the current user turn, and splicing a bounded `messages` array before forwarding.

**Terminology.** This feature is **retrieval-augmented prompt trimming** ("conversation recall"). It does not compress an engine's internal KV cache for a single prompt beyond what prompt trimming removes, and documentation, metrics, and headers must describe it honestly as recall rather than KV compression.

## Decision

### 1. Opt-in deployment configuration (`recall`)

A closed `recall` mapping is added to deployment documents, **off by default**:

```yaml
recall:
  mode: off | prompt          # default: off
  budget_tokens: 16384        # target prompt budget sent to the engine; required when mode: prompt
  keep_recent_turns: 6        # recent turns kept verbatim before the last user message (default: 6)
  top_k: 8                    # max retrieved chunks injected into the recall block (default: 8)
  store: memory | files       # default: memory; files requires standard retention
  ttl: 24h                    # record time-to-live (default: 24h, max: 7d)
  max_bytes: 2GiB             # store byte bound per router instance (default: 2GiB)
```

Validation rules:
- Unknown keys inside `recall` are refused (closed schema).
- When `recall` is omitted or `mode: off`, serialized `EffectiveDeployment` omits `recall` entirely so existing frozen snapshots and digests remain unchanged.
- `recall.mode: prompt` is refused on non-chat APIs (`decisions`, `extractions`, `embeddings`, `videos`).
- `budget_tokens` must be at least `512` and, when `engine_config.context_length` is declared, must be `<= context_length`.
- `recall.store: files` is refused when the deployment or host sets `retention: zero`; under `retention: zero`, only `store: memory` or `mode: off` is accepted.

### 2. Tenant isolation and scoping

Recall records are strictly isolated by a SHA-256 scope key computed from:
1. `deployment_id`
2. `revision`
3. authenticated `inference_key_id` (ADR 0050; default key uses a distinct sentinel)
4. explicit conversation identifier (`X-Keystone-Conversation` header if provided, else caller `cache_salt`, else an empty-salt sentinel)
5. rolling conversation prefix chain hash (computed over pinned + early messages)

Records are **never** shared across different inference keys, different `cache_salt` / `X-Keystone-Conversation` values, or different deployments/revisions. Revoking an inference key or stopping/removing a deployment purges its scoped recall records.

### 3. Retrieval and byte-preserving request rewrite

In `/v1/chat/completions` (both streaming and non-streaming) and chat batch items, after request validation and admission:

1. If `recall.mode` is `off`, or the estimated prompt tokens fit within `budget_tokens`, Keystone forwards the original `InferenceRequest` unchanged (byte-for-byte identical).
2. Otherwise, Keystone partitions `messages`:
   - **Pinned messages:** leading `system` / `developer` messages (preserved verbatim in order).
   - **Recent turns:** the last `keep_recent_turns` messages before the final `user` message. Partitioning never splits an `assistant` message carrying `tool_calls` from its immediately following `role: "tool"` result messages; the boundary expands backward to keep tool-call pairs intact.
   - **Older turns:** everything between pinned and recent messages. Text content is chunked and indexed into the scoped recall store; multimodal image parts (`image_url`, base64 data) are never indexed.
   - **Query:** the text of the final `user` message.
3. Keystone retrieves up to `top_k` chunks using deterministic pure-Rust BM25 scoring with identifier-preserving tokenization and a recency preference so later corrections/supersessions outrank stale facts, bounded to fit within the remaining token budget.
4. Retrieved excerpts are wrapped in one clearly delimited `user`-role context block marked as untrusted prior conversation excerpts, placed **after** pinned system instructions and **before** recent turns so retrieved text can never override system instructions by placement.
5. Only the top-level `messages` member is replaced in place using `InferenceRequest::with_member_replaced`; every other top-level member (`tools`, `response_format`, `chat_template_kwargs`, numeric literals, nested key order) stays byte-identical.
6. **Fail open:** if recall indexing, storage, or rewriting fails, Keystone increments `recall_errors_total` (logging no prompt content) and forwards the original request unchanged so the engine applies its normal context-length behavior.

### 4. Storage, retention, and security

- `store: memory` keeps records in bounded process memory only, lost on restart, evicted on TTL expiry or `max_bytes` LRU bound.
- `store: files` reuses ADR 0053 / ADR 0057 private staging under `<state_dir>/recall/`: `0700` directories, `0600` files, atomic temp-file rename, `max_bytes` quota enforcement, and periodic TTL sweeping. Because `store: files` writes opt-in prompt excerpts to disk, `docs/operations/data-retention.md` documents it alongside staged batch files and video artifacts.
- Recalled text is treated as untrusted prompt content. Delimiting and placement after system prompts reduce prompt-injection risk, but operators should still treat retrieved user/tool outputs as untrusted data.

### 5. Observability

- Content-free counters only: `recall_applied_total`, `recall_skipped_fit_total`, `recall_errors_total`, `recall_retrieved_chunks_total`, and `recall_store_bytes`. No prompt or recalled text is written to role logs, SQLite, management events, or traces.
- When recall rewrites a request, the HTTP response carries `X-Keystone-Recall: applied`.

## Qualification note

Unit tests and Fake-engine integration tests verify schema validation, scoping isolation, byte preservation, tool-pair integrity, and fail-open behavior, but are not live qualification. Live multi-turn recall and concurrent isolation measurements on real GPU engines (e.g. GB10) are required before promoting conversation recall beyond experimental.
