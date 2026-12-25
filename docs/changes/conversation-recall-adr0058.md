# Status: Opt-in router-level conversation recall (ADR 0058) — 2026-12-25 (branch `feat/recall-adr0058-followup`)

Added ADR 0058 (`docs/design/adr/0058-conversation-recall.md`) and implemented opt-in,
engine-agnostic conversation recall (retrieval-augmented prompt trimming) in the
router for interactive `api: chat` deployments, followed by review hardening and live
GB10 qualification:

- **Configuration (`keystone-config`):** Added closed `recall:` block (`mode: off | prompt`,
  `budget_tokens`, `keep_recent_turns`, `top_k`, `store: memory | files`, `ttl`, `max_bytes`),
  off by default and omitted from serialized `EffectiveDeployment` when off so existing frozen
  snapshots remain byte-identical. Refuses non-chat APIs, `budget_tokens > context_length`, and
  `recall.mode: prompt` (both `memory` and `files`) under `retention: zero`
  (`retention_zero:recall`). Restores `recall` in `decode_effective_snapshot` for exact-equality
  frozen revision verification. Also documented ADR 0057's `priority_scheduling` flags in
  `../guide/engine-flags.md` so `engine_flag_table` passes.
- **Byte-preserving splice (`keystone-adapters`):** Added `InferenceRequest::with_member_replaced`
  to replace only top-level `messages` in place while keeping every other member byte-identical.
- **Scoped recall store and BM25 retrieval (`keystone-router::recall`):** Deterministic pure-Rust
  BM25 with identifier-preserving tokenization and mild recency tie-breaking; strict authenticated
  cross-request scoping requiring explicit `X-Keystone-Conversation` (`cache_salt`-only, untagged,
  and keyless/Playground requests run purely statelessly and store nothing); per-deployment
  `max_bytes` O(log N) LRU quotas with bounded chunks/scopes; non-blocking `spawn_blocking`
  execution (without deep-cloning request bodies) with disk I/O outside the mutex; immediate
  drop-on-hit of expired in-memory scopes; streaming metadata-only startup scan of
  `<state_dir>/recall/`; strict-alternation message splicing with delimiter-spoofing and role
  sanitization; tool-call pair boundary preservation; multimodal image exclusion; private
  `0700`/`0600` file staging with supervised 60s TTL sweeping and immediate purge on key
  revocation and deployment stop/deletion; fail-open error handling; content-free counters
  exported on `GET /management/v1/metrics/load` (filtered per deployment when `?deployment=<id>`
  is passed); and `X-Keystone-Recall: applied` across streaming and non-streaming
  `/v1/chat/completions`.
- **Retention docs:** Documented opt-in conversation recall and its `retention: zero` refusal in
  `../operations/data-retention.md`.
- **Tests:** `scripts/ci-local.sh` passed all 9 steps; `engine_flag_table` (3/3), `keystone-config`
  recall (6/6), `keystone-router::recall` unit tests (19/19), and HTTP Fake-engine integration
  tests (4/4) pass.
- **Live GB10 qualification (2026-12-25 UTC):** Measured live through Keystone standalone on 1×
  NVIDIA DGX Spark GB10 with `Qwen4-35B-A3B` EXLR8 (`4×16k` Full-KV custom engine,
  `recall.mode: prompt`, `budget_tokens: 12000`):
  - **Short-context parity (Tools-30 & GSM8K-250, thinking off):** `recall: off` scored
    `239/250` (`95.6%`) GSM8K and `30/30` (`100%`) Tools; `recall.mode: prompt` (`store: files`)
    scored `242/250` (`96.8%`) GSM8K and `30/30` (`100%`) Tools (`0` truncated, `0` errors,
    `0` markup leaks).
  - **Live `store: files` restart durability, metrics & purge:** verified `0700`/`0600` staging,
    per-deployment `/management/v1/metrics/load?deployment=<id>` filtering, startup scan
    rebuilding `store_bytes` after a full Keystone process restart, post-restart disk hydration
    recalling a secret omitted from the Turn-2 request body, immediate on-disk file deletion on
    `POST /management/v1/inference/keys/{id}/revoke`, and immediate purge on `stop deployment`.
  - **Long-context & non-lexical recall:** `24/24` (`100%`) lexical multi-needle (`22.8k–250.8k`,
    `736–870 ms` TTFT), `24/24` (`100%`) multi-turn variable tracking (`21.1k–235.0k`, `0` stale,
    `359–405 ms` TTFT), `4/4` C4 mixed-session isolation (`0` leaks), and `6/8` (`75%`) on the
    zero-content-word-overlap `non_lexical` paraphrase suite (vs `8/8` Full-KV and `0/8`
    Bounded-KV Merge).

# Release note: Requests

- **Opt-in conversation recall (`recall.mode: prompt`, ADR 0058).** Interactive chat deployments
  can now opt in to router-level retrieval-augmented prompt trimming to keep long conversations
  within a bounded `budget_tokens` window across any engine. Off by default; runs statelessly
  per request unless an authenticated caller supplies `X-Keystone-Conversation`; persists across
  restarts under `store: files`; purges on key revocation and deployment stop/delete; refused
  under `retention: zero`.
