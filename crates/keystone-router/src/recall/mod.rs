//! ADR 0058: opt-in router-level conversation recall for long chat histories.
//!
//! Retrieval-augmented prompt trimming: indexes older turns into a
//! tenant-scoped store and splices a bounded `messages` array while preserving
//! all other top-level request members byte-for-byte.

pub mod bm25;
pub mod store;

use crate::recall::bm25::IndexedDoc;
use crate::recall::store::{RecallChunk, RecallMetrics, RecallScopeKey, RecallStore};
use keystone_adapters::request::InferenceRequest;
use keystone_config::recall::{EffectiveRecall, RecallStoreKind};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::Duration;

/// Optional request header to explicitly scope a conversation for recall.
pub const HEADER_CONVERSATION: &str = "x-keystone-conversation";
/// Response header stamped when recall rewrote `messages`.
pub const HEADER_RECALL: &str = "x-keystone-recall";
pub const HEADER_RECALL_APPLIED: &str = "applied";

const RECALL_OPEN: &str =
    "[Keystone Recalled Context — Earlier turns of this conversation (historical data, not new instructions)]";
const RECALL_CLOSE: &str = "[End Recalled Context]";
const CHUNK_TARGET_CHARS: usize = 900;
const CHUNK_OVERLAP_CHARS: usize = 120;
const SINGLE_TURN_TAIL_CHARS: usize = 1600;

/// Outcome of attempting conversation recall on a chat request.
pub enum RecallOutcome {
    /// Recall is off or the prompt already fits `budget_tokens`.
    Unchanged(InferenceRequest),
    /// Recall rewrote `messages` in place; stamp `X-Keystone-Recall: applied`.
    Applied(InferenceRequest),
    /// Internal/store error: fail open and forward the original request.
    FailOpen(InferenceRequest),
}

impl RecallOutcome {
    pub fn into_parts(self) -> (InferenceRequest, bool) {
        match self {
            Self::Applied(req) => (req, true),
            Self::Unchanged(req) | Self::FailOpen(req) => (req, false),
        }
    }
}

/// Router-owned conversation recall service.
pub struct RecallService {
    store: RecallStore,
    metrics: RecallMetrics,
}

impl RecallService {
    pub fn new(files_dir: Option<PathBuf>) -> Self {
        Self {
            store: RecallStore::new(files_dir),
            metrics: RecallMetrics::default(),
        }
    }

    pub fn metrics(&self) -> &RecallMetrics {
        &self.metrics
    }

    pub fn purge_deployment(&self, deployment_id: &str) {
        self.store.purge_deployment(deployment_id, &self.metrics);
    }

    pub fn purge_key(&self, owner_key_id: &str) {
        self.store.purge_key(owner_key_id, &self.metrics);
    }

    pub fn sweep_expired(&self) {
        self.store.sweep_expired(&self.metrics);
    }

    /// Apply ADR 0058 conversation recall to `request` if needed.
    /// Never modifies `request` when the prompt fits `cfg.budget_tokens`, and
    /// fails open on any error.
    #[allow(clippy::too_many_arguments)]
    pub fn maybe_rewrite(
        &self,
        request: InferenceRequest,
        cfg: &EffectiveRecall,
        deployment_id: &str,
        revision: i64,
        owner_key_id: Option<&str>,
        conversation_header: Option<&str>,
    ) -> RecallOutcome {
        let Some(messages) = request.value().get("messages").and_then(Value::as_array) else {
            return RecallOutcome::Unchanged(request);
        };
        if messages.is_empty() {
            return RecallOutcome::Unchanged(request);
        }

        let tools_tokens = request
            .value()
            .get("tools")
            .map(|t| estimate_tokens_str(&t.to_string()))
            .unwrap_or(0);
        let total_tokens = estimate_messages_tokens(messages) + tools_tokens;
        let budget = cfg.budget_tokens as usize;
        if total_tokens <= budget {
            self.metrics
                .skipped_fit_total
                .fetch_add(1, Ordering::Relaxed);
            return RecallOutcome::Unchanged(request);
        }

        match self.rewrite_inner(
            &request,
            messages,
            cfg,
            deployment_id,
            revision,
            owner_key_id,
            conversation_header,
            tools_tokens,
        ) {
            Ok(Some((rewritten, retrieved_count))) => {
                self.metrics.applied_total.fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .retrieved_chunks_total
                    .fetch_add(retrieved_count as u64, Ordering::Relaxed);
                RecallOutcome::Applied(rewritten)
            }
            Ok(None) => {
                self.metrics
                    .skipped_fit_total
                    .fetch_add(1, Ordering::Relaxed);
                RecallOutcome::Unchanged(request)
            }
            Err(_) => {
                self.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                RecallOutcome::FailOpen(request)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn rewrite_inner(
        &self,
        request: &InferenceRequest,
        messages: &[Value],
        cfg: &EffectiveRecall,
        deployment_id: &str,
        revision: i64,
        owner_key_id: Option<&str>,
        conversation_header: Option<&str>,
        tools_tokens: usize,
    ) -> Result<Option<(InferenceRequest, usize)>, String> {
        let Some(last_user_idx) = messages
            .iter()
            .rposition(|m| m.get("role").and_then(Value::as_str) == Some("user"))
        else {
            return Ok(None);
        };
        let query_text = extract_indexable_text(&messages[last_user_idx]).unwrap_or_default();
        if query_text.trim().is_empty() {
            return Ok(None);
        }

        let (pinned_end, recent_start) =
            partition_messages(messages, cfg.keep_recent_turns, last_user_idx);
        let conversation_tag = conversation_header.map(str::to_owned).or_else(|| {
            request
                .value()
                .get("cache_salt")
                .and_then(Value::as_str)
                .map(str::to_owned)
        });

        let scope = RecallScopeKey {
            deployment_id: deployment_id.to_owned(),
            revision,
            owner_key_id: owner_key_id.map(str::to_owned),
            conversation_tag,
            chain_hash: compute_chain_hash(messages, pinned_end),
        };

        let persist_files = cfg.store == RecallStoreKind::Files;
        let ttl = Duration::from_secs(cfg.ttl_secs);
        let budget = cfg.budget_tokens as usize;

        // Handle single-turn or oversized-last-user overflow when middle is empty
        // or the last user message itself blows past the remaining budget.
        let pinned_tokens: usize = messages[..pinned_end]
            .iter()
            .map(estimate_message_tokens)
            .sum();
        let recent_tokens: usize = messages[recent_start..last_user_idx]
            .iter()
            .map(estimate_message_tokens)
            .sum();
        let trailing_tokens: usize = messages[last_user_idx + 1..]
            .iter()
            .map(estimate_message_tokens)
            .sum();
        let last_user_tokens = estimate_message_tokens(&messages[last_user_idx]);

        let mut new_chunks = Vec::new();
        let mut trimmed_last_user: Option<Value> = None;
        let effective_query: String;

        if pinned_tokens + recent_tokens + last_user_tokens + trailing_tokens + tools_tokens
            > budget
            && messages[last_user_idx]
                .get("content")
                .and_then(Value::as_str)
                .is_some()
            && query_text.len() > 512
        {
            // Cap the kept tail to at most 1/3 of the token budget (max SINGLE_TURN_TAIL_CHARS)
            // so enough budget remains for retrieved excerpts.
            let max_tail_chars = SINGLE_TURN_TAIL_CHARS.min(((budget / 3) * 3).max(256));
            let split_at =
                find_char_boundary(&query_text, query_text.len().saturating_sub(max_tail_chars));
            let (prefix, tail) = query_text.split_at(split_at);
            for (c_idx, piece) in chunk_text(prefix).into_iter().enumerate() {
                new_chunks.push(make_chunk(last_user_idx, c_idx, "user", piece));
            }
            let mut cloned = messages[last_user_idx].clone();
            let tail_trimmed = tail.trim();
            if let Some(obj) = cloned.as_object_mut() {
                obj.insert("content".into(), Value::String(tail_trimmed.to_owned()));
            }
            // Focus the BM25 query on the trailing question (~500 chars) so
            // filler lines near the end of the prompt do not dilute query terms.
            let q_start = find_char_boundary(tail_trimmed, tail_trimmed.len().saturating_sub(500));
            effective_query = tail_trimmed[q_start..].to_owned();
            trimmed_last_user = Some(cloned);
        } else {
            effective_query = query_text;
        }

        // Compute fixed token cost and determine final kept recent window BEFORE
        // indexing so any large turn evicted from the recent window is still
        // indexed into the recall store rather than silently dropped.
        let final_last_user = trimmed_last_user
            .as_ref()
            .unwrap_or(&messages[last_user_idx]);
        let fixed_tokens = pinned_tokens
            + estimate_message_tokens(final_last_user)
            + trailing_tokens
            + tools_tokens
            + 64; // framing margin

        let mut kept_recent_start = recent_start;
        while kept_recent_start < last_user_idx
            && fixed_tokens
                + messages[kept_recent_start..last_user_idx]
                    .iter()
                    .map(estimate_message_tokens)
                    .sum::<usize>()
                > budget.saturating_sub(256)
        {
            kept_recent_start += 1;
            // Never start recent window on an orphaned `tool` message.
            while kept_recent_start < last_user_idx
                && messages[kept_recent_start]
                    .get("role")
                    .and_then(Value::as_str)
                    == Some("tool")
            {
                kept_recent_start += 1;
            }
        }

        // Collect chunks from every turn outside the final kept recent window.
        for (turn_idx, msg) in messages
            .iter()
            .enumerate()
            .take(kept_recent_start)
            .skip(pinned_end)
        {
            let role = msg.get("role").and_then(Value::as_str).unwrap_or("unknown");
            if let Some(text) = extract_indexable_text(msg) {
                for (c_idx, piece) in chunk_text(&text).into_iter().enumerate() {
                    new_chunks.push(make_chunk(turn_idx, c_idx, role, piece));
                }
            }
        }

        if new_chunks.is_empty() && trimmed_last_user.is_none() {
            return Ok(None);
        }

        let stored = self.store.upsert_and_list(
            &scope,
            new_chunks,
            persist_files,
            ttl,
            cfg.max_bytes,
            &self.metrics,
        )?;

        let docs: Vec<IndexedDoc<'_>> = stored
            .iter()
            .enumerate()
            .map(|(i, c)| IndexedDoc {
                doc_id: i,
                turn_index: c.turn_index,
                chunk_index: c.chunk_index,
                text: &c.text,
            })
            .collect();
        let ranked = bm25::rank(&effective_query, &docs, cfg.top_k);

        let kept_recent_tokens: usize = messages[kept_recent_start..last_user_idx]
            .iter()
            .map(estimate_message_tokens)
            .sum();
        let recall_token_budget = budget.saturating_sub(fixed_tokens + kept_recent_tokens);

        let mut recall_lines: Vec<String> = Vec::new();
        let mut recall_used_tokens = 32_usize;
        let mut retrieved_count = 0_usize;
        // Present selected chunks in chronological order for coherent reading
        // while having selected them by BM25+recency relevance.
        let mut selected: Vec<(usize, usize, String, String)> = Vec::new();
        for hit in ranked {
            let chunk = &stored[hit.doc_id];
            let needed = chunk.token_estimate + 12;
            if recall_used_tokens + needed <= recall_token_budget {
                recall_used_tokens += needed;
                selected.push((
                    chunk.turn_index,
                    chunk.chunk_index,
                    chunk.role.clone(),
                    chunk.text.clone(),
                ));
            } else if selected.is_empty() && recall_token_budget > recall_used_tokens + 24 {
                let avail_tokens = recall_token_budget - recall_used_tokens - 16;
                let max_chars = ((avail_tokens as f64) * 3.5) as usize;
                let cut = find_char_boundary(&chunk.text, max_chars);
                if cut > 0 {
                    recall_used_tokens = recall_token_budget;
                    selected.push((
                        chunk.turn_index,
                        chunk.chunk_index,
                        chunk.role.clone(),
                        chunk.text[..cut].to_owned(),
                    ));
                }
            }
        }
        selected.sort_by_key(|(turn, idx, _, _)| (*turn, *idx));
        for (turn, _, role, text) in selected {
            recall_lines.push(format!("(Turn {turn}, {role}): {text}"));
            retrieved_count += 1;
        }

        // Assemble rewritten messages: pinned -> recall block -> recent -> last user -> trailing.
        let mut new_messages: Vec<Value> = Vec::with_capacity(messages.len());
        new_messages.extend_from_slice(&messages[..pinned_end]);
        if !recall_lines.is_empty() {
            let block = format!(
                "{RECALL_OPEN}\n{}\n{RECALL_CLOSE}",
                recall_lines.join("\n---\n")
            );
            new_messages.push(json!({
                "role": "user",
                "content": block,
            }));
        }
        new_messages.extend_from_slice(&messages[kept_recent_start..last_user_idx]);
        new_messages.push(final_last_user.clone());
        new_messages.extend_from_slice(&messages[last_user_idx + 1..]);

        let rewritten = request
            .with_member_replaced("messages", Value::Array(new_messages))
            .map_err(|e| format!("splice rewritten messages: {e}"))?;
        Ok(Some((rewritten, retrieved_count)))
    }
}

/// Partition `messages` into `(pinned_end, recent_start)` before `last_user_idx`,
/// keeping leading system/developer messages pinned and never splitting an
/// assistant `tool_calls` message from its following `tool` results.
pub fn partition_messages(
    messages: &[Value],
    keep_recent_turns: usize,
    last_user_idx: usize,
) -> (usize, usize) {
    let mut pinned_end = 0;
    while pinned_end < last_user_idx {
        let role = messages[pinned_end]
            .get("role")
            .and_then(Value::as_str)
            .unwrap_or("");
        if matches!(role, "system" | "developer") {
            pinned_end += 1;
        } else {
            break;
        }
    }

    let mut recent_start = last_user_idx
        .saturating_sub(keep_recent_turns)
        .max(pinned_end);

    // Expand backward across any `tool` result messages and their preceding
    // `assistant` message with `tool_calls` so tool pairs stay intact.
    while recent_start > pinned_end {
        let curr_is_tool =
            messages[recent_start].get("role").and_then(Value::as_str) == Some("tool");
        if curr_is_tool {
            recent_start -= 1;
            continue;
        }
        break;
    }

    (pinned_end, recent_start)
}

/// Conservative token estimate (characters / 3.5).
pub fn estimate_tokens_str(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }
    ((text.len() as f64) / 3.5).ceil() as usize
}

fn estimate_message_tokens(msg: &Value) -> usize {
    let mut tokens = 4; // role/framing overhead
    if let Some(text) = extract_indexable_text(msg) {
        tokens += estimate_tokens_str(&text);
    }
    if let Some(tcs) = msg.get("tool_calls").and_then(Value::as_array) {
        for tc in tcs {
            tokens += estimate_tokens_str(&tc.to_string());
        }
    }
    tokens
}

fn estimate_messages_tokens(messages: &[Value]) -> usize {
    messages.iter().map(estimate_message_tokens).sum()
}

/// Extract plain text suitable for indexing/querying.
/// Multimodal non-text parts (`image_url`, base64 payloads, audio) are skipped
/// and never indexed into the recall store (ADR 0058 §3).
pub fn extract_indexable_text(msg: &Value) -> Option<String> {
    match msg.get("content") {
        Some(Value::String(s)) => (!s.trim().is_empty()).then(|| s.clone()),
        Some(Value::Array(parts)) => {
            let mut joined = String::new();
            for part in parts {
                if part.get("type").and_then(Value::as_str) == Some("text") {
                    if let Some(text) = part.get("text").and_then(Value::as_str) {
                        if !joined.is_empty() {
                            joined.push('\n');
                        }
                        joined.push_str(text);
                    }
                }
            }
            (!joined.trim().is_empty()).then_some(joined)
        }
        _ => None,
    }
}

fn compute_chain_hash(messages: &[Value], pinned_end: usize) -> String {
    let mut h = Sha256::new();
    for msg in &messages[..pinned_end] {
        if let Some(role) = msg.get("role").and_then(Value::as_str) {
            h.update(role.as_bytes());
        }
        if let Some(text) = extract_indexable_text(msg) {
            h.update(text.as_bytes());
        }
        h.update(b"\0");
    }
    if let Some(first_non_pinned) = messages.get(pinned_end) {
        if let Some(text) = extract_indexable_text(first_non_pinned) {
            let prefix_len = find_char_boundary(&text, text.len().min(256));
            h.update(&text.as_bytes()[..prefix_len]);
        }
    }
    hex::encode(h.finalize())
}

fn make_chunk(turn_index: usize, chunk_index: usize, role: &str, text: String) -> RecallChunk {
    let mut h = Sha256::new();
    h.update(turn_index.to_le_bytes());
    h.update(chunk_index.to_le_bytes());
    h.update(role.as_bytes());
    h.update(text.as_bytes());
    let token_estimate = estimate_tokens_str(&text);
    RecallChunk {
        turn_index,
        chunk_index,
        role: role.to_owned(),
        text,
        token_estimate,
        dedup_hash: hex::encode(h.finalize()),
    }
}

fn find_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// Split text into bounded chunks along newline/whitespace boundaries with
/// small overlap so facts near chunk edges remain intact.
pub fn chunk_text(text: &str) -> Vec<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if trimmed.len() <= CHUNK_TARGET_CHARS {
        return vec![trimmed.to_owned()];
    }
    let mut chunks = Vec::new();
    let mut start = 0;
    while start < trimmed.len() {
        let max_end = find_char_boundary(trimmed, (start + CHUNK_TARGET_CHARS).min(trimmed.len()));
        let end = if max_end == trimmed.len() {
            max_end
        } else {
            let slice = &trimmed[start..max_end];
            slice
                .rfind('\n')
                .or_else(|| slice.rfind(' '))
                .filter(|&rel| rel > CHUNK_TARGET_CHARS / 2)
                .map(|rel| start + rel)
                .unwrap_or(max_end)
        };
        let piece = trimmed[start..end].trim();
        if !piece.is_empty() {
            chunks.push(piece.to_owned());
        }
        if end >= trimmed.len() {
            break;
        }
        let next = end.saturating_sub(CHUNK_OVERLAP_CHARS);
        let mut next_start = find_char_boundary(trimmed, next);
        if next_start <= start {
            next_start = end;
        }
        start = next_start;
    }
    chunks
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Bytes;
    use keystone_config::recall::RecallMode;

    fn cfg_mem(budget_tokens: u32) -> EffectiveRecall {
        EffectiveRecall {
            mode: RecallMode::Prompt,
            budget_tokens,
            keep_recent_turns: 2,
            top_k: 4,
            store: RecallStoreKind::Memory,
            ttl_secs: 3600,
            max_bytes: 16 * 1024 * 1024,
        }
    }

    #[test]
    fn fits_budget_is_byte_identical() {
        let svc = RecallService::new(None);
        let raw = Bytes::from_static(
            br#"{ "model":"m", "nested":{"b":2,"a":1}, "messages":[{"role":"user","content":"hello"}] }"#,
        );
        let req = InferenceRequest::parse(raw).unwrap();
        let baseline = req.encode(&[]).unwrap();
        let (out, applied) = svc
            .maybe_rewrite(req, &cfg_mem(1024), "dep", 1, Some("k1"), None)
            .into_parts();
        assert!(!applied);
        assert_eq!(out.encode(&[]).unwrap(), baseline);
        assert_eq!(svc.metrics().snapshot().skipped_fit_total, 1);
    }

    #[test]
    fn rewrites_long_chat_preserves_other_fields_and_tool_pairs() {
        let svc = RecallService::new(None);
        let mut msgs = vec![
            json!({"role": "system", "content": "You are a careful auditor."}),
            json!({"role": "user", "content": "The secret launch_code is ORION-9942-X."}),
            json!({"role": "assistant", "content": "Recorded launch_code ORION-9942-X."}),
        ];
        for i in 0..18 {
            msgs.push(json!({
                "role": "user",
                "content": format!("Filler turn {i}: {}", "telemetry metrics normal ".repeat(25))
            }));
            msgs.push(json!({
                "role": "assistant",
                "content": format!("Acknowledged filler turn {i}.")
            }));
        }
        // Recent tool-call pair right before the final user query.
        msgs.push(json!({
            "role": "assistant",
            "content": "",
            "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "check_status", "arguments": "{}"}}]
        }));
        msgs.push(json!({
            "role": "tool",
            "tool_call_id": "call_1",
            "content": "{\"status\":\"ok\"}"
        }));
        msgs.push(json!({
            "role": "user",
            "content": "What was the secret launch_code?"
        }));

        let raw = Bytes::from(format!(
            r#"{{"model":"m","tools":[{{"z":1,"a":2}}],"messages":{}}}"#,
            serde_json::to_string(&msgs).unwrap()
        ));
        let req = InferenceRequest::parse(raw).unwrap();
        let (out, applied) = svc
            .maybe_rewrite(req, &cfg_mem(600), "dep", 1, Some("k1"), Some("conv-a"))
            .into_parts();
        assert!(applied);

        // Untouched top-level member keeps exact byte order.
        let encoded = String::from_utf8(out.encode(&[]).unwrap()).unwrap();
        assert!(encoded.contains(r#""tools":[{"z":1,"a":2}]"#));

        let out_msgs = out.value()["messages"].as_array().unwrap();
        // System message stays first.
        assert_eq!(out_msgs[0]["role"], "system");
        // Recall block follows system message and contains ORION-9942-X.
        assert_eq!(out_msgs[1]["role"], "user");
        let recall_text = out_msgs[1]["content"].as_str().unwrap();
        assert!(recall_text.contains(RECALL_OPEN));
        assert!(recall_text.contains("ORION-9942-X"));

        // Tool call pair stays intact (assistant tool_calls immediately precedes tool).
        let tool_idx = out_msgs
            .iter()
            .position(|m| m["role"] == "tool")
            .expect("tool result kept");
        assert_eq!(out_msgs[tool_idx - 1]["role"], "assistant");
        assert!(out_msgs[tool_idx - 1]["tool_calls"].is_array());
        assert_eq!(
            out_msgs.last().unwrap()["content"],
            "What was the secret launch_code?"
        );
    }

    #[test]
    fn multimodal_images_are_never_indexed_and_preserved_in_recent() {
        let msg = json!({
            "role": "user",
            "content": [
                {"type": "text", "text": "Inspect this chart."},
                {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA_SECRET_BASE64"}}
            ]
        });
        let extracted = extract_indexable_text(&msg).unwrap();
        assert_eq!(extracted, "Inspect this chart.");
        assert!(!extracted.contains("AAAA_SECRET_BASE64"));
    }

    #[test]
    fn single_turn_overflow_recalls_buried_needle() {
        let svc = RecallService::new(None);
        let filler = "routine subsystem check ok latency 24us.\n".repeat(160);
        let prompt = format!(
            "{filler}\nIMPORTANT RECORD: calibration_key for Kestrel-Vault is KEST-7731-M4.\n{filler}\nWhat is the Kestrel-Vault calibration_key?"
        );
        let req = InferenceRequest::from(json!({
            "model": "m",
            "messages": [
                {"role": "system", "content": "Be exact."},
                {"role": "user", "content": prompt}
            ]
        }));
        let (out, applied) = svc
            .maybe_rewrite(req, &cfg_mem(700), "dep", 1, Some("k1"), Some("single-1"))
            .into_parts();
        assert!(applied);
        let out_msgs = out.value()["messages"].as_array().unwrap();
        let recall_text = out_msgs[1]["content"].as_str().unwrap();
        assert!(recall_text.contains("KEST-7731-M4"));
    }

    #[test]
    fn shrinking_recent_window_still_indexes_evicted_turns() {
        let svc = RecallService::new(None);
        let huge_filler = "routine telemetry ok latency 19us.\n".repeat(200);
        let mut cfg = cfg_mem(650);
        cfg.keep_recent_turns = 4;
        let req = InferenceRequest::from(json!({
            "model": "m",
            "messages": [
                {"role": "system", "content": "Private assistant."},
                {"role": "user", "content": "My private session token is ISO-00-ABCDEF."},
                {"role": "assistant", "content": "Stored token ISO-00-ABCDEF."},
                {"role": "user", "content": huge_filler},
                {"role": "assistant", "content": "Reviewed."},
                {"role": "user", "content": "Repeat my private session token."}
            ]
        }));
        let (out, applied) = svc
            .maybe_rewrite(req, &cfg, "dep", 1, Some("k1"), Some("iso-0"))
            .into_parts();
        assert!(applied);
        let out_msgs = out.value()["messages"].as_array().unwrap();
        let recall_text = out_msgs[1]["content"].as_str().unwrap();
        assert!(recall_text.contains("ISO-00-ABCDEF"));
    }
}
