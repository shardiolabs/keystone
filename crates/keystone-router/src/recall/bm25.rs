//! Deterministic pure-Rust BM25 scorer for ADR 0058 conversation recall.
//!
//! Preserves compound identifiers (e.g. `HELI-4821-K7`, `canary_port`,
//! hex digests) alongside split word tokens so both exact-code lookups and
//! natural-language queries match reliably.

use std::collections::{HashMap, HashSet};

const K1: f64 = 1.5;
const B: f64 = 0.75;
/// Small monotonic recency preference so later corrections / supersessions
/// rank ahead of earlier stale turns with identical lexical overlap.
const RECENCY_WEIGHT: f64 = 0.12;

/// Tokenize text into lowercase terms, preserving compound alphanumeric
/// identifiers (`-`, `_`, `.`, `:`) while also indexing their split parts.
pub fn tokenize(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                ',' | ';'
                    | '('
                    | ')'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | '"'
                    | '\''
                    | '<'
                    | '>'
                    | '?'
                    | '!'
                    | '|'
                    | '`'
                    | '='
            )
    }) {
        let trimmed = raw.trim_matches(|c: char| !c.is_alphanumeric());
        if trimmed.len() < 2 {
            continue;
        }
        let lower = trimmed.to_lowercase();
        out.push(lower.clone());
        // Emit sub-tokens for compound identifiers so partial matches also score.
        if lower.contains(['-', '_', '.', ':', '/']) {
            for part in lower.split(['-', '_', '.', ':', '/']) {
                if part.len() >= 2 {
                    out.push(part.to_owned());
                }
            }
        }
    }
    out
}

/// One indexed chunk eligible for BM25 ranking.
#[derive(Debug, Clone)]
pub struct IndexedDoc<'a> {
    pub doc_id: usize,
    pub turn_index: usize,
    pub chunk_index: usize,
    pub text: &'a str,
}

/// Ranked retrieval hit.
#[derive(Debug, Clone, PartialEq)]
pub struct RankedHit {
    pub doc_id: usize,
    pub turn_index: usize,
    pub chunk_index: usize,
    pub score: f64,
}

/// Rank `docs` against `query` using deterministic BM25 + recency preference.
/// Returns at most `top_k` hits with strictly positive BM25 score.
pub fn rank(query: &str, docs: &[IndexedDoc<'_>], top_k: usize) -> Vec<RankedHit> {
    if docs.is_empty() || top_k == 0 {
        return Vec::new();
    }
    let query_terms: Vec<String> = {
        let mut seen = HashSet::new();
        tokenize(query)
            .into_iter()
            .filter(|t| seen.insert(t.clone()))
            .collect()
    };
    if query_terms.is_empty() {
        return Vec::new();
    }

    let n = docs.len() as f64;
    let mut doc_tfs: Vec<(usize, HashMap<String, usize>)> = Vec::with_capacity(docs.len());
    let mut df: HashMap<String, usize> = HashMap::new();
    let mut total_len: usize = 0;
    let mut max_turn: usize = 0;

    for doc in docs {
        max_turn = max_turn.max(doc.turn_index);
        let tokens = tokenize(doc.text);
        total_len += tokens.len();
        let mut tf: HashMap<String, usize> = HashMap::new();
        for tok in tokens {
            *tf.entry(tok).or_insert(0) += 1;
        }
        for term in tf.keys() {
            *df.entry(term.clone()).or_insert(0) += 1;
        }
        doc_tfs.push((tf.values().sum(), tf));
    }

    let avgdl = (total_len as f64 / n).max(1.0);
    let max_turn_f = (max_turn.max(1)) as f64;

    let mut hits: Vec<RankedHit> = Vec::new();
    for (i, doc) in docs.iter().enumerate() {
        let (dl, tf) = &doc_tfs[i];
        let dl_f = *dl as f64;
        let mut raw_score = 0.0_f64;
        for q in &query_terms {
            let Some(&freq) = tf.get(q) else {
                continue;
            };
            let doc_freq = *df.get(q).unwrap_or(&0) as f64;
            let idf = ((n - doc_freq + 0.5) / (doc_freq + 0.5) + 1.0).ln();
            let freq_f = freq as f64;
            let denom = freq_f + K1 * (1.0 - B + B * (dl_f / avgdl));
            let mut term_score = idf * ((freq_f * (K1 + 1.0)) / denom);
            // Boost exact identifier-like terms containing digits or separators.
            if q.chars().any(|c| c.is_ascii_digit()) || q.contains(['-', '_']) {
                term_score *= 1.35;
            }
            raw_score += term_score;
        }
        if raw_score > 0.0 {
            let recency_mult = 1.0 + RECENCY_WEIGHT * (doc.turn_index as f64 / max_turn_f);
            hits.push(RankedHit {
                doc_id: doc.doc_id,
                turn_index: doc.turn_index,
                chunk_index: doc.chunk_index,
                score: raw_score * recency_mult,
            });
        }
    }

    hits.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| b.turn_index.cmp(&a.turn_index))
            .then_with(|| b.chunk_index.cmp(&a.chunk_index))
            .then_with(|| b.doc_id.cmp(&a.doc_id))
    });
    hits.truncate(top_k);
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_ranking_retrieves_exact_identifiers() {
        let docs = vec![
            IndexedDoc {
                doc_id: 0,
                turn_index: 1,
                chunk_index: 0,
                text: "Routine telemetry log entry for scheduler latency.",
            },
            IndexedDoc {
                doc_id: 1,
                turn_index: 2,
                chunk_index: 0,
                text: "IMPORTANT RECORD (Helios-Audit): authorization_code is HELI-4821-K7.",
            },
            IndexedDoc {
                doc_id: 2,
                turn_index: 3,
                chunk_index: 0,
                text: "More routine log lines about buffer compaction.",
            },
        ];
        let h1 = rank("What is the Helios-Audit authorization_code?", &docs, 2);
        let h2 = rank("What is the Helios-Audit authorization_code?", &docs, 2);
        assert_eq!(h1, h2);
        assert_eq!(h1[0].doc_id, 1);
    }

    #[test]
    fn recency_ranks_superseding_update_above_stale_fact() {
        let docs = vec![
            IndexedDoc {
                doc_id: 0,
                turn_index: 1,
                chunk_index: 0,
                text: "The active canary_port is 7412 for release ORION-123.",
            },
            IndexedDoc {
                doc_id: 1,
                turn_index: 15,
                chunk_index: 0,
                text: "The active canary_port is 8931 for release ORION-123.",
            },
        ];
        let hits = rank("What is the current canary_port for ORION-123?", &docs, 2);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].doc_id, 1, "later superseding turn must rank first");
    }

    #[test]
    fn key_value_equals_tokenizes_parts() {
        let toks = tokenize("Active config has canary_port=8931.");
        assert!(toks.contains(&"canary_port".to_owned()));
        assert!(toks.contains(&"8931".to_owned()));
    }
}
