//! ADR 0058: opt-in conversation recall for long chat histories.
//!
//! Router-level retrieval-augmented prompt trimming. Off by default; when
//! enabled on an `api: chat` deployment, Keystone indexes older turns outside
//! the kept recent window into a tenant-scoped store and splices retrieved
//! excerpts into a bounded `messages` array before forwarding.

use crate::effective::{parse_bytes, parse_duration_ms, DeploymentApi};
use crate::error::{ConfigError, ConfigErrorCode};
use crate::lmcache::Retention;
use serde::{Deserialize, Serialize};

pub const DEFAULT_BUDGET_TOKENS: u32 = 16_384;
pub const MIN_BUDGET_TOKENS: u32 = 512;
pub const DEFAULT_KEEP_RECENT_TURNS: usize = 6;
pub const MAX_KEEP_RECENT_TURNS: usize = 64;
pub const DEFAULT_TOP_K: usize = 8;
pub const MAX_TOP_K: usize = 64;
pub const DEFAULT_TTL_SECS: u64 = 24 * 60 * 60;
pub const MIN_TTL_SECS: u64 = 60;
pub const MAX_TTL_SECS: u64 = 7 * 24 * 60 * 60;
pub const DEFAULT_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const MIN_MAX_BYTES: u64 = 1024 * 1024;
pub const MAX_MAX_BYTES: u64 = 64 * 1024 * 1024 * 1024;

/// ADR 0058 §1: whether conversation recall is active on a deployment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RecallMode {
    #[default]
    Off,
    Prompt,
}

impl RecallMode {
    pub fn is_off(self) -> bool {
        self == Self::Off
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Prompt => "prompt",
        }
    }
}

/// ADR 0058 §4: backing storage for scoped recall records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RecallStoreKind {
    #[default]
    Memory,
    Files,
}

impl RecallStoreKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Memory => "memory",
            Self::Files => "files",
        }
    }
}

/// Raw `recall:` mapping as written in a deployment document.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RawRecallConfig {
    #[serde(default)]
    pub mode: RecallMode,
    #[serde(default)]
    pub budget_tokens: Option<u32>,
    #[serde(default)]
    pub keep_recent_turns: Option<usize>,
    #[serde(default)]
    pub top_k: Option<usize>,
    #[serde(default)]
    pub store: RecallStoreKind,
    #[serde(default)]
    pub ttl: Option<String>,
    #[serde(default)]
    pub max_bytes: Option<String>,
}

/// Resolved conversation recall configuration carried on `EffectiveDeployment`
/// only when `mode: prompt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveRecall {
    pub mode: RecallMode,
    pub budget_tokens: u32,
    pub keep_recent_turns: usize,
    pub top_k: usize,
    pub store: RecallStoreKind,
    pub ttl_secs: u64,
    pub max_bytes: u64,
}

fn invalid(path: &str, message: impl Into<String>) -> ConfigError {
    ConfigError::new(ConfigErrorCode::InvalidValue, path, message.into())
}

/// Validate and resolve a deployment's optional `recall:` block (ADR 0058 §1).
///
/// Returns `Ok(None)` when `recall` is omitted or `mode: off`, keeping frozen
/// deployment snapshots unchanged for non-opted-in deployments.
pub fn resolve_recall(
    raw: Option<RawRecallConfig>,
    api: DeploymentApi,
    deployment_retention: Retention,
    host_retention: Retention,
    context_length: Option<u64>,
) -> Result<Option<EffectiveRecall>, ConfigError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if raw.mode.is_off() {
        return Ok(None);
    }
    if api != DeploymentApi::Chat {
        return Err(invalid(
            "recall.mode",
            format!(
                "recall_unsupported_api: conversation recall is only supported for `api: chat` \
                 deployments, not `api: {}`",
                api.name()
            ),
        ));
    }
    if raw.store == RecallStoreKind::Files
        && (deployment_retention == Retention::Zero || host_retention == Retention::Zero)
    {
        return Err(invalid(
            "recall.store",
            "retention_zero:recall: `retention: zero` refuses `recall.store: files`; \
             use `store: memory` or `mode: off`",
        ));
    }

    let budget_tokens = raw.budget_tokens.unwrap_or(DEFAULT_BUDGET_TOKENS);
    if budget_tokens < MIN_BUDGET_TOKENS {
        return Err(invalid(
            "recall.budget_tokens",
            format!(
                "recall.budget_tokens must be at least {MIN_BUDGET_TOKENS}, got {budget_tokens}"
            ),
        ));
    }
    if let Some(ctx) = context_length {
        if u64::from(budget_tokens) > ctx {
            return Err(invalid(
                "recall.budget_tokens",
                format!(
                    "recall.budget_tokens ({budget_tokens}) exceeds engine_config.context_length ({ctx})"
                ),
            ));
        }
    }

    let keep_recent_turns = raw.keep_recent_turns.unwrap_or(DEFAULT_KEEP_RECENT_TURNS);
    if keep_recent_turns == 0 || keep_recent_turns > MAX_KEEP_RECENT_TURNS {
        return Err(invalid(
            "recall.keep_recent_turns",
            format!(
                "recall.keep_recent_turns must be between 1 and {MAX_KEEP_RECENT_TURNS}, got {keep_recent_turns}"
            ),
        ));
    }

    let top_k = raw.top_k.unwrap_or(DEFAULT_TOP_K);
    if top_k == 0 || top_k > MAX_TOP_K {
        return Err(invalid(
            "recall.top_k",
            format!("recall.top_k must be between 1 and {MAX_TOP_K}, got {top_k}"),
        ));
    }

    let ttl_secs = match raw.ttl.as_deref() {
        Some(text) => {
            let ms = parse_duration_ms(text)
                .map_err(|e| invalid("recall.ttl", format!("invalid recall.ttl: {}", e.detail)))?;
            if ms <= 0 {
                return Err(invalid("recall.ttl", "recall.ttl must be positive"));
            }
            let secs = (ms as u64) / 1000;
            if !(MIN_TTL_SECS..=MAX_TTL_SECS).contains(&secs) {
                return Err(invalid(
                    "recall.ttl",
                    format!("recall.ttl must be between {MIN_TTL_SECS}s and {MAX_TTL_SECS}s"),
                ));
            }
            secs
        }
        None => DEFAULT_TTL_SECS,
    };

    let max_bytes = match raw.max_bytes.as_deref() {
        Some(text) => {
            let bytes = parse_bytes(text).map_err(|e| {
                invalid(
                    "recall.max_bytes",
                    format!("invalid recall.max_bytes: {}", e.detail),
                )
            })?;
            if bytes < 0 || !(MIN_MAX_BYTES..=MAX_MAX_BYTES).contains(&(bytes as u64)) {
                return Err(invalid(
                    "recall.max_bytes",
                    format!(
                        "recall.max_bytes must be between {MIN_MAX_BYTES} and {MAX_MAX_BYTES} bytes"
                    ),
                ));
            }
            bytes as u64
        }
        None => DEFAULT_MAX_BYTES,
    };

    Ok(Some(EffectiveRecall {
        mode: raw.mode,
        budget_tokens,
        keep_recent_turns,
        top_k,
        store: raw.store,
        ttl_secs,
        max_bytes,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_off_returns_none() {
        let off = RawRecallConfig::default();
        assert_eq!(
            resolve_recall(
                Some(off),
                DeploymentApi::Chat,
                Retention::Standard,
                Retention::Standard,
                Some(32768)
            )
            .unwrap(),
            None
        );
        assert_eq!(
            resolve_recall(
                None,
                DeploymentApi::Chat,
                Retention::Standard,
                Retention::Standard,
                Some(32768)
            )
            .unwrap(),
            None
        );
    }

    #[test]
    fn refuses_non_chat_apis() {
        let raw = RawRecallConfig {
            mode: RecallMode::Prompt,
            ..Default::default()
        };
        for api in [
            DeploymentApi::Decisions,
            DeploymentApi::Extractions,
            DeploymentApi::Embeddings,
            DeploymentApi::Videos,
        ] {
            let err = resolve_recall(
                Some(raw.clone()),
                api,
                Retention::Standard,
                Retention::Standard,
                Some(32768),
            )
            .unwrap_err();
            assert!(err.detail.contains("recall_unsupported_api"));
        }
    }

    #[test]
    fn refuses_budget_above_context_length() {
        let raw = RawRecallConfig {
            mode: RecallMode::Prompt,
            budget_tokens: Some(32768),
            ..Default::default()
        };
        let err = resolve_recall(
            Some(raw),
            DeploymentApi::Chat,
            Retention::Standard,
            Retention::Standard,
            Some(16384),
        )
        .unwrap_err();
        assert_eq!(err.path, "recall.budget_tokens");
    }

    #[test]
    fn refuses_files_under_zero_retention_but_allows_memory() {
        let files = RawRecallConfig {
            mode: RecallMode::Prompt,
            store: RecallStoreKind::Files,
            ..Default::default()
        };
        let err = resolve_recall(
            Some(files.clone()),
            DeploymentApi::Chat,
            Retention::Zero,
            Retention::Standard,
            Some(32768),
        )
        .unwrap_err();
        assert!(err.detail.contains("retention_zero:recall"));

        let host_err = resolve_recall(
            Some(files),
            DeploymentApi::Chat,
            Retention::Standard,
            Retention::Zero,
            Some(32768),
        )
        .unwrap_err();
        assert!(host_err.detail.contains("retention_zero:recall"));

        let mem = RawRecallConfig {
            mode: RecallMode::Prompt,
            store: RecallStoreKind::Memory,
            budget_tokens: Some(8192),
            ..Default::default()
        };
        let resolved = resolve_recall(
            Some(mem),
            DeploymentApi::Chat,
            Retention::Zero,
            Retention::Zero,
            Some(16384),
        )
        .unwrap()
        .unwrap();
        assert_eq!(resolved.budget_tokens, 8192);
        assert_eq!(resolved.store, RecallStoreKind::Memory);
    }

    #[test]
    fn parses_ttl_and_max_bytes() {
        let raw = RawRecallConfig {
            mode: RecallMode::Prompt,
            budget_tokens: Some(12000),
            keep_recent_turns: Some(4),
            top_k: Some(6),
            store: RecallStoreKind::Files,
            ttl: Some("12h".into()),
            max_bytes: Some("512MiB".into()),
        };
        let resolved = resolve_recall(
            Some(raw),
            DeploymentApi::Chat,
            Retention::Standard,
            Retention::Standard,
            Some(16384),
        )
        .unwrap()
        .unwrap();
        assert_eq!(resolved.ttl_secs, 12 * 3600);
        assert_eq!(resolved.max_bytes, 512 * 1024 * 1024);
        assert_eq!(resolved.keep_recent_turns, 4);
        assert_eq!(resolved.top_k, 6);
    }

    #[test]
    fn effective_snapshot_round_trips_recall_config() {
        let mut all: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/f2-deployment.json")).unwrap();
        all["deployment"]["recall"] = serde_json::json!({
            "mode": "prompt",
            "budget_tokens": 2048,
            "keep_recent_turns": 4,
            "top_k": 6,
            "store": "memory",
            "ttl": "12h",
            "max_bytes": "256MiB"
        });
        let resolved =
            crate::effective::resolve_effective(&all["deployment"], &all["host"]).unwrap();
        assert!(resolved.recall.is_some());
        let json = serde_json::to_string(&resolved).unwrap();
        let decoded = crate::effective::decode_effective_snapshot(&json).unwrap();
        assert_eq!(decoded, resolved);
    }
}
