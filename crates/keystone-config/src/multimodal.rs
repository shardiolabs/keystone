//! ADR 0062: explicit multimodal input contract for `api: chat` deployments
//! (`engine_config.multimodal`), staged capability constants, and intrinsic
//! validation helpers.

use crate::error::{ConfigError, ConfigErrorCode};
use keystone_domain::launch::{ImageInputSettings, MultimodalSettings};
use serde::Deserialize;

/// ADR 0062 §8 / ADR 0017: host capability required to place or launch a
/// deployment whose frozen revision declares `engine_config.multimodal`.
pub const HOST_CAPABILITY: &str = "chat_multimodal_v1";

/// Typed placement/preflight refusal code when a host has not advertised
/// [`HOST_CAPABILITY`].
pub const HOST_CAPABILITY_MISSING: &str = "host_capability_missing:chat_multimodal_v1";

/// ADR 0062 §11: staged gate enabling runtime execution and capability
/// advertisement of opted-in `engine_config.multimodal` deployments once
/// Slices 1–3 (schema/gates, checkpoint/adapter checks, closed content
/// grammar, ingress checks, and content-free error mapping) are in place.
pub const RUNTIME_EXECUTION_IMPLEMENTED: bool = true;

/// ADR 0062 §1: inclusive bounds on `multimodal.images.max_per_prompt`.
pub const MAX_PER_PROMPT_MIN: u32 = 1;
pub const MAX_PER_PROMPT_MAX: u32 = 64;

/// ADR 0062 §1: inclusive bounds on `multimodal.images.{min_tokens,max_tokens}`
/// (llama.cpp `--image-min-tokens` / `--image-max-tokens`).
pub const IMAGE_TOKENS_MIN: u32 = 1;
pub const IMAGE_TOKENS_MAX: u32 = 16_384;

/// Raw YAML/JSON form of `engine_config.multimodal.images`: boolean shorthand
/// (`true`/`false`) or explicit object with optional bounds.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum RawImageInput {
    Boolean(bool),
    Detailed(RawImageInputDetailed),
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawImageInputDetailed {
    pub enabled: bool,
    #[serde(default)]
    pub max_per_prompt: Option<u32>,
    #[serde(default)]
    pub min_tokens: Option<u32>,
    #[serde(default)]
    pub max_tokens: Option<u32>,
}

/// Raw YAML/JSON form of `engine_config.multimodal`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawMultimodal {
    pub images: RawImageInput,
}

fn invalid(path: &str, message: impl Into<String>) -> ConfigError {
    ConfigError::new(ConfigErrorCode::InvalidValue, path, message)
}

/// Normalize and validate intrinsic (engine-independent) `engine_config.multimodal`
/// rules (ADR 0062 §1). Used by both command fingerprinting (`declared_engine_config`)
/// and full resolution (`normalize_engine_config`) so boolean shorthand and detailed
/// syntax produce identical canonical identity.
pub fn normalize_intrinsic(raw: &RawMultimodal) -> Result<MultimodalSettings, ConfigError> {
    let images = match &raw.images {
        RawImageInput::Boolean(enabled) => ImageInputSettings {
            enabled: *enabled,
            max_per_prompt: None,
            min_tokens: None,
            max_tokens: None,
        },
        RawImageInput::Detailed(detail) => ImageInputSettings {
            enabled: detail.enabled,
            max_per_prompt: detail.max_per_prompt,
            min_tokens: detail.min_tokens,
            max_tokens: detail.max_tokens,
        },
    };
    if !images.enabled {
        if images.max_per_prompt.is_some() {
            return Err(invalid(
                "engine_config.multimodal.images.max_per_prompt",
                "max_per_prompt cannot be set when images.enabled is false",
            ));
        }
        if images.min_tokens.is_some() {
            return Err(invalid(
                "engine_config.multimodal.images.min_tokens",
                "min_tokens cannot be set when images.enabled is false",
            ));
        }
        if images.max_tokens.is_some() {
            return Err(invalid(
                "engine_config.multimodal.images.max_tokens",
                "max_tokens cannot be set when images.enabled is false",
            ));
        }
        return Ok(MultimodalSettings { images });
    }
    if let Some(limit) = images.max_per_prompt {
        if !(MAX_PER_PROMPT_MIN..=MAX_PER_PROMPT_MAX).contains(&limit) {
            return Err(invalid(
                "engine_config.multimodal.images.max_per_prompt",
                format!(
                    "max_per_prompt must be between {MAX_PER_PROMPT_MIN} and {MAX_PER_PROMPT_MAX}"
                ),
            ));
        }
    }
    if let Some(min_tokens) = images.min_tokens {
        if !(IMAGE_TOKENS_MIN..=IMAGE_TOKENS_MAX).contains(&min_tokens) {
            return Err(invalid(
                "engine_config.multimodal.images.min_tokens",
                format!("min_tokens must be between {IMAGE_TOKENS_MIN} and {IMAGE_TOKENS_MAX}"),
            ));
        }
    }
    if let Some(max_tokens) = images.max_tokens {
        if !(IMAGE_TOKENS_MIN..=IMAGE_TOKENS_MAX).contains(&max_tokens) {
            return Err(invalid(
                "engine_config.multimodal.images.max_tokens",
                format!("max_tokens must be between {IMAGE_TOKENS_MIN} and {IMAGE_TOKENS_MAX}"),
            ));
        }
    }
    if let (Some(min_tokens), Some(max_tokens)) = (images.min_tokens, images.max_tokens) {
        if min_tokens > max_tokens {
            return Err(invalid(
                "engine_config.multimodal.images.min_tokens",
                format!("min_tokens ({min_tokens}) must be <= max_tokens ({max_tokens})"),
            ));
        }
    }
    Ok(MultimodalSettings { images })
}
