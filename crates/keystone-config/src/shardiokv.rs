//! ADR 0059: opt-in external KV cache offload with Shardio KV (`shardiokv-daemon`).
//!
//! Off by default. When omitted or `mode: off`, `EffectiveDeployment.shardiokv`
//! is `None` and omitted from serialized snapshots so existing frozen revisions
//! and fingerprints remain byte-identical.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::effective::DeploymentApi;
use crate::engine_policy::Engine;
use crate::error::{ConfigError, ConfigErrorCode};
use crate::lmcache::{LmcacheMode, Retention};

pub const DEFAULT_POOL_MIB: u64 = 1024;
pub const MIN_POOL_MIB: u64 = 64;
pub const MAX_POOL_MIB: u64 = 1_048_576;

pub const DEFAULT_CHUNK_BLOCKS: u32 = 4;
pub const MIN_CHUNK_BLOCKS: u32 = 1;
pub const MAX_CHUNK_BLOCKS: u32 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShardioKvMode {
    #[default]
    Off,
    On,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShardioKvCodec {
    #[default]
    Turboquant35,
    Kvtc,
    Passthrough,
}

impl ShardioKvCodec {
    /// Wire-protocol `CodecId` name consumed by `shardiokv_vllm` and `shardiokv_sglang`.
    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Turboquant35 => "TurboQuant35",
            Self::Kvtc => "KvtcPerLayer",
            Self::Passthrough => "Passthrough",
        }
    }

    /// CLI value passed to `shardiokv-daemon --codec`.
    #[must_use]
    pub const fn daemon_flag(self) -> &'static str {
        match self {
            Self::Turboquant35 => "turboquant35",
            Self::Kvtc => "kvtc",
            Self::Passthrough => "passthrough",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawShardioKvConfig {
    #[serde(default)]
    pub mode: ShardioKvMode,
    #[serde(default)]
    pub codec: ShardioKvCodec,
    #[serde(default)]
    pub pool_mib: Option<u64>,
    #[serde(default)]
    pub per_salt_mib: Option<u64>,
    #[serde(default)]
    pub chunk_blocks: Option<u32>,
    #[serde(default)]
    pub l2_disk: Option<bool>,
    #[serde(default)]
    pub calib_path: Option<String>,
    #[serde(default)]
    pub daemon_bin: Option<String>,
}

/// Validated, normalized Shardio KV configuration stored inside `EffectiveDeployment`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveShardioKv {
    pub mode: ShardioKvMode,
    pub codec: ShardioKvCodec,
    pub pool_mib: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub per_salt_mib: Option<u64>,
    pub chunk_blocks: u32,
    pub l2_disk: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub calib_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daemon_bin: Option<String>,
}

impl EffectiveShardioKv {
    /// ADR 0059: host-RAM reservation (`pool_mib` L1 pool + 64 MiB daemon base RSS)
    /// applied by `keystone-store` placement and `keystone-agent` launch admission.
    #[must_use]
    pub fn host_charge(&self) -> crate::lmcache::LmcacheCharge {
        crate::lmcache::LmcacheCharge {
            pool_bytes: i64::try_from(self.pool_mib.saturating_mul(1024 * 1024))
                .unwrap_or(i64::MAX),
            overhead_bytes: 64 * 1024 * 1024,
            device_bytes: 0,
            held_kv_bytes: 0,
        }
    }
}

fn invalid(path: &str, detail: impl Into<String>) -> ConfigError {
    ConfigError::new(ConfigErrorCode::InvalidValue, path, detail)
}

fn validate_abs_path(path: &str, value: &str) -> Result<String, ConfigError> {
    if value.is_empty() || value.contains('\0') {
        return Err(invalid(path, format!("{path} must be a non-empty path")));
    }
    if !Path::new(value).is_absolute() {
        return Err(invalid(
            path,
            format!("{path} must be an absolute path, got `{value}`"),
        ));
    }
    Ok(value.to_owned())
}

/// Resolve and validate an optional deployment `shardiokv` block.
#[allow(clippy::too_many_arguments)]
pub fn resolve_shardiokv(
    raw: Option<RawShardioKvConfig>,
    engine: Engine,
    api: DeploymentApi,
    deployment_retention: Retention,
    host_retention: Retention,
    lmcache_mode: LmcacheMode,
    kv_transfer_config_set: bool,
) -> Result<Option<EffectiveShardioKv>, ConfigError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if raw.mode == ShardioKvMode::Off {
        return Ok(None);
    }

    if !matches!(engine, Engine::Vllm | Engine::Sglang) {
        return Err(invalid(
            "shardiokv.mode",
            format!(
                "shardiokv_unsupported_engine: Shardio KV is only supported for `vllm` and \
                 `sglang` profiles, not `{}`",
                engine.name()
            ),
        ));
    }

    if !matches!(
        api,
        DeploymentApi::Chat | DeploymentApi::Decisions | DeploymentApi::Extractions
    ) {
        return Err(invalid(
            "shardiokv.mode",
            format!(
                "shardiokv_unsupported_api: Shardio KV is only supported for generative APIs \
                 (`chat`, `decisions`, `extractions`), not `api: {}`",
                api.name()
            ),
        ));
    }

    if deployment_retention == Retention::Zero || host_retention == Retention::Zero {
        return Err(invalid(
            "shardiokv.mode",
            "retention_zero:shardiokv: `retention: zero` refuses `shardiokv.mode: on`; \
             use `mode: off`",
        ));
    }

    if lmcache_mode == LmcacheMode::Required {
        return Err(invalid(
            "shardiokv.mode",
            "shardiokv_lmcache_conflict: `shardiokv.mode: on` cannot be combined with \
             `lmcache: required`; set `lmcache: off` or `lmcache: auto`",
        ));
    }

    if engine == Engine::Vllm && kv_transfer_config_set {
        return Err(invalid(
            "shardiokv.mode",
            "shardiokv_kv_transfer_conflict: `shardiokv.mode: on` cannot be combined with an \
             explicit `--kv-transfer-config` in engine_args or extra_args",
        ));
    }

    let pool_mib = raw.pool_mib.unwrap_or(DEFAULT_POOL_MIB);
    if !(MIN_POOL_MIB..=MAX_POOL_MIB).contains(&pool_mib) {
        return Err(invalid(
            "shardiokv.pool_mib",
            format!(
                "shardiokv.pool_mib must be between {MIN_POOL_MIB} and {MAX_POOL_MIB}, got {pool_mib}"
            ),
        ));
    }

    let per_salt_mib = match raw.per_salt_mib {
        Some(limit) => {
            if limit == 0 || limit > pool_mib {
                return Err(invalid(
                    "shardiokv.per_salt_mib",
                    format!(
                        "shardiokv.per_salt_mib must be between 1 and pool_mib ({pool_mib}), got {limit}"
                    ),
                ));
            }
            Some(limit)
        }
        None => None,
    };

    let chunk_blocks = raw.chunk_blocks.unwrap_or(DEFAULT_CHUNK_BLOCKS);
    if !(MIN_CHUNK_BLOCKS..=MAX_CHUNK_BLOCKS).contains(&chunk_blocks) {
        return Err(invalid(
            "shardiokv.chunk_blocks",
            format!(
                "shardiokv.chunk_blocks must be between {MIN_CHUNK_BLOCKS} and {MAX_CHUNK_BLOCKS}, got {chunk_blocks}"
            ),
        ));
    }

    let calib_path = match (raw.codec, raw.calib_path.as_deref()) {
        (ShardioKvCodec::Kvtc, Some(path)) => {
            Some(validate_abs_path("shardiokv.calib_path", path)?)
        }
        (ShardioKvCodec::Kvtc, None) => {
            return Err(invalid(
                "shardiokv.calib_path",
                "shardiokv.calib_path is required when `shardiokv.codec` is `kvtc`",
            ));
        }
        (_, Some(_)) => {
            return Err(invalid(
                "shardiokv.calib_path",
                "shardiokv.calib_path is only valid when `shardiokv.codec` is `kvtc`",
            ));
        }
        (_, None) => None,
    };

    let daemon_bin = raw
        .daemon_bin
        .as_deref()
        .map(|p| validate_abs_path("shardiokv.daemon_bin", p))
        .transpose()?;

    Ok(Some(EffectiveShardioKv {
        mode: raw.mode,
        codec: raw.codec,
        pool_mib,
        per_salt_mib,
        chunk_blocks,
        l2_disk: raw.l2_disk.unwrap_or(false),
        calib_path,
        daemon_bin,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on_config() -> RawShardioKvConfig {
        RawShardioKvConfig {
            mode: ShardioKvMode::On,
            ..Default::default()
        }
    }

    #[test]
    fn defaults_off_returns_none() {
        assert_eq!(
            resolve_shardiokv(
                None,
                Engine::Vllm,
                DeploymentApi::Chat,
                Retention::Standard,
                Retention::Standard,
                LmcacheMode::Auto,
                false,
            )
            .unwrap(),
            None
        );
        assert_eq!(
            resolve_shardiokv(
                Some(RawShardioKvConfig::default()),
                Engine::Vllm,
                DeploymentApi::Chat,
                Retention::Zero,
                Retention::Zero,
                LmcacheMode::Required,
                true,
            )
            .unwrap(),
            None
        );
    }

    #[test]
    fn refuses_unsupported_engines() {
        for engine in [Engine::Llamacpp, Engine::Tensorfold, Engine::Custom] {
            let err = resolve_shardiokv(
                Some(on_config()),
                engine,
                DeploymentApi::Chat,
                Retention::Standard,
                Retention::Standard,
                LmcacheMode::Auto,
                false,
            )
            .unwrap_err();
            assert!(err.detail.contains("shardiokv_unsupported_engine"));
        }
    }

    #[test]
    fn refuses_unsupported_apis() {
        for api in [DeploymentApi::Embeddings, DeploymentApi::Videos] {
            let err = resolve_shardiokv(
                Some(on_config()),
                Engine::Vllm,
                api,
                Retention::Standard,
                Retention::Standard,
                LmcacheMode::Auto,
                false,
            )
            .unwrap_err();
            assert!(err.detail.contains("shardiokv_unsupported_api"));
        }
    }

    #[test]
    fn refuses_under_zero_retention_deployment_and_host() {
        let dep_err = resolve_shardiokv(
            Some(on_config()),
            Engine::Vllm,
            DeploymentApi::Chat,
            Retention::Zero,
            Retention::Standard,
            LmcacheMode::Auto,
            false,
        )
        .unwrap_err();
        assert!(dep_err.detail.contains("retention_zero:shardiokv"));

        let host_err = resolve_shardiokv(
            Some(on_config()),
            Engine::Sglang,
            DeploymentApi::Chat,
            Retention::Standard,
            Retention::Zero,
            LmcacheMode::Auto,
            false,
        )
        .unwrap_err();
        assert!(host_err.detail.contains("retention_zero:shardiokv"));
    }

    #[test]
    fn refuses_lmcache_required_and_existing_kv_transfer_config() {
        let lm_err = resolve_shardiokv(
            Some(on_config()),
            Engine::Vllm,
            DeploymentApi::Chat,
            Retention::Standard,
            Retention::Standard,
            LmcacheMode::Required,
            false,
        )
        .unwrap_err();
        assert!(lm_err.detail.contains("shardiokv_lmcache_conflict"));

        let kv_err = resolve_shardiokv(
            Some(on_config()),
            Engine::Vllm,
            DeploymentApi::Chat,
            Retention::Standard,
            Retention::Standard,
            LmcacheMode::Auto,
            true,
        )
        .unwrap_err();
        assert!(kv_err.detail.contains("shardiokv_kv_transfer_conflict"));
    }

    #[test]
    fn validates_pool_per_salt_chunk_blocks_and_calib_path() {
        // pool_mib too small
        let err = resolve_shardiokv(
            Some(RawShardioKvConfig {
                pool_mib: Some(32),
                ..on_config()
            }),
            Engine::Vllm,
            DeploymentApi::Chat,
            Retention::Standard,
            Retention::Standard,
            LmcacheMode::Auto,
            false,
        )
        .unwrap_err();
        assert_eq!(err.path, "shardiokv.pool_mib");

        // per_salt_mib > pool_mib
        let err = resolve_shardiokv(
            Some(RawShardioKvConfig {
                pool_mib: Some(256),
                per_salt_mib: Some(512),
                ..on_config()
            }),
            Engine::Vllm,
            DeploymentApi::Chat,
            Retention::Standard,
            Retention::Standard,
            LmcacheMode::Auto,
            false,
        )
        .unwrap_err();
        assert_eq!(err.path, "shardiokv.per_salt_mib");

        // chunk_blocks out of range
        let err = resolve_shardiokv(
            Some(RawShardioKvConfig {
                chunk_blocks: Some(0),
                ..on_config()
            }),
            Engine::Vllm,
            DeploymentApi::Chat,
            Retention::Standard,
            Retention::Standard,
            LmcacheMode::Auto,
            false,
        )
        .unwrap_err();
        assert_eq!(err.path, "shardiokv.chunk_blocks");

        // kvtc requires absolute calib_path
        let err = resolve_shardiokv(
            Some(RawShardioKvConfig {
                codec: ShardioKvCodec::Kvtc,
                ..on_config()
            }),
            Engine::Vllm,
            DeploymentApi::Chat,
            Retention::Standard,
            Retention::Standard,
            LmcacheMode::Auto,
            false,
        )
        .unwrap_err();
        assert_eq!(err.path, "shardiokv.calib_path");

        let err = resolve_shardiokv(
            Some(RawShardioKvConfig {
                codec: ShardioKvCodec::Kvtc,
                calib_path: Some("relative.skvcalib".into()),
                ..on_config()
            }),
            Engine::Vllm,
            DeploymentApi::Chat,
            Retention::Standard,
            Retention::Standard,
            LmcacheMode::Auto,
            false,
        )
        .unwrap_err();
        assert_eq!(err.path, "shardiokv.calib_path");

        // turboquant35 refuses calib_path
        let err = resolve_shardiokv(
            Some(RawShardioKvConfig {
                codec: ShardioKvCodec::Turboquant35,
                calib_path: Some("/var/lib/keystone/calib.skvcalib".into()),
                ..on_config()
            }),
            Engine::Vllm,
            DeploymentApi::Chat,
            Retention::Standard,
            Retention::Standard,
            LmcacheMode::Auto,
            false,
        )
        .unwrap_err();
        assert_eq!(err.path, "shardiokv.calib_path");

        // valid kvtc config
        let ok = resolve_shardiokv(
            Some(RawShardioKvConfig {
                mode: ShardioKvMode::On,
                codec: ShardioKvCodec::Kvtc,
                pool_mib: Some(2048),
                per_salt_mib: Some(512),
                chunk_blocks: Some(4),
                l2_disk: Some(true),
                calib_path: Some("/var/lib/keystone/qwen3.skvcalib".into()),
                daemon_bin: Some("/usr/local/bin/shardiokv-daemon".into()),
            }),
            Engine::Vllm,
            DeploymentApi::Chat,
            Retention::Standard,
            Retention::Standard,
            LmcacheMode::Auto,
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(ok.codec.wire_name(), "KvtcPerLayer");
        assert_eq!(ok.codec.daemon_flag(), "kvtc");
        assert_eq!(ok.pool_mib, 2048);
        assert_eq!(ok.per_salt_mib, Some(512));
        assert!(ok.l2_disk);
    }

    #[test]
    fn effective_snapshot_round_trips_shardiokv_config() {
        let mut all: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/f2-deployment.json")).unwrap();
        let baseline =
            crate::effective::resolve_effective(&all["deployment"], &all["host"]).unwrap();
        let baseline_json = serde_json::to_string(&baseline).unwrap();

        // Explicit `mode: off` produces byte-identical snapshot encoding.
        all["deployment"]["shardiokv"] = serde_json::json!({ "mode": "off" });
        let off = crate::effective::resolve_effective(&all["deployment"], &all["host"]).unwrap();
        assert_eq!(serde_json::to_string(&off).unwrap(), baseline_json);
        assert!(off.shardiokv.is_none());

        // `mode: on` with kvtc + all optional fields round-trips through decode_effective_snapshot.
        all["deployment"]["shardiokv"] = serde_json::json!({
            "mode": "on",
            "codec": "kvtc",
            "pool_mib": 2048,
            "per_salt_mib": 512,
            "chunk_blocks": 4,
            "l2_disk": true,
            "calib_path": "/var/lib/keystone/qwen3.skvcalib",
            "daemon_bin": "/usr/local/bin/shardiokv-daemon"
        });
        let resolved =
            crate::effective::resolve_effective(&all["deployment"], &all["host"]).unwrap();
        let skv = resolved.shardiokv.as_ref().unwrap();
        let charge = skv.host_charge();
        assert_eq!(charge.pool_bytes, 2048 * 1024 * 1024);
        assert_eq!(charge.overhead_bytes, 64 * 1024 * 1024);
        let json = serde_json::to_string(&resolved).unwrap();
        let decoded = crate::effective::decode_effective_snapshot(&json).unwrap();
        assert_eq!(decoded, resolved);
    }
}
