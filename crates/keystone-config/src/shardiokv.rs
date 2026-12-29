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

pub const MIN_L2_MAX_MIB: u64 = 1;
pub const MAX_L2_MAX_MIB: u64 = 16_777_216;

pub const DEFAULT_CHUNK_BLOCKS: u32 = 4;
pub const MIN_CHUNK_BLOCKS: u32 = 1;
pub const MAX_CHUNK_BLOCKS: u32 = 64;

pub const MIN_PEER_TIMEOUT_MS: u64 = 100;
pub const MAX_PEER_TIMEOUT_MS: u64 = 60_000;
pub const MAX_PEERS: usize = 64;

/// ADR 0059 / ADR 0017: remote host capability required to launch deployments
/// with `shardiokv.mode: on` (including A1 durable L2 / peer pools and A2 peer
/// TLS/mTLS).
pub const HOST_CAPABILITY: &str = "shardiokv_v1";
pub const HOST_CAPABILITY_MISSING: &str = "host_capability_missing:shardiokv_v1";

const fn is_false(v: &bool) -> bool {
    !*v
}

const fn is_true(v: &bool) -> bool {
    *v
}

const fn default_true() -> bool {
    true
}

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
    Fp8,
    Turboquant25,
    Kvtc,
    Passthrough,
}

impl ShardioKvCodec {
    /// Wire-protocol `CodecId` name consumed by `shardiokv_vllm` and `shardiokv_sglang`.
    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Turboquant35 => "TurboQuant35",
            Self::Fp8 => "Fp8E4m3",
            Self::Turboquant25 => "TurboQuant25",
            Self::Kvtc => "KvtcPerLayer",
            Self::Passthrough => "Passthrough",
        }
    }

    /// CLI value passed to `shardiokv serve --codec`.
    #[must_use]
    pub const fn daemon_flag(self) -> &'static str {
        match self {
            Self::Turboquant35 => "turboquant35",
            Self::Fp8 => "fp8",
            Self::Turboquant25 => "turboquant25",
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
    pub l2_max_mib: Option<u64>,
    #[serde(default)]
    pub l2_durable: Option<bool>,
    #[serde(default)]
    pub l2_dir: Option<String>,
    #[serde(default)]
    pub peer_listen: Option<String>,
    #[serde(default)]
    pub peers: Vec<String>,
    #[serde(default)]
    pub peer_token_file: Option<String>,
    #[serde(default)]
    pub peer_timeout_ms: Option<u64>,
    #[serde(default)]
    pub peer_promote: Option<bool>,
    #[serde(default)]
    pub peer_tls_cert: Option<String>,
    #[serde(default)]
    pub peer_tls_key: Option<String>,
    #[serde(default)]
    pub peer_tls_ca: Option<String>,
    #[serde(default)]
    pub peer_tls_server_name: Option<String>,
    #[serde(default)]
    pub calib_path: Option<String>,
    #[serde(default)]
    pub daemon_bin: Option<String>,
}

/// Validated, normalized Shardio KV configuration stored inside `EffectiveDeployment`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectiveShardioKv {
    pub mode: ShardioKvMode,
    pub codec: ShardioKvCodec,
    pub pool_mib: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub per_salt_mib: Option<u64>,
    pub chunk_blocks: u32,
    pub l2_disk: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub l2_max_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub l2_durable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub l2_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_listen: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_token_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_timeout_ms: Option<u64>,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub peer_promote: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_tls_cert: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_tls_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_tls_ca: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_tls_server_name: Option<String>,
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
    let p = Path::new(value);
    if !p.is_absolute() {
        return Err(invalid(
            path,
            format!("{path} must be an absolute path, got `{value}`"),
        ));
    }
    if p.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(invalid(
            path,
            format!("{path} must not contain `..` path components, got `{value}`"),
        ));
    }
    Ok(value.to_owned())
}

fn validate_peer_listen(prefix: &str, value: &str) -> Result<String, ConfigError> {
    let field = format!("{prefix}.peer_listen");
    let addr: std::net::SocketAddr = value.parse().map_err(|_| {
        invalid(
            &field,
            format!("{field} must be a valid `ip:port` socket address, got `{value}`"),
        )
    })?;
    if addr.port() == 0 {
        return Err(invalid(&field, format!("{field} port must be non-zero")));
    }
    Ok(value.to_owned())
}

fn validate_peer_endpoint(prefix: &str, value: &str) -> Result<String, ConfigError> {
    let field = format!("{prefix}.peers");
    if value.is_empty()
        || value.contains('\0')
        || value.chars().any(char::is_whitespace)
        || value.starts_with('-')
    {
        return Err(invalid(
            &field,
            format!("invalid peer address `{value}`; expected `host:port`"),
        ));
    }
    let (host, port_str) = if let Some(rest) = value.strip_prefix('[') {
        let Some((h, tail)) = rest.split_once("]:") else {
            return Err(invalid(
                &field,
                format!("invalid IPv6 peer address `{value}`; expected `[host]:port`"),
            ));
        };
        if h.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(invalid(
                &field,
                format!("bracketed peer host `{value}` must be a valid IPv6 address"),
            ));
        }
        (h, tail)
    } else {
        let Some((h, p)) = value.rsplit_once(':') else {
            return Err(invalid(
                &field,
                format!("invalid peer address `{value}`; expected `host:port`"),
            ));
        };
        if h.contains(':') {
            return Err(invalid(
                &field,
                format!("IPv6 peer address `{value}` must bracket the host as `[host]:port`"),
            ));
        }
        (h, p)
    };
    if host.is_empty() {
        return Err(invalid(
            &field,
            format!("peer address `{value}` must include a non-empty host"),
        ));
    }
    let port: u16 = port_str.parse().map_err(|_| {
        invalid(
            &field,
            format!("peer address `{value}` must include a valid TCP port (1..=65535)"),
        )
    })?;
    if port == 0 {
        return Err(invalid(
            &field,
            format!("peer address `{value}` port must be non-zero"),
        ));
    }
    Ok(value.to_owned())
}

fn is_valid_rustls_server_name(value: &str) -> bool {
    // Matches `rustls_pki_types::ServerName::try_from` (v1.16.0, used by `shardiokv`):
    // either an unbracketed IPv4/IPv6 address or a valid DNS name (1..=253 bytes,
    // labels 1..=63 bytes of ASCII alphanumeric / `_` / interior `-`, optional
    // trailing `.`, final label neither all-numeric nor `0x` hex).
    if value.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }

    #[derive(Clone, Copy)]
    enum LabelState {
        Start,
        NonNumeric,
        AllNumeric,
        Zero,
        HexNumber,
        EndsInHyphen,
    }

    const MAX_LABEL_LENGTH: usize = 63;
    const MAX_NAME_LENGTH: usize = 253;

    let input = value.as_bytes();
    if input.is_empty() || input.len() > MAX_NAME_LENGTH {
        return false;
    }

    let mut start = 0;
    let mut state = LabelState::Start;
    let mut idx = 0;
    loop {
        let ch = if idx < input.len() {
            Some(input[idx])
        } else {
            None
        };
        match ch {
            Some(c @ (b'a'..=b'z' | b'A'..=b'Z' | b'_')) => {
                state = match (state, c) {
                    (LabelState::Zero, b'x' | b'X') => LabelState::HexNumber,
                    (LabelState::HexNumber, b'a'..=b'f' | b'A'..=b'F') => LabelState::HexNumber,
                    _ => LabelState::NonNumeric,
                };
            }
            Some(c @ b'0'..=b'9') => {
                state = match state {
                    LabelState::Start if c == b'0' => LabelState::Zero,
                    LabelState::Start | LabelState::AllNumeric | LabelState::Zero => {
                        LabelState::AllNumeric
                    }
                    LabelState::HexNumber => LabelState::HexNumber,
                    LabelState::NonNumeric | LabelState::EndsInHyphen => LabelState::NonNumeric,
                };
            }
            Some(b'.') | None => {
                let len = idx - start;
                if len == 0 || len > MAX_LABEL_LENGTH || matches!(state, LabelState::EndsInHyphen) {
                    return false;
                }
                if idx + 1 >= input.len() {
                    break;
                }
                idx += 1;
                start = idx;
                state = LabelState::Start;
                continue;
            }
            Some(b'-') => {
                if idx == start {
                    return false;
                }
                state = LabelState::EndsInHyphen;
            }
            _ => return false,
        }
        idx += 1;
    }

    !matches!(
        state,
        LabelState::AllNumeric | LabelState::Zero | LabelState::HexNumber
    )
}

fn extract_peer_host(endpoint: &str) -> &str {
    if let Some(rest) = endpoint.strip_prefix('[') {
        rest.split_once("]:").map(|(h, _)| h).unwrap_or(endpoint)
    } else {
        endpoint
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(endpoint)
    }
}

fn validate_peer_tls_server_name(prefix: &str, value: &str) -> Result<String, ConfigError> {
    let field = format!("{prefix}.peer_tls_server_name");
    if !is_valid_rustls_server_name(value) {
        return Err(invalid(
            &field,
            format!(
                "{field} must be a valid DNS name or IP address accepted by rustls, got `{value}`"
            ),
        ));
    }
    Ok(value.to_owned())
}

/// Validate and normalize an optional deployment `shardiokv` block using only
/// intrinsic deployment fields (no host or runtime profile context).
///
/// Used by `deployment_command_fingerprint` so idempotency replay distinguishes
/// changes to `shardiokv` (including `peer_tls_*`) while leaving omitted or
/// `mode: off` commands byte-identical.
pub fn resolve_shardiokv_intrinsic(
    raw: Option<RawShardioKvConfig>,
    api: DeploymentApi,
    deployment_retention: Retention,
    lmcache_mode: LmcacheMode,
) -> Result<Option<EffectiveShardioKv>, ConfigError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if raw.mode == ShardioKvMode::Off {
        return Ok(None);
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

    if deployment_retention == Retention::Zero {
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

    normalize_shardiokv_fields(raw)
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

    normalize_shardiokv_fields(raw)
}

fn normalize_shardiokv_fields(
    raw: RawShardioKvConfig,
) -> Result<Option<EffectiveShardioKv>, ConfigError> {
    normalize_shardiokv_fields_at("shardiokv", raw)
}

/// Shared field normalization for both legacy `shardiokv:` and generic `cache:`
/// (with `prefix` naming the error path root, e.g. `"shardiokv"` or `"cache"`).
pub(crate) fn normalize_shardiokv_fields_at(
    prefix: &str,
    raw: RawShardioKvConfig,
) -> Result<Option<EffectiveShardioKv>, ConfigError> {
    let field = |name: &str| format!("{prefix}.{name}");
    let pool_mib = raw.pool_mib.unwrap_or(DEFAULT_POOL_MIB);
    if !(MIN_POOL_MIB..=MAX_POOL_MIB).contains(&pool_mib) {
        let p = field("pool_mib");
        return Err(invalid(
            &p,
            format!("{p} must be between {MIN_POOL_MIB} and {MAX_POOL_MIB}, got {pool_mib}"),
        ));
    }

    let l2_durable = raw.l2_durable.unwrap_or(false);
    let l2_dir_path = field("l2_dir");
    let l2_dir = raw
        .l2_dir
        .as_deref()
        .map(|p| validate_abs_path(&l2_dir_path, p))
        .transpose()?;
    if l2_durable && raw.l2_disk == Some(false) {
        let p = field("l2_durable");
        return Err(invalid(
            &p,
            format!("{p}: true conflicts with `{prefix}.l2_disk: false`"),
        ));
    }
    if l2_dir.is_some() && raw.l2_disk == Some(false) {
        return Err(invalid(
            &l2_dir_path,
            format!("{l2_dir_path} conflicts with `{prefix}.l2_disk: false`"),
        ));
    }
    let l2_disk = raw.l2_disk.unwrap_or(l2_durable || l2_dir.is_some());

    let l2_max_mib = match raw.l2_max_mib {
        Some(limit) => {
            let p = field("l2_max_mib");
            if !l2_disk {
                return Err(invalid(
                    &p,
                    format!("{p} requires L2 disk storage (`l2_disk: true`, `l2_durable: true`, or `l2_dir`)"),
                ));
            }
            if !(MIN_L2_MAX_MIB..=MAX_L2_MAX_MIB).contains(&limit) {
                return Err(invalid(
                    &p,
                    format!(
                        "{p} must be between {MIN_L2_MAX_MIB} and {MAX_L2_MAX_MIB}, got {limit}"
                    ),
                ));
            }
            Some(limit)
        }
        None => None,
    };

    let per_salt_cap = pool_mib.saturating_add(l2_max_mib.unwrap_or(0));
    let per_salt_mib = match raw.per_salt_mib {
        Some(limit) => {
            if limit == 0 || limit > per_salt_cap {
                let p = field("per_salt_mib");
                return Err(invalid(
                    &p,
                    format!("{p} must be between 1 and {per_salt_cap} MiB, got {limit}"),
                ));
            }
            Some(limit)
        }
        None => None,
    };

    let chunk_blocks = raw.chunk_blocks.unwrap_or(DEFAULT_CHUNK_BLOCKS);
    if !(MIN_CHUNK_BLOCKS..=MAX_CHUNK_BLOCKS).contains(&chunk_blocks) {
        let p = field("chunk_blocks");
        return Err(invalid(
            &p,
            format!(
                "{p} must be between {MIN_CHUNK_BLOCKS} and {MAX_CHUNK_BLOCKS}, got {chunk_blocks}"
            ),
        ));
    }

    let peer_listen = raw
        .peer_listen
        .as_deref()
        .map(|v| validate_peer_listen(prefix, v))
        .transpose()?;
    if raw.peers.len() > MAX_PEERS {
        let p = field("peers");
        return Err(invalid(
            &p,
            format!(
                "{p} supports at most {MAX_PEERS} entries, got {}",
                raw.peers.len()
            ),
        ));
    }
    let mut peers = Vec::with_capacity(raw.peers.len());
    let mut seen_peers = std::collections::BTreeSet::new();
    for peer in &raw.peers {
        let validated = validate_peer_endpoint(prefix, peer)?;
        if !seen_peers.insert(validated.clone()) {
            let p = field("peers");
            return Err(invalid(
                &p,
                format!("duplicate peer address `{validated}` in {p}"),
            ));
        }
        peers.push(validated);
    }
    let peer_enabled = peer_listen.is_some() || !peers.is_empty();

    let peer_token_path = field("peer_token_file");
    let peer_token_file = match (peer_enabled, raw.peer_token_file.as_deref()) {
        (true, Some(path)) => Some(validate_abs_path(&peer_token_path, path)?),
        (true, None) => {
            return Err(invalid(
                &peer_token_path,
                format!(
                    "{peer_token_path} is required when `peer_listen` or `peers` is configured"
                ),
            ));
        }
        (false, Some(_)) => {
            return Err(invalid(
                &peer_token_path,
                format!(
                    "{peer_token_path} is only valid when `peer_listen` or `peers` is configured"
                ),
            ));
        }
        (false, None) => None,
    };

    let peer_timeout_path = field("peer_timeout_ms");
    let peer_timeout_ms = match (peer_enabled, raw.peer_timeout_ms) {
        (true, Some(ms)) => {
            if !(MIN_PEER_TIMEOUT_MS..=MAX_PEER_TIMEOUT_MS).contains(&ms) {
                return Err(invalid(
                    &peer_timeout_path,
                    format!(
                        "{peer_timeout_path} must be between {MIN_PEER_TIMEOUT_MS} and {MAX_PEER_TIMEOUT_MS}, got {ms}"
                    ),
                ));
            }
            Some(ms)
        }
        (true, None) => None,
        (false, Some(_)) => {
            return Err(invalid(
                &peer_timeout_path,
                format!(
                    "{peer_timeout_path} is only valid when `peer_listen` or `peers` is configured"
                ),
            ));
        }
        (false, None) => None,
    };

    let peer_promote = match (peer_enabled, raw.peer_promote) {
        (true, Some(v)) => v,
        (true, None) => true,
        (false, Some(_)) => {
            let p = field("peer_promote");
            return Err(invalid(
                &p,
                format!("{p} is only valid when `peer_listen` or `peers` is configured"),
            ));
        }
        (false, None) => true,
    };

    let first_peer_tls_field = if raw.peer_tls_cert.is_some() {
        Some(field("peer_tls_cert"))
    } else if raw.peer_tls_key.is_some() {
        Some(field("peer_tls_key"))
    } else if raw.peer_tls_ca.is_some() {
        Some(field("peer_tls_ca"))
    } else if raw.peer_tls_server_name.is_some() {
        Some(field("peer_tls_server_name"))
    } else {
        None
    };
    let any_peer_tls = first_peer_tls_field.is_some();
    if let Some(tls_field) = first_peer_tls_field.filter(|_| !peer_enabled) {
        return Err(invalid(
            &tls_field,
            format!("{prefix}.peer_tls_* options are only valid when `peer_listen` or `peers` is configured"),
        ));
    }
    let cert_path = field("peer_tls_cert");
    let key_path = field("peer_tls_key");
    let ca_path = field("peer_tls_ca");
    let sni_path = field("peer_tls_server_name");
    let peer_tls_cert = raw
        .peer_tls_cert
        .as_deref()
        .map(|p| validate_abs_path(&cert_path, p))
        .transpose()?;
    let peer_tls_key = raw
        .peer_tls_key
        .as_deref()
        .map(|p| validate_abs_path(&key_path, p))
        .transpose()?;
    let peer_tls_ca = raw
        .peer_tls_ca
        .as_deref()
        .map(|p| validate_abs_path(&ca_path, p))
        .transpose()?;
    let peer_tls_server_name = raw
        .peer_tls_server_name
        .as_deref()
        .map(|v| validate_peer_tls_server_name(prefix, v))
        .transpose()?;
    if peer_tls_cert.is_some() != peer_tls_key.is_some() {
        let missing_field = if peer_tls_cert.is_some() {
            &key_path
        } else {
            &cert_path
        };
        return Err(invalid(
            missing_field,
            format!("{cert_path} and {key_path} must be set together"),
        ));
    }
    if any_peer_tls && peer_listen.is_some() && peer_tls_cert.is_none() {
        return Err(invalid(
            &cert_path,
            format!("{cert_path} and {key_path} are required when peer TLS is enabled with `peer_listen`"),
        ));
    }
    if any_peer_tls && !peers.is_empty() && peer_tls_ca.is_none() {
        return Err(invalid(
            &ca_path,
            format!("{ca_path} is required when peer TLS is enabled with outbound `peers`"),
        ));
    }
    if peer_tls_server_name.is_some() && (peers.is_empty() || peer_tls_ca.is_none()) {
        return Err(invalid(
            &sni_path,
            format!("{sni_path} requires outbound `peers` and `peer_tls_ca`"),
        ));
    }
    if any_peer_tls && peer_tls_server_name.is_none() {
        let peers_field = field("peers");
        for peer in &peers {
            let host = extract_peer_host(peer);
            if !is_valid_rustls_server_name(host) {
                return Err(invalid(
                    &peers_field,
                    format!(
                        "peer `{peer}` host `{host}` is not a valid TLS DNS name or IP address; fix the host or set `{sni_path}`"
                    ),
                ));
            }
        }
    }

    let calib_field = field("calib_path");
    let calib_path = match (raw.codec, raw.calib_path.as_deref()) {
        (ShardioKvCodec::Kvtc, Some(path)) => Some(validate_abs_path(&calib_field, path)?),
        (ShardioKvCodec::Kvtc, None) => {
            return Err(invalid(
                &calib_field,
                format!("{calib_field} is required when `{prefix}.codec` is `kvtc`"),
            ));
        }
        (_, Some(_)) => {
            return Err(invalid(
                &calib_field,
                format!("{calib_field} is only valid when `{prefix}.codec` is `kvtc`"),
            ));
        }
        (_, None) => None,
    };

    let daemon_field = field("daemon_bin");
    let daemon_bin = raw
        .daemon_bin
        .as_deref()
        .map(|p| validate_abs_path(&daemon_field, p))
        .transpose()?;

    Ok(Some(EffectiveShardioKv {
        mode: raw.mode,
        codec: raw.codec,
        pool_mib,
        per_salt_mib,
        chunk_blocks,
        l2_disk,
        l2_max_mib,
        l2_durable,
        l2_dir,
        peer_listen,
        peers,
        peer_token_file,
        peer_timeout_ms,
        peer_promote,
        peer_tls_cert,
        peer_tls_key,
        peer_tls_ca,
        peer_tls_server_name,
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
                ..Default::default()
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
        assert!(!ok.l2_durable);
        assert!(ok.peer_promote);
    }

    #[test]
    fn validates_v060_codecs_durable_l2_and_peer_pool() {
        // fp8 and turboquant25 wire names and daemon flags
        assert_eq!(ShardioKvCodec::Fp8.wire_name(), "Fp8E4m3");
        assert_eq!(ShardioKvCodec::Fp8.daemon_flag(), "fp8");
        assert_eq!(ShardioKvCodec::Turboquant25.wire_name(), "TurboQuant25");
        assert_eq!(ShardioKvCodec::Turboquant25.daemon_flag(), "turboquant25");

        // l2_max_mib without L2 enabled is refused
        let err = resolve_shardiokv(
            Some(RawShardioKvConfig {
                l2_max_mib: Some(1024),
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
        assert_eq!(err.path, "shardiokv.l2_max_mib");

        // l2_durable conflicts with l2_disk: false
        let err = resolve_shardiokv(
            Some(RawShardioKvConfig {
                l2_disk: Some(false),
                l2_durable: Some(true),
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
        assert_eq!(err.path, "shardiokv.l2_durable");

        // peer_listen requires peer_token_file
        let err = resolve_shardiokv(
            Some(RawShardioKvConfig {
                peer_listen: Some("10.0.0.1:19850".into()),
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
        assert_eq!(err.path, "shardiokv.peer_token_file");

        // peer_token_file without peers or peer_listen is refused
        let err = resolve_shardiokv(
            Some(RawShardioKvConfig {
                peer_token_file: Some("/etc/keystone/peer.token".into()),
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
        assert_eq!(err.path, "shardiokv.peer_token_file");

        // duplicate peers refused
        let err = resolve_shardiokv(
            Some(RawShardioKvConfig {
                peers: vec!["10.0.0.2:19850".into(), "10.0.0.2:19850".into()],
                peer_token_file: Some("/etc/keystone/peer.token".into()),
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
        assert_eq!(err.path, "shardiokv.peers");

        // full v0.6.0 fp8 + durable L2 + peer pool config resolves cleanly
        let ok = resolve_shardiokv(
            Some(RawShardioKvConfig {
                mode: ShardioKvMode::On,
                codec: ShardioKvCodec::Fp8,
                pool_mib: Some(512),
                per_salt_mib: Some(1024),
                chunk_blocks: Some(4),
                l2_disk: None,
                l2_max_mib: Some(4096),
                l2_durable: Some(true),
                l2_dir: Some("/nvme/keystone-skv".into()),
                peer_listen: Some("10.0.0.1:19850".into()),
                peers: vec!["10.0.0.2:19850".into(), "[::1]:19851".into()],
                peer_token_file: Some("/etc/keystone/peer.token".into()),
                peer_timeout_ms: Some(1500),
                peer_promote: Some(false),
                calib_path: None,
                daemon_bin: Some("/usr/local/bin/shardiokv".into()),
                ..Default::default()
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
        assert_eq!(ok.codec, ShardioKvCodec::Fp8);
        assert!(ok.l2_disk);
        assert!(ok.l2_durable);
        assert_eq!(ok.l2_max_mib, Some(4096));
        assert_eq!(ok.l2_dir.as_deref(), Some("/nvme/keystone-skv"));
        assert_eq!(ok.peer_listen.as_deref(), Some("10.0.0.1:19850"));
        assert_eq!(ok.peers.len(), 2);
        assert_eq!(
            ok.peer_token_file.as_deref(),
            Some("/etc/keystone/peer.token")
        );
        assert_eq!(ok.peer_timeout_ms, Some(1500));
        assert!(!ok.peer_promote);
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

        // Legacy v0.1.0 snapshot JSON without v0.6.0 fields still decodes and re-encodes cleanly.
        let legacy_skv_json = r#"{"mode":"on","codec":"turboquant35","pool_mib":512,"chunk_blocks":4,"l2_disk":false}"#;
        let legacy_decoded: EffectiveShardioKv = serde_json::from_str(legacy_skv_json).unwrap();
        assert!(!legacy_decoded.l2_durable);
        assert!(legacy_decoded.peer_promote);
        assert!(legacy_decoded.peers.is_empty());
        assert_eq!(
            serde_json::to_string(&legacy_decoded).unwrap(),
            legacy_skv_json
        );

        // Full v0.6.0 config (fp8 + durable L2 + peer pool) round-trips through snapshot decoding.
        all["deployment"]["shardiokv"] = serde_json::json!({
            "mode": "on",
            "codec": "fp8",
            "pool_mib": 1024,
            "chunk_blocks": 4,
            "l2_durable": true,
            "l2_max_mib": 4096,
            "l2_dir": "/nvme/keystone-skv",
            "peer_listen": "10.0.0.1:19850",
            "peers": ["10.0.0.2:19850"],
            "peer_token_file": "/etc/keystone/peer.token",
            "peer_timeout_ms": 2000,
            "peer_promote": false,
            "daemon_bin": "/usr/local/bin/shardiokv"
        });
        let resolved_v060 =
            crate::effective::resolve_effective(&all["deployment"], &all["host"]).unwrap();
        let json_v060 = serde_json::to_string(&resolved_v060).unwrap();
        let decoded_v060 = crate::effective::decode_effective_snapshot(&json_v060).unwrap();
        assert_eq!(decoded_v060, resolved_v060);
        // Omitting peer_tls_* preserves clean serialization without extra keys.
        assert!(!json_v060.contains("peer_tls_"));

        // Full v0.7.0 peer mTLS config round-trips cleanly through schema & snapshot decoding.
        all["deployment"]["shardiokv"]["peer_tls_cert"] =
            serde_json::json!("/etc/keystone/skv-node.crt");
        all["deployment"]["shardiokv"]["peer_tls_key"] =
            serde_json::json!("/etc/keystone/skv-node.key");
        all["deployment"]["shardiokv"]["peer_tls_ca"] =
            serde_json::json!("/etc/keystone/skv-ca.crt");
        all["deployment"]["shardiokv"]["peer_tls_server_name"] =
            serde_json::json!("skv-peer.internal");
        let resolved_v070 =
            crate::effective::resolve_effective(&all["deployment"], &all["host"]).unwrap();
        let skv_v070 = resolved_v070.shardiokv.as_ref().unwrap();
        assert_eq!(
            skv_v070.peer_tls_cert.as_deref(),
            Some("/etc/keystone/skv-node.crt")
        );
        assert_eq!(
            skv_v070.peer_tls_key.as_deref(),
            Some("/etc/keystone/skv-node.key")
        );
        assert_eq!(
            skv_v070.peer_tls_ca.as_deref(),
            Some("/etc/keystone/skv-ca.crt")
        );
        assert_eq!(
            skv_v070.peer_tls_server_name.as_deref(),
            Some("skv-peer.internal")
        );
        let json_v070 = serde_json::to_string(&resolved_v070).unwrap();
        let decoded_v070 = crate::effective::decode_effective_snapshot(&json_v070).unwrap();
        assert_eq!(decoded_v070, resolved_v070);

        // `recipe_fingerprint` stays identical when off, and distinguishes shardiokv & peer_tls_*.
        assert_eq!(baseline.recipe_fingerprint, off.recipe_fingerprint);
        assert_ne!(
            baseline.recipe_fingerprint,
            resolved_v060.recipe_fingerprint
        );
        assert_ne!(
            resolved_v060.recipe_fingerprint,
            resolved_v070.recipe_fingerprint
        );
    }

    #[test]
    fn peer_tls_validation_enforces_pairing_and_endpoints() {
        let resolve = |raw: RawShardioKvConfig| {
            resolve_shardiokv(
                Some(raw),
                Engine::Vllm,
                DeploymentApi::Chat,
                Retention::Standard,
                Retention::Standard,
                LmcacheMode::Auto,
                false,
            )
        };

        // TLS without peer_listen/peers is refused with the exact offending field path.
        let mut no_peers = on_config();
        no_peers.peer_tls_ca = Some("/etc/keystone/ca.crt".into());
        assert_eq!(resolve(no_peers).unwrap_err().path, "shardiokv.peer_tls_ca");

        // Cert without key and key without cert are both refused.
        let mut cert_only = on_config();
        cert_only.peer_listen = Some("127.0.0.1:19850".into());
        cert_only.peer_token_file = Some("/etc/keystone/peer.token".into());
        cert_only.peer_tls_cert = Some("/etc/keystone/node.crt".into());
        assert_eq!(
            resolve(cert_only).unwrap_err().path,
            "shardiokv.peer_tls_key"
        );

        let mut key_only = on_config();
        key_only.peer_listen = Some("127.0.0.1:19850".into());
        key_only.peer_token_file = Some("/etc/keystone/peer.token".into());
        key_only.peer_tls_key = Some("/etc/keystone/node.key".into());
        assert_eq!(
            resolve(key_only).unwrap_err().path,
            "shardiokv.peer_tls_cert"
        );

        // Listener with CA only (no cert/key) is refused.
        let mut listen_ca_only = on_config();
        listen_ca_only.peer_listen = Some("127.0.0.1:19850".into());
        listen_ca_only.peer_token_file = Some("/etc/keystone/peer.token".into());
        listen_ca_only.peer_tls_ca = Some("/etc/keystone/ca.crt".into());
        assert_eq!(
            resolve(listen_ca_only).unwrap_err().path,
            "shardiokv.peer_tls_cert"
        );

        // Outbound peers with cert/key but no CA is refused.
        let mut outbound_no_ca = on_config();
        outbound_no_ca.peers = vec!["10.0.0.2:19850".into()];
        outbound_no_ca.peer_token_file = Some("/etc/keystone/peer.token".into());
        outbound_no_ca.peer_tls_cert = Some("/etc/keystone/node.crt".into());
        outbound_no_ca.peer_tls_key = Some("/etc/keystone/node.key".into());
        assert_eq!(
            resolve(outbound_no_ca).unwrap_err().path,
            "shardiokv.peer_tls_ca"
        );

        // server_name without outbound peers is refused.
        let mut sni_no_peers = on_config();
        sni_no_peers.peer_listen = Some("127.0.0.1:19850".into());
        sni_no_peers.peer_token_file = Some("/etc/keystone/peer.token".into());
        sni_no_peers.peer_tls_cert = Some("/etc/keystone/node.crt".into());
        sni_no_peers.peer_tls_key = Some("/etc/keystone/node.key".into());
        sni_no_peers.peer_tls_ca = Some("/etc/keystone/ca.crt".into());
        sni_no_peers.peer_tls_server_name = Some("node.internal".into());
        assert_eq!(
            resolve(sni_no_peers).unwrap_err().path,
            "shardiokv.peer_tls_server_name"
        );

        // Exact rustls-pki-types ServerName parity table (rejections and acceptances).
        for rejected_sni in [
            "10.0.0.256",
            "010.0.0.1",
            "999.999.999.999",
            "10.0.0.2.",
            "123",
            "node.1",
            "peer.123",
            "0x10",
            "node.0xab",
            "[::1]",
            "bad host!",
            "-leading.internal",
            "trailing-.internal",
        ] {
            let mut cfg = on_config();
            cfg.peers = vec!["10.0.0.2:19850".into()];
            cfg.peer_token_file = Some("/etc/keystone/peer.token".into());
            cfg.peer_tls_ca = Some("/etc/keystone/ca.crt".into());
            cfg.peer_tls_server_name = Some(rejected_sni.into());
            assert_eq!(
                resolve(cfg).unwrap_err().path,
                "shardiokv.peer_tls_server_name",
                "expected rustls rejection for server_name `{rejected_sni}`"
            );
        }
        for accepted_sni in [
            "::1",
            "10.0.0.2",
            "peer.internal",
            "peer.internal.",
            "skv_node.internal",
            "_skv.internal",
        ] {
            let mut cfg = on_config();
            cfg.peers = vec!["10.0.0.2:19850".into()];
            cfg.peer_token_file = Some("/etc/keystone/peer.token".into());
            cfg.peer_tls_ca = Some("/etc/keystone/ca.crt".into());
            cfg.peer_tls_server_name = Some(accepted_sni.into());
            assert!(
                resolve(cfg).is_ok(),
                "expected rustls acceptance for server_name `{accepted_sni}`"
            );
        }

        // Derived peer host validation under TLS when peer_tls_server_name is omitted.
        let mut bad_derived_peer = on_config();
        bad_derived_peer.peers = vec!["node.1:19850".into()];
        bad_derived_peer.peer_token_file = Some("/etc/keystone/peer.token".into());
        bad_derived_peer.peer_tls_ca = Some("/etc/keystone/ca.crt".into());
        assert_eq!(
            resolve(bad_derived_peer).unwrap_err().path,
            "shardiokv.peers"
        );

        let mut good_derived_peers = on_config();
        good_derived_peers.peers = vec![
            "[::1]:19850".into(),
            "skv_node.internal:19850".into(),
            "10.0.0.2:19850".into(),
        ];
        good_derived_peers.peer_token_file = Some("/etc/keystone/peer.token".into());
        good_derived_peers.peer_tls_ca = Some("/etc/keystone/ca.crt".into());
        assert!(resolve(good_derived_peers).is_ok());

        // Relative path and absolute `..` traversal in TLS paths are both refused.
        for bad_path in ["../ca.crt", "/etc/../ca.crt"] {
            let mut cfg = on_config();
            cfg.peers = vec!["10.0.0.2:19850".into()];
            cfg.peer_token_file = Some("/etc/keystone/peer.token".into());
            cfg.peer_tls_ca = Some(bad_path.into());
            assert_eq!(resolve(cfg).unwrap_err().path, "shardiokv.peer_tls_ca");
        }

        // Bracketed non-IPv6 peer hosts are refused at config time.
        for bad_bracketed in ["[peer.internal]:19850", "[10.0.0.2]:19850"] {
            let mut cfg = on_config();
            cfg.peers = vec![bad_bracketed.into()];
            cfg.peer_token_file = Some("/etc/keystone/peer.token".into());
            cfg.peer_tls_ca = Some("/etc/keystone/ca.crt".into());
            assert_eq!(
                resolve(cfg).unwrap_err().path,
                "shardiokv.peers",
                "expected bracketed non-IPv6 `{bad_bracketed}` to be refused"
            );
        }

        // Valid listener-only server TLS (cert + key, no CA).
        let mut server_tls = on_config();
        server_tls.peer_listen = Some("10.0.0.1:19850".into());
        server_tls.peer_token_file = Some("/etc/keystone/peer.token".into());
        server_tls.peer_tls_cert = Some("/etc/keystone/node.crt".into());
        server_tls.peer_tls_key = Some("/etc/keystone/node.key".into());
        assert!(resolve(server_tls).is_ok());

        // EffectiveShardioKv rejects unknown fields directly.
        let unknown_eff = serde_json::json!({
            "mode": "on",
            "codec": "fp8",
            "pool_mib": 1024,
            "chunk_blocks": 4,
            "l2_disk": false,
            "bogus_field": true,
        });
        assert!(serde_json::from_value::<EffectiveShardioKv>(unknown_eff).is_err());
    }

    #[test]
    fn shardiokv_and_peer_tls_participate_in_command_fingerprint() {
        let all: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/f2-deployment.json")).unwrap();
        let base = all["deployment"].clone();
        let fp_base = crate::effective::deployment_command_fingerprint(&base, 60_000).unwrap();

        // Explicit `shardiokv.mode: off` keeps the exact pre-ShardioKV fingerprint.
        let mut with_off = base.clone();
        with_off["shardiokv"] = serde_json::json!({ "mode": "off" });
        let fp_off = crate::effective::deployment_command_fingerprint(&with_off, 60_000).unwrap();
        assert_eq!(fp_base, fp_off);

        // Enabling shardiokv changes the fingerprint, and explicit defaults match omitted defaults.
        let mut with_on = base.clone();
        with_on["shardiokv"] = serde_json::json!({
            "mode": "on",
            "peer_listen": "10.0.0.1:19850",
            "peers": ["10.0.0.2:19850"],
            "peer_token_file": "/etc/keystone/peer.token",
        });
        let fp_plain = crate::effective::deployment_command_fingerprint(&with_on, 60_000).unwrap();
        assert_ne!(fp_base, fp_plain);

        let mut with_on_defaults = with_on.clone();
        with_on_defaults["shardiokv"]["pool_mib"] = serde_json::json!(DEFAULT_POOL_MIB);
        with_on_defaults["shardiokv"]["peer_promote"] = serde_json::json!(true);
        assert_eq!(
            fp_plain,
            crate::effective::deployment_command_fingerprint(&with_on_defaults, 60_000).unwrap()
        );

        // Adding or modifying peer_tls_* changes the fingerprint (no silent idempotency replay).
        let mut with_tls = with_on.clone();
        with_tls["shardiokv"]["peer_tls_cert"] = serde_json::json!("/etc/keystone/node.crt");
        with_tls["shardiokv"]["peer_tls_key"] = serde_json::json!("/etc/keystone/node.key");
        with_tls["shardiokv"]["peer_tls_ca"] = serde_json::json!("/etc/keystone/ca.crt");
        let fp_tls = crate::effective::deployment_command_fingerprint(&with_tls, 60_000).unwrap();
        assert_ne!(fp_plain, fp_tls);

        let mut with_sni = with_tls.clone();
        with_sni["shardiokv"]["peer_tls_server_name"] = serde_json::json!("peer.internal");
        let fp_sni = crate::effective::deployment_command_fingerprint(&with_sni, 60_000).unwrap();
        assert_ne!(fp_tls, fp_sni);
    }
}
