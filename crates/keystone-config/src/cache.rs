//! ADR 0060 & ADR 0059 Amendment A3: first-class decoupled cache components,
//! artifact-only `cache.yaml` specs, measured `CacheProfileRegistration`
//! entries (`caches.yaml`), generic `cache:` deployment policy, and bounded-TTL
//! memory-only Zero Data Retention (`retention: zero`).
//!
//! Off by default. When `cache` is omitted or `mode: off`,
//! `EffectiveDeployment.cache` is `None` and omitted from serialized snapshots
//! so pre-existing `0.7.0` frozen revisions and fingerprints stay byte-identical.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::decisions::EngineVersion;
use crate::effective::DeploymentApi;
use crate::engine_policy::Engine;
use crate::error::{ConfigError, ConfigErrorCode};
use crate::lmcache::{LmcacheCharge, LmcacheMode, Retention};
use crate::shardiokv::{EffectiveShardioKv, RawShardioKvConfig, ShardioKvCodec, ShardioKvMode};

/// ADR 0060 §5 / ADR 0017: remote host capability required for placements using
/// generic `cache:` profiles and sealed connector injection.
pub const CACHE_PROFILE_CAPABILITY: &str = "cache_profile_v1";
pub const CACHE_PROFILE_CAPABILITY_MISSING: &str = "host_capability_missing:cache_profile_v1";

/// ADR 0059 A3 / ADR 0017: remote host capability required for placements
/// combining `retention: zero` with memory-only external KV caching.
pub const SHARDIOKV_ZERO_CAPABILITY: &str = "shardiokv_zero_v1";
pub const SHARDIOKV_ZERO_CAPABILITY_MISSING: &str = "host_capability_missing:shardiokv_zero_v1";

/// ADR 0060 / ADR 0059 A3: Slice 2 runtime execution (sealed connector
/// injection, launch-time prefix fingerprint verification, and `--retention
/// memory-only` supervision with router `400 cache_salt_required`) is enabled.
pub const RUNTIME_EXECUTION_IMPLEMENTED: bool = true;

/// ADR 0059 A3: mandatory bounded TTL range (seconds) for memory-only ZDR mode.
pub const DEFAULT_ZDR_MAX_TTL_SECS: u64 = 1800;
pub const MIN_MAX_TTL_SECS: u64 = 60;
pub const MAX_MAX_TTL_SECS: u64 = 3600;

/// ADR 0060 §5: host RAM reservation constants for decoupled Shardio KV launches.
/// Daemon base RSS (64 MiB) plus per-rank anonymous `memfd` transfer slabs (128 MiB/rank).
pub const DAEMON_BASE_RSS_BYTES: i64 = 64 * 1024 * 1024;
pub const TRANSFER_SLAB_BYTES_PER_RANK: i64 = 128 * 1024 * 1024;

/// Maximum artifact size accepted in an artifact-only `cache.yaml` (512 MiB).
pub const MAX_CACHE_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;

/// Minimum vLLM version supporting `cache_salt` isolation (ADR 0059 A3 §2).
const VLLM_CACHE_SALT_MINIMUM: EngineVersion = EngineVersion::new(0, 30, 0);

const fn is_false(v: &bool) -> bool {
    !*v
}

fn invalid(path: impl Into<String>, detail: impl Into<String>) -> ConfigError {
    ConfigError::new(ConfigErrorCode::InvalidValue, path, detail)
}

pub(crate) fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

pub(crate) fn is_prefixed_sha256(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(is_sha256_hex)
}

fn valid_version_string(value: &str) -> bool {
    !value.is_empty() && value.len() <= 64 && value.bytes().all(|b| b.is_ascii_graphic())
}

fn validate_normalized_abs_path(path: &str, value: &str) -> Result<(), ConfigError> {
    if value.is_empty() || value.contains('\0') {
        return Err(invalid(path, format!("{path} must be a non-empty path")));
    }
    let p = Path::new(value);
    if !p.is_absolute()
        || p.components().any(|c| {
            !matches!(
                c,
                std::path::Component::RootDir | std::path::Component::Normal(_)
            )
        })
    {
        return Err(invalid(
            path,
            format!("{path} must be an absolute, normalized path, got `{value}`"),
        ));
    }
    Ok(())
}

/// Enablement mode of a deployment `cache:` block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheMode {
    #[default]
    Off,
    On,
}

/// Supported external KV cache backends (extensible in future releases).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheBackend {
    #[serde(rename = "shardiokv")]
    ShardioKv,
}

impl CacheBackend {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ShardioKv => "shardiokv",
        }
    }
}

/// How the external cache attaches to the inference engine (ADR 0060 §1, §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheAttachmentMode {
    Connector,
    HttpProxy,
}

impl CacheAttachmentMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Connector => "connector",
            Self::HttpProxy => "http_proxy",
        }
    }
}

/// Ownership scope of the cache daemon (ADR 0060 §2, §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheScope {
    #[default]
    Launch,
    Host,
}

/// Measured drift state of a registered cache profile (ADR 0060 §1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheDriftState {
    #[default]
    Measured,
    Unmeasured,
    Drifted,
}

/// Target platform of an artifact-only `cache.yaml` spec.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CachePlatform {
    pub os: String,
    pub arch: String,
}

/// One SHA-256-pinned HTTPS artifact in an artifact-only `cache.yaml` spec.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheArtifact {
    pub url: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
}

/// ADR 0060 §1: artifact-only declarative `cache.yaml` installation spec.
/// Carries zero build commands, scripts, or patches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheSpec {
    pub schema_version: u32,
    pub kind: String,
    pub cache: CacheBackend,
    pub version: String,
    pub platform: CachePlatform,
    pub attachment_mode: CacheAttachmentMode,
    pub supported_engines: Vec<Engine>,
    pub supported_apis: Vec<DeploymentApi>,
    #[serde(default)]
    pub supports_memory_only_zdr: bool,
    pub daemon_archive: CacheArtifact,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connector_artifact: Option<CacheArtifact>,
}

fn validate_cache_artifact(path: &str, artifact: &CacheArtifact) -> Result<(), ConfigError> {
    if artifact.url.is_empty()
        || artifact.url.len() > 2048
        || artifact
            .url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(invalid(
            format!("{path}.url"),
            format!("{path}.url must be a valid HTTPS URL"),
        ));
    }
    let parsed = reqwest::Url::parse(&artifact.url).map_err(|_| {
        invalid(
            format!("{path}.url"),
            format!("{path}.url is not a valid URL"),
        )
    })?;
    if parsed.scheme() != "https" {
        return Err(invalid(
            format!("{path}.url"),
            format!("{path}.url must use the `https` scheme"),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(invalid(
            format!("{path}.url"),
            format!("{path}.url must not embed credentials"),
        ));
    }
    if parsed.host_str().is_none() {
        return Err(invalid(
            format!("{path}.url"),
            format!("{path}.url must specify a host"),
        ));
    }
    if !is_sha256_hex(&artifact.sha256) {
        return Err(invalid(
            format!("{path}.sha256"),
            format!("{path}.sha256 must be 64 lowercase hexadecimal characters"),
        ));
    }
    if let Some(bytes) = artifact.bytes {
        if bytes == 0 || bytes > MAX_CACHE_ARTIFACT_BYTES {
            return Err(invalid(
                format!("{path}.bytes"),
                format!("{path}.bytes must be between 1 and {MAX_CACHE_ARTIFACT_BYTES}"),
            ));
        }
    }
    Ok(())
}

impl CacheSpec {
    /// Validate every artifact-only invariant on a parsed `CacheSpec`.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.schema_version != 1 {
            return Err(ConfigError::new(
                ConfigErrorCode::SchemaVersion,
                "schema_version",
                format!(
                    "unsupported cache_spec schema_version {}",
                    self.schema_version
                ),
            ));
        }
        if self.kind != "cache_spec" {
            return Err(invalid("kind", "expected `cache_spec`"));
        }
        if !valid_version_string(&self.version) {
            return Err(invalid(
                "version",
                "version must be 1..=64 printable ASCII characters with no whitespace",
            ));
        }
        if self.platform.os != "linux" {
            return Err(invalid(
                "platform.os",
                format!(
                    "unsupported cache platform os `{}`; expected `linux`",
                    self.platform.os
                ),
            ));
        }
        if !matches!(self.platform.arch.as_str(), "x86_64" | "aarch64") {
            return Err(invalid(
                "platform.arch",
                format!(
                    "unsupported cache platform arch `{}`; expected `x86_64` or `aarch64`",
                    self.platform.arch
                ),
            ));
        }
        if self.supported_engines.is_empty() {
            return Err(invalid(
                "supported_engines",
                "supported_engines must list at least one engine",
            ));
        }
        let mut seen_engines = BTreeSet::new();
        for engine in &self.supported_engines {
            if !seen_engines.insert(engine.name()) {
                return Err(invalid(
                    "supported_engines",
                    format!("duplicate engine `{}` in supported_engines", engine.name()),
                ));
            }
        }
        if self.supported_apis.is_empty() {
            return Err(invalid(
                "supported_apis",
                "supported_apis must list at least one API",
            ));
        }
        let mut seen_apis = BTreeSet::new();
        for api in &self.supported_apis {
            if !seen_apis.insert(api.name()) {
                return Err(invalid(
                    "supported_apis",
                    format!("duplicate API `{}` in supported_apis", api.name()),
                ));
            }
        }
        validate_cache_artifact("daemon_archive", &self.daemon_archive)?;
        match (self.attachment_mode, &self.connector_artifact) {
            (CacheAttachmentMode::Connector, Some(conn)) => {
                validate_cache_artifact("connector_artifact", conn)?;
                if !self
                    .supported_engines
                    .iter()
                    .all(|e| matches!(e, Engine::Vllm | Engine::Sglang))
                {
                    return Err(invalid(
                        "supported_engines",
                        "connector attachment mode supports only `vllm` and `sglang` engines",
                    ));
                }
            }
            (CacheAttachmentMode::Connector, None) => {
                return Err(ConfigError::new(
                    ConfigErrorCode::MissingRequired,
                    "connector_artifact",
                    "connector_artifact is required when attachment_mode is `connector`",
                ));
            }
            (CacheAttachmentMode::HttpProxy, Some(_)) => {
                return Err(invalid(
                    "connector_artifact",
                    "connector_artifact must be omitted when attachment_mode is `http_proxy`",
                ));
            }
            (CacheAttachmentMode::HttpProxy, None) => {}
        }
        Ok(())
    }

    /// Canonical SHA-256 digest (`sha256:<64 lowercase hex>`) used by
    /// `CacheInstallReceipt.spec_digest` for receipt matching.
    pub fn spec_digest(&self) -> Result<String, ConfigError> {
        let mut value = serde_json::to_value(self)
            .map_err(|e| invalid("cache_spec", format!("failed to encode cache spec: {e}")))?;
        value.sort_all_objects();
        let bytes = serde_json::to_vec(&value)
            .map_err(|e| invalid("cache_spec", format!("failed to serialize cache spec: {e}")))?;
        Ok(format!("sha256:{}", hex::encode(Sha256::digest(bytes))))
    }
}

/// Strictly parse and validate a YAML/JSON `cache.yaml` specification document.
/// Bounded by `BUNDLE_MANIFEST_MAX_BYTES` and nesting depth 64 so untrusted
/// bundle `cache.yaml` documents cannot exhaust memory or stack frames.
pub fn parse_cache_spec(text: &str) -> Result<CacheSpec, ConfigError> {
    if text.len() as u64 > crate::bundle::BUNDLE_MANIFEST_MAX_BYTES {
        return Err(ConfigError::new(
            ConfigErrorCode::InvalidValue,
            "cache_spec",
            format!(
                "cache spec exceeds {} byte limit",
                crate::bundle::BUNDLE_MANIFEST_MAX_BYTES
            ),
        ));
    }
    let value = crate::strict_yaml::build_bounded_value(text, 64)?;
    let spec: CacheSpec = serde_json::from_value(value).map_err(|e| {
        ConfigError::new(
            ConfigErrorCode::InvalidValue,
            "cache_spec",
            format!("invalid cache spec: {e}"),
        )
    })?;
    spec.validate()?;
    Ok(spec)
}

/// Provenance recorded by `keystone cache install` on a registered cache profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheInstallReceipt {
    pub spec_digest: String,
}

impl CacheInstallReceipt {
    #[must_use]
    pub fn valid(&self) -> bool {
        is_prefixed_sha256(&self.spec_digest)
    }
}

/// ADR 0060 §1: one measured cache registration entry stored in `caches.yaml`
/// or declared in a host/standalone role document under `cache_profiles:`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheProfileRegistration {
    pub kind: CacheBackend,
    pub version: String,
    pub attachment_mode: CacheAttachmentMode,
    pub daemon_bin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connector_dir: Option<String>,
    pub supported_engines: Vec<Engine>,
    pub supported_apis: Vec<DeploymentApi>,
    #[serde(default)]
    pub supports_memory_only_zdr: bool,
    pub build_fingerprint: String,
    pub revision: u64,
    #[serde(default)]
    pub state: CacheDriftState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_receipt: Option<CacheInstallReceipt>,
}

impl CacheProfileRegistration {
    /// Validate every field of a host-published or `caches.yaml` registration.
    pub fn validate(&self, name: &str) -> Result<(), ConfigError> {
        let base = format!("cache_profiles.{name}");
        if !crate::registration::valid_profile_name(name) {
            return Err(invalid(
                &base,
                "cache profile names must be 1..=64 lowercase ASCII letters, digits, `-`, or `_`, starting with a letter or digit",
            ));
        }
        if self.revision == 0 {
            return Err(invalid(
                format!("{base}.revision"),
                "cache profile revision must be >= 1",
            ));
        }
        if !valid_version_string(&self.version) {
            return Err(invalid(
                format!("{base}.version"),
                "version must be 1..=64 printable ASCII characters with no whitespace",
            ));
        }
        validate_normalized_abs_path(&format!("{base}.daemon_bin"), &self.daemon_bin)?;
        match (self.attachment_mode, self.connector_dir.as_deref()) {
            (CacheAttachmentMode::Connector, Some(dir)) => {
                validate_normalized_abs_path(&format!("{base}.connector_dir"), dir)?;
            }
            (CacheAttachmentMode::Connector, None) => {
                return Err(ConfigError::new(
                    ConfigErrorCode::MissingRequired,
                    format!("{base}.connector_dir"),
                    "connector_dir is required when attachment_mode is `connector`",
                ));
            }
            (CacheAttachmentMode::HttpProxy, Some(_)) => {
                return Err(invalid(
                    format!("{base}.connector_dir"),
                    "connector_dir must be omitted when attachment_mode is `http_proxy`",
                ));
            }
            (CacheAttachmentMode::HttpProxy, None) => {}
        }
        if self.supported_engines.is_empty() {
            return Err(invalid(
                format!("{base}.supported_engines"),
                "supported_engines must list at least one engine",
            ));
        }
        let mut seen_engines = BTreeSet::new();
        for engine in &self.supported_engines {
            if !seen_engines.insert(engine.name()) {
                return Err(invalid(
                    format!("{base}.supported_engines"),
                    format!("duplicate engine `{}` in supported_engines", engine.name()),
                ));
            }
        }
        if self.attachment_mode == CacheAttachmentMode::Connector
            && !self
                .supported_engines
                .iter()
                .all(|e| matches!(e, Engine::Vllm | Engine::Sglang))
        {
            return Err(invalid(
                format!("{base}.supported_engines"),
                "connector attachment mode supports only `vllm` and `sglang` engines",
            ));
        }
        if self.supported_apis.is_empty() {
            return Err(invalid(
                format!("{base}.supported_apis"),
                "supported_apis must list at least one API",
            ));
        }
        let mut seen_apis = BTreeSet::new();
        for api in &self.supported_apis {
            if !seen_apis.insert(api.name()) {
                return Err(invalid(
                    format!("{base}.supported_apis"),
                    format!("duplicate API `{}` in supported_apis", api.name()),
                ));
            }
        }
        if !is_prefixed_sha256(&self.build_fingerprint) {
            return Err(invalid(
                format!("{base}.build_fingerprint"),
                "build_fingerprint must have the form `sha256:<64 lowercase hex>`",
            ));
        }
        if let Some(receipt) = &self.install_receipt {
            if !receipt.valid() {
                return Err(invalid(
                    format!("{base}.install_receipt.spec_digest"),
                    "install_receipt.spec_digest must have the form `sha256:<64 lowercase hex>`",
                ));
            }
        }
        Ok(())
    }

    /// ADR 0060 §1: receipt matching requires `install_receipt.spec_digest`
    /// equality AND `state == measured` (never `unmeasured` or `drifted`).
    #[must_use]
    pub fn matches_spec_digest(&self, spec_digest: &str) -> bool {
        self.state == CacheDriftState::Measured
            && self
                .install_receipt
                .as_ref()
                .is_some_and(|r| r.spec_digest == spec_digest)
    }
}

/// Frozen snapshot of a resolved `CacheProfileRegistration` embedded inside
/// `EffectiveDeployment.cache` so accepted revisions never re-read mutable
/// host registry state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedCacheProfile {
    pub name: String,
    pub revision: u64,
    pub version: String,
    pub attachment_mode: CacheAttachmentMode,
    pub daemon_bin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connector_dir: Option<String>,
    pub supported_engines: Vec<Engine>,
    pub supported_apis: Vec<DeploymentApi>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub supports_memory_only_zdr: bool,
    pub build_fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_receipt: Option<CacheInstallReceipt>,
}

impl ResolvedCacheProfile {
    fn from_registration(name: String, reg: &CacheProfileRegistration) -> Self {
        Self {
            name,
            revision: reg.revision,
            version: reg.version.clone(),
            attachment_mode: reg.attachment_mode,
            daemon_bin: reg.daemon_bin.clone(),
            connector_dir: reg.connector_dir.clone(),
            supported_engines: reg.supported_engines.clone(),
            supported_apis: reg.supported_apis.clone(),
            supports_memory_only_zdr: reg.supports_memory_only_zdr,
            build_fingerprint: reg.build_fingerprint.clone(),
            install_receipt: reg.install_receipt.clone(),
        }
    }
}

/// Raw deployment `cache:` block as written in YAML/JSON (ADR 0060 §2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawCacheConfig {
    #[serde(default)]
    pub mode: CacheMode,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub profile_revision: Option<u64>,
    #[serde(default)]
    pub kind: Option<CacheBackend>,
    #[serde(default)]
    pub scope: CacheScope,
    #[serde(default)]
    pub codec: ShardioKvCodec,
    #[serde(default)]
    pub pool_mib: Option<u64>,
    #[serde(default)]
    pub per_salt_mib: Option<u64>,
    #[serde(default)]
    pub chunk_blocks: Option<u32>,
    #[serde(default)]
    pub max_ttl_secs: Option<u64>,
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

/// Host-free canonical command identity for a declared `cache:` block.
/// Used only by `deployment_command_fingerprint` (ADR 0060 §2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeclaredCacheIdentity {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_revision: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<CacheBackend>,
    pub scope: CacheScope,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_ttl_secs: Option<u64>,
    pub config: EffectiveShardioKv,
}

/// Resolved Shardio KV configuration stored inside `EffectiveCache::ShardioKv`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectiveShardioKvCache {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<ResolvedCacheProfile>,
    pub scope: CacheScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub memory_only_zdr: bool,
    pub config: EffectiveShardioKv,
}

/// ADR 0060 §2: generic, tagged external cache snapshot embedded in
/// `EffectiveDeployment.cache`. Additive beside `EffectiveDeployment.shardiokv`
/// so `0.7.0` snapshots keep byte-exact round-trip equality.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EffectiveCache {
    #[serde(rename = "shardiokv")]
    ShardioKv(EffectiveShardioKvCache),
}

impl EffectiveCache {
    /// ADR 0060 §5: full host-RAM reservation (`pool_mib` L1 pool + 64 MiB
    /// daemon base RSS + `local_tp * 128 MiB` anonymous `memfd` transfer slabs)
    /// charged on the host `system` memory domain.
    #[must_use]
    pub fn host_charge(&self, local_tp: u32) -> LmcacheCharge {
        match self {
            Self::ShardioKv(c) => {
                let ranks = i64::from(local_tp.max(1));
                let slab_bytes = ranks.saturating_mul(TRANSFER_SLAB_BYTES_PER_RANK);
                LmcacheCharge {
                    pool_bytes: i64::try_from(c.config.pool_mib.saturating_mul(1024 * 1024))
                        .unwrap_or(i64::MAX),
                    overhead_bytes: DAEMON_BASE_RSS_BYTES.saturating_add(slab_bytes),
                    device_bytes: 0,
                    held_kv_bytes: 0,
                }
            }
        }
    }

    #[must_use]
    pub const fn is_memory_only_zdr(&self) -> bool {
        match self {
            Self::ShardioKv(c) => c.memory_only_zdr,
        }
    }

    #[must_use]
    pub const fn shardiokv(&self) -> &EffectiveShardioKvCache {
        match self {
            Self::ShardioKv(c) => c,
        }
    }

    /// Daemon binary path: frozen profile binary when bound, else raw override.
    #[must_use]
    pub fn daemon_bin(&self) -> Option<&str> {
        match self {
            Self::ShardioKv(c) => c
                .profile
                .as_ref()
                .map(|p| p.daemon_bin.as_str())
                .or(c.config.daemon_bin.as_deref()),
        }
    }

    /// Verified connector directory when bound to a connector-mode profile.
    #[must_use]
    pub fn connector_dir(&self) -> Option<&str> {
        match self {
            Self::ShardioKv(c) => c.profile.as_ref().and_then(|p| p.connector_dir.as_deref()),
        }
    }
}

fn validate_max_ttl_secs(
    raw: Option<u64>,
    retention_zero: bool,
) -> Result<Option<u64>, ConfigError> {
    let resolved = match raw {
        Some(ttl) => {
            if !(MIN_MAX_TTL_SECS..=MAX_MAX_TTL_SECS).contains(&ttl) {
                return Err(invalid(
                    "cache.max_ttl_secs",
                    format!(
                        "cache.max_ttl_secs must be between {MIN_MAX_TTL_SECS} and \
                         {MAX_MAX_TTL_SECS} seconds, got {ttl}"
                    ),
                ));
            }
            Some(ttl)
        }
        None if retention_zero => Some(DEFAULT_ZDR_MAX_TTL_SECS),
        None => None,
    };
    Ok(resolved)
}

fn check_zdr_shardiokv_constraints(
    raw: &RawCacheConfig,
    api: DeploymentApi,
) -> Result<(), ConfigError> {
    if api != DeploymentApi::Chat {
        return Err(invalid(
            "cache.mode",
            format!(
                "retention_zero:shardiokv_api_unsupported: memory-only Shardio KV under \
                 `retention: zero` supports `api: chat` only, not `api: {}`",
                api.name()
            ),
        ));
    }
    if raw.l2_disk == Some(true)
        || raw.l2_durable == Some(true)
        || raw.l2_dir.is_some()
        || raw.l2_max_mib.is_some()
    {
        return Err(invalid(
            "cache.l2_disk",
            "retention_zero:shardiokv_disk: `retention: zero` forbids L2 disk storage \
             (`l2_disk`, `l2_durable`, `l2_dir`, `l2_max_mib`)",
        ));
    }
    if raw.peer_listen.is_some()
        || !raw.peers.is_empty()
        || raw.peer_token_file.is_some()
        || raw.peer_timeout_ms.is_some()
        || raw.peer_promote.is_some()
        || raw.peer_tls_cert.is_some()
        || raw.peer_tls_key.is_some()
        || raw.peer_tls_ca.is_some()
        || raw.peer_tls_server_name.is_some()
    {
        return Err(invalid(
            "cache.peers",
            "retention_zero:shardiokv_peers: `retention: zero` forbids peer networking \
             (`peer_listen`, `peers`, `peer_*`)",
        ));
    }
    if raw.profile.is_none() {
        return Err(invalid(
            "cache.profile",
            "retention_zero:shardiokv_zdr_unsupported: `retention: zero` requires a \
             measured cache profile advertising `supports_memory_only_zdr: true`",
        ));
    }
    Ok(())
}

fn to_raw_shardiokv(raw: RawCacheConfig) -> RawShardioKvConfig {
    RawShardioKvConfig {
        mode: ShardioKvMode::On,
        codec: raw.codec,
        pool_mib: raw.pool_mib,
        per_salt_mib: raw.per_salt_mib,
        chunk_blocks: raw.chunk_blocks,
        l2_disk: raw.l2_disk,
        l2_max_mib: raw.l2_max_mib,
        l2_durable: raw.l2_durable,
        l2_dir: raw.l2_dir,
        peer_listen: raw.peer_listen,
        peers: raw.peers,
        peer_token_file: raw.peer_token_file,
        peer_timeout_ms: raw.peer_timeout_ms,
        peer_promote: raw.peer_promote,
        peer_tls_cert: raw.peer_tls_cert,
        peer_tls_key: raw.peer_tls_key,
        peer_tls_ca: raw.peer_tls_ca,
        peer_tls_server_name: raw.peer_tls_server_name,
        calib_path: raw.calib_path,
        daemon_bin: raw.daemon_bin,
    }
}

/// Validate and normalize an optional deployment `cache:` block using only
/// intrinsic deployment fields (no host or cache profile registry context).
///
/// Used by `deployment_command_fingerprint` so command identity depends only
/// on declared deployment fields while leaving omitted or `mode: off` commands
/// byte-identical.
pub fn resolve_cache_intrinsic(
    raw: Option<RawCacheConfig>,
    api: DeploymentApi,
    deployment_retention: Retention,
    lmcache_mode: LmcacheMode,
) -> Result<Option<DeclaredCacheIdentity>, ConfigError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if raw.mode == CacheMode::Off {
        return Ok(None);
    }

    if raw.scope != CacheScope::Launch {
        return Err(invalid(
            "cache.scope",
            "cache_scope_unsupported: `cache.scope: host` is reserved for a future release; \
             use `scope: launch`",
        ));
    }

    if let Some(profile) = raw.profile.as_deref() {
        if !crate::registration::valid_profile_name(profile) {
            return Err(invalid(
                "cache.profile",
                format!("invalid cache profile name `{profile}`"),
            ));
        }
        if raw.daemon_bin.is_some() {
            return Err(invalid(
                "cache.daemon_bin",
                "cache_profile_daemon_bin_conflict: `cache.profile` and `cache.daemon_bin` \
                 are mutually exclusive",
            ));
        }
    } else {
        if raw.profile_revision.is_some() {
            return Err(invalid(
                "cache.profile_revision",
                "cache.profile_revision requires `cache.profile`",
            ));
        }
        if raw.kind.is_none() {
            return Err(ConfigError::new(
                ConfigErrorCode::MissingRequired,
                "cache.kind",
                "cache.kind is required when `cache.profile` is omitted",
            ));
        }
    }

    if raw.profile_revision == Some(0) {
        return Err(invalid(
            "cache.profile_revision",
            "cache.profile_revision must be >= 1",
        ));
    }

    if !matches!(
        api,
        DeploymentApi::Chat | DeploymentApi::Decisions | DeploymentApi::Extractions
    ) {
        return Err(invalid(
            "cache.mode",
            format!(
                "cache_unsupported_api: external KV caching is only supported for generative APIs \
                 (`chat`, `decisions`, `extractions`), not `api: {}`",
                api.name()
            ),
        ));
    }

    if lmcache_mode == LmcacheMode::Required {
        return Err(invalid(
            "cache.mode",
            "cache_lmcache_conflict: `cache.mode: on` cannot be combined with \
             `lmcache: required`; set `lmcache: off` or `lmcache: auto`",
        ));
    }

    let retention_zero = deployment_retention == Retention::Zero;
    if retention_zero {
        check_zdr_shardiokv_constraints(&raw, api)?;
    }

    let max_ttl_secs = validate_max_ttl_secs(raw.max_ttl_secs, retention_zero)?;
    let profile = raw.profile.clone();
    let profile_revision = raw.profile_revision;
    let kind = raw.kind;
    let scope = raw.scope;
    let config = crate::shardiokv::normalize_shardiokv_fields_at("cache", to_raw_shardiokv(raw))?
        .expect("mode is On");

    Ok(Some(DeclaredCacheIdentity {
        profile,
        profile_revision,
        kind,
        scope,
        max_ttl_secs,
        config,
    }))
}

/// Resolve and validate an optional deployment `cache:` block against the
/// target host's registered `cache_profiles`, engine profile, and retention.
#[allow(clippy::too_many_arguments)]
pub fn resolve_cache(
    raw: Option<RawCacheConfig>,
    host_cache_profiles: &BTreeMap<String, CacheProfileRegistration>,
    engine: Engine,
    profile_build_fingerprint: &str,
    api: DeploymentApi,
    deployment_retention: Retention,
    host_retention: Retention,
    lmcache_mode: LmcacheMode,
    kv_transfer_config_set: bool,
) -> Result<Option<EffectiveCache>, ConfigError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if raw.mode == CacheMode::Off {
        return Ok(None);
    }

    if raw.scope != CacheScope::Launch {
        return Err(invalid(
            "cache.scope",
            "cache_scope_unsupported: `cache.scope: host` is reserved for a future release; \
             use `scope: launch`",
        ));
    }

    if raw.profile_revision == Some(0) {
        return Err(invalid(
            "cache.profile_revision",
            "cache.profile_revision must be >= 1",
        ));
    }

    let (resolved_profile, backend) = match raw.profile.as_deref() {
        Some(profile_name) => {
            if !crate::registration::valid_profile_name(profile_name) {
                return Err(invalid(
                    "cache.profile",
                    format!("invalid cache profile name `{profile_name}`"),
                ));
            }
            if raw.daemon_bin.is_some() {
                return Err(invalid(
                    "cache.daemon_bin",
                    "cache_profile_daemon_bin_conflict: `cache.profile` and `cache.daemon_bin` \
                     are mutually exclusive",
                ));
            }
            let reg = host_cache_profiles.get(profile_name).ok_or_else(|| {
                invalid(
                    "cache.profile",
                    format!(
                        "cache_profile_not_found: host has no registered cache profile named `{profile_name}`"
                    ),
                )
            })?;
            reg.validate(profile_name)?;
            match reg.state {
                CacheDriftState::Measured => {}
                CacheDriftState::Unmeasured => {
                    return Err(invalid(
                        "cache.profile",
                        format!(
                            "cache_profile_unmeasured: cache profile `{profile_name}` is unmeasured; \
                             register it with `keystone cache add`"
                        ),
                    ));
                }
                CacheDriftState::Drifted => {
                    return Err(invalid(
                        "cache.profile",
                        format!(
                            "cache_profile_drifted: cache profile `{profile_name}` has drifted from \
                             its measured fingerprint"
                        ),
                    ));
                }
            }
            if let Some(expected_rev) = raw.profile_revision {
                if reg.revision != expected_rev {
                    return Err(invalid(
                        "cache.profile_revision",
                        format!(
                            "cache_profile_revision_mismatch: deployment pins cache profile \
                             `{profile_name}` revision {expected_rev}, host publishes revision {}",
                            reg.revision
                        ),
                    ));
                }
            }
            if let Some(declared_kind) = raw.kind {
                if declared_kind != reg.kind {
                    return Err(invalid(
                        "cache.kind",
                        format!(
                            "cache_kind_mismatch: deployment declares kind `{}`, but cache \
                             profile `{profile_name}` is kind `{}`",
                            declared_kind.as_str(),
                            reg.kind.as_str()
                        ),
                    ));
                }
            }
            if reg.attachment_mode != CacheAttachmentMode::Connector {
                return Err(invalid(
                    "cache.profile",
                    format!(
                        "cache_attachment_unsupported: attachment_mode `{}` is reserved for a \
                         future release; Phase 1 supports `connector` only",
                        reg.attachment_mode.as_str()
                    ),
                ));
            }
            if !reg.supported_engines.contains(&engine) {
                return Err(invalid(
                    "cache.profile",
                    format!(
                        "cache_engine_unsupported: cache profile `{profile_name}` does not \
                         support engine `{}`",
                        engine.name()
                    ),
                ));
            }
            if !reg.supported_apis.contains(&api) {
                return Err(invalid(
                    "cache.profile",
                    format!(
                        "cache_api_unsupported: cache profile `{profile_name}` does not \
                         support `api: {}`",
                        api.name()
                    ),
                ));
            }
            (
                Some(ResolvedCacheProfile::from_registration(
                    profile_name.to_owned(),
                    reg,
                )),
                reg.kind,
            )
        }
        None => {
            if raw.profile_revision.is_some() {
                return Err(invalid(
                    "cache.profile_revision",
                    "cache.profile_revision requires `cache.profile`",
                ));
            }
            let kind = raw.kind.ok_or_else(|| {
                ConfigError::new(
                    ConfigErrorCode::MissingRequired,
                    "cache.kind",
                    "cache.kind is required when `cache.profile` is omitted",
                )
            })?;
            (None, kind)
        }
    };

    match backend {
        CacheBackend::ShardioKv => {}
    }

    if !matches!(engine, Engine::Vllm | Engine::Sglang) {
        return Err(invalid(
            "cache.mode",
            format!(
                "cache_unsupported_engine: Shardio KV connector mode is only supported for `vllm` \
                 and `sglang` profiles, not `{}`",
                engine.name()
            ),
        ));
    }

    if !matches!(
        api,
        DeploymentApi::Chat | DeploymentApi::Decisions | DeploymentApi::Extractions
    ) {
        return Err(invalid(
            "cache.mode",
            format!(
                "cache_unsupported_api: Shardio KV is only supported for generative APIs \
                 (`chat`, `decisions`, `extractions`), not `api: {}`",
                api.name()
            ),
        ));
    }

    if lmcache_mode == LmcacheMode::Required {
        return Err(invalid(
            "cache.mode",
            "cache_lmcache_conflict: `cache.mode: on` cannot be combined with \
             `lmcache: required`; set `lmcache: off` or `lmcache: auto`",
        ));
    }

    if engine == Engine::Vllm && kv_transfer_config_set {
        return Err(invalid(
            "cache.mode",
            "cache_kv_transfer_conflict: `cache.mode: on` cannot be combined with an \
             explicit `--kv-transfer-config` in engine_args or extra_args",
        ));
    }

    let retention_zero =
        deployment_retention == Retention::Zero || host_retention == Retention::Zero;
    if retention_zero {
        // ADR 0059 A3 §2: fail-closed ZDR admission.
        if engine != Engine::Vllm {
            return Err(invalid(
                "cache.mode",
                format!(
                    "retention_zero:shardiokv_salt_unsupported: memory-only Shardio KV under \
                     `retention: zero` requires `vllm` (with per-request `cache_salt` isolation), \
                     not `{}`",
                    engine.name()
                ),
            ));
        }
        if !EngineVersion::parse(profile_build_fingerprint.trim())
            .is_some_and(|v| v.at_least(&VLLM_CACHE_SALT_MINIMUM))
        {
            return Err(invalid(
                "cache.mode",
                format!(
                    "retention_zero:shardiokv_salt_unsupported: memory-only Shardio KV under \
                     `retention: zero` requires vLLM >= {VLLM_CACHE_SALT_MINIMUM} for `cache_salt` \
                     isolation; profile build_fingerprint is `{profile_build_fingerprint}`"
                ),
            ));
        }
        check_zdr_shardiokv_constraints(&raw, api)?;
        if !resolved_profile
            .as_ref()
            .is_some_and(|p| p.supports_memory_only_zdr)
        {
            return Err(invalid(
                "cache.profile",
                "retention_zero:shardiokv_zdr_unsupported: cache profile does not advertise \
                 `supports_memory_only_zdr: true` (requires Shardio KV >= 0.8.0)",
            ));
        }
    }

    let max_ttl_secs = validate_max_ttl_secs(raw.max_ttl_secs, retention_zero)?;
    let scope = raw.scope;
    let config = crate::shardiokv::normalize_shardiokv_fields_at("cache", to_raw_shardiokv(raw))?
        .expect("mode is On");

    Ok(Some(EffectiveCache::ShardioKv(EffectiveShardioKvCache {
        profile: resolved_profile,
        scope,
        max_ttl_secs,
        memory_only_zdr: retention_zero,
        config,
    })))
}

/// Maximum connector directory tree total size measured (64 MiB).
pub const MAX_CONNECTOR_TREE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum number of files allowed inside a measured connector directory.
pub const MAX_CONNECTOR_TREE_FILES: usize = 1024;
/// Maximum directory depth allowed inside a measured connector directory.
pub const MAX_CONNECTOR_TREE_DEPTH: usize = 16;

/// Errors returned while measuring a cache prefix (`daemon_bin` + optional
/// `connector_dir`) for registration or launch-time drift verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheMeasureError {
    pub detail: String,
}

impl std::fmt::Display for CacheMeasureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for CacheMeasureError {}

fn measure_err(detail: impl Into<String>) -> CacheMeasureError {
    CacheMeasureError {
        detail: detail.into(),
    }
}

fn is_normalized_abs_path(path: &Path) -> bool {
    path.is_absolute()
        && path.components().all(|c| {
            matches!(
                c,
                std::path::Component::RootDir | std::path::Component::Normal(_)
            )
        })
}

#[cfg(unix)]
fn current_euid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and never fails.
    unsafe { libc::geteuid() }
}

#[cfg(unix)]
fn uid_allowed(uid: u32, euid: u32, extra_allowed_uid: Option<u32>) -> bool {
    uid == 0 || uid == euid || extra_allowed_uid == Some(uid)
}

/// Open a regular non-symlink file with `O_NOFOLLOW | O_NONBLOCK`, check ownership
/// (root, current euid, or `extra_allowed_uid`), forbid group/world write
/// (`0o022`), optionally require executable bits (`0o111`), stream-hash its
/// contents up to `max_bytes`, and return `(byte_len, sha256_digest)`.
#[cfg(unix)]
fn measure_regular_file(
    label: &str,
    path: &Path,
    require_executable: bool,
    max_bytes: u64,
    extra_allowed_uid: Option<u32>,
) -> Result<(u64, [u8; 32]), CacheMeasureError> {
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};

    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                measure_err(format!("{label} {} must not be a symlink", path.display()))
            } else {
                measure_err(format!("{label} {} cannot be opened: {e}", path.display()))
            }
        })?;
    let meta = file
        .metadata()
        .map_err(|e| measure_err(format!("{label} {} cannot be stat'd: {e}", path.display())))?;
    if !meta.file_type().is_file() {
        return Err(measure_err(format!(
            "{label} {} must be a regular non-symlink file",
            path.display()
        )));
    }
    let euid = current_euid();
    if !uid_allowed(meta.uid(), euid, extra_allowed_uid) {
        return Err(measure_err(format!(
            "{label} {} must be owned by root or allowed user (uid {euid}), found uid {}",
            path.display(),
            meta.uid()
        )));
    }
    let mode = meta.permissions().mode() & 0o7777;
    if (mode & 0o022) != 0 {
        return Err(measure_err(format!(
            "{label} {} must not be group- or world-writable (mode {:04o})",
            path.display(),
            mode
        )));
    }
    if require_executable && (mode & 0o111) == 0 {
        return Err(measure_err(format!(
            "{label} {} must be executable (mode {:04o})",
            path.display(),
            mode
        )));
    }
    if meta.len() > max_bytes {
        return Err(measure_err(format!(
            "{label} {} exceeds maximum size of {max_bytes} bytes",
            path.display()
        )));
    }
    let mut reader = file.take(max_bytes.saturating_add(1));
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| measure_err(format!("{label} {} read error: {e}", path.display())))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(measure_err(format!(
                "{label} {} exceeds maximum size of {max_bytes} bytes",
                path.display()
            )));
        }
        hasher.update(&buf[..n]);
    }
    let digest: [u8; 32] = hasher.finalize().into();
    Ok((total, digest))
}

#[cfg(unix)]
fn check_ancestor_chain(
    label: &str,
    path: &Path,
    extra_allowed_uid: Option<u32>,
) -> Result<(), CacheMeasureError> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};

    let canonical = std::fs::canonicalize(path).map_err(|e| {
        measure_err(format!(
            "{label} {} cannot be canonicalized: {e}",
            path.display()
        ))
    })?;
    if canonical != path {
        return Err(measure_err(format!(
            "{label} {} contains a symlinked ancestor or non-canonical component (resolved to {})",
            path.display(),
            canonical.display()
        )));
    }
    let euid = current_euid();
    for ancestor in path.ancestors().skip(1) {
        let dir_fd = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_NONBLOCK)
            .open(ancestor)
            .map_err(|e| {
                if e.raw_os_error() == Some(libc::ELOOP) {
                    measure_err(format!(
                        "{label} ancestor {} must not be a symlink",
                        ancestor.display()
                    ))
                } else {
                    measure_err(format!(
                        "{label} ancestor {} cannot be opened: {e}",
                        ancestor.display()
                    ))
                }
            })?;
        let meta = dir_fd.metadata().map_err(|e| {
            measure_err(format!(
                "{label} ancestor {} cannot be stat'd: {e}",
                ancestor.display()
            ))
        })?;
        if !meta.file_type().is_dir() {
            return Err(measure_err(format!(
                "{label} ancestor {} must be a real directory",
                ancestor.display()
            )));
        }
        if !uid_allowed(meta.uid(), euid, extra_allowed_uid) {
            return Err(measure_err(format!(
                "{label} ancestor {} must be owned by root or allowed user (uid {euid}), found uid {}",
                ancestor.display(),
                meta.uid()
            )));
        }
        let mode = meta.permissions().mode() & 0o7777;
        // Ancestor directories must not allow third-party renames: either not
        // group/world-writable, or sticky-bit protected (e.g., `/tmp` `1777`).
        if (mode & 0o022) != 0 && (mode & 0o1000) == 0 {
            return Err(measure_err(format!(
                "{label} ancestor {} must not be non-sticky group- or world-writable (mode {:04o})",
                ancestor.display(),
                mode
            )));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn check_trusted_dir(
    label: &str,
    path: &Path,
    extra_allowed_uid: Option<u32>,
) -> Result<(), CacheMeasureError> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};

    let dir_fd = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                measure_err(format!("{label} {} must not be a symlink", path.display()))
            } else {
                measure_err(format!(
                    "{label} {} cannot be opened as a directory: {e}",
                    path.display()
                ))
            }
        })?;
    let meta = dir_fd
        .metadata()
        .map_err(|e| measure_err(format!("{label} {} cannot be stat'd: {e}", path.display())))?;
    if !meta.file_type().is_dir() {
        return Err(measure_err(format!(
            "{label} {} must be a real directory",
            path.display()
        )));
    }
    let euid = current_euid();
    if !uid_allowed(meta.uid(), euid, extra_allowed_uid) {
        return Err(measure_err(format!(
            "{label} {} must be owned by root or allowed user (uid {euid}), found uid {}",
            path.display(),
            meta.uid()
        )));
    }
    let mode = meta.permissions().mode() & 0o7777;
    if (mode & 0o022) != 0 {
        return Err(measure_err(format!(
            "{label} {} must not be group- or world-writable (mode {:04o})",
            path.display(),
            mode
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn walk_connector_tree(
    root: &Path,
    dir: &Path,
    rel_prefix: &str,
    depth: usize,
    files: &mut BTreeMap<String, [u8; 32]>,
    total_bytes: &mut u64,
    extra_allowed_uid: Option<u32>,
) -> Result<(), CacheMeasureError> {
    if depth > MAX_CONNECTOR_TREE_DEPTH {
        return Err(measure_err(format!(
            "connector_dir {} exceeds maximum nesting depth of {MAX_CONNECTOR_TREE_DEPTH}",
            root.display()
        )));
    }
    check_trusted_dir("connector directory", dir, extra_allowed_uid)?;
    let mut entries = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|e| {
        measure_err(format!(
            "connector directory {} cannot be read: {e}",
            dir.display()
        ))
    })? {
        let entry = entry.map_err(|e| {
            measure_err(format!(
                "connector directory {} entry error: {e}",
                dir.display()
            ))
        })?;
        entries.push(entry);
    }
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let name_os = entry.file_name();
        let name = name_os.to_str().ok_or_else(|| {
            measure_err(format!(
                "connector entry under {} has non-UTF-8 name",
                dir.display()
            ))
        })?;
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path).map_err(|e| {
            measure_err(format!(
                "connector entry {} cannot be stat'd: {e}",
                path.display()
            ))
        })?;
        if meta.file_type().is_symlink() {
            return Err(measure_err(format!(
                "connector_dir must not contain symlinks: {}",
                path.display()
            )));
        }
        let rel = if rel_prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{rel_prefix}/{name}")
        };
        if meta.file_type().is_dir() {
            if name == "__pycache__" || name.ends_with(".dist-info") || name.ends_with(".egg-info")
            {
                return Err(measure_err(format!(
                    "connector_dir forbids `{name}` directory: {}",
                    path.display()
                )));
            }
            walk_connector_tree(
                root,
                &path,
                &rel,
                depth + 1,
                files,
                total_bytes,
                extra_allowed_uid,
            )?;
        } else if meta.file_type().is_file() {
            if !name.ends_with(".py") {
                return Err(measure_err(format!(
                    "connector_dir allows only `.py` source files (refusing `{name}` at {})",
                    path.display()
                )));
            }
            if files.len() >= MAX_CONNECTOR_TREE_FILES {
                return Err(measure_err(format!(
                    "connector_dir {} exceeds maximum file count of {MAX_CONNECTOR_TREE_FILES}",
                    root.display()
                )));
            }
            let remaining = MAX_CONNECTOR_TREE_BYTES.saturating_sub(*total_bytes);
            let (len, digest) =
                measure_regular_file("connector file", &path, false, remaining, extra_allowed_uid)?;
            *total_bytes = total_bytes.saturating_add(len);
            if *total_bytes > MAX_CONNECTOR_TREE_BYTES {
                return Err(measure_err(format!(
                    "connector_dir {} exceeds maximum total size of {MAX_CONNECTOR_TREE_BYTES} bytes",
                    root.display()
                )));
            }
            files.insert(rel, digest);
        } else {
            return Err(measure_err(format!(
                "connector_dir must contain only real directories and `.py` files: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

/// ADR 0060 §1 / §3: deterministically measure a cache installation prefix
/// (`daemon_bin` and, when `attachment_mode == connector`, `connector_dir`) into
/// a canonical `sha256:<64 lowercase hex>` build fingerprint.
///
/// Refuses:
/// - non-absolute or unnormalized paths;
/// - symlinks anywhere (`daemon_bin`, `connector_dir`, or any descendant);
/// - files or directories not owned by root or the current user;
/// - group- or world-writable files or directories (`mode & 0o022 != 0`);
/// - non-executable `daemon_bin` or empty/oversized binaries;
/// - `.pth`, `.so`, `.pyd`, `.pyc`, `.pyo`, `__pycache__`, `*.dist-info`,
///   `*.egg-info`, or any top-level entry outside the backend's package allowlist
///   (`shardiokv_vllm`, `shardiokv_sglang` for `CacheBackend::ShardioKv`).
#[cfg(unix)]
pub fn measure_cache_prefix(
    daemon_bin: &Path,
    connector_dir: Option<&Path>,
    kind: CacheBackend,
) -> Result<String, CacheMeasureError> {
    measure_cache_prefix_for_owner(daemon_bin, connector_dir, kind, None)
}

/// As [`measure_cache_prefix`], additionally allowing directories and files
/// owned by `extra_allowed_uid` (used when `sudo keystone cache ...` inspects
/// or registers a prefix inside a service-user-owned `state_dir`).
#[cfg(unix)]
pub fn measure_cache_prefix_for_owner(
    daemon_bin: &Path,
    connector_dir: Option<&Path>,
    kind: CacheBackend,
    extra_allowed_uid: Option<u32>,
) -> Result<String, CacheMeasureError> {
    if !is_normalized_abs_path(daemon_bin) {
        return Err(measure_err(format!(
            "daemon_bin {} must be an absolute, normalized path",
            daemon_bin.display()
        )));
    }
    check_ancestor_chain("daemon_bin", daemon_bin, extra_allowed_uid)?;
    let (daemon_len, daemon_digest) = measure_regular_file(
        "daemon_bin",
        daemon_bin,
        true,
        MAX_CACHE_ARTIFACT_BYTES,
        extra_allowed_uid,
    )?;
    if daemon_len == 0 {
        return Err(measure_err(format!(
            "daemon_bin {} must not be empty",
            daemon_bin.display()
        )));
    }

    let mut hasher = Sha256::new();
    hasher.update(b"keystone-cache-prefix-v1\0");
    hasher.update(kind.as_str().as_bytes());
    hasher.update([0u8]);
    hasher.update(b"daemon\0");
    hasher.update(daemon_len.to_be_bytes());
    hasher.update(daemon_digest);

    if let Some(dir) = connector_dir {
        if !is_normalized_abs_path(dir) {
            return Err(measure_err(format!(
                "connector_dir {} must be an absolute, normalized path",
                dir.display()
            )));
        }
        check_ancestor_chain("connector_dir", dir, extra_allowed_uid)?;
        check_trusted_dir("connector_dir", dir, extra_allowed_uid)?;

        let allowed_top: &[&str] = match kind {
            CacheBackend::ShardioKv => &["shardiokv_vllm", "shardiokv_sglang"],
        };
        let mut top_entries = Vec::new();
        for entry in std::fs::read_dir(dir).map_err(|e| {
            measure_err(format!(
                "connector_dir {} cannot be read: {e}",
                dir.display()
            ))
        })? {
            let entry = entry.map_err(|e| {
                measure_err(format!("connector_dir {} entry error: {e}", dir.display()))
            })?;
            top_entries.push(entry);
        }
        top_entries.sort_by_key(|e| e.file_name());

        let mut files = BTreeMap::new();
        let mut total_bytes = 0u64;
        let mut found_package = false;
        for entry in top_entries {
            let name_os = entry.file_name();
            let name = name_os.to_str().ok_or_else(|| {
                measure_err(format!(
                    "connector_dir {} contains a non-UTF-8 entry",
                    dir.display()
                ))
            })?;
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path).map_err(|e| {
                measure_err(format!(
                    "connector_dir entry {} cannot be stat'd: {e}",
                    path.display()
                ))
            })?;
            if meta.file_type().is_symlink() {
                return Err(measure_err(format!(
                    "connector_dir must not contain symlinks: {}",
                    path.display()
                )));
            }
            if !meta.file_type().is_dir() || !allowed_top.contains(&name) {
                return Err(measure_err(format!(
                    "connector_dir {} contains unexpected top-level entry `{name}` (allowed packages: {})",
                    dir.display(),
                    allowed_top.join(", ")
                )));
            }
            found_package = true;
            walk_connector_tree(
                dir,
                &path,
                name,
                1,
                &mut files,
                &mut total_bytes,
                extra_allowed_uid,
            )?;
        }
        if !found_package || files.is_empty() {
            return Err(measure_err(format!(
                "connector_dir {} contains no valid `.py` connector package files",
                dir.display()
            )));
        }

        hasher.update(b"connector\0");
        for (rel, digest) in files {
            let rel_bytes = rel.as_bytes();
            let rel_len = u32::try_from(rel_bytes.len())
                .map_err(|_| measure_err("connector relative path exceeds u32 length"))?;
            hasher.update(rel_len.to_be_bytes());
            hasher.update(rel_bytes);
            hasher.update(digest);
        }
    }

    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_sha(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn sample_registration(zdr: bool) -> CacheProfileRegistration {
        CacheProfileRegistration {
            kind: CacheBackend::ShardioKv,
            version: if zdr { "0.8.0".into() } else { "0.7.0".into() },
            attachment_mode: CacheAttachmentMode::Connector,
            daemon_bin: "/var/lib/keystone/caches/skv/bin/shardiokv".into(),
            connector_dir: Some("/var/lib/keystone/caches/skv/connector".into()),
            supported_engines: vec![Engine::Vllm, Engine::Sglang],
            supported_apis: vec![DeploymentApi::Chat, DeploymentApi::Decisions],
            supports_memory_only_zdr: zdr,
            build_fingerprint: format!("sha256:{}", sample_sha('a')),
            revision: 1,
            state: CacheDriftState::Measured,
            install_receipt: Some(CacheInstallReceipt {
                spec_digest: format!("sha256:{}", sample_sha('b')),
            }),
        }
    }

    fn sample_spec_yaml() -> String {
        format!(
            r#"schema_version: 1
kind: cache_spec
cache: shardiokv
version: "0.8.0"
platform:
  os: linux
  arch: x86_64
attachment_mode: connector
supported_engines:
  - vllm
  - sglang
supported_apis:
  - chat
supports_memory_only_zdr: true
daemon_archive:
  url: https://github.com/shardiolabs/shardiokv/releases/download/v0.8.0/shardiokv-0.8.0-linux-x86_64.tar.gz
  sha256: "{daemon_sha}"
  bytes: 5242880
connector_artifact:
  url: https://files.pythonhosted.org/packages/shardiokv-0.8.0-py3-none-any.whl
  sha256: "{conn_sha}"
  bytes: 81920
"#,
            daemon_sha = sample_sha('a'),
            conn_sha = sample_sha('b'),
        )
    }

    #[test]
    fn cache_spec_parses_validates_and_digests_deterministically() {
        let spec = parse_cache_spec(&sample_spec_yaml()).unwrap();
        let d1 = spec.spec_digest().unwrap();
        let d2 = spec.spec_digest().unwrap();
        assert_eq!(d1, d2);
        assert!(is_prefixed_sha256(&d1));

        // Deeply nested or oversized untrusted cache.yaml documents are refused.
        let nested = format!("a: {}{}", "[".repeat(100), "]".repeat(100));
        assert!(parse_cache_spec(&nested).is_err());
        let oversized = "a".repeat((crate::bundle::BUNDLE_MANIFEST_MAX_BYTES as usize) + 1);
        assert!(parse_cache_spec(&oversized).is_err());

        // Non-HTTPS URLs, embedded credentials, and non-hex digests fail closed.
        let http = sample_spec_yaml().replace("https://github.com", "http://github.com");
        assert!(parse_cache_spec(&http).is_err());

        let creds =
            sample_spec_yaml().replace("https://github.com", "https://user:pass@github.com");
        assert!(parse_cache_spec(&creds).is_err());

        let bad_hash = sample_spec_yaml().replace(&sample_sha('a'), "deadbeef");
        assert!(parse_cache_spec(&bad_hash).is_err());

        // Unknown fields (e.g., build scripts) are rejected.
        let with_script = format!("{}\nbuild_script: make\n", sample_spec_yaml());
        assert!(parse_cache_spec(&with_script).is_err());
    }

    #[test]
    fn receipt_matching_requires_measured_state_and_exact_digest() {
        let mut reg = sample_registration(true);
        let digest = format!("sha256:{}", sample_sha('b'));
        assert!(reg.matches_spec_digest(&digest));
        assert!(!reg.matches_spec_digest(&format!("sha256:{}", sample_sha('c'))));

        reg.state = CacheDriftState::Drifted;
        assert!(!reg.matches_spec_digest(&digest));

        reg.state = CacheDriftState::Unmeasured;
        assert!(!reg.matches_spec_digest(&digest));
    }

    #[test]
    fn zdr_admission_enforces_adr_0059_a3_matrix() {
        let mut profiles = BTreeMap::new();
        profiles.insert("skv-080".into(), sample_registration(true));
        profiles.insert("skv-070".into(), sample_registration(false));

        let base_zdr = RawCacheConfig {
            mode: CacheMode::On,
            profile: Some("skv-080".into()),
            codec: ShardioKvCodec::Fp8,
            pool_mib: Some(2048),
            ..Default::default()
        };

        // Valid ZDR: vLLM >= 0.30.0, chat, RAM-only, local, measured ZDR profile.
        let eff = resolve_cache(
            Some(base_zdr.clone()),
            &profiles,
            Engine::Vllm,
            "0.36.0",
            DeploymentApi::Chat,
            Retention::Zero,
            Retention::Standard,
            LmcacheMode::Auto,
            false,
        )
        .unwrap()
        .unwrap();
        assert!(eff.is_memory_only_zdr());
        assert_eq!(eff.shardiokv().max_ttl_secs, Some(DEFAULT_ZDR_MAX_TTL_SECS));
        // Slab-aware host charge: 2048 MiB pool + 64 MiB daemon + 2 * 128 MiB slabs for TP=2.
        let charge = eff.host_charge(2);
        assert_eq!(charge.pool_bytes, 2048 * 1024 * 1024);
        assert_eq!(charge.overhead_bytes, (64 + 256) * 1024 * 1024);

        // SGLang refused under ZDR.
        let err = resolve_cache(
            Some(base_zdr.clone()),
            &profiles,
            Engine::Sglang,
            "1.0.1",
            DeploymentApi::Chat,
            Retention::Zero,
            Retention::Standard,
            LmcacheMode::Auto,
            false,
        )
        .unwrap_err();
        assert!(err
            .detail
            .contains("retention_zero:shardiokv_salt_unsupported"));

        // Older vLLM (< 0.30.0) refused under ZDR.
        let err = resolve_cache(
            Some(base_zdr.clone()),
            &profiles,
            Engine::Vllm,
            "0.29.0",
            DeploymentApi::Chat,
            Retention::Zero,
            Retention::Standard,
            LmcacheMode::Auto,
            false,
        )
        .unwrap_err();
        assert!(err
            .detail
            .contains("retention_zero:shardiokv_salt_unsupported"));

        // Non-chat API refused under ZDR.
        let err = resolve_cache(
            Some(base_zdr.clone()),
            &profiles,
            Engine::Vllm,
            "0.36.0",
            DeploymentApi::Decisions,
            Retention::Zero,
            Retention::Standard,
            LmcacheMode::Auto,
            false,
        )
        .unwrap_err();
        assert!(err
            .detail
            .contains("retention_zero:shardiokv_api_unsupported"));

        // Non-ZDR profile refused under ZDR.
        let mut non_zdr_profile = base_zdr.clone();
        non_zdr_profile.profile = Some("skv-070".into());
        let err = resolve_cache(
            Some(non_zdr_profile),
            &profiles,
            Engine::Vllm,
            "0.36.0",
            DeploymentApi::Chat,
            Retention::Zero,
            Retention::Standard,
            LmcacheMode::Auto,
            false,
        )
        .unwrap_err();
        assert!(err
            .detail
            .contains("retention_zero:shardiokv_zdr_unsupported"));

        // Disk options refused under ZDR.
        let mut with_disk = base_zdr.clone();
        with_disk.l2_disk = Some(true);
        let err = resolve_cache(
            Some(with_disk),
            &profiles,
            Engine::Vllm,
            "0.36.0",
            DeploymentApi::Chat,
            Retention::Zero,
            Retention::Standard,
            LmcacheMode::Auto,
            false,
        )
        .unwrap_err();
        assert!(err.detail.contains("retention_zero:shardiokv_disk"));

        // Peers refused under ZDR.
        let mut with_peers = base_zdr.clone();
        with_peers.peers = vec!["10.0.0.2:19850".into()];
        with_peers.peer_token_file = Some("/etc/keystone/peer.token".into());
        let err = resolve_cache(
            Some(with_peers),
            &profiles,
            Engine::Vllm,
            "0.36.0",
            DeploymentApi::Chat,
            Retention::Zero,
            Retention::Standard,
            LmcacheMode::Auto,
            false,
        )
        .unwrap_err();
        assert!(err.detail.contains("retention_zero:shardiokv_peers"));

        // Out-of-range max_ttl_secs refused.
        let mut bad_ttl = base_zdr.clone();
        bad_ttl.max_ttl_secs = Some(30);
        let err = resolve_cache(
            Some(bad_ttl),
            &profiles,
            Engine::Vllm,
            "0.36.0",
            DeploymentApi::Chat,
            Retention::Zero,
            Retention::Standard,
            LmcacheMode::Auto,
            false,
        )
        .unwrap_err();
        assert_eq!(err.path, "cache.max_ttl_secs");

        // Host-level `retention: zero` with deployment `retention: standard` enforces
        // the exact same ZDR constraints and defaults `max_ttl_secs` to 1800 s.
        let host_zdr = resolve_cache(
            Some(base_zdr.clone()),
            &profiles,
            Engine::Vllm,
            "0.36.0",
            DeploymentApi::Chat,
            Retention::Standard,
            Retention::Zero,
            LmcacheMode::Auto,
            false,
        )
        .unwrap()
        .unwrap();
        assert!(host_zdr.is_memory_only_zdr());
        assert_eq!(
            host_zdr.shardiokv().max_ttl_secs,
            Some(DEFAULT_ZDR_MAX_TTL_SECS)
        );

        // Unbound profile (`profile: None`) is refused under `retention: zero`.
        let unbound_zdr = RawCacheConfig {
            mode: CacheMode::On,
            kind: Some(CacheBackend::ShardioKv),
            codec: ShardioKvCodec::Fp8,
            ..Default::default()
        };
        let err = resolve_cache(
            Some(unbound_zdr),
            &profiles,
            Engine::Vllm,
            "0.36.0",
            DeploymentApi::Chat,
            Retention::Zero,
            Retention::Standard,
            LmcacheMode::Auto,
            false,
        )
        .unwrap_err();
        assert!(err
            .detail
            .contains("retention_zero:shardiokv_zdr_unsupported"));

        // Connector-mode registration rejects non-vLLM/SGLang engines at validation time.
        let mut bad_reg = sample_registration(false);
        bad_reg.supported_engines = vec![Engine::Llamacpp];
        assert_eq!(
            bad_reg.validate("bad").unwrap_err().path,
            "cache_profiles.bad.supported_engines"
        );

        // Host scope refused in Phase 1.
        let mut host_scope = base_zdr;
        host_scope.scope = CacheScope::Host;
        let err = resolve_cache(
            Some(host_scope),
            &profiles,
            Engine::Vllm,
            "0.36.0",
            DeploymentApi::Chat,
            Retention::Standard,
            Retention::Standard,
            LmcacheMode::Auto,
            false,
        )
        .unwrap_err();
        assert!(err.detail.contains("cache_scope_unsupported"));
    }

    #[test]
    fn effective_snapshot_round_trips_cache_profile_zdr_and_preserves_070_bytes() {
        let base_fixture: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/f2-deployment.json")).unwrap();
        let mut all = base_fixture.clone();
        all["host"]["runtime_profiles"]["local"]["engine"] = serde_json::json!("vllm");
        all["host"]["runtime_profiles"]["local"]["build_fingerprint"] = serde_json::json!("0.36.0");

        // 1. Baseline without `cache:` and explicit `cache.mode: off` produce
        // byte-identical effective snapshots, recipe_fingerprints, and command fingerprints.
        let baseline =
            crate::effective::resolve_effective(&all["deployment"], &all["host"]).unwrap();
        assert!(baseline.cache.is_none());
        let baseline_json = serde_json::to_string(&baseline).unwrap();
        assert!(!baseline_json.contains("\"cache\""));
        let baseline_cmd_fp =
            crate::effective::deployment_command_fingerprint(&all["deployment"], 600_000).unwrap();

        let mut with_off = all.clone();
        with_off["deployment"]["cache"] = serde_json::json!({ "mode": "off" });
        let off = crate::effective::resolve_effective(&with_off["deployment"], &with_off["host"])
            .unwrap();
        assert!(off.cache.is_none());
        assert_eq!(serde_json::to_string(&off).unwrap(), baseline_json);
        assert_eq!(off.recipe_fingerprint, baseline.recipe_fingerprint);
        assert_eq!(
            crate::effective::deployment_command_fingerprint(&with_off["deployment"], 600_000)
                .unwrap(),
            baseline_cmd_fp
        );

        // 2. Setting both `cache:` and legacy `shardiokv:` is refused in both
        // command fingerprinting and effective resolution.
        let mut both = all.clone();
        both["deployment"]["shardiokv"] = serde_json::json!({ "mode": "off" });
        both["deployment"]["cache"] = serde_json::json!({ "mode": "off" });
        assert!(
            crate::effective::resolve_effective(&both["deployment"], &both["host"])
                .unwrap_err()
                .detail
                .contains("cache_shardiokv_conflict")
        );
        assert!(
            crate::effective::deployment_command_fingerprint(&both["deployment"], 600_000)
                .unwrap_err()
                .detail
                .contains("cache_shardiokv_conflict")
        );

        // 3. Bound `cache:` under `retention: zero` freezes the measured cache profile,
        // round-trips through `decode_effective_snapshot` with exact equality, and
        // rejects tampered snapshots.
        let reg = sample_registration(true);
        all["host"]["cache_profiles"] = serde_json::json!({ "skv-080": reg });
        all["deployment"]["retention"] = serde_json::json!("zero");
        all["deployment"]["cache"] = serde_json::json!({
            "mode": "on",
            "profile": "skv-080",
            "codec": "fp8",
            "pool_mib": 2048,
            "per_salt_mib": 512,
        });
        let resolved =
            crate::effective::resolve_effective(&all["deployment"], &all["host"]).unwrap();
        let cache = resolved.cache.as_ref().unwrap();
        assert!(cache.is_memory_only_zdr());
        assert_eq!(
            cache.shardiokv().max_ttl_secs,
            Some(DEFAULT_ZDR_MAX_TTL_SECS)
        );
        assert_eq!(
            cache.daemon_bin(),
            Some("/var/lib/keystone/caches/skv/bin/shardiokv")
        );
        assert_eq!(
            cache.connector_dir(),
            Some("/var/lib/keystone/caches/skv/connector")
        );
        assert_ne!(resolved.recipe_fingerprint, baseline.recipe_fingerprint);

        let encoded = serde_json::to_string(&resolved).unwrap();
        let decoded = crate::effective::decode_effective_snapshot(&encoded).unwrap();
        assert_eq!(decoded, resolved);

        // Tampering with `memory_only_zdr` or `max_ttl_secs` fails exact-equality decode.
        let mut tampered: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        tampered["cache"]["memory_only_zdr"] = serde_json::json!(false);
        assert!(crate::effective::decode_effective_snapshot(&tampered.to_string()).is_err());

        let mut tampered_ttl: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        tampered_ttl["cache"]["max_ttl_secs"] = serde_json::json!(99999);
        assert!(crate::effective::decode_effective_snapshot(&tampered_ttl.to_string()).is_err());

        // Tampering with frozen profile fields (`build_fingerprint`, `daemon_bin`,
        // `connector_dir`, `supports_memory_only_zdr`) fails exact-equality decode.
        for (field, value) in [
            (
                "build_fingerprint",
                serde_json::json!(format!("sha256:{}", sample_sha('c'))),
            ),
            ("daemon_bin", serde_json::json!("/tmp/evil-shardiokv")),
            ("connector_dir", serde_json::json!("/tmp/evil-connector")),
            ("supports_memory_only_zdr", serde_json::json!(false)),
        ] {
            let mut tampered_prof: serde_json::Value = serde_json::from_str(&encoded).unwrap();
            tampered_prof["cache"]["profile"][field] = value;
            assert!(
                crate::effective::decode_effective_snapshot(&tampered_prof.to_string()).is_err(),
                "expected tampered cache.profile.{field} to be rejected"
            );
        }

        // 4. Upgrading host cache profile revision / build_fingerprint changes
        // `recipe_fingerprint` while keeping host-free `deployment_command_fingerprint` stable.
        let cmd_fp_before =
            crate::effective::deployment_command_fingerprint(&all["deployment"], 600_000).unwrap();
        let mut upgraded_reg = sample_registration(true);
        upgraded_reg.revision = 2;
        upgraded_reg.build_fingerprint = format!("sha256:{}", sample_sha('f'));
        let mut upgraded = all.clone();
        upgraded["host"]["cache_profiles"] = serde_json::json!({ "skv-080": upgraded_reg });
        let resolved_v2 =
            crate::effective::resolve_effective(&upgraded["deployment"], &upgraded["host"])
                .unwrap();
        assert_ne!(resolved_v2.recipe_fingerprint, resolved.recipe_fingerprint);
        let cmd_fp_after =
            crate::effective::deployment_command_fingerprint(&upgraded["deployment"], 600_000)
                .unwrap();
        assert_eq!(cmd_fp_before, cmd_fp_after);

        // 5. Drifted / unmeasured host cache profiles fail closed.
        let mut drifted_reg = sample_registration(true);
        drifted_reg.state = CacheDriftState::Drifted;
        let mut drifted = all.clone();
        drifted["host"]["cache_profiles"] = serde_json::json!({ "skv-080": drifted_reg });
        assert!(
            crate::effective::resolve_effective(&drifted["deployment"], &drifted["host"])
                .unwrap_err()
                .detail
                .contains("cache_profile_drifted")
        );

        let mut unmeasured_reg = sample_registration(true);
        unmeasured_reg.state = CacheDriftState::Unmeasured;
        let mut unmeasured = all.clone();
        unmeasured["host"]["cache_profiles"] = serde_json::json!({ "skv-080": unmeasured_reg });
        assert!(crate::effective::resolve_effective(
            &unmeasured["deployment"],
            &unmeasured["host"]
        )
        .unwrap_err()
        .detail
        .contains("cache_profile_unmeasured"));

        // 6. Setting both `cache.profile` and `cache.daemon_bin` is refused.
        let mut bin_conflict = all;
        bin_conflict["deployment"]["cache"]["daemon_bin"] =
            serde_json::json!("/usr/local/bin/shardiokv");
        assert!(crate::effective::resolve_effective(
            &bin_conflict["deployment"],
            &bin_conflict["host"]
        )
        .unwrap_err()
        .detail
        .contains("cache_profile_daemon_bin_conflict"));
    }

    #[cfg(unix)]
    #[test]
    fn measure_cache_prefix_hashes_deterministically_and_refuses_tampering_or_unsafe_entries() {
        use std::os::unix::fs::{symlink, PermissionsExt as _};

        let tmp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let bin = tmp.path().join("shardiokv");
        std::fs::write(&bin, b"#!/bin/sh\necho ok\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let conn = tmp.path().join("connector");
        let vllm_pkg = conn.join("shardiokv_vllm");
        std::fs::create_dir_all(&vllm_pkg).unwrap();
        std::fs::set_permissions(&conn, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&vllm_pkg, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(vllm_pkg.join("__init__.py"), b"").unwrap();
        std::fs::write(
            vllm_pkg.join("connector.py"),
            b"class ShardioKVConnector: pass\n",
        )
        .unwrap();
        std::fs::set_permissions(
            vllm_pkg.join("__init__.py"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        std::fs::set_permissions(
            vllm_pkg.join("connector.py"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();

        let fp1 = measure_cache_prefix(&bin, Some(&conn), CacheBackend::ShardioKv).unwrap();
        assert!(is_prefixed_sha256(&fp1));
        let fp2 = measure_cache_prefix(&bin, Some(&conn), CacheBackend::ShardioKv).unwrap();
        assert_eq!(fp1, fp2);

        // Modifying a `.py` file changes the digest.
        std::fs::write(
            vllm_pkg.join("connector.py"),
            b"class ShardioKVConnector:\n    x = 1\n",
        )
        .unwrap();
        let fp_edited = measure_cache_prefix(&bin, Some(&conn), CacheBackend::ShardioKv).unwrap();
        assert_ne!(fp_edited, fp1);

        // `.so`, `.pth`, `__pycache__`, `*.dist-info`, and unexpected top-level files are refused.
        let bad_so = vllm_pkg.join("native.so");
        std::fs::write(&bad_so, b"\x7fELF").unwrap();
        assert!(measure_cache_prefix(&bin, Some(&conn), CacheBackend::ShardioKv).is_err());
        std::fs::remove_file(&bad_so).unwrap();

        let bad_pth = conn.join("evil.pth");
        std::fs::write(&bad_pth, b"import os\n").unwrap();
        assert!(measure_cache_prefix(&bin, Some(&conn), CacheBackend::ShardioKv).is_err());
        std::fs::remove_file(&bad_pth).unwrap();

        let bad_dist = conn.join("shardiokv-0.8.0.dist-info");
        std::fs::create_dir(&bad_dist).unwrap();
        assert!(measure_cache_prefix(&bin, Some(&conn), CacheBackend::ShardioKv).is_err());
        std::fs::remove_dir(&bad_dist).unwrap();

        let bad_pycache = vllm_pkg.join("__pycache__");
        std::fs::create_dir(&bad_pycache).unwrap();
        assert!(measure_cache_prefix(&bin, Some(&conn), CacheBackend::ShardioKv).is_err());
        std::fs::remove_dir(&bad_pycache).unwrap();

        // Symlink inside connector_dir is refused.
        let link = vllm_pkg.join("link.py");
        symlink(vllm_pkg.join("connector.py"), &link).unwrap();
        assert!(measure_cache_prefix(&bin, Some(&conn), CacheBackend::ShardioKv).is_err());
        std::fs::remove_file(&link).unwrap();

        // Symlink daemon_bin is refused.
        let bin_link = tmp.path().join("shardiokv-link");
        symlink(&bin, &bin_link).unwrap();
        assert!(measure_cache_prefix(&bin_link, Some(&conn), CacheBackend::ShardioKv).is_err());

        // Group/world-writable file is refused.
        std::fs::set_permissions(
            vllm_pkg.join("connector.py"),
            std::fs::Permissions::from_mode(0o664),
        )
        .unwrap();
        assert!(measure_cache_prefix(&bin, Some(&conn), CacheBackend::ShardioKv).is_err());
        std::fs::set_permissions(
            vllm_pkg.join("connector.py"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();

        // Non-executable daemon_bin is refused.
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(measure_cache_prefix(&bin, Some(&conn), CacheBackend::ShardioKv).is_err());
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Symlinked ancestor of daemon_bin or connector_dir is refused.
        let alias_root = tmp.path().join("alias");
        symlink(tmp.path(), &alias_root).unwrap();
        assert!(measure_cache_prefix(
            &alias_root.join("shardiokv"),
            Some(&conn),
            CacheBackend::ShardioKv
        )
        .is_err());
        assert!(measure_cache_prefix(
            &bin,
            Some(&alias_root.join("connector")),
            CacheBackend::ShardioKv
        )
        .is_err());

        // Non-sticky group-writable parent directory of daemon_bin or connector_dir is refused.
        let loose_parent = tmp.path().join("loose-parent");
        let loose_bin = loose_parent.join("shardiokv");
        std::fs::create_dir(&loose_parent).unwrap();
        std::fs::write(&loose_bin, b"#!/bin/sh\necho ok\n").unwrap();
        std::fs::set_permissions(&loose_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&loose_parent, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(measure_cache_prefix(&loose_bin, Some(&conn), CacheBackend::ShardioKv).is_err());
        std::fs::set_permissions(&loose_parent, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(measure_cache_prefix(&loose_bin, Some(&conn), CacheBackend::ShardioKv).is_ok());
    }
}
