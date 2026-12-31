//! ADR 0045 / SPEC §§4.2, 14, 15.1–15.3, 17: inert model bundle manifests,
//! content manifests, immutable bundle locks, evidence binding and confirmation
//! digest rules.
//!
//! This module performs pure bounded data validation only. It executes no
//! subprocesses, network requests, filesystem writes, or engine code.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::deployment_defaults::split_hf;
use crate::drafters::{self, Catalog};
use crate::engine_install::{self, EngineInstall, StrictLock};
use crate::engine_policy::{self, Engine as PolicyEngine, Sensitivity};

pub const BUNDLE_SCHEMA_VERSION: u32 = 1;
pub const BUNDLE_SCHEMA_VERSION_V2: u32 = 2;
pub const BUNDLE_LOCK_SCHEMA_VERSION: u32 = 1;
pub const BUNDLE_MANIFEST_MAX_BYTES: u64 = 256 * 1024;
pub const DEPLOYMENT_MAX_BYTES: u64 = 1024 * 1024;
pub const PAYLOAD_MAX_BYTES: u64 = 16 * 1024 * 1024;
pub const PAYLOAD_MAX_FILES: usize = 1024;
pub const MAX_TRAVERSAL_DEPTH: usize = 8;
pub const MAX_REGISTRY_BUNDLES: usize = 1024;
pub const MAX_VARIANTS: usize = 64;
pub const MAX_NOTICES: usize = 64;
pub const MAX_EVIDENCE_MEASUREMENTS: usize = 128;

pub const EVIDENCE_DISCLAIMER: &str = "A content hash authenticates the recorded claim's bytes, \
not whether the claimed experiment ran, quality approval, or host qualification. Evidence never \
grants approvals, raises resource limits, or supplies trusted admission measurements.";

static HIDDEN: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(r"[\p{Cc}\p{Cf}]").expect("Unicode control and format categories")
});

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{code}: {message}")]
pub struct BundleError {
    pub code: &'static str,
    pub message: String,
}

impl BundleError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

type Result<T, E = BundleError> = std::result::Result<T, E>;

fn refuse<T>(code: &'static str, message: impl Into<String>) -> Result<T> {
    Err(BundleError::new(code, message))
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn sha256_prefixed(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

pub fn is_hex_pin(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validate a registry name: owner-selected namespace identifier.
pub fn validate_registry_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || matches!(name, "." | "..")
        || !name.as_bytes()[0].is_ascii_alphanumeric()
        || !name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        })
    {
        return refuse(
            "invalid_registry_name",
            "registry name must be 1–64 lowercase ASCII letters, digits, '.', '_' or '-', starting with an alphanumeric character",
        );
    }
    Ok(())
}

/// Validate a bundle ID (`publisher/name` or single slug).
pub fn validate_bundle_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 128 || id.starts_with('/') || id.ends_with('/') {
        return refuse(
            "invalid_bundle_id",
            "bundle id must be 1–128 characters without leading or trailing '/'",
        );
    }
    let segments: Vec<&str> = id.split('/').collect();
    if segments.len() > 2 {
        return refuse(
            "invalid_bundle_id",
            "bundle id may contain at most one '/' separating publisher and name",
        );
    }
    for segment in segments {
        if segment.is_empty()
            || matches!(segment, "." | "..")
            || !segment.as_bytes()[0].is_ascii_alphanumeric()
            || !segment.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
            })
        {
            return refuse(
                "invalid_bundle_id",
                "bundle id segments must use lowercase ASCII letters, digits, '.', '_' or '-'",
            );
        }
    }
    Ok(())
}

fn validate_variant_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 64
        || matches!(id, "." | "..")
        || !id.as_bytes()[0].is_ascii_alphanumeric()
        || !id.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        })
    {
        return refuse(
            "invalid_bundle",
            "variant id must be 1–64 lowercase ASCII letters, digits, '.', '_' or '-'",
        );
    }
    Ok(())
}

pub fn validate_display_text(value: &str, field: &str, max_len: usize) -> Result<()> {
    if value.trim().is_empty() || value.len() > max_len {
        return refuse(
            "invalid_bundle",
            format!("{field} must be non-empty and at most {max_len} bytes"),
        );
    }
    if HIDDEN.is_match(value) {
        return refuse(
            "invalid_bundle",
            format!("{field} must not contain control or invisible format characters"),
        );
    }
    Ok(())
}

/// Portable bundle/registry relative payload path validation (ADR 0045 §§1–3).
/// Rejects absolute paths, `..`, `.`, NUL, backslashes, colons/drive prefixes,
/// control/format characters, `.git` components, and depth > 8.
pub fn validate_payload_path(path: &str) -> Result<()> {
    if path.is_empty()
        || path.len() > 4096
        || path.starts_with('/')
        || path.contains(['\\', '\0', ':'])
        || HIDDEN.is_match(path)
    {
        return refuse(
            "unsafe_bundle_path",
            format!("bundle path must be a normalized relative path: {path}"),
        );
    }
    let parts: Vec<&str> = path.split('/').collect();
    if parts.len() > MAX_TRAVERSAL_DEPTH {
        return refuse(
            "bundle_depth_exceeded",
            format!("bundle path exceeds maximum depth {MAX_TRAVERSAL_DEPTH}: {path}"),
        );
    }
    for part in &parts {
        if part.is_empty() || *part == "." || *part == ".." {
            return refuse(
                "unsafe_bundle_path",
                format!("bundle path contains invalid component: {path}"),
            );
        }
        if part.eq_ignore_ascii_case(".git") {
            return refuse(
                "unsafe_bundle_path",
                format!("bundle path cannot reference .git metadata: {path}"),
            );
        }
    }
    if Path::new(path)
        .components()
        .any(|c| !matches!(c, Component::Normal(_)))
    {
        return refuse(
            "unsafe_bundle_path",
            format!("bundle path contains non-normal component: {path}"),
        );
    }
    Ok(())
}

/// Reject duplicate or ASCII-case-colliding paths (ADR 0045 §2).
pub fn check_case_collisions<'a>(paths: impl IntoIterator<Item = &'a str>) -> Result<()> {
    let mut seen_lower: BTreeMap<String, &str> = BTreeMap::new();
    for path in paths {
        let lower = path.to_ascii_lowercase();
        if let Some(existing) = seen_lower.insert(lower, path) {
            return refuse(
                "bundle_path_collision",
                format!("bundle contains duplicate or case-colliding paths: {existing} and {path}"),
            );
        }
    }
    Ok(())
}

/// Validate a Git repository URL accepted by ADR 0045 §3.
/// Accepts HTTPS (canonical, no credentials/query/fragment/backslash/controls)
/// and explicit `ssh://[user@]host[:port]/path` (no password/query/fragment).
/// Rejects `file:`, `ext:`, remote helpers (`::`), option-like leading `-`,
/// embedded credentials, and control characters.
pub fn validate_git_url(url: &str) -> Result<GitTransportKind> {
    let lower = url.to_ascii_lowercase();
    if lower.starts_with("file:")
        || lower.starts_with("ext:")
        || lower.starts_with("fd:")
        || lower.starts_with("git::")
        || url.contains("::")
    {
        return refuse(
            "disallowed_git_transport",
            "only HTTPS and explicit ssh:// Git transports are permitted; file:, ext:, and remote helpers are refused",
        );
    }
    if url.is_empty()
        || url.len() > 2048
        || url.trim() != url
        || url.starts_with('-')
        || HIDDEN.is_match(url)
        || url.contains(['\\', '\0', ' ', '\t'])
    {
        return refuse(
            "invalid_git_url",
            "Git URL must not be empty, option-like, padded, or contain whitespace, backslashes, or control characters",
        );
    }
    let parsed = reqwest::Url::parse(url)
        .map_err(|_| BundleError::new("invalid_git_url", "invalid Git repository URL"))?;
    match parsed.scheme() {
        "https" => {
            if parsed.host_str().is_none()
                || !parsed.username().is_empty()
                || parsed.password().is_some()
                || parsed.fragment().is_some()
                || parsed.query().is_some()
                || parsed.path().is_empty()
                || parsed.path() == "/"
            {
                return refuse(
                    "invalid_git_url",
                    "HTTPS Git URL must have a host and path, without embedded credentials, query, or fragment",
                );
            }
            Ok(GitTransportKind::Https)
        }
        "ssh" => {
            if parsed.host_str().is_none()
                || parsed.password().is_some()
                || parsed.fragment().is_some()
                || parsed.query().is_some()
                || parsed.path().is_empty()
                || parsed.path() == "/"
                || parsed.host_str().is_some_and(|h| h.starts_with('-'))
                || parsed.username().starts_with('-')
            {
                return refuse(
                    "invalid_git_url",
                    "SSH Git URL must be ssh://[user@]host[:port]/path without embedded password, query, fragment, or option-like host/user",
                );
            }
            Ok(GitTransportKind::Ssh)
        }
        _ => refuse(
            "disallowed_git_transport",
            "only HTTPS and explicit ssh:// Git transports are permitted",
        ),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitTransportKind {
    Https,
    Ssh,
}

/// Validate a Git ref argument (branch, tag, or full commit SHA).
pub fn validate_git_ref(reference: &str) -> Result<()> {
    if reference.is_empty()
        || reference.len() > 256
        || reference.starts_with('-')
        || reference.starts_with('/')
        || reference.ends_with('/')
        || reference.contains("..")
        || reference.contains("@{")
        || reference.contains(['\\', '\0', ' ', '\t', '~', '^', ':', '?', '*', '['])
        || HIDDEN.is_match(reference)
    {
        return refuse(
            "invalid_git_ref",
            "Git ref must be a safe non-option ref name or full commit SHA",
        );
    }
    Ok(())
}

/// Parsed bundle selector for `keystone bundle add` (ADR 0045 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleSelector {
    Registry {
        registry: String,
        bundle_id: String,
    },
    Git {
        url: String,
        reference: Option<String>,
        path: Option<String>,
    },
    LocalPath(PathBuf),
}

/// Parse a `bundle add` source selector without guessing on ambiguous inputs.
pub fn parse_bundle_selector(
    raw: &str,
    explicit_ref: Option<&str>,
    explicit_path: Option<&str>,
) -> Result<BundleSelector> {
    if raw.is_empty() || HIDDEN.is_match(raw) {
        return refuse("invalid_selector", "bundle selector must not be empty");
    }
    // Explicit local directory path: `./...`, `../...`, or `/...`.
    if raw.starts_with("./") || raw.starts_with("../") || raw.starts_with('/') {
        if explicit_ref.is_some() || explicit_path.is_some() {
            return refuse(
                "invalid_selector",
                "--ref and --path are only valid with a Git URL selector",
            );
        }
        return Ok(BundleSelector::LocalPath(PathBuf::from(raw)));
    }
    // Explicit Git URL (https:// or ssh://) or rejected transport URL (contains `://` or `file:`/`ext:`/`::`).
    if raw.contains("://")
        || raw.to_ascii_lowercase().starts_with("file:")
        || raw.to_ascii_lowercase().starts_with("ext:")
        || raw.contains("::")
    {
        let (before_hash, inline_path) = match raw.split_once('#') {
            Some((left, right)) => (left, Some(right)),
            None => (raw, None),
        };
        if inline_path.is_some() && explicit_path.is_some() {
            return refuse(
                "ambiguous_selector",
                "specify bundle subdirectory either with #path or --path, not both",
            );
        }
        // Only split `@ref` after the authority section so `ssh://user@host/repo` works cleanly.
        let (url_part, inline_ref) = if let Some(scheme_end) = before_hash.find("://") {
            let after_scheme = &before_hash[scheme_end + 3..];
            if let Some(path_start) = after_scheme.find('/') {
                let path_offset = scheme_end + 3 + path_start;
                let path_part = &before_hash[path_offset..];
                if let Some(at_pos) = path_part.rfind('@') {
                    (
                        &before_hash[..path_offset + at_pos],
                        Some(&path_part[at_pos + 1..]),
                    )
                } else {
                    (before_hash, None)
                }
            } else {
                (before_hash, None)
            }
        } else {
            (before_hash, None)
        };
        if inline_ref.is_some() && explicit_ref.is_some() {
            return refuse(
                "ambiguous_selector",
                "specify Git ref either with @ref or --ref, not both",
            );
        }
        validate_git_url(url_part)?;
        let reference = explicit_ref.or(inline_ref).map(ToOwned::to_owned);
        if let Some(ref r) = reference {
            validate_git_ref(r)?;
        }
        let path = explicit_path.or(inline_path).map(ToOwned::to_owned);
        if let Some(ref p) = path {
            validate_payload_path(p)?;
        }
        return Ok(BundleSelector::Git {
            url: url_part.to_owned(),
            reference,
            path,
        });
    }
    if explicit_ref.is_some() || explicit_path.is_some() {
        return refuse(
            "invalid_selector",
            "--ref and --path are only valid with a Git URL selector",
        );
    }
    // Registry selector: `NAME/ID` (where ID may be `publisher/slug` or `slug`).
    let Some((registry, bundle_id)) = raw.split_once('/') else {
        return refuse(
            "ambiguous_selector",
            "use NAME/ID for a configured registry, https:// or ssh:// for Git, or ./path or /path for a local directory",
        );
    };
    validate_registry_name(registry)?;
    validate_bundle_id(bundle_id)?;
    Ok(BundleSelector::Registry {
        registry: registry.to_owned(),
        bundle_id: bundle_id.to_owned(),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BundleLicense {
    pub bundle: String,
    pub model: String,
    #[serde(default)]
    pub notices: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BundleSourceAttribution {
    pub repository: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BundleEngineRef {
    pub spec: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MemoryKind {
    Unified,
    Discrete,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VariantHardware {
    pub os: String,
    pub arch: String,
    #[serde(default)]
    pub gpu_count: Option<u32>,
    #[serde(default)]
    pub memory_kind: Option<MemoryKind>,
    #[serde(default)]
    pub min_memory_gib: Option<u64>,
    #[serde(default)]
    pub accelerator: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VariantManagement {
    Managed,
    OutsideKeystone,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BundleVariant {
    pub id: String,
    pub hardware: VariantHardware,
    #[serde(default)]
    pub engine: Option<BundleEngineRef>,
    #[serde(default)]
    pub deployment: Option<String>,
    pub management: VariantManagement,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub readme: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ApprovalsRequested {
    #[serde(default)]
    pub options: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub remote_code: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BundleEvidenceRef {
    pub catalog: String,
    #[serde(default)]
    pub measurements: Vec<String>,
}

/// ADR 0060 §4: optional top-level `cache: { spec: cache.yaml }` reference
/// (Bundle `schema_version: 2`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BundleCacheRef {
    pub spec: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BundleManifest {
    pub schema_version: u32,
    pub kind: String,
    pub id: String,
    pub publisher: String,
    pub description: String,
    pub license: BundleLicense,
    #[serde(default)]
    pub source: Option<BundleSourceAttribution>,
    pub content_manifest: String,
    #[serde(default)]
    pub engine: Option<BundleEngineRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<BundleCacheRef>,
    pub variants: Vec<BundleVariant>,
    #[serde(default)]
    pub approvals_requested: ApprovalsRequested,
    #[serde(default)]
    pub evidence: Option<BundleEvidenceRef>,
}

impl BundleManifest {
    pub fn variant(&self, id: &str) -> Option<&BundleVariant> {
        self.variants.iter().find(|v| v.id == id)
    }

    pub fn effective_engine_spec<'a>(&'a self, variant: &'a BundleVariant) -> Option<&'a str> {
        variant
            .engine
            .as_ref()
            .or(self.engine.as_ref())
            .map(|e| e.spec.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ContentEntry {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BundleProvenance {
    Local {
        content_digest: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        attribution_repository: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        observed_git_head: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        observed_git_dirty: Option<bool>,
    },
    Git {
        repository: String,
        commit: String,
        path: String,
        content_digest: String,
    },
}

impl BundleProvenance {
    pub fn content_digest(&self) -> &str {
        match self {
            Self::Local { content_digest, .. } | Self::Git { content_digest, .. } => content_digest,
        }
    }

    pub fn source_kind(&self) -> &'static str {
        match self {
            Self::Local { .. } => "local",
            Self::Git { .. } => "git",
        }
    }

    pub fn summary(&self) -> String {
        match self {
            Self::Local {
                content_digest,
                observed_git_head,
                observed_git_dirty,
                ..
            } => {
                let mut s = format!("local directory ({content_digest})");
                if let Some(head) = observed_git_head {
                    let dirty = if observed_git_dirty.unwrap_or(false) {
                        ", dirty"
                    } else {
                        ""
                    };
                    s.push_str(&format!(" [observed work tree HEAD {head}{dirty}]"));
                }
                s
            }
            Self::Git {
                repository,
                commit,
                path,
                ..
            } => {
                if path.is_empty() {
                    format!("git {repository}@{commit}")
                } else {
                    format!("git {repository}@{commit}#{path}")
                }
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LockedEngineSpec {
    pub path: String,
    pub sha256: String,
    pub spec_digest: String,
    pub engine: String,
    pub mode: engine_install::Mode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lock_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lock_sha256: Option<String>,
    pub patch_paths: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DerivedApprovals {
    pub options: Vec<String>,
    pub paths: Vec<String>,
    pub env: Vec<String>,
    pub remote_code: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ApprovalMismatches {
    pub undeclared_options: Vec<String>,
    pub undeclared_paths: Vec<String>,
    pub undeclared_env: Vec<String>,
    pub undeclared_remote_code: bool,
}

impl ApprovalMismatches {
    pub fn is_empty(&self) -> bool {
        self.undeclared_options.is_empty()
            && self.undeclared_paths.is_empty()
            && self.undeclared_env.is_empty()
            && !self.undeclared_remote_code
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LockedVariant {
    pub id: String,
    pub management: VariantManagement,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engine_spec_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployment_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployment_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub normalized_model_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub normalized_draft_source: Option<String>,
    pub derived_approvals: DerivedApprovals,
    pub approval_mismatches: ApprovalMismatches,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outside_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub readme_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct VerifiedMeasurementRef {
    pub id: String,
    pub entry: String,
    pub engine: String,
    pub engine_build: String,
    pub method: String,
    pub availability: String,
    pub native_only: bool,
    pub target_hf: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drafter_hf: Option<String>,
    pub baseline: Option<String>,
    pub device: String,
    pub context: String,
    pub concurrency: u32,
    pub workload: String,
    pub uncertainty: String,
    pub quality: String,
    pub source: String,
    pub decode_tps: Option<f64>,
    pub aggregate_tps: Option<f64>,
    pub ttft_s: Option<f64>,
    pub peak_memory_gib: Option<f64>,
    pub variant_mismatches: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct VerifiedEvidenceSummary {
    pub catalog_path: String,
    pub catalog_sha256: String,
    pub measurements: Vec<VerifiedMeasurementRef>,
    pub disclaimer: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LockedCacheSpec {
    pub path: String,
    pub sha256: String,
    pub spec_digest: String,
    pub kind: crate::cache::CacheBackend,
    pub version: String,
    pub arch: String,
    pub attachment_mode: crate::cache::CacheAttachmentMode,
    pub supports_memory_only_zdr: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BundleLock {
    pub schema_version: u32,
    pub kind: String,
    pub bundle_id: String,
    pub publisher_claim: String,
    pub unsigned: bool,
    pub source: BundleProvenance,
    pub manifest_sha256: String,
    pub content_manifest_sha256: String,
    pub bundle_digest: String,
    pub engine_specs: BTreeMap<String, LockedEngineSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_spec: Option<LockedCacheSpec>,
    pub variants: Vec<LockedVariant>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<VerifiedEvidenceSummary>,
}

#[derive(Debug, Clone)]
pub struct VerifiedBundle {
    pub manifest: BundleManifest,
    pub content_manifest: Vec<ContentEntry>,
    pub lock: BundleLock,
}

/// Parse and validate `bundle.yaml` as bounded inert data.
pub fn parse_manifest(text: &str) -> Result<BundleManifest> {
    if text.len() as u64 > BUNDLE_MANIFEST_MAX_BYTES {
        return refuse(
            "bundle_manifest_too_large",
            format!("bundle.yaml exceeds {BUNDLE_MANIFEST_MAX_BYTES} byte limit"),
        );
    }
    let value = crate::strict_yaml::build_bounded_value(text, 64)
        .map_err(|e| BundleError::new("invalid_bundle", e.to_string()))?;
    let manifest: BundleManifest = serde_json::from_value(value)
        .map_err(|e| BundleError::new("invalid_bundle", e.to_string()))?;
    validate_manifest(&manifest)?;
    Ok(manifest)
}

fn validate_manifest(manifest: &BundleManifest) -> Result<()> {
    if !matches!(
        manifest.schema_version,
        BUNDLE_SCHEMA_VERSION | BUNDLE_SCHEMA_VERSION_V2
    ) || manifest.kind != "bundle"
    {
        return refuse(
            "invalid_bundle",
            "expected kind: bundle and schema_version: 1 or 2",
        );
    }
    if manifest.cache.is_some() && manifest.schema_version < BUNDLE_SCHEMA_VERSION_V2 {
        return refuse(
            "invalid_bundle",
            "top-level `cache` requires bundle schema_version: 2",
        );
    }
    validate_bundle_id(&manifest.id)?;
    validate_display_text(&manifest.publisher, "publisher", 128)?;
    validate_display_text(&manifest.description, "description", 2048)?;
    validate_display_text(&manifest.license.bundle, "license.bundle", 128)?;
    validate_display_text(&manifest.license.model, "license.model", 128)?;
    if manifest.license.notices.len() > MAX_NOTICES {
        return refuse("invalid_bundle", "too many license notice files");
    }
    let mut seen_notices = BTreeSet::new();
    for notice in &manifest.license.notices {
        validate_payload_member_path(notice)?;
        if !seen_notices.insert(notice.as_str()) {
            return refuse("invalid_bundle", format!("duplicate notice path: {notice}"));
        }
    }
    if let Some(src) = &manifest.source {
        if let Some(repo) = &src.repository {
            validate_git_url(repo)?;
        }
    }
    if manifest.content_manifest != "content.json" {
        return refuse(
            "invalid_bundle",
            "content_manifest must be \"content.json\"",
        );
    }
    if let Some(engine) = &manifest.engine {
        validate_payload_member_path(&engine.spec)?;
    }
    if let Some(cache) = &manifest.cache {
        validate_payload_member_path(&cache.spec)?;
    }
    if manifest.variants.is_empty() || manifest.variants.len() > MAX_VARIANTS {
        return refuse(
            "invalid_bundle",
            format!("bundle must declare 1..={MAX_VARIANTS} variants"),
        );
    }
    let mut seen_variants = BTreeSet::new();
    for variant in &manifest.variants {
        validate_variant_id(&variant.id)?;
        if !seen_variants.insert(variant.id.as_str()) {
            return refuse(
                "invalid_bundle",
                format!("duplicate variant id: {}", variant.id),
            );
        }
        if variant.hardware.os != "linux"
            || !matches!(variant.hardware.arch.as_str(), "aarch64" | "x86_64")
        {
            return refuse(
                "invalid_bundle",
                format!(
                    "variant {} declares unsupported hardware platform {}/{}",
                    variant.id, variant.hardware.os, variant.hardware.arch
                ),
            );
        }
        if variant.hardware.gpu_count == Some(0) {
            return refuse(
                "invalid_bundle",
                format!("variant {} gpu_count must be positive when set", variant.id),
            );
        }
        if let Some(acc) = &variant.hardware.accelerator {
            validate_display_text(acc, "hardware.accelerator", 128)?;
        }
        if let Some(engine) = &variant.engine {
            validate_payload_member_path(&engine.spec)?;
        }
        if let Some(readme) = &variant.readme {
            validate_payload_member_path(readme)?;
        }
        match variant.management {
            VariantManagement::Managed => {
                if variant.reason.is_some() {
                    return refuse(
                        "invalid_bundle",
                        format!("managed variant {} must not set outside reason", variant.id),
                    );
                }
                let Some(dep) = &variant.deployment else {
                    return refuse(
                        "invalid_bundle",
                        format!("managed variant {} requires a deployment file", variant.id),
                    );
                };
                validate_payload_member_path(dep)?;
                if manifest.effective_engine_spec(variant).is_none() {
                    return refuse(
                        "invalid_bundle",
                        format!(
                            "managed variant {} requires a top-level or variant engine.spec",
                            variant.id
                        ),
                    );
                }
            }
            VariantManagement::OutsideKeystone => {
                if variant.deployment.is_some() {
                    return refuse(
                        "invalid_bundle",
                        format!(
                            "outside_keystone variant {} must not declare a managed deployment",
                            variant.id
                        ),
                    );
                }
                let Some(reason) = &variant.reason else {
                    return refuse(
                        "invalid_bundle",
                        format!("outside_keystone variant {} requires a reason", variant.id),
                    );
                };
                validate_display_text(reason, "variant.reason", 512)?;
                if variant.readme.is_none() {
                    return refuse(
                        "invalid_bundle",
                        format!(
                            "outside_keystone variant {} requires a readme path",
                            variant.id
                        ),
                    );
                }
            }
        }
    }
    for opt in &manifest.approvals_requested.options {
        validate_display_text(opt, "approvals_requested.options", 128)?;
    }
    for path in &manifest.approvals_requested.paths {
        validate_display_text(path, "approvals_requested.paths", 256)?;
    }
    for env in &manifest.approvals_requested.env {
        validate_display_text(env, "approvals_requested.env", 128)?;
    }
    if let Some(ev) = &manifest.evidence {
        validate_payload_member_path(&ev.catalog)?;
        if ev.measurements.len() > MAX_EVIDENCE_MEASUREMENTS {
            return refuse(
                "invalid_bundle",
                "too many referenced evidence measurements",
            );
        }
        let mut seen = BTreeSet::new();
        for id in &ev.measurements {
            validate_display_text(id, "evidence.measurements", 128)?;
            if !seen.insert(id.as_str()) {
                return refuse(
                    "invalid_bundle",
                    format!("duplicate evidence measurement id: {id}"),
                );
            }
        }
    }
    Ok(())
}

pub fn validate_payload_member_path(path: &str) -> Result<()> {
    validate_payload_path(path)?;
    if path.eq_ignore_ascii_case("bundle.yaml")
        || path.eq_ignore_ascii_case("content.json")
        || path.eq_ignore_ascii_case("bundle.lock.json")
    {
        return refuse(
            "unsafe_bundle_path",
            format!("payload path cannot reference reserved manifest or lock file {path}"),
        );
    }
    Ok(())
}

/// Parse and validate `content.json` as a strictly sorted list of payload entries.
pub fn parse_content_manifest(text: &str) -> Result<Vec<ContentEntry>> {
    if text.len() as u64 > BUNDLE_MANIFEST_MAX_BYTES {
        return refuse(
            "bundle_manifest_too_large",
            format!("content.json exceeds {BUNDLE_MANIFEST_MAX_BYTES} byte limit"),
        );
    }
    let value = crate::strict_yaml::build_bounded_value(text, 32)
        .map_err(|e| BundleError::new("invalid_content_manifest", e.to_string()))?;
    let entries: Vec<ContentEntry> = serde_json::from_value(value)
        .map_err(|e| BundleError::new("invalid_content_manifest", e.to_string()))?;
    if entries.len() > PAYLOAD_MAX_FILES {
        return refuse(
            "bundle_payload_too_many_files",
            format!("content.json exceeds {PAYLOAD_MAX_FILES} payload file limit"),
        );
    }
    let mut prev: Option<&str> = None;
    let mut total_bytes: u64 = 0;
    for entry in &entries {
        validate_payload_member_path(&entry.path)?;
        if !is_hex_pin(&entry.sha256, 64) {
            return refuse(
                "invalid_content_manifest",
                format!("invalid SHA-256 for {}", entry.path),
            );
        }
        if let Some(p) = prev {
            if entry.path.as_str() <= p {
                return refuse(
                    "invalid_content_manifest",
                    format!(
                        "content.json entries must be strictly sorted by path (near {})",
                        entry.path
                    ),
                );
            }
        }
        prev = Some(entry.path.as_str());
        total_bytes = total_bytes
            .checked_add(entry.bytes)
            .ok_or_else(|| BundleError::new("bundle_payload_too_large", "payload size overflow"))?;
        if total_bytes > PAYLOAD_MAX_BYTES {
            return refuse(
                "bundle_payload_too_large",
                format!("bundle payload exceeds {PAYLOAD_MAX_BYTES} byte limit"),
            );
        }
    }
    check_case_collisions(entries.iter().map(|e| e.path.as_str()))?;
    Ok(entries)
}

/// Compute the canonical domain-separated `bundle_digest` over manifest,
/// content manifest, and sorted payload hashes.
pub fn compute_bundle_digest(
    manifest_sha256: &str,
    content_manifest_sha256: &str,
    entries: &[ContentEntry],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"keystone-bundle-v1\n");
    hasher.update(b"bundle.yaml:");
    hasher.update(manifest_sha256.as_bytes());
    hasher.update(b"\ncontent.json:");
    hasher.update(content_manifest_sha256.as_bytes());
    hasher.update(b"\n");
    for entry in entries {
        hasher.update(entry.path.as_bytes());
        hasher.update(b":");
        hasher.update(entry.bytes.to_string().as_bytes());
        hasher.update(b":");
        hasher.update(entry.sha256.as_bytes());
        hasher.update(b"\n");
    }
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

/// Verify all bytes of a bundle payload, parse every referenced engine spec,
/// patch, strict lock, managed deployment, and optional drafter evidence
/// catalog, and produce an immutable [`BundleLock`].
///
/// `payload_files` must contain every file listed in `content.json` and NO
/// extra unlisted files.
pub fn verify_bundle_payload(
    manifest_bytes: &[u8],
    content_manifest_bytes: &[u8],
    payload_files: &BTreeMap<String, Vec<u8>>,
    provenance_builder: impl FnOnce(String) -> BundleProvenance,
) -> Result<VerifiedBundle> {
    if manifest_bytes.len() as u64 > BUNDLE_MANIFEST_MAX_BYTES {
        return refuse(
            "bundle_manifest_too_large",
            "bundle.yaml exceeds byte limit",
        );
    }
    if content_manifest_bytes.len() as u64 > BUNDLE_MANIFEST_MAX_BYTES {
        return refuse(
            "bundle_manifest_too_large",
            "content.json exceeds byte limit",
        );
    }
    let manifest_text = std::str::from_utf8(manifest_bytes)
        .map_err(|_| BundleError::new("invalid_bundle", "bundle.yaml must be valid UTF-8"))?;
    let content_text = std::str::from_utf8(content_manifest_bytes).map_err(|_| {
        BundleError::new(
            "invalid_content_manifest",
            "content.json must be valid UTF-8",
        )
    })?;
    let manifest = parse_manifest(manifest_text)?;
    let content_manifest = parse_content_manifest(content_text)?;

    // Enforce exact 1:1 correspondence between content.json and staged payload.
    if payload_files.len() != content_manifest.len() {
        return refuse(
            "bundle_content_mismatch",
            format!(
                "bundle payload file count ({}) does not match content.json ({})",
                payload_files.len(),
                content_manifest.len()
            ),
        );
    }
    let mut total_bytes: u64 = 0;
    let mut entry_by_path: BTreeMap<&str, &ContentEntry> = BTreeMap::new();
    for entry in &content_manifest {
        let Some(bytes) = payload_files.get(&entry.path) else {
            return refuse(
                "bundle_content_mismatch",
                format!("missing file listed in content.json: {}", entry.path),
            );
        };
        if bytes.len() as u64 != entry.bytes {
            return refuse(
                "bundle_content_mismatch",
                format!(
                    "byte size mismatch for {} (expected {}, got {})",
                    entry.path,
                    entry.bytes,
                    bytes.len()
                ),
            );
        }
        let actual_sha = sha256_hex(bytes);
        if actual_sha != entry.sha256 {
            return refuse(
                "bundle_content_mismatch",
                format!("SHA-256 mismatch for {}", entry.path),
            );
        }
        total_bytes = total_bytes
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| BundleError::new("bundle_payload_too_large", "payload size overflow"))?;
        if total_bytes > PAYLOAD_MAX_BYTES {
            return refuse("bundle_payload_too_large", "bundle payload exceeds 16 MiB");
        }
        entry_by_path.insert(entry.path.as_str(), entry);
    }
    for path in payload_files.keys() {
        if !entry_by_path.contains_key(path.as_str()) {
            return refuse(
                "bundle_unlisted_file",
                format!("unlisted file present in bundle payload: {path}"),
            );
        }
    }

    // Ensure every notice and readme declared in bundle.yaml is listed in content.json.
    for notice in &manifest.license.notices {
        require_listed(&entry_by_path, notice, "license notice")?;
    }
    for variant in &manifest.variants {
        if let Some(readme) = &variant.readme {
            require_listed(&entry_by_path, readme, "variant readme")?;
        }
    }

    // Verify every referenced engine.yaml (and its patches + optional strict lock) inside payload.
    let mut engine_spec_paths = BTreeSet::new();
    if let Some(e) = &manifest.engine {
        engine_spec_paths.insert(e.spec.as_str());
    }
    for v in &manifest.variants {
        if let Some(e) = &v.engine {
            engine_spec_paths.insert(e.spec.as_str());
        }
    }
    let mut engine_specs = BTreeMap::new();
    for spec_path in engine_spec_paths {
        let locked = verify_embedded_engine_spec(spec_path, payload_files, &entry_by_path)?;
        engine_specs.insert(spec_path.to_owned(), locked);
    }

    // ADR 0060 §4: verify optional top-level `cache.yaml` (Bundle schema_version 2).
    let cache_spec = match &manifest.cache {
        Some(cache_ref) => Some(verify_embedded_cache_spec(
            &cache_ref.spec,
            payload_files,
            &entry_by_path,
        )?),
        None => None,
    };

    // Verify each variant's deployment YAML, portable constraints, and approval derivation.
    let mut variant_deployments: BTreeMap<String, Value> = BTreeMap::new();
    let mut locked_variants = Vec::with_capacity(manifest.variants.len());
    for variant in &manifest.variants {
        let engine_spec_path = manifest
            .effective_engine_spec(variant)
            .map(ToOwned::to_owned);
        match variant.management {
            VariantManagement::OutsideKeystone => {
                locked_variants.push(LockedVariant {
                    id: variant.id.clone(),
                    management: VariantManagement::OutsideKeystone,
                    engine_spec_path,
                    deployment_path: None,
                    deployment_sha256: None,
                    normalized_model_source: None,
                    normalized_draft_source: None,
                    derived_approvals: DerivedApprovals::default(),
                    approval_mismatches: ApprovalMismatches::default(),
                    outside_reason: variant.reason.clone(),
                    readme_path: variant.readme.clone(),
                });
            }
            VariantManagement::Managed => {
                let dep_path = variant
                    .deployment
                    .as_deref()
                    .ok_or_else(|| BundleError::new("invalid_bundle", "missing deployment path"))?;
                let dep_entry = require_listed(&entry_by_path, dep_path, "variant deployment")?;
                let dep_bytes = &payload_files[dep_path];
                if dep_bytes.len() as u64 > DEPLOYMENT_MAX_BYTES {
                    return refuse(
                        "bundle_deployment_too_large",
                        format!("deployment {dep_path} exceeds 1 MiB limit"),
                    );
                }
                let dep_text = std::str::from_utf8(dep_bytes).map_err(|_| {
                    BundleError::new(
                        "invalid_bundle_deployment",
                        format!("deployment {dep_path} must be valid UTF-8"),
                    )
                })?;
                let dep_value = crate::parse_document(dep_text).map_err(|e| {
                    BundleError::new(
                        "invalid_bundle_deployment",
                        format!("deployment {dep_path}: {e}"),
                    )
                })?;
                let engine_name = engine_spec_path
                    .as_deref()
                    .and_then(|p| engine_specs.get(p))
                    .map(|e| e.engine.as_str());
                let (model_pin, draft_pin, derived) =
                    inspect_portable_deployment(&dep_value, engine_name)?;
                let mismatches =
                    compute_approval_mismatches(&manifest.approvals_requested, &derived);
                variant_deployments.insert(variant.id.clone(), dep_value);
                locked_variants.push(LockedVariant {
                    id: variant.id.clone(),
                    management: VariantManagement::Managed,
                    engine_spec_path,
                    deployment_path: Some(dep_path.to_owned()),
                    deployment_sha256: Some(dep_entry.sha256.clone()),
                    normalized_model_source: model_pin,
                    normalized_draft_source: draft_pin,
                    derived_approvals: derived,
                    approval_mismatches: mismatches,
                    outside_reason: None,
                    readme_path: variant.readme.clone(),
                });
            }
        }
    }

    // Verify optional ADR 0042 drafter evidence catalog and cross-check variant pins.
    let evidence = if let Some(ev_ref) = &manifest.evidence {
        let cat_entry = require_listed(&entry_by_path, &ev_ref.catalog, "evidence catalog")?;
        let cat_bytes = &payload_files[&ev_ref.catalog];
        let cat_text = std::str::from_utf8(cat_bytes).map_err(|_| {
            BundleError::new(
                "invalid_bundle_evidence",
                "evidence catalog must be valid UTF-8",
            )
        })?;
        let catalog = drafters::parse(cat_text).map_err(|e| {
            BundleError::new(
                "invalid_bundle_evidence",
                format!("evidence catalog {}: {e}", ev_ref.catalog),
            )
        })?;
        Some(validate_evidence(
            &ev_ref.catalog,
            &cat_entry.sha256,
            &ev_ref.measurements,
            &catalog,
            &locked_variants,
            &variant_deployments,
        )?)
    } else {
        None
    };

    let manifest_sha256 = sha256_hex(manifest_bytes);
    let content_manifest_sha256 = sha256_hex(content_manifest_bytes);
    let bundle_digest = compute_bundle_digest(
        &manifest_sha256,
        &content_manifest_sha256,
        &content_manifest,
    );
    let provenance = provenance_builder(bundle_digest.clone());
    let lock = BundleLock {
        schema_version: BUNDLE_LOCK_SCHEMA_VERSION,
        kind: "bundle_lock".to_owned(),
        bundle_id: manifest.id.clone(),
        publisher_claim: manifest.publisher.clone(),
        unsigned: true,
        source: provenance,
        manifest_sha256,
        content_manifest_sha256,
        bundle_digest,
        engine_specs,
        cache_spec,
        variants: locked_variants,
        evidence,
    };
    Ok(VerifiedBundle {
        manifest,
        content_manifest,
        lock,
    })
}

fn require_listed<'a>(
    entries: &'a BTreeMap<&str, &'a ContentEntry>,
    path: &str,
    label: &str,
) -> Result<&'a ContentEntry> {
    entries.get(path).copied().ok_or_else(|| {
        BundleError::new(
            "bundle_unlisted_file",
            format!("{label} {path} is not listed in content.json"),
        )
    })
}

fn resolve_relative_to(base_file: &str, relative: &str) -> Result<String> {
    validate_payload_path(relative)?;
    let parent = Path::new(base_file)
        .parent()
        .filter(|p| !p.as_os_str().is_empty());
    let joined = match parent {
        Some(dir) => format!("{}/{relative}", dir.to_string_lossy()),
        None => relative.to_owned(),
    };
    validate_payload_member_path(&joined)?;
    Ok(joined)
}

fn verify_embedded_cache_spec(
    spec_path: &str,
    payload_files: &BTreeMap<String, Vec<u8>>,
    entries: &BTreeMap<&str, &ContentEntry>,
) -> Result<LockedCacheSpec> {
    let spec_entry = require_listed(entries, spec_path, "cache spec")?;
    let spec_bytes = &payload_files[spec_path];
    if spec_bytes.len() as u64 > BUNDLE_MANIFEST_MAX_BYTES {
        return refuse(
            "invalid_bundle_cache_spec",
            format!("cache spec {spec_path} exceeds {BUNDLE_MANIFEST_MAX_BYTES} byte limit"),
        );
    }
    let spec_text = std::str::from_utf8(spec_bytes).map_err(|_| {
        BundleError::new(
            "invalid_bundle_cache_spec",
            format!("cache spec {spec_path} must be valid UTF-8"),
        )
    })?;
    let spec = crate::cache::parse_cache_spec(spec_text).map_err(|e| {
        BundleError::new(
            "invalid_bundle_cache_spec",
            format!("cache spec {spec_path}: {}: {}", e.path, e.detail),
        )
    })?;
    let spec_digest = spec.spec_digest().map_err(|e| {
        BundleError::new(
            "invalid_bundle_cache_spec",
            format!("cache spec {spec_path}: {}", e.detail),
        )
    })?;
    Ok(LockedCacheSpec {
        path: spec_path.to_owned(),
        sha256: spec_entry.sha256.clone(),
        spec_digest,
        kind: spec.cache,
        version: spec.version,
        arch: spec.platform.arch,
        attachment_mode: spec.attachment_mode,
        supports_memory_only_zdr: spec.supports_memory_only_zdr,
    })
}

fn verify_embedded_engine_spec(
    spec_path: &str,
    payload_files: &BTreeMap<String, Vec<u8>>,
    entries: &BTreeMap<&str, &ContentEntry>,
) -> Result<LockedEngineSpec> {
    let spec_entry = require_listed(entries, spec_path, "engine spec")?;
    let spec_bytes = &payload_files[spec_path];
    let spec_text = std::str::from_utf8(spec_bytes).map_err(|_| {
        BundleError::new(
            "invalid_bundle_engine_spec",
            format!("engine spec {spec_path} must be valid UTF-8"),
        )
    })?;
    let spec: EngineInstall = engine_install::parse(spec_text).map_err(|e| {
        BundleError::new(
            "invalid_bundle_engine_spec",
            format!("engine spec {spec_path}: {e}"),
        )
    })?;
    // Verify every declared patch exists in content.json, matches its hash, and passes patch_targets.
    let mut patch_paths = Vec::with_capacity(spec.patches.len());
    for patch in &spec.patches {
        let resolved = resolve_relative_to(spec_path, &patch.path)?;
        let _ = require_listed(entries, &resolved, "engine patch")?;
        let patch_bytes = &payload_files[&resolved];
        if sha256_hex(patch_bytes) != patch.sha256 {
            return refuse(
                "invalid_bundle_engine_spec",
                format!("patch SHA-256 mismatch for {resolved}"),
            );
        }
        engine_install::patch_targets(patch_bytes, patch.strip).map_err(|e| {
            BundleError::new(
                "invalid_bundle_engine_spec",
                format!("unsafe patch {resolved}: {e}"),
            )
        })?;
        patch_paths.push(resolved);
    }
    // Verify optional strict lock exists in content.json, matches its hash, and validates against spec.
    let (lock_path, lock_sha256) = if let Some(lock_pin) = &spec.lock {
        let resolved = resolve_relative_to(spec_path, &lock_pin.path)?;
        let _ = require_listed(entries, &resolved, "engine strict lock")?;
        let lock_bytes = &payload_files[&resolved];
        let actual = sha256_hex(lock_bytes);
        if actual != lock_pin.sha256 {
            return refuse(
                "invalid_bundle_engine_spec",
                format!("strict lock SHA-256 mismatch for {resolved}"),
            );
        }
        let lock_text = std::str::from_utf8(lock_bytes).map_err(|_| {
            BundleError::new(
                "invalid_bundle_engine_spec",
                format!("strict lock {resolved} must be valid UTF-8"),
            )
        })?;
        let lock_val = crate::strict_yaml::build_bounded_value(lock_text, 64).map_err(|e| {
            BundleError::new(
                "invalid_bundle_engine_spec",
                format!("strict lock {resolved}: {e}"),
            )
        })?;
        let lock: StrictLock = serde_json::from_value(lock_val).map_err(|e| {
            BundleError::new(
                "invalid_bundle_engine_spec",
                format!("strict lock {resolved}: {e}"),
            )
        })?;
        engine_install::validate_lock(&spec, &lock).map_err(|e| {
            BundleError::new(
                "invalid_bundle_engine_spec",
                format!("strict lock {resolved}: {e}"),
            )
        })?;
        (Some(resolved), Some(actual))
    } else {
        (None, None)
    };

    let canonical_spec = serde_json::to_vec(&spec)
        .map_err(|e| BundleError::new("invalid_bundle_engine_spec", e.to_string()))?;
    let spec_digest = sha256_hex(&canonical_spec);
    let engine_str = serde_json::to_value(spec.engine)
        .ok()
        .and_then(|v| v.as_str().map(ToOwned::to_owned))
        .unwrap_or_else(|| "unknown".to_owned());

    Ok(LockedEngineSpec {
        path: spec_path.to_owned(),
        sha256: spec_entry.sha256.clone(),
        spec_digest,
        engine: engine_str,
        mode: spec.install.mode,
        lock_path,
        lock_sha256,
        patch_paths,
    })
}

/// Inspect a portable bundle deployment YAML:
/// - Must be a valid object with `kind: deployment` (or ordinary minimal deployment).
/// - Rejects absolute local paths and embedded credentials in portable bundles.
/// - Normalizes model/drafter pins.
/// - Derives sensitive option/path/env/remote_code requirements.
fn inspect_portable_deployment(
    doc: &Value,
    engine_name: Option<&str>,
) -> Result<(Option<String>, Option<String>, DerivedApprovals)> {
    let Some(obj) = doc.as_object() else {
        return refuse(
            "invalid_bundle_deployment",
            "deployment document must be a YAML mapping",
        );
    };
    if let Some(kind) = obj.get("kind").and_then(Value::as_str) {
        if kind != "deployment" {
            return refuse(
                "invalid_bundle_deployment",
                format!("expected deployment kind, found {kind}"),
            );
        }
    }
    // Reject embedded credentials anywhere in the portable deployment document.
    check_no_embedded_credentials(doc, "")?;

    // Check model and optional draft pins for portability (no absolute local paths).
    let model_pin = extract_and_check_model_pin(obj.get("model"), "model")?;
    let draft_pin =
        extract_and_check_model_pin(obj.get("model").and_then(|m| m.get("draft")), "model.draft")?;

    // Check optional Shardio KV or generic `cache:` settings for portability:
    // refuse host-local executables/paths/profiles and peer/TLS network
    // bindings, require explicit `l2_max_mib` when `l2_durable: true`, refuse
    // setting both blocks, and fail closed on unknown keys.
    let has_shardiokv = obj.get("shardiokv").is_some_and(|v| !v.is_null());
    let has_cache = obj.get("cache").is_some_and(|v| !v.is_null());
    if has_shardiokv && has_cache {
        return refuse(
            "invalid_bundle_deployment",
            "cache_shardiokv_conflict: portable bundle deployment cannot set both `cache` and `shardiokv`",
        );
    }
    if let Some(skv) = obj.get("shardiokv") {
        inspect_portable_shardiokv(skv)?;
    }
    if let Some(cache) = obj.get("cache") {
        inspect_portable_cache(cache)?;
    }

    // Derive approval requirements from engine_config and security sections.
    let mut options = BTreeSet::new();
    let mut paths = BTreeSet::new();
    let mut env = BTreeSet::new();
    let mut remote_code = false;

    let policy_engine = engine_name.and_then(|name| match name {
        "vllm" => Some(PolicyEngine::Vllm),
        "sglang" => Some(PolicyEngine::Sglang),
        "llamacpp" => Some(PolicyEngine::Llamacpp),
        "magnitude" => Some(PolicyEngine::Magnitude),
        "tensorfold" => Some(PolicyEngine::Tensorfold),
        _ => None,
    });

    if let Some(ec) = obj.get("engine_config").and_then(Value::as_object) {
        if ec.get("trust_remote_code").and_then(Value::as_bool) == Some(true) {
            remote_code = true;
        }
        if let Some(args) = ec.get("extra_args").and_then(Value::as_array) {
            let arg_strings: Vec<String> = args
                .iter()
                .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                .collect();
            for arg in &arg_strings {
                if arg.starts_with('/') {
                    return refuse(
                        "non_portable_bundle_deployment",
                        "portable bundle deployment cannot embed absolute local paths in extra_args",
                    );
                }
            }
            if let Ok(parsed) = engine_policy::parse_options(&arg_strings) {
                for opt in parsed {
                    let norm = engine_policy::normalize_option_name(&opt.name);
                    if norm == "--trust-remote-code" {
                        remote_code = true;
                    }
                    if let Some(eng) = policy_engine {
                        if let Some(sens) = engine_policy::sensitivity(eng, &norm) {
                            match sens {
                                Sensitivity::Code => {
                                    options.insert(norm);
                                }
                                Sensitivity::Path { .. } => {
                                    options.insert(norm);
                                    if let Some(val) = opt.value {
                                        if val.starts_with('/') {
                                            return refuse(
                                                "non_portable_bundle_deployment",
                                                "portable bundle deployment cannot embed absolute local paths",
                                            );
                                        }
                                        paths.insert(val);
                                    }
                                }
                                Sensitivity::Config
                                | Sensitivity::SpeculativeConfig
                                | Sensitivity::ListenerOrEgress => {
                                    options.insert(norm);
                                }
                            }
                        }
                    }
                }
            }
        }
        if let Some(env_map) = ec.get("env").and_then(Value::as_object) {
            for (k, v) in env_map {
                env.insert(k.clone());
                if let Some(s) = v.as_str() {
                    if s.starts_with('/') {
                        return refuse(
                            "non_portable_bundle_deployment",
                            format!("portable bundle deployment env {k} cannot embed absolute local path"),
                        );
                    }
                }
            }
        }
    }

    if let Some(sec) = obj.get("security").and_then(Value::as_object) {
        if sec.get("allow_remote_code").and_then(Value::as_bool) == Some(true) {
            remote_code = true;
        }
        for key in ["approved_options", "options"] {
            if let Some(arr) = sec.get(key).and_then(Value::as_array) {
                for v in arr.iter().filter_map(Value::as_str) {
                    options.insert(engine_policy::normalize_option_name(v));
                }
            }
        }
        for key in ["approved_paths", "paths"] {
            if let Some(arr) = sec.get(key).and_then(Value::as_array) {
                for v in arr.iter().filter_map(Value::as_str) {
                    if v.starts_with('/') {
                        return refuse(
                            "non_portable_bundle_deployment",
                            "portable bundle deployment cannot embed absolute local paths in security",
                        );
                    }
                    paths.insert(v.to_owned());
                }
            }
        }
        for key in ["approved_env", "env"] {
            if let Some(arr) = sec.get(key).and_then(Value::as_array) {
                for v in arr.iter().filter_map(Value::as_str) {
                    env.insert(v.to_owned());
                }
            }
        }
    }

    Ok((
        model_pin,
        draft_pin,
        DerivedApprovals {
            options: options.into_iter().collect(),
            paths: paths.into_iter().collect(),
            env: env.into_iter().collect(),
            remote_code,
        },
    ))
}

fn inspect_portable_shardiokv(value: &Value) -> Result<()> {
    if value.is_null() {
        return Ok(());
    }
    let Some(map) = value.as_object() else {
        return refuse(
            "invalid_bundle_deployment",
            "shardiokv in portable bundle deployment must be a YAML mapping",
        );
    };
    for (k, v) in map {
        match k.as_str() {
            "mode" | "codec" | "pool_mib" | "per_salt_mib" | "chunk_blocks" | "l2_disk"
            | "l2_max_mib" | "l2_durable" => {}
            "daemon_bin"
            | "l2_dir"
            | "calib_path"
            | "peer_listen"
            | "peer_token_file"
            | "peer_timeout_ms"
            | "peer_promote"
            | "peer_tls_cert"
            | "peer_tls_key"
            | "peer_tls_ca"
            | "peer_tls_server_name" => {
                if !v.is_null() {
                    return refuse(
                        "non_portable_bundle_deployment",
                        format!(
                            "portable bundle deployment cannot set host-specific field shardiokv.{k}"
                        ),
                    );
                }
            }
            "peers" => {
                if !v.is_null() && v.as_array().is_none_or(|arr| !arr.is_empty()) {
                    return refuse(
                        "non_portable_bundle_deployment",
                        "portable bundle deployment cannot set host-specific field shardiokv.peers",
                    );
                }
            }
            other => {
                return refuse(
                    "invalid_bundle_deployment",
                    format!("unknown shardiokv field `{other}` in portable bundle deployment"),
                );
            }
        }
    }
    if map.get("codec").and_then(Value::as_str) == Some("kvtc") {
        return refuse(
            "non_portable_bundle_deployment",
            "portable bundle deployment cannot set shardiokv.codec to kvtc (requires host-local calib_path)",
        );
    }
    // ADR 0060 §4: durable L2 in a portable bundle must declare an explicit
    // positive integer disk cap (`1..=MAX_L2_MAX_MIB`).
    if map.get("l2_durable").and_then(Value::as_bool) == Some(true) {
        let valid_cap = map
            .get("l2_max_mib")
            .and_then(Value::as_u64)
            .is_some_and(|v| {
                (crate::shardiokv::MIN_L2_MAX_MIB..=crate::shardiokv::MAX_L2_MAX_MIB).contains(&v)
            });
        if !valid_cap {
            return refuse(
                "non_portable_bundle_deployment",
                "portable bundle deployment with shardiokv.l2_durable: true must specify an explicit integer shardiokv.l2_max_mib disk cap",
            );
        }
    }
    Ok(())
}

fn inspect_portable_cache(value: &Value) -> Result<()> {
    if value.is_null() {
        return Ok(());
    }
    let Some(map) = value.as_object() else {
        return refuse(
            "invalid_bundle_deployment",
            "cache in portable bundle deployment must be a YAML mapping",
        );
    };
    for (k, v) in map {
        match k.as_str() {
            "mode" | "kind" | "scope" | "codec" | "pool_mib" | "per_salt_mib" | "chunk_blocks"
            | "max_ttl_secs" | "l2_disk" | "l2_max_mib" | "l2_durable" => {}
            "profile"
            | "profile_revision"
            | "daemon_bin"
            | "l2_dir"
            | "calib_path"
            | "peer_listen"
            | "peer_token_file"
            | "peer_timeout_ms"
            | "peer_promote"
            | "peer_tls_cert"
            | "peer_tls_key"
            | "peer_tls_ca"
            | "peer_tls_server_name" => {
                if !v.is_null() {
                    return refuse(
                        "non_portable_bundle_deployment",
                        format!(
                            "portable bundle deployment cannot set host-specific field cache.{k}"
                        ),
                    );
                }
            }
            "peers" => {
                if !v.is_null() && v.as_array().is_none_or(|arr| !arr.is_empty()) {
                    return refuse(
                        "non_portable_bundle_deployment",
                        "portable bundle deployment cannot set host-specific field cache.peers",
                    );
                }
            }
            other => {
                return refuse(
                    "invalid_bundle_deployment",
                    format!("unknown cache field `{other}` in portable bundle deployment"),
                );
            }
        }
    }
    if let Some(scope_val) = map.get("scope").filter(|v| !v.is_null()) {
        let Some(scope) = scope_val.as_str() else {
            return refuse(
                "invalid_bundle_deployment",
                "cache.scope in portable bundle deployment must be a string",
            );
        };
        if scope != "launch" {
            return refuse(
                "non_portable_bundle_deployment",
                format!(
                    "portable bundle deployment only permits cache.scope: launch, got `{scope}`"
                ),
            );
        }
    }
    if map.get("codec").and_then(Value::as_str) == Some("kvtc") {
        return refuse(
            "non_portable_bundle_deployment",
            "portable bundle deployment cannot set cache.codec to kvtc (requires host-local calib_path)",
        );
    }
    // ADR 0060 §4: durable L2 in a portable bundle must declare an explicit
    // positive integer disk cap (`1..=MAX_L2_MAX_MIB`).
    if map.get("l2_durable").and_then(Value::as_bool) == Some(true) {
        let valid_cap = map
            .get("l2_max_mib")
            .and_then(Value::as_u64)
            .is_some_and(|v| {
                (crate::shardiokv::MIN_L2_MAX_MIB..=crate::shardiokv::MAX_L2_MAX_MIB).contains(&v)
            });
        if !valid_cap {
            return refuse(
                "non_portable_bundle_deployment",
                "portable bundle deployment with cache.l2_durable: true must specify an explicit integer cache.l2_max_mib disk cap",
            );
        }
    }
    Ok(())
}

fn check_no_embedded_credentials(value: &Value, path: &str) -> Result<()> {
    match value {
        Value::String(s) => {
            if s.contains("://") {
                if let Ok(parsed) = reqwest::Url::parse(s) {
                    if !parsed.username().is_empty() || parsed.password().is_some() {
                        return refuse(
                            "non_portable_bundle_deployment",
                            format!(
                                "portable bundle deployment embeds credentials in URL at {path}"
                            ),
                        );
                    }
                }
            }
            if contains_hf_token(s) {
                return refuse(
                    "non_portable_bundle_deployment",
                    format!("portable bundle deployment appears to embed a Hugging Face token at {path}"),
                );
            }
            if s.starts_with("Bearer ") || s.starts_with("ghp_") || s.starts_with("github_pat_") {
                return refuse(
                    "non_portable_bundle_deployment",
                    format!("portable bundle deployment appears to embed a bearer or Git credential at {path}"),
                );
            }
        }
        Value::Array(arr) => {
            for (i, item) in arr.iter().enumerate() {
                check_no_embedded_credentials(item, &format!("{path}[{i}]"))?;
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "token" | "api_key" | "password" | "secret" | "hf_token" | "authorization"
                ) && v.as_str().is_some_and(|s| !s.is_empty())
                {
                    return refuse(
                        "non_portable_bundle_deployment",
                        format!(
                            "portable bundle deployment cannot embed literal credential field {k}"
                        ),
                    );
                }
                let child = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                check_no_embedded_credentials(v, &child)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn extract_and_check_model_pin(section: Option<&Value>, label: &str) -> Result<Option<String>> {
    let Some(section) = section else {
        return Ok(None);
    };
    if let Some(s) = section.as_str() {
        return normalize_model_ref(s, label).map(Some);
    }
    let Some(map) = section.as_object() else {
        return Ok(None);
    };
    if let Some(p) = map.get("path").and_then(Value::as_str) {
        check_portable_local_path(p, &format!("{label}.path"))?;
    }
    if let Some(source) = map.get("source") {
        return inspect_model_source_value(source, &format!("{label}.source"));
    }
    if let Some(hf) = map.get("hf").and_then(Value::as_str) {
        return normalize_hf_pin(hf, &format!("{label}.hf")).map(Some);
    }
    if map.contains_key("type")
        || map.contains_key("local")
        || map.contains_key("huggingface")
        || map.contains_key("http")
    {
        return inspect_model_source_value(section, label);
    }
    Ok(None)
}

fn check_portable_local_path(path: &str, label: &str) -> Result<()> {
    let has_parent_dir = Path::new(path)
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir));
    if path.starts_with('/')
        || path.starts_with('~')
        || path.contains('\\')
        || path.to_ascii_lowercase().starts_with("file:")
        || has_parent_dir
    {
        return refuse(
            "non_portable_bundle_deployment",
            format!(
                "portable bundle deployment {label} cannot use an absolute or escaping local path"
            ),
        );
    }
    Ok(())
}

fn inspect_model_source_value(source: &Value, label: &str) -> Result<Option<String>> {
    if let Some(s) = source.as_str() {
        return normalize_model_ref(s, label).map(Some);
    }
    let Some(sobj) = source.as_object() else {
        return refuse(
            "invalid_bundle_deployment",
            format!("{label} must be a string or object"),
        );
    };
    if let Some(kind) = sobj.get("type").and_then(Value::as_str) {
        return match kind {
            "local" => {
                let p = sobj.get("path").and_then(Value::as_str).ok_or_else(|| {
                    BundleError::new(
                        "invalid_bundle_deployment",
                        format!("{label} with type: local requires path"),
                    )
                })?;
                check_portable_local_path(p, &format!("{label}.path"))?;
                Ok(Some(format!("local:{p}")))
            }
            "huggingface" => {
                let repo = sobj.get("repo").and_then(Value::as_str).ok_or_else(|| {
                    BundleError::new(
                        "invalid_bundle_deployment",
                        format!("{label} with type: huggingface requires repo"),
                    )
                })?;
                let rev = sobj
                    .get("revision")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        BundleError::new(
                            "unpinned_bundle_model",
                            format!("{label} requires an explicit 40-hex revision commit"),
                        )
                    })?;
                normalize_hf_pin(&format!("{repo}@{rev}"), label).map(Some)
            }
            "http" => {
                if let Some(url) = sobj.get("url").and_then(Value::as_str) {
                    if url.to_ascii_lowercase().starts_with("file:") {
                        return refuse(
                            "non_portable_bundle_deployment",
                            format!("portable bundle deployment {label}.url cannot use file:"),
                        );
                    }
                    return Ok(Some(url.to_owned()));
                }
                Ok(None)
            }
            other => refuse(
                "invalid_bundle_deployment",
                format!("unsupported model source type {other} in {label}"),
            ),
        };
    }
    if let Some(hf) = sobj.get("hf").and_then(Value::as_str) {
        return normalize_hf_pin(hf, &format!("{label}.hf")).map(Some);
    }
    if let Some(hf_obj) = sobj.get("huggingface").and_then(Value::as_object) {
        let repo = hf_obj.get("repo").and_then(Value::as_str).ok_or_else(|| {
            BundleError::new(
                "invalid_bundle_deployment",
                format!("{label}.huggingface requires repo"),
            )
        })?;
        let rev = hf_obj
            .get("revision")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                BundleError::new(
                    "unpinned_bundle_model",
                    format!("{label}.huggingface requires an explicit 40-hex revision commit"),
                )
            })?;
        return normalize_hf_pin(&format!("{repo}@{rev}"), &format!("{label}.huggingface"))
            .map(Some);
    }
    if let Some(repo) = sobj.get("repo").and_then(Value::as_str) {
        let rev = sobj
            .get("revision")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                BundleError::new(
                    "unpinned_bundle_model",
                    format!("{label} requires an explicit 40-hex revision commit"),
                )
            })?;
        return normalize_hf_pin(&format!("{repo}@{rev}"), label).map(Some);
    }
    if let Some(local) = sobj.get("local") {
        if let Some(p) = local.as_str() {
            check_portable_local_path(p, &format!("{label}.local"))?;
            return Ok(Some(format!("local:{p}")));
        }
        if let Some(lobj) = local.as_object() {
            if let Some(p) = lobj.get("path").and_then(Value::as_str) {
                check_portable_local_path(p, &format!("{label}.local.path"))?;
                return Ok(Some(format!("local:{p}")));
            }
        }
        return refuse(
            "invalid_bundle_deployment",
            format!("{label}.local must be a path string or {{path: ...}}"),
        );
    }
    if let Some(http_obj) = sobj.get("http").and_then(Value::as_object) {
        if let Some(url) = http_obj.get("url").and_then(Value::as_str) {
            if url.to_ascii_lowercase().starts_with("file:") {
                return refuse(
                    "non_portable_bundle_deployment",
                    format!("portable bundle deployment {label}.http.url cannot use file:"),
                );
            }
            return Ok(Some(url.to_owned()));
        }
    }
    if let Some(url) = sobj.get("url").and_then(Value::as_str) {
        if url.to_ascii_lowercase().starts_with("file:") {
            return refuse(
                "non_portable_bundle_deployment",
                format!("portable bundle deployment {label}.url cannot use file:"),
            );
        }
        return Ok(Some(url.to_owned()));
    }
    Ok(None)
}

fn normalize_model_ref(value: &str, label: &str) -> Result<String> {
    if value.starts_with('/') || value.to_ascii_lowercase().starts_with("file:") {
        return refuse(
            "non_portable_bundle_deployment",
            format!("portable bundle deployment {label} cannot use an absolute local path"),
        );
    }
    if let Some(hf) = value.strip_prefix("hf:") {
        return normalize_hf_pin(hf, label);
    }
    Ok(value.to_owned())
}

fn normalize_hf_pin(hf: &str, label: &str) -> Result<String> {
    let (repo, rev) = split_hf(hf);
    let Some(rev) = rev else {
        return refuse(
            "unpinned_bundle_model",
            format!("{label} must pin an explicit 40-hex commit (repo@<40-hex-commit>)"),
        );
    };
    if !is_hex_pin(rev, 40) {
        return refuse(
            "unpinned_bundle_model",
            format!("{label} revision must be a full 40-character lowercase hex commit"),
        );
    }
    if repo.is_empty() || repo.contains("..") || repo.starts_with('/') {
        return refuse(
            "invalid_bundle_deployment",
            format!("invalid HF repo in {label}"),
        );
    }
    Ok(format!("hf:{repo}@{rev}"))
}

fn compute_approval_mismatches(
    requested: &ApprovalsRequested,
    derived: &DerivedApprovals,
) -> ApprovalMismatches {
    let req_opts: BTreeSet<String> = requested
        .options
        .iter()
        .map(|o| engine_policy::normalize_option_name(o))
        .collect();
    let req_paths: BTreeSet<&str> = requested.paths.iter().map(String::as_str).collect();
    let req_env: BTreeSet<&str> = requested.env.iter().map(String::as_str).collect();
    ApprovalMismatches {
        undeclared_options: derived
            .options
            .iter()
            .filter(|o| !req_opts.contains(o.as_str()))
            .cloned()
            .collect(),
        undeclared_paths: derived
            .paths
            .iter()
            .filter(|p| !req_paths.contains(p.as_str()))
            .cloned()
            .collect(),
        undeclared_env: derived
            .env
            .iter()
            .filter(|e| !req_env.contains(e.as_str()))
            .cloned()
            .collect(),
        undeclared_remote_code: derived.remote_code && !requested.remote_code,
    }
}

fn validate_evidence(
    catalog_path: &str,
    catalog_sha256: &str,
    measurement_ids: &[String],
    catalog: &Catalog,
    variants: &[LockedVariant],
    variant_deployments: &BTreeMap<String, Value>,
) -> Result<VerifiedEvidenceSummary> {
    let mut verified = Vec::with_capacity(measurement_ids.len());
    for id in measurement_ids {
        let Some(measurement) = catalog.measurements.iter().find(|m| m.id == *id) else {
            return refuse(
                "invalid_bundle_evidence",
                format!("referenced measurement {id} not found in {catalog_path}"),
            );
        };
        let entry = catalog
            .entries
            .iter()
            .find(|e| e.id == measurement.entry)
            .ok_or_else(|| {
                BundleError::new(
                    "invalid_bundle_evidence",
                    format!(
                        "measurement {id} references unknown entry {}",
                        measurement.entry
                    ),
                )
            })?;
        let target_norm = format!("hf:{}", entry.target.hf);
        let drafter_norm = entry.drafter.as_ref().map(|d| format!("hf:{}", d.hf));
        let mut variant_mismatches = Vec::new();
        for variant in variants {
            if variant.management != VariantManagement::Managed {
                continue;
            }
            if let Some(pin) = &variant.normalized_model_source {
                if pin != &target_norm {
                    variant_mismatches.push(format!(
                        "variant {} model pin ({pin}) differs from evidence target ({target_norm})",
                        variant.id
                    ));
                }
            }
            if variant.normalized_draft_source != drafter_norm {
                variant_mismatches.push(format!(
                    "variant {} drafter pin differs from evidence drafter",
                    variant.id
                ));
            }
            if let Some(dep) = variant_deployments.get(&variant.id) {
                let dep_ec = dep.get("engine_config").and_then(Value::as_object);
                for (k, expected) in &measurement.scope.launch_settings {
                    match dep_ec.and_then(|ec| ec.get(k)) {
                        Some(actual) if actual == expected => {}
                        Some(_) => {
                            variant_mismatches.push(format!(
                                "variant {} engine_config.{k} differs from evidence launch_settings",
                                variant.id
                            ));
                        }
                        None => {
                            variant_mismatches.push(format!(
                                "variant {} omits engine_config.{k} declared in evidence launch_settings",
                                variant.id
                            ));
                        }
                    }
                }
            }
        }
        verified.push(VerifiedMeasurementRef {
            id: measurement.id.clone(),
            entry: entry.id.clone(),
            engine: entry.engine.clone(),
            engine_build: entry.engine_build.clone(),
            method: entry.method.clone(),
            availability: entry.availability.clone(),
            native_only: entry.availability == "measured_only",
            target_hf: entry.target.hf.clone(),
            drafter_hf: entry.drafter.as_ref().map(|d| d.hf.clone()),
            baseline: measurement.baseline.clone(),
            device: measurement.scope.device.clone(),
            context: measurement.scope.context.clone(),
            concurrency: measurement.scope.concurrency,
            workload: measurement.scope.workload.clone(),
            uncertainty: measurement.scope.uncertainty.clone(),
            quality: measurement.quality.clone(),
            source: measurement.source.clone(),
            decode_tps: measurement.metrics.decode_tps,
            aggregate_tps: measurement.metrics.aggregate_tps,
            ttft_s: measurement.metrics.ttft_s,
            peak_memory_gib: measurement.metrics.peak_memory_gib,
            variant_mismatches,
        });
    }
    Ok(VerifiedEvidenceSummary {
        catalog_path: catalog_path.to_owned(),
        catalog_sha256: catalog_sha256.to_owned(),
        measurements: verified,
        disclaimer: EVIDENCE_DISCLAIMER.to_owned(),
    })
}

/// ADR 0044 §3 gate: mandatory plain-words disclosure for bundle-sourced standard installs.
pub fn bundle_standard_install_disclosure(bundle_id: &str, source_summary: &str) -> String {
    format!(
        "Standard mode runs build code from bundle {bundle_id} as the host user with access to \
that user's files and Keystone's own credentials. Source: {source_summary}. Trust status: unsigned."
    )
}

/// ADR 0060 §4 gate: plain-words disclosure for bundle-sourced artifact-only cache installs.
pub fn bundle_cache_install_disclosure(bundle_id: &str, source_summary: &str) -> String {
    format!(
        "Artifact-only cache install from bundle {bundle_id} downloads SHA-256-verified binaries \
and pure-Python connector files without running build scripts. Source: {source_summary}. Trust status: unsigned."
    )
}

/// Domain-separated confirmation tag for `keystone cache install --bundle` (ADR 0060 §4).
pub const BUNDLE_CACHE_INSTALL_CONFIRM_DOMAIN: &str = "keystone-bundle-cache-install-v1";

/// Domain-separated confirmation digest for `keystone cache install --bundle`
/// (ADR 0060 §4): binds bundle identity, snapshot digest, source provenance,
/// cache spec identity, profile name, and local host preview digest.
#[allow(clippy::too_many_arguments)]
pub fn bundle_cache_install_confirmation_digest(
    bundle_id: &str,
    bundle_digest: &str,
    source_summary: &str,
    cache_kind: &str,
    cache_version: &str,
    cache_spec_digest: &str,
    profile_name: &str,
    host_plan_digest: &str,
) -> String {
    let payload = serde_json::json!({
        "domain": BUNDLE_CACHE_INSTALL_CONFIRM_DOMAIN,
        "bundle_id": bundle_id,
        "bundle_digest": bundle_digest,
        "source_summary": source_summary,
        "cache_kind": cache_kind,
        "cache_version": cache_version,
        "cache_spec_digest": cache_spec_digest,
        "profile_name": profile_name,
        "host_plan_digest": host_plan_digest,
    });
    let bytes = serde_json::to_vec(&payload).expect("canonical JSON serialization");
    sha256_prefixed(&bytes)
}

/// ADR 0044 §3 gate: typed confirmation phrase for bundle-sourced installs MUST
/// bind more than the engine's name alone.
pub fn bundle_install_confirm_phrase(engine: &str, bundle_id: &str) -> String {
    format!("{engine}:{bundle_id}")
}

/// Domain-separated confirmation digest for bundle-sourced `engine install`
/// (ADR 0044 §3 / ADR 0045 §4): binds bundle identity, verified snapshot digest,
/// source provenance summary, variant, engine, host, and the host's own plan digest.
#[allow(clippy::too_many_arguments)]
pub fn bundle_install_confirmation_digest(
    bundle_id: &str,
    bundle_digest: &str,
    variant_id: &str,
    source_summary: &str,
    engine: &str,
    host_id: &str,
    host_plan_digest: &str,
) -> String {
    let payload = serde_json::json!({
        "domain": "keystone-bundle-install-v1",
        "bundle_id": bundle_id,
        "bundle_digest": bundle_digest,
        "variant_id": variant_id,
        "source_summary": source_summary,
        "engine": engine,
        "host_id": host_id,
        "host_plan_digest": host_plan_digest,
    });
    let bytes = serde_json::to_vec(&payload).expect("canonical JSON serialization");
    sha256_prefixed(&bytes)
}

/// Domain-separated confirmation digest for `keystone bundle deploy` (ADR 0045 §4).
#[allow(clippy::too_many_arguments)]
pub fn bundle_deploy_confirmation_digest(
    bundle_id: &str,
    bundle_digest: &str,
    variant_id: &str,
    host_id: &str,
    engine_profile: &str,
    profile_revision: Option<i64>,
    profile_fingerprint_digest: Option<&str>,
    deployment_name: Option<&str>,
    activate: bool,
    deployment_sha256: &str,
    policy_revision: &str,
    license_bundle: &str,
    license_model: &str,
) -> String {
    let payload = serde_json::json!({
        "domain": "keystone-bundle-deploy-v1",
        "bundle_id": bundle_id,
        "bundle_digest": bundle_digest,
        "variant_id": variant_id,
        "host_id": host_id,
        "engine_profile": engine_profile,
        "profile_revision": profile_revision,
        "profile_fingerprint_digest": profile_fingerprint_digest,
        "deployment_name": deployment_name,
        "activate": activate,
        "deployment_sha256": deployment_sha256,
        "policy_revision": policy_revision,
        "license_bundle": license_bundle,
        "license_model": license_model,
    });
    let bytes = serde_json::to_vec(&payload).expect("canonical JSON serialization");
    sha256_prefixed(&bytes)
}

/// Domain-separated read-only plan digest for `keystone bundle plan` (ADR 0045 §4).
pub fn bundle_plan_digest(
    bundle_id: &str,
    bundle_digest: &str,
    variant_id: &str,
    host_id: &str,
    engine_profile: Option<&str>,
    policy_revision: &str,
) -> String {
    let payload = serde_json::json!({
        "domain": "keystone-bundle-plan-v1",
        "bundle_id": bundle_id,
        "bundle_digest": bundle_digest,
        "variant_id": variant_id,
        "host_id": host_id,
        "engine_profile": engine_profile,
        "policy_revision": policy_revision,
    });
    let bytes = serde_json::to_vec(&payload).expect("canonical JSON serialization");
    sha256_prefixed(&bytes)
}

/// Domain-separated v2 read-only plan digest for `keystone bundle plan`
/// (ADR 0060 §4): additionally binds `(cache_profile, cache_revision,
/// cache_build_fingerprint, no_cache)` so swapping or reinstalling a cache
/// profile invalidates stale plans.
#[allow(clippy::too_many_arguments)]
pub fn bundle_plan_digest_v2(
    bundle_id: &str,
    bundle_digest: &str,
    variant_id: &str,
    host_id: &str,
    engine_profile: Option<&str>,
    policy_revision: &str,
    cache_profile: Option<&str>,
    cache_revision: Option<i64>,
    cache_build_fingerprint: Option<&str>,
    no_cache: bool,
) -> String {
    let payload = serde_json::json!({
        "domain": "keystone-bundle-plan-v2",
        "bundle_id": bundle_id,
        "bundle_digest": bundle_digest,
        "variant_id": variant_id,
        "host_id": host_id,
        "engine_profile": engine_profile,
        "policy_revision": policy_revision,
        "cache_profile": cache_profile,
        "cache_revision": cache_revision,
        "cache_build_fingerprint": cache_build_fingerprint,
        "no_cache": no_cache,
    });
    let bytes = serde_json::to_vec(&payload).expect("canonical JSON serialization");
    sha256_prefixed(&bytes)
}

/// Domain-separated v2 confirmation digest for `keystone bundle deploy`
/// (ADR 0060 §4): binds `(cache_profile, cache_revision, cache_build_fingerprint,
/// no_cache)` alongside all v1 fields so cache upgrades or swaps trigger
/// `confirmation_stale`.
#[allow(clippy::too_many_arguments)]
pub fn bundle_deploy_confirmation_digest_v2(
    bundle_id: &str,
    bundle_digest: &str,
    variant_id: &str,
    host_id: &str,
    engine_profile: &str,
    profile_revision: Option<i64>,
    profile_fingerprint_digest: Option<&str>,
    deployment_name: Option<&str>,
    activate: bool,
    deployment_sha256: &str,
    policy_revision: &str,
    license_bundle: &str,
    license_model: &str,
    cache_profile: Option<&str>,
    cache_revision: Option<i64>,
    cache_build_fingerprint: Option<&str>,
    no_cache: bool,
) -> String {
    let payload = serde_json::json!({
        "domain": "keystone-bundle-deploy-v2",
        "bundle_id": bundle_id,
        "bundle_digest": bundle_digest,
        "variant_id": variant_id,
        "host_id": host_id,
        "engine_profile": engine_profile,
        "profile_revision": profile_revision,
        "profile_fingerprint_digest": profile_fingerprint_digest,
        "deployment_name": deployment_name,
        "activate": activate,
        "deployment_sha256": deployment_sha256,
        "policy_revision": policy_revision,
        "license_bundle": license_bundle,
        "license_model": license_model,
        "cache_profile": cache_profile,
        "cache_revision": cache_revision,
        "cache_build_fingerprint": cache_build_fingerprint,
        "no_cache": no_cache,
    });
    let bytes = serde_json::to_vec(&payload).expect("canonical JSON serialization");
    sha256_prefixed(&bytes)
}

/// How `bundle plan` / `bundle deploy` binds external KV caching into a
/// portable deployment document (ADR 0060 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheBinding<'a> {
    /// Leave the deployment's cache settings untouched.
    Unchanged,
    /// Bind a registered cache profile (and optional pinned revision) under `cache:`.
    Bind {
        profile: &'a str,
        revision: Option<i64>,
    },
    /// Explicitly disable external KV caching (`--no-cache`).
    Disable,
}

/// Inspect whether a portable deployment YAML enables the generic `cache:` block
/// (`cache.mode == "on"`), returning `Ok(Some(existing_profile))` when enabled
/// or `Ok(None)` when disabled/absent.
pub fn deployment_requests_cache(deployment_yaml: &str) -> Result<Option<Option<String>>> {
    let doc = crate::parse_document(deployment_yaml).map_err(|e| {
        BundleError::new("invalid_bundle_deployment", format!("deployment YAML: {e}"))
    })?;
    let Some(cache) = doc.get("cache").and_then(Value::as_object) else {
        return Ok(None);
    };
    if cache.get("mode").and_then(Value::as_str) == Some("on") {
        let existing_profile = cache
            .get("profile")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        Ok(Some(existing_profile))
    } else {
        Ok(None)
    }
}

/// Returns `true` when a portable deployment YAML declares a non-null legacy
/// `shardiokv:` block (mutually exclusive with binding a registered `cache:`
/// profile).
pub fn deployment_has_legacy_shardiokv(deployment_yaml: &str) -> Result<bool> {
    let doc = crate::parse_document(deployment_yaml).map_err(|e| {
        BundleError::new("invalid_bundle_deployment", format!("deployment YAML: {e}"))
    })?;
    Ok(doc.get("shardiokv").is_some_and(|v| !v.is_null()))
}

/// Bind a portable deployment document to a chosen host and registered engine
/// profile for `keystone bundle deploy`. Never injects approvals or host policy.
pub fn bind_deployment_for_deploy(
    deployment_yaml: &str,
    host_id: &str,
    engine_profile: &str,
    profile_revision: Option<i64>,
    deployment_name_override: Option<&str>,
) -> Result<Value> {
    bind_deployment_for_deploy_with_cache(
        deployment_yaml,
        host_id,
        engine_profile,
        profile_revision,
        deployment_name_override,
        CacheBinding::Unchanged,
    )
}

/// As [`bind_deployment_for_deploy`], additionally applying a [`CacheBinding`]
/// (`--cache NAME` / receipt-matched cache profile or `--no-cache`).
pub fn bind_deployment_for_deploy_with_cache(
    deployment_yaml: &str,
    host_id: &str,
    engine_profile: &str,
    profile_revision: Option<i64>,
    deployment_name_override: Option<&str>,
    cache_binding: CacheBinding<'_>,
) -> Result<Value> {
    let mut doc = crate::parse_document(deployment_yaml).map_err(|e| {
        BundleError::new("invalid_bundle_deployment", format!("deployment YAML: {e}"))
    })?;
    let Some(obj) = doc.as_object_mut() else {
        return refuse(
            "invalid_bundle_deployment",
            "deployment document must be a YAML mapping",
        );
    };
    if let Some(name) = deployment_name_override {
        validate_display_text(name, "deployment name", 128)?;
        obj.insert("name".to_owned(), Value::String(name.to_owned()));
    }
    // Bind runtime/engine profile explicitly without touching approvals.
    if obj.contains_key("runtime_profile") {
        obj.insert(
            "runtime_profile".to_owned(),
            Value::String(engine_profile.to_owned()),
        );
        if let Some(rev) = profile_revision {
            obj.insert("runtime_profile_revision".to_owned(), Value::from(rev));
        }
    } else {
        obj.insert(
            "engine".to_owned(),
            Value::String(engine_profile.to_owned()),
        );
    }
    // Bind placement host cleanly without setting both `host` and `placement`.
    if obj.contains_key("host") && !obj.contains_key("placement") {
        obj.insert("host".to_owned(), Value::String(host_id.to_owned()));
    } else {
        obj.remove("host");
        let placement = obj
            .entry("placement".to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(pobj) = placement.as_object_mut() {
            pobj.insert(
                "hosts".to_owned(),
                Value::Array(vec![Value::String(host_id.to_owned())]),
            );
        }
    }
    // Apply decoupled cache binding without injecting approvals or host paths.
    match cache_binding {
        CacheBinding::Unchanged => {}
        CacheBinding::Disable => {
            if let Some(cache_obj) = obj.get_mut("cache").and_then(Value::as_object_mut) {
                cache_obj.insert("mode".to_owned(), Value::String("off".to_owned()));
                cache_obj.remove("profile");
                cache_obj.remove("profile_revision");
            }
            if let Some(skv_obj) = obj.get_mut("shardiokv").and_then(Value::as_object_mut) {
                skv_obj.insert("mode".to_owned(), Value::String("off".to_owned()));
            }
        }
        CacheBinding::Bind { profile, revision } => {
            if obj.get("shardiokv").is_some_and(|v| !v.is_null()) {
                return refuse(
                    "invalid_bundle_deployment",
                    "cannot bind a registered cache profile to a deployment that declares legacy `shardiokv:`; migrate it to `cache:` or pass `--no-cache`",
                );
            }
            let cache_val = obj
                .entry("cache".to_owned())
                .or_insert_with(|| Value::Object(Map::new()));
            let Some(cache_obj) = cache_val.as_object_mut() else {
                return refuse(
                    "invalid_bundle_deployment",
                    "`cache` must be a YAML mapping",
                );
            };
            cache_obj.insert("mode".to_owned(), Value::String("on".to_owned()));
            cache_obj.insert("profile".to_owned(), Value::String(profile.to_owned()));
            if let Some(rev) = revision {
                cache_obj.insert("profile_revision".to_owned(), Value::from(rev));
            } else {
                cache_obj.remove("profile_revision");
            }
        }
    }
    Ok(doc)
}

/// Returns `true` when `s` contains a Hugging Face access token (`hf_` followed
/// by at least 17 ASCII alphanumeric characters, or an OAuth access token
/// starting with `hf_oauth_` followed by non-whitespace token text) at a
/// non-identifier boundary. Ordinary checkpoint filenames such as
/// `hf_quant_config.json` (`quant` is 5 characters before `_`) are not flagged.
fn contains_hf_token(s: &str) -> bool {
    const MIN_ALNUM_SUFFIX: usize = 17;
    let bytes = s.as_bytes();
    let mut i = 0;
    while let Some(found) = s[i..].find("hf_") {
        let start = i + found;
        let bounded =
            start == 0 || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        let body = start + 3;
        if bounded {
            if let Some(oauth_rest) = s[body..].strip_prefix("oauth_") {
                if oauth_rest
                    .bytes()
                    .next()
                    .is_some_and(|b| !b.is_ascii_whitespace())
                {
                    return true;
                }
            }
            let alnum_len = bytes[body..]
                .iter()
                .take_while(|b| b.is_ascii_alphanumeric())
                .count();
            if alnum_len >= MIN_ALNUM_SUFFIX {
                return true;
            }
        }
        i = body;
    }
    false
}

#[cfg(test)]
mod credential_screen_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn hf_quant_config_filename_is_allowed_while_hf_tokens_are_refused() {
        // Standalone and nested `hf_quant_config.json` filenames pass both the
        // credential screen and `inspect_portable_deployment`.
        let doc = json!({
            "kind": "deployment",
            "model": {
                "source": {
                    "type": "huggingface",
                    "repo": "nvidia/MiniMax-M3-NVFP4",
                    "revision": "0123456789abcdef0123456789abcdef01234567",
                    "files": [
                        "config.json",
                        "hf_quant_config.json",
                        "weights/sub/hf_quant_config.json"
                    ]
                }
            }
        });
        check_no_embedded_credentials(&doc, "").unwrap();
        inspect_portable_deployment(&doc, Some("vllm")).unwrap();

        // Exact 16 vs 17 alphanumeric character boundary after `hf_`.
        let len_16 = json!({ "note": format!("hf_{}", "a".repeat(16)) });
        check_no_embedded_credentials(&len_16, "").unwrap();

        let len_17 = json!({ "note": format!("hf_{}", "a".repeat(17)) });
        let err = check_no_embedded_credentials(&len_17, "").unwrap_err();
        assert_eq!(err.code, "non_portable_bundle_deployment");

        // Standalone, whitespace/punctuation-wrapped, OAuth, and embedded tokens
        // must all be refused (including through `inspect_portable_deployment`).
        let token = "hf_AbCdEfGhIjKlMnOpQrStUvWxYz012345";
        let oauth_token = "hf_oauth_eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig";
        for bad_val in [
            token.to_owned(),
            format!("{token}\n"),
            format!("{token} "),
            format!(" {token}"),
            format!("{token},extra"),
            format!("--token={token}"),
            format!("https://example.test/x?token={token}"),
            format!("Authorization: Bearer {token}"),
            format!("hf_quant_config.json {token}"),
            oauth_token.to_owned(),
            format!("{oauth_token}\n"),
            format!("--token={oauth_token}"),
        ] {
            let bad = json!({
                "kind": "deployment",
                "engine_config": {
                    "extra_args": [bad_val]
                }
            });
            let err = inspect_portable_deployment(&bad, Some("vllm")).unwrap_err();
            assert_eq!(
                err.code, "non_portable_bundle_deployment",
                "expected refusal for {bad}"
            );
        }

        // Literal credential-named keys remain unconditionally refused even for short values.
        let keyed = json!({ "hf_token": "short" });
        let err = check_no_embedded_credentials(&keyed, "").unwrap_err();
        assert_eq!(err.code, "non_portable_bundle_deployment");
    }

    #[test]
    fn portable_bundle_deployment_refuses_host_specific_shardiokv_fields() {
        // Portable Shardio KV tuning (plus explicit null/empty host-specific
        // defaults) is accepted.
        let portable = json!({
            "kind": "deployment",
            "shardiokv": {
                "mode": "on",
                "codec": "fp8",
                "pool_mib": 2048,
                "per_salt_mib": 512,
                "chunk_blocks": 4,
                "l2_disk": false,
                "l2_max_mib": null,
                "l2_durable": false,
                "daemon_bin": null,
                "peers": []
            }
        });
        inspect_portable_deployment(&portable, Some("vllm")).unwrap();

        // Explicit `shardiokv: null` is accepted.
        let null_skv = json!({
            "kind": "deployment",
            "shardiokv": null
        });
        inspect_portable_deployment(&null_skv, Some("vllm")).unwrap();

        // Every host-local path, executable, peer network, and TLS field is refused,
        // even when `mode` is omitted or `off`.
        let forbidden_cases: Vec<(&str, Value)> = vec![
            ("daemon_bin", json!("/usr/local/bin/shardiokv")),
            ("l2_dir", json!("/var/lib/shardiokv-l2")),
            ("calib_path", json!("/var/lib/models/model.skvcalib")),
            ("peer_listen", json!("10.0.0.1:19850")),
            ("peers", json!(["10.0.0.2:19850"])),
            ("peers", json!("not-an-array")),
            ("peer_token_file", json!("/etc/keystone/secret.token")),
            ("peer_timeout_ms", json!(2000)),
            ("peer_promote", json!(false)),
            ("peer_tls_cert", json!("/etc/keystone/node.crt")),
            ("peer_tls_key", json!("/etc/keystone/node.key")),
            ("peer_tls_ca", json!("/etc/keystone/ca.crt")),
            ("peer_tls_server_name", json!("peer.internal")),
            ("codec", json!("kvtc")),
        ];
        for (field, val) in forbidden_cases {
            let mut skv = serde_json::Map::new();
            skv.insert("mode".into(), json!("off"));
            skv.insert(field.into(), val);
            let doc = json!({
                "kind": "deployment",
                "shardiokv": Value::Object(skv),
            });
            let err = inspect_portable_deployment(&doc, Some("vllm")).unwrap_err();
            assert_eq!(
                err.code, "non_portable_bundle_deployment",
                "expected non_portable_bundle_deployment for shardiokv.{field}, got {err}"
            );
        }

        // Non-mapping and unknown fields under `shardiokv` fail closed.
        let non_map = json!({
            "kind": "deployment",
            "shardiokv": "on"
        });
        assert_eq!(
            inspect_portable_deployment(&non_map, Some("vllm"))
                .unwrap_err()
                .code,
            "invalid_bundle_deployment"
        );

        let unknown = json!({
            "kind": "deployment",
            "shardiokv": {
                "mode": "on",
                "future_host_path": "/etc/passwd"
            }
        });
        assert_eq!(
            inspect_portable_deployment(&unknown, Some("vllm"))
                .unwrap_err()
                .code,
            "invalid_bundle_deployment"
        );

        // ADR 0060 §4: durable L2 without explicit `l2_max_mib` is refused on legacy `shardiokv:`.
        let unbounded_durable = json!({
            "kind": "deployment",
            "shardiokv": {
                "mode": "on",
                "l2_durable": true
            }
        });
        assert_eq!(
            inspect_portable_deployment(&unbounded_durable, Some("vllm"))
                .unwrap_err()
                .code,
            "non_portable_bundle_deployment"
        );
    }

    #[test]
    fn portable_bundle_deployment_inspects_generic_cache_and_durable_cap() {
        // Portable generic `cache:` tuning with explicit `l2_max_mib` is accepted.
        let portable = json!({
            "kind": "deployment",
            "cache": {
                "mode": "on",
                "kind": "shardiokv",
                "scope": "launch",
                "codec": "fp8",
                "pool_mib": 4096,
                "per_salt_mib": 1024,
                "chunk_blocks": 4,
                "max_ttl_secs": 1800,
                "l2_disk": true,
                "l2_durable": true,
                "l2_max_mib": 4096,
                "profile": null,
                "daemon_bin": null,
                "peers": []
            }
        });
        inspect_portable_deployment(&portable, Some("vllm")).unwrap();

        // Setting both `cache` and `shardiokv` is refused.
        let both = json!({
            "kind": "deployment",
            "cache": { "mode": "on", "kind": "shardiokv" },
            "shardiokv": { "mode": "off" }
        });
        assert_eq!(
            inspect_portable_deployment(&both, Some("vllm"))
                .unwrap_err()
                .code,
            "invalid_bundle_deployment"
        );

        // `l2_durable: true` without a valid positive integer `l2_max_mib` is refused.
        for bad_cap in [Value::Null, json!(0), json!("unlimited")] {
            let mut cache = serde_json::Map::new();
            cache.insert("mode".into(), json!("on"));
            cache.insert("kind".into(), json!("shardiokv"));
            cache.insert("l2_durable".into(), json!(true));
            if !bad_cap.is_null() {
                cache.insert("l2_max_mib".into(), bad_cap);
            }
            let doc = json!({ "kind": "deployment", "cache": Value::Object(cache) });
            assert_eq!(
                inspect_portable_deployment(&doc, Some("vllm"))
                    .unwrap_err()
                    .code,
                "non_portable_bundle_deployment"
            );
        }

        // Non-string `cache.scope` fails closed with `invalid_bundle_deployment`.
        assert_eq!(
            inspect_portable_deployment(
                &json!({"kind": "deployment", "cache": {"mode": "on", "scope": 1}}),
                Some("vllm")
            )
            .unwrap_err()
            .code,
            "invalid_bundle_deployment"
        );

        // Host-local profile/path/peer/TLS fields, `scope: host`, and `codec: kvtc` are refused.
        let forbidden: Vec<(&str, Value)> = vec![
            ("profile", json!("skv-local")),
            ("profile_revision", json!(1)),
            ("daemon_bin", json!("/usr/local/bin/shardiokv")),
            ("l2_dir", json!("/var/lib/shardiokv-l2")),
            ("calib_path", json!("/var/lib/models/model.skvcalib")),
            ("peer_listen", json!("10.0.0.1:19850")),
            ("peers", json!(["10.0.0.2:19850"])),
            ("peer_token_file", json!("/etc/keystone/peer.token")),
            ("peer_timeout_ms", json!(2000)),
            ("peer_promote", json!(false)),
            ("peer_tls_cert", json!("/etc/keystone/node.crt")),
            ("peer_tls_key", json!("/etc/keystone/node.key")),
            ("peer_tls_ca", json!("/etc/keystone/ca.crt")),
            ("peer_tls_server_name", json!("peer.internal")),
            ("scope", json!("host")),
            ("codec", json!("kvtc")),
        ];
        for (field, val) in forbidden {
            let mut cache = serde_json::Map::new();
            cache.insert("mode".into(), json!("off"));
            cache.insert(field.into(), val);
            let doc = json!({
                "kind": "deployment",
                "cache": Value::Object(cache)
            });
            let err = inspect_portable_deployment(&doc, Some("vllm")).unwrap_err();
            assert_eq!(
                err.code, "non_portable_bundle_deployment",
                "expected non_portable_bundle_deployment for cache.{field}, got {err}"
            );
        }

        // Unknown fields and non-mapping `cache` fail closed.
        assert_eq!(
            inspect_portable_deployment(
                &json!({"kind": "deployment", "cache": "on"}),
                Some("vllm")
            )
            .unwrap_err()
            .code,
            "invalid_bundle_deployment"
        );
        assert_eq!(
            inspect_portable_deployment(
                &json!({"kind": "deployment", "cache": {"mode": "on", "unknown_key": 1}}),
                Some("vllm")
            )
            .unwrap_err()
            .code,
            "invalid_bundle_deployment"
        );
    }
}
