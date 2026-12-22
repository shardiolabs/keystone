//! ADR 0051: Required, opt-in filesystem confinement for engines (`files` level).
//!
//! One setting, `engine_isolation`, with two values: `off` (default; no new
//! claim) and `files` (Linux Landlock ABI 3+ filesystem confinement via a
//! single-threaded launcher shim executing the engine in place).
//!
//! A request for `files` is always required — never a silent fallback to `off`.
//! A launch recovered without a durable enforcement receipt reports
//! `not_recorded`, never inferred protected.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::{Component, Path};

/// Minimum Linux Landlock ABI version required for `engine_isolation: files`
/// (kernel 6.2+: `LANDLOCK_ACCESS_FS_TRUNCATE` so read-only content cannot be
/// truncated).
pub const MIN_LANDLOCK_ABI: u32 = 3;

/// Linux Landlock ABI 3 filesystem access rights bitmask (bits 0..=14:
/// `EXECUTE` through `TRUNCATE`, 15 rights total).
pub const LANDLOCK_HANDLED_ACCESS_FS_ABI3: u64 = (1_u64 << 15) - 1;

/// Fixed operator-facing summary text for a running `files`-confined launch
/// (ADR 0051 §5: never a generic "isolated" badge).
pub const FILES_CONFINED_SUMMARY: &str = "Files confined; network allowed; kernel cache shared";

/// Required sentence in pre-exec confinement refusals (ADR 0051 §5).
pub const ENGINE_NOT_STARTED_PHRASE: &str = "The engine was not started.";

/// Required phrase in post-exec confined start failures (ADR 0051 §5).
pub const CONFINED_START_FAILED_PHRASE: &str = "The confined start failed";

// ---- Closed refusal / diagnostic codes (ADR 0051 §5) -----------------------

pub const ENGINE_ISOLATION_VALUE_INVALID: &str = "engine_isolation_value_invalid";
pub const HOST_CAPABILITY_MISSING_ENGINE_ISOLATION: &str =
    "host_capability_missing:engine_isolation_v1";
pub const ENGINE_ISOLATION_LANDLOCK_UNAVAILABLE: &str = "engine_isolation_landlock_unavailable";
pub const ENGINE_ISOLATION_LANDLOCK_ABI_TOO_OLD: &str = "engine_isolation_landlock_abi_too_old";
pub const ENGINE_ISOLATION_NO_NEW_PRIVS_UNAVAILABLE: &str =
    "engine_isolation_no_new_privs_unavailable";
pub const ENGINE_ISOLATION_POLICY_INVALID: &str = "engine_isolation_policy_invalid";
pub const ENGINE_ISOLATION_GPU_UNAVAILABLE: &str = "engine_isolation_gpu_unavailable";
pub const ENGINE_ISOLATION_SOURCE_INCOMPLETE: &str = "engine_isolation_source_incomplete";
pub const ENGINE_ISOLATION_IPC_UNSUPPORTED: &str = "engine_isolation_ipc_unsupported";
pub const ENGINE_ISOLATION_SIDECAR_UNSUPPORTED: &str = "engine_isolation_sidecar_unsupported";
pub const ENGINE_ISOLATION_SETUP_FAILED: &str = "engine_isolation_setup_failed";

/// Closed set of host/runtime refusal codes emitted when `engine_isolation: files`
/// cannot be honoured before the engine runs.
pub const ENGINE_ISOLATION_RUNTIME_REFUSALS: &[&str] = &[
    ENGINE_ISOLATION_LANDLOCK_UNAVAILABLE,
    ENGINE_ISOLATION_LANDLOCK_ABI_TOO_OLD,
    ENGINE_ISOLATION_NO_NEW_PRIVS_UNAVAILABLE,
    ENGINE_ISOLATION_POLICY_INVALID,
    ENGINE_ISOLATION_GPU_UNAVAILABLE,
    ENGINE_ISOLATION_SOURCE_INCOMPLETE,
    ENGINE_ISOLATION_IPC_UNSUPPORTED,
    ENGINE_ISOLATION_SIDECAR_UNSUPPORTED,
    ENGINE_ISOLATION_SETUP_FAILED,
];

/// Whether `code` is one of ADR 0051's closed runtime isolation refusal codes.
pub fn is_engine_isolation_refusal(code: &str) -> bool {
    ENGINE_ISOLATION_RUNTIME_REFUSALS.contains(&code)
}

/// Human-readable right names for a Landlock `handled_access_fs` bitmask
/// (bits 0..=14 per Linux `uapi/linux/landlock.h`).
pub fn handled_rights_names(mask: u64) -> Vec<String> {
    const NAMES: &[(u32, &str)] = &[
        (0, "execute"),
        (1, "write_file"),
        (2, "read_file"),
        (3, "read_dir"),
        (4, "remove_dir"),
        (5, "remove_file"),
        (6, "make_char"),
        (7, "make_dir"),
        (8, "make_reg"),
        (9, "make_sock"),
        (10, "make_fifo"),
        (11, "make_block"),
        (12, "make_sym"),
        (13, "refer"),
        (14, "truncate"),
    ];
    NAMES
        .iter()
        .filter(|(bit, _)| (mask & (1_u64 << bit)) != 0)
        .map(|(_, name)| (*name).to_owned())
        .collect()
}

/// Format an operator-safe pre-exec refusal explanation for one of ADR 0051's
/// closed codes, always including `"The engine was not started."`.
pub fn refusal_message(code: &str, detail: Option<&str>) -> String {
    let base = match code {
        ENGINE_ISOLATION_VALUE_INVALID => {
            "The isolation value is not supported. Choose `off` or `files`."
        }
        HOST_CAPABILITY_MISSING_ENGINE_ISOLATION => {
            "This host cannot enforce the isolation launch contract. Upgrade the host before placing this deployment there."
        }
        ENGINE_ISOLATION_LANDLOCK_UNAVAILABLE => {
            "Landlock is missing, disabled or blocked by host policy. Ask the administrator to enable Landlock."
        }
        ENGINE_ISOLATION_LANDLOCK_ABI_TOO_OLD => {
            "Landlock ABI lacks a required feature; `files` needs ABI 3. Use a supporting kernel."
        }
        ENGINE_ISOLATION_NO_NEW_PRIVS_UNAVAILABLE => {
            "No-new-privileges could not be set. Correct the host launcher policy."
        }
        ENGINE_ISOLATION_POLICY_INVALID => {
            "A path, descriptor or policy fingerprint is undeclared, unsafe or changed. Re-resolve the approved path manifest and retry."
        }
        ENGINE_ISOLATION_GPU_UNAVAILABLE => {
            "The selected GPU devices or matching driver files are not available under this policy. Correct the selected GPU manifest; do not expose all devices."
        }
        ENGINE_ISOLATION_SOURCE_INCOMPLETE => {
            "The local source lacks a required artifact. Materialize the complete pinned source first."
        }
        ENGINE_ISOLATION_IPC_UNSUPPORTED => {
            "Unrelated host paths or shared-memory locations cannot be excluded for this recipe. Use a recipe with a qualified private path."
        }
        ENGINE_ISOLATION_SIDECAR_UNSUPPORTED => {
            "A helper or retained server cannot go through the shim. Disable that feature or use `off`."
        }
        ENGINE_ISOLATION_SETUP_FAILED => {
            "Confinement setup or its receipt failed before exec. Correct the named setup step and retry; no unconfined retry is made."
        }
        _ => "Engine isolation could not be enforced.",
    };
    match detail.map(str::trim).filter(|s| !s.is_empty()) {
        Some(extra) => format!("{code}: {base} ({extra}) {ENGINE_NOT_STARTED_PHRASE}"),
        None => format!("{code}: {base} {ENGINE_NOT_STARTED_PHRASE}"),
    }
}

/// ADR 0051 §1: the `engine_isolation` setting (`off` | `files`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineIsolationMode {
    #[default]
    Off,
    Files,
}

impl EngineIsolationMode {
    pub fn is_off(&self) -> bool {
        matches!(self, Self::Off)
    }

    pub fn is_files(&self) -> bool {
        matches!(self, Self::Files)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Files => "files",
        }
    }

    /// Parse strictly; any value other than `"off"` or `"files"` fails with
    /// [`ENGINE_ISOLATION_VALUE_INVALID`].
    pub fn parse_strict(raw: &str) -> Result<Self, &'static str> {
        match raw {
            "off" => Ok(Self::Off),
            "files" => Ok(Self::Files),
            _ => Err(ENGINE_ISOLATION_VALUE_INVALID),
        }
    }
}

impl fmt::Display for EngineIsolationMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where the resolved `engine_isolation` value came from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineIsolationSource {
    #[default]
    Default,
    Host,
    Deployment,
}

impl EngineIsolationSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Host => "host",
            Self::Deployment => "deployment",
        }
    }
}

/// Launch-effective isolation status recorded or projected for a running launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationEffectiveStatus {
    Off,
    Files,
    /// ADR 0051 §5: a launch recovered without an enforcement receipt is never
    /// inferred protected.
    NotRecorded,
}

impl IsolationEffectiveStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Files => "files",
            Self::NotRecorded => "not_recorded",
        }
    }
}

/// Durable enforcement receipt written by the isolation shim before `exec` and
/// stored on the launch record (ADR 0051 §§2, 5). Health is never evidence of
/// confinement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsolationReceipt {
    pub mode: EngineIsolationMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub landlock_abi: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handled_access_fs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_digest: Option<String>,
}

impl IsolationReceipt {
    /// Validate that a `files` receipt carries ABI >= 3, all required ABI 3
    /// rights, and a well-formed `sha256:` policy digest.
    pub fn validate(&self) -> Result<(), &'static str> {
        match self.mode {
            EngineIsolationMode::Off => Ok(()),
            EngineIsolationMode::Files => {
                let Some(abi) = self.landlock_abi else {
                    return Err(ENGINE_ISOLATION_SETUP_FAILED);
                };
                if abi < MIN_LANDLOCK_ABI {
                    return Err(ENGINE_ISOLATION_LANDLOCK_ABI_TOO_OLD);
                }
                let Some(mask) = self.handled_access_fs else {
                    return Err(ENGINE_ISOLATION_SETUP_FAILED);
                };
                if (mask & LANDLOCK_HANDLED_ACCESS_FS_ABI3) != LANDLOCK_HANDLED_ACCESS_FS_ABI3 {
                    return Err(ENGINE_ISOLATION_SETUP_FAILED);
                }
                let Some(digest) = self.policy_digest.as_deref() else {
                    return Err(ENGINE_ISOLATION_POLICY_INVALID);
                };
                let Some(hex_part) = digest.strip_prefix("sha256:") else {
                    return Err(ENGINE_ISOLATION_POLICY_INVALID);
                };
                if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(ENGINE_ISOLATION_POLICY_INVALID);
                }
                Ok(())
            }
        }
    }

    pub fn handled_rights(&self) -> Vec<String> {
        self.handled_access_fs
            .map(handled_rights_names)
            .unwrap_or_default()
    }
}

/// Operator-safe isolation status view surfaced in status text/JSON, desktop
/// status, and the web UI (ADR 0051 §5). Contains no keys, full environment,
/// or private host paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsolationStatusView {
    pub requested: EngineIsolationMode,
    pub source: EngineIsolationSource,
    /// Launch-effective state (`off`, `files`, or `not_recorded`). `None` when
    /// no launch is currently active (e.g. deployment is stopped).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective: Option<IsolationEffectiveStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub landlock_abi: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub handled_rights: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_digest: Option<String>,
    pub restart_required: bool,
    /// Fixed description when `effective == Some(Files)`
    /// (`"Files confined; network allowed; kernel cache shared"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

impl IsolationStatusView {
    /// Project operator-safe isolation status from the current requested
    /// configuration and (when a launch is live/parked) its recorded receipt.
    pub fn project(
        requested: EngineIsolationMode,
        source: EngineIsolationSource,
        has_live_launch: bool,
        receipt: Option<&IsolationReceipt>,
    ) -> Self {
        if !has_live_launch {
            return Self {
                requested,
                source,
                effective: None,
                landlock_abi: None,
                handled_rights: Vec::new(),
                policy_digest: None,
                restart_required: false,
                summary: None,
            };
        }
        match receipt {
            Some(r) if r.mode == EngineIsolationMode::Files && r.validate().is_ok() => Self {
                requested,
                source,
                effective: Some(IsolationEffectiveStatus::Files),
                landlock_abi: r.landlock_abi,
                handled_rights: r.handled_rights(),
                policy_digest: r.policy_digest.clone(),
                restart_required: requested != EngineIsolationMode::Files,
                summary: Some(FILES_CONFINED_SUMMARY.to_owned()),
            },
            Some(r) if r.mode == EngineIsolationMode::Off => Self {
                requested,
                source,
                effective: Some(IsolationEffectiveStatus::Off),
                landlock_abi: None,
                handled_rights: Vec::new(),
                policy_digest: None,
                restart_required: requested != EngineIsolationMode::Off,
                summary: None,
            },
            // Missing or invalid receipt on a live launch -> never inferred protected.
            _ => Self {
                requested,
                source,
                effective: Some(IsolationEffectiveStatus::NotRecorded),
                landlock_abi: None,
                handled_rights: Vec::new(),
                policy_digest: None,
                restart_required: requested == EngineIsolationMode::Files,
                summary: None,
            },
        }
    }
}

/// Maximum serialized size of a sealed isolation policy descriptor passed to
/// the single-threaded launcher shim (ADR 0051 §2).
pub const MAX_ISOLATION_POLICY_BYTES: usize = 256 * 1024;

/// Access class for one resolved path rule in an [`IsolationPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationRuleAccess {
    /// Read files and list directories (no write, create, remove, truncate, or execute).
    ReadOnly,
    /// Read files, list directories, and execute binaries/shared libraries.
    ReadExecute,
    /// Full ABI 3 read/write/create/remove/truncate/refer access under this root.
    ReadWrite,
    /// Device node access (`READ_FILE | WRITE_FILE` only; never directory creation).
    Device,
}

/// One resolved, canonical path entry in a sealed [`IsolationPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct IsolationPathRule {
    pub path: String,
    pub access: IsolationRuleAccess,
}

/// Closed allowlist of shared kernel/compiler cache environment variables that
/// the isolation shim may bind so engines continue to reuse shared host caches
/// despite private per-launch `HOME` (ADR 0051 §4, owner decision 2).
pub const ALLOWED_SHARED_CACHE_ENV_VARS: &[&str] = &[
    "VLLM_CACHE_ROOT",
    "SGLANG_CACHE_DIR",
    "TORCH_EXTENSIONS_DIR",
    "TRITON_CACHE_DIR",
    "FLASHINFER_WORKSPACE_DIR",
    "CUDA_CACHE_PATH",
    "XDG_CACHE_HOME",
];

/// Bounded sealed policy payload passed over a sealed memfd to the
/// single-threaded isolation shim (ADR 0051 §§2, 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsolationPolicy {
    pub version: u32,
    pub target_program: String,
    pub workdir: String,
    pub private_home: String,
    pub private_config: String,
    pub private_tmp: String,
    /// Shared kernel/compiler cache environment variables (closed allowlist
    /// [`ALLOWED_SHARED_CACHE_ENV_VARS`]) pointing at approved `ReadWrite`
    /// cache roots so engines do not rebuild kernels into the ephemeral private
    /// `HOME` (ADR 0051 §4).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub shared_cache_env: std::collections::BTreeMap<String, String>,
    /// Explicit additional open FDs (sealed credentials, declared observation
    /// channels) kept across the shim's descriptor sweep besides `{0, 1, 2}`.
    #[serde(default)]
    pub keep_fds: Vec<i32>,
    pub rules: Vec<IsolationPathRule>,
    /// Canonical `sha256:<64 hex>` digest over all policy fields excluding
    /// `policy_digest` itself. Verified inside the shim before Landlock setup.
    #[serde(default)]
    pub policy_digest: String,
}

fn is_clean_absolute_path(path: &str) -> bool {
    if path.is_empty() || path.contains('\0') {
        return false;
    }
    let p = Path::new(path);
    if !p.is_absolute() {
        return false;
    }
    p.components()
        .all(|c| !matches!(c, Component::ParentDir | Component::CurDir))
}

impl IsolationPolicy {
    /// Compute canonical `sha256:<hex>` digest over this policy's rules,
    /// target program, private directories, and `keep_fds`.
    pub fn compute_digest(&self) -> Result<String, &'static str> {
        #[derive(Serialize)]
        struct DigestMaterial<'a> {
            version: u32,
            target_program: &'a str,
            workdir: &'a str,
            private_home: &'a str,
            private_config: &'a str,
            private_tmp: &'a str,
            shared_cache_env: &'a std::collections::BTreeMap<String, String>,
            keep_fds: &'a [i32],
            rules: &'a [IsolationPathRule],
        }
        let material = DigestMaterial {
            version: self.version,
            target_program: &self.target_program,
            workdir: &self.workdir,
            private_home: &self.private_home,
            private_config: &self.private_config,
            private_tmp: &self.private_tmp,
            shared_cache_env: &self.shared_cache_env,
            keep_fds: &self.keep_fds,
            rules: &self.rules,
        };
        let bytes = serde_json::to_vec(&material).map_err(|_| ENGINE_ISOLATION_POLICY_INVALID)?;
        let digest = Sha256::digest(&bytes);
        Ok(format!("sha256:{}", hex::encode(digest)))
    }

    /// Sort, deduplicate, validate every path/invariant, and stamp
    /// `policy_digest`. Fails closed with an ADR 0051 closed refusal code.
    pub fn finalize_and_validate(&mut self) -> Result<(), (&'static str, String)> {
        if self.version != 1 {
            return Err((
                ENGINE_ISOLATION_POLICY_INVALID,
                format!("unsupported isolation policy version {}", self.version),
            ));
        }
        for (label, value) in [
            ("target_program", &self.target_program),
            ("workdir", &self.workdir),
            ("private_home", &self.private_home),
            ("private_config", &self.private_config),
            ("private_tmp", &self.private_tmp),
        ] {
            if !is_clean_absolute_path(value) {
                return Err((
                    ENGINE_ISOLATION_POLICY_INVALID,
                    format!("{label} must be a clean absolute path"),
                ));
            }
        }
        self.keep_fds.sort_unstable();
        self.keep_fds.dedup();
        if self.keep_fds.iter().any(|&fd| fd < 3) {
            return Err((
                ENGINE_ISOLATION_POLICY_INVALID,
                "keep_fds must only name descriptors >= 3".into(),
            ));
        }
        self.rules.sort();
        self.rules.dedup();
        if self.rules.is_empty() {
            return Err((
                ENGINE_ISOLATION_POLICY_INVALID,
                "isolation policy must declare at least one path rule".into(),
            ));
        }
        for rule in &self.rules {
            if !is_clean_absolute_path(&rule.path) {
                return Err((
                    ENGINE_ISOLATION_POLICY_INVALID,
                    format!("rule path must be clean and absolute: {}", rule.path),
                ));
            }
            // ADR 0051 §3: never grant broad system/home/device roots or all of /dev/shm.
            if matches!(
                rule.path.as_str(),
                "/" | "/home" | "/root" | "/dev" | "/proc" | "/sys" | "/etc" | "/var" | "/tmp"
            ) {
                return Err((
                    ENGINE_ISOLATION_POLICY_INVALID,
                    format!(
                        "broad root path is forbidden under files isolation: {}",
                        rule.path
                    ),
                ));
            }
            if rule.path == "/dev/shm" {
                return Err((
                    ENGINE_ISOLATION_IPC_UNSUPPORTED,
                    "granting all of /dev/shm is forbidden under files isolation".into(),
                ));
            }
        }
        for (var, val) in &self.shared_cache_env {
            if !ALLOWED_SHARED_CACHE_ENV_VARS.contains(&var.as_str()) {
                return Err((
                    ENGINE_ISOLATION_POLICY_INVALID,
                    format!("shared_cache_env variable `{var}` is not allowlisted"),
                ));
            }
            if !is_clean_absolute_path(val) {
                return Err((
                    ENGINE_ISOLATION_POLICY_INVALID,
                    format!("shared_cache_env `{var}` must be a clean absolute path"),
                ));
            }
            let covered = self.rules.iter().any(|r| {
                r.access == IsolationRuleAccess::ReadWrite && Path::new(val).starts_with(&r.path)
            });
            if !covered {
                return Err((
                    ENGINE_ISOLATION_POLICY_INVALID,
                    format!(
                        "shared_cache_env `{var}` path is not covered by a read-write cache rule"
                    ),
                ));
            }
        }
        let digest = self
            .compute_digest()
            .map_err(|c| (c, "digest failed".into()))?;
        self.policy_digest = digest;
        let encoded = serde_json::to_vec(self)
            .map_err(|e| (ENGINE_ISOLATION_POLICY_INVALID, e.to_string()))?;
        if encoded.len() > MAX_ISOLATION_POLICY_BYTES {
            return Err((
                ENGINE_ISOLATION_POLICY_INVALID,
                format!(
                    "policy payload {} bytes exceeds {MAX_ISOLATION_POLICY_BYTES} byte bound",
                    encoded.len()
                ),
            ));
        }
        Ok(())
    }

    /// Verify a deserialized policy inside the shim: validates invariants and
    /// checks that `policy_digest` matches the canonical recomputed digest.
    pub fn verify_sealed(&self) -> Result<(), (&'static str, String)> {
        let mut copy = self.clone();
        copy.finalize_and_validate()?;
        if copy.policy_digest != self.policy_digest {
            return Err((
                ENGINE_ISOLATION_POLICY_INVALID,
                "sealed isolation policy digest mismatch".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_strict_accepts_only_off_and_files() {
        assert_eq!(
            EngineIsolationMode::parse_strict("off"),
            Ok(EngineIsolationMode::Off)
        );
        assert_eq!(
            EngineIsolationMode::parse_strict("files"),
            Ok(EngineIsolationMode::Files)
        );
        for bad in ["", "on", "network", "full", "FILES", "strict"] {
            assert_eq!(
                EngineIsolationMode::parse_strict(bad),
                Err(ENGINE_ISOLATION_VALUE_INVALID),
                "bad value {bad:?} must fail with engine_isolation_value_invalid"
            );
        }
    }

    #[test]
    fn receipt_validation_requires_abi_3_full_mask_and_sha256_digest() {
        let valid = IsolationReceipt {
            mode: EngineIsolationMode::Files,
            landlock_abi: Some(3),
            handled_access_fs: Some(LANDLOCK_HANDLED_ACCESS_FS_ABI3),
            policy_digest: Some(format!("sha256:{}", "a".repeat(64))),
        };
        assert_eq!(valid.validate(), Ok(()));
        assert_eq!(valid.handled_rights().len(), 15);
        assert!(valid.handled_rights().contains(&"truncate".to_owned()));

        let mut old_abi = valid.clone();
        old_abi.landlock_abi = Some(2);
        assert_eq!(
            old_abi.validate(),
            Err(ENGINE_ISOLATION_LANDLOCK_ABI_TOO_OLD)
        );

        let mut missing_truncate = valid.clone();
        missing_truncate.handled_access_fs = Some(LANDLOCK_HANDLED_ACCESS_FS_ABI3 & !(1 << 14));
        assert_eq!(
            missing_truncate.validate(),
            Err(ENGINE_ISOLATION_SETUP_FAILED)
        );

        let mut bad_digest = valid.clone();
        bad_digest.policy_digest = Some("sha256:short".into());
        assert_eq!(bad_digest.validate(), Err(ENGINE_ISOLATION_POLICY_INVALID));
    }

    #[test]
    fn status_projection_never_infers_protected_without_receipt_and_flags_restart_required() {
        let no_receipt = IsolationStatusView::project(
            EngineIsolationMode::Files,
            EngineIsolationSource::Deployment,
            true,
            None,
        );
        assert_eq!(
            no_receipt.effective,
            Some(IsolationEffectiveStatus::NotRecorded)
        );
        assert!(no_receipt.restart_required);
        assert!(no_receipt.summary.is_none());

        let valid = IsolationReceipt {
            mode: EngineIsolationMode::Files,
            landlock_abi: Some(4),
            handled_access_fs: Some(LANDLOCK_HANDLED_ACCESS_FS_ABI3),
            policy_digest: Some(format!("sha256:{}", "b".repeat(64))),
        };
        let active = IsolationStatusView::project(
            EngineIsolationMode::Files,
            EngineIsolationSource::Host,
            true,
            Some(&valid),
        );
        assert_eq!(active.effective, Some(IsolationEffectiveStatus::Files));
        assert!(!active.restart_required);
        assert_eq!(active.summary.as_deref(), Some(FILES_CONFINED_SUMMARY));

        // Changing requested mode to `off` while running under `files` marks
        // `restart_required` without relabelling the running engine.
        let downgraded = IsolationStatusView::project(
            EngineIsolationMode::Off,
            EngineIsolationSource::Deployment,
            true,
            Some(&valid),
        );
        assert_eq!(downgraded.effective, Some(IsolationEffectiveStatus::Files));
        assert!(downgraded.restart_required);
    }

    #[test]
    fn refusal_messages_always_state_engine_not_started() {
        for &code in ENGINE_ISOLATION_RUNTIME_REFUSALS {
            let msg = refusal_message(code, Some("detail"));
            assert!(msg.starts_with(code), "{msg}");
            assert!(msg.contains(ENGINE_NOT_STARTED_PHRASE), "{msg}");
        }
    }
}
