//! ADR 0051 §§2–3: Linux Landlock ABI 3+ confinement syscalls, sealed policy
//! descriptor creation, and launcher shim specification.
//!
//! Uses Linux UAPI Landlock syscalls directly via `nix::libc::syscall` (same
//! syscall numbers 444/445/446 on both `x86_64` and `aarch64`) with zero extra
//! crate dependencies. Every launch probes Landlock live (never cached across
//! launches or reboots per ADR 0051 §5).

use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use keystone_domain::engine_isolation::{
    EngineIsolationMode, IsolationPathRule, IsolationPolicy, IsolationReceipt, IsolationRuleAccess,
    ENGINE_ISOLATION_LANDLOCK_ABI_TOO_OLD, ENGINE_ISOLATION_LANDLOCK_UNAVAILABLE,
    ENGINE_ISOLATION_NO_NEW_PRIVS_UNAVAILABLE, ENGINE_ISOLATION_POLICY_INVALID,
    ENGINE_ISOLATION_SETUP_FAILED, LANDLOCK_HANDLED_ACCESS_FS_ABI3, MIN_LANDLOCK_ABI,
};

// Linux UAPI Landlock constants (identical across x86_64 and aarch64).
const SYS_LANDLOCK_CREATE_RULESET: nix::libc::c_long = 444;
const SYS_LANDLOCK_ADD_RULE: nix::libc::c_long = 445;
const SYS_LANDLOCK_RESTRICT_SELF: nix::libc::c_long = 446;
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

// Landlock ABI 1..3 filesystem access right bits (`uapi/linux/landlock.h`).
const ACCESS_FS_EXECUTE: u64 = 1 << 0;
const ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const ACCESS_FS_READ_FILE: u64 = 1 << 2;
const ACCESS_FS_READ_DIR: u64 = 1 << 3;
const ACCESS_FS_TRUNCATE: u64 = 1 << 14;

/// Rights valid on a regular file or device node (kernel returns `EINVAL` if
/// directory-only rights such as `READ_DIR`, `MAKE_*`, `REMOVE_*`, or `REFER`
/// are attached to a non-directory path).
const FILE_ALLOWED_MASK: u64 =
    ACCESS_FS_EXECUTE | ACCESS_FS_WRITE_FILE | ACCESS_FS_READ_FILE | ACCESS_FS_TRUNCATE;

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

/// Typed isolation setup error carrying one of ADR 0051's closed refusal codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolationError {
    pub code: &'static str,
    pub detail: String,
}

impl IsolationError {
    pub fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }

    pub fn message(&self) -> String {
        keystone_domain::engine_isolation::refusal_message(self.code, Some(&self.detail))
    }
}

impl std::fmt::Display for IsolationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for IsolationError {}

/// Runtime launch specification attached to [`crate::SpawnPolicy`] when
/// `engine_isolation: files` is active.
#[derive(Debug, Clone)]
pub struct IsolationLaunchSpec {
    pub policy: IsolationPolicy,
    pub shim_program: PathBuf,
    pub shim_prefix_args: Vec<String>,
    /// Populated by [`crate::DurableSpawn`] once the shim reports a verified
    /// pre-exec Landlock enforcement receipt and `exec` closes the status pipe.
    pub receipt: Arc<Mutex<Option<IsolationReceipt>>>,
}

impl IsolationLaunchSpec {
    pub fn new(
        mut policy: IsolationPolicy,
        shim_program: PathBuf,
        shim_prefix_args: Vec<String>,
    ) -> Result<Self, IsolationError> {
        policy
            .finalize_and_validate()
            .map_err(|(code, detail)| IsolationError::new(code, detail))?;
        Ok(Self {
            policy,
            shim_program,
            shim_prefix_args,
            receipt: Arc::new(Mutex::new(None)),
        })
    }

    pub fn recorded_receipt(&self) -> Option<IsolationReceipt> {
        self.receipt.lock().ok().and_then(|g| g.clone())
    }
}

/// Resolve the single-threaded isolation shim command for this process:
/// 1. Current `keystone` binary invoked with `["__isolation-shim"]` (shipped
///    and fingerprinted together with `bin/keystone`, intercepted on line 1 of
///    `main()` before Tokio/threads start);
/// 2. Sibling `keystone-isolation-shim` binary in the exact same directory as
///    the current executable (never searching parent directories in production).
///
/// In unit tests (`cfg(test)`), `KEYSTONE_ISOLATION_SHIM` and parent-directory
/// lookup for `target/debug/deps/<test>` remain available.
pub fn resolve_default_shim() -> Result<(PathBuf, Vec<String>), IsolationError> {
    #[cfg(test)]
    if let Some(override_path) = std::env::var_os("KEYSTONE_ISOLATION_SHIM") {
        let p = PathBuf::from(override_path);
        if p.is_file() {
            return Ok((p, Vec::new()));
        }
        return Err(IsolationError::new(
            ENGINE_ISOLATION_SETUP_FAILED,
            format!("KEYSTONE_ISOLATION_SHIM not found at {}", p.display()),
        ));
    }
    let exe = std::env::current_exe().map_err(|e| {
        IsolationError::new(
            ENGINE_ISOLATION_SETUP_FAILED,
            format!("cannot locate current executable: {e}"),
        )
    })?;
    if exe.file_name().and_then(|n| n.to_str()) == Some("keystone") {
        return Ok((exe, vec![crate::isolation_shim::SHIM_SUBCOMMAND.to_owned()]));
    }
    if let Some(dir) = exe.parent() {
        let sibling = dir.join("keystone-isolation-shim");
        if sibling.is_file() {
            return Ok((sibling, Vec::new()));
        }
    }
    #[cfg(test)]
    if let Some(dir) = exe.parent().and_then(Path::parent) {
        let sibling = dir.join("keystone-isolation-shim");
        if sibling.is_file() {
            return Ok((sibling, Vec::new()));
        }
    }
    Err(IsolationError::new(
        ENGINE_ISOLATION_SETUP_FAILED,
        "isolation shim binary is not available next to this executable",
    ))
}

/// Live probe of the kernel's Landlock ABI version (ADR 0051 §§3, 5).
/// Never cached: every launch re-checks the running kernel.
pub fn probe_landlock_abi() -> Result<u32, IsolationError> {
    let ret = unsafe {
        nix::libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<nix::libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if ret < 0 {
        let err = std::io::Error::last_os_error();
        let errno = err.raw_os_error().unwrap_or(0);
        let detail = match errno {
            nix::libc::ENOSYS => "kernel does not implement Landlock (ENOSYS)".into(),
            nix::libc::EOPNOTSUPP => {
                "Landlock is disabled in the running kernel (EOPNOTSUPP)".into()
            }
            _ => format!("landlock_create_ruleset version probe failed: {err}"),
        };
        return Err(IsolationError::new(
            ENGINE_ISOLATION_LANDLOCK_UNAVAILABLE,
            detail,
        ));
    }
    let abi = u32::try_from(ret).unwrap_or(0);
    if abi < MIN_LANDLOCK_ABI {
        return Err(IsolationError::new(
            ENGINE_ISOLATION_LANDLOCK_ABI_TOO_OLD,
            format!("Landlock ABI {abi} lacks required ABI {MIN_LANDLOCK_ABI} features (truncate)"),
        ));
    }
    Ok(abi)
}

/// Create a sealed `memfd` containing the canonical JSON of `policy`, sealed
/// against write, shrink, grow, and further sealing (ADR 0051 §2).
pub fn create_sealed_policy_fd(policy: &IsolationPolicy) -> Result<OwnedFd, IsolationError> {
    policy
        .verify_sealed()
        .map_err(|(code, detail)| IsolationError::new(code, detail))?;
    let bytes = serde_json::to_vec(policy)
        .map_err(|e| IsolationError::new(ENGINE_ISOLATION_POLICY_INVALID, e.to_string()))?;
    let name = CString::new("keystone-isolation-policy").unwrap();
    let fd = unsafe {
        nix::libc::memfd_create(
            name.as_ptr(),
            nix::libc::MFD_CLOEXEC | nix::libc::MFD_ALLOW_SEALING,
        )
    };
    if fd < 0 {
        return Err(IsolationError::new(
            ENGINE_ISOLATION_SETUP_FAILED,
            format!("memfd_create failed: {}", std::io::Error::last_os_error()),
        ));
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut offset = 0;
    while offset < bytes.len() {
        let written = unsafe {
            nix::libc::write(
                owned.as_raw_fd(),
                bytes[offset..].as_ptr().cast(),
                bytes.len() - offset,
            )
        };
        if written < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(IsolationError::new(
                ENGINE_ISOLATION_SETUP_FAILED,
                format!("writing sealed policy memfd failed: {err}"),
            ));
        }
        offset += written as usize;
    }
    if unsafe { nix::libc::lseek(owned.as_raw_fd(), 0, nix::libc::SEEK_SET) } < 0 {
        return Err(IsolationError::new(
            ENGINE_ISOLATION_SETUP_FAILED,
            format!(
                "rewinding sealed policy memfd failed: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    let seals = nix::libc::F_SEAL_WRITE
        | nix::libc::F_SEAL_SHRINK
        | nix::libc::F_SEAL_GROW
        | nix::libc::F_SEAL_SEAL;
    if unsafe { nix::libc::fcntl(owned.as_raw_fd(), nix::libc::F_ADD_SEALS, seals) } < 0 {
        return Err(IsolationError::new(
            ENGINE_ISOLATION_SETUP_FAILED,
            format!(
                "sealing policy memfd failed: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    Ok(owned)
}

fn access_mask_for_rule(rule: &IsolationPathRule, is_dir: bool) -> u64 {
    let raw = match rule.access {
        IsolationRuleAccess::ReadOnly => ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR,
        IsolationRuleAccess::ReadExecute => {
            ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR | ACCESS_FS_EXECUTE
        }
        // ADR 0051 §3: writable directories (private HOME/TMP, caches, logs)
        // never grant `EXECUTE` (dlopen/mmap of compiled `.so` caches does not
        // require `LANDLOCK_ACCESS_FS_EXECUTE`, which only gates `execve`).
        IsolationRuleAccess::ReadWrite => LANDLOCK_HANDLED_ACCESS_FS_ABI3 & !ACCESS_FS_EXECUTE,
        IsolationRuleAccess::Device => ACCESS_FS_READ_FILE | ACCESS_FS_WRITE_FILE,
    };
    if is_dir {
        raw
    } else {
        raw & FILE_ALLOWED_MASK
    }
}

fn add_path_rule(ruleset_fd: RawFd, rule: &IsolationPathRule) -> Result<(), IsolationError> {
    let c_path = CString::new(Path::new(&rule.path).as_os_str().as_bytes()).map_err(|_| {
        IsolationError::new(
            ENGINE_ISOLATION_POLICY_INVALID,
            format!("rule path contains NUL byte: {}", rule.path),
        )
    })?;
    let path_fd =
        unsafe { nix::libc::open(c_path.as_ptr(), nix::libc::O_PATH | nix::libc::O_CLOEXEC) };
    if path_fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(IsolationError::new(
            ENGINE_ISOLATION_POLICY_INVALID,
            format!("declared isolation path unavailable ({}): {err}", rule.path),
        ));
    }
    let path_owned = unsafe { OwnedFd::from_raw_fd(path_fd) };
    let mut st: nix::libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { nix::libc::fstat(path_owned.as_raw_fd(), &mut st) } != 0 {
        return Err(IsolationError::new(
            ENGINE_ISOLATION_POLICY_INVALID,
            format!(
                "fstat failed for {}: {}",
                rule.path,
                std::io::Error::last_os_error()
            ),
        ));
    }
    let is_dir = (st.st_mode & nix::libc::S_IFMT) == nix::libc::S_IFDIR;
    let allowed_access = access_mask_for_rule(rule, is_dir);
    if allowed_access == 0 {
        return Ok(());
    }
    let rule_attr = LandlockPathBeneathAttr {
        allowed_access,
        parent_fd: path_owned.as_raw_fd(),
    };
    let add_ret = unsafe {
        nix::libc::syscall(
            SYS_LANDLOCK_ADD_RULE,
            ruleset_fd,
            LANDLOCK_RULE_PATH_BENEATH,
            &rule_attr as *const LandlockPathBeneathAttr,
            0u32,
        )
    };
    if add_ret != 0 {
        return Err(IsolationError::new(
            ENGINE_ISOLATION_SETUP_FAILED,
            format!(
                "landlock_add_rule failed for {}: {}",
                rule.path,
                std::io::Error::last_os_error()
            ),
        ));
    }
    Ok(())
}

/// Apply `PR_SET_NO_NEW_PRIVS` and Linux Landlock ABI 3+ filesystem
/// confinement to the current (single-threaded) process and return its
/// verified [`IsolationReceipt`].
pub fn apply_landlock(policy: &IsolationPolicy) -> Result<IsolationReceipt, IsolationError> {
    policy
        .verify_sealed()
        .map_err(|(code, detail)| IsolationError::new(code, detail))?;

    if unsafe { nix::libc::prctl(nix::libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(IsolationError::new(
            ENGINE_ISOLATION_NO_NEW_PRIVS_UNAVAILABLE,
            format!(
                "prctl(PR_SET_NO_NEW_PRIVS) failed: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }

    let abi = probe_landlock_abi()?;
    let attr = LandlockRulesetAttr {
        handled_access_fs: LANDLOCK_HANDLED_ACCESS_FS_ABI3,
    };
    let ruleset_fd = unsafe {
        nix::libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            &attr as *const LandlockRulesetAttr,
            std::mem::size_of::<LandlockRulesetAttr>(),
            0u32,
        )
    };
    if ruleset_fd < 0 {
        return Err(IsolationError::new(
            ENGINE_ISOLATION_LANDLOCK_UNAVAILABLE,
            format!(
                "landlock_create_ruleset failed: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    let ruleset = unsafe { OwnedFd::from_raw_fd(ruleset_fd as RawFd) };

    for rule in &policy.rules {
        add_path_rule(ruleset.as_raw_fd(), rule)?;
    }

    // ADR 0051 §3: grant this process's own `/proc/<engine_pid>` read-only
    // inside the shim (NEVER canonicalized in the parent role, which would
    // expose `/proc/<role_pid>` and vary `policy_digest` by role PID). Because
    // the shim calls `execv` in place, `getpid()` is the engine leader's PID.
    // Note: forked worker descendants have distinct PIDs and remain unable to
    // read their own `/proc/self` while all of `/proc` is excluded (residual
    // Landlock limit documented in ADR 0051 §3).
    let self_proc = IsolationPathRule {
        path: format!("/proc/{}", unsafe { nix::libc::getpid() }),
        access: IsolationRuleAccess::ReadOnly,
    };
    if Path::new(&self_proc.path).exists() {
        add_path_rule(ruleset.as_raw_fd(), &self_proc)?;
    }

    let restrict_ret =
        unsafe { nix::libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset.as_raw_fd(), 0u32) };
    if restrict_ret != 0 {
        return Err(IsolationError::new(
            ENGINE_ISOLATION_SETUP_FAILED,
            format!(
                "landlock_restrict_self failed: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    drop(ruleset);

    let receipt = IsolationReceipt {
        mode: EngineIsolationMode::Files,
        landlock_abi: Some(abi),
        handled_access_fs: Some(LANDLOCK_HANDLED_ACCESS_FS_ABI3),
        policy_digest: Some(policy.policy_digest.clone()),
    };
    receipt
        .validate()
        .map_err(|code| IsolationError::new(code, "generated receipt failed validation"))?;
    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_policy_memfd_has_immutable_seals() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().to_string_lossy().into_owned();
        let mut policy = IsolationPolicy {
            version: 1,
            target_program: "/bin/true".into(),
            workdir: p.clone(),
            private_home: p.clone(),
            private_config: p.clone(),
            private_tmp: p.clone(),
            shared_cache_env: Default::default(),
            keep_fds: vec![],
            rules: vec![IsolationPathRule {
                path: p,
                access: IsolationRuleAccess::ReadWrite,
            }],
            policy_digest: String::new(),
        };
        policy.finalize_and_validate().unwrap();
        let fd = create_sealed_policy_fd(&policy).unwrap();
        let seals = unsafe { nix::libc::fcntl(fd.as_raw_fd(), nix::libc::F_GET_SEALS) };
        assert!(seals >= 0);
        let expected = nix::libc::F_SEAL_WRITE
            | nix::libc::F_SEAL_SHRINK
            | nix::libc::F_SEAL_GROW
            | nix::libc::F_SEAL_SEAL;
        assert_eq!(seals & expected, expected);
    }
}
