//! ADR 0051 §§3, 4, 6: Build a qualified, fail-closed [`IsolationPolicy`]
//! manifest for one launch under `engine_isolation: files`.
//!
//! The allowlist is built strictly from resolved launch paths:
//! - Engine installation / executable (native engines never receive an unrelated
//!   Python environment; Python engines receive their venv + interpreter/stdlib).
//! - Read-only checked Keystone runtime entries (never role state or credentials).
//! - This deployment's pinned model source (and draft model if configured),
//!   read-only; never the parent model store or sibling models.
//! - Selected `/dev/nvidia<idx>` + control/UVM device nodes (never all of `/dev`).
//! - Narrow `/proc` and `/sys` read-only views (never all of `/proc` or `/sys`).
//! - Private 0700 per-launch `HOME`, `XDG_CONFIG_HOME`, `TMPDIR`, own log file,
//!   and the resolved shared kernel/compiler cache roots (ADR 0051 §4).
//! - Custom engine typed `isolation_paths` (validated against role-state escape).

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use keystone_config::custom::IsolationPathAccess;
use keystone_config::effective::EffectiveDeployment;
use keystone_config::engine_policy::Engine;
use keystone_config::lmcache::LmcacheMode;
use keystone_config::tensorfold_native::TensorfoldLine;
use keystone_domain::engine_isolation::{
    IsolationPathRule, IsolationPolicy, IsolationRuleAccess, ENGINE_ISOLATION_GPU_UNAVAILABLE,
    ENGINE_ISOLATION_POLICY_INVALID, ENGINE_ISOLATION_SIDECAR_UNSUPPORTED,
    ENGINE_ISOLATION_SOURCE_INCOMPLETE,
};

/// Inputs needed to build a qualified `engine_isolation: files` manifest for
/// one launch or `restart_only` wake.
pub struct IsolationManifestInputs<'a> {
    pub effective: &'a EffectiveDeployment,
    /// Resolved executable path that will be `execv`'d by the shim.
    pub target_program: &'a Path,
    /// Read-only Keystone runtime script tree (if any).
    pub runtime_dir: Option<&'a Path>,
    /// Private per-launch root directory where `home/`, `config/`, `tmp/` are
    /// created with mode `0700`.
    pub private_root: &'a Path,
    /// Role state directory (must NEVER be granted by any rule, including
    /// custom engine `isolation_paths`).
    pub forbidden_role_roots: &'a [PathBuf],
    /// File-backed log path owned by this launch (if any).
    pub log_path: Option<&'a Path>,
    /// Resolved shared kernel/compiler cache roots (ADR 0051 §4).
    pub cache_roots: &'a [PathBuf],
    /// Whether selected `/dev/nvidia<idx>` and `/dev/nvidiactl` MUST exist on
    /// this host (`true` for real GPU hosts; `false` for CPU/fake harnesses).
    pub require_gpu_devices: bool,
    /// Whether an LMCache helper/sidecar would be started for this launch
    /// (refused with `engine_isolation_sidecar_unsupported`).
    pub lmcache_active: bool,
    /// When `true`, validate all paths and build the policy without creating
    /// directories on disk (used by side-effect-free admission checks).
    pub dry_run: bool,
}

/// ADR 0051 §4: resolve the shared kernel and compiler cache roots the engine
/// uses today (never the whole `$HOME`), returning only paths that are safe to
/// allowlist.
pub fn default_kernel_cache_roots(engine: Engine, line: TensorfoldLine) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let xdg_cache = std::env::var_os("XDG_CACHE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".cache"))
        });

    let push_env = |roots: &mut Vec<PathBuf>, var: &str| {
        if let Some(val) = std::env::var_os(var).filter(|v| !v.is_empty()) {
            let p = PathBuf::from(val);
            if p.is_absolute() && !roots.contains(&p) {
                roots.push(p);
            }
        }
    };
    let push_cache = |roots: &mut Vec<PathBuf>, sub: &str| {
        if let Some(base) = &xdg_cache {
            let p = base.join(sub);
            if p.is_absolute() && !roots.contains(&p) {
                roots.push(p);
            }
        }
    };

    match (engine, line) {
        (Engine::Vllm, _) => {
            push_env(&mut roots, "VLLM_CACHE_ROOT");
            push_env(&mut roots, "TORCH_EXTENSIONS_DIR");
            push_env(&mut roots, "TRITON_CACHE_DIR");
            push_env(&mut roots, "FLASHINFER_WORKSPACE_DIR");
            push_env(&mut roots, "CUDA_CACHE_PATH");
            for sub in ["vllm", "torch", "triton", "flashinfer", "nv"] {
                push_cache(&mut roots, sub);
            }
        }
        (Engine::Sglang, _) => {
            push_env(&mut roots, "SGLANG_CACHE_DIR");
            push_env(&mut roots, "TORCH_EXTENSIONS_DIR");
            push_env(&mut roots, "TRITON_CACHE_DIR");
            push_env(&mut roots, "FLASHINFER_WORKSPACE_DIR");
            push_env(&mut roots, "CUDA_CACHE_PATH");
            for sub in ["sglang", "torch", "triton", "flashinfer", "nv"] {
                push_cache(&mut roots, sub);
            }
        }
        (Engine::Tensorfold, TensorfoldLine::Python) => {
            push_env(&mut roots, "TORCH_EXTENSIONS_DIR");
            push_env(&mut roots, "TRITON_CACHE_DIR");
            push_env(&mut roots, "CUDA_CACHE_PATH");
            for sub in ["torch", "triton", "nv"] {
                push_cache(&mut roots, sub);
            }
        }
        (Engine::Tensorfold, TensorfoldLine::Native) | (Engine::Llamacpp, _) => {
            push_env(&mut roots, "CUDA_CACHE_PATH");
            push_cache(&mut roots, "nv");
        }
        (Engine::Custom, _) => {
            push_env(&mut roots, "TORCH_EXTENSIONS_DIR");
            push_env(&mut roots, "TRITON_CACHE_DIR");
            push_env(&mut roots, "CUDA_CACHE_PATH");
            for sub in ["torch", "triton", "nv"] {
                push_cache(&mut roots, sub);
            }
        }
    }
    roots
}

fn push_existing(rules: &mut Vec<IsolationPathRule>, path: &Path, access: IsolationRuleAccess) {
    if path.exists() {
        let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if let Some(s) = canonical.to_str() {
            rules.push(IsolationPathRule {
                path: s.to_owned(),
                access,
            });
        }
        // Also allow the symlink target's original path when it differs from
        // canonical (e.g. `/lib64` -> `/usr/lib64` or venv `bin/python`).
        if canonical != path {
            if let Some(s) = path.to_str() {
                rules.push(IsolationPathRule {
                    path: s.to_owned(),
                    access,
                });
            }
        }
    }
}

fn create_private_dir(path: &Path) -> Result<PathBuf, (&'static str, String)> {
    std::fs::create_dir_all(path).map_err(|e| {
        (
            ENGINE_ISOLATION_POLICY_INVALID,
            format!(
                "cannot create private isolation directory {}: {e}",
                path.display()
            ),
        )
    })?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).map_err(|e| {
        (
            ENGINE_ISOLATION_POLICY_INVALID,
            format!("cannot set 0700 mode on {}: {e}", path.display()),
        )
    })?;
    std::fs::canonicalize(path).map_err(|e| {
        (
            ENGINE_ISOLATION_POLICY_INVALID,
            format!("cannot canonicalize {}: {e}", path.display()),
        )
    })
}

fn overlaps_forbidden(candidate: &Path, forbidden: &[PathBuf]) -> bool {
    let cand = std::fs::canonicalize(candidate).unwrap_or_else(|_| candidate.to_path_buf());
    for root in forbidden {
        let forb = std::fs::canonicalize(root).unwrap_or_else(|_| root.clone());
        if cand.starts_with(&forb) || forb.starts_with(&cand) {
            return true;
        }
    }
    false
}

/// Build and validate a sealed-ready [`IsolationPolicy`] for one launch under
/// `engine_isolation: files` (ADR 0051 §§3, 4, 6).
pub fn build_isolation_policy(
    inputs: &IsolationManifestInputs<'_>,
) -> Result<IsolationPolicy, (&'static str, String)> {
    let eff = inputs.effective;

    // ADR 0051 §§2, 3, 5: LMCache sidecar requires shared `/dev/shm/cuda.shm.*`
    // and cannot run confined under `files` without widening `/dev/shm`.
    if eff.lmcache == LmcacheMode::Required || inputs.lmcache_active {
        return Err((
            ENGINE_ISOLATION_SIDECAR_UNSUPPORTED,
            "the LMCache helper cannot run through the isolation shim; disable lmcache (`lmcache: off`) or use `engine_isolation: off`".into(),
        ));
    }

    // 1. Private per-launch HOME / XDG_CONFIG_HOME / TMPDIR (mode 0700).
    let (private_home, private_config, private_tmp) = if inputs.dry_run {
        (
            inputs.private_root.join("home"),
            inputs.private_root.join("config"),
            inputs.private_root.join("tmp"),
        )
    } else {
        (
            create_private_dir(&inputs.private_root.join("home"))?,
            create_private_dir(&inputs.private_root.join("config"))?,
            create_private_dir(&inputs.private_root.join("tmp"))?,
        )
    };

    let mut rules = Vec::new();
    for rw in [&private_home, &private_config, &private_tmp] {
        rules.push(IsolationPathRule {
            path: rw.to_string_lossy().into_owned(),
            access: IsolationRuleAccess::ReadWrite,
        });
    }

    // 2. Engine executable and installation root.
    if !inputs.target_program.exists() {
        return Err((
            ENGINE_ISOLATION_POLICY_INVALID,
            format!(
                "engine executable does not exist: {}",
                inputs.target_program.display()
            ),
        ));
    }
    let canonical_target = std::fs::canonicalize(inputs.target_program)
        .unwrap_or_else(|_| inputs.target_program.to_path_buf());
    push_existing(
        &mut rules,
        inputs.target_program,
        IsolationRuleAccess::ReadExecute,
    );
    let is_python_engine = matches!(
        (eff.profile.engine, eff.profile.line),
        (Engine::Vllm | Engine::Sglang, _) | (Engine::Tensorfold, TensorfoldLine::Python)
    );
    // Grant the engine's installation tree (venv root for Python engines, or
    // binary prefix dir for native engines — never an unrelated Python tree for
    // native engines per ADR 0051 §3).
    if let Some(bin_dir) = inputs.target_program.parent() {
        let install_root = if bin_dir.file_name().and_then(|n| n.to_str()) == Some("bin") {
            bin_dir.parent().unwrap_or(bin_dir)
        } else {
            bin_dir
        };
        if !matches!(
            install_root.to_str(),
            Some("/" | "/usr" | "/usr/local" | "/home" | "/root")
        ) && !overlaps_forbidden(install_root, inputs.forbidden_role_roots)
        {
            push_existing(&mut rules, install_root, IsolationRuleAccess::ReadExecute);
        }
    }
    if is_python_engine {
        // Follow real Python interpreter prefix (e.g. /usr/lib/python3.12 or pyenv/uv python).
        if let Some(py_bin) = canonical_target.parent() {
            let py_root = if py_bin.file_name().and_then(|n| n.to_str()) == Some("bin") {
                py_bin.parent().unwrap_or(py_bin)
            } else {
                py_bin
            };
            if !matches!(
                py_root.to_str(),
                Some("/" | "/usr" | "/usr/local" | "/home" | "/root")
            ) && !overlaps_forbidden(py_root, inputs.forbidden_role_roots)
            {
                push_existing(&mut rules, py_root, IsolationRuleAccess::ReadExecute);
            }
        }
    }

    // 3. Read-only Keystone runtime tree (never role state).
    if let Some(rt) = inputs.runtime_dir {
        if rt.exists() && !overlaps_forbidden(rt, inputs.forbidden_role_roots) {
            push_existing(&mut rules, rt, IsolationRuleAccess::ReadExecute);
        }
    }

    // 4. This deployment's pinned model source (and draft model if declared), read-only.
    let Some(model_raw) = eff.model.resolved_path.as_deref() else {
        return Err((
            ENGINE_ISOLATION_SOURCE_INCOMPLETE,
            "pinned model source has no resolved local path".into(),
        ));
    };
    let model_path = Path::new(model_raw);
    if !model_path.exists() {
        return Err((
            ENGINE_ISOLATION_SOURCE_INCOMPLETE,
            format!("pinned model source is missing: {}", model_path.display()),
        ));
    }
    if overlaps_forbidden(model_path, inputs.forbidden_role_roots) {
        return Err((
            ENGINE_ISOLATION_POLICY_INVALID,
            "model path overlaps forbidden role state directory".into(),
        ));
    }
    push_existing(&mut rules, model_path, IsolationRuleAccess::ReadOnly);
    if let Some(draft) = &eff.model.draft {
        let Some(draft_raw) = draft.resolved_path.as_deref() else {
            return Err((
                ENGINE_ISOLATION_SOURCE_INCOMPLETE,
                "pinned draft model source has no resolved local path".into(),
            ));
        };
        let draft_path = Path::new(draft_raw);
        if !draft_path.exists() {
            return Err((
                ENGINE_ISOLATION_SOURCE_INCOMPLETE,
                format!(
                    "pinned draft model source is missing: {}",
                    draft_path.display()
                ),
            ));
        }
        push_existing(&mut rules, draft_path, IsolationRuleAccess::ReadOnly);
    }

    // 5. Dynamic loader, system libraries, CUDA/NVIDIA libraries, and TLS certs.
    for dir in [
        "/bin",
        "/usr/bin",
        "/lib",
        "/lib64",
        "/usr/lib",
        "/usr/lib64",
        "/usr/share",
        "/usr/local/cuda",
        "/usr/local/lib",
    ] {
        push_existing(&mut rules, Path::new(dir), IsolationRuleAccess::ReadExecute);
    }
    if let Some(cuda) = eff.profile.cuda_home.as_deref() {
        let cuda_path = Path::new(cuda);
        if cuda_path.exists() && !overlaps_forbidden(cuda_path, inputs.forbidden_role_roots) {
            push_existing(&mut rules, cuda_path, IsolationRuleAccess::ReadExecute);
        }
    }
    for ro in [
        "/etc/ld.so.cache",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d",
        "/etc/ssl/certs",
        "/etc/ca-certificates",
        "/etc/resolv.conf",
        "/etc/hosts",
        "/etc/nsswitch.conf",
        "/etc/localtime",
    ] {
        push_existing(&mut rules, Path::new(ro), IsolationRuleAccess::ReadOnly);
    }

    // 6. Narrow system views (read-only; never all of /proc or /sys).
    for ro in [
        "/proc/driver/nvidia",
        "/proc/cpuinfo",
        "/proc/meminfo",
        "/proc/stat",
        "/proc/self",
        "/sys/devices/system/cpu",
        "/sys/devices/system/node",
        "/sys/bus/pci/devices",
        "/sys/class/drm",
    ] {
        push_existing(&mut rules, Path::new(ro), IsolationRuleAccess::ReadOnly);
    }

    // 7. Standard safe pseudo-devices + selected GPU devices ONLY (ADR 0051 §3).
    for dev in ["/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"] {
        push_existing(&mut rules, Path::new(dev), IsolationRuleAccess::Device);
    }
    let mut gpu_indices = Vec::new();
    for claim in &eff.selected_devices {
        if let Some(num) = claim
            .id
            .strip_prefix("gpu")
            .and_then(|s| s.parse::<u32>().ok())
        {
            gpu_indices.push(num);
        }
    }
    if !gpu_indices.is_empty() {
        for idx in &gpu_indices {
            let node = PathBuf::from(format!("/dev/nvidia{idx}"));
            if node.exists() {
                push_existing(&mut rules, &node, IsolationRuleAccess::Device);
            } else if inputs.require_gpu_devices {
                return Err((
                    ENGINE_ISOLATION_GPU_UNAVAILABLE,
                    format!("selected GPU device node {} is unavailable", node.display()),
                ));
            }
        }
        let ctl = Path::new("/dev/nvidiactl");
        if ctl.exists() {
            push_existing(&mut rules, ctl, IsolationRuleAccess::Device);
        } else if inputs.require_gpu_devices {
            return Err((
                ENGINE_ISOLATION_GPU_UNAVAILABLE,
                "NVIDIA control device /dev/nvidiactl is unavailable".into(),
            ));
        }
        for optional_dev in [
            "/dev/nvidia-uvm",
            "/dev/nvidia-uvm-tools",
            "/dev/nvidia-modeset",
        ] {
            push_existing(
                &mut rules,
                Path::new(optional_dev),
                IsolationRuleAccess::Device,
            );
        }
        let caps_dir = Path::new("/dev/nvidia-caps");
        if caps_dir.exists() {
            push_existing(&mut rules, caps_dir, IsolationRuleAccess::ReadOnly);
        }
    }

    // 8. Custom engine extra paths (ADR 0051 §§3, 6).
    if let Some(custom) = &eff.profile.custom {
        if let Some(env_root) = &custom.manifest.environment {
            let env_path = Path::new(env_root);
            if !env_path.exists() {
                return Err((
                    ENGINE_ISOLATION_POLICY_INVALID,
                    format!("custom engine environment missing: {env_root}"),
                ));
            }
            if overlaps_forbidden(env_path, inputs.forbidden_role_roots) {
                return Err((
                    ENGINE_ISOLATION_POLICY_INVALID,
                    format!("custom engine environment overlaps forbidden role state: {env_root}"),
                ));
            }
            push_existing(&mut rules, env_path, IsolationRuleAccess::ReadExecute);
        }
        for entry in &custom.manifest.isolation_paths {
            let p = Path::new(&entry.path);
            if !p.exists() {
                return Err((
                    ENGINE_ISOLATION_POLICY_INVALID,
                    format!(
                        "custom engine declared isolation path missing: {}",
                        entry.path
                    ),
                ));
            }
            if overlaps_forbidden(p, inputs.forbidden_role_roots) {
                return Err((
                    ENGINE_ISOLATION_POLICY_INVALID,
                    format!(
                        "custom engine declared isolation path overlaps forbidden role state: {}",
                        entry.path
                    ),
                ));
            }
            let access = match entry.access {
                IsolationPathAccess::Read => IsolationRuleAccess::ReadOnly,
                IsolationPathAccess::Execute => IsolationRuleAccess::ReadExecute,
                IsolationPathAccess::ReadWrite => IsolationRuleAccess::ReadWrite,
            };
            push_existing(&mut rules, p, access);
        }
    }

    // 9. Deployment's own file-backed log path (if any).
    if let Some(log) = inputs.log_path {
        if log.exists() && !overlaps_forbidden(log, inputs.forbidden_role_roots) {
            push_existing(&mut rules, log, IsolationRuleAccess::ReadWrite);
        }
    }

    // 10. Resolved shared kernel and compiler caches (ADR 0051 §4).
    for cache in inputs.cache_roots {
        if overlaps_forbidden(cache, inputs.forbidden_role_roots) {
            return Err((
                ENGINE_ISOLATION_POLICY_INVALID,
                format!(
                    "kernel cache root overlaps forbidden role state: {}",
                    cache.display()
                ),
            ));
        }
        if !cache.exists() {
            if inputs.dry_run {
                continue;
            }
            std::fs::create_dir_all(cache).map_err(|e| {
                (
                    ENGINE_ISOLATION_POLICY_INVALID,
                    format!("cannot create kernel cache root {}: {e}", cache.display()),
                )
            })?;
        }
        push_existing(&mut rules, cache, IsolationRuleAccess::ReadWrite);
    }

    let mut policy = IsolationPolicy {
        version: 1,
        target_program: inputs.target_program.to_string_lossy().into_owned(),
        workdir: private_home.to_string_lossy().into_owned(),
        private_home: private_home.to_string_lossy().into_owned(),
        private_config: private_config.to_string_lossy().into_owned(),
        private_tmp: private_tmp.to_string_lossy().into_owned(),
        keep_fds: Vec::new(),
        rules,
        policy_digest: String::new(),
    };
    policy.finalize_and_validate()?;
    Ok(policy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_builder_grants_model_and_caches_and_refuses_lmcache_required() {
        let dir = tempfile::tempdir().unwrap();
        let model_dir = dir.path().join("model");
        let cache_dir = dir.path().join("cache");
        let priv_dir = dir.path().join("private");
        let state_dir = dir.path().join("role_state");
        for d in [&model_dir, &cache_dir, &priv_dir, &state_dir] {
            std::fs::create_dir_all(d).unwrap();
        }
        let mut fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../keystone-config/tests/fixtures/effective-vllm-golden.json"
        ))
        .unwrap();
        fixture["input"]["deployment"]["model"]["path"] =
            serde_json::json!(model_dir.to_string_lossy());
        fixture["input"]["deployment"]["engine_isolation"] = serde_json::json!("files");
        let eff = keystone_config::effective::resolve_effective(
            &fixture["input"]["deployment"],
            &fixture["input"]["host"],
        )
        .unwrap();
        let policy = build_isolation_policy(&IsolationManifestInputs {
            effective: &eff,
            target_program: Path::new("/bin/true"),
            runtime_dir: None,
            private_root: &priv_dir,
            forbidden_role_roots: std::slice::from_ref(&state_dir),
            log_path: None,
            cache_roots: std::slice::from_ref(&cache_dir),
            require_gpu_devices: false,
            lmcache_active: false,
            dry_run: false,
        })
        .unwrap();
        assert!(policy.policy_digest.starts_with("sha256:"));
        let model_canon = std::fs::canonicalize(&model_dir)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(policy
            .rules
            .iter()
            .any(|r| r.path == model_canon && r.access == IsolationRuleAccess::ReadOnly));
        assert!(!policy.rules.iter().any(|r| r.path.contains("role_state")));

        // `lmcache: required` under `files` is refused cleanly with sidecar_unsupported.
        let mut lmc = eff.clone();
        lmc.lmcache = LmcacheMode::Required;
        let err = build_isolation_policy(&IsolationManifestInputs {
            effective: &lmc,
            target_program: Path::new("/bin/true"),
            runtime_dir: None,
            private_root: &priv_dir,
            forbidden_role_roots: &[state_dir],
            log_path: None,
            cache_roots: &[cache_dir],
            require_gpu_devices: false,
            lmcache_active: false,
            dry_run: false,
        })
        .unwrap_err();
        assert_eq!(err.0, ENGINE_ISOLATION_SIDECAR_UNSUPPORTED);
    }
}
