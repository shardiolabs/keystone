//! ADR 0051 §§3, 4, 6: Build a qualified, fail-closed [`IsolationPolicy`]
//! manifest for one launch under `engine_isolation: files`.
//!
//! The allowlist is built strictly from resolved launch paths:
//! - Engine executable (via [`resolved_target_program`], matching adapter `argv[0]`,
//!   e.g. `<venv>/bin/python3` for vLLM) and installation prefix (including `#!`
//!   shebang and `pyvenv.cfg` interpreter prefixes for uv/pyenv/conda; native
//!   engines never receive an unrelated Python environment).
//! - Read-only checked Keystone runtime entries (never role state or credentials).
//! - This deployment's pinned model source (and draft model if configured),
//!   read-only, including exact canonical symlink targets for HuggingFace Hub
//!   `snapshots/<rev>/* -> ../../blobs/<sha>` layouts without granting sibling
//!   models' blobs.
//! - Selected `/dev/nvidia<minor>` resolved by `physical_gpu_uuid` from
//!   `/proc/driver/nvidia/gpus/*/information` (not by ordinal when identity is
//!   declared), plus `/dev/nvidiactl` and `/dev/nvidia-uvm`.
//! - Narrow `/proc` and `/sys` read-only views (never `/proc/<role_pid>` or all
//!   of `/proc` or `/sys`; the shim adds its own `/proc/<engine_pid>` after fork).
//! - Private 0700 per-launch `HOME`, `XDG_CONFIG_HOME`, `TMPDIR`, own log file,
//!   and explicit shared kernel/compiler cache roots bound via `shared_cache_env`
//!   so engines keep reusing shared caches despite private `HOME` (ADR 0051 §4).
//! - Custom engine typed `isolation_paths` (refused if overlapping role state).

use std::collections::{BTreeMap, BTreeSet};
use std::io::BufRead;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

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

const MAX_MODEL_WALK_ENTRIES: usize = 8192;
const MAX_MODEL_WALK_DEPTH: usize = 16;

/// Resolve the exact `argv[0]` program path that the adapter for `effective`
/// executes (ADR 0051 §2).
///
/// vLLM renders `argv[0]` via [`crate::vllm::args::interpreter_for`] (turning
/// `<venv>/bin/vllm` into `<venv>/bin/python3`), whereas SGLang, TensorFold,
/// llama.cpp and custom engines execute `effective.profile.executable` directly.
pub fn resolved_target_program(
    effective: &EffectiveDeployment,
) -> Result<PathBuf, (&'static str, String)> {
    let raw = &effective.profile.executable;
    if effective.profile.engine == Engine::Vllm {
        crate::vllm::args::interpreter_for(raw)
            .map(PathBuf::from)
            .map_err(|e| {
                (
                    ENGINE_ISOLATION_POLICY_INVALID,
                    format!("cannot resolve vLLM Python interpreter for `{raw}`: {e}"),
                )
            })
    } else {
        Ok(PathBuf::from(raw))
    }
}

/// Validate that a launch incarnation string is safe to join as a single
/// directory component under `<state>/isolation/<incarnation>`.
pub fn safe_incarnation_component(incarnation: &str) -> Result<&str, (&'static str, String)> {
    if incarnation.is_empty()
        || incarnation == "."
        || incarnation == ".."
        || incarnation.contains('/')
        || incarnation.contains('\\')
        || incarnation.contains('\0')
        || incarnation.contains("..")
    {
        return Err((
            ENGINE_ISOLATION_POLICY_INVALID,
            "invalid launch incarnation path component".into(),
        ));
    }
    Ok(incarnation)
}

/// Sensitive subdirectories and credential/state files under a Keystone role's
/// state directory that no isolation rule (including custom `isolation_paths`
/// or engine install roots) may ever overlap (ADR 0051 §§1, 3, 6).
pub fn role_state_forbidden_roots(state_dir: &Path) -> Vec<PathBuf> {
    let canon_state = canonicalize_or_nearest(state_dir);
    let mut forbidden = Vec::new();
    for sub in [
        "identity",
        "identities",
        "ingress-identity",
        "journal",
        "credentials",
        "secrets",
        "keys",
        "controller.lock",
        "srv.sqlite3",
        "srv.sqlite3-wal",
        "srv.sqlite3-shm",
        "srv.sqlite3-journal",
    ] {
        // Record unconditionally against the canonicalized state dir so
        // non-existent targets under a symlinked state dir stay forbidden.
        forbidden.push(canon_state.join(sub));
    }
    if let Ok(entries) = std::fs::read_dir(&canon_state) {
        for entry in entries.flatten() {
            let path = entry.path();
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                let sensitive = name.ends_with(".sqlite3")
                    || name.ends_with(".sqlite3-wal")
                    || name.ends_with(".sqlite3-shm")
                    || name.ends_with(".sqlite3-journal")
                    || name.ends_with(".db")
                    || name.ends_with(".lock")
                    || name.ends_with(".key")
                    || name.ends_with(".pem")
                    || name.contains("credential")
                    || name.contains("secret");
                if sensitive && !forbidden.contains(&path) {
                    forbidden.push(path);
                }
            }
        }
    }
    forbidden
}

/// Inputs needed to build a qualified `engine_isolation: files` manifest for
/// one launch or `restart_only` wake.
pub struct IsolationManifestInputs<'a> {
    pub effective: &'a EffectiveDeployment,
    /// Resolved executable path that will be `execv`'d by the shim
    /// (from [`resolved_target_program`]).
    pub target_program: &'a Path,
    /// Read-only Keystone runtime script tree (if any).
    pub runtime_dir: Option<&'a Path>,
    /// Private per-launch root directory where `home/`, `config/`, `tmp/` are
    /// created with mode `0700` (must sit under the role's private state tree,
    /// never `/tmp`).
    pub private_root: &'a Path,
    /// Sensitive role state/credential roots (must NEVER be overlapped by any
    /// rule, including custom engine `isolation_paths`, install roots, or logs).
    pub forbidden_role_roots: &'a [PathBuf],
    /// File-backed log path owned by this launch (if any).
    pub log_path: Option<&'a Path>,
    /// Extra resolved shared kernel/compiler cache roots (e.g. `engine_cache`,
    /// `rendezvous`) in addition to the engine's default shared cache plan.
    pub cache_roots: &'a [PathBuf],
    /// Explicit shared cache environment variables (`VLLM_CACHE_ROOT`,
    /// `TRITON_CACHE_DIR`, `TORCH_EXTENSIONS_DIR`, etc.) to bind inside the
    /// shim so engines reuse shared host caches despite private `HOME`.
    pub shared_cache_env: &'a BTreeMap<String, String>,
    /// Whether selected GPU device nodes and `/dev/nvidiactl` MUST exist on
    /// this host (`true` for real GPU hosts; `false` for CPU/fake harnesses).
    pub require_gpu_devices: bool,
    /// Whether an LMCache helper/sidecar would be started for this launch
    /// (refused with `engine_isolation_sidecar_unsupported`).
    pub lmcache_active: bool,
    /// When `true`, validate all paths and build the policy without creating
    /// directories on disk (used by side-effect-free admission checks).
    pub dry_run: bool,
}

/// Resolved shared kernel/compiler cache roots and corresponding environment
/// bindings for ADR 0051 §4 (owner decision 2: kernel cache stays shared even
/// when the shim sets a private per-launch `HOME`).
#[derive(Debug, Clone, Default)]
pub struct SharedCachePlan {
    pub roots: Vec<PathBuf>,
    pub env: BTreeMap<String, String>,
}

/// ADR 0051 §4: resolve the shared kernel and compiler cache directories and
/// matching environment bindings for `effective` (never granting all of `$HOME`).
///
/// Precedence per cache variable:
/// 1. Explicit override in `effective.engine_env.vars` (refused if relative or
///    pointing at a broad/home root rather than silently dropped);
/// 2. Role's current process environment variable (if set and clean absolute);
/// 3. Standard shared cache directory under `$XDG_CACHE_HOME` / `$HOME/.cache`
///    (and `$HOME/.triton` for Triton).
pub fn default_kernel_cache_plan(
    effective: &EffectiveDeployment,
) -> Result<SharedCachePlan, (&'static str, String)> {
    let mut plan = SharedCachePlan::default();
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let xdg_cache = std::env::var_os("XDG_CACHE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| home.as_ref().map(|h| h.join(".cache")));

    let has_parent_dir = |p: &Path| p.components().any(|c| matches!(c, Component::ParentDir));
    let resolve_var = |var: &str,
                       default_path: Option<PathBuf>|
     -> Result<Option<PathBuf>, (&'static str, String)> {
        if let Some((val, _)) = effective.engine_env.vars.get(var) {
            let p = PathBuf::from(val);
            if !p.is_absolute() || has_parent_dir(&p) || is_broad_or_home_root(&p, home.as_deref())
            {
                return Err((
                    ENGINE_ISOLATION_POLICY_INVALID,
                    format!(
                        "engine_env cache override `{var}` points at a relative, escaping, or broad root path"
                    ),
                ));
            }
            return Ok(Some(p));
        }
        if let Some(val) = std::env::var_os(var).filter(|v| !v.is_empty()) {
            let p = PathBuf::from(val);
            if p.is_absolute() && !has_parent_dir(&p) && !is_broad_or_home_root(&p, home.as_deref())
            {
                return Ok(Some(p));
            }
        }
        Ok(default_path.filter(|p| {
            p.is_absolute() && !has_parent_dir(p) && !is_broad_or_home_root(p, home.as_deref())
        }))
    };

    let mut bind =
        |var: &str, default_path: Option<PathBuf>| -> Result<(), (&'static str, String)> {
            if let Some(p) = resolve_var(var, default_path)? {
                if !plan.roots.contains(&p) {
                    plan.roots.push(p.clone());
                }
                plan.env
                    .insert(var.to_owned(), p.to_string_lossy().into_owned());
            }
            Ok(())
        };

    let cache_sub = |sub: &str| xdg_cache.as_ref().map(|c| c.join(sub));
    let triton_default = home.as_ref().map(|h| h.join(".triton"));
    let torch_ext_default = cache_sub("torch_extensions");
    let nv_default = cache_sub("nv");

    match (effective.profile.engine, effective.profile.line) {
        (Engine::Vllm, _) => {
            bind("VLLM_CACHE_ROOT", cache_sub("vllm"))?;
            bind("TORCH_EXTENSIONS_DIR", torch_ext_default)?;
            bind("TRITON_CACHE_DIR", triton_default)?;
            bind("FLASHINFER_WORKSPACE_DIR", cache_sub("flashinfer"))?;
            bind("CUDA_CACHE_PATH", nv_default)?;
        }
        (Engine::Sglang, _) => {
            bind("SGLANG_CACHE_DIR", cache_sub("sglang"))?;
            bind("TORCH_EXTENSIONS_DIR", torch_ext_default)?;
            bind("TRITON_CACHE_DIR", triton_default)?;
            bind("FLASHINFER_WORKSPACE_DIR", cache_sub("flashinfer"))?;
            bind("CUDA_CACHE_PATH", nv_default)?;
        }
        (Engine::Tensorfold, TensorfoldLine::Python) => {
            bind("TORCH_EXTENSIONS_DIR", torch_ext_default)?;
            bind("TRITON_CACHE_DIR", triton_default)?;
            bind("CUDA_CACHE_PATH", nv_default)?;
        }
        (Engine::Tensorfold, TensorfoldLine::Native)
        | (Engine::Llamacpp, _)
        | (Engine::Magnitude, _) => {
            bind("CUDA_CACHE_PATH", nv_default)?;
        }
        (Engine::Custom, _) => {
            bind("TORCH_EXTENSIONS_DIR", torch_ext_default)?;
            bind("TRITON_CACHE_DIR", triton_default)?;
            bind("CUDA_CACHE_PATH", nv_default)?;
        }
    }

    Ok(plan)
}

fn is_broad_or_home_root(path: &Path, home: Option<&Path>) -> bool {
    let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if let Some(s) = canon.to_str() {
        if matches!(
            s,
            "/" | "/usr"
                | "/usr/local"
                | "/home"
                | "/root"
                | "/dev"
                | "/dev/shm"
                | "/proc"
                | "/sys"
                | "/etc"
                | "/var"
                | "/tmp"
        ) {
            return true;
        }
    }
    // Reject `/home/<user>` directly so an executable in `~/bin/foo` never
    // grants the entire user home directory.
    let comps: Vec<Component<'_>> = canon.components().collect();
    if comps.len() == 3
        && comps[0] == Component::RootDir
        && matches!(comps[1], Component::Normal(c) if c == "home")
    {
        return true;
    }
    if let Some(h) = home {
        let h_canon = std::fs::canonicalize(h).unwrap_or_else(|_| h.to_path_buf());
        if canon == h_canon {
            return true;
        }
    }
    false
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
        // Also allow the symlink's own path when it differs from canonical
        // (e.g. `/lib64` -> `/usr/lib64` or venv `bin/python3`).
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

/// Canonicalize `path`, or if `path` does not exist yet, canonicalize its
/// nearest existing ancestor and append the remaining components so symlinks
/// above non-existent targets cannot bypass overlap checks.
fn canonicalize_or_nearest(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    let mut cur = path;
    let mut tail = Vec::new();
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        }
        if let Ok(mut canon) = std::fs::canonicalize(parent) {
            for comp in tail.into_iter().rev() {
                canon.push(comp);
            }
            return canon;
        }
        cur = parent;
    }
    path.to_path_buf()
}

fn overlaps_forbidden(candidate: &Path, forbidden: &[PathBuf]) -> bool {
    let cand = canonicalize_or_nearest(candidate);
    for root in forbidden {
        let forb = canonicalize_or_nearest(root);
        if cand.starts_with(&forb) || forb.starts_with(&cand) {
            return true;
        }
    }
    false
}

/// Extract `#!<interpreter>` from a console script if present.
fn read_shebang_interpreter(path: &Path) -> Option<PathBuf> {
    let file = std::fs::File::open(path).ok()?;
    let mut reader = std::io::BufReader::new(file);
    let mut line = String::new();
    let n = reader.read_line(&mut line).ok()?;
    if n < 3 || !line.starts_with("#!") {
        return None;
    }
    let rest = line[2..].trim();
    let mut parts = rest.split_whitespace();
    let first = parts.next()?;
    let interp = if first == "/usr/bin/env" || first == "/bin/env" {
        let next = parts.find(|tok| !tok.starts_with('-'))?;
        let p = Path::new(next);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            return None;
        }
    } else {
        PathBuf::from(first)
    };
    interp.is_absolute().then_some(interp)
}

/// Read `home = <dir>` from a Python virtual environment's `pyvenv.cfg`.
fn read_pyvenv_home(venv_root: &Path) -> Option<PathBuf> {
    let cfg = venv_root.join("pyvenv.cfg");
    let text = std::fs::read_to_string(cfg).ok()?;
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case("home") {
            let p = PathBuf::from(v.trim());
            if p.is_absolute() {
                return Some(p);
            }
        }
    }
    None
}

fn prefix_of_bin(path: &Path) -> Option<&Path> {
    let parent = path.parent()?;
    if parent.file_name().and_then(|n| n.to_str()) == Some("bin") {
        Some(parent.parent().unwrap_or(parent))
    } else {
        Some(parent)
    }
}

fn grant_executable_prefix(
    rules: &mut Vec<IsolationPathRule>,
    prefix: &Path,
    home: Option<&Path>,
    forbidden: &[PathBuf],
    label: &str,
) -> Result<(), (&'static str, String)> {
    if is_broad_or_home_root(prefix, home) {
        return Ok(());
    }
    if overlaps_forbidden(prefix, forbidden) {
        return Err((
            ENGINE_ISOLATION_POLICY_INVALID,
            format!(
                "{label} overlaps forbidden role state: {}",
                prefix.display()
            ),
        ));
    }
    push_existing(rules, prefix, IsolationRuleAccess::ReadExecute);
    Ok(())
}

/// Grant a pinned model or draft directory/file read-only, including exact
/// canonical targets of any symlinks inside it (for HuggingFace Hub
/// `snapshots/<rev>/* -> ../../blobs/<sha>` layouts without exposing sibling
/// models' blobs).
fn grant_model_tree_readonly(
    rules: &mut Vec<IsolationPathRule>,
    root: &Path,
    home: Option<&Path>,
    forbidden: &[PathBuf],
    label: &str,
) -> Result<(), (&'static str, String)> {
    if !root.exists() {
        return Err((
            ENGINE_ISOLATION_SOURCE_INCOMPLETE,
            format!("{label} is missing: {}", root.display()),
        ));
    }
    if overlaps_forbidden(root, forbidden) {
        return Err((
            ENGINE_ISOLATION_POLICY_INVALID,
            format!("{label} overlaps forbidden role state"),
        ));
    }
    if is_broad_or_home_root(root, home) {
        return Err((
            ENGINE_ISOLATION_POLICY_INVALID,
            format!("{label} points at a broad root path"),
        ));
    }
    push_existing(rules, root, IsolationRuleAccess::ReadOnly);

    if !root.is_dir() {
        return Ok(());
    }
    let canon_root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    let mut visited = 0usize;
    let mut extra_targets = BTreeSet::new();
    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_MODEL_WALK_DEPTH {
            return Err((
                ENGINE_ISOLATION_SOURCE_INCOMPLETE,
                format!("{label} directory depth exceeds {MAX_MODEL_WALK_DEPTH} levels"),
            ));
        }
        let entries = std::fs::read_dir(&dir).map_err(|e| {
            (
                ENGINE_ISOLATION_SOURCE_INCOMPLETE,
                format!("{label} directory unreadable ({}): {e}", dir.display()),
            )
        })?;
        for entry in entries {
            let entry = entry.map_err(|e| {
                (
                    ENGINE_ISOLATION_SOURCE_INCOMPLETE,
                    format!("{label} entry unreadable: {e}"),
                )
            })?;
            visited += 1;
            if visited > MAX_MODEL_WALK_ENTRIES {
                return Err((
                    ENGINE_ISOLATION_SOURCE_INCOMPLETE,
                    format!("{label} exceeds {MAX_MODEL_WALK_ENTRIES} entries"),
                ));
            }
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path).map_err(|e| {
                (
                    ENGINE_ISOLATION_SOURCE_INCOMPLETE,
                    format!("{label} metadata unreadable: {e}"),
                )
            })?;
            if meta.file_type().is_symlink() {
                let Ok(target) = std::fs::canonicalize(&path) else {
                    return Err((
                        ENGINE_ISOLATION_SOURCE_INCOMPLETE,
                        format!(
                            "{label} contains dangling symlink: {}",
                            path.file_name().and_then(|n| n.to_str()).unwrap_or("?")
                        ),
                    ));
                };
                if overlaps_forbidden(&target, forbidden) {
                    return Err((
                        ENGINE_ISOLATION_POLICY_INVALID,
                        format!("{label} symlink target overlaps forbidden role state"),
                    ));
                }
                if is_broad_or_home_root(&target, home) {
                    return Err((
                        ENGINE_ISOLATION_POLICY_INVALID,
                        format!("{label} symlink target points at a broad root path"),
                    ));
                }
                if !target.starts_with(&canon_root) {
                    if !target.is_file() {
                        return Err((
                            ENGINE_ISOLATION_POLICY_INVALID,
                            format!(
                                "{label} symlink outside model root must target a regular file"
                            ),
                        ));
                    }
                    extra_targets.insert(target);
                }
            } else if meta.is_dir() {
                stack.push((path, depth + 1));
            }
        }
    }
    for target in extra_targets {
        if let Some(s) = target.to_str() {
            rules.push(IsolationPathRule {
                path: s.to_owned(),
                access: IsolationRuleAccess::ReadOnly,
            });
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct NvidiaProcGpu {
    uuid: String,
    minor: u32,
    bus_location: Option<String>,
}

/// Read `/proc/driver/nvidia/gpus/*/information` to map physical GPU UUIDs to
/// their real kernel `/dev/nvidia<minor>` device minor and PCI bus location
/// (ADR 0051 §3: resolved by device identity, not ordinal).
fn read_nvidia_proc_gpus(proc_root: &Path) -> Vec<NvidiaProcGpu> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(proc_root) else {
        return out;
    };
    for entry in entries.flatten() {
        let info_path = entry.path().join("information");
        let Ok(text) = std::fs::read_to_string(&info_path) else {
            continue;
        };
        let mut uuid = None;
        let mut minor = None;
        let mut bus = None;
        for line in text.lines() {
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            let k = k.trim();
            let v = v.trim();
            if k.eq_ignore_ascii_case("GPU UUID") {
                uuid = Some(v.to_owned());
            } else if k.eq_ignore_ascii_case("Device Minor") {
                minor = v.parse::<u32>().ok();
            } else if k.eq_ignore_ascii_case("Bus Location") {
                bus = Some(v.to_owned());
            }
        }
        if let (Some(uuid), Some(minor)) = (uuid, minor) {
            out.push(NvidiaProcGpu {
                uuid,
                minor,
                bus_location: bus,
            });
        }
    }
    out
}

/// Build and validate a sealed-ready [`IsolationPolicy`] for one launch under
/// `engine_isolation: files` (ADR 0051 §§3, 4, 6).
pub fn build_isolation_policy(
    inputs: &IsolationManifestInputs<'_>,
) -> Result<IsolationPolicy, (&'static str, String)> {
    let eff = inputs.effective;
    let host_home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);

    // ADR 0051 §§2, 3, 5: LMCache sidecar requires shared `/dev/shm/cuda.shm.*`
    // and cannot run confined under `files` without widening `/dev/shm`.
    if eff.lmcache == LmcacheMode::Required || inputs.lmcache_active {
        return Err((
            ENGINE_ISOLATION_SIDECAR_UNSUPPORTED,
            "the LMCache helper cannot run through the isolation shim; disable lmcache (`lmcache: off`) or use `engine_isolation: off`".into(),
        ));
    }
    // ADR 0059 / ADR 0060 §5 / ADR 0051: external KV caches run a sibling UDS
    // daemon outside the engine's Landlock root; refuse `engine_isolation: files`
    // cleanly in Phase 1.
    if eff.shardiokv.is_some() || eff.cache.is_some() {
        return Err((
            ENGINE_ISOLATION_SIDECAR_UNSUPPORTED,
            "the external KV cache helper cannot run through the isolation shim; disable shardiokv/cache (`mode: off`) or use `engine_isolation: off`".into(),
        ));
    }

    if overlaps_forbidden(inputs.private_root, inputs.forbidden_role_roots) {
        return Err((
            ENGINE_ISOLATION_POLICY_INVALID,
            "private isolation root overlaps forbidden role state".into(),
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

    // 2. Engine executable, installation root, shebang & Python interpreter prefixes.
    if !inputs.target_program.exists() {
        return Err((
            ENGINE_ISOLATION_POLICY_INVALID,
            format!(
                "engine executable does not exist: {}",
                inputs.target_program.display()
            ),
        ));
    }
    if overlaps_forbidden(inputs.target_program, inputs.forbidden_role_roots) {
        return Err((
            ENGINE_ISOLATION_POLICY_INVALID,
            "engine executable overlaps forbidden role state".into(),
        ));
    }
    push_existing(
        &mut rules,
        inputs.target_program,
        IsolationRuleAccess::ReadExecute,
    );
    let declared_exe = Path::new(&eff.profile.executable);
    if declared_exe != inputs.target_program && declared_exe.exists() {
        if overlaps_forbidden(declared_exe, inputs.forbidden_role_roots) {
            return Err((
                ENGINE_ISOLATION_POLICY_INVALID,
                "declared profile executable overlaps forbidden role state".into(),
            ));
        }
        push_existing(&mut rules, declared_exe, IsolationRuleAccess::ReadExecute);
    }

    let is_python_engine = matches!(
        (eff.profile.engine, eff.profile.line),
        (Engine::Vllm | Engine::Sglang, _) | (Engine::Tensorfold, TensorfoldLine::Python)
    );
    // Grant the engine's installation tree (venv root for Python engines, or
    // binary prefix dir for native engines — never an unrelated Python tree for
    // native engines per ADR 0051 §3, and never `$HOME` or `/`).
    if let Some(install_root) = prefix_of_bin(inputs.target_program) {
        grant_executable_prefix(
            &mut rules,
            install_root,
            host_home.as_deref(),
            inputs.forbidden_role_roots,
            "engine installation root",
        )?;
        // Follow `pyvenv.cfg` (`home = ...`) for uv/pyenv/conda virtualenvs.
        if is_python_engine || eff.profile.engine == Engine::Custom {
            if let Some(py_home) = read_pyvenv_home(install_root) {
                if let Some(py_prefix) = prefix_of_bin(&py_home.join("python3")) {
                    grant_executable_prefix(
                        &mut rules,
                        py_prefix,
                        host_home.as_deref(),
                        inputs.forbidden_role_roots,
                        "virtualenv Python prefix",
                    )?;
                }
            }
        }
    }
    // Follow canonical target (e.g. symlinked `bin/python3` -> uv/pyenv Python)
    // and `#!` shebang interpreter for console-script targets (TensorFold Python,
    // custom Python scripts, etc.).
    let canonical_target = std::fs::canonicalize(inputs.target_program)
        .unwrap_or_else(|_| inputs.target_program.to_path_buf());
    if is_python_engine || eff.profile.engine == Engine::Custom {
        if let Some(py_root) = prefix_of_bin(&canonical_target) {
            grant_executable_prefix(
                &mut rules,
                py_root,
                host_home.as_deref(),
                inputs.forbidden_role_roots,
                "Python interpreter prefix",
            )?;
        }
        for script in [inputs.target_program, declared_exe] {
            if let Some(shebang) = read_shebang_interpreter(script) {
                if shebang.exists() {
                    if overlaps_forbidden(&shebang, inputs.forbidden_role_roots) {
                        return Err((
                            ENGINE_ISOLATION_POLICY_INVALID,
                            "script shebang interpreter overlaps forbidden role state".into(),
                        ));
                    }
                    push_existing(&mut rules, &shebang, IsolationRuleAccess::ReadExecute);
                    let canon_interp =
                        std::fs::canonicalize(&shebang).unwrap_or_else(|_| shebang.clone());
                    for candidate in [&shebang, &canon_interp] {
                        if let Some(prefix) = prefix_of_bin(candidate) {
                            grant_executable_prefix(
                                &mut rules,
                                prefix,
                                host_home.as_deref(),
                                inputs.forbidden_role_roots,
                                "script interpreter prefix",
                            )?;
                        }
                    }
                }
            }
        }
    }

    // 3. Read-only Keystone runtime tree (never role state).
    if let Some(rt) = inputs.runtime_dir {
        if rt.exists() {
            if overlaps_forbidden(rt, inputs.forbidden_role_roots) {
                return Err((
                    ENGINE_ISOLATION_POLICY_INVALID,
                    "Keystone runtime directory overlaps forbidden role state".into(),
                ));
            }
            push_existing(&mut rules, rt, IsolationRuleAccess::ReadExecute);
        }
    }

    // 4. This deployment's pinned model source (and draft model if declared),
    //    read-only, including Hub snapshot symlink targets.
    let Some(model_raw) = eff.model.resolved_path.as_deref() else {
        return Err((
            ENGINE_ISOLATION_SOURCE_INCOMPLETE,
            "pinned model source has no resolved local path".into(),
        ));
    };
    grant_model_tree_readonly(
        &mut rules,
        Path::new(model_raw),
        host_home.as_deref(),
        inputs.forbidden_role_roots,
        "pinned model source",
    )?;
    if let Some(draft) = &eff.model.draft {
        let Some(draft_raw) = draft.resolved_path.as_deref() else {
            return Err((
                ENGINE_ISOLATION_SOURCE_INCOMPLETE,
                "pinned draft model source has no resolved local path".into(),
            ));
        };
        grant_model_tree_readonly(
            &mut rules,
            Path::new(draft_raw),
            host_home.as_deref(),
            inputs.forbidden_role_roots,
            "pinned draft model source",
        )?;
    }

    // 5. Dynamic loader, system libraries, CUDA/NVIDIA libraries, TLS certs,
    //    and non-secret UID/GID lookup tables (`/etc/passwd`, `/etc/group`).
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
        if cuda_path.exists() {
            if overlaps_forbidden(cuda_path, inputs.forbidden_role_roots) {
                return Err((
                    ENGINE_ISOLATION_POLICY_INVALID,
                    "cuda_home overlaps forbidden role state".into(),
                ));
            }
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
        "/etc/passwd",
        "/etc/group",
    ] {
        push_existing(&mut rules, Path::new(ro), IsolationRuleAccess::ReadOnly);
    }

    // 6. Narrow system views (read-only; never all of /proc or /sys, and NEVER
    //    `/proc/self` from the parent — the shim grants its own `/proc/<pid>`).
    for ro in [
        "/proc/driver/nvidia",
        "/proc/cpuinfo",
        "/proc/meminfo",
        "/proc/stat",
        "/sys/devices/system/cpu",
        "/sys/devices/system/node",
        "/sys/class/drm",
    ] {
        push_existing(&mut rules, Path::new(ro), IsolationRuleAccess::ReadOnly);
    }

    // 7. Standard safe pseudo-devices + selected GPU devices resolved by
    //    physical identity (`physical_gpu_uuid` -> `/proc/driver/nvidia/gpus/*/information`
    //    `Device Minor`), never blindly by ordinal when UUID is declared (ADR 0051 §3).
    for dev in ["/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"] {
        push_existing(&mut rules, Path::new(dev), IsolationRuleAccess::Device);
    }
    if !eff.selected_devices.is_empty() {
        let proc_gpus = read_nvidia_proc_gpus(Path::new("/proc/driver/nvidia/gpus"));
        let mut selected_minors = Vec::new();
        let mut selected_pci_bdfs = Vec::new();
        for claim in &eff.selected_devices {
            let uuid = eff
                .host
                .devices
                .get(&claim.id)
                .and_then(|d| d.physical_gpu_uuid.as_deref());
            if let Some(uuid) = uuid {
                if let Some(found) = proc_gpus.iter().find(|g| g.uuid.eq_ignore_ascii_case(uuid)) {
                    selected_minors.push(found.minor);
                    if let Some(bus) = &found.bus_location {
                        selected_pci_bdfs.push(bus.clone());
                    }
                } else if inputs.require_gpu_devices {
                    return Err((
                        ENGINE_ISOLATION_GPU_UNAVAILABLE,
                        format!(
                            "selected GPU `{}` (UUID {uuid}) not found in /proc/driver/nvidia/gpus",
                            claim.id
                        ),
                    ));
                }
            } else if let Some(num) = claim
                .id
                .strip_prefix("gpu")
                .and_then(|s| s.parse::<u32>().ok())
            {
                selected_minors.push(num);
                if let Some(found) = proc_gpus.iter().find(|g| g.minor == num) {
                    if let Some(bus) = &found.bus_location {
                        selected_pci_bdfs.push(bus.clone());
                    }
                }
            } else if inputs.require_gpu_devices {
                return Err((
                    ENGINE_ISOLATION_GPU_UNAVAILABLE,
                    format!(
                        "selected device `{}` has no physical GPU identity or NVIDIA minor mapping",
                        claim.id
                    ),
                ));
            }
        }
        if !selected_minors.is_empty() {
            for minor in &selected_minors {
                let node = PathBuf::from(format!("/dev/nvidia{minor}"));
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
            // Only the needed UVM compute node (not `-modeset`, `-uvm-tools`,
            // or all of `/dev/nvidia-caps`).
            let uvm = Path::new("/dev/nvidia-uvm");
            if uvm.exists() {
                push_existing(&mut rules, uvm, IsolationRuleAccess::Device);
            }
            // Canonical PCI sysfs directories for the selected GPUs (since
            // `/sys/bus/pci/devices/<bdf>` is a symlink to `/sys/devices/pci*`).
            for bdf in &selected_pci_bdfs {
                let sys_link = PathBuf::from("/sys/bus/pci/devices").join(bdf.to_lowercase());
                if sys_link.exists() {
                    push_existing(&mut rules, &sys_link, IsolationRuleAccess::ReadOnly);
                }
            }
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
        if overlaps_forbidden(log, inputs.forbidden_role_roots) {
            return Err((
                ENGINE_ISOLATION_POLICY_INVALID,
                "engine log path overlaps forbidden role state".into(),
            ));
        }
        if log.exists() {
            push_existing(&mut rules, log, IsolationRuleAccess::ReadWrite);
        }
    }

    // 10. Resolved shared kernel and compiler caches + explicit env bindings
    //     so engines keep reusing shared host caches despite private HOME (ADR 0051 §4).
    let mut active_cache_dirs: Vec<PathBuf> = Vec::new();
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
        let canon = std::fs::canonicalize(cache).unwrap_or_else(|_| cache.clone());
        push_existing(&mut rules, cache, IsolationRuleAccess::ReadWrite);
        active_cache_dirs.push(canon);
    }
    let mut shared_cache_env = BTreeMap::new();
    for (var, raw_val) in inputs.shared_cache_env {
        let p = Path::new(raw_val);
        if overlaps_forbidden(p, inputs.forbidden_role_roots) {
            return Err((
                ENGINE_ISOLATION_POLICY_INVALID,
                format!("shared cache env `{var}` overlaps forbidden role state"),
            ));
        }
        if !p.exists() && inputs.dry_run {
            continue;
        }
        let canon = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        if active_cache_dirs.iter().any(|root| canon.starts_with(root)) {
            shared_cache_env.insert(var.clone(), canon.to_string_lossy().into_owned());
        }
    }

    let mut policy = IsolationPolicy {
        version: 1,
        target_program: inputs.target_program.to_string_lossy().into_owned(),
        workdir: private_home.to_string_lossy().into_owned(),
        private_home: private_home.to_string_lossy().into_owned(),
        private_config: private_config.to_string_lossy().into_owned(),
        private_tmp: private_tmp.to_string_lossy().into_owned(),
        shared_cache_env,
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
    fn manifest_builder_grants_model_hub_symlinks_caches_and_refuses_lmcache() {
        let dir = tempfile::tempdir().unwrap();
        let hub_root = dir.path().join("hub");
        let blobs = hub_root.join("blobs");
        let snap = hub_root.join("snapshots").join("rev1");
        let sibling_blob = blobs.join("sibling-other-model.bin");
        let own_blob = blobs.join("own-model.bin");
        let cache_dir = dir.path().join("cache_vllm");
        let priv_dir = dir.path().join("private");
        let state_dir = dir.path().join("role_state");
        for d in [&blobs, &snap, &cache_dir, &priv_dir, &state_dir] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(&own_blob, b"weights").unwrap();
        std::fs::write(&sibling_blob, b"other").unwrap();
        std::os::unix::fs::symlink("../../blobs/own-model.bin", snap.join("model.safetensors"))
            .unwrap();

        let mut fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../keystone-config/tests/fixtures/effective-vllm-golden.json"
        ))
        .unwrap();
        fixture["input"]["deployment"]["model"]["path"] = serde_json::json!(snap.to_string_lossy());
        fixture["input"]["deployment"]["engine_isolation"] = serde_json::json!("files");
        let eff = keystone_config::effective::resolve_effective(
            &fixture["input"]["deployment"],
            &fixture["input"]["host"],
        )
        .unwrap();

        // Blocker 1 check: vLLM target_program resolves to `python3` beside `vllm`.
        let vllm_target = resolved_target_program(&eff).unwrap();
        assert_eq!(
            vllm_target.file_name().and_then(|n| n.to_str()),
            Some("python3"),
            "vLLM target_program must match vllm::args::interpreter_for: {vllm_target:?}"
        );

        let cache_env = BTreeMap::from([(
            "VLLM_CACHE_ROOT".to_owned(),
            cache_dir.to_string_lossy().into_owned(),
        )]);
        let policy = build_isolation_policy(&IsolationManifestInputs {
            effective: &eff,
            target_program: Path::new("/bin/true"),
            runtime_dir: None,
            private_root: &priv_dir,
            forbidden_role_roots: std::slice::from_ref(&state_dir),
            log_path: None,
            cache_roots: std::slice::from_ref(&cache_dir),
            shared_cache_env: &cache_env,
            require_gpu_devices: false,
            lmcache_active: false,
            dry_run: false,
        })
        .unwrap();
        assert!(policy.policy_digest.starts_with("sha256:"));
        // Hub symlink target granted read-only, sibling blob NOT granted.
        let own_canon = std::fs::canonicalize(&own_blob)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let sib_canon = std::fs::canonicalize(&sibling_blob)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(policy
            .rules
            .iter()
            .any(|r| r.path == own_canon && r.access == IsolationRuleAccess::ReadOnly));
        assert!(!policy.rules.iter().any(|r| r.path == sib_canon));
        // `/proc/<role_pid>` is NEVER included in policy rules.
        let role_proc = format!("/proc/{}", std::process::id());
        assert!(!policy.rules.iter().any(|r| r.path == role_proc));
        // Shared cache env is bound to canonical cache dir.
        let cache_canon = std::fs::canonicalize(&cache_dir)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(
            policy
                .shared_cache_env
                .get("VLLM_CACHE_ROOT")
                .map(String::as_str),
            Some(cache_canon.as_str())
        );

        // `lmcache: required` or `lmcache_active: true` under `files` is refused.
        let err = build_isolation_policy(&IsolationManifestInputs {
            effective: &eff,
            target_program: Path::new("/bin/true"),
            runtime_dir: None,
            private_root: &priv_dir,
            forbidden_role_roots: std::slice::from_ref(&state_dir),
            log_path: None,
            cache_roots: std::slice::from_ref(&cache_dir),
            shared_cache_env: &cache_env,
            require_gpu_devices: false,
            lmcache_active: true,
            dry_run: false,
        })
        .unwrap_err();
        assert_eq!(err.0, ENGINE_ISOLATION_SIDECAR_UNSUPPORTED);

        // ADR 0059: `shardiokv.mode: on` under `engine_isolation: files` is refused.
        let mut eff_skv = eff.clone();
        eff_skv.shardiokv = Some(keystone_config::shardiokv::EffectiveShardioKv {
            mode: keystone_config::shardiokv::ShardioKvMode::On,
            codec: keystone_config::shardiokv::ShardioKvCodec::Turboquant35,
            pool_mib: 512,
            per_salt_mib: None,
            chunk_blocks: 4,
            l2_disk: false,
            l2_max_mib: None,
            l2_durable: false,
            l2_dir: None,
            peer_listen: None,
            peers: Vec::new(),
            peer_token_file: None,
            peer_timeout_ms: None,
            peer_promote: true,
            peer_tls_cert: None,
            peer_tls_key: None,
            peer_tls_ca: None,
            peer_tls_server_name: None,
            calib_path: None,
            daemon_bin: None,
        });
        let err_skv = build_isolation_policy(&IsolationManifestInputs {
            effective: &eff_skv,
            target_program: Path::new("/bin/true"),
            runtime_dir: None,
            private_root: &priv_dir,
            forbidden_role_roots: std::slice::from_ref(&state_dir),
            log_path: None,
            cache_roots: std::slice::from_ref(&cache_dir),
            shared_cache_env: &cache_env,
            require_gpu_devices: false,
            lmcache_active: false,
            dry_run: false,
        })
        .unwrap_err();
        assert_eq!(err_skv.0, ENGINE_ISOLATION_SIDECAR_UNSUPPORTED);

        // Cache overrides containing `..` components are refused fail-closed.
        let mut eff_parent = eff.clone();
        eff_parent.engine_env.vars.insert(
            "VLLM_CACHE_ROOT".into(),
            (
                "/tmp/keystone-cache/../..".into(),
                keystone_config::engine_env::EnvSource::Deployment,
            ),
        );
        let parent_err = default_kernel_cache_plan(&eff_parent).unwrap_err();
        assert_eq!(parent_err.0, ENGINE_ISOLATION_POLICY_INVALID);
    }
}
