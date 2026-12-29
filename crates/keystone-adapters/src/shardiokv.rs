//! ADR 0059: supervised `shardiokv-daemon` launcher, authenticated UDS readiness
//! probe, bounded teardown, and engine connector rendering for vLLM and SGLang.

use std::collections::BTreeMap;
#[cfg(test)]
use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
#[cfg(test)]
use std::thread;
use std::time::{Duration, Instant};

use keystone_config::cache::{measure_cache_prefix, CacheBackend, EffectiveCache};
use keystone_config::shardiokv::{EffectiveShardioKv, ShardioKvCodec};
use keystone_domain::completion::{Presence, ProcessIdentity};
use nix::fcntl::OFlag;
#[cfg(test)]
use nix::sys::signal::{kill, Signal};
use nix::unistd::geteuid;
#[cfg(test)]
use nix::unistd::Pid;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;

use crate::traits::{OwnedProcessLaunch, RenderedCommand, RuntimeError};

/// Canonical daemon executable name (`shardiokv` v0.3+) searched on `PATH` when
/// `daemon_bin` is omitted.
pub const DEFAULT_DAEMON_BIN: &str = "shardiokv";
/// Legacy `v0.1`–`v0.2` daemon executable name checked as a `PATH` fallback when
/// `shardiokv` is not found.
pub const LEGACY_DAEMON_BIN: &str = "shardiokv-daemon";
/// Unix domain socket file name inside the private `0700` launch directory.
pub const SOCKET_FILE: &str = "shardiokv.sock";
/// Per-launch `0600` authentication token file inside the private launch directory.
pub const TOKEN_FILE: &str = "launch.token";
/// Subdirectory inside the launch directory used when `l2_disk: true` without an explicit `l2_dir`.
pub const L2_DIR_NAME: &str = "l2";
/// Parent subdirectory under `log_dir` for deployment-and-instance-scoped durable L2 directories.
pub const DURABLE_L2_PARENT: &str = "shardiokv-durable";
/// Shardio KV wire protocol version negotiated during `HELLO`.
pub const PROTOCOL_VERSION: u32 = 1;
/// Maximum wait for `shardiokv` to bind its socket and pass `HELLO` + `METRICS`.
pub const READINESS_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum wait after `SIGTERM` before escalating to `SIGKILL` for ephemeral launches.
pub const STOP_GRACE: Duration = Duration::from_secs(5);
/// Maximum wait after `SIGTERM` for durable L2 launches (`shardiokv` flushes L1→L2
/// WAL + binary manifest with a 20 s internal deadline on `SIGTERM`; 23 s leaves
/// 3 s of flush slack plus the full 5 s post-kill proof + 2 s commit margin inside
/// Keystone's default 30 s protocol timeout).
pub const DURABLE_STOP_GRACE: Duration = Duration::from_secs(23);
/// Margin reserved inside an operation's remaining timeout budget for the 5 s
/// post-`SIGKILL` proof window (`keystone-launchers` `POST_KILL_PROOF`) plus 2 s
/// for evidence commit and RPC completion.
pub const POST_KILL_AND_COMMIT_MARGIN: Duration = Duration::from_secs(7);
/// Minimum `SIGTERM` grace required for a durable L2 shutdown to attempt flush.
const MIN_DURABLE_STOP_GRACE: Duration = Duration::from_secs(1);
/// Maximum length-prefixed UDS response accepted from `shardiokv` (1 MiB).
const MAX_FRAME_BYTES: usize = 1024 * 1024;
/// Linux `sockaddr_un.sun_path` is capped at 108 bytes (including NUL).
const MAX_UNIX_SOCKET_PATH_BYTES: usize = 100;

/// Compute the effective `SIGTERM` grace period for a launch given its durability,
/// default termination grace, and actual remaining operation timeout budget.
///
/// Durable L2 launches expand up to [`DURABLE_STOP_GRACE`] (23 s, covering
/// `shardiokv`'s 20 s L1→L2 flush deadline) while reserving
/// [`POST_KILL_AND_COMMIT_MARGIN`] (7 s: 5 s post-kill proof + 2 s commit margin)
/// inside `timeout_budget`. Returns `None` when a durable launch does not have
/// enough remaining budget to fit at least 1 s of grace plus the 7 s proof and
/// commit margin, so callers fail uncertain before dispatch rather than overrunning.
#[must_use]
pub fn stop_grace_for_timeout(
    l2_durable: bool,
    base_grace: Duration,
    timeout_budget: Duration,
) -> Option<Duration> {
    if !l2_durable {
        return Some(base_grace);
    }
    let ceiling = timeout_budget.checked_sub(POST_KILL_AND_COMMIT_MARGIN)?;
    if ceiling < MIN_DURABLE_STOP_GRACE {
        return None;
    }
    Some(DURABLE_STOP_GRACE.min(ceiling))
}

/// Resolve the default Shardio KV binary when `daemon_bin` is omitted:
/// prefers executable `shardiokv` (`v0.3+`) on `PATH`, falling back to executable
/// legacy `shardiokv-daemon`.
#[must_use]
pub fn resolve_default_daemon_bin() -> PathBuf {
    if let Some(path_var) = std::env::var_os("PATH") {
        for name in [DEFAULT_DAEMON_BIN, LEGACY_DAEMON_BIN] {
            for dir in std::env::split_paths(&path_var) {
                let candidate = dir.join(name);
                if is_executable_file(&candidate) {
                    return PathBuf::from(name);
                }
            }
        }
    }
    PathBuf::from(DEFAULT_DAEMON_BIN)
}

fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
        .unwrap_or(false)
}

fn sanitize_dir_component(raw: &str, prefix: &str) -> String {
    if !raw.is_empty()
        && raw.len() <= 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        raw.to_owned()
    } else {
        use sha2::{Digest, Sha256};
        format!(
            "{prefix}-{}",
            hex::encode(&Sha256::digest(raw.as_bytes())[..12])
        )
    }
}

/// Derive a safe deployment-and-instance-scoped durable L2 directory under
/// `<log_dir>/shardiokv-durable/<safe_deployment_id>/i<instance_index>`
/// so durable `.skv` files and `manifest.v2.bin` survive per-incarnation cleanup
/// and are recovered across managed stop/start cycles (which allocate fresh
/// `binding_id` and `incarnation` ULIDs), while concurrent deployments and
/// instances on the same host never collide.
#[must_use]
pub fn durable_l2_dir(log_dir: &Path, deployment_id: &str, instance_index: u32) -> PathBuf {
    log_dir
        .join(DURABLE_L2_PARENT)
        .join(sanitize_dir_component(deployment_id, "dep"))
        .join(format!("i{instance_index}"))
}

/// Compute the UDS socket path for `launch_dir`, falling back to a short
/// owner-only runtime directory when `launch_dir/shardiokv.sock` would exceed
/// Linux's 108-byte `sun_path` limit.
#[must_use]
pub fn socket_path_for_launch_dir(launch_dir: &Path) -> PathBuf {
    let direct = launch_dir.join(SOCKET_FILE);
    if direct.as_os_str().len() <= MAX_UNIX_SOCKET_PATH_BYTES {
        return direct;
    }
    use sha2::{Digest, Sha256};
    let digest = hex::encode(&Sha256::digest(launch_dir.to_string_lossy().as_bytes())[..8]);
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("/tmp/kskv-{}", geteuid().as_raw())));
    let candidate = base.join("kskv").join(&digest).join("s.sock");
    if candidate.as_os_str().len() <= MAX_UNIX_SOCKET_PATH_BYTES {
        candidate
    } else {
        PathBuf::from(format!("/tmp/kskv-{}", geteuid().as_raw()))
            .join(digest)
            .join("s.sock")
    }
}

/// Remove a retired Shardio KV launch directory and any short runtime socket
/// directory created for it under `$XDG_RUNTIME_DIR/kskv` or `/tmp/kskv-<uid>`.
pub fn cleanup_launch_dir(launch_dir: &Path) {
    cleanup_launch_dir_with_ephemeral_l2(launch_dir, None);
}

/// Remove a retired Shardio KV launch directory together with any incarnation-scoped
/// ephemeral external L2 child directory under an independently trusted `l2_dir`
/// base (persisted in the deployment's `EffectiveDeployment` snapshot so cleanup
/// survives controller or agent restarts without trusting paths on disk).
pub fn cleanup_launch_dir_with_ephemeral_l2(launch_dir: &Path, trusted_l2_base: Option<&Path>) {
    if let Some(base) = trusted_l2_base {
        cleanup_ephemeral_external_l2_for_launch_dir(base, launch_dir);
    }
    let sock = socket_path_for_launch_dir(launch_dir);
    remove_stale_file(&sock);
    if let Some(sock_dir) = sock.parent() {
        if sock_dir != launch_dir && sock_dir.exists() {
            let _ = fs::remove_dir_all(sock_dir);
        }
    }
    if launch_dir.exists() {
        let _ = fs::remove_dir_all(launch_dir);
    }
}

/// Remove the incarnation-scoped ephemeral external L2 child directory under an
/// independently trusted `trusted_l2_base` directory.
pub fn cleanup_ephemeral_external_l2_under(trusted_l2_base: &Path, incarnation: &str) {
    let expected_name = format!("ephemeral-{}", sanitize_dir_component(incarnation, "inc"));
    remove_trusted_ephemeral_l2_child(trusted_l2_base, &expected_name);
}

fn expected_ephemeral_l2_dir_name(launch_dir: &Path) -> String {
    let slug = launch_dir
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| sanitize_dir_component(n, "inc"))
        .unwrap_or_else(|| sanitize_dir_component(&launch_dir.to_string_lossy(), "inc"));
    format!("ephemeral-{slug}")
}

fn cleanup_ephemeral_external_l2_for_launch_dir(trusted_l2_base: &Path, launch_dir: &Path) {
    let expected_name = expected_ephemeral_l2_dir_name(launch_dir);
    remove_trusted_ephemeral_l2_child(trusted_l2_base, &expected_name);
}

fn remove_trusted_ephemeral_l2_child(trusted_l2_base: &Path, expected_name: &str) {
    if !trusted_l2_base.is_absolute() {
        return;
    }
    let Ok(base_meta) = fs::symlink_metadata(trusted_l2_base) else {
        return;
    };
    if base_meta.file_type().is_symlink()
        || !base_meta.is_dir()
        || base_meta.uid() != geteuid().as_raw()
        || (base_meta.permissions().mode() & 0o7777) != 0o700
    {
        return;
    }
    let child = trusted_l2_base.join(expected_name);
    if child.parent() != Some(trusted_l2_base)
        || child.file_name().and_then(|n| n.to_str()) != Some(expected_name)
    {
        return;
    }
    if let Ok(meta) = fs::symlink_metadata(&child) {
        if !meta.file_type().is_symlink() && meta.is_dir() && meta.uid() == geteuid().as_raw() {
            let _ = fs::remove_dir_all(&child);
        }
    }
}

#[cfg(test)]
fn cleanup_plan_ephemeral_l2(plan: &ShardioKvPlan) {
    if plan.has_ephemeral_external_l2() {
        if let Some(base) = plan.l2_dir_override.as_deref() {
            cleanup_ephemeral_external_l2_for_launch_dir(base, &plan.launch_dir);
        }
    }
}

#[derive(Debug, Error)]
pub enum ShardioKvError {
    #[error("shardiokv I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("shardiokv invalid launch directory: {0}")]
    InvalidLaunchDir(String),
    #[error("shardiokv invalid peer credential or TLS file: {0}")]
    InvalidPeerFile(String),
    #[error("failed to spawn shardiokv-daemon: {0}")]
    SpawnFailed(String),
    #[error("shardiokv-daemon exited before readiness (code {0:?})")]
    ExitedEarly(Option<i32>),
    #[error("shardiokv-daemon did not become ready within {:?}", READINESS_TIMEOUT)]
    ReadinessTimeout,
    #[error("shardiokv protocol error: {0}")]
    Protocol(String),
}

/// Launch plan for a private per-deployment `shardiokv` daemon instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardioKvPlan {
    pub daemon_bin: PathBuf,
    pub launch_dir: PathBuf,
    pub codec: ShardioKvCodec,
    pub pool_mib: u64,
    pub per_salt_mib: Option<u64>,
    pub chunk_blocks: u32,
    pub l2_disk: bool,
    pub l2_max_mib: Option<u64>,
    pub l2_durable: bool,
    /// Optional explicit or deployment-scoped L2 directory (outside `launch_dir` so
    /// durable NVMe caches survive per-incarnation cleanup).
    pub l2_dir_override: Option<PathBuf>,
    pub peer_listen: Option<String>,
    pub peers: Vec<String>,
    pub peer_token_file: Option<PathBuf>,
    pub peer_timeout_ms: Option<u64>,
    pub peer_promote: bool,
    pub peer_tls_cert: Option<PathBuf>,
    pub peer_tls_key: Option<PathBuf>,
    pub peer_tls_ca: Option<PathBuf>,
    pub peer_tls_server_name: Option<String>,
    pub calib_path: Option<PathBuf>,
    /// ADR 0060 §1/§3: optional verified connector directory for sealed
    /// entrypoint `sys.path.append` injection (never `PYTHONPATH`).
    pub connector_dir: Option<PathBuf>,
    /// ADR 0060 §1/§3: expected `sha256:<hex>` build fingerprint of the cache
    /// prefix (`daemon_bin` + optional `connector_dir`), re-verified right
    /// before daemon spawn (`cache_profile_drifted` on mismatch).
    pub expected_build_fingerprint: Option<String>,
    /// ADR 0059 A3: run daemon with `--retention memory-only` (RAM-only,
    /// mandatory per-request `cache_salt`, bounded TTL, no L2 disk, no peers,
    /// no daemon disk log).
    pub memory_only_zdr: bool,
    /// ADR 0059 A3: optional bounded TTL in seconds (`--max-ttl-secs <N>`).
    /// Always `Some(60..=3600)` when `memory_only_zdr` is true.
    pub max_ttl_secs: Option<u64>,
    /// Private daemon log file beside the engine log (`<stem>.shardiokv.log`).
    /// Always `None` when `memory_only_zdr` is true.
    pub log: Option<PathBuf>,
    /// Optional `CUDA_VISIBLE_DEVICES` matching the deployment's selected GPU(s).
    pub cuda_visible_devices: Option<String>,
    /// Optional `CUDA_DEVICE_ORDER` (`PCI_BUS_ID`) matching the engine's view.
    pub cuda_device_order: Option<String>,
    /// Device mode passed to `--kvtc-device` (`cpu` by default under Keystone so
    /// the daemon never pins a CUDA context on GPU 0 during engine deep-park).
    pub kvtc_device: Option<String>,
}

/// Companion log path beside `engine_log`: `<stem>.shardiokv.log`.
#[must_use]
pub fn daemon_log_path(engine_log: &Path) -> PathBuf {
    let stem = engine_log
        .file_name()
        .and_then(|name| name.to_str())
        .map(|name| name.strip_suffix(".log").unwrap_or(name))
        .unwrap_or("engine");
    engine_log.with_file_name(format!("{stem}.shardiokv.log"))
}

impl ShardioKvPlan {
    /// Build a daemon plan from a validated `EffectiveShardioKv` and a private launch directory.
    #[must_use]
    pub fn from_effective(effective: &EffectiveShardioKv, launch_dir: PathBuf) -> Self {
        let daemon_bin = effective
            .daemon_bin
            .as_deref()
            .map(PathBuf::from)
            .unwrap_or_else(resolve_default_daemon_bin);
        Self {
            daemon_bin,
            launch_dir,
            codec: effective.codec,
            pool_mib: effective.pool_mib,
            per_salt_mib: effective.per_salt_mib,
            chunk_blocks: effective.chunk_blocks,
            l2_disk: effective.l2_disk,
            l2_max_mib: effective.l2_max_mib,
            l2_durable: effective.l2_durable,
            l2_dir_override: effective.l2_dir.as_deref().map(PathBuf::from),
            peer_listen: effective.peer_listen.clone(),
            peers: effective.peers.clone(),
            peer_token_file: effective.peer_token_file.as_deref().map(PathBuf::from),
            peer_timeout_ms: effective.peer_timeout_ms,
            peer_promote: effective.peer_promote,
            peer_tls_cert: effective.peer_tls_cert.as_deref().map(PathBuf::from),
            peer_tls_key: effective.peer_tls_key.as_deref().map(PathBuf::from),
            peer_tls_ca: effective.peer_tls_ca.as_deref().map(PathBuf::from),
            peer_tls_server_name: effective.peer_tls_server_name.clone(),
            calib_path: effective.calib_path.as_deref().map(PathBuf::from),
            connector_dir: None,
            expected_build_fingerprint: None,
            memory_only_zdr: false,
            max_ttl_secs: None,
            log: None,
            cuda_visible_devices: None,
            cuda_device_order: None,
            kvtc_device: Some("cpu".into()),
        }
    }

    /// ADR 0060 & ADR 0059 A3: build a daemon plan from a resolved generic
    /// [`EffectiveCache`] snapshot and a private launch directory.
    #[must_use]
    pub fn from_effective_cache(cache: &EffectiveCache, launch_dir: PathBuf) -> Self {
        match cache {
            EffectiveCache::ShardioKv(skv_cache) => {
                let mut plan = Self::from_effective(&skv_cache.config, launch_dir);
                if let Some(profile) = &skv_cache.profile {
                    plan.daemon_bin = PathBuf::from(&profile.daemon_bin);
                    plan.connector_dir = profile.connector_dir.as_deref().map(PathBuf::from);
                    plan.expected_build_fingerprint = Some(profile.build_fingerprint.clone());
                }
                plan.memory_only_zdr = skv_cache.memory_only_zdr;
                plan.max_ttl_secs = skv_cache.max_ttl_secs;
                if skv_cache.memory_only_zdr {
                    plan.l2_disk = false;
                    plan.l2_durable = false;
                    plan.l2_max_mib = None;
                    plan.l2_dir_override = None;
                    plan.peer_listen = None;
                    plan.peers.clear();
                    plan.peer_token_file = None;
                    plan.peer_timeout_ms = None;
                    plan.peer_promote = false;
                    plan.peer_tls_cert = None;
                    plan.peer_tls_key = None;
                    plan.peer_tls_ca = None;
                    plan.peer_tls_server_name = None;
                    plan.log = None;
                }
                plan
            }
        }
    }

    #[must_use]
    pub fn socket_path(&self) -> PathBuf {
        socket_path_for_launch_dir(&self.launch_dir)
    }

    #[must_use]
    pub fn token_path(&self) -> PathBuf {
        self.launch_dir.join(TOKEN_FILE)
    }

    #[must_use]
    pub fn l2_dir(&self) -> Option<PathBuf> {
        if !self.l2_disk {
            return None;
        }
        match (&self.l2_dir_override, self.l2_durable) {
            (Some(base), true) => Some(base.clone()),
            (Some(base), false) => {
                // Non-durable explicit L2 uses an incarnation-scoped child directory so
                // spilled `.skv` files are deleted cleanly after verified termination
                // without removing the parent directory or sibling incarnations.
                Some(base.join(expected_ephemeral_l2_dir_name(&self.launch_dir)))
            }
            (None, _) => Some(self.launch_dir.join(L2_DIR_NAME)),
        }
    }

    /// True when this plan uses an external `l2_dir` in ephemeral (non-durable) mode.
    #[must_use]
    pub fn has_ephemeral_external_l2(&self) -> bool {
        self.l2_disk && !self.l2_durable && self.l2_dir_override.is_some()
    }

    #[must_use]
    pub fn stop_grace(&self) -> Duration {
        if self.l2_durable {
            DURABLE_STOP_GRACE
        } else {
            STOP_GRACE
        }
    }

    /// Render the `shardiokv` daemon CLI arguments.
    ///
    /// Security invariant (ADR 0059 §2): launch and peer tokens are always passed
    /// by `--token-file` / `--peer-token-file` (`0600`), never as argv values.
    #[must_use]
    pub fn render_daemon_args(&self) -> Vec<String> {
        let mut args = vec![
            "--socket".into(),
            self.socket_path().to_string_lossy().into_owned(),
            "--token-file".into(),
            self.token_path().to_string_lossy().into_owned(),
            "--l1-mib".into(),
            self.pool_mib.to_string(),
            "--codec".into(),
            self.codec.daemon_flag().into(),
            "--retention".into(),
            if self.memory_only_zdr {
                "memory-only".into()
            } else {
                "standard".into()
            },
        ];
        if let Some(ttl) = self.max_ttl_secs {
            args.push("--max-ttl-secs".into());
            args.push(ttl.to_string());
        }
        if let Some(per_salt) = self.per_salt_mib {
            args.push("--per-salt-mib".into());
            args.push(per_salt.to_string());
        }
        if let Some(l2_dir) = self.l2_dir() {
            args.push("--l2-dir".into());
            args.push(l2_dir.to_string_lossy().into_owned());
            if let Some(l2_max_mib) = self.l2_max_mib {
                args.push("--l2-max-mib".into());
                args.push(l2_max_mib.to_string());
            }
            if self.l2_durable {
                args.push("--l2-durable".into());
            }
        }
        if let Some(listen) = &self.peer_listen {
            args.push("--peer-listen".into());
            args.push(listen.clone());
        }
        for peer in &self.peers {
            args.push("--peer".into());
            args.push(peer.clone());
        }
        if let Some(peer_tok) = &self.peer_token_file {
            args.push("--peer-token-file".into());
            args.push(peer_tok.to_string_lossy().into_owned());
        }
        if let Some(timeout_ms) = self.peer_timeout_ms {
            args.push("--peer-timeout-ms".into());
            args.push(timeout_ms.to_string());
        }
        if !self.peer_promote && (self.peer_listen.is_some() || !self.peers.is_empty()) {
            args.push("--no-peer-promote".into());
        }
        if let Some(cert) = &self.peer_tls_cert {
            args.push("--peer-tls-cert".into());
            args.push(cert.to_string_lossy().into_owned());
        }
        if let Some(key) = &self.peer_tls_key {
            args.push("--peer-tls-key".into());
            args.push(key.to_string_lossy().into_owned());
        }
        if let Some(ca) = &self.peer_tls_ca {
            args.push("--peer-tls-ca".into());
            args.push(ca.to_string_lossy().into_owned());
        }
        if let Some(server_name) = &self.peer_tls_server_name {
            args.push("--peer-tls-server-name".into());
            args.push(server_name.clone());
        }
        if let Some(calib) = &self.calib_path {
            args.push("--kvtc-calib".into());
            args.push(calib.to_string_lossy().into_owned());
        }
        if let Some(dev) = &self.kvtc_device {
            if self.codec == ShardioKvCodec::Kvtc {
                args.push("--kvtc-device".into());
                args.push(dev.clone());
            }
        }
        args
    }

    /// Render the full [`RenderedCommand`] suitable for `OwnedProcessLaunch::spawn_lmcache`.
    #[must_use]
    pub fn render_daemon_command(&self) -> RenderedCommand {
        let mut argv = vec![self.daemon_bin.to_string_lossy().into_owned()];
        argv.extend(self.render_daemon_args());
        let mut env = BTreeMap::new();
        if let Ok(path) = std::env::var("PATH") {
            env.insert("PATH".into(), path);
        }
        if let Some(devices) = &self.cuda_visible_devices {
            env.insert("CUDA_VISIBLE_DEVICES".into(), devices.clone());
        }
        if let Some(order) = &self.cuda_device_order {
            env.insert("CUDA_DEVICE_ORDER".into(), order.clone());
        }
        if let Some(log) = &self.log {
            // Under `retention: zero`, `SpawnPolicy.memory_logs == true` keeps
            // the log relay strictly in memory (no file is created on disk)
            // while preserving startup-failure diagnostics (e.g. swap/memlock).
            env.insert(
                "KEYSTONE_ENGINE_LOG".into(),
                log.to_string_lossy().into_owned(),
            );
        }
        RenderedCommand { argv, env }
    }

    /// Render the vLLM `--kv-transfer-config` JSON for this plan.
    #[must_use]
    pub fn vllm_kv_transfer_config(&self) -> String {
        vllm_kv_transfer_config(
            &self.socket_path(),
            &self.token_path(),
            self.codec,
            self.chunk_blocks,
        )
    }

    /// Render the SGLang `ShardioHiCacheStorage` JSON configuration for this plan.
    #[must_use]
    pub fn sglang_hicache_config(
        &self,
        slot_bytes: Option<usize>,
        pool_slots: Option<usize>,
    ) -> String {
        sglang_hicache_config(
            &self.socket_path(),
            &self.token_path(),
            self.codec,
            slot_bytes,
            pool_slots,
        )
    }
}

/// Content-free readiness snapshot returned by `HELLO` + `METRICS`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardioKvReadyReport {
    pub protocol_version: u32,
    pub active_codec: String,
    pub l1_capacity_bytes: u64,
    pub l2_enabled: bool,
    pub l1_used_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_ttl_secs: Option<u64>,
}

/// Content-free metrics snapshot returned by `METRICS`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardioKvMetricsSnapshot {
    pub l1_used_bytes: u64,
    pub l1_capacity_bytes: u64,
    pub l2_used_bytes: u64,
    pub raw_bytes_stored: u64,
    pub compressed_bytes_stored: u64,
    pub lookup_hits: u64,
    pub lookup_misses: u64,
    pub evictions_total: u64,
    pub quota_rejections_total: u64,
}

/// ADR 0059 §3: render vLLM's `--kv-transfer-config` JSON for `ShardioKVConnector`.
///
/// The token file path is passed (never the secret token value itself).
#[must_use]
pub fn vllm_kv_transfer_config(
    socket_path: &Path,
    token_file: &Path,
    codec: ShardioKvCodec,
    chunk_blocks: u32,
) -> String {
    json!({
        "kv_connector": "ShardioKVConnector",
        "kv_connector_module_path": "shardiokv_vllm.connector",
        "kv_role": "kv_both",
        "kv_connector_extra_config": {
            "socket_path": socket_path.to_string_lossy(),
            "token_file": token_file.to_string_lossy(),
            "codec": codec.wire_name(),
            "chunk_blocks": chunk_blocks,
        }
    })
    .to_string()
}

/// ADR 0059 §3: render SGLang 1.0.1 `--hicache-storage-backend-extra-config` JSON
/// for `--hicache-storage-backend dynamic` loading `ShardioHiCacheStorage`.
#[must_use]
pub fn sglang_hicache_config(
    socket_path: &Path,
    token_file: &Path,
    codec: ShardioKvCodec,
    slot_bytes: Option<usize>,
    pool_slots: Option<usize>,
) -> String {
    let mut cfg = serde_json::Map::new();
    cfg.insert("backend_name".into(), Value::String("shardiokv".into()));
    cfg.insert(
        "module_path".into(),
        Value::String("shardiokv_sglang.hicache".into()),
    );
    cfg.insert(
        "class_name".into(),
        Value::String("ShardioHiCacheStorage".into()),
    );
    cfg.insert(
        "socket_path".into(),
        Value::String(socket_path.to_string_lossy().into_owned()),
    );
    cfg.insert(
        "token_file".into(),
        Value::String(token_file.to_string_lossy().into_owned()),
    );
    cfg.insert("codec".into(), Value::String(codec.wire_name().into()));
    if let Some(sb) = slot_bytes {
        cfg.insert("slot_bytes".into(), Value::from(sb));
    }
    if let Some(ps) = pool_slots {
        cfg.insert("pool_slots".into(), Value::from(ps));
    }
    Value::Object(cfg).to_string()
}

/// Test-only direct supervisor for a private `shardiokv-daemon` child process.
/// Production launches always use [`start_owned`] through [`OwnedProcessLaunch`]
/// so daemon ownership is journaled before exec.
#[cfg(test)]
pub struct ShardioKvSupervisor {
    child: Option<Child>,
    plan: ShardioKvPlan,
    launch_token_hex: String,
    report: ShardioKvReadyReport,
}

/// SPEC §13.3: the per-launch token is never formatted.
#[cfg(test)]
impl fmt::Debug for ShardioKvSupervisor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShardioKvSupervisor")
            .field("pid", &self.child.as_ref().map(Child::id))
            .field("plan", &self.plan)
            .field("launch_token_hex", &crate::traits::redacted(true))
            .field("report", &self.report)
            .finish()
    }
}

#[cfg(test)]
impl ShardioKvSupervisor {
    /// Prepare the `0700` launch directory and `0600` token file, spawn
    /// `shardiokv-daemon`, and verify readiness with authenticated `HELLO` + `METRICS`.
    pub fn start(plan: ShardioKvPlan) -> Result<Self, ShardioKvError> {
        prepare_launch_filesystem(&plan)?;

        let launch_token_hex = generate_launch_token_hex()?;
        let token_path = plan.token_path();
        write_owner_only_token(&token_path, &launch_token_hex)?;

        let socket_path = plan.socket_path();
        remove_stale_file(&socket_path);

        let args = plan.render_daemon_args();
        let mut cmd = Command::new(&plan.daemon_bin);
        cmd.args(&args).stdin(Stdio::null());
        if let Some(devices) = &plan.cuda_visible_devices {
            cmd.env("CUDA_VISIBLE_DEVICES", devices);
        }
        if let Some(order) = &plan.cuda_device_order {
            cmd.env("CUDA_DEVICE_ORDER", order);
        }
        if let Some(log_path) = &plan.log {
            if let Ok(log_file) = OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(log_path)
            {
                let err_file = log_file.try_clone().ok();
                cmd.stdout(Stdio::from(log_file));
                if let Some(ef) = err_file {
                    cmd.stderr(Stdio::from(ef));
                } else {
                    cmd.stderr(Stdio::null());
                }
            } else {
                cmd.stdout(Stdio::null()).stderr(Stdio::null());
            }
        } else {
            cmd.stdout(Stdio::null()).stderr(Stdio::null());
        }
        let mut child = cmd.spawn().map_err(|e| {
            cleanup_plan_ephemeral_l2(&plan);
            remove_stale_file(&socket_path);
            remove_stale_file(&token_path);
            ShardioKvError::SpawnFailed(format!("{}: {e}", plan.daemon_bin.display()))
        })?;

        let report = match wait_for_ready(&mut child, &socket_path, &launch_token_hex, plan.codec) {
            Ok(report) => report,
            Err(err) => {
                terminate_child(&mut child, plan.stop_grace());
                cleanup_plan_ephemeral_l2(&plan);
                remove_stale_file(&socket_path);
                remove_stale_file(&token_path);
                return Err(err);
            }
        };

        Ok(Self {
            child: Some(child),
            plan,
            launch_token_hex,
            report,
        })
    }

    #[must_use]
    pub fn plan(&self) -> &ShardioKvPlan {
        &self.plan
    }

    #[must_use]
    pub fn report(&self) -> &ShardioKvReadyReport {
        &self.report
    }

    #[must_use]
    pub fn socket_path(&self) -> PathBuf {
        self.plan.socket_path()
    }

    #[must_use]
    pub fn token_path(&self) -> PathBuf {
        self.plan.token_path()
    }

    /// Child PID while running, or `None` after stop.
    #[must_use]
    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }

    /// Query live content-free metrics from the running daemon over UDS.
    pub fn probe_metrics(&self) -> Result<ShardioKvMetricsSnapshot, ShardioKvError> {
        let mut stream = UnixStream::connect(self.socket_path())?;
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        stream.set_write_timeout(Some(Duration::from_secs(2)))?;
        let _ = send_hello(&mut stream, &self.launch_token_hex, self.plan.codec)?;
        let metrics = send_metrics(&mut stream)?;
        Ok(metrics)
    }

    /// Synchronously purge all cached KV chunks belonging to a revoked `cache_salt` (ADR 0050).
    /// When peer pooling is enabled on this plan, propagates the purge synchronously to peers.
    pub fn purge_salt(&self, cache_salt: &[u8]) -> Result<u64, ShardioKvError> {
        let propagate = !self.plan.peers.is_empty();
        let mut stream = UnixStream::connect(self.socket_path())?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        let _ = send_hello(&mut stream, &self.launch_token_hex, self.plan.codec)?;
        send_purge(&mut stream, json!({ "salt": cache_salt }), propagate)
    }

    /// Synchronously purge all cached KV chunks from this deployment's daemon.
    /// When peer pooling is enabled on this plan, propagates the purge synchronously to peers.
    pub fn purge_all(&self) -> Result<u64, ShardioKvError> {
        let propagate = !self.plan.peers.is_empty();
        let mut stream = UnixStream::connect(self.socket_path())?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        let _ = send_hello(&mut stream, &self.launch_token_hex, self.plan.codec)?;
        send_purge(&mut stream, Value::String("all".into()), propagate)
    }

    /// Stop the daemon (`SIGTERM` -> grace -> `SIGKILL`), reap it, and remove
    /// the socket, launch token, and any ephemeral external L2 child directory.
    /// Idempotent: a second call (such as `Drop` after an explicit `stop()`) is
    /// a no-op so it never deletes a restarted daemon's active files.
    pub fn stop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        terminate_child(&mut child, self.plan.stop_grace());
        cleanup_plan_ephemeral_l2(&self.plan);
        remove_stale_file(&self.plan.socket_path());
        remove_stale_file(&self.plan.token_path());
    }
}

#[cfg(test)]
impl Drop for ShardioKvSupervisor {
    fn drop(&mut self) {
        self.stop();
    }
}

/// ADR 0059 / ADR 0060: start `shardiokv-daemon` as a journaled owned process
/// group via [`OwnedProcessLaunch::spawn_lmcache`], verify the measured cache
/// prefix fingerprint before spawning, prove UDS readiness (`HELLO` + `METRICS`)
/// including ZDR `retention: "memory_only"` attestation when required, and tear
/// down cleanly if readiness fails.
pub async fn start_owned(
    tools: Arc<dyn OwnedProcessLaunch>,
    incarnation: &str,
    plan: &ShardioKvPlan,
) -> Result<(Vec<ProcessIdentity>, ShardioKvReadyReport), RuntimeError> {
    if let Some(expected_fp) = plan.expected_build_fingerprint.clone() {
        let daemon_bin = plan.daemon_bin.clone();
        let connector_dir = plan.connector_dir.clone();
        let measured = tokio::task::spawn_blocking(move || {
            measure_cache_prefix(
                &daemon_bin,
                connector_dir.as_deref(),
                CacheBackend::ShardioKv,
            )
        })
        .await
        .map_err(|_| RuntimeError::Uncertain("cache profile measurement task failed".into()))?
        .map_err(|err| RuntimeError::LaunchFailed(format!("cache_profile_drifted: {err}")))?;
        if measured != expected_fp {
            return Err(RuntimeError::LaunchFailed(format!(
                "cache_profile_drifted: measured cache prefix fingerprint {measured} does not match expected {expected_fp}"
            )));
        }
    }

    let setup_plan = plan.clone();
    let launch_token_hex =
        tokio::task::spawn_blocking(move || -> Result<String, ShardioKvError> {
            prepare_launch_filesystem(&setup_plan)?;
            let token = generate_launch_token_hex()?;
            write_owner_only_token(&setup_plan.token_path(), &token)?;
            let sock_path = setup_plan.socket_path();
            remove_stale_file(&sock_path);
            Ok(token)
        })
        .await
        .map_err(|_| RuntimeError::Uncertain("shardiokv setup task failed".into()))?
        .map_err(|e| RuntimeError::LaunchFailed(format!("shardiokv setup: {e}")))?;

    let cmd = plan.render_daemon_command();
    let spawn_tools = tools.clone();
    let inc = incarnation.to_owned();
    let leader =
        match tokio::task::spawn_blocking(move || spawn_tools.spawn_lmcache(&inc, &cmd)).await {
            Ok(Ok(leader)) => leader,
            Ok(Err(err)) => {
                if matches!(err, RuntimeError::LaunchFailed(_)) {
                    let ephemeral_base = plan
                        .has_ephemeral_external_l2()
                        .then_some(plan.l2_dir_override.as_deref())
                        .flatten();
                    cleanup_launch_dir_with_ephemeral_l2(&plan.launch_dir, ephemeral_base);
                }
                return Err(err);
            }
            Err(_) => {
                return Err(RuntimeError::Uncertain(
                    "shardiokv spawn task failed".into(),
                ))
            }
        };

    let socket_path = plan.socket_path();
    let codec = plan.codec;
    let deadline = Instant::now() + READINESS_TIMEOUT;
    let ready_res: Result<ShardioKvReadyReport, String> = loop {
        let check_tools = tools.clone();
        let check_leader = leader.clone();
        let presence = tokio::task::spawn_blocking(move || check_tools.present(&check_leader))
            .await
            .unwrap_or(Presence::Unknown);
        if presence != Presence::Alive {
            let tail = plan
                .log
                .as_deref()
                .and_then(|p| p.to_str())
                .map(|p| crate::launch_failure::log_tail(Some(p)))
                .unwrap_or_default();
            break Err(if tail.is_empty() {
                "shardiokv-daemon exited before becoming ready".into()
            } else {
                format!("shardiokv-daemon exited before becoming ready; log tail:\n{tail}")
            });
        }
        let sock = socket_path.clone();
        let tok = launch_token_hex.clone();
        let probe = tokio::task::spawn_blocking(move || {
            let mut stream = UnixStream::connect(&sock)?;
            stream.set_read_timeout(Some(Duration::from_secs(2)))?;
            stream.set_write_timeout(Some(Duration::from_secs(2)))?;
            let hello = send_hello(&mut stream, &tok, codec)?;
            let metrics = send_metrics(&mut stream)?;
            Ok::<_, ShardioKvError>(ShardioKvReadyReport {
                protocol_version: hello.protocol_version,
                active_codec: hello.active_codec,
                l1_capacity_bytes: hello.l1_capacity_bytes,
                l2_enabled: hello.l2_enabled,
                l1_used_bytes: metrics.l1_used_bytes,
                retention: hello.retention,
                max_ttl_secs: hello.max_ttl_secs,
            })
        })
        .await;
        if let Ok(Ok(report)) = probe {
            if plan.memory_only_zdr
                && (report.retention.as_deref() != Some("memory_only")
                    || report.l2_enabled
                    || report.max_ttl_secs != plan.max_ttl_secs)
            {
                break Err(format!(
                    "shardiokv_zdr_unverified: daemon did not attest retention=memory_only \
                     without L2 and expected max_ttl_secs={:?} (got retention={:?}, \
                     l2_enabled={}, max_ttl_secs={:?})",
                    plan.max_ttl_secs, report.retention, report.l2_enabled, report.max_ttl_secs
                ));
            }
            break Ok(report);
        }
        if Instant::now() >= deadline {
            break Err(format!(
                "shardiokv-daemon did not answer HELLO+METRICS within {}s",
                READINESS_TIMEOUT.as_secs()
            ));
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    };

    match ready_res {
        Ok(report) => Ok((vec![leader], report)),
        Err(msg) => {
            let stop_tools = tools.clone();
            let stop_leader = leader.clone();
            let stop_grace = plan.stop_grace();
            let stopped_ok = tokio::task::spawn_blocking(move || {
                let stopped = stop_tools.stop_group(std::slice::from_ref(&stop_leader), stop_grace);
                if stopped.is_ok() {
                    let _ = stop_tools.depart_lmcache(std::slice::from_ref(&stop_leader));
                    true
                } else {
                    false
                }
            })
            .await
            .unwrap_or(false);
            // Preserve the launch directory and external ephemeral L2 directory if
            // termination was not verified so a still-running daemon's state is never unlinked.
            if stopped_ok {
                let ephemeral_base = plan
                    .has_ephemeral_external_l2()
                    .then_some(plan.l2_dir_override.as_deref())
                    .flatten();
                cleanup_launch_dir_with_ephemeral_l2(&plan.launch_dir, ephemeral_base);
            }
            Err(RuntimeError::LaunchFailed(format!(
                "shardiokv_unavailable: {msg}"
            )))
        }
    }
}

/// Returns `true` when the supervised `shardiokv-daemon` leader has exited.
pub async fn daemon_gone(tools: &Arc<dyn OwnedProcessLaunch>, members: &[ProcessIdentity]) -> bool {
    let Some(leader) = members.first().cloned() else {
        return false;
    };
    let check_tools = tools.clone();
    tokio::task::spawn_blocking(move || check_tools.present(&leader))
        .await
        .unwrap_or(Presence::Unknown)
        == Presence::Gone
}

/// Synchronously purge a revoked `cache_salt` against a running `shardiokv` daemon
/// identified by its private launch directory (ADR 0050 / ADR 0059).
pub fn purge_salt_on_launch_dir(
    launch_dir: &Path,
    codec: ShardioKvCodec,
    cache_salt: &[u8],
) -> Result<u64, ShardioKvError> {
    let token_hex = fs::read_to_string(launch_dir.join(TOKEN_FILE))?
        .trim()
        .to_owned();
    let mut stream = UnixStream::connect(socket_path_for_launch_dir(launch_dir))?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let _ = send_hello(&mut stream, &token_hex, codec)?;
    send_purge(&mut stream, json!({ "salt": cache_salt }), false)
}

/// ADR 0059 A3: synchronously purge all cached KV chunks from a running
/// `shardiokv` daemon identified by its private launch directory before `Stop`
/// teardown (`SIGTERM`). Enforces a single overall 3-second deadline across
/// `HELLO` and `PURGE` so a stuck daemon never starves the termination budget.
pub fn purge_all_on_launch_dir(
    launch_dir: &Path,
    codec: ShardioKvCodec,
    propagate: bool,
) -> Result<u64, ShardioKvError> {
    let deadline = Instant::now() + Duration::from_secs(3);
    let apply_remaining = |stream: &UnixStream| -> Result<(), ShardioKvError> {
        let rem = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| {
                ShardioKvError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "shardiokv pre-stop purge deadline exceeded",
                ))
            })?;
        stream.set_read_timeout(Some(rem))?;
        stream.set_write_timeout(Some(rem))?;
        Ok(())
    };
    let token_hex = fs::read_to_string(launch_dir.join(TOKEN_FILE))?
        .trim()
        .to_owned();
    let mut stream = UnixStream::connect(socket_path_for_launch_dir(launch_dir))?;
    apply_remaining(&stream)?;
    let _ = send_hello(&mut stream, &token_hex, codec)?;
    apply_remaining(&stream)?;
    send_purge(&mut stream, Value::String("all".into()), propagate)
}

fn prepare_launch_filesystem(plan: &ShardioKvPlan) -> Result<(), ShardioKvError> {
    ensure_owner_only_dir(&plan.launch_dir)?;
    let socket_path = plan.socket_path();
    if let Some(sock_dir) = socket_path.parent() {
        ensure_owner_only_dir(sock_dir)?;
    }
    if let Some(peer_tok) = &plan.peer_token_file {
        verify_owner_only_token_file(peer_tok)?;
    }
    if let Some(cert) = &plan.peer_tls_cert {
        verify_regular_pem_file("peer TLS certificate", cert)?;
    }
    if let Some(key) = &plan.peer_tls_key {
        verify_owner_only_key_file(key)?;
    }
    if let Some(ca) = &plan.peer_tls_ca {
        verify_regular_pem_file("peer TLS CA", ca)?;
    }
    if let Some(l2_dir) = plan.l2_dir() {
        if let Some(base_override) = &plan.l2_dir_override {
            // Never silently chmod an existing user-specified L2 directory, and
            // refuse any path (or symlink alias) that overlaps the launch or socket dir.
            ensure_strict_owner_only_dir(base_override)?;
            validate_no_path_overlap(&plan.launch_dir, &socket_path, base_override)?;
            if !plan.l2_durable {
                // Require exclusive creation (never accept a pre-existing directory)
                // inside the validated explicit base. Cleanup derives this exact child
                // path from the persisted `EffectiveDeployment` base without trusting
                // any path stored on disk or relying on process-local memory.
                DirBuilder::new().mode(0o700).create(&l2_dir).map_err(|e| {
                    ShardioKvError::InvalidLaunchDir(format!(
                        "ephemeral l2 child directory {} could not be created exclusively: {e}",
                        l2_dir.display()
                    ))
                })?;
                let child_meta = fs::symlink_metadata(&l2_dir)?;
                if child_meta.file_type().is_symlink()
                    || !child_meta.is_dir()
                    || child_meta.uid() != geteuid().as_raw()
                {
                    return Err(ShardioKvError::InvalidLaunchDir(format!(
                        "{} is not an owner-only real directory",
                        l2_dir.display()
                    )));
                }
                if child_meta.permissions().mode() & 0o7777 != 0o700 {
                    fs::set_permissions(&l2_dir, fs::Permissions::from_mode(0o700))?;
                }
                validate_no_path_overlap(&plan.launch_dir, &socket_path, &l2_dir)?;
            }
        } else {
            ensure_owner_only_dir(&l2_dir)?;
        }
    }
    Ok(())
}

fn validate_no_path_overlap(
    launch_dir: &Path,
    socket_path: &Path,
    l2_dir: &Path,
) -> Result<(), ShardioKvError> {
    let canon_launch = fs::canonicalize(launch_dir)?;
    let canon_l2 = fs::canonicalize(l2_dir)?;
    if canon_l2 == canon_launch
        || canon_l2.starts_with(&canon_launch)
        || canon_launch.starts_with(&canon_l2)
    {
        return Err(ShardioKvError::InvalidLaunchDir(format!(
            "explicit l2_dir {} overlaps launch directory {}",
            l2_dir.display(),
            launch_dir.display()
        )));
    }
    if let Some(sock_dir) = socket_path.parent() {
        let canon_sock = fs::canonicalize(sock_dir)?;
        if canon_l2 == canon_sock
            || canon_l2.starts_with(&canon_sock)
            || canon_sock.starts_with(&canon_l2)
        {
            return Err(ShardioKvError::InvalidLaunchDir(format!(
                "explicit l2_dir {} overlaps runtime socket directory {}",
                l2_dir.display(),
                sock_dir.display()
            )));
        }
    }
    Ok(())
}

/// Validate or create a user-specified external directory without modifying
/// permissions on an existing directory (fails closed on symlinks, wrong owner,
/// or any mode other than `0700`).
fn ensure_strict_owner_only_dir(dir: &Path) -> Result<(), ShardioKvError> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(ShardioKvError::InvalidLaunchDir(format!(
                "{} must not be a symlink",
                dir.display()
            )));
        }
        if !meta.is_dir() {
            return Err(ShardioKvError::InvalidLaunchDir(format!(
                "{} is not a directory",
                dir.display()
            )));
        }
        if meta.uid() != geteuid().as_raw() {
            return Err(ShardioKvError::InvalidLaunchDir(format!(
                "{} is not owned by the current user",
                dir.display()
            )));
        }
        let mode = meta.permissions().mode() & 0o7777;
        if mode != 0o700 {
            return Err(ShardioKvError::InvalidLaunchDir(format!(
                "{} must have mode 0700 (found {:04o}); refusing to modify permissions on explicit l2_dir",
                dir.display(),
                mode
            )));
        }
        return Ok(());
    }

    DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != geteuid().as_raw() {
        return Err(ShardioKvError::InvalidLaunchDir(format!(
            "{} is not an owner-only real directory",
            dir.display()
        )));
    }
    let mode = meta.permissions().mode() & 0o7777;
    if mode != 0o700 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn open_nofollow_regular_metadata(
    label: &str,
    path: &Path,
) -> Result<fs::Metadata, ShardioKvError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(OFlag::O_NOFOLLOW.bits() | OFlag::O_NONBLOCK.bits())
        .open(path)
        .map_err(|e| {
            let detail = if e.raw_os_error() == Some(nix::errno::Errno::ELOOP as i32) {
                format!("{label} {} must not be a symlink", path.display())
            } else {
                format!("{label} {} cannot be opened: {e}", path.display())
            };
            ShardioKvError::InvalidPeerFile(detail)
        })?;
    let meta = file.metadata().map_err(|e| {
        ShardioKvError::InvalidPeerFile(format!("{label} {} cannot be stat'd: {e}", path.display()))
    })?;
    if !meta.file_type().is_file() {
        return Err(ShardioKvError::InvalidPeerFile(format!(
            "{label} {} must be a regular non-symlink file",
            path.display()
        )));
    }
    Ok(meta)
}

fn verify_owner_only_token_file(path: &Path) -> Result<(), ShardioKvError> {
    let meta = open_nofollow_regular_metadata("peer token file", path)?;
    if meta.uid() != geteuid().as_raw() {
        return Err(ShardioKvError::InvalidPeerFile(format!(
            "peer token file {} must be owned by the current user",
            path.display()
        )));
    }
    let mode = meta.permissions().mode() & 0o7777;
    if mode != 0o600 {
        return Err(ShardioKvError::InvalidPeerFile(format!(
            "peer token file {} must have exact mode 0600 (found {:04o})",
            path.display(),
            mode
        )));
    }
    if meta.len() == 0 {
        return Err(ShardioKvError::InvalidPeerFile(format!(
            "peer token file {} must not be empty",
            path.display()
        )));
    }
    Ok(())
}

const MAX_TLS_PEM_BYTES: u64 = 4 * 1024 * 1024;

fn verify_owner_only_key_file(path: &Path) -> Result<(), ShardioKvError> {
    let meta = open_nofollow_regular_metadata("peer TLS private key", path)?;
    if meta.uid() != geteuid().as_raw() {
        return Err(ShardioKvError::InvalidPeerFile(format!(
            "peer TLS private key {} must be owned by the current user",
            path.display()
        )));
    }
    let mode = meta.permissions().mode() & 0o7777;
    if !matches!(mode, 0o600 | 0o400) {
        return Err(ShardioKvError::InvalidPeerFile(format!(
            "peer TLS private key {} must have exact mode 0600 or 0400 (found {:04o})",
            path.display(),
            mode
        )));
    }
    if meta.len() == 0 || meta.len() > MAX_TLS_PEM_BYTES {
        return Err(ShardioKvError::InvalidPeerFile(format!(
            "peer TLS private key {} must be between 1 and {MAX_TLS_PEM_BYTES} bytes",
            path.display()
        )));
    }
    Ok(())
}

fn verify_regular_pem_file(label: &str, path: &Path) -> Result<(), ShardioKvError> {
    let meta = open_nofollow_regular_metadata(label, path)?;
    let euid = geteuid().as_raw();
    if meta.uid() != 0 && meta.uid() != euid {
        return Err(ShardioKvError::InvalidPeerFile(format!(
            "{label} {} must be owned by root or the current user (uid {})",
            path.display(),
            meta.uid()
        )));
    }
    let mode = meta.permissions().mode() & 0o7777;
    if (mode & 0o022) != 0 {
        return Err(ShardioKvError::InvalidPeerFile(format!(
            "{label} {} must not be group- or world-writable (found {:04o})",
            path.display(),
            mode
        )));
    }
    if meta.len() == 0 || meta.len() > MAX_TLS_PEM_BYTES {
        return Err(ShardioKvError::InvalidPeerFile(format!(
            "{label} {} must be between 1 and {MAX_TLS_PEM_BYTES} bytes",
            path.display()
        )));
    }
    Ok(())
}

fn ensure_owner_only_dir(dir: &Path) -> Result<(), ShardioKvError> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(ShardioKvError::InvalidLaunchDir(format!(
                "{} must not be a symlink",
                dir.display()
            )));
        }
        if !meta.is_dir() {
            return Err(ShardioKvError::InvalidLaunchDir(format!(
                "{} is not a directory",
                dir.display()
            )));
        }
    } else {
        DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }

    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(ShardioKvError::InvalidLaunchDir(format!(
            "{} is not a real directory",
            dir.display()
        )));
    }
    if meta.uid() != geteuid().as_raw() {
        return Err(ShardioKvError::InvalidLaunchDir(format!(
            "{} is not owned by the current user",
            dir.display()
        )));
    }
    if meta.permissions().mode() & 0o7777 != 0o700 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn generate_launch_token_hex() -> Result<String, ShardioKvError> {
    let mut buf = [0u8; 32];
    let mut f = File::open("/dev/urandom")?;
    f.read_exact(&mut buf)?;
    Ok(hex::encode(buf))
}

fn write_owner_only_token(path: &Path, token_hex: &str) -> Result<(), ShardioKvError> {
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(OFlag::O_NOFOLLOW.bits())
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != geteuid().as_raw() {
        return Err(ShardioKvError::InvalidLaunchDir(format!(
            "{} is not a regular file owned by the current user",
            path.display()
        )));
    }
    if meta.permissions().mode() & 0o7777 != 0o600 {
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(token_hex.as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

fn remove_stale_file(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if !meta.is_dir() {
            let _ = fs::remove_file(path);
        }
    }
}

#[cfg(test)]
fn terminate_child(child: &mut Child, grace: Duration) {
    if let Ok(Some(_)) = child.try_wait() {
        return;
    }
    let raw_pid = child.id();
    if let Ok(pid_i32) = i32::try_from(raw_pid) {
        if pid_i32 > 1 {
            let _ = kill(Pid::from_raw(pid_i32), Signal::SIGTERM);
        }
    }
    let deadline = Instant::now() + grace;
    while Instant::now() < deadline {
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
fn wait_for_ready(
    child: &mut Child,
    socket_path: &Path,
    token_hex: &str,
    codec: ShardioKvCodec,
) -> Result<ShardioKvReadyReport, ShardioKvError> {
    let deadline = Instant::now() + READINESS_TIMEOUT;
    loop {
        if let Some(status) = child.try_wait()? {
            return Err(ShardioKvError::ExitedEarly(status.code()));
        }
        if let Ok(mut stream) = UnixStream::connect(socket_path) {
            stream.set_read_timeout(Some(Duration::from_secs(2)))?;
            stream.set_write_timeout(Some(Duration::from_secs(2)))?;
            let hello = send_hello(&mut stream, token_hex, codec)?;
            let metrics = send_metrics(&mut stream)?;
            return Ok(ShardioKvReadyReport {
                protocol_version: hello.protocol_version,
                active_codec: hello.active_codec,
                l1_capacity_bytes: hello.l1_capacity_bytes,
                l2_enabled: hello.l2_enabled,
                l1_used_bytes: metrics.l1_used_bytes,
                retention: hello.retention,
                max_ttl_secs: hello.max_ttl_secs,
            });
        }
        if Instant::now() >= deadline {
            return Err(ShardioKvError::ReadinessTimeout);
        }
        thread::sleep(Duration::from_millis(25));
    }
}

fn send_frame(stream: &mut UnixStream, body: &Value) -> Result<Value, ShardioKvError> {
    let payload = serde_json::to_vec(body)
        .map_err(|e| ShardioKvError::Protocol(format!("serialize request: {e}")))?;
    let len = u32::try_from(payload.len())
        .map_err(|_| ShardioKvError::Protocol("request exceeds u32 frame limit".into()))?;
    stream.write_all(&len.to_le_bytes())?;
    stream.write_all(&payload)?;
    stream.flush()?;

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr)?;
    let resp_len = u32::from_le_bytes(hdr) as usize;
    if resp_len == 0 || resp_len > MAX_FRAME_BYTES {
        return Err(ShardioKvError::Protocol(format!(
            "invalid response frame length: {resp_len}"
        )));
    }
    let mut resp_buf = vec![0u8; resp_len];
    stream.read_exact(&mut resp_buf)?;
    let resp: Value = serde_json::from_slice(&resp_buf)
        .map_err(|e| ShardioKvError::Protocol(format!("invalid response JSON: {e}")))?;
    if resp.get("status").and_then(Value::as_str) == Some("error") {
        let code = resp
            .get("code")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let msg = resp
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("error");
        return Err(ShardioKvError::Protocol(format!("{code}: {msg}")));
    }
    Ok(resp)
}

#[derive(Debug)]
struct HelloAckFields {
    protocol_version: u32,
    active_codec: String,
    l1_capacity_bytes: u64,
    l2_enabled: bool,
    retention: Option<String>,
    max_ttl_secs: Option<u64>,
}

fn send_hello(
    stream: &mut UnixStream,
    token_hex: &str,
    codec: ShardioKvCodec,
) -> Result<HelloAckFields, ShardioKvError> {
    let zero_digest = [0u8; 32];
    let req = json!({
        "op": "hello",
        "protocol_version": PROTOCOL_VERSION,
        "launch_token_hex": token_hex,
        "engine_id": "keystone-supervisor-probe",
        "layout": {
            "engine_kind": "keystone",
            "dtype": "bf16",
            "layout_tag": "PROBE",
            "tp_size": 1,
            "kv_rank": 0,
            "head_dim": 128,
            "n_kv_heads": 8,
        },
        "preferred_codec": codec.wire_name(),
        "calib_digest": zero_digest,
    });
    let resp = send_frame(stream, &req)?;
    if resp.get("status").and_then(Value::as_str) != Some("hello_ack") {
        return Err(ShardioKvError::Protocol(format!(
            "expected hello_ack, got {resp}"
        )));
    }
    let protocol_version = resp
        .get("protocol_version")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| ShardioKvError::Protocol("missing protocol_version in hello_ack".into()))?;
    if protocol_version != PROTOCOL_VERSION {
        return Err(ShardioKvError::Protocol(format!(
            "unexpected protocol version {protocol_version}"
        )));
    }
    let active_codec = resp
        .get("active_codec")
        .and_then(Value::as_str)
        .ok_or_else(|| ShardioKvError::Protocol("missing active_codec in hello_ack".into()))?
        .to_owned();
    let l1_capacity_bytes = resp
        .get("l1_capacity_bytes")
        .and_then(Value::as_u64)
        .ok_or_else(|| ShardioKvError::Protocol("missing l1_capacity_bytes in hello_ack".into()))?;
    let l2_enabled = resp
        .get("l2_enabled")
        .and_then(Value::as_bool)
        .ok_or_else(|| ShardioKvError::Protocol("missing l2_enabled in hello_ack".into()))?;
    let retention = resp
        .get("retention")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let max_ttl_secs = resp.get("max_ttl_secs").and_then(Value::as_u64);
    Ok(HelloAckFields {
        protocol_version,
        active_codec,
        l1_capacity_bytes,
        l2_enabled,
        retention,
        max_ttl_secs,
    })
}

fn send_purge(
    stream: &mut UnixStream,
    scope: Value,
    propagate: bool,
) -> Result<u64, ShardioKvError> {
    let req = if propagate {
        json!({ "op": "purge", "scope": scope, "propagate": true })
    } else {
        json!({ "op": "purge", "scope": scope })
    };
    let resp = send_frame(stream, &req)?;
    parse_purge_response(&resp, propagate)
}

fn parse_purge_response(resp: &Value, propagate: bool) -> Result<u64, ShardioKvError> {
    if resp.get("status").and_then(Value::as_str) != Some("purged") {
        return Err(ShardioKvError::Protocol(format!(
            "expected purged response, got {resp}"
        )));
    }
    if propagate {
        match resp.get("failed_peers") {
            None => {}
            Some(Value::Array(arr)) => {
                if !arr.is_empty() {
                    let peers: Vec<String> = arr
                        .iter()
                        .map(|v| {
                            v.as_str()
                                .map(str::to_owned)
                                .unwrap_or_else(|| v.to_string())
                        })
                        .collect();
                    return Err(ShardioKvError::Protocol(format!(
                        "purge propagation failed on peers: {}",
                        peers.join(", ")
                    )));
                }
            }
            Some(other) => {
                return Err(ShardioKvError::Protocol(format!(
                    "malformed purged.failed_peers (expected array): {other}"
                )));
            }
        }
    }
    resp.get("chunks_removed")
        .and_then(Value::as_u64)
        .ok_or_else(|| ShardioKvError::Protocol("missing purged.chunks_removed".into()))
}

fn send_metrics(stream: &mut UnixStream) -> Result<ShardioKvMetricsSnapshot, ShardioKvError> {
    let resp = send_frame(stream, &json!({ "op": "metrics" }))?;
    if resp.get("status").and_then(Value::as_str) != Some("metrics") {
        return Err(ShardioKvError::Protocol(format!(
            "expected metrics response, got {resp}"
        )));
    }
    let get_u64 = |field: &str| {
        resp.get(field)
            .and_then(Value::as_u64)
            .ok_or_else(|| ShardioKvError::Protocol(format!("missing metrics.{field}")))
    };
    Ok(ShardioKvMetricsSnapshot {
        l1_used_bytes: get_u64("l1_used_bytes")?,
        l1_capacity_bytes: get_u64("l1_capacity_bytes")?,
        l2_used_bytes: get_u64("l2_used_bytes")?,
        raw_bytes_stored: get_u64("raw_bytes_stored")?,
        compressed_bytes_stored: get_u64("compressed_bytes_stored")?,
        lookup_hits: get_u64("lookup_hits")?,
        lookup_misses: get_u64("lookup_misses")?,
        evictions_total: get_u64("evictions_total")?,
        quota_rejections_total: get_u64("quota_rejections_total")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use keystone_config::shardiokv::ShardioKvMode;

    #[test]
    fn vllm_kv_transfer_config_renders_valid_json_without_token_value() {
        let rendered = vllm_kv_transfer_config(
            Path::new("/run/keystone/skv/shardiokv.sock"),
            Path::new("/run/keystone/skv/launch.token"),
            ShardioKvCodec::Turboquant35,
            4,
        );
        let parsed: Value = serde_json::from_str(&rendered).unwrap();
        assert_eq!(parsed["kv_connector"], "ShardioKVConnector");
        assert_eq!(
            parsed["kv_connector_module_path"],
            "shardiokv_vllm.connector"
        );
        assert_eq!(parsed["kv_role"], "kv_both");
        assert_eq!(
            parsed["kv_connector_extra_config"]["socket_path"],
            "/run/keystone/skv/shardiokv.sock"
        );
        assert_eq!(
            parsed["kv_connector_extra_config"]["token_file"],
            "/run/keystone/skv/launch.token"
        );
        assert_eq!(parsed["kv_connector_extra_config"]["codec"], "TurboQuant35");
        assert_eq!(parsed["kv_connector_extra_config"]["chunk_blocks"], 4);
    }

    #[test]
    fn sglang_hicache_config_renders_valid_json_without_token_value() {
        let rendered = sglang_hicache_config(
            Path::new("/run/keystone/skv/shardiokv.sock"),
            Path::new("/run/keystone/skv/launch.token"),
            ShardioKvCodec::Kvtc,
            Some(65536),
            Some(64),
        );
        let parsed: Value = serde_json::from_str(&rendered).unwrap();
        assert_eq!(parsed["backend_name"], "shardiokv");
        assert_eq!(parsed["module_path"], "shardiokv_sglang.hicache");
        assert_eq!(parsed["class_name"], "ShardioHiCacheStorage");
        assert_eq!(parsed["codec"], "KvtcPerLayer");
        assert_eq!(parsed["slot_bytes"], 65536);
        assert_eq!(parsed["pool_slots"], 64);
    }

    #[test]
    fn daemon_args_never_contain_launch_token_and_include_optional_flags() {
        let eff = EffectiveShardioKv {
            mode: ShardioKvMode::On,
            codec: ShardioKvCodec::Kvtc,
            pool_mib: 512,
            per_salt_mib: Some(256),
            chunk_blocks: 4,
            l2_disk: true,
            l2_max_mib: Some(2048),
            l2_durable: true,
            l2_dir: Some("/nvme/keystone-skv".into()),
            peer_listen: Some("10.0.0.1:19850".into()),
            peers: vec!["10.0.0.2:19850".into()],
            peer_token_file: Some("/etc/keystone/peer.token".into()),
            peer_timeout_ms: Some(1500),
            peer_promote: false,
            peer_tls_cert: Some("/etc/keystone/skv-node.crt".into()),
            peer_tls_key: Some("/etc/keystone/skv-node.key".into()),
            peer_tls_ca: Some("/etc/keystone/skv-ca.crt".into()),
            peer_tls_server_name: Some("skv-peer.internal".into()),
            calib_path: Some("/var/lib/keystone/qwen3.skvcalib".into()),
            daemon_bin: Some("/usr/local/bin/shardiokv".into()),
        };
        let plan = ShardioKvPlan::from_effective(&eff, PathBuf::from("/tmp/skv-test"));
        assert_eq!(plan.stop_grace(), DURABLE_STOP_GRACE);
        let args = plan.render_daemon_args();
        assert!(args
            .windows(2)
            .any(|w| w == ["--token-file", "/tmp/skv-test/launch.token"]));
        assert!(args.windows(2).any(|w| w == ["--l1-mib", "512"]));
        assert!(args.windows(2).any(|w| w == ["--per-salt-mib", "256"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["--l2-dir", "/nvme/keystone-skv"]));
        assert!(args.windows(2).any(|w| w == ["--l2-max-mib", "2048"]));
        assert!(args.iter().any(|a| a == "--l2-durable"));
        assert!(args
            .windows(2)
            .any(|w| w == ["--peer-listen", "10.0.0.1:19850"]));
        assert!(args.windows(2).any(|w| w == ["--peer", "10.0.0.2:19850"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["--peer-tls-cert", "/etc/keystone/skv-node.crt"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["--peer-tls-key", "/etc/keystone/skv-node.key"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["--peer-tls-ca", "/etc/keystone/skv-ca.crt"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["--peer-tls-server-name", "skv-peer.internal"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["--peer-token-file", "/etc/keystone/peer.token"]));
        assert!(args.windows(2).any(|w| w == ["--peer-timeout-ms", "1500"]));
        assert!(args.iter().any(|a| a == "--no-peer-promote"));
        assert!(args.windows(2).any(|w| w == ["--codec", "kvtc"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["--kvtc-calib", "/var/lib/keystone/qwen3.skvcalib"]));
        assert!(args.windows(2).any(|w| w == ["--retention", "standard"]));
        assert!(!args.iter().any(|a| a.contains("launch_token_hex")));
    }

    #[test]
    fn durable_l2_dir_sanitizes_deployment_and_instance_identity() {
        let log_dir = Path::new("/var/log/keystone");
        assert_eq!(
            durable_l2_dir(log_dir, "dep-chat_01", 0),
            PathBuf::from("/var/log/keystone/shardiokv-durable/dep-chat_01/i0")
        );
        assert_ne!(
            durable_l2_dir(log_dir, "dep-chat_01", 0),
            durable_l2_dir(log_dir, "dep-chat_01", 1)
        );
        // Two-level `<deployment>/i<instance>` avoids suffix collisions.
        assert_ne!(
            durable_l2_dir(log_dir, "dep-i0", 0),
            durable_l2_dir(log_dir, "dep", 0)
        );
        let escaped = durable_l2_dir(log_dir, "../escape/id", 2);
        assert!(escaped.starts_with(log_dir.join(DURABLE_L2_PARENT)));
        assert_eq!(escaped.file_name().and_then(|s| s.to_str()), Some("i2"));
        assert_eq!(
            escaped.parent().and_then(Path::parent),
            Some(log_dir.join(DURABLE_L2_PARENT).as_path())
        );
    }

    #[test]
    fn peer_tls_files_enforce_owner_only_key_modes_and_reject_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let launch_dir = tmp.path().join("launch-tls");
        let tok = tmp.path().join("peer.token");
        let key = tmp.path().join("node.key");
        let cert = tmp.path().join("node.crt");
        let ca = tmp.path().join("ca.crt");
        write_owner_only_token(&tok, &"ab".repeat(32)).unwrap();
        fs::write(&key, b"-----BEGIN PRIVATE KEY-----\n").unwrap();
        fs::write(&cert, b"-----BEGIN CERTIFICATE-----\n").unwrap();
        fs::write(&ca, b"-----BEGIN CERTIFICATE-----\n").unwrap();
        fs::set_permissions(&cert, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&ca, fs::Permissions::from_mode(0o644)).unwrap();

        let base_plan = ShardioKvPlan {
            daemon_bin: PathBuf::from(DEFAULT_DAEMON_BIN),
            launch_dir: launch_dir.clone(),
            codec: ShardioKvCodec::Fp8,
            pool_mib: 64,
            per_salt_mib: None,
            chunk_blocks: 4,
            l2_disk: false,
            l2_max_mib: None,
            l2_durable: false,
            l2_dir_override: None,
            peer_listen: Some("127.0.0.1:19850".into()),
            peers: vec!["127.0.0.1:19851".into()],
            peer_token_file: Some(tok),
            peer_timeout_ms: Some(1500),
            peer_promote: true,
            peer_tls_cert: Some(cert.clone()),
            peer_tls_key: Some(key.clone()),
            peer_tls_ca: Some(ca.clone()),
            peer_tls_server_name: Some("skv_node.internal".into()),
            calib_path: None,
            connector_dir: None,
            expected_build_fingerprint: None,
            memory_only_zdr: false,
            max_ttl_secs: None,
            log: None,
            cuda_visible_devices: None,
            cuda_device_order: None,
            kvtc_device: Some("cpu".into()),
        };

        // End-to-end pre-spawn wiring through `prepare_launch_filesystem`:
        // exact 0600 and 0400 modes are accepted for peer_tls_key.
        for ok_mode in [0o600u32, 0o400u32] {
            fs::set_permissions(&key, fs::Permissions::from_mode(ok_mode)).unwrap();
            prepare_launch_filesystem(&base_plan).unwrap();
        }
        // Loose, executable, and special-bit modes are rejected by `prepare_launch_filesystem`.
        for bad_mode in [0o644u32, 0o700u32, 0o500u32, 0o1600u32] {
            fs::set_permissions(&key, fs::Permissions::from_mode(bad_mode)).unwrap();
            assert!(
                prepare_launch_filesystem(&base_plan).is_err(),
                "expected mode {bad_mode:04o} to be rejected by prepare_launch_filesystem"
            );
        }
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();

        // Symlinked key, cert, and CA are rejected through `prepare_launch_filesystem`.
        let key_link = tmp.path().join("key.link");
        let cert_link = tmp.path().join("cert.link");
        let ca_link = tmp.path().join("ca.link");
        std::os::unix::fs::symlink(&key, &key_link).unwrap();
        std::os::unix::fs::symlink(&cert, &cert_link).unwrap();
        std::os::unix::fs::symlink(&ca, &ca_link).unwrap();
        assert!(prepare_launch_filesystem(&ShardioKvPlan {
            peer_tls_key: Some(key_link),
            ..base_plan.clone()
        })
        .is_err());
        assert!(prepare_launch_filesystem(&ShardioKvPlan {
            peer_tls_cert: Some(cert_link),
            ..base_plan.clone()
        })
        .is_err());
        assert!(prepare_launch_filesystem(&ShardioKvPlan {
            peer_tls_ca: Some(ca_link),
            ..base_plan.clone()
        })
        .is_err());

        // Empty PEM, directory, and named FIFO (`O_NONBLOCK` non-blocking check) are rejected.
        let empty_pem = tmp.path().join("empty.crt");
        fs::write(&empty_pem, b"").unwrap();
        assert!(prepare_launch_filesystem(&ShardioKvPlan {
            peer_tls_cert: Some(empty_pem),
            ..base_plan.clone()
        })
        .is_err());
        assert!(prepare_launch_filesystem(&ShardioKvPlan {
            peer_tls_ca: Some(tmp.path().to_path_buf()),
            ..base_plan.clone()
        })
        .is_err());

        // Group-writable or world-writable cert and CA bundles are rejected.
        for bad_mode in [0o664u32, 0o646u32, 0o666u32] {
            fs::set_permissions(&ca, fs::Permissions::from_mode(bad_mode)).unwrap();
            let err = prepare_launch_filesystem(&base_plan).unwrap_err();
            assert!(
                matches!(err, ShardioKvError::InvalidPeerFile(_)),
                "expected InvalidPeerFile for CA mode {bad_mode:04o}, got {err:?}"
            );
        }
        fs::set_permissions(&ca, fs::Permissions::from_mode(0o644)).unwrap();

        for bad_mode in [0o660u32, 0o646u32] {
            fs::set_permissions(&cert, fs::Permissions::from_mode(bad_mode)).unwrap();
            let err = prepare_launch_filesystem(&base_plan).unwrap_err();
            assert!(
                matches!(err, ShardioKvError::InvalidPeerFile(_)),
                "expected InvalidPeerFile for cert mode {bad_mode:04o}, got {err:?}"
            );
        }
        fs::set_permissions(&cert, fs::Permissions::from_mode(0o644)).unwrap();

        // Standard non-writable modes (0644, 0640, 0444) are accepted for CA and cert.
        for ok_mode in [0o644u32, 0o640u32, 0o444u32] {
            fs::set_permissions(&ca, fs::Permissions::from_mode(ok_mode)).unwrap();
            fs::set_permissions(&cert, fs::Permissions::from_mode(ok_mode)).unwrap();
            prepare_launch_filesystem(&base_plan).unwrap();
        }
        fs::set_permissions(&ca, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&cert, fs::Permissions::from_mode(0o644)).unwrap();

        let fifo_path = tmp.path().join("peer.fifo");
        nix::unistd::mkfifo(&fifo_path, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        assert!(matches!(
            prepare_launch_filesystem(&ShardioKvPlan {
                peer_tls_ca: Some(fifo_path),
                ..base_plan
            }),
            Err(ShardioKvError::InvalidPeerFile(_))
        ));
    }

    #[test]
    fn refuses_loose_peer_token_file_permissions() {
        let tmp = tempfile::tempdir().unwrap();
        let tok = tmp.path().join("peer.token");
        fs::write(&tok, format!("{}\n", "a".repeat(64))).unwrap();
        for bad_mode in [0o644, 0o700, 0o400] {
            fs::set_permissions(&tok, fs::Permissions::from_mode(bad_mode)).unwrap();
            let err = verify_owner_only_token_file(&tok).unwrap_err();
            assert!(
                matches!(err, ShardioKvError::InvalidPeerFile(_)),
                "expected refusal for mode {bad_mode:04o}"
            );
        }

        fs::set_permissions(&tok, fs::Permissions::from_mode(0o600)).unwrap();
        verify_owner_only_token_file(&tok).unwrap();

        // Empty peer token file is refused pre-spawn.
        let empty_tok = tmp.path().join("empty.token");
        fs::write(&empty_tok, b"").unwrap();
        fs::set_permissions(&empty_tok, fs::Permissions::from_mode(0o600)).unwrap();
        let err = verify_owner_only_token_file(&empty_tok).unwrap_err();
        assert!(matches!(err, ShardioKvError::InvalidPeerFile(_)));
    }

    #[test]
    fn strict_l2_dir_refuses_unsafe_mode_without_chmod_and_rejects_overlap() {
        let tmp = tempfile::tempdir().unwrap();
        let launch_dir = tmp.path().join("launch");
        ensure_owner_only_dir(&launch_dir).unwrap();

        // Existing 0755 explicit l2_dir must be refused WITHOUT changing its permissions.
        let unsafe_dir = tmp.path().join("shared-l2");
        fs::create_dir(&unsafe_dir).unwrap();
        fs::set_permissions(&unsafe_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let err = ensure_strict_owner_only_dir(&unsafe_dir).unwrap_err();
        assert!(matches!(err, ShardioKvError::InvalidLaunchDir(_)));
        let mode_after = fs::symlink_metadata(&unsafe_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode_after, 0o755,
            "must never chmod an existing explicit l2_dir"
        );

        // Direct overlap and symlink-aliased overlap with launch_dir are both refused.
        let nested = launch_dir.join("nested-l2");
        ensure_owner_only_dir(&nested).unwrap();
        let sock = socket_path_for_launch_dir(&launch_dir);
        assert!(validate_no_path_overlap(&launch_dir, &sock, &launch_dir).is_err());
        assert!(validate_no_path_overlap(&launch_dir, &sock, &nested).is_err());
        assert!(validate_no_path_overlap(&launch_dir, &sock, tmp.path()).is_err());

        let alias_parent = tmp.path().join("alias-parent");
        std::os::unix::fs::symlink(&launch_dir, &alias_parent).unwrap();
        let aliased_nested = alias_parent.join("nested-l2");
        assert!(validate_no_path_overlap(&launch_dir, &sock, &aliased_nested).is_err());
    }

    #[test]
    fn ephemeral_external_l2_uses_incarnation_child_and_cleans_up_on_stop() {
        let tmp = tempfile::tempdir().unwrap();
        let ext_l2 = tmp.path().join("nvme-l2");
        fs::create_dir(&ext_l2).unwrap();
        fs::set_permissions(&ext_l2, fs::Permissions::from_mode(0o700)).unwrap();

        let launch_dir = tmp.path().join("inc-01TEST");
        let plan = ShardioKvPlan {
            daemon_bin: PathBuf::from(DEFAULT_DAEMON_BIN),
            launch_dir: launch_dir.clone(),
            codec: ShardioKvCodec::Fp8,
            pool_mib: 64,
            per_salt_mib: None,
            chunk_blocks: 4,
            l2_disk: true,
            l2_max_mib: Some(128),
            l2_durable: false,
            l2_dir_override: Some(ext_l2.clone()),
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
            connector_dir: None,
            expected_build_fingerprint: None,
            memory_only_zdr: false,
            max_ttl_secs: None,
            log: None,
            cuda_visible_devices: None,
            cuda_device_order: None,
            kvtc_device: Some("cpu".into()),
        };
        assert!(plan.has_ephemeral_external_l2());
        let child_l2 = plan.l2_dir().unwrap();
        assert_eq!(child_l2.parent(), Some(ext_l2.as_path()));
        assert_ne!(child_l2, ext_l2);

        prepare_launch_filesystem(&plan).unwrap();
        // Second prepare against the same pre-existing ephemeral child dir must fail closed.
        assert!(
            prepare_launch_filesystem(&plan).is_err(),
            "exclusive creation must refuse a pre-existing ephemeral child directory"
        );
        fs::write(child_l2.join("chunk.skv"), b"data").unwrap();
        assert!(child_l2.join("chunk.skv").is_file());

        // An unrelated directory elsewhere with the exact same expected basename
        // (even if someone plants a forged marker file inside launch_dir) is never deleted.
        let decoy_parent = tmp.path().join("decoy-root");
        fs::create_dir(&decoy_parent).unwrap();
        let decoy = decoy_parent.join(expected_ephemeral_l2_dir_name(&launch_dir));
        fs::create_dir(&decoy).unwrap();
        write_owner_only_token(
            &launch_dir.join("ephemeral-l2.path"),
            &decoy.to_string_lossy(),
        )
        .unwrap();

        // Cleanup from persisted trusted l2_dir base (simulating controller or
        // agent restart with zero in-memory state) removes ONLY the incarnation
        // child under ext_l2, preserves ext_l2, and never touches the decoy.
        cleanup_launch_dir_with_ephemeral_l2(&launch_dir, Some(&ext_l2));
        assert!(!launch_dir.exists());
        assert!(!child_l2.exists(), "ephemeral child L2 dir must be removed");
        assert!(ext_l2.is_dir(), "parent explicit l2_dir must be preserved");
        assert!(
            decoy.is_dir(),
            "unrelated directory with matching basename must never be deleted"
        );

        // Also test the incarnation-based helper used by standalone/adopted cleanup.
        let adopted_launch = tmp.path().join("inc-01ADOPT");
        let adopted_plan = ShardioKvPlan {
            launch_dir: adopted_launch.clone(),
            ..plan.clone()
        };
        let adopted_child = adopted_plan.l2_dir().unwrap();
        prepare_launch_filesystem(&adopted_plan).unwrap();
        fs::write(adopted_child.join("chunk.skv"), b"adopted").unwrap();
        cleanup_ephemeral_external_l2_under(&ext_l2, "inc-01ADOPT");
        cleanup_launch_dir(&adopted_launch);
        assert!(
            !adopted_child.exists(),
            "adopted restart cleanup must delete ephemeral external L2 child"
        );
        assert!(ext_l2.is_dir());

        // Failed spawn must clean up the freshly created ephemeral child so retry succeeds.
        let retry_launch = tmp.path().join("inc-01RETRY");
        let bad_bin_plan = ShardioKvPlan {
            daemon_bin: PathBuf::from("/nonexistent/shardiokv-missing-bin"),
            launch_dir: retry_launch.clone(),
            ..plan
        };
        let retry_child = bad_bin_plan.l2_dir().unwrap();
        assert!(matches!(
            ShardioKvSupervisor::start(bad_bin_plan.clone()),
            Err(ShardioKvError::SpawnFailed(_))
        ));
        assert!(
            !retry_child.exists(),
            "failed spawn must remove freshly created ephemeral L2 child"
        );
        // Retrying preparation on the same incarnation now succeeds instead of failing EEXIST.
        prepare_launch_filesystem(&bad_bin_plan).unwrap();
        cleanup_launch_dir_with_ephemeral_l2(&retry_launch, Some(&ext_l2));
        assert!(!retry_child.exists());
    }

    #[test]
    fn parse_purge_response_rejects_failed_and_malformed_failed_peers() {
        // Absent failed_peers (upstream omits empty vec) and explicit empty array succeed.
        assert_eq!(
            parse_purge_response(&json!({"status": "purged", "chunks_removed": 3}), true).unwrap(),
            3
        );
        assert_eq!(
            parse_purge_response(
                &json!({"status": "purged", "chunks_removed": 0, "failed_peers": []}),
                true
            )
            .unwrap(),
            0
        );
        // Non-empty array fails closed.
        let err = parse_purge_response(
            &json!({"status": "purged", "chunks_removed": 1, "failed_peers": ["10.0.0.2:19850"]}),
            true,
        )
        .unwrap_err();
        assert!(err.to_string().contains("10.0.0.2:19850"));

        // Non-array malformed failed_peers (including explicit null) fails closed.
        for bad in [
            json!(null),
            json!("10.0.0.2:19850"),
            json!(1),
            json!({"peer": true}),
        ] {
            let err = parse_purge_response(
                &json!({"status": "purged", "chunks_removed": 0, "failed_peers": bad}),
                true,
            )
            .unwrap_err();
            assert!(err.to_string().contains("malformed purged.failed_peers"));
        }
    }

    #[test]
    fn stop_grace_for_timeout_respects_durability_and_deadline() {
        assert_eq!(
            stop_grace_for_timeout(false, Duration::from_secs(15), Duration::from_secs(30)),
            Some(Duration::from_secs(15))
        );
        // Under default 30 s timeout: 30 - 7 (5 s post-kill proof + 2 s commit) = 23 s = DURABLE_STOP_GRACE.
        assert_eq!(
            stop_grace_for_timeout(true, Duration::from_secs(15), Duration::from_secs(30)),
            Some(DURABLE_STOP_GRACE)
        );
        assert_eq!(
            stop_grace_for_timeout(true, Duration::from_secs(2), Duration::from_secs(30)),
            Some(DURABLE_STOP_GRACE)
        );
        // Short remaining deadline reserves the full 7 s post-kill proof + commit margin.
        assert_eq!(
            stop_grace_for_timeout(true, Duration::from_secs(2), Duration::from_secs(15)),
            Some(Duration::from_secs(8))
        );
        // Insufficient remaining budget (< 8 s: cannot fit >= 1 s grace + 7 s proof/commit) returns None.
        assert_eq!(
            stop_grace_for_timeout(true, Duration::from_secs(15), Duration::from_secs(7)),
            None
        );
        assert_eq!(
            stop_grace_for_timeout(true, Duration::from_secs(2), Duration::from_secs(6)),
            None
        );
        assert_eq!(
            stop_grace_for_timeout(true, Duration::from_secs(2), Duration::from_secs(8)),
            Some(Duration::from_secs(1))
        );
    }

    #[test]
    fn deep_launch_dir_uses_short_socket_path_under_sun_path_limit() {
        let deep = PathBuf::from(
            "/home/operator/.local/state/keystone/server/logs/shardiokv/01MATG813NA0YY1CWZ0MC5SSYJ/extra-nested-dir",
        );
        let sock = socket_path_for_launch_dir(&deep);
        assert!(
            sock.as_os_str().len() <= MAX_UNIX_SOCKET_PATH_BYTES,
            "socket path too long ({} bytes): {}",
            sock.as_os_str().len(),
            sock.display()
        );
        assert_eq!(sock, socket_path_for_launch_dir(&deep));
    }

    #[test]
    fn vllm_render_command_places_shardiokv_in_reserved_block() {
        let cfg = vllm_kv_transfer_config(
            Path::new("/run/keystone/skv/shardiokv.sock"),
            Path::new("/run/keystone/skv/launch.token"),
            ShardioKvCodec::Turboquant35,
            4,
        );
        let plan = crate::vllm::args::PlanInputVllm {
            engine_bin: "/opt/vllm/bin/vllm".into(),
            model_path: "/models/qwen3".into(),
            port: 18080,
            served_model_name: "qwen3".into(),
            tensor_parallel_size: 1,
            pipeline_parallel_size: 1,
            runtime_dir: Some("/opt/keystone/runtime".into()),
            kv_transfer_config: Some(cfg.clone()),
            ..Default::default()
        };
        let rendered = crate::vllm::args::render_command(&plan).expect("render_command failed");
        let marker_pos = rendered
            .argv
            .iter()
            .position(|a| a == crate::vllm::args::USER_ARGS_MARKER)
            .expect("missing user-args marker");
        let kv_pos = rendered
            .argv
            .iter()
            .position(|a| a == "--kv-transfer-config")
            .expect("missing --kv-transfer-config");
        assert!(kv_pos < marker_pos, "must render in reserved block");
        assert_eq!(rendered.argv[kv_pos + 1], cfg);
    }

    #[test]
    fn refuses_symlink_launch_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("real");
        fs::create_dir(&target).unwrap();
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let err = ensure_owner_only_dir(&link).unwrap_err();
        assert!(matches!(err, ShardioKvError::InvalidLaunchDir(_)));
    }

    fn locate_shardiokv_daemon_bin() -> Option<PathBuf> {
        if let Ok(path) = std::env::var("SHARDIOKV_DAEMON_BIN") {
            let p = PathBuf::from(path);
            if p.is_file() {
                return Some(p);
            }
        }
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        for rel in [
            "../../../shardiokv/target/release/shardiokv",
            "../../../shardiokv/target/release/shardiokv-daemon",
        ] {
            let sibling = manifest_dir.join(rel);
            if sibling.is_file() {
                return Some(sibling);
            }
        }
        None
    }

    #[test]
    fn live_daemon_supervision_roundtrip() {
        let Some(daemon_bin) = locate_shardiokv_daemon_bin() else {
            eprintln!("skipping live_daemon_supervision_roundtrip: shardiokv binary not found");
            return;
        };

        let tmp = tempfile::tempdir().unwrap();
        let launch_dir = tmp.path().join("launch");
        let ext_l2 = tmp.path().join("ext-ephemeral-l2");
        fs::create_dir(&ext_l2).unwrap();
        fs::set_permissions(&ext_l2, fs::Permissions::from_mode(0o700)).unwrap();
        let plan = ShardioKvPlan {
            daemon_bin,
            launch_dir: launch_dir.clone(),
            codec: ShardioKvCodec::Turboquant35,
            pool_mib: 128,
            per_salt_mib: Some(64),
            chunk_blocks: 4,
            l2_disk: true,
            l2_max_mib: Some(256),
            l2_durable: false,
            l2_dir_override: Some(ext_l2),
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
            connector_dir: None,
            expected_build_fingerprint: None,
            memory_only_zdr: false,
            max_ttl_secs: None,
            log: Some(tmp.path().join("daemon.shardiokv.log")),
            cuda_visible_devices: None,
            cuda_device_order: None,
            kvtc_device: Some("cpu".into()),
        };

        let mut sup = ShardioKvSupervisor::start(plan).expect("supervisor start failed");

        // Verify redacted Debug output never leaks token.
        let dbg = format!("{sup:?}");
        assert!(!dbg.contains(&sup.launch_token_hex));

        // Verify strict permissions on launch dir (0700), token (0600), and socket (0600).
        let dir_mode = fs::symlink_metadata(&launch_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        let tok_mode = fs::symlink_metadata(sup.token_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(tok_mode, 0o600);
        let sock_mode = fs::symlink_metadata(sup.socket_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(sock_mode, 0o600);

        // Verify HELLO + METRICS readiness snapshot.
        assert_eq!(sup.report().protocol_version, PROTOCOL_VERSION);
        assert_eq!(sup.report().active_codec, "TurboQuant35");
        assert_eq!(sup.report().l1_capacity_bytes, 128 * 1024 * 1024);
        assert!(sup.report().l2_enabled);

        // Verify live metrics probe and authenticated purge RPCs succeed.
        let metrics = sup.probe_metrics().expect("probe_metrics failed");
        assert_eq!(metrics.l1_capacity_bytes, 128 * 1024 * 1024);
        assert_eq!(metrics.l1_used_bytes, 0);
        assert_eq!(
            sup.purge_salt(b"revoked-key-1").expect("purge_salt failed"),
            0
        );
        assert_eq!(sup.purge_all().expect("purge_all failed"), 0);

        // Verify wrong launch token is rejected by the live daemon.
        let mut bad_stream = UnixStream::connect(sup.socket_path()).unwrap();
        bad_stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let err = send_hello(
            &mut bad_stream,
            &"00".repeat(32),
            ShardioKvCodec::Turboquant35,
        )
        .unwrap_err();
        assert!(matches!(err, ShardioKvError::Protocol(_)));

        // Verify vLLM and SGLang rendered configs reference the live socket & token file.
        let vllm_cfg: Value = serde_json::from_str(&sup.plan().vllm_kv_transfer_config()).unwrap();
        assert_eq!(
            vllm_cfg["kv_connector_extra_config"]["socket_path"],
            sup.socket_path().to_string_lossy().as_ref()
        );
        let sglang_cfg: Value =
            serde_json::from_str(&sup.plan().sglang_hicache_config(None, None)).unwrap();
        assert_eq!(
            sglang_cfg["socket_path"],
            sup.socket_path().to_string_lossy().as_ref()
        );

        // Verify bounded stop removes socket and token cleanly, and dropping
        // the already-stopped supervisor after restarting with the same plan
        // leaves the replacement daemon's active socket, token, and ephemeral L2 intact.
        let sock = sup.socket_path();
        let tok = sup.token_path();
        let restart_plan = sup.plan().clone();
        sup.stop();
        assert!(sup.pid().is_none());
        assert!(!sock.exists());
        assert!(!tok.exists());

        let mut replacement =
            ShardioKvSupervisor::start(restart_plan).expect("restart supervisor failed");
        drop(sup);
        assert!(
            replacement.socket_path().exists(),
            "dropping already-stopped supervisor must not delete replacement socket"
        );
        assert!(
            replacement.token_path().exists(),
            "dropping already-stopped supervisor must not delete replacement token"
        );
        assert!(
            replacement.plan().l2_dir().unwrap().is_dir(),
            "dropping already-stopped supervisor must not delete replacement ephemeral L2 dir"
        );
        let _ = replacement
            .probe_metrics()
            .expect("replacement daemon must stay reachable after dropping stopped supervisor");
        replacement.stop();
    }

    #[allow(unsafe_code)]
    fn send_frame_with_fd_test(
        stream: &mut UnixStream,
        body: &Value,
        fd: std::os::unix::io::RawFd,
    ) -> Value {
        use nix::libc;
        use std::os::unix::io::AsRawFd;

        let payload = serde_json::to_vec(body).unwrap();
        let len = u32::try_from(payload.len()).unwrap();
        let mut framed = Vec::with_capacity(4 + payload.len());
        framed.extend_from_slice(&len.to_le_bytes());
        framed.extend_from_slice(&payload);

        let sent = unsafe {
            let mut iov = libc::iovec {
                iov_base: framed.as_ptr() as *mut libc::c_void,
                iov_len: framed.len(),
            };
            let mut cmsg_buf = [0u8; 64];
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) as _;
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as _;
            std::ptr::copy_nonoverlapping(
                &fd as *const libc::c_int as *const u8,
                libc::CMSG_DATA(cmsg),
                std::mem::size_of::<libc::c_int>(),
            );
            let n = libc::sendmsg(stream.as_raw_fd(), &msg, 0);
            assert!(n > 0, "sendmsg failed: {}", std::io::Error::last_os_error());
            n as usize
        };
        if sent < framed.len() {
            stream.write_all(&framed[sent..]).unwrap();
        }
        stream.flush().unwrap();

        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr).unwrap();
        let resp_len = u32::from_le_bytes(hdr) as usize;
        let mut buf = vec![0u8; resp_len];
        stream.read_exact(&mut buf).unwrap();
        serde_json::from_slice(&buf).unwrap()
    }

    fn save_test_chunk(sup: &ShardioKvSupervisor, key: [u8; 32], salt: &[u8]) {
        use std::os::unix::io::AsRawFd;
        let mut stream = UnixStream::connect(sup.socket_path()).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let _ = send_hello(&mut stream, &sup.launch_token_hex, sup.plan().codec).unwrap();

        // Create a temporary 16 KiB shared backing file and register it as a Memfd pool.
        let mut pool_file = tempfile::tempfile().unwrap();
        let raw_kv = vec![0x3cu8; 16384];
        pool_file.write_all(&raw_kv).unwrap();
        pool_file.flush().unwrap();

        let reg = send_frame_with_fd_test(
            &mut stream,
            &json!({
                "op": "register_pool",
                "pool_id": 1,
                "kind": "memfd",
                "byte_len": 16384u64,
                "ipc_handle": [],
                "slot_bytes": 16384u32,
            }),
            pool_file.as_raw_fd(),
        );
        assert_eq!(reg["status"], "ok", "reg resp: {reg}");

        let model_digest = [1u8; 32];
        let save = send_frame(
            &mut stream,
            &json!({
                "op": "start_save",
                "op_id": 1u64,
                "transfers": [{
                    "key": key,
                    "channel": "AttentionKv",
                    "pool_id": 1u32,
                    "slot_ids": [0u32],
                    "layer_group_id": 0u16,
                    "rope_offset": 0u32,
                    "cache_salt": salt,
                    "model_digest": model_digest,
                }]
            }),
        )
        .unwrap();
        assert_eq!(save["status"], "ok", "save resp: {save}");

        let wait = send_frame(
            &mut stream,
            &json!({
                "op": "wait_save",
                "op_id": 1u64,
                "timeout_ms": 5000u32,
            }),
        )
        .unwrap();
        assert_eq!(wait["status"], "save_complete", "wait resp: {wait}");
    }

    fn batch_exists_test(sup: &ShardioKvSupervisor, key: [u8; 32]) -> bool {
        let mut stream = UnixStream::connect(sup.socket_path()).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let _ = send_hello(&mut stream, &sup.launch_token_hex, sup.plan().codec).unwrap();
        let resp = send_frame(
            &mut stream,
            &json!({
                "op": "batch_exists",
                "keys": [key],
            }),
        )
        .unwrap();
        assert_eq!(resp["status"], "exists_result", "exists resp: {resp}");
        resp["present"][0].as_bool().unwrap()
    }

    #[test]
    fn live_v060_fp8_durable_l2_and_two_node_peer_pool_roundtrip() {
        let Some(daemon_bin) = locate_shardiokv_daemon_bin() else {
            eprintln!(
                "skipping live_v060_fp8_durable_l2_and_two_node_peer_pool_roundtrip: shardiokv binary not found"
            );
            return;
        };

        let tmp = tempfile::tempdir().unwrap();
        let durable_dir = durable_l2_dir(tmp.path(), "dep-v060-test", 0);
        let peer_tok = tmp.path().join("cluster.token");
        write_owner_only_token(&peer_tok, &"ab".repeat(32)).unwrap();

        // Pick two ephemeral localhost ports for the peer TCP mesh.
        let l1 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port_a = l1.local_addr().unwrap().port();
        let l2 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port_b = l2.local_addr().unwrap().port();
        drop(l1);
        drop(l2);
        let addr_a = format!("127.0.0.1:{port_a}");
        let addr_b = format!("127.0.0.1:{port_b}");

        let launch_a = tmp.path().join("launch-a");
        let launch_b = tmp.path().join("launch-b");

        let plan_a = ShardioKvPlan {
            daemon_bin: daemon_bin.clone(),
            launch_dir: launch_a.clone(),
            codec: ShardioKvCodec::Fp8,
            pool_mib: 64,
            per_salt_mib: None,
            chunk_blocks: 4,
            l2_disk: true,
            l2_max_mib: Some(128),
            l2_durable: true,
            l2_dir_override: Some(durable_dir.clone()),
            peer_listen: Some(addr_a.clone()),
            peers: vec![addr_b.clone()],
            peer_token_file: Some(peer_tok.clone()),
            peer_timeout_ms: Some(1500),
            peer_promote: true,
            peer_tls_cert: None,
            peer_tls_key: None,
            peer_tls_ca: None,
            peer_tls_server_name: None,
            calib_path: None,
            connector_dir: None,
            expected_build_fingerprint: None,
            memory_only_zdr: false,
            max_ttl_secs: None,
            log: Some(tmp.path().join("a.shardiokv.log")),
            cuda_visible_devices: None,
            cuda_device_order: None,
            kvtc_device: Some("cpu".into()),
        };
        let plan_b = ShardioKvPlan {
            daemon_bin: daemon_bin.clone(),
            launch_dir: launch_b.clone(),
            codec: ShardioKvCodec::Fp8,
            pool_mib: 64,
            per_salt_mib: None,
            chunk_blocks: 4,
            l2_disk: false,
            l2_max_mib: None,
            l2_durable: false,
            l2_dir_override: None,
            peer_listen: Some(addr_b),
            peers: vec![addr_a.clone()],
            peer_token_file: Some(peer_tok),
            peer_timeout_ms: Some(1500),
            peer_promote: false,
            peer_tls_cert: None,
            peer_tls_key: None,
            peer_tls_ca: None,
            peer_tls_server_name: None,
            calib_path: None,
            connector_dir: None,
            expected_build_fingerprint: None,
            memory_only_zdr: false,
            max_ttl_secs: None,
            log: Some(tmp.path().join("b.shardiokv.log")),
            cuda_visible_devices: None,
            cuda_device_order: None,
            kvtc_device: Some("cpu".into()),
        };

        let mut sup_a = ShardioKvSupervisor::start(plan_a.clone()).expect("start A failed");
        let mut sup_b = ShardioKvSupervisor::start(plan_b).expect("start B failed");

        assert_eq!(sup_a.report().active_codec, "Fp8E4m3");
        assert!(sup_a.report().l2_enabled);
        assert_eq!(sup_b.report().active_codec, "Fp8E4m3");

        // Store a real chunk on A and verify B sees it over the authenticated peer TCP mesh.
        let chunk_key = [0x42u8; 32];
        save_test_chunk(&sup_a, chunk_key, b"tenant-durable");
        assert!(
            batch_exists_test(&sup_a, chunk_key),
            "saved chunk must hit locally on A"
        );
        assert!(
            batch_exists_test(&sup_b, chunk_key),
            "saved chunk on A must be discoverable from peer B over TCP"
        );

        // Propagated purge across both live peer daemons succeeds with zero failed peers.
        assert_eq!(
            sup_a
                .purge_salt(b"tenant-other")
                .expect("propagated purge failed"),
            0
        );

        // Stopping peer B must cause propagated purge on A to fail closed with failed_peers.
        sup_b.stop();
        let purge_err = sup_a
            .purge_salt(b"tenant-other")
            .expect_err("propagated purge must fail closed when peer B is unreachable");
        assert!(
            purge_err
                .to_string()
                .contains("purge propagation failed on peers"),
            "unexpected error: {purge_err}"
        );

        // Stop A gracefully (flushing L1 -> durable L2), clean its ephemeral incarnation dir,
        // verify durable L2 dir & manifest.v2.bin survive, restart A on a new incarnation,
        // and verify the persisted chunk is recovered and then revocable via purge_salt.
        sup_a.stop();
        cleanup_launch_dir(&launch_a);
        assert!(!launch_a.exists());
        assert!(durable_dir.is_dir());
        assert!(
            durable_dir.join("manifest.v2.bin").is_file(),
            "durable L2 manifest.v2.bin must persist after graceful SIGTERM stop"
        );

        let mut plan_a2 = plan_a;
        plan_a2.launch_dir = tmp.path().join("launch-a2");
        plan_a2.peers.clear();
        let mut sup_a2 =
            ShardioKvSupervisor::start(plan_a2).expect("restart A on durable L2 failed");
        assert_eq!(sup_a2.report().active_codec, "Fp8E4m3");
        assert!(sup_a2.report().l2_enabled);
        assert!(
            batch_exists_test(&sup_a2, chunk_key),
            "persisted chunk must survive daemon SIGTERM + incarnation cleanup + restart"
        );
        assert_eq!(
            sup_a2
                .purge_salt(b"tenant-durable")
                .expect("purge recovered chunk failed"),
            1
        );
        assert!(!batch_exists_test(&sup_a2, chunk_key));

        sup_a2.stop();
    }

    #[test]
    fn live_v070_two_node_peer_mtls_roundtrip() {
        let Some(daemon_bin) = locate_shardiokv_daemon_bin() else {
            eprintln!(
                "skipping live_v070_two_node_peer_mtls_roundtrip: shardiokv binary not found"
            );
            return;
        };
        let help = Command::new(&daemon_bin)
            .args(["serve", "--help"])
            .output()
            .ok();
        if !help
            .as_ref()
            .is_some_and(|o| String::from_utf8_lossy(&o.stdout).contains("--peer-tls-cert"))
        {
            eprintln!(
                "skipping live_v070_two_node_peer_mtls_roundtrip: daemon does not support --peer-tls-*"
            );
            return;
        }
        if !Command::new("openssl")
            .arg("version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            eprintln!("skipping live_v070_two_node_peer_mtls_roundtrip: openssl CLI not found");
            return;
        }

        let tmp = tempfile::tempdir().unwrap();
        let ca_key = tmp.path().join("ca.key");
        let ca_crt = tmp.path().join("ca.crt");
        let node_key = tmp.path().join("node.key");
        let node_csr = tmp.path().join("node.csr");
        let node_crt = tmp.path().join("node.crt");
        let ext_cfg = tmp.path().join("node.ext");
        fs::write(
            &ext_cfg,
            "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:peer.internal,IP:127.0.0.1\n",
        )
        .unwrap();

        let run_openssl = |args: &[&str]| {
            let out = Command::new("openssl")
                .args(args)
                .output()
                .expect("spawn openssl");
            assert!(
                out.status.success(),
                "openssl {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run_openssl(&[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "2",
            "-subj",
            "/CN=keystone-test-ca",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca_crt.to_str().unwrap(),
        ]);
        run_openssl(&[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-subj",
            "/CN=peer.internal",
            "-keyout",
            node_key.to_str().unwrap(),
            "-out",
            node_csr.to_str().unwrap(),
        ]);
        run_openssl(&[
            "x509",
            "-req",
            "-in",
            node_csr.to_str().unwrap(),
            "-CA",
            ca_crt.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-out",
            node_crt.to_str().unwrap(),
            "-days",
            "2",
            "-extfile",
            ext_cfg.to_str().unwrap(),
        ]);
        fs::set_permissions(&node_key, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&node_crt, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&ca_crt, fs::Permissions::from_mode(0o644)).unwrap();

        let peer_tok = tmp.path().join("cluster.token");
        write_owner_only_token(&peer_tok, &"cd".repeat(32)).unwrap();

        let l1 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port_a = l1.local_addr().unwrap().port();
        let l2 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port_b = l2.local_addr().unwrap().port();
        drop(l1);
        drop(l2);
        let addr_a = format!("127.0.0.1:{port_a}");
        let addr_b = format!("127.0.0.1:{port_b}");

        let plan_a = ShardioKvPlan {
            daemon_bin: daemon_bin.clone(),
            launch_dir: tmp.path().join("mtls-launch-a"),
            codec: ShardioKvCodec::Fp8,
            pool_mib: 64,
            per_salt_mib: None,
            chunk_blocks: 4,
            l2_disk: false,
            l2_max_mib: None,
            l2_durable: false,
            l2_dir_override: None,
            peer_listen: Some(addr_a.clone()),
            peers: vec![addr_b.clone()],
            peer_token_file: Some(peer_tok.clone()),
            peer_timeout_ms: Some(1500),
            peer_promote: true,
            peer_tls_cert: Some(node_crt.clone()),
            peer_tls_key: Some(node_key.clone()),
            peer_tls_ca: Some(ca_crt.clone()),
            peer_tls_server_name: Some("peer.internal".into()),
            calib_path: None,
            connector_dir: None,
            expected_build_fingerprint: None,
            memory_only_zdr: false,
            max_ttl_secs: None,
            log: Some(tmp.path().join("mtls-a.shardiokv.log")),
            cuda_visible_devices: None,
            cuda_device_order: None,
            kvtc_device: Some("cpu".into()),
        };
        let plan_b = ShardioKvPlan {
            daemon_bin,
            launch_dir: tmp.path().join("mtls-launch-b"),
            codec: ShardioKvCodec::Fp8,
            pool_mib: 64,
            per_salt_mib: None,
            chunk_blocks: 4,
            l2_disk: false,
            l2_max_mib: None,
            l2_durable: false,
            l2_dir_override: None,
            peer_listen: Some(addr_b),
            peers: vec![addr_a],
            peer_token_file: Some(peer_tok),
            peer_timeout_ms: Some(1500),
            peer_promote: false,
            peer_tls_cert: Some(node_crt),
            peer_tls_key: Some(node_key),
            peer_tls_ca: Some(ca_crt),
            peer_tls_server_name: Some("peer.internal".into()),
            calib_path: None,
            connector_dir: None,
            expected_build_fingerprint: None,
            memory_only_zdr: false,
            max_ttl_secs: None,
            log: Some(tmp.path().join("mtls-b.shardiokv.log")),
            cuda_visible_devices: None,
            cuda_device_order: None,
            kvtc_device: Some("cpu".into()),
        };

        let mut sup_a = ShardioKvSupervisor::start(plan_a).expect("start mTLS A failed");
        let mut sup_b = ShardioKvSupervisor::start(plan_b).expect("start mTLS B failed");

        let chunk_key = [0x99u8; 32];
        save_test_chunk(&sup_a, chunk_key, b"tenant-mtls");
        assert!(batch_exists_test(&sup_a, chunk_key));
        assert!(
            batch_exists_test(&sup_b, chunk_key),
            "chunk saved on A must be discoverable from B over mTLS with SNI override"
        );
        assert_eq!(
            sup_b
                .purge_salt(b"tenant-mtls")
                .expect("propagated purge over mTLS failed"),
            1
        );
        assert!(!batch_exists_test(&sup_a, chunk_key));

        sup_b.stop();
        sup_a.stop();
    }

    #[test]
    fn from_effective_cache_zdr_renders_memory_only_ttl_and_omits_disk_log() {
        use keystone_config::cache::{
            CacheAttachmentMode, CacheScope, EffectiveCache, EffectiveShardioKvCache,
            ResolvedCacheProfile,
        };
        use keystone_config::effective::DeploymentApi;
        use keystone_config::engine_policy::Engine;
        use keystone_config::shardiokv::{EffectiveShardioKv, ShardioKvMode};

        let cache = EffectiveCache::ShardioKv(EffectiveShardioKvCache {
            profile: Some(ResolvedCacheProfile {
                name: "skv-080".into(),
                revision: 1,
                version: "0.8.0".into(),
                attachment_mode: CacheAttachmentMode::Connector,
                daemon_bin: "/var/lib/keystone/caches/skv/bin/shardiokv".into(),
                connector_dir: Some("/var/lib/keystone/caches/skv/connector".into()),
                supported_engines: vec![Engine::Vllm],
                supported_apis: vec![DeploymentApi::Chat],
                supports_memory_only_zdr: true,
                build_fingerprint: format!("sha256:{}", "a".repeat(64)),
                install_receipt: None,
            }),
            scope: CacheScope::Launch,
            max_ttl_secs: Some(900),
            memory_only_zdr: true,
            config: EffectiveShardioKv {
                mode: ShardioKvMode::On,
                codec: ShardioKvCodec::Fp8,
                pool_mib: 1024,
                per_salt_mib: Some(256),
                chunk_blocks: 4,
                l2_disk: false,
                l2_max_mib: None,
                l2_durable: false,
                l2_dir: None,
                peer_listen: None,
                peers: Vec::new(),
                peer_token_file: None,
                peer_timeout_ms: None,
                peer_promote: false,
                peer_tls_cert: None,
                peer_tls_key: None,
                peer_tls_ca: None,
                peer_tls_server_name: None,
                calib_path: None,
                daemon_bin: None,
            },
        });

        let mut plan =
            ShardioKvPlan::from_effective_cache(&cache, PathBuf::from("/tmp/kskv-test/inc-1"));
        assert!(plan.memory_only_zdr);
        assert_eq!(plan.max_ttl_secs, Some(900));
        assert_eq!(
            plan.daemon_bin,
            PathBuf::from("/var/lib/keystone/caches/skv/bin/shardiokv")
        );
        assert_eq!(
            plan.connector_dir,
            Some(PathBuf::from("/var/lib/keystone/caches/skv/connector"))
        );
        assert_eq!(
            plan.expected_build_fingerprint.as_deref(),
            Some(format!("sha256:{}", "a".repeat(64)).as_str())
        );

        let args = plan.render_daemon_args();
        let ret_pos = args.iter().position(|a| a == "--retention").unwrap();
        assert_eq!(args[ret_pos + 1], "memory-only");
        let ttl_pos = args.iter().position(|a| a == "--max-ttl-secs").unwrap();
        assert_eq!(args[ttl_pos + 1], "900");
        assert!(!args.iter().any(|a| a == "--l2-dir" || a == "--l2-durable"));

        // Under ZDR, `KEYSTONE_ENGINE_LOG` is routed through the in-memory log
        // relay (`SpawnPolicy.memory_logs == true`, never a disk file) so early
        // daemon exit diagnostics (e.g. swap/RLIMIT_MEMLOCK refusal) are surfaced.
        plan.log = Some(PathBuf::from("/tmp/in-memory-zdr.shardiokv.log"));
        let cmd = plan.render_daemon_command();
        assert_eq!(
            cmd.env.get("KEYSTONE_ENGINE_LOG").map(String::as_str),
            Some("/tmp/in-memory-zdr.shardiokv.log")
        );
    }

    #[tokio::test]
    async fn start_owned_refuses_drifted_cache_prefix_before_spawning() {
        struct PanicTools;
        impl OwnedProcessLaunch for PanicTools {
            fn spawn_durable(
                &self,
                _: &str,
                _: &RenderedCommand,
            ) -> Result<ProcessIdentity, RuntimeError> {
                panic!("spawn_durable must not be called")
            }
            fn spawn_lmcache(
                &self,
                _: &str,
                _: &RenderedCommand,
            ) -> Result<ProcessIdentity, RuntimeError> {
                panic!("spawn_lmcache must not be called when cache prefix has drifted")
            }
            fn present(&self, _: &ProcessIdentity) -> Presence {
                Presence::Gone
            }
            fn observe_group(
                &self,
                _: &ProcessIdentity,
            ) -> Result<Vec<ProcessIdentity>, RuntimeError> {
                Ok(Vec::new())
            }
            fn terminate_owned(
                &self,
                _: &[ProcessIdentity],
                _: Duration,
            ) -> Result<(), RuntimeError> {
                Ok(())
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let bin = tmp.path().join("shardiokv");
        fs::write(&bin, b"#!/bin/sh\necho ok\n").unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        let conn = tmp.path().join("connector");
        let pkg = conn.join("shardiokv_vllm");
        fs::create_dir_all(&pkg).unwrap();
        fs::set_permissions(&conn, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&pkg, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(pkg.join("__init__.py"), b"").unwrap();
        fs::write(pkg.join("connector.py"), b"x = 1\n").unwrap();
        fs::set_permissions(pkg.join("__init__.py"), fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(pkg.join("connector.py"), fs::Permissions::from_mode(0o644)).unwrap();

        let original_fp = measure_cache_prefix(&bin, Some(&conn), CacheBackend::ShardioKv).unwrap();
        // Tamper with connector source after measurement.
        fs::write(pkg.join("connector.py"), b"x = 2\n").unwrap();
        fs::set_permissions(pkg.join("connector.py"), fs::Permissions::from_mode(0o644)).unwrap();

        let plan = ShardioKvPlan {
            daemon_bin: bin,
            launch_dir: tmp.path().join("launch-drift"),
            codec: ShardioKvCodec::Fp8,
            pool_mib: 64,
            per_salt_mib: None,
            chunk_blocks: 4,
            l2_disk: false,
            l2_max_mib: None,
            l2_durable: false,
            l2_dir_override: None,
            peer_listen: None,
            peers: Vec::new(),
            peer_token_file: None,
            peer_timeout_ms: None,
            peer_promote: false,
            peer_tls_cert: None,
            peer_tls_key: None,
            peer_tls_ca: None,
            peer_tls_server_name: None,
            calib_path: None,
            connector_dir: Some(conn),
            expected_build_fingerprint: Some(original_fp),
            memory_only_zdr: true,
            max_ttl_secs: Some(600),
            log: None,
            cuda_visible_devices: None,
            cuda_device_order: None,
            kvtc_device: Some("cpu".into()),
        };

        let err = start_owned(Arc::new(PanicTools), "inc-drift", &plan)
            .await
            .unwrap_err();
        assert!(
            matches!(err, RuntimeError::LaunchFailed(ref msg) if msg.contains("cache_profile_drifted")),
            "expected cache_profile_drifted LaunchFailed, got {err:?}"
        );
    }

    #[tokio::test]
    async fn start_owned_zdr_verifies_hello_ack_and_refuses_unverified_daemon() {
        use std::os::unix::net::UnixListener;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Mutex;

        struct StubTools {
            sock: PathBuf,
            token_path: PathBuf,
            hello_retention: Option<String>,
            hello_ttl: Option<u64>,
            stopped: Arc<AtomicBool>,
            purged: Arc<AtomicBool>,
            server_stop: Arc<AtomicBool>,
            handle: Mutex<Option<thread::JoinHandle<()>>>,
        }

        impl OwnedProcessLaunch for StubTools {
            fn spawn_durable(
                &self,
                _: &str,
                _: &RenderedCommand,
            ) -> Result<ProcessIdentity, RuntimeError> {
                Err(RuntimeError::Unsupported)
            }
            fn spawn_lmcache(
                &self,
                _: &str,
                _: &RenderedCommand,
            ) -> Result<ProcessIdentity, RuntimeError> {
                let sock = self.sock.clone();
                let token_path = self.token_path.clone();
                let retention = self.hello_retention.clone();
                let ttl = self.hello_ttl;
                let purged = self.purged.clone();
                let server_stop = self.server_stop.clone();
                let listener = UnixListener::bind(&sock).unwrap();
                listener.set_nonblocking(true).unwrap();
                let h = thread::spawn(move || {
                    let expected_tok = fs::read_to_string(&token_path).unwrap().trim().to_owned();
                    while !server_stop.load(Ordering::SeqCst) {
                        let Ok((mut stream, _)) = listener.accept() else {
                            thread::sleep(Duration::from_millis(10));
                            continue;
                        };
                        stream.set_nonblocking(false).unwrap();
                        stream
                            .set_read_timeout(Some(Duration::from_secs(2)))
                            .unwrap();
                        loop {
                            let mut hdr = [0u8; 4];
                            if stream.read_exact(&mut hdr).is_err() {
                                break;
                            }
                            let len = u32::from_le_bytes(hdr) as usize;
                            let mut buf = vec![0u8; len];
                            if stream.read_exact(&mut buf).is_err() {
                                break;
                            }
                            let req: Value = serde_json::from_slice(&buf).unwrap();
                            let resp = match req.get("op").and_then(Value::as_str) {
                                Some("hello") => {
                                    assert_eq!(
                                        req.get("launch_token_hex").and_then(Value::as_str),
                                        Some(expected_tok.as_str())
                                    );
                                    let mut obj = serde_json::Map::new();
                                    obj.insert("status".into(), json!("hello_ack"));
                                    obj.insert("protocol_version".into(), json!(1));
                                    obj.insert("active_codec".into(), json!("Fp8E4m3"));
                                    obj.insert("l1_capacity_bytes".into(), json!(64 * 1024 * 1024));
                                    obj.insert("l2_enabled".into(), json!(false));
                                    if let Some(ref r) = retention {
                                        obj.insert("retention".into(), json!(r));
                                    }
                                    if let Some(t) = ttl {
                                        obj.insert("max_ttl_secs".into(), json!(t));
                                    }
                                    Value::Object(obj)
                                }
                                Some("metrics") => json!({
                                    "status": "metrics",
                                    "l1_used_bytes": 0,
                                    "l1_capacity_bytes": 64 * 1024 * 1024,
                                    "l2_used_bytes": 0,
                                    "raw_bytes_stored": 0,
                                    "compressed_bytes_stored": 0,
                                    "lookup_hits": 0,
                                    "lookup_misses": 0,
                                    "evictions_total": 0,
                                    "quota_rejections_total": 0,
                                }),
                                Some("purge") => {
                                    if req.get("scope").and_then(Value::as_str) == Some("all") {
                                        purged.store(true, Ordering::SeqCst);
                                    }
                                    json!({"status": "purged", "chunks_removed": 2})
                                }
                                _ => {
                                    json!({"status": "error", "code": "unknown", "message": "bad"})
                                }
                            };
                            let out = serde_json::to_vec(&resp).unwrap();
                            let out_len = (out.len() as u32).to_le_bytes();
                            let _ = stream.write_all(&out_len);
                            let _ = stream.write_all(&out);
                            let _ = stream.flush();
                        }
                    }
                });
                *self.handle.lock().unwrap() = Some(h);
                Ok(ProcessIdentity {
                    pid: 999_999,
                    role: "shardiokv".into(),
                    boot_id: "boot-1".into(),
                    start_ticks: 1,
                })
            }
            fn present(&self, _: &ProcessIdentity) -> Presence {
                if self.stopped.load(Ordering::SeqCst) {
                    Presence::Gone
                } else {
                    Presence::Alive
                }
            }
            fn observe_group(
                &self,
                _: &ProcessIdentity,
            ) -> Result<Vec<ProcessIdentity>, RuntimeError> {
                Ok(Vec::new())
            }
            fn terminate_owned(
                &self,
                _: &[ProcessIdentity],
                _: Duration,
            ) -> Result<(), RuntimeError> {
                self.stopped.store(true, Ordering::SeqCst);
                self.server_stop.store(true, Ordering::SeqCst);
                Ok(())
            }
            fn stop_group(&self, _: &[ProcessIdentity], _: Duration) -> Result<(), RuntimeError> {
                self.stopped.store(true, Ordering::SeqCst);
                self.server_stop.store(true, Ordering::SeqCst);
                Ok(())
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let make_plan = |name: &str| ShardioKvPlan {
            daemon_bin: PathBuf::from("/bin/true"),
            launch_dir: tmp.path().join(name),
            codec: ShardioKvCodec::Fp8,
            pool_mib: 64,
            per_salt_mib: None,
            chunk_blocks: 4,
            l2_disk: false,
            l2_max_mib: None,
            l2_durable: false,
            l2_dir_override: None,
            peer_listen: None,
            peers: Vec::new(),
            peer_token_file: None,
            peer_timeout_ms: None,
            peer_promote: false,
            peer_tls_cert: None,
            peer_tls_key: None,
            peer_tls_ca: None,
            peer_tls_server_name: None,
            calib_path: None,
            connector_dir: None,
            expected_build_fingerprint: None,
            memory_only_zdr: true,
            max_ttl_secs: Some(900),
            log: None,
            cuda_visible_devices: None,
            cuda_device_order: None,
            kvtc_device: Some("cpu".into()),
        };

        // 1. Daemon answering hello_ack WITHOUT `retention: "memory_only"` fails closed
        //    with `shardiokv_zdr_unverified` and stops the daemon cleanly.
        let bad_plan = make_plan("zdr-bad");
        let stopped_bad = Arc::new(AtomicBool::new(false));
        let server_stop_bad = Arc::new(AtomicBool::new(false));
        let bad_tools = Arc::new(StubTools {
            sock: bad_plan.socket_path(),
            token_path: bad_plan.token_path(),
            hello_retention: None,
            hello_ttl: None,
            stopped: stopped_bad.clone(),
            purged: Arc::new(AtomicBool::new(false)),
            server_stop: server_stop_bad.clone(),
            handle: Mutex::new(None),
        });
        let err = start_owned(bad_tools.clone(), "inc-zdr-bad", &bad_plan)
            .await
            .unwrap_err();
        assert!(
            matches!(err, RuntimeError::LaunchFailed(ref msg) if msg.contains("shardiokv_zdr_unverified")),
            "expected shardiokv_zdr_unverified, got {err:?}"
        );
        assert!(stopped_bad.load(Ordering::SeqCst));
        let handle = bad_tools.handle.lock().unwrap().take();
        if let Some(h) = handle {
            let _ = h.join();
        }

        // 2. Daemon attesting `retention: "memory_only"` + exact `max_ttl_secs`
        //    succeeds, and `purge_all_on_launch_dir` purges it synchronously over UDS.
        let good_plan = make_plan("zdr-good");
        let purged = Arc::new(AtomicBool::new(false));
        let server_stop_good = Arc::new(AtomicBool::new(false));
        let good_tools = Arc::new(StubTools {
            sock: good_plan.socket_path(),
            token_path: good_plan.token_path(),
            hello_retention: Some("memory_only".into()),
            hello_ttl: Some(900),
            stopped: Arc::new(AtomicBool::new(false)),
            purged: purged.clone(),
            server_stop: server_stop_good.clone(),
            handle: Mutex::new(None),
        });
        let (_members, report) = start_owned(good_tools.clone(), "inc-zdr-good", &good_plan)
            .await
            .expect("ZDR start_owned should succeed when daemon attests memory_only");
        assert_eq!(report.retention.as_deref(), Some("memory_only"));
        assert_eq!(report.max_ttl_secs, Some(900));
        let removed =
            purge_all_on_launch_dir(&good_plan.launch_dir, ShardioKvCodec::Fp8, false).unwrap();
        assert_eq!(removed, 2);
        assert!(purged.load(Ordering::SeqCst));
        server_stop_good.store(true, Ordering::SeqCst);
        let handle = good_tools.handle.lock().unwrap().take();
        if let Some(h) = handle {
            let _ = h.join();
        }
    }
}
