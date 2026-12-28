//! ADR 0059: supervised `shardiokv-daemon` launcher, authenticated UDS readiness
//! probe, bounded teardown, and engine connector rendering for vLLM and SGLang.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use keystone_config::shardiokv::{EffectiveShardioKv, ShardioKvCodec};
use keystone_domain::completion::{Presence, ProcessIdentity};
use nix::fcntl::OFlag;
use nix::sys::signal::{kill, Signal};
use nix::unistd::{geteuid, Pid};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;

use crate::traits::{OwnedProcessLaunch, RenderedCommand, RuntimeError};

/// Default daemon executable name searched on `PATH` when `daemon_bin` is omitted.
pub const DEFAULT_DAEMON_BIN: &str = "shardiokv-daemon";
/// Unix domain socket file name inside the private `0700` launch directory.
pub const SOCKET_FILE: &str = "shardiokv.sock";
/// Per-launch `0600` authentication token file inside the private launch directory.
pub const TOKEN_FILE: &str = "launch.token";
/// Subdirectory inside the launch directory used when `l2_disk: true`.
pub const L2_DIR_NAME: &str = "l2";
/// Shardio KV wire protocol version negotiated during `HELLO`.
pub const PROTOCOL_VERSION: u32 = 1;
/// Maximum wait for `shardiokv-daemon` to bind its socket and pass `HELLO` + `METRICS`.
pub const READINESS_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum wait after `SIGTERM` before escalating to `SIGKILL`.
pub const STOP_GRACE: Duration = Duration::from_secs(5);
/// Maximum length-prefixed UDS response accepted from `shardiokv-daemon` (1 MiB).
const MAX_FRAME_BYTES: usize = 1024 * 1024;
/// Linux `sockaddr_un.sun_path` is capped at 108 bytes (including NUL).
const MAX_UNIX_SOCKET_PATH_BYTES: usize = 100;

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

#[derive(Debug, Error)]
pub enum ShardioKvError {
    #[error("shardiokv I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("shardiokv invalid launch directory: {0}")]
    InvalidLaunchDir(String),
    #[error("failed to spawn shardiokv-daemon: {0}")]
    SpawnFailed(String),
    #[error("shardiokv-daemon exited before readiness (code {0:?})")]
    ExitedEarly(Option<i32>),
    #[error("shardiokv-daemon did not become ready within {:?}", READINESS_TIMEOUT)]
    ReadinessTimeout,
    #[error("shardiokv protocol error: {0}")]
    Protocol(String),
}

/// Launch plan for a private per-deployment `shardiokv-daemon` instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardioKvPlan {
    pub daemon_bin: PathBuf,
    pub launch_dir: PathBuf,
    pub codec: ShardioKvCodec,
    pub pool_mib: u64,
    pub per_salt_mib: Option<u64>,
    pub chunk_blocks: u32,
    pub l2_disk: bool,
    pub calib_path: Option<PathBuf>,
    /// Private daemon log file beside the engine log (`<stem>.shardiokv.log`).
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
            .unwrap_or_else(|| PathBuf::from(DEFAULT_DAEMON_BIN));
        Self {
            daemon_bin,
            launch_dir,
            codec: effective.codec,
            pool_mib: effective.pool_mib,
            per_salt_mib: effective.per_salt_mib,
            chunk_blocks: effective.chunk_blocks,
            l2_disk: effective.l2_disk,
            calib_path: effective.calib_path.as_deref().map(PathBuf::from),
            log: None,
            cuda_visible_devices: None,
            cuda_device_order: None,
            kvtc_device: Some("cpu".into()),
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
        self.l2_disk.then(|| self.launch_dir.join(L2_DIR_NAME))
    }

    /// Render the `shardiokv-daemon` CLI arguments.
    ///
    /// Security invariant (ADR 0059 §2): the launch token is always passed by
    /// `--token-file` (`0600`), never as an argv value.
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
            "standard".into(),
        ];
        if let Some(per_salt) = self.per_salt_mib {
            args.push("--per-salt-mib".into());
            args.push(per_salt.to_string());
        }
        if let Some(l2_dir) = self.l2_dir() {
            args.push("--l2-dir".into());
            args.push(l2_dir.to_string_lossy().into_owned());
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

/// Supervised lifecycle owner of a private `shardiokv-daemon` child process.
///
/// Dropping the supervisor stops the child cleanly and removes its socket and
/// launch token.
pub struct ShardioKvSupervisor {
    child: Option<Child>,
    plan: ShardioKvPlan,
    launch_token_hex: String,
    report: ShardioKvReadyReport,
}

/// SPEC §13.3: the per-launch token is never formatted.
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

impl ShardioKvSupervisor {
    /// Prepare the `0700` launch directory and `0600` token file, spawn
    /// `shardiokv-daemon`, and verify readiness with authenticated `HELLO` + `METRICS`.
    pub fn start(plan: ShardioKvPlan) -> Result<Self, ShardioKvError> {
        ensure_owner_only_dir(&plan.launch_dir)?;
        if let Some(l2_dir) = plan.l2_dir() {
            ensure_owner_only_dir(&l2_dir)?;
        }

        let launch_token_hex = generate_launch_token_hex()?;
        let token_path = plan.token_path();
        write_owner_only_token(&token_path, &launch_token_hex)?;

        let socket_path = plan.socket_path();
        if let Some(sock_dir) = socket_path.parent() {
            ensure_owner_only_dir(sock_dir)?;
        }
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
            remove_stale_file(&token_path);
            ShardioKvError::SpawnFailed(format!("{}: {e}", plan.daemon_bin.display()))
        })?;

        let report = match wait_for_ready(&mut child, &socket_path, &launch_token_hex, plan.codec) {
            Ok(report) => report,
            Err(err) => {
                terminate_child(&mut child);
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
    pub fn purge_salt(&self, cache_salt: &[u8]) -> Result<u64, ShardioKvError> {
        let mut stream = UnixStream::connect(self.socket_path())?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        let _ = send_hello(&mut stream, &self.launch_token_hex, self.plan.codec)?;
        send_purge(&mut stream, json!({ "salt": cache_salt }))
    }

    /// Synchronously purge all cached KV chunks from this deployment's daemon.
    pub fn purge_all(&self) -> Result<u64, ShardioKvError> {
        let mut stream = UnixStream::connect(self.socket_path())?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        let _ = send_hello(&mut stream, &self.launch_token_hex, self.plan.codec)?;
        send_purge(&mut stream, Value::String("all".into()))
    }

    /// Stop the daemon (`SIGTERM` -> grace -> `SIGKILL`), reap it, and remove
    /// the socket and launch token.
    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            terminate_child(&mut child);
        }
        remove_stale_file(&self.plan.socket_path());
        remove_stale_file(&self.plan.token_path());
    }
}

impl Drop for ShardioKvSupervisor {
    fn drop(&mut self) {
        self.stop();
    }
}

/// ADR 0059: start `shardiokv-daemon` as a journaled owned process group via
/// [`OwnedProcessLaunch::spawn_lmcache`], prove UDS readiness (`HELLO` + `METRICS`),
/// and tear down cleanly if readiness fails.
pub async fn start_owned(
    tools: Arc<dyn OwnedProcessLaunch>,
    incarnation: &str,
    plan: &ShardioKvPlan,
) -> Result<(Vec<ProcessIdentity>, ShardioKvReadyReport), RuntimeError> {
    let setup_plan = plan.clone();
    let launch_token_hex =
        tokio::task::spawn_blocking(move || -> Result<String, ShardioKvError> {
            ensure_owner_only_dir(&setup_plan.launch_dir)?;
            if let Some(l2_dir) = setup_plan.l2_dir() {
                ensure_owner_only_dir(&l2_dir)?;
            }
            let token = generate_launch_token_hex()?;
            write_owner_only_token(&setup_plan.token_path(), &token)?;
            let sock_path = setup_plan.socket_path();
            if let Some(sock_dir) = sock_path.parent() {
                ensure_owner_only_dir(sock_dir)?;
            }
            remove_stale_file(&sock_path);
            Ok(token)
        })
        .await
        .map_err(|_| RuntimeError::Uncertain("shardiokv setup task failed".into()))?
        .map_err(|e| RuntimeError::LaunchFailed(format!("shardiokv setup: {e}")))?;

    let cmd = plan.render_daemon_command();
    let spawn_tools = tools.clone();
    let inc = incarnation.to_owned();
    let leader = tokio::task::spawn_blocking(move || spawn_tools.spawn_lmcache(&inc, &cmd))
        .await
        .map_err(|_| RuntimeError::Uncertain("shardiokv spawn task failed".into()))??;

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
            let (protocol_version, active_codec, l1_capacity_bytes, l2_enabled) =
                send_hello(&mut stream, &tok, codec)?;
            let metrics = send_metrics(&mut stream)?;
            Ok::<_, ShardioKvError>(ShardioKvReadyReport {
                protocol_version,
                active_codec,
                l1_capacity_bytes,
                l2_enabled,
                l1_used_bytes: metrics.l1_used_bytes,
            })
        })
        .await;
        if let Ok(Ok(report)) = probe {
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
            let _ = tokio::task::spawn_blocking(move || {
                let stopped = stop_tools.stop_group(std::slice::from_ref(&stop_leader), STOP_GRACE);
                if stopped.is_ok() {
                    let _ = stop_tools.depart_lmcache(std::slice::from_ref(&stop_leader));
                }
            })
            .await;
            remove_stale_file(&plan.socket_path());
            remove_stale_file(&plan.token_path());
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

/// Synchronously purge a revoked `cache_salt` against a running `shardiokv-daemon`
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
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let _ = send_hello(&mut stream, &token_hex, codec)?;
    send_purge(&mut stream, json!({ "salt": cache_salt }))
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

fn terminate_child(child: &mut Child) {
    if let Ok(Some(_)) = child.try_wait() {
        return;
    }
    let raw_pid = child.id();
    if let Ok(pid_i32) = i32::try_from(raw_pid) {
        if pid_i32 > 1 {
            let _ = kill(Pid::from_raw(pid_i32), Signal::SIGTERM);
        }
    }
    let deadline = Instant::now() + STOP_GRACE;
    while Instant::now() < deadline {
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
    let _ = child.kill();
    let _ = child.wait();
}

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
            let (protocol_version, active_codec, l1_capacity_bytes, l2_enabled) =
                send_hello(&mut stream, token_hex, codec)?;
            let metrics = send_metrics(&mut stream)?;
            return Ok(ShardioKvReadyReport {
                protocol_version,
                active_codec,
                l1_capacity_bytes,
                l2_enabled,
                l1_used_bytes: metrics.l1_used_bytes,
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

fn send_hello(
    stream: &mut UnixStream,
    token_hex: &str,
    codec: ShardioKvCodec,
) -> Result<(u32, String, u64, bool), ShardioKvError> {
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
    Ok((
        protocol_version,
        active_codec,
        l1_capacity_bytes,
        l2_enabled,
    ))
}

fn send_purge(stream: &mut UnixStream, scope: Value) -> Result<u64, ShardioKvError> {
    let resp = send_frame(stream, &json!({ "op": "purge", "scope": scope }))?;
    if resp.get("status").and_then(Value::as_str) != Some("purged") {
        return Err(ShardioKvError::Protocol(format!(
            "expected purged response, got {resp}"
        )));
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
            calib_path: Some("/var/lib/keystone/qwen3.skvcalib".into()),
            daemon_bin: Some("/usr/local/bin/shardiokv-daemon".into()),
        };
        let plan = ShardioKvPlan::from_effective(&eff, PathBuf::from("/tmp/skv-test"));
        let args = plan.render_daemon_args();
        assert!(args
            .windows(2)
            .any(|w| w == ["--token-file", "/tmp/skv-test/launch.token"]));
        assert!(args.windows(2).any(|w| w == ["--l1-mib", "512"]));
        assert!(args.windows(2).any(|w| w == ["--per-salt-mib", "256"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["--l2-dir", "/tmp/skv-test/l2"]));
        assert!(args.windows(2).any(|w| w == ["--codec", "kvtc"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["--kvtc-calib", "/var/lib/keystone/qwen3.skvcalib"]));
        assert!(args.windows(2).any(|w| w == ["--retention", "standard"]));
        assert!(!args.iter().any(|a| a.contains("launch_token_hex")));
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
        let sibling = manifest_dir.join("../../../shardiokv/target/release/shardiokv-daemon");
        if sibling.is_file() {
            return Some(sibling);
        }
        None
    }

    #[test]
    fn live_daemon_supervision_roundtrip() {
        let Some(daemon_bin) = locate_shardiokv_daemon_bin() else {
            eprintln!(
                "skipping live_daemon_supervision_roundtrip: shardiokv-daemon binary not found"
            );
            return;
        };

        let tmp = tempfile::tempdir().unwrap();
        let launch_dir = tmp.path().join("launch");
        let plan = ShardioKvPlan {
            daemon_bin,
            launch_dir: launch_dir.clone(),
            codec: ShardioKvCodec::Turboquant35,
            pool_mib: 128,
            per_salt_mib: Some(64),
            chunk_blocks: 4,
            l2_disk: true,
            calib_path: None,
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

        // Verify bounded stop removes socket and token cleanly.
        let sock = sup.socket_path();
        let tok = sup.token_path();
        sup.stop();
        assert!(sup.pid().is_none());
        assert!(!sock.exists());
        assert!(!tok.exists());
    }
}
