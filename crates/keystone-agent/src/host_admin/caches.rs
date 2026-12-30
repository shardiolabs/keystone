//! ADR 0060 §1: host-local cache administration (`keystone cache add`,
//! `install`, `list`, `show`, `remove`), sharing `engines.yaml.lock` and the
//! 32 KiB combined host publication ceiling with `engines.yaml` and
//! `custom-engines.yaml`.
//!
//! `caches.yaml` is written only here, and live changes are published to the
//! running role via [`RoleChannel`] (`ControlRequest::Add` /
//! `ControlRequest::RemoveCache` / `ControlRequest::List`).

use super::{
    closed, error, host_document, publish, role_document, service_owner, start_command,
    HostAdminError, RoleChannel, RoleKind, Target, ADD_REPLY, REMOVE_REPLY,
};
use crate::cache_install::{
    cache_install_confirmation_digest, cache_prefix_dir, default_profile_name,
    install_cache_with_provider_for_owner, preview_cache_install, read_prefix_receipt,
    CacheInstallPreview, CACHE_INSTALL_CONFIRM_DOMAIN, MAX_CACHE_HTTPS_REDIRECTS,
};
use crate::control_socket::{ClientError, ControlRequest};
use crate::engine_install::{HttpInputs, InputProvider};
use keystone_config::cache::{
    measure_cache_prefix_for_owner, CacheAttachmentMode, CacheBackend, CacheDriftState,
    CacheInstallReceipt, CacheProfileRegistration, CacheSpec,
};
use keystone_config::effective::DeploymentApi;
use keystone_config::engine_policy::Engine;
use keystone_config::registration::{
    caches_beside, lock_engines_for, valid_profile_name, write_caches, CachesFile,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::AsyncReadExt as _;

const LIST_REPLY: Duration = Duration::from_secs(5);

/// Input for `keystone cache add`.
#[derive(Debug, Clone)]
pub struct CacheAdd {
    pub name: String,
    pub prefix: PathBuf,
    pub kind: CacheBackend,
    pub version: Option<String>,
    pub daemon_bin: Option<PathBuf>,
    pub connector_dir: Option<PathBuf>,
    pub supported_engines: Option<Vec<Engine>>,
    pub supported_apis: Option<Vec<DeploymentApi>>,
    pub supports_memory_only_zdr: Option<bool>,
}

/// Path to `caches.yaml` beside `target.engines`.
pub fn caches_file_path(target: &Target) -> PathBuf {
    caches_beside(&target.engines)
}

/// Cache profiles declared directly in the role document (`host.yaml` or
/// `standalone.yaml` `host.cache_profiles`).
pub fn declared_caches_by_operator(
    target: &Target,
) -> Result<BTreeMap<String, CacheProfileRegistration>, HostAdminError> {
    let doc = role_document(target)?;
    let raw = match target.kind {
        RoleKind::Host => &doc["cache_profiles"],
        RoleKind::Standalone => &doc["host"]["cache_profiles"],
    };
    let mut out = BTreeMap::new();
    if let Some(obj) = raw.as_object() {
        for (name, val) in obj {
            let reg: CacheProfileRegistration =
                serde_json::from_value(val.clone()).map_err(|e| {
                    error(
                        "invalid_config",
                        format!("cache_profiles.{name}: invalid cache profile: {e}"),
                    )
                })?;
            out.insert(name.clone(), reg);
        }
    }
    Ok(out)
}

/// Fail closed if `name` is already registered in `caches.yaml` or declared in
/// the role document.
pub fn refuse_existing_cache(target: &Target, name: &str) -> Result<(), HostAdminError> {
    let file = CachesFile::load(&caches_file_path(target))
        .map_err(|e| error("invalid_config", e.detail))?;
    if file.profiles.contains_key(name) || declared_caches_by_operator(target)?.contains_key(name) {
        return Err(error(
            "profile_exists",
            format!("cache profile {name} exists; use --name, or remove it first"),
        ));
    }
    Ok(())
}

/// Fail closed before downloading or previewing a cache installation if `name`
/// is already registered/declared OR its destination prefix already exists on disk.
pub fn refuse_existing_cache_install(
    target: &Target,
    name: &str,
    prefix: &Path,
) -> Result<(), HostAdminError> {
    refuse_existing_cache(target, name)?;
    if std::fs::symlink_metadata(prefix).is_ok() {
        return Err(error(
            "profile_exists",
            format!(
                "cache prefix {} already exists; choose another --name or remove the old prefix first",
                prefix.display()
            ),
        ));
    }
    Ok(())
}

/// Reject leaf symlinks explicitly before `canonicalize` so a symlinked
/// `prefix`, `daemon_bin`, or `connector_dir` is never silently dereferenced.
fn refuse_leaf_symlink(label: &str, path: &Path) -> Result<(), HostAdminError> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| error("invalid_config", format!("{label} {}: {e}", path.display())))?;
    if meta.file_type().is_symlink() {
        return Err(error(
            "invalid_config",
            format!("{label} {} must not be a symlink", path.display()),
        ));
    }
    Ok(())
}

/// Extract a strict version token (preferring `digits.digits...` so trailing
/// commit hashes like `(abc123)` are never chosen).
fn parse_version_output(stdout: &str) -> Option<String> {
    let first_line = stdout.lines().next().unwrap_or(stdout);
    let tokens: Vec<&str> = first_line.split_whitespace().collect();
    let is_valid =
        |s: &str| !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_graphic());
    fn clean(tok: &str) -> &str {
        tok.trim_matches(|c: char| matches!(c, '(' | ')' | ',' | ';'))
            .trim_start_matches('v')
    }
    // Prefer a dotted semver-like token starting with an ASCII digit.
    if let Some(ver) = tokens.iter().map(|t| clean(t)).find(|t| {
        t.bytes().next().is_some_and(|b| b.is_ascii_digit()) && t.contains('.') && is_valid(t)
    }) {
        return Some(ver.to_owned());
    }
    tokens
        .iter()
        .map(|t| clean(t))
        .find(|t| t.bytes().next().is_some_and(|b| b.is_ascii_digit()) && is_valid(t))
        .map(str::to_owned)
}

/// Probe `<daemon_bin> --version` asynchronously in its own process group with
/// a strict 5-second timeout covering both process exit and stdout drain
/// (avoiding pipe deadlocks and descendant stdout hangs).
async fn probe_daemon_version(daemon_bin: &Path) -> Option<String> {
    use std::process::Stdio;
    let mut cmd = tokio::process::Command::new(daemon_bin);
    cmd.arg("--version")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .kill_on_drop(true);
    let mut child = cmd.spawn().ok()?;
    let pid = child.id();
    let stdout = child.stdout.take()?;

    let work = async {
        let mut buf = Vec::new();
        let read_fut = async {
            let mut limited = stdout.take(4096);
            let _ = limited.read_to_end(&mut buf).await;
            buf
        };
        let (status, out_buf) = tokio::join!(child.wait(), read_fut);
        match status {
            Ok(s) if s.success() => {
                let text = String::from_utf8_lossy(&out_buf);
                parse_version_output(&text)
            }
            _ => None,
        }
    };

    match tokio::time::timeout(Duration::from_secs(5), work).await {
        Ok(ver) => ver,
        Err(_) => {
            if let Some(p) = pid.filter(|&p| p > 1) {
                // SAFETY: `p` is the PGID leader of a process group we spawned (`process_group(0)`).
                unsafe {
                    libc::kill(-(p as libc::pid_t), libc::SIGKILL);
                }
            }
            let _ = child.kill().await;
            let _ = child.wait().await;
            None
        }
    }
}

/// Register and measure a cache prefix in `caches.yaml` and publish live to
/// the running role (if any).
pub async fn add_cache(
    target: &Target,
    channel: &impl RoleChannel,
    add: &CacheAdd,
) -> Result<Value, HostAdminError> {
    add_cache_tracked(target, channel, add).await.0
}

/// Internal variant returning `(result, kept_in_caches_yaml)` so
/// `install_and_register_cache_with_provider` never deletes an installed prefix
/// while `caches.yaml` still references it.
async fn add_cache_tracked(
    target: &Target,
    channel: &impl RoleChannel,
    add: &CacheAdd,
) -> (Result<Value, HostAdminError>, bool) {
    if !valid_profile_name(&add.name) {
        return (
            Err(error(
                "invalid_config",
                "cache profile names must be 1..=64 lowercase ASCII letters, digits, `-`, or `_`, starting with a letter or digit",
            )),
            false,
        );
    }
    if let Err(err) = refuse_existing_cache(target, &add.name) {
        return (Err(err), false);
    }
    if let Err(err) = refuse_leaf_symlink("cache prefix", &add.prefix) {
        return (Err(err), false);
    }
    let canonical_prefix = match std::fs::canonicalize(&add.prefix) {
        Ok(p) => p,
        Err(e) => {
            return (
                Err(error(
                    "invalid_config",
                    format!("cache prefix {}: {e}", add.prefix.display()),
                )),
                false,
            )
        }
    };
    let receipt = match read_prefix_receipt(&canonical_prefix) {
        Ok(r) => r,
        Err(err) => return (Err(err), false),
    };

    let default_bin = match add.kind {
        CacheBackend::ShardioKv => {
            let unified = canonical_prefix.join("bin/shardiokv");
            if std::fs::symlink_metadata(&unified).is_ok() {
                unified
            } else {
                canonical_prefix.join("bin/shardiokv-daemon")
            }
        }
    };
    let default_conn = canonical_prefix.join("connector");

    let raw_daemon = add
        .daemon_bin
        .clone()
        .unwrap_or_else(|| default_bin.clone());
    if let Err(err) = refuse_leaf_symlink("daemon binary", &raw_daemon) {
        return (Err(err), false);
    }
    let daemon_bin = match std::fs::canonicalize(&raw_daemon) {
        Ok(p) => p,
        Err(e) => {
            return (
                Err(error(
                    "invalid_config",
                    format!("daemon binary {}: {e}", raw_daemon.display()),
                )),
                false,
            )
        }
    };

    let raw_conn = add
        .connector_dir
        .clone()
        .unwrap_or_else(|| default_conn.clone());
    if let Err(err) = refuse_leaf_symlink("connector directory", &raw_conn) {
        return (Err(err), false);
    }
    let connector_dir = match std::fs::canonicalize(&raw_conn) {
        Ok(p) => p,
        Err(e) => {
            return (
                Err(error(
                    "invalid_config",
                    format!("connector directory {}: {e}", raw_conn.display()),
                )),
                false,
            )
        }
    };

    let extra_uid = service_owner(target).map(|(u, _)| u);
    let build_fingerprint = match measure_cache_prefix_for_owner(
        &daemon_bin,
        Some(&connector_dir),
        add.kind,
        extra_uid,
    ) {
        Ok(fp) => fp,
        Err(e) => return (Err(error("invalid_config", e.to_string())), false),
    };

    let paths_match_prefix = daemon_bin == default_bin && connector_dir == default_conn;

    let version = match add.version.clone().or_else(|| {
        paths_match_prefix
            .then(|| receipt.as_ref().map(|r| r.version.clone()))
            .flatten()
    }) {
        Some(v) => v,
        None => match probe_daemon_version(&daemon_bin).await {
            Some(v) => v,
            None => {
                return (
                    Err(error(
                        "invalid_config",
                        "could not determine cache daemon version; pass --version",
                    )),
                    false,
                )
            }
        },
    };

    let supported_engines = add
        .supported_engines
        .clone()
        .or_else(|| {
            paths_match_prefix
                .then(|| receipt.as_ref().map(|r| r.supported_engines.clone()))
                .flatten()
        })
        .unwrap_or_else(|| vec![Engine::Vllm, Engine::Sglang]);
    let supported_apis = add
        .supported_apis
        .clone()
        .or_else(|| {
            paths_match_prefix
                .then(|| receipt.as_ref().map(|r| r.supported_apis.clone()))
                .flatten()
        })
        .unwrap_or_else(|| vec![DeploymentApi::Chat]);
    let supports_memory_only_zdr = add
        .supports_memory_only_zdr
        .or_else(|| {
            paths_match_prefix
                .then(|| receipt.as_ref().map(|r| r.supports_memory_only_zdr))
                .flatten()
        })
        .unwrap_or(false);

    // ADR 0060 §1: attach `install_receipt.spec_digest` ONLY when the paths
    // point to the installed prefix AND every receipt field plus the measured
    // `build_fingerprint` matches identically. If `install_receipt.json` is
    // present in the prefix and paths point to it, a mismatch fails closed.
    let verified_receipt = if paths_match_prefix {
        if let Some(r) = receipt {
            if r.kind != add.kind
                || r.attachment_mode != CacheAttachmentMode::Connector
                || r.version != version
                || r.build_fingerprint != build_fingerprint
                || r.supports_memory_only_zdr != supports_memory_only_zdr
                || r.supported_engines != supported_engines
                || r.supported_apis != supported_apis
            {
                return (
                    Err(error(
                        "invalid_install_receipt",
                        "prefix contents or flags do not match install_receipt.json; reinstall or remove the stale receipt",
                    )),
                    false,
                );
            }
            Some(CacheInstallReceipt {
                spec_digest: r.spec_digest,
            })
        } else {
            None
        }
    } else {
        None
    };

    let registration = CacheProfileRegistration {
        kind: add.kind,
        version: version.clone(),
        attachment_mode: CacheAttachmentMode::Connector,
        daemon_bin: daemon_bin.to_string_lossy().into_owned(),
        connector_dir: Some(connector_dir.to_string_lossy().into_owned()),
        supported_engines,
        supported_apis,
        supports_memory_only_zdr,
        build_fingerprint: build_fingerprint.clone(),
        revision: 1,
        state: CacheDriftState::Measured,
        install_receipt: verified_receipt,
    };
    if let Err(e) = registration.validate(&add.name) {
        return (
            Err(error("invalid_config", format!("{}: {}", e.path, e.detail))),
            false,
        );
    }

    let caches_path = caches_file_path(target);
    let host_doc = match host_document(target) {
        Ok(h) => h,
        Err(err) => return (Err(err), false),
    };
    let revision = {
        let lock = match lock_engines_for(&target.engines, service_owner(target)) {
            Ok(l) => l,
            Err(e) => return (Err(error("invalid_config", e.detail)), false),
        };
        let mut caches = match CachesFile::load(&caches_path) {
            Ok(c) => c,
            Err(e) => return (Err(error("invalid_config", e.detail)), false),
        };
        if caches.profiles.contains_key(&add.name) {
            return (
                Err(error(
                    "profile_exists",
                    format!(
                        "cache profile {} exists; use --name, or remove it first",
                        add.name
                    ),
                )),
                false,
            );
        }
        caches
            .profiles
            .insert(add.name.clone(), registration.clone());
        match write_caches(&caches, &lock, host_doc.as_ref()) {
            Ok(rev) => rev,
            Err(e) => return (Err(error("invalid_config", e.detail)), false),
        }
    };

    let out = json!({
        "name": add.name,
        "kind": registration.kind.as_str(),
        "version": registration.version,
        "attachment_mode": registration.attachment_mode.as_str(),
        "daemon_bin": registration.daemon_bin,
        "connector_dir": registration.connector_dir,
        "supports_memory_only_zdr": registration.supports_memory_only_zdr,
        "build_fingerprint": registration.build_fingerprint,
        "install_receipt": registration.install_receipt,
        "revision": revision,
        "file": caches_path.display().to_string(),
    });
    match publish(channel, target, out, revision, &caches_path).await {
        Ok(res) => (Ok(res), true),
        Err(err) if err.code == "publish_rejected" => {
            // Roll back caches.yaml if the running role refused publication.
            match write_caches_without(target, &add.name) {
                Ok(_) => (
                    Err(error(
                        "publish_rejected",
                        format!(
                            "{} (rolled back {})",
                            err.message
                                .split(" (the profile is written")
                                .next()
                                .unwrap_or(&err.message),
                            caches_path.display()
                        ),
                    )),
                    false,
                ),
                Err(_) => (Err(err), true),
            }
        }
        Err(err) => (Err(err), true),
    }
}

/// Preview or execute an artifact-only `keystone cache install <spec.yaml>`.
pub async fn install_and_register_cache(
    target: &Target,
    channel: &impl RoleChannel,
    spec: &CacheSpec,
    explicit_name: Option<&str>,
    confirm_digest: Option<&str>,
) -> Result<Value, HostAdminError> {
    let inputs = HttpInputs::with_https_redirects(MAX_CACHE_HTTPS_REDIRECTS)
        .map_err(|e| error("internal", e.to_string()))?;
    install_and_register_cache_with_provider(
        target,
        channel,
        spec,
        explicit_name,
        confirm_digest,
        CACHE_INSTALL_CONFIRM_DOMAIN,
        &inputs,
    )
    .await
}

/// Testable entry point for [`install_and_register_cache`].
pub async fn install_and_register_cache_with_provider(
    target: &Target,
    channel: &impl RoleChannel,
    spec: &CacheSpec,
    explicit_name: Option<&str>,
    confirm_digest: Option<&str>,
    domain: &str,
    provider: &dyn InputProvider,
) -> Result<Value, HostAdminError> {
    let name = explicit_name
        .map(str::to_owned)
        .unwrap_or_else(|| default_profile_name(spec));
    let preview: CacheInstallPreview =
        preview_cache_install(spec, &target.state_dir, &name, domain)?;
    refuse_existing_cache_install(target, &name, &preview.prefix)?;

    let Some(confirm) = confirm_digest else {
        return Ok(json!({
            "confirmed": false,
            "name": name,
            "kind": spec.cache.as_str(),
            "version": spec.version,
            "platform": { "os": spec.platform.os, "arch": spec.platform.arch },
            "attachment_mode": spec.attachment_mode.as_str(),
            "supports_memory_only_zdr": spec.supports_memory_only_zdr,
            "prefix": preview.prefix.display().to_string(),
            "spec_digest": preview.spec_digest,
            "confirmation_digest": preview.confirmation_digest,
            "daemon_archive": {
                "url": spec.daemon_archive.url,
                "sha256": spec.daemon_archive.sha256,
                "bytes": spec.daemon_archive.bytes,
            },
            "connector_artifact": spec.connector_artifact.as_ref().map(|c| json!({
                "url": c.url,
                "sha256": c.sha256,
                "bytes": c.bytes,
            })),
        }));
    };

    let normalized = confirm.trim().to_ascii_lowercase();
    let expected =
        cache_install_confirmation_digest(domain, spec, &preview.spec_digest, &preview.prefix);
    if normalized != expected {
        return Err(error(
            super::CONFIRMATION_STALE,
            format!(
                "confirmation digest mismatch (expected {expected}); re-preview `keystone cache install` and confirm with the current digest"
            ),
        ));
    }

    let owner = service_owner(target);
    let installed =
        install_cache_with_provider_for_owner(spec, &target.state_dir, &name, provider, owner)
            .await?;
    let add_req = CacheAdd {
        name: name.clone(),
        prefix: installed.prefix.clone(),
        kind: installed.kind,
        version: Some(installed.version.clone()),
        daemon_bin: Some(installed.daemon_bin.clone()),
        connector_dir: installed.connector_dir.clone(),
        supported_engines: Some(installed.supported_engines.clone()),
        supported_apis: Some(installed.supported_apis.clone()),
        supports_memory_only_zdr: Some(installed.supports_memory_only_zdr),
    };
    let (res, kept_in_caches_yaml) = add_cache_tracked(target, channel, &add_req).await;
    let mut val = match res {
        Ok(val) => val,
        Err(err) => {
            // Only delete the installed prefix if registration was never written
            // or was cleanly rolled back; re-read `caches.yaml` defensively in
            // case atomic rename persisted before a late fsync error, so we
            // never leave `caches.yaml` pointing to a deleted directory.
            let still_present = CachesFile::load(&caches_file_path(target))
                .map(|file| file.profiles.contains_key(&name))
                .unwrap_or(true);
            if !kept_in_caches_yaml && !still_present {
                let _ = std::fs::remove_dir_all(&installed.prefix);
            }
            return Err(err);
        }
    };
    val["confirmed"] = json!(true);
    val["prefix"] = json!(installed.prefix.display().to_string());
    val["spec_digest"] = json!(installed.spec_digest);
    Ok(val)
}

/// List all registered (`caches.yaml`) and declared (`role_document`) cache
/// profiles, annotated with live published status when the role answers.
pub async fn list_caches(
    target: &Target,
    channel: &impl RoleChannel,
) -> Result<Value, HostAdminError> {
    let caches_path = caches_file_path(target);
    let file = CachesFile::load(&caches_path).map_err(|e| error("invalid_config", e.detail))?;
    let declared = declared_caches_by_operator(target)?;
    let live = channel.ask(ControlRequest::List, LIST_REPLY).await.ok();
    let live_caches = live
        .as_ref()
        .filter(|v| v["ok"] == true)
        .and_then(|v| v.get("cache_profiles"))
        .and_then(Value::as_object);

    let mut items = Vec::new();
    for (name, reg, source) in file
        .profiles
        .iter()
        .map(|(k, v)| (k, v, "registered"))
        .chain(declared.iter().map(|(k, v)| (k, v, "declared")))
    {
        let published = live_caches.is_some_and(|m| m.contains_key(name));
        items.push(json!({
            "name": name,
            "source": source,
            "kind": reg.kind.as_str(),
            "version": reg.version,
            "attachment_mode": reg.attachment_mode.as_str(),
            "daemon_bin": reg.daemon_bin,
            "connector_dir": reg.connector_dir,
            "supports_memory_only_zdr": reg.supports_memory_only_zdr,
            "build_fingerprint": reg.build_fingerprint,
            "revision": reg.revision,
            "state": reg.state,
            "install_receipt": reg.install_receipt,
            "published": published,
        }));
    }
    Ok(json!({
        "caches": items,
        "file": caches_path.display().to_string(),
        "role_running": live.as_ref().is_some_and(|v| v["ok"] == true),
    }))
}

/// Show one registered or declared cache profile with a live drift check.
pub fn show_cache(target: &Target, name: &str) -> Result<Value, HostAdminError> {
    let caches_path = caches_file_path(target);
    let file = CachesFile::load(&caches_path).map_err(|e| error("invalid_config", e.detail))?;
    let declared = declared_caches_by_operator(target)?;
    let (source, reg) = if let Some(reg) = file.profiles.get(name) {
        ("registered", reg)
    } else if let Some(reg) = declared.get(name) {
        ("declared", reg)
    } else {
        return Err(error(
            "not_found",
            format!("cache profile `{name}` is not registered"),
        ));
    };

    let extra_uid = service_owner(target).map(|(u, _)| u);
    let live_check = measure_cache_prefix_for_owner(
        Path::new(&reg.daemon_bin),
        reg.connector_dir.as_deref().map(Path::new),
        reg.kind,
        extra_uid,
    );
    let (live_state, live_fingerprint, drift_detail) = match live_check {
        Ok(fp) if fp == reg.build_fingerprint => ("measured", Some(fp), None),
        Ok(fp) => (
            "drifted",
            Some(fp),
            Some("measured fingerprint differs from registered build_fingerprint".to_owned()),
        ),
        Err(e) => ("drifted", None, Some(e.to_string())),
    };

    Ok(json!({
        "name": name,
        "source": source,
        "kind": reg.kind.as_str(),
        "version": reg.version,
        "attachment_mode": reg.attachment_mode.as_str(),
        "daemon_bin": reg.daemon_bin,
        "connector_dir": reg.connector_dir,
        "supported_engines": reg.supported_engines,
        "supported_apis": reg.supported_apis,
        "supports_memory_only_zdr": reg.supports_memory_only_zdr,
        "build_fingerprint": reg.build_fingerprint,
        "revision": reg.revision,
        "state": reg.state,
        "install_receipt": reg.install_receipt,
        "live_state": live_state,
        "live_fingerprint": live_fingerprint,
        "drift_detail": drift_detail,
        "file": caches_path.display().to_string(),
    }))
}

fn write_caches_without(target: &Target, name: &str) -> Result<u64, keystone_config::ConfigError> {
    let lock = lock_engines_for(&target.engines, service_owner(target))?;
    let path = caches_file_path(target);
    let mut caches = CachesFile::load(&path)?;
    caches.profiles.remove(name);
    write_caches(&caches, &lock, None)
}

/// Two-phase removal of a registered cache profile (`keystone cache remove`).
/// Mirrors `engines::remove`: refuses operator-declared profiles in the role
/// document, contacts the running role even if `caches.yaml` already dropped
/// the entry (so interrupted Phase-2 removals are cleanly resumable), handles
/// `ClientError::Unanswered` as `outcome_unknown`, and notes any retained
/// installed prefix directory on disk.
pub async fn remove_cache(
    target: &Target,
    channel: &impl RoleChannel,
    name: &str,
    drain: bool,
) -> Result<Value, HostAdminError> {
    if !valid_profile_name(name) {
        return Err(error("invalid_config", "not a valid cache profile name"));
    }
    if declared_caches_by_operator(target)?.contains_key(name) {
        return Err(error(
            "invalid_config",
            format!(
                "cache profile {name} is declared in {}; edit that file and restart the role",
                target.role_document.display()
            ),
        ));
    }
    let caches_path = caches_file_path(target);
    let current = CachesFile::load(&caches_path).map_err(|e| error("invalid_config", e.detail))?;
    let registered = current.profiles.contains_key(name);
    let file_revision = current.revision;
    let not_registered = || {
        error(
            "not_found",
            format!(
                "cache profile `{name}` is not registered in {}",
                caches_path.display()
            ),
        )
    };

    // Phase 1: retire on the running role (if running), even if `caches.yaml`
    // no longer lists `name`, so a previously interrupted Phase-2 publish can finish.
    let (role_running, retired) = match channel
        .ask(
            ControlRequest::RemoveCache {
                profile: name.to_owned(),
                drain,
            },
            REMOVE_REPLY,
        )
        .await
    {
        Ok(reply) if reply["ok"] == true => (true, reply["retired"] == true),
        Ok(reply) => {
            let code = closed(reply["code"].as_str().unwrap_or(""));
            let mut msg = reply["message"]
                .as_str()
                .unwrap_or("cache profile removal refused")
                .to_owned();
            if let Some(deps) = reply["deployments"].as_array() {
                let names: Vec<&str> = deps.iter().filter_map(Value::as_str).collect();
                if !names.is_empty() {
                    msg.push_str(&format!(" (deployments: {})", names.join(", ")));
                }
            }
            return Err(error(code, msg));
        }
        Err(ClientError::Unanswered(e)) => {
            return Err(error(
                "outcome_unknown",
                format!(
                    "{e}; the role received the removal request for cache profile `{name}` but did not answer in time: run `keystone cache list`, and rerun `keystone cache remove {name}` to finish"
                ),
            ));
        }
        Err(_) if !registered => return Err(not_registered()),
        Err(ClientError::NotRunning(_)) => (false, false),
        Err(e) => {
            return Err(error(
                "agent_unreachable",
                format!(
                    "could not contact running role to retire cache profile {name}: {e}; nothing was removed"
                ),
            ));
        }
    };

    if !registered && !retired {
        return Err(not_registered());
    }

    // Phase 2: remove from `caches.yaml` under the shared lock (if still present).
    let revision = if registered {
        write_caches_without(target, name).map_err(|e| {
            error(
                "internal",
                format!(
                    "{}: {}; {}. Run `keystone cache remove {name}` again to finish",
                    e.path,
                    e.detail,
                    if retired {
                        format!("{name} is retired, so nothing new is placed on it")
                    } else {
                        "nothing was removed".into()
                    }
                ),
            )
        })?
    } else {
        file_revision
    };

    let installed_prefix = cache_prefix_dir(&target.state_dir, name);
    let retained_prefix = installed_prefix
        .exists()
        .then(|| installed_prefix.display().to_string());

    let mut out = json!({
        "name": name,
        "removed": true,
        "revision": revision,
        "file": caches_path.display().to_string(),
    });
    if let Some(ref prefix) = retained_prefix {
        out["retained_prefix"] = json!(prefix);
    }

    if role_running {
        match channel.ask(ControlRequest::Add, ADD_REPLY).await {
            Ok(reply) if reply["ok"] == true => {
                out["published"] = reply["published"].clone();
                if let Some(prefix) = retained_prefix {
                    out["notice"] = json!(format!(
                        "removed cache profile `{name}` from {}; installed files remain at {prefix} (delete that directory manually before reinstalling under the same name)",
                        caches_path.display()
                    ));
                }
                Ok(out)
            }
            Ok(reply) => Err(error(
                closed(reply["code"].as_str().unwrap_or("")),
                format!(
                    "{}; cache profile `{name}` is out of {} (revision {revision}) but the role has not published its removal; run `keystone cache remove {name}` again to finish",
                    reply["message"].as_str().unwrap_or("refused"),
                    caches_path.display()
                ),
            )),
            Err(e) => Err(error(
                "agent_unreachable",
                format!(
                    "{e}; cache profile `{name}` is out of {} (revision {revision}) but its removal may not be published; run `keystone cache list`, and `keystone cache remove {name}` again to finish",
                    caches_path.display()
                ),
            )),
        }
    } else {
        out["published"] = json!("role_not_running");
        let mut notice = format!(
            "removed from {} (revision {revision}); start keystone (`{}`) to publish",
            caches_path.display(),
            start_command(target),
        );
        if let Some(prefix) = retained_prefix {
            notice.push_str(&format!(
                "\ninstalled files remain at {prefix} (delete that directory manually before reinstalling under the same name)"
            ));
        }
        out["notice"] = json!(notice);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache_install::{PrefixInstallReceipt, INSTALL_RECEIPT_FILE};
    use async_trait::async_trait;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Mutex;

    struct MockChannel {
        replies: Mutex<Vec<Result<Value, ClientError>>>,
        seen: Mutex<Vec<ControlRequest>>,
    }

    impl MockChannel {
        fn new(replies: Vec<Result<Value, ClientError>>) -> Self {
            Self {
                replies: Mutex::new(replies),
                seen: Mutex::new(Vec::new()),
            }
        }
    }

    impl RoleChannel for MockChannel {
        async fn ask(
            &self,
            request: ControlRequest,
            _timeout: Duration,
        ) -> Result<Value, ClientError> {
            self.seen.lock().unwrap().push(request);
            self.replies.lock().unwrap().remove(0)
        }
    }

    struct MapInputs(BTreeMap<String, Vec<u8>>);

    #[async_trait]
    impl InputProvider for MapInputs {
        async fn artifact(
            &self,
            origin: &str,
            destination: &Path,
            limit: u64,
        ) -> crate::engine_install::Result<()> {
            let data = self
                .0
                .get(origin)
                .ok_or_else(|| crate::engine_install::Error::Refused("not_found".into()))?;
            if data.len() as u64 > limit {
                return Err(crate::engine_install::Error::Refused("disk_limit".into()));
            }
            fs::write(destination, data)?;
            Ok(())
        }
    }

    fn make_prefix(root: &Path) -> PathBuf {
        let prefix = root.join("skv-prefix");
        let bin = prefix.join("bin");
        let vllm = prefix.join("connector/shardiokv_vllm");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&vllm).unwrap();
        for d in [root, &prefix, &bin, &prefix.join("connector"), &vllm] {
            fs::set_permissions(d, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let daemon = bin.join("shardiokv-daemon");
        fs::write(
            &daemon,
            "#!/bin/sh\necho 'shardiokv-daemon 0.8.0 (abc123)'\n",
        )
        .unwrap();
        fs::set_permissions(&daemon, fs::Permissions::from_mode(0o755)).unwrap();
        let init_py = vllm.join("__init__.py");
        fs::write(&init_py, "# ok\n").unwrap();
        fs::set_permissions(&init_py, fs::Permissions::from_mode(0o644)).unwrap();
        prefix
    }

    fn make_target(root: &Path) -> Target {
        let state_dir = root.join("state");
        fs::create_dir_all(&state_dir).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
        Target {
            role_document: state_dir.join("config/standalone.yaml"),
            kind: RoleKind::Standalone,
            engines: keystone_config::registration::engines_path(&state_dir),
            socket: state_dir.join("control.sock"),
            state_dir,
        }
    }

    fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for &(name, data) in entries {
            let local_offset = out.len() as u32;
            let mut crc = flate2::Crc::new();
            crc.update(data);
            let crc_val = crc.sum();
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&crc_val.to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);

            cd.extend_from_slice(b"PK\x01\x02");
            cd.extend_from_slice(&((3u16 << 8) | 20).to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&crc_val.to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&((0o100644u32) << 16).to_le_bytes());
            cd.extend_from_slice(&local_offset.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cd_offset = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[tokio::test]
    async fn cache_add_list_show_drift_and_resumable_remove_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let prefix = make_prefix(tmp.path());
        let target = make_target(tmp.path());

        // 1. Add cache: probes version strictly ("0.8.0", ignoring "(abc123)").
        let ch = MockChannel::new(vec![Ok(json!({"ok": true, "published": "published"}))]);
        let added = add_cache(
            &target,
            &ch,
            &CacheAdd {
                name: "skv-080".into(),
                prefix: prefix.clone(),
                kind: CacheBackend::ShardioKv,
                version: None,
                daemon_bin: None,
                connector_dir: None,
                supported_engines: None,
                supported_apis: None,
                supports_memory_only_zdr: Some(true),
            },
        )
        .await
        .unwrap();
        assert_eq!(added["name"], "skv-080");
        assert_eq!(added["version"], "0.8.0");
        assert_eq!(added["supports_memory_only_zdr"], true);
        assert_eq!(added["published"], "published");

        // 2. Duplicate name refused.
        let ch_dup = MockChannel::new(vec![]);
        let err = add_cache(
            &target,
            &ch_dup,
            &CacheAdd {
                name: "skv-080".into(),
                prefix: prefix.clone(),
                kind: CacheBackend::ShardioKv,
                version: Some("0.8.0".into()),
                daemon_bin: None,
                connector_dir: None,
                supported_engines: None,
                supported_apis: None,
                supports_memory_only_zdr: None,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, "profile_exists");

        // 3. List & show (measured, then tampered -> drifted).
        let ch_list = MockChannel::new(vec![Ok(json!({
            "ok": true,
            "cache_profiles": { "skv-080": {} }
        }))]);
        let listed = list_caches(&target, &ch_list).await.unwrap();
        assert_eq!(listed["caches"].as_array().unwrap().len(), 1);
        assert_eq!(listed["caches"][0]["published"], true);

        let shown = show_cache(&target, "skv-080").unwrap();
        assert_eq!(shown["live_state"], "measured");

        fs::write(
            prefix.join("connector/shardiokv_vllm/__init__.py"),
            "# tampered\n",
        )
        .unwrap();
        let drifted = show_cache(&target, "skv-080").unwrap();
        assert_eq!(drifted["live_state"], "drifted");

        // 4. Remove refused when in use (caches.yaml stays intact).
        let ch_in_use = MockChannel::new(vec![Ok(json!({
            "ok": false,
            "code": "profile_in_use",
            "deployments": ["chat-zdr"],
            "message": "in use"
        }))]);
        let err = remove_cache(&target, &ch_in_use, "skv-080", false)
            .await
            .unwrap_err();
        assert_eq!(err.code, "profile_in_use");
        assert!(CachesFile::load(&caches_file_path(&target))
            .unwrap()
            .profiles
            .contains_key("skv-080"));

        // 5. Phase-2 publish fails after caches.yaml was rewritten -> rerun resumes cleanly!
        let ch_interrupted = MockChannel::new(vec![
            Ok(json!({"ok": true, "retired": true})),
            Ok(json!({"ok": false, "code": "publish_rejected", "message": "busy"})),
        ]);
        let err = remove_cache(&target, &ch_interrupted, "skv-080", true)
            .await
            .unwrap_err();
        assert_eq!(err.code, "publish_rejected");
        assert!(CachesFile::load(&caches_file_path(&target))
            .unwrap()
            .profiles
            .is_empty());

        // Rerun `remove_cache` even though `caches.yaml` already dropped `skv-080`.
        let ch_resume = MockChannel::new(vec![
            Ok(json!({"ok": true, "retired": true})),
            Ok(json!({"ok": true, "published": "published"})),
        ]);
        let resumed = remove_cache(&target, &ch_resume, "skv-080", true)
            .await
            .unwrap();
        assert_eq!(resumed["removed"], true);
        assert_eq!(resumed["published"], "published");
        assert_eq!(
            *ch_resume.seen.lock().unwrap(),
            vec![
                ControlRequest::RemoveCache {
                    profile: "skv-080".into(),
                    drain: true,
                },
                ControlRequest::Add,
            ]
        );
    }

    #[tokio::test]
    async fn add_cache_refuses_tampered_install_receipt_and_leaf_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let prefix = make_prefix(tmp.path());
        let target = make_target(tmp.path());

        // Write a receipt whose `build_fingerprint` does not match the prefix files.
        let fake_receipt = PrefixInstallReceipt {
            schema_version: 1,
            spec_digest: format!("sha256:{}", "a".repeat(64)),
            build_fingerprint: format!("sha256:{}", "b".repeat(64)),
            kind: CacheBackend::ShardioKv,
            version: "0.8.0".into(),
            attachment_mode: CacheAttachmentMode::Connector,
            supported_engines: vec![Engine::Vllm, Engine::Sglang],
            supported_apis: vec![DeploymentApi::Chat],
            supports_memory_only_zdr: true,
            daemon_sha256: "c".repeat(64),
            connector_sha256: Some("d".repeat(64)),
            installed_at_ms: 1,
        };
        fs::write(
            prefix.join(INSTALL_RECEIPT_FILE),
            serde_json::to_vec(&fake_receipt).unwrap(),
        )
        .unwrap();

        let ch = MockChannel::new(vec![]);
        let err = add_cache(
            &target,
            &ch,
            &CacheAdd {
                name: "skv-forged".into(),
                prefix: prefix.clone(),
                kind: CacheBackend::ShardioKv,
                version: Some("0.8.0".into()),
                daemon_bin: None,
                connector_dir: None,
                supported_engines: None,
                supported_apis: None,
                supports_memory_only_zdr: Some(true),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, "invalid_install_receipt");

        // Leaf symlinked prefix is refused before canonicalize.
        let link = tmp.path().join("link-prefix");
        std::os::unix::fs::symlink(&prefix, &link).unwrap();
        let err = add_cache(
            &target,
            &ch,
            &CacheAdd {
                name: "skv-link".into(),
                prefix: link,
                kind: CacheBackend::ShardioKv,
                version: Some("0.8.0".into()),
                daemon_bin: None,
                connector_dir: None,
                supported_engines: None,
                supported_apis: None,
                supports_memory_only_zdr: None,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, "invalid_config");
        assert!(err.message.contains("symlink"));
    }

    #[tokio::test]
    async fn install_rollback_removes_prefix_only_when_caches_yaml_was_rolled_back() {
        use sha2::{Digest, Sha256};

        let tmp = tempfile::tempdir().unwrap();
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let target = make_target(tmp.path());

        let daemon_zip = build_stored_zip(&[("bin/shardiokv-daemon", b"#!/bin/sh\necho 0.8.0\n")]);
        let wheel_zip = build_stored_zip(&[
            ("shardiokv_vllm/__init__.py", b"# ok\n"),
            (
                "shardiokv-0.8.0.dist-info/METADATA",
                b"Name: shardiokv\nVersion: 0.8.0\n",
            ),
        ]);
        let spec = CacheSpec {
            schema_version: 1,
            kind: "cache_spec".into(),
            cache: CacheBackend::ShardioKv,
            version: "0.8.0".into(),
            platform: keystone_config::cache::CachePlatform {
                os: "linux".into(),
                arch: crate::cache_install::current_arch().into(),
            },
            attachment_mode: CacheAttachmentMode::Connector,
            supported_engines: vec![Engine::Vllm, Engine::Sglang],
            supported_apis: vec![DeploymentApi::Chat],
            supports_memory_only_zdr: true,
            daemon_archive: keystone_config::cache::CacheArtifact {
                url: "https://downloads.example.com/daemon.zip".into(),
                sha256: hex::encode(Sha256::digest(&daemon_zip)),
                bytes: Some(daemon_zip.len() as u64),
            },
            connector_artifact: Some(keystone_config::cache::CacheArtifact {
                url: "https://downloads.example.com/skv.whl".into(),
                sha256: hex::encode(Sha256::digest(&wheel_zip)),
                bytes: Some(wheel_zip.len() as u64),
            }),
        };
        let mut map = BTreeMap::new();
        map.insert(spec.daemon_archive.url.clone(), daemon_zip);
        map.insert(
            spec.connector_artifact.as_ref().unwrap().url.clone(),
            wheel_zip,
        );
        let inputs = MapInputs(map);

        // Case 1: `publish_rejected` rolls back `caches.yaml` AND removes prefix.
        let prev1 = preview_cache_install(
            &spec,
            &target.state_dir,
            "skv-rej",
            CACHE_INSTALL_CONFIRM_DOMAIN,
        )
        .unwrap();
        let ch_rej = MockChannel::new(vec![Ok(
            json!({"ok": false, "code": "publish_rejected", "message": "denied"}),
        )]);
        let err = install_and_register_cache_with_provider(
            &target,
            &ch_rej,
            &spec,
            Some("skv-rej"),
            Some(&prev1.confirmation_digest),
            CACHE_INSTALL_CONFIRM_DOMAIN,
            &inputs,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, "publish_rejected");
        assert!(err.message.contains("rolled back"));
        assert!(!prev1.prefix.exists());
        assert!(!CachesFile::load(&caches_file_path(&target))
            .unwrap()
            .profiles
            .contains_key("skv-rej"));

        // Case 2: `agent_unreachable` keeps BOTH `caches.yaml` AND prefix (no dangling entry).
        let prev2 = preview_cache_install(
            &spec,
            &target.state_dir,
            "skv-unreach",
            CACHE_INSTALL_CONFIRM_DOMAIN,
        )
        .unwrap();
        let ch_unreach = MockChannel::new(vec![Err(ClientError::Unanswered("timeout".into()))]);
        let err = install_and_register_cache_with_provider(
            &target,
            &ch_unreach,
            &spec,
            Some("skv-unreach"),
            Some(&prev2.confirmation_digest),
            CACHE_INSTALL_CONFIRM_DOMAIN,
            &inputs,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, "agent_unreachable");
        assert!(prev2.prefix.exists());
        assert!(CachesFile::load(&caches_file_path(&target))
            .unwrap()
            .profiles
            .contains_key("skv-unreach"));
    }

    #[tokio::test]
    async fn add_cache_prefers_unified_shardiokv_over_wrapper_when_both_exist() {
        let tmp = tempfile::tempdir().unwrap();
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let prefix = make_prefix(tmp.path());
        let unified = prefix.join("bin/shardiokv");
        fs::write(&unified, "#!/bin/sh\necho 'shardiokv 0.8.0'\n").unwrap();
        fs::set_permissions(&unified, fs::Permissions::from_mode(0o755)).unwrap();
        let target = make_target(tmp.path());
        let ch = MockChannel::new(vec![Ok(json!({"ok": true, "published": "published"}))]);
        let req = CacheAdd {
            name: "skv-both".into(),
            kind: CacheBackend::ShardioKv,
            prefix: prefix.clone(),
            version: None,
            daemon_bin: None,
            connector_dir: None,
            supported_engines: None,
            supported_apis: None,
            supports_memory_only_zdr: Some(true),
        };
        let out = add_cache(&target, &ch, &req).await.unwrap();
        let daemon_str = out["daemon_bin"].as_str().unwrap();
        assert!(
            daemon_str.ends_with("/bin/shardiokv"),
            "expected unified shardiokv binary, got {daemon_str}"
        );
    }
}
