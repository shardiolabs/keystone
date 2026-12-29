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
    HostAdminError, RoleChannel, RoleKind, Target, REMOVE_REPLY,
};
use crate::cache_install::{
    cache_install_confirmation_digest, default_profile_name, install_cache_with_provider,
    preview_cache_install, read_prefix_receipt, CacheInstallPreview, CACHE_INSTALL_CONFIRM_DOMAIN,
};
use crate::control_socket::{ClientError, ControlRequest};
use crate::engine_install::{HttpInputs, InputProvider};
use keystone_config::cache::{
    measure_cache_prefix, CacheAttachmentMode, CacheBackend, CacheDriftState, CacheInstallReceipt,
    CacheProfileRegistration, CacheSpec,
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

fn refuse_existing_cache(target: &Target, name: &str) -> Result<(), HostAdminError> {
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

/// Probe `<daemon_bin> --version` with a strict 5-second timeout when
/// `--version` was not explicitly passed and no `install_receipt.json` exists.
fn probe_daemon_version(daemon_bin: &Path) -> Option<String> {
    use std::io::Read as _;
    use std::process::Stdio;
    let mut child = std::process::Command::new(daemon_bin)
        .arg("--version")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let status = loop {
        match child.try_wait().ok()? {
            Some(status) => break status,
            None if std::time::Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    };
    if !status.success() {
        return None;
    }
    let mut buf = Vec::new();
    child.stdout?.take(4096).read_to_end(&mut buf).ok()?;
    let stdout = String::from_utf8_lossy(&buf);
    let token = stdout
        .split_whitespace()
        .rev()
        .find(|tok| tok.chars().any(|c| c.is_ascii_digit()))?
        .trim_start_matches('v');
    (!token.is_empty() && token.len() <= 64 && token.bytes().all(|b| b.is_ascii_graphic()))
        .then(|| token.to_owned())
}

/// Register and measure a cache prefix in `caches.yaml` and publish live to
/// the running role (if any).
pub async fn add_cache(
    target: &Target,
    channel: &impl RoleChannel,
    add: &CacheAdd,
) -> Result<Value, HostAdminError> {
    if !valid_profile_name(&add.name) {
        return Err(error(
            "invalid_config",
            "cache profile names must be 1..=64 lowercase ASCII letters, digits, `-`, or `_`, starting with a letter or digit",
        ));
    }
    refuse_existing_cache(target, &add.name)?;

    let canonical_prefix = std::fs::canonicalize(&add.prefix).map_err(|e| {
        error(
            "invalid_config",
            format!("cache prefix {}: {e}", add.prefix.display()),
        )
    })?;
    let receipt = read_prefix_receipt(&canonical_prefix)?;

    let default_bin = match add.kind {
        CacheBackend::ShardioKv => canonical_prefix.join("bin/shardiokv-daemon"),
    };
    let raw_daemon = add.daemon_bin.clone().unwrap_or(default_bin);
    let daemon_bin = std::fs::canonicalize(&raw_daemon).map_err(|e| {
        error(
            "invalid_config",
            format!("daemon binary {}: {e}", raw_daemon.display()),
        )
    })?;

    let raw_conn = add
        .connector_dir
        .clone()
        .unwrap_or_else(|| canonical_prefix.join("connector"));
    let connector_dir = std::fs::canonicalize(&raw_conn).map_err(|e| {
        error(
            "invalid_config",
            format!("connector directory {}: {e}", raw_conn.display()),
        )
    })?;

    let build_fingerprint = measure_cache_prefix(&daemon_bin, Some(&connector_dir), add.kind)
        .map_err(|e| error("invalid_config", e.to_string()))?;

    let version = add
        .version
        .clone()
        .or_else(|| receipt.as_ref().map(|r| r.version.clone()))
        .or_else(|| probe_daemon_version(&daemon_bin))
        .ok_or_else(|| {
            error(
                "invalid_config",
                "could not determine cache daemon version; pass --version",
            )
        })?;

    let supported_engines = add
        .supported_engines
        .clone()
        .or_else(|| receipt.as_ref().map(|r| r.supported_engines.clone()))
        .unwrap_or_else(|| vec![Engine::Vllm, Engine::Sglang]);
    let supported_apis = add
        .supported_apis
        .clone()
        .or_else(|| receipt.as_ref().map(|r| r.supported_apis.clone()))
        .unwrap_or_else(|| vec![DeploymentApi::Chat]);
    let supports_memory_only_zdr = add
        .supports_memory_only_zdr
        .or_else(|| receipt.as_ref().map(|r| r.supports_memory_only_zdr))
        .unwrap_or(false);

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
        install_receipt: receipt.map(|r| CacheInstallReceipt {
            spec_digest: r.spec_digest,
        }),
    };
    registration
        .validate(&add.name)
        .map_err(|e| error("invalid_config", format!("{}: {}", e.path, e.detail)))?;

    let caches_path = caches_file_path(target);
    let host_doc = host_document(target)?;
    let revision = {
        let lock = lock_engines_for(&target.engines, service_owner(target))
            .map_err(|e| error("invalid_config", e.detail))?;
        let mut caches =
            CachesFile::load(&caches_path).map_err(|e| error("invalid_config", e.detail))?;
        if caches.profiles.contains_key(&add.name) {
            return Err(error(
                "profile_exists",
                format!(
                    "cache profile {} exists; use --name, or remove it first",
                    add.name
                ),
            ));
        }
        caches
            .profiles
            .insert(add.name.clone(), registration.clone());
        write_caches(&caches, &lock, host_doc.as_ref())
            .map_err(|e| error("invalid_config", e.detail))?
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
        Ok(res) => Ok(res),
        Err(err) if err.code == "publish_rejected" => {
            // Roll back caches.yaml if the running role refused publication.
            let _ = write_caches_without(target, &add.name);
            Err(err)
        }
        Err(err) => Err(err),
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
    let inputs = HttpInputs::new().map_err(|e| error("internal", e.to_string()))?;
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
    refuse_existing_cache(target, &name)?;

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

    let installed = install_cache_with_provider(spec, &target.state_dir, &name, provider).await?;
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
    let mut res = match add_cache(target, channel, &add_req).await {
        Ok(val) => val,
        Err(err) => {
            let _ = std::fs::remove_dir_all(&installed.prefix);
            return Err(err);
        }
    };
    res["confirmed"] = json!(true);
    res["prefix"] = json!(installed.prefix.display().to_string());
    res["spec_digest"] = json!(installed.spec_digest);
    Ok(res)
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

    let live_check = measure_cache_prefix(
        Path::new(&reg.daemon_bin),
        reg.connector_dir.as_deref().map(Path::new),
        reg.kind,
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
/// Refuses operator-declared profiles in the role document, retires on the
/// running role first (draining active deployments when `drain` is true), then
/// rewrites `caches.yaml` and publishes the removal.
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
    if !current.profiles.contains_key(name) {
        return Err(error(
            "not_found",
            format!(
                "cache profile `{name}` is not registered in {}",
                caches_path.display()
            ),
        ));
    }

    // Phase 1: retire on the running role (if running).
    let role_running = match channel
        .ask(
            ControlRequest::RemoveCache {
                profile: name.to_owned(),
                drain,
            },
            REMOVE_REPLY,
        )
        .await
    {
        Ok(reply) if reply["ok"] == true => true,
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
        Err(ClientError::NotRunning(_)) => false,
        Err(e) => {
            return Err(error(
                "agent_unreachable",
                format!("could not contact running role to retire cache profile {name}: {e}"),
            ));
        }
    };

    // Phase 2: remove from `caches.yaml` under the shared lock.
    let revision =
        write_caches_without(target, name).map_err(|e| error("invalid_config", e.detail))?;

    let mut out = json!({
        "name": name,
        "removed": true,
        "revision": revision,
        "file": caches_path.display().to_string(),
    });
    if role_running {
        publish(channel, target, out, revision, &caches_path).await
    } else {
        out["published"] = json!("role_not_running");
        out["notice"] = json!(format!(
            "removed from {} (revision {revision}); start keystone (`{}`) to publish",
            caches_path.display(),
            start_command(target),
        ));
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
        fs::write(&daemon, "#!/bin/sh\necho shardiokv-daemon 0.8.0\n").unwrap();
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

    #[tokio::test]
    async fn cache_add_list_show_drift_and_two_phase_remove_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let prefix = make_prefix(tmp.path());
        let target = make_target(tmp.path());

        // 1. Add cache (live role accepts publication).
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

        // 5. Remove confirmed -> RemoveCache then Add sent, caches.yaml cleared.
        let ch_ok = MockChannel::new(vec![
            Ok(json!({"ok": true, "retired": true})),
            Ok(json!({"ok": true, "published": "published"})),
        ]);
        let removed = remove_cache(&target, &ch_ok, "skv-080", true)
            .await
            .unwrap();
        assert_eq!(removed["removed"], true);
        assert_eq!(removed["published"], "published");
        assert_eq!(
            *ch_ok.seen.lock().unwrap(),
            vec![
                ControlRequest::RemoveCache {
                    profile: "skv-080".into(),
                    drain: true,
                },
                ControlRequest::Add,
            ]
        );
        assert!(CachesFile::load(&caches_file_path(&target))
            .unwrap()
            .profiles
            .is_empty());
    }
}
