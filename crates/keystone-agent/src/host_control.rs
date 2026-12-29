//! ADR 0018 §3, §4: the host's answers to `keystone engine add`, `remove` and
//! `list` over the control socket. Add re-reads host.yaml merged with its
//! engines.yaml and publishes it live; remove retires the profile on the
//! server and answers once the server confirmed it. review decision C1: the
//! role never writes engines.yaml (under the system units `/etc` is read-only
//! to it); the CLI writes it after the confirmation, then asks for the reload
//! that publishes the removal. Nothing here reaches an engine.
use crate::control_socket::{ControlHandler, ControlRequest};
use crate::journal::HostJournal;
use crate::profiles::ProfileSet;
use crate::session::{ProfileUpdates, PublishOutcome, RetireOutcome};
use keystone_config::registration::{
    only_profiles_differ, removed_cache_profiles, removed_profiles,
};
use keystone_config::remote_roles::HostConfig;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// How long `add` waits for the server's verdict on a publication.
pub const PUBLISH_BOUND: Duration = Duration::from_secs(30);
/// How long `remove` waits for a terminal retirement answer (a drain stops
/// deployments first).
pub const RETIRE_BOUND: Duration = Duration::from_secs(960);

/// Probe callback that measures an engine executable's real build fingerprint
/// once a held host boot is resumed (ADR 0047 §1).
pub type EngineVersionProbe = Arc<
    dyn Fn(keystone_config::engine_policy::Engine, &std::path::Path) -> Result<String, String>
        + Send
        + Sync,
>;

pub struct HostControl {
    /// The role's host.yaml.
    document: PathBuf,
    /// The role's engines.yaml, resolved by the same rule as `keystone engine`
    /// (ADR 0018 §2).
    engines: PathBuf,
    /// The document the role started with. Only runtime profiles change live;
    /// boot-deferred `held:unprobed` placeholders are replaced in place after
    /// Resume without changing any non-profile setting (ADR 0018 §3).
    running: std::sync::RwLock<HostConfig>,
    updates: Arc<ProfileUpdates>,
    journal: Arc<HostJournal>,
    /// One add, remove, or resume at a time; `list` and `hold_status` never wait.
    mutation: tokio::sync::Mutex<()>,
    /// ADR 0047: this host boot's hold gate.
    hold: Arc<keystone_domain::hold::HoldGate>,
    /// Optional native executor for live surviving/waiting hold inventory.
    execution: Option<Arc<crate::native_execution::NativeHostExecution>>,
    /// ADR 0047 §6: optional local administrator token required for host-local
    /// Resume over the owner-protected control socket.
    local_admin_token: Option<String>,
    /// Serializes local host Resume attempts so exact-snapshot prepare/commit
    /// stays atomic against concurrent local callers.
    resume_lock: tokio::sync::Mutex<()>,
    /// ADR 0047 §1: real version probe used after Resume to replace
    /// `held:unprobed` placeholders inside `running`.
    reprobe_version: Option<EngineVersionProbe>,
}

fn refused(code: &str, message: impl Into<String>) -> Value {
    json!({"ok": false, "code": code, "message": message.into()})
}

fn invalid(error: keystone_config::ConfigError) -> Value {
    refused(
        "invalid_config",
        format!("{}: {}", error.path, error.detail),
    )
}

impl HostControl {
    pub fn new(
        document: PathBuf,
        engines: PathBuf,
        running: HostConfig,
        updates: Arc<ProfileUpdates>,
        journal: Arc<HostJournal>,
    ) -> Arc<Self> {
        Arc::new(Self {
            document,
            engines,
            running: std::sync::RwLock::new(running),
            updates,
            journal,
            mutation: tokio::sync::Mutex::new(()),
            hold: keystone_domain::hold::HoldGate::unheld(keystone_domain::hold::HoldRole::Host),
            execution: None,
            local_admin_token: None,
            resume_lock: tokio::sync::Mutex::new(()),
            reprobe_version: None,
        })
    }

    /// ADR 0047: construct a host control handler wired to this boot's hold
    /// gate, optional native executor (for hold inventory), and optional local
    /// administrator token.
    #[allow(clippy::too_many_arguments)]
    pub fn with_hold(
        document: PathBuf,
        engines: PathBuf,
        running: HostConfig,
        updates: Arc<ProfileUpdates>,
        journal: Arc<HostJournal>,
        hold: Arc<keystone_domain::hold::HoldGate>,
        execution: Option<Arc<crate::native_execution::NativeHostExecution>>,
        local_admin_token: Option<String>,
    ) -> Arc<Self> {
        Self::with_hold_and_probe(
            document,
            engines,
            running,
            updates,
            journal,
            hold,
            execution,
            local_admin_token,
            None,
        )
    }

    /// ADR 0047 §1: construct a host control handler with a real engine version
    /// probe used after Resume to replace boot-deferred `held:unprobed`
    /// placeholders in place without mutating non-profile start settings.
    #[allow(clippy::too_many_arguments)]
    pub fn with_hold_and_probe(
        document: PathBuf,
        engines: PathBuf,
        running: HostConfig,
        updates: Arc<ProfileUpdates>,
        journal: Arc<HostJournal>,
        hold: Arc<keystone_domain::hold::HoldGate>,
        execution: Option<Arc<crate::native_execution::NativeHostExecution>>,
        local_admin_token: Option<String>,
        reprobe_version: Option<EngineVersionProbe>,
    ) -> Arc<Self> {
        Arc::new(Self {
            document,
            engines,
            running: std::sync::RwLock::new(running),
            updates,
            journal,
            mutation: tokio::sync::Mutex::new(()),
            hold,
            execution,
            local_admin_token,
            resume_lock: tokio::sync::Mutex::new(()),
            reprobe_version,
        })
    }

    pub fn hold(&self) -> &Arc<keystone_domain::hold::HoldGate> {
        &self.hold
    }

    pub fn hold_snapshot(&self) -> keystone_domain::hold::HoldSnapshot {
        let (waiting, surviving) = self
            .execution
            .as_ref()
            .map(|e| e.hold_lists())
            .unwrap_or_default();
        let (resumed_at_ms, resumed_by) = self.hold.resumed_meta();
        keystone_domain::hold::HoldSnapshot::build(
            keystone_domain::hold::HoldRole::Host,
            self.hold.boot_id().to_owned(),
            self.hold.is_held(),
            self.hold.hold_revision(),
            waiting,
            surviving,
            Vec::new(),
            resumed_at_ms,
            resumed_by,
        )
    }

    async fn resume_local(
        &self,
        request_id: &str,
        snapshot: Option<&str>,
        principal: &str,
        auth_token: Option<&str>,
    ) -> Value {
        use subtle::ConstantTimeEq;
        if let Some(expected) = &self.local_admin_token {
            let ok = auth_token.is_some_and(|presented| {
                presented.len() == expected.len()
                    && bool::from(presented.as_bytes().ct_eq(expected.as_bytes()))
            });
            if !ok {
                return refused(
                    "unauthorized",
                    "missing or invalid host local administrator credential",
                );
            }
        }
        let _guard = self.resume_lock.lock().await;
        // Bind local audit principal to the local administrative channel so an
        // arbitrary client string cannot spoof a server/controller identity.
        let local_principal = {
            let trimmed = principal.trim();
            if trimmed.is_empty() || trimmed == "local" || trimmed == "local_admin" {
                "local_admin".to_owned()
            } else if trimmed.starts_with("local_admin:") {
                trimmed.to_owned()
            } else {
                format!("local_admin:{trimmed}")
            }
        };
        let current = self.hold_snapshot();
        let now_ms = keystone_protocol::now_unix_ms();
        let was_held = self.hold.is_held();
        let audit_outcome = if was_held {
            "acknowledged"
        } else {
            "already_resumed"
        };
        if let Some(expected_fp) = snapshot {
            if was_held {
                if let Err(err) = self.hold.prepare_seal(
                    request_id,
                    self.hold.boot_id(),
                    current.hold_revision,
                    expected_fp,
                    &current.snapshot_fingerprint,
                    now_ms.saturating_add(30_000),
                    now_ms,
                ) {
                    return refused(err.code(), err.to_string());
                }
            } else if let Err(err) = self
                .hold
                .verify_snapshot(Some(expected_fp), &current.snapshot_fingerprint)
            {
                return refused(err.code(), err.to_string());
            }
            if let Err(err) = self.journal.record_hold_resumed(
                request_id,
                self.hold.boot_id(),
                &local_principal,
                "local",
                true,
                &current.snapshot_fingerprint,
                audit_outcome,
                now_ms,
            ) {
                self.hold.cancel_seal(request_id);
                return refused(
                    "audit_failed",
                    format!("could not write host resume audit record; host remains held ({err})"),
                );
            }
            let rechecked = self.hold_snapshot();
            let commit_now = keystone_protocol::now_unix_ms();
            let transition = if was_held {
                match self.hold.commit_prepared_resume(
                    request_id,
                    &local_principal,
                    &rechecked.snapshot_fingerprint,
                    commit_now,
                ) {
                    Ok(transition) => transition,
                    Err(err) => {
                        let _ = self.journal.record_hold_resumed(
                            request_id,
                            self.hold.boot_id(),
                            &local_principal,
                            "local",
                            true,
                            &rechecked.snapshot_fingerprint,
                            "aborted",
                            commit_now,
                        );
                        return refused(err.code(), err.to_string());
                    }
                }
            } else {
                match self.hold.release(
                    request_id,
                    &local_principal,
                    Some(expected_fp),
                    &rechecked.snapshot_fingerprint,
                    commit_now,
                ) {
                    Ok(transition) => transition,
                    Err(err) => return refused(err.code(), err.to_string()),
                }
            };
            let receipt = keystone_domain::hold::ResumeReceipt {
                api_version: "1".into(),
                role: keystone_domain::hold::HoldRole::Host,
                boot_id: self.hold.boot_id().to_owned(),
                hold_revision: transition.hold_revision,
                held: self.hold.is_held(),
                request_id: request_id.to_owned(),
                already_resumed: transition.already_resumed,
                snapshot_checked: true,
                snapshot_fingerprint: rechecked.snapshot_fingerprint,
                resumed_at_ms: transition.resumed_at_ms,
                resumed_by: transition.resumed_by,
                hosts: Vec::new(),
                all_hosts_acknowledged: true,
            };
            return json!({"ok": true, "receipt": receipt});
        }
        if let Err(err) = self.journal.record_hold_resumed(
            request_id,
            self.hold.boot_id(),
            &local_principal,
            "local",
            false,
            &current.snapshot_fingerprint,
            audit_outcome,
            now_ms,
        ) {
            return refused(
                "audit_failed",
                format!("could not write host resume audit record; host remains held ({err})"),
            );
        }
        let transition = match self.hold.release(
            request_id,
            &local_principal,
            None,
            &current.snapshot_fingerprint,
            now_ms,
        ) {
            Ok(transition) => transition,
            Err(err) => return refused(err.code(), err.to_string()),
        };
        let receipt = keystone_domain::hold::ResumeReceipt {
            api_version: "1".into(),
            role: keystone_domain::hold::HoldRole::Host,
            boot_id: self.hold.boot_id().to_owned(),
            hold_revision: transition.hold_revision,
            held: self.hold.is_held(),
            request_id: request_id.to_owned(),
            already_resumed: transition.already_resumed,
            snapshot_checked: false,
            snapshot_fingerprint: current.snapshot_fingerprint,
            resumed_at_ms: transition.resumed_at_ms,
            resumed_by: transition.resumed_by,
            hosts: Vec::new(),
            all_hosts_acknowledged: true,
        };
        json!({"ok": true, "receipt": receipt})
    }

    /// The document on disk, measured against the accepted set's inventory.
    async fn measured(&self) -> Result<ProfileSet, Value> {
        let running = self
            .running
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        // Owner decision 2026-09-25: the generic overrides the host started
        // with apply to the reloaded document too.
        let loaded =
            HostConfig::load_with_overrides(&self.document, &self.engines, &running.overrides)
                .map_err(invalid)?;
        // SPEC R01/T68, ADR 0038: reload names skipped inline and registered
        // profiles while continuing to publish every available engine.
        for profile in &loaded.skipped_profiles {
            let warning = profile.warning(&self.document);
            keystone_domain::role_log::notice(
                keystone_domain::role_log::Level::Warning,
                warning.strip_prefix("warning: ").unwrap_or(&warning),
            );
        }
        if let Ok(file) =
            keystone_config::registration::EnginesFile::load_with_custom(&self.engines)
        {
            for profile in file.runnable().1 {
                let warning = profile.warning(&self.engines);
                keystone_domain::role_log::notice(
                    keystone_domain::role_log::Level::Warning,
                    warning.strip_prefix("warning: ").unwrap_or(&warning),
                );
            }
        }
        // Owner decisions 2026-09-25: the models directory, the model-source
        // policy and the engine settings (runtime directory, port range and
        // the `local_engine` profiles) were resolved at start (flags,
        // environment, document, defaults) and change only with a restart,
        // like every setting outside runtime_profiles.
        let mut document = loaded.document;
        keystone_config::engine_settings::carry_start_settings(&running.document, &mut document);
        // ADR 0047 §1: if `running` already replaced a boot-deferred
        // `held:unprobed` placeholder with a real probed fingerprint, carry
        // that probed fingerprint forward whenever the on-disk document still
        // holds the placeholder so reloads never revert to `held:unprobed`.
        if let (Some(running_profiles), Some(doc_profiles)) = (
            running
                .document
                .get("runtime_profiles")
                .and_then(Value::as_object),
            document
                .get_mut("runtime_profiles")
                .and_then(Value::as_object_mut),
        ) {
            for (name, profile) in doc_profiles.iter_mut() {
                if profile.get("build_fingerprint").and_then(Value::as_str) == Some("held:unprobed")
                {
                    if let Some(probed_fp) = running_profiles
                        .get(name)
                        .and_then(|p| p.get("build_fingerprint"))
                        .and_then(Value::as_str)
                        .filter(|fp| *fp != "held:unprobed")
                    {
                        if let Some(obj) = profile.as_object_mut() {
                            obj.insert(
                                "build_fingerprint".into(),
                                Value::String(probed_fp.to_owned()),
                            );
                        }
                    }
                }
            }
        }
        let mut config = HostConfig::parse(&document.to_string()).map_err(invalid)?;
        config.held_out_profiles = loaded.held_out_profiles;
        // ADR 0018 §3: everything outside runtime_profiles needs a restart.
        if !only_profiles_differ(&running.document, &config.document) {
            return Err(refused(
                "publish_rejected",
                "the document changed outside runtime_profiles; only runtime profiles change live; restart the role to apply the rest",
            ));
        }
        let base = self.updates.profiles().accepted().inventory.clone();
        tokio::task::spawn_blocking(move || ProfileSet::measure(config, &base))
            .await
            .map_err(|_| refused("internal", "measuring the profiles failed"))
    }

    /// ADR 0047 §1: replace boot-deferred `held:unprobed` build fingerprints in
    /// `self.running` using the real engine version probe, then re-measure and
    /// publish through the ordinary ADR 0018 §3 profile path (preserving every
    /// non-profile start setting such as `device_inventory_digest`). Returns
    /// `true` once all unprobed placeholders are replaced and published (or
    /// staged for the next session when disconnected).
    pub async fn reprobe_unprobed_profiles(&self) -> bool {
        let Some(probe) = self.reprobe_version.clone() else {
            return true;
        };
        let _guard = self.mutation.lock().await;
        if self.hold.is_held() {
            return false;
        }
        let running = self
            .running
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let to_probe: Vec<(String, keystone_config::engine_policy::Engine, PathBuf)> = running
            .document
            .get("runtime_profiles")
            .and_then(Value::as_object)
            .map(|profiles| {
                profiles
                    .iter()
                    .filter_map(|(name, p)| {
                        if p.get("build_fingerprint").and_then(Value::as_str)
                            != Some("held:unprobed")
                        {
                            return None;
                        }
                        let engine = p
                            .get("engine")
                            .and_then(Value::as_str)
                            .and_then(keystone_config::engine_policy::Engine::from_name)?;
                        let exe = p.get("executable").and_then(Value::as_str)?;
                        Some((name.clone(), engine, PathBuf::from(exe)))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let updated_running = if to_probe.is_empty() {
            // Even if `self.running` was already probed on an earlier attempt,
            // a previous publish may have failed (`SessionEnded`, `Busy`, or
            // `Rejected`) leaving `updates.profiles().accepted()` still on
            // `held:unprobed`. Only short-circuit when the accepted set itself
            // no longer carries any unprobed placeholder.
            let accepted_has_unprobed = self
                .updates
                .profiles()
                .accepted()
                .config
                .document
                .get("runtime_profiles")
                .and_then(Value::as_object)
                .is_some_and(|profiles| {
                    profiles.values().any(|p| {
                        p.get("build_fingerprint").and_then(Value::as_str) == Some("held:unprobed")
                    })
                });
            if !accepted_has_unprobed {
                return true;
            }
            running
        } else {
            let probed = tokio::task::spawn_blocking(move || {
                let mut results = Vec::with_capacity(to_probe.len());
                for (name, engine, exe) in to_probe {
                    match (probe)(engine, &exe) {
                        Ok(fp) => results.push((name, fp)),
                        Err(err) => return Err((name, err)),
                    }
                }
                Ok(results)
            })
            .await;
            let probed = match probed {
                Ok(Ok(results)) => results,
                Ok(Err((name, err))) => {
                    keystone_domain::role_log::notice(
                        keystone_domain::role_log::Level::Warning,
                        &format!(
                            "post-resume version probe failed for profile `{name}`: {err}; profile remains held:unprobed"
                        ),
                    );
                    return false;
                }
                Err(_) => {
                    keystone_domain::role_log::notice(
                        keystone_domain::role_log::Level::Warning,
                        "post-resume version probe task failed; profile remains held:unprobed",
                    );
                    return false;
                }
            };
            let mut updated_doc = running.document.clone();
            if let Some(profiles) = updated_doc
                .get_mut("runtime_profiles")
                .and_then(Value::as_object_mut)
            {
                for (name, fp) in &probed {
                    if let Some(profile) = profiles.get_mut(name).and_then(Value::as_object_mut) {
                        profile.insert("build_fingerprint".into(), Value::String(fp.clone()));
                    }
                }
            }
            let mut updated_running = match HostConfig::parse(&updated_doc.to_string()) {
                Ok(cfg) => cfg,
                Err(err) => {
                    keystone_domain::role_log::notice(
                        keystone_domain::role_log::Level::Warning,
                        &format!(
                            "post-resume host document parse failed ({}: {}); profile remains held:unprobed",
                            err.path, err.detail
                        ),
                    );
                    return false;
                }
            };
            updated_running.overrides = running.overrides.clone();
            updated_running.held_out_profiles = running.held_out_profiles.clone();
            *self.running.write().unwrap_or_else(|e| e.into_inner()) = updated_running.clone();
            updated_running
        };

        let accepted = self.updates.profiles().accepted();
        let set = match self.measured().await {
            Ok(set) => set,
            Err(_) => {
                let base = accepted.inventory.clone();
                match tokio::task::spawn_blocking(move || {
                    ProfileSet::measure(updated_running, &base)
                })
                .await
                {
                    Ok(set) => set,
                    Err(_) => {
                        keystone_domain::role_log::notice(
                            keystone_domain::role_log::Level::Warning,
                            "post-resume profile measurement failed",
                        );
                        return false;
                    }
                }
            }
        };
        if set.fingerprint == accepted.fingerprint
            && set.config.held_out_profiles == accepted.config.held_out_profiles
        {
            return true;
        }
        let mut dropped = removed_profiles(&accepted.config.document, &set.config.document);
        dropped.extend(
            removed_cache_profiles(&accepted.config.document, &set.config.document)
                .into_iter()
                .map(|name| format!("cache:{name}")),
        );
        match self.updates.publish(set, PUBLISH_BOUND).await {
            // `RestartRequired` means an older server lacks `live_profile_update`
            // (ADR 0017); nothing more can be published on this session, and the
            // next host start publishes the updated document.
            PublishOutcome::Accepted | PublishOutcome::RestartRequired => {
                self.hold.notify_changed();
                true
            }
            PublishOutcome::NotConnected => {
                let res = self.hold_for_next_session(&dropped).await;
                if res["ok"] != true {
                    let cur = self
                        .running
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone();
                    let base = self.updates.profiles().accepted().inventory.clone();
                    if let Ok(fallback_set) =
                        tokio::task::spawn_blocking(move || ProfileSet::measure(cur, &base)).await
                    {
                        let profiles = self.updates.profiles();
                        let id = format!("local-{}", ulid::Ulid::new());
                        if profiles.stage(&id, fallback_set).is_ok() {
                            profiles.settle(&id, true);
                            self.hold.notify_changed();
                            return true;
                        }
                    }
                    keystone_domain::role_log::notice(
                        keystone_domain::role_log::Level::Warning,
                        &format!("post-resume profile staging failed while offline: {res}"),
                    );
                    return false;
                }
                self.hold.notify_changed();
                true
            }
            PublishOutcome::Rejected(reason) => {
                keystone_domain::role_log::notice(
                    keystone_domain::role_log::Level::Warning,
                    &format!("post-resume profile publication rejected by server: {reason}"),
                );
                false
            }
            PublishOutcome::SessionEnded => {
                keystone_domain::role_log::notice(
                    keystone_domain::role_log::Level::Warning,
                    "post-resume profile publication interrupted by session end; will retry",
                );
                false
            }
            PublishOutcome::Busy => {
                keystone_domain::role_log::notice(
                    keystone_domain::role_log::Level::Warning,
                    "post-resume profile publication deferred because another publication is in progress",
                );
                false
            }
        }
    }

    /// Re-read the document and publish it if it changed (profiles only).
    async fn reload(&self) -> Value {
        if self.hold.is_sealed(keystone_protocol::now_unix_ms()) {
            return refused(
                keystone_domain::hold::STARTUP_HELD_CODE,
                "host hold list is prepared for exact-snapshot resume; retry shortly",
            );
        }
        let set = match self.measured().await {
            Ok(set) => set,
            Err(reply) => return reply,
        };
        let accepted = self.updates.profiles().accepted();
        if set.fingerprint == accepted.fingerprint
            && set.config.held_out_profiles == accepted.config.held_out_profiles
        {
            return json!({"ok": true, "published": "unchanged"});
        }
        let mut dropped = removed_profiles(&accepted.config.document, &set.config.document);
        dropped.extend(
            removed_cache_profiles(&accepted.config.document, &set.config.document)
                .into_iter()
                .map(|name| format!("cache:{name}")),
        );
        match self.updates.publish(set, PUBLISH_BOUND).await {
            PublishOutcome::Accepted => {
                self.hold.notify_changed();
                json!({"ok": true, "published": "published"})
            }
            PublishOutcome::Rejected(reason) => refused("publish_rejected", reason),
            // ADR 0017: a server without live_profile_update; the next role
            // start publishes the document.
            PublishOutcome::RestartRequired => {
                self.hold.notify_changed();
                json!({"ok": true, "published": "restart_required"})
            }
            PublishOutcome::NotConnected => {
                let res = self.hold_for_next_session(&dropped).await;
                self.hold.notify_changed();
                res
            }
            PublishOutcome::SessionEnded => refused(
                "agent_unreachable",
                "the control session ended before the server answered; retry",
            ),
            PublishOutcome::Busy => refused(
                "publish_rejected",
                "another publication is in progress; retry",
            ),
        }
    }

    /// No session: the next one publishes the accepted set, so the document
    /// becomes the accepted set now. Owner decision 2026-09-25: a document
    /// that drops a published profile never does; only `remove` drops one,
    /// after the server confirms.
    async fn hold_for_next_session(&self, dropped: &[String]) -> Value {
        if !dropped.is_empty() {
            return refused(
                "agent_unreachable",
                format!(
                    "the host has no control session, and the document no longer declares {}; nothing was published",
                    dropped.join(", ")
                ),
            );
        }
        // Measured again: `publish` consumed the set it was given.
        let set = match self.measured().await {
            Ok(set) => set,
            Err(reply) => return reply,
        };
        let profiles = self.updates.profiles();
        let id = format!("local-{}", ulid::Ulid::new());
        if profiles.stage(&id, set).is_err() {
            return refused(
                "publish_rejected",
                "another publication is in progress; retry",
            );
        }
        profiles.settle(&id, true);
        json!({"ok": true, "published": "pending_session"})
    }

    /// Whether host.yaml itself (not engines.yaml) declares `profile`.
    fn declared_by_operator(&self, profile: &str) -> bool {
        std::fs::read_to_string(&self.document)
            .ok()
            .and_then(|text| {
                keystone_config::parse_strict(keystone_config::ConfigKind::Host, &text).ok()
            })
            .is_some_and(|document| document["runtime_profiles"].get(profile).is_some())
    }

    /// Whether host.yaml itself (not caches.yaml) declares cache `profile`.
    fn declared_cache_by_operator(&self, profile: &str) -> bool {
        std::fs::read_to_string(&self.document)
            .ok()
            .and_then(|text| {
                keystone_config::parse_strict(keystone_config::ConfigKind::Host, &text).ok()
            })
            .is_some_and(|document| document["cache_profiles"].get(profile).is_some())
    }

    /// ADR 0018 §4, phase one for `keystone engine remove`: retire `profile` on
    /// the server if this host publishes it. `{"retired": true}` once the
    /// server confirmed nothing on this host uses it; `{"retired": false}`
    /// when the host never published it. Nothing is written here (controller
    /// ruling C1): the CLI rewrites engines.yaml, then asks for a reload.
    async fn retire(&self, profile: &str, drain: bool) -> Value {
        self.hold.invalidate_seal();
        // ADR 0018 §2: a profile the operator declared in host.yaml stays
        // theirs to edit; keystone never removes it.
        if self.declared_by_operator(profile) {
            return refused(
                "invalid_config",
                format!(
                    "{profile} is declared in {}; edit that file and restart the role",
                    self.document.display()
                ),
            );
        }
        let published = self
            .updates
            .profiles()
            .accepted()
            .config
            .profiles
            .contains_key(profile);
        if !published {
            return json!({"ok": true, "retired": false});
        }
        // Owner decision 2026-09-25 (design rule 3): never without the
        // server's confirmation that nothing on this host uses it.
        match self.updates.retire(profile, drain, RETIRE_BOUND).await {
            RetireOutcome::Confirmed => json!({"ok": true, "retired": true}),
            RetireOutcome::InUse(deployments) | RetireOutcome::Holding(deployments) => {
                json!({"ok": false, "code": "profile_in_use", "deployments": deployments,
                    "message": "deployments on this host use the profile; stop them, or use --drain"})
            }
            RetireOutcome::Refused(reason) => refused("publish_rejected", reason),
            RetireOutcome::RestartRequired => refused(
                "publish_rejected",
                "the server does not support live profile updates; stop the deployments that use it and the role, remove the profile, then restart the role",
            ),
            RetireOutcome::NotConnected => refused(
                "agent_unreachable",
                "the host has no control session; nothing was removed",
            ),
            // review decision I4: the request may have reached the server.
            RetireOutcome::SessionEnded => refused(
                "agent_unreachable",
                format!("the control session ended, or the server did not answer in time, before the retirement of {profile} was confirmed; the outcome is unknown: run `keystone engine list`, and `keystone engine remove {profile}` again to finish (a retry resumes the same removal)"),
            ),
        }
    }

    /// ADR 0060 §1, phase one for `keystone cache remove`: retire cache
    /// `profile` on the server if this host publishes it.
    async fn retire_cache(&self, profile: &str, drain: bool) -> Value {
        self.hold.invalidate_seal();
        if self.declared_cache_by_operator(profile) {
            return refused(
                "invalid_config",
                format!(
                    "{profile} is declared in {}; edit that file and restart the role",
                    self.document.display()
                ),
            );
        }
        let published = self
            .updates
            .profiles()
            .accepted()
            .config
            .document
            .get("cache_profiles")
            .and_then(Value::as_object)
            .is_some_and(|m| m.contains_key(profile));
        if !published {
            return json!({"ok": true, "retired": false});
        }
        match self.updates.retire_cache(profile, drain, RETIRE_BOUND).await {
            RetireOutcome::Confirmed => json!({"ok": true, "retired": true}),
            RetireOutcome::InUse(deployments) | RetireOutcome::Holding(deployments) => {
                json!({"ok": false, "code": "profile_in_use", "deployments": deployments,
                    "message": "deployments on this host use the cache profile; stop them, or use --drain"})
            }
            RetireOutcome::Refused(reason) => refused("publish_rejected", reason),
            RetireOutcome::RestartRequired => refused(
                "publish_rejected",
                "the server does not support live cache profile updates; stop the deployments that use it and the role, remove the cache profile, then restart the role",
            ),
            RetireOutcome::NotConnected => refused(
                "agent_unreachable",
                "the host has no control session; nothing was removed",
            ),
            RetireOutcome::SessionEnded => refused(
                "agent_unreachable",
                format!(
                    "the control session ended, or the server did not answer in time, before the retirement of cache profile {profile} was confirmed; run `keystone cache list`, and `keystone cache remove {profile}` again to finish"
                ),
            ),
        }
    }

    fn list(&self) -> Value {
        let accepted = self.updates.profiles().accepted();
        let mut users = serde_json::Map::new();
        for claimed in self.journal.claimed_launches("").unwrap_or_default() {
            if let keystone_protocol::execution::MemberAction::LaunchSingle(plan) =
                &claimed.command.action
            {
                let name = serde_json::from_str::<Value>(&plan.deployment_config)
                    .ok()
                    .and_then(|d| d["name"].as_str().map(str::to_owned))
                    .unwrap_or_else(|| claimed.command.identity.deployment_id.clone());
                if let Some(list) = users
                    .entry(plan.profile_name.clone())
                    .or_insert_with(|| json!([]))
                    .as_array_mut()
                {
                    list.push(name.into());
                }
            }
        }
        let mut profiles = serde_json::Map::new();
        for status in &accepted.inventory.profiles {
            let probe = match accepted.installations.last_capabilities(&status.name) {
                Some(report) if report.available("deep_park") == Some(false) => {
                    "capability_missing"
                }
                Some(_) => "available",
                None => "unknown",
            };
            let declared = accepted
                .config
                .profiles
                .get(&status.name)
                .cloned()
                .unwrap_or(Value::Null);
            profiles.insert(
                status.name.clone(),
                json!({
                    "engine": declared["engine"], "executable": declared["executable"],
                    "build_fingerprint": status.build_fingerprint,
                    "installation": {"version": status.installation_version,
                        "digest": status.installation_digest, "state": status.installation_state},
                    "deep_park": declared["security"]["deep_park"], "deep_park_probe": probe,
                }),
            );
        }
        // ADR 0033 §9: the `lmcache` and `retention` this host runs under,
        // which `engine list` shows LMCache off by.
        let (lmcache, retention) =
            keystone_config::lmcache::host_settings(&accepted.config.document);
        let cache_profiles = accepted
            .config
            .document
            .get("cache_profiles")
            .cloned()
            .unwrap_or_else(|| json!({}));
        json!({"ok": true, "connected": self.updates.connected(),
            "live_profile_update": self.updates.server_supports(),
            "cache_profile_v1": self.updates.server_supports_cache_profile(),
            "accepted": profiles, "users": users,
            "cache_profiles": cache_profiles,
            "host": {"lmcache": lmcache, "retention": retention}})
    }
}

#[async_trait::async_trait]
impl ControlHandler for HostControl {
    async fn handle(&self, request: ControlRequest) -> Value {
        match request {
            ControlRequest::Add => {
                let _one = self.mutation.lock().await;
                self.reload().await
            }
            ControlRequest::Remove { profile, drain } => {
                let _one = self.mutation.lock().await;
                self.retire(&profile, drain).await
            }
            ControlRequest::RemoveCache { profile, drain } => {
                let _one = self.mutation.lock().await;
                self.retire_cache(&profile, drain).await
            }
            ControlRequest::List => self.list(),
            ControlRequest::HoldStatus => json!({"ok": true, "hold": self.hold_snapshot()}),
            ControlRequest::Resume {
                request_id,
                snapshot,
                principal,
                auth_token,
            } => {
                let _one = self.mutation.lock().await;
                self.resume_local(
                    &request_id,
                    snapshot.as_deref(),
                    &principal,
                    auth_token.as_deref(),
                )
                .await
            }
        }
    }
}

#[cfg(test)]
mod reprobe_retry_tests {
    use super::*;
    use crate::profiles::HostProfiles;
    use crate::session::ProfileRequest;
    use keystone_domain::hold::{HoldGate, HoldRole};
    use keystone_protocol::{capabilities, pb};
    use std::os::unix::fs::PermissionsExt;

    // T18 T24 (ADR 0047 R1): Connected `reprobe_unprobed_profiles` whose first
    // publish fails (`SessionEnded`) MUST NOT short-circuit on retry when
    // `self.running` already holds the probed fingerprint; the second attempt
    // must re-measure and publish the probed set to `Accepted`.
    #[tokio::test]
    async fn host_reprobe_retries_publish_after_transient_session_end() {
        let dir = tempfile::tempdir_in(std::env::var_os("HOME").unwrap()).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let journal_dir = dir.path().join("journal");
        std::fs::create_dir_all(&journal_dir).unwrap();
        std::fs::set_permissions(&journal_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let journal = HostJournal::open(&journal_dir, "ctrl-1", "host-1").unwrap();

        let fixture: Value = serde_json::from_str(include_str!(
            "../../keystone-config/tests/fixtures/effective-sglang-golden.json"
        ))
        .unwrap();
        let mut doc = fixture["input"]["host"].clone();
        doc["state_dir"] = json!(dir.path().display().to_string());
        doc["identity_dir"] = json!(dir.path().join("identity").display().to_string());
        let profile_name = doc["runtime_profiles"]
            .as_object()
            .unwrap()
            .keys()
            .next()
            .unwrap()
            .clone();
        doc["runtime_profiles"][&profile_name]["build_fingerprint"] = json!("held:unprobed");
        let host_yaml = dir.path().join("host.yaml");
        std::fs::write(&host_yaml, doc.to_string()).unwrap();

        let config = HostConfig::parse(&doc.to_string()).unwrap();
        let inv = pb::ReportInventory {
            approved_host_config_json: config.document.to_string(),
            policy_fingerprint: keystone_config::remote_resources::policy_fingerprint(
                &config.document,
            ),
            ..Default::default()
        };
        let profiles = HostProfiles::new(ProfileSet::new(config.clone(), inv));
        let updates = ProfileUpdates::new(profiles.clone());
        updates.observe_session(Some(&[capabilities::LIVE_PROFILE_UPDATE.to_owned()]));

        let hold = HoldGate::held(HoldRole::Host);
        let probe_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let probe_calls_c = probe_calls.clone();
        let probe: EngineVersionProbe = Arc::new(move |_, _| {
            probe_calls_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok("vllm-0.35.0-probed".to_owned())
        });
        let control = HostControl::with_hold_and_probe(
            host_yaml,
            dir.path().join("engines.yaml"),
            config,
            updates.clone(),
            journal,
            hold.clone(),
            None,
            None,
            Some(probe),
        );
        hold.release("r-conn", "local_admin", None, "sha256:fp", 1_000)
            .unwrap();

        let updates_srv = updates.clone();
        let responder = tokio::spawn(async move {
            let mut rx = updates_srv.receiver.lock().await;
            // Attempt 1: simulate SessionEnded (settle false -> accepted stays held:unprobed).
            if let Some(ProfileRequest::Publish { request_id, reply }) = rx.recv().await {
                updates_srv.profiles().settle(&request_id, false);
                let _ = reply.send(PublishOutcome::SessionEnded);
            }
            // Attempt 2: accept and settle true -> accepted gets probed fingerprint.
            if let Some(ProfileRequest::Publish { request_id, reply }) = rx.recv().await {
                assert!(updates_srv.profiles().settle(&request_id, true));
                let _ = reply.send(PublishOutcome::Accepted);
            }
        });

        assert!(!control.reprobe_unprobed_profiles().await);
        assert_eq!(probe_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            profiles.accepted().config.document["runtime_profiles"][&profile_name]
                ["build_fingerprint"],
            "held:unprobed"
        );

        assert!(control.reprobe_unprobed_profiles().await);
        assert_eq!(probe_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            profiles.accepted().config.document["runtime_profiles"][&profile_name]
                ["build_fingerprint"],
            "vllm-0.35.0-probed"
        );
        responder.await.unwrap();
    }
}
