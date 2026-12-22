//! ADR 0047: held starts and explicit resume across standalone, server, and host roles.
//!
//! A hold is an ephemeral, per-boot execution and dispatch gate (`--hold` on
//! role startup; never persisted across restarts). It separates permission to
//! start/resume new effects or open inference dispatch from ownership, Stop,
//! verified cleanup, and read-only status/admission inspection.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};

/// Closed refusal code returned when an effectful operation or inference
/// request is blocked by a role or host hold (HTTP 409, `retryable: false`).
pub const STARTUP_HELD_CODE: &str = "startup_held";

/// Closed refusal code returned when `resume --snapshot <fp>` detects that
/// the waiting scope changed before release (HTTP 409, `retryable: false`).
pub const RESUME_SNAPSHOT_CHANGED_CODE: &str = "resume_snapshot_changed";

/// Additive protocol capability negotiated under ADR 0017 before any
/// server-to-host hold/resume control is sent.
pub const HELD_START_CAPABILITY: &str = "held_start_v1";

/// Role owning a [`HoldGate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoldRole {
    Standalone,
    Server,
    Host,
}

impl HoldRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standalone => "standalone",
            Self::Server => "server",
            Self::Host => "host",
        }
    }
}

/// Reported hold posture of a participating host on a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostHoldStatus {
    Held,
    Unheld,
    HoldUnsupported,
    Offline,
    Unknown,
}

impl HostHoldStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Held => "held",
            Self::Unheld => "unheld",
            Self::HoldUnsupported => "hold_unsupported",
            Self::Offline => "offline",
            Self::Unknown => "unknown",
        }
    }
}

/// Comparison between a retained frozen execution profile and the current
/// registered profile set (never replaces the retained executable).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationMatch {
    Match,
    Missing,
    Mismatch,
}

impl RegistrationMatch {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Match => "match",
            Self::Missing => "missing",
            Self::Mismatch => "mismatch",
        }
    }
}

/// One waiting effect held back until explicit Resume. Carries no secret-bearing
/// argv or environment variables.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct WaitingEffectView {
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployment_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployment_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance_index: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binding_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
    pub intended_action: String,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deadline_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frozen_execution_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registration_match: Option<RegistrationMatch>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub confirmation_required: bool,
}

/// One surviving process/runtime that was already running across restart.
/// Shown separately from waiting work: a hold closes new dispatch to it but
/// does not pretend it stopped.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SurvivingWorkView {
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployment_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployment_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance_index: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binding_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registration_match: Option<RegistrationMatch>,
}

/// Per-host hold projection included in server status and `GET /management/v1/hold`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostHoldView {
    pub host_id: String,
    pub host_name: String,
    pub connected: bool,
    pub state: HostHoldStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boot_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hold_revision: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effect_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_resume_request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub waiting_effects: Vec<WaitingEffectView>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub surviving_work: Vec<SurvivingWorkView>,
}

/// Full hold status snapshot returned by `GET /management/v1/hold` and local
/// host status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoldSnapshot {
    pub api_version: String,
    pub role: HoldRole,
    pub boot_id: String,
    pub held: bool,
    pub hold_revision: u64,
    pub snapshot_fingerprint: String,
    pub waiting_effects: Vec<WaitingEffectView>,
    pub surviving_work: Vec<SurvivingWorkView>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<HostHoldView>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resumed_at_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resumed_by: Option<String>,
}

impl HoldSnapshot {
    /// Compute the canonical `sha256:...` snapshot fingerprint per ADR 0047 §3.
    /// Binds role, boot ID, hold revision, waiting effects, surviving work,
    /// and participating hosts' boots/states/fingerprints, excluding timestamps
    /// and observation-only counters so routine status refresh does not
    /// invalidate an unchanged list.
    pub fn compute_fingerprint(
        role: HoldRole,
        boot_id: &str,
        hold_revision: u64,
        waiting_effects: &[WaitingEffectView],
        surviving_work: &[SurvivingWorkView],
        hosts: &[HostHoldView],
    ) -> String {
        #[derive(Serialize)]
        struct HostFingerprintInput<'a> {
            host_id: &'a str,
            state: HostHoldStatus,
            boot_id: Option<&'a str>,
            hold_revision: Option<u64>,
            effect_fingerprint: Option<&'a str>,
        }
        #[derive(Serialize)]
        struct Canonical<'a> {
            version: u32,
            role: HoldRole,
            boot_id: &'a str,
            hold_revision: u64,
            waiting_effects: Vec<&'a WaitingEffectView>,
            surviving_work: Vec<&'a SurvivingWorkView>,
            hosts: Vec<HostFingerprintInput<'a>>,
        }
        let mut sorted_waiting: Vec<&WaitingEffectView> = waiting_effects.iter().collect();
        sorted_waiting.sort();
        let mut sorted_surviving: Vec<&SurvivingWorkView> = surviving_work.iter().collect();
        sorted_surviving.sort();
        let mut sorted_hosts: Vec<&HostHoldView> = hosts.iter().collect();
        sorted_hosts.sort_by(|a, b| a.host_id.cmp(&b.host_id));
        let host_inputs: Vec<HostFingerprintInput<'_>> = sorted_hosts
            .into_iter()
            .map(|h| HostFingerprintInput {
                host_id: &h.host_id,
                state: h.state,
                boot_id: h.boot_id.as_deref(),
                hold_revision: h.hold_revision,
                effect_fingerprint: h.effect_fingerprint.as_deref(),
            })
            .collect();
        let payload = Canonical {
            version: 1,
            role,
            boot_id,
            hold_revision,
            waiting_effects: sorted_waiting,
            surviving_work: sorted_surviving,
            hosts: host_inputs,
        };
        let bytes = serde_json::to_vec(&payload).unwrap_or_default();
        let digest = Sha256::digest(&bytes);
        format!("sha256:{}", hex::encode(digest))
    }

    /// Build a complete [`HoldSnapshot`] with computed fingerprint and explicit
    /// warnings whenever a held server has connected hosts that are not holding.
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        role: HoldRole,
        boot_id: String,
        held: bool,
        hold_revision: u64,
        mut waiting_effects: Vec<WaitingEffectView>,
        mut surviving_work: Vec<SurvivingWorkView>,
        mut hosts: Vec<HostHoldView>,
        resumed_at_ms: Option<i64>,
        resumed_by: Option<String>,
    ) -> Self {
        waiting_effects.sort();
        surviving_work.sort();
        hosts.sort_by(|a, b| a.host_id.cmp(&b.host_id));
        let mut warnings = Vec::new();
        if role == HoldRole::Server && held {
            for host in &hosts {
                if !host.connected {
                    continue;
                }
                match host.state {
                    HostHoldStatus::Unheld => warnings.push(format!(
                        "connected host {} ({}) is unheld and may complete previously accepted work",
                        host.host_name, host.host_id
                    )),
                    HostHoldStatus::HoldUnsupported => warnings.push(format!(
                        "connected host {} ({}) does not support held starts (hold_unsupported) and is not holding locally",
                        host.host_name, host.host_id
                    )),
                    _ => {}
                }
            }
        }
        let snapshot_fingerprint = Self::compute_fingerprint(
            role,
            &boot_id,
            hold_revision,
            &waiting_effects,
            &surviving_work,
            &hosts,
        );
        Self {
            api_version: "1".into(),
            role,
            boot_id,
            held,
            hold_revision,
            snapshot_fingerprint,
            waiting_effects,
            surviving_work,
            hosts,
            warnings,
            resumed_at_ms,
            resumed_by,
        }
    }
}

/// Per-host outcome in a server [`ResumeReceipt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostResumeOutcome {
    Acknowledged,
    AlreadyResumed,
    Pending,
    ChangedBoot,
    Unsupported,
    Failed,
}

/// One scoped host entry in a server [`ResumeReceipt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostResumeEntry {
    pub host_id: String,
    pub host_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boot_id: Option<String>,
    pub outcome: HostResumeOutcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Receipt returned by `POST /management/v1/resume` and local host Resume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumeReceipt {
    pub api_version: String,
    pub request_id: String,
    pub role: HoldRole,
    pub boot_id: String,
    pub hold_revision: u64,
    pub held: bool,
    pub already_resumed: bool,
    pub snapshot_fingerprint: String,
    pub snapshot_checked: bool,
    pub resumed_at_ms: i64,
    pub resumed_by: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<HostResumeEntry>,
    pub all_hosts_acknowledged: bool,
}

/// Errors produced by [`HoldGate`] prepare/commit/resume state checks.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HoldControlError {
    #[error("resume snapshot changed; nothing was released")]
    SnapshotChanged,
    #[error("host boot id does not match this boot")]
    BootMismatch,
    #[error("hold revision does not match current boot state")]
    RevisionMismatch,
    #[error("prepared resume request is missing, expired, or invalidated")]
    PrepareInvalid,
    #[error("resume request deadline elapsed")]
    DeadlineElapsed,
}

impl HoldControlError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::SnapshotChanged => RESUME_SNAPSHOT_CHANGED_CODE,
            Self::BootMismatch => "boot_mismatch",
            Self::RevisionMismatch => RESUME_SNAPSHOT_CHANGED_CODE,
            Self::PrepareInvalid => RESUME_SNAPSHOT_CHANGED_CODE,
            Self::DeadlineElapsed => "deadline_elapsed",
        }
    }
}

/// Result of attempting to release a [`HoldGate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeTransition {
    pub hold_revision: u64,
    pub already_resumed: bool,
    pub same_request: bool,
    pub resumed_at_ms: i64,
    pub resumed_by: String,
}

#[derive(Debug, Clone)]
struct PreparedSeal {
    request_id: String,
    expected_fingerprint: String,
    deadline_ms: i64,
}

struct GateInner {
    hold_revision: u64,
    resumed_at_ms: Option<i64>,
    resumed_by: Option<String>,
    last_request_id: Option<String>,
    seal: Option<PreparedSeal>,
    next_listener_id: u64,
    listeners: Vec<(u64, Arc<dyn Fn() + Send + Sync>)>,
}

/// RAII handle that unregisters a [`HoldGate::subscribe_change`] callback when
/// dropped (prevents per-session listener leaks on reconnect).
pub struct HoldChangeGuard {
    gate: std::sync::Weak<HoldGate>,
    id: u64,
}

impl Drop for HoldChangeGuard {
    fn drop(&mut self) {
        if let Some(gate) = self.gate.upgrade() {
            if let Ok(mut inner) = gate.inner.lock() {
                inner.listeners.retain(|(id, _)| *id != self.id);
            }
        }
    }
}

/// Thread-safe, per-boot, in-memory hold gate shared by one role's scheduler,
/// router/ingress, management API, and control session. Never persisted across
/// restarts.
pub struct HoldGate {
    role: HoldRole,
    boot_id: String,
    held: AtomicBool,
    inner: Mutex<GateInner>,
}

impl std::fmt::Debug for HoldGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HoldGate")
            .field("role", &self.role)
            .field("boot_id", &self.boot_id)
            .field("held", &self.is_held())
            .finish()
    }
}

impl HoldGate {
    /// Start this role boot held (`--hold`).
    pub fn held(role: HoldRole) -> Arc<Self> {
        Self::new(role, true)
    }

    /// Start this role boot unheld (default).
    pub fn unheld(role: HoldRole) -> Arc<Self> {
        Self::new(role, false)
    }

    fn new(role: HoldRole, start_held: bool) -> Arc<Self> {
        Arc::new(Self {
            role,
            boot_id: ulid::Ulid::new().to_string(),
            held: AtomicBool::new(start_held),
            inner: Mutex::new(GateInner {
                hold_revision: if start_held { 1 } else { 0 },
                resumed_at_ms: None,
                resumed_by: None,
                last_request_id: None,
                seal: None,
                next_listener_id: 1,
                listeners: Vec::new(),
            }),
        })
    }

    pub fn role(&self) -> HoldRole {
        self.role
    }

    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    /// Fast lock-free gate check consulted immediately before every effect or
    /// dispatch opening.
    pub fn is_held(&self) -> bool {
        self.held.load(Ordering::Acquire)
    }

    pub fn hold_revision(&self) -> u64 {
        self.inner.lock().unwrap().hold_revision
    }

    pub fn resumed_meta(&self) -> (Option<i64>, Option<String>) {
        let g = self.inner.lock().unwrap();
        (g.resumed_at_ms, g.resumed_by.clone())
    }

    /// Register a callback fired whenever the gate is released or its waiting /
    /// surviving hold report may have changed.
    pub fn on_change(&self, listener: Arc<dyn Fn() + Send + Sync>) {
        let mut inner = self.inner.lock().unwrap();
        let id = inner.next_listener_id;
        inner.next_listener_id = inner.next_listener_id.saturating_add(1);
        inner.listeners.push((id, listener));
    }

    /// Register a scoped callback removed automatically when the returned
    /// [`HoldChangeGuard`] drops (used by per-connection session loops).
    pub fn subscribe_change(
        self: &Arc<Self>,
        listener: Arc<dyn Fn() + Send + Sync>,
    ) -> HoldChangeGuard {
        let mut inner = self.inner.lock().unwrap();
        let id = inner.next_listener_id;
        inner.next_listener_id = inner.next_listener_id.saturating_add(1);
        inner.listeners.push((id, listener));
        HoldChangeGuard {
            gate: Arc::downgrade(self),
            id,
        }
    }

    /// Notify listeners that hold-report state (e.g. after Terminate or profile
    /// reload) may have changed without altering `held` or `hold_revision`.
    pub fn notify_changed(&self) {
        let listeners: Vec<Arc<dyn Fn() + Send + Sync>> = self
            .inner
            .lock()
            .unwrap()
            .listeners
            .iter()
            .map(|(_, f)| f.clone())
            .collect();
        self.notify(listeners);
    }

    fn notify(&self, listeners: Vec<Arc<dyn Fn() + Send + Sync>>) {
        for listener in listeners {
            listener();
        }
    }

    /// Whether an exact-snapshot `prepare_resume` seal is currently active
    /// (defers new activation/configuration acceptance while prepared).
    pub fn is_sealed(&self, now_ms: i64) -> bool {
        let mut g = self.inner.lock().unwrap();
        if let Some(seal) = &g.seal {
            if now_ms > seal.deadline_ms {
                g.seal = None;
                return false;
            }
            return true;
        }
        false
    }

    /// Stop and safety cleanup never wait behind a prepare seal; any list
    /// change invalidates an active preparation so a stale snapshot cannot
    /// commit (ADR 0047 §3).
    pub fn invalidate_seal(&self) {
        self.inner.lock().unwrap().seal = None;
    }

    /// Phase 1 of distributed exact-snapshot Resume: validate boot ID, hold
    /// revision, and current effect fingerprint, and seal until commit,
    /// cancellation, invalidation, or deadline.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_seal(
        &self,
        request_id: &str,
        expected_boot: &str,
        expected_revision: u64,
        expected_fingerprint: &str,
        current_fingerprint: &str,
        deadline_ms: i64,
        now_ms: i64,
    ) -> Result<(), HoldControlError> {
        if now_ms > deadline_ms {
            return Err(HoldControlError::DeadlineElapsed);
        }
        if expected_boot != self.boot_id {
            return Err(HoldControlError::BootMismatch);
        }
        let mut g = self.inner.lock().unwrap();
        if !self.held.load(Ordering::Acquire) {
            return Err(HoldControlError::RevisionMismatch);
        }
        if g.hold_revision != expected_revision {
            return Err(HoldControlError::RevisionMismatch);
        }
        if expected_fingerprint != current_fingerprint {
            return Err(HoldControlError::SnapshotChanged);
        }
        if let Some(existing) = &g.seal {
            if now_ms <= existing.deadline_ms && existing.request_id != request_id {
                return Err(HoldControlError::PrepareInvalid);
            }
        }
        g.seal = Some(PreparedSeal {
            request_id: request_id.to_owned(),
            expected_fingerprint: expected_fingerprint.to_owned(),
            deadline_ms,
        });
        Ok(())
    }

    /// Release a previously prepared seal without resuming.
    pub fn cancel_seal(&self, request_id: &str) {
        let mut g = self.inner.lock().unwrap();
        if g.seal.as_ref().is_some_and(|s| s.request_id == request_id) {
            g.seal = None;
        }
    }

    /// Check whether `commit_prepared_resume` would succeed BEFORE writing the
    /// durable audit record. Returns `Ok(true)` if already resumed, `Ok(false)`
    /// if the prepared seal is valid and ready to commit.
    pub fn check_prepared_commit(
        &self,
        request_id: &str,
        current_fingerprint: &str,
        now_ms: i64,
    ) -> Result<bool, HoldControlError> {
        let g = self.inner.lock().unwrap();
        if !self.held.load(Ordering::Acquire) {
            return Ok(true);
        }
        let Some(seal) = &g.seal else {
            return Err(HoldControlError::PrepareInvalid);
        };
        if seal.request_id != request_id || now_ms > seal.deadline_ms {
            return Err(HoldControlError::PrepareInvalid);
        }
        if seal.expected_fingerprint != current_fingerprint {
            return Err(HoldControlError::SnapshotChanged);
        }
        Ok(false)
    }

    /// Phase 2 of distributed exact-snapshot Resume: commit only if the
    /// preparation is still valid, unexpired, and matches the current
    /// fingerprint (or exact idempotent retry of the same request).
    pub fn commit_prepared_resume(
        &self,
        request_id: &str,
        principal: &str,
        current_fingerprint: &str,
        now_ms: i64,
    ) -> Result<ResumeTransition, HoldControlError> {
        let listeners = {
            let mut g = self.inner.lock().unwrap();
            if !self.held.load(Ordering::Acquire) {
                let same_request = g.last_request_id.as_deref() == Some(request_id);
                return Ok(ResumeTransition {
                    hold_revision: g.hold_revision,
                    already_resumed: true,
                    same_request,
                    resumed_at_ms: g.resumed_at_ms.unwrap_or(now_ms),
                    resumed_by: g.resumed_by.clone().unwrap_or_else(|| principal.to_owned()),
                });
            }
            let Some(seal) = g.seal.take() else {
                return Err(HoldControlError::PrepareInvalid);
            };
            if seal.request_id != request_id || now_ms > seal.deadline_ms {
                return Err(HoldControlError::PrepareInvalid);
            }
            if seal.expected_fingerprint != current_fingerprint {
                return Err(HoldControlError::SnapshotChanged);
            }
            self.held.store(false, Ordering::Release);
            g.hold_revision = g.hold_revision.saturating_add(1);
            g.resumed_at_ms = Some(now_ms);
            g.resumed_by = Some(principal.to_owned());
            g.last_request_id = Some(request_id.to_owned());
            g.listeners
                .iter()
                .map(|(_, f)| f.clone())
                .collect::<Vec<_>>()
        };
        self.notify(listeners);
        let g = self.inner.lock().unwrap();
        Ok(ResumeTransition {
            hold_revision: g.hold_revision,
            already_resumed: false,
            same_request: true,
            resumed_at_ms: now_ms,
            resumed_by: principal.to_owned(),
        })
    }

    /// Check optional snapshot fingerprint BEFORE writing the audit event, so
    /// a mismatched snapshot fails cleanly without opening the gate or writing
    /// a false approval.
    pub fn verify_snapshot(
        &self,
        expected_snapshot: Option<&str>,
        current_fingerprint: &str,
    ) -> Result<(), HoldControlError> {
        if let Some(expected) = expected_snapshot {
            if expected != current_fingerprint {
                return Err(HoldControlError::SnapshotChanged);
            }
        }
        Ok(())
    }

    /// Release this boot's hold (all-or-nothing approval of current scope).
    /// Callers MUST write the durable audit event BEFORE calling this method;
    /// audit failure leaves the gate held (ADR 0047 §6).
    pub fn release(
        &self,
        request_id: &str,
        principal: &str,
        expected_snapshot: Option<&str>,
        current_fingerprint: &str,
        now_ms: i64,
    ) -> Result<ResumeTransition, HoldControlError> {
        let listeners = {
            let mut g = self.inner.lock().unwrap();
            if !self.held.load(Ordering::Acquire) {
                let same_request = g.last_request_id.as_deref() == Some(request_id);
                if let Some(expected) = expected_snapshot {
                    if !same_request && expected != current_fingerprint {
                        return Err(HoldControlError::SnapshotChanged);
                    }
                }
                return Ok(ResumeTransition {
                    hold_revision: g.hold_revision,
                    already_resumed: true,
                    same_request,
                    resumed_at_ms: g.resumed_at_ms.unwrap_or(now_ms),
                    resumed_by: g.resumed_by.clone().unwrap_or_else(|| principal.to_owned()),
                });
            }
            if let Some(expected) = expected_snapshot {
                if expected != current_fingerprint {
                    return Err(HoldControlError::SnapshotChanged);
                }
            }
            g.seal = None;
            self.held.store(false, Ordering::Release);
            g.hold_revision = g.hold_revision.saturating_add(1);
            g.resumed_at_ms = Some(now_ms);
            g.resumed_by = Some(principal.to_owned());
            g.last_request_id = Some(request_id.to_owned());
            g.listeners
                .iter()
                .map(|(_, f)| f.clone())
                .collect::<Vec<_>>()
        };
        self.notify(listeners);
        let g = self.inner.lock().unwrap();
        Ok(ResumeTransition {
            hold_revision: g.hold_revision,
            already_resumed: false,
            same_request: true,
            resumed_at_ms: now_ms,
            resumed_by: principal.to_owned(),
        })
    }
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hold_gate_lifecycle_fingerprint_and_prepare_seal_invalidation() {
        let gate = HoldGate::held(HoldRole::Standalone);
        assert!(gate.is_held());
        assert_eq!(gate.hold_revision(), 1);

        let snap1 = HoldSnapshot::build(
            HoldRole::Standalone,
            gate.boot_id().into(),
            true,
            gate.hold_revision(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            None,
            None,
        );
        let snap2 = HoldSnapshot::build(
            HoldRole::Standalone,
            gate.boot_id().into(),
            true,
            gate.hold_revision(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Some(9999),
            Some("ignored-in-fp".into()),
        );
        // Timestamps do not change the canonical fingerprint.
        assert_eq!(snap1.snapshot_fingerprint, snap2.snapshot_fingerprint);

        // Wrong snapshot refuses without releasing.
        assert_eq!(
            gate.release(
                "req-1",
                "admin",
                Some("sha256:wrong"),
                &snap1.snapshot_fingerprint,
                100
            ),
            Err(HoldControlError::SnapshotChanged)
        );
        assert!(gate.is_held());

        // Prepare seal + invalidation by cleanup refuses commit.
        gate.prepare_seal(
            "req-2",
            gate.boot_id(),
            1,
            &snap1.snapshot_fingerprint,
            &snap1.snapshot_fingerprint,
            500,
            100,
        )
        .unwrap();
        assert!(gate.is_sealed(200));
        gate.invalidate_seal();
        assert!(!gate.is_sealed(200));
        assert_eq!(
            gate.commit_prepared_resume("req-2", "admin", &snap1.snapshot_fingerprint, 250),
            Err(HoldControlError::PrepareInvalid)
        );
        assert!(gate.is_held());

        // Valid release transitions to unheld and is idempotent for same/concurrent request.
        let woke = Arc::new(AtomicBool::new(false));
        let woke_clone = woke.clone();
        gate.on_change(Arc::new(move || woke_clone.store(true, Ordering::SeqCst)));

        let t1 = gate
            .release(
                "req-3",
                "admin",
                Some(&snap1.snapshot_fingerprint),
                &snap1.snapshot_fingerprint,
                300,
            )
            .unwrap();
        assert!(!t1.already_resumed);
        assert!(!gate.is_held());
        assert_eq!(gate.hold_revision(), 2);
        assert!(woke.load(Ordering::SeqCst));

        // Exact retry returns already_resumed with same_request=true.
        let t2 = gate
            .release(
                "req-3",
                "admin",
                Some(&snap1.snapshot_fingerprint),
                "sha256:different-now",
                310,
            )
            .unwrap();
        assert!(t2.already_resumed);
        assert!(t2.same_request);

        // Concurrent resume from another path reports already_resumed cleanly.
        let t3 = gate
            .release("req-4", "server", None, "sha256:different-now", 320)
            .unwrap();
        assert!(t3.already_resumed);
        assert!(!t3.same_request);
    }

    #[test]
    fn server_hold_snapshot_warns_about_unheld_and_unsupported_connected_hosts() {
        let snap = HoldSnapshot::build(
            HoldRole::Server,
            "boot-1".into(),
            true,
            1,
            Vec::new(),
            Vec::new(),
            vec![
                HostHoldView {
                    host_id: "h1".into(),
                    host_name: "gpu-1".into(),
                    connected: true,
                    state: HostHoldStatus::Unheld,
                    boot_id: Some("b1".into()),
                    hold_revision: Some(0),
                    effect_fingerprint: None,
                    pending_resume_request_id: None,
                    waiting_effects: Vec::new(),
                    surviving_work: Vec::new(),
                },
                HostHoldView {
                    host_id: "h2".into(),
                    host_name: "gpu-2".into(),
                    connected: true,
                    state: HostHoldStatus::HoldUnsupported,
                    boot_id: None,
                    hold_revision: None,
                    effect_fingerprint: None,
                    pending_resume_request_id: None,
                    waiting_effects: Vec::new(),
                    surviving_work: Vec::new(),
                },
                HostHoldView {
                    host_id: "h3".into(),
                    host_name: "gpu-3".into(),
                    connected: true,
                    state: HostHoldStatus::Held,
                    boot_id: Some("b3".into()),
                    hold_revision: Some(1),
                    effect_fingerprint: Some("sha256:abc".into()),
                    pending_resume_request_id: None,
                    waiting_effects: Vec::new(),
                    surviving_work: Vec::new(),
                },
            ],
            None,
            None,
        );
        assert_eq!(snap.warnings.len(), 2);
        assert!(snap.warnings[0].contains("gpu-1") && snap.warnings[0].contains("unheld"));
        assert!(
            snap.warnings[1].contains("gpu-2") && snap.warnings[1].contains("hold_unsupported")
        );
    }
}
