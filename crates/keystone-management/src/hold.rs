//! ADR 0047: held-start inspection and explicit Resume routes.
//!
//! - `GET /management/v1/hold` — current role hold posture, waiting effects,
//!   surviving work, participating host hold views, warnings, and canonical
//!   snapshot fingerprint. Read-only, zero side effects.
//! - `POST /management/v1/resume` — all-or-nothing approval of the target
//!   role's scope (standalone or server + known held host boots), with optional
//!   `{"snapshot": "sha256:...", "request_id": "..."}` exact-list verification.
//!
//! Auth boundary (ADR 0047 §6):
//! - Admits ONLY the administrator credential or a signed-in browser session
//!   (under `compose::compose`'s existing cookie + CSRF/Origin + revocation
//!   boundary).
//! - Refuses ALL desktop grants (`read`, `operate`, `manage`) with HTTP 403
//!   `desktop_scope_refused`.
//! - Writes the durable audit event BEFORE opening the hold gate; audit
//!   failure leaves the role held.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    body::to_bytes,
    extract::{Request, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use keystone_controller::agent_sessions::AgentSessions;
use keystone_domain::hold::{
    HoldRole, HoldSnapshot, HostHoldStatus, HostHoldView, HostResumeEntry, HostResumeOutcome,
    ResumeReceipt, HELD_START_CAPABILITY, RESUME_SNAPSHOT_CHANGED_CODE,
};
use keystone_protocol::pb;
use serde::Deserialize;
use serde_json::json;

use crate::{actions::OwnedActionSource, error, method_denied, ui_sessions::Principal};

const MAX_BODY_BYTES: usize = 8 * 1024;
const PREPARE_TTL_MS: i64 = 30_000;
const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);

/// Standalone host document provider for computing `registration_match` on
/// standalone held-start views without crossing into server `AgentSessions`.
pub type StandaloneDocumentProvider = Arc<dyn Fn() -> serde_json::Value + Send + Sync>;

#[derive(Clone)]
enum HoldTarget {
    Standalone {
        host_id: String,
        document: StandaloneDocumentProvider,
    },
    Server(Arc<AgentSessions>),
}

struct HoldState {
    actions: Arc<OwnedActionSource>,
    target: HoldTarget,
    resume_lock: tokio::sync::Mutex<()>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResumeBody {
    #[serde(default)]
    snapshot: Option<String>,
    #[serde(default)]
    request_id: Option<String>,
}

/// Mount `GET /management/v1/hold` and `POST /management/v1/resume` for
/// standalone, reading registered profile fingerprints from the embedded host's
/// current document.
pub fn standalone_router(
    actions: Arc<OwnedActionSource>,
    host_id: String,
    document: StandaloneDocumentProvider,
) -> Router {
    mount_router(actions, HoldTarget::Standalone { host_id, document })
}

/// Mount `GET /management/v1/hold` and `POST /management/v1/resume` for a
/// server role with enrolled `AgentSessions`.
pub fn server_router(actions: Arc<OwnedActionSource>, sessions: Arc<AgentSessions>) -> Router {
    mount_router(actions, HoldTarget::Server(sessions))
}

fn mount_router(actions: Arc<OwnedActionSource>, target: HoldTarget) -> Router {
    Router::new()
        .route("/management/v1/hold", get(get_hold).head(method_denied))
        .route("/management/v1/resume", post(post_resume))
        .method_not_allowed_fallback(method_denied)
        .layer(middleware::from_fn(authenticate))
        .with_state(Arc::new(HoldState {
            actions,
            target,
            resume_lock: tokio::sync::Mutex::new(()),
        }))
}

/// ADR 0047 §6: admin token or signed-in browser session ONLY; desktop grants
/// of every scope are refused with HTTP 403 `desktop_scope_refused`.
async fn authenticate(request: Request, next: Next) -> Response {
    if !crate::authorized(&request) {
        return error(StatusCode::UNAUTHORIZED, "unauthenticated", false);
    }
    if matches!(
        request.extensions().get::<Principal>(),
        Some(Principal::Desktop(_))
    ) {
        return error(StatusCode::FORBIDDEN, "desktop_scope_refused", false);
    }
    if request.uri().query().is_some() {
        return error(StatusCode::BAD_REQUEST, "invalid_request", false);
    }
    next.run(request).await
}

fn principal_label(principal: Option<&Principal>) -> String {
    match principal {
        Some(Principal::Admin) => "admin".into(),
        Some(Principal::Session(_)) => {
            format!(
                "ui_session:{}",
                principal
                    .and_then(Principal::session_id)
                    .unwrap_or("unknown")
            )
        }
        Some(Principal::Desktop(_)) | None => "unknown".into(),
    }
}

fn hold_error(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    (
        status,
        Json(json!({
            "api_version": "1",
            "error": {
                "code": code,
                "message": message.into(),
                "retryable": false,
                "operation_id": null,
                "details": {}
            }
        })),
    )
        .into_response()
}

/// Build the canonical [`HoldSnapshot`] without nesting `AgentSessions` inside
/// `owned_state` lock.
fn build_snapshot(
    actions: &OwnedActionSource,
    target: &HoldTarget,
) -> Result<HoldSnapshot, Box<Response>> {
    let hold = actions.commands().hold().clone();
    let standalone_doc = match target {
        HoldTarget::Standalone { host_id, document } => Some((host_id.as_str(), (document)())),
        HoldTarget::Server(_) => None,
    };
    let (waiting, surviving, enrolled_pairs) = {
        let owner = actions.configuration().owned_state().lock().map_err(|_| {
            Box::new(hold_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "state lock unavailable",
            ))
        })?;
        let store = owner.store();
        let (enrolled_pairs, registered_profiles) = match target {
            HoldTarget::Server(_) => {
                let enrolled_pairs: Vec<(String, String)> = store
                    .enrolled_hosts()
                    .map_err(|_| {
                        Box::new(hold_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "internal",
                            "could not read enrolled hosts",
                        ))
                    })?
                    .into_iter()
                    .filter(|h| !h.revoked)
                    .map(|h| (h.host_id, h.host_name))
                    .collect();
                let profiles = registered_profile_fingerprints(store, &enrolled_pairs);
                (enrolled_pairs, profiles)
            }
            HoldTarget::Standalone { .. } => {
                let mut profiles = BTreeMap::new();
                if let Some((host_id, doc)) = &standalone_doc {
                    collect_document_profiles(&mut profiles, Some(host_id), doc);
                }
                (Vec::new(), profiles)
            }
        };
        let (waiting, surviving) = store.hold_inventory(&registered_profiles).map_err(|_| {
            Box::new(hold_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "could not read hold inventory",
            ))
        })?;
        (waiting, surviving, enrolled_pairs)
    };
    let hosts: Vec<HostHoldView> = match target {
        HoldTarget::Server(s) => s.host_hold_views(&enrolled_pairs),
        HoldTarget::Standalone { .. } => Vec::new(),
    };
    let (resumed_at_ms, resumed_by) = hold.resumed_meta();
    Ok(HoldSnapshot::build(
        hold.role(),
        hold.boot_id().to_owned(),
        hold.is_held(),
        hold.hold_revision(),
        waiting,
        surviving,
        hosts,
        resumed_at_ms,
        resumed_by,
    ))
}

fn collect_document_profiles(
    map: &mut BTreeMap<String, String>,
    host_id: Option<&str>,
    doc: &serde_json::Value,
) {
    let Some(profiles) = doc.get("runtime_profiles").and_then(|v| v.as_object()) else {
        return;
    };
    for (name, val) in profiles {
        let exe = val
            .get("executable")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty());
        let fp = val
            .get("build_fingerprint")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty());
        let value = match (exe, fp) {
            (Some(e), Some(f)) => format!("{e}|{f}"),
            (Some(e), None) => e.to_owned(),
            (None, Some(f)) => f.to_owned(),
            (None, None) => continue,
        };
        match host_id {
            Some(host) => {
                map.insert(format!("{host}:{name}"), value.clone());
                // Also record under the document's declared host `name` when
                // standalone/host ids differ from the store's host_id column.
                if let Some(doc_name) = doc.get("name").and_then(|v| v.as_str()) {
                    if doc_name != host && !doc_name.is_empty() {
                        map.insert(format!("{doc_name}:{name}"), value.clone());
                    }
                }
                // Bare profile name is populated only for standalone (single
                // embedded host) when a row has `host_id = NULL`.
                if doc.get("name").is_some() {
                    map.entry(name.clone()).or_insert(value);
                }
            }
            None => {
                map.insert(name.clone(), value);
            }
        }
    }
}

fn registered_profile_fingerprints(
    store: &keystone_store::Store,
    enrolled: &[(String, String)],
) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (host_id, _) in enrolled {
        if let Ok(Some(pub_row)) = store.host_publication(host_id) {
            if let Ok(doc) = serde_json::from_str::<serde_json::Value>(&pub_row.config_json) {
                let Some(profiles) = doc.get("runtime_profiles").and_then(|v| v.as_object()) else {
                    continue;
                };
                for (name, val) in profiles {
                    let exe = val
                        .get("executable")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty());
                    let fp = val
                        .get("build_fingerprint")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty());
                    let value = match (exe, fp) {
                        (Some(e), Some(f)) => format!("{e}|{f}"),
                        (Some(e), None) => e.to_owned(),
                        (None, Some(f)) => f.to_owned(),
                        (None, None) => continue,
                    };
                    // Key strictly by `<host_id>:<profile>` so two hosts with
                    // the same profile name never overwrite one another.
                    map.insert(format!("{host_id}:{name}"), value);
                }
            }
        }
    }
    map
}

async fn get_hold(State(state): State<Arc<HoldState>>) -> Response {
    let actions = state.actions.clone();
    let target = state.target.clone();
    match tokio::task::spawn_blocking(move || build_snapshot(&actions, &target)).await {
        Ok(Ok(snapshot)) => (StatusCode::OK, Json(snapshot)).into_response(),
        Ok(Err(resp)) => *resp,
        Err(_) => hold_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "hold read failed",
        ),
    }
}

async fn post_resume(State(state): State<Arc<HoldState>>, request: Request) -> Response {
    let principal = request.extensions().get::<Principal>().cloned();
    if matches!(principal, Some(Principal::Desktop(_))) {
        return error(StatusCode::FORBIDDEN, "desktop_scope_refused", false);
    }
    let principal_name = principal_label(principal.as_ref());
    if let Some(ct) = request.headers().get(header::CONTENT_TYPE) {
        let ok = ct.to_str().is_ok_and(|v| {
            v.eq_ignore_ascii_case("application/json")
                || v.to_ascii_lowercase().starts_with("application/json;")
        });
        if !ok {
            return hold_error(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported_media_type",
                "Content-Type must be application/json",
            );
        }
    }
    let bytes = match to_bytes(request.into_body(), MAX_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return hold_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "body_too_large",
                "Resume request body exceeds maximum allowed size",
            );
        }
    };
    let body: ResumeBody = if bytes.is_empty() {
        ResumeBody::default()
    } else {
        match serde_json::from_slice(&bytes) {
            Ok(parsed) => parsed,
            Err(_) => {
                return hold_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "Invalid JSON body for resume",
                );
            }
        }
    };
    if let Some(fp) = &body.snapshot {
        if fp.is_empty() || fp.len() > 128 || fp.chars().any(char::is_control) {
            return hold_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Invalid snapshot fingerprint",
            );
        }
    }
    if let Some(req_id) = &body.request_id {
        if req_id.is_empty() || req_id.len() > 128 || req_id.chars().any(char::is_control) {
            return hold_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Invalid request_id",
            );
        }
    }
    let request_id = body
        .request_id
        .unwrap_or_else(|| format!("resume-{}", ulid::Ulid::new()));
    let _guard = state.resume_lock.lock().await;

    let actions = state.actions.clone();
    let target = state.target.clone();
    let snapshot =
        match tokio::task::spawn_blocking(move || build_snapshot(&actions, &target)).await {
            Ok(Ok(s)) => s,
            Ok(Err(resp)) => return *resp,
            Err(_) => {
                return hold_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    "hold snapshot read failed",
                );
            }
        };

    let hold = state.actions.commands().hold().clone();
    // Use wall-clock unix milliseconds consistently across prepare_seal,
    // HostHoldControl.deadline_unix_ms, and commit_prepared_resume so remote
    // hosts and local seals share one monotonic epoch.
    let now_ms = keystone_protocol::now_unix_ms();

    match &state.target {
        HoldTarget::Server(sessions) => {
            resume_server(
                &state,
                sessions,
                &hold,
                snapshot,
                &request_id,
                body.snapshot.as_deref(),
                &principal_name,
                now_ms,
            )
            .await
        }
        HoldTarget::Standalone { .. } => {
            resume_standalone(
                &state,
                &hold,
                snapshot,
                &request_id,
                body.snapshot.as_deref(),
                &principal_name,
                now_ms,
            )
            .await
        }
    }
}

struct RoleAuditRecord {
    request_id: String,
    principal: String,
    role: HoldRole,
    boot_id: String,
    snapshot_checked: bool,
    snapshot_fingerprint: String,
    outcome: String,
}

async fn write_role_audit(
    actions: &Arc<OwnedActionSource>,
    record: RoleAuditRecord,
) -> Result<(), Box<Response>> {
    let actions = actions.clone();
    tokio::task::spawn_blocking(move || {
        let owner = actions
            .configuration()
            .owned_state()
            .lock()
            .map_err(|_| "state lock unavailable".to_owned())?;
        owner
            .store()
            .record_role_hold_resumed(
                record.role.as_str(),
                &record.boot_id,
                &record.request_id,
                &record.principal,
                &record.snapshot_fingerprint,
                record.snapshot_checked,
                &record.outcome,
                "",
            )
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| {
        Box::new(hold_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "audit_failed",
            "audit task failed; role remains held",
        ))
    })?
    .map_err(|detail| {
        Box::new(hold_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "audit_failed",
            format!("could not write resume audit event; role remains held ({detail})"),
        ))
    })
}

async fn resume_standalone(
    state: &Arc<HoldState>,
    hold: &Arc<keystone_domain::hold::HoldGate>,
    snapshot: HoldSnapshot,
    request_id: &str,
    expected_snapshot: Option<&str>,
    principal: &str,
    now_ms: i64,
) -> Response {
    if let Err(err) = hold.verify_snapshot(expected_snapshot, &snapshot.snapshot_fingerprint) {
        return hold_error(StatusCode::CONFLICT, err.code(), err.to_string());
    }
    let was_held = hold.is_held();
    let audit_outcome = if was_held {
        "acknowledged"
    } else {
        "already_resumed"
    };
    if let Some(expected_fp) = expected_snapshot {
        let deadline = keystone_protocol::now_unix_ms().saturating_add(PREPARE_TTL_MS);
        if was_held {
            if let Err(err) = hold.prepare_seal(
                request_id,
                hold.boot_id(),
                snapshot.hold_revision,
                expected_fp,
                &snapshot.snapshot_fingerprint,
                deadline,
                keystone_protocol::now_unix_ms(),
            ) {
                return hold_error(StatusCode::CONFLICT, err.code(), err.to_string());
            }
        }
        if let Err(resp) = write_role_audit(
            &state.actions,
            RoleAuditRecord {
                request_id: request_id.to_owned(),
                principal: principal.to_owned(),
                role: hold.role(),
                boot_id: hold.boot_id().to_owned(),
                snapshot_checked: true,
                snapshot_fingerprint: snapshot.snapshot_fingerprint.clone(),
                outcome: audit_outcome.into(),
            },
        )
        .await
        {
            hold.cancel_seal(request_id);
            return *resp;
        }
        // ADR 0047 §3: recompute the snapshot AND commit the prepared release
        // under the local `owned_state` acceptance lock so no Stop, delete, or
        // config change can slip between comparison and release.
        let actions = state.actions.clone();
        let target = state.target.clone();
        let hold_c = hold.clone();
        let req_id = request_id.to_owned();
        let princ = principal.to_owned();
        let exp_fp = expected_fp.to_owned();
        let commit_res = tokio::task::spawn_blocking(move || {
            let standalone_doc = match &target {
                HoldTarget::Standalone { host_id, document } => {
                    Some((host_id.as_str(), (document)()))
                }
                HoldTarget::Server(_) => None,
            };
            let owner = actions.configuration().owned_state().lock().map_err(|_| {
                (
                    "internal",
                    "state lock unavailable".to_owned(),
                    String::new(),
                )
            })?;
            let mut profiles = BTreeMap::new();
            if let Some((host_id, doc)) = &standalone_doc {
                collect_document_profiles(&mut profiles, Some(host_id), doc);
            }
            let (waiting, surviving) = owner.store().hold_inventory(&profiles).map_err(|_| {
                (
                    "internal",
                    "could not read hold inventory".to_owned(),
                    String::new(),
                )
            })?;
            let (resumed_at_ms, resumed_by) = hold_c.resumed_meta();
            let rechecked = HoldSnapshot::build(
                hold_c.role(),
                hold_c.boot_id().to_owned(),
                hold_c.is_held(),
                hold_c.hold_revision(),
                waiting,
                surviving,
                Vec::new(),
                resumed_at_ms,
                resumed_by,
            );
            let commit_now = keystone_protocol::now_unix_ms();
            let transition = if was_held {
                hold_c
                    .commit_prepared_resume(
                        &req_id,
                        &princ,
                        &rechecked.snapshot_fingerprint,
                        commit_now,
                    )
                    .map_err(|err| {
                        (
                            err.code(),
                            err.to_string(),
                            rechecked.snapshot_fingerprint.clone(),
                        )
                    })?
            } else {
                hold_c
                    .release(
                        &req_id,
                        &princ,
                        Some(&exp_fp),
                        &rechecked.snapshot_fingerprint,
                        commit_now,
                    )
                    .map_err(|err| {
                        (
                            err.code(),
                            err.to_string(),
                            rechecked.snapshot_fingerprint.clone(),
                        )
                    })?
            };
            Ok((transition, rechecked.snapshot_fingerprint))
        })
        .await;
        let (transition, final_fp) = match commit_res {
            Ok(Ok(ok)) => ok,
            Ok(Err((code, msg, rechecked_fp))) => {
                if was_held {
                    let _ = write_role_audit(
                        &state.actions,
                        RoleAuditRecord {
                            request_id: request_id.to_owned(),
                            principal: principal.to_owned(),
                            role: hold.role(),
                            boot_id: hold.boot_id().to_owned(),
                            snapshot_checked: true,
                            snapshot_fingerprint: if rechecked_fp.is_empty() {
                                snapshot.snapshot_fingerprint.clone()
                            } else {
                                rechecked_fp
                            },
                            outcome: "aborted".into(),
                        },
                    )
                    .await;
                }
                let status = if code == "internal" {
                    StatusCode::INTERNAL_SERVER_ERROR
                } else {
                    StatusCode::CONFLICT
                };
                return hold_error(status, code, msg);
            }
            Err(_) => {
                hold.cancel_seal(request_id);
                return hold_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    "resume commit task failed",
                );
            }
        };
        let receipt = ResumeReceipt {
            api_version: "1".into(),
            request_id: request_id.to_owned(),
            role: hold.role(),
            boot_id: hold.boot_id().to_owned(),
            hold_revision: transition.hold_revision,
            held: hold.is_held(),
            already_resumed: transition.already_resumed,
            snapshot_fingerprint: final_fp,
            snapshot_checked: true,
            resumed_at_ms: transition.resumed_at_ms,
            resumed_by: transition.resumed_by,
            hosts: Vec::new(),
            all_hosts_acknowledged: true,
        };
        return (StatusCode::OK, Json(receipt)).into_response();
    }
    if let Err(resp) = write_role_audit(
        &state.actions,
        RoleAuditRecord {
            request_id: request_id.to_owned(),
            principal: principal.to_owned(),
            role: hold.role(),
            boot_id: hold.boot_id().to_owned(),
            snapshot_checked: false,
            snapshot_fingerprint: snapshot.snapshot_fingerprint.clone(),
            outcome: audit_outcome.into(),
        },
    )
    .await
    {
        return *resp;
    }
    let transition = match hold.release(
        request_id,
        principal,
        None,
        &snapshot.snapshot_fingerprint,
        now_ms,
    ) {
        Ok(t) => t,
        Err(err) => return hold_error(StatusCode::CONFLICT, err.code(), err.to_string()),
    };
    let receipt = ResumeReceipt {
        api_version: "1".into(),
        request_id: request_id.to_owned(),
        role: hold.role(),
        boot_id: hold.boot_id().to_owned(),
        hold_revision: transition.hold_revision,
        held: hold.is_held(),
        already_resumed: transition.already_resumed,
        snapshot_fingerprint: snapshot.snapshot_fingerprint,
        snapshot_checked: false,
        resumed_at_ms: transition.resumed_at_ms,
        resumed_by: transition.resumed_by,
        hosts: Vec::new(),
        all_hosts_acknowledged: true,
    };
    (StatusCode::OK, Json(receipt)).into_response()
}

#[allow(clippy::too_many_arguments)]
async fn resume_server(
    state: &Arc<HoldState>,
    sessions: &Arc<AgentSessions>,
    hold: &Arc<keystone_domain::hold::HoldGate>,
    snapshot: HoldSnapshot,
    request_id: &str,
    expected_snapshot: Option<&str>,
    principal: &str,
    now_ms: i64,
) -> Response {
    let controller_id = sessions.controller_id();
    let offline_held = sessions.known_offline_held_hosts();
    let scoped_held: Vec<HostHoldView> = snapshot
        .hosts
        .iter()
        .filter(|h| {
            h.state == HostHoldStatus::Held || (!h.connected && offline_held.contains(&h.host_id))
        })
        .cloned()
        .collect();
    let unsupported_connected: Vec<HostHoldView> = snapshot
        .hosts
        .iter()
        .filter(|h| h.connected && h.state == HostHoldStatus::HoldUnsupported)
        .cloned()
        .collect();

    if let Some(expected_fp) = expected_snapshot {
        // ADR 0047 §3 + Consequences: exact-snapshot distributed Resume checks
        // capability, prepares every scoped held host under a bounded seal,
        // rechecks the full snapshot, audits once, then commits.
        if !unsupported_connected.is_empty() {
            let names: Vec<&str> = unsupported_connected
                .iter()
                .map(|h| h.host_name.as_str())
                .collect();
            return hold_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                &format!("host_capability_missing:{HELD_START_CAPABILITY}"),
                format!(
                    "connected host(s) {} do not support {HELD_START_CAPABILITY}; exact-snapshot resume refused before releasing anything",
                    names.join(", ")
                ),
            );
        }
        if expected_fp != snapshot.snapshot_fingerprint {
            return hold_error(
                StatusCode::CONFLICT,
                RESUME_SNAPSHOT_CHANGED_CODE,
                "resume snapshot changed; nothing was released",
            );
        }
        // Any offline scoped held host cannot participate in exact-list prepare.
        if let Some(offline) = scoped_held.iter().find(|h| !h.connected) {
            return hold_error(
                StatusCode::CONFLICT,
                RESUME_SNAPSHOT_CHANGED_CODE,
                format!(
                    "scoped held host {} ({}) is offline and cannot prepare exact-snapshot resume; nothing was released",
                    offline.host_name, offline.host_id
                ),
            );
        }
        let prepare_deadline = now_ms.saturating_add(PREPARE_TTL_MS);
        let server_was_held = hold.is_held();
        if server_was_held {
            if let Err(err) = hold.prepare_seal(
                request_id,
                hold.boot_id(),
                snapshot.hold_revision,
                expected_fp,
                &snapshot.snapshot_fingerprint,
                prepare_deadline,
                now_ms,
            ) {
                return hold_error(StatusCode::CONFLICT, err.code(), err.to_string());
            }
        }
        let mut prepared_hosts: Vec<HostHoldView> = Vec::new();
        for host in &scoped_held {
            let ctrl = pb::HostHoldControl {
                request_id: request_id.to_owned(),
                controller_id: controller_id.clone(),
                server_boot_id: hold.boot_id().to_owned(),
                host_id: host.host_id.clone(),
                host_boot_id: host.boot_id.clone().unwrap_or_default(),
                expected_hold_revision: host.hold_revision.unwrap_or(0),
                expected_effect_fingerprint: host.effect_fingerprint.clone().unwrap_or_default(),
                action: "prepare_resume".into(),
                principal: principal.to_owned(),
                deadline_unix_ms: prepare_deadline,
            };
            let ok = matches!(
                sessions
                    .send_hold_control(&host.host_id, ctrl, CONTROL_TIMEOUT)
                    .await,
                Ok(reply) if reply.outcome == "prepared"
            );
            if ok {
                prepared_hosts.push(host.clone());
            } else {
                cancel_prepared(
                    sessions,
                    &controller_id,
                    hold.boot_id(),
                    request_id,
                    principal,
                    &prepared_hosts,
                )
                .await;
                hold.cancel_seal(request_id);
                return hold_error(
                    StatusCode::CONFLICT,
                    RESUME_SNAPSHOT_CHANGED_CODE,
                    format!(
                        "host {} ({}) could not prepare exact-snapshot resume; nothing was released",
                        host.host_name, host.host_id
                    ),
                );
            }
        }
        // Recheck full snapshot under no DB lock before writing the single audit.
        let actions = state.actions.clone();
        let target_clone = state.target.clone();
        let recheck =
            tokio::task::spawn_blocking(move || build_snapshot(&actions, &target_clone)).await;
        let recheck_ok = matches!(&recheck, Ok(Ok(s)) if s.snapshot_fingerprint == expected_fp)
            && (!server_was_held
                || hold
                    .check_prepared_commit(
                        request_id,
                        expected_fp,
                        keystone_protocol::now_unix_ms(),
                    )
                    .is_ok());
        if !recheck_ok {
            cancel_prepared(
                sessions,
                &controller_id,
                hold.boot_id(),
                request_id,
                principal,
                &prepared_hosts,
            )
            .await;
            hold.cancel_seal(request_id);
            return hold_error(
                StatusCode::CONFLICT,
                RESUME_SNAPSHOT_CHANGED_CODE,
                "hold snapshot changed during prepare; nothing was released",
            );
        }
        // Audit ONE complete approval before committing server or hosts.
        if let Err(resp) = write_role_audit(
            &state.actions,
            RoleAuditRecord {
                request_id: request_id.to_owned(),
                principal: principal.to_owned(),
                role: hold.role(),
                boot_id: hold.boot_id().to_owned(),
                snapshot_checked: true,
                snapshot_fingerprint: expected_fp.to_owned(),
                outcome: "acknowledged".into(),
            },
        )
        .await
        {
            cancel_prepared(
                sessions,
                &controller_id,
                hold.boot_id(),
                request_id,
                principal,
                &prepared_hosts,
            )
            .await;
            hold.cancel_seal(request_id);
            return *resp;
        }
        // Recompute the live snapshot immediately before committing so any
        // mutation that raced after the audit write is caught before opening
        // the server gate, and record an `aborted` follow-up audit if commit
        // is refused.
        let actions = state.actions.clone();
        let target_commit = state.target.clone();
        let live_fp =
            match tokio::task::spawn_blocking(move || build_snapshot(&actions, &target_commit))
                .await
            {
                Ok(Ok(s)) => s.snapshot_fingerprint,
                _ => String::new(),
            };
        let transition = if server_was_held {
            match hold.commit_prepared_resume(
                request_id,
                principal,
                &live_fp,
                keystone_protocol::now_unix_ms(),
            ) {
                Ok(t) => t,
                Err(err) => {
                    let _ = write_role_audit(
                        &state.actions,
                        RoleAuditRecord {
                            request_id: request_id.to_owned(),
                            principal: principal.to_owned(),
                            role: hold.role(),
                            boot_id: hold.boot_id().to_owned(),
                            snapshot_checked: true,
                            snapshot_fingerprint: if live_fp.is_empty() {
                                expected_fp.to_owned()
                            } else {
                                live_fp
                            },
                            outcome: "aborted".into(),
                        },
                    )
                    .await;
                    cancel_prepared(
                        sessions,
                        &controller_id,
                        hold.boot_id(),
                        request_id,
                        principal,
                        &prepared_hosts,
                    )
                    .await;
                    return hold_error(StatusCode::CONFLICT, err.code(), err.to_string());
                }
            }
        } else {
            match hold.release(request_id, principal, Some(expected_fp), &live_fp, now_ms) {
                Ok(t) => t,
                Err(err) => {
                    let _ = write_role_audit(
                        &state.actions,
                        RoleAuditRecord {
                            request_id: request_id.to_owned(),
                            principal: principal.to_owned(),
                            role: hold.role(),
                            boot_id: hold.boot_id().to_owned(),
                            snapshot_checked: true,
                            snapshot_fingerprint: if live_fp.is_empty() {
                                expected_fp.to_owned()
                            } else {
                                live_fp
                            },
                            outcome: "aborted".into(),
                        },
                    )
                    .await;
                    cancel_prepared(
                        sessions,
                        &controller_id,
                        hold.boot_id(),
                        request_id,
                        principal,
                        &prepared_hosts,
                    )
                    .await;
                    return hold_error(StatusCode::CONFLICT, err.code(), err.to_string());
                }
            }
        };
        let mut entries = Vec::new();
        for host in &prepared_hosts {
            let ctrl = pb::HostHoldControl {
                request_id: request_id.to_owned(),
                controller_id: controller_id.clone(),
                server_boot_id: hold.boot_id().to_owned(),
                host_id: host.host_id.clone(),
                host_boot_id: host.boot_id.clone().unwrap_or_default(),
                expected_hold_revision: host.hold_revision.unwrap_or(0),
                expected_effect_fingerprint: host.effect_fingerprint.clone().unwrap_or_default(),
                action: "commit_resume".into(),
                principal: principal.to_owned(),
                deadline_unix_ms: prepare_deadline,
            };
            entries.push(dispatch_host_resume(sessions, host, ctrl).await);
        }
        let all_ack = entries.iter().all(|e| {
            matches!(
                e.outcome,
                HostResumeOutcome::Acknowledged | HostResumeOutcome::AlreadyResumed
            )
        });
        let receipt = ResumeReceipt {
            api_version: "1".into(),
            request_id: request_id.to_owned(),
            role: hold.role(),
            boot_id: hold.boot_id().to_owned(),
            hold_revision: transition.hold_revision,
            held: hold.is_held(),
            already_resumed: transition.already_resumed && entries.is_empty(),
            snapshot_fingerprint: snapshot.snapshot_fingerprint,
            snapshot_checked: true,
            resumed_at_ms: transition.resumed_at_ms,
            resumed_by: transition.resumed_by,
            hosts: entries,
            all_hosts_acknowledged: all_ack,
        };
        return (StatusCode::OK, Json(receipt)).into_response();
    }

    // Plain `keystone resume` (without --snapshot): capture current scope,
    // audit once, release server gate, and send/queue idempotent boot-bound
    // resume to all scoped held hosts.
    let audit_outcome = if hold.is_held() || !scoped_held.is_empty() {
        "acknowledged"
    } else {
        "already_resumed"
    };
    if let Err(resp) = write_role_audit(
        &state.actions,
        RoleAuditRecord {
            request_id: request_id.to_owned(),
            principal: principal.to_owned(),
            role: hold.role(),
            boot_id: hold.boot_id().to_owned(),
            snapshot_checked: false,
            snapshot_fingerprint: snapshot.snapshot_fingerprint.clone(),
            outcome: audit_outcome.into(),
        },
    )
    .await
    {
        return *resp;
    }
    let transition = match hold.release(
        request_id,
        principal,
        None,
        &snapshot.snapshot_fingerprint,
        now_ms,
    ) {
        Ok(t) => t,
        Err(err) => return hold_error(StatusCode::CONFLICT, err.code(), err.to_string()),
    };
    let mut entries = Vec::new();
    for host in &scoped_held {
        let ctrl = pb::HostHoldControl {
            request_id: request_id.to_owned(),
            controller_id: controller_id.clone(),
            server_boot_id: hold.boot_id().to_owned(),
            host_id: host.host_id.clone(),
            host_boot_id: host.boot_id.clone().unwrap_or_default(),
            expected_hold_revision: 0,
            expected_effect_fingerprint: String::new(),
            action: "resume".into(),
            principal: principal.to_owned(),
            // Plain resume for offline known boots has no short prepare expiry;
            // boot_id fencing prevents applying to a restarted boot.
            deadline_unix_ms: 0,
        };
        if host.connected {
            entries.push(dispatch_host_resume(sessions, host, ctrl).await);
        } else {
            sessions.queue_pending_host_resume(&host.host_id, ctrl);
            entries.push(HostResumeEntry {
                host_id: host.host_id.clone(),
                host_name: host.host_name.clone(),
                boot_id: host.boot_id.clone(),
                outcome: HostResumeOutcome::Pending,
                error_code: None,
                detail: Some("host is offline; boot-bound resume queued for reconnect".into()),
            });
        }
    }
    for host in &unsupported_connected {
        entries.push(HostResumeEntry {
            host_id: host.host_id.clone(),
            host_name: host.host_name.clone(),
            boot_id: host.boot_id.clone(),
            outcome: HostResumeOutcome::Unsupported,
            error_code: Some(format!("host_capability_missing:{HELD_START_CAPABILITY}")),
            detail: Some("host does not support held_start_v1".into()),
        });
    }
    let all_ack = entries
        .iter()
        .filter(|e| e.outcome != HostResumeOutcome::Unsupported)
        .all(|e| {
            matches!(
                e.outcome,
                HostResumeOutcome::Acknowledged | HostResumeOutcome::AlreadyResumed
            )
        });
    let receipt = ResumeReceipt {
        api_version: "1".into(),
        request_id: request_id.to_owned(),
        role: hold.role(),
        boot_id: hold.boot_id().to_owned(),
        hold_revision: transition.hold_revision,
        held: hold.is_held(),
        already_resumed: transition.already_resumed && scoped_held.is_empty(),
        snapshot_fingerprint: snapshot.snapshot_fingerprint,
        snapshot_checked: false,
        resumed_at_ms: transition.resumed_at_ms,
        resumed_by: transition.resumed_by,
        hosts: entries,
        all_hosts_acknowledged: all_ack,
    };
    (StatusCode::OK, Json(receipt)).into_response()
}

async fn cancel_prepared(
    sessions: &AgentSessions,
    controller_id: &str,
    server_boot_id: &str,
    request_id: &str,
    principal: &str,
    prepared: &[HostHoldView],
) {
    for host in prepared {
        let ctrl = pb::HostHoldControl {
            request_id: request_id.to_owned(),
            controller_id: controller_id.to_owned(),
            server_boot_id: server_boot_id.to_owned(),
            host_id: host.host_id.clone(),
            host_boot_id: host.boot_id.clone().unwrap_or_default(),
            expected_hold_revision: 0,
            expected_effect_fingerprint: String::new(),
            action: "cancel_prepare".into(),
            principal: principal.to_owned(),
            deadline_unix_ms: 0,
        };
        let _ = sessions
            .send_hold_control(&host.host_id, ctrl, Duration::from_secs(3))
            .await;
    }
}

async fn dispatch_host_resume(
    sessions: &AgentSessions,
    host: &HostHoldView,
    ctrl: pb::HostHoldControl,
) -> HostResumeEntry {
    match sessions
        .send_hold_control(&host.host_id, ctrl.clone(), CONTROL_TIMEOUT)
        .await
    {
        Ok(reply) => match reply.outcome.as_str() {
            "acknowledged" => HostResumeEntry {
                host_id: host.host_id.clone(),
                host_name: host.host_name.clone(),
                boot_id: Some(reply.host_boot_id),
                outcome: HostResumeOutcome::Acknowledged,
                error_code: None,
                detail: None,
            },
            "already_resumed" => HostResumeEntry {
                host_id: host.host_id.clone(),
                host_name: host.host_name.clone(),
                boot_id: Some(reply.host_boot_id),
                outcome: HostResumeOutcome::AlreadyResumed,
                error_code: None,
                detail: None,
            },
            _ if reply.error_code == "changed_boot" => HostResumeEntry {
                host_id: host.host_id.clone(),
                host_name: host.host_name.clone(),
                boot_id: Some(reply.host_boot_id),
                outcome: HostResumeOutcome::ChangedBoot,
                error_code: Some(reply.error_code),
                detail: (!reply.detail.is_empty()).then_some(reply.detail),
            },
            _ if reply.error_code == "hold_unsupported" => HostResumeEntry {
                host_id: host.host_id.clone(),
                host_name: host.host_name.clone(),
                boot_id: host.boot_id.clone(),
                outcome: HostResumeOutcome::Unsupported,
                error_code: Some(format!("host_capability_missing:{HELD_START_CAPABILITY}")),
                detail: (!reply.detail.is_empty()).then_some(reply.detail),
            },
            _ => HostResumeEntry {
                host_id: host.host_id.clone(),
                host_name: host.host_name.clone(),
                boot_id: Some(reply.host_boot_id),
                outcome: HostResumeOutcome::Failed,
                error_code: (!reply.error_code.is_empty()).then_some(reply.error_code),
                detail: (!reply.detail.is_empty()).then_some(reply.detail),
            },
        },
        Err(reason) => {
            if reason == format!("host_capability_missing:{HELD_START_CAPABILITY}") {
                HostResumeEntry {
                    host_id: host.host_id.clone(),
                    host_name: host.host_name.clone(),
                    boot_id: host.boot_id.clone(),
                    outcome: HostResumeOutcome::Unsupported,
                    error_code: Some(reason),
                    detail: Some("host does not support held_start_v1".into()),
                }
            } else {
                // Reply lost or host disconnected mid-flight after server
                // committed: queue an idempotent boot-bound plain `resume`
                // (no short prepare seal expiry) with the exact same request_id
                // and host_boot_id so reconnect finishes the approved boot
                // without applying to a restarted boot.
                let mut queued = ctrl;
                if queued.action == "commit_resume" {
                    queued.action = "resume".into();
                    queued.deadline_unix_ms = 0;
                    queued.expected_hold_revision = 0;
                    queued.expected_effect_fingerprint.clear();
                }
                sessions.queue_pending_host_resume(&host.host_id, queued);
                HostResumeEntry {
                    host_id: host.host_id.clone(),
                    host_name: host.host_name.clone(),
                    boot_id: host.boot_id.clone(),
                    outcome: HostResumeOutcome::Pending,
                    error_code: None,
                    detail: Some(format!("acknowledgement pending ({reason})")),
                }
            }
        }
    }
}
