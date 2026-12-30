//! ADR 0045 / SPEC §§4.2, 14, 15.1–15.3, 17: authenticated management API for
//! local/Git registries and distributable model bundles, shared by CLI and UI.
//!
//! Security boundaries:
//! - Local filesystem sources are staged by the CLI under the invoking user's
//!   permissions; management never opens arbitrary client-supplied local paths.
//! - Planning, engine-input extraction, and deployment read ONLY the retained
//!   immutable snapshot on disk after re-verifying its SHA-256 digest.
//! - Install, register-and-approve, and deploy remain three separate confirmed
//!   actions; `outside_keystone` variants are refused at deploy time.
//! - Desktop grants are default-denied by `compose::serve_desktop`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::{
    body::to_bytes,
    extract::{Path, Query, Request, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use keystone_agent::bundles::{
    read_git_bundle, read_git_bundle_at_commit, remove_snapshot_dir, scan_git_registry_at,
    summarize_scanned_bundle, verify_and_read_snapshot, write_immutable_snapshot, GitFetchPolicy,
    RetainedSnapshot, StagedBundle,
};
use keystone_config::bundle::{
    bind_deployment_for_deploy_with_cache, bundle_cache_install_disclosure,
    bundle_deploy_confirmation_digest_v2, bundle_install_confirm_phrase,
    bundle_install_confirmation_digest, bundle_plan_digest_v2, bundle_standard_install_disclosure,
    deployment_has_legacy_shardiokv, deployment_requests_cache, is_hex_pin, parse_manifest,
    sha256_hex, validate_bundle_id, validate_display_text, validate_git_ref, validate_git_url,
    validate_payload_path, validate_registry_name, BundleError, BundleLock, BundleManifest,
    BundleProvenance, CacheBinding, LockedVariant, VariantManagement, MAX_REGISTRY_BUNDLES,
    PAYLOAD_MAX_FILES,
};
use keystone_config::cache::{parse_cache_spec, CacheDriftState, CacheProfileRegistration};
use keystone_config::effective::Engine as EffectiveEngine;
use keystone_config::engine_install::normalize_confirmation_digest;
use keystone_controller::{
    agent_sessions::AgentSessions, installation_gate::EmbeddedInstallations,
    ownership::SharedCoordinatorState,
};
use keystone_store::{
    bundles::{
        BundleInstallPreviewRecord, DiscoveredBundleSummary, DiscoveredVariantSummary,
        ImportedBundleRecord, RegistryDiscoverySnapshot, RegistryKind, RegistryRecord,
    },
    managed_configuration::HostFit,
    StoreError,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{
    actions::{Action, ActionCommand, ActionSource, OwnedActionSource},
    configuration::{ConfigurationCommand, ConfigurationSource},
    error,
    host_admin::{HostAdminSource, Operation},
    hosts::StandaloneHost,
};

const MAX_JSON_BODY: usize = 256 * 1024;
const MAX_STAGED_IMPORT_BODY: usize = 36 * 1024 * 1024;
const MAX_STAGED_REGISTRY_BODY: usize = 4 * 1024 * 1024;
const BODY_TIMEOUT: Duration = Duration::from_secs(15);
const STALE_REGISTRY_MS: i64 = 24 * 60 * 60 * 1000;

enum RoleTarget {
    Standalone {
        host_id: String,
        document: Arc<dyn Fn() -> Value + Send + Sync>,
        installations: Arc<EmbeddedInstallations>,
    },
    Server {
        sessions: Arc<AgentSessions>,
    },
}

struct BundleState {
    owner: SharedCoordinatorState,
    actions: Arc<OwnedActionSource>,
    host_admin: Arc<dyn HostAdminSource>,
    role: RoleTarget,
    git_policy: GitFetchPolicy,
}

pub fn standalone_router(
    owner: SharedCoordinatorState,
    actions: Arc<OwnedActionSource>,
    host_admin: Arc<dyn HostAdminSource>,
    host: &StandaloneHost,
) -> Router {
    build_router(Arc::new(BundleState {
        owner,
        actions,
        host_admin,
        role: RoleTarget::Standalone {
            host_id: host.host_id.clone(),
            document: host.document.clone(),
            installations: host.installations.clone(),
        },
        git_policy: GitFetchPolicy::default(),
    }))
}

pub fn server_router(
    owner: SharedCoordinatorState,
    actions: Arc<OwnedActionSource>,
    host_admin: Arc<dyn HostAdminSource>,
    sessions: Arc<AgentSessions>,
) -> Router {
    build_router(Arc::new(BundleState {
        owner,
        actions,
        host_admin,
        role: RoleTarget::Server { sessions },
        git_policy: GitFetchPolicy::default(),
    }))
}

fn build_router(state: Arc<BundleState>) -> Router {
    Router::new()
        .route(
            "/management/v1/registries",
            get(list_registries).post(add_registry),
        )
        .route("/management/v1/registries/{name}", delete(remove_registry))
        .route(
            "/management/v1/registries/{name}/refresh",
            post(refresh_registry),
        )
        .route(
            "/management/v1/bundles",
            get(list_bundles).post(import_bundle),
        )
        .route(
            "/management/v1/bundles/{id}",
            get(show_bundle).delete(remove_bundle),
        )
        .route(
            "/management/v1/bundles/{id}/engine-inputs",
            get(bundle_engine_inputs),
        )
        .route(
            "/management/v1/bundles/{id}/cache-inputs",
            get(bundle_cache_inputs),
        )
        .route(
            "/management/v1/bundles/{id}/install/preview",
            post(bundle_install_preview),
        )
        .route(
            "/management/v1/bundles/{id}/install",
            post(bundle_install_start),
        )
        .route("/management/v1/bundles/{id}/plan", post(plan_bundle))
        .route("/management/v1/bundles/{id}/deploy", post(deploy_bundle))
        .layer(middleware::from_fn(authenticate))
        .with_state(state)
}

async fn authenticate(request: Request, next: Next) -> Response {
    let mut response = if !crate::authorized(&request) {
        error(StatusCode::UNAUTHORIZED, "unauthenticated", false)
    } else {
        next.run(request).await
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
        .headers_mut()
        .insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    response
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn api_error(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    (
        status,
        Json(json!({
            "api_version": "1",
            "error": {
                "code": code,
                "message": message.into(),
                "retryable": false,
            }
        })),
    )
        .into_response()
}

fn bundle_err_response(err: BundleError) -> Response {
    let status = match err.code {
        "not_found" | "bundle_not_found" | "git_ref_not_found" => StatusCode::NOT_FOUND,
        "registry_duplicate_bundle_id"
        | "bundle_concurrent_change"
        | "bundle_snapshot_corrupt"
        | "bundle_already_imported" => StatusCode::CONFLICT,
        "bundle_payload_too_large"
        | "bundle_manifest_too_large"
        | "bundle_deployment_too_large" => StatusCode::PAYLOAD_TOO_LARGE,
        "git_timeout" => StatusCode::GATEWAY_TIMEOUT,
        "git_unavailable" | "git_fetch_failed" | "remote_origin_unresolved" => {
            StatusCode::BAD_GATEWAY
        }
        _ => StatusCode::BAD_REQUEST,
    };
    api_error(status, err.code, err.message)
}

#[allow(clippy::result_large_err)]
async fn read_json_body<T: for<'de> Deserialize<'de>>(
    request: Request,
    max_bytes: usize,
) -> Result<T, Response> {
    let is_json = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"))
        });
    if !is_json {
        return Err(api_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            "JSON content type required",
        ));
    }
    let bytes = tokio::time::timeout(BODY_TIMEOUT, to_bytes(request.into_body(), max_bytes))
        .await
        .map_err(|_| {
            api_error(
                StatusCode::REQUEST_TIMEOUT,
                "deadline_exceeded",
                "Request body deadline exceeded",
            )
        })?
        .map_err(|_| {
            api_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "body_too_large",
                "Request body exceeds limit",
            )
        })?;
    serde_json::from_slice(&bytes).map_err(|e| {
        api_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            format!("Invalid JSON body: {e}"),
        )
    })
}

fn registry_json(record: &RegistryRecord, now: i64) -> Value {
    let age_ms = now.saturating_sub(record.refreshed_at_ms).max(0);
    let stale = age_ms > STALE_REGISTRY_MS;
    json!({
        "name": record.name,
        "kind": record.kind.as_str(),
        "source": record.source,
        "path": record.snapshot.subpath,
        "unsigned": true,
        "requested_ref": record.requested_ref,
        "pinned_commit": record.pinned_commit,
        "observed_head": record.observed_head,
        "observed_dirty": record.observed_dirty,
        "bundle_count": record.snapshot.bundles.len(),
        "refreshed_at_ms": record.refreshed_at_ms,
        "created_at_ms": record.created_at_ms,
        "age_ms": age_ms,
        "stale": stale,
        "bundles": record.snapshot.bundles,
    })
}

fn validate_staged_discovery_snapshot(snap: &RegistryDiscoverySnapshot) -> Result<(), BundleError> {
    if snap.schema_version != 1 {
        return Err(BundleError::new(
            "invalid_request",
            "staged discovery snapshot requires schema_version 1",
        ));
    }
    if let Some(ref sub) = snap.subpath {
        validate_payload_path(sub)?;
    }
    if snap.bundles.len() > MAX_REGISTRY_BUNDLES {
        return Err(BundleError::new(
            "registry_limit_exceeded",
            format!("registry exceeds {MAX_REGISTRY_BUNDLES} bundles"),
        ));
    }
    let mut seen: BTreeMap<&str, &str> = BTreeMap::new();
    for b in &snap.bundles {
        validate_bundle_id(&b.id)?;
        if b.path != "." {
            validate_payload_path(&b.path)?;
        }
        validate_display_text(&b.publisher_claim, "publisher_claim", 128)?;
        validate_display_text(&b.description, "description", 2048)?;
        validate_display_text(&b.license_bundle, "license_bundle", 128)?;
        validate_display_text(&b.license_model, "license_model", 128)?;
        if !b
            .bundle_digest
            .strip_prefix("sha256:")
            .is_some_and(|h| is_hex_pin(h, 64))
        {
            return Err(BundleError::new(
                "invalid_request",
                format!("staged bundle {} has invalid bundle_digest", b.id),
            ));
        }
        if !is_hex_pin(&b.manifest_sha256, 64) {
            return Err(BundleError::new(
                "invalid_request",
                format!("staged bundle {} has invalid manifest_sha256", b.id),
            ));
        }
        if !b.unsigned {
            return Err(BundleError::new(
                "invalid_request",
                "all v1 registries are unsigned",
            ));
        }
        for v in &b.variants {
            validate_display_text(&v.id, "variant.id", 64)?;
            if !matches!(v.management.as_str(), "managed" | "outside_keystone") {
                return Err(BundleError::new(
                    "invalid_request",
                    format!("invalid variant management {}", v.management),
                ));
            }
            validate_display_text(&v.os, "variant.os", 32)?;
            validate_display_text(&v.arch, "variant.arch", 32)?;
            if let Some(ref reason) = v.reason {
                validate_display_text(reason, "variant.reason", 512)?;
            }
        }
        if let Some(prev) = seen.insert(b.id.as_str(), b.path.as_str()) {
            return Err(BundleError::new(
                "registry_duplicate_bundle_id",
                format!(
                    "duplicate bundle id {} in registry at {} and {}",
                    b.id, prev, b.path
                ),
            ));
        }
    }
    Ok(())
}

fn scanned_to_discovery_snapshot(
    scanned: &keystone_agent::bundles::ScannedRegistry,
    subpath: Option<String>,
) -> RegistryDiscoverySnapshot {
    let bundles = scanned
        .bundles
        .iter()
        .map(|entry| {
            let summary = summarize_scanned_bundle(entry);
            DiscoveredBundleSummary {
                id: entry.id.clone(),
                path: entry.relative_path.clone(),
                publisher_claim: entry.manifest.publisher.clone(),
                description: entry.manifest.description.clone(),
                bundle_digest: entry.lock.bundle_digest.clone(),
                manifest_sha256: entry.lock.manifest_sha256.clone(),
                unsigned: true,
                has_managed_variant: summary.has_managed,
                has_outside_variant: summary.has_outside,
                variants: summary
                    .variants
                    .into_iter()
                    .map(|v| DiscoveredVariantSummary {
                        id: v.id,
                        management: v.management,
                        os: v.os,
                        arch: v.arch,
                        reason: v.reason,
                    })
                    .collect(),
                license_bundle: entry.manifest.license.bundle.clone(),
                license_model: entry.manifest.license.model.clone(),
            }
        })
        .collect();
    RegistryDiscoverySnapshot {
        schema_version: 1,
        subpath,
        bundles,
    }
}

// ---------------------------------------------------------------------------
// Registry routes
// ---------------------------------------------------------------------------

async fn list_registries(State(state): State<Arc<BundleState>>) -> Response {
    let owner = state.owner.clone();
    let res = tokio::task::spawn_blocking(move || {
        let guard = owner.lock().map_err(|_| StoreError::Conflict)?;
        guard.store().list_registries()
    })
    .await;
    match res {
        Ok(Ok(regs)) => {
            let now = now_ms();
            let items: Vec<Value> = regs.iter().map(|r| registry_json(r, now)).collect();
            Json(json!({"api_version": "1", "registries": items})).into_response()
        }
        _ => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "snapshot_unavailable",
            "Could not list registries",
        ),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddRegistryBody {
    name: String,
    kind: RegistryKind,
    source: String,
    #[serde(rename = "ref")]
    reference: Option<String>,
    /// Optional safe relative subdirectory within a Git repository to scan.
    #[serde(default)]
    path: Option<String>,
    /// Required for `kind: local`: CLI scans under the invoking user's
    /// permissions and stages the bounded discovery snapshot.
    staged_snapshot: Option<RegistryDiscoverySnapshot>,
    observed_head: Option<String>,
    observed_dirty: Option<bool>,
}

async fn add_registry(State(state): State<Arc<BundleState>>, request: Request) -> Response {
    let body: AddRegistryBody = match read_json_body(request, MAX_STAGED_REGISTRY_BODY).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    if let Err(err) = validate_registry_name(&body.name) {
        return bundle_err_response(err);
    }
    if body.source.trim().is_empty() || body.source.len() > 2048 {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "registry source must be non-empty",
        );
    }

    let now = now_ms();
    let record = match body.kind {
        RegistryKind::Git => {
            if body.staged_snapshot.is_some() {
                return api_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "staged_snapshot is only valid for local registries",
                );
            }
            if let Err(err) = validate_git_url(&body.source) {
                return bundle_err_response(err);
            }
            if let Some(ref r) = body.reference {
                if let Err(err) = validate_git_ref(r) {
                    return bundle_err_response(err);
                }
            }
            let subpath = body
                .path
                .as_deref()
                .filter(|p| !p.is_empty() && *p != ".")
                .map(ToOwned::to_owned);
            if let Some(ref sub) = subpath {
                if let Err(err) = validate_payload_path(sub) {
                    return bundle_err_response(err);
                }
            }
            let url = body.source.clone();
            let reference = body.reference.clone();
            let scan_subpath = subpath.clone();
            let policy = state.git_policy.clone();
            let scanned = match tokio::task::spawn_blocking(move || {
                scan_git_registry_at(&url, reference.as_deref(), scan_subpath.as_deref(), &policy)
            })
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(err)) => return bundle_err_response(err),
                Err(_) => {
                    return api_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "internal",
                        "scan task failed",
                    )
                }
            };
            RegistryRecord {
                name: body.name,
                kind: RegistryKind::Git,
                source: body.source,
                requested_ref: body.reference,
                pinned_commit: scanned.pinned_commit.clone(),
                observed_head: None,
                observed_dirty: None,
                snapshot: scanned_to_discovery_snapshot(&scanned, subpath),
                refreshed_at_ms: now,
                created_at_ms: now,
            }
        }
        RegistryKind::Local => {
            if body.reference.is_some() {
                return api_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "--ref is only valid for Git registries",
                );
            }
            if body.path.is_some() {
                return api_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "top-level path is only valid for Git registries; pass subpath in staged_snapshot for local registries",
                );
            }
            let Some(snap) = body.staged_snapshot else {
                return api_error(
                    StatusCode::BAD_REQUEST,
                    "local_source_staging_required",
                    "Local registries must be scanned under the invoking user's permissions and staged via staged_snapshot",
                );
            };
            if let Err(err) = validate_staged_discovery_snapshot(&snap) {
                return bundle_err_response(err);
            }
            RegistryRecord {
                name: body.name,
                kind: RegistryKind::Local,
                source: body.source,
                requested_ref: None,
                pinned_commit: None,
                observed_head: body.observed_head,
                observed_dirty: body.observed_dirty,
                snapshot: snap,
                refreshed_at_ms: now,
                created_at_ms: now,
            }
        }
    };

    let owner = state.owner.clone();
    let rec_clone = record.clone();
    match tokio::task::spawn_blocking(move || {
        let guard = owner.lock().map_err(|_| StoreError::Conflict)?;
        guard.store().insert_registry(&rec_clone)
    })
    .await
    {
        Ok(Ok(())) => (
            StatusCode::CREATED,
            Json(json!({"api_version": "1", "registry": registry_json(&record, now)})),
        )
            .into_response(),
        Ok(Err(StoreError::Conflict)) => api_error(
            StatusCode::CONFLICT,
            "registry_exists",
            format!("Registry {} already exists", record.name),
        ),
        _ => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "Could not persist registry",
        ),
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RefreshRegistryBody {
    staged_snapshot: Option<RegistryDiscoverySnapshot>,
    observed_head: Option<String>,
    observed_dirty: Option<bool>,
}

async fn refresh_registry(
    State(state): State<Arc<BundleState>>,
    Path(name): Path<String>,
    request: Request,
) -> Response {
    if let Err(err) = validate_registry_name(&name) {
        return bundle_err_response(err);
    }
    let body: RefreshRegistryBody = if request.headers().get(header::CONTENT_TYPE).is_some() {
        match read_json_body(request, MAX_STAGED_REGISTRY_BODY).await {
            Ok(b) => b,
            Err(resp) => return resp,
        }
    } else {
        RefreshRegistryBody::default()
    };

    let owner = state.owner.clone();
    let name_lookup = name.clone();
    let existing = match tokio::task::spawn_blocking(move || {
        let guard = owner.lock().map_err(|_| StoreError::Conflict)?;
        guard.store().get_registry(&name_lookup)
    })
    .await
    {
        Ok(Ok(Some(r))) => r,
        Ok(Ok(None)) => {
            return api_error(
                StatusCode::NOT_FOUND,
                "not_found",
                format!("Registry {name} not found"),
            )
        }
        _ => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "snapshot_unavailable",
                "Could not read registry",
            )
        }
    };

    let (new_commit, new_head, new_dirty, new_snapshot) = match existing.kind {
        RegistryKind::Git => {
            let url = existing.source.clone();
            let reference = existing.requested_ref.clone();
            let subpath = existing.snapshot.subpath.clone();
            let scan_subpath = subpath.clone();
            let policy = state.git_policy.clone();
            let scanned = match tokio::task::spawn_blocking(move || {
                scan_git_registry_at(&url, reference.as_deref(), scan_subpath.as_deref(), &policy)
            })
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(err)) => return bundle_err_response(err),
                Err(_) => {
                    return api_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "internal",
                        "refresh task failed",
                    )
                }
            };
            (
                scanned.pinned_commit.clone(),
                None,
                None,
                scanned_to_discovery_snapshot(&scanned, subpath),
            )
        }
        RegistryKind::Local => {
            let Some(snap) = body.staged_snapshot else {
                return api_error(
                    StatusCode::BAD_REQUEST,
                    "local_source_staging_required",
                    "Local registry refresh requires staged_snapshot scanned under the invoking user's permissions",
                );
            };
            if let Err(err) = validate_staged_discovery_snapshot(&snap) {
                return bundle_err_response(err);
            }
            (None, body.observed_head, body.observed_dirty, snap)
        }
    };

    let now = now_ms();
    let owner = state.owner.clone();
    let name_update = name.clone();
    match tokio::task::spawn_blocking(move || {
        let guard = owner.lock().map_err(|_| StoreError::Conflict)?;
        guard.store().refresh_registry(
            &name_update,
            new_commit.as_deref(),
            new_head.as_deref(),
            new_dirty,
            &new_snapshot,
            now,
        )
    })
    .await
    {
        Ok(Ok(Some((updated, diff)))) => Json(json!({
            "api_version": "1",
            "registry": registry_json(&updated, now),
            "diff": diff,
        }))
        .into_response(),
        Ok(Ok(None)) => api_error(StatusCode::NOT_FOUND, "not_found", "Registry not found"),
        _ => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "Could not refresh registry",
        ),
    }
}

async fn remove_registry(
    State(state): State<Arc<BundleState>>,
    Path(name): Path<String>,
) -> Response {
    if let Err(err) = validate_registry_name(&name) {
        return bundle_err_response(err);
    }
    let owner = state.owner.clone();
    let name_del = name.clone();
    match tokio::task::spawn_blocking(move || {
        let guard = owner.lock().map_err(|_| StoreError::Conflict)?;
        guard.store().delete_registry(&name_del)
    })
    .await
    {
        Ok(Ok(true)) => Json(json!({
            "api_version": "1",
            "removed": name,
            "note": "Removed discovery registration only; imported bundles, engines, and deployments remain intact.",
        }))
        .into_response(),
        Ok(Ok(false)) => api_error(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("Registry {name} not found"),
        ),
        _ => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "Could not remove registry",
        ),
    }
}

// ---------------------------------------------------------------------------
// Bundle list / show / import / remove routes
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct BundleListQuery {
    registry: Option<String>,
}

async fn list_bundles(
    State(state): State<Arc<BundleState>>,
    query: Result<Query<BundleListQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let Ok(Query(query)) = query else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Invalid query parameters",
        );
    };
    if let Some(ref reg) = query.registry {
        if let Err(err) = validate_registry_name(reg) {
            return bundle_err_response(err);
        }
    }
    let owner = state.owner.clone();
    let res = tokio::task::spawn_blocking(move || {
        let guard = owner.lock().map_err(|_| StoreError::Conflict)?;
        let store = guard.store();
        let imported = store.list_imported_bundles()?;
        let registries = store.list_registries()?;
        Ok::<_, StoreError>((imported, registries))
    })
    .await;

    let Ok(Ok((imported, registries))) = res else {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "snapshot_unavailable",
            "Could not list bundles",
        );
    };
    let now = now_ms();
    let imported_json: Vec<Value> = imported
        .iter()
        .filter(|b| {
            query
                .registry
                .as_deref()
                .is_none_or(|r| b.registry_name.as_deref() == Some(r))
        })
        .map(imported_summary_json)
        .collect();

    // Never merge collisions across registries; preserve every registry's provenance.
    let mut discovered = Vec::new();
    let mut by_id: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for reg in &registries {
        if query
            .registry
            .as_deref()
            .is_some_and(|filter| filter != reg.name)
        {
            continue;
        }
        let age_ms = now.saturating_sub(reg.refreshed_at_ms).max(0);
        let stale = age_ms > STALE_REGISTRY_MS;
        for b in &reg.snapshot.bundles {
            let entry = json!({
                "selector": format!("{}/{}", reg.name, b.id),
                "registry": reg.name,
                "registry_kind": reg.kind.as_str(),
                "registry_source": reg.source,
                "pinned_commit": reg.pinned_commit,
                "observed_head": reg.observed_head,
                "age_ms": age_ms,
                "stale": stale,
                "id": b.id,
                "path": b.path,
                "publisher_claim": b.publisher_claim,
                "description": b.description,
                "bundle_digest": b.bundle_digest,
                "unsigned": true,
                "has_managed_variant": b.has_managed_variant,
                "has_outside_variant": b.has_outside_variant,
                "variants": b.variants,
                "license_bundle": b.license_bundle,
                "license_model": b.license_model,
            });
            by_id.entry(b.id.clone()).or_default().push(json!({
                "registry": reg.name,
                "source": reg.source,
                "bundle_digest": b.bundle_digest,
                "pinned_commit": reg.pinned_commit,
            }));
            discovered.push(entry);
        }
    }
    let collisions: Vec<Value> = by_id
        .into_iter()
        .filter(|(_, entries)| entries.len() > 1)
        .map(|(id, entries)| json!({"id": id, "sources": entries}))
        .collect();

    Json(json!({
        "api_version": "1",
        "imported": imported_json,
        "discovered": discovered,
        "collisions": collisions,
    }))
    .into_response()
}

fn imported_summary_json(rec: &ImportedBundleRecord) -> Value {
    let manifest: Option<BundleManifest> = serde_json::from_str(&rec.manifest_json).ok();
    let lock: Option<BundleLock> = serde_json::from_str(&rec.lock_json).ok();
    json!({
        "id": rec.id,
        "registry_name": rec.registry_name,
        "source_kind": rec.source_kind.as_str(),
        "bundle_digest": rec.bundle_digest,
        "manifest_sha256": rec.manifest_sha256,
        "unsigned": true,
        "publisher_claim": manifest.as_ref().map(|m| m.publisher.as_str()),
        "description": manifest.as_ref().map(|m| m.description.as_str()),
        "source": lock.as_ref().map(|l| &l.source),
        "variants": manifest.as_ref().map(|m| &m.variants),
        "imported_at_ms": rec.imported_at_ms,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StagedBundleUpload {
    manifest_hex: String,
    content_manifest_hex: String,
    files_hex: BTreeMap<String, String>,
    /// Optional informational local work-tree HEAD (validated 40-hex only).
    /// Staged uploads ALWAYS receive server-constructed `Local` provenance;
    /// clients cannot fabricate `Git` provenance for un-fetched bytes.
    #[serde(default)]
    observed_git_head: Option<String>,
    #[serde(default)]
    observed_git_dirty: Option<bool>,
    registry_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistryImportRef {
    name: String,
    bundle_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GitImportRef {
    url: String,
    #[serde(rename = "ref")]
    reference: Option<String>,
    path: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportBundleBody {
    staged: Option<StagedBundleUpload>,
    registry: Option<RegistryImportRef>,
    git: Option<GitImportRef>,
    /// Explicit replacement of an already-imported bundle with the same ID.
    /// Defaults to false so imports are never silent last-writer-wins.
    #[serde(default)]
    replace: bool,
}

async fn import_bundle(State(state): State<Arc<BundleState>>, request: Request) -> Response {
    let body: ImportBundleBody = match read_json_body(request, MAX_STAGED_IMPORT_BODY).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let count = usize::from(body.staged.is_some())
        + usize::from(body.registry.is_some())
        + usize::from(body.git.is_some());
    if count != 1 {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Specify exactly one of staged, registry, or git",
        );
    }

    let (staged, registry_name) = if let Some(upload) = body.staged {
        if let Some(ref reg) = upload.registry_name {
            if let Err(err) = validate_registry_name(reg) {
                return bundle_err_response(err);
            }
        }
        if upload.files_hex.len() > PAYLOAD_MAX_FILES {
            return api_error(
                StatusCode::BAD_REQUEST,
                "bundle_payload_too_many_files",
                "Staged bundle exceeds file count limit",
            );
        }
        let Ok(manifest_bytes) = hex::decode(&upload.manifest_hex) else {
            return api_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Invalid hex in manifest_hex",
            );
        };
        let Ok(content_manifest_bytes) = hex::decode(&upload.content_manifest_hex) else {
            return api_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Invalid hex in content_manifest_hex",
            );
        };
        let mut payload_files = BTreeMap::new();
        for (path, hex_str) in upload.files_hex {
            if let Err(err) = validate_payload_path(&path) {
                return bundle_err_response(err);
            }
            let Ok(bytes) = hex::decode(&hex_str) else {
                return api_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    format!("Invalid hex for payload file {path}"),
                );
            };
            payload_files.insert(path, bytes);
        }
        if let Some(ref head) = upload.observed_git_head {
            if !is_hex_pin(head, 40) {
                return api_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "observed_git_head must be a 40-character lowercase hex SHA",
                );
            }
        }
        let attribution_repository = std::str::from_utf8(&manifest_bytes)
            .ok()
            .and_then(|s| parse_manifest(s).ok())
            .and_then(|m| m.source)
            .and_then(|s| s.repository);
        let provenance = BundleProvenance::Local {
            content_digest: String::new(),
            attribution_repository,
            observed_git_head: upload.observed_git_head,
            observed_git_dirty: upload.observed_git_dirty,
        };
        (
            StagedBundle {
                manifest_bytes,
                content_manifest_bytes,
                payload_files,
                provenance,
            },
            upload.registry_name,
        )
    } else if let Some(reg_ref) = body.registry {
        if let Err(err) = validate_registry_name(&reg_ref.name) {
            return bundle_err_response(err);
        }
        if let Err(err) = validate_bundle_id(&reg_ref.bundle_id) {
            return bundle_err_response(err);
        }
        let owner = state.owner.clone();
        let reg_name = reg_ref.name.clone();
        let reg = match tokio::task::spawn_blocking(move || {
            let guard = owner.lock().map_err(|_| StoreError::Conflict)?;
            guard.store().get_registry(&reg_name)
        })
        .await
        {
            Ok(Ok(Some(r))) => r,
            Ok(Ok(None)) => {
                return api_error(
                    StatusCode::NOT_FOUND,
                    "not_found",
                    format!("Registry {} not found", reg_ref.name),
                )
            }
            _ => {
                return api_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "snapshot_unavailable",
                    "Could not read registry",
                )
            }
        };
        let Some(entry) = reg
            .snapshot
            .bundles
            .iter()
            .find(|b| b.id == reg_ref.bundle_id)
        else {
            return api_error(
                StatusCode::NOT_FOUND,
                "bundle_not_found",
                format!(
                    "Bundle {} not found in registry {}",
                    reg_ref.bundle_id, reg.name
                ),
            );
        };
        match reg.kind {
            RegistryKind::Local => {
                // Local registries must be reread and staged by the CLI under
                // the invoking user's permissions rather than opened by a remote service.
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "api_version": "1",
                        "error": {
                            "code": "local_source_staging_required",
                            "message": "Local registry bundles must be read under the invoking user's permissions and staged via staged upload",
                            "retryable": false,
                            "details": {
                                "registry": reg.name,
                                "source": reg.source,
                                "relative_path": entry.path,
                            }
                        }
                    })),
                )
                    .into_response();
            }
            RegistryKind::Git => {
                let Some(pinned) = reg.pinned_commit.clone() else {
                    return api_error(
                        StatusCode::CONFLICT,
                        "registry_unpinned",
                        "Git registry has no pinned commit",
                    );
                };
                let url = reg.source.clone();
                let subpath = if entry.path == "." {
                    String::new()
                } else {
                    entry.path.clone()
                };
                let policy = state.git_policy.clone();
                let (staged, _) = match tokio::task::spawn_blocking(move || {
                    read_git_bundle_at_commit(&url, &pinned, &subpath, &policy)
                })
                .await
                {
                    Ok(Ok(pair)) => pair,
                    Ok(Err(err)) => return bundle_err_response(err),
                    Err(_) => {
                        return api_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "internal",
                            "Git fetch task failed",
                        )
                    }
                };
                (staged, Some(reg.name))
            }
        }
    } else if let Some(git_ref) = body.git {
        if let Err(err) = validate_git_url(&git_ref.url) {
            return bundle_err_response(err);
        }
        if let Some(ref r) = git_ref.reference {
            if let Err(err) = validate_git_ref(r) {
                return bundle_err_response(err);
            }
        }
        if let Some(ref p) = git_ref.path {
            if !p.is_empty() && p != "." {
                if let Err(err) = validate_payload_path(p) {
                    return bundle_err_response(err);
                }
            }
        }
        let policy = state.git_policy.clone();
        let (staged, _) = match tokio::task::spawn_blocking(move || {
            read_git_bundle(
                &git_ref.url,
                git_ref.reference.as_deref(),
                git_ref.path.as_deref(),
                &policy,
            )
        })
        .await
        {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) => return bundle_err_response(err),
            Err(_) => {
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    "Git fetch task failed",
                )
            }
        };
        (staged, None)
    } else {
        unreachable!()
    };

    let owner = state.owner.clone();
    let replace = body.replace;
    let now = now_ms();
    let outcome = tokio::task::spawn_blocking(move || -> Result<Value, BundleError> {
        let state_dir = {
            let guard = owner
                .lock()
                .map_err(|_| BundleError::new("internal", "coordinator lock poisoned"))?;
            guard.state_dir().to_path_buf()
        };
        // Write and re-verify immutable snapshot outside SQLite lock.
        let retained = write_immutable_snapshot(&state_dir, &staged)?;
        let source_kind = match retained.verified.lock.source {
            BundleProvenance::Local { .. } => RegistryKind::Local,
            BundleProvenance::Git { .. } => RegistryKind::Git,
        };
        let lock_json = serde_json::to_string(&retained.verified.lock)
            .map_err(|e| BundleError::new("internal", e.to_string()))?;
        let manifest_json = serde_json::to_string(&retained.verified.manifest)
            .map_err(|e| BundleError::new("internal", e.to_string()))?;
        let record = ImportedBundleRecord {
            id: retained.verified.manifest.id.clone(),
            registry_name,
            source_kind,
            bundle_digest: retained.verified.lock.bundle_digest.clone(),
            manifest_sha256: retained.verified.lock.manifest_sha256.clone(),
            snapshot_dir: retained.snapshot_dir.clone(),
            lock_json,
            manifest_json,
            imported_at_ms: now,
        };
        let old_unreferenced = {
            let guard = owner
                .lock()
                .map_err(|_| BundleError::new("internal", "coordinator lock poisoned"))?;
            let store = guard.store();
            let prev = match store.save_imported_bundle(&record, replace) {
                Ok(prev) => prev,
                Err(StoreError::Conflict) => {
                    let existing = store.get_imported_bundle(&record.id).ok().flatten();
                    let detail = existing
                        .map(|e| {
                            format!(
                                " (existing digest {}; pass replace: true / --replace to replace)",
                                e.bundle_digest
                            )
                        })
                        .unwrap_or_default();
                    return Err(BundleError::new(
                        "bundle_already_imported",
                        format!("Bundle {} is already imported{detail}", record.id),
                    ));
                }
                Err(e) => return Err(BundleError::new("internal", e.to_string())),
            };
            match prev {
                Some(old_dir)
                    if !store
                        .is_bundle_snapshot_referenced(&old_dir)
                        .unwrap_or(true) =>
                {
                    Some(old_dir)
                }
                _ => None,
            }
        };
        if let Some(old_dir) = old_unreferenced {
            let _ = remove_snapshot_dir(&state_dir, &old_dir);
        }
        Ok(json!({
            "api_version": "1",
            "bundle": {
                "id": record.id,
                "bundle_digest": record.bundle_digest,
                "unsigned": true,
                "registry_name": record.registry_name,
                "imported_at_ms": record.imported_at_ms,
                "manifest": retained.verified.manifest,
                "lock": retained.verified.lock,
            }
        }))
    })
    .await;

    match outcome {
        Ok(Ok(val)) => (StatusCode::CREATED, Json(val)).into_response(),
        Ok(Err(err)) => bundle_err_response(err),
        Err(_) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "Bundle import task failed",
        ),
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ShowBundleQuery {
    registry: Option<String>,
}

async fn show_bundle(
    State(state): State<Arc<BundleState>>,
    Path(id): Path<String>,
    query: Result<Query<ShowBundleQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let Ok(Query(query)) = query else {
        return api_error(StatusCode::BAD_REQUEST, "invalid_request", "Invalid query");
    };
    if let Err(err) = validate_bundle_id(&id) {
        return bundle_err_response(err);
    }
    if let Some(ref reg) = query.registry {
        if let Err(err) = validate_registry_name(reg) {
            return bundle_err_response(err);
        }
        let owner = state.owner.clone();
        let reg_name = reg.clone();
        let bid = id.clone();
        let res = tokio::task::spawn_blocking(move || {
            let guard = owner.lock().map_err(|_| StoreError::Conflict)?;
            guard.store().get_registry(&reg_name)
        })
        .await;
        return match res {
            Ok(Ok(Some(registry))) => {
                let now = now_ms();
                let age_ms = now.saturating_sub(registry.refreshed_at_ms).max(0);
                if let Some(found) = registry.snapshot.bundles.iter().find(|b| b.id == bid) {
                    Json(json!({
                        "api_version": "1",
                        "imported": false,
                        "unsigned": true,
                        "registry": registry.name,
                        "registry_kind": registry.kind.as_str(),
                        "registry_source": registry.source,
                        "pinned_commit": registry.pinned_commit,
                        "observed_head": registry.observed_head,
                        "age_ms": age_ms,
                        "stale": age_ms > STALE_REGISTRY_MS,
                        "bundle": found,
                    }))
                    .into_response()
                } else {
                    api_error(
                        StatusCode::NOT_FOUND,
                        "bundle_not_found",
                        format!("Bundle {bid} not found in registry {}", registry.name),
                    )
                }
            }
            Ok(Ok(None)) => api_error(
                StatusCode::NOT_FOUND,
                "not_found",
                format!("Registry {reg} not found"),
            ),
            _ => api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "snapshot_unavailable",
                "Could not read registry",
            ),
        };
    }

    match load_verified_imported_bundle(&state.owner, &id).await {
        Ok((record, retained)) => Json(json!({
            "api_version": "1",
            "imported": true,
            "unsigned": true,
            "bundle": {
                "id": record.id,
                "registry_name": record.registry_name,
                "bundle_digest": record.bundle_digest,
                "imported_at_ms": record.imported_at_ms,
                "manifest": retained.verified.manifest,
                "lock": retained.verified.lock,
            }
        }))
        .into_response(),
        Err(resp) => resp,
    }
}

async fn remove_bundle(State(state): State<Arc<BundleState>>, Path(id): Path<String>) -> Response {
    if let Err(err) = validate_bundle_id(&id) {
        return bundle_err_response(err);
    }
    let owner = state.owner.clone();
    let bid = id.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<bool, StoreError> {
        let (removed, state_dir, still_referenced) = {
            let guard = owner.lock().map_err(|_| StoreError::Conflict)?;
            let state_dir = guard.state_dir().to_path_buf();
            let store = guard.store();
            let removed = store.delete_imported_bundle(&bid)?;
            let still_ref = match &removed {
                Some(rec) => store.is_bundle_snapshot_referenced(&rec.snapshot_dir)?,
                None => true,
            };
            (removed, state_dir, still_ref)
        };
        if let Some(rec) = removed {
            if !still_referenced {
                let _ = remove_snapshot_dir(&state_dir, &rec.snapshot_dir);
            }
            Ok(true)
        } else {
            Ok(false)
        }
    })
    .await;
    match res {
        Ok(Ok(true)) => Json(json!({
            "api_version": "1",
            "removed": id,
            "note": "Removed imported bundle metadata and unreferenced snapshot only; deployments, engines, and model weights remain intact.",
        }))
        .into_response(),
        Ok(Ok(false)) => api_error(
            StatusCode::NOT_FOUND,
            "bundle_not_found",
            format!("Imported bundle {id} not found"),
        ),
        _ => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "Could not remove bundle",
        ),
    }
}

// ---------------------------------------------------------------------------
// Engine-inputs handoff for `engine install --bundle BUNDLE_ID` (ADR 0044 §3)
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct EngineInputsQuery {
    variant: Option<String>,
}

async fn bundle_engine_inputs(
    State(state): State<Arc<BundleState>>,
    Path(id): Path<String>,
    query: Result<Query<EngineInputsQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let Ok(Query(query)) = query else {
        return api_error(StatusCode::BAD_REQUEST, "invalid_request", "Invalid query");
    };
    if let Err(err) = validate_bundle_id(&id) {
        return bundle_err_response(err);
    }
    let (_, retained) = match load_verified_imported_bundle(&state.owner, &id).await {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    let variant = match select_variant(&retained.verified.manifest, query.variant.as_deref()) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(spec_path) = retained.verified.manifest.effective_engine_spec(variant) else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "bundle_no_engine_spec",
            format!("Variant {} has no declarative engine spec", variant.id),
        );
    };
    let Some(locked_spec) = retained.verified.lock.engine_specs.get(spec_path) else {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "bundle_snapshot_corrupt",
            "Missing verified engine spec metadata",
        );
    };
    let Some(spec_bytes) = retained.payload_files.get(spec_path) else {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "bundle_snapshot_corrupt",
            "Missing engine spec payload bytes",
        );
    };
    let mut files = Vec::new();
    let spec_parent = std::path::Path::new(spec_path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty());
    let relative_to_spec = |full_path: &str| -> String {
        if let Some(parent) = spec_parent {
            let prefix = format!("{}/", parent.to_string_lossy());
            full_path
                .strip_prefix(&prefix)
                .unwrap_or(full_path)
                .to_owned()
        } else {
            full_path.to_owned()
        }
    };
    for patch_path in &locked_spec.patch_paths {
        if let Some(bytes) = retained.payload_files.get(patch_path) {
            files.push(json!({
                "path": relative_to_spec(patch_path),
                "bytes_hex": hex::encode(bytes),
                "sha256": sha256_hex(bytes),
            }));
        }
    }
    if let Some(lock_path) = &locked_spec.lock_path {
        if let Some(bytes) = retained.payload_files.get(lock_path) {
            files.push(json!({
                "path": relative_to_spec(lock_path),
                "bytes_hex": hex::encode(bytes),
                "sha256": sha256_hex(bytes),
            }));
        }
    }
    let source_summary = retained.verified.lock.source.summary();
    let disclosure = bundle_standard_install_disclosure(&id, &source_summary);
    let confirm_phrase = bundle_install_confirm_phrase(&locked_spec.engine, &id);

    Json(json!({
        "api_version": "1",
        "bundle_id": id,
        "bundle_digest": retained.verified.lock.bundle_digest,
        "variant": variant.id,
        "engine": locked_spec.engine,
        "mode": locked_spec.mode,
        "spec_path": spec_path,
        "spec_digest": locked_spec.spec_digest,
        "spec_hex": hex::encode(spec_bytes),
        "files": files,
        "unsigned": true,
        "publisher_claim": retained.verified.lock.publisher_claim,
        "source": retained.verified.lock.source,
        "source_summary": source_summary,
        "disclosure": disclosure,
        "confirm_phrase": confirm_phrase,
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// Cache-inputs handoff for `cache install --bundle BUNDLE_ID` (ADR 0060 §4)
// ---------------------------------------------------------------------------

async fn bundle_cache_inputs(
    State(state): State<Arc<BundleState>>,
    Path(id): Path<String>,
) -> Response {
    if let Err(err) = validate_bundle_id(&id) {
        return bundle_err_response(err);
    }
    let (_, retained) = match load_verified_imported_bundle(&state.owner, &id).await {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    let Some(cache_ref) = &retained.verified.manifest.cache else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "bundle_no_cache_spec",
            format!("Bundle {id} does not declare a top-level cache spec"),
        );
    };
    let Some(locked_cache) = &retained.verified.lock.cache_spec else {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "bundle_snapshot_corrupt",
            "Missing verified cache spec metadata in bundle lock",
        );
    };
    let Some(spec_bytes) = retained.payload_files.get(&cache_ref.spec) else {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "bundle_snapshot_corrupt",
            "Missing cache spec payload bytes in retained snapshot",
        );
    };
    if sha256_hex(spec_bytes) != locked_cache.sha256 {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "bundle_snapshot_corrupt",
            "Cache spec payload bytes do not match locked SHA-256",
        );
    }
    let Ok(spec_text) = std::str::from_utf8(spec_bytes) else {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "bundle_snapshot_corrupt",
            "Cache spec payload is not valid UTF-8",
        );
    };
    let Ok(parsed_spec) = parse_cache_spec(spec_text) else {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "bundle_snapshot_corrupt",
            "Cache spec payload failed validation",
        );
    };
    if parsed_spec.spec_digest().ok().as_deref() != Some(locked_cache.spec_digest.as_str()) {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "bundle_snapshot_corrupt",
            "Cache spec digest does not match verified bundle lock",
        );
    }
    let source_summary = retained.verified.lock.source.summary();
    let disclosure = bundle_cache_install_disclosure(&id, &source_summary);

    Json(json!({
        "api_version": "1",
        "bundle_id": id,
        "bundle_digest": retained.verified.lock.bundle_digest,
        "cache_kind": locked_cache.kind,
        "version": locked_cache.version,
        "arch": locked_cache.arch,
        "attachment_mode": locked_cache.attachment_mode,
        "supports_memory_only_zdr": locked_cache.supports_memory_only_zdr,
        "spec_path": locked_cache.path,
        "spec_sha256": locked_cache.sha256,
        "spec_digest": locked_cache.spec_digest,
        "spec_hex": hex::encode(spec_bytes),
        "unsigned": true,
        "publisher_claim": retained.verified.lock.publisher_claim,
        "source": retained.verified.lock.source,
        "source_summary": source_summary,
        "disclosure": disclosure,
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// Server-enforced ADR 0044 §3 bundle engine installation preview & start
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BundleInstallPreviewBody {
    host: String,
    variant: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BundleInstallStartBody {
    host: String,
    variant: Option<String>,
    digest: String,
    confirm_phrase: String,
}

struct VariantEngineFiles {
    engine: String,
    spec_path: String,
    spec_bytes: Vec<u8>,
    extra_files: Vec<(String, Vec<u8>)>,
}

#[allow(clippy::result_large_err)]
fn extract_variant_engine_files(
    retained: &RetainedSnapshot,
    variant: &keystone_config::bundle::BundleVariant,
) -> Result<VariantEngineFiles, Response> {
    if variant.management == VariantManagement::OutsideKeystone {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "bundle_outside_keystone",
            format!(
                "Variant {} runs outside Keystone ({})",
                variant.id,
                variant
                    .reason
                    .as_deref()
                    .unwrap_or("see bundle documentation")
            ),
        ));
    }
    let Some(spec_path) = retained.verified.manifest.effective_engine_spec(variant) else {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "bundle_no_engine_spec",
            format!("Variant {} has no declarative engine spec", variant.id),
        ));
    };
    let Some(locked_spec) = retained.verified.lock.engine_specs.get(spec_path) else {
        return Err(api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "bundle_snapshot_corrupt",
            "Missing verified engine spec metadata",
        ));
    };
    let Some(spec_bytes) = retained.payload_files.get(spec_path) else {
        return Err(api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "bundle_snapshot_corrupt",
            "Missing engine spec payload bytes",
        ));
    };
    let spec_parent = std::path::Path::new(spec_path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty());
    let relative_to_spec = |full_path: &str| -> String {
        if let Some(parent) = spec_parent {
            let prefix = format!("{}/", parent.to_string_lossy());
            full_path
                .strip_prefix(&prefix)
                .unwrap_or(full_path)
                .to_owned()
        } else {
            full_path.to_owned()
        }
    };
    let mut extra_files = Vec::new();
    for patch_path in &locked_spec.patch_paths {
        if let Some(bytes) = retained.payload_files.get(patch_path) {
            extra_files.push((relative_to_spec(patch_path), bytes.clone()));
        }
    }
    if let Some(lock_path) = &locked_spec.lock_path {
        if let Some(bytes) = retained.payload_files.get(lock_path) {
            extra_files.push((relative_to_spec(lock_path), bytes.clone()));
        }
    }
    Ok(VariantEngineFiles {
        engine: locked_spec.engine.clone(),
        spec_path: spec_path.to_owned(),
        spec_bytes: spec_bytes.clone(),
        extra_files,
    })
}

#[allow(clippy::result_large_err)]
async fn upload_host_install_bytes(
    host_admin: &Arc<dyn HostAdminSource>,
    principal: &crate::ui_sessions::Principal,
    host: &str,
    bytes: &[u8],
) -> Result<String, Response> {
    let digest = sha256_hex(bytes);
    for (index, chunk) in bytes.chunks(16 * 1024).enumerate() {
        let offset = index * 16 * 1024;
        let payload = json!({
            "action": "upload",
            "digest": digest,
            "offset": offset,
            "hex": hex::encode(chunk),
            "complete": offset + chunk.len() == bytes.len(),
        });
        crate::host_admin::execute_value(
            host_admin.clone(),
            principal,
            host.to_owned(),
            Operation::EngineInstall(payload),
        )
        .await?;
    }
    Ok(digest)
}

async fn bundle_install_preview(
    State(state): State<Arc<BundleState>>,
    Path(id): Path<String>,
    axum::Extension(principal): axum::Extension<crate::ui_sessions::Principal>,
    request: Request,
) -> Response {
    if let Err(err) = validate_bundle_id(&id) {
        return bundle_err_response(err);
    }
    let body: BundleInstallPreviewBody = match read_json_body(request, MAX_JSON_BODY).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    if body.host.trim().is_empty() {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "host is required",
        );
    }
    let (_, retained) = match load_verified_imported_bundle(&state.owner, &id).await {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    let variant = match select_variant(&retained.verified.manifest, body.variant.as_deref()) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let host_ctx = match resolve_host_context(&state, &body.host).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let VariantEngineFiles {
        engine: engine_name,
        spec_path,
        spec_bytes,
        extra_files,
    } = match extract_variant_engine_files(&retained, variant) {
        Ok(files) => files,
        Err(resp) => return resp,
    };
    let spec_digest =
        match upload_host_install_bytes(&state.host_admin, &principal, &body.host, &spec_bytes)
            .await
        {
            Ok(d) => d,
            Err(resp) => return resp,
        };
    let mut uploaded_files = Vec::with_capacity(extra_files.len());
    for (fpath, bytes) in &extra_files {
        let digest =
            match upload_host_install_bytes(&state.host_admin, &principal, &body.host, bytes).await
            {
                Ok(d) => d,
                Err(resp) => return resp,
            };
        uploaded_files.push(json!({"path": fpath, "digest": digest}));
    }
    let host_plan = match crate::host_admin::execute_value(
        state.host_admin.clone(),
        &principal,
        body.host.clone(),
        Operation::EngineInstall(json!({
            "action": "preview",
            "spec_digest": spec_digest,
            "files": uploaded_files,
        })),
    )
    .await
    {
        Ok(plan) => plan,
        Err(resp) => return resp,
    };
    let Some(host_plan_digest) = host_plan["digest"].as_str() else {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "Host installation preview omitted confirmation digest",
        );
    };
    let source_summary = retained.verified.lock.source.summary();
    let disclosure = bundle_standard_install_disclosure(&id, &source_summary);
    let confirm_phrase = bundle_install_confirm_phrase(&engine_name, &id);
    let bundle_confirm_digest = bundle_install_confirmation_digest(
        &id,
        &retained.verified.lock.bundle_digest,
        &variant.id,
        &source_summary,
        &engine_name,
        &host_ctx.host_id,
        host_plan_digest,
    );
    let preview_rec = BundleInstallPreviewRecord {
        digest: bundle_confirm_digest.clone(),
        bundle_id: id.clone(),
        bundle_digest: retained.verified.lock.bundle_digest.clone(),
        variant_id: variant.id.clone(),
        host_id: host_ctx.host_id.clone(),
        engine: engine_name.clone(),
        source_summary: source_summary.clone(),
        host_plan_digest: host_plan_digest.to_owned(),
        spec_digest,
        files_json: serde_json::to_string(&uploaded_files).unwrap_or_else(|_| "[]".to_owned()),
        created_at_ms: now_ms(),
    };
    let owner = state.owner.clone();
    let save_res = tokio::task::spawn_blocking(move || {
        let guard = owner.lock().map_err(|_| StoreError::Conflict)?;
        guard.store().save_bundle_install_preview(&preview_rec)
    })
    .await;
    if !matches!(save_res, Ok(Ok(()))) {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "Could not retain bundle installation preview",
        );
    }

    Json(json!({
        "api_version": "1",
        "digest": bundle_confirm_digest,
        "host_digest": host_plan_digest,
        "bundle_id": id,
        "bundle_digest": retained.verified.lock.bundle_digest,
        "variant": variant.id,
        "host": host_ctx.host_id,
        "engine": engine_name,
        "spec_path": spec_path,
        "unsigned": true,
        "publisher_claim": retained.verified.lock.publisher_claim,
        "source": retained.verified.lock.source,
        "source_summary": source_summary,
        "disclosure": disclosure,
        "confirm_phrase": confirm_phrase,
        "plan": host_plan,
    }))
    .into_response()
}

async fn bundle_install_start(
    State(state): State<Arc<BundleState>>,
    Path(id): Path<String>,
    axum::Extension(principal): axum::Extension<crate::ui_sessions::Principal>,
    request: Request,
) -> Response {
    if let Err(err) = validate_bundle_id(&id) {
        return bundle_err_response(err);
    }
    let body: BundleInstallStartBody = match read_json_body(request, MAX_JSON_BODY).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let Some(norm_digest) = normalize_confirmation_digest(&body.digest) else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "confirmation_required",
            "Supply the complete sha256: confirmation digest from the bundle install preview",
        );
    };
    let (_, retained) = match load_verified_imported_bundle(&state.owner, &id).await {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    let variant = match select_variant(&retained.verified.manifest, body.variant.as_deref()) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let host_ctx = match resolve_host_context(&state, &body.host).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let VariantEngineFiles {
        engine: engine_name,
        ..
    } = match extract_variant_engine_files(&retained, variant) {
        Ok(files) => files,
        Err(resp) => return resp,
    };

    // ADR 0044 §3: server-enforced typed consent binding MORE than the engine name.
    let expected_phrase = bundle_install_confirm_phrase(&engine_name, &id);
    if body.confirm_phrase.trim() != expected_phrase {
        return api_error(
            StatusCode::BAD_REQUEST,
            "confirmation_phrase_mismatch",
            format!(
                "Typed confirmation must match {expected_phrase} (engine name alone is not sufficient)"
            ),
        );
    }

    let current_source_summary = retained.verified.lock.source.summary();
    let owner = state.owner.clone();
    let lookup_digest = norm_digest.as_ref().to_owned();
    let bid = id.clone();
    let bdigest = retained.verified.lock.bundle_digest.clone();
    let vid = variant.id.clone();
    let hid = host_ctx.host_id.clone();
    let src_summary = current_source_summary.clone();
    let now = now_ms();
    // Atomically verify 24h expiry + binding columns and delete the single-use
    // preview inside one Immediate transaction so concurrent starts cannot race.
    let preview = match tokio::task::spawn_blocking(move || {
        let guard = owner.lock().map_err(|_| StoreError::Conflict)?;
        guard.store().consume_bundle_install_preview(
            &lookup_digest,
            &bid,
            &bdigest,
            &vid,
            &hid,
            &src_summary,
            now,
        )
    })
    .await
    {
        Ok(Ok(Some(rec))) => rec,
        Ok(Ok(None)) => return api_error(
            StatusCode::CONFLICT,
            "confirmation_stale",
            "No unexpired retained bundle installation preview matches this digest, snapshot, variant, or host; request a fresh preview",
        ),
        _ => {
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "snapshot_unavailable",
                "Could not read retained bundle installation preview",
            )
        }
    };

    let recomputed = bundle_install_confirmation_digest(
        &id,
        &retained.verified.lock.bundle_digest,
        &variant.id,
        &current_source_summary,
        &engine_name,
        &host_ctx.host_id,
        &preview.host_plan_digest,
    );
    if recomputed != norm_digest.as_ref() {
        return api_error(
            StatusCode::CONFLICT,
            "confirmation_stale",
            "Bundle snapshot, source provenance, variant, or host changed since preview; request a fresh preview",
        );
    }

    let files: Value = serde_json::from_str(&preview.files_json).unwrap_or_else(|_| json!([]));
    let mut started = match crate::host_admin::execute_value(
        state.host_admin.clone(),
        &principal,
        body.host.clone(),
        Operation::EngineInstall(json!({
            "action": "start",
            "digest": preview.host_plan_digest,
            "confirm_name": preview.engine,
            "spec_digest": preview.spec_digest,
            "files": files,
        })),
    )
    .await
    {
        Ok(res) => res,
        Err(resp) => return resp,
    };

    let disclosure = bundle_standard_install_disclosure(&id, &current_source_summary);
    if let Some(obj) = started.as_object_mut() {
        obj.insert("bundle_id".into(), json!(id));
        obj.insert(
            "bundle_digest".into(),
            json!(retained.verified.lock.bundle_digest),
        );
        obj.insert("unsigned".into(), json!(true));
        obj.insert("source_summary".into(), json!(current_source_summary));
        obj.insert("disclosure".into(), json!(disclosure));
    }
    (StatusCode::ACCEPTED, Json(started)).into_response()
}

// ---------------------------------------------------------------------------
// Read-only planning & separate confirmed deployment
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanBundleBody {
    host: String,
    variant: Option<String>,
    engine: Option<String>,
    #[serde(default)]
    cache: Option<String>,
    #[serde(default)]
    no_cache: bool,
    deployment_name: Option<String>,
    #[serde(default)]
    activate: bool,
}

async fn plan_bundle(
    State(state): State<Arc<BundleState>>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    if let Err(err) = validate_bundle_id(&id) {
        return bundle_err_response(err);
    }
    let body: PlanBundleBody = match read_json_body(request, MAX_JSON_BODY).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    if body.host.trim().is_empty() {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "host is required",
        );
    }
    if body.cache.is_some() && body.no_cache {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "--cache and --no-cache are mutually exclusive",
        );
    }
    let (_, retained) = match load_verified_imported_bundle(&state.owner, &id).await {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    let variant = match select_variant(&retained.verified.manifest, body.variant.as_deref()) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let locked_variant = retained
        .verified
        .lock
        .variants
        .iter()
        .find(|lv| lv.id == variant.id)
        .expect("verified lock contains every variant");
    let host_ctx = match resolve_host_context(&state, &body.host).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };

    let plan = build_bundle_plan(
        &state,
        &retained,
        variant,
        locked_variant,
        &host_ctx,
        body.engine.as_deref(),
        body.cache.as_deref(),
        body.no_cache,
        body.deployment_name.as_deref(),
        body.activate,
    )
    .await;
    Json(json!({"api_version": "1", "plan": plan})).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeployBundleBody {
    variant: String,
    host: String,
    engine: String,
    #[serde(default)]
    cache: Option<String>,
    #[serde(default)]
    no_cache: bool,
    confirm: String,
    deployment_name: Option<String>,
    #[serde(default)]
    activate: bool,
    idempotency_key: Option<String>,
}

async fn deploy_bundle(
    State(state): State<Arc<BundleState>>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    if let Err(err) = validate_bundle_id(&id) {
        return bundle_err_response(err);
    }
    let body: DeployBundleBody = match read_json_body(request, MAX_JSON_BODY).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    if body.cache.is_some() && body.no_cache {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "--cache and --no-cache are mutually exclusive",
        );
    }
    let Some(normalized_confirm) = normalize_confirmation_digest(&body.confirm) else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "confirmation_required",
            "Supply the complete sha256: confirmation digest from `keystone bundle plan`",
        );
    };

    let (_, retained) = match load_verified_imported_bundle(&state.owner, &id).await {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    let Some(variant) = retained.verified.manifest.variant(&body.variant) else {
        return api_error(
            StatusCode::NOT_FOUND,
            "variant_not_found",
            format!("Variant {} not found in bundle {id}", body.variant),
        );
    };
    if variant.management == VariantManagement::OutsideKeystone {
        return api_error(
            StatusCode::BAD_REQUEST,
            "bundle_outside_keystone",
            format!(
                "Variant {} is marked outside_keystone and cannot be deployed through Keystone: {}",
                variant.id,
                variant.reason.as_deref().unwrap_or("see bundle readme")
            ),
        );
    }
    let locked_variant = retained
        .verified
        .lock
        .variants
        .iter()
        .find(|lv| lv.id == variant.id)
        .expect("verified lock contains every variant");

    let host_ctx = match resolve_host_context(&state, &body.host).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };

    // Verify selected engine profile is already registered on the target host.
    let Some(profile_info) = host_ctx.profiles.get(&body.engine) else {
        return api_error(
            StatusCode::CONFLICT,
            "profile_not_published",
            format!(
                "Engine profile {} is not published on host {}; install and register it separately before deploying",
                body.engine, host_ctx.host_id
            ),
        );
    };

    let cache_sel = resolve_cache_selection(
        &retained,
        variant,
        locked_variant,
        &host_ctx,
        Some(profile_info.engine.as_str()),
        body.cache.as_deref(),
        body.no_cache,
    );
    if !cache_sel.ready {
        let (status, code) = if matches!(
            cache_sel.match_json["status"].as_str(),
            Some("incompatible_deployment" | "incompatible_engine")
        ) {
            (StatusCode::BAD_REQUEST, "invalid_bundle_deployment")
        } else {
            (StatusCode::CONFLICT, "profile_not_published")
        };
        return api_error(
            status,
            code,
            cache_sel.missing_reason.unwrap_or_else(|| {
                format!(
                    "Required cache profile is not published on host {}; install and register it or pass --no-cache",
                    host_ctx.host_id
                )
            }),
        );
    }

    let dep_sha = locked_variant.deployment_sha256.as_deref().unwrap_or("");
    let expected_digest = bundle_deploy_confirmation_digest_v2(
        &id,
        &retained.verified.lock.bundle_digest,
        &variant.id,
        &host_ctx.host_id,
        &body.engine,
        profile_info.revision,
        profile_info.fingerprint_digest(),
        body.deployment_name.as_deref(),
        body.activate,
        dep_sha,
        &host_ctx.policy_revision,
        &retained.verified.manifest.license.bundle,
        &retained.verified.manifest.license.model,
        cache_sel.bound_cache.map(|c| c.name.as_str()),
        cache_sel.bound_cache.and_then(|c| c.revision_i64()),
        cache_sel
            .bound_cache
            .map(|c| c.reg.build_fingerprint.as_str()),
        body.no_cache,
    );
    if normalized_confirm.as_ref() != expected_digest {
        let fresh_plan = build_bundle_plan(
            &state,
            &retained,
            variant,
            locked_variant,
            &host_ctx,
            Some(&body.engine),
            body.cache.as_deref(),
            body.no_cache,
            body.deployment_name.as_deref(),
            body.activate,
        )
        .await;
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "api_version": "1",
                "error": {
                    "code": "confirmation_stale",
                    "message": "Confirmation digest does not match the current snapshot, host policy, cache registration, or deploy inputs; review the fresh plan and re-confirm",
                    "retryable": false,
                },
                "expected_digest": expected_digest,
                "plan": fresh_plan,
            })),
        )
            .into_response();
    }

    let Some(dep_path) = locked_variant.deployment_path.as_deref() else {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "bundle_snapshot_corrupt",
            "Missing managed deployment path in verified lock",
        );
    };
    let Some(dep_bytes) = retained.payload_files.get(dep_path) else {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "bundle_snapshot_corrupt",
            "Missing managed deployment bytes in verified snapshot",
        );
    };
    let Ok(dep_text) = std::str::from_utf8(dep_bytes) else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_bundle_deployment",
            "Deployment YAML is not valid UTF-8",
        );
    };
    let bound_doc = match bind_deployment_for_deploy_with_cache(
        dep_text,
        &host_ctx.host_id,
        &body.engine,
        profile_info.revision,
        body.deployment_name.as_deref(),
        cache_sel.binding,
    ) {
        Ok(doc) => doc,
        Err(err) => return bundle_err_response(err),
    };
    let config_json = match serde_json::to_string(&bound_doc) {
        Ok(s) => s,
        Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string()),
    };

    // Delegate to the exact shared managed-configuration acceptance path.
    let idem_key = body
        .idempotency_key
        .unwrap_or_else(|| format!("bundle-deploy-{}", ulid::Ulid::new()));
    let config_source = state.actions.configuration().clone();
    let command = ConfigurationCommand::Create { config_json };
    let observations = match config_source.observe(&idem_key, &command).await {
        Ok(obs) => obs,
        Err(failure) => return failure.response(),
    };
    let receipt = match tokio::task::spawn_blocking(move || {
        config_source.accept_observed(&idem_key, command, observations)
    })
    .await
    {
        Ok(Ok(r)) => r,
        Ok(Err(failure)) => return failure.response(),
        Err(_) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "Deployment creation task failed",
            )
        }
    };

    // Only activate when explicitly requested with `activate: true`.
    let activation = if body.activate {
        let actions = state.actions.clone();
        let dep_id = receipt.deployment_id.clone();
        let rev = receipt.revision;
        let deadline_ms = now_ms().saturating_add(600_000);
        let act_key = format!("bundle-activate-{}", ulid::Ulid::new());
        match tokio::task::spawn_blocking(move || {
            actions.accept_action(
                &dep_id,
                &act_key,
                ActionCommand {
                    expected_revision: rev,
                    action: Action::Start,
                    deadline_ms,
                    evict: false,
                },
            )
        })
        .await
        {
            Ok(Ok(act_receipt)) => Some(json!({
                "accepted": true,
                "operation_id": act_receipt.operation_id,
                "deadline_ms": deadline_ms,
                "joined": act_receipt.joined,
            })),
            Ok(Err(_failure)) => {
                return (
                    StatusCode::CONFLICT,
                    Json(json!({
                        "api_version": "1",
                        "deployment_id": receipt.deployment_id,
                        "revision": receipt.revision,
                        "activated": false,
                        "error": {
                            "code": "activation_refused",
                            "message": "Deployment was created stopped, but activation was refused; inspect deployment status and host capacity before starting it",
                            "retryable": false,
                        }
                    })),
                )
                    .into_response();
            }
            Err(_) => None,
        }
    } else {
        None
    };

    (
        StatusCode::CREATED,
        Json(json!({
            "api_version": "1",
            "bundle_id": id,
            "bundle_digest": retained.verified.lock.bundle_digest,
            "variant": variant.id,
            "host": host_ctx.host_id,
            "engine": body.engine,
            "cache": cache_sel.bound_cache.map(|c| c.name.as_str()),
            "no_cache": body.no_cache,
            "deployment_id": receipt.deployment_id,
            "revision": receipt.revision,
            "activated": body.activate && activation.is_some(),
            "activation": activation,
        })),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// Helpers: snapshot read, host profile resolution, engine match & fit verdict
// ---------------------------------------------------------------------------

#[allow(clippy::result_large_err)]
async fn load_verified_imported_bundle(
    owner: &SharedCoordinatorState,
    id: &str,
) -> Result<(ImportedBundleRecord, RetainedSnapshot), Response> {
    let owner = owner.clone();
    let bid = id.to_owned();
    let res = tokio::task::spawn_blocking(move || {
        let (record, state_dir) = {
            let guard = owner
                .lock()
                .map_err(|_| BundleError::new("internal", "coordinator lock poisoned"))?;
            let state_dir = guard.state_dir().to_path_buf();
            let rec = guard
                .store()
                .get_imported_bundle(&bid)
                .map_err(|e| BundleError::new("internal", e.to_string()))?
                .ok_or_else(|| {
                    BundleError::new(
                        "bundle_not_found",
                        format!("Imported bundle {bid} not found"),
                    )
                })?;
            (rec, state_dir)
        };
        let stored_lock: BundleLock = serde_json::from_str(&record.lock_json).map_err(|_| {
            BundleError::new(
                "bundle_snapshot_corrupt",
                "stored bundle lock metadata is unreadable",
            )
        })?;
        let retained = verify_and_read_snapshot(
            &state_dir,
            &record.snapshot_dir,
            &record.bundle_digest,
            &stored_lock.source,
        )?;
        if retained.verified.lock != stored_lock {
            return Err(BundleError::new(
                "bundle_snapshot_corrupt",
                "retained bundle snapshot lock does not match recorded immutable lock",
            ));
        }
        Ok::<_, BundleError>((record, retained))
    })
    .await;

    match res {
        Ok(Ok(pair)) => Ok(pair),
        Ok(Err(err)) => Err(bundle_err_response(err)),
        Err(_) => Err(api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "Snapshot verification task failed",
        )),
    }
}

#[allow(clippy::result_large_err)]
fn select_variant<'a>(
    manifest: &'a BundleManifest,
    requested: Option<&str>,
) -> Result<&'a keystone_config::bundle::BundleVariant, Response> {
    match requested {
        Some(vid) => manifest.variant(vid).ok_or_else(|| {
            api_error(
                StatusCode::NOT_FOUND,
                "variant_not_found",
                format!("Variant {vid} not found in bundle {}", manifest.id),
            )
        }),
        None if manifest.variants.len() == 1 => Ok(&manifest.variants[0]),
        None => {
            let ids: Vec<&str> = manifest.variants.iter().map(|v| v.id.as_str()).collect();
            Err(api_error(
                StatusCode::BAD_REQUEST,
                "variant_required",
                format!(
                    "Bundle {} has multiple variants ({}); specify --variant explicitly",
                    manifest.id,
                    ids.join(", ")
                ),
            ))
        }
    }
}

struct HostProfileInfo {
    name: String,
    engine: String,
    revision: Option<i64>,
    install_receipt_spec_digest: Option<String>,
    install_receipt_operation_id: Option<String>,
    fingerprint: Option<Value>,
    approved_options: BTreeSet<String>,
    approved_paths: BTreeSet<String>,
    approved_env: BTreeSet<String>,
    allow_remote_code: bool,
}

struct HostCacheProfileInfo {
    name: String,
    reg: CacheProfileRegistration,
}

impl HostCacheProfileInfo {
    fn revision_i64(&self) -> Option<i64> {
        i64::try_from(self.reg.revision).ok()
    }

    /// ADR 0060 §1: receipt matching requires `install_receipt.spec_digest`
    /// equality, `state == measured`, and a non-empty `build_fingerprint`.
    fn matches_spec_digest(&self, spec_digest: &str) -> bool {
        self.reg.matches_spec_digest(spec_digest) && !self.reg.build_fingerprint.is_empty()
    }
}

fn parse_host_caches(doc: &Value) -> BTreeMap<String, HostCacheProfileInfo> {
    let mut caches = BTreeMap::new();
    if let Some(map) = doc.get("cache_profiles").and_then(Value::as_object) {
        for (name, val) in map {
            if let Ok(reg) = serde_json::from_value::<CacheProfileRegistration>(val.clone()) {
                if reg.validate(name).is_ok() {
                    caches.insert(
                        name.clone(),
                        HostCacheProfileInfo {
                            name: name.clone(),
                            reg,
                        },
                    );
                }
            }
        }
    }
    caches
}

fn parse_effective_engine_name(name: &str) -> Option<EffectiveEngine> {
    serde_json::from_value(Value::String(name.to_owned())).ok()
}

fn check_cache_profile_usable<'a>(
    c: &'a HostCacheProfileInfo,
    selected_engine: Option<&str>,
    host_id: &str,
) -> Result<(), ResolvedCacheSelection<'a>> {
    if c.reg.state != CacheDriftState::Measured || c.reg.build_fingerprint.is_empty() {
        let state_str = match c.reg.state {
            CacheDriftState::Drifted => "drifted",
            CacheDriftState::Unmeasured | CacheDriftState::Measured => "unmeasured",
        };
        return Err(ResolvedCacheSelection {
            match_json: json!({
                "status": state_str,
                "provenance": "none",
                "profile": c.name,
                "kind": c.reg.kind,
                "version": c.reg.version,
                "revision": c.reg.revision,
                "state": c.reg.state,
                "build_fingerprint": c.reg.build_fingerprint,
                "warning": format!(
                    "Cache profile {} on host {host_id} is {state_str} and cannot be bound; re-measure or reinstall it, or pass --no-cache.",
                    c.name
                ),
            }),
            bound_cache: None,
            binding: CacheBinding::Unchanged,
            ready: false,
            missing_reason: Some(format!(
                "Cache profile {} on host {host_id} is {state_str}; re-register or reinstall it, or pass --no-cache",
                c.name
            )),
        });
    }
    if let Some(eng_name) = selected_engine {
        if let Some(eng) = parse_effective_engine_name(eng_name) {
            if !c.reg.supported_engines.contains(&eng) {
                return Err(ResolvedCacheSelection {
                    match_json: json!({
                        "status": "incompatible_engine",
                        "provenance": "none",
                        "profile": c.name,
                        "kind": c.reg.kind,
                        "version": c.reg.version,
                        "revision": c.reg.revision,
                        "state": c.reg.state,
                        "supported_engines": c.reg.supported_engines,
                        "selected_engine": eng_name,
                        "warning": format!(
                            "Cache profile {} does not support engine {eng_name}.",
                            c.name
                        ),
                    }),
                    bound_cache: None,
                    binding: CacheBinding::Unchanged,
                    ready: false,
                    missing_reason: Some(format!(
                        "Cache profile {} on host {host_id} does not support engine {eng_name}",
                        c.name
                    )),
                });
            }
        }
    }
    Ok(())
}

struct HostContext {
    host_id: String,
    policy_revision: String,
    profiles: BTreeMap<String, HostProfileInfo>,
    caches: BTreeMap<String, HostCacheProfileInfo>,
}

#[allow(clippy::result_large_err)]
async fn resolve_host_context(
    state: &BundleState,
    requested_host: &str,
) -> Result<HostContext, Response> {
    match &state.role {
        RoleTarget::Standalone {
            host_id,
            document,
            installations,
        } => {
            if requested_host != "standalone" && requested_host != host_id {
                return Err(api_error(
                    StatusCode::NOT_FOUND,
                    "host_not_found",
                    format!("Host {requested_host} not found (standalone host is {host_id})"),
                ));
            }
            // Capture document & fingerprints BEFORE touching any store lock.
            let doc = document();
            let views = installations.views();
            let doc_bytes = serde_json::to_vec(&doc).unwrap_or_default();
            let policy_revision = sha256_hex(&doc_bytes);
            let mut profiles = BTreeMap::new();
            if let Some(map) = doc.get("runtime_profiles").and_then(Value::as_object) {
                for (name, prof) in map {
                    let fp = views
                        .iter()
                        .find(|v| v["profile"] == name.as_str())
                        .map(|view| {
                            json!({
                                "version": view["version"],
                                "digest": view["digest"],
                                "state": view["state"],
                            })
                        });
                    profiles.insert(name.clone(), parse_host_profile(name, prof, fp));
                }
            }
            let caches = parse_host_caches(&doc);
            Ok(HostContext {
                host_id: host_id.clone(),
                policy_revision,
                profiles,
                caches,
            })
        }
        RoleTarget::Server { sessions } => {
            // Snapshot session BEFORE taking owner lock (never nest locks!).
            let session = sessions.inspect(requested_host);
            let owner = state.owner.clone();
            let host_key = requested_host.to_owned();
            let pub_res = tokio::task::spawn_blocking(move || {
                let guard = owner.lock().map_err(|_| StoreError::Conflict)?;
                guard.store().host_publication(&host_key)
            })
            .await;
            let pub_doc = match pub_res {
                Ok(Ok(Some(p))) => p,
                Ok(Ok(None)) => {
                    return Err(api_error(
                        StatusCode::NOT_FOUND,
                        "host_not_found",
                        format!("Host {requested_host} has no published configuration"),
                    ))
                }
                _ => {
                    return Err(api_error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "snapshot_unavailable",
                        "Could not read host publication",
                    ))
                }
            };
            let doc: Value = serde_json::from_str(&pub_doc.config_json).unwrap_or(Value::Null);
            let mut profiles = BTreeMap::new();
            if let Some(map) = doc.get("runtime_profiles").and_then(Value::as_object) {
                for (name, prof) in map {
                    let fp = session.as_ref().and_then(|s| {
                        s.profiles.iter().find(|p| &p.name == name).map(|p| {
                            json!({
                                "version": p.installation.version,
                                "digest": p.installation.digest,
                                "state": p.installation.state,
                            })
                        })
                    });
                    profiles.insert(name.clone(), parse_host_profile(name, prof, fp));
                }
            }
            let caches = parse_host_caches(&doc);
            Ok(HostContext {
                host_id: pub_doc.host_id,
                policy_revision: pub_doc.fingerprint,
                profiles,
                caches,
            })
        }
    }
}

impl HostProfileInfo {
    fn fingerprint_digest(&self) -> Option<&str> {
        self.fingerprint
            .as_ref()
            .and_then(|fp| fp.get("digest"))
            .and_then(Value::as_str)
            .filter(|d| !d.is_empty())
    }

    /// True ONLY when the measured identity holds (`state == "measured"` with
    /// a non-empty digest); drifted or unmeasured profiles never qualify for
    /// `receipt_matched` (ADR 0045 §4).
    fn has_measured_identity(&self) -> bool {
        self.fingerprint.as_ref().is_some_and(|fp| {
            fp.get("state").and_then(Value::as_str) == Some("measured")
                && fp
                    .get("digest")
                    .and_then(Value::as_str)
                    .is_some_and(|d| !d.is_empty())
        })
    }
}

fn parse_host_profile(name: &str, prof: &Value, fingerprint: Option<Value>) -> HostProfileInfo {
    let engine = prof["engine"].as_str().unwrap_or("unknown").to_owned();
    let revision = prof.get("revision").and_then(Value::as_i64);
    let receipt = prof.get("install_receipt");
    let spec_digest = receipt
        .and_then(|r| r.get("spec_digest"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let op_id = receipt
        .and_then(|r| r.get("operation_id"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    // Host schema stores approvals under `security.{approved_options,approved_paths,approved_env,trust_remote_code}`.
    let security = prof.get("security");
    let read_set = |key: &str| -> BTreeSet<String> {
        security
            .and_then(|s| s.get(key))
            .or_else(|| prof.get(key))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(ToOwned::to_owned)
            .collect()
    };
    let allow_remote_code = security
        .and_then(|s| s.get("trust_remote_code"))
        .or_else(|| prof.get("trust_remote_code"))
        .or_else(|| prof.get("allow_remote_code"))
        .or_else(|| prof.get("remote_code"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    HostProfileInfo {
        name: name.to_owned(),
        engine,
        revision,
        install_receipt_spec_digest: spec_digest,
        install_receipt_operation_id: op_id,
        fingerprint,
        approved_options: read_set("approved_options"),
        approved_paths: read_set("approved_paths"),
        approved_env: read_set("approved_env"),
        allow_remote_code,
    }
}

struct ResolvedCacheSelection<'a> {
    match_json: Value,
    /// Cache profile actually bound into the deployment and hashed into v2
    /// confirmation digests (may be `None` when the variant does not enable
    /// caching or when `--no-cache` is set).
    bound_cache: Option<&'a HostCacheProfileInfo>,
    binding: CacheBinding<'a>,
    ready: bool,
    missing_reason: Option<String>,
}

fn resolve_cache_selection<'a>(
    retained: &RetainedSnapshot,
    variant: &keystone_config::bundle::BundleVariant,
    locked_variant: &LockedVariant,
    host_ctx: &'a HostContext,
    selected_engine: Option<&str>,
    requested_cache: Option<&str>,
    no_cache: bool,
) -> ResolvedCacheSelection<'a> {
    if variant.management == VariantManagement::OutsideKeystone {
        return ResolvedCacheSelection {
            match_json: json!({
                "status": "not_applicable",
                "provenance": "none",
            }),
            bound_cache: None,
            binding: CacheBinding::Unchanged,
            ready: true,
            missing_reason: None,
        };
    }

    let locked_cache_spec = retained.verified.lock.cache_spec.as_ref();
    let dep_text = locked_variant
        .deployment_path
        .as_deref()
        .and_then(|p| retained.payload_files.get(p))
        .and_then(|b| std::str::from_utf8(b).ok());
    let deployment_cache_req = dep_text
        .and_then(|t| deployment_requests_cache(t).ok())
        .flatten();
    let has_legacy_shardiokv = dep_text
        .and_then(|t| deployment_has_legacy_shardiokv(t).ok())
        .unwrap_or(false);

    if no_cache {
        return ResolvedCacheSelection {
            match_json: json!({
                "status": "disabled",
                "provenance": "none",
                "no_cache": true,
            }),
            bound_cache: None,
            binding: CacheBinding::Disable,
            ready: true,
            missing_reason: None,
        };
    }

    if let Some(req_name) = requested_cache {
        if has_legacy_shardiokv {
            return ResolvedCacheSelection {
                match_json: json!({
                    "status": "incompatible_deployment",
                    "provenance": "none",
                    "requested_profile": req_name,
                    "warning": "Cannot bind a registered cache profile to a deployment that declares legacy `shardiokv:`; migrate it to `cache:` or pass `--no-cache`.",
                }),
                bound_cache: None,
                binding: CacheBinding::Unchanged,
                ready: false,
                missing_reason: Some(
                    "Cannot bind a registered cache profile to a deployment that declares legacy `shardiokv:`; migrate it to `cache:` or pass `--no-cache`".to_owned(),
                ),
            };
        }
        return if let Some(c) = host_ctx.caches.get(req_name) {
            if let Err(unusable) = check_cache_profile_usable(c, selected_engine, &host_ctx.host_id)
            {
                return unusable;
            }
            if let Some(spec) = locked_cache_spec.filter(|s| c.matches_spec_digest(&s.spec_digest))
            {
                ResolvedCacheSelection {
                    match_json: json!({
                        "status": "receipt_matched",
                        "provenance": "verified_receipt",
                        "profile": c.name,
                        "kind": c.reg.kind,
                        "version": c.reg.version,
                        "revision": c.reg.revision,
                        "state": c.reg.state,
                        "build_fingerprint": c.reg.build_fingerprint,
                        "spec_digest": spec.spec_digest,
                    }),
                    bound_cache: Some(c),
                    binding: CacheBinding::Bind {
                        profile: c.name.as_str(),
                        revision: c.revision_i64(),
                    },
                    ready: true,
                    missing_reason: None,
                }
            } else {
                ResolvedCacheSelection {
                    match_json: json!({
                        "status": "manual_binding",
                        "provenance": "unknown",
                        "profile": c.name,
                        "kind": c.reg.kind,
                        "version": c.reg.version,
                        "revision": c.reg.revision,
                        "state": c.reg.state,
                        "build_fingerprint": c.reg.build_fingerprint,
                        "warning": "Selected cache profile has no matching bundle install receipt; provenance is unknown.",
                    }),
                    bound_cache: Some(c),
                    binding: CacheBinding::Bind {
                        profile: c.name.as_str(),
                        revision: c.revision_i64(),
                    },
                    ready: true,
                    missing_reason: None,
                }
            }
        } else {
            ResolvedCacheSelection {
                match_json: json!({
                    "status": "missing",
                    "provenance": "none",
                    "requested_profile": req_name,
                    "required_spec_digest": locked_cache_spec.map(|s| s.spec_digest.as_str()),
                }),
                bound_cache: None,
                binding: CacheBinding::Unchanged,
                ready: false,
                missing_reason: Some(format!(
                    "Cache profile {req_name} is not published on host {}; install and register it or pass --no-cache",
                    host_ctx.host_id
                )),
            }
        };
    }

    if let Some(spec) = locked_cache_spec {
        if let Some(c) = host_ctx
            .caches
            .values()
            .find(|c| c.matches_spec_digest(&spec.spec_digest))
        {
            if deployment_cache_req.is_some() {
                if let Err(unusable) =
                    check_cache_profile_usable(c, selected_engine, &host_ctx.host_id)
                {
                    return unusable;
                }
                return ResolvedCacheSelection {
                    match_json: json!({
                        "status": "receipt_matched",
                        "provenance": "verified_receipt",
                        "profile": c.name,
                        "kind": c.reg.kind,
                        "version": c.reg.version,
                        "revision": c.reg.revision,
                        "state": c.reg.state,
                        "build_fingerprint": c.reg.build_fingerprint,
                        "spec_digest": spec.spec_digest,
                    }),
                    bound_cache: Some(c),
                    binding: CacheBinding::Bind {
                        profile: c.name.as_str(),
                        revision: c.revision_i64(),
                    },
                    ready: true,
                    missing_reason: None,
                };
            }
            let note = if has_legacy_shardiokv {
                "Variant deployment declares legacy `shardiokv:`; migrate it to `cache:` to bind a registered cache profile, or pass `--no-cache`."
            } else {
                "Variant deployment does not enable cache.mode: on; pass --cache NAME to bind this cache profile."
            };
            return ResolvedCacheSelection {
                match_json: json!({
                    "status": "receipt_matched",
                    "provenance": "verified_receipt",
                    "profile": c.name,
                    "kind": c.reg.kind,
                    "version": c.reg.version,
                    "revision": c.reg.revision,
                    "state": c.reg.state,
                    "build_fingerprint": c.reg.build_fingerprint,
                    "spec_digest": spec.spec_digest,
                    "bound": false,
                    "note": note,
                }),
                bound_cache: None,
                binding: CacheBinding::Unchanged,
                ready: true,
                missing_reason: None,
            };
        }
        let needs_cache = deployment_cache_req.is_some();
        return ResolvedCacheSelection {
            match_json: json!({
                "status": "missing",
                "provenance": "none",
                "required_kind": spec.kind,
                "required_version": spec.version,
                "required_spec_digest": spec.spec_digest,
                "note": "No registered cache on this host matches this bundle's cache spec receipt. Install the bundle cache spec, pass --cache NAME, or pass --no-cache.",
            }),
            bound_cache: None,
            binding: CacheBinding::Unchanged,
            ready: !needs_cache,
            missing_reason: needs_cache.then(|| {
                format!(
                    "No registered cache on host {} matches bundle cache spec ({} {}); install the bundle cache spec, pass --cache NAME, or pass --no-cache",
                    host_ctx.host_id,
                    spec.kind.as_str(),
                    spec.version
                )
            }),
        };
    }

    if let Some(existing_profile) = deployment_cache_req {
        return match existing_profile {
            Some(prof_name) => {
                if let Some(c) = host_ctx.caches.get(&prof_name) {
                    if let Err(unusable) =
                        check_cache_profile_usable(c, selected_engine, &host_ctx.host_id)
                    {
                        return unusable;
                    }
                    ResolvedCacheSelection {
                        match_json: json!({
                            "status": "manual_binding",
                            "provenance": "unknown",
                            "profile": c.name,
                            "kind": c.reg.kind,
                            "version": c.reg.version,
                            "revision": c.reg.revision,
                            "state": c.reg.state,
                            "build_fingerprint": c.reg.build_fingerprint,
                        }),
                        bound_cache: Some(c),
                        binding: CacheBinding::Bind {
                            profile: c.name.as_str(),
                            revision: c.revision_i64(),
                        },
                        ready: true,
                        missing_reason: None,
                    }
                } else {
                    ResolvedCacheSelection {
                        match_json: json!({
                            "status": "missing",
                            "provenance": "none",
                            "requested_profile": prof_name,
                        }),
                        bound_cache: None,
                        binding: CacheBinding::Unchanged,
                        ready: false,
                        missing_reason: Some(format!(
                            "Deployment references cache profile {prof_name}, which is not published on host {}; register it, pass --cache NAME, or pass --no-cache",
                            host_ctx.host_id
                        )),
                    }
                }
            }
            None => ResolvedCacheSelection {
                match_json: json!({
                    "status": "missing",
                    "provenance": "none",
                    "note": "Variant deployment enables cache.mode: on without a cache profile; pass --cache NAME or --no-cache.",
                }),
                bound_cache: None,
                binding: CacheBinding::Unchanged,
                ready: false,
                missing_reason: Some(
                    "Variant deployment enables cache.mode: on without a cache profile; pass --cache NAME or --no-cache".to_owned(),
                ),
            },
        };
    }

    ResolvedCacheSelection {
        match_json: json!({
            "status": "not_applicable",
            "provenance": "none",
        }),
        bound_cache: None,
        binding: CacheBinding::Unchanged,
        ready: true,
        missing_reason: None,
    }
}

#[allow(clippy::too_many_arguments)]
async fn build_bundle_plan(
    state: &BundleState,
    retained: &RetainedSnapshot,
    variant: &keystone_config::bundle::BundleVariant,
    locked_variant: &LockedVariant,
    host_ctx: &HostContext,
    requested_engine: Option<&str>,
    requested_cache: Option<&str>,
    no_cache: bool,
    deployment_name: Option<&str>,
    activate: bool,
) -> Value {
    let manifest = &retained.verified.manifest;
    let lock = &retained.verified.lock;
    let locked_engine_spec = locked_variant
        .engine_spec_path
        .as_deref()
        .and_then(|p| lock.engine_specs.get(p));

    // ADR 0045 §4: match existing installations ONLY by matching engine-spec
    // receipt + verified non-drifted measured output identity, or explicit
    // manual binding marked provenance unknown. Never match solely by name/version!
    let (engine_match_json, selected_profile) = if let Some(spec) = locked_engine_spec {
        let receipt_match = host_ctx.profiles.values().find(|p| {
            p.install_receipt_spec_digest.as_deref() == Some(spec.spec_digest.as_str())
                && p.has_measured_identity()
                && requested_engine.is_none_or(|req| req == p.name)
        });
        if let Some(matched) = receipt_match {
            (
                json!({
                    "status": "receipt_matched",
                    "provenance": "verified_receipt",
                    "profile": matched.name,
                    "engine": matched.engine,
                    "operation_id": matched.install_receipt_operation_id,
                    "spec_digest": spec.spec_digest,
                    "fingerprint": matched.fingerprint,
                }),
                Some(matched),
            )
        } else if let Some(req_name) = requested_engine {
            if let Some(manual) = host_ctx.profiles.get(req_name) {
                (
                    json!({
                        "status": "manual_binding",
                        "provenance": "unknown",
                        "profile": manual.name,
                        "engine": manual.engine,
                        "fingerprint": manual.fingerprint,
                        "warning": "Selected profile has no matching bundle install receipt; provenance is unknown.",
                    }),
                    Some(manual),
                )
            } else {
                (
                    json!({
                        "status": "missing",
                        "provenance": "none",
                        "requested_profile": req_name,
                        "required_spec_digest": spec.spec_digest,
                    }),
                    None,
                )
            }
        } else {
            (
                json!({
                    "status": "missing",
                    "provenance": "none",
                    "required_engine": spec.engine,
                    "required_spec_digest": spec.spec_digest,
                    "note": "No registered engine on this host matches this bundle's engine spec receipt. Install and register it, or pass --engine NAME for an explicit manual binding (provenance unknown).",
                }),
                None,
            )
        }
    } else {
        (
            json!({
                "status": "not_applicable",
                "provenance": "none",
            }),
            None,
        )
    };

    // Approvals comparison against selected profile (if present).
    let missing_approvals = if let Some(prof) = selected_profile {
        let missing_options: Vec<&String> = locked_variant
            .derived_approvals
            .options
            .iter()
            .filter(|o| !prof.approved_options.contains(o.as_str()))
            .collect();
        let missing_paths: Vec<&String> = locked_variant
            .derived_approvals
            .paths
            .iter()
            .filter(|p| !path_approved(&prof.approved_paths, p))
            .collect();
        let missing_env: Vec<&String> = locked_variant
            .derived_approvals
            .env
            .iter()
            .filter(|e| !env_approved(&prof.approved_env, e))
            .collect();
        let missing_remote =
            locked_variant.derived_approvals.remote_code && !prof.allow_remote_code;
        json!({
            "options": missing_options,
            "paths": missing_paths,
            "env": missing_env,
            "remote_code": missing_remote,
        })
    } else {
        json!({
            "options": locked_variant.derived_approvals.options,
            "paths": locked_variant.derived_approvals.paths,
            "env": locked_variant.derived_approvals.env,
            "remote_code": locked_variant.derived_approvals.remote_code,
        })
    };

    let cache_sel = resolve_cache_selection(
        retained,
        variant,
        locked_variant,
        host_ctx,
        selected_profile.map(|p| p.engine.as_str()),
        requested_cache,
        no_cache,
    );

    // Fit verdict reusing ADR 0040 §9 (`fits`, `needs_room`, `does_not_fit`, `unknown`).
    let fit = evaluate_bundle_fit(
        state,
        retained,
        variant,
        locked_variant,
        host_ctx,
        selected_profile,
        &cache_sel,
        deployment_name,
    )
    .await;

    let plan_digest = bundle_plan_digest_v2(
        &manifest.id,
        &lock.bundle_digest,
        &variant.id,
        &host_ctx.host_id,
        selected_profile.map(|p| p.name.as_str()),
        &host_ctx.policy_revision,
        cache_sel.bound_cache.map(|c| c.name.as_str()),
        cache_sel.bound_cache.and_then(|c| c.revision_i64()),
        cache_sel
            .bound_cache
            .map(|c| c.reg.build_fingerprint.as_str()),
        no_cache,
    );
    let deploy_digest = if variant.management == VariantManagement::Managed && cache_sel.ready {
        selected_profile.map(|p| {
            bundle_deploy_confirmation_digest_v2(
                &manifest.id,
                &lock.bundle_digest,
                &variant.id,
                &host_ctx.host_id,
                &p.name,
                p.revision,
                p.fingerprint_digest(),
                deployment_name,
                activate,
                locked_variant.deployment_sha256.as_deref().unwrap_or(""),
                &host_ctx.policy_revision,
                &manifest.license.bundle,
                &manifest.license.model,
                cache_sel.bound_cache.map(|c| c.name.as_str()),
                cache_sel.bound_cache.and_then(|c| c.revision_i64()),
                cache_sel
                    .bound_cache
                    .map(|c| c.reg.build_fingerprint.as_str()),
                no_cache,
            )
        })
    } else {
        None
    };

    let source_summary = lock.source.summary();
    let install_handoff = locked_engine_spec.map(|spec| {
        let disclosure = bundle_standard_install_disclosure(&manifest.id, &source_summary);
        let confirm_phrase = bundle_install_confirm_phrase(&spec.engine, &manifest.id);
        json!({
            "engine": spec.engine,
            "mode": spec.mode,
            "spec_path": spec.path,
            "spec_digest": spec.spec_digest,
            "unsigned": true,
            "source_summary": source_summary,
            "disclosure": disclosure,
            "confirm_phrase": confirm_phrase,
            "command": format!(
                "keystone engine install --bundle {} --variant {} --host {}",
                manifest.id, variant.id, host_ctx.host_id
            ),
        })
    });
    let is_standalone = matches!(state.role, RoleTarget::Standalone { .. });
    let cache_install_cmd = if is_standalone {
        format!("keystone cache install --bundle {}", manifest.id)
    } else {
        format!(
            "Fetch cache.yaml from GET /management/v1/bundles/{}/cache-inputs and run `keystone cache install <cache.yaml>` on host {}",
            manifest.id, host_ctx.host_id
        )
    };
    let cache_install_handoff = lock.cache_spec.as_ref().map(|spec| {
        let disclosure = bundle_cache_install_disclosure(&manifest.id, &source_summary);
        json!({
            "kind": spec.kind,
            "version": spec.version,
            "arch": spec.arch,
            "attachment_mode": spec.attachment_mode,
            "supports_memory_only_zdr": spec.supports_memory_only_zdr,
            "spec_path": spec.path,
            "spec_digest": spec.spec_digest,
            "unsigned": true,
            "source_summary": source_summary,
            "disclosure": disclosure,
            "command": cache_install_cmd,
        })
    });

    let next_steps = if variant.management == VariantManagement::OutsideKeystone {
        json!({
            "deployable": false,
            "outside_reason": variant.reason,
            "readme": variant.readme,
            "steps": [],
        })
    } else {
        let cache_flag = if no_cache {
            " --no-cache".to_owned()
        } else if let Some(c) = cache_sel.bound_cache {
            format!(" --cache {}", c.name)
        } else {
            String::new()
        };
        let deploy_cmd = match (&selected_profile, &deploy_digest) {
            (Some(p), Some(digest)) => format!(
                "keystone bundle deploy {} --variant {} --host {} --engine {}{} --confirm {}",
                manifest.id, variant.id, host_ctx.host_id, p.name, cache_flag, digest
            ),
            _ => format!(
                "keystone bundle deploy {} --variant {} --host {} --engine <NAME>{} --confirm <DIGEST>",
                manifest.id, variant.id, host_ctx.host_id, cache_flag
            ),
        };
        let mut steps = vec![
            json!({
                "step": "install",
                "command": format!(
                    "keystone engine install --bundle {} --variant {} --host {}",
                    manifest.id, variant.id, host_ctx.host_id
                ),
            }),
            json!({
                "step": "register_and_approve",
                "command": "keystone engine add <INSTALLED_PATH> --name <NAME> [--approve-option ...] [--approve-env ...] [--allow-remote-code]",
            }),
        ];
        if lock.cache_spec.is_some()
            && !no_cache
            && cache_sel.match_json["status"].as_str() == Some("missing")
        {
            steps.push(json!({
                "step": "cache_install",
                "command": cache_install_cmd,
            }));
        }
        steps.push(json!({
            "step": "deploy",
            "command": deploy_cmd,
        }));
        json!({
            "deployable": true,
            "separate_confirmations_required": true,
            "steps": steps,
        })
    };

    json!({
        "plan_digest": plan_digest,
        "deploy_digest": deploy_digest,
        "bundle_id": manifest.id,
        "bundle_digest": lock.bundle_digest,
        "publisher_claim": lock.publisher_claim,
        "unsigned": true,
        "source": lock.source,
        "host": host_ctx.host_id,
        "policy_revision": host_ctx.policy_revision,
        "variant": {
            "id": variant.id,
            "management": variant.management,
            "hardware": variant.hardware,
            "hardware_note": "Hardware match is eligibility to check, not qualification.",
            "outside_reason": variant.reason,
            "readme": variant.readme,
            "normalized_model_source": locked_variant.normalized_model_source,
            "normalized_draft_source": locked_variant.normalized_draft_source,
        },
        "engine_match": engine_match_json,
        "cache_match": cache_sel.match_json,
        "install_handoff": install_handoff,
        "cache_install_handoff": cache_install_handoff,
        "approvals": {
            "requested": manifest.approvals_requested,
            "derived": locked_variant.derived_approvals,
            "declaration_mismatches": locked_variant.approval_mismatches,
            "missing_on_selected_profile": missing_approvals,
            "note": "Bundle approval requests are informational only; registration and host policy remain authoritative.",
        },
        "license": {
            "bundle": manifest.license.bundle,
            "model": manifest.license.model,
            "notices": manifest.license.notices,
            "note": "A licence declaration does not grant access to gated weights.",
        },
        "evidence": lock.evidence,
        "fit": fit,
        "next_steps": next_steps,
    })
}

#[allow(clippy::too_many_arguments)]
async fn evaluate_bundle_fit(
    state: &BundleState,
    retained: &RetainedSnapshot,
    variant: &keystone_config::bundle::BundleVariant,
    locked_variant: &LockedVariant,
    host_ctx: &HostContext,
    selected_profile: Option<&HostProfileInfo>,
    cache_sel: &ResolvedCacheSelection<'_>,
    deployment_name: Option<&str>,
) -> Value {
    if variant.management == VariantManagement::OutsideKeystone {
        return json!({
            "verdict": "unknown",
            "estimated": false,
            "reason": "outside_keystone",
        });
    }
    let Some(profile) = selected_profile else {
        return json!({
            "verdict": "unknown",
            "estimated": false,
            "reason": "engine_not_installed",
        });
    };
    if !cache_sel.ready {
        return json!({
            "verdict": "unknown",
            "estimated": false,
            "reason": "cache_not_installed",
        });
    }
    let Some(dep_path) = locked_variant.deployment_path.as_deref() else {
        return json!({"verdict": "unknown", "estimated": false, "reason": "missing_deployment"});
    };
    let Some(dep_bytes) = retained.payload_files.get(dep_path) else {
        return json!({"verdict": "unknown", "estimated": false, "reason": "missing_deployment"});
    };
    let Ok(dep_text) = std::str::from_utf8(dep_bytes) else {
        return json!({"verdict": "unknown", "estimated": false, "reason": "invalid_deployment"});
    };
    let Ok(bound) = bind_deployment_for_deploy_with_cache(
        dep_text,
        &host_ctx.host_id,
        &profile.name,
        profile.revision,
        deployment_name,
        cache_sel.binding,
    ) else {
        return json!({"verdict": "unknown", "estimated": false, "reason": "invalid_deployment"});
    };
    let Ok(config) =
        keystone_config::parse_strict_value(keystone_config::ConfigKind::Deployment, bound)
    else {
        return json!({"verdict": "unknown", "estimated": false, "reason": "deployment_needs_host_resolution"});
    };

    let commands = state.actions.commands();
    let (observations, residents) = commands
        .observe_for_check(host_ctx.host_id.clone())
        .await
        .unwrap_or_default();
    let now = now_ms();

    let owner = state.owner.clone();
    let cfg_source = state.actions.configuration().clone();
    let target_host = host_ctx.host_id.clone();
    let fit_result = tokio::task::spawn_blocking(move || {
        let guard = owner.lock().ok()?;
        let store = guard.store();
        let (targets, _refusals) = cfg_source.check_targets(store, &config.to_string()).ok()?;
        let measured = store.recorded_weights(&config, &target_host).ok().flatten();
        let checks = store
            .check_deployment_fit(&config, &targets, measured, &observations, &residents, now)
            .ok()?;
        let check = checks.into_iter().find(|c| c.host_id == target_host)?;
        Some((check.fit, measured.is_none()))
    })
    .await;

    match fit_result {
        Ok(Some((HostFit::Fits, estimated))) => json!({
            "verdict": "fits",
            "estimated": estimated,
            "reason": null,
            "limit": null,
        }),
        Ok(Some((HostFit::NeedsRoom(reason), estimated))) => json!({
            "verdict": "needs_room",
            "estimated": estimated,
            "reason": reason,
            "limit": null,
        }),
        Ok(Some((HostFit::DoesNotFit(limit), estimated))) => json!({
            "verdict": "does_not_fit",
            "estimated": estimated,
            "reason": null,
            "limit": limit,
        }),
        Ok(Some((HostFit::Unknown(reason), estimated))) => json!({
            "verdict": "unknown",
            "estimated": estimated,
            "reason": reason,
            "limit": null,
        }),
        Ok(Some((HostFit::Refused(reason), estimated))) => json!({
            "verdict": "unknown",
            "estimated": estimated,
            "reason": reason,
            "limit": null,
        }),
        _ => json!({
            "verdict": "unknown",
            "estimated": false,
            "reason": "fit_unavailable",
            "limit": null,
        }),
    }
}

/// Honor trailing-`*` globs in `approved_env` while never treating
/// Keystone-owned names as approved (matching `keystone_config::engine_env`).
fn env_approved(approved: &BTreeSet<String>, name: &str) -> bool {
    if keystone_config::engine_env::is_owned(name) {
        return false;
    }
    approved.iter().any(|pat| {
        if let Some(prefix) = pat.strip_suffix('*') {
            name.starts_with(prefix)
        } else {
            pat == name
        }
    })
}

/// Match `approved_paths` by exact string or clean directory prefix while
/// rejecting `..` components on either side (note: portable bundle paths are
/// relative whereas host `approved_paths` are absolute).
fn path_approved(approved: &BTreeSet<String>, candidate: &str) -> bool {
    let cand_path = std::path::Path::new(candidate);
    if cand_path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    approved.iter().any(|root| {
        let root_path = std::path::Path::new(root);
        !root_path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
            && (root == candidate || cand_path.starts_with(root_path))
    })
}

#[cfg(test)]
mod approval_matching_tests {
    use super::*;

    #[test]
    fn env_and_path_approval_matching_respects_owned_names_and_parent_dir() {
        let envs: BTreeSet<String> = ["VLLM_*", "K*", "P*", "EXACT_VAR"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert!(env_approved(&envs, "VLLM_LOGGING_LEVEL"));
        assert!(env_approved(&envs, "EXACT_VAR"));
        assert!(!env_approved(&envs, "OTHER_VAR"));
        // Keystone-owned names are never approved even under wide globs.
        assert!(!env_approved(&envs, "KEYSTONE_TOKEN"));
        assert!(!env_approved(&envs, "PATH"));

        let paths: BTreeSet<String> = ["/opt/models", "models", "/bad/../root"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert!(path_approved(&paths, "/opt/models/qwen"));
        assert!(path_approved(&paths, "models/sub"));
        assert!(!path_approved(&paths, "models/../../etc/passwd"));
        assert!(!path_approved(&paths, "/bad/../root/file"));
    }
}
