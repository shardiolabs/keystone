//! ADR 0048: read-only start-admission query routes.
//!
//! - `GET /management/v1/deployments/{id}/admission`
//! - `GET /management/v1/deployments/admission`
//!
//! Strictly no-effect: reads one coherent SQLite `Deferred` snapshot together
//! with already-cached physical observations, host eligibility and router
//! activity. Never triggers sampling, source pinning, hashing, reservations,
//! journal writes, host RPCs or engine launches.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::{
    extract::{Path, Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use keystone_controller::agent_sessions::AgentSessions;
use keystone_domain::resources::MemoryObservation;
use keystone_store::ordinary_lifecycle::admission_query::{
    AdmissionQueryError, AdmissionQueryInput, CachedHostObservation,
};
use tokio::sync::Semaphore;

use crate::{actions::OwnedActionSource, error, method_denied};

struct AdmissionState {
    actions: Arc<OwnedActionSource>,
    sessions: Option<Arc<AgentSessions>>,
    reads: Arc<Semaphore>,
}

/// Mount the read-only start-admission routes for standalone or server.
pub fn router(actions: Arc<OwnedActionSource>, sessions: Option<Arc<AgentSessions>>) -> Router {
    Router::new()
        .route(
            "/management/v1/deployments/admission",
            get(all_deployments).head(method_denied),
        )
        .route(
            "/management/v1/deployments/{id}/admission",
            get(one_deployment).head(method_denied),
        )
        .layer(middleware::from_fn(authenticate))
        .with_state(Arc::new(AdmissionState {
            actions,
            sessions,
            reads: Arc::new(Semaphore::new(2)),
        }))
}

async fn authenticate(request: Request, next: Next) -> Response {
    if !crate::authorized(&request) {
        error(StatusCode::UNAUTHORIZED, "unauthenticated", false)
    } else if request.uri().query().is_some() {
        error(StatusCode::BAD_REQUEST, "invalid_request", false)
    } else {
        next.run(request).await
    }
}

async fn all_deployments(State(state): State<Arc<AdmissionState>>) -> Response {
    let Ok(permit) = state.reads.clone().try_acquire_owned() else {
        return error(StatusCode::TOO_MANY_REQUESTS, "queue_full", true);
    };
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let commands = state.actions.commands();
        let now_ms = commands
            .now_ms()
            .map_err(|_| AdmissionQueryError::CorruptData)?;
        let (eligible_hosts, ineligible_hosts) = commands.eligibility();
        let activity = commands.activity_snapshot();
        let owner = state
            .actions
            .configuration()
            .owned_state()
            .lock()
            .map_err(|_| AdmissionQueryError::CorruptData)?;
        let input = build_cached_input(
            &owner,
            now_ms,
            eligible_hosts,
            ineligible_hosts,
            activity,
            state.sessions.as_deref(),
        );
        owner.store().all_deployments_admission(&input)
    })
    .await
    {
        Ok(Ok(report)) => Json(report).into_response(),
        Ok(Err(AdmissionQueryError::NotFound)) => error(StatusCode::NOT_FOUND, "not_found", false),
        _ => error(StatusCode::INTERNAL_SERVER_ERROR, "internal", false),
    }
}

async fn one_deployment(
    State(state): State<Arc<AdmissionState>>,
    Path(id): Path<String>,
) -> Response {
    if id.is_empty() || id.len() > 128 || id.contains(['/', '\\', '\0']) {
        return error(StatusCode::BAD_REQUEST, "invalid_request", false);
    }
    let Ok(permit) = state.reads.clone().try_acquire_owned() else {
        return error(StatusCode::TOO_MANY_REQUESTS, "queue_full", true);
    };
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let commands = state.actions.commands();
        let now_ms = commands
            .now_ms()
            .map_err(|_| AdmissionQueryError::CorruptData)?;
        let (eligible_hosts, ineligible_hosts) = commands.eligibility();
        let activity = commands.activity_snapshot();
        let owner = state
            .actions
            .configuration()
            .owned_state()
            .lock()
            .map_err(|_| AdmissionQueryError::CorruptData)?;
        let input = build_cached_input(
            &owner,
            now_ms,
            eligible_hosts,
            ineligible_hosts,
            activity,
            state.sessions.as_deref(),
        );
        owner.store().deployment_admission(&id, &input)
    })
    .await
    {
        Ok(Ok(report)) => Json(report).into_response(),
        Ok(Err(AdmissionQueryError::NotFound)) => error(StatusCode::NOT_FOUND, "not_found", false),
        _ => error(StatusCode::INTERNAL_SERVER_ERROR, "internal", false),
    }
}

/// Gather already-collected controller observations under the same owned-state
/// lock as the SQLite read transaction, with zero network, host, source, or
/// store-write I/O.
fn build_cached_input(
    owner: &keystone_controller::ownership::OwnedCoordinatorState,
    now_ms: i64,
    eligible_hosts: Option<BTreeSet<String>>,
    ineligible_hosts: BTreeMap<String, String>,
    activity: BTreeMap<(String, i64), i64>,
    sessions: Option<&AgentSessions>,
) -> AdmissionQueryInput {
    let store = owner.store();
    let cache = owner.observations();
    let mut host_ids: BTreeSet<String> = BTreeSet::new();
    if let Ok(enrolled) = store.enrolled_hosts() {
        for h in enrolled {
            host_ids.insert(h.host_id);
        }
    }
    if let Ok(snapshot) = store.snapshot() {
        for rev in snapshot.host_policy_revisions {
            host_ids.insert(rev.host_id);
        }
    }
    let mut observations = BTreeMap::new();
    for host_id in host_ids {
        let Ok(Some(policy)) = store.resource_policy(&host_id) else {
            continue;
        };
        let (mut samples, mut residents) = cache.for_host_with_residents(&host_id);
        // For enrolled remote hosts, incorporate fresher domain readings already
        // published on the live host session (matching `desktop.rs`), without
        // sending any probe to the host.
        if let Some(session) = sessions.and_then(|s| s.inspect(&host_id)) {
            let mut merged_from_session = false;
            for domain_key in policy.controls.domains.keys() {
                let local = keystone_domain::resources::local_domain(domain_key);
                let Some(reported) = session
                    .domains
                    .iter()
                    .find(|d| d.domain_id == local || d.domain_id == *domain_key)
                else {
                    continue;
                };
                if reported.capacity_bytes <= 0
                    || reported.available_bytes < 0
                    || reported.available_bytes > reported.capacity_bytes
                    || reported.observed_at_unix_ms <= 0
                {
                    continue;
                }
                let existing = samples
                    .iter_mut()
                    .find(|s| s.domain == *domain_key || s.domain == local);
                match existing {
                    Some(slot) if reported.observed_at_unix_ms > slot.sampled_at_ms => {
                        slot.domain = domain_key.clone();
                        slot.capacity_bytes = reported.capacity_bytes;
                        slot.available_bytes = reported.available_bytes;
                        slot.sampled_at_ms = reported.observed_at_unix_ms;
                        merged_from_session = true;
                    }
                    Some(slot) => {
                        slot.domain = domain_key.clone();
                    }
                    None => {
                        samples.push(MemoryObservation {
                            domain: domain_key.clone(),
                            capacity_bytes: reported.capacity_bytes,
                            available_bytes: reported.available_bytes,
                            sampled_at_ms: reported.observed_at_unix_ms,
                            outside_processes: None,
                        });
                        merged_from_session = true;
                    }
                }
            }
            if merged_from_session {
                // Residents were paired with an older cache timestamp; drop
                // them rather than mismatching timestamps.
                residents.clear();
            }
        }
        if !samples.is_empty() {
            observations.insert(host_id, CachedHostObservation { samples, residents });
        }
    }

    AdmissionQueryInput {
        now_ms,
        eligible_hosts,
        ineligible_hosts,
        observations,
        protected: BTreeSet::new(),
        activity,
    }
}
