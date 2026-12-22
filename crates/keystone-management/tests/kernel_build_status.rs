//! ADR 0049: Kernel-build phase end-to-end tests across management snapshot,
//! ADR 0046 desktop status (zero I/O, allowlisted fields, zero PID/path leaks),
//! ADR 0048 advance admission query (`kernel_build` cached facts & pool blocker),
//! and router HTTP 503 `model_building_kernels` with `Retry-After: 5`.
//!
//! Tagged: T55, T59, T19.
//! CPU, SQLite and Fake-engine tests only; not live qualification.

use axum::{
    body::{to_bytes, Body},
    extract::connect_info::MockConnectInfo,
    http::{header, Method, Request, StatusCode},
    Router,
};
use keystone_controller::{
    coordinator::{CoordinatorOptions, ObservationFuture, OwnedCoordinator, ServiceObservation},
    installation_gate::EmbeddedInstallations,
    ownership::SharedCoordinatorState,
    CoordinatorLifecycle, OwnedCoordinatorState,
};
use keystone_domain::{
    completion::ProcessIdentity,
    kernel_build::{
        BuildUnitKind, CacheReuseStatus, JobsSource, ObservationStatus, StartupObservation,
        StartupPhase, BUILDING_HTTP_MESSAGE, BUILDING_RETRY_AFTER_SECS,
    },
};
use keystone_management::{
    actions::OwnedActionSource,
    check::{PinFuture, SourceProvider},
    compose::{self, ManagementPeer, StandaloneRoutes},
    configuration::SharedConfigurationSource,
    engine_log::StandaloneEngineLogs,
    hosts::StandaloneHost,
    inference_listener::InferenceListenerView,
    metrics::LoadRead,
    ui_sessions::SessionVerifier,
    ManagementCredentials,
};
use keystone_store::{
    kernel_build::{BuildSlotOwnerKind, BuildSlotRequest},
    managed_configuration::HostTarget,
    Store,
};
use keystone_testkit::fixture;
use serde_json::{json, Value};
use std::{
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tower::ServiceExt;

const ADMIN: &str = "management-credential-012345678901234567890";
const INFERENCE: &str = "inference-credential-0123456789012345678901";

struct SpyObservation {
    calls: Arc<AtomicUsize>,
    values: Vec<keystone_domain::resources::MemoryObservation>,
}
impl ServiceObservation for SpyObservation {
    fn observe(&self, _: String) -> ObservationFuture {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let values = self.values.clone();
        Box::pin(async move { Ok(values) })
    }
}

struct SpySources;
impl SourceProvider for SpySources {
    fn pin_and_size(&self, _: &HostTarget, _: Vec<String>) -> PinFuture {
        Box::pin(async { Ok(Vec::new()) })
    }
}

struct Harness {
    _dir: tempfile::TempDir,
    worker: OwnedCoordinator,
    router: Router,
    inference_router: Router,
    obs_calls: Arc<AtomicUsize>,
    owner: SharedCoordinatorState,
    deployment_id: String,
    model_name: String,
}

async fn harness() -> Harness {
    let f = fixture::owned_source().await;
    let dir = tempfile::tempdir_in(std::env::var_os("HOME").unwrap()).unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.path().join("srv.sqlite3");
    std::fs::copy(f.dir.path().join("srv.sqlite3"), &path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let owner = Arc::new(Mutex::new(OwnedCoordinatorState::open(dir.path()).unwrap()));
    let obs_calls = Arc::new(AtomicUsize::new(0));
    let clock: keystone_controller::coordinator::ServiceClock =
        Arc::new(|| Ok(keystone_protocol::now_unix_ms()));
    let worker = OwnedCoordinator::spawn_resolved(
        owner.clone(),
        Arc::new(SpyObservation {
            calls: obs_calls.clone(),
            values: f.observations.clone(),
        }),
        clock.clone(),
        CoordinatorOptions {
            poll_interval: Duration::from_millis(25),
            ..Default::default()
        },
        keystone_testkit::fake_bindings(
            clock,
            dir.path().join("logs"),
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../runtime"),
        ),
        keystone_testkit::fake_tools_factory(),
    )
    .unwrap();
    let document: Value = serde_json::from_str(include_str!(
        "../../keystone-config/tests/fixtures/effective-vllm-golden.json"
    ))
    .unwrap();
    let host = document["input"]["host"].clone();
    let host_doc = Arc::new(std::sync::RwLock::new(host));
    let configuration = Arc::new(
        SharedConfigurationSource::new_shared(owner.clone(), host_doc.clone(), "owner").unwrap(),
    );
    let switcher = Arc::new(keystone_controller::switching::Switcher::new(
        worker.commands(),
        Default::default(),
    ));
    let actions = Arc::new(
        OwnedActionSource::new(configuration, worker.commands())
            .unwrap()
            .with_switcher(switcher),
    );
    let installations = EmbeddedInstallations::new();
    let verifier = SessionVerifier::open(
        ManagementCredentials::from_trusted_resolver(ADMIN, INFERENCE).unwrap(),
        Store::open(&dir.path().join("sessions.sqlite3")).unwrap(),
    )
    .unwrap();
    let router = compose::standalone(
        verifier.clone(),
        None,
        StandaloneRoutes {
            ui: Router::new(),
            playground: Router::new(),
            actions,
            check_sources: Arc::new(SpySources),
            host_admin: Arc::new(keystone_management::host_admin::UnavailableHostAdmin),
            host_names: vec!["lab".into()],
            installations: installations.clone(),
            engine_logs: StandaloneEngineLogs::new(owner.clone(), dir.path().join("logs")),
            owner: owner.clone(),
            host: StandaloneHost {
                host_id: "lab".into(),
                document: {
                    let host_doc = host_doc.clone();
                    Arc::new(move || host_doc.read().unwrap().clone())
                },
                installations,
                domains: Arc::new(|| Box::pin(async { Vec::new() })),
                memory_warnings: Default::default(),
            },
            latency: Arc::new(|_: Option<&str>| json!({})),
            load: Arc::new(|_: Option<&str>| LoadRead::Report(json!({}))),
            inference_listener: Arc::new(InferenceListenerView::default()),
        },
    );
    let controller = Arc::new(CoordinatorLifecycle::new(worker.commands()));
    let deps = keystone_router::RouterDeps {
        controller: controller.clone(),
        forwards: Arc::new(keystone_router::forwarders::LiveForwarders::new(controller)),
        limits: keystone_router::QueueLimits {
            max_requests_per_deployment: keystone_domain::launch::MAX_REQUESTS_PER_DEPLOYMENT
                as usize,
            max_buffered_bytes_total: 64 * 1024 * 1024,
        },
        inference_keys: Some(verifier.inference_keys.clone()),
        inflight: Default::default(),
        activation_join: Arc::new(keystone_router::WakeJoin::new()),
        tracing: keystone_trace::Tracing::off(),
    };
    let inference_router = keystone_router::serve_router(deps);

    let (deployment_id, model_name) = {
        let guard = owner.lock().unwrap();
        let snap = guard.store().snapshot().unwrap();
        let dep = &snap.deployments[0];
        (dep.id.clone(), dep.name.clone())
    };

    Harness {
        _dir: dir,
        worker,
        router,
        inference_router,
        obs_calls,
        owner,
        deployment_id,
        model_name,
    }
}

async fn get_json(router: &Router, path: &str) -> (StatusCode, Value) {
    let peer: SocketAddr = "127.0.0.1:41001".parse().unwrap();
    let mut req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .body(Body::empty())
        .unwrap();
    req.extensions_mut().insert(MockConnectInfo(ManagementPeer {
        peer,
        local: Some("127.0.0.1:8080".parse().unwrap()),
    }));
    let response = router.clone().oneshot(req).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

fn sample_building_observation(deployment_id: &str, now_ms: i64) -> StartupObservation {
    StartupObservation {
        operation_id: "op-build-1".into(),
        deployment_id: deployment_id.into(),
        instance_index: 0,
        member_name: String::new(),
        generation: 1,
        binding_id: "bind-1".into(),
        engine_process: Some(ProcessIdentity {
            role: "engine".into(),
            pid: 998877,
            boot_id: "boot-secret-id".into(),
            start_ticks: 4242,
        }),
        sequence: 5,
        host_observed_ms: now_ms - 1_000,
        server_received_ms: now_ms - 1_000,
        phase: StartupPhase::BuildingKernels,
        build_elapsed_ms: 740_000,
        non_build_elapsed_ms: 35_000,
        non_build_budget_ms: 740_000,
        no_progress_limit_ms: 600_000,
        build_safety_bound_ms: 28_800_000,
        last_output_age_ms: Some(18_000),
        last_cpu_progress_age_ms: Some(1_000),
        last_progress_age_ms: Some(1_000),
        observation_status: ObservationStatus::Available,
        jobs: Some(5),
        jobs_source: Some(JobsSource::Automatic),
        outputs_completed: Some(79),
        outputs_reused: Some(0),
        outputs_expected: Some(97),
        unit_kind: Some(BuildUnitKind::CompileTarget),
        scope: Some("current_graph".into()),
        cache_reuse: CacheReuseStatus::Unverified,
        cache_bytes: Some(128 * 1024 * 1024),
        cache_delta_bytes: Some(4 * 1024 * 1024),
        compiler_peak_bytes: Some(2 * 1024 * 1024 * 1024),
        pool_busy_operation: None,
        pool_busy_elapsed_ms: None,
        problem_code: None,
        legacy_host_fallback: false,
    }
}

// T55, T59: management snapshot and ADR 0046 desktop status project the same
// live kernel-build observation with zero I/O and zero PID/path leaks.
#[tokio::test]
async fn snapshot_and_desktop_project_kernel_build_without_io_or_pid_leaks() {
    let h = harness().await;
    let now_ms = keystone_protocol::now_unix_ms();
    let cache = h.worker.commands().startup_observations();
    assert!(cache.record(sample_building_observation(&h.deployment_id, now_ms)));

    let before_calls = h.obs_calls.load(Ordering::SeqCst);

    // 1. Management snapshot carries live startup fields alongside durable budget.
    let (status, snap) = get_json(&h.router, "/management/v1/snapshot").await;
    assert_eq!(status, StatusCode::OK);
    let dep = snap["deployments"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == h.deployment_id)
        .unwrap();
    assert_eq!(dep["startup"]["phase"], "building_kernels");
    assert_eq!(dep["startup"]["outputs_completed"], 79);
    assert_eq!(dep["startup"]["outputs_expected"], 97);
    assert_eq!(dep["startup"]["jobs"], 5);
    assert_eq!(dep["startup"]["jobs_source"], "automatic");
    assert_eq!(dep["startup"]["build_elapsed_ms"], 740_000);
    assert_eq!(dep["startup"]["non_build_elapsed_ms"], 35_000);
    assert_eq!(dep["startup"]["observation"]["status"], "available");
    assert!(
        dep["startup"]["bytes"].is_i64(),
        "durable startup reservation bytes must remain intact"
    );
    let snap_text = snap.to_string();
    assert!(
        !snap_text.contains("998877") && !snap_text.contains("boot-secret-id"),
        "snapshot must never leak engine PID or boot_id"
    );

    // 2. Desktop status advertises `kernel_build_phase` and allowlisted summary.
    let (status, desktop) = get_json(&h.router, "/management/v1/desktop/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(desktop["capabilities"]["kernel_build_phase"], true);
    let d_dep = desktop["deployments"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == h.deployment_id)
        .unwrap();
    assert_eq!(d_dep["startup"]["phase"], "building_kernels");
    assert_eq!(d_dep["startup"]["outputs_completed"], 79);
    assert_eq!(d_dep["startup"]["outputs_expected"], 97);
    assert_eq!(d_dep["startup"]["jobs"], 5);
    assert_eq!(d_dep["startup"]["observation_status"], "available");
    assert_eq!(
        d_dep["instances"][0]["startup"]["phase"],
        "building_kernels"
    );
    let desktop_text = desktop.to_string();
    assert!(
        !desktop_text.contains("998877")
            && !desktop_text.contains("boot-secret-id")
            && !desktop_text.contains("compiler_rss_bytes")
            && !desktop_text.contains("cache_bytes"),
        "desktop projection must stay strictly allowlisted with zero PIDs/paths/raw metrics"
    );

    // Zero additional hardware/sampler observations were triggered by status reads.
    assert_eq!(
        h.obs_calls.load(Ordering::SeqCst),
        before_calls,
        "snapshot and desktop reads must be zero-I/O"
    );
}

// T55, T19: inference request targeting a building deployment answers promptly
// with HTTP 503 `model_building_kernels`, `retryable: true`, `Retry-After: 5`.
#[tokio::test]
async fn router_returns_503_model_building_kernels_with_retry_after() {
    let h = harness().await;
    let now_ms = keystone_protocol::now_unix_ms();
    let cache = h.worker.commands().startup_observations();
    assert!(cache.record(sample_building_observation(&h.deployment_id, now_ms)));

    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/chat/completions")
        .header(header::AUTHORIZATION, format!("Bearer {INFERENCE}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "model": h.model_name,
                "messages": [{"role": "user", "content": "hi"}]
            })
            .to_string(),
        ))
        .unwrap();
    let response = h.inference_router.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some(BUILDING_RETRY_AFTER_SECS.to_string().as_str())
    );
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["code"], "model_building_kernels");
    assert_eq!(body["retryable"], true);
    assert_eq!(body["message"], BUILDING_HTTP_MESSAGE);
}

// T55 / ADR 0048 §8: advance start-admission query includes cached `kernel_build`
// facts and surfaces active physical build-pool blockers without performing I/O.
#[tokio::test]
async fn admission_query_reports_cached_kernel_build_facts_and_pool_blocker() {
    let h = harness().await;
    let now_ms = keystone_protocol::now_unix_ms();
    {
        let guard = h.owner.lock().unwrap();
        guard
            .store()
            .acquire_build_slots(&[BuildSlotRequest {
                host_id: "lab".into(),
                pool_key: "unified".into(),
                owner_kind: BuildSlotOwnerKind::Start,
                operation_id: "op-other-build".into(),
                deployment_id: Some("other-dep".into()),
                instance_index: Some(0),
                acquired_at_ms: now_ms - 60_000,
            }])
            .unwrap();
    }

    let before_calls = h.obs_calls.load(Ordering::SeqCst);
    let (status, body) = get_json(
        &h.router,
        &format!("/management/v1/deployments/{}/admission", h.deployment_id),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let kb = &body["kernel_build"];
    assert!(kb.is_object(), "expected kernel_build facts in {body}");
    assert_eq!(kb["needed"], "unknown");
    assert_eq!(kb["pool_blocker_operation_id"], "op-other-build");
    assert_eq!(
        h.obs_calls.load(Ordering::SeqCst),
        before_calls,
        "admission query must perform zero I/O"
    );
}
