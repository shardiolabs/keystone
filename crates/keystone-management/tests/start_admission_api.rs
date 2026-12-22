//! ADR 0048: HTTP management boundary, auth, desktop-grant boundary, and
//! zero-provider / zero-sampler / zero-engine-call tests for
//! `GET /management/v1/deployments/{id}/admission` and
//! `GET /management/v1/deployments/admission`.
//!
//! CPU and Fake-engine tests only; not live qualification.

use axum::{
    body::{to_bytes, Body},
    extract::connect_info::MockConnectInfo,
    http::{Method, Request, StatusCode},
    Router,
};
use keystone_controller::{
    coordinator::{
        CoordinatorError, CoordinatorOptions, EngineBindings, ObservationFuture, OwnedCoordinator,
        ServiceObservation,
    },
    installation_gate::EmbeddedInstallations,
    ownership::SharedCoordinatorState,
    OwnedCoordinatorState,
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
use keystone_store::{managed_configuration::HostTarget, Store};
use keystone_testkit::fixture;
use serde_json::Value;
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

struct SpySources(Arc<AtomicUsize>);
impl SourceProvider for SpySources {
    fn pin_and_size(&self, _: &HostTarget, _: Vec<String>) -> PinFuture {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(Vec::new()) })
    }
}

struct SpyEngines {
    calls: Arc<AtomicUsize>,
    fake: Arc<dyn EngineBindings>,
}
impl EngineBindings for SpyEngines {
    fn spec(
        &self,
        work: &keystone_store::ordinary_lifecycle::worker::InitializeWork,
    ) -> Result<keystone_adapters::resolve::AdapterSpec, CoordinatorError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.fake.spec(work)
    }
    fn adapter(
        &self,
        declared: keystone_config::engine_policy::Engine,
        spec: keystone_adapters::resolve::AdapterSpec,
        tools: Arc<dyn keystone_adapters::traits::OwnedProcessLaunch>,
    ) -> Result<Arc<dyn keystone_adapters::traits::EngineAdapter>, CoordinatorError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.fake.adapter(declared, spec, tools)
    }
}

struct Harness {
    _dir: tempfile::TempDir,
    _worker: OwnedCoordinator,
    router: Router,
    obs_calls: Arc<AtomicUsize>,
    source_calls: Arc<AtomicUsize>,
    engine_calls: Arc<AtomicUsize>,
    owner: SharedCoordinatorState,
    deployment_id: String,
    observations: Vec<keystone_domain::resources::MemoryObservation>,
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
    let source_calls = Arc::new(AtomicUsize::new(0));
    let engine_calls = Arc::new(AtomicUsize::new(0));
    let clock: keystone_controller::coordinator::ServiceClock = Arc::new(|| Ok(1_900));
    let worker = OwnedCoordinator::spawn_resolved(
        owner.clone(),
        Arc::new(SpyObservation {
            calls: obs_calls.clone(),
            values: f.observations.clone(),
        }),
        clock.clone(),
        CoordinatorOptions {
            poll_interval: Duration::from_millis(10),
            ..Default::default()
        },
        Arc::new(SpyEngines {
            calls: engine_calls.clone(),
            fake: keystone_testkit::fake_bindings(
                clock,
                dir.path().join("logs"),
                std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../runtime"),
            ),
        }),
        keystone_testkit::fake_tools_factory(),
    )
    .unwrap();
    let document: Value = serde_json::from_str(include_str!(
        "../../keystone-config/tests/fixtures/effective-vllm-golden.json"
    ))
    .unwrap();
    let host = document["input"]["host"].clone();
    let configuration =
        Arc::new(SharedConfigurationSource::new(owner.clone(), host.clone(), "owner").unwrap());
    let actions = Arc::new(OwnedActionSource::new(configuration, worker.commands()).unwrap());
    let installations = EmbeddedInstallations::new();
    let verifier = SessionVerifier::open(
        ManagementCredentials::from_trusted_resolver(ADMIN, INFERENCE).unwrap(),
        Store::open(&dir.path().join("sessions.sqlite3")).unwrap(),
    )
    .unwrap();
    let router = compose::standalone(
        verifier,
        None,
        StandaloneRoutes {
            ui: Router::new(),
            playground: Router::new(),
            actions,
            check_sources: Arc::new(SpySources(source_calls.clone())),
            host_admin: Arc::new(keystone_management::host_admin::UnavailableHostAdmin),
            host_names: vec!["lab".into()],
            installations: installations.clone(),
            engine_logs: StandaloneEngineLogs::new(owner.clone(), dir.path().join("logs")),
            owner: owner.clone(),
            host: StandaloneHost {
                host_id: "lab".into(),
                document: Arc::new(move || host.clone()),
                installations,
                domains: Arc::new(|| Box::pin(async { Vec::new() })),
                memory_warnings: Default::default(),
            },
            latency: Arc::new(|_: Option<&str>| serde_json::json!({})),
            load: Arc::new(|_: Option<&str>| LoadRead::Report(serde_json::json!({}))),
            inference_listener: Arc::new(InferenceListenerView::default()),
        },
    );
    Harness {
        _dir: dir,
        _worker: worker,
        router,
        obs_calls,
        source_calls,
        engine_calls,
        owner,
        deployment_id: f.fence.deployment_id.clone(),
        observations: f.observations.clone(),
    }
}

async fn send(
    router: &Router,
    method: Method,
    uri: &str,
    auth: Option<&str>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = auth {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let mut req = builder.body(Body::empty()).unwrap();
    let peer: SocketAddr = "127.0.0.1:41000".parse().unwrap();
    req.extensions_mut().insert(MockConnectInfo(ManagementPeer {
        peer,
        local: Some("127.0.0.1:8080".parse().unwrap()),
    }));
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

// T14 T16 T18 T23: admission GET routes trigger zero sampling/source/engine calls,
// enforce auth/method/query boundaries, and expose `startup.estimate` on snapshot.
#[tokio::test]
async fn admission_routes_are_strictly_read_only_and_authenticated() {
    let h = harness().await;
    // Unauthenticated requests are refused 401.
    let (st, body) = send(
        &h.router,
        Method::GET,
        &format!("/management/v1/deployments/{}/admission", h.deployment_id),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"]["code"], "unauthenticated");

    let (st, _) = send(
        &h.router,
        Method::GET,
        "/management/v1/deployments/admission",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Query strings are refused 400; POST and HEAD are refused 405.
    let (st, body) = send(
        &h.router,
        Method::GET,
        "/management/v1/deployments/admission?evict=true",
        Some(ADMIN),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "invalid_request");

    let (st, _) = send(
        &h.router,
        Method::POST,
        "/management/v1/deployments/admission",
        Some(ADMIN),
    )
    .await;
    assert_eq!(st, StatusCode::METHOD_NOT_ALLOWED);

    let (st, _) = send(
        &h.router,
        Method::HEAD,
        &format!("/management/v1/deployments/{}/admission", h.deployment_id),
        Some(ADMIN),
    )
    .await;
    assert_eq!(st, StatusCode::METHOD_NOT_ALLOWED);

    // Unknown deployment ID -> 404 not_found.
    let (st, body) = send(
        &h.router,
        Method::GET,
        "/management/v1/deployments/does-not-exist/admission",
        Some(ADMIN),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert_eq!(body["error"]["code"], "not_found");

    // Before caching any observation: returns HTTP 200 with `unknown` (missing evidence),
    // and ZERO calls to observation sampler, source pinner, or engine provider!
    let (st, body) = send(
        &h.router,
        Method::GET,
        &format!("/management/v1/deployments/{}/admission", h.deployment_id),
        Some(ADMIN),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["verdict"], "unknown", "{body}");
    assert!(body["admitted_now"].is_null());
    assert_eq!(h.obs_calls.load(Ordering::SeqCst), 0);
    assert_eq!(h.source_calls.load(Ordering::SeqCst), 0);
    assert_eq!(h.engine_calls.load(Ordering::SeqCst), 0);

    // Record passive cached observation (simulating prior policy import / observation).
    {
        let owned = h.owner.lock().unwrap();
        let host = owned
            .store()
            .resolved_hosts(&h.deployment_id)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        owned.observations().record(&host, &h.observations);
    }

    // Single deployment query now returns `fits` with ZERO sampler/source/engine calls.
    let (st, one) = send(
        &h.router,
        Method::GET,
        &format!("/management/v1/deployments/{}/admission", h.deployment_id),
        Some(ADMIN),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{one}");
    assert_eq!(one["verdict"], "fits", "{one}");
    assert_eq!(one["admitted_now"], true);
    assert!(one["instances"][0]["candidates"][0]["startup"]["estimate"].is_object());

    // All-deployments query returns `independent_only: true` and the same verdict.
    let (st, all) = send(
        &h.router,
        Method::GET,
        "/management/v1/deployments/admission",
        Some(ADMIN),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{all}");
    assert_eq!(all["independent_only"], true);
    assert_eq!(all["deployments"].as_array().unwrap().len(), 2);
    assert!(all["deployments"]
        .as_array()
        .unwrap()
        .iter()
        .all(|d| d["verdict"] == "fits"));

    // Snapshot also exposes `startup.estimate` additively.
    let (st, snap) = send(
        &h.router,
        Method::GET,
        "/management/v1/snapshot",
        Some(ADMIN),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(snap["deployments"][0]["startup"]["estimate"].is_object());

    // Still zero calls to sampler, source pinner, or engine provider.
    assert_eq!(h.obs_calls.load(Ordering::SeqCst), 0);
    assert_eq!(h.source_calls.load(Ordering::SeqCst), 0);
    assert_eq!(h.engine_calls.load(Ordering::SeqCst), 0);
}
