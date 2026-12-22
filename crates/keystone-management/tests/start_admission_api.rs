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

    // Unknown deployment ID -> 404 not_found with "Deployment not found"
    // (distinct from Axum unmatched-route "Route not found").
    let (st, body) = send(
        &h.router,
        Method::GET,
        "/management/v1/deployments/does-not-exist/admission",
        Some(ADMIN),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert_eq!(body["error"]["code"], "not_found");
    assert_eq!(body["error"]["message"], "Deployment not found");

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

    // UI session cookie is accepted on both read-only admission routes.
    let sign_in_link = Request::post("/management/v1/ui/sign-in-links")
        .header("authorization", format!("Bearer {ADMIN}"))
        .body(Body::empty())
        .unwrap();
    let mut sign_in_link = sign_in_link;
    sign_in_link
        .extensions_mut()
        .insert(MockConnectInfo(ManagementPeer {
            peer: "127.0.0.1:41000".parse().unwrap(),
            local: Some("127.0.0.1:8080".parse().unwrap()),
        }));
    let link_resp = h.router.clone().oneshot(sign_in_link).await.unwrap();
    assert_eq!(link_resp.status(), StatusCode::CREATED);
    let link_val: Value =
        serde_json::from_slice(&to_bytes(link_resp.into_body(), 4096).await.unwrap()).unwrap();
    let mut sess_req = Request::post("/management/v1/ui/sessions")
        .header("host", "127.0.0.1:8080")
        .header("x-keystone-ui", "1")
        .header("origin", "http://127.0.0.1:8080")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({"token": link_val["token"]}).to_string(),
        ))
        .unwrap();
    sess_req
        .extensions_mut()
        .insert(MockConnectInfo(ManagementPeer {
            peer: "198.51.100.7:50000".parse().unwrap(),
            local: Some("127.0.0.1:8080".parse().unwrap()),
        }));
    let sess_resp = h.router.clone().oneshot(sess_req).await.unwrap();
    assert_eq!(sess_resp.status(), StatusCode::CREATED);
    let cookie = sess_resp.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    for uri in [
        format!("/management/v1/deployments/{}/admission", h.deployment_id),
        "/management/v1/deployments/admission".into(),
    ] {
        let mut req = Request::get(&uri)
            .header("host", "127.0.0.1:8080")
            .header("x-keystone-ui", "1")
            .header("cookie", &cookie)
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(MockConnectInfo(ManagementPeer {
            peer: "198.51.100.7:50000".parse().unwrap(),
            local: Some("127.0.0.1:8080".parse().unwrap()),
        }));
        let resp = h.router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "UI session failed on {uri}");
    }

    // Desktop grants (`read`, `operate`, `manage`) are all refused 403
    // `desktop_scope_refused` on admission routes (ADR 0048 / T61 boundary).
    for scope in ["read", "operate", "manage"] {
        let mut grant_req = Request::post("/management/v1/desktop/grants")
            .header("authorization", format!("Bearer {ADMIN}"))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"scope": scope, "name": format!("adm-{scope}")}).to_string(),
            ))
            .unwrap();
        grant_req
            .extensions_mut()
            .insert(MockConnectInfo(ManagementPeer {
                peer: "127.0.0.1:41000".parse().unwrap(),
                local: Some("127.0.0.1:8080".parse().unwrap()),
            }));
        let grant_resp = h.router.clone().oneshot(grant_req).await.unwrap();
        assert_eq!(grant_resp.status(), StatusCode::CREATED);
        let grant_val: Value =
            serde_json::from_slice(&to_bytes(grant_resp.into_body(), 4096).await.unwrap()).unwrap();
        let token = grant_val["token"].as_str().unwrap();
        for uri in [
            format!("/management/v1/deployments/{}/admission", h.deployment_id),
            "/management/v1/deployments/admission".into(),
        ] {
            let (st, body) = send(&h.router, Method::GET, &uri, Some(token)).await;
            assert_eq!(st, StatusCode::FORBIDDEN, "scope={scope} uri={uri}: {body}");
            assert_eq!(body["error"]["code"], "desktop_scope_refused");
        }
    }
}

// T14 T16 T18 T23: server role (`compose::server`) with shared `owner` lock,
// `AgentSessions`, and an expired `host_drain_intents` row neither deadlocks
// nor writes SQLite / journals drain-expiry events on admission GETs.
#[tokio::test]
async fn server_role_admission_does_not_deadlock_or_write_drain_expiry() {
    use keystone_controller::{agent_sessions::AgentSessions, enrollment::EnrollmentAuthority};
    use keystone_management::{compose::ServerRoutes, engine_log::RemoteEngineLogs};

    let f = fixture::owned_source().await;
    let dir = tempfile::tempdir_in(std::env::var_os("HOME").unwrap()).unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let db_path = dir.path().join("srv.sqlite3");
    std::fs::copy(f.dir.path().join("srv.sqlite3"), &db_path).unwrap();
    std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    // Insert an expired drain intent for the host so any accidental call to
    // `expire_host_drain_intents` would mutate SQLite and append an event.
    let host_name = {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let host: String = conn
            .query_row(
                "SELECT host_id FROM host_effective_revisions LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        conn.execute(
            "INSERT INTO host_drain_intents(host_id, drain_key, recorded_at_ms, completed_at_ms)
             VALUES (?1, 'expired-drain', 100, NULL)",
            [&host],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO host_drain_intent_deadlines(host_id, drain_key, deadline_ms)
             VALUES (?1, 'expired-drain', 200)",
            [&host],
        )
        .unwrap();
        host
    };

    let owner = Arc::new(Mutex::new(OwnedCoordinatorState::open(dir.path()).unwrap()));
    let clock: keystone_controller::coordinator::ServiceClock = Arc::new(|| Ok(1_900));
    let worker = OwnedCoordinator::spawn_resolved(
        owner.clone(),
        Arc::new(SpyObservation {
            calls: Arc::new(AtomicUsize::new(0)),
            values: f.observations.clone(),
        }),
        clock.clone(),
        CoordinatorOptions {
            poll_interval: Duration::from_millis(10),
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
    let host_doc = document["input"]["host"].clone();
    let configuration =
        Arc::new(SharedConfigurationSource::new(owner.clone(), host_doc, "owner").unwrap());
    let actions = Arc::new(OwnedActionSource::new(configuration, worker.commands()).unwrap());
    let authority = Arc::new(EnrollmentAuthority::new(
        owner.clone(),
        keystone_agent::identity::CertificateAuthority::generate(100).unwrap(),
    ));
    let sessions = AgentSessions::new(authority.clone());
    let inspections = keystone_management::engine_install_dispatch::InspectionTasks::new();
    let host_admin = keystone_management::host_admin_remote::RemoteHostAdmin::new(
        owner.clone(),
        sessions.clone(),
        inspections.spawner(),
    );
    let verifier = SessionVerifier::open(
        ManagementCredentials::from_trusted_resolver(ADMIN, INFERENCE).unwrap(),
        Store::open(&dir.path().join("server-sessions.sqlite3")).unwrap(),
    )
    .unwrap();
    let router = compose::server(
        verifier,
        None,
        ServerRoutes {
            ui: Router::new(),
            playground: Router::new(),
            actions,
            check_sources: host_admin.clone(),
            host_admin,
            presence: Arc::new(|_: &str| true),
            enrollment: authority,
            bootstrap_address: "https://controller.example:7444".into(),
            control_address: "https://controller.example:7445".into(),
            engine_logs: RemoteEngineLogs::new(owner.clone(), sessions.clone(), "srv".into()),
            owner: owner.clone(),
            sessions,
            latency: Arc::new(|_: Option<&str>| serde_json::json!({})),
            load: Arc::new(|_: Option<&str>| LoadRead::Report(serde_json::json!({}))),
            inference_listener: Arc::new(InferenceListenerView::default()),
        },
    )
    .unwrap();

    let (cursor_before, ledger_before, completed_before) = {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let seq: i64 = conn
            .query_row(
                "SELECT COALESCE((SELECT seq FROM sqlite_sequence WHERE name='management_events'),0)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let ledger: i64 = conn
            .query_row(
                "SELECT epoch FROM resource_ledger_meta WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let completed: Option<i64> = conn
            .query_row(
                "SELECT completed_at_ms FROM host_drain_intents WHERE host_id=?1 AND drain_key='expired-drain'",
                [&host_name],
                |r| r.get(0),
            )
            .unwrap();
        (seq, ledger, completed)
    };
    assert!(completed_before.is_none());

    // Both server-role admission routes must complete promptly (no self-deadlock on `owner`).
    let (st, one) = tokio::time::timeout(
        Duration::from_secs(5),
        send(
            &router,
            Method::GET,
            &format!(
                "/management/v1/deployments/{}/admission",
                f.fence.deployment_id
            ),
            Some(ADMIN),
        ),
    )
    .await
    .expect("server admission single-deployment route deadlocked");
    assert_eq!(st, StatusCode::OK, "{one}");
    assert_eq!(one["verdict"], "does_not_fit", "{one}");
    assert_eq!(one["reason"], "host_ineligible", "{one}");

    let (st, all) = tokio::time::timeout(
        Duration::from_secs(5),
        send(
            &router,
            Method::GET,
            "/management/v1/deployments/admission",
            Some(ADMIN),
        ),
    )
    .await
    .expect("server admission all-deployments route deadlocked");
    assert_eq!(st, StatusCode::OK, "{all}");
    assert_eq!(all["independent_only"], true);

    // Zero SQLite writes: expired drain intent stays untouched, zero events appended,
    // ledger epoch unchanged.
    let (cursor_after, ledger_after, completed_after) = {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let seq: i64 = conn
            .query_row(
                "SELECT COALESCE((SELECT seq FROM sqlite_sequence WHERE name='management_events'),0)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let ledger: i64 = conn
            .query_row(
                "SELECT epoch FROM resource_ledger_meta WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let completed: Option<i64> = conn
            .query_row(
                "SELECT completed_at_ms FROM host_drain_intents WHERE host_id=?1 AND drain_key='expired-drain'",
                [&host_name],
                |r| r.get(0),
            )
            .unwrap();
        (seq, ledger, completed)
    };
    assert_eq!(cursor_before, cursor_after);
    assert_eq!(ledger_before, ledger_after);
    assert!(
        completed_after.is_none(),
        "GET admission must not expire host_drain_intents"
    );
}
