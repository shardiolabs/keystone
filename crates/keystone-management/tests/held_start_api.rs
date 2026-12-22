//! ADR 0047: Standalone held-start HTTP management boundary, auth/desktop-grant
//! boundary, no-execution sentinels, Stop/cleanup availability, exact-snapshot
//! check, durable audit-before-release, and router HTTP 409 `startup_held`.
//!
//! Tagged: T08, T14, T15, T16, T21, T23, T24, T30.
//! CPU and Fake-engine tests only; not live qualification.

use axum::{
    body::{to_bytes, Body},
    extract::connect_info::MockConnectInfo,
    http::{header, Method, Request, StatusCode},
    Router,
};
use keystone_controller::{
    coordinator::{
        CoordinatorError, CoordinatorOptions, EngineBindings, ObservationFuture, OwnedCoordinator,
        ServiceObservation,
    },
    installation_gate::EmbeddedInstallations,
    ownership::SharedCoordinatorState,
    CoordinatorLifecycle, OwnedCoordinatorState,
};
use keystone_domain::hold::{HoldGate, HoldRole, RESUME_SNAPSHOT_CHANGED_CODE, STARTUP_HELD_CODE};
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
    inference_router: Router,
    hold: Arc<HoldGate>,
    source_calls: Arc<AtomicUsize>,
    engine_calls: Arc<AtomicUsize>,
    owner: SharedCoordinatorState,
    host_doc: Arc<std::sync::RwLock<Value>>,
    deployment_id: String,
    fence: keystone_store::lifecycle::DeploymentFence,
    revision: i64,
}

async fn held_harness() -> Harness {
    let f = fixture::owned_source().await;
    let dir = tempfile::tempdir_in(std::env::var_os("HOME").unwrap()).unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.path().join("srv.sqlite3");
    std::fs::copy(f.dir.path().join("srv.sqlite3"), &path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let owner = Arc::new(Mutex::new(OwnedCoordinatorState::open(dir.path()).unwrap()));
    let hold = HoldGate::held(HoldRole::Standalone);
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
            hold: hold.clone(),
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
            check_sources: Arc::new(SpySources(source_calls.clone())),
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
    let revision = owner
        .lock()
        .unwrap()
        .store()
        .current_revision(&f.fence.deployment_id)
        .unwrap()
        .unwrap();
    Harness {
        _dir: dir,
        _worker: worker,
        router,
        inference_router,
        hold,
        source_calls,
        engine_calls,
        owner,
        host_doc,
        deployment_id: f.fence.deployment_id.clone(),
        fence: f.fence.clone(),
        revision,
    }
}

async fn send_json(
    router: &Router,
    method: Method,
    uri: &str,
    auth: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = auth {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let req_body = if let Some(v) = body {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        Body::from(v.to_string())
    } else {
        Body::empty()
    };
    let mut req = builder.body(req_body).unwrap();
    let peer: SocketAddr = "127.0.0.1:41000".parse().unwrap();
    req.extensions_mut().insert(MockConnectInfo(ManagementPeer {
        peer,
        local: Some("127.0.0.1:8080".parse().unwrap()),
    }));
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

// T08 T14 T15 T16 T24 T30: Held standalone refuses effectful starts/parks/checks/inference
// with HTTP 409 startup_held (retryable: false), keeps Stop/admission working, enforces
// exact-snapshot match, audits before releasing, and releases cleanly on Resume.
#[tokio::test]
async fn held_standalone_gates_effects_enforces_snapshot_and_audits_resume() {
    let h = held_harness().await;

    // 1. Hold status exposes boot_id, held=true, hold_revision=1, sha256 fingerprint.
    let (st, hold_view) = send_json(
        &h.router,
        Method::GET,
        "/management/v1/hold",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "hold_view={hold_view}");
    assert_eq!(hold_view["held"], true);
    assert_eq!(hold_view["role"], "standalone");
    assert_eq!(hold_view["hold_revision"], 1);
    let fp = hold_view["snapshot_fingerprint"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(fp.starts_with("sha256:"));

    // 2. Effectful actions (start, park, preinitialize, start --evict) refuse 409 startup_held.
    for (idx, action_body) in [
        json!({"expected_revision": h.revision, "action": "start", "deadline_ms": 60_000}),
        json!({"expected_revision": h.revision, "action": "park", "deadline_ms": 60_000}),
        json!({"expected_revision": h.revision, "action": "preinitialize", "deadline_ms": 60_000}),
        json!({"expected_revision": h.revision, "action": "start", "deadline_ms": 60_000, "evict": true}),
    ]
    .into_iter()
    .enumerate()
    {
        let mut req = Request::builder()
            .method(Method::POST)
            .uri(format!("/management/v1/deployments/{}/actions", h.deployment_id))
            .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header("idempotency-key", format!("held-act-{idx}"))
            .body(Body::from(action_body.to_string()))
            .unwrap();
        req.extensions_mut().insert(MockConnectInfo(ManagementPeer {
            peer: "127.0.0.1:41001".parse().unwrap(),
            local: Some("127.0.0.1:8080".parse().unwrap()),
        }));
        let resp = h.router.clone().oneshot(req).await.unwrap();
        let st = resp.status();
        let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        let val: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(st, StatusCode::CONFLICT, "action {idx} body={val}");
        assert_eq!(val["error"]["code"], STARTUP_HELD_CODE);
        assert_eq!(val["error"]["retryable"], false);
    }

    // 3. Stop remains available while held AND invalidates an active prepare seal.
    h.hold
        .prepare_seal("prep-stop", h.hold.boot_id(), 1, &fp, &fp, i64::MAX, 1_000)
        .unwrap();
    assert!(h.hold.is_sealed(1_000));
    let mut stop_req = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "/management/v1/deployments/{}/actions",
            h.deployment_id
        ))
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("idempotency-key", "held-stop-1")
        .body(Body::from(
            json!({"expected_revision": h.revision, "action": "stop", "deadline_ms": 60_000})
                .to_string(),
        ))
        .unwrap();
    stop_req
        .extensions_mut()
        .insert(MockConnectInfo(ManagementPeer {
            peer: "127.0.0.1:41002".parse().unwrap(),
            local: Some("127.0.0.1:8080".parse().unwrap()),
        }));
    let stop_resp = h.router.clone().oneshot(stop_req).await.unwrap();
    assert!(
        stop_resp.status().is_success() || stop_resp.status() == StatusCode::CONFLICT,
        "stop must not fail with startup_held: {}",
        stop_resp.status()
    );
    assert!(
        !h.hold.is_sealed(1_000),
        "Stop must invalidate active prepare seal"
    );

    // 4. Read-only admission query remains available and reports startup_held.
    let (st, adm) = send_json(
        &h.router,
        Method::GET,
        &format!("/management/v1/deployments/{}/admission", h.deployment_id),
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "admission={adm}");
    assert_eq!(adm["reason"], STARTUP_HELD_CODE);

    // 5. Inference router authenticates normally (401 on bad key) then refuses 409 startup_held.
    let bad_inf = Request::builder()
        .method(Method::POST)
        .uri("/v1/chat/completions")
        .header(header::AUTHORIZATION, "Bearer wrong-key")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"model": "demo", "messages": [{"role": "user", "content": "hi"}]}).to_string(),
        ))
        .unwrap();
    let bad_resp = h.inference_router.clone().oneshot(bad_inf).await.unwrap();
    assert_eq!(bad_resp.status(), StatusCode::UNAUTHORIZED);

    let route_model = h
        .owner
        .lock()
        .unwrap()
        .store()
        .effective_routes(&h.deployment_id)
        .unwrap()
        .into_iter()
        .next()
        .expect("fixture has at least one route");
    let good_inf = Request::builder()
        .method(Method::POST)
        .uri("/v1/chat/completions")
        .header(header::AUTHORIZATION, format!("Bearer {INFERENCE}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"model": route_model, "messages": [{"role": "user", "content": "hi"}]})
                .to_string(),
        ))
        .unwrap();
    let inf_resp = h.inference_router.clone().oneshot(good_inf).await.unwrap();
    let inf_status = inf_resp.status();
    let inf_body: Value =
        serde_json::from_slice(&to_bytes(inf_resp.into_body(), 1 << 20).await.unwrap()).unwrap();
    assert_eq!(inf_status, StatusCode::CONFLICT, "inf_body={inf_body}");
    assert_eq!(inf_body["code"], STARTUP_HELD_CODE);
    assert_eq!(inf_body["retryable"], false);

    // Zero engine or source provider calls occurred while held.
    assert_eq!(h.engine_calls.load(Ordering::SeqCst), 0);
    assert_eq!(h.source_calls.load(Ordering::SeqCst), 0);

    // 6. Mismatched --snapshot refuses 409 resume_snapshot_changed and leaves role held.
    let (st, mismatch) = send_json(
        &h.router,
        Method::POST,
        "/management/v1/resume",
        Some(ADMIN),
        Some(json!({"snapshot": "sha256:0000000000000000000000000000000000000000000000000000000000000000"})),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "mismatch={mismatch}");
    assert_eq!(mismatch["error"]["code"], RESUME_SNAPSHOT_CHANGED_CODE);
    assert_eq!(mismatch["error"]["retryable"], false);
    assert!(h.hold.is_held());

    // 7. Matching --snapshot writes audit event and releases hold.
    let (st, receipt) = send_json(
        &h.router,
        Method::POST,
        "/management/v1/resume",
        Some(ADMIN),
        Some(json!({"snapshot": fp, "request_id": "resume-exact-1"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "receipt={receipt}");
    assert_eq!(receipt["held"], false);
    assert_eq!(receipt["already_resumed"], false);
    assert_eq!(receipt["snapshot_checked"], true);
    assert_eq!(receipt["all_hosts_acknowledged"], true);
    assert_eq!(receipt["request_id"], "resume-exact-1");
    assert_eq!(receipt["resumed_by"], "admin");
    assert!(!h.hold.is_held());

    // Durable audit event recorded in store AND cleanly projected over
    // GET /management/v1/events without failing the stream.
    let events = h
        .owner
        .lock()
        .unwrap()
        .store()
        .events_after(None, 50)
        .unwrap();
    assert!(
        events
            .events
            .iter()
            .any(|e| e.kind == "role_hold_resumed" && e.payload_json.contains("resume-exact-1")),
        "expected role_hold_resumed audit event in {:?}",
        events.events
    );
    let mut sse_req = Request::builder()
        .method(Method::GET)
        .uri("/management/v1/events")
        .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
        .header(header::ACCEPT, "text/event-stream")
        .body(Body::empty())
        .unwrap();
    sse_req
        .extensions_mut()
        .insert(MockConnectInfo(ManagementPeer {
            peer: "127.0.0.1:41009".parse().unwrap(),
            local: Some("127.0.0.1:8080".parse().unwrap()),
        }));
    let sse_resp = h.router.clone().oneshot(sse_req).await.unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let mut sse_body = sse_resp.into_body();
    let mut collected = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(
            Duration::from_millis(200),
            http_body_util::BodyExt::frame(&mut sse_body),
        )
        .await
        {
            Ok(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    collected.push_str(&String::from_utf8_lossy(data));
                    if collected.contains("event: role_hold_resumed")
                        || collected.contains("management_stream_error")
                    {
                        break;
                    }
                }
            }
            _ => break,
        }
    }
    assert!(
        !collected.contains("management_stream_error"),
        "SSE stream emitted error: {collected}"
    );
    assert!(
        collected.contains("event: role_hold_resumed") && collected.contains("resume-exact-1"),
        "SSE stream missing role_hold_resumed: {collected}"
    );

    // 8. Second Resume returns already_resumed=true.
    let (st, second) = send_json(
        &h.router,
        Method::POST,
        "/management/v1/resume",
        Some(ADMIN),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(second["already_resumed"], true);
}

// T21 T23: Auth boundary for /management/v1/hold and /management/v1/resume:
// admin token and signed-in browser session are allowed; ALL desktop grant scopes
// (read, operate, manage) are refused HTTP 403 desktop_scope_refused; inference
// key and unauthenticated callers are refused HTTP 401 unauthenticated.
#[tokio::test]
async fn resume_refuses_desktop_grants_and_inference_keys_but_allows_browser_session() {
    let h = held_harness().await;

    // Unauthenticated & inference key -> 401.
    for auth in [None, Some(INFERENCE)] {
        for (method, path) in [
            (Method::GET, "/management/v1/hold"),
            (Method::POST, "/management/v1/resume"),
        ] {
            let (st, body) = send_json(&h.router, method, path, auth, None).await;
            assert_eq!(st, StatusCode::UNAUTHORIZED, "body={body}");
            assert_eq!(body["error"]["code"], "unauthenticated");
        }
    }

    // All three desktop grant scopes -> 403 desktop_scope_refused.
    for (idx, scope) in ["read", "operate", "manage"].into_iter().enumerate() {
        let (ist, issued) = send_json(
            &h.router,
            Method::POST,
            "/management/v1/desktop/grants",
            Some(ADMIN),
            Some(json!({"name": format!("desk-{idx}"), "scope": scope})),
        )
        .await;
        assert_eq!(ist, StatusCode::CREATED, "issue grant={issued}");
        let token = issued["token"].as_str().unwrap();
        for (method, path, body) in [
            (Method::GET, "/management/v1/hold", None),
            (Method::POST, "/management/v1/resume", Some(json!({}))),
        ] {
            let (st, resp) = send_json(&h.router, method, path, Some(token), body).await;
            assert_eq!(st, StatusCode::FORBIDDEN, "scope={scope} resp={resp}");
            assert_eq!(resp["error"]["code"], "desktop_scope_refused");
        }
    }
    assert!(h.hold.is_held(), "desktop grants must never release hold");

    // Signed-in browser session cookie (with X-Keystone-UI + Origin) CAN inspect and Resume.
    let (lst, link) = send_json(
        &h.router,
        Method::POST,
        "/management/v1/ui/sign-in-links",
        Some(ADMIN),
        None,
    )
    .await;
    assert_eq!(lst, StatusCode::CREATED, "link={link}");
    let mut exchange = Request::builder()
        .method(Method::POST)
        .uri("/management/v1/ui/sessions")
        .header(header::HOST, "127.0.0.1:8080")
        .header(header::ORIGIN, "http://127.0.0.1:8080")
        .header("x-keystone-ui", "1")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({"token": link["token"]}).to_string()))
        .unwrap();
    exchange
        .extensions_mut()
        .insert(MockConnectInfo(ManagementPeer {
            peer: "127.0.0.1:41010".parse().unwrap(),
            local: Some("127.0.0.1:8080".parse().unwrap()),
        }));
    let ex_resp = h.router.clone().oneshot(exchange).await.unwrap();
    assert_eq!(ex_resp.status(), StatusCode::CREATED);
    let cookie = ex_resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    let mut resume_req = Request::builder()
        .method(Method::POST)
        .uri("/management/v1/resume")
        .header(header::HOST, "127.0.0.1:8080")
        .header(header::ORIGIN, "http://127.0.0.1:8080")
        .header("x-keystone-ui", "1")
        .header(header::COOKIE, &cookie)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .unwrap();
    resume_req
        .extensions_mut()
        .insert(MockConnectInfo(ManagementPeer {
            peer: "127.0.0.1:41011".parse().unwrap(),
            local: Some("127.0.0.1:8080".parse().unwrap()),
        }));
    let resp = h.router.clone().oneshot(resume_req).await.unwrap();
    let st = resp.status();
    let val: Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), 1 << 20).await.unwrap()).unwrap();
    assert_eq!(st, StatusCode::OK, "browser resume val={val}");
    assert_eq!(val["held"], false);
    assert!(val["resumed_by"]
        .as_str()
        .unwrap()
        .starts_with("ui_session:"));
    assert!(!h.hold.is_held());
}

// T24 (ADR 0047 I3): Standalone GET /management/v1/hold populates
// registration_match from the embedded host's registered profiles (`mismatch`
// when registered executable/fingerprint differs, `match` when it matches, and
// `missing` when the profile is absent — never unconditionally `missing`).
#[tokio::test]
async fn standalone_hold_view_computes_registration_match_from_embedded_host() {
    let h = held_harness().await;
    // Queue a planned Initialize run so waiting_effects carries a row for the
    // fixture deployment whose frozen profile is `/bin/true (qualification-fake-v1)`.
    {
        let owner = h.owner.lock().unwrap();
        owner
            .store()
            .accept_start(owner.session(), &h.fence, 1_900, 1_900 + 60_000)
            .expect("planned initialize run accepted");
    }
    let query_match = || async {
        let (st, hold_view) = send_json(
            &h.router,
            Method::GET,
            "/management/v1/hold",
            Some(ADMIN),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "hold_view={hold_view}");
        hold_view["waiting_effects"]
            .as_array()
            .unwrap()
            .iter()
            .find(|w| w["deployment_id"].as_str() == Some(h.deployment_id.as_str()))
            .expect("expected waiting_effects row for queued initialize")["registration_match"]
            .as_str()
            .map(str::to_owned)
    };

    // 1. Default golden host doc has a different executable/fingerprint -> `mismatch`.
    assert_eq!(query_match().await.as_deref(), Some("mismatch"));

    // 2. Matching executable + build_fingerprint on standalone host doc -> `match`.
    {
        let mut doc = h.host_doc.write().unwrap();
        let profiles = doc["runtime_profiles"].as_object_mut().unwrap();
        for profile in profiles.values_mut() {
            profile["executable"] = json!("/bin/true");
            profile["build_fingerprint"] = json!("qualification-fake-v1");
        }
    }
    assert_eq!(query_match().await.as_deref(), Some("match"));

    // 3. Profile removed from standalone host doc -> `missing`.
    {
        let mut doc = h.host_doc.write().unwrap();
        doc["runtime_profiles"] = json!({});
    }
    assert_eq!(query_match().await.as_deref(), Some("missing"));
}

// T14 T24 (ADR 0047 N3, I4): Deploying against a boot-deferred `held:unprobed`
// profile is refused HTTP 409 `startup_held` so the placeholder never freezes
// into a revision; accepting a valid deployment invalidates any active prepare
// seal.
#[tokio::test]
async fn deploy_against_unprobed_held_profile_is_refused_and_config_accept_invalidates_seal() {
    let h = held_harness().await;
    let golden: Value = serde_json::from_str(include_str!(
        "../../keystone-config/tests/fixtures/effective-vllm-golden.json"
    ))
    .unwrap();
    let mut dep = golden["input"]["deployment"].clone();
    dep["name"] = json!("fresh-held-dep");
    dep["routes"] = json!(["fresh-held-route"]);

    // 1. Mark standalone host profile as `held:unprobed` -> deploy refused 409 startup_held.
    let saved_profiles = {
        let mut doc = h.host_doc.write().unwrap();
        let saved = doc["runtime_profiles"].clone();
        for profile in doc["runtime_profiles"]
            .as_object_mut()
            .unwrap()
            .values_mut()
        {
            profile["build_fingerprint"] = json!("held:unprobed");
        }
        saved
    };
    let send_deploy = |key: &str, dep_val: &Value| {
        let router = h.router.clone();
        let body = json!({"config": dep_val, "activate": false}).to_string();
        let key = key.to_owned();
        async move {
            let mut req = Request::builder()
                .method(Method::POST)
                .uri("/management/v1/deployments")
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header("idempotency-key", key)
                .body(Body::from(body))
                .unwrap();
            req.extensions_mut().insert(MockConnectInfo(ManagementPeer {
                peer: "127.0.0.1:41022".parse().unwrap(),
                local: Some("127.0.0.1:8080".parse().unwrap()),
            }));
            let resp = router.oneshot(req).await.unwrap();
            let st = resp.status();
            let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
            let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            (st, val)
        }
    };
    let (st, refused) = send_deploy("deploy-unprobed-1", &dep).await;
    assert_eq!(st, StatusCode::CONFLICT, "refused={refused}");
    assert_eq!(refused["error"]["code"], STARTUP_HELD_CODE);
    assert_eq!(refused["error"]["retryable"], false);

    // 2. Restore real fingerprints, seal hold gate, deploy -> accepted and seal invalidated!
    {
        let mut doc = h.host_doc.write().unwrap();
        doc["runtime_profiles"] = saved_profiles;
    }
    let now = keystone_protocol::now_unix_ms();
    h.hold
        .prepare_seal(
            "prep-deploy",
            h.hold.boot_id(),
            1,
            "sha256:abc",
            "sha256:abc",
            now + 30_000,
            now,
        )
        .unwrap();
    assert!(h.hold.is_sealed(now));
    let (st2, accepted) = send_deploy("deploy-probed-2", &dep).await;
    assert_eq!(st2, StatusCode::ACCEPTED, "accepted={accepted}");
    assert!(
        !h.hold.is_sealed(now),
        "accepting a deployment configuration must invalidate active prepare seal"
    );
}
