//! ADR 0051: Engine filesystem isolation status projection across management
//! snapshots and ADR 0046 desktop status (`capabilities.engine_isolation`,
//! allowlisted `isolation` summaries, `not_recorded` when receipt absent,
//! `restart_required` when requested differs from effective, fixed summary
//! `"Files confined; network allowed; kernel cache shared"`, zero path/key leaks).
//!
//! Tagged: T37, T59.
//! CPU, SQLite and Fake-engine tests only; not hardware qualification.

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
    OwnedCoordinatorState,
};
use keystone_domain::engine_isolation::{
    EngineIsolationMode, IsolationReceipt, FILES_CONFINED_SUMMARY, LANDLOCK_HANDLED_ACCESS_FS_ABI3,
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
use serde_json::{json, Value};
use std::{
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    sync::{Arc, Mutex},
    time::Duration,
};
use tower::ServiceExt;

const ADMIN: &str = "management-credential-012345678901234567890";
const INFERENCE: &str = "inference-credential-0123456789012345678901";

struct FixedObservation(Vec<keystone_domain::resources::MemoryObservation>);
impl ServiceObservation for FixedObservation {
    fn observe(&self, _: String) -> ObservationFuture {
        let values = self.0.clone();
        Box::pin(async move { Ok(values) })
    }
}

struct EmptySources;
impl SourceProvider for EmptySources {
    fn pin_and_size(&self, _: &HostTarget, _: Vec<String>) -> PinFuture {
        Box::pin(async { Ok(Vec::new()) })
    }
}

async fn get_json(router: &Router, path: &str) -> (StatusCode, Value) {
    let peer: SocketAddr = "127.0.0.1:41010".parse().unwrap();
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
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
async fn snapshot_and_desktop_status_project_isolation_files_not_recorded_and_restart_required() {
    let f = fixture::owned_source().await;
    let dir = tempfile::tempdir_in(std::env::var_os("HOME").unwrap()).unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.path().join("srv.sqlite3");
    std::fs::copy(f.dir.path().join("srv.sqlite3"), &path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let owner: SharedCoordinatorState =
        Arc::new(Mutex::new(OwnedCoordinatorState::open(dir.path()).unwrap()));
    let clock: keystone_controller::coordinator::ServiceClock =
        Arc::new(|| Ok(keystone_protocol::now_unix_ms()));
    let worker = OwnedCoordinator::spawn_resolved(
        owner.clone(),
        Arc::new(FixedObservation(f.observations.clone())),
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
    let host_doc = Arc::new(std::sync::RwLock::new(document["input"]["host"].clone()));
    let configuration = Arc::new(
        SharedConfigurationSource::new_shared(owner.clone(), host_doc.clone(), "owner").unwrap(),
    );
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
            check_sources: Arc::new(EmptySources),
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

    // Prepare a live runtime binding on the fixture's deployment with `files` requested in config.
    let (dep_id, binding_id) = {
        let guard = owner.lock().unwrap();
        let snap = guard.store().snapshot().unwrap();
        let dep = &snap.deployments[0];
        let dep_id = dep.id.clone();
        let conn = rusqlite::Connection::open(&path).unwrap();
        // Flip the effective snapshot's `engine_isolation` to `files` (deployment source).
        let eff_json: String = conn
            .query_row(
                "SELECT effective_json FROM effective_revisions WHERE deployment_id = ?1 ORDER BY revision DESC LIMIT 1",
                [&dep_id],
                |r| r.get(0),
            )
            .unwrap();
        let mut eff_val: Value = serde_json::from_str(&eff_json).unwrap();
        eff_val["engine_isolation"] = json!("files");
        eff_val["engine_isolation_source"] = json!("deployment");
        conn.execute(
            "UPDATE effective_revisions SET effective_json = ?1 WHERE deployment_id = ?2",
            rusqlite::params![serde_json::to_string(&eff_val).unwrap(), &dep_id],
        )
        .unwrap();
        conn.execute(
            "UPDATE deployment_instances SET observed_state = 'ready' WHERE deployment_id = ?1 AND instance_index = 0",
            [&dep_id],
        )
        .unwrap();
        let binding_id = "iso-binding-1".to_owned();
        conn.execute(
            "INSERT INTO runtime_bindings (id, deployment_id, instance_index, revision, incarnation, ownership, binding_json, identities_json, state)
             VALUES (?1, ?2, 0, 1, 'inc-iso-1', 'managed', '{}', '[]', 'live')",
            rusqlite::params![&binding_id, &dep_id],
        )
        .unwrap();
        (dep_id, binding_id)
    };

    // 1. Live binding with NO receipt -> `effective: "not_recorded"`, `restart_required: true`, NO summary!
    let (status, snap) = get_json(&router, "/management/v1/snapshot").await;
    assert_eq!(status, StatusCode::OK);
    let inst_iso = &snap["deployments"][0]["instances"][0]["isolation"];
    assert_eq!(inst_iso["requested"], "files");
    assert_eq!(inst_iso["source"], "deployment");
    assert_eq!(inst_iso["effective"], "not_recorded");
    assert_eq!(inst_iso["restart_required"], true);
    assert!(inst_iso.get("summary").is_none());

    let (status, desktop) = get_json(&router, "/management/v1/desktop/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(desktop["capabilities"]["engine_isolation"], true);
    assert_eq!(
        desktop["deployments"][0]["instances"][0]["isolation"]["effective"],
        "not_recorded"
    );

    // 2. Record a verified `Files` receipt -> `effective: "files"`, ABI/rights/digest, exact fixed summary, `restart_required: false`.
    let digest = format!("sha256:{}", "a".repeat(64));
    {
        let guard = owner.lock().unwrap();
        guard
            .store()
            .record_launch_isolation_receipt(
                &binding_id,
                &IsolationReceipt {
                    mode: EngineIsolationMode::Files,
                    landlock_abi: Some(5),
                    handled_access_fs: Some(LANDLOCK_HANDLED_ACCESS_FS_ABI3),
                    policy_digest: Some(digest.clone()),
                },
                2_000,
            )
            .unwrap();
    }
    let (status, desktop) = get_json(&router, "/management/v1/desktop/status").await;
    assert_eq!(status, StatusCode::OK);
    let d_iso = &desktop["deployments"][0]["instances"][0]["isolation"];
    assert_eq!(d_iso["requested"], "files");
    assert_eq!(d_iso["source"], "deployment");
    assert_eq!(d_iso["effective"], "files");
    assert_eq!(d_iso["landlock_abi"], 5);
    let rights = d_iso["handled_rights"].as_array().unwrap();
    assert_eq!(rights.len(), 15);
    assert!(rights.iter().any(|r| r == "truncate"));
    assert_eq!(d_iso["policy_digest"], digest);
    assert_eq!(d_iso["restart_required"], false);
    assert_eq!(d_iso["summary"], FILES_CONFINED_SUMMARY);

    // Zero private paths, env, or secrets leaked in desktop projection.
    let desktop_raw = serde_json::to_string(&desktop).unwrap();
    assert!(!desktop_raw.contains(ADMIN));
    assert!(!desktop_raw.contains(INFERENCE));
    assert!(!desktop_raw.contains("/srv/models"));
    assert!(!desktop_raw.contains(&dir.path().to_string_lossy().to_string()));

    // 3. Record an `Off` receipt while deployment requests `Files` -> `effective: "off"`, `restart_required: true`, NO summary!
    {
        let guard = owner.lock().unwrap();
        guard
            .store()
            .record_launch_isolation_receipt(
                &binding_id,
                &IsolationReceipt {
                    mode: EngineIsolationMode::Off,
                    landlock_abi: None,
                    handled_access_fs: None,
                    policy_digest: None,
                },
                3_000,
            )
            .unwrap();
    }
    let (status, snap) = get_json(&router, "/management/v1/snapshot").await;
    assert_eq!(status, StatusCode::OK);
    let off_iso = &snap["deployments"][0]["instances"][0]["isolation"];
    assert_eq!(off_iso["requested"], "files");
    assert_eq!(off_iso["effective"], "off");
    assert_eq!(off_iso["restart_required"], true);
    assert!(off_iso.get("summary").is_none());
    let _ = dep_id;

    worker.shutdown().await.unwrap();
}
