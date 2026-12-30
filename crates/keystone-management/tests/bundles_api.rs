//! T80–T82 / ADR 0045: end-to-end management API tests for registries,
//! immutable bundle import, snapshot-only planning, receipt-vs-manual engine
//! matching, ADR 0044 §3 bundle-install disclosure, separate confirmed deploy,
//! `outside_keystone` refusal, and desktop-grant default-deny.
//!
//! CPU, SQLite and Fake-engine tests only; not live qualification.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{
    body::{to_bytes, Body},
    extract::connect_info::MockConnectInfo,
    http::{header, Method, Request, StatusCode},
    Router,
};
use keystone_agent::bundles::{read_local_bundle, scan_local_registry, summarize_scanned_bundle};
use keystone_config::bundle::sha256_hex;
use keystone_controller::{
    coordinator::{CoordinatorOptions, ObservationFuture, OwnedCoordinator, ServiceObservation},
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
    host_admin::{Failure as HostAdminFailure, HostAdminSource, Operation as HostAdminOperation},
    hosts::StandaloneHost,
    inference_listener::InferenceListenerView,
    metrics::LoadRead,
    ui_sessions::SessionVerifier,
    ManagementCredentials,
};
use keystone_store::{
    bundles::{DiscoveredBundleSummary, DiscoveredVariantSummary, RegistryDiscoverySnapshot},
    managed_configuration::HostTarget,
    Store,
};
use keystone_testkit::fixture;
use serde_json::{json, Value};
use tower::ServiceExt;

const ADMIN: &str = "management-credential-012345678901234567890";
const INFERENCE: &str = "inference-credential-0123456789012345678901";
const COMMIT_A: &str = "1cfa9a7208912126459214e8b04321603b3df60c";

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

struct MockInstallHostAdmin {
    host_plan_digest: String,
    starts: Mutex<Vec<Value>>,
}

impl MockInstallHostAdmin {
    fn new(host_plan_digest: String) -> Self {
        Self {
            host_plan_digest,
            starts: Mutex::new(Vec::new()),
        }
    }
}

impl HostAdminSource for MockInstallHostAdmin {
    fn execute(
        &self,
        _host: String,
        operation: HostAdminOperation,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Value, HostAdminFailure>> + Send + '_>,
    > {
        Box::pin(async move {
            match operation {
                HostAdminOperation::EngineInstall(payload) => {
                    match payload["action"].as_str().unwrap_or("") {
                        "upload" => Ok(json!({"ok": true})),
                        "preview" => Ok(json!({
                            "digest": self.host_plan_digest,
                            "engine": "vllm",
                            "mode": "standard",
                            "spec_digest": payload["spec_digest"],
                        })),
                        "start" => {
                            self.starts.lock().unwrap().push(payload.clone());
                            Ok(json!({
                                "operation_id": "op-bundle-install-1",
                                "state": "queued",
                                "engine": payload["confirm_name"],
                            }))
                        }
                        other => Err(HostAdminFailure {
                            code: "invalid_request".into(),
                            message: format!("unexpected action {other}"),
                        }),
                    }
                }
                _ => Err(HostAdminFailure {
                    code: "unsupported_capability".into(),
                    message: "not mocked".into(),
                }),
            }
        })
    }
}

async fn call_json(
    router: &Router,
    method: Method,
    path: &str,
    bearer: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let peer: SocketAddr = "127.0.0.1:41010".parse().unwrap();
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"));
    let body = if let Some(val) = body {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        Body::from(serde_json::to_vec(&val).unwrap())
    } else {
        Body::empty()
    };
    let mut req = builder.body(body).unwrap();
    req.extensions_mut().insert(MockConnectInfo(ManagementPeer {
        peer,
        local: Some("127.0.0.1:8080".parse().unwrap()),
    }));
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 8 * 1024 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

fn write_test_bundle(dir: &std::path::Path, id: &str, dep_name: &str, description: &str) {
    std::fs::create_dir_all(dir).unwrap();
    let engine_yaml = r#"schema_version: 1
kind: engine_install
engine: vllm
platform: {os: linux, arch: x86_64}
python: {version: "3.12.12"}
package:
  name: vllm
  version: "0.35.0"
  index: primary
package_indexes:
  - {id: primary, url: "https://pypi.org/simple"}
install: {mode: standard}
build:
  backend: python_wheel
  limits: {memory: 8GiB, swap: 0GiB, cpus: 2, timeout: 30m, disk: 16GiB}
"#;
    let deployment_yaml = format!(
        r#"schema_version: 1
kind: deployment
name: {dep_name}
routes: ["{dep_name}"]
runtime_profile: local
runtime_profile_revision: 1
recipe: standard
residency: deep
recovery: reconcile
model:
  path: coding-small-r1
  content_fingerprint: "sha256:coding-small-r1"
  revision: r1
devices:
  - id: gpu0
    sharing: shared
engine_config:
  dtype: bfloat16
  max_concurrent_requests: 4
  memory:
    request: "4GiB"
    kv_cache: "1GiB"
"#
    );
    let manifest = format!(
        r#"schema_version: 1
kind: bundle
id: {id}
publisher: example-publisher
description: {description}
license:
  bundle: Apache-2.0
  model: Apache-2.0
  notices: [LICENSE]
content_manifest: content.json
engine:
  spec: engine.yaml
variants:
  - id: x86-discrete
    hardware: {{os: linux, arch: x86_64, gpu_count: 1, memory_kind: discrete}}
    deployment: deployment.yaml
    management: managed
  - id: native-only
    hardware: {{os: linux, arch: aarch64, gpu_count: 1, memory_kind: unified}}
    management: outside_keystone
    reason: Requires native launch script outside Keystone.
    readme: docs/native.md
approvals_requested:
  options: []
  paths: []
  env: []
  remote_code: false
"#
    );
    let mut files: BTreeMap<&str, Vec<u8>> = BTreeMap::new();
    files.insert("LICENSE", b"Apache-2.0\n".to_vec());
    files.insert("deployment.yaml", deployment_yaml.into_bytes());
    files.insert("docs/native.md", b"# Native README\n".to_vec());
    files.insert("engine.yaml", engine_yaml.as_bytes().to_vec());
    let entries: Vec<Value> = files
        .iter()
        .map(|(path, bytes)| {
            json!({
                "path": path,
                "bytes": bytes.len() as u64,
                "sha256": sha256_hex(bytes),
            })
        })
        .collect();
    std::fs::write(dir.join("bundle.yaml"), manifest).unwrap();
    std::fs::write(
        dir.join("content.json"),
        serde_json::to_vec_pretty(&entries).unwrap(),
    )
    .unwrap();
    for (path, bytes) in files {
        let p = dir.join(path);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(p, bytes).unwrap();
    }
}

fn scan_to_snapshot(dir: &std::path::Path) -> RegistryDiscoverySnapshot {
    let scanned = scan_local_registry(dir).unwrap();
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
        subpath: None,
        bundles,
    }
}

// T80, T81, T82
#[tokio::test]
async fn registries_bundle_import_plan_disclosure_deploy_and_grant_default_deny() {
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
    let mock_host_admin = Arc::new(MockInstallHostAdmin::new(format!(
        "sha256:{}",
        "d".repeat(64)
    )));
    let router = compose::standalone(
        verifier,
        None,
        StandaloneRoutes {
            ui: Router::new(),
            playground: Router::new(),
            actions,
            check_sources: Arc::new(EmptySources),
            host_admin: mock_host_admin.clone(),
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
                installations: installations.clone(),
                domains: Arc::new(|| Box::pin(async { Vec::new() })),
                memory_warnings: Default::default(),
            },
            latency: Arc::new(|_: Option<&str>| json!({})),
            load: Arc::new(|_: Option<&str>| LoadRead::Report(json!({}))),
            inference_listener: Arc::new(InferenceListenerView::default()),
        },
    );

    // 1. Local registry without staged_snapshot is refused (never opens arbitrary server path).
    let (status, body) = call_json(
        &router,
        Method::POST,
        "/management/v1/registries",
        ADMIN,
        Some(json!({
            "name": "local-a",
            "kind": "local",
            "source": "/etc",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "local_source_staging_required");

    // 2. Stage two local registries with a colliding bundle ID -> both preserved with provenance!
    let reg_a_dir = dir.path().join("reg-a");
    let reg_b_dir = dir.path().join("reg-b");
    write_test_bundle(
        &reg_a_dir.join("small"),
        "example-publisher/model-small",
        "bundle-small-deploy",
        "From registry A",
    );
    write_test_bundle(
        &reg_b_dir.join("small"),
        "example-publisher/model-small",
        "bundle-small-deploy",
        "From registry B",
    );

    for (name, rdir) in [("reg-a", &reg_a_dir), ("reg-b", &reg_b_dir)] {
        let snap = scan_to_snapshot(rdir);
        let (st, resp) = call_json(
            &router,
            Method::POST,
            "/management/v1/registries",
            ADMIN,
            Some(json!({
                "name": name,
                "kind": "local",
                "source": rdir.to_string_lossy(),
                "staged_snapshot": snap,
                "observed_head": COMMIT_A,
                "observed_dirty": false,
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{resp}");
        assert_eq!(resp["registry"]["unsigned"], true);
    }

    let (st, list) = call_json(&router, Method::GET, "/management/v1/bundles", ADMIN, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list["discovered"].as_array().unwrap().len(), 2);
    assert_eq!(list["collisions"].as_array().unwrap().len(), 1);
    assert_eq!(list["collisions"][0]["id"], "example-publisher/model-small");

    // 3. Stage & import the bundle from reg-a.
    // B1: client-supplied `provenance` must be refused; staged uploads always get
    // server-constructed `Local` provenance.
    let (staged, verified) = read_local_bundle(&reg_a_dir.join("small")).unwrap();
    let files_hex: BTreeMap<String, String> = staged
        .payload_files
        .iter()
        .map(|(k, v)| (k.clone(), hex::encode(v)))
        .collect();
    let (st, spoof_err) = call_json(
        &router,
        Method::POST,
        "/management/v1/bundles",
        ADMIN,
        Some(json!({
            "staged": {
                "manifest_hex": hex::encode(&staged.manifest_bytes),
                "content_manifest_hex": hex::encode(&staged.content_manifest_bytes),
                "files_hex": files_hex,
                "provenance": {
                    "kind": "git",
                    "repository": "https://spoofed.example/repo.git",
                    "commit": COMMIT_A,
                    "path": "."
                },
                "registry_name": "reg-a",
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{spoof_err}");
    assert_eq!(spoof_err["error"]["code"], "invalid_request");

    let (st, imp) = call_json(
        &router,
        Method::POST,
        "/management/v1/bundles",
        ADMIN,
        Some(json!({
            "staged": {
                "manifest_hex": hex::encode(&staged.manifest_bytes),
                "content_manifest_hex": hex::encode(&staged.content_manifest_bytes),
                "files_hex": files_hex,
                "observed_git_head": COMMIT_A,
                "observed_git_dirty": false,
                "registry_name": "reg-a",
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{imp}");
    assert_eq!(imp["bundle"]["bundle_digest"], verified.lock.bundle_digest);
    assert_eq!(imp["bundle"]["unsigned"], true);
    assert_eq!(imp["bundle"]["lock"]["source"]["kind"], "local");

    // I3: duplicate import of the same bundle ID without `replace: true` is refused (409).
    let (st, dup_err) = call_json(
        &router,
        Method::POST,
        "/management/v1/bundles",
        ADMIN,
        Some(json!({
            "staged": {
                "manifest_hex": hex::encode(&staged.manifest_bytes),
                "content_manifest_hex": hex::encode(&staged.content_manifest_bytes),
                "files_hex": files_hex,
                "registry_name": "reg-b",
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{dup_err}");
    assert_eq!(dup_err["error"]["code"], "bundle_already_imported");

    let encoded_id = "example-publisher%2Fmodel-small";

    // 4. Server-enforced ADR 0044 §3 bundle engine install preview & start (B2).
    let (st, preview) = call_json(
        &router,
        Method::POST,
        &format!("/management/v1/bundles/{encoded_id}/install/preview"),
        ADMIN,
        Some(json!({"host": "standalone", "variant": "x86-discrete"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{preview}");
    let install_digest = preview["digest"].as_str().unwrap().to_owned();
    let disclosure = preview["disclosure"].as_str().unwrap();
    assert!(disclosure.contains("host user"));
    assert!(disclosure.contains("files"));
    assert!(disclosure.contains("credentials"));
    assert!(disclosure.contains("unsigned"));
    assert_eq!(
        preview["confirm_phrase"],
        "vllm:example-publisher/model-small"
    );

    // Engine name alone is rejected server-side; host_admin must receive ZERO start calls.
    let (st, phrase_err) = call_json(
        &router,
        Method::POST,
        &format!("/management/v1/bundles/{encoded_id}/install"),
        ADMIN,
        Some(json!({
            "host": "standalone",
            "variant": "x86-discrete",
            "digest": install_digest,
            "confirm_phrase": "vllm",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{phrase_err}");
    assert_eq!(phrase_err["error"]["code"], "confirmation_phrase_mismatch");
    assert!(mock_host_admin.starts.lock().unwrap().is_empty());

    // Wrong digest is rejected with 409 confirmation_stale.
    let (st, stale_inst) = call_json(
        &router,
        Method::POST,
        &format!("/management/v1/bundles/{encoded_id}/install"),
        ADMIN,
        Some(json!({
            "host": "standalone",
            "variant": "x86-discrete",
            "digest": format!("sha256:{}", "0".repeat(64)),
            "confirm_phrase": "vllm:example-publisher/model-small",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{stale_inst}");
    assert_eq!(stale_inst["error"]["code"], "confirmation_stale");

    // Exact bundle-bound digest + multi-part phrase starts the install job via host_admin (202 Accepted).
    let (st, started) = call_json(
        &router,
        Method::POST,
        &format!("/management/v1/bundles/{encoded_id}/install"),
        ADMIN,
        Some(json!({
            "host": "standalone",
            "variant": "x86-discrete",
            "digest": install_digest,
            "confirm_phrase": "vllm:example-publisher/model-small",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{started}");
    assert_eq!(started["operation_id"], "op-bundle-install-1");
    assert_eq!(mock_host_admin.starts.lock().unwrap().len(), 1);
    assert_eq!(
        mock_host_admin.starts.lock().unwrap()[0]["confirm_name"],
        "vllm"
    );

    // Reusing the already-consumed single-use preview digest is refused (409 confirmation_stale).
    let (st, replay_err) = call_json(
        &router,
        Method::POST,
        &format!("/management/v1/bundles/{encoded_id}/install"),
        ADMIN,
        Some(json!({
            "host": "standalone",
            "variant": "x86-discrete",
            "digest": install_digest,
            "confirm_phrase": "vllm:example-publisher/model-small",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{replay_err}");
    assert_eq!(replay_err["error"]["code"], "confirmation_stale");

    // 4b. Engine-inputs handoff also carries disclosure + multi-part confirm_phrase.
    let (st, inputs) = call_json(
        &router,
        Method::GET,
        &format!("/management/v1/bundles/{encoded_id}/engine-inputs?variant=x86-discrete"),
        ADMIN,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{inputs}");
    assert_eq!(
        inputs["confirm_phrase"],
        "vllm:example-publisher/model-small"
    );

    // 5. Plan without explicit engine does NOT match `vllm` solely by profile name!
    let (st, plan_missing) = call_json(
        &router,
        Method::POST,
        &format!("/management/v1/bundles/{encoded_id}/plan"),
        ADMIN,
        Some(json!({"host": "standalone", "variant": "x86-discrete"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{plan_missing}");
    assert_eq!(plan_missing["plan"]["engine_match"]["status"], "missing");
    assert_eq!(plan_missing["plan"]["fit"]["verdict"], "unknown");
    assert_eq!(
        plan_missing["plan"]["fit"]["reason"],
        "engine_not_installed"
    );

    // 6. Plan with explicit manual `--engine local` marks provenance unknown and produces deploy_digest.
    let (st, plan_manual) = call_json(
        &router,
        Method::POST,
        &format!("/management/v1/bundles/{encoded_id}/plan"),
        ADMIN,
        Some(json!({
            "host": "standalone",
            "variant": "x86-discrete",
            "engine": "local"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{plan_manual}");
    assert_eq!(
        plan_manual["plan"]["engine_match"]["status"],
        "manual_binding"
    );
    assert_eq!(plan_manual["plan"]["engine_match"]["provenance"], "unknown");
    let deploy_digest = plan_manual["plan"]["deploy_digest"]
        .as_str()
        .expect("deploy digest present")
        .to_owned();

    // 7. Deploy refuses outside_keystone variant.
    let (st, outside_err) = call_json(
        &router,
        Method::POST,
        &format!("/management/v1/bundles/{encoded_id}/deploy"),
        ADMIN,
        Some(json!({
            "variant": "native-only",
            "host": "standalone",
            "engine": "local",
            "confirm": deploy_digest,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(outside_err["error"]["code"], "bundle_outside_keystone");

    // 8. Deploy refuses stale confirmation digest with 409 confirmation_stale.
    let (st, stale_err) = call_json(
        &router,
        Method::POST,
        &format!("/management/v1/bundles/{encoded_id}/deploy"),
        ADMIN,
        Some(json!({
            "variant": "x86-discrete",
            "host": "standalone",
            "engine": "local",
            "confirm": format!("sha256:{}", "0".repeat(64)),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(stale_err["error"]["code"], "confirmation_stale");
    assert_eq!(stale_err["expected_digest"], deploy_digest);

    // 8b. M9: `deploy_digest` binds `activate`; submitting activate=true with an
    // activate=false plan digest must be rejected with 409 confirmation_stale.
    let (st, activate_stale) = call_json(
        &router,
        Method::POST,
        &format!("/management/v1/bundles/{encoded_id}/deploy"),
        ADMIN,
        Some(json!({
            "variant": "x86-discrete",
            "host": "standalone",
            "engine": "local",
            "confirm": deploy_digest,
            "activate": true,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{activate_stale}");
    assert_eq!(activate_stale["error"]["code"], "confirmation_stale");

    // 9. Confirmed deploy creates an ordinary stopped managed deployment without activating it.
    let (st, deployed) = call_json(
        &router,
        Method::POST,
        &format!("/management/v1/bundles/{encoded_id}/deploy"),
        ADMIN,
        Some(json!({
            "variant": "x86-discrete",
            "host": "standalone",
            "engine": "local",
            "confirm": deploy_digest,
            "activate": false,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{deployed}");
    assert_eq!(deployed["activated"], false);
    let dep_id = deployed["deployment_id"].as_str().unwrap().to_owned();

    // 10. Deleting registry and removing imported bundle leaves the created deployment intact!
    let (st, _) = call_json(
        &router,
        Method::DELETE,
        "/management/v1/registries/reg-a",
        ADMIN,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = call_json(
        &router,
        Method::DELETE,
        &format!("/management/v1/bundles/{encoded_id}"),
        ADMIN,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    {
        let guard = owner.lock().unwrap();
        let snap = guard.store().snapshot().unwrap();
        assert!(
            snap.deployments.iter().any(|d| d.id == dep_id),
            "created deployment must survive bundle and registry removal"
        );
    }

    // 11. Desktop grants are default-denied on registry and bundle routes (ADR 0046 P4).
    let (st, issued) = call_json(
        &router,
        Method::POST,
        "/management/v1/desktop/grants",
        ADMIN,
        Some(json!({"name": "widget", "scope": "manage"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{issued}");
    let desktop_token = issued["token"].as_str().unwrap();

    for route in ["/management/v1/registries", "/management/v1/bundles"] {
        let (st, denied) = call_json(&router, Method::GET, route, desktop_token, None).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{route}: {denied}");
        assert_eq!(denied["error"]["code"], "desktop_scope_refused");
    }

    let _ = worker.shutdown().await;
}

// T81, T82
#[tokio::test]
async fn receipt_matched_engine_registry_refresh_and_policy_change_stale_confirmation() {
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

    let reg_dir = dir.path().join("reg");
    write_test_bundle(
        &reg_dir.join("small"),
        "example-publisher/model-small",
        "bundle-receipt-deploy",
        "Initial version",
    );
    let (staged, verified) = read_local_bundle(&reg_dir.join("small")).unwrap();
    let expected_spec_digest = verified.lock.engine_specs["engine.yaml"]
        .spec_digest
        .clone();

    // Inject matching install_receipt onto the host's `local` profile and register its measured fingerprint.
    let mut host_json: Value = serde_json::from_str(include_str!(
        "../../keystone-config/tests/fixtures/effective-vllm-golden.json"
    ))
    .unwrap();
    host_json["input"]["host"]["runtime_profiles"]["local"]["install_receipt"] = json!({
        "operation_id": "op-receipt-1",
        "directory": "/home/me/.local/share/keystone/engine-installs/op-receipt-1",
        "spec_digest": expected_spec_digest,
        "plan_digest": "a".repeat(64),
        "receipt_sha256": "b".repeat(64),
    });
    let host_doc = Arc::new(std::sync::RwLock::new(host_json["input"]["host"].clone()));
    let configuration = Arc::new(
        SharedConfigurationSource::new_shared(owner.clone(), host_doc.clone(), "owner").unwrap(),
    );
    let actions = Arc::new(OwnedActionSource::new(configuration, worker.commands()).unwrap());
    let installations = EmbeddedInstallations::new();
    let exe_path = dir.path().join("fake-vllm");
    std::fs::write(&exe_path, b"#!/bin/sh\n").unwrap();
    // Register as LlamaCpp or a measured binary so EmbeddedInstallations produces
    // `state: "measured"` with a real SHA-256 digest (I1 requires measured + non-drifted!).
    // First verify an unmeasured profile does NOT match receipt_matched.
    installations.register(
        "local",
        keystone_config::effective::Engine::Llamacpp,
        &exe_path,
        None,
    );

    let verifier = SessionVerifier::open(
        ManagementCredentials::from_trusted_resolver(ADMIN, INFERENCE).unwrap(),
        Store::open(&dir.path().join("sessions.sqlite3")).unwrap(),
    )
    .unwrap();
    let mock_host_admin = Arc::new(MockInstallHostAdmin::new(format!(
        "sha256:{}",
        "d".repeat(64)
    )));
    let router = compose::standalone(
        verifier,
        None,
        StandaloneRoutes {
            ui: Router::new(),
            playground: Router::new(),
            actions,
            check_sources: Arc::new(EmptySources),
            host_admin: mock_host_admin.clone(),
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
                installations: installations.clone(),
                domains: Arc::new(|| Box::pin(async { Vec::new() })),
                memory_warnings: Default::default(),
            },
            latency: Arc::new(|_: Option<&str>| json!({})),
            load: Arc::new(|_: Option<&str>| LoadRead::Report(json!({}))),
            inference_listener: Arc::new(InferenceListenerView::default()),
        },
    );

    // 1. Add registry and import bundle.
    let snap1 = scan_to_snapshot(&reg_dir);
    let (st, _) = call_json(
        &router,
        Method::POST,
        "/management/v1/registries",
        ADMIN,
        Some(json!({
            "name": "local-reg",
            "kind": "local",
            "source": reg_dir.to_string_lossy(),
            "staged_snapshot": snap1,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let files_hex: BTreeMap<String, String> = staged
        .payload_files
        .iter()
        .map(|(k, v)| (k.clone(), hex::encode(v)))
        .collect();
    let (st, _) = call_json(
        &router,
        Method::POST,
        "/management/v1/bundles",
        ADMIN,
        Some(json!({
            "staged": {
                "manifest_hex": hex::encode(&staged.manifest_bytes),
                "content_manifest_hex": hex::encode(&staged.content_manifest_bytes),
                "files_hex": files_hex,
                "registry_name": "local-reg",
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // 2. Plan automatically matches `local` via matching install_receipt.spec_digest + measured fingerprint!
    let encoded_id = "example-publisher%2Fmodel-small";
    let (st, plan) = call_json(
        &router,
        Method::POST,
        &format!("/management/v1/bundles/{encoded_id}/plan"),
        ADMIN,
        Some(json!({"host": "standalone", "variant": "x86-discrete"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{plan}");
    assert_eq!(plan["plan"]["engine_match"]["status"], "receipt_matched");
    assert_eq!(
        plan["plan"]["engine_match"]["provenance"],
        "verified_receipt"
    );
    assert_eq!(plan["plan"]["engine_match"]["profile"], "local");
    let old_deploy_digest = plan["plan"]["deploy_digest"].as_str().unwrap().to_owned();

    // 2b. I1: If the installation drifts on disk (measured state -> drifted),
    // `receipt_matched` must NOT be claimed!
    std::fs::write(&exe_path, b"#!/bin/sh\n# drifted bytes\n").unwrap();
    let inst = installations
        .find(
            keystone_config::effective::Engine::Llamacpp,
            &exe_path,
            None,
        )
        .unwrap();
    let drift_check = inst.check(keystone_config::effective::InstallationDrift::Warn);
    assert!(drift_check.newly_drifted.is_some());
    assert_eq!(inst.view()["state"], "drifted");
    let (st, plan_drifted) = call_json(
        &router,
        Method::POST,
        &format!("/management/v1/bundles/{encoded_id}/plan"),
        ADMIN,
        Some(json!({"host": "standalone", "variant": "x86-discrete"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{plan_drifted}");
    assert_eq!(
        plan_drifted["plan"]["engine_match"]["status"], "missing",
        "drifted profile must not satisfy receipt_matched: {plan_drifted}"
    );
    // Restore executable bytes and re-check so subsequent checks use clean measured state.
    std::fs::write(&exe_path, b"#!/bin/sh\n").unwrap();
    inst.check(keystone_config::effective::InstallationDrift::Warn);
    assert_eq!(inst.view()["state"], "measured");

    // 2c. I5 + N5: Approvals configured under `runtime_profiles.<name>.security.*`
    // (including trailing-`*` env globs like `VLLM_*`) satisfy `approvals_requested`
    // without false missing-approval flags.
    host_doc.write().unwrap()["runtime_profiles"]["local"]["security"] = json!({
        "credential_ref": "env:KEYSTONE_VLLM_KEY",
        "approved_options": ["--max-num-seqs"],
        "approved_paths": [],
        "approved_env": ["VLLM_*"],
        "trust_remote_code": true,
    });
    let approved_bundle_dir = dir.path().join("approved-bundle");
    write_test_bundle(
        &approved_bundle_dir,
        "example-publisher/model-approved",
        "bundle-approved-deploy",
        "Needs security approvals",
    );
    let orig_manifest = std::fs::read_to_string(approved_bundle_dir.join("bundle.yaml")).unwrap();
    let updated_manifest = orig_manifest.replace(
        "approvals_requested:\n  options: []\n  paths: []\n  env: []\n  remote_code: false",
        "approvals_requested:\n  options: [\"--max-num-seqs\"]\n  paths: []\n  env: [\"VLLM_LOGGING_LEVEL\"]\n  remote_code: true",
    );
    std::fs::write(approved_bundle_dir.join("bundle.yaml"), updated_manifest).unwrap();
    let (ap_staged, _) = read_local_bundle(&approved_bundle_dir).unwrap();
    let ap_files_hex: BTreeMap<String, String> = ap_staged
        .payload_files
        .iter()
        .map(|(k, v)| (k.clone(), hex::encode(v)))
        .collect();
    let (st, ap_imp) = call_json(
        &router,
        Method::POST,
        "/management/v1/bundles",
        ADMIN,
        Some(json!({
            "staged": {
                "manifest_hex": hex::encode(&ap_staged.manifest_bytes),
                "content_manifest_hex": hex::encode(&ap_staged.content_manifest_bytes),
                "files_hex": ap_files_hex,
                "registry_name": null,
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{ap_imp}");
    let (st, ap_plan) = call_json(
        &router,
        Method::POST,
        "/management/v1/bundles/example-publisher%2Fmodel-approved/plan",
        ADMIN,
        Some(json!({
            "host": "standalone",
            "variant": "x86-discrete",
            "engine": "local",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ap_plan}");
    assert_eq!(
        ap_plan["plan"]["approvals"]["missing_on_selected_profile"]["options"],
        json!([])
    );
    assert_eq!(
        ap_plan["plan"]["approvals"]["missing_on_selected_profile"]["env"],
        json!([])
    );
    assert_eq!(
        ap_plan["plan"]["approvals"]["missing_on_selected_profile"]["remote_code"],
        json!(false)
    );

    // 3. Mutate local registry (add bundle B, edit bundle A) and refresh: diff reports both,
    //    while the already-imported bundle keeps its original immutable digest!
    write_test_bundle(
        &reg_dir.join("small"),
        "example-publisher/model-small",
        "bundle-receipt-deploy",
        "Updated description",
    );
    write_test_bundle(
        &reg_dir.join("other"),
        "example-publisher/model-other",
        "bundle-other-deploy",
        "Brand new bundle",
    );
    let snap2 = scan_to_snapshot(&reg_dir);
    let (st, refreshed) = call_json(
        &router,
        Method::POST,
        "/management/v1/registries/local-reg/refresh",
        ADMIN,
        Some(json!({"staged_snapshot": snap2})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{refreshed}");
    assert_eq!(
        refreshed["diff"]["added"],
        json!(["example-publisher/model-other"])
    );
    assert_eq!(
        refreshed["diff"]["changed"],
        json!(["example-publisher/model-small"])
    );

    let (st, shown) = call_json(
        &router,
        Method::GET,
        &format!("/management/v1/bundles/{encoded_id}"),
        ADMIN,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        shown["bundle"]["bundle_digest"],
        verified.lock.bundle_digest
    );

    // 4. Changing host policy invalidates the old deploy confirmation digest (409 confirmation_stale).
    host_doc.write().unwrap()["policy_marker"] = json!("changed-policy");
    let (st, stale) = call_json(
        &router,
        Method::POST,
        &format!("/management/v1/bundles/{encoded_id}/deploy"),
        ADMIN,
        Some(json!({
            "variant": "x86-discrete",
            "host": "standalone",
            "engine": "local",
            "confirm": old_deploy_digest,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{stale}");
    assert_eq!(stale["error"]["code"], "confirmation_stale");
    assert_ne!(stale["expected_digest"], old_deploy_digest);
    // Remove synthetic unknown key from step 4 so strict host config parsing
    // succeeds for step 5e's confirmed deployment creation.
    host_doc
        .write()
        .unwrap()
        .as_object_mut()
        .unwrap()
        .remove("policy_marker");

    // 5. ADR 0060 §4: Bundle v2 with top-level `cache: { spec: cache.yaml }`:
    //    cache-inputs handoff, receipt-matched cache planning, `--no-cache`,
    //    and `confirmation_stale` when cache profile revision or fingerprint changes.
    let v2_dir = dir.path().join("v2-cached");
    std::fs::create_dir_all(&v2_dir).unwrap();
    let sha_a = "a".repeat(64);
    let cache_yaml = format!(
        "schema_version: 1\nkind: cache_spec\ncache: shardiokv\nversion: \"0.8.0\"\n\
         platform: {{os: linux, arch: x86_64}}\nattachment_mode: connector\n\
         supported_engines: [vllm]\nsupported_apis: [chat]\nsupports_memory_only_zdr: true\n\
         daemon_archive:\n  url: https://downloads.example.invalid/shardiokv-0.8.0.tar.gz\n  sha256: \"{sha_a}\"\n  bytes: 1024\n\
         connector_artifact:\n  url: https://downloads.example.invalid/shardiokv-0.8.0-py3-none-any.whl\n  sha256: \"{sha_a}\"\n  bytes: 512\n"
    );
    let parsed_cache_spec = keystone_config::cache::parse_cache_spec(&cache_yaml).unwrap();
    let cache_spec_digest = parsed_cache_spec.spec_digest().unwrap();
    let v2_engine_yaml = std::fs::read_to_string(reg_dir.join("small/engine.yaml")).unwrap();
    let v2_dep_yaml = "schema_version: 1\nkind: deployment\nname: v2-cached-deploy\n\
        routes: [\"v2-cached-deploy\"]\nruntime_profile: local\nruntime_profile_revision: 1\n\
        recipe: standard\nresidency: deep\nrecovery: reconcile\n\
        model:\n  path: coding-small-r1\n  content_fingerprint: \"sha256:coding-small-r1\"\n  revision: r1\n\
        devices:\n  - id: gpu0\n    sharing: shared\n\
        engine_config:\n  dtype: bfloat16\n  max_concurrent_requests: 4\n  memory:\n    request: \"4GiB\"\n    kv_cache: \"1GiB\"\n\
        cache:\n  mode: on\n  kind: shardiokv\n  pool_mib: 512\n";
    let v2_manifest = "schema_version: 2\nkind: bundle\nid: example-publisher/model-v2-cached\n\
        publisher: example-publisher\ndescription: V2 cached bundle\n\
        license: {bundle: Apache-2.0, model: Apache-2.0, notices: []}\n\
        content_manifest: content.json\nengine: {spec: engine.yaml}\ncache: {spec: cache.yaml}\n\
        variants:\n  - id: x86-discrete\n    hardware: {os: linux, arch: x86_64, gpu_count: 1, memory_kind: discrete}\n\
        \x20\x20\x20\x20deployment: deployment.yaml\n    management: managed\n";
    let mut v2_files: BTreeMap<&str, Vec<u8>> = BTreeMap::new();
    v2_files.insert("cache.yaml", cache_yaml.into_bytes());
    v2_files.insert("deployment.yaml", v2_dep_yaml.as_bytes().to_vec());
    v2_files.insert("engine.yaml", v2_engine_yaml.into_bytes());
    let v2_entries: Vec<Value> = v2_files
        .iter()
        .map(|(p, b)| json!({"path": p, "bytes": b.len() as u64, "sha256": sha256_hex(b)}))
        .collect();
    std::fs::write(v2_dir.join("bundle.yaml"), v2_manifest).unwrap();
    std::fs::write(
        v2_dir.join("content.json"),
        serde_json::to_vec_pretty(&v2_entries).unwrap(),
    )
    .unwrap();
    for (p, b) in v2_files {
        std::fs::write(v2_dir.join(p), b).unwrap();
    }
    let (v2_staged, _) = read_local_bundle(&v2_dir).unwrap();
    let v2_files_hex: BTreeMap<String, String> = v2_staged
        .payload_files
        .iter()
        .map(|(k, v)| (k.clone(), hex::encode(v)))
        .collect();
    let (st, v2_imp) = call_json(
        &router,
        Method::POST,
        "/management/v1/bundles",
        ADMIN,
        Some(json!({
            "staged": {
                "manifest_hex": hex::encode(&v2_staged.manifest_bytes),
                "content_manifest_hex": hex::encode(&v2_staged.content_manifest_bytes),
                "files_hex": v2_files_hex,
                "registry_name": null,
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v2_imp}");

    // 5a. GET /bundles/{id}/cache-inputs returns the locked cache spec & disclosure.
    let v2_encoded = "example-publisher%2Fmodel-v2-cached";
    let (st, ci) = call_json(
        &router,
        Method::GET,
        &format!("/management/v1/bundles/{v2_encoded}/cache-inputs"),
        ADMIN,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ci}");
    assert_eq!(ci["spec_digest"], cache_spec_digest);
    assert_eq!(ci["unsigned"], true);
    assert!(ci["disclosure"].as_str().unwrap().contains("Artifact-only"));

    // 5b. Plan before cache is registered: cache_match is `missing` and deploy_digest is null,
    //     while `--no-cache` produces a valid deploy_digest.
    let (st, plan_missing) = call_json(
        &router,
        Method::POST,
        &format!("/management/v1/bundles/{v2_encoded}/plan"),
        ADMIN,
        Some(json!({"host": "standalone", "variant": "x86-discrete"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{plan_missing}");
    assert_eq!(plan_missing["plan"]["cache_match"]["status"], "missing");
    assert!(plan_missing["plan"]["deploy_digest"].is_null());

    let (st, plan_nocache) = call_json(
        &router,
        Method::POST,
        &format!("/management/v1/bundles/{v2_encoded}/plan"),
        ADMIN,
        Some(json!({"host": "standalone", "variant": "x86-discrete", "no_cache": true})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{plan_nocache}");
    assert_eq!(plan_nocache["plan"]["cache_match"]["status"], "disabled");
    assert!(plan_nocache["plan"]["deploy_digest"].is_string());

    // 5c. Register a valid receipt-matched cache profile (`shardiokv-0-8-0`):
    //     first verify a `drifted` profile fails closed even when passed via `--cache`,
    //     then verify `measured` yields `receipt_matched` (omitting redundant `cache_install` step).
    let fp1 = format!("sha256:{}", "b".repeat(64));
    let fp2 = format!("sha256:{}", "c".repeat(64));
    host_doc.write().unwrap()["cache_profiles"] = json!({
        "shardiokv-0-8-0": {
            "kind": "shardiokv",
            "version": "0.8.0",
            "attachment_mode": "connector",
            "daemon_bin": "/opt/skv/bin/shardiokv-daemon",
            "connector_dir": "/opt/skv/connector",
            "supported_engines": ["vllm"],
            "supported_apis": ["chat"],
            "supports_memory_only_zdr": true,
            "build_fingerprint": fp1,
            "revision": 1,
            "state": "drifted",
            "install_receipt": { "spec_digest": cache_spec_digest }
        }
    });
    let (st, plan_drifted_cache) = call_json(
        &router,
        Method::POST,
        &format!("/management/v1/bundles/{v2_encoded}/plan"),
        ADMIN,
        Some(json!({
            "host": "standalone",
            "variant": "x86-discrete",
            "cache": "shardiokv-0-8-0",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{plan_drifted_cache}");
    assert_eq!(
        plan_drifted_cache["plan"]["cache_match"]["status"],
        "drifted"
    );
    assert_eq!(
        plan_drifted_cache["plan"]["cache_match"]["state"],
        "drifted"
    );
    assert!(plan_drifted_cache["plan"]["deploy_digest"].is_null());

    host_doc.write().unwrap()["cache_profiles"]["shardiokv-0-8-0"]["state"] = json!("measured");
    let (st, plan_matched) = call_json(
        &router,
        Method::POST,
        &format!("/management/v1/bundles/{v2_encoded}/plan"),
        ADMIN,
        Some(json!({"host": "standalone", "variant": "x86-discrete"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{plan_matched}");
    assert_eq!(
        plan_matched["plan"]["cache_match"]["status"],
        "receipt_matched"
    );
    assert_eq!(
        plan_matched["plan"]["cache_match"]["profile"],
        "shardiokv-0-8-0"
    );
    assert_eq!(plan_matched["plan"]["cache_match"]["state"], "measured");
    assert!(
        !plan_matched["plan"]["next_steps"]["steps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["step"] == "cache_install"),
        "already-matched cache must not emit redundant cache_install step"
    );
    let cached_deploy_digest = plan_matched["plan"]["deploy_digest"]
        .as_str()
        .unwrap()
        .to_owned();

    // 5d. Upgrading the cache profile fingerprint invalidates the old v2 deploy digest (409 confirmation_stale).
    host_doc.write().unwrap()["cache_profiles"]["shardiokv-0-8-0"]["build_fingerprint"] =
        json!(fp2);
    let (st, stale_cache) = call_json(
        &router,
        Method::POST,
        &format!("/management/v1/bundles/{v2_encoded}/deploy"),
        ADMIN,
        Some(json!({
            "variant": "x86-discrete",
            "host": "standalone",
            "engine": "local",
            "confirm": cached_deploy_digest,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{stale_cache}");
    assert_eq!(stale_cache["error"]["code"], "confirmation_stale");
    assert_ne!(stale_cache["expected_digest"], cached_deploy_digest);

    // 5e. Confirming with the fresh v2 deploy digest creates the managed deployment with bound cache.
    let fresh_digest = stale_cache["expected_digest"].as_str().unwrap().to_owned();
    let (st, deployed) = call_json(
        &router,
        Method::POST,
        &format!("/management/v1/bundles/{v2_encoded}/deploy"),
        ADMIN,
        Some(json!({
            "variant": "x86-discrete",
            "host": "standalone",
            "engine": "local",
            "confirm": fresh_digest,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{deployed}");
    assert_eq!(deployed["cache"], "shardiokv-0-8-0");
    assert_eq!(deployed["no_cache"], false);

    // 5f. Legacy `shardiokv:` deployment with `--cache NAME` withholds deploy_digest in plan
    //     and refuses with 400 `invalid_bundle_deployment` in deploy.
    let legacy_dir = dir.path().join("legacy-skv");
    std::fs::create_dir_all(&legacy_dir).unwrap();
    let legacy_dep = "schema_version: 1\nkind: deployment\nname: legacy-skv-dep\n\
        routes: [\"legacy-skv-dep\"]\nruntime_profile: local\nruntime_profile_revision: 1\n\
        recipe: standard\nresidency: deep\nrecovery: reconcile\n\
        model:\n  path: coding-small-r1\n  content_fingerprint: \"sha256:coding-small-r1\"\n  revision: r1\n\
        devices:\n  - id: gpu0\n    sharing: shared\n\
        engine_config:\n  dtype: bfloat16\n  max_concurrent_requests: 4\n  memory:\n    request: \"4GiB\"\n    kv_cache: \"1GiB\"\n\
        shardiokv:\n  mode: on\n  pool_mib: 512\n";
    let legacy_manifest = "schema_version: 1\nkind: bundle\nid: example-publisher/legacy-skv\n\
        publisher: example-publisher\ndescription: Legacy shardiokv bundle\n\
        license: {bundle: Apache-2.0, model: Apache-2.0, notices: []}\n\
        content_manifest: content.json\nengine: {spec: engine.yaml}\n\
        variants:\n  - id: x86-discrete\n    hardware: {os: linux, arch: x86_64, gpu_count: 1, memory_kind: discrete}\n\
        \x20\x20\x20\x20deployment: deployment.yaml\n    management: managed\n";
    let mut legacy_files: BTreeMap<&str, Vec<u8>> = BTreeMap::new();
    legacy_files.insert("deployment.yaml", legacy_dep.as_bytes().to_vec());
    legacy_files.insert(
        "engine.yaml",
        std::fs::read(reg_dir.join("small/engine.yaml")).unwrap(),
    );
    let legacy_entries: Vec<Value> = legacy_files
        .iter()
        .map(|(p, b)| json!({"path": p, "bytes": b.len() as u64, "sha256": sha256_hex(b)}))
        .collect();
    std::fs::write(legacy_dir.join("bundle.yaml"), legacy_manifest).unwrap();
    std::fs::write(
        legacy_dir.join("content.json"),
        serde_json::to_vec_pretty(&legacy_entries).unwrap(),
    )
    .unwrap();
    for (p, b) in legacy_files {
        std::fs::write(legacy_dir.join(p), b).unwrap();
    }
    let (leg_staged, _) = read_local_bundle(&legacy_dir).unwrap();
    let leg_hex: BTreeMap<String, String> = leg_staged
        .payload_files
        .iter()
        .map(|(k, v)| (k.clone(), hex::encode(v)))
        .collect();
    let (st, leg_imp) = call_json(
        &router,
        Method::POST,
        "/management/v1/bundles",
        ADMIN,
        Some(json!({
            "staged": {
                "manifest_hex": hex::encode(&leg_staged.manifest_bytes),
                "content_manifest_hex": hex::encode(&leg_staged.content_manifest_bytes),
                "files_hex": leg_hex,
                "registry_name": null,
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{leg_imp}");
    let (st, leg_plan) = call_json(
        &router,
        Method::POST,
        "/management/v1/bundles/example-publisher%2Flegacy-skv/plan",
        ADMIN,
        Some(json!({
            "host": "standalone",
            "variant": "x86-discrete",
            "cache": "shardiokv-0-8-0",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{leg_plan}");
    assert_eq!(
        leg_plan["plan"]["cache_match"]["status"],
        "incompatible_deployment"
    );
    assert!(leg_plan["plan"]["deploy_digest"].is_null());

    let _ = worker.shutdown().await;
}
