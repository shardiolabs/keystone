//! ADR 0048: CLI grammar, offline `startup.estimate`, live exit codes, and
//! older-role unsupported handling for `keystone check deployment[s]`.
//!
//! CPU and mock-HTTP tests only; not live qualification.

mod support;

use axum::{extract::Path, http::StatusCode, response::IntoResponse, routing::get, Json, Router};
use keystone_cli::grammar::{parse_invocation, Command};
use serde_json::{json, Value};
use std::path::PathBuf;
use tokio::net::TcpListener;

const GOLDEN: &str =
    include_str!("../../keystone-config/tests/fixtures/effective-vllm-golden.json");

fn write_mock_standalone_state(token: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let id_dir = dir.path().join("identity");
    std::fs::create_dir_all(&id_dir).unwrap();
    let creds = id_dir.join("credentials");
    std::fs::write(&creds, format!("admin_token: {token}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&id_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    dir
}

// T03: grammar parses `check deployment <model>` and `check deployments` with `--json`.
#[test]
fn grammar_parses_check_deployment_and_check_deployments() {
    let one = parse_invocation(["keystone", "check", "deployment", "chat", "--json"]).unwrap();
    assert_eq!(
        one.command,
        Command::CheckDeployment {
            deployment: "chat".into()
        }
    );
    assert_eq!(one.format.as_deref(), Some("json"));

    let all = parse_invocation(["keystone", "check", "deployments", "--format", "json"]).unwrap();
    assert_eq!(all.command, Command::CheckDeployments);
    assert_eq!(all.format.as_deref(), Some("json"));
}

// T01 T03 T14: offline `validate config` exposes `effective.startup.estimate`
// with raw domain arithmetic when inputs are known, without fabricating unknowns.
#[test]
fn offline_validate_exposes_startup_estimate() {
    let dir = tempfile::tempdir().unwrap();
    let g: Value = serde_json::from_str(GOLDEN).unwrap();
    let mut host = g["input"]["host"].clone();
    let state = dir.path().join("host-state");
    host["state_dir"] = json!(state);
    host["identity_dir"] = json!(state.join("identity"));
    let host_path: PathBuf = dir.path().join("host.yaml");
    std::fs::write(&host_path, host.to_string()).unwrap();

    let dep_path: PathBuf = dir.path().join("deployment.yaml");
    std::fs::write(&dep_path, g["input"]["deployment"].to_string()).unwrap();

    let out = support::keystone()
        .args([
            "validate",
            "config",
            "--file",
            dep_path.to_str().unwrap(),
            "--host",
            host_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let value: Value = serde_json::from_slice(&out.stdout).unwrap();
    let est = &value["effective"]["startup"]["estimate"];
    assert_eq!(est["rule_version"], 1);
    assert!(est["domains"].as_array().is_some_and(|d| !d.is_empty()));
    assert_eq!(est["domains"][0]["estimated_startup_bytes"], 10_i64 << 30);
}

// T14 T16 T18: CLI exit codes (0 fits, 4 needs_room even with null eviction
// physical admission, 6 unknown) and HTTP 404 from an older role -> exit 5
// (`unsupported`), never guessing `fits`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_check_exit_codes_and_older_role_404_handling() {
    let token = "management-credential-012345678901234567890";
    let app = Router::new()
        .route(
            "/management/v1/snapshot",
            get(|| async {
                Json(json!({
                    "api_version": "1",
                    "deployments": [
                        {"id": "dep-fits", "name": "fits-model"},
                        {"id": "dep-room", "name": "room-model"},
                        {"id": "dep-unk", "name": "unk-model"},
                        {"id": "dep-old", "name": "old-model"},
                        {"id": "dep-missing", "name": "missing-model"}
                    ]
                }))
            }),
        )
        .route(
            "/management/v1/deployments/{id}/admission",
            get(|Path(id): Path<String>| async move {
                match id.as_str() {
                    "dep-fits" => (
                        StatusCode::OK,
                        Json(json!({
                            "api_version": "1",
                            "snapshot_id": "s1",
                            "deployment_id": "dep-fits",
                            "deployment_name": "fits-model",
                            "verdict": "fits",
                            "admitted_now": true,
                            "reason": null,
                            "instances": [],
                            "with_eviction": {"plan_available": true, "admitted_now": true, "victims": []}
                        })),
                    )
                        .into_response(),
                    "dep-room" => (
                        StatusCode::OK,
                        Json(json!({
                            "api_version": "1",
                            "snapshot_id": "s1",
                            "deployment_id": "dep-room",
                            "deployment_name": "room-model",
                            "verdict": "needs_room",
                            "admitted_now": false,
                            "reason": "startup_requires_empty_host",
                            "instances": [],
                            "with_eviction": {
                                "plan_available": true,
                                "admitted_now": null,
                                "victims": [{"deployment_name": "other", "action": "stop"}]
                            }
                        })),
                    )
                        .into_response(),
                    "dep-unk" => (
                        StatusCode::OK,
                        Json(json!({
                            "api_version": "1",
                            "snapshot_id": "s1",
                            "deployment_id": "dep-unk",
                            "deployment_name": "unk-model",
                            "verdict": "unknown",
                            "admitted_now": null,
                            "reason": "admission_evidence_stale",
                            "instances": [],
                            "with_eviction": {"plan_available": false, "admitted_now": false, "victims": []}
                        })),
                    )
                        .into_response(),
                    "dep-missing" => (
                        StatusCode::NOT_FOUND,
                        Json(json!({
                            "api_version": "1",
                            "error": {"code": "not_found", "message": "Deployment not found", "retryable": false}
                        })),
                    )
                        .into_response(),
                    _ => (
                        StatusCode::NOT_FOUND,
                        Json(json!({
                            "api_version": "1",
                            "error": {"code": "not_found", "message": "Route not found", "retryable": false}
                        })),
                    )
                        .into_response(),
                }
            }),
        )
        .route(
            "/management/v1/deployments/admission",
            get(|| async {
                Json(json!({
                    "api_version": "1",
                    "snapshot_id": "s1",
                    "independent_only": true,
                    "deployments": [
                        {
                            "deployment_id": "dep-fits",
                            "deployment_name": "fits-model",
                            "verdict": "fits",
                            "admitted_now": true,
                            "reason": null
                        },
                        {
                            "deployment_id": "dep-room",
                            "deployment_name": "room-model",
                            "verdict": "needs_room",
                            "admitted_now": false,
                            "reason": "startup_requires_empty_host"
                        }
                    ]
                }))
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    let state_dir = write_mock_standalone_state(token);

    let run = |args: &[&str]| {
        support::keystone()
            .env(keystone_cli::roles::MANAGEMENT_ADDR_ENV, addr.to_string())
            .args(["--state-dir", state_dir.path().to_str().unwrap()])
            .args(args)
            .output()
            .unwrap()
    };

    // 1. fits -> exit 0, JSON emitted on stdout.
    let out = run(&["check", "deployment", "fits-model", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["verdict"], "fits");

    // 2. needs_room (with_eviction.admitted_now == null) -> exit 4, full text on stdout.
    let out = run(&["check", "deployment", "room-model"]);
    assert_eq!(
        out.status.code(),
        Some(4),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("room-model: needs_room — startup_requires_empty_host"),
        "{text}"
    );
    assert!(
        text.contains("Snapshot only. Nothing was reserved, stopped or started."),
        "{text}"
    );

    // 3. unknown -> exit 6, JSON on stdout.
    let out = run(&["check", "deployment", "unk-model", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(6),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["reason"], "admission_evidence_stale");

    // 4. Older role returning 404 "Route not found" -> exit 5 (unsupported), never fits.
    let out = run(&["check", "deployment", "old-model", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(5),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 4b. Current role returning 404 "Deployment not found" -> exit 2 (not_found), not unsupported.
    let out = run(&["check", "deployment", "missing-model", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 5. All deployments (fits + needs_room) -> exit 4, independent disclaimer shown.
    let out = run(&["check", "deployments"]);
    assert_eq!(
        out.status.code(),
        Some(4),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("independent Start against snapshot s1, not a joint plan"),
        "{text}"
    );
    assert!(text.contains("fits-model"), "{text}");
    assert!(text.contains("room-model"), "{text}");

    server.abort();
}
