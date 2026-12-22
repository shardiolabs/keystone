//! ADR 0047: CLI grammar, no-execution startup sentinel for `start standalone --hold`,
//! older-role HTTP 404 unsupported handling, and text/JSON view rendering.
//!
//! Tagged: T08, T24, T30.
//! CPU-only tests; not live qualification.

use axum::{http::StatusCode, routing::any, Router};
use keystone_cli::{
    grammar::{parse_invocation as parse, Command, Role},
    output::ExitCode,
    roles::{start_standalone_with_hold, EnvEngineProvider},
    table::HostNames,
    views::{self, Context},
};
use serde_json::json;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

// T08 T24: `--hold` parses on standalone/server/host, defaults false (never persisted),
// and `status standalone|server|host` + `resume [--snapshot] [--role]` parse cleanly.
#[test]
fn held_start_and_resume_grammar_parses_cleanly() {
    let default_standalone = parse(["keystone", "start", "standalone"]).unwrap();
    assert_eq!(default_standalone.command, Command::Start(Role::Standalone));
    assert!(!default_standalone.hold);

    for (arg, expected) in [
        ("standalone", Role::Standalone),
        ("server", Role::Server),
        ("host", Role::Host),
    ] {
        let held = parse(["keystone", "start", arg, "--hold"]).unwrap();
        assert_eq!(held.command, Command::Start(expected));
        assert!(held.hold);

        let status = parse(["keystone", "status", arg]).unwrap();
        assert_eq!(status.command, Command::RoleStatus(expected));
    }

    let plain_resume = parse(["keystone", "resume"]).unwrap();
    assert_eq!(
        plain_resume.command,
        Command::Resume {
            snapshot: None,
            role: None,
        }
    );

    let exact_resume = parse([
        "keystone",
        "resume",
        "--snapshot",
        "sha256:abcd",
        "--role",
        "host",
        "--json",
    ])
    .unwrap();
    assert_eq!(
        exact_resume.command,
        Command::Resume {
            snapshot: Some("sha256:abcd".into()),
            role: Some(Role::Host),
        }
    );
    assert_eq!(exact_resume.format.as_deref(), Some("json"));
}

// T08 T30: Starting standalone with `--hold` defers installation `--version` probes
// so a sentinel engine binary is NEVER executed at boot, and boot starts held.
#[tokio::test]
async fn standalone_held_boot_executes_no_engine_version_probe() {
    let dir = tempfile::tempdir_in(std::env::var_os("HOME").unwrap()).unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let marker = dir.path().join("sentinel-ran");
    let fake_vllm = dir.path().join("vllm");
    std::fs::write(
        &fake_vllm,
        format!("#!/bin/sh\necho ran > {}\nexit 1\n", marker.display()),
    )
    .unwrap();
    std::fs::set_permissions(&fake_vllm, std::fs::Permissions::from_mode(0o755)).unwrap();

    let state_dir = dir.path().join("state");
    let engine_flags = keystone_config::engine_settings::EngineOverrides {
        vllm: Some(fake_vllm.clone()),
        ..Default::default()
    };
    let provider = Arc::new(
        EnvEngineProvider::with_managed_runtime(state_dir.join("runtime"))
            .with_flags(engine_flags)
            .with_deferred_probes(true),
    );
    let app = start_standalone_with_hold(&state_dir, provider, true)
        .await
        .expect("held standalone boot should succeed without executing sentinel binary");
    assert!(app.hold().is_held());
    assert!(
        !marker.exists(),
        "engine binary must NOT be executed for --version probe while starting with --hold"
    );

    // ADR 0047 (I1): After Resume, deferred `held:unprobed` placeholders MUST
    // be replaced by real `--version` probes! Rewrite sentinel to print a real
    // version string and resume via the management API.
    std::fs::write(
        &fake_vllm,
        format!("#!/bin/sh\necho ran > {}\necho 0.35.0\n", marker.display()),
    )
    .unwrap();
    std::fs::set_permissions(&fake_vllm, std::fs::Permissions::from_mode(0o755)).unwrap();

    // Release hold gate (equivalent to POST /management/v1/resume).
    app.hold()
        .release("resume-reprobe", "admin", None, "sha256:test", 1_000)
        .unwrap();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline && !marker.exists() {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(
        marker.exists(),
        "deferred engine binary MUST be probed after Resume replaces held:unprobed"
    );
    let _ = app.shutdown().await;
}

// T24: Text views sanitize control characters and show held state, waiting effects,
// survivors, warnings, and per-host resume outcomes cleanly.
#[test]
fn role_status_and_resume_text_views_render_cleanly() {
    let names = HostNames::default();
    let ctx = Context {
        names: &names,
        deployment_name: None,
    };
    let hold_json = json!({
        "api_version": "1",
        "role": "server",
        "boot_id": "boot-1",
        "held": true,
        "hold_revision": 1,
        "snapshot_fingerprint": "sha256:1234",
        "waiting_effects": [{
            "kind": "lifecycle",
            "deployment_name": "chat\u{001b}[31m",
            "intended_action": "restore",
            "reason": "startup_held",
            "registration_match": "missing",
            "confirmation_required": false
        }],
        "surviving_work": [{
            "kind": "engine",
            "deployment_name": "embed",
            "state": "running",
            "registration_match": "match"
        }],
        "hosts": [{
            "host_id": "h1",
            "host_name": "gpu-1",
            "connected": true,
            "state": "hold_unsupported"
        }],
        "warnings": ["connected host gpu-1 does not support held starts (hold_unsupported)"]
    });
    let rendered = views::render(&Command::RoleStatus(Role::Server), &hold_json, &ctx);
    assert!(rendered.contains("held"));
    assert!(rendered.contains("sha256:1234"));
    assert!(rendered.contains("hold_unsupported"));
    assert!(rendered.contains("registration missing"));
    assert!(
        !rendered.contains('\u{001b}'),
        "control bytes must be sanitized"
    );

    let receipt_json = json!({
        "api_version": "1",
        "role": "server",
        "boot_id": "boot-1",
        "request_id": "req-1",
        "held": false,
        "hold_revision": 2,
        "already_resumed": false,
        "snapshot_checked": false,
        "snapshot_fingerprint": "sha256:1234",
        "resumed_at_ms": 12345,
        "resumed_by": "admin",
        "hosts": [{
            "host_id": "h1",
            "host_name": "gpu-1",
            "outcome": "pending",
            "detail": "host is offline"
        }],
        "all_hosts_acknowledged": false
    });
    let rendered_resume = views::render(
        &Command::Resume {
            snapshot: None,
            role: None,
        },
        &receipt_json,
        &ctx,
    );
    assert!(rendered_resume.contains("pending"));
    assert!(rendered_resume.contains("false"));
}

// T18: New CLI treats HTTP 404 on /management/v1/resume from an older role as
// `unsupported` (exit 5), never as successful Resume.
#[tokio::test]
async fn resume_against_older_role_404_reports_unsupported_exit_5() {
    let app = Router::new().fallback(any(|| async { StatusCode::NOT_FOUND }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = tempfile::tempdir_in(std::env::var_os("HOME").unwrap()).unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let identity_dir = dir.path().join("identity");
    std::fs::create_dir_all(&identity_dir).unwrap();
    std::fs::set_permissions(&identity_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let creds = identity_dir.join("credentials");
    std::fs::write(
        &creds,
        "admin_token: management-credential-012345678901234567890\napi_key: inference-credential-0123456789012345678901\n",
    )
    .unwrap();
    std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o600)).unwrap();
    keystone_cli::roles::record_management_address(dir.path(), addr);

    let inv = parse(["keystone", "resume"]).unwrap();
    let err = keystone_cli::remote_roles::execute(&inv, dir.path())
        .await
        .expect_err("HTTP 404 must never succeed");
    assert_eq!(err.closed_code(), "unsupported");
    assert_eq!(err.exit_code(), ExitCode::UNSUPPORTED);
    server.abort();
}
