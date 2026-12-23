//! Standalone serves the host and engine inventory of its one embedded host
//! (`list hosts`, `list engines`, `inspect host`) at the same routes and in
//! the same JSON shapes a server does, so the client and its tables are the
//! same on every role.
//!
//! Fake engine, CPU only: never qualification of a native recipe.

mod support;

use keystone_cli::table::{render, HostNames, View};

use support::safe_state_dir;

/// The command as the binary runs it: parsed, then sent to the local role.
async fn run(args: &[&str], root: &std::path::Path) -> serde_json::Value {
    let invocation = keystone_cli::grammar::parse_invocation(
        std::iter::once("keystone").chain(args.iter().copied()),
    )
    .unwrap();
    keystone_cli::remote_roles::execute(&invocation, root)
        .await
        .unwrap_or_else(|failure| panic!("{}: {}", failure.code, failure.message))
}

// T07, T01: `list hosts`, `list engines`, `inspect host` and `doctor host`
// answer on a standalone role, where they used to fail with `Route not found`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standalone_lists_its_host_and_engines() {
    let dir = safe_state_dir();
    let app = support::boot(dir.path()).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = app.management_router();
    let server = tokio::spawn(async move { support::serve_management(listener, router).await });
    // Only this test in this binary reads the management address.
    std::env::set_var(
        keystone_cli::roles::MANAGEMENT_ADDR_ENV,
        address.to_string(),
    );

    let hosts = run(&["list", "hosts"], dir.path()).await;
    assert_eq!(hosts["api_version"], "1", "{hosts}");
    let rows = hosts["hosts"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{hosts}");
    let host = &rows[0];
    assert_eq!(host["revoked"], false);
    assert_eq!(host["online"], true);
    assert_eq!(host["eligible"], true);
    assert_eq!(host["compatibility"], "supported");
    assert_eq!(host["binary_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(host["development_controls"]["state"], "not_exposed");
    let profiles = app.profiles();
    assert!(!profiles.is_empty());
    let published: Vec<&str> = host["session"]["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(published, profiles);
    assert!(!host["session"]["domains"].as_array().unwrap().is_empty());

    let name = host["name"].as_str().unwrap();
    let inspected = run(&["inspect", "host", name], dir.path()).await;
    assert_eq!(inspected["host_id"], host["host_id"]);

    let table = render(View::Hosts, &hosts, &HostNames::new());
    let header = table.lines().next().unwrap();
    assert!(header.starts_with("NAME"), "{table}");
    assert!(table.lines().nth(1).unwrap().contains("online"), "{table}");

    let engines = run(&["list", "engines"], dir.path()).await;
    let rows = engines["engines"].as_array().unwrap();
    assert_eq!(rows.len(), profiles.len(), "{engines}");
    for row in rows {
        assert_eq!(row["host_id"], host["host_id"]);
        assert_eq!(row["host"], host["name"]);
        assert_eq!(row["online"], true);
        assert_eq!(row["published"], "published");
        assert_eq!(row["retiring"], false);
        assert!(row["deployments"].as_array().unwrap().is_empty());
        assert!(profiles.contains(&row["profile"].as_str().unwrap().to_owned()));
    }
    let table = render(View::Engines, &engines, &HostNames::new());
    assert!(table.lines().next().unwrap().starts_with("HOST"), "{table}");
    assert_eq!(table.lines().count(), 1 + profiles.len(), "{table}");

    // SPEC §4.2, §14 / T07: `doctor host` runs non-destructively against the
    // same management inventory routes and renders structured text and JSON.
    let report = run(&["doctor", "host", name], dir.path()).await;
    assert_eq!(report["schema_version"], 1, "{report}");
    assert_eq!(report["host_id"], host["host_id"], "{report}");
    assert_eq!(report["name"], name, "{report}");
    assert_eq!(report["status"], "warn", "{report}");
    assert_eq!(report["host"]["online"], true, "{report}");
    assert_eq!(report["host"]["eligible"], true, "{report}");
    assert!(
        report["checks"].as_array().is_some_and(|checks| checks
            .iter()
            .any(|c| c["id"] == "connectivity" && c["status"] == "pass")),
        "{report}"
    );
    assert_eq!(
        report["engines"].as_array().unwrap().len(),
        profiles.len(),
        "{report}"
    );
    let rendered = keystone_cli::doctor::render(&report);
    assert!(
        rendered.contains(&format!("Host doctor {name}:")),
        "{rendered}"
    );
    assert!(rendered.contains("Checks"), "{rendered}");
    assert!(rendered.contains("Memory domains"), "{rendered}");
    assert!(rendered.contains("Engine profiles"), "{rendered}");

    // Unknown host name returns `not_found` (exit code 2).
    let missing_invocation =
        keystone_cli::grammar::parse_invocation(["keystone", "doctor", "host", "no-such-host"])
            .unwrap();
    let missing_err = keystone_cli::remote_roles::execute(&missing_invocation, dir.path())
        .await
        .unwrap_err();
    assert_eq!(missing_err.code, "not_found");
    assert!(
        missing_err.message.contains("Host not found"),
        "{missing_err:?}"
    );

    // Real CLI binary exit-code contract: exit 0 when the diagnostic report is
    // produced (even with `warn`/`fail`), exit 2 when the host is not found.
    let ok_out = support::keystone()
        .env(
            keystone_cli::roles::MANAGEMENT_ADDR_ENV,
            address.to_string(),
        )
        .args([
            "--state-dir",
            dir.path().to_str().unwrap(),
            "doctor",
            "host",
            name,
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(
        ok_out.status.success(),
        "doctor host should exit 0 when report succeeds: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(parsed["name"], name);

    let miss_out = support::keystone()
        .env(
            keystone_cli::roles::MANAGEMENT_ADDR_ENV,
            address.to_string(),
        )
        .args([
            "--state-dir",
            dir.path().to_str().unwrap(),
            "doctor",
            "host",
            "no-such-host",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(miss_out.status.code(), Some(2));
    server.abort();

    // T07: `/engines` retryable 503 propagates as an error instead of
    // fabricating a degraded report, whereas HTTP 404 on an older server
    // degrades cleanly to session profiles with an `engine_inventory` warning.
    let hosts_body = hosts.clone();
    let mock_503 = axum::Router::new()
        .route(
            "/management/v1/hosts",
            axum::routing::get({
                let body = hosts_body.clone();
                move || {
                    let body = body.clone();
                    async move { axum::Json(body) }
                }
            }),
        )
        .route(
            "/management/v1/engines",
            axum::routing::get(|| async {
                (
                    axum::http::StatusCode::SERVICE_UNAVAILABLE,
                    axum::Json(serde_json::json!({
                        "error": {"code": "snapshot_unavailable", "retryable": true}
                    })),
                )
            }),
        );
    let listener_503 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_503 = listener_503.local_addr().unwrap();
    let srv_503 =
        tokio::spawn(async move { support::serve_management(listener_503, mock_503).await });
    std::env::set_var(
        keystone_cli::roles::MANAGEMENT_ADDR_ENV,
        addr_503.to_string(),
    );
    let inv =
        keystone_cli::grammar::parse_invocation(["keystone", "doctor", "host", name]).unwrap();
    let err_503 = keystone_cli::remote_roles::execute(&inv, dir.path())
        .await
        .unwrap_err();
    assert!(
        err_503.message.contains("snapshot_unavailable"),
        "{err_503:?}"
    );
    srv_503.abort();

    let mock_404 = axum::Router::new().route(
        "/management/v1/hosts",
        axum::routing::get(move || {
            let body = hosts_body.clone();
            async move { axum::Json(body) }
        }),
    );
    let listener_404 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_404 = listener_404.local_addr().unwrap();
    let srv_404 =
        tokio::spawn(async move { support::serve_management(listener_404, mock_404).await });
    std::env::set_var(
        keystone_cli::roles::MANAGEMENT_ADDR_ENV,
        addr_404.to_string(),
    );
    let report_404 = run(&["doctor", "host", name], dir.path()).await;
    assert_eq!(report_404["status"], "warn", "{report_404}");
    assert!(
        report_404["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["id"] == "engine_inventory" && c["status"] == "warn"),
        "{report_404}"
    );
    assert!(report_404["engines"][0]["engine"].is_null());
    srv_404.abort();
}
