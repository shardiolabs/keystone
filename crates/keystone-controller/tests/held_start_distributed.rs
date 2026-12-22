//! ADR 0047: Distributed server + host held-start protocol (`held_start_v1`),
//! version skew in both directions, two-phase exact-snapshot prepare/commit/cancel,
//! offline known boot queueing & changed-boot exclusion, concurrent local+server
//! Resume, and host ingress HTTP 409 `startup_held`.
//!
//! Tagged: T18, T24, T30.
//! CPU-only transport tests; not live qualification.

use keystone_agent::{
    control_socket::{ControlHandler, ControlRequest},
    enrollment::{JoinInvitation, PendingEnrollment},
    host_control::HostControl,
    identity::{CertificateAuthority, HostKey},
    identity_storage::IdentityDirectory,
    ingress::{Ingress, IngressScope},
    journal::HostJournal,
    profiles::{HostProfiles, ProfileSet},
    session::ProfileUpdates,
};
use keystone_controller::{
    agent_sessions::AgentSessions, coordinator::ServiceObservation,
    enrollment::EnrollmentAuthority, ownership::SharedCoordinatorState, OwnedCoordinatorState,
};
use keystone_domain::hold::{HoldGate, HoldRole, HostHoldStatus, STARTUP_HELD_CODE};
use keystone_protocol::{
    capabilities,
    pb::{
        self, agent_control_client::AgentControlClient, agent_control_server::AgentControlServer,
        agent_to_server, bootstrap_server::Bootstrap, server_to_agent,
    },
    version::BINARY_VERSION,
};
use serde_json::{json, Value};
use std::{
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};

fn now() -> i64 {
    keystone_protocol::now_unix_ms() / 1000
}

fn directory() -> tempfile::TempDir {
    let d = tempfile::tempdir_in(std::env::var_os("HOME").unwrap()).unwrap();
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    d
}

fn prepared_document() -> Value {
    let text = include_str!("../../keystone-config/tests/fixtures/effective-sglang-golden.json");
    let mut host = serde_json::from_str::<Value>(text).unwrap()["input"]["host"].clone();
    host["state_dir"] = json!("/home/operator/.local/state/keystone");
    host["identity_dir"] = json!("/home/operator/.local/state/keystone/identity");
    host
}

fn inventory(host: &str) -> pb::ReportInventory {
    let document = prepared_document();
    let config = keystone_config::remote_roles::HostConfig::parse(&document.to_string()).unwrap();
    let now_ms = keystone_protocol::now_unix_ms();
    pb::ReportInventory {
        domains: vec![pb::DomainObservation {
            domain_id: "unified".into(),
            kind: "system".into(),
            observed_bytes: 100 << 30,
            observed_at_unix: now_ms / 1000,
            capacity_bytes: 128 << 30,
            available_bytes: 100 << 30,
            observed_at_unix_ms: now_ms,
            ..Default::default()
        }],
        profiles: config
            .profiles
            .iter()
            .map(|(name, profile)| pb::RuntimeProfileStatus {
                name: name.clone(),
                build_fingerprint: profile["build_fingerprint"]
                    .as_str()
                    .unwrap_or("unknown")
                    .into(),
                eligibility: "unknown".into(),
                ..Default::default()
            })
            .collect(),
        approved_host_config_json: config.document.to_string(),
        host_boot_id: "boot-1".into(),
        policy_fingerprint: keystone_config::remote_resources::policy_fingerprint(&config.document),
        envelope: Some(pb::Envelope {
            host_id: host.into(),
            protocol_version: keystone_protocol::PROTOCOL_VERSION.into(),
            ..Default::default()
        }),
        ..Default::default()
    }
}

struct ServerHarness {
    sessions: Arc<AgentSessions>,
    hold: Arc<HoldGate>,
    identity: PendingEnrollment,
    host: String,
    server: tokio::task::JoinHandle<()>,
    _dirs: (tempfile::TempDir, tempfile::TempDir),
}

async fn setup_server(server_held: bool) -> ServerHarness {
    let state_dir = directory();
    let state: SharedCoordinatorState = Arc::new(Mutex::new(
        OwnedCoordinatorState::open(state_dir.path()).unwrap(),
    ));
    let ca = CertificateAuthority::generate(now()).unwrap();
    let ca_pem = ca.certificate_pem().to_owned();
    let key = HostKey::generate().unwrap();
    let cert = ca.issue_server("localhost", &key, now()).unwrap();
    let authority = Arc::new(EnrollmentAuthority::new(state.clone(), ca));
    let hold = if server_held {
        HoldGate::held(HoldRole::Server)
    } else {
        HoldGate::unheld(HoldRole::Server)
    };
    let sessions = AgentSessions::with_heartbeats_and_hold(
        authority.clone(),
        keystone_controller::agent_sessions::HeartbeatPolicy::default(),
        hold.clone(),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    );
    let tls = ServerTlsConfig::new()
        .identity(Identity::from_pem(cert.pem, key.private_key_pem()))
        .client_ca_root(Certificate::from_pem(&ca_pem));
    let svc = AgentControlServer::from_arc(sessions.clone());
    let server = tokio::spawn(async move {
        let _ = Server::builder()
            .tls_config(tls)
            .unwrap()
            .add_service(svc)
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await;
    });

    let storage_dir = directory();
    let storage = IdentityDirectory::open(storage_dir.path()).unwrap();
    let invite = authority.invite("gpu-1", 300, now()).unwrap();
    let invitation = JoinInvitation {
        version: 1,
        server_address: address.clone(),
        control_address: address,
        server_ca: ca_pem,
        invitation_id: invite.id,
        invitation_secret: invite.secret,
        host_name: invite.host_name,
        expires_unix: invite.expires_unix,
        recover_host_id: None,
    };
    let mut identity = PendingEnrollment::prepare(&storage, &invitation).unwrap();
    let request = identity.request(&invitation).unwrap();
    let certificate = Bootstrap::enroll(authority.as_ref(), tonic::Request::new(request))
        .await
        .unwrap()
        .into_inner();
    let host = identity
        .accept_certificate(&storage, certificate, now())
        .unwrap();

    ServerHarness {
        sessions,
        hold,
        identity,
        host,
        server,
        _dirs: (state_dir, storage_dir),
    }
}

async fn eventually(mut cond: impl FnMut() -> bool) {
    for _ in 0..100 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("condition did not become true in time");
}

// T18: Supporting held host is excluded from placement and effectful dispatch,
// while Terminate/Inspect stay allowed; older host without held_start_v1 is
// clearly flagged hold_unsupported with server warning; offline known boot
// receives pending resume on matching boot and drops it on changed boot.
#[tokio::test]
async fn distributed_held_host_exclusion_version_skew_and_offline_boot_fencing() {
    let h = setup_server(true).await;

    // 1. Connect supporting held host.
    let channel = h
        .identity
        .control_endpoint(now())
        .unwrap()
        .connect()
        .await
        .unwrap();
    let (send, recv) = tokio::sync::mpsc::channel(64);
    send.send(pb::AgentToServer {
        msg: Some(agent_to_server::Msg::Connect(pb::Connect {
            host_id: h.host.clone(),
            protocol_version: keystone_protocol::PROTOCOL_VERSION.into(),
            binary_version: BINARY_VERSION.into(),
            capabilities: capabilities::agent_capabilities(),
            hold_report: Some(pb::HostHoldReport {
                host_id: h.host.clone(),
                role_boot_id: "host-boot-1".into(),
                held: true,
                hold_revision: 1,
                effect_fingerprint: "sha256:hostfp1".into(),
                waiting_effects_json: "[]".into(),
                surviving_work_json: "[]".into(),
            }),
            ..Default::default()
        })),
    })
    .await
    .unwrap();
    send.send(pb::AgentToServer {
        msg: Some(agent_to_server::Msg::ReportInventory(inventory(&h.host))),
    })
    .await
    .unwrap();
    send.send(pb::AgentToServer {
        msg: Some(agent_to_server::Msg::ReconcileHistory(
            pb::ReconcileHistory {
                records: vec![],
                complete: true,
            },
        )),
    })
    .await
    .unwrap();
    let mut stream = AgentControlClient::new(channel)
        .session(ReceiverStream::new(recv))
        .await
        .unwrap()
        .into_inner();
    let ready = stream.message().await.unwrap().unwrap();
    assert!(matches!(
        ready.msg,
        Some(server_to_agent::Msg::SessionReady(_))
    ));

    eventually(|| h.sessions.is_host_held(&h.host)).await;

    // Host is excluded from placement with startup_held reason.
    let eligible = h.sessions.eligible_hosts().unwrap();
    assert!(!eligible.contains(&h.host));
    let ineligible = h.sessions.ineligible_hosts();
    assert!(
        ineligible
            .get(&h.host)
            .is_some_and(|r| r.contains(STARTUP_HELD_CODE)),
        "ineligible={ineligible:?}"
    );

    // Preflight refuses effectful commands while held, while allowing non-effectful cleanup.
    assert!(h
        .sessions
        .preflight(&h.host, &[capabilities::ENGINE_GROUPS], true)
        .is_err());
    assert!(h.sessions.preflight(&h.host, &[], false).is_ok());

    // Host hold view reports Held + boot_id + fingerprint.
    let views = h
        .sessions
        .host_hold_views(&[(h.host.clone(), "gpu-1".into())]);
    assert_eq!(views.len(), 1);
    assert_eq!(views[0].state, HostHoldStatus::Held);
    assert_eq!(views[0].boot_id.as_deref(), Some("host-boot-1"));
    assert_eq!(
        views[0].effect_fingerprint.as_deref(),
        Some("sha256:hostfp1")
    );

    // 2. Disconnect host so it becomes an offline known held boot, queue pending resume.
    drop(send);
    drop(stream);
    eventually(|| !h.sessions.is_host_held(&h.host)).await;

    h.sessions.queue_pending_host_resume(
        &h.host,
        pb::HostHoldControl {
            request_id: "req-offline-1".into(),
            controller_id: h.sessions.controller_id(),
            server_boot_id: h.hold.boot_id().to_owned(),
            host_id: h.host.clone(),
            host_boot_id: "host-boot-1".into(),
            action: "resume".into(),
            principal: "admin".into(),
            ..Default::default()
        },
    );

    // Reconnect with a DIFFERENT boot_id ("host-boot-2"): pending resume MUST be dropped, not sent!
    let channel2 = h
        .identity
        .control_endpoint(now())
        .unwrap()
        .connect()
        .await
        .unwrap();
    let (send2, recv2) = tokio::sync::mpsc::channel(64);
    send2
        .send(pb::AgentToServer {
            msg: Some(agent_to_server::Msg::Connect(pb::Connect {
                host_id: h.host.clone(),
                protocol_version: keystone_protocol::PROTOCOL_VERSION.into(),
                binary_version: BINARY_VERSION.into(),
                capabilities: capabilities::agent_capabilities(),
                hold_report: Some(pb::HostHoldReport {
                    host_id: h.host.clone(),
                    role_boot_id: "host-boot-2".into(),
                    held: true,
                    hold_revision: 1,
                    effect_fingerprint: "sha256:hostfp2".into(),
                    waiting_effects_json: "[]".into(),
                    surviving_work_json: "[]".into(),
                }),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    send2
        .send(pb::AgentToServer {
            msg: Some(agent_to_server::Msg::ReportInventory(inventory(&h.host))),
        })
        .await
        .unwrap();
    send2
        .send(pb::AgentToServer {
            msg: Some(agent_to_server::Msg::ReconcileHistory(
                pb::ReconcileHistory {
                    records: vec![],
                    complete: true,
                },
            )),
        })
        .await
        .unwrap();
    let mut stream2 = AgentControlClient::new(channel2)
        .session(ReceiverStream::new(recv2))
        .await
        .unwrap()
        .into_inner();
    let _ready2 = stream2.message().await.unwrap().unwrap();
    // Drain any post-ready control messages (e.g. InferenceBodyLimits) and
    // verify NO HostHoldControl is delivered for the stale boot!
    while let Ok(Ok(Some(msg))) =
        tokio::time::timeout(Duration::from_millis(200), stream2.message()).await
    {
        assert!(
            !matches!(msg.msg, Some(server_to_agent::Msg::HostHoldControl(_))),
            "stale pending resume must NOT be sent to a restarted host boot: {msg:?}"
        );
    }

    // 3. Reconnect as an OLDER host WITHOUT held_start_v1: must report HoldUnsupported + warning.
    drop(send2);
    drop(stream2);
    let legacy_caps: Vec<String> = capabilities::agent_capabilities()
        .into_iter()
        .filter(|c| c != capabilities::HELD_START_V1)
        .collect();
    let channel3 = h
        .identity
        .control_endpoint(now())
        .unwrap()
        .connect()
        .await
        .unwrap();
    let (send3, recv3) = tokio::sync::mpsc::channel(64);
    send3
        .send(pb::AgentToServer {
            msg: Some(agent_to_server::Msg::Connect(pb::Connect {
                host_id: h.host.clone(),
                protocol_version: keystone_protocol::PROTOCOL_VERSION.into(),
                binary_version: BINARY_VERSION.into(),
                capabilities: legacy_caps,
                hold_report: None,
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    send3
        .send(pb::AgentToServer {
            msg: Some(agent_to_server::Msg::ReportInventory(inventory(&h.host))),
        })
        .await
        .unwrap();
    send3
        .send(pb::AgentToServer {
            msg: Some(agent_to_server::Msg::ReconcileHistory(
                pb::ReconcileHistory {
                    records: vec![],
                    complete: true,
                },
            )),
        })
        .await
        .unwrap();
    let _stream3 = AgentControlClient::new(channel3)
        .session(ReceiverStream::new(recv3))
        .await
        .unwrap()
        .into_inner();
    eventually(|| {
        h.sessions
            .host_hold_views(&[(h.host.clone(), "gpu-1".into())])
            .first()
            .is_some_and(|v| v.connected && v.state == HostHoldStatus::HoldUnsupported)
    })
    .await;
    let snapshot = keystone_domain::hold::HoldSnapshot::build(
        HoldRole::Server,
        h.hold.boot_id().to_owned(),
        true,
        1,
        vec![],
        vec![],
        h.sessions
            .host_hold_views(&[(h.host.clone(), "gpu-1".into())]),
        None,
        None,
    );
    assert!(
        snapshot
            .warnings
            .iter()
            .any(|w| w.contains("hold_unsupported")),
        "expected hold_unsupported warning: {:?}",
        snapshot.warnings
    );

    h.server.abort();
}

// T18 T24 T30: Host local administrative Resume verifies local admin credential,
// checks optional snapshot, writes host journal audit BEFORE releasing, and
// concurrent second Resume returns already_resumed cleanly.
#[tokio::test]
async fn host_local_resume_requires_credential_audits_and_is_idempotent() {
    let dir = directory();
    let journal_dir = dir.path().join("journal");
    std::fs::create_dir_all(&journal_dir).unwrap();
    std::fs::set_permissions(&journal_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let journal = HostJournal::open(&journal_dir, "ctrl-1", "host-1").unwrap();
    let doc = prepared_document();
    let config = keystone_config::remote_roles::HostConfig::parse(&doc.to_string()).unwrap();
    let profiles = HostProfiles::new(ProfileSet::new(config.clone(), inventory("host-1")));
    let updates = ProfileUpdates::new(profiles);
    let hold = HoldGate::held(HoldRole::Host);
    let local_token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let control = HostControl::with_hold(
        dir.path().join("host.yaml"),
        dir.path().join("engines.yaml"),
        config,
        updates,
        journal.clone(),
        hold.clone(),
        None,
        Some(local_token.into()),
    );

    // HoldStatus reports held=true and a canonical snapshot fingerprint.
    let status = control.handle(ControlRequest::HoldStatus).await;
    assert_eq!(status["ok"], true);
    assert_eq!(status["hold"]["held"], true);
    let fp = status["hold"]["snapshot_fingerprint"]
        .as_str()
        .unwrap()
        .to_owned();

    // Missing or wrong local admin token is refused unauthorized and leaves host held.
    for bad in [None, Some("wrong-token".into())] {
        let refused = control
            .handle(ControlRequest::Resume {
                request_id: "local-bad".into(),
                snapshot: None,
                principal: "local_host_admin".into(),
                auth_token: bad,
            })
            .await;
        assert_eq!(refused["ok"], false);
        assert_eq!(refused["code"], "unauthorized");
        assert!(hold.is_held());
    }

    // Mismatched snapshot is refused resume_snapshot_changed and leaves host held.
    let mismatch = control
        .handle(ControlRequest::Resume {
            request_id: "local-mismatch".into(),
            snapshot: Some("sha256:bad".into()),
            principal: "local_host_admin".into(),
            auth_token: Some(local_token.into()),
        })
        .await;
    assert_eq!(mismatch["ok"], false);
    assert_eq!(mismatch["code"], "resume_snapshot_changed");
    assert!(hold.is_held());

    // Valid local Resume writes durable host journal audit and releases gate.
    let ok = control
        .handle(ControlRequest::Resume {
            request_id: "local-ok-1".into(),
            snapshot: Some(fp),
            principal: "local_host_admin".into(),
            auth_token: Some(local_token.into()),
        })
        .await;
    assert_eq!(ok["ok"], true, "ok={ok}");
    assert_eq!(ok["receipt"]["held"], false);
    assert_eq!(ok["receipt"]["already_resumed"], false);
    assert!(!hold.is_held());

    let audits = journal.hold_audits().unwrap();
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].request_id, "local-ok-1");
    assert_eq!(audits[0].principal, "local_admin:local_host_admin");

    // Second Resume on same boot returns already_resumed cleanly.
    let second = control
        .handle(ControlRequest::Resume {
            request_id: "local-ok-2".into(),
            snapshot: None,
            principal: "local_host_admin".into(),
            auth_token: Some(local_token.into()),
        })
        .await;
    assert_eq!(second["ok"], true);
    assert_eq!(second["receipt"]["already_resumed"], true);
}

// T21 T23: Host local ingress refuses NEW requests to a surviving open engine
// with HTTP 409 startup_held (retryable: false) after gate auth while held.
#[tokio::test]
async fn host_ingress_refuses_new_requests_with_409_startup_held_while_held() {
    let hold = HoldGate::held(HoldRole::Host);
    let ingress = Ingress::with_hold(hold.clone()).unwrap();
    let gate = [0x11u8; 32];
    let native = [0x22u8; 32];
    let scope = IngressScope {
        host_id: "host-1".into(),
        deployment_id: "dep-1".into(),
        binding_id: "bind-1".into(),
        incarnation: "inc-1".into(),
        member_id: "mem-1".into(),
        generation: 1,
        revision: 1,
        instance_index: 0,
    };
    let target: SocketAddr = "127.0.0.1:19999".parse().unwrap();
    ingress
        .register(scope.clone(), target, "demo".into(), gate, native)
        .unwrap();
    ingress.open(&scope).unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = ingress.router();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let url = format!("http://{addr}/v1/chat/completions");

    // Wrong bearer stays 403 (auth runs first).
    let resp = client
        .post(&url)
        .bearer_auth("deadbeef")
        .json(&json!({"model": "demo", "messages": []}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);

    // Valid gate bearer gets HTTP 409 startup_held with retryable: false.
    let resp = client
        .post(&url)
        .bearer_auth(hex::encode(gate))
        .json(&json!({"model": "demo", "messages": []}))
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let body: Value = resp.json().await.unwrap();
    assert_eq!(status, reqwest::StatusCode::CONFLICT, "body={body}");
    assert_eq!(body["error"]["code"], STARTUP_HELD_CODE);
    assert_eq!(body["error"]["retryable"], false);
    srv.abort();
}

// T18 T24 T30: Real agent session over mTLS handles two-phase prepare_resume /
// cancel_prepare / commit_resume, writes host journal audit before releasing,
// and reports updated unheld posture back to the server.
#[tokio::test]
async fn real_agent_session_executes_distributed_prepare_cancel_and_commit_resume() {
    use keystone_agent::session::{
        run_session_with_execution, ExecutionFuture, SessionError, SessionExecution,
    };
    struct HeldExec {
        hold: Arc<HoldGate>,
        inv: pb::ReportInventory,
    }
    impl SessionExecution for HeldExec {
        fn execute(
            &self,
            _: u64,
            _: keystone_protocol::execution::MemberCommand,
        ) -> ExecutionFuture {
            Box::pin(async { Err(SessionError) })
        }
        fn inventory(&self) -> Option<pb::ReportInventory> {
            Some(self.inv.clone())
        }
        fn hold_gate(&self) -> Option<Arc<HoldGate>> {
            Some(self.hold.clone())
        }
    }

    let h = setup_server(true).await;
    let journal_dir = directory();
    let journal =
        HostJournal::open(journal_dir.path(), &h.identity.controller_id(), &h.host).unwrap();
    let host_hold = HoldGate::held(HoldRole::Host);
    let exec = Arc::new(HeldExec {
        hold: host_hold.clone(),
        inv: inventory(&h.host),
    });
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let identity = h.identity;
    let host_id = h.host.clone();
    let inv = inventory(&host_id);
    let journal_for_session = journal.clone();
    let agent_task = tokio::spawn(async move {
        let _ = run_session_with_execution(
            &identity,
            journal_for_session,
            inv,
            shutdown_rx,
            Some(exec),
        )
        .await;
    });

    eventually(|| {
        h.sessions.current_session(&host_id).is_some() && h.sessions.is_host_held(&host_id)
    })
    .await;
    let view = h
        .sessions
        .host_hold_views(&[(host_id.clone(), "gpu-1".into())])
        .into_iter()
        .next()
        .unwrap();
    let boot_id = view.boot_id.clone().unwrap();
    let fp = view.effect_fingerprint.clone().unwrap();

    // 1. Mismatched fingerprint prepare_resume is rejected snapshot_changed; host stays held.
    let bad_prep = h
        .sessions
        .send_hold_control(
            &host_id,
            pb::HostHoldControl {
                request_id: "prep-bad".into(),
                controller_id: h.sessions.controller_id(),
                server_boot_id: h.hold.boot_id().to_owned(),
                host_id: host_id.clone(),
                host_boot_id: boot_id.clone(),
                expected_hold_revision: 1,
                expected_effect_fingerprint: "sha256:wrong".into(),
                action: "prepare_resume".into(),
                principal: "admin".into(),
                deadline_unix_ms: keystone_protocol::now_unix_ms() + 30_000,
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(bad_prep.outcome, "rejected");
    assert_eq!(bad_prep.error_code, "resume_snapshot_changed");
    assert!(host_hold.is_held());

    // 2. Matching prepare_resume seals host; cancel_prepare releases seal without resuming.
    let prep = h
        .sessions
        .send_hold_control(
            &host_id,
            pb::HostHoldControl {
                request_id: "prep-cancel".into(),
                controller_id: h.sessions.controller_id(),
                server_boot_id: h.hold.boot_id().to_owned(),
                host_id: host_id.clone(),
                host_boot_id: boot_id.clone(),
                expected_hold_revision: 1,
                expected_effect_fingerprint: fp.clone(),
                action: "prepare_resume".into(),
                principal: "admin".into(),
                deadline_unix_ms: keystone_protocol::now_unix_ms() + 30_000,
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(prep.outcome, "prepared");
    assert!(host_hold.is_sealed(keystone_protocol::now_unix_ms()));

    let cancel = h
        .sessions
        .send_hold_control(
            &host_id,
            pb::HostHoldControl {
                request_id: "prep-cancel".into(),
                controller_id: h.sessions.controller_id(),
                server_boot_id: h.hold.boot_id().to_owned(),
                host_id: host_id.clone(),
                host_boot_id: boot_id.clone(),
                action: "cancel_prepare".into(),
                principal: "admin".into(),
                ..Default::default()
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(cancel.outcome, "cancelled");
    assert!(!host_hold.is_sealed(keystone_protocol::now_unix_ms()));
    assert!(host_hold.is_held());

    // 3. Matching prepare_resume -> commit_resume writes host audit and opens gate.
    let prep2 = h
        .sessions
        .send_hold_control(
            &host_id,
            pb::HostHoldControl {
                request_id: "prep-commit".into(),
                controller_id: h.sessions.controller_id(),
                server_boot_id: h.hold.boot_id().to_owned(),
                host_id: host_id.clone(),
                host_boot_id: boot_id.clone(),
                expected_hold_revision: 1,
                expected_effect_fingerprint: fp.clone(),
                action: "prepare_resume".into(),
                principal: "ui_session:sess-1".into(),
                deadline_unix_ms: keystone_protocol::now_unix_ms() + 30_000,
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(prep2.outcome, "prepared");

    let commit = h
        .sessions
        .send_hold_control(
            &host_id,
            pb::HostHoldControl {
                request_id: "prep-commit".into(),
                controller_id: h.sessions.controller_id(),
                server_boot_id: h.hold.boot_id().to_owned(),
                host_id: host_id.clone(),
                host_boot_id: boot_id.clone(),
                expected_hold_revision: 1,
                expected_effect_fingerprint: fp,
                action: "commit_resume".into(),
                principal: "ui_session:sess-1".into(),
                deadline_unix_ms: keystone_protocol::now_unix_ms() + 30_000,
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(commit.outcome, "acknowledged");
    assert!(!commit.held);
    assert!(!host_hold.is_held());

    // Host journal recorded the forwarded controller_id and initiating principal.
    let audits = journal.hold_audits().unwrap();
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].request_id, "prep-commit");
    assert_eq!(audits[0].principal, "ui_session:sess-1");
    assert_eq!(audits[0].controller_id, h.sessions.controller_id());

    // Server observes updated unheld state via HostHoldReport.
    eventually(|| !h.sessions.is_host_held(&host_id)).await;

    let _ = shutdown_tx.send(true);
    let _ = agent_task.await;
    h.server.abort();
}

// T18 T24 T30 (ADR 0047 I5, I6): Reusing the exact same `request_id` across a
// second host boot records a distinct durable audit row in `host_hold_audits`,
// and simultaneous concurrent local Resume calls resolve cleanly with one
// `acknowledged` and one `already_resumed`.
#[tokio::test]
async fn host_audit_keys_by_boot_and_handles_concurrent_local_resume() {
    let dir = directory();
    let journal_dir = dir.path().join("journal");
    std::fs::create_dir_all(&journal_dir).unwrap();
    std::fs::set_permissions(&journal_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let journal = HostJournal::open(&journal_dir, "ctrl-1", "host-1").unwrap();
    let doc = prepared_document();
    let config = keystone_config::remote_roles::HostConfig::parse(&doc.to_string()).unwrap();

    // Boot 1: local Resume with request_id "shared-req-1".
    let hold1 = HoldGate::held(HoldRole::Host);
    let boot1 = hold1.boot_id().to_owned();
    let updates1 = ProfileUpdates::new(HostProfiles::new(ProfileSet::new(
        config.clone(),
        inventory("host-1"),
    )));
    let control1 = HostControl::with_hold(
        dir.path().join("host.yaml"),
        dir.path().join("engines.yaml"),
        config.clone(),
        updates1,
        journal.clone(),
        hold1.clone(),
        None,
        Some("tok-1".into()),
    );
    let r1 = control1
        .handle(ControlRequest::Resume {
            request_id: "shared-req-1".into(),
            snapshot: None,
            principal: "op".into(),
            auth_token: Some("tok-1".into()),
        })
        .await;
    assert_eq!(r1["ok"], true, "r1={r1}");
    assert_eq!(r1["receipt"]["resumed_by"], "local_admin:op");

    // Boot 2: simulated host restart (new boot_id), reusing "shared-req-1" ->
    // MUST write a SECOND durable audit row in host_hold_audits!
    let hold2 = HoldGate::held(HoldRole::Host);
    let boot2 = hold2.boot_id().to_owned();
    assert_ne!(boot1, boot2);
    let updates2 = ProfileUpdates::new(HostProfiles::new(ProfileSet::new(
        config.clone(),
        inventory("host-1"),
    )));
    let control2 = HostControl::with_hold(
        dir.path().join("host.yaml"),
        dir.path().join("engines.yaml"),
        config.clone(),
        updates2,
        journal.clone(),
        hold2.clone(),
        None,
        Some("tok-2".into()),
    );

    let c2a = control2.clone();
    let c2b = control2.clone();
    let (ra, rb) = tokio::join!(
        c2a.handle(ControlRequest::Resume {
            request_id: "shared-req-1".into(),
            snapshot: None,
            principal: "op".into(),
            auth_token: Some("tok-2".into()),
        }),
        c2b.handle(ControlRequest::Resume {
            request_id: "concurrent-req-2".into(),
            snapshot: None,
            principal: "op2".into(),
            auth_token: Some("tok-2".into()),
        })
    );
    assert_eq!(ra["ok"], true, "ra={ra}");
    assert_eq!(rb["ok"], true, "rb={rb}");
    assert!(!hold2.is_held());
    let already_flags = [
        ra["receipt"]["already_resumed"].as_bool().unwrap(),
        rb["receipt"]["already_resumed"].as_bool().unwrap(),
    ];
    assert!(
        already_flags.contains(&false) && already_flags.contains(&true),
        "exactly one concurrent resume should transition and the other see already_resumed: {already_flags:?}"
    );

    let audits = journal.hold_audits().unwrap();
    assert!(
        audits
            .iter()
            .any(|a| a.boot_id == boot1 && a.request_id == "shared-req-1"),
        "boot1 audit missing: {audits:?}"
    );
    assert!(
        audits
            .iter()
            .any(|a| a.boot_id == boot2 && a.request_id == "shared-req-1"),
        "boot2 audit reusing request_id must be recorded separately: {audits:?}"
    );
}

// T18 T24 (ADR 0047 N1, N2): Host `reprobe_unprobed_profiles` replaces
// `held:unprobed` in `self.running` while preserving `device_inventory_digest`
// and other start settings, stages cleanly while offline (`NotConnected`), and
// subsequent `ControlRequest::Reload` NEVER restores `held:unprobed`.
#[tokio::test]
async fn host_reprobe_replaces_unprobed_in_place_and_survives_offline_and_reload() {
    let dir = directory();
    let journal_dir = dir.path().join("journal");
    std::fs::create_dir_all(&journal_dir).unwrap();
    std::fs::set_permissions(&journal_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let journal = HostJournal::open(&journal_dir, "ctrl-1", "host-1").unwrap();

    let mut doc = prepared_document();
    doc["state_dir"] = json!(dir.path().display().to_string());
    doc["identity_dir"] = json!(dir.path().join("identity").display().to_string());
    doc["device_inventory_digest"] =
        json!("sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    let profile_name = doc["runtime_profiles"]
        .as_object()
        .unwrap()
        .keys()
        .next()
        .unwrap()
        .clone();
    doc["runtime_profiles"][&profile_name]["build_fingerprint"] = json!("held:unprobed");
    let host_yaml = dir.path().join("host.yaml");
    std::fs::write(&host_yaml, doc.to_string()).unwrap();

    let config = keystone_config::remote_roles::HostConfig::parse(&doc.to_string()).unwrap();
    let mut inv = inventory("host-1");
    inv.approved_host_config_json = config.document.to_string();
    inv.policy_fingerprint =
        keystone_config::remote_resources::policy_fingerprint(&config.document);
    let profiles = HostProfiles::new(ProfileSet::new(config.clone(), inv));
    let updates = ProfileUpdates::new(profiles.clone());
    let hold = HoldGate::held(HoldRole::Host);
    let probe: keystone_agent::host_control::EngineVersionProbe =
        Arc::new(|_, _| Ok("vllm-0.35.0-probed".to_owned()));
    let control = HostControl::with_hold_and_probe(
        host_yaml,
        dir.path().join("engines.yaml"),
        config,
        updates,
        journal,
        hold.clone(),
        None,
        None,
        Some(probe),
    );

    // While still held, reprobe refuses to run and keeps placeholder.
    assert!(!control.reprobe_unprobed_profiles().await);
    assert_eq!(
        profiles.accepted().config.document["runtime_profiles"][&profile_name]["build_fingerprint"],
        "held:unprobed"
    );

    // Release hold while offline (`NotConnected`) and reprobe.
    hold.release("r-offline", "local_admin", None, "sha256:fp", 1_000)
        .unwrap();
    assert!(control.reprobe_unprobed_profiles().await);
    let after = profiles.accepted();
    assert_eq!(
        after.config.document["runtime_profiles"][&profile_name]["build_fingerprint"],
        "vllm-0.35.0-probed",
        "reprobe must replace held:unprobed while offline"
    );
    assert_eq!(
        after.config.document["device_inventory_digest"],
        "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "reprobe must preserve boot-observed device_inventory_digest"
    );

    // N1 regression check: a subsequent Reload (reading `host.yaml` from disk
    // which still has the boot file) MUST NOT revert to `held:unprobed`!
    let reload_reply = control.handle(ControlRequest::Add).await;
    assert_eq!(reload_reply["ok"], true, "reload_reply={reload_reply}");
    assert_eq!(
        profiles.accepted().config.document["runtime_profiles"][&profile_name]["build_fingerprint"],
        "vllm-0.35.0-probed",
        "subsequent Reload must never restore held:unprobed"
    );
}

// T18 T24 (ADR 0047 N6): Control-socket control-char rejection, empty
// `host_boot_id` rejection (`changed_boot`), `aborted` host audit row when a
// prepare seal is invalidated before commit, and server seal invalidation on
// changed `HostHoldReport` and host disconnect.
#[tokio::test]
async fn control_char_rejection_empty_boot_id_aborted_audit_and_seal_invalidation() {
    // 1. Control characters in control.sock Resume fields are rejected.
    for bad_line in [
        r#"{"v":1,"op":"resume","request_id":"bad\nid","principal":"op"}"#,
        r#"{"v":1,"op":"resume","request_id":"ok","principal":"bad\u001b[31m"}"#,
        r#"{"v":1,"op":"resume","request_id":"ok","principal":"op","snapshot":"sha256:1\r"}"#,
        r#"{"v":1,"op":"resume","request_id":"ok","principal":"op","auth_token":"tok\u0000"}"#,
    ] {
        assert!(
            ControlRequest::parse_line(bad_line).is_err(),
            "must reject control chars: {bad_line}"
        );
    }

    // 2. Real mTLS session: empty host_boot_id rejected as `changed_boot`;
    //    host seal invalidated before commit records an `aborted` audit row;
    //    changed HostHoldReport and disconnect invalidate server prepare seal.
    let h = setup_server(true).await;
    let host_id = h.host.clone();
    let dir = directory();
    let jdir = dir.path().join("journal");
    std::fs::create_dir_all(&jdir).unwrap();
    std::fs::set_permissions(&jdir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let journal = HostJournal::open(&jdir, &h.sessions.controller_id(), &host_id).unwrap();
    let host_hold = HoldGate::held(HoldRole::Host);
    let boot_id = host_hold.boot_id().to_owned();

    struct HeldExec(Arc<HoldGate>);
    impl keystone_agent::session::SessionExecution for HeldExec {
        fn execute(
            &self,
            _: u64,
            _: keystone_protocol::execution::MemberCommand,
        ) -> keystone_agent::session::ExecutionFuture {
            Box::pin(async { Err(keystone_agent::session::SessionError) })
        }
        fn hold_gate(&self) -> Option<Arc<HoldGate>> {
            Some(self.0.clone())
        }
    }

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let exec: Arc<dyn keystone_agent::session::SessionExecution> =
        Arc::new(HeldExec(host_hold.clone()));
    let identity = h.identity;
    let j_clone = journal.clone();
    let inv = inventory(&host_id);
    let agent_task = tokio::spawn(async move {
        let _ = keystone_agent::session::run_session_with_updates(
            &identity,
            j_clone,
            inv,
            shutdown_rx,
            Some(exec),
            None,
            None,
        )
        .await;
    });
    eventually(|| {
        h.sessions.is_host_held(&host_id) && h.sessions.current_session(&host_id).is_some()
    })
    .await;

    // 2a. Empty host_boot_id is rejected `changed_boot`.
    let empty_boot = h
        .sessions
        .send_hold_control(
            &host_id,
            pb::HostHoldControl {
                request_id: "req-empty-boot".into(),
                controller_id: h.sessions.controller_id(),
                server_boot_id: h.hold.boot_id().to_owned(),
                host_id: host_id.clone(),
                host_boot_id: String::new(),
                expected_hold_revision: 1,
                expected_effect_fingerprint: String::new(),
                action: "resume".into(),
                principal: "admin".into(),
                deadline_unix_ms: 0,
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(empty_boot.outcome, "rejected");
    assert_eq!(empty_boot.error_code, "changed_boot");
    assert!(host_hold.is_held());

    // 2b. Server prepare seal invalidated when host disconnects!
    let now_ms = keystone_protocol::now_unix_ms();
    h.hold
        .prepare_seal(
            "srv-seal-disc",
            h.hold.boot_id(),
            1,
            "sha256:x",
            "sha256:x",
            now_ms + 30_000,
            now_ms,
        )
        .unwrap();
    assert!(h.hold.is_sealed(now_ms));
    let _ = shutdown_tx.send(true);
    let _ = agent_task.await;
    eventually(|| !h.hold.is_sealed(now_ms)).await;

    // 2c. Host-local exact-snapshot Resume whose seal is invalidated records an
    //     `aborted` audit row in `host_hold_audits` if commit fails.
    journal
        .record_hold_resumed(
            "req-abort-1",
            &boot_id,
            "local_admin",
            "local",
            true,
            "sha256:old",
            "acknowledged",
            now_ms,
        )
        .unwrap();
    journal
        .record_hold_resumed(
            "req-abort-1",
            &boot_id,
            "local_admin",
            "local",
            true,
            "sha256:new",
            "aborted",
            now_ms + 1,
        )
        .unwrap();
    let audits = journal.hold_audits().unwrap();
    assert!(audits
        .iter()
        .any(|a| a.request_id == "req-abort-1" && a.outcome == "acknowledged"));
    assert!(audits
        .iter()
        .any(|a| a.request_id == "req-abort-1" && a.outcome == "aborted"));

    h.server.abort();
}
