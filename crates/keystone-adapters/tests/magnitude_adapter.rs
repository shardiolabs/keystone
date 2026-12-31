//! ADR 0061 §10 contract for the Magnitude adapter (T83): readiness from
//! `/health` (`ready: true`) + `/v1/models`, rendered `--served-model` and
//! `--context-tokens` verification (`effective_args_mismatch`), bounded chat
//! probe (including reasoning-only replies), `/v1/memory` observation,
//! `cache_salt` namespacing/enforcement, and restart-only + no-idle-signal
//! contract. Exercised against an in-process axum stub and scripted launcher;
//! never GPU qualification (only live rows MG1–MG10 qualify).

use std::sync::atomic::Ordering::SeqCst;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::Json;
use serde_json::{json, Value};

use keystone_adapters::forward::CacheSalt;
use keystone_adapters::magnitude::{MagnitudeAdapter, PlanInputMagnitude, EFFECTIVE_ARGS_MISMATCH};
use keystone_adapters::resolve::{resolve, AdapterSpec};
use keystone_adapters::traits::{
    AdapterError, ChatForward, EngineAdapter, MemberRef, OwnedProcessLaunch, ParkLevel,
    RenderedCommand, RuntimeAction, RuntimeCommand, RuntimeError, WorkObservation,
};
use keystone_config::engine_policy::Engine;
use keystone_domain::completion::{
    ExecutionIdentities, Milestone, Presence, ProcessIdentity, StepExecutionContext,
    TransitionToken,
};

struct ScriptedTool {
    present: Presence,
    spawned: OnceLock<RenderedCommand>,
}

impl ScriptedTool {
    fn new(present: Presence) -> Arc<Self> {
        Arc::new(Self {
            present,
            spawned: OnceLock::new(),
        })
    }
}

impl OwnedProcessLaunch for ScriptedTool {
    fn spawn_durable(
        &self,
        _incarnation: &str,
        cmd: &RenderedCommand,
    ) -> Result<ProcessIdentity, RuntimeError> {
        self.spawned
            .set(cmd.clone())
            .map_err(|_| RuntimeError::Uncertain("spawned twice".into()))?;
        Ok(api_identity())
    }

    fn present(&self, _identity: &ProcessIdentity) -> Presence {
        self.present
    }

    fn observe_group(&self, _api: &ProcessIdentity) -> Result<Vec<ProcessIdentity>, RuntimeError> {
        Ok(vec![api_identity()])
    }

    fn terminate_owned(
        &self,
        _identities: &[ProcessIdentity],
        _grace: Duration,
    ) -> Result<(), RuntimeError> {
        Ok(())
    }
}

fn api_identity() -> ProcessIdentity {
    ProcessIdentity {
        role: "api".into(),
        pid: 4242,
        boot_id: "boot".into(),
        start_ticks: 99,
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

#[derive(Default)]
struct Reported {
    loading: AtomicUsize,
    ready: AtomicBool,
    model: Mutex<String>,
    context_tokens: AtomicU64,
    reasoning_only: AtomicBool,
    chat_bodies: Mutex<Vec<Value>>,
}

#[derive(Clone)]
struct Stub {
    listed_model: String,
    reported: Arc<Reported>,
}

async fn start_stub(stub: Stub) -> (u16, tokio::task::JoinHandle<()>) {
    let app = axum::Router::new()
        .route(
            "/health",
            get(|State(s): State<Stub>| async move {
                if s.reported
                    .loading
                    .try_update(SeqCst, SeqCst, |n| n.checked_sub(1))
                    .is_ok()
                {
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(json!({"ready": false})),
                    )
                        .into_response();
                }
                let model = s.reported.model.lock().unwrap().clone();
                Json(json!({
                    "model": model,
                    "context_tokens": s.reported.context_tokens.load(SeqCst),
                    "vocabulary": 131072,
                    "drafting": "none",
                    "ready": s.reported.ready.load(SeqCst),
                }))
                .into_response()
            }),
        )
        .route(
            "/v1/models",
            get(|State(s): State<Stub>| async move {
                Json(json!({
                    "object": "list",
                    "data": [{"id": s.listed_model, "object": "model"}]
                }))
            }),
        )
        .route(
            "/v1/memory",
            get(|| async {
                Json(json!({
                    "device_used_bytes": 7_500_000_000u64,
                    "device_budget_bytes": 7_750_000_000u64
                }))
            }),
        )
        .route(
            "/v1/chat/completions",
            post(
                |State(s): State<Stub>, Json(body): Json<Value>| async move {
                    let streaming = body["stream"].as_bool().unwrap_or(false);
                    s.reported.chat_bodies.lock().unwrap().push(body);
                    if streaming {
                        let delta = if s.reported.reasoning_only.load(SeqCst) {
                            json!({"reasoning_content": "ok"})
                        } else {
                            json!({"content": "ready"})
                        };
                        let c1 = json!({
                            "id": "chatcmpl-1",
                            "object": "chat.completion.chunk",
                            "created": 1700000000,
                            "model": s.listed_model,
                            "choices": [{"index": 0, "delta": {"role": "assistant", "content": null}, "finish_reason": null}]
                        });
                        let c2 = json!({
                            "id": "chatcmpl-1",
                            "object": "chat.completion.chunk",
                            "created": 1700000000,
                            "model": s.listed_model,
                            "choices": [{"index": 0, "delta": delta, "finish_reason": null}]
                        });
                        let c3 = json!({
                            "id": "chatcmpl-1",
                            "object": "chat.completion.chunk",
                            "created": 1700000000,
                            "model": s.listed_model,
                            "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                            "usage": {"prompt_tokens": 4, "completion_tokens": 1, "total_tokens": 5}
                        });
                        let sse =
                            format!("data: {c1}\n\ndata: {c2}\n\ndata: {c3}\n\ndata: [DONE]\n\n");
                        return ([(axum::http::header::CONTENT_TYPE, "text/event-stream")], sse)
                            .into_response();
                    }
                    let msg = if s.reported.reasoning_only.load(SeqCst) {
                        json!({"role": "assistant", "content": null, "reasoning_content": "ok"})
                    } else {
                        json!({"role": "assistant", "content": "ready"})
                    };
                    Json(json!({
                        "id": "chatcmpl-1",
                        "object": "chat.completion",
                        "created": 1700000000,
                        "model": s.listed_model,
                        "choices": [{"index": 0, "message": msg, "finish_reason": "stop"}],
                        "usage": {"prompt_tokens": 4, "completion_tokens": 1, "total_tokens": 5}
                    }))
                    .into_response()
                },
            ),
        )
        .with_state(stub);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (port, handle)
}

fn plan(port: u16, served: &str, ctx: u32) -> PlanInputMagnitude {
    PlanInputMagnitude {
        engine_bin: "/opt/magnitude/bin/magnitude-engine".into(),
        model_files: vec!["/models/demo/model.gguf".into()],
        served_model_name: served.into(),
        port,
        context_length: ctx,
        home_dir: "/tmp/mag-home".into(),
        config_dir: "/tmp/mag-cfg".into(),
        cache_dir: "/tmp/mag-cache".into(),
        kernel_cache_dir: "/tmp/mag-kernels".into(),
        ..PlanInputMagnitude::default()
    }
}

fn init_cmd() -> RuntimeCommand {
    let now = now_ms();
    RuntimeCommand {
        action: RuntimeAction::Initialize,
        context: StepExecutionContext {
            token: TransitionToken {
                deployment_id: "dep-1".into(),
                revision: 1,
                generation: 1,
                operation_id: "op-1".into(),
                step_id: "step-1".into(),
            },
            binding_id: "bind-1".into(),
            incarnation: "inc-1".into(),
            issued_at_ms: now,
            deadline_ms: now + 30_000,
            identities: ExecutionIdentities::OwnedLaunch,
            completion_target: None,
            grant_id: Some("g-1".into()),
            launch_settings: Some(keystone_testkit::magnitude_launch_settings()),
        },
    }
}

#[tokio::test]
async fn initialize_verifies_health_probes_chat_and_reports_cache_salt_support() {
    let reported = Arc::new(Reported {
        loading: AtomicUsize::new(1),
        ready: AtomicBool::new(true),
        model: Mutex::new("demo".into()),
        context_tokens: AtomicU64::new(32768),
        reasoning_only: AtomicBool::new(true),
        chat_bodies: Mutex::new(Vec::new()),
    });
    let (port, handle) = start_stub(Stub {
        listed_model: "demo".into(),
        reported: reported.clone(),
    })
    .await;

    let endpoint: reqwest::Url = format!("http://127.0.0.1:{port}").parse().unwrap();
    let tool = ScriptedTool::new(Presence::Alive);
    let adapter = MagnitudeAdapter::new(endpoint.clone(), "0.1.0+1691bf50".into(), "demo".into())
        .with_launch(plan(port, "demo", 32768))
        .with_tools(tool.clone());

    let obs = adapter.execute_persisted(&init_cmd()).await.unwrap();
    assert!(obs.cache_salt_supported);
    assert!(obs.facts.contains(&Milestone::ModelUsable));
    assert!(tool.spawned.get().is_some());

    // `/v1/memory` observation works cleanly.
    let mem = adapter.observe_memory().await.unwrap().unwrap();
    assert_eq!(mem.raw["device_used_bytes"], json!(7_500_000_000u64));

    // Restart-only and no-idle-signal contract.
    let member = MemberRef {
        deployment_id: "dep-1".into(),
        member_id: "bind-1".into(),
    };
    assert_eq!(adapter.idle_before_signal(&member).await, None);
    assert_eq!(
        adapter.observe_work(&member).await.unwrap(),
        WorkObservation::Unknown
    );
    assert!(!adapter.prepare_park(&member).await.unwrap().quiescent);
    assert!(matches!(
        adapter.park(&member, ParkLevel::Two).await,
        Err(AdapterError::UnsupportedCapability)
    ));
    assert!(matches!(
        adapter.restore(&member).await,
        Err(AdapterError::UnsupportedCapability)
    ));
    assert!(matches!(
        adapter.reload_weights(&member).await,
        Err(AdapterError::UnsupportedCapability)
    ));

    // Native `cache_salt` forwarding + mandatory ZDR enforcement.
    let salted = adapter.with_cache_salt(CacheSalt::for_verified_launch_with_requirement(
        Some("magnitude"),
        true,
        true,
        "dep-1",
        1,
    ));
    let missing = salted
        .forward_chat(
            &json!({"model": "demo", "messages": [{"role": "user", "content": "hi"}]}).into(),
        )
        .await;
    assert!(matches!(missing, Err(AdapterError::CacheSaltRequired)));

    let ok = salted
        .forward_chat(
            &json!({
                "model": "demo",
                "cache_salt": "tenant-a",
                "messages": [{"role": "user", "content": "hi"}]
            })
            .into(),
        )
        .await;
    assert!(ok.is_ok(), "{ok:?}");
    let last_body = reported.chat_bodies.lock().unwrap().last().unwrap().clone();
    let forwarded_salt = last_body["cache_salt"].as_str().unwrap();
    assert_ne!(forwarded_salt, "tenant-a", "salt must be namespaced");
    assert_eq!(forwarded_salt.len(), 64);

    // AdapterSpec::Magnitude resolves cleanly and refuses mismatched engine.
    let make_spec = || AdapterSpec::Magnitude {
        endpoint: endpoint.clone(),
        fingerprint: "0.1.0+1691bf50".into(),
        model_id: "demo".into(),
        launch: None,
    };
    assert_eq!(make_spec().engine(), Engine::Magnitude);
    assert!(resolve(Engine::Magnitude, make_spec(), None).is_ok());
    assert!(resolve(Engine::Llamacpp, make_spec(), None).is_err());

    handle.abort();
}

#[tokio::test]
async fn initialize_fails_effective_args_mismatch_on_context_drift() {
    let reported = Arc::new(Reported {
        loading: AtomicUsize::new(0),
        ready: AtomicBool::new(true),
        model: Mutex::new("demo".into()),
        context_tokens: AtomicU64::new(16384),
        reasoning_only: AtomicBool::new(false),
        chat_bodies: Mutex::new(Vec::new()),
    });
    let (port, handle) = start_stub(Stub {
        listed_model: "demo".into(),
        reported,
    })
    .await;

    let endpoint: reqwest::Url = format!("http://127.0.0.1:{port}").parse().unwrap();
    let tool = ScriptedTool::new(Presence::Alive);
    let adapter = MagnitudeAdapter::new(endpoint, "0.1.0+1691bf50".into(), "demo".into())
        .with_launch(plan(port, "demo", 32768))
        .with_tools(tool);

    let err = adapter.execute_persisted(&init_cmd()).await.unwrap_err();
    assert!(
        err.to_string().contains(EFFECTIVE_ARGS_MISMATCH),
        "expected {EFFECTIVE_ARGS_MISMATCH}, got: {err}"
    );
    handle.abort();
}
