//! ADR 0039 §9, §10 (T41): the TensorFold adapter on the native line,
//! against the testkit's native fake (`keystone_testkit::tensorfold_native`):
//! readiness through a refused connection and 1.1.5's 503 bodies, the
//! `max_batch_size` check, the Initialize step without a build, and the
//! `/metrics` idle read. Nothing here qualifies a native engine recipe.
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use keystone_adapters::llamacpp::EFFECTIVE_ARGS_MISMATCH;
use keystone_adapters::tensorfold::{
    render_command, wait_idle, PlanInputTensorfold, TensorfoldAdapter,
};
use keystone_adapters::traits::{
    EngineAdapter, EngineWork, MemberRef, Readiness, RuntimeAction, RuntimeCommand,
};
use keystone_config::tensorfold_native::TensorfoldLine;
use keystone_domain::completion::{
    ExecutionIdentities, Milestone, ProcessIdentity, StepExecutionContext, TransitionToken,
};
use keystone_testkit::{FakeTensorfoldNative, NativeHealthMode, NativeRelease, ScriptedTool};

const SERVED: &str = "nemotron";

fn url(port: u16) -> reqwest::Url {
    format!("http://127.0.0.1:{port}").parse().unwrap()
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

fn member() -> MemberRef {
    MemberRef {
        deployment_id: "d-1".into(),
        member_id: "b-1".into(),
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

fn reader(fake: &FakeTensorfoldNative, served: &str) -> TensorfoldAdapter {
    TensorfoldAdapter::new(url(fake.port()), "1.1.5".into(), served.into())
        .with_line(TensorfoldLine::Native)
}

fn native_plan(port: u16, warm_startup_ms: i64) -> PlanInputTensorfold {
    PlanInputTensorfold {
        line: TensorfoldLine::Native,
        engine_bin: "/home/u/tensorfold-1.0.0/bin/tensorfold-native".into(),
        model_path: "/srv/models/nemotron".into(),
        served_model_name: SERVED.into(),
        port,
        context_length: 32768,
        parallel: Some(8),
        warm_startup_ms,
        ..PlanInputTensorfold::default()
    }
}

fn initialize_command(deadline_in_ms: i64) -> RuntimeCommand {
    RuntimeCommand {
        action: RuntimeAction::Initialize,
        context: StepExecutionContext {
            token: TransitionToken {
                deployment_id: "d-1".into(),
                revision: 1,
                generation: 1,
                operation_id: "o-1".into(),
                step_id: "s-1".into(),
            },
            binding_id: "b-1".into(),
            incarnation: "i-1".into(),
            issued_at_ms: now_ms(),
            deadline_ms: now_ms() + deadline_in_ms,
            identities: ExecutionIdentities::OwnedLaunch,
            completion_target: None,
            grant_id: Some("g-1".into()),
            launch_settings: Some(keystone_testkit::tensorfold_launch_settings()),
        },
    }
}

fn launching(plan: PlanInputTensorfold, port: u16) -> (TensorfoldAdapter, Arc<ScriptedTool>) {
    let tool = Arc::new(ScriptedTool::alive(api_identity(), vec![]));
    let adapter = TensorfoldAdapter::new(url(port), "1.0.0".into(), SERVED.into())
        .with_launch(plan)
        .with_tools(tool.clone());
    (adapter, tool)
}

// T41 (ADR 0039 §9): a refused connection is still loading; 1.1.5's 503
// bodies and a key-configured bare `{"status": "ok"}` are not ready; ready
// needs `status: ok` with the served name in `model_ids` and `/v1/models`.
#[tokio::test]
async fn readiness_waits_through_refused_connections_and_503_bodies() {
    let fake = FakeTensorfoldNative::new(NativeRelease::V1_3_7, SERVED, 8);
    let adapter = reader(&fake, SERVED);
    let one = member();
    let ready = || adapter.check_readiness(&one);
    assert_eq!(ready().await.unwrap(), Readiness::Initializing, "refused");
    fake.set_health(NativeHealthMode::Unavailable);
    fake.load().await;
    assert_eq!(
        ready().await.unwrap(),
        Readiness::Initializing,
        "503 unavailable"
    );
    fake.set_health(NativeHealthMode::Draining);
    assert_eq!(
        ready().await.unwrap(),
        Readiness::Initializing,
        "503 draining"
    );
    fake.set_health(NativeHealthMode::KeyConfigured);
    assert_eq!(
        ready().await.unwrap(),
        Readiness::Initializing,
        "no model_ids"
    );
    fake.set_health(NativeHealthMode::Serving);
    assert_eq!(ready().await.unwrap(), Readiness::Ready);
    assert_eq!(
        reader(&fake, "another")
            .check_readiness(&member())
            .await
            .unwrap(),
        Readiness::Initializing,
        "the served name must be listed"
    );
    // The 0.6 read of the same engine never reads ready: the line decides.
    let python = TensorfoldAdapter::new(url(fake.port()), "1.1.5".into(), SERVED.into());
    assert!(!matches!(
        python.check_readiness(&member()).await,
        Ok(Readiness::Ready)
    ));
}

// T41 (ADR 0039 §9, §2): Initialize spawns the rendered native command with
// §5's environment, waits through the refused connection while the engine
// loads, probes once and reports one process; nothing is built.
#[tokio::test]
async fn initialize_waits_for_the_listener_and_reports_one_process() {
    let port = FakeTensorfoldNative::new(NativeRelease::V1_0_0, SERVED, 8).port();
    let plan = native_plan(port, 20_000);
    let argv = render_command(&plan).unwrap().argv;
    let fake = FakeTensorfoldNative::from_argv(NativeRelease::V1_0_0, &argv).unwrap();
    assert_eq!(fake.port(), port);
    fake.load_after(Duration::from_millis(1_200));
    let (adapter, tool) = launching(plan, port);
    let started = Instant::now();
    let observation = adapter
        .execute_persisted(&initialize_command(30_000))
        .await
        .unwrap();
    assert!(started.elapsed() >= Duration::from_millis(1_200));
    assert_eq!(observation.identities, vec![api_identity()]);
    assert!(observation.facts.contains(&Milestone::ModelUsable));
    assert!(observation.kernel_builds.is_empty());
    assert_eq!(fake.chats(), 1, "one probe");
    let spawned = tool.spawned();
    assert_eq!(spawned[0].argv, argv);
    let env = &spawned[0].env;
    assert_eq!(env["TENSORFOLD_MEMORY_RESERVE_GIB"], "2");
    for absent in [
        "TORCH_EXTENSIONS_DIR",
        "MAX_JOBS",
        "CUDA_HOME",
        "TRANSFORMERS_OFFLINE",
    ] {
        assert!(!env.contains_key(absent), "{absent}");
    }
    assert_eq!(env["PATH"], keystone_adapters::engine_env::SYSTEM_PATH);
}

// T41 (ADR 0039 §9): a 503 that lasts to the start bound fails the launch
// with its body in the failure.
#[tokio::test]
async fn a_503_to_the_start_bound_fails_with_its_body() {
    let fake = FakeTensorfoldNative::new(NativeRelease::V1_1_5, SERVED, 8);
    fake.set_health(NativeHealthMode::Draining);
    fake.set_work(2, 0);
    fake.load().await;
    let (adapter, _) = launching(native_plan(fake.port(), 1_500), fake.port());
    let started = Instant::now();
    let error = adapter
        .execute_persisted(&initialize_command(20_000))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        started.elapsed() < Duration::from_secs(6),
        "the ordinary bound"
    );
    assert!(
        error.contains("503")
            && error.contains(r#"{"status": "draining", "requests_in_progress": 2}"#),
        "{error}"
    );
    assert_eq!(fake.chats(), 0);
}

// T41 (SPEC §8.2, ADR 0039 §9): `/health` `max_batch_size` other than the
// rendered `--parallel` fails Initialize `effective_args_mismatch` before
// the probe; the arguments' own count is what is compared when they carry
// one.
#[tokio::test]
async fn a_different_max_batch_size_is_effective_args_mismatch() {
    let fake = FakeTensorfoldNative::new(NativeRelease::V1_0_0, SERVED, 8);
    fake.set_max_batch_size(4);
    fake.load().await;
    let (adapter, _) = launching(native_plan(fake.port(), 10_000), fake.port());
    let error = adapter
        .execute_persisted(&initialize_command(20_000))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        error.contains(EFFECTIVE_ARGS_MISMATCH)
            && error.contains("max_batch_size 4")
            && error.contains("--parallel 8"),
        "{error}"
    );
    assert_eq!(fake.chats(), 0, "no probe");

    let port = FakeTensorfoldNative::new(NativeRelease::V1_0_0, SERVED, 8).port();
    let mut own = native_plan(port, 10_000);
    own.parallel = None;
    own.extra_args = vec!["--parallel".into(), "4".into()];
    let argv = render_command(&own).unwrap().argv;
    let fake = FakeTensorfoldNative::from_argv(NativeRelease::V1_0_0, &argv).unwrap();
    fake.load().await;
    let (adapter, _) = launching(own, port);
    adapter
        .execute_persisted(&initialize_command(20_000))
        .await
        .unwrap();
}

// T41 (ADR 0039 §10): the idle read is one `/metrics` scrape: both gauges 0
// signal at once; work in either holds the signal back at the bound.
#[tokio::test]
async fn the_idle_read_signals_on_zero_and_zero_and_holds_back_on_work() {
    let fake = FakeTensorfoldNative::new(NativeRelease::V1_0_0, SERVED, 8);
    fake.load().await;
    let adapter = reader(&fake, "");
    assert_eq!(
        adapter.idle_before_signal(&member()).await,
        Some(EngineWork::Idle)
    );
    let started = Instant::now();
    assert!(
        wait_idle(
            &adapter,
            &member(),
            Duration::from_secs(10),
            std::future::pending()
        )
        .await
    );
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(adapter.engine_quiescent(&member(), 0).await);
    for (running, waiting) in [(1, 0), (0, 1)] {
        fake.set_work(running, waiting);
        assert_eq!(
            adapter.idle_before_signal(&member()).await,
            Some(EngineWork::Busy),
            "{running} {waiting}"
        );
    }
    let started = Instant::now();
    assert!(
        !wait_idle(
            &adapter,
            &member(),
            Duration::from_secs(1),
            std::future::pending()
        )
        .await
    );
    assert!(started.elapsed() >= Duration::from_secs(1));
}

// T41 (ADR 0039 §10): a refused connection is not listening and signals at
// once; a `/metrics` that does not answer signals when the bound ends.
#[tokio::test]
async fn a_refused_connection_signals_at_once_and_unanswered_metrics_at_the_bound() {
    let fake = FakeTensorfoldNative::new(NativeRelease::V1_1_5, SERVED, 8);
    let adapter = reader(&fake, "");
    assert_eq!(
        adapter.idle_before_signal(&member()).await,
        Some(EngineWork::NotListening)
    );
    let started = Instant::now();
    assert!(
        wait_idle(
            &adapter,
            &member(),
            Duration::from_secs(10),
            std::future::pending()
        )
        .await
    );
    assert!(started.elapsed() < Duration::from_secs(1));

    fake.load().await;
    fake.hold_metrics(true);
    assert_eq!(
        adapter.idle_before_signal(&member()).await,
        Some(EngineWork::Unanswered)
    );
    let started = Instant::now();
    assert!(
        wait_idle(
            &adapter,
            &member(),
            Duration::from_secs(1),
            std::future::pending()
        )
        .await
    );
    assert!(started.elapsed() >= Duration::from_secs(1));
}

// T41 T37: ADR 0039 amendment 2026-12-01. Connections are not model
// work, and parked scrapes cannot turn absent gauges into idle evidence.
#[tokio::test]
async fn release_137_parked_work_is_unknown_and_cancel_ack_is_not_settlement() {
    use keystone_adapters::traits::{CancellationOutcome, RequestRef, WorkObservation};

    let fake = FakeTensorfoldNative::new(NativeRelease::V1_3_7, SERVED, 8);
    fake.load().await;
    let adapter = reader(&fake, SERVED);
    let member = member();
    // The fake reports seven open connections while both work gauges are 0.
    assert_eq!(
        adapter.observe_work(&member).await.unwrap(),
        WorkObservation::Idle
    );
    fake.set_work(0, 1);
    assert_eq!(
        adapter.idle_before_signal(&member).await,
        Some(EngineWork::Busy)
    );
    fake.set_health(NativeHealthMode::Parked);
    assert_eq!(
        adapter.check_readiness(&member).await.unwrap(),
        Readiness::Initializing
    );
    assert_eq!(
        adapter.idle_before_signal(&member).await,
        Some(EngineWork::Unanswered)
    );
    assert_eq!(
        adapter.observe_work(&member).await.unwrap(),
        WorkObservation::Unknown
    );
    assert!(!adapter.engine_quiescent(&member, 0).await);
    for acknowledged in [false, true] {
        assert_eq!(
            adapter
                .cancel_work(
                    &member,
                    &RequestRef {
                        id: "dispatch-id".into()
                    },
                    acknowledged
                )
                .await
                .unwrap(),
            CancellationOutcome::Uncertain,
        );
    }
}

// T41 T37: ADR 0039 amendment A4 (2026-12-21). 1.4.7 retains the native
// readiness, `/v1/models` `cache_salt`, and parked-metrics contract.
#[tokio::test]
async fn release_147_readiness_models_and_metrics_follow_native_contract() {
    use keystone_adapters::traits::WorkObservation;

    let fake = FakeTensorfoldNative::new(NativeRelease::V1_4_7, SERVED, 8);
    fake.set_cache_salt(Some(true));
    fake.load().await;
    let adapter = reader(&fake, SERVED);
    let member = member();

    assert_eq!(
        adapter.check_readiness(&member).await.unwrap(),
        Readiness::Ready
    );
    assert_eq!(
        adapter.observe_work(&member).await.unwrap(),
        WorkObservation::Idle
    );
    fake.set_health(NativeHealthMode::Parked);
    assert_eq!(
        adapter.observe_work(&member).await.unwrap(),
        WorkObservation::Unknown
    );
}

#[derive(Default)]
struct Collect {
    chunks: Vec<String>,
}

#[async_trait::async_trait]
impl keystone_adapters::traits::ChatSink for Collect {
    async fn send(
        &mut self,
        chunk: String,
    ) -> Result<(), keystone_adapters::traits::DeliveryFailed> {
        self.chunks.push(chunk);
        Ok(())
    }
}

// T41 TF3 (SPEC §10, ADR 0039): native TensorFold `cache_salt` isolation is
// checked at launch from `/v1/models` `capabilities.cache_salt`. Launches that
// omit the field or report `false` stay fail-closed (`cache_salt_supported ==
// false`); launches that report `true` record `cache_salt_supported == true`
// and forward the namespaced `effective_cache_salt` on both collected and
// streamed requests.
#[tokio::test]
async fn cache_salt_capability_from_models_controls_isolation() {
    use keystone_adapters::forward::{effective_cache_salt, CacheSalt};
    use keystone_adapters::traits::{AdapterError, ChatForward};
    use serde_json::json;

    let salted = json!({
        "model": "public",
        "messages": [{"role": "user", "content": "hi"}],
        "cache_salt": "tenant-a",
    });

    // 1. Omitted `capabilities.cache_salt`: stays fail-closed.
    let fake_omitted = FakeTensorfoldNative::new(NativeRelease::V1_3_7, SERVED, 8);
    fake_omitted.load().await;
    let (adapter_omitted, _) = launching(
        native_plan(fake_omitted.port(), 10_000),
        fake_omitted.port(),
    );
    let obs_omitted = adapter_omitted
        .execute_persisted(&initialize_command(20_000))
        .await
        .unwrap();
    assert!(!obs_omitted.cache_salt_supported);
    let forwarder_omitted =
        reader(&fake_omitted, SERVED).with_cache_salt(CacheSalt::for_verified_launch(
            Some("tensorfold"),
            obs_omitted.cache_salt_supported,
            "dep-11",
            5,
        ));
    assert!(matches!(
        forwarder_omitted.forward_chat(&salted.clone().into()).await,
        Err(AdapterError::CacheSaltUnsupported)
    ));
    assert_eq!(fake_omitted.chats(), 1, "refused before sending");

    // 2. Explicit `capabilities.cache_salt: false`: stays fail-closed, and the
    // fake itself refuses a salted request with HTTP 400 matching upstream.
    let fake_false = FakeTensorfoldNative::new(NativeRelease::V1_3_7, SERVED, 8);
    fake_false.set_cache_salt(Some(false));
    fake_false.load().await;
    let (adapter_false, _) = launching(native_plan(fake_false.port(), 10_000), fake_false.port());
    let obs_false = adapter_false
        .execute_persisted(&initialize_command(20_000))
        .await
        .unwrap();
    assert!(!obs_false.cache_salt_supported);
    let forwarder_false =
        reader(&fake_false, SERVED).with_cache_salt(CacheSalt::for_verified_launch(
            Some("tensorfold"),
            obs_false.cache_salt_supported,
            "dep-11",
            5,
        ));
    assert!(matches!(
        forwarder_false.forward_chat(&salted.clone().into()).await,
        Err(AdapterError::CacheSaltUnsupported)
    ));
    assert_eq!(fake_false.chats(), 1, "refused before sending");
    let forced_false = reader(&fake_false, SERVED).with_cache_salt(CacheSalt::Namespaced {
        deployment_id: "dep-11".into(),
        revision: 5,
    });
    assert!(matches!(
        forced_false.forward_chat(&salted.clone().into()).await,
        Err(AdapterError::Rejected { status: 400, .. })
    ));

    // 3. Explicit `capabilities.cache_salt: true`: advertised and forwards effective salt.
    let fake_true = FakeTensorfoldNative::new(NativeRelease::V1_3_7, SERVED, 8);
    fake_true.set_cache_salt(Some(true));
    fake_true.load().await;
    let (adapter_true, _) = launching(native_plan(fake_true.port(), 10_000), fake_true.port());
    let obs_true = adapter_true
        .execute_persisted(&initialize_command(20_000))
        .await
        .unwrap();
    assert!(obs_true.cache_salt_supported);

    let verified = reader(&fake_true, SERVED).with_cache_salt(CacheSalt::for_verified_launch(
        Some("tensorfold"),
        obs_true.cache_salt_supported,
        "dep-11",
        5,
    ));
    verified.forward_chat(&salted.clone().into()).await.unwrap();
    let mut sink = Collect::default();
    verified
        .forward_chat_stream_async(&salted.into(), &mut sink)
        .await
        .unwrap();
    let bodies = fake_true.chat_bodies();
    // Skip the startup probe (first request); last two are our salted calls.
    assert_eq!(bodies.len(), 3);
    let expected = effective_cache_salt("dep-11", 5, "tenant-a");
    for body in &bodies[1..] {
        assert_eq!(body["cache_salt"], expected.as_str());
        assert_ne!(body["cache_salt"], "tenant-a");
    }
}

// T41 TF3 (SPEC §10, ADR 0039): malformed or ambiguous `/v1/models`
// `capabilities.cache_salt` responses stay fail-closed
// (`cache_salt_supported == false`), while unanimous duplicate entries remain
// accepted.
#[tokio::test]
async fn malformed_or_ambiguous_cache_salt_capabilities_stay_fail_closed() {
    use axum::routing::{get, post};
    use axum::Json;
    use serde_json::{json, Value};

    async fn serve_models(models_body: Value) -> u16 {
        let app = axum::Router::new()
            .route(
                "/health",
                get(|| async {
                    Json(json!({
                        "status": "ok",
                        "model": SERVED,
                        "model_ids": [SERVED],
                        "max_batch_size": 8,
                    }))
                }),
            )
            .route(
                "/v1/models",
                get(move || {
                    let body = models_body.clone();
                    async move { Json(body) }
                }),
            )
            .route(
                "/v1/chat/completions",
                post(|| async {
                    let chunk = |delta: Value, finish: Value| {
                        json!({
                            "id": "chatcmpl-1",
                            "object": "chat.completion.chunk",
                            "created": 1,
                            "model": SERVED,
                            "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
                        })
                    };
                    let body = format!(
                        "data: {}\n\ndata: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
                        chunk(json!({"role": "assistant"}), Value::Null),
                        chunk(json!({"content": "Ready."}), Value::Null),
                        chunk(json!({}), json!("length")),
                    );
                    (
                        [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
                        body,
                    )
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        port
    }

    let fail_closed_cases = [
        (
            "non-boolean string",
            json!({"object": "list", "data": [{"id": SERVED, "capabilities": {"cache_salt": "true"}}]}),
        ),
        (
            "non-boolean integer",
            json!({"object": "list", "data": [{"id": SERVED, "capabilities": {"cache_salt": 1}}]}),
        ),
        (
            "capabilities is boolean true",
            json!({"object": "list", "data": [{"id": SERVED, "capabilities": true}]}),
        ),
        (
            "capabilities is null",
            json!({"object": "list", "data": [{"id": SERVED, "capabilities": null}]}),
        ),
        (
            "capabilities is array",
            json!({"object": "list", "data": [{"id": SERVED, "capabilities": []}]}),
        ),
        (
            "other model true while served false",
            json!({"object": "list", "data": [
                {"id": "other-model", "capabilities": {"cache_salt": true}},
                {"id": SERVED, "capabilities": {"cache_salt": false}},
            ]}),
        ),
        (
            "other model true while served omits capabilities",
            json!({"object": "list", "data": [
                {"id": "other-model", "capabilities": {"cache_salt": true}},
                {"id": SERVED},
            ]}),
        ),
        (
            "conflicting duplicate served entries",
            json!({"object": "list", "data": [
                {"id": SERVED, "capabilities": {"cache_salt": true}},
                {"id": SERVED, "capabilities": {"cache_salt": false}},
            ]}),
        ),
    ];

    for (label, body) in fail_closed_cases {
        let port = serve_models(body).await;
        let (adapter, _) = launching(native_plan(port, 10_000), port);
        let obs = adapter
            .execute_persisted(&initialize_command(20_000))
            .await
            .unwrap();
        assert!(!obs.cache_salt_supported, "{label}");
    }

    // Unanimous duplicate entries matching the served model are accepted.
    let port = serve_models(json!({
        "object": "list",
        "data": [
            {"id": SERVED, "capabilities": {"cache_salt": true}},
            {"id": SERVED, "capabilities": {"cache_salt": true}},
        ]
    }))
    .await;
    let (adapter, _) = launching(native_plan(port, 10_000), port);
    let obs = adapter
        .execute_persisted(&initialize_command(20_000))
        .await
        .unwrap();
    assert!(obs.cache_salt_supported, "unanimous duplicate entries");
}
