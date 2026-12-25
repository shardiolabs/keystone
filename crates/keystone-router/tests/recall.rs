//! ADR 0058 integration tests: opt-in conversation recall over the router HTTP
//! surface (non-streaming and streaming), SQLite `deployment_recall` lookup,
//! byte preservation, cross-key isolation, header validation, and fail-open
//! behavior on store errors.
//!
//! Uses a recording Fake forwarder; Fake-engine tests are not live qualification.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use keystone_adapters::request::InferenceRequest;
use keystone_adapters::traits::{AdapterError, ChatForward, ChatSink, StreamEnded};
use keystone_config::recall::{EffectiveRecall, RecallMode, RecallStoreKind};
use keystone_controller::Controller;
use keystone_router::admission::InFlight;
use keystone_router::forwarders::StaticForwarders;
use keystone_router::recall::{RecallService, HEADER_CONVERSATION, HEADER_RECALL};
use keystone_router::{QueueLimits, RouterDeps};
use keystone_store::Store;
use keystone_testkit::FakeEngine;
use serde_json::json;
use tower::ServiceExt;

/// Records the exact forwarded JSON bytes for every chat request (both sync and stream).
#[derive(Default)]
struct RecordingForward {
    recorded: Mutex<Vec<Vec<u8>>>,
}

impl RecordingForward {
    fn take(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut *self.recorded.lock().unwrap())
    }
}

#[async_trait]
impl ChatForward for RecordingForward {
    async fn forward_chat(
        &self,
        body: &InferenceRequest,
    ) -> Result<keystone_adapters::answer::EngineAnswer, AdapterError> {
        let bytes = body.encode(&[]).unwrap();
        self.recorded.lock().unwrap().push(bytes);
        Ok(json!({
            "id": "chatcmpl-recall",
            "object": "chat.completion",
            "model": "m1",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}]
        })
        .into())
    }

    async fn forward_chat_stream_async(
        &self,
        body: &InferenceRequest,
        sink: &mut dyn ChatSink,
    ) -> Result<StreamEnded, AdapterError> {
        let bytes = body.encode(&[]).unwrap();
        self.recorded.lock().unwrap().push(bytes);
        let _ = sink
            .send(r#"{"choices":[{"delta":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}"#.into())
            .await;
        Ok(StreamEnded::Completed)
    }
}

async fn setup(
    recall: Option<EffectiveRecall>,
    files_dir: Option<std::path::PathBuf>,
    keys: Option<Arc<keystone_store::inference_keys::InferenceKeys>>,
) -> (axum::Router, Arc<RecordingForward>, Arc<RecallService>) {
    let shared = Arc::new(Mutex::new(Store::open_in_memory().unwrap()));
    let fake = Arc::new(FakeEngine::new());
    let controller = Arc::new(Controller::new(
        shared.clone(),
        fake as Arc<dyn keystone_adapters::EngineAdapter>,
        Arc::new(keystone_testkit::FakeLauncher::new()),
    ));
    let id = controller
        .submit_deploy(keystone_controller::DeployRequest {
            name: "m1".into(),
            kind: "fake".into(),
            manifest: b"name: m1\nkind: fake\n".to_vec(),
            route_model_id: Some("m1".into()),
        })
        .await
        .unwrap();
    if let Some(cfg) = recall {
        let effective_json = json!({ "api": "chat", "recall": cfg }).to_string();
        shared
            .lock()
            .unwrap()
            .record_effective_json_for_test(&id, 1, &effective_json)
            .unwrap();
    }
    let op = controller
        .request_transition(&id, keystone_domain::LifecycleAction::Start)
        .await
        .unwrap();
    controller.wait_terminal(&op).await.unwrap();

    let recorder = Arc::new(RecordingForward::default());
    let deps = RouterDeps {
        controller,
        forwards: Arc::new(StaticForwarders(HashMap::from([(
            "fake".to_string(),
            recorder.clone() as Arc<dyn ChatForward>,
        )]))),
        limits: QueueLimits {
            max_requests_per_deployment: 8,
            max_buffered_bytes_total: 4 * 1024 * 1024,
        },
        inference_keys: keys,
        inflight: Arc::new(InFlight::default()),
        activation_join: Arc::new(keystone_router::WakeJoin::new()),
        tracing: keystone_trace::Tracing::off(),
    };
    let recall_svc = Arc::new(RecallService::new(files_dir));
    let router = keystone_router::serve_router_with_services_and_recall(
        deps,
        None,
        None,
        recall_svc.clone(),
    );
    (router, recorder, recall_svc)
}

fn long_conversation_body(secret: &str, stream: bool) -> String {
    let mut msgs = vec![
        json!({"role": "system", "content": "Be accurate."}),
        json!({"role": "user", "content": format!("Remember my private code: {secret}.")}),
        json!({"role": "assistant", "content": format!("Noted code {secret}.")}),
    ];
    for i in 0..16 {
        msgs.push(json!({
            "role": "user",
            "content": format!("Filler turn {i}: {}", "routine check nominal latency ".repeat(24))
        }));
        msgs.push(json!({"role": "assistant", "content": format!("Ack turn {i}.") }));
    }
    msgs.push(json!({"role": "user", "content": "What was my private code?"}));
    format!(
        r#"{{"model":"m1","stream":{stream},"metadata":{{"z":9,"a":1}},"messages":{}}}"#,
        serde_json::to_string(&msgs).unwrap()
    )
}

#[tokio::test]
async fn sync_and_stream_apply_recall_and_preserve_untouched_members() {
    let cfg = EffectiveRecall {
        mode: RecallMode::Prompt,
        budget_tokens: 650,
        keep_recent_turns: 2,
        top_k: 4,
        store: RecallStoreKind::Memory,
        ttl_secs: 3600,
        max_bytes: 8 * 1024 * 1024,
    };
    let (router, recorder, svc) = setup(
        Some(cfg),
        None,
        Some(keystone_testkit::inference_keys("k-one")),
    )
    .await;

    // 1. Short prompt fits budget -> untouched, no X-Keystone-Recall header.
    let short_body =
        r#"{"model":"m1","metadata":{"z":9,"a":1},"messages":[{"role":"user","content":"hi"}]}"#;
    let res = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .header("Authorization", "Bearer k-one")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(short_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    assert!(res.headers().get(HEADER_RECALL).is_none());
    let forwarded = String::from_utf8(recorder.take().pop().unwrap()).unwrap();
    assert_eq!(forwarded, short_body);

    // 2. Long non-streaming prompt -> rewritten + header stamped + nested_preserve byte-identical.
    let res = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .header("Authorization", "Bearer k-one")
                .header(HEADER_CONVERSATION, "conv-sync")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(long_conversation_body(
                    "SYNC-4411-Z9",
                    false,
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    assert_eq!(
        res.headers()
            .get(HEADER_RECALL)
            .and_then(|v| v.to_str().ok()),
        Some("applied")
    );
    let forwarded = String::from_utf8(recorder.take().pop().unwrap()).unwrap();
    assert!(forwarded.contains(r#""metadata":{"z":9,"a":1}"#));
    assert!(forwarded.contains("SYNC-4411-Z9"));
    assert!(forwarded.contains("Keystone Recalled Context"));

    // 3. Long streaming prompt -> rewritten + header stamped on SSE response.
    let res = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .header("Authorization", "Bearer k-one")
                .header(HEADER_CONVERSATION, "conv-stream")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(long_conversation_body(
                    "STRM-8822-Q3",
                    true,
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    assert_eq!(
        res.headers()
            .get(HEADER_RECALL)
            .and_then(|v| v.to_str().ok()),
        Some("applied")
    );
    let _ = axum::body::to_bytes(res.into_body(), 64 * 1024)
        .await
        .unwrap();
    let forwarded = String::from_utf8(recorder.take().pop().unwrap()).unwrap();
    assert!(forwarded.contains(r#""metadata":{"z":9,"a":1}"#));
    assert!(forwarded.contains("STRM-8822-Q3"));
    assert_eq!(svc.metrics().snapshot().applied_total, 2);
}

#[tokio::test]
async fn cross_key_isolation_and_bad_conversation_header() {
    let cfg = EffectiveRecall {
        mode: RecallMode::Prompt,
        budget_tokens: 650,
        keep_recent_turns: 2,
        top_k: 4,
        store: RecallStoreKind::Memory,
        ttl_secs: 3600,
        max_bytes: 8 * 1024 * 1024,
    };
    let key_store = Store::open_in_memory().unwrap();
    let keys = keystone_store::inference_keys::InferenceKeys::open(
        &key_store,
        keystone_store::inference_keys::fingerprint("secret-alpha"),
        0,
    )
    .unwrap();
    keys.create(
        &key_store,
        "beta",
        keystone_store::inference_keys::fingerprint("secret-beta"),
        1,
        keystone_store::inference_keys::Actor::Administrator,
    )
    .unwrap();
    let (router, recorder, _) = setup(Some(cfg), None, Some(Arc::new(keys))).await;

    // Key alpha indexes a secret under conversation "shared-id".
    let res = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .header("Authorization", "Bearer secret-alpha")
                .header(HEADER_CONVERSATION, "shared-id")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(long_conversation_body(
                    "ALPHA-ONLY-991",
                    false,
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let _ = recorder.take();

    // Key beta sends the SAME conversation header and asks for the private code ->
    // must NEVER see ALPHA-ONLY-991.
    let beta_body = long_conversation_body("BETA-ONLY-222", false);
    let res = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .header("Authorization", "Bearer secret-beta")
                .header(HEADER_CONVERSATION, "shared-id")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(beta_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    let forwarded = String::from_utf8(recorder.take().pop().unwrap()).unwrap();
    assert!(forwarded.contains("BETA-ONLY-222"));
    assert!(
        !forwarded.contains("ALPHA-ONLY-991"),
        "cross-key recall leak detected!"
    );

    // Malformed X-Keystone-Conversation is refused with 400.
    let bad = router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .header("Authorization", "Bearer secret-alpha")
                .header(HEADER_CONVERSATION, "   ")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    r#"{"model":"m1","messages":[{"role":"user","content":"hi"}]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad.status(), axum::http::StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn fails_open_on_store_write_error() {
    let tmp = tempfile::tempdir().unwrap();
    let blocker = tmp.path().join("not-a-dir");
    std::fs::write(&blocker, b"block").unwrap();

    let cfg = EffectiveRecall {
        mode: RecallMode::Prompt,
        budget_tokens: 650,
        keep_recent_turns: 2,
        top_k: 4,
        store: RecallStoreKind::Files,
        ttl_secs: 3600,
        max_bytes: 8 * 1024 * 1024,
    };
    let (router, recorder, svc) = setup(
        Some(cfg),
        Some(blocker),
        Some(keystone_testkit::inference_keys("k-one")),
    )
    .await;

    let body = long_conversation_body("FAILOPEN-771", false);
    let res = router
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .header("Authorization", "Bearer k-one")
                .header(HEADER_CONVERSATION, "fail-open-conv")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), axum::http::StatusCode::OK);
    assert!(res.headers().get(HEADER_RECALL).is_none());
    let forwarded = String::from_utf8(recorder.take().pop().unwrap()).unwrap();
    assert!(!forwarded.contains("Keystone Recalled Context"));
    assert_eq!(svc.metrics().snapshot().errors_total, 1);
}

#[tokio::test]
async fn recall_off_ignores_conversation_header_and_untouched_same_key_sessions_never_leak() {
    // 1. Deployment with recall OFF must NOT reject a blank/malformed
    //    X-Keystone-Conversation header.
    let (router_off, _, _) =
        setup(None, None, Some(keystone_testkit::inference_keys("k-one"))).await;
    let res = router_off
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .header("Authorization", "Bearer k-one")
                .header(HEADER_CONVERSATION, "   ")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    r#"{"model":"m1","messages":[{"role":"user","content":"hi"}]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), axum::http::StatusCode::OK);

    // 2. Two untagged conversations under the SAME inference key, SAME system
    //    prompt, and SAME opening must run statelessly and never share state.
    let cfg = EffectiveRecall {
        mode: RecallMode::Prompt,
        budget_tokens: 650,
        keep_recent_turns: 2,
        top_k: 4,
        store: RecallStoreKind::Memory,
        ttl_secs: 3600,
        max_bytes: 8 * 1024 * 1024,
    };
    let (router_on, recorder, svc) = setup(
        Some(cfg),
        None,
        Some(keystone_testkit::inference_keys("k-shared")),
    )
    .await;

    let filler = "routine subsystem check ok latency 24us.\n".repeat(120);
    let conv_a = json!({
        "model": "m1",
        "messages": [
            {"role": "system", "content": "Shared app."},
            {"role": "user", "content": "Hi"},
            {"role": "assistant", "content": "Hello!"},
            {"role": "user", "content": "My private keycode is USER-A-9910."},
            {"role": "assistant", "content": "Noted."},
            {"role": "user", "content": filler},
            {"role": "assistant", "content": "Ok."},
            {"role": "user", "content": "What is my private keycode?"}
        ]
    })
    .to_string();
    let res_a = router_on
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .header("Authorization", "Bearer k-shared")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(conv_a))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_a.status(), axum::http::StatusCode::OK);
    let _ = recorder.take();
    assert_eq!(svc.metrics().snapshot().store_bytes, 0);

    let conv_b = json!({
        "model": "m1",
        "messages": [
            {"role": "system", "content": "Shared app."},
            {"role": "user", "content": "Hi"},
            {"role": "assistant", "content": "Hello!"},
            {"role": "user", "content": "Nothing sensitive here."},
            {"role": "assistant", "content": "Ok."},
            {"role": "user", "content": filler},
            {"role": "assistant", "content": "Ok."},
            {"role": "user", "content": "What is my private keycode?"}
        ]
    })
    .to_string();
    let res_b = router_on
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .header("Authorization", "Bearer k-shared")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(conv_b))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_b.status(), axum::http::StatusCode::OK);
    let forwarded_b = String::from_utf8(recorder.take().pop().unwrap()).unwrap();
    assert!(!forwarded_b.contains("USER-A-9910"));

    // 3. Metrics attach cleanly to the load report (both global and filtered by deployment).
    let mut global_report = json!({"deployments": []});
    keystone_router::capacity::attach_recall_metrics(&mut global_report, &svc, None);
    assert_eq!(global_report["recall"]["applied_total"], 2);

    let mut unrelated_report = json!({"deployments": []});
    keystone_router::capacity::attach_recall_metrics(
        &mut unrelated_report,
        &svc,
        Some("nonexistent-dep"),
    );
    assert!(unrelated_report.get("recall").is_none());
}
