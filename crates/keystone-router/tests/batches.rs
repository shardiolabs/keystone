//! ADR 0057 integration tests: priority scheduling (`X-Keystone-Priority`,
//! interactive preemption over queued batch work, wait-queue headroom),
//! standalone Files API (`/v1/files`), OpenAI file-based batches, inline
//! request batches + cursor-paginated `/results`, cancellation, key isolation,
//! and SSRF-hardened completion callbacks.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::{Body, Bytes};
use axum::http::{Request, StatusCode};
use axum::Router;
use keystone_adapters::answer::EngineAnswer;
use keystone_adapters::request::InferenceRequest;
use keystone_adapters::traits::{
    AdapterError, ChatForward, ChatSink, RequestPriority, WorkObservation,
};
use keystone_config::effective::DeploymentApi;
use keystone_controller::fault::LifecycleFault;
use keystone_controller::operations::OperationHandle;
use keystone_controller::port::{LifecyclePort, RuntimeEndpoint};
use keystone_controller::request_leases::{LeaseEnd, LeaseRefused, RequestLease};
use keystone_domain::{LifecycleAction, LifecycleState};
use keystone_router::admission::InFlight;
use keystone_router::batches::{BatchService, BatchServiceConfig};
use keystone_router::forwarders::StaticForwarders;
use keystone_router::queue::{WaitLimits, WaitQueue, WaitRefusal};
use keystone_router::{serve_router_with_batches, QueueLimits, RouterDeps, WakeJoin};
use keystone_store::batch_files::BatchFileStore;
use keystone_store::deployments::{DeploymentRow, OperationRow, PublicRoute};
use keystone_store::inference_keys::{fingerprint, Actor, InferenceKeys};
use keystone_store::Store;
use serde_json::{json, Value};
use tower::ServiceExt;

const DEPLOYMENT: &str = "dep_chat_1";
const MODEL: &str = "demo-chat";
const KEY_ALPHA: &str = "ks_test_alpha_1234567890";
const KEY_BETA: &str = "ks_test_beta_0987654321";

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("keystone-batch-{}", ulid::Ulid::new()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct StubPort {
    max_requests: Option<usize>,
}

#[async_trait]
impl LifecyclePort for StubPort {
    fn find_deployment_by_route(
        &self,
        route: &str,
    ) -> Result<Option<DeploymentRow>, LifecycleFault> {
        if route != MODEL {
            return Ok(None);
        }
        Ok(Some(DeploymentRow {
            id: DEPLOYMENT.into(),
            name: MODEL.into(),
            kind: "vllm".into(),
            route_model_id: Some(MODEL.into()),
            desired_state: LifecycleState::Ready,
            observed_state: LifecycleState::Ready,
            schema_version: 1,
            current_generation: 1,
        }))
    }

    fn list_enabled_routes(&self) -> Result<Vec<PublicRoute>, LifecycleFault> {
        Ok(vec![PublicRoute {
            id: MODEL.into(),
            api: DeploymentApi::Chat,
            field_types: Vec::new(),
            inputs: Vec::new(),
            video_inputs: Vec::new(),
            chat_multimodal: None,
        }])
    }

    fn deployment_api(&self, _deployment_id: &str) -> Result<DeploymentApi, LifecycleFault> {
        Ok(DeploymentApi::Chat)
    }

    fn deployment_request_limit(
        &self,
        _deployment_id: &str,
    ) -> Result<Option<usize>, LifecycleFault> {
        Ok(self.max_requests)
    }

    fn deployment_field_types(
        &self,
        _deployment: &str,
    ) -> Result<Vec<keystone_config::extractions::FieldType>, LifecycleFault> {
        Ok(Vec::new())
    }

    fn deployment_inputs(
        &self,
        _deployment: &str,
    ) -> Result<Vec<keystone_config::extractions::InputKind>, LifecycleFault> {
        Ok(Vec::new())
    }

    fn get_deployment(&self, id: &str) -> Result<Option<DeploymentRow>, LifecycleFault> {
        if id == DEPLOYMENT {
            self.find_deployment_by_route(MODEL)
        } else {
            Ok(None)
        }
    }

    fn latest_operation(
        &self,
        _deployment_id: &str,
    ) -> Result<Option<OperationRow>, LifecycleFault> {
        Ok(None)
    }

    fn ready_deployments_excluding(
        &self,
        _deployment: &str,
    ) -> Result<Vec<String>, LifecycleFault> {
        Ok(Vec::new())
    }

    fn runtime_endpoint(
        &self,
        _deployment_id: &str,
    ) -> Result<Option<RuntimeEndpoint>, LifecycleFault> {
        Ok(None)
    }

    async fn open_request_lease(
        &self,
        _deployment: &str,
        _max_per_deployment: usize,
    ) -> Result<Option<RequestLease>, LeaseRefused> {
        Ok(Some(RequestLease::unrecorded("lease-1")))
    }

    async fn close_request_lease(
        &self,
        _lease: RequestLease,
        _end: LeaseEnd,
    ) -> Result<(), LeaseRefused> {
        Ok(())
    }

    fn clear_suspension(&self, _deployment: &str) -> Result<(), LifecycleFault> {
        Ok(())
    }

    fn journal(
        &self,
        _host_id: Option<&str>,
        _operation_id: Option<&str>,
        _state: Option<&str>,
        _evidence: &str,
    ) -> Result<(), LifecycleFault> {
        Ok(())
    }

    async fn observe_adapter(&self, _deployment: &str) -> Result<WorkObservation, LifecycleFault> {
        Ok(WorkObservation::Idle)
    }

    async fn idle_stop(&self, _deployment: &str) -> Result<OperationHandle, LifecycleFault> {
        Err(LifecycleFault::Unavailable("unused".into()))
    }

    async fn wait_terminal(
        &self,
        _handle: &OperationHandle,
    ) -> Result<LifecycleState, LifecycleFault> {
        Ok(LifecycleState::Ready)
    }

    async fn auto_activate(&self, _deployment: &str) -> Result<OperationHandle, LifecycleFault> {
        Err(LifecycleFault::Unavailable("unused".into()))
    }

    async fn request_transition(
        &self,
        _deployment: &str,
        _action: LifecycleAction,
    ) -> Result<OperationHandle, LifecycleFault> {
        Err(LifecycleFault::Unavailable("unused".into()))
    }

    async fn activate_for_request(&self, _deployment_id: &str) -> Result<(), LifecycleFault> {
        Ok(())
    }
}

struct RecordingChatForward {
    seen_priorities: Arc<Mutex<Vec<RequestPriority>>>,
    seen_raw: Option<Arc<Mutex<Vec<String>>>>,
    delay: Duration,
}

#[async_trait]
impl ChatForward for RecordingChatForward {
    async fn forward_chat(&self, body: &InferenceRequest) -> Result<EngineAnswer, AdapterError> {
        if let Some(raw) = &self.seen_raw {
            let encoded = body.encode(&[]).unwrap();
            raw.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&encoded).into_owned());
        }
        let model = body["model"].as_str().unwrap_or(MODEL);
        let msg = body["messages"][0]["content"]
            .as_str()
            .unwrap_or("empty")
            .to_owned();
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        let val = json!({
            "id": "chatcmpl-test",
            "object": "chat.completion",
            "created": 1700000000,
            "model": model,
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": format!("echo:{msg}")},
                "finish_reason": "stop"
            }],
            "usage": {"prompt_tokens": 5, "completion_tokens": 3, "total_tokens": 8}
        });
        let raw = serde_json::to_vec(&val).unwrap();
        Ok(EngineAnswer::parse(Bytes::from(raw)).unwrap())
    }

    async fn forward_chat_observed(
        &self,
        body: &InferenceRequest,
        observer: &mut dyn ChatSink,
    ) -> Result<EngineAnswer, AdapterError> {
        self.seen_priorities
            .lock()
            .unwrap()
            .push(observer.priority());
        observer.progressed();
        self.forward_chat(body).await
    }
}

fn build_test_router(
    dir: &TempDir,
    keys: Option<Arc<InferenceKeys>>,
    delay: Duration,
    config: BatchServiceConfig,
) -> (Router, Arc<BatchService>, Arc<Mutex<Vec<RequestPriority>>>) {
    let store = Store::open(&dir.path().join("srv.sqlite3")).unwrap();
    let files = BatchFileStore::open(dir.path().join("batch_files")).unwrap();
    let service = Arc::new(BatchService::new(Arc::new(Mutex::new(store)), files, config).unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut table: HashMap<String, Arc<dyn ChatForward>> = HashMap::new();
    table.insert(
        DEPLOYMENT.into(),
        Arc::new(RecordingChatForward {
            seen_priorities: seen.clone(),
            seen_raw: None,
            delay,
        }),
    );
    let deps = RouterDeps {
        controller: Arc::new(StubPort {
            max_requests: Some(4),
        }),
        forwards: Arc::new(StaticForwarders(table)),
        limits: QueueLimits {
            max_requests_per_deployment: 4,
            max_buffered_bytes_total: 16 * 1024 * 1024,
        },
        inference_keys: keys,
        inflight: Arc::new(InFlight::default()),
        activation_join: Arc::new(WakeJoin::new()),
        tracing: keystone_trace::Tracing::off(),
    };
    let router = serve_router_with_batches(deps, service.clone());
    (router, service, seen)
}

async fn send_json(
    router: &Router,
    method: &str,
    uri: &str,
    auth: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(token) = auth {
        req = req.header("authorization", format!("Bearer {token}"));
    }
    let req = match body {
        Some(v) => req
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&v).unwrap()))
            .unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 10 * 1024 * 1024)
        .await
        .unwrap();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

fn multipart_file_body(boundary: &str, purpose: &str, filename: &str, content: &str) -> Vec<u8> {
    format!(
        "--{boundary}\r\n\
         Content-Disposition: form-data; name=\"purpose\"\r\n\r\n\
         {purpose}\r\n\
         --{boundary}\r\n\
         Content-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n\
         Content-Type: application/jsonl\r\n\r\n\
         {content}\r\n\
         --{boundary}--\r\n"
    )
    .into_bytes()
}

#[tokio::test]
async fn priority_slot_queue_admits_interactive_ahead_of_queued_batch() {
    let inflight = Arc::new(InFlight::default());
    // Hold the single slot.
    let held = inflight.try_guard_arc(DEPLOYMENT, 1).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);

    let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));

    // Queue a batch request first.
    let inflight_b = inflight.clone();
    let order_b = order.clone();
    let batch_task = tokio::spawn(async move {
        let g = inflight_b
            .acquire_arc_with_priority(DEPLOYMENT, 1, deadline, RequestPriority::Batch)
            .await
            .unwrap();
        order_b.lock().unwrap().push("batch");
        drop(g);
    });
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert_eq!(inflight.slot_waiters_by_priority(DEPLOYMENT), (0, 1));

    // Queue an interactive request AFTER the batch request.
    let inflight_i = inflight.clone();
    let order_i = order.clone();
    let interactive_task = tokio::spawn(async move {
        let g = inflight_i
            .acquire_arc_with_priority(DEPLOYMENT, 1, deadline, RequestPriority::Interactive)
            .await
            .unwrap();
        order_i.lock().unwrap().push("interactive");
        drop(g);
    });
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert_eq!(inflight.slot_waiters_by_priority(DEPLOYMENT), (1, 1));

    // Release the held slot — interactive MUST win ahead of batch!
    drop(held);
    interactive_task.await.unwrap();
    batch_task.await.unwrap();

    assert_eq!(*order.lock().unwrap(), vec!["interactive", "batch"]);
}

#[test]
fn wait_queue_reserves_interactive_headroom_against_batch_flood() {
    let q = Arc::new(WaitQueue::new(WaitLimits {
        max_pending_per_deployment: 4,
        max_pending_total: 4,
        max_buffered_bytes_total: 1024,
        deadline: Duration::from_secs(5),
        stream_idle: Duration::from_secs(5),
    }));
    let _b1 = q
        .enter_with_priority(DEPLOYMENT, 10, RequestPriority::Batch)
        .unwrap();
    let _b2 = q
        .enter_with_priority(DEPLOYMENT, 10, RequestPriority::Batch)
        .unwrap();
    // Third batch request is refused at half capacity so interactive keeps headroom.
    assert_eq!(
        q.enter_with_priority(DEPLOYMENT, 10, RequestPriority::Batch)
            .err(),
        Some(WaitRefusal::Full)
    );
    // Interactive still gets the remaining 2 slots.
    let _i1 = q
        .enter_with_priority(DEPLOYMENT, 10, RequestPriority::Interactive)
        .unwrap();
    let _i2 = q
        .enter_with_priority(DEPLOYMENT, 10, RequestPriority::Interactive)
        .unwrap();
}

#[tokio::test]
async fn x_keystone_priority_header_rejects_escalation_and_forwards_batch() {
    let dir = TempDir::new();
    let (router, _svc, seen) =
        build_test_router(&dir, None, Duration::ZERO, BatchServiceConfig::default());

    // Invalid / escalation priority value is refused 400.
    let req = Request::builder()
        .method("POST")
        .uri("/v1/chat/completions")
        .header("content-type", "application/json")
        .header("x-keystone-priority", "urgent")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "model": MODEL,
                "messages": [{"role": "user", "content": "hi"}]
            }))
            .unwrap(),
        ))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Valid batch priority header succeeds and passes Batch priority to sink.
    let req = Request::builder()
        .method("POST")
        .uri("/v1/chat/completions")
        .header("content-type", "application/json")
        .header("x-keystone-priority", "batch")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "model": MODEL,
                "messages": [{"role": "user", "content": "hi"}]
            }))
            .unwrap(),
        ))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(*seen.lock().unwrap(), vec![RequestPriority::Batch]);
}

#[tokio::test]
async fn openai_files_and_batch_end_to_end_and_key_isolation() {
    let dir = TempDir::new();
    let store_keys = Store::open(&dir.path().join("keys.sqlite3")).unwrap();
    let keys_table = InferenceKeys::open(&store_keys, fingerprint(KEY_ALPHA), 1_000).unwrap();
    keys_table
        .create(
            &store_keys,
            "beta",
            fingerprint(KEY_BETA),
            2_000,
            Actor::Administrator,
        )
        .unwrap();
    let keys = Arc::new(keys_table);
    let s1 = KEY_ALPHA;
    let s2 = KEY_BETA;

    let (router, _svc, seen) = build_test_router(
        &dir,
        Some(keys),
        Duration::ZERO,
        BatchServiceConfig::default(),
    );

    let jsonl = format!(
        "{}\n{}\n",
        json!({
            "custom_id": "req-1",
            "method": "POST",
            "url": "/v1/chat/completions",
            "body": {"model": MODEL, "messages": [{"role": "user", "content": "one"}]}
        }),
        json!({
            "custom_id": "req-2",
            "method": "POST",
            "url": "/v1/chat/completions",
            "body": {"model": MODEL, "messages": [{"role": "user", "content": "two"}]}
        })
    );
    let boundary = "----keystoneTestBoundary";
    let upload_req = Request::builder()
        .method("POST")
        .uri("/v1/files")
        .header("authorization", format!("Bearer {s1}"))
        .header(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(Body::from(multipart_file_body(
            boundary,
            "batch",
            "eval.jsonl",
            &jsonl,
        )))
        .unwrap();
    let upload_resp = router.clone().oneshot(upload_req).await.unwrap();
    assert_eq!(upload_resp.status(), StatusCode::OK);
    let file_obj: Value = serde_json::from_slice(
        &axum::body::to_bytes(upload_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let file_id = file_obj["id"].as_str().unwrap().to_owned();
    assert_eq!(file_obj["purpose"], "batch");

    // Key isolation: key 2 cannot read key 1's file.
    let (status, _) = send_json(
        &router,
        "GET",
        &format!("/v1/files/{file_id}"),
        Some(s2),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Create OpenAI batch.
    let (status, created) = send_json(
        &router,
        "POST",
        "/v1/batches",
        Some(s1),
        Some(json!({
            "input_file_id": file_id,
            "endpoint": "/v1/chat/completions",
            "completion_window": "24h",
            "metadata": {"job": "nightly"}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let batch_id = created["id"].as_str().unwrap().to_owned();
    assert_eq!(created["request_counts"]["total"], 2);

    // Key isolation: key 2 cannot read key 1's batch.
    let (status, _) = send_json(
        &router,
        "GET",
        &format!("/v1/batches/{batch_id}"),
        Some(s2),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Poll until completed.
    let mut final_batch = Value::Null;
    for _ in 0..50 {
        let (st, b) = send_json(
            &router,
            "GET",
            &format!("/v1/batches/{batch_id}"),
            Some(s1),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        if b["status"] == "completed" {
            final_batch = b;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(final_batch["status"], "completed");
    assert_eq!(final_batch["request_counts"]["completed"], 2);
    assert_eq!(final_batch["request_counts"]["failed"], 0);
    let out_id = final_batch["output_file_id"].as_str().unwrap();

    // Every batch item executed with Batch priority!
    let priorities = seen.lock().unwrap().clone();
    assert_eq!(
        priorities,
        vec![RequestPriority::Batch, RequestPriority::Batch]
    );

    // Download OpenAI JSONL output file.
    let content_req = Request::builder()
        .method("GET")
        .uri(format!("/v1/files/{out_id}/content"))
        .header("authorization", format!("Bearer {s1}"))
        .body(Body::empty())
        .unwrap();
    let content_resp = router.clone().oneshot(content_req).await.unwrap();
    assert_eq!(content_resp.status(), StatusCode::OK);
    let content_str = String::from_utf8(
        axum::body::to_bytes(content_resp.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    let lines: Vec<Value> = content_str
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["custom_id"], "req-1");
    assert_eq!(
        lines[0]["response"]["body"]["choices"][0]["message"]["content"],
        "echo:one"
    );
    assert_eq!(lines[1]["custom_id"], "req-2");
    assert_eq!(
        lines[1]["response"]["body"]["choices"][0]["message"]["content"],
        "echo:two"
    );

    // Also test cursor-paginated `/results`!
    let (st, page1) = send_json(
        &router,
        "GET",
        &format!("/v1/batches/{batch_id}/results?limit=1"),
        Some(s1),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(page1["data"].as_array().unwrap().len(), 1);
    assert_eq!(page1["has_more"], true);
    let cursor = page1["last_id"].as_str().unwrap();
    let (st, page2) = send_json(
        &router,
        "GET",
        &format!("/v1/batches/{batch_id}/results?limit=1&after={cursor}"),
        Some(s1),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(page2["data"].as_array().unwrap().len(), 1);
    assert_eq!(page2["has_more"], false);
    assert_eq!(page2["data"][0]["custom_id"], "req-2");
}

#[tokio::test]
async fn inline_batch_refuses_streaming_and_supports_cancel_and_delete() {
    let dir = TempDir::new();
    let (router, _svc, _seen) = build_test_router(
        &dir,
        None,
        Duration::from_millis(80),
        BatchServiceConfig {
            max_concurrent_items: 1,
            ..BatchServiceConfig::default()
        },
    );

    // stream: true refused before creating batch.
    let (st, _) = send_json(
        &router,
        "POST",
        "/v1/batches",
        None,
        Some(json!({
            "endpoint": "/v1/chat/completions",
            "model": MODEL,
            "requests": [{
                "custom_id": "bad-stream",
                "body": {"messages": [{"role": "user", "content": "hi"}], "stream": true}
            }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Inline batch with 4 slow items -> cancel mid-flight!
    let (st, created) = send_json(
        &router,
        "POST",
        "/v1/batches",
        None,
        Some(json!({
            "endpoint": "/v1/chat/completions",
            "model": MODEL,
            "requests": [
                {"custom_id": "c-1", "body": {"messages": [{"role": "user", "content": "1"}]}},
                {"custom_id": "c-2", "body": {"messages": [{"role": "user", "content": "2"}]}},
                {"custom_id": "c-3", "body": {"messages": [{"role": "user", "content": "3"}]}},
                {"custom_id": "c-4", "body": {"messages": [{"role": "user", "content": "4"}]}}
            ]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let batch_id = created["id"].as_str().unwrap().to_owned();

    // Deleting while running is refused 409.
    let (st, _) = send_json(
        &router,
        "DELETE",
        &format!("/v1/batches/{batch_id}"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Cancel and wait for terminal cancelled state.
    let (st, _) = send_json(
        &router,
        "POST",
        &format!("/v1/batches/{batch_id}/cancel"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let mut settled = false;
    for _ in 0..50 {
        let (_, b) = send_json(
            &router,
            "GET",
            &format!("/v1/batches/{batch_id}"),
            None,
            None,
        )
        .await;
        if b["status"] == "cancelled" {
            settled = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(settled, "batch should reach cancelled state");

    // Now delete succeeds.
    let (st, del) = send_json(
        &router,
        "DELETE",
        &format!("/v1/batches/{batch_id}"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(del["deleted"], true);
}

#[tokio::test]
async fn batch_review_regressions_cursor_isolation_file_in_use_systemone_and_output_overflow() {
    let dir = TempDir::new();
    let store_keys = Store::open(&dir.path().join("keys.sqlite3")).unwrap();
    let keys_table = InferenceKeys::open(&store_keys, fingerprint(KEY_ALPHA), 1_000).unwrap();
    keys_table
        .create(
            &store_keys,
            "beta",
            fingerprint(KEY_BETA),
            2_000,
            Actor::Administrator,
        )
        .unwrap();
    let keys = Arc::new(keys_table);
    let s1 = KEY_ALPHA;
    let s2 = KEY_BETA;
    let (router, svc, _seen) = build_test_router(
        &dir,
        Some(keys),
        Duration::from_millis(80),
        BatchServiceConfig {
            max_concurrent_items: 1,
            ..BatchServiceConfig::default()
        },
    );

    // 1. /v1/systemone batch item validation rejects unknown keys and missing fields at create.
    let (st, _) = send_json(
        &router,
        "POST",
        "/v1/batches",
        Some(s1),
        Some(json!({
            "endpoint": "/v1/systemone",
            "model": MODEL,
            "requests": [{
                "custom_id": "so-bad",
                "body": {"model": MODEL, "other_api_key": "secret"}
            }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 2. Upload file under key 1, create active batch -> deleting input file while running returns 409.
    let jsonl = format!(
        "{}\n{}",
        json!({
            "custom_id": "f1",
            "method": "POST",
            "url": "/v1/chat/completions",
            "body": {"model": MODEL, "messages": [{"role": "user", "content": "a"}]}
        }),
        json!({
            "custom_id": "f2",
            "method": "POST",
            "url": "/v1/chat/completions",
            "body": {"model": MODEL, "messages": [{"role": "user", "content": "b"}]}
        })
    );
    let boundary = "----ks-regression-boundary";
    let up_req = Request::builder()
        .method("POST")
        .uri("/v1/files")
        .header("authorization", format!("Bearer {s1}"))
        .header(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(Body::from(multipart_file_body(
            boundary,
            "batch",
            "active.jsonl",
            &jsonl,
        )))
        .unwrap();
    let up_resp = router.clone().oneshot(up_req).await.unwrap();
    assert_eq!(up_resp.status(), StatusCode::OK);
    let up_val: Value = serde_json::from_slice(
        &axum::body::to_bytes(up_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let file_id = up_val["id"].as_str().unwrap().to_owned();

    let (st, created) = send_json(
        &router,
        "POST",
        "/v1/batches",
        Some(s1),
        Some(json!({
            "input_file_id": file_id,
            "endpoint": "/v1/chat/completions",
            "completion_window": "24h"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let batch_id_k1 = created["id"].as_str().unwrap().to_owned();

    let (st, _) = send_json(
        &router,
        "DELETE",
        &format!("/v1/files/{file_id}"),
        Some(s1),
        None,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "deleting an input file referenced by an active batch must return 409"
    );

    // 3. Cross-key cursor isolation: key 2 passing key 1's batch id as `after` gets 400 (no oracle).
    let (st, _) = send_json(
        &router,
        "GET",
        &format!("/v1/batches?after={batch_id_k1}"),
        Some(s2),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 4. Cleanly drain active batch tasks on shutdown.
    svc.shutdown(Duration::from_secs(5)).await;

    // 5. Output exceeding `max_output_file_bytes` must fail the batch with explicit errors
    // instead of silently completing with null output_file_id.
    let dir2 = TempDir::new();
    let (router2, svc2, _) = build_test_router(
        &dir2,
        None,
        Duration::ZERO,
        BatchServiceConfig {
            max_file_bytes: 2048,
            max_output_file_bytes: 64,
            ..BatchServiceConfig::default()
        },
    );
    let (st, created2) = send_json(
        &router2,
        "POST",
        "/v1/batches",
        None,
        Some(json!({
            "endpoint": "/v1/chat/completions",
            "model": MODEL,
            "requests": [
                {"custom_id": "big-1", "body": {"messages": [{"role": "user", "content": "hi"}]}}
            ]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let overflow_id = created2["id"].as_str().unwrap().to_owned();
    let mut final_batch = Value::Null;
    for _ in 0..50 {
        let (_, b) = send_json(
            &router2,
            "GET",
            &format!("/v1/batches/{overflow_id}"),
            None,
            None,
        )
        .await;
        if b["status"] == "failed" || b["status"] == "completed" {
            final_batch = b;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(final_batch["status"], "failed");
    assert_eq!(
        final_batch["errors"]["data"][0]["code"],
        "batch_output_too_large"
    );
    svc2.shutdown(Duration::from_secs(5)).await;
}

#[tokio::test]
async fn multi_slot_deployment_reserves_interactive_headroom_and_caps_batch_body_bytes() {
    // 1. InFlight reserves 1 interactive slot on multi-slot deployments (max >= 2).
    let inflight = Arc::new(InFlight::default());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let b1 = inflight
        .acquire_arc_with_priority(DEPLOYMENT, 4, deadline, RequestPriority::Batch)
        .await
        .expect("batch slot 1");
    let b2 = inflight
        .acquire_arc_with_priority(DEPLOYMENT, 4, deadline, RequestPriority::Batch)
        .await
        .expect("batch slot 2");
    let b3 = inflight
        .acquire_arc_with_priority(DEPLOYMENT, 4, deadline, RequestPriority::Batch)
        .await
        .expect("batch slot 3");

    // 4th batch request must queue rather than steal the reserved interactive slot.
    let inflight_b4 = inflight.clone();
    let b4_task = tokio::spawn(async move {
        inflight_b4
            .acquire_arc_with_priority(DEPLOYMENT, 4, deadline, RequestPriority::Batch)
            .await
    });
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert_eq!(inflight.slot_waiters_by_priority(DEPLOYMENT), (0, 1));

    // Interactive arrives and takes slot 4 IMMEDIATELY without waiting!
    let i_deadline = tokio::time::Instant::now() + Duration::from_millis(100);
    let i1 = inflight
        .acquire_arc_with_priority(DEPLOYMENT, 4, i_deadline, RequestPriority::Interactive)
        .await
        .expect("interactive must immediately take reserved slot 4");

    drop(i1);
    drop(b1);
    let b4 = b4_task.await.unwrap().expect("batch slot 4 after release");
    drop((b2, b3, b4));

    // 2. WaitQueue caps batch buffered bytes at half of max_buffered_bytes_total.
    let q = Arc::new(WaitQueue::new(WaitLimits {
        max_pending_per_deployment: 8,
        max_pending_total: 8,
        max_buffered_bytes_total: 1000,
        deadline: Duration::from_secs(5),
        stream_idle: Duration::from_secs(5),
    }));
    let _tb = q
        .enter_with_priority(DEPLOYMENT, 500, RequestPriority::Batch)
        .expect("batch fits up to half body budget");
    assert_eq!(
        q.enter_with_priority(DEPLOYMENT, 1, RequestPriority::Batch)
            .err(),
        Some(WaitRefusal::Bytes)
    );
    let _ti = q
        .enter_with_priority(DEPLOYMENT, 500, RequestPriority::Interactive)
        .expect("interactive retains remaining half of body budget");

    // 3. Fast path (`try_guard_arc_with_priority`) also enforces max - 1 for batch (H-1).
    let fast_inflight = Arc::new(InFlight::default());
    let fb1 = fast_inflight
        .try_guard_arc_with_priority(DEPLOYMENT, 4, RequestPriority::Batch)
        .expect("fast batch 1");
    let fb2 = fast_inflight
        .try_guard_arc_with_priority(DEPLOYMENT, 4, RequestPriority::Batch)
        .expect("fast batch 2");
    let fb3 = fast_inflight
        .try_guard_arc_with_priority(DEPLOYMENT, 4, RequestPriority::Batch)
        .expect("fast batch 3");
    assert!(
        fast_inflight
            .try_guard_arc_with_priority(DEPLOYMENT, 4, RequestPriority::Batch)
            .is_none(),
        "4th batch fast-path must reserve slot 4 for interactive"
    );
    let fi = fast_inflight
        .try_guard_arc_with_priority(DEPLOYMENT, 4, RequestPriority::Interactive)
        .expect("interactive must immediately take slot 4 on fast path");
    drop((fb1, fb2, fb3, fi));
}

#[tokio::test]
async fn batch_preserves_raw_json_rejects_duplicate_keys_and_enforces_default_body_limit() {
    let dir = TempDir::new();
    let store = Store::open(&dir.path().join("srv.sqlite3")).unwrap();
    let files = BatchFileStore::open(dir.path().join("batch_files")).unwrap();
    let service = Arc::new(
        BatchService::new(
            Arc::new(Mutex::new(store)),
            files,
            BatchServiceConfig::default(),
        )
        .unwrap(),
    );

    let seen_priorities = Arc::new(Mutex::new(Vec::new()));
    let seen_raw = Arc::new(Mutex::new(Vec::new()));
    let mut table: HashMap<String, Arc<dyn ChatForward>> = HashMap::new();
    table.insert(
        DEPLOYMENT.into(),
        Arc::new(RecordingChatForward {
            seen_priorities: seen_priorities.clone(),
            seen_raw: Some(seen_raw.clone()),
            delay: Duration::ZERO,
        }),
    );
    let deps = RouterDeps {
        controller: Arc::new(StubPort {
            max_requests: Some(4),
        }),
        forwards: Arc::new(StaticForwarders(table)),
        limits: QueueLimits {
            max_requests_per_deployment: 4,
            // Default router body limit (StubPort returns Ok(None) -> falls back here).
            max_buffered_bytes_total: 4096,
        },
        inference_keys: None,
        inflight: Arc::new(InFlight::default()),
        activation_join: Arc::new(WakeJoin::new()),
        tracing: keystone_trace::Tracing::off(),
    };
    let router = serve_router_with_batches(deps, service.clone());

    // 1. Duplicate keys in batch item body must be refused just like sync (H-2).
    let dup_payload = format!(
        r#"{{"endpoint":"/v1/chat/completions","requests":[{{"custom_id":"dup-1","body":{{"model":"{MODEL}","model":"{MODEL}","messages":[{{"role":"user","content":"hi"}}]}}"}}]}}"#
    );
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/batches")
                .header("content-type", "application/json")
                .body(Body::from(dup_payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 2. Per-item body limit must be enforced even when controller returns Ok(None) (H-3).
    let oversized_msg = "x".repeat(5000);
    let (big_status, big_body) = send_json(
        &router,
        "POST",
        "/v1/batches",
        None,
        Some(json!({
            "endpoint": "/v1/chat/completions",
            "requests": [{
                "custom_id": "too-big",
                "body": {"model": MODEL, "messages": [{"role": "user", "content": oversized_msg}]}
            }]
        })),
    )
    .await;
    assert_eq!(big_status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(big_body["error"]["code"], "request_too_large");

    // 3. Nested JSON key order (e.g. structured-output schema properties) survives unchanged (H-2).
    let ordered_payload = format!(
        r#"{{"endpoint":"/v1/chat/completions","requests":[{{"custom_id":"ord-1","body":{{"model":"{MODEL}","messages":[{{"role":"user","content":"hi"}}],"response_format":{{"type":"json_schema","json_schema":{{"name":"order_test","schema":{{"type":"object","properties":{{"zeta":{{"type":"string"}},"alpha":{{"type":"string"}}}}}}}}}}}}}}]}}"#
    );
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/batches")
                .header("content-type", "application/json")
                .body(Body::from(ordered_payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let created: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let batch_id = created["id"].as_str().unwrap();
    for _ in 0..50 {
        let (_, b) = send_json(
            &router,
            "GET",
            &format!("/v1/batches/{batch_id}"),
            None,
            None,
        )
        .await;
        if b["status"] == "completed" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    {
        let forwarded = seen_raw.lock().unwrap();
        assert_eq!(forwarded.len(), 1);
        let zeta_pos = forwarded[0].find("\"zeta\"").expect("zeta key forwarded");
        let alpha_pos = forwarded[0].find("\"alpha\"").expect("alpha key forwarded");
        assert!(
            zeta_pos < alpha_pos,
            "expected raw JSON key order (zeta before alpha), got: {}",
            forwarded[0]
        );
    }

    // 4. Deleting an external batch whose input file happens to be named `inline-batch.jsonl`
    //    must NOT delete the user-uploaded file (is_internal column, not filename marker).
    let boundary = "----ksInternalCheck";
    let line = json!({
        "custom_id": "u1",
        "method": "POST",
        "url": "/v1/chat/completions",
        "body": {"model": MODEL, "messages": [{"role": "user", "content": "keep-file"}]}
    })
    .to_string();
    let upload_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/files")
                .header(
                    "content-type",
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(Body::from(multipart_file_body(
                    boundary,
                    "batch",
                    "inline-batch.jsonl",
                    &line,
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(upload_resp.status(), StatusCode::OK);
    let uploaded: Value = serde_json::from_slice(
        &axum::body::to_bytes(upload_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let user_file_id = uploaded["id"].as_str().unwrap();
    let (st_b, b_created) = send_json(
        &router,
        "POST",
        "/v1/batches",
        None,
        Some(json!({
            "input_file_id": user_file_id,
            "endpoint": "/v1/chat/completions",
            "completion_window": "24h"
        })),
    )
    .await;
    assert_eq!(st_b, StatusCode::OK);
    let b2_id = b_created["id"].as_str().unwrap();
    for _ in 0..50 {
        let (_, b) = send_json(&router, "GET", &format!("/v1/batches/{b2_id}"), None, None).await;
        if b["status"] == "completed" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (del_st, _) = send_json(
        &router,
        "DELETE",
        &format!("/v1/batches/{b2_id}"),
        None,
        None,
    )
    .await;
    assert_eq!(del_st, StatusCode::OK);
    let (file_st, _) = send_json(
        &router,
        "GET",
        &format!("/v1/files/{user_file_id}"),
        None,
        None,
    )
    .await;
    assert_eq!(
        file_st,
        StatusCode::OK,
        "user file named inline-batch.jsonl must survive batch deletion"
    );

    // 5. Verify SGLang preemption polarity constant exceeds SGLang default threshold (10) (M-1).
    const {
        assert!(keystone_adapters::forward::INTERACTIVE_ENGINE_PRIORITY == 0);
        assert!(keystone_adapters::forward::BATCH_ENGINE_PRIORITY > 10);
    }

    service.shutdown(Duration::from_secs(5)).await;
}
