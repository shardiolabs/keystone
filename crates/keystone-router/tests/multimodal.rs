//! ADR 0062 (T84, Slice 3) integration tests:
//! - `/v1/models` discovery (`keystone.inputs`, `keystone.max_images_per_prompt`,
//!   and legacy omission)
//! - pre-activation refusal without waking stopped deployments
//! - revision-fenced per-lease validation (pre-SSE HTTP 400 and post-header
//!   terminal non-retryable SSE error after failover onto a stricter revision)
//! - content-free upstream error mapping verified with an echoing fake engine
//!   across HTTP 400, HTTP 500, and HTTP 200 SSE error events on collected
//!   chat, streaming SSE chat, and batch SQLite/error-JSONL records
//! - batch zero-retention gating (inline refusal before disk write, file-backed
//!   refusal, dispatch-time revalidation, and legacy A2 passthrough)

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use keystone_adapters::traits::WorkObservation;
use keystone_config::effective::DeploymentApi;
use keystone_controller::fault::LifecycleFault;
use keystone_controller::operations::OperationHandle;
use keystone_controller::port::{LifecyclePort, RuntimeEndpoint, ServingInstance};
use keystone_controller::request_leases::{LeaseEnd, LeaseRefused, RequestLease};
use keystone_domain::launch::{ImageInputSettings, MultimodalSettings};
use keystone_domain::{LifecycleAction, LifecycleState};
use keystone_router::admission::InFlight;
use keystone_router::batches::{BatchService, BatchServiceConfig};
use keystone_router::forwarders::LiveForwarders;
use keystone_router::{serve_router, serve_router_with_batches, QueueLimits, RouterDeps, WakeJoin};
use keystone_store::batch_files::BatchFileStore;
use keystone_store::deployments::{DeploymentRow, OperationRow, PublicRoute};
use keystone_store::Store;
use serde_json::{json, Value};
use tower::ServiceExt;

/// Minimal structurally valid PNG container (`IHDR` + `tEXt` carrying a
/// distinctive sentinel payload + `IEND`).
fn synthetic_png_with_sentinel(width: u32, height: u32, sentinel: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    out.extend_from_slice(&13u32.to_be_bytes());
    out.extend_from_slice(b"IHDR");
    out.extend_from_slice(&width.to_be_bytes());
    out.extend_from_slice(&height.to_be_bytes());
    out.extend_from_slice(&[8, 2, 0, 0, 0]);
    out.extend_from_slice(&[0, 0, 0, 0]);
    // tEXt chunk embedding sentinel bytes inside the valid PNG
    let text_bytes = sentinel.as_bytes();
    out.extend_from_slice(&(text_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(b"tEXt");
    out.extend_from_slice(text_bytes);
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(b"IDAT");
    out.push(0);
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(b"IEND");
    out.extend_from_slice(&[0, 0, 0, 0]);
    out
}

fn encode_b64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn png_data_uri(sentinel: &str) -> (String, String) {
    let b64 = encode_b64(&synthetic_png_with_sentinel(64, 64, sentinel));
    (format!("data:image/png;base64,{b64}"), b64)
}

fn enabled_mm(max: Option<u32>) -> MultimodalSettings {
    MultimodalSettings {
        images: ImageInputSettings {
            enabled: true,
            max_per_prompt: max,
            min_tokens: None,
            max_tokens: None,
        },
    }
}

fn disabled_mm() -> MultimodalSettings {
    MultimodalSettings {
        images: ImageInputSettings {
            enabled: false,
            max_per_prompt: None,
            min_tokens: None,
            max_tokens: None,
        },
    }
}

type InstanceSpec = (
    i64,
    String,
    Option<MultimodalSettings>,
    Option<String>,
    bool,
);

#[derive(Clone)]
struct RouteSpec {
    deployment_id: String,
    route: String,
    ready: bool,
    deployment_mm: Option<MultimodalSettings>,
    any_zero_retention: bool,
    any_zero_retention_err: bool,
    flip_deployment_zdr_on_lease: bool,
    /// Per-generation `(endpoint, frozen_multimodal, remote_host, zero_retention)`
    instances: Vec<InstanceSpec>,
}

struct MultiRouteAuthority {
    routes: Mutex<HashMap<String, RouteSpec>>,
    activations: AtomicUsize,
}

impl MultiRouteAuthority {
    fn new(specs: Vec<RouteSpec>) -> Arc<Self> {
        let mut map = HashMap::new();
        for s in specs {
            map.insert(s.deployment_id.clone(), s);
        }
        Arc::new(Self {
            routes: Mutex::new(map),
            activations: AtomicUsize::new(0),
        })
    }

    fn set_zero_retention(&self, dep_id: &str, zdr: bool) {
        let mut guard = self.routes.lock().unwrap();
        let spec = guard.get_mut(dep_id).unwrap();
        spec.any_zero_retention = zdr;
        for inst in &mut spec.instances {
            inst.4 = zdr;
        }
    }

    fn set_instance_zero_retention_only(&self, dep_id: &str, zdr: bool) {
        let mut guard = self.routes.lock().unwrap();
        let spec = guard.get_mut(dep_id).unwrap();
        for inst in &mut spec.instances {
            inst.4 = zdr;
        }
    }

    fn set_deployment_zero_retention_only(&self, dep_id: &str, zdr: bool) {
        let mut guard = self.routes.lock().unwrap();
        let spec = guard.get_mut(dep_id).unwrap();
        spec.any_zero_retention = zdr;
    }

    fn arm_flip_deployment_zdr_on_lease(&self, dep_id: &str) {
        let mut guard = self.routes.lock().unwrap();
        let spec = guard.get_mut(dep_id).unwrap();
        spec.flip_deployment_zdr_on_lease = true;
    }

    fn set_deployment_zero_retention_error(&self, dep_id: &str, fail: bool) {
        let mut guard = self.routes.lock().unwrap();
        let spec = guard.get_mut(dep_id).unwrap();
        spec.any_zero_retention_err = fail;
    }

    fn set_deployment_mm(&self, dep_id: &str, mm: Option<MultimodalSettings>) {
        self.routes
            .lock()
            .unwrap()
            .get_mut(dep_id)
            .unwrap()
            .deployment_mm = mm;
    }
}

#[async_trait]
impl LifecyclePort for MultiRouteAuthority {
    fn find_deployment_by_route(
        &self,
        route: &str,
    ) -> Result<Option<DeploymentRow>, LifecycleFault> {
        let guard = self.routes.lock().unwrap();
        Ok(guard
            .values()
            .find(|s| s.route == route)
            .map(|s| DeploymentRow {
                id: s.deployment_id.clone(),
                name: s.route.clone(),
                kind: "model".into(),
                route_model_id: Some(s.route.clone()),
                desired_state: if s.ready {
                    LifecycleState::Ready
                } else {
                    LifecycleState::Stopped
                },
                observed_state: if s.ready {
                    LifecycleState::Ready
                } else {
                    LifecycleState::Stopped
                },
                schema_version: 1,
                current_generation: s.instances.first().map(|i| i.0).unwrap_or(1),
            }))
    }

    fn list_enabled_routes(&self) -> Result<Vec<PublicRoute>, LifecycleFault> {
        let guard = self.routes.lock().unwrap();
        let mut out: Vec<PublicRoute> = guard
            .values()
            .map(|s| PublicRoute {
                id: s.route.clone(),
                api: DeploymentApi::Chat,
                field_types: Vec::new(),
                inputs: Vec::new(),
                video_inputs: Vec::new(),
                chat_multimodal: s.deployment_mm.clone(),
            })
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    fn deployment_api(&self, _deployment: &str) -> Result<DeploymentApi, LifecycleFault> {
        Ok(DeploymentApi::Chat)
    }

    fn deployment_multimodal(
        &self,
        deployment: &str,
    ) -> Result<Option<MultimodalSettings>, LifecycleFault> {
        Ok(self
            .routes
            .lock()
            .unwrap()
            .get(deployment)
            .and_then(|s| s.deployment_mm.clone()))
    }

    fn deployment_any_zero_retention(&self, deployment: &str) -> Result<bool, LifecycleFault> {
        let guard = self.routes.lock().unwrap();
        let Some(spec) = guard.get(deployment) else {
            return Ok(false);
        };
        if spec.any_zero_retention_err {
            return Err(LifecycleFault::Conflict(
                "simulated missing/corrupt candidate host retention policy".into(),
            ));
        }
        Ok(spec.any_zero_retention)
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
        let route = self.routes.lock().unwrap().get(id).map(|s| s.route.clone());
        match route {
            Some(r) => self.find_deployment_by_route(&r),
            None => Ok(None),
        }
    }

    fn latest_operation(&self, _d: &str) -> Result<Option<OperationRow>, LifecycleFault> {
        Ok(None)
    }

    fn ready_deployments_excluding(&self, _d: &str) -> Result<Vec<String>, LifecycleFault> {
        Ok(Vec::new())
    }

    fn serving_instances(
        &self,
        deployment: &str,
    ) -> Result<Option<Vec<ServingInstance>>, LifecycleFault> {
        let guard = self.routes.lock().unwrap();
        let Some(spec) = guard.get(deployment) else {
            return Ok(None);
        };
        if !spec.ready || spec.instances.is_empty() {
            return Ok(None);
        }
        Ok(Some(
            spec.instances
                .iter()
                .enumerate()
                .map(|(idx, (gen_id, _, _, remote, _))| ServingInstance {
                    instance_index: idx as u32,
                    generation: *gen_id,
                    host_id: None,
                    remote_host: remote.clone(),
                    launch_command_id: None,
                    dispatch_open: true,
                    host_live: true,
                    host_unresponsive: false,
                    engine_exited: false,
                    load: None,
                    group: false,
                    local_tensor_parallel: 1,
                })
                .collect(),
        ))
    }

    fn runtime_endpoint(
        &self,
        deployment: &str,
    ) -> Result<Option<RuntimeEndpoint>, LifecycleFault> {
        let guard = self.routes.lock().unwrap();
        let Some(spec) = guard.get(deployment) else {
            return Ok(None);
        };
        let Some((gen_id, endpoint, mm, _, zdr)) = spec.instances.first() else {
            return Ok(None);
        };
        Ok(Some(RuntimeEndpoint {
            endpoint: endpoint.clone(),
            served_model: "served-vlm".into(),
            engine_key: None,
            incarnation: format!("inc-{gen_id}"),
            engine: Some("sglang".into()),
            deployment_id: deployment.into(),
            revision: *gen_id as u64,
            request_abort: false,
            engine_trace: false,
            cache_salt_supported: false,
            require_cache_salt: false,
            priority_scheduling: false,
            multimodal: mm.clone(),
            zero_retention: *zdr,
        }))
    }

    fn instance_endpoint(
        &self,
        deployment: &str,
        generation: i64,
    ) -> Result<Option<RuntimeEndpoint>, LifecycleFault> {
        let mut guard = self.routes.lock().unwrap();
        let Some(spec) = guard.get_mut(deployment) else {
            return Ok(None);
        };
        // Deterministic mixed-host activation/lease barrier: flip deployment-wide
        // retention ONLY AFTER initial dispatch validation has passed and this
        // standard-retention instance is being leased, leaving the selected
        // instance's own `zero_retention` flag unchanged.
        if spec.flip_deployment_zdr_on_lease {
            spec.flip_deployment_zdr_on_lease = false;
            spec.any_zero_retention = true;
        }
        let Some((gen_id, endpoint, mm, _, zdr)) = spec
            .instances
            .iter()
            .find(|(g, _, _, _, _)| *g == generation)
        else {
            return Ok(None);
        };
        Ok(Some(RuntimeEndpoint {
            endpoint: endpoint.clone(),
            served_model: "served-vlm".into(),
            engine_key: None,
            incarnation: format!("inc-{gen_id}"),
            engine: Some("sglang".into()),
            deployment_id: deployment.into(),
            revision: *gen_id as u64,
            request_abort: false,
            engine_trace: false,
            cache_salt_supported: false,
            require_cache_salt: false,
            priority_scheduling: false,
            multimodal: mm.clone(),
            zero_retention: *zdr,
        }))
    }

    async fn open_request_lease(
        &self,
        _d: &str,
        _max: usize,
    ) -> Result<Option<RequestLease>, LeaseRefused> {
        Ok(Some(RequestLease::unrecorded("lease-1")))
    }

    async fn open_instance_lease(
        &self,
        _d: &str,
        generation: i64,
        _max: usize,
    ) -> Result<Option<RequestLease>, LeaseRefused> {
        Ok(Some(RequestLease::unrecorded(&format!(
            "lease-g{generation}"
        ))))
    }

    async fn close_request_lease(
        &self,
        _lease: RequestLease,
        _end: LeaseEnd,
    ) -> Result<(), LeaseRefused> {
        Ok(())
    }

    fn clear_suspension(&self, _d: &str) -> Result<(), LifecycleFault> {
        Ok(())
    }

    fn journal(
        &self,
        _h: Option<&str>,
        _o: Option<&str>,
        _s: Option<&str>,
        _e: &str,
    ) -> Result<(), LifecycleFault> {
        Ok(())
    }

    async fn observe_adapter(&self, _d: &str) -> Result<WorkObservation, LifecycleFault> {
        Ok(WorkObservation::Idle)
    }

    async fn idle_stop(&self, _d: &str) -> Result<OperationHandle, LifecycleFault> {
        Err(LifecycleFault::Unavailable("unused".into()))
    }

    async fn wait_terminal(&self, _h: &OperationHandle) -> Result<LifecycleState, LifecycleFault> {
        Ok(LifecycleState::Ready)
    }

    async fn auto_activate(&self, _d: &str) -> Result<OperationHandle, LifecycleFault> {
        self.activations.fetch_add(1, Ordering::SeqCst);
        Err(LifecycleFault::Unavailable("test does not activate".into()))
    }

    async fn request_transition(
        &self,
        _d: &str,
        _a: LifecycleAction,
    ) -> Result<OperationHandle, LifecycleFault> {
        Err(LifecycleFault::Unavailable("unused".into()))
    }
}

fn router_for(authority: Arc<MultiRouteAuthority>) -> (Router, RouterDeps) {
    let port: Arc<dyn LifecyclePort> = authority;
    let deps = RouterDeps {
        controller: port.clone(),
        forwards: Arc::new(LiveForwarders::new(port)),
        limits: QueueLimits {
            max_requests_per_deployment: 8,
            max_buffered_bytes_total: 16 * 1024 * 1024,
        },
        inference_keys: None,
        inflight: Arc::new(InFlight::default()),
        activation_join: Arc::new(WakeJoin::new()),
        tracing: keystone_trace::Tracing::off(),
    };
    (serve_router(deps.clone()), deps)
}

async fn post_chat(router: &Router, body: Value) -> (StatusCode, String) {
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

#[derive(Clone, Copy)]
enum EchoMode {
    Http400,
    Http500,
    Sse200Error400,
    Sse200Error500,
    MixedChunkStringError,
    NestedChoiceError,
    OkChunk,
    ShuttingDown503,
}

async fn start_echo_engine(mode: Arc<Mutex<EchoMode>>) -> String {
    let app = Router::new().route(
        "/v1/chat/completions",
        axum::routing::post(move |raw: String| {
            let mode = *mode.lock().unwrap();
            async move {
                match mode {
                    EchoMode::Http400 => (
                        StatusCode::BAD_REQUEST,
                        [("content-type", "application/json")],
                        json!({"error": {"message": format!("decode failed on input: {raw}")}})
                            .to_string(),
                    ),
                    EchoMode::Http500 => (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        [("content-type", "application/json")],
                        json!({"error": {"message": format!("crash on input: {raw}")}}).to_string(),
                    ),
                    EchoMode::Sse200Error400 => (
                        StatusCode::OK,
                        [("content-type", "text/event-stream")],
                        format!(
                            "data: {}\n\n",
                            json!({"error": {"code": 400, "message": format!("sse-400 echo: {raw}")}})
                        ),
                    ),
                    EchoMode::Sse200Error500 => (
                        StatusCode::OK,
                        [("content-type", "text/event-stream")],
                        format!(
                            "data: {}\n\n",
                            json!({"error": {"code": 500, "message": format!("sse-500 echo: {raw}")}})
                        ),
                    ),
                    EchoMode::MixedChunkStringError => {
                        let chunk = json!({
                            "id": "chatcmpl-mixed",
                            "object": "chat.completion.chunk",
                            "created": 1700000000u64,
                            "model": "served-vlm",
                            "choices": [{"index": 0, "delta": {"role": "assistant", "content": "hi"}, "finish_reason": "stop"}],
                            "error": {"code": "bad_image", "message": format!("mixed echo: {raw}")}
                        });
                        (
                            StatusCode::OK,
                            [("content-type", "text/event-stream")],
                            format!("data: {chunk}\n\ndata: [DONE]\n\n"),
                        )
                    }
                    EchoMode::NestedChoiceError => {
                        let chunk = json!({
                            "id": "chatcmpl-nested",
                            "object": "chat.completion.chunk",
                            "created": 1700000000u64,
                            "model": "served-vlm",
                            "choices": [{
                                "index": 0,
                                "delta": {"role": "assistant", "content": "hi"},
                                "error": {"code": "bad_image", "message": format!("nested choice echo: {raw}")},
                                "finish_reason": "stop"
                            }]
                        });
                        (
                            StatusCode::OK,
                            [("content-type", "text/event-stream")],
                            format!("data: {chunk}\n\ndata: [DONE]\n\n"),
                        )
                    }
                    EchoMode::OkChunk => {
                        let chunk = json!({
                            "id": "chatcmpl-1",
                            "object": "chat.completion.chunk",
                            "created": 1700000000u64,
                            "model": "served-vlm",
                            "choices": [{"index": 0, "delta": {"role": "assistant", "content": "blue square"}, "finish_reason": "stop"}]
                        });
                        (
                            StatusCode::OK,
                            [("content-type", "text/event-stream")],
                            format!("data: {chunk}\n\ndata: [DONE]\n\n"),
                        )
                    }
                    EchoMode::ShuttingDown503 => (
                        StatusCode::SERVICE_UNAVAILABLE,
                        [("content-type", "application/json")],
                        json!({"error": {"code": "shutting_down", "retryable": true}}).to_string(),
                    ),
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

// T84 (ADR 0062 §5): `/v1/models` exposes declared multimodal inputs and
// `max_images_per_prompt` while preserving exact legacy shape when omitted.
#[tokio::test]
async fn models_discovery_reports_multimodal_inputs_and_preserves_legacy_shape() {
    let auth = MultiRouteAuthority::new(vec![
        RouteSpec {
            deployment_id: "dep-vlm".into(),
            route: "a-vlm".into(),
            ready: false,
            deployment_mm: Some(enabled_mm(Some(4))),
            any_zero_retention: false,
            any_zero_retention_err: false,
            flip_deployment_zdr_on_lease: false,
            instances: vec![],
        },
        RouteSpec {
            deployment_id: "dep-text".into(),
            route: "b-text-only".into(),
            ready: false,
            deployment_mm: Some(disabled_mm()),
            any_zero_retention: false,
            any_zero_retention_err: false,
            flip_deployment_zdr_on_lease: false,
            instances: vec![],
        },
        RouteSpec {
            deployment_id: "dep-legacy".into(),
            route: "c-legacy".into(),
            ready: false,
            deployment_mm: None,
            any_zero_retention: false,
            any_zero_retention_err: false,
            flip_deployment_zdr_on_lease: false,
            instances: vec![],
        },
    ]);
    let (router, _) = router_for(auth.clone());
    let resp = router
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/models")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let data = body["data"].as_array().unwrap();
    assert_eq!(data.len(), 3);
    assert_eq!(
        data[0]["keystone"],
        json!({"api": "chat", "inputs": ["text", "image"], "max_images_per_prompt": 4})
    );
    assert_eq!(
        data[1]["keystone"],
        json!({"api": "chat", "inputs": ["text"]})
    );
    assert_eq!(data[2]["keystone"], json!({"api": "chat"}));
    assert_eq!(auth.activations.load(Ordering::SeqCst), 0);
}

// T84 (ADR 0062 §5, Q2): pre-activation refusal on stopped deployments never
// wakes the deployment, and `input_unsupported` takes precedence over
// `image_source_unsupported` when `images.enabled == false`.
#[tokio::test]
async fn pre_activation_refuses_without_waking_stopped_deployments() {
    let auth = MultiRouteAuthority::new(vec![
        RouteSpec {
            deployment_id: "dep-off".into(),
            route: "stopped-text".into(),
            ready: false,
            deployment_mm: Some(disabled_mm()),
            any_zero_retention: false,
            any_zero_retention_err: false,
            flip_deployment_zdr_on_lease: false,
            instances: vec![],
        },
        RouteSpec {
            deployment_id: "dep-on".into(),
            route: "stopped-vlm".into(),
            ready: false,
            deployment_mm: Some(enabled_mm(Some(2))),
            any_zero_retention: false,
            any_zero_retention_err: false,
            flip_deployment_zdr_on_lease: false,
            instances: vec![],
        },
    ]);
    let (router, _) = router_for(auth.clone());
    let (uri, _) = png_data_uri("pre-act-test");

    // Disabled deployment + remote https URL -> `input_unsupported` (precedence over `image_source_unsupported`), both non-streaming and streaming!
    for stream in [false, true] {
        let (st, raw) = post_chat(
            &router,
            json!({
                "model": "stopped-text",
                "stream": stream,
                "messages": [{"role": "user", "content": [
                    {"type": "image_url", "image_url": {"url": "https://example.com/a.png"}}
                ]}]
            }),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "stream={stream}: {raw}");
        let v: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["code"], "input_unsupported");
    }

    // Enabled deployment: remote URL -> `image_source_unsupported`, 3 images -> `image_limit_exceeded`.
    let (st, raw) = post_chat(
        &router,
        json!({
            "model": "stopped-vlm",
            "stream": true,
            "messages": [{"role": "user", "content": [
                {"type": "image_url", "image_url": {"url": "https://example.com/a.png"}}
            ]}]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_str::<Value>(&raw).unwrap()["code"],
        "image_source_unsupported"
    );

    let (st, raw) = post_chat(
        &router,
        json!({
            "model": "stopped-vlm",
            "stream": true,
            "messages": [{"role": "user", "content": [
                {"type": "image_url", "image_url": {"url": uri}},
                {"type": "image_url", "image_url": {"url": uri}},
                {"type": "image_url", "image_url": {"url": uri}}
            ]}]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_str::<Value>(&raw).unwrap()["code"],
        "image_limit_exceeded"
    );

    assert_eq!(
        auth.activations.load(Ordering::SeqCst),
        0,
        "stopped deployments must never wake on multimodal refusal"
    );
}

// T84 (ADR 0062 §5): revision fencing across activation & streaming retries:
// 1) Pre-header mismatch returns pre-SSE HTTP 400.
// 2) Mid-stream retry after HTTP 200 SSE headers commit hitting an instance on
//    a stricter revision emits a terminal, non-retryable SSE error without retrying.
#[tokio::test]
async fn revision_fencing_returns_pre_sse_400_and_terminal_inband_sse_error_on_retry() {
    let ok_ep = start_echo_engine(Arc::new(Mutex::new(EchoMode::OkChunk))).await;
    let shutting_down_ep = start_echo_engine(Arc::new(Mutex::new(EchoMode::ShuttingDown503))).await;
    let (uri, _) = png_data_uri("rev-fence");

    // Case 1: Current deployment route allows images, but the leased instance's
    // frozen revision has `images: false` -> pre-SSE HTTP 400!
    let auth1 = MultiRouteAuthority::new(vec![RouteSpec {
        deployment_id: "dep-1".into(),
        route: "vlm".into(),
        ready: true,
        deployment_mm: Some(enabled_mm(Some(4))),
        any_zero_retention: false,
        any_zero_retention_err: false,
        flip_deployment_zdr_on_lease: false,
        instances: vec![(1, ok_ep.clone(), Some(disabled_mm()), None, false)],
    }]);
    let (router1, _) = router_for(auth1);
    let (st, raw) = post_chat(
        &router1,
        json!({
            "model": "vlm",
            "stream": true,
            "messages": [{"role": "user", "content": [
                {"type": "image_url", "image_url": {"url": uri}}
            ]}]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "must fail pre-SSE: {raw}");
    assert_eq!(
        serde_json::from_str::<Value>(&raw).unwrap()["code"],
        "input_unsupported"
    );

    // Case 2: Instance 0 (gen 1) allows images (so pre-SSE check passes and HTTP
    // 200 SSE headers commit), then answers `shutting_down` (`NotAccepted`),
    // causing failover to Instance 1 (gen 2) whose frozen revision has
    // `images: false` -> terminal, non-retryable SSE error!
    let auth2 = MultiRouteAuthority::new(vec![RouteSpec {
        deployment_id: "dep-2".into(),
        route: "vlm".into(),
        ready: true,
        deployment_mm: Some(enabled_mm(Some(4))),
        any_zero_retention: false,
        any_zero_retention_err: false,
        flip_deployment_zdr_on_lease: false,
        instances: vec![
            (1, shutting_down_ep, Some(enabled_mm(Some(4))), None, false),
            (2, ok_ep, Some(disabled_mm()), None, false),
        ],
    }]);
    let (router2, _) = router_for(auth2);
    let (st, raw) = post_chat(
        &router2,
        json!({
            "model": "vlm",
            "stream": true,
            "messages": [{"role": "user", "content": [
                {"type": "image_url", "image_url": {"url": uri}}
            ]}]
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "SSE headers committed before first offer"
    );
    let data_line = raw
        .lines()
        .find_map(|l| l.strip_prefix("data: "))
        .expect("expected in-band SSE error frame");
    let evt: Value = serde_json::from_str(data_line).unwrap();
    assert_eq!(evt["error"]["code"], "input_unsupported");
    assert_eq!(evt["error"]["retryable"], false);
}

// T84 (ADR 0062 §5, MM8): sentinel test with an echoing engine confirming zero
// media bytes leak across HTTP 400, HTTP 500, and HTTP 200 SSE error events on
// both collected (`stream: false`) and streaming (`stream: true`) chat paths.
#[tokio::test]
async fn echoing_engine_errors_never_leak_media_sentinel_on_collected_or_streaming_chat() {
    let mode = Arc::new(Mutex::new(EchoMode::Http400));
    let ep = start_echo_engine(mode.clone()).await;
    let auth = MultiRouteAuthority::new(vec![RouteSpec {
        deployment_id: "dep-echo".into(),
        route: "vlm".into(),
        ready: true,
        deployment_mm: Some(enabled_mm(Some(4))),
        any_zero_retention: false,
        any_zero_retention_err: false,
        flip_deployment_zdr_on_lease: false,
        instances: vec![(1, ep, Some(enabled_mm(Some(4))), None, false)],
    }]);
    let (router, _) = router_for(auth);
    let (uri, b64_sentinel) = png_data_uri("SUPER_SECRET_SENTINEL_9911");
    let b64_prefix = &b64_sentinel[..24];

    for (echo_mode, label, expect_generic_mm) in [
        (EchoMode::Http400, "http-400", true),
        (EchoMode::Http500, "http-500", true),
        (EchoMode::Sse200Error400, "sse-200-400", true),
        (EchoMode::Sse200Error500, "sse-200-500", true),
        (
            EchoMode::MixedChunkStringError,
            "mixed-chunk-string-err",
            false,
        ),
        (EchoMode::NestedChoiceError, "nested-choice-err", false),
    ] {
        *mode.lock().unwrap() = echo_mode;
        for stream in [false, true] {
            let (_st, raw) = post_chat(
                &router,
                json!({
                    "model": "vlm",
                    "stream": stream,
                    "messages": [{"role": "user", "content": [
                        {"type": "text", "text": "describe"},
                        {"type": "image_url", "image_url": {"url": uri}}
                    ]}]
                }),
            )
            .await;
            assert!(
                !raw.contains(b64_prefix) && !raw.contains("SUPER_SECRET_SENTINEL_9911"),
                "sentinel leaked on {label} stream={stream}: {raw}"
            );
            if expect_generic_mm {
                assert!(
                    raw.contains("multimodal chat request"),
                    "expected content-free multimodal error on {label} stream={stream}: {raw}"
                );
            }
        }
    }
}

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("keystone-mm-batch-{}", ulid::Ulid::new()));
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

// T84 (ADR 0062 §6, MM8/MM9): batch zero-retention refusal before disk write
// (inline), file-backed refusal, dispatch-time revalidation, echoing-engine
// content-free SQLite + error JSONL persistence, and legacy A2 passthrough.
#[tokio::test]
async fn batch_multimodal_zero_retention_legacy_a2_and_content_free_error_jsonl() {
    let mode = Arc::new(Mutex::new(EchoMode::OkChunk));
    let ep = start_echo_engine(mode.clone()).await;
    let auth = MultiRouteAuthority::new(vec![
        RouteSpec {
            deployment_id: "dep-zdr".into(),
            route: "vlm-zdr".into(),
            ready: true,
            deployment_mm: Some(enabled_mm(Some(4))),
            any_zero_retention: true,
            any_zero_retention_err: false,
            flip_deployment_zdr_on_lease: false,
            instances: vec![(1, ep.clone(), Some(enabled_mm(Some(4))), None, true)],
        },
        RouteSpec {
            deployment_id: "dep-std".into(),
            route: "vlm-std".into(),
            ready: true,
            deployment_mm: Some(enabled_mm(Some(4))),
            any_zero_retention: false,
            any_zero_retention_err: false,
            flip_deployment_zdr_on_lease: false,
            instances: vec![(1, ep.clone(), Some(enabled_mm(Some(4))), None, false)],
        },
        RouteSpec {
            deployment_id: "dep-legacy-zdr".into(),
            route: "legacy-zdr".into(),
            ready: true,
            deployment_mm: None,
            any_zero_retention: true,
            any_zero_retention_err: false,
            flip_deployment_zdr_on_lease: false,
            instances: vec![(1, ep, None, None, true)],
        },
    ]);

    let tmp = TempDir::new();
    let files_root = tmp.path().join("files");
    std::fs::create_dir_all(&files_root).unwrap();
    let store = Arc::new(Mutex::new(Store::open_in_memory().unwrap()));
    let file_store = BatchFileStore::open(files_root.clone()).unwrap();
    let batch_service = Arc::new(
        BatchService::new(
            store.clone(),
            file_store,
            BatchServiceConfig {
                max_item_retries: 0,
                ..BatchServiceConfig::default()
            },
        )
        .unwrap(),
    );
    let (_, deps) = router_for(auth.clone());
    let router = serve_router_with_batches(deps, batch_service.clone());
    let (uri, b64_sentinel) = png_data_uri("BATCH_SENTINEL_7733");
    let b64_prefix = &b64_sentinel[..24];

    // 1. Inline image batch on zero-retention opted-in deployment: refused 400
    //    `input_unsupported` BEFORE writing any file to disk!
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/batches")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "endpoint": "/v1/chat/completions",
                        "completion_window": "24h",
                        "requests": [{
                            "custom_id": "zdr-1",
                            "body": {
                                "model": "vlm-zdr",
                                "messages": [{"role": "user", "content": [
                                    {"type": "image_url", "image_url": {"url": uri}}
                                ]}]
                            }
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["error"]["code"], "input_unsupported");
    // Verify ZERO files were persisted to disk under files_root!
    let disk_entries: Vec<_> = std::fs::read_dir(&files_root).unwrap().collect();
    assert!(
        disk_entries.is_empty(),
        "inline refusal on zero-retention must happen before any disk write"
    );

    // 2. Legacy deployment omitting `multimodal` (even with `retention: zero`):
    //    strictly preserves A2 — inline image batch succeeds!
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/batches")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "endpoint": "/v1/chat/completions",
                        "completion_window": "24h",
                        "requests": [{
                            "custom_id": "legacy-1",
                            "body": {
                                "model": "legacy-zdr",
                                "messages": [{"role": "user", "content": [
                                    {"type": "image_url", "image_url": {"url": uri}}
                                ]}]
                            }
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "legacy A2 batch must succeed"
    );

    // 3. Opted-in non-zero-retention deployment with echoing HTTP 500 engine:
    //    batch runs item, records failure in SQLite and error JSONL with ZERO
    //    sentinel bytes leaked!
    *mode.lock().unwrap() = EchoMode::Http500;
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/batches")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "endpoint": "/v1/chat/completions",
                        "completion_window": "24h",
                        "requests": [{
                            "custom_id": "echo-1",
                            "body": {
                                "model": "vlm-std",
                                "messages": [{"role": "user", "content": [
                                    {"type": "image_url", "image_url": {"url": uri}}
                                ]}]
                            }
                        }]
                    })
                    .to_string(),
                ))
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
    let batch_id = created["id"].as_str().unwrap().to_owned();
    let mut error_file_id = None;
    for _ in 0..100 {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/v1/batches/{batch_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let b: Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        if b["status"] == "completed" {
            error_file_id = b["error_file_id"].as_str().map(str::to_owned);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let error_file_id = error_file_id.expect("expected error_file_id for failed batch item");

    // Check error JSONL via /v1/files/{id}/content
    let err_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/files/{error_file_id}/content"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let err_jsonl = String::from_utf8(
        axum::body::to_bytes(err_resp.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(
        !err_jsonl.contains(b64_prefix) && !err_jsonl.contains("BATCH_SENTINEL_7733"),
        "sentinel leaked into batch error JSONL: {err_jsonl}"
    );
    assert!(err_jsonl.contains("multimodal chat request"));

    // Check SQLite `batch_items.error_message` directly
    let db_msg: String = {
        let guard = store.lock().unwrap();
        guard
            .list_batch_items(&batch_id)
            .unwrap()
            .into_iter()
            .next()
            .unwrap()
            .error_message
            .unwrap()
    };
    assert!(
        !db_msg.contains(b64_prefix) && !db_msg.contains("BATCH_SENTINEL_7733"),
        "sentinel leaked into SQLite batch_items: {db_msg}"
    );

    // 4. File-backed batch creation targeting a zero-retention opted-in
    //    deployment is refused with HTTP 400 `input_unsupported` after upload.
    let boundary = "----ksMmZdrBoundary";
    let jsonl_line = json!({
        "custom_id": "file-zdr-1",
        "method": "POST",
        "url": "/v1/chat/completions",
        "body": {
            "model": "vlm-zdr",
            "messages": [{"role": "user", "content": [
                {"type": "image_url", "image_url": {"url": uri}}
            ]}]
        }
    })
    .to_string();
    let multipart = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"purpose\"\r\n\r\nbatch\r\n\
         --{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"in.jsonl\"\r\n\
         Content-Type: application/jsonl\r\n\r\n{jsonl_line}\r\n--{boundary}--\r\n"
    );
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
                .body(Body::from(multipart))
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
    let file_id = uploaded["id"].as_str().unwrap();
    let create_file_batch = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/batches")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "input_file_id": file_id,
                        "endpoint": "/v1/chat/completions",
                        "completion_window": "24h"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_file_batch.status(), StatusCode::BAD_REQUEST);
    let fb_body: Value = serde_json::from_slice(
        &axum::body::to_bytes(create_file_batch.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(fb_body["error"]["code"], "input_unsupported");

    // 5. Per-lease zero-retention fencing on durable batch dispatch (even when
    //    pre-activation check passed before the placed host flipped to
    //    `retention: zero`), while synchronous `/v1/chat/completions` with
    //    `X-Keystone-Priority: batch` still succeeds!
    *mode.lock().unwrap() = EchoMode::OkChunk;
    auth.set_instance_zero_retention_only("dep-std", true);
    // Synchronous batch-priority chat on zero-retention instance succeeds:
    let sync_batch_prio = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .header("content-type", "application/json")
                .header("x-keystone-priority", "batch")
                .body(Body::from(
                    json!({
                        "model": "vlm-std",
                        "messages": [{"role": "user", "content": [
                            {"type": "image_url", "image_url": {"url": uri}}
                        ]}]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        sync_batch_prio.status(),
        StatusCode::OK,
        "synchronous X-Keystone-Priority: batch chat must stay distinct from durable /v1/batches"
    );
    // Durable batch item targeting `vlm-std` passes submission (deployment_any_zero_retention=false)
    // but is refused at the leased attempt because the leased host's `zero_retention=true`!
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/batches")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "endpoint": "/v1/chat/completions",
                        "completion_window": "24h",
                        "requests": [{
                            "custom_id": "lease-zdr-1",
                            "body": {
                                "model": "vlm-std",
                                "messages": [{"role": "user", "content": [
                                    {"type": "image_url", "image_url": {"url": uri}}
                                ]}]
                            }
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let lease_batch: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let lease_bid = lease_batch["id"].as_str().unwrap().to_owned();
    for _ in 0..100 {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/v1/batches/{lease_bid}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let b: Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        if b["status"] == "completed" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let lease_item = store
        .lock()
        .unwrap()
        .list_batch_items(&lease_bid)
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(lease_item.error_code.as_deref(), Some("input_unsupported"));
    assert_eq!(lease_item.http_status, Some(400));

    // 5b. Deterministic mixed-host lease fencing: keep the selected binding's
    //     own `zero_retention = false` (standard host) and keep deployment-wide
    //     `any_zero_retention = false` through submission AND initial dispatch
    //     validation, then flip ONLY deployment-wide `any_zero_retention = true`
    //     deterministically inside `instance_endpoint()` (simulating another
    //     eligible host switching to `retention: zero` during activation/lease).
    //     `forwarder_for` must refuse the durable image item at the leased
    //     attempt on that standard binding.
    auth.set_instance_zero_retention_only("dep-std", false);
    auth.set_deployment_zero_retention_only("dep-std", false);
    auth.arm_flip_deployment_zdr_on_lease("dep-std");
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/batches")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "endpoint": "/v1/chat/completions",
                        "completion_window": "24h",
                        "requests": [{
                            "custom_id": "mixed-host-zdr-1",
                            "body": {
                                "model": "vlm-std",
                                "messages": [{"role": "user", "content": [
                                    {"type": "image_url", "image_url": {"url": uri}}
                                ]}]
                            }
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mixed_batch: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let mixed_bid = mixed_batch["id"].as_str().unwrap().to_owned();
    for _ in 0..100 {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/v1/batches/{mixed_bid}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let b: Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        if b["status"] == "completed" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mixed_item = store
        .lock()
        .unwrap()
        .list_batch_items(&mixed_bid)
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(
        mixed_item.error_code.as_deref(),
        Some("input_unsupported"),
        "mixed-host retention flip on another candidate host must refuse leased standard binding"
    );
    assert_eq!(mixed_item.http_status, Some(400));

    // 5c. Retention lookup failure on a sibling candidate host must NEVER block
    //     legacy deployments (A2) or synchronous chat (`X-Keystone-Priority:
    //     batch` included) on a healthy standard binding, while durable image
    //     batches still fail closed!
    auth.set_deployment_zero_retention_only("dep-std", false);
    auth.set_deployment_zero_retention_error("dep-std", true);
    auth.set_deployment_zero_retention_error("dep-legacy-zdr", true);
    let sync_ok = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .header("content-type", "application/json")
                .header("x-keystone-priority", "batch")
                .body(Body::from(
                    json!({
                        "model": "vlm-std",
                        "messages": [{"role": "user", "content": [
                            {"type": "image_url", "image_url": {"url": uri}}
                        ]}]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        sync_ok.status(),
        StatusCode::OK,
        "synchronous image chat must not fail when another candidate host lacks live retention"
    );
    let legacy_sync_ok = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "model": "legacy-zdr",
                        "messages": [{"role": "user", "content": "hi"}]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        legacy_sync_ok.status(),
        StatusCode::OK,
        "legacy deployment must not fail on retention lookup errors"
    );
    let durable_err = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/batches")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "endpoint": "/v1/chat/completions",
                        "completion_window": "24h",
                        "requests": [{
                            "custom_id": "err-zdr-1",
                            "body": {
                                "model": "vlm-std",
                                "messages": [{"role": "user", "content": [
                                    {"type": "image_url", "image_url": {"url": uri}}
                                ]}]
                            }
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_ne!(
        durable_err.status(),
        StatusCode::OK,
        "durable image batch must fail closed when candidate retention policy cannot be established"
    );
    auth.set_deployment_zero_retention_error("dep-std", false);
    auth.set_deployment_zero_retention_error("dep-legacy-zdr", false);

    // 6. After deployment flips to zero-retention / `images: false`, new
    //    submissions are refused.
    auth.set_zero_retention("dep-std", true);
    auth.set_deployment_mm("dep-std", Some(disabled_mm()));
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/batches")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "endpoint": "/v1/chat/completions",
                        "completion_window": "24h",
                        "requests": [{
                            "custom_id": "off-1",
                            "body": {
                                "model": "vlm-std",
                                "messages": [{"role": "user", "content": [
                                    {"type": "image_url", "image_url": {"url": uri}}
                                ]}]
                            }
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    batch_service.shutdown(Duration::from_secs(5)).await;
    let _ = AtomicBool::new(false);
}
