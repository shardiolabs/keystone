//! ADR 0057: standalone OpenAI-compatible Files (`/v1/files`) and Batch
//! (`/v1/batches`) API with inline request arrays, cursor-paginated results
//! (`/v1/batches/{id}/results`), opt-in SSRF-hardened completion callbacks,
//! private `0600` disk staging, key isolation, and low-priority batch execution.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures::stream::{self, StreamExt};
use keystone_adapters::request::InferenceRequest;
use keystone_config::effective::DeploymentApi;
use keystone_config::videos::{validate_callback_url, CallbackRefusal, VideoCallbacksPolicy};
use keystone_store::batch_files::{BatchFileError, BatchFileStore};
use keystone_store::batch_jobs::{
    BatchFilePurpose, BatchFileRow, BatchFileStatus, BatchItemRow, BatchItemStatus, BatchRow,
    BatchStatus, BatchStoreError, NewBatch, NewBatchFile, NewBatchItem,
};
use keystone_store::Store;
use serde::Deserialize;
use serde_json::value::RawValue;
use tokio::io::AsyncReadExt;
use tokio::sync::{watch, Semaphore};

use crate::admission::RequestPriority;
use crate::endpoint::Endpoint;
use crate::request_id::RequestIds;
use crate::timing::RequestTiming;
use crate::{authorize_identity, chat, embeddings, engine_metrics, video_callbacks, RouterDeps};

/// Supported batch target endpoints on Keystone.
pub const SUPPORTED_BATCH_ENDPOINTS: &[&str] =
    &["/v1/chat/completions", "/v1/embeddings", "/v1/systemone"];

/// Default per-file upload ceiling (200 MiB, matching OpenAI Batch API).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 200 * 1024 * 1024;
/// Default aggregate staged batch file storage quota (2 GiB).
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Default max requests allowed in a single batch (50,000, matching OpenAI).
pub const DEFAULT_MAX_REQUESTS_PER_BATCH: usize = 50_000;
/// Default batch completion window (24 hours).
pub const DEFAULT_COMPLETION_WINDOW_SECS: u64 = 24 * 60 * 60;
/// Default retention for batch input/output/error files (29 days).
pub const DEFAULT_FILE_TTL_SECS: u64 = 29 * 24 * 60 * 60;
/// Default concurrent item executions across a batch runner.
pub const DEFAULT_MAX_CONCURRENT_ITEMS: usize = 4;

/// Default per-output-file ceiling (800 MiB — allows expansions beyond 200 MiB input JSONL).
pub const DEFAULT_MAX_OUTPUT_FILE_BYTES: u64 = 4 * DEFAULT_MAX_FILE_BYTES;
/// Default max transient 429/503 retries per batch item before marking it errored.
pub const DEFAULT_MAX_ITEM_RETRIES: u32 = 12;
/// Maximum aggregate JSON payload bytes returned in one `/v1/batches/{id}/results` page.
const DEFAULT_RESULTS_PAGE_MAX_BYTES: usize = 16 * 1024 * 1024;
/// Streaming read chunk size for `GET /v1/files/{id}/content`.
const FILE_STREAM_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StopReason {
    None,
    UserCancel,
    Shutdown,
}

/// Runtime configuration for [`BatchService`].
#[derive(Debug, Clone)]
pub struct BatchServiceConfig {
    pub max_file_bytes: u64,
    pub max_output_file_bytes: u64,
    pub max_total_bytes: u64,
    pub max_requests_per_batch: usize,
    pub file_ttl: Duration,
    pub completion_window: Duration,
    pub max_concurrent_items: usize,
    pub max_item_retries: u32,
    pub retry_backoff_base: Duration,
    pub retry_backoff_max: Duration,
    pub sweep_interval: Duration,
    pub callbacks: VideoCallbacksPolicy,
    pub callback_signing_secret: Option<String>,
    pub callback_backoff_base: Duration,
}

impl Default for BatchServiceConfig {
    fn default() -> Self {
        Self {
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_output_file_bytes: DEFAULT_MAX_OUTPUT_FILE_BYTES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            max_requests_per_batch: DEFAULT_MAX_REQUESTS_PER_BATCH,
            file_ttl: Duration::from_secs(DEFAULT_FILE_TTL_SECS),
            completion_window: Duration::from_secs(DEFAULT_COMPLETION_WINDOW_SECS),
            max_concurrent_items: DEFAULT_MAX_CONCURRENT_ITEMS,
            max_item_retries: DEFAULT_MAX_ITEM_RETRIES,
            retry_backoff_base: Duration::from_millis(250),
            retry_backoff_max: Duration::from_secs(10),
            sweep_interval: Duration::from_secs(60),
            callbacks: VideoCallbacksPolicy::default(),
            callback_signing_secret: None,
            callback_backoff_base: Duration::from_millis(500),
        }
    }
}

/// Router-side owner of standalone batch files, durable batch state, low-priority
/// background item execution, TTL sweeping, and decoupled webhook delivery.
pub struct BatchService {
    store: Arc<Mutex<Store>>,
    files: Arc<BatchFileStore>,
    config: BatchServiceConfig,
    cancellations: Mutex<HashMap<String, watch::Sender<StopReason>>>,
    runner_tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    callback_tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    item_semaphore: Arc<Semaphore>,
    callback_semaphore: Arc<Semaphore>,
    scheduled_callbacks: Mutex<HashSet<String>>,
    recovery_callbacks: Mutex<Vec<String>>,
    staged_bytes: Arc<AtomicU64>,
}

impl BatchService {
    /// Construct the batch service, sweeping orphan temporary files and
    /// reconciling any active batches left interrupted across a prior restart,
    /// plus queuing any pending callbacks on terminal batches.
    pub fn new(
        store: Arc<Mutex<Store>>,
        files: BatchFileStore,
        config: BatchServiceConfig,
    ) -> Result<Self, BatchFileError> {
        if config.callbacks.enabled && config.callback_signing_secret.is_none() {
            if let Some(path) = config.callbacks.signing_secret_file.as_deref() {
                keystone_config::videos::load_signing_secret_file(path).map_err(|msg| {
                    BatchFileError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, msg))
                })?;
            }
        }
        files.sweep_orphan_temps();
        let now_ms = now_unix_ms();
        let mut recovery_callbacks = Vec::new();
        let mut seen_cb = HashSet::new();
        if let Ok(guard) = store.lock() {
            if let Ok(active) = guard.list_active_batches() {
                for batch in active {
                    let terminal = match batch.status {
                        BatchStatus::Cancelling => BatchStatus::Cancelled,
                        _ => BatchStatus::Failed,
                    };
                    let errors = (terminal == BatchStatus::Failed).then(|| {
                        serde_json::json!({
                            "object": "list",
                            "data": [{
                                "code": "controller_restarted",
                                "message": "batch was interrupted by a controller restart",
                                "param": serde_json::Value::Null,
                                "line": serde_json::Value::Null,
                            }]
                        })
                        .to_string()
                    });
                    let _ = guard.fail_interrupted_batch(
                        &batch.id,
                        terminal,
                        errors.as_deref(),
                        now_ms,
                    );
                    if batch.callback_url.is_some() && seen_cb.insert(batch.id.clone()) {
                        recovery_callbacks.push(batch.id);
                    }
                }
            }
            if let Ok(pending_cbs) = guard.list_pending_terminal_callbacks() {
                for id in pending_cbs {
                    if seen_cb.insert(id.clone()) {
                        recovery_callbacks.push(id);
                    }
                }
            }
        }
        let global_item_permits = config.max_concurrent_items.max(1).saturating_mul(2);
        let item_semaphore = Arc::new(Semaphore::new(global_item_permits));
        let callback_semaphore = Arc::new(Semaphore::new(config.callbacks.max_concurrent.max(1)));
        Ok(Self {
            store,
            files: Arc::new(files),
            config,
            cancellations: Mutex::new(HashMap::new()),
            runner_tasks: Mutex::new(Vec::new()),
            callback_tasks: Mutex::new(Vec::new()),
            item_semaphore,
            callback_semaphore,
            scheduled_callbacks: Mutex::new(HashSet::new()),
            recovery_callbacks: Mutex::new(recovery_callbacks),
            staged_bytes: Arc::new(AtomicU64::new(0)),
        })
    }

    pub fn spawn_recovery_callbacks(self: &Arc<Self>) {
        let ids: Vec<String> = self
            .recovery_callbacks
            .lock()
            .map(|mut pending| std::mem::take(&mut *pending))
            .unwrap_or_default();
        for batch_id in ids {
            spawn_callback_if_configured(self, &batch_id);
        }
    }

    pub fn spawn_sweeper_until(
        self: &Arc<Self>,
        mut cancel: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        self.spawn_recovery_callbacks();
        let service = Arc::clone(self);
        let interval = self.config.sweep_interval.max(Duration::from_millis(50));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        service.sweep_expired_now();
                    }
                    _ = cancel.changed() => {
                        if *cancel.borrow() {
                            break;
                        }
                    }
                }
            }
            service.shutdown(Duration::from_secs(5)).await;
        })
    }

    fn track_runner(&self, handle: tokio::task::JoinHandle<()>) {
        if let Ok(mut tasks) = self.runner_tasks.lock() {
            tasks.retain(|h| !h.is_finished());
            tasks.push(handle);
        }
    }

    fn track_callback(&self, handle: tokio::task::JoinHandle<()>) {
        if let Ok(mut tasks) = self.callback_tasks.lock() {
            tasks.retain(|h| !h.is_finished());
            tasks.push(handle);
        }
    }

    async fn drain_handles(
        handles: Vec<tokio::task::JoinHandle<()>>,
        deadline: tokio::time::Instant,
    ) {
        for mut handle in handles {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                handle.abort();
                let _ = handle.await;
                continue;
            }
            if tokio::time::timeout(remaining, &mut handle).await.is_err() {
                handle.abort();
                let _ = handle.await;
            }
        }
    }

    /// ADR 0015 invariant 6: signal active batch runners to commit partial outputs
    /// and exit, then drain runner tasks first and callback tasks second (including
    /// callbacks spawned by finishing runners) so no secondary SQLite handle outlives
    /// graceful shutdown.
    pub async fn shutdown(&self, bound: Duration) {
        if let Ok(cancellations) = self.cancellations.lock() {
            for tx in cancellations.values() {
                let _ = tx.send(StopReason::Shutdown);
            }
        }
        let deadline = tokio::time::Instant::now() + bound;
        let runners: Vec<tokio::task::JoinHandle<()>> = self
            .runner_tasks
            .lock()
            .map(|mut t| std::mem::take(&mut *t))
            .unwrap_or_default();
        if !runners.is_empty() {
            Self::drain_handles(runners, deadline).await;
        }
        let callbacks: Vec<tokio::task::JoinHandle<()>> = self
            .callback_tasks
            .lock()
            .map(|mut t| std::mem::take(&mut *t))
            .unwrap_or_default();
        if !callbacks.is_empty() {
            Self::drain_handles(callbacks, deadline).await;
        }
    }

    pub fn sweep_expired_now(&self) -> usize {
        let now_ms = now_unix_ms();
        let paths = match self.store.lock() {
            Ok(guard) => guard.sweep_expired_batch_files(now_ms).unwrap_or_default(),
            Err(_) => Vec::new(),
        };
        for rel in &paths {
            self.files.remove_rel(rel);
        }
        paths.len()
    }

    fn register_cancellation(&self, batch_id: &str) -> watch::Receiver<StopReason> {
        let (tx, rx) = watch::channel(StopReason::None);
        self.cancellations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(batch_id.to_owned(), tx);
        rx
    }

    fn signal_cancellation(&self, batch_id: &str) {
        if let Some(tx) = self
            .cancellations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(batch_id)
        {
            let _ = tx.send(StopReason::UserCancel);
        }
    }

    fn remove_cancellation(&self, batch_id: &str) {
        self.cancellations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(batch_id);
    }

    fn reserve_staged_bytes(&self, additional: u64) -> bool {
        let used_store = self
            .store
            .lock()
            .ok()
            .and_then(|g| g.used_batch_file_bytes().ok())
            .unwrap_or(0);
        let limit = self.config.max_total_bytes;
        let mut cur = self.staged_bytes.load(Ordering::Acquire);
        loop {
            let Some(next_staged) = cur.checked_add(additional) else {
                return false;
            };
            let Some(total) = used_store.checked_add(next_staged) else {
                return false;
            };
            if total > limit {
                return false;
            }
            match self.staged_bytes.compare_exchange_weak(
                cur,
                next_staged,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    fn release_staged_bytes(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let mut cur = self.staged_bytes.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_sub(bytes);
            match self.staged_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }

    pub fn store(&self) -> &Arc<Mutex<Store>> {
        &self.store
    }

    pub fn files(&self) -> &Arc<BatchFileStore> {
        &self.files
    }
}

type ApiErr = (StatusCode, Json<serde_json::Value>);

fn err_resp(status: StatusCode, code: &str, message: &str) -> ApiErr {
    (
        status,
        Json(serde_json::json!({
            "error": {
                "code": code,
                "message": message,
                "type": if status.is_client_error() { "invalid_request_error" } else { "server_error" },
            },
            "code": code,
            "message": message,
        })),
    )
}

fn authorize_caller(headers: &HeaderMap, deps: &RouterDeps) -> Result<Option<String>, ApiErr> {
    authorize_identity(headers, deps).ok_or_else(|| {
        err_resp(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "missing or invalid api key",
        )
    })
}

fn is_owner(owner_key_id: &Option<String>, caller_key_id: &Option<String>) -> bool {
    match caller_key_id {
        // Keyless / management caller sees keyless resources; named keys see only their own.
        None => owner_key_id.is_none(),
        Some(caller) => owner_key_id.as_deref() == Some(caller.as_str()),
    }
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn file_json(row: &BatchFileRow) -> serde_json::Value {
    serde_json::json!({
        "id": row.id,
        "object": "file",
        "bytes": row.bytes,
        "created_at": row.created_at_ms / 1000,
        "expires_at": row.expires_at_ms / 1000,
        "filename": row.filename,
        "purpose": row.purpose.as_str(),
        "status": match row.status {
            BatchFileStatus::Uploaded => "processed",
            BatchFileStatus::Deleted => "deleted",
            BatchFileStatus::Expired => "expired",
        },
        "status_details": serde_json::Value::Null,
    })
}

fn batch_json(row: &BatchRow) -> serde_json::Value {
    let metadata: serde_json::Value = row
        .metadata_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or(serde_json::Value::Null);
    let errors: serde_json::Value = row
        .errors_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or(serde_json::Value::Null);
    let mut obj = serde_json::json!({
        "id": row.id,
        "object": "batch",
        "endpoint": row.endpoint,
        "errors": errors,
        "input_file_id": row.input_file_id,
        "completion_window": row.completion_window,
        "status": row.status.as_str(),
        "output_file_id": row.output_file_id,
        "error_file_id": row.error_file_id,
        "created_at": row.created_at_ms / 1000,
        "in_progress_at": row.in_progress_at_ms.map(|ms| ms / 1000),
        "expires_at": row.expires_at_ms / 1000,
        "finalizing_at": row.finalizing_at_ms.map(|ms| ms / 1000),
        "completed_at": row.completed_at_ms.map(|ms| ms / 1000),
        "failed_at": row.failed_at_ms.map(|ms| ms / 1000),
        "expired_at": row.expired_at_ms.map(|ms| ms / 1000),
        "cancelling_at": row.cancelling_at_ms.map(|ms| ms / 1000),
        "cancelled_at": row.cancelled_at_ms.map(|ms| ms / 1000),
        "request_counts": {
            "total": row.total_count,
            "completed": row.completed_count,
            "failed": row.failed_count,
        },
        "metadata": metadata,
    });
    if let Some(model) = &row.model {
        obj["model"] = serde_json::json!(model);
    }
    if let Some(cb_status) = row.callback_status {
        obj["callback"] = serde_json::json!({
            "status": cb_status.as_str(),
            "attempts": row.callback_attempts,
            "last_status_code": row.callback_last_status_code,
        });
    }
    obj
}

// ---------------------------------------------------------------------------
// Files API (`/v1/files`)
// ---------------------------------------------------------------------------

/// `POST /v1/files` — multipart/form-data upload (`purpose=batch`, `file=...`).
pub(crate) async fn upload_file(
    deps: &RouterDeps,
    service: &Arc<BatchService>,
    headers: &HeaderMap,
    body: Body,
) -> Result<Response, ApiErr> {
    let owner_key_id = authorize_caller(headers, deps)?;
    let max_body = service
        .config
        .max_file_bytes
        .saturating_add(1024 * 1024)
        .min(usize::MAX as u64) as usize;
    let too_large = || {
        err_resp(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request_too_large",
            &format!(
                "file exceeds maximum batch file size of {} bytes",
                service.config.max_file_bytes
            ),
        )
    };
    if headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .is_some_and(|len| len > max_body as u64)
    {
        return Err(too_large());
    }
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            err_resp(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "invalid_request",
                "Content-Type must be multipart/form-data",
            )
        })?;
    if !content_type
        .trim()
        .to_ascii_lowercase()
        .starts_with("multipart/form-data")
    {
        return Err(err_resp(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "invalid_request",
            "Content-Type must be multipart/form-data",
        ));
    }
    let boundary = extract_boundary(content_type).ok_or_else(|| {
        err_resp(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "multipart/form-data Content-Type is missing boundary parameter",
        )
    })?;
    let raw = axum::body::to_bytes(body, max_body)
        .await
        .map_err(|_| too_large())?;
    let boundary_owned = boundary;
    let parts = tokio::task::spawn_blocking(move || parse_multipart(&boundary_owned, &raw))
        .await
        .map_err(|e| {
            err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                &format!("multipart parse task failed: {e}"),
            )
        })?
        .map_err(|msg| err_resp(StatusCode::BAD_REQUEST, "invalid_request", &msg))?;

    let mut purpose: Option<String> = None;
    let mut file_bytes: Option<Vec<u8>> = None;
    let mut filename: Option<String> = None;
    for part in parts {
        match part.name.as_str() {
            "purpose" => {
                let text = String::from_utf8(part.body).map_err(|_| {
                    err_resp(
                        StatusCode::BAD_REQUEST,
                        "invalid_request",
                        "purpose must be UTF-8",
                    )
                })?;
                purpose = Some(text.trim().to_owned());
            }
            "file" => {
                filename = part.filename;
                file_bytes = Some(part.body);
            }
            _ => {}
        }
    }
    if purpose.as_deref() != Some("batch") {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "purpose must be `batch`",
        ));
    }
    let data = file_bytes.ok_or_else(|| {
        err_resp(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "multipart field `file` is required",
        )
    })?;
    if data.is_empty() {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "uploaded batch file must not be empty",
        ));
    }
    if data.len() as u64 > service.config.max_file_bytes {
        return Err(too_large());
    }
    let safe_filename = sanitize_filename(filename.as_deref().unwrap_or("batch.jsonl"));
    let file_id = format!("file_{}", ulid::Ulid::new());
    let files_for_write = Arc::clone(&service.files);
    let fid_write = file_id.clone();
    let max_bytes = service.config.max_file_bytes;
    let staged = tokio::task::spawn_blocking(move || {
        files_for_write.write_all(&fid_write, &data, max_bytes)
    })
    .await
    .map_err(|e| {
        err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            &format!("batch file write task failed: {e}"),
        )
    })?
    .map_err(|e| match e {
        BatchFileError::TooLarge { .. } => too_large(),
        other => err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            &format!("failed to stage batch file: {other}"),
        ),
    })?;
    let now_ms = now_unix_ms();
    let expires_at_ms = now_ms.saturating_add(service.config.file_ttl.as_millis() as i64);
    let new_file = NewBatchFile {
        id: file_id,
        owner_key_id,
        purpose: BatchFilePurpose::Batch,
        filename: safe_filename,
        is_internal: false,
        bytes: staged.bytes,
        sha256: staged.sha256,
        rel_path: staged.rel_path.clone(),
        created_at_ms: now_ms,
        expires_at_ms,
    };
    let res = {
        let store = service.store.lock().map_err(|_| {
            service.files.remove_rel(&staged.rel_path);
            err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "store poisoned",
            )
        })?;
        store.insert_batch_file(&new_file, service.config.max_total_bytes, now_ms)
    };
    let (row, expired) = match res {
        Ok(ok) => ok,
        Err(BatchStoreError::StorageFull(expired)) => {
            for rel in expired {
                service.files.remove_rel(&rel);
            }
            service.files.remove_rel(&staged.rel_path);
            return Err(err_resp(
                StatusCode::INSUFFICIENT_STORAGE,
                "batch_storage_full",
                "batch file storage quota is full; delete old files or wait for expiration",
            ));
        }
        Err(other) => {
            service.files.remove_rel(&staged.rel_path);
            return Err(err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                &format!("failed to record batch file: {other}"),
            ));
        }
    };
    for rel in expired {
        service.files.remove_rel(&rel);
    }
    Ok((
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(file_json(&row)),
    )
        .into_response())
}

/// `GET /v1/files`
pub(crate) async fn list_files(
    deps: &RouterDeps,
    service: &Arc<BatchService>,
    headers: &HeaderMap,
    query: &HashMap<String, String>,
) -> Result<Response, ApiErr> {
    let caller = authorize_caller(headers, deps)?;
    let purpose = match query.get("purpose").map(String::as_str) {
        None | Some("") => None,
        Some("batch") => Some(BatchFilePurpose::Batch),
        Some("batch_output") => Some(BatchFilePurpose::BatchOutput),
        Some("batch_error") => Some(BatchFilePurpose::BatchError),
        Some(other) => {
            return Err(err_resp(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                &format!("unknown file purpose `{other}`"),
            ))
        }
    };
    let limit = query
        .get("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(100)
        .clamp(1, 1000);
    let rows = {
        let store = service.store.lock().map_err(|_| {
            err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "store poisoned",
            )
        })?;
        store
            .list_batch_files(caller.as_deref(), purpose, limit)
            .map_err(|e| {
                err_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    &e.to_string(),
                )
            })?
    };
    let data: Vec<serde_json::Value> = rows.iter().map(file_json).collect();
    Ok((
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({ "object": "list", "data": data })),
    )
        .into_response())
}

fn load_owned_file(
    service: &BatchService,
    id: &str,
    caller: &Option<String>,
) -> Result<BatchFileRow, ApiErr> {
    let row = {
        let store = service.store.lock().map_err(|_| {
            err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "store poisoned",
            )
        })?;
        store.get_batch_file(id).map_err(|e| {
            err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                &e.to_string(),
            )
        })?
    };
    let Some(row) = row else {
        return Err(err_resp(
            StatusCode::NOT_FOUND,
            "file_not_found",
            &format!("no file found with id {id}"),
        ));
    };
    if !is_owner(&row.owner_key_id, caller) {
        return Err(err_resp(
            StatusCode::NOT_FOUND,
            "file_not_found",
            &format!("no file found with id {id}"),
        ));
    }
    Ok(row)
}

/// `GET /v1/files/{id}`
pub(crate) async fn get_file(
    deps: &RouterDeps,
    service: &Arc<BatchService>,
    headers: &HeaderMap,
    id: &str,
) -> Result<Response, ApiErr> {
    let caller = authorize_caller(headers, deps)?;
    let row = load_owned_file(service, id, &caller)?;
    if row.status == BatchFileStatus::Deleted {
        return Err(err_resp(
            StatusCode::NOT_FOUND,
            "file_not_found",
            &format!("no file found with id {id}"),
        ));
    }
    Ok((
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(file_json(&row)),
    )
        .into_response())
}

/// `GET /v1/files/{id}/content`
pub(crate) async fn get_file_content(
    deps: &RouterDeps,
    service: &Arc<BatchService>,
    headers: &HeaderMap,
    id: &str,
) -> Result<Response, ApiErr> {
    let caller = authorize_caller(headers, deps)?;
    let row = load_owned_file(service, id, &caller)?;
    if row.status != BatchFileStatus::Uploaded {
        return Err(err_resp(
            StatusCode::GONE,
            "file_expired",
            &format!("file {id} is no longer available"),
        ));
    }
    let Some(rel_path) = row.rel_path.as_deref() else {
        return Err(err_resp(
            StatusCode::GONE,
            "file_expired",
            &format!("file {id} content is no longer available"),
        ));
    };
    let full_path = service.files.resolve_path(rel_path).map_err(|_| {
        err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "stored file path invalid",
        )
    })?;
    let mut file = tokio::fs::File::open(&full_path).await.map_err(|_| {
        err_resp(
            StatusCode::GONE,
            "file_expired",
            &format!("file {id} content is no longer on disk"),
        )
    })?;
    let content_len = file.metadata().await.map(|m| m.len()).unwrap_or(row.bytes);
    let body_stream = async_stream::stream! {
        let mut buf = vec![0u8; FILE_STREAM_CHUNK_BYTES];
        loop {
            match file.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => yield Ok::<axum::body::Bytes, std::io::Error>(axum::body::Bytes::copy_from_slice(&buf[..n])),
                Err(e) => {
                    yield Err(e);
                    break;
                }
            }
        }
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/jsonl")
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_LENGTH, content_len)
        .body(Body::from_stream(body_stream))
        .map_err(|_| {
            err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "response build failed",
            )
        })
}

/// `DELETE /v1/files/{id}`
pub(crate) async fn delete_file(
    deps: &RouterDeps,
    service: &Arc<BatchService>,
    headers: &HeaderMap,
    id: &str,
) -> Result<Response, ApiErr> {
    let caller = authorize_caller(headers, deps)?;
    let existing = load_owned_file(service, id, &caller)?;
    if existing.status == BatchFileStatus::Deleted {
        return Err(err_resp(
            StatusCode::NOT_FOUND,
            "file_not_found",
            &format!("no file found with id {id}"),
        ));
    }
    let now_ms = now_unix_ms();
    let rel = {
        let store = service.store.lock().map_err(|_| {
            err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "store poisoned",
            )
        })?;
        store
            .delete_batch_file(id, now_ms)
            .map_err(|e| match e {
                BatchStoreError::InProgress => err_resp(
                    StatusCode::CONFLICT,
                    "file_in_use",
                    "cannot delete a file referenced by an active batch",
                ),
                other => err_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    &other.to_string(),
                ),
            })?
            .and_then(|(_, rel)| rel)
    };
    if let Some(rel) = rel {
        service.files.remove_rel(&rel);
    }
    Ok((
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({
            "id": id,
            "object": "file",
            "deleted": true,
        })),
    )
        .into_response())
}

// ---------------------------------------------------------------------------
// Batches API (`/v1/batches`)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateBatchPayload<'a> {
    #[serde(default)]
    endpoint: Option<serde_json::Value>,
    #[serde(default)]
    completion_window: Option<serde_json::Value>,
    #[serde(default)]
    model: Option<serde_json::Value>,
    #[serde(default)]
    metadata: Option<serde_json::Value>,
    #[serde(default)]
    callback_url: Option<serde_json::Value>,
    #[serde(default)]
    input_file_id: Option<serde_json::Value>,
    #[serde(borrow, default)]
    requests: Option<&'a RawValue>,
}

#[derive(Deserialize)]
struct InlineBatchEntry<'a> {
    #[serde(default)]
    custom_id: Option<serde_json::Value>,
    #[serde(borrow, default)]
    body: Option<&'a RawValue>,
}

#[derive(Deserialize)]
struct JsonlBatchLine<'a> {
    #[serde(default)]
    custom_id: Option<serde_json::Value>,
    #[serde(default)]
    method: Option<serde_json::Value>,
    #[serde(default)]
    url: Option<serde_json::Value>,
    #[serde(borrow, default)]
    body: Option<&'a RawValue>,
}

/// `POST /v1/batches` — supports OpenAI file-based (`input_file_id`) and
/// inline request array (`requests`) submissions while preserving raw item JSON.
pub(crate) async fn create_batch(
    deps: &RouterDeps,
    service: &Arc<BatchService>,
    headers: &HeaderMap,
    body: Body,
) -> Result<Response, ApiErr> {
    let owner_key_id = authorize_caller(headers, deps)?;
    let max_body = service.config.max_file_bytes.min(usize::MAX as u64) as usize;
    let raw = axum::body::to_bytes(body, max_body).await.map_err(|_| {
        err_resp(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request_too_large",
            "batch creation payload exceeds limit",
        )
    })?;
    let payload: CreateBatchPayload<'_> = serde_json::from_slice(&raw).map_err(|e| {
        err_resp(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            &format!("invalid json body: {e}"),
        )
    })?;

    let endpoint = payload
        .endpoint
        .as_ref()
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            err_resp(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "`endpoint` is required",
            )
        })?
        .to_owned();
    if !SUPPORTED_BATCH_ENDPOINTS.contains(&endpoint.as_str()) {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            &format!(
                "unsupported batch endpoint `{endpoint}`; supported: {}",
                SUPPORTED_BATCH_ENDPOINTS.join(", ")
            ),
        ));
    }

    let completion_window = match payload.completion_window.as_ref() {
        None | Some(serde_json::Value::Null) => "24h",
        Some(serde_json::Value::String(w)) if w == "24h" => "24h",
        Some(_) => {
            return Err(err_resp(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "`completion_window` must be `24h`",
            ));
        }
    };

    let top_model = match payload.model.as_ref() {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(m)) if !m.trim().is_empty() => Some(m.trim().to_owned()),
        Some(_) => {
            return Err(err_resp(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "`model` must be a non-empty string",
            ));
        }
    };

    let metadata_json = match payload.metadata.as_ref() {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::Object(map)) => {
            if map.len() > 16 {
                return Err(err_resp(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "`metadata` may contain at most 16 key-value pairs",
                ));
            }
            for (k, v) in map {
                if k.len() > 64 || !v.as_str().is_some_and(|s| s.len() <= 512) {
                    return Err(err_resp(
                        StatusCode::BAD_REQUEST,
                        "invalid_request",
                        "`metadata` keys (<=64 chars) and values (<=512 chars) must be strings",
                    ));
                }
            }
            Some(serde_json::to_string(map).unwrap_or_default())
        }
        Some(_) => {
            return Err(err_resp(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "`metadata` must be a JSON object of string values",
            ));
        }
    };

    let callback_url = match payload.callback_url.as_ref() {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(raw_url)) => {
            let trimmed = raw_url.trim();
            if trimmed.is_empty() {
                return Err(err_resp(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "`callback_url` must not be empty",
                ));
            }
            validate_callback_url(trimmed, &service.config.callbacks).map_err(|refusal| {
                match refusal {
                    CallbackRefusal::Disabled | CallbackRefusal::Disallowed(_) => {
                        err_resp(StatusCode::BAD_REQUEST, refusal.code(), &refusal.message())
                    }
                }
            })?;
            Some(trimmed.to_owned())
        }
        Some(_) => {
            return Err(err_resp(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "`callback_url` must be a string",
            ));
        }
    };

    let has_file = payload.input_file_id.as_ref().is_some_and(|v| !v.is_null());
    let has_inline = payload.requests.is_some_and(|r| r.get().trim() != "null");
    if has_file == has_inline {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "provide exactly one of `input_file_id` or `requests`",
        ));
    }

    // Read the shared router inference body limit once for the whole batch.
    let item_body_limit = crate::inference_body_limit(deps)?;
    let now_ms = now_unix_ms();
    let (input_file_id, input_rel_path, items, created_inline_file) = if has_file {
        let file_id = payload
            .input_file_id
            .as_ref()
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                err_resp(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "`input_file_id` must be a string",
                )
            })?;
        let file = load_owned_file(service, file_id, &owner_key_id)?;
        if file.status != BatchFileStatus::Uploaded || file.purpose != BatchFilePurpose::Batch {
            return Err(err_resp(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "input file must be an active uploaded file with purpose `batch`",
            ));
        }
        let rel = file.rel_path.clone().ok_or_else(|| {
            err_resp(
                StatusCode::GONE,
                "file_expired",
                "input file content is no longer available",
            )
        })?;
        let full_path = service.files.resolve_path(&rel).map_err(|_| {
            err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "invalid stored file path",
            )
        })?;
        let bytes = tokio::fs::read(&full_path).await.map_err(|_| {
            err_resp(
                StatusCode::GONE,
                "file_expired",
                "input file content is missing from disk",
            )
        })?;
        let deps_parse = deps.clone();
        let endpoint_parse = endpoint.clone();
        let top_model_parse = top_model.clone();
        let max_reqs = service.config.max_requests_per_batch;
        let items = tokio::task::spawn_blocking(move || {
            parse_jsonl_items(
                &deps_parse,
                &bytes,
                &endpoint_parse,
                top_model_parse.as_deref(),
                max_reqs,
                item_body_limit,
            )
        })
        .await
        .map_err(|e| {
            err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                &format!("batch validation task failed: {e}"),
            )
        })??;
        (file.id, rel, items, false)
    } else {
        let raw_requests = payload
            .requests
            .ok_or_else(|| {
                err_resp(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "`requests` must be a JSON array",
                )
            })?
            .get()
            .to_owned();
        let (fid, rel, items) = materialize_inline_requests(
            deps,
            service,
            &owner_key_id,
            &endpoint,
            top_model.as_deref(),
            raw_requests,
            now_ms,
            item_body_limit,
        )
        .await?;
        (fid, rel, items, true)
    };

    let batch_id = format!("batch_{}", ulid::Ulid::new());
    let expires_at_ms = now_ms.saturating_add(service.config.completion_window.as_millis() as i64);
    let new_batch = NewBatch {
        id: batch_id.clone(),
        owner_key_id,
        endpoint,
        model: top_model,
        input_file_id: input_file_id.clone(),
        completion_window: completion_window.to_owned(),
        metadata_json,
        callback_url,
        created_at_ms: now_ms,
        expires_at_ms,
    };
    let created = {
        let store = service.store.lock().map_err(|_| {
            err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "store poisoned",
            )
        })?;
        store.create_batch_with_items(&new_batch, &items)
    };
    let row = match created {
        Ok(r) => r,
        Err(e) => {
            // Reclaim any freshly staged inline file if batch insertion failed.
            if created_inline_file {
                if let Ok(store) = service.store.lock() {
                    if let Ok(Some((_, Some(rel)))) =
                        store.delete_batch_file(&input_file_id, now_unix_ms())
                    {
                        service.files.remove_rel(&rel);
                    }
                }
            }
            return Err(match e {
                BatchStoreError::FileUnavailable => err_resp(
                    StatusCode::GONE,
                    "file_expired",
                    "input file is no longer uploaded or available",
                ),
                other => err_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    &other.to_string(),
                ),
            });
        }
    };

    let cancel_rx = service.register_cancellation(&batch_id);
    let worker_deps = deps.clone();
    let worker_service = Arc::clone(service);
    let worker_batch_id = batch_id.clone();
    let owner_for_outputs = row.owner_key_id.clone();
    let handle = tokio::spawn(async move {
        run_batch(
            worker_deps,
            worker_service,
            worker_batch_id,
            owner_for_outputs,
            input_rel_path,
            expires_at_ms,
            cancel_rx,
        )
        .await;
    });
    service.track_runner(handle);

    Ok((
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(batch_json(&row)),
    )
        .into_response())
}

/// `GET /v1/batches`
pub(crate) async fn list_batches(
    deps: &RouterDeps,
    service: &Arc<BatchService>,
    headers: &HeaderMap,
    query: &HashMap<String, String>,
) -> Result<Response, ApiErr> {
    let caller = authorize_caller(headers, deps)?;
    let after = query
        .get("after")
        .map(String::as_str)
        .filter(|s| !s.is_empty());
    let limit = query
        .get("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(20)
        .clamp(1, 100);
    let (rows, has_more) = {
        let store = service.store.lock().map_err(|_| {
            err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "store poisoned",
            )
        })?;
        if let Some(after_id) = after {
            let exists = store
                .get_batch(after_id)
                .map_err(|e| {
                    err_resp(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "internal",
                        &e.to_string(),
                    )
                })?
                .is_some_and(|r| r.owner_key_id.as_deref() == caller.as_deref());
            if !exists {
                return Err(err_resp(
                    StatusCode::BAD_REQUEST,
                    "invalid_cursor",
                    &format!("unknown pagination cursor '{after_id}'"),
                ));
            }
        }
        store
            .list_batches(caller.as_deref(), after, limit)
            .map_err(|e| {
                err_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    &e.to_string(),
                )
            })?
    };
    let first_id = rows.first().map(|r| r.id.clone());
    let last_id = rows.last().map(|r| r.id.clone());
    let data: Vec<serde_json::Value> = rows.iter().map(batch_json).collect();
    Ok((
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({
            "object": "list",
            "data": data,
            "first_id": first_id,
            "last_id": last_id,
            "has_more": has_more,
        })),
    )
        .into_response())
}

fn load_owned_batch(
    service: &BatchService,
    id: &str,
    caller: &Option<String>,
) -> Result<BatchRow, ApiErr> {
    let row = {
        let store = service.store.lock().map_err(|_| {
            err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "store poisoned",
            )
        })?;
        store.get_batch(id).map_err(|e| {
            err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                &e.to_string(),
            )
        })?
    };
    let Some(row) = row else {
        return Err(err_resp(
            StatusCode::NOT_FOUND,
            "batch_not_found",
            &format!("no batch found with id {id}"),
        ));
    };
    if !is_owner(&row.owner_key_id, caller) {
        return Err(err_resp(
            StatusCode::NOT_FOUND,
            "batch_not_found",
            &format!("no batch found with id {id}"),
        ));
    }
    Ok(row)
}

/// `GET /v1/batches/{id}`
pub(crate) async fn get_batch(
    deps: &RouterDeps,
    service: &Arc<BatchService>,
    headers: &HeaderMap,
    id: &str,
) -> Result<Response, ApiErr> {
    let caller = authorize_caller(headers, deps)?;
    let row = load_owned_batch(service, id, &caller)?;
    Ok((
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(batch_json(&row)),
    )
        .into_response())
}

/// `GET /v1/batches/{id}/results` — cursor-paginated normalized result rows.
pub(crate) async fn get_batch_results(
    deps: &RouterDeps,
    service: &Arc<BatchService>,
    headers: &HeaderMap,
    id: &str,
    query: &HashMap<String, String>,
) -> Result<Response, ApiErr> {
    let caller = authorize_caller(headers, deps)?;
    let batch = load_owned_batch(service, id, &caller)?;
    if !batch.status.is_terminal() {
        return Err(err_resp(
            StatusCode::CONFLICT,
            "batch_not_ready",
            "batch results are available only once the batch reaches a terminal status",
        ));
    }
    let after = query
        .get("after")
        .map(String::as_str)
        .filter(|s| !s.is_empty());
    let limit = query
        .get("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(100)
        .clamp(1, 1000);
    let (items, has_more, output_rel, error_rel) = {
        let store = service.store.lock().map_err(|_| {
            err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "store poisoned",
            )
        })?;
        let (items, has_more) = store
            .list_batch_items_page(&batch.id, after, limit)
            .map_err(|e| {
                err_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    &e.to_string(),
                )
            })?;
        let output_rel = batch
            .output_file_id
            .as_deref()
            .and_then(|fid| store.get_batch_file(fid).ok().flatten())
            .and_then(|f| f.rel_path);
        let error_rel = batch
            .error_file_id
            .as_deref()
            .and_then(|fid| store.get_batch_file(fid).ok().flatten())
            .and_then(|f| f.rel_path);
        (items, has_more, output_rel, error_rel)
    };

    let files_for_read = Arc::clone(&service.files);
    let (data, has_more, last_id) = tokio::task::spawn_blocking(move || {
        let mut data = Vec::with_capacity(items.len());
        let mut accumulated_bytes: usize = 0;
        let mut truncated_by_bytes = false;
        let mut last_id: Option<String> = None;
        for (idx, item) in items.iter().enumerate() {
            let rel = match item.output_file_kind.as_deref() {
                Some("output") => output_rel.as_deref(),
                Some("error") => error_rel.as_deref(),
                _ => None,
            };
            let (entry, approx_bytes) = if let (Some(rel), Some(offset), Some(len)) =
                (rel, item.output_offset, item.output_len)
            {
                let item_len = len as usize;
                if idx > 0
                    && accumulated_bytes.saturating_add(item_len) > DEFAULT_RESULTS_PAGE_MAX_BYTES
                {
                    truncated_by_bytes = true;
                    break;
                }
                match files_for_read
                    .read_slice(rel, offset, item_len)
                    .ok()
                    .and_then(|slice| serde_json::from_slice::<serde_json::Value>(&slice).ok())
                {
                    Some(parsed) => (parsed, item_len),
                    None => {
                        let synth = synthesize_result_entry(item);
                        (synth, 256)
                    }
                }
            } else {
                let synth = synthesize_result_entry(item);
                (synth, 256)
            };
            accumulated_bytes = accumulated_bytes.saturating_add(approx_bytes);
            last_id = Some(item.id.clone());
            data.push(entry);
        }
        (data, has_more || truncated_by_bytes, last_id)
    })
    .await
    .map_err(|e| {
        err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            &format!("batch results read task failed: {e}"),
        )
    })?;
    Ok((
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({
            "object": "list",
            "data": data,
            "has_more": has_more,
            "last_id": last_id,
        })),
    )
        .into_response())
}

fn synthesize_result_entry(item: &BatchItemRow) -> serde_json::Value {
    let error = match item.status {
        BatchItemStatus::Canceled => serde_json::json!({
            "code": "batch_cancelled",
            "message": "request was cancelled before completion",
        }),
        BatchItemStatus::Expired => serde_json::json!({
            "code": "batch_expired",
            "message": "request expired before completion",
        }),
        _ => serde_json::json!({
            "code": item.error_code.as_deref().unwrap_or("unknown"),
            "message": item.error_message.as_deref().unwrap_or("result unavailable"),
        }),
    };
    serde_json::json!({
        "id": item.id,
        "custom_id": item.custom_id,
        "response": serde_json::Value::Null,
        "error": error,
    })
}

/// `POST /v1/batches/{id}/cancel`
pub(crate) async fn cancel_batch(
    deps: &RouterDeps,
    service: &Arc<BatchService>,
    headers: &HeaderMap,
    id: &str,
) -> Result<Response, ApiErr> {
    let caller = authorize_caller(headers, deps)?;
    let existing = load_owned_batch(service, id, &caller)?;
    if existing.status.is_terminal() {
        return Err(err_resp(
            StatusCode::CONFLICT,
            "batch_already_finished",
            &format!(
                "batch {id} is already in terminal state `{}`",
                existing.status.as_str()
            ),
        ));
    }
    let now_ms = now_unix_ms();
    let updated = {
        let store = service.store.lock().map_err(|_| {
            err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "store poisoned",
            )
        })?;
        store
            .request_cancel_batch(id, now_ms)
            .map_err(|e| {
                err_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    &e.to_string(),
                )
            })?
            .unwrap_or(existing)
    };
    service.signal_cancellation(id);
    Ok((
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(batch_json(&updated)),
    )
        .into_response())
}

/// `DELETE /v1/batches/{id}`
pub(crate) async fn delete_batch(
    deps: &RouterDeps,
    service: &Arc<BatchService>,
    headers: &HeaderMap,
    id: &str,
) -> Result<Response, ApiErr> {
    let caller = authorize_caller(headers, deps)?;
    let _ = load_owned_batch(service, id, &caller)?;
    let now_ms = now_unix_ms();
    let removed = {
        let store = service.store.lock().map_err(|_| {
            err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "store poisoned",
            )
        })?;
        store.delete_terminal_batch(id, now_ms)
    };
    let removed_paths = match removed {
        Ok(paths) => paths,
        Err(BatchStoreError::InProgress) => {
            return Err(err_resp(
                StatusCode::CONFLICT,
                "batch_in_progress",
                "cannot delete a batch while it is still running; cancel it first",
            ))
        }
        Err(BatchStoreError::NotFound) => {
            return Err(err_resp(
                StatusCode::NOT_FOUND,
                "batch_not_found",
                &format!("no batch found with id {id}"),
            ))
        }
        Err(other) => {
            return Err(err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                &other.to_string(),
            ))
        }
    };
    for rel in removed_paths {
        service.files.remove_rel(&rel);
    }
    Ok((
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({
            "id": id,
            "object": "batch",
            "deleted": true,
        })),
    )
        .into_response())
}

// ---------------------------------------------------------------------------
// Parsing & Validation
// ---------------------------------------------------------------------------

fn validate_custom_id(custom_id: &str) -> Result<(), ApiErr> {
    if custom_id.is_empty()
        || custom_id.len() > 64
        || !custom_id.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "each request `custom_id` must be 1..=64 printable ASCII characters without spaces",
        ));
    }
    Ok(())
}

struct CachedSystemOneModel {
    deployment: keystone_store::deployments::DeploymentRow,
    api: DeploymentApi,
    selected: Endpoint,
    field_types: Vec<keystone_config::extractions::FieldType>,
    inputs: Vec<keystone_config::extractions::InputKind>,
}

fn validate_systemone_with_cached(
    model: &str,
    cached: &CachedSystemOneModel,
    request: &InferenceRequest,
) -> Result<(), ApiErr> {
    if let Some(key) = keystone_adapters::extraction_request::other_api_key(cached.api, request) {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "api_mismatch",
            &format!(
                "model {model} answers {} requests with `{}`, not `{key}`; use POST /v1/systemone",
                cached.api.name(),
                if cached.api == DeploymentApi::Extractions {
                    "fields"
                } else {
                    "questions"
                },
            ),
        ));
    }
    if cached.selected == Endpoint::Extractions {
        keystone_adapters::extraction_request::validate_extraction_request(
            request,
            &cached.field_types,
            &cached.inputs,
        )
        .map_err(|refusal| {
            let code = match refusal {
                keystone_adapters::extraction_request::ExtractionRequestRefusal::FieldTypeUnsupported { .. } => "field_type_unsupported",
                keystone_adapters::extraction_request::ExtractionRequestRefusal::InputUnsupported { .. } => "input_unsupported",
                _ => "invalid_request",
            };
            err_resp(StatusCode::BAD_REQUEST, code, &refusal.to_string())
        })?;
    } else {
        cached.selected.validate(request)?;
    }
    Ok(())
}

fn load_systemone_model(
    deps: &RouterDeps,
    model: &str,
) -> Result<Option<CachedSystemOneModel>, ApiErr> {
    let Some(deployment) = deps
        .controller
        .find_deployment_by_route(model)
        .map_err(chat::map_controller)?
    else {
        return Ok(None);
    };
    let api = deps
        .controller
        .deployment_api(&deployment.id)
        .map_err(chat::map_controller)?;
    let selected = match api {
        DeploymentApi::Decisions => Endpoint::Decisions,
        DeploymentApi::Extractions => Endpoint::Extractions,
        other => {
            return Err(crate::endpoint::api_mismatch(
                other,
                model,
                Endpoint::Decisions,
            ));
        }
    };
    let (field_types, inputs) = if selected == Endpoint::Extractions {
        (
            deps.controller
                .deployment_field_types(&deployment.id)
                .map_err(chat::map_controller)?,
            deps.controller
                .deployment_inputs(&deployment.id)
                .map_err(chat::map_controller)?,
        )
    } else {
        (Vec::new(), Vec::new())
    };
    Ok(Some(CachedSystemOneModel {
        deployment,
        api,
        selected,
        field_types,
        inputs,
    }))
}

fn validate_systemone_request(
    deps: &RouterDeps,
    model: &str,
    request: &InferenceRequest,
) -> Result<
    (
        keystone_store::deployments::DeploymentRow,
        DeploymentApi,
        Endpoint,
    ),
    ApiErr,
> {
    let cached = load_systemone_model(deps, model)?.ok_or_else(|| {
        err_resp(
            StatusCode::NOT_FOUND,
            "unknown_model",
            &format!("no deployment serves model id {model}"),
        )
    })?;
    validate_systemone_with_cached(model, &cached, request)?;
    Ok((cached.deployment, cached.api, cached.selected))
}

fn check_item_body_limit(limit: usize, body_len: usize) -> Result<(), ApiErr> {
    if body_len > limit {
        return Err(err_resp(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request_too_large",
            &format!("batch item body exceeds inference body limit of {limit} bytes"),
        ));
    }
    Ok(())
}

/// Preserve the caller's exact raw JSON bytes (key order, numeric literals, and
/// duplicate-key refusal via `InferenceRequest::parse`), splicing `"model"` only
/// when absent and a default model is provided.
fn raw_body_with_model(
    raw_body: &str,
    default_model: Option<&str>,
    body_limit: usize,
) -> Result<(axum::body::Bytes, InferenceRequest, String), ApiErr> {
    let trimmed = raw_body.trim();
    check_item_body_limit(body_limit, trimmed.len())?;
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "each batch request `body` must be a JSON object",
        ));
    }
    let parsed = InferenceRequest::parse(axum::body::Bytes::copy_from_slice(trimmed.as_bytes()))
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, "invalid_request", &format!("{e}")))?;
    let has_model_key = parsed
        .value()
        .as_object()
        .is_some_and(|o| o.contains_key("model"));
    if has_model_key {
        let model = parsed["model"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                err_resp(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "each batch request must specify a non-empty `model`",
                )
            })?
            .to_owned();
        let bytes = axum::body::Bytes::copy_from_slice(trimmed.as_bytes());
        return Ok((bytes, parsed, model));
    }
    let Some(default_m) = default_model.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "each batch request must specify a non-empty `model`",
        ));
    };
    let encoded_model = serde_json::to_string(default_m).map_err(|e| {
        err_resp(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            &format!("invalid model string: {e}"),
        )
    })?;
    let inner = trimmed[1..trimmed.len() - 1].trim();
    let spliced = if inner.is_empty() {
        format!("{{\"model\":{encoded_model}}}")
    } else {
        format!("{{\"model\":{encoded_model},{inner}}}")
    };
    check_item_body_limit(body_limit, spliced.len())?;
    let bytes = axum::body::Bytes::from(spliced);
    let reparsed = InferenceRequest::parse(bytes.clone())
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, "invalid_request", &format!("{e}")))?;
    Ok((bytes, reparsed, default_m.to_owned()))
}

/// ADR 0062 §6: validate a batch chat item against the target deployment's
/// current `engine_config.multimodal` policy (if declared) and refuse
/// image-bearing chat items whenever the deployment or any eligible placement
/// requires `retention: zero`. Legacy deployments omitting `multimodal` are
/// left completely unchanged (A2).
fn validate_batch_chat_multimodal(
    deps: &RouterDeps,
    model: &str,
    parsed: &serde_json::Value,
) -> Result<bool, ApiErr> {
    let Some(row) = deps
        .controller
        .find_deployment_by_route(model)
        .map_err(chat::map_controller)?
    else {
        return Ok(false);
    };
    let Some(policy) = deps
        .controller
        .deployment_multimodal(&row.id)
        .map_err(chat::map_controller)?
    else {
        return Ok(false);
    };
    let check = keystone_adapters::chat_multimodal::validate_chat_multimodal(parsed, &policy)
        .map_err(|refusal| err_resp(StatusCode::BAD_REQUEST, refusal.code(), &refusal.message()))?;
    if check.has_images()
        && deps
            .controller
            .deployment_any_zero_retention(&row.id)
            .map_err(chat::map_controller)?
    {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "input_unsupported",
            "image-bearing batch chat requests are not supported on zero-retention deployments",
        ));
    }
    Ok(check.has_images())
}

/// ADR 0062 §5–§6: defense-in-depth content-free error mapping for image-bearing
/// batch chat items so raw upstream text can never reach SQLite or error JSONL.
fn sanitize_batch_image_error(err: ApiErr, has_images: bool) -> ApiErr {
    if !has_images {
        return err;
    }
    let (status, Json(mut body)) = err;
    let code = body["error"]["code"]
        .as_str()
        .or_else(|| body["code"].as_str())
        .map(str::to_owned);
    let replacement = match code.as_deref() {
        Some("engine_rejected") => {
            Some(keystone_adapters::chat_multimodal::CONTENT_FREE_REJECTION_MESSAGE)
        }
        Some("engine_error") => {
            Some(keystone_adapters::chat_multimodal::CONTENT_FREE_ENGINE_ERROR_MESSAGE)
        }
        _ => None,
    };
    if let Some(msg) = replacement {
        if let Some(err_obj) = body
            .get_mut("error")
            .and_then(serde_json::Value::as_object_mut)
        {
            err_obj.insert("message".to_owned(), serde_json::json!(msg));
        } else if let Some(obj) = body.as_object_mut() {
            obj.insert("message".to_owned(), serde_json::json!(msg));
        }
    }
    (status, Json(body))
}

fn validate_raw_item_body(
    deps: &RouterDeps,
    endpoint: &str,
    raw_body: &str,
    default_model: Option<&str>,
    body_limit: usize,
    systemone_cache: &mut HashMap<String, Option<CachedSystemOneModel>>,
) -> Result<(axum::body::Bytes, String), ApiErr> {
    let (raw_bytes, parsed, model) = raw_body_with_model(raw_body, default_model, body_limit)?;
    if parsed["stream"].as_bool() == Some(true) {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "streaming (`stream: true`) is not supported in batch requests",
        ));
    }
    match endpoint {
        "/v1/chat/completions" => {
            Endpoint::ChatCompletions.validate(&parsed)?;
            let _ = validate_batch_chat_multimodal(deps, &model, &parsed)?;
        }
        "/v1/embeddings" => {
            Endpoint::Embeddings.validate(&parsed)?;
        }
        "/v1/systemone" => {
            if !systemone_cache.contains_key(&model) {
                let loaded = load_systemone_model(deps, &model)?;
                systemone_cache.insert(model.clone(), loaded);
            }
            if let Some(Some(cached)) = systemone_cache.get(&model) {
                validate_systemone_with_cached(&model, cached, &parsed)?;
            } else {
                Endpoint::Decisions.validate(&parsed)?;
            }
        }
        _ => {
            return Err(err_resp(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                &format!("unsupported endpoint `{endpoint}`"),
            ));
        }
    }
    Ok((raw_bytes, model))
}

fn parse_jsonl_items(
    deps: &RouterDeps,
    bytes: &[u8],
    endpoint: &str,
    default_model: Option<&str>,
    max_requests: usize,
    item_body_limit: usize,
) -> Result<Vec<NewBatchItem>, ApiErr> {
    let mut items = Vec::new();
    let mut seen_ids = HashSet::new();
    let mut systemone_cache: HashMap<String, Option<CachedSystemOneModel>> = HashMap::new();
    let mut offset: usize = 0;

    for (line_idx, raw_line) in bytes.split(|&b| b == b'\n').enumerate() {
        let line_len = raw_line.len();
        let trimmed = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let line_start = offset;
        offset = offset.saturating_add(line_len).saturating_add(1);
        if trimmed.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        if items.len() >= max_requests {
            return Err(err_resp(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                &format!("batch exceeds maximum of {max_requests} requests"),
            ));
        }
        let line: JsonlBatchLine<'_> = serde_json::from_slice(trimmed).map_err(|e| {
            err_resp(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                &format!("invalid JSON on line {}: {e}", line_idx + 1),
            )
        })?;
        let custom_id = line
            .custom_id
            .as_ref()
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                err_resp(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    &format!("line {} is missing `custom_id`", line_idx + 1),
                )
            })?;
        validate_custom_id(custom_id)?;
        if !seen_ids.insert(custom_id.to_owned()) {
            return Err(err_resp(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                &format!(
                    "duplicate `custom_id` `{custom_id}` on line {}",
                    line_idx + 1
                ),
            ));
        }
        let method = line
            .method
            .as_ref()
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                err_resp(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    &format!("line {} `method` must be the string \"POST\"", line_idx + 1),
                )
            })?;
        if !method.eq_ignore_ascii_case("POST") {
            return Err(err_resp(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                &format!("line {} `method` must be POST", line_idx + 1),
            ));
        }
        let url = line
            .url
            .as_ref()
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                err_resp(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    &format!("line {} is missing string `url`", line_idx + 1),
                )
            })?;
        if url != endpoint {
            return Err(err_resp(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                &format!(
                    "line {} `url` `{url}` does not match batch endpoint `{endpoint}`",
                    line_idx + 1
                ),
            ));
        }
        let raw_body = line.body.ok_or_else(|| {
            err_resp(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                &format!("line {} is missing `body`", line_idx + 1),
            )
        })?;
        let (_, model) = validate_raw_item_body(
            deps,
            endpoint,
            raw_body.get(),
            default_model,
            item_body_limit,
            &mut systemone_cache,
        )?;
        items.push(NewBatchItem {
            id: format!("batch_req_{}", ulid::Ulid::new()),
            seq: items.len() as u64,
            custom_id: custom_id.to_owned(),
            endpoint: endpoint.to_owned(),
            model,
            input_offset: line_start as u64,
            input_len: trimmed.len() as u64,
        });
    }

    if items.is_empty() {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "batch must contain at least one request",
        ));
    }
    Ok(items)
}

#[allow(clippy::too_many_arguments)]
async fn materialize_inline_requests(
    deps: &RouterDeps,
    service: &BatchService,
    owner_key_id: &Option<String>,
    endpoint: &str,
    default_model: Option<&str>,
    raw_requests: String,
    now_ms: i64,
    item_body_limit: usize,
) -> Result<(String, String, Vec<NewBatchItem>), ApiErr> {
    let deps_parse = deps.clone();
    let endpoint_owned = endpoint.to_owned();
    let default_model_owned = default_model.map(str::to_owned);
    let max_requests = service.config.max_requests_per_batch;

    let (jsonl, items) =
        tokio::task::spawn_blocking(move || -> Result<(Vec<u8>, Vec<NewBatchItem>), ApiErr> {
            let entries: Vec<InlineBatchEntry<'_>> =
                serde_json::from_str(&raw_requests).map_err(|_| {
                    err_resp(
                        StatusCode::BAD_REQUEST,
                        "invalid_request",
                        "`requests` must be a JSON array of objects",
                    )
                })?;
            if entries.is_empty() {
                return Err(err_resp(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "`requests` must contain at least one item",
                ));
            }
            if entries.len() > max_requests {
                return Err(err_resp(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    &format!("batch exceeds maximum of {max_requests} requests"),
                ));
            }
            let mut jsonl = Vec::new();
            let mut items = Vec::with_capacity(entries.len());
            let mut seen = HashSet::new();
            let mut systemone_cache: HashMap<String, Option<CachedSystemOneModel>> = HashMap::new();

            for (idx, entry) in entries.iter().enumerate() {
                let custom_id = entry
                    .custom_id
                    .as_ref()
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        err_resp(
                            StatusCode::BAD_REQUEST,
                            "invalid_request",
                            &format!("requests[{idx}] is missing `custom_id`"),
                        )
                    })?;
                validate_custom_id(custom_id)?;
                if !seen.insert(custom_id.to_owned()) {
                    return Err(err_resp(
                        StatusCode::BAD_REQUEST,
                        "invalid_request",
                        &format!("duplicate `custom_id` `{custom_id}`"),
                    ));
                }
                let raw_body = entry.body.ok_or_else(|| {
                    err_resp(
                        StatusCode::BAD_REQUEST,
                        "invalid_request",
                        &format!("requests[{idx}] is missing `body`"),
                    )
                })?;
                let (body_bytes, model) = validate_raw_item_body(
                    &deps_parse,
                    &endpoint_owned,
                    raw_body.get(),
                    default_model_owned.as_deref(),
                    item_body_limit,
                    &mut systemone_cache,
                )?;
                // Serialize the wrapper without re-encoding `body` so key order and
                // exact numeric literals survive identically to uploaded JSONL.
                let cid_json = serde_json::to_string(custom_id).unwrap_or_default();
                let url_json = serde_json::to_string(&endpoint_owned).unwrap_or_default();
                let offset = jsonl.len() as u64;
                let start = jsonl.len();
                jsonl.extend_from_slice(b"{\"custom_id\":");
                jsonl.extend_from_slice(cid_json.as_bytes());
                jsonl.extend_from_slice(b",\"method\":\"POST\",\"url\":");
                jsonl.extend_from_slice(url_json.as_bytes());
                jsonl.extend_from_slice(b",\"body\":");
                jsonl.extend_from_slice(&body_bytes);
                jsonl.push(b'}');
                let len = (jsonl.len() - start) as u64;
                jsonl.push(b'\n');
                items.push(NewBatchItem {
                    id: format!("batch_req_{}", ulid::Ulid::new()),
                    seq: idx as u64,
                    custom_id: custom_id.to_owned(),
                    endpoint: endpoint_owned.clone(),
                    model,
                    input_offset: offset,
                    input_len: len,
                });
            }
            Ok((jsonl, items))
        })
        .await
        .map_err(|e| {
            err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                &format!("inline batch validation task failed: {e}"),
            )
        })??;

    let file_id = format!("file_{}", ulid::Ulid::new());
    let files_for_write = Arc::clone(&service.files);
    let fid_write = file_id.clone();
    let max_bytes = service.config.max_file_bytes;
    let staged = tokio::task::spawn_blocking(move || {
        files_for_write.write_all(&fid_write, &jsonl, max_bytes)
    })
    .await
    .map_err(|e| {
        err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            &format!("inline batch write task failed: {e}"),
        )
    })?
    .map_err(|e| match e {
        BatchFileError::TooLarge { .. } => err_resp(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request_too_large",
            "inline batch exceeds maximum batch file size",
        ),
        other => err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            &format!("failed to stage inline batch: {other}"),
        ),
    })?;
    let expires_at_ms = now_ms.saturating_add(service.config.file_ttl.as_millis() as i64);
    let new_file = NewBatchFile {
        id: file_id.clone(),
        owner_key_id: owner_key_id.clone(),
        purpose: BatchFilePurpose::Batch,
        filename: "inline-batch.jsonl".into(),
        is_internal: true,
        bytes: staged.bytes,
        sha256: staged.sha256,
        rel_path: staged.rel_path.clone(),
        created_at_ms: now_ms,
        expires_at_ms,
    };
    let expired = {
        let store = service.store.lock().map_err(|_| {
            service.files.remove_rel(&staged.rel_path);
            err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "store poisoned",
            )
        })?;
        match store.insert_batch_file(&new_file, service.config.max_total_bytes, now_ms) {
            Ok((_, expired)) => expired,
            Err(BatchStoreError::StorageFull(expired)) => {
                for rel in expired {
                    service.files.remove_rel(&rel);
                }
                service.files.remove_rel(&staged.rel_path);
                return Err(err_resp(
                    StatusCode::INSUFFICIENT_STORAGE,
                    "batch_storage_full",
                    "batch file storage quota is full",
                ));
            }
            Err(other) => {
                service.files.remove_rel(&staged.rel_path);
                return Err(err_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    &other.to_string(),
                ));
            }
        }
    };
    for rel in expired {
        service.files.remove_rel(&rel);
    }
    Ok((file_id, staged.rel_path, items))
}

// ---------------------------------------------------------------------------
// Background Runner
// ---------------------------------------------------------------------------

struct ItemExecutionResult {
    item: BatchItemRow,
    status: BatchItemStatus,
    http_status: Option<u16>,
    request_id: Option<String>,
    error_code: Option<String>,
    error_message: Option<String>,
    jsonl_line: Option<Vec<u8>>,
    is_error_file: bool,
}

struct BatchFinalizeGuard {
    service: Arc<BatchService>,
    batch_id: String,
    armed: bool,
    tracked_bytes: Arc<AtomicU64>,
}

impl BatchFinalizeGuard {
    fn new(service: Arc<BatchService>, batch_id: String, tracked_bytes: Arc<AtomicU64>) -> Self {
        Self {
            service,
            batch_id,
            armed: true,
            tracked_bytes,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for BatchFinalizeGuard {
    fn drop(&mut self) {
        let leaked = self.tracked_bytes.swap(0, Ordering::AcqRel);
        self.service.release_staged_bytes(leaked);
        if !self.armed {
            return;
        }
        let now_ms = now_unix_ms();
        let errors = serde_json::json!({
            "object": "list",
            "data": [{
                "code": "batch_runner_aborted",
                "message": "batch runner terminated unexpectedly before finalizing",
                "param": serde_json::Value::Null,
                "line": serde_json::Value::Null,
            }]
        })
        .to_string();
        if let Ok(guard) = self.service.store.lock() {
            let _ = guard.fail_interrupted_batch(
                &self.batch_id,
                BatchStatus::Failed,
                Some(&errors),
                now_ms,
            );
        }
        self.service.remove_cancellation(&self.batch_id);
    }
}

async fn run_batch(
    deps: RouterDeps,
    service: Arc<BatchService>,
    batch_id: String,
    owner_key_id: Option<String>,
    input_rel_path: String,
    expires_at_ms: i64,
    cancel_rx: watch::Receiver<StopReason>,
) {
    let batch_staged_bytes = Arc::new(AtomicU64::new(0));
    let mut finalize_guard = BatchFinalizeGuard::new(
        Arc::clone(&service),
        batch_id.clone(),
        Arc::clone(&batch_staged_bytes),
    );

    let store_for_list = Arc::clone(&service.store);
    let bid_for_list = batch_id.clone();
    let items_res = tokio::task::spawn_blocking(move || {
        store_for_list
            .lock()
            .map_err(|_| "store poisoned".to_owned())?
            .list_batch_items(&bid_for_list)
            .map_err(|e| e.to_string())
    })
    .await;
    let items = match items_res {
        Ok(Ok(items)) => items,
        Ok(Err(msg)) => {
            let now_ms = now_unix_ms();
            let errs = serde_json::json!({
                "object": "list",
                "data": [{
                    "code": "batch_store_error",
                    "message": format!("failed to load batch items: {msg}"),
                    "param": serde_json::Value::Null,
                    "line": serde_json::Value::Null,
                }]
            })
            .to_string();
            if let Ok(guard) = service.store.lock() {
                let _ = guard.fail_interrupted_batch(
                    &batch_id,
                    BatchStatus::Failed,
                    Some(&errs),
                    now_ms,
                );
            }
            service.remove_cancellation(&batch_id);
            finalize_guard.disarm();
            spawn_callback_if_configured(&service, &batch_id);
            return;
        }
        Err(join_err) => {
            let now_ms = now_unix_ms();
            let errs = serde_json::json!({
                "object": "list",
                "data": [{
                    "code": "batch_store_error",
                    "message": format!("batch items task failed: {join_err}"),
                    "param": serde_json::Value::Null,
                    "line": serde_json::Value::Null,
                }]
            })
            .to_string();
            if let Ok(guard) = service.store.lock() {
                let _ = guard.fail_interrupted_batch(
                    &batch_id,
                    BatchStatus::Failed,
                    Some(&errs),
                    now_ms,
                );
            }
            service.remove_cancellation(&batch_id);
            finalize_guard.disarm();
            spawn_callback_if_configured(&service, &batch_id);
            return;
        }
    };

    let concurrency = service.config.max_concurrent_items.max(1);
    let max_out_bytes = service.config.max_output_file_bytes;
    let mut output_writer: Option<(String, keystone_store::batch_files::BatchFileWriter, u64)> =
        None;
    let mut error_writer: Option<(String, keystone_store::batch_files::BatchFileWriter, u64)> =
        None;
    let mut output_staging_failure: Option<(&'static str, String)> = None;
    let mut error_staging_failure: Option<(&'static str, String)> = None;
    let mut any_user_canceled = *cancel_rx.borrow() == StopReason::UserCancel;
    let mut any_shutdown = *cancel_rx.borrow() == StopReason::Shutdown;
    let mut any_expired = false;

    // Local stop channel so an output staging overflow immediately stops
    // dispatching remaining items instead of burning GPU compute on results
    // that cannot be stored.
    let (local_stop_tx, local_stop_rx) = watch::channel(false);

    let mut exec_stream = stream::iter(items)
        .map(|item| {
            let deps = deps.clone();
            let service = Arc::clone(&service);
            let owner = owner_key_id.clone();
            let input_rel = input_rel_path.clone();
            let cancel_rx = cancel_rx.clone();
            let local_stop_rx = local_stop_rx.clone();
            async move {
                if *local_stop_rx.borrow() {
                    return None;
                }
                Some(
                    execute_one_item(
                        deps,
                        service,
                        owner,
                        input_rel,
                        expires_at_ms,
                        cancel_rx,
                        local_stop_rx,
                        item,
                    )
                    .await,
                )
            }
        })
        .buffered(concurrency);

    while let Some(maybe_res) = exec_stream.next().await {
        let Some(res) = maybe_res else {
            continue;
        };
        match *cancel_rx.borrow() {
            StopReason::UserCancel => any_user_canceled = true,
            StopReason::Shutdown => any_shutdown = true,
            StopReason::None => {}
        }
        if res.status == BatchItemStatus::Canceled {
            if *cancel_rx.borrow() == StopReason::Shutdown {
                any_shutdown = true;
            } else {
                any_user_canceled = true;
            }
        }
        if res.status == BatchItemStatus::Expired {
            any_expired = true;
        }

        let mut kind: Option<&str> = None;
        let mut off: Option<u64> = None;
        let mut len: Option<u64> = None;

        if let Some(line) = &res.jsonl_line {
            let chunk_bytes = (line.len() as u64).saturating_add(1);
            if res.is_error_file {
                if error_staging_failure.is_none() {
                    if !service.reserve_staged_bytes(chunk_bytes) {
                        error_staging_failure = Some((
                            "batch_storage_full",
                            "batch storage quota exhausted while staging error file".to_owned(),
                        ));
                    } else {
                        if error_writer.is_none() {
                            let fid = format!("file_{}", ulid::Ulid::new());
                            match service.files.begin_write(&fid, max_out_bytes) {
                                Ok(w) => error_writer = Some((fid, w, 0)),
                                Err(e) => {
                                    service.release_staged_bytes(chunk_bytes);
                                    error_staging_failure = Some((
                                        "batch_output_io_error",
                                        format!("failed to open batch error file: {e}"),
                                    ));
                                }
                            }
                        }
                        if let Some((_, writer, staged_len)) = error_writer.as_mut() {
                            let line_offset = writer.written();
                            let line_len = line.len() as u64;
                            let mut buf = Vec::with_capacity(line.len() + 1);
                            buf.extend_from_slice(line);
                            buf.push(b'\n');
                            match writer.write_chunk(&buf) {
                                Ok(()) => {
                                    *staged_len = staged_len.saturating_add(chunk_bytes);
                                    batch_staged_bytes.fetch_add(chunk_bytes, Ordering::AcqRel);
                                    kind = Some("error");
                                    off = Some(line_offset);
                                    len = Some(line_len);
                                }
                                Err(BatchFileError::TooLarge { limit }) => {
                                    service.release_staged_bytes(chunk_bytes);
                                    error_staging_failure = Some((
                                        "batch_output_too_large",
                                        format!(
                                            "batch error file exceeded maximum size of {limit} bytes"
                                        ),
                                    ));
                                }
                                Err(e) => {
                                    service.release_staged_bytes(chunk_bytes);
                                    error_staging_failure = Some((
                                        "batch_output_io_error",
                                        format!("failed writing batch error file: {e}"),
                                    ));
                                }
                            }
                        }
                    }
                }
            } else if output_staging_failure.is_none() {
                if !service.reserve_staged_bytes(chunk_bytes) {
                    output_staging_failure = Some((
                        "batch_storage_full",
                        "batch storage quota exhausted while staging output file".to_owned(),
                    ));
                    let _ = local_stop_tx.send(true);
                } else {
                    if output_writer.is_none() {
                        let fid = format!("file_{}", ulid::Ulid::new());
                        match service.files.begin_write(&fid, max_out_bytes) {
                            Ok(w) => output_writer = Some((fid, w, 0)),
                            Err(e) => {
                                service.release_staged_bytes(chunk_bytes);
                                output_staging_failure = Some((
                                    "batch_output_io_error",
                                    format!("failed to open batch output file: {e}"),
                                ));
                                let _ = local_stop_tx.send(true);
                            }
                        }
                    }
                    if let Some((_, writer, staged_len)) = output_writer.as_mut() {
                        let line_offset = writer.written();
                        let line_len = line.len() as u64;
                        let mut buf = Vec::with_capacity(line.len() + 1);
                        buf.extend_from_slice(line);
                        buf.push(b'\n');
                        match writer.write_chunk(&buf) {
                            Ok(()) => {
                                *staged_len = staged_len.saturating_add(chunk_bytes);
                                batch_staged_bytes.fetch_add(chunk_bytes, Ordering::AcqRel);
                                kind = Some("output");
                                off = Some(line_offset);
                                len = Some(line_len);
                            }
                            Err(BatchFileError::TooLarge { limit }) => {
                                service.release_staged_bytes(chunk_bytes);
                                output_staging_failure = Some((
                                    "batch_output_too_large",
                                    format!(
                                        "batch output file exceeded maximum size of {limit} bytes"
                                    ),
                                ));
                                let _ = local_stop_tx.send(true);
                            }
                            Err(e) => {
                                service.release_staged_bytes(chunk_bytes);
                                output_staging_failure = Some((
                                    "batch_output_io_error",
                                    format!("failed writing batch output file: {e}"),
                                ));
                                let _ = local_stop_tx.send(true);
                            }
                        }
                    }
                }
            }
        }

        let item_now = now_unix_ms();
        let store_for_item = Arc::clone(&service.store);
        let bid = batch_id.clone();
        let item_id = res.item.id.clone();
        let status = res.status;
        let http_status = res.http_status;
        let request_id = res.request_id;
        let error_code = res.error_code;
        let error_message = res.error_message;
        let kind_owned = kind.map(str::to_owned);
        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(guard) = store_for_item.lock() {
                let _ = guard.record_batch_item_outcome(
                    &bid,
                    &item_id,
                    status,
                    http_status,
                    request_id.as_deref(),
                    error_code.as_deref(),
                    error_message.as_deref(),
                    kind_owned.as_deref(),
                    off,
                    len,
                    item_now,
                );
            }
        })
        .await;

        if output_staging_failure.is_some() {
            break;
        }
    }

    let now_ms = now_unix_ms();
    let file_expires_at = now_ms.saturating_add(service.config.file_ttl.as_millis() as i64);
    let mut output_file_id: Option<String> = None;
    let mut error_file_id: Option<String> = None;
    let mut commit_errors: Vec<(&'static str, String)> = Vec::new();

    // Commit output and error files independently so an error-file write/quota
    // failure or graceful shutdown never discards completed output results.
    if let Some((fid, mut writer, staged_len)) = output_writer.take() {
        let res = if output_staging_failure.is_some() && writer.written() == 0 {
            writer.abort();
            Err((
                "batch_output_io_error",
                "output file could not be staged".to_owned(),
            ))
        } else {
            commit_streamed_result_file(
                &service,
                &owner_key_id,
                fid,
                BatchFilePurpose::BatchOutput,
                &format!("{batch_id}_output.jsonl"),
                writer,
                now_ms,
                file_expires_at,
            )
        };
        batch_staged_bytes.fetch_sub(
            staged_len.min(batch_staged_bytes.load(Ordering::Acquire)),
            Ordering::AcqRel,
        );
        service.release_staged_bytes(staged_len);
        match res {
            Ok(id) => output_file_id = Some(id),
            Err(err) => {
                if output_staging_failure.is_none() {
                    commit_errors.push(err);
                }
            }
        }
    }
    if let Some(err) = output_staging_failure.take() {
        commit_errors.push(err);
    }

    if let Some((fid, mut writer, staged_len)) = error_writer.take() {
        let res = if error_staging_failure.is_some() && writer.written() == 0 {
            writer.abort();
            Err((
                "batch_output_io_error",
                "error file could not be staged".to_owned(),
            ))
        } else {
            commit_streamed_result_file(
                &service,
                &owner_key_id,
                fid,
                BatchFilePurpose::BatchError,
                &format!("{batch_id}_error.jsonl"),
                writer,
                now_ms,
                file_expires_at,
            )
        };
        batch_staged_bytes.fetch_sub(
            staged_len.min(batch_staged_bytes.load(Ordering::Acquire)),
            Ordering::AcqRel,
        );
        service.release_staged_bytes(staged_len);
        match res {
            Ok(id) => error_file_id = Some(id),
            Err(err) => {
                if error_staging_failure.is_none() {
                    commit_errors.push(err);
                }
            }
        }
    }
    if let Some(err) = error_staging_failure.take() {
        commit_errors.push(err);
    }

    // Mark any unexecuted pending/running items terminal cleanly so no item
    // lingers in `pending`/`running` after early stop or graceful shutdown.
    if any_shutdown {
        commit_errors.push((
            "controller_restarted",
            "batch was interrupted by graceful controller shutdown; completed outputs were preserved"
                .to_owned(),
        ));
    }
    if !commit_errors.is_empty() || any_user_canceled || any_shutdown {
        let (rem_status, rem_code, rem_msg) =
            if any_user_canceled && !any_shutdown && commit_errors.is_empty() {
                (
                    BatchItemStatus::Canceled,
                    "batch_cancelled",
                    "batch was cancelled before item completed",
                )
            } else if any_shutdown {
                (
                    BatchItemStatus::Errored,
                    "controller_restarted",
                    "batch was interrupted by graceful controller shutdown",
                )
            } else {
                let (code, msg) = commit_errors
                    .first()
                    .map(|(c, m)| (*c, m.as_str()))
                    .unwrap_or((
                        "batch_output_io_error",
                        "batch stopped due to staging error",
                    ));
                (BatchItemStatus::Errored, code, msg)
            };
        if let Ok(guard) = service.store.lock() {
            let _ = guard
                .mark_remaining_items_terminal(&batch_id, rem_status, rem_code, rem_msg, now_ms);
        }
    }

    let (terminal, errors_json) = if !commit_errors.is_empty() {
        let data: Vec<serde_json::Value> = commit_errors
            .into_iter()
            .map(|(code, message)| {
                serde_json::json!({
                    "code": code,
                    "message": message,
                    "param": serde_json::Value::Null,
                    "line": serde_json::Value::Null,
                })
            })
            .collect();
        let errs = serde_json::json!({
            "object": "list",
            "data": data,
        })
        .to_string();
        (BatchStatus::Failed, Some(errs))
    } else if any_user_canceled {
        (BatchStatus::Cancelled, None)
    } else if any_expired {
        (BatchStatus::Expired, None)
    } else {
        (BatchStatus::Completed, None)
    };

    if let Ok(guard) = service.store.lock() {
        let _ = guard.finalize_batch(
            &batch_id,
            terminal,
            output_file_id.as_deref(),
            error_file_id.as_deref(),
            errors_json.as_deref(),
            now_ms,
        );
    }

    service.remove_cancellation(&batch_id);
    finalize_guard.disarm();
    spawn_callback_if_configured(&service, &batch_id);
}

#[allow(clippy::too_many_arguments)]
fn commit_streamed_result_file(
    service: &BatchService,
    owner_key_id: &Option<String>,
    file_id: String,
    purpose: BatchFilePurpose,
    filename: &str,
    writer: keystone_store::batch_files::BatchFileWriter,
    now_ms: i64,
    expires_at_ms: i64,
) -> Result<String, (&'static str, String)> {
    let staged = writer.finish().map_err(|e| match e {
        BatchFileError::TooLarge { limit } => (
            "batch_output_too_large",
            format!("batch result file exceeded limit of {limit} bytes"),
        ),
        other => (
            "batch_output_io_error",
            format!("failed to finalize batch result file: {other}"),
        ),
    })?;
    let new_file = NewBatchFile {
        id: file_id.clone(),
        owner_key_id: owner_key_id.clone(),
        purpose,
        filename: filename.to_owned(),
        is_internal: false,
        bytes: staged.bytes,
        sha256: staged.sha256,
        rel_path: staged.rel_path.clone(),
        created_at_ms: now_ms,
        expires_at_ms,
    };
    let res = service
        .store
        .lock()
        .map_err(|_| {
            service.files.remove_rel(&staged.rel_path);
            ("internal", "store poisoned".to_owned())
        })?
        .insert_batch_file(&new_file, service.config.max_total_bytes, now_ms);
    match res {
        Ok((_, expired)) => {
            for rel in expired {
                service.files.remove_rel(&rel);
            }
            Ok(file_id)
        }
        Err(BatchStoreError::StorageFull(expired)) => {
            for rel in expired {
                service.files.remove_rel(&rel);
            }
            service.files.remove_rel(&staged.rel_path);
            Err((
                "batch_storage_full",
                "batch file storage quota exhausted while writing results".to_owned(),
            ))
        }
        Err(other) => {
            service.files.remove_rel(&staged.rel_path);
            Err((
                "batch_output_io_error",
                format!("failed to record batch result file: {other}"),
            ))
        }
    }
}

fn is_retryable_batch_error(status: StatusCode, code: &str) -> bool {
    if status == StatusCode::TOO_MANY_REQUESTS {
        return true;
    }
    if status == StatusCode::SERVICE_UNAVAILABLE {
        return matches!(
            code,
            "queue_full"
                | "capacity_exhausted"
                | "model_building_kernels"
                | "deployment_activating"
                | "overloaded"
                | "backend_busy"
                | "service_unavailable"
                | "unavailable"
        );
    }
    false
}

#[allow(clippy::too_many_arguments)]
async fn execute_one_item(
    deps: RouterDeps,
    service: Arc<BatchService>,
    owner_key_id: Option<String>,
    input_rel_path: String,
    expires_at_ms: i64,
    mut cancel_rx: watch::Receiver<StopReason>,
    mut local_stop_rx: watch::Receiver<bool>,
    item: BatchItemRow,
) -> ItemExecutionResult {
    let stop_result = |reason: StopReason, item: BatchItemRow, req_id: Option<String>| {
        if reason == StopReason::Shutdown {
            ItemExecutionResult {
                item,
                status: BatchItemStatus::Errored,
                http_status: None,
                request_id: req_id,
                error_code: Some("controller_restarted".into()),
                error_message: Some("batch was interrupted by controller shutdown".into()),
                jsonl_line: None,
                is_error_file: false,
            }
        } else {
            ItemExecutionResult {
                item,
                status: BatchItemStatus::Canceled,
                http_status: None,
                request_id: req_id,
                error_code: Some("batch_cancelled".into()),
                error_message: Some("batch was cancelled".into()),
                jsonl_line: None,
                is_error_file: false,
            }
        }
    };

    let initial_stop = *cancel_rx.borrow();
    if initial_stop != StopReason::None {
        return stop_result(initial_stop, item, None);
    }
    if *local_stop_rx.borrow() {
        return ItemExecutionResult {
            item,
            status: BatchItemStatus::Errored,
            http_status: None,
            request_id: None,
            error_code: Some("batch_output_io_error".into()),
            error_message: Some("batch stopped after staging failure".into()),
            jsonl_line: None,
            is_error_file: false,
        };
    }
    if now_unix_ms() >= expires_at_ms {
        return ItemExecutionResult {
            item,
            status: BatchItemStatus::Expired,
            http_status: None,
            request_id: None,
            error_code: Some("batch_expired".into()),
            error_message: Some("batch expired before item could complete".into()),
            jsonl_line: None,
            is_error_file: false,
        };
    }

    // Acquire a service-wide batch item slot so multiple concurrent batches
    // share bounded dispatch concurrency instead of flooding the wait queue.
    let _global_permit = tokio::select! {
        biased;
        changed = cancel_rx.changed() => {
            let reason = match changed {
                Ok(()) => *cancel_rx.borrow(),
                Err(_) => StopReason::Shutdown,
            };
            return stop_result(reason, item, None);
        }
        changed = local_stop_rx.changed() => {
            if changed.is_err() || *local_stop_rx.borrow() {
                return ItemExecutionResult {
                    item,
                    status: BatchItemStatus::Errored,
                    http_status: None,
                    request_id: None,
                    error_code: Some("batch_output_io_error".into()),
                    error_message: Some("batch stopped after staging failure".into()),
                    jsonl_line: None,
                    is_error_file: false,
                };
            }
            match service.item_semaphore.acquire().await {
                Ok(p) => p,
                Err(_) => return stop_result(StopReason::Shutdown, item, None),
            }
        }
        permit = service.item_semaphore.acquire() => match permit {
            Ok(p) => p,
            Err(_) => return stop_result(StopReason::Shutdown, item, None),
        }
    };

    // Enforce key revocation before dispatching each queued item (ADR 0050),
    // distinguishing store lock poison from an actually revoked key.
    if let (Some(keys), Some(key_id)) = (&deps.inference_keys, &owner_key_id) {
        match keys.list() {
            Ok(ks) => {
                if !ks.iter().any(|k| k.id == *key_id) {
                    return make_error_result(
                        item,
                        Some(StatusCode::UNAUTHORIZED.as_u16()),
                        None,
                        "key_revoked",
                        "inference key that submitted this batch has been revoked",
                    );
                }
            }
            Err(_) => {
                return make_error_result(
                    item,
                    Some(StatusCode::INTERNAL_SERVER_ERROR.as_u16()),
                    None,
                    "internal",
                    "failed to verify inference key state",
                );
            }
        }
    }

    let store_mark = Arc::clone(&service.store);
    let item_id_mark = item.id.clone();
    let _ = tokio::task::spawn_blocking(move || {
        if let Ok(guard) = store_mark.lock() {
            let _ = guard.mark_batch_item_running(&item_id_mark);
        }
    })
    .await;

    let files_read = Arc::clone(&service.files);
    let rel_read = input_rel_path.clone();
    let off_read = item.input_offset;
    let len_read = item.input_len as usize;
    let line_bytes = match tokio::task::spawn_blocking(move || {
        files_read.read_slice(&rel_read, off_read, len_read)
    })
    .await
    {
        Ok(Ok(b)) => b,
        Ok(Err(e)) => {
            return make_error_result(
                item,
                None,
                None,
                "input_read_failed",
                &format!("failed to read input item: {e}"),
            );
        }
        Err(e) => {
            return make_error_result(
                item,
                None,
                None,
                "input_read_failed",
                &format!("input read task failed: {e}"),
            );
        }
    };
    // Preserve raw JSON body bytes (key order, numeric literals, duplicate-key
    // checks) instead of round-tripping through `serde_json::Value`.
    let body_limit = match crate::inference_body_limit(&deps) {
        Ok(limit) => limit,
        Err((status, Json(err_body))) => {
            let code = err_body["error"]["code"]
                .as_str()
                .unwrap_or("internal")
                .to_owned();
            let msg = err_body["error"]["message"]
                .as_str()
                .unwrap_or("failed to read inference body limit")
                .to_owned();
            return make_error_result(item, Some(status.as_u16()), None, &code, &msg);
        }
    };
    let parsed_line: JsonlBatchLine<'_> = match serde_json::from_slice(&line_bytes) {
        Ok(v) => v,
        Err(e) => {
            return make_error_result(
                item,
                Some(400),
                None,
                "invalid_request",
                &format!("malformed input line: {e}"),
            );
        }
    };
    let Some(raw_body) = parsed_line.body else {
        return make_error_result(item, Some(400), None, "invalid_request", "missing body");
    };
    let (encoded_body, _, _) =
        match raw_body_with_model(raw_body.get(), Some(&item.model), body_limit) {
            Ok(parsed) => parsed,
            Err((status, Json(err_body))) => {
                let code = err_body["error"]["code"]
                    .as_str()
                    .unwrap_or("invalid_request")
                    .to_owned();
                let msg = err_body["error"]["message"]
                    .as_str()
                    .unwrap_or("invalid request body")
                    .to_owned();
                return make_error_result(item, Some(status.as_u16()), None, &code, &msg);
            }
        };

    // Half of `max_buffered_bytes_total` is the batch waiting-queue byte ceiling.
    // A single body larger than that ceiling can never fit in the batch wait queue,
    // so refuse retrying `WaitRefusal::Bytes` forever.
    let batch_wait_byte_cap = if deps.limits.max_buffered_bytes_total >= 2 {
        deps.limits.max_buffered_bytes_total / 2
    } else {
        deps.limits.max_buffered_bytes_total
    };

    let mut backoff = service.config.retry_backoff_base;
    let mut retries: u32 = 0;
    loop {
        let stop_now = *cancel_rx.borrow();
        if stop_now != StopReason::None {
            return stop_result(stop_now, item, None);
        }
        if *local_stop_rx.borrow() {
            return ItemExecutionResult {
                item,
                status: BatchItemStatus::Errored,
                http_status: None,
                request_id: None,
                error_code: Some("batch_output_io_error".into()),
                error_message: Some("batch stopped after staging failure".into()),
                jsonl_line: None,
                is_error_file: false,
            };
        }
        let now_ms = now_unix_ms();
        if now_ms >= expires_at_ms {
            return ItemExecutionResult {
                item,
                status: BatchItemStatus::Expired,
                http_status: None,
                request_id: None,
                error_code: Some("batch_expired".into()),
                error_message: Some("batch expired before item could complete".into()),
                jsonl_line: None,
                is_error_file: false,
            };
        }
        let remaining = Duration::from_millis((expires_at_ms - now_ms) as u64);
        let ids = Arc::new(RequestIds::untracked());
        let request_id = ids.keystone().to_owned();
        let req_fut = dispatch_batch_item(
            &deps,
            &item.endpoint,
            &item.model,
            encoded_body.clone(),
            body_limit,
            &ids,
        );
        let outcome = tokio::select! {
            biased;
            changed = cancel_rx.changed() => {
                let reason = match changed {
                    Ok(()) => *cancel_rx.borrow(),
                    Err(_) => StopReason::Shutdown,
                };
                if reason != StopReason::None {
                    return stop_result(reason, item, Some(request_id));
                }
                continue;
            }
            _ = tokio::time::sleep(remaining) => {
                return ItemExecutionResult {
                    item,
                    status: BatchItemStatus::Expired,
                    http_status: None,
                    request_id: Some(request_id),
                    error_code: Some("batch_expired".into()),
                    error_message: Some("batch expired while executing item".into()),
                    jsonl_line: None,
                    is_error_file: false,
                };
            }
            res = req_fut => res,
        };

        match outcome {
            Ok((status_code, resp_body)) => {
                let line = serde_json::json!({
                    "id": item.id,
                    "custom_id": item.custom_id,
                    "response": {
                        "status_code": status_code,
                        "request_id": request_id,
                        "body": resp_body,
                    },
                    "error": serde_json::Value::Null,
                });
                return ItemExecutionResult {
                    item,
                    status: BatchItemStatus::Succeeded,
                    http_status: Some(status_code),
                    request_id: Some(request_id),
                    error_code: None,
                    error_message: None,
                    jsonl_line: serde_json::to_vec(&line).ok(),
                    is_error_file: false,
                };
            }
            Err((status, Json(err_body))) => {
                let code = err_body["error"]["code"]
                    .as_str()
                    .or_else(|| err_body["code"].as_str())
                    .unwrap_or("request_failed")
                    .to_owned();
                let message = err_body["error"]["message"]
                    .as_str()
                    .or_else(|| err_body["message"].as_str())
                    .unwrap_or("request failed")
                    .to_owned();
                let is_queue_full = code == "queue_full";
                let exceeds_batch_wait_bytes = is_queue_full
                    && message.contains("buffered-bytes")
                    && encoded_body.len() > batch_wait_byte_cap;
                let retryable =
                    !exceeds_batch_wait_bytes && is_retryable_batch_error(status, &code);
                // Retry `queue_full` across the completion window instead of failing
                // permanently after brief contention; bound other transient retries.
                let within_budget = (is_queue_full || retries < service.config.max_item_retries)
                    && now_unix_ms() < expires_at_ms;
                if retryable && within_budget {
                    retries = retries.saturating_add(1);
                    let remaining_ms = (expires_at_ms - now_unix_ms()).max(0) as u64;
                    let wait = backoff
                        .min(service.config.retry_backoff_max)
                        .min(Duration::from_millis(remaining_ms));
                    backoff = backoff
                        .saturating_mul(2)
                        .min(service.config.retry_backoff_max);
                    tokio::select! {
                        biased;
                        changed = cancel_rx.changed() => {
                            if changed.is_err() {
                                return stop_result(StopReason::Shutdown, item, Some(request_id));
                            }
                        }
                        _ = tokio::time::sleep(wait) => {}
                    }
                    continue;
                }
                let final_code = if exceeds_batch_wait_bytes {
                    "request_too_large".to_owned()
                } else {
                    code
                };
                let line = serde_json::json!({
                    "id": item.id,
                    "custom_id": item.custom_id,
                    "response": {
                        "status_code": if exceeds_batch_wait_bytes { StatusCode::PAYLOAD_TOO_LARGE.as_u16() } else { status.as_u16() },
                        "request_id": request_id,
                        "body": {
                            "error": {
                                "code": final_code,
                                "message": message,
                            }
                        },
                    },
                    "error": serde_json::Value::Null,
                });
                return ItemExecutionResult {
                    item,
                    status: BatchItemStatus::Errored,
                    http_status: Some(if exceeds_batch_wait_bytes {
                        StatusCode::PAYLOAD_TOO_LARGE.as_u16()
                    } else {
                        status.as_u16()
                    }),
                    request_id: Some(request_id),
                    error_code: Some(final_code),
                    error_message: Some(message),
                    jsonl_line: serde_json::to_vec(&line).ok(),
                    is_error_file: true,
                };
            }
        }
    }
}

fn make_error_result(
    item: BatchItemRow,
    http_status: Option<u16>,
    request_id: Option<String>,
    code: &str,
    message: &str,
) -> ItemExecutionResult {
    let line = serde_json::json!({
        "id": item.id,
        "custom_id": item.custom_id,
        "response": serde_json::Value::Null,
        "error": {
            "code": code,
            "message": message,
        },
    });
    ItemExecutionResult {
        item,
        status: BatchItemStatus::Errored,
        http_status,
        request_id,
        error_code: Some(code.to_owned()),
        error_message: Some(message.to_owned()),
        jsonl_line: serde_json::to_vec(&line).ok(),
        is_error_file: true,
    }
}

async fn dispatch_batch_item(
    deps: &RouterDeps,
    endpoint: &str,
    model: &str,
    encoded_body: axum::body::Bytes,
    body_limit: usize,
    ids: &Arc<RequestIds>,
) -> Result<(u16, serde_json::Value), ApiErr> {
    let body_bytes = encoded_body.len();
    check_item_body_limit(body_limit, body_bytes)?;
    let request = InferenceRequest::parse(encoded_body)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, "invalid_request", &format!("{e}")))?;
    let received = tokio::time::Instant::now();
    let timing = RequestTiming::start(deps.inflight.latency.clone());

    match endpoint {
        "/v1/chat/completions" => {
            Endpoint::ChatCompletions.validate(&request)?;
            let has_images = validate_batch_chat_multimodal(deps, model, &request)?;
            chat::check_pre_activation_cache_salt(deps, model, &request)?;
            let (mut answer, timing) = chat::dispatch_timed_with_priority(
                deps,
                Endpoint::ChatCompletions,
                model,
                request,
                body_bytes,
                received,
                timing,
                ids.clone(),
                RequestPriority::Batch,
            )
            .await
            .map_err(|err| sanitize_batch_image_error(err, has_images))?;
            engine_metrics::attach(&mut answer, &timing);
            Ok((StatusCode::OK.as_u16(), answer.into_value()))
        }
        "/v1/systemone" => {
            let (deployment, api, selected) = validate_systemone_request(deps, model, &request)?;
            let (mut answer, timing) = chat::dispatch_resolved_timed_with_priority(
                deps,
                selected,
                model,
                request,
                body_bytes,
                received,
                timing,
                ids.clone(),
                Some((deployment, api)),
                RequestPriority::Batch,
            )
            .await?;
            engine_metrics::attach_decision(&mut answer, &timing);
            Ok((StatusCode::OK.as_u16(), answer.into_value()))
        }
        "/v1/embeddings" => {
            Endpoint::Embeddings.validate(&request)?;
            let resp = embeddings::dispatch_with_priority(
                deps,
                model,
                request,
                body_bytes,
                received,
                timing,
                ids.clone(),
                RequestPriority::Batch,
            )
            .await?;
            let status = resp.status().as_u16();
            let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024 * 1024)
                .await
                .map_err(|_| {
                    err_resp(
                        StatusCode::BAD_GATEWAY,
                        "engine_error",
                        "failed to collect embeddings batch response",
                    )
                })?;
            let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| {
                err_resp(
                    StatusCode::BAD_GATEWAY,
                    "engine_error",
                    "malformed embeddings response JSON",
                )
            })?;
            Ok((status, value))
        }
        _ => Err(err_resp(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            &format!("unsupported batch endpoint `{endpoint}`"),
        )),
    }
}

fn spawn_callback_if_configured(service: &Arc<BatchService>, batch_id: &str) {
    let row = match service.store.lock() {
        Ok(guard) => guard.get_batch(batch_id).ok().flatten(),
        Err(_) => None,
    };
    let Some(row) = row else { return };
    let Some(callback_url) = row.callback_url.clone() else {
        return;
    };
    {
        let mut scheduled = service
            .scheduled_callbacks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !scheduled.insert(batch_id.to_owned()) {
            return;
        }
    }
    let payload = serde_json::json!({
        "event": format!("batch.{}", row.status.as_str()),
        "id": row.id,
        "object": "batch",
        "endpoint": row.endpoint,
        "status": row.status.as_str(),
        "input_file_id": row.input_file_id,
        "output_file_id": row.output_file_id,
        "error_file_id": row.error_file_id,
        "request_counts": {
            "total": row.total_count,
            "completed": row.completed_count,
            "failed": row.failed_count,
        },
        "created_at": row.created_at_ms / 1000,
        "completed_at": row.completed_at_ms.map(|ms| ms / 1000),
        "expires_at": row.expires_at_ms / 1000,
    });
    let body = serde_json::to_vec(&payload).unwrap_or_default();
    let svc = Arc::clone(service);
    let bid = batch_id.to_owned();
    let handle = tokio::spawn(async move {
        let _permit = svc.callback_semaphore.acquire().await.ok();
        let store = Arc::clone(&svc.store);
        let bid_inner = bid.clone();
        video_callbacks::deliver_raw(
            svc.config.callbacks.clone(),
            svc.config.callback_signing_secret.clone(),
            callback_url,
            body,
            svc.config.callback_backoff_base,
            move |status, attempts, code| {
                let now_ms = now_unix_ms();
                if let Ok(guard) = store.lock() {
                    let _ = guard
                        .update_batch_callback_status(&bid_inner, status, attempts, code, now_ms);
                }
            },
        )
        .await;
        svc.scheduled_callbacks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&bid);
    });
    service.track_callback(handle);
}

// ---------------------------------------------------------------------------
// Minimal dependency-free multipart parser (for `POST /v1/files`)
// ---------------------------------------------------------------------------

struct MultipartPart {
    name: String,
    filename: Option<String>,
    body: Vec<u8>,
}

fn extract_boundary(content_type: &str) -> Option<String> {
    for param in content_type.split(';').skip(1) {
        let Some((k, v)) = param.split_once('=') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case("boundary") {
            let val = v.trim().trim_matches('"');
            if !val.is_empty() && val.len() <= 70 {
                return Some(val.to_owned());
            }
        }
    }
    None
}

/// Find the next RFC 2046 multipart boundary delimiter (`\r\n--boundary` or `\n--boundary`)
/// so a literal `--boundary` inside JSONL prompt text cannot truncate the uploaded part.
fn find_next_boundary(haystack: &[u8], delim: &[u8]) -> Option<(usize, usize)> {
    let mut search_from = 0;
    while search_from < haystack.len() {
        let rel = find_subslice(&haystack[search_from..], delim)?;
        let idx = search_from + rel;
        let after = idx + delim.len();
        let line_boundary_ok = after == haystack.len()
            || haystack[after..].starts_with(b"\r\n")
            || haystack[after..].starts_with(b"\n")
            || haystack[after..].starts_with(b"--");
        if line_boundary_ok {
            if idx >= 2 && &haystack[idx - 2..idx] == b"\r\n" {
                return Some((idx - 2, idx));
            }
            if idx >= 1 && haystack[idx - 1] == b'\n' {
                return Some((idx - 1, idx));
            }
        }
        search_from = idx + 1;
    }
    None
}

fn parse_multipart(boundary: &str, body: &[u8]) -> Result<Vec<MultipartPart>, String> {
    let delim = format!("--{boundary}");
    let delim_bytes = delim.as_bytes();
    let mut parts = Vec::new();
    let mut pos = if body.starts_with(delim_bytes) {
        0
    } else if let Some((_, d_pos)) = find_next_boundary(body, delim_bytes) {
        d_pos
    } else {
        return Err("multipart body missing opening boundary".to_owned());
    };
    pos += delim_bytes.len();

    loop {
        if body[pos..].starts_with(b"--") {
            break;
        }
        if body[pos..].starts_with(b"\r\n") {
            pos += 2;
        } else if body[pos..].starts_with(b"\n") {
            pos += 1;
        } else {
            return Err("malformed multipart boundary delimiter".into());
        }
        let (part_end, next_delim) = find_next_boundary(&body[pos..], delim_bytes)
            .ok_or_else(|| "multipart body missing closing boundary".to_owned())?;
        let chunk = &body[pos..pos + part_end];
        pos += next_delim + delim_bytes.len();

        let (hdr_bytes, part_body) = if let Some(sep) = find_subslice(chunk, b"\r\n\r\n") {
            (&chunk[..sep], &chunk[sep + 4..])
        } else if let Some(sep) = find_subslice(chunk, b"\n\n") {
            (&chunk[..sep], &chunk[sep + 2..])
        } else {
            return Err("multipart part missing header separator".into());
        };
        let hdr_text = std::str::from_utf8(hdr_bytes)
            .map_err(|_| "multipart headers must be valid UTF-8".to_owned())?;
        let mut name: Option<String> = None;
        let mut filename: Option<String> = None;
        for line in hdr_text.lines() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-disposition") {
                    for attr in v.split(';').skip(1) {
                        if let Some((ak, av)) = attr.split_once('=') {
                            let val = av.trim().trim_matches('"').to_owned();
                            match ak.trim().to_ascii_lowercase().as_str() {
                                "name" => name = Some(val),
                                "filename" => filename = Some(val),
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
        if let Some(name) = name {
            parts.push(MultipartPart {
                name,
                filename,
                body: part_body.to_vec(),
            });
        }
    }
    Ok(parts)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn sanitize_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("batch.jsonl");
    let cleaned: String = base
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(128)
        .collect();
    if cleaned.is_empty() {
        "batch.jsonl".into()
    } else {
        cleaned
    }
}
