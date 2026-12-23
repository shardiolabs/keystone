//! ADR 0053 §8: SSRF-hardened, opt-in asynchronous webhook delivery for
//! completed, failed, or cancelled video generation jobs.
//!
//! Delivery runs strictly AFTER the GPU lease has been released and never
//! carries video bytes, prompts, or inference credentials.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use keystone_config::videos::{
    load_signing_secret_file, sign_callback_payload, validate_callback_url, validate_resolved_ip,
    VideoCallbacksPolicy,
};
use keystone_store::video_jobs::{CallbackStatus, VideoJobRow};
use keystone_store::Store;

/// ADR 0053 §8: fixed public error descriptions for video job failure codes.
/// Never relay raw engine diagnostics or internal lifecycle terms into
/// outbound webhooks or UI status banners.
pub fn public_video_error_message(code: &str) -> &'static str {
    match code {
        "activation_failed" => "video deployment failed to start",
        "lease_refused" | "capacity_blocked" => {
            "video deployment could not accept the request right now"
        }
        "engine_unavailable" => "video engine endpoint is not available",
        "video_job_timeout" => "video generation exceeded the job timeout",
        "controller_restarted" => "video job was interrupted by a controller restart",
        "artifact_too_large" => "generated video exceeded the configured artifact size limit",
        "engine_rejected" => "video engine rejected the request",
        "engine_error" => "video engine reported a generation failure",
        "internal" => "internal error while processing the video job",
        _ => "video generation failed",
    }
}

/// Status-only callback event delivered when a video job reaches a terminal state.
#[derive(Debug, Clone)]
pub struct CallbackEvent {
    pub job_id: String,
    pub model: String,
    pub status: String,
    pub progress: Option<u8>,
    pub created_at_secs: i64,
    pub completed_at_secs: Option<i64>,
    pub expires_at_secs: Option<i64>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub callback_url: String,
}

impl CallbackEvent {
    pub fn from_row(row: &VideoJobRow) -> Option<Self> {
        let callback_url = row.callback_url.clone()?;
        Some(Self {
            job_id: row.id.clone(),
            model: row.model.clone(),
            status: row.status.as_str().to_owned(),
            progress: row.progress,
            created_at_secs: row.created_at_ms / 1000,
            completed_at_secs: row.completed_at_ms.map(|ms| ms / 1000),
            expires_at_secs: row.expires_at_ms.map(|ms| ms / 1000),
            error_code: row.error_code.clone(),
            error_message: row.error_message.clone(),
            callback_url,
        })
    }

    fn payload_bytes(&self) -> Vec<u8> {
        let error = match &self.error_code {
            Some(code) => serde_json::json!({
                "code": code,
                "message": public_video_error_message(code),
            }),
            None => serde_json::Value::Null,
        };
        let event_name = format!("video.{}", self.status);
        let body = serde_json::json!({
            "event": event_name,
            "id": self.job_id,
            "job_id": self.job_id,
            "object": "video",
            "model": self.model,
            "status": self.status,
            "progress": self.progress,
            "created_at": self.created_at_secs,
            "completed_at": self.completed_at_secs,
            "expires_at": self.expires_at_secs,
            "error": error,
        });
        serde_json::to_vec(&body).unwrap_or_default()
    }
}

/// Deliver an arbitrary status-only JSON callback payload using the exact
/// SSRF-hardened, DNS-pinned, HMAC-signed egress policy. Invokes `on_update`
/// after each retryable failure and on terminal delivery outcome.
pub(crate) async fn deliver_raw<F>(
    policy: VideoCallbacksPolicy,
    signing_secret: Option<String>,
    callback_url: String,
    body: Vec<u8>,
    backoff_base: Duration,
    mut on_update: F,
) where
    F: FnMut(CallbackStatus, u32, Option<u16>) + Send,
{
    let validated = match validate_callback_url(&callback_url, &policy) {
        Ok(v) => v,
        Err(_) => {
            on_update(CallbackStatus::Failed, 1, None);
            return;
        }
    };
    let Ok(url) = reqwest::Url::parse(&validated.raw) else {
        on_update(CallbackStatus::Failed, 1, None);
        return;
    };
    let resolved_secret = if let Some(secret) = signing_secret.filter(|s| !s.is_empty()) {
        Some(secret)
    } else if let Some(path) = policy.signing_secret_file.as_deref() {
        match load_signing_secret_file(path) {
            Ok(secret) => Some(secret),
            Err(_) => {
                on_update(CallbackStatus::Failed, 1, None);
                return;
            }
        }
    } else {
        None
    };

    let max_attempts = policy.max_attempts.max(1);
    let timeout = Duration::from_secs(policy.timeout_seconds.max(1));
    let mut last_status_code: Option<u16> = None;

    for attempt in 1..=max_attempts {
        match send_once(
            &url,
            &validated.host,
            validated.port,
            &policy,
            resolved_secret.as_deref(),
            &body,
            timeout,
        )
        .await
        {
            Ok(code) => {
                on_update(CallbackStatus::Delivered, attempt, Some(code));
                return;
            }
            Err(status_code) => {
                last_status_code = status_code;
                if attempt < max_attempts {
                    on_update(CallbackStatus::Pending, attempt, last_status_code);
                    let shift = (attempt - 1).min(5);
                    let delay = backoff_base.saturating_mul(1u32 << shift);
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }

    on_update(CallbackStatus::Failed, max_attempts, last_status_code);
}

/// Deliver a terminal job callback asynchronously with DNS-pinned IP validation,
/// no redirects, bounded timeout, optional HMAC-SHA256 signature, and bounded
/// retries. Updates the job's `callback_status` in SQLite.
pub async fn deliver(
    store: Arc<Mutex<Store>>,
    policy: VideoCallbacksPolicy,
    signing_secret: Option<String>,
    event: CallbackEvent,
    backoff_base: Duration,
) {
    let job_id = event.job_id.clone();
    let callback_url = event.callback_url.clone();
    let body = event.payload_bytes();
    deliver_raw(
        policy,
        signing_secret,
        callback_url,
        body,
        backoff_base,
        |status, attempts, code| {
            record_status(&store, &job_id, status, attempts, code);
        },
    )
    .await;
}

async fn send_once(
    url: &reqwest::Url,
    host: &str,
    port: u16,
    policy: &VideoCallbacksPolicy,
    signing_secret: Option<&str>,
    body: &[u8],
    timeout: Duration,
) -> Result<u16, Option<u16>> {
    let pinned_addr = resolve_and_validate(host, port, policy)
        .await
        .map_err(|_| None)?;
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(timeout);
    let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    if unbracketed.parse::<IpAddr>().is_err() {
        builder = builder.resolve(host, pinned_addr);
    }
    let client = builder.build().map_err(|_| None)?;

    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mut req = client
        .post(url.clone())
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header("X-Keystone-Timestamp", timestamp.to_string())
        .body(body.to_vec());
    if let Some(secret) = signing_secret.filter(|s| !s.is_empty()) {
        let sig = sign_callback_payload(secret.as_bytes(), timestamp, body);
        req = req.header("X-Keystone-Signature", sig);
    }

    let resp = req.send().await.map_err(|_| None)?;
    let status = resp.status();
    if status.is_success() {
        Ok(status.as_u16())
    } else {
        Err(Some(status.as_u16()))
    }
}

async fn resolve_and_validate(
    host: &str,
    port: u16,
    policy: &VideoCallbacksPolicy,
) -> Result<SocketAddr, String> {
    let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        validate_resolved_ip(ip, policy).map_err(|r| r.message())?;
        return Ok(SocketAddr::new(ip, port));
    }
    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("DNS resolution failed for callback host `{host}`: {e}"))?
        .collect();
    if resolved.is_empty() {
        return Err(format!(
            "DNS returned no addresses for callback host `{host}`"
        ));
    }
    for addr in &resolved {
        validate_resolved_ip(addr.ip(), policy).map_err(|r| r.message())?;
    }
    Ok(resolved[0])
}

fn record_status(
    store: &Arc<Mutex<Store>>,
    job_id: &str,
    status: CallbackStatus,
    attempts: u32,
    last_status_code: Option<u16>,
) {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    if let Ok(guard) = store.lock() {
        let _ =
            guard.update_video_callback_status(job_id, status, attempts, last_status_code, now_ms);
    }
}
