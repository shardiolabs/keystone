//! ADR 0061 §10: bounded reads of `magnitude-engine`'s `/health`,
//! `/v1/models`, and `/v1/memory` on its loopback listener (no key).
use std::time::Duration;

use crate::traits::AdapterError;

/// A read of `magnitude-engine`'s own surfaces must finish within this.
pub const READ_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_BODY: usize = 4 * 1024 * 1024;

/// Parsed response of `GET /health`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Health {
    pub ready: bool,
    pub model: Option<String>,
    pub context_tokens: Option<u64>,
    pub drafting: Option<String>,
}

/// Bounded JSON snapshot of `GET /v1/memory`.
#[derive(Debug, Clone, PartialEq)]
pub struct MemorySnapshot {
    pub raw: serde_json::Value,
}

pub(crate) struct Http {
    base: reqwest::Url,
    client: reqwest::Client,
}

pub(crate) enum Read<T> {
    /// Not listening yet, or answering 503 while loading/autotuning.
    NotYet,
    Answer(T),
}

impl Http {
    pub(crate) fn new(base: reqwest::Url) -> Self {
        Self {
            base,
            client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .timeout(READ_TIMEOUT)
                .build()
                .expect("static client configuration"),
        }
    }

    async fn body(&self, path: &str) -> Result<Read<Vec<u8>>, AdapterError> {
        let url = self
            .base
            .join(path)
            .map_err(|_| AdapterError::Uncertain("bad engine URL".into()))?;
        let mut response = match self.client.get(url).send().await {
            Ok(response) => response,
            Err(error) if error.is_connect() => return Ok(Read::NotYet),
            Err(_) => return Err(AdapterError::Uncertain(format!("{path} did not answer"))),
        };
        if response.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE {
            return Ok(Read::NotYet);
        }
        if !response.status().is_success() {
            return Err(AdapterError::Uncertain(format!(
                "{path} answered {}",
                response.status()
            )));
        }
        let too_large = || AdapterError::Uncertain(format!("{path} body too large"));
        if response
            .content_length()
            .is_some_and(|length| length > MAX_BODY as u64)
        {
            return Err(too_large());
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| AdapterError::Uncertain(format!("{path} body unreadable")))?
        {
            if bytes.len() + chunk.len() > MAX_BODY {
                return Err(too_large());
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(Read::Answer(bytes))
    }

    async fn json(&self, path: &str) -> Result<Read<serde_json::Value>, AdapterError> {
        Ok(match self.body(path).await? {
            Read::NotYet => Read::NotYet,
            Read::Answer(bytes) => Read::Answer(
                serde_json::from_slice(&bytes)
                    .map_err(|_| AdapterError::Uncertain(format!("{path} is not JSON")))?,
            ),
        })
    }

    /// `GET /health`: `{"model": ..., "context_tokens": ..., "ready": true}`.
    pub(crate) async fn health(&self) -> Result<Read<Health>, AdapterError> {
        Ok(match self.json("/health").await? {
            Read::NotYet => Read::NotYet,
            Read::Answer(body) => Read::Answer(Health {
                ready: body["ready"].as_bool().unwrap_or(false),
                model: body["model"].as_str().map(str::to_owned),
                context_tokens: body["context_tokens"].as_u64(),
                drafting: body["drafting"]["method"]
                    .as_str()
                    .or_else(|| body["drafting"].as_str())
                    .map(str::to_owned),
            }),
        })
    }

    /// `GET /v1/models`: whether `data[]` lists `served`.
    pub(crate) async fn served_model(&self, served: &str) -> Result<Read<bool>, AdapterError> {
        Ok(match self.json("/v1/models").await? {
            Read::NotYet => Read::NotYet,
            Read::Answer(body) => Read::Answer(
                body["data"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|model| model["id"].as_str() == Some(served)),
            ),
        })
    }

    /// `GET /v1/memory`: bounded memory observation snapshot (`engine.observe()`).
    pub(crate) async fn memory(&self) -> Result<Read<MemorySnapshot>, AdapterError> {
        Ok(match self.json("/v1/memory").await? {
            Read::NotYet => Read::NotYet,
            Read::Answer(raw) => Read::Answer(MemorySnapshot { raw }),
        })
    }

    /// Completion probe fallback (Magnitude primarily serves chat completions).
    pub(crate) async fn complete_probe(
        &self,
        served: &str,
        max_tokens: u32,
        bound: Duration,
    ) -> Result<crate::completion_probe::ProbeAnswer, AdapterError> {
        use crate::completion_probe as probe;
        let url = self
            .base
            .join(probe::OPENAI_PATH)
            .map_err(|_| AdapterError::Uncertain("bad engine URL".into()))?;
        let answer = probe::post(
            &self.client,
            url,
            None,
            &probe::openai_request(served, max_tokens),
            bound,
        )
        .await?;
        probe::openai_answer(&answer)
    }
}
