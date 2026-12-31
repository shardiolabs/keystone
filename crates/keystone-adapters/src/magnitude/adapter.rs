//! ADR 0061 §10: the Magnitude adapter. Ready is `/health` (`ready: true`)
//! plus the served name listed in `/v1/models`, verified against the rendered
//! `--served-model` and `--context-tokens` during Initialize, plus a bounded
//! chat probe. Magnitude is restart-only in v1 (no park/restore/reload API)
//! and has no `/metrics` work gauges (drains via Keystone's router gate).
use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use super::args::PlanInputMagnitude;
use super::http::{Http, MemorySnapshot, Read};
use crate::traits::*;

pub struct MagnitudeAdapter {
    endpoint: reqwest::Url,
    fingerprint: String,
    model_id: String,
    http: Http,
    forward: Arc<dyn ChatForward>,
    launch: Option<PlanInputMagnitude>,
    tools: Option<Arc<dyn OwnedProcessLaunch>>,
    claimed: Mutex<Option<(String, String)>>,
}

impl MagnitudeAdapter {
    pub fn new(endpoint: reqwest::Url, fingerprint: String, model_id: String) -> Self {
        Self {
            http: Http::new(endpoint.clone()),
            forward: crate::forward::engine_forwarder(
                endpoint.clone(),
                model_id.clone(),
                None,
                crate::forward::CacheSalt::Refused,
            ),
            endpoint,
            fingerprint,
            model_id,
            launch: None,
            tools: None,
            claimed: Mutex::new(None),
        }
    }

    pub fn with_launch(mut self, launch: PlanInputMagnitude) -> Self {
        self.launch = Some(launch);
        self
    }

    pub fn with_tools(mut self, tools: Arc<dyn OwnedProcessLaunch>) -> Self {
        self.tools = Some(tools);
        self
    }

    /// Configure `cache_salt` handling on this adapter's forwarder (Magnitude
    /// natively partitions prefix KV cache by `cache_salt`, ADR 0061 §8).
    pub fn with_cache_salt(mut self, cache_salt: crate::forward::CacheSalt) -> Self {
        self.forward = crate::forward::engine_forwarder(
            self.endpoint.clone(),
            self.model_id.clone(),
            None,
            cache_salt,
        );
        self
    }

    /// Bounded read of Magnitude's `GET /v1/memory` diagnostic surface.
    pub async fn observe_memory(&self) -> Result<Option<MemorySnapshot>, AdapterError> {
        Ok(match self.http.memory().await? {
            Read::NotYet => None,
            Read::Answer(snapshot) => Some(snapshot),
        })
    }

    pub(super) fn launch_parts(
        &self,
    ) -> Result<(PlanInputMagnitude, Arc<dyn OwnedProcessLaunch>), RuntimeError> {
        match (&self.launch, &self.tools) {
            (Some(launch), Some(tools)) => Ok((launch.clone(), tools.clone())),
            _ => Err(RuntimeError::Unsupported),
        }
    }

    pub(super) fn claim_incarnation(
        &self,
        binding: &str,
        incarnation: &str,
    ) -> Result<(), RuntimeError> {
        let mut claimed = self
            .claimed
            .lock()
            .map_err(|_| RuntimeError::Uncertain("claim poisoned".into()))?;
        if claimed.is_some() {
            return Err(RuntimeError::Unsupported);
        }
        *claimed = Some((binding.to_owned(), incarnation.to_owned()));
        Ok(())
    }

    pub(super) fn http(&self) -> &Http {
        &self.http
    }

    pub(super) fn endpoint(&self) -> &str {
        self.endpoint.as_str()
    }

    pub(super) fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
}

#[async_trait]
impl EngineAdapter for MagnitudeAdapter {
    async fn execute_persisted(
        &self,
        command: &RuntimeCommand,
    ) -> Result<keystone_domain::completion::EffectObservation, RuntimeError> {
        match command.action {
            RuntimeAction::Initialize => super::initialize::initialize(self, command).await,
            // ADR 0061 §10: restart-only in v1; no sleep, release, or reload API.
            _ => Err(RuntimeError::Unsupported),
        }
    }

    async fn inspect(&self, member: &MemberRef) -> Result<EngineState, AdapterError> {
        let phase = match self.check_readiness(member).await? {
            Readiness::Ready => Phase::Ready,
            Readiness::Initializing => Phase::Startup,
        };
        Ok(EngineState {
            phase,
            retained_bytes: 0,
            build_fingerprint: Some(self.fingerprint.clone()),
        })
    }

    async fn render_plan(&self, _plan: &PlanInput) -> Result<RenderedCommand, AdapterError> {
        Err(AdapterError::UnsupportedCapability)
    }

    async fn check_readiness(&self, _member: &MemberRef) -> Result<Readiness, AdapterError> {
        let Read::Answer(health) = self.http.health().await? else {
            return Ok(Readiness::Initializing);
        };
        if !health.ready {
            return Ok(Readiness::Initializing);
        }
        Ok(match self.http.served_model(&self.model_id).await? {
            Read::Answer(true) => Readiness::Ready,
            _ => Readiness::Initializing,
        })
    }

    async fn prepare_park(&self, _member: &MemberRef) -> Result<Quiescence, AdapterError> {
        // ADR 0061 §10: no engine-side idle gauges in v1; never fabricate
        // engine quiescence.
        Ok(Quiescence {
            quiescent: false,
            unproven: None,
        })
    }

    async fn park(
        &self,
        _member: &MemberRef,
        _level: ParkLevel,
    ) -> Result<ParkOutcome, AdapterError> {
        Err(AdapterError::UnsupportedCapability)
    }

    async fn restore(&self, _member: &MemberRef) -> Result<RestoreOutcome, AdapterError> {
        Err(AdapterError::UnsupportedCapability)
    }

    async fn reload_weights(&self, _member: &MemberRef) -> Result<ReloadOutcome, AdapterError> {
        Err(AdapterError::UnsupportedCapability)
    }

    async fn observe_work(&self, _member: &MemberRef) -> Result<WorkObservation, AdapterError> {
        Ok(WorkObservation::Unknown)
    }

    async fn cancel_work(
        &self,
        _member: &MemberRef,
        _req: &RequestRef,
        _ack: bool,
    ) -> Result<CancellationOutcome, AdapterError> {
        // Closing the client connection cancels generation; no engine ack.
        Ok(CancellationOutcome::Uncertain)
    }

    async fn engine_quiescent(&self, _member: &MemberRef, _after_ms: i64) -> bool {
        false
    }

    async fn idle_before_signal(&self, _member: &MemberRef) -> Option<EngineWork> {
        // ADR 0061 §10: no engine idle signal; stop proceeds on Keystone's
        // router-side drain before SIGTERM to the owned process group.
        None
    }
}

#[async_trait]
impl ChatForward for MagnitudeAdapter {
    async fn forward_chat_stream_async(
        &self,
        body: &crate::request::InferenceRequest,
        sink: &mut dyn ChatSink,
    ) -> Result<StreamEnded, AdapterError> {
        self.forward.forward_chat_stream_async(body, sink).await
    }

    async fn forward_chat(
        &self,
        body: &crate::request::InferenceRequest,
    ) -> Result<crate::answer::EngineAnswer, AdapterError> {
        self.forward.forward_chat(body).await
    }

    async fn forward_chat_observed(
        &self,
        body: &crate::request::InferenceRequest,
        observer: &mut dyn ChatSink,
    ) -> Result<crate::answer::EngineAnswer, AdapterError> {
        self.forward.forward_chat_observed(body, observer).await
    }

    async fn forward_chat_stream(
        &self,
        body: &crate::request::InferenceRequest,
        on_chunk: &mut (dyn FnMut(String) + Send),
    ) -> Result<StreamEnded, AdapterError> {
        self.forward.forward_chat_stream(body, on_chunk).await
    }

    async fn complete_probe(
        &self,
        served: &str,
        max_tokens: u32,
        bound: std::time::Duration,
    ) -> Result<crate::completion_probe::ProbeAnswer, AdapterError> {
        self.http.complete_probe(served, max_tokens, bound).await
    }
}
