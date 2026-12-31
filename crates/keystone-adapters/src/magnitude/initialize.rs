//! ADR 0061 §10: the Magnitude Initialize step: render, spawn through the
//! director's tool, observe NVRTC autotune via ADR 0049 `BuildWatch`, wait for
//! `/health` (`ready: true`) and `/v1/models`, verify rendered `--served-model`
//! and `--context-tokens`, run one bounded chat probe, and report the owned
//! process group.
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::json;

use keystone_domain::completion::{EffectObservation, ExecutionIdentities, Milestone, Presence};

use super::{
    adapter::MagnitudeAdapter,
    args::{engine_environment, render_command, PlanInputMagnitude},
    http::Read,
};
use crate::traits::{EngineAdapter, MemberRef, Readiness, RuntimeCommand, RuntimeError};
use crate::vllm::args::redact_text;

const READINESS_POLL: Duration = Duration::from_millis(500);
const BUILDER_MARGIN_MS: i64 = 2_000;

/// Prefix of the failure when `magnitude-engine` reports a different served
/// model or context length than Keystone rendered.
pub const EFFECTIVE_ARGS_MISMATCH: &str = "effective_args_mismatch";

fn now_ms() -> Result<i64, RuntimeError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| RuntimeError::Uncertain("system clock is before the epoch".into()))
        .map(|d| d.as_millis() as i64)
}

pub(super) async fn initialize(
    adapter: &MagnitudeAdapter,
    command: &RuntimeCommand,
) -> Result<EffectObservation, RuntimeError> {
    let context = &command.context;
    let (plan, tools) = adapter.launch_parts()?;
    if !matches!(
        context.launch_settings,
        Some(keystone_domain::launch::LaunchSettings::Magnitude(_))
    ) || !matches!(context.identities, ExecutionIdentities::OwnedLaunch)
    {
        return Err(RuntimeError::Unsupported);
    }
    adapter.claim_incarnation(&context.binding_id, &context.incarnation)?;
    let mut cmd =
        render_command(&plan).map_err(|e| RuntimeError::Uncertain(format!("render: {e}")))?;
    cmd.env = engine_environment(
        &cmd.env,
        &plan,
        &|name| std::env::var(name).ok(),
        crate::engine_telemetry::host_setting(),
    );
    let launch_env = cmd.env.clone();
    let incarnation = context.incarnation.clone();
    let spawn_tools = tools.clone();
    let api = tokio::task::spawn_blocking(move || spawn_tools.spawn_durable(&incarnation, &cmd))
        .await
        .map_err(|_| RuntimeError::Uncertain("spawn task failed".into()))??;

    // ADR 0049 / ADR 0061 §10: observe `magnitude-engine --worker` and writes
    // under the versioned `--cache-dir` during cold NVRTC autotune.
    let builds = crate::kernel_builds::BuildWatch::start_for_launch_with_roots(
        tools.clone(),
        api.clone(),
        &launch_env,
        vec![PathBuf::from(&plan.kernel_cache_dir)],
    );

    let stop_at = context.deadline_ms.saturating_sub(BUILDER_MARGIN_MS);
    let member = MemberRef {
        deployment_id: context.token.deployment_id.clone(),
        member_id: context.binding_id.clone(),
    };
    loop {
        match adapter.check_readiness(&member).await {
            Ok(Readiness::Ready) => break,
            Ok(Readiness::Initializing) => {}
            Err(e) => {
                return Err(RuntimeError::Uncertain(redact_text(&format!(
                    "readiness: {e}"
                ))))
            }
        }
        let presence_tools = tools.clone();
        let watched = api.clone();
        match tokio::task::spawn_blocking(move || presence_tools.present(&watched))
            .await
            .map_err(|_| RuntimeError::Uncertain("presence task failed".into()))?
        {
            Presence::Alive => {}
            Presence::Gone => {
                let tail = crate::launch_failure::log_tail(plan.engine_log.as_deref());
                return Err(RuntimeError::LaunchFailed(format!(
                    "{}; log tail:\n{tail}",
                    crate::launch_failure::log_summary_with_cuda(
                        plan.engine_log.as_deref(),
                        &tail,
                        None,
                        true,
                    )
                )));
            }
            Presence::Unknown => {
                return Err(RuntimeError::Uncertain(
                    "engine presence could not be established during readiness".into(),
                ))
            }
        }
        if let Some(err) = builds.check_budget_or_deadline(
            stop_at,
            now_ms()?,
            "readiness deadline reached with the engine alive",
        ) {
            return Err(err);
        }
        tokio::time::sleep(READINESS_POLL).await;
    }

    verify_rendered(adapter, &plan).await?;

    let body = json!({
        "model": plan.served_model_name,
        "messages": [{"role": "user", "content": "Say ready."}],
        "max_tokens": 8,
        "temperature": 0,
    });
    let answer = builds
        .run_probe(
            stop_at,
            now_ms()?,
            "probe deadline reached with the engine alive",
            |probe_budget| async move {
                crate::forward::startup_probe(adapter, &body.into(), probe_budget)
                    .await
                    .ok_or_else(|| {
                        crate::traits::AdapterError::Uncertain(
                            "probe deadline reached with the engine alive".into(),
                        )
                    })?
            },
        )
        .await?
        .map_err(|e| {
            RuntimeError::Uncertain(redact_text(&format!(
                "engine listed the model but did not answer: {e}"
            )))
        })?;
    if !crate::forward::probe_answered(&answer) {
        return Err(RuntimeError::Uncertain(
            "engine answered with empty content".into(),
        ));
    }

    let group_tools = tools.clone();
    let led_by = api.clone();
    let identities = tokio::task::spawn_blocking(move || group_tools.observe_group(&led_by))
        .await
        .map_err(|_| RuntimeError::Uncertain("group task failed".into()))??;
    if identities.first().map(|i| i.role.as_str()) != Some("api") {
        return Err(RuntimeError::Uncertain(
            "engine group has no API process".into(),
        ));
    }

    Ok(EffectObservation {
        token: context.token.clone(),
        binding_id: context.binding_id.clone(),
        incarnation: context.incarnation.clone(),
        identities,
        observed_at_ms: now_ms()?,
        receipt: format!(
            "magnitude {} ready on {}; health verified; probe answered",
            adapter.fingerprint(),
            adapter.endpoint()
        ),
        facts: vec![
            Milestone::AllocationsRestored,
            Milestone::WeightsUsable,
            Milestone::CacheValid,
            Milestone::ModelUsable,
        ],
        kernel_builds: builds.finish(),
        extraction_probe: None,
        // ADR 0061 §8: Magnitude natively partitions prefix KV cache by `cache_salt`.
        cache_salt_supported: true,
    })
}

/// Verify `/health` reports the rendered served model name and context length.
async fn verify_rendered(
    adapter: &MagnitudeAdapter,
    plan: &PlanInputMagnitude,
) -> Result<(), RuntimeError> {
    let mismatch = |what: String| {
        RuntimeError::Uncertain(format!(
            "{EFFECTIVE_ARGS_MISMATCH}: magnitude-engine reports {what}"
        ))
    };
    let unread =
        |e: crate::traits::AdapterError| RuntimeError::Uncertain(redact_text(&format!("{e}")));
    let Read::Answer(health) = adapter.http().health().await.map_err(unread)? else {
        return Err(mismatch("no /health".into()));
    };
    if !health.ready {
        return Err(mismatch("ready: false".into()));
    }
    if health.model.as_deref() != Some(plan.served_model_name.as_str()) {
        return Err(mismatch(format!(
            "model {:?}, keystone rendered --served-model {}",
            health.model, plan.served_model_name
        )));
    }
    if health.context_tokens != Some(u64::from(plan.context_length)) {
        return Err(mismatch(format!(
            "context_tokens {:?}, keystone rendered --context-tokens {}",
            health.context_tokens, plan.context_length
        )));
    }
    Ok(())
}
