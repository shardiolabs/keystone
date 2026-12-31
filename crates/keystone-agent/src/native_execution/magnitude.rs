//! ADR 0061: remote single-model Magnitude on the host agent. The controller
//! sends a frozen deployment document and a leased port; the agent resolves
//! the launch from its own approved document through the shared builder
//! (`keystone_adapters::magnitude::plan_from_effective`) with private `0700`
//! home/config/cache and versioned `--cache-dir` kernel cache directories.
use super::NativeHostExecution;
use crate::{journal::JournalError, session::SessionError};
use keystone_adapters::magnitude::{plan_from_effective, MagnitudeAdapter, PlanInputMagnitude};
use keystone_config::effective::EffectiveDeployment;
use keystone_protocol::execution::SingleLaunchPlan;

impl NativeHostExecution {
    /// ADR 0061 §§5, 9: build the Magnitude launch plan with private `0700`
    /// directories and the version-scoped kernel autotune `--cache-dir`.
    pub(super) fn magnitude_plan(
        &self,
        effective: &EffectiveDeployment,
        plan: &SingleLaunchPlan,
    ) -> Result<PlanInputMagnitude, JournalError> {
        let dirs = self
            .engine_cache
            .as_ref()
            .ok_or(JournalError::Unauthorized)?
            .magnitude_dirs(&effective.profile.build_fingerprint)
            .map_err(|_| JournalError::Unauthorized)?;
        plan_from_effective(
            effective,
            plan.service_port,
            self.engine_log_path(&plan.incarnation)
                .to_string_lossy()
                .into_owned(),
            &dirs,
        )
        .map_err(|_| JournalError::Unauthorized)
    }

    pub(super) fn magnitude_adapter(
        &self,
        effective: &EffectiveDeployment,
        plan: &SingleLaunchPlan,
        served: &str,
    ) -> Result<MagnitudeAdapter, SessionError> {
        let endpoint = format!("http://{}", Self::endpoint(plan))
            .parse()
            .map_err(|_| SessionError)?;
        Ok(MagnitudeAdapter::new(
            endpoint,
            effective.profile.build_fingerprint.clone(),
            served.into(),
        ))
    }
}
