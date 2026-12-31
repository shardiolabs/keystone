//! ADR 0014 amendment A12/A27 & ADR 0049: kernel compilation as a phase of
//! Start (`building_kernels`).
//!
//! - Watches the engine's owned process group every 500 ms for compiler
//!   workers and build drivers, recording build spans (used to exclude
//!   build-contaminated startup peak samples under A12).
//! - When an ADR 0049 [`BuildPhaseConfig`] is scoped via [`scope_build_phase`],
//!   runs the deterministic dual-clock [`KernelBuildTracker`] alongside the
//!   bounded 5 s [`BuildCacheObserver`]: pauses the non-build Initialize/Wake
//!   clock during observed compilation (including the 30 s settle interval),
//!   enforces `no_progress_limit_ms` (`kernel_build_stalled`) and
//!   `build_safety_bound_ms` (`kernel_build_timeout`), emits live
//!   [`StartupObservation`] updates (immediate on phase change, coalesced ≤1/s
//!   on scalar progress), and invokes periodic 30 s / phase-change checkpoints.
//! - Without a scoped [`BuildPhaseConfig`] (legacy hosts/commands or native
//!   compiled engines), preserves exact legacy single-deadline behavior.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use keystone_domain::completion::{KernelBuild, ProcessIdentity};
use keystone_domain::diagnostics::KERNEL_BUILD_TIMEOUT;
use keystone_domain::kernel_build::{
    BudgetExhausted, JobsSource, KernelBuildCheckpoint, KernelBuildPolicy, KernelBuildTracker,
    ProcessPollSample, StartupObservation, StartupPhase, CACHE_SCAN_INTERVAL_MS,
};
use tokio::sync::watch;

use crate::build_cache::{approved_cache_roots, BuildCacheObserver};
use crate::traits::{OwnedProcessLaunch, RuntimeError};

/// How often the group is checked for a compiler (ADR 0049 §1: 500 ms).
pub const BUILD_POLL: Duration = Duration::from_millis(500);

/// The most spans one start reports; later ones extend the last.
const MAX_BUILDS: usize = 64;

/// Minimum interval between coalesced scalar progress observations (ADR 0049 §6).
const SCALAR_EMIT_INTERVAL_MS: i64 = 1_000;

/// Callback receiving live [`StartupObservation`] updates (immediate on phase
/// change, at most once per second on scalar progress).
pub type ObservationSink = Arc<dyn Fn(StartupObservation) + Send + Sync>;

/// Callback persisting 30 s / phase-change [`KernelBuildCheckpoint`] records.
pub type CheckpointSink = Arc<dyn Fn(KernelBuildCheckpoint) + Send + Sync>;

/// ADR 0049 launch-scoped configuration carried into build-aware adapters via
/// [`scope_build_phase`].
#[derive(Clone)]
pub struct BuildPhaseConfig {
    pub operation_id: String,
    pub deployment_id: String,
    pub instance_index: u32,
    pub member_name: String,
    pub generation: i64,
    pub binding_id: String,
    pub policy: KernelBuildPolicy,
    pub recovered_checkpoint: Option<KernelBuildCheckpoint>,
    pub on_observation: Option<ObservationSink>,
    pub on_checkpoint: Option<CheckpointSink>,
    /// Optional explicit compile-job override keys (from deployment/profile env).
    pub explicit_max_jobs: bool,
}

tokio::task_local! {
    static BUILD_PHASE_SCOPE: BuildPhaseConfig;
}

/// Run `fut` with `config` visible to build-aware engine adapters on this task.
pub async fn scope_build_phase<F: Future>(config: BuildPhaseConfig, fut: F) -> F::Output {
    BUILD_PHASE_SCOPE.scope(config, fut).await
}

/// Current task's scoped [`BuildPhaseConfig`], if negotiated for this launch.
pub fn current_build_phase() -> Option<BuildPhaseConfig> {
    BUILD_PHASE_SCOPE.try_with(Clone::clone).ok()
}

/// What the polls saw. A span opens at the last poll that saw no compiler,
/// so it covers a build from before it was first seen, and closes at the
/// first poll that sees none again.
#[derive(Debug, Default)]
struct Spans {
    last_clear_ms: i64,
    open: Option<i64>,
    done: Vec<KernelBuild>,
}

impl Spans {
    fn observe(&mut self, now_ms: i64, building: bool) {
        if building {
            self.open.get_or_insert(self.last_clear_ms);
        } else {
            if let Some(from) = self.open.take() {
                self.push(from, now_ms);
            }
            self.last_clear_ms = now_ms;
        }
    }

    fn push(&mut self, from_ms: i64, until_ms: i64) {
        let full = self.done.len() >= MAX_BUILDS;
        if let Some(last) = self.done.last_mut() {
            if from_ms <= last.until_ms || full {
                last.until_ms = last.until_ms.max(until_ms);
                return;
            }
        }
        self.done.push(KernelBuild { from_ms, until_ms });
    }

    fn finish(&mut self, now_ms: i64) -> Vec<KernelBuild> {
        if let Some(from) = self.open.take() {
            self.push(from, now_ms);
        }
        std::mem::take(&mut self.done)
    }
}

struct PhaseState {
    config: BuildPhaseConfig,
    tracker: KernelBuildTracker,
    last_emit_boottime_ms: i64,
    exhausted_tx: watch::Sender<Option<BudgetExhausted>>,
}

/// Watches one launch's process group from its spawn until its step ends.
/// Dropping it (a step that failed) stops the polling.
pub struct BuildWatch {
    spans: Arc<Mutex<Spans>>,
    phase: Option<Arc<Mutex<PhaseState>>>,
    exhausted_rx: Option<watch::Receiver<Option<BudgetExhausted>>>,
    task: tokio::task::JoinHandle<()>,
    api: Arc<ProcessIdentity>,
}

impl BuildWatch {
    /// Start watching the group `api` leads, polling every [`BUILD_POLL`].
    /// Legacy entrypoint (no ADR 0049 dual-clock phase tracking unless scoped).
    pub fn start(tools: Arc<dyn OwnedProcessLaunch>, api: ProcessIdentity) -> Self {
        Self::every(BUILD_POLL, tools, api)
    }

    /// ADR 0049 entrypoint for vLLM, SGLang, and Python TensorFold launches:
    /// activates dual-clock phase tracking and bounded cache observation when
    /// [`scope_build_phase`] is active on the current task; otherwise preserves
    /// exact legacy behavior.
    pub fn start_for_launch(
        tools: Arc<dyn OwnedProcessLaunch>,
        api: ProcessIdentity,
        rendered_env: &BTreeMap<String, String>,
    ) -> Self {
        Self::start_for_launch_with_roots(tools, api, rendered_env, Vec::new())
    }

    /// ADR 0049 / ADR 0061 §10: as [`Self::start_for_launch`], plus additional
    /// explicit absolute kernel-cache roots (such as Magnitude's `--cache-dir`).
    pub fn start_for_launch_with_roots(
        tools: Arc<dyn OwnedProcessLaunch>,
        api: ProcessIdentity,
        rendered_env: &BTreeMap<String, String>,
        extra_cache_roots: Vec<std::path::PathBuf>,
    ) -> Self {
        match current_build_phase() {
            Some(config) => {
                let jobs = rendered_env
                    .get("MAX_JOBS")
                    .and_then(|v| v.parse::<u32>().ok())
                    .filter(|j| *j > 0);
                let jobs_source = jobs.map(|_| {
                    if config.explicit_max_jobs {
                        JobsSource::Explicit
                    } else {
                        JobsSource::Automatic
                    }
                });
                let mut cache_roots = approved_cache_roots(rendered_env);
                for root in extra_cache_roots {
                    if root.is_absolute() && !cache_roots.contains(&root) {
                        cache_roots.push(root);
                    }
                }
                Self::start_with_policy(
                    BUILD_POLL,
                    tools,
                    api,
                    config,
                    jobs,
                    jobs_source,
                    cache_roots,
                )
            }
            None => Self::start(tools, api),
        }
    }

    /// Explicitly start a dual-clock ADR 0049 watcher with `config` and `poll`
    /// cadence (also used directly by deterministic tests).
    pub fn start_with_policy(
        poll: Duration,
        tools: Arc<dyn OwnedProcessLaunch>,
        api: ProcessIdentity,
        config: BuildPhaseConfig,
        jobs: Option<u32>,
        jobs_source: Option<JobsSource>,
        cache_roots: Vec<std::path::PathBuf>,
    ) -> Self {
        let now_boot = read_boottime_ms();
        let (tracker, recovery_failed) = match config.recovered_checkpoint.as_ref() {
            Some(cp) => match KernelBuildTracker::recover_from_checkpoint(
                cp,
                &api.boot_id,
                now_boot,
                jobs,
                jobs_source,
            ) {
                Ok(t) => (t, None),
                // ADR 0049 §6 (I3): a host reboot or corrupt checkpoint NEVER
                // grants a fresh 8-hour allowance; fail closed immediately so
                // the operation stays uncertain/failed and charged for cleanup.
                Err(_) => (
                    KernelBuildTracker::new(
                        config.policy.clone(),
                        api.boot_id.clone(),
                        now_boot,
                        jobs,
                        jobs_source,
                    ),
                    Some(BudgetExhausted::BuildSafetyBound {
                        build_elapsed_ms: cp.build_elapsed_ms.max(cp.policy.build_safety_bound_ms),
                        bound_ms: cp.policy.build_safety_bound_ms,
                    }),
                ),
            },
            None => (
                KernelBuildTracker::new(
                    config.policy.clone(),
                    api.boot_id.clone(),
                    now_boot,
                    jobs,
                    jobs_source,
                ),
                None,
            ),
        };
        let initial_exhausted = recovery_failed.or_else(|| tracker.exhausted().cloned());
        let (exhausted_tx, exhausted_rx) = watch::channel(initial_exhausted);
        let spans = Arc::new(Mutex::new(Spans {
            last_clear_ms: now_ms(),
            ..Spans::default()
        }));
        let phase_state = Arc::new(Mutex::new(PhaseState {
            config: config.clone(),
            tracker,
            last_emit_boottime_ms: now_boot.saturating_sub(SCALAR_EMIT_INTERVAL_MS),
            exhausted_tx,
        }));
        // Emit initial observation immediately so status reflects `initializing`.
        if let Ok(state) = phase_state.lock() {
            if let Some(sink) = &state.config.on_observation {
                sink(state.tracker.observation(
                    state.config.operation_id.clone(),
                    state.config.deployment_id.clone(),
                    state.config.instance_index,
                    state.config.member_name.clone(),
                    state.config.generation,
                    state.config.binding_id.clone(),
                    Some(api.clone()),
                    now_boot,
                    now_ms(),
                ));
            }
        }
        let shared_spans = spans.clone();
        let shared_phase = phase_state.clone();
        let watched_api = Arc::new(api);
        let api_for_task = watched_api.clone();
        let task = tokio::spawn(async move {
            use std::sync::atomic::{AtomicBool, Ordering};
            struct ClearOnDrop(Arc<AtomicBool>);
            impl Drop for ClearOnDrop {
                fn drop(&mut self) {
                    self.0.store(false, Ordering::Release);
                }
            }

            let cache_timeout = Duration::from_millis(
                keystone_domain::kernel_build::CACHE_SCAN_MAX_DURATION_MS + 500,
            );
            let cache_observer = if cache_roots.is_empty() {
                None
            } else {
                let roots = cache_roots;
                tokio::time::timeout(
                    cache_timeout,
                    tokio::task::spawn_blocking(move || BuildCacheObserver::new(roots)),
                )
                .await
                .ok()
                .and_then(Result::ok)
            };
            let proc_in_flight = Arc::new(AtomicBool::new(false));
            let cache_in_flight = Arc::new(AtomicBool::new(false));
            let mut last_cache_scan_ms = read_boottime_ms().saturating_sub(CACHE_SCAN_INTERVAL_MS);
            loop {
                tokio::time::sleep(poll).await;
                let proc_sample = if proc_in_flight
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    let poll_tools = tools.clone();
                    let poll_api = api_for_task.clone();
                    let flag = proc_in_flight.clone();
                    tokio::time::timeout(
                        Duration::from_secs(2),
                        tokio::task::spawn_blocking(move || {
                            let _guard = ClearOnDrop(flag);
                            poll_tools.observe_compiler_group(&poll_api)
                        }),
                    )
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or(ProcessPollSample::Unknown)
                } else {
                    ProcessPollSample::Unknown
                };
                let now_boot = read_boottime_ms();
                let wall = now_ms();
                let building_now = matches!(
                    &proc_sample,
                    ProcessPollSample::Observed {
                        workers,
                        driver_present,
                        ..
                    } if !workers.is_empty() || *driver_present
                );
                if let Ok(mut spans) = shared_spans.lock() {
                    spans.observe(wall, building_now);
                }
                let need_cache = cache_observer.is_some()
                    && (building_now
                        || shared_phase
                            .lock()
                            .ok()
                            .is_some_and(|s| s.tracker.phase() == StartupPhase::BuildingKernels))
                    && now_boot.saturating_sub(last_cache_scan_ms) >= CACHE_SCAN_INTERVAL_MS;
                // ADR 0049 §2 (I9): bound the cache scan and allow at most one
                // blocking scan in flight so a hung filesystem cannot stall
                // budget enforcement or accumulate blocked threads.
                let cache_sample = if need_cache {
                    last_cache_scan_ms = now_boot;
                    if let Some(obs) = cache_observer.clone() {
                        if cache_in_flight
                            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                            .is_ok()
                        {
                            let flag = cache_in_flight.clone();
                            match tokio::time::timeout(
                                cache_timeout,
                                tokio::task::spawn_blocking(move || {
                                    let _guard = ClearOnDrop(flag);
                                    obs.observe()
                                }),
                            )
                            .await
                            {
                                Ok(Ok(sample)) => Some(sample),
                                _ => Some(keystone_domain::kernel_build::CachePollSample {
                                    status: Some(
                                        keystone_domain::kernel_build::ObservationStatus::Partial,
                                    ),
                                    ..Default::default()
                                }),
                            }
                        } else {
                            Some(keystone_domain::kernel_build::CachePollSample {
                                status: Some(
                                    keystone_domain::kernel_build::ObservationStatus::Partial,
                                ),
                                ..Default::default()
                            })
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };

                let mut emit_obs = None;
                let mut emit_cp = None;
                let mut sink_obs = None;
                let mut sink_cp = None;
                if let Ok(mut state) = shared_phase.lock() {
                    let phase_changed =
                        state
                            .tracker
                            .observe(now_boot, &proc_sample, cache_sample.as_ref());
                    if let Some(exhausted) = state.tracker.exhausted().cloned() {
                        let _ = state.exhausted_tx.send(Some(exhausted));
                    }
                    let should_emit = phase_changed
                        || state.tracker.exhausted().is_some()
                        || now_boot.saturating_sub(state.last_emit_boottime_ms)
                            >= SCALAR_EMIT_INTERVAL_MS;
                    if should_emit {
                        state.last_emit_boottime_ms = now_boot;
                        if let Some(sink) = &state.config.on_observation {
                            sink_obs = Some(sink.clone());
                            emit_obs = Some(state.tracker.observation(
                                state.config.operation_id.clone(),
                                state.config.deployment_id.clone(),
                                state.config.instance_index,
                                state.config.member_name.clone(),
                                state.config.generation,
                                state.config.binding_id.clone(),
                                Some((*api_for_task).clone()),
                                now_boot,
                                wall,
                            ));
                        }
                    }
                    if state.tracker.should_checkpoint(now_boot, phase_changed)
                        || state.tracker.exhausted().is_some()
                    {
                        state.tracker.mark_checkpointed(now_boot);
                        if let Some(sink) = &state.config.on_checkpoint {
                            sink_cp = Some(sink.clone());
                            emit_cp = Some(state.tracker.checkpoint(
                                state.config.operation_id.clone(),
                                state.config.deployment_id.clone(),
                                state.config.instance_index,
                                state.config.member_name.clone(),
                                state.config.binding_id.clone(),
                                now_boot,
                                wall,
                            ));
                        }
                    }
                }
                if let (Some(sink), Some(obs)) = (sink_obs, emit_obs) {
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sink(obs)));
                }
                if let (Some(sink), Some(cp)) = (sink_cp, emit_cp) {
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sink(cp)));
                }
            }
        });
        Self {
            spans,
            phase: Some(phase_state),
            exhausted_rx: Some(exhausted_rx),
            task,
            api: watched_api,
        }
    }

    /// As [`Self::start`], polling every `poll` (legacy single-deadline mode).
    pub fn every(poll: Duration, tools: Arc<dyn OwnedProcessLaunch>, api: ProcessIdentity) -> Self {
        let spans = Arc::new(Mutex::new(Spans {
            last_clear_ms: now_ms(),
            ..Spans::default()
        }));
        let shared = spans.clone();
        let watched_api = Arc::new(api);
        let api = watched_api.clone();
        let task = tokio::spawn(async move {
            loop {
                tokio::time::sleep(poll).await;
                let (tools, api) = (tools.clone(), api.clone());
                // A `/proc` scan, so it runs off the async threads. A failed
                // scan reads as no build: the sample counts, as before A12.
                let building = tokio::task::spawn_blocking(move || tools.building(&api))
                    .await
                    .unwrap_or(false);
                if let Ok(mut spans) = shared.lock() {
                    spans.observe(now_ms(), building);
                }
            }
        });
        Self {
            spans,
            phase: None,
            exhausted_rx: None,
            task,
            api: watched_api,
        }
    }

    /// True when ADR 0049 dual-clock phase tracking is active.
    pub fn phase_aware(&self) -> bool {
        self.phase.is_some()
    }

    /// Current startup phase (defaults to `Initializing` in legacy mode).
    pub fn phase(&self) -> StartupPhase {
        self.phase
            .as_ref()
            .and_then(|p| p.lock().ok().map(|s| s.tracker.phase()))
            .unwrap_or(StartupPhase::Initializing)
    }

    /// Notify tracker that the adapter is entering its protected model-readiness
    /// probe (ADR 0049 §1).
    pub fn enter_checking_readiness(&self) {
        let Some(phase) = &self.phase else {
            return;
        };
        let now_boot = read_boottime_ms();
        let wall = now_ms();
        let mut emit_obs = None;
        let mut sink_obs = None;
        if let Ok(mut state) = phase.lock() {
            let changed = state.tracker.enter_checking_readiness(now_boot);
            if changed {
                if let Some(sink) = &state.config.on_observation {
                    sink_obs = Some(sink.clone());
                    emit_obs = Some(state.tracker.observation(
                        state.config.operation_id.clone(),
                        state.config.deployment_id.clone(),
                        state.config.instance_index,
                        state.config.member_name.clone(),
                        state.config.generation,
                        state.config.binding_id.clone(),
                        Some((*self.api).clone()),
                        now_boot,
                        wall,
                    ));
                }
            }
        }
        if let (Some(sink), Some(obs)) = (sink_obs, emit_obs) {
            sink(obs);
        }
    }

    /// Bound for a single readiness HTTP poll. In phase-aware mode, returns a
    /// healthy slice while `building_kernels` (so non-build time stays paused),
    /// or the remaining non-build budget outside compilation. In legacy mode,
    /// returns `stop_at - now_ms`.
    pub fn poll_budget(&self, legacy_stop_at: i64, now_wall_ms: i64) -> Duration {
        let Some(phase) = &self.phase else {
            return Duration::from_millis(
                u64::try_from(legacy_stop_at.saturating_sub(now_wall_ms)).unwrap_or(0),
            );
        };
        let Ok(state) = phase.lock() else {
            return Duration::from_secs(5);
        };
        if state.tracker.exhausted().is_some() {
            return Duration::ZERO;
        }
        if state.tracker.phase() == StartupPhase::BuildingKernels {
            // While building kernels, cap each HTTP readiness poll cleanly
            // without consuming or clipping at the legacy stop_at deadline.
            let remaining_safety = state
                .tracker
                .policy()
                .build_safety_bound_ms
                .saturating_sub(state.tracker.build_elapsed_ms())
                .max(0);
            Duration::from_millis(u64::try_from(remaining_safety.min(30_000)).unwrap_or(0))
        } else {
            Duration::from_millis(
                u64::try_from(state.tracker.remaining_non_build_ms()).unwrap_or(0),
            )
        }
    }

    /// Check whether the startup attempt has exhausted its budget (phase-aware
    /// dual-clock budgets, or legacy `now_wall_ms >= legacy_stop_at`).
    /// True when the phase-aware watcher is currently in `BuildingKernels`.
    pub fn is_building_kernels(&self) -> bool {
        self.phase.as_ref().is_some_and(|p| {
            p.lock()
                .ok()
                .is_some_and(|s| s.tracker.phase() == StartupPhase::BuildingKernels)
        })
    }

    /// Check whether startup has exceeded its budget.
    pub fn check_budget_or_deadline(
        &self,
        legacy_stop_at: i64,
        now_wall_ms: i64,
        otherwise: &str,
    ) -> Option<RuntimeError> {
        if let Some(phase) = &self.phase {
            if let Some(rx) = &self.exhausted_rx {
                if let Some(ex) = rx.borrow().clone() {
                    return Some(self.exhausted_error(&ex, otherwise));
                }
            }
            if self.task.is_finished() {
                return Some(self.deadline_error(otherwise));
            }
            let exhausted = phase
                .lock()
                .ok()
                .and_then(|s| s.tracker.exhausted().cloned());
            return exhausted.map(|ex| self.exhausted_error(&ex, otherwise));
        }
        if now_wall_ms >= legacy_stop_at {
            Some(self.deadline_error(otherwise))
        } else {
            None
        }
    }

    /// Run a model-readiness probe future bounded by either the dual-clock
    /// ADR 0049 budget tracker (which pauses non-build time if the probe
    /// triggers compilation, e.g. TensorFold's canary) or the legacy
    /// `stop_at - now_ms` deadline.
    pub async fn run_probe<T, F, Fut>(
        &self,
        legacy_stop_at: i64,
        now_wall_ms: i64,
        otherwise: &str,
        make_probe: F,
    ) -> Result<T, RuntimeError>
    where
        F: FnOnce(Duration) -> Fut,
        Fut: Future<Output = T>,
    {
        self.enter_checking_readiness();
        if let Some(mut rx) = self.exhausted_rx.clone() {
            let max_probe_budget = self
                .phase
                .as_ref()
                .and_then(|p| {
                    p.lock()
                        .ok()
                        .map(|s| s.tracker.policy().total_envelope_ms())
                })
                .map(|ms| Duration::from_millis(u64::try_from(ms).unwrap_or(0)))
                .unwrap_or_else(|| Duration::from_secs(600));
            let probe = make_probe(max_probe_budget);
            tokio::pin!(probe);
            let backstop = tokio::time::sleep(max_probe_budget);
            tokio::pin!(backstop);
            loop {
                if let Some(exhausted) = rx.borrow().clone() {
                    return Err(self.exhausted_error(&exhausted, otherwise));
                }
                tokio::select! {
                    biased;
                    answer = &mut probe => return Ok(answer),
                    _ = &mut backstop => return Err(self.deadline_error(otherwise)),
                    changed = rx.changed() => {
                        if changed.is_err() {
                            return Err(self.deadline_error(otherwise));
                        }
                    }
                }
            }
        } else {
            let budget = Duration::from_millis(
                u64::try_from(legacy_stop_at.saturating_sub(now_wall_ms)).unwrap_or(0),
            );
            tokio::time::timeout(budget, make_probe(budget))
                .await
                .map_err(|_| self.deadline_error(otherwise))
        }
    }

    fn exhausted_error(&self, exhausted: &BudgetExhausted, otherwise: &str) -> RuntimeError {
        match exhausted {
            BudgetExhausted::NonBuildTimeout { .. } => {
                RuntimeError::Uncertain(otherwise.to_owned())
            }
            BudgetExhausted::BuildStalled { .. } | BudgetExhausted::BuildSafetyBound { .. } => {
                let reason = exhausted.diagnostic_reason();
                keystone_domain::role_log::notice(
                    keystone_domain::role_log::Level::Warning,
                    &format!(
                        "{reason} (engine pid {}, boot {}, start ticks {})",
                        self.api.pid, self.api.boot_id, self.api.start_ticks
                    ),
                );
                RuntimeError::Uncertain(reason)
            }
        }
    }

    /// SPEC §8.1.1: distinguish a deadline during an observed
    /// build without treating compilation as readiness or releasing ownership.
    /// The watcher sees compiler presence, not completed compilation units.
    pub fn deadline_error(&self, otherwise: &str) -> RuntimeError {
        if let Some(phase) = &self.phase {
            if let Ok(state) = phase.lock() {
                if let Some(exhausted) = state.tracker.exhausted() {
                    return self.exhausted_error(exhausted, otherwise);
                }
            }
        }
        let building_since = self.spans.lock().ok().and_then(|spans| spans.open);
        let reason = match building_since {
            Some(since) => format!(
                "{KERNEL_BUILD_TIMEOUT}: owned compiler processes were observed at the startup bound \
                 (observed interval {}s); Keystone does not remove the engine's kernel cache",
                now_ms().saturating_sub(since) / 1000
            ),
            None => return RuntimeError::Uncertain(otherwise.to_owned()),
        };
        keystone_domain::role_log::notice(
            keystone_domain::role_log::Level::Warning,
            &format!(
                "{reason} (engine pid {}, boot {}, start ticks {})",
                self.api.pid, self.api.boot_id, self.api.start_ticks
            ),
        );
        RuntimeError::Uncertain(reason)
    }

    /// Stop watching and report the builds seen. A build still running is
    /// reported up to now.
    pub fn finish(self) -> Vec<KernelBuild> {
        self.task.abort();
        self.spans
            .lock()
            .map(|mut spans| spans.finish(now_ms()))
            .unwrap_or_default()
    }
}

impl Drop for BuildWatch {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The host's wall clock in Unix milliseconds, the clock its memory samples
/// carry. A clock before the epoch reads as zero.
fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Monotonic `CLOCK_BOOTTIME` in milliseconds (falls back to Unix wall ms only
/// if the syscall fails).
fn read_boottime_ms() -> i64 {
    let mut ts = nix::libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe { nix::libc::clock_gettime(nix::libc::CLOCK_BOOTTIME, &mut ts) };
    if rc == 0 && ts.tv_sec >= 0 && ts.tv_nsec >= 0 {
        let secs: i64 = ts.tv_sec as _;
        let nanos: i64 = ts.tv_nsec as _;
        if let Some(ms) = secs
            .checked_mul(1_000)
            .and_then(|s| s.checked_add(nanos / 1_000_000))
        {
            return ms;
        }
    }
    now_ms()
}

#[cfg(test)]
mod tests {
    use super::*;
    use keystone_domain::kernel_build::{CompilerWorkerSample, WorkerKey};

    fn spans(at: i64) -> Spans {
        Spans {
            last_clear_ms: at,
            ..Spans::default()
        }
    }

    #[test]
    fn a_build_spans_from_the_last_clear_poll_to_the_first_clear_one() {
        let mut s = spans(100);
        s.observe(600, false);
        s.observe(1100, true);
        s.observe(1600, true);
        s.observe(2100, false);
        s.observe(2600, true);
        assert_eq!(
            s.finish(2800),
            [KernelBuild {
                from_ms: 600,
                until_ms: 2800
            }]
        );
        let mut s = spans(0);
        s.observe(500, true);
        s.observe(1000, false);
        s.observe(1500, false);
        s.observe(2000, true);
        assert_eq!(
            s.finish(2200),
            [
                KernelBuild {
                    from_ms: 0,
                    until_ms: 1000
                },
                KernelBuild {
                    from_ms: 1500,
                    until_ms: 2200
                }
            ]
        );
    }

    #[test]
    fn no_build_reports_nothing_and_spans_are_bounded() {
        let mut s = spans(0);
        s.observe(10, false);
        assert!(s.finish(20).is_empty());
        let mut s = spans(0);
        for i in 0..200 {
            let at = 10 * i;
            s.observe(at, i % 3 == 1);
        }
        let done = s.finish(5000);
        assert_eq!(done.len(), MAX_BUILDS);
        assert_eq!(done.last().unwrap().until_ms, 5000);
    }

    struct Building(std::sync::atomic::AtomicBool);
    impl OwnedProcessLaunch for Building {
        fn spawn_durable(
            &self,
            _: &str,
            _: &crate::traits::RenderedCommand,
        ) -> Result<ProcessIdentity, crate::traits::RuntimeError> {
            Err(crate::traits::RuntimeError::Unsupported)
        }
        fn present(&self, _: &ProcessIdentity) -> keystone_domain::completion::Presence {
            keystone_domain::completion::Presence::Alive
        }
        fn observe_group(
            &self,
            _: &ProcessIdentity,
        ) -> Result<Vec<ProcessIdentity>, crate::traits::RuntimeError> {
            Ok(Vec::new())
        }
        fn terminate_owned(
            &self,
            _: &[ProcessIdentity],
            _: Duration,
        ) -> Result<(), crate::traits::RuntimeError> {
            Ok(())
        }
        fn building(&self, _: &ProcessIdentity) -> bool {
            self.0.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[tokio::test]
    async fn the_watch_reports_a_build_it_saw_and_nothing_otherwise() {
        let api = ProcessIdentity {
            role: "api".into(),
            pid: 1,
            boot_id: "boot".into(),
            start_ticks: 1,
        };
        let tool = Arc::new(Building(true.into()));
        let before = now_ms();
        let watch = BuildWatch::every(Duration::from_millis(5), tool.clone(), api.clone());
        tokio::time::sleep(Duration::from_millis(50)).await;
        let message = watch.deadline_error("ordinary deadline").to_string();
        assert!(
            keystone_domain::diagnostics::is_kernel_build_timeout(&message),
            "{message}"
        );
        assert!(message.len() < 256, "{message}");
        tool.0.store(false, std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            watch.deadline_error("ordinary deadline after compilation"),
            crate::traits::RuntimeError::Uncertain("ordinary deadline after compilation".into())
        );
        let builds = watch.finish();
        assert_eq!(builds.len(), 1, "{builds:?}");
        assert!(before <= builds[0].from_ms && builds[0].from_ms < builds[0].until_ms);
        let idle = BuildWatch::every(
            Duration::from_millis(5),
            Arc::new(Building(false.into())),
            api,
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            idle.deadline_error("ordinary deadline"),
            crate::traits::RuntimeError::Uncertain("ordinary deadline".into())
        );
        assert!(idle.finish().is_empty());
    }

    struct AdvancingCompiler(std::sync::atomic::AtomicU64);
    impl OwnedProcessLaunch for AdvancingCompiler {
        fn spawn_durable(
            &self,
            _: &str,
            _: &crate::traits::RenderedCommand,
        ) -> Result<ProcessIdentity, RuntimeError> {
            Err(RuntimeError::Unsupported)
        }
        fn present(&self, _: &ProcessIdentity) -> keystone_domain::completion::Presence {
            keystone_domain::completion::Presence::Alive
        }
        fn observe_group(&self, _: &ProcessIdentity) -> Result<Vec<ProcessIdentity>, RuntimeError> {
            Ok(Vec::new())
        }
        fn terminate_owned(&self, _: &[ProcessIdentity], _: Duration) -> Result<(), RuntimeError> {
            Ok(())
        }
        fn observe_compiler_group(&self, _: &ProcessIdentity) -> ProcessPollSample {
            let ticks = self.0.fetch_add(10, std::sync::atomic::Ordering::SeqCst) + 10;
            ProcessPollSample::Observed {
                workers: vec![CompilerWorkerSample {
                    key: WorkerKey {
                        boot_id: "boot".into(),
                        pid: 99,
                        start_ticks: 10,
                    },
                    cpu_ticks: ticks,
                }],
                driver_present: true,
                compiler_rss_bytes: 2 << 30,
            }
        }
    }

    // T55 (ADR 0049 §§1, 3): phase-aware BuildWatch pauses non-build time
    // while compiler CPU advances, emits live BuildingKernels observations,
    // and does NOT expire at the short legacy non-build deadline.
    #[tokio::test]
    async fn phase_aware_watch_pauses_non_build_clock_and_emits_observations() {
        let api = ProcessIdentity {
            role: "api".into(),
            pid: 42,
            boot_id: "boot".into(),
            start_ticks: 1,
        };
        let seen = Arc::new(Mutex::new(Vec::<StartupObservation>::new()));
        let seen_cb = seen.clone();
        let config = BuildPhaseConfig {
            operation_id: "op-1".into(),
            deployment_id: "dep-1".into(),
            instance_index: 0,
            member_name: String::new(),
            generation: 1,
            binding_id: "bind-1".into(),
            policy: KernelBuildPolicy {
                non_build_budget_ms: 80,
                no_progress_limit_ms: 30_000,
                build_safety_bound_ms: 60_000,
                pool_lease_id: "bl-1".into(),
                group_local_rank_share: 1,
                unresident_pool_committed_bytes: 0,
                explicit_settings: false,
            },
            recovered_checkpoint: None,
            on_observation: Some(Arc::new(move |obs| {
                seen_cb.lock().unwrap().push(obs);
            })),
            on_checkpoint: None,
            explicit_max_jobs: false,
        };
        let watch = BuildWatch::start_with_policy(
            Duration::from_millis(10),
            Arc::new(AdvancingCompiler(0.into())),
            api,
            config,
            Some(5),
            Some(JobsSource::Automatic),
            vec![],
        );
        // Sleep 150ms > non_build_budget_ms (80ms) while compiler CPU advances.
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(watch.phase(), StartupPhase::BuildingKernels);
        assert!(watch
            .check_budget_or_deadline(0, now_ms(), "should stay paused")
            .is_none());
        let recorded = seen.lock().unwrap();
        assert!(recorded
            .iter()
            .any(|o| o.phase == StartupPhase::BuildingKernels && o.jobs == Some(5)));
        let _ = watch.finish();
    }

    // T55 (ADR 0049 §6, I3): a checkpoint from a different boot fails closed
    // immediately instead of granting a fresh 8h build allowance.
    #[tokio::test]
    async fn rebooted_checkpoint_fails_closed_immediately() {
        let api = ProcessIdentity {
            role: "api".into(),
            pid: 42,
            boot_id: "boot-current".into(),
            start_ticks: 1,
        };
        let policy = KernelBuildPolicy {
            non_build_budget_ms: 60_000,
            no_progress_limit_ms: 600_000,
            build_safety_bound_ms: 28_800_000,
            pool_lease_id: "bl-1".into(),
            group_local_rank_share: 1,
            unresident_pool_committed_bytes: 0,
            explicit_settings: false,
        };
        let stale_cp = KernelBuildCheckpoint {
            operation_id: "op-reboot".into(),
            deployment_id: "dep-1".into(),
            instance_index: 0,
            member_name: String::new(),
            binding_id: "bind-1".into(),
            pool_lease_id: "bl-1".into(),
            policy: policy.clone(),
            boot_id: "boot-previous-before-reboot".into(),
            boottime_ms: 50_000,
            build_elapsed_ms: 10_000,
            non_build_elapsed_ms: 5_000,
            last_progress_boottime_ms: 50_000,
            last_phase: StartupPhase::BuildingKernels,
            terminal_cause: None,
            updated_at_ms: 1_000_000,
        };
        let config = BuildPhaseConfig {
            operation_id: "op-reboot".into(),
            deployment_id: "dep-1".into(),
            instance_index: 0,
            member_name: String::new(),
            generation: 1,
            binding_id: "bind-1".into(),
            policy,
            recovered_checkpoint: Some(stale_cp),
            on_observation: None,
            on_checkpoint: None,
            explicit_max_jobs: false,
        };
        let watch = BuildWatch::start_with_policy(
            Duration::from_millis(20),
            Arc::new(AdvancingCompiler(0.into())),
            api,
            config,
            Some(2),
            Some(JobsSource::Automatic),
            vec![],
        );
        let err = watch
            .check_budget_or_deadline(i64::MAX, now_ms(), "ordinary")
            .expect("rebooted checkpoint must fail closed immediately");
        assert!(
            keystone_domain::diagnostics::is_kernel_build_timeout(&err.to_string()),
            "expected kernel_build_timeout fail-closed error, got {err}"
        );
        let _ = watch.finish();
    }
}
