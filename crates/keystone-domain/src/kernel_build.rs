//! ADR 0049: kernel compilation as a phase of Start (`building_kernels`).
//!
//! Pure domain types, constants, validation bounds, and the deterministic
//! dual-clock phase tracker shared by standalone, server, host agent, router,
//! management status, desktop projection, and CLI surfaces.
//!
//! Governing spec requirements: SPEC §§6, 7.2–7.3, 8.1.1, 10, 13.2–13.3, 14,
//! 15, 17; ADR 0049 §§1–8.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::completion::ProcessIdentity;
use crate::diagnostics::{KERNEL_BUILD_POOL_BUSY, KERNEL_BUILD_STALLED, KERNEL_BUILD_TIMEOUT};

/// ADR 0049 §6: negotiated capability for kernel build phase reporting and
/// separate non-build / cumulative-build / inactivity budgets. Requires
/// `stop_during_initialize` on the peer.
pub const KERNEL_BUILD_PHASE_CAPABILITY: &str = "kernel_build_phase_v1";

/// ADR 0049 §3: default cumulative build safety bound (8 hours).
pub const DEFAULT_KERNEL_BUILD_MS: i64 = 8 * 3_600_000;
/// ADR 0049 §3: default build inactivity limit (10 minutes).
pub const DEFAULT_KERNEL_BUILD_NO_PROGRESS_MS: i64 = 10 * 60_000;
/// ADR 0049 §3: default host ceiling for `timeouts.kernel_build` (24 hours).
pub const DEFAULT_HOST_MAX_DURATION_MS: i64 = 24 * 3_600_000;
/// ADR 0049 §3: default host ceiling for `timeouts.kernel_build_no_progress` (1 hour).
pub const DEFAULT_HOST_MAX_NO_PROGRESS_MS: i64 = 3_600_000;
/// ADR 0049 §3: minimum finite duration for build no-progress and host ceilings (30 s).
pub const MIN_KERNEL_BUILD_NO_PROGRESS_MS: i64 = 30_000;

/// ADR 0049 §1: continuous compiler-free settle interval before leaving
/// `building_kernels` back to non-build startup (30 s).
pub const BUILD_SETTLE_INTERVAL_MS: i64 = 30_000;
/// ADR 0049 §1: process-group polling cadence (500 ms).
pub const BUILD_POLL_INTERVAL_MS: i64 = 500;
/// ADR 0049 §2: minimum interval between bounded cache scans (5 s).
pub const CACHE_SCAN_INTERVAL_MS: i64 = 5_000;
/// ADR 0049 §2: maximum filesystem entries walked in one cache observation.
pub const CACHE_SCAN_MAX_ENTRIES: usize = 50_000;
/// ADR 0049 §2: maximum metadata bytes read in one cache observation (8 MiB).
pub const CACHE_SCAN_MAX_METADATA_BYTES: usize = 8 * 1024 * 1024;
/// ADR 0049 §2: maximum wall time for one cache observation (2 s).
pub const CACHE_SCAN_MAX_DURATION_MS: u64 = 2_000;
/// ADR 0049 §6: bounded periodic durable checkpoint interval (30 s).
pub const CHECKPOINT_INTERVAL_MS: i64 = 30_000;
/// ADR 0049 §3: Retry-After polling hint (seconds) for HTTP 503 `model_building_kernels`.
pub const BUILDING_RETRY_AFTER_SECS: u32 = 5;
/// ADR 0049 §3: exact message for HTTP 503 `model_building_kernels`.
pub const BUILDING_HTTP_MESSAGE: &str =
    "The model is building kernels. The start is still running.";
/// ADR 0049 §6: maximum live startup observation age before status marks it stale (15 s).
pub const OBSERVATION_STALE_AFTER_MS: i64 = 15_000;

/// ADR 0049 §1: named startup sub-state exposed separately from lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupPhase {
    Initializing,
    BuildingKernels,
    CheckingReadiness,
    WaitingForBuildSlot,
}

impl StartupPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Initializing => "initializing",
            Self::BuildingKernels => "building_kernels",
            Self::CheckingReadiness => "checking_readiness",
            Self::WaitingForBuildSlot => "waiting_for_build_slot",
        }
    }

    pub const fn display_label(self) -> &'static str {
        match self {
            Self::Initializing => "initializing",
            Self::BuildingKernels => "building kernels",
            Self::CheckingReadiness => "checking readiness",
            Self::WaitingForBuildSlot => "waiting for build slot",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "initializing" => Some(Self::Initializing),
            "building_kernels" => Some(Self::BuildingKernels),
            "checking_readiness" => Some(Self::CheckingReadiness),
            "waiting_for_build_slot" => Some(Self::WaitingForBuildSlot),
            _ => None,
        }
    }
}

/// ADR 0049 §5: where the launch's compile-job count came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobsSource {
    Automatic,
    Explicit,
}

impl JobsSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Automatic => "automatic",
            Self::Explicit => "explicit",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "automatic" => Some(Self::Automatic),
            "explicit" => Some(Self::Explicit),
            _ => None,
        }
    }
}

/// ADR 0049 §2: completeness / freshness state of a build observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationStatus {
    Available,
    Partial,
    Unavailable,
    Stale,
}

impl ObservationStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Partial => "partial",
            Self::Unavailable => "unavailable",
            Self::Stale => "stale",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "available" => Some(Self::Available),
            "partial" => Some(Self::Partial),
            "unavailable" => Some(Self::Unavailable),
            "stale" => Some(Self::Stale),
            _ => None,
        }
    }
}

/// ADR 0049 §2: evidence status for engine kernel-cache reuse.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheReuseStatus {
    Verified,
    #[default]
    Unverified,
    Unavailable,
}

impl CacheReuseStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Unverified => "unverified",
            Self::Unavailable => "unavailable",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "verified" => Some(Self::Verified),
            "unverified" => Some(Self::Unverified),
            "unavailable" => Some(Self::Unavailable),
            _ => None,
        }
    }
}

/// ADR 0049 §2: distinct unit classification for completed build targets so an
/// object file and its linked shared library are never conflated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BuildUnitKind {
    CompileTarget,
    LinkedExtension,
    Cubin,
    Object,
}

impl BuildUnitKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CompileTarget => "compile_target",
            Self::LinkedExtension => "linked_extension",
            Self::Cubin => "cubin",
            Self::Object => "object",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "compile_target" => Some(Self::CompileTarget),
            "linked_extension" => Some(Self::LinkedExtension),
            "cubin" => Some(Self::Cubin),
            "object" => Some(Self::Object),
            _ => None,
        }
    }
}

/// ADR 0049 §§3, 6: the frozen build-phase timing and slot policy accepted for
/// one start or respawning wake attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelBuildPolicy {
    /// Original resolved Initialize/Wake non-build allowance in milliseconds.
    pub non_build_budget_ms: i64,
    /// Inactivity stall bound while in `building_kernels` (default 10m).
    pub no_progress_limit_ms: i64,
    /// Absolute cumulative build safety bound per attempt (default 8h).
    pub build_safety_bound_ms: i64,
    /// Physical compiler-memory pool lease identity held for this attempt.
    pub pool_lease_id: String,
    /// Number of local ranks sharing this host's physical build pool (>= 1).
    pub group_local_rank_share: u32,
    /// Unresident memory bytes committed to other owners on the same pool.
    pub unresident_pool_committed_bytes: u64,
    /// True when the deployment explicitly declared `timeouts.kernel_build` or
    /// `timeouts.kernel_build_no_progress`, requiring `kernel_build_phase_v1`
    /// rather than legacy fallback on an older host.
    #[serde(default)]
    pub explicit_settings: bool,
}

impl KernelBuildPolicy {
    /// Validate invariants from ADR 0049 §3: all durations positive finite,
    /// `no_progress >= 30s`, `no_progress <= build_safety_bound`.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.non_build_budget_ms <= 0 {
            return Err("non_build_budget_ms must be positive");
        }
        if self.no_progress_limit_ms < MIN_KERNEL_BUILD_NO_PROGRESS_MS {
            return Err("no_progress_limit_ms must be at least 30s");
        }
        if self.build_safety_bound_ms < self.no_progress_limit_ms {
            return Err("build_safety_bound_ms must be at least no_progress_limit_ms");
        }
        if self.group_local_rank_share == 0 {
            return Err("group_local_rank_share must be at least 1");
        }
        Ok(())
    }

    /// Coarse finite execution envelope: non-build duration plus finite build
    /// safety bound (ADR 0049 §3).
    pub fn total_envelope_ms(&self) -> i64 {
        self.non_build_budget_ms
            .saturating_add(self.build_safety_bound_ms)
    }
}

/// Unique identity of one live compiler worker process for CPU delta tracking.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct WorkerKey {
    pub boot_id: String,
    pub pid: u32,
    pub start_ticks: u64,
}

/// One process-group poll result from `/proc`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessPollSample {
    /// `/proc` read succeeded; lists verified owned compiler workers (with
    /// their own `utime + stime` ticks, excluding child ticks) and whether any
    /// build driver (`ninja`, `make`, `cmake`) is present in the group.
    Observed {
        workers: Vec<CompilerWorkerSample>,
        driver_present: bool,
        compiler_rss_bytes: u64,
    },
    /// `/proc` visibility or group verification failed. Never counts as clear
    /// (cannot satisfy the settle interval) and never claims progress.
    Unknown,
}

/// One compiler worker observed in the owned process group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompilerWorkerSample {
    pub key: WorkerKey,
    /// Process's own user + system CPU ticks (`utime + stime`, NOT `cutime`/`cstime`).
    pub cpu_ticks: u64,
}

/// One bounded cache observation (at most every 5 s on the blocking pool).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CachePollSample {
    pub status: Option<ObservationStatus>,
    /// Distinct outputs completed during THIS start attempt (excluding baseline reused).
    pub outputs_completed: Option<u64>,
    /// Distinct reusable outputs already present before this start began.
    pub outputs_reused: Option<u64>,
    /// Nullable total expected outputs for the current frozen build graph.
    pub outputs_expected: Option<u64>,
    /// Opaque graph identity (e.g. digest of active `build.ninja`) tying
    /// `outputs_completed` and `outputs_expected` to one graph.
    pub graph_identity: Option<String>,
    pub unit_kind: Option<BuildUnitKind>,
    pub cache_bytes: Option<u64>,
    pub cache_delta_bytes: Option<i64>,
    pub cache_reuse: CacheReuseStatus,
}

/// Terminal budget exhaustion produced by [`KernelBuildTracker`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BudgetExhausted {
    /// Non-build elapsed time reached `non_build_budget_ms`.
    NonBuildTimeout {
        non_build_elapsed_ms: i64,
        budget_ms: i64,
    },
    /// No newly completed attributable output or advancing compiler worker CPU
    /// observed for `no_progress_limit_ms` while building.
    BuildStalled {
        inactivity_ms: i64,
        limit_ms: i64,
        observation_unreadable: bool,
        last_output_age_ms: Option<i64>,
        last_cpu_progress_age_ms: Option<i64>,
    },
    /// Cumulative observed build time reached `build_safety_bound_ms`.
    BuildSafetyBound {
        build_elapsed_ms: i64,
        bound_ms: i64,
    },
}

impl BudgetExhausted {
    /// Closed diagnostic code for build failures, or `None` for ordinary non-build timeout.
    pub fn closed_code(&self) -> Option<&'static str> {
        match self {
            Self::NonBuildTimeout { .. } => None,
            Self::BuildStalled { .. } => Some(KERNEL_BUILD_STALLED),
            Self::BuildSafetyBound { .. } => Some(KERNEL_BUILD_TIMEOUT),
        }
    }

    /// Operator-facing bounded diagnostic reason line (ADR 0049 §4).
    pub fn diagnostic_reason(&self) -> String {
        match self {
            Self::NonBuildTimeout {
                non_build_elapsed_ms,
                budget_ms,
            } => format!(
                "startup non-build allowance exhausted ({}s used of {}s)",
                non_build_elapsed_ms / 1000,
                budget_ms / 1000
            ),
            Self::BuildStalled {
                inactivity_ms,
                limit_ms,
                observation_unreadable,
                last_output_age_ms,
                last_cpu_progress_age_ms,
            } => {
                let cause = if *observation_unreadable {
                    "no progress could be observed"
                } else {
                    "no new output or compiler CPU progress observed"
                };
                let last_out = last_output_age_ms
                    .map(|ms| format!("{}s ago", ms / 1000))
                    .unwrap_or_else(|| "none".into());
                let last_cpu = last_cpu_progress_age_ms
                    .map(|ms| format!("{}s ago", ms / 1000))
                    .unwrap_or_else(|| "none".into());
                format!(
                    "{KERNEL_BUILD_STALLED}: {cause} for {}s (limit {}s; last output {last_out}, \
                     last compiler CPU {last_cpu}); Keystone does not remove the engine's kernel cache",
                    inactivity_ms / 1000,
                    limit_ms / 1000
                )
            }
            Self::BuildSafetyBound {
                build_elapsed_ms,
                bound_ms,
            } => format!(
                "{KERNEL_BUILD_TIMEOUT}: cumulative kernel build time reached {}s (safety bound {}s); \
                 Keystone does not remove the engine's kernel cache",
                build_elapsed_ms / 1000,
                bound_ms / 1000
            ),
        }
    }
}

/// Durable timing checkpoint persisted every 30 s and on phase changes
/// (ADR 0049 §6) so restarts recover elapsed budgets without resetting them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelBuildCheckpoint {
    pub operation_id: String,
    pub deployment_id: String,
    pub instance_index: u32,
    pub member_name: String,
    pub binding_id: String,
    pub pool_lease_id: String,
    pub policy: KernelBuildPolicy,
    pub boot_id: String,
    /// `CLOCK_BOOTTIME` in milliseconds when this checkpoint was recorded.
    pub boottime_ms: i64,
    pub build_elapsed_ms: i64,
    pub non_build_elapsed_ms: i64,
    /// `CLOCK_BOOTTIME` in milliseconds of the last real progress event.
    pub last_progress_boottime_ms: i64,
    pub last_phase: StartupPhase,
    pub terminal_cause: Option<String>,
    pub updated_at_ms: i64,
}

/// Recovery refusal when persisted timing evidence cannot prove a safe remaining
/// budget (different boot, clock rollback, or corrupt values).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RecoveryError {
    #[error("host rebooted since build checkpoint was recorded")]
    HostRebooted,
    #[error("build timing checkpoint is corrupt or inconsistent with current boot clock")]
    CorruptCheckpoint,
}

/// ADR 0049 §§1–4, 6: deterministic dual-clock startup phase tracker.
///
/// Tracks non-build elapsed time (paused while in `building_kernels`, including
/// the 30 s settle interval), cumulative build elapsed time (bounded by the
/// absolute safety bound), and inactivity since the last real progress
/// (newly completed attributable output or advancing compiler worker CPU).
#[derive(Debug, Clone)]
pub struct KernelBuildTracker {
    policy: KernelBuildPolicy,
    boot_id: String,
    /// Base phase outside compilation (`Initializing` or `CheckingReadiness`).
    non_build_phase: StartupPhase,
    /// Current live phase (`Initializing`, `BuildingKernels`, or `CheckingReadiness`).
    phase: StartupPhase,
    /// Last monotonic `CLOCK_BOOTTIME` millisecond seen.
    last_boottime_ms: i64,
    /// Preceding poll's `CLOCK_BOOTTIME` so entering `BuildingKernels` charges
    /// from the preceding poll (ADR 0049 §1).
    last_clear_boottime_ms: i64,
    non_build_elapsed_ms: i64,
    build_elapsed_ms: i64,
    /// When continuous clear polls began while in `BuildingKernels`.
    settle_clear_since_ms: Option<i64>,
    /// Cumulative monotonic time spent in `BuildingKernels` since the last real
    /// build progress (ADR 0049 §3, N2). Time outside `BuildingKernels` never
    /// counts as alleged build inactivity, while flapping `enter_checking_readiness`
    /// without a clean settle never resets this counter.
    build_inactivity_ms: i64,
    /// Last monotonic `CLOCK_BOOTTIME` when real progress occurred (initialized
    /// on first entry into `BuildingKernels`).
    last_progress_boottime_ms: Option<i64>,
    last_output_boottime_ms: Option<i64>,
    last_cpu_progress_boottime_ms: Option<i64>,
    /// Per-worker high-water CPU ticks (keyed by boot/pid/start_ticks) so
    /// exited workers retain accrued ticks and reused PIDs start fresh.
    worker_cpu_ticks: BTreeMap<WorkerKey, u64>,
    /// ADR 0049 §6 (I3): after recovering from a durable checkpoint, the first
    /// process poll seeds `worker_cpu_ticks` without crediting pre-recovery
    /// lifetime ticks as fresh progress.
    baseline_workers_pending: bool,
    total_compiler_cpu_ticks: u64,
    /// Latest cache counters.
    outputs_completed: Option<u64>,
    outputs_reused: Option<u64>,
    outputs_expected: Option<u64>,
    graph_identity: Option<String>,
    /// ADR 0049 §2 (I5): per-graph high-water mark of completed outputs so
    /// flipping between two `build.ninja` graphs never fabricates progress.
    high_water_by_graph: BTreeMap<String, u64>,
    unit_kind: Option<BuildUnitKind>,
    cache_bytes: Option<u64>,
    cache_delta_bytes: Option<i64>,
    cache_reuse: CacheReuseStatus,
    compiler_peak_bytes: Option<u64>,
    observation_status: ObservationStatus,
    jobs: Option<u32>,
    jobs_source: Option<JobsSource>,
    sequence: u64,
    last_checkpoint_boottime_ms: i64,
    exhausted: Option<BudgetExhausted>,
}

impl KernelBuildTracker {
    /// Create a fresh tracker at engine spawn time (`now_boottime_ms`).
    pub fn new(
        policy: KernelBuildPolicy,
        boot_id: String,
        now_boottime_ms: i64,
        jobs: Option<u32>,
        jobs_source: Option<JobsSource>,
    ) -> Self {
        Self {
            policy,
            boot_id,
            non_build_phase: StartupPhase::Initializing,
            phase: StartupPhase::Initializing,
            last_boottime_ms: now_boottime_ms,
            last_clear_boottime_ms: now_boottime_ms,
            non_build_elapsed_ms: 0,
            build_elapsed_ms: 0,
            settle_clear_since_ms: None,
            build_inactivity_ms: 0,
            last_progress_boottime_ms: None,
            last_output_boottime_ms: None,
            last_cpu_progress_boottime_ms: None,
            worker_cpu_ticks: BTreeMap::new(),
            baseline_workers_pending: false,
            total_compiler_cpu_ticks: 0,
            outputs_completed: None,
            outputs_reused: None,
            outputs_expected: None,
            graph_identity: None,
            high_water_by_graph: BTreeMap::new(),
            unit_kind: None,
            cache_bytes: None,
            cache_delta_bytes: None,
            cache_reuse: CacheReuseStatus::Unverified,
            compiler_peak_bytes: None,
            observation_status: ObservationStatus::Available,
            jobs,
            jobs_source,
            sequence: 0,
            last_checkpoint_boottime_ms: now_boottime_ms,
            exhausted: None,
        }
    }

    /// ADR 0049 §6: recover a tracker after role restart using `CLOCK_BOOTTIME`.
    /// Conservatively includes downtime in the finite envelope and NEVER
    /// invents CPU/output progress during downtime.
    pub fn recover_from_checkpoint(
        checkpoint: &KernelBuildCheckpoint,
        current_boot_id: &str,
        now_boottime_ms: i64,
        jobs: Option<u32>,
        jobs_source: Option<JobsSource>,
    ) -> Result<Self, RecoveryError> {
        if checkpoint.boot_id.is_empty() || checkpoint.boot_id != current_boot_id {
            return Err(RecoveryError::HostRebooted);
        }
        if checkpoint.policy.validate().is_err()
            || checkpoint.boottime_ms < 0
            || checkpoint.build_elapsed_ms < 0
            || checkpoint.non_build_elapsed_ms < 0
            || now_boottime_ms < checkpoint.boottime_ms
        {
            return Err(RecoveryError::CorruptCheckpoint);
        }
        let downtime = now_boottime_ms.saturating_sub(checkpoint.boottime_ms);
        let (build_elapsed_ms, non_build_elapsed_ms, non_build_phase) = match checkpoint.last_phase
        {
            StartupPhase::BuildingKernels => (
                checkpoint.build_elapsed_ms.saturating_add(downtime),
                checkpoint.non_build_elapsed_ms,
                StartupPhase::Initializing,
            ),
            StartupPhase::CheckingReadiness => (
                checkpoint.build_elapsed_ms,
                checkpoint.non_build_elapsed_ms.saturating_add(downtime),
                StartupPhase::CheckingReadiness,
            ),
            StartupPhase::Initializing | StartupPhase::WaitingForBuildSlot => (
                checkpoint.build_elapsed_ms,
                checkpoint.non_build_elapsed_ms.saturating_add(downtime),
                StartupPhase::Initializing,
            ),
        };
        let last_progress = (checkpoint.last_progress_boottime_ms > 0)
            .then_some(checkpoint.last_progress_boottime_ms);
        let prior_inactivity = checkpoint
            .boottime_ms
            .saturating_sub(checkpoint.last_progress_boottime_ms)
            .max(0);
        let build_inactivity_ms = if checkpoint.last_phase == StartupPhase::BuildingKernels {
            prior_inactivity.saturating_add(downtime)
        } else {
            prior_inactivity
        };
        let mut tracker = Self {
            policy: checkpoint.policy.clone(),
            boot_id: current_boot_id.to_owned(),
            non_build_phase,
            phase: checkpoint.last_phase,
            last_boottime_ms: now_boottime_ms,
            last_clear_boottime_ms: now_boottime_ms,
            non_build_elapsed_ms,
            build_elapsed_ms,
            settle_clear_since_ms: None,
            build_inactivity_ms,
            last_progress_boottime_ms: last_progress,
            last_output_boottime_ms: None,
            last_cpu_progress_boottime_ms: None,
            worker_cpu_ticks: BTreeMap::new(),
            baseline_workers_pending: true,
            total_compiler_cpu_ticks: 0,
            outputs_completed: None,
            outputs_reused: None,
            outputs_expected: None,
            graph_identity: None,
            high_water_by_graph: BTreeMap::new(),
            unit_kind: None,
            cache_bytes: None,
            cache_delta_bytes: None,
            cache_reuse: CacheReuseStatus::Unverified,
            compiler_peak_bytes: None,
            observation_status: ObservationStatus::Unavailable,
            jobs,
            jobs_source,
            sequence: 0,
            last_checkpoint_boottime_ms: now_boottime_ms,
            exhausted: None,
        };
        tracker.evaluate_budgets(now_boottime_ms);
        Ok(tracker)
    }

    pub fn policy(&self) -> &KernelBuildPolicy {
        &self.policy
    }

    pub fn phase(&self) -> StartupPhase {
        self.phase
    }

    pub fn build_elapsed_ms(&self) -> i64 {
        self.build_elapsed_ms
    }

    pub fn non_build_elapsed_ms(&self) -> i64 {
        self.non_build_elapsed_ms
    }

    pub fn remaining_non_build_ms(&self) -> i64 {
        self.policy
            .non_build_budget_ms
            .saturating_sub(self.non_build_elapsed_ms)
            .max(0)
    }

    pub fn exhausted(&self) -> Option<&BudgetExhausted> {
        self.exhausted.as_ref()
    }

    pub fn compiler_peak_bytes(&self) -> Option<u64> {
        self.compiler_peak_bytes
    }

    pub fn should_checkpoint(&self, now_boottime_ms: i64, phase_changed: bool) -> bool {
        phase_changed
            || now_boottime_ms.saturating_sub(self.last_checkpoint_boottime_ms)
                >= CHECKPOINT_INTERVAL_MS
    }

    pub fn mark_checkpointed(&mut self, now_boottime_ms: i64) {
        self.last_checkpoint_boottime_ms = now_boottime_ms;
    }

    /// Signal that the adapter has entered its protected model-readiness check
    /// (e.g. completion/canary probe). ADR 0049 §1: leaving for model readiness
    /// immediately transitions out of `building_kernels` if settled/entering
    /// readiness, while keeping the watch active so a canary-triggered build
    /// (TensorFold) can re-enter `building_kernels` and pause readiness time.
    pub fn enter_checking_readiness(&mut self, now_boottime_ms: i64) -> bool {
        let prev = self.phase;
        self.advance_time(now_boottime_ms);
        self.non_build_phase = StartupPhase::CheckingReadiness;
        if self.phase == StartupPhase::Initializing || self.phase == StartupPhase::BuildingKernels {
            self.phase = StartupPhase::CheckingReadiness;
            self.settle_clear_since_ms = None;
            self.last_clear_boottime_ms = now_boottime_ms;
        }
        self.evaluate_budgets(now_boottime_ms);
        self.phase != prev
    }

    /// Ingest one 500 ms process-group poll and an optional bounded cache poll.
    /// Returns `true` when `phase` changed.
    pub fn observe(
        &mut self,
        now_boottime_ms: i64,
        process_poll: &ProcessPollSample,
        cache_poll: Option<&CachePollSample>,
    ) -> bool {
        let prev_phase = self.phase;
        self.advance_time(now_boottime_ms);
        self.sequence = self.sequence.saturating_add(1);

        let mut made_cpu_progress = false;
        let mut made_output_progress = false;

        match process_poll {
            ProcessPollSample::Observed {
                workers,
                driver_present,
                compiler_rss_bytes,
            } => {
                if *compiler_rss_bytes > 0 {
                    self.compiler_peak_bytes = Some(
                        self.compiler_peak_bytes
                            .unwrap_or(0)
                            .max(*compiler_rss_bytes),
                    );
                }
                let active_compiler = !workers.is_empty() || *driver_present;
                // Track per-worker CPU deltas keyed by (boot_id, pid, start_ticks).
                // Build drivers (`ninja`/`make`/`cmake`) are excluded from `workers`,
                // so driver CPU alone never counts as progress (ADR 0049 §2).
                let mut delta_ticks = 0_u64;
                for worker in workers {
                    let prev = self.worker_cpu_ticks.get(&worker.key).copied();
                    match prev {
                        Some(old) if worker.cpu_ticks > old => {
                            delta_ticks = delta_ticks.saturating_add(worker.cpu_ticks - old);
                            self.worker_cpu_ticks
                                .insert(worker.key.clone(), worker.cpu_ticks);
                        }
                        None => {
                            self.worker_cpu_ticks
                                .insert(worker.key.clone(), worker.cpu_ticks);
                            // ADR 0049 §6 (I3): on the first poll after
                            // checkpoint recovery, seed surviving workers
                            // without crediting their pre-recovery lifetime
                            // ticks as new progress.
                            if !self.baseline_workers_pending
                                && self.phase == StartupPhase::BuildingKernels
                                && worker.cpu_ticks > 0
                            {
                                delta_ticks = delta_ticks.saturating_add(worker.cpu_ticks);
                            }
                        }
                        _ => {}
                    }
                }
                self.baseline_workers_pending = false;
                if delta_ticks > 0 {
                    self.total_compiler_cpu_ticks =
                        self.total_compiler_cpu_ticks.saturating_add(delta_ticks);
                    made_cpu_progress = true;
                    self.last_cpu_progress_boottime_ms = Some(now_boottime_ms);
                }

                if active_compiler {
                    self.settle_clear_since_ms = None;
                    if self.phase != StartupPhase::BuildingKernels {
                        // ADR 0049 §1: charge from the preceding clear poll to
                        // avoid losing the entry interval.
                        let retroactive = now_boottime_ms
                            .saturating_sub(self.last_clear_boottime_ms)
                            .min(self.non_build_elapsed_ms);
                        self.non_build_elapsed_ms =
                            self.non_build_elapsed_ms.saturating_sub(retroactive);
                        self.build_elapsed_ms = self.build_elapsed_ms.saturating_add(retroactive);
                        self.build_inactivity_ms =
                            self.build_inactivity_ms.saturating_add(retroactive);
                        self.phase = StartupPhase::BuildingKernels;
                        // ADR 0049 §3 (I5, N2): `build_inactivity_ms` tracks
                        // build-phase time only — time outside `BuildingKernels`
                        // is never alleged build inactivity, while re-entering
                        // after an unsettled readiness bounce keeps accrued
                        // inactivity intact.
                        self.last_progress_boottime_ms
                            .get_or_insert(now_boottime_ms);
                    }
                } else {
                    self.last_clear_boottime_ms = now_boottime_ms;
                    if self.phase == StartupPhase::BuildingKernels {
                        let since = *self.settle_clear_since_ms.get_or_insert(now_boottime_ms);
                        if now_boottime_ms.saturating_sub(since) >= BUILD_SETTLE_INTERVAL_MS {
                            self.phase = self.non_build_phase;
                            self.settle_clear_since_ms = None;
                            // Cleanly completed build episode: reset inactivity
                            // for any subsequent build episode (ADR 0049 §3, N2).
                            self.build_inactivity_ms = 0;
                        }
                    }
                }

                // Process observation succeeded; cache observation may still downgrade to Partial.
                self.observation_status = ObservationStatus::Available;
            }
            ProcessPollSample::Unknown => {
                // ADR 0049 §1, §4: read failures are Unknown, never a fabricated
                // clear poll; they do not satisfy the settle interval and grant
                // no progress.
                self.settle_clear_since_ms = None;
                self.observation_status = ObservationStatus::Unavailable;
            }
        }

        if let Some(cache) = cache_poll {
            self.cache_reuse = cache.cache_reuse;
            self.cache_bytes = cache.cache_bytes;
            self.cache_delta_bytes = cache.cache_delta_bytes;
            if let Some(status) = cache.status {
                if self.observation_status == ObservationStatus::Available
                    && status != ObservationStatus::Available
                {
                    self.observation_status = status;
                }
            }
            // ADR 0049 §2 (I5): graph changes replace scoped counters
            // explicitly; cumulative elapsed/allowance clocks never reset, and
            // flipping between graphs only grants output progress when
            // `outputs_completed` strictly exceeds that graph's prior
            // high-water mark.
            let graph_changed = cache.graph_identity.is_some()
                && self.graph_identity.is_some()
                && cache.graph_identity != self.graph_identity;
            if graph_changed {
                let new_id = cache.graph_identity.clone().unwrap_or_default();
                self.graph_identity = Some(new_id.clone());
                self.outputs_completed = cache.outputs_completed;
                self.outputs_reused = cache.outputs_reused;
                self.outputs_expected = cache.outputs_expected;
                self.unit_kind = cache.unit_kind;
                if let Some(new_completed) = cache.outputs_completed {
                    let prev_hw = self.high_water_by_graph.get(&new_id).copied().unwrap_or(0);
                    if new_completed > prev_hw {
                        self.high_water_by_graph.insert(new_id, new_completed);
                        made_output_progress = true;
                        self.last_output_boottime_ms = Some(now_boottime_ms);
                    }
                }
            } else {
                if cache.graph_identity.is_some() {
                    self.graph_identity = cache.graph_identity.clone();
                }
                if let Some(new_completed) = cache.outputs_completed {
                    let prev_completed = self.outputs_completed.unwrap_or(0);
                    if let Some(id) = &self.graph_identity {
                        let hw = self.high_water_by_graph.entry(id.clone()).or_insert(0);
                        if new_completed > *hw {
                            *hw = new_completed;
                            made_output_progress = true;
                            self.last_output_boottime_ms = Some(now_boottime_ms);
                        }
                    } else if new_completed > prev_completed {
                        made_output_progress = true;
                        self.last_output_boottime_ms = Some(now_boottime_ms);
                    }
                    self.outputs_completed = Some(new_completed);
                }
                if cache.outputs_reused.is_some() {
                    self.outputs_reused = cache.outputs_reused;
                }
                // Only keep expected outputs when they match the current graph.
                self.outputs_expected = cache.outputs_expected;
                if cache.unit_kind.is_some() {
                    self.unit_kind = cache.unit_kind;
                }
            }
        }

        if made_cpu_progress || made_output_progress {
            self.build_inactivity_ms = 0;
            self.last_progress_boottime_ms = Some(now_boottime_ms);
        }

        self.evaluate_budgets(now_boottime_ms);
        self.phase != prev_phase
    }

    fn advance_time(&mut self, now_boottime_ms: i64) {
        let delta = now_boottime_ms.saturating_sub(self.last_boottime_ms).max(0);
        self.last_boottime_ms = now_boottime_ms.max(self.last_boottime_ms);
        match self.phase {
            StartupPhase::BuildingKernels => {
                // ADR 0049 §3: non-build clock is paused during BuildingKernels
                // (including the 30 s settle interval). Only build-phase time
                // accumulates toward `build_inactivity_ms`.
                self.build_elapsed_ms = self.build_elapsed_ms.saturating_add(delta);
                self.build_inactivity_ms = self.build_inactivity_ms.saturating_add(delta);
            }
            StartupPhase::Initializing
            | StartupPhase::CheckingReadiness
            | StartupPhase::WaitingForBuildSlot => {
                self.non_build_elapsed_ms = self.non_build_elapsed_ms.saturating_add(delta);
            }
        }
    }

    fn evaluate_budgets(&mut self, now_boottime_ms: i64) {
        if self.exhausted.is_some() {
            return;
        }
        if self.build_elapsed_ms >= self.policy.build_safety_bound_ms {
            self.exhausted = Some(BudgetExhausted::BuildSafetyBound {
                build_elapsed_ms: self.build_elapsed_ms,
                bound_ms: self.policy.build_safety_bound_ms,
            });
            return;
        }
        if self.phase == StartupPhase::BuildingKernels {
            let inactivity = self.build_inactivity_ms.max(0);
            if inactivity >= self.policy.no_progress_limit_ms {
                self.exhausted = Some(BudgetExhausted::BuildStalled {
                    inactivity_ms: inactivity,
                    limit_ms: self.policy.no_progress_limit_ms,
                    observation_unreadable: self.observation_status
                        == ObservationStatus::Unavailable,
                    last_output_age_ms: self
                        .last_output_boottime_ms
                        .map(|t| now_boottime_ms.saturating_sub(t).max(0)),
                    last_cpu_progress_age_ms: self
                        .last_cpu_progress_boottime_ms
                        .map(|t| now_boottime_ms.saturating_sub(t).max(0)),
                });
            }
        } else if self.non_build_elapsed_ms >= self.policy.non_build_budget_ms {
            self.exhausted = Some(BudgetExhausted::NonBuildTimeout {
                non_build_elapsed_ms: self.non_build_elapsed_ms,
                budget_ms: self.policy.non_build_budget_ms,
            });
        }
    }

    /// Snapshot current durable checkpoint state for persistence.
    #[allow(clippy::too_many_arguments)]
    pub fn checkpoint(
        &self,
        operation_id: String,
        deployment_id: String,
        instance_index: u32,
        member_name: String,
        binding_id: String,
        now_boottime_ms: i64,
        updated_at_ms: i64,
    ) -> KernelBuildCheckpoint {
        KernelBuildCheckpoint {
            operation_id,
            deployment_id,
            instance_index,
            member_name,
            binding_id,
            pool_lease_id: self.policy.pool_lease_id.clone(),
            policy: self.policy.clone(),
            boot_id: self.boot_id.clone(),
            boottime_ms: now_boottime_ms,
            build_elapsed_ms: self.build_elapsed_ms,
            non_build_elapsed_ms: self.non_build_elapsed_ms,
            last_progress_boottime_ms: now_boottime_ms
                .saturating_sub(self.build_inactivity_ms)
                .max(0),
            last_phase: self.phase,
            terminal_cause: self
                .exhausted
                .as_ref()
                .and_then(|e| e.closed_code().map(str::to_owned)),
            updated_at_ms,
        }
    }

    /// Build a live [`StartupObservation`] snapshot for host reporting / cache.
    #[allow(clippy::too_many_arguments)]
    pub fn observation(
        &self,
        operation_id: String,
        deployment_id: String,
        instance_index: u32,
        member_name: String,
        generation: i64,
        binding_id: String,
        engine_process: Option<ProcessIdentity>,
        now_boottime_ms: i64,
        host_observed_ms: i64,
    ) -> StartupObservation {
        let age = |t: Option<i64>| t.map(|at| now_boottime_ms.saturating_sub(at).max(0));
        StartupObservation {
            operation_id,
            deployment_id,
            instance_index,
            member_name,
            generation,
            binding_id,
            engine_process,
            sequence: self.sequence,
            host_observed_ms,
            server_received_ms: host_observed_ms,
            phase: self.phase,
            build_elapsed_ms: self.build_elapsed_ms,
            non_build_elapsed_ms: self.non_build_elapsed_ms,
            non_build_budget_ms: self.policy.non_build_budget_ms,
            no_progress_limit_ms: self.policy.no_progress_limit_ms,
            build_safety_bound_ms: self.policy.build_safety_bound_ms,
            last_output_age_ms: age(self.last_output_boottime_ms),
            last_cpu_progress_age_ms: age(self.last_cpu_progress_boottime_ms),
            last_progress_age_ms: if self.phase == StartupPhase::BuildingKernels {
                Some(self.build_inactivity_ms.max(0))
            } else {
                age(self.last_progress_boottime_ms)
            },
            outputs_completed: self.outputs_completed,
            outputs_reused: self.outputs_reused,
            outputs_expected: self.outputs_expected,
            unit_kind: self.unit_kind,
            scope: self.outputs_expected.map(|_| "current_graph".to_owned()),
            jobs: self.jobs,
            jobs_source: self.jobs_source,
            cache_bytes: self.cache_bytes,
            cache_delta_bytes: self.cache_delta_bytes,
            cache_reuse: self.cache_reuse,
            compiler_peak_bytes: self.compiler_peak_bytes,
            observation_status: self.observation_status,
            pool_busy_operation: None,
            pool_busy_elapsed_ms: None,
            problem_code: self
                .exhausted
                .as_ref()
                .and_then(|e| e.closed_code().map(str::to_owned)),
            legacy_host_fallback: false,
        }
    }
}

/// ADR 0049 §§6–7: live startup phase and build progress observation shared by
/// host reports, embedded standalone launches, controller cache, management
/// status, router, desktop projection, and CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupObservation {
    pub operation_id: String,
    pub deployment_id: String,
    pub instance_index: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub member_name: String,
    pub generation: i64,
    pub binding_id: String,
    /// Verified engine leader identity (in-memory only; never serialized into
    /// status or desktop JSON per ADR 0049 §7).
    #[serde(skip)]
    pub engine_process: Option<ProcessIdentity>,
    pub sequence: u64,
    pub host_observed_ms: i64,
    /// Server-side receipt timestamp used for freshness (ADR 0049 §6: never
    /// subtract unrelated host and server wall clocks).
    pub server_received_ms: i64,
    pub phase: StartupPhase,
    pub build_elapsed_ms: i64,
    pub non_build_elapsed_ms: i64,
    pub non_build_budget_ms: i64,
    pub no_progress_limit_ms: i64,
    pub build_safety_bound_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_output_age_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_cpu_progress_age_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_progress_age_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outputs_completed: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outputs_reused: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outputs_expected: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit_kind: Option<BuildUnitKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jobs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jobs_source: Option<JobsSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_delta_bytes: Option<i64>,
    #[serde(default)]
    pub cache_reuse: CacheReuseStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiler_peak_bytes: Option<u64>,
    pub observation_status: ObservationStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_busy_operation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_busy_elapsed_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem_code: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub legacy_host_fallback: bool,
}

impl StartupObservation {
    /// Construct a `waiting_for_build_slot` observation for an operation queued
    /// behind an active build or engine installation on its physical pool.
    pub fn waiting_for_build_slot(
        operation_id: String,
        deployment_id: String,
        instance_index: u32,
        generation: i64,
        holder_operation_id: String,
        holder_elapsed_ms: i64,
        now_ms: i64,
    ) -> Self {
        Self {
            operation_id,
            deployment_id,
            instance_index,
            member_name: String::new(),
            generation,
            binding_id: String::new(),
            engine_process: None,
            sequence: 0,
            host_observed_ms: now_ms,
            server_received_ms: now_ms,
            phase: StartupPhase::WaitingForBuildSlot,
            build_elapsed_ms: 0,
            non_build_elapsed_ms: 0,
            non_build_budget_ms: 0,
            no_progress_limit_ms: DEFAULT_KERNEL_BUILD_NO_PROGRESS_MS,
            build_safety_bound_ms: DEFAULT_KERNEL_BUILD_MS,
            last_output_age_ms: None,
            last_cpu_progress_age_ms: None,
            last_progress_age_ms: None,
            outputs_completed: None,
            outputs_reused: None,
            outputs_expected: None,
            unit_kind: None,
            scope: None,
            jobs: None,
            jobs_source: None,
            cache_bytes: None,
            cache_delta_bytes: None,
            cache_reuse: CacheReuseStatus::Unavailable,
            compiler_peak_bytes: None,
            observation_status: ObservationStatus::Available,
            pool_busy_operation: Some(holder_operation_id),
            pool_busy_elapsed_ms: Some(holder_elapsed_ms.max(0)),
            problem_code: Some(KERNEL_BUILD_POOL_BUSY.to_owned()),
            legacy_host_fallback: false,
        }
    }

    /// Server-side freshness age in milliseconds (never host-vs-server clock diff).
    pub fn age_ms(&self, now_server_ms: i64) -> i64 {
        now_server_ms.saturating_sub(self.server_received_ms).max(0)
    }

    /// Effective observation status accounting for server-side staleness.
    pub fn effective_observation_status(&self, now_server_ms: i64) -> ObservationStatus {
        if self.age_ms(now_server_ms) > OBSERVATION_STALE_AFTER_MS {
            ObservationStatus::Stale
        } else {
            self.observation_status
        }
    }

    /// Render the operator-safe public JSON payload for `status deployment`
    /// (excludes raw PIDs, paths, argv, environments, and manifests).
    pub fn to_status_json(&self, now_server_ms: i64) -> serde_json::Value {
        let age_ms = self.age_ms(now_server_ms);
        let obs_status = self.effective_observation_status(now_server_ms);
        let mut obj = serde_json::json!({
            "phase": self.phase.as_str(),
            "build_elapsed_ms": self.build_elapsed_ms,
            "non_build_elapsed_ms": self.non_build_elapsed_ms,
            "non_build_budget_ms": self.non_build_budget_ms,
            "no_progress_limit_ms": self.no_progress_limit_ms,
            "build_safety_bound_ms": self.build_safety_bound_ms,
            "cache_reuse": self.cache_reuse.as_str(),
            "observation": {
                "status": obs_status.as_str(),
                "age_ms": age_ms,
            }
        });
        let map = obj.as_object_mut().unwrap();
        if let Some(v) = self.outputs_completed {
            map.insert("outputs_completed".into(), v.into());
        }
        if let Some(v) = self.outputs_reused {
            map.insert("outputs_reused".into(), v.into());
        }
        if let Some(v) = self.outputs_expected {
            map.insert("outputs_expected".into(), v.into());
        }
        if let Some(v) = self.unit_kind {
            map.insert("unit_kind".into(), v.as_str().into());
        }
        if let Some(v) = &self.scope {
            map.insert("scope".into(), v.clone().into());
        }
        if let Some(v) = self.jobs {
            map.insert("jobs".into(), v.into());
        }
        if let Some(v) = self.jobs_source {
            map.insert("jobs_source".into(), v.as_str().into());
        }
        if let Some(v) = self.last_output_age_ms {
            map.insert("last_output_age_ms".into(), v.into());
        }
        if let Some(v) = self.last_cpu_progress_age_ms {
            map.insert("last_cpu_progress_age_ms".into(), v.into());
        }
        if let Some(v) = self.last_progress_age_ms {
            map.insert("last_progress_age_ms".into(), v.into());
        }
        if let Some(v) = self.cache_bytes {
            map.insert("cache_bytes".into(), v.into());
        }
        if let Some(v) = self.cache_delta_bytes {
            map.insert("cache_delta_bytes".into(), v.into());
        }
        if let Some(v) = self.compiler_peak_bytes {
            map.insert("compiler_peak_bytes".into(), v.into());
        }
        if let Some(v) = &self.pool_busy_operation {
            map.insert("pool_busy_operation".into(), v.clone().into());
        }
        if let Some(v) = self.pool_busy_elapsed_ms {
            map.insert("pool_busy_elapsed_ms".into(), v.into());
        }
        if let Some(v) = &self.problem_code {
            map.insert("problem_code".into(), v.clone().into());
        }
        if self.legacy_host_fallback {
            map.insert("legacy_host_fallback".into(), true.into());
        }
        obj
    }

    /// ADR 0049 §7 / ADR 0046: strictly allowlisted desktop summary. Excludes
    /// PIDs, paths, argv, environments, manifests, and raw diagnostics.
    pub fn to_desktop_startup(&self, now_server_ms: i64) -> DesktopStartupSummary {
        let age_ms = self.age_ms(now_server_ms);
        let obs_status = self.effective_observation_status(now_server_ms);
        DesktopStartupSummary {
            phase: self.phase.as_str().to_owned(),
            build_elapsed_ms: self.build_elapsed_ms,
            non_build_elapsed_ms: self.non_build_elapsed_ms,
            last_progress_age_ms: self.last_progress_age_ms,
            outputs_completed: self.outputs_completed,
            outputs_expected: self.outputs_expected,
            unit_kind: self.unit_kind.map(|u| u.as_str().to_owned()),
            jobs: self.jobs,
            observation_status: obs_status.as_str().to_owned(),
            observation_age_ms: age_ms,
            problem_code: self
                .problem_code
                .as_deref()
                .filter(|c| crate::diagnostics::is_closed_code(c))
                .map(str::to_owned),
        }
    }
}

/// ADR 0049 §7 / ADR 0046: allowlisted, zero-I/O desktop startup summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopStartupSummary {
    pub phase: String,
    pub build_elapsed_ms: i64,
    pub non_build_elapsed_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_progress_age_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outputs_completed: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outputs_expected: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jobs: Option<u32>,
    pub observation_status: String,
    pub observation_age_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem_code: Option<String>,
}

/// ADR 0049 §8 / ADR 0048: cached kernel-build readiness answer for advance
/// start-admission queries (zero I/O, no cache walks or probes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KernelBuildNeeded {
    Yes,
    No,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelBuildAdmissionFacts {
    pub needed: KernelBuildNeeded,
    pub requires_build_slot: bool,
    pub pool_busy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_blocker_operation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predicted_jobs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jobs_source: Option<JobsSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_duration_min_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_duration_max_ms: Option<i64>,
    pub provenance: String,
    pub summary: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> KernelBuildPolicy {
        KernelBuildPolicy {
            non_build_budget_ms: 120_000,
            no_progress_limit_ms: 600_000,
            build_safety_bound_ms: 28_800_000,
            pool_lease_id: "lease-1".into(),
            group_local_rank_share: 1,
            unresident_pool_committed_bytes: 0,
            explicit_settings: false,
        }
    }

    fn worker(pid: u32, start_ticks: u64, cpu_ticks: u64) -> CompilerWorkerSample {
        CompilerWorkerSample {
            key: WorkerKey {
                boot_id: "boot-a".into(),
                pid,
                start_ticks,
            },
            cpu_ticks,
        }
    }

    // T55 (ADR 0049 §§1, 3): entering BuildingKernels pauses the non-build clock,
    // charges from the preceding clear poll, and stays in BuildingKernels across
    // the 30s settle interval before resuming the remaining non-build budget.
    #[test]
    fn building_pauses_non_build_clock_and_settles_after_30s() {
        let mut t = KernelBuildTracker::new(
            policy(),
            "boot-a".into(),
            10_000,
            Some(5),
            Some(JobsSource::Automatic),
        );
        // 20s initializing, clear polls.
        assert!(!t.observe(
            30_000,
            &ProcessPollSample::Observed {
                workers: vec![],
                driver_present: false,
                compiler_rss_bytes: 0,
            },
            None
        ));
        assert_eq!(t.phase(), StartupPhase::Initializing);
        assert_eq!(t.non_build_elapsed_ms(), 20_000);
        assert_eq!(t.build_elapsed_ms(), 0);

        // 500ms later a compiler appears: enters BuildingKernels and charges the 500ms
        // since the preceding clear poll to build_elapsed_ms.
        assert!(t.observe(
            30_500,
            &ProcessPollSample::Observed {
                workers: vec![worker(100, 1, 10)],
                driver_present: true,
                compiler_rss_bytes: 4 << 30,
            },
            None
        ));
        assert_eq!(t.phase(), StartupPhase::BuildingKernels);
        assert_eq!(t.non_build_elapsed_ms(), 20_000);
        assert_eq!(t.build_elapsed_ms(), 500);
        assert_eq!(t.compiler_peak_bytes(), Some(4 << 30));

        // 15 minutes of compiling with advancing CPU exceeds non_build_budget (2m)
        // cleanly without tripping non-build timeout or stall.
        for step in 1..=30 {
            let now = 30_500 + step * 30_000;
            assert!(!t.observe(
                now,
                &ProcessPollSample::Observed {
                    workers: vec![worker(100, 1, 10 + step as u64 * 100)],
                    driver_present: true,
                    compiler_rss_bytes: 6 << 30,
                },
                None
            ));
            assert!(t.exhausted().is_none());
        }
        assert_eq!(t.non_build_elapsed_ms(), 20_000);
        assert_eq!(t.build_elapsed_ms(), 900_500);

        // Compilers disappear at t=931_000. At +29.5s still building (settle window).
        let clear = ProcessPollSample::Observed {
            workers: vec![],
            driver_present: false,
            compiler_rss_bytes: 0,
        };
        assert!(!t.observe(931_000, &clear, None));
        assert_eq!(t.phase(), StartupPhase::BuildingKernels);
        assert!(!t.observe(960_500, &clear, None));
        assert_eq!(t.phase(), StartupPhase::BuildingKernels);
        // At +30s continuous clear polls, leaves BuildingKernels back to Initializing.
        assert!(t.observe(961_000, &clear, None));
        assert_eq!(t.phase(), StartupPhase::Initializing);
        // Entire 30s settle interval counted as build time; non-build clock still at 20s.
        assert_eq!(t.non_build_elapsed_ms(), 20_000);
        assert_eq!(t.remaining_non_build_ms(), 100_000);
        assert!(t.exhausted().is_none());
    }

    // T55 (ADR 0049 §§2, 3, 4): build driver presence alone or cache-byte growth
    // without advancing compiler CPU or completed outputs stalls at no_progress_limit.
    #[test]
    fn driver_only_and_frozen_cpu_trigger_kernel_build_stalled() {
        let mut t = KernelBuildTracker::new(policy(), "boot-a".into(), 0, Some(1), None);
        // Enter build with ninja + frozen cc1plus worker.
        let stalled_poll = ProcessPollSample::Observed {
            workers: vec![worker(200, 5, 50)],
            driver_present: true,
            compiler_rss_bytes: 1 << 30,
        };
        assert!(t.observe(500, &stalled_poll, None));
        // Cache bytes grow without completed outputs: NOT progress.
        let bytes_only = CachePollSample {
            status: Some(ObservationStatus::Available),
            outputs_completed: Some(0),
            outputs_reused: Some(0),
            outputs_expected: None,
            graph_identity: None,
            unit_kind: Some(BuildUnitKind::CompileTarget),
            cache_bytes: Some(999_999),
            cache_delta_bytes: Some(999_999),
            cache_reuse: CacheReuseStatus::Unverified,
        };
        t.observe(300_500, &stalled_poll, Some(&bytes_only));
        assert!(t.exhausted().is_none());
        // At 10m (600_500ms) with no CPU advance and no new output -> BuildStalled.
        t.observe(600_500, &stalled_poll, Some(&bytes_only));
        match t.exhausted() {
            Some(BudgetExhausted::BuildStalled {
                observation_unreadable,
                ..
            }) => {
                assert!(!observation_unreadable);
                let reason = t.exhausted().unwrap().diagnostic_reason();
                assert!(
                    crate::diagnostics::is_kernel_build_stalled(&reason),
                    "{reason}"
                );
            }
            other => panic!("expected BuildStalled, got {other:?}"),
        }
    }

    // T55 (ADR 0049 §§1, 4): unknown /proc polls never satisfy the settle
    // interval and produce "no progress could be observed" if stall hits.
    #[test]
    fn unknown_polls_do_not_settle_and_report_unreadable_stall() {
        let mut t = KernelBuildTracker::new(policy(), "boot-a".into(), 0, Some(1), None);
        t.observe(
            500,
            &ProcessPollSample::Observed {
                workers: vec![worker(300, 1, 1)],
                driver_present: false,
                compiler_rss_bytes: 0,
            },
            None,
        );
        // 40s of Unknown polls: must NOT settle out of BuildingKernels.
        t.observe(45_000, &ProcessPollSample::Unknown, None);
        assert_eq!(t.phase(), StartupPhase::BuildingKernels);
        // Reaching no_progress while Unknown reports observation_unreadable = true.
        t.observe(600_500, &ProcessPollSample::Unknown, None);
        match t.exhausted() {
            Some(BudgetExhausted::BuildStalled {
                observation_unreadable,
                ..
            }) => {
                assert!(*observation_unreadable);
                assert!(t
                    .exhausted()
                    .unwrap()
                    .diagnostic_reason()
                    .contains("no progress could be observed"));
            }
            other => panic!("expected unreadable BuildStalled, got {other:?}"),
        }
    }

    // T55 (ADR 0049 §3): absolute safety bound ends a spinning compiler even
    // while CPU keeps advancing.
    #[test]
    fn absolute_safety_bound_ends_spinning_compiler() {
        let mut p = policy();
        p.build_safety_bound_ms = 1_200_000; // 20m
        let mut t = KernelBuildTracker::new(p, "boot-a".into(), 0, Some(1), None);
        for step in 1..=25 {
            let now = step * 60_000;
            t.observe(
                now,
                &ProcessPollSample::Observed {
                    workers: vec![worker(400, 1, step as u64 * 100)],
                    driver_present: false,
                    compiler_rss_bytes: 0,
                },
                None,
            );
        }
        assert!(matches!(
            t.exhausted(),
            Some(BudgetExhausted::BuildSafetyBound { .. })
        ));
        assert_eq!(
            t.exhausted().unwrap().closed_code(),
            Some(KERNEL_BUILD_TIMEOUT)
        );
    }

    // T55 (ADR 0049 §1): re-entry during CheckingReadiness (e.g. TensorFold
    // canary) pauses readiness budget and resumes without resetting budgets.
    #[test]
    fn checking_readiness_can_reenter_building_kernels() {
        let mut t = KernelBuildTracker::new(policy(), "boot-a".into(), 0, Some(2), None);
        assert!(t.enter_checking_readiness(10_000));
        assert_eq!(t.phase(), StartupPhase::CheckingReadiness);
        assert_eq!(t.non_build_elapsed_ms(), 10_000);
        // Canary triggers CUDA extension build at t=11_000.
        assert!(t.observe(
            11_000,
            &ProcessPollSample::Observed {
                workers: vec![worker(500, 1, 5)],
                driver_present: true,
                compiler_rss_bytes: 2 << 30,
            },
            None
        ));
        assert_eq!(t.phase(), StartupPhase::BuildingKernels);
        // After 5m build + 30s settle, returns to CheckingReadiness (not Initializing).
        t.observe(
            311_000,
            &ProcessPollSample::Observed {
                workers: vec![worker(500, 1, 500)],
                driver_present: true,
                compiler_rss_bytes: 2 << 30,
            },
            None,
        );
        let clear = ProcessPollSample::Observed {
            workers: vec![],
            driver_present: false,
            compiler_rss_bytes: 0,
        };
        t.observe(312_000, &clear, None);
        assert!(t.observe(342_000, &clear, None));
        assert_eq!(t.phase(), StartupPhase::CheckingReadiness);
        assert_eq!(t.non_build_elapsed_ms(), 10_000);
    }

    // T55 T08 (ADR 0049 §6): restart recovery charges downtime conservatively
    // via CLOCK_BOOTTIME, never invents progress, and refuses rebooted checkpoints.
    #[test]
    fn recovery_charges_downtime_and_rejects_host_reboot() {
        let mut t = KernelBuildTracker::new(policy(), "boot-a".into(), 10_000, Some(2), None);
        t.observe(
            15_000,
            &ProcessPollSample::Observed {
                workers: vec![worker(600, 1, 10)],
                driver_present: false,
                compiler_rss_bytes: 0,
            },
            None,
        );
        let cp = t.checkpoint(
            "op-1".into(),
            "dep-1".into(),
            0,
            String::new(),
            "bind-1".into(),
            15_000,
            1_000_000,
        );
        // Same boot, 2 minutes later: downtime added to build_elapsed_ms, no invented progress.
        let recovered = KernelBuildTracker::recover_from_checkpoint(
            &cp,
            "boot-a",
            135_000,
            Some(2),
            Some(JobsSource::Automatic),
        )
        .unwrap();
        assert_eq!(recovered.build_elapsed_ms(), cp.build_elapsed_ms + 120_000);
        assert!(recovered.exhausted().is_none());

        // Same boot, 15 minutes later without progress -> stalled immediately on recovery.
        let stalled = KernelBuildTracker::recover_from_checkpoint(
            &cp,
            "boot-a",
            15_000 + 900_000,
            Some(2),
            None,
        )
        .unwrap();
        assert!(matches!(
            stalled.exhausted(),
            Some(BudgetExhausted::BuildStalled { .. })
        ));

        // Different boot -> HostRebooted error, never fresh 8h allowance.
        assert_eq!(
            KernelBuildTracker::recover_from_checkpoint(&cp, "boot-b", 5_000, None, None)
                .unwrap_err(),
            RecoveryError::HostRebooted
        );
    }

    // T55 (ADR 0049 §6, I3): the first poll after checkpoint recovery seeds
    // worker CPU baselines without crediting pre-recovery lifetime ticks as
    // fresh progress; subsequent tick growth DOES count as progress.
    #[test]
    fn recovery_first_poll_seeds_worker_ticks_without_inventing_progress() {
        let mut t = KernelBuildTracker::new(policy(), "boot-a".into(), 10_000, Some(2), None);
        t.observe(
            15_000,
            &ProcessPollSample::Observed {
                workers: vec![worker(700, 1, 50)],
                driver_present: false,
                compiler_rss_bytes: 0,
            },
            None,
        );
        let cp = t.checkpoint(
            "op-i3".into(),
            "dep-1".into(),
            0,
            String::new(),
            "bind-1".into(),
            15_000,
            1_000_000,
        );
        // Recover 500s later (last_progress_boottime_ms = 15_000, no_progress_limit = 600s).
        let mut recovered = KernelBuildTracker::recover_from_checkpoint(
            &cp,
            "boot-a",
            515_000,
            Some(2),
            Some(JobsSource::Automatic),
        )
        .unwrap();
        // First poll reports a worker with huge lifetime ticks (999_999):
        // must seed the baseline only and MUST NOT reset last_progress_boottime_ms.
        recovered.observe(
            520_000,
            &ProcessPollSample::Observed {
                workers: vec![worker(700, 1, 999_999)],
                driver_present: false,
                compiler_rss_bytes: 0,
            },
            None,
        );
        assert!(recovered.exhausted().is_none());
        // At 616_000 (601s since last real progress at 15_000) with no further tick
        // advance, tracker must stall rather than having credited the seeded ticks.
        recovered.observe(
            616_000,
            &ProcessPollSample::Observed {
                workers: vec![worker(700, 1, 999_999)],
                driver_present: false,
                compiler_rss_bytes: 0,
            },
            None,
        );
        assert!(
            matches!(
                recovered.exhausted(),
                Some(BudgetExhausted::BuildStalled { .. })
            ),
            "seeded pre-recovery ticks must not suppress stall: {:?}",
            recovered.exhausted()
        );

        // Contrast: if the second poll advances ticks beyond the seeded baseline,
        // progress IS credited and the tracker stays alive past 616_000.
        let mut recovered2 = KernelBuildTracker::recover_from_checkpoint(
            &cp,
            "boot-a",
            515_000,
            Some(2),
            Some(JobsSource::Automatic),
        )
        .unwrap();
        recovered2.observe(
            520_000,
            &ProcessPollSample::Observed {
                workers: vec![worker(700, 1, 999_999)],
                driver_present: false,
                compiler_rss_bytes: 0,
            },
            None,
        );
        recovered2.observe(
            525_000,
            &ProcessPollSample::Observed {
                workers: vec![worker(700, 1, 1_000_050)],
                driver_present: false,
                compiler_rss_bytes: 0,
            },
            None,
        );
        recovered2.observe(
            620_000,
            &ProcessPollSample::Observed {
                workers: vec![worker(700, 1, 1_000_050)],
                driver_present: false,
                compiler_rss_bytes: 0,
            },
            None,
        );
        assert!(recovered2.exhausted().is_none());
    }

    // T55 (ADR 0049 §§2, 4, I5): flipping between two build.ninja graphs and
    // calling enter_checking_readiness / re-entering BuildingKernels never
    // resets the stall clock.
    #[test]
    fn graph_identity_flip_and_readiness_reentry_never_reset_stall_clock() {
        let mut t = KernelBuildTracker::new(policy(), "boot-a".into(), 0, Some(2), None);
        let frozen = ProcessPollSample::Observed {
            workers: vec![worker(800, 1, 10)],
            driver_present: true,
            compiler_rss_bytes: 1 << 30,
        };
        let graph = |id: &str, done: u64| CachePollSample {
            status: Some(ObservationStatus::Available),
            outputs_completed: Some(done),
            outputs_reused: Some(0),
            outputs_expected: Some(4),
            graph_identity: Some(id.to_owned()),
            unit_kind: Some(BuildUnitKind::CompileTarget),
            cache_bytes: Some(1024),
            cache_delta_bytes: Some(0),
            cache_reuse: CacheReuseStatus::Verified,
        };
        // Initial real progress on both graphs (high-water 1 on graph-a, 1 on graph-b).
        t.observe(1_000, &frozen, Some(&graph("graph-a", 1)));
        t.observe(2_000, &frozen, Some(&graph("graph-b", 1)));
        // Repeatedly flip back and forth without advancing either graph's high-water,
        // and bounce through enter_checking_readiness while worker stays frozen.
        for step in 1..=12 {
            let now = 2_000 + step * 55_000;
            let id = if step % 2 == 0 { "graph-a" } else { "graph-b" };
            if step == 6 {
                t.enter_checking_readiness(now - 1_000);
            }
            t.observe(now, &frozen, Some(&graph(id, 1)));
        }
        assert!(
            matches!(t.exhausted(), Some(BudgetExhausted::BuildStalled { .. })),
            "graph flips and readiness re-entry must not reset stall clock: {:?}",
            t.exhausted()
        );
    }

    // T55 (ADR 0049 §3, N2): time spent outside `BuildingKernels` (for example
    // a 15-minute weight load between a first JIT episode and a canary build)
    // is NEVER alleged build inactivity and never kills a healthy second build
    // episode on entry.
    #[test]
    fn healthy_second_build_episode_after_long_non_build_gap_does_not_stall() {
        let mut p = policy();
        p.non_build_budget_ms = 1_800_000; // 30m initialize budget
        p.no_progress_limit_ms = 600_000; // 10m no-progress limit
        let mut t = KernelBuildTracker::new(p, "boot-a".into(), 0, Some(2), None);
        // Episode 1: enters build at t=1s, makes CPU progress at t=2s, clears at t=3s, settles at t=33s.
        t.observe(
            1_000,
            &ProcessPollSample::Observed {
                workers: vec![worker(901, 1, 10)],
                driver_present: true,
                compiler_rss_bytes: 1 << 30,
            },
            None,
        );
        t.observe(
            2_000,
            &ProcessPollSample::Observed {
                workers: vec![worker(901, 1, 40)],
                driver_present: true,
                compiler_rss_bytes: 1 << 30,
            },
            None,
        );
        let clear = ProcessPollSample::Observed {
            workers: vec![],
            driver_present: false,
            compiler_rss_bytes: 0,
        };
        t.observe(3_000, &clear, None);
        assert!(t.observe(33_000, &clear, None));
        assert_eq!(t.phase(), StartupPhase::Initializing);
        // 15 minutes outside BuildingKernels (> 10m no_progress_limit_ms).
        t.observe(933_000, &clear, None);
        assert!(t.exhausted().is_none());
        // Episode 2: new compiler worker appears at t=933.5s -> must enter
        // BuildingKernels cleanly and NOT stall on entry.
        assert!(t.observe(
            933_500,
            &ProcessPollSample::Observed {
                workers: vec![worker(902, 2, 5)],
                driver_present: true,
                compiler_rss_bytes: 1 << 30,
            },
            None,
        ));
        assert_eq!(t.phase(), StartupPhase::BuildingKernels);
        assert!(
            t.exhausted().is_none(),
            "healthy second build episode must not stall from prior non-build gap: {:?}",
            t.exhausted()
        );
    }
}
