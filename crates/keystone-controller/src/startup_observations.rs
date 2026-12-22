//! ADR 0049 §§6–7: controller-owned live startup phase and kernel-build
//! progress cache.
//!
//! Fed by host `HostStartupObservation` frames (enrolled hosts) and in-process
//! `BuildWatch` callbacks (standalone embedded host), plus pre-arm
//! `waiting_for_build_slot` notices when a physical build-pool slot is held.
//! Read with zero I/O by management status, ADR 0046 desktop status, CLI, web
//! UI, and the router's `model_building_kernels` 503 fast path.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use keystone_domain::kernel_build::{StartupObservation, StartupPhase};
use tokio::sync::watch;

type Key = (String, u32, String);

/// Shared zero-I/O cache of active startup phase observations and a phase
/// transition watch channel for waiting inference requests.
pub struct StartupObservationCache {
    entries: RwLock<BTreeMap<Key, StartupObservation>>,
    phase_tx: watch::Sender<u64>,
}

impl Default for StartupObservationCache {
    fn default() -> Self {
        let (phase_tx, _) = watch::channel(0_u64);
        Self {
            entries: RwLock::new(BTreeMap::new()),
            phase_tx,
        }
    }
}

impl StartupObservationCache {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// True when no live startup observation is currently cached.
    pub fn is_empty(&self) -> bool {
        self.entries.read().map(|m| m.is_empty()).unwrap_or(true)
    }

    /// Record a live startup observation. Drops stale, reordered, or
    /// older-generation reports for the same `(deployment_id, instance_index,
    /// member_name)` scope (ADR 0049 §6). Returns `true` if accepted.
    pub fn record(&self, obs: StartupObservation) -> bool {
        let key = (
            obs.deployment_id.clone(),
            obs.instance_index,
            obs.member_name.clone(),
        );
        let mut phase_changed = false;
        let accepted = if let Ok(mut map) = self.entries.write() {
            if let Some(prev) = map.get(&key) {
                if obs.generation < prev.generation {
                    return false;
                }
                if obs.generation == prev.generation
                    && obs.operation_id == prev.operation_id
                    && obs.binding_id == prev.binding_id
                    && obs.sequence < prev.sequence
                {
                    return false;
                }
                if prev.phase != obs.phase {
                    phase_changed = true;
                }
            } else {
                phase_changed = true;
            }
            map.insert(key, obs);
            true
        } else {
            false
        };
        if accepted && phase_changed {
            self.phase_tx.send_modify(|n| *n = n.wrapping_add(1));
        }
        accepted
    }

    /// Remove all observations for one `(deployment_id, instance_index)` after
    /// verified completion, failure, or stop.
    pub fn clear_instance(&self, deployment_id: &str, instance_index: u32) {
        let mut changed = false;
        if let Ok(mut map) = self.entries.write() {
            let before = map.len();
            map.retain(|(dep, idx, _), _| !(dep == deployment_id && *idx == instance_index));
            changed = map.len() != before;
        }
        if changed {
            self.phase_tx.send_modify(|n| *n = n.wrapping_add(1));
        }
    }

    /// Remove all observations belonging to `operation_id`.
    pub fn clear_operation(&self, operation_id: &str) {
        let mut changed = false;
        if let Ok(mut map) = self.entries.write() {
            let before = map.len();
            map.retain(|_, obs| obs.operation_id != operation_id);
            changed = map.len() != before;
        }
        if changed {
            self.phase_tx.send_modify(|n| *n = n.wrapping_add(1));
        }
    }

    /// All cached startup observations for `deployment_id`.
    pub fn for_deployment(&self, deployment_id: &str) -> Vec<StartupObservation> {
        self.entries
            .read()
            .map(|map| {
                map.iter()
                    .filter(|((dep, _, _), _)| dep == deployment_id)
                    .map(|(_, obs)| obs.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Primary observation for one `(deployment_id, instance_index)` (prefers
    /// `BuildingKernels`, then `WaitingForBuildSlot`, then `CheckingReadiness`,
    /// then `Initializing`).
    pub fn for_instance(
        &self,
        deployment_id: &str,
        instance_index: u32,
    ) -> Option<StartupObservation> {
        let entries: Vec<_> = self
            .entries
            .read()
            .ok()?
            .iter()
            .filter(|((dep, idx, _), _)| dep == deployment_id && *idx == instance_index)
            .map(|(_, obs)| obs.clone())
            .collect();
        pick_primary(entries)
    }

    /// Primary observation across all instances of `deployment_id`.
    pub fn primary_for_deployment(&self, deployment_id: &str) -> Option<StartupObservation> {
        pick_primary(self.for_deployment(deployment_id))
    }

    /// True when any active startup observation for `deployment_id` is in
    /// `StartupPhase::BuildingKernels` (ADR 0049 §3 router fast path).
    pub fn is_building_kernels(&self, deployment_id: &str) -> bool {
        self.entries.read().is_ok_and(|map| {
            map.iter().any(|((dep, _, _), obs)| {
                dep == deployment_id && obs.phase == StartupPhase::BuildingKernels
            })
        })
    }

    /// Subscribe to phase transition ticks (router waits on this alongside
    /// activation join so waiting callers get HTTP 503 `model_building_kernels`
    /// promptly when compilation starts).
    pub fn subscribe_phase_changes(&self) -> watch::Receiver<u64> {
        self.phase_tx.subscribe()
    }

    /// Snapshot of every cached startup observation (zero I/O, for desktop
    /// projection).
    pub fn all(&self) -> Vec<StartupObservation> {
        self.entries
            .read()
            .map(|map| map.values().cloned().collect())
            .unwrap_or_default()
    }
}

fn phase_priority(phase: StartupPhase) -> u8 {
    match phase {
        StartupPhase::BuildingKernels => 4,
        StartupPhase::WaitingForBuildSlot => 3,
        StartupPhase::CheckingReadiness => 2,
        StartupPhase::Initializing => 1,
    }
}

fn pick_primary(entries: Vec<StartupObservation>) -> Option<StartupObservation> {
    entries
        .into_iter()
        .max_by_key(|obs| (phase_priority(obs.phase), obs.server_received_ms))
}

#[cfg(test)]
mod tests {
    use super::*;
    use keystone_domain::kernel_build::{CacheReuseStatus, ObservationStatus};

    fn sample(op: &str, gen: i64, seq: u64, phase: StartupPhase) -> StartupObservation {
        StartupObservation {
            operation_id: op.into(),
            deployment_id: "dep-1".into(),
            instance_index: 0,
            member_name: String::new(),
            generation: gen,
            binding_id: "bind-1".into(),
            engine_process: None,
            sequence: seq,
            host_observed_ms: 1000,
            server_received_ms: 1000 + seq as i64,
            phase,
            build_elapsed_ms: 5000,
            non_build_elapsed_ms: 1000,
            non_build_budget_ms: 120_000,
            no_progress_limit_ms: 600_000,
            build_safety_bound_ms: 28_800_000,
            last_output_age_ms: None,
            last_cpu_progress_age_ms: None,
            last_progress_age_ms: None,
            outputs_completed: None,
            outputs_reused: None,
            outputs_expected: None,
            unit_kind: None,
            scope: None,
            jobs: Some(4),
            jobs_source: None,
            cache_bytes: None,
            cache_delta_bytes: None,
            cache_reuse: CacheReuseStatus::Unverified,
            compiler_peak_bytes: None,
            observation_status: ObservationStatus::Available,
            pool_busy_operation: None,
            pool_busy_elapsed_ms: None,
            problem_code: None,
            legacy_host_fallback: false,
        }
    }

    // T55 (ADR 0049 §6): stale/reordered or older-generation observations are
    // dropped, and phase transitions notify subscribers.
    #[test]
    fn cache_enforces_monotonic_sequence_and_notifies_phase_change() {
        let cache = StartupObservationCache::new();
        let rx = cache.subscribe_phase_changes();
        let initial_tick = *rx.borrow();
        assert!(cache.record(sample("op-1", 2, 5, StartupPhase::Initializing)));
        assert!(*rx.borrow() > initial_tick);
        assert!(!cache.is_building_kernels("dep-1"));

        // Reordered sequence 4 for same op/gen/binding is dropped.
        assert!(!cache.record(sample("op-1", 2, 4, StartupPhase::BuildingKernels)));
        assert!(!cache.is_building_kernels("dep-1"));

        // Older generation 1 is dropped.
        assert!(!cache.record(sample("op-0", 1, 99, StartupPhase::BuildingKernels)));

        // Advancing sequence 6 enters BuildingKernels and bumps watch tick.
        let before = *rx.borrow();
        assert!(cache.record(sample("op-1", 2, 6, StartupPhase::BuildingKernels)));
        assert!(*rx.borrow() > before);
        assert!(cache.is_building_kernels("dep-1"));

        // Clearing removes it and wakes subscribers.
        cache.clear_instance("dep-1", 0);
        assert!(!cache.is_building_kernels("dep-1"));
        assert!(cache.for_deployment("dep-1").is_empty());
    }
}
