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

use keystone_domain::kernel_build::{StartupObservation, StartupPhase, OBSERVATION_STALE_AFTER_MS};
use tokio::sync::watch;

type Key = (String, u32, String);

/// Registration for an active startup/wake attempt authorized to publish live
/// observations for `(deployment_id, instance_index, member_name)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveAttempt {
    pub operation_id: String,
    pub generation: i64,
    pub binding_id: String,
    /// When `Some`, remote host frames are accepted only from this host ID.
    pub expected_host: Option<String>,
}

/// RAII guard returned by [`StartupObservationCache::register_active`].
/// Dropping the guard unregisters the attempt and clears any cached
/// observations belonging to that `(key, operation_id)` so no exit path
/// (completion, error, stop, timeout, or panic) can leave stale entries behind.
pub struct ActiveAttemptGuard {
    cache: Arc<StartupObservationCache>,
    key: Key,
    operation_id: String,
}

impl Drop for ActiveAttemptGuard {
    fn drop(&mut self) {
        self.cache.unregister_active(&self.key, &self.operation_id);
    }
}

/// Shared zero-I/O cache of active startup phase observations and a phase
/// transition watch channel for waiting inference requests.
pub struct StartupObservationCache {
    active: RwLock<BTreeMap<Key, ActiveAttempt>>,
    entries: RwLock<BTreeMap<Key, StartupObservation>>,
    phase_tx: watch::Sender<u64>,
}

impl Default for StartupObservationCache {
    fn default() -> Self {
        let (phase_tx, _) = watch::channel(0_u64);
        Self {
            active: RwLock::new(BTreeMap::new()),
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

    /// Register an active startup/wake attempt for `(deployment_id,
    /// instance_index, member_name)`. Remote `HostStartupObservation` frames
    /// are accepted only while a matching attempt is registered, and dropping
    /// the returned guard removes both the registration and its observations.
    pub fn register_active(
        self: &Arc<Self>,
        deployment_id: String,
        instance_index: u32,
        member_name: String,
        attempt: ActiveAttempt,
    ) -> ActiveAttemptGuard {
        let key = (deployment_id, instance_index, member_name);
        let operation_id = attempt.operation_id.clone();
        if let Ok(mut active) = self.active.write() {
            active.insert(key.clone(), attempt);
        }
        ActiveAttemptGuard {
            cache: self.clone(),
            key,
            operation_id,
        }
    }

    fn unregister_active(&self, key: &Key, operation_id: &str) {
        if let Ok(mut active) = self.active.write() {
            if active
                .get(key)
                .is_some_and(|a| a.operation_id == operation_id)
            {
                active.remove(key);
            }
        }
        let mut changed = false;
        if let Ok(mut entries) = self.entries.write() {
            if entries
                .get(key)
                .is_some_and(|obs| obs.operation_id == operation_id)
            {
                entries.remove(key);
                changed = true;
            }
        }
        if changed {
            self.phase_tx.send_modify(|n| *n = n.wrapping_add(1));
        }
    }

    /// Record a live startup observation received from an enrolled host's
    /// authenticated session. Rejects frames unless an active attempt is
    /// currently registered for `(deployment_id, instance_index, member_name)`
    /// on `host_id` with matching `operation_id`, `generation`, and (when
    /// registered) `binding_id` (ADR 0049 §6).
    pub fn record_from_host(&self, host_id: &str, obs: StartupObservation) -> bool {
        let key = (
            obs.deployment_id.clone(),
            obs.instance_index,
            obs.member_name.clone(),
        );
        let authorized = self.active.read().ok().is_some_and(|active| {
            active.get(&key).is_some_and(|reg| {
                reg.expected_host.as_deref() == Some(host_id)
                    && reg.operation_id == obs.operation_id
                    && reg.generation == obs.generation
                    && (reg.binding_id.is_empty() || reg.binding_id == obs.binding_id)
            })
        });
        if !authorized {
            return false;
        }
        self.record_inner(key, obs)
    }

    /// Record a live startup observation from an embedded/local watch or
    /// controller-owned pre-arm wait. Drops stale, reordered, wrong-operation,
    /// or older-generation reports for the same scope (ADR 0049 §6).
    pub fn record(&self, obs: StartupObservation) -> bool {
        let key = (
            obs.deployment_id.clone(),
            obs.instance_index,
            obs.member_name.clone(),
        );
        // If an active attempt is registered for this scope, refuse frames
        // belonging to a different operation/generation/binding.
        if let Ok(active) = self.active.read() {
            if let Some(reg) = active.get(&key) {
                if reg.operation_id != obs.operation_id
                    || reg.generation != obs.generation
                    || (!reg.binding_id.is_empty()
                        && !obs.binding_id.is_empty()
                        && reg.binding_id != obs.binding_id)
                {
                    return false;
                }
            }
        }
        self.record_inner(key, obs)
    }

    fn record_inner(&self, key: Key, obs: StartupObservation) -> bool {
        let mut phase_changed = false;
        let accepted = if let Ok(mut map) = self.entries.write() {
            if let Some(prev) = map.get(&key) {
                if obs.generation < prev.generation {
                    return false;
                }
                if obs.generation == prev.generation {
                    if obs.operation_id != prev.operation_id || obs.binding_id != prev.binding_id {
                        // A different operation or binding at the same
                        // generation can replace an earlier entry only when
                        // the previous entry is an older pre-arm slot wait or
                        // strictly newer receipt; never allow an out-of-order
                        // stale frame to overwrite a running attempt.
                        if prev.phase != StartupPhase::WaitingForBuildSlot
                            && obs.server_received_ms <= prev.server_received_ms
                        {
                            return false;
                        }
                    } else if obs.sequence < prev.sequence {
                        return false;
                    }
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
        if let Ok(mut active) = self.active.write() {
            active.retain(|(dep, idx, _), _| !(dep == deployment_id && *idx == instance_index));
        }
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
        if let Ok(mut active) = self.active.write() {
            active.retain(|_, reg| reg.operation_id != operation_id);
        }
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

    /// Remove pre-arm `WaitingForBuildSlot` observations (for example after an
    /// unarmed planned step expires); any still-queued start re-records its
    /// wait observation on its next poll.
    pub fn clear_waiting_for_build_slot(&self) {
        let mut changed = false;
        if let Ok(mut map) = self.entries.write() {
            let before = map.len();
            map.retain(|_, obs| obs.phase != StartupPhase::WaitingForBuildSlot);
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

    /// True when any FRESH active startup observation for `deployment_id` is in
    /// `StartupPhase::BuildingKernels` (ADR 0049 §§3, 6). Stale observations
    /// past `OBSERVATION_STALE_AFTER_MS` return `false` so lost/disconnected
    /// reports never permanently block activation or pause deadlines.
    pub fn is_building_kernels(&self, deployment_id: &str) -> bool {
        self.is_building_kernels_at(deployment_id, keystone_protocol::now_unix_ms())
    }

    pub fn is_building_kernels_at(&self, deployment_id: &str, now_server_ms: i64) -> bool {
        self.entries.read().is_ok_and(|map| {
            map.iter().any(|((dep, _, _), obs)| {
                dep == deployment_id
                    && obs.phase == StartupPhase::BuildingKernels
                    && obs.age_ms(now_server_ms) <= OBSERVATION_STALE_AFTER_MS
            })
        })
    }

    /// Fresh `BuildingKernels` check scoped to one `(deployment_id,
    /// instance_index)` for coordinator non-build pause decisions.
    pub fn is_instance_building_kernels(
        &self,
        deployment_id: &str,
        instance_index: u32,
        now_server_ms: i64,
    ) -> bool {
        self.entries.read().is_ok_and(|map| {
            map.iter().any(|((dep, idx, _), obs)| {
                dep == deployment_id
                    && *idx == instance_index
                    && obs.phase == StartupPhase::BuildingKernels
                    && obs.age_ms(now_server_ms) <= OBSERVATION_STALE_AFTER_MS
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

    fn sample(op: &str, gen: i64, seq: u64, phase: StartupPhase, now: i64) -> StartupObservation {
        StartupObservation {
            operation_id: op.into(),
            deployment_id: "dep-1".into(),
            instance_index: 0,
            member_name: String::new(),
            generation: gen,
            binding_id: "bind-1".into(),
            engine_process: None,
            sequence: seq,
            host_observed_ms: now,
            server_received_ms: now,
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
        let now = keystone_protocol::now_unix_ms();
        let rx = cache.subscribe_phase_changes();
        let initial_tick = *rx.borrow();
        assert!(cache.record(sample("op-1", 2, 5, StartupPhase::Initializing, now)));
        assert!(*rx.borrow() > initial_tick);
        assert!(!cache.is_building_kernels_at("dep-1", now));

        // Reordered sequence 4 for same op/gen/binding is dropped.
        assert!(!cache.record(sample("op-1", 2, 4, StartupPhase::BuildingKernels, now)));
        assert!(!cache.is_building_kernels_at("dep-1", now));

        // Older generation 1 is dropped.
        assert!(!cache.record(sample("op-0", 1, 99, StartupPhase::BuildingKernels, now)));

        // Advancing sequence 6 enters BuildingKernels and bumps watch tick.
        let before = *rx.borrow();
        assert!(cache.record(sample("op-1", 2, 6, StartupPhase::BuildingKernels, now)));
        assert!(*rx.borrow() > before);
        assert!(cache.is_building_kernels_at("dep-1", now));

        // Stale observations past OBSERVATION_STALE_AFTER_MS no longer count as building.
        assert!(!cache.is_building_kernels_at("dep-1", now + OBSERVATION_STALE_AFTER_MS + 1));

        // Clearing removes it and wakes subscribers.
        cache.clear_instance("dep-1", 0);
        assert!(!cache.is_building_kernels_at("dep-1", now));
        assert!(cache.for_deployment("dep-1").is_empty());
    }

    // T55 (ADR 0049 §6, B3): remote host frames must match an active registered
    // attempt on that host; wrong host, wrong op/binding, and post-drop frames
    // are dropped cleanly.
    #[test]
    fn host_frames_require_matching_active_registration_and_drop_after_guard() {
        let cache = StartupObservationCache::new();
        let now = keystone_protocol::now_unix_ms();

        // Unregistered host frame is dropped.
        assert!(!cache.record_from_host(
            "host-a",
            sample("op-1", 2, 1, StartupPhase::BuildingKernels, now)
        ));

        let guard = cache.register_active(
            "dep-1".into(),
            0,
            String::new(),
            ActiveAttempt {
                operation_id: "op-1".into(),
                generation: 2,
                binding_id: "bind-1".into(),
                expected_host: Some("host-a".into()),
            },
        );

        // Wrong host is rejected.
        assert!(!cache.record_from_host(
            "host-b",
            sample("op-1", 2, 1, StartupPhase::BuildingKernels, now)
        ));
        // Wrong operation is rejected.
        assert!(!cache.record_from_host(
            "host-a",
            sample("op-wrong", 2, 1, StartupPhase::BuildingKernels, now)
        ));
        // Exact match is accepted.
        assert!(cache.record_from_host(
            "host-a",
            sample("op-1", 2, 1, StartupPhase::BuildingKernels, now)
        ));
        assert!(cache.is_building_kernels_at("dep-1", now));

        // Dropping guard clears observation and rejects late host frames.
        drop(guard);
        assert!(!cache.is_building_kernels_at("dep-1", now));
        assert!(!cache.record_from_host(
            "host-a",
            sample("op-1", 2, 2, StartupPhase::BuildingKernels, now + 100)
        ));
    }

    // T55 (ADR 0049 §6, N1): single-instance remote launch/wake registers
    // under `member_id = "head"` matching `RemoteLaunchBinding`; host frames
    // stamped with `member_name = "head"` must be accepted by
    // `record_from_host`, drive `is_instance_building_kernels` + `for_instance`,
    // and clear on guard drop.
    #[test]
    fn remote_single_host_head_frame_drives_build_pause_and_clears_on_drop() {
        let cache = StartupObservationCache::new();
        let guard = cache.register_active(
            "dep-1".into(),
            0,
            "head".into(),
            ActiveAttempt {
                operation_id: "op-remote-1".into(),
                generation: 2,
                binding_id: "bind-remote-1".into(),
                expected_host: Some("host-a".into()),
            },
        );
        let mut frame = sample("op-remote-1", 2, 1, StartupPhase::BuildingKernels, 20_000);
        frame.member_name = "head".into();
        frame.binding_id = "bind-remote-1".into();
        assert!(
            cache.record_from_host("host-a", frame),
            "enrolled host frame with member_name=\"head\" must be accepted"
        );
        assert!(cache.is_instance_building_kernels("dep-1", 0, 25_000));
        assert!(cache.is_building_kernels_at("dep-1", 25_000));
        assert_eq!(
            cache.for_instance("dep-1", 0).unwrap().phase,
            StartupPhase::BuildingKernels
        );
        drop(guard);
        assert!(!cache.is_instance_building_kernels("dep-1", 0, 25_000));
        assert!(cache.for_instance("dep-1", 0).is_none());
    }
}
