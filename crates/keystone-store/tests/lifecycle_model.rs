//! ADR 0009 bounded formal model verification and concrete SQLite regression
//! suite for `dispatch.rs`, `ordinary_lifecycle/park.rs`,
//! `ordinary_lifecycle/cleanup.rs`, `ordinary_lifecycle/reconcile.rs`, and
//! `ordinary_lifecycle/retired_leases.rs`.
//!
//! Part A exhaustively explores the bounded state machine specified in
//! `docs/formal/LifecycleUncertainDispatch.tla` (`MaxEpoch = 2, MaxGen = 2,
//! MaxLeases = 2`) and checks all 9 state invariants and 3 two-state action
//! invariants on every reachable state and transition, plus negative controls.
//!
//! Part B drives the real SQLite `keystone_store::Store` through the critical
//! multi-step interleavings exposed by the model.
//!
//! CPU and SQLite tests only: passing here verifies state-machine safety
//! invariants and is not live engine qualification.

use std::collections::{HashSet, VecDeque};

use keystone_config::effective::resolve_effective;
use keystone_domain::completion::{
    CleanupEvidence, CompletionEvidence, EffectObservation, OwnedLaunchReceipt, ProcessIdentity,
};
use keystone_domain::resources::{MemoryLimit, MemoryObservation};
use keystone_scheduler::residency::AdmissionContext;
use keystone_store::dispatch::{CoordinatorSession, DispatchError, DispatchRequest};
use keystone_store::lifecycle::{ArmResult, DeploymentFence, LifecycleError};
use keystone_store::managed_configuration::HostTarget;
use keystone_store::ordinary_lifecycle::engine_exit::{EngineExit, ExitSource};
use keystone_store::ordinary_lifecycle::park::{ResidencyArm, ResidencyKind};
use keystone_store::ordinary_lifecycle::reconcile::Reconciled;
use keystone_store::ordinary_lifecycle::recovery::RemoteReadinessEvidence;
use keystone_store::ordinary_lifecycle::retired_leases::QuiescenceEvidence;
use keystone_store::Store;
use rusqlite::Connection;
use serde_json::{json, Value};

// ===========================================================================
// Part A — Exhaustive Bounded BFS Model Checker
// Exact mirror of docs/formal/LifecycleUncertainDispatch.tla
// ===========================================================================

const MAX_EPOCH: u8 = 2;
const MAX_GEN: u8 = 2;
const MAX_LEASES: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum InstState {
    Stopped,
    Ready,
    Parked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum BindingState {
    Released,
    Live,
    Uncertain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum OwnerPhase {
    None,
    Ready,
    ParkingPeak,
    Parked,
    WakePeak,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ResKind {
    None,
    Park,
    Restore,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum StepState {
    None,
    Planned,
    Armed,
    Uncertain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum LeaseDisp {
    Inflight,
    CancellingAnswered,
    CancellingUnanswered,
    Uncertain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct LeaseSlot {
    gen: u8,
    sess: u8,
    disp: LeaseDisp,
}

/// Bitmask mirroring `closures \subseteq {"switch", "host_session", "engine_exit"}`.
const CLOSURE_SWITCH: u8 = 0b001;
const CLOSURE_HOST_SESSION: u8 = 0b010;
const CLOSURE_ENGINE_EXIT: u8 = 0b100;
const ALL_CLOSURES: [u8; 3] = [CLOSURE_SWITCH, CLOSURE_HOST_SESSION, CLOSURE_ENGINE_EXIT];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct ModelState {
    epoch: u8,
    gen: u8,
    inst_state: InstState,
    binding: BindingState,
    owner_phase: OwnerPhase,
    dispatch_open: bool,
    closures: u8,
    suspended: bool,
    res_kind: ResKind,
    res_step: StepState,
    res_session: u8,
    reopens_dispatch: bool,
    stop_step: StepState,
    stop_session: u8,
    retiring: bool,
    rev_drift: bool,
    row_deleted: bool,
    leases: [Option<LeaseSlot>; MAX_LEASES],
}

impl ModelState {
    fn init() -> Self {
        Self {
            epoch: 1,
            gen: 0,
            inst_state: InstState::Stopped,
            binding: BindingState::Released,
            owner_phase: OwnerPhase::None,
            dispatch_open: false,
            closures: 0,
            suspended: false,
            res_kind: ResKind::None,
            res_step: StepState::None,
            res_session: 0,
            reopens_dispatch: false,
            stop_step: StepState::None,
            stop_session: 0,
            retiring: false,
            rev_drift: false,
            row_deleted: false,
            leases: [None; MAX_LEASES],
        }
    }

    fn active_lease_count(&self) -> usize {
        self.leases.iter().filter(|slot| slot.is_some()).count()
    }

    fn has_any_lease(&self) -> bool {
        self.leases.iter().any(Option::is_some)
    }

    fn has_retired_leases(&self) -> bool {
        self.leases
            .iter()
            .flatten()
            .any(|slot| slot.sess < self.epoch)
    }

    fn has_uncertain_step(&self) -> bool {
        self.res_step == StepState::Uncertain || self.stop_step == StepState::Uncertain
    }

    fn has_active_step(&self) -> bool {
        self.res_step != StepState::None || self.stop_step != StepState::None
    }

    fn can_reopen_dispatch(&self, next_closures: u8) -> bool {
        !self.suspended && next_closures == 0 && !self.has_retired_leases()
    }

    fn first_empty_slot(&self) -> Option<usize> {
        self.leases.iter().position(Option::is_none)
    }

    /// Check TypeOK and all 9 state invariants from `LifecycleUncertainDispatch.tla`.
    fn check_invariants(&self) -> Result<(), &'static str> {
        // TypeOK
        if !(1..=MAX_EPOCH).contains(&self.epoch) || self.gen > MAX_GEN || self.closures > 0b111 {
            return Err("TypeOK");
        }
        // 1. InvNoDispatchWhenClosedOrNotReady
        if self.dispatch_open
            && (self.inst_state != InstState::Ready
                || self.binding != BindingState::Live
                || self.closures != 0
                || self.has_retired_leases()
                || self.has_active_step()
                || self.row_deleted)
        {
            return Err("InvNoDispatchWhenClosedOrNotReady");
        }
        // 2. InvUncertaintyRetainsAccounting
        if self.has_uncertain_step()
            && (self.binding == BindingState::Released
                || self.owner_phase == OwnerPhase::None
                || self.dispatch_open
                || self.row_deleted)
        {
            return Err("InvUncertaintyRetainsAccounting");
        }
        // 3. InvPeakNeverShrinksWhileInFlight
        if self.res_kind == ResKind::Park
            && matches!(self.res_step, StepState::Armed | StepState::Uncertain)
            && self.owner_phase != OwnerPhase::ParkingPeak
        {
            return Err("InvPeakNeverShrinksWhileInFlight");
        }
        if self.res_kind == ResKind::Restore
            && matches!(self.res_step, StepState::Armed | StepState::Uncertain)
            && self.owner_phase != OwnerPhase::WakePeak
        {
            return Err("InvPeakNeverShrinksWhileInFlight");
        }
        if matches!(self.stop_step, StepState::Armed | StepState::Uncertain)
            && (self.binding != BindingState::Uncertain || self.owner_phase == OwnerPhase::None)
        {
            return Err("InvPeakNeverShrinksWhileInFlight");
        }
        // 4. InvActiveSessionOwnsArmedSteps
        if (self.res_step == StepState::Armed && self.res_session != self.epoch)
            || (self.stop_step == StepState::Armed && self.stop_session != self.epoch)
            || self
                .leases
                .iter()
                .flatten()
                .any(|l| l.disp != LeaseDisp::Uncertain && l.sess != self.epoch)
        {
            return Err("InvActiveSessionOwnsArmedSteps");
        }
        // 5. InvParkRequiresZeroLeases
        if ((self.res_kind == ResKind::Park && self.res_step == StepState::Armed)
            || self.inst_state == InstState::Parked)
            && self.has_any_lease()
        {
            return Err("InvParkRequiresZeroLeases");
        }
        // 6. InvNoReleaseWithoutGoneEvidence
        if (self.owner_phase == OwnerPhase::None) != (self.binding == BindingState::Released) {
            return Err("InvNoReleaseWithoutGoneEvidence");
        }
        if self.binding == BindingState::Released
            && (self.inst_state != InstState::Stopped
                || self.has_any_lease()
                || self.dispatch_open
                || self.res_step != StepState::None
                || self.stop_step != StepState::None)
        {
            return Err("InvNoReleaseWithoutGoneEvidence");
        }
        // 7. InvReconcileNeverDeletesHeld
        if self.row_deleted
            && (!self.retiring
                || self.binding != BindingState::Released
                || self.owner_phase != OwnerPhase::None
                || self.has_any_lease()
                || self.has_active_step()
                || self.dispatch_open)
        {
            return Err("InvReconcileNeverDeletesHeld");
        }
        // 8. InvLeaseBoundsIncludeUncertain
        if self.active_lease_count() > MAX_LEASES {
            return Err("InvLeaseBoundsIncludeUncertain");
        }
        // 9. InvResidencyConsistency
        if (self.res_step == StepState::None) != (self.res_kind == ResKind::None)
            || (self.res_step == StepState::None) != (self.res_session == 0)
            || (self.stop_step == StepState::None) != (self.stop_session == 0)
            || (self.res_kind == ResKind::Restore && self.reopens_dispatch)
            || (self.res_step == StepState::None && self.reopens_dispatch)
        {
            return Err("InvResidencyConsistency");
        }
        Ok(())
    }

    /// Check two-state `ActionSafety` from `LifecycleUncertainDispatch.tla`.
    fn check_transition(&self, next: &Self) -> Result<(), &'static str> {
        // At-most-once arming of uncertain residency
        if self.res_step == StepState::Uncertain {
            if !matches!(next.res_step, StepState::Uncertain | StepState::None) {
                return Err("ActionSafety:NoRearmUncertain");
            }
            if next.res_step == StepState::None
                && (next.binding != BindingState::Released || next.owner_phase != OwnerPhase::None)
            {
                return Err("ActionSafety:UncertainClearedWithoutGoneEvidence");
            }
        }
        // No new lease granted while closed/suspended/not Ready/closures/retired leases
        if next.active_lease_count() > self.active_lease_count()
            && (self.inst_state != InstState::Ready
                || !self.dispatch_open
                || self.suspended
                || self.closures != 0
                || self.has_retired_leases())
        {
            return Err("ActionSafety:NoGrantWhenClosed");
        }
        // Reopening dispatch never overrides suspension, closures, or retired leases
        if !self.dispatch_open
            && next.dispatch_open
            && (next.inst_state != InstState::Ready
                || next.suspended
                || next.closures != 0
                || next.has_retired_leases()
                || next.res_step != StepState::None
                || next.stop_step != StepState::None)
        {
            return Err("ActionSafety:NoReopenOverClosureOrRestart");
        }
        Ok(())
    }

    /// Enumerate every enabled `Next` transition from `self`.
    fn successors(&self) -> Vec<(&'static str, Self)> {
        let mut out = Vec::new();

        // BeginCoordinatorSession
        if self.epoch < MAX_EPOCH {
            let mut n = *self;
            n.epoch += 1;
            n.dispatch_open = false;
            n.closures &= !CLOSURE_SWITCH;
            if n.res_step == StepState::Armed {
                n.res_step = StepState::Uncertain;
            }
            if n.stop_step == StepState::Armed {
                n.stop_step = StepState::Uncertain;
            }
            for slot in n.leases.iter_mut().flatten() {
                slot.disp = LeaseDisp::Uncertain;
            }
            out.push(("BeginCoordinatorSession", n));
        }

        // CompleteColdStart
        if !self.row_deleted
            && !self.retiring
            && !self.suspended
            && self.inst_state == InstState::Stopped
            && self.binding == BindingState::Released
            && self.owner_phase == OwnerPhase::None
            && !self.has_active_step()
            && !self.has_any_lease()
            && self.gen < MAX_GEN
        {
            let mut n = *self;
            n.gen += 1;
            n.inst_state = InstState::Ready;
            n.binding = BindingState::Live;
            n.owner_phase = OwnerPhase::Ready;
            n.dispatch_open = true;
            n.closures = 0;
            n.rev_drift = false;
            out.push(("CompleteColdStart", n));
        }

        // GrantDispatch (matches dispatch.rs `grant_in`: ready, dispatch_open, !suspended, bound)
        if !self.row_deleted
            && self.inst_state == InstState::Ready
            && self.dispatch_open
            && !self.suspended
        {
            if let Some(slot) = self.first_empty_slot() {
                let mut n = *self;
                n.leases[slot] = Some(LeaseSlot {
                    gen: self.gen,
                    sess: self.epoch,
                    disp: LeaseDisp::Inflight,
                });
                out.push(("GrantDispatch", n));
            }
        }

        // Per-slot lease transitions
        for i in 0..MAX_LEASES {
            let Some(slot) = self.leases[i] else {
                continue;
            };
            if slot.sess == self.epoch {
                // FinishDispatch
                let mut n = *self;
                n.leases[i] = None;
                out.push(("FinishDispatch", n));

                // MarkDispatchUncertain (dispatch.rs `settle_in` has no disposition guard)
                if slot.disp != LeaseDisp::Uncertain {
                    let mut n = *self;
                    n.leases[i].as_mut().unwrap().disp = LeaseDisp::Uncertain;
                    out.push(("MarkDispatchUncertain", n));
                }

                if slot.disp == LeaseDisp::Inflight {
                    // CancelDispatchAnswered
                    let mut n = *self;
                    n.leases[i].as_mut().unwrap().disp = LeaseDisp::CancellingAnswered;
                    out.push(("CancelDispatchAnswered", n));

                    // CancelDispatchUnanswered
                    let mut n = *self;
                    n.leases[i].as_mut().unwrap().disp = LeaseDisp::CancellingUnanswered;
                    out.push(("CancelDispatchUnanswered", n));
                }
            }
        }

        // SettleAnsweredCancellationsOnQuiescence
        if self.inst_state == InstState::Ready
            && self.binding == BindingState::Live
            && self
                .leases
                .iter()
                .flatten()
                .any(|l| l.sess == self.epoch && l.disp == LeaseDisp::CancellingAnswered)
        {
            let mut n = *self;
            for slot in &mut n.leases {
                if let Some(l) = slot {
                    if l.sess == self.epoch && l.disp == LeaseDisp::CancellingAnswered {
                        *slot = None;
                    }
                }
            }
            out.push(("SettleAnsweredCancellationsOnQuiescence", n));
        }

        // AbandonRetiredLeasesOnQuiescence
        if self.inst_state == InstState::Ready
            && self.binding == BindingState::Live
            && self.has_retired_leases()
            && self
                .leases
                .iter()
                .flatten()
                .filter(|l| l.sess < self.epoch)
                .all(|l| l.gen == self.gen)
        {
            let mut n = *self;
            for slot in &mut n.leases {
                if let Some(l) = slot {
                    if l.sess < self.epoch {
                        *slot = None;
                    }
                }
            }
            out.push(("AbandonRetiredLeasesOnQuiescence", n));
        }

        // ReopenOnFreshReadiness
        if !self.row_deleted
            && self.inst_state == InstState::Ready
            && self.binding == BindingState::Live
            && !self.dispatch_open
            && !self.has_active_step()
            && self.can_reopen_dispatch(self.closures)
        {
            let mut n = *self;
            n.dispatch_open = true;
            out.push(("ReopenOnFreshReadiness", n));
        }

        // RecordClosure / ClearClosure
        for r in ALL_CLOSURES {
            if matches!(self.inst_state, InstState::Ready | InstState::Parked)
                && (self.closures & r) == 0
            {
                let mut n = *self;
                n.closures |= r;
                n.dispatch_open = false;
                out.push(("RecordClosure", n));
            }
            if (self.closures & r) != 0 {
                let mut n = *self;
                n.closures &= !r;
                out.push(("ClearClosure", n));
            }
        }

        // ToggleSuspended
        {
            let mut n = *self;
            n.suspended = !n.suspended;
            out.push(("ToggleSuspended", n));
        }

        // AcceptPark
        if !self.row_deleted
            && self.inst_state == InstState::Ready
            && self.binding == BindingState::Live
            && self.owner_phase == OwnerPhase::Ready
            && !self.has_active_step()
        {
            let mut n = *self;
            n.res_kind = ResKind::Park;
            n.res_step = StepState::Planned;
            n.res_session = self.epoch;
            n.reopens_dispatch = self.dispatch_open;
            n.dispatch_open = false;
            out.push(("AcceptPark", n));
        }

        // ArmPark
        if self.res_kind == ResKind::Park
            && self.res_step == StepState::Planned
            && self.res_session == self.epoch
            && self.inst_state == InstState::Ready
            && self.binding == BindingState::Live
            && self.owner_phase == OwnerPhase::Ready
            && !self.has_any_lease()
        {
            let mut n = *self;
            n.res_step = StepState::Armed;
            n.owner_phase = OwnerPhase::ParkingPeak;
            out.push(("ArmPark", n));
        }

        // CompletePark
        if self.res_kind == ResKind::Park
            && self.res_step == StepState::Armed
            && self.res_session == self.epoch
            && self.inst_state == InstState::Ready
            && self.binding == BindingState::Live
            && self.owner_phase == OwnerPhase::ParkingPeak
            && !self.has_any_lease()
        {
            let mut n = *self;
            n.inst_state = InstState::Parked;
            n.owner_phase = OwnerPhase::Parked;
            n.dispatch_open = false;
            n.res_kind = ResKind::None;
            n.res_step = StepState::None;
            n.res_session = 0;
            n.reopens_dispatch = false;
            out.push(("CompletePark", n));
        }

        // CancelPlannedPark
        if self.res_kind == ResKind::Park
            && self.res_step == StepState::Planned
            && self.res_session == self.epoch
        {
            let mut n = *self;
            n.res_kind = ResKind::None;
            n.res_step = StepState::None;
            n.res_session = 0;
            n.reopens_dispatch = false;
            if self.reopens_dispatch
                && self.inst_state == InstState::Ready
                && self.can_reopen_dispatch(self.closures)
            {
                n.dispatch_open = true;
            }
            out.push(("CancelPlannedPark", n));
        }

        // RefuseArmedPark
        if self.res_kind == ResKind::Park
            && self.res_step == StepState::Armed
            && self.res_session == self.epoch
            && self.owner_phase == OwnerPhase::ParkingPeak
        {
            let mut n = *self;
            n.owner_phase = OwnerPhase::Ready;
            n.res_kind = ResKind::None;
            n.res_step = StepState::None;
            n.res_session = 0;
            n.reopens_dispatch = false;
            if self.reopens_dispatch
                && self.inst_state == InstState::Ready
                && self.can_reopen_dispatch(self.closures)
            {
                n.dispatch_open = true;
            }
            out.push(("RefuseArmedPark", n));
        }

        // MarkResidencyUncertain
        if self.res_step == StepState::Armed && self.res_session == self.epoch {
            let mut n = *self;
            n.res_step = StepState::Uncertain;
            n.dispatch_open = false;
            out.push(("MarkResidencyUncertain", n));
        }

        // AcceptRestore
        if !self.row_deleted
            && self.inst_state == InstState::Parked
            && self.binding == BindingState::Live
            && self.owner_phase == OwnerPhase::Parked
            && !self.has_active_step()
        {
            let mut n = *self;
            n.res_kind = ResKind::Restore;
            n.res_step = StepState::Planned;
            n.res_session = self.epoch;
            n.reopens_dispatch = false;
            out.push(("AcceptRestore", n));
        }

        // ArmRestore
        if self.res_kind == ResKind::Restore
            && self.res_step == StepState::Planned
            && self.res_session == self.epoch
            && self.inst_state == InstState::Parked
            && self.binding == BindingState::Live
            && self.owner_phase == OwnerPhase::Parked
        {
            let mut n = *self;
            n.res_step = StepState::Armed;
            n.owner_phase = OwnerPhase::WakePeak;
            out.push(("ArmRestore", n));
        }

        // CompleteRestore
        if self.res_kind == ResKind::Restore
            && self.res_step == StepState::Armed
            && self.res_session == self.epoch
            && self.inst_state == InstState::Parked
            && self.binding == BindingState::Live
            && self.owner_phase == OwnerPhase::WakePeak
        {
            let mut n = *self;
            n.inst_state = InstState::Ready;
            n.owner_phase = OwnerPhase::Ready;
            n.dispatch_open = self.can_reopen_dispatch(self.closures);
            n.res_kind = ResKind::None;
            n.res_step = StepState::None;
            n.res_session = 0;
            n.reopens_dispatch = false;
            out.push(("CompleteRestore", n));
        }

        // CancelPlannedRestore
        if self.res_kind == ResKind::Restore
            && self.res_step == StepState::Planned
            && self.res_session == self.epoch
        {
            let mut n = *self;
            n.res_kind = ResKind::None;
            n.res_step = StepState::None;
            n.res_session = 0;
            n.reopens_dispatch = false;
            out.push(("CancelPlannedRestore", n));
        }

        // RefuseArmedRestore
        if self.res_kind == ResKind::Restore
            && self.res_step == StepState::Armed
            && self.res_session == self.epoch
            && self.owner_phase == OwnerPhase::WakePeak
        {
            let mut n = *self;
            n.owner_phase = OwnerPhase::Parked;
            n.res_kind = ResKind::None;
            n.res_step = StepState::None;
            n.res_session = 0;
            n.reopens_dispatch = false;
            out.push(("RefuseArmedRestore", n));
        }

        // AdoptResidencyAfterRestart
        if matches!(self.res_step, StepState::Planned | StepState::Uncertain)
            && self.res_session < self.epoch
        {
            let mut n = *self;
            if self.res_step == StepState::Planned {
                n.res_kind = ResKind::None;
                n.res_step = StepState::None;
                n.res_session = 0;
                n.reopens_dispatch = false;
            } else {
                n.res_session = self.epoch;
                n.reopens_dispatch = false;
            }
            out.push(("AdoptResidencyAfterRestart", n));
        }

        // AcceptStop
        if !self.row_deleted
            && self.binding != BindingState::Released
            && self.stop_step == StepState::None
            && self.res_step != StepState::Armed
            && (self.res_step == StepState::None || self.res_session == self.epoch)
        {
            let mut n = *self;
            n.stop_step = StepState::Planned;
            n.stop_session = self.epoch;
            n.dispatch_open = false;
            if self.res_step == StepState::Planned {
                n.res_kind = ResKind::None;
                n.res_step = StepState::None;
                n.res_session = 0;
                n.reopens_dispatch = false;
            }
            out.push(("AcceptStop", n));
        }

        // ArmStop
        if self.stop_step == StepState::Planned
            && self.stop_session == self.epoch
            && self.binding != BindingState::Released
        {
            let mut n = *self;
            n.stop_step = StepState::Armed;
            n.binding = BindingState::Uncertain;
            n.dispatch_open = false;
            out.push(("ArmStop", n));
        }

        // MarkStopUncertain
        if self.stop_step == StepState::Armed && self.stop_session == self.epoch {
            let mut n = *self;
            n.stop_step = StepState::Uncertain;
            n.dispatch_open = false;
            out.push(("MarkStopUncertain", n));
        }

        // ReissueStop
        if (self.stop_step == StepState::Uncertain
            || (self.stop_step == StepState::Planned && self.stop_session < self.epoch))
            && self.binding != BindingState::Released
        {
            let mut n = *self;
            n.stop_step = StepState::Planned;
            n.stop_session = self.epoch;
            n.dispatch_open = false;
            out.push(("ReissueStop", n));
        }

        // CompleteStopOnGoneEvidence (cleanup.rs `unproven` refuses cross-generation leases)
        if self.stop_step == StepState::Armed
            && self.stop_session == self.epoch
            && self.binding == BindingState::Uncertain
            && self.leases.iter().flatten().all(|l| l.gen == self.gen)
        {
            let mut n = *self;
            n.inst_state = InstState::Stopped;
            n.binding = BindingState::Released;
            n.owner_phase = OwnerPhase::None;
            n.dispatch_open = false;
            n.closures = 0;
            n.res_kind = ResKind::None;
            n.res_step = StepState::None;
            n.res_session = 0;
            n.reopens_dispatch = false;
            n.stop_step = StepState::None;
            n.stop_session = 0;
            n.leases = [None; MAX_LEASES];
            out.push(("CompleteStopOnGoneEvidence", n));
        }

        // DeclareCountDecrease
        if !self.row_deleted && !self.retiring {
            let mut n = *self;
            n.retiring = true;
            out.push(("DeclareCountDecrease", n));
        }

        // DeclareRevisionDrift
        if !self.row_deleted
            && !self.retiring
            && self.binding != BindingState::Released
            && !self.rev_drift
        {
            let mut n = *self;
            n.rev_drift = true;
            out.push(("DeclareRevisionDrift", n));
        }

        // ReconcileStopHeld
        if !self.row_deleted
            && self.binding != BindingState::Released
            && (self.retiring || self.rev_drift)
            && self.stop_step == StepState::None
            && !(self.res_kind == ResKind::Restore && self.res_step != StepState::None)
            && self.res_step != StepState::Armed
            && (self.res_step == StepState::None || self.res_session == self.epoch)
        {
            let mut n = *self;
            n.stop_step = StepState::Planned;
            n.stop_session = self.epoch;
            n.dispatch_open = false;
            if self.res_step == StepState::Planned {
                n.res_kind = ResKind::None;
                n.res_step = StepState::None;
                n.res_session = 0;
                n.reopens_dispatch = false;
            }
            out.push(("ReconcileStopHeld", n));
        }

        // ReconcileDeleteRetiredRow
        if !self.row_deleted
            && self.retiring
            && self.binding == BindingState::Released
            && self.owner_phase == OwnerPhase::None
            && !self.has_active_step()
            && !self.has_any_lease()
        {
            let mut n = *self;
            n.row_deleted = true;
            out.push(("ReconcileDeleteRetiredRow", n));
        }

        out
    }
}

// T10 T20 T33 T34 (ADR 0009): exhaustively explore every reachable state of
// `LifecycleUncertainDispatch.tla` (MaxEpoch=2, MaxGen=2, MaxLeases=2) and
// assert all 9 state invariants and all 3 action invariants hold everywhere.
#[test]
fn bounded_tla_model_exhaustively_satisfies_all_safety_invariants() {
    let init = ModelState::init();
    init.check_invariants().expect("Init satisfies invariants");

    let mut visited: HashSet<ModelState> = HashSet::new();
    let mut queue: VecDeque<ModelState> = VecDeque::new();
    visited.insert(init);
    queue.push_back(init);

    let mut transitions: usize = 0;
    let mut saw_uncertain_park_after_restart = false;
    let mut saw_uncertain_restore_after_restart = false;
    let mut saw_retired_row_deleted = false;
    let mut saw_abandoned_retired_leases = false;
    let mut saw_unanswered_cancellation = false;
    let mut saw_closure_during_planned_park = false;
    let mut saw_adopt_residency = false;

    while let Some(state) = queue.pop_front() {
        for (action, next) in state.successors() {
            transitions += 1;
            if let Err(inv) = next.check_invariants() {
                panic!("invariant {inv} violated after {action}:\nfrom: {state:?}\nto:   {next:?}");
            }
            if let Err(inv) = state.check_transition(&next) {
                panic!(
                    "action invariant {inv} violated on {action}:\nfrom: {state:?}\nto:   {next:?}"
                );
            }
            if action == "BeginCoordinatorSession"
                && next.res_kind == ResKind::Park
                && next.res_step == StepState::Uncertain
            {
                saw_uncertain_park_after_restart = true;
            }
            if action == "BeginCoordinatorSession"
                && next.res_kind == ResKind::Restore
                && next.res_step == StepState::Uncertain
            {
                saw_uncertain_restore_after_restart = true;
            }
            if next.row_deleted {
                saw_retired_row_deleted = true;
            }
            if action == "AbandonRetiredLeasesOnQuiescence" {
                saw_abandoned_retired_leases = true;
            }
            if action == "CancelDispatchUnanswered" {
                saw_unanswered_cancellation = true;
            }
            if action == "RecordClosure"
                && state.res_kind == ResKind::Park
                && state.res_step == StepState::Planned
            {
                saw_closure_during_planned_park = true;
            }
            if action == "AdoptResidencyAfterRestart" {
                saw_adopt_residency = true;
            }
            if visited.insert(next) {
                queue.push_back(next);
            }
        }
    }

    eprintln!(
        "LifecycleUncertainDispatch BFS: {} distinct reachable states, {} transitions verified",
        visited.len(),
        transitions
    );
    assert_eq!(
        visited.len(),
        61_020,
        "model state space drifted from TLC distinct state count (61,020): {} states, {} transitions",
        visited.len(),
        transitions
    );
    assert!(
        transitions > 5_000,
        "model transitions unexpectedly small: {} transitions",
        transitions
    );
    assert!(saw_uncertain_park_after_restart);
    assert!(saw_uncertain_restore_after_restart);
    assert!(saw_retired_row_deleted);
    assert!(saw_abandoned_retired_leases);
    assert!(saw_unanswered_cancellation);
    assert!(saw_closure_during_planned_park);
    assert!(saw_adopt_residency);
}

// T20 T33 T34 (ADR 0009 A1): constructed negative-control states and
// transitions proving every one of the 9 state invariants (plus TypeOK) and
// every one of the 4 ActionSafety branches rejects violations.
#[test]
fn negative_control_states_and_transitions_trigger_every_safety_invariant() {
    // TypeOK
    let bad_type = ModelState {
        epoch: MAX_EPOCH + 1,
        ..ModelState::init()
    };
    assert_eq!(bad_type.check_invariants(), Err("TypeOK"));

    // 1. InvNoDispatchWhenClosedOrNotReady
    let closed_by_exit = ModelState {
        gen: 1,
        inst_state: InstState::Ready,
        binding: BindingState::Live,
        owner_phase: OwnerPhase::Ready,
        dispatch_open: false,
        closures: CLOSURE_ENGINE_EXIT,
        ..ModelState::init()
    };
    let bad_reopen = ModelState {
        dispatch_open: true,
        ..closed_by_exit
    };
    assert_eq!(
        bad_reopen.check_invariants(),
        Err("InvNoDispatchWhenClosedOrNotReady")
    );

    // 2. InvUncertaintyRetainsAccounting
    let bad_uncertain_released = ModelState {
        gen: 1,
        inst_state: InstState::Ready,
        binding: BindingState::Released,
        owner_phase: OwnerPhase::None,
        res_kind: ResKind::Park,
        res_step: StepState::Uncertain,
        res_session: 1,
        ..ModelState::init()
    };
    assert_eq!(
        bad_uncertain_released.check_invariants(),
        Err("InvUncertaintyRetainsAccounting")
    );

    // 3. InvPeakNeverShrinksWhileInFlight
    let bad_shrink = ModelState {
        gen: 1,
        inst_state: InstState::Parked,
        binding: BindingState::Live,
        owner_phase: OwnerPhase::Parked,
        res_kind: ResKind::Restore,
        res_step: StepState::Armed,
        res_session: 1,
        ..ModelState::init()
    };
    assert_eq!(
        bad_shrink.check_invariants(),
        Err("InvPeakNeverShrinksWhileInFlight")
    );

    // 4. InvActiveSessionOwnsArmedSteps
    let stale_armed = ModelState {
        epoch: 2,
        gen: 1,
        inst_state: InstState::Ready,
        binding: BindingState::Live,
        owner_phase: OwnerPhase::ParkingPeak,
        res_kind: ResKind::Park,
        res_step: StepState::Armed,
        res_session: 1,
        ..ModelState::init()
    };
    assert_eq!(
        stale_armed.check_invariants(),
        Err("InvActiveSessionOwnsArmedSteps")
    );

    // 5. InvParkRequiresZeroLeases
    let mut bad_park_with_lease = ModelState {
        gen: 1,
        inst_state: InstState::Ready,
        binding: BindingState::Live,
        owner_phase: OwnerPhase::ParkingPeak,
        res_kind: ResKind::Park,
        res_step: StepState::Armed,
        res_session: 1,
        ..ModelState::init()
    };
    bad_park_with_lease.leases[0] = Some(LeaseSlot {
        gen: 1,
        sess: 1,
        disp: LeaseDisp::Uncertain,
    });
    assert_eq!(
        bad_park_with_lease.check_invariants(),
        Err("InvParkRequiresZeroLeases")
    );

    // 6. InvNoReleaseWithoutGoneEvidence
    let bad_owner_without_binding = ModelState {
        gen: 1,
        inst_state: InstState::Stopped,
        binding: BindingState::Released,
        owner_phase: OwnerPhase::Ready,
        ..ModelState::init()
    };
    assert_eq!(
        bad_owner_without_binding.check_invariants(),
        Err("InvNoReleaseWithoutGoneEvidence")
    );

    // 7. InvReconcileNeverDeletesHeld
    let bad_delete = ModelState {
        gen: 1,
        inst_state: InstState::Ready,
        binding: BindingState::Live,
        owner_phase: OwnerPhase::Ready,
        retiring: true,
        row_deleted: true,
        ..ModelState::init()
    };
    assert_eq!(
        bad_delete.check_invariants(),
        Err("InvReconcileNeverDeletesHeld")
    );

    // 8. InvLeaseBoundsIncludeUncertain (fixed-size slot array enforces <= MAX_LEASES;
    //    verify saturating the array with uncertain leases still passes the invariant
    //    and leaves no empty slot for GrantDispatch).
    let mut full_uncertain = ModelState {
        gen: 1,
        inst_state: InstState::Ready,
        binding: BindingState::Live,
        owner_phase: OwnerPhase::Ready,
        dispatch_open: true,
        ..ModelState::init()
    };
    full_uncertain.leases.fill(Some(LeaseSlot {
        gen: 1,
        sess: 1,
        disp: LeaseDisp::Uncertain,
    }));
    full_uncertain.check_invariants().unwrap();
    assert!(full_uncertain.first_empty_slot().is_none());
    assert!(
        !full_uncertain
            .successors()
            .iter()
            .any(|(name, _)| *name == "GrantDispatch"),
        "uncertain leases must occupy capacity and block further GrantDispatch"
    );

    // 9. InvResidencyConsistency
    let bad_consistency = ModelState {
        gen: 1,
        inst_state: InstState::Parked,
        binding: BindingState::Live,
        owner_phase: OwnerPhase::Parked,
        res_kind: ResKind::Restore,
        res_step: StepState::Planned,
        res_session: 1,
        reopens_dispatch: true,
        ..ModelState::init()
    };
    assert_eq!(
        bad_consistency.check_invariants(),
        Err("InvResidencyConsistency")
    );

    // ActionSafety branch 1: NoRearmUncertain
    let uncertain_park = ModelState {
        gen: 1,
        inst_state: InstState::Ready,
        binding: BindingState::Live,
        owner_phase: OwnerPhase::ParkingPeak,
        res_kind: ResKind::Park,
        res_step: StepState::Uncertain,
        res_session: 1,
        ..ModelState::init()
    };
    uncertain_park.check_invariants().unwrap();
    let rearmed = ModelState {
        res_step: StepState::Armed,
        ..uncertain_park
    };
    assert_eq!(
        uncertain_park.check_transition(&rearmed),
        Err("ActionSafety:NoRearmUncertain")
    );

    // ActionSafety branch 2: UncertainClearedWithoutGoneEvidence
    let cleared_while_live = ModelState {
        res_kind: ResKind::None,
        res_step: StepState::None,
        res_session: 0,
        owner_phase: OwnerPhase::Ready,
        ..uncertain_park
    };
    assert_eq!(
        uncertain_park.check_transition(&cleared_while_live),
        Err("ActionSafety:UncertainClearedWithoutGoneEvidence")
    );

    // ActionSafety branch 3: NoGrantWhenClosed
    let suspended_ready = ModelState {
        gen: 1,
        inst_state: InstState::Ready,
        binding: BindingState::Live,
        owner_phase: OwnerPhase::Ready,
        dispatch_open: true,
        suspended: true,
        ..ModelState::init()
    };
    let mut granted_while_suspended = suspended_ready;
    granted_while_suspended.leases[0] = Some(LeaseSlot {
        gen: 1,
        sess: 1,
        disp: LeaseDisp::Inflight,
    });
    assert_eq!(
        suspended_ready.check_transition(&granted_while_suspended),
        Err("ActionSafety:NoGrantWhenClosed")
    );

    // ActionSafety branch 4: NoReopenOverClosureOrRestart
    assert_eq!(
        closed_by_exit.check_transition(&bad_reopen),
        Err("ActionSafety:NoReopenOverClosureOrRestart")
    );
}

// ===========================================================================
// Part B — Concrete SQLite Store Regression Tests
// Exercises real dispatch.rs, park.rs, cleanup.rs, reconcile.rs, retired_leases.rs
// ===========================================================================

fn fixture() -> (Value, Value) {
    let value: Value = serde_json::from_str(include_str!(
        "../../keystone-config/tests/fixtures/f2-deployment.json"
    ))
    .unwrap();
    (value["deployment"].clone(), value["host"].clone())
}

fn observed(at: i64) -> Vec<MemoryObservation> {
    vec![MemoryObservation {
        outside_processes: None,
        domain: "unified".into(),
        capacity_bytes: 128_i64 << 30,
        available_bytes: 120_i64 << 30,
        sampled_at_ms: at,
    }]
}

fn identity(role: &str, pid: u32) -> ProcessIdentity {
    ProcessIdentity {
        role: role.into(),
        pid,
        boot_id: "boot-1".into(),
        start_ticks: 1,
    }
}

fn group(base: u32) -> Vec<ProcessIdentity> {
    vec![identity("api", base), identity("worker-0", base + 1)]
}

struct Lab {
    _dir: tempfile::TempDir,
    path: std::path::PathBuf,
    store: Store,
    sql: Connection,
    session: CoordinatorSession,
    host: Value,
}

impl Lab {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lifecycle.sqlite3");
        let (config, host) = fixture();
        let effective = resolve_effective(&config, &host).unwrap();
        let store = Store::open(&path).unwrap();
        let sql = Connection::open(&path).unwrap();
        let session = store.begin_coordinator_session().unwrap();
        store
            .import_resource_policy(&session, &effective.host, &observed(1), 1)
            .unwrap();
        Self {
            _dir: dir,
            path,
            store,
            sql,
            session,
            host,
        }
    }

    fn deploy(&self, name: &str) -> DeploymentFence {
        let (mut config, _) = fixture();
        config["name"] = json!(name);
        config["routes"] = json!([name]);
        let body = json!({ "config": config }).to_string();
        let receipt = self
            .store
            .create_stopped_managed_configuration(
                &self.session,
                "principal",
                name,
                &body,
                &self.host,
                10,
            )
            .unwrap();
        DeploymentFence {
            deployment_id: receipt.deployment_id,
            revision: receipt.revision,
            generation: receipt.generation,
        }
    }

    fn limits(&self) -> Vec<MemoryLimit> {
        let policy = self.store.resource_policy("lab").unwrap().unwrap();
        policy
            .controls
            .domains
            .iter()
            .map(|(domain, d)| MemoryLimit {
                domain: domain.clone(),
                managed_bytes: d.managed_limit,
                free_reserve_bytes: d.free_reserve,
                reserve_absorbs_unmanaged: d.memory
                    == keystone_config::effective::DomainMemory::Device,
                host_kv_bytes: d.host_kv_limit,
                parked_bytes: d.parked_limit,
            })
            .collect()
    }

    fn context<'a>(
        &self,
        observations: &'a [MemoryObservation],
        limits: &'a [MemoryLimit],
        now: i64,
    ) -> AdmissionContext<'a> {
        let policy = self.store.resource_policy("lab").unwrap().unwrap();
        AdmissionContext::new(
            observations,
            limits,
            now,
            policy.controls.observation_ttl_ms,
            policy.controls.max_parked as usize,
        )
    }

    /// Bring `fence` Ready at `now` with process group starting at `base`;
    /// returns the completed Initialize `step_id`.
    fn ready(&self, fence: &DeploymentFence, now: i64, base: u32) -> String {
        let accepted = self
            .store
            .accept_start(&self.session, fence, now, now + 100_000)
            .unwrap();
        let observations = observed(now);
        let limits = self.limits();
        self.store
            .arm_step(
                &self.session,
                &accepted.step_id,
                self.context(&observations, &limits, now),
            )
            .unwrap();
        let execution = self
            .store
            .initialize_execution(&self.session, &accepted.step_id)
            .unwrap();
        self.store
            .record_owned_launch(
                &self.session,
                &accepted.step_id,
                &OwnedLaunchReceipt {
                    binding_id: execution.binding_id.clone(),
                    incarnation: execution.incarnation.clone(),
                    identities: group(base),
                    observed_at_ms: now,
                    receipt: "fake ready".into(),
                },
                now,
            )
            .unwrap();
        self.store
            .complete_step(
                &self.session,
                &accepted.step_id,
                &CompletionEvidence {
                    token: execution.token,
                    identities: group(base),
                    observed_at_ms: now,
                    control_receipt: Some("fake ready".into()),
                    milestones: ResidencyKind::Restore.facts().to_vec(),
                },
                now,
                2_000,
            )
            .unwrap();
        accepted.step_id
    }

    fn dispatch_enabled(&self, deployment_id: &str) -> bool {
        let enabled: i64 = self
            .sql
            .query_row(
                "SELECT dispatch_enabled FROM deployment_instances WHERE deployment_id=?1 AND instance_index=0",
                [deployment_id],
                |r| r.get(0),
            )
            .unwrap();
        enabled == 1
    }

    fn active_bindings(&self, deployment_id: &str) -> i64 {
        self.sql
            .query_row(
                "SELECT COUNT(*) FROM runtime_bindings WHERE deployment_id=?1 AND state!='released'",
                [deployment_id],
                |r| r.get(0),
            )
            .unwrap()
    }

    fn owner_count(&self, deployment_id: &str) -> i64 {
        self.sql
            .query_row(
                "SELECT COUNT(*) FROM resource_owners WHERE deployment_id=?1",
                [deployment_id],
                |r| r.get(0),
            )
            .unwrap()
    }

    fn cleanup_step_for_op(&self, operation_id: &str) -> String {
        self.sql
            .query_row(
                "SELECT id FROM lifecycle_steps WHERE operation_id=?1",
                [operation_id],
                |r| r.get(0),
            )
            .unwrap()
    }

    fn drift_revision(&self, deployment_id: &str, name: &str, key: &str, now: i64) {
        let (mut config, _) = fixture();
        config["name"] = json!(name);
        config["routes"] = json!([name]);
        config["model"]["revision"] = json!("r2");
        let body = json!({ "config": config, "expected_revision": 1 }).to_string();
        let targets = [HostTarget {
            host_id: "lab".into(),
            host_name: "lab".into(),
            trusted_host: self.host.clone(),
            scoped: false,
            observations: Vec::new(),
        }];
        self.store
            .replace_managed_configuration_on_hosts(
                &self.session,
                "principal",
                key,
                deployment_id,
                &body,
                &targets,
                &[],
                now,
            )
            .unwrap();
    }

    fn restart(&mut self) -> CoordinatorSession {
        let old = self.session.clone();
        self.store = Store::open(&self.path).unwrap();
        self.session = self.store.begin_coordinator_session().unwrap();
        old
    }
}

// T18 T33 T34 (ADR 0009 A1, SPEC §10): an uncertain dispatch lease blocks
// `arm_residency(Park)` as `Draining`, closed dispatch refuses late grants
// (`DispatchError::Closed`), settling the lease unblocks arming, and a
// coordinator restart turns active leases into retired uncertain leases that
// fence the old session and block dispatch reopening until quiescence settles them.
#[test]
fn uncertain_dispatch_lease_blocks_park_arm_and_counts_across_restart() {
    let mut lab = Lab::new();
    let fence = lab.deploy("park-drain");
    let init_step = lab.ready(&fence, 1_000, 100);
    assert!(lab.dispatch_enabled(&fence.deployment_id));

    let ticket = lab
        .store
        .grant_dispatch(
            &lab.session,
            DispatchRequest {
                deployment_id: &fence.deployment_id,
                revision: fence.revision,
                generation: fence.generation,
                max_per_deployment: 2,
                max_total: 4,
            },
        )
        .unwrap();
    assert!(lab
        .store
        .mark_dispatch_uncertain(&lab.session, &ticket)
        .unwrap());

    let park = lab
        .store
        .accept_park_command(
            &lab.session,
            "operator",
            &fence.deployment_id,
            fence.revision,
            "park-1",
            1_100,
            61_100,
        )
        .unwrap();
    assert!(!lab.dispatch_enabled(&fence.deployment_id));
    // T18: late work is refused once park closes dispatch.
    assert!(matches!(
        lab.store.grant_dispatch(
            &lab.session,
            DispatchRequest {
                deployment_id: &fence.deployment_id,
                revision: fence.revision,
                generation: fence.generation,
                max_per_deployment: 2,
                max_total: 4,
            },
        ),
        Err(DispatchError::Closed)
    ));

    // Park cannot arm while an uncertain lease remains charged.
    let observations = observed(1_150);
    let limits = lab.limits();
    assert_eq!(
        lab.store
            .arm_residency(
                &lab.session,
                &park.step_id,
                lab.context(&observations, &limits, 1_150),
            )
            .unwrap(),
        ResidencyArm::Draining
    );

    // Once the uncertain lease settles, park arms cleanly.
    assert!(lab.store.finish_dispatch(&lab.session, &ticket).unwrap());
    let arm = lab
        .store
        .arm_residency(
            &lab.session,
            &park.step_id,
            lab.context(&observations, &limits, 1_200),
        )
        .unwrap();
    let ResidencyArm::New(ctx) = arm else {
        panic!("expected New arm after lease settled, got {arm:?}");
    };
    lab.store
        .complete_residency(
            &lab.session,
            &ctx.token.step_id,
            &EffectObservation {
                token: ctx.token.clone(),
                binding_id: ctx.binding_id.clone(),
                incarnation: ctx.incarnation.clone(),
                identities: group(100),
                observed_at_ms: 1_250,
                receipt: "parked".into(),
                facts: ResidencyKind::Park.facts().to_vec(),
                kernel_builds: Vec::new(),
                extraction_probe: None,
                cache_salt_supported: false,
            },
            1_250,
        )
        .unwrap();

    // Now test crash/restart with an active lease on a second Ready deployment.
    let fence2 = lab.deploy("restart-lease");
    let init_step2 = lab.ready(&fence2, 2_000, 200);
    let ticket2 = lab
        .store
        .grant_dispatch(
            &lab.session,
            DispatchRequest {
                deployment_id: &fence2.deployment_id,
                revision: fence2.revision,
                generation: fence2.generation,
                max_per_deployment: 1,
                max_total: 4,
            },
        )
        .unwrap();
    let old_session = lab.restart();

    // Stale session is fenced from every dispatch mutation.
    assert!(matches!(
        lab.store.grant_dispatch(
            &old_session,
            DispatchRequest {
                deployment_id: &fence2.deployment_id,
                revision: fence2.revision,
                generation: fence2.generation,
                max_per_deployment: 1,
                max_total: 4,
            },
        ),
        Err(DispatchError::StaleSession)
    ));
    assert!(matches!(
        lab.store.finish_dispatch(&old_session, &ticket2),
        Err(DispatchError::StaleSession)
    ));
    assert!(matches!(
        lab.store.mark_dispatch_uncertain(&old_session, &ticket2),
        Err(DispatchError::StaleSession)
    ));
    assert!(matches!(
        lab.store.close_dispatch(
            &old_session,
            &fence2.deployment_id,
            fence2.revision,
            fence2.generation
        ),
        Err(DispatchError::StaleSession)
    ));

    // Restart closed dispatch and marked the lease uncertain.
    assert!(!lab.dispatch_enabled(&fence2.deployment_id));
    let pending = lab.store.pending_dispatches(&fence2.deployment_id).unwrap();
    assert_eq!(pending.len(), 1);
    assert!(pending[0].uncertain);

    // Adopt the retired local launch; dispatch cannot reopen while retired lease remains.
    lab.store
        .adopt_retired_local_launch(&lab.session, &init_step2)
        .unwrap();
    assert_eq!(
        lab.store
            .retired_request_leases(&lab.session, &init_step2)
            .unwrap(),
        1
    );
    // `abandon_retired_request_leases` checks freshness against the current
    // session's ULID timestamp (wall clock), so `now` uses SystemTime::now().
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
    .max(3_000);
    let binding: (String, String) = lab
        .sql
        .query_row(
            "SELECT id, incarnation FROM runtime_bindings WHERE deployment_id=?1 AND state='live'",
            [&fence2.deployment_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let probe = RemoteReadinessEvidence {
        binding_id: binding.0.clone(),
        incarnation: binding.1.clone(),
        identities: group(200),
        observed_at_ms: now,
        receipt: "fresh probe".into(),
    };
    assert!(
        lab.store
            .reverify_local_dispatch(&lab.session, &init_step2, &probe, now)
            .is_err(),
        "dispatch must stay closed while retired lease is unsettled"
    );
    assert!(!lab.dispatch_enabled(&fence2.deployment_id));

    // Settle retired lease via quiescence evidence, then fresh probe reopens dispatch.
    let closed = lab
        .store
        .abandon_retired_request_leases(
            &lab.session,
            &init_step2,
            &QuiescenceEvidence {
                binding_id: binding.0.clone(),
                incarnation: binding.1.clone(),
                identities: group(200),
                readiness_observed_at_ms: now,
                quiescent_at_ms: now,
                receipt: "fresh probe and quiescent engine".into(),
            },
            now,
        )
        .unwrap();
    assert_eq!(closed, 1);
    lab.store
        .reverify_local_dispatch(&lab.session, &init_step2, &probe, now)
        .unwrap();
    assert!(lab.dispatch_enabled(&fence2.deployment_id));
    let _ = init_step;
}

// T18 T20 (ADR 0009 A1, ADR 0015): a recorded `EngineExit` closure dominates a
// park's `reopens_dispatch` when the park is refused before effect; without
// any closure, refusing a local park reopens dispatch.
#[test]
fn engine_exit_closure_dominates_park_refusal_reopen() {
    let lab = Lab::new();

    // Case 1: clean local park refusal reopens dispatch.
    let clean = lab.deploy("park-reopen-clean");
    let _init_clean = lab.ready(&clean, 1_000, 300);
    assert!(lab.dispatch_enabled(&clean.deployment_id));
    let park_clean = lab
        .store
        .accept_park_command(
            &lab.session,
            "operator",
            &clean.deployment_id,
            clean.revision,
            "park-clean",
            1_100,
            61_100,
        )
        .unwrap();
    assert!(!lab.dispatch_enabled(&clean.deployment_id));
    let observations = observed(1_150);
    let limits = lab.limits();
    assert!(matches!(
        lab.store
            .arm_residency(
                &lab.session,
                &park_clean.step_id,
                lab.context(&observations, &limits, 1_150),
            )
            .unwrap(),
        ResidencyArm::New(_)
    ));
    lab.store
        .refuse_residency(
            &lab.session,
            &park_clean.step_id,
            "unsupported_before_effect",
        )
        .unwrap();
    assert!(
        lab.dispatch_enabled(&clean.deployment_id),
        "refusing an unclosed local park before effect reopens the gate it closed"
    );

    // Case 2: an EngineExit recorded while the park is armed keeps dispatch closed
    // even after `refuse_residency`.
    let exited = lab.deploy("park-reopen-blocked");
    let init_exited = lab.ready(&exited, 2_000, 400);
    assert!(lab.dispatch_enabled(&exited.deployment_id));
    let park_exited = lab
        .store
        .accept_park_command(
            &lab.session,
            "operator",
            &exited.deployment_id,
            exited.revision,
            "park-exited",
            2_100,
            62_100,
        )
        .unwrap();
    let observations = observed(2_150);
    assert!(matches!(
        lab.store
            .arm_residency(
                &lab.session,
                &park_exited.step_id,
                lab.context(&observations, &limits, 2_150),
            )
            .unwrap(),
        ResidencyArm::New(_)
    ));
    let recorded = lab
        .store
        .record_engine_exit(
            &lab.session,
            ExitSource::Embedded,
            &EngineExit {
                deployment_id: exited.deployment_id.clone(),
                generation: exited.generation,
                step_id: init_exited,
                process: identity("api", 400),
                also_exited: Vec::new(),
                status: "signal 9".into(),
                observed_at_ms: 2_175,
            },
        )
        .unwrap();
    assert!(recorded.is_some());
    lab.store
        .refuse_residency(
            &lab.session,
            &park_exited.step_id,
            "unsupported_before_effect",
        )
        .unwrap();
    assert!(
        !lab.dispatch_enabled(&exited.deployment_id),
        "EngineExit closure must prevent park refusal from reopening dispatch"
    );
}

// T20 T33 (ADR 0009, SPEC §§6.3, 13.2): an uncertain park retains peak
// accounting, refuses re-arming, yields to a reconcile stop without releasing
// accounting, and settles only once verified gone evidence completes cleanup.
#[test]
fn uncertain_park_retains_peak_blocks_rearm_yields_to_reconcile_stop_and_settles_on_gone() {
    let lab = Lab::new();
    let fence = lab.deploy("uncertain-park");
    let _init = lab.ready(&fence, 1_000, 500);

    let park = lab
        .store
        .accept_park_command(
            &lab.session,
            "operator",
            &fence.deployment_id,
            fence.revision,
            "park-u",
            1_100,
            61_100,
        )
        .unwrap();
    let observations = observed(1_150);
    let limits = lab.limits();
    assert!(matches!(
        lab.store
            .arm_residency(
                &lab.session,
                &park.step_id,
                lab.context(&observations, &limits, 1_150),
            )
            .unwrap(),
        ResidencyArm::New(_)
    ));
    assert!(lab
        .store
        .mark_residency_uncertain(&lab.session, &park.step_id, "host disconnected mid-park")
        .unwrap());
    assert_eq!(
        lab.store
            .residency_step_state(&park.step_id)
            .unwrap()
            .as_deref(),
        Some("uncertain")
    );
    assert!(!lab.dispatch_enabled(&fence.deployment_id));
    assert_eq!(lab.active_bindings(&fence.deployment_id), 1);
    assert_eq!(lab.owner_count(&fence.deployment_id), 1);

    // At-most-once arming: an uncertain park can never be re-armed.
    assert!(matches!(
        lab.store.arm_residency(
            &lab.session,
            &park.step_id,
            lab.context(&observations, &limits, 1_200),
        ),
        Err(LifecycleError::Conflict)
    ));

    // Revision drift triggers reconcile_instances to accept a stop, handing
    // the uncertain park's claim to the stop while keeping accounting intact.
    lab.drift_revision(&fence.deployment_id, "uncertain-park", "rev-2", 1_250);
    let actions = lab
        .store
        .reconcile_instances(&lab.session, 1_300, None, true)
        .unwrap();
    let stop_op = match actions.as_slice() {
        [Reconciled::Stopped {
            deployment_id,
            instance: 0,
            operation_id,
            reason: "revision",
        }] if deployment_id == &fence.deployment_id => operation_id.clone(),
        other => panic!("expected revision stop takeover, got {other:?}"),
    };
    // Uncertain park and accounting are STILL retained until gone evidence commits.
    assert_eq!(
        lab.store
            .residency_step_state(&park.step_id)
            .unwrap()
            .as_deref(),
        Some("uncertain")
    );
    assert_eq!(lab.active_bindings(&fence.deployment_id), 1);
    assert_eq!(lab.owner_count(&fence.deployment_id), 1);

    // Arm and complete the stop with verified gone evidence.
    let stop_step = lab.cleanup_step_for_op(&stop_op);
    let (arm_result, ctx) = lab
        .store
        .arm_ordinary_cleanup_with_context(&lab.session, &stop_step, 1_350)
        .unwrap();
    assert!(matches!(arm_result, ArmResult::New { .. }));
    let ctx = ctx.unwrap();
    lab.store
        .complete_cleanup(
            &lab.session,
            &stop_step,
            &CleanupEvidence {
                binding_id: ctx.binding_id,
                incarnation: ctx.incarnation,
                identities: ctx.identities,
                observed_at_ms: 1_400,
                receipt: "verified owned group gone".into(),
            },
            1_400,
            2_000,
        )
        .unwrap();

    // Only now are the uncertain park, binding, and resource owner released.
    assert_eq!(
        lab.store
            .residency_step_state(&park.step_id)
            .unwrap()
            .as_deref(),
        Some("cancelled")
    );
    assert_eq!(lab.active_bindings(&fence.deployment_id), 0);
    assert_eq!(lab.owner_count(&fence.deployment_id), 0);
}

// T20 T33 T34 (ADR 0009): an armed park defers reconcile stop takeover without
// failing the pass; coordinator restart turns it uncertain and fences the old
// session so the new session's reconcile pass hands it to stop; a planned park
// yields immediately to reconcile stop.
#[test]
fn armed_park_defers_reconcile_stop_while_planned_park_yields_and_restart_fences_old_session() {
    let mut lab = Lab::new();

    // Case 1: planned (unarmed) park yields cleanly to reconcile revision stop.
    let planned_dep = lab.deploy("planned-yield");
    let _init_planned = lab.ready(&planned_dep, 1_000, 600);
    let planned_park = lab
        .store
        .accept_park_command(
            &lab.session,
            "operator",
            &planned_dep.deployment_id,
            planned_dep.revision,
            "park-p",
            1_100,
            61_100,
        )
        .unwrap();
    lab.drift_revision(&planned_dep.deployment_id, "planned-yield", "rev-p2", 1_150);
    let actions = lab
        .store
        .reconcile_instances(&lab.session, 1_200, None, true)
        .unwrap();
    assert!(matches!(
        actions.as_slice(),
        [Reconciled::Stopped {
            reason: "revision",
            ..
        }]
    ));
    assert_eq!(
        lab.store
            .residency_step_state(&planned_park.step_id)
            .unwrap()
            .as_deref(),
        Some("cancelled")
    );

    // Case 2: armed park blocks reconcile stop takeover until restart marks it uncertain.
    let armed_dep = lab.deploy("armed-defer");
    let init_armed = lab.ready(&armed_dep, 2_000, 700);
    let armed_park = lab
        .store
        .accept_park_command(
            &lab.session,
            "operator",
            &armed_dep.deployment_id,
            armed_dep.revision,
            "park-a",
            2_100,
            62_100,
        )
        .unwrap();
    let observations = observed(2_150);
    let limits = lab.limits();
    assert!(matches!(
        lab.store
            .arm_residency(
                &lab.session,
                &armed_park.step_id,
                lab.context(&observations, &limits, 2_150),
            )
            .unwrap(),
        ResidencyArm::New(_)
    ));
    lab.drift_revision(&armed_dep.deployment_id, "armed-defer", "rev-a2", 2_200);
    // Armed park refuses yield_to_stop; reconcile skips it without erroring.
    let deferred = lab
        .store
        .reconcile_instances(&lab.session, 2_250, None, true)
        .unwrap();
    assert!(
        !deferred.iter().any(|a| matches!(a, Reconciled::Stopped { deployment_id, .. } if deployment_id == &armed_dep.deployment_id)),
        "armed park must not be taken over by stop: {deferred:?}"
    );
    assert_eq!(
        lab.store
            .residency_step_state(&armed_park.step_id)
            .unwrap()
            .as_deref(),
        Some("armed")
    );

    // Crash/restart marks the armed park uncertain and fences the old session.
    let old_session = lab.restart();
    assert!(matches!(
        lab.store
            .mark_residency_uncertain(&old_session, &armed_park.step_id, "stale"),
        Err(LifecycleError::Stale)
    ));
    assert!(matches!(
        lab.store
            .reconcile_instances(&old_session, 2_300, None, true),
        Err(LifecycleError::Stale)
    ));
    assert_eq!(
        lab.store
            .residency_step_state(&armed_park.step_id)
            .unwrap()
            .as_deref(),
        Some("uncertain")
    );
    assert!(!lab.dispatch_enabled(&armed_dep.deployment_id));
    assert_eq!(lab.active_bindings(&armed_dep.deployment_id), 1);
    assert_eq!(lab.owner_count(&armed_dep.deployment_id), 1);

    // Before adoption into the new session, reconcile leaves the retired
    // launch untouched (never releases or mutates an unadopted session's work).
    let before_adopt = lab
        .store
        .reconcile_instances(&lab.session, 2_325, None, true)
        .unwrap();
    assert!(
        !before_adopt.iter().any(|a| matches!(a, Reconciled::Stopped { deployment_id, .. } if deployment_id == &armed_dep.deployment_id)),
        "unadopted retired launch must not be stopped before adoption: {before_adopt:?}"
    );

    // Adopt the retired launch (which also calls `park::adopt_residency`,
    // transferring the uncertain park to the new session and clearing
    // `reopens_dispatch`), then reconcile hands it to a revision stop.
    lab.store
        .adopt_retired_local_launch(&lab.session, &init_armed)
        .unwrap();
    assert_eq!(
        lab.store
            .residency_step_state(&armed_park.step_id)
            .unwrap()
            .as_deref(),
        Some("uncertain")
    );
    assert!(!lab.dispatch_enabled(&armed_dep.deployment_id));
    let after_adopt = lab
        .store
        .reconcile_instances(&lab.session, 2_350, None, true)
        .unwrap();
    assert!(
        after_adopt.iter().any(|a| matches!(a, Reconciled::Stopped { deployment_id, reason: "revision", .. } if deployment_id == &armed_dep.deployment_id)),
        "new session should hand adopted uncertain park to revision stop: {after_adopt:?}"
    );
}

// T18 T20 T33 (ADR 0009 A1): an async readiness probe finishing after a park
// (planned, armed, or uncertain) or an ordinary stop has been accepted must
// NEVER reopen dispatch (or clear a host-session closure on remote). Regression
// test for the TOCTOU gap exposed by the formal model in
// `reverify_local_dispatch` and `reverify_remote_dispatch`.
#[test]
fn reverify_dispatch_refuses_to_reopen_during_planned_armed_or_uncertain_park_or_stop() {
    let lab = Lab::new();
    let fence = lab.deploy("reverify-park-race");
    let init_step = lab.ready(&fence, 1_000, 800);
    let binding: (String, String) = lab
        .sql
        .query_row(
            "SELECT id, incarnation FROM runtime_bindings WHERE deployment_id=?1 AND state='live'",
            [&fence.deployment_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let probe = |at: i64| RemoteReadinessEvidence {
        binding_id: binding.0.clone(),
        incarnation: binding.1.clone(),
        identities: group(800),
        observed_at_ms: at,
        receipt: "fresh probe".into(),
    };

    // 1. Planned park: reverify must refuse and keep dispatch closed.
    let park = lab
        .store
        .accept_park_command(
            &lab.session,
            "operator",
            &fence.deployment_id,
            fence.revision,
            "park-race",
            1_100,
            61_100,
        )
        .unwrap();
    assert!(!lab.dispatch_enabled(&fence.deployment_id));
    assert!(matches!(
        lab.store
            .reverify_local_dispatch(&lab.session, &init_step, &probe(1_120), 1_120),
        Err(LifecycleError::Conflict)
    ));
    assert!(!lab.dispatch_enabled(&fence.deployment_id));

    // 2. Armed park: reverify must refuse, dispatch stays closed, and grant_dispatch fails.
    let observations = observed(1_150);
    let limits = lab.limits();
    assert!(matches!(
        lab.store
            .arm_residency(
                &lab.session,
                &park.step_id,
                lab.context(&observations, &limits, 1_150),
            )
            .unwrap(),
        ResidencyArm::New(_)
    ));
    assert!(matches!(
        lab.store
            .reverify_local_dispatch(&lab.session, &init_step, &probe(1_160), 1_160),
        Err(LifecycleError::Conflict)
    ));
    assert!(!lab.dispatch_enabled(&fence.deployment_id));
    assert!(matches!(
        lab.store.grant_dispatch(
            &lab.session,
            DispatchRequest {
                deployment_id: &fence.deployment_id,
                revision: fence.revision,
                generation: fence.generation,
                max_per_deployment: 2,
                max_total: 4,
            },
        ),
        Err(DispatchError::Closed)
    ));

    // 3. Uncertain park: reverify must still refuse and keep dispatch closed.
    assert!(lab
        .store
        .mark_residency_uncertain(&lab.session, &park.step_id, "lost engine during park")
        .unwrap());
    assert!(matches!(
        lab.store
            .reverify_local_dispatch(&lab.session, &init_step, &probe(1_170), 1_170),
        Err(LifecycleError::Conflict)
    ));
    assert!(!lab.dispatch_enabled(&fence.deployment_id));

    // 4. Ordinary stop (which keeps desired_state='ready' and admission_enabled=1):
    //    reverify must refuse while the stop run is open.
    let stop_dep = lab.deploy("reverify-stop-race");
    let stop_init = lab.ready(&stop_dep, 2_000, 900);
    let stop_binding: (String, String) = lab
        .sql
        .query_row(
            "SELECT id, incarnation FROM runtime_bindings WHERE deployment_id=?1 AND state='live'",
            [&stop_dep.deployment_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    lab.store
        .accept_ordinary_stop_command(
            &lab.session,
            "scheduler",
            &stop_dep.deployment_id,
            stop_dep.revision,
            "ord-stop-1",
            2_100,
            62_100,
        )
        .unwrap();
    assert!(!lab.dispatch_enabled(&stop_dep.deployment_id));
    let stop_probe = RemoteReadinessEvidence {
        binding_id: stop_binding.0,
        incarnation: stop_binding.1,
        identities: group(900),
        observed_at_ms: 2_120,
        receipt: "fresh probe".into(),
    };
    // 4. Ordinary stop: reverify must refuse (either Stale from generation/
    //    admission fence or Conflict from the open stop run) and keep dispatch closed.
    assert!(
        matches!(
            lab.store
                .reverify_local_dispatch(&lab.session, &stop_init, &stop_probe, 2_120),
            Err(LifecycleError::Conflict | LifecycleError::Stale)
        ),
        "ordinary stop must refuse reverify"
    );
    assert!(!lab.dispatch_enabled(&stop_dep.deployment_id));
}
