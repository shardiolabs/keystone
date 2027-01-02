//! ADR 0048: read-only start-admission query sharing one pure evaluator with
//! real Start (`placement` + `switching` + `keystone_scheduler::start_admission`).
//!
//! Opens one SQLite `Deferred` read transaction, combines durable ledger,
//! policy, deployment and measurement state with already-collected controller
//! observations/eligibility, and invokes the shared pure evaluator. Performs
//! zero mutations, zero reservations, zero journal writes, zero host probes,
//! zero downloads or hashing.

use std::collections::{BTreeMap, BTreeSet};

use keystone_config::effective::{
    decode_effective_snapshot, startup_budget, startup_estimate, DomainMemory, StartupEstimate,
    StartupProvenance,
};
use keystone_config::instances::Placement;
use keystone_domain::diagnostics::bound_bytes;
use keystone_domain::resources::{
    LedgerSnapshot, MemoryObservation, PhaseFootprint, ProcessResident, ResourcePhase,
};
use keystone_scheduler::placement::{
    evaluate_candidate_ledger, fits, HostCandidate, HostRefusal, Unplaceable,
};
use keystone_scheduler::residency::AdmissionContext;
use keystone_scheduler::start_admission::{
    aggregate_start_outcomes, domain_admission_metrics, evaluate_group_placement,
    evaluate_host_eviction, evaluate_physical_admission, evaluate_placement, AggregateStartOutcome,
    GroupPlacementOutcome, HostEvictionOutcome, InstanceStartOutcome, PhysicalAdmissionOutcome,
    PlacementOutcome, ADMISSION_EVIDENCE_MISSING,
};
use keystone_scheduler::switching::{observed_room, Release, Victim};
use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};
use serde::Serialize;

use super::placement::{self, already_running, selected_footprint};
use super::startup::{frozen_plan_startup, known_weights_with_source, measurement_lookup};
use super::switching::{self, host_occupants, offer_victims, planning_floors, Offered};
use super::*;
use crate::instances::instance_owner_id;
use crate::resource_ledger::{read_snapshot, scoped_to_domain_hosts};
use crate::resource_policy::read_selected_policy;

/// Errors that represent transport/state-read failures or missing deployments
/// rather than an evaluated admission verdict.
#[derive(Debug, thiserror::Error)]
pub enum AdmissionQueryError {
    #[error("deployment not found")]
    NotFound,
    #[error("corrupt stored data")]
    CorruptData,
    #[error("database read failed")]
    Sql(#[from] rusqlite::Error),
}

impl From<LifecycleError> for AdmissionQueryError {
    fn from(error: LifecycleError) -> Self {
        match error {
            LifecycleError::NotFound => Self::NotFound,
            LifecycleError::Sql(err) => Self::Sql(err),
            _ => Self::CorruptData,
        }
    }
}

/// Already-collected controller observations for one host (never sampled on
/// demand by the query).
#[derive(Debug, Clone, Default)]
pub struct CachedHostObservation {
    pub samples: Vec<MemoryObservation>,
    pub residents: Vec<ProcessResident>,
}

/// Immutable in-memory facts supplied by the controller for a single coherent
/// read-only admission query.
#[derive(Debug, Clone, Default)]
pub struct AdmissionQueryInput {
    pub now_ms: i64,
    /// Hosts eligible for placement (`None` = standalone embedded host; every
    /// resolving host is eligible).
    pub eligible_hosts: Option<BTreeSet<String>>,
    /// Diagnostic reason for each ineligible host session.
    pub ineligible_hosts: BTreeMap<String, String>,
    /// Already-collected physical observations and paired resident samples by
    /// host ID.
    pub observations: BTreeMap<String, CachedHostObservation>,
    /// Deployments currently protected from eviction (e.g. serving a waiting
    /// group).
    pub protected: BTreeSet<String>,
    /// Last request activity timestamp per `(deployment_id, generation)` for
    /// victim ordering parity with real switching.
    pub activity: BTreeMap<(String, i64), i64>,
    /// ADR 0047 / ADR 0048: whether this role is currently started held (`--hold`).
    pub role_held: bool,
    /// ADR 0047: enrolled hosts currently reporting `held: true`.
    pub held_hosts: BTreeSet<String>,
}

impl AdmissionQueryInput {
    fn last_activity(&self, deployment: &str, generation: i64) -> Option<i64> {
        [generation, -1]
            .iter()
            .filter_map(|g| self.activity.get(&(deployment.to_owned(), *g)).copied())
            .max()
    }
}

/// Existing check-service fit vocabulary preserved by ADR 0048 §3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionVerdict {
    Fits,
    NeedsRoom,
    DoesNotFit,
    Unknown,
}

impl AdmissionVerdict {
    pub fn admitted_now(self) -> Option<bool> {
        match self {
            Self::Fits => Some(true),
            Self::NeedsRoom | Self::DoesNotFit => Some(false),
            Self::Unknown => None,
        }
    }
}

/// All-deployments read-only admission report (`GET /management/v1/deployments/admission`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AllDeploymentsAdmissionReport {
    pub api_version: &'static str,
    pub snapshot_id: String,
    pub cursor: String,
    pub ledger_epoch: String,
    pub session_epoch: String,
    pub collected_at_ms: i64,
    /// ADR 0048 §4: always `true`; each row is an independent Start against
    /// this snapshot, never a joint resident-set plan.
    pub independent_only: bool,
    pub deployments: Vec<DeploymentAdmissionReport>,
}

/// Single-deployment read-only admission report (`GET /management/v1/deployments/{id}/admission`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeploymentAdmissionReport {
    pub api_version: &'static str,
    pub snapshot_id: String,
    pub cursor: String,
    pub ledger_epoch: String,
    pub session_epoch: String,
    pub collected_at_ms: i64,
    pub deployment_id: String,
    pub deployment_name: String,
    pub revision: i64,
    pub intended_transition: &'static str,
    pub target_instances: Vec<u32>,
    pub verdict: AdmissionVerdict,
    pub admitted_now: Option<bool>,
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub missing_fields: Vec<String>,
    pub instances: Vec<InstanceAdmissionReport>,
    pub with_eviction: EvictionProjection,
    /// ADR 0049 §8 / ADR 0048: cached kernel-build readiness & pool-slot facts
    /// (zero I/O, no cache walks or host probes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_build: Option<keystone_domain::kernel_build::KernelBuildAdmissionFacts>,
}

/// Per-instance transition evaluation within one deployment's admission check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InstanceAdmissionReport {
    pub instance_index: u32,
    pub current_state: String,
    pub intended_transition: &'static str,
    pub verdict: AdmissionVerdict,
    pub admitted_now: Option<bool>,
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub missing_fields: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected_host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected_device: Option<String>,
    pub reclaims_parked: bool,
    pub candidates: Vec<CandidateAdmissionReport>,
    pub with_eviction: EvictionProjection,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CandidateProfileView {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub engine: String,
    pub executable: String,
    pub build_fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MeasurementMatchView {
    pub evidence_version: u32,
    pub evidence_identity: Option<String>,
    pub matched_domains: Vec<String>,
    pub nonmatch_reason: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CandidateStartupView {
    pub estimate: StartupEstimate,
    pub selected_startup_bytes: i64,
    pub selected_provenance: StartupProvenance,
    pub whole_host_substituted: bool,
    pub measurement: MeasurementMatchView,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DomainAdmissionView {
    pub domain: String,
    pub memory: DomainMemory,
    pub steady_bytes: i64,
    pub estimated_startup_bytes: Option<i64>,
    pub selected_startup_bytes: i64,
    pub selected_provenance: StartupProvenance,
    pub managed_limit_bytes: i64,
    pub host_kv_limit_bytes: Option<i64>,
    pub parked_limit_bytes: Option<i64>,
    pub free_reserve_bytes: i64,
    pub candidate_transition_bytes: i64,
    pub candidate_replaced_parked_bytes: i64,
    pub already_held_bytes: i64,
    pub managed_shortfall_bytes: i64,
    pub observed_capacity_bytes: Option<i64>,
    pub observed_available_bytes: Option<i64>,
    pub observed_at_ms: Option<i64>,
    pub observation_age_ms: Option<i64>,
    pub observation_fresh: Option<bool>,
    pub physical_required_free_bytes: Option<i64>,
    pub physical_shortfall_bytes: Option<i64>,
    pub ledger_fits: bool,
    pub physical_fits: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResidentOwnerView {
    pub owner_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployment_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployment_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance_index: Option<u32>,
    pub kind: &'static str,
    pub phase: String,
    pub state: String,
    pub bytes_by_domain: BTreeMap<String, i64>,
    pub blocking: bool,
    pub releasable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonreleasable_reason: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlannedVictimView {
    pub owner_id: String,
    pub deployment_id: String,
    pub deployment_name: String,
    pub instance_index: u32,
    pub action: &'static str,
    pub serves_elsewhere: bool,
    pub last_ready: bool,
    pub released_bytes_by_domain: BTreeMap<String, i64>,
    pub remaining_bytes_by_domain: BTreeMap<String, i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EvictionProjection {
    pub plan_available: bool,
    pub admitted_now: Option<bool>,
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    pub victims: Vec<PlannedVictimView>,
    pub predicted_released_bytes_by_domain: BTreeMap<String, i64>,
    pub predicted_remaining_bytes_by_domain: BTreeMap<String, i64>,
    pub assumptions: Vec<String>,
}

impl EvictionProjection {
    fn unavailable(reason: impl Into<String>, detail: Option<String>) -> Self {
        Self {
            plan_available: false,
            admitted_now: Some(false),
            reason: Some(reason.into()),
            detail: detail.map(|d| bound_bytes(&d, 512)),
            host_id: None,
            device: None,
            victims: Vec::new(),
            predicted_released_bytes_by_domain: BTreeMap::new(),
            predicted_remaining_bytes_by_domain: BTreeMap::new(),
            assumptions: Vec::new(),
        }
    }

    fn no_eviction_needed(
        admitted_now: Option<bool>,
        host_id: Option<String>,
        device: Option<String>,
    ) -> Self {
        Self {
            plan_available: admitted_now == Some(true),
            admitted_now,
            reason: None,
            detail: None,
            host_id,
            device,
            victims: Vec::new(),
            predicted_released_bytes_by_domain: BTreeMap::new(),
            predicted_remaining_bytes_by_domain: BTreeMap::new(),
            assumptions: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CandidateAdmissionReport {
    pub host_id: String,
    pub profile: CandidateProfileView,
    pub devices: Vec<String>,
    pub eligible: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ineligible_reason: Option<String>,
    pub occupied: bool,
    pub requires_empty_host: bool,
    pub verdict: AdmissionVerdict,
    pub admitted_now: Option<bool>,
    pub ledger_fits: bool,
    pub physical_fits: Option<bool>,
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub missing_fields: Vec<String>,
    pub startup: CandidateStartupView,
    pub domains: Vec<DomainAdmissionView>,
    pub resident_owners: Vec<ResidentOwnerView>,
    pub blocking_owners: Vec<String>,
    pub fits_if_released: Option<bool>,
    pub with_eviction: EvictionProjection,
}

struct SnapshotMeta {
    snapshot_id: String,
    cursor: String,
    ledger_epoch: String,
    session_epoch: String,
}

fn read_snapshot_meta(tx: &Transaction<'_>) -> Result<SnapshotMeta, AdmissionQueryError> {
    let row: Option<(String, i64, i64, i64)> = tx
        .query_row(
            "SELECT incarnation,
                    COALESCE((SELECT seq FROM sqlite_sequence WHERE name='management_events'),0),
                    (SELECT epoch FROM resource_ledger_meta WHERE singleton=1),
                    (SELECT epoch FROM coordinator_session WHERE singleton=1)
               FROM event_meta WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let (incarnation, seq, ledger, session) = row.ok_or(AdmissionQueryError::CorruptData)?;
    let cursor = format!("{incarnation}:{seq}");
    let ledger_epoch = ledger.to_string();
    let session_epoch = session.to_string();
    let snapshot_id = format!("{cursor}/ledger:{ledger_epoch}/session:{session_epoch}");
    Ok(SnapshotMeta {
        snapshot_id,
        cursor,
        ledger_epoch,
        session_epoch,
    })
}

impl crate::Store {
    /// ADR 0048: evaluate start admission for one accepted deployment against
    /// one coherent read-only SQLite snapshot and cached controller evidence.
    pub fn deployment_admission(
        &self,
        deployment_id: &str,
        input: &AdmissionQueryInput,
    ) -> Result<DeploymentAdmissionReport, AdmissionQueryError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Deferred)?;
        let meta = read_snapshot_meta(&tx)?;
        let ledger_full = read_snapshot(&tx).map_err(|_| AdmissionQueryError::CorruptData)?;
        evaluate_one_deployment(&tx, &meta, &ledger_full, deployment_id, input)
    }

    /// ADR 0048 §4: evaluate start admission for every non-deleted deployment
    /// independently against the same captured snapshot, ordered by deployment ID.
    pub fn all_deployments_admission(
        &self,
        input: &AdmissionQueryInput,
    ) -> Result<AllDeploymentsAdmissionReport, AdmissionQueryError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Deferred)?;
        let meta = read_snapshot_meta(&tx)?;
        let ledger_full = read_snapshot(&tx).map_err(|_| AdmissionQueryError::CorruptData)?;
        let ids: Vec<String> = tx
            .prepare("SELECT id FROM deployments WHERE kind!='deleted' ORDER BY id")?
            .query_map([], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        let mut deployments = Vec::with_capacity(ids.len());
        for id in ids {
            deployments.push(evaluate_one_deployment(
                &tx,
                &meta,
                &ledger_full,
                &id,
                input,
            )?);
        }
        Ok(AllDeploymentsAdmissionReport {
            api_version: "1",
            snapshot_id: meta.snapshot_id,
            cursor: meta.cursor,
            ledger_epoch: meta.ledger_epoch,
            session_epoch: meta.session_epoch,
            collected_at_ms: input.now_ms,
            independent_only: true,
            deployments,
        })
    }
}

fn evaluate_one_deployment(
    tx: &Transaction<'_>,
    meta: &SnapshotMeta,
    ledger_full: &LedgerSnapshot,
    deployment_id: &str,
    input: &AdmissionQueryInput,
) -> Result<DeploymentAdmissionReport, AdmissionQueryError> {
    let row: Option<(String, String, i64, bool)> = tx
        .query_row(
            "SELECT name,kind,revision,suspended FROM deployments WHERE id=?1",
            [deployment_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((deployment_name, kind, revision, suspended)) = row else {
        return Err(AdmissionQueryError::NotFound);
    };
    if kind == "deleted" {
        return Err(AdmissionQueryError::NotFound);
    }

    let targets = placement::active(tx, deployment_id, false)?;
    let make_refusal =
        |verdict: AdmissionVerdict, reason: &str, detail: String, missing_fields: Vec<String>| {
            DeploymentAdmissionReport {
                api_version: "1",
                snapshot_id: meta.snapshot_id.clone(),
                cursor: meta.cursor.clone(),
                ledger_epoch: meta.ledger_epoch.clone(),
                session_epoch: meta.session_epoch.clone(),
                collected_at_ms: input.now_ms,
                deployment_id: deployment_id.to_owned(),
                deployment_name: deployment_name.clone(),
                revision,
                intended_transition: "none",
                target_instances: targets.clone(),
                verdict,
                admitted_now: verdict.admitted_now(),
                reason: Some(reason.to_owned()),
                detail: Some(bound_bytes(&detail, 512)),
                missing_fields,
                instances: Vec::new(),
                with_eviction: EvictionProjection::unavailable(reason, Some(detail)),
                kernel_build: None,
            }
        };

    if kind != "model" {
        return Ok(make_refusal(
            AdmissionVerdict::DoesNotFit,
            "lifecycle_conflict",
            format!("deployment kind `{kind}` cannot be started"),
            Vec::new(),
        ));
    }
    if super::check_managed_command_target(tx, deployment_id).is_err() {
        return Ok(make_refusal(
            AdmissionVerdict::DoesNotFit,
            "unsupported",
            "deployment does not have an accepted managed configuration".into(),
            Vec::new(),
        ));
    }
    if suspended {
        return Ok(make_refusal(
            AdmissionVerdict::DoesNotFit,
            "lifecycle_conflict",
            "deployment is suspended".into(),
            Vec::new(),
        ));
    }
    if input.role_held {
        return Ok(make_refusal(
            AdmissionVerdict::DoesNotFit,
            keystone_domain::hold::STARTUP_HELD_CODE,
            "role is started held; run `keystone resume` before starting deployments".into(),
            Vec::new(),
        ));
    }
    if targets.is_empty() {
        return Ok(make_refusal(
            AdmissionVerdict::DoesNotFit,
            "host_policy_denied",
            "deployment has no active instances".into(),
            Vec::new(),
        ));
    }
    if let Err(err) = crate::Store::check_engine_support(tx, deployment_id, revision) {
        return Ok(make_refusal(
            AdmissionVerdict::DoesNotFit,
            keystone_config::registration::RETIRED_ENGINE_CODE,
            err.to_string(),
            Vec::new(),
        ));
    }
    // SPEC §6.3 / T10: a Start must not join an initialization already being
    // killed with recorded owned processes (exact parity with
    // `accept_scoped_start_command`).
    if super::receipt::has_stopping_owned(tx, deployment_id, None)? {
        return Ok(make_refusal(
            AdmissionVerdict::DoesNotFit,
            "runtime_retained",
            "deployment has a stopping runtime with owned processes; retry after cleanup completes"
                .into(),
            Vec::new(),
        ));
    }

    // Group shape if this revision is a multi-node group.
    let group_hosts =
        super::worker::group_shape(tx, deployment_id, revision)?.map(|shape| shape.hosts);
    let placement_spec: Placement = tx
        .query_row(
            "SELECT placement_json FROM deployment_revision_instances
              WHERE deployment_id=?1 AND revision=?2",
            params![deployment_id, revision],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .map(|json| serde_json::from_str::<Placement>(&json))
        .transpose()
        .map_err(|_| AdmissionQueryError::CorruptData)?
        .unwrap_or_default();

    // Multi-instance simulation within one deployment: evaluate parked wakes
    // before cold starts (mirroring `switching::plan_start_in`), while keeping
    // the output `instances` array ordered by `instance_index`.
    let mut eval_order: Vec<(bool, u32)> = Vec::with_capacity(targets.len());
    for &inst in &targets {
        let parked_wake: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM deployment_instances i
              WHERE i.deployment_id=?1 AND i.instance_index=?2 AND i.observed_state='parked'
                AND EXISTS(SELECT 1 FROM runtime_bindings b
                             WHERE b.deployment_id=i.deployment_id
                               AND b.instance_index=i.instance_index
                               AND b.state!='released'))",
            params![deployment_id, inst],
            |r| r.get(0),
        )?;
        eval_order.push((!parked_wake, inst));
    }
    eval_order.sort();

    // Track hypothetical pending steady charges for earlier placed instances of
    // THIS deployment (purely in memory, mirroring `accept_scoped_start_in_transaction`),
    // and assumed charges/releases for the `--evict` projection (mirroring `plan_start_in`).
    let mut hypothetical_pending: Vec<(String, String, PhaseFootprint)> = Vec::new();
    let mut evict_assumed_charges: Vec<(String, String, PhaseFootprint)> = Vec::new();
    let mut evict_assumed_released: BTreeSet<String> = BTreeSet::new();

    let mut instance_reports = Vec::with_capacity(targets.len());
    let mut start_outcomes: Vec<InstanceStartOutcome> = Vec::with_capacity(targets.len());
    let mut other_reasons: Vec<(AdmissionVerdict, String, Option<String>, Vec<String>)> =
        Vec::new();
    let mut all_eviction_victims: Vec<PlannedVictimView> = Vec::new();
    let mut seen_evict_victims: BTreeSet<(String, u32)> = BTreeSet::new();
    let mut any_eviction_needed = false;
    let mut all_eviction_plans_available = true;
    let mut first_eviction_failure: Option<(String, Option<String>)> = None;

    for &(_, instance) in &eval_order {
        let eval = evaluate_instance(
            tx,
            ledger_full,
            deployment_id,
            revision,
            instance,
            &placement_spec,
            group_hosts.as_deref(),
            input,
            &mut hypothetical_pending,
            &mut evict_assumed_charges,
            &mut evict_assumed_released,
        )?;
        match eval.start_outcome {
            InstanceOutcomeKind::Standard(outcome) => start_outcomes.push(outcome),
            InstanceOutcomeKind::Custom {
                verdict,
                reason,
                detail,
                missing_fields,
            } => {
                let idx = other_reasons.len();
                other_reasons.push((verdict, reason, detail, missing_fields));
                start_outcomes.push(InstanceStartOutcome::OtherRefusal(idx));
            }
        }
        if eval.report.verdict != AdmissionVerdict::Fits
            && eval.report.intended_transition != "already_running"
        {
            if eval.report.with_eviction.plan_available {
                if !eval.report.with_eviction.victims.is_empty() {
                    any_eviction_needed = true;
                    for victim in &eval.report.with_eviction.victims {
                        if seen_evict_victims
                            .insert((victim.deployment_id.clone(), victim.instance_index))
                        {
                            all_eviction_victims.push(victim.clone());
                        }
                    }
                }
            } else {
                all_eviction_plans_available = false;
                if first_eviction_failure.is_none() {
                    first_eviction_failure = Some((
                        eval.report
                            .with_eviction
                            .reason
                            .clone()
                            .or_else(|| eval.report.reason.clone())
                            .unwrap_or_else(|| "insufficient_capacity".into()),
                        eval.report
                            .with_eviction
                            .detail
                            .clone()
                            .or_else(|| eval.report.detail.clone()),
                    ));
                }
            }
        }
        instance_reports.push(eval.report);
    }
    instance_reports.sort_by_key(|r| r.instance_index);

    // Determine intended_transition summary.
    let mut has_cold = false;
    let mut has_wake = false;
    let mut has_join = false;
    for inst in &instance_reports {
        match inst.intended_transition {
            "cold_start" => has_cold = true,
            "wake" => has_wake = true,
            "join_initialize" | "join_restore" => has_join = true,
            _ => {}
        }
    }
    let intended_transition = match (has_cold, has_wake, has_join) {
        (true, true, _) => "mixed",
        (true, false, _) => "cold_start",
        (false, true, _) => "wake",
        (false, false, true) => "join",
        (false, false, false) => "none",
    };

    // Aggregate ordinary Start outcome via the shared pure aggregator.
    let aggregate = aggregate_start_outcomes(&start_outcomes, false);
    let (verdict, reason, detail, missing_fields) = match aggregate {
        AggregateStartOutcome::Started => (AdmissionVerdict::Fits, None, None, Vec::new()),
        AggregateStartOutcome::AlreadyRunning => (
            AdmissionVerdict::DoesNotFit,
            Some("deployment_already_running".into()),
            Some("all active instances are already running".into()),
            Vec::new(),
        ),
        AggregateStartOutcome::StartupRequiresEmptyHost => {
            let v = if all_eviction_plans_available && any_eviction_needed {
                AdmissionVerdict::NeedsRoom
            } else {
                AdmissionVerdict::DoesNotFit
            };
            let first_detail = instance_reports.iter().find_map(|i| i.detail.clone());
            (
                v,
                Some("startup_requires_empty_host".into()),
                first_detail,
                Vec::new(),
            )
        }
        AggregateStartOutcome::HostIneligible => (
            AdmissionVerdict::DoesNotFit,
            Some("host_ineligible".into()),
            instance_reports.iter().find_map(|i| i.detail.clone()),
            Vec::new(),
        ),
        AggregateStartOutcome::PlacementGate { code, detail } => {
            let verdict = if code == "checkpoint_digest_pending" {
                AdmissionVerdict::Unknown
            } else {
                AdmissionVerdict::DoesNotFit
            };
            (
                verdict,
                Some(code.to_owned()),
                Some(bound_bytes(&detail, 512)),
                Vec::new(),
            )
        }
        AggregateStartOutcome::CapacityBeyondLimit { detail } => {
            let first_code = first_capacity_code(&instance_reports)
                .unwrap_or_else(|| "insufficient_capacity".into());
            (
                AdmissionVerdict::DoesNotFit,
                Some(first_code),
                Some(bound_bytes(&detail, 512)),
                Vec::new(),
            )
        }
        AggregateStartOutcome::CapacityBlocked { detail } => {
            let code = first_capacity_code(&instance_reports)
                .unwrap_or_else(|| "insufficient_capacity".into());
            let v = if all_eviction_plans_available && any_eviction_needed {
                AdmissionVerdict::NeedsRoom
            } else {
                AdmissionVerdict::DoesNotFit
            };
            (
                v,
                Some(code),
                detail.map(|d| bound_bytes(&d, 512)),
                Vec::new(),
            )
        }
        AggregateStartOutcome::RuntimeRetained => {
            let code = instance_reports
                .iter()
                .find_map(|i| i.reason.clone())
                .unwrap_or_else(|| "runtime_retained".into());
            let detail = instance_reports.iter().find_map(|i| i.detail.clone());
            (AdmissionVerdict::DoesNotFit, Some(code), detail, Vec::new())
        }
        AggregateStartOutcome::OtherRefusal(idx) => {
            let (mut v, r, d, mf) = other_reasons[idx].clone();
            if v == AdmissionVerdict::DoesNotFit
                && all_eviction_plans_available
                && any_eviction_needed
                && is_evictable_refusal(&r)
            {
                v = AdmissionVerdict::NeedsRoom;
            }
            (v, Some(r), d.map(|s| bound_bytes(&s, 512)), mf)
        }
    };

    let with_eviction = if verdict == AdmissionVerdict::Fits {
        let first = instance_reports.first();
        EvictionProjection::no_eviction_needed(
            Some(true),
            first.and_then(|i| i.selected_host.clone()),
            first.and_then(|i| i.selected_device.clone()),
        )
    } else if all_eviction_plans_available && any_eviction_needed {
        let mut released_by_domain: BTreeMap<String, i64> = BTreeMap::new();
        let mut remaining_by_domain: BTreeMap<String, i64> = BTreeMap::new();
        for victim in &all_eviction_victims {
            for (d, b) in &victim.released_bytes_by_domain {
                *released_by_domain.entry(d.clone()).or_insert(0) += *b;
            }
            for (d, b) in &victim.remaining_bytes_by_domain {
                *remaining_by_domain.entry(d.clone()).or_insert(0) += *b;
            }
        }
        EvictionProjection {
            plan_available: true,
            // ADR 0048 §3: never claim physical admission after future cleanup
            // is proven; a fresh reading after verified cleanup is required.
            admitted_now: None,
            reason: None,
            detail: None,
            host_id: instance_reports
                .iter()
                .find_map(|i| i.with_eviction.host_id.clone()),
            device: instance_reports
                .iter()
                .find_map(|i| i.with_eviction.device.clone()),
            victims: all_eviction_victims,
            predicted_released_bytes_by_domain: released_by_domain,
            predicted_remaining_bytes_by_domain: remaining_by_domain,
            assumptions: vec![
                "victims must drain and complete verified cleanup before arming".into(),
                "fresh physical memory observations are still required after cleanup".into(),
            ],
        }
    } else if let Some((code, detail)) = first_eviction_failure {
        EvictionProjection::unavailable(code, detail)
    } else {
        EvictionProjection::unavailable(
            reason
                .clone()
                .unwrap_or_else(|| "insufficient_capacity".into()),
            detail.clone(),
        )
    };

    let kernel_build = cached_kernel_build_facts(tx, deployment_id, revision, &instance_reports)?;

    Ok(DeploymentAdmissionReport {
        api_version: "1",
        snapshot_id: meta.snapshot_id.clone(),
        cursor: meta.cursor.clone(),
        ledger_epoch: meta.ledger_epoch.clone(),
        session_epoch: meta.session_epoch.clone(),
        collected_at_ms: input.now_ms,
        deployment_id: deployment_id.to_owned(),
        deployment_name,
        revision,
        intended_transition,
        target_instances: targets,
        verdict,
        admitted_now: verdict.admitted_now(),
        reason,
        detail,
        missing_fields,
        instances: instance_reports,
        with_eviction,
        kernel_build,
    })
}

/// ADR 0049 §8: compute read-only cached kernel-build facts for ADR 0048's
/// start-admission query using only already-stored revision metadata and
/// `kernel_build_slots` (zero I/O, zero cache walks, zero host probes).
fn cached_kernel_build_facts(
    tx: &Transaction<'_>,
    deployment_id: &str,
    revision: i64,
    instances: &[InstanceAdmissionReport],
) -> Result<Option<keystone_domain::kernel_build::KernelBuildAdmissionFacts>, AdmissionQueryError> {
    use keystone_domain::kernel_build::{JobsSource, KernelBuildAdmissionFacts, KernelBuildNeeded};
    let effective_json: Option<String> = tx
        .query_row(
            "SELECT effective_json FROM effective_revisions WHERE deployment_id=?1 AND revision=?2",
            params![deployment_id, revision],
            |r| r.get(0),
        )
        .optional()?;
    let Some(raw) = effective_json else {
        return Ok(None);
    };
    let Ok(effective) = decode_effective_snapshot(&raw) else {
        return Ok(None);
    };
    let requires_slot = crate::kernel_build::engine_requires_build_slot(
        effective.profile.engine,
        effective.profile.line,
    );
    let supports_phase = crate::kernel_build::engine_supports_build_phase(
        effective.profile.engine,
        effective.profile.line,
    );
    let selected_host = instances
        .iter()
        .find_map(|i| i.selected_host.as_deref())
        .unwrap_or(&effective.host.name);
    let active_slot = crate::kernel_build::active_build_slot_on_host_tx(tx, selected_host)?;
    let (pool_busy, pool_blocker_operation_id) = match active_slot {
        Some(slot) if requires_slot && slot.deployment_id.as_deref() != Some(deployment_id) => {
            (true, Some(slot.operation_id))
        }
        _ => (false, None),
    };
    let explicit_jobs = effective
        .engine_env
        .vars
        .get("MAX_JOBS")
        .and_then(|v| v.0.parse::<u32>().ok())
        .filter(|j| *j > 0);
    let (predicted_jobs, jobs_source) = match explicit_jobs {
        Some(j) => (Some(j), Some(JobsSource::Explicit)),
        None => (None, None),
    };
    if !supports_phase {
        let summary = if requires_slot {
            "Custom engine requires a build slot; no inferred compiler or cache contract."
                .to_owned()
        } else {
            "No automatic startup kernel build for this compiled engine.".to_owned()
        };
        return Ok(Some(KernelBuildAdmissionFacts {
            needed: KernelBuildNeeded::No,
            requires_build_slot: requires_slot,
            pool_busy,
            pool_blocker_operation_id,
            predicted_jobs,
            jobs_source,
            estimated_duration_min_ms: None,
            estimated_duration_max_ms: None,
            provenance: "engine_family_compiled".into(),
            summary,
        }));
    }
    // ADR 0049 §8: a Ready memory peak proves neither warm cache nor no-build;
    // without a matching cached build graph + scoped job-second evidence, report
    // `unknown` and "May build kernels; duration unknown."
    Ok(Some(KernelBuildAdmissionFacts {
        needed: KernelBuildNeeded::Unknown,
        requires_build_slot: requires_slot,
        pool_busy,
        pool_blocker_operation_id,
        predicted_jobs,
        jobs_source,
        estimated_duration_min_ms: None,
        estimated_duration_max_ms: None,
        provenance: "unobserved_cache_state".into(),
        summary: "May build kernels; duration unknown.".into(),
    }))
}

fn is_evictable_refusal(code: &str) -> bool {
    matches!(
        code,
        "insufficient_capacity"
            | "insufficient_memory"
            | "startup_requires_empty_host"
            | "host_occupied"
            | "device_conflict"
            | "category_limit"
            | "no_host_fits"
    )
}

fn first_capacity_code(instances: &[InstanceAdmissionReport]) -> Option<String> {
    instances.iter().find_map(|i| {
        i.reason
            .as_ref()
            .and_then(|r| (r != "deployment_already_running").then(|| r.clone()))
    })
}

enum InstanceOutcomeKind {
    Standard(InstanceStartOutcome),
    Custom {
        verdict: AdmissionVerdict,
        reason: String,
        detail: Option<String>,
        missing_fields: Vec<String>,
    },
}

struct InstanceEval {
    report: InstanceAdmissionReport,
    start_outcome: InstanceOutcomeKind,
}

#[allow(clippy::too_many_arguments)]
fn evaluate_instance(
    tx: &Transaction<'_>,
    ledger_full: &LedgerSnapshot,
    deployment_id: &str,
    revision: i64,
    instance: u32,
    placement_spec: &Placement,
    group_hosts: Option<&[String]>,
    input: &AdmissionQueryInput,
    hypothetical_pending: &mut Vec<(String, String, PhaseFootprint)>,
    evict_assumed_charges: &mut Vec<(String, String, PhaseFootprint)>,
    evict_assumed_released: &mut BTreeSet<String>,
) -> Result<InstanceEval, AdmissionQueryError> {
    type Row = (Option<i64>, Option<String>, String, String);
    let row: Option<Row> = tx
        .query_row(
            "SELECT revision,host_id,observed_state,state FROM deployment_instances
              WHERE deployment_id=?1 AND instance_index=?2",
            params![deployment_id, instance],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let (_, last_host, observed_state, _lifecycle) = row.ok_or(AdmissionQueryError::NotFound)?;

    // Check open `initialize` first (matching `placement::prepare` and T10,
    // where a pending Stop before any process is recorded is superseded by
    // joining the open `initialize`), then fall back to the newest open run.
    let open_init: Option<(String, i64)> = tx
        .query_row(
            "SELECT r.state,r.revision FROM lifecycle_runs r JOIN operations o ON o.id=r.operation_id
              WHERE r.deployment_id=?1 AND r.instance_index=?2 AND o.kind='initialize'
                AND r.state IN ('queued','running','uncertain')
              ORDER BY r.rowid DESC LIMIT 1",
            params![deployment_id, instance],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let open_run: Option<(String, String, i64)> = match open_init {
        Some((state, run_rev)) => Some(("initialize".into(), state, run_rev)),
        None => tx
            .query_row(
                "SELECT o.kind,r.state,r.revision FROM lifecycle_runs r JOIN operations o ON o.id=r.operation_id
                  WHERE r.deployment_id=?1 AND r.instance_index=?2 AND r.state IN ('queued','running','uncertain')
                  ORDER BY r.rowid DESC LIMIT 1",
                params![deployment_id, instance],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?,
    };

    if let Some((kind, state, run_rev)) = open_run {
        // Mirror `placement::prepare`: an in-flight `initialize` of the same
        // runtime revision joins even when `r.state == 'uncertain'`.
        if kind == "initialize" {
            let same_runtime = crate::instances::runtime_revision(tx, deployment_id, run_rev)?
                == crate::instances::runtime_revision(tx, deployment_id, revision)?;
            if same_runtime {
                return Ok(InstanceEval {
                    report: InstanceAdmissionReport {
                        instance_index: instance,
                        current_state: if state == "uncertain" {
                            "uncertain".into()
                        } else {
                            "starting".into()
                        },
                        intended_transition: "join_initialize",
                        verdict: AdmissionVerdict::Fits,
                        admitted_now: Some(true),
                        reason: None,
                        detail: Some(
                            "an initialization of this revision is already in flight".into(),
                        ),
                        missing_fields: Vec::new(),
                        selected_host: last_host,
                        selected_device: None,
                        reclaims_parked: false,
                        candidates: Vec::new(),
                        with_eviction: EvictionProjection::no_eviction_needed(
                            Some(true),
                            None,
                            None,
                        ),
                    },
                    start_outcome: InstanceOutcomeKind::Standard(InstanceStartOutcome::Started),
                });
            }
            return Ok(blocked_instance(
                instance,
                if state == "uncertain" {
                    "uncertain"
                } else {
                    "starting"
                },
                "runtime_retained",
                "an initialization of an earlier revision is still in flight",
                InstanceStartOutcome::RuntimeRetained,
            ));
        }
        if state == "uncertain" {
            return Ok(blocked_instance(
                instance,
                "uncertain",
                "runtime_retained",
                "instance has an uncertain lifecycle run; cleanup must be verified first",
                InstanceStartOutcome::RuntimeRetained,
            ));
        }
        if kind == "restore" {
            return Ok(InstanceEval {
                report: InstanceAdmissionReport {
                    instance_index: instance,
                    current_state: "starting".into(),
                    intended_transition: "join_restore",
                    verdict: AdmissionVerdict::Fits,
                    admitted_now: Some(true),
                    reason: None,
                    detail: Some("a wake of this instance is already in flight".into()),
                    missing_fields: Vec::new(),
                    selected_host: last_host,
                    selected_device: None,
                    reclaims_parked: false,
                    candidates: Vec::new(),
                    with_eviction: EvictionProjection::no_eviction_needed(Some(true), None, None),
                },
                start_outcome: InstanceOutcomeKind::Standard(InstanceStartOutcome::Started),
            });
        }
        if kind == "stop" {
            return Ok(blocked_instance(
                instance,
                "stopping",
                "still_stopping",
                "instance stop is still settling; retry after cleanup completes",
                InstanceStartOutcome::RuntimeRetained,
            ));
        }
        return Ok(blocked_instance(
            instance,
            &observed_state,
            "runtime_retained",
            &format!("instance has a {kind} operation in progress"),
            InstanceStartOutcome::RuntimeRetained,
        ));
    }

    if already_running(tx, deployment_id, instance)? {
        return Ok(InstanceEval {
            report: InstanceAdmissionReport {
                instance_index: instance,
                current_state: "ready".into(),
                intended_transition: "already_running",
                verdict: AdmissionVerdict::DoesNotFit,
                admitted_now: Some(false),
                reason: Some("deployment_already_running".into()),
                detail: Some("instance is already running and dispatch-open".into()),
                missing_fields: Vec::new(),
                selected_host: last_host,
                selected_device: None,
                reclaims_parked: false,
                candidates: Vec::new(),
                with_eviction: EvictionProjection::unavailable(
                    "deployment_already_running",
                    Some("instance is already running".into()),
                ),
            },
            start_outcome: InstanceOutcomeKind::Standard(InstanceStartOutcome::AlreadyRunning),
        });
    }

    // Check parked wake vs retained non-parked runtime vs cold start.
    let holds_binding: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM runtime_bindings WHERE deployment_id=?1 AND instance_index=?2 AND state!='released')",
        params![deployment_id, instance],
        |r| r.get(0),
    )?;
    let is_wake = observed_state == "parked" && holds_binding;
    if holds_binding && !is_wake {
        return Ok(blocked_instance(
            instance,
            &observed_state,
            "runtime_retained",
            "instance still holds a retained runtime binding",
            InstanceStartOutcome::RuntimeRetained,
        ));
    }

    // For a cold start (after join/already-running/retained checks, matching
    // `placement::prepare`), check checkpoint digests BEFORE placement.
    // Unsettled group plans and remote model sources are checked AFTER
    // placement succeeds, matching `accept_start_in_transaction` precedence.
    let custom_gate =
        |verdict: AdmissionVerdict, reason: &str, detail: String, missing_fields: Vec<String>| {
            InstanceEval {
                report: InstanceAdmissionReport {
                    instance_index: instance,
                    current_state: observed_state.clone(),
                    intended_transition: "cold_start",
                    verdict,
                    admitted_now: verdict.admitted_now(),
                    reason: Some(reason.to_owned()),
                    detail: Some(bound_bytes(&detail, 512)),
                    missing_fields: missing_fields.clone(),
                    selected_host: None,
                    selected_device: None,
                    reclaims_parked: false,
                    candidates: Vec::new(),
                    with_eviction: EvictionProjection::unavailable(reason, Some(detail.clone())),
                },
                start_outcome: InstanceOutcomeKind::Custom {
                    verdict,
                    reason: reason.to_owned(),
                    detail: Some(bound_bytes(&detail, 512)),
                    missing_fields,
                },
            }
        };
    if !is_wake {
        match crate::Store::check_multimodal_capability(tx, deployment_id, revision) {
            Ok(()) => {}
            Err(LifecycleError::PlacementRefused(detail)) => {
                return Ok(custom_gate(
                    AdmissionVerdict::DoesNotFit,
                    keystone_config::multimodal::HOST_CAPABILITY_MISSING,
                    detail,
                    Vec::new(),
                ));
            }
            Err(LifecycleError::Sql(err)) => return Err(AdmissionQueryError::Sql(err)),
            Err(_) => return Err(AdmissionQueryError::CorruptData),
        }
        if let Err(err) = crate::checkpoint_digests::admit_start(tx, deployment_id, revision) {
            return Ok(match err {
                LifecycleError::CheckpointDigestPending => custom_gate(
                    AdmissionVerdict::Unknown,
                    "checkpoint_digest_pending",
                    "checkpoint digest or weight sizing is still pending".into(),
                    vec!["checkpoint_digest".into()],
                ),
                LifecycleError::CheckpointMismatch => custom_gate(
                    AdmissionVerdict::DoesNotFit,
                    "checkpoint_mismatch",
                    "checkpoint digest does not match declared or recorded digest".into(),
                    Vec::new(),
                ),
                LifecycleError::CheckpointUnusable(reason) => custom_gate(
                    AdmissionVerdict::DoesNotFit,
                    "insufficient_device_memory",
                    reason,
                    Vec::new(),
                ),
                LifecycleError::CheckpointUnusableConfig(reason) => custom_gate(
                    AdmissionVerdict::DoesNotFit,
                    "checkpoint_unusable",
                    reason,
                    Vec::new(),
                ),
                other => custom_gate(
                    AdmissionVerdict::DoesNotFit,
                    "lifecycle_conflict",
                    other.to_string(),
                    Vec::new(),
                ),
            });
        }
    }

    let owner = instance_owner_id(deployment_id, instance);

    // Check queue capacity (`max_pending_total`) on cold starts.
    let outstanding_initializes: i64 = tx.query_row(
        "SELECT COUNT(*) FROM lifecycle_runs r JOIN operations o ON o.id=r.operation_id
          WHERE o.kind='initialize' AND r.state NOT IN ('succeeded','failed')",
        [],
        |r| r.get(0),
    )?;

    // Build candidate hosts using the EXACT same `placement::candidates` builder as Start!
    let eligible = input.eligible_hosts.as_ref();
    let mut hosts_no_reclaim =
        placement::candidates(tx, deployment_id, revision, instance, eligible, false)?;
    let mut hosts_with_reclaim =
        placement::candidates(tx, deployment_id, revision, instance, eligible, true)?;

    // Apply hypothetical pending charges from earlier instances of this same deployment.
    for hosts in [&mut hosts_no_reclaim, &mut hosts_with_reclaim] {
        for c in hosts.iter_mut() {
            for (on, charged_owner, footprint) in hypothetical_pending.iter() {
                if on == &c.host_id && !c.ledger.owners.contains_key(charged_owner) {
                    c.ledger
                        .owners
                        .insert(charged_owner.clone(), footprint.clone());
                    c.instances_here += 1;
                }
            }
        }
    }

    // For a parked wake, restrict to sticky host and wake peak footprint (mirroring `switching::plan_in`).
    let mut sticky_device: Option<String> = None;
    if is_wake {
        let parked_host = last_host.as_deref();
        sticky_device = tx
            .query_row(
                "SELECT COALESCE(device_set,device) FROM deployment_instances WHERE deployment_id=?1 AND instance_index=?2",
                params![deployment_id, instance],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        if let Some(host_name) = parked_host {
            let (source, e, _) = super::park::launch(tx, deployment_id, instance)?;
            let peak = super::park::charged_footprints(tx, &source, &e)?.wake;
            for hosts in [&mut hosts_no_reclaim, &mut hosts_with_reclaim] {
                hosts.retain(|c| c.host_id == host_name);
                for c in hosts.iter_mut() {
                    c.footprint = peak.clone();
                    c.whole_host = false;
                    c.device_options.clear();
                    if c.gate.is_some_and(|gate| {
                        gate != keystone_config::topology::LOCAL_TP_CAPABILITY_MISSING
                            && placement::PLACEMENT_REFUSALS.contains(&gate)
                    }) {
                        c.gate = None;
                        c.gate_detail = None;
                    }
                }
            }
        }
    }

    // For a multi-node group, adjust candidate footprints to member cold/wake footprints.
    if let Some(hosts) = group_hosts {
        let member_owners: BTreeMap<String, String> = hosts
            .iter()
            .enumerate()
            .map(|(rank, host)| {
                (
                    host.clone(),
                    crate::groups::member_owner_id(deployment_id, instance, rank as u32),
                )
            })
            .collect();
        for candidates in [&mut hosts_no_reclaim, &mut hosts_with_reclaim] {
            candidates.retain(|c| member_owners.contains_key(&c.host_id));
            for c in candidates.iter_mut() {
                let (raw, _) = frozen_on_host(tx, deployment_id, revision, Some(&c.host_id))?;
                let e = decode_effective_snapshot(&raw)
                    .map_err(|_| AdmissionQueryError::CorruptData)?;
                c.footprint = if is_wake {
                    super::park::wake_peak(&e)
                } else {
                    super::phase(&e.resources.cold, ResourcePhase::Cold)
                };
                c.whole_host = false;
                c.device_options.clear();
            }
        }
    }

    // Build detailed candidate reports for EVERY resolved candidate host.
    let mut candidate_reports = Vec::with_capacity(hosts_no_reclaim.len());
    let mut evict_hosts: Vec<HostCandidate> = hosts_with_reclaim.clone();
    for c in &mut evict_hosts {
        for released in evict_assumed_released.iter() {
            c.ledger.owners.remove(released);
        }
        for (on, charged_owner, footprint) in evict_assumed_charges.iter() {
            if on == &c.host_id {
                c.ledger
                    .owners
                    .insert(charged_owner.clone(), footprint.clone());
                c.instances_here += 1;
            }
        }
        if c.occupied && !evict_assumed_released.is_empty() {
            let occupants = host_occupants(tx, &c.host_id, deployment_id, instance)?;
            if occupants.iter().all(|o| evict_assumed_released.contains(o)) {
                c.occupied = false;
            }
        }
    }

    // Real `start --evict` runs `check_start_materialization` (including
    // `model_sources::admit_start`) before releasing any victim. Pre-compute
    // any model-source blocker so eviction projections refuse with the exact
    // materialization code even when ordinary placement is refused.
    let model_source_blocker: Option<(&'static str, String)> = if !is_wake {
        crate::model_sources::admit_start(tx, deployment_id, revision)
            .err()
            .map(|err| match err {
                LifecycleError::ModelSourcePending => (
                    "model_source_pending",
                    "declared remote model source is not yet verified on disk".to_owned(),
                ),
                LifecycleError::ModelSourceFailed => (
                    "model_source_failed",
                    "declared remote model source failed verification".to_owned(),
                ),
                other => ("lifecycle_conflict", other.to_string()),
            })
    } else {
        None
    };

    // Pass only fresh host observations to eviction-room planning (mirroring
    // `switching::plan_in`, which receives fresh paired observations or `None`).
    // When a host has settled live/parked residents and no paired resident
    // samples, omit it from `planning_obs` so eviction falls back to ledger
    // room instead of double-counting un-evicted residents with zero floors.
    let floor_eligible_owners = settled_floor_eligible_owners(tx)?;
    let owner_on_host = |host_id: &str| match group_hosts {
        Some(hosts) => hosts
            .iter()
            .position(|h| h == host_id)
            .map(|rank| crate::groups::member_owner_id(deployment_id, instance, rank as u32))
            .unwrap_or_else(|| owner.clone()),
        None => owner.clone(),
    };
    let mut planning_obs: switching::PlanningObservations = BTreeMap::new();
    for (h, o) in &input.observations {
        let Some(policy) = read_selected_policy(tx, h).ok().flatten() else {
            continue;
        };
        let self_owner = owner_on_host(h);
        let has_unpaired_live_resident = o.residents.is_empty()
            && evict_hosts.iter().any(|c| {
                c.host_id == *h
                    && c.ledger
                        .owners
                        .keys()
                        .any(|id| id != &self_owner && floor_eligible_owners.contains(id))
            });
        if has_unpaired_live_resident {
            continue;
        }
        let ttl = policy.controls.observation_ttl_ms;
        let fresh: Vec<MemoryObservation> = o
            .samples
            .iter()
            .filter(|s| {
                let age = input.now_ms.saturating_sub(s.sampled_at_ms);
                age >= 0 && age <= ttl
            })
            .cloned()
            .collect();
        if !fresh.is_empty() {
            planning_obs.insert(h.clone(), (fresh, o.residents.clone()));
        }
    }
    let activity_fn = |d: &str, g: i64| input.last_activity(d, g);

    // Evaluate each candidate host in detail.
    let mut best_eviction: Option<(usize, usize, u32, String, EvictionProjection, Vec<String>)> =
        None;
    for (idx, c_no_reclaim) in hosts_no_reclaim.iter().enumerate() {
        let c_with_reclaim = &hosts_with_reclaim[idx];
        let c_evict = &evict_hosts[idx];
        let cand_owner = owner_on_host(&c_no_reclaim.host_id);
        let (cand_report, victim_owner_ids) = evaluate_candidate_host(
            tx,
            ledger_full,
            &floor_eligible_owners,
            deployment_id,
            revision,
            instance,
            &cand_owner,
            is_wake,
            if is_wake {
                None
            } else {
                placement_spec.max_per_host
            },
            model_source_blocker
                .as_ref()
                .map(|(code, detail)| (*code, detail.as_str())),
            c_no_reclaim,
            c_with_reclaim,
            c_evict,
            input,
            &planning_obs,
            &activity_fn,
            outstanding_initializes,
        )?;
        if cand_report.with_eviction.plan_available && !cand_report.with_eviction.victims.is_empty()
        {
            let vcount = cand_report.with_eviction.victims.len();
            let last_ready = cand_report
                .with_eviction
                .victims
                .iter()
                .filter(|v| !v.serves_elsewhere)
                .count();
            let key = (
                vcount,
                last_ready,
                c_evict.instances_here,
                c_evict.host_id.clone(),
            );
            let better = match &best_eviction {
                None => true,
                Some((bv, bl, bi, bh, _, _)) => key < (*bv, *bl, *bi, bh.clone()),
            };
            if better {
                best_eviction = Some((
                    vcount,
                    last_ready,
                    c_evict.instances_here,
                    c_evict.host_id.clone(),
                    cand_report.with_eviction.clone(),
                    victim_owner_ids,
                ));
            }
        }
        candidate_reports.push(cand_report);
    }

    // Now run the EXACT shared placement evaluator (`evaluate_placement` or `evaluate_group_placement`).
    if let Some(hosts) = group_hosts {
        let owners: BTreeMap<String, String> = hosts
            .iter()
            .enumerate()
            .map(|(rank, host)| {
                (
                    host.clone(),
                    crate::groups::member_owner_id(deployment_id, instance, rank as u32),
                )
            })
            .collect();
        let head_owner = hosts
            .first()
            .and_then(|h| owners.get(h))
            .cloned()
            .unwrap_or_default();
        return finalize_group_instance(
            tx,
            deployment_id,
            revision,
            instance,
            is_wake,
            &observed_state,
            model_source_blocker
                .as_ref()
                .map(|(code, detail)| (*code, detail.as_str())),
            &hosts_no_reclaim,
            &hosts_with_reclaim,
            &owners,
            &head_owner,
            candidate_reports,
        );
    }

    let placement_outcome = evaluate_placement(
        &hosts_no_reclaim,
        || Ok::<_, AdmissionQueryError>(hosts_with_reclaim.clone()),
        &owner,
        placement::strategy(placement_spec),
        if is_wake {
            None
        } else {
            placement_spec.max_per_host
        },
        last_host.as_deref(),
    )?;

    match placement_outcome {
        PlacementOutcome::Admitted {
            placement,
            reclaims_parked,
        } => {
            // Post-placement gates matching `accept_start_in_transaction` order:
            // unsettled group plans, then remote model sources.
            if !is_wake {
                if let Some(eval) = check_post_placement_gates(
                    tx,
                    deployment_id,
                    revision,
                    instance,
                    &observed_state,
                    Some(placement.host_id.clone()),
                    sticky_device.clone().or(placement.device.clone()),
                    reclaims_parked,
                    &candidate_reports,
                )? {
                    return Ok(eval);
                }
            }
            let chosen_report = candidate_reports
                .iter()
                .find(|c| c.host_id == placement.host_id);
            let selected_device = sticky_device.or(placement.device.clone());
            // Check physical admission on the chosen candidate host!
            let (verdict, reason, detail, missing_fields, start_outcome) = match chosen_report {
                Some(r) if r.verdict == AdmissionVerdict::Fits => {
                    // Add hypothetical steady charge for subsequent instances of this deployment.
                    let (raw, _) = frozen_on_device(
                        tx,
                        deployment_id,
                        revision,
                        Some(&placement.host_id),
                        selected_device.as_deref(),
                    )?;
                    let e = decode_effective_snapshot(&raw)
                        .map_err(|_| AdmissionQueryError::CorruptData)?;
                    let steady = super::startup::prospective_steady(
                        tx,
                        deployment_id,
                        revision,
                        instance,
                        &placement.host_id,
                        &e,
                    )?;
                    hypothetical_pending.push((
                        placement.host_id.clone(),
                        owner.clone(),
                        steady.clone(),
                    ));
                    evict_assumed_charges.push((placement.host_id.clone(), owner.clone(), steady));
                    (
                        AdmissionVerdict::Fits,
                        None,
                        None,
                        Vec::new(),
                        InstanceOutcomeKind::Standard(InstanceStartOutcome::Started),
                    )
                }
                Some(r) if r.verdict == AdmissionVerdict::Unknown => {
                    let reason = r
                        .reason
                        .clone()
                        .unwrap_or_else(|| ADMISSION_EVIDENCE_MISSING.into());
                    (
                        AdmissionVerdict::Unknown,
                        Some(reason.clone()),
                        r.detail.clone(),
                        r.missing_fields.clone(),
                        InstanceOutcomeKind::Custom {
                            verdict: AdmissionVerdict::Unknown,
                            reason,
                            detail: r.detail.clone(),
                            missing_fields: r.missing_fields.clone(),
                        },
                    )
                }
                Some(r) => {
                    // Ledger fit succeeded, but physical admission (or queue limit) refused!
                    let reason = r
                        .reason
                        .clone()
                        .unwrap_or_else(|| "insufficient_memory".into());
                    let verdict =
                        if r.with_eviction.plan_available && !r.with_eviction.victims.is_empty() {
                            AdmissionVerdict::NeedsRoom
                        } else {
                            AdmissionVerdict::DoesNotFit
                        };
                    (
                        verdict,
                        Some(reason.clone()),
                        r.detail.clone(),
                        r.missing_fields.clone(),
                        InstanceOutcomeKind::Custom {
                            verdict,
                            reason,
                            detail: r.detail.clone(),
                            missing_fields: r.missing_fields.clone(),
                        },
                    )
                }
                None => (
                    AdmissionVerdict::Unknown,
                    Some(ADMISSION_EVIDENCE_MISSING.into()),
                    Some("selected host candidate could not be inspected".into()),
                    vec!["candidates".into()],
                    InstanceOutcomeKind::Custom {
                        verdict: AdmissionVerdict::Unknown,
                        reason: ADMISSION_EVIDENCE_MISSING.into(),
                        detail: Some("selected host candidate could not be inspected".into()),
                        missing_fields: vec!["candidates".into()],
                    },
                ),
            };
            let with_eviction = if verdict == AdmissionVerdict::Fits {
                EvictionProjection::no_eviction_needed(
                    Some(true),
                    Some(placement.host_id.clone()),
                    selected_device.clone(),
                )
            } else if let Some((_, _, _, host_id, proj, victim_owners)) = best_eviction {
                for vo in victim_owners {
                    evict_assumed_released.insert(vo);
                }
                let _ = host_id;
                proj
            } else {
                EvictionProjection::unavailable(
                    reason
                        .clone()
                        .unwrap_or_else(|| "insufficient_memory".into()),
                    detail.clone(),
                )
            };
            Ok(InstanceEval {
                report: InstanceAdmissionReport {
                    instance_index: instance,
                    current_state: observed_state,
                    intended_transition: if is_wake { "wake" } else { "cold_start" },
                    verdict,
                    admitted_now: verdict.admitted_now(),
                    reason,
                    detail,
                    missing_fields,
                    selected_host: Some(placement.host_id),
                    selected_device,
                    reclaims_parked,
                    candidates: candidate_reports,
                    with_eviction,
                },
                start_outcome,
            })
        }
        PlacementOutcome::Refused {
            code,
            detail,
            beyond_limits,
            ..
        } => {
            let is_gate = keystone_config::lmcache::PLACEMENT_REFUSALS.contains(&code)
                || keystone_config::tensorfold_native::PLACEMENT_REFUSALS.contains(&code)
                || placement::PLACEMENT_REFUSALS.contains(&code)
                || placement::CACHE_PLACEMENT_REFUSALS.contains(&code);
            let (verdict, with_eviction) = if let Some((ms_code, ms_detail)) = &model_source_blocker
            {
                let v = if code == "checkpoint_digest_pending" {
                    AdmissionVerdict::Unknown
                } else {
                    AdmissionVerdict::DoesNotFit
                };
                (
                    v,
                    EvictionProjection::unavailable(*ms_code, Some(ms_detail.clone())),
                )
            } else if let Some((_, _, _, evict_host, proj, victim_owners)) = best_eviction {
                for vo in victim_owners {
                    evict_assumed_released.insert(vo);
                }
                let (raw, _) = frozen_on_device(
                    tx,
                    deployment_id,
                    revision,
                    Some(&evict_host),
                    proj.device.as_deref(),
                )?;
                let e = decode_effective_snapshot(&raw)
                    .map_err(|_| AdmissionQueryError::CorruptData)?;
                let steady = super::startup::prospective_steady(
                    tx,
                    deployment_id,
                    revision,
                    instance,
                    &evict_host,
                    &e,
                )?;
                evict_assumed_charges.push((evict_host, owner, steady));
                (AdmissionVerdict::NeedsRoom, proj)
            } else {
                let v = if code == "checkpoint_digest_pending" {
                    AdmissionVerdict::Unknown
                } else {
                    AdmissionVerdict::DoesNotFit
                };
                (
                    v,
                    EvictionProjection::unavailable(code, Some(detail.clone())),
                )
            };
            Ok(InstanceEval {
                report: InstanceAdmissionReport {
                    instance_index: instance,
                    current_state: observed_state,
                    intended_transition: if is_wake { "wake" } else { "cold_start" },
                    verdict,
                    admitted_now: verdict.admitted_now(),
                    reason: Some(code.to_owned()),
                    detail: Some(bound_bytes(&detail, 512)),
                    missing_fields: Vec::new(),
                    selected_host: None,
                    selected_device: sticky_device,
                    reclaims_parked: false,
                    candidates: candidate_reports,
                    with_eviction,
                },
                start_outcome: InstanceOutcomeKind::Standard(InstanceStartOutcome::Unplaceable {
                    code,
                    detail,
                    beyond_limits,
                    is_gate,
                }),
            })
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_post_placement_gates(
    tx: &Transaction<'_>,
    deployment_id: &str,
    revision: i64,
    instance: u32,
    observed_state: &str,
    selected_host: Option<String>,
    selected_device: Option<String>,
    reclaims_parked: bool,
    candidate_reports: &[CandidateAdmissionReport],
) -> Result<Option<InstanceEval>, AdmissionQueryError> {
    let unsettled: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM group_plans WHERE deployment_id=?1 AND instance_index=?2 AND state!='settled')",
        params![deployment_id, instance],
        |r| r.get(0),
    )?;
    if unsettled {
        return Ok(Some(InstanceEval {
            report: InstanceAdmissionReport {
                instance_index: instance,
                current_state: observed_state.to_owned(),
                intended_transition: "cold_start",
                verdict: AdmissionVerdict::DoesNotFit,
                admitted_now: Some(false),
                reason: Some("runtime_retained".into()),
                detail: Some(
                    "instance has an unsettled group plan; cleanup must settle before relaunch"
                        .into(),
                ),
                missing_fields: Vec::new(),
                selected_host,
                selected_device,
                reclaims_parked,
                candidates: candidate_reports.to_vec(),
                with_eviction: EvictionProjection::unavailable(
                    "runtime_retained",
                    Some("instance has an unsettled group plan".into()),
                ),
            },
            start_outcome: InstanceOutcomeKind::Standard(InstanceStartOutcome::RuntimeRetained),
        }));
    }
    if let Err(err) = crate::model_sources::admit_start(tx, deployment_id, revision) {
        let (verdict, reason, detail, missing_fields) = match err {
            LifecycleError::ModelSourcePending => (
                AdmissionVerdict::Unknown,
                "model_source_pending",
                "declared remote model source is not yet verified on disk".to_owned(),
                vec!["model_sources".to_owned()],
            ),
            LifecycleError::ModelSourceFailed => (
                AdmissionVerdict::DoesNotFit,
                "model_source_failed",
                "declared remote model source failed verification".to_owned(),
                Vec::new(),
            ),
            other => (
                AdmissionVerdict::DoesNotFit,
                "lifecycle_conflict",
                other.to_string(),
                Vec::new(),
            ),
        };
        return Ok(Some(InstanceEval {
            report: InstanceAdmissionReport {
                instance_index: instance,
                current_state: observed_state.to_owned(),
                intended_transition: "cold_start",
                verdict,
                admitted_now: verdict.admitted_now(),
                reason: Some(reason.to_owned()),
                detail: Some(bound_bytes(&detail, 512)),
                missing_fields: missing_fields.clone(),
                selected_host,
                selected_device,
                reclaims_parked,
                candidates: candidate_reports.to_vec(),
                with_eviction: EvictionProjection::unavailable(reason, Some(detail.clone())),
            },
            start_outcome: InstanceOutcomeKind::Custom {
                verdict,
                reason: reason.to_owned(),
                detail: Some(bound_bytes(&detail, 512)),
                missing_fields,
            },
        }));
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
fn finalize_group_instance(
    tx: &Transaction<'_>,
    deployment_id: &str,
    revision: i64,
    instance: u32,
    is_wake: bool,
    observed_state: &str,
    model_source_blocker: Option<(&'static str, &str)>,
    members_no_reclaim: &[HostCandidate],
    members_with_reclaim: &[HostCandidate],
    owners: &BTreeMap<String, String>,
    head_owner: &str,
    candidate_reports: Vec<CandidateAdmissionReport>,
) -> Result<InstanceEval, AdmissionQueryError> {
    match evaluate_group_placement(
        members_no_reclaim,
        || Ok::<_, std::convert::Infallible>(members_with_reclaim.to_vec()),
        owners,
        head_owner,
    )
    .unwrap()
    {
        GroupPlacementOutcome::Admitted { reclaims_parked } => {
            if !is_wake {
                if let Some(eval) = check_post_placement_gates(
                    tx,
                    deployment_id,
                    revision,
                    instance,
                    observed_state,
                    None,
                    None,
                    reclaims_parked,
                    &candidate_reports,
                )? {
                    return Ok(eval);
                }
            }
            if let Some(unknown) = candidate_reports
                .iter()
                .find(|c| c.verdict == AdmissionVerdict::Unknown)
            {
                let reason = unknown
                    .reason
                    .clone()
                    .unwrap_or_else(|| ADMISSION_EVIDENCE_MISSING.into());
                return Ok(InstanceEval {
                    report: InstanceAdmissionReport {
                        instance_index: instance,
                        current_state: observed_state.to_owned(),
                        intended_transition: if is_wake { "wake" } else { "cold_start" },
                        verdict: AdmissionVerdict::Unknown,
                        admitted_now: None,
                        reason: Some(reason.clone()),
                        detail: unknown.detail.clone(),
                        missing_fields: unknown.missing_fields.clone(),
                        selected_host: None,
                        selected_device: None,
                        reclaims_parked,
                        candidates: candidate_reports.clone(),
                        with_eviction: EvictionProjection::unavailable(
                            reason.clone(),
                            unknown.detail.clone(),
                        ),
                    },
                    start_outcome: InstanceOutcomeKind::Custom {
                        verdict: AdmissionVerdict::Unknown,
                        reason,
                        detail: unknown.detail.clone(),
                        missing_fields: unknown.missing_fields.clone(),
                    },
                });
            }
            if let Some(refused) = candidate_reports
                .iter()
                .find(|c| c.verdict != AdmissionVerdict::Fits)
            {
                let reason = refused
                    .reason
                    .clone()
                    .unwrap_or_else(|| "insufficient_memory".into());
                return Ok(InstanceEval {
                    report: InstanceAdmissionReport {
                        instance_index: instance,
                        current_state: observed_state.to_owned(),
                        intended_transition: if is_wake { "wake" } else { "cold_start" },
                        verdict: AdmissionVerdict::DoesNotFit,
                        admitted_now: Some(false),
                        reason: Some(reason.clone()),
                        detail: refused.detail.clone(),
                        missing_fields: Vec::new(),
                        selected_host: None,
                        selected_device: None,
                        reclaims_parked,
                        candidates: candidate_reports.clone(),
                        with_eviction: EvictionProjection::unavailable(
                            reason.clone(),
                            refused.detail.clone(),
                        ),
                    },
                    start_outcome: InstanceOutcomeKind::Custom {
                        verdict: AdmissionVerdict::DoesNotFit,
                        reason,
                        detail: refused.detail.clone(),
                        missing_fields: Vec::new(),
                    },
                });
            }
            Ok(InstanceEval {
                report: InstanceAdmissionReport {
                    instance_index: instance,
                    current_state: observed_state.to_owned(),
                    intended_transition: if is_wake { "wake" } else { "cold_start" },
                    verdict: AdmissionVerdict::Fits,
                    admitted_now: Some(true),
                    reason: None,
                    detail: None,
                    missing_fields: Vec::new(),
                    selected_host: None,
                    selected_device: None,
                    reclaims_parked,
                    candidates: candidate_reports,
                    with_eviction: EvictionProjection::no_eviction_needed(Some(true), None, None),
                },
                start_outcome: InstanceOutcomeKind::Standard(InstanceStartOutcome::Started),
            })
        }
        GroupPlacementOutcome::Refused {
            code,
            detail,
            beyond_limits,
            ..
        } => {
            let is_gate = keystone_config::lmcache::PLACEMENT_REFUSALS.contains(&code)
                || keystone_config::tensorfold_native::PLACEMENT_REFUSALS.contains(&code)
                || placement::PLACEMENT_REFUSALS.contains(&code)
                || placement::CACHE_PLACEMENT_REFUSALS.contains(&code);
            let all_hosts_evictable = !candidate_reports.is_empty()
                && candidate_reports
                    .iter()
                    .all(|c| c.verdict == AdmissionVerdict::Fits || c.with_eviction.plan_available);
            let mut victims = Vec::new();
            let mut released = BTreeMap::new();
            let mut remaining = BTreeMap::new();
            if all_hosts_evictable {
                let mut seen = BTreeSet::new();
                for c in &candidate_reports {
                    for v in &c.with_eviction.victims {
                        if seen.insert((v.deployment_id.clone(), v.instance_index)) {
                            for (d, b) in &v.released_bytes_by_domain {
                                *released.entry(d.clone()).or_insert(0) += *b;
                            }
                            for (d, b) in &v.remaining_bytes_by_domain {
                                *remaining.entry(d.clone()).or_insert(0) += *b;
                            }
                            victims.push(v.clone());
                        }
                    }
                }
            }
            let (verdict, with_eviction) = if let Some((ms_code, ms_detail)) = model_source_blocker
            {
                (
                    AdmissionVerdict::DoesNotFit,
                    EvictionProjection::unavailable(ms_code, Some(ms_detail.to_owned())),
                )
            } else if all_hosts_evictable && !victims.is_empty() {
                (
                    AdmissionVerdict::NeedsRoom,
                    EvictionProjection {
                        plan_available: true,
                        admitted_now: None,
                        reason: None,
                        detail: None,
                        host_id: None,
                        device: None,
                        victims,
                        predicted_released_bytes_by_domain: released,
                        predicted_remaining_bytes_by_domain: remaining,
                        assumptions: vec![
                            "every group member host must complete verified victim cleanup".into(),
                            "fresh physical memory observations are still required after cleanup"
                                .into(),
                        ],
                    },
                )
            } else {
                (
                    AdmissionVerdict::DoesNotFit,
                    EvictionProjection::unavailable(code, Some(detail.clone())),
                )
            };
            Ok(InstanceEval {
                report: InstanceAdmissionReport {
                    instance_index: instance,
                    current_state: observed_state.to_owned(),
                    intended_transition: if is_wake { "wake" } else { "cold_start" },
                    verdict,
                    admitted_now: verdict.admitted_now(),
                    reason: Some(code.to_owned()),
                    detail: Some(bound_bytes(&detail, 512)),
                    missing_fields: Vec::new(),
                    selected_host: None,
                    selected_device: None,
                    reclaims_parked: false,
                    candidates: candidate_reports,
                    with_eviction,
                },
                start_outcome: InstanceOutcomeKind::Standard(InstanceStartOutcome::Unplaceable {
                    code,
                    detail,
                    beyond_limits,
                    is_gate,
                }),
            })
        }
    }
}

/// Settled live/parked owners that `resident_floors` credits when paired
/// `ProcessResident` samples are available (mirroring `resident_floors.rs`).
fn settled_floor_eligible_owners(
    tx: &Transaction<'_>,
) -> Result<BTreeSet<String>, AdmissionQueryError> {
    let mut set = BTreeSet::new();
    let mut stmt = tx.prepare(
        "SELECT b.deployment_id,b.instance_index FROM runtime_bindings b
           JOIN deployment_instances i ON i.deployment_id=b.deployment_id AND i.instance_index=b.instance_index
          WHERE b.state='live' AND i.observed_state IN ('ready','parked')
            AND NOT EXISTS(SELECT 1 FROM lifecycle_runs r WHERE r.deployment_id=i.deployment_id
                   AND r.instance_index=i.instance_index AND r.state IN ('queued','running','uncertain'))",
    )?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?)))?;
    for row in rows {
        let (dep, idx) = row?;
        set.insert(instance_owner_id(&dep, idx));
    }
    Ok(set)
}

fn blocked_instance(
    instance: u32,
    state: &str,
    code: &str,
    detail: &str,
    outcome: InstanceStartOutcome,
) -> InstanceEval {
    InstanceEval {
        report: InstanceAdmissionReport {
            instance_index: instance,
            current_state: state.to_owned(),
            intended_transition: "blocked",
            verdict: AdmissionVerdict::DoesNotFit,
            admitted_now: Some(false),
            reason: Some(code.to_owned()),
            detail: Some(bound_bytes(detail, 512)),
            missing_fields: Vec::new(),
            selected_host: None,
            selected_device: None,
            reclaims_parked: false,
            candidates: Vec::new(),
            with_eviction: EvictionProjection::unavailable(code, Some(detail.to_owned())),
        },
        start_outcome: InstanceOutcomeKind::Standard(outcome),
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_candidate_host(
    tx: &Transaction<'_>,
    ledger_full: &LedgerSnapshot,
    floor_eligible_owners: &BTreeSet<String>,
    deployment_id: &str,
    revision: i64,
    instance: u32,
    owner: &str,
    is_wake: bool,
    max_per_host: Option<u32>,
    model_source_blocker: Option<(&'static str, &str)>,
    c: &HostCandidate,
    c_with_reclaim: &HostCandidate,
    c_evict: &HostCandidate,
    input: &AdmissionQueryInput,
    planning_obs: &switching::PlanningObservations,
    activity: &dyn Fn(&str, i64) -> Option<i64>,
    outstanding_initializes: i64,
) -> Result<(CandidateAdmissionReport, Vec<String>), AdmissionQueryError> {
    let host_id = &c.host_id;
    let (raw, _) = frozen_on_host(tx, deployment_id, revision, Some(host_id))?;
    let e = decode_effective_snapshot(&raw).map_err(|_| AdmissionQueryError::CorruptData)?;
    let profile_name: Option<String> = tx
        .query_row(
            "SELECT COALESCE(json_extract(h.source_json,'$.runtime_profile'),
                             (SELECT json_extract(s.config_json,'$.runtime_profile')
                                FROM managed_configuration_sources s
                               WHERE s.deployment_id=h.deployment_id AND s.revision=h.revision))
               FROM host_effective_revisions h
              WHERE h.deployment_id=?1 AND h.revision=?2 AND h.host_id=?3",
            params![deployment_id, revision, host_id],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    let profile = CandidateProfileView {
        name: profile_name,
        engine: format!("{:?}", e.profile.engine).to_lowercase(),
        executable: e.profile.executable.clone(),
        build_fingerprint: e.profile.build_fingerprint.clone(),
    };
    let devices: Vec<String> = e.selected_devices.iter().map(|d| d.id.clone()).collect();

    // Raw startup estimate + selected startup reservation + measurement match identity.
    let known = known_weights_with_source(tx, deployment_id, revision)?;
    let estimate = startup_estimate(&e, known);
    let frozen = frozen_plan_startup(tx, deployment_id, revision, &e, &c.lmcache_bytes)?;
    let lookup = measurement_lookup(tx, deployment_id, revision, &e)?;
    let selected_provenance = if frozen.whole_host {
        StartupProvenance::WholeHost
    } else if frozen.estimated {
        StartupProvenance::Default
    } else if frozen.bytes.is_some() || !frozen.domains.is_empty() {
        StartupProvenance::Measured
    } else {
        startup_budget(&e).provenance
    };
    let selected_startup_bytes: i64 = c
        .footprint
        .allocations
        .iter()
        .fold(0_i64, |sum, a| sum.saturating_add(a.bytes));
    let startup_view = CandidateStartupView {
        estimate: estimate.clone(),
        selected_startup_bytes,
        selected_provenance,
        whole_host_substituted: frozen.whole_host,
        measurement: MeasurementMatchView {
            evidence_version: lookup.evidence_version,
            evidence_identity: lookup.evidence_identity,
            matched_domains: lookup.matched_domains,
            nonmatch_reason: lookup.nonmatch_reason,
        },
    };

    // Policy and cached physical observations for this host.
    let policy = read_selected_policy(tx, host_id).map_err(|_| AdmissionQueryError::CorruptData)?;
    let cached = input.observations.get(host_id);
    let observations: Vec<MemoryObservation> =
        cached.map(|o| o.samples.clone()).unwrap_or_default();
    let residents: Vec<ProcessResident> = cached.map(|o| o.residents.clone()).unwrap_or_default();

    // Build ledger and resident floors for physical admission parity with `arm_step`.
    let scoped_actual =
        scoped_to_domain_hosts(tx, ledger_full, c.limits.iter().map(|l| l.domain.as_str()))
            .map_err(|_| AdmissionQueryError::CorruptData)?;
    let floors = match &policy {
        Some(policy) => {
            super::observed_floors(tx, &scoped_actual, owner, policy, &observations, &residents)?
        }
        None => Vec::new(),
    };

    // Determine the exact candidate footprint (selected device if multi-GPU fits),
    // mirroring `evaluate_placement` via the shared `evaluate_candidate_ledger`:
    // try without reclaiming parked capacity, then fall back to counting
    // reclaimable parked capacity (SPEC §6.5 / W5).
    let effective_max_per_host = if is_wake { None } else { max_per_host };
    let (ledger_result, active_candidate, reclaims_parked_here) =
        match evaluate_candidate_ledger(c, owner, effective_max_per_host) {
            Ok(ok) => (Ok(ok), c, false),
            Err(initial_err) => {
                match evaluate_candidate_ledger(c_with_reclaim, owner, effective_max_per_host) {
                    Ok(ok) => (Ok(ok), c_with_reclaim, true),
                    Err(_) => (Err(initial_err), c, false),
                }
            }
        };
    let chosen_device = ledger_result.as_ref().ok().and_then(|(_, d)| d.as_deref());
    let chosen_footprint = selected_footprint(active_candidate, chosen_device)?;

    // Inspect reclaimable parked owners once so both physical-admission
    // evaluation and per-domain metrics use the exact same forecast.
    let reclaimable_parked: BTreeSet<String> = super::park::reclaimable_parked_owners(tx)?
        .into_iter()
        .collect();
    let mut phys_ledger = scoped_actual;
    let mut phys_obs = observations;
    let mut phys_floors = floors;
    if reclaims_parked_here {
        for parked_owner in &reclaimable_parked {
            if phys_ledger.owners.contains_key(parked_owner) {
                keystone_scheduler::sequence::forecast_removal(
                    &mut phys_ledger,
                    &mut phys_obs,
                    &mut phys_floors,
                    parked_owner,
                );
            }
        }
    }

    let ttl_ms = policy
        .as_ref()
        .map(|p| p.controls.observation_ttl_ms)
        .unwrap_or(0);
    let domain_metrics = domain_admission_metrics(
        &active_candidate.ledger,
        &phys_ledger,
        owner,
        chosen_footprint,
        &c.limits,
        &phys_obs,
        &phys_floors,
        input.now_ms,
        ttl_ms,
    );

    let mut domains: Vec<DomainAdmissionView> = domain_metrics
        .into_iter()
        .map(|m| {
            let est_domain = estimate.domains.iter().find(|d| d.domain == m.domain);
            let memory = e
                .host
                .domains
                .get(&m.domain)
                .map(|d| d.memory)
                .or_else(|| est_domain.map(|d| d.memory))
                .unwrap_or(DomainMemory::Unified);
            let steady_bytes = est_domain.map(|d| d.steady_bytes).unwrap_or(0);
            let domain_prov = if frozen.whole_host
                && (memory == DomainMemory::Unified || memory == DomainMemory::Distinct)
            {
                StartupProvenance::WholeHost
            } else if frozen.domains.contains_key(&m.domain) && !frozen.estimated {
                StartupProvenance::Measured
            } else if frozen.estimated && memory == DomainMemory::Distinct {
                StartupProvenance::Default
            } else {
                est_domain
                    .map(|d| d.input_provenance)
                    .unwrap_or(selected_provenance)
            };
            DomainAdmissionView {
                domain: m.domain,
                memory,
                steady_bytes,
                estimated_startup_bytes: est_domain.and_then(|d| d.estimated_startup_bytes),
                selected_startup_bytes: m.candidate_transition_bytes,
                selected_provenance: domain_prov,
                managed_limit_bytes: m.managed_limit_bytes,
                host_kv_limit_bytes: m.host_kv_limit_bytes,
                parked_limit_bytes: m.parked_limit_bytes,
                free_reserve_bytes: m.free_reserve_bytes,
                candidate_transition_bytes: m.candidate_transition_bytes,
                candidate_replaced_parked_bytes: m.candidate_replaced_parked_bytes,
                already_held_bytes: m.already_held_bytes,
                managed_shortfall_bytes: m.managed_shortfall_bytes,
                observed_capacity_bytes: m.observed_capacity_bytes,
                observed_available_bytes: m.observed_available_bytes,
                observed_at_ms: m.observed_at_ms,
                observation_age_ms: m.observation_age_ms,
                observation_fresh: m.observation_fresh,
                physical_required_free_bytes: m.physical_required_free_bytes,
                physical_shortfall_bytes: m.physical_shortfall_bytes,
                ledger_fits: m.ledger_fits,
                physical_fits: m.physical_fits,
            }
        })
        .collect();

    // Offer victims & evaluate the shared `--evict` policy on this host!
    let offered = offer_victims(tx, c_evict, deployment_id, &input.protected, activity)?;
    let occupants = if c_evict.occupied {
        host_occupants(tx, host_id, deployment_id, instance)?
    } else {
        Vec::new()
    };
    let offered_owners: BTreeSet<String> = offered.by_owner.keys().cloned().collect();
    let evict_floors = planning_floors(tx, c_evict, owner, planning_obs)?;
    let room = |state: &LedgerSnapshot| match &evict_floors {
        Some((obs, fl)) => observed_room(&c_evict.ledger, &c_evict.limits, obs, fl, state),
        None => true,
    };

    // Inspect EVERY resident owner on this host's domains (Ready, parked,
    // starting, stopping, uncertain, group member, independent/cache/install).
    let (resident_owners, blocking_owners) = collect_resident_owners(
        tx,
        &c.ledger,
        owner,
        deployment_id,
        c.whole_host,
        &offered,
        &reclaimable_parked,
        &input.protected,
        ledger_result.is_err(),
    )?;

    // Hypothetical `fits_if_released`: does this candidate fit if all other
    // owners were removed from the ledger?
    let fits_if_released =
        {
            let mut empty = c.ledger.clone();
            empty.owners.retain(|id, _| id == owner);
            if c.gate.is_some() || !c.eligible {
                Some(false)
            } else if !c.device_options.is_empty() {
                Some(c.device_options.iter().any(|opt| {
                    fits(&empty, owner, &opt.footprint, &c.limits, c.max_parked).is_ok()
                }))
            } else {
                Some(fits(&empty, owner, &c.footprint, &c.limits, c.max_parked).is_ok())
            }
        };

    // Evaluate physical admission on actual host ledger (with forecast removal
    // of reclaimable parked owners when SPEC §6.5 W5 reclamation applies).
    // If no paired `ProcessResident` sample exists while other settled live/parked
    // residents occupy a physically failing domain AND the shortfall does not
    // exceed the maximum floor credit those residents could provide, do not emit
    // a false definite `insufficient_memory` refusal (which would double-count
    // their live memory against `available_bytes`); report `unknown`
    // (`admission_evidence_missing`, `observations.<domain>.residents`).
    // An `Admitted` outcome without resident floors remains strictly conservative
    // and sound; a shortfall exceeding all unpaired resident allocations remains
    // a definite refusal.
    let mut unpaired_live_resident_bytes: BTreeMap<String, i64> = BTreeMap::new();
    let has_device_resident = residents.iter().any(|r| r.has_device_observation());
    if residents.is_empty() || !has_device_resident {
        let domain_kinds = policy
            .as_ref()
            .map(|p| crate::resident_floors::domain_kinds(&p.controls));
        let device_domains: BTreeSet<&str> = c
            .limits
            .iter()
            .filter(|l| l.reserve_absorbs_unmanaged)
            .map(|l| l.domain.as_str())
            .collect();
        let credited_floor = |owner_id: &str, domain: &str| -> i64 {
            phys_floors
                .iter()
                .filter(|f| f.owner == owner_id && f.domain == domain)
                .fold(0_i64, |sum, f| sum.saturating_add(f.bytes))
        };
        for (id, fp) in &phys_ledger.owners {
            if id.as_str() != owner
                && floor_eligible_owners.contains(id.as_str())
                && matches!(fp.phase, ResourcePhase::Ready | ResourcePhase::Parked)
            {
                for a in &fp.allocations {
                    if a.bytes <= 0 {
                        continue;
                    }
                    let kind = domain_kinds
                        .as_ref()
                        .and_then(|kinds| kinds.get(&a.domain).copied());
                    let unpaired_bytes = match kind {
                        Some(keystone_config::effective::DomainMemory::Device) => {
                            if !has_device_resident {
                                a.bytes
                            } else {
                                0
                            }
                        }
                        Some(keystone_config::effective::DomainMemory::Unified) => {
                            if !has_device_resident {
                                a.bytes.saturating_sub(credited_floor(id, &a.domain))
                            } else {
                                0
                            }
                        }
                        Some(keystone_config::effective::DomainMemory::Distinct) => {
                            if residents.is_empty() {
                                a.bytes
                            } else {
                                0
                            }
                        }
                        None => {
                            if device_domains.contains(a.domain.as_str()) {
                                if !has_device_resident {
                                    a.bytes
                                } else {
                                    0
                                }
                            } else if residents.is_empty() {
                                a.bytes
                            } else {
                                0
                            }
                        }
                    };
                    if unpaired_bytes > 0 {
                        let slot = unpaired_live_resident_bytes
                            .entry(a.domain.clone())
                            .or_insert(0);
                        *slot = slot.saturating_add(unpaired_bytes);
                    }
                }
            }
        }
    }

    let raw_physical_outcome = match &policy {
        Some(policy) => evaluate_physical_admission(
            &phys_ledger,
            owner,
            chosen_footprint,
            AdmissionContext::new(
                &phys_obs,
                &c.limits,
                input.now_ms,
                policy.controls.observation_ttl_ms,
                c.max_parked,
            )
            .with_resident_floors(&phys_floors),
        ),
        None => PhysicalAdmissionOutcome::Unknown {
            code: ADMISSION_EVIDENCE_MISSING,
            detail: "host has no published resource policy".into(),
            missing_fields: vec!["resource_policy".into()],
        },
    };
    let physical_outcome = match raw_physical_outcome {
        PhysicalAdmissionOutcome::Refused {
            code: "insufficient_memory",
            ..
        } if !unpaired_live_resident_bytes.is_empty() => {
            let failing_phys: Vec<(String, Option<i64>)> = domains
                .iter()
                .filter(|d| d.physical_fits == Some(false))
                .map(|d| (d.domain.clone(), d.physical_shortfall_bytes))
                .collect();
            let could_be_saved = |domain: &str, shortfall: Option<i64>| {
                let max_credit = unpaired_live_resident_bytes
                    .get(domain)
                    .copied()
                    .unwrap_or(0);
                max_credit > 0 && shortfall.is_some_and(|s| s <= max_credit)
            };
            let definite_failure = failing_phys.iter().any(|(d, s)| !could_be_saved(d, *s));
            if !failing_phys.is_empty() && !definite_failure {
                for dom in &mut domains {
                    if dom.physical_fits == Some(false)
                        && could_be_saved(&dom.domain, dom.physical_shortfall_bytes)
                    {
                        dom.physical_fits = None;
                    }
                }
                PhysicalAdmissionOutcome::Unknown {
                    code: ADMISSION_EVIDENCE_MISSING,
                    detail: "physical admission cannot credit resident floors without paired resident samples".into(),
                    missing_fields: failing_phys
                        .iter()
                        .map(|(d, _)| format!("observations.{d}.residents"))
                        .collect(),
                }
            } else {
                raw_physical_outcome
            }
        }
        other => other,
    };
    let physical_fits = match &physical_outcome {
        PhysicalAdmissionOutcome::Admitted => Some(true),
        PhysicalAdmissionOutcome::Refused { .. } => Some(false),
        PhysicalAdmissionOutcome::Unknown { .. } => None,
    };

    // Evaluate with-eviction projection using the EXACT shared `evaluate_host_eviction`.
    // Real `start --evict` runs `check_start_materialization` before releasing
    // any victim, so a pending or failed model source makes eviction unavailable.
    let (with_eviction, victim_owner_ids) = if let Some((ms_code, ms_detail)) = model_source_blocker
    {
        (
            EvictionProjection::unavailable(ms_code, Some(ms_detail.to_owned())),
            Vec::new(),
        )
    } else {
        let eviction_outcome = evaluate_host_eviction(
            c_evict,
            owner,
            is_wake,
            max_per_host,
            true,
            &offered.candidates,
            &offered_owners,
            &offered.parkable,
            &occupants,
            &room,
        );
        match eviction_outcome {
            HostEvictionOutcome::FitsWithoutEviction => (
                EvictionProjection::no_eviction_needed(
                    physical_fits,
                    Some(host_id.clone()),
                    chosen_device.map(str::to_owned),
                ),
                Vec::new(),
            ),
            HostEvictionOutcome::Evict { device, victims } => {
                build_eviction_projection(tx, host_id, device, &victims, c_evict, &offered)?
            }
            HostEvictionOutcome::Refused(refusal) => (
                EvictionProjection::unavailable(
                    refusal.code(),
                    Some(refusal_detail(c, owner, refusal)),
                ),
                Vec::new(),
            ),
        }
    };

    // Combine ledger result, queue limit, and physical admission into candidate verdict.
    let queue_full = !is_wake
        && policy.as_ref().is_some_and(|p| {
            outstanding_initializes >= i64::from(p.controls.queue.max_pending_total)
        });

    let (verdict, reason, detail, missing_fields) = match ledger_result {
        Err(refusal) => {
            let code = refusal.code();
            let msg = refusal_detail(c, owner, refusal);
            let verdict = if code == "checkpoint_digest_pending" {
                AdmissionVerdict::Unknown
            } else if with_eviction.plan_available && !with_eviction.victims.is_empty() {
                AdmissionVerdict::NeedsRoom
            } else {
                AdmissionVerdict::DoesNotFit
            };
            (verdict, Some(code.to_owned()), Some(msg), Vec::new())
        }
        Ok(_) if queue_full => (
            AdmissionVerdict::DoesNotFit,
            Some("queue_full".into()),
            Some("initialization queue is at max_pending_total".into()),
            Vec::new(),
        ),
        Ok(_) => match physical_outcome {
            PhysicalAdmissionOutcome::Admitted => (AdmissionVerdict::Fits, None, None, Vec::new()),
            PhysicalAdmissionOutcome::Unknown {
                code,
                detail,
                missing_fields,
            } => (
                AdmissionVerdict::Unknown,
                Some(code.to_owned()),
                Some(bound_bytes(&detail, 512)),
                missing_fields,
            ),
            PhysicalAdmissionOutcome::Refused { code, detail, .. } => {
                let verdict = if with_eviction.plan_available && !with_eviction.victims.is_empty() {
                    AdmissionVerdict::NeedsRoom
                } else {
                    AdmissionVerdict::DoesNotFit
                };
                (
                    verdict,
                    Some(code.to_owned()),
                    Some(bound_bytes(&detail, 512)),
                    Vec::new(),
                )
            }
        },
    };

    let ineligible_reason = (!c.eligible)
        .then(|| input.ineligible_hosts.get(host_id).cloned())
        .flatten();

    Ok((
        CandidateAdmissionReport {
            host_id: host_id.clone(),
            profile,
            devices,
            eligible: c.eligible,
            ineligible_reason,
            occupied: c.occupied,
            requires_empty_host: c.whole_host,
            verdict,
            admitted_now: verdict.admitted_now(),
            ledger_fits: ledger_result.is_ok(),
            physical_fits,
            reason,
            detail,
            missing_fields,
            startup: startup_view,
            domains,
            resident_owners,
            blocking_owners,
            fits_if_released,
            with_eviction,
        },
        victim_owner_ids,
    ))
}

fn refusal_detail(c: &HostCandidate, owner: &str, refusal: HostRefusal) -> String {
    let u = Unplaceable {
        refusals: vec![(c.host_id.clone(), refusal)],
    };
    bound_bytes(&u.detail(std::slice::from_ref(c), owner), 512)
}

#[allow(clippy::too_many_arguments)]
fn collect_resident_owners(
    tx: &Transaction<'_>,
    ledger: &LedgerSnapshot,
    candidate_owner: &str,
    target_deployment: &str,
    whole_host: bool,
    offered: &Offered,
    reclaimable_parked: &BTreeSet<String>,
    protected: &BTreeSet<String>,
    candidate_refused: bool,
) -> Result<(Vec<ResidentOwnerView>, Vec<String>), AdmissionQueryError> {
    let mut owners = Vec::new();
    let mut blocking = Vec::new();

    for (owner_id, footprint) in &ledger.owners {
        let bytes_by_domain: BTreeMap<String, i64> = footprint
            .allocations
            .iter()
            .map(|a| (a.domain.clone(), a.bytes))
            .collect();
        let phase = format!("{:?}", footprint.phase).to_lowercase();

        // Look up owner metadata in `resource_owners` + `deployments` + `deployment_instances`.
        type OwnerRow = (Option<String>, Option<u32>, Option<u32>, Option<String>);
        let meta: Option<OwnerRow> = tx
            .query_row(
                "SELECT deployment_id,instance_index,member_rank,install_operation_id
                   FROM resource_owners WHERE owner_id=?1",
                [owner_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;

        let (dep_id, inst_idx, member_rank, install_op) = meta.unwrap_or((None, None, None, None));
        let dep_name: Option<String> = match &dep_id {
            Some(id) => tx
                .query_row("SELECT name FROM deployments WHERE id=?1", [id], |r| {
                    r.get(0)
                })
                .optional()?,
            None => None,
        };

        let kind = if install_op.is_some() {
            "engine_install"
        } else if member_rank.is_some() {
            "group_member"
        } else if dep_id.is_some() {
            "model"
        } else {
            "other"
        };

        let is_self = owner_id == candidate_owner;
        let is_same_dep = dep_id.as_deref() == Some(target_deployment)
            || owner_id == target_deployment
            || owner_id.starts_with(&format!("deployment:{target_deployment}/"));
        let state = if let (Some(did), Some(idx)) = (&dep_id, inst_idx) {
            let has_uncertain: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM lifecycle_runs WHERE deployment_id=?1 AND instance_index=?2 AND state='uncertain')",
                params![did, idx],
                |r| r.get(0),
            )?;
            if has_uncertain {
                "uncertain".to_owned()
            } else {
                tx.query_row(
                    "SELECT observed_state FROM deployment_instances WHERE deployment_id=?1 AND instance_index=?2",
                    params![did, idx],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
                .unwrap_or_else(|| phase.clone())
            }
        } else if install_op.is_some() {
            "installing".to_owned()
        } else if is_same_dep {
            "planned".to_owned()
        } else {
            "retained".to_owned()
        };

        let (releasable, nonreleasable_reason) = if is_self {
            (false, Some("candidate_self"))
        } else if offered.by_owner.contains_key(owner_id) {
            (true, None)
        } else if reclaimable_parked.contains(owner_id) {
            (true, Some("parked_reclaimable"))
        } else if install_op.is_some() {
            (false, Some("engine_install_job"))
        } else if is_same_dep {
            (false, Some("same_deployment"))
        } else if offered.uncertain.contains(owner_id) || state == "uncertain" {
            (false, Some("uncertain_state"))
        } else if let (Some(did), Some(idx)) = (&dep_id, inst_idx) {
            if protected.contains(did) {
                (false, Some("protected_group"))
            } else {
                let reason = classify_nonreleasable_instance(tx, did, idx, &state)?;
                (false, Some(reason))
            }
        } else {
            (false, Some("independent_owner"))
        };

        let is_blocking = !is_self && (whole_host || candidate_refused);
        if is_blocking {
            let label = match (&dep_name, inst_idx) {
                (Some(name), Some(0)) => name.clone(),
                (Some(name), Some(i)) => format!("{name}/{i}"),
                _ => owner_id.clone(),
            };
            blocking.push(label);
        }

        owners.push(ResidentOwnerView {
            owner_id: owner_id.clone(),
            deployment_id: dep_id,
            deployment_name: dep_name,
            instance_index: inst_idx,
            kind,
            phase,
            state,
            bytes_by_domain,
            blocking: is_blocking,
            releasable,
            nonreleasable_reason,
        });
    }
    blocking.sort();
    blocking.dedup();
    Ok((owners, blocking))
}

fn classify_nonreleasable_instance(
    tx: &Transaction<'_>,
    deployment_id: &str,
    instance_index: u32,
    state: &str,
) -> Result<&'static str, AdmissionQueryError> {
    let has_open_run: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM lifecycle_runs WHERE deployment_id=?1 AND instance_index=?2 AND state NOT IN ('succeeded','failed'))",
        params![deployment_id, instance_index],
        |r| r.get(0),
    )?;
    if has_open_run {
        return Ok("lifecycle_in_flight");
    }
    let has_claim: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM lifecycle_claims WHERE deployment_id=?1 AND instance_index=?2)",
        params![deployment_id, instance_index],
        |r| r.get(0),
    )?;
    if has_claim {
        return Ok("lifecycle_claimed");
    }
    let exempt: Option<String> = tx
        .query_row(
            "SELECT CASE
               WHEN EXISTS(SELECT 1 FROM deployment_revision_instances w
                             JOIN deployments wd ON wd.id=w.deployment_id AND wd.revision=w.revision
                            WHERE w.deployment_id=?1 AND w.warm=1) THEN 'warm_residency'
               WHEN EXISTS(SELECT 1 FROM deployment_revision_instances x
                             JOIN deployments xd ON xd.id=x.deployment_id AND xd.revision=x.revision
                            WHERE x.deployment_id=?1 AND x.activation='explicit')
                 OR EXISTS(SELECT 1 FROM host_effective_revisions xh
                             JOIN deployments xd ON xd.id=xh.deployment_id AND xd.revision=xh.revision
                             JOIN host_activation_policies xp ON xp.host_id=xh.host_id
                            WHERE xh.deployment_id=?1 AND xh.outcome='resolved') THEN 'explicit_activation'
               ELSE NULL
             END",
            [deployment_id],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    if let Some(reason) = exempt {
        return Ok(match reason.as_str() {
            "warm_residency" => "warm_residency",
            _ => "explicit_activation",
        });
    }
    if state == "parked" {
        return Ok("parked_not_reclaimable");
    }
    Ok("not_eligible_victim")
}

fn build_eviction_projection(
    tx: &Transaction<'_>,
    host_id: &str,
    device: Option<String>,
    chosen: &[Victim],
    c_evict: &HostCandidate,
    offered: &Offered,
) -> Result<(EvictionProjection, Vec<String>), AdmissionQueryError> {
    let mut victims = Vec::with_capacity(chosen.len());
    let mut victim_owner_ids = Vec::new();
    let mut total_released: BTreeMap<String, i64> = BTreeMap::new();
    let mut total_remaining: BTreeMap<String, i64> = BTreeMap::new();

    // Precompute remaining READY instances for `last_ready`.
    let chosen_pairs: BTreeSet<(String, u32)> = chosen
        .iter()
        .filter_map(|v| {
            offered
                .by_owner
                .get(&v.owner)
                .map(|(d, i, ..)| (d.clone(), *i))
        })
        .collect();

    for victim in chosen {
        let Some((dep_id, inst_idx, generation, elsewhere)) = offered.by_owner.get(&victim.owner)
        else {
            continue;
        };
        let dep_name: String = tx
            .query_row("SELECT name FROM deployments WHERE id=?1", [dep_id], |r| {
                r.get(0)
            })
            .optional()?
            .unwrap_or_else(|| dep_id.clone());
        let others_ready: Vec<u32> = tx
            .prepare(
                "SELECT instance_index FROM deployment_instances WHERE deployment_id=?1
                   AND observed_state='ready' AND dispatch_enabled=1",
            )?
            .query_map([dep_id], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        let last_ready = others_ready
            .iter()
            .all(|k| chosen_pairs.contains(&(dep_id.clone(), *k)));

        let action = match victim.release {
            Release::Park => "park",
            Release::Stop => "stop",
        };
        let current_bytes: BTreeMap<String, i64> = c_evict
            .ledger
            .owners
            .get(&victim.owner)
            .map(|f| {
                f.allocations
                    .iter()
                    .map(|a| (a.domain.clone(), a.bytes))
                    .collect()
            })
            .unwrap_or_default();
        let remaining_bytes: BTreeMap<String, i64> = if victim.release == Release::Park {
            offered
                .candidates
                .iter()
                .find(|vc| vc.owner == victim.owner)
                .and_then(|vc| vc.parked.as_ref())
                .map(|p| {
                    p.allocations
                        .iter()
                        .map(|a| (a.domain.clone(), a.bytes))
                        .collect()
                })
                .unwrap_or_default()
        } else {
            BTreeMap::new()
        };
        let mut released_bytes = BTreeMap::new();
        for (domain, &before) in &current_bytes {
            let after = remaining_bytes.get(domain).copied().unwrap_or(0);
            let freed = before.saturating_sub(after).max(0);
            if freed > 0 {
                released_bytes.insert(domain.clone(), freed);
                *total_released.entry(domain.clone()).or_insert(0) += freed;
            }
        }
        for (domain, &after) in &remaining_bytes {
            if after > 0 {
                *total_remaining.entry(domain.clone()).or_insert(0) += after;
            }
        }

        let sv = switching::SwitchVictim {
            deployment_id: dep_id.clone(),
            instance: *inst_idx,
            generation: *generation,
            parks: victim.release == Release::Park,
            park_does_not_fit: false,
            last_ready,
            serves_elsewhere: *elsewhere,
        };
        victim_owner_ids.extend(switching::victim_owners(tx, &sv)?);

        victims.push(PlannedVictimView {
            owner_id: victim.owner.clone(),
            deployment_id: dep_id.clone(),
            deployment_name: dep_name,
            instance_index: *inst_idx,
            action,
            serves_elsewhere: *elsewhere,
            last_ready,
            released_bytes_by_domain: released_bytes,
            remaining_bytes_by_domain: remaining_bytes,
        });
    }

    Ok((
        EvictionProjection {
            plan_available: true,
            // ADR 0048 §3: physical admission after cleanup cannot be proven
            // from this snapshot; never subtract ledger bytes from available memory.
            admitted_now: None,
            reason: None,
            detail: None,
            host_id: Some(host_id.to_owned()),
            device,
            victims,
            predicted_released_bytes_by_domain: total_released,
            predicted_remaining_bytes_by_domain: total_remaining,
            assumptions: vec![
                "victims must drain and complete verified cleanup before arming".into(),
                "fresh physical memory observations are still required after cleanup".into(),
            ],
        },
        victim_owner_ids,
    ))
}
