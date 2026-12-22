//! ADR 0048 §2: one shared pure start-admission and eviction evaluator.
//!
//! Zero I/O, zero database access, zero host calls. Both the real Start
//! pipeline (`keystone-store::ordinary_lifecycle::{placement, switching}`) and
//! the read-only admission query (`GET /management/v1/deployments/.../admission`)
//! collect immutable facts from one coherent snapshot and call these exact
//! functions, so placement, multi-instance aggregation, eviction selection and
//! physical admission cannot drift between preview and execution.

use std::collections::{BTreeMap, BTreeSet};

use keystone_domain::resources::{
    LedgerSnapshot, MemoryLimit, MemoryObservation, PhaseFootprint, ResidentFloor, ResourceError,
};

use crate::device_choice::choose_device_with_eviction_within;
use crate::placement::{
    candidate_fits, fits, fits_group, place, HostCandidate, HostRefusal, Placement, Strategy,
    Unplaceable,
};
use crate::residency::{
    admit_phase, compute_domain_physical_check, validate_admission_context, AdmissionContext,
};
use crate::switching::{choose_victims_within, Release, Victim, VictimCandidate};

/// ADR 0048 §3: closed query codes for evidence gaps when evaluating start
/// admission against cached observations.
pub const ADMISSION_EVIDENCE_MISSING: &str = "admission_evidence_missing";
pub const ADMISSION_EVIDENCE_STALE: &str = "admission_evidence_stale";
pub const ADMISSION_SNAPSHOT_CHANGED: &str = "admission_snapshot_changed";

/// Pure placement result shared by `placement::prepare` and the admission query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlacementOutcome {
    /// Placed without eviction (`reclaims_parked == true` when parked capacity
    /// on the chosen host must be reclaimed before arming).
    Admitted {
        placement: Placement,
        reclaims_parked: bool,
    },
    /// No allowed host can take the instance without evicting Ready work.
    Refused {
        /// Closed code from the initial (non-reclaiming) pass.
        code: &'static str,
        /// Per-host human diagnostic from the reclaimed pass.
        detail: String,
        /// Closed reason as recorded in `last_error`.
        reason: String,
        /// True when every host refused with need above a managed limit.
        beyond_limits: bool,
        /// Per-host refusals from the initial pass.
        initial: Unplaceable,
        /// Per-host refusals after counting parked capacity as reclaimable.
        reclaimed: Unplaceable,
    },
}

/// Evaluate single-host placement for one instance: try as the ledger stands,
/// then lazily build and retry with parked capacity counted as reclaimable
/// (SPEC §6.5 / W5) only when pass 1 fails.
pub fn evaluate_placement<E>(
    hosts_without_reclaim: &[HostCandidate],
    hosts_with_reclaim: impl FnOnce() -> Result<Vec<HostCandidate>, E>,
    owner: &str,
    strategy: Strategy,
    max_per_host: Option<u32>,
    preferred: Option<&str>,
) -> Result<PlacementOutcome, E> {
    match place(
        hosts_without_reclaim,
        owner,
        strategy,
        max_per_host,
        preferred,
    ) {
        Ok(placement) => Ok(PlacementOutcome::Admitted {
            placement,
            reclaims_parked: false,
        }),
        Err(initial) => {
            let reclaimed_hosts = hosts_with_reclaim()?;
            match place(&reclaimed_hosts, owner, strategy, max_per_host, preferred) {
                Ok(placement) => Ok(PlacementOutcome::Admitted {
                    placement,
                    reclaims_parked: true,
                }),
                Err(reclaimed) => {
                    let code = initial.code();
                    let reason = if reclaimed.code() == code {
                        reclaimed.reason(&reclaimed_hosts, owner)
                    } else {
                        code.to_owned()
                    };
                    Ok(PlacementOutcome::Refused {
                        code,
                        detail: reclaimed.detail(&reclaimed_hosts, owner),
                        reason,
                        beyond_limits: reclaimed.beyond_limits(&reclaimed_hosts),
                        initial,
                        reclaimed,
                    })
                }
            }
        }
    }
}

/// Pure group placement result shared by `placement::prepare_group` and the
/// admission query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupPlacementOutcome {
    Admitted {
        reclaims_parked: bool,
    },
    Refused {
        code: &'static str,
        detail: String,
        reason: String,
        beyond_limits: bool,
        initial: Unplaceable,
        reclaimed: Unplaceable,
    },
}

/// Evaluate fixed-host group placement: try as the ledger stands, then lazily
/// build and retry with parked capacity counted as reclaimable (ADR 0028 §5,
/// SPEC §6.5 / W5) only when pass 1 fails.
pub fn evaluate_group_placement<E>(
    members_without_reclaim: &[HostCandidate],
    members_with_reclaim: impl FnOnce() -> Result<Vec<HostCandidate>, E>,
    owners: &BTreeMap<String, String>,
    head_owner: &str,
) -> Result<GroupPlacementOutcome, E> {
    match fits_group(members_without_reclaim, owners) {
        Ok(()) => Ok(GroupPlacementOutcome::Admitted {
            reclaims_parked: false,
        }),
        Err(initial) => {
            let reclaimed_members = members_with_reclaim()?;
            match fits_group(&reclaimed_members, owners) {
                Ok(()) => Ok(GroupPlacementOutcome::Admitted {
                    reclaims_parked: true,
                }),
                Err(reclaimed) => {
                    let code = initial.code();
                    let reason = if reclaimed.code() == code {
                        reclaimed.reason(&reclaimed_members, head_owner)
                    } else {
                        code.to_owned()
                    };
                    Ok(GroupPlacementOutcome::Refused {
                        code,
                        detail: reclaimed.detail(&reclaimed_members, head_owner),
                        reason,
                        beyond_limits: reclaimed.beyond_limits(&reclaimed_members),
                        initial,
                        reclaimed,
                    })
                }
            }
        }
    }
}

/// Per-instance outcome fed into [`aggregate_start_outcomes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstanceStartOutcome {
    /// Instance joined an in-flight start or was freshly placed and accepted.
    Started,
    /// Instance is already running and dispatch-open.
    AlreadyRunning,
    /// Instance holds a non-running runtime (stopping, uncertain, parked
    /// non-wake, or replaced revision).
    RuntimeRetained,
    /// Instance was refused for a non-capacity lifecycle reason (indexed into
    /// caller's error list so the aggregator remains generic over error types).
    OtherRefusal(usize),
    /// Instance could not be placed on any allowed host.
    Unplaceable {
        code: &'static str,
        detail: String,
        beyond_limits: bool,
        is_gate: bool,
    },
}

/// Aggregate deployment-level Start outcome across all targeted instances,
/// matching `accept_scoped_start_in_transaction`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AggregateStartOutcome {
    /// At least one instance was started or joined.
    Started,
    /// Every active instance is already running.
    AlreadyRunning,
    /// Every unplaceable instance needs a solo first start on an empty host.
    StartupRequiresEmptyHost,
    /// Every unplaceable instance was refused because no allowed host is eligible.
    HostIneligible,
    /// Every unplaceable instance was refused by the same placement gate code.
    PlacementGate { code: &'static str, detail: String },
    /// Every unplaceable instance exceeded a managed limit on every host.
    CapacityBeyondLimit { detail: String },
    /// General capacity block.
    CapacityBlocked { detail: Option<String> },
    /// Blocked by retained runtime / cleanup.
    RuntimeRetained,
    /// Another non-capacity refusal (caller index).
    OtherRefusal(usize),
}

/// Pure multi-instance aggregation shared between `accept_scoped_start_in_transaction`
/// and the read-only admission query.
pub fn aggregate_start_outcomes(
    outcomes: &[InstanceStartOutcome],
    on_demand: bool,
) -> AggregateStartOutcome {
    let mut started = false;
    let mut all_running = true;
    let mut refusal: Option<InstanceStartOutcome> = None;
    let mut blocked = false;
    let mut detail: Option<String> = None;
    let mut needs_empty_host = true;
    let mut only_ineligible = true;
    let mut beyond_limits = true;
    let mut gated: Option<Option<&'static str>> = None;

    for outcome in outcomes {
        match outcome {
            InstanceStartOutcome::Started => {
                all_running = false;
                started = true;
            }
            InstanceStartOutcome::AlreadyRunning => {}
            InstanceStartOutcome::RuntimeRetained => {
                if !on_demand {
                    all_running = false;
                    if refusal.is_none() {
                        refusal = Some(InstanceStartOutcome::RuntimeRetained);
                    }
                }
            }
            InstanceStartOutcome::OtherRefusal(idx) => {
                all_running = false;
                if refusal.is_none() {
                    refusal = Some(InstanceStartOutcome::OtherRefusal(*idx));
                }
            }
            InstanceStartOutcome::Unplaceable {
                code,
                detail: why,
                beyond_limits: beyond,
                is_gate,
            } => {
                all_running = false;
                blocked = true;
                detail.get_or_insert_with(|| why.clone());
                needs_empty_host &= *code == "startup_requires_empty_host";
                only_ineligible &= *code == "host_ineligible";
                beyond_limits &= *beyond;
                let gate = (*is_gate).then_some(*code);
                gated = match gated {
                    None => Some(gate),
                    Some(seen) => Some(seen.filter(|_| seen == gate)),
                };
            }
        }
        if on_demand && !started && refusal.is_some() {
            refusal = None;
        }
    }

    let gate = gated.flatten();
    if started {
        AggregateStartOutcome::Started
    } else if all_running && !on_demand {
        AggregateStartOutcome::AlreadyRunning
    } else if blocked && refusal.is_none() && needs_empty_host {
        AggregateStartOutcome::StartupRequiresEmptyHost
    } else if blocked && refusal.is_none() && only_ineligible {
        AggregateStartOutcome::HostIneligible
    } else if blocked && refusal.is_none() && gate.is_some() {
        AggregateStartOutcome::PlacementGate {
            code: gate.unwrap_or_default(),
            detail: detail.unwrap_or_default(),
        }
    } else if blocked && refusal.is_none() && beyond_limits {
        AggregateStartOutcome::CapacityBeyondLimit {
            detail: detail.unwrap_or_default(),
        }
    } else if blocked && refusal.is_none() {
        AggregateStartOutcome::CapacityBlocked { detail }
    } else {
        match refusal {
            Some(InstanceStartOutcome::RuntimeRetained) => AggregateStartOutcome::RuntimeRetained,
            Some(InstanceStartOutcome::OtherRefusal(idx)) => {
                AggregateStartOutcome::OtherRefusal(idx)
            }
            _ => AggregateStartOutcome::CapacityBlocked { detail },
        }
    }
}

/// Pure per-host eviction decision shared between `switching::plan_in` and the
/// read-only admission query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostEvictionOutcome {
    /// Fits on this host without evicting any Ready victim.
    FitsWithoutEviction,
    /// Fits after releasing the ordered victims (and using `device` if multi-GPU).
    Evict {
        device: Option<String>,
        victims: Vec<Victim>,
    },
    /// Cannot fit on this host even after all permitted releases.
    Refused(HostRefusal),
}

/// Evaluate whether `candidate` can host `owner` without eviction or via the
/// real `--evict` victim policy. When `respect_gate` is `false` (used by
/// `switching::plan_in` so a gated host with room falls through to `prepare`'s
/// `PlacementRefused` error class), `candidate.gate` is left to placement;
/// when `true` (used by the read-only admission query), a gated host refuses
/// eviction with its gate code because releasing victims cannot clear a gate.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_host_eviction(
    candidate: &HostCandidate,
    owner: &str,
    wake: bool,
    max_per_host: Option<u32>,
    respect_gate: bool,
    offered: &[VictimCandidate],
    offered_owners: &BTreeSet<String>,
    parkable: &BTreeMap<String, bool>,
    occupants: &[String],
    room: &dyn Fn(&LedgerSnapshot) -> bool,
) -> HostEvictionOutcome {
    if respect_gate {
        if let Some(code) = candidate.gate {
            return HostEvictionOutcome::Refused(HostRefusal::Gate(code));
        }
    }
    if !candidate.eligible {
        return HostEvictionOutcome::Refused(HostRefusal::Ineligible);
    }
    if !wake && max_per_host.is_some_and(|max| candidate.instances_here >= max) {
        return HostEvictionOutcome::Refused(HostRefusal::MaxPerHost);
    }
    let alone = !candidate.whole_host || candidate.ledger.owners.keys().all(|other| other == owner);
    if candidate_fits(candidate, owner).is_ok() && !candidate.occupied && alone {
        return HostEvictionOutcome::FitsWithoutEviction;
    }
    if occupants.iter().any(|o| !offered_owners.contains(o)) {
        return HostEvictionOutcome::Refused(HostRefusal::Occupied);
    }
    let mut freed = candidate.ledger.clone();
    for occupant in occupants {
        freed.owners.remove(occupant);
    }
    let rest: Vec<VictimCandidate> = offered
        .iter()
        .filter(|v| !occupants.contains(&v.owner))
        .cloned()
        .collect();
    let occupant_releases = || {
        occupants
            .iter()
            .map(|o| Victim {
                owner: o.clone(),
                release: if parkable.get(o).copied().unwrap_or(false) {
                    Release::Park
                } else {
                    Release::Stop
                },
            })
            .collect::<Vec<_>>()
    };

    let mut device = None;
    let decided = if candidate.whole_host {
        let others: Vec<String> = freed
            .owners
            .keys()
            .filter(|other| **other != owner)
            .cloned()
            .collect();
        let mut empty = freed.clone();
        empty.owners.retain(|other, _| *other == owner);
        if others.iter().all(|other| offered_owners.contains(other))
            && fits(
                &empty,
                owner,
                &candidate.footprint,
                &candidate.limits,
                candidate.max_parked,
            )
            .is_ok()
        {
            Ok(occupants
                .iter()
                .cloned()
                .chain(
                    rest.iter()
                        .filter(|v| others.contains(&v.owner))
                        .map(|v| v.owner.clone()),
                )
                .map(|owner| Victim {
                    owner,
                    release: Release::Stop,
                })
                .collect::<Vec<_>>())
        } else {
            Err(HostRefusal::RequiresEmptyHost)
        }
    } else if !candidate.device_options.is_empty() {
        choose_device_with_eviction_within(
            &freed,
            owner,
            &candidate.device_options,
            &candidate.limits,
            candidate.max_parked,
            &rest,
            room,
        )
        .map(|(on, more)| {
            device = Some(on);
            occupant_releases()
                .into_iter()
                .chain(more)
                .collect::<Vec<_>>()
        })
    } else {
        choose_victims_within(
            &freed,
            owner,
            &candidate.footprint,
            &candidate.limits,
            candidate.max_parked,
            &rest,
            room,
        )
        .map(|more| {
            occupant_releases()
                .into_iter()
                .chain(more)
                .collect::<Vec<_>>()
        })
    };

    match decided {
        Ok(victims) if victims.is_empty() => HostEvictionOutcome::Refused(HostRefusal::Occupied),
        Ok(victims) => HostEvictionOutcome::Evict { device, victims },
        Err(refusal) => HostEvictionOutcome::Refused(refusal),
    }
}

/// Pure physical admission outcome wrapping `validate_admission_context` +
/// `admit_phase`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhysicalAdmissionOutcome {
    Admitted,
    Refused {
        code: &'static str,
        detail: String,
        domain: Option<String>,
        short_bytes: Option<i64>,
    },
    Unknown {
        code: &'static str,
        detail: String,
        missing_fields: Vec<String>,
    },
}

/// Evaluate physical memory admission against already-collected observations
/// and resident floors, using the exact `admit_phase` rule that `arm_step` uses.
pub fn evaluate_physical_admission(
    ledger: &LedgerSnapshot,
    owner: &str,
    next: &PhaseFootprint,
    context: AdmissionContext<'_>,
) -> PhysicalAdmissionOutcome {
    if context.limits.is_empty() {
        return PhysicalAdmissionOutcome::Unknown {
            code: ADMISSION_EVIDENCE_MISSING,
            detail: "host has no published resource policy limits".into(),
            missing_fields: vec!["resource_policy.limits".into()],
        };
    }
    let mut missing = Vec::new();
    let mut missing_device = false;
    let mut stale = Vec::new();
    for limit in context.limits {
        match context
            .observations
            .iter()
            .find(|obs| obs.domain == limit.domain)
        {
            None => {
                if limit.reserve_absorbs_unmanaged {
                    missing_device = true;
                }
                missing.push(format!("observations.{}", limit.domain));
            }
            Some(obs) => {
                let age = context.now_ms.checked_sub(obs.sampled_at_ms);
                if age.is_none_or(|a| a < 0 || a > context.ttl_ms) {
                    stale.push(format!("observations.{}", limit.domain));
                }
            }
        }
    }
    if !missing.is_empty() {
        let code = if missing_device {
            "device_unobserved"
        } else {
            ADMISSION_EVIDENCE_MISSING
        };
        return PhysicalAdmissionOutcome::Unknown {
            code,
            detail: format!(
                "missing physical memory observations: {}",
                missing.join(", ")
            ),
            missing_fields: missing,
        };
    }
    if !stale.is_empty() {
        return PhysicalAdmissionOutcome::Unknown {
            code: ADMISSION_EVIDENCE_STALE,
            detail: format!(
                "physical memory observations exceed observation TTL ({} ms): {}",
                context.ttl_ms,
                stale.join(", ")
            ),
            missing_fields: stale,
        };
    }
    if let Err(err) = validate_admission_context(ledger, context) {
        return match err {
            ResourceError::StaleObservation => PhysicalAdmissionOutcome::Unknown {
                code: ADMISSION_EVIDENCE_STALE,
                detail: err.to_string(),
                missing_fields: vec!["observations".into()],
            },
            ResourceError::UnknownDomain => PhysicalAdmissionOutcome::Unknown {
                code: ADMISSION_EVIDENCE_MISSING,
                detail: err.to_string(),
                missing_fields: vec!["observations".into()],
            },
            _ => PhysicalAdmissionOutcome::Unknown {
                code: ADMISSION_SNAPSHOT_CHANGED,
                detail: format!("inconsistent observation and resident snapshot: {err}"),
                missing_fields: vec!["resident_floors".into()],
            },
        };
    }
    match admit_phase(ledger, owner, next, context) {
        Ok(()) => PhysicalAdmissionOutcome::Admitted,
        Err(ResourceError::InsufficientAvailable(shortfall)) => PhysicalAdmissionOutcome::Refused {
            code: "insufficient_memory",
            detail: shortfall.to_string(),
            domain: Some(shortfall.domain),
            short_bytes: Some(shortfall.short_bytes),
        },
        Err(ResourceError::Insufficient) => PhysicalAdmissionOutcome::Refused {
            code: "insufficient_capacity",
            detail: "managed memory limit exceeded".into(),
            domain: None,
            short_bytes: None,
        },
        Err(ResourceError::CategoryLimit) => PhysicalAdmissionOutcome::Refused {
            code: "category_limit",
            detail: "category memory limit exceeded".into(),
            domain: None,
            short_bytes: None,
        },
        Err(ResourceError::DeviceConflict) => PhysicalAdmissionOutcome::Refused {
            code: "device_conflict",
            detail: "exclusive device conflict".into(),
            domain: None,
            short_bytes: None,
        },
        Err(ResourceError::StaleObservation) => PhysicalAdmissionOutcome::Unknown {
            code: ADMISSION_EVIDENCE_STALE,
            detail: "physical memory observation is stale".into(),
            missing_fields: vec!["observations".into()],
        },
        Err(ResourceError::UnknownDomain) => PhysicalAdmissionOutcome::Unknown {
            code: ADMISSION_EVIDENCE_MISSING,
            detail: "required memory domain has no observation".into(),
            missing_fields: vec!["observations".into()],
        },
        Err(ResourceError::StaleEpoch) => PhysicalAdmissionOutcome::Unknown {
            code: ADMISSION_SNAPSHOT_CHANGED,
            detail: "ledger epoch changed during admission check".into(),
            missing_fields: vec!["ledger_epoch".into()],
        },
        Err(ResourceError::Invalid) => PhysicalAdmissionOutcome::Refused {
            code: "invalid_footprint",
            detail: "footprint is invalid for host policy".into(),
            domain: None,
            short_bytes: None,
        },
    }
}

/// Per-domain ledger and physical admission breakdown computed by the same
/// arithmetic as `fits` and `admit_phase`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainAdmissionMetrics {
    pub domain: String,
    pub managed_limit_bytes: i64,
    pub host_kv_limit_bytes: Option<i64>,
    pub parked_limit_bytes: Option<i64>,
    pub free_reserve_bytes: i64,
    pub candidate_transition_bytes: i64,
    pub candidate_host_kv_bytes: i64,
    pub candidate_replaced_parked_bytes: i64,
    pub already_held_bytes: i64,
    pub already_held_host_kv_bytes: i64,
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

fn footprint_amount(footprint: &PhaseFootprint, domain: &str) -> (i64, i64) {
    footprint
        .allocations
        .iter()
        .find(|a| a.domain == domain)
        .map(|a| (a.bytes, a.host_kv_bytes))
        .unwrap_or((0, 0))
}

/// Compute per-domain ledger and physical metrics for `owner` transitioning to
/// `next`, delegating physical headroom arithmetic directly to
/// [`compute_domain_physical_check`] (the exact helper [`admit_phase`] uses)
/// so per-domain metrics and physical admission verdicts cannot contradict.
/// `ledger_placement` supplies the placement view (steady view + pending);
/// `ledger_physical` supplies the actual physical-admission ledger.
#[allow(clippy::too_many_arguments)]
pub fn domain_admission_metrics(
    ledger_placement: &LedgerSnapshot,
    ledger_physical: &LedgerSnapshot,
    owner: &str,
    next: &PhaseFootprint,
    limits: &[MemoryLimit],
    observations: &[MemoryObservation],
    resident_floors: &[ResidentFloor],
    now_ms: i64,
    ttl_ms: i64,
) -> Vec<DomainAdmissionMetrics> {
    let mut out = Vec::with_capacity(limits.len());
    let replaced_parked = ledger_placement
        .owners
        .get(owner)
        .filter(|f| f.phase == keystone_domain::resources::ResourcePhase::Parked);

    for limit in limits {
        let (candidate_bytes, candidate_kv) = footprint_amount(next, &limit.domain);
        let candidate_replaced_parked_bytes = replaced_parked
            .map(|f| footprint_amount(f, &limit.domain).0)
            .unwrap_or(0);
        let mut already_held_bytes = 0_i64;
        let mut already_held_host_kv_bytes = 0_i64;
        for (id, other) in &ledger_placement.owners {
            if id == owner {
                continue;
            }
            let (b, kv) = footprint_amount(other, &limit.domain);
            already_held_bytes = already_held_bytes.saturating_add(b);
            already_held_host_kv_bytes = already_held_host_kv_bytes.saturating_add(kv);
        }
        let total = already_held_bytes.saturating_add(candidate_bytes);
        let total_kv = already_held_host_kv_bytes.saturating_add(candidate_kv);
        let managed_shortfall_bytes = total.saturating_sub(limit.managed_bytes).max(0);
        let kv_ok = limit.host_kv_bytes.is_none_or(|max| total_kv <= max);
        let ledger_fits = managed_shortfall_bytes == 0 && kv_ok;

        let obs = observations.iter().find(|o| o.domain == limit.domain);
        let (
            observed_capacity_bytes,
            observed_available_bytes,
            observed_at_ms,
            observation_age_ms,
            observation_fresh,
            physical_required_free_bytes,
            physical_shortfall_bytes,
            physical_fits,
        ) = match obs {
            None => (None, None, None, None, None, None, None, None),
            Some(o) => {
                let age = now_ms.checked_sub(o.sampled_at_ms);
                let fresh = age.is_some_and(|a| a >= 0 && ttl_ms > 0 && a <= ttl_ms);
                if !fresh {
                    (
                        Some(o.capacity_bytes),
                        Some(o.available_bytes),
                        Some(o.sampled_at_ms),
                        age,
                        Some(false),
                        None,
                        None,
                        None,
                    )
                } else {
                    match compute_domain_physical_check(
                        ledger_physical,
                        owner,
                        next,
                        limit,
                        o,
                        resident_floors,
                    ) {
                        Ok(check) => {
                            let fits_phys = check.total <= limit.managed_bytes
                                && check.total <= check.ceiling
                                && limit.host_kv_bytes.is_none_or(|x| check.kv <= x)
                                && limit.parked_bytes.is_none_or(|x| check.parked <= x)
                                && check.physical_shortfall == 0;
                            (
                                Some(o.capacity_bytes),
                                Some(o.available_bytes),
                                Some(o.sampled_at_ms),
                                age,
                                Some(true),
                                Some(check.required_free),
                                Some(check.physical_shortfall),
                                Some(fits_phys),
                            )
                        }
                        Err(_) => (
                            Some(o.capacity_bytes),
                            Some(o.available_bytes),
                            Some(o.sampled_at_ms),
                            age,
                            Some(true),
                            None,
                            None,
                            None,
                        ),
                    }
                }
            }
        };

        out.push(DomainAdmissionMetrics {
            domain: limit.domain.clone(),
            managed_limit_bytes: limit.managed_bytes,
            host_kv_limit_bytes: limit.host_kv_bytes,
            parked_limit_bytes: limit.parked_bytes,
            free_reserve_bytes: limit.free_reserve_bytes,
            candidate_transition_bytes: candidate_bytes,
            candidate_host_kv_bytes: candidate_kv,
            candidate_replaced_parked_bytes,
            already_held_bytes,
            already_held_host_kv_bytes,
            managed_shortfall_bytes,
            observed_capacity_bytes,
            observed_available_bytes,
            observed_at_ms,
            observation_age_ms,
            observation_fresh,
            physical_required_free_bytes,
            physical_shortfall_bytes,
            ledger_fits,
            physical_fits,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use keystone_domain::resources::{Allocation, ResourcePhase};

    fn footprint(domain: &str, bytes: i64, phase: ResourcePhase) -> PhaseFootprint {
        PhaseFootprint {
            phase,
            allocations: vec![Allocation {
                domain: domain.into(),
                bytes,
                host_kv_bytes: 0,
            }],
            devices: vec![],
        }
    }

    fn limit(domain: &str, managed: i64, reserve: i64, device: bool) -> MemoryLimit {
        MemoryLimit {
            domain: domain.into(),
            managed_bytes: managed,
            free_reserve_bytes: reserve,
            reserve_absorbs_unmanaged: device,
            host_kv_bytes: None,
            parked_bytes: None,
        }
    }

    // T14 / T16 / T30: replace-don't-stack on wake never double-counts the
    // candidate's own parked reservation, and ledger vs physical fit stay separate.
    #[test]
    fn wake_metrics_never_double_count_replaced_parked_charge() {
        let mut ledger = LedgerSnapshot {
            epoch: 1,
            owners: BTreeMap::new(),
        };
        ledger.owners.insert(
            "dep:0".into(),
            footprint("unified", 10, ResourcePhase::Parked),
        );
        ledger.owners.insert(
            "other:0".into(),
            footprint("unified", 50, ResourcePhase::Ready),
        );
        let next = footprint("unified", 40, ResourcePhase::Wake);
        let limits = [limit("unified", 100, 10, false)];
        let obs = [MemoryObservation {
            domain: "unified".into(),
            capacity_bytes: 120,
            available_bytes: 45,
            sampled_at_ms: 1000,
            outside_processes: None,
        }];
        let floors = [ResidentFloor {
            owner: "other:0".into(),
            domain: "unified".into(),
            bytes: 50,
            sampled_at_ms: 1000,
        }];
        let metrics = domain_admission_metrics(
            &ledger, &ledger, "dep:0", &next, &limits, &obs, &floors, 1500, 5000,
        );
        assert_eq!(metrics.len(), 1);
        let m = &metrics[0];
        assert_eq!(m.already_held_bytes, 50);
        assert_eq!(m.candidate_replaced_parked_bytes, 10);
        assert_eq!(m.candidate_transition_bytes, 40);
        assert_eq!(m.managed_shortfall_bytes, 0);
        assert!(m.ledger_fits);
        // 45 available - 40 own = 5 < 10 reserve -> physical short 5.
        assert_eq!(m.physical_fits, Some(false));
        assert_eq!(m.physical_shortfall_bytes, Some(5));
    }

    // T16: stale or missing physical observations yield closed unknown codes,
    // distinguishing missing device domains as `device_unobserved`.
    #[test]
    fn missing_and_stale_observations_report_closed_unknown_codes() {
        let ledger = LedgerSnapshot {
            epoch: 1,
            owners: BTreeMap::new(),
        };
        let next = footprint("gpu0", 20, ResourcePhase::Cold);
        let limits = [limit("gpu0", 40, 4, true)];
        let missing = evaluate_physical_admission(
            &ledger,
            "dep:0",
            &next,
            AdmissionContext::new(&[], &limits, 1000, 5000, 4),
        );
        assert!(matches!(
            missing,
            PhysicalAdmissionOutcome::Unknown {
                code: "device_unobserved",
                ..
            }
        ));
        let stale_obs = [MemoryObservation {
            domain: "gpu0".into(),
            capacity_bytes: 48,
            available_bytes: 40,
            sampled_at_ms: 100,
            outside_processes: None,
        }];
        let stale = evaluate_physical_admission(
            &ledger,
            "dep:0",
            &next,
            AdmissionContext::new(&stale_obs, &limits, 10_000, 5000, 4),
        );
        assert!(matches!(
            stale,
            PhysicalAdmissionOutcome::Unknown {
                code: ADMISSION_EVIDENCE_STALE,
                ..
            }
        ));
    }

    // T30: multi-instance aggregation preserves exact Start precedence.
    #[test]
    fn aggregate_start_outcomes_matches_start_precedence() {
        assert_eq!(
            aggregate_start_outcomes(
                &[
                    InstanceStartOutcome::AlreadyRunning,
                    InstanceStartOutcome::AlreadyRunning,
                ],
                false,
            ),
            AggregateStartOutcome::AlreadyRunning
        );
        assert_eq!(
            aggregate_start_outcomes(
                &[
                    InstanceStartOutcome::Unplaceable {
                        code: "startup_requires_empty_host",
                        detail: "solo".into(),
                        beyond_limits: false,
                        is_gate: false,
                    },
                    InstanceStartOutcome::AlreadyRunning,
                ],
                false,
            ),
            AggregateStartOutcome::StartupRequiresEmptyHost
        );
        assert_eq!(
            aggregate_start_outcomes(
                &[
                    InstanceStartOutcome::Started,
                    InstanceStartOutcome::Unplaceable {
                        code: "insufficient_capacity",
                        detail: "full".into(),
                        beyond_limits: false,
                        is_gate: false,
                    },
                ],
                false,
            ),
            AggregateStartOutcome::Started
        );
    }
}
