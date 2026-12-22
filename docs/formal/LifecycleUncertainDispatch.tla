---- MODULE LifecycleUncertainDispatch ----
\* Bounded formal model of Keystone's proof-carrying single-instance lifecycle,
\* residency transitions (park / restore), coordinator session fencing,
\* request-lease dispatch (including cancelling and uncertain leases),
\* verified cleanup, and reconciliation (ADR 0009, ADR 0013, ADR 0015,
\* SPEC §§6.1-6.5, §7.3, §10, §13.2).
\*
\* Authoritative Rust modules mirrored by this specification:
\*   - crates/keystone-store/src/dispatch.rs
\*   - crates/keystone-store/src/ordinary_lifecycle/park.rs
\*   - crates/keystone-store/src/ordinary_lifecycle/reconcile.rs
\*   - crates/keystone-store/src/ordinary_lifecycle/cleanup.rs
\*   - crates/keystone-store/src/ordinary_lifecycle/retired_leases.rs
\*   - crates/keystone-store/src/request_lease_cancellations.rs
\*   - crates/keystone-store/src/switch_state.rs
\*
\* Model checking and CPU tests verify state-machine safety invariants only;
\* they are not live engine qualification.

EXTENDS Naturals, FiniteSets

CONSTANTS
    MaxEpoch,   \* Maximum coordinator session epoch (e.g. 2)
    MaxGen,     \* Maximum instance generation (e.g. 2)
    MaxLeases   \* Maximum concurrent request leases for this instance (e.g. 2)

ASSUME /\ MaxEpoch \in Nat /\ MaxEpoch >= 1
       /\ MaxGen \in Nat /\ MaxGen >= 1
       /\ MaxLeases \in Nat /\ MaxLeases >= 1

VARIABLES
    epoch,            \* Current coordinator session epoch (1..MaxEpoch)
    gen,              \* Current instance generation (0..MaxGen; 0 = never started)
    instState,        \* "stopped" | "ready" | "parked"
    binding,          \* "released" | "live" | "uncertain"
    ownerPhase,       \* "none" | "ready" | "parking_peak" | "parked" | "wake_peak"
    dispatchOpen,     \* BOOLEAN: deployment_instances.dispatch_enabled
    closures,         \* SUBSET {"switch", "host_session", "engine_exit"}
    suspended,        \* BOOLEAN: deployments.suspended
    resKind,          \* "none" | "park" | "restore"
    resStep,          \* "none" | "planned" | "armed" | "uncertain"
    resSession,       \* 0..MaxEpoch (session owning open residency step; 0 if none)
    reopensDispatch,  \* BOOLEAN: ResidencyPlan.reopens_dispatch
    stopStep,         \* "none" | "planned" | "armed" | "uncertain"
    stopSession,      \* 0..MaxEpoch (session owning open stop step; 0 if none)
    retiring,         \* BOOLEAN: deployment_instances.state = 'retiring'
    revDrift,         \* BOOLEAN: instance revision != declared revision
    pendingStart,     \* BOOLEAN: pending_start_until_ms IS NOT NULL
    rowDeleted,       \* BOOLEAN: reconcile deleted the retired instance row
    leases            \* [1..MaxLeases -> {"empty"} \cup LeaseRecord]

vars == <<
    epoch, gen, instState, binding, ownerPhase, dispatchOpen, closures,
    suspended, resKind, resStep, resSession, reopensDispatch, stopStep,
    stopSession, retiring, revDrift, pendingStart, rowDeleted, leases
>>

ClosureReasons == {"switch", "host_session", "engine_exit"}
LeaseDispositions == {
    "inflight",
    "cancelling_answered",
    "cancelling_unanswered",
    "uncertain"
}
LeaseSlots == 1..MaxLeases
LeaseRecords == [
    gen: 1..MaxGen,
    sess: 1..MaxEpoch,
    disp: LeaseDispositions
]
LeaseSlotValues == {"empty"} \cup LeaseRecords

ActiveLeaseSlots == {i \in LeaseSlots : leases[i] # "empty"}
ActiveLeaseCount == Cardinality(ActiveLeaseSlots)
RetiredLeaseSlots == {
    i \in LeaseSlots : leases[i] # "empty" /\ leases[i].sess < epoch
}
HasRetiredLeases == RetiredLeaseSlots # {}
HasAnyLease == ActiveLeaseSlots # {}
HasUncertainStep == resStep = "uncertain" \/ stopStep = "uncertain"
HasActiveStep == resStep \in {"planned", "armed", "uncertain"}
              \/ stopStep \in {"planned", "armed", "uncertain"}

\* Lowest unused lease slot (canonical allocation avoids symmetric duplicates).
FirstEmptySlot ==
    CHOOSE i \in LeaseSlots :
        leases[i] = "empty" /\ \A j \in 1..(i - 1) : leases[j] # "empty"

\* Whether a park or restore may reopen dispatch_enabled (park.rs `reopen`,
\* `complete(Restore)`): Ready, not suspended, no closure reasons, and no
\* retired-session request leases awaiting quiescence (retired_leases.rs).
CanReopenDispatch(nextClosures) ==
    /\ ~suspended
    /\ nextClosures = {}
    /\ ~HasRetiredLeases

TypeOK ==
    /\ epoch \in 1..MaxEpoch
    /\ gen \in 0..MaxGen
    /\ instState \in {"stopped", "ready", "parked"}
    /\ binding \in {"released", "live", "uncertain"}
    /\ ownerPhase \in {"none", "ready", "parking_peak", "parked", "wake_peak"}
    /\ dispatchOpen \in BOOLEAN
    /\ closures \subseteq ClosureReasons
    /\ suspended \in BOOLEAN
    /\ resKind \in {"none", "park", "restore"}
    /\ resStep \in {"none", "planned", "armed", "uncertain"}
    /\ resSession \in 0..MaxEpoch
    /\ reopensDispatch \in BOOLEAN
    /\ stopStep \in {"none", "planned", "armed", "uncertain"}
    /\ stopSession \in 0..MaxEpoch
    /\ retiring \in BOOLEAN
    /\ revDrift \in BOOLEAN
    /\ pendingStart \in BOOLEAN
    /\ rowDeleted \in BOOLEAN
    /\ leases \in [LeaseSlots -> LeaseSlotValues]

Init ==
    /\ epoch = 1
    /\ gen = 0
    /\ instState = "stopped"
    /\ binding = "released"
    /\ ownerPhase = "none"
    /\ dispatchOpen = FALSE
    /\ closures = {}
    /\ suspended = FALSE
    /\ resKind = "none"
    /\ resStep = "none"
    /\ resSession = 0
    /\ reopensDispatch = FALSE
    /\ stopStep = "none"
    /\ stopSession = 0
    /\ retiring = FALSE
    /\ revDrift = FALSE
    /\ pendingStart = FALSE
    /\ rowDeleted = FALSE
    /\ leases = [i \in LeaseSlots |-> "empty"]

\* ---------------------------------------------------------------------------
\* Coordinator session restart (dispatch.rs `begin_coordinator_session`)
\* ---------------------------------------------------------------------------
\* Increments epoch, closes dispatch, clears in-memory switch closures,
\* marks every armed lifecycle step uncertain, and marks every request lease
\* uncertain. Existing host_session / engine_exit closures remain recorded.
BeginCoordinatorSession ==
    /\ epoch < MaxEpoch
    /\ epoch' = epoch + 1
    /\ dispatchOpen' = FALSE
    /\ closures' = closures \ {"switch"}
    /\ resStep' = IF resStep = "armed" THEN "uncertain" ELSE resStep
    /\ stopStep' = IF stopStep = "armed" THEN "uncertain" ELSE stopStep
    /\ leases' = [
           i \in LeaseSlots |->
               IF leases[i] = "empty" THEN "empty"
               ELSE [leases[i] EXCEPT !.disp = "uncertain"]
       ]
    /\ UNCHANGED <<
           gen, instState, binding, ownerPhase, suspended, resKind,
           resSession, reopensDispatch, stopSession, retiring, revDrift,
           pendingStart, rowDeleted
       >>

\* ---------------------------------------------------------------------------
\* Cold start completing to Ready (receipt.rs + worker.rs + completion)
\* ---------------------------------------------------------------------------
CompleteColdStart ==
    /\ ~rowDeleted
    /\ ~retiring
    /\ ~suspended
    /\ instState = "stopped"
    /\ binding = "released"
    /\ ownerPhase = "none"
    /\ ~HasActiveStep
    /\ ~HasAnyLease
    /\ gen < MaxGen
    /\ gen' = gen + 1
    /\ instState' = "ready"
    /\ binding' = "live"
    /\ ownerPhase' = "ready"
    /\ dispatchOpen' = TRUE
    /\ closures' = {}
    /\ revDrift' = FALSE
    /\ pendingStart' = FALSE
    /\ UNCHANGED <<
           epoch, suspended, resKind, resStep, resSession, reopensDispatch,
           stopStep, stopSession, retiring, rowDeleted, leases
       >>

\* ---------------------------------------------------------------------------
\* Dispatch & request-lease transitions (dispatch.rs, request_lease_cancellations.rs,
\* retired_leases.rs, switch_state.rs)
\* ---------------------------------------------------------------------------
GrantDispatch ==
    /\ ~rowDeleted
    /\ instState = "ready"
    /\ dispatchOpen
    /\ ~suspended
    /\ closures = {}
    /\ ~HasRetiredLeases
    /\ ActiveLeaseCount < MaxLeases
    /\ leases' = [
           leases EXCEPT ![FirstEmptySlot] = [
               gen |-> gen,
               sess |-> epoch,
               disp |-> "inflight"
           ]
       ]
    /\ UNCHANGED <<
           epoch, gen, instState, binding, ownerPhase, dispatchOpen, closures,
           suspended, resKind, resStep, resSession, reopensDispatch, stopStep,
           stopSession, retiring, revDrift, pendingStart, rowDeleted
       >>

\* Current session settles its own lease on completion evidence.
FinishDispatch(i) ==
    /\ i \in LeaseSlots
    /\ leases[i] # "empty"
    /\ leases[i].sess = epoch
    /\ leases' = [leases EXCEPT ![i] = "empty"]
    /\ UNCHANGED <<
           epoch, gen, instState, binding, ownerPhase, dispatchOpen, closures,
           suspended, resKind, resStep, resSession, reopensDispatch, stopStep,
           stopSession, retiring, revDrift, pendingStart, rowDeleted
       >>

\* Current session marks its own in-flight lease uncertain; it stays counted.
MarkDispatchUncertain(i) ==
    /\ i \in LeaseSlots
    /\ leases[i] # "empty"
    /\ leases[i].sess = epoch
    /\ leases[i].disp = "inflight"
    /\ leases' = [leases EXCEPT ![i].disp = "uncertain"]
    /\ UNCHANGED <<
           epoch, gen, instState, binding, ownerPhase, dispatchOpen, closures,
           suspended, resKind, resStep, resSession, reopensDispatch, stopStep,
           stopSession, retiring, revDrift, pendingStart, rowDeleted
       >>

\* Client hang-up after the engine answered: settles on later quiescence.
CancelDispatchAnswered(i) ==
    /\ i \in LeaseSlots
    /\ leases[i] # "empty"
    /\ leases[i].sess = epoch
    /\ leases[i].disp = "inflight"
    /\ leases' = [leases EXCEPT ![i].disp = "cancelling_answered"]
    /\ UNCHANGED <<
           epoch, gen, instState, binding, ownerPhase, dispatchOpen, closures,
           suspended, resKind, resStep, resSession, reopensDispatch, stopStep,
           stopSession, retiring, revDrift, pendingStart, rowDeleted
       >>

\* Client hang-up before the engine answered: settles only on verified exit.
CancelDispatchUnanswered(i) ==
    /\ i \in LeaseSlots
    /\ leases[i] # "empty"
    /\ leases[i].sess = epoch
    /\ leases[i].disp = "inflight"
    /\ leases' = [leases EXCEPT ![i].disp = "cancelling_unanswered"]
    /\ UNCHANGED <<
           epoch, gen, instState, binding, ownerPhase, dispatchOpen, closures,
           suspended, resKind, resStep, resSession, reopensDispatch, stopStep,
           stopSession, retiring, revDrift, pendingStart, rowDeleted
       >>

\* Engine quiescence closes cancelling_answered leases of the current session
\* (never cancelling_unanswered, which settle only at verified exit).
SettleAnsweredCancellationsOnQuiescence ==
    /\ instState = "ready"
    /\ binding = "live"
    /\ \E i \in LeaseSlots :
           leases[i] # "empty"
        /\ leases[i].sess = epoch
        /\ leases[i].disp = "cancelling_answered"
    /\ leases' = [
           i \in LeaseSlots |->
               IF leases[i] # "empty"
                  /\ leases[i].sess = epoch
                  /\ leases[i].disp = "cancelling_answered"
               THEN "empty"
               ELSE leases[i]
       ]
    /\ UNCHANGED <<
           epoch, gen, instState, binding, ownerPhase, dispatchOpen, closures,
           suspended, resKind, resStep, resSession, reopensDispatch, stopStep,
           stopSession, retiring, revDrift, pendingStart, rowDeleted
       >>

\* retired_leases.rs `abandon_retired_request_leases`: closes retired sessions'
\* leases on this fence only after a fresh probe + quiescence in this session.
AbandonRetiredLeasesOnQuiescence ==
    /\ instState = "ready"
    /\ binding = "live"
    /\ HasRetiredLeases
    /\ \A i \in RetiredLeaseSlots : leases[i].gen = gen
    /\ leases' = [
           i \in LeaseSlots |->
               IF i \in RetiredLeaseSlots THEN "empty" ELSE leases[i]
       ]
    /\ UNCHANGED <<
           epoch, gen, instState, binding, ownerPhase, dispatchOpen, closures,
           suspended, resKind, resStep, resSession, reopensDispatch, stopStep,
           stopSession, retiring, revDrift, pendingStart, rowDeleted
       >>

\* Fresh readiness supervision reopens a closed Ready gate once retired leases
\* and closures are cleared and no park/stop is open.
ReopenOnFreshReadiness ==
    /\ ~rowDeleted
    /\ instState = "ready"
    /\ binding = "live"
    /\ ~dispatchOpen
    /\ ~HasActiveStep
    /\ CanReopenDispatch(closures)
    /\ dispatchOpen' = TRUE
    /\ UNCHANGED <<
           epoch, gen, instState, binding, ownerPhase, closures, suspended,
           resKind, resStep, resSession, reopensDispatch, stopStep,
           stopSession, retiring, revDrift, pendingStart, rowDeleted, leases
       >>

RecordClosure(r) ==
    /\ r \in ClosureReasons
    /\ instState \in {"ready", "parked"}
    /\ r \notin closures
    /\ closures' = closures \cup {r}
    /\ dispatchOpen' = FALSE
    /\ UNCHANGED <<
           epoch, gen, instState, binding, ownerPhase, suspended, resKind,
           resStep, resSession, reopensDispatch, stopStep, stopSession,
           retiring, revDrift, pendingStart, rowDeleted, leases
       >>

ClearClosure(r) ==
    /\ r \in closures
    /\ closures' = closures \ {r}
    /\ UNCHANGED <<
           epoch, gen, instState, binding, ownerPhase, dispatchOpen, suspended,
           resKind, resStep, resSession, reopensDispatch, stopStep,
           stopSession, retiring, revDrift, pendingStart, rowDeleted, leases
       >>

ToggleSuspended ==
    /\ suspended' = ~suspended
    /\ UNCHANGED <<
           epoch, gen, instState, binding, ownerPhase, dispatchOpen, closures,
           resKind, resStep, resSession, reopensDispatch, stopStep,
           stopSession, retiring, revDrift, pendingStart, rowDeleted, leases
       >>

\* ---------------------------------------------------------------------------
\* Residency transitions: Park and Restore (ordinary_lifecycle/park.rs)
\* ---------------------------------------------------------------------------
AcceptPark ==
    /\ ~rowDeleted
    /\ instState = "ready"
    /\ binding = "live"
    /\ ownerPhase = "ready"
    /\ ~HasActiveStep
    /\ resKind' = "park"
    /\ resStep' = "planned"
    /\ resSession' = epoch
    /\ reopensDispatch' = dispatchOpen
    /\ dispatchOpen' = FALSE
    /\ UNCHANGED <<
           epoch, gen, instState, binding, ownerPhase, closures, suspended,
           stopStep, stopSession, retiring, revDrift, pendingStart,
           rowDeleted, leases
       >>

\* Park arms only once every request lease on this instance is gone (SPEC §10).
ArmPark ==
    /\ resKind = "park"
    /\ resStep = "planned"
    /\ resSession = epoch
    /\ instState = "ready"
    /\ binding = "live"
    /\ ownerPhase = "ready"
    /\ ~HasAnyLease
    /\ resStep' = "armed"
    /\ ownerPhase' = "parking_peak"
    /\ UNCHANGED <<
           epoch, gen, instState, binding, dispatchOpen, closures, suspended,
           resKind, resSession, reopensDispatch, stopStep, stopSession,
           retiring, revDrift, pendingStart, rowDeleted, leases
       >>

CompletePark ==
    /\ resKind = "park"
    /\ resStep = "armed"
    /\ resSession = epoch
    /\ instState = "ready"
    /\ binding = "live"
    /\ ownerPhase = "parking_peak"
    /\ ~HasAnyLease
    /\ instState' = "parked"
    /\ ownerPhase' = "parked"
    /\ dispatchOpen' = FALSE
    /\ resKind' = "none"
    /\ resStep' = "none"
    /\ resSession' = 0
    /\ reopensDispatch' = FALSE
    /\ UNCHANGED <<
           epoch, gen, binding, closures, suspended, stopStep, stopSession,
           retiring, revDrift, pendingStart, rowDeleted, leases
       >>

\* Planned park cancelled (deadline or parked_capacity refusal before arm).
CancelPlannedPark ==
    /\ resKind = "park"
    /\ resStep = "planned"
    /\ resSession = epoch
    /\ resKind' = "none"
    /\ resStep' = "none"
    /\ resSession' = 0
    /\ reopensDispatch' = FALSE
    /\ dispatchOpen' =
           IF reopensDispatch /\ instState = "ready" /\ CanReopenDispatch(closures)
           THEN TRUE
           ELSE dispatchOpen
    /\ UNCHANGED <<
           epoch, gen, instState, binding, ownerPhase, closures, suspended,
           stopStep, stopSession, retiring, revDrift, pendingStart,
           rowDeleted, leases
       >>

\* Armed park refused before any engine effect: restores Ready footprint;
\* reopens dispatch only if reopensDispatch and no closure / suspension / retired lease.
RefuseArmedPark ==
    /\ resKind = "park"
    /\ resStep = "armed"
    /\ resSession = epoch
    /\ ownerPhase = "parking_peak"
    /\ ownerPhase' = "ready"
    /\ resKind' = "none"
    /\ resStep' = "none"
    /\ resSession' = 0
    /\ reopensDispatch' = FALSE
    /\ dispatchOpen' =
           IF reopensDispatch /\ instState = "ready" /\ CanReopenDispatch(closures)
           THEN TRUE
           ELSE dispatchOpen
    /\ UNCHANGED <<
           epoch, gen, instState, binding, closures, suspended, stopStep,
           stopSession, retiring, revDrift, pendingStart, rowDeleted, leases
       >>

MarkResidencyUncertain ==
    /\ resStep = "armed"
    /\ resSession = epoch
    /\ resStep' = "uncertain"
    /\ dispatchOpen' = FALSE
    /\ UNCHANGED <<
           epoch, gen, instState, binding, ownerPhase, closures, suspended,
           resKind, resSession, reopensDispatch, stopStep, stopSession,
           retiring, revDrift, pendingStart, rowDeleted, leases
       >>

AcceptRestore ==
    /\ ~rowDeleted
    /\ instState = "parked"
    /\ binding = "live"
    /\ ownerPhase = "parked"
    /\ ~HasActiveStep
    /\ resKind' = "restore"
    /\ resStep' = "planned"
    /\ resSession' = epoch
    /\ reopensDispatch' = FALSE
    /\ UNCHANGED <<
           epoch, gen, instState, binding, ownerPhase, dispatchOpen, closures,
           suspended, stopStep, stopSession, retiring, revDrift, pendingStart,
           rowDeleted, leases
       >>

ArmRestore ==
    /\ resKind = "restore"
    /\ resStep = "planned"
    /\ resSession = epoch
    /\ instState = "parked"
    /\ binding = "live"
    /\ ownerPhase = "parked"
    /\ resStep' = "armed"
    /\ ownerPhase' = "wake_peak"
    /\ UNCHANGED <<
           epoch, gen, instState, binding, dispatchOpen, closures, suspended,
           resKind, resSession, reopensDispatch, stopStep, stopSession,
           retiring, revDrift, pendingStart, rowDeleted, leases
       >>

CompleteRestore ==
    /\ resKind = "restore"
    /\ resStep = "armed"
    /\ resSession = epoch
    /\ instState = "parked"
    /\ binding = "live"
    /\ ownerPhase = "wake_peak"
    /\ instState' = "ready"
    /\ ownerPhase' = "ready"
    /\ dispatchOpen' = IF CanReopenDispatch(closures) THEN TRUE ELSE FALSE
    /\ resKind' = "none"
    /\ resStep' = "none"
    /\ resSession' = 0
    /\ reopensDispatch' = FALSE
    /\ UNCHANGED <<
           epoch, gen, binding, closures, suspended, stopStep, stopSession,
           retiring, revDrift, pendingStart, rowDeleted, leases
       >>

CancelPlannedRestore ==
    /\ resKind = "restore"
    /\ resStep = "planned"
    /\ resSession = epoch
    /\ resKind' = "none"
    /\ resStep' = "none"
    /\ resSession' = 0
    /\ reopensDispatch' = FALSE
    /\ UNCHANGED <<
           epoch, gen, instState, binding, ownerPhase, dispatchOpen, closures,
           suspended, stopStep, stopSession, retiring, revDrift, pendingStart,
           rowDeleted, leases
       >>

RefuseArmedRestore ==
    /\ resKind = "restore"
    /\ resStep = "armed"
    /\ resSession = epoch
    /\ ownerPhase = "wake_peak"
    /\ ownerPhase' = "parked"
    /\ resKind' = "none"
    /\ resStep' = "none"
    /\ resSession' = 0
    /\ reopensDispatch' = FALSE
    /\ UNCHANGED <<
           epoch, gen, instState, binding, dispatchOpen, closures, suspended,
           stopStep, stopSession, retiring, revDrift, pendingStart,
           rowDeleted, leases
       >>

\* park.rs `adopt_residency`: after coordinator restart, a planned residency of
\* the retired session is cancelled without reopening dispatch, and an uncertain
\* residency transfers to the current session with reopensDispatch cleared.
AdoptResidencyAfterRestart ==
    /\ resStep \in {"planned", "uncertain"}
    /\ resSession < epoch
    /\ IF resStep = "planned"
       THEN /\ resKind' = "none"
            /\ resStep' = "none"
            /\ resSession' = 0
            /\ reopensDispatch' = FALSE
       ELSE /\ resKind' = resKind
            /\ resStep' = "uncertain"
            /\ resSession' = epoch
            /\ reopensDispatch' = FALSE
    /\ UNCHANGED <<
           epoch, gen, instState, binding, ownerPhase, dispatchOpen, closures,
           suspended, stopStep, stopSession, retiring, revDrift, pendingStart,
           rowDeleted, leases
       >>

\* ---------------------------------------------------------------------------
\* Cleanup / Stop & yield_to_stop / settle_after_cleanup (cleanup.rs, park.rs)
\* ---------------------------------------------------------------------------
\* Accepts a stop on a held instance. Refused while residency is armed or
\* belongs to a retired session not yet adopted; cancels a planned residency;
\* hands an adopted uncertain residency to the stop without releasing accounting.
AcceptStop ==
    /\ ~rowDeleted
    /\ binding # "released"
    /\ stopStep = "none"
    /\ resStep # "armed"
    /\ (resStep = "none" \/ resSession = epoch)
    /\ stopStep' = "planned"
    /\ stopSession' = epoch
    /\ dispatchOpen' = FALSE
    /\ IF resStep = "planned"
       THEN /\ resKind' = "none"
            /\ resStep' = "none"
            /\ resSession' = 0
            /\ reopensDispatch' = FALSE
       ELSE UNCHANGED <<resKind, resStep, resSession, reopensDispatch>>
    /\ UNCHANGED <<
           epoch, gen, instState, binding, ownerPhase, closures, suspended,
           retiring, revDrift, pendingStart, rowDeleted, leases
       >>

ArmStop ==
    /\ stopStep = "planned"
    /\ stopSession = epoch
    /\ binding # "released"
    /\ stopStep' = "armed"
    /\ binding' = "uncertain"
    /\ dispatchOpen' = FALSE
    /\ UNCHANGED <<
           epoch, gen, instState, ownerPhase, closures, suspended, resKind,
           resStep, resSession, reopensDispatch, stopSession, retiring,
           revDrift, pendingStart, rowDeleted, leases
       >>

MarkStopUncertain ==
    /\ stopStep = "armed"
    /\ stopSession = epoch
    /\ stopStep' = "uncertain"
    /\ dispatchOpen' = FALSE
    /\ UNCHANGED <<
           epoch, gen, instState, binding, ownerPhase, closures, suspended,
           resKind, resStep, resSession, reopensDispatch, stopSession,
           retiring, revDrift, pendingStart, rowDeleted, leases
       >>

\* Fresh cleanup retry after an uncertain stop (or superseding a retired
\* session's un-armed planned stop after restart): starts a new planned stop in
\* the current session, retaining binding and ownerPhase until gone evidence.
ReissueStop ==
    /\ (stopStep = "uncertain" \/ (stopStep = "planned" /\ stopSession < epoch))
    /\ binding # "released"
    /\ stopStep' = "planned"
    /\ stopSession' = epoch
    /\ dispatchOpen' = FALSE
    /\ UNCHANGED <<
           epoch, gen, instState, binding, ownerPhase, closures, suspended,
           resKind, resStep, resSession, reopensDispatch, retiring, revDrift,
           pendingStart, rowDeleted, leases
       >>

\* cleanup.rs `complete_ordinary_cleanup` + park.rs `settle_after_cleanup`:
\* Only verified gone evidence releases the binding, owner reservation, leases
\* on this fence, and any uncertain park/restore handed to the stop.
CompleteStopOnGoneEvidence ==
    /\ stopStep = "armed"
    /\ stopSession = epoch
    /\ binding = "uncertain"
    /\ instState' = "stopped"
    /\ binding' = "released"
    /\ ownerPhase' = "none"
    /\ dispatchOpen' = FALSE
    /\ closures' = {}
    /\ resKind' = "none"
    /\ resStep' = "none"
    /\ resSession' = 0
    /\ reopensDispatch' = FALSE
    /\ stopStep' = "none"
    /\ stopSession' = 0
    /\ leases' = [i \in LeaseSlots |-> "empty"]
    /\ UNCHANGED <<
           epoch, gen, suspended, retiring, revDrift, pendingStart, rowDeleted
       >>

\* ---------------------------------------------------------------------------
\* Reconciliation (ordinary_lifecycle/reconcile.rs)
\* ---------------------------------------------------------------------------
DeclareCountDecrease ==
    /\ ~rowDeleted
    /\ ~retiring
    /\ retiring' = TRUE
    /\ UNCHANGED <<
           epoch, gen, instState, binding, ownerPhase, dispatchOpen, closures,
           suspended, resKind, resStep, resSession, reopensDispatch, stopStep,
           stopSession, revDrift, pendingStart, rowDeleted, leases
       >>

DeclareRevisionDrift ==
    /\ ~rowDeleted
    /\ ~retiring
    /\ binding # "released"
    /\ ~revDrift
    /\ revDrift' = TRUE
    /\ pendingStart' = TRUE
    /\ UNCHANGED <<
           epoch, gen, instState, binding, ownerPhase, dispatchOpen, closures,
           suspended, resKind, resStep, resSession, reopensDispatch, stopStep,
           stopSession, retiring, rowDeleted, leases
       >>

\* reconcile.rs `act`: while held, stops a retiring or revision-drifted
\* instance unless a stop or activate run is already open. Note: an uncertain
\* restore has action='activate' so reconcile leaves it to wake cleanup; a
\* planned or uncertain park yields to stop; an armed park refuses takeover.
ReconcileStopHeld ==
    /\ ~rowDeleted
    /\ binding # "released"
    /\ (retiring \/ revDrift)
    /\ stopStep = "none"
    /\ ~(resKind = "restore" /\ resStep \in {"planned", "armed", "uncertain"})
    /\ resStep # "armed"
    /\ (resStep = "none" \/ resSession = epoch)
    /\ stopStep' = "planned"
    /\ stopSession' = epoch
    /\ dispatchOpen' = FALSE
    /\ IF resStep = "planned"
       THEN /\ resKind' = "none"
            /\ resStep' = "none"
            /\ resSession' = 0
            /\ reopensDispatch' = FALSE
       ELSE UNCHANGED <<resKind, resStep, resSession, reopensDispatch>>
    /\ UNCHANGED <<
           epoch, gen, instState, binding, ownerPhase, closures, suspended,
           retiring, revDrift, pendingStart, rowDeleted, leases
       >>

\* reconcile.rs `act`: removes a retiring row only once nothing is held and
\* no start or stop is open.
ReconcileDeleteRetiredRow ==
    /\ ~rowDeleted
    /\ retiring
    /\ binding = "released"
    /\ ownerPhase = "none"
    /\ ~HasActiveStep
    /\ ~HasAnyLease
    /\ rowDeleted' = TRUE
    /\ pendingStart' = FALSE
    /\ UNCHANGED <<
           epoch, gen, instState, binding, ownerPhase, dispatchOpen, closures,
           suspended, resKind, resStep, resSession, reopensDispatch, stopStep,
           stopSession, retiring, revDrift, leases
       >>

Next ==
    \/ BeginCoordinatorSession
    \/ CompleteColdStart
    \/ GrantDispatch
    \/ \E i \in LeaseSlots : FinishDispatch(i)
    \/ \E i \in LeaseSlots : MarkDispatchUncertain(i)
    \/ \E i \in LeaseSlots : CancelDispatchAnswered(i)
    \/ \E i \in LeaseSlots : CancelDispatchUnanswered(i)
    \/ SettleAnsweredCancellationsOnQuiescence
    \/ AbandonRetiredLeasesOnQuiescence
    \/ ReopenOnFreshReadiness
    \/ \E r \in ClosureReasons : RecordClosure(r)
    \/ \E r \in ClosureReasons : ClearClosure(r)
    \/ ToggleSuspended
    \/ AcceptPark
    \/ ArmPark
    \/ CompletePark
    \/ CancelPlannedPark
    \/ RefuseArmedPark
    \/ MarkResidencyUncertain
    \/ AcceptRestore
    \/ ArmRestore
    \/ CompleteRestore
    \/ CancelPlannedRestore
    \/ RefuseArmedRestore
    \/ AdoptResidencyAfterRestart
    \/ AcceptStop
    \/ ArmStop
    \/ MarkStopUncertain
    \/ ReissueStop
    \/ CompleteStopOnGoneEvidence
    \/ DeclareCountDecrease
    \/ DeclareRevisionDrift
    \/ ReconcileStopHeld
    \/ ReconcileDeleteRetiredRow

Spec == Init /\ [][Next]_vars

\* ---------------------------------------------------------------------------
\* Named Safety Invariants (10 invariants matching Rust BFS checker)
\* ---------------------------------------------------------------------------

\* 1. Dispatch gate is open only on Ready instances with live bindings, no
\*    closures, no retired-session leases, and no open park/stop/uncertain step.
InvNoDispatchWhenClosedOrNotReady ==
    dispatchOpen =>
        /\ instState = "ready"
        /\ binding = "live"
        /\ closures = {}
        /\ ~HasRetiredLeases
        /\ ~HasActiveStep
        /\ ~rowDeleted

\* 2. Uncertainty always retains binding, resource ownership, closed dispatch,
\*    and prevents row deletion until verified gone evidence settles it.
InvUncertaintyRetainsAccounting ==
    HasUncertainStep =>
        /\ binding # "released"
        /\ ownerPhase # "none"
        /\ ~dispatchOpen
        /\ ~rowDeleted

\* 3. Reservation peak never shrinks while a residency effect is armed or
\*    uncertain, and an armed/uncertain stop holds an uncertain binding.
InvPeakNeverShrinksWhileInFlight ==
    /\ (resKind = "park" /\ resStep \in {"armed", "uncertain"}
            => ownerPhase = "parking_peak")
    /\ (resKind = "restore" /\ resStep \in {"armed", "uncertain"}
            => ownerPhase = "wake_peak")
    /\ (stopStep \in {"armed", "uncertain"}
            => binding = "uncertain" /\ ownerPhase # "none")

\* 4. Only the active coordinator session owns armed steps or non-uncertain
\*    request leases (BeginCoordinatorSession fences all older sessions).
InvActiveSessionOwnsArmedSteps ==
    /\ (resStep = "armed" => resSession = epoch)
    /\ (stopStep = "armed" => stopSession = epoch)
    /\ \A i \in LeaseSlots :
           leases[i] # "empty" /\ leases[i].disp # "uncertain"
               => leases[i].sess = epoch

\* 5. A park never arms or completes while any request lease exists, and a
\*    parked instance never holds open request leases (SPEC §10 drain).
InvParkRequiresZeroLeases ==
    ((resKind = "park" /\ resStep = "armed") \/ instState = "parked")
        => ~HasAnyLease

\* 6. Resource ownership is released iff the binding is released, and releasing
\*    requires no active/uncertain residency or stop step and no leases.
InvNoReleaseWithoutGoneEvidence ==
    /\ (ownerPhase = "none") <=> (binding = "released")
    /\ (binding = "released") =>
           /\ instState = "stopped"
           /\ ~HasAnyLease
           /\ ~dispatchOpen
           /\ resStep = "none"
           /\ stopStep = "none"

\* 7. A deleted retiring row holds nothing and has no open steps or leases.
InvReconcileNeverDeletesHeld ==
    rowDeleted =>
        /\ retiring
        /\ binding = "released"
        /\ ownerPhase = "none"
        /\ ~HasAnyLease
        /\ ~HasActiveStep
        /\ ~dispatchOpen

\* 8. Lease count bounds include uncertain and cancelling leases across all
\*    generations and sessions.
InvLeaseBoundsIncludeUncertain ==
    ActiveLeaseCount <= MaxLeases

\* 9. Residency step metadata is internally consistent.
InvResidencyConsistency ==
    /\ (resStep = "none") <=> (resKind = "none")
    /\ (resStep = "none") <=> (resSession = 0)
    /\ (stopStep = "none") <=> (stopSession = 0)
    /\ (resKind = "restore" => ~reopensDispatch)
    /\ (resStep = "none" => ~reopensDispatch)

\* 10. Two-state action invariants checked on every transition (at-most-once
\*     arming, no grant while closed/suspended, reopen never overrides closure
\*     or restart).
ActionSafety ==
    /\ \* At-most-once arming: an uncertain residency never re-arms directly
       \* and clears only when verified gone evidence releases the binding.
       (resStep = "uncertain" =>
            /\ resStep' \in {"uncertain", "none"}
            /\ (resStep' = "none" => binding' = "released" /\ ownerPhase' = "none"))
    /\ \* No new lease is ever granted while closed, suspended, not Ready,
       \* with closures, or with retired-session leases.
       (ActiveLeaseCount' > ActiveLeaseCount =>
            /\ instState = "ready"
            /\ dispatchOpen
            /\ ~suspended
            /\ closures = {}
            /\ ~HasRetiredLeases)
    /\ \* Reopening dispatch never overrides suspension, closures, or retired leases.
       ((~dispatchOpen /\ dispatchOpen') =>
            /\ instState' = "ready"
            /\ ~suspended'
            /\ closures' = {}
            /\ RetiredLeaseSlots' = {}
            /\ resStep' = "none"
            /\ stopStep' = "none")

ActionSafetySpec == [][ActionSafety]_vars
====
