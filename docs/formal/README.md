# Bounded Formal Models

This directory holds bounded TLA+ specifications of Keystone's control-plane
state machines (see [ADR 0009](../design/adr/0009-proof-carrying-reconciliation.md)).

## `LifecycleUncertainDispatch.tla`

Models the single-instance proof-carrying lifecycle across coordinator restarts,
request-lease dispatch (including cancelling and uncertain leases), park and
restore residency transitions, verified cleanup takeover, and instance
reconciliation.

### Code correspondence

| Model transition / invariant | Authoritative Rust implementation |
|---|---|
| `BeginCoordinatorSession` | `crates/keystone-store/src/dispatch.rs` (`begin_coordinator_session`) |
| `GrantDispatch`, `FinishDispatch`, `MarkDispatchUncertain` | `crates/keystone-store/src/dispatch.rs` (`grant_in`, `settle_in`) |
| `CancelDispatchAnswered`, `CancelDispatchUnanswered`, `SettleAnsweredCancellationsOnQuiescence` | `crates/keystone-store/src/request_lease_cancellations.rs` |
| `AbandonRetiredLeasesOnQuiescence` | `crates/keystone-store/src/ordinary_lifecycle/retired_leases.rs` |
| `RecordClosure`, `ClearClosure` | `crates/keystone-store/src/switch_state.rs` |
| `AcceptPark`, `ArmPark`, `CompletePark`, `CancelPlannedPark`, `RefuseArmedPark`, `AcceptRestore`, `ArmRestore`, `CompleteRestore`, `MarkResidencyUncertain`, `AdoptResidencyAfterRestart` | `crates/keystone-store/src/ordinary_lifecycle/park.rs` |
| `AcceptStop`, `ArmStop`, `MarkStopUncertain`, `CompleteStopOnGoneEvidence` | `crates/keystone-store/src/ordinary_lifecycle/cleanup.rs`, `park.rs` (`yield_to_stop`, `settle_after_cleanup`) |
| `ReconcileStopHeld`, `ReconcileDeleteRetiredRow` | `crates/keystone-store/src/ordinary_lifecycle/reconcile.rs` |

### Running the model check

1. **In CI and local Rust tests (no JVM required):**
   `crates/keystone-store/tests/lifecycle_model.rs` runs an exhaustive bounded
   breadth-first state-space check mirroring `LifecycleUncertainDispatch.tla`
   at `MaxEpoch = 2, MaxGen = 2, MaxLeases = 2`, checks all 9 state invariants
   and all 3 action invariants on every reachable state and transition, verifies
   negative-control mutations fail their corresponding invariants, and executes
   concrete SQLite `Store` regression tests against `dispatch.rs`, `park.rs`,
   `cleanup.rs`, and `reconcile.rs`.

   ```bash
   cargo test -p keystone-store --test lifecycle_model --locked
   ```

2. **With TLC (when a JVM and `tla2tools.jar` are installed):**

   ```bash
   java -cp /path/to/tla2tools.jar tlc2.TLC \
     -config docs/formal/LifecycleUncertainDispatch.cfg \
     docs/formal/LifecycleUncertainDispatch.tla
   ```

Formal model checking and CPU tests verify state-machine invariants only; they
are **not** live engine qualification.
