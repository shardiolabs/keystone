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
| `CompleteColdStart` | `crates/keystone-store/src/ordinary_lifecycle/receipt.rs`, `worker.rs`, `ordinary_lifecycle.rs` (`accept_start`, `arm_step`, `complete_step`) |
| `GrantDispatch`, `FinishDispatch`, `MarkDispatchUncertain` | `crates/keystone-store/src/dispatch.rs` (`grant_in`, `settle_in`) |
| `CancelDispatchAnswered`, `CancelDispatchUnanswered`, `SettleAnsweredCancellationsOnQuiescence` | `crates/keystone-store/src/request_lease_cancellations.rs` |
| `AbandonRetiredLeasesOnQuiescence` | `crates/keystone-store/src/ordinary_lifecycle/retired_leases.rs` |
| `ReopenOnFreshReadiness` | `crates/keystone-store/src/ordinary_lifecycle/local_recovery.rs` (`reverify_local_dispatch`), `recovery.rs` (`reverify_remote_dispatch`) |
| `RecordClosure`, `ClearClosure` | `crates/keystone-store/src/switch_state.rs` |
| `ToggleSuspended` | `crates/keystone-store/src/deployments.rs` (`set_suspended`) |
| `AcceptPark`, `ArmPark`, `CompletePark`, `CancelPlannedPark`, `RefuseArmedPark`, `AcceptRestore`, `ArmRestore`, `CompleteRestore`, `CancelPlannedRestore`, `RefuseArmedRestore`, `MarkResidencyUncertain`, `AdoptResidencyAfterRestart` | `crates/keystone-store/src/ordinary_lifecycle/park.rs` |
| `AcceptStop`, `ArmStop`, `MarkStopUncertain`, `ReissueStop`, `CompleteStopOnGoneEvidence` | `crates/keystone-store/src/ordinary_lifecycle/cleanup.rs`, `cleanup_reissue.rs`, `park.rs` (`yield_to_stop`, `settle_after_cleanup`) |
| `DeclareCountDecrease`, `DeclareRevisionDrift` | `crates/keystone-store/src/managed_configuration.rs` (`replace_managed_configuration_on_hosts`) |
| `ReconcileStopHeld`, `ReconcileDeleteRetiredRow` | `crates/keystone-store/src/ordinary_lifecycle/reconcile.rs` |

### What is not modelled

To keep exhaustive state-space exploration bounded and focused on uncertain
dispatch, residency, cleanup, and reconciliation interleavings, this model
intentionally omits:

- Cold-start sub-steps (`planned` / `armed` / `uncertain` Initialize steps;
  collapsed into `CompleteColdStart`).
- Multi-node engine groups (`ordinary_lifecycle/group_park.rs`, `group_stall.rs`).
- Remote ingress bindings and per-host revocation checks (`recovery.rs`).
- Switch `handed_gate` handoffs (`ordinary_lifecycle/switching.rs`).
- Separate launch-level session adoption (the model tracks session adoption on
  residency and stop steps; concrete launch adoption before reconciliation is
  covered in `crates/keystone-store/tests/lifecycle_model.rs`).
- In-place generation bumps while uncertain leases remain (covered directly in
  `crates/keystone-store/src/dispatch/tests.rs`
  `previous_generation_uncertain_work_counts_after_close_and_reopen`).

### Running the model check

1. **In local deep checks (`scripts/ci-local.sh --deep`) and `cargo test` (no JVM required):**
   `crates/keystone-store/tests/lifecycle_model.rs` runs an exhaustive bounded
   breadth-first state-space check mirroring `LifecycleUncertainDispatch.tla`
   at `MaxEpoch = 2, MaxGen = 2, MaxLeases = 2`, checks all 9 state invariants
   and all 3 action invariants on every reachable state and transition, verifies
   constructed negative-control states and transitions trigger every safety
   invariant, and executes concrete SQLite `Store` regression tests against
   `dispatch.rs`, `park.rs`, `cleanup.rs`, `reconcile.rs`, `local_recovery.rs`,
   and `recovery.rs`. (Fast CI CPU checks run `--lib --bins` only; integration
   tests run under `scripts/ci-local.sh --deep`.)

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
