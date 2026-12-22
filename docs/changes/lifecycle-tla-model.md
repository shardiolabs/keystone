# Status: Bounded TLA+ lifecycle and uncertain-dispatch model — 2026-12-21 (branch `feat/lifecycle-tla-model`)

Owner direction (2026-12-21): add a bounded formal TLA+ model of Keystone's
proof-carrying single-instance lifecycle, residency transitions, coordinator
restart fencing, uncertain request-lease dispatch, cleanup takeover, and
instance reconciliation, paired with an executable Rust state-space checker,
concrete SQLite regression tests, and a transactional guard closing the
`reverify_*_dispatch` TOCTOU race exposed during review
([ADR 0009](../design/adr/0009-proof-carrying-reconciliation.md#amendment-a1-owner-direction-2026-12-21-bounded-formal-lifecycle-and-uncertain-dispatch-model)
A1; [SPEC](../SPEC.md#20-acceptance-test-matrix) T18, T20, T33, T34).

What changed:
- Closed a real TOCTOU safety window in
  `crates/keystone-store/src/ordinary_lifecycle/local_recovery.rs`
  (`reverify_local_dispatch`) and
  `crates/keystone-store/src/ordinary_lifecycle/recovery.rs`
  (`reverify_remote_dispatch`): both transactions now check that no
  `lifecycle_runs` row on `(deployment_id, instance_index)` is `queued`,
  `running`, or `uncertain` before clearing `HostSession` closure or setting
  `dispatch_enabled = 1`, returning `LifecycleError::Conflict` otherwise.
  Before this fix, an async readiness probe finishing after a park became
  planned, armed, or uncertain could reopen `dispatch_enabled = 1` and allow
  `grant_dispatch` while the park was armed.
- Added `docs/formal/LifecycleUncertainDispatch.tla`,
  `docs/formal/LifecycleUncertainDispatch.cfg`, and `docs/formal/README.md`:
  - Models `dispatch.rs` (`begin_coordinator_session`, `grant_in`, `settle_in`),
    `request_lease_cancellations.rs`, `ordinary_lifecycle/retired_leases.rs`,
    `switch_state.rs`, `ordinary_lifecycle/park.rs`,
    `ordinary_lifecycle/cleanup.rs`, `ordinary_lifecycle/local_recovery.rs`,
    `ordinary_lifecycle/recovery.rs`, and `ordinary_lifecycle/reconcile.rs` at
    `MaxEpoch = 2, MaxGen = 2, MaxLeases = 2` using a record-typed `NoLease`
    sentinel compatible with TLC.
  - Specifies 9 state invariants (`InvNoDispatchWhenClosedOrNotReady`,
    `InvUncertaintyRetainsAccounting`, `InvPeakNeverShrinksWhileInFlight`,
    `InvActiveSessionOwnsArmedSteps`, `InvParkRequiresZeroLeases`,
    `InvNoReleaseWithoutGoneEvidence`, `InvReconcileNeverDeletesHeld`,
    `InvLeaseBoundsIncludeUncertain`, `InvResidencyConsistency`) and 3
    two-state action safety invariants (`ActionSafety`: at-most-once arming of
    uncertain residency, no grant when closed/suspended/with closures/retired
    leases, reopen never overriding suspension/closures/retired leases).
- Added `crates/keystone-store/tests/lifecycle_model.rs` (7 tests) and a remote
  reverify regression test in
  `crates/keystone-store/src/ordinary_lifecycle/recovery.rs`:
  - Exhaustive zero-dependency Rust BFS state-space explorer mirroring
    `LifecycleUncertainDispatch.tla` (`61,020` distinct reachable states,
    `603,656` transitions checked against all invariants) plus constructed
    negative-control states and transitions proving every named state invariant
    and action-safety branch rejects violations.
  - Concrete SQLite `Store` regression tests driving real `dispatch.rs`,
    `park.rs`, `cleanup.rs`, `reconcile.rs`, `retired_leases.rs`,
    `local_recovery.rs`, `recovery.rs`, and `engine_exit.rs` through uncertain
    dispatch leases blocking `arm_residency` and post-restart reopening,
    `EngineExit` closures dominating park refusal reopen, uncertain park peak
    retention and `yield_to_stop` / `settle_after_cleanup` settlement only on
    verified gone evidence, armed vs. planned park behavior under
    `reconcile_instances` and session adoption, and `reverify_*_dispatch`
    refusing to reopen dispatch (or clear `HostSession` closure) during a
    planned, armed, or uncertain park or an ordinary stop. The new
    `reverify_*_dispatch` regression tests fail against `origin/main`
    (`66c5a91d`) and pass on this branch.
- Updated `docs/design/adr/0009-proof-carrying-reconciliation.md` (Amendment
  A1) and `docs/SPEC.md` (§21).

Verification (CPU and SQLite tests only; not qualification):
- `scripts/ci-local.sh --deep` passed all 11 steps with zero failures:
  - Fast CI gate (9 steps): `fmt`, `name`, `clippy`, `unit` (2,623 passed, 0
    failed, 5 ignored; includes the new `recovery` unit test), `runtime`,
    `shellcheck`, `installer`, `changes`, `web`.
  - Deep suites (2 steps): `core` (2,530 passed, 0 failed, 0 ignored; includes
    all 7 `keystone-store --test lifecycle_model` tests) and `workspace`
    (3,125 passed, 0 failed, 5 ignored) — 5,655 passed, 0 failed, 5 ignored
    across the full workspace.
- Note: no JVM or TLC (`tla2tools.jar`) binary is installed on this
  workstation; exhaustive state-space verification ran via the 1-to-1 Rust BFS
  mirror in `crates/keystone-store/tests/lifecycle_model.rs`.
- CPU, SQLite, and formal model checks are not qualification.

# Release note: Fixes

- **Prevented late readiness probes from reopening dispatch during a park or stop.**
  `reverify_local_dispatch` and `reverify_remote_dispatch` now re-check inside
  their database transaction that no lifecycle run (`park`, `restore`, or
  `stop`) is queued, running, or uncertain on the instance before clearing a
  host-session closure or reopening dispatch.
