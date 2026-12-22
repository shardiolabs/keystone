# Status: Bounded TLA+ lifecycle and uncertain-dispatch model — 2026-12-21 (branch `feat/lifecycle-tla-model`)

Owner direction (2026-12-21): add a bounded formal TLA+ model of Keystone's
proof-carrying single-instance lifecycle, residency transitions, coordinator
restart fencing, uncertain request-lease dispatch, cleanup takeover, and
instance reconciliation, paired with an executable Rust state-space checker and
concrete SQLite regression tests
([ADR 0009](../design/adr/0009-proof-carrying-reconciliation.md#amendment-a1-owner-direction-2026-12-21-bounded-formal-lifecycle-and-uncertain-dispatch-model)
A1; [SPEC](../SPEC.md#20-acceptance-test-matrix) T10, T18, T20, T33, T34).

What changed:
- Added `docs/formal/LifecycleUncertainDispatch.tla`,
  `docs/formal/LifecycleUncertainDispatch.cfg`, and `docs/formal/README.md`:
  - Models `dispatch.rs` (`begin_coordinator_session`, `grant_in`, `settle_in`),
    `request_lease_cancellations.rs`, `ordinary_lifecycle/retired_leases.rs`,
    `switch_state.rs`, `ordinary_lifecycle/park.rs`,
    `ordinary_lifecycle/cleanup.rs`, and `ordinary_lifecycle/reconcile.rs` at
    `MaxEpoch = 2, MaxGen = 2, MaxLeases = 2`.
  - Specifies 9 state invariants (`InvNoDispatchWhenClosedOrNotReady`,
    `InvUncertaintyRetainsAccounting`, `InvPeakNeverShrinksWhileInFlight`,
    `InvActiveSessionOwnsArmedSteps`, `InvParkRequiresZeroLeases`,
    `InvNoReleaseWithoutGoneEvidence`, `InvReconcileNeverDeletesHeld`,
    `InvLeaseBoundsIncludeUncertain`, `InvResidencyConsistency`) and 3
    two-state action safety invariants (`ActionSafety`: at-most-once arming of
    uncertain residency, no grant when closed/suspended/with closures/retired
    leases, reopen never overriding suspension/closures/retired leases).
- Added `crates/keystone-store/tests/lifecycle_model.rs`:
  - Exhaustive zero-dependency Rust BFS state-space explorer mirroring
    `LifecycleUncertainDispatch.tla` (`61,020` distinct reachable states,
    `567,176` transitions checked against all invariants) plus negative-control
    mutations proving every safety invariant fails when weakened.
  - Concrete SQLite `Store` regression tests driving real `dispatch.rs`,
    `park.rs`, `cleanup.rs`, `reconcile.rs`, `retired_leases.rs`, and
    `engine_exit.rs` through uncertain dispatch leases blocking `arm_residency`
    and post-restart reopening, `EngineExit` closures dominating park refusal
    reopen, uncertain park peak retention and `yield_to_stop` /
    `settle_after_cleanup` settlement only on verified gone evidence, and armed
    vs. planned park behavior under `reconcile_instances` and session adoption.
  - No production code was modified; before this change these cross-module
    interleavings had no formal model or unified regression suite, and all 6
    new tests pass on this branch.
- Updated `docs/design/adr/0009-proof-carrying-reconciliation.md` (Amendment
  A1) and `docs/SPEC.md` (§21).

Verification (CPU and SQLite tests only; not qualification):
- `scripts/ci-local.sh --deep` passed all 11 steps with zero failures:
  - Fast CI gate (9 steps): `fmt`, `name`, `clippy`, `unit` (2,622 passed, 0
    failed, 5 ignored), `runtime`, `shellcheck`, `installer`, `changes`, `web`.
  - Deep suites (2 steps): `core` (2,528 passed, 0 failed, 0 ignored; includes
    the 6 new `keystone-store --test lifecycle_model` tests) and `workspace`
    (3,125 passed, 0 failed, 5 ignored) — 5,653 passed, 0 failed, 5 ignored
    across the full workspace.
- Note: no JVM or TLC (`tla2tools.jar`) binary is installed on this
  workstation, so TLC itself was not executed; exhaustive state-space
  verification ran via the 1-to-1 Rust BFS mirror in
  `crates/keystone-store/tests/lifecycle_model.rs`.
- Verification-only artifact; no live engine behavior changed. CPU, SQLite, and
  formal model checks are not qualification.

# Release note: none
