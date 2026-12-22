# Status: Kernel compilation as a phase of Start (ADR 0049) — 2026-12-22 (branch `feat/kernel-build-phase`)

Implemented [ADR 0049](../design/adr/0049-kernel-build-phase.md) (owner
decisions 2026-12-04; [SPEC](../SPEC.md) §§6, 8.1.1, 10, 17, 20 T55):

- **Dual-clock build phase and configuration:** added `timeouts.kernel_build`
  (default 8 h) and `timeouts.kernel_build_no_progress` (default 10 m, floor
  30 s), decoupled from `resource_policy.queue.request_deadline`, bounded by
  host ceilings `resource_policy.kernel_build.max_duration` (default 24 h) and
  `resource_policy.kernel_build.max_no_progress` (default 1 h); explicit values
  exceeding host ceilings are refused rather than clamped. Existing deployment
  and host fingerprints stay byte-identical when default/omitted.
- **Process-group and bounded cache observation:** separated compiler workers
  from build drivers in `keystone-launchers`, tracking own `utime + stime` CPU
  ticks (excluding child ticks) and `CLOCK_BOOTTIME`; added bounded, symlink-safe
  `build_cache` scanning (50k entries, 8 MiB metadata, 2 s wall budget) with
  `build.ninja` target parsing and separate completed vs. reused unit counts.
  Wired `BuildWatch` into vLLM, SGLang and Python TensorFold startup probes
  (native TensorFold and llama.cpp receive no automatic Python allowance);
  LMCache `auto` suppresses connector-free fallback on both
  `kernel_build_timeout` and `kernel_build_stalled`.
- **Physical build-pool serialization and checkpoints:** added additive schema
  migration v73 (`kernel_build_slots` and `kernel_build_checkpoints`), atomic
  sorted multi-pool slot acquisition after memory admission (never before
  victim reclaim or on blocked wakes) for single starts, `restart_only`
  respawning wakes, multi-host groups and engine installations, retained
  through readiness and uncertain cleanup. Concurrent starts wait as
  `waiting_for_build_slot` (`kernel_build_pool_busy`). Cold starts persist
  checkpoints monotonically (guarded on `boottime_ms`), validate `boot_id` and
  `CLOCK_BOOTTIME` fail-closed on recovery, and seed worker CPU baselines
  without inventing progress; `restart_only` wakes do not checkpoint
  separately, and full agent-side daemon-restart tracker re-attachment to a
  surviving engine launch remains a follow-up (documented in
  `keystone-store/src/kernel_build.rs`).
- **Negotiated remote contract (`kernel_build_phase_v1`):** added
  `kernel_build_phase_v1` (requiring `stop_during_initialize`),
  `ExecuteMember.kernel_build_policy`, `AgentToServer.startup_observation`,
  and `MemberExecutionResult.build_terminal_cause` (`kernel_build_stalled` |
  `kernel_build_timeout`). Older hosts without the capability retain legacy
  request-bounded timing for default deployments and refuse explicit
  `timeouts.kernel_build*` settings with
  `host_capability_missing:kernel_build_phase_v1`.
- **Router, management, desktop, CLI and web UI:** inference requests to a
  building model answer promptly with HTTP 503 `model_building_kernels`
  (`retryable: true`, `Retry-After: 5`) without cancelling activation.
  `StartupObservationCache` feeds `/management/v1/snapshot`, ADR 0046
  `/management/v1/desktop/status` (`capabilities.kernel_build_phase` and
  allowlisted `startup` summaries, zero I/O, zero PIDs/paths/argv/env),
  ADR 0048 advance admission (`kernel_build` cached facts and pool blocker),
  CLI `status deployment` / `start deployment --wait`, and the web UI.

Verification: all 9 fast CI steps (`scripts/ci-local.sh`: `fmt`, `name`,
`clippy`, `unit` 2,659 passed / 0 failed / 5 ignored, `runtime`, `shellcheck`,
`installer`, `changes`, `web` 352 passed across 17 suites + `svelte-check` +
`eslint` + `vite build`) and both deep suites passed with zero failures
(`core`: 2,582 distinct passed / 0 failed / 0 ignored; `workspace`: 3,154
distinct passed / 0 failed / 5 ignored; distinct totals exclude nested
child-process test summaries). CPU, SQLite and Fake-engine tests are not
qualification; live hardware qualification across vLLM, SGLang and Python
TensorFold on unified memory and discrete GPU plus host RAM, plus negative
controls for native TensorFold and llama.cpp, remains owed before claiming
real-hardware support.

# Release note: Lifecycle

- **Kernel compilation as a phase of Start (ADR 0049).** Cold vLLM, SGLang and
  Python TensorFold starts (and `restart_only` wakes) now pause the non-build
  start timer while observed owned compiler workers compile kernels, tracked by
  a progress-sensitive inactivity limit (`timeouts.kernel_build_no_progress`,
  default 10 m, failure `kernel_build_stalled`) and an absolute build safety
  bound (`timeouts.kernel_build`, default 8 h, failure `kernel_build_timeout`),
  bounded per host by `resource_policy.kernel_build.max_duration` and
  `max_no_progress`. One startup build or engine installation runs per physical
  compiler-memory pool at a time (`waiting_for_build_slot` /
  `kernel_build_pool_busy`). Inference requests to a building model receive
  HTTP 503 `model_building_kernels` with `Retry-After: 5` without cancelling
  the start, while `status deployment`, `start --wait`, desktop status and the
  web UI report live build progress.
