# Magnitude native adapter, runtime wiring, and ADR 0049 build-phase observation (ADR 0061 Slice 3)

## Summary

Implements Slice 3 of ADR 0061 (`docs/design/adr/0061-magnitude-engine.md`):

- **Magnitude adapter (`crates/keystone-adapters/src/magnitude/`)**:
  - Command & closed-environment rendering (`args.rs`): renders `--host 127.0.0.1`,
    `--port`, repeatable `--model` for single or split GGUF shards, `--served-model`,
    `--context-tokens`, `--device cuda`, persistent `--cache-dir`, `--telemetry ""`,
    `--projector` / `--no-projector`, optional `--draft`, `--kv-codec`,
    `--weight-cap` / `--device-room`, and `--method plain` when `speculation: off`,
    with a closed environment (`HOME`/`XDG_*` under private `0700` state dirs,
    `HF_HUB_OFFLINE=1`, `TRANSFORMERS_OFFLINE=1`, `RUST_LOG`, zero `SEISMIC_*` /
    `MAGNITUDE_*` / `OTEL_*`).
  - Shared frozen launch builder (`frozen.rs`): resolves GGUF shards, optional
    projector and draft files, and enforces launch-time symlink confinement for
    `--numerical-profile` against `approved_paths`.
  - Bounded loopback HTTP client (`http.rs`): reads `/health`, `/v1/models`, and
    `/v1/memory` with strict body and timeout bounds.
  - Restart-only adapter & `Initialize` (`adapter.rs`, `initialize.rs`): verifies
    `/health` (`ready: true`, `--served-model`, `--context-tokens`, failing closed
    with `effective_args_mismatch` on drift), runs one bounded chat readiness
    probe, reports `cache_salt_supported: true`, and delegates drain to Keystone's
    router gate (no `/metrics` work gauges).
- **ADR 0049 NVRTC build-phase observation (`crates/keystone-launchers/src/group_observation.rs`, `crates/keystone-adapters/src/kernel_builds.rs`)**:
  recognizes owned `magnitude-engine --worker` subprocesses during cold NVRTC
  autotuning and observes writes under `<state>/engines/magnitude/<fingerprint>/kernels`.
- **Host agent, embedded controller, and Landlock wiring (`crates/keystone-agent/`, `crates/keystone-controller/`, `crates/keystone-adapters/src/resolve.rs`)**:
  adds `EngineCacheRoot::magnitude_dirs`, `AdapterSpec::Magnitude`,
  `LaunchSignal::Magnitude` (no `/metrics` scrape, no bearer key on loopback),
  `NativeHostExecution::magnitude_plan` / `magnitude_adapter`, and enables
  `RUNTIME_EXECUTION_IMPLEMENTED = true` so hosts advertise `magnitude_engine_v1`.

## Evidence boundary

CPU-only unit and integration tests using an in-process HTTP stub and scripted
launcher verify rendering, closed environment, readiness, `effective_args_mismatch`,
`cache_salt` namespacing/enforcement, `/v1/memory`, and restart-only semantics.
These are **not** GPU qualification; real-binary live GPU qualification
(`MG1`–`MG10`) lands in Slice 4.
