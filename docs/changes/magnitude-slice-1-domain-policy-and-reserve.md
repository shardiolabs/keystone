# Status: ADR 0061 Slice 1 — Magnitude domain/config/policy plumbing and ADR 0019 §2 discrete reserve floor — 2026-12-30 (branch `feat/magnitude-slice-1-domain-policy-and-reserve`)

Implemented [ADR 0061](../design/adr/0061-magnitude-engine.md) Slice 1 and the
[ADR 0019](../design/adr/0019-discrete-gpu-and-network-endpoint.md) §2 discrete GPU
reserve floor amendment (owner decisions 2026-12-30):

- **Discrete GPU reserve floor (ADR 0019 §2 / ADR 0061 §6):** lowered the auto-derived
  discrete GPU `free_reserve` in `keystone-cli::standalone_config::device_limits` from
  `max(1 GiB, 8% of total)` to `max(384 MiB, 5% of total)` (`~7.60 GiB` `managed_limit`
  on 8 GiB cards), keeping live NVML `observed_available` checks and explicit per-GPU
  `free_reserve` overrides intact.
- **Magnitude domain, schema, and option/environment policy (ADR 0061 §§1, 4–10):**
  added `Engine::Magnitude`, `LaunchSettings::Magnitude` (`MagnitudeLaunchSettings`),
  `crates/keystone-config/src/magnitude.rs`, `engine_config.magnitude` schema validation
  (`gguf_file`, `mmproj_file`, `draft_file`, `kv_codec`, mutually exclusive
  `weight_cap_bytes`/`device_room_bytes`), exact-name option tables (`--name=value` and
  short flags refused, `--numerical-profile` path-confined, `--telemetry`/`--worker`/
  `--tuning-trace` reserved), closed-environment blocklist (`SEISMIC_NVRTC_DIRECTORY`,
  `SEISMIC_*`, `MAGNITUDE_*`, `OTEL_*`, and `RUST_LOG` debug/trace refusal under
  `retention: zero`), `speculation: off` conflict checks, `restart_only` + single-GPU +
  explicit-`resources` enforcement, 300 s cold-autotune `timeouts.initialize` floor,
  `engine_honours_cache_salt` wiring, ADR 0049 build-slot acquisition, and effective
  snapshot round-trip support.
- **Staged protocol capability (`magnitude_engine_v1`):** registered in
  `keystone-protocol::capabilities` and placement gating while keeping
  `RUNTIME_EXECUTION_IMPLEMENTED = false` so agents do not advertise it until Slice 3
  runtime execution lands.

Added unit and snapshot round-trip tests in `crates/keystone-config/tests/magnitude.rs`,
discrete reserve tests in `crates/keystone-cli/src/standalone_config/tests.rs`, and
capability gating tests in `crates/keystone-protocol/tests/version_skew.rs`. CPU,
SQLite, and Fake-engine tests are not qualification; Slices 2–4 and live qualification
rows `MG1`–`MG10` remain owed.

# Release note: Memory

- **Lower auto-derived discrete GPU reserve floor (ADR 0061 / ADR 0019 §2).** Standalone
  auto-derived discrete GPU domains now reserve `max(384 MiB, 5% of total)` instead of
  `max(1 GiB, 8%)`, increasing usable `managed_limit` on 8 GiB cards from `~7.00 GiB` to
  `~7.60 GiB` while live NVML availability checks continue to account for display or
  external GPU use.
