# Keystone 0.9.0

Released 2026-12-31.

## Remarks

- **What changed.** `0.9.0` adds first-class native support for **Magnitude**
  (`magnitude-engine`, Apache-2.0) across detection, NVRTC fingerprinting,
  prebuilt `native_archive` installation, split GGUF / projector / DFlash2
  speculative decoding (`--draft`), ADR 0049 cold-autotune build observation,
  native `cache_salt` isolation, Landlock `files` isolation, and
  `retention: zero` enforcement ([ADR 0061](../design/adr/0061-magnitude-engine.md)).
  It also lowers the auto-derived discrete GPU reserve floor from
  `max(1 GiB, 8%)` to `max(384 MiB, 5%)` (amending
  [ADR 0019](../design/adr/0019-discrete-gpu-and-network-endpoint.md) §2) and
  fixes OpenAI SSE forwarding when intermediate chunks omit `finish_reason`.
- **Store schema and upgrade compatibility.** The SQLite store schema is
  unchanged from [0.8.1](release-notes-0.8.1.md) (schema stamp `78`; zero new
  migrations). Hosts advertising `magnitude_engine_v1` can run Magnitude
  deployments; older hosts continue serving existing engines unchanged.
- **Known limits (Magnitude v1).**
  - Magnitude profiles are `restart_only` (`--deep-park enabled` is refused
    with `capability_missing`) and single-GPU only.
  - Deployments require explicit `resources` (matching TensorFold).
  - Bundled CUDA 12 NVRTC libraries (`libnvrtc.so.12` and
    `libnvrtc-builtins.so.12.9`) must sit beside `bin/magnitude-engine` in
    `<prefix>/runtime/`; any modification after registration marks the profile
    `drifted` and refuses launch (`installation_drift`).
  - `--weight-cap` streaming applies to MoE checkpoints; dense checkpoints
    refuse a cap below resident weight size and exit cleanly.
- **Qualification scope — what is verified live and what is NOT.**
  **CPU, SQLite, Vitest, daemon-only, and Fake-engine tests are not native
  engine qualification.** All ten discrete-CUDA qualification rows
  (`MG1`–`MG10`) passed live through the compiled `keystone` standalone role on
  an NVIDIA GeForce RTX 4090 Laptop GPU (`16 GiB`, driver `620.70.10`, Linux
  `7.0.0-48-generic` with Landlock) against `magnitude-engine 0.1.0+1691bf50`,
  `Muse-Glimmer-1.5-30B-EQ2.gguf`, and `dflash-Muse-Glimmer-1.5-30B-INT4-Q4_K.gguf`
  (cold autotune `263.88 s`, warm restart `31.81 s`, DFlash2 `96.4 tok/s`,
  `cache_salt` tenant isolation, C4/C8 batching, Landlock `files`, and
  `retention: zero` byte-scan). Per ADR 0061 §13, promoting `0.1.0+1691bf50`
  into Keystone's `VERIFIED` set additionally requires live verification on a
  unified-memory host; until recorded, Magnitude builds remain classified as
  `custom: true` (runnable with notice). Existing live qualification gaps
  listed in [0.8.0](release-notes-0.8.0.md) and
  [0.7.0](release-notes-0.7.0.md) remain unchanged.
- **What to report.** File issues with `keystone version --json`, host OS,
  kernel and glibc versions, GPU model, and redacted command or log output.

## Engines

- **Magnitude engine registration, NVRTC fingerprinting, and `native_archive`
  installation ([ADR 0061](../design/adr/0061-magnitude-engine.md)).** Added
  metadata-only detection of `<prefix>/bin/magnitude-engine` with sibling
  `<prefix>/runtime/` NVRTC libraries (`libnvrtc.so.<major>` +
  `libnvrtc-builtins.so.<major>.<minor>`), `--version` probing with
  `unversioned+<digest-prefix>` fallback, combined binary + NVRTC drift
  fingerprinting (`installation_drift`), `restart_only` enforcement
  (`--deep-park enabled` refused with `capability_missing`), and prebuilt
  `native_archive` installation for `engine: magnitude`.
- **Magnitude native engine adapter and runtime execution
  ([ADR 0061](../design/adr/0061-magnitude-engine.md)).** Added native
  execution support for `magnitude-engine` (`magnitude_engine_v1` capability),
  including split GGUF / projector / DFlash2 `--draft` rendering, typed
  `engine_config.magnitude` schema and option table
  ([engine options](../guide/engine-flags.md#magnitude-010)), closed
  environment isolation, persistent per-engine `--cache-dir` with ADR 0049
  `magnitude-engine --worker` autotune observation, `/health` verification
  (`effective_args_mismatch`), native `cache_salt` tenant isolation,
  `/v1/memory` reporting, Landlock `engine_isolation: files` support, and
  `retention: zero` guards.

## Memory

- **Lower auto-derived discrete GPU reserve floor
  ([ADR 0061](../design/adr/0061-magnitude-engine.md) /
  [ADR 0019](../design/adr/0019-discrete-gpu-and-network-endpoint.md) §2).**
  Standalone auto-derived discrete GPU domains now reserve
  `max(384 MiB, 5% of total)` instead of `max(1 GiB, 8%)`, increasing usable
  `managed_limit` on 8 GiB cards from `~7.00 GiB` to `~7.60 GiB` while live
  NVML availability checks continue to account for display or external GPU use.

## Fixes

- **Accept omitted `finish_reason` on intermediate OpenAI SSE chunks.**
  Streaming chat forwarding (`crates/keystone-adapters/src/forward.rs`) now
  accepts intermediate delta chunks that omit the `finish_reason` key (as
  emitted by `magnitude-engine`) while continuing to require an explicit
  terminal `finish_reason` before `[DONE]`.
