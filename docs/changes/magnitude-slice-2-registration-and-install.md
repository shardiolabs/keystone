# Magnitude engine registration, NVRTC fingerprinting, and native-archive install (ADR 0061 Slice 2)

## Summary

Implements Slice 2 of ADR 0061 (`docs/design/adr/0061-magnitude-engine.md`):

- **Metadata-only detection (`crates/keystone-agent/src/engines/detect.rs`)**:
  detects `<prefix>/bin/magnitude-engine` with a sibling `<prefix>/runtime/`
  containing matched `libnvrtc.so.<major>` and
  `libnvrtc-builtins.so.<major>.<minor>` regular files under `PATH`,
  `~/magnitude*/bin`, `/opt/*/bin`, `/usr/local/bin`, and `--path` trees
  without executing the binary.
- **Resolution and version probing (`crates/keystone-agent/src/engines/resolve.rs`)**:
  resolves `<prefix>`, `<prefix>/bin`, or `<prefix>/bin/magnitude-engine`;
  refuses symlinked binaries and missing/incomplete NVRTC layouts with
  `engine_unsupported`; probes `magnitude-engine --version` for
  `magnitude-engine <version>+<short-sha>` and falls back to
  `unversioned+<digest-prefix>` on unpatched binaries that exit non-zero on
  `--version`.
- **Host registration and NVRTC drift fingerprinting (`crates/keystone-agent/src/installation.rs`, `crates/keystone-agent/src/host_admin/engines.rs`)**:
  refuses `--deep-park enabled` with `capability_missing` and measures both
  `bin/magnitude-engine` and all `lib*.so*` regular files in `bin/` and
  `runtime/` so NVRTC changes are surfaced as installation drift.
- **Prebuilt archive installation (`crates/keystone-config/src/engine_install.rs`, `crates/keystone-agent/src/engine_install/mod.rs`)**:
  adds `engine: magnitude` restricted to `backend: native_archive` (ADR 0044
  bounded no-follow archive extraction).

## Evidence boundary

CPU-only unit and integration tests using fake binaries verify detection,
resolution, version parsing/fallback, NVRTC digest drift, host registration,
and `native_archive` install preview. These are **not** GPU qualification;
runtime execution (`magnitude_engine_v1`) remains gated off until Slice 3 and
live GPU qualification (`MG1`–`MG10`) lands in Slice 4.
