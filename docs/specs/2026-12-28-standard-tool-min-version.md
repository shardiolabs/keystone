# Standard-mode minimum tool versions for portable engine installation specs

**Status:** Design note (not yet implemented; current ADR 0044 schema and worker
behavior remain unchanged).
**Related:** [ADR 0044](../design/adr/0044-engine-installation.md),
[ADR 0045](../design/adr/0045-bundles-and-registries.md).

## Problem

Standard-mode `engine.yaml` documents currently require an exact version string
for every entry in `build.tools` (for example `{name: cmake, version: "4.5.1"}`),
and the host worker enforces an exact token match against `<tool> --version`
(`prerequisite_version_mismatch`). That works for a single pinned host image,
but makes portable source-build bundles brittle across Linux distributions that
ship different CMake or compiler releases (for example CMake 3.22 on Ubuntu
22.04, 3.28 on Ubuntu 24.04, and 4.x on rolling distributions).

## Proposed design

- Permit an optional `min_version` floor (mutually exclusive with `version`) on
  entries in `build.tools` and `prerequisites.compiler` when
  `install.mode: standard`.
- Keep `install.mode: strict` strictly exact-versioned and lock-bound (refuse
  `min_version` in strict mode).
- Continue to parse `<tool> --version` explicitly, refuse versions older than
  `min_version`, and record the exact observed tool version string in the
  durable installation receipt so provenance stays unambiguous.
- Evaluate separately whether a similar minor-line floor for `python.version`
  in standard mode is desirable or whether exact patch-level Python selection
  should remain mandatory.
