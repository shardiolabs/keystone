# Status: Upgrade Keystone Shardio KV integration to v0.6.0 (ADR 0059 A1) — 2026-12-28 (branch `feat/shardiokv-v060`)

Extends Keystone's opt-in Shardio KV external KV cache integration
([ADR 0059 Amendment A1](../design/adr/0059-shardiokv.md)) to support
Shardio KV `v0.6.0` codecs, bounded and durable NVMe L2 storage, opt-in
multi-host peer KV pooling, and the unified `shardiokv` binary.

- **Configuration (`keystone-config`):** adds `fp8` (`Fp8E4m3`) and
  `turboquant25` (`TurboQuant25`) to `ShardioKvCodec`, plus optional closed
  fields `l2_max_mib`, `l2_durable`, `l2_dir`, `peer_listen`, `peers`,
  `peer_token_file`, `peer_timeout_ms`, and `peer_promote`. Every new field on
  `EffectiveShardioKv` defaults cleanly and is omitted when unset/default so
  existing snapshots deserialize and re-encode byte-identically. Enforces
  `l2_disk: false` conflict checks, `..` path traversal refusal, duplicate and
  malformed peer address refusal, and mandatory explicit `peer_token_file`
  whenever `peer_listen` or `peers` is configured. Updates
  [data retention](../operations/data-retention.md).
- **Supervision & runtime wiring (`keystone-adapters`, `keystone-controller`, `keystone-agent`):**
  prefers executable `shardiokv` on `PATH` with fallback to executable legacy
  `shardiokv-daemon`, renders `--l2-max-mib`, `--l2-durable`, `--peer-listen`,
  `--peer`, `--peer-token-file`, `--peer-timeout-ms`, and `--no-peer-promote`,
  validates `peer_token_file` permissions (exact `0600`, owner-only,
  non-symlink) before spawn, refuses explicit `l2_dir` overlap (including
  symlink aliases) and unsafe permissions without modifying existing directory
  modes, exclusively creates an incarnation-scoped child directory for
  non-durable explicit `l2_dir` spills and removes it from the persisted
  `EffectiveDeployment` trusted base (surviving controller and agent restarts)
  only after verified process termination, places unspecified durable L2
  directories under `<log_dir>/shardiokv-durable/<safe_deployment_id>/i<instance_index>`
  so persisted `.skv` chunks and `manifest.v2.bin` survive managed stop/start cycles
  with distinct `binding_id`s, computes
  the durable `SIGTERM` grace (up to 23 seconds, reserving 7 seconds for
  post-kill proof and commit margin inside the operation's remaining timeout
  budget and failing uncertain before dispatch if insufficient) at execution
  time across standalone controller, adopted controller, and remote host agent
  termination, and propagates `PURGE` across peers while failing closed on
  non-empty, explicit `null`, or malformed `failed_peers`.
- **Verification:** CPU unit tests, legacy snapshot compatibility tests, and
  live Rust-to-Rust `shardiokv v0.6.0` supervision tests cover `fp8`, durable
  NVMe L2 persistence across daemon stop/restart + incarnation cleanup, and
  two-daemon peer TCP pool startup and propagated `PURGE`. **CPU and
  Fake-engine tests are not qualification.** Live multi-host GPU engine
  qualification through Keystone-managed `shardiokv v0.6.0` remains queued
  separately.

# Release note: Memory

- **Shardio KV `v0.6.0` support (ADR 0059 A1).** Opt-in `shardiokv`
  deployments now support `fp8` (`Fp8E4m3`) and `turboquant25` codecs,
  bounded and durable NVMe L2 storage (`l2_max_mib`, `l2_durable`, `l2_dir`),
  opt-in multi-host peer KV pooling (`peer_listen`, `peers`,
  `peer_token_file`, `peer_timeout_ms`, `peer_promote`), and the unified
  `shardiokv` binary. Off by default; existing deployments and snapshots are
  unchanged.
