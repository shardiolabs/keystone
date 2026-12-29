# Status: Add Shardio KV v0.7.0 peer TLS and mTLS support (ADR 0059 A2) — 2026-12-29 (branch `feat/shardiokv-peer-tls`)

Extends Keystone's opt-in Shardio KV integration
([ADR 0059 Amendment A2](../design/adr/0059-shardiokv.md)) with closed config,
schema, pre-spawn filesystem validation, and daemon CLI rendering for Shardio
KV `v0.7.0`'s built-in pure-Rust `rustls` peer TLS and mutual TLS:

- **Configuration, fingerprints & capability gating (`keystone-config`, `keystone-protocol`, `keystone-store`, `keystone-management`):** adds optional closed fields
  `peer_tls_cert`, `peer_tls_key`, `peer_tls_ca`, and `peer_tls_server_name`
  to `RawShardioKvConfig`, `EffectiveShardioKv` (`deny_unknown_fields`, omitted
  when unset so existing snapshots remain byte-identical), and `schema.rs`.
  Refuses any `peer_tls_*` without `peer_listen`/`peers`, unpaired cert/key,
  listener TLS without cert/key, outbound peer TLS without `peer_tls_ca`,
  `peer_tls_server_name` without outbound `peers` + `peer_tls_ca`, malformed
  server names, bracketed non-IPv6 peer hosts, and relative/`..` paths. Includes
  enabled `shardiokv` in `deployment_command_fingerprint`, `recipe_fingerprint`,
  and startup `evidence_key`, and gates remote placement on host capability
  `shardiokv_v1` (`host_capability_missing:shardiokv_v1`). Updates
  [configuration](../operations/configuration.md) and
  [data retention](../operations/data-retention.md).
- **Pre-spawn validation & CLI rendering (`keystone-adapters`):** renders
  `--peer-tls-cert`, `--peer-tls-key`, `--peer-tls-ca`, and
  `--peer-tls-server-name` into the `shardiokv` daemon arguments, and validates
  all peer credential/PEM files via single-descriptor `O_NOFOLLOW | O_NONBLOCK`
  `fstat` checks before spawn (non-empty exact `0600` owned by current UID for
  `peer_token_file`; exact `0o7777`-masked `0600`/`0400` owned by current UID
  for `peer_tls_key`; root- or current-UID-owned, non-group/world-writable
  regular files for `peer_tls_cert` and `peer_tls_ca`).
- **Verification:** unit tests covering config/schema validation, command/recipe
  fingerprints, startup `evidence_key`, `shardiokv_v1` capability skew,
  backwards-compatible snapshot serialization, CLI argument rendering, strict
  key/PEM/token file checks, and a local two-daemon `shardiokv` mTLS + SNI
  override + propagated purge round-trip; `scripts/assemble-changes.sh 0.7.0 --dry-run`
  and `scripts/ci-local.sh --deep`. **CPU, daemon-only, and Fake-engine tests
  are not qualification.** Live two-host GPU mTLS qualification remains queued
  separately.

# Release note: Memory

- **Built-in TLS and mutual TLS (mTLS) for Keystone-managed Shardio KV peer pools (ADR 0059 A2).**
  Opt-in `shardiokv` peer pools now accept `peer_tls_cert`, `peer_tls_key`
  (exact `0600` or `0400`), `peer_tls_ca`, and optional `peer_tls_server_name`
  for `shardiokv v0.7.0`'s built-in `rustls` TLS/mTLS transport. Off by default;
  existing deployments and snapshots are unchanged.
