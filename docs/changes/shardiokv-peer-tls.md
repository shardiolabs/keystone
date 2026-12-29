# Status: Add Shardio KV v0.7.0 peer TLS and mTLS support (ADR 0059 A2) — 2026-12-29 (branch `feat/shardiokv-peer-tls`)

Extends Keystone's opt-in Shardio KV integration
([ADR 0059 Amendment A2](../design/adr/0059-shardiokv.md)) with closed config,
schema, pre-spawn filesystem validation, and daemon CLI rendering for Shardio
KV `v0.7.0`'s built-in pure-Rust `rustls` peer TLS and mutual TLS:

- **Configuration & schema (`keystone-config`):** adds optional closed fields
  `peer_tls_cert`, `peer_tls_key`, `peer_tls_ca`, and `peer_tls_server_name`
  to `RawShardioKvConfig`, `EffectiveShardioKv` (omitted when unset so existing
  snapshots remain byte-identical), and `schema.rs`. Refuses any `peer_tls_*`
  without `peer_listen`/`peers`, unpaired cert/key, listener TLS without
  cert/key, outbound peer TLS without `peer_tls_ca`, `peer_tls_server_name`
  without outbound `peers` + `peer_tls_ca`, malformed server names, and
  relative/`..` paths. Updates [data retention](../operations/data-retention.md).
- **Pre-spawn validation & CLI rendering (`keystone-adapters`):** renders
  `--peer-tls-cert`, `--peer-tls-key`, `--peer-tls-ca`, and
  `--peer-tls-server-name` into `shardiokv serve`, and validates all peer
  credential/PEM files via single-descriptor `O_NOFOLLOW | O_NONBLOCK`
  `fstat` checks before spawn (exact `0600` for `peer_token_file`, exact
  `0600`/`0400` masked with `0o7777` for `peer_tls_key`, regular non-symlink
  files for `peer_tls_cert` and `peer_tls_ca`).
- **Verification:** unit tests covering config/schema validation, backwards-compatible
  snapshot serialization, CLI argument rendering, and strict key/PEM file mode
  and symlink rejection; `scripts/assemble-changes.sh 0.7.0 --dry-run` and
  `scripts/ci-local.sh --deep`. **CPU and Fake-engine tests are not
  qualification.** Live two-host GPU mTLS qualification remains queued
  separately.

# Release note: Memory

- **Built-in TLS and mutual TLS (mTLS) for Keystone-managed Shardio KV peer pools (ADR 0059 A2).**
  Opt-in `shardiokv` peer pools now accept `peer_tls_cert`, `peer_tls_key`
  (exact `0600` or `0400`), `peer_tls_ca`, and optional `peer_tls_server_name`
  for `shardiokv v0.7.0`'s built-in `rustls` TLS/mTLS transport. Off by default;
  existing deployments and snapshots are unchanged.
