# Shardio Keystone 0.7.1

Shardio Keystone 0.7.1 is a security patch release on the `0.7` line that
hardens portable model bundle validation (ADR 0045) so untrusted bundles cannot
embed host-specific Shardio KV executables, local paths, or peer/TLS network
bindings under `shardiokv` (backported from #545 in #546).

## Remarks for people upgrading to 0.7.1

- **Store schema and wire protocol unchanged from `0.7.0`.**
  No store migrations were added (`git diff v0.7.0..HEAD --
  crates/keystone-store/src/schema.rs crates/keystone-store/src/migrations.rs`
  is empty; store stamp remains **76** and agent `JOURNAL_SCHEMA_VERSION`
  remains **5**). `0.7.0` and `0.7.1` open each other's state directories
  cleanly.
- **Stricter portable bundle validation.** Any portable bundle deployment
  setting host-local `shardiokv` fields (`daemon_bin`, `l2_dir`, `calib_path`,
  `peer_listen`, non-empty/non-array `peers`, `peer_token_file`,
  `peer_timeout_ms`, `peer_promote`, `peer_tls_cert`, `peer_tls_key`,
  `peer_tls_ca`, `peer_tls_server_name`, or `codec: kvtc`) is now refused at
  pack, import, plan, and deploy (including retained snapshots imported under
  `0.7.0`, while removal remains allowed). Non-mapping `shardiokv` values and
  unknown keys fail closed with `invalid_bundle_deployment`. Portable policy
  fields (`mode`, non-`kvtc` `codec`, `pool_mib`, `per_salt_mib`,
  `chunk_blocks`, `l2_disk`, `l2_max_mib`, `l2_durable`) remain accepted.
- **Verification scope.** Verified by `./scripts/ci-local.sh --deep --ci-shape`
  and hosted CI (`CPU checks`, `Web checks`). CPU and Fake-engine tests are not
  live GPU qualification; all live qualification boundaries from
  [0.7.0](release-notes-0.7.0.md) still apply.
- **What to report.** File issues with `keystone version --json`, host OS,
  kernel and glibc versions, GPU model, and redacted command or log output.

## Fixes

- **Portable bundle security check for `shardiokv`.** Portable model bundles
  (ADR 0045) now refuse host-specific `shardiokv` executables, local paths, and
  peer/TLS network settings (`daemon_bin`, `l2_dir`, `calib_path`,
  `peer_listen`, `peers`, `peer_token_file`, `peer_timeout_ms`, `peer_promote`,
  `peer_tls_*`, and `codec: kvtc`) as well as unknown `shardiokv` keys.
