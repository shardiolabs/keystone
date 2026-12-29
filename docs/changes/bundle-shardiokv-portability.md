# Status: Refuse host-specific `shardiokv` fields in portable bundle deployments — 2026-12-29 (branch `fix/bundle-shardiokv-portability`)

Hardens [ADR 0045](../design/adr/0045-bundles-and-registries.md) portable
bundle deployment inspection (`inspect_portable_deployment` in
`crates/keystone-config/src/bundle.rs`) so untrusted bundles cannot embed
host-local executables, filesystem paths, or peer/TLS network bindings under
`shardiokv`:

- Refuses `shardiokv.daemon_bin`, `l2_dir`, `calib_path`, `peer_listen`,
  non-empty/non-array `peers`, `peer_token_file`, `peer_timeout_ms`,
  `peer_promote`, `peer_tls_cert`, `peer_tls_key`, `peer_tls_ca`,
  `peer_tls_server_name`, and `codec: kvtc` with
  `non_portable_bundle_deployment`.
- Fails closed with `invalid_bundle_deployment` on non-mapping `shardiokv`
  values or unknown `shardiokv` keys.
- Continues to allow portable `shardiokv` policy fields (`mode`, `codec` other
  than `kvtc`, `pool_mib`, `per_salt_mib`, `chunk_blocks`, `l2_disk`,
  `l2_max_mib`, `l2_durable`).
- **Verification:** Added
  `portable_bundle_deployment_refuses_host_specific_shardiokv_fields` unit test
  in `crates/keystone-config/src/bundle.rs` (would fail before the fix because
  `inspect_portable_deployment` did not inspect `shardiokv`; passes after),
  `./scripts/assemble-changes.sh 0.8.0 --dry-run`, and
  `./scripts/ci-local.sh --deep`. **CPU and Fake-engine tests are not
  qualification.**

# Release note: Fixes

- **Portable bundle security check for `shardiokv`.** Portable model bundles
  (ADR 0045) now refuse host-specific `shardiokv` executables, local paths, and
  peer/TLS network settings (`daemon_bin`, `l2_dir`, `calib_path`,
  `peer_listen`, `peers`, `peer_token_file`, `peer_timeout_ms`, `peer_promote`,
  `peer_tls_*`, and `codec: kvtc`) as well as unknown `shardiokv` keys.
