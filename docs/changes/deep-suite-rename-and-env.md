# Status: Deep-suite rename goldens and workstation test-environment fixes — 2026-12-21 (branch `fix/deep-suite-rename-and-env`)

Follow-up to ADR 0054 (`#486`) restoring green `scripts/ci-local.sh --deep`
execution across the workspace without changing production behavior or relaxing
any ownership, permission, or verification check:

- **LMCache environment key ordering** (`crates/keystone-adapters/tests/lmcache.rs`):
  updated `the_server_env_is_exactly_its_names_with_telemetry_off` to expect
  `BTreeMap`-sorted `["DO_NOT_TRACK", "KEYSTONE_ENGINE_LOG", "LMCACHE_TRACK_USAGE", "PATH"]`
  after the `KEYSTONE_ENGINE_LOG` rename.
- **Effective-configuration provenance fingerprints**
  (`crates/keystone-config/tests/fixtures/effective-{vllm-golden,sglang-golden,sglang-graphs-off-legacy}.json`
  and `crates/keystone-config/tests/{disk_tables,draft_model,group_member_weights}.rs`):
  re-pinned the `recipe_fingerprint` SHA-256 values to match `SettingSource::Default`
  serializing as `"keystone default"` (ADR 0054). Every pre-rename and post-rename
  fixture digest was verified directly against `Recipe` serialization; the TensorFold
  assertion in `disk_tables.rs` (which carries no default provenance entry) stayed
  unchanged. Fixing `effective-vllm-golden.json` also resolved
  `keystone-adapters --test vllm_frozen`, `keystone-config --test decisions`,
  `keystone-config --test effective`, `keystone-config --test effective_snapshot`,
  and `keystone-config --test extractions`.
- **MemberCommand canonical digest wire fixture**
  (`crates/keystone-protocol/tests/protocol_v2.rs`): updated bytes `62..94`
  (`payload_digest`) of `PLAIN_PROBE_BYTES` to `SHA-256(b"keystone/member-command/v1\0" || wire_without_digest)`;
  all surrounding protobuf wire bytes stayed identical.
- **Interactive-terminal and `umask 0002` + non-enumerable-NSS test hygiene**
  (`crates/keystone-cli/tests/{engine_exit,errors,harness_setup,harness_setup/cases,management_remote,role_config_env,role_shutdown}.rs`):
  - Passed `--json` explicitly when spawning roles with inherited `stderr` and
    parsing JSON ready banners (`engine_exit`, `management_remote`, and `t68` in
    `role_shutdown`) so they do not time out waiting for JSON when run from an
    interactive terminal (`ADR 0021`).
  - Set owner-only / non-group-writable permissions (`0o700` on private state
    and temporary homes; `0o755`/`0o644` on test-populated harness directories
    and files) so tests do not fail under `umask 0002` on hosts whose
    `/etc/nsswitch.conf` includes a directory service such as `sss`. Production
    ownership checks (`keystone-launchers`, `keystone-adapters::owner_only`,
    `keystone-cli::harness::storage`) are untouched.

Before this change, `scripts/ci-local.sh --deep` on `main` (`5435ab7a`) failed
16 integration targets (2 in `core`: `lmcache`, `vllm_frozen`; 14 in
`workspace`: 7 `keystone-config` targets, `protocol_v2`, and 6 `keystone-cli`
targets — 43 test failures total). After this change, `scripts/ci-local.sh --deep`
passed all 11 steps with 0 failures (`fmt`, `name`, `clippy`, `unit`: 2,617
passed / 5 ignored, `runtime`, `shellcheck`, `installer`, `changes`, `web`,
`core`: 2,521 passed / 0 failed, `workspace`: 3,116 passed / 0 failed / 5
ignored — 5,637 deep-suite tests passed, 0 failed).

CPU and Fake-engine tests are not live qualification. No live GPU check is owed
because production binaries and engine adapters are unchanged.

# Release note: none
