// ADR 0048: read-only start admission text views and exit codes.
pub mod admission_view;
// The version and build commit `keystone version` prints.
pub mod build_info;
// ADR 0045: local/Git registries and distributable model bundles.
pub mod bundle_setup;
pub mod bundles;
// ADR 0060: artifact-only cache installation and registration (`keystone cache`).
pub mod cache;
pub mod client;
// Owner decision 2026-09-25: the minimal deployment file as the CLI reads it.
mod client_journal;
pub mod deployment_file;
/// ADR 0046 P4: local grants and private desktop credential inputs.
pub mod desktop_grants;
/// ADR 0046 P2: cached desktop subscription, never a sampler.
pub mod desktop_watch;
pub mod detail;
pub mod device_inventory;
/// SPEC §4.2, §14 / T07: non-destructive `keystone doctor host` checks.
pub mod doctor;
/// ADR 0042: local advisory catalogs and explicit deployment generation.
pub mod drafters;
pub mod drain;
pub mod engine;
// Design §9: the inference authentication opt-out and its warning.
pub mod exposure;
pub mod grammar;
pub mod harness;
pub mod host_observation;
// Owner decision 2026-09-26: the role running on this machine, which client
// commands use without --config.
pub mod boot_gpu;
pub mod inference_keys;
pub mod local_role;
pub mod managed_runtime;
pub mod open_ui;
pub mod output;
pub mod policy_migration;
pub mod preflight;
// SPEC §6.3, ADR 0008: `keystone prune sources`.
pub mod prune;
pub mod remote_roles;
pub mod revoke;
// SPEC §§7.2, 13.2: a role reaps what it inherits and names its memory bound.
pub mod role_process;
pub mod role_text;
// ADR 0037 §§1, 8, 13: a role's tracing, its start warning and status line.
pub mod role_tracing;
pub mod roles;
// Owner decision 2026-09-25: the generic `--set` / `KEYSTONE_SET__…` overrides.
pub mod settings;
pub mod shutdown;
pub mod standalone_config;
// ADR 0018 §5: standalone's engine add, remove and list.
pub mod standalone_engines;
// Owner decision 2026-09-25: table output for record views.
pub mod table;
pub mod validate;
pub mod views;
