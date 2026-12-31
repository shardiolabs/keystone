//! Action-first CLI grammar: `keystone <action> <resource> [identifier] [options]`.
//!
//! Clap-derive backed parsing that maps onto the stable `Command` shape
//! consumed by the role wiring. `parse` accepts both `&str` arrays and
//! `&[OsString]` (argv including the program name).

use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CliError {
    #[error(transparent)]
    Clap(#[from] clap::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Subcommand)]
pub enum Role {
    Server,
    Host,
    Standalone,
}

/// Issue #360: only coordinator-owning roles have this state inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PreflightRole {
    Standalone,
    Server,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Subcommand)]
pub enum InitTarget {
    /// Write a starter server configuration.
    Server,
    /// Write a starter host configuration.
    Host,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleAction {
    Start,
    Park,
    Stop,
    Preinitialize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListResource {
    Hosts,
    Deployments,
    /// ADR 0018: every host's published runtime profiles, from the server.
    Engines,
}

/// ADR 0018 §1: `--deep-park` on `engine add`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum DeepParkChoice {
    Enabled,
    Disabled,
}

/// ADR 0018 §1: `--drift` on `engine add` (ADR 0008 `installation_drift`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum DriftChoice {
    #[default]
    Warn,
    Refuse,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resource {
    Host,
    Deployment,
    Config,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DesktopScope {
    Read,
    Operate,
    Manage,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DesktopTokenSource {
    File(PathBuf),
    Fd(i32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Start(Role),
    Init(InitTarget),
    InferenceKeys(KeyAction),
    Harness(crate::harness::Adapter, Box<crate::harness::Options>),
    /// Issue #360: local, strictly non-writing state compatibility inspection.
    Preflight {
        role: PreflightRole,
    },
    /// ADR 0040 §5: issue a one-time browser sign-in link.
    OpenUi {
        address: Option<String>,
    },
    /// ADR 0046 P1/P3/P5: compact cached-only desktop projection.
    DesktopStatus,
    /// ADR 0046 P2: one cancellable subscription for desktop clients.
    DesktopWatch {
        after: Option<String>,
    },
    /// ADR 0046 P4: an explicitly addressed desktop credential, never role state.
    DesktopRead {
        address: SocketAddr,
        source: DesktopTokenSource,
        watch: bool,
        after: Option<String>,
    },
    DesktopAuthorize {
        name: Option<String>,
        scope: DesktopScope,
        token_file: Option<PathBuf>,
        print_token: bool,
    },
    DesktopGrants,
    DesktopRevoke {
        name_or_id: Option<String>,
    },
    /// SPEC §4.1: a short-lived, single-use host invitation. ADR 0016: with
    /// `recover`, the invitation re-enrolls the revoked host `name` (its name
    /// or id) under its same identity instead of enrolling a new host.
    Invite {
        name: String,
        recover: bool,
    },
    /// SPEC §4.1: enroll this host with an invitation. ADR 0016: `recover`
    /// redeems a recovery invitation, keeping the host's state and journal.
    Join {
        join_file: PathBuf,
        recover: bool,
    },
    List {
        resource: ListResource,
    },
    Inspect {
        resource: Resource,
        id: Option<String>,
        effective: bool,
    },
    Doctor {
        host: String,
    },
    /// ADR 0048: read-only advance start admission query for one accepted deployment.
    CheckDeployment {
        deployment: String,
    },
    /// ADR 0048: read-only independent start admission query for every deployment.
    CheckDeployments,
    Deploy {
        file: Option<PathBuf>,
        url: Option<String>,
        sha256: Option<String>,
        yes: bool,
        activate: bool,
        wait: bool,
        /// SPEC §14: an update of an existing deployment names the revision it
        /// replaces (the management API's `expected_revision`).
        revision: Option<i64>,
        /// Owner rule 2026-09-25: `--hf-endpoint`, the endpoint an unpinned
        /// `hf:` reference is pinned against.
        hf_endpoint: Option<String>,
        /// ADR 0028 §2.1: `--engine-env K=V` entries, merged into the
        /// document's `engine_config.env` before submission.
        engine_env: Vec<(String, String)>,
    },
    Status {
        deployment: String,
        watch: bool,
    },
    /// ADR 0047: inspect a role's hold posture, waiting effects, surviving work,
    /// participating hosts, and snapshot fingerprint.
    RoleStatus(Role),
    /// ADR 0047: release waiting work on the target role (standalone, server,
    /// or local host), optionally verifying an exact snapshot fingerprint.
    Resume {
        snapshot: Option<String>,
        role: Option<Role>,
    },
    Lifecycle {
        action: LifecycleAction,
        deployment: String,
    },
    /// Owner decision Q7 (ADR 0013 as amended): `start instance` and `stop
    /// instance` act on one instance, named `<deployment>/<index>`.
    InstanceLifecycle {
        action: LifecycleAction,
        deployment: String,
        instance: u32,
    },
    /// SPEC §6.3 (W6, owner decision 2026-09-23): `delete deployment` removes
    /// the deployment and its routes after verified cleanup. `stop` first stops
    /// every instance and waits for that cleanup; without it the command is
    /// refused while anything is still held.
    Delete {
        deployment: String,
        stop: bool,
    },
    /// SPEC §14 / §15.3: offline validation of one configuration document.
    /// `host` is the host role document a deployment is resolved against.
    /// Owner decision 2026-09-25: `sets` are its `--set` overrides.
    Validate {
        file: PathBuf,
        hosts: Vec<PathBuf>,
        sets: Vec<String>,
    },
    /// SPEC §§1.2, 17: local advisory data, never automatic selection.
    ShowDrafters {
        file: PathBuf,
    },
    ValidateDrafters {
        file: PathBuf,
    },
    CompareDrafters {
        file: PathBuf,
        scope: Option<PathBuf>,
    },
    GenerateDeployment {
        catalog: PathBuf,
        entry: String,
        hosts: Vec<PathBuf>,
    },
    /// Owner decision 2026-09-25: the effective configuration of a role, each
    /// value with its source.
    ConfigShow {
        role: Option<Role>,
        sets: Vec<String>,
    },
    /// SPEC §4.3: explicit draining of a host's deployments, distinct from an
    /// ordinary role restart. `None` is the standalone role's embedded host.
    /// Owner decision 4 (2026-09-22): an offline host's drain returns at once
    /// with its Stops pending unless `wait` asks to wait for them.
    Drain {
        host: Option<String>,
        wait: bool,
    },
    /// SPEC §§4.1, 13.3: revoke an enrolled host's identity, by name or id.
    /// Its control session closes, it takes no new commands or placements,
    /// and dispatch to its engines closes; nothing it owns is released.
    Revoke {
        host: String,
    },
    /// SPEC §6.3, ADR 0008: remove materialized model sources in a host's
    /// model store that no deployment references. Host-side and explicit:
    /// without `apply` it only reports.
    PruneSources {
        host_config: PathBuf,
        apply: bool,
        referenced_file: Option<PathBuf>,
    },
    /// ADR 0018 §1: installations found on this machine; executes nothing.
    EngineDetect {
        paths: Vec<PathBuf>,
    },
    // ADR 0044 §3: preview and digest-bound confirmation are separate actions.
    EngineInstall {
        file: Option<PathBuf>,
        bundle: Option<String>,
        variant: Option<String>,
        preview: bool,
        host: Option<String>,
        confirm: Option<String>,
        yes: bool,
        /// `--python-version` and `--python-executable` of a local preview.
        python_version: Option<String>,
        python_executable: Option<PathBuf>,
    },
    EngineInstallStatus {
        operation: String,
        host: Option<String>,
    },
    EngineInstallCancel {
        operation: String,
        host: Option<String>,
    },
    EngineInstalls {
        host: Option<String>,
    },
    EngineUninstall {
        installation: String,
        host: Option<String>,
        confirm: Option<String>,
        yes: bool,
    },
    /// ADR 0018 §1: register an installation as a runtime profile.
    EngineAdd {
        path: Option<PathBuf>,
        name: Option<String>,
        deep_park: Option<DeepParkChoice>,
        drift: DriftChoice,
        args: Vec<String>,
        /// ADR 0014 §8: `security.approved_options` and `approved_paths`.
        approved_options: Vec<String>,
        approved_paths: Vec<PathBuf>,
        /// ADR 0028 §2.1: `--env K=V`, the profile's own engine environment.
        env: Vec<(String, String)>,
        /// ADR 0028 §2.1: `--approve-env GLOB`, `security.approved_env`.
        approved_env: Vec<String>,
        /// Spec §3, ADR 0014 §8: `--allow-remote-code`, `security.trust_remote_code`.
        allow_remote_code: bool,
    },
    /// ADR 0031 §1: register a custom engine from a host-approved manifest.
    /// Nothing is executed.
    EngineAddCustom {
        /// `--custom <executable>`.
        executable: PathBuf,
        /// `--name`, required (no default profile name).
        name: String,
        /// `--manifest <file>`, read once.
        manifest: PathBuf,
        /// Refused `capability_missing` when `enabled` (a custom engine
        /// cannot park); `disabled` is what is written anyway.
        deep_park: Option<DeepParkChoice>,
        /// `--drift`, written as `security.installation_drift`.
        drift: DriftChoice,
        /// ADR 0028 §2.1: `--env K=V`, the profile's own engine environment.
        env: Vec<(String, String)>,
        /// ADR 0028 §2.1: `--approve-env GLOB`, `security.approved_env`.
        approved_env: Vec<String>,
        /// ADR 0031 §8: `--yes`, the confirmation without a terminal.
        yes: bool,
    },
    /// ADR 0018 §1: this machine's runtime profiles.
    EngineList,
    /// ADR 0018 §4: remove a runtime profile, stopping its deployments with `drain`.
    EngineRemove {
        name: String,
        drain: bool,
        yes: bool,
    },
    /// ADR 0060 §1 / §4: artifact-only cache installation preview or confirmed
    /// install from a local `cache.yaml` or an imported bundle snapshot.
    CacheInstall {
        file: Option<PathBuf>,
        bundle: Option<String>,
        name: Option<String>,
        confirm: Option<String>,
    },
    /// ADR 0060 §1: measure and register an existing cache prefix in `caches.yaml`.
    CacheAdd {
        prefix: PathBuf,
        name: String,
        kind: String,
        version: Option<String>,
        daemon_bin: Option<PathBuf>,
        connector_dir: Option<PathBuf>,
        supports_memory_only_zdr: Option<bool>,
    },
    /// ADR 0060 §1: list registered and declared cache profiles on this machine.
    CacheList,
    /// ADR 0060 §1: show one cache profile with live drift inspection.
    CacheShow {
        name: String,
    },
    /// ADR 0060 §1: two-phase retirement and removal of a registered cache profile.
    CacheRemove {
        name: String,
        drain: bool,
    },
    /// ADR 0021, ADR 0014 §3, §8: the option and environment ownership table
    /// for an engine family, from the tables the checks read; executes
    /// nothing and reads no state.
    EngineFlags {
        engine: keystone_config::engine_policy::Engine,
        version: Option<String>,
    },
    RegistryAdd {
        source: String,
        name: String,
        reference: Option<String>,
        path: Option<String>,
    },
    RegistryRefresh {
        name: String,
    },
    RegistryList,
    RegistryRemove {
        name: String,
    },
    BundleList {
        registry: Option<String>,
    },
    BundleShow {
        selector: String,
    },
    BundleAdd {
        selector: String,
        reference: Option<String>,
        path: Option<String>,
        replace: bool,
    },
    BundlePlan {
        bundle_id: String,
        host: Option<String>,
        variant: Option<String>,
        engine: Option<String>,
        cache: Option<String>,
        no_cache: bool,
        name: Option<String>,
        activate: bool,
    },
    BundleDeploy {
        bundle_id: String,
        variant: String,
        host: Option<String>,
        engine: String,
        cache: Option<String>,
        no_cache: bool,
        confirm: String,
        name: Option<String>,
        activate: bool,
        wait: bool,
    },
    BundleRemove {
        bundle_id: String,
    },
    BundlePack {
        path: PathBuf,
        check: bool,
        cache_spec: Option<String>,
    },
    BundleSetup {
        selector: String,
        reference: Option<String>,
        path: Option<String>,
        host: Option<String>,
        variant: Option<String>,
        engine: Option<String>,
        name: Option<String>,
        replace: bool,
        activate: bool,
        wait: bool,
    },
    /// This build's version and the commit it was built from
    /// (`build_info`); `--version` prints the version line only.
    Version,
}

impl Command {
    pub fn label(&self) -> String {
        match self {
            Command::Start(role) => format!("start {role:?}").to_lowercase(),
            Command::Init(target) => format!("init {target:?}").to_lowercase(),
            Command::Preflight { .. } => "preflight".into(),
            Command::OpenUi { .. } => "open ui".into(),
            Command::DesktopStatus => "desktop status".into(),
            Command::DesktopWatch { .. } => "desktop status --watch".into(),
            Command::DesktopRead { watch: true, .. } => "desktop status --watch".into(),
            Command::DesktopRead { .. } => "desktop status".into(),
            Command::DesktopAuthorize { .. } => "desktop authorize".into(),
            Command::DesktopGrants => "desktop grants".into(),
            Command::DesktopRevoke { .. } => "desktop revoke".into(),
            Command::Harness(adapter, _) => adapter.name().into(),
            Command::InferenceKeys(action) => format!(
                "inference keys {}",
                match action {
                    KeyAction::Create { .. } => "create",
                    KeyAction::List => "list",
                    KeyAction::Revoke { .. } => "revoke",
                }
            ),
            Command::Invite { name, recover } => {
                format!(
                    "invite host {name}{}",
                    if *recover { " --recover" } else { "" }
                )
            }
            Command::Join { join_file, recover } => format!(
                "join host --join-file {}{}",
                join_file.display(),
                if *recover { " --recover" } else { "" }
            ),
            Command::List { resource } => format!("list {resource:?}").to_lowercase(),
            Command::Inspect {
                resource,
                id,
                effective,
            } => {
                let tail = if *effective { " --effective" } else { "" };
                match (resource, id) {
                    (Resource::Host, Some(id)) => format!("inspect host {id}"),
                    (Resource::Deployment, Some(id)) => format!("inspect deployment {id}"),
                    (Resource::Config, role) => match role {
                        Some(role) => format!("inspect config --role {role}{tail}"),
                        None => format!("inspect config{tail}"),
                    },
                    _ => "inspect".to_string(),
                }
            }
            Command::Doctor { host } => format!("doctor host {host}"),
            Command::CheckDeployment { deployment } => format!("check deployment {deployment}"),
            Command::CheckDeployments => "check deployments".to_string(),
            Command::Deploy { .. } => "deploy model".to_string(),
            Command::Status { deployment, watch } => {
                let tail = if *watch { " --watch" } else { "" };
                format!("status deployment {deployment}{tail}")
            }
            Command::RoleStatus(role) => format!("status {role:?}").to_lowercase(),
            Command::Resume { .. } => "resume".to_string(),
            Command::Lifecycle { action, deployment } => {
                let (action, resource) = match action {
                    LifecycleAction::Start => ("start", "deployment"),
                    LifecycleAction::Park => ("park", "deployment"),
                    LifecycleAction::Stop => ("stop", "deployment"),
                    LifecycleAction::Preinitialize => ("preinitialize", "deployment"),
                };
                format!("{action} {resource} {deployment}")
            }
            Command::InstanceLifecycle {
                action,
                deployment,
                instance,
            } => {
                let action = match action {
                    LifecycleAction::Start => "start",
                    _ => "stop",
                };
                format!("{action} instance {deployment}/{instance}")
            }
            Command::Delete { deployment, stop } => {
                let tail = if *stop { " --stop" } else { "" };
                format!("delete deployment {deployment}{tail}")
            }
            Command::Validate { file, .. } => format!("validate config --file {}", file.display()),
            Command::ShowDrafters { .. } => "show drafters".into(),
            Command::ValidateDrafters { .. } => "validate drafters".into(),
            Command::CompareDrafters { .. } => "compare drafters".into(),
            Command::GenerateDeployment { .. } => "generate deployment".into(),
            Command::ConfigShow { .. } => "config show".into(),
            Command::Drain {
                host: Some(host), ..
            } => format!("drain host {host}"),
            Command::Drain { host: None, .. } => "drain standalone".to_string(),
            Command::Revoke { host } => format!("revoke host {host}"),
            Command::PruneSources { apply, .. } => {
                format!("prune sources{}", if *apply { " --apply" } else { "" })
            }
            Command::EngineDetect { .. } => "engine detect".into(),
            Command::EngineInstall { .. } => "engine install".into(),
            Command::EngineInstallStatus { operation, .. } => {
                format!("engine install status {operation}")
            }
            Command::EngineInstallCancel { operation, .. } => {
                format!("engine install cancel {operation}")
            }
            Command::EngineInstalls { .. } => "engine installs".into(),
            Command::EngineUninstall { installation, .. } => {
                format!("engine uninstall {installation}")
            }
            Command::EngineAdd { .. } | Command::EngineAddCustom { .. } => "engine add".into(),
            Command::EngineList => "engine list".into(),
            Command::EngineRemove { name, .. } => format!("engine remove {name}"),
            Command::CacheInstall { .. } => "cache install".into(),
            Command::CacheAdd { name, .. } => format!("cache add {name}"),
            Command::CacheList => "cache list".into(),
            Command::CacheShow { name } => format!("cache show {name}"),
            Command::CacheRemove { name, .. } => format!("cache remove {name}"),
            Command::EngineFlags { engine, .. } => format!("engine flags {}", engine.name()),
            Command::RegistryAdd { name, .. } => format!("registry add {name}"),
            Command::RegistryRefresh { name } => format!("registry refresh {name}"),
            Command::RegistryList => "registry list".into(),
            Command::RegistryRemove { name } => format!("registry remove {name}"),
            Command::BundleList { .. } => "bundle list".into(),
            Command::BundleShow { selector } => format!("bundle show {selector}"),
            Command::BundleAdd { selector, .. } => format!("bundle add {selector}"),
            Command::BundlePlan { bundle_id, .. } => format!("bundle plan {bundle_id}"),
            Command::BundleDeploy { bundle_id, .. } => format!("bundle deploy {bundle_id}"),
            Command::BundleRemove { bundle_id } => format!("bundle remove {bundle_id}"),
            Command::BundlePack { path, .. } => format!("bundle pack {}", path.display()),
            Command::BundleSetup { selector, .. } => format!("bundle setup {selector}"),
            Command::Version => "version".into(),
        }
    }
}

#[derive(Parser)]
#[command(
    name = "keystone",
    version,
    about = "Run vLLM, SGLang, TensorFold and llama.cpp models on your own GPUs",
    disable_help_subcommand = true
)]
struct Cli {
    /// The role document (server, host or standalone). Wins over
    /// KEYSTONE_CONFIG; without either, a command uses the role running on this
    /// machine.
    #[arg(long, global = true, value_name = "FILE")]
    config: Option<PathBuf>,
    /// Where `init` and `invite` write their file. `--output json` also
    /// prints JSON results, as `--format json` does.
    #[arg(long, global = true, value_name = "TARGET")]
    output: Option<String>,
    /// How results print: `text` (the default: tables and summaries) or
    /// `json`. A role (`start server|host|standalone`) prints JSON lines when
    /// its output is not a terminal, unless this option says otherwise.
    #[arg(long, global = true, value_name = "FORMAT",
          value_parser = clap::builder::PossibleValuesParser::new([
              clap::builder::PossibleValue::new("text"),
              clap::builder::PossibleValue::new("json"),
              clap::builder::PossibleValue::new("table").hide(true),
          ]))]
    format: Option<String>,
    /// Short for `--format json`.
    #[arg(long, global = true, conflicts_with = "format")]
    json: bool,
    /// A ULID that names this change. Running the command again with the
    /// same id continues the same change instead of starting a new one.
    #[arg(long, global = true, value_name = "ID")]
    request_id: Option<String>,
    /// The state root: where implicit role documents, standalone state and
    /// client credentials live. Wins over KEYSTONE_STATE_DIR (default
    /// $XDG_STATE_HOME/keystone, else ~/.local/state/keystone).
    #[arg(long, global = true, value_name = "DIR")]
    state_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: CliCommand,
}

// Parsed once per process; the role starts carry every setting flag, and
// boxing a clap subcommand buys nothing here.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
enum CliCommand {
    /// Configure Pi's Keystone provider without starting Pi.
    Pi(crate::harness::Options),
    /// Configure omp's Keystone provider without starting omp.
    Omp(crate::harness::Options),
    /// Configure OpenCode's Keystone provider without starting OpenCode.
    Opencode(crate::harness::Options),
    /// Inspect state compatibility without writes, ownership, or engine execution.
    Preflight {
        #[arg(long, value_enum)]
        role: PreflightRole,
        #[command(flatten)]
        overrides: SetArgs,
    },
    /// Start the server, a host, standalone, or a deployment.
    Start {
        #[command(subcommand)]
        target: StartTarget,
    },
    /// Write a starter configuration file for a server or a host.
    Init {
        #[command(subcommand)]
        target: InitTarget,
    },
    /// Print a one-time sign-in link and QR code for the web UI.
    Open {
        #[command(subcommand)]
        target: OpenTarget,
    },
    /// Read compact, cached desktop state without sampling hardware.
    Desktop {
        #[command(subcommand)]
        target: DesktopTarget,
    },
    /// Create a single-use invitation file that lets a GPU machine join the
    /// server. With `--recover`, let a revoked host rejoin as itself.
    Invite {
        resource: HostWord,
        /// The host: a new host's name, or with `--recover` a revoked host's
        /// name or id. The same as `--name`.
        #[arg(conflicts_with = "name", required_unless_present = "name")]
        host: Option<String>,
        /// The host's name (instead of the positional argument).
        #[arg(long)]
        name: Option<String>,
        /// Create a recovery invitation for a revoked host.
        #[arg(long)]
        recover: bool,
    },
    /// Join this machine to a server with an invitation file. With
    /// `--recover`, rejoin a revoked host as itself; its state is kept.
    Join {
        resource: HostWord,
        /// The invitation file from `keystone invite host`.
        #[arg(long)]
        join_file: PathBuf,
        /// Redeem a recovery invitation.
        #[arg(long)]
        recover: bool,
        // Final review I8: the host document's `--set` overrides, as
        // `start host` applies them, so both find the same identity.
        #[command(flatten)]
        overrides: SetArgs,
    },
    /// List hosts, deployments or engines as a table.
    List {
        #[command(subcommand)]
        resource: ListArgs,
    },
    /// Print the full JSON record of a host or a deployment.
    Inspect {
        #[command(subcommand)]
        resource: InspectArgs,
    },
    /// Run non-destructive readiness and health checks on a host.
    Doctor {
        resource: HostWord,
        /// A host, by name or id.
        host: String,
    },
    /// Check whether accepted deployments can start now, without changing anything.
    Check {
        #[command(subcommand)]
        resource: CheckArgs,
    },
    /// Create a deployment from a YAML file, or update one.
    Deploy {
        #[command(subcommand)]
        resource: DeployArgs,
    },
    /// Show a deployment's state and its instances, or a role's held-start state.
    Status {
        #[command(subcommand)]
        resource: StatusArgs,
    },
    /// Release waiting work on a role started with `--hold`.
    Resume {
        /// Require the current held-start snapshot fingerprint to match before releasing anything.
        #[arg(long, value_name = "FINGERPRINT")]
        snapshot: Option<String>,
        /// Target role when ambiguous (`standalone`, `server`, or `host`).
        #[arg(long, value_name = "ROLE", value_parser = parse_role)]
        role: Option<Role>,
    },
    /// Park a deployment: free its GPU memory and keep it ready to wake. The
    /// next request for it wakes it.
    #[command(group(clap::ArgGroup::new("token_source").args(["token_file", "token_fd"]).multiple(false)))]
    Park {
        resource: DeploymentWord,
        /// A deployment, by name or id.
        deployment: String,
        #[command(flatten)]
        desktop: DesktopActionArgs,
    },
    /// Stop a deployment's engines, or one instance. The deployment is kept.
    Stop {
        #[command(subcommand)]
        target: StopTarget,
    },
    /// Start a deployment, check it answers, then park it, so its first
    /// request only has to wake it.
    Preinitialize {
        resource: DeploymentWord,
        /// A deployment, by name or id.
        deployment: String,
    },
    /// Delete a deployment and its routes once its engines are confirmed
    /// stopped. Model files and caches on hosts are never touched.
    Delete {
        #[command(subcommand)]
        resource: DeleteArgs,
    },
    /// Check a configuration file without starting anything.
    Validate {
        #[command(subcommand)]
        resource: ValidateArgs,
    },
    /// Read a local advisory catalog; never choose a drafter automatically.
    Show {
        #[command(subcommand)]
        resource: ShowArgs,
    },
    /// Compare only measured drafter scopes, retaining unknown observations.
    Compare {
        #[command(subcommand)]
        resource: CompareArgs,
    },
    /// Print an explicit deployment after ordinary offline host validation.
    Generate {
        #[command(subcommand)]
        resource: GenerateArgs,
    },
    /// Show the settings a role would run with and where each came from.
    Config {
        #[command(subcommand)]
        action: ConfigArgs,
    },
    /// Stop every engine on a host and keep its deployments; they start again
    /// when a request needs them. Stopping the keystone service does not do this.
    Drain {
        #[command(subcommand)]
        resource: DrainArgs,
    },
    /// Disconnect a host for good. Its keystone process exits with code 14; its
    /// engines keep running but get no more requests, and their GPU memory
    /// stays counted as used. Bring it back with `invite host --recover` and
    /// `join host --recover`.
    Revoke {
        #[command(subcommand)]
        resource: RevokeArgs,
    },
    /// Remove downloaded model copies that no deployment uses from this
    /// machine's model store. Deleting a deployment never does this.
    Prune {
        #[command(subcommand)]
        resource: PruneArgs,
    },
    /// Manage client access to the inference endpoint.
    Inference {
        #[command(subcommand)]
        resource: InferenceArgs,
    },
    /// Inspect installation plans or register, list and remove existing engines
    /// on this machine. Registration creates runtime profiles deployments can name.
    Engine {
        #[command(subcommand)]
        action: EngineArgs,
    },
    /// Install, register, inspect, and remove decoupled external KV caches
    /// (`caches.yaml`).
    Cache {
        #[command(subcommand)]
        action: CacheArgs,
    },
    /// Manage local or Git bundle registries.
    Registry {
        #[command(subcommand)]
        action: RegistryArgs,
    },
    /// Discover, import, plan, and deploy model bundles.
    Bundle {
        #[command(subcommand)]
        action: BundleArgs,
    },
    /// Print this build's version and, for a release build, the commit it was
    /// built from. `--version` prints the version line only.
    Version,
}

/// ADR 0046: grant secrets have only private file/descriptor sources.
#[derive(Debug, Clone, PartialEq, Eq, Default, clap::Args)]
struct DesktopActionArgs {
    /// Use a desktop grant at this loopback address. Grant mode refuses custom
    /// request identities, waiting, eviction and initialization overrides.
    #[arg(long, value_name = "IP:PORT", value_parser = parse_desktop_address, requires = "token_source")]
    address: Option<SocketAddr>,
    #[arg(long, value_name = "PATH", requires = "address")]
    token_file: Option<PathBuf>,
    #[arg(long, value_name = "FD", value_parser = clap::value_parser!(i32).range(0..), requires = "address")]
    token_fd: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
enum DesktopTarget {
    /// Show cached hosts, memory domains and deployments.
    #[command(group(clap::ArgGroup::new("token_source").args(["token_file", "token_fd"]).multiple(false)))]
    Status {
        /// Follow cached status changes until interrupted or stdout closes.
        #[arg(long)]
        watch: bool,
        /// Resume event continuity after this cursor (still reads a snapshot first).
        #[arg(long, requires = "watch")]
        after: Option<String>,
        /// Connect directly without reading role state or the admin credential.
        #[arg(long, value_name = "IP:PORT", value_parser = parse_desktop_address, requires = "token_source")]
        address: Option<SocketAddr>,
        /// Read a private desktop-user-owned token file.
        #[arg(long, value_name = "PATH", requires = "address")]
        token_file: Option<PathBuf>,
        /// Read the token from a private inherited descriptor, never argv or environment.
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(i32).range(0..), requires = "address")]
        token_fd: Option<i32>,
    },
    /// Issue a local desktop grant using the existing admin credential.
    Authorize {
        #[arg(long)]
        name: Option<String>,
        #[arg(long, value_enum)]
        scope: DesktopScope,
        /// Exclusively create a private token file; print metadata only. Without it the token is
        /// printed once, and only to a terminal unless --print-token says otherwise.
        #[arg(long, value_name = "PATH")]
        token_file: Option<PathBuf>,
        /// Print the token to stdout even when stdout is not a terminal (a pipe or a file, which
        /// may end up in logs or history). Not with --token-file.
        #[arg(long, conflicts_with = "token_file")]
        print_token: bool,
    },
    /// List desktop grant metadata, never tokens or digests.
    Grants,
    /// Revoke one desktop grant by name or ID, or every grant with --all.
    Revoke {
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        name_or_id: Option<String>,
        #[arg(long)]
        all: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
enum InferenceArgs {
    /// Create, list and revoke named inference keys on this role.
    Keys {
        #[command(subcommand)]
        action: KeyAction,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum KeyAction {
    /// Show a new key once, on a terminal or in a new private file.
    Create {
        name: String,
        #[arg(long, value_name = "PATH")]
        key_file: Option<PathBuf>,
    },
    /// Show active names, stable IDs and creation times, never secrets.
    List,
    /// Stop accepting new requests with this key.
    Revoke {
        #[arg(value_name = "NAME_OR_ID")]
        selector: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
enum RegistryArgs {
    /// Add an unsigned local directory or Git repository registry.
    Add {
        /// A local directory path or an HTTPS/SSH Git repository URL.
        source: String,
        /// The owner-selected name for this registry.
        #[arg(long)]
        name: String,
        /// Branch, tag, or commit to pin when adding a Git registry.
        #[arg(long = "ref", value_name = "REF")]
        reference: Option<String>,
        /// Subdirectory inside the local directory or Git repository to scan for bundles.
        #[arg(long, value_name = "PATH")]
        path: Option<String>,
    },
    /// Explicitly refresh a registry pin or local directory listing.
    Refresh {
        /// Registry name to refresh.
        name: String,
    },
    /// List configured registries and their pin or scan status.
    List,
    /// Remove a registry's discovery registration without deleting imported bundles.
    Remove {
        /// Registry name to remove.
        name: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
enum BundleArgs {
    /// List imported bundles and bundles discovered in configured registries.
    List {
        /// Show bundles from this configured registry only.
        #[arg(long)]
        registry: Option<String>,
    },
    /// Show a bundle's requirements, provenance, and unsigned status without importing it.
    Show {
        /// Either `REGISTRY/BUNDLE_ID` or an imported `BUNDLE_ID`.
        selector: String,
    },
    /// Import a bundle into an immutable local snapshot without installing or deploying.
    Add {
        /// `REGISTRY/BUNDLE_ID`, an HTTPS/SSH Git URL, or an explicit `./` or `/` local path.
        selector: String,
        /// Git branch, tag, or commit (for Git URL selectors).
        #[arg(long = "ref", value_name = "REF")]
        reference: Option<String>,
        /// Subdirectory inside the Git repository (for Git URL selectors).
        #[arg(long, value_name = "PATH")]
        path: Option<String>,
        /// Explicitly replace an already-imported bundle with the same ID.
        #[arg(long)]
        replace: bool,
    },
    /// Compute a read-only plan, fit check, and confirmation digest from a retained snapshot.
    Plan {
        /// Imported bundle ID.
        bundle_id: String,
        /// Target host name or ID (defaults to standalone).
        #[arg(long)]
        host: Option<String>,
        /// Variant ID (required when the bundle defines more than one variant).
        #[arg(long)]
        variant: Option<String>,
        /// Explicit registered engine profile name on the target host.
        #[arg(long)]
        engine: Option<String>,
        /// Explicit registered cache profile name on the target host.
        #[arg(long, conflicts_with = "no_cache")]
        cache: Option<String>,
        /// Disable external KV caching for this bundle deployment.
        #[arg(long, conflicts_with = "cache")]
        no_cache: bool,
        /// Optional deployment name override.
        #[arg(long)]
        name: Option<String>,
        /// Compute the confirmation digest for a deploy with `--activate`.
        #[arg(long)]
        activate: bool,
    },
    /// Create an ordinary managed deployment from a verified bundle snapshot.
    Deploy {
        /// Imported bundle ID.
        bundle_id: String,
        /// Managed variant ID to deploy.
        #[arg(long)]
        variant: String,
        /// Target host name or ID (defaults to standalone).
        #[arg(long)]
        host: Option<String>,
        /// Registered engine profile name on the target host.
        #[arg(long)]
        engine: String,
        /// Registered cache profile name on the target host.
        #[arg(long, conflicts_with = "no_cache")]
        cache: Option<String>,
        /// Disable external KV caching for this bundle deployment.
        #[arg(long, conflicts_with = "cache")]
        no_cache: bool,
        /// Complete `sha256:` confirmation digest from `keystone bundle plan`.
        #[arg(long, value_name = "DIGEST")]
        confirm: String,
        /// Optional deployment name override.
        #[arg(long)]
        name: Option<String>,
        /// Start the deployment after creating it.
        #[arg(long)]
        activate: bool,
        /// Wait for activation to settle (requires `--activate`).
        #[arg(long, requires = "activate")]
        wait: bool,
    },
    /// Remove imported bundle metadata and unreferenced snapshot files only.
    Remove {
        /// Imported bundle ID to remove.
        bundle_id: String,
    },
    /// Generate or verify `content.json` and validate a local bundle directory.
    Pack {
        /// Local bundle directory containing `bundle.yaml` (defaults to `.`).
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Verify `content.json` and bundle contents without writing any files.
        #[arg(long)]
        check: bool,
        /// Relative path to an artifact-only `cache.yaml` inside the bundle directory
        /// (upgrades `bundle.yaml` to `schema_version: 2` when not using `--check`).
        #[arg(long, value_name = "PATH")]
        cache_spec: Option<String>,
    },
    /// Interactively guide bundle import, planning, optional engine setup, and deployment.
    Setup {
        /// `REGISTRY/BUNDLE_ID`, an HTTPS/SSH Git URL, an explicit `./` or `/` local path,
        /// or an already-imported `BUNDLE_ID`.
        selector: String,
        /// Git branch, tag, or commit (for Git URL selectors).
        #[arg(long = "ref", value_name = "REF")]
        reference: Option<String>,
        /// Subdirectory inside the Git repository (for Git URL selectors).
        #[arg(long, value_name = "PATH")]
        path: Option<String>,
        /// Target host name or ID (defaults to standalone).
        #[arg(long)]
        host: Option<String>,
        /// Variant ID (prompted interactively when the bundle defines more than one).
        #[arg(long)]
        variant: Option<String>,
        /// Registered engine profile name on the target host.
        #[arg(long)]
        engine: Option<String>,
        /// Optional deployment name override.
        #[arg(long)]
        name: Option<String>,
        /// Replace an already-imported bundle snapshot with the same ID.
        #[arg(long)]
        replace: bool,
        /// Start the deployment after creating it.
        #[arg(long)]
        activate: bool,
        /// Wait for activation to settle (requires `--activate`).
        #[arg(long, requires = "activate")]
        wait: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
enum CacheArgs {
    /// Preview or confirm an artifact-only `cache.yaml` installation (no build scripts).
    Install {
        /// Path to a local `cache.yaml` specification file (mutually exclusive with `--bundle`).
        #[arg(
            value_name = "FILE",
            required_unless_present = "bundle",
            conflicts_with = "bundle"
        )]
        file: Option<PathBuf>,
        /// Imported bundle ID whose retained `cache.yaml` spec to install.
        #[arg(
            long,
            value_name = "BUNDLE_ID",
            required_unless_present = "file",
            conflicts_with = "file"
        )]
        bundle: Option<String>,
        /// Registered cache profile name (defaults to `<kind>-<version>`).
        #[arg(long)]
        name: Option<String>,
        /// Confirmation digest printed by the read-only preview (`sha256:...`).
        #[arg(long)]
        confirm: Option<String>,
    },
    /// Measure and register an existing cache prefix in `caches.yaml`.
    Add {
        /// Path to the cache prefix directory (containing `bin/` and `connector/`).
        prefix: PathBuf,
        /// Profile name deployments reference under `cache.profile`.
        #[arg(long)]
        name: String,
        /// Cache backend kind (currently `shardiokv`).
        #[arg(long, default_value = "shardiokv")]
        kind: String,
        /// Explicit cache version string (inferred from install receipt or `--version` if omitted).
        #[arg(long)]
        version: Option<String>,
        /// Override path to the daemon binary (defaults to `<prefix>/bin/shardiokv`, falling back to `shardiokv-daemon`).
        #[arg(long)]
        daemon_bin: Option<PathBuf>,
        /// Override path to the pure-Python connector directory (defaults to `<prefix>/connector`).
        #[arg(long)]
        connector_dir: Option<PathBuf>,
        /// Attest whether this installation supports `--retention memory-only` ZDR mode.
        #[arg(long)]
        supports_memory_only_zdr: Option<bool>,
    },
    /// List registered and declared cache profiles on this machine.
    List,
    /// Show one cache profile and verify its live fingerprint against the registered one.
    Show {
        /// The cache profile name.
        name: String,
    },
    /// Remove a registered cache profile (two-phase retirement when the role is running).
    Remove {
        /// The cache profile name.
        name: String,
        /// Stop deployments on this machine that use the cache profile first.
        #[arg(long)]
        drain: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
enum EngineArgs {
    /// List vLLM, SGLang, TensorFold and llama.cpp installations on this machine (reads
    /// metadata only).
    Detect {
        /// Also scan this directory (repeatable).
        #[arg(long = "path")]
        paths: Vec<PathBuf>,
    },
    /// Preview an installation, or confirm a previously reviewed plan.
    #[command(subcommand_negates_reqs = true, args_conflicts_with_subcommands = true)]
    Install {
        #[command(subcommand)]
        action: Option<InstallAction>,
        /// The engine installation specification file.
        #[arg(
            long,
            value_name = "FILE",
            conflicts_with = "bundle",
            required_unless_present = "bundle"
        )]
        file: Option<PathBuf>,
        /// An imported bundle ID whose verified engine specification will be installed.
        #[arg(
            long,
            value_name = "BUNDLE_ID",
            conflicts_with_all = ["file", "preview", "python_version", "python_executable"],
            required_unless_present = "file"
        )]
        bundle: Option<String>,
        /// The variant inside `--bundle` when the bundle defines more than one.
        #[arg(
            long,
            value_name = "VARIANT",
            requires = "bundle",
            conflicts_with = "file"
        )]
        variant: Option<String>,
        /// Inert local preview; with --host, preview on the selected role.
        #[arg(long, conflicts_with = "confirm")]
        preview: bool,
        #[arg(long)]
        host: Option<String>,
        /// Digest from the previously reviewed host plan.
        #[arg(long, value_name = "DIGEST")]
        confirm: Option<String>,
        /// Confirm without a terminal; always requires --confirm.
        #[arg(long)]
        yes: bool,
        /// The exact Python version of a local --preview, such as 3.12.13.
        /// Wins over KEYSTONE_INSTALL_PYTHON_VERSION.
        #[arg(long, value_name = "VERSION", requires = "preview", conflicts_with_all = ["host", "confirm"])]
        python_version: Option<String>,
        /// The absolute path of that interpreter, for a local --preview.
        /// Wins over KEYSTONE_INSTALL_PYTHON_EXECUTABLE.
        #[arg(long, value_name = "PATH", requires = "preview", conflicts_with_all = ["host", "confirm"])]
        python_executable: Option<PathBuf>,
    },
    /// List managed installation receipts and jobs.
    Installs {
        #[arg(long)]
        host: Option<String>,
    },
    /// Preview receipt-owned removal, then confirm its digest separately.
    Uninstall {
        installation: String,
        #[arg(long)]
        host: Option<String>,
        #[arg(long, value_name = "DIGEST")]
        confirm: Option<String>,
        #[arg(long)]
        yes: bool,
    },
    /// Register an installation as a runtime profile and publish it.
    Add {
        /// A venv directory, its bin/vllm, bin/tensorfold or bin/python3; a llama-server
        /// binary or the directory holding it; or a TensorFold native release: its
        /// bin/tensorfold-native, its bin directory or the release directory. Omit to
        /// pick interactively.
        #[arg(conflicts_with = "custom")]
        path: Option<PathBuf>,
        /// A custom engine: the program to run, started with the arguments
        /// its --manifest states. Needs --name and --manifest; nothing is
        /// executed when it is registered.
        #[arg(long, value_name = "EXECUTABLE", requires_all = ["name", "manifest"])]
        custom: Option<PathBuf>,
        /// A custom engine's manifest (YAML, at most 64 KiB): its API, the
        /// argument template and the optional health path and idle signal.
        /// Read once and copied into the profile.
        #[arg(long, value_name = "FILE", requires = "custom")]
        manifest: Option<PathBuf>,
        /// Register a custom engine without asking (needed without a terminal).
        #[arg(long, requires = "custom")]
        yes: bool,
        /// The profile name (default: the engine's name; required with
        /// --custom).
        #[arg(long)]
        name: Option<String>,
        /// Record deep parking enabled or disabled (default: enabled unless
        /// the capability probe reports it missing).
        #[arg(long, value_enum)]
        deep_park: Option<DeepParkChoice>,
        /// What a launch does when the installation changed since registration.
        #[arg(long, value_enum, default_value_t = DriftChoice::Warn)]
        drift: DriftChoice,
        /// An engine argument added to every launch with this profile
        /// (repeatable; not with --custom).
        #[arg(long = "arg", allow_hyphen_values = true, conflicts_with = "custom")]
        args: Vec<String>,
        /// A security-sensitive engine option deployments may pass in
        /// engine_config.extra_args, such as --drafter (repeatable). Written as
        /// security.approved_options. Not with --custom.
        #[arg(
            long = "approve-option",
            value_name = "OPTION",
            allow_hyphen_values = true,
            conflicts_with = "custom"
        )]
        approved_options: Vec<String>,
        /// A directory an approved path option may name, such as a drafter's
        /// parent directory (repeatable, absolute). Written as
        /// security.approved_paths. Not with --custom.
        #[arg(long = "approve-path", value_name = "DIR", conflicts_with = "custom")]
        approved_paths: Vec<PathBuf>,
        /// An engine environment variable every launch with this profile sets
        /// (repeatable). Also read from KEYSTONE_ENGINE_ADD_ENV (`K=V;K=V`); a
        /// flag wins over it. Shown in status; not secret storage.
        #[arg(long = "env", value_name = "K=V", value_parser = parse_env_flag)]
        env: Vec<(String, String)>,
        /// A name, or a name ending in `*`, deployments may set in
        /// engine_config.env, such as MBX_* (repeatable). Written as
        /// security.approved_env. Also read from KEYSTONE_APPROVE_ENV
        /// (`GLOB;GLOB`), used only when no --approve-env is given.
        #[arg(long = "approve-env", value_name = "GLOB")]
        approved_env: Vec<String>,
        /// Let deployments set engine_config.trust_remote_code: true, which
        /// runs the Python a checkpoint ships with (vLLM and SGLang only).
        /// Written as security.trust_remote_code. Not with --custom.
        #[arg(long, conflicts_with = "custom")]
        allow_remote_code: bool,
    },
    /// This machine's runtime profiles and whether the server accepted them.
    List,
    /// Remove a runtime profile.
    Remove {
        /// The profile name.
        name: String,
        /// Stop the deployments on this machine that use it first.
        #[arg(long)]
        drain: bool,
        /// Accepted for compatibility; removal does not ask for confirmation.
        #[arg(long)]
        yes: bool,
    },
    /// Print which engine options and environment variables Keystone owns,
    /// reserves, gates behind an approval, or passes unchanged, and why.
    Flags {
        /// The engine family: vllm, sglang, tensorfold or llamacpp.
        #[arg(value_parser = parse_engine_family)]
        family: keystone_config::engine_policy::Engine,
        /// The engine version the table is read for; recorded in the output.
        #[arg(long, value_name = "V")]
        version: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
enum InstallAction {
    /// Inspect the same durable operation without starting another build.
    Status {
        operation: String,
        #[arg(long)]
        host: Option<String>,
    },
    /// Request cancellation of an owned installation worker.
    Cancel {
        operation: String,
        #[arg(long)]
        host: Option<String>,
    },
}

fn parse_engine_family(value: &str) -> Result<keystone_config::engine_policy::Engine, String> {
    keystone_config::engine_policy::Engine::from_name(value).ok_or_else(|| {
        let names: Vec<&str> = keystone_config::engine_policy::Engine::ALL
            .iter()
            .map(|engine| engine.name())
            .collect();
        format!(
            "unknown engine family `{value}`; one of {}",
            names.join(", ")
        )
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
enum PruneArgs {
    /// List the copies under `<model store>/sources` that no deployment
    /// uses; remove them with `--apply`. A download in progress is never
    /// touched.
    Sources {
        /// The host document naming the model store to prune.
        #[arg(long, value_name = "FILE")]
        host_config: PathBuf,
        /// Remove the unreferenced copies instead of listing them.
        #[arg(long)]
        apply: bool,
        /// The server's `GET /management/v1/model-sources` answer, saved to a
        /// file, for a host that cannot reach the management API itself.
        #[arg(long, value_name = "FILE")]
        referenced_file: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
enum RevokeArgs {
    /// Revoke a host. Revoking it again changes nothing.
    Host {
        /// A host, by name or id.
        host: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
enum DeleteArgs {
    /// Delete a deployment. Refused while any of its engines may still be
    /// running or starting, unless `--stop` is given.
    #[command(group(clap::ArgGroup::new("token_source").args(["token_file", "token_fd"]).multiple(false)))]
    Deployment {
        /// A deployment, by name or id.
        deployment: String,
        /// Stop it first, wait until its engines are confirmed gone, then
        /// delete. If that cannot be confirmed yet it reports `pending`; run
        /// it again with the same `--request-id` to continue.
        #[arg(long)]
        stop: bool,
        #[command(flatten)]
        desktop: DesktopActionArgs,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
enum DrainArgs {
    /// Drain a host through the server.
    Host {
        /// A host, by name or id.
        host: String,
        /// For an offline host, wait until it reconnects and its engines stop,
        /// instead of returning at once.
        #[arg(long)]
        wait: bool,
    },
    /// Drain the engines of the standalone instance on this machine.
    Standalone,
}

/// Owner rule 2026-09-25 (SPEC §15.2): the settings of a role that runs
/// engines, on `start host` and `start standalone`. Each wins over its
/// environment variable, which wins over the YAML document, which wins over
/// the default (`docs/operations/configuration.md`).
#[derive(Debug, Clone, PartialEq, Eq, Default, clap::Args)]
struct RoleSettingsArgs {
    /// The models directory a relative model path resolves under for this
    /// run (default ~/models). Wins over KEYSTONE_MODELS_ROOT and
    /// model_store.path.
    #[arg(long, value_name = "DIR", value_parser = parse_models_root)]
    models_root: Option<PathBuf>,
    /// Allow or disable Hugging Face and HTTP model downloads for this
    /// run (default allowed). Wins over KEYSTONE_MODEL_SOURCES and
    /// model_sources in the document.
    #[arg(long, value_name = "allowed|disabled", value_parser = parse_model_sources)]
    model_sources: Option<keystone_config::model_source::SourceSwitch>,
    /// The most bytes downloaded models may take (default 500GiB). Wins
    /// over KEYSTONE_MODEL_SOURCES_MAX and model_sources.max_bytes.
    #[arg(long, value_name = "SIZE", value_parser = parse_model_sources_max)]
    model_sources_max: Option<String>,
    /// The directory downloads are kept under (default: the models
    /// directory). Wins over KEYSTONE_MODEL_SOURCES_PATH and model_sources.path.
    #[arg(long, value_name = "DIR", value_parser = parse_model_sources_path)]
    model_sources_path: Option<PathBuf>,
    /// The Hugging Face endpoint downloads use (https://, default
    /// https://huggingface.co). Wins over KEYSTONE_HF_ENDPOINT, HF_ENDPOINT and
    /// model_sources.huggingface_endpoint.
    #[arg(long, value_name = "URL", value_parser = parse_hf_endpoint)]
    hf_endpoint: Option<String>,
    /// Allow plain http:// URLs for HTTP model downloads on this run
    /// (default disabled; the download is still checked against its
    /// sha256). Wins over KEYSTONE_MODEL_SOURCES_PLAIN_HTTP and
    /// model_sources.plain_http.
    #[arg(
        long,
        value_name = "allowed|disabled",
        value_parser = parse_model_sources_plain_http
    )]
    model_sources_plain_http: Option<keystone_config::model_source::SourceSwitch>,
    /// Trust a local checkpoint's declared canonical content_fingerprint
    /// without hashing it in full, `true` or `false` (default). Wins over
    /// KEYSTONE_TRUST_DECLARED_DIGEST and checkpoints.trust_declared_digest.
    #[arg(long, value_name = "true|false", value_parser = parse_trust_declared_digest)]
    trust_declared_digest: Option<bool>,
    /// The exact Python version `engine install` jobs build python_wheel
    /// installations with, such as 3.12.13 (default none). Wins over
    /// KEYSTONE_INSTALL_PYTHON_VERSION and engine_install.python.version.
    #[arg(long, value_name = "VERSION")]
    install_python_version: Option<String>,
    /// The absolute path of that interpreter. Wins over
    /// KEYSTONE_INSTALL_PYTHON_EXECUTABLE and engine_install.python.executable.
    #[arg(long, value_name = "PATH")]
    install_python_executable: Option<PathBuf>,
    /// The directories `engine install` jobs search for host build tools, a
    /// `:`-separated list (default /usr/bin:/bin). Wins over
    /// KEYSTONE_INSTALL_TOOL_DIRECTORIES and engine_install.tool_directories.
    #[arg(long, value_name = "DIR[:DIR...]")]
    install_tool_directories: Option<String>,
    /// The vLLM executable this role runs as its `local` profile. Wins over
    /// KEYSTONE_VLLM_BIN and local_engine.vllm.
    #[arg(long, value_name = "PATH", value_parser = parse_engine_path)]
    vllm_bin: Option<PathBuf>,
    /// The SGLang interpreter this role runs as its `local` profile. Wins
    /// over KEYSTONE_SGLANG_BIN and local_engine.sglang.
    #[arg(long, value_name = "PATH", value_parser = parse_engine_path)]
    sglang_bin: Option<PathBuf>,
    /// The TensorFold executable this role runs as its `local` profile: a
    /// 0.6 venv's `<venv>/bin/tensorfold`, or a native release's
    /// `<release>/bin/tensorfold-native` (the line follows the file name).
    /// Wins over KEYSTONE_TENSORFOLD_BIN and local_engine.tensorfold.
    #[arg(long, value_name = "PATH", value_parser = parse_engine_path)]
    tensorfold_bin: Option<PathBuf>,
    /// The llama.cpp `llama-server` binary this role runs as its `local`
    /// profile. Wins over KEYSTONE_LLAMACPP_BIN and local_engine.llamacpp.
    #[arg(long, value_name = "PATH", value_parser = parse_engine_path)]
    llamacpp_bin: Option<PathBuf>,
    /// ADR 0061 §2: the Magnitude `magnitude-engine` binary this role runs as
    /// its `local` profile. Wins over KEYSTONE_MAGNITUDE_BIN and
    /// local_engine.magnitude.
    #[arg(long, value_name = "PATH", value_parser = parse_engine_path)]
    magnitude_bin: Option<PathBuf>,
    /// The build fingerprint the local engine publishes (default: what
    /// `<engine> --version` prints). Wins over KEYSTONE_ENGINE_FINGERPRINT and
    /// local_engine.build_fingerprint.
    #[arg(long, value_name = "TEXT")]
    engine_fingerprint: Option<String>,
    /// Host-fixed vLLM arguments of the local engine, one string. Wins over
    /// KEYSTONE_ENGINE_ARGS and local_engine.args.
    #[arg(long, value_name = "ARGS", allow_hyphen_values = true)]
    engine_args: Option<String>,
    /// Deep parking of the local engine, `on` (default) or `off`. Wins over
    /// KEYSTONE_DEEP_PARK and local_engine.deep_park.
    #[arg(long, value_name = "on|off", value_parser = parse_deep_park)]
    deep_park: Option<bool>,
    /// Whether the local engine may run checkpoint-supplied Python, `true` or
    /// `false` (default). Wins over KEYSTONE_TRUST_REMOTE_CODE and
    /// local_engine.trust_remote_code.
    #[arg(long, value_name = "true|false", value_parser = parse_trust_remote_code)]
    trust_remote_code: Option<bool>,
    /// What a launch does when the local engine's files changed, `warn`
    /// (default) or `refuse`. Wins over KEYSTONE_INSTALLATION_DRIFT and
    /// local_engine.installation_drift.
    #[arg(long, value_name = "warn|refuse", value_parser = parse_installation_drift)]
    installation_drift: Option<keystone_config::effective::InstallationDrift>,
    /// keystone's runtime directory (default: the managed copy in the state
    /// directory). Wins over KEYSTONE_RUNTIME_DIR and runtime_dir.
    #[arg(long, value_name = "DIR", value_parser = parse_engine_path)]
    runtime_dir: Option<PathBuf>,
    /// The engines' loopback port range, `start-end` (default 8100-8199).
    /// Wins over KEYSTONE_ENGINE_PORTS and resource_policy.endpoint_port_range.
    #[arg(long, value_name = "START-END", value_parser = parse_engine_ports)]
    engine_ports: Option<(u16, u16)>,
    /// The CUDA toolkit directory of the local engine (its bin/ joins the
    /// engine PATH for JIT builds; default none). Wins over KEYSTONE_CUDA_HOME
    /// and local_engine.cuda_home.
    #[arg(long, value_name = "DIR", value_parser = parse_engine_path)]
    cuda_home: Option<PathBuf>,
    // ADR 0028 §3: the host's group policy. (A `//` comment: a doc comment
    // would become user-facing help text.)
    /// The address this host's group peers reach it on, an IP address such
    /// as 192.0.2.10 (default none). Wins over
    /// KEYSTONE_PEER_ADDRESS and resource_policy.groups.peer_address.
    #[arg(long, value_name = "IP", value_parser = parse_peer_address)]
    peer_address: Option<std::net::IpAddr>,
    /// The group rendezvous port range, `start-end` (default
    /// 25000-25099). Wins over KEYSTONE_RENDEZVOUS_PORTS and
    /// resource_policy.groups.rendezvous_port_range.
    #[arg(long, value_name = "START-END", value_parser = parse_rendezvous_ports)]
    rendezvous_ports: Option<(u16, u16)>,
    /// Refuse group work on this host when RDMA tuning (memlock, infiniband)
    /// is missing (default false). Wins over KEYSTONE_REQUIRE_RDMA and
    /// resource_policy.groups.require_rdma.
    #[arg(long, value_name = "true|false", value_parser = parse_require_rdma)]
    require_rdma: Option<bool>,
}

// Owner decision 2026-09-25: the generic override of any YAML setting of the
// role document, on the role starts. (A `//` comment: a doc comment here
// would become user-facing help text.)
#[derive(Debug, Clone, PartialEq, Eq, Default, clap::Args)]
struct SetArgs {
    /// Set any setting of the role document for this run, by its YAML path
    /// (repeatable), e.g. --set shutdown.drain_timeout=45s. Wins over
    /// KEYSTONE_SET__<PATH> and the document; a setting that also has a named
    /// flag or variable must agree with it. Secrets cannot be set here.
    #[arg(long = "set", value_name = "PATH=VALUE", value_parser = parse_set)]
    sets: Vec<String>,
}

impl RoleSettingsArgs {
    fn models(&self) -> keystone_config::model_settings::ModelOverrides {
        keystone_config::model_settings::ModelOverrides {
            models_root: self.models_root.clone(),
            sources: self.model_sources,
            sources_max: self.model_sources_max.clone(),
            sources_path: self.model_sources_path.clone(),
            hf_endpoint: self.hf_endpoint.clone(),
            plain_http: self.model_sources_plain_http,
            trust_declared_digest: self.trust_declared_digest,
            // ADR 0044: carried as written; each job request checks them.
            install: keystone_config::install_settings::InstallOverrides {
                python_version: self.install_python_version.clone(),
                python_executable: self.install_python_executable.clone(),
                tool_directories: self
                    .install_tool_directories
                    .as_deref()
                    .and_then(keystone_config::install_settings::tool_directories),
            },
        }
    }

    fn engines(
        &self,
        kv_cache: Option<String>,
    ) -> keystone_config::engine_settings::EngineOverrides {
        keystone_config::engine_settings::EngineOverrides {
            vllm: self.vllm_bin.clone(),
            sglang: self.sglang_bin.clone(),
            tensorfold: self.tensorfold_bin.clone(),
            llamacpp: self.llamacpp_bin.clone(),
            magnitude: self.magnitude_bin.clone(),
            build_fingerprint: self.engine_fingerprint.clone(),
            args: self
                .engine_args
                .as_deref()
                .map(keystone_config::engine_settings::split_args),
            kv_cache,
            deep_park: self.deep_park,
            trust_remote_code: self.trust_remote_code,
            installation_drift: self.installation_drift,
            runtime_dir: self.runtime_dir.clone(),
            engine_ports: self.engine_ports,
            cuda_home: self.cuda_home.clone(),
            peer_address: self.peer_address,
            rendezvous_ports: self.rendezvous_ports,
            require_rdma: self.require_rdma,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
enum StartTarget {
    /// Start the server.
    Server {
        /// Serve inference on this address for this run instead of the
        /// document's `listeners.inference.bind` (default 0.0.0.0:8443), for
        /// example 127.0.0.1:8443 or a Tailscale address. Wins over
        /// KEYSTONE_INFERENCE_ADDR.
        #[arg(long, value_name = "ADDR:PORT", value_parser = parse_listen)]
        listen: Option<SocketAddr>,
        // Design §9.
        /// Serve inference without the API key for this run.
        /// Every client that can reach the address can use the models; a
        /// non-loopback address prints a warning. Wins over
        /// KEYSTONE_INFERENCE_AUTH and listeners.inference.authentication.
        #[arg(long)]
        no_inference_auth: bool,
        /// Serve the management API on this loopback address for this run
        /// (default 127.0.0.1:7443), or on any address with
        /// --management-remote. Wins over KEYSTONE_MANAGEMENT_ADDR and
        /// listeners.management.bind.
        #[arg(long, value_name = "ADDR:PORT", value_parser = parse_management_listen)]
        management_listen: Option<SocketAddr>,
        // ADR 0040 §1. (A `//` comment: a doc comment would become
        // user-facing help text.)
        /// Allow the management API, and the web UI, on an address other
        /// than loopback for this run, such as a Tailscale address or
        /// 0.0.0.0. Served over plain HTTP. Wins over
        /// KEYSTONE_MANAGEMENT_REMOTE and listeners.management.remote.
        #[arg(long)]
        management_remote: bool,
        // ADR 0028 §11 (decided 2026-10-06). (A `//` comment: a doc comment
        // would become user-facing help text.)
        /// How long a request to a multi-node group may wait for its first
        /// token before the server probes the group's head once (default
        /// 120s, 1s to 3600s). Wins over KEYSTONE_GROUP_STALL_TIMEOUT and
        /// groups.stall_timeout.
        #[arg(long, value_name = "DURATION", value_parser = parse_group_stall_timeout)]
        group_stall_timeout: Option<std::time::Duration>,
        /// Start held: recover state and accounting, but defer engine, source
        /// and installation work and refuse inference until explicit `keystone resume`.
        #[arg(long)]
        hold: bool,
        #[command(flatten)]
        overrides: SetArgs,
    },
    /// Start a host on this GPU machine.
    Host {
        /// Retain full native engine logs in private files (may contain secrets).
        #[arg(long)]
        debug_engine_logs: bool,
        /// Start held: reconnect and report retained effects, but execute nothing
        /// new and refuse ingress requests until explicit `keystone resume`.
        #[arg(long)]
        hold: bool,
        #[command(flatten)]
        settings: RoleSettingsArgs,
        #[command(flatten)]
        overrides: SetArgs,
    },
    /// Start the server and one host together on this machine.
    Standalone {
        /// Retain full native engine logs in private files (may contain secrets).
        #[arg(long)]
        debug_engine_logs: bool,
        /// Start held: recover state and accounting, but defer engine, source
        /// and installation work and refuse inference until explicit `keystone resume`.
        #[arg(long)]
        hold: bool,
        /// Serve inference on this address for this run instead of the
        /// document's `listeners.inference.bind` (default 0.0.0.0:8443), for
        /// example 127.0.0.1:8443 or a Tailscale address. Wins over
        /// KEYSTONE_INFERENCE_ADDR.
        #[arg(long, value_name = "ADDR:PORT", value_parser = parse_listen)]
        listen: Option<SocketAddr>,
        // Design §9.
        /// Serve inference without the API key for this run.
        /// Every client that can reach the address can use the models; a
        /// non-loopback address prints a warning. Wins over
        /// KEYSTONE_INFERENCE_AUTH and listeners.inference.authentication.
        #[arg(long)]
        no_inference_auth: bool,
        #[command(flatten)]
        settings: RoleSettingsArgs,
        /// The KV cache of the deployments standalone generates (for example
        /// 16GiB). Wins over KEYSTONE_KV_CACHE_BYTES and host.local_engine.kv_cache.
        #[arg(long, value_name = "SIZE", value_parser = parse_kv_cache)]
        kv_cache: Option<String>,
        /// Serve the management API on this loopback address for this run
        /// (default 127.0.0.1:7443), or on any address with
        /// --management-remote. Wins over KEYSTONE_MANAGEMENT_ADDR and
        /// server.listeners.management.bind.
        #[arg(long, value_name = "ADDR:PORT", value_parser = parse_management_listen)]
        management_listen: Option<SocketAddr>,
        // ADR 0040 §1.
        /// Allow the management API, and the web UI, on an address other
        /// than loopback for this run, such as a Tailscale address or
        /// 0.0.0.0. Served over plain HTTP. Wins over
        /// KEYSTONE_MANAGEMENT_REMOTE and server.listeners.management.remote.
        #[arg(long)]
        management_remote: bool,
        #[command(flatten)]
        overrides: SetArgs,
    },
    /// Start a deployment's engines.
    #[command(group(clap::ArgGroup::new("token_source").args(["token_file", "token_fd"]).multiple(false)))]
    Deployment {
        /// A deployment, by name or id.
        deployment: String,
        /// How long the engine may take to load (for example `20m`), instead
        /// of the deployment's `timeouts.initialize`.
        #[arg(long, value_name = "DURATION")]
        initialize_timeout: Option<String>,
        /// Make room by parking or stopping idle deployments, and report which.
        /// If it cannot fit even then, nothing is touched and the start fails
        /// with exit code 4. Without it a start never evicts anything.
        #[arg(long)]
        evict: bool,
        // SPEC §6.4: a partial start is never a success.
        /// Wait until every instance is ready; exit 0 only then. Exits 4 when
        /// there is no room, 13 when the launch fails, 10 on timeout and 15
        /// when no host can take it, with the reason.
        #[arg(long)]
        wait: bool,
        #[command(flatten)]
        desktop: DesktopActionArgs,
    },
    // Owner decision Q7 (kept out of the help text, which users read).
    /// Start one instance, `<deployment>/<index>`.
    Instance {
        #[arg(value_parser = parse_instance)]
        instance: (String, u32),
        /// How long the engine may take to load, instead of the deployment's
        /// `timeouts.initialize`.
        #[arg(long, value_name = "DURATION")]
        initialize_timeout: Option<String>,
        /// Make room on its host by parking or stopping idle deployments, and
        /// report which.
        #[arg(long)]
        evict: bool,
        // SPEC §6.4: wait for the start's operation.
        /// Wait for the start to finish; on failure print the reason.
        #[arg(long)]
        wait: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
enum StopTarget {
    /// Stop every engine of a deployment.
    #[command(group(clap::ArgGroup::new("token_source").args(["token_file", "token_fd"]).multiple(false)))]
    Deployment {
        /// A deployment, by name or id.
        deployment: String,
        /// Stop is asynchronous; --wait is refused. Submit without it, then
        /// use `keystone status deployment <name>` to observe verified cleanup.
        #[arg(long, hide = true)]
        wait: bool,
        #[command(flatten)]
        desktop: DesktopActionArgs,
    },
    // Owner decision Q7 (kept out of the help text, which users read).
    /// Stop one instance, `<deployment>/<index>`.
    Instance {
        #[arg(value_parser = parse_instance)]
        instance: (String, u32),
    },
}

/// `<deployment>/<index>`: the deployment name or id, then a decimal index.
fn parse_instance(value: &str) -> Result<(String, u32), String> {
    let (deployment, index) = value
        .rsplit_once('/')
        .ok_or_else(|| "expected <deployment>/<index>".to_string())?;
    let parsed = index
        .parse::<u32>()
        .ok()
        .filter(|n| index == n.to_string() && *n < keystone_config::instances::MAX_INSTANCES)
        .ok_or_else(|| {
            "the instance index must be a decimal below the instance bound".to_string()
        })?;
    if deployment.is_empty() {
        return Err("expected <deployment>/<index>".into());
    }
    Ok((deployment.to_owned(), parsed))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Subcommand)]
enum ListArgs {
    /// Hosts joined to the server and whether they are connected.
    Hosts,
    /// Deployments, their state and the hosts they run on.
    Deployments,
    /// Every host's registered engines.
    Engines,
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
enum InspectArgs {
    /// A host's full record.
    Host {
        /// A host, by name or id.
        host: String,
    },
    /// A deployment's full record.
    Deployment {
        /// A deployment, by name or id.
        deployment: String,
        /// Include the configuration as resolved for launch.
        #[arg(long)]
        effective_config: bool,
    },
    /// A role's configuration. Not available in this release.
    Config {
        /// The role: server, host or standalone.
        #[arg(long)]
        role: Option<String>,
        /// Show it with defaults filled in.
        #[arg(long)]
        effective: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
enum DeployArgs {
    /// Deploy a model from a deployment file or HTTPS URL.
    Model {
        /// The deployment file (YAML). Pass `-` to read from standard input.
        #[arg(long, value_name = "FILE", conflicts_with = "url")]
        file: Option<PathBuf>,
        /// Fetch a deployment YAML directly over HTTPS. Prints its SHA-256 and
        /// summary and prompts on a terminal unless `--yes` or `--sha256` is given.
        #[arg(long, value_name = "URL", conflicts_with = "file")]
        url: Option<String>,
        /// Expected SHA-256 hex digest (or `sha256:<hex>`) of the document
        /// fetched by `--url`; verifies the bytes without a prompt.
        #[arg(long, value_name = "DIGEST", requires = "url")]
        sha256: Option<String>,
        /// Confirm a `--url` deployment without a terminal prompt.
        #[arg(long, requires = "url")]
        yes: bool,
        /// Start it as soon as it is accepted.
        #[arg(long)]
        activate: bool,
        /// With `--activate`: wait until it is ready.
        #[arg(long)]
        wait: bool,
        /// With `--activate`: how long the engine may take to load, instead of
        /// the deployment's `timeouts.initialize`.
        #[arg(long, value_name = "DURATION", requires = "activate")]
        initialize_timeout: Option<String>,
        // SPEC §14: an update is explicit and revision-aware; ADR 0013 §7
        // decides which changes restart instances.
        /// Update the existing deployment the file names. N is its current
        /// revision, as `keystone list deployments` shows it. Changing only the
        /// instance count keeps running instances; any other change restarts
        /// them.
        #[arg(long, value_name = "N", conflicts_with = "activate",
              value_parser = clap::value_parser!(i64).range(1..))]
        revision: Option<i64>,
        /// The Hugging Face endpoint an `hf:` reference without a commit is
        /// pinned against (https://, or a loopback http:// mirror). Wins over
        /// KEYSTONE_HF_ENDPOINT, HF_ENDPOINT and the role document's
        /// model_sources.huggingface_endpoint.
        #[arg(long, value_name = "URL")]
        hf_endpoint: Option<String>,
        /// An engine environment variable for this deployment, saved under
        /// engine_config.env (repeatable). Its name must match the profile's
        /// approved environment. Also read from KEYSTONE_ENGINE_ENV
        /// (`K=V;K=V`); a flag wins over it. Shown in status; not secret
        /// storage.
        #[arg(long = "engine-env", value_name = "K=V", value_parser = parse_env_flag)]
        engine_env: Vec<(String, String)>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
enum StatusArgs {
    /// A deployment's state and its instances.
    Deployment {
        /// A deployment, by name or id.
        deployment: String,
        /// Keep printing updates. Not available in this release.
        #[arg(long)]
        watch: bool,
    },
    /// The standalone role's held-start state, waiting work and survivors.
    Standalone,
    /// The server role's held-start state, connected hosts and warnings.
    Server,
    /// The local host role's held-start state and retained work.
    Host,
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
enum ValidateArgs {
    /// Check pins, lineage, methods and measured baselines in a local catalog.
    Drafters {
        #[arg(long, value_name = "FILE")]
        file: PathBuf,
    },
    /// Check one server, host, standalone or deployment file.
    Config {
        /// The file to check.
        #[arg(long, value_name = "FILE")]
        file: PathBuf,
        /// The host document a deployment file is resolved against; for a
        /// group deployment, repeat it once per host in placement.hosts.
        #[arg(long = "host", value_name = "FILE")]
        hosts: Vec<PathBuf>,
        /// Validate a role document with this setting changed, as `start`
        /// would (repeatable), e.g. --set shutdown.drain_timeout=45s.
        #[arg(long = "set", value_name = "PATH=VALUE", value_parser = parse_set)]
        sets: Vec<String>,
    },
}
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
enum ShowArgs {
    /// Show entries and their evidence from a local drafters.yaml.
    Drafters {
        #[arg(long, value_name = "FILE")]
        file: PathBuf,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
enum CompareArgs {
    /// Show baseline-relative observations, not recommendations.
    Drafters {
        #[arg(long, value_name = "FILE")]
        file: PathBuf,
        /// Exact measured scope as YAML; unmatched scopes return no rows.
        #[arg(long, value_name = "FILE")]
        scope: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
enum GenerateArgs {
    /// Select one entry explicitly; print YAML without submitting or downloading.
    Deployment {
        #[arg(long, value_name = "FILE")]
        catalog: PathBuf,
        #[arg(long, value_name = "ID")]
        entry: String,
        /// Host policy used by ordinary validation (repeat for a group).
        #[arg(long = "host", value_name = "FILE", required = true)]
        hosts: Vec<PathBuf>,
    },
}

/// Owner decision 2026-09-25: `keystone config show`.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
enum ConfigArgs {
    /// Print the effective configuration of a role with each value's source
    /// (default, yaml, env, flag or set). The role document is --config (or
    /// KEYSTONE_CONFIG), else that of the role on this machine.
    Show {
        /// The role: server, host or standalone (default: the kind of the
        /// named document, else the role on this machine, else standalone).
        #[arg(long, value_name = "ROLE", value_parser = parse_role)]
        role: Option<Role>,
        /// Show the configuration with this setting changed (repeatable).
        #[arg(long = "set", value_name = "PATH=VALUE", value_parser = parse_set)]
        sets: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
enum OpenTarget {
    /// Sign a browser in to the server or standalone role on this machine.
    Ui {
        /// The browser-facing origin, instead of public_address or the management bind.
        #[arg(long, value_name = "ORIGIN", value_parser = parse_ui_address)]
        address: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
enum CheckArgs {
    /// Check start admission for one accepted deployment against the current snapshot.
    Deployment {
        /// A deployment, by name or id.
        deployment: String,
    },
    /// Check start admission for every deployment independently (not a joint plan).
    Deployments,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum HostWord {
    Host,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum DeploymentWord {
    Deployment,
}

impl From<CliCommand> for Command {
    fn from(cli: CliCommand) -> Self {
        match cli {
            CliCommand::Preflight { role, .. } => Command::Preflight { role },
            CliCommand::Start { target } => match target {
                StartTarget::Server { .. } => Command::Start(Role::Server),
                StartTarget::Host { .. } => Command::Start(Role::Host),
                StartTarget::Standalone { .. } => Command::Start(Role::Standalone),
                StartTarget::Deployment { deployment, .. } => Command::Lifecycle {
                    action: LifecycleAction::Start,
                    deployment,
                },
                StartTarget::Instance {
                    instance: (deployment, instance),
                    ..
                } => Command::InstanceLifecycle {
                    action: LifecycleAction::Start,
                    deployment,
                    instance,
                },
            },
            CliCommand::Init { target } => Command::Init(target),
            CliCommand::Open {
                target: OpenTarget::Ui { address },
            } => Command::OpenUi { address },
            CliCommand::Desktop { target } => match target {
                DesktopTarget::Status {
                    watch,
                    after,
                    address,
                    token_file,
                    token_fd,
                } => {
                    if let Some(address) = address {
                        let source = match (token_file, token_fd) {
                            (Some(path), _) => DesktopTokenSource::File(path),
                            (_, Some(fd)) => DesktopTokenSource::Fd(fd),
                            _ => unreachable!("clap requires a token source with --address"),
                        };
                        Command::DesktopRead {
                            address,
                            source,
                            watch,
                            after,
                        }
                    } else if watch {
                        Command::DesktopWatch { after }
                    } else {
                        Command::DesktopStatus
                    }
                }
                DesktopTarget::Authorize {
                    name,
                    scope,
                    token_file,
                    print_token,
                } => Command::DesktopAuthorize {
                    name,
                    scope,
                    token_file,
                    print_token,
                },
                DesktopTarget::Grants => Command::DesktopGrants,
                DesktopTarget::Revoke { name_or_id, .. } => Command::DesktopRevoke { name_or_id },
            },
            CliCommand::Invite {
                host,
                name,
                recover,
                ..
            } => Command::Invite {
                // clap requires exactly one of the two.
                name: host.or(name).unwrap_or_default(),
                recover,
            },
            CliCommand::Join {
                join_file, recover, ..
            } => Command::Join { join_file, recover },
            CliCommand::List { resource } => match resource {
                ListArgs::Hosts => Command::List {
                    resource: ListResource::Hosts,
                },
                ListArgs::Deployments => Command::List {
                    resource: ListResource::Deployments,
                },
                ListArgs::Engines => Command::List {
                    resource: ListResource::Engines,
                },
            },
            CliCommand::Inspect { resource } => match resource {
                InspectArgs::Host { host } => Command::Inspect {
                    resource: Resource::Host,
                    id: Some(host),
                    effective: false,
                },
                InspectArgs::Deployment {
                    deployment,
                    effective_config,
                } => Command::Inspect {
                    resource: Resource::Deployment,
                    id: Some(deployment),
                    effective: effective_config,
                },
                InspectArgs::Config { role, effective } => Command::Inspect {
                    resource: Resource::Config,
                    id: role,
                    effective,
                },
            },
            CliCommand::Doctor { host, .. } => Command::Doctor { host },
            CliCommand::Check { resource } => match resource {
                CheckArgs::Deployment { deployment } => Command::CheckDeployment { deployment },
                CheckArgs::Deployments => Command::CheckDeployments,
            },
            CliCommand::Deploy { resource } => match resource {
                DeployArgs::Model {
                    file,
                    url,
                    sha256,
                    yes,
                    activate,
                    wait,
                    revision,
                    hf_endpoint,
                    engine_env,
                    ..
                } => Command::Deploy {
                    file,
                    url,
                    sha256,
                    yes,
                    activate,
                    wait,
                    revision,
                    hf_endpoint,
                    engine_env,
                },
            },
            CliCommand::Status { resource } => match resource {
                StatusArgs::Deployment { deployment, watch } => {
                    Command::Status { deployment, watch }
                }
                StatusArgs::Standalone => Command::RoleStatus(Role::Standalone),
                StatusArgs::Server => Command::RoleStatus(Role::Server),
                StatusArgs::Host => Command::RoleStatus(Role::Host),
            },
            CliCommand::Resume { snapshot, role } => Command::Resume { snapshot, role },
            CliCommand::Park { deployment, .. } => Command::Lifecycle {
                action: LifecycleAction::Park,
                deployment,
            },
            CliCommand::Stop { target } => match target {
                StopTarget::Deployment { deployment, .. } => Command::Lifecycle {
                    action: LifecycleAction::Stop,
                    deployment,
                },
                StopTarget::Instance {
                    instance: (deployment, instance),
                } => Command::InstanceLifecycle {
                    action: LifecycleAction::Stop,
                    deployment,
                    instance,
                },
            },
            CliCommand::Preinitialize { deployment, .. } => Command::Lifecycle {
                action: LifecycleAction::Preinitialize,
                deployment,
            },
            CliCommand::Delete { resource } => match resource {
                DeleteArgs::Deployment {
                    deployment, stop, ..
                } => Command::Delete { deployment, stop },
            },
            CliCommand::Validate { resource } => match resource {
                ValidateArgs::Drafters { file } => Command::ValidateDrafters { file },
                ValidateArgs::Config { file, hosts, sets } => {
                    Command::Validate { file, hosts, sets }
                }
            },
            CliCommand::Show {
                resource: ShowArgs::Drafters { file },
            } => Command::ShowDrafters { file },
            CliCommand::Compare {
                resource: CompareArgs::Drafters { file, scope },
            } => Command::CompareDrafters { file, scope },
            CliCommand::Generate {
                resource:
                    GenerateArgs::Deployment {
                        catalog,
                        entry,
                        hosts,
                    },
            } => Command::GenerateDeployment {
                catalog,
                entry,
                hosts,
            },
            CliCommand::Config {
                action: ConfigArgs::Show { role, sets },
            } => Command::ConfigShow { role, sets },
            CliCommand::Drain { resource } => match resource {
                DrainArgs::Host { host, wait } => Command::Drain {
                    host: Some(host),
                    wait,
                },
                DrainArgs::Standalone => Command::Drain {
                    host: None,
                    wait: false,
                },
            },
            CliCommand::Revoke {
                resource: RevokeArgs::Host { host },
            } => Command::Revoke { host },
            CliCommand::Prune {
                resource:
                    PruneArgs::Sources {
                        host_config,
                        apply,
                        referenced_file,
                    },
            } => Command::PruneSources {
                host_config,
                apply,
                referenced_file,
            },
            CliCommand::Pi(opts) => Command::Harness(crate::harness::Adapter::Pi, Box::new(opts)),
            CliCommand::Omp(opts) => Command::Harness(crate::harness::Adapter::Omp, Box::new(opts)),
            CliCommand::Opencode(opts) => {
                Command::Harness(crate::harness::Adapter::OpenCode, Box::new(opts))
            }
            CliCommand::Inference {
                resource: InferenceArgs::Keys { action },
            } => Command::InferenceKeys(action),
            CliCommand::Engine { action } => match action {
                EngineArgs::Detect { paths } => Command::EngineDetect { paths },
                EngineArgs::Install {
                    action: Some(InstallAction::Status { operation, host }),
                    ..
                } => Command::EngineInstallStatus { operation, host },
                EngineArgs::Install {
                    action: Some(InstallAction::Cancel { operation, host }),
                    ..
                } => Command::EngineInstallCancel { operation, host },
                EngineArgs::Install {
                    file,
                    bundle,
                    variant,
                    preview,
                    host,
                    confirm,
                    yes,
                    python_version,
                    python_executable,
                    ..
                } => Command::EngineInstall {
                    file,
                    bundle,
                    variant,
                    preview,
                    host,
                    confirm,
                    yes,
                    python_version,
                    python_executable,
                },
                EngineArgs::Installs { host } => Command::EngineInstalls { host },
                EngineArgs::Uninstall {
                    installation,
                    host,
                    confirm,
                    yes,
                } => Command::EngineUninstall {
                    installation,
                    host,
                    confirm,
                    yes,
                },
                // ADR 0031 §1: clap makes `--custom` exclude the positional
                // path and the known-engine flags, and require `--name` and
                // `--manifest`.
                EngineArgs::Add {
                    custom: Some(executable),
                    manifest,
                    yes,
                    name,
                    deep_park,
                    drift,
                    env,
                    approved_env,
                    ..
                } => Command::EngineAddCustom {
                    executable,
                    name: name.expect("clap: --custom requires --name"),
                    manifest: manifest.expect("clap: --custom requires --manifest"),
                    deep_park,
                    drift,
                    env,
                    approved_env,
                    yes,
                },
                EngineArgs::Add {
                    path,
                    custom: None,
                    name,
                    deep_park,
                    drift,
                    args,
                    approved_options,
                    approved_paths,
                    env,
                    approved_env,
                    allow_remote_code,
                    ..
                } => Command::EngineAdd {
                    path,
                    name,
                    deep_park,
                    drift,
                    args,
                    approved_options,
                    approved_paths,
                    env,
                    approved_env,
                    allow_remote_code,
                },
                EngineArgs::List => Command::EngineList,
                EngineArgs::Remove { name, drain, yes } => {
                    Command::EngineRemove { name, drain, yes }
                }
                EngineArgs::Flags { family, version } => Command::EngineFlags {
                    engine: family,
                    version,
                },
            },
            CliCommand::Cache { action } => match action {
                CacheArgs::Install {
                    file,
                    bundle,
                    name,
                    confirm,
                } => Command::CacheInstall {
                    file,
                    bundle,
                    name,
                    confirm,
                },
                CacheArgs::Add {
                    prefix,
                    name,
                    kind,
                    version,
                    daemon_bin,
                    connector_dir,
                    supports_memory_only_zdr,
                } => Command::CacheAdd {
                    prefix,
                    name,
                    kind,
                    version,
                    daemon_bin,
                    connector_dir,
                    supports_memory_only_zdr,
                },
                CacheArgs::List => Command::CacheList,
                CacheArgs::Show { name } => Command::CacheShow { name },
                CacheArgs::Remove { name, drain } => Command::CacheRemove { name, drain },
            },
            CliCommand::Registry { action } => match action {
                RegistryArgs::Add {
                    source,
                    name,
                    reference,
                    path,
                } => Command::RegistryAdd {
                    source,
                    name,
                    reference,
                    path,
                },
                RegistryArgs::Refresh { name } => Command::RegistryRefresh { name },
                RegistryArgs::List => Command::RegistryList,
                RegistryArgs::Remove { name } => Command::RegistryRemove { name },
            },
            CliCommand::Bundle { action } => match action {
                BundleArgs::List { registry } => Command::BundleList { registry },
                BundleArgs::Show { selector } => Command::BundleShow { selector },
                BundleArgs::Add {
                    selector,
                    reference,
                    path,
                    replace,
                } => Command::BundleAdd {
                    selector,
                    reference,
                    path,
                    replace,
                },
                BundleArgs::Plan {
                    bundle_id,
                    host,
                    variant,
                    engine,
                    cache,
                    no_cache,
                    name,
                    activate,
                } => Command::BundlePlan {
                    bundle_id,
                    host,
                    variant,
                    engine,
                    cache,
                    no_cache,
                    name,
                    activate,
                },
                BundleArgs::Deploy {
                    bundle_id,
                    variant,
                    host,
                    engine,
                    cache,
                    no_cache,
                    confirm,
                    name,
                    activate,
                    wait,
                } => Command::BundleDeploy {
                    bundle_id,
                    variant,
                    host,
                    engine,
                    cache,
                    no_cache,
                    confirm,
                    name,
                    activate,
                    wait,
                },
                BundleArgs::Remove { bundle_id } => Command::BundleRemove { bundle_id },
                BundleArgs::Pack {
                    path,
                    check,
                    cache_spec,
                } => Command::BundlePack {
                    path,
                    check,
                    cache_spec,
                },
                BundleArgs::Setup {
                    selector,
                    reference,
                    path,
                    host,
                    variant,
                    engine,
                    name,
                    replace,
                    activate,
                    wait,
                } => Command::BundleSetup {
                    selector,
                    reference,
                    path,
                    host,
                    variant,
                    engine,
                    name,
                    replace,
                    activate,
                    wait,
                },
            },
            CliCommand::Version => Command::Version,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invocation {
    pub command: Command,
    /// ADR 0046: explicit grant transport bypasses role state and the journal.
    pub desktop_action: Option<(SocketAddr, DesktopTokenSource)>,
    pub config: Option<PathBuf>,
    pub output: Option<String>,
    /// ADR 0021: `--format text|json` (`table` is a hidden synonym of `text`).
    /// `--json` is `--format json`.
    pub format: Option<String>,
    pub debug_engine_logs: bool,
    /// ADR 0047: `--hold` on `start standalone|server|host` (never persisted).
    pub hold: bool,
    pub request_id: Option<String>,
    /// ADR 0014 amendment A1: `--initialize-timeout` on `deploy model
    /// --activate`, `start deployment` and `start instance`, in milliseconds.
    /// It wins over the deployment's `timeouts.initialize`.
    pub initialize_timeout_ms: Option<i64>,
    /// Owner decision 2026-09-23: `--evict` on `start deployment` and `start
    /// instance`: make room with the switch plan and report the victims.
    pub evict: bool,
    /// SPEC §6.4: `--wait` on `start deployment` and `start instance`.
    pub wait: bool,
    /// Design §9: `--listen <addr:port>` on `start standalone` and `start
    /// server`: the inference bind for this run.
    pub listen: Option<SocketAddr>,
    /// Design §9: `--no-inference-auth` on `start standalone` and `start
    /// server`: the inference key is off for this run.
    pub no_inference_auth: bool,
    /// Owner decision 2026-09-25: `--models-root`, `--model-sources`,
    /// `--model-sources-max`, `--model-sources-path` and `--hf-endpoint` on
    /// `start standalone` and `start host`.
    pub model_overrides: keystone_config::model_settings::ModelOverrides,
    /// Owner rule 2026-09-25: the engine flags (`--vllm-bin`, `--sglang-bin`,
    /// `--engine-fingerprint`, `--engine-args`, `--deep-park`,
    /// `--trust-remote-code`, `--installation-drift`, `--runtime-dir`,
    /// `--engine-ports`, and on standalone `--kv-cache`) on the same starts.
    pub engine_overrides: keystone_config::engine_settings::EngineOverrides,
    /// Owner rule 2026-09-25: `--state-dir`, the state root (wins over
    /// `KEYSTONE_STATE_DIR`).
    pub state_dir: Option<PathBuf>,
    /// Owner decision 2026-09-25: the `--set path=value` overrides of a role
    /// start, `validate config` or `config show`.
    pub sets: Vec<String>,
    /// Owner decision 2026-09-25: `--management-listen` on `start
    /// standalone` and `start server`.
    pub management_listen: Option<SocketAddr>,
    /// ADR 0040 §1: `--management-remote` on the same starts.
    pub management_remote: bool,
    /// ADR 0028 §11 (decided 2026-10-06): `--group-stall-timeout` on `start
    /// server`.
    pub group_stall_timeout: Option<std::time::Duration>,
}

/// The command grammar. `--output` is accepted everywhere, but its help is
/// shown only at the top level and on the commands that write a file with
/// it (`init`, `invite`): each other subcommand gets a hidden copy, which
/// clap then propagates instead of the visible one.
fn cli_command() -> clap::Command {
    let command = <Cli as clap::CommandFactory>::command();
    let names: Vec<String> = command
        .get_subcommands()
        .map(|sub| sub.get_name().to_owned())
        .collect();
    names.into_iter().fold(command, |command, name| {
        command.mut_subcommand(name.clone(), |sub| {
            let output = clap::Arg::new("output")
                .long("output")
                .value_name("TARGET")
                .global(true);
            match name.as_str() {
                "init" => sub.arg(output.value_name("FILE").help(
                    "Where to write the generated document (default: the implicit \
                     role document under the state directory)",
                )),
                "invite" => sub.arg(
                    output
                        .value_name("FILE")
                        .help("Where to write the invitation; it is never printed"),
                ),
                _ => sub.arg(output.hide(true)),
            }
        })
    })
}

/// Final review I13: the long `--help` text of `keystone` and of every
/// subcommand, as `(command path, text)`, for the wording gate.
pub fn help_texts() -> Vec<(String, String)> {
    fn walk(command: &mut clap::Command, path: String, out: &mut Vec<(String, String)>) {
        out.push((path.clone(), command.render_long_help().to_string()));
        for sub in command.get_subcommands_mut() {
            let name = format!("{path} {}", sub.get_name());
            walk(sub, name, out);
        }
    }
    let mut command = cli_command();
    command.build();
    let mut out = Vec::new();
    walk(&mut command, "keystone".into(), &mut out);
    out
}

pub fn parse_invocation<I, T>(args: I) -> Result<Invocation, CliError>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let matches = cli_command().try_get_matches_from(args)?;
    let mut cli = <Cli as clap::FromArgMatches>::from_arg_matches(&matches)?;
    // ADR 0021 / T01: preflight never guesses which state root a script means.
    // Validate this here: generated subcommand help has no inherited globals.
    if matches!(&cli.command, CliCommand::Preflight { .. }) && cli.state_dir.is_none() {
        return Err(CliError::Clap(clap::Error::raw(
            clap::error::ErrorKind::MissingRequiredArgument,
            "--state-dir is required for preflight\n",
        )));
    }
    // T08 / SPEC §6.4: an offline host can retain cleanup indefinitely.
    // Do not mistake a durable stop receipt for a bounded completion wait.
    if let CliCommand::Stop {
        target:
            StopTarget::Deployment {
                deployment,
                wait: true,
                ..
            },
    } = &cli.command
    {
        return Err(CliError::Clap(clap::Error::raw(
            clap::error::ErrorKind::ArgumentConflict,
            format!(
                "stop is asynchronous and --wait cannot verify every instance's cleanup within a fixed bound; \
                 nothing was stopped. Run `keystone stop deployment {deployment}` without --wait, \
                 then `keystone status deployment {deployment}` until every instance is stopped"
            ),
        )));
    }
    // SPEC §6.4 / §13: one request identity, one journal and one idempotency
    // key. ULID text is case-insensitive, so a retry typed in another case (or
    // any other spelling of the same value) is carried in canonical form.
    if let Some(id) = cli.request_id.take() {
        let parsed = id.parse::<ulid::Ulid>().map_err(|_| {
            CliError::Clap(clap::Error::raw(
                clap::error::ErrorKind::InvalidValue,
                "--request-id must be a ULID",
            ))
        })?;
        cli.request_id = Some(parsed.to_string());
    }
    let hold = matches!(
        &cli.command,
        CliCommand::Start {
            target: StartTarget::Server { hold: true, .. }
                | StartTarget::Host { hold: true, .. }
                | StartTarget::Standalone { hold: true, .. }
        }
    );
    let debug_engine_logs = matches!(
        &cli.command,
        CliCommand::Start {
            target: StartTarget::Standalone {
                debug_engine_logs: true,
                ..
            } | StartTarget::Host {
                debug_engine_logs: true,
                ..
            }
        }
    );
    let initialize_timeout_ms = match &cli.command {
        CliCommand::Start {
            target:
                StartTarget::Deployment {
                    initialize_timeout, ..
                }
                | StartTarget::Instance {
                    initialize_timeout, ..
                },
        }
        | CliCommand::Deploy {
            resource: DeployArgs::Model {
                initialize_timeout, ..
            },
        } => initialize_timeout
            .as_deref()
            .map(parse_timeout)
            .transpose()?,
        _ => None,
    };
    // Design §9: `--listen` on `start standalone` and `start server` only.
    let listen = match &cli.command {
        CliCommand::Start {
            target: StartTarget::Server { listen, .. } | StartTarget::Standalone { listen, .. },
        } => *listen,
        _ => None,
    };
    // Design §9: `--no-inference-auth` on the same two starts.
    let no_inference_auth = matches!(
        &cli.command,
        CliCommand::Start {
            target: StartTarget::Server {
                no_inference_auth: true,
                ..
            } | StartTarget::Standalone {
                no_inference_auth: true,
                ..
            },
        }
    );
    // Owner decision 2026-09-25: the model flags on `start standalone` and
    // `start host`, the two roles that hold a model store; owner rule
    // 2026-09-25: the engine flags on the same two starts.
    let (model_overrides, engine_overrides) = match &cli.command {
        CliCommand::Start {
            target: StartTarget::Standalone {
                settings, kv_cache, ..
            },
        } => (settings.models(), settings.engines(kv_cache.clone())),
        CliCommand::Start {
            target: StartTarget::Host { settings, .. },
        } => (settings.models(), settings.engines(None)),
        _ => Default::default(),
    };
    // Owner decision 2026-09-25: `--set` on the role starts, `validate
    // config` and `config show`.
    let sets = match &cli.command {
        CliCommand::Start {
            target:
                StartTarget::Server { overrides, .. }
                | StartTarget::Host { overrides, .. }
                | StartTarget::Standalone { overrides, .. },
        } => overrides.sets.clone(),
        CliCommand::Join { overrides, .. } | CliCommand::Preflight { overrides, .. } => {
            overrides.sets.clone()
        }
        CliCommand::Validate {
            resource: ValidateArgs::Config { sets, .. },
        }
        | CliCommand::Config {
            action: ConfigArgs::Show { sets, .. },
        } => sets.clone(),
        _ => Vec::new(),
    };
    // Final review I8: `--management-listen` on both roles that serve the
    // management API (a host has none); ADR 0040 §1: and `--management-remote`.
    let (management_listen, management_remote) = match &cli.command {
        CliCommand::Start {
            target:
                StartTarget::Standalone {
                    management_listen,
                    management_remote,
                    ..
                }
                | StartTarget::Server {
                    management_listen,
                    management_remote,
                    ..
                },
        } => (*management_listen, *management_remote),
        _ => (None, false),
    };
    // ADR 0028 §11 (decided 2026-10-06): `--group-stall-timeout` on `start
    // server`, the role that runs groups.
    let group_stall_timeout = match &cli.command {
        CliCommand::Start {
            target:
                StartTarget::Server {
                    group_stall_timeout,
                    ..
                },
        } => *group_stall_timeout,
        _ => None,
    };
    let evict = matches!(
        &cli.command,
        CliCommand::Start {
            target: StartTarget::Deployment { evict: true, .. }
                | StartTarget::Instance { evict: true, .. },
        }
    );
    let wait = matches!(
        &cli.command,
        CliCommand::Start {
            target: StartTarget::Deployment { wait: true, .. }
                | StartTarget::Instance { wait: true, .. },
        }
    );
    // SPEC §6.4: `--wait` observes the accepted target operation. Without
    // `--activate` a deploy's only operation is its durable acceptance, which
    // the command already returns after, so there is nothing to wait for and
    // the flag would be silently ignored. Refuse it instead.
    if matches!(
        &cli.command,
        CliCommand::Deploy {
            resource: DeployArgs::Model {
                url: None,
                yes: true,
                ..
            }
        }
    ) {
        return Err(CliError::Clap(clap::Error::raw(
            clap::error::ErrorKind::ArgumentConflict,
            "deploy model --yes requires --url\n",
        )));
    }
    if matches!(
        &cli.command,
        CliCommand::Deploy {
            resource: DeployArgs::Model {
                url: None,
                sha256: Some(_),
                ..
            }
        }
    ) {
        return Err(CliError::Clap(clap::Error::raw(
            clap::error::ErrorKind::ArgumentConflict,
            "deploy model --sha256 requires --url\n",
        )));
    }
    if matches!(
        &cli.command,
        CliCommand::Deploy {
            resource: DeployArgs::Model {
                wait: true,
                activate: false,
                ..
            }
        }
    ) {
        return Err(CliError::Clap(clap::Error::raw(
            clap::error::ErrorKind::ArgumentConflict,
            "deploy model --wait requires --activate: without it the deployment is accepted durably and the command returns its id at once; there is no activation to wait for (use status deployment <id> to observe it)\n",
        )));
    }
    let desktop = match &cli.command {
        CliCommand::Start {
            target: StartTarget::Deployment { desktop, .. },
        }
        | CliCommand::Stop {
            target: StopTarget::Deployment { desktop, .. },
        }
        | CliCommand::Park { desktop, .. }
        | CliCommand::Delete {
            resource: DeleteArgs::Deployment { desktop, .. },
        } => Some(desktop),
        _ => None,
    };
    let desktop_action = desktop.and_then(|args| {
        args.address.map(|address| {
            let source = match (&args.token_file, args.token_fd) {
                (Some(path), _) => DesktopTokenSource::File(path.clone()),
                (_, Some(fd)) => DesktopTokenSource::Fd(fd),
                _ => unreachable!("clap requires a token source"),
            };
            (address, source)
        })
    });
    let command: Command = cli.command.into();
    if cli.request_id.is_some()
        && !matches!(
            command,
            Command::Deploy { .. }
                | Command::Resume { .. }
                | Command::Drain { .. }
                | Command::Revoke { .. }
                | Command::InstanceLifecycle { .. }
                | Command::Delete { .. }
                | Command::Lifecycle {
                    action: LifecycleAction::Start
                        | LifecycleAction::Stop
                        | LifecycleAction::Park
                        | LifecycleAction::Preinitialize,
                    ..
                }
        )
    {
        return Err(CliError::Clap(clap::Error::raw(clap::error::ErrorKind::ArgumentConflict,"--request-id applies to deploy model, start, stop, park or preinitialize deployment, start or stop instance, delete deployment, drain and revoke host")));
    }
    Ok(Invocation {
        desktop_action,
        debug_engine_logs,
        hold,
        command,
        config: cli.config,
        output: cli.output,
        format: if cli.json {
            Some("json".to_owned())
        } else {
            cli.format
        },
        request_id: cli.request_id,
        initialize_timeout_ms,
        evict,
        wait,
        listen,
        no_inference_auth,
        model_overrides,
        engine_overrides,
        state_dir: cli.state_dir.map(|dir| crate::engine::absolute(&dir)),
        sets,
        management_listen,
        management_remote,
        group_stall_timeout,
    })
}

/// Owner decision 2026-09-25: `--models-root`, made absolute against the
/// working directory.
fn parse_models_root(text: &str) -> Result<PathBuf, String> {
    keystone_config::model_settings::absolute("--models-root", text).map_err(|error| error.detail)
}

/// Owner rule 2026-09-25: `--model-sources-path`, made absolute.
fn parse_model_sources_path(text: &str) -> Result<PathBuf, String> {
    keystone_config::model_settings::absolute("--model-sources-path", text)
        .map_err(|error| error.detail)
}

/// ADR 0028 §2.1: `K=V`, split on the first `=`. A missing `=` or an empty
/// name is a usage error; the name itself is checked when the entry is merged.
pub fn parse_env_flag(raw: &str) -> Result<(String, String), String> {
    match raw.split_once('=') {
        Some((name, value)) if !name.is_empty() => Ok((name.to_owned(), value.to_owned())),
        _ => Err(format!("`{raw}` must be NAME=VALUE with a non-empty name")),
    }
}

fn parse_desktop_address(text: &str) -> Result<SocketAddr, String> {
    let address: SocketAddr = text
        .parse()
        .map_err(|_| "must be a loopback IP address and port")?;
    if !address.ip().is_loopback() || address.port() == 0 {
        return Err("must be a loopback IP address and non-zero port".into());
    }
    Ok(address)
}

/// ADR 0040 §5 / KTD6: use the same origin rules as public_address.
fn parse_ui_address(text: &str) -> Result<String, String> {
    keystone_config::standalone::public_origin(text)
        .then(|| text.to_owned())
        .ok_or_else(|| {
            "must be an origin with http:// or https:// and no path, e.g. http://100.64.1.2:7443"
                .to_owned()
        })
}

/// Owner rule 2026-09-25: `--hf-endpoint`, an https:// URL.
fn parse_hf_endpoint(text: &str) -> Result<String, String> {
    keystone_config::model_settings::hf_endpoint("--hf-endpoint", text)
        .map_err(|error| error.detail)
}

/// ADR 0014 §7 (amendment of 2026-10-08): `--trust-declared-digest true|false`.
fn parse_trust_declared_digest(text: &str) -> Result<bool, String> {
    keystone_config::engine_settings::boolean("--trust-declared-digest", text)
        .map_err(|error| error.detail)
}

/// Owner rule 2026-09-25: an executable or directory named by a flag, made
/// absolute against the working directory.
fn parse_engine_path(text: &str) -> Result<PathBuf, String> {
    keystone_config::model_settings::absolute("path", text).map_err(|error| error.detail)
}

/// Owner rule 2026-09-25: `--deep-park on|off`.
fn parse_deep_park(text: &str) -> Result<bool, String> {
    keystone_config::engine_settings::deep_park("--deep-park", text).map_err(|error| error.detail)
}

/// Owner rule 2026-09-25: `--trust-remote-code true|false`.
fn parse_trust_remote_code(text: &str) -> Result<bool, String> {
    keystone_config::engine_settings::boolean("--trust-remote-code", text)
        .map_err(|error| error.detail)
}

/// Owner rule 2026-09-25: `--installation-drift warn|refuse`.
fn parse_installation_drift(
    text: &str,
) -> Result<keystone_config::effective::InstallationDrift, String> {
    keystone_config::engine_settings::drift("--installation-drift", text)
        .map_err(|error| error.detail)
}

/// ADR 0028 §3: `--peer-address <ip>`.
fn parse_peer_address(text: &str) -> Result<std::net::IpAddr, String> {
    keystone_config::groups_policy::peer_address("--peer-address", text)
        .map_err(|error| error.detail)
}

/// ADR 0028 §3: `--rendezvous-ports start-end`.
fn parse_rendezvous_ports(text: &str) -> Result<(u16, u16), String> {
    keystone_config::engine_settings::port_range("--rendezvous-ports", text)
        .map_err(|error| error.detail)
}

/// ADR 0028 §3: `--require-rdma true|false`.
fn parse_require_rdma(text: &str) -> Result<bool, String> {
    keystone_config::engine_settings::boolean("--require-rdma", text).map_err(|error| error.detail)
}

/// Owner rule 2026-09-25: `--engine-ports start-end`.
fn parse_engine_ports(text: &str) -> Result<(u16, u16), String> {
    keystone_config::engine_settings::port_range("--engine-ports", text)
        .map_err(|error| error.detail)
}

/// Owner rule 2026-09-25: `--kv-cache <size>` on `start standalone`.
fn parse_kv_cache(text: &str) -> Result<String, String> {
    keystone_config::engine_settings::kv_cache("--kv-cache", text)
        .map(|_| text.to_owned())
        .map_err(|error| error.detail)
}

/// Owner decision 2026-09-25: `--model-sources allowed|disabled`.
fn parse_model_sources(text: &str) -> Result<keystone_config::model_source::SourceSwitch, String> {
    keystone_config::model_settings::switch("--model-sources", text).map_err(|error| error.detail)
}

/// ADR 0008 amendment 2026-10-08: `--model-sources-plain-http allowed|disabled`.
fn parse_model_sources_plain_http(
    text: &str,
) -> Result<keystone_config::model_source::SourceSwitch, String> {
    keystone_config::model_settings::switch("--model-sources-plain-http", text)
        .map_err(|error| error.detail)
}

/// Owner decision 2026-09-25: `--model-sources-max <size>`, e.g. `500GiB`.
fn parse_model_sources_max(text: &str) -> Result<String, String> {
    keystone_config::model_settings::max_bytes("--model-sources-max", text)
        .map(|_| text.to_owned())
        .map_err(|error| error.detail)
}

/// Design §9: an inference address for `--listen`: a socket address with a
/// non-zero port that is not multicast (the document's rule).
fn parse_listen(text: &str) -> Result<SocketAddr, String> {
    keystone_config::standalone::inference_address(text).ok_or_else(|| {
        "must be an address and port such as 0.0.0.0:8443, 127.0.0.1:8443 or [::]:8443 \
         (non-zero port, not multicast)"
            .to_owned()
    })
}

/// Owner decision 2026-09-25: `--set path=value`; the path is resolved
/// against the role's schema when the role document's kind is known.
fn parse_set(text: &str) -> Result<String, String> {
    match text.split_once('=') {
        Some((path, value)) if !path.is_empty() && !value.is_empty() => Ok(text.to_owned()),
        _ => Err("must be path.to.key=value, e.g. shutdown.drain_timeout=45s".to_owned()),
    }
}

/// `--role server|host|standalone` on `config show`.
fn parse_role(text: &str) -> Result<Role, String> {
    match text {
        "server" => Ok(Role::Server),
        "host" => Ok(Role::Host),
        "standalone" => Ok(Role::Standalone),
        _ => Err("must be server, host or standalone".to_owned()),
    }
}

/// The refusal of a `--management-listen` that is not loopback, without
/// `remote`.
const MANAGEMENT_LOOPBACK: &str =
    "must be a loopback address and port such as 127.0.0.1:7443 (non-zero port)";

/// Owner decision 2026-09-25: `--management-listen`, an address with a
/// non-zero port. ADR 0040 §1: parsing is split from the loopback check,
/// which needs `remote` ([`parse_invocation`]).
fn parse_management_listen(text: &str) -> Result<SocketAddr, String> {
    keystone_config::standalone::parse_management_address(text)
        .ok_or_else(|| MANAGEMENT_LOOPBACK.to_owned())
}

/// ADR 0028 §11 (decided 2026-10-06): `--group-stall-timeout <duration>`.
fn parse_group_stall_timeout(text: &str) -> Result<std::time::Duration, String> {
    keystone_config::remote_roles::group_stall_timeout_value(
        keystone_config::remote_roles::GROUP_STALL_TIMEOUT_FLAG,
        text,
    )
    .map_err(|error| error.detail)
}

/// A positive duration in the configuration's units (`90s`, `20m`, `1h`).
fn parse_timeout(text: &str) -> Result<i64, CliError> {
    keystone_config::effective::parse_duration_ms(text)
        .ok()
        .filter(|ms| *ms > 0)
        .ok_or_else(|| {
            CliError::Clap(clap::Error::raw(
                clap::error::ErrorKind::InvalidValue,
                "--initialize-timeout must be a positive duration such as 90s, 20m or 1h\n",
            ))
        })
}

pub fn parse<I, T>(args: I) -> Result<Command, CliError>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    parse_invocation(args).map(|inv| inv.command)
}

/// Website spec, Docs: the clap definition the CLI reference is generated
/// from. The same `Cli` the binary parses with, so the reference cannot drift.
pub fn command() -> clap::Command {
    <Cli as clap::CommandFactory>::command()
}
