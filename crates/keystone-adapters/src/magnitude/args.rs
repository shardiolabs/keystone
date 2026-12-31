//! ADR 0061 §§4–6: one `magnitude-engine` command from a resolved plan. No
//! shell, no key: the engine listens on loopback without one, Keystone's
//! routed path is the only way in, telemetry is disabled with `--telemetry ""`,
//! and every option Keystone owns is rendered here once.
use std::collections::BTreeMap;

use keystone_config::engine_policy::{
    parse_options, validate_rendered_args, Engine, ProfileArgError,
};
use keystone_config::magnitude::{is_reserved, refused_env_name, KV_CODECS, RESERVED_RENDERED};

use crate::traits::RenderedCommand;

/// Every variable a Magnitude engine may start with (SPEC §13.3, ADR 0061 §5),
/// besides non-refused entries from the resolved engine environment.
pub const ENGINE_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "CUDA_VISIBLE_DEVICES",
    "CUDA_DEVICE_ORDER",
    "HF_HUB_OFFLINE",
    "TRANSFORMERS_OFFLINE",
    "RUST_LOG",
    "KEYSTONE_ENGINE_LOG",
    "DO_NOT_TRACK",
];

/// Variables taken from the agent's own environment when not overridden by
/// `cuda_namespaces`. `HOME` is never inherited: Magnitude gets Keystone's
/// private `0700` home, config, cache, and per-fingerprint kernel cache dirs.
const PASS_THROUGH: &[&str] = &["CUDA_VISIBLE_DEVICES"];

/// ADR 0061 §4: loopback listener only.
const LOOPBACK: &str = "127.0.0.1";

#[derive(Clone, PartialEq, Eq, Default)]
pub struct PlanInputMagnitude {
    pub engine_bin: String,
    pub engine_path_extra: Option<String>,
    pub cuda_home: Option<String>,
    /// Resolved engine environment (profile and deployment).
    pub build_env: BTreeMap<String, String>,
    /// Ordered GGUF model files (one file or all shards of a split model),
    /// rendered as repeatable `--model <path>`.
    pub model_files: Vec<String>,
    /// Optional multimodal projector (`--projector <path>`); `None` renders
    /// `--no-projector` so Magnitude never auto-discovers an unintended file.
    pub mmproj_file: Option<String>,
    /// Optional external draft GGUF (`--draft <path>`).
    pub draft_file: Option<String>,
    pub served_model_name: String,
    pub port: u16,
    /// Declared context window (`--context-tokens`).
    pub context_length: u32,
    /// Optional KV cache codec (`--kv-codec dense|affine-k8v4`).
    pub kv_codec: Option<String>,
    /// Optional hybrid VRAM weight cap (`--weight-cap <bytes>`).
    pub weight_cap_bytes: Option<u64>,
    /// Optional VRAM headroom floor (`--device-room <bytes>`).
    pub device_room_bytes: Option<u64>,
    /// `speculation: off` renders `--method plain`.
    pub speculation_off: bool,
    pub engine_args: Vec<String>,
    pub extra_args: Vec<String>,
    /// Private `0700` `HOME`, `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, and
    /// persistent `--cache-dir` (`<state>/engines/magnitude/<fp>/kernels`).
    pub home_dir: String,
    pub config_dir: String,
    pub cache_dir: String,
    pub kernel_cache_dir: String,
    pub engine_log: Option<String>,
    /// Single-GPU CUDA namespace pinning.
    pub cuda_namespaces: Vec<keystone_config::effective::CudaNamespace>,
}

/// `build_env` values may hold sensitive values, so `Debug` prints keys only.
impl std::fmt::Debug for PlanInputMagnitude {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlanInputMagnitude")
            .field("engine_bin", &self.engine_bin)
            .field("engine_path_extra", &self.engine_path_extra)
            .field("cuda_home", &self.cuda_home)
            .field("build_env", &self.build_env.keys().collect::<Vec<_>>())
            .field("model_files", &self.model_files)
            .field("mmproj_file", &self.mmproj_file)
            .field("draft_file", &self.draft_file)
            .field("served_model_name", &self.served_model_name)
            .field("port", &self.port)
            .field("context_length", &self.context_length)
            .field("kv_codec", &self.kv_codec)
            .field("weight_cap_bytes", &self.weight_cap_bytes)
            .field("device_room_bytes", &self.device_room_bytes)
            .field("speculation_off", &self.speculation_off)
            .field("engine_args", &self.engine_args)
            .field("extra_args", &self.extra_args)
            .field("home_dir", &self.home_dir)
            .field("config_dir", &self.config_dir)
            .field("cache_dir", &self.cache_dir)
            .field("kernel_cache_dir", &self.kernel_cache_dir)
            .field("engine_log", &self.engine_log)
            .field("cuda_namespaces", &self.cuda_namespaces)
            .finish()
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum MagnitudeArgsError {
    #[error("reserved option {0} conflicts with a keystone-owned setting")]
    Reserved(String),
    #[error("duplicate option {0}")]
    Duplicate(String),
    #[error("malformed engine arguments: {0}")]
    Malformed(String),
    #[error("a Magnitude launch needs at least one GGUF model file")]
    NoModel,
    #[error("a Magnitude launch needs a positive context_length")]
    NoContext,
    #[error("{0} is not one of Magnitude's supported kv_codec values")]
    KvCodec(String),
    #[error("weight_cap_bytes and device_room_bytes are mutually exclusive")]
    MutuallyExclusiveMemoryCap,
    #[error("Magnitude cannot serve the route {0:?}; name a non-empty route without outer spaces")]
    ServedName(String),
    #[error("a Magnitude launch needs a non-empty kernel cache directory")]
    NoCacheDir,
    #[error("the rendered command holds reserved option {0} other than as Keystone renders it")]
    RenderedReserved(String),
}

fn pass_through_error(error: ProfileArgError) -> MagnitudeArgsError {
    match error {
        ProfileArgError::Reserved(name) | ProfileArgError::ReservedField { option: name, .. } => {
            MagnitudeArgsError::Reserved(name)
        }
        ProfileArgError::Duplicate(name) => MagnitudeArgsError::Duplicate(name),
        other => MagnitudeArgsError::Malformed(other.to_string()),
    }
}

fn reserved_block(input: &PlanInputMagnitude) -> Vec<String> {
    let mut argv = vec![
        "--host".to_owned(),
        LOOPBACK.to_owned(),
        "--port".to_owned(),
        input.port.to_string(),
    ];
    for file in &input.model_files {
        argv.push("--model".to_owned());
        argv.push(file.clone());
    }
    argv.extend([
        "--served-model".to_owned(),
        input.served_model_name.clone(),
        "--context-tokens".to_owned(),
        input.context_length.to_string(),
        "--device".to_owned(),
        "cuda".to_owned(),
        "--cache-dir".to_owned(),
        input.kernel_cache_dir.clone(),
        "--telemetry".to_owned(),
        String::new(),
    ]);
    if let Some(projector) = &input.mmproj_file {
        argv.extend(["--projector".to_owned(), projector.clone()]);
    } else {
        argv.push("--no-projector".to_owned());
    }
    if let Some(draft) = &input.draft_file {
        argv.extend(["--draft".to_owned(), draft.clone()]);
    }
    if let Some(codec) = &input.kv_codec {
        argv.extend(["--kv-codec".to_owned(), codec.clone()]);
    }
    if let Some(cap) = input.weight_cap_bytes {
        argv.extend(["--weight-cap".to_owned(), cap.to_string()]);
    }
    if let Some(room) = input.device_room_bytes {
        argv.extend(["--device-room".to_owned(), room.to_string()]);
    }
    if input.speculation_off {
        argv.extend(["--method".to_owned(), "plain".to_owned()]);
    }
    argv
}

pub fn render_command(input: &PlanInputMagnitude) -> Result<RenderedCommand, MagnitudeArgsError> {
    if input.model_files.is_empty() || input.model_files.iter().any(|f| f.is_empty()) {
        return Err(MagnitudeArgsError::NoModel);
    }
    if input.context_length == 0 {
        return Err(MagnitudeArgsError::NoContext);
    }
    if input.kernel_cache_dir.is_empty() {
        return Err(MagnitudeArgsError::NoCacheDir);
    }
    if let Some(codec) = &input.kv_codec {
        if !KV_CODECS.contains(&codec.as_str()) {
            return Err(MagnitudeArgsError::KvCodec(codec.clone()));
        }
    }
    if input.weight_cap_bytes.is_some() && input.device_room_bytes.is_some() {
        return Err(MagnitudeArgsError::MutuallyExclusiveMemoryCap);
    }
    let served = &input.served_model_name;
    if served.is_empty() || served.trim() != served {
        return Err(MagnitudeArgsError::ServedName(served.clone()));
    }

    let pass_through: Vec<String> = input
        .engine_args
        .iter()
        .chain(&input.extra_args)
        .cloned()
        .collect();
    validate_rendered_args(Engine::Magnitude, &pass_through, false).map_err(pass_through_error)?;

    if input.speculation_off {
        let stated = parse_options(&pass_through)
            .map_err(|error| MagnitudeArgsError::Malformed(error.to_string()))?;
        if let Some(conflict) = stated.iter().find(|opt| {
            matches!(
                opt.name.as_str(),
                "--method" | "--mtp-proposals" | "--draft-budget"
            )
        }) {
            return Err(MagnitudeArgsError::Reserved(conflict.name.clone()));
        }
    }

    let mut argv = vec![input.engine_bin.clone()];
    argv.extend(reserved_block(input));
    argv.extend(pass_through);
    recheck_rendered(&argv, input.model_files.len())?;

    let mut env = BTreeMap::from([
        ("HOME".to_owned(), input.home_dir.clone()),
        ("XDG_CONFIG_HOME".to_owned(), input.config_dir.clone()),
        ("XDG_CACHE_HOME".to_owned(), input.cache_dir.clone()),
        ("HF_HUB_OFFLINE".to_owned(), "1".to_owned()),
        ("TRANSFORMERS_OFFLINE".to_owned(), "1".to_owned()),
    ]);
    if !input.cuda_namespaces.is_empty() {
        for (name, value) in
            keystone_config::effective::CudaNamespace::environment_of(&input.cuda_namespaces)
        {
            env.insert(name.into(), value);
        }
    }
    Ok(RenderedCommand { argv, env })
}

const RENDERED_ONCE: &[&str] = &[
    "--host",
    "--port",
    "--served-model",
    "--context-tokens",
    "--device",
    "--cache-dir",
    "--telemetry",
];

const RENDERED_AT_MOST_ONCE: &[&str] = &[
    "--projector",
    "--no-projector",
    "--draft",
    "--kv-codec",
    "--weight-cap",
    "--device-room",
];

pub fn recheck_rendered(argv: &[String], expected_models: usize) -> Result<(), MagnitudeArgsError> {
    let args = argv.get(1..).unwrap_or_default();
    if let Some(token) = args
        .iter()
        .find(|token| token.starts_with("--") && token.contains('='))
    {
        return Err(MagnitudeArgsError::RenderedReserved(token.clone()));
    }
    let options =
        parse_options(args).map_err(|error| MagnitudeArgsError::Malformed(error.to_string()))?;
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut device_value: Option<&str> = None;
    let mut telemetry_value: Option<&str> = None;
    let mut host_value: Option<&str> = None;
    for option in &options {
        if !is_reserved(&option.name) {
            continue;
        }
        let rendered = RESERVED_RENDERED
            .iter()
            .find(|row| row.contains(&option.name.as_str()))
            .map(|row| row[0]);
        let Some(head) = rendered else {
            return Err(MagnitudeArgsError::RenderedReserved(option.name.clone()));
        };
        match head {
            "--host" => host_value = option.value.as_deref(),
            "--device" => device_value = option.value.as_deref(),
            "--telemetry" => telemetry_value = option.value.as_deref(),
            _ => {}
        }
        *counts.entry(head).or_default() += 1;
    }
    let count = |head: &str| counts.get(head).copied().unwrap_or(0);
    if let Some(head) = RENDERED_ONCE.iter().find(|head| count(head) != 1) {
        return Err(MagnitudeArgsError::RenderedReserved((*head).to_owned()));
    }
    if count("--model") != expected_models || expected_models == 0 {
        return Err(MagnitudeArgsError::RenderedReserved("--model".to_owned()));
    }
    if host_value != Some(LOOPBACK) {
        return Err(MagnitudeArgsError::RenderedReserved("--host".to_owned()));
    }
    if device_value != Some("cuda") {
        return Err(MagnitudeArgsError::RenderedReserved("--device".to_owned()));
    }
    if telemetry_value != Some("") {
        return Err(MagnitudeArgsError::RenderedReserved(
            "--telemetry".to_owned(),
        ));
    }
    if let Some(head) = RENDERED_AT_MOST_ONCE.iter().find(|head| count(head) > 1) {
        return Err(MagnitudeArgsError::RenderedReserved((*head).to_owned()));
    }
    if count("--projector") + count("--no-projector") != 1 {
        return Err(MagnitudeArgsError::RenderedReserved(
            "--projector".to_owned(),
        ));
    }
    if count("--weight-cap") + count("--device-room") > 1 {
        return Err(MagnitudeArgsError::MutuallyExclusiveMemoryCap);
    }
    Ok(())
}

/// The closed environment one Magnitude launch starts with (SPEC §13.3,
/// ADR 0061 §5): rendered variables (`HOME`, `XDG_*`, offline flags, CUDA
/// pinning), closed `PATH`, `RUST_LOG` (default `info`, overrideable via
/// `build_env`), non-refused `build_env` vars, and `DO_NOT_TRACK=1` unless
/// telemetry is allowed. Zero `SEISMIC_*`, `MAGNITUDE_*`, or `OTEL_*` ever
/// reach the child.
pub fn engine_environment(
    rendered: &BTreeMap<String, String>,
    plan: &PlanInputMagnitude,
    inherited: &dyn Fn(&str) -> Option<String>,
    telemetry: crate::engine_telemetry::EngineTelemetry,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for name in PASS_THROUGH {
        if let Some(value) = inherited(name) {
            env.insert((*name).to_owned(), value);
        }
    }
    env.insert("RUST_LOG".to_owned(), "info".to_owned());
    env.extend(
        plan.build_env
            .iter()
            .filter(|(name, _)| !refused_env_name(name))
            .map(|(k, v)| (k.clone(), v.clone())),
    );
    // Rendered variables always win over inherited / build_env variables.
    env.extend(rendered.iter().map(|(k, v)| (k.clone(), v.clone())));
    env.insert(
        "PATH".into(),
        crate::engine_env::tool_path(
            plan.engine_path_extra.as_deref(),
            plan.cuda_home.as_deref(),
            crate::engine_env::SYSTEM_PATH,
        ),
    );
    if let Some(log) = &plan.engine_log {
        env.insert("KEYSTONE_ENGINE_LOG".into(), log.clone());
    }
    crate::engine_telemetry::apply(&mut env, crate::engine_telemetry::DO_NOT_TRACK, telemetry);
    env.retain(|name, _| {
        ENGINE_ENV_ALLOWLIST.contains(&name.as_str())
            || (plan.build_env.contains_key(name) && !refused_env_name(name))
    });
    env
}
