//! ADR 0061 §§4–6, 9: the one Magnitude launch builder the host agent and
//! embedded coordinator both use (SPEC §3: the paths cannot drift). Reads the
//! checkpoint on the host that launches so GGUF shards, projector, draft model,
//! and `--numerical-profile` path confinement resolve against real files.
use std::path::{Path, PathBuf};

use keystone_config::checkpoint_layout::{pick_draft_gguf_confined, pick_gguf, projector_file};
use keystone_config::effective::{EffectiveDeployment, Speculation};
use keystone_config::engine_policy::{parse_options, sensitivity, Engine, Sensitivity};
use keystone_domain::launch::LaunchSettings;

use super::args::PlanInputMagnitude;

/// ADR 0061 §5: the private `0700` directories created under `<state>/engines/magnitude`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MagnitudeDirs {
    pub home: PathBuf,
    pub config: PathBuf,
    pub cache: PathBuf,
    /// `<state>/engines/magnitude/<build_fingerprint>/kernels`, passed as `--cache-dir`.
    pub kernels: PathBuf,
}

#[derive(Debug, thiserror::Error)]
pub enum MagnitudePlanError {
    #[error("the frozen profile declares Magnitude but carries another family's launch settings")]
    OtherFamily,
    #[error("the deployment serves no route")]
    NoRoute,
    #[error("{0}")]
    Unresolved(String),
    #[error("a Magnitude deployment states context_length")]
    NoContext,
    #[error("{0}")]
    Checkpoint(String),
    #[error("the selected GPU cannot be pinned")]
    UnpinnableDevice,
    #[error("{0} names a path outside the approved paths")]
    PathNotApproved(String),
    #[error("Magnitude v1 supports single-GPU launches only")]
    MultiGpuUnsupported,
}

pub fn plan_from_effective(
    effective: &EffectiveDeployment,
    port: u16,
    engine_log: String,
    dirs: &MagnitudeDirs,
) -> Result<PlanInputMagnitude, MagnitudePlanError> {
    let profile = &effective.profile;
    let LaunchSettings::Magnitude(settings) = &effective.engine_config else {
        return Err(MagnitudePlanError::OtherFamily);
    };
    if effective.local_tensor_parallel() > 1 {
        return Err(MagnitudePlanError::MultiGpuUnsupported);
    }
    let served_model_name = effective
        .routes
        .first()
        .cloned()
        .ok_or(MagnitudePlanError::NoRoute)?;
    let checkpoint = PathBuf::from(
        effective
            .model
            .require_resolved_path()
            .map_err(|error| MagnitudePlanError::Unresolved(error.to_string()))?,
    );
    let gguf = pick_gguf(&checkpoint, settings.gguf_file.as_deref())
        .map_err(MagnitudePlanError::Checkpoint)?;
    let model_files: Vec<String> = gguf
        .files
        .iter()
        .map(|relative| display(&checkpoint.join(relative)))
        .collect();
    let mmproj_file = settings
        .mmproj_file
        .as_deref()
        .map(|file| projector_file(&checkpoint, file))
        .transpose()
        .map_err(MagnitudePlanError::Checkpoint)?
        .map(|relative| display(&checkpoint.join(relative)));

    let draft_file = if let Some(draft) = &effective.model.draft {
        let draft_dir = PathBuf::from(draft.resolved_path.as_deref().ok_or_else(|| {
            MagnitudePlanError::Unresolved("the drafter resolves to no directory".into())
        })?);
        let draft_gguf = pick_draft_gguf_confined(
            draft.store(&effective.host),
            &draft_dir,
            matches!(
                draft.source,
                keystone_config::model_source::ModelSource::Local { .. }
            ),
            settings.draft_file.as_deref(),
        )
        .map_err(MagnitudePlanError::Checkpoint)?;
        Some(display(&draft_dir.join(draft_gguf.file)))
    } else if let Some(draft) = settings.draft_file.as_deref() {
        let draft_gguf =
            pick_gguf(&checkpoint, Some(draft)).map_err(MagnitudePlanError::Checkpoint)?;
        Some(display(&checkpoint.join(draft_gguf.file)))
    } else {
        None
    };

    // Launch-time path confinement for `--numerical-profile` (symlink-resolved).
    let approved: Vec<PathBuf> = profile
        .security
        .approved_paths
        .iter()
        .filter_map(|root| std::fs::canonicalize(root).ok())
        .collect();
    let options = parse_options(&settings.extra_args)
        .map_err(|error| MagnitudePlanError::Unresolved(error.to_string()))?;
    for option in options {
        if let Some(Sensitivity::Path { .. }) = sensitivity(Engine::Magnitude, &option.name) {
            let value = option.value.unwrap_or_default();
            let inside = std::fs::canonicalize(&value)
                .is_ok_and(|real| approved.iter().any(|root| real.starts_with(root)));
            if !inside {
                return Err(MagnitudePlanError::PathNotApproved(option.name));
            }
        }
    }

    Ok(PlanInputMagnitude {
        engine_bin: profile.executable.clone(),
        engine_path_extra: Path::new(&profile.executable)
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .map(display),
        cuda_home: profile.cuda_home.clone(),
        build_env: effective.engine_env.values(),
        model_files,
        mmproj_file,
        draft_file,
        served_model_name,
        port,
        context_length: settings
            .common
            .context_length
            .ok_or(MagnitudePlanError::NoContext)?,
        kv_codec: settings.kv_codec.clone(),
        weight_cap_bytes: settings
            .weight_cap_bytes
            .map(|v| {
                u64::try_from(v)
                    .map_err(|_| MagnitudePlanError::Unresolved("negative weight_cap_bytes".into()))
            })
            .transpose()?,
        device_room_bytes: settings
            .device_room_bytes
            .map(|v| {
                u64::try_from(v).map_err(|_| {
                    MagnitudePlanError::Unresolved("negative device_room_bytes".into())
                })
            })
            .transpose()?,
        speculation_off: effective.speculation == Some(Speculation::Off),
        engine_args: profile.args.clone(),
        extra_args: settings.extra_args.clone(),
        home_dir: display(&dirs.home),
        config_dir: display(&dirs.config),
        cache_dir: display(&dirs.cache),
        kernel_cache_dir: display(&dirs.kernels),
        engine_log: Some(engine_log),
        cuda_namespaces: effective
            .cuda_namespaces()
            .map_err(|_| MagnitudePlanError::UnpinnableDevice)?
            .unwrap_or_default(),
    })
}

fn display(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}
