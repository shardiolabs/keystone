//! SPEC §13.3 / T67 (issue #371): what a local model directory must hold
//! before vLLM or SGLang is started from it.
//!
//! Both engines start with the Hub offline switches pinned, so a directory
//! (or a partial `model.source.huggingface.files` snapshot) without a config
//! or tokenizer file cannot fetch what it lacks. The launch is refused by
//! name before any effect instead of failing late inside the engine. The
//! refusal is one closed code naming what is missing, never a path or value.

use std::path::{Path, PathBuf};

use keystone_domain::launch::LaunchSettings;

use crate::effective::{EffectiveDeployment, ModelSource};
use crate::engine_policy::Engine;

/// The model directory holds no config file.
pub const MISSING_CONFIG: &str = "source_incomplete:config";
/// The model directory holds no tokenizer vocabulary file.
pub const MISSING_TOKENIZER: &str = "source_incomplete:tokenizer";
/// The draft model's directory holds no config file.
pub const MISSING_DRAFT_CONFIG: &str = "source_incomplete:draft_config";
/// The target and draft models have proven incompatible tokenizers or
/// vocabularies for draft-model speculative decoding.
pub const DRAFT_TOKENIZER_MISMATCH: &str = "draft_incompatible:tokenizer";
/// ADR 0062 §4: deployment declares `engine_config.multimodal.images.enabled: true`,
/// but the materialized checkpoint lacks multimodal config evidence, forces
/// `language_model_only: true`, has malformed processor JSON, or fails projector
/// confinement/anti-aliasing checks.
pub const CHECKPOINT_NOT_MULTIMODAL: &str = "checkpoint_not_multimodal";

/// Maximum size of local JSON metadata files (`config.json`, `processor_config.json`,
/// `preprocessor_config.json`) inspected by ADR 0062 §4 multimodal checkpoint checks.
pub const MAX_MULTIMODAL_METADATA_BYTES: u64 = 4 * 1024 * 1024;

/// Every closed `source_incomplete:*` code this check refuses with.
pub const CODES: &[&str] = &[MISSING_CONFIG, MISSING_TOKENIZER, MISSING_DRAFT_CONFIG];

/// Every closed `draft_incompatible:*` code this check refuses with.
pub const DRAFT_INCOMPATIBLE_CODES: &[&str] = &[DRAFT_TOKENIZER_MISMATCH];

/// Config files that satisfy a local checkpoint for vLLM and SGLang loaders
/// (`config.json` for standard Hugging Face checkpoints; `params.json` for
/// Mistral-format checkpoints loaded by `mistral_common` / vLLM).
pub const CONFIG_FILES: &[&str] = &["config.json", "params.json"];

/// Tokenizer vocabulary/model files accepted by `transformers`, vLLM, SGLang,
/// and `mistral_common` loaders (at least one must be present alongside a
/// config file unless overridden). Metadata-only `tokenizer_config.json` is
/// deliberately excluded because it carries no vocabulary on its own.
pub const TOKENIZER_FILES: &[&str] = &[
    "tokenizer.json",
    "tokenizer.model",
    "tokenizer.model.v3",
    "tekken.json",
    "spiece.model",
    "sentencepiece.bpe.model",
    "vocab.json",
    "vocab.txt",
    "tiktoken.model",
    // Qwen's first-generation checkpoints (for example Qwen/Qwen-7B) ship
    // their vocabulary under this name, loaded by the repository's own
    // tokenizer class.
    "qwen.tiktoken",
];

/// Which files [`check_local_hf_source`] requires in a local checkpoint
/// directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalHfSourceCheck {
    pub require_config: bool,
    pub require_tokenizer: bool,
}

impl LocalHfSourceCheck {
    /// Standard target model: requires both a config file and a tokenizer file.
    pub const TARGET: Self = Self {
        require_config: true,
        require_tokenizer: true,
    };

    /// Speculative draft model (for example EAGLE or MTP heads): consumes
    /// target token IDs rather than raw text, so a config file is required
    /// but a separate tokenizer is not.
    pub const DRAFT: Self = Self {
        require_config: true,
        require_tokenizer: false,
    };

    /// The check for a vLLM launch, honouring admitted pass-through overrides
    /// (`--tokenizer` skips the tokenizer check; `--hf-config-path` skips the
    /// config check). Preserves exact legacy matching when `multimodal` is omitted.
    pub fn from_vllm_args<'a>(args: impl IntoIterator<Item = &'a str>) -> Self {
        let mut check = Self::TARGET;
        for arg in args {
            if arg == "--tokenizer" || arg.starts_with("--tokenizer=") {
                check.require_tokenizer = false;
            } else if arg == "--hf-config-path" || arg.starts_with("--hf-config-path=") {
                check.require_config = false;
            }
        }
        check
    }

    /// ADR 0062 §4: vLLM check for deployments declaring `engine_config.multimodal`,
    /// recognizing both `--hf-config-path` and `--hf_config_path`.
    fn from_vllm_args_multimodal<'a>(args: impl IntoIterator<Item = &'a str>) -> Self {
        let mut check = Self::TARGET;
        for arg in args {
            let name = arg.split_once('=').map_or(arg, |(n, _)| n);
            let normalized = name.replace('_', "-");
            if normalized == "--tokenizer" {
                check.require_tokenizer = false;
            } else if normalized == "--hf-config-path" {
                check.require_config = false;
            }
        }
        check
    }
}

/// What a local checkpoint directory lacks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Missing {
    Config,
    Tokenizer,
}

/// Whether the directory `root` holds what `check` requires. Only an existing
/// directory is checked: any other path (a name the engine resolves itself, a
/// path a test never created) passes.
pub fn check_local_hf_source(root: &Path, check: LocalHfSourceCheck) -> Result<(), Missing> {
    if !root.is_dir() {
        return Ok(());
    }
    let holds = |names: &[&str]| names.iter().any(|name| root.join(name).is_file());
    if check.require_config && !holds(CONFIG_FILES) {
        return Err(Missing::Config);
    }
    if check.require_tokenizer && !holds(TOKENIZER_FILES) {
        return Err(Missing::Tokenizer);
    }
    Ok(())
}

/// The value of the last `--flag value` or `--flag=value` among `args`.
fn pass_through<'a>(args: impl IntoIterator<Item = &'a str>, flag: &str) -> Option<&'a str> {
    let mut value = None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        if arg == flag {
            value = args.next();
        } else if let Some(stated) = arg
            .strip_prefix(flag)
            .and_then(|rest| rest.strip_prefix('='))
        {
            value = Some(stated);
        }
    }
    value
}

/// Like [`pass_through`], matching both `-` and `_` long-option spellings
/// (used only for opted-in `engine_config.multimodal` deployments to preserve A2).
fn pass_through_normalized<'a>(
    args: impl IntoIterator<Item = &'a str>,
    flag: &str,
) -> Option<&'a str> {
    let mut value = None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let (name, inline) = match arg.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None => (arg, None),
        };
        if name.replace('_', "-") == flag {
            value = match inline {
                Some(stated) => Some(stated),
                None => args.next(),
            };
        }
    }
    value
}

/// Whether a vLLM pass-through that names an absolute local path names
/// something that can stand in for the model directory's own file: the path
/// must be a regular file or a directory holding one of `names`. Any other
/// value (a name the engine resolves itself) is not checked.
fn pass_through_holds(target: Option<&str>, names: &[&str]) -> bool {
    let Some(path) = target.map(Path::new).filter(|path| path.is_absolute()) else {
        return true;
    };
    let Ok(metadata) = path.metadata() else {
        return false;
    };
    metadata.is_file() || (metadata.is_dir() && names.iter().any(|name| path.join(name).is_file()))
}

/// SPEC §13.3 / T67: the closed code a launch of `effective` is refused with
/// on this machine when its model directory, or its draft model's, lacks a
/// file the engine cannot start offline without, or when a `draft-model`
/// speculative pair has proven incompatible tokenizer/vocabulary metadata
/// (`draft_incompatible:tokenizer`).
///
/// Missing-file checks apply to vLLM and SGLang. Draft compatibility checks
/// are negative checks only, scoped strictly to engine paths whose pinned
/// upstream source unconditionally rejects the pair:
/// - `llama.cpp` v1.1.0 (`17152752`): `--spec-type` explicitly enabling
///   `draft-simple` (`common/speculative.cpp:285, 108-167, 3366`).
/// - `vLLM` `v0.35.0`: `--speculative-config` with explicit
///   `"method": "draft_model"` (`vllm/config/speculative.py:2063-2078`,
///   `vllm/v1/worker/gpu/spec_decode/standalone_ar/config.py:11, 15`).
///
/// Unreadable files, absent metadata, omitted method selectors, and
/// specialized drafter methods (EAGLE, MTP, DFlash, DSpark, LiLiCorr, n-gram)
/// are never refused. SGLang is not checked until pinned upstream source
/// confirms an unconditional vocabulary-size refusal for `STANDALONE`.
pub fn check_effective(effective: &EffectiveDeployment) -> Result<(), &'static str> {
    match effective.profile.engine {
        Engine::Vllm => {
            let args = || {
                effective
                    .profile
                    .args
                    .iter()
                    .chain(effective.engine_config.extra_args())
                    .map(String::as_str)
            };
            let multimodal_declared = effective.engine_config.common().multimodal.is_some();
            let hf_cfg = if multimodal_declared {
                pass_through_normalized(args(), "--hf-config-path")
            } else {
                pass_through(args(), "--hf-config-path")
            };
            if !pass_through_holds(hf_cfg, CONFIG_FILES) {
                return Err(MISSING_CONFIG);
            }
            if !pass_through_holds(pass_through(args(), "--tokenizer"), TOKENIZER_FILES) {
                return Err(MISSING_TOKENIZER);
            }
            let check = if multimodal_declared {
                LocalHfSourceCheck::from_vllm_args_multimodal(args())
            } else {
                LocalHfSourceCheck::from_vllm_args(args())
            };
            if let Some(root) = effective.model.resolved_path.as_deref() {
                check_local_hf_source(Path::new(root), check).map_err(|missing| match missing {
                    Missing::Config => MISSING_CONFIG,
                    Missing::Tokenizer => MISSING_TOKENIZER,
                })?;
            }
            if let Some(draft) = effective.drafter_location() {
                check_local_hf_source(&draft.path, LocalHfSourceCheck::DRAFT)
                    .map_err(|_| MISSING_DRAFT_CONFIG)?;
            }
        }
        Engine::Sglang => {
            if let Some(root) = effective.model.resolved_path.as_deref() {
                check_local_hf_source(Path::new(root), LocalHfSourceCheck::TARGET).map_err(
                    |missing| match missing {
                        Missing::Config => MISSING_CONFIG,
                        Missing::Tokenizer => MISSING_TOKENIZER,
                    },
                )?;
            }
            if let Some(draft) = effective.drafter_location() {
                check_local_hf_source(&draft.path, LocalHfSourceCheck::DRAFT)
                    .map_err(|_| MISSING_DRAFT_CONFIG)?;
            }
        }
        Engine::Llamacpp | Engine::Magnitude => {}
        _ => return Ok(()),
    }
    check_draft_tokenizer_compatibility(effective)?;
    check_multimodal_checkpoint(effective)
}

/// Bounded read and parse of a local JSON file (`<= MAX_MULTIMODAL_METADATA_BYTES`)
/// with symlink confinement inside `confined_root` when provided.
fn read_bounded_json(path: &Path, confined_root: Option<&Path>) -> Result<serde_json::Value, ()> {
    let canonical = std::fs::canonicalize(path).map_err(|_| ())?;
    if let Some(root) = confined_root {
        let canonical_root = std::fs::canonicalize(root).map_err(|_| ())?;
        if !canonical.starts_with(&canonical_root) {
            return Err(());
        }
    }
    let meta = std::fs::metadata(&canonical).map_err(|_| ())?;
    if !meta.is_file() || meta.len() > MAX_MULTIMODAL_METADATA_BYTES {
        return Err(());
    }
    let text = std::fs::read_to_string(&canonical).map_err(|_| ())?;
    serde_json::from_str(&text).map_err(|_| ())
}

/// ADR 0062 §4–§5: observe whether a local materialized vLLM/SGLang multimodal
/// checkpoint supplies `processor_config.json` or `preprocessor_config.json`.
/// Returns `Some("present")` or `Some("absent")` only for local existing
/// directories on `images.enabled: true` vLLM/SGLang deployments; `None`
/// otherwise (never touches remote paths).
pub fn observed_processor_config_evidence(effective: &EffectiveDeployment) -> Option<&'static str> {
    if !matches!(effective.profile.engine, Engine::Vllm | Engine::Sglang) {
        return None;
    }
    if !effective
        .engine_config
        .common()
        .multimodal
        .as_ref()
        .is_some_and(|mm| mm.images.enabled)
    {
        return None;
    }
    let root = Path::new(effective.model.resolved_path.as_deref()?);
    if !root.is_dir() {
        return None;
    }
    if root.join("processor_config.json").is_file()
        || root.join("preprocessor_config.json").is_file()
    {
        Some("present")
    } else {
        Some("absent")
    }
}

/// ADR 0062 §4: internal diagnostic reason accompanying a
/// [`CHECKPOINT_NOT_MULTIMODAL`] refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MultimodalCheckpointError {
    pub code: &'static str,
    pub reason: &'static str,
}

/// Resolve the symlink confinement boundary for a materialized checkpoint at
/// `root`: uses the host's `model_store.path` when `root` resides inside it
/// (supporting Hugging Face `snapshots/<rev>/<file> -> ../../blobs/<hash>`
/// layouts identically to the checkpoint digest walker), falling back to `root`.
fn checkpoint_confinement_root(effective: &EffectiveDeployment, root: &Path) -> PathBuf {
    let store = effective.host.model_store.as_path();
    if !store.as_os_str().is_empty() {
        if let (Ok(canon_root), Ok(canon_store)) =
            (std::fs::canonicalize(root), std::fs::canonicalize(store))
        {
            if canon_root.starts_with(&canon_store) {
                return canon_store;
            }
        }
    }
    root.to_path_buf()
}

/// ADR 0062 §4: verify that a materialized checkpoint satisfies an explicit
/// `engine_config.multimodal.images.enabled: true` declaration.
pub fn check_multimodal_checkpoint(effective: &EffectiveDeployment) -> Result<(), &'static str> {
    inspect_multimodal_checkpoint(effective).map_err(|err| err.code)
}

/// ADR 0062 §4: as [`check_multimodal_checkpoint`], preserving the closed
/// internal evidence reason (`no_multimodal_config`,
/// `language_model_only_checkpoint`, `malformed_processor_config`,
/// `invalid_mmproj_file`, `mmproj_aliases_model`, `invalid_model_override`).
pub fn inspect_multimodal_checkpoint(
    effective: &EffectiveDeployment,
) -> Result<(), MultimodalCheckpointError> {
    let fail = |reason: &'static str| MultimodalCheckpointError {
        code: CHECKPOINT_NOT_MULTIMODAL,
        reason,
    };
    if !effective
        .engine_config
        .common()
        .multimodal
        .as_ref()
        .is_some_and(|mm| mm.images.enabled)
    {
        return Ok(());
    }
    let Some(root_str) = effective.model.resolved_path.as_deref() else {
        return Ok(());
    };
    let root = Path::new(root_str);
    if !root.is_dir() {
        return Ok(());
    }
    let confined_store = checkpoint_confinement_root(effective, root);
    match effective.profile.engine {
        Engine::Llamacpp => {
            let LaunchSettings::Llamacpp(settings) = &effective.engine_config else {
                return Err(fail("invalid_mmproj_file"));
            };
            let Some(mmproj) = settings.mmproj_file.as_deref() else {
                return Err(fail("invalid_mmproj_file"));
            };
            let mmproj_rel =
                crate::checkpoint_layout::projector_file_confined(root, &confined_store, mmproj)
                    .map_err(|_| fail("invalid_mmproj_file"))?;
            // Match `llamacpp/frozen.rs` PLE-aware shard selection and fail
            // closed if the model GGUF set cannot be selected cleanly.
            let pick = crate::checkpoint_layout::pick_gguf_with_ple(
                root,
                settings.gguf_file.as_deref(),
                settings.ple_file.as_deref(),
            )
            .map_err(|_| fail("invalid_mmproj_file"))?;
            let mut model_files = pick.files;
            if let Some(gguf) = settings.gguf_file.as_deref() {
                let rel = crate::llamacpp::checkpoint_file(gguf)
                    .map_err(|_| fail("invalid_mmproj_file"))?;
                model_files.push(rel);
            }
            if crate::checkpoint_layout::projector_aliases_model(root, &model_files, &mmproj_rel) {
                return Err(fail("mmproj_aliases_model"));
            }
            Ok(())
        }
        Engine::Magnitude => {
            let LaunchSettings::Magnitude(settings) = &effective.engine_config else {
                return Err(fail("invalid_mmproj_file"));
            };
            let Some(mmproj) = settings.mmproj_file.as_deref() else {
                return Err(fail("invalid_mmproj_file"));
            };
            let mmproj_rel =
                crate::checkpoint_layout::projector_file_confined(root, &confined_store, mmproj)
                    .map_err(|_| fail("invalid_mmproj_file"))?;
            let pick = crate::checkpoint_layout::pick_gguf(root, settings.gguf_file.as_deref())
                .map_err(|_| fail("invalid_mmproj_file"))?;
            let mut model_files = pick.files;
            if let Some(gguf) = settings.gguf_file.as_deref() {
                let rel = crate::magnitude::checkpoint_file(gguf)
                    .map_err(|_| fail("invalid_mmproj_file"))?;
                model_files.push(rel);
            }
            if crate::checkpoint_layout::projector_aliases_model(root, &model_files, &mmproj_rel) {
                return Err(fail("mmproj_aliases_model"));
            }
            Ok(())
        }
        Engine::Vllm | Engine::Sglang => {
            let all_args: Vec<String> = effective
                .profile
                .args
                .iter()
                .chain(effective.engine_config.extra_args())
                .cloned()
                .collect();
            // Resolve effective `config.json` path (honoring normalized
            // `--hf-config-path` / `--hf_config_path` on vLLM; fail closed if
            // the override is relative or cannot be read).
            let (config_path, confined_root) = if effective.profile.engine == Engine::Vllm {
                let cfg_overrides = long_option_values(&all_args, "--hf-config-path");
                if let Some(override_str) = cfg_overrides.last() {
                    let override_path = Path::new(override_str);
                    if !override_path.is_absolute() {
                        return Err(fail("invalid_model_override"));
                    }
                    if override_path.is_dir() {
                        (
                            override_path.join("config.json"),
                            Some(override_path.to_path_buf()),
                        )
                    } else {
                        (override_path.to_path_buf(), None)
                    }
                } else {
                    (root.join("config.json"), Some(confined_store.clone()))
                }
            } else {
                (root.join("config.json"), Some(confined_store.clone()))
            };
            let mut config = read_bounded_json(&config_path, confined_root.as_deref())
                .map_err(|_| fail("no_multimodal_config"))?;
            let Some(config_obj) = config.as_object_mut() else {
                return Err(fail("no_multimodal_config"));
            };
            // Apply engine-specific JSON overrides AND dotted subkeys
            // (e.g. `--hf-overrides.language_model_only=true`) to compute the
            // effective config; refuse any override that cannot be faithfully
            // evaluated.
            let override_flag = match effective.profile.engine {
                Engine::Vllm => "--hf-overrides",
                Engine::Sglang => "--json-model-override-args",
                _ => unreachable!(),
            };
            apply_config_overrides(&all_args, override_flag, config_obj)
                .map_err(|()| fail("invalid_model_override"))?;
            // Explicit `language_model_only: true` in effective config fails closed.
            if config_obj.get("language_model_only") == Some(&serde_json::Value::Bool(true)) {
                return Err(fail("language_model_only_checkpoint"));
            }
            // Positive multimodal architecture/config evidence in effective `config.json`
            // (ADR 0062 §4): object vision block, non-empty string vision tower, or
            // recognized multimodal `architectures` entry.
            const VISION_OBJECT_KEYS: &[&str] = &[
                "vision_config",
                "visual",
                "vision_tower",
                "vision_encoder",
                "mm_projector",
                "img_processor",
            ];
            let has_vision_object = VISION_OBJECT_KEYS
                .iter()
                .any(|key| config_obj.get(*key).is_some_and(|v| v.is_object()));
            let has_vision_tower_str = ["vision_tower", "mm_vision_tower"].iter().any(|key| {
                config_obj
                    .get(*key)
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty())
            });
            let has_vision_arch = config_obj
                .get("architectures")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|archs| {
                    archs.iter().filter_map(serde_json::Value::as_str).any(|a| {
                        a.ends_with("VLForConditionalGeneration")
                            || a.ends_with("ForImageTextToText")
                            || a.ends_with("ForVision2Seq")
                            || a.starts_with("Llava")
                            || a.starts_with("Pixtral")
                            || a.starts_with("PaliGemma")
                            || a.starts_with("InternVL")
                            || a.starts_with("Qwen2VL")
                            || a.starts_with("Qwen2_5_VL")
                            || a.starts_with("Qwen3VL")
                            || a.starts_with("Phi3V")
                            || a.starts_with("Idefics")
                            || a.starts_with("Molmo")
                            || a.starts_with("MiniCPMV")
                            || a.starts_with("KimiVL")
                            || matches!(
                                a,
                                "Gemma3ForConditionalGeneration"
                                    | "Gemma4ForConditionalGeneration"
                                    | "Mistral3ForConditionalGeneration"
                                    | "MllamaForConditionalGeneration"
                                    | "Llama4ForConditionalGeneration"
                            )
                    })
                });
            if !has_vision_object && !has_vision_tower_str && !has_vision_arch {
                return Err(fail("no_multimodal_config"));
            }
            // Optional processor metadata: validate bounded JSON when present,
            // do not hard-fail when absent (e.g. production VLM packs that rely
            // on engine built-in processor defaults).
            for processor_file in ["processor_config.json", "preprocessor_config.json"] {
                let path = root.join(processor_file);
                if path.exists() || path.symlink_metadata().is_ok() {
                    let parsed = read_bounded_json(&path, Some(&confined_store))
                        .map_err(|_| fail("malformed_processor_config"))?;
                    if !parsed.is_object() {
                        return Err(fail("malformed_processor_config"));
                    }
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Read `vocab_size` from a Hugging Face `config.json`, preferring
/// `text_config.vocab_size` over top-level `vocab_size` to match vLLM
/// `v0.35.0`'s `ModelConfig.get_vocab_size()` (`vllm/config/model.py:1875`,
/// reading `hf_text_config` for multimodal checkpoints). Returns `None` when
/// absent, unreadable, or non-positive.
fn read_hf_vocab_size(path: &Path) -> Option<u64> {
    let config_path = if path.is_file() {
        path.to_path_buf()
    } else if path.is_dir() {
        path.join("config.json")
    } else {
        return None;
    };
    let text = std::fs::read_to_string(config_path).ok()?;
    let json: serde_json::Value = serde_json::from_str(&text).ok()?;
    json.get("text_config")
        .and_then(|t| t.get("vocab_size"))
        .or_else(|| json.get("vocab_size"))
        .and_then(serde_json::Value::as_u64)
        .filter(|&size| size > 0)
}

/// Apply whole-JSON (`--flag '{"k":v}'`) and dotted subkey
/// (`--flag.subkey=val` / `--flag.subkey val`) overrides onto `config_obj`,
/// failing closed on malformed or unevaluable overrides (ADR 0062 §4).
fn apply_config_overrides(
    args: &[String],
    canonical: &str,
    config_obj: &mut serde_json::Map<String, serde_json::Value>,
) -> Result<(), ()> {
    let dotted_prefix = format!("{canonical}.");
    let mut iter = args.iter();
    while let Some(token) = iter.next() {
        if !token.starts_with("--") {
            continue;
        }
        let (raw_name, inline) = match token.split_once('=') {
            Some((name, val)) => (name, Some(val)),
            None => (token.as_str(), None),
        };
        let normalized = raw_name.replace('_', "-");
        if normalized == canonical {
            let val = match inline {
                Some(v) => v,
                None => iter.next().map(String::as_str).ok_or(())?,
            };
            let parsed: serde_json::Value = serde_json::from_str(val).map_err(|_| ())?;
            let map = parsed.as_object().ok_or(())?;
            for (k, v) in map {
                config_obj.insert(k.clone(), v.clone());
            }
        } else if let Some(subkey_raw) = raw_name
            .strip_prefix(&dotted_prefix)
            .or_else(|| normalized.strip_prefix(&dotted_prefix))
        {
            // Refuse nested dotted paths or empty keys we cannot evaluate faithfully.
            if subkey_raw.is_empty() || subkey_raw.contains('.') {
                return Err(());
            }
            let val = match inline {
                Some(v) => v,
                None => iter.next().map(String::as_str).ok_or(())?,
            };
            let parsed_val: serde_json::Value = serde_json::from_str(val)
                .unwrap_or_else(|_| serde_json::Value::String(val.to_owned()));
            // Normalize dashes in dotted subkey to underscores for config.json keys.
            let key = subkey_raw.replace('-', "_");
            config_obj.insert(key, parsed_val);
        }
    }
    Ok(())
}

/// Extract every value passed to a long flag `canonical` (matching both `-`
/// and `_` spellings, and both `--flag value` and `--flag=value` forms).
fn long_option_values<'a>(args: &'a [String], canonical: &str) -> Vec<&'a str> {
    let mut values = Vec::new();
    let mut iter = args.iter();
    while let Some(token) = iter.next() {
        if !token.starts_with("--") {
            continue;
        }
        let (raw_name, inline) = match token.split_once('=') {
            Some((name, val)) => (name, Some(val)),
            None => (token.as_str(), None),
        };
        let normalized = raw_name.replace('_', "-");
        if normalized != canonical {
            continue;
        }
        if let Some(val) = inline {
            values.push(val);
        } else if let Some(val) = iter.next() {
            values.push(val.as_str());
        }
    }
    values
}

/// Whether vLLM's `--speculative-config` explicitly selects `draft_model`.
///
/// In vLLM `v0.35.0`, `SpeculativeConfig.verify_equal_vocab_size_if_draft_model`
/// (`vllm/config/speculative.py:2063-2078`) raises `ValueError` unconditionally
/// when `draft_has_own_vocab` is true, and `StandaloneARSpeculatorConfig`
/// (`vllm/v1/worker/gpu/spec_decode/standalone_ar/config.py:11, 15`,
/// `base_method = "draft_model"`) is the only speculator with
/// `draft_has_own_vocab = True`. When `method` is omitted, vLLM auto-detects
/// EAGLE/DFlash/DSpark/MTP/declared speculators from the draft checkpoint
/// (`vllm/v1/worker/gpu/spec_decode/speculator_config.py:500-528`), so omitted
/// `method` and non-object JSON return `false`.
fn vllm_is_draft_model_method(args: &[String]) -> bool {
    let Some(raw) = long_option_values(args, "--speculative-config")
        .into_iter()
        .last()
    else {
        return false;
    };
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(raw) else {
        return false;
    };
    map.get("method")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|method| method == "draft_model")
}

/// Whether llama.cpp's `--spec-type` arguments explicitly enable
/// `draft-simple`.
///
/// In llama.cpp v1.1.0 (`17152752`):
/// - `common/arg.cpp:4345-4352` appends every `--spec-type` occurrence's
///   comma-separated items; within one occurrence, any `"none"` item yields
///   `{NONE}` (`common/speculative.cpp:2955-2965`).
/// - `common/speculative.cpp:285, 3366` calls `common_speculative_are_compatible`
///   only from `common_speculative_impl_draft_simple` (`draft-simple`).
/// - When `--spec-type` is omitted (`common/common.h:394`,
///   `common/arg.cpp:581-586`), llama.cpp only auto-detects `draft-dflash`
///   (including DFlash2/DSpark/LiLiCorr) or `draft-mtp`, never `draft-simple`.
fn llamacpp_has_draft_simple_spec_type(args: &[String]) -> bool {
    for raw in long_option_values(args, "--spec-type") {
        let items: Vec<&str> = raw.split(',').collect();
        if items.contains(&"none") {
            continue;
        }
        if items.contains(&"draft-simple") {
            return true;
        }
    }
    false
}

/// Offline negative check for proven tokenizer/vocabulary mismatch between the
/// target checkpoint and its `draft-model` drafter. Never infers compatibility
/// or training lineage; unreadable files and absent fields remain allowed.
pub fn check_draft_tokenizer_compatibility(
    effective: &EffectiveDeployment,
) -> Result<(), &'static str> {
    let all_args: Vec<String> = effective
        .profile
        .args
        .iter()
        .chain(effective.engine_config.extra_args())
        .cloned()
        .collect();

    match effective.profile.engine {
        Engine::Vllm => {
            // vLLM v0.35.0: `vllm/config/speculative.py:2063-2078` raises
            // `ValueError` on unequal `get_vocab_size()` when
            // `draft_has_own_vocab` is true (`method == "draft_model"`).
            let Some(draft) = effective.drafter_location() else {
                return Ok(());
            };
            if !vllm_is_draft_model_method(&all_args) {
                return Ok(());
            }
            // `--hf-overrides` can alter the target or draft `vocab_size` vLLM
            // compares at load time, so raw `config.json` is not authoritative.
            if !long_option_values(&all_args, "--hf-overrides").is_empty() {
                return Ok(());
            }
            let target_path: Option<PathBuf> =
                match pass_through(all_args.iter().map(String::as_str), "--hf-config-path") {
                    Some(raw) => {
                        let p = Path::new(raw);
                        p.is_absolute().then(|| p.to_path_buf())
                    }
                    None => effective.model.resolved_path.as_deref().map(PathBuf::from),
                };
            let Some(target_path) = target_path else {
                return Ok(());
            };
            if let (Some(target_vocab), Some(draft_vocab)) = (
                read_hf_vocab_size(&target_path),
                read_hf_vocab_size(&draft.path),
            ) {
                if target_vocab != draft_vocab {
                    return Err(DRAFT_TOKENIZER_MISMATCH);
                }
            }
            Ok(())
        }
        // SGLang v1.0.0 is deliberately omitted: no pinned upstream source
        // check was confirmed to reject unequal `config.json` `vocab_size`
        // (padded embedding row counts can differ across sizes sharing one
        // tokenizer, e.g. 151936 vs 152064).
        Engine::Llamacpp => {
            // llama.cpp v1.1.0 (`17152752`): `common/speculative.cpp:285`
            // calls `common_speculative_are_compatible` (`:108-167`) for
            // `draft-simple`.
            let LaunchSettings::Llamacpp(settings) = &effective.engine_config else {
                return Ok(());
            };
            if !llamacpp_has_draft_simple_spec_type(&all_args) {
                return Ok(());
            }
            let Some(target_root) = effective.model.resolved_path.as_deref() else {
                return Ok(());
            };
            let target_dir = Path::new(target_root);
            let draft_gguf = if let Some(draft) = effective.model.draft.as_ref() {
                let Some(draft_dir) = draft.resolved_path.as_deref().map(Path::new) else {
                    return Ok(());
                };
                let confinement = draft.store(&effective.host);
                let outside_allowed = matches!(draft.source, ModelSource::Local { .. });
                let Ok((pick, _)) = crate::checkpoint_layout::pick_draft_gguf_confined_measured(
                    confinement,
                    draft_dir,
                    outside_allowed,
                    settings.draft_gguf_file.as_deref(),
                ) else {
                    return Ok(());
                };
                draft_dir.join(pick.file)
            } else if let Some(raw_draft) = crate::context_fit::llamacpp::draft_model(&all_args) {
                let Some(shards) = crate::context_fit::llamacpp::draft_files(
                    &raw_draft,
                    &effective.profile.security.approved_paths,
                ) else {
                    return Ok(());
                };
                let Some(first) = shards.into_iter().next() else {
                    return Ok(());
                };
                first
            } else {
                return Ok(());
            };
            let Ok(target_pick) = crate::checkpoint_layout::pick_gguf_with_ple(
                target_dir,
                settings.gguf_file.as_deref(),
                settings.ple_file.as_deref(),
            ) else {
                return Ok(());
            };
            let Ok(target_header) =
                crate::gguf::read_header_file(&target_dir.join(&target_pick.file))
            else {
                return Ok(());
            };
            let Ok(draft_header) = crate::gguf::read_header_file(&draft_gguf) else {
                return Ok(());
            };
            if target_header
                .tokenizer_facts()
                .mismatches(&draft_header.tokenizer_facts())
            {
                return Err(DRAFT_TOKENIZER_MISMATCH);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // T67 (issue #371): what the check accepts and refuses.
    #[test]
    fn t67_local_source_check_refuses_missing_config_or_tokenizer() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path();
        let target = LocalHfSourceCheck::TARGET;

        // Empty directory: missing config file.
        assert_eq!(check_local_hf_source(path, target), Err(Missing::Config));

        // Has config.json but no tokenizer file (a partial files recipe).
        std::fs::write(path.join("config.json"), "{}").unwrap();
        assert_eq!(check_local_hf_source(path, target), Err(Missing::Tokenizer));

        // Metadata-only tokenizer_config.json carries no vocabulary.
        let tok_cfg = path.join("tokenizer_config.json");
        std::fs::write(&tok_cfg, "{}").unwrap();
        assert_eq!(check_local_hf_source(path, target), Err(Missing::Tokenizer));
        std::fs::remove_file(&tok_cfg).unwrap();

        // A directory of an accepted name is not a file.
        let dir = path.join("tokenizer.json");
        std::fs::create_dir(&dir).unwrap();
        assert_eq!(check_local_hf_source(path, target), Err(Missing::Tokenizer));
        std::fs::remove_dir(&dir).unwrap();

        // Every accepted tokenizer file satisfies the check on its own.
        for name in TOKENIZER_FILES {
            let file = path.join(name);
            std::fs::write(&file, "{}").unwrap();
            assert_eq!(check_local_hf_source(path, target), Ok(()), "{name}");
            std::fs::remove_file(&file).unwrap();
        }
        assert!(TOKENIZER_FILES.contains(&"qwen.tiktoken"));
        assert!(!TOKENIZER_FILES.contains(&"tokenizer_config.json"));

        // Draft model: a config without a tokenizer is valid.
        assert_eq!(
            check_local_hf_source(path, LocalHfSourceCheck::DRAFT),
            Ok(())
        );

        // Mistral-format directory: params.json with its own tokenizer names.
        std::fs::remove_file(path.join("config.json")).unwrap();
        std::fs::write(path.join("params.json"), "{}").unwrap();
        for name in ["tokenizer.model.v3", "tekken.json"] {
            let file = path.join(name);
            std::fs::write(&file, "").unwrap();
            assert_eq!(check_local_hf_source(path, target), Ok(()), "{name}");
            std::fs::remove_file(&file).unwrap();
        }

        // vLLM pass-through overrides skip the corresponding requirement.
        let tok_override = LocalHfSourceCheck::from_vllm_args(["--tokenizer", "/other/tok"]);
        assert_eq!(
            tok_override,
            LocalHfSourceCheck {
                require_config: true,
                require_tokenizer: false,
            }
        );
        assert_eq!(check_local_hf_source(path, tok_override), Ok(()));
        std::fs::remove_file(path.join("params.json")).unwrap();
        assert_eq!(
            check_local_hf_source(path, tok_override),
            Err(Missing::Config)
        );
        let both = LocalHfSourceCheck::from_vllm_args([
            "--hf-config-path=/other/cfg",
            "--tokenizer=/other/tok",
        ]);
        assert_eq!(check_local_hf_source(path, both), Ok(()));
        // Another option that merely starts with the same letters skips nothing.
        assert_eq!(
            LocalHfSourceCheck::from_vllm_args(["--tokenizer-mode", "auto"]),
            target
        );

        // A path that is not an existing directory is not checked.
        assert_eq!(
            check_local_hf_source(Path::new("/nonexistent/synthetic/model/path"), target),
            Ok(())
        );
        std::fs::write(path.join("file"), "").unwrap();
        assert_eq!(check_local_hf_source(&path.join("file"), target), Ok(()));
    }

    fn effective() -> EffectiveDeployment {
        let all: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/f2-deployment.json")).unwrap();
        crate::effective::resolve_effective(&all["deployment"], &all["host"]).unwrap()
    }

    // T67: the closed code names what is missing, for both engines, and
    // vLLM's pass-throughs are read from the host's and the deployment's
    // arguments. Another engine is never checked.
    #[test]
    fn t67_an_effective_launch_is_refused_by_name() {
        let store = tempfile::tempdir().unwrap();
        let model = store.path().join("model");
        std::fs::create_dir(&model).unwrap();
        for engine in [Engine::Vllm, Engine::Sglang] {
            let mut resolved = effective();
            resolved.profile.engine = engine;
            resolved.model.resolved_path = Some(model.to_str().unwrap().to_owned());
            assert_eq!(
                check_effective(&resolved),
                Err(MISSING_CONFIG),
                "{engine:?}"
            );
            std::fs::write(model.join("config.json"), "{}").unwrap();
            assert_eq!(
                check_effective(&resolved),
                Err(MISSING_TOKENIZER),
                "{engine:?}"
            );
            // Only vLLM takes the pass-through that names another tokenizer.
            // A name the engine resolves itself is not checked.
            let args = std::mem::replace(
                &mut resolved.profile.args,
                vec!["--tokenizer".into(), "org/tokenizer".into()],
            );
            assert_eq!(
                check_effective(&resolved).is_ok(),
                engine == Engine::Vllm,
                "{engine:?}"
            );
            if engine == Engine::Vllm {
                // An absolute local path must exist and, as a directory, hold
                // the file it stands in for.
                let elsewhere = store.path().join("elsewhere");
                let named = |flag: &str| vec![format!("{flag}={}", elsewhere.display())];
                resolved.profile.args = named("--tokenizer");
                assert_eq!(check_effective(&resolved), Err(MISSING_TOKENIZER));
                let socket = std::os::unix::net::UnixListener::bind(&elsewhere).unwrap();
                assert_eq!(check_effective(&resolved), Err(MISSING_TOKENIZER));
                drop(socket);
                std::fs::remove_file(&elsewhere).unwrap();
                std::fs::write(&elsewhere, "{}").unwrap();
                assert_eq!(check_effective(&resolved), Ok(()));
                std::fs::remove_file(&elsewhere).unwrap();
                std::fs::create_dir(&elsewhere).unwrap();
                assert_eq!(check_effective(&resolved), Err(MISSING_TOKENIZER));
                std::fs::write(elsewhere.join("tokenizer.json"), "{}").unwrap();
                assert_eq!(check_effective(&resolved), Ok(()));
                resolved.profile.args = named("--hf-config-path");
                assert_eq!(check_effective(&resolved), Err(MISSING_CONFIG));
                std::fs::write(elsewhere.join("config.json"), "{}").unwrap();
                // The config comes from elsewhere; the model directory still
                // has to hold a tokenizer.
                assert_eq!(check_effective(&resolved), Err(MISSING_TOKENIZER));
                std::fs::remove_dir_all(&elsewhere).unwrap();
            }
            resolved.profile.args = args;
            std::fs::write(model.join("tokenizer.json"), "{}").unwrap();
            assert_eq!(check_effective(&resolved), Ok(()), "{engine:?}");
            std::fs::remove_file(model.join("tokenizer.json")).unwrap();
            std::fs::remove_file(model.join("config.json")).unwrap();
            resolved.profile.engine = Engine::Llamacpp;
            assert_eq!(check_effective(&resolved), Ok(()));
        }
    }

    fn write_test_gguf(path: &Path, arch: &str, facts: &crate::gguf::GgufTokenizerFacts) {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"GGUF");
        buf.extend_from_slice(&3u32.to_le_bytes()); // version 3
        buf.extend_from_slice(&0u64.to_le_bytes()); // tensor_count
        let key_count = 1u64
            + u64::from(facts.model.is_some())
            + u64::from(facts.vocab_size.is_some())
            + u64::from(facts.add_bos_token.is_some())
            + u64::from(facts.bos_token_id.is_some())
            + u64::from(facts.add_eos_token.is_some())
            + u64::from(facts.eos_token_id.is_some());
        buf.extend_from_slice(&key_count.to_le_bytes());
        let push_str = |b: &mut Vec<u8>, s: &str| {
            b.extend_from_slice(&(s.len() as u64).to_le_bytes());
            b.extend_from_slice(s.as_bytes());
        };
        push_str(&mut buf, crate::gguf::ARCHITECTURE_KEY);
        buf.extend_from_slice(&8u32.to_le_bytes()); // TYPE_STRING
        push_str(&mut buf, arch);
        if let Some(m) = facts.model.as_deref() {
            push_str(&mut buf, crate::gguf::TOKENIZER_MODEL_KEY);
            buf.extend_from_slice(&8u32.to_le_bytes()); // TYPE_STRING
            push_str(&mut buf, m);
        }
        if let Some(n) = facts.vocab_size {
            push_str(&mut buf, crate::gguf::TOKENIZER_TOKENS_KEY);
            buf.extend_from_slice(&9u32.to_le_bytes()); // TYPE_ARRAY
            buf.extend_from_slice(&8u32.to_le_bytes()); // TYPE_STRING
            buf.extend_from_slice(&n.to_le_bytes());
            for _ in 0..n {
                push_str(&mut buf, "t");
            }
        }
        if let Some(flag) = facts.add_bos_token {
            push_str(&mut buf, crate::gguf::TOKENIZER_ADD_BOS_KEY);
            buf.extend_from_slice(&7u32.to_le_bytes()); // TYPE_BOOL
            buf.push(u8::from(flag));
        }
        if let Some(id) = facts.bos_token_id {
            push_str(&mut buf, crate::gguf::TOKENIZER_BOS_KEY);
            buf.extend_from_slice(&4u32.to_le_bytes()); // TYPE_UINT32
            buf.extend_from_slice(&(id as u32).to_le_bytes());
        }
        if let Some(flag) = facts.add_eos_token {
            push_str(&mut buf, crate::gguf::TOKENIZER_ADD_EOS_KEY);
            buf.extend_from_slice(&7u32.to_le_bytes()); // TYPE_BOOL
            buf.push(u8::from(flag));
        }
        if let Some(id) = facts.eos_token_id {
            push_str(&mut buf, crate::gguf::TOKENIZER_EOS_KEY);
            buf.extend_from_slice(&4u32.to_le_bytes()); // TYPE_UINT32
            buf.extend_from_slice(&(id as u32).to_le_bytes());
        }
        std::fs::write(path, buf).unwrap();
    }

    // T67 / SPEC §13.3: llama.cpp `draft-simple` tokenizer mismatch is refused
    // fail-closed, mirroring llama.cpp v1.1.0 `common_speculative_are_compatible`
    // (128-token tolerance, `add_bos`/`add_eos`-gated id checks), while
    // non-`draft-simple` or omitted `--spec-type` launches stay allowed.
    #[test]
    fn t67_llamacpp_draft_simple_tokenizer_mismatch_refused_and_others_allowed() {
        let store = tempfile::tempdir().unwrap();
        let target_dir = store.path().join("target");
        let draft_dir = store.path().join("draft");
        std::fs::create_dir_all(&target_dir).unwrap();
        std::fs::create_dir_all(&draft_dir).unwrap();

        let make_llamacpp = |extra_args: Vec<String>| {
            let mut resolved = effective();
            resolved.host.model_store = store.path().to_path_buf();
            resolved.profile.engine = Engine::Llamacpp;
            resolved.profile.args = Vec::new();
            resolved.model.resolved_path = Some(target_dir.to_str().unwrap().to_owned());
            resolved.model.draft = Some(crate::effective::DraftModel {
                source: ModelSource::Local {
                    path: "draft".into(),
                },
                resolved_path: Some(draft_dir.to_str().unwrap().to_owned()),
            });
            resolved.engine_config =
                LaunchSettings::Llamacpp(keystone_domain::launch::LlamacppLaunchSettings {
                    common: resolved.engine_config.common().clone(),
                    memory: resolved.engine_config.memory().clone(),
                    n_gpu_layers: keystone_domain::launch::LlamacppGpuLayers::All,
                    gguf_file: None,
                    mmproj_file: None,
                    ple_file: None,
                    draft_gguf_file: None,
                    extra_args,
                    provenance: Default::default(),
                });
            resolved
        };
        let draft_simple = || vec!["--spec-type".into(), "draft-simple".into()];
        let base_facts = crate::gguf::GgufTokenizerFacts {
            model: Some("gpt2".into()),
            vocab_size: Some(5000),
            add_bos_token: Some(false),
            bos_token_id: Some(1),
            add_eos_token: Some(false),
            eos_token_id: Some(2),
        };

        write_test_gguf(&target_dir.join("target.gguf"), "qwen3", &base_facts);
        // Matching pair passes (even with vocab_count > MAX_KEPT_ARRAY = 4096).
        write_test_gguf(&draft_dir.join("draft.gguf"), "qwen3", &base_facts);
        assert_eq!(check_effective(&make_llamacpp(draft_simple())), Ok(()));

        // 128-token difference is tolerated by llama.cpp (SPEC_VOCAB_MAX_SIZE_DIFFERENCE).
        write_test_gguf(
            &draft_dir.join("draft.gguf"),
            "qwen3",
            &crate::gguf::GgufTokenizerFacts {
                vocab_size: Some(5128),
                ..base_facts.clone()
            },
        );
        assert_eq!(check_effective(&make_llamacpp(draft_simple())), Ok(()));

        // 129-token difference is refused under `--spec-type draft-simple`
        // and comma-separated `--spec-type draft-simple,ngram-mod`.
        write_test_gguf(
            &draft_dir.join("draft.gguf"),
            "qwen3",
            &crate::gguf::GgufTokenizerFacts {
                vocab_size: Some(5129),
                ..base_facts.clone()
            },
        );
        assert_eq!(
            check_effective(&make_llamacpp(draft_simple())),
            Err(DRAFT_TOKENIZER_MISMATCH)
        );
        assert_eq!(
            check_effective(&make_llamacpp(vec![
                "--spec-type".into(),
                "draft-simple,ngram-mod".into(),
            ])),
            Err(DRAFT_TOKENIZER_MISMATCH)
        );

        // Omitted `--spec-type` or non-`draft-simple` types (including DFlash
        // family, EAGLE3, MTP, and `none`) skip the check.
        assert_eq!(check_effective(&make_llamacpp(vec![])), Ok(()));
        for skipped in [
            "none",
            "draft-dflash",
            "draft-dflash2",
            "draft-dspark",
            "draft-lilicorr",
            "draft-eagle3",
            "draft-mtp",
            "draft-simple,none",
        ] {
            assert_eq!(
                check_effective(&make_llamacpp(vec!["--spec-type".into(), skipped.into()])),
                Ok(()),
                "{skipped}"
            );
        }

        // Mismatched vocab type (BPE vs SPM) -> refused.
        write_test_gguf(
            &draft_dir.join("draft.gguf"),
            "llama",
            &crate::gguf::GgufTokenizerFacts {
                model: Some("llama".into()),
                ..base_facts.clone()
            },
        );
        assert_eq!(
            check_effective(&make_llamacpp(draft_simple())),
            Err(DRAFT_TOKENIZER_MISMATCH)
        );

        // Different EOS id with add_eos_token = false (e.g. base vs instruct)
        // stays allowed, matching llama.cpp.
        write_test_gguf(
            &draft_dir.join("draft.gguf"),
            "qwen3",
            &crate::gguf::GgufTokenizerFacts {
                eos_token_id: Some(99),
                ..base_facts.clone()
            },
        );
        assert_eq!(check_effective(&make_llamacpp(draft_simple())), Ok(()));

        // Different EOS id when both explicitly set add_eos_token = true -> refused.
        write_test_gguf(
            &target_dir.join("target.gguf"),
            "qwen3",
            &crate::gguf::GgufTokenizerFacts {
                add_eos_token: Some(true),
                ..base_facts.clone()
            },
        );
        write_test_gguf(
            &draft_dir.join("draft.gguf"),
            "qwen3",
            &crate::gguf::GgufTokenizerFacts {
                add_eos_token: Some(true),
                eos_token_id: Some(99),
                ..base_facts.clone()
            },
        );
        assert_eq!(
            check_effective(&make_llamacpp(draft_simple())),
            Err(DRAFT_TOKENIZER_MISMATCH)
        );

        // Missing tokenizer fields remain unknown and allowed.
        write_test_gguf(
            &draft_dir.join("draft.gguf"),
            "qwen3",
            &crate::gguf::GgufTokenizerFacts::default(),
        );
        assert_eq!(check_effective(&make_llamacpp(draft_simple())), Ok(()));
    }

    // T67 / SPEC §13.3: vLLM explicit `method: "draft_model"` refuses unequal
    // `config.json` `vocab_size` (preferring `text_config.vocab_size` on
    // multimodal checkpoints), while omitted `method`, non-object JSON, EAGLE,
    // and SGLang stay allowed.
    #[test]
    fn t67_vllm_draft_model_vocab_mismatch_refused_and_other_methods_allowed() {
        let store = tempfile::tempdir().unwrap();
        let target_dir = store.path().join("target");
        let draft_dir = store.path().join("draft");
        std::fs::create_dir_all(&target_dir).unwrap();
        std::fs::create_dir_all(&draft_dir).unwrap();
        std::fs::write(target_dir.join("tokenizer.json"), "{}").unwrap();
        // Multimodal target with both top-level and `text_config.vocab_size`:
        // `text_config.vocab_size` (151936) wins over top-level (128256).
        std::fs::write(
            target_dir.join("config.json"),
            r#"{"vocab_size":128256,"text_config":{"vocab_size":151936}}"#,
        )
        .unwrap();
        std::fs::write(draft_dir.join("config.json"), r#"{"vocab_size":128256}"#).unwrap();

        let make_hf = |engine: Engine, args: Vec<String>| {
            let mut resolved = effective();
            resolved.host.model_store = store.path().to_path_buf();
            resolved.profile.engine = engine;
            resolved.profile.args = args;
            resolved.model.resolved_path = Some(target_dir.to_str().unwrap().to_owned());
            resolved.model.draft = Some(crate::effective::DraftModel {
                source: ModelSource::Local {
                    path: "draft".into(),
                },
                resolved_path: Some(draft_dir.to_str().unwrap().to_owned()),
            });
            resolved
        };

        // vLLM explicit `draft_model` -> refused (`text_config.vocab_size` 151936 != 128256).
        let vllm_draft = make_hf(
            Engine::Vllm,
            vec![
                "--speculative-config".into(),
                r#"{"method":"draft_model","num_speculative_tokens":4}"#.into(),
            ],
        );
        assert_eq!(check_effective(&vllm_draft), Err(DRAFT_TOKENIZER_MISMATCH));

        // vLLM `--hf-overrides` -> skipped (may override `vocab_size` at load).
        let vllm_hf_overrides = make_hf(
            Engine::Vllm,
            vec![
                "--hf-overrides".into(),
                r#"{"vocab_size":128256}"#.into(),
                "--speculative-config".into(),
                r#"{"method":"draft_model","num_speculative_tokens":4}"#.into(),
            ],
        );
        assert_eq!(check_effective(&vllm_hf_overrides), Ok(()));

        // vLLM omitted `method` -> skipped (vLLM auto-detects EAGLE/DFlash/MTP
        // from the draft checkpoint).
        let vllm_omitted = make_hf(
            Engine::Vllm,
            vec![
                "--speculative-config".into(),
                r#"{"num_speculative_tokens":4}"#.into(),
            ],
        );
        assert_eq!(check_effective(&vllm_omitted), Ok(()));

        // Non-object JSON -> skipped safely.
        let vllm_non_obj = make_hf(
            Engine::Vllm,
            vec![
                "--speculative-config".into(),
                r#"["not","an","object"]"#.into(),
            ],
        );
        assert_eq!(check_effective(&vllm_non_obj), Ok(()));

        // vLLM eagle -> skipped (pruned/different draft vocab allowed).
        let vllm_eagle = make_hf(
            Engine::Vllm,
            vec![
                "--speculative-config".into(),
                r#"{"method":"eagle3","num_speculative_tokens":4}"#.into(),
            ],
        );
        assert_eq!(check_effective(&vllm_eagle), Ok(()));

        // SGLang STANDALONE -> not refused (no confirmed pinned SGLang refusal).
        let sglang_standalone = make_hf(
            Engine::Sglang,
            vec!["--speculative-algorithm".into(), "STANDALONE".into()],
        );
        assert_eq!(check_effective(&sglang_standalone), Ok(()));

        // Matching `text_config.vocab_size` passes on vLLM.
        std::fs::write(draft_dir.join("config.json"), r#"{"vocab_size":151936}"#).unwrap();
        assert_eq!(check_effective(&vllm_draft), Ok(()));
    }
}
