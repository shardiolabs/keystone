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
use crate::engine_policy::{matches_name, parse_options, Engine};

/// The model directory holds no config file.
pub const MISSING_CONFIG: &str = "source_incomplete:config";
/// The model directory holds no tokenizer vocabulary file.
pub const MISSING_TOKENIZER: &str = "source_incomplete:tokenizer";
/// The draft model's directory holds no config file.
pub const MISSING_DRAFT_CONFIG: &str = "source_incomplete:draft_config";
/// The target and draft models have proven incompatible tokenizers or
/// vocabularies for draft-model speculative decoding.
pub const DRAFT_TOKENIZER_MISMATCH: &str = "draft_incompatible:tokenizer";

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
    /// config check).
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
/// Missing-file checks apply to vLLM and SGLang. Draft tokenizer mismatch is a
/// negative check only (scoped to `draft-model` speculation for llama.cpp,
/// vLLM, and SGLang): unreadable files, absent metadata, and specialized
/// feature-tap drafter methods (EAGLE, MTP, DFlash, n-gram) are never refused.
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
            if !pass_through_holds(pass_through(args(), "--hf-config-path"), CONFIG_FILES) {
                return Err(MISSING_CONFIG);
            }
            if !pass_through_holds(pass_through(args(), "--tokenizer"), TOKENIZER_FILES) {
                return Err(MISSING_TOKENIZER);
            }
            let check = LocalHfSourceCheck::from_vllm_args(args());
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
        Engine::Llamacpp => {}
        _ => return Ok(()),
    }
    check_draft_tokenizer_compatibility(effective)
}

/// Non-draft-model llama.cpp drafter architectures whose tokenizer headers may
/// legitimately differ from the target checkpoint.
const LLAMACPP_SPECIALIZED_DRAFT_ARCHS: &[&str] = &["dflash", "eagle", "eagle3"];

/// Read `vocab_size` from a Hugging Face `config.json` (either top-level or
/// nested under `text_config`). Returns `None` when absent, unreadable, or
/// non-positive.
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
    json.get("vocab_size")
        .or_else(|| json.get("text_config").and_then(|t| t.get("vocab_size")))
        .and_then(serde_json::Value::as_u64)
        .filter(|&size| size > 0)
}

/// Whether vLLM's `--speculative-config` uses standard draft-model speculation
/// (`method` omitted or `"draft_model"`). Any other method (EAGLE, MTP,
/// Medusa, n-gram, DFlash, suffix, etc.) returns `false`.
fn vllm_is_draft_model_method(args: &[String]) -> bool {
    let Ok(parsed) = parse_options(args) else {
        return false;
    };
    let Some(raw) = parsed
        .into_iter()
        .rev()
        .find(|opt| matches_name(&opt.name, "--speculative-config"))
        .and_then(|opt| opt.value)
    else {
        return false;
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return false;
    };
    match json.get("method").and_then(serde_json::Value::as_str) {
        None => true,
        Some(method) => method.eq_ignore_ascii_case("draft_model"),
    }
}

/// Whether SGLang's `--speculative-algorithm` selects `STANDALONE` draft-model
/// speculation (excluding `EAGLE`, `EAGLE3`, `NEXTN`, `NGRAM`, etc.).
fn sglang_is_standalone_draft(args: &[String]) -> bool {
    let Ok(parsed) = parse_options(args) else {
        return false;
    };
    parsed
        .into_iter()
        .rev()
        .find(|opt| matches_name(&opt.name, "--speculative-algorithm"))
        .and_then(|opt| opt.value)
        .is_some_and(|algo| algo.eq_ignore_ascii_case("standalone"))
}

/// Whether llama.cpp's `--spec-type` allows standard draft-model comparison
/// (absent, or explicitly `draft` / `draft-model` / `draft-max`).
fn llamacpp_is_draft_model_spec_type(args: &[String]) -> bool {
    let Ok(parsed) = parse_options(args) else {
        return false;
    };
    match parsed
        .into_iter()
        .rev()
        .find(|opt| opt.name == "--spec-type")
        .and_then(|opt| opt.value)
    {
        None => true,
        Some(spec_type) => matches!(
            spec_type.to_ascii_lowercase().as_str(),
            "draft" | "draft-model" | "draft-max"
        ),
    }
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
            let Some(draft) = effective.drafter_location() else {
                return Ok(());
            };
            if !vllm_is_draft_model_method(&all_args) {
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
        Engine::Sglang => {
            let Some(draft) = effective.drafter_location() else {
                return Ok(());
            };
            if !sglang_is_standalone_draft(&all_args) {
                return Ok(());
            }
            let Some(target_root) = effective.model.resolved_path.as_deref() else {
                return Ok(());
            };
            if let (Some(target_vocab), Some(draft_vocab)) = (
                read_hf_vocab_size(Path::new(target_root)),
                read_hf_vocab_size(&draft.path),
            ) {
                if target_vocab != draft_vocab {
                    return Err(DRAFT_TOKENIZER_MISMATCH);
                }
            }
            Ok(())
        }
        Engine::Llamacpp => {
            let LaunchSettings::Llamacpp(settings) = &effective.engine_config else {
                return Ok(());
            };
            if !llamacpp_is_draft_model_spec_type(&all_args) {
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
            if draft_header.architecture().is_some_and(|arch| {
                LLAMACPP_SPECIALIZED_DRAFT_ARCHS
                    .iter()
                    .any(|special| arch.eq_ignore_ascii_case(special))
            }) {
                return Ok(());
            }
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

    fn write_test_gguf(
        path: &Path,
        arch: &str,
        tok_model: Option<&str>,
        vocab_count: Option<u64>,
        bos: Option<u32>,
        eos: Option<u32>,
    ) {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"GGUF");
        buf.extend_from_slice(&3u32.to_le_bytes()); // version 3
        buf.extend_from_slice(&0u64.to_le_bytes()); // tensor_count
        let key_count = 1u64
            + u64::from(tok_model.is_some())
            + u64::from(vocab_count.is_some())
            + u64::from(bos.is_some())
            + u64::from(eos.is_some());
        buf.extend_from_slice(&key_count.to_le_bytes());
        let push_str = |b: &mut Vec<u8>, s: &str| {
            b.extend_from_slice(&(s.len() as u64).to_le_bytes());
            b.extend_from_slice(s.as_bytes());
        };
        push_str(&mut buf, crate::gguf::ARCHITECTURE_KEY);
        buf.extend_from_slice(&8u32.to_le_bytes()); // TYPE_STRING
        push_str(&mut buf, arch);
        if let Some(m) = tok_model {
            push_str(&mut buf, crate::gguf::TOKENIZER_MODEL_KEY);
            buf.extend_from_slice(&8u32.to_le_bytes()); // TYPE_STRING
            push_str(&mut buf, m);
        }
        if let Some(n) = vocab_count {
            push_str(&mut buf, crate::gguf::TOKENIZER_TOKENS_KEY);
            buf.extend_from_slice(&9u32.to_le_bytes()); // TYPE_ARRAY
            buf.extend_from_slice(&8u32.to_le_bytes()); // TYPE_STRING
            buf.extend_from_slice(&n.to_le_bytes());
            for _ in 0..n {
                push_str(&mut buf, "t");
            }
        }
        if let Some(id) = bos {
            push_str(&mut buf, crate::gguf::TOKENIZER_BOS_KEY);
            buf.extend_from_slice(&4u32.to_le_bytes()); // TYPE_UINT32
            buf.extend_from_slice(&id.to_le_bytes());
        }
        if let Some(id) = eos {
            push_str(&mut buf, crate::gguf::TOKENIZER_EOS_KEY);
            buf.extend_from_slice(&4u32.to_le_bytes()); // TYPE_UINT32
            buf.extend_from_slice(&id.to_le_bytes());
        }
        std::fs::write(path, buf).unwrap();
    }

    // T51 / SPEC §13.3: llama.cpp draft-model tokenizer mismatch is refused
    // fail-closed, while matching pairs, absent fields, and specialized
    // drafters (DFlash/EAGLE) remain allowed.
    #[test]
    fn t51_llamacpp_draft_tokenizer_mismatch_refused_and_specialized_allowed() {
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

        write_test_gguf(
            &target_dir.join("target.gguf"),
            "qwen3",
            Some("gpt2"),
            Some(5000),
            Some(1),
            Some(2),
        );
        // Matching pair passes (even with vocab_count > MAX_KEPT_ARRAY = 4096).
        write_test_gguf(
            &draft_dir.join("draft.gguf"),
            "qwen3",
            Some("gpt2"),
            Some(5000),
            Some(1),
            Some(2),
        );
        assert_eq!(check_effective(&make_llamacpp(vec![])), Ok(()));

        // Mismatched vocab size -> refused.
        write_test_gguf(
            &draft_dir.join("draft.gguf"),
            "llama",
            Some("gpt2"),
            Some(4500),
            Some(1),
            Some(2),
        );
        assert_eq!(
            check_effective(&make_llamacpp(vec![])),
            Err(DRAFT_TOKENIZER_MISMATCH)
        );

        // Mismatched tokenizer model -> refused.
        write_test_gguf(
            &draft_dir.join("draft.gguf"),
            "llama",
            Some("llama"),
            Some(5000),
            Some(1),
            Some(2),
        );
        assert_eq!(
            check_effective(&make_llamacpp(vec![])),
            Err(DRAFT_TOKENIZER_MISMATCH)
        );

        // Mismatched EOS id -> refused.
        write_test_gguf(
            &draft_dir.join("draft.gguf"),
            "qwen3",
            Some("gpt2"),
            Some(5000),
            Some(1),
            Some(99),
        );
        assert_eq!(
            check_effective(&make_llamacpp(vec![])),
            Err(DRAFT_TOKENIZER_MISMATCH)
        );

        // Explicit non-draft-model --spec-type (e.g. dflash) skips check.
        assert_eq!(
            check_effective(&make_llamacpp(vec!["--spec-type".into(), "dflash".into()])),
            Ok(())
        );

        // Specialized draft architecture (dflash / eagle3) skips check.
        write_test_gguf(
            &draft_dir.join("draft.gguf"),
            "dflash",
            Some("llama"),
            Some(1024),
            Some(9),
            Some(10),
        );
        assert_eq!(check_effective(&make_llamacpp(vec![])), Ok(()));

        // Missing tokenizer fields remain unknown and allowed.
        write_test_gguf(
            &draft_dir.join("draft.gguf"),
            "qwen3",
            None,
            None,
            None,
            None,
        );
        assert_eq!(check_effective(&make_llamacpp(vec![])), Ok(()));
    }

    // T51 / SPEC §13.3: vLLM draft_model and SGLang STANDALONE refuse proven
    // config.json vocab_size mismatch, while EAGLE/MTP/NEXTN methods skip it.
    #[test]
    fn t51_vllm_and_sglang_draft_vocab_mismatch_scoped_to_draft_model() {
        let store = tempfile::tempdir().unwrap();
        let target_dir = store.path().join("target");
        let draft_dir = store.path().join("draft");
        std::fs::create_dir_all(&target_dir).unwrap();
        std::fs::create_dir_all(&draft_dir).unwrap();
        std::fs::write(target_dir.join("tokenizer.json"), "{}").unwrap();
        std::fs::write(
            target_dir.join("config.json"),
            r#"{"text_config":{"vocab_size":151936}}"#,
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

        // vLLM draft_model -> refused.
        let vllm_draft = make_hf(
            Engine::Vllm,
            vec![
                "--speculative-config".into(),
                r#"{"method":"draft_model","num_speculative_tokens":4}"#.into(),
            ],
        );
        assert_eq!(check_effective(&vllm_draft), Err(DRAFT_TOKENIZER_MISMATCH));

        // vLLM eagle -> skipped (pruned/different draft vocab allowed).
        let vllm_eagle = make_hf(
            Engine::Vllm,
            vec![
                "--speculative-config".into(),
                r#"{"method":"eagle3","num_speculative_tokens":4}"#.into(),
            ],
        );
        assert_eq!(check_effective(&vllm_eagle), Ok(()));

        // SGLang STANDALONE -> refused.
        let sglang_standalone = make_hf(
            Engine::Sglang,
            vec!["--speculative-algorithm".into(), "STANDALONE".into()],
        );
        assert_eq!(
            check_effective(&sglang_standalone),
            Err(DRAFT_TOKENIZER_MISMATCH)
        );

        // SGLang EAGLE -> skipped.
        let sglang_eagle = make_hf(
            Engine::Sglang,
            vec!["--speculative-algorithm".into(), "EAGLE3".into()],
        );
        assert_eq!(check_effective(&sglang_eagle), Ok(()));

        // Matching vocab_size passes on both.
        std::fs::write(draft_dir.join("config.json"), r#"{"vocab_size":151936}"#).unwrap();
        assert_eq!(check_effective(&vllm_draft), Ok(()));
        assert_eq!(check_effective(&sglang_standalone), Ok(()));
    }
}
