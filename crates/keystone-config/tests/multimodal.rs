//! ADR 0062 Slice 1: explicit multimodal input contract (`engine_config.multimodal`)
//! schema, command-fingerprint preservation (A2), per-engine conflict/derivation rules,
//! conditional option ownership, and frozen-snapshot round-trip tests (T84).
//!
//! CPU and unit tests are not qualification; live qualification rows MM1–MM10
//! remain owed after Slices 2–4.

use keystone_config::effective::{
    decode_effective_snapshot, deployment_command_fingerprint, resolve_effective,
    resolve_effective_with_checkpoint, CheckpointFacts, EffectiveDeployment,
};
use keystone_config::engine_policy::{
    multimodal_typed_option, sglang_json_override_sets_language_model_only, validate_extra_args,
    Engine, ExtraArgsContext, ProfileArgError,
};
use keystone_config::multimodal::{
    HOST_CAPABILITY, HOST_CAPABILITY_MISSING, IMAGE_TOKENS_MAX, IMAGE_TOKENS_MIN,
    MAX_PER_PROMPT_MAX, MAX_PER_PROMPT_MIN, RUNTIME_EXECUTION_IMPLEMENTED,
};
use keystone_config::schema::ConfigKind;
use keystone_domain::gguf::{GgufFacts, GgufKv, GgufKvShape};
use keystone_domain::launch::SettingSource;
use serde_json::{json, Value};
use std::collections::BTreeSet;

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

fn fixture(engine: &str) -> (Value, Value) {
    let all: Value = serde_json::from_str(include_str!("fixtures/f2-deployment.json")).unwrap();
    let (mut deployment, mut host) = (all["deployment"].clone(), all["host"].clone());
    let profile = &mut host["runtime_profiles"]["local"];
    profile["engine"] = engine.into();
    profile["args"] = json!([]);
    profile["security"]["deep_park"] = "disabled".into();
    profile["security"]["extra_args"] = "allowed".into();
    profile["security"]["approved_options"] = json!([]);
    deployment["residency"] = "restart_only".into();
    match engine {
        "vllm" => {
            profile["executable"] = "/opt/vllm/bin/vllm".into();
            profile["build_fingerprint"] = "0.35.0+abc12345".into();
            deployment["engine_config"] = json!({
                "context_length": 32768,
                "memory": { "kv_cache": "4GiB" }
            });
        }
        "sglang" => {
            profile["executable"] = "/opt/sglang/bin/python".into();
            profile["build_fingerprint"] = "1.0.1+abc12345".into();
            profile["security"]["admin_credential_ref"] = "secret://admin-key".into();
            deployment["engine_config"] = json!({
                "context_length": 32768,
                "memory": { "kv_cache": "4GiB" }
            });
        }
        "llamacpp" => {
            profile["executable"] = "/opt/llamacpp/bin/llama-server".into();
            profile["build_fingerprint"] = "1.2.0-dev+e251ff1".into();
            deployment["engine_config"] = json!({
                "context_length": 32768,
                "llamacpp": {
                    "gguf_file": "model.gguf"
                }
            });
        }
        "magnitude" => {
            profile["executable"] = "/opt/magnitude/bin/magnitude-engine".into();
            profile["build_fingerprint"] = "0.1.0+1691bf50".into();
            deployment["engine_config"] = json!({
                "context_length": 32768,
                "magnitude": {
                    "gguf_file": "model.gguf",
                    "kv_codec": "affine-k8v4"
                }
            });
        }
        "tensorfold" => {
            profile["executable"] = "/opt/tensorfold/bin/python".into();
            profile["build_fingerprint"] = "0.6.0+abc12345".into();
            deployment["engine_config"] = json!({
                "context_length": 32768
            });
        }
        other => panic!("unsupported fixture engine: {other}"),
    }
    (deployment, host)
}

fn resolve_for_engine(
    deployment: &Value,
    host: &Value,
) -> Result<EffectiveDeployment, keystone_config::ConfigError> {
    if host["runtime_profiles"]["local"]["engine"].as_str() == Some("llamacpp") {
        let facts = CheckpointFacts {
            weights_bytes: Some(4 << 30),
            gguf: Some(GgufFacts {
                weights_bytes: 4 << 30,
                training_context: Some(65536),
                kv: GgufKv::Attention(GgufKvShape {
                    layers: 32,
                    k_values: 512,
                    v_values: 512,
                    v_values_padded: 512,
                }),
            }),
            ..CheckpointFacts::default()
        };
        resolve_effective_with_checkpoint(deployment, host, facts)
    } else {
        resolve_effective(deployment, host)
    }
}

fn assert_round_trip(deployment: &Value, host: &Value) -> EffectiveDeployment {
    let resolved = resolve_for_engine(deployment, host).expect("deployment resolves");
    let snapshot_text = serde_json::to_string(&resolved).unwrap();
    let decoded = decode_effective_snapshot(&snapshot_text).expect("snapshot round-trips");
    assert_eq!(
        serde_json::to_value(&decoded).unwrap(),
        serde_json::to_value(&resolved).unwrap(),
        "frozen snapshot must re-derive identically"
    );
    resolved
}

// T84 (ADR 0062 §8, §11): `chat_multimodal_v1` is enabled once Slices 1–3 land.
#[test]
fn chat_multimodal_capability_is_enabled_after_slice_3() {
    assert_eq!(HOST_CAPABILITY, "chat_multimodal_v1");
    assert_eq!(
        HOST_CAPABILITY_MISSING,
        "host_capability_missing:chat_multimodal_v1"
    );
    const { assert!(RUNTIME_EXECUTION_IMPLEMENTED) };
}

// T84 (ADR 0062 §1, §2): strict schema validates shorthand and detailed forms,
// rejects unknown fields, and preserves exact command fingerprints when omitted
// or equivalent.
#[test]
fn schema_and_command_fingerprint_invariants() {
    let (legacy, _host) = fixture("sglang");
    let legacy_fp = deployment_command_fingerprint(&legacy, 30_000).unwrap();

    // Unknown field under `multimodal` or `images` is rejected by strict schema.
    let mut bad_mm = legacy.clone();
    bad_mm["engine_config"]["multimodal"] = json!({ "images": true, "audio": true });
    assert!(keystone_config::validate(&bad_mm.to_string(), ConfigKind::Deployment).is_err());

    let mut bad_img = legacy.clone();
    bad_img["engine_config"]["multimodal"] = json!({
        "images": { "enabled": true, "unknown": 1 }
    });
    assert!(keystone_config::validate(&bad_img.to_string(), ConfigKind::Deployment).is_err());

    // Shorthand `images: true` and `images: { enabled: true }` share canonical identity.
    let mut short_on = legacy.clone();
    short_on["engine_config"]["multimodal"] = json!({ "images": true });
    keystone_config::validate(&short_on.to_string(), ConfigKind::Deployment).unwrap();

    let mut detail_on = legacy.clone();
    detail_on["engine_config"]["multimodal"] = json!({ "images": { "enabled": true } });
    keystone_config::validate(&detail_on.to_string(), ConfigKind::Deployment).unwrap();

    let fp_short_on = deployment_command_fingerprint(&short_on, 30_000).unwrap();
    let fp_detail_on = deployment_command_fingerprint(&detail_on, 30_000).unwrap();
    assert_eq!(fp_short_on, fp_detail_on);
    assert_ne!(fp_short_on, legacy_fp);

    // Shorthand `images: false` and `images: { enabled: false }` share canonical identity.
    let mut short_off = legacy.clone();
    short_off["engine_config"]["multimodal"] = json!({ "images": false });
    let mut detail_off = legacy.clone();
    detail_off["engine_config"]["multimodal"] = json!({ "images": { "enabled": false } });
    let fp_short_off = deployment_command_fingerprint(&short_off, 30_000).unwrap();
    let fp_detail_off = deployment_command_fingerprint(&detail_off, 30_000).unwrap();
    assert_eq!(fp_short_off, fp_detail_off);
    assert_ne!(fp_short_off, legacy_fp);
    assert_ne!(fp_short_off, fp_short_on);
}

// T84 (ADR 0062 §1): intrinsic range and disabled-bounds validation.
#[test]
fn intrinsic_bounds_and_disabled_fields_are_validated() {
    let (base, host) = fixture("llamacpp");
    let mut with_mmproj = base.clone();
    with_mmproj["engine_config"]["llamacpp"]["mmproj_file"] = json!("mmproj-BF16.gguf");

    // Bounds cannot be set when `enabled: false`.
    for field in [
        json!({ "enabled": false, "max_per_prompt": 4 }),
        json!({ "enabled": false, "min_tokens": 64 }),
        json!({ "enabled": false, "max_tokens": 8192 }),
    ] {
        let mut dep = base.clone();
        dep["engine_config"]["multimodal"] = json!({ "images": field });
        assert!(resolve_effective(&dep, &host).is_err(), "{field}");
        assert!(
            deployment_command_fingerprint(&dep, 30_000).is_err(),
            "{field}"
        );
    }

    // Out-of-range bounds and inverted token bounds are refused.
    for field in [
        json!({ "enabled": true, "max_per_prompt": MAX_PER_PROMPT_MIN - 1 }),
        json!({ "enabled": true, "max_per_prompt": MAX_PER_PROMPT_MAX + 1 }),
        json!({ "enabled": true, "min_tokens": IMAGE_TOKENS_MIN - 1 }),
        json!({ "enabled": true, "max_tokens": IMAGE_TOKENS_MAX + 1 }),
        json!({ "enabled": true, "min_tokens": 1024, "max_tokens": 512 }),
    ] {
        let mut dep = with_mmproj.clone();
        dep["engine_config"]["multimodal"] = json!({ "images": field });
        assert!(resolve_effective(&dep, &host).is_err(), "{field}");
        assert!(
            deployment_command_fingerprint(&dep, 30_000).is_err(),
            "{field}"
        );
    }

    // Valid bounds resolve and round-trip on llama.cpp.
    let mut ok = with_mmproj;
    ok["engine_config"]["multimodal"] = json!({
        "images": {
            "enabled": true,
            "max_per_prompt": 4,
            "min_tokens": 64,
            "max_tokens": 8192
        }
    });
    let resolved = assert_round_trip(&ok, &host);
    let mm = resolved
        .engine_config
        .common()
        .multimodal
        .as_ref()
        .expect("multimodal present");
    assert!(mm.images.enabled);
    assert_eq!(mm.images.max_per_prompt, Some(4));
    assert_eq!(mm.images.min_tokens, Some(64));
    assert_eq!(mm.images.max_tokens, Some(8192));
}

// T84 (ADR 0062 §1): refused on non-chat APIs and TensorFold.
#[test]
fn non_chat_apis_and_tensorfold_refuse_multimodal() {
    for api in ["decisions", "embeddings"] {
        let (mut dep, host) = fixture("sglang");
        dep["api"] = json!(api);
        dep["engine_config"]["multimodal"] = json!({ "images": false });
        let err = resolve_effective(&dep, &host).unwrap_err();
        assert!(
            err.to_string().contains("api: chat"),
            "unexpected error for {api}: {err}"
        );
    }

    let (mut tf_dep, tf_host) = fixture("tensorfold");
    tf_dep["engine_config"]["multimodal"] = json!({ "images": false });
    let err = resolve_effective(&tf_dep, &tf_host).unwrap_err();
    assert!(err.to_string().contains("TensorFold"), "{err}");
}

// T84 (ADR 0062 §1, §3): vLLM and SGLang conflict checks, derived
// `language_model_only`, provenance, and snapshot round trips.
#[test]
fn vllm_and_sglang_language_model_only_derivation_and_round_trip() {
    for engine in ["vllm", "sglang"] {
        let (base, host) = fixture(engine);

        // `min_tokens` / `max_tokens` are llama.cpp-only.
        let mut with_tok = base.clone();
        with_tok["engine_config"]["multimodal"] = json!({
            "images": { "enabled": true, "min_tokens": 64 }
        });
        assert!(resolve_effective(&with_tok, &host).is_err(), "{engine}");

        // `images: true` + `language_model_only: true` contradicts.
        let mut conflict_on = base.clone();
        conflict_on["engine_config"]["language_model_only"] = json!(true);
        conflict_on["engine_config"]["multimodal"] = json!({ "images": true });
        assert!(resolve_effective(&conflict_on, &host).is_err(), "{engine}");

        // `images: false` + `language_model_only: false` contradicts.
        let mut conflict_off = base.clone();
        conflict_off["engine_config"]["language_model_only"] = json!(false);
        conflict_off["engine_config"]["multimodal"] = json!({ "images": false });
        assert!(resolve_effective(&conflict_off, &host).is_err(), "{engine}");

        // `images: false` without `language_model_only` derives `language_model_only = true`
        // with `Derived` provenance and round-trips byte-exactly.
        let mut derived_off = base.clone();
        derived_off["engine_config"]["multimodal"] = json!({ "images": false });
        let resolved = assert_round_trip(&derived_off, &host);
        assert!(resolved.engine_config.common().language_model_only);
        assert_eq!(
            resolved
                .engine_config
                .provenance()
                .get("language_model_only"),
            Some(&SettingSource::Derived)
        );

        // `images: false` + `language_model_only: true` keeps declared provenance.
        let mut explicit_off = base.clone();
        explicit_off["engine_config"]["language_model_only"] = json!(true);
        explicit_off["engine_config"]["multimodal"] = json!({ "images": false });
        let resolved_explicit = assert_round_trip(&explicit_off, &host);
        assert!(resolved_explicit.engine_config.common().language_model_only);
        assert!(!resolved_explicit
            .engine_config
            .provenance()
            .contains_key("language_model_only"));

        // `images: { enabled: true, max_per_prompt: 4 }` resolves and round-trips.
        let mut on = base.clone();
        on["engine_config"]["multimodal"] = json!({
            "images": { "enabled": true, "max_per_prompt": 4 }
        });
        let resolved_on = assert_round_trip(&on, &host);
        assert!(!resolved_on.engine_config.common().language_model_only);
        assert_eq!(
            resolved_on
                .engine_config
                .common()
                .multimodal
                .as_ref()
                .unwrap()
                .images
                .max_per_prompt,
            Some(4)
        );
    }
}

// T84 (ADR 0062 §1, §3): llama.cpp and Magnitude require `mmproj_file` when
// enabled, forbid it when disabled, and keep `language_model_only: true` refused.
#[test]
fn llamacpp_and_magnitude_mmproj_and_language_model_only_rules() {
    for engine in ["llamacpp", "magnitude"] {
        let (base, host) = fixture(engine);

        // `images: true` without `mmproj_file` is refused.
        let mut missing_mmproj = base.clone();
        missing_mmproj["engine_config"]["multimodal"] = json!({ "images": true });
        assert!(
            resolve_effective(&missing_mmproj, &host).is_err(),
            "{engine}"
        );

        // `images: false` with `mmproj_file` is refused.
        let mut extra_mmproj = base.clone();
        extra_mmproj["engine_config"][engine]["mmproj_file"] = json!("mmproj-BF16.gguf");
        extra_mmproj["engine_config"]["multimodal"] = json!({ "images": false });
        assert!(resolve_effective(&extra_mmproj, &host).is_err(), "{engine}");

        // `language_model_only: true` stays refused on GGUF engines even with `images: false`.
        let mut bad_lmo = base.clone();
        bad_lmo["engine_config"]["language_model_only"] = json!(true);
        bad_lmo["engine_config"]["multimodal"] = json!({ "images": false });
        assert!(resolve_effective(&bad_lmo, &host).is_err(), "{engine}");

        // `images: false` (without `mmproj_file`) resolves and round-trips.
        let mut off = base.clone();
        off["engine_config"]["multimodal"] = json!({ "images": false });
        let resolved_off = assert_round_trip(&off, &host);
        assert!(!resolved_off.engine_config.common().language_model_only);
        assert!(
            !resolved_off
                .engine_config
                .common()
                .multimodal
                .as_ref()
                .unwrap()
                .images
                .enabled
        );

        // `images: true` with `mmproj_file` resolves and round-trips.
        let mut on = base.clone();
        on["engine_config"][engine]["mmproj_file"] = json!("mmproj-BF16.gguf");
        on["engine_config"]["multimodal"] = json!({
            "images": { "enabled": true, "max_per_prompt": 2 }
        });
        let resolved_on = assert_round_trip(&on, &host);
        assert!(
            resolved_on
                .engine_config
                .common()
                .multimodal
                .as_ref()
                .unwrap()
                .images
                .enabled
        );
    }

    // Magnitude refuses llama.cpp token bounds.
    let (mut mag, host) = fixture("magnitude");
    mag["engine_config"]["magnitude"]["mmproj_file"] = json!("mmproj-BF16.gguf");
    mag["engine_config"]["multimodal"] = json!({
        "images": { "enabled": true, "max_tokens": 8192 }
    });
    assert!(resolve_effective(&mag, &host).is_err());
}

// T84 (ADR 0062 §2, §3): conditional option ownership preserves legacy raw
// `extra_args` (A2) while owning multimodal flags when `multimodal` is declared.
#[test]
fn conditional_option_ownership_preserves_legacy_and_guards_opted_in() {
    let none = BTreeSet::new();
    let approved_mm = BTreeSet::from(["--mm-processor-kwargs".to_owned()]);

    // Legacy vLLM (multimodal_declared = false) still admits raw `--limit-mm-per-prompt`
    // and `--mm-processor-kwargs`.
    let vllm_legacy = ExtraArgsContext {
        engine: Engine::Vllm,
        api: keystone_config::effective::DeploymentApi::Chat,
        line: Default::default(),
        sleep_mode: false,
        multimodal_declared: false,
        approved_options: &none,
        approved_paths: &[],
        checkpoint_root: None,
        host_fixed: &none,
    };
    validate_extra_args(
        &args(&["--limit-mm-per-prompt", "{\"image\":2}"]),
        &vllm_legacy,
    )
    .unwrap();
    validate_extra_args(&args(&["--mm-processor-kwargs", "{}"]), &vllm_legacy).unwrap();

    // Opted-in vLLM owns `--limit-mm-per-prompt` (including dotted spellings) and
    // gates `--mm-processor-kwargs` behind host approval.
    let vllm_opted_in = ExtraArgsContext {
        multimodal_declared: true,
        ..vllm_legacy.clone()
    };
    assert_eq!(
        validate_extra_args(
            &args(&["--limit-mm-per-prompt", "{\"image\":2}"]),
            &vllm_opted_in
        ),
        Err(ProfileArgError::TypedField {
            option: "--limit-mm-per-prompt".into(),
            field: "multimodal.images.max_per_prompt".into(),
        })
    );
    assert_eq!(
        validate_extra_args(&args(&["--limit-mm-per-prompt.image", "2"]), &vllm_opted_in),
        Err(ProfileArgError::TypedField {
            option: "--limit-mm-per-prompt".into(),
            field: "multimodal.images.max_per_prompt".into(),
        })
    );
    assert_eq!(
        validate_extra_args(&args(&["--mm-processor-kwargs", "{}"]), &vllm_opted_in),
        Err(ProfileArgError::Sensitive("--mm-processor-kwargs".into()))
    );
    let vllm_opted_in_approved = ExtraArgsContext {
        approved_options: &approved_mm,
        ..vllm_opted_in
    };
    validate_extra_args(
        &args(&["--mm-processor-kwargs", "{}"]),
        &vllm_opted_in_approved,
    )
    .unwrap();

    // Legacy SGLang still admits `--enable-multimodal` and `--limit-mm-data-per-request`;
    // opted-in SGLang owns them and `--disable-multimodal`.
    let sglang_legacy = ExtraArgsContext {
        engine: Engine::Sglang,
        ..vllm_legacy.clone()
    };
    validate_extra_args(&args(&["--enable-multimodal"]), &sglang_legacy).unwrap();
    validate_extra_args(
        &args(&["--limit-mm-data-per-request", "{\"image\":4}"]),
        &sglang_legacy,
    )
    .unwrap();

    let sglang_opted_in = ExtraArgsContext {
        multimodal_declared: true,
        ..sglang_legacy
    };
    for (flag, val, expected_field) in [
        ("--enable-multimodal", None, "multimodal.images.enabled"),
        ("--disable-multimodal", None, "multimodal.images.enabled"),
        (
            "--limit-mm-data-per-request",
            Some("{\"image\":4}"),
            "multimodal.images.max_per_prompt",
        ),
    ] {
        let argv = match val {
            Some(v) => args(&[flag, v]),
            None => args(&[flag]),
        };
        assert_eq!(
            validate_extra_args(&argv, &sglang_opted_in),
            Err(ProfileArgError::TypedField {
                option: flag.into(),
                field: expected_field.into(),
            })
        );
    }

    // Legacy llama.cpp still admits raw `--image-min-tokens`, `--image-max-tokens`,
    // `--no-mmproj`, `--mmproj-auto`, `--no-mmproj-auto`; opted-in llama.cpp owns them.
    let llama_legacy = ExtraArgsContext {
        engine: Engine::Llamacpp,
        ..vllm_legacy.clone()
    };
    validate_extra_args(
        &args(&["--image-min-tokens", "64", "--image-max-tokens", "8192"]),
        &llama_legacy,
    )
    .unwrap();
    validate_extra_args(&args(&["--no-mmproj"]), &llama_legacy).unwrap();

    let llama_opted_in = ExtraArgsContext {
        multimodal_declared: true,
        ..llama_legacy
    };
    for (argv, opt, field) in [
        (
            args(&["--no-mmproj"]),
            "--no-mmproj",
            "multimodal.images.enabled",
        ),
        (
            args(&["--mmproj-auto"]),
            "--mmproj-auto",
            "multimodal.images.enabled",
        ),
        (
            args(&["--no-mmproj-auto"]),
            "--no-mmproj-auto",
            "multimodal.images.enabled",
        ),
        (
            args(&["--image-min-tokens", "64"]),
            "--image-min-tokens",
            "multimodal.images.min_tokens",
        ),
        (
            args(&["--image-max-tokens", "8192"]),
            "--image-max-tokens",
            "multimodal.images.max_tokens",
        ),
    ] {
        assert_eq!(
            validate_extra_args(&argv, &llama_opted_in),
            Err(ProfileArgError::ReservedField {
                option: opt.into(),
                field: field.into(),
            })
        );
    }

    assert_eq!(
        multimodal_typed_option(Engine::Vllm, "--limit-mm-per-prompt.image"),
        Some(("--limit-mm-per-prompt", "multimodal.images.max_per_prompt"))
    );
}

// T84 (ADR 0062 §3): host-fixed conflicts and SGLang `--json-model-override-args`
// forcing `language_model_only: true` are refused on opted-in deployments while
// legacy deployments remain unaffected.
#[test]
fn host_fixed_and_sglang_json_override_conflicts() {
    // Legacy SGLang deployment with `--enable-multimodal` in `extra_args` still resolves.
    let (mut legacy_sglang, host_sglang) = fixture("sglang");
    legacy_sglang["engine_config"]["accept_extra_args"] = json!(true);
    legacy_sglang["engine_config"]["extra_args"] = json!(["--enable-multimodal"]);
    resolve_effective(&legacy_sglang, &host_sglang).unwrap();

    // Opted-in SGLang with host-fixed `--enable-multimodal` is refused.
    let (mut opted_sglang, mut host_fixed_sglang) = fixture("sglang");
    opted_sglang["engine_config"]["multimodal"] = json!({ "images": true });
    host_fixed_sglang["runtime_profiles"]["local"]["args"] = json!(["--enable-multimodal"]);
    assert!(resolve_effective(&opted_sglang, &host_fixed_sglang).is_err());

    // Opted-in SGLang `images: false` with host-fixed `--language-model-only` is refused.
    let (mut opted_off, mut host_lmo) = fixture("sglang");
    opted_off["engine_config"]["multimodal"] = json!({ "images": false });
    host_lmo["runtime_profiles"]["local"]["args"] = json!(["--language-model-only"]);
    assert!(resolve_effective(&opted_off, &host_lmo).is_err());

    // Opted-in SGLang `images: true` refuses `--json-model-override-args '{"language_model_only": true}'`
    // and invalid JSON, while allowing unrelated overrides.
    assert!(sglang_json_override_sets_language_model_only(&args(&[
        "--json-model-override-args",
        "{\"language_model_only\": true}"
    ]))
    .unwrap());
    assert!(!sglang_json_override_sets_language_model_only(&args(&[
        "--json-model-override-args",
        "{\"is_matryoshka\": true}"
    ]))
    .unwrap());
    assert!(sglang_json_override_sets_language_model_only(&args(&[
        "--json-model-override-args",
        "{not-json"
    ]))
    .is_err());

    let (mut bad_override, host) = fixture("sglang");
    bad_override["engine_config"]["multimodal"] = json!({ "images": true });
    bad_override["engine_config"]["accept_extra_args"] = json!(true);
    bad_override["engine_config"]["extra_args"] = json!([
        "--json-model-override-args",
        "{\"language_model_only\": true}"
    ]);
    assert!(resolve_effective(&bad_override, &host).is_err());

    // Legacy llama.cpp deployment with raw `--image-min-tokens` / `--image-max-tokens`
    // still resolves cleanly (preserving A2 for existing vision packs).
    let (mut legacy_llama, host_llama) = fixture("llamacpp");
    legacy_llama["engine_config"]["llamacpp"]["mmproj_file"] = json!("mmproj-BF16.gguf");
    legacy_llama["engine_config"]["accept_extra_args"] = json!(true);
    legacy_llama["engine_config"]["extra_args"] =
        json!(["--image-min-tokens", "64", "--image-max-tokens", "8192"]);
    resolve_for_engine(&legacy_llama, &host_llama).unwrap();
}

// T84 (ADR 0062 §4): checkpoint multimodal verification for GGUF (symlink
// confinement + anti-aliasing) and safetensors (vision_config evidence,
// language_model_only refusal, absent vs malformed processor_config.json,
// --hf-overrides, --hf-config-path).
#[test]
fn checkpoint_multimodal_verification_covers_gguf_and_safetensors() {
    use keystone_config::local_source::{
        check_multimodal_checkpoint, inspect_multimodal_checkpoint,
        observed_processor_config_evidence, CHECKPOINT_NOT_MULTIMODAL,
    };

    // 1. GGUF: valid mmproj + HF snapshot-to-blob symlink inside model_store pass;
    //    hidden `.mmproj.gguf`, hard-link alias, and symlink escape outside store fail closed.
    for engine in ["llamacpp", "magnitude"] {
        let store = tempfile::tempdir().unwrap();
        let blobs = store.path().join("blobs");
        let dir = store.path().join("snapshots").join("rev1");
        std::fs::create_dir_all(&blobs).unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(dir.join("model.gguf"), b"GGUF").unwrap();
        std::fs::write(blobs.join("proj-blob"), b"MMPROJ").unwrap();
        std::fs::write(dir.join(".mmproj.gguf"), b"HIDDEN").unwrap();
        std::fs::write(outside.path().join("escaped.gguf"), b"OUTSIDE").unwrap();
        std::fs::hard_link(dir.join("model.gguf"), dir.join("hardlink-alias.gguf")).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                std::path::Path::new("../../blobs/proj-blob"),
                dir.join("mmproj.gguf"),
            )
            .unwrap();
            std::os::unix::fs::symlink(
                outside.path().join("escaped.gguf"),
                dir.join("escape-link.gguf"),
            )
            .unwrap();
            std::os::unix::fs::symlink(dir.join("model.gguf"), dir.join("alias-link.gguf"))
                .unwrap();
        }

        // Legacy `projector_file` (A2) accepts HF snapshot-to-blob symlink cleanly.
        #[cfg(unix)]
        assert!(keystone_config::checkpoint_layout::projector_file(&dir, "mmproj.gguf").is_ok());

        let (mut dep, mut host) = fixture(engine);
        host["model_store"]["path"] = json!(store.path().to_str().unwrap());
        dep["model"]["path"] = json!(dir.to_str().unwrap());
        dep["engine_config"]["multimodal"] = json!({ "images": true });
        dep["engine_config"][engine]["gguf_file"] = json!("model.gguf");
        dep["engine_config"][engine]["mmproj_file"] = json!("mmproj.gguf");
        let eff = resolve_for_engine(&dep, &host).unwrap();
        #[cfg(unix)]
        assert_eq!(
            check_multimodal_checkpoint(&eff),
            Ok(()),
            "{engine} HF blob symlink"
        );

        // Hidden `.mmproj.gguf` (skipped by digest walker) is refused.
        let mut hidden = dep.clone();
        hidden["engine_config"][engine]["mmproj_file"] = json!(".mmproj.gguf");
        let eff_hidden = resolve_for_engine(&hidden, &host).unwrap();
        assert_eq!(
            inspect_multimodal_checkpoint(&eff_hidden)
                .unwrap_err()
                .reason,
            "invalid_mmproj_file",
            "{engine} hidden mmproj"
        );

        // Hard-link aliasing model.gguf is refused.
        let mut hardlink = dep.clone();
        hardlink["engine_config"][engine]["mmproj_file"] = json!("hardlink-alias.gguf");
        let eff_hl = resolve_for_engine(&hardlink, &host).unwrap();
        assert_eq!(
            inspect_multimodal_checkpoint(&eff_hl).unwrap_err().reason,
            "mmproj_aliases_model",
            "{engine} hard-link alias"
        );

        // Direct aliasing (mmproj_file == gguf_file)
        let mut aliased = dep.clone();
        aliased["engine_config"][engine]["mmproj_file"] = json!("model.gguf");
        let eff_alias = resolve_for_engine(&aliased, &host).unwrap();
        assert_eq!(
            inspect_multimodal_checkpoint(&eff_alias)
                .unwrap_err()
                .reason,
            "mmproj_aliases_model",
            "{engine} direct alias"
        );

        #[cfg(unix)]
        {
            // Symlink escaping model_store root
            let mut escaped = dep.clone();
            escaped["engine_config"][engine]["mmproj_file"] = json!("escape-link.gguf");
            let eff_esc = resolve_for_engine(&escaped, &host).unwrap();
            assert_eq!(
                inspect_multimodal_checkpoint(&eff_esc).unwrap_err().reason,
                "invalid_mmproj_file",
                "{engine} symlink escape"
            );

            // Symlink aliasing model.gguf
            let mut sym_alias = dep.clone();
            sym_alias["engine_config"][engine]["mmproj_file"] = json!("alias-link.gguf");
            let eff_sym = resolve_for_engine(&sym_alias, &host).unwrap();
            assert_eq!(
                inspect_multimodal_checkpoint(&eff_sym).unwrap_err().reason,
                "mmproj_aliases_model",
                "{engine} symlink alias"
            );
        }
    }

    // 2. Safetensors (vLLM & SGLang): config.json evidence, optional processor_config,
    //    text-only refusal, language_model_only refusal, malformed processor_config,
    //    and --hf-overrides / --hf-config-path.
    for engine in ["vllm", "sglang"] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("tokenizer.json"), b"{}").unwrap();
        std::fs::write(
            dir.path().join("config.json"),
            r#"{"model_type":"qwen3_vl","vision_config":{"depth":24}}"#,
        )
        .unwrap();

        let (mut dep, host) = fixture(engine);
        dep["model"]["path"] = json!(dir.path().to_str().unwrap());
        dep["engine_config"]["multimodal"] =
            json!({ "images": { "enabled": true, "max_per_prompt": 4 } });

        // Absent processor_config.json is allowed (packs relying on engine defaults) and observed as "absent".
        let eff_absent = resolve_effective(&dep, &host).unwrap();
        assert_eq!(check_multimodal_checkpoint(&eff_absent), Ok(()));
        assert_eq!(
            observed_processor_config_evidence(&eff_absent),
            Some("absent")
        );

        // Valid processor_config.json passes and is observed as "present".
        std::fs::write(
            dir.path().join("processor_config.json"),
            r#"{"image_size":384}"#,
        )
        .unwrap();
        assert_eq!(check_multimodal_checkpoint(&eff_absent), Ok(()));
        assert_eq!(
            observed_processor_config_evidence(&eff_absent),
            Some("present")
        );

        // Malformed processor_config.json fails closed with specific internal evidence.
        std::fs::write(dir.path().join("processor_config.json"), "{not-valid-json").unwrap();
        assert_eq!(
            inspect_multimodal_checkpoint(&eff_absent)
                .unwrap_err()
                .reason,
            "malformed_processor_config"
        );
        std::fs::remove_file(dir.path().join("processor_config.json")).unwrap();

        // config.json with language_model_only: true fails closed with specific internal evidence.
        std::fs::write(
            dir.path().join("config.json"),
            r#"{"model_type":"qwen3_vl","vision_config":{},"language_model_only":true}"#,
        )
        .unwrap();
        assert_eq!(
            inspect_multimodal_checkpoint(&eff_absent)
                .unwrap_err()
                .reason,
            "language_model_only_checkpoint"
        );

        // Definite text-only config.json fails closed with specific internal evidence.
        std::fs::write(
            dir.path().join("config.json"),
            r#"{"architectures":["LlamaForCausalLM"],"model_type":"llama"}"#,
        )
        .unwrap();
        assert_eq!(
            inspect_multimodal_checkpoint(&eff_absent)
                .unwrap_err()
                .reason,
            "no_multimodal_config"
        );
    }

    // 3. vLLM --hf-overrides and --hf-config-path resolution.
    let dir = tempfile::tempdir().unwrap();
    let cfg_dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("tokenizer.json"), b"{}").unwrap();
    std::fs::write(
        dir.path().join("config.json"),
        r#"{"model_type":"qwen3_vl","vision_config":{}}"#,
    )
    .unwrap();
    std::fs::write(
        cfg_dir.path().join("config.json"),
        r#"{"architectures":["LlamaForCausalLM"],"model_type":"llama"}"#,
    )
    .unwrap();

    let (mut vllm_override, mut host_vllm) = fixture("vllm");
    host_vllm["runtime_profiles"]["local"]["security"]["approved_options"] =
        json!(["--hf-overrides", "--hf-config-path"]);
    host_vllm["runtime_profiles"]["local"]["security"]["approved_paths"] =
        json!([cfg_dir.path().to_str().unwrap()]);
    vllm_override["model"]["path"] = json!(dir.path().to_str().unwrap());
    vllm_override["engine_config"]["multimodal"] = json!({ "images": true });
    vllm_override["engine_config"]["accept_extra_args"] = json!(true);
    vllm_override["engine_config"]["extra_args"] =
        json!(["--hf-overrides", "{\"language_model_only\": true}"]);
    let eff_ov = resolve_effective(&vllm_override, &host_vllm).unwrap();
    assert_eq!(
        check_multimodal_checkpoint(&eff_ov),
        Err(CHECKPOINT_NOT_MULTIMODAL)
    );

    let mut vllm_dotted = vllm_override.clone();
    vllm_dotted["engine_config"]["extra_args"] = json!(["--hf-overrides.language_model_only=true"]);
    let eff_dotted = resolve_effective(&vllm_dotted, &host_vllm).unwrap();
    assert_eq!(
        inspect_multimodal_checkpoint(&eff_dotted)
            .unwrap_err()
            .reason,
        "language_model_only_checkpoint"
    );

    let mut vllm_cfg_path = vllm_override.clone();
    vllm_cfg_path["engine_config"]["extra_args"] =
        json!(["--hf-config-path", cfg_dir.path().to_str().unwrap()]);
    let eff_cfg = resolve_effective(&vllm_cfg_path, &host_vllm).unwrap();
    assert_eq!(
        check_multimodal_checkpoint(&eff_cfg),
        Err(CHECKPOINT_NOT_MULTIMODAL)
    );

    // 4. Underscore `--hf_config_path` is honored consistently by BOTH offline
    //    local-source checks AND multimodal checkpoint inspection when the
    //    checkpoint omits its own `config.json`.
    let no_cfg_dir = tempfile::tempdir().unwrap();
    std::fs::write(no_cfg_dir.path().join("tokenizer.json"), b"{}").unwrap();
    let ext_mm_dir = tempfile::tempdir().unwrap();
    std::fs::write(
        ext_mm_dir.path().join("config.json"),
        r#"{"model_type":"qwen3_vl","vision_config":{}}"#,
    )
    .unwrap();
    let (mut vllm_us, mut host_us) = fixture("vllm");
    host_us["runtime_profiles"]["local"]["security"]["approved_options"] =
        json!(["--hf-config-path"]);
    host_us["runtime_profiles"]["local"]["security"]["approved_paths"] = json!([
        ext_mm_dir.path().to_str().unwrap(),
        cfg_dir.path().to_str().unwrap()
    ]);
    vllm_us["model"]["path"] = json!(no_cfg_dir.path().to_str().unwrap());
    vllm_us["engine_config"]["multimodal"] = json!({ "images": true });
    vllm_us["engine_config"]["accept_extra_args"] = json!(true);
    vllm_us["engine_config"]["extra_args"] =
        json!(["--hf_config_path", ext_mm_dir.path().to_str().unwrap()]);
    let eff_us_ok = resolve_effective(&vllm_us, &host_us).unwrap();
    assert_eq!(
        keystone_config::local_source::check_effective(&eff_us_ok),
        Ok(())
    );
    vllm_us["engine_config"]["extra_args"] =
        json!(["--hf_config_path", cfg_dir.path().to_str().unwrap()]);
    let eff_us_text = resolve_effective(&vllm_us, &host_us).unwrap();
    assert_eq!(
        keystone_config::local_source::check_effective(&eff_us_text),
        Err(CHECKPOINT_NOT_MULTIMODAL)
    );

    // 5. A2 strictness: legacy deployment omitting `multimodal` keeps exact
    //    `--hf-config-path` matching (underscore `--hf_config_path` does not
    //    alter legacy source checks).
    let (mut vllm_legacy_us, mut host_legacy_us) = fixture("vllm");
    host_legacy_us["runtime_profiles"]["local"]["security"]["approved_options"] =
        json!(["--hf-config-path"]);
    host_legacy_us["runtime_profiles"]["local"]["security"]["approved_paths"] =
        json!(["/nonexistent/legacy/hf-config"]);
    vllm_legacy_us["model"]["path"] = json!(dir.path().to_str().unwrap());
    vllm_legacy_us["engine_config"]["accept_extra_args"] = json!(true);
    vllm_legacy_us["engine_config"]["extra_args"] =
        json!(["--hf_config_path", "/nonexistent/legacy/hf-config"]);
    let eff_legacy_us = resolve_effective(&vllm_legacy_us, &host_legacy_us).unwrap();
    assert_eq!(
        keystone_config::local_source::check_effective(&eff_legacy_us),
        Ok(()),
        "legacy deployment omitting multimodal must keep pre-existing exact flag matching"
    );

    // 6. Positive multimodal evidence also accepts string `vision_tower` and
    //    recognized multimodal `architectures` (ADR 0062 §4).
    for cfg_json in [
        r#"{"vision_tower":"openai/clip-vit-large-patch14"}"#,
        r#"{"architectures":["Gemma3ForConditionalGeneration"]}"#,
    ] {
        let arch_dir = tempfile::tempdir().unwrap();
        std::fs::write(arch_dir.path().join("tokenizer.json"), b"{}").unwrap();
        std::fs::write(arch_dir.path().join("config.json"), cfg_json).unwrap();
        let (mut dep_arch, host_arch) = fixture("vllm");
        dep_arch["model"]["path"] = json!(arch_dir.path().to_str().unwrap());
        dep_arch["engine_config"]["multimodal"] = json!({ "images": true });
        let eff_arch = resolve_effective(&dep_arch, &host_arch).unwrap();
        assert_eq!(
            check_multimodal_checkpoint(&eff_arch),
            Ok(()),
            "expected multimodal evidence to accept {cfg_json}"
        );
    }

    // 7. vLLM deploy-time validation refuses host-fixed `--mm-processor-kwargs`
    //    and `--enable-mm-embeds` without approval or alongside `images: false`.
    let (mut dep_hf, mut host_hf) = fixture("vllm");
    host_hf["runtime_profiles"]["local"]["args"] = json!(["--mm-processor-kwargs", "{}"]);
    dep_hf["engine_config"]["multimodal"] = json!({ "images": true });
    assert!(
        resolve_effective(&dep_hf, &host_hf).is_err(),
        "unapproved host-fixed --mm-processor-kwargs must fail at deploy validation"
    );
    host_hf["runtime_profiles"]["local"]["security"]["approved_options"] =
        json!(["--mm-processor-kwargs"]);
    assert!(
        resolve_effective(&dep_hf, &host_hf).is_ok(),
        "approved host-fixed --mm-processor-kwargs with images: true succeeds"
    );
    dep_hf["engine_config"]["multimodal"] = json!({ "images": false });
    assert!(
        resolve_effective(&dep_hf, &host_hf).is_err(),
        "host-fixed --mm-processor-kwargs with images: false must fail at deploy validation"
    );
}
