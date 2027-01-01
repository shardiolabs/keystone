//! ADR 0062 §3 (Slice 2): adapter rendering and rendered-argv rechecks for
//! vLLM (`--limit-mm-per-prompt`, `--language-model-only`, `KEYSTONE_MULTIMODAL_EXPECTED`),
//! SGLang (`settings` descriptor `multimodal`), and llama.cpp (`--mmproj`,
//! `--no-mmproj` only on explicit `images: false` preserving Q3, and
//! `--image-min-tokens`/`--image-max-tokens`).

use keystone_adapters::llamacpp::args::{
    recheck_rendered_with_multimodal, render_command as render_llamacpp, PlanInputLlamacpp,
};
use keystone_adapters::vllm::args::{
    render_command as render_vllm, GrantedBudget, PlanInputVllm, MULTIMODAL_EXPECTED_ENV,
};
use keystone_config::effective::DeploymentApi;
use keystone_domain::launch::{ImageInputSettings, LlamacppGpuLayers, MultimodalSettings};
use serde_json::Value;

fn vllm_base() -> PlanInputVllm {
    PlanInputVllm {
        engine_bin: "/opt/vllm/bin/vllm".into(),
        model_path: "/models/vlm".into(),
        port: 8100,
        served_model_name: "vlm".into(),
        tensor_parallel_size: 1,
        pipeline_parallel_size: 1,
        granted: GrantedBudget {
            kv_cache_bytes: Some(8 * 1024 * 1024 * 1024),
            gpu_utilization_units: Some(8_500_000_000),
            swap_space_bytes: None,
        },
        api_key: Some("k".into()),
        runtime_dir: Some("/opt/keystone/runtime".into()),
        ..Default::default()
    }
}

fn llamacpp_base() -> PlanInputLlamacpp {
    PlanInputLlamacpp {
        engine_bin: "/opt/llama/llama-server".into(),
        model_file: "/models/model.gguf".into(),
        served_model_name: "vlm".into(),
        port: 8101,
        context_length: 8192,
        slots: 1,
        n_gpu_layers: LlamacppGpuLayers::All,
        cache_type: "q8_0".into(),
        config_dir: "/tmp/cfg".into(),
        cache_dir: "/tmp/cache".into(),
        ..Default::default()
    }
}

#[test]
fn vllm_renders_multimodal_limits_and_expected_policy_env() {
    // 1. Legacy (multimodal: None) renders neither --limit-mm-per-prompt nor env.
    let legacy = render_vllm(&vllm_base()).unwrap();
    assert!(!legacy.argv.iter().any(|a| a == "--limit-mm-per-prompt"));
    assert!(!legacy.env.contains_key(MULTIMODAL_EXPECTED_ENV));

    // 2. images: { enabled: true, max_per_prompt: 4 }
    let mut on = vllm_base();
    on.multimodal = Some(MultimodalSettings {
        images: ImageInputSettings {
            enabled: true,
            max_per_prompt: Some(4),
            min_tokens: None,
            max_tokens: None,
        },
    });
    let cmd_on = render_vllm(&on).unwrap();
    let idx = cmd_on
        .argv
        .iter()
        .position(|a| a == "--limit-mm-per-prompt")
        .expect("must render --limit-mm-per-prompt");
    let limits: Value = serde_json::from_str(&cmd_on.argv[idx + 1]).unwrap();
    assert_eq!(
        limits,
        serde_json::json!({"image": 4, "video": 0, "audio": 0})
    );
    let expected: Value =
        serde_json::from_str(cmd_on.env.get(MULTIMODAL_EXPECTED_ENV).unwrap()).unwrap();
    assert_eq!(expected["images_enabled"], true);
    assert_eq!(expected["language_model_only"], false);
    assert_eq!(
        expected["limit_mm_per_prompt"],
        serde_json::json!({"image": 4, "video": 0, "audio": 0})
    );

    // 3. images: true without max_per_prompt still disables video/audio.
    let mut on_unbounded = vllm_base();
    on_unbounded.multimodal = Some(MultimodalSettings {
        images: ImageInputSettings {
            enabled: true,
            max_per_prompt: None,
            min_tokens: None,
            max_tokens: None,
        },
    });
    let cmd_unbounded = render_vllm(&on_unbounded).unwrap();
    let idx = cmd_unbounded
        .argv
        .iter()
        .position(|a| a == "--limit-mm-per-prompt")
        .unwrap();
    let limits: Value = serde_json::from_str(&cmd_unbounded.argv[idx + 1]).unwrap();
    assert_eq!(limits, serde_json::json!({"video": 0, "audio": 0}));

    // 4. images: false renders --language-model-only and expected images_enabled=false.
    let mut off = vllm_base();
    off.language_model_only = true;
    off.multimodal = Some(MultimodalSettings {
        images: ImageInputSettings {
            enabled: false,
            max_per_prompt: None,
            min_tokens: None,
            max_tokens: None,
        },
    });
    let cmd_off = render_vllm(&off).unwrap();
    assert!(cmd_off.argv.iter().any(|a| a == "--language-model-only"));
    assert!(!cmd_off.argv.iter().any(|a| a == "--limit-mm-per-prompt"));
    let expected: Value =
        serde_json::from_str(cmd_off.env.get(MULTIMODAL_EXPECTED_ENV).unwrap()).unwrap();
    assert_eq!(expected["images_enabled"], false);
}

#[test]
fn llamacpp_preserves_q3_and_enforces_multimodal_rendering_and_rechecks() {
    // Q3: Legacy launch omitting `multimodal` MUST NOT render `--no-mmproj`.
    let legacy = render_llamacpp(&llamacpp_base()).unwrap();
    assert!(!legacy.argv.iter().any(|a| a == "--no-mmproj"));
    assert!(!legacy.argv.iter().any(|a| a == "--mmproj"));

    // Explicit `images: false` renders `--no-mmproj` and passes recheck.
    let mut off = llamacpp_base();
    let mm_off = MultimodalSettings {
        images: ImageInputSettings {
            enabled: false,
            max_per_prompt: None,
            min_tokens: None,
            max_tokens: None,
        },
    };
    off.multimodal = Some(mm_off.clone());
    let cmd_off = render_llamacpp(&off).unwrap();
    assert!(cmd_off.argv.iter().any(|a| a == "--no-mmproj"));
    assert!(!cmd_off.argv.iter().any(|a| a == "--mmproj"));
    assert!(
        recheck_rendered_with_multimodal(&cmd_off.argv, DeploymentApi::Chat, Some(&mm_off)).is_ok()
    );

    // Tampered argv combining --no-mmproj with --mmproj fails recheck.
    let mut tampered = cmd_off.clone();
    tampered.argv.push("--mmproj".into());
    tampered.argv.push("/models/mmproj.gguf".into());
    assert!(
        recheck_rendered_with_multimodal(&tampered.argv, DeploymentApi::Chat, Some(&mm_off))
            .is_err()
    );

    // Explicit `images: true` with token bounds renders `--mmproj`, `--image-min-tokens`,
    // `--image-max-tokens` and passes recheck.
    let mut on = llamacpp_base();
    let mm_on = MultimodalSettings {
        images: ImageInputSettings {
            enabled: true,
            max_per_prompt: Some(4),
            min_tokens: Some(64),
            max_tokens: Some(8192),
        },
    };
    on.mmproj_file = Some("/models/mmproj.gguf".into());
    on.multimodal = Some(mm_on.clone());
    let cmd_on = render_llamacpp(&on).unwrap();
    assert!(cmd_on.argv.iter().any(|a| a == "--mmproj"));
    assert!(!cmd_on.argv.iter().any(|a| a == "--no-mmproj"));
    let min_idx = cmd_on
        .argv
        .iter()
        .position(|a| a == "--image-min-tokens")
        .unwrap();
    assert_eq!(cmd_on.argv[min_idx + 1], "64");
    let max_idx = cmd_on
        .argv
        .iter()
        .position(|a| a == "--image-max-tokens")
        .unwrap();
    assert_eq!(cmd_on.argv[max_idx + 1], "8192");
    assert!(
        recheck_rendered_with_multimodal(&cmd_on.argv, DeploymentApi::Chat, Some(&mm_on)).is_ok()
    );

    // Duplicate --image-min-tokens fails recheck.
    let mut dup = cmd_on.clone();
    dup.argv.push("--image-min-tokens".into());
    dup.argv.push("128".into());
    assert!(
        recheck_rendered_with_multimodal(&dup.argv, DeploymentApi::Chat, Some(&mm_on)).is_err()
    );
}
