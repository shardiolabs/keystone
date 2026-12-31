//! ADR 0061 §§4–6, 9 (T83): Magnitude command rendering, closed environment,
//! shard/projector/draft resolution, and symlink-confined path checks.
//! CPU-only tests with synthetic checkpoints; never GPU qualification.

use std::collections::BTreeMap;

use keystone_adapters::engine_telemetry::EngineTelemetry;
use keystone_adapters::magnitude::{
    engine_environment, plan_from_effective, render_command, MagnitudeArgsError, MagnitudeDirs,
    MagnitudePlanError, PlanInputMagnitude,
};
use keystone_config::effective::CudaNamespace;
use serde_json::json;

fn write_gguf(path: &std::path::Path, ctx: u32) {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"GGUF");
    buf.extend_from_slice(&3u32.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(&2u64.to_le_bytes());
    let write_str = |out: &mut Vec<u8>, s: &str| {
        out.extend_from_slice(&(s.len() as u64).to_le_bytes());
        out.extend_from_slice(s.as_bytes());
    };
    write_str(&mut buf, "general.architecture");
    buf.extend_from_slice(&8u32.to_le_bytes());
    write_str(&mut buf, "llama");
    write_str(&mut buf, "llama.context_length");
    buf.extend_from_slice(&4u32.to_le_bytes());
    buf.extend_from_slice(&ctx.to_le_bytes());
    std::fs::write(path, buf).unwrap();
}

fn base_plan() -> PlanInputMagnitude {
    PlanInputMagnitude {
        engine_bin: "/opt/magnitude/bin/magnitude-engine".into(),
        engine_path_extra: Some("/opt/magnitude/bin".into()),
        cuda_home: None,
        build_env: BTreeMap::new(),
        model_files: vec!["/models/m/model.gguf".into()],
        mmproj_file: None,
        draft_file: None,
        served_model_name: "demo-model".into(),
        port: 18080,
        context_length: 32768,
        kv_codec: Some("affine-k8v4".into()),
        weight_cap_bytes: Some(6_900_000_000),
        device_room_bytes: None,
        speculation_off: false,
        engine_args: vec![],
        extra_args: vec![],
        home_dir: "/state/engines/magnitude/home".into(),
        config_dir: "/state/engines/magnitude/config".into(),
        cache_dir: "/state/engines/magnitude/cache".into(),
        kernel_cache_dir: "/state/engines/magnitude/0.1.0+1691bf50/kernels".into(),
        engine_log: Some("/state/logs/inc-1.log".into()),
        cuda_namespaces: vec![CudaNamespace::PciIndex(0)],
    }
}

#[test]
fn render_single_and_multi_shard_projector_draft_and_speculation_off() {
    let mut plan = base_plan();
    plan.model_files = vec![
        "/models/m/m-00001-of-00002.gguf".into(),
        "/models/m/m-00002-of-00002.gguf".into(),
    ];
    plan.extra_args = vec!["--output-capacity".into(), "4096".into()];

    let cmd = render_command(&plan).unwrap();
    assert_eq!(cmd.argv[0], "/opt/magnitude/bin/magnitude-engine");
    assert!(cmd.argv.windows(2).any(|w| w == ["--host", "127.0.0.1"]));
    assert!(cmd.argv.windows(2).any(|w| w == ["--port", "18080"]));
    assert!(cmd
        .argv
        .windows(2)
        .any(|w| w == ["--model", "/models/m/m-00001-of-00002.gguf"]));
    assert!(cmd
        .argv
        .windows(2)
        .any(|w| w == ["--model", "/models/m/m-00002-of-00002.gguf"]));
    assert!(cmd
        .argv
        .windows(2)
        .any(|w| w == ["--served-model", "demo-model"]));
    assert!(cmd
        .argv
        .windows(2)
        .any(|w| w == ["--context-tokens", "32768"]));
    assert!(cmd.argv.windows(2).any(|w| w == ["--device", "cuda"]));
    assert!(cmd.argv.windows(2).any(|w| w == ["--telemetry", ""]));
    assert!(cmd.argv.windows(2).any(|w| w
        == [
            "--cache-dir",
            "/state/engines/magnitude/0.1.0+1691bf50/kernels"
        ]));
    assert!(cmd.argv.iter().any(|a| a == "--no-projector"));
    assert!(cmd
        .argv
        .windows(2)
        .any(|w| w == ["--kv-codec", "affine-k8v4"]));
    assert!(cmd
        .argv
        .windows(2)
        .any(|w| w == ["--weight-cap", "6900000000"]));
    assert!(cmd
        .argv
        .windows(2)
        .any(|w| w == ["--output-capacity", "4096"]));

    // Explicit projector + draft + speculation_off renders --projector, --draft, --method plain.
    let mut plan2 = base_plan();
    plan2.mmproj_file = Some("/models/m/mmproj.gguf".into());
    plan2.draft_file = Some("/models/d/draft.gguf".into());
    plan2.weight_cap_bytes = None;
    plan2.device_room_bytes = Some(1_073_741_824);
    plan2.speculation_off = true;
    let cmd2 = render_command(&plan2).unwrap();
    assert!(!cmd2.argv.iter().any(|a| a == "--no-projector"));
    assert!(cmd2
        .argv
        .windows(2)
        .any(|w| w == ["--projector", "/models/m/mmproj.gguf"]));
    assert!(cmd2
        .argv
        .windows(2)
        .any(|w| w == ["--draft", "/models/d/draft.gguf"]));
    assert!(cmd2
        .argv
        .windows(2)
        .any(|w| w == ["--device-room", "1073741824"]));
    assert!(cmd2.argv.windows(2).any(|w| w == ["--method", "plain"]));
}

#[test]
fn render_refuses_reserved_conflicting_and_malformed_flags() {
    let mut both_caps = base_plan();
    both_caps.device_room_bytes = Some(1024);
    assert_eq!(
        render_command(&both_caps).unwrap_err(),
        MagnitudeArgsError::MutuallyExclusiveMemoryCap
    );

    let mut bad_codec = base_plan();
    bad_codec.kv_codec = Some("q4_0".into());
    assert!(matches!(
        render_command(&bad_codec),
        Err(MagnitudeArgsError::KvCodec(_))
    ));

    for bad_extra in [
        vec!["--host".into(), "0.0.0.0".into()],
        vec!["--telemetry".into(), "http://127.0.0.1:27686".into()],
        vec!["--worker".into()],
        vec!["--tuning-trace".into(), "/tmp/trace.json".into()],
        vec!["--config".into(), "/etc/mag.toml".into()],
        vec!["--output-capacity=4096".into()],
    ] {
        let mut plan = base_plan();
        plan.extra_args = bad_extra.clone();
        assert!(
            render_command(&plan).is_err(),
            "expected refusal for {bad_extra:?}"
        );
    }

    let mut spec_conflict = base_plan();
    spec_conflict.speculation_off = true;
    spec_conflict.extra_args = vec!["--method".into(), "dflash2".into()];
    assert!(matches!(
        render_command(&spec_conflict),
        Err(MagnitudeArgsError::Reserved(name)) if name == "--method"
    ));
}

#[test]
fn closed_environment_strips_refused_vars_and_sets_defaults() {
    let mut plan = base_plan();
    plan.build_env.insert("RUST_LOG".into(), "warn".into());
    plan.build_env
        .insert("SEISMIC_NVRTC_DIRECTORY".into(), "/tmp/evil".into());
    plan.build_env.insert("MAGNITUDE_DEBUG".into(), "1".into());
    plan.build_env
        .insert("OTEL_EXPORTER_OTLP_ENDPOINT".into(), "http://evil".into());
    plan.build_env.insert("HF_TOKEN".into(), "secret".into());

    let cmd = render_command(&plan).unwrap();
    let env = engine_environment(
        &cmd.env,
        &plan,
        &|name| match name {
            "HOME" => Some("/home/operator".into()),
            "SEISMIC_NVRTC_DIRECTORY" => Some("/tmp/inherited".into()),
            "CUDA_VISIBLE_DEVICES" => Some("0,1".into()),
            _ => None,
        },
        EngineTelemetry::Off,
    );

    assert_eq!(
        env.get("HOME").map(String::as_str),
        Some("/state/engines/magnitude/home")
    );
    assert_eq!(
        env.get("XDG_CONFIG_HOME").map(String::as_str),
        Some("/state/engines/magnitude/config")
    );
    assert_eq!(
        env.get("XDG_CACHE_HOME").map(String::as_str),
        Some("/state/engines/magnitude/cache")
    );
    assert_eq!(env.get("HF_HUB_OFFLINE").map(String::as_str), Some("1"));
    assert_eq!(
        env.get("TRANSFORMERS_OFFLINE").map(String::as_str),
        Some("1")
    );
    assert_eq!(env.get("RUST_LOG").map(String::as_str), Some("warn"));
    assert_eq!(env.get("DO_NOT_TRACK").map(String::as_str), Some("1"));
    assert_eq!(
        env.get("CUDA_VISIBLE_DEVICES").map(String::as_str),
        Some("0")
    );
    for forbidden in [
        "SEISMIC_NVRTC_DIRECTORY",
        "MAGNITUDE_DEBUG",
        "OTEL_EXPORTER_OTLP_ENDPOINT",
        "HF_TOKEN",
    ] {
        assert!(!env.contains_key(forbidden), "{forbidden} leaked into env");
    }
}

#[test]
fn plan_from_effective_resolves_gguf_shards_and_enforces_numerical_profile_confinement() {
    let dir = tempfile::tempdir().unwrap();
    let models = dir.path().join("models");
    let ckpt = models.join("demo");
    std::fs::create_dir_all(&ckpt).unwrap();
    write_gguf(&ckpt.join("demo-00001-of-00002.gguf"), 65536);
    write_gguf(&ckpt.join("demo-00002-of-00002.gguf"), 65536);

    let approved_dir = dir.path().join("approved");
    std::fs::create_dir_all(&approved_dir).unwrap();
    let outside_file = dir.path().join("outside.json");
    std::fs::write(&outside_file, "{}").unwrap();
    let escape_link = approved_dir.join("profile.json");
    std::os::unix::fs::symlink(&outside_file, &escape_link).unwrap();

    let dirs = MagnitudeDirs {
        home: dir.path().join("home"),
        config: dir.path().join("config"),
        cache: dir.path().join("cache"),
        kernels: dir.path().join("kernels"),
    };

    let all: serde_json::Value = serde_json::from_str(include_str!(
        "../../keystone-config/tests/fixtures/f2-deployment.json"
    ))
    .unwrap();
    let (mut dep_ok, mut host_doc) = (all["deployment"].clone(), all["host"].clone());
    host_doc["model_store"]["path"] = json!(models);
    let profile = &mut host_doc["runtime_profiles"]["local"];
    profile["engine"] = "magnitude".into();
    profile["executable"] = "/opt/magnitude/bin/magnitude-engine".into();
    profile["build_fingerprint"] = "0.1.0+1691bf50".into();
    profile["args"] = json!([]);
    profile["security"]["deep_park"] = "disabled".into();
    profile["security"]["approved_options"] = json!(["--numerical-profile"]);
    profile["security"]["approved_paths"] = json!([approved_dir]);

    dep_ok["name"] = "demo".into();
    dep_ok["routes"] = json!(["demo"]);
    dep_ok["model"]["path"] = json!(ckpt);
    dep_ok["residency"] = "restart_only".into();
    dep_ok["speculation"] = "off".into();
    dep_ok["engine_config"] = json!({
        "context_length": 32768,
        "magnitude": {
            "kv_codec": "affine-k8v4",
            "weight_cap_bytes": 6900000000u64
        }
    });

    let eff = keystone_config::effective::resolve_effective(&dep_ok, &host_doc).unwrap();
    let plan = plan_from_effective(&eff, 18080, "/tmp/demo.log".into(), &dirs).unwrap();
    assert_eq!(plan.model_files.len(), 2);
    assert!(plan.model_files[0].ends_with("demo-00001-of-00002.gguf"));
    assert!(plan.model_files[1].ends_with("demo-00002-of-00002.gguf"));
    assert!(plan.speculation_off);
    assert_eq!(plan.weight_cap_bytes, Some(6_900_000_000));

    // Symlink escaping approved_paths for `--numerical-profile` is refused at plan build.
    let mut dep_escape = dep_ok;
    dep_escape["engine_config"]["accept_extra_args"] = json!(true);
    dep_escape["engine_config"]["extra_args"] =
        json!(["--numerical-profile", escape_link.to_str().unwrap()]);
    let eff_escape = keystone_config::effective::resolve_effective(&dep_escape, &host_doc).unwrap();
    let err = plan_from_effective(&eff_escape, 18080, "/tmp/demo.log".into(), &dirs).unwrap_err();
    assert!(
        matches!(err, MagnitudePlanError::PathNotApproved(ref opt) if opt == "--numerical-profile"),
        "expected PathNotApproved, got: {err}"
    );
}
