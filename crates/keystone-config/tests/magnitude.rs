//! ADR 0061 Slice 1: Magnitude (`magnitude-engine`) domain, schema, option
//! policy, closed environment, `retention: zero`, `speculation: off`,
//! effective resolution, and snapshot round-trip tests (T83).
//!
//! CPU and unit tests are not qualification; live qualification rows MG1–MG10
//! remain owed after Slices 2–4.

use keystone_config::effective::{
    decode_effective_snapshot, resolve_effective, resolve_effective_with_checkpoint,
    CheckpointFacts, DeploymentApi, EffectiveDeployment,
};
use keystone_config::engine_policy::{
    no_speculation_admitted, reserved_options, sensitivity, validate_extra_args,
    validate_profile_args, validate_rendered_args, Engine, ExtraArgsContext, ProfileArgError,
    Sensitivity,
};
use keystone_config::magnitude::{
    checkpoint_file, is_reserved, refused_env, refused_env_name,
    rust_log_refused_for_zero_retention, typed_field, valid_kv_codec, MagnitudeBuild,
    HOST_CAPABILITY, HOST_CAPABILITY_MISSING, RESERVED_NEVER_RENDERED, RESERVED_RENDERED,
    RUNTIME_EXECUTION_IMPLEMENTED,
};
use keystone_config::registration::ENVIRONMENT_PROFILES;
use keystone_domain::gguf::GgufFacts;
use keystone_domain::launch::LaunchSettings;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

fn fixture() -> (Value, Value) {
    let all: Value = serde_json::from_str(include_str!("fixtures/f2-deployment.json")).unwrap();
    let (mut deployment, mut host) = (all["deployment"].clone(), all["host"].clone());
    let profile = &mut host["runtime_profiles"]["local"];
    profile["engine"] = "magnitude".into();
    profile["executable"] = "/opt/magnitude/bin/magnitude-engine".into();
    profile["build_fingerprint"] = "0.1.0+1691bf50".into();
    profile["args"] = json!([]);
    profile["security"]["deep_park"] = "disabled".into();
    profile["security"]["approved_options"] = json!(["--numerical-profile"]);
    profile["security"]["approved_paths"] = json!(["/srv/profiles"]);
    profile["security"]["approved_env"] = json!(["RUST_LOG"]);
    deployment["residency"] = "restart_only".into();
    deployment["engine_config"] = json!({
        "context_length": 32768,
        "magnitude": {
            "gguf_file": "EQ2/Muse-Glimmer-1.5-30B-EQ2.gguf",
            "kv_codec": "affine-k8v4"
        }
    });
    (deployment, host)
}

fn resolve_ok(deployment: &Value, host: &Value) -> EffectiveDeployment {
    resolve_effective(deployment, host).expect("magnitude deployment resolves")
}

// T83 T01 (ADR 0061 §1): serde name, closed engine list, environment profile name,
// and staged capability constant.
#[test]
fn magnitude_is_a_named_engine() {
    assert_eq!(Engine::from_name("magnitude"), Some(Engine::Magnitude));
    assert_eq!(Engine::Magnitude.name(), "magnitude");
    assert_eq!(
        serde_json::to_value(Engine::Magnitude).unwrap(),
        "magnitude"
    );
    assert_eq!(
        serde_json::from_value::<Engine>(json!("magnitude")).unwrap(),
        Engine::Magnitude
    );
    for bad in ["Magnitude", "magnitude-engine", "magnitude-inference"] {
        assert_eq!(Engine::from_name(bad), None, "{bad}");
    }
    assert!(Engine::ALL.contains(&Engine::Magnitude));
    assert!(ENVIRONMENT_PROFILES.contains(&"local-magnitude"));
    assert_eq!(HOST_CAPABILITY, "magnitude_engine_v1");
    assert_eq!(
        HOST_CAPABILITY_MISSING,
        "host_capability_missing:magnitude_engine_v1"
    );
    // Slice 1 stages the capability without advertising runtime execution yet.
    const { assert!(RUNTIME_EXECUTION_IMPLEMENTED) };
}

// T83 (ADR 0061 §2): `--version` parsing and build fingerprint round-trip.
#[test]
fn magnitude_version_output_and_fingerprint_parse() {
    let build = MagnitudeBuild::parse_version_output("magnitude-engine 0.1.0+1691bf50\n").unwrap();
    assert_eq!(build.version, "0.1.0");
    assert_eq!(build.commit, "1691bf50");
    assert_eq!(build.fingerprint(), "0.1.0+1691bf50");
    assert_eq!(build.release(), "0.1.0");

    let no_sha = MagnitudeBuild::parse_version_output("magnitude-engine 0.2.0\n").unwrap();
    assert_eq!(no_sha.fingerprint(), "0.2.0");

    assert_eq!(MagnitudeBuild::parse_version_output("unknown flag"), None);
    assert_eq!(MagnitudeBuild::from_fingerprint("bad/version"), None);
}

// T83 (ADR 0061 §5): reserved rendered, reserved never-rendered, typed-field
// mapping, `--name=value` refusal, short-option refusal, and ordinary flags.
#[test]
fn magnitude_option_policy_classifies_all_flags() {
    let reserved = reserved_options(Engine::Magnitude, false);
    for row in RESERVED_RENDERED.iter().chain(RESERVED_NEVER_RENDERED) {
        for flag in *row {
            assert!(is_reserved(flag), "expected reserved: {flag}");
            assert!(
                reserved.iter().any(|r| r == flag),
                "missing in reserved_options: {flag}"
            );
        }
    }

    // Typed fields return ReservedField naming the Keystone field.
    for (flag, field) in [
        ("--model", "magnitude.gguf_file"),
        ("--context-tokens", "context_length"),
        ("--kv-codec", "magnitude.kv_codec"),
        ("--weight-cap", "magnitude.weight_cap_bytes"),
        ("--device-room", "magnitude.device_room_bytes"),
        ("--projector", "magnitude.mmproj_file"),
        ("--no-projector", "magnitude.mmproj_file"),
        ("--draft", "magnitude.draft_file"),
    ] {
        assert_eq!(typed_field(flag), Some(field));
        let err =
            validate_rendered_args(Engine::Magnitude, &args(&[flag, "1"]), false).unwrap_err();
        assert_eq!(
            err,
            ProfileArgError::ReservedField {
                option: flag.into(),
                field: field.into(),
            }
        );
    }

    // Reserved never-rendered and rendered non-typed flags return Reserved.
    for flag in [
        "--host",
        "--port",
        "--served-model",
        "--device",
        "--cache-dir",
        "--telemetry",
        "--worker",
        "--help",
        "--version",
        "--tuning-trace",
    ] {
        let err =
            validate_rendered_args(Engine::Magnitude, &args(&[flag, "x"]), false).unwrap_err();
        assert_eq!(err, ProfileArgError::Reserved(flag.into()), "{flag}");
    }

    // `--name=value` and short options are refused.
    assert!(matches!(
        validate_rendered_args(Engine::Magnitude, &args(&["--method=dflash2"]), false),
        Err(ProfileArgError::EqualsSpelling(_))
    ));
    assert!(matches!(
        validate_rendered_args(Engine::Magnitude, &args(&["-h"]), false),
        Err(ProfileArgError::ShortOption(_))
    ));

    // Ordinary flags pass through cleanly.
    validate_profile_args(
        Engine::Magnitude,
        Default::default(),
        &args(&[
            "--method",
            "dflash2",
            "--lookahead",
            "on",
            "--output-capacity",
            "512",
            "--tuning-budget",
            "60",
        ]),
        false,
    )
    .expect("ordinary flags accepted");
}

// T83 (ADR 0061 §5): `--numerical-profile` is sensitive and path-confined.
#[test]
fn magnitude_numerical_profile_requires_approval_and_approved_path() {
    assert_eq!(
        sensitivity(Engine::Magnitude, "--numerical-profile"),
        Some(Sensitivity::Path {
            checkpoint_exempt: true
        })
    );
    let empty = BTreeSet::new();
    let approved_opts: BTreeSet<String> = ["--numerical-profile".to_owned()].into();
    let approved_paths = vec![PathBuf::from("/srv/profiles")];

    let ctx_unapproved = ExtraArgsContext {
        engine: Engine::Magnitude,
        api: DeploymentApi::Chat,
        line: Default::default(),
        sleep_mode: false,
        multimodal_declared: false,
        approved_options: &empty,
        approved_paths: &approved_paths,
        checkpoint_root: Some(Path::new("/srv/models/glimmer-eq2")),
        host_fixed: &empty,
    };
    assert_eq!(
        validate_extra_args(
            &args(&["--numerical-profile", "/srv/profiles/p.json"]),
            &ctx_unapproved
        ),
        Err(ProfileArgError::Sensitive("--numerical-profile".into()))
    );

    let ctx_approved = ExtraArgsContext {
        approved_options: &approved_opts,
        ..ctx_unapproved
    };
    validate_extra_args(
        &args(&["--numerical-profile", "/srv/profiles/p.json"]),
        &ctx_approved,
    )
    .expect("approved path accepted");
    validate_extra_args(
        &args(&[
            "--numerical-profile",
            "/srv/models/glimmer-eq2/profile.json",
        ]),
        &ctx_approved,
    )
    .expect("checkpoint-local profile accepted");
    assert_eq!(
        validate_extra_args(
            &args(&["--numerical-profile", "/etc/passwd"]),
            &ctx_approved
        ),
        Err(ProfileArgError::PathNotApproved(
            "--numerical-profile".into()
        ))
    );
}

// T83 (ADR 0061 §5, §9): closed environment refuses `SEISMIC_NVRTC_DIRECTORY`,
// `SEISMIC_*`, `MAGNITUDE_*`, `OTEL_*`, and zero-retention debug `RUST_LOG`.
#[test]
fn magnitude_closed_env_and_zero_retention_rust_log() {
    for var in [
        "SEISMIC_NVRTC_DIRECTORY",
        "SEISMIC_CACHE_DIR",
        "MAGNITUDE_FOO",
        "OTEL_EXPORTER_OTLP_ENDPOINT",
        "LD_PRELOAD",
        "CUDA_VISIBLE_DEVICES",
        "HF_TOKEN",
    ] {
        assert!(refused_env_name(var), "expected refused env: {var}");
    }
    assert!(!refused_env_name("RUST_LOG"));

    let keys = vec!["RUST_LOG".to_owned(), "SEISMIC_NVRTC_DIRECTORY".to_owned()];
    assert_eq!(
        refused_env(&keys).as_deref(),
        Some("engine_env_reserved:SEISMIC_NVRTC_DIRECTORY")
    );

    assert!(rust_log_refused_for_zero_retention("debug"));
    assert!(rust_log_refused_for_zero_retention(
        "info,magnitude_serving=trace"
    ));
    assert!(!rust_log_refused_for_zero_retention("info"));
    assert!(!rust_log_refused_for_zero_retention("warn,seismic=error"));
}

// T83 (ADR 0061 §4, §6, §9, §10): full effective resolution, snapshot round-trip,
// and validation refusals.
#[test]
fn magnitude_resolves_and_round_trips_effective_snapshot() {
    let (mut dep, host) = fixture();
    dep["engine_config"]["magnitude"]["weight_cap_bytes"] = json!("6GiB");
    let effective = resolve_ok(&dep, &host);
    match &effective.engine_config {
        LaunchSettings::Magnitude(mag) => {
            assert_eq!(mag.common.context_length, Some(32768));
            assert_eq!(
                mag.gguf_file.as_deref(),
                Some("EQ2/Muse-Glimmer-1.5-30B-EQ2.gguf")
            );
            assert_eq!(mag.kv_codec.as_deref(), Some("affine-k8v4"));
            assert_eq!(mag.weight_cap_bytes, Some(6 << 30));
            assert_eq!(mag.device_room_bytes, None);
        }
        other => panic!("expected Magnitude launch settings, got {other:?}"),
    }
    // Initialize floor is at least 300s for cold NVRTC autotune (ADR 0061 §7).
    assert!(effective.timeouts.initialize_ms >= 300_000);

    // Byte-exact effective snapshot round-trip (ADR 0014 / ADR 0061).
    let raw_snapshot = serde_json::to_string(&effective).unwrap();
    let decoded = decode_effective_snapshot(&raw_snapshot).expect("snapshot round-trips");
    assert_eq!(decoded, effective);
}

#[test]
fn magnitude_refusals_cover_resources_residency_fields_and_context() {
    let (base_dep, host) = fixture();

    // Missing explicit `resources` refused (ADR 0061 §6).
    let mut no_res = base_dep.clone();
    no_res.as_object_mut().unwrap().remove("resources");
    let err = resolve_effective(&no_res, &host).unwrap_err();
    assert_eq!(err.path, "resources");

    // Parking residency (`deep`) refused (ADR 0061 §1).
    let mut deep = base_dep.clone();
    deep["residency"] = json!("deep");
    let err = resolve_effective(&deep, &host).unwrap_err();
    assert!(err.detail.contains("capability_missing"), "{err}");

    // Common fields unsupported by Magnitude refused (ADR 0061 §4).
    for (field, val) in [
        ("dtype", json!("bfloat16")),
        ("quantization", json!("fp8")),
        ("kv_cache_dtype", json!("fp8")),
        ("trust_remote_code", json!(true)),
    ] {
        let mut bad = base_dep.clone();
        bad["engine_config"][field] = val;
        let err = resolve_effective(&bad, &host).unwrap_err();
        assert_eq!(err.path, format!("engine_config.{field}"), "{err}");
    }

    // Mutually exclusive `weight_cap_bytes` and `device_room_bytes` refused.
    let mut both_bounds = base_dep.clone();
    both_bounds["engine_config"]["magnitude"]["weight_cap_bytes"] = json!("6GiB");
    both_bounds["engine_config"]["magnitude"]["device_room_bytes"] = json!("7GiB");
    assert!(resolve_effective(&both_bounds, &host).is_err());

    // Invalid `kv_codec` refused.
    assert!(valid_kv_codec("dense"));
    assert!(valid_kv_codec("affine-k8v4"));
    assert!(!valid_kv_codec("q4_1"));
    let mut bad_codec = base_dep.clone();
    bad_codec["engine_config"]["magnitude"]["kv_codec"] = json!("q4_1");
    assert!(resolve_effective(&bad_codec, &host).is_err());

    // Path traversal in `gguf_file` refused.
    assert!(checkpoint_file("../escape.gguf").is_err());
    assert!(checkpoint_file("model.safetensors").is_err());

    // Context above GGUF training context refused when GGUF facts present.
    let facts = CheckpointFacts {
        gguf: Some(GgufFacts {
            training_context: Some(16384),
            ..GgufFacts::PENDING
        }),
        ..CheckpointFacts::default()
    };
    let err = resolve_effective_with_checkpoint(&base_dep, &host, facts).unwrap_err();
    assert_eq!(err.path, "engine_config.context_length");

    // `retention: zero` refuses debug `RUST_LOG` in deployment env.
    let mut zdr = base_dep.clone();
    zdr["retention"] = json!("zero");
    zdr["engine_config"]["env"] = json!({"RUST_LOG": "debug"});
    let err = resolve_effective(&zdr, &host).unwrap_err();
    assert!(err.detail.contains("retention_zero:engine_log"), "{err}");

    // `speculation: off` conflicts with `--method dflash2` and `--mtp-proposals`.
    assert!(no_speculation_admitted(Engine::Magnitude, &args(&["--method", "plain"])).is_ok());
    assert!(no_speculation_admitted(Engine::Magnitude, &args(&["--method", "dflash2"])).is_err());
    assert!(no_speculation_admitted(Engine::Magnitude, &args(&["--mtp-proposals", "4"])).is_err());
}
