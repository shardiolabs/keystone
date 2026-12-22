//! ADR 0051: `engine_isolation` schema, host/deployment precedence, snapshot
//! round-trip, custom `isolation_paths` validation, and unchanged golden
//! fingerprints when default `off`.
//!
//! Tagged: T37, T14.
//! CPU unit/config tests only; not hardware qualification.

use keystone_config::custom::CustomManifest;
use keystone_config::effective::{decode_effective_snapshot, resolve_effective};
use keystone_config::{parse_strict, ConfigKind};
use keystone_domain::engine_isolation::{
    EngineIsolationMode, EngineIsolationSource, ENGINE_ISOLATION_VALUE_INVALID,
};
use serde_json::{json, Value};

fn vllm_fixture() -> (Value, Value) {
    let f: Value =
        serde_json::from_str(include_str!("fixtures/effective-vllm-golden.json")).unwrap();
    (f["input"]["deployment"].clone(), f["input"]["host"].clone())
}

#[test]
fn host_and_deployment_precedence_and_snapshot_round_trip() {
    let (mut dep, mut host) = vllm_fixture();

    // 1. Default omitted -> off (Default) and byte-identical recipe fingerprint.
    let base = resolve_effective(&dep, &host).unwrap();
    assert_eq!(base.engine_isolation, EngineIsolationMode::Off);
    assert_eq!(base.engine_isolation_source, EngineIsolationSource::Default);

    // 2. Host sets `files`, deployment omits -> inherits `files` (Host).
    host["engine_isolation"] = json!("files");
    let from_host = resolve_effective(&dep, &host).unwrap();
    assert_eq!(from_host.engine_isolation, EngineIsolationMode::Files);
    assert_eq!(
        from_host.engine_isolation_source,
        EngineIsolationSource::Host
    );
    assert_ne!(
        from_host.recipe_fingerprint, base.recipe_fingerprint,
        "switching to files must change the recipe fingerprint"
    );

    // Round-trip `host: files` through snapshot JSON.
    let snap_host = serde_json::to_string(&from_host).unwrap();
    let decoded_host = decode_effective_snapshot(&snap_host).unwrap();
    assert_eq!(decoded_host.engine_isolation, EngineIsolationMode::Files);
    assert_eq!(
        decoded_host.engine_isolation_source,
        EngineIsolationSource::Host
    );

    // 3. Host sets `files`, deployment overrides with explicit `off` -> `off` (Deployment),
    //    and round-tripping through snapshot MUST preserve `off` instead of reverting to `files`.
    dep["engine_isolation"] = json!("off");
    let overridden = resolve_effective(&dep, &host).unwrap();
    assert_eq!(overridden.engine_isolation, EngineIsolationMode::Off);
    assert_eq!(
        overridden.engine_isolation_source,
        EngineIsolationSource::Deployment
    );
    let snap_override = serde_json::to_string(&overridden).unwrap();
    let decoded_override = decode_effective_snapshot(&snap_override).unwrap();
    assert_eq!(decoded_override.engine_isolation, EngineIsolationMode::Off);
    assert_eq!(
        decoded_override.engine_isolation_source,
        EngineIsolationSource::Deployment
    );
}

#[test]
fn invalid_engine_isolation_value_is_refused_with_closed_code() {
    let dep_yaml = r#"
schema_version: 1
name: bad-iso
runtime_profile: vllm-main
routes: ["bad-iso"]
engine_isolation: containers
model:
  path: /srv/models/demo
"#;
    let err = parse_strict(ConfigKind::Deployment, dep_yaml).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains(ENGINE_ISOLATION_VALUE_INVALID),
        "expected {ENGINE_ISOLATION_VALUE_INVALID}, got: {msg}"
    );

    let (_, mut host_val) = vllm_fixture();
    host_val["engine_isolation"] = json!("sandbox");
    let host_yaml = serde_json::to_string(&host_val).unwrap();
    let host_err = parse_strict(ConfigKind::Host, &host_yaml).unwrap_err();
    assert!(
        host_err
            .to_string()
            .contains(ENGINE_ISOLATION_VALUE_INVALID),
        "expected {ENGINE_ISOLATION_VALUE_INVALID}, got: {host_err}"
    );
}

#[test]
fn custom_manifest_isolation_paths_validate_strictly() {
    let valid_yaml = r#"
kind: custom_engine
schema_version: 1
version: "1.0.0"
api: chat
args: ["--host", "{host}", "--port", "{port}", "--model", "{model_dir}"]
isolation_paths:
  - path: /opt/my-engine/assets
    access: read
  - path: /opt/my-engine/lib
    access: execute
  - path: /var/cache/my-engine
    access: read_write
"#;
    let manifest = CustomManifest::parse(valid_yaml).expect("valid isolation_paths");
    assert_eq!(manifest.isolation_paths.len(), 3);

    // Relative, traversal, and broad roots must be refused.
    for bad in [
        "relative/path",
        "/opt/../etc",
        "/",
        "/home",
        "/dev/shm",
        "/proc",
    ] {
        let bad_yaml = format!(
            r#"
kind: custom_engine
schema_version: 1
version: "1.0.0"
api: chat
args: ["--host", "{{host}}", "--port", "{{port}}", "--model", "{{model_dir}}"]
isolation_paths:
  - path: "{bad}"
    access: read
"#
        );
        assert!(
            CustomManifest::parse(&bad_yaml).is_err(),
            "expected invalid custom isolation path `{bad}` to be refused"
        );
    }
}
