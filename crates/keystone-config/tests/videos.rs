//! ADR 0053 acceptance tests for video generation configuration, custom
//! manifest validation, native engine refusals, and SSRF-hardened callback
//! policy validation (T77, T79).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use keystone_config::custom::{CustomManifest, CustomProfile, ManifestInputKind};
use keystone_config::effective::{
    decode_effective_snapshot, resolve_effective_with_checkpoint, CheckpointFacts, DeploymentApi,
    InstallationDrift, Residency,
};
use keystone_config::registration::{custom_profile_document, CustomProfileSpec};
use keystone_config::videos::{
    sign_callback_payload, validate_callback_url, validate_resolved_ip, CallbackRefusal,
    VideoCallbacksPolicy, VideoInputKind, CAPABILITY_MISSING,
};
use serde_json::{json, Value};

fn video_manifest() -> Value {
    json!({
        "kind": "custom_engine",
        "schema_version": 1,
        "api": "videos",
        "inputs": ["image", "text"],
        "max_concurrent_jobs": 2,
        "args": ["--host", "{host}", "--port", "{port}", "--model", "{served_name}", "--model-dir", "{model_dir}"],
        "health": "/health",
        "env": {"VIDEO_KEY": "{api_key}"}
    })
}

fn fixture_video_deployment() -> (Value, Value) {
    let all: Value = serde_json::from_str(include_str!("fixtures/f2-deployment.json")).unwrap();
    let (mut deployment, mut host) = (all["deployment"].clone(), all["host"].clone());
    host["runtime_profiles"]["vllm-native"] = host["runtime_profiles"]["local"].clone();
    host["runtime_profiles"]["local"] = custom_profile_document(&CustomProfileSpec {
        executable: "/opt/video-engine/serve".into(),
        custom: CustomProfile::new(CustomManifest::from_value(video_manifest()).unwrap()),
        installation_drift: InstallationDrift::Warn,
        env: Default::default(),
        approved_env: vec![],
    });
    deployment["runtime_profile_revision"] = 1.into();
    deployment["request_deadline"] = "600s".into();
    deployment["api"] = "videos".into();
    deployment["engine_config"] = json!({});
    deployment.as_object_mut().unwrap().remove("residency");
    (deployment, host)
}

fn resolve(
    deployment: &Value,
    host: &Value,
) -> Result<keystone_config::effective::EffectiveDeployment, keystone_config::ConfigError> {
    resolve_effective_with_checkpoint(
        deployment,
        host,
        CheckpointFacts {
            weights_bytes: Some(3_000_000_000),
            ..Default::default()
        },
    )
}

// T77: custom video manifest validation, canonical ordering, and frozen snapshot round-trip.
#[test]
fn t77_video_manifest_validates_canonicalizes_and_freezes() {
    let m1 = CustomManifest::from_value(video_manifest()).unwrap();
    assert_eq!(m1.api, DeploymentApi::Videos);
    assert_eq!(
        m1.video_inputs(),
        vec![VideoInputKind::Text, VideoInputKind::Image]
    );
    assert_eq!(m1.max_concurrent_jobs(), 2);

    // Reordered inputs produce the exact same canonical order and digest.
    let mut reordered = video_manifest();
    reordered["inputs"] = json!(["text", "image"]);
    let m2 = CustomManifest::from_value(reordered).unwrap();
    assert_eq!(m1.digest(), m2.digest());

    // Missing health path is refused for api: videos.
    let mut no_health = video_manifest();
    no_health.as_object_mut().unwrap().remove("health");
    assert!(CustomManifest::from_value(no_health).is_err());

    // Missing or empty inputs are refused.
    let mut no_inputs = video_manifest();
    no_inputs.as_object_mut().unwrap().remove("inputs");
    assert!(CustomManifest::from_value(no_inputs).is_err());
    let mut empty_inputs = video_manifest();
    empty_inputs["inputs"] = json!([]);
    assert!(CustomManifest::from_value(empty_inputs).is_err());

    // PDF input and extraction field_types are forbidden on api: videos.
    let mut pdf_input = video_manifest();
    pdf_input["inputs"] = json!(["text", "pdf"]);
    assert!(CustomManifest::from_value(pdf_input).is_err());
    let mut with_fields = video_manifest();
    with_fields["field_types"] = json!(["number"]);
    assert!(CustomManifest::from_value(with_fields).is_err());

    // Duplicate inputs and out-of-range max_concurrent_jobs are refused.
    let mut dup_inputs = video_manifest();
    dup_inputs["inputs"] = json!(["text", "text"]);
    assert!(CustomManifest::from_value(dup_inputs).is_err());
    let mut zero_jobs = video_manifest();
    zero_jobs["max_concurrent_jobs"] = json!(0);
    assert!(CustomManifest::from_value(zero_jobs).is_err());
    let mut too_many_jobs = video_manifest();
    too_many_jobs["max_concurrent_jobs"] = json!(17);
    assert!(CustomManifest::from_value(too_many_jobs).is_err());

    // Non-video manifests forbid max_concurrent_jobs and keep exact digests.
    let mut chat = json!({
        "kind": "custom_engine",
        "schema_version": 1,
        "api": "chat",
        "args": ["--host", "{host}", "--port", "{port}", "--model-dir", "{model_dir}"]
    });
    let parsed_chat = CustomManifest::from_value(chat.clone()).unwrap();
    assert!(serde_json::to_value(&parsed_chat)
        .unwrap()
        .get("max_concurrent_jobs")
        .is_none());
    chat["max_concurrent_jobs"] = json!(2);
    assert!(CustomManifest::from_value(chat).is_err());

    // Resolve and freeze effective snapshot.
    let (deployment, host) = fixture_video_deployment();
    let effective = resolve(&deployment, &host).unwrap();
    assert_eq!(effective.api, DeploymentApi::Videos);
    assert_eq!(effective.residency, Residency::RestartOnly);
    let frozen = decode_effective_snapshot(&serde_json::to_string(&effective).unwrap()).unwrap();
    assert_eq!(frozen, effective);
    let frozen_custom = frozen.profile.custom.unwrap();
    assert_eq!(
        frozen_custom.manifest.inputs,
        Some(vec![ManifestInputKind::Text, ManifestInputKind::Image])
    );
    assert_eq!(frozen_custom.manifest.max_concurrent_jobs(), 2);
}

// T77: native engines and deep-park residency are refused for api: videos.
#[test]
fn t77_native_engines_and_deep_park_are_refused_for_videos() {
    let (mut deployment, host) = fixture_video_deployment();
    deployment["runtime_profile"] = json!("vllm-native");
    let err = resolve(&deployment, &host).unwrap_err();
    assert!(
        err.to_string().contains(CAPABILITY_MISSING),
        "expected {CAPABILITY_MISSING}, got: {err}"
    );

    let (mut deep_dep, host) = fixture_video_deployment();
    deep_dep["residency"] = json!("deep");
    let err = resolve(&deep_dep, &host).unwrap_err();
    assert!(
        err.to_string().contains("capability_missing:deep_park")
            || err.to_string().contains("restart_only")
            || err.to_string().contains("deep"),
        "expected deep park refusal, got: {err}"
    );
}

// T79: outbound callback URL policy, SSRF IP checks, and HMAC signing.
#[test]
fn t79_callback_policy_ssrf_and_hmac_signing() {
    let disabled = VideoCallbacksPolicy::default();
    assert_eq!(
        validate_callback_url("https://hooks.example.test/video", &disabled),
        Err(CallbackRefusal::Disabled)
    );

    let policy = VideoCallbacksPolicy {
        enabled: true,
        allowed_hosts: vec![
            "hooks.example.test".into(),
            "*.notify.example.test".into(),
            "127.0.0.1".into(),
        ],
        allow_http_loopback: true,
        ..VideoCallbacksPolicy::default()
    };

    // Allowed HTTPS exact host and wildcard subdomain.
    assert!(validate_callback_url("https://hooks.example.test/cb", &policy).is_ok());
    assert!(validate_callback_url("https://a.notify.example.test/cb", &policy).is_ok());
    // Allowed HTTP loopback when allow_http_loopback is true.
    assert!(validate_callback_url("http://127.0.0.1:9000/cb", &policy).is_ok());

    // Disallowed: plain HTTP to non-loopback, unlisted host, userinfo, non-HTTP scheme.
    assert!(matches!(
        validate_callback_url("http://hooks.example.test/cb", &policy),
        Err(CallbackRefusal::Disallowed(_))
    ));
    assert!(matches!(
        validate_callback_url("https://evil.example.test/cb", &policy),
        Err(CallbackRefusal::Disallowed(_))
    ));
    assert!(matches!(
        validate_callback_url("https://user:pass@hooks.example.test/cb", &policy),
        Err(CallbackRefusal::Disallowed(_))
    ));
    assert!(matches!(
        validate_callback_url("file:///etc/passwd", &policy),
        Err(CallbackRefusal::Disallowed(_))
    ));

    // Resolved IP SSRF checks: cloud metadata, RFC1918, link-local, ULA, multicast denied.
    for blocked in [
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
        IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
        IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1)),
    ] {
        assert!(
            validate_resolved_ip(blocked, &policy).is_err(),
            "expected {blocked} to be denied"
        );
    }
    // Loopback IP allowed because allow_http_loopback is true; public IP allowed.
    assert!(validate_resolved_ip(IpAddr::V4(Ipv4Addr::LOCALHOST), &policy).is_ok());
    assert!(validate_resolved_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), &policy).is_ok());

    // Loopback denied when allow_http_loopback is false and not CIDR-allowlisted.
    let strict = VideoCallbacksPolicy {
        enabled: true,
        allowed_hosts: vec!["hooks.example.test".into()],
        allow_http_loopback: false,
        ..VideoCallbacksPolicy::default()
    };
    assert!(validate_resolved_ip(IpAddr::V4(Ipv4Addr::LOCALHOST), &strict).is_err());

    // HMAC-SHA256 deterministic signature format.
    let sig1 = sign_callback_payload(b"top-secret", 1_700_000_000, br#"{"status":"completed"}"#);
    let sig2 = sign_callback_payload(b"top-secret", 1_700_000_000, br#"{"status":"completed"}"#);
    let sig_diff =
        sign_callback_payload(b"other-secret", 1_700_000_000, br#"{"status":"completed"}"#);
    assert!(sig1.starts_with("sha256="));
    assert_eq!(sig1.len(), "sha256=".len() + 64);
    assert_eq!(sig1, sig2);
    assert_ne!(sig1, sig_diff);
}

#[test]
fn server_and_standalone_role_config_parse_video_artifacts_and_callbacks() {
    use keystone_config::remote_roles::ServerConfig;
    use keystone_config::setting_overrides::{SettingOverrides, Source};
    use keystone_config::videos::{video_artifacts_policy, video_callbacks_policy};
    use keystone_config::ConfigKind;

    let server_yaml = r#"
schema_version: 1
kind: server
name: video-srv
state_dir: /var/lib/keystone/server
identity_dir: /var/lib/keystone/server/identity
listeners:
  management: { bind: "127.0.0.1:7443", authentication: token }
  inference: { bind: "0.0.0.0:8443", authentication: api_key }
  bootstrap: { bind: "127.0.0.1:7444", authentication: server_tls }
  control: { bind: "127.0.0.1:7445", authentication: mutual_tls }
enrollment:
  bootstrap_address: "https://127.0.0.1:7444"
  control_address: "https://127.0.0.1:7445"
video_artifacts:
  ttl_seconds: 900
  max_artifact_bytes: 256MiB
  max_total_bytes: 2GiB
video_callbacks:
  enabled: true
  allowed_hosts: ["hooks.example.test", "*.callbacks.example.test"]
  allow_http_loopback: false
  timeout_seconds: 15
  max_attempts: 4
  max_concurrent: 6
  signing_secret_file: /etc/keystone/video-webhook.secret
"#;
    let parsed = ServerConfig::parse(server_yaml).expect("server config with video policies");
    assert_eq!(parsed.video_artifacts.ttl_seconds, 900);
    assert_eq!(parsed.video_artifacts.max_artifact_bytes, 256 * 1024 * 1024);
    assert_eq!(
        parsed.video_artifacts.max_total_bytes,
        2 * 1024 * 1024 * 1024
    );
    assert!(parsed.video_callbacks.enabled);
    assert_eq!(
        parsed.video_callbacks.allowed_hosts,
        vec![
            "hooks.example.test".to_owned(),
            "*.callbacks.example.test".to_owned()
        ]
    );
    assert_eq!(parsed.video_callbacks.timeout_seconds, 15);
    assert_eq!(parsed.video_callbacks.max_attempts, 4);
    assert_eq!(parsed.video_callbacks.max_concurrent, 6);
    assert_eq!(
        parsed.video_callbacks.signing_secret_file.as_deref(),
        Some("/etc/keystone/video-webhook.secret")
    );

    // Standalone document + `--set` overrides for video policies.
    let standalone_yaml = r#"
schema_version: 1
kind: standalone
name: local-video
server:
  video_artifacts:
    ttl_seconds: 600
    max_artifact_bytes: 128MiB
    max_total_bytes: 1GiB
  video_callbacks:
    enabled: false
    allowed_hosts: ["127.0.0.1"]
host:
  connection: embedded
"#;
    let doc = keystone_config::parse_document(standalone_yaml).unwrap();
    let sets = vec![
        "server.video_artifacts.ttl_seconds=1200".to_string(),
        "server.video_callbacks.enabled=true".to_string(),
        "server.video_callbacks.allow_http_loopback=true".to_string(),
    ];
    let overrides = SettingOverrides::parse(ConfigKind::Standalone, &sets, &[]).unwrap();
    let doc = overrides.apply_and_validate(doc).unwrap();
    let artifacts = video_artifacts_policy(&doc["server"]).unwrap();
    let callbacks = video_callbacks_policy(&doc["server"]).unwrap();
    assert_eq!(artifacts.ttl_seconds, 1200);
    assert_eq!(artifacts.max_artifact_bytes, 128 * 1024 * 1024);
    assert!(callbacks.enabled);
    assert!(callbacks.allow_http_loopback);
    let _ = Source::Set;

    // Invalid ranges and malformed host/path are rejected before startup.
    let bad_ttl = serde_json::json!({ "video_artifacts": { "ttl_seconds": 10 } });
    assert!(video_artifacts_policy(&bad_ttl).is_err());

    let bad_quota = serde_json::json!({
        "video_artifacts": { "max_artifact_bytes": "1GiB", "max_total_bytes": "512MiB" }
    });
    assert!(video_artifacts_policy(&bad_quota).is_err());

    let bad_host = serde_json::json!({
        "video_callbacks": { "enabled": true, "allowed_hosts": ["https://hooks.example.test"] }
    });
    assert!(video_callbacks_policy(&bad_host).is_err());

    let bad_secret = serde_json::json!({
        "video_callbacks": { "signing_secret_file": "relative/secret" }
    });
    assert!(video_callbacks_policy(&bad_secret).is_err());
}

#[test]
fn video_manifest_required_inputs_must_be_subset_of_inputs() {
    let valid_yaml = r#"
kind: custom_engine
schema_version: 1
api: videos
inputs: [audio, image, text]
required_inputs: [audio, image]
args: ["--host", "{host}", "--port", "{port}", "--model-dir", "{model_dir}"]
health: /health
"#;
    let parsed = CustomManifest::parse(valid_yaml).expect("valid required_inputs");
    assert_eq!(
        parsed.video_required_inputs(),
        vec![VideoInputKind::Image, VideoInputKind::Audio]
    );

    // Ensure the custom-engines schema admits `required_inputs` inside custom manifests.
    let engines_doc = serde_json::json!({
        "schema_version": 1,
        "kind": "custom_engines",
        "runtime_profiles": {
            "vidu-s3-mini": {
                "engine": "custom",
                "executable": "/opt/vidu/serve",
                "custom": {
                    "manifest": serde_json::to_value(&parsed).unwrap(),
                    "manifest_digest": parsed.digest(),
                    "installation_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"
                }
            }
        }
    });
    keystone_config::validate(
        &engines_doc.to_string(),
        keystone_config::ConfigKind::CustomEngines,
    )
    .expect("custom_engines schema admits required_inputs");

    // Refused when required_inputs names a modality not in inputs.
    let not_subset = r#"
kind: custom_engine
schema_version: 1
api: videos
inputs: [text, image]
required_inputs: [audio]
args: ["--host", "{host}", "--port", "{port}", "--model-dir", "{model_dir}"]
health: /health
"#;
    assert!(CustomManifest::parse(not_subset).is_err());

    // Refused on non-video manifests.
    let non_video = r#"
kind: custom_engine
schema_version: 1
api: chat
required_inputs: [text]
args: ["--host", "{host}", "--port", "{port}", "--model-dir", "{model_dir}"]
health: /health
"#;
    assert!(CustomManifest::parse(non_video).is_err());
}

#[test]
fn video_artifacts_accept_integer_bytes_and_callbacks_validate_cidr_ipv6_and_signing_file() {
    use keystone_config::remote_roles::ServerConfig;
    use keystone_config::setting_overrides::SettingOverrides;
    use keystone_config::videos::{load_signing_secret_file, video_callbacks_policy};
    use keystone_config::ConfigKind;

    let server_yaml = r#"
schema_version: 1
kind: server
name: video-int-bytes
state_dir: /var/lib/keystone/server
identity_dir: /var/lib/keystone/server/identity
listeners:
  management: { bind: "127.0.0.1:7443", authentication: token }
  inference: { bind: "0.0.0.0:8443", authentication: api_key }
  bootstrap: { bind: "127.0.0.1:7444", authentication: server_tls }
  control: { bind: "127.0.0.1:7445", authentication: mutual_tls }
enrollment:
  bootstrap_address: "https://127.0.0.1:7444"
  control_address: "https://127.0.0.1:7445"
video_artifacts:
  ttl_seconds: 1200
  max_artifact_bytes: 536870912
  max_total_bytes: 1073741824
video_callbacks:
  enabled: true
  allowed_hosts: ["10.20.0.0/16", "2001:db8::/32", "::1", "hooks.example.test"]
  allow_http_loopback: true
"#;
    keystone_config::validate(server_yaml, ConfigKind::Server)
        .expect("strict schema accepts integer byte counts and CIDR/IPv6 allowed_hosts");
    let parsed = ServerConfig::parse(server_yaml).expect("parse server config");
    assert_eq!(parsed.video_artifacts.max_artifact_bytes, 536_870_912);
    assert_eq!(parsed.video_artifacts.max_total_bytes, 1_073_741_824);

    // Setting overrides also accept raw integer bytes (via --set and KEYSTONE_SET__ env).
    let sets = vec!["video_artifacts.max_artifact_bytes=268435456".to_string()];
    let env_vars = vec![(
        "KEYSTONE_SET__video_artifacts__max_total_bytes".to_string(),
        "536870912".to_string(),
    )];
    let overrides = SettingOverrides::parse(ConfigKind::Server, &sets, &env_vars)
        .expect("parse integer byte overrides");
    let doc = keystone_config::parse_document(server_yaml).unwrap();
    let doc = overrides.apply_and_validate(doc).unwrap();
    let updated = keystone_config::videos::video_artifacts_policy(&doc).unwrap();
    assert_eq!(updated.max_artifact_bytes, 268_435_456);
    assert_eq!(updated.max_total_bytes, 536_870_912);

    // Invalid CIDR prefix and enabled-with-empty-allowlist are rejected.
    for bad in [
        json!({ "video_callbacks": { "enabled": true, "allowed_hosts": [] } }),
        json!({ "video_callbacks": { "enabled": true, "allowed_hosts": ["10.0.0.0/33"] } }),
        json!({ "video_callbacks": { "enabled": true, "allowed_hosts": ["2001:db8::/129"] } }),
        json!({ "video_callbacks": { "enabled": true, "allowed_hosts": ["hooks.example.test:8443"] } }),
    ] {
        assert!(
            video_callbacks_policy(&bad).is_err(),
            "expected invalid callback policy: {bad}"
        );
    }

    // Signing secret file validation: private 0600 file succeeds; missing, empty,
    // world-readable, or symlinked files fail closed.
    let dir = tempfile::TempDir::new().unwrap();
    let missing = dir.path().join("missing.secret");
    assert!(load_signing_secret_file(missing.to_str().unwrap()).is_err());

    let secret_path = dir.path().join("webhook.secret");
    std::fs::write(&secret_path, "  top-secret-key \n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for bad_mode in [0o644, 0o700, 0o500] {
            std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(bad_mode))
                .unwrap();
            assert!(
                load_signing_secret_file(secret_path.to_str().unwrap()).is_err(),
                "mode {bad_mode:o} must be rejected"
            );
        }
        std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert_eq!(
        load_signing_secret_file(secret_path.to_str().unwrap()).unwrap(),
        "top-secret-key"
    );

    let empty_path = dir.path().join("empty.secret");
    std::fs::write(&empty_path, "   \n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&empty_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(load_signing_secret_file(empty_path.to_str().unwrap()).is_err());

    #[cfg(unix)]
    {
        let link_path = dir.path().join("link.secret");
        std::os::unix::fs::symlink(&secret_path, &link_path).unwrap();
        assert!(load_signing_secret_file(link_path.to_str().unwrap()).is_err());
    }
}
