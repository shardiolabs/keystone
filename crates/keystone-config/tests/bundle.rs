//! T80 / ADR 0045: inert model bundle manifest, content manifest, immutable
//! lock, drafter evidence binding, portable deployment checks, and selectors.

use std::collections::BTreeMap;

use keystone_config::bundle::{
    bind_deployment_for_deploy, bundle_deploy_confirmation_digest, bundle_install_confirm_phrase,
    bundle_standard_install_disclosure, parse_bundle_selector, parse_content_manifest,
    parse_manifest, sha256_hex, validate_git_url, validate_payload_path, verify_bundle_payload,
    BundleProvenance, BundleSelector, GitTransportKind, VariantManagement,
    BUNDLE_MANIFEST_MAX_BYTES,
};

const COMMIT_A: &str = "1cfa9a7208912126459214e8b04321603b3df60c";
const COMMIT_B: &str = "2cfa9a7208912126459214e8b04321603b3df60d";

fn sample_engine_yaml() -> &'static str {
    r#"schema_version: 1
kind: engine_install
engine: vllm
platform: {os: linux, arch: x86_64}
python: {version: "3.12.12"}
package:
  name: vllm
  version: "0.35.0"
  index: primary
package_indexes:
  - {id: primary, url: "https://pypi.org/simple"}
install: {mode: standard}
build:
  backend: python_wheel
  limits: {memory: 8GiB, swap: 0GiB, cpus: 2, timeout: 30m, disk: 16GiB}
"#
}

fn sample_deployment_yaml() -> String {
    format!(
        r#"name: qwen3-4b-vllm
engine: vllm
model: {{hf: "Qwen/Qwen3-4B@{COMMIT_A}"}}
engine_config:
  extra_args:
    - "--trust-remote-code"
  env:
    MAX_JOBS: "2"
"#
    )
}

fn sample_drafters_yaml() -> String {
    format!(
        r#"schema_version: 1
kind: drafters
entries:
  - id: qwen3-serial
    engine: vllm
    engine_build: "0.35.0"
    method: none
    target: {{hf: "Qwen/Qwen3-4B@{COMMIT_A}"}}
    lineage:
      base: {{hf: "Qwen/Qwen3-4B@{COMMIT_A}"}}
      relationship: none
      evidence: ["https://example.org/model-card"]
    deployment:
      name: qwen3-4b-vllm
      engine: vllm
      model: {{hf: "Qwen/Qwen3-4B@{COMMIT_A}"}}
      speculation: off
measurements:
  - id: short-c1
    entry: qwen3-serial
    baseline: null
    scope:
      engine_build: "0.35.0"
      device: "RTX 4090"
      context: "4096"
      concurrency: 1
      workload: "short-prompt"
      launch_settings: {{}}
      cache: "cold"
      uncertainty: "single-run"
    metrics:
      decode_tps: 112.5
      aggregate_tps: 112.5
      ttft_s: 0.14
      peak_memory_gib: 10.2
    source: "https://example.org/receipt-1"
    quality: "exact-match-smoke"
"#
    )
}

fn build_content_json(files: &BTreeMap<String, Vec<u8>>) -> Vec<u8> {
    let entries: Vec<serde_json::Value> = files
        .iter()
        .map(|(path, bytes)| {
            serde_json::json!({
                "path": path,
                "bytes": bytes.len() as u64,
                "sha256": sha256_hex(bytes),
            })
        })
        .collect();
    serde_json::to_vec_pretty(&entries).unwrap()
}

fn valid_bundle_fixture() -> (Vec<u8>, Vec<u8>, BTreeMap<String, Vec<u8>>) {
    let manifest = r#"schema_version: 1
kind: bundle
id: example-publisher/model-small
publisher: example-publisher
description: A pinned chat model with a managed variant and an outside variant.
license:
  bundle: Apache-2.0
  model: Apache-2.0
  notices: [LICENSE]
source:
  repository: "https://example.org/bundles"
content_manifest: content.json
engine:
  spec: engine.yaml
variants:
  - id: x86-discrete
    hardware: {os: linux, arch: x86_64, gpu_count: 1, memory_kind: discrete}
    deployment: deployment.yaml
    management: managed
  - id: native-only
    hardware: {os: linux, arch: aarch64, gpu_count: 1, memory_kind: unified}
    management: outside_keystone
    reason: Requires manual native launch script outside Keystone.
    readme: docs/native.md
approvals_requested:
  options: []
  paths: []
  env: [MAX_JOBS]
  remote_code: false
evidence:
  catalog: drafters.yaml
  measurements: [short-c1]
"#;
    let mut files = BTreeMap::new();
    files.insert("LICENSE".to_owned(), b"Apache License 2.0\n".to_vec());
    files.insert(
        "deployment.yaml".to_owned(),
        sample_deployment_yaml().into_bytes(),
    );
    files.insert(
        "docs/native.md".to_owned(),
        b"# Native instructions\n".to_vec(),
    );
    files.insert(
        "drafters.yaml".to_owned(),
        sample_drafters_yaml().into_bytes(),
    );
    files.insert(
        "engine.yaml".to_owned(),
        sample_engine_yaml().as_bytes().to_vec(),
    );
    let content = build_content_json(&files);
    (manifest.as_bytes().to_vec(), content, files)
}

// T80
#[test]
fn valid_bundle_verifies_lock_exposes_approval_mismatches_and_validates_evidence() {
    let (manifest_bytes, content_bytes, files) = valid_bundle_fixture();
    let verified = verify_bundle_payload(&manifest_bytes, &content_bytes, &files, |digest| {
        BundleProvenance::Local {
            content_digest: digest,
            attribution_repository: Some("https://example.org/bundles".to_owned()),
            observed_git_head: None,
            observed_git_dirty: None,
        }
    })
    .expect("valid bundle verifies");

    assert!(verified.lock.unsigned);
    assert_eq!(verified.lock.bundle_id, "example-publisher/model-small");
    assert_eq!(verified.lock.publisher_claim, "example-publisher");
    assert!(verified.lock.bundle_digest.starts_with("sha256:"));
    assert_eq!(verified.lock.variants.len(), 2);

    let managed = &verified.lock.variants[0];
    assert_eq!(managed.management, VariantManagement::Managed);
    assert_eq!(
        managed.normalized_model_source.as_deref(),
        Some(format!("hf:Qwen/Qwen3-4B@{COMMIT_A}").as_str())
    );
    // Bundle deployment used --trust-remote-code while manifest said remote_code: false!
    assert!(managed.derived_approvals.remote_code);
    assert!(managed.approval_mismatches.undeclared_remote_code);
    assert!(managed.approval_mismatches.undeclared_env.is_empty());

    let outside = &verified.lock.variants[1];
    assert_eq!(outside.management, VariantManagement::OutsideKeystone);
    assert!(outside.deployment_path.is_none());
    assert!(outside.outside_reason.is_some());

    let ev = verified.lock.evidence.as_ref().expect("evidence verified");
    assert_eq!(ev.measurements.len(), 1);
    assert_eq!(ev.measurements[0].id, "short-c1");
    assert!(ev.measurements[0].variant_mismatches.is_empty());
    assert!(ev.disclaimer.contains("never grants approvals"));
}

// T80
#[test]
fn rejects_hostile_paths_case_collisions_unlisted_files_and_oversized_manifests() {
    for bad in [
        "",
        "/etc/passwd",
        "../secret",
        "a/../b",
        "a/./b",
        "a\\b",
        "C:foo",
        ".git/config",
        "a/.GIT/hooks/post-checkout",
        "a/b/c/d/e/f/g/h/i", // depth 9 > 8
        "a\u{202e}b",
    ] {
        assert!(
            validate_payload_path(bad).is_err(),
            "expected unsafe path refusal for {bad:?}"
        );
    }

    // Oversized bundle.yaml > 256 KiB.
    let huge = "a".repeat(BUNDLE_MANIFEST_MAX_BYTES as usize + 1);
    assert_eq!(
        parse_manifest(&huge).unwrap_err().code,
        "bundle_manifest_too_large"
    );

    // Case-colliding paths in content.json.
    let colliding = serde_json::json!([
        {"path": "LICENSE", "bytes": 1, "sha256": "a".repeat(64)},
        {"path": "license", "bytes": 1, "sha256": "a".repeat(64)},
    ])
    .to_string();
    assert_eq!(
        parse_content_manifest(&colliding).unwrap_err().code,
        "bundle_path_collision"
    );

    // Unlisted extra file in payload is rejected.
    let (manifest_bytes, content_bytes, mut files) = valid_bundle_fixture();
    files.insert("install.sh".to_owned(), b"#!/bin/sh\necho pwn\n".to_vec());
    let err = verify_bundle_payload(&manifest_bytes, &content_bytes, &files, |d| {
        BundleProvenance::Local {
            content_digest: d,
            attribution_repository: None,
            observed_git_head: None,
            observed_git_dirty: None,
        }
    })
    .unwrap_err();
    assert_eq!(err.code, "bundle_content_mismatch");
}

// T80
#[test]
fn rejects_non_portable_deployments_and_disallowed_git_transports() {
    // Disallowed Git transports.
    for bad_url in [
        "file:///etc/passwd",
        "ext::sh -c id",
        "fd::1",
        "git::https://example.org/repo.git",
        "-u/bin/sh",
        "https://user:pass@example.org/repo.git",
        "https://example.org/repo.git?token=1",
        "http://example.org/repo.git",
        "ssh://user:pass@example.org/repo.git",
        "ssh://-oProxyCommand=id/repo.git",
    ] {
        assert!(
            validate_git_url(bad_url).is_err(),
            "expected git url refusal for {bad_url:?}"
        );
    }
    assert_eq!(
        validate_git_url("https://example.org/org/bundles.git").unwrap(),
        GitTransportKind::Https
    );
    assert_eq!(
        validate_git_url("ssh://git@example.org/org/bundles.git").unwrap(),
        GitTransportKind::Ssh
    );

    // Selector parsing refuses ambiguity.
    assert_eq!(
        parse_bundle_selector("official/example-publisher/model-small", None, None).unwrap(),
        BundleSelector::Registry {
            registry: "official".to_owned(),
            bundle_id: "example-publisher/model-small".to_owned(),
        }
    );
    assert!(matches!(
        parse_bundle_selector("./local-bundle", None, None).unwrap(),
        BundleSelector::LocalPath(_)
    ));
    assert!(matches!(
        parse_bundle_selector(
            "ssh://git@example.org/org/repo.git@main#bundles/small",
            None,
            None
        )
        .unwrap(),
        BundleSelector::Git {
            reference: Some(_),
            path: Some(_),
            ..
        }
    ));
    assert!(parse_bundle_selector("ambiguous-bare-name", None, None).is_err());

    // Absolute local path in portable deployment rejected.
    let (manifest_bytes, _, mut files) = valid_bundle_fixture();
    files.insert(
        "deployment.yaml".to_owned(),
        b"name: bad\nengine: vllm\nmodel: /home/me/models/secret\n".to_vec(),
    );
    let content_bytes = build_content_json(&files);
    let err = verify_bundle_payload(&manifest_bytes, &content_bytes, &files, |d| {
        BundleProvenance::Local {
            content_digest: d,
            attribution_repository: None,
            observed_git_head: None,
            observed_git_dirty: None,
        }
    })
    .unwrap_err();
    assert_eq!(err.code, "non_portable_bundle_deployment");

    // Unpinned HF model in portable deployment rejected (shorthand AND canonical forms).
    for (yaml, expected_code) in [
        (
            "name: bad\nengine: vllm\nmodel: {hf: Qwen/Qwen3-4B}\n",
            "unpinned_bundle_model",
        ),
        (
            "name: bad\nengine: vllm\nmodel:\n  source:\n    type: local\n    path: /etc/private/model\n",
            "non_portable_bundle_deployment",
        ),
        (
            "name: bad\nengine: vllm\nmodel:\n  source:\n    local:\n      path: /etc/private/model\n",
            "non_portable_bundle_deployment",
        ),
        (
            "name: bad\nengine: vllm\nmodel:\n  source:\n    huggingface:\n      repo: Qwen/Qwen3-4B\n      revision: main\n",
            "unpinned_bundle_model",
        ),
        (
            "name: bad\nengine: vllm\nmodel:\n  source:\n    type: huggingface\n    repo: Qwen/Qwen3-4B\n    revision: main\n",
            "unpinned_bundle_model",
        ),
    ] {
        files.insert("deployment.yaml".to_owned(), yaml.as_bytes().to_vec());
        let content_bytes = build_content_json(&files);
        let err = verify_bundle_payload(&manifest_bytes, &content_bytes, &files, |d| {
            BundleProvenance::Local {
                content_digest: d,
                attribution_repository: None,
                observed_git_head: None,
                observed_git_dirty: None,
            }
        })
        .unwrap_err();
        assert_eq!(err.code, expected_code, "for {yaml}");
    }

    // Model names containing literal `..` (not a `..` parent component) remain portable.
    files.insert(
        "deployment.yaml".to_owned(),
        b"name: ok\nengine: vllm\nmodel:\n  path: qwen-v1..2\n".to_vec(),
    );
    let ok_content = build_content_json(&files);
    verify_bundle_payload(&manifest_bytes, &ok_content, &files, |d| {
        BundleProvenance::Local {
            content_digest: d,
            attribution_repository: None,
            observed_git_head: None,
            observed_git_dirty: None,
        }
    })
    .expect("literal .. inside filename component must not be rejected as parent escape");

    // Reserved filename `bundle.lock.json` is rejected in content.json.
    let reserved_lock = serde_json::json!([
        {"path": "bundle.lock.json", "bytes": 2, "sha256": "a".repeat(64)}
    ])
    .to_string();
    assert_eq!(
        parse_content_manifest(&reserved_lock).unwrap_err().code,
        "unsafe_bundle_path"
    );
}

// T80 / T82
#[test]
fn evidence_pin_mismatch_disclosure_and_domain_separated_confirmation() {
    let (manifest_bytes, _, mut files) = valid_bundle_fixture();
    // Change deployment model commit so it diverges from drafters.yaml target pin.
    files.insert(
        "deployment.yaml".to_owned(),
        format!("name: qwen3\nengine: vllm\nmodel: {{hf: \"Qwen/Qwen3-4B@{COMMIT_B}\"}}\n")
            .into_bytes(),
    );
    let content_bytes = build_content_json(&files);
    let verified = verify_bundle_payload(&manifest_bytes, &content_bytes, &files, |d| {
        BundleProvenance::Local {
            content_digest: d,
            attribution_repository: None,
            observed_git_head: None,
            observed_git_dirty: None,
        }
    })
    .expect("bundle verifies while surfacing evidence mismatch");
    let ev = verified.lock.evidence.unwrap();
    assert!(
        !ev.measurements[0].variant_mismatches.is_empty(),
        "evidence pin mismatch must be surfaced"
    );

    // ADR 0044 §3 gate: disclosure states host-user build code + files + credentials + source + unsigned.
    let disclosure = bundle_standard_install_disclosure(
        "example-publisher/model-small",
        "git https://example.org/repo.git@deadbeef",
    );
    assert!(disclosure.contains("host user"));
    assert!(disclosure.contains("files"));
    assert!(disclosure.contains("credentials"));
    assert!(disclosure.contains("unsigned"));
    assert!(disclosure.contains("https://example.org/repo.git@deadbeef"));

    // Typed phrase binds more than the engine name.
    let phrase = bundle_install_confirm_phrase("vllm", "example-publisher/model-small");
    assert_ne!(phrase, "vllm");
    assert!(phrase.contains("vllm"));
    assert!(phrase.contains("example-publisher/model-small"));

    // Deploy confirmation digest changes when bundle digest, activate, or profile revision changes.
    let d1 = bundle_deploy_confirmation_digest(
        "example-publisher/model-small",
        "sha256:aaa",
        "x86-discrete",
        "host-a",
        "vllm-1",
        Some(1),
        Some("sha256:fp1"),
        None,
        false,
        "dep-sha",
        "pol-1",
        "Apache-2.0",
        "Apache-2.0",
    );
    let d2 = bundle_deploy_confirmation_digest(
        "example-publisher/model-small",
        "sha256:bbb",
        "x86-discrete",
        "host-a",
        "vllm-1",
        Some(1),
        Some("sha256:fp1"),
        None,
        false,
        "dep-sha",
        "pol-1",
        "Apache-2.0",
        "Apache-2.0",
    );
    let d3 = bundle_deploy_confirmation_digest(
        "example-publisher/model-small",
        "sha256:aaa",
        "x86-discrete",
        "host-a",
        "vllm-1",
        Some(1),
        Some("sha256:fp1"),
        None,
        true,
        "dep-sha",
        "pol-1",
        "Apache-2.0",
        "Apache-2.0",
    );
    assert_ne!(d1, d2);
    assert_ne!(d1, d3);

    // bind_deployment_for_deploy sets engine & placement cleanly without injecting approvals.
    let bound = bind_deployment_for_deploy(
        &sample_deployment_yaml(),
        "gpu-box",
        "vllm-035",
        None,
        Some("my-model"),
    )
    .unwrap();
    assert_eq!(bound["name"], "my-model");
    assert_eq!(bound["engine"], "vllm-035");
    assert_eq!(bound["placement"]["hosts"][0], "gpu-box");
    assert!(bound.get("security").is_none());
}
