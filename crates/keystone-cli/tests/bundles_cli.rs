//! T80–T82 / ADR 0045: CLI grammar, inert text rendering, hostile-control
//! sanitization, and end-to-end local staging / ADR 0044 §3 bundle-install
//! preview tests.

use keystone_cli::bundles;
use keystone_cli::grammar::{parse, Command};
use serde_json::json;

// T80, T81, T82
#[test]
fn registry_bundle_and_engine_install_bundle_grammar() {
    assert_eq!(
        parse([
            "keystone",
            "registry",
            "add",
            "https://example.org/bundles.git",
            "--name",
            "official",
            "--ref",
            "main",
            "--path",
            "llamacpp",
        ])
        .unwrap(),
        Command::RegistryAdd {
            source: "https://example.org/bundles.git".into(),
            name: "official".into(),
            reference: Some("main".into()),
            path: Some("llamacpp".into()),
        }
    );
    assert_eq!(
        parse(["keystone", "registry", "refresh", "official"]).unwrap(),
        Command::RegistryRefresh {
            name: "official".into()
        }
    );
    assert_eq!(
        parse(["keystone", "registry", "list"]).unwrap(),
        Command::RegistryList
    );
    assert_eq!(
        parse(["keystone", "registry", "remove", "official"]).unwrap(),
        Command::RegistryRemove {
            name: "official".into()
        }
    );
    assert_eq!(
        parse(["keystone", "bundle", "list", "--registry", "official"]).unwrap(),
        Command::BundleList {
            registry: Some("official".into())
        }
    );
    assert_eq!(
        parse(["keystone", "bundle", "show", "official/example/small"]).unwrap(),
        Command::BundleShow {
            selector: "official/example/small".into()
        }
    );
    assert_eq!(
        parse(["keystone", "bundle", "add", "./my-bundle"]).unwrap(),
        Command::BundleAdd {
            selector: "./my-bundle".into(),
            reference: None,
            path: None,
            replace: false,
        }
    );
    assert_eq!(
        parse(["keystone", "bundle", "add", "./my-bundle", "--replace"]).unwrap(),
        Command::BundleAdd {
            selector: "./my-bundle".into(),
            reference: None,
            path: None,
            replace: true,
        }
    );
    assert_eq!(
        parse([
            "keystone",
            "bundle",
            "plan",
            "example/small",
            "--host",
            "gpu-box",
            "--variant",
            "x86-discrete",
            "--engine",
            "vllm-035",
            "--activate",
        ])
        .unwrap(),
        Command::BundlePlan {
            bundle_id: "example/small".into(),
            host: Some("gpu-box".into()),
            variant: Some("x86-discrete".into()),
            engine: Some("vllm-035".into()),
            cache: None,
            no_cache: false,
            name: None,
            activate: true,
        }
    );
    assert_eq!(
        parse([
            "keystone",
            "bundle",
            "plan",
            "example/small",
            "--cache",
            "skv-080",
        ])
        .unwrap(),
        Command::BundlePlan {
            bundle_id: "example/small".into(),
            host: None,
            variant: None,
            engine: None,
            cache: Some("skv-080".into()),
            no_cache: false,
            name: None,
            activate: false,
        }
    );
    assert_eq!(
        parse(["keystone", "bundle", "plan", "example/small", "--no-cache"]).unwrap(),
        Command::BundlePlan {
            bundle_id: "example/small".into(),
            host: None,
            variant: None,
            engine: None,
            cache: None,
            no_cache: true,
            name: None,
            activate: false,
        }
    );
    // --cache and --no-cache are mutually exclusive on both plan and deploy.
    assert!(parse([
        "keystone",
        "bundle",
        "plan",
        "example/small",
        "--cache",
        "skv-080",
        "--no-cache",
    ])
    .is_err());
    assert_eq!(
        parse([
            "keystone",
            "bundle",
            "deploy",
            "example/small",
            "--variant",
            "x86-discrete",
            "--host",
            "gpu-box",
            "--engine",
            "vllm-035",
            "--confirm",
            "sha256:0123",
            "--activate",
            "--wait",
        ])
        .unwrap(),
        Command::BundleDeploy {
            bundle_id: "example/small".into(),
            variant: "x86-discrete".into(),
            host: Some("gpu-box".into()),
            engine: "vllm-035".into(),
            cache: None,
            no_cache: false,
            confirm: "sha256:0123".into(),
            name: None,
            activate: true,
            wait: true,
        }
    );
    assert!(parse([
        "keystone",
        "bundle",
        "deploy",
        "example/small",
        "--variant",
        "x86-discrete",
        "--engine",
        "vllm-035",
        "--cache",
        "skv-080",
        "--no-cache",
        "--confirm",
        "sha256:0123",
    ])
    .is_err());
    // --wait without --activate is refused by clap.
    assert!(parse([
        "keystone",
        "bundle",
        "deploy",
        "example/small",
        "--variant",
        "x86-discrete",
        "--engine",
        "vllm-035",
        "--confirm",
        "sha256:0123",
        "--wait",
    ])
    .is_err());
    assert_eq!(
        parse(["keystone", "bundle", "remove", "example/small"]).unwrap(),
        Command::BundleRemove {
            bundle_id: "example/small".into()
        }
    );
    // engine install --bundle parses cleanly and rejects --file + --bundle together.
    assert_eq!(
        parse([
            "keystone",
            "engine",
            "install",
            "--bundle",
            "example/small",
            "--variant",
            "x86-discrete",
            "--host",
            "gpu-box",
        ])
        .unwrap(),
        Command::EngineInstall {
            file: None,
            bundle: Some("example/small".into()),
            variant: Some("x86-discrete".into()),
            preview: false,
            host: Some("gpu-box".into()),
            confirm: None,
            yes: false,
            python_version: None,
            python_executable: None,
        }
    );
    assert!(parse([
        "keystone",
        "engine",
        "install",
        "--file",
        "engine.yaml",
        "--bundle",
        "example/small",
    ])
    .is_err());
    assert!(parse([
        "keystone",
        "engine",
        "install",
        "--file",
        "engine.yaml",
        "--variant",
        "x86-discrete",
    ])
    .is_err());
}

// T81, T82
#[test]
fn bundle_and_registry_views_escape_hostile_controls_and_show_unsigned_and_collisions() {
    let list_val = json!({
        "imported": [],
        "discovered": [
            {
                "selector": "reg-a/example/small",
                "has_managed_variant": true,
                "has_outside_variant": false,
                "publisher_claim": "evil\u{1b}[31m-pub",
                "description": "hello\u{9b}31m\nfake line",
            }
        ],
        "collisions": [
            {
                "id": "example/small",
                "sources": [
                    {"registry": "reg-a", "bundle_digest": "sha256:111"},
                    {"registry": "reg-b", "bundle_digest": "sha256:222"},
                ]
            }
        ]
    });
    let text = bundles::render(&Command::BundleList { registry: None }, &list_val);
    assert!(!text.contains('\u{1b}'), "ESC byte leaked: {text:?}");
    assert!(!text.contains('\u{9b}'), "CSI byte leaked: {text:?}");
    assert!(text.contains("unsigned"), "{text}");
    assert!(text.contains("Cross-registry ID collisions"), "{text}");

    let plan_val = json!({
        "plan": {
            "bundle_id": "example/small",
            "bundle_digest": "sha256:abc",
            "publisher_claim": "example",
            "host": "lab",
            "variant": {"id": "x86", "management": "managed"},
            "engine_match": {"status": "missing", "provenance": "none"},
            "fit": {"verdict": "unknown", "reason": "engine_not_installed"},
            "plan_digest": "sha256:plan",
            "install_handoff": {
                "disclosure": "Standard mode runs build code from bundle example/small as the host user with access to that user's files and Keystone's own credentials. Source: local. Trust status: unsigned."
            },
            "next_steps": {
                "steps": [
                    {"step": "install", "command": "keystone engine install --bundle example/small"},
                    {"step": "register_and_approve", "command": "keystone engine add ..."},
                    {"step": "deploy", "command": "keystone bundle deploy example/small ..."},
                ]
            }
        }
    });
    let plan_text = bundles::render(
        &Command::BundlePlan {
            bundle_id: "example/small".into(),
            host: Some("lab".into()),
            variant: None,
            engine: None,
            cache: None,
            no_cache: false,
            name: None,
            activate: false,
        },
        &plan_val,
    );
    assert!(plan_text.contains("unsigned"), "{plan_text}");
    assert!(plan_text.contains("Step 1 (install)"), "{plan_text}");
    assert!(plan_text.contains("Step 2 (register)"), "{plan_text}");
    assert!(plan_text.contains("Step 3 (deploy)"), "{plan_text}");
    assert!(plan_text.contains("host user"), "{plan_text}");
}

// T82: ADR 0044 §3 terminal confirmation gate for bundle engine install.
#[test]
fn bundle_install_confirmation_requires_full_phrase_and_sanitizes_disclosure() {
    use keystone_cli::engine::confirm_bundle_install_io;

    let disclosure = "Runs as host user \u{1b}[31munsigned\u{9b}0m";
    let phrase = "vllm:example/small";

    // Engine name alone is refused.
    let mut input = std::io::Cursor::new(b"vllm\n");
    let mut out = Vec::new();
    let err = confirm_bundle_install_io(phrase, disclosure, false, true, &mut input, &mut out)
        .unwrap_err();
    assert_eq!(err.code, "declined");
    let rendered = String::from_utf8(out).unwrap();
    assert!(!rendered.contains('\u{1b}'), "ESC leaked: {rendered:?}");
    assert!(!rendered.contains('\u{9b}'), "CSI leaked: {rendered:?}");
    assert!(rendered.contains("host user"));

    // Exact multi-part phrase succeeds.
    let mut input = std::io::Cursor::new(b"vllm:example/small\n");
    let mut out = Vec::new();
    confirm_bundle_install_io(phrase, disclosure, false, true, &mut input, &mut out).unwrap();

    // Non-interactive without --yes is refused.
    let mut input = std::io::Cursor::new(b"vllm:example/small\n");
    let mut out = Vec::new();
    let err = confirm_bundle_install_io(phrase, disclosure, false, false, &mut input, &mut out)
        .unwrap_err();
    assert_eq!(err.code, "not_interactive");

    // With --yes, disclosure is still written sanitized and no prompt is read.
    let mut input = std::io::Cursor::new(b"");
    let mut out = Vec::new();
    confirm_bundle_install_io(phrase, disclosure, true, false, &mut input, &mut out).unwrap();
    let rendered = String::from_utf8(out).unwrap();
    assert!(rendered.contains("host user"));
    assert!(!rendered.contains('\u{1b}'));
}

// I8: Local registry roots live in client-owned private state, never trusted from server.
#[test]
fn client_local_registry_root_store_roundtrip_and_symlink_refusal() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("my-local-reg");
    std::fs::create_dir_all(&root).unwrap();

    // Unconfigured registry refuses rather than falling back to server paths.
    let err = bundles::load_local_registry_root(dir.path(), "my-reg").unwrap_err();
    assert_eq!(err.code, "local_source_not_configured");

    bundles::save_local_registry_root(dir.path(), "my-reg", &root).unwrap();
    assert_eq!(
        bundles::load_local_registry_root(dir.path(), "my-reg").unwrap(),
        root
    );

    // Scoped local subpath is persisted beside the root and cleared on removal.
    bundles::save_local_registry_root_with_subpath(dir.path(), "my-reg", &root, Some("llamacpp"))
        .unwrap();
    assert_eq!(
        bundles::load_local_registry_entry(dir.path(), "my-reg").unwrap(),
        (root.clone(), Some("llamacpp".into()))
    );

    bundles::remove_local_registry_root(dir.path(), "my-reg");
    assert_eq!(
        bundles::load_local_registry_root(dir.path(), "my-reg")
            .unwrap_err()
            .code,
        "local_source_not_configured"
    );

    // Symlinked local-registries.json is refused.
    let symlink_dir = tempfile::tempdir().unwrap();
    let target = symlink_dir.path().join("elsewhere.json");
    std::fs::write(&target, b"{}").unwrap();
    std::os::unix::fs::symlink(&target, symlink_dir.path().join("local-registries.json")).unwrap();
    let err = bundles::save_local_registry_root(symlink_dir.path(), "evil", &root).unwrap_err();
    assert_eq!(err.code, "local_source_unreadable");
}

#[test]
fn deploy_url_stdin_and_bundle_pack_setup_grammar() {
    assert_eq!(
        parse([
            "keystone",
            "deploy",
            "model",
            "--url",
            "https://raw.githubusercontent.com/shardiolabs/recipes/main/llamacpp/example/deployment.yaml",
            "--sha256",
            &"a".repeat(64),
            "--activate",
            "--wait",
        ])
        .unwrap(),
        Command::Deploy {
            file: None,
            url: Some("https://raw.githubusercontent.com/shardiolabs/recipes/main/llamacpp/example/deployment.yaml".into()),
            sha256: Some("a".repeat(64)),
            yes: false,
            activate: true,
            wait: true,
            revision: None,
            hf_endpoint: None,
            engine_env: vec![],
        }
    );
    assert_eq!(
        parse(["keystone", "deploy", "model", "--file", "-"]).unwrap(),
        Command::Deploy {
            file: Some(std::path::PathBuf::from("-")),
            url: None,
            sha256: None,
            yes: false,
            activate: false,
            wait: false,
            revision: None,
            hf_endpoint: None,
            engine_env: vec![],
        }
    );
    // --file and --url conflict; --sha256 and --yes require --url.
    assert!(parse([
        "keystone",
        "deploy",
        "model",
        "--file",
        "d.yaml",
        "--url",
        "https://example.org/d.yaml",
    ])
    .is_err());
    assert!(parse(["keystone", "deploy", "model", "--file", "d.yaml", "--yes",]).is_err());
    assert!(parse([
        "keystone",
        "deploy",
        "model",
        "--file",
        "d.yaml",
        "--sha256",
        &"a".repeat(64),
    ])
    .is_err());

    assert_eq!(
        parse(["keystone", "bundle", "pack", "./my-recipe", "--check"]).unwrap(),
        Command::BundlePack {
            path: std::path::PathBuf::from("./my-recipe"),
            check: true,
            cache_spec: None,
        }
    );
    assert_eq!(
        parse([
            "keystone",
            "bundle",
            "pack",
            "./my-recipe",
            "--cache-spec",
            "cache.yaml",
        ])
        .unwrap(),
        Command::BundlePack {
            path: std::path::PathBuf::from("./my-recipe"),
            check: false,
            cache_spec: Some("cache.yaml".into()),
        }
    );
    assert_eq!(
        parse([
            "keystone",
            "bundle",
            "setup",
            "https://github.com/shardiolabs/recipes",
            "--path",
            "llamacpp/example",
            "--activate",
            "--wait",
        ])
        .unwrap(),
        Command::BundleSetup {
            selector: "https://github.com/shardiolabs/recipes".into(),
            reference: None,
            path: Some("llamacpp/example".into()),
            host: None,
            variant: None,
            engine: None,
            name: None,
            replace: false,
            activate: true,
            wait: true,
        }
    );
}

#[tokio::test]
async fn bundle_pack_generates_and_checks_content_manifest_locally() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("my-bundle");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("engine.yaml"),
        "schema_version: 1\nkind: engine_install\nengine: llamacpp\n\
         platform: {os: linux, arch: x86_64}\n\
         source:\n  git: https://github.com/ggml-org/llama.cpp.git\n  commit: \"0123456789abcdef0123456789abcdef01234567\"\n\
         build:\n  backend: cmake\n  limits: {memory: 12GiB, swap: 0GiB, cpus: 2, timeout: 60m, disk: 30GiB}\n\
         \x20\x20tools: [{name: cmake, version: \"3.28.3\"}]\n  cmake: {build_type: Release, cuda: true}\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("deployment.yaml"),
        "schema_version: 1\nkind: deployment\nname: demo\nengine: llamacpp\n\
         model:\n  source:\n    type: huggingface\n    repo: org/demo\n    revision: 0123456789abcdef0123456789abcdef01234567\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("bundle.yaml"),
        "schema_version: 1\nkind: bundle\nid: example/demo\npublisher: example\n\
         description: Pack test\nlicense: {bundle: Apache-2.0, model: Apache-2.0, notices: []}\n\
         content_manifest: content.json\nengine: {spec: engine.yaml}\n\
         variants:\n  - id: linux-x86_64\n    hardware: {os: linux, arch: x86_64}\n\
         \x20\x20\x20\x20deployment: deployment.yaml\n    management: managed\n",
    )
    .unwrap();

    // --check fails when content.json is missing.
    let err = bundles::execute(
        &Command::BundlePack {
            path: dir.clone(),
            check: true,
            cache_spec: None,
        },
        None,
        tmp.path(),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, "invalid_content_manifest");

    // Pack generates content.json and returns digest without needing a running role.
    let packed = bundles::execute(
        &Command::BundlePack {
            path: dir.clone(),
            check: false,
            cache_spec: None,
        },
        None,
        tmp.path(),
    )
    .await
    .unwrap();
    assert_eq!(packed["bundle_id"], "example/demo");
    assert_eq!(packed["written"], true);
    assert_eq!(packed["files"], 2);
    assert!(dir.join("content.json").is_file());

    // --check now succeeds.
    let checked = bundles::execute(
        &Command::BundlePack {
            path: dir.clone(),
            check: true,
            cache_spec: None,
        },
        None,
        tmp.path(),
    )
    .await
    .unwrap();
    assert_eq!(checked["bundle_digest"], packed["bundle_digest"]);
    assert_eq!(checked["written"], false);

    // Modifying a payload file causes --check to fail closed until repacked.
    std::fs::write(dir.join("README.md"), "# added\n").unwrap();
    let drift = bundles::execute(
        &Command::BundlePack {
            path: dir.clone(),
            check: true,
            cache_spec: None,
        },
        None,
        tmp.path(),
    )
    .await
    .unwrap_err();
    assert_eq!(drift.code, "bundle_content_mismatch");
}

#[tokio::test]
async fn bundle_pack_with_cache_spec_upgrades_to_v2_and_validates() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("cached-bundle");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("engine.yaml"),
        "schema_version: 1\nkind: engine_install\nengine: llamacpp\n\
         platform: {os: linux, arch: x86_64}\n\
         source:\n  git: https://github.com/ggml-org/llama.cpp.git\n  commit: \"0123456789abcdef0123456789abcdef01234567\"\n\
         build:\n  backend: cmake\n  limits: {memory: 12GiB, swap: 0GiB, cpus: 2, timeout: 60m, disk: 30GiB}\n\
         \x20\x20tools: [{name: cmake, version: \"3.28.3\"}]\n  cmake: {build_type: Release, cuda: true}\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("deployment.yaml"),
        "schema_version: 1\nkind: deployment\nname: demo-cached\nengine: vllm\n\
         model:\n  source:\n    type: huggingface\n    repo: org/demo\n    revision: 0123456789abcdef0123456789abcdef01234567\n\
         cache:\n  mode: on\n  kind: shardiokv\n  pool_mib: 512\n",
    )
    .unwrap();
    let sha = "a".repeat(64);
    std::fs::write(
        dir.join("cache.yaml"),
        format!(
            "schema_version: 1\nkind: cache_spec\ncache: shardiokv\nversion: \"0.8.0\"\n\
             platform: {{os: linux, arch: x86_64}}\nattachment_mode: connector\n\
             supported_engines: [vllm]\nsupported_apis: [chat]\nsupports_memory_only_zdr: true\n\
             daemon_archive:\n  url: https://downloads.example.invalid/shardiokv-0.8.0.tar.gz\n  sha256: \"{sha}\"\n  bytes: 1024\n\
             connector_artifact:\n  url: https://downloads.example.invalid/shardiokv-0.8.0-py3-none-any.whl\n  sha256: \"{sha}\"\n  bytes: 512\n"
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("bundle.yaml"),
        "schema_version: 1\nkind: bundle\nid: example/demo-cached\npublisher: example\n\
         description: Cached pack test\nlicense: {bundle: Apache-2.0, model: Apache-2.0, notices: []}\n\
         content_manifest: content.json\nengine: {spec: engine.yaml}\n\
         variants:\n  - id: linux-x86_64\n    hardware: {os: linux, arch: x86_64}\n\
         \x20\x20\x20\x20deployment: deployment.yaml\n    management: managed\n",
    )
    .unwrap();

    // --check with --cache-spec fails before bundle.yaml is upgraded to v2.
    let err = bundles::execute(
        &Command::BundlePack {
            path: dir.clone(),
            check: true,
            cache_spec: Some("cache.yaml".into()),
        },
        None,
        tmp.path(),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, "invalid_bundle");

    // Packing with --cache-spec upgrades bundle.yaml to schema_version: 2 and writes content.json.
    let packed = bundles::execute(
        &Command::BundlePack {
            path: dir.clone(),
            check: false,
            cache_spec: Some("cache.yaml".into()),
        },
        None,
        tmp.path(),
    )
    .await
    .unwrap();
    assert_eq!(packed["schema_version"], 2);
    assert_eq!(packed["cache_spec"]["path"], "cache.yaml");
    assert_eq!(packed["cache_spec"]["kind"], "shardiokv");
    assert_eq!(packed["cache_spec"]["version"], "0.8.0");
    assert_eq!(packed["cache_spec"]["supports_memory_only_zdr"], true);

    // Subsequent --check with --cache-spec succeeds.
    let checked = bundles::execute(
        &Command::BundlePack {
            path: dir.clone(),
            check: true,
            cache_spec: Some("cache.yaml".into()),
        },
        None,
        tmp.path(),
    )
    .await
    .unwrap();
    assert_eq!(checked["bundle_digest"], packed["bundle_digest"]);

    // Leftover `.bundle.yaml.tmp.*` from an interrupted pack is ignored and never
    // published into `content.json`.
    std::fs::write(dir.join(".bundle.yaml.tmp.01TEST"), "stale").unwrap();
    let repacked = bundles::execute(
        &Command::BundlePack {
            path: dir.clone(),
            check: false,
            cache_spec: Some("cache.yaml".into()),
        },
        None,
        tmp.path(),
    )
    .await
    .unwrap();
    assert_eq!(repacked["bundle_digest"], packed["bundle_digest"]);
    let content_text = std::fs::read_to_string(dir.join("content.json")).unwrap();
    assert!(!content_text.contains(".bundle.yaml.tmp."));

    // Symlinked `content.json` must fail BEFORE mutating `bundle.yaml`.
    let sym_dir = tmp.path().join("sym-bundle");
    std::fs::create_dir_all(&sym_dir).unwrap();
    let orig_manifest = "schema_version: 1\nkind: bundle\nid: example/sym\npublisher: example\n\
         description: Sym test\nlicense: {bundle: Apache-2.0, model: Apache-2.0, notices: []}\n\
         content_manifest: content.json\nengine: {spec: engine.yaml}\n\
         variants:\n  - id: linux-x86_64\n    hardware: {os: linux, arch: x86_64}\n\
         \x20\x20\x20\x20deployment: deployment.yaml\n    management: managed\n";
    std::fs::write(sym_dir.join("bundle.yaml"), orig_manifest).unwrap();
    std::fs::copy(dir.join("engine.yaml"), sym_dir.join("engine.yaml")).unwrap();
    std::fs::copy(dir.join("deployment.yaml"), sym_dir.join("deployment.yaml")).unwrap();
    std::fs::copy(dir.join("cache.yaml"), sym_dir.join("cache.yaml")).unwrap();
    let outside = tmp.path().join("outside.json");
    std::fs::write(&outside, "[]\n").unwrap();
    std::os::unix::fs::symlink(&outside, sym_dir.join("content.json")).unwrap();
    let err = bundles::execute(
        &Command::BundlePack {
            path: sym_dir.clone(),
            check: false,
            cache_spec: Some("cache.yaml".into()),
        },
        None,
        tmp.path(),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, "bundle_symlink_refused");
    assert_eq!(
        std::fs::read_to_string(sym_dir.join("bundle.yaml")).unwrap(),
        orig_manifest,
        "bundle.yaml must remain untouched when content.json staging fails"
    );
}
