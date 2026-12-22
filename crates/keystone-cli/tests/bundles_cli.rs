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
        ])
        .unwrap(),
        Command::RegistryAdd {
            source: "https://example.org/bundles.git".into(),
            name: "official".into(),
            reference: Some("main".into()),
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
            name: None,
            activate: true,
        }
    );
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
            confirm: "sha256:0123".into(),
            name: None,
            activate: true,
            wait: true,
        }
    );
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
