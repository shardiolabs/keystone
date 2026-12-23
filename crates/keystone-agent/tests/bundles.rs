//! T80–T81 / ADR 0045: safe local/Git bundle importer, directory-tree registry
//! scanner, hostile-tree rejection, and immutable snapshot verification tests.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use keystone_agent::bundles::{
    read_local_bundle, read_local_bundle_at_subpath, remove_snapshot_dir, resolve_git_commit,
    scan_local_registry, verify_and_read_snapshot, write_immutable_snapshot, GitFetchPolicy,
};
use keystone_config::bundle::sha256_hex;

const COMMIT_A: &str = "1cfa9a7208912126459214e8b04321603b3df60c";

fn engine_yaml() -> &'static str {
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

fn write_valid_bundle(dir: &Path, id: &str, description: &str) {
    fs::create_dir_all(dir).unwrap();
    let manifest = format!(
        r#"schema_version: 1
kind: bundle
id: {id}
publisher: example-publisher
description: {description}
license:
  bundle: Apache-2.0
  model: Apache-2.0
  notices: [LICENSE]
content_manifest: content.json
engine:
  spec: engine.yaml
variants:
  - id: x86-discrete
    hardware: {{os: linux, arch: x86_64, gpu_count: 1, memory_kind: discrete}}
    deployment: deployment.yaml
    management: managed
"#
    );
    let deployment =
        format!("name: model-small\nengine: vllm\nmodel: {{hf: \"Qwen/Qwen3-4B@{COMMIT_A}\"}}\n");
    let mut files: BTreeMap<&str, Vec<u8>> = BTreeMap::new();
    files.insert("LICENSE", b"Apache-2.0\n".to_vec());
    files.insert("deployment.yaml", deployment.into_bytes());
    files.insert("engine.yaml", engine_yaml().as_bytes().to_vec());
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
    fs::write(dir.join("bundle.yaml"), manifest).unwrap();
    fs::write(
        dir.join("content.json"),
        serde_json::to_vec_pretty(&entries).unwrap(),
    )
    .unwrap();
    for (path, bytes) in files {
        fs::write(dir.join(path), bytes).unwrap();
    }
}

// T80
#[test]
fn local_import_snapshot_is_immutable_private_and_detects_tampering() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src-bundle");
    let state = tmp.path().join("state");
    fs::create_dir_all(&state).unwrap();
    write_valid_bundle(&src, "example/small", "First version");

    let (staged, verified) = read_local_bundle(&src).expect("read local bundle");
    let retained = write_immutable_snapshot(&state, &staged).expect("write snapshot");
    assert_eq!(
        retained.verified.lock.bundle_digest,
        verified.lock.bundle_digest
    );

    // Permissions on snapshot dir and files are owner-only (0700 / 0600).
    let snap_abs = state.join(&retained.snapshot_dir);
    assert_eq!(
        fs::metadata(&snap_abs).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(snap_abs.join("bundle.yaml"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    // Editing the mutable local source afterwards does NOT change the retained snapshot!
    fs::write(src.join("LICENSE"), b"Modified License\n").unwrap();
    let re_read = verify_and_read_snapshot(
        &state,
        &retained.snapshot_dir,
        &retained.verified.lock.bundle_digest,
        &verified.lock.source,
    )
    .expect("retained snapshot stays intact");
    assert_eq!(re_read.payload_files["LICENSE"], b"Apache-2.0\n");

    // B1 regression: importing identical bytes from a second provenance does NOT inherit the first import's provenance!
    let mut staged_git_b = staged.clone();
    staged_git_b.provenance = keystone_config::bundle::BundleProvenance::Git {
        repository: "https://second.example.org/repo.git".to_owned(),
        commit: COMMIT_A.to_owned(),
        path: "small".to_owned(),
        content_digest: verified.lock.bundle_digest.clone(),
    };
    let retained_b = write_immutable_snapshot(&state, &staged_git_b).unwrap();
    assert_eq!(retained_b.verified.lock.source, staged_git_b.provenance);

    // Re-importing the mutated local source without updating content.json fails content mismatch!
    assert_eq!(
        read_local_bundle(&src).unwrap_err().code,
        "bundle_content_mismatch"
    );

    // Tampering with a file inside the retained snapshot fails digest verification!
    fs::write(snap_abs.join("LICENSE"), b"Tampered!\n").unwrap();
    assert_eq!(
        verify_and_read_snapshot(
            &state,
            &retained.snapshot_dir,
            &retained.verified.lock.bundle_digest,
            &verified.lock.source,
        )
        .unwrap_err()
        .code,
        "bundle_content_mismatch"
    );

    // M1 regression: a symlink at `<state>/bundles` is refused without writing outside state dir!
    let sym_state = tmp.path().join("sym-state");
    let escape_dir = tmp.path().join("escape");
    fs::create_dir_all(&sym_state).unwrap();
    fs::create_dir_all(&escape_dir).unwrap();
    std::os::unix::fs::symlink(&escape_dir, sym_state.join("bundles")).unwrap();
    assert_eq!(
        write_immutable_snapshot(&sym_state, &staged)
            .unwrap_err()
            .code,
        "bundle_symlink_refused"
    );
    assert!(fs::read_dir(&escape_dir).unwrap().next().is_none());

    remove_snapshot_dir(&state, &retained.snapshot_dir).expect("remove snapshot");
    assert!(!snap_abs.exists());
}

// T80
#[test]
fn rejects_symlinks_hardlinks_and_special_files_in_local_bundle() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. Symlink inside bundle.
    let sym_dir = tmp.path().join("sym");
    write_valid_bundle(&sym_dir, "example/sym", "Symlink test");
    std::os::unix::fs::symlink("/etc/hosts", sym_dir.join("escape.txt")).unwrap();
    assert_eq!(
        read_local_bundle(&sym_dir).unwrap_err().code,
        "bundle_symlink_refused"
    );

    // 2. Hardlink inside bundle (nlink > 1).
    let hl_dir = tmp.path().join("hl");
    write_valid_bundle(&hl_dir, "example/hl", "Hardlink test");
    let outside = tmp.path().join("outside-file");
    fs::write(&outside, b"Apache-2.0\n").unwrap();
    fs::remove_file(hl_dir.join("LICENSE")).unwrap();
    fs::hard_link(&outside, hl_dir.join("LICENSE")).unwrap();
    assert_eq!(
        read_local_bundle(&hl_dir).unwrap_err().code,
        "bundle_hardlink_refused"
    );

    // 3. FIFO special file inside bundle (O_NONBLOCK avoids hanging!).
    let fifo_dir = tmp.path().join("fifo");
    write_valid_bundle(&fifo_dir, "example/fifo", "FIFO test");
    let fifo_path = fifo_dir.join("pipe");
    let cpath = std::ffi::CString::new(fifo_path.to_str().unwrap()).unwrap();
    // SAFETY: valid CString path.
    assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) }, 0);
    assert_eq!(
        read_local_bundle(&fifo_dir).unwrap_err().code,
        "unsafe_bundle_entry"
    );

    // 4. Root itself is a symlink -> refused.
    let sym_root = tmp.path().join("sym-root");
    let valid = tmp.path().join("valid");
    write_valid_bundle(&valid, "example/valid", "Valid");
    std::os::unix::fs::symlink(&valid, &sym_root).unwrap();
    assert_eq!(
        read_local_bundle(&sym_root).unwrap_err().code,
        "bundle_symlink_refused"
    );
}

// T81
#[test]
fn local_registry_scan_discovers_bundles_skips_git_and_refuses_duplicate_ids() {
    let tmp = tempfile::tempdir().unwrap();
    let reg = tmp.path().join("registry");
    write_valid_bundle(&reg.join("models/a"), "example/model-a", "Model A");
    write_valid_bundle(&reg.join("models/b"), "example/model-b", "Model B");

    // Fake .git directory with HEAD and a symlink inside .git (must NOT be descended into!).
    fs::create_dir_all(reg.join(".git")).unwrap();
    fs::write(reg.join(".git/HEAD"), format!("{COMMIT_A}\n")).unwrap();
    std::os::unix::fs::symlink("/etc/passwd", reg.join(".git/ignored-link")).unwrap();

    let scanned = scan_local_registry(&reg).expect("scan local registry");
    assert_eq!(scanned.observed_git_head.as_deref(), Some(COMMIT_A));
    assert_eq!(scanned.bundles.len(), 2);
    assert_eq!(scanned.bundles[0].id, "example/model-a");
    assert_eq!(scanned.bundles[0].relative_path, "models/a");
    assert_eq!(scanned.bundles[1].id, "example/model-b");

    // Subpath import works cleanly.
    let (_, verified) = read_local_bundle_at_subpath(&reg, "models/a").unwrap();
    assert_eq!(verified.manifest.id, "example/model-a");

    // Duplicate bundle ID inside one registry fails naming BOTH paths!
    write_valid_bundle(&reg.join("extra/dup"), "example/model-a", "Duplicate A");
    let err = scan_local_registry(&reg).unwrap_err();
    assert_eq!(err.code, "registry_duplicate_bundle_id");
    assert!(err.message.contains("models/a"), "{}", err.message);
    assert!(err.message.contains("extra/dup"), "{}", err.message);
}

// T80
#[test]
fn git_fetcher_refuses_disallowed_transports_loopback_and_old_git() {
    let policy = GitFetchPolicy::default();

    // file: and ext: transports refused before spawning git.
    assert_eq!(
        resolve_git_commit("file:///tmp/repo", None, &policy)
            .unwrap_err()
            .code,
        "disallowed_git_transport"
    );
    assert_eq!(
        resolve_git_commit("ext::sh -c id", None, &policy)
            .unwrap_err()
            .code,
        "disallowed_git_transport"
    );

    // Loopback HTTPS address refused by default origin screening.
    let err = resolve_git_commit("https://127.0.0.1/org/bundles.git", None, &policy).unwrap_err();
    assert_eq!(err.code, "disallowed_remote_origin");

    // Old Git (< 2.37) refused before any network contact.
    let tmp = tempfile::tempdir().unwrap();
    let fake_git = tmp.path().join("git");
    fs::write(&fake_git, "#!/bin/sh\necho 'git version 2.34.1'\n").unwrap();
    fs::set_permissions(&fake_git, fs::Permissions::from_mode(0o755)).unwrap();
    let old_policy = GitFetchPolicy {
        git_binary: Some(fake_git),
        ..Default::default()
    };
    let err =
        resolve_git_commit("https://example.org/org/bundles.git", None, &old_policy).unwrap_err();
    assert_eq!(err.code, "git_version_unsupported");
}

// T80: every real on-disk snapshot corruption mode recovers cleanly on re-import
// without permanently wedging the bundle digest, while a fresh sibling `.staging-*`
// directory is left intact by the age-gated sweep.
#[test]
fn corrupt_retained_snapshot_recovers_on_reimport_and_fresh_staging_is_kept() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let state = tmp.path().join("state");
    fs::create_dir_all(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();

    write_valid_bundle(&src, "example/recover", "Recoverable bundle");
    let (staged, _) = read_local_bundle(&src).unwrap();
    let initial = write_immutable_snapshot(&state, &staged).unwrap();
    let snap_dir = state.join(&initial.snapshot_dir);

    // A fresh sibling `.staging-*` dir (< 1 hour old) survives concurrent imports.
    let fresh_staging = state.join("bundles/snapshots/.staging-active-sibling");
    fs::create_dir_all(&fresh_staging).unwrap();

    // 1. Payload byte flipped.
    fs::write(snap_dir.join("LICENSE"), b"CORRUPTED\n").unwrap();
    let recovered = write_immutable_snapshot(&state, &staged).expect("recover flipped payload");
    assert_eq!(
        recovered.verified.lock.bundle_digest,
        initial.verified.lock.bundle_digest
    );
    assert!(
        fresh_staging.exists(),
        "fresh .staging-* directory must not be swept by concurrent import"
    );

    // 2. Payload file deleted.
    fs::remove_file(snap_dir.join("LICENSE")).unwrap();
    let recovered = write_immutable_snapshot(&state, &staged).expect("recover deleted payload");
    assert_eq!(
        recovered.verified.lock.bundle_digest,
        initial.verified.lock.bundle_digest
    );

    // 3. Extra unlisted file injected.
    fs::write(snap_dir.join("injected.txt"), b"evil").unwrap();
    let recovered = write_immutable_snapshot(&state, &staged).expect("recover injected file");
    assert_eq!(
        recovered.verified.lock.bundle_digest,
        initial.verified.lock.bundle_digest
    );
    assert!(!snap_dir.join("injected.txt").exists());

    // 4. `bundle.yaml` deleted.
    fs::remove_file(snap_dir.join("bundle.yaml")).unwrap();
    let recovered = write_immutable_snapshot(&state, &staged).expect("recover deleted manifest");
    assert_eq!(
        recovered.verified.lock.bundle_digest,
        initial.verified.lock.bundle_digest
    );

    // 5. Entire snapshot directory deleted -> verify_and_read_snapshot reports
    //    `bundle_snapshot_corrupt` (not `snapshot_io_error`), and re-import recovers.
    fs::remove_dir_all(&snap_dir).unwrap();
    let err = verify_and_read_snapshot(
        &state,
        &initial.snapshot_dir,
        &initial.verified.lock.bundle_digest,
        &initial.verified.lock.source,
    )
    .unwrap_err();
    assert_eq!(err.code, "bundle_snapshot_corrupt", "{}", err.message);
    let recovered = write_immutable_snapshot(&state, &staged).expect("recover deleted snap dir");
    assert_eq!(
        recovered.verified.lock.bundle_digest,
        initial.verified.lock.bundle_digest
    );
}
