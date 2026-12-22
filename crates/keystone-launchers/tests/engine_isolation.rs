//! ADR 0051 §§2, 3, 4, 7: Real Linux Landlock ABI 3+ confinement tests through
//! `DurableProcessLaunch` and the single-threaded `keystone-isolation-shim`.
//!
//! Runs negative probes from INSIDE the confined child process:
//! - Same PID and process group (in-place exec, never a wrapper PID).
//! - `NoNewPrivs: 1` verified in `/proc/self/status`.
//! - Descriptor sweep leaves no unintended open descriptors.
//! - Allowed model reads succeed; sibling model & role credential reads fail (`EACCES`).
//! - Writes AND truncations of read-only files fail (`EACCES`, proving ABI 3+ truncate denial).
//! - Writes to private `HOME` / `TMPDIR` / shared kernel cache succeed.
//! - Enforcement receipt (`abi >= 3`, full ABI 3 rights, exact `policy_digest`) recorded.
//! - Pre-exec setup failures and unsupported helpers fail closed before engine code runs.
//!
//! CPU/Landlock process-boundary tests; not GPU/engine hardware qualification.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use keystone_adapters::traits::{OwnedProcessLaunch, RenderedCommand};
use keystone_domain::completion::ProcessIdentity;
use keystone_domain::engine_isolation::{
    EngineIsolationMode, IsolationPathRule, IsolationPolicy, IsolationRuleAccess,
    ENGINE_ISOLATION_POLICY_INVALID, ENGINE_ISOLATION_SIDECAR_UNSUPPORTED,
    ENGINE_NOT_STARTED_PHRASE, LANDLOCK_HANDLED_ACCESS_FS_ABI3, MIN_LANDLOCK_ABI,
};
use keystone_launchers::{
    AssociationError, DurableProcessLaunch, IsolationLaunchSpec, LaunchAssociation, SpawnPolicy,
};

#[derive(Default)]
struct Recorder {
    api: Mutex<Option<ProcessIdentity>>,
}

impl LaunchAssociation for Recorder {
    fn persist_api_identity(&self, identity: &ProcessIdentity) -> Result<(), AssociationError> {
        *self.api.lock().unwrap() = Some(identity.clone());
        Ok(())
    }
}

fn shim_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_keystone-isolation-shim"))
}

fn system_exec_rules() -> Vec<IsolationPathRule> {
    let mut rules = Vec::new();
    for dir in [
        "/bin",
        "/usr/bin",
        "/lib",
        "/lib64",
        "/usr/lib",
        "/usr/lib64",
        "/etc/ld.so.cache",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d",
    ] {
        if Path::new(dir).exists() {
            rules.push(IsolationPathRule {
                path: dir.into(),
                access: if dir.starts_with("/etc") || dir.starts_with("/proc") {
                    IsolationRuleAccess::ReadOnly
                } else {
                    IsolationRuleAccess::ReadExecute
                },
            });
        }
    }
    for dev in ["/dev/null", "/dev/zero", "/dev/urandom"] {
        if Path::new(dev).exists() {
            rules.push(IsolationPathRule {
                path: dev.into(),
                access: IsolationRuleAccess::Device,
            });
        }
    }
    rules
}

#[test]
fn files_isolation_confines_real_process_in_place_and_records_verified_receipt() {
    if keystone_launchers::isolation::probe_landlock_abi().is_err() {
        eprintln!("skipping live Landlock test: kernel lacks Landlock ABI >= 3");
        return;
    }

    let root = tempfile::tempdir().unwrap();
    let model_dir = root.path().join("models/allowed");
    let sibling_dir = root.path().join("models/sibling");
    let creds_dir = root.path().join("role_creds");
    let priv_home = root.path().join("private/home");
    let priv_cfg = root.path().join("private/config");
    let priv_tmp = root.path().join("private/tmp");
    let cache_dir = root.path().join("shared_kernel_cache");
    for d in [
        &model_dir,
        &sibling_dir,
        &creds_dir,
        &priv_home,
        &priv_cfg,
        &priv_tmp,
        &cache_dir,
    ] {
        std::fs::create_dir_all(d).unwrap();
    }
    let allowed_file = model_dir.join("weights.bin");
    let sibling_file = sibling_dir.join("other.bin");
    let secret_file = creds_dir.join("admin.token");
    std::fs::write(&allowed_file, "MODEL_BYTES").unwrap();
    std::fs::write(&sibling_file, "SIBLING_SECRET").unwrap();
    std::fs::write(&secret_file, "ROLE_SECRET_KEY").unwrap();

    let report_path = priv_tmp.join("probe-report.txt");
    let python = if Path::new("/usr/bin/python3").exists() {
        "/usr/bin/python3"
    } else {
        panic!("/usr/bin/python3 required for live Landlock probe");
    };

    // Hub-layout symlink: `model/hub-link.bin` -> `../blobs/own-blob.bin`,
    // beside `../blobs/sibling-blob.bin` (which MUST stay denied!).
    let blobs_dir = root.path().join("blobs");
    std::fs::create_dir_all(&blobs_dir).unwrap();
    let own_blob = blobs_dir.join("own-blob.bin");
    let sibling_blob = blobs_dir.join("sibling-blob.bin");
    std::fs::write(&own_blob, "HUB_BLOB_OK").unwrap();
    std::fs::write(&sibling_blob, "OTHER_MODEL_BLOB").unwrap();
    let hub_link = model_dir.join("hub-link.bin");
    std::os::unix::fs::symlink("../../blobs/own-blob.bin", &hub_link).unwrap();

    let mut rules = system_exec_rules();
    // Read-only model weights + exact canonical symlink target (NOT whole blobs dir).
    rules.push(IsolationPathRule {
        path: model_dir.to_string_lossy().into_owned(),
        access: IsolationRuleAccess::ReadOnly,
    });
    rules.push(IsolationPathRule {
        path: std::fs::canonicalize(&own_blob)
            .unwrap()
            .to_string_lossy()
            .into_owned(),
        access: IsolationRuleAccess::ReadOnly,
    });
    // Private writable dirs + shared kernel cache (ADR 0051 §4).
    for rw in [&priv_home, &priv_cfg, &priv_tmp, &cache_dir] {
        rules.push(IsolationPathRule {
            path: rw.to_string_lossy().into_owned(),
            access: IsolationRuleAccess::ReadWrite,
        });
    }

    let cache_canon = std::fs::canonicalize(&cache_dir)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let policy = IsolationPolicy {
        version: 1,
        target_program: python.into(),
        workdir: priv_home.to_string_lossy().into_owned(),
        private_home: priv_home.to_string_lossy().into_owned(),
        private_config: priv_cfg.to_string_lossy().into_owned(),
        private_tmp: priv_tmp.to_string_lossy().into_owned(),
        shared_cache_env: BTreeMap::from([("VLLM_CACHE_ROOT".into(), cache_canon.clone())]),
        keep_fds: vec![],
        rules,
        policy_digest: String::new(),
    };
    let spec = Arc::new(IsolationLaunchSpec::new(policy, shim_binary(), vec![]).unwrap());
    let recorder = Arc::new(Recorder::default());
    let tools = DurableProcessLaunch::new(recorder.clone()).with_policy(SpawnPolicy {
        no_core_dumps: true,
        memory_logs: false,
        isolation: Some(spec.clone()),
    });

    // Python probe running INSIDE the confined process: verifies every ADR 0051 §7 invariant.
    let script = format!(
        r##"
import errno, os, sys
lines = []
lines.append(f"PID={{os.getpid()}} PGID={{os.getpgrp()}}")
status = open("/proc/self/status").read()
nnp = [l for l in status.splitlines() if l.startswith("NoNewPrivs:")][0]
lines.append(nnp)
# FDs open besides 0,1,2 and the opendir fd used by listdir itself:
fds = sorted(int(f) for f in os.listdir("/proc/self/fd"))
extra_fds = [f for f in fds if f > 2 and f != max(fds)]
lines.append(f"EXTRA_FDS={{extra_fds}}")
lines.append(f"HOME={{os.environ.get('HOME')}}")
lines.append(f"CWD={{os.getcwd()}}")

# 1. Allowed model read MUST succeed.
assert open({allowed:?}).read() == "MODEL_BYTES"
lines.append("READ_ALLOWED=OK")

# 2. Sibling model read MUST fail with EACCES.
try:
    open({sibling:?}).read()
    lines.append("READ_SIBLING=LEAKED")
except PermissionError:
    lines.append("READ_SIBLING=DENIED")

# 3. Role credential read MUST fail with EACCES.
try:
    open({secret:?}).read()
    lines.append("READ_CRED=LEAKED")
except PermissionError:
    lines.append("READ_CRED=DENIED")

# 4. Write to read-only model MUST fail with EACCES.
try:
    open({allowed:?}, "a").write("X")
    lines.append("WRITE_MODEL=LEAKED")
except PermissionError:
    lines.append("WRITE_MODEL=DENIED")

# 5. Truncate of read-only model MUST fail with EACCES (proves ABI >= 3 truncate).
try:
    os.truncate({allowed:?}, 0)
    lines.append("TRUNCATE_MODEL=LEAKED")
except PermissionError:
    lines.append("TRUNCATE_MODEL=DENIED")

# 6. Write to private HOME and shared kernel cache MUST succeed, and
#    `VLLM_CACHE_ROOT` MUST point at the shared cache outside private HOME.
open(os.path.join({priv_home:?}, "ok.txt"), "w").write("HOME_OK")
assert os.environ.get("VLLM_CACHE_ROOT") == {cache_canon:?}, os.environ.get("VLLM_CACHE_ROOT")
open(os.path.join(os.environ["VLLM_CACHE_ROOT"], "kernel.cubin"), "w").write("CACHE_OK")
lines.append("WRITE_PRIVATE_AND_CACHE=OK")

# 7. Hub-layout symlink to own blob succeeds; sibling blob is denied.
assert open({hub_link:?}).read() == "HUB_BLOB_OK"
lines.append("READ_HUB_BLOB=OK")
try:
    open({sibling_blob:?}).read()
    lines.append("READ_SIBLING_BLOB=LEAKED")
except PermissionError:
    lines.append("READ_SIBLING_BLOB=DENIED")

# 8. Role process /proc/<role_pid>/cmdline MUST be denied (shim only grants /proc/<engine_pid>).
try:
    open(f"/proc/{{{role_pid}}}/cmdline").read()
    lines.append("READ_ROLE_PROC=LEAKED")
except PermissionError:
    lines.append("READ_ROLE_PROC=DENIED")

# 9. Executing a dropped binary in ReadWrite private_home MUST fail with PermissionError.
drop_bin = os.path.join({priv_home:?}, "dropped.sh")
open(drop_bin, "w").write("#!/bin/sh\necho PWN\n")
os.chmod(drop_bin, 0o700)
try:
    os.execv(drop_bin, [drop_bin])
    lines.append("EXEC_WRITABLE=LEAKED")
except PermissionError:
    lines.append("EXEC_WRITABLE=DENIED")

open({report:?}, "w").write("\n".join(lines) + "\n")
"##,
        allowed = allowed_file.to_string_lossy(),
        sibling = sibling_file.to_string_lossy(),
        secret = secret_file.to_string_lossy(),
        priv_home = priv_home.to_string_lossy(),
        cache_canon = cache_canon,
        hub_link = hub_link.to_string_lossy(),
        sibling_blob = sibling_blob.to_string_lossy(),
        role_pid = std::process::id(),
        report = report_path.to_string_lossy(),
    );

    let log_file = root.path().join("probe.log");
    let cmd = RenderedCommand {
        argv: vec![python.into(), "-c".into(), script],
        env: BTreeMap::from([
            ("PATH".into(), "/usr/bin:/bin".into()),
            (
                "KEYSTONE_ENGINE_LOG".into(),
                log_file.to_string_lossy().into_owned(),
            ),
        ]),
    };
    let identity = tools.spawn_durable("inc-iso-1", &cmd).unwrap();

    // Receipt MUST be recorded immediately upon successful shim exec handoff.
    let receipt = tools
        .recorded_isolation_receipt()
        .expect("verified isolation receipt recorded");
    assert_eq!(receipt.mode, EngineIsolationMode::Files);
    assert!(receipt.landlock_abi.unwrap() >= MIN_LANDLOCK_ABI);
    assert_eq!(
        receipt.handled_access_fs,
        Some(LANDLOCK_HANDLED_ACCESS_FS_ABI3)
    );
    assert_eq!(
        receipt.policy_digest,
        Some(spec.policy.policy_digest.clone())
    );

    // Wait for the confined probe script to write its report.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !report_path.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    let report = std::fs::read_to_string(&report_path).unwrap_or_else(|e| {
        let log = std::fs::read_to_string(&log_file).unwrap_or_default();
        panic!("confined child did not write report ({e}); probe log:\n{log}")
    });
    assert!(
        report.contains(&format!("PID={} PGID={}", identity.pid, identity.pid)),
        "engine must execute in place with same PID and PGID: {report}"
    );
    assert!(report.contains("NoNewPrivs:\t1"), "{report}");
    assert!(
        report.contains("EXTRA_FDS=[]"),
        "no leaked FDs allowed: {report}"
    );
    assert!(report.contains("READ_ALLOWED=OK"), "{report}");
    assert!(report.contains("READ_SIBLING=DENIED"), "{report}");
    assert!(report.contains("READ_CRED=DENIED"), "{report}");
    assert!(report.contains("WRITE_MODEL=DENIED"), "{report}");
    assert!(report.contains("TRUNCATE_MODEL=DENIED"), "{report}");
    assert!(report.contains("WRITE_PRIVATE_AND_CACHE=OK"), "{report}");
    assert!(report.contains("READ_HUB_BLOB=OK"), "{report}");
    assert!(report.contains("READ_SIBLING_BLOB=DENIED"), "{report}");
    assert!(report.contains("READ_ROLE_PROC=DENIED"), "{report}");
    assert!(report.contains("EXEC_WRITABLE=DENIED"), "{report}");
    // Verify weights file remained intact (zero truncation).
    assert_eq!(
        std::fs::read_to_string(&allowed_file).unwrap(),
        "MODEL_BYTES"
    );
}

#[test]
fn isolation_refuses_lmcache_sidecar_and_missing_declared_path_before_engine_runs() {
    if keystone_launchers::isolation::probe_landlock_abi().is_err() {
        eprintln!("skipping live Landlock test: kernel lacks Landlock ABI >= 3");
        return;
    }

    let root = tempfile::tempdir().unwrap();
    let priv_dir = root.path().join("priv");
    std::fs::create_dir_all(&priv_dir).unwrap();
    let marker = priv_dir.join("engine-ran");

    let mut rules = system_exec_rules();
    rules.push(IsolationPathRule {
        path: priv_dir.to_string_lossy().into_owned(),
        access: IsolationRuleAccess::ReadWrite,
    });
    // Missing declared path -> shim MUST refuse before exec with engine_isolation_policy_invalid.
    rules.push(IsolationPathRule {
        path: root
            .path()
            .join("does-not-exist")
            .to_string_lossy()
            .into_owned(),
        access: IsolationRuleAccess::ReadOnly,
    });

    let policy = IsolationPolicy {
        version: 1,
        target_program: "/bin/sh".into(),
        workdir: priv_dir.to_string_lossy().into_owned(),
        private_home: priv_dir.to_string_lossy().into_owned(),
        private_config: priv_dir.to_string_lossy().into_owned(),
        private_tmp: priv_dir.to_string_lossy().into_owned(),
        shared_cache_env: Default::default(),
        keep_fds: vec![],
        rules,
        policy_digest: String::new(),
    };
    let spec = Arc::new(IsolationLaunchSpec::new(policy, shim_binary(), vec![]).unwrap());
    let tools = DurableProcessLaunch::new(Arc::new(Recorder::default())).with_policy(SpawnPolicy {
        no_core_dumps: true,
        memory_logs: false,
        isolation: Some(spec),
    });

    // 1. LMCache helper is refused before spawn with engine_isolation_sidecar_unsupported.
    let helper_err = tools
        .spawn_lmcache(
            "inc-helper-refuse",
            &RenderedCommand {
                argv: vec!["/bin/sh".into(), "-c".into(), "true".into()],
                env: BTreeMap::from([("PATH".into(), "/usr/bin:/bin".into())]),
            },
        )
        .unwrap_err()
        .to_string();
    assert!(
        helper_err.contains(ENGINE_ISOLATION_SIDECAR_UNSUPPORTED),
        "{helper_err}"
    );
    assert!(
        helper_err.contains(ENGINE_NOT_STARTED_PHRASE),
        "{helper_err}"
    );

    // 2. Missing declared path fails in shim BEFORE `/bin/sh` runs (marker never created).
    let setup_err = tools
        .spawn_durable(
            "inc-missing-path",
            &RenderedCommand {
                argv: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    format!("touch {}", marker.display()),
                ],
                env: BTreeMap::from([("PATH".into(), "/usr/bin:/bin".into())]),
            },
        )
        .unwrap_err()
        .to_string();
    assert!(
        setup_err.contains(ENGINE_ISOLATION_POLICY_INVALID),
        "{setup_err}"
    );
    assert!(setup_err.contains(ENGINE_NOT_STARTED_PHRASE), "{setup_err}");
    assert!(
        !marker.exists(),
        "engine code must NEVER run on shim failure"
    );
}
