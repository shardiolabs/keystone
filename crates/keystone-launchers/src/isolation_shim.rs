//! ADR 0051 §2: Single-threaded launcher shim executing the engine in place
//! (same PID and process group) after descriptor sweep, private directory
//! setup, `PR_SET_NO_NEW_PRIVS`, and Linux Landlock ABI 3+ confinement.
//!
//! Invoked either as `bin/keystone __isolation-shim -- <program> <args...>`
//! (intercepted on line 1 of `main()` before Tokio/threads exist) or via the
//! dedicated `keystone-isolation-shim` binary in crate tests.

use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use keystone_domain::engine_isolation::{
    IsolationPolicy, ENGINE_ISOLATION_POLICY_INVALID, ENGINE_ISOLATION_SETUP_FAILED,
    MAX_ISOLATION_POLICY_BYTES,
};

/// Internal hidden subcommand intercepted before Tokio runtime startup in
/// `bin/keystone`.
pub const SHIM_SUBCOMMAND: &str = "__isolation-shim";

/// Fixed descriptor carrying the sealed `IsolationPolicy` memfd into the shim.
pub const SHIM_POLICY_FD: i32 = 10;

/// Fixed descriptor carrying the shim's pre-exec status/receipt pipe back to
/// the launching role. The shim marks this FD `FD_CLOEXEC` before `execv` so a
/// successful handoff closes it atomically at EOF, distinguishing exec failure
/// from successful handoff (ADR 0051 §2).
pub const SHIM_STATUS_FD: i32 = 11;

fn write_status_line(line: &str) {
    let bytes = line.as_bytes();
    let mut written = 0;
    while written < bytes.len() {
        let n = unsafe {
            nix::libc::write(
                SHIM_STATUS_FD,
                bytes[written..].as_ptr().cast(),
                bytes.len() - written,
            )
        };
        if n <= 0 {
            break;
        }
        written += n as usize;
    }
}

fn sanitize_detail(detail: &str) -> String {
    detail
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(512)
        .collect()
}

fn fail_before_exec(code: &str, detail: &str) -> ! {
    write_status_line(&format!("ERR:{code}:{}\n", sanitize_detail(detail)));
    unsafe { nix::libc::_exit(126) }
}

fn read_sealed_policy() -> Result<IsolationPolicy, (&'static str, String)> {
    // Verify the policy descriptor is sealed when supported (memfd).
    let seals = unsafe { nix::libc::fcntl(SHIM_POLICY_FD, nix::libc::F_GET_SEALS) };
    let required_seals = nix::libc::F_SEAL_WRITE
        | nix::libc::F_SEAL_SHRINK
        | nix::libc::F_SEAL_GROW
        | nix::libc::F_SEAL_SEAL;
    if seals < 0 || (seals & required_seals) != required_seals {
        return Err((
            ENGINE_ISOLATION_POLICY_INVALID,
            "policy descriptor is missing required immutability seals".into(),
        ));
    }
    if unsafe { nix::libc::lseek(SHIM_POLICY_FD, 0, nix::libc::SEEK_SET) } < 0 {
        return Err((
            ENGINE_ISOLATION_POLICY_INVALID,
            format!(
                "policy descriptor seek failed: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    let mut raw = Vec::new();
    // Wrap in ManuallyDrop so we control exact close timing right before execv.
    let mut file = std::mem::ManuallyDrop::new(unsafe { File::from_raw_fd(SHIM_POLICY_FD) });
    let mut limited = (&mut *file).take((MAX_ISOLATION_POLICY_BYTES + 1) as u64);
    limited.read_to_end(&mut raw).map_err(|e| {
        (
            ENGINE_ISOLATION_POLICY_INVALID,
            format!("reading sealed policy descriptor failed: {e}"),
        )
    })?;
    if raw.len() > MAX_ISOLATION_POLICY_BYTES {
        return Err((
            ENGINE_ISOLATION_POLICY_INVALID,
            "sealed policy descriptor exceeds maximum byte bound".into(),
        ));
    }
    let policy: IsolationPolicy = serde_json::from_slice(&raw).map_err(|e| {
        (
            ENGINE_ISOLATION_POLICY_INVALID,
            format!("malformed isolation policy JSON: {e}"),
        )
    })?;
    policy.verify_sealed()?;
    Ok(policy)
}

/// Close every open file descriptor except `{0, 1, 2, SHIM_POLICY_FD,
/// SHIM_STATUS_FD}` and `keep_fds`, preventing any role state handle, socket,
/// launch gate FD, or directory FD from leaking into engine code (ADR 0051 §2).
fn sweep_descriptors(keep_fds: &[i32]) -> Result<(), (&'static str, String)> {
    let mut keep = BTreeSet::from([0, 1, 2, SHIM_POLICY_FD, SHIM_STATUS_FD]);
    for &fd in keep_fds {
        keep.insert(fd);
    }
    let entries = std::fs::read_dir("/proc/self/fd").map_err(|e| {
        (
            ENGINE_ISOLATION_SETUP_FAILED,
            format!("cannot enumerate /proc/self/fd for descriptor sweep: {e}"),
        )
    })?;
    let mut to_close = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else { continue };
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Ok(fd) = name.parse::<i32>() else {
            continue;
        };
        if !keep.contains(&fd) {
            to_close.push(fd);
        }
    }
    for fd in to_close {
        unsafe {
            let _ = nix::libc::close(fd);
        }
    }
    Ok(())
}

fn redirect_stdin_dev_null() -> Result<(), (&'static str, String)> {
    let dev_null = CString::new("/dev/null").unwrap();
    let null_fd = unsafe {
        nix::libc::open(
            dev_null.as_ptr(),
            nix::libc::O_RDONLY | nix::libc::O_CLOEXEC,
        )
    };
    if null_fd < 0 {
        return Err((
            ENGINE_ISOLATION_SETUP_FAILED,
            format!(
                "open(/dev/null) failed: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    if null_fd != 0 {
        if unsafe { nix::libc::dup2(null_fd, 0) } < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { nix::libc::close(null_fd) };
            return Err((
                ENGINE_ISOLATION_SETUP_FAILED,
                format!("dup2(/dev/null, 0) failed: {err}"),
            ));
        }
        unsafe { nix::libc::close(null_fd) };
    }
    Ok(())
}

/// Entry point of the single-threaded isolation shim. Never returns.
/// `argv` is the engine argument slice starting at the target program path
/// (after stripping the shim binary name, optional `__isolation-shim`, and `--`).
pub fn run_shim(engine_argv: &[String]) -> ! {
    // 1. Mark status pipe FD_CLOEXEC so a successful `execv` closes it cleanly.
    if unsafe { nix::libc::fcntl(SHIM_STATUS_FD, nix::libc::F_SETFD, nix::libc::FD_CLOEXEC) } < 0 {
        fail_before_exec(
            ENGINE_ISOLATION_SETUP_FAILED,
            "failed to mark shim status pipe FD_CLOEXEC",
        );
    }

    let Some((program, args)) = engine_argv.split_first() else {
        fail_before_exec(ENGINE_ISOLATION_POLICY_INVALID, "empty target argv");
    };

    // 2. Read and verify sealed policy descriptor.
    let policy = match read_sealed_policy() {
        Ok(p) => p,
        Err((code, detail)) => fail_before_exec(code, &detail),
    };

    if policy.target_program != *program {
        fail_before_exec(
            ENGINE_ISOLATION_POLICY_INVALID,
            "target program in argv does not match sealed isolation policy",
        );
    }

    // 3. Sweep every open descriptor not explicitly approved.
    if let Err((code, detail)) = sweep_descriptors(&policy.keep_fds) {
        fail_before_exec(code, &detail);
    }

    // 4. Replace stdin with /dev/null.
    if let Err((code, detail)) = redirect_stdin_dev_null() {
        fail_before_exec(code, &detail);
    }

    // 5. Enter private working directory and bind private HOME / config / TMPDIR.
    if let Err(e) = std::env::set_current_dir(Path::new(&policy.workdir)) {
        fail_before_exec(
            ENGINE_ISOLATION_SETUP_FAILED,
            &format!("chdir to private workdir failed: {e}"),
        );
    }
    // Single-threaded shim process before execv: setting process env is safe.
    std::env::set_var("HOME", &policy.private_home);
    std::env::set_var("XDG_CONFIG_HOME", &policy.private_config);
    std::env::set_var("TMPDIR", &policy.private_tmp);
    // ADR 0051 §4: keep shared kernel/compiler caches active despite private
    // HOME by binding any allowlisted cache variables the adapter left to
    // default under HOME.
    for (var, path) in &policy.shared_cache_env {
        if std::env::var_os(var).is_none() {
            std::env::set_var(var, path);
        }
    }

    // 6. Apply PR_SET_NO_NEW_PRIVS + Landlock ABI 3+ confinement.
    let receipt = match crate::isolation::apply_landlock(&policy) {
        Ok(r) => r,
        Err(err) => fail_before_exec(err.code, &err.detail),
    };

    // 7. Report verified receipt over the FD_CLOEXEC status pipe, then close
    //    the sealed policy descriptor before exec.
    let receipt_json = match serde_json::to_string(&receipt) {
        Ok(s) => s,
        Err(e) => fail_before_exec(
            ENGINE_ISOLATION_SETUP_FAILED,
            &format!("receipt serialization failed: {e}"),
        ),
    };
    write_status_line(&format!("OK:{receipt_json}\n"));
    let _ = std::io::stdout().flush();
    unsafe {
        nix::libc::close(SHIM_POLICY_FD);
    }

    // 8. Execute the engine in place (same PID and process group).
    let c_prog = match CString::new(Path::new(program).as_os_str().as_bytes()) {
        Ok(c) => c,
        Err(_) => {
            write_status_line("EXEC_ERR:22\n");
            unsafe { nix::libc::_exit(127) }
        }
    };
    let mut c_args = Vec::with_capacity(1 + args.len());
    c_args.push(c_prog.clone());
    for arg in args {
        match CString::new(arg.as_bytes()) {
            Ok(c) => c_args.push(c),
            Err(_) => {
                write_status_line("EXEC_ERR:22\n");
                unsafe { nix::libc::_exit(127) }
            }
        }
    }
    let mut ptrs: Vec<*const nix::libc::c_char> = c_args.iter().map(|c| c.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    unsafe {
        nix::libc::execv(c_prog.as_ptr(), ptrs.as_ptr());
    }
    let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(1);
    write_status_line(&format!("EXEC_ERR:{errno}\n"));
    unsafe { nix::libc::_exit(127) }
}

/// Parse shim CLI arguments (`[<bin>, [__isolation-shim], --, <program>, <args...>]`)
/// and invoke [`run_shim`].
pub fn main_from_env_args() -> ! {
    let raw: Vec<String> = std::env::args().collect();
    let mut idx = 1;
    if raw.get(idx).map(String::as_str) == Some(SHIM_SUBCOMMAND) {
        idx += 1;
    }
    if raw.get(idx).map(String::as_str) == Some("--") {
        idx += 1;
    }
    run_shim(&raw[idx..])
}
