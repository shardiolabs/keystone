//! ADR 0045 / T80–T81: safe data-only local and isolated Git bundle importer,
//! directory-tree registry scanner, and owner-protected immutable snapshot store.
//!
//! Security boundaries:
//! - Local sources are read strictly beneath an explicitly owner-named root
//!   using descriptor-relative `openat` (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`).
//!   Symlinks, hardlinks (`st_nlink > 1`), FIFOs, sockets, devices, `.git`
//!   contents, and concurrent modifications are refused.
//! - Git sources accept HTTPS and explicit `ssh://` only, require Git >= 2.37
//!   for `http.curloptResolve` IP pinning on HTTPS, screen resolved IPs against
//!   loopback/link-local/private networks by default, disable hooks/filters/LFS/
//!   submodules/file/ext transports, fetch into a bare temp repo, and read
//!   objects directly with `ls-tree` and `cat-file` (no working-tree checkout).
//! - Snapshots are written atomically under `<state_dir>/bundles/snapshots/<hex>`
//!   with `0700`/`0600` permissions and re-verified on every read.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use keystone_config::bundle::{
    is_hex_pin, sha256_hex, validate_git_ref, validate_git_url, validate_payload_path,
    verify_bundle_payload, BundleError, BundleLock, BundleManifest, BundleProvenance,
    GitTransportKind, VariantManagement, VerifiedBundle, BUNDLE_MANIFEST_MAX_BYTES,
    MAX_REGISTRY_BUNDLES, MAX_TRAVERSAL_DEPTH, PAYLOAD_MAX_BYTES, PAYLOAD_MAX_FILES,
};
use keystone_config::engine_install;
use serde::{Deserialize, Serialize};

const MIN_GIT_VERSION: (u32, u32) = (2, 37);
const GIT_COMMAND_TIMEOUT: Duration = Duration::from_secs(60);

/// Bounded, verified raw bytes of a bundle staged by the CLI or Git reader.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StagedBundle {
    pub manifest_bytes: Vec<u8>,
    pub content_manifest_bytes: Vec<u8>,
    pub payload_files: BTreeMap<String, Vec<u8>>,
    pub provenance: BundleProvenance,
}

/// One discovered bundle entry produced by scanning a local or Git registry tree.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScannedBundleEntry {
    pub id: String,
    pub relative_path: String,
    pub manifest: BundleManifest,
    pub lock: BundleLock,
}

/// Complete bounded discovery result from scanning a local or Git registry.
#[derive(Debug, Clone)]
pub struct ScannedRegistry {
    pub pinned_commit: Option<String>,
    pub observed_git_head: Option<String>,
    pub observed_git_dirty: Option<bool>,
    pub bundles: Vec<ScannedBundleEntry>,
}

/// Network and origin policy for Git bundle/registry reads.
#[derive(Debug, Clone, Default)]
pub struct GitFetchPolicy {
    /// Explicit host-policy mirror exceptions (loopback/private/link-local).
    pub allowed_mirror_origins: Vec<String>,
    /// Optional explicit Git binary path override (defaults to trusted PATH lookup).
    pub git_binary: Option<PathBuf>,
}

/// Snapshot of a bundle stored on disk under `<state_dir>/bundles/snapshots/<hex>`.
#[derive(Debug, Clone)]
pub struct RetainedSnapshot {
    pub snapshot_dir: String,
    pub verified: VerifiedBundle,
    pub manifest_bytes: Vec<u8>,
    pub content_manifest_bytes: Vec<u8>,
    pub payload_files: BTreeMap<String, Vec<u8>>,
}

/// Open an explicitly owner-supplied local root directory safely (no symlink at root).
fn open_root_dir(root: &Path) -> Result<File, BundleError> {
    let cpath = CString::new(root.as_os_str().as_bytes())
        .map_err(|_| BundleError::new("unsafe_bundle_path", "local root path contains NUL"))?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    // SAFETY: cpath is a live NUL-terminated C string; returned fd is wrapped immediately.
    let fd = unsafe { libc::open(cpath.as_ptr(), flags) };
    if fd < 0 {
        let err = io::Error::last_os_error();
        let is_symlink = err.raw_os_error() == Some(libc::ELOOP)
            || (err.raw_os_error() == Some(libc::ENOTDIR)
                && fs::symlink_metadata(root).is_ok_and(|m| m.file_type().is_symlink()));
        let code = if is_symlink {
            "bundle_symlink_refused"
        } else if err.kind() == io::ErrorKind::NotFound {
            "not_found"
        } else {
            "local_source_unreadable"
        };
        return Err(BundleError::new(
            code,
            format!("cannot open local directory {}: {err}", root.display()),
        ));
    }
    // SAFETY: fd >= 0 is a valid owned file descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn openat_dir(parent: &File, name: &str) -> Result<File, BundleError> {
    let cname = CString::new(name)
        .map_err(|_| BundleError::new("unsafe_bundle_path", "directory name contains NUL"))?;
    let flags =
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK;
    // SAFETY: parent fd and cname are live; owned fd wrapped immediately.
    let fd = unsafe { libc::openat(parent.as_raw_fd(), cname.as_ptr(), flags) };
    if fd < 0 {
        let err = io::Error::last_os_error();
        let code = if err.raw_os_error() == Some(libc::ELOOP) {
            "bundle_symlink_refused"
        } else {
            "unsafe_bundle_entry"
        };
        return Err(BundleError::new(
            code,
            format!("refused directory {name}: {err}"),
        ));
    }
    // SAFETY: fd >= 0 is a valid owned file descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Open a child regular file via `openat(O_NOFOLLOW | O_NONBLOCK)` and read its
/// bytes bounded by `limit`, rejecting symlinks, special files, hardlinks
/// (`st_nlink > 1`), and concurrent mutations.
fn read_regular_file_at(
    parent: &File,
    name: &str,
    rel_display: &str,
    limit: u64,
    reject_hardlinks: bool,
) -> Result<Vec<u8>, BundleError> {
    let cname = CString::new(name)
        .map_err(|_| BundleError::new("unsafe_bundle_path", "filename contains NUL"))?;
    let flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK;
    // SAFETY: parent fd and cname are live; owned fd wrapped immediately.
    let fd = unsafe { libc::openat(parent.as_raw_fd(), cname.as_ptr(), flags) };
    if fd < 0 {
        let err = io::Error::last_os_error();
        let code = if err.raw_os_error() == Some(libc::ELOOP) {
            "bundle_symlink_refused"
        } else if err.kind() == io::ErrorKind::NotFound {
            "not_found"
        } else {
            "unsafe_bundle_entry"
        };
        return Err(BundleError::new(
            code,
            format!("cannot read {rel_display}: {err}"),
        ));
    }
    // SAFETY: fd >= 0 is a valid owned file descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    let before = file
        .metadata()
        .map_err(|e| BundleError::new("unsafe_bundle_entry", format!("{rel_display}: {e}")))?;
    if !before.file_type().is_file() {
        return Err(BundleError::new(
            "unsafe_bundle_entry",
            format!("{rel_display} is not a regular file"),
        ));
    }
    if reject_hardlinks && before.nlink() > 1 {
        return Err(BundleError::new(
            "bundle_hardlink_refused",
            format!("{rel_display} is a hardlink (nlink={})", before.nlink()),
        ));
    }
    if before.len() > limit {
        return Err(BundleError::new(
            "bundle_payload_too_large",
            format!("{rel_display} exceeds byte limit ({limit} bytes)"),
        ));
    }
    let mut bytes = Vec::with_capacity(before.len() as usize);
    (&file)
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| BundleError::new("local_source_unreadable", format!("{rel_display}: {e}")))?;
    if bytes.len() as u64 > limit {
        return Err(BundleError::new(
            "bundle_payload_too_large",
            format!("{rel_display} grew beyond byte limit during read"),
        ));
    }
    let after = file
        .metadata()
        .map_err(|e| BundleError::new("unsafe_bundle_entry", format!("{rel_display}: {e}")))?;
    if after.dev() != before.dev()
        || after.ino() != before.ino()
        || after.len() != before.len()
        || after.len() != bytes.len() as u64
        || after.mtime() != before.mtime()
        || after.mtime_nsec() != before.mtime_nsec()
        || (reject_hardlinks && after.nlink() > 1)
    {
        return Err(BundleError::new(
            "bundle_concurrent_change",
            format!("{rel_display} changed while being read"),
        ));
    }
    Ok(bytes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChildKind {
    Dir,
    File,
    Symlink,
    Other,
}

fn stat_child_at(parent: &File, name: &str) -> Result<ChildKind, BundleError> {
    let cname = CString::new(name)
        .map_err(|_| BundleError::new("unsafe_bundle_path", "entry name contains NUL"))?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: parent fd, cname, and st are valid; AT_SYMLINK_NOFOLLOW never follows links.
    let rc = unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            cname.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        return Err(BundleError::new(
            "unsafe_bundle_entry",
            format!("cannot stat {name}: {err}"),
        ));
    }
    let mode = st.st_mode & libc::S_IFMT;
    Ok(match mode {
        libc::S_IFDIR => ChildKind::Dir,
        libc::S_IFREG => ChildKind::File,
        libc::S_IFLNK => ChildKind::Symlink,
        _ => ChildKind::Other,
    })
}

fn read_dir_entries(dir: &File) -> Result<Vec<String>, BundleError> {
    // Duplicate fd so fdopendir takes ownership of the dup without closing `dir`.
    // SAFETY: dir is a valid open directory descriptor.
    let dup_fd = unsafe { libc::fcntl(dir.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(BundleError::new(
            "local_source_unreadable",
            format!(
                "failed to duplicate directory fd: {}",
                io::Error::last_os_error()
            ),
        ));
    }
    // SAFETY: dup_fd is a newly allocated open directory fd.
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        unsafe { libc::close(dup_fd) };
        return Err(BundleError::new(
            "local_source_unreadable",
            format!("fdopendir failed: {}", io::Error::last_os_error()),
        ));
    }
    struct DirGuard(*mut libc::DIR);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            unsafe { libc::closedir(self.0) };
        }
    }
    let guard = DirGuard(dirp);
    // Reset to start of directory stream in case of cloned offsets.
    unsafe { libc::rewinddir(guard.0) };

    let mut names = Vec::new();
    loop {
        unsafe { *libc::__errno_location() = 0 };
        let entry = unsafe { libc::readdir(guard.0) };
        if entry.is_null() {
            let errno = unsafe { *libc::__errno_location() };
            if errno != 0 {
                return Err(BundleError::new(
                    "local_source_unreadable",
                    format!("readdir failed: {}", io::Error::from_raw_os_error(errno)),
                ));
            }
            break;
        }
        let cname = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) };
        let bytes = cname.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        let name = std::str::from_utf8(bytes)
            .map_err(|_| BundleError::new("unsafe_bundle_path", "non-UTF-8 entry name"))?;
        names.push(name.to_owned());
    }
    names.sort();
    Ok(names)
}

/// Observe local Git HEAD as bounded inert data without invoking `git` or
/// reading `.git/config`. Returns `None` if `.git` is absent or not a standard
/// directory work tree.
fn observe_local_git_head(root_dir: &File) -> Option<String> {
    let git_dir = openat_dir(root_dir, ".git").ok()?;
    let head_bytes = read_regular_file_at(&git_dir, "HEAD", ".git/HEAD", 4096, false).ok()?;
    let head = std::str::from_utf8(&head_bytes).ok()?.trim();
    if is_hex_pin(head, 40) {
        return Some(head.to_owned());
    }
    let ref_path = head.strip_prefix("ref: ")?.trim();
    if !ref_path.starts_with("refs/") || validate_payload_path(ref_path).is_err() {
        return None;
    }
    let mut cur = git_dir;
    let parts: Vec<&str> = ref_path.split('/').collect();
    for part in &parts[..parts.len().saturating_sub(1)] {
        cur = openat_dir(&cur, part).ok()?;
    }
    let leaf = parts.last()?;
    let ref_bytes = read_regular_file_at(&cur, leaf, ref_path, 256, false).ok()?;
    let sha = std::str::from_utf8(&ref_bytes).ok()?.trim();
    is_hex_pin(sha, 40).then(|| sha.to_owned())
}

/// Read, bound-check, and verify a local bundle directory under the invoking
/// user's permissions without following symlinks or reading special files.
pub fn read_local_bundle(root: &Path) -> Result<(StagedBundle, VerifiedBundle), BundleError> {
    let root_dir = open_root_dir(root)?;
    let observed_head = observe_local_git_head(&root_dir);
    read_local_bundle_from_dir(&root_dir, observed_head)
}

fn read_local_bundle_from_dir(
    root_dir: &File,
    observed_head: Option<String>,
) -> Result<(StagedBundle, VerifiedBundle), BundleError> {
    let manifest_bytes = read_regular_file_at(
        root_dir,
        "bundle.yaml",
        "bundle.yaml",
        BUNDLE_MANIFEST_MAX_BYTES,
        true,
    )
    .map_err(|e| {
        if e.code == "not_found" {
            BundleError::new(
                "bundle_not_found",
                "no bundle.yaml found in the selected directory",
            )
        } else {
            e
        }
    })?;
    let content_manifest_bytes = read_regular_file_at(
        root_dir,
        "content.json",
        "content.json",
        BUNDLE_MANIFEST_MAX_BYTES,
        true,
    )
    .map_err(|e| {
        if e.code == "not_found" {
            BundleError::new(
                "invalid_content_manifest",
                "missing content.json beside bundle.yaml",
            )
        } else {
            e
        }
    })?;

    let mut payload_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut total_bytes: u64 = 0;

    fn walk_payload(
        dir: &File,
        prefix: &str,
        depth: usize,
        payload_files: &mut BTreeMap<String, Vec<u8>>,
        total_bytes: &mut u64,
    ) -> Result<(), BundleError> {
        if depth > MAX_TRAVERSAL_DEPTH {
            return Err(BundleError::new(
                "bundle_depth_exceeded",
                format!("bundle directory exceeds maximum depth {MAX_TRAVERSAL_DEPTH}"),
            ));
        }
        for name in read_dir_entries(dir)? {
            // Never descend into `.git` metadata directories.
            if name.eq_ignore_ascii_case(".git") {
                continue;
            }
            let rel = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if prefix.is_empty() && (name == "bundle.yaml" || name == "content.json") {
                continue;
            }
            validate_payload_path(&rel)?;
            match stat_child_at(dir, &name)? {
                ChildKind::Symlink => {
                    return Err(BundleError::new(
                        "bundle_symlink_refused",
                        format!("symbolic link refused in bundle: {rel}"),
                    ));
                }
                ChildKind::Other => {
                    return Err(BundleError::new(
                        "unsafe_bundle_entry",
                        format!("special file refused in bundle: {rel}"),
                    ));
                }
                ChildKind::Dir => {
                    if depth >= MAX_TRAVERSAL_DEPTH {
                        return Err(BundleError::new(
                            "bundle_depth_exceeded",
                            format!("bundle directory exceeds maximum depth {MAX_TRAVERSAL_DEPTH}: {rel}"),
                        ));
                    }
                    let child = openat_dir(dir, &name)?;
                    walk_payload(&child, &rel, depth + 1, payload_files, total_bytes)?;
                }
                ChildKind::File => {
                    if payload_files.len() >= PAYLOAD_MAX_FILES {
                        return Err(BundleError::new(
                            "bundle_payload_too_many_files",
                            format!("bundle exceeds {PAYLOAD_MAX_FILES} payload files"),
                        ));
                    }
                    let remaining = PAYLOAD_MAX_BYTES.saturating_sub(*total_bytes);
                    let bytes = read_regular_file_at(dir, &name, &rel, remaining, true)?;
                    *total_bytes = total_bytes.saturating_add(bytes.len() as u64);
                    payload_files.insert(rel, bytes);
                }
            }
        }
        Ok(())
    }

    walk_payload(root_dir, "", 1, &mut payload_files, &mut total_bytes)?;

    let manifest_preview = std::str::from_utf8(&manifest_bytes)
        .ok()
        .and_then(|s| keystone_config::bundle::parse_manifest(s).ok());
    let attribution_repository = manifest_preview
        .and_then(|m| m.source)
        .and_then(|s| s.repository);

    let verified = verify_bundle_payload(
        &manifest_bytes,
        &content_manifest_bytes,
        &payload_files,
        |digest| BundleProvenance::Local {
            content_digest: digest,
            attribution_repository,
            observed_git_head: observed_head,
            observed_git_dirty: None,
        },
    )?;

    let staged = StagedBundle {
        manifest_bytes,
        content_manifest_bytes,
        payload_files,
        provenance: verified.lock.source.clone(),
    };
    Ok((staged, verified))
}

/// Scan an explicitly owner-selected local directory tree for bundles marked by
/// `bundle.yaml` (ADR 0045 §2). Refuses symlinks, special files, hardlinks,
/// exceeded depth/bundle limits, and duplicate bundle IDs within the registry.
pub fn scan_local_registry(root: &Path) -> Result<ScannedRegistry, BundleError> {
    let root_dir = open_root_dir(root)?;
    let observed_git_head = observe_local_git_head(&root_dir);
    let mut bundles = Vec::new();
    let mut seen_ids: BTreeMap<String, String> = BTreeMap::new();

    fn walk_registry(
        dir: &File,
        prefix: &str,
        depth: usize,
        observed_head: &Option<String>,
        bundles: &mut Vec<ScannedBundleEntry>,
        seen_ids: &mut BTreeMap<String, String>,
    ) -> Result<(), BundleError> {
        let entries = read_dir_entries(dir)?;
        let has_manifest = entries.iter().any(|n| n == "bundle.yaml");
        if has_manifest {
            if bundles.len() >= MAX_REGISTRY_BUNDLES {
                return Err(BundleError::new(
                    "registry_limit_exceeded",
                    format!("registry exceeds maximum of {MAX_REGISTRY_BUNDLES} bundles"),
                ));
            }
            let (_, verified) = read_local_bundle_from_dir(dir, observed_head.clone())?;
            let rel_path = if prefix.is_empty() {
                ".".to_owned()
            } else {
                prefix.to_owned()
            };
            if let Some(prev_path) = seen_ids.insert(verified.manifest.id.clone(), rel_path.clone())
            {
                return Err(BundleError::new(
                    "registry_duplicate_bundle_id",
                    format!(
                        "duplicate bundle id {} in registry at {} and {}",
                        verified.manifest.id, prev_path, rel_path
                    ),
                ));
            }
            bundles.push(ScannedBundleEntry {
                id: verified.manifest.id.clone(),
                relative_path: rel_path,
                manifest: verified.manifest,
                lock: verified.lock,
            });
            return Ok(());
        }

        if depth >= MAX_TRAVERSAL_DEPTH {
            // Check whether there are subdirectories that would exceed depth.
            for name in &entries {
                if name.eq_ignore_ascii_case(".git") {
                    continue;
                }
                match stat_child_at(dir, name)? {
                    ChildKind::Symlink => {
                        return Err(BundleError::new(
                            "bundle_symlink_refused",
                            format!("symbolic link refused in registry: {prefix}/{name}"),
                        ));
                    }
                    ChildKind::Other => {
                        return Err(BundleError::new(
                            "unsafe_bundle_entry",
                            format!("special file refused in registry: {prefix}/{name}"),
                        ));
                    }
                    ChildKind::Dir => {
                        return Err(BundleError::new(
                            "registry_depth_exceeded",
                            format!(
                                "registry directory exceeds maximum depth {MAX_TRAVERSAL_DEPTH}"
                            ),
                        ));
                    }
                    ChildKind::File => {}
                }
            }
            return Ok(());
        }

        for name in entries {
            if name.eq_ignore_ascii_case(".git") {
                continue;
            }
            let rel = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            match stat_child_at(dir, &name)? {
                ChildKind::Symlink => {
                    return Err(BundleError::new(
                        "bundle_symlink_refused",
                        format!("symbolic link refused in registry: {rel}"),
                    ));
                }
                ChildKind::Other => {
                    return Err(BundleError::new(
                        "unsafe_bundle_entry",
                        format!("special file refused in registry: {rel}"),
                    ));
                }
                ChildKind::Dir => {
                    let child = openat_dir(dir, &name)?;
                    walk_registry(&child, &rel, depth + 1, observed_head, bundles, seen_ids)?;
                }
                ChildKind::File => {}
            }
        }
        Ok(())
    }

    walk_registry(
        &root_dir,
        "",
        0,
        &observed_git_head,
        &mut bundles,
        &mut seen_ids,
    )?;
    bundles.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(ScannedRegistry {
        pinned_commit: None,
        observed_git_head,
        observed_git_dirty: None,
        bundles,
    })
}

/// Resolve and verify the exact bundle at `relative_path` inside an already
/// configured local registry root (for local import after scanning).
pub fn read_local_bundle_at_subpath(
    registry_root: &Path,
    relative_path: &str,
) -> Result<(StagedBundle, VerifiedBundle), BundleError> {
    let root_dir = open_root_dir(registry_root)?;
    let observed_head = observe_local_git_head(&root_dir);
    if relative_path.is_empty() || relative_path == "." {
        return read_local_bundle_from_dir(&root_dir, observed_head);
    }
    validate_payload_path(relative_path)?;
    let mut cur = root_dir;
    for part in relative_path.split('/') {
        cur = openat_dir(&cur, part)?;
    }
    read_local_bundle_from_dir(&cur, observed_head)
}

// ---------------------------------------------------------------------------
// Isolated Git 2.37+ data-only reader & scanner (no checkout, hooks, filters)
// ---------------------------------------------------------------------------

fn trusted_git_binary(policy: &GitFetchPolicy) -> PathBuf {
    if let Some(bin) = &policy.git_binary {
        return bin.clone();
    }
    for candidate in ["/usr/bin/git", "/usr/local/bin/git", "/bin/git"] {
        let p = Path::new(candidate);
        if p.is_file() {
            return p.to_path_buf();
        }
    }
    PathBuf::from("git")
}

fn isolated_git_cmd(
    git_bin: &Path,
    curlopt_resolve: Option<&str>,
    extra_args: &[String],
) -> Command {
    let mut cmd = Command::new(git_bin);
    cmd.env_clear();
    cmd.env("PATH", "/usr/bin:/bin:/usr/local/bin");
    cmd.env("LANG", "C.UTF-8");
    cmd.env("LC_ALL", "C.UTF-8");
    cmd.env("GIT_CONFIG_NOSYSTEM", "1");
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null");
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.env("GIT_ASKPASS", "/bin/false");
    cmd.env("SSH_ASKPASS", "/bin/false");
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    cmd.args([
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "protocol.file.allow=never",
        "-c",
        "protocol.ext.allow=never",
        "-c",
        "protocol.fd.allow=never",
        "-c",
        "filter.lfs.smudge=",
        "-c",
        "filter.lfs.process=",
        "-c",
        "transfer.fsckObjects=true",
        "-c",
        "fetch.fsckObjects=true",
        "-c",
        "core.sshCommand=ssh -o BatchMode=yes -o StrictHostKeyChecking=yes",
    ]);
    if let Some(pin) = curlopt_resolve {
        cmd.args(["-c", &format!("http.curloptResolve={pin}")]);
    }
    cmd.args(extra_args);
    cmd
}

fn run_git_bounded(
    mut cmd: Command,
    cwd: Option<&Path>,
    max_stdout: usize,
) -> Result<Vec<u8>, BundleError> {
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| BundleError::new("git_unavailable", format!("failed to run git: {e}")))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| BundleError::new("git_failed", "missing git stdout"))?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| BundleError::new("git_failed", "missing git stderr"))?;

    let out_handle = std::thread::spawn(move || -> io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        stdout
            .by_ref()
            .take((max_stdout as u64).saturating_add(1))
            .read_to_end(&mut buf)?;
        Ok(buf)
    });
    let err_handle = std::thread::spawn(move || -> io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        stderr.by_ref().take(64 * 1024).read_to_end(&mut buf)?;
        Ok(buf)
    });

    let deadline = std::time::Instant::now() + GIT_COMMAND_TIMEOUT;
    let status = loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|e| BundleError::new("git_failed", e.to_string()))?
        {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(BundleError::new(
                "git_timeout",
                "Git data fetch exceeded time bound",
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    };

    let out = out_handle
        .join()
        .map_err(|_| BundleError::new("git_failed", "git stdout reader panicked"))?
        .map_err(|e| BundleError::new("git_failed", e.to_string()))?;
    let err_bytes = err_handle
        .join()
        .map_err(|_| BundleError::new("git_failed", "git stderr reader panicked"))?
        .map_err(|e| BundleError::new("git_failed", e.to_string()))?;

    if out.len() > max_stdout {
        return Err(BundleError::new(
            "bundle_payload_too_large",
            "Git output exceeded bounded byte limit",
        ));
    }
    if !status.success() {
        let msg = String::from_utf8_lossy(&err_bytes);
        let first_line = msg.lines().next().unwrap_or("git command failed");
        return Err(BundleError::new(
            "git_fetch_failed",
            format!("Git command failed: {first_line}"),
        ));
    }
    Ok(out)
}

fn check_git_version(git_bin: &Path) -> Result<(), BundleError> {
    let args = vec!["--version".to_owned()];
    let out = run_git_bounded(isolated_git_cmd(git_bin, None, &args), None, 4096)?;
    let text = String::from_utf8_lossy(&out);
    let parsed = parse_git_version(&text).ok_or_else(|| {
        BundleError::new(
            "git_version_unsupported",
            format!("unable to parse git version from: {}", text.trim()),
        )
    })?;
    if parsed < MIN_GIT_VERSION {
        return Err(BundleError::new(
            "git_version_unsupported",
            format!(
                "Git {}.{} found; Git {}.{} or newer is required for HTTPS address pinning",
                parsed.0, parsed.1, MIN_GIT_VERSION.0, MIN_GIT_VERSION.1
            ),
        ));
    }
    Ok(())
}

fn parse_git_version(text: &str) -> Option<(u32, u32)> {
    let token = text
        .split_whitespace()
        .find(|tok| tok.chars().next().is_some_and(|c| c.is_ascii_digit()))?;
    let mut parts = token.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next()?.parse().ok()?;
    Some((major, minor))
}

fn screen_and_pin_git_origin(
    url: &str,
    transport: GitTransportKind,
    policy: &GitFetchPolicy,
) -> Result<Option<String>, BundleError> {
    let parsed = reqwest::Url::parse(url)
        .map_err(|_| BundleError::new("invalid_git_url", "invalid Git URL"))?;
    let hostname = parsed
        .host_str()
        .ok_or_else(|| BundleError::new("invalid_git_url", "missing Git host"))?;
    let port = parsed.port_or_known_default().unwrap_or(match transport {
        GitTransportKind::Https => 443,
        GitTransportKind::Ssh => 22,
    });

    use std::net::ToSocketAddrs;
    let addrs: Vec<IpAddr> = (hostname, port)
        .to_socket_addrs()
        .map_err(|e| {
            BundleError::new(
                "remote_origin_unresolved",
                format!("cannot resolve Git host {hostname}: {e}"),
            )
        })?
        .map(|s| s.ip())
        .collect();
    if addrs.is_empty() {
        return Err(BundleError::new(
            "remote_origin_unresolved",
            format!("Git host {hostname} resolved to no addresses"),
        ));
    }
    for ip in &addrs {
        if transport == GitTransportKind::Https {
            engine_install::validate_origin_address_for_mirrors(
                url,
                *ip,
                &policy.allowed_mirror_origins,
            )
            .map_err(|e| BundleError::new("disallowed_remote_origin", e.to_string()))?;
        } else if is_private_or_local_ip(*ip) {
            return Err(BundleError::new(
                "disallowed_remote_origin",
                format!("SSH Git origin {hostname} resolves to disallowed address {ip}"),
            ));
        }
    }
    if transport == GitTransportKind::Https {
        let ip = addrs[0];
        let ip_fmt = if ip.is_ipv6() {
            format!("[{ip}]")
        } else {
            ip.to_string()
        };
        Ok(Some(format!("{hostname}:{port}:{ip_fmt}")))
    } else {
        Ok(None)
    }
}

fn is_private_or_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || (v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]))
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| is_private_or_local_ip(IpAddr::V4(v4)))
        }
    }
}

/// Resolve a Git URL and optional ref (or advertised default `HEAD`) once to a
/// full 40-hex commit SHA using isolated `git ls-remote`.
pub fn resolve_git_commit(
    url: &str,
    reference: Option<&str>,
    policy: &GitFetchPolicy,
) -> Result<String, BundleError> {
    let transport = validate_git_url(url)?;
    if let Some(r) = reference {
        validate_git_ref(r)?;
        if is_hex_pin(r, 40) {
            return Ok(r.to_owned());
        }
    }
    let git_bin = trusted_git_binary(policy);
    if transport == GitTransportKind::Https {
        check_git_version(&git_bin)?;
    }
    let pin = screen_and_pin_git_origin(url, transport, policy)?;
    let target = reference.unwrap_or("HEAD");
    let args = vec![
        "ls-remote".to_owned(),
        "--".to_owned(),
        url.to_owned(),
        target.to_owned(),
    ];
    let out = run_git_bounded(
        isolated_git_cmd(&git_bin, pin.as_deref(), &args),
        None,
        256 * 1024,
    )?;
    let text = String::from_utf8_lossy(&out);
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(oid), Some(_refname)) = (parts.next(), parts.next()) {
            if is_hex_pin(oid, 40) {
                return Ok(oid.to_owned());
            }
        }
    }
    Err(BundleError::new(
        "git_ref_not_found",
        format!("could not resolve Git ref {target} at {url}"),
    ))
}

struct BareTempRepo {
    path: PathBuf,
}

impl BareTempRepo {
    fn create(git_bin: &Path) -> Result<Self, BundleError> {
        let base = std::env::temp_dir().join(format!("keystone-git-bundle-{}", ulid::Ulid::new()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&base)
            .map_err(|e| BundleError::new("git_failed", e.to_string()))?;
        let args = vec![
            "init".to_owned(),
            "--bare".to_owned(),
            base.to_string_lossy().into_owned(),
        ];
        if let Err(e) = run_git_bounded(isolated_git_cmd(git_bin, None, &args), None, 64 * 1024) {
            let _ = fs::remove_dir_all(&base);
            return Err(e);
        }
        Ok(Self { path: base })
    }
}

impl Drop for BareTempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug, Clone)]
struct GitTreeObject {
    oid: String,
    size: u64,
    path: String,
}

fn fetch_commit_objects(
    url: &str,
    commit: &str,
    policy: &GitFetchPolicy,
) -> Result<(BareTempRepo, Vec<GitTreeObject>), BundleError> {
    let transport = validate_git_url(url)?;
    if !is_hex_pin(commit, 40) {
        return Err(BundleError::new(
            "invalid_git_ref",
            "Git commit must be a full 40-character lowercase hex SHA",
        ));
    }
    let git_bin = trusted_git_binary(policy);
    if transport == GitTransportKind::Https {
        check_git_version(&git_bin)?;
    }
    let pin = screen_and_pin_git_origin(url, transport, policy)?;
    let repo = BareTempRepo::create(&git_bin)?;
    let fetch_args = vec![
        "fetch".to_owned(),
        "--depth=1".to_owned(),
        "--no-tags".to_owned(),
        "--no-recurse-submodules".to_owned(),
        "--".to_owned(),
        url.to_owned(),
        commit.to_owned(),
    ];
    run_git_bounded(
        isolated_git_cmd(&git_bin, pin.as_deref(), &fetch_args),
        Some(&repo.path),
        256 * 1024,
    )?;

    let ls_args = vec![
        "ls-tree".to_owned(),
        "-r".to_owned(),
        "-l".to_owned(),
        "-z".to_owned(),
        commit.to_owned(),
    ];
    let raw = run_git_bounded(
        isolated_git_cmd(&git_bin, None, &ls_args),
        Some(&repo.path),
        8 * 1024 * 1024,
    )?;
    let objects = parse_ls_tree_z(&raw)?;
    Ok((repo, objects))
}

fn parse_ls_tree_z(raw: &[u8]) -> Result<Vec<GitTreeObject>, BundleError> {
    let mut objects = Vec::new();
    for rec in raw.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let line = std::str::from_utf8(rec)
            .map_err(|_| BundleError::new("unsafe_bundle_path", "non-UTF-8 path in Git tree"))?;
        let Some((meta, path)) = line.split_once('\t') else {
            return Err(BundleError::new(
                "git_failed",
                "malformed git ls-tree record",
            ));
        };
        let parts: Vec<&str> = meta.split_whitespace().collect();
        if parts.len() != 4 {
            return Err(BundleError::new(
                "git_failed",
                "malformed git ls-tree metadata",
            ));
        }
        let mode = parts[0];
        let kind = parts[1];
        let oid = parts[2];
        let size_str = parts[3];
        // Reject symlinks (120000) and submodules/gitlinks (160000).
        if mode == "120000" {
            return Err(BundleError::new(
                "bundle_symlink_refused",
                format!("symbolic link refused in Git tree: {path}"),
            ));
        }
        if mode == "160000" || kind == "commit" {
            return Err(BundleError::new(
                "unsafe_bundle_entry",
                format!("Git submodule/gitlink refused in tree: {path}"),
            ));
        }
        if kind != "blob" {
            continue;
        }
        let size: u64 = size_str
            .parse()
            .map_err(|_| BundleError::new("git_failed", "invalid blob size in git ls-tree"))?;
        objects.push(GitTreeObject {
            oid: oid.to_owned(),
            size,
            path: path.to_owned(),
        });
    }
    Ok(objects)
}

fn read_git_blob(
    git_bin: &Path,
    repo_dir: &Path,
    oid: &str,
    limit: usize,
) -> Result<Vec<u8>, BundleError> {
    let args = vec!["cat-file".to_owned(), "blob".to_owned(), oid.to_owned()];
    run_git_bounded(
        isolated_git_cmd(git_bin, None, &args),
        Some(repo_dir),
        limit,
    )
}

fn extract_git_bundle_from_objects(
    git_bin: &Path,
    repo_dir: &Path,
    url: &str,
    commit: &str,
    subdir: &str,
    objects: &[GitTreeObject],
) -> Result<(StagedBundle, VerifiedBundle), BundleError> {
    let prefix = if subdir.is_empty() || subdir == "." {
        String::new()
    } else {
        format!("{}/", subdir.trim_matches('/'))
    };

    let mut manifest_obj: Option<&GitTreeObject> = None;
    let mut content_obj: Option<&GitTreeObject> = None;
    let mut payload_objs: Vec<(String, &GitTreeObject)> = Vec::new();
    let mut total_bytes: u64 = 0;

    for obj in objects {
        let rel = if prefix.is_empty() {
            obj.path.as_str()
        } else if let Some(stripped) = obj.path.strip_prefix(&prefix) {
            stripped
        } else {
            continue;
        };
        if rel == "bundle.yaml" {
            manifest_obj = Some(obj);
            continue;
        }
        if rel == "content.json" {
            content_obj = Some(obj);
            continue;
        }
        validate_payload_path(rel)?;
        if payload_objs.len() >= PAYLOAD_MAX_FILES {
            return Err(BundleError::new(
                "bundle_payload_too_many_files",
                format!("bundle exceeds {PAYLOAD_MAX_FILES} payload files"),
            ));
        }
        total_bytes = total_bytes
            .checked_add(obj.size)
            .ok_or_else(|| BundleError::new("bundle_payload_too_large", "size overflow"))?;
        if total_bytes > PAYLOAD_MAX_BYTES {
            return Err(BundleError::new(
                "bundle_payload_too_large",
                "bundle payload exceeds 16 MiB",
            ));
        }
        payload_objs.push((rel.to_owned(), obj));
    }

    let manifest_obj = manifest_obj.ok_or_else(|| {
        BundleError::new(
            "bundle_not_found",
            "no bundle.yaml found at the selected Git path",
        )
    })?;
    let content_obj = content_obj.ok_or_else(|| {
        BundleError::new(
            "invalid_content_manifest",
            "missing content.json beside bundle.yaml",
        )
    })?;
    if manifest_obj.size > BUNDLE_MANIFEST_MAX_BYTES || content_obj.size > BUNDLE_MANIFEST_MAX_BYTES
    {
        return Err(BundleError::new(
            "bundle_manifest_too_large",
            "bundle.yaml or content.json exceeds 256 KiB limit",
        ));
    }

    let manifest_bytes = read_git_blob(
        git_bin,
        repo_dir,
        &manifest_obj.oid,
        BUNDLE_MANIFEST_MAX_BYTES as usize,
    )?;
    let content_manifest_bytes = read_git_blob(
        git_bin,
        repo_dir,
        &content_obj.oid,
        BUNDLE_MANIFEST_MAX_BYTES as usize,
    )?;

    let mut payload_files = BTreeMap::new();
    let mut read_total: u64 = 0;
    for (rel, obj) in payload_objs {
        let remaining = PAYLOAD_MAX_BYTES.saturating_sub(read_total) as usize;
        let bytes = read_git_blob(git_bin, repo_dir, &obj.oid, remaining)?;
        read_total = read_total.saturating_add(bytes.len() as u64);
        payload_files.insert(rel, bytes);
    }

    let norm_path = subdir.trim_matches('/').to_owned();
    let verified = verify_bundle_payload(
        &manifest_bytes,
        &content_manifest_bytes,
        &payload_files,
        |digest| BundleProvenance::Git {
            repository: url.to_owned(),
            commit: commit.to_owned(),
            path: norm_path.clone(),
            content_digest: digest,
        },
    )?;

    let staged = StagedBundle {
        manifest_bytes,
        content_manifest_bytes,
        payload_files,
        provenance: verified.lock.source.clone(),
    };
    Ok((staged, verified))
}

/// Fetch and verify a single bundle from a Git repository at a resolved commit
/// without ever checking out a working tree or running repository hooks.
pub fn read_git_bundle(
    url: &str,
    reference: Option<&str>,
    subdir: Option<&str>,
    policy: &GitFetchPolicy,
) -> Result<(StagedBundle, VerifiedBundle), BundleError> {
    if let Some(sub) = subdir {
        if !sub.is_empty() && sub != "." {
            validate_payload_path(sub)?;
        }
    }
    let commit = resolve_git_commit(url, reference, policy)?;
    read_git_bundle_at_commit(url, &commit, subdir.unwrap_or(""), policy)
}

/// Fetch and verify a single bundle from a Git repository at an exact pinned commit.
pub fn read_git_bundle_at_commit(
    url: &str,
    pinned_commit: &str,
    subdir: &str,
    policy: &GitFetchPolicy,
) -> Result<(StagedBundle, VerifiedBundle), BundleError> {
    let git_bin = trusted_git_binary(policy);
    let (repo, objects) = fetch_commit_objects(url, pinned_commit, policy)?;
    extract_git_bundle_from_objects(&git_bin, &repo.path, url, pinned_commit, subdir, &objects)
}

/// Scan a Git repository at a resolved (or pinned) commit for all bundles marked
/// by `bundle.yaml` without ever checking out a working tree.
pub fn scan_git_registry(
    url: &str,
    reference: Option<&str>,
    policy: &GitFetchPolicy,
) -> Result<ScannedRegistry, BundleError> {
    let commit = resolve_git_commit(url, reference, policy)?;
    let git_bin = trusted_git_binary(policy);
    let (repo, objects) = fetch_commit_objects(url, &commit, policy)?;

    let mut bundle_dirs: Vec<String> = Vec::new();
    for obj in &objects {
        let depth = obj.path.split('/').count();
        if depth > MAX_TRAVERSAL_DEPTH + 1 {
            return Err(BundleError::new(
                "registry_depth_exceeded",
                format!(
                    "Git registry contains path exceeding traversal depth {MAX_TRAVERSAL_DEPTH}: {}",
                    obj.path
                ),
            ));
        }
        if obj.path == "bundle.yaml" {
            bundle_dirs.push(String::new());
        } else if let Some(dir) = obj.path.strip_suffix("/bundle.yaml") {
            let dir_depth = dir.split('/').count();
            if dir_depth > MAX_TRAVERSAL_DEPTH {
                return Err(BundleError::new(
                    "registry_depth_exceeded",
                    format!("bundle directory exceeds depth {MAX_TRAVERSAL_DEPTH}: {dir}"),
                ));
            }
            bundle_dirs.push(dir.to_owned());
        }
    }
    bundle_dirs.sort();
    bundle_dirs.dedup();
    if bundle_dirs.len() > MAX_REGISTRY_BUNDLES {
        return Err(BundleError::new(
            "registry_limit_exceeded",
            format!("Git registry exceeds maximum of {MAX_REGISTRY_BUNDLES} bundles"),
        ));
    }

    let mut bundles = Vec::with_capacity(bundle_dirs.len());
    let mut seen_ids: BTreeMap<String, String> = BTreeMap::new();
    for dir in bundle_dirs {
        let (_, verified) =
            extract_git_bundle_from_objects(&git_bin, &repo.path, url, &commit, &dir, &objects)?;
        let display_path = if dir.is_empty() { ".".to_owned() } else { dir };
        if let Some(prev) = seen_ids.insert(verified.manifest.id.clone(), display_path.clone()) {
            return Err(BundleError::new(
                "registry_duplicate_bundle_id",
                format!(
                    "duplicate bundle id {} in Git registry at {} and {}",
                    verified.manifest.id, prev, display_path
                ),
            ));
        }
        bundles.push(ScannedBundleEntry {
            id: verified.manifest.id.clone(),
            relative_path: display_path,
            manifest: verified.manifest,
            lock: verified.lock,
        });
    }
    bundles.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(ScannedRegistry {
        pinned_commit: Some(commit),
        observed_git_head: None,
        observed_git_dirty: None,
        bundles,
    })
}

// ---------------------------------------------------------------------------
// Owner-protected immutable snapshot storage (`0700` dirs, `0600` files)
// ---------------------------------------------------------------------------

fn ensure_private_dir(path: &Path) -> Result<(), BundleError> {
    if !path.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .map_err(|e| BundleError::new("snapshot_io_error", e.to_string()))?;
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|e| BundleError::new("snapshot_io_error", e.to_string()))?;
    Ok(())
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), BundleError> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| BundleError::new("snapshot_io_error", e.to_string()))?;
    f.write_all(bytes)
        .map_err(|e| BundleError::new("snapshot_io_error", e.to_string()))?;
    f.sync_all()
        .map_err(|e| BundleError::new("snapshot_io_error", e.to_string()))?;
    Ok(())
}

/// Verify `staged` bytes and persist them atomically into an immutable
/// owner-protected snapshot directory under `<state_dir>/bundles/snapshots/<hex>`.
/// Re-reads and hashes the written snapshot from disk before returning.
pub fn write_immutable_snapshot(
    state_dir: &Path,
    staged: &StagedBundle,
) -> Result<RetainedSnapshot, BundleError> {
    let prov_template = staged.provenance.clone();
    let verified = verify_bundle_payload(
        &staged.manifest_bytes,
        &staged.content_manifest_bytes,
        &staged.payload_files,
        |digest| match prov_template {
            BundleProvenance::Local {
                attribution_repository,
                observed_git_head,
                observed_git_dirty,
                ..
            } => BundleProvenance::Local {
                content_digest: digest,
                attribution_repository,
                observed_git_head,
                observed_git_dirty,
            },
            BundleProvenance::Git {
                repository,
                commit,
                path,
                ..
            } => BundleProvenance::Git {
                repository,
                commit,
                path,
                content_digest: digest,
            },
        },
    )?;

    let hex_digest = verified
        .lock
        .bundle_digest
        .strip_prefix("sha256:")
        .ok_or_else(|| BundleError::new("internal", "invalid bundle digest format"))?;
    let snapshot_rel = format!("bundles/snapshots/{hex_digest}");
    let snapshots_root = state_dir.join("bundles").join("snapshots");
    ensure_private_dir(&state_dir.join("bundles"))?;
    ensure_private_dir(&snapshots_root)?;
    let final_dir = snapshots_root.join(hex_digest);

    if !final_dir.exists() {
        let staging_dir = snapshots_root.join(format!(".staging-{}", ulid::Ulid::new()));
        ensure_private_dir(&staging_dir)?;
        let write_result = (|| -> Result<(), BundleError> {
            write_private_file(&staging_dir.join("bundle.yaml"), &staged.manifest_bytes)?;
            write_private_file(
                &staging_dir.join("content.json"),
                &staged.content_manifest_bytes,
            )?;
            let lock_bytes = serde_json::to_vec_pretty(&verified.lock)
                .map_err(|e| BundleError::new("snapshot_io_error", e.to_string()))?;
            write_private_file(&staging_dir.join("bundle.lock.json"), &lock_bytes)?;
            for (rel, bytes) in &staged.payload_files {
                validate_payload_path(rel)?;
                write_private_file(&staging_dir.join(rel), bytes)?;
            }
            Ok(())
        })();
        if let Err(e) = write_result {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(e);
        }
        if let Err(e) = fs::rename(&staging_dir, &final_dir) {
            let _ = fs::remove_dir_all(&staging_dir);
            if !final_dir.exists() {
                return Err(BundleError::new("snapshot_io_error", e.to_string()));
            }
        }
    }

    // Re-read and verify the persisted snapshot on disk before succeeding.
    verify_and_read_snapshot(state_dir, &snapshot_rel, &verified.lock.bundle_digest)
}

/// Validate a relative snapshot directory path (`bundles/snapshots/<64-hex>`).
fn validate_snapshot_rel(snapshot_rel: &str) -> Result<&str, BundleError> {
    let hex = snapshot_rel
        .strip_prefix("bundles/snapshots/")
        .ok_or_else(|| BundleError::new("bundle_snapshot_corrupt", "invalid snapshot path"))?;
    if !is_hex_pin(hex, 64) {
        return Err(BundleError::new(
            "bundle_snapshot_corrupt",
            "snapshot directory name is not a 64-hex digest",
        ));
    }
    Ok(hex)
}

/// Read an already-persisted immutable snapshot via `O_NOFOLLOW`, re-hash every
/// file, and verify its digest equals `expected_bundle_digest`.
pub fn verify_and_read_snapshot(
    state_dir: &Path,
    snapshot_rel: &str,
    expected_bundle_digest: &str,
) -> Result<RetainedSnapshot, BundleError> {
    let _ = validate_snapshot_rel(snapshot_rel)?;
    let dir_path = state_dir.join(snapshot_rel);
    let root_dir = open_root_dir(&dir_path).map_err(|_| {
        BundleError::new(
            "bundle_snapshot_corrupt",
            format!("retained bundle snapshot is unavailable: {snapshot_rel}"),
        )
    })?;
    let manifest_bytes = read_regular_file_at(
        &root_dir,
        "bundle.yaml",
        "bundle.yaml",
        BUNDLE_MANIFEST_MAX_BYTES,
        true,
    )?;
    let content_manifest_bytes = read_regular_file_at(
        &root_dir,
        "content.json",
        "content.json",
        BUNDLE_MANIFEST_MAX_BYTES,
        true,
    )?;
    let lock_bytes = read_regular_file_at(
        &root_dir,
        "bundle.lock.json",
        "bundle.lock.json",
        BUNDLE_MANIFEST_MAX_BYTES * 2,
        true,
    )?;
    let stored_lock: BundleLock = serde_json::from_slice(&lock_bytes).map_err(|e| {
        BundleError::new(
            "bundle_snapshot_corrupt",
            format!("corrupt bundle.lock.json: {e}"),
        )
    })?;

    // Read every listed payload file (and ensure no unlisted files were injected).
    let mut payload_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut total_bytes: u64 = 0;

    fn walk_snapshot(
        dir: &File,
        prefix: &str,
        depth: usize,
        payload_files: &mut BTreeMap<String, Vec<u8>>,
        total_bytes: &mut u64,
    ) -> Result<(), BundleError> {
        if depth > MAX_TRAVERSAL_DEPTH {
            return Err(BundleError::new(
                "bundle_snapshot_corrupt",
                "snapshot exceeds max depth",
            ));
        }
        for name in read_dir_entries(dir)? {
            if prefix.is_empty()
                && matches!(
                    name.as_str(),
                    "bundle.yaml" | "content.json" | "bundle.lock.json"
                )
            {
                continue;
            }
            let rel = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            validate_payload_path(&rel)?;
            match stat_child_at(dir, &name)? {
                ChildKind::Dir => {
                    let child = openat_dir(dir, &name)?;
                    walk_snapshot(&child, &rel, depth + 1, payload_files, total_bytes)?;
                }
                ChildKind::File => {
                    if payload_files.len() >= PAYLOAD_MAX_FILES {
                        return Err(BundleError::new(
                            "bundle_snapshot_corrupt",
                            "snapshot exceeds file count limit",
                        ));
                    }
                    let rem = PAYLOAD_MAX_BYTES.saturating_sub(*total_bytes);
                    let bytes = read_regular_file_at(dir, &name, &rel, rem, true)?;
                    *total_bytes = total_bytes.saturating_add(bytes.len() as u64);
                    payload_files.insert(rel, bytes);
                }
                _ => {
                    return Err(BundleError::new(
                        "bundle_snapshot_corrupt",
                        format!("non-regular entry in snapshot: {rel}"),
                    ));
                }
            }
        }
        Ok(())
    }

    walk_snapshot(&root_dir, "", 1, &mut payload_files, &mut total_bytes)?;

    let verified = verify_bundle_payload(
        &manifest_bytes,
        &content_manifest_bytes,
        &payload_files,
        |_| stored_lock.source.clone(),
    )?;
    if verified.lock.bundle_digest != expected_bundle_digest
        || stored_lock.bundle_digest != expected_bundle_digest
    {
        return Err(BundleError::new(
            "bundle_snapshot_corrupt",
            "retained bundle snapshot digest does not match expected lock digest",
        ));
    }

    Ok(RetainedSnapshot {
        snapshot_dir: snapshot_rel.to_owned(),
        verified,
        manifest_bytes,
        content_manifest_bytes,
        payload_files,
    })
}

/// Remove an unreferenced snapshot directory beneath `<state_dir>/bundles/snapshots/<hex>`.
pub fn remove_snapshot_dir(state_dir: &Path, snapshot_rel: &str) -> Result<(), BundleError> {
    let _ = validate_snapshot_rel(snapshot_rel)?;
    let target = state_dir.join(snapshot_rel);
    if !target.exists() {
        return Ok(());
    }
    // Verify it is not a symlink before deleting.
    let meta = fs::symlink_metadata(&target)
        .map_err(|e| BundleError::new("snapshot_io_error", e.to_string()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(BundleError::new(
            "bundle_snapshot_corrupt",
            "refusing to delete non-directory or symlink snapshot path",
        ));
    }
    fs::remove_dir_all(&target)
        .map_err(|e| BundleError::new("snapshot_io_error", e.to_string()))?;
    Ok(())
}

/// Summary of one scanned bundle's variants for registry discovery snapshots.
#[derive(Debug, Clone)]
pub struct ScannedVariantSummary {
    pub id: String,
    pub management: String,
    pub os: String,
    pub arch: String,
    pub reason: Option<String>,
}

/// Summary of one scanned bundle for durable registry discovery snapshots.
#[derive(Debug, Clone)]
pub struct ScannedBundleSummary {
    pub has_managed: bool,
    pub has_outside: bool,
    pub variants: Vec<ScannedVariantSummary>,
}

/// Helper to summarize a scanned bundle entry for durable registry snapshots.
pub fn summarize_scanned_bundle(entry: &ScannedBundleEntry) -> ScannedBundleSummary {
    let mut has_managed = false;
    let mut has_outside = false;
    let mut variants = Vec::with_capacity(entry.manifest.variants.len());
    for v in &entry.manifest.variants {
        let mgmt = match v.management {
            VariantManagement::Managed => {
                has_managed = true;
                "managed"
            }
            VariantManagement::OutsideKeystone => {
                has_outside = true;
                "outside_keystone"
            }
        };
        variants.push(ScannedVariantSummary {
            id: v.id.clone(),
            management: mgmt.to_owned(),
            os: v.hardware.os.clone(),
            arch: v.hardware.arch.clone(),
            reason: v.reason.clone(),
        });
    }
    ScannedBundleSummary {
        has_managed,
        has_outside,
        variants,
    }
}

/// Compute SHA-256 hex digest of bytes (re-exported for convenience).
pub fn payload_sha256(bytes: &[u8]) -> String {
    sha256_hex(bytes)
}
