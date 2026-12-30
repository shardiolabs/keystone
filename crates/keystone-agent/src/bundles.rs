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
    is_hex_pin, parse_content_manifest, sha256_hex, validate_git_ref, validate_git_url,
    validate_payload_path, verify_bundle_payload, BundleError, BundleLock, BundleManifest,
    BundleProvenance, ContentEntry, GitTransportKind, VariantManagement, VerifiedBundle,
    BUNDLE_MANIFEST_MAX_BYTES, MAX_REGISTRY_BUNDLES, MAX_TRAVERSAL_DEPTH, PAYLOAD_MAX_BYTES,
    PAYLOAD_MAX_FILES,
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
        } else if err.kind() == io::ErrorKind::NotFound {
            "not_found"
        } else if err.raw_os_error() == Some(libc::ENOTDIR) {
            "unsafe_bundle_entry"
        } else {
            "local_source_unreadable"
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

/// Result of packing or checking a local bundle directory (`keystone bundle pack`).
#[derive(Debug, Clone)]
pub struct PackedBundle {
    pub verified: VerifiedBundle,
    pub content_manifest_written: bool,
    pub file_count: usize,
    pub total_bytes: u64,
}

fn walk_local_payload(
    dir: &File,
    prefix: &str,
    depth: usize,
    skip_pack_tmp: bool,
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
        let is_pack_tmp = skip_pack_tmp
            && prefix.is_empty()
            && (name.starts_with(".content.json.tmp.") || name.starts_with(".bundle.yaml.tmp."));
        if !is_pack_tmp {
            validate_payload_path(&rel)?;
        }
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
                if is_pack_tmp {
                    return Err(BundleError::new(
                        "unsafe_bundle_entry",
                        format!("unexpected directory matching temporary manifest name: {rel}"),
                    ));
                }
                if depth >= MAX_TRAVERSAL_DEPTH {
                    return Err(BundleError::new(
                        "bundle_depth_exceeded",
                        format!(
                            "bundle directory exceeds maximum depth {MAX_TRAVERSAL_DEPTH}: {rel}"
                        ),
                    ));
                }
                let child = openat_dir(dir, &name)?;
                walk_local_payload(
                    &child,
                    &rel,
                    depth + 1,
                    skip_pack_tmp,
                    payload_files,
                    total_bytes,
                )?;
            }
            ChildKind::File => {
                if is_pack_tmp {
                    // Ignore leftover regular temporary files from an interrupted `bundle pack`.
                    continue;
                }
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

/// Generate (or with `check_only: true`, verify) `content.json` for a local
/// bundle directory and run full ADR 0045 payload verification on `bundle.yaml`,
/// embedded `engine.yaml` specs, deployments, approvals, and optional evidence.
///
/// Pure local data-only authoring operation: never runs repository code or
/// contacts the network. When `check_only` is true, nothing is written.
pub fn pack_local_bundle(root: &Path, check_only: bool) -> Result<PackedBundle, BundleError> {
    pack_local_bundle_with_cache_spec(root, check_only, None)
}

/// As [`pack_local_bundle`], additionally binding an optional top-level
/// `cache: { spec: <rel_path> }` (upgrading `bundle.yaml` to `schema_version: 2`
/// when `check_only` is false, or verifying it already matches when `check_only`
/// is true).
pub fn pack_local_bundle_with_cache_spec(
    root: &Path,
    check_only: bool,
    cache_spec_rel: Option<&str>,
) -> Result<PackedBundle, BundleError> {
    let root_dir = open_root_dir(root)?;
    let observed_head = observe_local_git_head(&root_dir);
    let mut manifest_bytes = read_regular_file_at(
        &root_dir,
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

    let mut payload_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut total_bytes: u64 = 0;
    walk_local_payload(
        &root_dir,
        "",
        1,
        !check_only,
        &mut payload_files,
        &mut total_bytes,
    )?;

    let mut manifest_needs_write = false;
    if let Some(rel) = cache_spec_rel {
        keystone_config::bundle::validate_payload_member_path(rel)?;
        let Some(cache_bytes) = payload_files.get(rel) else {
            return Err(BundleError::new(
                "invalid_bundle_cache_spec",
                format!("cache spec {rel} not found inside bundle directory"),
            ));
        };
        let cache_text = std::str::from_utf8(cache_bytes).map_err(|_| {
            BundleError::new(
                "invalid_bundle_cache_spec",
                format!("cache spec {rel} must be valid UTF-8"),
            )
        })?;
        keystone_config::cache::parse_cache_spec(cache_text).map_err(|e| {
            BundleError::new(
                "invalid_bundle_cache_spec",
                format!("cache spec {rel}: {}: {}", e.path, e.detail),
            )
        })?;
        let manifest_text = std::str::from_utf8(&manifest_bytes)
            .map_err(|_| BundleError::new("invalid_bundle", "bundle.yaml must be valid UTF-8"))?;
        let mut manifest = keystone_config::bundle::parse_manifest(manifest_text)?;
        let already_matches = manifest.schema_version
            == keystone_config::bundle::BUNDLE_SCHEMA_VERSION_V2
            && manifest.cache.as_ref().map(|c| c.spec.as_str()) == Some(rel);
        if !already_matches {
            if check_only {
                return Err(BundleError::new(
                    "invalid_bundle",
                    format!(
                        "bundle.yaml does not declare schema_version: 2 with cache.spec = {rel} (run `keystone bundle pack --cache-spec {rel}` without --check to update it)"
                    ),
                ));
            }
            manifest.schema_version = keystone_config::bundle::BUNDLE_SCHEMA_VERSION_V2;
            manifest.cache = Some(keystone_config::bundle::BundleCacheRef {
                spec: rel.to_owned(),
            });
            let manifest_val = serde_json::to_value(&manifest)
                .map_err(|e| BundleError::new("invalid_bundle", e.to_string()))?;
            let rendered = keystone_config::yaml_emit::to_block_yaml(&manifest_val);
            manifest_bytes = rendered.into_bytes();
            manifest_needs_write = true;
        }
    }

    let entries: Vec<ContentEntry> = payload_files
        .iter()
        .map(|(path, bytes)| ContentEntry {
            path: path.clone(),
            bytes: bytes.len() as u64,
            sha256: sha256_hex(bytes),
        })
        .collect();
    let generated_json = format!(
        "{}\n",
        serde_json::to_string_pretty(&entries)
            .map_err(|e| BundleError::new("invalid_content_manifest", e.to_string()))?
    );
    let generated_bytes = generated_json.as_bytes();

    let manifest_preview = std::str::from_utf8(&manifest_bytes)
        .ok()
        .and_then(|s| keystone_config::bundle::parse_manifest(s).ok());
    let attribution_repository = manifest_preview
        .and_then(|m| m.source)
        .and_then(|s| s.repository);

    if check_only {
        let existing_bytes = read_regular_file_at(
            &root_dir,
            "content.json",
            "content.json",
            BUNDLE_MANIFEST_MAX_BYTES,
            true,
        )
        .map_err(|e| {
            if e.code == "not_found" {
                BundleError::new(
                    "invalid_content_manifest",
                    "missing content.json beside bundle.yaml (run `keystone bundle pack` to generate it)",
                )
            } else {
                e
            }
        })?;
        let existing_text = std::str::from_utf8(&existing_bytes).map_err(|_| {
            BundleError::new(
                "invalid_content_manifest",
                "content.json must be valid UTF-8",
            )
        })?;
        let existing_entries = parse_content_manifest(existing_text)?;
        if existing_entries != entries {
            return Err(BundleError::new(
                "bundle_content_mismatch",
                "content.json is out of date with the directory contents (run `keystone bundle pack` to update it)",
            ));
        }
        let verified =
            verify_bundle_payload(&manifest_bytes, &existing_bytes, &payload_files, |digest| {
                BundleProvenance::Local {
                    content_digest: digest,
                    attribution_repository,
                    observed_git_head: observed_head,
                    observed_git_dirty: None,
                }
            })?;
        return Ok(PackedBundle {
            file_count: payload_files.len(),
            total_bytes,
            content_manifest_written: false,
            verified,
        });
    }

    // Verify everything BEFORE writing bundle.yaml or content.json so invalid
    // bundles never leave a half-packed manifest behind.
    let verified =
        verify_bundle_payload(&manifest_bytes, generated_bytes, &payload_files, |digest| {
            BundleProvenance::Local {
                content_digest: digest,
                attribution_repository,
                observed_git_head: observed_head,
                observed_git_dirty: None,
            }
        })?;

    // Stage both temporary files (and verify destination non-symlink/regular-file
    // invariants) BEFORE committing any rename. Then commit `content.json` before
    // `bundle.yaml` so an interruption between renames never leaves a v2 manifest
    // paired with a stale `content.json`.
    let staged_content = stage_write_in_dir(&root_dir, "content.json", generated_bytes)?;
    let staged_manifest = if manifest_needs_write {
        match stage_write_in_dir(&root_dir, "bundle.yaml", &manifest_bytes) {
            Ok(staged) => Some(staged),
            Err(err) => {
                staged_content.abort(&root_dir);
                return Err(err);
            }
        }
    } else {
        None
    };

    if let Err(err) = staged_content.commit(&root_dir) {
        if let Some(m) = staged_manifest {
            m.abort(&root_dir);
        }
        return Err(err);
    }
    if let Some(m) = staged_manifest {
        m.commit(&root_dir)?;
    }
    let _ = root_dir.sync_all();

    Ok(PackedBundle {
        file_count: payload_files.len(),
        total_bytes,
        content_manifest_written: true,
        verified,
    })
}

struct StagedDirWrite {
    dest_name: String,
    tmp_name: String,
}

impl StagedDirWrite {
    fn commit(self, root_dir: &File) -> Result<(), BundleError> {
        let dest_cstr = CString::new(self.dest_name.as_str()).expect("valid C string");
        let tmp_cstr = CString::new(self.tmp_name.as_str()).expect("valid C string");
        // SAFETY: both descriptors are the open `root_dir` fd; both names are NUL-terminated.
        if unsafe {
            libc::renameat(
                root_dir.as_raw_fd(),
                tmp_cstr.as_ptr(),
                root_dir.as_raw_fd(),
                dest_cstr.as_ptr(),
            )
        } != 0
        {
            let err_io = io::Error::last_os_error();
            unsafe {
                libc::unlinkat(root_dir.as_raw_fd(), tmp_cstr.as_ptr(), 0);
            }
            return Err(BundleError::new(
                "snapshot_io_error",
                format!("save {}: {err_io}", self.dest_name),
            ));
        }
        Ok(())
    }

    fn abort(self, root_dir: &File) {
        if let Ok(tmp_cstr) = CString::new(self.tmp_name.as_str()) {
            unsafe {
                libc::unlinkat(root_dir.as_raw_fd(), tmp_cstr.as_ptr(), 0);
            }
        }
    }
}

/// Stage `bytes` into a new `O_EXCL | O_NOFOLLOW` temporary file inside the
/// already-opened directory descriptor `root_dir`, verifying the destination
/// is absent or a regular file (never a symlink) and preserving any existing
/// file mode bits.
fn stage_write_in_dir(
    root_dir: &File,
    dest_name: &str,
    bytes: &[u8],
) -> Result<StagedDirWrite, BundleError> {
    let dest_cstr = CString::new(dest_name).expect("valid C string");
    let mut existing_st: libc::stat = unsafe { std::mem::zeroed() };
    let preserved_mode: Option<u32> = if unsafe {
        libc::fstatat(
            root_dir.as_raw_fd(),
            dest_cstr.as_ptr(),
            &mut existing_st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == 0
    {
        if (existing_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(BundleError::new(
                "bundle_symlink_refused",
                format!("refusing to overwrite non-regular or symlinked {dest_name}"),
            ));
        }
        Some(existing_st.st_mode & 0o777)
    } else {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::NotFound {
            return Err(BundleError::new(
                "snapshot_io_error",
                format!("cannot stat {dest_name}: {err}"),
            ));
        }
        None
    };

    let tmp_name = format!(".{dest_name}.tmp.{}", ulid::Ulid::new());
    let tmp_cstr = CString::new(tmp_name.as_str()).expect("valid C string");
    let create_mode = preserved_mode.unwrap_or(0o644);
    // SAFETY: `root_dir` is an open directory fd, `tmp_cstr` is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            root_dir.as_raw_fd(),
            tmp_cstr.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            create_mode,
        )
    };
    if fd < 0 {
        return Err(BundleError::new(
            "snapshot_io_error",
            format!("stage {dest_name}: {}", io::Error::last_os_error()),
        ));
    }
    // SAFETY: `fd` is a newly opened descriptor owned by this function.
    let mut file = unsafe { File::from_raw_fd(fd) };
    if let Some(mode) = preserved_mode {
        // Restore exact existing mode bypassing process umask.
        if unsafe { libc::fchmod(file.as_raw_fd(), mode) } != 0 {
            let err_io = io::Error::last_os_error();
            drop(file);
            unsafe {
                libc::unlinkat(root_dir.as_raw_fd(), tmp_cstr.as_ptr(), 0);
            }
            return Err(BundleError::new(
                "snapshot_io_error",
                format!("preserve {dest_name} mode: {err_io}"),
            ));
        }
    }
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        unsafe {
            libc::unlinkat(root_dir.as_raw_fd(), tmp_cstr.as_ptr(), 0);
        }
        return Err(BundleError::new(
            "snapshot_io_error",
            format!("write {dest_name}: {e}"),
        ));
    }
    drop(file);
    Ok(StagedDirWrite {
        dest_name: dest_name.to_owned(),
        tmp_name,
    })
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
    walk_local_payload(root_dir, "", 1, false, &mut payload_files, &mut total_bytes)?;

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
    scan_local_registry_at(root, None)
}

/// Scan a local directory tree, optionally scoped to a safe relative
/// subdirectory beneath `root` without following symbolic links.
pub fn scan_local_registry_at(
    root: &Path,
    subpath: Option<&str>,
) -> Result<ScannedRegistry, BundleError> {
    let root_dir = open_root_dir(root)?;
    let observed_git_head = observe_local_git_head(&root_dir);
    let (scan_dir, initial_prefix) = match subpath.filter(|s| !s.is_empty() && *s != ".") {
        Some(sub) => {
            validate_payload_path(sub)?;
            let mut cur = root_dir;
            for part in sub.split('/') {
                cur = openat_dir(&cur, part)?;
            }
            (cur, sub.trim_matches('/').to_owned())
        }
        None => (root_dir, String::new()),
    };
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
            let rel_path = if prefix.is_empty() {
                ".".to_owned()
            } else {
                prefix.to_owned()
            };
            if rel_path != "." && rel_path.split('/').count() > MAX_TRAVERSAL_DEPTH {
                return Err(BundleError::new(
                    "registry_depth_exceeded",
                    format!("bundle directory exceeds depth {MAX_TRAVERSAL_DEPTH}: {rel_path}"),
                ));
            }
            let (_, verified) = read_local_bundle_from_dir(dir, observed_head.clone())?;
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
        &scan_dir,
        &initial_prefix,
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
        "http.followRedirects=false",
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
    use std::os::unix::process::CommandExt;
    // Never inherit the process working directory (an enclosing repo's `.git/config`
    // must never apply to isolated Git invocations).
    cmd.current_dir(cwd.unwrap_or_else(|| Path::new("/")));
    // Place Git and any remote helper children in their own process group so a
    // timeout can terminate the entire group cleanly.
    cmd.process_group(0);
    let mut child = cmd
        .spawn()
        .map_err(|e| BundleError::new("git_unavailable", format!("failed to run git: {e}")))?;
    let pid = child.id();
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
            if let Ok(pgid) = i32::try_from(pid) {
                if pgid > 1 {
                    // SAFETY: child was spawned with process_group(0), so -pgid targets only its group.
                    unsafe { libc::kill(-pgid, libc::SIGKILL) };
                }
            }
            let _ = child.kill();
            let _ = child.wait();
            let _ = out_handle.join();
            let _ = err_handle.join();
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
        } else if is_private_or_local_ip(*ip)
            && !ssh_origin_mirror_allowed(hostname, port, &policy.allowed_mirror_origins)
        {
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

fn ssh_origin_mirror_allowed(hostname: &str, port: u16, mirrors: &[String]) -> bool {
    mirrors.iter().any(|m| {
        reqwest::Url::parse(m).ok().is_some_and(|u| {
            u.scheme() == "ssh"
                && u.host_str()
                    .is_some_and(|h| h.eq_ignore_ascii_case(hostname))
                && u.port_or_known_default().unwrap_or(22) == port
        })
    })
}

fn is_private_or_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_multicast()
                || a == 0 // 0.0.0.0/8 ("this network")
                || (a == 100 && (64..=127).contains(&b)) // CGNAT 100.64.0.0/10
                || (a == 192 && b == 0 && (c == 0 || c == 2)) // IETF/TEST-NET-1
                || (a == 198 && (b == 18 || b == 19)) // benchmarking 198.18.0.0/15
                || (a == 198 && b == 51 && c == 100) // TEST-NET-2
                || (a == 203 && b == 0 && c == 113) // TEST-NET-3
                || a >= 240 // reserved 240.0.0.0/4
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (seg[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
                || (seg[0] & 0xffc0) == 0xfec0 // deprecated site-local fec0::/10
                || (seg[0] == 0x0064 && seg[1] == 0xff9b) // NAT64 64:ff9b::/96
                || seg[0] == 0x2002 // 6to4 2002::/16
                || (seg[0] == 0x2001 && seg[1] == 0x0db8) // documentation 2001:db8::/32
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
    subpath: Option<&str>,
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
        "-c".to_owned(),
        "fetch.unpackLimit=1".to_owned(),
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

    // Enforce bounded fetched pack/object storage (64 MiB cap).
    let fetched_bytes = bounded_dir_bytes(&repo.path, 64 * 1024 * 1024)?;
    if fetched_bytes > 64 * 1024 * 1024 {
        return Err(BundleError::new(
            "bundle_payload_too_large",
            "fetched Git repository objects exceed 64 MiB bound",
        ));
    }

    // Verify the resolved 40-hex OID is genuinely a commit object (not a blob or tree).
    let type_args = vec!["cat-file".to_owned(), "-t".to_owned(), commit.to_owned()];
    let obj_type = run_git_bounded(
        isolated_git_cmd(&git_bin, None, &type_args),
        Some(&repo.path),
        64,
    )?;
    if std::str::from_utf8(&obj_type).map(str::trim) != Ok("commit") {
        return Err(BundleError::new(
            "invalid_git_ref",
            "resolved Git object is not a commit",
        ));
    }

    let scoped = subpath.filter(|s| !s.is_empty() && *s != ".");
    if let Some(sub) = scoped {
        validate_payload_path(sub)?;
        let tree_spec = format!("{commit}:{sub}");
        let tree_type_args = vec!["cat-file".to_owned(), "-t".to_owned(), tree_spec];
        let tree_type = run_git_bounded(
            isolated_git_cmd(&git_bin, None, &tree_type_args),
            Some(&repo.path),
            64,
        )
        .map_err(|e| {
            if matches!(e.code, "git_timeout" | "git_unavailable") {
                e
            } else {
                BundleError::new(
                    "bundle_not_found",
                    format!("subpath {sub} not found in Git commit {commit}"),
                )
            }
        })?;
        if std::str::from_utf8(&tree_type).map(str::trim) != Ok("tree") {
            return Err(BundleError::new(
                "bundle_not_found",
                format!("subpath {sub} is not a directory in Git commit {commit}"),
            ));
        }
    }

    let mut ls_args = vec![
        "ls-tree".to_owned(),
        "-r".to_owned(),
        "-l".to_owned(),
        "-z".to_owned(),
        commit.to_owned(),
    ];
    if let Some(sub) = scoped {
        ls_args.push("--".to_owned());
        ls_args.push(sub.to_owned());
    }
    let raw = run_git_bounded(
        isolated_git_cmd(&git_bin, None, &ls_args),
        Some(&repo.path),
        8 * 1024 * 1024,
    )?;
    let objects = parse_ls_tree_z(&raw)?;
    Ok((repo, objects))
}

fn bounded_dir_bytes(root: &Path, limit: u64) -> Result<u64, BundleError> {
    let mut total: u64 = 0;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = fs::read_dir(&dir)
            .map_err(|e| BundleError::new("git_failed", format!("inspect fetched repo: {e}")))?;
        for entry in entries {
            let entry = entry.map_err(|e| BundleError::new("git_failed", e.to_string()))?;
            let meta = entry
                .metadata()
                .map_err(|e| BundleError::new("git_failed", e.to_string()))?;
            if meta.is_dir() {
                stack.push(entry.path());
            } else {
                total = total.saturating_add(meta.len());
                if total > limit {
                    return Ok(total);
                }
            }
        }
    }
    Ok(total)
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
    let scoped = (!subdir.is_empty() && subdir != ".").then_some(subdir);
    let (repo, objects) = fetch_commit_objects(url, pinned_commit, scoped, policy)?;
    extract_git_bundle_from_objects(&git_bin, &repo.path, url, pinned_commit, subdir, &objects)
}

/// Scan a Git repository at a resolved (or pinned) commit for all bundles marked
/// by `bundle.yaml` without ever checking out a working tree.
pub fn scan_git_registry(
    url: &str,
    reference: Option<&str>,
    policy: &GitFetchPolicy,
) -> Result<ScannedRegistry, BundleError> {
    scan_git_registry_at(url, reference, None, policy)
}

/// Scan a Git repository at a resolved (or pinned) commit, optionally scoped
/// to a safe relative subdirectory `subpath`, without checking out a working tree.
pub fn scan_git_registry_at(
    url: &str,
    reference: Option<&str>,
    subpath: Option<&str>,
    policy: &GitFetchPolicy,
) -> Result<ScannedRegistry, BundleError> {
    let scoped = subpath.filter(|s| !s.is_empty() && *s != ".");
    if let Some(sub) = scoped {
        validate_payload_path(sub)?;
    }
    let commit = resolve_git_commit(url, reference, policy)?;
    let git_bin = trusted_git_binary(policy);
    let (repo, objects) = fetch_commit_objects(url, &commit, scoped, policy)?;
    scan_git_objects(&git_bin, &repo.path, url, &commit, scoped, &objects)
}

fn scan_git_objects(
    git_bin: &Path,
    repo_dir: &Path,
    url: &str,
    commit: &str,
    subpath: Option<&str>,
    objects: &[GitTreeObject],
) -> Result<ScannedRegistry, BundleError> {
    let prefix = match subpath.filter(|s| !s.is_empty() && *s != ".") {
        Some(sub) => format!("{}/", sub.trim_matches('/')),
        None => String::new(),
    };
    let mut bundle_dirs: Vec<String> = Vec::new();
    for obj in objects {
        let rel = if prefix.is_empty() {
            obj.path.as_str()
        } else if let Some(stripped) = obj.path.strip_prefix(&prefix) {
            stripped
        } else {
            continue;
        };
        if rel == "bundle.yaml" {
            let full_dir = prefix.trim_end_matches('/').to_owned();
            if !full_dir.is_empty() && full_dir.split('/').count() > MAX_TRAVERSAL_DEPTH {
                return Err(BundleError::new(
                    "registry_depth_exceeded",
                    format!("bundle directory exceeds depth {MAX_TRAVERSAL_DEPTH}: {full_dir}"),
                ));
            }
            bundle_dirs.push(full_dir);
        } else if let Some(dir) = rel.strip_suffix("/bundle.yaml") {
            let full_dir = if prefix.is_empty() {
                dir.to_owned()
            } else {
                format!("{prefix}{dir}")
            };
            if full_dir.split('/').count() > MAX_TRAVERSAL_DEPTH {
                return Err(BundleError::new(
                    "registry_depth_exceeded",
                    format!("bundle directory exceeds depth {MAX_TRAVERSAL_DEPTH}: {full_dir}"),
                ));
            }
            bundle_dirs.push(full_dir);
        }
    }
    bundle_dirs.sort();
    bundle_dirs.dedup();
    // Match local registry discovery semantics: do not descend into nested
    // bundle directories beneath an already-discovered bundle root.
    let mut top_bundle_dirs: Vec<String> = Vec::new();
    for dir in bundle_dirs {
        let nested_under_existing = top_bundle_dirs
            .iter()
            .any(|parent| parent.is_empty() || dir.starts_with(&format!("{parent}/")));
        if !nested_under_existing {
            top_bundle_dirs.push(dir);
        }
    }
    // Enforce subtree traversal depth on non-bundle objects; objects inside a
    // discovered bundle root are depth-checked relative to that bundle root
    // during extraction (matching local registry discovery semantics).
    for obj in objects {
        let rel = if prefix.is_empty() {
            obj.path.as_str()
        } else if let Some(stripped) = obj.path.strip_prefix(&prefix) {
            stripped
        } else {
            continue;
        };
        let inside_bundle = top_bundle_dirs
            .iter()
            .any(|dir| dir.is_empty() || obj.path.starts_with(&format!("{dir}/")));
        if !inside_bundle && rel.split('/').count() > MAX_TRAVERSAL_DEPTH + 1 {
            return Err(BundleError::new(
                "registry_depth_exceeded",
                format!(
                    "Git registry contains path exceeding traversal depth {MAX_TRAVERSAL_DEPTH}: {}",
                    obj.path
                ),
            ));
        }
    }
    if top_bundle_dirs.len() > MAX_REGISTRY_BUNDLES {
        return Err(BundleError::new(
            "registry_limit_exceeded",
            format!("Git registry exceeds maximum of {MAX_REGISTRY_BUNDLES} bundles"),
        ));
    }

    let mut bundles = Vec::with_capacity(top_bundle_dirs.len());
    let mut seen_ids: BTreeMap<String, String> = BTreeMap::new();
    for dir in top_bundle_dirs {
        let (_, verified) =
            extract_git_bundle_from_objects(git_bin, repo_dir, url, commit, &dir, objects)?;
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
        pinned_commit: Some(commit.to_owned()),
        observed_git_head: None,
        observed_git_dirty: None,
        bundles,
    })
}

// ---------------------------------------------------------------------------
// Owner-protected immutable snapshot storage (`0700` dirs, `0600` files)
// ---------------------------------------------------------------------------

/// Ensure `base/<rel>` exists as real owner-only (`0700`) directories,
/// refusing any symbolic link component beneath `base`.
fn ensure_private_dir_under(base: &Path, rel: &Path) -> Result<PathBuf, BundleError> {
    let base_meta = fs::symlink_metadata(base)
        .map_err(|e| BundleError::new("snapshot_io_error", format!("state root: {e}")))?;
    if base_meta.file_type().is_symlink() || !base_meta.file_type().is_dir() {
        return Err(BundleError::new(
            "bundle_symlink_refused",
            "state root cannot be a symbolic link or non-directory",
        ));
    }
    let mut cur = base.to_path_buf();
    for comp in rel.components() {
        let std::path::Component::Normal(part) = comp else {
            return Err(BundleError::new(
                "unsafe_bundle_path",
                "snapshot path contains non-normal component",
            ));
        };
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(BundleError::new(
                        "bundle_symlink_refused",
                        format!(
                            "refusing to traverse symlink inside snapshot storage: {}",
                            cur.display()
                        ),
                    ));
                }
                if !meta.file_type().is_dir() {
                    return Err(BundleError::new(
                        "snapshot_io_error",
                        format!("expected directory in snapshot storage: {}", cur.display()),
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&cur)
                    .map_err(|e| BundleError::new("snapshot_io_error", e.to_string()))?;
            }
            Err(e) => return Err(BundleError::new("snapshot_io_error", e.to_string())),
        }
        fs::set_permissions(&cur, fs::Permissions::from_mode(0o700))
            .map_err(|e| BundleError::new("snapshot_io_error", e.to_string()))?;
    }
    Ok(cur)
}

fn write_private_file_under(root: &Path, rel: &str, bytes: &[u8]) -> Result<(), BundleError> {
    if let Some(parent) = Path::new(rel)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        ensure_private_dir_under(root, parent)?;
    }
    let path = root.join(rel);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .map_err(|e| BundleError::new("snapshot_io_error", e.to_string()))?;
    f.write_all(bytes)
        .map_err(|e| BundleError::new("snapshot_io_error", e.to_string()))?;
    f.sync_all()
        .map_err(|e| BundleError::new("snapshot_io_error", e.to_string()))?;
    Ok(())
}

const STALE_STAGING_MAX_AGE: Duration = Duration::from_secs(60 * 60);

fn sweep_stale_staging_dirs(snapshots_root: &Path) {
    let Ok(entries) = fs::read_dir(snapshots_root) else {
        return;
    };
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with(".staging-") {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(entry.path()) {
            if !meta.file_type().is_symlink() && meta.file_type().is_dir() {
                // Only sweep staging directories older than 1 hour so concurrent
                // imports never remove an active sibling's staging directory.
                let is_stale = meta
                    .modified()
                    .ok()
                    .and_then(|mtime| now.duration_since(mtime).ok())
                    .is_some_and(|age| age >= STALE_STAGING_MAX_AGE);
                if is_stale {
                    let _ = fs::remove_dir_all(entry.path());
                }
            }
        }
    }
}

/// Classify corruption errors that `write_immutable_snapshot` may safely
/// recover from by replacing an existing content snapshot atomically.
///
/// Symlink/hardlink/type-substitution refusals (`bundle_symlink_refused`,
/// `bundle_hardlink_refused`, `unsafe_bundle_entry`) and transient/permission
/// I/O errors (`snapshot_io_error`, `local_source_unreadable`) stay fail-closed
/// so tampering or transient I/O faults never silently delete state.
fn is_recoverable_snapshot_corruption(err: &BundleError) -> bool {
    matches!(
        err.code,
        "bundle_snapshot_corrupt"
            | "bundle_content_mismatch"
            | "not_found"
            | "invalid_bundle"
            | "invalid_content_manifest"
            | "bundle_manifest_too_large"
            | "bundle_payload_too_large"
            | "bundle_payload_too_many_files"
    )
}

fn map_snapshot_open_err(err: BundleError, context: String) -> BundleError {
    if matches!(
        err.code,
        "not_found" | "unsafe_bundle_entry" | "bundle_symlink_refused"
    ) {
        BundleError::new("bundle_snapshot_corrupt", context)
    } else {
        BundleError::new("snapshot_io_error", format!("{context}: {}", err.message))
    }
}

/// Verify `staged` bytes and persist them atomically into an immutable
/// owner-protected content snapshot directory under
/// `<state_dir>/bundles/snapshots/<hex>`.
///
/// The snapshot directory stores ONLY verified content (`bundle.yaml`,
/// `content.json`, and payload files). Import provenance stays per-import in
/// the lock record so importing identical content from a second source never
/// inherits the first import's provenance (ADR 0045 §1 / ADR 0044 §3).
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
    let snapshots_root = ensure_private_dir_under(state_dir, Path::new("bundles/snapshots"))?;
    sweep_stale_staging_dirs(&snapshots_root);
    let final_dir = snapshots_root.join(hex_digest);

    // If an existing content snapshot is present, verify it; only remove and
    // replace atomically when verification proves corruption (content/missing/
    // invalid/unsafe-entry errors), never on transient I/O errors that could
    // disrupt another live reader.
    let existing_valid = if fs::symlink_metadata(&final_dir).is_ok() {
        match verify_and_read_snapshot(
            state_dir,
            &snapshot_rel,
            &verified.lock.bundle_digest,
            &verified.lock.source,
        ) {
            Ok(_) => true,
            Err(err) if is_recoverable_snapshot_corruption(&err) => {
                let _ = remove_snapshot_dir(state_dir, &snapshot_rel);
                false
            }
            Err(err) => return Err(err),
        }
    } else {
        false
    };

    if !existing_valid {
        let staging_name = format!(".staging-{}", ulid::Ulid::new());
        let staging_dir = ensure_private_dir_under(&snapshots_root, Path::new(&staging_name))?;
        let write_result = (|| -> Result<(), BundleError> {
            write_private_file_under(&staging_dir, "bundle.yaml", &staged.manifest_bytes)?;
            write_private_file_under(&staging_dir, "content.json", &staged.content_manifest_bytes)?;
            for (rel, bytes) in &staged.payload_files {
                validate_payload_path(rel)?;
                write_private_file_under(&staging_dir, rel, bytes)?;
            }
            Ok(())
        })();
        if let Err(e) = write_result {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(e);
        }
        if let Err(e) = fs::rename(&staging_dir, &final_dir) {
            let _ = fs::remove_dir_all(&staging_dir);
            if fs::symlink_metadata(&final_dir).is_err() {
                return Err(BundleError::new("snapshot_io_error", e.to_string()));
            }
        }
    }

    // Re-read and verify the persisted snapshot on disk using THIS import's provenance.
    verify_and_read_snapshot(
        state_dir,
        &snapshot_rel,
        &verified.lock.bundle_digest,
        &verified.lock.source,
    )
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
/// file, and verify its digest equals `expected_bundle_digest` while preserving
/// the caller's authoritative per-import `provenance`.
pub fn verify_and_read_snapshot(
    state_dir: &Path,
    snapshot_rel: &str,
    expected_bundle_digest: &str,
    provenance: &BundleProvenance,
) -> Result<RetainedSnapshot, BundleError> {
    let hex = validate_snapshot_rel(snapshot_rel)?;
    // Walk `bundles` -> `snapshots` -> `<hex>` with O_NOFOLLOW at every component.
    // A missing/unreadable state directory is an I/O error (`snapshot_io_error`);
    // missing or non-directory snapshot entries under `state_dir` are
    // `bundle_snapshot_corrupt` while EACCES/EIO stay `snapshot_io_error`.
    let state_fd = open_root_dir(state_dir).map_err(|e| {
        if e.code == "bundle_symlink_refused" {
            BundleError::new(
                "bundle_snapshot_corrupt",
                "state directory is a symlink and cannot safely host snapshots",
            )
        } else {
            BundleError::new(
                "snapshot_io_error",
                format!("state directory is unavailable: {}", e.message),
            )
        }
    })?;
    let bundles_fd = openat_dir(&state_fd, "bundles").map_err(|e| {
        map_snapshot_open_err(
            e,
            format!("retained bundle snapshot is unavailable: {snapshot_rel}"),
        )
    })?;
    let snapshots_fd = openat_dir(&bundles_fd, "snapshots").map_err(|e| {
        map_snapshot_open_err(
            e,
            format!("retained bundle snapshot is unavailable: {snapshot_rel}"),
        )
    })?;
    let root_dir = openat_dir(&snapshots_fd, hex).map_err(|e| {
        map_snapshot_open_err(
            e,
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
            if prefix.is_empty() && (name == "bundle.yaml" || name == "content.json") {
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
        |_| provenance.clone(),
    )?;
    if verified.lock.bundle_digest != expected_bundle_digest {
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

#[cfg(test)]
mod git_and_ip_unit_tests {
    use super::*;
    use std::str::FromStr;

    // T80 / I7: parse_ls_tree_z accepts regular blobs and refuses symlinks (120000) and submodules (160000).
    #[test]
    fn ls_tree_parser_accepts_blobs_and_rejects_symlinks_and_submodules() {
        let oid = "a".repeat(40);
        let ok =
            format!("100644 blob {oid}      12\tbundle.yaml\0100755 blob {oid}       4\trun.txt\0");
        let parsed = parse_ls_tree_z(ok.as_bytes()).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].path, "bundle.yaml");
        assert_eq!(parsed[0].size, 12);

        let symlink = format!("120000 blob {oid}      10\tescape\0");
        assert_eq!(
            parse_ls_tree_z(symlink.as_bytes()).unwrap_err().code,
            "bundle_symlink_refused"
        );

        let submodule = format!("160000 commit {oid}       -\tsubmod\0");
        assert_eq!(
            parse_ls_tree_z(submodule.as_bytes()).unwrap_err().code,
            "unsafe_bundle_entry"
        );
    }

    // T80 / M4: private/special IP screening covers 0.0.0.0/8, multicast, NAT64, 6to4, site-local, mapped v4.
    #[test]
    fn ssh_private_ip_screening_covers_reserved_and_transition_ranges() {
        for blocked in [
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "fec0::1",
            "64:ff9b::1.2.3.4",
            "2002:c000:0201::1",
            "2001:db8::1",
            "ff02::1",
            "::ffff:127.0.0.1",
        ] {
            let ip = IpAddr::from_str(blocked).unwrap();
            assert!(is_private_or_local_ip(ip), "expected blocked IP {blocked}");
        }
        for public in ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"] {
            let ip = IpAddr::from_str(public).unwrap();
            assert!(!is_private_or_local_ip(ip), "expected public IP {public}");
        }
    }

    // T80, T81 / I7: real Git object reading via ls-tree + cat-file without working-tree checkout.
    #[test]
    fn real_git_bare_object_extraction_and_registry_scan_without_checkout() {
        let tmp = tempfile::tempdir().unwrap();
        let work = tmp.path().join("work");
        fs::create_dir_all(&work).unwrap();
        let run = |dir: &Path, args: &[&str]| {
            let status = Command::new("git")
                .current_dir(dir)
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.org")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.org")
                .args(args)
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?} failed");
        };
        run(&work, &["init", "-q"]);
        let bdir = work.join("recipes/small");
        fs::create_dir_all(&bdir).unwrap();
        let engine_yaml = "schema_version: 1\nkind: engine_install\nengine: vllm\nplatform: {os: linux, arch: x86_64}\npython: {version: \"3.12.12\"}\npackage: {name: vllm, version: \"0.35.0\", index: primary}\npackage_indexes:\n  - {id: primary, url: \"https://pypi.org/simple\"}\ninstall: {mode: standard}\nbuild:\n  backend: python_wheel\n  limits: {memory: 8GiB, swap: 0GiB, cpus: 2, timeout: 30m, disk: 16GiB}\n";
        let dep_yaml = "name: small\nengine: vllm\nmodel: {hf: \"Qwen/Qwen3-4B@1cfa9a7208912126459214e8b04321603b3df60c\"}\n";
        let license = "Apache-2.0\n";
        let content_json = serde_json::json!([
            {"path": "LICENSE", "bytes": license.len(), "sha256": sha256_hex(license.as_bytes())},
            {"path": "deployment.yaml", "bytes": dep_yaml.len(), "sha256": sha256_hex(dep_yaml.as_bytes())},
            {"path": "engine.yaml", "bytes": engine_yaml.len(), "sha256": sha256_hex(engine_yaml.as_bytes())},
        ])
        .to_string();
        let manifest = "schema_version: 1\nkind: bundle\nid: example/small\npublisher: example\ndescription: Git test\nlicense: {bundle: Apache-2.0, model: Apache-2.0, notices: [LICENSE]}\ncontent_manifest: content.json\nengine: {spec: engine.yaml}\nvariants:\n  - id: x86\n    hardware: {os: linux, arch: x86_64}\n    deployment: deployment.yaml\n    management: managed\n";
        fs::write(bdir.join("bundle.yaml"), manifest).unwrap();
        fs::write(bdir.join("content.json"), content_json).unwrap();
        fs::write(bdir.join("LICENSE"), license).unwrap();
        fs::write(bdir.join("deployment.yaml"), dep_yaml).unwrap();
        fs::write(bdir.join("engine.yaml"), engine_yaml).unwrap();
        run(&work, &["add", "."]);
        run(&work, &["commit", "-q", "-m", "initial"]);

        let commit = String::from_utf8(
            Command::new("git")
                .current_dir(&work)
                .args(["rev-parse", "HEAD"])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_owned();

        // Clone into a bare repo and run ls-tree + scan_git_objects directly (no checkout!).
        let bare = tmp.path().join("bare.git");
        run(
            tmp.path(),
            &[
                "clone",
                "--bare",
                "-q",
                work.to_str().unwrap(),
                bare.to_str().unwrap(),
            ],
        );
        let git_bin = trusted_git_binary(&GitFetchPolicy::default());
        let ls_args = vec![
            "ls-tree".to_owned(),
            "-r".to_owned(),
            "-l".to_owned(),
            "-z".to_owned(),
            commit.clone(),
        ];
        let raw = run_git_bounded(
            isolated_git_cmd(&git_bin, None, &ls_args),
            Some(&bare),
            8 * 1024 * 1024,
        )
        .unwrap();
        let objects = parse_ls_tree_z(&raw).unwrap();
        let scanned = scan_git_objects(
            &git_bin,
            &bare,
            "https://example.org/recipes.git",
            &commit,
            None,
            &objects,
        )
        .unwrap();
        assert_eq!(scanned.pinned_commit.as_deref(), Some(commit.as_str()));
        assert_eq!(scanned.bundles.len(), 1);
        assert_eq!(scanned.bundles[0].id, "example/small");
        assert_eq!(scanned.bundles[0].relative_path, "recipes/small");
        assert!(
            !bare.join("recipes").exists(),
            "must never check out a working tree"
        );

        // Scoped scan under `recipes` also preserves full repo-relative paths.
        let scoped = scan_git_objects(
            &git_bin,
            &bare,
            "https://example.org/recipes.git",
            &commit,
            Some("recipes"),
            &objects,
        )
        .unwrap();
        assert_eq!(scoped.bundles.len(), 1);
        assert_eq!(scoped.bundles[0].id, "example/small");
        assert_eq!(scoped.bundles[0].relative_path, "recipes/small");

        // Local scoped registry scan ignores unrelated symlinks and depth > 8
        // directories outside the requested subpath.
        let deep = work.join("comparisons/a/b/c/d/e/f/g/h/i");
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join("deep.json"), b"{}").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("deep.json", work.join("comparisons/link")).unwrap();
        assert!(scan_local_registry(&work).is_err());
        let local_scoped = scan_local_registry_at(&work, Some("recipes")).unwrap();
        assert_eq!(local_scoped.bundles.len(), 1);
        assert_eq!(local_scoped.bundles[0].id, "example/small");
    }
}
