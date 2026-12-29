//! ADR 0060 §1: artifact-only cache installation.
//!
//! Strictly distinct from `engine_install`: zero build scripts, zero `pip`,
//! zero `cmake`, zero patches. Downloads SHA-256-pinned daemon and pure-Python
//! connector artifacts over HTTPS (reusing `engine_install::HttpInputs`
//! DNS-pinned private-IP/SSRF refusal), verifies exact byte size and SHA-256
//! before unpacking, strips standard wheel metadata while rejecting entry-point
//! hooks, native extensions (`.so`/`.pyd`), `.pth`, symlinks, and unexpected
//! top-level modules, writes an `install_receipt.json`, and verifies the
//! resulting prefix with `keystone_config::cache::measure_cache_prefix`.

use crate::engine_install::{archive, safe_fs::Directory, HttpInputs, InputProvider};
use crate::host_admin::{confirmation_digest, error, HostAdminError};
use flate2::read::DeflateDecoder;
use keystone_config::cache::{
    measure_cache_prefix, CacheArtifact, CacheAttachmentMode, CacheBackend, CacheInstallReceipt,
    CacheSpec, MAX_CACHE_ARTIFACT_BYTES,
};

const ALLOWED_SHARDIOKV_PACKAGES: &[&str] = &["shardiokv_vllm", "shardiokv_sglang"];
use keystone_config::effective::DeploymentApi;
use keystone_config::engine_policy::Engine;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

/// Confirmation domain for standalone `keystone cache install <spec.yaml>`.
pub const CACHE_INSTALL_CONFIRM_DOMAIN: &str = "keystone-cache-install-v1";
/// Confirmation domain for `keystone cache install --bundle <id>` (ADR 0060 §4).
pub const BUNDLE_CACHE_INSTALL_CONFIRM_DOMAIN: &str = "keystone-bundle-cache-install-v1";

/// Persisted receipt written to `<prefix>/install_receipt.json` on install.
pub const INSTALL_RECEIPT_FILE: &str = "install_receipt.json";

const MAX_DAEMON_EXTRACTED_BYTES: u64 = 256 * 1024 * 1024;
const MAX_CONNECTOR_EXTRACTED_BYTES: u64 = 32 * 1024 * 1024;
const MAX_CONNECTOR_FILES: usize = 1024;
const MAX_ZIP_ENTRIES: usize = 4096;
const MAX_ZIP_DECOMPRESSION_RATIO: u64 = 64;
const ZIP_RATIO_FLOOR_BYTES: u64 = 1024 * 1024;

/// On-disk receipt stored inside an installed cache prefix so `keystone cache add`
/// can bind `install_receipt.spec_digest` and capabilities without guessing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefixInstallReceipt {
    pub schema_version: u32,
    pub spec_digest: String,
    pub kind: CacheBackend,
    pub version: String,
    pub attachment_mode: CacheAttachmentMode,
    pub supported_engines: Vec<Engine>,
    pub supported_apis: Vec<DeploymentApi>,
    pub supports_memory_only_zdr: bool,
    pub daemon_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connector_sha256: Option<String>,
    pub installed_at_ms: i64,
}

/// Preview produced before downloading anything.
#[derive(Debug, Clone)]
pub struct CacheInstallPreview {
    pub spec_digest: String,
    pub confirmation_digest: String,
    pub prefix: PathBuf,
    pub spec: CacheSpec,
}

/// Verified on-disk output of an artifact-only cache installation.
#[derive(Debug, Clone)]
pub struct InstalledCache {
    pub prefix: PathBuf,
    pub daemon_bin: PathBuf,
    pub connector_dir: Option<PathBuf>,
    pub spec_digest: String,
    pub build_fingerprint: String,
    pub kind: CacheBackend,
    pub version: String,
    pub attachment_mode: CacheAttachmentMode,
    pub supported_engines: Vec<Engine>,
    pub supported_apis: Vec<DeploymentApi>,
    pub supports_memory_only_zdr: bool,
}

/// Current Linux architecture string matching `CachePlatform.arch`.
pub fn current_arch() -> &'static str {
    std::env::consts::ARCH
}

/// Default prefix directory for a named cache installation under `state_dir`.
pub fn cache_prefix_dir(state_dir: &Path, name: &str) -> PathBuf {
    let base = fs::canonicalize(state_dir).unwrap_or_else(|_| state_dir.to_path_buf());
    base.join("caches").join(name)
}

/// Default profile name derived from a `CacheSpec` when `--name` is omitted.
pub fn default_profile_name(spec: &CacheSpec) -> String {
    let sanitized: String = spec
        .version
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = sanitized.trim_matches(['-', '_']);
    let base = if trimmed.is_empty() {
        spec.cache.as_str().to_owned()
    } else {
        format!("{}-{trimmed}", spec.cache.as_str())
    };
    base.chars().take(64).collect()
}

/// Domain-separated confirmation digest for an artifact-only cache install.
pub fn cache_install_confirmation_digest(
    domain: &str,
    spec: &CacheSpec,
    spec_digest: &str,
    prefix: &Path,
) -> String {
    confirmation_digest(
        domain,
        &json!({
            "spec_digest": spec_digest,
            "cache": spec.cache.as_str(),
            "version": spec.version,
            "platform": { "os": spec.platform.os, "arch": spec.platform.arch },
            "attachment_mode": spec.attachment_mode.as_str(),
            "daemon_archive": {
                "url": spec.daemon_archive.url,
                "sha256": spec.daemon_archive.sha256,
                "bytes": spec.daemon_archive.bytes,
            },
            "connector_artifact": spec.connector_artifact.as_ref().map(|c| json!({
                "url": c.url,
                "sha256": c.sha256,
                "bytes": c.bytes,
            })),
            "prefix": prefix.display().to_string(),
        }),
    )
}

/// Validate `spec` against this host's platform and Phase 1 support and build a
/// confirmation preview without touching the network or writing to disk.
pub fn preview_cache_install(
    spec: &CacheSpec,
    state_dir: &Path,
    name: &str,
    domain: &str,
) -> Result<CacheInstallPreview, HostAdminError> {
    spec.validate()
        .map_err(|e| error("invalid_config", format!("{}: {}", e.path, e.detail)))?;
    if !keystone_config::registration::valid_profile_name(name) {
        return Err(error(
            "invalid_config",
            "cache profile names must be 1..=64 lowercase ASCII letters, digits, `-`, or `_`, starting with a letter or digit",
        ));
    }
    if spec.platform.os != "linux" || spec.platform.arch != current_arch() {
        return Err(error(
            "unsupported_combination",
            format!(
                "cache spec targets {}/{}, but this host is linux/{}",
                spec.platform.os,
                spec.platform.arch,
                current_arch()
            ),
        ));
    }
    if spec.attachment_mode != CacheAttachmentMode::Connector {
        return Err(error(
            "unsupported_combination",
            format!(
                "attachment_mode `{}` is not supported in Phase 1; expected `connector`",
                spec.attachment_mode.as_str()
            ),
        ));
    }
    let spec_digest = spec
        .spec_digest()
        .map_err(|e| error("invalid_config", e.detail))?;
    let prefix = cache_prefix_dir(state_dir, name);
    let confirmation_digest =
        cache_install_confirmation_digest(domain, spec, &spec_digest, &prefix);
    Ok(CacheInstallPreview {
        spec_digest,
        confirmation_digest,
        prefix,
        spec: spec.clone(),
    })
}

/// Read an optional `<prefix>/install_receipt.json` if present, rejecting
/// symlinks or malformed receipts.
pub fn read_prefix_receipt(prefix: &Path) -> Result<Option<PrefixInstallReceipt>, HostAdminError> {
    let path = prefix.join(INSTALL_RECEIPT_FILE);
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(error(
                "invalid_install_receipt",
                "install_receipt.json must not be a symlink",
            ));
        }
        Err(e) => {
            return Err(error(
                "invalid_install_receipt",
                format!("cannot read {}: {e}", path.display()),
            ));
        }
    };
    let meta = file
        .metadata()
        .map_err(|e| error("invalid_install_receipt", format!("stat receipt: {e}")))?;
    if !meta.file_type().is_file() || meta.len() > 64 * 1024 {
        return Err(error(
            "invalid_install_receipt",
            "install_receipt.json must be a regular file <= 64 KiB",
        ));
    }
    let mut bytes = Vec::new();
    file.take(64 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| error("invalid_install_receipt", format!("read receipt: {e}")))?;
    let receipt: PrefixInstallReceipt = serde_json::from_slice(&bytes).map_err(|e| {
        error(
            "invalid_install_receipt",
            format!("invalid receipt JSON: {e}"),
        )
    })?;
    let check = CacheInstallReceipt {
        spec_digest: receipt.spec_digest.clone(),
    };
    if receipt.schema_version != 1 || !check.valid() {
        return Err(error(
            "invalid_install_receipt",
            "install_receipt.json has unsupported schema_version or invalid spec_digest",
        ));
    }
    Ok(Some(receipt))
}

/// Download, SHA-256-verify, strictly unpack, and measure a cache spec using
/// the default DNS-pinned HTTPS transport (`HttpInputs`).
pub async fn install_cache(
    spec: &CacheSpec,
    state_dir: &Path,
    name: &str,
) -> Result<InstalledCache, HostAdminError> {
    let inputs = HttpInputs::new().map_err(|e| error("internal", e.to_string()))?;
    install_cache_with_provider(spec, state_dir, name, &inputs).await
}

/// As [`install_cache`], accepting an explicit [`InputProvider`] (for tests).
pub async fn install_cache_with_provider(
    spec: &CacheSpec,
    state_dir: &Path,
    name: &str,
    provider: &dyn InputProvider,
) -> Result<InstalledCache, HostAdminError> {
    let preview = preview_cache_install(spec, state_dir, name, CACHE_INSTALL_CONFIRM_DOMAIN)?;
    let caches_root = ensure_dir_0755(
        preview
            .prefix
            .parent()
            .ok_or_else(|| error("invalid_config", "invalid cache prefix path"))?,
    )?;
    let dest = caches_root.join(name);
    if fs::symlink_metadata(&dest).is_ok() {
        return Err(error(
            "profile_exists",
            format!(
                "cache prefix {} already exists; choose another --name or remove the old prefix first",
                dest.display()
            ),
        ));
    }

    let staging_name = format!(".staging-{}", ulid::Ulid::new());
    let staging = caches_root.join(&staging_name);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&staging)
        .map_err(|e| {
            error(
                "io",
                format!("create staging dir {}: {e}", staging.display()),
            )
        })?;
    // Ensure cleanup on any error before atomic rename.
    struct CleanupOnDrop(Option<PathBuf>);
    impl Drop for CleanupOnDrop {
        fn drop(&mut self) {
            if let Some(dir) = self.0.take() {
                let _ = fs::remove_dir_all(dir);
            }
        }
    }
    let mut guard = CleanupOnDrop(Some(staging.clone()));

    let downloads = staging.join("_downloads");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&downloads)
        .map_err(|e| error("io", format!("create downloads dir: {e}")))?;

    // 1. Download and verify daemon archive.
    let daemon_dl = downloads.join("daemon.archive");
    download_and_verify(&spec.daemon_archive, &daemon_dl, provider).await?;

    // 2. Download and verify connector artifact when attachment_mode == connector.
    let connector_dl = if let Some(conn) = &spec.connector_artifact {
        let path = downloads.join("connector.archive");
        download_and_verify(conn, &path, provider).await?;
        Some(path)
    } else {
        None
    };

    // 3. Unpack daemon binary & strict connector tree inside staging.
    let prefix_stage = staging.join("prefix");
    ensure_dir_0755(&prefix_stage)?;
    let bin_dir = ensure_dir_0755(&prefix_stage.join("bin"))?;
    let daemon_bin_staged = bin_dir.join(daemon_binary_name(spec.cache));
    extract_daemon_binary(
        &daemon_dl,
        daemon_binary_name(spec.cache),
        &daemon_bin_staged,
    )?;

    let connector_staged = if let Some(conn_dl) = &connector_dl {
        let conn_dir = ensure_dir_0755(&prefix_stage.join("connector"))?;
        extract_pure_python_connector(spec.cache, conn_dl, &conn_dir)?;
        Some(conn_dir)
    } else {
        None
    };

    // 4. Write install_receipt.json (mode 0644).
    let receipt = PrefixInstallReceipt {
        schema_version: 1,
        spec_digest: preview.spec_digest.clone(),
        kind: spec.cache,
        version: spec.version.clone(),
        attachment_mode: spec.attachment_mode,
        supported_engines: spec.supported_engines.clone(),
        supported_apis: spec.supported_apis.clone(),
        supports_memory_only_zdr: spec.supports_memory_only_zdr,
        daemon_sha256: spec.daemon_archive.sha256.clone(),
        connector_sha256: spec.connector_artifact.as_ref().map(|c| c.sha256.clone()),
        installed_at_ms: keystone_protocol::now_unix_ms(),
    };
    let receipt_bytes = serde_json::to_vec_pretty(&receipt)
        .map_err(|e| error("internal", format!("encode install receipt: {e}")))?;
    write_file_mode(
        &prefix_stage.join(INSTALL_RECEIPT_FILE),
        &receipt_bytes,
        0o644,
    )?;

    // 5. Move verified prefix atomically into `<state_dir>/caches/<name>` and clean staging.
    fs::set_permissions(&prefix_stage, fs::Permissions::from_mode(0o755))
        .map_err(|e| error("io", format!("chmod prefix: {e}")))?;
    fs::rename(&prefix_stage, &dest)
        .map_err(|e| error("io", format!("install prefix into {}: {e}", dest.display())))?;
    // Staging wrapper (downloads + temp unpack) can now be removed safely.
    if let Some(dir) = guard.0.take() {
        let _ = fs::remove_dir_all(dir);
    }

    // 6. Measure final installed prefix using the authoritative launch-time measurer.
    let daemon_bin = dest.join("bin").join(daemon_binary_name(spec.cache));
    let connector_dir = connector_staged.map(|_| dest.join("connector"));
    let build_fingerprint =
        match measure_cache_prefix(&daemon_bin, connector_dir.as_deref(), spec.cache) {
            Ok(fp) => fp,
            Err(e) => {
                let _ = fs::remove_dir_all(&dest);
                return Err(error("invalid_config", e.to_string()));
            }
        };

    Ok(InstalledCache {
        prefix: dest,
        daemon_bin,
        connector_dir,
        spec_digest: preview.spec_digest,
        build_fingerprint,
        kind: spec.cache,
        version: spec.version.clone(),
        attachment_mode: spec.attachment_mode,
        supported_engines: spec.supported_engines.clone(),
        supported_apis: spec.supported_apis.clone(),
        supports_memory_only_zdr: spec.supports_memory_only_zdr,
    })
}

fn daemon_binary_name(kind: CacheBackend) -> &'static str {
    match kind {
        CacheBackend::ShardioKv => "shardiokv-daemon",
    }
}

fn ensure_dir_0755(path: &Path) -> Result<PathBuf, HostAdminError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            fs::create_dir_all(parent)
                .map_err(|e| error("io", format!("create {}: {e}", parent.display())))?;
        }
    }
    match fs::DirBuilder::new().mode(0o755).create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(error("io", format!("create {}: {e}", path.display()))),
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
        .map_err(|e| error("io", format!("chmod {}: {e}", path.display())))?;
    fs::canonicalize(path).map_err(|e| error("io", format!("canonicalize {}: {e}", path.display())))
}

fn write_file_mode(path: &Path, bytes: &[u8], mode: u32) -> Result<(), HostAdminError> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| error("io", format!("create {}: {e}", path.display())))?;
    f.set_permissions(fs::Permissions::from_mode(mode))
        .map_err(|e| error("io", format!("chmod {}: {e}", path.display())))?;
    f.write_all(bytes)
        .map_err(|e| error("io", format!("write {}: {e}", path.display())))?;
    f.sync_all()
        .map_err(|e| error("io", format!("sync {}: {e}", path.display())))?;
    Ok(())
}

async fn download_and_verify(
    artifact: &CacheArtifact,
    dest: &Path,
    provider: &dyn InputProvider,
) -> Result<(), HostAdminError> {
    let limit = artifact.bytes.unwrap_or(MAX_CACHE_ARTIFACT_BYTES);
    provider
        .artifact(&artifact.url, dest, limit)
        .await
        .map_err(|e| error("download_failed", format!("{}: {e}", artifact.url)))?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dest)
        .map_err(|e| error("io", format!("open downloaded artifact: {e}")))?;
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| error("io", format!("hash downloaded artifact: {e}")))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > limit {
            return Err(error(
                "artifact_hash_mismatch",
                format!("artifact {} exceeded expected size bound", artifact.url),
            ));
        }
        hasher.update(&buf[..n]);
    }
    if let Some(expected_bytes) = artifact.bytes {
        if total != expected_bytes {
            return Err(error(
                "artifact_hash_mismatch",
                format!(
                    "artifact {} size mismatch: expected {expected_bytes} bytes, got {total}",
                    artifact.url
                ),
            ));
        }
    }
    let got = hex::encode(hasher.finalize());
    if got != artifact.sha256 {
        return Err(error(
            "artifact_hash_mismatch",
            format!(
                "artifact {} SHA-256 mismatch: expected {}, got {got}",
                artifact.url, artifact.sha256
            ),
        ));
    }
    Ok(())
}

fn is_zip_magic(path: &Path) -> Result<bool, HostAdminError> {
    let mut f = File::open(path).map_err(|e| error("io", format!("open archive: {e}")))?;
    let mut magic = [0u8; 4];
    let n = f
        .read(&mut magic)
        .map_err(|e| error("io", format!("read archive header: {e}")))?;
    Ok(n >= 4 && magic == [0x50, 0x4b, 0x03, 0x04])
}

fn extract_daemon_binary(
    archive_path: &Path,
    bin_name: &str,
    dest_bin: &Path,
) -> Result<(), HostAdminError> {
    if is_zip_magic(archive_path)? {
        let mut found: Option<Vec<u8>> = None;
        read_zip_entries(archive_path, MAX_DAEMON_EXTRACTED_BYTES, |name, data| {
            let p = Path::new(name);
            if p.file_name().and_then(|s| s.to_str()) == Some(bin_name) {
                if found.is_some() {
                    return Err(error(
                        "unsafe_archive",
                        format!("daemon archive contains multiple `{bin_name}` entries"),
                    ));
                }
                found = Some(data);
            }
            Ok(())
        })?;
        let bytes = found.ok_or_else(|| {
            error(
                "unsafe_archive",
                format!("daemon archive does not contain `{bin_name}`"),
            )
        })?;
        write_file_mode(dest_bin, &bytes, 0o755)?;
        return Ok(());
    }

    // Tar / gzip-tar via the bounded engine_install extractor.
    let parent = archive_path
        .parent()
        .ok_or_else(|| error("io", "archive has no parent directory"))?;
    let dir = Directory::open(parent).map_err(|e| error("io", e.to_string()))?;
    let rel_in = archive_path
        .file_name()
        .ok_or_else(|| error("io", "archive has no file name"))?;
    let out_rel = Path::new("daemon_out");
    archive::extract(
        &dir,
        Path::new(rel_in),
        out_rel,
        MAX_DAEMON_EXTRACTED_BYTES,
        &|| Ok(()),
    )
    .map_err(|e| {
        error(
            "unsafe_archive",
            format!("daemon archive extract failed: {e}"),
        )
    })?;

    let extracted_root = parent.join(out_rel);
    let mut matches = Vec::new();
    collect_named_files(&extracted_root, bin_name, &mut matches)?;
    if matches.len() != 1 {
        return Err(error(
            "unsafe_archive",
            format!(
                "daemon archive must contain exactly one `{bin_name}` file (found {})",
                matches.len()
            ),
        ));
    }
    let bytes = fs::read(&matches[0])
        .map_err(|e| error("io", format!("read extracted {bin_name}: {e}")))?;
    write_file_mode(dest_bin, &bytes, 0o755)?;
    Ok(())
}

fn collect_named_files(
    dir: &Path,
    target: &str,
    out: &mut Vec<PathBuf>,
) -> Result<(), HostAdminError> {
    for entry in
        fs::read_dir(dir).map_err(|e| error("io", format!("scan {}: {e}", dir.display())))?
    {
        let entry = entry.map_err(|e| error("io", format!("scan entry: {e}")))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| error("io", format!("stat {}: {e}", path.display())))?;
        if meta.file_type().is_symlink() {
            return Err(error(
                "unsafe_archive",
                "symlink found in extracted archive",
            ));
        }
        if meta.is_dir() {
            collect_named_files(&path, target, out)?;
        } else if meta.is_file() && path.file_name().and_then(|s| s.to_str()) == Some(target) {
            out.push(path);
        }
    }
    Ok(())
}

fn extract_pure_python_connector(
    kind: CacheBackend,
    archive_path: &Path,
    connector_dir: &Path,
) -> Result<(), HostAdminError> {
    let allowed: &[&str] = match kind {
        CacheBackend::ShardioKv => ALLOWED_SHARDIOKV_PACKAGES,
    };
    let mut written_files = 0usize;
    let mut written_bytes = 0u64;
    let mut seen_packages: BTreeSet<String> = BTreeSet::new();

    let mut handle_entry = |raw_name: &str, data: Vec<u8>| -> Result<(), HostAdminError> {
        let rel = validate_connector_member_path(raw_name)?;
        let Some(top) = rel.components().next().and_then(|c| match c {
            Component::Normal(os) => os.to_str(),
            _ => None,
        }) else {
            return Err(error("unsafe_connector_artifact", "empty connector entry"));
        };
        // Standard PyPI wheels carry `<pkg>-<ver>.dist-info/` metadata.
        // Strip metadata cleanly so zero `*.dist-info` directory lands in
        // `connector/`, while explicitly refusing entry-point hooks or code.
        if top.ends_with(".dist-info") {
            let file_name = rel
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            if file_name == "entry_points.txt"
                || file_name.ends_with(".pth")
                || file_name.ends_with(".py")
                || file_name.ends_with(".so")
                || file_name.ends_with(".pyd")
            {
                return Err(error(
                    "unsafe_connector_artifact",
                    format!(
                        "connector wheel carries forbidden dist-info hook or code `{raw_name}`"
                    ),
                ));
            }
            return Ok(());
        }
        if !allowed.contains(&top) {
            return Err(error(
                "unsafe_connector_artifact",
                format!(
                    "connector archive contains unapproved top-level entry `{raw_name}` (allowed: {})",
                    allowed.join(", ")
                ),
            ));
        }
        for comp in rel.components() {
            if let Component::Normal(os) = comp {
                if os.to_str() == Some("__pycache__") {
                    return Err(error(
                        "unsafe_connector_artifact",
                        format!(
                            "connector archive contains forbidden `__pycache__` entry `{raw_name}`"
                        ),
                    ));
                }
            }
        }
        let lower = raw_name.to_ascii_lowercase();
        if lower.ends_with(".so")
            || lower.ends_with(".pyd")
            || lower.ends_with(".pth")
            || lower.ends_with(".pyc")
            || lower.ends_with(".pyo")
            || lower.ends_with(".dll")
            || lower.ends_with(".dylib")
        {
            return Err(error(
                "unsafe_connector_artifact",
                format!(
                    "connector archive contains forbidden native/bytecode/pth file `{raw_name}`"
                ),
            ));
        }
        if !raw_name.ends_with(".py") {
            return Err(error(
                "unsafe_connector_artifact",
                format!("connector archive contains non-`.py` file `{raw_name}`"),
            ));
        }
        written_files += 1;
        if written_files > MAX_CONNECTOR_FILES {
            return Err(error(
                "unsafe_connector_artifact",
                format!("connector archive exceeds {MAX_CONNECTOR_FILES} files"),
            ));
        }
        written_bytes = written_bytes.saturating_add(data.len() as u64);
        if written_bytes > MAX_CONNECTOR_EXTRACTED_BYTES {
            return Err(error(
                "unsafe_connector_artifact",
                format!("connector archive exceeds {MAX_CONNECTOR_EXTRACTED_BYTES} bytes"),
            ));
        }
        let dest = connector_dir.join(&rel);
        if let Some(parent) = dest.parent() {
            ensure_dir_tree_0755(connector_dir, parent)?;
        }
        write_file_mode(&dest, &data, 0o644)?;
        seen_packages.insert(top.to_owned());
        Ok(())
    };

    if is_zip_magic(archive_path)? {
        read_zip_entries(archive_path, MAX_CONNECTOR_EXTRACTED_BYTES, handle_entry)?;
    } else {
        // Bounded tar / gzip-tar extraction into temporary directory, then strict filter.
        let parent = archive_path
            .parent()
            .ok_or_else(|| error("io", "connector archive has no parent"))?;
        let dir = Directory::open(parent).map_err(|e| error("io", e.to_string()))?;
        let rel_in = archive_path
            .file_name()
            .ok_or_else(|| error("io", "connector archive has no filename"))?;
        let out_rel = Path::new("connector_out");
        archive::extract(
            &dir,
            Path::new(rel_in),
            out_rel,
            MAX_CONNECTOR_EXTRACTED_BYTES,
            &|| Ok(()),
        )
        .map_err(|e| {
            error(
                "unsafe_connector_artifact",
                format!("connector tar extract failed: {e}"),
            )
        })?;
        let unpacked = parent.join(out_rel);
        walk_unpacked_connector(&unpacked, &unpacked, &mut handle_entry)?;
    }

    if written_files == 0 || !seen_packages.contains("shardiokv_vllm") {
        return Err(error(
            "unsafe_connector_artifact",
            "connector archive must contain at least `shardiokv_vllm` pure-Python modules",
        ));
    }
    Ok(())
}

fn ensure_dir_tree_0755(root: &Path, target: &Path) -> Result<(), HostAdminError> {
    let rel = target
        .strip_prefix(root)
        .map_err(|_| error("unsafe_connector_artifact", "path escapes connector root"))?;
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(seg) = comp else {
            return Err(error(
                "unsafe_connector_artifact",
                "non-normal path component",
            ));
        };
        cur.push(seg);
        match fs::DirBuilder::new().mode(0o755).create(&cur) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(error("io", format!("create {}: {e}", cur.display()))),
        }
        fs::set_permissions(&cur, fs::Permissions::from_mode(0o755))
            .map_err(|e| error("io", format!("chmod {}: {e}", cur.display())))?;
    }
    Ok(())
}

type ConnectorVisitor<'a> = &'a mut dyn FnMut(&str, Vec<u8>) -> Result<(), HostAdminError>;

fn walk_unpacked_connector(
    root: &Path,
    dir: &Path,
    visitor: ConnectorVisitor<'_>,
) -> Result<(), HostAdminError> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|e| error("io", format!("read {}: {e}", dir.display())))?
        .collect::<io::Result<Vec<_>>>()
        .map_err(|e| error("io", format!("scan {}: {e}", dir.display())))?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| error("io", format!("stat {}: {e}", path.display())))?;
        if meta.file_type().is_symlink() {
            return Err(error(
                "unsafe_connector_artifact",
                "connector archive must not contain symlinks",
            ));
        }
        if meta.is_dir() {
            walk_unpacked_connector(root, &path, visitor)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|_| error("unsafe_connector_artifact", "path outside root"))?;
            let rel_str = rel
                .to_str()
                .ok_or_else(|| error("unsafe_connector_artifact", "non-UTF-8 path in archive"))?;
            let bytes = fs::read(&path)
                .map_err(|e| error("io", format!("read {}: {e}", path.display())))?;
            visitor(rel_str, bytes)?;
        } else {
            return Err(error(
                "unsafe_connector_artifact",
                "connector archive contains non-regular file",
            ));
        }
    }
    Ok(())
}

fn validate_connector_member_path(name: &str) -> Result<PathBuf, HostAdminError> {
    if name.is_empty() || name.contains('\0') || name.contains('\\') || name.starts_with('/') {
        return Err(error(
            "unsafe_connector_artifact",
            format!("invalid archive member path `{name}`"),
        ));
    }
    let path = Path::new(name);
    let mut out = PathBuf::new();
    let mut depth = 0usize;
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => {
                depth += 1;
                if depth > 32 {
                    return Err(error(
                        "unsafe_connector_artifact",
                        format!("archive member `{name}` exceeds directory depth limit"),
                    ));
                }
                out.push(seg);
            }
            _ => {
                return Err(error(
                    "unsafe_connector_artifact",
                    format!("archive member `{name}` contains non-normal path component"),
                ));
            }
        }
    }
    Ok(out)
}

/// Minimal, strictly bounded ZIP reader (stored method 0 + deflate method 8)
/// for `.whl` and `.zip` artifacts with CRC-32 verification, no symlinks,
/// no encryption, no ZIP64, and bounded decompression ratio.
fn read_zip_entries<F>(
    path: &Path,
    max_total_bytes: u64,
    mut on_file: F,
) -> Result<(), HostAdminError>
where
    F: FnMut(&str, Vec<u8>) -> Result<(), HostAdminError>,
{
    let raw = fs::read(path).map_err(|e| error("io", format!("read zip archive: {e}")))?;
    let eocd_pos = find_eocd(&raw).ok_or_else(|| {
        error(
            "unsafe_archive",
            "zip archive is missing an End of Central Directory record",
        )
    })?;
    let total_entries = u16::from_le_bytes([raw[eocd_pos + 10], raw[eocd_pos + 11]]) as usize;
    let cd_size = u32::from_le_bytes([
        raw[eocd_pos + 12],
        raw[eocd_pos + 13],
        raw[eocd_pos + 14],
        raw[eocd_pos + 15],
    ]) as usize;
    let cd_offset = u32::from_le_bytes([
        raw[eocd_pos + 16],
        raw[eocd_pos + 17],
        raw[eocd_pos + 18],
        raw[eocd_pos + 19],
    ]) as usize;
    if total_entries == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF {
        return Err(error("unsafe_archive", "ZIP64 archives are not supported"));
    }
    if total_entries > MAX_ZIP_ENTRIES {
        return Err(error(
            "unsafe_archive",
            format!("zip archive exceeds {MAX_ZIP_ENTRIES} entries"),
        ));
    }
    let cd_end = cd_offset
        .checked_add(cd_size)
        .filter(|&end| end <= eocd_pos)
        .ok_or_else(|| error("unsafe_archive", "zip central directory out of bounds"))?;

    let mut pos = cd_offset;
    let mut total_uncompressed = 0u64;
    let mut seen_names: BTreeSet<String> = BTreeSet::new();

    for _ in 0..total_entries {
        if pos + 46 > cd_end || &raw[pos..pos + 4] != b"PK\x01\x02" {
            return Err(error(
                "unsafe_archive",
                "corrupt zip central directory entry",
            ));
        }
        let version_made_by = u16::from_le_bytes([raw[pos + 4], raw[pos + 5]]);
        let flags = u16::from_le_bytes([raw[pos + 8], raw[pos + 9]]);
        let method = u16::from_le_bytes([raw[pos + 10], raw[pos + 11]]);
        let expected_crc =
            u32::from_le_bytes([raw[pos + 16], raw[pos + 17], raw[pos + 18], raw[pos + 19]]);
        let comp_size =
            u32::from_le_bytes([raw[pos + 20], raw[pos + 21], raw[pos + 22], raw[pos + 23]]) as u64;
        let uncomp_size =
            u32::from_le_bytes([raw[pos + 24], raw[pos + 25], raw[pos + 26], raw[pos + 27]]) as u64;
        let name_len = u16::from_le_bytes([raw[pos + 28], raw[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([raw[pos + 30], raw[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([raw[pos + 32], raw[pos + 33]]) as usize;
        let ext_attr =
            u32::from_le_bytes([raw[pos + 38], raw[pos + 39], raw[pos + 40], raw[pos + 41]]);
        let local_offset =
            u32::from_le_bytes([raw[pos + 42], raw[pos + 43], raw[pos + 44], raw[pos + 45]])
                as usize;

        if (flags & 0x0001) != 0 {
            return Err(error(
                "unsafe_archive",
                "encrypted zip entries are forbidden",
            ));
        }
        let name_start = pos + 46;
        let name_end = name_start + name_len;
        let next_pos = name_end + extra_len + comment_len;
        if next_pos > cd_end {
            return Err(error("unsafe_archive", "zip entry metadata out of bounds"));
        }
        let name = std::str::from_utf8(&raw[name_start..name_end])
            .map_err(|_| error("unsafe_archive", "non-UTF-8 zip entry name"))?;
        if !seen_names.insert(name.to_owned()) {
            return Err(error(
                "unsafe_archive",
                format!("duplicate zip entry `{name}`"),
            ));
        }

        // Reject Unix symlinks or special files encoded in external attributes.
        if (version_made_by >> 8) == 3 {
            let unix_mode = (ext_attr >> 16) & 0o170000;
            if unix_mode != 0 && unix_mode != 0o100000 && unix_mode != 0o040000 {
                return Err(error(
                    "unsafe_archive",
                    format!("zip entry `{name}` is a symlink or special file"),
                ));
            }
        }
        pos = next_pos;

        if name.ends_with('/') {
            continue;
        }
        if uncomp_size > ZIP_RATIO_FLOOR_BYTES
            && uncomp_size > comp_size.max(1).saturating_mul(MAX_ZIP_DECOMPRESSION_RATIO)
        {
            return Err(error(
                "unsafe_archive",
                format!("zip entry `{name}` exceeds decompression ratio limit"),
            ));
        }
        total_uncompressed = total_uncompressed.saturating_add(uncomp_size);
        if total_uncompressed > max_total_bytes {
            return Err(error(
                "unsafe_archive",
                format!("zip archive exceeds {max_total_bytes} byte extraction limit"),
            ));
        }

        if local_offset + 30 > raw.len() || &raw[local_offset..local_offset + 4] != b"PK\x03\x04" {
            return Err(error("unsafe_archive", "corrupt zip local header"));
        }
        let local_name_len =
            u16::from_le_bytes([raw[local_offset + 26], raw[local_offset + 27]]) as usize;
        let local_extra_len =
            u16::from_le_bytes([raw[local_offset + 28], raw[local_offset + 29]]) as usize;
        let data_start = local_offset + 30 + local_name_len + local_extra_len;
        let data_end = data_start
            .checked_add(comp_size as usize)
            .filter(|&end| end <= raw.len())
            .ok_or_else(|| error("unsafe_archive", "zip entry data out of bounds"))?;
        let compressed = &raw[data_start..data_end];

        let data = match method {
            0 => {
                if compressed.len() as u64 != uncomp_size {
                    return Err(error("unsafe_archive", "stored zip entry size mismatch"));
                }
                compressed.to_vec()
            }
            8 => {
                let mut decoder = DeflateDecoder::new(compressed);
                let mut out = Vec::with_capacity(uncomp_size.min(1024 * 1024) as usize);
                let mut limited = (&mut decoder).take(uncomp_size.saturating_add(1));
                limited
                    .read_to_end(&mut out)
                    .map_err(|e| error("unsafe_archive", format!("inflate `{name}`: {e}")))?;
                if out.len() as u64 != uncomp_size {
                    return Err(error(
                        "unsafe_archive",
                        format!("zip entry `{name}` uncompressed size mismatch"),
                    ));
                }
                out
            }
            other => {
                return Err(error(
                    "unsafe_archive",
                    format!("unsupported zip compression method {other} for `{name}`"),
                ));
            }
        };
        let mut crc = flate2::Crc::new();
        crc.update(&data);
        if crc.sum() != expected_crc {
            return Err(error(
                "unsafe_archive",
                format!("zip entry `{name}` CRC-32 mismatch"),
            ));
        }
        on_file(name, data)?;
    }
    Ok(())
}

fn find_eocd(data: &[u8]) -> Option<usize> {
    if data.len() < 22 {
        return None;
    }
    let min_pos = data.len().saturating_sub(22 + 65_535);
    let mut i = data.len() - 22;
    loop {
        if &data[i..i + 4] == b"PK\x05\x06" {
            let comment_len = u16::from_le_bytes([data[i + 20], data[i + 21]]) as usize;
            if i + 22 + comment_len == data.len() {
                return Some(i);
            }
        }
        if i == min_pos {
            return None;
        }
        i -= 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use flate2::write::DeflateEncoder;
    use flate2::Compression;
    use std::collections::BTreeMap;

    struct MapInputs(BTreeMap<String, Vec<u8>>);

    #[async_trait]
    impl InputProvider for MapInputs {
        async fn artifact(
            &self,
            origin: &str,
            destination: &Path,
            limit: u64,
        ) -> crate::engine_install::Result<()> {
            let data = self
                .0
                .get(origin)
                .ok_or_else(|| crate::engine_install::Error::Refused("not_found".into()))?;
            if data.len() as u64 > limit {
                return Err(crate::engine_install::Error::Refused("disk_limit".into()));
            }
            fs::write(destination, data)?;
            Ok(())
        }
    }

    fn build_zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for &(name, data, deflate) in entries {
            let local_offset = out.len() as u32;
            let mut crc = flate2::Crc::new();
            crc.update(data);
            let crc_val = crc.sum();
            let (method, payload) = if deflate {
                let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
                enc.write_all(data).unwrap();
                (8u16, enc.finish().unwrap())
            } else {
                (0u16, data.to_vec())
            };
            // Local header
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&crc_val.to_le_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&payload);

            // Central directory header
            cd.extend_from_slice(b"PK\x01\x02");
            cd.extend_from_slice(&((3u16 << 8) | 20).to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&crc_val.to_le_bytes());
            cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&((0o100644u32) << 16).to_le_bytes());
            cd.extend_from_slice(&local_offset.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cd_offset = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn sha(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    fn sample_spec(daemon_zip: &[u8], wheel_zip: &[u8]) -> CacheSpec {
        CacheSpec {
            schema_version: 1,
            kind: "cache_spec".into(),
            cache: CacheBackend::ShardioKv,
            version: "0.8.0".into(),
            platform: keystone_config::cache::CachePlatform {
                os: "linux".into(),
                arch: current_arch().into(),
            },
            attachment_mode: CacheAttachmentMode::Connector,
            supported_engines: vec![Engine::Vllm, Engine::Sglang],
            supported_apis: vec![DeploymentApi::Chat],
            supports_memory_only_zdr: true,
            daemon_archive: CacheArtifact {
                url: "https://downloads.example.com/shardiokv-daemon.zip".into(),
                sha256: sha(daemon_zip),
                bytes: Some(daemon_zip.len() as u64),
            },
            connector_artifact: Some(CacheArtifact {
                url: "https://downloads.example.com/shardiokv-0.8.0-py3-none-any.whl".into(),
                sha256: sha(wheel_zip),
                bytes: Some(wheel_zip.len() as u64),
            }),
        }
    }

    #[tokio::test]
    async fn artifact_only_install_verifies_sha256_strips_dist_info_and_measures_prefix() {
        let tmp = tempfile::tempdir().unwrap();
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755)).unwrap();

        let daemon_zip = build_zip(&[("bin/shardiokv-daemon", b"#!/bin/sh\necho 0.8.0\n", true)]);
        let wheel_zip = build_zip(&[
            ("shardiokv_vllm/__init__.py", b"# init\n", true),
            (
                "shardiokv_vllm/connector.py",
                b"class ShardioKVConnector: pass\n",
                false,
            ),
            ("shardiokv_sglang/__init__.py", b"# sg\n", true),
            (
                "shardiokv-0.8.0.dist-info/METADATA",
                b"Name: shardiokv\n",
                true,
            ),
            (
                "shardiokv-0.8.0.dist-info/WHEEL",
                b"Wheel-Version: 1.0\n",
                true,
            ),
        ]);
        let spec = sample_spec(&daemon_zip, &wheel_zip);
        let mut map = BTreeMap::new();
        map.insert(spec.daemon_archive.url.clone(), daemon_zip);
        map.insert(
            spec.connector_artifact.as_ref().unwrap().url.clone(),
            wheel_zip,
        );
        let installed = install_cache_with_provider(&spec, tmp.path(), "skv-080", &MapInputs(map))
            .await
            .unwrap();
        assert!(installed.daemon_bin.is_file());
        let conn = installed.connector_dir.as_ref().unwrap();
        assert!(conn.join("shardiokv_vllm/connector.py").is_file());
        assert!(conn.join("shardiokv_sglang/__init__.py").is_file());
        assert!(!conn.join("shardiokv-0.8.0.dist-info").exists());
        assert!(installed.build_fingerprint.starts_with("sha256:"));
        let receipt = read_prefix_receipt(&installed.prefix).unwrap().unwrap();
        assert_eq!(receipt.spec_digest, installed.spec_digest);
        assert!(receipt.supports_memory_only_zdr);
    }

    #[tokio::test]
    async fn artifact_only_install_refuses_native_so_pth_and_entry_points() {
        let tmp = tempfile::tempdir().unwrap();
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let daemon_zip = build_zip(&[("bin/shardiokv-daemon", b"#!/bin/sh\n", true)]);

        for (label, bad_wheel) in [
            (
                "native_so",
                build_zip(&[
                    ("shardiokv_vllm/__init__.py", b"", true),
                    ("shardiokv_vllm/_ext.so", b"\x7fELF", true),
                ]),
            ),
            (
                "pth_hook",
                build_zip(&[
                    ("shardiokv_vllm/__init__.py", b"", true),
                    ("evil.pth", b"import os\n", true),
                ]),
            ),
            (
                "dist_info_entry_points",
                build_zip(&[
                    ("shardiokv_vllm/__init__.py", b"", true),
                    (
                        "shardiokv-0.8.0.dist-info/entry_points.txt",
                        b"[console_scripts]\n",
                        true,
                    ),
                ]),
            ),
            (
                "unexpected_module",
                build_zip(&[
                    ("shardiokv_vllm/__init__.py", b"", true),
                    ("sitecustomize.py", b"import os\n", true),
                ]),
            ),
        ] {
            let spec = sample_spec(&daemon_zip, &bad_wheel);
            let mut map = BTreeMap::new();
            map.insert(spec.daemon_archive.url.clone(), daemon_zip.clone());
            map.insert(
                spec.connector_artifact.as_ref().unwrap().url.clone(),
                bad_wheel,
            );
            let err = install_cache_with_provider(&spec, tmp.path(), label, &MapInputs(map))
                .await
                .unwrap_err();
            assert_eq!(err.code, "unsafe_connector_artifact", "{label}: {err}");
            assert!(!tmp.path().join("caches").join(label).exists());
        }
    }

    #[tokio::test]
    async fn artifact_only_install_refuses_sha256_mismatch() {
        let tmp = tempfile::tempdir().unwrap();
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let daemon_zip = build_zip(&[("bin/shardiokv-daemon", b"#!/bin/sh\n", true)]);
        let wheel_zip = build_zip(&[("shardiokv_vllm/__init__.py", b"", true)]);
        let mut spec = sample_spec(&daemon_zip, &wheel_zip);
        spec.daemon_archive.sha256 = "0".repeat(64);
        let mut map = BTreeMap::new();
        map.insert(spec.daemon_archive.url.clone(), daemon_zip);
        map.insert(
            spec.connector_artifact.as_ref().unwrap().url.clone(),
            wheel_zip,
        );
        let err = install_cache_with_provider(&spec, tmp.path(), "bad-sha", &MapInputs(map))
            .await
            .unwrap_err();
        assert_eq!(err.code, "artifact_hash_mismatch");
        assert!(!tmp.path().join("caches/bad-sha").exists());
    }
}
