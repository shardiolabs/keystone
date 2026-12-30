//! ADR 0045 / SPEC §§4.2, 14, 15.1–15.3: CLI commands for owner-added local/Git
//! registries and distributable model bundles.
//!
//! Local directories are always scanned and read under the invoking user's own
//! permissions and staged to the management API as verified bytes; management
//! never opens arbitrary client-supplied paths.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use keystone_agent::bundles::{
    pack_local_bundle_with_cache_spec, read_local_bundle, read_local_bundle_at_subpath,
    scan_local_registry_at, summarize_scanned_bundle, StagedBundle,
};
use keystone_config::bundle::{
    parse_bundle_selector, validate_bundle_id, validate_git_ref, validate_git_url,
    validate_payload_path, validate_registry_name, BundleError, BundleProvenance, BundleSelector,
};
use keystone_config::engine_install::normalize_confirmation_digest;
use keystone_store::bundles::{
    DiscoveredBundleSummary, DiscoveredVariantSummary, RegistryDiscoverySnapshot,
};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const LOCAL_REGISTRIES_FILE: &str = "local-registries.json";
const MAX_LOCAL_REGISTRIES_BYTES: usize = 256 * 1024;

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalRegistryRoots {
    schema_version: u32,
    roots: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    subpaths: BTreeMap<String, String>,
}

fn read_local_registry_roots(state_dir: &Path) -> Result<LocalRegistryRoots, StructuredError> {
    let path = state_dir.join(LOCAL_REGISTRIES_FILE);
    let mut file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(LocalRegistryRoots {
                schema_version: 1,
                roots: BTreeMap::new(),
                subpaths: BTreeMap::new(),
            });
        }
        Err(e) => {
            return Err(err(
                "local_source_unreadable",
                format!("Cannot open client local registry table: {e}"),
            ));
        }
    };
    let meta = file.metadata().map_err(|e| {
        err(
            "local_source_unreadable",
            format!("Cannot inspect client local registry table: {e}"),
        )
    })?;
    if !meta.is_file() || meta.len() as usize > MAX_LOCAL_REGISTRIES_BYTES {
        return Err(err(
            "local_source_unreadable",
            "Client local registry table is not a bounded regular file",
        ));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.read_to_end(&mut bytes).map_err(|e| {
        err(
            "local_source_unreadable",
            format!("Cannot read client local registry table: {e}"),
        )
    })?;
    let parsed: LocalRegistryRoots = serde_json::from_slice(&bytes).map_err(|e| {
        err(
            "invalid_config",
            format!("Invalid client local registry table: {e}"),
        )
    })?;
    if parsed.schema_version != 1 {
        return Err(err(
            "invalid_config",
            format!(
                "Unsupported client local registry table schema {}",
                parsed.schema_version
            ),
        ));
    }
    Ok(parsed)
}

fn write_local_registry_roots(
    state_dir: &Path,
    roots: &LocalRegistryRoots,
) -> Result<(), StructuredError> {
    if let Err(e) = std::fs::create_dir_all(state_dir) {
        return Err(err(
            "local_source_unreadable",
            format!("Cannot create CLI state directory: {e}"),
        ));
    }
    let _ = std::fs::set_permissions(state_dir, std::fs::Permissions::from_mode(0o700));
    let dest = state_dir.join(LOCAL_REGISTRIES_FILE);
    if let Ok(meta) = std::fs::symlink_metadata(&dest) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(err(
                "local_source_unreadable",
                "Refusing to overwrite non-regular or symlinked client local registry table",
            ));
        }
    }
    let encoded = serde_json::to_vec_pretty(roots).map_err(|e| {
        err(
            "internal",
            format!("Cannot encode local registry table: {e}"),
        )
    })?;
    let tmp = state_dir.join(format!(
        ".{LOCAL_REGISTRIES_FILE}.tmp.{}",
        ulid::Ulid::new()
    ));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)
        .map_err(|e| {
            err(
                "local_source_unreadable",
                format!("Cannot stage client local registry table: {e}"),
            )
        })?;
    if let Err(e) = file.write_all(&encoded).and_then(|()| file.sync_all()) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err(
            "local_source_unreadable",
            format!("Cannot write client local registry table: {e}"),
        ));
    }
    drop(file);
    if let Err(e) = std::fs::rename(&tmp, &dest) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err(
            "local_source_unreadable",
            format!("Cannot save client local registry table: {e}"),
        ));
    }
    Ok(())
}

/// Record a client-local directory root for an owner-added local registry.
///
/// The CLI never treats server-returned `registry.source` strings as local
/// filesystem paths; local refreshes and imports resolve ONLY from this
/// client-owned table.
pub fn save_local_registry_root(
    state_dir: &Path,
    name: &str,
    canonical_dir: &Path,
) -> Result<(), StructuredError> {
    save_local_registry_root_with_subpath(state_dir, name, canonical_dir, None)
}

/// Record a client-local directory root and optional scoped subpath.
pub fn save_local_registry_root_with_subpath(
    state_dir: &Path,
    name: &str,
    canonical_dir: &Path,
    subpath: Option<&str>,
) -> Result<(), StructuredError> {
    let mut table = read_local_registry_roots(state_dir)?;
    table.roots.insert(
        name.to_owned(),
        canonical_dir.to_string_lossy().into_owned(),
    );
    match subpath.filter(|s| !s.is_empty() && *s != ".") {
        Some(sub) => {
            table.subpaths.insert(name.to_owned(), sub.to_owned());
        }
        None => {
            table.subpaths.remove(name);
        }
    }
    write_local_registry_roots(state_dir, &table)
}

/// Look up a previously recorded client-local directory root for `name`.
pub fn load_local_registry_root(state_dir: &Path, name: &str) -> Result<PathBuf, StructuredError> {
    let (root, _) = load_local_registry_entry(state_dir, name)?;
    Ok(root)
}

/// Look up both the recorded local root and optional scoped subpath for `name`.
pub fn load_local_registry_entry(
    state_dir: &Path,
    name: &str,
) -> Result<(PathBuf, Option<String>), StructuredError> {
    let table = read_local_registry_roots(state_dir)?;
    let root = table.roots.get(name).map(PathBuf::from).ok_or_else(|| {
        err(
            "local_source_not_configured",
            format!(
                "Local registry {name} has no local directory configured on this client; never trusting server-supplied paths. Re-add it from this machine with `keystone registry add <DIR> --name {name}`."
            ),
        )
    })?;
    let subpath = table.subpaths.get(name).cloned();
    Ok((root, subpath))
}

/// Remove a client-local directory root when its registry is removed.
pub fn remove_local_registry_root(state_dir: &Path, name: &str) {
    if let Ok(mut table) = read_local_registry_roots(state_dir) {
        let removed_root = table.roots.remove(name).is_some();
        let removed_sub = table.subpaths.remove(name).is_some();
        if removed_root || removed_sub {
            let _ = write_local_registry_roots(state_dir, &table);
        }
    }
}

use crate::client::RoleClient;
use crate::detail::Detail;
use crate::grammar::Command;
use crate::output::{terminal_text, StructuredError};
use crate::table::table;

fn err(code: &'static str, message: impl Into<String>) -> StructuredError {
    StructuredError {
        code,
        message: message.into(),
        retry_after_ms: None,
    }
}

fn from_bundle_err(e: BundleError) -> StructuredError {
    err(e.code, e.message)
}

pub(crate) fn encode_segment(value: &str) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            write!(out, "%{b:02X}").expect("writing to String cannot fail");
        }
    }
    out
}

pub fn is_bundle_or_registry_command(command: &Command) -> bool {
    matches!(
        command,
        Command::RegistryAdd { .. }
            | Command::RegistryRefresh { .. }
            | Command::RegistryList
            | Command::RegistryRemove { .. }
            | Command::BundleList { .. }
            | Command::BundleShow { .. }
            | Command::BundleAdd { .. }
            | Command::BundlePlan { .. }
            | Command::BundleDeploy { .. }
            | Command::BundleRemove { .. }
            | Command::BundlePack { .. }
            | Command::BundleSetup { .. }
    )
}

fn scanned_to_snapshot(
    scanned: &keystone_agent::bundles::ScannedRegistry,
    subpath: Option<String>,
) -> RegistryDiscoverySnapshot {
    let bundles = scanned
        .bundles
        .iter()
        .map(|entry| {
            let summary = summarize_scanned_bundle(entry);
            DiscoveredBundleSummary {
                id: entry.id.clone(),
                path: entry.relative_path.clone(),
                publisher_claim: entry.manifest.publisher.clone(),
                description: entry.manifest.description.clone(),
                bundle_digest: entry.lock.bundle_digest.clone(),
                manifest_sha256: entry.lock.manifest_sha256.clone(),
                unsigned: true,
                has_managed_variant: summary.has_managed,
                has_outside_variant: summary.has_outside,
                variants: summary
                    .variants
                    .into_iter()
                    .map(|v| DiscoveredVariantSummary {
                        id: v.id,
                        management: v.management,
                        os: v.os,
                        arch: v.arch,
                        reason: v.reason,
                    })
                    .collect(),
                license_bundle: entry.manifest.license.bundle.clone(),
                license_model: entry.manifest.license.model.clone(),
            }
        })
        .collect();
    RegistryDiscoverySnapshot {
        schema_version: 1,
        subpath,
        bundles,
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(out, "{b:02x}").expect("writing to String cannot fail");
    }
    out
}

fn staged_upload_json(staged: &StagedBundle, registry_name: Option<&str>, replace: bool) -> Value {
    let files_hex: BTreeMap<String, String> = staged
        .payload_files
        .iter()
        .map(|(k, v)| (k.clone(), encode_hex(v)))
        .collect();
    let (observed_git_head, observed_git_dirty) = match &staged.provenance {
        BundleProvenance::Local {
            observed_git_head,
            observed_git_dirty,
            ..
        } => (observed_git_head.clone(), *observed_git_dirty),
        BundleProvenance::Git { .. } => (None, None),
    };
    json!({
        "staged": {
            "manifest_hex": encode_hex(&staged.manifest_bytes),
            "content_manifest_hex": encode_hex(&staged.content_manifest_bytes),
            "files_hex": files_hex,
            "observed_git_head": observed_git_head,
            "observed_git_dirty": observed_git_dirty,
            "registry_name": registry_name,
        },
        "replace": replace,
    })
}

pub(crate) async fn import_bundle_selector(
    api: &RoleClient,
    state_dir: &Path,
    parsed: &BundleSelector,
    replace: bool,
) -> Result<Value, StructuredError> {
    match parsed {
        BundleSelector::LocalPath(dir) => {
            let (staged, _) = read_local_bundle(dir).map_err(from_bundle_err)?;
            api.request(
                Method::POST,
                "/bundles",
                Some(staged_upload_json(&staged, None, replace)),
            )
            .await
        }
        BundleSelector::Git {
            url,
            reference,
            path,
        } => {
            api.request(
                Method::POST,
                "/bundles",
                Some(json!({
                    "git": {
                        "url": url,
                        "ref": reference,
                        "path": path,
                    },
                    "replace": replace,
                })),
            )
            .await
        }
        BundleSelector::Registry {
            registry,
            bundle_id,
        } => {
            let regs = api.request(Method::GET, "/registries", None).await?;
            let found = regs["registries"]
                .as_array()
                .and_then(|arr| arr.iter().find(|r| r["name"] == registry.as_str()));
            let Some(reg) = found else {
                return Err(err("not_found", format!("Registry {registry} not found")));
            };
            if reg["kind"] == "local" {
                let local_root = load_local_registry_root(state_dir, registry)?;
                let entry = reg["bundles"]
                    .as_array()
                    .and_then(|arr| arr.iter().find(|b| b["id"] == bundle_id.as_str()))
                    .ok_or_else(|| {
                        err(
                            "bundle_not_found",
                            format!("Bundle {bundle_id} not found in registry {registry}"),
                        )
                    })?;
                let rel = entry["path"].as_str().unwrap_or(".");
                // Always reread local source bytes at import time under invoking user's permissions.
                let (staged, _) =
                    read_local_bundle_at_subpath(&local_root, rel).map_err(from_bundle_err)?;
                api.request(
                    Method::POST,
                    "/bundles",
                    Some(staged_upload_json(&staged, Some(registry), replace)),
                )
                .await
            } else {
                api.request(
                    Method::POST,
                    "/bundles",
                    Some(json!({
                        "registry": {
                            "name": registry,
                            "bundle_id": bundle_id,
                        },
                        "replace": replace,
                    })),
                )
                .await
            }
        }
    }
}

pub async fn execute(
    command: &Command,
    config: Option<&Path>,
    state_dir: &Path,
) -> Result<Value, StructuredError> {
    // Pure local authoring command: requires no running Keystone role.
    if let Command::BundlePack {
        path,
        check,
        cache_spec,
    } = command
    {
        let packed = pack_local_bundle_with_cache_spec(path, *check, cache_spec.as_deref())
            .map_err(from_bundle_err)?;
        let variants: Vec<Value> = packed
            .verified
            .lock
            .variants
            .iter()
            .map(|v| {
                json!({
                    "id": v.id,
                    "management": v.management,
                    "derived_approvals": v.derived_approvals,
                    "approval_mismatches": v.approval_mismatches,
                    "approval_mismatches_empty": v.approval_mismatches.is_empty(),
                })
            })
            .collect();
        return Ok(json!({
            "bundle_id": packed.verified.manifest.id,
            "schema_version": packed.verified.manifest.schema_version,
            "publisher_claim": packed.verified.manifest.publisher,
            "bundle_digest": packed.verified.lock.bundle_digest,
            "manifest_sha256": packed.verified.lock.manifest_sha256,
            "content_manifest_sha256": packed.verified.lock.content_manifest_sha256,
            "cache_spec": packed.verified.lock.cache_spec,
            "files": packed.file_count,
            "total_bytes": packed.total_bytes,
            "written": packed.content_manifest_written,
            "checked": *check,
            "variants": variants,
        }));
    }
    if let Command::BundleSetup {
        selector,
        reference,
        path,
        host,
        variant,
        engine,
        name,
        replace,
        activate,
        wait,
    } = command
    {
        let opts = crate::bundle_setup::SetupOptions {
            selector,
            reference: reference.as_deref(),
            path: path.as_deref(),
            host: host.as_deref(),
            variant: variant.as_deref(),
            engine: engine.as_deref(),
            name: name.as_deref(),
            replace: *replace,
            activate: *activate,
            wait: *wait,
        };
        return crate::bundle_setup::execute(&opts, config, state_dir).await;
    }

    let api = RoleClient::with_timeout(state_dir, config, Duration::from_secs(120))?;
    match command {
        Command::RegistryAdd {
            source,
            name,
            reference,
            path,
        } => {
            validate_registry_name(name).map_err(from_bundle_err)?;
            let subpath = path
                .as_deref()
                .filter(|p| !p.is_empty() && *p != ".")
                .map(ToOwned::to_owned);
            if let Some(ref sub) = subpath {
                validate_payload_path(sub).map_err(from_bundle_err)?;
            }
            let is_url = source.contains("://")
                || source.to_ascii_lowercase().starts_with("file:")
                || source.to_ascii_lowercase().starts_with("ext:")
                || source.contains("::");
            if is_url {
                validate_git_url(source).map_err(from_bundle_err)?;
                if let Some(r) = reference {
                    validate_git_ref(r).map_err(from_bundle_err)?;
                }
                let mut body = json!({
                    "name": name,
                    "kind": "git",
                    "source": source,
                    "ref": reference,
                });
                // Omit `path` when unset for wire compatibility with older
                // `deny_unknown_fields` management servers.
                if let Some(ref sub) = subpath {
                    body["path"] = json!(sub);
                }
                api.request(Method::POST, "/registries", Some(body)).await
            } else {
                if reference.is_some() {
                    return Err(err(
                        "invalid_config",
                        "--ref is only valid for Git registries",
                    ));
                }
                let root_path = Path::new(source);
                let canonical = std::fs::canonicalize(root_path)
                    .map_err(|e| err("local_source_unreadable", format!("{source}: {e}")))?;
                let scanned = scan_local_registry_at(&canonical, subpath.as_deref())
                    .map_err(from_bundle_err)?;
                let snapshot = scanned_to_snapshot(&scanned, subpath.clone());
                let result = api
                    .request(
                        Method::POST,
                        "/registries",
                        Some(json!({
                            "name": name,
                            "kind": "local",
                            "source": canonical.to_string_lossy(),
                            "staged_snapshot": snapshot,
                            "observed_head": scanned.observed_git_head,
                            "observed_dirty": scanned.observed_git_dirty,
                        })),
                    )
                    .await?;
                save_local_registry_root_with_subpath(
                    state_dir,
                    name,
                    &canonical,
                    subpath.as_deref(),
                )?;
                Ok(result)
            }
        }
        Command::RegistryRefresh { name } => {
            validate_registry_name(name).map_err(from_bundle_err)?;
            let list = api.request(Method::GET, "/registries", None).await?;
            let found = list["registries"]
                .as_array()
                .and_then(|arr| arr.iter().find(|r| r["name"] == name.as_str()));
            let Some(reg) = found else {
                return Err(err("not_found", format!("Registry {name} not found")));
            };
            let seg = encode_segment(name);
            if reg["kind"] == "local" {
                let (local_root, client_subpath) = load_local_registry_entry(state_dir, name)?;
                let scanned = scan_local_registry_at(&local_root, client_subpath.as_deref())
                    .map_err(from_bundle_err)?;
                let snapshot = scanned_to_snapshot(&scanned, client_subpath);
                api.request(
                    Method::POST,
                    &format!("/registries/{seg}/refresh"),
                    Some(json!({
                        "staged_snapshot": snapshot,
                        "observed_head": scanned.observed_git_head,
                        "observed_dirty": scanned.observed_git_dirty,
                    })),
                )
                .await
            } else {
                api.request(
                    Method::POST,
                    &format!("/registries/{seg}/refresh"),
                    Some(json!({})),
                )
                .await
            }
        }
        Command::RegistryList => api.request(Method::GET, "/registries", None).await,
        Command::RegistryRemove { name } => {
            validate_registry_name(name).map_err(from_bundle_err)?;
            let seg = encode_segment(name);
            let res = api
                .request(Method::DELETE, &format!("/registries/{seg}"), None)
                .await?;
            remove_local_registry_root(state_dir, name);
            Ok(res)
        }
        Command::BundleList { registry } => {
            let path = if let Some(reg) = registry {
                validate_registry_name(reg).map_err(from_bundle_err)?;
                format!("/bundles?registry={}", encode_segment(reg))
            } else {
                "/bundles".to_owned()
            };
            api.request(Method::GET, &path, None).await
        }
        Command::BundleShow { selector } => {
            // Try `NAME/ID` against configured registries first if it contains `/`.
            if let Some((first, rest)) = selector.split_once('/') {
                if validate_registry_name(first).is_ok() && validate_bundle_id(rest).is_ok() {
                    let regs = api.request(Method::GET, "/registries", None).await?;
                    let is_reg = regs["registries"]
                        .as_array()
                        .is_some_and(|arr| arr.iter().any(|r| r["name"] == first));
                    if is_reg {
                        let path = format!(
                            "/bundles/{}?registry={}",
                            encode_segment(rest),
                            encode_segment(first)
                        );
                        return api.request(Method::GET, &path, None).await;
                    }
                }
            }
            validate_bundle_id(selector).map_err(from_bundle_err)?;
            let path = format!("/bundles/{}", encode_segment(selector));
            api.request(Method::GET, &path, None).await
        }
        Command::BundleAdd {
            selector,
            reference,
            path,
            replace,
        } => {
            let parsed = parse_bundle_selector(selector, reference.as_deref(), path.as_deref())
                .map_err(from_bundle_err)?;
            import_bundle_selector(&api, state_dir, &parsed, *replace).await
        }
        Command::BundlePlan {
            bundle_id,
            host,
            variant,
            engine,
            cache,
            no_cache,
            name,
            activate,
        } => {
            validate_bundle_id(bundle_id).map_err(from_bundle_err)?;
            let seg = encode_segment(bundle_id);
            let mut body = json!({
                "host": host.as_deref().unwrap_or("standalone"),
                "variant": variant,
                "engine": engine,
                "deployment_name": name,
                "activate": activate,
            });
            // Omit optional cache keys when unset for wire compatibility with
            // older `deny_unknown_fields` management servers.
            if let Some(c) = cache {
                body["cache"] = json!(c);
            }
            if *no_cache {
                body["no_cache"] = json!(true);
            }
            api.request(Method::POST, &format!("/bundles/{seg}/plan"), Some(body))
                .await
        }
        Command::BundleDeploy {
            bundle_id,
            variant,
            host,
            engine,
            cache,
            no_cache,
            confirm,
            name,
            activate,
            wait,
        } => {
            if *wait && !*activate {
                return Err(err(
                    "invalid_config",
                    "--wait requires --activate on bundle deploy",
                ));
            }
            validate_bundle_id(bundle_id).map_err(from_bundle_err)?;
            let digest = normalize_confirmation_digest(confirm).ok_or_else(|| {
                err(
                    "confirmation_required",
                    "--confirm requires the complete sha256: lowercase digest from `keystone bundle plan`",
                )
            })?;
            let seg = encode_segment(bundle_id);
            let mut body = json!({
                "variant": variant,
                "host": host.as_deref().unwrap_or("standalone"),
                "engine": engine,
                "confirm": digest.as_ref(),
                "deployment_name": name,
                "activate": activate,
            });
            if let Some(c) = cache {
                body["cache"] = json!(c);
            }
            if *no_cache {
                body["no_cache"] = json!(true);
            }
            let mut result = api
                .request(Method::POST, &format!("/bundles/{seg}/deploy"), Some(body))
                .await?;
            if *wait {
                if let (Some(dep_id), Some(op_id)) = (
                    result["deployment_id"].as_str().map(ToOwned::to_owned),
                    result
                        .pointer("/activation/operation_id")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                ) {
                    let deadline_ms = result
                        .pointer("/activation/deadline_ms")
                        .and_then(Value::as_i64)
                        .unwrap_or(0);
                    let waited = crate::client::wait_for_activation(
                        state_dir,
                        config,
                        &dep_id,
                        &op_id,
                        deadline_ms,
                    )
                    .await?;
                    result["activation"]["state"] = json!("succeeded");
                    result["deployment"] = waited["deployment"].clone();
                }
            }
            Ok(result)
        }
        Command::BundleRemove { bundle_id } => {
            validate_bundle_id(bundle_id).map_err(from_bundle_err)?;
            let seg = encode_segment(bundle_id);
            api.request(Method::DELETE, &format!("/bundles/{seg}"), None)
                .await
        }
        _ => Err(err("internal", "not a bundle or registry command")),
    }
}

pub fn render(command: &Command, value: &Value) -> String {
    match command {
        Command::RegistryList => {
            let rows: Vec<Vec<String>> = value["registries"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|r| {
                    let pin = r["pinned_commit"]
                        .as_str()
                        .map(|c| c.chars().take(12).collect::<String>())
                        .or_else(|| {
                            r["observed_head"]
                                .as_str()
                                .map(|h| format!("head:{}", &h[..h.len().min(12)]))
                        })
                        .unwrap_or_else(|| "-".to_owned());
                    let status = if r["stale"].as_bool().unwrap_or(false) {
                        "unsigned (stale)"
                    } else {
                        "unsigned"
                    };
                    vec![
                        terminal_text(r["name"].as_str().unwrap_or("-")).into_owned(),
                        terminal_text(r["kind"].as_str().unwrap_or("-")).into_owned(),
                        terminal_text(status).into_owned(),
                        r["bundle_count"].as_u64().unwrap_or(0).to_string(),
                        terminal_text(&pin).into_owned(),
                        terminal_text(r["source"].as_str().unwrap_or("-")).into_owned(),
                    ]
                })
                .collect();
            table(
                &["NAME", "KIND", "TRUST", "BUNDLES", "PIN", "SOURCE"],
                &rows,
            )
        }
        Command::RegistryAdd { .. } => {
            let r = &value["registry"];
            let mut d = Detail::new("Registry added (unsigned)")
                .row(
                    "Name",
                    terminal_text(r["name"].as_str().unwrap_or("-")).into_owned(),
                )
                .row(
                    "Kind",
                    terminal_text(r["kind"].as_str().unwrap_or("-")).into_owned(),
                )
                .row(
                    "Source",
                    terminal_text(r["source"].as_str().unwrap_or("-")).into_owned(),
                )
                .row("Trust", "unsigned")
                .row(
                    "Bundles",
                    r["bundle_count"].as_u64().unwrap_or(0).to_string(),
                );
            if let Some(sub) = r["path"].as_str() {
                d = d.row("Path", terminal_text(sub).into_owned());
            }
            if let Some(pin) = r["pinned_commit"].as_str() {
                d = d.row("Pinned commit", terminal_text(pin).into_owned());
            }
            if let Some(head) = r["observed_head"].as_str() {
                d = d.row("Observed HEAD (info)", terminal_text(head).into_owned());
            }
            d.render()
        }
        Command::RegistryRefresh { .. } => {
            let r = &value["registry"];
            let diff = &value["diff"];
            let mut d = Detail::new("Registry refreshed (unsigned)")
                .row(
                    "Name",
                    terminal_text(r["name"].as_str().unwrap_or("-")).into_owned(),
                )
                .row(
                    "Bundles",
                    r["bundle_count"].as_u64().unwrap_or(0).to_string(),
                );
            if let Some(old) = diff["old_commit"].as_str() {
                d = d.row("Previous commit", terminal_text(old).into_owned());
            }
            if let Some(new) = diff["new_commit"].as_str() {
                d = d.row("New commit", terminal_text(new).into_owned());
            }
            d = d
                .row("Added", join_str_array(&diff["added"]))
                .row("Changed", join_str_array(&diff["changed"]))
                .row("Removed", join_str_array(&diff["removed"]))
                .row(
                    "Note",
                    "Imported bundle snapshots, engines, and deployments were not modified.",
                );
            d.render()
        }
        Command::RegistryRemove { .. } => Detail::new("Registry removed")
            .row(
                "Name",
                terminal_text(value["removed"].as_str().unwrap_or("-")).into_owned(),
            )
            .row(
                "Note",
                terminal_text(value["note"].as_str().unwrap_or("-")).into_owned(),
            )
            .render(),
        Command::BundleList { .. } => {
            let mut out = String::new();
            let imported_rows: Vec<Vec<String>> = value["imported"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|b| {
                    vec![
                        terminal_text(b["id"].as_str().unwrap_or("-")).into_owned(),
                        terminal_text(b["source_kind"].as_str().unwrap_or("-")).into_owned(),
                        "unsigned".to_owned(),
                        terminal_text(b["registry_name"].as_str().unwrap_or("-")).into_owned(),
                        terminal_text(b["bundle_digest"].as_str().unwrap_or("-")).into_owned(),
                    ]
                })
                .collect();
            out.push_str("Imported bundles:\n");
            out.push_str(&table(
                &["ID", "SOURCE", "TRUST", "REGISTRY", "DIGEST"],
                &imported_rows,
            ));

            let discovered_rows: Vec<Vec<String>> = value["discovered"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|b| {
                    let managed = match (
                        b["has_managed_variant"].as_bool().unwrap_or(false),
                        b["has_outside_variant"].as_bool().unwrap_or(false),
                    ) {
                        (true, true) => "managed+outside",
                        (true, false) => "managed",
                        (false, true) => "outside_keystone",
                        (false, false) => "-",
                    };
                    vec![
                        terminal_text(b["selector"].as_str().unwrap_or("-")).into_owned(),
                        terminal_text(managed).into_owned(),
                        "unsigned".to_owned(),
                        terminal_text(b["publisher_claim"].as_str().unwrap_or("-")).into_owned(),
                        terminal_text(b["description"].as_str().unwrap_or("-")).into_owned(),
                    ]
                })
                .collect();
            if !discovered_rows.is_empty() {
                out.push_str("\nRegistry bundles:\n");
                out.push_str(&table(
                    &[
                        "SELECTOR",
                        "MANAGEMENT",
                        "TRUST",
                        "PUBLISHER CLAIM",
                        "DESCRIPTION",
                    ],
                    &discovered_rows,
                ));
            }
            if let Some(cols) = value["collisions"].as_array().filter(|c| !c.is_empty()) {
                out.push_str("\nCross-registry ID collisions (never merged):\n");
                for col in cols {
                    let id = terminal_text(col["id"].as_str().unwrap_or("-"));
                    let regs: Vec<String> = col["sources"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|s| {
                            format!(
                                "{} ({})",
                                terminal_text(s["registry"].as_str().unwrap_or("-")),
                                terminal_text(s["bundle_digest"].as_str().unwrap_or("-"))
                            )
                        })
                        .collect();
                    out.push_str(&format!("  {id}: {}\n", regs.join(", ")));
                }
            }
            out
        }
        Command::BundleShow { .. } => {
            let imported = value["imported"].as_bool().unwrap_or(false);
            let b = &value["bundle"];
            let mut d = Detail::new(if imported {
                "Imported bundle (unsigned)"
            } else {
                "Registry bundle (unsigned, not imported)"
            });
            d = d
                .row(
                    "ID",
                    terminal_text(b["id"].as_str().unwrap_or("-")).into_owned(),
                )
                .row("Trust", "unsigned")
                .row(
                    "Digest",
                    terminal_text(b["bundle_digest"].as_str().unwrap_or("-")).into_owned(),
                );
            if let Some(reg) = value["registry"].as_str() {
                d = d.row("Registry", terminal_text(reg).into_owned());
            }
            if let Some(desc) = b["description"]
                .as_str()
                .or_else(|| b["manifest"]["description"].as_str())
            {
                d = d.row("Description", terminal_text(desc).into_owned());
            }
            if let Some(pub_claim) = b["publisher_claim"]
                .as_str()
                .or_else(|| b["manifest"]["publisher"].as_str())
            {
                d = d.row("Publisher claim", terminal_text(pub_claim).into_owned());
            }
            d.render()
        }
        Command::BundleAdd { .. } => {
            let b = &value["bundle"];
            Detail::new("Bundle imported into immutable snapshot (unsigned)")
                .row("ID", terminal_text(b["id"].as_str().unwrap_or("-")).into_owned())
                .row("Trust", "unsigned")
                .row(
                    "Bundle digest",
                    terminal_text(b["bundle_digest"].as_str().unwrap_or("-")).into_owned(),
                )
                .row(
                    "Next",
                    format!(
                        "Run `keystone bundle plan {} --host <HOST>` to review requirements and fit.",
                        terminal_text(b["id"].as_str().unwrap_or("-"))
                    ),
                )
                .render()
        }
        Command::BundlePlan { .. } => {
            let p = &value["plan"];
            let mut d = Detail::new("Bundle plan (read-only, snapshot-bound)")
                .row(
                    "Bundle",
                    terminal_text(p["bundle_id"].as_str().unwrap_or("-")).into_owned(),
                )
                .row(
                    "Bundle digest",
                    terminal_text(p["bundle_digest"].as_str().unwrap_or("-")).into_owned(),
                )
                .row("Trust", "unsigned")
                .row(
                    "Publisher claim",
                    terminal_text(p["publisher_claim"].as_str().unwrap_or("-")).into_owned(),
                )
                .row(
                    "Host",
                    terminal_text(p["host"].as_str().unwrap_or("-")).into_owned(),
                )
                .row(
                    "Variant",
                    terminal_text(p["variant"]["id"].as_str().unwrap_or("-")).into_owned(),
                )
                .row(
                    "Management",
                    terminal_text(p["variant"]["management"].as_str().unwrap_or("-")).into_owned(),
                )
                .row(
                    "Engine match",
                    format!(
                        "{} (provenance: {})",
                        terminal_text(p["engine_match"]["status"].as_str().unwrap_or("-")),
                        terminal_text(p["engine_match"]["provenance"].as_str().unwrap_or("-"))
                    ),
                );
            if let Some(cm) = p.get("cache_match").and_then(Value::as_object) {
                let status = cm
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("not_applicable");
                if status != "not_applicable" {
                    let prov = cm.get("provenance").and_then(Value::as_str).unwrap_or("-");
                    let prof = cm
                        .get("profile")
                        .and_then(Value::as_str)
                        .map(|n| format!(" [{}]", terminal_text(n)))
                        .unwrap_or_default();
                    let unbound = if cm.get("bound").and_then(Value::as_bool) == Some(false) {
                        " (unbound; pass --cache NAME to enable)"
                    } else {
                        ""
                    };
                    d = d.row(
                        "Cache match",
                        format!(
                            "{}{prof} (provenance: {}){unbound}",
                            terminal_text(status),
                            terminal_text(prov)
                        ),
                    );
                }
            }
            d = d
                .row(
                    "Fit",
                    format!(
                        "{}{}",
                        terminal_text(p["fit"]["verdict"].as_str().unwrap_or("unknown")),
                        p["fit"]["reason"]
                            .as_str()
                            .map(|r| format!(" ({})", terminal_text(r)))
                            .unwrap_or_default()
                    ),
                )
                .row(
                    "Plan digest",
                    terminal_text(p["plan_digest"].as_str().unwrap_or("-")).into_owned(),
                );
            if let Some(dd) = p["deploy_digest"].as_str() {
                d = d.row("Deploy digest", terminal_text(dd).into_owned());
            }
            if let Some(reason) = p["variant"]["outside_reason"].as_str() {
                d = d.row("Outside reason", terminal_text(reason).into_owned());
            }
            if let Some(disc) = p["install_handoff"]["disclosure"].as_str() {
                d = d.row("Install notice", terminal_text(disc).into_owned());
            }
            if let Some(disc) = p["cache_install_handoff"]["disclosure"].as_str() {
                d = d.row("Cache notice", terminal_text(disc).into_owned());
            }
            if let Some(steps) = p["next_steps"]["steps"].as_array() {
                for step in steps {
                    let label = match step["step"].as_str().unwrap_or("step") {
                        "install" => "Step 1 (install)",
                        "register_and_approve" => "Step 2 (register)",
                        "cache_install" => "Step (cache)",
                        "deploy" => "Step 3 (deploy)",
                        _ => "Step",
                    };
                    let cmd = step["command"].as_str().unwrap_or("-");
                    d = d.row(label, terminal_text(cmd).into_owned());
                }
            }
            d.render()
        }
        Command::BundleDeploy { .. } => {
            let mut d = Detail::new("Deployment created from bundle")
                .row(
                    "Bundle",
                    terminal_text(value["bundle_id"].as_str().unwrap_or("-")).into_owned(),
                )
                .row(
                    "Variant",
                    terminal_text(value["variant"].as_str().unwrap_or("-")).into_owned(),
                )
                .row(
                    "Host",
                    terminal_text(value["host"].as_str().unwrap_or("-")).into_owned(),
                )
                .row(
                    "Engine",
                    terminal_text(value["engine"].as_str().unwrap_or("-")).into_owned(),
                );
            if let Some(cache) = value["cache"].as_str() {
                d = d.row("Cache", terminal_text(cache).into_owned());
            } else if value["no_cache"].as_bool() == Some(true) {
                d = d.row("Cache", "disabled (--no-cache)");
            }
            d.row(
                "Deployment ID",
                terminal_text(value["deployment_id"].as_str().unwrap_or("-")).into_owned(),
            )
            .row(
                "Revision",
                value["revision"].as_i64().unwrap_or(0).to_string(),
            )
            .row("Activated", render_activated_state(value))
            .render()
        }
        Command::BundleRemove { .. } => Detail::new("Imported bundle removed")
            .row(
                "Bundle",
                terminal_text(value["removed"].as_str().unwrap_or("-")).into_owned(),
            )
            .row(
                "Note",
                terminal_text(value["note"].as_str().unwrap_or("-")).into_owned(),
            )
            .render(),
        Command::BundlePack { check, .. } => {
            let mut d = Detail::new(if *check {
                "Bundle verified (content.json up to date)"
            } else {
                "Bundle packed (content.json written and verified)"
            })
            .row(
                "Bundle",
                terminal_text(value["bundle_id"].as_str().unwrap_or("-")).into_owned(),
            )
            .row(
                "Publisher claim",
                terminal_text(value["publisher_claim"].as_str().unwrap_or("-")).into_owned(),
            )
            .row(
                "Bundle digest",
                terminal_text(value["bundle_digest"].as_str().unwrap_or("-")).into_owned(),
            )
            .row(
                "Payload files",
                format!(
                    "{} ({} bytes)",
                    value["files"].as_u64().unwrap_or(0),
                    value["total_bytes"].as_u64().unwrap_or(0)
                ),
            );
            if let Some(cs) = value.get("cache_spec").and_then(Value::as_object) {
                let path = cs.get("path").and_then(Value::as_str).unwrap_or("-");
                let kind = cs.get("kind").and_then(Value::as_str).unwrap_or("-");
                let ver = cs.get("version").and_then(Value::as_str).unwrap_or("-");
                d = d.row(
                    "Cache spec",
                    format!(
                        "{} ({} {})",
                        terminal_text(path),
                        terminal_text(kind),
                        terminal_text(ver)
                    ),
                );
            }
            let mismatches: Vec<String> = value["variants"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|v| v["approval_mismatches_empty"].as_bool() == Some(false))
                .filter_map(|v| v["id"].as_str().map(ToOwned::to_owned))
                .collect();
            if !mismatches.is_empty() {
                d = d.row(
                    "Approval mismatch",
                    format!(
                        "variants have undeclared approvals: {} (update approvals_requested in bundle.yaml)",
                        mismatches.join(", ")
                    ),
                );
            }
            d.render()
        }
        Command::BundleSetup { .. } => {
            if value["status"].as_str() == Some("awaiting_host_registration") {
                Detail::new("Engine installed; register on target host to continue")
                    .row(
                        "Bundle",
                        terminal_text(value["bundle_id"].as_str().unwrap_or("-")).into_owned(),
                    )
                    .row(
                        "Host",
                        terminal_text(value["host"].as_str().unwrap_or("-")).into_owned(),
                    )
                    .row(
                        "Installed path",
                        terminal_text(value["installed_path"].as_str().unwrap_or("-")).into_owned(),
                    )
                    .row(
                        "Next",
                        terminal_text(value["registration_command"].as_str().unwrap_or("-"))
                            .into_owned(),
                    )
                    .render()
            } else {
                Detail::new("Deployment created from bundle")
                    .row(
                        "Bundle",
                        terminal_text(value["bundle_id"].as_str().unwrap_or("-")).into_owned(),
                    )
                    .row(
                        "Variant",
                        terminal_text(value["variant"].as_str().unwrap_or("-")).into_owned(),
                    )
                    .row(
                        "Host",
                        terminal_text(value["host"].as_str().unwrap_or("-")).into_owned(),
                    )
                    .row(
                        "Engine",
                        terminal_text(value["engine"].as_str().unwrap_or("-")).into_owned(),
                    )
                    .row(
                        "Deployment ID",
                        terminal_text(value["deployment_id"].as_str().unwrap_or("-")).into_owned(),
                    )
                    .row(
                        "Revision",
                        value["revision"].as_i64().unwrap_or(0).to_string(),
                    )
                    .row("Activated", render_activated_state(value))
                    .render()
            }
        }
        _ => serde_json::to_string_pretty(value).unwrap_or_default(),
    }
}

fn render_activated_state(value: &Value) -> String {
    if value["activated"].as_bool().unwrap_or(false) {
        if let Some(state) = value
            .pointer("/deployment/observed_state")
            .and_then(Value::as_str)
        {
            format!("yes ({})", terminal_text(state))
        } else {
            "yes".to_owned()
        }
    } else {
        "no (stopped)".to_owned()
    }
}

fn join_str_array(val: &Value) -> String {
    let items: Vec<String> = val
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|s| terminal_text(s).into_owned())
        .collect();
    if items.is_empty() {
        "none".to_owned()
    } else {
        items.join(", ")
    }
}
