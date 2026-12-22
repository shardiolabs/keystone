//! ADR 0045 / SPEC §§4.2, 14, 15.1–15.3: CLI commands for owner-added local/Git
//! registries and distributable model bundles.
//!
//! Local directories are always scanned and read under the invoking user's own
//! permissions and staged to the management API as verified bytes; management
//! never opens arbitrary client-supplied paths.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use keystone_agent::bundles::{
    read_local_bundle, read_local_bundle_at_subpath, scan_local_registry, summarize_scanned_bundle,
    StagedBundle,
};
use keystone_config::bundle::{
    parse_bundle_selector, validate_bundle_id, validate_git_ref, validate_git_url,
    validate_registry_name, BundleError, BundleSelector,
};
use keystone_config::engine_install::normalize_confirmation_digest;
use keystone_store::bundles::{
    DiscoveredBundleSummary, DiscoveredVariantSummary, RegistryDiscoverySnapshot,
};
use reqwest::Method;
use serde_json::{json, Value};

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

fn encode_segment(value: &str) -> String {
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
    )
}

fn scanned_to_snapshot(
    scanned: &keystone_agent::bundles::ScannedRegistry,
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

fn staged_upload_json(staged: &StagedBundle, registry_name: Option<&str>) -> Value {
    let files_hex: BTreeMap<String, String> = staged
        .payload_files
        .iter()
        .map(|(k, v)| (k.clone(), encode_hex(v)))
        .collect();
    json!({
        "staged": {
            "manifest_hex": encode_hex(&staged.manifest_bytes),
            "content_manifest_hex": encode_hex(&staged.content_manifest_bytes),
            "files_hex": files_hex,
            "provenance": staged.provenance,
            "registry_name": registry_name,
        }
    })
}

pub async fn execute(
    command: &Command,
    config: Option<&Path>,
    state_dir: &Path,
) -> Result<Value, StructuredError> {
    let api = RoleClient::with_timeout(state_dir, config, Duration::from_secs(120))?;
    match command {
        Command::RegistryAdd {
            source,
            name,
            reference,
        } => {
            validate_registry_name(name).map_err(from_bundle_err)?;
            let is_url = source.contains("://")
                || source.to_ascii_lowercase().starts_with("file:")
                || source.to_ascii_lowercase().starts_with("ext:")
                || source.contains("::");
            if is_url {
                validate_git_url(source).map_err(from_bundle_err)?;
                if let Some(r) = reference {
                    validate_git_ref(r).map_err(from_bundle_err)?;
                }
                api.request(
                    Method::POST,
                    "/registries",
                    Some(json!({
                        "name": name,
                        "kind": "git",
                        "source": source,
                        "ref": reference,
                    })),
                )
                .await
            } else {
                if reference.is_some() {
                    return Err(err(
                        "invalid_config",
                        "--ref is only valid for Git registries",
                    ));
                }
                let path = Path::new(source);
                let canonical = std::fs::canonicalize(path)
                    .map_err(|e| err("local_source_unreadable", format!("{source}: {e}")))?;
                let scanned = scan_local_registry(&canonical).map_err(from_bundle_err)?;
                let snapshot = scanned_to_snapshot(&scanned);
                api.request(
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
                .await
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
                let source = reg["source"]
                    .as_str()
                    .ok_or_else(|| err("internal", "Registry missing source path"))?;
                let scanned = scan_local_registry(Path::new(source)).map_err(from_bundle_err)?;
                let snapshot = scanned_to_snapshot(&scanned);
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
            api.request(Method::DELETE, &format!("/registries/{seg}"), None)
                .await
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
        } => {
            let parsed = parse_bundle_selector(selector, reference.as_deref(), path.as_deref())
                .map_err(from_bundle_err)?;
            match parsed {
                BundleSelector::LocalPath(dir) => {
                    let (staged, _) = read_local_bundle(&dir).map_err(from_bundle_err)?;
                    api.request(
                        Method::POST,
                        "/bundles",
                        Some(staged_upload_json(&staged, None)),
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
                            }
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
                        let source = reg["source"]
                            .as_str()
                            .ok_or_else(|| err("internal", "Registry missing source path"))?;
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
                        let (staged, _) = read_local_bundle_at_subpath(Path::new(source), rel)
                            .map_err(from_bundle_err)?;
                        api.request(
                            Method::POST,
                            "/bundles",
                            Some(staged_upload_json(&staged, Some(&registry))),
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
                                }
                            })),
                        )
                        .await
                    }
                }
            }
        }
        Command::BundlePlan {
            bundle_id,
            host,
            variant,
            engine,
            name,
        } => {
            validate_bundle_id(bundle_id).map_err(from_bundle_err)?;
            let seg = encode_segment(bundle_id);
            api.request(
                Method::POST,
                &format!("/bundles/{seg}/plan"),
                Some(json!({
                    "host": host.as_deref().unwrap_or("standalone"),
                    "variant": variant,
                    "engine": engine,
                    "deployment_name": name,
                })),
            )
            .await
        }
        Command::BundleDeploy {
            bundle_id,
            variant,
            host,
            engine,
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
            let mut result = api
                .request(
                    Method::POST,
                    &format!("/bundles/{seg}/deploy"),
                    Some(json!({
                        "variant": variant,
                        "host": host.as_deref().unwrap_or("standalone"),
                        "engine": engine,
                        "confirm": digest.as_ref(),
                        "deployment_name": name,
                        "activate": activate,
                    })),
                )
                .await?;
            if *wait {
                if let Some(op_id) = result
                    .pointer("/activation/operation_id")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
                {
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(600);
                    loop {
                        let snap = api.request(Method::GET, "/snapshot", None).await?;
                        if let Some(op) = snap["operations"]
                            .as_array()
                            .and_then(|ops| ops.iter().find(|o| o["id"] == op_id.as_str()))
                        {
                            let state = op["state"].as_str().unwrap_or("");
                            if state == "succeeded" {
                                result["activation"]["state"] = json!("succeeded");
                                break;
                            }
                            if matches!(state, "failed" | "cancelled") {
                                let detail =
                                    op["failure_reason"].as_str().unwrap_or("activation failed");
                                return Err(err("operation_failed", detail));
                            }
                        }
                        if tokio::time::Instant::now() >= deadline {
                            return Err(err(
                                "activation_timeout",
                                "timed out waiting for bundle deployment activation",
                            ));
                        }
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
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
                )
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
            if let Some(steps) = p["next_steps"]["steps"].as_array() {
                for step in steps {
                    let label = match step["step"].as_str().unwrap_or("step") {
                        "install" => "Step 1 (install)",
                        "register_and_approve" => "Step 2 (register)",
                        "deploy" => "Step 3 (deploy)",
                        _ => "Step",
                    };
                    let cmd = step["command"].as_str().unwrap_or("-");
                    d = d.row(label, terminal_text(cmd).into_owned());
                }
            }
            d.render()
        }
        Command::BundleDeploy { .. } => Detail::new("Deployment created from bundle")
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
            .row(
                "Activated",
                if value["activated"].as_bool().unwrap_or(false) {
                    "yes"
                } else {
                    "no (stopped)"
                },
            )
            .render(),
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
        _ => serde_json::to_string_pretty(value).unwrap_or_default(),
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
