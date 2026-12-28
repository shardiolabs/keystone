//! ADR 0045 / ADR 0044 §3: interactive guided terminal setup for model bundles.
//!
//! Orchestrates the existing management API routes (`POST /bundles`,
//! `POST /bundles/{id}/plan`, `POST /bundles/{id}/install/preview`,
//! `POST /bundles/{id}/install`, `GET /operations/{id}`, `engine add`, and
//! `POST /bundles/{id}/deploy`) in one terminal session while strictly
//! preserving the three separate confirmation gates:
//! 1. Engine installation (plain-English standard-mode risk disclosure + typed
//!    `<engine>:<bundle_id>` phrase bound to the server preview digest).
//! 2. Engine registration and explicit approval of any derived options, paths,
//!    environment variables, or remote code.
//! 3. Managed deployment creation bound to a fresh `deploy_digest`.

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use keystone_config::bundle::{parse_bundle_selector, validate_bundle_id, BundleSelector};
use keystone_config::engine_install::normalize_confirmation_digest;
use reqwest::Method;
use serde_json::{json, Value};

use crate::bundles::{encode_segment, import_bundle_selector};
use crate::client::RoleClient;
use crate::grammar::{Command, DriftChoice};
use crate::output::{terminal_text, StructuredError};

const INSTALL_POLL_INTERVAL: Duration = Duration::from_secs(2);

pub struct SetupOptions<'a> {
    pub selector: &'a str,
    pub reference: Option<&'a str>,
    pub path: Option<&'a str>,
    pub host: Option<&'a str>,
    pub variant: Option<&'a str>,
    pub engine: Option<&'a str>,
    pub name: Option<&'a str>,
    pub replace: bool,
    pub activate: bool,
    pub wait: bool,
}

fn err(code: &'static str, message: impl Into<String>) -> StructuredError {
    StructuredError {
        code,
        message: message.into(),
        retry_after_ms: None,
    }
}

pub async fn execute(
    opts: &SetupOptions<'_>,
    config: Option<&Path>,
    state_dir: &Path,
) -> Result<Value, StructuredError> {
    let stdin = std::io::stdin();
    let is_tty = stdin.is_terminal();
    let mut input = stdin.lock();
    let mut output = std::io::stderr();
    execute_with_io(opts, config, state_dir, is_tty, &mut input, &mut output).await
}

pub async fn execute_with_io<R: BufRead, W: Write>(
    opts: &SetupOptions<'_>,
    config: Option<&Path>,
    state_dir: &Path,
    is_tty: bool,
    input: &mut R,
    output: &mut W,
) -> Result<Value, StructuredError> {
    if !is_tty {
        return Err(err(
            "interactive_terminal_required",
            "keystone bundle setup requires an interactive terminal. For non-interactive scripts, run `keystone bundle add`, `keystone bundle plan`, `keystone engine install --bundle ... --confirm <DIGEST>`, `keystone engine add`, and `keystone bundle deploy --confirm <DIGEST>`.",
        ));
    }

    let api = RoleClient::with_timeout(state_dir, config, Duration::from_secs(120))?;
    let host_name = opts.host.unwrap_or("standalone");

    // Step 0: Import the bundle or resolve an already-imported bundle ID.
    let bundle_id = resolve_or_import_bundle(&api, state_dir, opts, input, output).await?;

    // Inspect the imported bundle to enumerate variants and approvals.
    let seg = encode_segment(&bundle_id);
    let detail = api
        .request(Method::GET, &format!("/bundles/{seg}"), None)
        .await?;
    let variants = detail
        .pointer("/bundle/manifest/variants")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if variants.is_empty() {
        return Err(err(
            "invalid_bundle",
            format!("Bundle {bundle_id} declares no variants"),
        ));
    }

    let chosen_variant = choose_variant(&variants, opts.variant, input, output)?;
    let variant_id = chosen_variant["id"]
        .as_str()
        .ok_or_else(|| err("invalid_bundle", "Selected variant has no id"))?
        .to_owned();
    if chosen_variant["management"].as_str() == Some("outside_keystone") {
        let reason = chosen_variant["reason"]
            .as_str()
            .unwrap_or("This variant is documented for use outside Keystone.");
        let readme = chosen_variant["readme"].as_str().unwrap_or("-");
        let _ = writeln!(
            output,
            "Variant {} is outside_keystone: {} (see {})",
            terminal_text(&variant_id),
            terminal_text(reason),
            terminal_text(readme)
        );
        return Err(err(
            "bundle_outside_keystone",
            format!("Variant {variant_id} cannot be deployed by Keystone: {reason}"),
        ));
    }

    // Step 1: Compute read-only plan.
    let mut active_engine: Option<String> = opts.engine.map(ToOwned::to_owned);
    let mut activate = opts.activate;
    let mut plan_resp = request_plan(
        &api,
        &seg,
        host_name,
        &variant_id,
        active_engine.as_deref(),
        opts.name,
        activate,
    )
    .await?;
    print_plan_summary(&plan_resp["plan"], output);

    // Step 2: Resolve engine (matched profile, manual binding, or separate install + register).
    let match_status = plan_resp
        .pointer("/plan/engine_match/status")
        .and_then(Value::as_str)
        .unwrap_or("missing");
    match match_status {
        "receipt_matched" | "manual_binding" => {
            let profile = plan_resp
                .pointer("/plan/engine_match/profile")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .or_else(|| active_engine.clone())
                .ok_or_else(|| err("internal", "Plan matched an engine without a profile name"))?;
            if match_status == "manual_binding" {
                if let Some(warn) = plan_resp
                    .pointer("/plan/engine_match/warning")
                    .and_then(Value::as_str)
                {
                    let _ = writeln!(output, "Note: {}", terminal_text(warn));
                }
            }
            active_engine = Some(profile);
        }
        _ => {
            let choice = prompt_line(
                input,
                output,
                &format!(
                    "No matching engine profile found on {}. Install from bundle [i], bind an existing profile [e], or cancel [c]? [i/e/c]: ",
                    terminal_text(host_name)
                ),
            )?;
            match choice.to_ascii_lowercase().as_str() {
                "e" => {
                    let chosen = prompt_line(
                        input,
                        output,
                        &format!(
                            "Existing engine profile name on {}: ",
                            terminal_text(host_name)
                        ),
                    )?;
                    if chosen.is_empty() {
                        return Err(err("confirmation_required", "Bundle setup cancelled"));
                    }
                    active_engine = Some(chosen);
                    plan_resp = request_plan(
                        &api,
                        &seg,
                        host_name,
                        &variant_id,
                        active_engine.as_deref(),
                        opts.name,
                        activate,
                    )
                    .await?;
                    print_plan_summary(&plan_resp["plan"], output);
                    let new_status = plan_resp
                        .pointer("/plan/engine_match/status")
                        .and_then(Value::as_str)
                        .unwrap_or("missing");
                    if new_status == "missing" {
                        return Err(err(
                            "profile_not_published",
                            format!(
                                "Engine profile {} was not found on host {host_name}",
                                active_engine.as_deref().unwrap_or("<unknown>")
                            ),
                        ));
                    }
                }
                "i" => {
                    // Gate 1 (ADR 0044 §3): preview + plain-English disclosure + typed `<engine>:<bundle_id>`.
                    let (installed_path, suggested_name, engine_family) =
                        run_engine_install_gate(&api, &seg, host_name, &variant_id, input, output)
                            .await?;

                    // Gate 2 (ADR 0018 / ADR 0045 §4): separate registration & approvals.
                    let derived = extract_derived_approvals(&detail, &variant_id);
                    if !is_local_standalone(state_dir, config, host_name) {
                        let cmd =
                            format_engine_add_command(&installed_path, &suggested_name, &derived);
                        let _ = writeln!(
                            output,
                            "\nEngine installed on remote host {}. Register and approve it directly on that host, then deploy:",
                            terminal_text(host_name)
                        );
                        let _ = writeln!(output, "  {cmd}");
                        return Ok(json!({
                            "status": "awaiting_host_registration",
                            "bundle_id": bundle_id,
                            "variant": variant_id,
                            "host": host_name,
                            "installed_path": installed_path,
                            "registration_command": cmd,
                        }));
                    }

                    let registered_name = run_local_registration_gate(
                        &installed_path,
                        &engine_family,
                        &suggested_name,
                        &derived,
                        config,
                        state_dir,
                        input,
                        output,
                    )
                    .await?;
                    active_engine = Some(registered_name);

                    // Re-plan against the newly registered profile so deploy_digest
                    // binds its measured fingerprint and policy revision.
                    plan_resp = request_plan(
                        &api,
                        &seg,
                        host_name,
                        &variant_id,
                        active_engine.as_deref(),
                        opts.name,
                        activate,
                    )
                    .await?;
                    print_plan_summary(&plan_resp["plan"], output);
                }
                _ => {
                    return Err(err("confirmation_required", "Bundle setup cancelled"));
                }
            }
        }
    }

    let engine_name = active_engine.ok_or_else(|| {
        err(
            "invalid_config",
            "No engine profile selected for deployment",
        )
    })?;

    // Step 3 (Gate 3 — ADR 0045 §4): confirm activation preference and deploy.
    if !activate {
        let act_answer = prompt_line(
            input,
            output,
            "Activate deployment immediately after creating? [Y/n]: ",
        )?;
        let low = act_answer.to_ascii_lowercase();
        if low.is_empty() || low == "y" || low == "yes" {
            activate = true;
            plan_resp = request_plan(
                &api,
                &seg,
                host_name,
                &variant_id,
                Some(&engine_name),
                opts.name,
                true,
            )
            .await?;
        }
    }

    let deploy_digest_raw = plan_resp
        .pointer("/plan/deploy_digest")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            err(
                "confirmation_required",
                "Plan did not produce a deploy_digest; verify the engine profile is registered and healthy",
            )
        })?;
    let deploy_digest = normalize_confirmation_digest(deploy_digest_raw).ok_or_else(|| {
        err(
            "internal",
            "Server returned a malformed deploy confirmation digest",
        )
    })?;

    let _ = writeln!(output, "\nDeployment confirmation (Step 3 of 3):");
    let _ = writeln!(output, "  Bundle         {}", terminal_text(&bundle_id));
    let _ = writeln!(output, "  Variant        {}", terminal_text(&variant_id));
    let _ = writeln!(output, "  Host           {}", terminal_text(host_name));
    let _ = writeln!(output, "  Engine         {}", terminal_text(&engine_name));
    let _ = writeln!(
        output,
        "  Activate       {}",
        if activate { "yes" } else { "no (stopped)" }
    );
    let _ = writeln!(output, "  Deploy digest  {}", deploy_digest.as_ref());

    let confirm_deploy = prompt_line(input, output, "Create this deployment? [y/N]: ")?;
    let low = confirm_deploy.to_ascii_lowercase();
    if low != "y" && low != "yes" {
        return Err(err("confirmation_required", "Bundle deployment cancelled"));
    }

    let mut result = api
        .request(
            Method::POST,
            &format!("/bundles/{seg}/deploy"),
            Some(json!({
                "variant": variant_id,
                "host": host_name,
                "engine": engine_name,
                "confirm": deploy_digest.as_ref(),
                "deployment_name": opts.name,
                "activate": activate,
            })),
        )
        .await?;

    let should_wait = if activate {
        if opts.wait {
            true
        } else {
            let w = prompt_line(input, output, "Wait until the deployment is ready? [Y/n]: ")?;
            let wl = w.to_ascii_lowercase();
            wl.is_empty() || wl == "y" || wl == "yes"
        }
    } else {
        false
    };

    if should_wait {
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
            let _ = writeln!(output, "Waiting for deployment {dep_id} to become ready...");
            let waited =
                crate::client::wait_for_activation(state_dir, config, &dep_id, &op_id, deadline_ms)
                    .await?;
            result["activation"]["state"] = json!("succeeded");
            result["deployment"] = waited["deployment"].clone();
        }
    }

    Ok(result)
}

async fn resolve_or_import_bundle<R: BufRead, W: Write>(
    api: &RoleClient,
    state_dir: &Path,
    opts: &SetupOptions<'_>,
    input: &mut R,
    output: &mut W,
) -> Result<String, StructuredError> {
    match parse_bundle_selector(opts.selector, opts.reference, opts.path) {
        Ok(parsed) => match import_bundle_selector(api, state_dir, &parsed, opts.replace).await {
            Ok(resp) => {
                let id = resp
                    .pointer("/bundle/id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err("internal", "Import response missing bundle.id"))?
                    .to_owned();
                let digest = resp
                    .pointer("/bundle/bundle_digest")
                    .and_then(Value::as_str)
                    .unwrap_or("-");
                let _ = writeln!(
                    output,
                    "Imported unsigned bundle {} ({})",
                    terminal_text(&id),
                    terminal_text(digest)
                );
                Ok(id)
            }
            Err(e) if e.code == "bundle_already_imported" && !opts.replace => {
                let existing_id = guess_imported_id(api, &parsed).await?;
                let answer = prompt_line(
                        input,
                        output,
                        &format!(
                            "Bundle {} is already imported. Use existing snapshot [u], replace from source [r], or cancel [c]? [u/r/c]: ",
                            terminal_text(&existing_id)
                        ),
                    )?;
                match answer.to_ascii_lowercase().as_str() {
                    "u" | "" => Ok(existing_id),
                    "r" => {
                        let resp = import_bundle_selector(api, state_dir, &parsed, true).await?;
                        let id = resp
                            .pointer("/bundle/id")
                            .and_then(Value::as_str)
                            .unwrap_or(&existing_id)
                            .to_owned();
                        let _ = writeln!(
                            output,
                            "Replaced imported snapshot for {}",
                            terminal_text(&id)
                        );
                        Ok(id)
                    }
                    _ => Err(err("confirmation_required", "Bundle setup cancelled")),
                }
            }
            Err(e) => Err(e),
        },
        Err(_) if opts.reference.is_none() && opts.path.is_none() => {
            validate_bundle_id(opts.selector).map_err(|e| err(e.code, e.message))?;
            let seg = encode_segment(opts.selector);
            let show = api
                .request(Method::GET, &format!("/bundles/{seg}"), None)
                .await?;
            if show["imported"].as_bool() != Some(true) {
                return Err(err(
                    "bundle_not_found",
                    format!(
                        "Bundle {} is not imported; pass REGISTRY/ID, a Git URL, or ./path to import it",
                        opts.selector
                    ),
                ));
            }
            Ok(opts.selector.to_owned())
        }
        Err(e) => Err(err(e.code, e.message)),
    }
}

async fn guess_imported_id(
    api: &RoleClient,
    selector: &BundleSelector,
) -> Result<String, StructuredError> {
    match selector {
        BundleSelector::Registry { bundle_id, .. } => Ok(bundle_id.clone()),
        BundleSelector::LocalPath(dir) => {
            let (_, verified) = keystone_agent::bundles::read_local_bundle(dir)
                .map_err(|e| err(e.code, e.message))?;
            Ok(verified.manifest.id)
        }
        BundleSelector::Git { url, path, .. } => {
            let list = api.request(Method::GET, "/bundles", None).await?;
            let target_path = path.as_deref().unwrap_or("");
            if let Some(found) = list["imported"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|b| {
                    let src = &b["source"];
                    src["repository"].as_str() == Some(url.as_str())
                        && src["path"].as_str().unwrap_or("") == target_path
                })
                .and_then(|b| b["id"].as_str())
            {
                return Ok(found.to_owned());
            }
            Err(err(
                "bundle_already_imported",
                "Bundle is already imported; re-run with --replace or pass its imported bundle ID directly",
            ))
        }
    }
}

fn choose_variant<R: BufRead, W: Write>(
    variants: &[Value],
    requested: Option<&str>,
    input: &mut R,
    output: &mut W,
) -> Result<Value, StructuredError> {
    if let Some(req) = requested {
        return variants
            .iter()
            .find(|v| v["id"].as_str() == Some(req))
            .cloned()
            .ok_or_else(|| {
                err(
                    "variant_not_found",
                    format!("Variant {req} was not found in this bundle"),
                )
            });
    }
    if variants.len() == 1 {
        return Ok(variants[0].clone());
    }
    let _ = writeln!(output, "Available variants:");
    for (idx, v) in variants.iter().enumerate() {
        let id = v["id"].as_str().unwrap_or("-");
        let mgmt = v["management"].as_str().unwrap_or("-");
        let os = v
            .pointer("/hardware/os")
            .and_then(Value::as_str)
            .unwrap_or("-");
        let arch = v
            .pointer("/hardware/arch")
            .and_then(Value::as_str)
            .unwrap_or("-");
        let _ = writeln!(
            output,
            "  {}. {} ({}/{}, {})",
            idx + 1,
            terminal_text(id),
            terminal_text(os),
            terminal_text(arch),
            terminal_text(mgmt)
        );
    }
    let pick = prompt_line(
        input,
        output,
        &format!("Select variant [1-{}]: ", variants.len()),
    )?;
    let num: usize = pick
        .parse()
        .map_err(|_| err("invalid_config", "Enter a variant number from the list"))?;
    if num == 0 || num > variants.len() {
        return Err(err("invalid_config", "Variant selection out of range"));
    }
    Ok(variants[num - 1].clone())
}

async fn request_plan(
    api: &RoleClient,
    encoded_bundle_id: &str,
    host: &str,
    variant: &str,
    engine: Option<&str>,
    deployment_name: Option<&str>,
    activate: bool,
) -> Result<Value, StructuredError> {
    api.request(
        Method::POST,
        &format!("/bundles/{encoded_bundle_id}/plan"),
        Some(json!({
            "host": host,
            "variant": variant,
            "engine": engine,
            "deployment_name": deployment_name,
            "activate": activate,
        })),
    )
    .await
}

fn print_plan_summary<W: Write>(plan: &Value, output: &mut W) {
    let _ = writeln!(output, "\nBundle plan (read-only, unsigned):");
    let _ = writeln!(
        output,
        "  Bundle       {} ({})",
        terminal_text(plan["bundle_id"].as_str().unwrap_or("-")),
        terminal_text(plan["publisher_claim"].as_str().unwrap_or("-"))
    );
    let _ = writeln!(
        output,
        "  Host         {}",
        terminal_text(plan["host"].as_str().unwrap_or("-"))
    );
    let _ = writeln!(
        output,
        "  Variant      {}",
        terminal_text(
            plan.pointer("/variant/id")
                .and_then(Value::as_str)
                .unwrap_or("-")
        )
    );
    let _ = writeln!(
        output,
        "  Engine       {} (provenance: {})",
        terminal_text(
            plan.pointer("/engine_match/status")
                .and_then(Value::as_str)
                .unwrap_or("-")
        ),
        terminal_text(
            plan.pointer("/engine_match/provenance")
                .and_then(Value::as_str)
                .unwrap_or("-")
        )
    );
    let fit = plan
        .pointer("/fit/verdict")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let fit_reason = plan
        .pointer("/fit/reason")
        .and_then(Value::as_str)
        .map(|r| format!(" ({})", terminal_text(r)))
        .unwrap_or_default();
    let _ = writeln!(
        output,
        "  Fit          {}{}",
        terminal_text(fit),
        fit_reason
    );
}

async fn run_engine_install_gate<R: BufRead, W: Write>(
    api: &RoleClient,
    encoded_bundle_id: &str,
    host: &str,
    variant: &str,
    input: &mut R,
    output: &mut W,
) -> Result<(PathBuf, String, String), StructuredError> {
    let preview = api
        .request(
            Method::POST,
            &format!("/bundles/{encoded_bundle_id}/install/preview"),
            Some(json!({
                "host": host,
                "variant": variant,
            })),
        )
        .await?;
    let digest = preview["digest"]
        .as_str()
        .ok_or_else(|| err("internal", "Install preview missing confirmation digest"))?
        .to_owned();
    let disclosure = preview["disclosure"]
        .as_str()
        .ok_or_else(|| err("internal", "Install preview missing disclosure"))?;
    let confirm_phrase = preview["confirm_phrase"]
        .as_str()
        .ok_or_else(|| err("internal", "Install preview missing confirm_phrase"))?;
    let engine_family = preview["engine"].as_str().unwrap_or("engine").to_owned();
    let backend = preview
        .pointer("/plan/spec/build/backend")
        .and_then(Value::as_str)
        .unwrap_or("cmake")
        .to_owned();

    let _ = writeln!(output, "\nEngine installation preview (Step 1 of 3):");
    let _ = writeln!(output, "  Engine       {}", terminal_text(&engine_family));
    let _ = writeln!(
        output,
        "  Mode         {}",
        terminal_text(
            preview
                .pointer("/plan/mode")
                .and_then(Value::as_str)
                .unwrap_or("standard")
        )
    );
    if let Some(dest) = preview.pointer("/plan/destination").and_then(Value::as_str) {
        let _ = writeln!(output, "  Destination  {}", terminal_text(dest));
    }
    let _ = writeln!(output, "  Plan digest  {}", terminal_text(&digest));

    // Preserves ADR 0044 §3: requires exact typed `<engine>:<bundle_id>` phrase.
    crate::engine::confirm_bundle_install_io(
        confirm_phrase,
        disclosure,
        false,
        true,
        input,
        output,
    )?;

    let started = api
        .request(
            Method::POST,
            &format!("/bundles/{encoded_bundle_id}/install"),
            Some(json!({
                "host": host,
                "variant": variant,
                "digest": digest,
                "confirm_phrase": confirm_phrase,
            })),
        )
        .await?;

    let op_id = started["operation_id"]
        .as_str()
        .or_else(|| {
            started
                .pointer("/operation/operation_id")
                .and_then(Value::as_str)
        })
        .ok_or_else(|| err("internal", "Install response missing operation_id"))?
        .to_owned();
    let _ = writeln!(
        output,
        "Engine installation started (operation {}). Waiting for completion...",
        terminal_text(&op_id)
    );

    let encoded_op = encode_segment(&op_id);
    let encoded_host = encode_segment(host);
    let mut last_state = String::new();
    let terminal = loop {
        let status = api
            .request(
                Method::GET,
                &format!("/operations/{encoded_op}?host={encoded_host}"),
                None,
            )
            .await?;
        let state = status["state"].as_str().unwrap_or("unknown").to_owned();
        if state != last_state {
            let _ = writeln!(output, "  install state: {}", terminal_text(&state));
            last_state = state.clone();
        }
        match state.as_str() {
            "installed" => break status,
            "failed" | "cancelled" | "outcome_unknown" => {
                let reason = status["error"]
                    .as_str()
                    .or_else(|| status["failure"].as_str())
                    .unwrap_or("see operation status for diagnostics");
                return Err(err(
                    "engine_install_failed",
                    format!(
                        "Engine installation operation {op_id} ended in state {state}: {reason}. Inspect with `keystone engine install status {op_id} --host {host}`."
                    ),
                ));
            }
            _ => {
                tokio::time::sleep(INSTALL_POLL_INTERVAL).await;
            }
        }
    };

    let dir = terminal["directory"]
        .as_str()
        .ok_or_else(|| err("internal", "Completed install status missing directory"))?;
    let leaf = if backend == "python_wheel" {
        "venv"
    } else {
        "prefix"
    };
    let installed_path = PathBuf::from(dir).join(leaf);
    let suggested_name = terminal["registration_name"]
        .as_str()
        .unwrap_or(&engine_family)
        .to_owned();
    Ok((installed_path, suggested_name, engine_family))
}

#[derive(Default)]
struct BundleApprovals {
    options: Vec<String>,
    paths: Vec<PathBuf>,
    env: Vec<String>,
    remote_code: bool,
}

fn extract_derived_approvals(detail: &Value, variant_id: &str) -> BundleApprovals {
    let Some(variants) = detail
        .pointer("/bundle/lock/variants")
        .and_then(Value::as_array)
    else {
        return BundleApprovals::default();
    };
    let Some(v) = variants
        .iter()
        .find(|v| v["id"].as_str() == Some(variant_id))
    else {
        return BundleApprovals::default();
    };
    let derived = &v["derived_approvals"];
    let str_vec = |key: &str| -> Vec<String> {
        derived[key]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(ToOwned::to_owned)
            .collect()
    };
    BundleApprovals {
        options: str_vec("options"),
        paths: str_vec("paths").into_iter().map(PathBuf::from).collect(),
        env: str_vec("env"),
        remote_code: derived["remote_code"].as_bool().unwrap_or(false),
    }
}

fn format_engine_add_command(path: &Path, name: &str, approvals: &BundleApprovals) -> String {
    let quoted_path = format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"));
    let mut parts = vec![
        "keystone".to_owned(),
        "engine".to_owned(),
        "add".to_owned(),
        quoted_path,
        "--name".to_owned(),
        name.to_owned(),
    ];
    for opt in &approvals.options {
        parts.push("--approve-option".to_owned());
        parts.push(opt.clone());
    }
    for p in &approvals.paths {
        parts.push("--approve-path".to_owned());
        parts.push(p.to_string_lossy().into_owned());
    }
    for e in &approvals.env {
        parts.push("--approve-env".to_owned());
        parts.push(e.clone());
    }
    if approvals.remote_code {
        parts.push("--allow-remote-code".to_owned());
    }
    parts.join(" ")
}

#[allow(clippy::too_many_arguments)]
async fn run_local_registration_gate<R: BufRead, W: Write>(
    installed_path: &Path,
    engine_family: &str,
    suggested_name: &str,
    approvals: &BundleApprovals,
    config: Option<&Path>,
    state_dir: &Path,
    input: &mut R,
    output: &mut W,
) -> Result<String, StructuredError> {
    let _ = writeln!(output, "\nEngine registration and approvals (Step 2 of 3):");
    let _ = writeln!(
        output,
        "  Installed path  {}",
        terminal_text(installed_path.to_string_lossy())
    );
    let _ = writeln!(
        output,
        "  Approvals       options={}, paths={}, env={}, remote_code={}",
        if approvals.options.is_empty() {
            "none".to_owned()
        } else {
            approvals.options.join(", ")
        },
        if approvals.paths.is_empty() {
            "none".to_owned()
        } else {
            approvals
                .paths
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join(", ")
        },
        if approvals.env.is_empty() {
            "none".to_owned()
        } else {
            approvals.env.join(", ")
        },
        if approvals.remote_code { "yes" } else { "no" }
    );
    let default_name = if suggested_name.is_empty() {
        engine_family
    } else {
        suggested_name
    };
    let name_input = prompt_line(
        input,
        output,
        &format!(
            "Profile name to register [{}]: ",
            terminal_text(default_name)
        ),
    )?;
    let profile_name = if name_input.is_empty() {
        default_name.to_owned()
    } else {
        name_input
    };
    let consent = prompt_line(
        input,
        output,
        "Register this installation and grant the listed approvals? [y/N]: ",
    )?;
    let low = consent.to_ascii_lowercase();
    if low != "y" && low != "yes" {
        return Err(err(
            "confirmation_required",
            "Engine registration cancelled; the installation remains on disk and can be registered later with `keystone engine add`",
        ));
    }

    let add_cmd = Command::EngineAdd {
        path: Some(installed_path.to_path_buf()),
        name: Some(profile_name.clone()),
        deep_park: None,
        drift: DriftChoice::Warn,
        args: Vec::new(),
        approved_options: approvals.options.clone(),
        approved_paths: approvals.paths.clone(),
        env: Vec::new(),
        approved_env: approvals.env.clone(),
        allow_remote_code: approvals.remote_code,
    };
    crate::engine::execute(&add_cmd, config, state_dir).await?;
    let _ = writeln!(
        output,
        "Registered engine profile {}",
        terminal_text(&profile_name)
    );
    Ok(profile_name)
}

fn is_local_standalone(state_dir: &Path, config: Option<&Path>, host: &str) -> bool {
    if host == "standalone" {
        return true;
    }
    crate::local_role::resolve(state_dir, config).is_ok_and(|target| target.role == "standalone")
}

fn prompt_line<R: BufRead, W: Write>(
    input: &mut R,
    output: &mut W,
    prompt: &str,
) -> Result<String, StructuredError> {
    let _ = write!(output, "{prompt}");
    let _ = output.flush();
    let mut line = String::new();
    input
        .read_line(&mut line)
        .map_err(|_| err("confirmation_required", "Could not read interactive input"))?;
    Ok(line.trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn setup_refuses_non_interactive_terminal() {
        let dir = tempfile::tempdir().unwrap();
        let opts = SetupOptions {
            selector: "example/small",
            reference: None,
            path: None,
            host: None,
            variant: None,
            engine: None,
            name: None,
            replace: false,
            activate: false,
            wait: false,
        };
        let mut input = &b""[..];
        let mut out = Vec::new();
        let err = execute_with_io(&opts, None, dir.path(), false, &mut input, &mut out)
            .await
            .unwrap_err();
        assert_eq!(err.code, "interactive_terminal_required");
        assert!(err.message.contains("keystone bundle add"));
    }

    #[test]
    fn choose_variant_auto_selects_single_and_prompts_for_multiple() {
        let single = vec![json!({"id": "linux-x86_64", "management": "managed"})];
        let mut out = Vec::new();
        let picked = choose_variant(&single, None, &mut &b""[..], &mut out).unwrap();
        assert_eq!(picked["id"], "linux-x86_64");

        let multi = vec![
            json!({"id": "v1", "management": "managed", "hardware": {"os": "linux", "arch": "x86_64"}}),
            json!({"id": "v2", "management": "managed", "hardware": {"os": "linux", "arch": "aarch64"}}),
        ];
        let picked = choose_variant(&multi, None, &mut &b"2\n"[..], &mut out).unwrap();
        assert_eq!(picked["id"], "v2");
    }

    #[test]
    fn format_engine_add_command_includes_derived_approvals() {
        let approvals = BundleApprovals {
            options: vec!["--custom-opt".into()],
            paths: vec![PathBuf::from("templates/chat.jinja")],
            env: vec!["FOO".into()],
            remote_code: true,
        };
        let cmd = format_engine_add_command(
            Path::new("/home/me/.local/share/keystone/engine-installs/01X/prefix"),
            "llamacpp",
            &approvals,
        );
        assert!(cmd.contains("keystone engine add"));
        assert!(cmd.contains("--name llamacpp"));
        assert!(cmd.contains("--approve-option --custom-opt"));
        assert!(cmd.contains("--approve-path templates/chat.jinja"));
        assert!(cmd.contains("--approve-env FOO"));
        assert!(cmd.contains("--allow-remote-code"));
    }
}
