//! ADR 0045 / ADR 0044 §3: interactive guided terminal setup for model bundles.
//!
//! Orchestrates the existing management API routes (`POST /bundles`,
//! `POST /bundles/{id}/plan`, `POST /bundles/{id}/install/preview`,
//! `POST /bundles/{id}/install`, `GET /operations/{id}`, `engine add`, and
//! `POST /bundles/{id}/deploy`) in one terminal session while strictly
//! preserving the three separate confirmation gates:
//! 1. Engine installation (full install plan display + plain-English
//!    standard-mode risk disclosure + typed `<engine>:<bundle_id>` phrase bound
//!    to the server preview digest).
//! 2. Engine registration and explicit approval of any derived options, paths,
//!    environment variables, or remote code.
//! 3. Managed deployment creation bound to a fresh `deploy_digest`.

use std::fmt::Write as _;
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

const DEFAULT_INSTALL_POLL_INTERVAL: Duration = Duration::from_secs(2);
const MAX_TRANSIENT_POLL_ERRORS: u32 = 5;
const DEFAULT_POLL_DEADLINE_SECS: u64 = 2 * 3600;
const POLL_DEADLINE_MARGIN_SECS: u64 = 600;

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

/// POSIX single-quote shell escaping for copy-paste commands.
fn shell_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

pub async fn execute(
    opts: &SetupOptions<'_>,
    config: Option<&Path>,
    state_dir: &Path,
) -> Result<Value, StructuredError> {
    let stdin = std::io::stdin();
    let stderr = std::io::stderr();
    // Match `engine install` confirmation gate: both stdin and stderr must be terminals
    // so disclosures and prompts are never hidden behind a redirected stderr.
    let is_tty = stdin.is_terminal() && stderr.is_terminal();
    let mut input = stdin.lock();
    let mut output = stderr;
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
            "keystone bundle setup requires an interactive terminal (stdin and stderr). For non-interactive scripts, run `keystone bundle add`, `keystone bundle plan`, `keystone engine install --bundle ... --confirm <DIGEST>`, `keystone engine add`, and `keystone bundle deploy --confirm <DIGEST>`.",
        ));
    }

    let api = RoleClient::with_timeout(state_dir, config, Duration::from_secs(120))?;
    execute_with_client_and_io(
        &api,
        opts,
        config,
        state_dir,
        DEFAULT_INSTALL_POLL_INTERVAL,
        input,
        output,
    )
    .await
}

async fn execute_with_client_and_io<R: BufRead, W: Write>(
    api: &RoleClient,
    opts: &SetupOptions<'_>,
    config: Option<&Path>,
    state_dir: &Path,
    poll_interval: Duration,
    input: &mut R,
    output: &mut W,
) -> Result<Value, StructuredError> {
    let host_name = opts.host.unwrap_or("standalone");

    // Step 0: Import the bundle or resolve an already-imported bundle ID.
    let bundle_id = resolve_or_import_bundle(api, state_dir, opts, input, output).await?;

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
        api,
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
            active_engine = Some(profile);
        }
        "not_applicable" => {
            let choice = prompt_line(
                input,
                output,
                &format!(
                    "This variant declares no bundle engine spec. Bind an existing profile on {} [e], or cancel [c]? [e/c]: ",
                    terminal_text(host_name)
                ),
            )?;
            if !choice.eq_ignore_ascii_case("e") {
                return Err(err("declined", "Bundle setup cancelled"));
            }
            let chosen = prompt_existing_profile(
                api,
                &seg,
                host_name,
                &variant_id,
                opts.name,
                activate,
                input,
                output,
                &mut plan_resp,
            )
            .await?;
            active_engine = Some(chosen);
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
                    let chosen = prompt_existing_profile(
                        api,
                        &seg,
                        host_name,
                        &variant_id,
                        opts.name,
                        activate,
                        input,
                        output,
                        &mut plan_resp,
                    )
                    .await?;
                    active_engine = Some(chosen);
                }
                "i" => {
                    // Gate 1 (ADR 0044 §3): full preview + plain-English disclosure + typed `<engine>:<bundle_id>`.
                    let (installed_path, suggested_name, engine_family) = run_engine_install_gate(
                        api,
                        &seg,
                        host_name,
                        &variant_id,
                        poll_interval,
                        input,
                        output,
                    )
                    .await?;

                    // Gate 2 (ADR 0018 / ADR 0045 §4): separate registration & approvals.
                    let derived = extract_derived_approvals(&detail, &variant_id);
                    if !is_local_standalone(state_dir, config) {
                        let cmd =
                            format_engine_add_command(&installed_path, &suggested_name, &derived);
                        let name_flag = opts
                            .name
                            .map(|n| format!(" --name {}", shell_quote(n)))
                            .unwrap_or_default();
                        let deploy_hint = format!(
                            "keystone bundle plan {} --host {} --variant {} --engine {}{}{}",
                            shell_quote(&bundle_id),
                            shell_quote(host_name),
                            shell_quote(&variant_id),
                            shell_quote(&suggested_name),
                            name_flag,
                            if activate { " --activate" } else { "" }
                        );
                        let _ = writeln!(
                            output,
                            "\nEngine installed on remote host {}. Deployment and activation have NOT been started.",
                            terminal_text(host_name)
                        );
                        let _ = writeln!(
                            output,
                            "Register and approve the engine on that host first:"
                        );
                        let _ = writeln!(output, "  {}", terminal_text(&cmd));
                        let _ = writeln!(output, "Then plan and deploy from here:");
                        let _ = writeln!(output, "  {}", terminal_text(&deploy_hint));
                        return Ok(json!({
                            "status": "awaiting_host_registration",
                            "bundle_id": bundle_id,
                            "variant": variant_id,
                            "host": host_name,
                            "installed_path": installed_path,
                            "registration_command": cmd,
                            "next_plan_command": deploy_hint,
                            "deployed": false,
                            "activated": false,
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
                        api,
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
                    return Err(err("declined", "Bundle setup cancelled"));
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

    // Step 3 (Gate 3 — ADR 0045 §4): confirm activation preference (default No) and deploy.
    if !activate {
        let act_answer = prompt_line(
            input,
            output,
            "Activate deployment immediately after creating (starts engine on GPU)? [y/N]: ",
        )?;
        let low = act_answer.to_ascii_lowercase();
        if low == "y" || low == "yes" {
            activate = true;
            plan_resp = request_plan(
                api,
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

    let plan = &plan_resp["plan"];
    let deploy_digest_raw = plan["deploy_digest"].as_str().ok_or_else(|| {
        let cache_status = plan
            .pointer("/cache_match/status")
            .and_then(Value::as_str)
            .unwrap_or("not_applicable");
        let msg = match cache_status {
            "missing" => {
                let cmd = plan
                    .pointer("/cache_install_handoff/command")
                    .and_then(Value::as_str)
                    .unwrap_or("keystone cache install --bundle <BUNDLE_ID>");
                format!(
                    "Plan did not produce a deploy_digest because a required cache profile is not registered on host {host_name}; run `{cmd}`, or deploy with `keystone bundle plan/deploy --cache <NAME>` or `--no-cache`"
                )
            }
            "drifted" | "unmeasured" | "incompatible_engine" | "incompatible_deployment" => {
                let warn = plan
                    .pointer("/cache_match/warning")
                    .and_then(Value::as_str)
                    .unwrap_or("cache profile is not usable for this deployment");
                format!("Plan did not produce a deploy_digest ({cache_status}): {warn}")
            }
            _ => "Plan did not produce a deploy_digest; verify the engine profile is registered and healthy".to_owned(),
        };
        err("confirmation_required", msg)
    })?;
    let deploy_digest = normalize_confirmation_digest(deploy_digest_raw).ok_or_else(|| {
        err(
            "internal",
            "Server returned a malformed deploy confirmation digest",
        )
    })?;

    print_deploy_confirmation_summary(
        plan,
        &bundle_id,
        &variant_id,
        host_name,
        &engine_name,
        opts.name,
        activate,
        deploy_digest.as_ref(),
        output,
    );

    let confirm_deploy = prompt_line(input, output, "Create this deployment? [y/N]: ")?;
    let low = confirm_deploy.to_ascii_lowercase();
    if low != "y" && low != "yes" {
        return Err(err("declined", "Bundle deployment cancelled"));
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
            match prompt_line(input, output, "Wait until the deployment is ready? [Y/n]: ") {
                Ok(w) => {
                    let wl = w.to_ascii_lowercase();
                    wl.is_empty() || wl == "y" || wl == "yes"
                }
                Err(_) => {
                    let dep_id = result["deployment_id"].as_str().unwrap_or("<deployment>");
                    let _ = writeln!(
                        output,
                        "Input closed; detaching from wait. Deployment {} was created and activation was requested. Inspect it with `keystone status deployment {}`.",
                        terminal_text(dep_id),
                        terminal_text(dep_id)
                    );
                    false
                }
            }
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
                    .await
                    .map_err(|mut failure| {
                        let _ = write!(
                            &mut failure.message,
                            "; deployment {dep_id} was created and still exists; activation did not complete. Inspect it with `keystone status deployment {dep_id}`; retry with `keystone start deployment {dep_id} --wait`; or remove it with `keystone delete deployment {dep_id} --stop`. Accepted work is not cancelled, and deletion still requires verified cleanup"
                        );
                        failure
                    })?;
            result["activation"]["state"] = json!("succeeded");
            result["deployment"] = waited["deployment"].clone();
        }
    }

    Ok(result)
}

#[allow(clippy::too_many_arguments)]
async fn prompt_existing_profile<R: BufRead, W: Write>(
    api: &RoleClient,
    encoded_bundle_id: &str,
    host_name: &str,
    variant_id: &str,
    deployment_name: Option<&str>,
    activate: bool,
    input: &mut R,
    output: &mut W,
    plan_resp: &mut Value,
) -> Result<String, StructuredError> {
    let chosen = prompt_line(
        input,
        output,
        &format!(
            "Existing engine profile name on {}: ",
            terminal_text(host_name)
        ),
    )?;
    if chosen.is_empty() {
        return Err(err("declined", "Bundle setup cancelled"));
    }
    *plan_resp = request_plan(
        api,
        encoded_bundle_id,
        host_name,
        variant_id,
        Some(&chosen),
        deployment_name,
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
            format!("Engine profile {chosen} was not found on host {host_name}"),
        ));
    }
    Ok(chosen)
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
                let (existing_id, existing_digest, existing_source) =
                    find_existing_imported(api, &parsed, &e.message).await?;
                let _ = writeln!(
                    output,
                    "Bundle {} is already imported (digest {}, source {}).",
                    terminal_text(&existing_id),
                    terminal_text(&existing_digest),
                    terminal_text(&existing_source)
                );
                let answer = prompt_line(
                    input,
                    output,
                    "Use existing snapshot [u], replace from source [r], or cancel [c]? [u/r/c]: ",
                )?;
                match answer.to_ascii_lowercase().as_str() {
                    "u" => Ok(existing_id),
                    "r" => {
                        let resp = import_bundle_selector(api, state_dir, &parsed, true).await?;
                        let id = resp
                            .pointer("/bundle/id")
                            .and_then(Value::as_str)
                            .unwrap_or(&existing_id)
                            .to_owned();
                        let new_digest = resp
                            .pointer("/bundle/bundle_digest")
                            .and_then(Value::as_str)
                            .unwrap_or("-");
                        let _ = writeln!(
                            output,
                            "Replaced imported snapshot for {} ({})",
                            terminal_text(&id),
                            terminal_text(new_digest)
                        );
                        Ok(id)
                    }
                    _ => Err(err("declined", "Bundle setup cancelled")),
                }
            }
            // A `publisher/slug` imported bundle ID parses as `Registry { registry: publisher, bundle_id: slug }`.
            // Fall back to checking whether it names an already-imported bundle before failing.
            Err(e)
                if matches!(e.code, "not_found" | "bundle_not_found")
                    && matches!(parsed, BundleSelector::Registry { .. })
                    && opts.reference.is_none()
                    && opts.path.is_none()
                    && validate_bundle_id(opts.selector).is_ok() =>
            {
                if let Ok(id) = lookup_imported_bundle_id(api, opts.selector).await {
                    Ok(id)
                } else {
                    Err(e)
                }
            }
            Err(e) => Err(e),
        },
        Err(_) if opts.reference.is_none() && opts.path.is_none() => {
            validate_bundle_id(opts.selector).map_err(|e| err(e.code, e.message))?;
            lookup_imported_bundle_id(api, opts.selector).await
        }
        Err(e) => Err(err(e.code, e.message)),
    }
}

async fn lookup_imported_bundle_id(
    api: &RoleClient,
    bundle_id: &str,
) -> Result<String, StructuredError> {
    let seg = encode_segment(bundle_id);
    let show = api
        .request(Method::GET, &format!("/bundles/{seg}"), None)
        .await?;
    if show["imported"].as_bool() != Some(true) {
        return Err(err(
            "bundle_not_found",
            format!(
                "Bundle {bundle_id} is not imported; pass REGISTRY/ID, a Git URL, or ./path to import it"
            ),
        ));
    }
    Ok(bundle_id.to_owned())
}

fn extract_already_imported_id(message: &str) -> Option<String> {
    let (_, after) = message.split_once("Bundle ")?;
    let (candidate, _) = after.split_once(" is already imported")?;
    let candidate = candidate.trim();
    validate_bundle_id(candidate)
        .ok()
        .map(|_| candidate.to_owned())
}

async fn find_existing_imported(
    api: &RoleClient,
    selector: &BundleSelector,
    error_message: &str,
) -> Result<(String, String, String), StructuredError> {
    let list = api.request(Method::GET, "/bundles", None).await?;
    let imported = list["imported"].as_array();
    let candidate_id = match selector {
        BundleSelector::Registry { bundle_id, .. } => Some(bundle_id.clone()),
        BundleSelector::LocalPath(dir) => {
            let (_, verified) = keystone_agent::bundles::read_local_bundle(dir)
                .map_err(|e| err(e.code, e.message))?;
            Some(verified.manifest.id)
        }
        BundleSelector::Git { url, path, .. } => {
            let target_path = path.as_deref().unwrap_or("");
            imported
                .into_iter()
                .flatten()
                .find(|b| {
                    let src = &b["source"];
                    src["repository"].as_str() == Some(url.as_str())
                        && src["path"].as_str().unwrap_or("") == target_path
                })
                .and_then(|b| b["id"].as_str())
                .map(ToOwned::to_owned)
                .or_else(|| extract_already_imported_id(error_message))
        }
    };
    let Some(id) = candidate_id else {
        return Err(err(
            "bundle_already_imported",
            "Bundle is already imported; re-run with --replace or pass its imported bundle ID directly",
        ));
    };
    let found = imported
        .into_iter()
        .flatten()
        .find(|b| b["id"].as_str() == Some(id.as_str()));
    let digest = found
        .and_then(|b| b["bundle_digest"].as_str())
        .unwrap_or("unknown")
        .to_owned();
    let source = found
        .and_then(|b| b["source"].as_object())
        .map(|src| {
            if let Some(repo) = src.get("repository").and_then(Value::as_str) {
                let commit = src.get("commit").and_then(Value::as_str).unwrap_or("-");
                format!("git {repo}@{commit}")
            } else {
                src.get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or("local")
                    .to_owned()
            }
        })
        .unwrap_or_else(|| "imported".to_owned());
    Ok((id, digest, source))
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
    if let Some(lic_b) = plan.pointer("/license/bundle").and_then(Value::as_str) {
        let lic_m = plan
            .pointer("/license/model")
            .and_then(Value::as_str)
            .unwrap_or("-");
        let _ = writeln!(
            output,
            "  License      bundle={}, model={}",
            terminal_text(lic_b),
            terminal_text(lic_m)
        );
    }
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
    if let Some(model) = plan
        .pointer("/variant/normalized_model_source")
        .and_then(Value::as_str)
    {
        let _ = writeln!(output, "  Model        {}", terminal_text(model));
    }
    if let Some(draft) = plan
        .pointer("/variant/normalized_draft_source")
        .and_then(Value::as_str)
    {
        let _ = writeln!(output, "  Draft        {}", terminal_text(draft));
    }
    if let Some(cm) = plan.get("cache_match").and_then(Value::as_object) {
        let status = cm
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("not_applicable");
        if status != "not_applicable" {
            let prof = cm
                .get("profile")
                .and_then(Value::as_str)
                .map(|p| format!(" [{}]", terminal_text(p)))
                .unwrap_or_default();
            let _ = writeln!(output, "  Cache        {}{prof}", terminal_text(status));
        }
    }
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
    if let Some(warn) = plan
        .pointer("/engine_match/warning")
        .and_then(Value::as_str)
    {
        let _ = writeln!(output, "  Warning      {}", terminal_text(warn));
    }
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
    print_approval_warnings(plan, output);
}

fn print_approval_warnings<W: Write>(plan: &Value, output: &mut W) {
    if let Some(missing) = plan.pointer("/approvals/missing_on_selected_profile") {
        let missing_summary = format_approval_object(missing);
        if let Some(s) = missing_summary {
            let _ = writeln!(
                output,
                "  Warning      Missing approvals on selected engine profile: {}",
                terminal_text(&s)
            );
        }
    }
    if let Some(mismatches) = plan.pointer("/approvals/declaration_mismatches") {
        let mismatch_summary = format_mismatch_object(mismatches);
        if let Some(s) = mismatch_summary {
            let _ = writeln!(
                output,
                "  Warning      Bundle declaration mismatches (undeclared in bundle.yaml): {}",
                terminal_text(&s)
            );
        }
    }
}

fn format_approval_object(obj: &Value) -> Option<String> {
    let mut parts = Vec::new();
    for (key, label) in [("options", "options"), ("paths", "paths"), ("env", "env")] {
        let vals: Vec<&str> = obj[key]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        if !vals.is_empty() {
            parts.push(format!("{label}=[{}]", vals.join(", ")));
        }
    }
    if obj["remote_code"].as_bool() == Some(true) {
        parts.push("remote_code=true".to_owned());
    }
    (!parts.is_empty()).then(|| parts.join("; "))
}

fn format_mismatch_object(obj: &Value) -> Option<String> {
    let mut parts = Vec::new();
    for (key, label) in [
        ("undeclared_options", "options"),
        ("undeclared_paths", "paths"),
        ("undeclared_env", "env"),
    ] {
        let vals: Vec<&str> = obj[key]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        if !vals.is_empty() {
            parts.push(format!("{label}=[{}]", vals.join(", ")));
        }
    }
    if obj["undeclared_remote_code"].as_bool() == Some(true) {
        parts.push("remote_code=true".to_owned());
    }
    (!parts.is_empty()).then(|| parts.join("; "))
}

#[allow(clippy::too_many_arguments)]
fn print_deploy_confirmation_summary<W: Write>(
    plan: &Value,
    bundle_id: &str,
    variant_id: &str,
    host_name: &str,
    engine_name: &str,
    deployment_name: Option<&str>,
    activate: bool,
    deploy_digest: &str,
    output: &mut W,
) {
    let _ = writeln!(output, "\nDeployment confirmation (Step 3 of 3):");
    let _ = writeln!(output, "  Bundle         {}", terminal_text(bundle_id));
    let _ = writeln!(output, "  Variant        {}", terminal_text(variant_id));
    let _ = writeln!(output, "  Host           {}", terminal_text(host_name));
    let _ = writeln!(output, "  Engine         {}", terminal_text(engine_name));
    if let Some(cm) = plan.get("cache_match").and_then(Value::as_object) {
        let status = cm
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("not_applicable");
        if status != "not_applicable" && cm.get("bound").and_then(Value::as_bool) != Some(false) {
            let label = cm.get("profile").and_then(Value::as_str).unwrap_or(status);
            let _ = writeln!(
                output,
                "  Cache          {} ({})",
                terminal_text(label),
                terminal_text(status)
            );
        }
    }
    if let Some(name) = deployment_name {
        let _ = writeln!(output, "  Deployment     {}", terminal_text(name));
    }
    if let Some(model) = plan
        .pointer("/variant/normalized_model_source")
        .and_then(Value::as_str)
    {
        let _ = writeln!(output, "  Model          {}", terminal_text(model));
    }
    if let Some(draft) = plan
        .pointer("/variant/normalized_draft_source")
        .and_then(Value::as_str)
    {
        let _ = writeln!(output, "  Draft          {}", terminal_text(draft));
    }
    if let Some(lic_b) = plan.pointer("/license/bundle").and_then(Value::as_str) {
        let lic_m = plan
            .pointer("/license/model")
            .and_then(Value::as_str)
            .unwrap_or("-");
        let _ = writeln!(
            output,
            "  License        bundle={}, model={}",
            terminal_text(lic_b),
            terminal_text(lic_m)
        );
    }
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
        "  Fit            {}{}",
        terminal_text(fit),
        fit_reason
    );
    if fit == "does_not_fit" {
        let _ = writeln!(
            output,
            "  WARNING        Fit verdict is does_not_fit; activation may be refused for insufficient resources."
        );
    }
    if let Some(warn) = plan
        .pointer("/engine_match/warning")
        .and_then(Value::as_str)
    {
        let _ = writeln!(output, "  WARNING        {}", terminal_text(warn));
    }
    print_approval_warnings(plan, output);
    let _ = writeln!(
        output,
        "  Activate       {}",
        if activate { "yes" } else { "no (stopped)" }
    );
    let _ = writeln!(output, "  Deploy digest  {}", terminal_text(deploy_digest));
}

fn render_full_install_plan<W: Write>(preview: &Value, output: &mut W) {
    let _ = writeln!(output, "\nEngine installation preview (Step 1 of 3):");
    if let Some(src) = preview["source_summary"].as_str() {
        let _ = writeln!(output, "  Source         {}", terminal_text(src));
    }
    if let Some(pub_claim) = preview["publisher_claim"].as_str() {
        let _ = writeln!(
            output,
            "  Publisher      {} (unsigned)",
            terminal_text(pub_claim)
        );
    }
    if let Some(digest) = preview["digest"].as_str() {
        let _ = writeln!(output, "  Plan digest    {}", terminal_text(digest));
    }
    let plan = &preview["plan"];
    if let Some(fields) = plan.as_object() {
        for (key, val) in fields {
            let _ = writeln!(
                output,
                "  {:<14} {}",
                terminal_text(key),
                terminal_text(val.to_string())
            );
        }
    }
}

async fn run_engine_install_gate<R: BufRead, W: Write>(
    api: &RoleClient,
    encoded_bundle_id: &str,
    host: &str,
    variant: &str,
    poll_interval: Duration,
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

    // Render every install plan field (downloads, invocations, patches, limits,
    // warnings, network_during_build, memory_enforcement) BEFORE asking for consent.
    render_full_install_plan(&preview, output);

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

    let limit_secs = preview
        .pointer("/plan/limits/timeout")
        .and_then(Value::as_u64)
        .unwrap_or(DEFAULT_POLL_DEADLINE_SECS);
    let deadline = tokio::time::Instant::now()
        + Duration::from_secs(limit_secs.saturating_add(POLL_DEADLINE_MARGIN_SECS));

    let encoded_op = encode_segment(&op_id);
    let encoded_host = encode_segment(host);
    let mut last_state = String::new();
    let mut consecutive_poll_errors: u32 = 0;

    let terminal = loop {
        if tokio::time::Instant::now() >= deadline {
            return Err(err(
                "engine_install_failed",
                format!(
                    "Timed out waiting for installation operation {op_id}; it may still be running on host {host}. Inspect with `keystone engine install status {op_id} --host {host}` (do not start a second build)."
                ),
            ));
        }
        let status = match api
            .request(
                Method::GET,
                &format!("/operations/{encoded_op}?host={encoded_host}"),
                None,
            )
            .await
        {
            Ok(s) => {
                consecutive_poll_errors = 0;
                s
            }
            Err(e) if consecutive_poll_errors < MAX_TRANSIENT_POLL_ERRORS => {
                consecutive_poll_errors += 1;
                let _ = writeln!(
                    output,
                    "  transient status poll error ({consecutive_poll_errors}/{MAX_TRANSIENT_POLL_ERRORS}): {} (retrying; operation {} continues on host {})",
                    terminal_text(&e.message),
                    terminal_text(&op_id),
                    terminal_text(host)
                );
                tokio::time::sleep(poll_interval).await;
                continue;
            }
            Err(e) => {
                return Err(err(
                    "engine_install_failed",
                    format!(
                        "Lost contact while polling installation operation {op_id} ({}): {}. The install may still be running; inspect with `keystone engine install status {op_id} --host {host}` rather than starting a second build.",
                        e.code, e.message
                    ),
                ));
            }
        };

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
            "planned" | "downloading" | "building" | "pending" | "running" => {
                tokio::time::sleep(poll_interval).await;
            }
            other => {
                return Err(err(
                    "engine_install_failed",
                    format!(
                        "Unrecognized installation state `{other}` for operation {op_id}. Inspect with `keystone engine install status {op_id} --host {host}`."
                    ),
                ));
            }
        }
    };

    if terminal["registration_available"].as_bool() != Some(true) {
        let reason = terminal["registration_unavailable_reason"]
            .as_str()
            .unwrap_or("completion_record_unavailable");
        return Err(err(
            "completion_record_unavailable",
            format!(
                "Installation {op_id} completed without verified registration evidence ({reason}). Inspect with `keystone engine install status {op_id} --host {host}`."
            ),
        ));
    }
    let reg_path = terminal["registration_path"].as_str().ok_or_else(|| {
        err(
            "completion_record_unavailable",
            format!(
                "Completed installation {op_id} did not provide a verified registration_path. Inspect with `keystone engine install status {op_id} --host {host}`."
            ),
        )
    })?;
    let installed_path = PathBuf::from(reg_path);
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
    let mut parts = vec![
        "keystone".to_owned(),
        "engine".to_owned(),
        "add".to_owned(),
        shell_quote(&path.to_string_lossy()),
        "--name".to_owned(),
        shell_quote(name),
    ];
    for opt in &approvals.options {
        parts.push("--approve-option".to_owned());
        parts.push(shell_quote(opt));
    }
    for p in &approvals.paths {
        parts.push("--approve-path".to_owned());
        parts.push(shell_quote(&p.to_string_lossy()));
    }
    for e in &approvals.env {
        parts.push("--approve-env".to_owned());
        parts.push(shell_quote(e));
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
    let opts_text = if approvals.options.is_empty() {
        "none".to_owned()
    } else {
        approvals
            .options
            .iter()
            .map(|o| terminal_text(o.as_str()).into_owned())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let paths_text = if approvals.paths.is_empty() {
        "none".to_owned()
    } else {
        approvals
            .paths
            .iter()
            .map(|p| terminal_text(p.to_string_lossy()).into_owned())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let env_text = if approvals.env.is_empty() {
        "none".to_owned()
    } else {
        approvals
            .env
            .iter()
            .map(|e| terminal_text(e.as_str()).into_owned())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let _ = writeln!(
        output,
        "  Approvals       options={opts_text}, paths={paths_text}, env={env_text}, remote_code={}",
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
            "declined",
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

fn is_local_standalone(state_dir: &Path, config: Option<&Path>) -> bool {
    let Ok(target) = crate::local_role::resolve(state_dir, config) else {
        return false;
    };
    target.role == "standalone"
        && target.address.ip().is_loopback()
        && target
            .journal_root
            .join(keystone_agent::control_socket::SOCKET_NAME)
            .exists()
}

fn prompt_line<R: BufRead, W: Write>(
    input: &mut R,
    output: &mut W,
    prompt: &str,
) -> Result<String, StructuredError> {
    let _ = write!(output, "{prompt}");
    let _ = output.flush();
    let mut line = String::new();
    let n = input
        .read_line(&mut line)
        .map_err(|_| err("declined", "Could not read interactive input"))?;
    if n == 0 {
        return Err(err("declined", "Input closed; bundle setup cancelled"));
    }
    Ok(line.trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    // T82: non-interactive execution is refused with guidance to explicit commands.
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
    fn prompt_line_treats_eof_as_declined() {
        let mut out = Vec::new();
        let err = prompt_line(&mut &b""[..], &mut out, "Proceed? [y/N]: ").unwrap_err();
        assert_eq!(err.code, "declined");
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

    // T82: every argument in the remote registration handoff command is POSIX-quoted
    // and hostile control escapes are sanitized when printed.
    #[test]
    fn format_engine_add_command_quotes_all_arguments_and_sanitizes() {
        let approvals = BundleApprovals {
            options: vec!["--opt;id".into()],
            paths: vec![PathBuf::from("$(whoami)/chat's.jinja")],
            env: vec!["FOO\u{1b}[31mBAR".into()],
            remote_code: true,
        };
        let cmd = format_engine_add_command(
            Path::new("/home/me/.local/share/keystone/engine-installs/01X/prefix"),
            "engine;rm",
            &approvals,
        );
        assert!(cmd.contains("--name 'engine;rm'"), "{cmd}");
        assert!(cmd.contains("--approve-option '--opt;id'"), "{cmd}");
        assert!(
            cmd.contains("--approve-path '$(whoami)/chat'\\''s.jinja'"),
            "{cmd}"
        );
        assert!(cmd.contains("--allow-remote-code"), "{cmd}");
        let safe = terminal_text(&cmd);
        assert!(!safe.contains('\u{1b}'));
    }

    // T82: end-to-end mock-server test of `bundle setup`:
    // - resolves already-imported `publisher/slug` ID cleanly (M1)
    // - renders full Gate 1 install plan + disclosure before typed `<engine>:<bundle_id>` (H2)
    // - polls `planned -> building -> installed` and reads `registration_path` (H1, M6)
    // - hands off remote host registration with quoted command and `deployed: false` (H3, L8)
    #[tokio::test]
    async fn setup_end_to_end_imported_publisher_slug_install_poll_and_remote_handoff() {
        let poll_count = Arc::new(AtomicUsize::new(0));
        let poll_counter = poll_count.clone();
        let install_digest = format!("sha256:{}", "a".repeat(64));
        let install_digest_resp = install_digest.clone();
        let app = axum::Router::new()
            .route(
                "/management/v1/registries",
                axum::routing::get(|| async { axum::Json(json!({"registries": []})) }),
            )
            .route(
                "/management/v1/bundles/{id}",
                axum::routing::get(|| async {
                    axum::Json(json!({
                        "imported": true,
                        "bundle": {
                            "id": "shardio/demo",
                            "manifest": {
                                "variants": [{
                                    "id": "linux-x86_64",
                                    "management": "managed",
                                    "hardware": {"os": "linux", "arch": "x86_64"}
                                }]
                            },
                            "lock": {
                                "variants": [{
                                    "id": "linux-x86_64",
                                    "derived_approvals": {
                                        "options": ["--custom-opt"],
                                        "paths": [],
                                        "env": ["MY_ENV"],
                                        "remote_code": false
                                    }
                                }]
                            }
                        }
                    }))
                }),
            )
            .route(
                "/management/v1/bundles/{id}/plan",
                axum::routing::post(|| async {
                    axum::Json(json!({
                        "plan": {
                            "bundle_id": "shardio/demo",
                            "publisher_claim": "shardiolabs",
                            "host": "gpu-box",
                            "license": {"bundle": "Apache-2.0", "model": "MIT"},
                            "variant": {
                                "id": "linux-x86_64",
                                "normalized_model_source": "org/model@0123"
                            },
                            "engine_match": {"status": "missing", "provenance": "none"},
                            "fit": {"verdict": "unknown", "reason": "engine_not_installed"}
                        }
                    }))
                }),
            )
            .route(
                "/management/v1/bundles/{id}/install/preview",
                axum::routing::post(move || {
                    let digest = install_digest_resp.clone();
                    async move {
                        axum::Json(json!({
                            "digest": digest,
                            "engine": "llamacpp",
                            "publisher_claim": "shardiolabs",
                            "source_summary": "git https://github.com/shardiolabs/recipes@abc",
                            "disclosure": "Standard mode runs build code as host user.",
                            "confirm_phrase": "llamacpp:shardio/demo",
                            "plan": {
                                "mode": "standard",
                                "destination": "/home/me/.local/share/keystone/engine-installs/01OP",
                                "downloads": [{"origin": "https://github.com/ggml-org/llama.cpp.git"}],
                                "invocations": [{"argv": ["cmake", "-S", "source"]}],
                                "limits": {"timeout": 60},
                                "network_during_build": true,
                                "warnings": ["No enforced memory ceiling"]
                            }
                        }))
                    }
                }),
            )
            .route(
                "/management/v1/bundles/{id}/install",
                axum::routing::post(|| async {
                    axum::Json(json!({"operation_id": "01OP"}))
                }),
            )
            .route(
                "/management/v1/operations/01OP",
                axum::routing::get(move || {
                    let c = poll_counter.fetch_add(1, Ordering::SeqCst);
                    async move {
                        match c {
                            0 => axum::Json(json!({"state": "planned"})),
                            1 => axum::Json(json!({"state": "building"})),
                            _ => axum::Json(json!({
                                "state": "installed",
                                "registration_available": true,
                                "registration_path": "/home/me/.local/share/keystone/engine-installs/01OP/prefix",
                                "registration_name": "engine-01op"
                            })),
                        }
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let api =
            RoleClient::at(format!("http://{addr}/management/v1"), "test-token".into()).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let opts = SetupOptions {
            selector: "shardio/demo",
            reference: None,
            path: None,
            host: Some("gpu-box"),
            variant: None,
            engine: None,
            name: None,
            replace: false,
            activate: false,
            wait: false,
        };
        // Interactive answers: `i` (install), then exact typed phrase `llamacpp:shardio/demo`.
        let mut input = std::io::Cursor::new(b"i\nllamacpp:shardio/demo\n");
        let mut out = Vec::new();
        let result = execute_with_client_and_io(
            &api,
            &opts,
            None,
            tmp.path(),
            Duration::from_millis(1),
            &mut input,
            &mut out,
        )
        .await
        .unwrap();

        let rendered = String::from_utf8(out).unwrap();
        // Gate 1 showed full plan details (downloads, invocations, warnings, disclosure) BEFORE prompt.
        assert!(rendered.contains("downloads"), "{rendered}");
        assert!(rendered.contains("invocations"), "{rendered}");
        assert!(
            rendered.contains("No enforced memory ceiling"),
            "{rendered}"
        );
        assert!(rendered.contains("install state: planned"), "{rendered}");
        assert!(rendered.contains("install state: building"), "{rendered}");
        assert!(rendered.contains("install state: installed"), "{rendered}");
        // Remote handoff returned verified registration_path and quoted command.
        assert_eq!(result["status"], "awaiting_host_registration");
        assert_eq!(
            result["installed_path"],
            "/home/me/.local/share/keystone/engine-installs/01OP/prefix"
        );
        assert_eq!(result["deployed"], false);
        assert!(result["registration_command"]
            .as_str()
            .unwrap()
            .contains("--approve-option '--custom-opt'"));

        server.abort();
    }

    // T82: end-to-end Gate 3 deploy test with matched profile + full decision summary (M4).
    #[tokio::test]
    async fn setup_end_to_end_matched_profile_displays_full_summary_and_deploys() {
        let deploy_digest = format!("sha256:{}", "d".repeat(64));
        let deploy_digest_plan = deploy_digest.clone();
        let app = axum::Router::new()
            .route(
                "/management/v1/registries",
                axum::routing::get(|| async { axum::Json(json!({"registries": []})) }),
            )
            .route(
                "/management/v1/bundles/{id}",
                axum::routing::get(|| async {
                    axum::Json(json!({
                        "imported": true,
                        "bundle": {
                            "id": "shardio/demo",
                            "manifest": {
                                "variants": [{
                                    "id": "linux-x86_64",
                                    "management": "managed",
                                    "hardware": {"os": "linux", "arch": "x86_64"}
                                }]
                            },
                            "lock": {"variants": []}
                        }
                    }))
                }),
            )
            .route(
                "/management/v1/bundles/{id}/plan",
                axum::routing::post(move || {
                    let dd = deploy_digest_plan.clone();
                    async move {
                        axum::Json(json!({
                            "plan": {
                                "bundle_id": "shardio/demo",
                                "publisher_claim": "shardiolabs",
                                "host": "standalone",
                                "license": {"bundle": "Apache-2.0", "model": "OpenMDW-1.1"},
                                "variant": {
                                    "id": "linux-x86_64",
                                    "normalized_model_source": "0xref/model@abcd"
                                },
                                "engine_match": {
                                    "status": "manual_binding",
                                    "provenance": "unknown",
                                    "profile": "llamacpp",
                                    "warning": "Selected profile has no matching bundle install receipt; provenance is unknown."
                                },
                                "fit": {"verdict": "does_not_fit", "reason": "insufficient_device_memory"},
                                "approvals": {
                                    "missing_on_selected_profile": {"options": ["--foo"], "paths": [], "env": [], "remote_code": false},
                                    "declaration_mismatches": {"undeclared_options": [], "undeclared_paths": [], "undeclared_env": ["X"], "undeclared_remote_code": false}
                                },
                                "deploy_digest": dd
                            }
                        }))
                    }
                }),
            )
            .route(
                "/management/v1/bundles/{id}/deploy",
                axum::routing::post(|| async {
                    axum::Json(json!({
                        "bundle_id": "shardio/demo",
                        "variant": "linux-x86_64",
                        "host": "standalone",
                        "engine": "llamacpp",
                        "deployment_id": "01DEP",
                        "revision": 1,
                        "activated": false
                    }))
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let api =
            RoleClient::at(format!("http://{addr}/management/v1"), "test-token".into()).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let opts = SetupOptions {
            selector: "shardio/demo",
            reference: None,
            path: None,
            host: None,
            variant: None,
            engine: Some("llamacpp"),
            name: Some("my-dep"),
            replace: false,
            activate: false,
            wait: false,
        };
        // Bare Enter on activate prompt defaults to NO (safe default); `y` confirms deploy.
        let mut input = std::io::Cursor::new(b"\ny\n");
        let mut out = Vec::new();
        let result = execute_with_client_and_io(
            &api,
            &opts,
            None,
            tmp.path(),
            Duration::from_millis(1),
            &mut input,
            &mut out,
        )
        .await
        .unwrap();

        let rendered = String::from_utf8(out).unwrap();
        assert!(rendered.contains("Apache-2.0"), "{rendered}");
        assert!(rendered.contains("OpenMDW-1.1"), "{rendered}");
        assert!(rendered.contains("0xref/model@abcd"), "{rendered}");
        assert!(rendered.contains("does_not_fit"), "{rendered}");
        assert!(rendered.contains("--foo"), "{rendered}");
        assert!(rendered.contains("provenance is unknown"), "{rendered}");
        assert_eq!(result["deployment_id"], "01DEP");
        assert_eq!(result["activated"], false);

        server.abort();
    }

    #[tokio::test]
    async fn setup_already_imported_409_offers_use_and_replace_and_git_registry_404_falls_back() {
        let deploy_digest = format!("sha256:{}", "e".repeat(64));
        let deploy_digest_plan = deploy_digest.clone();
        let replace_calls = Arc::new(AtomicUsize::new(0));
        let replace_calls_srv = replace_calls.clone();

        let app = axum::Router::new()
            .route(
                "/management/v1/registries",
                axum::routing::get(|| async {
                    axum::Json(json!({
                        "registries": [{
                            "name": "shardio",
                            "kind": "git",
                            "source": "https://example.org/recipes.git"
                        }]
                    }))
                }),
            )
            .route(
                "/management/v1/bundles",
                axum::routing::get(|| async {
                    axum::Json(json!({
                        "imported": [{
                            "id": "shardio/demo",
                            "bundle_digest": "sha256:old111",
                            "source": {"kind": "local"}
                        }],
                        "discovered": [],
                        "collisions": []
                    }))
                })
                .post(move |axum::Json(body): axum::Json<Value>| {
                    let replace_calls = replace_calls_srv.clone();
                    async move {
                        if body.pointer("/registry/name").and_then(Value::as_str) == Some("shardio")
                            && body.pointer("/registry/bundle_id").and_then(Value::as_str)
                                == Some("demo")
                        {
                            return (
                                axum::http::StatusCode::NOT_FOUND,
                                axum::Json(json!({
                                    "error": {
                                        "code": "bundle_not_found",
                                        "message": "Bundle demo not found in registry shardio"
                                    }
                                })),
                            );
                        }
                        if body["replace"].as_bool() == Some(true) {
                            replace_calls.fetch_add(1, Ordering::SeqCst);
                            return (
                                axum::http::StatusCode::OK,
                                axum::Json(json!({
                                    "bundle": {
                                        "id": "shardio/demo",
                                        "bundle_digest": "sha256:new222"
                                    }
                                })),
                            );
                        }
                        (
                            axum::http::StatusCode::CONFLICT,
                            axum::Json(json!({
                                "error": {
                                    "code": "bundle_already_imported",
                                    "message": "Bundle shardio/demo is already imported; pass --replace to replace it"
                                }
                            })),
                        )
                    }
                }),
            )
            .route(
                "/management/v1/bundles/{id}",
                axum::routing::get(|| async {
                    axum::Json(json!({
                        "imported": true,
                        "bundle": {
                            "id": "shardio/demo",
                            "manifest": {
                                "variants": [{
                                    "id": "linux-x86_64",
                                    "management": "managed",
                                    "hardware": {"os": "linux", "arch": "x86_64"}
                                }]
                            },
                            "lock": {"variants": []}
                        }
                    }))
                }),
            )
            .route(
                "/management/v1/bundles/{id}/plan",
                axum::routing::post(move || {
                    let dd = deploy_digest_plan.clone();
                    async move {
                        axum::Json(json!({
                            "plan": {
                                "bundle_id": "shardio/demo",
                                "publisher_claim": "shardiolabs",
                                "host": "standalone",
                                "variant": {
                                    "id": "linux-x86_64",
                                    "normalized_model_source": "0xref/model@abcd",
                                    "normalized_draft_source": "0xref/draft@1234"
                                },
                                "engine_match": {"status": "receipt_matched", "profile": "llamacpp"},
                                "fit": {"verdict": "fits"},
                                "approvals": {},
                                "deploy_digest": dd
                            }
                        }))
                    }
                }),
            )
            .route(
                "/management/v1/bundles/{id}/deploy",
                axum::routing::post(|| async {
                    axum::Json(json!({
                        "bundle_id": "shardio/demo",
                        "variant": "linux-x86_64",
                        "host": "standalone",
                        "engine": "llamacpp",
                        "deployment_id": "01DEP2",
                        "revision": 1,
                        "activated": true
                    }))
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let api =
            RoleClient::at(format!("http://{addr}/management/v1"), "test-token".into()).unwrap();
        let tmp = tempfile::tempdir().unwrap();

        // 1. Git URL hitting 409 bundle_already_imported (even when existing import was local):
        // choose [u] (use existing), [y] activate, [y] deploy, then EOF on wait prompt -> Ok(result).
        let git_opts = SetupOptions {
            selector: "https://example.org/recipes.git",
            reference: None,
            path: Some("llamacpp/demo"),
            host: None,
            variant: None,
            engine: Some("llamacpp"),
            name: None,
            replace: false,
            activate: false,
            wait: false,
        };
        let mut input = std::io::Cursor::new(b"u\ny\ny\n");
        let mut out = Vec::new();
        let res_u = execute_with_client_and_io(
            &api,
            &git_opts,
            None,
            tmp.path(),
            Duration::from_millis(1),
            &mut input,
            &mut out,
        )
        .await
        .unwrap();
        let rendered_u = String::from_utf8(out).unwrap();
        assert!(rendered_u.contains("already imported"), "{rendered_u}");
        assert!(rendered_u.contains("0xref/draft@1234"), "{rendered_u}");
        assert!(rendered_u.contains("detaching from wait"), "{rendered_u}");
        assert_eq!(res_u["deployment_id"], "01DEP2");
        assert_eq!(replace_calls.load(Ordering::SeqCst), 0);

        // 2. Same Git URL choosing [r] (replace from source) sends replace=true.
        let mut input_r = std::io::Cursor::new(b"r\n\ny\n");
        let mut out_r = Vec::new();
        let res_r = execute_with_client_and_io(
            &api,
            &git_opts,
            None,
            tmp.path(),
            Duration::from_millis(1),
            &mut input_r,
            &mut out_r,
        )
        .await
        .unwrap();
        let rendered_r = String::from_utf8(out_r).unwrap();
        assert!(
            rendered_r.contains("Replaced imported snapshot"),
            "{rendered_r}"
        );
        assert_eq!(res_r["deployment_id"], "01DEP2");
        assert_eq!(replace_calls.load(Ordering::SeqCst), 1);

        // 3. `shardio/demo` when Git registry `shardio` returns 404 bundle_not_found
        // falls back to GET /bundles/shardio%2Fdemo (imported=true).
        let id_opts = SetupOptions {
            selector: "shardio/demo",
            reference: None,
            path: None,
            host: None,
            variant: None,
            engine: Some("llamacpp"),
            name: None,
            replace: false,
            activate: false,
            wait: false,
        };
        let mut input_id = std::io::Cursor::new(b"\ny\n");
        let mut out_id = Vec::new();
        let res_id = execute_with_client_and_io(
            &api,
            &id_opts,
            None,
            tmp.path(),
            Duration::from_millis(1),
            &mut input_id,
            &mut out_id,
        )
        .await
        .unwrap();
        assert_eq!(res_id["deployment_id"], "01DEP2");

        // 4. `is_local_standalone` must be false when no local standalone socket exists.
        assert!(!is_local_standalone(tmp.path(), None));

        server.abort();
    }
}
