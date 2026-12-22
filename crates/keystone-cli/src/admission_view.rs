//! ADR 0048: text rendering and exit-code mapping for
//! `keystone check deployment <model>` and `keystone check deployments`.
//!
//! Built strictly from the JSON response returned by
//! `GET /management/v1/deployments/{id}/admission` and
//! `GET /management/v1/deployments/admission`. Never invents figures or
//! parses diagnostic text back into error codes.

use serde_json::Value;
use std::fmt::Write as _;

use crate::detail::one_line;
use crate::output::{ExitCode, StructuredError};

/// Format bytes using SPEC §7.2 units so small shortfalls never round to zero.
fn format_bytes(bytes: i64) -> String {
    let abs = bytes.unsigned_abs();
    let sign = if bytes < 0 { "-" } else { "" };
    const KIB: u64 = 1 << 10;
    const MIB: u64 = 1 << 20;
    const GIB: u64 = 1 << 30;
    if abs == 0 {
        "0 B".into()
    } else if abs >= GIB {
        format!("{sign}{:.1} GiB", abs as f64 / GIB as f64)
    } else if abs >= MIB {
        format!("{sign}{:.1} MiB", abs as f64 / MIB as f64)
    } else if abs >= KIB {
        format!("{sign}{:.1} KiB", abs as f64 / KIB as f64)
    } else {
        format!("{sign}{abs} B")
    }
}

fn s(v: &Value) -> String {
    one_line(v.as_str().unwrap_or("unknown"))
}

fn domain_label(domain: &str, memory: &str) -> String {
    let local = one_line(keystone_domain::resources::local_domain(domain));
    match memory {
        "distinct" => format!("Host RAM ({local})"),
        "device" => format!("GPU ({local})"),
        _ => format!("Memory ({local})"),
    }
}

/// ADR 0048 §3: render one deployment's read-only start admission report.
pub fn render_deployment(value: &Value) -> String {
    let mut out = String::new();
    let name = one_line(
        value["deployment_name"]
            .as_str()
            .or_else(|| value["deployment_id"].as_str())
            .unwrap_or("deployment"),
    );
    let verdict = s(&value["verdict"]);
    let reason = value["reason"].as_str().map(one_line);
    match &reason {
        Some(r) if !r.is_empty() => {
            let _ = writeln!(out, "{name}: {verdict} — {r}");
        }
        _ => {
            let _ = writeln!(out, "{name}: {verdict}");
        }
    }
    if let Some(detail) = value["detail"].as_str().filter(|d| !d.is_empty()) {
        let _ = writeln!(out, "Detail: {}", one_line(detail));
    }
    if let Some(missing) = value["missing_fields"]
        .as_array()
        .filter(|arr| !arr.is_empty())
    {
        let fields: Vec<String> = missing
            .iter()
            .filter_map(Value::as_str)
            .map(one_line)
            .collect();
        if !fields.is_empty() {
            let _ = writeln!(out, "Missing evidence: {}", fields.join(", "));
        }
    }

    if let Some(instances) = value["instances"].as_array() {
        let multi = instances.len() > 1;
        for inst in instances {
            if multi {
                let idx = inst["instance_index"].as_u64().unwrap_or(0);
                let transition = s(&inst["intended_transition"]);
                let iv = s(&inst["verdict"]);
                let ir = inst["reason"]
                    .as_str()
                    .map(|r| format!(" — {}", one_line(r)))
                    .unwrap_or_default();
                let _ = writeln!(out, "Instance {idx} ({transition}): {iv}{ir}");
            }
            if let Some(candidates) = inst["candidates"].as_array() {
                let multi_host = candidates.len() > 1;
                for cand in candidates {
                    let host = s(&cand["host_id"]);
                    if multi_host {
                        let cv = s(&cand["verdict"]);
                        let cr = cand["reason"]
                            .as_str()
                            .map(|r| format!(" — {}", one_line(r)))
                            .unwrap_or_default();
                        let _ = writeln!(out, "Host {host}: {cv}{cr}");
                    }
                    let whole_host = cand["requires_empty_host"].as_bool().unwrap_or(false);
                    let no_match = cand["startup"]["measurement"]["nonmatch_reason"]
                        .as_str()
                        .map(one_line);
                    if let Some(domains) = cand["domains"].as_array() {
                        for d in domains {
                            let label = domain_label(
                                d["domain"].as_str().unwrap_or("domain"),
                                d["memory"].as_str().unwrap_or("unified"),
                            );
                            let est = match d["estimated_startup_bytes"].as_i64() {
                                Some(b) => format_bytes(b),
                                None => "unknown".into(),
                            };
                            let note = match &no_match {
                                Some(nm) if nm == "no_matching_measurement" => {
                                    " (no matching local measurement)".to_owned()
                                }
                                Some(nm) => format!(" ({nm})"),
                                None => String::new(),
                            };
                            let _ = writeln!(out, "{label} loading estimate: {est}{note}");
                            let limit = d["managed_limit_bytes"]
                                .as_i64()
                                .map(format_bytes)
                                .unwrap_or_else(|| "unknown".into());
                            let steady = d["steady_bytes"]
                                .as_i64()
                                .map(format_bytes)
                                .unwrap_or_else(|| "unknown".into());
                            let _ = writeln!(
                                out,
                                "{label} managed limit: {limit}; steady charge: {steady}"
                            );
                            let selected = d["selected_startup_bytes"]
                                .as_i64()
                                .map(format_bytes)
                                .unwrap_or_else(|| "unknown".into());
                            let prov = match d["selected_provenance"].as_str() {
                                Some("whole_host") => "solo first start".to_owned(),
                                Some(other) => one_line(other),
                                None => "unknown".to_owned(),
                            };
                            let _ = writeln!(
                                out,
                                "Selected startup reservation ({label}): {selected} ({prov})"
                            );
                            if let Some(short) =
                                d["managed_shortfall_bytes"].as_i64().filter(|&b| b > 0)
                            {
                                let _ = writeln!(
                                    out,
                                    "{label} managed shortfall: {}",
                                    format_bytes(short)
                                );
                            }
                            if let Some(avail) = d["observed_available_bytes"].as_i64() {
                                let age = d["observation_age_ms"]
                                    .as_i64()
                                    .map(|ms| format!(", age {ms} ms"))
                                    .unwrap_or_default();
                                let fresh = match d["observation_fresh"].as_bool() {
                                    Some(true) => "fresh",
                                    Some(false) => "stale",
                                    None => "unknown",
                                };
                                let _ = writeln!(
                                    out,
                                    "{label} observed available: {} ({fresh}{age})",
                                    format_bytes(avail)
                                );
                            }
                            if let Some(pshort) =
                                d["physical_shortfall_bytes"].as_i64().filter(|&b| b > 0)
                            {
                                let _ = writeln!(
                                    out,
                                    "{label} physical shortfall: {}",
                                    format_bytes(pshort)
                                );
                            }
                        }
                    }
                    if let Some(owners) = cand["resident_owners"].as_array() {
                        let others: Vec<String> = owners
                            .iter()
                            .filter(|o| {
                                o["nonreleasable_reason"].as_str() != Some("candidate_self")
                            })
                            .map(|o| {
                                let label = o["deployment_name"]
                                    .as_str()
                                    .or_else(|| o["owner_id"].as_str())
                                    .map(one_line)
                                    .unwrap_or_else(|| "owner".into());
                                let total: i64 = o["bytes_by_domain"]
                                    .as_object()
                                    .map(|m| m.values().filter_map(Value::as_i64).sum())
                                    .unwrap_or(0);
                                let state = s(&o["state"]);
                                format!("{label} {} ({state})", format_bytes(total))
                            })
                            .collect();
                        if !others.is_empty() {
                            let _ = writeln!(out, "Other managed owners: {}", others.join(", "));
                        }
                    }
                    if whole_host
                        && cand["blocking_owners"]
                            .as_array()
                            .is_some_and(|b| !b.is_empty())
                    {
                        let _ = writeln!(
                            out,
                            "Other owners must stop and be verified released; parking is not enough."
                        );
                    }
                }
            }
        }
    }

    // Top-level with-eviction projection.
    let evict = &value["with_eviction"];
    if verdict != "fits" {
        let plan_available = evict["plan_available"].as_bool().unwrap_or(false);
        if plan_available {
            let victims: Vec<String> = evict["victims"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|v| {
                    let vname = one_line(
                        v["deployment_name"]
                            .as_str()
                            .or_else(|| v["deployment_id"].as_str())
                            .unwrap_or("victim"),
                    );
                    let action = s(&v["action"]);
                    format!("{action} {vname}")
                })
                .collect();
            if victims.is_empty() {
                let _ = writeln!(out, "With --evict: a permitted release plan exists.");
            } else {
                let _ = writeln!(
                    out,
                    "With --evict: a permitted release plan exists ({}).",
                    victims.join(", ")
                );
            }
            if evict["admitted_now"].is_null() {
                let _ = writeln!(
                    out,
                    "Physical admission after cleanup: unknown; a fresh reading is still required."
                );
            }
        } else if let Some(r) = evict["reason"].as_str() {
            let _ = writeln!(
                out,
                "With --evict: no permitted release plan ({}).",
                one_line(r)
            );
        }
    }

    let _ = writeln!(
        out,
        "Snapshot only. Nothing was reserved, stopped or started."
    );
    out
}

/// ADR 0048 §4: render all-deployments independent start admission table.
pub fn render_all(value: &Value) -> String {
    let mut out = String::new();
    let snapshot_id = one_line(value["snapshot_id"].as_str().unwrap_or("unknown"));
    let _ = writeln!(
        out,
        "Each row is an independent Start against snapshot {snapshot_id}, not a joint plan."
    );
    let rows = value["deployments"].as_array();
    if rows.is_none_or(|r| r.is_empty()) {
        let _ = writeln!(out, "(no deployments)");
        let _ = writeln!(
            out,
            "Snapshot only. Nothing was reserved, stopped or started."
        );
        return out;
    }
    let rows = rows.unwrap();
    let mut name_w = 10usize;
    let mut verdict_w = 12usize;
    let parsed: Vec<(String, String, String)> = rows
        .iter()
        .map(|row| {
            let name = one_line(
                row["deployment_name"]
                    .as_str()
                    .or_else(|| row["deployment_id"].as_str())
                    .unwrap_or("deployment"),
            );
            let verdict = s(&row["verdict"]);
            let reason = row["reason"]
                .as_str()
                .filter(|r| !r.is_empty())
                .map(one_line)
                .unwrap_or_else(|| "—".into());
            name_w = name_w.max(name.len());
            verdict_w = verdict_w.max(verdict.len());
            (name, verdict, reason)
        })
        .collect();
    for (name, verdict, reason) in parsed {
        let _ = writeln!(out, "{name:<name_w$}  {verdict:<verdict_w$}  {reason}");
    }
    let _ = writeln!(
        out,
        "Snapshot only. Nothing was reserved, stopped or started."
    );
    out
}

/// ADR 0048 §3: map a single evaluated deployment's ordinary Start verdict and
/// closed reason to its CLI exit code. An unknown `with_eviction` projection
/// alone never changes this exit code.
pub fn exit_code_for_deployment(value: &Value) -> ExitCode {
    match value["verdict"].as_str() {
        Some("fits") if value["admitted_now"].as_bool() == Some(true) => ExitCode::SUCCESS,
        Some("unknown") | None => ExitCode::UNRECONCILED,
        Some(_) => exit_code_for_refusal(value["reason"].as_str()),
    }
}

/// ADR 0048 §3: CLI exits 0 when every checked ordinary Start is admitted, 6
/// for any indeterminate ordinary-Start result, otherwise the existing mapped
/// refusal exit of the first definite refusal in deployment-ID order.
pub fn exit_code_for_all(value: &Value) -> ExitCode {
    let Some(rows) = value["deployments"].as_array() else {
        return ExitCode::UNRECONCILED;
    };
    let mut first_refusal: Option<ExitCode> = None;
    for row in rows {
        match row["verdict"].as_str() {
            Some("fits") if row["admitted_now"].as_bool() == Some(true) => {}
            Some("unknown") | None => return ExitCode::UNRECONCILED,
            Some(_) => {
                if first_refusal.is_none() {
                    first_refusal = Some(exit_code_for_refusal(row["reason"].as_str()));
                }
            }
        }
    }
    first_refusal.unwrap_or(ExitCode::SUCCESS)
}

fn exit_code_for_refusal(reason: Option<&str>) -> ExitCode {
    let Some(code) = reason else {
        return ExitCode::INSUFFICIENT_RESOURCES;
    };
    match code {
        "insufficient_capacity"
        | "insufficient_memory"
        | "startup_requires_empty_host"
        | "insufficient_device_memory"
        | "insufficient_gpus"
        | "no_host_fits"
        | "no_allowed_host"
        | "host_occupied"
        | "max_per_host"
        | "capacity_blocked"
        | "device_unobserved" => ExitCode::INSUFFICIENT_RESOURCES,
        "device_conflict" => ExitCode::DEVICE_CONFLICT,
        "category_limit" => ExitCode::CATEGORY_LIMIT,
        "host_ineligible" => ExitCode::HOST_INELIGIBLE,
        "still_stopping" => ExitCode::STILL_STOPPING,
        code if code == keystone_config::registration::RETIRED_ENGINE_CODE
            || code.starts_with("engine_unavailable_in_release") =>
        {
            ExitCode::ENGINE_UNSUPPORTED
        }
        "deployment_already_running"
        | "runtime_retained"
        | "lifecycle_conflict"
        | "host_policy_denied"
        | "invalid_footprint"
        | "checkpoint_mismatch"
        | "checkpoint_unusable"
        | "model_source_failed"
        | "queue_full" => ExitCode::INVALID_CONFIG,
        other => StructuredError {
            code: "command_rejected",
            message: format!("{other}: start admission refused"),
            retry_after_ms: None,
        }
        .exit_code(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // T14 / T16: exit-code contract matches ADR 0048 §3.
    #[test]
    fn exit_codes_follow_adr_0048_contract() {
        assert_eq!(
            exit_code_for_deployment(&json!({"verdict": "fits", "admitted_now": true})),
            ExitCode::SUCCESS
        );
        assert_eq!(
            exit_code_for_deployment(&json!({
                "verdict": "unknown",
                "admitted_now": null,
                "reason": "admission_evidence_stale"
            })),
            ExitCode::UNRECONCILED
        );
        // Unknown with_eviction does NOT turn a definite ordinary refusal into exit 6.
        assert_eq!(
            exit_code_for_deployment(&json!({
                "verdict": "needs_room",
                "admitted_now": false,
                "reason": "startup_requires_empty_host",
                "with_eviction": {"plan_available": true, "admitted_now": null}
            })),
            ExitCode::INSUFFICIENT_RESOURCES
        );
        assert_eq!(
            exit_code_for_deployment(&json!({
                "verdict": "does_not_fit",
                "admitted_now": false,
                "reason": "host_ineligible"
            })),
            ExitCode::HOST_INELIGIBLE
        );
        assert_eq!(
            exit_code_for_deployment(&json!({
                "verdict": "does_not_fit",
                "admitted_now": false,
                "reason": "deployment_already_running"
            })),
            ExitCode::INVALID_CONFIG
        );
        // Multiple definite refusals: first in deployment-ID order wins; any unknown -> 6.
        assert_eq!(
            exit_code_for_all(&json!({
                "deployments": [
                    {"deployment_id": "a", "verdict": "fits", "admitted_now": true},
                    {"deployment_id": "b", "verdict": "does_not_fit", "admitted_now": false, "reason": "host_ineligible"},
                    {"deployment_id": "c", "verdict": "needs_room", "admitted_now": false, "reason": "insufficient_capacity"}
                ]
            })),
            ExitCode::HOST_INELIGIBLE
        );
        assert_eq!(
            exit_code_for_all(&json!({
                "deployments": [
                    {"deployment_id": "a", "verdict": "does_not_fit", "admitted_now": false, "reason": "insufficient_capacity"},
                    {"deployment_id": "b", "verdict": "unknown", "admitted_now": null, "reason": "admission_evidence_missing"}
                ]
            })),
            ExitCode::UNRECONCILED
        );
    }

    // T14: text rendering sanitizes control bytes and prints snapshot-only footer.
    #[test]
    fn text_rendering_sanitizes_control_chars_and_names_snapshot_only() {
        let report = json!({
            "deployment_id": "dep-1",
            "deployment_name": "chat\x1b[31m\nforged",
            "verdict": "needs_room",
            "admitted_now": false,
            "reason": "startup_requires_empty_host",
            "instances": [{
                "instance_index": 0,
                "intended_transition": "cold_start",
                "verdict": "needs_room",
                "candidates": [{
                    "host_id": "h1",
                    "requires_empty_host": true,
                    "blocking_owners": ["small-chat"],
                    "startup": {"measurement": {"nonmatch_reason": "no_matching_measurement"}},
                    "domains": [{
                        "domain": "system",
                        "memory": "distinct",
                        "steady_bytes": 24_i64 << 30,
                        "estimated_startup_bytes": 80_i64 << 30,
                        "selected_startup_bytes": 64_i64 << 30,
                        "selected_provenance": "whole_host",
                        "managed_limit_bytes": 64_i64 << 30,
                        "managed_shortfall_bytes": 0,
                        "observed_available_bytes": 40_i64 << 30,
                        "observation_age_ms": 100,
                        "observation_fresh": true
                    }],
                    "resident_owners": [{
                        "owner_id": "small-chat",
                        "deployment_name": "small-chat",
                        "state": "ready",
                        "bytes_by_domain": {"system": 12_i64 << 30},
                        "nonreleasable_reason": null
                    }]
                }]
            }],
            "with_eviction": {
                "plan_available": true,
                "admitted_now": null,
                "victims": [{"deployment_name": "small-chat", "action": "stop"}]
            }
        });
        let text = render_deployment(&report);
        assert!(!text.contains('\x1b'));
        assert!(text.contains("startup_requires_empty_host"));
        assert!(text.contains("80.0 GiB"));
        assert!(text.contains("64.0 GiB (solo first start)"));
        assert!(text.contains("parking is not enough"));
        assert!(text.contains("Physical admission after cleanup: unknown"));
        assert!(text.contains("Snapshot only. Nothing was reserved, stopped or started."));
    }
}
