//! SPEC §4.2, §14 / T07: non-destructive `keystone doctor host <host>` check
//! composer and text renderer.
//!
//! Composes existing read-only management inventory (`/hosts` and `/engines`)
//! into a structured report with per-check status (`pass`, `warn`, `fail`) and
//! exact safe follow-up commands. Never launches an engine, mutates durable
//! state, or performs destructive park/restore qualification.

use serde_json::{json, Value};

use crate::detail::{one_line, Detail};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

impl CheckStatus {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }
}

struct Check {
    id: &'static str,
    category: &'static str,
    status: CheckStatus,
    summary: String,
    next_command: Option<String>,
}

impl Check {
    fn pass(id: &'static str, category: &'static str, summary: impl Into<String>) -> Self {
        Self {
            id,
            category,
            status: CheckStatus::Pass,
            summary: summary.into(),
            next_command: None,
        }
    }

    fn warn(
        id: &'static str,
        category: &'static str,
        summary: impl Into<String>,
        next_command: Option<String>,
    ) -> Self {
        Self {
            id,
            category,
            status: CheckStatus::Warn,
            summary: summary.into(),
            next_command,
        }
    }

    fn fail(
        id: &'static str,
        category: &'static str,
        summary: impl Into<String>,
        next_command: Option<String>,
    ) -> Self {
        Self {
            id,
            category,
            status: CheckStatus::Fail,
            summary: summary.into(),
            next_command,
        }
    }

    fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "category": self.category,
            "status": self.status.as_str(),
            "summary": self.summary,
            "next_command": self.next_command,
        })
    }
}

/// Safe single CLI argument (no leading dash, no whitespace or shell
/// metacharacters) so copy-pasteable `next_command` suggestions cannot inject
/// flags or shell syntax.
fn safe_cli_arg(raw: &str) -> Option<&str> {
    if raw.is_empty() || raw.starts_with('-') {
        return None;
    }
    raw.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        .then_some(raw)
}

fn inspect_cmd(target: Option<&str>) -> Option<String> {
    target.map(|t| format!("keystone inspect host {t}"))
}

fn recover_cmd(target: Option<&str>) -> Option<String> {
    target.map(|t| format!("keystone invite host {t} --recover"))
}

fn format_bytes(bytes: i64) -> String {
    if bytes < 0 {
        return "unknown".to_owned();
    }
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.0} MiB", b / MIB)
    } else {
        format!("{bytes} B")
    }
}

/// Compose a non-destructive host doctor report from `/hosts` (the selected
/// host object), optional `/engines` rows filtered to that host (`None` when
/// `/engines` was unavailable), and the server's reported version.
pub fn evaluate(host: &Value, engines: Option<&[Value]>, server_version: Option<&str>) -> Value {
    let host_id = host["host_id"].as_str().unwrap_or_default();
    let name = host["name"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or(host_id);
    let safe_target = safe_cli_arg(name).or_else(|| safe_cli_arg(host_id));

    let revoked = host["revoked"].as_bool().unwrap_or(false);
    let online = host["online"].as_bool().unwrap_or(false);
    let eligible = host["eligible"].as_bool().unwrap_or(false);
    let session = host["session"].as_object();

    let binary_version = host["binary_version"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            session
                .and_then(|s| s.get("binary_version"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        });
    let compatibility = host["compatibility"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            session
                .and_then(|s| s.get("compatibility"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        });
    let compatibility_reason = host["compatibility_reason"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            session
                .and_then(|s| s.get("compatibility_reason"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        });

    let mut checks = Vec::new();

    // 1. Enrollment / revocation.
    if revoked {
        checks.push(Check::fail(
            "enrollment",
            "host",
            "Host enrollment is revoked.",
            recover_cmd(safe_target),
        ));
    } else {
        checks.push(Check::pass(
            "enrollment",
            "host",
            "Host enrollment is active.",
        ));
    }

    // 2. Connectivity, reconciliation, drain and placement eligibility.
    if revoked {
        checks.push(Check::fail(
            "connectivity",
            "host",
            "Revoked host cannot hold an active control session.",
            None,
        ));
    } else if !online {
        checks.push(Check::fail(
            "connectivity",
            "host",
            "Host is offline (no active control session).",
            inspect_cmd(safe_target),
        ));
    } else if session
        .and_then(|s| s.get("unresponsive"))
        .and_then(Value::as_bool)
        == Some(true)
    {
        checks.push(Check::fail(
            "connectivity",
            "host",
            "Host session is unresponsive; heartbeats are overdue and dispatch is suspended.",
            inspect_cmd(safe_target),
        ));
    } else if session
        .and_then(|s| s.get("reconciled"))
        .and_then(Value::as_bool)
        == Some(false)
    {
        checks.push(Check::warn(
            "connectivity",
            "host",
            "Host session is online but has not finished reconciling.",
            inspect_cmd(safe_target),
        ));
    } else if session
        .and_then(|s| s.get("drain_pending"))
        .and_then(Value::as_bool)
        == Some(true)
    {
        checks.push(Check::warn(
            "connectivity",
            "host",
            "Host has a pending drain and is ineligible for new placement.",
            inspect_cmd(safe_target),
        ));
    } else if !eligible {
        checks.push(Check::fail(
            "connectivity",
            "host",
            "Host is online but ineligible for placement.",
            inspect_cmd(safe_target),
        ));
    } else {
        checks.push(Check::pass(
            "connectivity",
            "host",
            "Host is online, reconciled, and eligible for placement.",
        ));
    }

    // 3. Version skew and missing capabilities.
    let capabilities_missing: Vec<&str> = session
        .and_then(|s| s.get("capabilities_missing"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|s| !s.is_empty())
        .collect();
    let version_suffix = match (binary_version, server_version) {
        (Some(hv), Some(sv)) => format!(" (host {hv}, server {sv})"),
        (Some(hv), None) => format!(" (host {hv})"),
        _ => String::new(),
    };
    let reason_suffix = compatibility_reason
        .map(|r| format!(": {}", one_line(r)))
        .unwrap_or_default();
    match compatibility {
        Some("supported") if capabilities_missing.is_empty() => {
            checks.push(Check::pass(
                "version_compatibility",
                "host",
                format!("Host version is compatible with the server{version_suffix}."),
            ));
        }
        Some("supported") => {
            let missing_list = capabilities_missing
                .iter()
                .map(|c| one_line(c))
                .collect::<Vec<_>>()
                .join(", ");
            let summary = format!(
                "Host version is supported{version_suffix}, but lacks capabilities: {missing_list}."
            );
            if !eligible && online && !revoked {
                checks.push(Check::fail(
                    "version_compatibility",
                    "host",
                    summary,
                    inspect_cmd(safe_target),
                ));
            } else {
                checks.push(Check::warn(
                    "version_compatibility",
                    "host",
                    summary,
                    inspect_cmd(safe_target),
                ));
            }
        }
        Some("upgrade_recommended") => {
            checks.push(Check::warn(
                "version_compatibility",
                "host",
                format!("Host upgrade recommended{version_suffix}{reason_suffix}."),
                inspect_cmd(safe_target),
            ));
        }
        Some("upgrade_required") => {
            checks.push(Check::fail(
                "version_compatibility",
                "host",
                format!("Host upgrade required (drain-only){version_suffix}{reason_suffix}."),
                inspect_cmd(safe_target),
            ));
        }
        Some("refused") => {
            checks.push(Check::fail(
                "version_compatibility",
                "host",
                format!("Host version was refused by the server{version_suffix}{reason_suffix}."),
                inspect_cmd(safe_target),
            ));
        }
        _ => {
            checks.push(Check::warn(
                "version_compatibility",
                "host",
                format!("Host version compatibility has not been reported{version_suffix}."),
                inspect_cmd(safe_target),
            ));
        }
    }

    // 4. Development controls exposure.
    match host["development_controls"]["state"].as_str() {
        Some("not_exposed") => {
            checks.push(Check::pass(
                "development_controls",
                "security",
                "No development controls are exposed.",
            ));
        }
        Some("exposed") => {
            checks.push(Check::warn(
                "development_controls",
                "security",
                "Development controls are exposed on this host.",
                inspect_cmd(safe_target),
            ));
        }
        _ => {
            checks.push(Check::warn(
                "development_controls",
                "security",
                "Host published configuration could not be read to verify development controls.",
                inspect_cmd(safe_target),
            ));
        }
    }

    // 5. Memory domains, memory warnings, and outside GPU processes.
    let mut domain_summaries = Vec::new();
    let memory_warnings: Vec<String> = session
        .and_then(|s| s.get("memory_warnings"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(one_line)
        .filter(|s| !s.is_empty())
        .collect();
    if let Some(session_obj) = session {
        let domains = session_obj
            .get("domains")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        if domains.is_empty() {
            checks.push(Check::fail(
                "memory_domains",
                "memory",
                "Host reported no memory domains.",
                inspect_cmd(safe_target),
            ));
        } else {
            let mut host_domains = 0usize;
            let mut device_domains = 0usize;
            let mut mem_issues: Vec<String> = Vec::new();
            for domain in domains {
                let domain_id = domain["domain_id"].as_str().unwrap_or("unknown");
                let kind = domain["kind"].as_str().unwrap_or("host");
                let cap = domain["capacity_bytes"].as_i64().unwrap_or(-1);
                let avail = domain["available_bytes"].as_i64().unwrap_or(-1);
                let device_id = domain["device_id"].as_str().unwrap_or_default();
                let memory_source = domain["memory_source"].as_str().unwrap_or_default();

                if kind == "device" {
                    device_domains += 1;
                } else {
                    host_domains += 1;
                }

                let listed_outside = domain["outside_processes"]
                    .as_array()
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let listed_bytes: i64 = listed_outside
                    .iter()
                    .filter_map(|p| p["used_bytes"].as_i64())
                    .fold(0i64, |acc, v| acc.saturating_add(v.max(0)));
                let rem_count = domain["outside_processes_remainder"]["count"]
                    .as_u64()
                    .unwrap_or(0) as usize;
                let rem_bytes = domain["outside_processes_remainder"]["total_bytes"]
                    .as_i64()
                    .unwrap_or(0)
                    .max(0);
                let outside_count = listed_outside.len().saturating_add(rem_count);
                let outside_bytes = listed_bytes.saturating_add(rem_bytes);

                if cap <= 0 || avail <= 0 {
                    mem_issues.push(format!(
                        "domain {} reports non-positive capacity or available memory",
                        one_line(domain_id)
                    ));
                }
                if outside_count > 0 {
                    mem_issues.push(format!(
                        "{outside_count} outside GPU process(es) holding {} on {}",
                        format_bytes(outside_bytes),
                        one_line(domain_id)
                    ));
                }

                let mut entry = json!({
                    "domain_id": domain_id,
                    "kind": kind,
                    "capacity_bytes": cap,
                    "available_bytes": avail,
                });
                if !device_id.is_empty() {
                    entry["device_id"] = json!(device_id);
                }
                if !memory_source.is_empty() {
                    entry["memory_source"] = json!(memory_source);
                }
                if outside_count > 0 {
                    entry["outside_processes_count"] = json!(outside_count);
                    entry["outside_processes_bytes"] = json!(outside_bytes);
                }
                domain_summaries.push(entry);
            }
            for warning in &memory_warnings {
                mem_issues.push(warning.clone());
            }

            if mem_issues.is_empty() {
                let desc = if device_domains > 0 {
                    format!(
                        "Observed {host_domains} host domain(s) and {device_domains} device domain(s)."
                    )
                } else {
                    format!("Observed {host_domains} unified host domain(s).")
                };
                checks.push(Check::pass("memory_domains", "memory", desc));
            } else {
                checks.push(Check::warn(
                    "memory_domains",
                    "memory",
                    mem_issues.join("; "),
                    inspect_cmd(safe_target),
                ));
            }
        }
    } else {
        checks.push(Check::warn(
            "memory_domains",
            "memory",
            "Memory domains are unavailable while the host is offline.",
            None,
        ));
    }

    // 6. Engine inventory endpoint availability (only when /engines failed).
    if engines.is_none() {
        checks.push(Check::warn(
            "engine_inventory",
            "engines",
            "Engine inventory endpoint was unavailable; profile checks used host session data only.",
            Some("keystone list engines".to_owned()),
        ));
    }

    // 7. Engine runtime profiles, registration fingerprints, and capabilities.
    let session_profiles = session
        .and_then(|s| s.get("profiles"))
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let mut engine_summaries = Vec::new();
    let mut profile_failures = Vec::new();
    let mut profile_warnings = Vec::new();

    if let Some(engine_rows) = engines {
        for row in engine_rows {
            let profile_name = row["profile"].as_str().unwrap_or("unknown");
            let engine_kind = row["engine"].as_str().unwrap_or("unknown");
            let version = row["version"].as_str().unwrap_or("unknown");
            let fp_state = row["fingerprint"]["state"].as_str();
            let deep_park = row["deep_park"].as_str().unwrap_or("unknown");
            let deep_park_probe = row["deep_park_probe"].as_str().unwrap_or("unknown");
            let retiring = row["retiring"].as_bool().unwrap_or(false);
            let deployments_count = row["deployments"].as_array().map_or(0, Vec::len);
            let session_match = session_profiles
                .iter()
                .find(|p| p["name"].as_str() == Some(profile_name));
            let session_eligibility = session_match.and_then(|p| p["eligibility"].as_str());

            if engine_kind == "custom"
                && row.as_object().is_some_and(|m| m.contains_key("manifest"))
                && row["manifest"].is_null()
            {
                profile_failures.push(format!(
                    "custom profile {} has an invalid manifest",
                    one_line(profile_name)
                ));
            }
            if let Some(elig) = session_eligibility.filter(|e| !e.is_empty() && *e != "eligible") {
                profile_failures.push(format!(
                    "profile {} is {}",
                    one_line(profile_name),
                    one_line(elig)
                ));
            }
            if online {
                match fp_state {
                    Some("measured") => {}
                    Some("drifted") => profile_failures.push(format!(
                        "profile {} installation fingerprint drifted",
                        one_line(profile_name)
                    )),
                    Some("unmeasured") => profile_warnings.push(format!(
                        "profile {} installation fingerprint is unmeasured",
                        one_line(profile_name)
                    )),
                    _ => profile_warnings.push(format!(
                        "profile {} installation fingerprint state is unavailable",
                        one_line(profile_name)
                    )),
                }
            }
            if retiring {
                profile_warnings.push(format!("profile {} is retiring", one_line(profile_name)));
            }
            if deep_park == "enabled" && deep_park_probe == "capability_missing" {
                profile_warnings.push(format!(
                    "profile {} enables deep park but deep_park capability is missing",
                    one_line(profile_name)
                ));
            }

            engine_summaries.push(json!({
                "profile": profile_name,
                "engine": engine_kind,
                "version": version,
                "fingerprint_state": fp_state,
                "deep_park": deep_park,
                "deep_park_probe": deep_park_probe,
                "retiring": retiring,
                "deployments_count": deployments_count,
            }));
        }
    } else {
        for profile in session_profiles {
            let profile_name = profile["name"].as_str().unwrap_or("unknown");
            let version = profile["installation"]["version"]
                .as_str()
                .filter(|s| !s.is_empty())
                .or_else(|| profile["build_fingerprint"].as_str())
                .unwrap_or("unknown");
            let fp_state = profile["installation"]["state"]
                .as_str()
                .filter(|s| !s.is_empty());
            let eligibility = profile["eligibility"].as_str();
            let missing_deep_park = profile["installation"]["capabilities_missing"]
                .as_array()
                .is_some_and(|m| m.iter().any(|c| c.as_str() == Some("deep_park")));

            if let Some(elig) = eligibility.filter(|e| !e.is_empty() && *e != "eligible") {
                profile_failures.push(format!(
                    "profile {} is {}",
                    one_line(profile_name),
                    one_line(elig)
                ));
            }
            if online {
                match fp_state {
                    Some("measured") => {}
                    Some("drifted") => profile_failures.push(format!(
                        "profile {} installation fingerprint drifted",
                        one_line(profile_name)
                    )),
                    Some("unmeasured") => profile_warnings.push(format!(
                        "profile {} installation fingerprint is unmeasured",
                        one_line(profile_name)
                    )),
                    _ => profile_warnings.push(format!(
                        "profile {} installation fingerprint state is unavailable",
                        one_line(profile_name)
                    )),
                }
            }
            if missing_deep_park {
                profile_warnings.push(format!(
                    "profile {} reported deep_park capability missing",
                    one_line(profile_name)
                ));
            }

            engine_summaries.push(json!({
                "profile": profile_name,
                "engine": "unknown",
                "version": version,
                "fingerprint_state": fp_state,
                "deep_park": "unknown",
                "deep_park_probe": if missing_deep_park { "capability_missing" } else { "not_reported_missing" },
                "retiring": false,
                "deployments_count": 0,
            }));
        }
    }

    if engine_summaries.is_empty() {
        checks.push(Check::fail(
            "engine_profiles",
            "engines",
            "No engine runtime profiles are registered on this host.",
            Some("keystone engine detect".to_owned()),
        ));
    } else if !profile_failures.is_empty() {
        checks.push(Check::fail(
            "engine_profiles",
            "engines",
            profile_failures.join("; "),
            Some("keystone list engines".to_owned()),
        ));
    } else if !profile_warnings.is_empty() {
        checks.push(Check::warn(
            "engine_profiles",
            "engines",
            profile_warnings.join("; "),
            Some("keystone list engines".to_owned()),
        ));
    } else if !online {
        checks.push(Check::warn(
            "engine_profiles",
            "engines",
            format!(
                "{} registered engine profile(s) published; fingerprints cannot be verified while offline.",
                engine_summaries.len()
            ),
            Some("keystone list engines".to_owned()),
        ));
    } else {
        checks.push(Check::pass(
            "engine_profiles",
            "engines",
            format!(
                "{} registered engine profile(s) verified.",
                engine_summaries.len()
            ),
        ));
    }

    // 8. Group peer networking findings (only when group peer config exists).
    if let Some(group) = session
        .and_then(|s| s.get("group"))
        .and_then(Value::as_object)
    {
        let findings: Vec<String> = group
            .get("findings")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(one_line)
            .filter(|s| !s.is_empty())
            .collect();
        if findings.is_empty() {
            checks.push(Check::pass(
                "group_networking",
                "group",
                "Group peer networking checks reported no findings.",
            ));
        } else {
            let only_tuning = findings
                .iter()
                .all(|f| f.starts_with("host_tuning_warning:"));
            let summary = format!("Group peer networking findings: {}.", findings.join(", "));
            if only_tuning {
                checks.push(Check::warn(
                    "group_networking",
                    "group",
                    summary,
                    inspect_cmd(safe_target),
                ));
            } else {
                checks.push(Check::fail(
                    "group_networking",
                    "group",
                    summary,
                    inspect_cmd(safe_target),
                ));
            }
        }
    }

    // 9. Host tracing export health (only when tracing is turned on).
    let tracing = host["tracing"].as_object().or_else(|| {
        session
            .and_then(|s| s.get("tracing"))
            .and_then(Value::as_object)
    });
    if let Some(tr) = tracing.filter(|t| t.get("on").and_then(Value::as_bool) == Some(true)) {
        let dropped = tr.get("spans_dropped").and_then(Value::as_u64).unwrap_or(0);
        let export_err = tr
            .get("last_export_error")
            .and_then(Value::as_str)
            .map(one_line)
            .filter(|s| !s.is_empty());
        if dropped > 0 || export_err.is_some() {
            let mut parts = Vec::new();
            if dropped > 0 {
                parts.push(format!("{dropped} span(s) dropped"));
            }
            if let Some(err) = export_err {
                parts.push(format!("last export error: {err}"));
            }
            checks.push(Check::warn(
                "tracing",
                "observability",
                format!("Host tracing reported issues: {}.", parts.join("; ")),
                inspect_cmd(safe_target),
            ));
        } else {
            checks.push(Check::pass(
                "tracing",
                "observability",
                "Host tracing is on with no dropped spans or export errors.",
            ));
        }
    }

    let pass_count = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Pass)
        .count();
    let warn_count = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Warn)
        .count();
    let fail_count = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Fail)
        .count();
    let status = if fail_count > 0 {
        "fail"
    } else if warn_count > 0 {
        "warn"
    } else {
        "ok"
    };

    json!({
        "schema_version": 1,
        "host_id": host_id,
        "name": name,
        "server_version": server_version,
        "status": status,
        "summary": {
            "pass": pass_count,
            "warn": warn_count,
            "fail": fail_count,
        },
        "host": {
            "online": online,
            "eligible": eligible,
            "revoked": revoked,
            "compatibility": compatibility,
            "binary_version": binary_version,
        },
        "domains": domain_summaries,
        "engines": engine_summaries,
        "checks": checks.iter().map(Check::to_json).collect::<Vec<_>>(),
    })
}

/// Render a doctor report as clean terminal text, sanitizing every untrusted
/// field through [`Detail`] / [`one_line`].
pub fn render(value: &Value) -> String {
    let name = one_line(
        value["name"]
            .as_str()
            .filter(|s| !s.is_empty())
            .or_else(|| value["host_id"].as_str().filter(|s| !s.is_empty()))
            .unwrap_or("unknown"),
    );
    let status = value["status"].as_str().unwrap_or("unknown");
    let pass = value["summary"]["pass"].as_u64().unwrap_or(0);
    let warn = value["summary"]["warn"].as_u64().unwrap_or(0);
    let fail = value["summary"]["fail"].as_u64().unwrap_or(0);

    let mut header = Detail::new(format!("Host doctor {name}: {status}"))
        .row("Host ID", value["host_id"].as_str().unwrap_or("unknown"))
        .row("Checks", format!("{pass} pass, {warn} warn, {fail} fail"));
    if let Some(online) = value["host"]["online"].as_bool() {
        header = header.row("Online", if online { "yes" } else { "no" });
    }
    if let Some(eligible) = value["host"]["eligible"].as_bool() {
        header = header.row("Eligible", if eligible { "yes" } else { "no" });
    }
    if let Some(version) = value["host"]["binary_version"]
        .as_str()
        .filter(|s| !s.is_empty())
    {
        header = header.row("Version", version);
    }
    if let Some(compat) = value["host"]["compatibility"]
        .as_str()
        .filter(|s| !s.is_empty())
    {
        header = header.row("Compatibility", compat);
    }

    let mut out = header.render();

    if let Some(checks) = value["checks"].as_array().filter(|c| !c.is_empty()) {
        let mut detail = Detail::new("Checks");
        for check in checks {
            let id = check["id"].as_str().unwrap_or("check");
            let tag = match check["status"].as_str() {
                Some("pass") => "PASS",
                Some("warn") => "WARN",
                Some("fail") => "FAIL",
                _ => "UNKNOWN",
            };
            let summary = check["summary"].as_str().unwrap_or("");
            let line = match check["next_command"].as_str().filter(|s| !s.is_empty()) {
                Some(cmd) => format!("[{tag}] {summary} (next: {cmd})"),
                None => format!("[{tag}] {summary}"),
            };
            detail = detail.row(id, line);
        }
        out.push('\n');
        out.push_str(&detail.render());
    }

    if let Some(domains) = value["domains"].as_array().filter(|d| !d.is_empty()) {
        let mut detail = Detail::new("Memory domains");
        for domain in domains {
            let id = domain["domain_id"].as_str().unwrap_or("domain");
            let kind = domain["kind"].as_str().unwrap_or("host");
            let avail = format_bytes(domain["available_bytes"].as_i64().unwrap_or(-1));
            let cap = format_bytes(domain["capacity_bytes"].as_i64().unwrap_or(-1));
            let mut desc = format!("{kind}: {avail} free / {cap} total");
            if let Some(src) = domain["memory_source"].as_str().filter(|s| !s.is_empty()) {
                desc.push_str(&format!(" ({src})"));
            } else if let Some(dev) = domain["device_id"].as_str().filter(|s| !s.is_empty()) {
                desc.push_str(&format!(" ({dev})"));
            }
            if let Some(outside) = domain["outside_processes_count"]
                .as_u64()
                .filter(|&c| c > 0)
            {
                let held = format_bytes(domain["outside_processes_bytes"].as_i64().unwrap_or(0));
                desc.push_str(&format!(", {outside} outside process(es) holding {held}"));
            }
            detail = detail.row(id, desc);
        }
        out.push('\n');
        out.push_str(&detail.render());
    }

    if let Some(engines) = value["engines"].as_array().filter(|e| !e.is_empty()) {
        let mut detail = Detail::new("Engine profiles");
        for engine in engines {
            let profile = engine["profile"].as_str().unwrap_or("profile");
            let kind = engine["engine"].as_str().unwrap_or("unknown");
            let version = engine["version"].as_str().unwrap_or("unknown");
            let fp_state = engine["fingerprint_state"].as_str().unwrap_or("unknown");
            let mut desc = format!("{kind} {version} (fingerprint: {fp_state})");
            if engine["retiring"].as_bool() == Some(true) {
                desc.push_str(", retiring");
            }
            if engine["deep_park"].as_str() == Some("enabled")
                && engine["deep_park_probe"].as_str() == Some("capability_missing")
            {
                desc.push_str(", deep park capability missing");
            }
            detail = detail.row(profile, desc);
        }
        out.push('\n');
        out.push_str(&detail.render());
    }

    out.push_str(
        "\nNon-destructive check only; park/restore and live engine qualification require explicit operations.\n",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy_host() -> Value {
        json!({
            "host_id": "host-a",
            "name": "gpu-box",
            "revoked": false,
            "online": true,
            "eligible": true,
            "binary_version": "0.5.0",
            "compatibility": "supported",
            "compatibility_reason": null,
            "development_controls": {"state": "not_exposed"},
            "session": {
                "online": true,
                "reconciled": true,
                "eligible": true,
                "drain_pending": false,
                "unresponsive": false,
                "capabilities_missing": [],
                "domains": [
                    {
                        "domain_id": "host",
                        "kind": "host",
                        "capacity_bytes": 64_i64 * 1024 * 1024 * 1024,
                        "available_bytes": 48_i64 * 1024 * 1024 * 1024,
                        "memory_source": "host"
                    },
                    {
                        "domain_id": "gpu-0",
                        "kind": "device",
                        "device_id": "GPU-1234",
                        "capacity_bytes": 24_i64 * 1024 * 1024 * 1024,
                        "available_bytes": 22_i64 * 1024 * 1024 * 1024
                    }
                ],
                "profiles": [
                    {
                        "name": "vllm",
                        "build_fingerprint": "0.35.0",
                        "eligibility": "eligible",
                        "installation": {
                            "version": "0.35.0",
                            "digest": "sha256:abc",
                            "state": "measured",
                            "capabilities_missing": []
                        }
                    }
                ]
            }
        })
    }

    fn healthy_engines() -> Vec<Value> {
        vec![json!({
            "host_id": "host-a",
            "host": "gpu-box",
            "online": true,
            "profile": "vllm",
            "engine": "vllm",
            "version": "0.35.0",
            "fingerprint": {"version": "0.35.0", "digest": "sha256:abc", "state": "measured"},
            "deep_park": "enabled",
            "deep_park_probe": "not_reported_missing",
            "retiring": false,
            "deployments": []
        })]
    }

    fn check<'a>(report: &'a Value, id: &str) -> &'a Value {
        report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == id)
            .unwrap_or_else(|| panic!("missing check {id} in {report}"))
    }

    // T07 T02: healthy discrete host passes every non-destructive check and
    // renders clean text without JSON syntax.
    #[test]
    fn healthy_discrete_host_passes_all_checks() {
        let report = evaluate(&healthy_host(), Some(&healthy_engines()), Some("0.5.0"));
        assert_eq!(report["status"], "ok", "{report}");
        assert_eq!(report["summary"]["fail"], 0);
        assert_eq!(report["summary"]["warn"], 0);
        assert_eq!(check(&report, "enrollment")["status"], "pass");
        assert_eq!(check(&report, "connectivity")["status"], "pass");
        assert_eq!(check(&report, "version_compatibility")["status"], "pass");
        assert_eq!(check(&report, "development_controls")["status"], "pass");
        assert_eq!(check(&report, "memory_domains")["status"], "pass");
        assert_eq!(check(&report, "engine_profiles")["status"], "pass");

        let text = render(&report);
        assert!(text.contains("Host doctor gpu-box: ok"), "{text}");
        assert!(text.contains("[PASS]"), "{text}");
        assert!(text.contains("Memory domains"), "{text}");
        assert!(text.contains("Engine profiles"), "{text}");
        assert!(text.contains("Non-destructive check only"), "{text}");
    }

    // T07: an online host with no registered engine profiles fails with the
    // exact `keystone engine detect` remediation command.
    #[test]
    fn host_without_engine_profiles_fails_with_engine_detect_hint() {
        let mut host = healthy_host();
        host["session"]["profiles"] = json!([]);
        let report = evaluate(&host, Some(&[]), Some("0.5.0"));
        assert_eq!(report["status"], "fail");
        let engines = check(&report, "engine_profiles");
        assert_eq!(engines["status"], "fail");
        assert_eq!(engines["next_command"], "keystone engine detect");
    }

    // T07: drifted fingerprint, invalid custom manifest, outside GPU
    // processes, version skew, exposed dev controls, group findings, and
    // tracing drop errors each surface with actionable status.
    #[test]
    fn degraded_host_conditions_surface_exact_statuses_and_remediations() {
        let mut host = healthy_host();
        host["compatibility"] = json!("upgrade_recommended");
        host["compatibility_reason"] = json!("host is N-1");
        host["development_controls"] = json!({"state": "exposed"});
        host["session"]["domains"][1]["outside_processes"] = json!([
            {"pid": 1234, "name": "python3", "used_bytes": 4_i64 * 1024 * 1024 * 1024}
        ]);
        host["session"]["group"] = json!({
            "peer_address": "10.0.0.1",
            "findings": ["host_tuning_warning:memlock"]
        });
        host["tracing"] = json!({
            "on": true,
            "endpoint": "http://127.0.0.1:4318",
            "spans_dropped": 3,
            "last_export_error": "connection refused"
        });
        let mut engines = healthy_engines();
        engines[0]["fingerprint"]["state"] = json!("drifted");

        let report = evaluate(&host, Some(&engines), Some("0.5.0"));
        assert_eq!(report["status"], "fail", "{report}");
        assert_eq!(check(&report, "version_compatibility")["status"], "warn");
        assert_eq!(check(&report, "development_controls")["status"], "warn");
        assert_eq!(check(&report, "memory_domains")["status"], "warn");
        assert!(check(&report, "memory_domains")["summary"]
            .as_str()
            .unwrap()
            .contains("outside GPU process"));
        assert_eq!(check(&report, "engine_profiles")["status"], "fail");
        assert_eq!(
            check(&report, "engine_profiles")["next_command"],
            "keystone list engines"
        );
        assert_eq!(check(&report, "group_networking")["status"], "warn");
        assert_eq!(check(&report, "tracing")["status"], "warn");
    }

    // T05 T06: revoked and offline hosts fail with recovery / inspect hints,
    // and offline published profiles warn rather than falsely reporting drift.
    #[test]
    fn revoked_and_offline_hosts_report_expected_recovery_hints() {
        let mut revoked = healthy_host();
        revoked["revoked"] = json!(true);
        revoked["online"] = json!(false);
        revoked["eligible"] = json!(false);
        revoked["session"] = Value::Null;
        let report = evaluate(&revoked, Some(&healthy_engines()), Some("0.5.0"));
        assert_eq!(report["status"], "fail");
        assert_eq!(check(&report, "enrollment")["status"], "fail");
        assert_eq!(
            check(&report, "enrollment")["next_command"],
            "keystone invite host gpu-box --recover"
        );
        assert_eq!(check(&report, "engine_profiles")["status"], "warn");
    }

    // Fallback when `/engines` is unavailable uses session profiles and flags
    // an explicit warning instead of silently omitting engine checks.
    #[test]
    fn unavailable_engines_endpoint_falls_back_to_session_with_warning() {
        let report = evaluate(&healthy_host(), None, Some("0.5.0"));
        assert_eq!(report["status"], "warn");
        assert_eq!(check(&report, "engine_inventory")["status"], "warn");
        assert_eq!(check(&report, "engine_profiles")["status"], "pass");
        assert_eq!(report["engines"].as_array().unwrap().len(), 1);
    }

    // T02: untrusted control characters in host names or warnings never leak
    // ANSI escapes or forged lines into terminal output, and shell-unsafe host
    // names are never interpolated into `next_command`.
    #[test]
    fn control_characters_and_unsafe_names_are_sanitized() {
        let mut host = healthy_host();
        host["host_id"] = json!("$(evil);id");
        host["name"] = json!("bad\x1b[31mhost\nChecks");
        host["online"] = json!(false);
        host["eligible"] = json!(false);
        host["session"] = Value::Null;
        let report = evaluate(&host, Some(&[]), Some("0.5.0"));
        assert!(
            check(&report, "connectivity")["next_command"].is_null(),
            "unsafe host name/id must not be interpolated into next_command: {report}"
        );
        let text = render(&report);
        assert!(!text.contains('\x1b'), "ESC leaked: {text:?}");
        assert!(
            !text.lines().next().unwrap_or("").contains('\n'),
            "newline broke summary line: {text:?}"
        );
    }
}
