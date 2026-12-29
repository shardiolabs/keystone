//! The deployment file the CLI reads (`keystone deploy model --file`,
//! `keystone validate config`).
//!
//! Owner decision 2026-09-25 (ADR 0014 amendment "minimal deployment file"):
//! `name`, `engine` and `model` are a deployment, and keystone completes the rest
//! (`keystone_config::deployment_defaults`, inside the strict parse). Two things
//! only the machine the file is written on can do happen here, before the
//! document leaves it:
//!
//! - a model path starting with `~/` is expanded against this user's home
//!   directory, as a shell would;
//! - `deploy model` pins a `hf: owner/repo[@branch-or-tag]` shorthand to the
//!   commit it names now, asking the Hugging Face API at the endpoint named
//!   by `--hf-endpoint`, else `KEYSTONE_HF_ENDPOINT`, else the Hugging Face
//!   tools' `HF_ENDPOINT`, else the role document's
//!   `model_sources.huggingface_endpoint` (owner rule 2026-09-25: every
//!   setting three ways), else `https://huggingface.co`, so the server only
//!   ever stores a pinned source (ADR 0008). `validate config` never
//!   contacts the network, so it refuses an unpinned reference with the way to
//!   pin it.

use std::io::{BufRead, IsTerminal, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use keystone_config::bundle::sha256_prefixed;
use keystone_config::deployment_defaults::expand_home;
use keystone_config::deployment_pin::{self, hub_endpoint, Hub, CLI_TOKEN_HINT};
use keystone_config::engine_install::{normalize_confirmation_digest, public_origin_address};
use keystone_config::model_source::DEFAULT_HUGGINGFACE_ENDPOINT;
use serde_json::Value;

use crate::output::{terminal_text, StructuredError};

/// The Hugging Face endpoint variable (the one the Hugging Face tools read).
pub const HF_ENDPOINT_ENV: &str = keystone_config::model_settings::HF_TOOLS_ENDPOINT_ENV;
/// Bound on a deployment file read.
const MAX_BYTES: usize = 1024 * 1024;
const MAX_URL_LEN: usize = 2048;
const FETCH_TIMEOUT: Duration = Duration::from_secs(30);
const FULL_YAML_PREVIEW_MAX_LINES: usize = 120;

fn invalid(message: impl Into<String>) -> StructuredError {
    StructuredError {
        code: "invalid_config",
        message: message.into(),
        retry_after_ms: None,
    }
}

fn err(code: &'static str, message: impl Into<String>) -> StructuredError {
    StructuredError {
        code,
        message: message.into(),
        retry_after_ms: None,
    }
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

/// Read bounded text from a reader, enforcing [`MAX_BYTES`].
pub fn read_bounded(reader: impl Read, label: &str) -> Result<String, StructuredError> {
    let mut contents = String::new();
    reader
        .take(MAX_BYTES as u64 + 1)
        .read_to_string(&mut contents)
        .map_err(|_| invalid(format!("Cannot read {label}")))?;
    if contents.len() > MAX_BYTES {
        return Err(invalid(format!("{label} is too large (exceeds 1 MiB)")));
    }
    Ok(contents)
}

/// Read a deployment file, bounded. Passing `-` reads from standard input.
pub fn read_text(file: &Path) -> Result<String, StructuredError> {
    if file == Path::new("-") {
        return read_bounded(std::io::stdin().lock(), "deployment from standard input");
    }
    let source = std::fs::File::open(file).map_err(|_| invalid("Cannot read deployment file"))?;
    read_bounded(source, "deployment file")
}

/// Parse and validate a remote deployment URL. Requires HTTPS without embedded
/// credentials, fragments, control characters, or backslashes.
pub fn validate_deployment_url(
    raw: &str,
    allow_loopback_http: bool,
) -> Result<reqwest::Url, StructuredError> {
    if raw.is_empty()
        || raw.len() > MAX_URL_LEN
        || raw.trim() != raw
        || raw.contains('\\')
        || raw.chars().any(|c| c.is_control())
    {
        return Err(invalid(
            "Deployment URL must be a valid HTTPS URL without padding, backslashes, or control characters",
        ));
    }
    let parsed =
        reqwest::Url::parse(raw).map_err(|_| invalid("Deployment URL is not a valid URL"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() || parsed.fragment().is_some() {
        return Err(invalid(
            "Deployment URL must not contain embedded credentials or a fragment",
        ));
    }
    let Some(host) = parsed.host_str() else {
        return Err(invalid("Deployment URL must include a host"));
    };
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if allow_loopback_http && is_loopback_host(host) => Ok(parsed),
        _ => Err(invalid(
            "Deployment URL must use https:// (plain http:// is refused)",
        )),
    }
}

fn bare_host(host: &str) -> &str {
    host.trim_start_matches('[').trim_end_matches(']')
}

fn is_lexical_localhost(host: &str) -> bool {
    let bare = bare_host(host).trim_end_matches('.');
    bare.eq_ignore_ascii_case("localhost")
        || bare
            .rsplit_once('.')
            .is_some_and(|(_, tail)| tail.eq_ignore_ascii_case("localhost"))
}

fn is_loopback_host(host: &str) -> bool {
    let bare = bare_host(host);
    is_lexical_localhost(bare) || bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Screen a resolved IP address against Keystone's shared public-origin policy.
pub(crate) fn is_allowed_remote_ip(ip: IpAddr, allow_loopback_only: bool) -> bool {
    if public_origin_address(ip) {
        return true;
    }
    allow_loopback_only && ip.is_loopback()
}

/// Fetch a bounded remote deployment YAML over HTTPS, screening resolved IPs
/// against non-public ranges, bypassing ambient proxies, pinning resolved
/// addresses, and refusing redirects so the requested origin is fetched directly.
pub async fn fetch_url(raw_url: &str) -> Result<(String, String), StructuredError> {
    fetch_url_with_policy(raw_url, false).await
}

/// Internal fetch helper; `allow_loopback_http` is test-only and permits only
/// loopback addresses (still refusing private non-loopback addresses).
#[cfg_attr(not(test), allow(dead_code))]
async fn fetch_url_with_policy(
    raw_url: &str,
    allow_loopback_http: bool,
) -> Result<(String, String), StructuredError> {
    let url = validate_deployment_url(raw_url, allow_loopback_http)?;
    let raw_host = url
        .host_str()
        .ok_or_else(|| invalid("Deployment URL must include a host"))?;
    let host = bare_host(raw_host).to_owned();
    let port = url
        .port_or_known_default()
        .ok_or_else(|| invalid("Deployment URL has no known port"))?;

    if !allow_loopback_http && is_lexical_localhost(&host) {
        return Err(err(
            "disallowed_remote_origin",
            format!("Refusing deployment URL {host}: localhost origins are not allowed"),
        ));
    }

    let is_ip_literal = host.parse::<IpAddr>().is_ok();
    let resolved: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        tokio::time::timeout(
            FETCH_TIMEOUT,
            tokio::net::lookup_host((host.as_str(), port)),
        )
        .await
        .map_err(|_| {
            err(
                "remote_origin_unresolved",
                format!(
                    "Timed out resolving {host} after {}s",
                    FETCH_TIMEOUT.as_secs()
                ),
            )
        })?
        .map_err(|e| {
            err(
                "remote_origin_unresolved",
                format!("Cannot resolve {host}: {e}"),
            )
        })?
        .collect()
    };
    if resolved.is_empty() {
        return Err(err(
            "remote_origin_unresolved",
            format!("No addresses resolved for {host}"),
        ));
    }
    for addr in &resolved {
        if !is_allowed_remote_ip(addr.ip(), allow_loopback_http) {
            return Err(err(
                "disallowed_remote_origin",
                format!(
                    "Refusing deployment URL {host}: resolved to non-public address {}",
                    addr.ip()
                ),
            ));
        }
    }

    let mut builder = reqwest::Client::builder()
        .timeout(FETCH_TIMEOUT)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none());
    if !is_ip_literal {
        builder = builder.resolve_to_addrs(&host, &resolved);
    }
    let client = builder
        .build()
        .map_err(|e| err("internal", format!("Cannot build HTTP client: {e}")))?;

    let mut response = client
        .get(url.clone())
        .header(
            reqwest::header::USER_AGENT,
            format!("keystone/{}", env!("CARGO_PKG_VERSION")),
        )
        .send()
        .await
        .map_err(|e| {
            err(
                "deployment_fetch_failed",
                format!("Failed to fetch deployment URL: {}", e.without_url()),
            )
        })?;

    if response.status().is_redirection() {
        let location = response
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(|l| format!(" (redirected to {})", terminal_text(l)))
            .unwrap_or_default();
        return Err(err(
            "deployment_url_redirect_refused",
            format!(
                "Deployment URL returned HTTP {}{location}; pass the final direct HTTPS URL (for example raw.githubusercontent.com)",
                response.status().as_u16()
            ),
        ));
    }
    if !response.status().is_success() {
        return Err(err(
            "deployment_fetch_failed",
            format!(
                "Deployment URL returned HTTP {}",
                response.status().as_u16()
            ),
        ));
    }
    if response
        .content_length()
        .is_some_and(|n| n > MAX_BYTES as u64)
    {
        return Err(invalid("Deployment file from URL exceeds 1 MiB limit"));
    }

    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| {
        err(
            "deployment_fetch_failed",
            format!("Failed reading deployment URL: {}", e.without_url()),
        )
    })? {
        if bytes.len().saturating_add(chunk.len()) > MAX_BYTES {
            return Err(invalid("Deployment file from URL exceeds 1 MiB limit"));
        }
        bytes.extend_from_slice(&chunk);
    }

    let digest = sha256_prefixed(&bytes);
    let text = String::from_utf8(bytes)
        .map_err(|_| invalid("Deployment fetched from URL is not valid UTF-8"))?;
    Ok((text, digest))
}

/// Verify an optional `--sha256` pin or display the fetched deployment document
/// and require interactive confirmation (unless `--yes` is supplied) before
/// deploying YAML fetched from a remote URL.
pub fn confirm_remote_deployment(
    url: &str,
    actual_sha256: &str,
    expected_sha256: Option<&str>,
    raw_text: &str,
    document: &Value,
    yes: bool,
) -> Result<(), StructuredError> {
    let stdin = std::io::stdin();
    let stderr = std::io::stderr();
    let is_tty = stdin.is_terminal() && stderr.is_terminal();
    let mut input = stdin.lock();
    let mut output = stderr;
    confirm_remote_deployment_io(
        url,
        actual_sha256,
        expected_sha256,
        raw_text,
        document,
        yes,
        is_tty,
        &mut input,
        &mut output,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn confirm_remote_deployment_io(
    url: &str,
    actual_sha256: &str,
    expected_sha256: Option<&str>,
    raw_text: &str,
    document: &Value,
    yes: bool,
    is_tty: bool,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
) -> Result<(), StructuredError> {
    if let Some(expected_raw) = expected_sha256 {
        let expected = normalize_confirmation_digest(expected_raw).ok_or_else(|| {
            invalid(
                "--sha256 must be a 64-character lowercase SHA-256 hex digest (or sha256:<hex>)",
            )
        })?;
        if expected.as_ref() != actual_sha256 {
            return Err(err(
                "deployment_sha256_mismatch",
                format!(
                    "Deployment URL digest mismatch: expected {}, got {actual_sha256}",
                    expected.as_ref()
                ),
            ));
        }
        let _ = writeln!(
            output,
            "Verified remote deployment {} ({actual_sha256})",
            terminal_text(url)
        );
        return Ok(());
    }

    let name = document["name"].as_str().unwrap_or("<unnamed>");
    let engine = document["engine"]
        .as_str()
        .or_else(|| document["runtime_profile"].as_str())
        .unwrap_or("<unspecified>");
    let model = document
        .pointer("/model/source/repo")
        .and_then(Value::as_str)
        .map(|repo| {
            match document
                .pointer("/model/source/revision")
                .and_then(Value::as_str)
            {
                Some(rev) => format!("{repo}@{rev}"),
                None => repo.to_owned(),
            }
        })
        .or_else(|| {
            document
                .pointer("/model/hf")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        })
        .or_else(|| {
            document
                .pointer("/model/path")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        })
        .unwrap_or_else(|| "<declared>".to_owned());
    let draft = document
        .pointer("/model/draft")
        .filter(|v| !v.is_null())
        .map(|v| v.to_string());
    let top_keys = document
        .as_object()
        .map(|m| m.keys().cloned().collect::<Vec<_>>().join(", "))
        .unwrap_or_default();
    let ec_keys = document
        .pointer("/engine_config")
        .and_then(Value::as_object)
        .map(|m| m.keys().cloned().collect::<Vec<_>>().join(", "))
        .filter(|s| !s.is_empty());
    let extra_args = document
        .pointer("/engine_config/extra_args")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .map(|a| {
            a.iter()
                .map(|v| match v.as_str() {
                    Some(s) => s.to_owned(),
                    None => v.to_string(),
                })
                .collect::<Vec<_>>()
                .join(" ")
        });

    let _ = writeln!(output, "Fetched unsigned deployment from remote URL:");
    let _ = writeln!(output, "  URL      {}", terminal_text(url));
    let _ = writeln!(output, "  SHA-256  {actual_sha256}");
    let _ = writeln!(output, "  Name     {}", terminal_text(name));
    let _ = writeln!(output, "  Engine   {}", terminal_text(engine));
    let _ = writeln!(output, "  Model    {}", terminal_text(&model));
    if let Some(d) = draft {
        let _ = writeln!(output, "  Draft    {}", terminal_text(&d));
    }
    if !top_keys.is_empty() {
        let _ = writeln!(output, "  Fields   {}", terminal_text(&top_keys));
    }
    if let Some(ec) = ec_keys {
        let _ = writeln!(output, "  Config   {}", terminal_text(&ec));
    }
    if let Some(args) = extra_args {
        let _ = writeln!(output, "  Args     {}", terminal_text(&args));
    }
    let lines: Vec<&str> = raw_text.lines().collect();
    if !lines.is_empty() && lines.len() <= FULL_YAML_PREVIEW_MAX_LINES {
        let _ = writeln!(output, "--- fetched YAML ---");
        for line in &lines {
            let _ = writeln!(output, "{}", terminal_text(*line));
        }
        let _ = writeln!(output, "--- end YAML ---");
    } else if !lines.is_empty() {
        let _ = writeln!(
            output,
            "  (Fetched YAML has {} lines; review locally and pass --sha256 {actual_sha256})",
            lines.len()
        );
    }

    if yes {
        return Ok(());
    }
    if !is_tty {
        return Err(err(
            "confirmation_required",
            format!(
                "Remote --url deployment requires an interactive terminal, --yes, or --sha256 {actual_sha256}"
            ),
        ));
    }
    let _ = write!(output, "Deploy this remote configuration? [y/N]: ");
    let _ = output.flush();
    let mut line = String::new();
    let n = input
        .read_line(&mut line)
        .map_err(|_| err("declined", "Could not read confirmation"))?;
    if n == 0 {
        return Err(err("declined", "Remote deployment cancelled"));
    }
    let answer = line.trim().to_ascii_lowercase();
    if answer == "y" || answer == "yes" {
        Ok(())
    } else {
        Err(err("declined", "Remote deployment cancelled"))
    }
}

/// `text` with a `~/` model path expanded against this user's home, as JSON
/// (which is YAML); `text` itself when there is nothing to expand or it does
/// not parse (the strict parse then reports why).
pub fn with_home_expanded(text: &str) -> String {
    let Ok(mut document) = keystone_config::parse_document(text) else {
        return text.to_owned();
    };
    let before = document.clone();
    expand_home(&mut document, home().as_deref());
    if document == before {
        text.to_owned()
    } else {
        serde_json::to_string(&document).expect("a parsed document serializes")
    }
}

/// The deployment document `deploy model --file` sends: the file with a `~/`
/// model path expanded and each Hugging Face reference (the model's and,
/// ADR 0008 amendment 2026-10-08, its drafter's) pinned, strictly parsed and
/// completed with the defaults. ADR 0040 §9: the pinning is shared with a
/// role's deployment check (`keystone_config::deployment_pin`).
pub async fn prepare(
    text: &str,
    endpoint: &reqwest::Url,
    host: Option<&Value>,
) -> Result<Value, StructuredError> {
    // Owner rule 2026-09-25: a private repository is pinned with the token
    // in `KEYSTONE_HF_TOKEN` (else `HF_TOKEN`); a secret is never a flag.
    let token = keystone_agent::sources::HF_TOKEN_VARIABLES
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|value| !value.is_empty()));
    let hub = Hub::new(endpoint.clone(), token, CLI_TOKEN_HINT);
    let home = home();
    let result = match host {
        Some(host) => deployment_pin::prepare_with_host(text, home.as_deref(), &hub, host).await,
        None => deployment_pin::prepare(text, home.as_deref(), &hub).await,
    };
    result.map_err(|error| invalid(error.to_string()))
}

/// The selected standalone role's profiles, without probing or migrating its
/// registry. Server deployments leave named profiles to per-host acceptance.
pub(crate) fn preparation_host(state_dir: &Path, config: Option<&Path>) -> Option<Value> {
    let target = crate::local_role::resolve(state_dir, config).ok()?;
    if target.role != "standalone" {
        return None;
    }
    let role_document = crate::engine::named_role_document(config, &|key| std::env::var(key).ok())
        .unwrap_or_else(|| {
            crate::local_role::role_document(&target.journal_root, crate::grammar::Role::Standalone)
        });
    let mut host = if role_document.exists() {
        let text = std::fs::read_to_string(&role_document).ok()?;
        let document = keystone_config::parse_document(&text).ok()?;
        document
            .get("host")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}))
    } else {
        serde_json::json!({})
    };
    let current_engines = keystone_config::registration::engines_path(&target.journal_root);
    let engines = if current_engines.exists() {
        current_engines
    } else {
        keystone_config::registration::legacy_engines_path(Some(&role_document), None)
            .filter(|path| path.exists())
            .unwrap_or(current_engines)
    };
    let registered = keystone_config::registration::EnginesFile::load_with_custom(&engines).ok()?;
    keystone_config::registration::merge_into_host(&mut host, &registered).ok()?;
    Some(host)
}

/// The endpoint the pin is asked of (owner rule 2026-09-25): `flag`
/// (`--hf-endpoint`), else `KEYSTONE_HF_ENDPOINT`, else `HF_ENDPOINT`, else the
/// role document's `model_sources.huggingface_endpoint`, else Hugging Face.
/// The role document is the host or standalone document `config` names
/// (`--config`, `KEYSTONE_CONFIG`), else the implicit standalone document under
/// the state root, when there is one. HTTPS only, except a loopback `http://`
/// origin (a local mirror or a test).
pub fn pin_endpoint(
    flag: Option<&str>,
    state_dir: &Path,
    config: Option<&Path>,
) -> Result<reqwest::Url, StructuredError> {
    pin_endpoint_with(flag, &|key| std::env::var(key).ok(), state_dir, config)
}

/// [`pin_endpoint`], reading the environment through `get`.
fn pin_endpoint_with(
    flag: Option<&str>,
    get: &dyn Fn(&str) -> Option<String>,
    state_dir: &Path,
    config: Option<&Path>,
) -> Result<reqwest::Url, StructuredError> {
    let env = |key: &str| get(key).filter(|value| !value.is_empty());
    let config = config
        .map(Path::to_path_buf)
        .or_else(|| env("KEYSTONE_CONFIG").map(PathBuf::from));
    let (name, text) = match (
        flag,
        env(keystone_config::model_settings::HF_ENDPOINT_ENV),
        env(HF_ENDPOINT_ENV),
    ) {
        (Some(flag), _, _) => ("--hf-endpoint", flag.to_owned()),
        (None, Some(value), _) => (keystone_config::model_settings::HF_ENDPOINT_ENV, value),
        (None, None, Some(value)) => (HF_ENDPOINT_ENV, value),
        (None, None, None) => match document_endpoint(state_dir, config.as_deref()) {
            Some(value) => ("model_sources.huggingface_endpoint", value),
            None => ("endpoint", DEFAULT_HUGGINGFACE_ENDPOINT.to_owned()),
        },
    };
    hub_endpoint(name, &text).map_err(invalid)
}

/// `model_sources.huggingface_endpoint` of the host document `config` names
/// (or its standalone `host:` block), else of the implicit standalone
/// document; `None` when there is no such document or it names none. Best
/// effort: an unreadable document states nothing here (the role refuses it).
fn document_endpoint(state_dir: &Path, config: Option<&Path>) -> Option<String> {
    let path = config
        .map(Path::to_path_buf)
        .unwrap_or_else(|| state_dir.join("config").join("standalone.yaml"));
    let text = std::fs::read_to_string(path).ok()?;
    let document = keystone_config::parse_document(&text).ok()?;
    let sources = match document["kind"].as_str() {
        Some("standalone") => &document["host"]["model_sources"],
        _ => &document["model_sources"],
    };
    sources["huggingface_endpoint"].as_str().map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    // T14 T26 / SPEC §7.2, issue #337: a known unsupported split is refused
    // before even pinning a remote model or drafter, not after network work.
    #[tokio::test]
    async fn llamacpp_split_is_refused_before_contacting_the_model_hub() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        let requests = Arc::new(AtomicUsize::new(0));
        let counted = requests.clone();
        let app = axum::Router::new().fallback(axum::routing::get(move || {
            let counted = counted.clone();
            async move {
                counted.fetch_add(1, Ordering::SeqCst);
                axum::Json(serde_json::json!({"sha": "0123456789abcdef0123456789abcdef01234567"}))
            }
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint =
            reqwest::Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        for engine in ["engine: llamacpp", "runtime_profile: llamacpp"] {
            let error = prepare(
                &format!(
                    "name: split\n{engine}\nmodel: {{hf: example/model, draft: {{hf: example/draft}}}}\n\
                     engine_config:\n  accept_extra_args: true\n  extra_args: [--cpu-moe]\n"
                ),
                &endpoint,
                None,
            ).await.unwrap_err();
            assert!(
                error.message.contains("llamacpp_split_memory_unsupported"),
                "{error:?}"
            );
            assert!(error.message.contains("--cpu-moe"), "{error:?}");
        }
        for (options, args) in [
            (
                serde_json::json!({"llamacpp": {"n_gpu_layers": 20}}),
                serde_json::json!([]),
            ),
            (serde_json::json!({}), serde_json::json!(["--cpu-moe"])),
        ] {
            let host = serde_json::json!({"runtime_profiles": {
                "local-llamacpp": {"engine": "llamacpp", "args": args}
            }});
            let document = serde_json::json!({
                "name": "split", "runtime_profile": "local-llamacpp",
                "model": {"hf": "example/model"}, "engine_config": options,
            });
            let error = prepare(&document.to_string(), &endpoint, Some(&host))
                .await
                .unwrap_err();
            assert!(
                error.message.contains("llamacpp_split_memory_unsupported"),
                "{error:?}"
            );
        }
        let directory = tempfile::tempdir().unwrap();
        let fixture: Value = serde_json::from_str(include_str!(
            "../../keystone-config/tests/fixtures/effective-vllm-golden.json"
        ))
        .unwrap();
        let mut host = fixture["input"]["host"].clone();
        host["state_dir"] = serde_json::json!(directory.path().join("host"));
        host["identity_dir"] = serde_json::json!(directory.path().join("host/identity"));
        let profile = &mut host["runtime_profiles"]["local"];
        profile["engine"] = serde_json::json!("llamacpp");
        profile["executable"] = serde_json::json!("/opt/llama.cpp/bin/llama-server");
        profile["build_fingerprint"] = serde_json::json!("1.1.0+17152752");
        profile["security"]["deep_park"] = serde_json::json!("disabled");
        profile["args"] = serde_json::json!(["--cpu-moe"]);
        let role = directory.path().join("standalone.yaml");
        std::fs::create_dir_all(directory.path().join("identity")).unwrap();
        std::fs::write(
            directory.path().join("identity/credentials"),
            "admin_token: fixture-token\n",
        )
        .unwrap();
        std::fs::write(
            &role,
            serde_json::json!({
                "kind": "standalone", "host": {"runtime_profiles": host["runtime_profiles"]}
            })
            .to_string(),
        )
        .unwrap();
        let known_host = preparation_host(directory.path(), Some(&role)).unwrap();
        let error = prepare(
            "name: installed\nruntime_profile: local\nmodel: {hf: example/model}\n",
            &endpoint,
            Some(&known_host),
        )
        .await
        .unwrap_err();
        assert!(
            error.message.contains("llamacpp_split_memory_unsupported"),
            "{error:?}"
        );
        // Registered profiles also resolve when standalone declares no host block.
        std::fs::write(&role, "kind: standalone\n").unwrap();
        let engines = keystone_config::registration::engines_path(directory.path());
        std::fs::create_dir_all(engines.parent().unwrap()).unwrap();
        std::fs::write(
            &engines,
            serde_json::json!({
                "schema_version": 1, "kind": "engines", "runtime_profiles": host["runtime_profiles"]
            })
            .to_string(),
        )
        .unwrap();
        let known_host = preparation_host(directory.path(), Some(&role)).unwrap();
        let error = prepare(
            "name: registered\nruntime_profile: local\nmodel: {hf: example/model}\n",
            &endpoint,
            Some(&known_host),
        )
        .await
        .unwrap_err();
        assert!(
            error.message.contains("llamacpp_split_memory_unsupported"),
            "{error:?}"
        );
        assert_eq!(requests.load(Ordering::SeqCst), 0);
        // A named custom profile takes precedence over the literal family.
        // Its manifest arguments are not built-in placement settings.
        let host = serde_json::json!({"runtime_profiles": {
            "llamacpp": {"engine": "custom", "args": ["--cpu-moe"]}
        }});
        let document = prepare(
            "name: custom\nengine: llamacpp\nmodel: {hf: example/model}\n",
            &endpoint,
            Some(&host),
        )
        .await
        .unwrap();
        assert_eq!(document["runtime_profile"], "llamacpp");
        assert_eq!(requests.load(Ordering::SeqCst), 1);
        // A server target must not borrow a co-located host or stale standalone profile.
        let server_state = tempfile::Builder::new()
            .prefix("keystone-deploy-preparation-")
            .tempdir_in(std::env::var_os("HOME").expect("HOME"))
            .unwrap();
        std::fs::create_dir_all(server_state.path().join("identity")).unwrap();
        std::fs::create_dir_all(server_state.path().join("config")).unwrap();
        let credentials = server_state.path().join("identity/server-credentials.json");
        std::fs::write(
            &credentials,
            serde_json::json!({
                "version": 1, "admin_token": "server-token-0123456789-abcdefghijklmn",
                "api_key": "server-api-key-0123456789-abcdefghijklmn"
            })
            .to_string(),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(server_state.path(), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        std::fs::set_permissions(
            server_state.path().join("identity"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        std::fs::set_permissions(&credentials, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut unrelated_host = fixture["input"]["host"].clone();
        let profile = &mut unrelated_host["runtime_profiles"]["local"];
        profile["engine"] = serde_json::json!("llamacpp");
        profile["executable"] = serde_json::json!("/opt/llama.cpp/bin/llama-server");
        profile["build_fingerprint"] = serde_json::json!("1.1.0+17152752");
        profile["security"]["deep_park"] = serde_json::json!("disabled");
        profile["args"] = serde_json::json!(["--cpu-moe"]);
        std::fs::write(
            server_state.path().join("config/host.yaml"),
            unrelated_host.to_string(),
        )
        .unwrap();
        std::fs::write(
            server_state.path().join("config/standalone.yaml"),
            serde_json::json!({"kind":"standalone","host":unrelated_host}).to_string(),
        )
        .unwrap();
        assert_eq!(
            crate::local_role::resolve(server_state.path(), None)
                .unwrap()
                .role,
            "server"
        );
        let unknown_host = preparation_host(server_state.path(), None);
        assert!(unknown_host.is_none());
        prepare(
            "name: remote\nruntime_profile: local\nmodel: {hf: example/model}\n",
            &endpoint,
            unknown_host.as_ref(),
        )
        .await
        .unwrap();
        assert_eq!(requests.load(Ordering::SeqCst), 2);
        server.abort();
    }

    // T14 (ADR 0008 amendment 2026-10-08): a drafter's `hf:` reference is
    // pinned to the commit it names now, beside the model's own, so the
    // server only ever stores pinned sources.
    #[tokio::test]
    async fn a_drafters_hugging_face_reference_is_pinned_with_the_models() {
        const MODEL: &str = "0123456789abcdef0123456789abcdef01234567";
        const DRAFT: &str = "89abcdef0123456789abcdef0123456789abcdef";
        let app = axum::Router::new()
            .route(
                "/api/models/org/model/revision/main",
                axum::routing::get(|| async { axum::Json(serde_json::json!({"sha": MODEL})) }),
            )
            .route(
                "/api/models/acme/draft/revision/v2",
                axum::routing::get(|| async { axum::Json(serde_json::json!({"sha": DRAFT})) }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let endpoint = reqwest::Url::parse(&origin).unwrap();
        let document = prepare(
            "name: m\nengine: sglang\nmodel: {hf: org/model, draft: {hf: acme/draft@v2}}\n",
            &endpoint,
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            document["model"]["source"],
            serde_json::json!({"type": "huggingface", "repo": "org/model", "revision": MODEL})
        );
        assert_eq!(
            document["model"]["draft"],
            serde_json::json!({"type": "huggingface", "repo": "acme/draft", "revision": DRAFT})
        );
        // A drafter reference the hub does not know is refused under its name.
        let error = prepare(
            &format!("name: m\nengine: sglang\nmodel: {{hf: org/model@{MODEL}, draft: {{hf: acme/x}}}}\n"),
            &endpoint,
            None,
        )
        .await
        .unwrap_err();
        assert!(
            error.message.starts_with("model.draft.hf: "),
            "{}",
            error.message
        );
    }

    // T03 (owner rule 2026-09-25: every setting three ways): the endpoint a
    // `hf:` reference is pinned against follows `--hf-endpoint` >
    // `KEYSTONE_HF_ENDPOINT` > `HF_ENDPOINT` > the role document's
    // `model_sources.huggingface_endpoint` (a named host document, or the
    // standalone document's `host:` block) > Hugging Face.
    #[test]
    fn the_pin_endpoint_follows_flag_env_document_default() {
        let dir = tempfile::TempDir::new().unwrap();
        let host = dir.path().join("host.yaml");
        std::fs::write(
            &host,
            "kind: host\nmodel_sources:\n  huggingface_endpoint: https://host-doc.example\n",
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("config")).unwrap();
        std::fs::write(
            dir.path().join("config/standalone.yaml"),
            "kind: standalone\nhost:\n  model_sources:\n    huggingface_endpoint: https://implicit.example\n",
        )
        .unwrap();
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |key: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| v.to_string())
            }
        };
        let all: &[(&str, &str)] = &[
            ("KEYSTONE_HF_ENDPOINT", "https://keystone-env.example"),
            ("HF_ENDPOINT", "https://tools-env.example"),
        ];
        let tools: &[(&str, &str)] = &[("HF_ENDPOINT", "https://tools-env.example")];
        let named: &[(&str, &str)] = &[("KEYSTONE_CONFIG", "/nowhere/host.yaml")];
        let seen = |flag: Option<&str>, get: &dyn Fn(&str) -> Option<String>, config| {
            pin_endpoint_with(flag, get, dir.path(), config)
                .unwrap()
                .as_str()
                .trim_end_matches('/')
                .to_owned()
        };
        assert_eq!(
            seen(Some("https://flag.example"), &env(all), Some(&host)),
            "https://flag.example"
        );
        assert_eq!(
            seen(None, &env(all), Some(&host)),
            "https://keystone-env.example"
        );
        assert_eq!(
            seen(None, &env(tools), Some(&host)),
            "https://tools-env.example"
        );
        assert_eq!(
            seen(None, &env(&[]), Some(&host)),
            "https://host-doc.example"
        );
        assert_eq!(seen(None, &env(&[]), None), "https://implicit.example");
        // A named document that cannot be read states nothing.
        assert_eq!(seen(None, &env(named), None), "https://huggingface.co");
        // Not https and not loopback: refused, naming the source.
        let error = pin_endpoint_with(Some("http://mirror.example"), &env(&[]), dir.path(), None)
            .unwrap_err();
        assert!(error.message.contains("--hf-endpoint"), "{}", error.message);
    }

    #[test]
    fn read_bounded_reads_stdin_shape_and_enforces_size_limit() {
        let small = b"name: ok\nengine: llamacpp\n";
        assert_eq!(
            read_bounded(&small[..], "stdin").unwrap(),
            "name: ok\nengine: llamacpp\n"
        );
        let oversized = vec![b'a'; MAX_BYTES + 1];
        let err = read_bounded(&oversized[..], "stdin").unwrap_err();
        assert_eq!(err.code, "invalid_config");
        assert!(err.message.contains("too large"));
    }

    #[test]
    fn validate_deployment_url_requires_clean_https() {
        assert!(validate_deployment_url(
            "https://raw.githubusercontent.com/shardiolabs/recipes/main/llamacpp/a/deployment.yaml",
            false
        )
        .is_ok());
        for bad in [
            "",
            "http://example.com/d.yaml",
            "https://user:pass@example.com/d.yaml",
            "https://example.com/d.yaml#frag",
            "https://example.com/d.yaml\n",
            " https://example.com/d.yaml",
            "https://example.com\\d.yaml",
            "file:///etc/passwd",
        ] {
            assert!(
                validate_deployment_url(bad, false).is_err(),
                "expected refusal for {bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn fetch_url_enforces_ssrf_redirects_size_and_digest() {
        use axum::http::StatusCode;
        use axum::response::Redirect;
        let body = "name: remote-demo\nengine: llamacpp\nmodel: {hf: org/m}\n";
        let expected_sha = sha256_prefixed(body.as_bytes());
        let big = "x".repeat(MAX_BYTES + 16);
        let app = axum::Router::new()
            .route("/ok.yaml", axum::routing::get(move || async move { body }))
            .route(
                "/redir.yaml",
                axum::routing::get(|| async { Redirect::temporary("/ok.yaml") }),
            )
            .route(
                "/big.yaml",
                axum::routing::get(move || async move { big.clone() }),
            )
            .route(
                "/missing.yaml",
                axum::routing::get(|| async { StatusCode::NOT_FOUND }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        // Loopback HTTP is refused under default public-HTTPS policy.
        assert!(fetch_url(&format!("http://{addr}/ok.yaml")).await.is_err());

        // Under test loopback policy, 200 OK returns text and exact SHA-256.
        let (text, sha) = fetch_url_with_policy(&format!("http://{addr}/ok.yaml"), true)
            .await
            .unwrap();
        assert_eq!(text, body);
        assert_eq!(sha, expected_sha);

        // Redirects are refused explicitly.
        let redir_err = fetch_url_with_policy(&format!("http://{addr}/redir.yaml"), true)
            .await
            .unwrap_err();
        assert_eq!(redir_err.code, "deployment_url_redirect_refused");

        // Oversized responses and 404s are refused.
        let big_err = fetch_url_with_policy(&format!("http://{addr}/big.yaml"), true)
            .await
            .unwrap_err();
        assert_eq!(big_err.code, "invalid_config");
        let missing_err = fetch_url_with_policy(&format!("http://{addr}/missing.yaml"), true)
            .await
            .unwrap_err();
        assert_eq!(missing_err.code, "deployment_fetch_failed");

        server.abort();
    }

    #[test]
    fn ip_screening_rejects_private_special_nat64_and_6to4_and_allows_public() {
        for blocked in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::127.0.0.1",
            "2002:7f00:1::1",
            "2001:db8::1",
            "fc00::1",
            "fe80::1",
            "fec0::1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(!is_allowed_remote_ip(ip, false), "should refuse {blocked}");
        }
        // Loopback-only test flag allows loopback, still refuses private non-loopback.
        assert!(is_allowed_remote_ip("127.0.0.1".parse().unwrap(), true));
        assert!(is_allowed_remote_ip("::1".parse().unwrap(), true));
        assert!(!is_allowed_remote_ip("10.0.0.1".parse().unwrap(), true));
        assert!(!is_allowed_remote_ip(
            "169.254.169.254".parse().unwrap(),
            true
        ));
        // Public addresses are allowed.
        assert!(is_allowed_remote_ip(
            "185.199.108.133".parse().unwrap(),
            false
        ));
        assert!(is_allowed_remote_ip(
            "2606:4700:4700::1111".parse().unwrap(),
            false
        ));
    }

    #[test]
    fn confirm_remote_deployment_enforces_pin_tty_or_yes() {
        let raw_yaml = "name: cascade3\nengine: llamacpp\nmodel:\n  hf: org/m\n  draft: {hf: org/d}\nengine_config:\n  extra_args: [--jinja, 42]\n";
        let doc = serde_json::json!({
            "name": "cascade3",
            "engine": "llamacpp",
            "model": {
                "source": {"type": "huggingface", "repo": "org/m", "revision": "a".repeat(40)},
                "draft": {"hf": "org/d"}
            },
            "engine_config": {"extra_args": ["--jinja", 42], "env": {"FOO": "bar"}}
        });
        let sha = format!("sha256:{}", "b".repeat(64));
        let wrong = format!("sha256:{}", "c".repeat(64));
        let mut out = Vec::new();

        // Matching --sha256 (with or without prefix) succeeds without TTY and logs verification.
        confirm_remote_deployment_io(
            "https://example.org/d.yaml",
            &sha,
            Some(&"b".repeat(64)),
            raw_yaml,
            &doc,
            false,
            false,
            &mut &b""[..],
            &mut out,
        )
        .unwrap();
        assert!(String::from_utf8(out.clone()).unwrap().contains(&sha));

        // Mismatched --sha256 fails closed.
        let err = confirm_remote_deployment_io(
            "https://example.org/d.yaml",
            &sha,
            Some(&wrong),
            raw_yaml,
            &doc,
            false,
            false,
            &mut &b""[..],
            &mut out,
        )
        .unwrap_err();
        assert_eq!(err.code, "deployment_sha256_mismatch");

        // Non-TTY without --yes or --sha256 is refused with the digest hint.
        let err = confirm_remote_deployment_io(
            "https://example.org/d.yaml",
            &sha,
            None,
            raw_yaml,
            &doc,
            false,
            false,
            &mut &b""[..],
            &mut out,
        )
        .unwrap_err();
        assert_eq!(err.code, "confirmation_required");
        assert!(err.message.contains(&sha));

        // --yes succeeds without TTY and prints full summary + YAML including draft & non-string args.
        out.clear();
        confirm_remote_deployment_io(
            "https://example.org/d.yaml",
            &sha,
            None,
            raw_yaml,
            &doc,
            true,
            false,
            &mut &b""[..],
            &mut out,
        )
        .unwrap();
        let printed = String::from_utf8(out.clone()).unwrap();
        assert!(printed.contains(&sha));
        assert!(printed.contains("cascade3"));
        assert!(printed.contains("Draft"));
        assert!(printed.contains("42"));
        assert!(printed.contains("--- fetched YAML ---"));

        // TTY "y" succeeds; TTY "n" and EOF both return `declined`.
        confirm_remote_deployment_io(
            "https://example.org/d.yaml",
            &sha,
            None,
            raw_yaml,
            &doc,
            false,
            true,
            &mut &b"y\n"[..],
            &mut out,
        )
        .unwrap();
        let cancelled = confirm_remote_deployment_io(
            "https://example.org/d.yaml",
            &sha,
            None,
            raw_yaml,
            &doc,
            false,
            true,
            &mut &b"n\n"[..],
            &mut out,
        )
        .unwrap_err();
        assert_eq!(cancelled.code, "declined");
        let eof_cancelled = confirm_remote_deployment_io(
            "https://example.org/d.yaml",
            &sha,
            None,
            raw_yaml,
            &doc,
            false,
            true,
            &mut &b""[..],
            &mut out,
        )
        .unwrap_err();
        assert_eq!(eof_cancelled.code, "declined");
    }

    #[tokio::test]
    async fn fetch_url_rejects_lexical_localhost_and_oversized_content_length() {
        for blocked in [
            "https://localhost/d.yaml",
            "https://foo.localhost/d.yaml",
            "https://sub.LOCALHOST./d.yaml",
        ] {
            let err = fetch_url(blocked).await.unwrap_err();
            assert_eq!(err.code, "disallowed_remote_origin", "{blocked}");
        }

        // Content-Length > 1 MiB fails fast before body transfer.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut req_buf = [0u8; 1024];
                let _ = stream.read(&mut req_buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    MAX_BYTES + 1
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });
        let url = format!("http://{addr}/huge.yaml");
        let err = fetch_url_with_policy(&url, true).await.unwrap_err();
        assert_eq!(err.code, "invalid_config");
        assert!(err.message.contains("1 MiB"), "{}", err.message);
        server.abort();
    }
}
