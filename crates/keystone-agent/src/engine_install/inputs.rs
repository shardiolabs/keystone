//! ADR 0044 §§2–4: transports stage data, never recipe hooks or credentials.
use super::{Error, Result};
use async_trait::async_trait;
use keystone_config::engine_install::Invocation;
use std::{
    collections::BTreeMap,
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

#[async_trait]
pub trait InputProvider: Send + Sync {
    async fn artifact(&self, origin: &str, destination: &Path, limit: u64) -> Result<()>;
    /// An explicit host-owned mirror may supply an immutable Git bundle. The
    /// selected commit is still verified by the ordinary pinned checkout.
    async fn source_bundle(
        &self,
        _origin: &str,
        _commit: &str,
        _destination: &Path,
        _limit: u64,
    ) -> Result<bool> {
        Ok(false)
    }
}
pub struct HttpInputs {
    mirror_origins: Vec<String>,
    max_redirects: usize,
}
impl HttpInputs {
    pub fn new() -> Result<Self> {
        Self::with_mirror_origins(Vec::new())
    }

    /// Bounded per-hop HTTPS redirect following for artifact-only downloads
    /// (such as GitHub Releases `302` redirects to `release-assets.githubusercontent.com`).
    /// Every redirect target is re-validated through `client()` (HTTPS-only,
    /// zero credentials, DNS-pinned public-IP SSRF screening, no proxy).
    pub fn with_https_redirects(max_redirects: usize) -> Result<Self> {
        Ok(Self {
            mirror_origins: Vec::new(),
            max_redirects,
        })
    }

    /// Host-owned, explicitly confirmed exceptions for private HTTPS mirrors.
    pub fn with_mirror_origins(mirror_origins: Vec<String>) -> Result<Self> {
        for origin in &mirror_origins {
            let url =
                reqwest::Url::parse(origin).map_err(|_| Error::refuse("invalid_mirror_origin"))?;
            if url.scheme() != "https"
                || url.origin().ascii_serialization() != *origin
                || !url.username().is_empty()
                || url.password().is_some()
            {
                return Err(Error::refuse("invalid_mirror_origin"));
            }
        }
        Ok(Self {
            mirror_origins,
            max_redirects: 0,
        })
    }

    async fn client(
        &self,
        origin: &str,
        allow_query: bool,
        deadline: std::time::Instant,
    ) -> Result<(reqwest::Client, String)> {
        use keystone_config::engine_install::{
            remote_origin_allowed_for_mirrors, validate_origin_address_for_mirrors,
        };
        let (checked_for_policy, fetch_url) = if allow_query {
            let parsed = reqwest::Url::parse(origin)
                .map_err(|_| Error::refuse("download_origin_refused"))?;
            if parsed.scheme() != "https"
                || !parsed.username().is_empty()
                || parsed.password().is_some()
                || parsed.fragment().is_some()
            {
                return Err(Error::refuse("download_origin_refused"));
            }
            let base_origin = parsed.origin().ascii_serialization();
            let checked = remote_origin_allowed_for_mirrors(&base_origin, &self.mirror_origins)?;
            (checked, origin.to_owned())
        } else {
            let checked = remote_origin_allowed_for_mirrors(origin, &self.mirror_origins)?;
            (checked.clone(), checked)
        };
        let url = reqwest::Url::parse(&fetch_url)
            .map_err(|_| Error::refuse("download_origin_refused"))?;
        let host = url
            .host_str()
            .ok_or_else(|| Error::refuse("download_origin_refused"))?;
        let hostname = host.trim_start_matches('[').trim_end_matches(']');
        let dns_timeout = deadline
            .checked_duration_since(std::time::Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| Error::refuse("download_failed"))?
            .min(Duration::from_secs(20));
        let addresses: Vec<_> = tokio::time::timeout(
            dns_timeout,
            tokio::net::lookup_host((hostname, url.port_or_known_default().unwrap_or(443))),
        )
        .await
        .map_err(|_| Error::refuse("download_dns_failed"))?
        .map_err(|_| Error::refuse("download_dns_failed"))?
        .collect();
        if addresses.is_empty() {
            return Err(Error::refuse("download_dns_failed"));
        }
        for address in &addresses {
            validate_origin_address_for_mirrors(
                &checked_for_policy,
                address.ip(),
                &self.mirror_origins,
            )?;
        }
        let remaining_timeout = deadline
            .checked_duration_since(std::time::Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| Error::refuse("download_failed"))?;
        // ADR 0044 §2: pin exactly the checked DNS results; no rebinding lookup
        // or redirect may move the request to an unconfirmed private endpoint.
        let client = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(20).min(remaining_timeout))
            .timeout(remaining_timeout)
            .resolve_to_addrs(hostname, &addresses)
            .no_proxy()
            .build()
            .map_err(|_| Error::refuse("download_client_failed"))?;
        Ok((client, fetch_url))
    }
}
fn output(path: &Path) -> Result<std::fs::File> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    // The umask can only clear bits; the exact mode must not depend on it.
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    Ok(file)
}
#[async_trait]
impl InputProvider for HttpInputs {
    async fn artifact(&self, origin: &str, destination: &Path, limit: u64) -> Result<()> {
        let deadline = std::time::Instant::now() + Duration::from_secs(3600);
        let mut current = origin.to_owned();
        let mut hops = 0usize;
        let mut response = loop {
            let (client, checked_origin) = self.client(&current, hops > 0, deadline).await?;
            let resp = client
                .get(&checked_origin)
                .send()
                .await
                .map_err(|_| Error::refuse("download_failed"))?;
            if resp.status().is_redirection() {
                if hops >= self.max_redirects {
                    return Err(Error::refuse("download_redirect_refused"));
                }
                let loc = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| Error::refuse("download_redirect_refused"))?;
                let next = resolve_https_redirect(&checked_origin, loc)?;
                current = next;
                hops += 1;
                continue;
            }
            // ADR 0044 §2: a refused fetch is not a downloaded hash mismatch.
            require_success(resp.status())?;
            break resp;
        };
        if response.content_length().is_some_and(|n| n > limit) {
            return Err(Error::refuse("disk_limit"));
        }
        let mut file = output(destination)?;
        let mut total = 0u64;
        while let Some(bytes) = response
            .chunk()
            .await
            .map_err(|_| Error::refuse("download_failed"))?
        {
            total = total
                .checked_add(bytes.len() as u64)
                .filter(|&n| n <= limit)
                .ok_or_else(|| Error::refuse("disk_limit"))?;
            file.write_all(&bytes)?;
        }
        file.sync_all()?;
        Ok(())
    }
}

pub(crate) fn resolve_https_redirect(current: &str, location: &str) -> Result<String> {
    let base =
        reqwest::Url::parse(current).map_err(|_| Error::refuse("download_redirect_refused"))?;
    let next = base
        .join(location.trim())
        .map_err(|_| Error::refuse("download_redirect_refused"))?;
    if next.scheme() != "https"
        || !next.username().is_empty()
        || next.password().is_some()
        || next.fragment().is_some()
    {
        return Err(Error::refuse("download_redirect_refused"));
    }
    Ok(next.to_string())
}

fn require_success(status: reqwest::StatusCode) -> Result<()> {
    if status.is_success() {
        Ok(())
    } else if status.is_redirection() {
        Err(Error::refuse("download_redirect_refused"))
    } else {
        Err(Error::refuse("download_failed"))
    }
}
/// Explicit offline mirrors are host inputs, not fields in portable recipes.
/// There is no fallback lookup, shared cache mutation or ambient wheel directory.
#[derive(Default)]
pub struct LocalInputs {
    pub artifacts: BTreeMap<String, PathBuf>,
    pub source_bundles: BTreeMap<(String, String), PathBuf>,
}
fn copy(source: &Path, destination: &Path, limit: u64) -> Result<()> {
    let source = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(source)?;
    if !source.metadata()?.is_file() || source.metadata()?.len() > limit {
        return Err(Error::refuse("unsafe_or_oversized_mirror_input"));
    }
    let mut reader = source.take(limit.saturating_add(1));
    let mut destination = output(destination)?;
    if std::io::copy(&mut reader, &mut destination)? > limit {
        return Err(Error::refuse("disk_limit"));
    }
    destination.sync_all()?;
    Ok(())
}
#[async_trait]
impl InputProvider for LocalInputs {
    async fn artifact(&self, origin: &str, destination: &Path, limit: u64) -> Result<()> {
        let source = self
            .artifacts
            .get(origin)
            .ok_or_else(|| Error::refuse("offline_artifact_unavailable"))?
            .clone();
        let destination = destination.to_owned();
        tokio::task::spawn_blocking(move || copy(&source, &destination, limit))
            .await
            .map_err(|_| Error::refuse("offline_copy_failed"))?
    }
    async fn source_bundle(
        &self,
        origin: &str,
        commit: &str,
        destination: &Path,
        limit: u64,
    ) -> Result<bool> {
        let path = self
            .source_bundles
            .get(&(origin.into(), commit.into()))
            .ok_or_else(|| Error::refuse("offline_source_unavailable"))?;
        let source = path.clone();
        let destination = destination.to_owned();
        tokio::task::spawn_blocking(move || copy(&source, &destination, limit))
            .await
            .map_err(|_| Error::refuse("offline_copy_failed"))??;
        Ok(true)
    }
}

/// Read-only strict confinement prerequisites, not a claim that namespaces have
/// already been exercised. Confirmed execution still probes actual confinement.
pub fn sandbox_prerequisites_available() -> bool {
    std::fs::metadata("/usr/bin/bwrap")
        .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        && std::fs::read_to_string("/proc/sys/user/max_user_namespaces")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .is_some_and(|n| n > 0)
        && std::fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone")
            .map(|s| s.trim() != "0")
            .unwrap_or(true)
}

pub async fn sandbox_available() -> bool {
    // ADR 0044 §2: probe the actual confinement, not a weaker namespace setup.
    let Ok(root) = tempfile::tempdir() else {
        return false;
    };
    let Ok(invocation) = confine(
        Invocation {
            argv: vec!["/usr/bin/true".into()],
            cwd: root.path().into(),
            env: BTreeMap::new(),
        },
        root.path(),
    ) else {
        return false;
    };
    let mut command = tokio::process::Command::new(&invocation.argv[0]);
    command
        .args(&invocation.argv[1..])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    tokio::time::timeout(Duration::from_secs(2), command.status())
        .await
        .is_ok_and(|r| r.is_ok_and(|s| s.success()))
}
pub fn confine(invocation: Invocation, root: &Path) -> Result<Invocation> {
    let mut argv = vec![
        "/usr/bin/bwrap".into(),
        "--unshare-net".into(),
        "--unshare-pid".into(),
        "--unshare-ipc".into(),
        "--unshare-uts".into(),
        "--die-with-parent".into(),
        "--new-session".into(),
        "--ro-bind".into(),
        "/usr".into(),
        "/usr".into(),
    ];
    for path in ["/lib", "/lib64", "/bin", "/sbin"] {
        if Path::new(path).exists() {
            argv.extend(["--ro-bind".into(), path.into(), path.into()]);
        }
    }
    argv.extend([
        "--proc".into(),
        "/proc".into(),
        "--dev".into(),
        "/dev".into(),
        "--tmpfs".into(),
        "/tmp".into(),
        "--ro-bind".into(),
        root.to_string_lossy().into_owned(),
        root.to_string_lossy().into_owned(),
    ]);
    // Strict build code may write only build/output areas, not the journal,
    // receipt marker, patches, locked tools or staged immutable downloads.
    for name in [
        "source", "venv", "build", "prefix", "wheels", "cache", "tmp", "home", "reports",
    ] {
        let path = root.join(name);
        if std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
            let path = path.to_string_lossy().into_owned();
            argv.extend(["--bind".into(), path.clone(), path]);
        }
    }
    argv.extend([
        "--remount-ro".into(),
        "/".into(),
        "--chdir".into(),
        invocation.cwd.to_string_lossy().into_owned(),
        "--".into(),
    ]);
    argv.extend(invocation.argv);
    Ok(Invocation { argv, ..invocation })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test] // T57: redirects fail before artifact bytes or hash checks.
    fn only_http_success_is_an_artifact() {
        for code in 200..300 {
            require_success(reqwest::StatusCode::from_u16(code).unwrap()).unwrap();
        }
        for code in [100, 300, 301, 302, 303, 304, 307, 308, 400, 404, 500] {
            let error = require_success(reqwest::StatusCode::from_u16(code).unwrap())
                .unwrap_err()
                .to_string();
            assert_eq!(
                error,
                if (300..400).contains(&code) {
                    "download_redirect_refused"
                } else {
                    "download_failed"
                }
            );
        }
    }

    #[test] // T57: missing optional library directories never disable strict mode.
    fn confinement_binds_only_existing_library_directories() {
        let invocation = confine(
            Invocation {
                argv: vec!["/usr/bin/true".into()],
                cwd: "/".into(),
                env: BTreeMap::new(),
            },
            Path::new("/"),
        )
        .unwrap();
        for flag in [
            "--unshare-net",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--die-with-parent",
            "--new-session",
            "--remount-ro",
        ] {
            assert!(invocation.argv.iter().any(|arg| arg == flag));
        }
        for path in ["/lib", "/lib64", "/bin", "/sbin"] {
            assert_eq!(
                invocation
                    .argv
                    .windows(3)
                    .any(|args| { args[0] == "--ro-bind" && args[1] == path && args[2] == path }),
                Path::new(path).exists()
            );
        }
    }

    #[tokio::test] // T57: deny private endpoints before any network I/O.
    async fn default_transport_refuses_private_and_loopback_origins() {
        let inputs = HttpInputs::new().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        for origin in [
            "https://127.0.0.1/private",
            "https://[::1]/private",
            "https://169.254.169.254/private",
            "https://10.0.0.1/private",
        ] {
            assert!(inputs.client(origin, false, deadline).await.is_err());
            assert!(inputs.client(origin, true, deadline).await.is_err());
        }
        // Hop 0 rejects query strings and fragments before any DNS lookup;
        // redirect hops (`allow_query = true`) still reject fragments before DNS.
        let q_err = inputs
            .client("https://example.org/a.tar.gz?sig=1", false, deadline)
            .await
            .unwrap_err();
        assert!(q_err.to_string().contains("query"), "unexpected: {q_err}");
        let f0_err = inputs
            .client("https://example.org/a.tar.gz#frag", false, deadline)
            .await
            .unwrap_err();
        assert!(
            f0_err.to_string().contains("fragment"),
            "unexpected: {f0_err}"
        );
        let f1_err = inputs
            .client("https://example.org/a.tar.gz#frag", true, deadline)
            .await
            .unwrap_err();
        assert!(
            matches!(&f1_err, Error::Refused(code) if code == "download_origin_refused"),
            "unexpected: {f1_err}"
        );
    }

    #[test]
    fn https_redirect_resolver_enforces_https_and_rejects_credentials() {
        assert_eq!(
            resolve_https_redirect(
                "https://github.com/shardiolabs/shardiokv/releases/download/v0.8.0/a.tar.gz",
                "https://release-assets.githubusercontent.com/github-production-release-asset/1?sig=ok"
            )
            .unwrap(),
            "https://release-assets.githubusercontent.com/github-production-release-asset/1?sig=ok"
        );
        assert_eq!(
            resolve_https_redirect("https://example.org/a/b", "/c/d").unwrap(),
            "https://example.org/c/d"
        );
        assert!(resolve_https_redirect("https://github.com/a", "http://example.org/b").is_err());
        assert!(
            resolve_https_redirect("https://github.com/a", "https://user:pass@example.org/b")
                .is_err()
        );
        assert!(
            resolve_https_redirect("https://github.com/a", "https://example.org/b#frag").is_err()
        );
    }
}
