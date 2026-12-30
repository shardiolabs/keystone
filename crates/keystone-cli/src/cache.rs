//! ADR 0060 §1: `keystone cache install|add|list|show|remove`, sharing the
//! host/standalone target resolution and control-socket protocol with
//! `keystone engine`.

use crate::bundles::encode_segment;
use crate::client::RoleClient;
use crate::engine::resolve_target;
use crate::grammar::Command;
use crate::output::StructuredError;
use keystone_agent::cache_install::{
    default_profile_name, preview_cache_install, CACHE_INSTALL_CONFIRM_DOMAIN,
};
use keystone_agent::host_admin::{
    add_cache, install_and_register_cache, list_caches, refuse_existing_cache_install,
    remove_cache, show_cache, CacheAdd, ControlSocket, RoleKind,
};
use keystone_config::bundle::{
    bundle_cache_install_confirmation_digest, sha256_hex, validate_bundle_id,
};
use keystone_config::cache::{parse_cache_spec, CacheBackend};
use keystone_config::engine_install::normalize_confirmation_digest;
use reqwest::Method;
use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;

pub fn is_cache_command(command: &Command) -> bool {
    matches!(
        command,
        Command::CacheInstall { .. }
            | Command::CacheAdd { .. }
            | Command::CacheList
            | Command::CacheShow { .. }
            | Command::CacheRemove { .. }
    )
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let (pairs, rem) = s.as_bytes().as_chunks::<2>();
    if !rem.is_empty() {
        return Err("odd hex length".to_owned());
    }
    let mut out = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex digit".to_owned())?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex digit".to_owned())?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

fn check_socket(target: &keystone_agent::host_admin::Target) -> Result<(), StructuredError> {
    if target.socket.as_os_str().len() > keystone_agent::control_socket::MAX_PATH {
        return Err(StructuredError {
            code: "invalid_config",
            message: format!(
                "{} is longer than the {}-byte socket path limit, so keystone cannot run with this state directory; use a shorter --state-dir (or KEYSTONE_STATE_DIR); nothing was written",
                target.socket.display(),
                keystone_agent::control_socket::MAX_PATH
            ),
            retry_after_ms: None,
        });
    }
    Ok(())
}

pub async fn execute_in(
    command: &Command,
    config: Option<&Path>,
    state_dir: &Path,
    env: &(dyn Fn(&str) -> Option<String> + Sync),
) -> Result<Value, StructuredError> {
    let target = resolve_target(config, state_dir, env)?;
    let socket = ControlSocket(&target.socket);
    match command {
        Command::CacheInstall {
            file: Some(file),
            bundle: None,
            name,
            confirm,
        } => {
            check_socket(&target)?;
            let text = std::fs::read_to_string(file).map_err(|e| StructuredError {
                code: "invalid_config",
                message: format!("{}: {e}", file.display()),
                retry_after_ms: None,
            })?;
            let spec = parse_cache_spec(&text).map_err(|e| StructuredError {
                code: "invalid_config",
                message: format!("{}: {}", e.path, e.detail),
                retry_after_ms: None,
            })?;
            install_and_register_cache(&target, &socket, &spec, name.as_deref(), confirm.as_deref())
                .await
                .map_err(StructuredError::from)
        }
        Command::CacheInstall {
            file: None,
            bundle: Some(bundle_id),
            name,
            confirm,
        } => {
            check_socket(&target)?;
            // ADR 0060 §4 (Phase 1): `cache install --bundle` writes directly into
            // a standalone role's local state directory. Refuse both host-only and
            // server-only machines so a confirmed install can never land on the
            // wrong host (remote server-dispatched `--host` install is deferred).
            if target.kind != RoleKind::Standalone {
                return Err(StructuredError {
                    code: "unsupported",
                    message: "keystone cache install --bundle targets a local standalone role; on a remote host in a server+host cluster, fetch the bundle's cache.yaml via GET /management/v1/bundles/<ID>/cache-inputs and run `keystone cache install <cache.yaml>` locally on the host".into(),
                    retry_after_ms: None,
                });
            }
            let has_standalone_state =
                std::fs::symlink_metadata(state_dir.join("identity/credentials")).is_ok()
                    || std::fs::symlink_metadata(state_dir.join("config/standalone.yaml")).is_ok();
            let has_server_state =
                std::fs::symlink_metadata(state_dir.join("identity/server-credentials.json"))
                    .is_ok()
                    || std::fs::symlink_metadata(state_dir.join("config/server.yaml")).is_ok();
            if has_server_state && !has_standalone_state {
                return Err(StructuredError {
                    code: "unsupported",
                    message: "keystone cache install --bundle only installs directly into a standalone role; on a server-only machine, fetch the bundle's cache.yaml via GET /management/v1/bundles/<ID>/cache-inputs and run `keystone cache install <cache.yaml>` on the target host".into(),
                    retry_after_ms: None,
                });
            }
            let api_target = crate::local_role::resolve(state_dir, config)?;
            if api_target.role != "standalone" {
                return Err(StructuredError {
                    code: "unsupported",
                    message: "keystone cache install --bundle only installs directly into a standalone role; on a server-only machine, fetch the bundle's cache.yaml via GET /management/v1/bundles/<ID>/cache-inputs and run `keystone cache install <cache.yaml>` on the target host".into(),
                    retry_after_ms: None,
                });
            }
            validate_bundle_id(bundle_id).map_err(|e| StructuredError {
                code: e.code,
                message: e.message,
                retry_after_ms: None,
            })?;
            let api = RoleClient::with_timeout(state_dir, config, Duration::from_secs(60))?;
            let seg = encode_segment(bundle_id);
            let inputs = api
                .request(Method::GET, &format!("/bundles/{seg}/cache-inputs"), None)
                .await?;
            let spec_hex = inputs["spec_hex"].as_str().ok_or_else(|| StructuredError {
                code: "internal",
                message: "bundle cache-inputs reply omitted spec_hex".into(),
                retry_after_ms: None,
            })?;
            let spec_sha256 = inputs["spec_sha256"]
                .as_str()
                .ok_or_else(|| StructuredError {
                    code: "internal",
                    message: "bundle cache-inputs reply omitted spec_sha256".into(),
                    retry_after_ms: None,
                })?;
            let expected_spec_digest =
                inputs["spec_digest"]
                    .as_str()
                    .ok_or_else(|| StructuredError {
                        code: "internal",
                        message: "bundle cache-inputs reply omitted spec_digest".into(),
                        retry_after_ms: None,
                    })?;
            let bundle_digest =
                inputs["bundle_digest"]
                    .as_str()
                    .ok_or_else(|| StructuredError {
                        code: "internal",
                        message: "bundle cache-inputs reply omitted bundle_digest".into(),
                        retry_after_ms: None,
                    })?;
            let source_summary =
                inputs["source_summary"]
                    .as_str()
                    .ok_or_else(|| StructuredError {
                        code: "internal",
                        message: "bundle cache-inputs reply omitted source_summary".into(),
                        retry_after_ms: None,
                    })?;
            let disclosure = inputs["disclosure"].as_str().unwrap_or_default();

            let spec_bytes = decode_hex(spec_hex).map_err(|e| StructuredError {
                code: "bundle_snapshot_corrupt",
                message: format!("invalid hex in bundle cache spec: {e}"),
                retry_after_ms: None,
            })?;
            if sha256_hex(&spec_bytes) != spec_sha256 {
                return Err(StructuredError {
                    code: "bundle_snapshot_corrupt",
                    message: "bundle cache spec bytes do not match locked sha256".into(),
                    retry_after_ms: None,
                });
            }
            let spec_text = std::str::from_utf8(&spec_bytes).map_err(|_| StructuredError {
                code: "bundle_snapshot_corrupt",
                message: "bundle cache spec is not valid UTF-8".into(),
                retry_after_ms: None,
            })?;
            let spec = parse_cache_spec(spec_text).map_err(|e| StructuredError {
                code: "invalid_bundle_cache_spec",
                message: format!("{}: {}", e.path, e.detail),
                retry_after_ms: None,
            })?;
            let actual_spec_digest = spec.spec_digest().map_err(|e| StructuredError {
                code: "invalid_bundle_cache_spec",
                message: e.detail,
                retry_after_ms: None,
            })?;
            if actual_spec_digest != expected_spec_digest {
                return Err(StructuredError {
                    code: "bundle_snapshot_corrupt",
                    message: "bundle cache spec digest does not match verified bundle lock".into(),
                    retry_after_ms: None,
                });
            }

            let profile_name = name.clone().unwrap_or_else(|| default_profile_name(&spec));
            let preview = preview_cache_install(
                &spec,
                &target.state_dir,
                &profile_name,
                CACHE_INSTALL_CONFIRM_DOMAIN,
            )
            .map_err(StructuredError::from)?;
            refuse_existing_cache_install(&target, &profile_name, &preview.prefix)
                .map_err(StructuredError::from)?;
            let bundle_confirm = bundle_cache_install_confirmation_digest(
                bundle_id,
                bundle_digest,
                source_summary,
                spec.cache.as_str(),
                &spec.version,
                &actual_spec_digest,
                &profile_name,
                &preview.confirmation_digest,
            );

            let Some(raw_confirm) = confirm.as_deref() else {
                let mut downloads = vec![json!({
                    "role": "daemon_archive",
                    "url": preview.spec.daemon_archive.url,
                    "sha256": preview.spec.daemon_archive.sha256,
                    "bytes": preview.spec.daemon_archive.bytes,
                })];
                if let Some(conn) = &preview.spec.connector_artifact {
                    downloads.push(json!({
                        "role": "connector_artifact",
                        "url": conn.url,
                        "sha256": conn.sha256,
                        "bytes": conn.bytes,
                    }));
                }
                return Ok(json!({
                    "confirmed": false,
                    "bundle_id": bundle_id,
                    "bundle_digest": bundle_digest,
                    "unsigned": true,
                    "publisher_claim": inputs["publisher_claim"],
                    "source": inputs["source"],
                    "source_summary": source_summary,
                    "disclosure": disclosure,
                    "profile": profile_name,
                    "kind": preview.spec.cache,
                    "version": preview.spec.version,
                    "arch": preview.spec.platform.arch,
                    "attachment_mode": preview.spec.attachment_mode,
                    "supports_memory_only_zdr": preview.spec.supports_memory_only_zdr,
                    "prefix": preview.prefix,
                    "spec_digest": preview.spec_digest,
                    "confirmation_digest": bundle_confirm,
                    "host_plan_digest": preview.confirmation_digest,
                    "downloads": downloads,
                    "notice": format!(
                        "{disclosure} Read-only preview; re-run with `keystone cache install --bundle {bundle_id} --name {profile_name} --confirm {bundle_confirm}` to install and register."
                    ),
                }));
            };

            let norm_confirm =
                normalize_confirmation_digest(raw_confirm).ok_or_else(|| StructuredError {
                    code: "confirmation_required",
                    message: "Supply the complete sha256: confirmation digest from `keystone cache install --bundle ...` preview".into(),
                    retry_after_ms: None,
                })?;
            if norm_confirm.as_ref() != bundle_confirm {
                return Err(StructuredError {
                    code: "confirmation_stale",
                    message: format!(
                        "Bundle cache install confirmation digest does not match current snapshot or host preview (expected {bundle_confirm}); nothing was written"
                    ),
                    retry_after_ms: None,
                });
            }

            let mut res = install_and_register_cache(
                &target,
                &socket,
                &spec,
                Some(&profile_name),
                Some(&preview.confirmation_digest),
            )
            .await
            .map_err(StructuredError::from)?;
            if let Some(obj) = res.as_object_mut() {
                obj.insert("bundle_id".into(), json!(bundle_id));
                obj.insert("bundle_digest".into(), json!(bundle_digest));
                obj.insert("unsigned".into(), json!(true));
                obj.insert("source_summary".into(), json!(source_summary));
                obj.insert("disclosure".into(), json!(disclosure));
                obj.insert("bundle_confirmation_digest".into(), json!(bundle_confirm));
            }
            Ok(res)
        }
        Command::CacheInstall { .. } => Err(StructuredError {
            code: "invalid_config",
            message: "specify either a local cache.yaml file or --bundle BUNDLE_ID".into(),
            retry_after_ms: None,
        }),
        Command::CacheAdd {
            prefix,
            name,
            kind,
            version,
            daemon_bin,
            connector_dir,
            supports_memory_only_zdr,
        } => {
            check_socket(&target)?;
            let backend = match kind.as_str() {
                "shardiokv" => CacheBackend::ShardioKv,
                other => {
                    return Err(StructuredError {
                        code: "invalid_config",
                        message: format!("unsupported cache kind `{other}`; expected `shardiokv`"),
                        retry_after_ms: None,
                    });
                }
            };
            let req = CacheAdd {
                name: name.clone(),
                prefix: prefix.clone(),
                kind: backend,
                version: version.clone(),
                daemon_bin: daemon_bin.clone(),
                connector_dir: connector_dir.clone(),
                supported_engines: None,
                supported_apis: None,
                supports_memory_only_zdr: *supports_memory_only_zdr,
            };
            add_cache(&target, &socket, &req)
                .await
                .map_err(StructuredError::from)
        }
        Command::CacheList => list_caches(&target, &socket)
            .await
            .map_err(StructuredError::from),
        Command::CacheShow { name } => show_cache(&target, name).map_err(StructuredError::from),
        Command::CacheRemove { name, drain } => {
            check_socket(&target)?;
            remove_cache(&target, &socket, name, *drain)
                .await
                .map_err(StructuredError::from)
        }
        _ => Err(StructuredError {
            code: "internal",
            message: "not a cache command".into(),
            retry_after_ms: None,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grammar::parse;
    use std::path::PathBuf;

    #[test]
    fn cache_subcommands_parse_cleanly() {
        let cmd = parse([
            "keystone",
            "cache",
            "install",
            "/tmp/cache.yaml",
            "--name",
            "skv-080",
            "--confirm",
            "sha256:abc",
        ])
        .unwrap();
        assert!(is_cache_command(&cmd));
        assert_eq!(
            cmd,
            Command::CacheInstall {
                file: Some(PathBuf::from("/tmp/cache.yaml")),
                bundle: None,
                name: Some("skv-080".into()),
                confirm: Some("sha256:abc".into()),
            }
        );

        let cmd_bundle = parse([
            "keystone",
            "cache",
            "install",
            "--bundle",
            "shardiolabs/qwen3-cached",
            "--name",
            "skv-080",
        ])
        .unwrap();
        assert!(is_cache_command(&cmd_bundle));
        assert_eq!(
            cmd_bundle,
            Command::CacheInstall {
                file: None,
                bundle: Some("shardiolabs/qwen3-cached".into()),
                name: Some("skv-080".into()),
                confirm: None,
            }
        );

        let cmd = parse([
            "keystone",
            "cache",
            "add",
            "/opt/skv",
            "--name",
            "skv-local",
            "--version",
            "0.8.0",
            "--supports-memory-only-zdr",
            "true",
        ])
        .unwrap();
        assert!(is_cache_command(&cmd));
        assert!(matches!(
            cmd,
            Command::CacheAdd {
                supports_memory_only_zdr: Some(true),
                ..
            }
        ));

        let cmd = parse(["keystone", "cache", "list"]).unwrap();
        assert_eq!(cmd, Command::CacheList);

        let cmd = parse(["keystone", "cache", "show", "skv-080"]).unwrap();
        assert_eq!(
            cmd,
            Command::CacheShow {
                name: "skv-080".into()
            }
        );

        let cmd = parse(["keystone", "cache", "remove", "skv-080", "--drain"]).unwrap();
        assert_eq!(
            cmd,
            Command::CacheRemove {
                name: "skv-080".into(),
                drain: true
            }
        );
    }

    #[tokio::test]
    async fn cache_install_bundle_uses_sanitized_default_name_and_refuses_existing_prefix() {
        use axum::{routing::get, Json, Router};
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("st");
        let cfg_dir = state.join("config");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();

        let sha = "a".repeat(64);
        let cache_yaml = format!(
            "schema_version: 1\nkind: cache_spec\ncache: shardiokv\nversion: \"0.8.0\"\n\
             platform: {{os: linux, arch: {}}}\nattachment_mode: connector\n\
             supported_engines: [vllm]\nsupported_apis: [chat]\nsupports_memory_only_zdr: true\n\
             daemon_archive:\n  url: https://downloads.example.invalid/skv.tar.gz\n  sha256: \"{sha}\"\n  bytes: 1024\n\
             connector_artifact:\n  url: https://downloads.example.invalid/skv.whl\n  sha256: \"{sha}\"\n  bytes: 512\n",
            std::env::consts::ARCH
        );
        let spec = parse_cache_spec(&cache_yaml).unwrap();
        let spec_digest = spec.spec_digest().unwrap();
        let spec_sha = sha256_hex(cache_yaml.as_bytes());
        let spec_hex: String = cache_yaml
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let payload = json!({
            "api_version": "1",
            "bundle_id": "example/cached",
            "bundle_digest": format!("sha256:{}", "b".repeat(64)),
            "cache_kind": "shardiokv",
            "version": "0.8.0",
            "arch": std::env::consts::ARCH,
            "attachment_mode": "connector",
            "supports_memory_only_zdr": true,
            "spec_path": "cache.yaml",
            "spec_sha256": spec_sha,
            "spec_digest": spec_digest,
            "spec_hex": spec_hex,
            "unsigned": true,
            "publisher_claim": "example",
            "source": {"kind": "local", "content_digest": format!("sha256:{}", "b".repeat(64))},
            "source_summary": "local directory",
            "disclosure": "Artifact-only cache install from bundle example/cached. Trust status: unsigned.",
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route(
            "/management/v1/bundles/{id}/cache-inputs",
            get(move || {
                let body = payload.clone();
                async move { Json(body) }
            }),
        );
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let token = "test-mgmt-token-1234567890";
        let id_dir = state.join("identity");
        std::fs::create_dir_all(&id_dir).unwrap();
        let cred_path = id_dir.join("credentials");
        std::fs::write(&cred_path, format!("admin_token: {token}\n")).unwrap();
        std::fs::set_permissions(&cred_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(
            cfg_dir.join("standalone.yaml"),
            format!(
                "schema_version: 1\nkind: standalone\nname: local\n\
                 server:\n  listeners:\n    management:\n      bind: \"{addr}\"\n"
            ),
        )
        .unwrap();

        let home_str = tmp.path().to_string_lossy().into_owned();
        let env = |key: &str| match key {
            "HOME" => Some(home_str.clone()),
            _ => None,
        };

        // Preview without `--name` sanitizes `0.8.0` -> `shardiokv-0-8-0` and succeeds.
        let cmd = Command::CacheInstall {
            file: None,
            bundle: Some("example/cached".into()),
            name: None,
            confirm: None,
        };
        let preview = execute_in(&cmd, None, &state, &env).await.unwrap();
        assert_eq!(preview["confirmed"], false);
        assert_eq!(preview["profile"], "shardiokv-0-8-0");
        assert!(preview["confirmation_digest"]
            .as_str()
            .unwrap()
            .starts_with("sha256:"));

        // Pre-existing prefix dir causes preview to fail closed with `profile_exists`.
        std::fs::create_dir_all(state.join("caches/shardiokv-0-8-0")).unwrap();
        let err = execute_in(&cmd, None, &state, &env).await.unwrap_err();
        assert_eq!(err.code, "profile_exists");

        // Server-only state directory is refused (`unsupported`) so installs never
        // land on a control-plane server.
        let srv_state = tmp.path().join("srv");
        let srv_id = srv_state.join("identity");
        std::fs::create_dir_all(&srv_id).unwrap();
        std::fs::set_permissions(&srv_state, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&srv_id, std::fs::Permissions::from_mode(0o700)).unwrap();
        let srv_cred = srv_id.join("server-credentials.json");
        std::fs::write(
            &srv_cred,
            format!("{{\"version\":1,\"admin_token\":\"{token}\",\"api_key\":\"k\"}}"),
        )
        .unwrap();
        std::fs::set_permissions(&srv_cred, std::fs::Permissions::from_mode(0o600)).unwrap();
        let srv_err = execute_in(&cmd, None, &srv_state, &env).await.unwrap_err();
        assert_eq!(srv_err.code, "unsupported");

        server_task.abort();
    }
}
