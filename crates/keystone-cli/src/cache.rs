//! ADR 0060 §1: `keystone cache install|add|list|show|remove`, sharing the
//! host/standalone target resolution and control-socket protocol with
//! `keystone engine`.

use crate::bundles::encode_segment;
use crate::client::RoleClient;
use crate::engine::resolve_target;
use crate::grammar::Command;
use crate::output::StructuredError;
use keystone_agent::cache_install::{preview_cache_install, CACHE_INSTALL_CONFIRM_DOMAIN};
use keystone_agent::host_admin::{
    add_cache, install_and_register_cache, list_caches, remove_cache, show_cache, CacheAdd,
    ControlSocket,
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

            let profile_name = name
                .clone()
                .unwrap_or_else(|| format!("{}-{}", spec.cache.as_str(), spec.version));
            let preview = preview_cache_install(
                &spec,
                &target.state_dir,
                &profile_name,
                CACHE_INSTALL_CONFIRM_DOMAIN,
            )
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
}
