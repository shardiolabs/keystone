//! ADR 0060 §1: `keystone cache install|add|list|show|remove`, sharing the
//! host/standalone target resolution and control-socket protocol with
//! `keystone engine`.

use crate::engine::resolve_target;
use crate::grammar::Command;
use crate::output::StructuredError;
use keystone_agent::host_admin::{
    add_cache, install_and_register_cache, list_caches, remove_cache, show_cache, CacheAdd,
    ControlSocket,
};
use keystone_config::cache::{parse_cache_spec, CacheBackend};
use serde_json::Value;
use std::path::Path;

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
            file,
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
                file: PathBuf::from("/tmp/cache.yaml"),
                name: Some("skv-080".into()),
                confirm: Some("sha256:abc".into()),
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
