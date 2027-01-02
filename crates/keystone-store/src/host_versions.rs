//! ADR 0017: the release version, post-baseline capabilities and version skew
//! verdict each enrolled host declared on its latest control session.
//!
//! This is status evidence, never an authority: the live session's own
//! declaration is what gates commands. It survives a disconnect so `list
//! hosts` and deployment status can still say why an offline host needs an
//! upgrade.
use crate::{Store, StoreError};
use rusqlite::{params, OptionalExtension};

/// One host's latest declaration and verdict.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct HostVersion {
    /// The host's reported release version; empty from a host that predates
    /// the policy (it is shown as such, never guessed).
    pub binary_version: String,
    /// `supported` | `upgrade_recommended` | `upgrade_required` | `refused`.
    pub compatibility: String,
    /// Empty when supported on the server's own line.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reason: String,
    /// The post-baseline features the host declared.
    pub capabilities: Vec<String>,
    pub recorded_at_ms: i64,
}

const STATES: &[&str] = &[
    "supported",
    "upgrade_recommended",
    "upgrade_required",
    "refused",
];

impl Store {
    /// Record `host`'s latest declaration. The version and reason are the
    /// server's bounded, printable renderings; an unenrolled or revoked host
    /// records nothing (`Conflict`).
    pub fn record_host_version(
        &self,
        host_id: &str,
        version: &HostVersion,
    ) -> Result<(), StoreError> {
        let printable = |text: &str, bound: usize| {
            text.len() <= bound && text.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
        };
        if !printable(&version.binary_version, 128)
            || !printable(&version.reason, 512)
            || !STATES.contains(&version.compatibility.as_str())
            || version.capabilities.len() > 64
            || version.recorded_at_ms < 0
        {
            return Err(StoreError::Conflict);
        }
        let capabilities =
            serde_json::to_string(&version.capabilities).map_err(|_| StoreError::Conflict)?;
        let tx = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        let changed = tx.execute(
            "INSERT INTO host_versions(host_id,binary_version,compatibility,reason,capabilities_json,recorded_at_ms)
             SELECT ?1,?2,?3,?4,?5,?6 WHERE EXISTS(SELECT 1 FROM enrolled_hosts WHERE host_id=?1 AND revoked=0)
             ON CONFLICT(host_id) DO UPDATE SET binary_version=excluded.binary_version,
               compatibility=excluded.compatibility,reason=excluded.reason,
               capabilities_json=excluded.capabilities_json,recorded_at_ms=excluded.recorded_at_ms",
            params![
                host_id,
                version.binary_version,
                version.compatibility,
                version.reason,
                capabilities,
                version.recorded_at_ms
            ],
        )?;
        if changed == 0 {
            return Err(StoreError::Conflict);
        }
        // ADR 0062 §8: once a host upgrades and advertises `chat_multimodal_v1`,
        // atomically (1) clear any stale capability-refusal diagnostic on its
        // own pending digests, and (2) re-pin pending non-group multimodal
        // digests whose currently pinned host still lacks `chat_multimodal_v1`
        // onto this newly capable resolved host so rolling upgrades never stall
        // behind a pre-0.10 canonical host.
        if version
            .capabilities
            .iter()
            .any(|cap| cap == keystone_config::multimodal::HOST_CAPABILITY)
        {
            tx.execute(
                "UPDATE checkpoint_digests SET diagnostic=NULL
                 WHERE host_id=?1 AND state='pending' AND diagnostic=?2",
                params![
                    host_id,
                    keystone_config::multimodal::HOST_CAPABILITY_MISSING
                ],
            )?;
            let repin_candidates: Vec<(String, i64)> = {
                let mut stmt = tx.prepare(
                    "SELECT c.deployment_id, c.revision
                     FROM checkpoint_digests c
                     JOIN effective_revisions e
                       ON e.deployment_id=c.deployment_id AND e.revision=c.revision
                     JOIN host_effective_revisions h
                       ON h.deployment_id=c.deployment_id AND h.revision=c.revision
                      AND h.host_id=?1 AND h.outcome='resolved'
                     WHERE c.state='pending'
                       AND c.host_id != ?1
                       AND CASE WHEN json_valid(e.effective_json)
                           THEN json_type(e.effective_json,'$.engine_config.common.multimodal') END = 'object'
                       AND EXISTS(
                           SELECT 1 FROM enrolled_hosts eh WHERE eh.host_id=c.host_id
                       )
                       AND NOT EXISTS(
                           SELECT 1 FROM host_versions v
                           JOIN enrolled_hosts eh ON eh.host_id=v.host_id
                           JOIN json_each(v.capabilities_json) cap
                           WHERE v.host_id=c.host_id AND eh.revoked=0 AND cap.value=?2
                       )",
                )?;
                let rows = stmt
                    .query_map(
                        params![host_id, keystone_config::multimodal::HOST_CAPABILITY],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                rows
            };
            for (dep_id, rev) in repin_candidates {
                if crate::ordinary_lifecycle::worker::group_shape(&tx, &dep_id, rev)
                    .ok()
                    .flatten()
                    .is_some()
                {
                    continue;
                }
                tx.execute(
                    "UPDATE checkpoint_digests
                     SET host_id=?1, diagnostic=NULL, updated_at_ms=?2
                     WHERE deployment_id=?3 AND revision=?4 AND state='pending'",
                    params![host_id, version.recorded_at_ms, dep_id, rev],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// `host`'s latest recorded declaration, if it ever connected since v34.
    pub fn host_version(&self, host_id: &str) -> Result<Option<HostVersion>, StoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT binary_version,compatibility,reason,capabilities_json,recorded_at_ms FROM host_versions WHERE host_id=?1",
                [host_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i64>(4)?,
                    ))
                },
            )
            .optional()?;
        row.map(
            |(binary_version, compatibility, reason, capabilities, recorded_at_ms)| {
                Ok(HostVersion {
                    binary_version,
                    compatibility,
                    reason,
                    capabilities: serde_json::from_str(&capabilities)
                        .map_err(|_| StoreError::Conflict)?,
                    recorded_at_ms,
                })
            },
        )
        .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(compatibility: &str) -> HostVersion {
        HostVersion {
            binary_version: "0.2.0".into(),
            compatibility: compatibility.into(),
            reason: String::new(),
            capabilities: vec!["heartbeats".into()],
            recorded_at_ms: 5,
        }
    }

    // T06: ADR 0017 (v34). The latest declaration replaces the previous one;
    // an unenrolled or revoked host, an unknown verdict or unprintable text
    // records nothing.
    #[test]
    fn the_latest_declaration_is_recorded_for_an_enrolled_host() {
        let store = Store::open_in_memory().unwrap();
        store
            .conn
            .execute_batch(
                "INSERT INTO enrolled_hosts(host_id,host_name,key_digest,revoked) VALUES('a','a','k',0),('r','r','k',1);",
            )
            .unwrap();
        assert!(store.host_version("a").unwrap().is_none());
        store
            .record_host_version("a", &version("supported"))
            .unwrap();
        let mut older = version("upgrade_required");
        older.binary_version = String::new();
        older.reason = "the host reports no version; it is drain-only".into();
        older.capabilities.clear();
        store.record_host_version("a", &older).unwrap();
        assert_eq!(store.host_version("a").unwrap(), Some(older));
        assert!(store
            .record_host_version("missing", &version("supported"))
            .is_err());
        assert!(store
            .record_host_version("r", &version("supported"))
            .is_err());
        assert!(store.record_host_version("a", &version("maybe")).is_err());
        let mut unprintable = version("refused");
        unprintable.reason = "line\nbreak".into();
        assert!(store.record_host_version("a", &unprintable).is_err());
        let mut long = version("supported");
        long.binary_version = "1".repeat(129);
        assert!(store.record_host_version("a", &long).is_err());
    }
}
