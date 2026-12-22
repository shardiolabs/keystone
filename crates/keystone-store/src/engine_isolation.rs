//! ADR 0051 §§2, 5: Durable Landlock enforcement receipts per launch binding
//! and snapshot projection (`not_recorded` when absent, `restart_required` when
//! requested configuration differs from the running launch's receipt).

use std::collections::BTreeMap;

use keystone_domain::engine_isolation::{
    EngineIsolationMode, EngineIsolationSource, IsolationReceipt, IsolationStatusView,
};
use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};

use crate::Store;
use crate::StoreError;

/// Additive migration v74: per-launch durable Landlock enforcement receipts.
/// Existing launches without a row project as `not_recorded`, never inferred
/// protected (ADR 0051 §5).
pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS launch_isolation_receipts (
    binding_id TEXT PRIMARY KEY REFERENCES runtime_bindings(id),
    mode TEXT NOT NULL CHECK (mode IN ('off', 'files')),
    landlock_abi INTEGER,
    handled_access_fs INTEGER,
    policy_digest TEXT,
    recorded_at_ms INTEGER NOT NULL
);
";

fn parse_mode(raw: Option<&str>) -> EngineIsolationMode {
    match raw {
        Some("files") => EngineIsolationMode::Files,
        _ => EngineIsolationMode::Off,
    }
}

fn parse_source(raw: Option<&str>) -> EngineIsolationSource {
    match raw {
        Some("deployment") => EngineIsolationSource::Deployment,
        Some("host") => EngineIsolationSource::Host,
        _ => EngineIsolationSource::Default,
    }
}

fn decode_receipt(
    mode_raw: &str,
    abi: Option<i64>,
    mask: Option<i64>,
    digest: Option<String>,
) -> Option<IsolationReceipt> {
    let mode = EngineIsolationMode::parse_strict(mode_raw).ok()?;
    let receipt = IsolationReceipt {
        mode,
        landlock_abi: abi.and_then(|v| u32::try_from(v).ok()),
        handled_access_fs: mask.and_then(|v| u64::try_from(v).ok()),
        policy_digest: digest,
    };
    receipt.validate().ok()?;
    Some(receipt)
}

type ReceiptRow = (String, Option<i64>, Option<i64>, Option<String>);

impl Store {
    /// Persist a validated [`IsolationReceipt`] for `binding_id` (initial
    /// launch or `restart_only` wake; live deep wakes retain their original
    /// receipt per ADR 0051 §6).
    pub fn record_launch_isolation_receipt(
        &self,
        binding_id: &str,
        receipt: &IsolationReceipt,
        recorded_at_ms: i64,
    ) -> Result<(), StoreError> {
        receipt.validate().map_err(|_| StoreError::Conflict)?;
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO launch_isolation_receipts(\
               binding_id, mode, landlock_abi, handled_access_fs, policy_digest, recorded_at_ms\
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6) \
             ON CONFLICT(binding_id) DO UPDATE SET \
               mode=excluded.mode, \
               landlock_abi=excluded.landlock_abi, \
               handled_access_fs=excluded.handled_access_fs, \
               policy_digest=excluded.policy_digest, \
               recorded_at_ms=excluded.recorded_at_ms",
            params![
                binding_id,
                receipt.mode.as_str(),
                receipt.landlock_abi.map(i64::from),
                receipt.handled_access_fs.map(|m| m as i64),
                receipt.policy_digest,
                recorded_at_ms,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Read the durable [`IsolationReceipt`] recorded for `binding_id`, if any.
    pub fn launch_isolation_receipt(
        &self,
        binding_id: &str,
    ) -> Result<Option<IsolationReceipt>, StoreError> {
        let row: Option<ReceiptRow> = self
            .conn
            .query_row(
                "SELECT mode, landlock_abi, handled_access_fs, policy_digest \
                 FROM launch_isolation_receipts WHERE binding_id=?1",
                [binding_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        Ok(row.and_then(|(m, a, f, d)| decode_receipt(&m, a, f, d)))
    }
}

fn extract_requested_from_json(raw: Option<&str>) -> (EngineIsolationMode, EngineIsolationSource) {
    let Some(val) = raw.and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok()) else {
        return (EngineIsolationMode::Off, EngineIsolationSource::Default);
    };
    (
        parse_mode(val.get("engine_isolation").and_then(|v| v.as_str())),
        parse_source(val.get("engine_isolation_source").and_then(|v| v.as_str())),
    )
}

/// Read operator-safe [`IsolationStatusView`] per `(deployment_id, instance_index)`
/// inside a snapshot transaction. Returns an entry whenever `requested == files`,
/// `source != default`, or the active launch carries a recorded `files` receipt
/// (omitting plain default `off` entries keeps existing snapshots unchanged).
pub(crate) fn read_instance_isolation_views(
    tx: &Transaction<'_>,
) -> Result<BTreeMap<(String, u32), IsolationStatusView>, rusqlite::Error> {
    let mut stmt = tx.prepare(
        "SELECT i.deployment_id, i.instance_index, i.observed_state, \
                COALESCE(h.effective_json, e.effective_json), \
                b.id, r.mode, r.landlock_abi, r.handled_access_fs, r.policy_digest \
         FROM deployment_instances i \
         JOIN deployments d ON d.id = i.deployment_id \
         LEFT JOIN effective_revisions e ON e.deployment_id = d.id AND e.revision = d.revision \
         LEFT JOIN host_effective_revisions h ON h.deployment_id = d.id \
           AND h.revision = d.revision AND h.host_id = i.host_id AND h.outcome = 'resolved' \
         LEFT JOIN runtime_bindings b ON b.id = ( \
           SELECT rb.id FROM runtime_bindings rb \
           WHERE rb.deployment_id = i.deployment_id \
             AND rb.instance_index = i.instance_index \
             AND rb.state != 'released' \
           ORDER BY rb.rowid DESC LIMIT 1 \
         ) \
         LEFT JOIN launch_isolation_receipts r ON r.binding_id = b.id \
         WHERE d.kind != 'deleted'",
    )?;
    let mut out = BTreeMap::new();
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, u32>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, Option<String>>(3)?,
            r.get::<_, Option<String>>(4)?,
            r.get::<_, Option<String>>(5)?,
            r.get::<_, Option<i64>>(6)?,
            r.get::<_, Option<i64>>(7)?,
            r.get::<_, Option<String>>(8)?,
        ))
    })?;
    for row in rows {
        let (dep_id, idx, obs_state, eff_raw, binding_id, r_mode, r_abi, r_mask, r_dig) = row?;
        let (requested, source) = extract_requested_from_json(eff_raw.as_deref());
        let has_live_launch = binding_id.is_some()
            && matches!(
                obs_state.as_str(),
                "ready" | "parked" | "parking" | "waking" | "starting" | "uncertain"
            );
        let receipt = r_mode
            .as_deref()
            .and_then(|m| decode_receipt(m, r_abi, r_mask, r_dig));
        let view =
            IsolationStatusView::project(requested, source, has_live_launch, receipt.as_ref());
        // Include whenever `files` is requested, explicitly configured, or
        // active on the running launch (omitting plain default `off` preserves
        // exact legacy snapshot shapes).
        let interesting = view.requested == EngineIsolationMode::Files
            || view.source != EngineIsolationSource::Default
            || receipt
                .as_ref()
                .is_some_and(|r| r.mode == EngineIsolationMode::Files);
        if interesting {
            out.insert((dep_id, idx), view);
        }
    }
    Ok(out)
}

/// Read deployment-level requested isolation for deployments without live
/// instances (e.g. stopped deployments requesting `engine_isolation: files`).
pub(crate) fn read_deployment_isolation_defaults(
    tx: &Transaction<'_>,
) -> Result<BTreeMap<String, IsolationStatusView>, rusqlite::Error> {
    let mut stmt = tx.prepare(
        "SELECT d.id, e.effective_json \
         FROM deployments d \
         LEFT JOIN effective_revisions e ON e.deployment_id = d.id AND e.revision = d.revision \
         WHERE d.kind != 'deleted'",
    )?;
    let mut out = BTreeMap::new();
    let rows = stmt.query_map([], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
    })?;
    for row in rows {
        let (dep_id, eff_raw) = row?;
        let (requested, source) = extract_requested_from_json(eff_raw.as_deref());
        if requested == EngineIsolationMode::Files || source != EngineIsolationSource::Default {
            out.insert(
                dep_id,
                IsolationStatusView::project(requested, source, false, None),
            );
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use keystone_domain::engine_isolation::{
        IsolationEffectiveStatus, FILES_CONFINED_SUMMARY, LANDLOCK_HANDLED_ACCESS_FS_ABI3,
    };

    #[test]
    fn receipt_round_trips_and_rejects_invalid_abi() {
        let store = Store::open_in_memory().unwrap();
        store
            .conn
            .execute_batch(
                "INSERT INTO deployments(id,name,kind,desired_state,admission_enabled,suspended,current_generation,schema_version,revision) \
                 VALUES('dep-1','m','model','running',1,0,1,1,1); \
                 INSERT INTO effective_revisions(deployment_id,revision,effective_json,fingerprint) \
                 VALUES('dep-1',1,'{\"engine_isolation\":\"files\",\"engine_isolation_source\":\"deployment\"}','fp'); \
                 UPDATE deployment_instances SET observed_state='ready' WHERE deployment_id='dep-1' AND instance_index=0; \
                 INSERT INTO runtime_bindings(id,deployment_id,instance_index,revision,incarnation,ownership,binding_json,identities_json,state) \
                 VALUES('bind-1','dep-1',0,1,'inc-1','managed','{}','[]','live');",
            )
            .unwrap();

        // Without a receipt row, a live launch projects as `not_recorded` (NEVER inferred protected).
        let snap_unrecorded = store.snapshot().unwrap();
        let iso = snap_unrecorded.deployments[0].instances[0]
            .isolation
            .as_ref()
            .expect("isolation view present");
        assert_eq!(iso.effective, Some(IsolationEffectiveStatus::NotRecorded));
        assert!(iso.restart_required);
        assert!(iso.summary.is_none());

        // Invalid receipt (ABI 2) is rejected before write.
        let bad = IsolationReceipt {
            mode: EngineIsolationMode::Files,
            landlock_abi: Some(2),
            handled_access_fs: Some(LANDLOCK_HANDLED_ACCESS_FS_ABI3),
            policy_digest: Some(format!("sha256:{}", "a".repeat(64))),
        };
        assert!(store
            .record_launch_isolation_receipt("bind-1", &bad, 1_000)
            .is_err());

        // Valid receipt persists and projects as `files` with fixed summary.
        let good = IsolationReceipt {
            mode: EngineIsolationMode::Files,
            landlock_abi: Some(4),
            handled_access_fs: Some(LANDLOCK_HANDLED_ACCESS_FS_ABI3),
            policy_digest: Some(format!("sha256:{}", "a".repeat(64))),
        };
        store
            .record_launch_isolation_receipt("bind-1", &good, 1_000)
            .unwrap();
        assert_eq!(
            store.launch_isolation_receipt("bind-1").unwrap(),
            Some(good)
        );
        let snap_recorded = store.snapshot().unwrap();
        let iso2 = snap_recorded.deployments[0].instances[0]
            .isolation
            .as_ref()
            .expect("isolation view present");
        assert_eq!(iso2.effective, Some(IsolationEffectiveStatus::Files));
        assert_eq!(iso2.landlock_abi, Some(4));
        assert!(!iso2.restart_required);
        assert_eq!(iso2.summary.as_deref(), Some(FILES_CONFINED_SUMMARY));
    }
}
