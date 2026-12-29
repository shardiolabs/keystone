//! ADR 0045 / T80–T82: durable storage for owner-added local/Git registries
//! and immutable imported model bundle metadata.

use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};

use crate::StoreError;

/// Migration v75 (ADR 0045 §§1–3): registries and imported bundles.
/// Deleting a registry removes only discovery registration; imported bundles
/// retain their immutable snapshot metadata independently.
pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS registries (
  name TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('local', 'git')),
  source TEXT NOT NULL,
  requested_ref TEXT,
  pinned_commit TEXT,
  observed_head TEXT,
  observed_dirty INTEGER CHECK (observed_dirty IS NULL OR observed_dirty IN (0, 1)),
  snapshot_json TEXT NOT NULL,
  refreshed_at_ms INTEGER NOT NULL,
  created_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS bundles (
  id TEXT PRIMARY KEY,
  registry_name TEXT,
  source_kind TEXT NOT NULL CHECK (source_kind IN ('local', 'git')),
  bundle_digest TEXT NOT NULL,
  manifest_sha256 TEXT NOT NULL,
  snapshot_dir TEXT NOT NULL,
  lock_json TEXT NOT NULL,
  manifest_json TEXT NOT NULL,
  imported_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS bundle_install_previews (
  digest TEXT PRIMARY KEY,
  bundle_id TEXT NOT NULL,
  bundle_digest TEXT NOT NULL,
  variant_id TEXT NOT NULL,
  host_id TEXT NOT NULL,
  engine TEXT NOT NULL,
  source_summary TEXT NOT NULL,
  host_plan_digest TEXT NOT NULL,
  spec_digest TEXT NOT NULL,
  files_json TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL
);
";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryKind {
    Local,
    Git,
}

impl RegistryKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Git => "git",
        }
    }

    fn parse(s: &str) -> Result<Self, StoreError> {
        match s {
            "local" => Ok(Self::Local),
            "git" => Ok(Self::Git),
            _ => Err(StoreError::Conflict),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveredBundleSummary {
    pub id: String,
    pub path: String,
    pub publisher_claim: String,
    pub description: String,
    pub bundle_digest: String,
    pub manifest_sha256: String,
    pub unsigned: bool,
    pub has_managed_variant: bool,
    pub has_outside_variant: bool,
    pub variants: Vec<DiscoveredVariantSummary>,
    pub license_bundle: String,
    pub license_model: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveredVariantSummary {
    pub id: String,
    pub management: String,
    pub os: String,
    pub arch: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryDiscoverySnapshot {
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subpath: Option<String>,
    pub bundles: Vec<DiscoveredBundleSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryRecord {
    pub name: String,
    pub kind: RegistryKind,
    pub source: String,
    pub requested_ref: Option<String>,
    pub pinned_commit: Option<String>,
    pub observed_head: Option<String>,
    pub observed_dirty: Option<bool>,
    pub snapshot: RegistryDiscoverySnapshot,
    pub refreshed_at_ms: i64,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryRefreshDiff {
    pub old_commit: Option<String>,
    pub new_commit: Option<String>,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedBundleRecord {
    pub id: String,
    pub registry_name: Option<String>,
    pub source_kind: RegistryKind,
    pub bundle_digest: String,
    pub manifest_sha256: String,
    pub snapshot_dir: String,
    pub lock_json: String,
    pub manifest_json: String,
    pub imported_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleInstallPreviewRecord {
    pub digest: String,
    pub bundle_id: String,
    pub bundle_digest: String,
    pub variant_id: String,
    pub host_id: String,
    pub engine: String,
    pub source_summary: String,
    pub host_plan_digest: String,
    pub spec_digest: String,
    pub files_json: String,
    pub created_at_ms: i64,
}

impl crate::Store {
    pub fn insert_registry(&self, record: &RegistryRecord) -> Result<(), StoreError> {
        let snapshot_json =
            serde_json::to_string(&record.snapshot).map_err(|_| StoreError::Conflict)?;
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM registries WHERE name = ?1)",
            [&record.name],
            |r| r.get(0),
        )?;
        if exists {
            return Err(StoreError::Conflict);
        }
        tx.execute(
            "INSERT INTO registries(
               name, kind, source, requested_ref, pinned_commit,
               observed_head, observed_dirty, snapshot_json, refreshed_at_ms, created_at_ms
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                record.name,
                record.kind.as_str(),
                record.source,
                record.requested_ref,
                record.pinned_commit,
                record.observed_head,
                record.observed_dirty.map(i64::from),
                snapshot_json,
                record.refreshed_at_ms,
                record.created_at_ms,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn list_registries(&self) -> Result<Vec<RegistryRecord>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT name, kind, source, requested_ref, pinned_commit,
                    observed_head, observed_dirty, snapshot_json, refreshed_at_ms, created_at_ms
             FROM registries ORDER BY name ASC",
        )?;
        let rows = stmt.query_map([], decode_registry_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn get_registry(&self, name: &str) -> Result<Option<RegistryRecord>, StoreError> {
        self.conn
            .query_row(
                "SELECT name, kind, source, requested_ref, pinned_commit,
                        observed_head, observed_dirty, snapshot_json, refreshed_at_ms, created_at_ms
                 FROM registries WHERE name = ?1",
                [name],
                decode_registry_row,
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Explicitly move a registry's pin/discovery snapshot and compute the diff.
    /// Never modifies imported bundles, locks, engines, or deployments.
    pub fn refresh_registry(
        &self,
        name: &str,
        pinned_commit: Option<&str>,
        observed_head: Option<&str>,
        observed_dirty: Option<bool>,
        snapshot: &RegistryDiscoverySnapshot,
        refreshed_at_ms: i64,
    ) -> Result<Option<(RegistryRecord, RegistryRefreshDiff)>, StoreError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        let Some(existing) = tx
            .query_row(
                "SELECT name, kind, source, requested_ref, pinned_commit,
                        observed_head, observed_dirty, snapshot_json, refreshed_at_ms, created_at_ms
                 FROM registries WHERE name = ?1",
                [name],
                decode_registry_row,
            )
            .optional()?
        else {
            return Ok(None);
        };
        let diff = compute_refresh_diff(
            existing.pinned_commit.clone(),
            pinned_commit.map(ToOwned::to_owned),
            &existing.snapshot,
            snapshot,
        );
        let snapshot_json = serde_json::to_string(snapshot).map_err(|_| StoreError::Conflict)?;
        tx.execute(
            "UPDATE registries
             SET pinned_commit = ?2, observed_head = ?3, observed_dirty = ?4,
                 snapshot_json = ?5, refreshed_at_ms = ?6
             WHERE name = ?1",
            params![
                name,
                pinned_commit,
                observed_head,
                observed_dirty.map(i64::from),
                snapshot_json,
                refreshed_at_ms,
            ],
        )?;
        tx.commit()?;
        let updated = RegistryRecord {
            pinned_commit: pinned_commit.map(ToOwned::to_owned),
            observed_head: observed_head.map(ToOwned::to_owned),
            observed_dirty,
            snapshot: snapshot.clone(),
            refreshed_at_ms,
            ..existing
        };
        Ok(Some((updated, diff)))
    }

    /// Remove only the registry's discovery registration; imported bundles remain intact.
    pub fn delete_registry(&self, name: &str) -> Result<bool, StoreError> {
        let changed = self
            .conn
            .execute("DELETE FROM registries WHERE name = ?1", [name])?;
        Ok(changed > 0)
    }

    /// Persist an imported bundle's active immutable snapshot reference.
    /// When `replace` is false, refuses to overwrite an existing imported bundle
    /// with the same ID (`StoreError::Conflict`, never silent last-writer-wins).
    /// When `replace` is true, returns the previous `snapshot_dir` if changed.
    pub fn save_imported_bundle(
        &self,
        record: &ImportedBundleRecord,
        replace: bool,
    ) -> Result<Option<String>, StoreError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        let previous: Option<String> = tx
            .query_row(
                "SELECT snapshot_dir FROM bundles WHERE id = ?1",
                [&record.id],
                |r| r.get(0),
            )
            .optional()?;
        if previous.is_some() && !replace {
            return Err(StoreError::Conflict);
        }
        tx.execute(
            "INSERT INTO bundles(
               id, registry_name, source_kind, bundle_digest, manifest_sha256,
               snapshot_dir, lock_json, manifest_json, imported_at_ms
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(id) DO UPDATE SET
               registry_name = excluded.registry_name,
               source_kind = excluded.source_kind,
               bundle_digest = excluded.bundle_digest,
               manifest_sha256 = excluded.manifest_sha256,
               snapshot_dir = excluded.snapshot_dir,
               lock_json = excluded.lock_json,
               manifest_json = excluded.manifest_json,
               imported_at_ms = excluded.imported_at_ms",
            params![
                record.id,
                record.registry_name,
                record.source_kind.as_str(),
                record.bundle_digest,
                record.manifest_sha256,
                record.snapshot_dir,
                record.lock_json,
                record.manifest_json,
                record.imported_at_ms,
            ],
        )?;
        tx.commit()?;
        Ok(previous.filter(|old| old != &record.snapshot_dir))
    }

    pub fn save_bundle_install_preview(
        &self,
        record: &BundleInstallPreviewRecord,
    ) -> Result<(), StoreError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        // Prune expired previews (> 24h old) to keep the table bounded.
        let cutoff = record.created_at_ms.saturating_sub(24 * 60 * 60 * 1000);
        tx.execute(
            "DELETE FROM bundle_install_previews WHERE created_at_ms < ?1",
            [cutoff],
        )?;
        tx.execute(
            "INSERT INTO bundle_install_previews(
               digest, bundle_id, bundle_digest, variant_id, host_id, engine,
               source_summary, host_plan_digest, spec_digest, files_json, created_at_ms
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(digest) DO UPDATE SET
               host_plan_digest = excluded.host_plan_digest,
               created_at_ms = excluded.created_at_ms",
            params![
                record.digest,
                record.bundle_id,
                record.bundle_digest,
                record.variant_id,
                record.host_id,
                record.engine,
                record.source_summary,
                record.host_plan_digest,
                record.spec_digest,
                record.files_json,
                record.created_at_ms,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Atomically verify expiry (24h TTL) and all binding columns, then delete
    /// the single-use preview inside an `Immediate` transaction so two
    /// concurrent install starts can never both consume the same preview.
    #[allow(clippy::too_many_arguments)]
    pub fn consume_bundle_install_preview(
        &self,
        digest: &str,
        bundle_id: &str,
        bundle_digest: &str,
        variant_id: &str,
        host_id: &str,
        source_summary: &str,
        now_ms: i64,
    ) -> Result<Option<BundleInstallPreviewRecord>, StoreError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        let row = tx
            .query_row(
                "SELECT digest, bundle_id, bundle_digest, variant_id, host_id, engine,
                        source_summary, host_plan_digest, spec_digest, files_json, created_at_ms
                 FROM bundle_install_previews WHERE digest = ?1",
                [digest],
                |row| {
                    Ok(BundleInstallPreviewRecord {
                        digest: row.get(0)?,
                        bundle_id: row.get(1)?,
                        bundle_digest: row.get(2)?,
                        variant_id: row.get(3)?,
                        host_id: row.get(4)?,
                        engine: row.get(5)?,
                        source_summary: row.get(6)?,
                        host_plan_digest: row.get(7)?,
                        spec_digest: row.get(8)?,
                        files_json: row.get(9)?,
                        created_at_ms: row.get(10)?,
                    })
                },
            )
            .optional()?;
        let Some(rec) = row else {
            return Ok(None);
        };
        let cutoff = now_ms.saturating_sub(24 * 60 * 60 * 1000);
        if rec.created_at_ms < cutoff {
            tx.execute(
                "DELETE FROM bundle_install_previews WHERE digest = ?1",
                [digest],
            )?;
            tx.commit()?;
            return Ok(None);
        }
        if rec.bundle_id != bundle_id
            || rec.bundle_digest != bundle_digest
            || rec.variant_id != variant_id
            || rec.host_id != host_id
            || rec.source_summary != source_summary
        {
            return Ok(None);
        }
        tx.execute(
            "DELETE FROM bundle_install_previews WHERE digest = ?1",
            [digest],
        )?;
        tx.commit()?;
        Ok(Some(rec))
    }

    pub fn list_imported_bundles(&self) -> Result<Vec<ImportedBundleRecord>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, registry_name, source_kind, bundle_digest, manifest_sha256,
                    snapshot_dir, lock_json, manifest_json, imported_at_ms
             FROM bundles ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], decode_bundle_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn get_imported_bundle(
        &self,
        id: &str,
    ) -> Result<Option<ImportedBundleRecord>, StoreError> {
        self.conn
            .query_row(
                "SELECT id, registry_name, source_kind, bundle_digest, manifest_sha256,
                        snapshot_dir, lock_json, manifest_json, imported_at_ms
                 FROM bundles WHERE id = ?1",
                [id],
                decode_bundle_row,
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Delete imported bundle metadata only (never touches deployments, engines, or weights).
    pub fn delete_imported_bundle(
        &self,
        id: &str,
    ) -> Result<Option<ImportedBundleRecord>, StoreError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        let existing = tx
            .query_row(
                "SELECT id, registry_name, source_kind, bundle_digest, manifest_sha256,
                        snapshot_dir, lock_json, manifest_json, imported_at_ms
                 FROM bundles WHERE id = ?1",
                [id],
                decode_bundle_row,
            )
            .optional()?;
        if existing.is_some() {
            tx.execute("DELETE FROM bundles WHERE id = ?1", [id])?;
        }
        tx.commit()?;
        Ok(existing)
    }

    pub fn is_bundle_snapshot_referenced(&self, snapshot_dir: &str) -> Result<bool, StoreError> {
        let referenced: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM bundles WHERE snapshot_dir = ?1)",
            [snapshot_dir],
            |r| r.get(0),
        )?;
        Ok(referenced)
    }
}

fn decode_registry_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RegistryRecord> {
    let kind_str: String = row.get(1)?;
    let kind = RegistryKind::parse(&kind_str).map_err(|_| {
        rusqlite::Error::InvalidColumnType(1, "kind".into(), rusqlite::types::Type::Text)
    })?;
    let dirty: Option<i64> = row.get(6)?;
    let snapshot_json: String = row.get(7)?;
    let snapshot: RegistryDiscoverySnapshot =
        serde_json::from_str(&snapshot_json).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(7, rusqlite::types::Type::Text, Box::new(e))
        })?;
    Ok(RegistryRecord {
        name: row.get(0)?,
        kind,
        source: row.get(2)?,
        requested_ref: row.get(3)?,
        pinned_commit: row.get(4)?,
        observed_head: row.get(5)?,
        observed_dirty: dirty.map(|v| v != 0),
        snapshot,
        refreshed_at_ms: row.get(8)?,
        created_at_ms: row.get(9)?,
    })
}

fn decode_bundle_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ImportedBundleRecord> {
    let kind_str: String = row.get(2)?;
    let source_kind = RegistryKind::parse(&kind_str).map_err(|_| {
        rusqlite::Error::InvalidColumnType(2, "source_kind".into(), rusqlite::types::Type::Text)
    })?;
    Ok(ImportedBundleRecord {
        id: row.get(0)?,
        registry_name: row.get(1)?,
        source_kind,
        bundle_digest: row.get(3)?,
        manifest_sha256: row.get(4)?,
        snapshot_dir: row.get(5)?,
        lock_json: row.get(6)?,
        manifest_json: row.get(7)?,
        imported_at_ms: row.get(8)?,
    })
}

fn compute_refresh_diff(
    old_commit: Option<String>,
    new_commit: Option<String>,
    old: &RegistryDiscoverySnapshot,
    new: &RegistryDiscoverySnapshot,
) -> RegistryRefreshDiff {
    use std::collections::BTreeMap;
    let old_map: BTreeMap<&str, &str> = old
        .bundles
        .iter()
        .map(|b| (b.id.as_str(), b.bundle_digest.as_str()))
        .collect();
    let new_map: BTreeMap<&str, &str> = new
        .bundles
        .iter()
        .map(|b| (b.id.as_str(), b.bundle_digest.as_str()))
        .collect();
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    for (id, digest) in &new_map {
        match old_map.get(id) {
            None => added.push((*id).to_owned()),
            Some(prev) if prev != digest => changed.push((*id).to_owned()),
            Some(_) => {}
        }
    }
    for id in old_map.keys() {
        if !new_map.contains_key(id) {
            removed.push((*id).to_owned());
        }
    }
    RegistryRefreshDiff {
        old_commit,
        new_commit,
        added,
        removed,
        changed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;

    fn sample_bundle(id: &str, digest: &str) -> DiscoveredBundleSummary {
        DiscoveredBundleSummary {
            id: id.to_owned(),
            path: id.to_owned(),
            publisher_claim: "example".to_owned(),
            description: "sample".to_owned(),
            bundle_digest: digest.to_owned(),
            manifest_sha256: "a".repeat(64),
            unsigned: true,
            has_managed_variant: true,
            has_outside_variant: false,
            variants: vec![DiscoveredVariantSummary {
                id: "v1".to_owned(),
                management: "managed".to_owned(),
                os: "linux".to_owned(),
                arch: "x86_64".to_owned(),
                reason: None,
            }],
            license_bundle: "Apache-2.0".to_owned(),
            license_model: "Apache-2.0".to_owned(),
        }
    }

    // T81
    #[test]
    fn registry_refresh_and_removal_never_mutate_imported_bundles() {
        let store = Store::open_in_memory().unwrap();
        let reg = RegistryRecord {
            name: "official".to_owned(),
            kind: RegistryKind::Git,
            source: "https://example.org/bundles.git".to_owned(),
            requested_ref: Some("main".to_owned()),
            pinned_commit: Some("a".repeat(40)),
            observed_head: None,
            observed_dirty: None,
            snapshot: RegistryDiscoverySnapshot {
                schema_version: 1,
                subpath: None,
                bundles: vec![
                    sample_bundle("example/a", "sha256:111"),
                    sample_bundle("example/b", "sha256:222"),
                ],
            },
            refreshed_at_ms: 1000,
            created_at_ms: 1000,
        };
        store.insert_registry(&reg).unwrap();
        assert!(store.insert_registry(&reg).is_err());

        let imported = ImportedBundleRecord {
            id: "example/a".to_owned(),
            registry_name: Some("official".to_owned()),
            source_kind: RegistryKind::Git,
            bundle_digest: "sha256:111".to_owned(),
            manifest_sha256: "m".repeat(64),
            snapshot_dir: "bundles/snapshots/111".to_owned(),
            lock_json: "{}".to_owned(),
            manifest_json: "{}".to_owned(),
            imported_at_ms: 1500,
        };
        assert_eq!(store.save_imported_bundle(&imported, false).unwrap(), None);
        // Second import without explicit replace is refused (no silent last-writer-wins).
        assert!(matches!(
            store.save_imported_bundle(&imported, false),
            Err(StoreError::Conflict)
        ));

        let new_snap = RegistryDiscoverySnapshot {
            schema_version: 1,
            subpath: None,
            bundles: vec![
                sample_bundle("example/a", "sha256:999"),
                sample_bundle("example/c", "sha256:333"),
            ],
        };
        let (updated, diff) = store
            .refresh_registry(
                "official",
                Some(&"b".repeat(40)),
                None,
                None,
                &new_snap,
                2000,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            updated.pinned_commit.as_deref(),
            Some("b".repeat(40).as_str())
        );
        assert_eq!(diff.added, vec!["example/c"]);
        assert_eq!(diff.removed, vec!["example/b"]);
        assert_eq!(diff.changed, vec!["example/a"]);

        // Imported bundle stays pinned to sha256:111!
        let still = store.get_imported_bundle("example/a").unwrap().unwrap();
        assert_eq!(still.bundle_digest, "sha256:111");

        // Removing the registry keeps the imported bundle intact.
        assert!(store.delete_registry("official").unwrap());
        assert!(store.get_registry("official").unwrap().is_none());
        let still = store.get_imported_bundle("example/a").unwrap().unwrap();
        assert_eq!(still.bundle_digest, "sha256:111");
        assert!(store
            .is_bundle_snapshot_referenced("bundles/snapshots/111")
            .unwrap());

        let removed = store.delete_imported_bundle("example/a").unwrap().unwrap();
        assert_eq!(removed.snapshot_dir, "bundles/snapshots/111");
        assert!(!store
            .is_bundle_snapshot_referenced("bundles/snapshots/111")
            .unwrap());
    }

    // T82: consume_bundle_install_preview enforces binding rollback, 24h expiry,
    // and single-use deletion inside one Immediate transaction.
    #[test]
    fn consume_bundle_install_preview_enforces_expiry_binding_and_single_use() {
        let store = Store::open_in_memory().unwrap();
        let rec = BundleInstallPreviewRecord {
            digest: "sha256:preview1".to_owned(),
            bundle_id: "example/a".to_owned(),
            bundle_digest: "sha256:bundle1".to_owned(),
            variant_id: "x86-discrete".to_owned(),
            host_id: "host-a".to_owned(),
            engine: "vllm".to_owned(),
            source_summary: "local".to_owned(),
            host_plan_digest: "sha256:host1".to_owned(),
            spec_digest: "spec1".to_owned(),
            files_json: "[]".to_owned(),
            created_at_ms: 10_000,
        };
        store.save_bundle_install_preview(&rec).unwrap();

        // Binding mismatch returns None and rolls back (row stays intact for the right caller).
        assert!(store
            .consume_bundle_install_preview(
                "sha256:preview1",
                "example/a",
                "sha256:bundle1",
                "x86-discrete",
                "other-host",
                "local",
                20_000,
            )
            .unwrap()
            .is_none());

        // Valid binding within 24h returns Some and deletes the row atomically.
        let consumed = store
            .consume_bundle_install_preview(
                "sha256:preview1",
                "example/a",
                "sha256:bundle1",
                "x86-discrete",
                "host-a",
                "local",
                20_000,
            )
            .unwrap()
            .expect("valid preview must be consumed");
        assert_eq!(consumed.host_plan_digest, "sha256:host1");

        // Second consume of the same digest fails closed (single-use).
        assert!(store
            .consume_bundle_install_preview(
                "sha256:preview1",
                "example/a",
                "sha256:bundle1",
                "x86-discrete",
                "host-a",
                "local",
                20_000,
            )
            .unwrap()
            .is_none());

        // Expired preview (> 24h old) is refused and deleted.
        let expired = BundleInstallPreviewRecord {
            digest: "sha256:expired".to_owned(),
            created_at_ms: 1_000,
            ..rec
        };
        store.save_bundle_install_preview(&expired).unwrap();
        let after_24h = 1_000 + 24 * 60 * 60 * 1000 + 1;
        assert!(store
            .consume_bundle_install_preview(
                "sha256:expired",
                "example/a",
                "sha256:bundle1",
                "x86-discrete",
                "host-a",
                "local",
                after_24h,
            )
            .unwrap()
            .is_none());
        // Row was deleted even if checked with an earlier timestamp afterwards.
        assert!(store
            .consume_bundle_install_preview(
                "sha256:expired",
                "example/a",
                "sha256:bundle1",
                "x86-discrete",
                "host-a",
                "local",
                2_000,
            )
            .unwrap()
            .is_none());
    }
}
