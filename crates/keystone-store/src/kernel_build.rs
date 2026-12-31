//! ADR 0049 §§5, 6, 8: durable physical build-pool slot leases and kernel-build
//! timing checkpoints.
//!
//! - Enforces one startup build or engine installation per physical
//!   compiler-memory pool (`kernel_build_slots`), acquired atomically in sorted
//!   `(host_id, pool_key)` order before arming or eviction and retained through
//!   uncertain cleanup until verified completion or gone proof.
//! - Persists bounded timing checkpoints (`kernel_build_checkpoints`) every 30s
//!   and on phase transitions so persisted `CLOCK_BOOTTIME` timing evidence can
//!   be validated on recovery without ever resetting the 8h safety bound.
//!   Full agent-side re-attachment to a surviving compiler across a host daemon
//!   restart remains follow-up work; corrupt or rebooted checkpoints fail closed.

use std::collections::{BTreeMap, BTreeSet};

use keystone_config::effective::{DomainMemory, DomainPolicy};
use keystone_config::engine_policy::Engine;
use keystone_config::tensorfold_native::TensorfoldLine;
use keystone_domain::kernel_build::{KernelBuildCheckpoint, KernelBuildPolicy, StartupPhase};
use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};
use ulid::Ulid;

use crate::resource_ledger::read_snapshot;
use crate::StoreError;

/// Additive migration schema (ADR 0049 §§5–6).
pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS kernel_build_slots (
  host_id TEXT NOT NULL,
  pool_key TEXT NOT NULL,
  lease_id TEXT NOT NULL UNIQUE,
  owner_kind TEXT NOT NULL CHECK (owner_kind IN ('start', 'engine_install')),
  operation_id TEXT NOT NULL,
  deployment_id TEXT,
  instance_index INTEGER,
  acquired_at_ms INTEGER NOT NULL,
  PRIMARY KEY (host_id, pool_key)
);
CREATE INDEX IF NOT EXISTS idx_kernel_build_slots_operation
  ON kernel_build_slots(operation_id);
CREATE INDEX IF NOT EXISTS idx_kernel_build_slots_deployment_instance
  ON kernel_build_slots(deployment_id, instance_index);

CREATE TABLE IF NOT EXISTS kernel_build_checkpoints (
  operation_id TEXT NOT NULL,
  deployment_id TEXT NOT NULL,
  instance_index INTEGER NOT NULL,
  member_name TEXT NOT NULL DEFAULT '',
  binding_id TEXT NOT NULL,
  pool_lease_id TEXT NOT NULL DEFAULT '',
  policy_json TEXT NOT NULL,
  boot_id TEXT NOT NULL,
  boottime_ms INTEGER NOT NULL,
  build_elapsed_ms INTEGER NOT NULL,
  non_build_elapsed_ms INTEGER NOT NULL,
  last_progress_boottime_ms INTEGER NOT NULL,
  last_phase TEXT NOT NULL,
  terminal_cause TEXT,
  updated_at_ms INTEGER NOT NULL,
  PRIMARY KEY (operation_id, instance_index, member_name)
);
";

/// What kind of work holds a physical compiler-memory pool slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildSlotOwnerKind {
    Start,
    EngineInstall,
}

impl BuildSlotOwnerKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::EngineInstall => "engine_install",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "start" => Some(Self::Start),
            "engine_install" => Some(Self::EngineInstall),
            _ => None,
        }
    }
}

/// Active physical compiler-memory build slot lease held in SQLite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildSlotLease {
    pub host_id: String,
    pub pool_key: String,
    pub lease_id: String,
    pub owner_kind: BuildSlotOwnerKind,
    pub operation_id: String,
    pub deployment_id: Option<String>,
    pub instance_index: Option<u32>,
    pub acquired_at_ms: i64,
}

/// One physical pool slot requested for atomic acquisition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildSlotRequest {
    pub host_id: String,
    pub pool_key: String,
    pub owner_kind: BuildSlotOwnerKind,
    pub operation_id: String,
    pub deployment_id: Option<String>,
    pub instance_index: Option<u32>,
    pub acquired_at_ms: i64,
}

/// Error returned when acquiring one or more build slots atomically.
#[derive(Debug, thiserror::Error)]
pub enum BuildSlotError {
    #[error("kernel_build_pool_busy: build pool {pool_key} on host {host_id} is held by {} {holder_operation_id}", holder_kind.as_str())]
    Busy {
        host_id: String,
        pool_key: String,
        holder_operation_id: String,
        holder_kind: BuildSlotOwnerKind,
        acquired_at_ms: i64,
    },
    #[error(transparent)]
    Sql(#[from] rusqlite::Error),
}

/// ADR 0049 §5: canonical physical compiler-memory pool key for a host.
///
/// On unified machines compilers draw from the shared unified pool. On
/// discrete GPU machines different cards on the same host still share one
/// host-RAM compiler pool (never keyed by GPU name).
pub fn pool_key_for_domains(host_id: &str, domains: &BTreeMap<String, DomainPolicy>) -> String {
    if domains
        .values()
        .any(|domain| domain.memory == DomainMemory::Unified)
    {
        return "unified".to_owned();
    }
    let mut distinct = domains
        .iter()
        .filter(|(_, domain)| domain.memory == DomainMemory::Distinct)
        .map(|(name, _)| keystone_domain::resources::local_domain(name).to_owned());
    match (distinct.next(), distinct.next()) {
        (Some(name), None) => format!("system:{name}"),
        _ => format!("host:{host_id}"),
    }
}

/// ADR 0049 §5: engines that must acquire an exclusive pre-arm build-slot
/// lease on their host's physical compiler-memory pool.
///
/// - vLLM, SGLang, Python TensorFold: JIT startup compilation families.
/// - Custom engines: conservative slot acquisition because build behavior is
///   unknown, while receiving no inferred compiler/cache contract (§1).
/// - llama.cpp and native TensorFold: compiled binaries with no startup JIT;
///   need no slot.
pub fn engine_requires_build_slot(engine: Engine, line: TensorfoldLine) -> bool {
    match engine {
        // ADR 0061 §7: Magnitude performs in-process NVRTC kernel autotuning on
        // cold starts, so it acquires the physical build-pool slot before arm.
        Engine::Vllm | Engine::Sglang | Engine::Magnitude | Engine::Custom => true,
        Engine::Tensorfold => line.is_python(),
        Engine::Llamacpp => false,
    }
}

/// ADR 0049 §1: engines that receive automatic Python-JIT build-phase
/// observation and paused non-build clock allowance.
///
/// llama.cpp, native TensorFold, and custom engines do NOT receive automatic
/// Python-JIT build-phase allowance (Magnitude cache-writer observation lands
/// in ADR 0061 Slice 3).
pub fn engine_supports_build_phase(engine: Engine, line: TensorfoldLine) -> bool {
    match engine {
        Engine::Vllm | Engine::Sglang => true,
        Engine::Tensorfold => line.is_python(),
        Engine::Llamacpp | Engine::Magnitude | Engine::Custom => false,
    }
}

fn read_slot_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<BuildSlotLease> {
    let kind_str: String = row.get(3)?;
    let owner_kind = BuildSlotOwnerKind::parse(&kind_str).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Text,
            format!("unknown kernel_build_slots owner_kind: {kind_str}").into(),
        )
    })?;
    let instance: Option<i64> = row.get(6)?;
    Ok(BuildSlotLease {
        host_id: row.get(0)?,
        pool_key: row.get(1)?,
        lease_id: row.get(2)?,
        owner_kind,
        operation_id: row.get(4)?,
        deployment_id: row.get(5)?,
        instance_index: instance.and_then(|v| u32::try_from(v).ok()),
        acquired_at_ms: row.get(7)?,
    })
}

/// ADR 0049 §§5, 8: atomically acquire the complete set of physical build pool
/// slots in canonical sorted `(host_id, pool_key)` order inside the caller's
/// `Immediate` transaction. Either every slot is acquired (or idempotently
/// owned by the same `operation_id`), or zero rows are inserted and `Busy` is
/// returned naming the blocking operation.
pub fn acquire_build_slots_tx(
    tx: &Transaction<'_>,
    requests: &[BuildSlotRequest],
) -> Result<Vec<BuildSlotLease>, BuildSlotError> {
    if requests.is_empty() {
        return Ok(Vec::new());
    }
    // Deduplicate and sort by (host_id, pool_key) so multi-rank groups sharing
    // one physical pool acquire ONE slot, and multi-host groups acquire in one
    // deterministic order (ADR 0049 §8).
    let mut ordered: BTreeMap<(String, String), &BuildSlotRequest> = BTreeMap::new();
    for req in requests {
        ordered
            .entry((req.host_id.clone(), req.pool_key.clone()))
            .or_insert(req);
    }

    // Phase 1: check every slot before mutating any row.
    let mut existing_for_op: BTreeMap<(String, String), BuildSlotLease> = BTreeMap::new();
    for ((host_id, pool_key), req) in &ordered {
        let holder: Option<BuildSlotLease> = tx
            .query_row(
                "SELECT host_id, pool_key, lease_id, owner_kind, operation_id, \
                        deployment_id, instance_index, acquired_at_ms \
                 FROM kernel_build_slots WHERE host_id=?1 AND pool_key=?2",
                params![host_id, pool_key],
                read_slot_row,
            )
            .optional()?;
        if let Some(holder) = holder {
            if holder.operation_id == req.operation_id && holder.owner_kind == req.owner_kind {
                existing_for_op.insert((host_id.clone(), pool_key.clone()), holder);
            } else {
                return Err(BuildSlotError::Busy {
                    host_id: holder.host_id,
                    pool_key: holder.pool_key,
                    holder_operation_id: holder.operation_id,
                    holder_kind: holder.owner_kind,
                    acquired_at_ms: holder.acquired_at_ms,
                });
            }
        }
    }

    // Phase 2: insert all newly acquired leases.
    let mut leases = Vec::with_capacity(ordered.len());
    for ((host_id, pool_key), req) in ordered {
        if let Some(existing) = existing_for_op.remove(&(host_id.clone(), pool_key.clone())) {
            leases.push(existing);
            continue;
        }
        let lease_id = format!("bl-{}", Ulid::new());
        tx.execute(
            "INSERT INTO kernel_build_slots(\
               host_id, pool_key, lease_id, owner_kind, operation_id, \
               deployment_id, instance_index, acquired_at_ms\
             ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                host_id,
                pool_key,
                lease_id,
                req.owner_kind.as_str(),
                req.operation_id,
                req.deployment_id,
                req.instance_index.map(i64::from),
                req.acquired_at_ms,
            ],
        )?;
        leases.push(BuildSlotLease {
            host_id,
            pool_key,
            lease_id,
            owner_kind: req.owner_kind,
            operation_id: req.operation_id.clone(),
            deployment_id: req.deployment_id.clone(),
            instance_index: req.instance_index,
            acquired_at_ms: req.acquired_at_ms,
        });
    }
    Ok(leases)
}

/// Release build slot(s) owned by `operation_id` inside the caller's transaction.
/// Call ONLY after verified Ready completion or verified gone-proof cleanup.
pub fn release_build_slots_for_operation_tx(
    tx: &Transaction<'_>,
    operation_id: &str,
) -> Result<usize, rusqlite::Error> {
    tx.execute(
        "DELETE FROM kernel_build_slots WHERE operation_id=?1",
        [operation_id],
    )
}

/// Release build slot(s) held by a deployment instance's start after verified
/// Ready completion or verified gone-proof cleanup.
pub fn release_build_slots_for_instance_tx(
    tx: &Transaction<'_>,
    deployment_id: &str,
    instance_index: u32,
) -> Result<usize, rusqlite::Error> {
    tx.execute(
        "DELETE FROM kernel_build_slots WHERE owner_kind='start' AND deployment_id=?1 AND instance_index=?2",
        params![deployment_id, i64::from(instance_index)],
    )
}

/// Resolve the host's live physical compiler-memory pool key from the stored
/// resource policy inside an open transaction, falling back to `fallback` when
/// no policy row exists yet (ADR 0049 §5).
pub(crate) fn live_pool_key_tx(
    tx: &Transaction<'_>,
    host_id: &str,
    fallback: &BTreeMap<String, DomainPolicy>,
) -> Result<String, rusqlite::Error> {
    if let Ok(Some(policy)) = crate::resource_policy::read_selected_policy(tx, host_id) {
        return Ok(pool_key_for_domains(host_id, &policy.controls.domains));
    }
    Ok(pool_key_for_domains(host_id, fallback))
}

/// Active build slot on `(host_id, pool_key)`, if any.
pub fn active_build_slot_for_pool_tx(
    tx: &Transaction<'_>,
    host_id: &str,
    pool_key: &str,
) -> Result<Option<BuildSlotLease>, rusqlite::Error> {
    tx.query_row(
        "SELECT host_id, pool_key, lease_id, owner_kind, operation_id, \
                deployment_id, instance_index, acquired_at_ms \
         FROM kernel_build_slots WHERE host_id=?1 AND pool_key=?2",
        params![host_id, pool_key],
        read_slot_row,
    )
    .optional()
}

/// Any active build slot on `host_id` (read-only).
pub fn active_build_slot_on_host_tx(
    tx: &Transaction<'_>,
    host_id: &str,
) -> Result<Option<BuildSlotLease>, rusqlite::Error> {
    tx.query_row(
        "SELECT host_id, pool_key, lease_id, owner_kind, operation_id, \
                deployment_id, instance_index, acquired_at_ms \
         FROM kernel_build_slots WHERE host_id=?1 ORDER BY acquired_at_ms ASC LIMIT 1",
        [host_id],
        read_slot_row,
    )
    .optional()
}

/// All currently active build slots across all hosts.
pub fn active_build_slots_tx(tx: &Transaction<'_>) -> Result<Vec<BuildSlotLease>, rusqlite::Error> {
    let mut stmt = tx.prepare(
        "SELECT host_id, pool_key, lease_id, owner_kind, operation_id, \
                deployment_id, instance_index, acquired_at_ms \
         FROM kernel_build_slots ORDER BY host_id, pool_key",
    )?;
    let rows = stmt.query_map([], read_slot_row)?;
    rows.collect()
}

/// ADR 0049 §5: sum of unresident memory bytes committed to OTHER owners on
/// `host_id`'s physical compiler-memory pool (i.e. owners in `Cold`/`Wake`
/// phases or engine installs not yet resident, excluding `exclude_owner_id`).
/// Used when calculating automatic `MAX_JOBS` so we subtract other starts'
/// unresident promises without double-counting resident memory.
pub fn unresident_pool_committed_bytes_tx(
    tx: &Transaction<'_>,
    host_id: &str,
    domains: &BTreeMap<String, DomainPolicy>,
    exclude_owner_id: Option<&str>,
) -> Result<u64, StoreError> {
    let target_memory = if domains.values().any(|d| d.memory == DomainMemory::Unified) {
        DomainMemory::Unified
    } else {
        let mut systems = domains
            .values()
            .filter(|d| d.memory == DomainMemory::Distinct);
        if systems.next().is_none() || systems.next().is_some() {
            return Ok(0);
        }
        DomainMemory::Distinct
    };
    let target_domains: BTreeSet<String> = domains
        .iter()
        .filter(|(_, p)| p.memory == target_memory)
        .map(|(name, _)| name.clone())
        .collect();
    let ledger = read_snapshot(tx).map_err(|_| StoreError::Conflict)?;
    let mut total = 0_u64;
    for (owner_id, footprint) in &ledger.owners {
        if exclude_owner_id.is_some_and(|ex| ex == owner_id.as_str()) {
            continue;
        }
        // Only count unresident commitments (Cold / Wake — not Ready/Parked
        // residents already subtracted from MemAvailable).
        if !matches!(
            footprint.phase,
            keystone_domain::resources::ResourcePhase::Cold
                | keystone_domain::resources::ResourcePhase::Wake
        ) {
            continue;
        }
        for alloc in &footprint.allocations {
            let local = keystone_domain::resources::local_domain(&alloc.domain);
            let on_host = alloc.domain == format!("{host_id}:{local}")
                || target_domains.contains(&alloc.domain);
            if on_host && (target_domains.contains(&alloc.domain) || target_domains.contains(local))
            {
                total = total.saturating_add(u64::try_from(alloc.bytes).unwrap_or(0));
            }
        }
    }
    Ok(total)
}

impl crate::Store {
    /// Atomically acquire physical compiler-memory pool slot(s).
    pub fn acquire_build_slots(
        &self,
        requests: &[BuildSlotRequest],
    ) -> Result<Vec<BuildSlotLease>, BuildSlotError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        let leases = acquire_build_slots_tx(&tx, requests)?;
        tx.commit()?;
        Ok(leases)
    }

    /// Release build slot(s) held by `operation_id` after verified completion
    /// or verified cleanup.
    pub fn release_build_slots_for_operation(
        &self,
        operation_id: &str,
    ) -> Result<usize, StoreError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        let count = release_build_slots_for_operation_tx(&tx, operation_id)?;
        tx.commit()?;
        Ok(count)
    }

    /// Release build slot(s) held by `(deployment_id, instance_index)` after
    /// verified completion or verified cleanup.
    pub fn release_build_slots_for_instance(
        &self,
        deployment_id: &str,
        instance_index: u32,
    ) -> Result<usize, StoreError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        let count = release_build_slots_for_instance_tx(&tx, deployment_id, instance_index)?;
        tx.commit()?;
        Ok(count)
    }

    /// Read all active build slots (read-only).
    pub fn active_build_slots(&self) -> Result<Vec<BuildSlotLease>, StoreError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Deferred)?;
        Ok(active_build_slots_tx(&tx)?)
    }

    /// Read-only check for an active build slot on `(host_id, pool_key)`.
    pub fn active_build_slot_for_pool(
        &self,
        host_id: &str,
        pool_key: &str,
    ) -> Result<Option<BuildSlotLease>, StoreError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Deferred)?;
        Ok(active_build_slot_for_pool_tx(&tx, host_id, pool_key)?)
    }

    /// ADR 0049 §5: read-only sum of unresident commitments on `host_id`
    /// excluding `exclude_owner_id`, for compiler `MAX_JOBS` sizing.
    pub fn unresident_pool_committed_bytes(
        &self,
        host_id: &str,
        exclude_owner_id: Option<&str>,
    ) -> Result<u64, StoreError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Deferred)?;
        let Some(policy) = crate::resource_policy::read_selected_policy(&tx, host_id)
            .map_err(|_| StoreError::Conflict)?
        else {
            return Ok(0);
        };
        unresident_pool_committed_bytes_tx(&tx, host_id, &policy.controls.domains, exclude_owner_id)
    }

    /// Persist or update a 30s / phase-change kernel-build timing checkpoint.
    pub fn upsert_kernel_build_checkpoint(
        &self,
        cp: &KernelBuildCheckpoint,
    ) -> Result<(), StoreError> {
        let policy_json = serde_json::to_string(&cp.policy).map_err(|_| StoreError::Conflict)?;
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO kernel_build_checkpoints(\
               operation_id, deployment_id, instance_index, member_name, binding_id, \
               pool_lease_id, policy_json, boot_id, boottime_ms, build_elapsed_ms, \
               non_build_elapsed_ms, last_progress_boottime_ms, last_phase, \
               terminal_cause, updated_at_ms\
             ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15) \
             ON CONFLICT(operation_id, instance_index, member_name) DO UPDATE SET \
               binding_id=excluded.binding_id, \
               pool_lease_id=excluded.pool_lease_id, \
               policy_json=excluded.policy_json, \
               boot_id=excluded.boot_id, \
               boottime_ms=excluded.boottime_ms, \
               build_elapsed_ms=excluded.build_elapsed_ms, \
               non_build_elapsed_ms=excluded.non_build_elapsed_ms, \
               last_progress_boottime_ms=excluded.last_progress_boottime_ms, \
               last_phase=excluded.last_phase, \
               terminal_cause=excluded.terminal_cause, \
               updated_at_ms=excluded.updated_at_ms \
             WHERE excluded.boottime_ms >= kernel_build_checkpoints.boottime_ms \
                OR excluded.boot_id != kernel_build_checkpoints.boot_id",
            params![
                cp.operation_id,
                cp.deployment_id,
                i64::from(cp.instance_index),
                cp.member_name,
                cp.binding_id,
                cp.pool_lease_id,
                policy_json,
                cp.boot_id,
                cp.boottime_ms,
                cp.build_elapsed_ms,
                cp.non_build_elapsed_ms,
                cp.last_progress_boottime_ms,
                cp.last_phase.as_str(),
                cp.terminal_cause,
                cp.updated_at_ms,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Read a persisted kernel-build timing checkpoint for restart recovery.
    pub fn kernel_build_checkpoint(
        &self,
        operation_id: &str,
        instance_index: u32,
        member_name: &str,
    ) -> Result<Option<KernelBuildCheckpoint>, StoreError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Deferred)?;
        let row = tx
            .query_row(
                "SELECT operation_id, deployment_id, instance_index, member_name, binding_id, \
                        pool_lease_id, policy_json, boot_id, boottime_ms, build_elapsed_ms, \
                        non_build_elapsed_ms, last_progress_boottime_ms, last_phase, \
                        terminal_cause, updated_at_ms \
                 FROM kernel_build_checkpoints \
                 WHERE operation_id=?1 AND instance_index=?2 AND member_name=?3",
                params![operation_id, i64::from(instance_index), member_name],
                |r| {
                    let policy_json: String = r.get(6)?;
                    let phase_str: String = r.get(12)?;
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        policy_json,
                        r.get::<_, String>(7)?,
                        r.get::<_, i64>(8)?,
                        r.get::<_, i64>(9)?,
                        r.get::<_, i64>(10)?,
                        r.get::<_, i64>(11)?,
                        phase_str,
                        r.get::<_, Option<String>>(13)?,
                        r.get::<_, i64>(14)?,
                    ))
                },
            )
            .optional()?;
        let Some((
            operation_id,
            deployment_id,
            instance_index,
            member_name,
            binding_id,
            pool_lease_id,
            policy_json,
            boot_id,
            boottime_ms,
            build_elapsed_ms,
            non_build_elapsed_ms,
            last_progress_boottime_ms,
            phase_str,
            terminal_cause,
            updated_at_ms,
        )) = row
        else {
            return Ok(None);
        };
        let policy: KernelBuildPolicy =
            serde_json::from_str(&policy_json).map_err(|_| StoreError::Conflict)?;
        let last_phase = StartupPhase::parse(&phase_str).ok_or(StoreError::Conflict)?;
        Ok(Some(KernelBuildCheckpoint {
            operation_id,
            deployment_id,
            instance_index: u32::try_from(instance_index).map_err(|_| StoreError::Conflict)?,
            member_name,
            binding_id,
            pool_lease_id,
            policy,
            boot_id,
            boottime_ms,
            build_elapsed_ms,
            non_build_elapsed_ms,
            last_progress_boottime_ms,
            last_phase,
            terminal_cause,
            updated_at_ms,
        }))
    }

    /// Delete persisted checkpoints for an operation after verified settlement.
    pub fn clear_kernel_build_checkpoints(&self, operation_id: &str) -> Result<usize, StoreError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        let count = tx.execute(
            "DELETE FROM kernel_build_checkpoints WHERE operation_id=?1",
            [operation_id],
        )?;
        tx.commit()?;
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state.db")).unwrap();
        (dir, store)
    }

    // T55 (ADR 0049 §§5, 8): atomic multi-pool acquisition acquires all slots
    // or none, serializes concurrent starts & engine installs, and allows
    // independent hosts to proceed concurrently.
    #[test]
    fn build_slots_serialize_per_pool_and_acquire_atomically_for_groups() {
        let (_dir, store) = store();
        let req = |host: &str, pool: &str, op: &str, kind| BuildSlotRequest {
            host_id: host.into(),
            pool_key: pool.into(),
            owner_kind: kind,
            operation_id: op.into(),
            deployment_id: Some("dep-a".into()),
            instance_index: Some(0),
            acquired_at_ms: 1_000,
        };

        // Host A acquires unified slot for op-1.
        let leases = store
            .acquire_build_slots(&[req("host-a", "unified", "op-1", BuildSlotOwnerKind::Start)])
            .unwrap();
        assert_eq!(leases.len(), 1);

        // Idempotent re-acquire by same op succeeds with same lease_id.
        let again = store
            .acquire_build_slots(&[req("host-a", "unified", "op-1", BuildSlotOwnerKind::Start)])
            .unwrap();
        assert_eq!(again[0].lease_id, leases[0].lease_id);

        // Group op-2 needing host-b + host-a fails atomically on host-a and
        // MUST NOT retain a partial slot on host-b!
        let err = store
            .acquire_build_slots(&[
                req("host-b", "unified", "op-2", BuildSlotOwnerKind::Start),
                req("host-a", "unified", "op-2", BuildSlotOwnerKind::Start),
            ])
            .unwrap_err();
        assert!(matches!(
            err,
            BuildSlotError::Busy {
                ref host_id,
                ref holder_operation_id,
                ..
            } if host_id == "host-a" && holder_operation_id == "op-1"
        ));
        assert_eq!(store.active_build_slots().unwrap().len(), 1);

        // Engine install on host-a is also blocked by op-1's build slot.
        let install_err = store
            .acquire_build_slots(&[req(
                "host-a",
                "unified",
                "install-1",
                BuildSlotOwnerKind::EngineInstall,
            )])
            .unwrap_err();
        assert!(matches!(install_err, BuildSlotError::Busy { .. }));

        // Different physical pool (host-b) can acquire independently.
        let host_b = store
            .acquire_build_slots(&[req("host-b", "unified", "op-3", BuildSlotOwnerKind::Start)])
            .unwrap();
        assert_eq!(host_b.len(), 1);

        // After verified release of op-1, engine install can acquire host-a.
        assert_eq!(store.release_build_slots_for_operation("op-1").unwrap(), 1);
        let inst = store
            .acquire_build_slots(&[req(
                "host-a",
                "unified",
                "install-1",
                BuildSlotOwnerKind::EngineInstall,
            )])
            .unwrap();
        assert_eq!(inst.len(), 1);
    }

    // T55 (ADR 0049 §6): kernel-build checkpoints persist and round-trip cleanly.
    #[test]
    fn kernel_build_checkpoints_round_trip() {
        let (_dir, store) = store();
        let cp = KernelBuildCheckpoint {
            operation_id: "op-1".into(),
            deployment_id: "dep-1".into(),
            instance_index: 0,
            member_name: String::new(),
            binding_id: "bind-1".into(),
            pool_lease_id: "bl-1".into(),
            policy: KernelBuildPolicy {
                non_build_budget_ms: 120_000,
                no_progress_limit_ms: 600_000,
                build_safety_bound_ms: 28_800_000,
                pool_lease_id: "bl-1".into(),
                group_local_rank_share: 1,
                unresident_pool_committed_bytes: 0,
                explicit_settings: false,
            },
            boot_id: "boot-a".into(),
            boottime_ms: 50_000,
            build_elapsed_ms: 30_000,
            non_build_elapsed_ms: 5_000,
            last_progress_boottime_ms: 49_000,
            last_phase: StartupPhase::BuildingKernels,
            terminal_cause: None,
            updated_at_ms: 1_700_000_000_000,
        };
        store.upsert_kernel_build_checkpoint(&cp).unwrap();
        assert_eq!(
            store.kernel_build_checkpoint("op-1", 0, "").unwrap(),
            Some(cp.clone())
        );
        // Out-of-order older `boottime_ms` write on the same boot must not
        // overwrite the newer checkpoint.
        let mut stale = cp.clone();
        stale.boottime_ms = 40_000;
        stale.build_elapsed_ms = 5_000;
        store.upsert_kernel_build_checkpoint(&stale).unwrap();
        assert_eq!(
            store.kernel_build_checkpoint("op-1", 0, "").unwrap(),
            Some(cp)
        );
        assert_eq!(store.clear_kernel_build_checkpoints("op-1").unwrap(), 1);
        assert_eq!(store.kernel_build_checkpoint("op-1", 0, "").unwrap(), None);
    }

    // T55 (ADR 0049 §§1, 5): native TensorFold and llama.cpp require no build
    // slot and get no automatic Python-JIT allowance; custom gets conservative
    // slot only.
    #[test]
    fn engine_slot_and_phase_classification_matches_adr_0049() {
        assert!(engine_requires_build_slot(
            Engine::Vllm,
            TensorfoldLine::Python
        ));
        assert!(engine_supports_build_phase(
            Engine::Vllm,
            TensorfoldLine::Python
        ));
        assert!(engine_requires_build_slot(
            Engine::Sglang,
            TensorfoldLine::Python
        ));
        assert!(engine_supports_build_phase(
            Engine::Sglang,
            TensorfoldLine::Python
        ));
        assert!(engine_requires_build_slot(
            Engine::Tensorfold,
            TensorfoldLine::Python
        ));
        assert!(engine_supports_build_phase(
            Engine::Tensorfold,
            TensorfoldLine::Python
        ));
        assert!(!engine_requires_build_slot(
            Engine::Tensorfold,
            TensorfoldLine::Native
        ));
        assert!(!engine_supports_build_phase(
            Engine::Tensorfold,
            TensorfoldLine::Native
        ));
        assert!(!engine_requires_build_slot(
            Engine::Llamacpp,
            TensorfoldLine::Python
        ));
        assert!(!engine_supports_build_phase(
            Engine::Llamacpp,
            TensorfoldLine::Python
        ));
        assert!(engine_requires_build_slot(
            Engine::Custom,
            TensorfoldLine::Python
        ));
        assert!(!engine_supports_build_phase(
            Engine::Custom,
            TensorfoldLine::Python
        ));
    }
}
