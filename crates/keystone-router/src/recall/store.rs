//! Scoped memory and private-file recall store (ADR 0058 §§2, 4).
//!
//! Enforces strict tenant isolation via a length-prefixed SHA-256 scope key
//! over `(deployment_id, revision, owner_key_id, conversation_tag)`, per-deployment
//! byte quotas with O(log N) LRU eviction, bounded chunks per scope and scopes
//! per deployment, startup/periodic TTL and orphan-file sweeping, and private
//! file staging (`0700` dir, `0600` files, atomic rename + dir fsync) with all
//! filesystem I/O performed outside the store lock.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Hard cap on stored chunks per conversation scope (bounds RAM & BM25 CPU).
pub const MAX_CHUNKS_PER_SCOPE: usize = 4096;
/// Hard cap on concurrent conversation scopes tracked per deployment.
pub const MAX_SCOPES_PER_DEPLOYMENT: usize = 4096;

/// Authenticated, explicitly tagged conversation scope key for cross-request
/// recall storage. Unauthenticated or untagged requests never touch the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecallScopeKey {
    pub deployment_id: String,
    pub revision: i64,
    pub owner_key_id: String,
    pub conversation_tag: String,
}

impl RecallScopeKey {
    /// Length-prefixed SHA-256 digest preventing delimiter spoofing or
    /// cross-tenant collisions.
    pub fn digest_hex(&self) -> String {
        let mut h = Sha256::new();
        let write_field = |h: &mut Sha256, tag: &[u8], val: &[u8]| {
            h.update(tag);
            h.update((val.len() as u64).to_le_bytes());
            h.update(val);
        };
        write_field(&mut h, b"dep:", self.deployment_id.as_bytes());
        write_field(&mut h, b"rev:", &self.revision.to_le_bytes());
        write_field(&mut h, b"key:", self.owner_key_id.as_bytes());
        write_field(&mut h, b"conv:", self.conversation_tag.as_bytes());
        hex::encode(h.finalize())
    }
}

/// One stored text chunk from an older turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecallChunk {
    pub turn_index: usize,
    pub chunk_index: usize,
    pub role: String,
    pub text: String,
    pub token_estimate: usize,
    pub dedup_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedScope {
    deployment_id: String,
    owner_key_id: String,
    last_access_unix_secs: u64,
    ttl_secs: u64,
    chunks: Vec<RecallChunk>,
}

struct ScopeEntry {
    owner_key_id: String,
    last_access_unix_secs: u64,
    access_seq: u64,
    ttl_secs: u64,
    byte_len: u64,
    /// `None` when indexed from disk on startup and not yet hydrated into RAM.
    chunks: Option<VecDeque<RecallChunk>>,
    seen_hashes: HashSet<String>,
    persisted: bool,
}

/// Lightweight metadata captured during startup directory scan so each file's
/// chunk payload is dropped immediately rather than held in RAM simultaneously.
struct ScannedScopeMeta {
    scope_id: String,
    deployment_id: String,
    owner_key_id: String,
    last_access_unix_secs: u64,
    ttl_secs: u64,
    byte_len: u64,
}

#[derive(Default)]
struct DeploymentBucket {
    entries: HashMap<String, ScopeEntry>,
    lru: BTreeMap<(u64, String), ()>,
    total_bytes: u64,
}

impl DeploymentBucket {
    fn touch_lru(&mut self, scope_id: &str, old_seq: Option<u64>, new_seq: u64) {
        if let Some(prev) = old_seq {
            self.lru.remove(&(prev, scope_id.to_owned()));
        }
        self.lru.insert((new_seq, scope_id.to_owned()), ());
    }

    fn remove_entry(&mut self, scope_id: &str) -> Option<ScopeEntry> {
        let entry = self.entries.remove(scope_id)?;
        self.lru.remove(&(entry.access_seq, scope_id.to_owned()));
        self.total_bytes = self.total_bytes.saturating_sub(entry.byte_len);
        Some(entry)
    }
}

/// Content-free recall counters (ADR 0058 §5).
#[derive(Debug, Default)]
pub struct RecallMetrics {
    pub applied_total: AtomicU64,
    pub skipped_fit_total: AtomicU64,
    pub errors_total: AtomicU64,
    pub retrieved_chunks_total: AtomicU64,
    pub store_bytes: AtomicU64,
}

impl RecallMetrics {
    pub fn snapshot(&self) -> RecallMetricsSnapshot {
        RecallMetricsSnapshot {
            applied_total: self.applied_total.load(Ordering::Relaxed),
            skipped_fit_total: self.skipped_fit_total.load(Ordering::Relaxed),
            errors_total: self.errors_total.load(Ordering::Relaxed),
            retrieved_chunks_total: self.retrieved_chunks_total.load(Ordering::Relaxed),
            store_bytes: self.store_bytes.load(Ordering::Relaxed),
        }
    }

    pub fn has_activity(&self) -> bool {
        self.applied_total.load(Ordering::Relaxed) > 0
            || self.errors_total.load(Ordering::Relaxed) > 0
            || self.store_bytes.load(Ordering::Relaxed) > 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RecallMetricsSnapshot {
    pub applied_total: u64,
    pub skipped_fit_total: u64,
    pub errors_total: u64,
    pub retrieved_chunks_total: u64,
    pub store_bytes: u64,
}

#[derive(Default)]
struct StoreInner {
    deployments: HashMap<String, DeploymentBucket>,
    total_bytes: u64,
    next_seq: u64,
}

impl StoreInner {
    fn alloc_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.wrapping_add(1);
        self.next_seq
    }

    fn remove_entry(&mut self, deployment_id: &str, scope_id: &str) -> Option<bool> {
        let bucket = self.deployments.get_mut(deployment_id)?;
        let entry = bucket.remove_entry(scope_id)?;
        self.total_bytes = self.total_bytes.saturating_sub(entry.byte_len);
        if bucket.entries.is_empty() {
            self.deployments.remove(deployment_id);
        }
        Some(entry.persisted)
    }
}

/// Thread-safe recall store supporting both memory-only and private-file modes.
pub struct RecallStore {
    files_dir: Option<PathBuf>,
    inner: Mutex<StoreInner>,
}

impl RecallStore {
    /// Create a recall store. When `files_dir` is present and exists on disk,
    /// scans it at startup to delete orphan temp files, corrupt files, and
    /// expired scopes, and indexes live persisted scopes for accurate quota,
    /// TTL, and purge enforcement across restarts.
    pub fn new(files_dir: Option<PathBuf>) -> Self {
        let store = Self {
            files_dir,
            inner: Mutex::new(StoreInner::default()),
        };
        store.scan_files_dir_startup();
        store
    }

    pub fn files_dir(&self) -> Option<&Path> {
        self.files_dir.as_deref()
    }

    /// Scan `files_dir` on startup: clean orphan `.tmp.*` / corrupt / expired
    /// files, and index surviving scopes into per-deployment buckets (without
    /// holding chunk payloads in RAM until accessed).
    fn scan_files_dir_startup(&self) {
        let Some(dir) = &self.files_dir else {
            return;
        };
        let Ok(read_dir) = std::fs::read_dir(dir) else {
            return;
        };
        let now_secs = unix_now_secs();
        let mut discovered: Vec<ScannedScopeMeta> = Vec::new();

        for entry in read_dir.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with('.') && name.contains(".tmp.") {
                let _ = std::fs::remove_file(&path);
                continue;
            }
            let Some(scope_id) = name.strip_suffix(".json") else {
                continue;
            };
            if !is_valid_scope_id(scope_id) {
                continue;
            }
            match load_scope_file_at(&path, now_secs) {
                Ok(Some(scope)) => {
                    let bytes = estimate_chunks_bytes(&scope.chunks);
                    // Drop `scope.chunks` immediately so startup peak RAM stays O(file count).
                    discovered.push(ScannedScopeMeta {
                        scope_id: scope_id.to_owned(),
                        deployment_id: scope.deployment_id,
                        owner_key_id: scope.owner_key_id,
                        last_access_unix_secs: scope.last_access_unix_secs,
                        ttl_secs: scope.ttl_secs,
                        byte_len: bytes,
                    });
                }
                Ok(None) | Err(_) => {
                    // Expired or corrupt files are already removed by load_scope_file_at.
                }
            }
        }

        if discovered.is_empty() {
            return;
        }
        // Order oldest-accessed first so LRU sequence matches disk timestamps.
        discovered.sort_by_key(|m| m.last_access_unix_secs);

        if let Ok(mut guard) = self.inner.lock() {
            let inner = &mut *guard;
            for meta in discovered {
                let seq = inner.alloc_seq();
                let dep_id = meta.deployment_id;
                let bucket = inner.deployments.entry(dep_id).or_default();
                if bucket.entries.contains_key(&meta.scope_id) {
                    continue;
                }
                bucket.total_bytes = bucket.total_bytes.saturating_add(meta.byte_len);
                inner.total_bytes = inner.total_bytes.saturating_add(meta.byte_len);
                bucket.touch_lru(&meta.scope_id, None, seq);
                bucket.entries.insert(
                    meta.scope_id,
                    ScopeEntry {
                        owner_key_id: meta.owner_key_id,
                        last_access_unix_secs: meta.last_access_unix_secs,
                        access_seq: seq,
                        ttl_secs: meta.ttl_secs,
                        byte_len: meta.byte_len,
                        chunks: None,
                        seen_hashes: HashSet::new(),
                        persisted: true,
                    },
                );
            }
        }
    }

    /// Upsert chunks for `scope` and return the complete list of chunks in that
    /// scope (deduplicated). Enforces per-deployment `max_bytes` LRU eviction
    /// and scope/chunk bounds. All disk I/O runs outside the mutex.
    pub fn upsert_and_list(
        &self,
        scope: &RecallScopeKey,
        new_chunks: Vec<RecallChunk>,
        persist_files: bool,
        ttl: Duration,
        max_bytes: u64,
        metrics: &RecallMetrics,
    ) -> Result<Vec<RecallChunk>, String> {
        let scope_id = scope.digest_hex();
        let now_secs = unix_now_secs();
        let ttl_secs = ttl.as_secs().max(1);

        // Step 1: check under brief lock whether we need to hydrate from disk.
        let needs_disk_load = {
            let inner = self
                .inner
                .lock()
                .map_err(|_| "recall store lock poisoned".to_owned())?;
            match inner
                .deployments
                .get(&scope.deployment_id)
                .and_then(|b| b.entries.get(&scope_id))
            {
                Some(entry) => {
                    let expired =
                        now_secs.saturating_sub(entry.last_access_unix_secs) >= entry.ttl_secs;
                    !expired && entry.chunks.is_none()
                }
                None => persist_files,
            }
        };

        // Step 2: perform any disk read OUTSIDE the mutex.
        let hydrated_from_disk = if needs_disk_load {
            if let Some(dir) = &self.files_dir {
                load_scope_file(dir, &scope_id, now_secs)?
            } else {
                None
            }
        } else {
            None
        };

        // Step 3: update in-memory state under brief lock and collect any files
        // to delete/write outside the lock.
        let mut files_to_delete: Vec<String> = Vec::new();
        let (final_chunks, persist_payload, total_bytes_after) = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "recall store lock poisoned".to_owned())?;
            let inner = &mut *guard;

            let dep_id = scope.deployment_id.clone();

            // Hydrate chunks into existing metadata-only entry or insert newly loaded entry.
            if let Some(loaded) = hydrated_from_disk {
                let loaded_bytes = estimate_chunks_bytes(&loaded.chunks);
                let seen: HashSet<String> =
                    loaded.chunks.iter().map(|c| c.dedup_hash.clone()).collect();
                let deque: VecDeque<RecallChunk> = loaded.chunks.into();
                let bucket = inner.deployments.entry(dep_id.clone()).or_default();
                if let Some(existing) = bucket.entries.get_mut(&scope_id) {
                    if existing.chunks.is_none() {
                        inner.total_bytes = inner
                            .total_bytes
                            .saturating_sub(existing.byte_len)
                            .saturating_add(loaded_bytes);
                        bucket.total_bytes = bucket
                            .total_bytes
                            .saturating_sub(existing.byte_len)
                            .saturating_add(loaded_bytes);
                        existing.byte_len = loaded_bytes;
                        existing.chunks = Some(deque);
                        existing.seen_hashes = seen;
                        existing.persisted = true;
                    }
                } else {
                    let seq = inner.alloc_seq();
                    let bucket = inner.deployments.entry(dep_id.clone()).or_default();
                    bucket.total_bytes = bucket.total_bytes.saturating_add(loaded_bytes);
                    inner.total_bytes = inner.total_bytes.saturating_add(loaded_bytes);
                    bucket.touch_lru(&scope_id, None, seq);
                    bucket.entries.insert(
                        scope_id.clone(),
                        ScopeEntry {
                            owner_key_id: loaded.owner_key_id,
                            last_access_unix_secs: now_secs,
                            access_seq: seq,
                            ttl_secs: loaded.ttl_secs,
                            byte_len: loaded_bytes,
                            chunks: Some(deque),
                            seen_hashes: seen,
                            persisted: true,
                        },
                    );
                }
            }

            // Drop any expired in-memory entry on hit rather than reviving stale
            // chunks before the next periodic sweeper tick.
            let expired_in_memory = inner
                .deployments
                .get(&dep_id)
                .and_then(|b| b.entries.get(&scope_id))
                .is_some_and(|e| now_secs.saturating_sub(e.last_access_unix_secs) >= e.ttl_secs);
            if expired_in_memory && inner.remove_entry(&dep_id, &scope_id) == Some(true) {
                files_to_delete.push(scope_id.clone());
            }

            // If metadata-only entry existed but disk file vanished/expired, drop stale metadata.
            let missing_unloaded = inner
                .deployments
                .get(&dep_id)
                .and_then(|b| b.entries.get(&scope_id))
                .is_some_and(|e| e.chunks.is_none());
            if missing_unloaded {
                let _ = inner.remove_entry(&dep_id, &scope_id);
            }

            let seq = inner.alloc_seq();
            let bucket = inner.deployments.entry(dep_id.clone()).or_default();
            let old_seq = bucket.entries.get(&scope_id).map(|e| e.access_seq);
            bucket.touch_lru(&scope_id, old_seq, seq);

            let mut changed = false;
            let mut added_bytes = 0_u64;
            let mut dropped_bytes = 0_u64;
            let entry = bucket
                .entries
                .entry(scope_id.clone())
                .or_insert_with(|| ScopeEntry {
                    owner_key_id: scope.owner_key_id.clone(),
                    last_access_unix_secs: now_secs,
                    access_seq: seq,
                    ttl_secs,
                    byte_len: 0,
                    chunks: Some(VecDeque::new()),
                    seen_hashes: HashSet::new(),
                    persisted: false,
                });
            let ttl_changed = entry.ttl_secs != ttl_secs;
            entry.last_access_unix_secs = now_secs;
            entry.access_seq = seq;
            entry.ttl_secs = ttl_secs;

            let chunks = entry.chunks.get_or_insert_with(VecDeque::new);
            for chunk in new_chunks {
                if entry.seen_hashes.insert(chunk.dedup_hash.clone()) {
                    let sz = chunk_bytes(&chunk);
                    added_bytes = added_bytes.saturating_add(sz);
                    entry.byte_len = entry.byte_len.saturating_add(sz);
                    chunks.push_back(chunk);
                    changed = true;
                    while chunks.len() > MAX_CHUNKS_PER_SCOPE {
                        if let Some(old) = chunks.pop_front() {
                            entry.seen_hashes.remove(&old.dedup_hash);
                            let old_sz = chunk_bytes(&old);
                            entry.byte_len = entry.byte_len.saturating_sub(old_sz);
                            dropped_bytes = dropped_bytes.saturating_add(old_sz);
                        }
                    }
                }
            }
            let was_persisted = entry.persisted;
            let net_added = added_bytes.saturating_sub(dropped_bytes);
            let net_dropped = dropped_bytes.saturating_sub(added_bytes);
            bucket.total_bytes = bucket
                .total_bytes
                .saturating_add(net_added)
                .saturating_sub(net_dropped);
            inner.total_bytes = inner
                .total_bytes
                .saturating_add(net_added)
                .saturating_sub(net_dropped);

            // Enforce per-deployment scope cap and per-deployment byte quota (O(log N) LRU).
            Self::enforce_deployment_quota_locked(
                inner,
                &dep_id,
                &scope_id,
                max_bytes,
                &mut files_to_delete,
            );

            let final_chunks: Vec<RecallChunk> = inner
                .deployments
                .get(&dep_id)
                .and_then(|b| b.entries.get(&scope_id))
                .and_then(|e| e.chunks.as_ref())
                .map(|q| q.iter().cloned().collect())
                .unwrap_or_default();

            let persist_payload = if persist_files && (changed || ttl_changed || !was_persisted) {
                Some(PersistedScope {
                    deployment_id: dep_id,
                    owner_key_id: scope.owner_key_id.clone(),
                    last_access_unix_secs: now_secs,
                    ttl_secs,
                    chunks: final_chunks.clone(),
                })
            } else {
                None
            };

            (final_chunks, persist_payload, inner.total_bytes)
        };

        // Step 4: perform file deletions and atomic write OUTSIDE the mutex.
        if let Some(dir) = &self.files_dir {
            for doomed_id in files_to_delete {
                let _ = std::fs::remove_file(scope_file_path(dir, &doomed_id));
            }
            if let Some(payload) = persist_payload {
                write_scope_file(dir, &scope_id, &payload)?;
                // Mark persisted ONLY after atomic write succeeds; if a
                // concurrent key revocation or deployment purge removed the
                // entry while the write was in flight, delete the file now.
                let still_live = if let Ok(mut inner) = self.inner.lock() {
                    if let Some(entry) = inner
                        .deployments
                        .get_mut(&scope.deployment_id)
                        .and_then(|b| b.entries.get_mut(&scope_id))
                    {
                        entry.persisted = true;
                        true
                    } else {
                        false
                    }
                } else {
                    true
                };
                if !still_live {
                    let _ = std::fs::remove_file(scope_file_path(dir, &scope_id));
                }
            }
        }

        metrics
            .store_bytes
            .store(total_bytes_after, Ordering::Relaxed);
        Ok(final_chunks)
    }

    /// Delete every record belonging to `deployment_id` (on stop or removal).
    pub fn purge_deployment(&self, deployment_id: &str, metrics: &RecallMetrics) {
        let mut files_to_delete = Vec::new();
        let total_after = {
            let Ok(mut inner) = self.inner.lock() else {
                return;
            };
            if let Some(bucket) = inner.deployments.remove(deployment_id) {
                inner.total_bytes = inner.total_bytes.saturating_sub(bucket.total_bytes);
                for (scope_id, entry) in bucket.entries {
                    if entry.persisted {
                        files_to_delete.push(scope_id);
                    }
                }
            }
            inner.total_bytes
        };
        if let Some(dir) = &self.files_dir {
            for scope_id in files_to_delete {
                let _ = std::fs::remove_file(scope_file_path(dir, &scope_id));
            }
        }
        metrics.store_bytes.store(total_after, Ordering::Relaxed);
    }

    /// Delete every record belonging to `owner_key_id` (on key revocation).
    pub fn purge_key(&self, owner_key_id: &str, metrics: &RecallMetrics) {
        let mut files_to_delete = Vec::new();
        let total_after = {
            let Ok(mut inner) = self.inner.lock() else {
                return;
            };
            let doomed: Vec<(String, String)> = inner
                .deployments
                .iter()
                .flat_map(|(dep_id, bucket)| {
                    bucket
                        .entries
                        .iter()
                        .filter(|(_, e)| e.owner_key_id == owner_key_id)
                        .map(|(scope_id, _)| (dep_id.clone(), scope_id.clone()))
                })
                .collect();
            for (dep_id, scope_id) in doomed {
                if inner.remove_entry(&dep_id, &scope_id) == Some(true) {
                    files_to_delete.push(scope_id);
                }
            }
            inner.total_bytes
        };
        if let Some(dir) = &self.files_dir {
            for scope_id in files_to_delete {
                let _ = std::fs::remove_file(scope_file_path(dir, &scope_id));
            }
        }
        metrics.store_bytes.store(total_after, Ordering::Relaxed);
    }

    /// Sweep expired entries (both in-memory and any orphan/corrupt/expired
    /// files on disk). Safe to call from a background sweeper task.
    pub fn sweep_expired(&self, metrics: &RecallMetrics) {
        let now_secs = unix_now_secs();
        let mut files_to_delete = Vec::new();
        let total_after = {
            let Ok(mut inner) = self.inner.lock() else {
                return;
            };
            let expired: Vec<(String, String)> = inner
                .deployments
                .iter()
                .flat_map(|(dep_id, bucket)| {
                    bucket
                        .entries
                        .iter()
                        .filter(|(_, e)| {
                            now_secs.saturating_sub(e.last_access_unix_secs) >= e.ttl_secs
                        })
                        .map(|(scope_id, _)| (dep_id.clone(), scope_id.clone()))
                })
                .collect();
            for (dep_id, scope_id) in expired {
                if inner.remove_entry(&dep_id, &scope_id) == Some(true) {
                    files_to_delete.push(scope_id);
                }
            }
            inner.total_bytes
        };

        if let Some(dir) = &self.files_dir {
            for scope_id in files_to_delete {
                let _ = std::fs::remove_file(scope_file_path(dir, &scope_id));
            }
            // Also clean stale temp files (> 60s old) left behind by an abrupt
            // crash without disturbing any concurrent in-flight write.
            if let Ok(read_dir) = std::fs::read_dir(dir) {
                let cutoff = SystemTime::now()
                    .checked_sub(Duration::from_secs(60))
                    .unwrap_or(UNIX_EPOCH);
                for entry in read_dir.flatten() {
                    let path = entry.path();
                    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                        if name.starts_with('.') && name.contains(".tmp.") {
                            let is_stale = entry
                                .metadata()
                                .and_then(|m| m.modified())
                                .is_ok_and(|mtime| mtime < cutoff);
                            if is_stale {
                                let _ = std::fs::remove_file(&path);
                            }
                        }
                    }
                }
            }
        }
        metrics.store_bytes.store(total_after, Ordering::Relaxed);
    }

    /// Total bytes currently accounted across all deployments.
    pub fn total_bytes(&self) -> u64 {
        self.inner.lock().map(|g| g.total_bytes).unwrap_or(0)
    }

    /// Bytes currently accounted to `deployment_id`.
    pub fn deployment_bytes(&self, deployment_id: &str) -> u64 {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.deployments.get(deployment_id).map(|b| b.total_bytes))
            .unwrap_or(0)
    }

    fn enforce_deployment_quota_locked(
        inner: &mut StoreInner,
        deployment_id: &str,
        active_scope: &str,
        max_bytes: u64,
        files_to_delete: &mut Vec<String>,
    ) {
        while let Some(bucket) = inner.deployments.get_mut(deployment_id) {
            let over_scopes = bucket.entries.len() > MAX_SCOPES_PER_DEPLOYMENT;
            let over_bytes = bucket.total_bytes > max_bytes;
            if !over_scopes && !over_bytes {
                break;
            }
            // Pick oldest LRU entry other than active_scope in O(1)/O(log N).
            let victim = bucket
                .lru
                .keys()
                .find(|(_, k)| k.as_str() != active_scope)
                .map(|(_, k)| k.clone());
            if let Some(key) = victim {
                if let Some(removed) = bucket.remove_entry(&key) {
                    inner.total_bytes = inner.total_bytes.saturating_sub(removed.byte_len);
                    if removed.persisted {
                        files_to_delete.push(key);
                    }
                }
                continue;
            }
            // Only the active scope remains and it alone exceeds `max_bytes`:
            // pop oldest chunks in O(1) from the VecDeque.
            if let Some(active) = bucket.entries.get_mut(active_scope) {
                let Some(chunks) = active.chunks.as_mut() else {
                    break;
                };
                let Some(removed) = chunks.pop_front() else {
                    break;
                };
                active.seen_hashes.remove(&removed.dedup_hash);
                let sz = chunk_bytes(&removed);
                active.byte_len = active.byte_len.saturating_sub(sz);
                bucket.total_bytes = bucket.total_bytes.saturating_sub(sz);
                inner.total_bytes = inner.total_bytes.saturating_sub(sz);
            } else {
                break;
            }
        }
    }
}

fn is_valid_scope_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

fn chunk_bytes(c: &RecallChunk) -> u64 {
    (c.text.len() + c.role.len() + c.dedup_hash.len() + 32) as u64
}

fn estimate_chunks_bytes(chunks: &[RecallChunk]) -> u64 {
    chunks.iter().map(chunk_bytes).sum()
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn scope_file_path(dir: &Path, scope_id: &str) -> PathBuf {
    dir.join(format!("{scope_id}.json"))
}

fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if !dir.exists() {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder
                .create(dir)
                .map_err(|e| format!("create recall dir: {e}"))?;
        }
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod 0700 recall dir: {e}"))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir).map_err(|e| format!("create recall dir: {e}"))?;
    }
    Ok(())
}

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

fn write_scope_file(dir: &Path, scope_id: &str, scope: &PersistedScope) -> Result<(), String> {
    ensure_private_dir(dir)?;
    let final_path = scope_file_path(dir, scope_id);
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dir.join(format!(".{scope_id}.tmp.{}.{seq}", std::process::id(),));
    let bytes = serde_json::to_vec(scope).map_err(|e| format!("serialize recall scope: {e}"))?;

    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| format!("open recall tmp: {e}"))?;
        if let Err(e) = f.write_all(&bytes).and_then(|()| f.sync_all()) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("write/sync recall tmp: {e}"));
        }
    }
    #[cfg(not(unix))]
    {
        if let Err(e) = std::fs::write(&tmp_path, &bytes) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("write recall tmp: {e}"));
        }
    }

    if let Err(e) = std::fs::rename(&tmp_path, &final_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("rename recall file: {e}"));
    }

    #[cfg(unix)]
    {
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

fn load_scope_file(
    dir: &Path,
    scope_id: &str,
    now_secs: u64,
) -> Result<Option<PersistedScope>, String> {
    let path = scope_file_path(dir, scope_id);
    load_scope_file_at(&path, now_secs)
}

fn load_scope_file_at(path: &Path, now_secs: u64) -> Result<Option<PersistedScope>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("read recall file: {e}")),
    };
    let scope: PersistedScope = match serde_json::from_slice(&bytes) {
        Ok(s) => s,
        Err(e) => {
            // Remove corrupt scope file so future requests do not keep failing.
            let _ = std::fs::remove_file(path);
            return Err(format!("parse recall file: {e}"));
        }
    };
    let age = now_secs.saturating_sub(scope.last_access_unix_secs);
    if age >= scope.ttl_secs {
        let _ = std::fs::remove_file(path);
        return Ok(None);
    }
    Ok(Some(scope))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_chunk(turn: usize, text: &str) -> RecallChunk {
        let mut h = Sha256::new();
        h.update(turn.to_le_bytes());
        h.update(text.as_bytes());
        RecallChunk {
            turn_index: turn,
            chunk_index: 0,
            role: "user".into(),
            text: text.into(),
            token_estimate: text.len() / 4,
            dedup_hash: hex::encode(h.finalize()),
        }
    }

    #[test]
    fn scope_keys_isolate_keys_salts_and_deployments() {
        let base = RecallScopeKey {
            deployment_id: "dep-1".into(),
            revision: 1,
            owner_key_id: "key-a".into(),
            conversation_tag: "salt-1".into(),
        };
        let other_key = RecallScopeKey {
            owner_key_id: "key-b".into(),
            ..base.clone()
        };
        let other_salt = RecallScopeKey {
            conversation_tag: "salt-2".into(),
            ..base.clone()
        };
        let other_dep = RecallScopeKey {
            deployment_id: "dep-2".into(),
            ..base.clone()
        };
        assert_ne!(base.digest_hex(), other_key.digest_hex());
        assert_ne!(base.digest_hex(), other_salt.digest_hex());
        assert_ne!(base.digest_hex(), other_dep.digest_hex());
    }

    #[test]
    fn files_store_uses_0700_0600_quota_ttl_and_key_purge() {
        let dir = tempfile::tempdir().unwrap();
        let recall_dir = dir.path().join("recall");
        let store = RecallStore::new(Some(recall_dir.clone()));
        let metrics = RecallMetrics::default();

        let s1 = RecallScopeKey {
            deployment_id: "dep-1".into(),
            revision: 1,
            owner_key_id: "key-a".into(),
            conversation_tag: "conv-1".into(),
        };
        let s2 = RecallScopeKey {
            owner_key_id: "key-b".into(),
            ..s1.clone()
        };

        store
            .upsert_and_list(
                &s1,
                vec![mk_chunk(1, "secret alpha")],
                true,
                Duration::from_secs(3600),
                1024 * 1024,
                &metrics,
            )
            .unwrap();
        store
            .upsert_and_list(
                &s2,
                vec![mk_chunk(1, "secret beta")],
                true,
                Duration::from_secs(3600),
                1024 * 1024,
                &metrics,
            )
            .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dmode = std::fs::metadata(&recall_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(dmode, 0o700);
            let fpath = scope_file_path(&recall_dir, &s1.digest_hex());
            let fmode = std::fs::metadata(&fpath).unwrap().permissions().mode() & 0o777;
            assert_eq!(fmode, 0o600);
        }

        // Key revocation purges only key-a.
        store.purge_key("key-a", &metrics);
        assert!(!scope_file_path(&recall_dir, &s1.digest_hex()).exists());
        assert!(scope_file_path(&recall_dir, &s2.digest_hex()).exists());

        // Quota enforcement evicts older entries within the same deployment.
        let s3 = RecallScopeKey {
            owner_key_id: "key-c".into(),
            ..s1.clone()
        };
        let big = "x".repeat(400);
        store
            .upsert_and_list(
                &s3,
                vec![mk_chunk(1, &big)],
                true,
                Duration::from_secs(3600),
                550,
                &metrics,
            )
            .unwrap();
        assert!(store.deployment_bytes("dep-1") <= 550);
        assert!(!scope_file_path(&recall_dir, &s2.digest_hex()).exists());
    }

    #[test]
    fn per_deployment_max_bytes_does_not_evict_other_deployments() {
        let store = RecallStore::new(None);
        let metrics = RecallMetrics::default();

        let dep_y = RecallScopeKey {
            deployment_id: "dep-y".into(),
            revision: 1,
            owner_key_id: "key-y".into(),
            conversation_tag: "conv-y".into(),
        };
        let dep_x = RecallScopeKey {
            deployment_id: "dep-x".into(),
            revision: 1,
            owner_key_id: "key-x".into(),
            conversation_tag: "conv-x".into(),
        };

        store
            .upsert_and_list(
                &dep_y,
                vec![mk_chunk(1, &"y".repeat(600))],
                false,
                Duration::from_secs(3600),
                10 * 1024 * 1024,
                &metrics,
            )
            .unwrap();
        let y_bytes = store.deployment_bytes("dep-y");
        assert!(y_bytes >= 600);

        // dep-x enforces a tiny 400-byte quota; dep-y must remain completely intact.
        store
            .upsert_and_list(
                &dep_x,
                vec![mk_chunk(1, &"x".repeat(200))],
                false,
                Duration::from_secs(3600),
                400,
                &metrics,
            )
            .unwrap();
        assert_eq!(store.deployment_bytes("dep-y"), y_bytes);
        let y_chunks = store
            .upsert_and_list(
                &dep_y,
                vec![],
                false,
                Duration::from_secs(3600),
                10 * 1024 * 1024,
                &metrics,
            )
            .unwrap();
        assert_eq!(y_chunks.len(), 1);
    }

    #[test]
    fn startup_scan_cleans_orphans_corrupt_expired_and_supports_post_restart_purge() {
        let dir = tempfile::tempdir().unwrap();
        let recall_dir = dir.path().join("recall");
        let metrics = RecallMetrics::default();

        let live_scope = RecallScopeKey {
            deployment_id: "dep-live".into(),
            revision: 1,
            owner_key_id: "key-live".into(),
            conversation_tag: "conv-1".into(),
        };
        {
            let store = RecallStore::new(Some(recall_dir.clone()));
            store
                .upsert_and_list(
                    &live_scope,
                    vec![mk_chunk(1, "persisted fact across restart")],
                    true,
                    Duration::from_secs(3600),
                    1024 * 1024,
                    &metrics,
                )
                .unwrap();
        }

        // Plant an orphan temp file, a corrupt JSON file, and an already-expired scope file.
        let tmp_path = recall_dir.join(".abc.tmp.9999");
        std::fs::write(&tmp_path, b"partial").unwrap();

        let corrupt_id = "a".repeat(64);
        let corrupt_path = scope_file_path(&recall_dir, &corrupt_id);
        std::fs::write(&corrupt_path, b"{not valid json").unwrap();

        let expired_id = "b".repeat(64);
        let expired_path = scope_file_path(&recall_dir, &expired_id);
        let expired_payload = PersistedScope {
            deployment_id: "dep-old".into(),
            owner_key_id: "key-old".into(),
            last_access_unix_secs: 1,
            ttl_secs: 60,
            chunks: vec![mk_chunk(1, "expired")],
        };
        std::fs::write(&expired_path, serde_json::to_vec(&expired_payload).unwrap()).unwrap();

        // Simulate router restart.
        let restarted = RecallStore::new(Some(recall_dir.clone()));
        assert!(!tmp_path.exists(), "orphan temp file must be removed");
        assert!(!corrupt_path.exists(), "corrupt file must be removed");
        assert!(!expired_path.exists(), "expired file must be removed");
        assert!(
            scope_file_path(&recall_dir, &live_scope.digest_hex()).exists(),
            "live file must survive restart"
        );
        assert!(
            restarted.deployment_bytes("dep-live") > 0,
            "byte accounting must be rebuilt on startup"
        );

        // Purging key-live AFTER restart must delete the unvisited on-disk file.
        restarted.purge_key("key-live", &metrics);
        assert!(
            !scope_file_path(&recall_dir, &live_scope.digest_hex()).exists(),
            "post-restart purge_key must remove unvisited persisted files"
        );
        assert_eq!(restarted.total_bytes(), 0);
    }

    #[test]
    fn expired_in_memory_scope_is_dropped_on_hit_not_revived() {
        let store = RecallStore::new(None);
        let metrics = RecallMetrics::default();
        let scope = RecallScopeKey {
            deployment_id: "dep-exp".into(),
            revision: 1,
            owner_key_id: "key-a".into(),
            conversation_tag: "conv-exp".into(),
        };
        store
            .upsert_and_list(
                &scope,
                vec![mk_chunk(1, "old expired secret")],
                false,
                Duration::from_secs(60),
                1024 * 1024,
                &metrics,
            )
            .unwrap();

        // Backdate last_access_unix_secs so the scope is expired before any sweeper runs.
        {
            let mut inner = store.inner.lock().unwrap();
            let entry = inner
                .deployments
                .get_mut("dep-exp")
                .unwrap()
                .entries
                .get_mut(&scope.digest_hex())
                .unwrap();
            entry.last_access_unix_secs = 1;
        }

        let chunks = store
            .upsert_and_list(
                &scope,
                vec![mk_chunk(2, "fresh fact")],
                false,
                Duration::from_secs(60),
                1024 * 1024,
                &metrics,
            )
            .unwrap();
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].text, "fresh fact");
    }

    #[test]
    fn expired_persisted_scope_is_dropped_on_hit_and_replaced_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let recall_dir = dir.path().join("recall");
        let store = RecallStore::new(Some(recall_dir.clone()));
        let metrics = RecallMetrics::default();
        let scope = RecallScopeKey {
            deployment_id: "dep-exp-files".into(),
            revision: 1,
            owner_key_id: "key-a".into(),
            conversation_tag: "conv-exp-files".into(),
        };
        store
            .upsert_and_list(
                &scope,
                vec![mk_chunk(1, "stale persisted secret")],
                true,
                Duration::from_secs(60),
                1024 * 1024,
                &metrics,
            )
            .unwrap();
        {
            let mut inner = store.inner.lock().unwrap();
            let entry = inner
                .deployments
                .get_mut("dep-exp-files")
                .unwrap()
                .entries
                .get_mut(&scope.digest_hex())
                .unwrap();
            entry.last_access_unix_secs = 1;
        }
        let chunks = store
            .upsert_and_list(
                &scope,
                vec![mk_chunk(2, "fresh persisted fact")],
                true,
                Duration::from_secs(60),
                1024 * 1024,
                &metrics,
            )
            .unwrap();
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].text, "fresh persisted fact");

        // Reload from disk after restart: only the fresh fact exists.
        let reloaded = RecallStore::new(Some(recall_dir));
        let loaded = reloaded
            .upsert_and_list(
                &scope,
                vec![],
                true,
                Duration::from_secs(60),
                1024 * 1024,
                &metrics,
            )
            .unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].text, "fresh persisted fact");
    }
}
