//! Scoped memory and private-file recall store (ADR 0058 §§2, 4).
//!
//! Enforces strict tenant isolation via a SHA-256 scope key over
//! `(deployment_id, revision, owner_key_id, conversation_tag, chain_hash)`,
//! bounded byte quotas with LRU eviction, TTL expiration, and ADR 0057-style
//! private file staging (`0700` dir, `0600` files, atomic rename) when
//! `store: files` is configured.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Tenant- and conversation-scoped key for recall storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecallScopeKey {
    pub deployment_id: String,
    pub revision: i64,
    pub owner_key_id: Option<String>,
    pub conversation_tag: Option<String>,
    pub chain_hash: String,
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
        match &self.owner_key_id {
            Some(k) => write_field(&mut h, b"key:", k.as_bytes()),
            None => write_field(&mut h, b"key:", b"__default_inference_key__"),
        }
        match &self.conversation_tag {
            Some(c) => write_field(&mut h, b"conv:", c.as_bytes()),
            None => write_field(&mut h, b"conv:", b"__no_conversation_tag__"),
        }
        write_field(&mut h, b"chain:", self.chain_hash.as_bytes());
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
    owner_key_id: Option<String>,
    updated_unix_secs: u64,
    ttl_secs: u64,
    chunks: Vec<RecallChunk>,
}

struct ScopeEntry {
    deployment_id: String,
    owner_key_id: Option<String>,
    last_access: Instant,
    ttl: Duration,
    byte_len: u64,
    chunks: Vec<RecallChunk>,
    seen_hashes: HashSet<String>,
    persisted: bool,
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RecallMetricsSnapshot {
    pub applied_total: u64,
    pub skipped_fit_total: u64,
    pub errors_total: u64,
    pub retrieved_chunks_total: u64,
    pub store_bytes: u64,
}

struct StoreInner {
    entries: HashMap<String, ScopeEntry>,
    total_bytes: u64,
}

/// Thread-safe recall store supporting both memory-only and private-file modes.
pub struct RecallStore {
    files_dir: Option<PathBuf>,
    inner: Mutex<StoreInner>,
}

impl RecallStore {
    pub fn new(files_dir: Option<PathBuf>) -> Self {
        Self {
            files_dir,
            inner: Mutex::new(StoreInner {
                entries: HashMap::new(),
                total_bytes: 0,
            }),
        }
    }

    pub fn files_dir(&self) -> Option<&Path> {
        self.files_dir.as_deref()
    }

    /// Upsert chunks for `scope` and return the complete list of chunks in that
    /// scope (deduplicated). Enforces TTL sweep and `max_bytes` LRU eviction.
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
        let now = Instant::now();
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "recall store lock poisoned".to_owned())?;

        // Sweep expired entries first.
        self.sweep_expired_locked(&mut inner, now);

        // Hydrate from private file if missing in memory and file storage is enabled.
        if !inner.entries.contains_key(&scope_id) && persist_files {
            if let Some(dir) = &self.files_dir {
                if let Some(loaded) = load_scope_file(dir, &scope_id)? {
                    let bytes = estimate_chunks_bytes(&loaded.chunks);
                    let seen: HashSet<String> =
                        loaded.chunks.iter().map(|c| c.dedup_hash.clone()).collect();
                    inner.total_bytes = inner.total_bytes.saturating_add(bytes);
                    inner.entries.insert(
                        scope_id.clone(),
                        ScopeEntry {
                            deployment_id: loaded.deployment_id,
                            owner_key_id: loaded.owner_key_id,
                            last_access: now,
                            ttl: Duration::from_secs(loaded.ttl_secs),
                            byte_len: bytes,
                            chunks: loaded.chunks,
                            seen_hashes: seen,
                            persisted: true,
                        },
                    );
                }
            }
        }

        let mut changed = false;
        let entry = inner
            .entries
            .entry(scope_id.clone())
            .or_insert_with(|| ScopeEntry {
                deployment_id: scope.deployment_id.clone(),
                owner_key_id: scope.owner_key_id.clone(),
                last_access: now,
                ttl,
                byte_len: 0,
                chunks: Vec::new(),
                seen_hashes: HashSet::new(),
                persisted: false,
            });
        entry.last_access = now;
        entry.ttl = ttl;

        let mut added_bytes = 0_u64;
        for chunk in new_chunks {
            if entry.seen_hashes.insert(chunk.dedup_hash.clone()) {
                let sz = chunk_bytes(&chunk);
                added_bytes = added_bytes.saturating_add(sz);
                entry.byte_len = entry.byte_len.saturating_add(sz);
                entry.chunks.push(chunk);
                changed = true;
            }
        }
        let snapshot_chunks = entry.chunks.clone();
        let dep_id = entry.deployment_id.clone();
        let owner_key_id = entry.owner_key_id.clone();
        let needs_persist = persist_files && (changed || !entry.persisted);
        if needs_persist {
            entry.persisted = true;
        }
        inner.total_bytes = inner.total_bytes.saturating_add(added_bytes);

        // Enforce quota via LRU eviction (never evict the active scope unless
        // it alone exceeds max_bytes, in which case drop oldest chunks).
        self.enforce_quota_locked(&mut inner, &scope_id, max_bytes);

        let final_chunks = inner
            .entries
            .get(&scope_id)
            .map(|e| e.chunks.clone())
            .unwrap_or(snapshot_chunks);

        if needs_persist {
            if let Some(dir) = &self.files_dir {
                let persisted = PersistedScope {
                    deployment_id: dep_id,
                    owner_key_id,
                    updated_unix_secs: unix_now_secs(),
                    ttl_secs: ttl.as_secs(),
                    chunks: final_chunks.clone(),
                };
                write_scope_file(dir, &scope_id, &persisted)?;
            }
        }

        metrics
            .store_bytes
            .store(inner.total_bytes, Ordering::Relaxed);
        Ok(final_chunks)
    }

    /// Delete every record belonging to `deployment_id` (on stop or removal).
    pub fn purge_deployment(&self, deployment_id: &str, metrics: &RecallMetrics) {
        if let Ok(mut inner) = self.inner.lock() {
            let doomed: Vec<String> = inner
                .entries
                .iter()
                .filter(|(_, e)| e.deployment_id == deployment_id)
                .map(|(k, _)| k.clone())
                .collect();
            for key in doomed {
                self.remove_entry_locked(&mut inner, &key);
            }
            metrics
                .store_bytes
                .store(inner.total_bytes, Ordering::Relaxed);
        }
    }

    /// Delete every record belonging to `owner_key_id` (on key revocation).
    pub fn purge_key(&self, owner_key_id: &str, metrics: &RecallMetrics) {
        if let Ok(mut inner) = self.inner.lock() {
            let doomed: Vec<String> = inner
                .entries
                .iter()
                .filter(|(_, e)| e.owner_key_id.as_deref() == Some(owner_key_id))
                .map(|(k, _)| k.clone())
                .collect();
            for key in doomed {
                self.remove_entry_locked(&mut inner, &key);
            }
            metrics
                .store_bytes
                .store(inner.total_bytes, Ordering::Relaxed);
        }
    }

    /// Sweep expired entries (exposed for tests and periodic maintenance).
    pub fn sweep_expired(&self, metrics: &RecallMetrics) {
        if let Ok(mut inner) = self.inner.lock() {
            self.sweep_expired_locked(&mut inner, Instant::now());
            metrics
                .store_bytes
                .store(inner.total_bytes, Ordering::Relaxed);
        }
    }

    #[cfg(test)]
    pub fn total_bytes(&self) -> u64 {
        self.inner.lock().map(|g| g.total_bytes).unwrap_or(0)
    }

    fn sweep_expired_locked(&self, inner: &mut StoreInner, now: Instant) {
        let expired: Vec<String> = inner
            .entries
            .iter()
            .filter(|(_, e)| now.saturating_duration_since(e.last_access) >= e.ttl)
            .map(|(k, _)| k.clone())
            .collect();
        for key in expired {
            self.remove_entry_locked(inner, &key);
        }
    }

    fn enforce_quota_locked(&self, inner: &mut StoreInner, active_scope: &str, max_bytes: u64) {
        while inner.total_bytes > max_bytes {
            let victim = inner
                .entries
                .iter()
                .filter(|(k, _)| k.as_str() != active_scope)
                .min_by_key(|(_, e)| e.last_access)
                .map(|(k, _)| k.clone());
            if let Some(key) = victim {
                self.remove_entry_locked(inner, &key);
            } else if let Some(active) = inner.entries.get_mut(active_scope) {
                if active.chunks.is_empty() {
                    break;
                }
                let removed = active.chunks.remove(0);
                active.seen_hashes.remove(&removed.dedup_hash);
                let sz = chunk_bytes(&removed);
                active.byte_len = active.byte_len.saturating_sub(sz);
                inner.total_bytes = inner.total_bytes.saturating_sub(sz);
            } else {
                break;
            }
        }
    }

    fn remove_entry_locked(&self, inner: &mut StoreInner, key: &str) {
        if let Some(entry) = inner.entries.remove(key) {
            inner.total_bytes = inner.total_bytes.saturating_sub(entry.byte_len);
            if entry.persisted {
                if let Some(dir) = &self.files_dir {
                    let _ = std::fs::remove_file(scope_file_path(dir, key));
                }
            }
        }
    }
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
    std::fs::create_dir_all(dir).map_err(|e| format!("create recall dir: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod 0700 recall dir: {e}"))?;
    }
    Ok(())
}

fn write_scope_file(dir: &Path, scope_id: &str, scope: &PersistedScope) -> Result<(), String> {
    ensure_private_dir(dir)?;
    let final_path = scope_file_path(dir, scope_id);
    let tmp_path = dir.join(format!(".{scope_id}.tmp.{}", std::process::id()));
    let bytes = serde_json::to_vec(scope).map_err(|e| format!("serialize recall scope: {e}"))?;

    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| format!("open recall tmp: {e}"))?;
        f.write_all(&bytes)
            .map_err(|e| format!("write recall tmp: {e}"))?;
        f.sync_all().map_err(|e| format!("sync recall tmp: {e}"))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&tmp_path, &bytes).map_err(|e| format!("write recall tmp: {e}"))?;
    }

    std::fs::rename(&tmp_path, &final_path).map_err(|e| format!("rename recall file: {e}"))?;
    Ok(())
}

fn load_scope_file(dir: &Path, scope_id: &str) -> Result<Option<PersistedScope>, String> {
    let path = scope_file_path(dir, scope_id);
    if !path.exists() {
        return Ok(None);
    }
    let bytes = std::fs::read(&path).map_err(|e| format!("read recall file: {e}"))?;
    let scope: PersistedScope =
        serde_json::from_slice(&bytes).map_err(|e| format!("parse recall file: {e}"))?;
    let age = unix_now_secs().saturating_sub(scope.updated_unix_secs);
    if age >= scope.ttl_secs {
        let _ = std::fs::remove_file(&path);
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
            owner_key_id: Some("key-a".into()),
            conversation_tag: Some("salt-1".into()),
            chain_hash: "abc".into(),
        };
        let other_key = RecallScopeKey {
            owner_key_id: Some("key-b".into()),
            ..base.clone()
        };
        let other_salt = RecallScopeKey {
            conversation_tag: Some("salt-2".into()),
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
            owner_key_id: Some("key-a".into()),
            conversation_tag: Some("conv-1".into()),
            chain_hash: "c1".into(),
        };
        let s2 = RecallScopeKey {
            owner_key_id: Some("key-b".into()),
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

        // Quota enforcement evicts older entries.
        let s3 = RecallScopeKey {
            owner_key_id: Some("key-c".into()),
            ..s1.clone()
        };
        let big = "x".repeat(400);
        store
            .upsert_and_list(
                &s3,
                vec![mk_chunk(1, &big)],
                true,
                Duration::from_secs(3600),
                500,
                &metrics,
            )
            .unwrap();
        assert!(store.total_bytes() <= 500);
        assert!(!scope_file_path(&recall_dir, &s2.digest_hex()).exists());
    }
}
