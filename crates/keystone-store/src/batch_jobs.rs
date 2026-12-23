//! ADR 0057: durable batch inference jobs, items, and file metadata in SQLite.
//!
//! Request and response bodies never enter SQLite: they stay exclusively in the
//! private `0600` TTL-bounded `batch_files` staging directory, addressed by
//! byte offsets from `batch_items`.

use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};

use crate::video_jobs::CallbackStatus;
use crate::{Store, StoreError};

/// ADR 0057: migration v76 durable tables for files and asynchronous batches.
pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS batch_files (
    id TEXT PRIMARY KEY NOT NULL,
    owner_key_id TEXT,
    purpose TEXT NOT NULL CHECK (purpose IN ('batch', 'batch_output', 'batch_error')),
    filename TEXT NOT NULL,
    is_internal INTEGER NOT NULL DEFAULT 0 CHECK (is_internal IN (0, 1)),
    bytes INTEGER NOT NULL CHECK (bytes >= 0),
    sha256 TEXT NOT NULL,
    rel_path TEXT,
    status TEXT NOT NULL CHECK (status IN ('uploaded', 'deleted', 'expired')),
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    deleted_at_ms INTEGER
);
CREATE INDEX IF NOT EXISTS batch_files_owner_idx ON batch_files(owner_key_id, created_at_ms);
CREATE INDEX IF NOT EXISTS batch_files_expires_idx ON batch_files(expires_at_ms) WHERE status = 'uploaded';

CREATE TABLE IF NOT EXISTS batches (
    id TEXT PRIMARY KEY NOT NULL,
    owner_key_id TEXT,
    endpoint TEXT NOT NULL CHECK (endpoint IN ('/v1/chat/completions', '/v1/embeddings', '/v1/systemone')),
    model TEXT,
    input_file_id TEXT NOT NULL,
    output_file_id TEXT,
    error_file_id TEXT,
    completion_window TEXT NOT NULL DEFAULT '24h',
    status TEXT NOT NULL CHECK (status IN (
        'validating', 'in_progress', 'finalizing', 'completed',
        'failed', 'expired', 'cancelling', 'cancelled'
    )),
    total_count INTEGER NOT NULL DEFAULT 0 CHECK (total_count >= 0),
    completed_count INTEGER NOT NULL DEFAULT 0 CHECK (completed_count >= 0),
    failed_count INTEGER NOT NULL DEFAULT 0 CHECK (failed_count >= 0),
    metadata_json TEXT,
    errors_json TEXT,
    callback_url TEXT,
    callback_status TEXT CHECK (callback_status IS NULL OR callback_status IN ('pending', 'delivered', 'failed')),
    callback_attempts INTEGER NOT NULL DEFAULT 0 CHECK (callback_attempts >= 0),
    callback_last_status_code INTEGER,
    created_at_ms INTEGER NOT NULL,
    in_progress_at_ms INTEGER,
    finalizing_at_ms INTEGER,
    completed_at_ms INTEGER,
    failed_at_ms INTEGER,
    expired_at_ms INTEGER,
    cancelling_at_ms INTEGER,
    cancelled_at_ms INTEGER,
    expires_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS batches_owner_created_idx ON batches(owner_key_id, created_at_ms DESC, id DESC);
CREATE INDEX IF NOT EXISTS batches_status_idx ON batches(status, expires_at_ms);

CREATE TABLE IF NOT EXISTS batch_items (
    id TEXT PRIMARY KEY NOT NULL,
    batch_id TEXT NOT NULL REFERENCES batches(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL CHECK (seq >= 0),
    custom_id TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    model TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'running', 'succeeded', 'errored', 'canceled', 'expired')),
    http_status INTEGER,
    request_id TEXT,
    error_code TEXT,
    error_message TEXT,
    input_offset INTEGER NOT NULL CHECK (input_offset >= 0),
    input_len INTEGER NOT NULL CHECK (input_len >= 0),
    output_file_kind TEXT CHECK (output_file_kind IS NULL OR output_file_kind IN ('output', 'error')),
    output_offset INTEGER CHECK (output_offset IS NULL OR output_offset >= 0),
    output_len INTEGER CHECK (output_len IS NULL OR output_len >= 0),
    created_at_ms INTEGER NOT NULL,
    completed_at_ms INTEGER,
    UNIQUE(batch_id, seq),
    UNIQUE(batch_id, custom_id)
);
CREATE INDEX IF NOT EXISTS batch_items_batch_status_idx ON batch_items(batch_id, status, seq);
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BatchFilePurpose {
    Batch,
    BatchOutput,
    BatchError,
}

impl BatchFilePurpose {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Batch => "batch",
            Self::BatchOutput => "batch_output",
            Self::BatchError => "batch_error",
        }
    }

    pub fn parse(s: &str) -> Result<Self, StoreError> {
        match s {
            "batch" => Ok(Self::Batch),
            "batch_output" => Ok(Self::BatchOutput),
            "batch_error" => Ok(Self::BatchError),
            _ => Err(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid batch_files.purpose `{s}`"),
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BatchFileStatus {
    Uploaded,
    Deleted,
    Expired,
}

impl BatchFileStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Uploaded => "uploaded",
            Self::Deleted => "deleted",
            Self::Expired => "expired",
        }
    }

    pub fn parse(s: &str) -> Result<Self, StoreError> {
        match s {
            "uploaded" => Ok(Self::Uploaded),
            "deleted" => Ok(Self::Deleted),
            "expired" => Ok(Self::Expired),
            _ => Err(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid batch_files.status `{s}`"),
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchFileRow {
    pub id: String,
    pub owner_key_id: Option<String>,
    pub purpose: BatchFilePurpose,
    pub filename: String,
    pub is_internal: bool,
    pub bytes: u64,
    pub sha256: String,
    pub rel_path: Option<String>,
    pub status: BatchFileStatus,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
    pub deleted_at_ms: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct NewBatchFile {
    pub id: String,
    pub owner_key_id: Option<String>,
    pub purpose: BatchFilePurpose,
    pub filename: String,
    pub is_internal: bool,
    pub bytes: u64,
    pub sha256: String,
    pub rel_path: String,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BatchStatus {
    Validating,
    InProgress,
    Finalizing,
    Completed,
    Failed,
    Expired,
    Cancelling,
    Cancelled,
}

impl BatchStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Validating => "validating",
            Self::InProgress => "in_progress",
            Self::Finalizing => "finalizing",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Expired => "expired",
            Self::Cancelling => "cancelling",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn parse(s: &str) -> Result<Self, StoreError> {
        match s {
            "validating" => Ok(Self::Validating),
            "in_progress" => Ok(Self::InProgress),
            "finalizing" => Ok(Self::Finalizing),
            "completed" => Ok(Self::Completed),
            "failed" => Ok(Self::Failed),
            "expired" => Ok(Self::Expired),
            "cancelling" => Ok(Self::Cancelling),
            "cancelled" => Ok(Self::Cancelled),
            _ => Err(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid batches.status `{s}`"),
            ))),
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Failed | Self::Expired | Self::Cancelled
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BatchItemStatus {
    Pending,
    Running,
    Succeeded,
    Errored,
    Canceled,
    Expired,
}

impl BatchItemStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Errored => "errored",
            Self::Canceled => "canceled",
            Self::Expired => "expired",
        }
    }

    pub fn parse(s: &str) -> Result<Self, StoreError> {
        match s {
            "pending" => Ok(Self::Pending),
            "running" => Ok(Self::Running),
            "succeeded" => Ok(Self::Succeeded),
            "errored" => Ok(Self::Errored),
            "canceled" => Ok(Self::Canceled),
            "expired" => Ok(Self::Expired),
            _ => Err(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid batch_items.status `{s}`"),
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchRow {
    pub id: String,
    pub owner_key_id: Option<String>,
    pub endpoint: String,
    pub model: Option<String>,
    pub input_file_id: String,
    pub output_file_id: Option<String>,
    pub error_file_id: Option<String>,
    pub completion_window: String,
    pub status: BatchStatus,
    pub total_count: u64,
    pub completed_count: u64,
    pub failed_count: u64,
    pub metadata_json: Option<String>,
    pub errors_json: Option<String>,
    pub callback_url: Option<String>,
    pub callback_status: Option<CallbackStatus>,
    pub callback_attempts: u32,
    pub callback_last_status_code: Option<u16>,
    pub created_at_ms: i64,
    pub in_progress_at_ms: Option<i64>,
    pub finalizing_at_ms: Option<i64>,
    pub completed_at_ms: Option<i64>,
    pub failed_at_ms: Option<i64>,
    pub expired_at_ms: Option<i64>,
    pub cancelling_at_ms: Option<i64>,
    pub cancelled_at_ms: Option<i64>,
    pub expires_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone)]
pub struct NewBatch {
    pub id: String,
    pub owner_key_id: Option<String>,
    pub endpoint: String,
    pub model: Option<String>,
    pub input_file_id: String,
    pub completion_window: String,
    pub metadata_json: Option<String>,
    pub callback_url: Option<String>,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone)]
pub struct NewBatchItem {
    pub id: String,
    pub seq: u64,
    pub custom_id: String,
    pub endpoint: String,
    pub model: String,
    pub input_offset: u64,
    pub input_len: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchItemRow {
    pub id: String,
    pub batch_id: String,
    pub seq: u64,
    pub custom_id: String,
    pub endpoint: String,
    pub model: String,
    pub status: BatchItemStatus,
    pub http_status: Option<u16>,
    pub request_id: Option<String>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub input_offset: u64,
    pub input_len: u64,
    pub output_file_kind: Option<String>,
    pub output_offset: Option<u64>,
    pub output_len: Option<u64>,
    pub created_at_ms: i64,
    pub completed_at_ms: Option<i64>,
}

#[derive(Debug, thiserror::Error)]
pub enum BatchStoreError {
    #[error("batch storage quota exhausted")]
    StorageFull(Vec<String>),
    #[error("batch or file not found")]
    NotFound,
    #[error("input file is no longer uploaded or available")]
    FileUnavailable,
    #[error("batch or file is still in use by an active batch")]
    InProgress,
    #[error(transparent)]
    Store(#[from] StoreError),
}

const FILE_COLS: &str =
    "id, owner_key_id, purpose, filename, is_internal, bytes, sha256, rel_path, \
    status, created_at_ms, expires_at_ms, deleted_at_ms";

const BATCH_COLS: &str = "id, owner_key_id, endpoint, model, input_file_id, output_file_id, \
    error_file_id, completion_window, status, total_count, completed_count, failed_count, \
    metadata_json, errors_json, callback_url, callback_status, callback_attempts, \
    callback_last_status_code, created_at_ms, in_progress_at_ms, finalizing_at_ms, \
    completed_at_ms, failed_at_ms, expired_at_ms, cancelling_at_ms, cancelled_at_ms, \
    expires_at_ms, updated_at_ms";

const ITEM_COLS: &str = "id, batch_id, seq, custom_id, endpoint, model, status, http_status, \
    request_id, error_code, error_message, input_offset, input_len, output_file_kind, \
    output_offset, output_len, created_at_ms, completed_at_ms";

fn map_file_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<BatchFileRow> {
    let purpose_s: String = row.get(2)?;
    let purpose = BatchFilePurpose::parse(&purpose_s).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let is_internal: i64 = row.get(4)?;
    let bytes: i64 = row.get(5)?;
    let status_s: String = row.get(8)?;
    let status = BatchFileStatus::parse(&status_s).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(8, rusqlite::types::Type::Text, Box::new(e))
    })?;
    Ok(BatchFileRow {
        id: row.get(0)?,
        owner_key_id: row.get(1)?,
        purpose,
        filename: row.get(3)?,
        is_internal: is_internal != 0,
        bytes: u64::try_from(bytes).unwrap_or(0),
        sha256: row.get(6)?,
        rel_path: row.get(7)?,
        status,
        created_at_ms: row.get(9)?,
        expires_at_ms: row.get(10)?,
        deleted_at_ms: row.get(11)?,
    })
}

fn map_batch_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<BatchRow> {
    let status_s: String = row.get(8)?;
    let status = BatchStatus::parse(&status_s).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(8, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let cb_status: Option<String> = row.get(15)?;
    let callback_status = cb_status
        .map(|s| {
            CallbackStatus::parse(&s).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    15,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })
        })
        .transpose()?;
    let total_count: i64 = row.get(9)?;
    let completed_count: i64 = row.get(10)?;
    let failed_count: i64 = row.get(11)?;
    let cb_attempts: i64 = row.get(16)?;
    let cb_code: Option<i64> = row.get(17)?;
    Ok(BatchRow {
        id: row.get(0)?,
        owner_key_id: row.get(1)?,
        endpoint: row.get(2)?,
        model: row.get(3)?,
        input_file_id: row.get(4)?,
        output_file_id: row.get(5)?,
        error_file_id: row.get(6)?,
        completion_window: row.get(7)?,
        status,
        total_count: u64::try_from(total_count).unwrap_or(0),
        completed_count: u64::try_from(completed_count).unwrap_or(0),
        failed_count: u64::try_from(failed_count).unwrap_or(0),
        metadata_json: row.get(12)?,
        errors_json: row.get(13)?,
        callback_url: row.get(14)?,
        callback_status,
        callback_attempts: u32::try_from(cb_attempts).unwrap_or(0),
        callback_last_status_code: cb_code.and_then(|v| u16::try_from(v).ok()),
        created_at_ms: row.get(18)?,
        in_progress_at_ms: row.get(19)?,
        finalizing_at_ms: row.get(20)?,
        completed_at_ms: row.get(21)?,
        failed_at_ms: row.get(22)?,
        expired_at_ms: row.get(23)?,
        cancelling_at_ms: row.get(24)?,
        cancelled_at_ms: row.get(25)?,
        expires_at_ms: row.get(26)?,
        updated_at_ms: row.get(27)?,
    })
}

fn map_item_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<BatchItemRow> {
    let status_s: String = row.get(6)?;
    let status = BatchItemStatus::parse(&status_s).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(6, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let seq: i64 = row.get(2)?;
    let http_status: Option<i64> = row.get(7)?;
    let input_offset: i64 = row.get(11)?;
    let input_len: i64 = row.get(12)?;
    let output_offset: Option<i64> = row.get(14)?;
    let output_len: Option<i64> = row.get(15)?;
    Ok(BatchItemRow {
        id: row.get(0)?,
        batch_id: row.get(1)?,
        seq: u64::try_from(seq).unwrap_or(0),
        custom_id: row.get(3)?,
        endpoint: row.get(4)?,
        model: row.get(5)?,
        status,
        http_status: http_status.and_then(|v| u16::try_from(v).ok()),
        request_id: row.get(8)?,
        error_code: row.get(9)?,
        error_message: row.get(10)?,
        input_offset: u64::try_from(input_offset).unwrap_or(0),
        input_len: u64::try_from(input_len).unwrap_or(0),
        output_file_kind: row.get(13)?,
        output_offset: output_offset.and_then(|v| u64::try_from(v).ok()),
        output_len: output_len.and_then(|v| u64::try_from(v).ok()),
        created_at_ms: row.get(16)?,
        completed_at_ms: row.get(17)?,
    })
}

fn sweep_expired_files_tx(tx: &Transaction<'_>, now_ms: i64) -> Result<Vec<String>, StoreError> {
    // Never expire an input file currently referenced by an active batch.
    let mut stmt = tx.prepare(
        "SELECT f.id, f.rel_path FROM batch_files f \
         WHERE f.status = 'uploaded' AND f.expires_at_ms <= ?1 \
           AND NOT EXISTS ( \
               SELECT 1 FROM batches b \
               WHERE b.input_file_id = f.id \
                 AND b.status IN ('validating', 'in_progress', 'finalizing', 'cancelling') \
           )",
    )?;
    let rows: Vec<(String, Option<String>)> = stmt
        .query_map([now_ms], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);
    let mut paths = Vec::new();
    for (id, rel_path) in rows {
        tx.execute(
            "UPDATE batch_files SET status = 'expired', rel_path = NULL, deleted_at_ms = ?2 \
             WHERE id = ?1 AND status = 'uploaded'",
            params![id, now_ms],
        )?;
        if let Some(p) = rel_path {
            paths.push(p);
        }
    }
    Ok(paths)
}

impl Store {
    pub fn used_batch_file_bytes(&self) -> Result<u64, StoreError> {
        let used: i64 = self.conn.query_row(
            "SELECT COALESCE(SUM(bytes), 0) FROM batch_files WHERE status = 'uploaded'",
            [],
            |row| row.get(0),
        )?;
        Ok(u64::try_from(used).unwrap_or(u64::MAX))
    }

    /// Insert a staged batch file while enforcing the aggregate byte quota.
    /// Sweeps expired files first and returns their relative paths to unlink.
    pub fn insert_batch_file(
        &self,
        req: &NewBatchFile,
        max_total_bytes: u64,
        now_ms: i64,
    ) -> Result<(BatchFileRow, Vec<String>), BatchStoreError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)
            .map_err(StoreError::from)?;
        let expired_paths = sweep_expired_files_tx(&tx, now_ms)?;
        let used: i64 = tx
            .query_row(
                "SELECT COALESCE(SUM(bytes), 0) FROM batch_files WHERE status = 'uploaded'",
                [],
                |row| row.get(0),
            )
            .map_err(StoreError::from)?;
        let used = u64::try_from(used).unwrap_or(u64::MAX);
        if used
            .checked_add(req.bytes)
            .is_none_or(|total| total > max_total_bytes)
        {
            tx.commit().map_err(StoreError::from)?;
            return Err(BatchStoreError::StorageFull(expired_paths));
        }
        let bytes_i64 =
            i64::try_from(req.bytes).map_err(|_| BatchStoreError::StorageFull(Vec::new()))?;
        tx.execute(
            "INSERT INTO batch_files ( \
                id, owner_key_id, purpose, filename, is_internal, bytes, sha256, rel_path, \
                status, created_at_ms, expires_at_ms \
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'uploaded', ?9, ?10)",
            params![
                req.id,
                req.owner_key_id,
                req.purpose.as_str(),
                req.filename,
                if req.is_internal { 1i64 } else { 0i64 },
                bytes_i64,
                req.sha256,
                req.rel_path,
                req.created_at_ms,
                req.expires_at_ms,
            ],
        )
        .map_err(StoreError::from)?;
        let sql = format!("SELECT {FILE_COLS} FROM batch_files WHERE id = ?1");
        let row = tx
            .query_row(&sql, [&req.id], map_file_row)
            .optional()
            .map_err(StoreError::from)?
            .ok_or(BatchStoreError::NotFound)?;
        tx.commit().map_err(StoreError::from)?;
        Ok((row, expired_paths))
    }

    pub fn get_batch_file(&self, id: &str) -> Result<Option<BatchFileRow>, StoreError> {
        let sql = format!("SELECT {FILE_COLS} FROM batch_files WHERE id = ?1");
        Ok(self.conn.query_row(&sql, [id], map_file_row).optional()?)
    }

    pub fn list_batch_files(
        &self,
        owner_key_id: Option<&str>,
        purpose: Option<BatchFilePurpose>,
        limit: usize,
    ) -> Result<Vec<BatchFileRow>, StoreError> {
        let limit = limit.clamp(1, 1000) as i64;
        let purpose_s = purpose.map(BatchFilePurpose::as_str);
        let sql = format!(
            "SELECT {FILE_COLS} FROM batch_files \
             WHERE status = 'uploaded' \
               AND ((?1 IS NULL AND owner_key_id IS NULL) OR owner_key_id = ?1) \
               AND (?2 IS NULL OR purpose = ?2) \
             ORDER BY created_at_ms DESC, id DESC LIMIT ?3"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt
            .query_map(params![owner_key_id, purpose_s, limit], map_file_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn delete_batch_file(
        &self,
        id: &str,
        now_ms: i64,
    ) -> Result<Option<(BatchFileRow, Option<String>)>, BatchStoreError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)
            .map_err(StoreError::from)?;
        let sql = format!("SELECT {FILE_COLS} FROM batch_files WHERE id = ?1");
        let Some(existing) = tx
            .query_row(&sql, [id], map_file_row)
            .optional()
            .map_err(StoreError::from)?
        else {
            return Ok(None);
        };
        let active_refs: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM batches \
                 WHERE input_file_id = ?1 \
                   AND status IN ('validating', 'in_progress', 'finalizing', 'cancelling')",
                [id],
                |r| r.get(0),
            )
            .map_err(StoreError::from)?;
        if active_refs > 0 {
            return Err(BatchStoreError::InProgress);
        }
        let rel = existing.rel_path.clone();
        tx.execute(
            "UPDATE batch_files SET status = 'deleted', rel_path = NULL, deleted_at_ms = ?2 \
             WHERE id = ?1",
            params![id, now_ms],
        )
        .map_err(StoreError::from)?;
        let updated = tx
            .query_row(&sql, [id], map_file_row)
            .map_err(StoreError::from)?;
        tx.commit().map_err(StoreError::from)?;
        Ok(Some((updated, rel)))
    }

    pub fn create_batch_with_items(
        &self,
        batch: &NewBatch,
        items: &[NewBatchItem],
    ) -> Result<BatchRow, BatchStoreError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)
            .map_err(StoreError::from)?;
        // Re-verify inside the write transaction that the input file is still
        // uploaded, has purpose 'batch', and belongs to the same key so a
        // concurrent delete/expiry cannot leave a batch over a missing file.
        let file_ok: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM batch_files \
                 WHERE id = ?1 AND status = 'uploaded' AND purpose = 'batch' \
                   AND ((?2 IS NULL AND owner_key_id IS NULL) OR owner_key_id = ?2)",
                params![batch.input_file_id, batch.owner_key_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(StoreError::from)?;
        if file_ok.is_none() {
            return Err(BatchStoreError::FileUnavailable);
        }
        let callback_status = batch
            .callback_url
            .as_ref()
            .map(|_| CallbackStatus::Pending.as_str());
        let total_i64 = i64::try_from(items.len()).unwrap_or(i64::MAX);
        tx.execute(
            "INSERT INTO batches ( \
                id, owner_key_id, endpoint, model, input_file_id, completion_window, \
                status, total_count, completed_count, failed_count, metadata_json, \
                callback_url, callback_status, callback_attempts, \
                created_at_ms, in_progress_at_ms, expires_at_ms, updated_at_ms \
             ) VALUES ( \
                ?1, ?2, ?3, ?4, ?5, ?6, 'in_progress', ?7, 0, 0, ?8, \
                ?9, ?10, 0, ?11, ?11, ?12, ?11 \
             )",
            params![
                batch.id,
                batch.owner_key_id,
                batch.endpoint,
                batch.model,
                batch.input_file_id,
                batch.completion_window,
                total_i64,
                batch.metadata_json,
                batch.callback_url,
                callback_status,
                batch.created_at_ms,
                batch.expires_at_ms,
            ],
        )
        .map_err(StoreError::from)?;
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO batch_items ( \
                        id, batch_id, seq, custom_id, endpoint, model, status, \
                        input_offset, input_len, created_at_ms \
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending', ?7, ?8, ?9)",
                )
                .map_err(StoreError::from)?;
            for item in items {
                stmt.execute(params![
                    item.id,
                    batch.id,
                    i64::try_from(item.seq).unwrap_or(i64::MAX),
                    item.custom_id,
                    item.endpoint,
                    item.model,
                    i64::try_from(item.input_offset).unwrap_or(i64::MAX),
                    i64::try_from(item.input_len).unwrap_or(i64::MAX),
                    batch.created_at_ms,
                ])
                .map_err(StoreError::from)?;
            }
        }
        let sql = format!("SELECT {BATCH_COLS} FROM batches WHERE id = ?1");
        let row = tx
            .query_row(&sql, [&batch.id], map_batch_row)
            .map_err(StoreError::from)?;
        tx.commit().map_err(StoreError::from)?;
        Ok(row)
    }

    pub fn get_batch(&self, id: &str) -> Result<Option<BatchRow>, StoreError> {
        let sql = format!("SELECT {BATCH_COLS} FROM batches WHERE id = ?1");
        Ok(self.conn.query_row(&sql, [id], map_batch_row).optional()?)
    }

    pub fn list_batches(
        &self,
        owner_key_id: Option<&str>,
        after: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<BatchRow>, bool), StoreError> {
        let limit = limit.clamp(1, 100);
        let fetch = (limit + 1) as i64;
        let mut rows = if let Some(after_id) = after {
            let cursor: Option<(i64, String)> = self
                .conn
                .query_row(
                    "SELECT created_at_ms, id FROM batches \
                     WHERE id = ?1 \
                       AND ((?2 IS NULL AND owner_key_id IS NULL) OR owner_key_id = ?2)",
                    params![after_id, owner_key_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((cursor_ts, cursor_id)) = cursor else {
                return Ok((Vec::new(), false));
            };
            let sql = format!(
                "SELECT {BATCH_COLS} FROM batches \
                 WHERE ((?1 IS NULL AND owner_key_id IS NULL) OR owner_key_id = ?1) \
                   AND (created_at_ms < ?2 OR (created_at_ms = ?2 AND id < ?3)) \
                 ORDER BY created_at_ms DESC, id DESC LIMIT ?4"
            );
            let mut stmt = self.conn.prepare(&sql)?;
            let collected = stmt
                .query_map(
                    params![owner_key_id, cursor_ts, cursor_id, fetch],
                    map_batch_row,
                )?
                .collect::<Result<Vec<_>, _>>()?;
            collected
        } else {
            let sql = format!(
                "SELECT {BATCH_COLS} FROM batches \
                 WHERE ((?1 IS NULL AND owner_key_id IS NULL) OR owner_key_id = ?1) \
                 ORDER BY created_at_ms DESC, id DESC LIMIT ?2"
            );
            let mut stmt = self.conn.prepare(&sql)?;
            let collected = stmt
                .query_map(params![owner_key_id, fetch], map_batch_row)?
                .collect::<Result<Vec<_>, _>>()?;
            collected
        };
        let has_more = rows.len() > limit;
        if has_more {
            rows.truncate(limit);
        }
        Ok((rows, has_more))
    }

    pub fn list_active_batches(&self) -> Result<Vec<BatchRow>, StoreError> {
        let sql = format!(
            "SELECT {BATCH_COLS} FROM batches \
             WHERE status IN ('validating', 'in_progress', 'finalizing', 'cancelling') \
             ORDER BY created_at_ms ASC, id ASC"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt
            .query_map([], map_batch_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Terminal batches whose webhook delivery was still pending when the process exited.
    pub fn list_pending_terminal_callbacks(&self) -> Result<Vec<String>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id FROM batches \
             WHERE status IN ('completed', 'failed', 'expired', 'cancelled') \
               AND callback_url IS NOT NULL \
               AND callback_status = 'pending' \
             ORDER BY updated_at_ms ASC, id ASC",
        )?;
        let rows = stmt
            .query_map([], |row| row.get(0))?
            .collect::<Result<Vec<String>, _>>()?;
        Ok(rows)
    }

    /// Mark any remaining `pending`/`running` items of `batch_id` terminal and
    /// reconcile `completed_count` / `failed_count`.
    pub fn mark_remaining_items_terminal(
        &self,
        batch_id: &str,
        item_status: BatchItemStatus,
        error_code: &str,
        error_message: &str,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE batch_items \
             SET status = ?2, error_code = COALESCE(error_code, ?3), \
                 error_message = COALESCE(error_message, ?4), \
                 completed_at_ms = COALESCE(completed_at_ms, ?5) \
             WHERE batch_id = ?1 AND status IN ('pending', 'running')",
            params![
                batch_id,
                item_status.as_str(),
                error_code,
                error_message,
                now_ms,
            ],
        )?;
        tx.execute(
            "UPDATE batches \
             SET completed_count = (SELECT COUNT(*) FROM batch_items WHERE batch_id = ?1 AND status = 'succeeded'), \
                 failed_count = (SELECT COUNT(*) FROM batch_items WHERE batch_id = ?1 AND status = 'errored'), \
                 updated_at_ms = ?2 \
             WHERE id = ?1",
            params![batch_id, now_ms],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Reconcile an active batch interrupted by a hard crash/restart:
    /// - Marks remaining `pending`/`running` items terminal.
    /// - Clears uncommitted staging offsets (when output/error file was never committed)
    ///   and marks those affected items `errored` with `controller_restarted` so
    ///   `/results` never reports stale offsets pointing at swept `.tmp` files.
    /// - Recomputes `completed_count` / `failed_count` and finalizes the batch.
    pub fn fail_interrupted_batch(
        &self,
        batch_id: &str,
        terminal_status: BatchStatus,
        errors_json: Option<&str>,
        now_ms: i64,
    ) -> Result<Option<BatchRow>, StoreError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        let (item_status, code, msg) = if terminal_status == BatchStatus::Cancelled {
            (
                BatchItemStatus::Canceled,
                "batch_cancelled",
                "batch was cancelled before completion",
            )
        } else {
            (
                BatchItemStatus::Errored,
                "controller_restarted",
                "batch was interrupted by a controller restart before results were committed",
            )
        };
        tx.execute(
            "UPDATE batch_items \
             SET status = ?2, error_code = COALESCE(error_code, ?3), \
                 error_message = COALESCE(error_message, ?4), \
                 completed_at_ms = COALESCE(completed_at_ms, ?5) \
             WHERE batch_id = ?1 AND status IN ('pending', 'running')",
            params![batch_id, item_status.as_str(), code, msg, now_ms],
        )?;
        let (has_out, has_err): (bool, bool) = tx
            .query_row(
                "SELECT output_file_id IS NOT NULL, error_file_id IS NOT NULL FROM batches WHERE id = ?1",
                [batch_id],
                |r| Ok((r.get::<_, i64>(0)? != 0, r.get::<_, i64>(1)? != 0)),
            )
            .optional()?
            .unwrap_or((false, false));
        if !has_out {
            tx.execute(
                "UPDATE batch_items \
                 SET status = 'errored', \
                     error_code = 'controller_restarted', \
                     error_message = 'staged output was lost when controller restarted before finalization', \
                     output_file_kind = NULL, output_offset = NULL, output_len = NULL, \
                     completed_at_ms = COALESCE(completed_at_ms, ?2) \
                 WHERE batch_id = ?1 AND output_file_kind = 'output'",
                params![batch_id, now_ms],
            )?;
        }
        if !has_err {
            tx.execute(
                "UPDATE batch_items \
                 SET output_file_kind = NULL, output_offset = NULL, output_len = NULL \
                 WHERE batch_id = ?1 AND output_file_kind = 'error'",
                [batch_id],
            )?;
        }
        let completed_at = (terminal_status == BatchStatus::Completed).then_some(now_ms);
        let failed_at = (terminal_status == BatchStatus::Failed).then_some(now_ms);
        let expired_at = (terminal_status == BatchStatus::Expired).then_some(now_ms);
        let cancelled_at = (terminal_status == BatchStatus::Cancelled).then_some(now_ms);
        tx.execute(
            "UPDATE batches \
             SET status = ?2, \
                 completed_count = (SELECT COUNT(*) FROM batch_items WHERE batch_id = ?1 AND status = 'succeeded'), \
                 failed_count = (SELECT COUNT(*) FROM batch_items WHERE batch_id = ?1 AND status = 'errored'), \
                 errors_json = COALESCE(?3, errors_json), \
                 finalizing_at_ms = COALESCE(finalizing_at_ms, ?4), \
                 completed_at_ms = COALESCE(completed_at_ms, ?5), \
                 failed_at_ms = COALESCE(failed_at_ms, ?6), \
                 expired_at_ms = COALESCE(expired_at_ms, ?7), \
                 cancelled_at_ms = COALESCE(cancelled_at_ms, ?8), \
                 updated_at_ms = ?4 \
             WHERE id = ?1 AND status NOT IN ('completed', 'failed', 'expired', 'cancelled')",
            params![
                batch_id,
                terminal_status.as_str(),
                errors_json,
                now_ms,
                completed_at,
                failed_at,
                expired_at,
                cancelled_at,
            ],
        )?;
        let sql = format!("SELECT {BATCH_COLS} FROM batches WHERE id = ?1");
        let row = tx.query_row(&sql, [batch_id], map_batch_row).optional()?;
        tx.commit()?;
        Ok(row)
    }

    pub fn list_batch_items(&self, batch_id: &str) -> Result<Vec<BatchItemRow>, StoreError> {
        let sql =
            format!("SELECT {ITEM_COLS} FROM batch_items WHERE batch_id = ?1 ORDER BY seq ASC");
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt
            .query_map([batch_id], map_item_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn list_batch_items_page(
        &self,
        batch_id: &str,
        after_id: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<BatchItemRow>, bool), StoreError> {
        let limit = limit.clamp(1, 1000);
        let fetch = (limit + 1) as i64;
        let after_seq: i64 = if let Some(id) = after_id {
            match self
                .conn
                .query_row(
                    "SELECT seq FROM batch_items WHERE batch_id = ?1 AND id = ?2",
                    params![batch_id, id],
                    |r| r.get(0),
                )
                .optional()?
            {
                Some(seq) => seq,
                None => return Ok((Vec::new(), false)),
            }
        } else {
            -1
        };
        let sql = format!(
            "SELECT {ITEM_COLS} FROM batch_items \
             WHERE batch_id = ?1 AND seq > ?2 \
             ORDER BY seq ASC LIMIT ?3"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let mut rows = stmt
            .query_map(params![batch_id, after_seq, fetch], map_item_row)?
            .collect::<Result<Vec<_>, _>>()?;
        let has_more = rows.len() > limit;
        if has_more {
            rows.truncate(limit);
        }
        Ok((rows, has_more))
    }

    pub fn mark_batch_item_running(&self, item_id: &str) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE batch_items SET status = 'running' WHERE id = ?1 AND status = 'pending'",
            [item_id],
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_batch_item_outcome(
        &self,
        batch_id: &str,
        item_id: &str,
        status: BatchItemStatus,
        http_status: Option<u16>,
        request_id: Option<&str>,
        error_code: Option<&str>,
        error_message: Option<&str>,
        output_file_kind: Option<&str>,
        output_offset: Option<u64>,
        output_len: Option<u64>,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "UPDATE batch_items \
             SET status = ?2, http_status = ?3, request_id = ?4, \
                 error_code = ?5, error_message = ?6, \
                 output_file_kind = ?7, output_offset = ?8, output_len = ?9, \
                 completed_at_ms = ?10 \
             WHERE id = ?1 AND status IN ('pending', 'running')",
            params![
                item_id,
                status.as_str(),
                http_status.map(i64::from),
                request_id,
                error_code,
                error_message,
                output_file_kind,
                output_offset.map(|v| i64::try_from(v).unwrap_or(i64::MAX)),
                output_len.map(|v| i64::try_from(v).unwrap_or(i64::MAX)),
                now_ms,
            ],
        )?;
        if changed > 0 {
            let (inc_completed, inc_failed) = match status {
                BatchItemStatus::Succeeded => (1i64, 0i64),
                BatchItemStatus::Errored => (0i64, 1i64),
                _ => (0i64, 0i64),
            };
            tx.execute(
                "UPDATE batches \
                 SET completed_count = completed_count + ?2, \
                     failed_count = failed_count + ?3, \
                     updated_at_ms = ?4 \
                 WHERE id = ?1",
                params![batch_id, inc_completed, inc_failed, now_ms],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn request_cancel_batch(
        &self,
        batch_id: &str,
        now_ms: i64,
    ) -> Result<Option<BatchRow>, StoreError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE batches \
             SET status = 'cancelling', \
                 cancelling_at_ms = COALESCE(cancelling_at_ms, ?2), \
                 updated_at_ms = ?2 \
             WHERE id = ?1 AND status IN ('validating', 'in_progress')",
            params![batch_id, now_ms],
        )?;
        let sql = format!("SELECT {BATCH_COLS} FROM batches WHERE id = ?1");
        let row = tx.query_row(&sql, [batch_id], map_batch_row).optional()?;
        tx.commit()?;
        Ok(row)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn finalize_batch(
        &self,
        batch_id: &str,
        terminal_status: BatchStatus,
        output_file_id: Option<&str>,
        error_file_id: Option<&str>,
        errors_json: Option<&str>,
        now_ms: i64,
    ) -> Result<Option<BatchRow>, StoreError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        let completed_at = (terminal_status == BatchStatus::Completed).then_some(now_ms);
        let failed_at = (terminal_status == BatchStatus::Failed).then_some(now_ms);
        let expired_at = (terminal_status == BatchStatus::Expired).then_some(now_ms);
        let cancelled_at = (terminal_status == BatchStatus::Cancelled).then_some(now_ms);
        tx.execute(
            "UPDATE batches \
             SET status = ?2, \
                 output_file_id = COALESCE(?3, output_file_id), \
                 error_file_id = COALESCE(?4, error_file_id), \
                 errors_json = COALESCE(?5, errors_json), \
                 finalizing_at_ms = COALESCE(finalizing_at_ms, ?6), \
                 completed_at_ms = COALESCE(completed_at_ms, ?7), \
                 failed_at_ms = COALESCE(failed_at_ms, ?8), \
                 expired_at_ms = COALESCE(expired_at_ms, ?9), \
                 cancelled_at_ms = COALESCE(cancelled_at_ms, ?10), \
                 updated_at_ms = ?6 \
             WHERE id = ?1 AND status NOT IN ('completed', 'failed', 'expired', 'cancelled')",
            params![
                batch_id,
                terminal_status.as_str(),
                output_file_id,
                error_file_id,
                errors_json,
                now_ms,
                completed_at,
                failed_at,
                expired_at,
                cancelled_at,
            ],
        )?;
        let sql = format!("SELECT {BATCH_COLS} FROM batches WHERE id = ?1");
        let row = tx.query_row(&sql, [batch_id], map_batch_row).optional()?;
        tx.commit()?;
        Ok(row)
    }

    pub fn update_batch_callback_status(
        &self,
        batch_id: &str,
        status: CallbackStatus,
        attempts: u32,
        last_status_code: Option<u16>,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let clear_url = !matches!(status, CallbackStatus::Pending);
        self.conn.execute(
            "UPDATE batches \
             SET callback_status = ?2, callback_attempts = ?3, \
                 callback_last_status_code = ?4, \
                 callback_url = CASE WHEN ?5 THEN NULL ELSE callback_url END, \
                 updated_at_ms = ?6 \
             WHERE id = ?1",
            params![
                batch_id,
                status.as_str(),
                i64::from(attempts),
                last_status_code.map(i64::from),
                clear_url,
                now_ms,
            ],
        )?;
        Ok(())
    }

    pub fn delete_terminal_batch(
        &self,
        batch_id: &str,
        now_ms: i64,
    ) -> Result<Vec<String>, BatchStoreError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)
            .map_err(StoreError::from)?;
        let sql = format!("SELECT {BATCH_COLS} FROM batches WHERE id = ?1");
        let Some(row) = tx
            .query_row(&sql, [batch_id], map_batch_row)
            .optional()
            .map_err(StoreError::from)?
        else {
            return Err(BatchStoreError::NotFound);
        };
        if !row.status.is_terminal() {
            return Err(BatchStoreError::InProgress);
        }
        let mut file_ids: Vec<String> = [row.output_file_id, row.error_file_id]
            .into_iter()
            .flatten()
            .collect();
        // Also reclaim internally materialized inline input files (`is_internal = 1`)
        // when no other batch references them, so deleted inline batches do not hold
        // quota for 29 days and user-uploaded files with any filename are never deleted.
        let input_fid = row.input_file_id;
        let is_internal: bool = tx
            .query_row(
                "SELECT is_internal FROM batch_files WHERE id = ?1",
                [&input_fid],
                |r| Ok(r.get::<_, i64>(0)? != 0),
            )
            .optional()
            .map_err(StoreError::from)?
            .unwrap_or(false);
        if is_internal {
            let other_refs: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM batches WHERE input_file_id = ?1 AND id != ?2",
                    params![&input_fid, batch_id],
                    |r| r.get(0),
                )
                .map_err(StoreError::from)?;
            if other_refs == 0 {
                file_ids.push(input_fid);
            }
        }
        let mut removed_paths = Vec::new();
        for fid in file_ids {
            let rel: Option<Option<String>> = tx
                .query_row(
                    "SELECT rel_path FROM batch_files WHERE id = ?1",
                    [&fid],
                    |r| r.get(0),
                )
                .optional()
                .map_err(StoreError::from)?;
            if let Some(Some(p)) = rel {
                removed_paths.push(p);
            }
            tx.execute(
                "UPDATE batch_files SET status = 'deleted', rel_path = NULL, deleted_at_ms = ?2 \
                 WHERE id = ?1",
                params![fid, now_ms],
            )
            .map_err(StoreError::from)?;
        }
        tx.execute("DELETE FROM batch_items WHERE batch_id = ?1", [batch_id])
            .map_err(StoreError::from)?;
        tx.execute("DELETE FROM batches WHERE id = ?1", [batch_id])
            .map_err(StoreError::from)?;
        tx.commit().map_err(StoreError::from)?;
        Ok(removed_paths)
    }

    pub fn sweep_expired_batch_files(&self, now_ms: i64) -> Result<Vec<String>, StoreError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        let paths = sweep_expired_files_tx(&tx, now_ms)?;
        tx.commit()?;
        Ok(paths)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_files_and_batches_lifecycle_and_quota() {
        let store = Store::open_in_memory().unwrap();
        let f1 = NewBatchFile {
            id: "file_1".into(),
            owner_key_id: Some("key_a".into()),
            purpose: BatchFilePurpose::Batch,
            filename: "input.jsonl".into(),
            is_internal: false,
            bytes: 100,
            sha256: "a".repeat(64),
            rel_path: "file_1.jsonl".into(),
            created_at_ms: 1_000,
            expires_at_ms: 5_000,
        };
        let (row, expired) = store.insert_batch_file(&f1, 150, 1_000).unwrap();
        assert!(expired.is_empty());
        assert_eq!(row.bytes, 100);

        // Quota enforced before expiry.
        let f2 = NewBatchFile {
            id: "file_2".into(),
            bytes: 60,
            rel_path: "file_2.jsonl".into(),
            ..f1.clone()
        };
        assert!(matches!(
            store.insert_batch_file(&f2, 150, 2_000),
            Err(BatchStoreError::StorageFull(_))
        ));

        // After expiry, sweep frees quota and succeeds.
        let (row2, expired2) = store.insert_batch_file(&f2, 150, 6_000).unwrap();
        assert_eq!(expired2, vec!["file_1.jsonl".to_string()]);
        assert_eq!(row2.id, "file_2");

        let batch = NewBatch {
            id: "batch_1".into(),
            owner_key_id: Some("key_a".into()),
            endpoint: "/v1/chat/completions".into(),
            model: Some("demo".into()),
            input_file_id: "file_2".into(),
            completion_window: "24h".into(),
            metadata_json: None,
            callback_url: None,
            created_at_ms: 6_000,
            expires_at_ms: 92_400_000,
        };
        let items = vec![NewBatchItem {
            id: "batch_req_1".into(),
            seq: 0,
            custom_id: "req-1".into(),
            endpoint: "/v1/chat/completions".into(),
            model: "demo".into(),
            input_offset: 0,
            input_len: 42,
        }];
        let created = store.create_batch_with_items(&batch, &items).unwrap();
        assert_eq!(created.total_count, 1);
        assert_eq!(created.status, BatchStatus::InProgress);

        // Cannot delete while in progress.
        assert!(matches!(
            store.delete_terminal_batch("batch_1", 7_000),
            Err(BatchStoreError::InProgress)
        ));

        store
            .record_batch_item_outcome(
                "batch_1",
                "batch_req_1",
                BatchItemStatus::Succeeded,
                Some(200),
                Some("req_xyz"),
                None,
                None,
                Some("output"),
                Some(0),
                Some(50),
                7_000,
            )
            .unwrap();
        let done = store
            .finalize_batch("batch_1", BatchStatus::Completed, None, None, None, 8_000)
            .unwrap()
            .unwrap();
        assert_eq!(done.status, BatchStatus::Completed);
        assert_eq!(done.completed_count, 1);
        assert_eq!(done.failed_count, 0);

        store.delete_terminal_batch("batch_1", 9_000).unwrap();
        assert!(store.get_batch("batch_1").unwrap().is_none());
    }
}
