//! ADR 0057 / SPEC §13.3: private, bounded disk staging for batch JSONL input,
//! output, and error files (`0700` directory, `0600` files, atomic publish,
//! byte-range reads, and orphan cleanup).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

/// Owns `<state_dir>/batch_files` with private permissions and bounded writes.
#[derive(Debug, Clone)]
pub struct BatchFileStore {
    root: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedBatchFile {
    pub rel_path: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, thiserror::Error)]
pub enum BatchFileError {
    #[error("batch file exceeds max_file_bytes limit of {limit} bytes")]
    TooLarge { limit: u64 },
    #[error("invalid batch file name `{0}`")]
    InvalidName(String),
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Incremental writer enforcing `max_bytes` and hashing into a private `.tmp`
/// file before atomic rename.
pub struct BatchFileWriter {
    root: PathBuf,
    temp_path: PathBuf,
    final_name: String,
    file: Option<File>,
    hasher: Sha256,
    written: u64,
    max_bytes: u64,
}

impl BatchFileStore {
    /// Open or create the private `0700` staging directory and remove any
    /// leftover `.tmp` files from an interrupted run.
    pub fn open(root: PathBuf) -> io::Result<Self> {
        if root.exists() {
            if fs::symlink_metadata(&root)?.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "batch_files directory must not be a symlink",
                ));
            }
        } else {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&root)?;
        }
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
        let store = Self { root };
        store.sweep_orphan_temps();
        Ok(store)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Remove any `.tmp` files left behind by a crash or aborted upload.
    pub fn sweep_orphan_temps(&self) {
        let Ok(entries) = fs::read_dir(&self.root) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("tmp") {
                let _ = fs::remove_file(path);
            }
        }
    }

    /// Begin writing `<file_id>.jsonl` into an exclusive `0600` temp file.
    pub fn begin_write(
        &self,
        file_id: &str,
        max_bytes: u64,
    ) -> Result<BatchFileWriter, BatchFileError> {
        validate_safe_name(file_id)?;
        let final_name = format!("{file_id}.jsonl");
        let temp_name = format!("{file_id}.{}.tmp", ulid::Ulid::new());
        let temp_path = self.root.join(temp_name);
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp_path)?;
        Ok(BatchFileWriter {
            root: self.root.clone(),
            temp_path,
            final_name,
            file: Some(file),
            hasher: Sha256::new(),
            written: 0,
            max_bytes,
        })
    }

    /// Write an entire buffer atomically under `max_bytes`.
    pub fn write_all(
        &self,
        file_id: &str,
        bytes: &[u8],
        max_bytes: u64,
    ) -> Result<StagedBatchFile, BatchFileError> {
        let mut writer = self.begin_write(file_id, max_bytes)?;
        writer.write_chunk(bytes)?;
        writer.finish()
    }

    /// Resolve a stored relative filename safely inside `self.root`.
    pub fn resolve_path(&self, rel_name: &str) -> Result<PathBuf, BatchFileError> {
        validate_safe_rel_file(rel_name)?;
        Ok(self.root.join(rel_name))
    }

    /// Read a bounded byte slice `[offset, offset + len)` from a staged file.
    pub fn read_slice(
        &self,
        rel_name: &str,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, BatchFileError> {
        let path = self.resolve_path(rel_name)?;
        let mut file = File::open(path)?;
        file.seek(SeekFrom::Start(offset))?;
        let mut buf = vec![0u8; len];
        file.read_exact(&mut buf)?;
        Ok(buf)
    }

    /// Best-effort unlink of a stored relative file.
    pub fn remove_rel(&self, rel_name: &str) {
        if let Ok(path) = self.resolve_path(rel_name) {
            let _ = fs::remove_file(path);
        }
    }
}

impl BatchFileWriter {
    pub fn written(&self) -> u64 {
        self.written
    }

    pub fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), BatchFileError> {
        let next =
            self.written
                .checked_add(chunk.len() as u64)
                .ok_or(BatchFileError::TooLarge {
                    limit: self.max_bytes,
                })?;
        if next > self.max_bytes {
            self.abort();
            return Err(BatchFileError::TooLarge {
                limit: self.max_bytes,
            });
        }
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| BatchFileError::Io(io::Error::other("writer already finalized")))?;
        file.write_all(chunk)?;
        self.hasher.update(chunk);
        self.written = next;
        Ok(())
    }

    /// Flush, fsync, and atomically rename the temp file to `<file_id>.jsonl`.
    pub fn finish(mut self) -> Result<StagedBatchFile, BatchFileError> {
        let mut file = self
            .file
            .take()
            .ok_or_else(|| BatchFileError::Io(io::Error::other("writer already finalized")))?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
        let final_path = self.root.join(&self.final_name);
        fs::rename(&self.temp_path, &final_path)?;
        let sha256 = hex::encode(self.hasher.clone().finalize());
        Ok(StagedBatchFile {
            rel_path: self.final_name.clone(),
            bytes: self.written,
            sha256,
        })
    }

    pub fn abort(&mut self) {
        let _ = self.file.take();
        let _ = fs::remove_file(&self.temp_path);
    }
}

impl Drop for BatchFileWriter {
    fn drop(&mut self) {
        if self.file.is_some() {
            self.abort();
        }
    }
}

fn validate_safe_name(id: &str) -> Result<(), BatchFileError> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(BatchFileError::InvalidName(id.into()));
    }
    Ok(())
}

fn validate_safe_rel_file(rel: &str) -> Result<(), BatchFileError> {
    let path = Path::new(rel);
    let mut comps = path.components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) if !rel.is_empty() => Ok(()),
        _ => Err(BatchFileError::InvalidName(rel.into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    use tempfile::TempDir;

    #[test]
    fn batch_file_store_enforces_permissions_range_reads_and_size_limit() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().join("batch_files");
        let store = BatchFileStore::open(root.clone()).unwrap();
        assert_eq!(fs::metadata(&root).unwrap().mode() & 0o777, 0o700);

        let staged = store.write_all("file_abc", b"line1\nline2\n", 64).unwrap();
        assert_eq!(staged.rel_path, "file_abc.jsonl");
        assert_eq!(staged.bytes, 12);
        let full = store.resolve_path(&staged.rel_path).unwrap();
        assert_eq!(fs::metadata(&full).unwrap().mode() & 0o777, 0o600);
        assert_eq!(store.read_slice(&staged.rel_path, 6, 5).unwrap(), b"line2");

        assert!(matches!(
            store.write_all("file_big", b"12345", 4),
            Err(BatchFileError::TooLarge { limit: 4 })
        ));
        assert!(store.resolve_path("../escape.jsonl").is_err());
    }
}
