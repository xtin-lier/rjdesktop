use crate::error::JournalError;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use uuid::Uuid;

/// Compute lowercase hex SHA-256 digest of a byte slice.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Validate a path-segment identifier so it cannot escape directories.
pub fn validate_safe_id(id: &str) -> Result<(), JournalError> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(JournalError::InvalidIdentifier(id.to_string()));
    }
    Ok(())
}

/// Stage bytes to a temporary file in the target directory, fsync, verify SHA-256,
/// and atomically rename into place (01 §10).
pub fn atomic_write_verified(target: &Path, bytes: &[u8]) -> Result<String, JournalError> {
    let parent = target.parent().ok_or_else(|| {
        JournalError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "target path has no parent directory",
        ))
    })?;
    fs::create_dir_all(parent)?;

    let expected_hash = sha256_hex(bytes);
    let tmp_name = format!(".tmp-{}-{}", Uuid::new_v4(), std::process::id());
    let tmp_path = parent.join(tmp_name);

    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }

    let written = fs::read(&tmp_path)?;
    let actual_hash = sha256_hex(&written);
    if actual_hash != expected_hash {
        let _ = fs::remove_file(&tmp_path);
        return Err(JournalError::IntegrityFailed {
            path: target.display().to_string(),
            reason: format!("staged hash mismatch: expected {expected_hash}, got {actual_hash}"),
        });
    }

    fs::rename(&tmp_path, target)?;
    Ok(expected_hash)
}
