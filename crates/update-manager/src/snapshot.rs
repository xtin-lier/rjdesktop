use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::Utc;
use rusqlite::{backup::Backup, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::UpdateError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SnapshotFault {
    #[default]
    None,
    FailBeforeBackup,
    FailIntegrityCheck,
    FailMetadataWrite,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SqliteSnapshotMetadata {
    pub snapshot_id: String,
    pub app_version: String,
    pub schema_version: u32,
    pub user_version: i64,
    pub source_db_path: PathBuf,
    pub snapshot_db_path: PathBuf,
    pub snapshot_sha256: String,
    pub integrity_check: String,
    pub created_at: String,
    #[serde(default)]
    pub journal_file_sha256s: BTreeMap<String, String>,
}

pub fn sha256_file(path: &Path) -> Result<String, UpdateError> {
    let mut f = File::open(path).map_err(|e| UpdateError::Io {
        path: path.display().to_string(),
        message: e.to_string(),
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf).map_err(|e| UpdateError::Io {
            path: path.display().to_string(),
            message: e.to_string(),
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn verify_sqlite_integrity(db_path: &Path) -> Result<String, UpdateError> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| UpdateError::SnapshotFailed(format!("open sqlite for integrity check: {e}")))?;
    let mut stmt = conn
        .prepare("PRAGMA integrity_check;")
        .map_err(|e| UpdateError::SnapshotFailed(format!("prepare integrity_check: {e}")))?;
    let mut rows = stmt
        .query([])
        .map_err(|e| UpdateError::SnapshotFailed(format!("run integrity_check: {e}")))?;
    let mut results = Vec::new();
    while let Some(row) = rows
        .next()
        .map_err(|e| UpdateError::SnapshotFailed(format!("read integrity_check row: {e}")))?
    {
        let val: String = row
            .get(0)
            .map_err(|e| UpdateError::SnapshotFailed(format!("decode integrity_check: {e}")))?;
        results.push(val);
    }
    let joined = results.join("; ");
    if results.len() != 1 || results[0] != "ok" {
        return Err(UpdateError::SnapshotIntegrityFailed(joined));
    }
    Ok("ok".to_string())
}

pub fn read_sqlite_app_version(db_path: &Path) -> Result<Option<String>, UpdateError> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| UpdateError::SnapshotFailed(format!("open sqlite for app_version check: {e}")))?;
    let has_schema_meta: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_meta')",
            [],
            |row| row.get(0),
        )
        .unwrap_or(false);
    if !has_schema_meta {
        return Ok(None);
    }
    let val: Option<String> = conn
        .query_row(
            "SELECT value FROM schema_meta WHERE key = 'app_version'",
            [],
            |row| row.get(0),
        )
        .ok();
    Ok(val.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()))
}

pub fn read_sqlite_schema_versions(db_path: &Path) -> Result<(u32, i64), UpdateError> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| UpdateError::SnapshotFailed(format!("open sqlite for schema check: {e}")))?;
    let user_version: i64 = conn
        .query_row("PRAGMA user_version;", [], |row| row.get(0))
        .unwrap_or(0);

    let has_schema_meta: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_meta')",
            [],
            |row| row.get(0),
        )
        .unwrap_or(false);

    let schema_version = if has_schema_meta {
        let val: Option<String> = conn
            .query_row(
                "SELECT value FROM schema_meta WHERE key = 'schema_version'",
                [],
                |row| row.get(0),
            )
            .ok();
        match val {
            Some(s) => s.parse::<u32>().map_err(|e| {
                UpdateError::SnapshotFailed(format!(
                    "invalid schema_meta.schema_version '{s}': {e}"
                ))
            })?,
            None => u32::try_from(user_version.max(0)).unwrap_or(0),
        }
    } else {
        u32::try_from(user_version.max(0)).unwrap_or(0)
    };
    Ok((schema_version, user_version))
}

fn collect_journal_hashes(
    journal_dir: Option<&Path>,
) -> Result<BTreeMap<String, String>, UpdateError> {
    let mut map = BTreeMap::new();
    let Some(dir) = journal_dir else {
        return Ok(map);
    };
    if !dir.is_dir() {
        return Ok(map);
    }
    for entry in fs::read_dir(dir).map_err(|e| UpdateError::Io {
        path: dir.display().to_string(),
        message: e.to_string(),
    })? {
        let entry = entry.map_err(|e| UpdateError::Io {
            path: dir.display().to_string(),
            message: e.to_string(),
        })?;
        let p = entry.path();
        if p.is_file() {
            if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                map.insert(name.to_string(), sha256_file(&p)?);
            }
        }
    }
    Ok(map)
}

/// Creates a WAL-consistent SQLite snapshot via the SQLite online backup API (`rusqlite::backup::Backup`),
/// verifies `PRAGMA integrity_check`, and records `schema_version` + SHA-256.
pub fn create_consistent_sqlite_snapshot(
    source_db_path: &Path,
    snapshot_dir: &Path,
    app_version: &str,
    journal_dir: Option<&Path>,
    fault: SnapshotFault,
) -> Result<SqliteSnapshotMetadata, UpdateError> {
    if !source_db_path.is_file() {
        return Err(UpdateError::SnapshotFailed(format!(
            "source sqlite database not found: {}",
            source_db_path.display()
        )));
    }
    if fault == SnapshotFault::FailBeforeBackup {
        return Err(UpdateError::SnapshotFailed(
            "injected snapshot failure before online backup".into(),
        ));
    }

    fs::create_dir_all(snapshot_dir).map_err(|e| UpdateError::Io {
        path: snapshot_dir.display().to_string(),
        message: e.to_string(),
    })?;

    let snapshot_id = format!("snap-{}", Uuid::new_v4().simple());
    let snapshot_db_path = snapshot_dir.join("state.db.snapshot");
    if snapshot_db_path.exists() {
        fs::remove_file(&snapshot_db_path).map_err(|e| UpdateError::Io {
            path: snapshot_db_path.display().to_string(),
            message: e.to_string(),
        })?;
    }

    {
        let src_conn = Connection::open_with_flags(
            source_db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| UpdateError::SnapshotFailed(format!("open source db: {e}")))?;
        let mut dst_conn = Connection::open(&snapshot_db_path)
            .map_err(|e| UpdateError::SnapshotFailed(format!("create snapshot db: {e}")))?;

        // Online backup API copies committed pages including active WAL frames without touching source.
        let backup = Backup::new(&src_conn, &mut dst_conn)
            .map_err(|e| UpdateError::SnapshotFailed(format!("init sqlite online backup: {e}")))?;
        backup
            .run_to_completion(256, Duration::from_millis(5), None)
            .map_err(|e| UpdateError::SnapshotFailed(format!("run sqlite online backup: {e}")))?;
    }

    if fault == SnapshotFault::FailIntegrityCheck {
        let _ = fs::remove_file(&snapshot_db_path);
        return Err(UpdateError::SnapshotIntegrityFailed(
            "injected integrity_check failure".into(),
        ));
    }

    let integrity_check = verify_sqlite_integrity(&snapshot_db_path)?;
    let (schema_version, user_version) = read_sqlite_schema_versions(&snapshot_db_path)?;
    let snapshot_sha256 = sha256_file(&snapshot_db_path)?;
    let journal_file_sha256s = collect_journal_hashes(journal_dir)?;

    let meta = SqliteSnapshotMetadata {
        snapshot_id,
        app_version: app_version.to_string(),
        schema_version,
        user_version,
        source_db_path: source_db_path.to_path_buf(),
        snapshot_db_path: snapshot_db_path.clone(),
        snapshot_sha256,
        integrity_check,
        created_at: Utc::now().to_rfc3339(),
        journal_file_sha256s,
    };

    if fault == SnapshotFault::FailMetadataWrite {
        let _ = fs::remove_file(&snapshot_db_path);
        return Err(UpdateError::SnapshotFailed(
            "injected snapshot metadata write failure".into(),
        ));
    }

    let meta_path = snapshot_dir.join("snapshot_meta.json");
    let meta_tmp = snapshot_dir.join("snapshot_meta.json.tmp");
    let serialized = serde_json::to_vec_pretty(&meta)
        .map_err(|e| UpdateError::SnapshotFailed(format!("serialize snapshot meta: {e}")))?;
    {
        let mut f = File::create(&meta_tmp).map_err(|e| UpdateError::Io {
            path: meta_tmp.display().to_string(),
            message: e.to_string(),
        })?;
        f.write_all(&serialized).map_err(|e| UpdateError::Io {
            path: meta_tmp.display().to_string(),
            message: e.to_string(),
        })?;
        f.sync_all().map_err(|e| UpdateError::Io {
            path: meta_tmp.display().to_string(),
            message: e.to_string(),
        })?;
    }
    fs::rename(&meta_tmp, &meta_path).map_err(|e| UpdateError::Io {
        path: meta_path.display().to_string(),
        message: e.to_string(),
    })?;

    Ok(meta)
}

/// Atomically restores `target_db_path` from a verified snapshot, clearing stale WAL/SHM sidecars.
pub fn restore_sqlite_snapshot(
    meta: &SqliteSnapshotMetadata,
    target_db_path: &Path,
) -> Result<(), UpdateError> {
    if !meta.snapshot_db_path.is_file() {
        return Err(UpdateError::RollbackFailed(format!(
            "snapshot db missing: {}",
            meta.snapshot_db_path.display()
        )));
    }
    let actual_sha = sha256_file(&meta.snapshot_db_path)?;
    if actual_sha != meta.snapshot_sha256 {
        return Err(UpdateError::RollbackFailed(format!(
            "snapshot sha256 mismatch: expected {}, got {actual_sha}",
            meta.snapshot_sha256
        )));
    }
    verify_sqlite_integrity(&meta.snapshot_db_path)?;

    let parent = target_db_path.parent().ok_or_else(|| {
        UpdateError::RollbackFailed(format!(
            "target db path has no parent: {}",
            target_db_path.display()
        ))
    })?;
    fs::create_dir_all(parent).map_err(|e| UpdateError::Io {
        path: parent.display().to_string(),
        message: e.to_string(),
    })?;

    // Remove stale WAL/SHM before replacing main database file so old WAL frames cannot replay.
    for suffix in ["-wal", "-shm"] {
        let sidecar = PathBuf::from(format!("{}{suffix}", target_db_path.display()));
        if sidecar.exists() {
            fs::remove_file(&sidecar).map_err(|e| UpdateError::Io {
                path: sidecar.display().to_string(),
                message: e.to_string(),
            })?;
        }
    }

    let tmp_restore = parent.join(format!(".state.db.restore.{}", Uuid::new_v4().simple()));
    fs::copy(&meta.snapshot_db_path, &tmp_restore).map_err(|e| UpdateError::Io {
        path: tmp_restore.display().to_string(),
        message: e.to_string(),
    })?;
    {
        let f = OpenOptions::new()
            .write(true)
            .open(&tmp_restore)
            .map_err(|e| {
                let _ = fs::remove_file(&tmp_restore);
                UpdateError::Io {
                    path: tmp_restore.display().to_string(),
                    message: e.to_string(),
                }
            })?;
        f.sync_all().map_err(|e| {
            let _ = fs::remove_file(&tmp_restore);
            UpdateError::Io {
                path: tmp_restore.display().to_string(),
                message: e.to_string(),
            }
        })?;
    }
    let tmp_sha = sha256_file(&tmp_restore)?;
    if tmp_sha != meta.snapshot_sha256 {
        let _ = fs::remove_file(&tmp_restore);
        return Err(UpdateError::RollbackFailed(
            "restored temp file sha256 mismatch".into(),
        ));
    }

    fs::rename(&tmp_restore, target_db_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_restore);
        UpdateError::Io {
            path: target_db_path.display().to_string(),
            message: e.to_string(),
        }
    })?;
    verify_sqlite_integrity(target_db_path)?;
    // A read-only open on a WAL-mode database may recreate an empty -wal/-shm pair on close;
    // remove them when -wal is empty so the restored database has no leftover sidecars.
    let wal_sidecar = PathBuf::from(format!("{}-wal", target_db_path.display()));
    let shm_sidecar = PathBuf::from(format!("{}-shm", target_db_path.display()));
    let wal_is_empty_or_missing = match fs::metadata(&wal_sidecar) {
        Ok(m) => m.len() == 0,
        Err(_) => true,
    };
    if wal_is_empty_or_missing {
        if wal_sidecar.exists() {
            let _ = fs::remove_file(&wal_sidecar);
        }
        if shm_sidecar.exists() {
            let _ = fs::remove_file(&shm_sidecar);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn p1_62_restore_sqlite_snapshot_syncs_replaces_and_clears_wal_shm() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("state.db");
        let snap_dir = tmp.path().join("snapshot");

        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "PRAGMA journal_mode = WAL;
                 CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                 INSERT INTO schema_meta (key, value) VALUES ('schema_version', '1');
                 CREATE TABLE items (id TEXT PRIMARY KEY, val TEXT NOT NULL);
                 INSERT INTO items (id, val) VALUES ('k1', 'original');",
            )
            .unwrap();
        }

        let meta = create_consistent_sqlite_snapshot(
            &db_path,
            &snap_dir,
            "0.1.0",
            None,
            SnapshotFault::None,
        )
        .unwrap();

        // Mutate the live DB and leave stale WAL/SHM sidecars behind before restoring.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "UPDATE schema_meta SET value = '2' WHERE key = 'schema_version';
                 DELETE FROM items WHERE id = 'k1';
                 INSERT INTO items (id, val) VALUES ('k2', 'mutated');",
            )
            .unwrap();
        }
        let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
        let shm_path = PathBuf::from(format!("{}-shm", db_path.display()));
        fs::write(&wal_path, b"stale-wal-frames").unwrap();
        fs::write(&shm_path, b"stale-shm-index").unwrap();
        assert!(wal_path.is_file());
        assert!(shm_path.is_file());
        assert_ne!(sha256_file(&db_path).unwrap(), meta.snapshot_sha256);

        restore_sqlite_snapshot(&meta, &db_path).unwrap();

        assert_eq!(sha256_file(&db_path).unwrap(), meta.snapshot_sha256);
        assert!(!wal_path.exists(), "stale -wal sidecar must be removed");
        assert!(!shm_path.exists(), "stale -shm sidecar must be removed");
        assert_eq!(verify_sqlite_integrity(&db_path).unwrap(), "ok");

        let conn = Connection::open(&db_path).unwrap();
        let schema_ver: String = conn
            .query_row(
                "SELECT value FROM schema_meta WHERE key = 'schema_version'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(schema_ver, "1");
        let val: String = conn
            .query_row("SELECT val FROM items WHERE id = 'k1'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(val, "original");
        let mutated_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM items WHERE id = 'k2'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(mutated_count, 0);
    }
}
