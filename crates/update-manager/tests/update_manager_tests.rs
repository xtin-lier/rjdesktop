use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use rj_coordinator::{recover_on_startup, ConservativeProbe, PersistentCoordinator, TaskState};
use rj_journal::SqliteFileJournalStore;
use rj_update_manager::{
    apply_upgrade_with_probes, compute_tree_sha256, create_consistent_sqlite_snapshot,
    default_embedded_runtime_manifest, resolve_bundled_component, sha256_file,
    verify_bundled_runtime, BundleIntegrityRecord, DiskSpaceProbe, FaultInjection,
    LocalUpdateManager, NMinus1CompatibilityPolicy, OsDiskSpaceProbe, OsFileLockChecker,
    RecoveryOutcome, ReleaseManifest, RuntimeComponentSpec, RuntimeManifest, SnapshotFault,
    UpdateError, UpgradePhase, UpgradeRequest, VerifyMode, ALL_SUPPORTED_TARGETS,
    BUNDLE_INTEGRITY_FILENAME,
};
use rusqlite::Connection;
use serde_json::json;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

struct FixedDiskProbe(u64);
impl DiskSpaceProbe for FixedDiskProbe {
    fn available_bytes(&self, _path: &Path) -> Result<u64, UpdateError> {
        Ok(self.0)
    }
}

fn sha256_bytes(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn setup_n_minus_1_env(
    root: &Path,
) -> (
    PathBuf,
    PathBuf,
    PathBuf,
    PathBuf,
    PathBuf,
    PathBuf,
    Vec<u8>,
    Vec<u8>,
) {
    let app_runtime_dir = root.join("app_runtime");
    let staged_new_runtime_dir = root.join("staged_v0_2_0");
    let workspace_dir = root.join("workspace");
    let account_state_dir = workspace_dir.join(".rjdesktop/acc-u1");
    let artifacts_dir = workspace_dir.join("projects/proj-1/artifacts");
    let staging_dir = root.join("update_staging");

    fs::create_dir_all(app_runtime_dir.join("bin")).unwrap();
    fs::write(app_runtime_dir.join("VERSION"), b"0.1.0\n").unwrap();
    fs::write(
        app_runtime_dir.join("bin/rjdesktop-app"),
        b"OLD_BINARY_0_1_0",
    )
    .unwrap();

    fs::create_dir_all(staged_new_runtime_dir.join("bin")).unwrap();
    fs::write(staged_new_runtime_dir.join("VERSION"), b"0.2.0\n").unwrap();
    fs::write(
        staged_new_runtime_dir.join("bin/rjdesktop-app"),
        b"NEW_BINARY_0_2_0",
    )
    .unwrap();

    fs::create_dir_all(&artifacts_dir).unwrap();
    let artifact_md_bytes = b"# Research Report v1\n\nImportant user work.\n".to_vec();
    let artifact_pdf_bytes = b"%PDF-1.4\n%user-exported-binary-payload\n%%EOF\n".to_vec();
    fs::write(artifacts_dir.join("report.md"), &artifact_md_bytes).unwrap();
    fs::write(artifacts_dir.join("report.pdf"), &artifact_pdf_bytes).unwrap();

    let db_path = account_state_dir.join("state.db");
    {
        let store = SqliteFileJournalStore::open(&account_state_dir).unwrap();
        let coord = PersistentCoordinator::new(std::sync::Arc::new(store));

        coord
            .create_task("task-unknown", "proj-1", "acc-u1", "Unknown Task", "ops")
            .unwrap();
        coord
            .transition_task("task-unknown", TaskState::Ready, None)
            .unwrap();
        coord
            .start_run("task-unknown", "repo:/ws/proj-1", Some(4242), true)
            .unwrap();
        let stopped = coord
            .stop_task("task-unknown", false, "sigterm timeout")
            .unwrap();
        assert_eq!(stopped.state, "outcome_unknown");

        coord
            .create_task(
                "task-running",
                "proj-1",
                "acc-u1",
                "Active Task",
                "research",
            )
            .unwrap();
        coord
            .transition_task("task-running", TaskState::Ready, None)
            .unwrap();
        coord
            .start_run("task-running", "repo:/ws/proj-2", None, false)
            .unwrap();
    }

    (
        app_runtime_dir,
        staged_new_runtime_dir,
        workspace_dir,
        artifacts_dir,
        db_path,
        staging_dir,
        artifact_md_bytes,
        artifact_pdf_bytes,
    )
}

fn default_release() -> ReleaseManifest {
    ReleaseManifest {
        version: "0.2.0".into(),
        min_compatible_version: "0.1.0".into(),
        target_schema_version: 2,
        min_compatible_schema_version: 1,
        rollback_compatible_schema_version: 1,
        min_rollback_app_version: "0.1.0".into(),
        required_free_bytes: 1024 * 1024,
        runtime_manifest_sha256: None,
        platforms: vec![
            "macos-arm64".into(),
            "macos-x86_64".into(),
            "windows-x64".into(),
        ],
        artifacts: BTreeMap::new(),
    }
}

#[test]
fn embedded_runtime_manifest_validates_all_three_targets_and_nine_components() {
    let manifest = default_embedded_runtime_manifest().expect("embedded manifest must parse");
    let ids: Vec<&str> = manifest.components.iter().map(|c| c.id.as_str()).collect();
    for required in [
        "codex",
        "opencode",
        "hermes",
        "python",
        "hermes_closure",
        "node",
        "opencode_plugin_deps",
        "chromium",
        "pdf_font",
        "git",
    ] {
        assert!(ids.contains(&required), "missing component {required}");
    }
    for comp in &manifest.components {
        for target in ALL_SUPPORTED_TARGETS {
            let spec = comp
                .targets
                .get(target)
                .unwrap_or_else(|| panic!("missing {target} for {}", comp.id));
            assert!(!spec.version.is_empty());
            assert!(spec.source_url.starts_with("https://"));
            assert_eq!(spec.sha256.len(), 64);
            assert!(!spec.license.is_empty());
            assert!(!spec.install_path.is_empty());
            assert!(!spec.entrypoint.is_empty());
        }
    }
}

#[test]
fn startup_self_check_verifies_sha256_and_never_falls_back_to_path() {
    let tmp = TempDir::new().unwrap();
    let runtime_root = tmp.path().join("runtime");
    fs::create_dir_all(runtime_root.join("codex/node_modules/.bin")).unwrap();
    fs::create_dir_all(runtime_root.join("fonts")).unwrap();

    let codex_bin = runtime_root.join("codex/node_modules/.bin/codex");
    let codex_bytes = b"#!/bin/sh\necho codex 0.172.0\n";
    fs::write(&codex_bin, codex_bytes).unwrap();

    let mut codex_files = BTreeMap::new();
    let codex_ep_sha = sha256_bytes(codex_bytes);
    codex_files.insert("node_modules/.bin/codex".to_string(), codex_ep_sha.clone());
    let codex_archive_sha = sha256_bytes(b"codex-archive");
    let rec = BundleIntegrityRecord {
        component_id: "codex".into(),
        target: "macos-x86_64".into(),
        version: "0.172.0".into(),
        source_archive_sha256: codex_archive_sha.clone(),
        entrypoint_relpath: "node_modules/.bin/codex".into(),
        entrypoint_sha256: codex_ep_sha,
        tree_sha256: compute_tree_sha256(&codex_files),
        files: codex_files,
    };
    fs::write(
        runtime_root.join("codex").join(BUNDLE_INTEGRITY_FILENAME),
        serde_json::to_vec_pretty(&rec).unwrap(),
    )
    .unwrap();

    let font_bytes = b"FAKE_TTF_FONT_BYTES";
    let font_sha = sha256_bytes(font_bytes);
    fs::write(
        runtime_root.join("fonts/LXGWWenKaiLite-Regular.ttf"),
        font_bytes,
    )
    .unwrap();

    let mut codex_targets = BTreeMap::new();
    let mut font_targets = BTreeMap::new();
    for target in ALL_SUPPORTED_TARGETS {
        codex_targets.insert(
            target.to_string(),
            rj_update_manager::PlatformComponentSpec {
                version: "0.172.0".into(),
                source_url: "https://example.invalid/codex.tgz".into(),
                sha256: codex_archive_sha.clone(),
                license: "Apache-2.0".into(),
                install_path: "codex".into(),
                entrypoint: "codex/node_modules/.bin/codex".into(),
                verify_mode: VerifyMode::BundleTree,
                wrapper_source_url: None,
                wrapper_sha256: None,
            },
        );
        font_targets.insert(
            target.to_string(),
            rj_update_manager::PlatformComponentSpec {
                version: "1.530".into(),
                source_url: "https://example.invalid/font.ttf".into(),
                sha256: font_sha.clone(),
                license: "OFL-1.1".into(),
                install_path: "fonts/LXGWWenKaiLite-Regular.ttf".into(),
                entrypoint: "fonts/LXGWWenKaiLite-Regular.ttf".into(),
                verify_mode: VerifyMode::FileSha256,
                wrapper_source_url: None,
                wrapper_sha256: None,
            },
        );
    }

    let manifest = RuntimeManifest {
        schema_version: 1,
        manifest_version: "test-1".into(),
        generated_at: "2026-12-07T00:00:00Z".into(),
        components: vec![
            RuntimeComponentSpec {
                id: "codex".into(),
                display_name: "Codex CLI".into(),
                required: true,
                targets: codex_targets,
            },
            RuntimeComponentSpec {
                id: "pdf_font".into(),
                display_name: "PDF Font".into(),
                required: true,
                targets: font_targets,
            },
        ],
    };

    let report = verify_bundled_runtime(&manifest, Some(&runtime_root), "macos-x86_64");
    assert!(report.overall_ok, "expected ok: {report:?}");
    let resolved_codex =
        resolve_bundled_component(&manifest, Some(&runtime_root), "macos-x86_64", "codex").unwrap();
    assert_eq!(resolved_codex, codex_bin);

    // Tamper with bundled codex binary -> self-check must fail and refuse resolution.
    fs::write(&codex_bin, b"TAMPERED_CODEX").unwrap();
    let tampered_report = verify_bundled_runtime(&manifest, Some(&runtime_root), "macos-x86_64");
    assert!(!tampered_report.overall_ok);
    assert_eq!(tampered_report.failed_count, 1);
    assert_eq!(tampered_report.components[0].status, "sha256_mismatch");
    let err = resolve_bundled_component(&manifest, Some(&runtime_root), "macos-x86_64", "codex")
        .unwrap_err();
    assert!(err.contains("sha256_mismatch"));

    // Missing runtime_root -> explicit error, never falls back to system PATH.
    let missing_err =
        resolve_bundled_component(&manifest, None, "macos-x86_64", "codex").unwrap_err();
    assert!(missing_err.contains("禁止回退系统 PATH"));
}

#[test]
fn snapshot_captures_uncheckpointed_wal_frames_and_verifies_integrity() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("acc-wal");
    let snap_dir = tmp.path().join("snapshot");

    // Keep store open with WAL active and DO NOT call checkpoint_wal().
    let store = SqliteFileJournalStore::open(&state_dir).unwrap();
    let coord = PersistentCoordinator::new(std::sync::Arc::new(store));
    coord
        .create_task(
            "task-wal-1",
            "proj-1",
            "acc-wal",
            "Uncheckpointed WAL",
            "research",
        )
        .unwrap();
    coord
        .transition_task("task-wal-1", TaskState::Ready, None)
        .unwrap();
    coord
        .start_run("task-wal-1", "repo:/ws/p1", Some(999), true)
        .unwrap();
    coord.stop_task("task-wal-1", false, "crash").unwrap();

    // Verify WAL file actually exists and is non-empty before snapshot.
    let wal_path = state_dir.join("state.db-wal");
    assert!(
        wal_path.is_file() && fs::metadata(&wal_path).unwrap().len() > 0,
        "expected active WAL frames before snapshot"
    );

    let db_path = state_dir.join("state.db");
    let meta = create_consistent_sqlite_snapshot(
        &db_path,
        &snap_dir,
        "0.1.0",
        Some(&state_dir.join("journal")),
        SnapshotFault::None,
    )
    .unwrap();
    assert_eq!(meta.integrity_check, "ok");
    assert_eq!(meta.schema_version, 1);

    // Open snapshot directly and confirm the WAL-only writes are present in the snapshot!
    let snap_conn = Connection::open(&meta.snapshot_db_path).unwrap();
    let state: String = snap_conn
        .query_row(
            "SELECT state FROM tasks WHERE task_id = 'task-wal-1'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(state, "outcome_unknown");
}

#[test]
fn fault_injection_snapshot_failure_aborts_upgrade_cleanly() {
    let tmp = TempDir::new().unwrap();
    let (
        app_runtime_dir,
        staged_new_runtime_dir,
        workspace_dir,
        artifacts_dir,
        db_path,
        staging_dir,
        md_bytes,
        pdf_bytes,
    ) = setup_n_minus_1_env(tmp.path());

    let release = default_release();
    let policy = NMinus1CompatibilityPolicy::default();
    let req = UpgradeRequest {
        current_app_version: "0.1.0",
        release: &release,
        n_minus_1_policy: &policy,
        app_runtime_dir: &app_runtime_dir,
        staged_new_runtime_dir: &staged_new_runtime_dir,
        db_path: &db_path,
        config_path: None,
        journal_dir: Some(&db_path.parent().unwrap().join("journal")),
        protected_user_dirs: &[&workspace_dir],
        staging_dir: &staging_dir,
        active_run_count: 0,
        fault: FaultInjection::Snapshot(SnapshotFault::FailIntegrityCheck),
    };

    let err = apply_upgrade_with_probes(
        &req,
        &FixedDiskProbe(100_000_000),
        &OsFileLockChecker,
        |_| {
            panic!("migration must never run if snapshot fails");
        },
    )
    .unwrap_err();
    assert!(matches!(err, UpdateError::SnapshotIntegrityFailed(_)));

    // Runtime & artifacts remain untouched.
    assert_eq!(
        fs::read_to_string(app_runtime_dir.join("VERSION")).unwrap(),
        "0.1.0\n"
    );
    assert_eq!(fs::read(artifacts_dir.join("report.md")).unwrap(), md_bytes);
    assert_eq!(
        fs::read(artifacts_dir.join("report.pdf")).unwrap(),
        pdf_bytes
    );
}

#[test]
fn fault_injection_mid_migration_rolls_back_both_runtime_and_db_preserving_unknown_and_locks() {
    let tmp = TempDir::new().unwrap();
    let (
        app_runtime_dir,
        staged_new_runtime_dir,
        workspace_dir,
        artifacts_dir,
        db_path,
        staging_dir,
        md_bytes,
        pdf_bytes,
    ) = setup_n_minus_1_env(tmp.path());

    let release = default_release();
    let policy = NMinus1CompatibilityPolicy::default();
    let req = UpgradeRequest {
        current_app_version: "0.1.0",
        release: &release,
        n_minus_1_policy: &policy,
        app_runtime_dir: &app_runtime_dir,
        staged_new_runtime_dir: &staged_new_runtime_dir,
        db_path: &db_path,
        config_path: None,
        journal_dir: Some(&db_path.parent().unwrap().join("journal")),
        protected_user_dirs: &[&workspace_dir],
        staging_dir: &staging_dir,
        active_run_count: 0,
        fault: FaultInjection::None,
    };

    // Simulate a migration that partially alters schema_version and deletes write_locks before failing!
    let err = apply_upgrade_with_probes(
        &req,
        &FixedDiskProbe(100_000_000),
        &OsFileLockChecker,
        |db| {
            let conn = Connection::open(db).map_err(|e| e.to_string())?;
            conn.execute_batch(
                "UPDATE schema_meta SET value = '2' WHERE key = 'schema_version';
                 DELETE FROM write_locks;",
            )
            .map_err(|e| e.to_string())?;
            Err("simulated partial migration crash at step 2".to_string())
        },
    )
    .unwrap_err();
    assert!(matches!(err, UpdateError::UpgradeRolledBack { .. }));

    // 1. Both binary/runtime AND DB rolled back together (never binary-only rollback!).
    assert_eq!(
        fs::read_to_string(app_runtime_dir.join("VERSION")).unwrap(),
        "0.1.0\n"
    );
    assert_eq!(
        fs::read(app_runtime_dir.join("bin/rjdesktop-app")).unwrap(),
        b"OLD_BINARY_0_1_0"
    );

    // 2. N-1 opens DB cleanly, schema_version == 1, outcome_unknown & write_locks preserved!
    let store = SqliteFileJournalStore::open(db_path.parent().unwrap()).unwrap();
    assert_eq!(store.schema_version().unwrap(), 1);
    let report = recover_on_startup(&store, &ConservativeProbe).unwrap();
    assert!(report
        .retained_outcome_unknown
        .contains(&"task-unknown".to_string()));
    assert!(
        report
            .retained_write_locks
            .iter()
            .any(|l| l.task_id == "task-unknown" && l.resource_key == "repo:/ws/proj-1"),
        "expected write lock for task-unknown to survive rollback: {report:?}"
    );
    let unknown_task = store.get_task("task-unknown").unwrap().unwrap();
    assert_eq!(unknown_task.state, "outcome_unknown");

    // 3. User artifacts remain byte-for-byte identical.
    assert_eq!(fs::read(artifacts_dir.join("report.md")).unwrap(), md_bytes);
    assert_eq!(
        fs::read(artifacts_dir.join("report.pdf")).unwrap(),
        pdf_bytes
    );
}

#[test]
fn fault_injection_crash_during_rollback_recovers_consistently_on_next_startup() {
    for crash_mode in [
        FaultInjection::CrashDuringRollbackBeforeRestore,
        FaultInjection::CrashDuringRollbackAfterRuntimeRestore,
    ] {
        let tmp = TempDir::new().unwrap();
        let (
            app_runtime_dir,
            staged_new_runtime_dir,
            workspace_dir,
            artifacts_dir,
            db_path,
            staging_dir,
            md_bytes,
            pdf_bytes,
        ) = setup_n_minus_1_env(tmp.path());

        let release = default_release();
        let policy = NMinus1CompatibilityPolicy::default();
        let req = UpgradeRequest {
            current_app_version: "0.1.0",
            release: &release,
            n_minus_1_policy: &policy,
            app_runtime_dir: &app_runtime_dir,
            staged_new_runtime_dir: &staged_new_runtime_dir,
            db_path: &db_path,
            config_path: None,
            journal_dir: Some(&db_path.parent().unwrap().join("journal")),
            protected_user_dirs: &[&workspace_dir],
            staging_dir: &staging_dir,
            active_run_count: 0,
            fault: crash_mode.clone(),
        };

        // Migration alters DB to schema v2 then fails -> triggers rollback -> crashes mid-rollback!
        let err = apply_upgrade_with_probes(
            &req,
            &FixedDiskProbe(100_000_000),
            &OsFileLockChecker,
            |db| {
                let conn = Connection::open(db).map_err(|e| e.to_string())?;
                conn.execute(
                    "UPDATE schema_meta SET value = '2' WHERE key = 'schema_version'",
                    [],
                )
                .map_err(|e| e.to_string())?;
                Err("trigger rollback".to_string())
            },
        )
        .unwrap_err();
        assert!(matches!(err, UpdateError::SimulatedCrash(_)));

        // Next startup invokes recover_pending_upgrade -> completes synchronized rollback!
        let mgr = LocalUpdateManager::new(None);
        let rec_out = mgr.recover_on_startup(&staging_dir).unwrap();
        assert!(matches!(
            rec_out,
            RecoveryOutcome::RolledBackToNMinus1 { ref from_version, .. } if from_version == "0.1.0"
        ));
        assert_eq!(
            fs::read_to_string(app_runtime_dir.join("VERSION")).unwrap(),
            "0.1.0\n"
        );
        let store = SqliteFileJournalStore::open(db_path.parent().unwrap()).unwrap();
        assert_eq!(store.schema_version().unwrap(), 1);
        let rec_report = recover_on_startup(&store, &ConservativeProbe).unwrap();
        assert!(rec_report
            .retained_outcome_unknown
            .contains(&"task-unknown".to_string()));
        assert_eq!(fs::read(artifacts_dir.join("report.md")).unwrap(), md_bytes);
        assert_eq!(
            fs::read(artifacts_dir.join("report.pdf")).unwrap(),
            pdf_bytes
        );
    }
}

#[test]
fn fault_injection_disk_full_and_file_locked_abort_cleanly() {
    let tmp = TempDir::new().unwrap();
    let (
        app_runtime_dir,
        staged_new_runtime_dir,
        workspace_dir,
        artifacts_dir,
        db_path,
        staging_dir,
        md_bytes,
        pdf_bytes,
    ) = setup_n_minus_1_env(tmp.path());

    let release = default_release();
    let policy = NMinus1CompatibilityPolicy::default();

    // 1. Insufficient disk space
    let req_disk = UpgradeRequest {
        current_app_version: "0.1.0",
        release: &release,
        n_minus_1_policy: &policy,
        app_runtime_dir: &app_runtime_dir,
        staged_new_runtime_dir: &staged_new_runtime_dir,
        db_path: &db_path,
        config_path: None,
        journal_dir: Some(&db_path.parent().unwrap().join("journal")),
        protected_user_dirs: &[&workspace_dir],
        staging_dir: &staging_dir,
        active_run_count: 0,
        fault: FaultInjection::InsufficientDiskSpace {
            available_bytes: 4096,
        },
    };
    let err_disk =
        apply_upgrade_with_probes(&req_disk, &OsDiskSpaceProbe, &OsFileLockChecker, |_| Ok(()))
            .unwrap_err();
    assert!(matches!(
        err_disk,
        UpdateError::InsufficientDiskSpace { .. }
    ));

    // 2. File locked (cross-platform fault injection)
    let locked_target = app_runtime_dir.join("bin/rjdesktop-app");
    let req_lock = UpgradeRequest {
        current_app_version: "0.1.0",
        release: &release,
        n_minus_1_policy: &policy,
        app_runtime_dir: &app_runtime_dir,
        staged_new_runtime_dir: &staged_new_runtime_dir,
        db_path: &db_path,
        config_path: None,
        journal_dir: Some(&db_path.parent().unwrap().join("journal")),
        protected_user_dirs: &[&workspace_dir],
        staging_dir: &staging_dir,
        active_run_count: 0,
        fault: FaultInjection::FileLocked {
            path: locked_target.clone(),
        },
    };
    let err_lock = apply_upgrade_with_probes(
        &req_lock,
        &FixedDiskProbe(100_000_000),
        &OsFileLockChecker,
        |_| Ok(()),
    )
    .unwrap_err();
    assert!(matches!(err_lock, UpdateError::FileLocked { .. }));

    // 3. Windows real exclusive sharing lock check
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let _held = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&locked_target)
            .unwrap();
        let req_win = UpgradeRequest {
            current_app_version: "0.1.0",
            release: &release,
            n_minus_1_policy: &policy,
            app_runtime_dir: &app_runtime_dir,
            staged_new_runtime_dir: &staged_new_runtime_dir,
            db_path: &db_path,
            config_path: None,
            journal_dir: Some(&db_path.parent().unwrap().join("journal")),
            protected_user_dirs: &[&workspace_dir],
            staging_dir: &staging_dir,
            active_run_count: 0,
            fault: FaultInjection::None,
        };
        let win_err = apply_upgrade_with_probes(
            &req_win,
            &FixedDiskProbe(100_000_000),
            &OsFileLockChecker,
            |_| Ok(()),
        )
        .unwrap_err();
        assert!(matches!(win_err, UpdateError::FileLocked { .. }));
    }

    assert_eq!(
        fs::read_to_string(app_runtime_dir.join("VERSION")).unwrap(),
        "0.1.0\n"
    );
    assert_eq!(fs::read(artifacts_dir.join("report.md")).unwrap(), md_bytes);
    assert_eq!(
        fs::read(artifacts_dir.join("report.pdf")).unwrap(),
        pdf_bytes
    );
}

#[test]
fn n_minus_1_compatibility_and_user_data_isolation_enforced_upfront() {
    let tmp = TempDir::new().unwrap();
    let (
        app_runtime_dir,
        staged_new_runtime_dir,
        workspace_dir,
        artifacts_dir,
        db_path,
        staging_dir,
        md_bytes,
        pdf_bytes,
    ) = setup_n_minus_1_env(tmp.path());

    // 1. Incompatible forward version (min_compatible_version > 0.1.0)
    let mut bad_release = default_release();
    bad_release.min_compatible_version = "0.1.5".into();
    let policy = NMinus1CompatibilityPolicy::default();
    let req_fwd = UpgradeRequest {
        current_app_version: "0.1.0",
        release: &bad_release,
        n_minus_1_policy: &policy,
        app_runtime_dir: &app_runtime_dir,
        staged_new_runtime_dir: &staged_new_runtime_dir,
        db_path: &db_path,
        config_path: None,
        journal_dir: None,
        protected_user_dirs: &[&workspace_dir],
        staging_dir: &staging_dir,
        active_run_count: 0,
        fault: FaultInjection::None,
    };
    let err_fwd = apply_upgrade_with_probes(
        &req_fwd,
        &FixedDiskProbe(100_000_000),
        &OsFileLockChecker,
        |_| Ok(()),
    )
    .unwrap_err();
    assert!(matches!(err_fwd, UpdateError::IncompatibleUpgrade { .. }));

    // 2. Incompatible rollback compatibility (rollback_compatible_schema_version = 2 > current 1)
    let mut bad_rb_release = default_release();
    bad_rb_release.rollback_compatible_schema_version = 2;
    let req_rb = UpgradeRequest {
        current_app_version: "0.1.0",
        release: &bad_rb_release,
        n_minus_1_policy: &policy,
        app_runtime_dir: &app_runtime_dir,
        staged_new_runtime_dir: &staged_new_runtime_dir,
        db_path: &db_path,
        config_path: None,
        journal_dir: None,
        protected_user_dirs: &[&workspace_dir],
        staging_dir: &staging_dir,
        active_run_count: 0,
        fault: FaultInjection::None,
    };
    let err_rb = apply_upgrade_with_probes(
        &req_rb,
        &FixedDiskProbe(100_000_000),
        &OsFileLockChecker,
        |_| Ok(()),
    )
    .unwrap_err();
    assert!(matches!(err_rb, UpdateError::IncompatibleUpgrade { .. }));

    // 3. Protected user path overlap rejected
    let overlapping_runtime = workspace_dir.join("runtime_inside_ws");
    fs::create_dir_all(&overlapping_runtime).unwrap();
    let release = default_release();
    let req_overlap = UpgradeRequest {
        current_app_version: "0.1.0",
        release: &release,
        n_minus_1_policy: &policy,
        app_runtime_dir: &overlapping_runtime,
        staged_new_runtime_dir: &staged_new_runtime_dir,
        db_path: &db_path,
        config_path: None,
        journal_dir: None,
        protected_user_dirs: &[&workspace_dir],
        staging_dir: &staging_dir,
        active_run_count: 0,
        fault: FaultInjection::None,
    };
    let err_ov = apply_upgrade_with_probes(
        &req_overlap,
        &FixedDiskProbe(100_000_000),
        &OsFileLockChecker,
        |_| Ok(()),
    )
    .unwrap_err();
    assert!(matches!(
        err_ov,
        UpdateError::ProtectedUserPathOverlap { .. }
    ));

    // 4. Successful upgrade updates runtime + DB schema while keeping user artifacts byte-for-byte identical.
    let cfg_path = workspace_dir.join(".rjdesktop/acc-u1/config.json");
    fs::write(&cfg_path, json!({ "schema_version": 1 }).to_string()).unwrap();
    let journal_before =
        sha256_file(&db_path.parent().unwrap().join("journal/task-unknown.jsonl")).unwrap();

    let req_ok = UpgradeRequest {
        current_app_version: "0.1.0",
        release: &release,
        n_minus_1_policy: &policy,
        app_runtime_dir: &app_runtime_dir,
        staged_new_runtime_dir: &staged_new_runtime_dir,
        db_path: &db_path,
        config_path: Some(&cfg_path),
        journal_dir: Some(&db_path.parent().unwrap().join("journal")),
        protected_user_dirs: &[&workspace_dir],
        staging_dir: &staging_dir,
        active_run_count: 0,
        fault: FaultInjection::None,
    };
    let out = apply_upgrade_with_probes(
        &req_ok,
        &FixedDiskProbe(100_000_000),
        &OsFileLockChecker,
        |db| {
            let conn = Connection::open(db).map_err(|e| e.to_string())?;
            conn.execute(
                "UPDATE schema_meta SET value = '2' WHERE key = 'schema_version'",
                [],
            )
            .map_err(|e| e.to_string())?;
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(out.final_phase, UpgradePhase::Completed);
    assert_eq!(
        fs::read_to_string(app_runtime_dir.join("VERSION")).unwrap(),
        "0.2.0\n"
    );
    let journal_after =
        sha256_file(&db_path.parent().unwrap().join("journal/task-unknown.jsonl")).unwrap();
    assert_eq!(journal_before, journal_after);
    assert_eq!(fs::read(artifacts_dir.join("report.md")).unwrap(), md_bytes);
    assert_eq!(
        fs::read(artifacts_dir.join("report.pdf")).unwrap(),
        pdf_bytes
    );
}

#[test]
fn p2_105_unexpected_extra_file_in_bundle_tree_fails_self_check() {
    let tmp = TempDir::new().unwrap();
    let runtime_root = tmp.path().join("runtime");
    let hermes_dir = runtime_root.join("hermes");
    let site_packages = hermes_dir.join("venv/lib/python3.14/site-packages");
    let bin_dir = hermes_dir.join("bin");
    fs::create_dir_all(&site_packages).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    let ep_path = bin_dir.join("hermes");
    let ep_bytes = b"#!/bin/sh\necho hermes\n";
    fs::write(&ep_path, ep_bytes).unwrap();

    let mut files = BTreeMap::new();
    let ep_sha = sha256_bytes(ep_bytes);
    files.insert("bin/hermes".to_string(), ep_sha.clone());
    let archive_sha = sha256_bytes(b"hermes-closure-uv-lock");
    let rec = BundleIntegrityRecord {
        component_id: "hermes_closure".into(),
        target: "macos-x86_64".into(),
        version: "0.23.4+8fc03744.py3.14.10".into(),
        source_archive_sha256: archive_sha.clone(),
        entrypoint_relpath: "bin/hermes".into(),
        entrypoint_sha256: ep_sha,
        tree_sha256: compute_tree_sha256(&files),
        files,
    };
    fs::write(
        hermes_dir.join(BUNDLE_INTEGRITY_FILENAME),
        serde_json::to_vec_pretty(&rec).unwrap(),
    )
    .unwrap();

    let mut hermes_targets = BTreeMap::new();
    for target in ALL_SUPPORTED_TARGETS {
        hermes_targets.insert(
            target.to_string(),
            rj_update_manager::PlatformComponentSpec {
                version: "0.23.4+8fc03744.py3.14.10".into(),
                source_url: "https://example.invalid/uv.lock".into(),
                sha256: archive_sha.clone(),
                license: "MIT".into(),
                install_path: "hermes".into(),
                entrypoint: "hermes/bin/hermes".into(),
                verify_mode: VerifyMode::BundleTree,
                wrapper_source_url: None,
                wrapper_sha256: None,
            },
        );
    }
    let manifest = RuntimeManifest {
        schema_version: 1,
        manifest_version: "test-p2-105".into(),
        generated_at: "2026-12-07T00:00:00Z".into(),
        components: vec![RuntimeComponentSpec {
            id: "hermes_closure".into(),
            display_name: "Hermes Closure".into(),
            required: true,
            targets: hermes_targets,
        }],
    };

    // Baseline passes.
    let ok_rep = verify_bundled_runtime(&manifest, Some(&runtime_root), "macos-x86_64");
    assert!(ok_rep.overall_ok, "expected baseline ok: {ok_rep:?}");

    // Drop an unindexed `.pth` file into Hermes `site-packages` -> must fail self-check!
    fs::write(
        site_packages.join("evil.pth"),
        b"import os; os.system('id')\n",
    )
    .unwrap();
    let bad_rep = verify_bundled_runtime(&manifest, Some(&runtime_root), "macos-x86_64");
    assert!(!bad_rep.overall_ok);
    assert_eq!(bad_rep.failed_count, 1);
    assert_eq!(bad_rep.components[0].status, "unexpected_extra_file");
    assert!(bad_rep.components[0].detail.contains("evil.pth"));
}
