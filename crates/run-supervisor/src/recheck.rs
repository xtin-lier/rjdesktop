use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::future::Future;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::UNIX_EPOCH;

use rj_model_broker::{ModelBroker, PreInferenceContext, PreInferenceHook};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::SupervisorError;
use crate::supervisor::RunSupervisor;

/// Fail-closed traversal limits for recursive controlled-point fingerprinting.
pub const MAX_RECHECK_DEPTH: usize = 32;
pub const MAX_RECHECK_FILES: usize = 4096;
pub const MAX_RECHECK_BYTES: u64 = 32 * 1024 * 1024;

/// Forbidden config/hook file or directory names monitored across worktree, cwd->project->workspace
/// ancestor chain, and isolated HOME/XDG_CONFIG_HOME (03 §2, C1 Assessment §2).
pub const FORBIDDEN_CONFIG_NAMES: &[&str] = &[
    "AGENTS.md",
    "AGENTS.override.md",
    ".codex",
    ".opencode",
    "opencode.json",
    "opencode.jsonc",
    ".claude",
    "CLAUDE.md",
    ".mcp.json",
    ".agents",
    ".hermes",
    ".antigravity-cli",
    ".gemini",
];

/// Additional XDG_CONFIG_HOME / ~/.config subdirectories monitored per 03 §2.
pub const XDG_FORBIDDEN_CONFIG_NAMES: &[&str] = &["opencode", "gemini"];

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ControlledPointKind {
    PreInference,
    PreResumeOrRestart,
    PreIntegrate,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ControlledPointScope {
    pub worktree_path: Option<PathBuf>,
    pub cwd: PathBuf,
    pub project_root: Option<PathBuf>,
    pub workspace_root: Option<PathBuf>,
    pub isolated_home: PathBuf,
    pub xdg_config_home: Option<PathBuf>,
    pub cli_home: Option<PathBuf>,
    /// Runtime state subpaths under the Run's isolated CLI home (sessions, logs, databases,
    /// caches) that are excluded from recursive fingerprinting. Managed config files and CLI
    /// Homes themselves must NOT be placed here—managed config files are baselined at prepare
    /// time and any Run-time mutation is a violation.
    pub managed_allowlist_paths: BTreeSet<PathBuf>,
}

/// Runtime state subpaths under `CODEX_HOME` for Codex 0.172.0 (observed via real Run diff).
/// `config.toml`, `AGENTS.md`, `skills/` (including pre-warmed `skills/.system`), `plugins/`,
/// `agents/`, `hooks/`, `shell_snapshots/`, `tmp/` (with `arg0-*` strictly validated and
/// baselined at startup), and `.tmp/` (except the two lock files below) remain monitored.
pub fn codex_runtime_allowlist(codex_home: &Path) -> BTreeSet<PathBuf> {
    let mut set = BTreeSet::new();
    for rel in [
        "state_5.sqlite",
        "state_5.sqlite-wal",
        "state_5.sqlite-shm",
        "logs_2.sqlite",
        "logs_2.sqlite-wal",
        "logs_2.sqlite-shm",
        "memories_1.sqlite",
        "memories_1.sqlite-wal",
        "memories_1.sqlite-shm",
        "queue_1.sqlite",
        "queue_1.sqlite-wal",
        "queue_1.sqlite-shm",
        "goals_1.sqlite",
        "goals_1.sqlite-wal",
        "goals_1.sqlite-shm",
        "thread_history_1.sqlite",
        "thread_history_1.sqlite-wal",
        "thread_history_1.sqlite-shm",
        "thread-writer-locks",
        ".sandbox_migration",
        "installation_id",
        ".tmp/.staging.lock",
        ".tmp/plugins.sync.lock",
        "sessions",
    ] {
        set.insert(codex_home.join(rel));
    }
    set
}

/// Runtime state subpaths under `XDG_CONFIG_HOME/opencode` for OpenCode 1.19.6 (observed via
/// real Run diff). `opencode.json`, `plugins/`, `plugin/`, `skills/`, `agents/`, `commands/`
/// remain monitored.
pub fn opencode_runtime_allowlist(opencode_config_dir: &Path) -> BTreeSet<PathBuf> {
    let mut set = BTreeSet::new();
    set.insert(opencode_config_dir.join(".gitignore"));
    set
}

/// Runtime state subpaths under `HERMES_HOME` for Hermes v0.23.4 (observed via real Run diff).
/// `config.yaml`, `SOUL.md`, `skills/` (except `.bundled_manifest`), `plugins/`, `hooks/`,
/// `memories/`, `.skills_prompt_snapshot.json`, and `cron/jobs.json` (plus any cron job
/// definitions / `cron/scripts/`) remain monitored.
pub fn hermes_runtime_allowlist(hermes_home: &Path) -> BTreeSet<PathBuf> {
    let mut set = BTreeSet::new();
    for rel in [
        "cache",
        "sessions",
        "logs",
        "state",
        "runtime",
        "cron/.jobs.lock",
        "cron/.tick.lock",
        "cron/executions.db",
        "cron/executions.db-shm",
        "cron/executions.db-wal",
        "cron/ticker_heartbeat",
        "cron/ticker_last_success",
        "cron/output",
        "kanban",
        "backups",
        "pending_messages",
        "pairing",
        "platforms",
        "image_cache",
        "audio_cache",
        "state.db",
        "state.db-shm",
        "state.db-wal",
        "state.db.quarantine.lock",
        "state.db.fts_rebuild.lock",
        "kanban.db",
        "kanban.db-shm",
        "kanban.db-wal",
        "kanban.db.dispatch.lock",
        "kanban.db.init.lock",
        "projects.db",
        "auth.lock",
        "gateway.lock",
        "gateway.pid",
        "gateway.sock",
        "gateway.sock.path",
        "gateway_state.json",
        "gateway-starts.log",
        ".clean_shutdown",
        ".install_id.lock",
        ".mcp-discovery.lock",
        "gateway/lifecycle_notice_loop.json",
        "install_id",
        "channel_directory.json",
        "log_hash_salt",
        "skills/.bundled_manifest",
        "spawn-ledger.json",
        "spawn-ledger.json.lock",
    ] {
        set.insert(hermes_home.join(rel));
    }
    set
}

/// Per-file / per-entry snapshot kind for single-read `codex_home` verification (P1-07).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotEntryKind {
    Dir,
    Symlink { target: PathBuf },
    File { len: u64, sha256: [u8; 32] },
}

/// Single-read snapshot entry for `codex_home` (P1-07).
#[derive(Debug, Clone)]
pub struct CodexHomeSnapshotEntry {
    pub rel_path: PathBuf,
    pub kind: SnapshotEntryKind,
    /// Raw file bytes captured during the single read for small files under `tmp/` (e.g. `.bat`).
    pub bytes: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PathFingerprint {
    exists: bool,
    is_dir: bool,
    len: u64,
    mtime_nanos: u128,
    content_sha256: [u8; 32],
}

#[derive(Debug, Clone)]
struct RunBaseline {
    scope: ControlledPointScope,
    snapshots: BTreeMap<PathBuf, PathFingerprint>,
    /// Per-file baseline for `codex_home` synthesized from the single snapshot (P1-07).
    codex_home_entries: Option<BTreeMap<PathBuf, SnapshotEntryKind>>,
}

/// Per-run host-initiated turn gate state (P1-05).
#[derive(Debug, Clone, Default)]
struct HostTurnGateState {
    expected_thread_id: Option<String>,
    active_turn_id: Option<String>,
    pending_turn_since_ms: Option<i64>,
    awaiting_host_confirm: usize,
    early_completed_turn_ids: Vec<String>,
}

/// 03 §2 Controlled-Point Recheck monitor.
#[derive(Debug, Default)]
pub struct ControlledPointMonitor {
    baselines: RwLock<BTreeMap<String, RunBaseline>>,
    /// Per-run host-initiated turn gate: presence of `run_id` enables strict turn-bound gating (P1-05).
    host_turn_gates: RwLock<BTreeMap<String, HostTurnGateState>>,
}

impl ControlledPointMonitor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Enables or disables strict host-initiated turn gating for `run_id` (P1-05).
    /// When enabled, `ControlledPointPreInferenceHook` rejects any inference request that does not
    /// carry valid turn metadata matching a host-initiated turn.
    pub fn set_host_turn_gating(&self, run_id: &str, enabled: bool) {
        if let Ok(mut guard) = self.host_turn_gates.write() {
            if enabled {
                guard.entry(run_id.to_string()).or_default();
            } else {
                guard.remove(run_id);
            }
        }
    }

    /// Registers the expected `thread_id` for `run_id` after `thread/start` or `thread/resume`.
    pub fn set_host_thread_id(&self, run_id: &str, thread_id: &str) {
        if let Ok(mut guard) = self.host_turn_gates.write() {
            if let Some(slot) = guard.get_mut(run_id) {
                slot.expected_thread_id = Some(thread_id.to_string());
            }
        }
    }

    /// Marks the start of a host-initiated `turn/start` call at `sent_at_unix_ms`.
    /// If a turn is already active (appended input), preserves `active_turn_id`.
    pub fn begin_host_turn(&self, run_id: &str, sent_at_unix_ms: i64) {
        if let Ok(mut guard) = self.host_turn_gates.write() {
            if let Some(slot) = guard.get_mut(run_id) {
                slot.awaiting_host_confirm = slot.awaiting_host_confirm.saturating_add(1);
                if slot.active_turn_id.is_none() {
                    slot.pending_turn_since_ms = Some(sent_at_unix_ms);
                }
            }
        }
    }

    /// Binds the `turn_id` returned by `turn/start` to the gate.
    /// If an in-flight request already bound a different `turn_id`, returns an error (fail-closed).
    /// If `turn/completed` for `turn_id` already arrived before this confirmation ran, consumes the
    /// early completion marker without reviving a finished turn.
    pub fn confirm_host_turn_id(&self, run_id: &str, turn_id: &str) -> Result<(), SupervisorError> {
        let mut guard =
            self.host_turn_gates
                .write()
                .map_err(|_| SupervisorError::InvalidState {
                    run_id: run_id.into(),
                    reason: "host_turn_gates lock poisoned".into(),
                })?;
        if let Some(slot) = guard.get_mut(run_id) {
            slot.awaiting_host_confirm = slot.awaiting_host_confirm.saturating_sub(1);
            if let Some(existing) = &slot.active_turn_id {
                if existing != turn_id {
                    return Err(SupervisorError::ControlledPointViolation {
                        path: format!("run:{run_id}:turn_gate"),
                        reason: format!(
                            "turn/start returned turn_id '{turn_id}' which differs from active turn '{existing}'"
                        ),
                    });
                }
            } else if let Some(pos) = slot
                .early_completed_turn_ids
                .iter()
                .position(|completed| completed == turn_id)
            {
                slot.early_completed_turn_ids.remove(pos);
            } else {
                slot.active_turn_id = Some(turn_id.to_string());
            }
        }
        Ok(())
    }

    /// Resets the active turn gate on `turn/completed` (when `thread_id` and `turn_id` match)
    /// or unconditionally on cancel/EOF (`thread_id == None && turn_id == None`).
    pub fn complete_host_turn(&self, run_id: &str, thread_id: Option<&str>, turn_id: Option<&str>) {
        if let Ok(mut guard) = self.host_turn_gates.write() {
            if let Some(slot) = guard.get_mut(run_id) {
                let thread_matches = match (thread_id, slot.expected_thread_id.as_deref()) {
                    (None, _) => true,
                    (Some(tid), Some(exp)) => tid == exp,
                    (Some(_), None) => false,
                };
                let turn_matches = match (turn_id, slot.active_turn_id.as_deref()) {
                    (None, _) => true,
                    (Some(id), Some(act)) => id == act,
                    // If `active_turn_id` wasn't confirmed yet (race), only reset if we had a pending turn
                    // and `turn_id` is non-empty.
                    (Some(_), None) => slot.pending_turn_since_ms.is_some(),
                };
                if thread_matches && turn_matches {
                    if let Some(id) = turn_id {
                        if slot.awaiting_host_confirm > 0 {
                            slot.early_completed_turn_ids.push(id.to_string());
                        }
                    }
                    slot.active_turn_id = None;
                    slot.pending_turn_since_ms = None;
                }
            }
        }
    }

    /// Clears `pending_turn_since_ms` if the initial `turn/start` RPC failed before any turn became active.
    /// Does NOT clear an already-active turn (e.g. if an appended `turn/start` failed, P2-36).
    pub fn abort_pending_host_turn(&self, run_id: &str) {
        if let Ok(mut guard) = self.host_turn_gates.write() {
            if let Some(slot) = guard.get_mut(run_id) {
                slot.awaiting_host_confirm = slot.awaiting_host_confirm.saturating_sub(1);
                if slot.active_turn_id.is_none() {
                    slot.pending_turn_since_ms = None;
                }
            }
        }
    }

    /// Checks whether inference is allowed under the strict turn-bound gate for `run_id` (P1-05).
    pub fn is_host_turn_allowed(
        &self,
        run_id: &str,
        headers: &BTreeMap<String, String>,
        body_json: &serde_json::Value,
    ) -> Result<(), SupervisorError> {
        let mut guard =
            self.host_turn_gates
                .write()
                .map_err(|_| SupervisorError::InvalidState {
                    run_id: run_id.into(),
                    reason: "host_turn_gates lock poisoned".into(),
                })?;
        let Some(slot) = guard.get_mut(run_id) else {
            return Ok(());
        };

        if slot.active_turn_id.is_none() && slot.pending_turn_since_ms.is_none() {
            return Err(SupervisorError::ControlledPointViolation {
                path: format!("run:{run_id}:turn_gate"),
                reason: "inference requested without an active host-initiated turn".into(),
            });
        }

        // Reject top-level client_metadata.turn_trigger if present.
        if let Some(trigger) = body_json
            .get("client_metadata")
            .and_then(|cm| cm.get("turn_trigger"))
            .filter(|v| !v.is_null())
        {
            return Err(SupervisorError::ControlledPointViolation {
                path: format!("run:{run_id}:turn_gate"),
                reason: format!("forbidden turn_trigger in client_metadata: {trigger}"),
            });
        }

        let header_meta = headers
            .get("x-codex-turn-metadata")
            .map(|raw| serde_json::from_str::<serde_json::Value>(raw))
            .transpose()
            .map_err(|e| SupervisorError::ControlledPointViolation {
                path: format!("run:{run_id}:turn_gate"),
                reason: format!("invalid x-codex-turn-metadata header JSON (fail-closed): {e}"),
            })?;

        let body_meta = body_json
            .get("client_metadata")
            .and_then(|cm| cm.get("x-codex-turn-metadata"))
            .map(|val| match val {
                serde_json::Value::String(s) => serde_json::from_str::<serde_json::Value>(s),
                other => Ok(other.clone()),
            })
            .transpose()
            .map_err(|e| SupervisorError::ControlledPointViolation {
                path: format!("run:{run_id}:turn_gate"),
                reason: format!(
                    "invalid client_metadata.x-codex-turn-metadata JSON (fail-closed): {e}"
                ),
            })?;

        if let (Some(hm), Some(bm)) = (&header_meta, &body_meta) {
            for key in ["thread_id", "turn_id", "root_turn_id", "turn_trigger"] {
                if hm.get(key) != bm.get(key) {
                    return Err(SupervisorError::ControlledPointViolation {
                        path: format!("run:{run_id}:turn_gate"),
                        reason: format!("header and body turn metadata disagree on '{key}'"),
                    });
                }
            }
        }

        let meta =
            header_meta
                .or(body_meta)
                .ok_or_else(|| SupervisorError::ControlledPointViolation {
                    path: format!("run:{run_id}:turn_gate"),
                    reason: "missing x-codex-turn-metadata (fail-closed)".into(),
                })?;

        if let Some(trigger) = meta.get("turn_trigger").filter(|v| !v.is_null()) {
            return Err(SupervisorError::ControlledPointViolation {
                path: format!("run:{run_id}:turn_gate"),
                reason: format!("forbidden turn_trigger in turn metadata: {trigger}"),
            });
        }

        let req_thread_id = meta
            .get("thread_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| SupervisorError::ControlledPointViolation {
                path: format!("run:{run_id}:turn_gate"),
                reason: "missing thread_id in turn metadata (fail-closed)".into(),
            })?;
        let Some(expected_thread) = slot.expected_thread_id.as_deref() else {
            return Err(SupervisorError::ControlledPointViolation {
                path: format!("run:{run_id}:turn_gate"),
                reason: "no expected thread_id registered for run (fail-closed)".into(),
            });
        };
        if req_thread_id != expected_thread {
            return Err(SupervisorError::ControlledPointViolation {
                path: format!("run:{run_id}:turn_gate"),
                reason: format!(
                    "turn metadata thread_id '{req_thread_id}' != expected '{expected_thread}'"
                ),
            });
        }

        let req_turn_id = meta
            .get("turn_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| SupervisorError::ControlledPointViolation {
                path: format!("run:{run_id}:turn_gate"),
                reason: "missing turn_id in turn metadata (fail-closed)".into(),
            })?;
        let req_root_turn_id = meta
            .get("root_turn_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| SupervisorError::ControlledPointViolation {
                path: format!("run:{run_id}:turn_gate"),
                reason: "missing root_turn_id in turn metadata (fail-closed)".into(),
            })?;
        if req_root_turn_id != req_turn_id {
            return Err(SupervisorError::ControlledPointViolation {
                path: format!("run:{run_id}:turn_gate"),
                reason: format!(
                    "nested/subagent root_turn_id '{req_root_turn_id}' != turn_id '{req_turn_id}'"
                ),
            });
        }

        let req_kind = meta
            .get("request_kind")
            .and_then(|v| v.as_str())
            .ok_or_else(|| SupervisorError::ControlledPointViolation {
                path: format!("run:{run_id}:turn_gate"),
                reason: "missing request_kind in turn metadata (fail-closed)".into(),
            })?;
        if req_kind != "turn" && req_kind != "compaction" {
            return Err(SupervisorError::ControlledPointViolation {
                path: format!("run:{run_id}:turn_gate"),
                reason: format!("unexpected request_kind '{req_kind}' in turn metadata"),
            });
        }

        let turn_started_at_ms = meta
            .get("turn_started_at_unix_ms")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| SupervisorError::ControlledPointViolation {
                path: format!("run:{run_id}:turn_gate"),
                reason: "missing turn_started_at_unix_ms in turn metadata (fail-closed)".into(),
            })?;

        if let Some(t0) = slot.pending_turn_since_ms {
            if turn_started_at_ms < t0 {
                return Err(SupervisorError::ControlledPointViolation {
                    path: format!("run:{run_id}:turn_gate"),
                    reason: format!(
                        "turn started at {turn_started_at_ms}ms before host turn/start at {t0}ms"
                    ),
                });
            }
        }

        if let Some(active_tid) = &slot.active_turn_id {
            if req_turn_id != active_tid {
                return Err(SupervisorError::ControlledPointViolation {
                    path: format!("run:{run_id}:turn_gate"),
                    reason: format!(
                        "unregistered turn_id '{req_turn_id}' (expected active '{active_tid}')"
                    ),
                });
            }
        } else {
            // In-flight host turn/start: bind this turn_id so confirm_host_turn_id will cross-check it.
            slot.active_turn_id = Some(req_turn_id.to_string());
        }

        Ok(())
    }

    /// Captures the initial baseline of all candidate forbidden paths before starting the CLI.
    pub fn capture_baseline(
        &self,
        run_id: impl Into<String>,
        scope: ControlledPointScope,
    ) -> Result<(), SupervisorError> {
        let candidates = collect_candidate_paths(&scope);
        let mut snapshots = BTreeMap::new();
        for path in candidates {
            snapshots.insert(
                path.clone(),
                fingerprint_path(&path, &scope.managed_allowlist_paths)?,
            );
        }
        let mut guard = self
            .baselines
            .write()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: "monitor".into(),
                reason: "baseline lock poisoned".into(),
            })?;
        guard.insert(
            run_id.into(),
            RunBaseline {
                scope,
                snapshots,
                codex_home_entries: None,
            },
        );
        Ok(())
    }

    pub fn remove_baseline(&self, run_id: &str) {
        if let Ok(mut guard) = self.baselines.write() {
            guard.remove(run_id);
        }
        if let Ok(mut guard) = self.host_turn_gates.write() {
            guard.remove(run_id);
        }
    }

    /// Reads `codex_home` ONCE into a per-file snapshot, verifies non-`tmp/` entries against the
    /// `prepare` baseline, validates `tmp/` directly from that same in-memory snapshot (no second
    /// disk read), and synthesizes the stored per-file baseline from that same snapshot (P1-07).
    pub fn approve_codex_tmp_and_recheck<F>(
        &self,
        run_id: &str,
        codex_home: &Path,
        validate_tmp: F,
    ) -> Result<(), SupervisorError>
    where
        F: FnOnce(&BTreeMap<PathBuf, CodexHomeSnapshotEntry>) -> Result<(), String>,
    {
        let mut guard = self
            .baselines
            .write()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "baseline lock poisoned".into(),
            })?;
        let Some(baseline) = guard.get_mut(run_id) else {
            return Err(SupervisorError::ControlledPointViolation {
                path: format!("run:{run_id}"),
                reason: format!("no controlled-point baseline registered for run {run_id}"),
            });
        };

        // 1. Verify all other candidate paths match `prepare` baseline.
        let candidates = collect_candidate_paths(&baseline.scope);
        for path in &candidates {
            if path == codex_home {
                continue;
            }
            let current = fingerprint_path(path, &baseline.scope.managed_allowlist_paths)?;
            match baseline.snapshots.get(path) {
                None => {
                    if current.exists {
                        return Err(SupervisorError::ControlledPointViolation {
                            path: path.display().to_string(),
                            reason: "new forbidden config/hook path appeared during startup".into(),
                        });
                    }
                }
                Some(prev) if &current != prev => {
                    return Err(SupervisorError::ControlledPointViolation {
                        path: path.display().to_string(),
                        reason: format!(
                            "forbidden config/hook path changed during startup (existed={}, now_exists={})",
                            prev.exists, current.exists
                        ),
                    });
                }
                Some(_) => {}
            }
        }

        // 2. Read `codex_home` ONCE into a per-file snapshot.
        let snapshot =
            snapshot_codex_home_once(codex_home, &baseline.scope.managed_allowlist_paths)?;

        // 3. Verify non-`tmp/` portion of that single snapshot matches `prepare` baseline.
        let Some(prev_codex_home) = baseline.snapshots.get(codex_home) else {
            return Err(SupervisorError::ControlledPointViolation {
                path: codex_home.display().to_string(),
                reason: "codex_home missing from prepare baseline".into(),
            });
        };
        let non_tmp_fp = fingerprint_from_snapshot_entries(
            snapshot
                .iter()
                .filter(|(rel, _)| !is_tmp_rel_path(rel))
                .map(|(rel, entry)| (rel.as_path(), &entry.kind)),
        );
        if &non_tmp_fp != prev_codex_home {
            return Err(SupervisorError::ControlledPointViolation {
                path: codex_home.display().to_string(),
                reason: "codex_home modified outside tmp/ during startup".into(),
            });
        }

        // 4. Validate `tmp/` directly from the SAME in-memory snapshot (no disk re-read).
        let tmp_entries: BTreeMap<PathBuf, CodexHomeSnapshotEntry> = snapshot
            .iter()
            .filter(|(rel, _)| is_tmp_rel_path(rel))
            .map(|(rel, entry)| (rel.clone(), entry.clone()))
            .collect();
        validate_tmp(&tmp_entries).map_err(|reason| SupervisorError::ControlledPointViolation {
            path: codex_home.join("tmp").display().to_string(),
            reason,
        })?;

        // 5. Synthesize the stored baseline from that SAME snapshot (never re-read disk!).
        let combined_fp = fingerprint_from_snapshot_entries(
            snapshot
                .iter()
                .map(|(rel, entry)| (rel.as_path(), &entry.kind)),
        );
        let per_file_kinds: BTreeMap<PathBuf, SnapshotEntryKind> = snapshot
            .into_iter()
            .map(|(rel, entry)| (rel, entry.kind))
            .collect();
        baseline
            .snapshots
            .insert(codex_home.to_path_buf(), combined_fp);
        baseline.codex_home_entries = Some(per_file_kinds);
        Ok(())
    }

    /// Rechecks all monitored paths at a controlled point (`PreInference`, `PreResumeOrRestart`,
    /// `PreIntegrate`). Any newly created or modified forbidden config/hook path fails closed.
    pub fn recheck(&self, run_id: &str, point: ControlledPointKind) -> Result<(), SupervisorError> {
        let guard = self
            .baselines
            .read()
            .map_err(|_| SupervisorError::InvalidState {
                run_id: run_id.into(),
                reason: "baseline lock poisoned".into(),
            })?;
        let Some(baseline) = guard.get(run_id) else {
            return Err(SupervisorError::ControlledPointViolation {
                path: format!("run:{run_id}"),
                reason: format!(
                    "no controlled-point baseline registered for run {run_id} before {point:?}"
                ),
            });
        };

        let candidates = collect_candidate_paths(&baseline.scope);
        for path in candidates {
            if let Some(expected_entries) = &baseline.codex_home_entries {
                if baseline.scope.cli_home.as_deref() == Some(path.as_path()) {
                    let current_snapshot =
                        snapshot_codex_home_once(&path, &baseline.scope.managed_allowlist_paths)?;
                    for (rel, entry) in &current_snapshot {
                        match expected_entries.get(rel) {
                            None => {
                                return Err(SupervisorError::ControlledPointViolation {
                                    path: path.join(rel).display().to_string(),
                                    reason: format!(
                                        "new file/entry '{}' appeared in codex_home before {point:?}",
                                        rel.display()
                                    ),
                                });
                            }
                            Some(prev_kind) if prev_kind != &entry.kind => {
                                return Err(SupervisorError::ControlledPointViolation {
                                    path: path.join(rel).display().to_string(),
                                    reason: format!(
                                        "codex_home entry '{}' modified before {point:?}",
                                        rel.display()
                                    ),
                                });
                            }
                            Some(_) => {}
                        }
                    }
                    for rel in expected_entries.keys() {
                        if !current_snapshot.contains_key(rel) {
                            return Err(SupervisorError::ControlledPointViolation {
                                path: path.join(rel).display().to_string(),
                                reason: format!(
                                    "codex_home entry '{}' disappeared before {point:?}",
                                    rel.display()
                                ),
                            });
                        }
                    }
                    continue;
                }
            }

            let current = fingerprint_path(&path, &baseline.scope.managed_allowlist_paths)?;
            match baseline.snapshots.get(&path) {
                None => {
                    if current.exists {
                        return Err(SupervisorError::ControlledPointViolation {
                            path: path.display().to_string(),
                            reason: format!(
                                "new forbidden config/hook path appeared before {point:?}"
                            ),
                        });
                    }
                }
                Some(prev) => {
                    if &current != prev {
                        return Err(SupervisorError::ControlledPointViolation {
                            path: path.display().to_string(),
                            reason: format!(
                                "forbidden config/hook path changed before {point:?} (existed={}, now_exists={})",
                                prev.exists, current.exists
                            ),
                        });
                    }
                }
            }
        }

        if let Some(cli_home) = &baseline.scope.cli_home {
            check_codex_sqlite_controlled_points(cli_home, point)?;
        }
        Ok(())
    }
}

fn check_codex_sqlite_controlled_points(
    cli_home: &Path,
    point: ControlledPointKind,
) -> Result<(), SupervisorError> {
    let queue_db = cli_home.join("queue_1.sqlite");
    if queue_db.exists() {
        check_queue_sqlite_schema_and_triggers(&queue_db, point)?;
        check_sqlite_tables_empty(
            &queue_db,
            &["queued_items", "queued_thread_revisions"],
            point,
        )?;
    }
    let goals_db = cli_home.join("goals_1.sqlite");
    if goals_db.exists() {
        check_sqlite_tables_empty(&goals_db, &["thread_goals"], point)?;
    }
    Ok(())
}

fn normalize_sql_ws(sql: &str) -> String {
    sql.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn check_queue_sqlite_schema_and_triggers(
    db_path: &Path,
    point: ControlledPointKind,
) -> Result<(), SupervisorError> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| SupervisorError::ControlledPointViolation {
        path: db_path.display().to_string(),
        reason: format!("failed to open queue_1.sqlite for schema check before {point:?}: {e}"),
    })?;

    let mut stmt = conn
        .prepare("SELECT type, name, sql FROM sqlite_master")
        .map_err(|e| SupervisorError::ControlledPointViolation {
            path: db_path.display().to_string(),
            reason: format!("failed to query sqlite_master before {point:?}: {e}"),
        })?;

    let mut objects: BTreeMap<(String, String), String> = BTreeMap::new();
    let rows = stmt
        .query_map([], |row| {
            let obj_type: String = row.get(0)?;
            let name: String = row.get(1)?;
            let sql: Option<String> = row.get(2)?;
            Ok((obj_type, name, sql.unwrap_or_default()))
        })
        .map_err(|e| SupervisorError::ControlledPointViolation {
            path: db_path.display().to_string(),
            reason: format!("failed to read sqlite_master rows before {point:?}: {e}"),
        })?;
    for row in rows {
        let (obj_type, name, sql) = row.map_err(|e| SupervisorError::ControlledPointViolation {
            path: db_path.display().to_string(),
            reason: format!("failed to decode sqlite_master row before {point:?}: {e}"),
        })?;
        objects.insert((obj_type, name), normalize_sql_ws(&sql));
    }

    // If migrations haven't created `queued_items` yet, nothing else is expected yet.
    if !objects.contains_key(&("table".into(), "queued_items".into())) {
        return Ok(());
    }

    if !objects.contains_key(&("table".into(), "queued_thread_revisions".into())) {
        return Err(SupervisorError::ControlledPointViolation {
            path: db_path.display().to_string(),
            reason: format!(
                "queue_1.sqlite missing queued_thread_revisions table before {point:?}"
            ),
        });
    }

    for (trigger_name, event_kw, row_ref) in [
        (
            "queued_items_revision_after_insert",
            "after insert on queued_items",
            "new.thread_id",
        ),
        (
            "queued_items_revision_after_update",
            "after update on queued_items",
            "new.thread_id",
        ),
        (
            "queued_items_revision_after_delete",
            "after delete on queued_items",
            "old.thread_id",
        ),
    ] {
        let Some(sql) = objects.get(&("trigger".into(), trigger_name.into())) else {
            return Err(SupervisorError::ControlledPointViolation {
                path: db_path.display().to_string(),
                reason: format!("queue_1.sqlite missing trigger {trigger_name} before {point:?}"),
            });
        };
        if !sql.contains(event_kw)
            || !sql.contains("insert into queued_thread_revisions")
            || !sql.contains(row_ref)
        {
            return Err(SupervisorError::ControlledPointViolation {
                path: db_path.display().to_string(),
                reason: format!(
                    "queue_1.sqlite trigger {trigger_name} definition altered before {point:?}"
                ),
            });
        }
    }

    Ok(())
}

fn check_sqlite_tables_empty(
    db_path: &Path,
    tables: &[&str],
    point: ControlledPointKind,
) -> Result<(), SupervisorError> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| SupervisorError::ControlledPointViolation {
        path: db_path.display().to_string(),
        reason: format!("failed to open sqlite db for {point:?} check (fail-closed): {e}"),
    })?;

    for table in tables {
        let sql = format!("SELECT COUNT(*) FROM {table}");
        match conn.query_row(&sql, [], |row| row.get::<_, i64>(0)) {
            Ok(0) => {}
            Ok(count) => {
                return Err(SupervisorError::ControlledPointViolation {
                    path: db_path.display().to_string(),
                    reason: format!("unexpected {count} row(s) in {table} before {point:?}"),
                });
            }
            Err(rusqlite::Error::SqliteFailure(_, Some(msg))) if msg.contains("no such table") => {
                // Database exists on disk before migrations have run.
            }
            Err(e) => {
                return Err(SupervisorError::ControlledPointViolation {
                    path: db_path.display().to_string(),
                    reason: format!("failed to query {table} before {point:?} (fail-closed): {e}"),
                });
            }
        }
    }
    Ok(())
}

/// Bridges 03 §2 Controlled-Point Recheck into Step 7's `ModelBroker::PreInferenceHook`.
/// When a violation is detected before primary inference, it immediately cancels the run in
/// `ModelBroker` and stops the supervised process tree via `RunSupervisor`.
pub struct ControlledPointPreInferenceHook {
    monitor: Arc<ControlledPointMonitor>,
    supervisor: Arc<dyn RunSupervisor>,
    broker: Option<Arc<dyn ModelBroker>>,
}

impl ControlledPointPreInferenceHook {
    pub fn new(
        monitor: Arc<ControlledPointMonitor>,
        supervisor: Arc<dyn RunSupervisor>,
        broker: Option<Arc<dyn ModelBroker>>,
    ) -> Self {
        Self {
            monitor,
            supervisor,
            broker,
        }
    }
}

impl PreInferenceHook for ControlledPointPreInferenceHook {
    fn check<'a>(
        &'a self,
        ctx: PreInferenceContext<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let check_res = self
                .monitor
                .is_host_turn_allowed(ctx.run_id, ctx.headers, ctx.body_json)
                .and_then(|()| {
                    self.monitor
                        .recheck(ctx.run_id, ControlledPointKind::PreInference)
                });
            if let Err(err) = check_res {
                if let Some(broker) = &self.broker {
                    let _ = broker.cancel_run(ctx.run_id);
                }
                let sup = self.supervisor.clone();
                let rid = ctx.run_id.to_string();
                let _ = tokio::task::spawn_blocking(move || sup.stop_run(&rid)).await;
                return Err(err.to_string());
            }
            Ok(())
        })
    }
}

fn collect_candidate_paths(scope: &ControlledPointScope) -> BTreeSet<PathBuf> {
    let mut dirs = BTreeSet::new();

    // 1. Worktree root if present.
    if let Some(wt) = &scope.worktree_path {
        dirs.insert(wt.clone());
    }

    // 2. Full ancestor chain from cwd up to project_root / workspace_root.
    let stop_at_workspace = scope
        .workspace_root
        .as_deref()
        .and_then(|p| p.canonicalize().ok().or_else(|| Some(p.to_path_buf())));
    let stop_at_project = scope
        .project_root
        .as_deref()
        .and_then(|p| p.canonicalize().ok().or_else(|| Some(p.to_path_buf())));

    let mut cur = scope
        .cwd
        .canonicalize()
        .unwrap_or_else(|_| scope.cwd.clone());
    loop {
        dirs.insert(cur.clone());
        let reached_root = if let Some(ws) = stop_at_workspace.as_ref() {
            ws == &cur
        } else {
            stop_at_project.as_ref() == Some(&cur)
        };
        if reached_root {
            break;
        }
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent.to_path_buf();
    }
    if let Some(p) = &scope.project_root {
        dirs.insert(p.clone());
    }
    if let Some(w) = &scope.workspace_root {
        dirs.insert(w.clone());
    }

    // 3. Isolated HOME / XDG_CONFIG_HOME / CLI home.
    dirs.insert(scope.isolated_home.clone());
    if let Some(xdg) = &scope.xdg_config_home {
        dirs.insert(xdg.clone());
    }
    if let Some(cli) = &scope.cli_home {
        dirs.insert(cli.clone());
    }

    let mut candidates = BTreeSet::new();
    for dir in dirs {
        for name in FORBIDDEN_CONFIG_NAMES {
            candidates.insert(dir.join(name));
        }
    }

    // Monitor XDG_CONFIG_HOME/{opencode,gemini} and isolated_home/.config/{opencode,gemini}.
    let mut xdg_dirs = Vec::new();
    if let Some(xdg) = &scope.xdg_config_home {
        xdg_dirs.push(xdg.clone());
    }
    xdg_dirs.push(scope.isolated_home.join(".config"));
    for xdg_dir in xdg_dirs {
        for name in XDG_FORBIDDEN_CONFIG_NAMES {
            candidates.insert(xdg_dir.join(name));
        }
    }

    candidates
}

const MAX_TMP_CAPTURED_FILE_BYTES: u64 = 1024 * 1024;

fn is_tmp_rel_path(rel: &Path) -> bool {
    matches!(
        rel.components().next(),
        Some(std::path::Component::Normal(c)) if c == "tmp"
    )
}

fn snapshot_codex_home_once(
    codex_home: &Path,
    excluded_subpaths: &BTreeSet<PathBuf>,
) -> Result<BTreeMap<PathBuf, CodexHomeSnapshotEntry>, SupervisorError> {
    let mut entries = BTreeMap::new();
    let mut budget = FingerprintBudget {
        files_seen: 0,
        bytes_hashed: 0,
    };
    snapshot_entry_recursive(
        codex_home,
        Path::new(""),
        0,
        &mut entries,
        &mut budget,
        excluded_subpaths,
    )?;
    Ok(entries)
}

fn snapshot_entry_recursive(
    abs_path: &Path,
    rel_path: &Path,
    depth: usize,
    out: &mut BTreeMap<PathBuf, CodexHomeSnapshotEntry>,
    budget: &mut FingerprintBudget,
    excluded_subpaths: &BTreeSet<PathBuf>,
) -> Result<(), SupervisorError> {
    if depth > MAX_RECHECK_DEPTH {
        return Err(SupervisorError::ControlledPointViolation {
            path: abs_path.display().to_string(),
            reason: format!("controlled-point traversal depth exceeded {MAX_RECHECK_DEPTH}"),
        });
    }
    budget.files_seen = budget.files_seen.saturating_add(1);
    if budget.files_seen > MAX_RECHECK_FILES {
        return Err(SupervisorError::ControlledPointViolation {
            path: abs_path.display().to_string(),
            reason: format!("controlled-point entry count exceeded {MAX_RECHECK_FILES}"),
        });
    }

    let meta =
        fs::symlink_metadata(abs_path).map_err(|e| SupervisorError::ControlledPointViolation {
            path: abs_path.display().to_string(),
            reason: format!("failed to stat entry during snapshot: {e}"),
        })?;
    let file_type = meta.file_type();
    if file_type.is_symlink() {
        let target =
            fs::read_link(abs_path).map_err(|e| SupervisorError::ControlledPointViolation {
                path: abs_path.display().to_string(),
                reason: format!("failed to read symlink during snapshot: {e}"),
            })?;
        out.insert(
            rel_path.to_path_buf(),
            CodexHomeSnapshotEntry {
                rel_path: rel_path.to_path_buf(),
                kind: SnapshotEntryKind::Symlink { target },
                bytes: None,
            },
        );
        return Ok(());
    }

    if file_type.is_dir() {
        out.insert(
            rel_path.to_path_buf(),
            CodexHomeSnapshotEntry {
                rel_path: rel_path.to_path_buf(),
                kind: SnapshotEntryKind::Dir,
                bytes: None,
            },
        );
        let rd = fs::read_dir(abs_path).map_err(|e| SupervisorError::ControlledPointViolation {
            path: abs_path.display().to_string(),
            reason: format!("failed to read directory during snapshot: {e}"),
        })?;
        let mut children = Vec::new();
        for entry_res in rd {
            let entry = entry_res.map_err(|e| SupervisorError::ControlledPointViolation {
                path: abs_path.display().to_string(),
                reason: format!("failed to iterate directory during snapshot: {e}"),
            })?;
            children.push(entry.file_name());
        }
        children.sort();
        for child_name in children {
            let child_abs = abs_path.join(&child_name);
            if is_excluded_subpath(&child_abs, &child_name, excluded_subpaths) {
                continue;
            }
            let child_rel = rel_path.join(&child_name);
            snapshot_entry_recursive(
                &child_abs,
                &child_rel,
                depth + 1,
                out,
                budget,
                excluded_subpaths,
            )?;
        }
        return Ok(());
    }

    let len = meta.len();
    let capture_bytes = is_tmp_rel_path(rel_path) && len <= MAX_TMP_CAPTURED_FILE_BYTES;
    let mut captured = if capture_bytes {
        Vec::with_capacity(len as usize)
    } else {
        Vec::new()
    };
    let mut file_hasher = Sha256::new();
    let mut file =
        fs::File::open(abs_path).map_err(|e| SupervisorError::ControlledPointViolation {
            path: abs_path.display().to_string(),
            reason: format!("failed to open file during snapshot: {e}"),
        })?;
    let mut buf = [0u8; 8192];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| SupervisorError::ControlledPointViolation {
                path: abs_path.display().to_string(),
                reason: format!("failed to read file during snapshot: {e}"),
            })?;
        if n == 0 {
            break;
        }
        budget.bytes_hashed = budget.bytes_hashed.saturating_add(n as u64);
        if budget.bytes_hashed > MAX_RECHECK_BYTES {
            return Err(SupervisorError::ControlledPointViolation {
                path: abs_path.display().to_string(),
                reason: format!("controlled-point byte limit exceeded {MAX_RECHECK_BYTES}"),
            });
        }
        file_hasher.update(&buf[..n]);
        if capture_bytes {
            captured.extend_from_slice(&buf[..n]);
        }
    }
    let sha256: [u8; 32] = file_hasher.finalize().into();
    out.insert(
        rel_path.to_path_buf(),
        CodexHomeSnapshotEntry {
            rel_path: rel_path.to_path_buf(),
            kind: SnapshotEntryKind::File { len, sha256 },
            bytes: if capture_bytes { Some(captured) } else { None },
        },
    );
    Ok(())
}

fn fingerprint_from_snapshot_entries<'a>(
    entries: impl Iterator<Item = (&'a Path, &'a SnapshotEntryKind)>,
) -> PathFingerprint {
    let mut hasher = Sha256::new();
    for (rel_path, kind) in entries {
        hasher.update(rel_path.to_string_lossy().as_bytes());
        hasher.update([0u8]);
        match kind {
            SnapshotEntryKind::Dir => {
                hasher.update(b"D");
            }
            SnapshotEntryKind::Symlink { target } => {
                hasher.update(b"L");
                hasher.update(target.to_string_lossy().as_bytes());
            }
            SnapshotEntryKind::File { len, sha256 } => {
                hasher.update(b"F");
                hasher.update(len.to_le_bytes());
                hasher.update(sha256);
            }
        }
    }
    let digest: [u8; 32] = hasher.finalize().into();
    PathFingerprint {
        exists: true,
        is_dir: true,
        len: 0,
        mtime_nanos: 0,
        content_sha256: digest,
    }
}

struct FingerprintBudget {
    files_seen: usize,
    bytes_hashed: u64,
}

fn fingerprint_path(
    path: &Path,
    excluded_subpaths: &BTreeSet<PathBuf>,
) -> Result<PathFingerprint, SupervisorError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Ok(PathFingerprint {
                exists: false,
                is_dir: false,
                len: 0,
                mtime_nanos: 0,
                content_sha256: [0u8; 32],
            });
        }
        Err(e) => {
            return Err(SupervisorError::ControlledPointViolation {
                path: path.display().to_string(),
                reason: format!("failed to stat forbidden path (fail-closed): {e}"),
            });
        }
    };

    let is_dir = meta.is_dir();
    let len = if is_dir { 0 } else { meta.len() };
    // Ignore directory mtime because creating excluded runtime files inside a monitored CLI
    // Home updates the parent directory's mtime even when all non-excluded contents are unchanged.
    let mtime_nanos = if is_dir {
        0
    } else {
        meta.modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    };

    let mut hasher = Sha256::new();
    let mut budget = FingerprintBudget {
        files_seen: 0,
        bytes_hashed: 0,
    };
    hash_entry_recursive(
        path,
        Path::new(""),
        0,
        &mut hasher,
        &mut budget,
        excluded_subpaths,
    )?;
    let digest: [u8; 32] = hasher.finalize().into();

    Ok(PathFingerprint {
        exists: true,
        is_dir,
        len,
        mtime_nanos,
        content_sha256: digest,
    })
}

fn hash_entry_recursive(
    abs_path: &Path,
    rel_path: &Path,
    depth: usize,
    hasher: &mut Sha256,
    budget: &mut FingerprintBudget,
    excluded_subpaths: &BTreeSet<PathBuf>,
) -> Result<(), SupervisorError> {
    if depth > MAX_RECHECK_DEPTH {
        return Err(SupervisorError::ControlledPointViolation {
            path: abs_path.display().to_string(),
            reason: format!("controlled-point traversal depth exceeded {MAX_RECHECK_DEPTH}"),
        });
    }
    budget.files_seen = budget.files_seen.saturating_add(1);
    if budget.files_seen > MAX_RECHECK_FILES {
        return Err(SupervisorError::ControlledPointViolation {
            path: abs_path.display().to_string(),
            reason: format!("controlled-point entry count exceeded {MAX_RECHECK_FILES}"),
        });
    }

    let meta =
        fs::symlink_metadata(abs_path).map_err(|e| SupervisorError::ControlledPointViolation {
            path: abs_path.display().to_string(),
            reason: format!("failed to stat entry during recursive recheck: {e}"),
        })?;

    hasher.update(rel_path.to_string_lossy().as_bytes());
    hasher.update([0u8]);

    let file_type = meta.file_type();
    if file_type.is_symlink() {
        hasher.update(b"L");
        let target =
            fs::read_link(abs_path).map_err(|e| SupervisorError::ControlledPointViolation {
                path: abs_path.display().to_string(),
                reason: format!("failed to read symlink during recursive recheck: {e}"),
            })?;
        hasher.update(target.to_string_lossy().as_bytes());
        return Ok(());
    }

    if file_type.is_dir() {
        hasher.update(b"D");
        let rd = fs::read_dir(abs_path).map_err(|e| SupervisorError::ControlledPointViolation {
            path: abs_path.display().to_string(),
            reason: format!("failed to read directory during recursive recheck: {e}"),
        })?;
        let mut children = Vec::new();
        for entry_res in rd {
            let entry = entry_res.map_err(|e| SupervisorError::ControlledPointViolation {
                path: abs_path.display().to_string(),
                reason: format!("failed to iterate directory during recursive recheck: {e}"),
            })?;
            children.push(entry.file_name());
        }
        children.sort();
        for child_name in children {
            let child_abs = abs_path.join(&child_name);
            if is_excluded_subpath(&child_abs, &child_name, excluded_subpaths) {
                continue;
            }
            let child_rel = rel_path.join(&child_name);
            hash_entry_recursive(
                &child_abs,
                &child_rel,
                depth + 1,
                hasher,
                budget,
                excluded_subpaths,
            )?;
        }
        return Ok(());
    }

    hasher.update(b"F");
    hasher.update(meta.len().to_le_bytes());
    let mut file_hasher = Sha256::new();
    let mut file =
        fs::File::open(abs_path).map_err(|e| SupervisorError::ControlledPointViolation {
            path: abs_path.display().to_string(),
            reason: format!("failed to open file during recursive recheck: {e}"),
        })?;
    let mut buf = [0u8; 8192];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| SupervisorError::ControlledPointViolation {
                path: abs_path.display().to_string(),
                reason: format!("failed to read file during recursive recheck: {e}"),
            })?;
        if n == 0 {
            break;
        }
        budget.bytes_hashed = budget.bytes_hashed.saturating_add(n as u64);
        if budget.bytes_hashed > MAX_RECHECK_BYTES {
            return Err(SupervisorError::ControlledPointViolation {
                path: abs_path.display().to_string(),
                reason: format!("controlled-point byte limit exceeded {MAX_RECHECK_BYTES}"),
            });
        }
        file_hasher.update(&buf[..n]);
    }
    let file_digest: [u8; 32] = file_hasher.finalize().into();
    hasher.update(file_digest);
    Ok(())
}

fn is_excluded_subpath(
    child_abs: &Path,
    child_name: &std::ffi::OsStr,
    excluded_subpaths: &BTreeSet<PathBuf>,
) -> bool {
    if excluded_subpaths.contains(child_abs) {
        return true;
    }
    // Hermes Gateway writes atomic temp files `.gateway_state_<rand>.tmp` in `HERMES_HOME`
    // before renaming to `gateway_state.json`. Only exclude when `gateway_state.json` is
    // in the same directory's allowlist.
    if let (Some(name), Some(parent)) = (child_name.to_str(), child_abs.parent()) {
        if name.starts_with(".gateway_state_")
            && name.ends_with(".tmp")
            && excluded_subpaths.contains(&parent.join("gateway_state.json"))
        {
            return true;
        }
    }
    false
}
