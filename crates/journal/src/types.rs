use serde::{Deserialize, Serialize};

pub const JOURNAL_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskRecord {
    pub task_id: String,
    pub project_id: String,
    pub account_id: String,
    pub title: String,
    pub mode: String,
    pub state: String,
    pub active_run_id: Option<String>,
    pub write_lock_owner: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunRecord {
    pub run_id: String,
    pub task_id: String,
    pub state: String,
    pub stop_reason: Option<String>,
    pub outcome_unknown_reason: Option<String>,
    pub pid: Option<u32>,
    pub process_start_time: Option<String>,
    pub has_external_side_effects: bool,
    pub started_at: String,
    pub ended_at: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WriteLockRecord {
    pub resource_key: String,
    pub task_id: String,
    pub run_id: Option<String>,
    pub reason: String,
    pub acquired_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NewJournalEntry {
    pub task_id: String,
    pub run_id: Option<String>,
    pub kind: String,
    pub payload: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JournalEntry {
    pub seq: u64,
    pub task_id: String,
    pub run_id: Option<String>,
    pub kind: String,
    pub payload: serde_json::Value,
    pub payload_sha256: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OutboxRecord {
    pub outbox_id: String,
    pub idempotency_key: String,
    pub endpoint: String,
    pub payload: serde_json::Value,
    pub payload_sha256: String,
    pub status: String,
    pub attempts: u32,
    pub last_error: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JournalVerifyReport {
    pub task_id: String,
    pub entries_checked: usize,
    pub valid: bool,
    pub corruption_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SupervisorRunStateRecord {
    pub run_id: String,
    pub task_id: String,
    pub resource_key: Option<String>,
    pub stop_outcome: String,
    pub stop_reason: Option<String>,
    pub write_lock_held: bool,
    pub updated_at: String,
}
