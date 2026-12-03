//! RunSupervisor boundary: independent session / Windows Job Object lifecycle,
//! kernel-kinship descendant tracking, waitpid-before-Home-cleanup, manual lock release,
//! marked-only process listing, and 03 §2 controlled-point recheck.

pub mod error;
pub mod process;
mod process_os;
pub mod recheck;
pub mod supervisor;

pub use error::SupervisorError;
pub use process::{
    is_pid_alive, read_process_parent_pid, read_process_program, read_process_start_time,
    read_process_start_time_ticks, DisplayedProcess, MarkedProcessInfo, ProcessStopResult,
    SupervisedProcess,
};
pub use recheck::{
    codex_runtime_allowlist, hermes_runtime_allowlist, opencode_runtime_allowlist,
    CodexHomeSnapshotEntry, ControlledPointKind, ControlledPointMonitor,
    ControlledPointPreInferenceHook, ControlledPointScope, SnapshotEntryKind,
    FORBIDDEN_CONFIG_NAMES,
};
pub use supervisor::{
    verify_pid_lineage_to_anchor, HomeCleanupStatus, LocalRunSupervisor, ManualReleaseAudit,
    ManualReleaseEvidence, MarkedTerminateResult, RunSupervisor, StopOutcome,
};
