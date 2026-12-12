pub mod client;
pub mod error;
pub mod ledger;
pub mod types;

pub use client::{
    cached_hits_from_overview, default_placeholder_snapshot, empty_quota_snapshot,
    scrub_summary_for_read_only, KnowledgeAuthContext, KnowledgeClient,
};
pub use error::KnowledgeError;
pub use ledger::LocalKnowledgeStore;
pub use types::{
    CachedControlledLink, EvidenceType, FileCoverageSummary, GraphEdge, GraphNode,
    GraphQueryRequest, GraphQueryResponse, GraphRelationKind, IndexStatus,
    KnowledgeDocumentDeleteResponse, KnowledgeDocumentInfo, KnowledgeDocumentListResponse,
    KnowledgeOverview, KnowledgeSearchHit, KnowledgeSearchRequest, KnowledgeSearchResponse,
    KnowledgeSnapshotInfo, KnowledgeSnippetRequest, KnowledgeSnippetResponse, SnippetAccessChannel,
    SnippetQuotaSnapshot, ALLOWED_GRAPH_TEMPLATES, DAILY_MAX_BYTES, DAILY_MAX_LINES,
    ROLLING_30D_MAX_PERCENT, RUN_MAX_BYTES, RUN_MAX_LINES, SINGLE_MAX_BYTES, SINGLE_MAX_LINES,
};

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::collections::BTreeSet;
    use tempfile::tempdir;

    #[test]
    fn rolling_ledger_enforces_limits_inheritance_and_sequential_block() {
        let dir = tempdir().unwrap();
        let store = LocalKnowledgeStore::open(dir.path()).unwrap();
        let now = Utc::now();

        // 1. Single call > 80 lines rejected.
        let err = store
            .check_and_record_snippet(
                "acc-1",
                "proj-1",
                "run-1",
                "rj/demo",
                "src/DiffController.java",
                "fp-1",
                "ev-big",
                1,
                81,
                1024,
                1000,
                SnippetAccessChannel::SnippetTool,
                now,
            )
            .unwrap_err();
        assert!(matches!(err, KnowledgeError::QuotaExceeded(_)));

        // 2. Small file (4 lines): 20% = 0.8 lines -> even 1 line exceeds 20% and is rejected.
        let err_small = store
            .check_and_record_snippet(
                "acc-1",
                "proj-1",
                "run-1",
                "rj/demo",
                "src/Tiny.java",
                "fp-tiny",
                "ev-tiny",
                1,
                1,
                20,
                4,
                SnippetAccessChannel::EvidenceViewer,
                now,
            )
            .unwrap_err();
        assert!(matches!(err_small, KnowledgeError::QuotaExceeded(_)));

        // 3. Valid 10-line fetch via SnippetTool (10% of 100-line file).
        let q1 = store
            .check_and_record_snippet(
                "acc-1",
                "proj-1",
                "run-1",
                "rj/demo",
                "src/DiffController.java",
                "fp-1",
                "ev-1",
                10,
                19,
                400,
                100,
                SnippetAccessChannel::SnippetTool,
                now,
            )
            .unwrap();
        assert_eq!(q1.run_used_lines, 10);
        assert_eq!(q1.daily_used_lines, 10);

        // 4. Rename file + minor commit: inherits 10% budget, does NOT reset to 0%.
        store
            .register_path_rename(
                "proj-1",
                "src/DiffController.java",
                "src/ReconcileDiffController.java",
            )
            .unwrap();

        // Non-adjacent 10 lines via EvidenceViewer (alternating channels shares same ledger!).
        let q2 = store
            .check_and_record_snippet(
                "acc-1",
                "proj-1",
                "run-2",
                "rj/demo",
                "src/ReconcileDiffController.java",
                "fp-1",
                "ev-2",
                40,
                49,
                400,
                100,
                SnippetAccessChannel::EvidenceViewer,
                now,
            )
            .unwrap();
        assert_eq!(q2.daily_used_lines, 20);
        assert_eq!(q2.file_ledgers[0].coverage_percent, 20);
        assert_eq!(
            q2.file_ledgers[0].inherited_from_path.as_deref(),
            Some("src/DiffController.java")
        );

        // Next 5 lines on renamed file -> 25% > 20% -> rejected!
        let err_20 = store
            .check_and_record_snippet(
                "acc-1",
                "proj-1",
                "run-3",
                "rj/demo",
                "src/ReconcileDiffController.java",
                "fp-1",
                "ev-3",
                70,
                74,
                200,
                100,
                SnippetAccessChannel::MentionReference,
                now,
            )
            .unwrap_err();
        assert!(matches!(err_20, KnowledgeError::QuotaExceeded(_)));

        // 5. Sequential adjacent window [20..25] right after [10..19] triggers suspension.
        let err_seq = store
            .check_and_record_snippet(
                "acc-1",
                "proj-1",
                "run-4",
                "rj/demo",
                "src/ReconcileDiffController.java",
                "fp-1",
                "ev-adj",
                20,
                25,
                200,
                100,
                SnippetAccessChannel::SnippetTool,
                now,
            )
            .unwrap_err();
        assert!(matches!(
            err_seq,
            KnowledgeError::SequentialOrOverlappingBlocked(_)
        ));

        // Account is now suspended for snippets on this project.
        let err_susp = store
            .check_and_record_snippet(
                "acc-1",
                "proj-1",
                "run-5",
                "rj/demo",
                "src/Other.java",
                "fp-other",
                "ev-other",
                1,
                5,
                100,
                500,
                SnippetAccessChannel::SnippetTool,
                now,
            )
            .unwrap_err();
        assert!(matches!(err_susp, KnowledgeError::SnippetSuspended(_)));
    }

    #[test]
    fn task_snapshot_pinning_and_acl_checks_are_enforced() {
        let dir = tempdir().unwrap();
        let store = LocalKnowledgeStore::open(dir.path()).unwrap();
        assert_eq!(store.pin_task_snapshot("task-1", "ks-v1").unwrap(), "ks-v1");
        // Re-pinning to a different commit snapshot fails rather than mixing commits.
        let err = store.pin_task_snapshot("task-1", "ks-v2").unwrap_err();
        assert!(matches!(err, KnowledgeError::SnapshotMismatch(_)));

        let ro_ctx = KnowledgeAuthContext {
            cloud_base_url: "http://127.0.0.1:8787".into(),
            bearer_token: "tok".into(),
            account_id: "acc-ro".into(),
            project_id: "proj-1".into(),
            effective_capabilities: BTreeSet::from(["knowledge.read".into()]),
        };
        assert!(ro_ctx.can_read_knowledge());
        assert!(!ro_ctx.can_read_snippets());
    }

    #[test]
    fn concurrent_ledger_updates_never_lose_entries() {
        let dir = tempdir().unwrap();
        let now = Utc::now();

        std::thread::scope(|scope| {
            for i in 0..8u32 {
                let root = dir.path();
                scope.spawn(move || {
                    let s = LocalKnowledgeStore::open(root).unwrap();
                    s.check_and_record_snippet(
                        "acc-conc",
                        "proj-conc",
                        "run-conc",
                        "rj/demo",
                        &format!("src/File{i}.java"),
                        &format!("fp-{i}"),
                        &format!("ev-{i}"),
                        1,
                        5,
                        200,
                        1000,
                        SnippetAccessChannel::SnippetTool,
                        now,
                    )
                    .unwrap();
                });
            }
        });

        let store = LocalKnowledgeStore::open(dir.path()).unwrap();
        let snap = store
            .quota_snapshot("acc-conc", "proj-conc", Some("run-conc"), now)
            .unwrap();
        assert_eq!(snap.run_used_lines, 40);
        assert_eq!(snap.daily_used_lines, 40);
        assert_eq!(snap.file_ledgers.len(), 8);
    }
}
