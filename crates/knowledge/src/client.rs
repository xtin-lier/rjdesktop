use std::collections::BTreeSet;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use chrono::Utc;
use serde_json::Value;

use crate::error::KnowledgeError;
use crate::ledger::LocalKnowledgeStore;
use crate::types::{
    GraphQueryRequest, GraphQueryResponse, IndexStatus, KnowledgeOverview, KnowledgeSearchHit,
    KnowledgeSearchRequest, KnowledgeSearchResponse, KnowledgeSnapshotInfo,
    KnowledgeSnippetRequest, KnowledgeSnippetResponse, SnippetAccessChannel, SnippetQuotaSnapshot,
    ALLOWED_GRAPH_TEMPLATES,
};

#[derive(Debug, Clone)]
pub struct KnowledgeAuthContext {
    pub cloud_base_url: String,
    pub bearer_token: String,
    pub account_id: String,
    pub project_id: String,
    pub effective_capabilities: BTreeSet<String>,
}

impl KnowledgeAuthContext {
    pub fn can_read_knowledge(&self) -> bool {
        self.effective_capabilities.contains("knowledge.read")
            || self.effective_capabilities.contains("knowledge.search")
    }

    pub fn can_read_snippets(&self) -> bool {
        self.can_read_knowledge()
            && self
                .effective_capabilities
                .contains("knowledge.source_snippet.read")
    }
}

/// Client for enterprise unified knowledge search, template-constrained graph queries,
/// and quota/30-day-ledger-enforced source snippets (01 §7, A03, A12).
#[derive(Debug, Clone)]
pub struct KnowledgeClient {
    http: Arc<RwLock<reqwest::Client>>,
}

impl Default for KnowledgeClient {
    fn default() -> Self {
        Self::new()
    }
}

fn build_knowledge_http_client(ca_cert_path: Option<&str>) -> reqwest::Client {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .no_proxy();
    let resolved = ca_cert_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            std::env::var("RJ_CLOUD_CA_CERT")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });
    if let Some(path) = resolved {
        if let Ok(pem) = std::fs::read(&path) {
            if let Ok(certs) = reqwest::Certificate::from_pem_bundle(&pem) {
                for cert in certs {
                    builder = builder.add_root_certificate(cert);
                }
            }
        }
    }
    builder.build().unwrap_or_else(|_| reqwest::Client::new())
}

impl KnowledgeClient {
    pub fn new() -> Self {
        Self {
            http: Arc::new(RwLock::new(build_knowledge_http_client(None))),
        }
    }

    pub fn set_ca_cert_path(&self, ca_cert_path: Option<&str>) {
        if let Ok(mut guard) = self.http.write() {
            *guard = build_knowledge_http_client(ca_cert_path);
        }
    }

    fn http_client(&self) -> reqwest::Client {
        self.http
            .read()
            .map(|c| c.clone())
            .unwrap_or_else(|_| reqwest::Client::new())
    }

    fn require_read_acl(
        ctx: &KnowledgeAuthContext,
        req_project_id: &str,
    ) -> Result<(), KnowledgeError> {
        if ctx.bearer_token.trim().is_empty() {
            return Err(KnowledgeError::Unauthenticated);
        }
        if ctx.project_id != req_project_id {
            return Err(KnowledgeError::CrossProjectForbidden {
                expected: ctx.project_id.clone(),
                actual: req_project_id.to_string(),
            });
        }
        if !ctx.can_read_knowledge() {
            return Err(KnowledgeError::CapabilityDenied(
                "missing knowledge.read capability".into(),
            ));
        }
        Ok(())
    }

    fn require_snippet_acl(
        ctx: &KnowledgeAuthContext,
        req_project_id: &str,
        purpose: &str,
    ) -> Result<(), KnowledgeError> {
        Self::require_read_acl(ctx, req_project_id)?;
        if !ctx.can_read_snippets() {
            return Err(KnowledgeError::CapabilityDenied(
                "missing knowledge.source_snippet.read capability (403)".into(),
            ));
        }
        if purpose.trim().is_empty() {
            return Err(KnowledgeError::InvalidInput(
                "snippet request must bind a non-empty purpose".into(),
            ));
        }
        Ok(())
    }

    fn map_http_error(status: u16, body: &str) -> KnowledgeError {
        let detail = serde_json::from_str::<Value>(body)
            .ok()
            .and_then(|v| v.get("detail").and_then(|d| d.as_str()).map(str::to_string))
            .unwrap_or_else(|| body.to_string());
        if status == 401 {
            return KnowledgeError::Unauthenticated;
        }
        if detail.contains("sequential_or_overlapping_traversal_blocked") {
            return KnowledgeError::SequentialOrOverlappingBlocked(detail);
        }
        if detail.contains("snippet_access_suspended") {
            return KnowledgeError::SnippetSuspended(detail);
        }
        if detail.contains("unassociable_file_change") {
            return KnowledgeError::UnassociableRewriteBlocked(detail);
        }
        if detail.contains("quota_exceeded") || detail.contains("coverage_cap_exceeded") {
            return KnowledgeError::QuotaExceeded(detail);
        }
        if detail.contains("snapshot_mismatch") {
            return KnowledgeError::SnapshotMismatch(detail);
        }
        if status == 403 {
            return KnowledgeError::CapabilityDenied(detail);
        }
        KnowledgeError::CloudHttp { status, detail }
    }

    pub async fn search(
        &self,
        ctx: &KnowledgeAuthContext,
        store: Option<&LocalKnowledgeStore>,
        mut req: KnowledgeSearchRequest,
        task_id: Option<&str>,
    ) -> Result<KnowledgeSearchResponse, KnowledgeError> {
        Self::require_read_acl(ctx, &req.project_id)?;
        if let (Some(st), Some(tid)) = (store, task_id) {
            if let Some(pinned) = st.pinned_task_snapshot(tid)? {
                match &req.knowledge_snapshot_id {
                    Some(req_snap) if req_snap != &pinned => {
                        return Err(KnowledgeError::SnapshotMismatch(format!(
                            "task {tid} is pinned to {pinned}, cannot query {req_snap}"
                        )));
                    }
                    None => req.knowledge_snapshot_id = Some(pinned),
                    _ => {}
                }
            }
        }

        let url = format!(
            "{}/desktop/v1/knowledge/search",
            ctx.cloud_base_url.trim_end_matches('/')
        );
        let resp = self
            .http_client()
            .post(&url)
            .bearer_auth(&ctx.bearer_token)
            .json(&req)
            .send()
            .await
            .map_err(|e| KnowledgeError::Network(e.to_string()))?;
        let status = resp.status().as_u16();
        let text = resp
            .text()
            .await
            .map_err(|e| KnowledgeError::Network(e.to_string()))?;
        if !(200..300).contains(&status) {
            return Err(Self::map_http_error(status, &text));
        }

        let mut parsed: KnowledgeSearchResponse = serde_json::from_str(&text)?;
        // Defense-in-depth: search results never contain raw code snippets.
        for hit in &mut parsed.hits {
            hit.governance_summary = scrub_summary_for_read_only(&hit.governance_summary);
        }
        if let Some(st) = store {
            if let Some(tid) = task_id {
                let _ = st.pin_task_snapshot(tid, &parsed.snapshot.knowledge_snapshot_id);
            }
            if req.cursor.is_none() {
                let _ = st.update_search_cache(
                    &parsed.snapshot,
                    &parsed.hits,
                    Some(&parsed.quota_summary),
                );
            }
        }
        Ok(parsed)
    }

    pub async fn graph_query(
        &self,
        ctx: &KnowledgeAuthContext,
        store: Option<&LocalKnowledgeStore>,
        mut req: GraphQueryRequest,
        task_id: Option<&str>,
    ) -> Result<GraphQueryResponse, KnowledgeError> {
        Self::require_read_acl(ctx, &req.project_id)?;
        if !ALLOWED_GRAPH_TEMPLATES.contains(&req.template_id.as_str()) {
            return Err(KnowledgeError::UnsupportedGraphTemplate(format!(
                "{} (allowed: {})",
                req.template_id,
                ALLOWED_GRAPH_TEMPLATES.join(", ")
            )));
        }
        if let (Some(st), Some(tid)) = (store, task_id) {
            if let Some(pinned) = st.pinned_task_snapshot(tid)? {
                match &req.knowledge_snapshot_id {
                    Some(req_snap) if req_snap != &pinned => {
                        return Err(KnowledgeError::SnapshotMismatch(format!(
                            "task {tid} is pinned to {pinned}, cannot query {req_snap}"
                        )));
                    }
                    None => req.knowledge_snapshot_id = Some(pinned),
                    _ => {}
                }
            }
        }

        let url = format!(
            "{}/desktop/v1/graph/query",
            ctx.cloud_base_url.trim_end_matches('/')
        );
        let resp = self
            .http_client()
            .post(&url)
            .bearer_auth(&ctx.bearer_token)
            .json(&req)
            .send()
            .await
            .map_err(|e| KnowledgeError::Network(e.to_string()))?;
        let status = resp.status().as_u16();
        let text = resp
            .text()
            .await
            .map_err(|e| KnowledgeError::Network(e.to_string()))?;
        if !(200..300).contains(&status) {
            return Err(Self::map_http_error(status, &text));
        }
        let parsed: GraphQueryResponse = serde_json::from_str(&text)?;
        if let (Some(st), Some(tid)) = (store, task_id) {
            let _ = st.pin_task_snapshot(tid, &parsed.snapshot.knowledge_snapshot_id);
        }
        Ok(parsed)
    }

    pub async fn fetch_snippet(
        &self,
        ctx: &KnowledgeAuthContext,
        store: Option<&LocalKnowledgeStore>,
        mut req: KnowledgeSnippetRequest,
        channel: SnippetAccessChannel,
        task_id: Option<&str>,
    ) -> Result<KnowledgeSnippetResponse, KnowledgeError> {
        Self::require_snippet_acl(ctx, &req.project_id, &req.purpose)?;
        req.accessed_via = Some(channel.as_str().to_string());

        if let (Some(st), Some(tid)) = (store, task_id) {
            if let Some(pinned) = st.pinned_task_snapshot(tid)? {
                if pinned != req.knowledge_snapshot_id {
                    return Err(KnowledgeError::SnapshotMismatch(format!(
                        "task {tid} is pinned to {pinned}, cannot read snippet from {}",
                        req.knowledge_snapshot_id
                    )));
                }
            }
        }

        let url = format!(
            "{}/desktop/v1/knowledge/snippets",
            ctx.cloud_base_url.trim_end_matches('/')
        );
        let resp = self
            .http_client()
            .post(&url)
            .bearer_auth(&ctx.bearer_token)
            .json(&req)
            .send()
            .await
            .map_err(|e| KnowledgeError::Network(e.to_string()))?;
        let status = resp.status().as_u16();
        let text = resp
            .text()
            .await
            .map_err(|e| KnowledgeError::Network(e.to_string()))?;
        if !(200..300).contains(&status) {
            return Err(Self::map_http_error(status, &text));
        }

        let parsed: KnowledgeSnippetResponse = serde_json::from_str(&text)?;
        if let Some(st) = store {
            let _ = st.update_server_quota(&parsed.quota);
        }
        Ok(parsed)
    }

    pub fn build_cached_overview(
        &self,
        ctx: &KnowledgeAuthContext,
        store: &LocalKnowledgeStore,
    ) -> Result<KnowledgeOverview, KnowledgeError> {
        let can_read_knowledge = ctx.can_read_knowledge();
        let can_read_snippets = ctx.can_read_snippets();
        let snapshot = store
            .cached_snapshot()?
            .unwrap_or_else(|| default_placeholder_snapshot(&ctx.project_id));
        let hits = if can_read_knowledge {
            store.cached_hits()?
        } else {
            Vec::new()
        };
        let quota = store.latest_server_quota()?.unwrap_or(store.quota_snapshot(
            &ctx.account_id,
            &ctx.project_id,
            None,
            Utc::now(),
        )?);
        let cached_links = if can_read_knowledge {
            store.cached_links()?
        } else {
            Vec::new()
        };
        Ok(KnowledgeOverview {
            project_id: ctx.project_id.clone(),
            can_read_knowledge,
            can_read_snippets,
            snapshot,
            hits,
            quota,
            cached_links,
        })
    }
}

pub fn default_placeholder_snapshot(project_id: &str) -> KnowledgeSnapshotInfo {
    KnowledgeSnapshotInfo {
        project_id: project_id.to_string(),
        knowledge_snapshot_id: format!("ks-{project_id}-pending"),
        index_status: IndexStatus::Missing,
        stale_reason: Some("尚未从云端拉取知识索引，点击检索后将固定当前项目快照".into()),
        commit: None,
        parser_version: "rj-parser-2.1.0".into(),
        indexed_at: Utc::now().to_rfc3339(),
        coverage_note: None,
    }
}

pub fn scrub_summary_for_read_only(summary: &str) -> String {
    // Strip fenced code blocks if any upstream ever attempted to smuggle raw source lines.
    if let Some(idx) = summary.find("```") {
        let prefix = summary[..idx].trim();
        if prefix.is_empty() {
            "[治理摘要：原始片段需 knowledge.source_snippet.read 权限]".to_string()
        } else {
            format!("{prefix} [已剥离代码块，需 knowledge.source_snippet.read]")
        }
    } else {
        summary.to_string()
    }
}

pub fn cached_hits_from_overview(
    store: &LocalKnowledgeStore,
    project_id: &str,
) -> Vec<KnowledgeSearchHit> {
    store
        .cached_hits()
        .unwrap_or_default()
        .into_iter()
        .filter(|h| h.project_id == project_id)
        .collect()
}

pub fn empty_quota_snapshot() -> SnippetQuotaSnapshot {
    SnippetQuotaSnapshot::default()
}
