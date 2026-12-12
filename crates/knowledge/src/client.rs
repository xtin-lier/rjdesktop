use std::collections::BTreeSet;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use chrono::Utc;
use serde_json::Value;

use crate::error::KnowledgeError;
use crate::ledger::LocalKnowledgeStore;
use crate::types::{
    GraphQueryRequest, GraphQueryResponse, IndexStatus, KnowledgeDocumentDeleteResponse,
    KnowledgeDocumentInfo, KnowledgeDocumentListResponse, KnowledgeOverview, KnowledgeSearchHit,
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

    pub async fn upload_document(
        &self,
        ctx: &KnowledgeAuthContext,
        filename: &str,
        content_bytes: &[u8],
        content_type: &str,
        title: Option<&str>,
    ) -> Result<KnowledgeDocumentInfo, KnowledgeError> {
        if !ctx.can_read_knowledge() {
            return Err(KnowledgeError::CapabilityDenied(
                "缺少 knowledge.read 权限，无法上传项目知识文档".into(),
            ));
        }
        let boundary = format!("----rjdesktop-weknora-{}", uuid::Uuid::new_v4().simple());
        let body = build_document_upload_multipart_body(
            &ctx.project_id,
            filename,
            content_bytes,
            content_type,
            title,
            &boundary,
        );

        let url = format!(
            "{}/desktop/v1/knowledge/documents",
            ctx.cloud_base_url.trim_end_matches('/')
        );
        let resp = self
            .http_client()
            .post(&url)
            .bearer_auth(&ctx.bearer_token)
            .header(
                reqwest::header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(body)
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
        let parsed: KnowledgeDocumentInfo = serde_json::from_str(&text)?;
        Ok(parsed)
    }

    pub async fn list_documents(
        &self,
        ctx: &KnowledgeAuthContext,
    ) -> Result<KnowledgeDocumentListResponse, KnowledgeError> {
        if !ctx.can_read_knowledge() {
            return Err(KnowledgeError::CapabilityDenied(
                "缺少 knowledge.read 权限，无法查看项目知识文档".into(),
            ));
        }
        let url = format!(
            "{}/desktop/v1/knowledge/documents",
            ctx.cloud_base_url.trim_end_matches('/')
        );
        let resp = self
            .http_client()
            .get(&url)
            .bearer_auth(&ctx.bearer_token)
            .query(&[("project_id", ctx.project_id.as_str())])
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
        let parsed: KnowledgeDocumentListResponse = serde_json::from_str(&text)?;
        Ok(parsed)
    }

    pub async fn delete_document(
        &self,
        ctx: &KnowledgeAuthContext,
        doc_id: &str,
    ) -> Result<KnowledgeDocumentDeleteResponse, KnowledgeError> {
        if !ctx.can_read_knowledge() {
            return Err(KnowledgeError::CapabilityDenied(
                "缺少 knowledge.read 权限，无法删除项目知识文档".into(),
            ));
        }
        let trimmed = doc_id.trim();
        if trimmed.is_empty() {
            return Err(KnowledgeError::InvalidInput("doc_id 不能为空".into()));
        }
        let url = format!(
            "{}/desktop/v1/knowledge/documents/{trimmed}",
            ctx.cloud_base_url.trim_end_matches('/')
        );
        let resp = self
            .http_client()
            .delete(&url)
            .bearer_auth(&ctx.bearer_token)
            .query(&[("project_id", ctx.project_id.as_str())])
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
        let parsed: KnowledgeDocumentDeleteResponse = serde_json::from_str(&text)?;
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

pub(crate) fn build_document_upload_multipart_body(
    project_id: &str,
    filename: &str,
    content_bytes: &[u8],
    content_type: &str,
    title: Option<&str>,
    boundary: &str,
) -> Vec<u8> {
    let mut body: Vec<u8> = Vec::with_capacity(content_bytes.len() + 512);
    let safe_filename = filename.replace(['"', '\r', '\n'], "_");
    let safe_ctype = if content_type.trim().is_empty() {
        "application/octet-stream"
    } else {
        content_type.trim()
    };

    // project_id field
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"project_id\"\r\n\r\n{project_id}\r\n"
        )
        .as_bytes(),
    );
    // optional title field
    if let Some(t) = title.map(str::trim).filter(|s| !s.is_empty()) {
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\n{t}\r\n"
            )
            .as_bytes(),
        );
    }
    // file field
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{safe_filename}\"\r\nContent-Type: {safe_ctype}\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(content_bytes);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    body
}

#[cfg(test)]
mod upload_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn multipart_body_includes_fields_and_escapes_filename() {
        let boundary = "----test-boundary-123";
        let payload = b"hello\x00world";
        let body = build_document_upload_multipart_body(
            "proj-demo-1",
            "bad\"name\r\n.md",
            payload,
            "",
            Some("  结算规范  "),
            boundary,
        );
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("name=\"project_id\"\r\n\r\nproj-demo-1\r\n"));
        assert!(text.contains("name=\"title\"\r\n\r\n结算规范\r\n"));
        assert!(text.contains("name=\"file\"; filename=\"bad_name__.md\"\r\n"));
        assert!(text.contains("Content-Type: application/octet-stream\r\n\r\n"));
        assert!(body.windows(payload.len()).any(|w| w == payload));
        assert!(text.ends_with(&format!("\r\n--{boundary}--\r\n")));
    }

    #[test]
    fn multipart_body_omits_blank_title() {
        let body = build_document_upload_multipart_body(
            "proj-1",
            "doc.md",
            b"abc",
            "text/markdown",
            Some("   "),
            "b1",
        );
        let text = String::from_utf8_lossy(&body);
        assert!(!text.contains("name=\"title\""));
        assert!(text.contains("Content-Type: text/markdown\r\n\r\n"));
    }

    #[test]
    fn map_http_error_maps_upload_status_codes() {
        let e400 = KnowledgeClient::map_http_error(
            400,
            r#"{"detail":"unsupported_document_type: .java"}"#,
        );
        match e400 {
            KnowledgeError::CloudHttp { status, detail } => {
                assert_eq!(status, 400);
                assert!(detail.contains("unsupported_document_type"));
            }
            other => panic!("unexpected error variant: {other:?}"),
        }

        let e403 = KnowledgeClient::map_http_error(403, r#"{"detail":"knowledge_acl_denied"}"#);
        assert!(matches!(e403, KnowledgeError::CapabilityDenied(_)));

        let e502 = KnowledgeClient::map_http_error(502, r#"{"detail":"weknora_upload_failed"}"#);
        assert!(matches!(
            e502,
            KnowledgeError::CloudHttp { status: 502, .. }
        ));
    }

    #[tokio::test]
    async fn upload_document_sends_multipart_and_handles_acl_and_http_errors() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            for idx in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap();
                let req_str = String::from_utf8_lossy(&buf[..n]).to_string();
                assert!(req_str.starts_with("POST /desktop/v1/knowledge/documents HTTP/1.1"));
                assert!(req_str.contains("multipart/form-data; boundary="));
                if idx == 0 {
                    assert!(req_str.contains("name=\"project_id\""));
                    assert!(req_str.contains("proj-demo-1"));
                    let resp_body = r#"{"doc_id":"wkdoc-1","project_id":"proj-demo-1","weknora_kb_id":"kb-1","weknora_knowledge_id":"kn-1","filename":"spec.md","title":"spec.md","content_type":"text/markdown","byte_size":5,"sha256":"abc","parse_status":"pending","error_message":null,"uploaded_by_account_id":"acc-1","created_at":"2026-12-11T00:00:00Z"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    sock.write_all(resp.as_bytes()).await.unwrap();
                } else {
                    let resp_body = r#"{"detail":"unsupported_document_type: .java"}"#;
                    let resp = format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    sock.write_all(resp.as_bytes()).await.unwrap();
                }
            }
        });

        let client = KnowledgeClient::new();
        // 1. Missing knowledge.read capability -> CapabilityDenied without hitting server
        let denied_ctx = KnowledgeAuthContext {
            cloud_base_url: format!("http://{addr}"),
            bearer_token: "tok".into(),
            account_id: "acc-1".into(),
            project_id: "proj-demo-1".into(),
            effective_capabilities: std::collections::BTreeSet::new(),
        };
        let denied = client
            .upload_document(&denied_ctx, "spec.md", b"hello", "text/markdown", None)
            .await;
        assert!(matches!(denied, Err(KnowledgeError::CapabilityDenied(_))));

        // 2. Authorized upload succeeds
        let ok_ctx = KnowledgeAuthContext {
            effective_capabilities: std::collections::BTreeSet::from(["knowledge.read".into()]),
            ..denied_ctx
        };
        let doc = client
            .upload_document(
                &ok_ctx,
                "spec.md",
                b"hello",
                "text/markdown",
                Some("spec.md"),
            )
            .await
            .unwrap();
        assert_eq!(doc.doc_id, "wkdoc-1");
        assert_eq!(doc.parse_status, "pending");

        // 3. Server 400 maps to CloudHttp { status: 400, .. }
        let bad = client
            .upload_document(&ok_ctx, "Leak.java", b"class A{}", "text/plain", None)
            .await;
        assert!(matches!(
            bad,
            Err(KnowledgeError::CloudHttp { status: 400, .. })
        ));

        server.await.unwrap();
    }

    #[tokio::test]
    async fn delete_document_sends_delete_and_handles_acl_and_http_errors() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            for idx in 0..3 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let req_str = String::from_utf8_lossy(&buf[..n]).to_string();
                assert!(req_str.starts_with(
                    "DELETE /desktop/v1/knowledge/documents/wkdoc-9?project_id=proj-demo-1 HTTP/1.1"
                ));
                assert!(req_str.contains("authorization: Bearer tok"));
                let (status_line, body) = match idx {
                    0 => (
                        "HTTP/1.1 200 OK",
                        r#"{"deleted":true,"doc_id":"wkdoc-9","project_id":"proj-demo-1"}"#,
                    ),
                    1 => (
                        "HTTP/1.1 403 Forbidden",
                        r#"{"detail":"document_delete_forbidden: only uploader or admin can delete"}"#,
                    ),
                    _ => (
                        "HTTP/1.1 502 Bad Gateway",
                        r#"{"detail":"weknora_delete_failed_retryable: upstream 500"}"#,
                    ),
                };
                let resp = format!(
                    "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let client = KnowledgeClient::new();
        let denied_ctx = KnowledgeAuthContext {
            cloud_base_url: format!("http://{addr}"),
            bearer_token: "tok".into(),
            account_id: "acc-1".into(),
            project_id: "proj-demo-1".into(),
            effective_capabilities: std::collections::BTreeSet::new(),
        };
        assert!(matches!(
            client.delete_document(&denied_ctx, "wkdoc-9").await,
            Err(KnowledgeError::CapabilityDenied(_))
        ));

        let ok_ctx = KnowledgeAuthContext {
            effective_capabilities: std::collections::BTreeSet::from(["knowledge.read".into()]),
            ..denied_ctx
        };
        assert!(matches!(
            client.delete_document(&ok_ctx, "   ").await,
            Err(KnowledgeError::InvalidInput(_))
        ));

        let ok_res = client.delete_document(&ok_ctx, "wkdoc-9").await.unwrap();
        assert!(ok_res.deleted);
        assert_eq!(ok_res.doc_id, "wkdoc-9");

        let forbidden = client.delete_document(&ok_ctx, "wkdoc-9").await;
        assert!(matches!(
            forbidden,
            Err(KnowledgeError::CapabilityDenied(_))
        ));

        let retryable = client.delete_document(&ok_ctx, "wkdoc-9").await;
        assert!(matches!(
            retryable,
            Err(KnowledgeError::CloudHttp { status: 502, .. })
        ));

        server.await.unwrap();
    }

    #[test]
    fn deserializes_realtime_document_hit_warning_and_can_delete() {
        let search_json = r#"{
            "snapshot": {
                "project_id": "proj-1",
                "knowledge_snapshot_id": "ks-1",
                "index_status": "ready"
            },
            "hits": [{
                "evidence_id": "wk-chunk-1",
                "project_id": "proj-1",
                "knowledge_snapshot_id": null,
                "evidence_type": "document",
                "title": "月结制度",
                "source": "项目文档库（实时）",
                "governance_summary": "容差说明",
                "is_realtime": true
            }],
            "document_search_warning": "项目文档实时检索暂时不可用，当前仅展示已索引的代码与表结构结果，请稍后重试。"
        }"#;
        let parsed: KnowledgeSearchResponse = serde_json::from_str(search_json).unwrap();
        assert_eq!(parsed.hits.len(), 1);
        assert!(parsed.hits[0].is_realtime);
        assert!(parsed.hits[0].knowledge_snapshot_id.is_none());
        assert!(parsed
            .document_search_warning
            .as_deref()
            .unwrap()
            .contains("暂时不可用"));

        let doc_json = r#"{
            "doc_id": "wkdoc-1",
            "project_id": "proj-1",
            "filename": "a.md",
            "title": "a.md",
            "parse_status": "completed",
            "can_delete": true,
            "created_at": "2026-12-11T00:00:00Z"
        }"#;
        let doc: KnowledgeDocumentInfo = serde_json::from_str(doc_json).unwrap();
        assert!(doc.can_delete);
    }
}
