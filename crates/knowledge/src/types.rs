use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// 01 §7 engineering defaults for snippet quota and rolling 30-day coverage ledger.
pub const SINGLE_MAX_LINES: u32 = 80;
pub const SINGLE_MAX_BYTES: u64 = 8 * 1024;
pub const RUN_MAX_LINES: u32 = 400;
pub const RUN_MAX_BYTES: u64 = 40 * 1024;
pub const DAILY_MAX_LINES: u32 = 2000;
pub const DAILY_MAX_BYTES: u64 = 200 * 1024;
pub const ROLLING_30D_MAX_PERCENT: u32 = 20;
pub const ROLLING_WINDOW_DAYS: i64 = 30;

pub const ALLOWED_GRAPH_TEMPLATES: &[&str] = &[
    "table_relations",
    "module_dependencies",
    "api_endpoints",
    "all_relations",
];

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IndexStatus {
    Missing,
    Building,
    Ready,
    Stale,
    Failed,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceType {
    Document,
    CodeProfile,
    TableSchema,
    GraphRelation,
    InferredJoin,
    ControlledLink,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GraphRelationKind {
    DdlFk,
    OrmMapping,
    InferredJoin,
    ModuleDep,
    CodeCall,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SnippetAccessChannel {
    SnippetTool,
    EvidenceViewer,
    MentionReference,
}

impl SnippetAccessChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SnippetTool => "snippet_tool",
            Self::EvidenceViewer => "evidence_viewer",
            Self::MentionReference => "mention_reference",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KnowledgeSnapshotInfo {
    pub project_id: String,
    pub knowledge_snapshot_id: String,
    pub index_status: IndexStatus,
    #[serde(default)]
    pub stale_reason: Option<String>,
    #[serde(default)]
    pub commit: Option<String>,
    #[serde(default)]
    pub parser_version: String,
    #[serde(default)]
    pub indexed_at: String,
    #[serde(default)]
    pub coverage_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KnowledgeSearchHit {
    pub evidence_id: String,
    pub project_id: String,
    #[serde(default)]
    pub knowledge_snapshot_id: Option<String>,
    #[serde(default)]
    pub product_index_id: Option<String>,
    #[serde(default)]
    pub module_dir: Option<String>,
    #[serde(default)]
    pub layer: Option<String>,
    pub evidence_type: EvidenceType,
    pub title: String,
    pub source: String,
    pub governance_summary: String,
    #[serde(default)]
    pub repo: Option<String>,
    #[serde(default)]
    pub commit: Option<String>,
    #[serde(default)]
    pub file_path: Option<String>,
    #[serde(default)]
    pub canonical_file_path: Option<String>,
    #[serde(default)]
    pub content_fingerprint: Option<String>,
    #[serde(default)]
    pub line_start: Option<u32>,
    #[serde(default)]
    pub line_end: Option<u32>,
    #[serde(default)]
    pub total_lines: Option<u32>,
    #[serde(default)]
    pub parser_version: String,
    #[serde(default)]
    pub indexed_at: String,
    #[serde(default)]
    pub requires_snippet_capability: bool,
    #[serde(default)]
    pub is_realtime: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileCoverageSummary {
    pub repo: String,
    pub canonical_file_path: String,
    pub content_fingerprint: String,
    pub covered_lines: u32,
    pub total_lines: u32,
    pub coverage_percent: u32,
    #[serde(default)]
    pub inherited_from_path: Option<String>,
    #[serde(default)]
    pub suspended: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnippetQuotaSnapshot {
    pub single_max_lines: u32,
    pub single_max_bytes: u64,
    pub run_max_lines: u32,
    pub run_max_bytes: u64,
    pub daily_max_lines: u32,
    pub daily_max_bytes: u64,
    pub rolling_30d_max_percent: u32,
    pub run_used_lines: u32,
    pub run_used_bytes: u64,
    pub daily_used_lines: u32,
    pub daily_used_bytes: u64,
    pub remaining_quota: u32,
    #[serde(default)]
    pub suspended_reason: Option<String>,
    #[serde(default)]
    pub file_ledgers: Vec<FileCoverageSummary>,
}

impl Default for SnippetQuotaSnapshot {
    fn default() -> Self {
        Self {
            single_max_lines: SINGLE_MAX_LINES,
            single_max_bytes: SINGLE_MAX_BYTES,
            run_max_lines: RUN_MAX_LINES,
            run_max_bytes: RUN_MAX_BYTES,
            daily_max_lines: DAILY_MAX_LINES,
            daily_max_bytes: DAILY_MAX_BYTES,
            rolling_30d_max_percent: ROLLING_30D_MAX_PERCENT,
            run_used_lines: 0,
            run_used_bytes: 0,
            daily_used_lines: 0,
            daily_used_bytes: 0,
            remaining_quota: DAILY_MAX_LINES,
            suspended_reason: None,
            file_ledgers: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnowledgeSearchRequest {
    pub project_id: String,
    #[serde(default)]
    pub knowledge_snapshot_id: Option<String>,
    #[serde(default)]
    pub evidence_types: Vec<EvidenceType>,
    pub query: String,
    #[serde(default = "default_search_limit")]
    pub limit: u32,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub run_id: Option<String>,
}

fn default_search_limit() -> u32 {
    20
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnowledgeSearchResponse {
    pub snapshot: KnowledgeSnapshotInfo,
    pub hits: Vec<KnowledgeSearchHit>,
    #[serde(default)]
    pub next_cursor: Option<String>,
    #[serde(default)]
    pub has_more: bool,
    #[serde(default)]
    pub total_hits: u64,
    #[serde(default)]
    pub total_is_approx: bool,
    #[serde(default)]
    pub type_counts: BTreeMap<String, u64>,
    #[serde(default)]
    pub overview_grouped: bool,
    #[serde(default)]
    pub quota_summary: SnippetQuotaSnapshot,
    #[serde(default)]
    pub document_search_warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphQueryRequest {
    pub project_id: String,
    pub template_id: String,
    #[serde(default)]
    pub knowledge_snapshot_id: Option<String>,
    #[serde(default)]
    pub params: BTreeMap<String, Value>,
    #[serde(default = "default_max_depth")]
    pub max_depth: u32,
    #[serde(default = "default_max_rows")]
    pub max_rows: u32,
}

fn default_max_depth() -> u32 {
    2
}

fn default_max_rows() -> u32 {
    50
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GraphNode {
    pub node_id: String,
    pub label: String,
    #[serde(default)]
    pub subtitle: String,
    pub kind: String,
    #[serde(default)]
    pub evidence_id: Option<String>,
    #[serde(default)]
    pub knowledge_snapshot_id: Option<String>,
    #[serde(default)]
    pub commit: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GraphEdge {
    pub edge_id: String,
    pub from_id: String,
    pub to_id: String,
    pub label: String,
    pub relation_kind: GraphRelationKind,
    pub is_verified_constraint: bool,
    #[serde(default)]
    pub evidence_id: Option<String>,
    #[serde(default)]
    pub commit: Option<String>,
    #[serde(default)]
    pub disclaimer: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphQueryResponse {
    pub snapshot: KnowledgeSnapshotInfo,
    pub template_id: String,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnowledgeSnippetRequest {
    pub project_id: String,
    pub knowledge_snapshot_id: String,
    pub evidence_id: String,
    pub purpose: String,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub accessed_via: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnowledgeSnippetResponse {
    pub evidence_id: String,
    pub project_id: String,
    pub knowledge_snapshot_id: String,
    pub canonical_file_path: String,
    pub line_start: u32,
    pub line_end: u32,
    pub line_count: u32,
    pub byte_count: u64,
    pub content: String,
    pub purpose: String,
    pub accessed_via: String,
    pub remaining_quota: u32,
    pub quota: SnippetQuotaSnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CachedControlledLink {
    pub attachment_id: String,
    pub project_id: String,
    pub task_id: String,
    #[serde(default)]
    pub run_id: Option<String>,
    pub original_url: String,
    pub final_url: String,
    pub status: u16,
    #[serde(default)]
    pub content_type: Option<String>,
    pub body_sha256: String,
    pub byte_size: u64,
    pub line_count: u32,
    pub governance_summary: String,
    pub fetched_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnowledgeOverview {
    pub project_id: String,
    pub can_read_knowledge: bool,
    pub can_read_snippets: bool,
    pub snapshot: KnowledgeSnapshotInfo,
    pub hits: Vec<KnowledgeSearchHit>,
    pub quota: SnippetQuotaSnapshot,
    pub cached_links: Vec<CachedControlledLink>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnowledgeDocumentInfo {
    pub doc_id: String,
    pub project_id: String,
    #[serde(default)]
    pub weknora_kb_id: Option<String>,
    #[serde(default)]
    pub weknora_knowledge_id: Option<String>,
    pub filename: String,
    pub title: String,
    #[serde(default)]
    pub content_type: String,
    #[serde(default)]
    pub byte_size: u64,
    #[serde(default)]
    pub sha256: String,
    pub parse_status: String,
    #[serde(default)]
    pub error_message: Option<String>,
    #[serde(default)]
    pub uploaded_by_account_id: Option<String>,
    #[serde(default)]
    pub can_delete: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnowledgeDocumentListResponse {
    pub project_id: String,
    pub weknora_configured: bool,
    #[serde(default)]
    pub weknora_kb_id: Option<String>,
    #[serde(default)]
    pub documents: Vec<KnowledgeDocumentInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KnowledgeDocumentDeleteResponse {
    pub deleted: bool,
    pub doc_id: String,
    pub project_id: String,
}
