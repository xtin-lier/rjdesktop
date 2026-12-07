//! Core domain types for ArtifactVersion, citations, evidence gaps, reviews,
//! human acceptance, explicit sharing, version diffing, and 4-format export.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ArtifactError {
    #[error(
        "artifact hash mismatch for {artifact_id} v{version}: expected {expected}, got {actual}"
    )]
    HashMismatch {
        artifact_id: String,
        version: u32,
        expected: String,
        actual: String,
    },
    #[error("artifact not found: {0}")]
    NotFound(String),
    #[error("artifact version not found: {artifact_id} v{version}")]
    VersionNotFound { artifact_id: String, version: u32 },
    #[error("artifact version already exists and is immutable: {artifact_id} v{version}")]
    ImmutableVersionExists { artifact_id: String, version: u32 },
    #[error("invalid artifact input: {0}")]
    InvalidInput(String),
    #[error(
        "cross-project access or export denied: expected {expected_project}, got {actual_project}"
    )]
    CrossProjectForbidden {
        expected_project: String,
        actual_project: String,
    },
    #[error("agent actor cannot submit human acceptance (01 §4)")]
    AgentAcceptanceForbidden,
    #[error("blocking review findings unresolved on {artifact_id} v{version}; resolve or provide explicit human exception comment")]
    BlockingFindingsUnresolved { artifact_id: String, version: u32 },
    #[error("invalid export or font error: {0}")]
    ExportFailed(String),
    #[error("journal/storage error: {0}")]
    Journal(#[from] rj_journal::JournalError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    Markdown,
    Docx,
    Pdf,
    Xlsx,
}

impl ExportFormat {
    pub fn extension(self) -> &'static str {
        match self {
            Self::Markdown => "md",
            Self::Docx => "docx",
            Self::Pdf => "pdf",
            Self::Xlsx => "xlsx",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Markdown => "Markdown (.md)",
            Self::Docx => "Word (.docx)",
            Self::Pdf => "PDF (.pdf)",
            Self::Xlsx => "Excel (.xlsx)",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SourceCitation {
    pub citation_id: String,
    pub source_type: String,
    pub source_id: String,
    pub title: String,
    #[serde(default)]
    pub location: Option<String>,
    #[serde(default)]
    pub excerpt: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub knowledge_snapshot_id: Option<String>,
    #[serde(default)]
    pub retrieved_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvidenceGap {
    pub gap_id: String,
    pub claim_or_section: String,
    pub reason: String,
    #[serde(default = "default_warning_severity")]
    pub severity: String,
    #[serde(default)]
    pub resolved: bool,
    #[serde(default)]
    pub resolution_note: Option<String>,
}

fn default_warning_severity() -> String {
    "warning".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArtifactTable {
    pub title: String,
    pub headers: Vec<String>,
    pub rows: Vec<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArtifactProducer {
    pub actor_type: String,
    pub role_id: String,
    pub role_name: String,
    #[serde(default)]
    pub cli: Option<String>,
    #[serde(default)]
    pub model_id: Option<String>,
    #[serde(default)]
    pub upstream_resolved_model: Option<String>,
    #[serde(default)]
    pub run_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InputArtifactRef {
    pub artifact_id: String,
    pub version: u32,
    pub content_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArtifactVersion {
    pub artifact_id: String,
    pub version: u32,
    pub project_id: String,
    pub task_id: String,
    pub account_id: String,
    pub kind: String,
    pub format: String,
    pub title: String,
    pub summary: String,
    pub body_markdown: String,
    #[serde(default)]
    pub tables: Vec<ArtifactTable>,
    #[serde(default)]
    pub citations: Vec<SourceCitation>,
    #[serde(default)]
    pub evidence_gaps: Vec<EvidenceGap>,
    #[serde(default)]
    pub input_versions: Vec<InputArtifactRef>,
    pub producer: ArtifactProducer,
    pub content_sha256: String,
    pub created_at: String,
}

#[derive(Serialize)]
struct CanonicalArtifactPayload<'a> {
    artifact_id: &'a str,
    version: u32,
    project_id: &'a str,
    task_id: &'a str,
    account_id: &'a str,
    kind: &'a str,
    format: &'a str,
    title: &'a str,
    summary: &'a str,
    body_markdown: &'a str,
    tables: &'a [ArtifactTable],
    citations: &'a [SourceCitation],
    evidence_gaps: &'a [EvidenceGap],
    input_versions: &'a [InputArtifactRef],
    producer: &'a ArtifactProducer,
}

impl ArtifactVersion {
    /// Serialize immutable canonical payload bytes used for integrity hashing and cloud upload.
    pub fn canonical_payload_bytes(&self) -> Result<Vec<u8>, ArtifactError> {
        let payload = CanonicalArtifactPayload {
            artifact_id: &self.artifact_id,
            version: self.version,
            project_id: &self.project_id,
            task_id: &self.task_id,
            account_id: &self.account_id,
            kind: &self.kind,
            format: &self.format,
            title: &self.title,
            summary: &self.summary,
            body_markdown: &self.body_markdown,
            tables: &self.tables,
            citations: &self.citations,
            evidence_gaps: &self.evidence_gaps,
            input_versions: &self.input_versions,
            producer: &self.producer,
        };
        Ok(serde_json::to_vec(&payload)?)
    }

    /// Compute canonical SHA-256 over immutable artifact content fields.
    pub fn compute_content_sha256(&self) -> Result<String, ArtifactError> {
        let bytes = self.canonical_payload_bytes()?;
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        Ok(format!("{:x}", hasher.finalize()))
    }

    pub fn verify_integrity(&self) -> Result<(), ArtifactError> {
        let actual = self.compute_content_sha256()?;
        if actual != self.content_sha256 {
            return Err(ArtifactError::HashMismatch {
                artifact_id: self.artifact_id.clone(),
                version: self.version,
                expected: self.content_sha256.clone(),
                actual,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReviewStatus {
    Approved,
    ChangesRequested,
    Commented,
    Stale,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReviewFinding {
    pub finding_id: String,
    pub severity: String,
    pub section: String,
    pub description: String,
    #[serde(default)]
    pub resolved: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArtifactReview {
    pub review_id: String,
    pub artifact_id: String,
    pub artifact_version: u32,
    pub artifact_sha256: String,
    pub reviewer_type: String,
    pub reviewer_id: String,
    pub reviewer_name: String,
    #[serde(default)]
    pub cli: Option<String>,
    #[serde(default)]
    pub model_id: Option<String>,
    pub status: ReviewStatus,
    #[serde(default)]
    pub findings: Vec<ReviewFinding>,
    pub summary: String,
    pub created_at: String,
    #[serde(default)]
    pub stale_reason: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AcceptanceActorType {
    Human,
    Agent,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AcceptanceDecision {
    Accepted,
    Rejected,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AcceptanceRecord {
    pub acceptance_id: String,
    pub project_id: String,
    pub artifact_id: String,
    pub artifact_version: u32,
    pub artifact_sha256: String,
    pub actor_account_id: String,
    pub actor_display_name: String,
    pub actor_type: AcceptanceActorType,
    pub decision: AcceptanceDecision,
    #[serde(default)]
    pub comment: Option<String>,
    pub note_does_not_authorize_prod: bool,
    pub accepted_at: String,
    pub cloud_synced: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SharedArtifactReceipt {
    pub share_id: String,
    pub project_id: String,
    pub artifact_id: String,
    pub artifact_version: u32,
    pub content_sha256: String,
    pub verified_sha256: String,
    pub idempotency_key: String,
    pub shared_by_account_id: String,
    pub shared_at: String,
    pub cloud_synced: bool,
    pub status_message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArtifactBundleView {
    pub artifact_id: String,
    pub project_id: String,
    pub task_id: String,
    pub title: String,
    pub kind: String,
    pub latest_version: u32,
    pub versions: Vec<ArtifactVersion>,
    pub reviews: Vec<ArtifactReview>,
    pub acceptances: Vec<AcceptanceRecord>,
    pub shares: Vec<SharedArtifactReceipt>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DiffLineKind {
    Context,
    Added,
    Removed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiffLine {
    pub kind: DiffLineKind,
    pub old_line: Option<usize>,
    pub new_line: Option<usize>,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArtifactDiff {
    pub artifact_id: String,
    pub from_version: u32,
    pub to_version: u32,
    pub from_sha256: String,
    pub to_sha256: String,
    pub added_lines: usize,
    pub removed_lines: usize,
    pub lines: Vec<DiffLine>,
    pub added_citations: Vec<SourceCitation>,
    pub removed_citations: Vec<SourceCitation>,
    pub resolved_gaps: Vec<EvidenceGap>,
    pub added_gaps: Vec<EvidenceGap>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExportResult {
    pub artifact_id: String,
    pub version: u32,
    pub format: ExportFormat,
    pub file_path: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub pdf_font_mode: Option<String>,
    #[serde(default)]
    pub pdf_font_source: Option<String>,
    #[serde(default)]
    pub pdf_font_path: Option<String>,
    pub page_count: Option<u32>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateArtifactVersionInput {
    pub artifact_id: Option<String>,
    pub project_id: String,
    pub task_id: String,
    pub account_id: String,
    pub kind: String,
    pub format: String,
    pub title: String,
    pub summary: String,
    pub body_markdown: String,
    #[serde(default)]
    pub tables: Vec<ArtifactTable>,
    #[serde(default)]
    pub citations: Vec<SourceCitation>,
    #[serde(default)]
    pub evidence_gaps: Vec<EvidenceGap>,
    #[serde(default)]
    pub input_versions: Vec<InputArtifactRef>,
    pub producer: ArtifactProducer,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitReviewInput {
    pub artifact_id: String,
    pub artifact_version: u32,
    pub reviewer_type: String,
    pub reviewer_id: String,
    pub reviewer_name: String,
    pub cli: Option<String>,
    pub model_id: Option<String>,
    pub status: ReviewStatus,
    #[serde(default)]
    pub findings: Vec<ReviewFinding>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcceptArtifactInput {
    pub project_id: String,
    pub artifact_id: String,
    pub artifact_version: u32,
    pub actor_account_id: String,
    pub actor_display_name: String,
    pub actor_type: AcceptanceActorType,
    pub decision: AcceptanceDecision,
    pub comment: Option<String>,
}
