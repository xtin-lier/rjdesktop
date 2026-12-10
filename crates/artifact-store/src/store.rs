//! Filesystem-backed immutable ArtifactStore with reviews, human acceptance,
//! explicit sharing receipts, and versioned persistence.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use chrono::Utc;
use rj_journal::{atomic_write_verified, validate_safe_id};
use uuid::Uuid;

use crate::diff::diff_artifact_versions;
use crate::export::export_artifact_version_with_bundled_font;
use crate::pdf::ParsedTtf;
use crate::types::{
    AcceptArtifactInput, AcceptanceActorType, AcceptanceDecision, AcceptanceRecord,
    ArtifactBundleView, ArtifactDiff, ArtifactError, ArtifactReview, ArtifactVersion,
    CreateArtifactVersionInput, ExportFormat, ExportResult, ReviewStatus, SharedArtifactReceipt,
    SubmitReviewInput,
};

pub trait ArtifactStore: Send + Sync {
    fn get_version(
        &self,
        artifact_id: &str,
        version: u32,
    ) -> Result<ArtifactVersion, ArtifactError>;
}

static ARTIFACT_LOCKS: OnceLock<Mutex<BTreeMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();

#[derive(Debug, Default, Clone)]
pub struct LocalArtifactStore;

impl LocalArtifactStore {
    pub fn new() -> Self {
        Self
    }

    fn with_lock<T>(
        project_artifacts_dir: &Path,
        artifact_id: &str,
        f: impl FnOnce() -> Result<T, ArtifactError>,
    ) -> Result<T, ArtifactError> {
        validate_safe_id(artifact_id)?;
        let base = fs::canonicalize(project_artifacts_dir)
            .unwrap_or_else(|_| project_artifacts_dir.to_path_buf());
        let key = base.join(artifact_id);
        let registry = ARTIFACT_LOCKS.get_or_init(|| Mutex::new(BTreeMap::new()));
        let mutex = {
            let mut map = registry
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            map.entry(key)
                .or_insert_with(|| Arc::new(Mutex::new(())))
                .clone()
        };
        let _guard = mutex
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        f()
    }

    fn artifact_dir(
        project_artifacts_dir: &Path,
        artifact_id: &str,
    ) -> Result<PathBuf, ArtifactError> {
        validate_safe_id(artifact_id)?;
        Ok(project_artifacts_dir.join(artifact_id))
    }

    fn version_path(
        project_artifacts_dir: &Path,
        artifact_id: &str,
        version: u32,
    ) -> Result<PathBuf, ArtifactError> {
        Ok(Self::artifact_dir(project_artifacts_dir, artifact_id)?
            .join("versions")
            .join(format!("v{version}.json")))
    }

    fn reviews_path(
        project_artifacts_dir: &Path,
        artifact_id: &str,
    ) -> Result<PathBuf, ArtifactError> {
        Ok(Self::artifact_dir(project_artifacts_dir, artifact_id)?
            .join("reviews")
            .join("reviews.json"))
    }

    fn acceptances_path(
        project_artifacts_dir: &Path,
        artifact_id: &str,
    ) -> Result<PathBuf, ArtifactError> {
        Ok(Self::artifact_dir(project_artifacts_dir, artifact_id)?
            .join("acceptances")
            .join("acceptances.json"))
    }

    fn shares_path(
        project_artifacts_dir: &Path,
        artifact_id: &str,
    ) -> Result<PathBuf, ArtifactError> {
        Ok(Self::artifact_dir(project_artifacts_dir, artifact_id)?
            .join("shares")
            .join("shares.json"))
    }

    pub fn create_version(
        &self,
        project_artifacts_dir: &Path,
        input: CreateArtifactVersionInput,
    ) -> Result<ArtifactVersion, ArtifactError> {
        validate_safe_id(&input.project_id)?;
        validate_safe_id(&input.task_id)?;
        validate_safe_id(&input.account_id)?;
        if input.title.trim().is_empty() {
            return Err(ArtifactError::InvalidInput(
                "artifact title cannot be empty".into(),
            ));
        }

        let artifact_id = match input.artifact_id {
            Some(id) => {
                validate_safe_id(&id)?;
                id
            }
            None => format!("art-{}", &Uuid::new_v4().simple().to_string()[..10]),
        };

        Self::with_lock(project_artifacts_dir, &artifact_id, || {
            let existing_versions = self.list_versions_raw(project_artifacts_dir, &artifact_id)?;
            if let Some(first) = existing_versions.first() {
                if first.project_id != input.project_id {
                    return Err(ArtifactError::CrossProjectForbidden {
                        expected_project: first.project_id.clone(),
                        actual_project: input.project_id,
                    });
                }
            }
            let next_ver = existing_versions
                .iter()
                .map(|v| v.version)
                .max()
                .unwrap_or(0)
                + 1;

            let path = Self::version_path(project_artifacts_dir, &artifact_id, next_ver)?;
            if path.exists() {
                return Err(ArtifactError::ImmutableVersionExists {
                    artifact_id: artifact_id.clone(),
                    version: next_ver,
                });
            }

            let mut version = ArtifactVersion {
                artifact_id: artifact_id.clone(),
                version: next_ver,
                project_id: input.project_id,
                task_id: input.task_id,
                account_id: input.account_id,
                kind: input.kind,
                format: input.format,
                title: input.title.trim().to_string(),
                summary: input.summary,
                body_markdown: input.body_markdown,
                tables: input.tables,
                citations: input.citations,
                evidence_gaps: input.evidence_gaps,
                input_versions: input.input_versions,
                producer: input.producer,
                content_sha256: String::new(),
                created_at: Utc::now().to_rfc3339(),
            };
            version.content_sha256 = version.compute_content_sha256()?;

            let json_bytes = serde_json::to_vec_pretty(&version)?;
            atomic_write_verified(&path, &json_bytes)?;

            // Per 01 §4: new version preserves old reviews and marks them stale.
            if next_ver > 1 {
                let mut reviews =
                    self.list_reviews_unlocked(project_artifacts_dir, &artifact_id)?;
                let mut changed = false;
                for r in &mut reviews {
                    if r.artifact_version < next_ver && r.status != ReviewStatus::Stale {
                        r.status = ReviewStatus::Stale;
                        r.stale_reason = Some(format!(
                            "已有新版本 v{next_ver}，原针对 v{} 的审查已标为过期",
                            r.artifact_version
                        ));
                        changed = true;
                    }
                }
                if changed {
                    let rev_bytes = serde_json::to_vec_pretty(&reviews)?;
                    atomic_write_verified(
                        &Self::reviews_path(project_artifacts_dir, &artifact_id)?,
                        &rev_bytes,
                    )?;
                }
            }

            Ok(version)
        })
    }

    pub fn load_version(
        &self,
        project_artifacts_dir: &Path,
        artifact_id: &str,
        version: u32,
    ) -> Result<ArtifactVersion, ArtifactError> {
        let path = Self::version_path(project_artifacts_dir, artifact_id, version)?;
        if !path.is_file() {
            return Err(ArtifactError::VersionNotFound {
                artifact_id: artifact_id.to_string(),
                version,
            });
        }
        let raw = fs::read_to_string(&path)?;
        let parsed: ArtifactVersion = serde_json::from_str(&raw)?;
        parsed.verify_integrity()?;
        Ok(parsed)
    }

    fn list_versions_raw(
        &self,
        project_artifacts_dir: &Path,
        artifact_id: &str,
    ) -> Result<Vec<ArtifactVersion>, ArtifactError> {
        let dir = Self::artifact_dir(project_artifacts_dir, artifact_id)?.join("versions");
        if !dir.is_dir() {
            return Ok(Vec::new());
        }
        let mut versions = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("json") {
                let raw = fs::read_to_string(&path)?;
                let parsed: ArtifactVersion = serde_json::from_str(&raw)?;
                parsed.verify_integrity()?;
                versions.push(parsed);
            }
        }
        versions.sort_by_key(|v| v.version);
        Ok(versions)
    }

    fn list_reviews_unlocked(
        &self,
        project_artifacts_dir: &Path,
        artifact_id: &str,
    ) -> Result<Vec<ArtifactReview>, ArtifactError> {
        let path = Self::reviews_path(project_artifacts_dir, artifact_id)?;
        if !path.is_file() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn list_reviews(
        &self,
        project_artifacts_dir: &Path,
        artifact_id: &str,
    ) -> Result<Vec<ArtifactReview>, ArtifactError> {
        Self::with_lock(project_artifacts_dir, artifact_id, || {
            self.list_reviews_unlocked(project_artifacts_dir, artifact_id)
        })
    }

    fn list_acceptances_unlocked(
        &self,
        project_artifacts_dir: &Path,
        artifact_id: &str,
    ) -> Result<Vec<AcceptanceRecord>, ArtifactError> {
        let path = Self::acceptances_path(project_artifacts_dir, artifact_id)?;
        if !path.is_file() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn list_acceptances(
        &self,
        project_artifacts_dir: &Path,
        artifact_id: &str,
    ) -> Result<Vec<AcceptanceRecord>, ArtifactError> {
        Self::with_lock(project_artifacts_dir, artifact_id, || {
            self.list_acceptances_unlocked(project_artifacts_dir, artifact_id)
        })
    }

    fn list_shares_unlocked(
        &self,
        project_artifacts_dir: &Path,
        artifact_id: &str,
    ) -> Result<Vec<SharedArtifactReceipt>, ArtifactError> {
        let path = Self::shares_path(project_artifacts_dir, artifact_id)?;
        if !path.is_file() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn list_shares(
        &self,
        project_artifacts_dir: &Path,
        artifact_id: &str,
    ) -> Result<Vec<SharedArtifactReceipt>, ArtifactError> {
        Self::with_lock(project_artifacts_dir, artifact_id, || {
            self.list_shares_unlocked(project_artifacts_dir, artifact_id)
        })
    }

    pub fn add_review(
        &self,
        project_artifacts_dir: &Path,
        input: SubmitReviewInput,
    ) -> Result<ArtifactReview, ArtifactError> {
        Self::with_lock(project_artifacts_dir, &input.artifact_id, || {
            let version = self.load_version(
                project_artifacts_dir,
                &input.artifact_id,
                input.artifact_version,
            )?;
            let mut reviews =
                self.list_reviews_unlocked(project_artifacts_dir, &input.artifact_id)?;
            let review = ArtifactReview {
                review_id: format!("rev-{}", &Uuid::new_v4().simple().to_string()[..10]),
                artifact_id: input.artifact_id.clone(),
                artifact_version: version.version,
                artifact_sha256: version.content_sha256,
                reviewer_type: input.reviewer_type,
                reviewer_id: input.reviewer_id,
                reviewer_name: input.reviewer_name,
                cli: input.cli,
                model_id: input.model_id,
                status: input.status,
                findings: input.findings,
                summary: input.summary,
                created_at: Utc::now().to_rfc3339(),
                stale_reason: None,
            };
            reviews.push(review.clone());
            let bytes = serde_json::to_vec_pretty(&reviews)?;
            atomic_write_verified(
                &Self::reviews_path(project_artifacts_dir, &input.artifact_id)?,
                &bytes,
            )?;
            Ok(review)
        })
    }

    pub fn resolve_review_finding(
        &self,
        project_artifacts_dir: &Path,
        artifact_id: &str,
        review_id: &str,
        finding_id: &str,
    ) -> Result<ArtifactReview, ArtifactError> {
        Self::with_lock(project_artifacts_dir, artifact_id, || {
            let mut reviews = self.list_reviews_unlocked(project_artifacts_dir, artifact_id)?;
            let mut updated = None;
            for rev in &mut reviews {
                if rev.review_id == review_id {
                    let mut matched = false;
                    for f in &mut rev.findings {
                        if f.finding_id == finding_id {
                            f.resolved = true;
                            matched = true;
                        }
                    }
                    if matched {
                        updated = Some(rev.clone());
                    }
                }
            }
            let found = updated.ok_or_else(|| {
                ArtifactError::NotFound(format!("review finding {review_id}/{finding_id}"))
            })?;
            let bytes = serde_json::to_vec_pretty(&reviews)?;
            atomic_write_verified(
                &Self::reviews_path(project_artifacts_dir, artifact_id)?,
                &bytes,
            )?;
            Ok(found)
        })
    }

    fn precheck_acceptance_unlocked(
        &self,
        project_artifacts_dir: &Path,
        input: &AcceptArtifactInput,
    ) -> Result<ArtifactVersion, ArtifactError> {
        if input.actor_type != AcceptanceActorType::Human {
            return Err(ArtifactError::AgentAcceptanceForbidden);
        }
        let version = self.load_version(
            project_artifacts_dir,
            &input.artifact_id,
            input.artifact_version,
        )?;
        if version.project_id != input.project_id {
            return Err(ArtifactError::CrossProjectForbidden {
                expected_project: version.project_id,
                actual_project: input.project_id.clone(),
            });
        }
        if input.decision == AcceptanceDecision::Accepted {
            let reviews = self.list_reviews_unlocked(project_artifacts_dir, &input.artifact_id)?;
            let has_blocking = reviews.iter().any(|r| {
                r.artifact_version == input.artifact_version
                    && r.status != ReviewStatus::Stale
                    && r.findings
                        .iter()
                        .any(|f| f.severity == "blocking" && !f.resolved)
            });
            let has_comment = input
                .comment
                .as_deref()
                .map(|c| !c.trim().is_empty())
                .unwrap_or(false);
            if has_blocking && !has_comment {
                return Err(ArtifactError::BlockingFindingsUnresolved {
                    artifact_id: input.artifact_id.clone(),
                    version: input.artifact_version,
                });
            }
        }
        Ok(version)
    }

    pub fn precheck_acceptance(
        &self,
        project_artifacts_dir: &Path,
        input: &AcceptArtifactInput,
    ) -> Result<ArtifactVersion, ArtifactError> {
        Self::with_lock(project_artifacts_dir, &input.artifact_id, || {
            self.precheck_acceptance_unlocked(project_artifacts_dir, input)
        })
    }

    pub fn accept_version(
        &self,
        project_artifacts_dir: &Path,
        input: AcceptArtifactInput,
        cloud_acceptance_id: Option<String>,
        cloud_synced: bool,
    ) -> Result<AcceptanceRecord, ArtifactError> {
        Self::with_lock(project_artifacts_dir, &input.artifact_id.clone(), || {
            let version = self.precheck_acceptance_unlocked(project_artifacts_dir, &input)?;

            let mut acceptances =
                self.list_acceptances_unlocked(project_artifacts_dir, &input.artifact_id)?;
            let record = AcceptanceRecord {
                acceptance_id: cloud_acceptance_id.unwrap_or_else(|| {
                    format!("acc-{}", &Uuid::new_v4().simple().to_string()[..10])
                }),
                project_id: input.project_id,
                artifact_id: input.artifact_id.clone(),
                artifact_version: version.version,
                artifact_sha256: version.content_sha256,
                actor_account_id: input.actor_account_id,
                actor_display_name: input.actor_display_name,
                actor_type: AcceptanceActorType::Human,
                decision: input.decision,
                comment: input.comment,
                note_does_not_authorize_prod: true,
                accepted_at: Utc::now().to_rfc3339(),
                cloud_synced,
            };
            acceptances.push(record.clone());
            let bytes = serde_json::to_vec_pretty(&acceptances)?;
            atomic_write_verified(
                &Self::acceptances_path(project_artifacts_dir, &input.artifact_id)?,
                &bytes,
            )?;
            Ok(record)
        })
    }

    pub fn record_share(
        &self,
        project_artifacts_dir: &Path,
        expected_project_id: &str,
        artifact_id: &str,
        version: u32,
        receipt: SharedArtifactReceipt,
    ) -> Result<SharedArtifactReceipt, ArtifactError> {
        Self::with_lock(project_artifacts_dir, artifact_id, || {
            let ver = self.load_version(project_artifacts_dir, artifact_id, version)?;
            if ver.project_id != expected_project_id {
                return Err(ArtifactError::CrossProjectForbidden {
                    expected_project: expected_project_id.to_string(),
                    actual_project: ver.project_id,
                });
            }
            if receipt.content_sha256 != ver.content_sha256
                || receipt.verified_sha256 != ver.content_sha256
            {
                return Err(ArtifactError::HashMismatch {
                    artifact_id: artifact_id.to_string(),
                    version,
                    expected: ver.content_sha256,
                    actual: receipt.verified_sha256,
                });
            }
            let mut shares = self.list_shares_unlocked(project_artifacts_dir, artifact_id)?;
            shares.push(receipt.clone());
            let bytes = serde_json::to_vec_pretty(&shares)?;
            atomic_write_verified(
                &Self::shares_path(project_artifacts_dir, artifact_id)?,
                &bytes,
            )?;
            Ok(receipt)
        })
    }

    pub fn get_bundle(
        &self,
        project_artifacts_dir: &Path,
        expected_project_id: &str,
        artifact_id: &str,
    ) -> Result<ArtifactBundleView, ArtifactError> {
        Self::with_lock(project_artifacts_dir, artifact_id, || {
            let versions = self.list_versions_raw(project_artifacts_dir, artifact_id)?;
            let latest = versions
                .last()
                .ok_or_else(|| ArtifactError::NotFound(artifact_id.to_string()))?;
            if latest.project_id != expected_project_id {
                return Err(ArtifactError::CrossProjectForbidden {
                    expected_project: expected_project_id.to_string(),
                    actual_project: latest.project_id.clone(),
                });
            }
            let reviews = self.list_reviews_unlocked(project_artifacts_dir, artifact_id)?;
            let acceptances = self.list_acceptances_unlocked(project_artifacts_dir, artifact_id)?;
            let shares = self.list_shares_unlocked(project_artifacts_dir, artifact_id)?;
            Ok(ArtifactBundleView {
                artifact_id: latest.artifact_id.clone(),
                project_id: latest.project_id.clone(),
                task_id: latest.task_id.clone(),
                title: latest.title.clone(),
                kind: latest.kind.clone(),
                latest_version: latest.version,
                versions,
                reviews,
                acceptances,
                shares,
            })
        })
    }

    pub fn list_project_bundles(
        &self,
        project_artifacts_dir: &Path,
        expected_project_id: &str,
    ) -> Result<Vec<ArtifactBundleView>, ArtifactError> {
        if !project_artifacts_dir.is_dir() {
            return Ok(Vec::new());
        }
        let mut bundles = Vec::new();
        for entry in fs::read_dir(project_artifacts_dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if name == "exports" || name.starts_with('.') {
                continue;
            }
            if path.join("versions").is_dir() {
                let bundle = self.get_bundle(project_artifacts_dir, expected_project_id, name)?;
                bundles.push(bundle);
            }
        }
        bundles.sort_by(|a, b| {
            let a_time = a
                .versions
                .last()
                .map(|v| v.created_at.as_str())
                .unwrap_or("");
            let b_time = b
                .versions
                .last()
                .map(|v| v.created_at.as_str())
                .unwrap_or("");
            b_time.cmp(a_time)
        });
        Ok(bundles)
    }

    pub fn diff_versions(
        &self,
        project_artifacts_dir: &Path,
        expected_project_id: &str,
        artifact_id: &str,
        from_version: u32,
        to_version: u32,
    ) -> Result<ArtifactDiff, ArtifactError> {
        let from = self.load_version(project_artifacts_dir, artifact_id, from_version)?;
        let to = self.load_version(project_artifacts_dir, artifact_id, to_version)?;
        if from.project_id != expected_project_id || to.project_id != expected_project_id {
            return Err(ArtifactError::CrossProjectForbidden {
                expected_project: expected_project_id.to_string(),
                actual_project: from.project_id,
            });
        }
        diff_artifact_versions(&from, &to)
    }

    pub fn export_version(
        &self,
        project_artifacts_dir: &Path,
        expected_project_id: &str,
        artifact_id: &str,
        version: u32,
        format: ExportFormat,
        pdf_font_override: Option<&ParsedTtf>,
    ) -> Result<ExportResult, ArtifactError> {
        self.export_version_with_bundled_font(
            project_artifacts_dir,
            expected_project_id,
            artifact_id,
            version,
            format,
            None,
            pdf_font_override,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn export_version_with_bundled_font(
        &self,
        project_artifacts_dir: &Path,
        expected_project_id: &str,
        artifact_id: &str,
        version: u32,
        format: ExportFormat,
        bundled_pdf_font_path: Option<&Path>,
        pdf_font_override: Option<&ParsedTtf>,
    ) -> Result<ExportResult, ArtifactError> {
        let art = self.load_version(project_artifacts_dir, artifact_id, version)?;
        let reviews = self.list_reviews(project_artifacts_dir, artifact_id)?;
        let acceptances = self.list_acceptances(project_artifacts_dir, artifact_id)?;
        let shares = self.list_shares(project_artifacts_dir, artifact_id)?;
        let exports_dir = project_artifacts_dir.join("exports");
        export_artifact_version_with_bundled_font(
            &exports_dir,
            expected_project_id,
            &art,
            &reviews,
            &acceptances,
            &shares,
            format,
            bundled_pdf_font_path,
            pdf_font_override,
        )
    }
}

/// Directory-scoped `ArtifactStore` adapter implementing the original trait.
pub struct ProjectArtifactStore {
    root: PathBuf,
    inner: LocalArtifactStore,
}

impl ProjectArtifactStore {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            inner: LocalArtifactStore::new(),
        }
    }
}

impl ArtifactStore for ProjectArtifactStore {
    fn get_version(
        &self,
        artifact_id: &str,
        version: u32,
    ) -> Result<ArtifactVersion, ArtifactError> {
        self.inner.load_version(&self.root, artifact_id, version)
    }
}
