use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use chrono::{DateTime, Duration, Utc};
use rj_journal::atomic_write_verified;
use serde::{Deserialize, Serialize};

use crate::error::KnowledgeError;
use crate::types::{
    CachedControlledLink, EvidenceType, FileCoverageSummary, KnowledgeSearchHit,
    KnowledgeSnapshotInfo, SnippetAccessChannel, SnippetQuotaSnapshot, DAILY_MAX_BYTES,
    DAILY_MAX_LINES, ROLLING_30D_MAX_PERCENT, ROLLING_WINDOW_DAYS, RUN_MAX_BYTES, RUN_MAX_LINES,
    SINGLE_MAX_BYTES, SINGLE_MAX_LINES,
};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct DailyUsageCounter {
    lines: u32,
    bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct RunUsageCounter {
    seen_ranges: BTreeSet<String>,
    lines: u32,
    bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FileCoverageEntry {
    evidence_id: String,
    start: u32,
    end: u32,
    recorded_at: String,
    channel: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct File30dRecord {
    repo: String,
    canonical_file_path: String,
    content_fingerprint: String,
    total_lines: u32,
    inherited_from_path: Option<String>,
    entries: Vec<FileCoverageEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct PersistedLedger {
    pinned_snapshots: BTreeMap<String, String>,
    daily_usage: BTreeMap<String, DailyUsageCounter>,
    run_usage: BTreeMap<String, RunUsageCounter>,
    file_30d: BTreeMap<String, File30dRecord>,
    path_aliases: BTreeMap<String, String>,
    fingerprint_paths: BTreeMap<String, String>,
    suspended_accounts: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct PersistedSearchCache {
    snapshot: Option<KnowledgeSnapshotInfo>,
    hits: Vec<KnowledgeSearchHit>,
    cached_links: Vec<CachedControlledLink>,
    latest_server_quota: Option<SnippetQuotaSnapshot>,
}

static KNOWLEDGE_STORE_LOCKS: OnceLock<Mutex<BTreeMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();

/// Client-side knowledge cache, task snapshot pin store, and 30-day rolling snippet ledger.
/// Persisted under `<project_dir>/knowledge-cache/`.
#[derive(Debug, Clone)]
pub struct LocalKnowledgeStore {
    root_dir: PathBuf,
}

impl LocalKnowledgeStore {
    pub fn open(knowledge_cache_dir: impl AsRef<Path>) -> Result<Self, KnowledgeError> {
        let raw = knowledge_cache_dir.as_ref().to_path_buf();
        fs::create_dir_all(&raw)?;
        fs::create_dir_all(raw.join("links"))?;
        let root_dir = fs::canonicalize(&raw).unwrap_or(raw);
        Ok(Self { root_dir })
    }

    fn with_store_lock<T>(
        &self,
        f: impl FnOnce() -> Result<T, KnowledgeError>,
    ) -> Result<T, KnowledgeError> {
        let registry = KNOWLEDGE_STORE_LOCKS.get_or_init(|| Mutex::new(BTreeMap::new()));
        let mutex = {
            let mut map = registry
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            map.entry(self.root_dir.clone())
                .or_insert_with(|| Arc::new(Mutex::new(())))
                .clone()
        };
        let _guard = mutex
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        f()
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    fn ledger_path(&self) -> PathBuf {
        self.root_dir.join("ledger.json")
    }

    fn cache_path(&self) -> PathBuf {
        self.root_dir.join("search_cache.json")
    }

    fn load_ledger(&self) -> Result<PersistedLedger, KnowledgeError> {
        let path = self.ledger_path();
        if !path.is_file() {
            return Ok(PersistedLedger::default());
        }
        let raw = fs::read_to_string(&path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    fn save_ledger(&self, ledger: &PersistedLedger) -> Result<(), KnowledgeError> {
        let bytes = serde_json::to_vec_pretty(ledger)?;
        atomic_write_verified(&self.ledger_path(), &bytes)?;
        Ok(())
    }

    fn load_cache(&self) -> Result<PersistedSearchCache, KnowledgeError> {
        let path = self.cache_path();
        if !path.is_file() {
            return Ok(PersistedSearchCache::default());
        }
        let raw = fs::read_to_string(&path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    fn save_cache(&self, cache: &PersistedSearchCache) -> Result<(), KnowledgeError> {
        let bytes = serde_json::to_vec_pretty(cache)?;
        atomic_write_verified(&self.cache_path(), &bytes)?;
        Ok(())
    }

    /// Pins `knowledge_snapshot_id` for `task_id` once (01 §7: never mixes multiple commits).
    pub fn pin_task_snapshot(
        &self,
        task_id: &str,
        snapshot_id: &str,
    ) -> Result<String, KnowledgeError> {
        self.with_store_lock(|| {
            let mut ledger = self.load_ledger()?;
            if let Some(existing) = ledger.pinned_snapshots.get(task_id) {
                if existing != snapshot_id {
                    return Err(KnowledgeError::SnapshotMismatch(format!(
                        "task {task_id} is pinned to {existing}, cannot switch to {snapshot_id}"
                    )));
                }
                return Ok(existing.clone());
            }
            ledger
                .pinned_snapshots
                .insert(task_id.to_string(), snapshot_id.to_string());
            self.save_ledger(&ledger)?;
            Ok(snapshot_id.to_string())
        })
    }

    pub fn pinned_task_snapshot(&self, task_id: &str) -> Result<Option<String>, KnowledgeError> {
        self.with_store_lock(|| {
            let ledger = self.load_ledger()?;
            Ok(ledger.pinned_snapshots.get(task_id).cloned())
        })
    }

    /// Registers a file rename so rolling 30-day coverage inherits the old path's budget.
    pub fn register_path_rename(
        &self,
        project_id: &str,
        old_path: &str,
        new_path: &str,
    ) -> Result<(), KnowledgeError> {
        self.with_store_lock(|| {
            let mut ledger = self.load_ledger()?;
            let old_key = format!("{project_id}::{old_path}");
            let canonical = ledger
                .path_aliases
                .get(&old_key)
                .cloned()
                .unwrap_or_else(|| old_path.to_string());
            ledger
                .path_aliases
                .insert(format!("{project_id}::{new_path}"), canonical);
            self.save_ledger(&ledger)?;
            Ok(())
        })
    }

    /// Registers a minor commit fingerprint mapping so coverage inherits without resetting 20%.
    pub fn register_minor_commit_fingerprint(
        &self,
        project_id: &str,
        canonical_file_path: &str,
        fingerprint: &str,
    ) -> Result<(), KnowledgeError> {
        self.with_store_lock(|| {
            let mut ledger = self.load_ledger()?;
            let key = format!("{project_id}::{fingerprint}");
            ledger
                .fingerprint_paths
                .entry(key)
                .or_insert_with(|| canonical_file_path.to_string());
            self.save_ledger(&ledger)?;
            Ok(())
        })
    }

    fn resolve_canonical_path(
        ledger: &PersistedLedger,
        project_id: &str,
        raw_path: &str,
        fingerprint: &str,
    ) -> String {
        if let Some(mapped) = ledger
            .path_aliases
            .get(&format!("{project_id}::{raw_path}"))
        {
            return mapped.clone();
        }
        if let Some(mapped) = ledger
            .fingerprint_paths
            .get(&format!("{project_id}::{fingerprint}"))
        {
            return mapped.clone();
        }
        raw_path.to_string()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn check_and_record_snippet(
        &self,
        account_id: &str,
        project_id: &str,
        run_id: &str,
        repo: &str,
        raw_file_path: &str,
        content_fingerprint: &str,
        evidence_id: &str,
        line_start: u32,
        line_end: u32,
        byte_count: u64,
        total_lines: u32,
        channel: SnippetAccessChannel,
        now: DateTime<Utc>,
    ) -> Result<SnippetQuotaSnapshot, KnowledgeError> {
        if line_end < line_start || line_start == 0 {
            return Err(KnowledgeError::InvalidInput(format!(
                "invalid line range [{line_start}..{line_end}]"
            )));
        }
        let line_count = line_end - line_start + 1;
        if line_count > SINGLE_MAX_LINES || byte_count > SINGLE_MAX_BYTES {
            return Err(KnowledgeError::QuotaExceeded(format!(
                "single snippet {line_count} lines / {byte_count} bytes exceeds {SINGLE_MAX_LINES} lines / {SINGLE_MAX_BYTES} bytes"
            )));
        }

        self.with_store_lock(|| {
            let mut ledger = self.load_ledger()?;
            let acc_proj_key = format!("{account_id}::{project_id}");
            if let Some(reason) = ledger.suspended_accounts.get(&acc_proj_key) {
                return Err(KnowledgeError::SnippetSuspended(reason.clone()));
            }

            let canonical_path =
                Self::resolve_canonical_path(&ledger, project_id, raw_file_path, content_fingerprint);
            let file_key = format!("{account_id}::{project_id}::{repo}::{canonical_path}");
            let cutoff = now - Duration::days(ROLLING_WINDOW_DAYS);

            let rec = ledger
                .file_30d
                .entry(file_key)
                .or_insert_with(|| File30dRecord {
                    repo: repo.to_string(),
                    canonical_file_path: canonical_path.clone(),
                    content_fingerprint: content_fingerprint.to_string(),
                    total_lines,
                    inherited_from_path: if canonical_path != raw_file_path {
                        Some(canonical_path.clone())
                    } else {
                        None
                    },
                    entries: Vec::new(),
                });

            // Prune entries older than 30 days.
            if canonical_path != raw_file_path && rec.inherited_from_path.is_none() {
                rec.inherited_from_path = Some(canonical_path.clone());
            }
            rec.entries.retain(|e| {
                DateTime::parse_from_rfc3339(&e.recorded_at)
                    .map(|dt| dt.with_timezone(&Utc) >= cutoff)
                    .unwrap_or(false)
            });
            if total_lines > 0 {
                rec.total_lines = total_lines;
            }

            let mut covered: BTreeSet<u32> = BTreeSet::new();
            for e in &rec.entries {
                for ln in e.start..=e.end {
                    covered.insert(ln);
                }
                if e.evidence_id != evidence_id {
                    let overlaps = e.start.max(line_start) <= e.end.min(line_end);
                    let adjacent = (line_start == e.end + 1) || (line_end + 1 == e.start);
                    if overlaps || adjacent {
                        let msg = format!(
                            "sequential/overlapping traversal blocked on {raw_file_path}: [{line_start}..{line_end}] vs [{}..{}]",
                            e.start, e.end
                        );
                        ledger.suspended_accounts.insert(acc_proj_key, msg.clone());
                        self.save_ledger(&ledger)?;
                        return Err(KnowledgeError::SequentialOrOverlappingBlocked(msg));
                    }
                }
            }

            let mut projected = covered.clone();
            for ln in line_start..=line_end {
                projected.insert(ln);
            }
            if rec.total_lines > 0
                && (projected.len() as u64 * 100)
                    > (rec.total_lines as u64 * ROLLING_30D_MAX_PERCENT as u64)
            {
                return Err(KnowledgeError::QuotaExceeded(format!(
                    "30-day rolling file coverage {}/{} lines exceeds {}% on {}",
                    projected.len(),
                    rec.total_lines,
                    ROLLING_30D_MAX_PERCENT,
                    canonical_path
                )));
            }

            let run_key = format!("{account_id}::{project_id}::{run_id}");
            let dedup_token = format!("{canonical_path}:{line_start}-{line_end}");
            let run_rec = ledger.run_usage.entry(run_key).or_default();
            let (add_run_lines, add_run_bytes) = if run_rec.seen_ranges.contains(&dedup_token) {
                (0, 0)
            } else {
                (line_count, byte_count)
            };
            if run_rec.lines + add_run_lines > RUN_MAX_LINES
                || run_rec.bytes + add_run_bytes > RUN_MAX_BYTES
            {
                return Err(KnowledgeError::QuotaExceeded(format!(
                    "per-run quota exceeded for {run_id}: {} lines / {} bytes",
                    run_rec.lines + add_run_lines,
                    run_rec.bytes + add_run_bytes
                )));
            }

            let day_key = format!("{account_id}::{project_id}::{}", now.format("%Y-%m-%d"));
            let day_rec = ledger.daily_usage.entry(day_key).or_default();
            if day_rec.lines + line_count > DAILY_MAX_LINES
                || day_rec.bytes + byte_count > DAILY_MAX_BYTES
            {
                return Err(KnowledgeError::QuotaExceeded(format!(
                    "daily quota exceeded: {} lines / {} bytes",
                    day_rec.lines + line_count,
                    day_rec.bytes + byte_count
                )));
            }

            // Commit atomic ledger update.
            rec.entries.push(FileCoverageEntry {
                evidence_id: evidence_id.to_string(),
                start: line_start,
                end: line_end,
                recorded_at: now.to_rfc3339(),
                channel: channel.as_str().to_string(),
            });
            ledger
                .fingerprint_paths
                .entry(format!("{project_id}::{content_fingerprint}"))
                .or_insert_with(|| canonical_path.clone());
            run_rec.seen_ranges.insert(dedup_token);
            run_rec.lines += add_run_lines;
            run_rec.bytes += add_run_bytes;
            day_rec.lines += line_count;
            day_rec.bytes += byte_count;
            self.save_ledger(&ledger)?;

            Self::quota_snapshot_from_ledger(&ledger, account_id, project_id, Some(run_id), now)
        })
    }

    pub fn quota_snapshot(
        &self,
        account_id: &str,
        project_id: &str,
        run_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<SnippetQuotaSnapshot, KnowledgeError> {
        self.with_store_lock(|| {
            let ledger = self.load_ledger()?;
            Self::quota_snapshot_from_ledger(&ledger, account_id, project_id, run_id, now)
        })
    }

    fn quota_snapshot_from_ledger(
        ledger: &PersistedLedger,
        account_id: &str,
        project_id: &str,
        run_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<SnippetQuotaSnapshot, KnowledgeError> {
        let day_key = format!("{account_id}::{project_id}::{}", now.format("%Y-%m-%d"));
        let day = ledger
            .daily_usage
            .get(&day_key)
            .cloned()
            .unwrap_or_default();
        let run = run_id
            .and_then(|rid| {
                ledger
                    .run_usage
                    .get(&format!("{account_id}::{project_id}::{rid}"))
            })
            .cloned()
            .unwrap_or_default();

        let cutoff = now - Duration::days(ROLLING_WINDOW_DAYS);
        let prefix = format!("{account_id}::{project_id}::");
        let suspended = ledger
            .suspended_accounts
            .get(&format!("{account_id}::{project_id}"))
            .cloned();

        let mut file_ledgers = Vec::new();
        for (k, rec) in &ledger.file_30d {
            if !k.starts_with(&prefix) {
                continue;
            }
            let mut covered: BTreeSet<u32> = BTreeSet::new();
            for e in &rec.entries {
                if DateTime::parse_from_rfc3339(&e.recorded_at)
                    .map(|dt| dt.with_timezone(&Utc) >= cutoff)
                    .unwrap_or(false)
                {
                    for ln in e.start..=e.end {
                        covered.insert(ln);
                    }
                }
            }
            let pct = if rec.total_lines > 0 {
                ((covered.len() as u64 * 100) / rec.total_lines as u64) as u32
            } else {
                0
            };
            file_ledgers.push(FileCoverageSummary {
                repo: rec.repo.clone(),
                canonical_file_path: rec.canonical_file_path.clone(),
                content_fingerprint: rec.content_fingerprint.clone(),
                covered_lines: covered.len() as u32,
                total_lines: rec.total_lines,
                coverage_percent: pct,
                inherited_from_path: rec.inherited_from_path.clone(),
                suspended: suspended.is_some(),
            });
        }

        Ok(SnippetQuotaSnapshot {
            single_max_lines: SINGLE_MAX_LINES,
            single_max_bytes: SINGLE_MAX_BYTES,
            run_max_lines: RUN_MAX_LINES,
            run_max_bytes: RUN_MAX_BYTES,
            daily_max_lines: DAILY_MAX_LINES,
            daily_max_bytes: DAILY_MAX_BYTES,
            rolling_30d_max_percent: ROLLING_30D_MAX_PERCENT,
            run_used_lines: run.lines,
            run_used_bytes: run.bytes,
            daily_used_lines: day.lines,
            daily_used_bytes: day.bytes,
            remaining_quota: DAILY_MAX_LINES.saturating_sub(day.lines),
            suspended_reason: suspended,
            file_ledgers,
        })
    }

    pub fn update_search_cache(
        &self,
        snapshot: &KnowledgeSnapshotInfo,
        hits: &[KnowledgeSearchHit],
        quota: Option<&SnippetQuotaSnapshot>,
    ) -> Result<(), KnowledgeError> {
        self.with_store_lock(|| {
            let mut cache = self.load_cache()?;
            cache.snapshot = Some(snapshot.clone());
            let mut by_id: BTreeMap<String, KnowledgeSearchHit> = cache
                .hits
                .into_iter()
                .map(|h| (h.evidence_id.clone(), h))
                .collect();
            for h in hits {
                by_id.insert(h.evidence_id.clone(), h.clone());
            }
            cache.hits = by_id.into_values().collect();
            if let Some(q) = quota {
                cache.latest_server_quota = Some(q.clone());
            }
            self.save_cache(&cache)
        })
    }

    pub fn update_server_quota(&self, quota: &SnippetQuotaSnapshot) -> Result<(), KnowledgeError> {
        self.with_store_lock(|| {
            let mut cache = self.load_cache()?;
            cache.latest_server_quota = Some(quota.clone());
            self.save_cache(&cache)
        })
    }

    pub fn record_controlled_link(
        &self,
        entry: CachedControlledLink,
    ) -> Result<KnowledgeSearchHit, KnowledgeError> {
        self.with_store_lock(|| {
            let link_file = self
                .root_dir
                .join("links")
                .join(format!("{}.json", entry.attachment_id));
            let bytes = serde_json::to_vec_pretty(&entry)?;
            atomic_write_verified(&link_file, &bytes)?;

            let mut cache = self.load_cache()?;
            cache
                .cached_links
                .retain(|l| l.attachment_id != entry.attachment_id);
            cache.cached_links.insert(0, entry.clone());

            let hit = KnowledgeSearchHit {
                evidence_id: format!("link-{}", entry.attachment_id),
                project_id: entry.project_id.clone(),
                knowledge_snapshot_id: Some(
                    cache
                        .snapshot
                        .as_ref()
                        .map(|s| s.knowledge_snapshot_id.clone())
                        .unwrap_or_else(|| format!("ks-{}-links", entry.project_id)),
                ),
                product_index_id: None,
                module_dir: None,
                layer: Some("project".into()),
                evidence_type: EvidenceType::ControlledLink,
                title: format!("受控链接：{}", entry.final_url),
                source: format!("ToolBroker 受控抓取 · HTTP {}", entry.status),
                governance_summary: entry.governance_summary.clone(),
                repo: None,
                commit: None,
                file_path: Some(format!(
                    "knowledge-cache/links/{}.json",
                    entry.attachment_id
                )),
                canonical_file_path: None,
                content_fingerprint: Some(entry.body_sha256.clone()),
                line_start: None,
                line_end: None,
                total_lines: Some(entry.line_count),
                parser_version: "egress-link-cache-1.0".into(),
                indexed_at: entry.fetched_at.clone(),
                requires_snippet_capability: false,
                is_realtime: false,
            };
            cache.hits.retain(|h| h.evidence_id != hit.evidence_id);
            cache.hits.push(hit.clone());
            self.save_cache(&cache)?;
            Ok(hit)
        })
    }

    pub fn cached_snapshot(&self) -> Result<Option<KnowledgeSnapshotInfo>, KnowledgeError> {
        self.with_store_lock(|| Ok(self.load_cache()?.snapshot))
    }

    pub fn cached_hits(&self) -> Result<Vec<KnowledgeSearchHit>, KnowledgeError> {
        self.with_store_lock(|| Ok(self.load_cache()?.hits))
    }

    pub fn cached_links(&self) -> Result<Vec<CachedControlledLink>, KnowledgeError> {
        self.with_store_lock(|| Ok(self.load_cache()?.cached_links))
    }

    pub fn latest_server_quota(&self) -> Result<Option<SnippetQuotaSnapshot>, KnowledgeError> {
        self.with_store_lock(|| Ok(self.load_cache()?.latest_server_quota))
    }

    /// Clears a local suspension flag (e.g., when authoritative cloud ledger allows access).
    pub fn clear_suspension(
        &self,
        account_id: &str,
        project_id: &str,
    ) -> Result<(), KnowledgeError> {
        self.with_store_lock(|| {
            let mut ledger = self.load_ledger()?;
            let key = format!("{account_id}::{project_id}");
            if ledger.suspended_accounts.remove(&key).is_some() {
                self.save_ledger(&ledger)?;
            }
            Ok(())
        })
    }
}
