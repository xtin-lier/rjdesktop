//! Version-to-version diffing for ArtifactVersion (markdown body, citations, evidence gaps).

use std::collections::BTreeSet;

use crate::types::{ArtifactDiff, ArtifactError, ArtifactVersion, DiffLine, DiffLineKind};

pub fn diff_artifact_versions(
    from: &ArtifactVersion,
    to: &ArtifactVersion,
) -> Result<ArtifactDiff, ArtifactError> {
    if from.artifact_id != to.artifact_id {
        return Err(ArtifactError::InvalidInput(format!(
            "cannot diff different artifacts: {} vs {}",
            from.artifact_id, to.artifact_id
        )));
    }
    from.verify_integrity()?;
    to.verify_integrity()?;

    let old_lines: Vec<&str> = from.body_markdown.lines().collect();
    let new_lines: Vec<&str> = to.body_markdown.lines().collect();
    let lines = compute_lcs_diff(&old_lines, &new_lines);
    let added_lines = lines
        .iter()
        .filter(|l| l.kind == DiffLineKind::Added)
        .count();
    let removed_lines = lines
        .iter()
        .filter(|l| l.kind == DiffLineKind::Removed)
        .count();

    let from_cite_ids: BTreeSet<&str> = from
        .citations
        .iter()
        .map(|c| c.citation_id.as_str())
        .collect();
    let to_cite_ids: BTreeSet<&str> = to
        .citations
        .iter()
        .map(|c| c.citation_id.as_str())
        .collect();

    let added_citations = to
        .citations
        .iter()
        .filter(|c| !from_cite_ids.contains(c.citation_id.as_str()))
        .cloned()
        .collect::<Vec<_>>();
    let removed_citations = from
        .citations
        .iter()
        .filter(|c| !to_cite_ids.contains(c.citation_id.as_str()))
        .cloned()
        .collect::<Vec<_>>();

    let from_gap_ids: BTreeSet<&str> = from
        .evidence_gaps
        .iter()
        .map(|g| g.gap_id.as_str())
        .collect();
    let to_gap_map: std::collections::BTreeMap<&str, bool> = to
        .evidence_gaps
        .iter()
        .map(|g| (g.gap_id.as_str(), g.resolved))
        .collect();

    let resolved_gaps = from
        .evidence_gaps
        .iter()
        .filter(|g| !g.resolved)
        .filter(|g| match to_gap_map.get(g.gap_id.as_str()) {
            Some(resolved) => *resolved,
            None => true,
        })
        .cloned()
        .collect::<Vec<_>>();

    let added_gaps = to
        .evidence_gaps
        .iter()
        .filter(|g| !from_gap_ids.contains(g.gap_id.as_str()))
        .cloned()
        .collect::<Vec<_>>();

    let summary = format!(
        "v{} → v{}：正文 +{added_lines}/-{removed_lines} 行，引用 +{} / -{}，已补齐缺口 {}，新增缺口 {}",
        from.version,
        to.version,
        added_citations.len(),
        removed_citations.len(),
        resolved_gaps.len(),
        added_gaps.len()
    );

    Ok(ArtifactDiff {
        artifact_id: from.artifact_id.clone(),
        from_version: from.version,
        to_version: to.version,
        from_sha256: from.content_sha256.clone(),
        to_sha256: to.content_sha256.clone(),
        added_lines,
        removed_lines,
        lines,
        added_citations,
        removed_citations,
        resolved_gaps,
        added_gaps,
        summary,
    })
}

fn compute_lcs_diff(old_lines: &[&str], new_lines: &[&str]) -> Vec<DiffLine> {
    let n = old_lines.len();
    let m = new_lines.len();
    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if old_lines[i] == new_lines[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }

    let mut result = Vec::new();
    let mut i = 0usize;
    let mut j = 0usize;
    while i < n && j < m {
        if old_lines[i] == new_lines[j] {
            result.push(DiffLine {
                kind: DiffLineKind::Context,
                old_line: Some(i + 1),
                new_line: Some(j + 1),
                text: old_lines[i].to_string(),
            });
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            result.push(DiffLine {
                kind: DiffLineKind::Removed,
                old_line: Some(i + 1),
                new_line: None,
                text: old_lines[i].to_string(),
            });
            i += 1;
        } else {
            result.push(DiffLine {
                kind: DiffLineKind::Added,
                old_line: None,
                new_line: Some(j + 1),
                text: new_lines[j].to_string(),
            });
            j += 1;
        }
    }
    while i < n {
        result.push(DiffLine {
            kind: DiffLineKind::Removed,
            old_line: Some(i + 1),
            new_line: None,
            text: old_lines[i].to_string(),
        });
        i += 1;
    }
    while j < m {
        result.push(DiffLine {
            kind: DiffLineKind::Added,
            old_line: None,
            new_line: Some(j + 1),
            text: new_lines[j].to_string(),
        });
        j += 1;
    }
    result
}
