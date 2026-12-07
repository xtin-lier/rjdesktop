//! Four-format artifact exporter (Markdown / DOCX / PDF / XLSX) per D07 & A14.
//! All four exporters consume a unified structured representation so citations,
//! evidence gaps, tables, metadata, reviews, and human acceptance records are never dropped.

use std::collections::BTreeMap;
use std::path::Path;

use rj_journal::{atomic_write_verified, validate_safe_id};

use crate::pdf::{render_pdf_blocks_with_bundled, ParsedTtf, PdfBlock};
use crate::types::{
    AcceptanceRecord, ArtifactError, ArtifactReview, ArtifactTable, ArtifactVersion, ExportFormat,
    ExportResult, SharedArtifactReceipt,
};
use crate::zip_writer::ZipArchiveBuilder;

pub fn sanitize_export_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        // Disallow spaces or control characters in Markdown/XML links.
        if !trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Some(trimmed.to_string());
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub fn export_artifact_version(
    exports_dir: &Path,
    expected_project_id: &str,
    artifact: &ArtifactVersion,
    reviews: &[ArtifactReview],
    acceptances: &[AcceptanceRecord],
    shares: &[SharedArtifactReceipt],
    format: ExportFormat,
    pdf_font_override: Option<&ParsedTtf>,
) -> Result<ExportResult, ArtifactError> {
    export_artifact_version_with_bundled_font(
        exports_dir,
        expected_project_id,
        artifact,
        reviews,
        acceptances,
        shares,
        format,
        None,
        pdf_font_override,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn export_artifact_version_with_bundled_font(
    exports_dir: &Path,
    expected_project_id: &str,
    artifact: &ArtifactVersion,
    reviews: &[ArtifactReview],
    acceptances: &[AcceptanceRecord],
    shares: &[SharedArtifactReceipt],
    format: ExportFormat,
    bundled_pdf_font_path: Option<&Path>,
    pdf_font_override: Option<&ParsedTtf>,
) -> Result<ExportResult, ArtifactError> {
    if artifact.project_id != expected_project_id {
        return Err(ArtifactError::CrossProjectForbidden {
            expected_project: expected_project_id.to_string(),
            actual_project: artifact.project_id.clone(),
        });
    }
    artifact.verify_integrity()?;
    validate_safe_id(&artifact.artifact_id)?;

    std::fs::create_dir_all(exports_dir)?;
    let file_name = format!(
        "{}-v{}.{}",
        artifact.artifact_id,
        artifact.version,
        format.extension()
    );
    let out_path = exports_dir.join(&file_name);

    let version_reviews: Vec<&ArtifactReview> = reviews
        .iter()
        .filter(|r| r.artifact_version == artifact.version)
        .collect();
    let version_acceptance = acceptances
        .iter()
        .rfind(|a| a.artifact_version == artifact.version);
    let version_share = shares
        .iter()
        .rfind(|s| s.artifact_version == artifact.version);

    let (bytes, pdf_font_mode, pdf_font_source, pdf_font_path, page_count, warnings) = match format
    {
        ExportFormat::Markdown => {
            let (md, warns) = render_markdown(
                artifact,
                &version_reviews,
                version_acceptance,
                version_share,
            );
            (md.into_bytes(), None, None, None, None, warns)
        }
        ExportFormat::Docx => {
            let (docx, warns) = render_docx(
                artifact,
                &version_reviews,
                version_acceptance,
                version_share,
            )?;
            (docx, None, None, None, None, warns)
        }
        ExportFormat::Xlsx => {
            let (xlsx, warns) = render_xlsx(
                artifact,
                &version_reviews,
                version_acceptance,
                version_share,
            )?;
            (xlsx, None, None, None, None, warns)
        }
        ExportFormat::Pdf => {
            let blocks = build_pdf_blocks(
                artifact,
                &version_reviews,
                version_acceptance,
                version_share,
            );
            let out = render_pdf_blocks_with_bundled(
                &blocks,
                bundled_pdf_font_path,
                pdf_font_override,
                None,
            )?;
            (
                out.bytes,
                Some(out.font_mode),
                Some(out.font_source),
                out.font_path,
                Some(out.page_count),
                out.warnings,
            )
        }
    };

    let sha256 = atomic_write_verified(&out_path, &bytes)?;
    Ok(ExportResult {
        artifact_id: artifact.artifact_id.clone(),
        version: artifact.version,
        format,
        file_path: out_path.to_string_lossy().into_owned(),
        file_name,
        size_bytes: bytes.len() as u64,
        sha256,
        pdf_font_mode,
        pdf_font_source,
        pdf_font_path,
        page_count,
        warnings,
    })
}

fn acceptance_label(acc: Option<&AcceptanceRecord>) -> String {
    match acc {
        Some(a) => format!(
            "{:?} · 真人 {} ({}) @ {} [不等于生产发布许可]",
            a.decision, a.actor_display_name, a.actor_account_id, a.accepted_at
        ),
        None => "未接受（草稿/待审）".to_string(),
    }
}

fn share_label(share: Option<&SharedArtifactReceipt>) -> String {
    match share {
        Some(s) => format!(
            "已显式共享 ({}) @ {}",
            if s.cloud_synced {
                "云端已确认"
            } else {
                "本地 Outbox 待同步"
            },
            s.shared_at
        ),
        None => "仅本地保存（未共享至云端）".to_string(),
    }
}

fn producer_label(artifact: &ArtifactVersion) -> String {
    let cli = artifact.producer.cli.as_deref().unwrap_or("-");
    let model = artifact.producer.model_id.as_deref().unwrap_or("-");
    let resolved = artifact
        .producer
        .upstream_resolved_model
        .as_deref()
        .unwrap_or("未披露");
    format!(
        "{} ({}) / CLI: {} / 模型: {} / 上游实际模型: {}",
        artifact.producer.role_name, artifact.producer.role_id, cli, model, resolved
    )
}

fn render_markdown(
    artifact: &ArtifactVersion,
    reviews: &[&ArtifactReview],
    acceptance: Option<&AcceptanceRecord>,
    share: Option<&SharedArtifactReceipt>,
) -> (String, Vec<String>) {
    let mut warnings = Vec::new();
    let mut md = String::new();
    md.push_str(&format!("# {} (v{})\n\n", artifact.title, artifact.version));
    md.push_str("## 元数据\n\n");
    md.push_str("| 字段 | 值 |\n|---|---|\n");
    md.push_str(&format!("| artifact_id | `{}` |\n", artifact.artifact_id));
    md.push_str(&format!("| version | `v{}` |\n", artifact.version));
    md.push_str(&format!("| project_id | `{}` |\n", artifact.project_id));
    md.push_str(&format!("| task_id | `{}` |\n", artifact.task_id));
    md.push_str(&format!("| kind | `{}` |\n", artifact.kind));
    md.push_str(&format!(
        "| content_sha256 | `{}` |\n",
        artifact.content_sha256
    ));
    md.push_str(&format!("| 生成者 | {} |\n", producer_label(artifact)));
    md.push_str(&format!("| 创建时间 | {} |\n", artifact.created_at));
    md.push_str(&format!(
        "| 接受状态 | {} |\n",
        acceptance_label(acceptance)
    ));
    md.push_str(&format!("| 共享状态 | {} |\n\n", share_label(share)));

    if !artifact.input_versions.is_empty() {
        md.push_str("### 输入版本\n\n");
        for inp in &artifact.input_versions {
            md.push_str(&format!(
                "- `{}` v{} (`{}`)\n",
                inp.artifact_id, inp.version, inp.content_sha256
            ));
        }
        md.push('\n');
    }

    if !artifact.summary.trim().is_empty() {
        md.push_str("## 摘要\n\n");
        md.push_str(artifact.summary.trim());
        md.push_str("\n\n");
    }

    md.push_str("## 正文\n\n");
    md.push_str(artifact.body_markdown.trim());
    md.push_str("\n\n");

    if !artifact.tables.is_empty() {
        md.push_str("## 结构化数据表\n\n");
        for table in &artifact.tables {
            md.push_str(&format!("### {}\n\n", table.title));
            if !table.headers.is_empty() {
                md.push_str("| ");
                md.push_str(
                    &table
                        .headers
                        .iter()
                        .map(|h| escape_md_cell(h))
                        .collect::<Vec<_>>()
                        .join(" | "),
                );
                md.push_str(" |\n|");
                for _ in &table.headers {
                    md.push_str("---|");
                }
                md.push('\n');
            }
            for row in &table.rows {
                md.push_str("| ");
                md.push_str(
                    &row.iter()
                        .map(|c| escape_md_cell(c))
                        .collect::<Vec<_>>()
                        .join(" | "),
                );
                md.push_str(" |\n");
            }
            md.push('\n');
        }
    }

    md.push_str("## 来源引用\n\n");
    if artifact.citations.is_empty() {
        md.push_str("（无记录引用）\n\n");
    } else {
        for c in &artifact.citations {
            let link_part = match &c.url {
                Some(raw) => match sanitize_export_url(raw) {
                    Some(clean) => format!(" · [来源链接]({clean})"),
                    None => {
                        warnings.push(format!(
                            "引用 {} 包含非 http/https 链接，已降级为纯文本",
                            c.citation_id
                        ));
                        format!(" · 链接(已剥离不安全协议): `{raw}`")
                    }
                },
                None => String::new(),
            };
            let loc = c
                .location
                .as_deref()
                .map(|l| format!(" @ {l}"))
                .unwrap_or_default();
            let snap = c
                .knowledge_snapshot_id
                .as_deref()
                .map(|s| format!(" · 快照 `{s}`"))
                .unwrap_or_default();
            md.push_str(&format!(
                "- `[{}]` **{}** ({} `{}`{}{}{})\n",
                c.citation_id, c.title, c.source_type, c.source_id, loc, snap, link_part
            ));
            if let Some(ex) = &c.excerpt {
                md.push_str(&format!("  > {}\n", ex.replace('\n', " ")));
            }
        }
        md.push('\n');
    }

    md.push_str("## 证据缺口\n\n");
    if artifact.evidence_gaps.is_empty() {
        md.push_str("（无未补证据缺口）\n\n");
    } else {
        for g in &artifact.evidence_gaps {
            let state = if g.resolved { "已解决" } else { "待补齐" };
            md.push_str(&format!(
                "- `[{}][{}][{}]` **{}**：{}\n",
                g.gap_id, g.severity, state, g.claim_or_section, g.reason
            ));
        }
        md.push('\n');
    }

    md.push_str("## 审查与接受记录\n\n");
    if reviews.is_empty() {
        md.push_str("- 暂无版本审查记录。\n");
    } else {
        for r in reviews {
            md.push_str(&format!(
                "- 审查 `{}` ({}, {:?}): {}\n",
                r.review_id, r.reviewer_name, r.status, r.summary
            ));
            for f in &r.findings {
                md.push_str(&format!(
                    "  - [{}][{}] {}: {}\n",
                    f.severity,
                    if f.resolved { "已解决" } else { "未解决" },
                    f.section,
                    f.description
                ));
            }
        }
    }
    md.push_str(&format!(
        "- 人类接受状态：{}\n",
        acceptance_label(acceptance)
    ));

    (md, warnings)
}

fn escape_md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', "<br/>")
}

fn build_pdf_blocks(
    artifact: &ArtifactVersion,
    reviews: &[&ArtifactReview],
    acceptance: Option<&AcceptanceRecord>,
    share: Option<&SharedArtifactReceipt>,
) -> Vec<PdfBlock> {
    let mut blocks = vec![
        PdfBlock::Title(format!("{} (v{})", artifact.title, artifact.version)),
        PdfBlock::Subtitle(format!(
            "Artifact: {} | Project: {} | SHA-256: {}",
            artifact.artifact_id, artifact.project_id, artifact.content_sha256
        )),
        PdfBlock::Divider,
        PdfBlock::Heading {
            level: 1,
            text: "1. 元数据与追溯信息".to_string(),
        },
        PdfBlock::MetaRow {
            key: "成果标识".into(),
            value: format!("{} (v{})", artifact.artifact_id, artifact.version),
        },
        PdfBlock::MetaRow {
            key: "任务与类型".into(),
            value: format!("{} / {}", artifact.task_id, artifact.kind),
        },
        PdfBlock::MetaRow {
            key: "生成者".into(),
            value: producer_label(artifact),
        },
        PdfBlock::MetaRow {
            key: "创建时间".into(),
            value: artifact.created_at.clone(),
        },
        PdfBlock::MetaRow {
            key: "接受状态".into(),
            value: acceptance_label(acceptance),
        },
        PdfBlock::MetaRow {
            key: "共享状态".into(),
            value: share_label(share),
        },
    ];

    if !artifact.summary.trim().is_empty() {
        blocks.push(PdfBlock::Heading {
            level: 1,
            text: "2. 摘要".to_string(),
        });
        blocks.push(PdfBlock::Paragraph(artifact.summary.trim().to_string()));
    }

    blocks.push(PdfBlock::Heading {
        level: 1,
        text: "3. 正文内容".to_string(),
    });
    for line in artifact.body_markdown.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(rest) = t.strip_prefix("### ") {
            blocks.push(PdfBlock::Heading {
                level: 3,
                text: rest.to_string(),
            });
        } else if let Some(rest) = t.strip_prefix("## ") {
            blocks.push(PdfBlock::Heading {
                level: 2,
                text: rest.to_string(),
            });
        } else if let Some(rest) = t.strip_prefix("# ") {
            blocks.push(PdfBlock::Heading {
                level: 1,
                text: rest.to_string(),
            });
        } else if let Some(rest) = t.strip_prefix("- ").or_else(|| t.strip_prefix("* ")) {
            blocks.push(PdfBlock::Bullet(rest.to_string()));
        } else {
            blocks.push(PdfBlock::Paragraph(t.to_string()));
        }
    }

    if !artifact.tables.is_empty() {
        blocks.push(PdfBlock::Heading {
            level: 1,
            text: "4. 结构化数据表".to_string(),
        });
        for tbl in &artifact.tables {
            blocks.push(PdfBlock::Table {
                title: tbl.title.clone(),
                headers: tbl.headers.clone(),
                rows: tbl.rows.clone(),
            });
        }
    }

    blocks.push(PdfBlock::Heading {
        level: 1,
        text: "5. 来源引用".to_string(),
    });
    if artifact.citations.is_empty() {
        blocks.push(PdfBlock::Paragraph("无记录引用。".into()));
    } else {
        for c in &artifact.citations {
            let loc = c.location.as_deref().unwrap_or("-");
            let url_txt = c
                .url
                .as_deref()
                .and_then(sanitize_export_url)
                .unwrap_or_else(|| "-".to_string());
            blocks.push(PdfBlock::Bullet(format!(
                "[{}] {} ({}: {}, 位置: {}, 链接: {})",
                c.citation_id, c.title, c.source_type, c.source_id, loc, url_txt
            )));
        }
    }

    blocks.push(PdfBlock::Heading {
        level: 1,
        text: "6. 证据缺口与审查结论".to_string(),
    });
    if artifact.evidence_gaps.is_empty() {
        blocks.push(PdfBlock::Paragraph("无待补证据缺口。".into()));
    } else {
        for g in &artifact.evidence_gaps {
            blocks.push(PdfBlock::Bullet(format!(
                "[{}][{}][{}] {}: {}",
                g.gap_id,
                g.severity,
                if g.resolved { "已解决" } else { "待补齐" },
                g.claim_or_section,
                g.reason
            )));
        }
    }
    for r in reviews {
        blocks.push(PdfBlock::Bullet(format!(
            "审查 {} ({}, {:?}): {}",
            r.review_id, r.reviewer_name, r.status, r.summary
        )));
    }
    blocks
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            // Strip illegal XML 1.0 control chars except tab/nl/cr
            c if (c as u32) < 0x20 && c != '\t' && c != '\n' && c != '\r' => {}
            c => out.push(c),
        }
    }
    out
}

fn render_docx(
    artifact: &ArtifactVersion,
    reviews: &[&ArtifactReview],
    acceptance: Option<&AcceptanceRecord>,
    share: Option<&SharedArtifactReceipt>,
) -> Result<(Vec<u8>, Vec<String>), ArtifactError> {
    let warnings = Vec::new();
    let mut doc_body = String::new();

    let push_p = |buf: &mut String, style: Option<&str>, text: &str, keep_next: bool| {
        buf.push_str("<w:p><w:pPr>");
        if let Some(st) = style {
            buf.push_str(&format!("<w:pStyle w:val=\"{st}\"/>"));
        }
        buf.push_str("<w:widowControl/>");
        if keep_next {
            buf.push_str("<w:keepNext/>");
        }
        buf.push_str("</w:pPr><w:r><w:rPr><w:rFonts w:ascii=\"PingFang SC\" w:eastAsia=\"PingFang SC\" w:hAnsi=\"PingFang SC\"/></w:rPr><w:t xml:space=\"preserve\">");
        buf.push_str(&xml_escape(text));
        buf.push_str("</w:t></w:r></w:p>");
    };

    let push_table = |buf: &mut String, headers: &[String], rows: &[Vec<String>]| {
        buf.push_str("<w:tbl><w:tblPr><w:tblW w:w=\"9500\" w:type=\"dxa\"/><w:tblBorders><w:top w:val=\"single\" w:sz=\"4\" w:color=\"CBD5E1\"/><w:bottom w:val=\"single\" w:sz=\"4\" w:color=\"CBD5E1\"/><w:left w:val=\"single\" w:sz=\"4\" w:color=\"CBD5E1\"/><w:right w:val=\"single\" w:sz=\"4\" w:color=\"CBD5E1\"/><w:insideH w:val=\"single\" w:sz=\"4\" w:color=\"E2E8F0\"/><w:insideV w:val=\"single\" w:sz=\"4\" w:color=\"E2E8F0\"/></w:tblBorders></w:tblPr>");
        if !headers.is_empty() {
            buf.push_str("<w:tr><w:trPr><w:cantSplit/><w:tblHeader/></w:trPr>");
            for h in headers {
                buf.push_str("<w:tc><w:p><w:r><w:rPr><w:b/><w:rFonts w:ascii=\"PingFang SC\" w:eastAsia=\"PingFang SC\" w:hAnsi=\"PingFang SC\"/></w:rPr><w:t xml:space=\"preserve\">");
                buf.push_str(&xml_escape(h));
                buf.push_str("</w:t></w:r></w:p></w:tc>");
            }
            buf.push_str("</w:tr>");
        }
        for row in rows {
            buf.push_str("<w:tr><w:trPr><w:cantSplit/></w:trPr>");
            for cell in row {
                buf.push_str("<w:tc><w:p><w:r><w:rPr><w:rFonts w:ascii=\"PingFang SC\" w:eastAsia=\"PingFang SC\" w:hAnsi=\"PingFang SC\"/></w:rPr><w:t xml:space=\"preserve\">");
                buf.push_str(&xml_escape(cell));
                buf.push_str("</w:t></w:r></w:p></w:tc>");
            }
            buf.push_str("</w:tr>");
        }
        buf.push_str("</w:tbl>");
    };

    push_p(
        &mut doc_body,
        Some("Title"),
        &format!("{} (v{})", artifact.title, artifact.version),
        true,
    );
    push_p(&mut doc_body, Some("Heading1"), "1. 元数据与追溯信息", true);
    let meta_rows = vec![
        vec!["artifact_id".into(), artifact.artifact_id.clone()],
        vec!["version".into(), format!("v{}", artifact.version)],
        vec!["project_id".into(), artifact.project_id.clone()],
        vec!["task_id".into(), artifact.task_id.clone()],
        vec!["kind".into(), artifact.kind.clone()],
        vec!["content_sha256".into(), artifact.content_sha256.clone()],
        vec!["生成者".into(), producer_label(artifact)],
        vec!["创建时间".into(), artifact.created_at.clone()],
        vec!["接受状态".into(), acceptance_label(acceptance)],
        vec!["共享状态".into(), share_label(share)],
    ];
    push_table(&mut doc_body, &["字段".into(), "值".into()], &meta_rows);

    if !artifact.summary.trim().is_empty() {
        push_p(&mut doc_body, Some("Heading1"), "2. 摘要", true);
        push_p(&mut doc_body, None, artifact.summary.trim(), false);
    }

    push_p(&mut doc_body, Some("Heading1"), "3. 正文", true);
    for line in artifact.body_markdown.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(rest) = t.strip_prefix("### ") {
            push_p(&mut doc_body, Some("Heading3"), rest, true);
        } else if let Some(rest) = t.strip_prefix("## ") {
            push_p(&mut doc_body, Some("Heading2"), rest, true);
        } else if let Some(rest) = t.strip_prefix("# ") {
            push_p(&mut doc_body, Some("Heading1"), rest, true);
        } else {
            push_p(&mut doc_body, None, t, false);
        }
    }

    if !artifact.tables.is_empty() {
        push_p(&mut doc_body, Some("Heading1"), "4. 结构化数据表", true);
        for tbl in &artifact.tables {
            push_p(&mut doc_body, Some("Heading2"), &tbl.title, true);
            push_table(&mut doc_body, &tbl.headers, &tbl.rows);
        }
    }

    push_p(&mut doc_body, Some("Heading1"), "5. 来源引用", true);
    if artifact.citations.is_empty() {
        push_p(&mut doc_body, None, "无记录引用。", false);
    } else {
        let cite_rows: Vec<Vec<String>> = artifact
            .citations
            .iter()
            .map(|c| {
                vec![
                    c.citation_id.clone(),
                    c.source_type.clone(),
                    c.source_id.clone(),
                    c.title.clone(),
                    c.location.clone().unwrap_or_default(),
                    c.url
                        .as_deref()
                        .and_then(sanitize_export_url)
                        .unwrap_or_default(),
                ]
            })
            .collect();
        push_table(
            &mut doc_body,
            &[
                "ID".into(),
                "类型".into(),
                "来源ID".into(),
                "标题".into(),
                "位置".into(),
                "链接".into(),
            ],
            &cite_rows,
        );
    }

    push_p(&mut doc_body, Some("Heading1"), "6. 证据缺口与审查", true);
    if artifact.evidence_gaps.is_empty() {
        push_p(&mut doc_body, None, "无证据缺口。", false);
    } else {
        for g in &artifact.evidence_gaps {
            push_p(
                &mut doc_body,
                None,
                &format!(
                    "• [{}][{}][{}] {}: {}",
                    g.gap_id,
                    g.severity,
                    if g.resolved { "已解决" } else { "待补齐" },
                    g.claim_or_section,
                    g.reason
                ),
                false,
            );
        }
    }
    for r in reviews {
        push_p(
            &mut doc_body,
            None,
            &format!(
                "• 审查 {} ({}, {:?}): {}",
                r.review_id, r.reviewer_name, r.status, r.summary
            ),
            false,
        );
    }

    let document_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
         <w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">\
         <w:body>{doc_body}<w:sectPr><w:pgSz w:w=\"11906\" w:h=\"16838\"/><w:pgMar w:top=\"1440\" w:right=\"1440\" w:bottom=\"1440\" w:left=\"1440\"/></w:sectPr></w:body></w:document>"
    );

    let styles_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
        <w:styles xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">\
        <w:style w:type=\"paragraph\" w:default=\"1\" w:styleId=\"Normal\"><w:name w:val=\"Normal\"/><w:rPr><w:sz w:val=\"21\"/></w:rPr></w:style>\
        <w:style w:type=\"paragraph\" w:styleId=\"Title\"><w:name w:val=\"Title\"/><w:rPr><w:b/><w:sz w:val=\"36\"/></w:rPr></w:style>\
        <w:style w:type=\"paragraph\" w:styleId=\"Heading1\"><w:name w:val=\"heading 1\"/><w:pPr><w:keepNext/></w:pPr><w:rPr><w:b/><w:sz w:val=\"28\"/></w:rPr></w:style>\
        <w:style w:type=\"paragraph\" w:styleId=\"Heading2\"><w:name w:val=\"heading 2\"/><w:pPr><w:keepNext/></w:pPr><w:rPr><w:b/><w:sz w:val=\"24\"/></w:rPr></w:style>\
        <w:style w:type=\"paragraph\" w:styleId=\"Heading3\"><w:name w:val=\"heading 3\"/><w:pPr><w:keepNext/></w:pPr><w:rPr><w:b/><w:sz w:val=\"22\"/></w:rPr></w:style>\
        </w:styles>";

    let content_types = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
        <Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
        <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
        <Default Extension=\"xml\" ContentType=\"application/xml\"/>\
        <Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/>\
        <Override PartName=\"/word/styles.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml\"/>\
        </Types>";

    let rels = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
        <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
        <Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/>\
        </Relationships>";

    let doc_rels = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
        <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
        <Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"/>\
        </Relationships>";

    let mut zip = ZipArchiveBuilder::new();
    zip.add_file("[Content_Types].xml", content_types.as_bytes())?;
    zip.add_file("_rels/.rels", rels.as_bytes())?;
    zip.add_file("word/document.xml", document_xml.as_bytes())?;
    zip.add_file("word/styles.xml", styles_xml.as_bytes())?;
    zip.add_file("word/_rels/document.xml.rels", doc_rels.as_bytes())?;
    Ok((zip.finish()?, warnings))
}

struct SharedStrings {
    index: BTreeMap<String, usize>,
    list: Vec<String>,
}

impl SharedStrings {
    fn new() -> Self {
        Self {
            index: BTreeMap::new(),
            list: Vec::new(),
        }
    }

    fn intern(&mut self, value: &str) -> usize {
        if let Some(&idx) = self.index.get(value) {
            return idx;
        }
        let idx = self.list.len();
        self.list.push(value.to_string());
        self.index.insert(value.to_string(), idx);
        idx
    }

    fn to_xml(&self) -> String {
        let mut xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
             <sst xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" count=\"{}\" uniqueCount=\"{}\">",
            self.list.len(),
            self.list.len()
        );
        for s in &self.list {
            xml.push_str("<si><t xml:space=\"preserve\">");
            xml.push_str(&xml_escape(s));
            xml.push_str("</t></si>");
        }
        xml.push_str("</sst>");
        xml
    }
}

fn col_name(col_idx: usize) -> String {
    let mut n = col_idx + 1;
    let mut chars = Vec::new();
    while n > 0 {
        let rem = (n - 1) % 26;
        chars.push((b'A' + rem as u8) as char);
        n = (n - 1) / 26;
    }
    chars.into_iter().rev().collect()
}

fn build_worksheet_xml(rows: &[Vec<String>], sst: &mut SharedStrings) -> String {
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
         <worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><sheetData>",
    );
    for (r_idx, row) in rows.iter().enumerate() {
        let r_num = r_idx + 1;
        xml.push_str(&format!("<row r=\"{r_num}\">"));
        for (c_idx, cell) in row.iter().enumerate() {
            let coord = format!("{}{}", col_name(c_idx), r_num);
            let s_idx = sst.intern(cell);
            let style_attr = if r_idx == 0 { " s=\"1\"" } else { "" };
            xml.push_str(&format!(
                "<c r=\"{coord}\" t=\"s\"{style_attr}><v>{s_idx}</v></c>"
            ));
        }
        xml.push_str("</row>");
    }
    xml.push_str("</sheetData></worksheet>");
    xml
}

fn render_xlsx(
    artifact: &ArtifactVersion,
    reviews: &[&ArtifactReview],
    acceptance: Option<&AcceptanceRecord>,
    share: Option<&SharedArtifactReceipt>,
) -> Result<(Vec<u8>, Vec<String>), ArtifactError> {
    let warnings = Vec::new();
    let mut sst = SharedStrings::new();

    // Sheet 1: 概览与正文
    let mut overview_rows = vec![
        vec!["字段".into(), "值".into()],
        vec!["artifact_id".into(), artifact.artifact_id.clone()],
        vec!["version".into(), format!("v{}", artifact.version)],
        vec!["project_id".into(), artifact.project_id.clone()],
        vec!["task_id".into(), artifact.task_id.clone()],
        vec!["kind".into(), artifact.kind.clone()],
        vec!["title".into(), artifact.title.clone()],
        vec!["content_sha256".into(), artifact.content_sha256.clone()],
        vec!["生成者".into(), producer_label(artifact)],
        vec!["创建时间".into(), artifact.created_at.clone()],
        vec!["接受状态".into(), acceptance_label(acceptance)],
        vec!["共享状态".into(), share_label(share)],
        vec!["摘要".into(), artifact.summary.clone()],
    ];
    for (idx, line) in artifact.body_markdown.lines().enumerate() {
        if !line.trim().is_empty() {
            overview_rows.push(vec![format!("正文行 {}", idx + 1), line.to_string()]);
        }
    }

    // Sheet 2: 结构化数据表 (preserves all tables, headers, and rows)
    let mut table_rows: Vec<Vec<String>> = vec![vec![
        "表名".into(),
        "行号".into(),
        "列1".into(),
        "列2".into(),
        "列3".into(),
        "列4".into(),
    ]];
    if artifact.tables.is_empty() {
        table_rows.push(vec!["（无结构化数据表）".into()]);
    } else {
        for ArtifactTable {
            title,
            headers,
            rows,
        } in &artifact.tables
        {
            let mut hdr_row = vec![title.clone(), "表头".into()];
            hdr_row.extend(headers.iter().cloned());
            table_rows.push(hdr_row);
            for (r_idx, r) in rows.iter().enumerate() {
                let mut data_row = vec![title.clone(), format!("{}", r_idx + 1)];
                data_row.extend(r.iter().cloned());
                table_rows.push(data_row);
            }
        }
    }

    // Sheet 3: 来源引用
    let mut cite_rows = vec![vec![
        "citation_id".into(),
        "source_type".into(),
        "source_id".into(),
        "title".into(),
        "location".into(),
        "knowledge_snapshot_id".into(),
        "url".into(),
        "excerpt".into(),
    ]];
    for c in &artifact.citations {
        cite_rows.push(vec![
            c.citation_id.clone(),
            c.source_type.clone(),
            c.source_id.clone(),
            c.title.clone(),
            c.location.clone().unwrap_or_default(),
            c.knowledge_snapshot_id.clone().unwrap_or_default(),
            c.url
                .as_deref()
                .and_then(sanitize_export_url)
                .unwrap_or_default(),
            c.excerpt.clone().unwrap_or_default(),
        ]);
    }

    // Sheet 4: 证据缺口与审查
    let mut gap_rows = vec![vec![
        "类别".into(),
        "ID".into(),
        "位置/版本".into(),
        "严重度/状态".into(),
        "内容说明".into(),
        "是否解决".into(),
    ]];
    for g in &artifact.evidence_gaps {
        gap_rows.push(vec![
            "证据缺口".into(),
            g.gap_id.clone(),
            g.claim_or_section.clone(),
            g.severity.clone(),
            g.reason.clone(),
            if g.resolved { "已解决" } else { "待补齐" }.into(),
        ]);
    }
    for r in reviews {
        gap_rows.push(vec![
            "审查记录".into(),
            r.review_id.clone(),
            format!("v{}", r.artifact_version),
            format!("{:?}", r.status),
            format!("{}: {}", r.reviewer_name, r.summary),
            r.stale_reason.clone().unwrap_or_default(),
        ]);
    }

    let sheet1_xml = build_worksheet_xml(&overview_rows, &mut sst);
    let sheet2_xml = build_worksheet_xml(&table_rows, &mut sst);
    let sheet3_xml = build_worksheet_xml(&cite_rows, &mut sst);
    let sheet4_xml = build_worksheet_xml(&gap_rows, &mut sst);
    let shared_strings_xml = sst.to_xml();

    let workbook_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
        <workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\">\
        <sheets>\
        <sheet name=\"概览与正文\" sheetId=\"1\" r:id=\"rId1\"/>\
        <sheet name=\"结构化数据表\" sheetId=\"2\" r:id=\"rId2\"/>\
        <sheet name=\"来源引用\" sheetId=\"3\" r:id=\"rId3\"/>\
        <sheet name=\"证据缺口与审查\" sheetId=\"4\" r:id=\"rId4\"/>\
        </sheets></workbook>";

    let wb_rels_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
        <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
        <Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet1.xml\"/>\
        <Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet2.xml\"/>\
        <Relationship Id=\"rId3\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet3.xml\"/>\
        <Relationship Id=\"rId4\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet4.xml\"/>\
        <Relationship Id=\"rId5\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings\" Target=\"sharedStrings.xml\"/>\
        <Relationship Id=\"rId6\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"/>\
        </Relationships>";

    let styles_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
        <styleSheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">\
        <fonts count=\"2\"><font><sz val=\"11\"/><name val=\"PingFang SC\"/></font><font><b/><sz val=\"11\"/><name val=\"PingFang SC\"/></font></fonts>\
        <fills count=\"2\"><fill><patternFill patternType=\"none\"/></fill><fill><patternFill patternType=\"gray125\"/></fill></fills>\
        <borders count=\"1\"><border><left/><right/><top/><bottom/><diagonal/></border></borders>\
        <cellStyleXfs count=\"1\"><xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\"/></cellStyleXfs>\
        <cellXfs count=\"2\"><xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\" xfId=\"0\"/><xf numFmtId=\"0\" fontId=\"1\" fillId=\"0\" borderId=\"0\" xfId=\"0\" applyFont=\"1\"/></cellXfs>\
        </styleSheet>";

    let content_types = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
        <Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
        <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
        <Default Extension=\"xml\" ContentType=\"application/xml\"/>\
        <Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>\
        <Override PartName=\"/xl/worksheets/sheet1.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>\
        <Override PartName=\"/xl/worksheets/sheet2.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>\
        <Override PartName=\"/xl/worksheets/sheet3.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>\
        <Override PartName=\"/xl/worksheets/sheet4.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>\
        <Override PartName=\"/xl/sharedStrings.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml\"/>\
        <Override PartName=\"/xl/styles.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml\"/>\
        </Types>";

    let rels = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
        <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
        <Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"xl/workbook.xml\"/>\
        </Relationships>";

    let mut zip = ZipArchiveBuilder::new();
    zip.add_file("[Content_Types].xml", content_types.as_bytes())?;
    zip.add_file("_rels/.rels", rels.as_bytes())?;
    zip.add_file("xl/workbook.xml", workbook_xml.as_bytes())?;
    zip.add_file("xl/_rels/workbook.xml.rels", wb_rels_xml.as_bytes())?;
    zip.add_file("xl/styles.xml", styles_xml.as_bytes())?;
    zip.add_file("xl/sharedStrings.xml", shared_strings_xml.as_bytes())?;
    zip.add_file("xl/worksheets/sheet1.xml", sheet1_xml.as_bytes())?;
    zip.add_file("xl/worksheets/sheet2.xml", sheet2_xml.as_bytes())?;
    zip.add_file("xl/worksheets/sheet3.xml", sheet3_xml.as_bytes())?;
    zip.add_file("xl/worksheets/sheet4.xml", sheet4_xml.as_bytes())?;
    Ok((zip.finish()?, warnings))
}
