//! ArtifactStore boundary: immutable ArtifactVersion, evidence refs, reviews,
//! human acceptance, explicit cloud sharing, version diffing, and 4-format export.

pub mod diff;
pub mod export;
pub mod pdf;
pub mod store;
pub mod types;
pub mod zip_writer;

pub use diff::diff_artifact_versions;
pub use export::{
    export_artifact_version, export_artifact_version_with_bundled_font, sanitize_export_url,
};
pub use pdf::{
    discover_cjk_ttf_font, discover_cjk_ttf_font_with_bundled, render_pdf_blocks,
    render_pdf_blocks_with_bundled, ParsedTtf, PdfBlock, PdfRenderOutput,
    BUNDLED_CJK_FONT_REL_PATH,
};
pub use store::{ArtifactStore, LocalArtifactStore, ProjectArtifactStore};
pub use types::{
    AcceptArtifactInput, AcceptanceActorType, AcceptanceDecision, AcceptanceRecord,
    ArtifactBundleView, ArtifactDiff, ArtifactError, ArtifactProducer, ArtifactReview,
    ArtifactTable, ArtifactVersion, CreateArtifactVersionInput, DiffLine, DiffLineKind,
    EvidenceGap, ExportFormat, ExportResult, InputArtifactRef, ReviewFinding, ReviewStatus,
    SharedArtifactReceipt, SourceCitation, SubmitReviewInput,
};

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::io::Read;

    use flate2::read::ZlibDecoder;
    use tempfile::TempDir;

    use super::*;

    fn sample_producer() -> ArtifactProducer {
        ArtifactProducer {
            actor_type: "agent".into(),
            role_id: "r-researcher".into(),
            role_name: "研究员".into(),
            cli: Some("hermes".into()),
            model_id: Some("ark-code-latest".into()),
            upstream_resolved_model: Some("doubao-seed-code".into()),
            run_id: Some("run-1".into()),
        }
    }

    fn sample_input(
        project_id: &str,
        artifact_id: Option<String>,
        body: &str,
    ) -> CreateArtifactVersionInput {
        CreateArtifactVersionInput {
            artifact_id,
            project_id: project_id.into(),
            task_id: "task-1".into(),
            account_id: "acc-demo-1".into(),
            kind: "research_report".into(),
            format: "markdown".into(),
            title: "财务共享中心对账调研报告".into(),
            summary: "汇总对账差异原因、引用来源与待补证据缺口。".into(),
            body_markdown: body.into(),
            tables: vec![ArtifactTable {
                title: "差异分类统计".into(),
                headers: vec!["类别".into(), "占比".into(), "说明".into()],
                rows: vec![
                    vec!["跨期未达".into(), "42%".into(), "月末入账时间差".into()],
                    vec!["税率尾差".into(), "18%".into(), "四舍五入差异".into()],
                ],
            }],
            citations: vec![
                SourceCitation {
                    citation_id: "cite-1".into(),
                    source_type: "knowledge".into(),
                    source_id: "ev-101".into(),
                    title: "对账规则说明书 v2".into(),
                    location: Some("§3.2 第45行".into()),
                    excerpt: Some("月末跨期未达需单独挂账".into()),
                    url: Some("https://intranet.example.com/docs/recon".into()),
                    knowledge_snapshot_id: Some("ks-207".into()),
                    retrieved_at: Some("2026-12-03T10:00:00Z".into()),
                },
                SourceCitation {
                    citation_id: "cite-2".into(),
                    source_type: "web".into(),
                    source_id: "web-1".into(),
                    title: "不安全协议过滤测试".into(),
                    location: None,
                    excerpt: None,
                    url: Some("javascript:alert(1)".into()),
                    knowledge_snapshot_id: None,
                    retrieved_at: None,
                },
            ],
            evidence_gaps: vec![EvidenceGap {
                gap_id: "gap-1".into(),
                claim_or_section: "4. 证据缺口".into(),
                reason: "2025 年全年对账差异率：未找到可靠来源，待补。".into(),
                severity: "warning".into(),
                resolved: false,
                resolution_note: None,
            }],
            input_versions: Vec::new(),
            producer: sample_producer(),
        }
    }

    /// Builds a minimal valid in-memory TrueType font covering ASCII + Chinese test glyphs.
    fn build_synthetic_cjk_ttf() -> Vec<u8> {
        // Codepoints we want mapped in cmap format 4 (sorted!)
        let mut cps: Vec<u32> = (0x20..=0x7E).collect();
        for ch in "中文字体测试成果版本对比接受导出财务共享中心对账调研报告类别占比说明第页摘要正文来源引用证据缺口审查记录待补齐未解决".chars() {
            let u = ch as u32;
            if !cps.contains(&u) {
                cps.push(u);
            }
        }
        cps.sort_unstable();

        // GID 0 = .notdef, GID 1..=N = cps
        let num_glyphs = (cps.len() + 1) as u16;
        let units_per_em: u16 = 1000;

        // Simple rectangular glyph (4 points, 1 contour) for every glyph
        let mut simple_glyph = Vec::new();
        simple_glyph.extend_from_slice(&1_i16.to_be_bytes()); // numberOfContours
        simple_glyph.extend_from_slice(&50_i16.to_be_bytes()); // xMin
        simple_glyph.extend_from_slice(&0_i16.to_be_bytes()); // yMin
        simple_glyph.extend_from_slice(&850_i16.to_be_bytes()); // xMax
        simple_glyph.extend_from_slice(&800_i16.to_be_bytes()); // yMax
        simple_glyph.extend_from_slice(&3_u16.to_be_bytes()); // endPtsOfContours[0] = 3
        simple_glyph.extend_from_slice(&0_u16.to_be_bytes()); // instructionLength = 0
                                                              // flags: 4 points, all on-curve (1), short x/y positive deltas
        simple_glyph.extend_from_slice(&[1, 1, 1, 1]);
        // x coordinates deltas: 50, 800, 0, -800 (wait: negative needs bit cleared, use 2-byte coords for simplicity: flag=0x01)
        simple_glyph.clear();
        simple_glyph.extend_from_slice(&1_i16.to_be_bytes());
        simple_glyph.extend_from_slice(&50_i16.to_be_bytes());
        simple_glyph.extend_from_slice(&0_i16.to_be_bytes());
        simple_glyph.extend_from_slice(&850_i16.to_be_bytes());
        simple_glyph.extend_from_slice(&800_i16.to_be_bytes());
        simple_glyph.extend_from_slice(&3_u16.to_be_bytes());
        simple_glyph.extend_from_slice(&0_u16.to_be_bytes());
        simple_glyph.extend_from_slice(&[0x01, 0x01, 0x01, 0x01]);
        for dx in [50_i16, 800, 0, -800] {
            simple_glyph.extend_from_slice(&dx.to_be_bytes());
        }
        for dy in [0_i16, 0, 800, 0] {
            simple_glyph.extend_from_slice(&dy.to_be_bytes());
        }
        while simple_glyph.len() % 4 != 0 {
            simple_glyph.push(0);
        }

        let mut glyf = Vec::new();
        let mut loca = Vec::new();
        for _ in 0..num_glyphs {
            loca.extend_from_slice(&(glyf.len() as u32).to_be_bytes());
            glyf.extend_from_slice(&simple_glyph);
        }
        loca.extend_from_slice(&(glyf.len() as u32).to_be_bytes());

        // head (54 bytes)
        let mut head = vec![0u8; 54];
        head[0..4].copy_from_slice(&0x0001_0000_u32.to_be_bytes());
        head[4..8].copy_from_slice(&0x0001_0000_u32.to_be_bytes());
        head[12..16].copy_from_slice(&0x5F0F_3CF5_u32.to_be_bytes()); // magicNumber
        head[18..20].copy_from_slice(&units_per_em.to_be_bytes());
        head[36..38].copy_from_slice(&0_i16.to_be_bytes());
        head[38..40].copy_from_slice(&(-200_i16).to_be_bytes());
        head[40..42].copy_from_slice(&1000_i16.to_be_bytes());
        head[42..44].copy_from_slice(&900_i16.to_be_bytes());
        head[50..52].copy_from_slice(&1_i16.to_be_bytes()); // long loca

        // hhea (36 bytes)
        let mut hhea = vec![0u8; 36];
        hhea[0..4].copy_from_slice(&0x0001_0000_u32.to_be_bytes());
        hhea[4..6].copy_from_slice(&880_i16.to_be_bytes());
        hhea[6..8].copy_from_slice(&(-120_i16).to_be_bytes());
        hhea[34..36].copy_from_slice(&num_glyphs.to_be_bytes());

        // maxp (6 bytes v0.5 or 32 bytes v1.0)
        let mut maxp = vec![0u8; 32];
        maxp[0..4].copy_from_slice(&0x0001_0000_u32.to_be_bytes());
        maxp[4..6].copy_from_slice(&num_glyphs.to_be_bytes());

        // hmtx
        let mut hmtx = Vec::with_capacity(num_glyphs as usize * 4);
        hmtx.extend_from_slice(&600_u16.to_be_bytes()); // .notdef
        hmtx.extend_from_slice(&0_i16.to_be_bytes());
        for &cp in &cps {
            let w: u16 = if cp <= 0x7E { 550 } else { 1000 };
            hmtx.extend_from_slice(&w.to_be_bytes());
            hmtx.extend_from_slice(&50_i16.to_be_bytes());
        }

        // cmap format 12 (simplest for arbitrary sorted codepoints)
        let mut cmap = Vec::new();
        cmap.extend_from_slice(&0_u16.to_be_bytes()); // version
        cmap.extend_from_slice(&1_u16.to_be_bytes()); // numTables
        cmap.extend_from_slice(&3_u16.to_be_bytes()); // platformID = 3 (Windows)
        cmap.extend_from_slice(&10_u16.to_be_bytes()); // encodingID = 10 (Unicode full)
        cmap.extend_from_slice(&12_u32.to_be_bytes()); // offset
        let num_groups = cps.len() as u32;
        let sub_len = 16 + num_groups * 12;
        cmap.extend_from_slice(&12_u16.to_be_bytes()); // format
        cmap.extend_from_slice(&0_u16.to_be_bytes()); // reserved
        cmap.extend_from_slice(&sub_len.to_be_bytes());
        cmap.extend_from_slice(&0_u32.to_be_bytes()); // language
        cmap.extend_from_slice(&num_groups.to_be_bytes());
        for (idx, &cp) in cps.iter().enumerate() {
            cmap.extend_from_slice(&cp.to_be_bytes());
            cmap.extend_from_slice(&cp.to_be_bytes());
            cmap.extend_from_slice(&((idx + 1) as u32).to_be_bytes());
        }

        let mut tables = BTreeMap::new();
        tables.insert(*b"head", head);
        tables.insert(*b"hhea", hhea);
        tables.insert(*b"maxp", maxp);
        tables.insert(*b"hmtx", hmtx);
        tables.insert(*b"loca", loca);
        tables.insert(*b"glyf", glyf);
        tables.insert(*b"cmap", cmap);

        // Minimal SFNT assembly
        let num_tables = tables.len() as u16;
        let mut out = Vec::new();
        out.extend_from_slice(&0x0001_0000_u32.to_be_bytes());
        out.extend_from_slice(&num_tables.to_be_bytes());
        out.extend_from_slice(&64_u16.to_be_bytes());
        out.extend_from_slice(&2_u16.to_be_bytes());
        out.extend_from_slice(&48_u16.to_be_bytes());
        let mut off = 12 + tables.len() * 16;
        for (tag, bytes) in &tables {
            out.extend_from_slice(tag);
            out.extend_from_slice(&0_u32.to_be_bytes());
            out.extend_from_slice(&(off as u32).to_be_bytes());
            out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            off += (bytes.len() + 3) & !3;
        }
        for bytes in tables.values() {
            out.extend_from_slice(bytes);
            while out.len() % 4 != 0 {
                out.push(0);
            }
        }
        out
    }

    #[test]
    fn immutable_versions_stale_reviews_diff_acceptance_and_explicit_share() {
        let dir = TempDir::new().unwrap();
        let artifacts_dir = dir.path().join("artifacts");
        let store = LocalArtifactStore::new();

        // 1. Create immutable v1
        let v1 = store
            .create_version(
                &artifacts_dir,
                sample_input(
                    "proj-demo-1",
                    None,
                    "# 第一版结论\n\n初步发现跨期未达占比最高。[cite-1]",
                ),
            )
            .unwrap();
        assert_eq!(v1.version, 1);
        assert!(v1.verify_integrity().is_ok());
        assert!(store
            .list_shares(&artifacts_dir, &v1.artifact_id)
            .unwrap()
            .is_empty());

        // 2. Add blocking review on v1
        let rev = store
            .add_review(
                &artifacts_dir,
                SubmitReviewInput {
                    artifact_id: v1.artifact_id.clone(),
                    artifact_version: 1,
                    reviewer_type: "agent".into(),
                    reviewer_id: "r-arch".into(),
                    reviewer_name: "架构分析师".into(),
                    cli: Some("opencode".into()),
                    model_id: Some("ark-code-latest".into()),
                    status: ReviewStatus::ChangesRequested,
                    findings: vec![ReviewFinding {
                        finding_id: "f-1".into(),
                        severity: "blocking".into(),
                        section: "1. 结论".into(),
                        description: "缺少税率尾差口径说明".into(),
                        resolved: false,
                    }],
                    summary: "需补充税率尾差口径".into(),
                },
            )
            .unwrap();
        assert_eq!(rev.artifact_version, 1);

        // Agent cannot submit human acceptance (01 §4)
        let agent_err = store
            .accept_version(
                &artifacts_dir,
                AcceptArtifactInput {
                    project_id: "proj-demo-1".into(),
                    artifact_id: v1.artifact_id.clone(),
                    artifact_version: 1,
                    actor_account_id: "agent".into(),
                    actor_display_name: "Agent".into(),
                    actor_type: AcceptanceActorType::Agent,
                    decision: AcceptanceDecision::Accepted,
                    comment: None,
                },
                None,
                false,
            )
            .unwrap_err();
        assert!(matches!(agent_err, ArtifactError::AgentAcceptanceForbidden));

        // Blocking finding prevents blind human acceptance without exception comment
        let blocked_err = store
            .accept_version(
                &artifacts_dir,
                AcceptArtifactInput {
                    project_id: "proj-demo-1".into(),
                    artifact_id: v1.artifact_id.clone(),
                    artifact_version: 1,
                    actor_account_id: "acc-demo-1".into(),
                    actor_display_name: "林悦".into(),
                    actor_type: AcceptanceActorType::Human,
                    decision: AcceptanceDecision::Accepted,
                    comment: None,
                },
                None,
                false,
            )
            .unwrap_err();
        assert!(matches!(
            blocked_err,
            ArtifactError::BlockingFindingsUnresolved { .. }
        ));

        // 3. Create v2 -> v1 remains immutable, v1 review becomes Stale!
        let mut input_v2 = sample_input(
            "proj-demo-1",
            Some(v1.artifact_id.clone()),
            "# 第二版结论\n\n初步发现跨期未达占比最高。[cite-1]\n补充：税率尾差已按 0.01 元容差归集。",
        );
        input_v2.evidence_gaps[0].resolved = true;
        input_v2.evidence_gaps[0].resolution_note = Some("已由财务主管补传数据".into());
        let v2 = store.create_version(&artifacts_dir, input_v2).unwrap();
        assert_eq!(v2.version, 2);

        let v1_reloaded = store
            .load_version(&artifacts_dir, &v1.artifact_id, 1)
            .unwrap();
        assert_eq!(v1_reloaded.content_sha256, v1.content_sha256);

        let reviews_after = store.list_reviews(&artifacts_dir, &v1.artifact_id).unwrap();
        assert_eq!(reviews_after.len(), 1);
        assert_eq!(reviews_after[0].status, ReviewStatus::Stale);
        assert!(reviews_after[0]
            .stale_reason
            .as_deref()
            .unwrap()
            .contains("v2"));

        // 4. Diff v1 -> v2
        let diff = store
            .diff_versions(&artifacts_dir, "proj-demo-1", &v1.artifact_id, 1, 2)
            .unwrap();
        assert!(diff.added_lines >= 2);
        assert_eq!(diff.resolved_gaps.len(), 1);

        // 5. Human accepts v2
        let acc = store
            .accept_version(
                &artifacts_dir,
                AcceptArtifactInput {
                    project_id: "proj-demo-1".into(),
                    artifact_id: v1.artifact_id.clone(),
                    artifact_version: 2,
                    actor_account_id: "acc-demo-1".into(),
                    actor_display_name: "林悦".into(),
                    actor_type: AcceptanceActorType::Human,
                    decision: AcceptanceDecision::Accepted,
                    comment: Some("已复核税率尾差口径".into()),
                },
                Some("cloud-acc-2".into()),
                true,
            )
            .unwrap();
        assert!(acc.note_does_not_authorize_prod);
        assert_eq!(acc.artifact_version, 2);
        assert_eq!(acc.artifact_sha256, v2.content_sha256);

        // 6. Tamper detection: corrupt v1 json -> HashMismatch
        let v1_path = artifacts_dir
            .join(&v1.artifact_id)
            .join("versions")
            .join("v1.json");
        let tampered = fs::read_to_string(&v1_path)
            .unwrap()
            .replace("第一版结论", "篡改后结论");
        fs::write(&v1_path, tampered).unwrap();
        let tamper_err = store
            .load_version(&artifacts_dir, &v1.artifact_id, 1)
            .unwrap_err();
        assert!(matches!(tamper_err, ArtifactError::HashMismatch { .. }));
    }

    #[test]
    fn four_format_exports_preserve_fields_chinese_pdf_and_block_cross_project() {
        let dir = TempDir::new().unwrap();
        let artifacts_dir = dir.path().join("artifacts");
        let store = LocalArtifactStore::new();

        // Long body to force multi-page PDF pagination
        let mut long_body = String::from("# 财务对账总览\n\n");
        for i in 1..=70 {
            long_body.push_str(&format!(
                "第 {i} 条核查记录：财务共享中心对账调研报告，包含引用[cite-1]与证据缺口说明。\n"
            ));
        }
        let v1 = store
            .create_version(
                &artifacts_dir,
                sample_input("proj-demo-1", None, &long_body),
            )
            .unwrap();

        // Cross-project export must be rejected (A14)
        let cross_err = store
            .export_version(
                &artifacts_dir,
                "proj-other-9",
                &v1.artifact_id,
                1,
                ExportFormat::Markdown,
                None,
            )
            .unwrap_err();
        assert!(matches!(
            cross_err,
            ArtifactError::CrossProjectForbidden { .. }
        ));

        // 1. Markdown export: unsafe javascript: link stripped, https link preserved, gap preserved
        let md_res = store
            .export_version(
                &artifacts_dir,
                "proj-demo-1",
                &v1.artifact_id,
                1,
                ExportFormat::Markdown,
                None,
            )
            .unwrap();
        let md_text = fs::read_to_string(&md_res.file_path).unwrap();
        assert!(md_text.contains("https://intranet.example.com/docs/recon"));
        assert!(!md_text.contains("[来源链接](javascript:"));
        assert!(md_text.contains("2025 年全年对账差异率"));
        assert!(md_text.contains("差异分类统计"));
        assert!(!md_res.warnings.is_empty());

        // 2. DOCX export: valid PK zip containing word/document.xml with CJK + table + citations
        let docx_res = store
            .export_version(
                &artifacts_dir,
                "proj-demo-1",
                &v1.artifact_id,
                1,
                ExportFormat::Docx,
                None,
            )
            .unwrap();
        let docx_bytes = fs::read(&docx_res.file_path).unwrap();
        assert!(docx_bytes.starts_with(b"PK\x03\x04"));
        let docx_str = String::from_utf8_lossy(&docx_bytes);
        assert!(docx_str.contains("word/document.xml"));
        assert!(docx_str.contains("word/styles.xml"));

        // 3. XLSX export: valid PK zip with 4 worksheets + sharedStrings preserving tables & citations
        let xlsx_res = store
            .export_version(
                &artifacts_dir,
                "proj-demo-1",
                &v1.artifact_id,
                1,
                ExportFormat::Xlsx,
                None,
            )
            .unwrap();
        let xlsx_bytes = fs::read(&xlsx_res.file_path).unwrap();
        assert!(xlsx_bytes.starts_with(b"PK\x03\x04"));
        let xlsx_str = String::from_utf8_lossy(&xlsx_bytes);
        assert!(xlsx_str.contains("xl/worksheets/sheet4.xml"));
        assert!(xlsx_str.contains("xl/sharedStrings.xml"));

        // 4. PDF export with synthetic TrueType CJK font (runs identically on Linux/macOS/Windows CI!)
        let synth_ttf = ParsedTtf::from_bytes(&build_synthetic_cjk_ttf()).unwrap();
        let pdf_res = store
            .export_version(
                &artifacts_dir,
                "proj-demo-1",
                &v1.artifact_id,
                1,
                ExportFormat::Pdf,
                Some(&synth_ttf),
            )
            .unwrap();
        assert_eq!(
            pdf_res.pdf_font_mode.as_deref(),
            Some("embedded_ttf_subset")
        );
        assert!(pdf_res.page_count.unwrap_or(0) >= 2);
        let pdf_bytes = fs::read(&pdf_res.file_path).unwrap();
        assert!(pdf_bytes.starts_with(b"%PDF-1.4"));
        let pdf_lossy = String::from_utf8_lossy(&pdf_bytes);
        assert!(pdf_lossy.contains("/Subtype /CIDFontType2"));
        assert!(pdf_lossy.contains("/Encoding /Identity-H"));
        assert!(pdf_lossy.contains("/FontFile2"));
        assert!(pdf_lossy.contains("/ToUnicode"));
        assert!(pdf_lossy.contains("%%EOF"));

        // Verify compressed PDF streams decompress cleanly with zlib
        let mut stream_count = 0usize;
        let mut cursor = 0usize;
        while let Some(pos) = pdf_bytes[cursor..]
            .windows(8)
            .position(|w| w == b"\nstream\n")
        {
            let start = cursor + pos + 8;
            if let Some(end_rel) = pdf_bytes[start..]
                .windows(10)
                .position(|w| w == b"\nendstream")
            {
                let slice = &pdf_bytes[start..start + end_rel];
                let mut dec = ZlibDecoder::new(slice);
                let mut out = Vec::new();
                dec.read_to_end(&mut out).unwrap();
                assert!(!out.is_empty());
                stream_count += 1;
                cursor = start + end_rel + 10;
            } else {
                break;
            }
        }
        // FontFile2 + ToUnicode + >=2 page content streams
        assert!(stream_count >= 4);
    }

    #[test]
    fn real_system_cjk_font_pdf_and_ooxml_xml_verification() {
        let dir = TempDir::new().unwrap();
        let artifacts_dir = dir.path().join("artifacts");
        let store = LocalArtifactStore::new();
        let v1 = store
            .create_version(
                &artifacts_dir,
                sample_input(
                    "proj-demo-1",
                    None,
                    "# 真实中文字体导出核验\n\n- 检验中文分页与字体子集化\n- 核验 DOCX/XLSX XML 内容完整性",
                ),
            )
            .unwrap();

        // Verify DOCX & XLSX central directory & XML contents via DeflateDecoder
        for fmt in [ExportFormat::Docx, ExportFormat::Xlsx] {
            let exp = store
                .export_version(&artifacts_dir, "proj-demo-1", &v1.artifact_id, 1, fmt, None)
                .unwrap();
            let zip_bytes = fs::read(&exp.file_path).unwrap();
            let decoded_entries = extract_zip_entries_for_test(&zip_bytes);
            if fmt == ExportFormat::Docx {
                let doc_xml = std::str::from_utf8(&decoded_entries["word/document.xml"]).unwrap();
                assert!(doc_xml.contains("真实中文字体导出核验"));
                assert!(doc_xml.contains("差异分类统计"));
                assert!(doc_xml.contains("2025 年全年对账差异率"));
            } else {
                let sst_xml =
                    std::str::from_utf8(&decoded_entries["xl/sharedStrings.xml"]).unwrap();
                assert!(sst_xml.contains("真实中文字体导出核验"));
                assert!(sst_xml.contains("跨期未达"));
                assert!(sst_xml.contains("2025 年全年对账差异率"));
                assert!(decoded_entries.contains_key("xl/worksheets/sheet1.xml"));
                assert!(decoded_entries.contains_key("xl/worksheets/sheet2.xml"));
                assert!(decoded_entries.contains_key("xl/worksheets/sheet3.xml"));
                assert!(decoded_entries.contains_key("xl/worksheets/sheet4.xml"));
            }
        }

        // Check real system CJK TTF/TTC font subsetting when present (macOS / Windows / desktop Linux)
        if let Some((font_path, _parsed)) = discover_cjk_ttf_font(None) {
            let pdf_res = store
                .export_version(
                    &artifacts_dir,
                    "proj-demo-1",
                    &v1.artifact_id,
                    1,
                    ExportFormat::Pdf,
                    None,
                )
                .unwrap();
            assert_eq!(
                pdf_res.pdf_font_mode.as_deref(),
                Some("embedded_ttf_subset")
            );
            let pdf_bytes = fs::read(&pdf_res.file_path).unwrap();
            assert!(pdf_bytes.starts_with(b"%PDF-1.4"));
            // Subsetted PDF should stay compact (< 512 KiB) even when system font is 20-60 MB!
            assert!(
                pdf_bytes.len() < 512 * 1024,
                "subsetted PDF unexpectedly large ({} bytes) from {:?}",
                pdf_bytes.len(),
                font_path
            );

            #[cfg(target_os = "macos")]
            {
                if let Ok(out) = std::process::Command::new("swift")
                    .arg("-e")
                    .arg(format!(
                        "import PDFKit; import Foundation; let d = PDFDocument(url: URL(fileURLWithPath: {:?}))!; print(\"PAGES=\\(d.pageCount)\\n\\(d.string ?? \"\")\")",
                        pdf_res.file_path
                    ))
                    .output()
                {
                    if out.status.success() {
                        let stdout = String::from_utf8_lossy(&out.stdout);
                        assert!(stdout.contains("PAGES=1") || stdout.contains("PAGES=2"));
                        assert!(
                            stdout.contains("真实中文字体导出核验"),
                            "PDFKit did not decode Chinese title from embedded subsetted font: {stdout}"
                        );
                        assert!(stdout.contains("差异分类统计"));
                        assert!(stdout.contains("2025 年全年对账差异率"));
                        println!("PDFKit decoded CJK PDF OK ({:?}, {} bytes)", font_path, pdf_bytes.len());
                    }
                }
            }
        }
    }

    fn extract_zip_entries_for_test(bytes: &[u8]) -> BTreeMap<String, Vec<u8>> {
        use flate2::read::DeflateDecoder;
        let mut out = BTreeMap::new();
        let mut pos = 0usize;
        while pos + 30 <= bytes.len() && &bytes[pos..pos + 4] == b"PK\x03\x04" {
            let comp_size =
                u32::from_le_bytes(bytes[pos + 18..pos + 22].try_into().unwrap()) as usize;
            let name_len =
                u16::from_le_bytes(bytes[pos + 26..pos + 28].try_into().unwrap()) as usize;
            let extra_len =
                u16::from_le_bytes(bytes[pos + 28..pos + 30].try_into().unwrap()) as usize;
            let name_start = pos + 30;
            let data_start = name_start + name_len + extra_len;
            let name = std::str::from_utf8(&bytes[name_start..name_start + name_len])
                .unwrap()
                .to_string();
            let comp_slice = &bytes[data_start..data_start + comp_size];
            let mut dec = DeflateDecoder::new(comp_slice);
            let mut plain = Vec::new();
            dec.read_to_end(&mut plain).unwrap();
            out.insert(name, plain);
            pos = data_start + comp_size;
        }
        out
    }

    #[test]
    fn concurrent_reviews_and_acceptances_never_lose_updates() {
        let dir = TempDir::new().unwrap();
        let store = LocalArtifactStore::new();
        let v1 = store
            .create_version(
                dir.path(),
                sample_input("proj-lock", None, "concurrent body"),
            )
            .unwrap();

        std::thread::scope(|scope| {
            for i in 0..8 {
                let root = dir.path();
                let art_id = v1.artifact_id.clone();
                scope.spawn(move || {
                    let s = LocalArtifactStore::new();
                    s.add_review(
                        root,
                        SubmitReviewInput {
                            artifact_id: art_id.clone(),
                            artifact_version: 1,
                            reviewer_type: "human".into(),
                            reviewer_id: format!("rev-{i}"),
                            reviewer_name: format!("Reviewer {i}"),
                            cli: None,
                            model_id: None,
                            status: ReviewStatus::Approved,
                            findings: vec![],
                            summary: format!("ok {i}"),
                        },
                    )
                    .unwrap();
                    s.accept_version(
                        root,
                        AcceptArtifactInput {
                            project_id: "proj-lock".into(),
                            artifact_id: art_id,
                            artifact_version: 1,
                            actor_account_id: format!("acc-{i}"),
                            actor_display_name: format!("User {i}"),
                            actor_type: AcceptanceActorType::Human,
                            decision: AcceptanceDecision::Accepted,
                            comment: Some(format!("comment {i}")),
                        },
                        None,
                        false,
                    )
                    .unwrap();
                });
            }
        });

        let bundle = store
            .get_bundle(dir.path(), "proj-lock", &v1.artifact_id)
            .unwrap();
        assert_eq!(bundle.reviews.len(), 8);
        assert_eq!(bundle.acceptances.len(), 8);
    }

    #[test]
    fn step35_bundled_pdf_font_takes_priority_over_system_fallback_and_records_source() {
        let dir = TempDir::new().unwrap();
        let bundled_font_path = dir.path().join("bundled-cjk.ttf");
        fs::write(&bundled_font_path, build_synthetic_cjk_ttf()).unwrap();

        let (resolved, _parsed, source) =
            discover_cjk_ttf_font_with_bundled(Some(&bundled_font_path), None)
                .expect("bundled font should be discovered first");
        assert_eq!(resolved, bundled_font_path);
        assert_eq!(source, "bundled");

        let store = LocalArtifactStore::new();
        let artifacts_dir = dir.path().join("artifacts");
        let v1 = store
            .create_version(
                &artifacts_dir,
                sample_input("proj-font", None, "随包字体优先级测试。"),
            )
            .unwrap();
        let res = store
            .export_version_with_bundled_font(
                &artifacts_dir,
                "proj-font",
                &v1.artifact_id,
                1,
                ExportFormat::Pdf,
                Some(&bundled_font_path),
                None,
            )
            .unwrap();
        assert_eq!(res.pdf_font_mode.as_deref(), Some("embedded_ttf_subset"));
        assert_eq!(res.pdf_font_source.as_deref(), Some("bundled"));
        assert_eq!(
            res.pdf_font_path.as_deref(),
            Some(bundled_font_path.to_string_lossy().as_ref())
        );

        // When bundled font is absent, system fallback or cid_predefined_fallback is explicitly recorded.
        fs::remove_file(&bundled_font_path).unwrap();
        let fallback_res = store
            .export_version_with_bundled_font(
                &artifacts_dir,
                "proj-font",
                &v1.artifact_id,
                1,
                ExportFormat::Pdf,
                Some(&bundled_font_path),
                None,
            )
            .unwrap();
        assert!(matches!(
            fallback_res.pdf_font_source.as_deref(),
            Some("system_fallback") | Some("cid_predefined_fallback")
        ));
        assert!(!fallback_res.warnings.is_empty());
    }
}
