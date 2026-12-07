//! Pure-Rust PDF 1.4 renderer with TrueType/TTC CJK font subsetting (CIDFontType2 +
//! Identity-H + ToUnicode CMap), Unicode-aware line wrapping, and A4 multi-page pagination.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};

use flate2::write::ZlibEncoder;
use flate2::Compression;

use crate::types::ArtifactError;

const A4_WIDTH_PT: f32 = 595.28;
const A4_HEIGHT_PT: f32 = 841.89;
const MARGIN_LEFT_PT: f32 = 48.0;
const MARGIN_RIGHT_PT: f32 = 48.0;
const MARGIN_TOP_PT: f32 = 54.0;
const MARGIN_BOTTOM_PT: f32 = 52.0;

#[derive(Debug, Clone)]
pub enum PdfBlock {
    Title(String),
    Subtitle(String),
    Heading {
        level: u8,
        text: String,
    },
    Paragraph(String),
    Bullet(String),
    MetaRow {
        key: String,
        value: String,
    },
    Table {
        title: String,
        headers: Vec<String>,
        rows: Vec<Vec<String>>,
    },
    Divider,
}

#[derive(Debug, Clone)]
pub struct PdfRenderOutput {
    pub bytes: Vec<u8>,
    pub page_count: u32,
    pub font_mode: String,
    pub font_source: String,
    pub font_path: Option<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ParsedTtf {
    pub units_per_em: u16,
    pub ascent: i16,
    pub descent: i16,
    pub x_min: i16,
    pub y_min: i16,
    pub x_max: i16,
    pub y_max: i16,
    pub num_glyphs: u16,
    pub index_to_loc_format: i16,
    pub advance_widths: Vec<u16>,
    pub cmap: BTreeMap<u32, u16>,
    pub tables: BTreeMap<[u8; 4], Vec<u8>>,
}

impl ParsedTtf {
    /// Load a TrueType font from raw `.ttf` or `.ttc` bytes, picking a face with `glyf` + CJK coverage.
    pub fn from_bytes(data: &[u8]) -> Result<Self, ArtifactError> {
        if data.len() < 12 {
            return Err(ArtifactError::ExportFailed("font file too small".into()));
        }
        if &data[0..4] == b"ttcf" {
            let num_fonts = read_u32_be(data, 8)? as usize;
            if num_fonts == 0 || data.len() < 12 + num_fonts * 4 {
                return Err(ArtifactError::ExportFailed("invalid TTC header".into()));
            }
            let mut first_valid: Option<Self> = None;
            for i in 0..num_fonts {
                let offset = read_u32_be(data, 12 + i * 4)? as usize;
                if let Ok(parsed) = Self::parse_sfnt(data, offset) {
                    if parsed.cmap.contains_key(&('中' as u32)) {
                        return Ok(parsed);
                    }
                    if first_valid.is_none() {
                        first_valid = Some(parsed);
                    }
                }
            }
            first_valid.ok_or_else(|| {
                ArtifactError::ExportFailed("no TrueType glyf face found in TTC".into())
            })
        } else {
            Self::parse_sfnt(data, 0)
        }
    }

    fn parse_sfnt(data: &[u8], sfnt_offset: usize) -> Result<Self, ArtifactError> {
        if sfnt_offset + 12 > data.len() {
            return Err(ArtifactError::ExportFailed(
                "SFNT offset out of bounds".into(),
            ));
        }
        let sfnt_tag = &data[sfnt_offset..sfnt_offset + 4];
        if sfnt_tag != [0x00, 0x01, 0x00, 0x00] && sfnt_tag != b"true" {
            return Err(ArtifactError::ExportFailed(
                "unsupported SFNT format (requires TrueType outlines)".into(),
            ));
        }
        let num_tables = read_u16_be(data, sfnt_offset + 4)? as usize;
        if sfnt_offset + 12 + num_tables * 16 > data.len() {
            return Err(ArtifactError::ExportFailed(
                "table directory truncated".into(),
            ));
        }

        let mut tables = BTreeMap::new();
        for i in 0..num_tables {
            let rec = sfnt_offset + 12 + i * 16;
            let mut tag = [0u8; 4];
            tag.copy_from_slice(&data[rec..rec + 4]);
            let offset = read_u32_be(data, rec + 8)? as usize;
            let length = read_u32_be(data, rec + 12)? as usize;
            if offset + length > data.len() {
                return Err(ArtifactError::ExportFailed(format!(
                    "table {:?} out of bounds",
                    String::from_utf8_lossy(&tag)
                )));
            }
            tables.insert(tag, data[offset..offset + length].to_vec());
        }

        for req in [
            b"head", b"hhea", b"maxp", b"hmtx", b"loca", b"glyf", b"cmap",
        ] {
            if !tables.contains_key(req) {
                return Err(ArtifactError::ExportFailed(format!(
                    "font missing required TrueType table {}",
                    String::from_utf8_lossy(req)
                )));
            }
        }

        let head = &tables[b"head"];
        if head.len() < 54 {
            return Err(ArtifactError::ExportFailed("invalid head table".into()));
        }
        let units_per_em = read_u16_be(head, 18)?;
        let x_min = read_i16_be(head, 36)?;
        let y_min = read_i16_be(head, 38)?;
        let x_max = read_i16_be(head, 40)?;
        let y_max = read_i16_be(head, 42)?;
        let index_to_loc_format = read_i16_be(head, 50)?;

        let hhea = &tables[b"hhea"];
        if hhea.len() < 36 {
            return Err(ArtifactError::ExportFailed("invalid hhea table".into()));
        }
        let ascent = read_i16_be(hhea, 4)?;
        let descent = read_i16_be(hhea, 6)?;
        let num_h_metrics = read_u16_be(hhea, 34)? as usize;

        let maxp = &tables[b"maxp"];
        if maxp.len() < 6 {
            return Err(ArtifactError::ExportFailed("invalid maxp table".into()));
        }
        let num_glyphs = read_u16_be(maxp, 4)?;

        let hmtx = &tables[b"hmtx"];
        let mut advance_widths = Vec::with_capacity(num_glyphs as usize);
        let mut last_adv = units_per_em;
        for i in 0..num_h_metrics {
            if i * 4 + 2 <= hmtx.len() {
                last_adv = read_u16_be(hmtx, i * 4)?;
            }
            advance_widths.push(last_adv);
        }
        while advance_widths.len() < num_glyphs as usize {
            advance_widths.push(last_adv);
        }

        let cmap = parse_cmap(&tables[b"cmap"])?;

        Ok(Self {
            units_per_em,
            ascent,
            descent,
            x_min,
            y_min,
            x_max,
            y_max,
            num_glyphs,
            index_to_loc_format,
            advance_widths,
            cmap,
            tables,
        })
    }

    pub fn glyph_id(&self, ch: char) -> u16 {
        self.cmap.get(&(ch as u32)).copied().unwrap_or(0)
    }

    pub fn char_width_pt(&self, ch: char, font_size: f32) -> f32 {
        let gid = self.glyph_id(ch) as usize;
        let adv = self
            .advance_widths
            .get(gid)
            .copied()
            .unwrap_or(self.units_per_em) as f32;
        adv * font_size / (self.units_per_em.max(1) as f32)
    }

    /// Subsets `glyf` and `loca` to only glyphs in `used_gids` (preserving GID indices & composite dependencies).
    pub fn build_subset_ttf(&self, initial_gids: &BTreeSet<u16>) -> Result<Vec<u8>, ArtifactError> {
        let loca = &self.tables[b"loca"];
        let glyf = &self.tables[b"glyf"];
        let num_g = self.num_glyphs as usize;

        let mut offsets = Vec::with_capacity(num_g + 1);
        for i in 0..=num_g {
            let off = if self.index_to_loc_format == 0 {
                (read_u16_be(loca, i * 2)? as usize) * 2
            } else {
                read_u32_be(loca, i * 4)? as usize
            };
            offsets.push(off.min(glyf.len()));
        }

        // Resolve composite glyph components recursively.
        let mut keep_gids = initial_gids.clone();
        keep_gids.insert(0);
        let mut queue: Vec<u16> = keep_gids.iter().copied().collect();
        while let Some(gid) = queue.pop() {
            let idx = gid as usize;
            if idx >= num_g {
                continue;
            }
            let start = offsets[idx];
            let end = offsets[idx + 1];
            if end <= start || start + 10 > glyf.len() {
                continue;
            }
            let num_contours = read_i16_be(glyf, start)?;
            if num_contours < 0 {
                // Composite glyph
                let mut pos = start + 10;
                loop {
                    if pos + 4 > end {
                        break;
                    }
                    let flags = read_u16_be(glyf, pos)?;
                    let comp_gid = read_u16_be(glyf, pos + 2)?;
                    pos += 4;
                    if keep_gids.insert(comp_gid) {
                        queue.push(comp_gid);
                    }
                    let arg_bytes = if (flags & 0x0001) != 0 { 4 } else { 2 };
                    let xform_bytes = if (flags & 0x0008) != 0 {
                        2
                    } else if (flags & 0x0040) != 0 {
                        4
                    } else if (flags & 0x0080) != 0 {
                        8
                    } else {
                        0
                    };
                    pos += arg_bytes + xform_bytes;
                    if (flags & 0x0020) == 0 {
                        break;
                    }
                }
            }
        }

        let mut new_glyf = Vec::new();
        let mut new_loca = Vec::with_capacity((num_g + 1) * 4);
        for gid in 0..num_g {
            let cur_off = u32::try_from(new_glyf.len())
                .map_err(|_| ArtifactError::ExportFailed("subset glyf too large".into()))?;
            new_loca.extend_from_slice(&cur_off.to_be_bytes());
            if keep_gids.contains(&(gid as u16)) {
                let start = offsets[gid];
                let end = offsets[gid + 1];
                if end > start && end <= glyf.len() {
                    new_glyf.extend_from_slice(&glyf[start..end]);
                    while new_glyf.len() % 4 != 0 {
                        new_glyf.push(0);
                    }
                }
            }
        }
        let end_off = u32::try_from(new_glyf.len())
            .map_err(|_| ArtifactError::ExportFailed("subset glyf too large".into()))?;
        new_loca.extend_from_slice(&end_off.to_be_bytes());

        let mut head = self.tables[b"head"].clone();
        // Zero checkSumAdjustment (8..12) and force indexToLocFormat = 1 (50..52)
        head[8..12].copy_from_slice(&0_u32.to_be_bytes());
        head[50..52].copy_from_slice(&1_i16.to_be_bytes());

        let mut out_tables: BTreeMap<[u8; 4], Vec<u8>> = BTreeMap::new();
        out_tables.insert(*b"head", head);
        out_tables.insert(*b"hhea", self.tables[b"hhea"].clone());
        out_tables.insert(*b"maxp", self.tables[b"maxp"].clone());
        out_tables.insert(*b"hmtx", self.tables[b"hmtx"].clone());
        out_tables.insert(*b"loca", new_loca);
        out_tables.insert(*b"glyf", new_glyf);
        for opt in [b"OS/2", b"cvt ", b"fpgm", b"prep", b"post", b"name"] {
            if let Some(t) = self.tables.get(opt) {
                out_tables.insert(*opt, t.clone());
            }
        }

        assemble_sfnt(&out_tables)
    }
}

fn assemble_sfnt(tables: &BTreeMap<[u8; 4], Vec<u8>>) -> Result<Vec<u8>, ArtifactError> {
    let num_tables = tables.len() as u16;
    let mut entry_selector = 0u16;
    let mut search_range = 16u16;
    while search_range * 2 <= num_tables * 16 {
        search_range *= 2;
        entry_selector += 1;
    }
    let range_shift = num_tables * 16 - search_range;

    let dir_size = 12 + (num_tables as usize) * 16;
    let mut out = Vec::new();
    out.extend_from_slice(&0x0001_0000_u32.to_be_bytes());
    out.extend_from_slice(&num_tables.to_be_bytes());
    out.extend_from_slice(&search_range.to_be_bytes());
    out.extend_from_slice(&entry_selector.to_be_bytes());
    out.extend_from_slice(&range_shift.to_be_bytes());

    let mut cur_offset = dir_size;
    let mut head_file_offset = None;
    for (tag, bytes) in tables {
        let checksum = sfnt_checksum(bytes);
        let len_u32 = u32::try_from(bytes.len())
            .map_err(|_| ArtifactError::ExportFailed("table too large".into()))?;
        let off_u32 = u32::try_from(cur_offset)
            .map_err(|_| ArtifactError::ExportFailed("font too large".into()))?;
        if tag == b"head" {
            head_file_offset = Some(cur_offset);
        }
        out.extend_from_slice(tag);
        out.extend_from_slice(&checksum.to_be_bytes());
        out.extend_from_slice(&off_u32.to_be_bytes());
        out.extend_from_slice(&len_u32.to_be_bytes());
        let padded_len = (bytes.len() + 3) & !3;
        cur_offset += padded_len;
    }

    for bytes in tables.values() {
        out.extend_from_slice(bytes);
        while out.len() % 4 != 0 {
            out.push(0);
        }
    }

    if let Some(hoff) = head_file_offset {
        let total_sum = sfnt_checksum(&out);
        let adj = 0xB1B0_AFBA_u32.wrapping_sub(total_sum);
        out[hoff + 8..hoff + 12].copy_from_slice(&adj.to_be_bytes());
    }

    Ok(out)
}

fn sfnt_checksum(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let mut i = 0usize;
    while i + 4 <= data.len() {
        sum = sum.wrapping_add(u32::from_be_bytes([
            data[i],
            data[i + 1],
            data[i + 2],
            data[i + 3],
        ]));
        i += 4;
    }
    if i < data.len() {
        let mut tail = [0u8; 4];
        for (j, b) in data[i..].iter().enumerate() {
            tail[j] = *b;
        }
        sum = sum.wrapping_add(u32::from_be_bytes(tail));
    }
    sum
}

fn parse_cmap(cmap: &[u8]) -> Result<BTreeMap<u32, u16>, ArtifactError> {
    if cmap.len() < 4 {
        return Err(ArtifactError::ExportFailed("cmap too short".into()));
    }
    let num_subtables = read_u16_be(cmap, 2)? as usize;
    let mut chosen_offset: Option<(usize, u16)> = None;
    let mut best_rank = 0u8;
    for i in 0..num_subtables {
        let rec = 4 + i * 8;
        if rec + 8 > cmap.len() {
            break;
        }
        let platform_id = read_u16_be(cmap, rec)?;
        let encoding_id = read_u16_be(cmap, rec + 2)?;
        let offset = read_u32_be(cmap, rec + 4)? as usize;
        if offset + 2 > cmap.len() {
            continue;
        }
        let format = read_u16_be(cmap, offset)?;
        let rank = match (platform_id, encoding_id, format) {
            (3, 10, 12) | (0, 4, 12) => 4,
            (3, 1, 4) | (0, 3, 4) => 3,
            (_, _, 12) => 2,
            (_, _, 4) => 1,
            _ => 0,
        };
        if rank > best_rank {
            best_rank = rank;
            chosen_offset = Some((offset, format));
        }
    }

    let (offset, format) = chosen_offset.ok_or_else(|| {
        ArtifactError::ExportFailed("no supported Unicode cmap (format 4 or 12)".into())
    })?;
    let mut map = BTreeMap::new();
    if format == 12 {
        let num_groups = read_u32_be(cmap, offset + 12)? as usize;
        for g in 0..num_groups {
            let base = offset + 16 + g * 12;
            if base + 12 > cmap.len() {
                break;
            }
            let start_char = read_u32_be(cmap, base)?;
            let end_char = read_u32_be(cmap, base + 4)?;
            let start_gid = read_u32_be(cmap, base + 8)?;
            for cp in start_char..=end_char.min(0x10_FFFF) {
                let gid = start_gid.saturating_add(cp - start_char);
                if let Ok(g16) = u16::try_from(gid) {
                    map.insert(cp, g16);
                }
            }
        }
    } else if format == 4 {
        let seg_count_x2 = read_u16_be(cmap, offset + 6)? as usize;
        let seg_count = seg_count_x2 / 2;
        let end_codes_off = offset + 14;
        let start_codes_off = end_codes_off + seg_count_x2 + 2;
        let id_delta_off = start_codes_off + seg_count_x2;
        let id_range_off = id_delta_off + seg_count_x2;
        if id_range_off + seg_count_x2 > cmap.len() {
            return Err(ArtifactError::ExportFailed(
                "cmap format 4 truncated".into(),
            ));
        }
        for i in 0..seg_count {
            let end_c = read_u16_be(cmap, end_codes_off + i * 2)?;
            let start_c = read_u16_be(cmap, start_codes_off + i * 2)?;
            let delta = read_i16_be(cmap, id_delta_off + i * 2)?;
            let range_off = read_u16_be(cmap, id_range_off + i * 2)?;
            if start_c == 0xFFFF && end_c == 0xFFFF {
                continue;
            }
            for cp in start_c..=end_c {
                let gid = if range_off == 0 {
                    (cp as i32 + delta as i32).rem_euclid(65536) as u16
                } else {
                    let glyph_idx_addr =
                        id_range_off + i * 2 + range_off as usize + (cp - start_c) as usize * 2;
                    if glyph_idx_addr + 2 > cmap.len() {
                        0
                    } else {
                        let g = read_u16_be(cmap, glyph_idx_addr)?;
                        if g == 0 {
                            0
                        } else {
                            (g as i32 + delta as i32).rem_euclid(65536) as u16
                        }
                    }
                };
                if gid != 0 {
                    map.insert(cp as u32, gid);
                }
            }
        }
    }
    Ok(map)
}

pub const BUNDLED_CJK_FONT_REL_PATH: &str = "fonts/LXGWWenKaiLite-Regular.ttf";

/// Discovers an available CJK TrueType font with strict priority:
/// 1. Explicit `override_path` or `RJ_PDF_FONT_PATH` (`"override"`)
/// 2. Bundled redistributable CJK font (`"bundled"`)
/// 3. OS system fonts as fallback (`"system_fallback"`)
pub fn discover_cjk_ttf_font_with_bundled(
    bundled_font_path: Option<&Path>,
    override_path: Option<&Path>,
) -> Option<(PathBuf, ParsedTtf, &'static str)> {
    let mut candidates: Vec<(PathBuf, &'static str)> = Vec::new();
    if let Some(p) = override_path {
        candidates.push((p.to_path_buf(), "override"));
    }
    if let Ok(env_p) = std::env::var("RJ_PDF_FONT_PATH") {
        if !env_p.trim().is_empty() {
            candidates.push((PathBuf::from(env_p), "override"));
        }
    }
    if let Some(bp) = bundled_font_path {
        candidates.push((bp.to_path_buf(), "bundled"));
    }
    if let Ok(rt_root) = std::env::var("RJ_RUNTIME_ROOT") {
        if !rt_root.trim().is_empty() {
            candidates.push((
                PathBuf::from(rt_root).join(BUNDLED_CJK_FONT_REL_PATH),
                "bundled",
            ));
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            candidates.push((
                exe_dir
                    .join("../Resources/runtime")
                    .join(BUNDLED_CJK_FONT_REL_PATH),
                "bundled",
            ));
            candidates.push((
                exe_dir.join("runtime").join(BUNDLED_CJK_FONT_REL_PATH),
                "bundled",
            ));
        }
    }

    #[cfg(target_os = "macos")]
    {
        candidates.push((
            PathBuf::from("/System/Library/Fonts/Supplemental/Arial Unicode.ttf"),
            "system_fallback",
        ));
        candidates.push((
            PathBuf::from("/System/Library/Fonts/STHeiti Medium.ttc"),
            "system_fallback",
        ));
        candidates.push((
            PathBuf::from("/System/Library/Fonts/STHeiti Light.ttc"),
            "system_fallback",
        ));
        candidates.push((
            PathBuf::from("/System/Library/Fonts/Supplemental/Songti.ttc"),
            "system_fallback",
        ));
    }
    #[cfg(target_os = "windows")]
    {
        candidates.push((
            PathBuf::from(r"C:\Windows\Fonts\msyh.ttc"),
            "system_fallback",
        ));
        candidates.push((
            PathBuf::from(r"C:\Windows\Fonts\simhei.ttf"),
            "system_fallback",
        ));
        candidates.push((
            PathBuf::from(r"C:\Windows\Fonts\simsun.ttc"),
            "system_fallback",
        ));
        candidates.push((
            PathBuf::from(r"C:\Windows\Fonts\Deng.ttf"),
            "system_fallback",
        ));
    }
    #[cfg(target_os = "linux")]
    {
        candidates.push((
            PathBuf::from("/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc"),
            "system_fallback",
        ));
        candidates.push((
            PathBuf::from("/usr/share/fonts/truetype/wqy/wqy-microhei.ttc"),
            "system_fallback",
        ));
        candidates.push((
            PathBuf::from("/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc"),
            "system_fallback",
        ));
        candidates.push((
            PathBuf::from("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc"),
            "system_fallback",
        ));
        candidates.push((
            PathBuf::from("/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc"),
            "system_fallback",
        ));
    }

    for (path, source) in candidates {
        if path.is_file() {
            if let Ok(bytes) = std::fs::read(&path) {
                if let Ok(parsed) = ParsedTtf::from_bytes(&bytes) {
                    return Some((path, parsed, source));
                }
            }
        }
    }
    None
}

/// Discovers an available system/configured CJK TrueType font (bundled font prioritized over system).
pub fn discover_cjk_ttf_font(override_path: Option<&Path>) -> Option<(PathBuf, ParsedTtf)> {
    discover_cjk_ttf_font_with_bundled(None, override_path).map(|(p, t, _)| (p, t))
}

enum FontBackend<'a> {
    EmbeddedTtf(&'a ParsedTtf),
    PredefinedFallback,
}

impl FontBackend<'_> {
    fn char_width(&self, ch: char, font_size: f32) -> f32 {
        match self {
            Self::EmbeddedTtf(ttf) => ttf.char_width_pt(ch, font_size),
            Self::PredefinedFallback => {
                if ch.is_ascii() {
                    font_size * 0.52
                } else {
                    font_size * 1.0
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
struct DrawLine {
    text: String,
    font_size: f32,
    indent: f32,
    leading: f32,
    keep_with_next: bool,
    is_divider: bool,
}

#[derive(Debug, Clone)]
struct PlacedLine {
    x: f32,
    y: f32,
    font_size: f32,
    text: String,
    is_divider: bool,
}

pub fn render_pdf_blocks(
    blocks: &[PdfBlock],
    font_override: Option<&ParsedTtf>,
    override_font_label: Option<&str>,
) -> Result<PdfRenderOutput, ArtifactError> {
    render_pdf_blocks_with_bundled(blocks, None, font_override, override_font_label)
}

pub fn render_pdf_blocks_with_bundled(
    blocks: &[PdfBlock],
    bundled_font_path: Option<&Path>,
    font_override: Option<&ParsedTtf>,
    override_font_label: Option<&str>,
) -> Result<PdfRenderOutput, ArtifactError> {
    let discovered = if font_override.is_none() {
        discover_cjk_ttf_font_with_bundled(bundled_font_path, None)
    } else {
        None
    };

    let (backend, font_mode, font_source, font_path, mut warnings) = if let Some(ttf) =
        font_override
    {
        (
            FontBackend::EmbeddedTtf(ttf),
            "embedded_ttf_subset".to_string(),
            "override".to_string(),
            override_font_label.map(str::to_string),
            Vec::new(),
        )
    } else if let Some((path, ref ttf, source)) = discovered {
        let path_str = path.to_string_lossy().into_owned();
        let warns = if source == "system_fallback" {
            vec![format!(
                "未检测到随包中文字体，PDF 已回退使用系统字体（{path_str}）。"
            )]
        } else {
            Vec::new()
        };
        (
            FontBackend::EmbeddedTtf(ttf),
            "embedded_ttf_subset".to_string(),
            source.to_string(),
            Some(path_str),
            warns,
        )
    } else {
        (
            FontBackend::PredefinedFallback,
            "cid_predefined_fallback".to_string(),
            "cid_predefined_fallback".to_string(),
            None,
            vec![
                "当前环境未检测到随包或系统 CJK TrueType 字体，PDF 已回退使用 STSong-Light (UniGB-UTF16-H) 编码。"
                    .to_string(),
            ],
        )
    };

    let content_width = A4_WIDTH_PT - MARGIN_LEFT_PT - MARGIN_RIGHT_PT;
    let mut draw_lines = Vec::new();
    for block in blocks {
        match block {
            PdfBlock::Title(text) => {
                for line in wrap_text(text, content_width, 18.0, &backend) {
                    draw_lines.push(DrawLine {
                        text: line,
                        font_size: 18.0,
                        indent: 0.0,
                        leading: 24.0,
                        keep_with_next: true,
                        is_divider: false,
                    });
                }
                draw_lines.push(blank_line(6.0));
            }
            PdfBlock::Subtitle(text) => {
                for line in wrap_text(text, content_width, 10.0, &backend) {
                    draw_lines.push(DrawLine {
                        text: line,
                        font_size: 10.0,
                        indent: 0.0,
                        leading: 15.0,
                        keep_with_next: false,
                        is_divider: false,
                    });
                }
                draw_lines.push(blank_line(6.0));
            }
            PdfBlock::Heading { level, text } => {
                let sz = match level {
                    1 => 15.0,
                    2 => 13.0,
                    _ => 11.5,
                };
                draw_lines.push(blank_line(6.0));
                let wrapped = wrap_text(text, content_width, sz, &backend);
                for line in wrapped {
                    draw_lines.push(DrawLine {
                        text: line,
                        font_size: sz,
                        indent: 0.0,
                        leading: sz + 7.0,
                        keep_with_next: true,
                        is_divider: false,
                    });
                }
            }
            PdfBlock::Paragraph(text) => {
                for line in wrap_text(text, content_width, 10.5, &backend) {
                    draw_lines.push(DrawLine {
                        text: line,
                        font_size: 10.5,
                        indent: 0.0,
                        leading: 16.0,
                        keep_with_next: false,
                        is_divider: false,
                    });
                }
                draw_lines.push(blank_line(4.0));
            }
            PdfBlock::Bullet(text) => {
                let prefixed = format!("• {text}");
                for (idx, line) in wrap_text(&prefixed, content_width - 14.0, 10.5, &backend)
                    .into_iter()
                    .enumerate()
                {
                    draw_lines.push(DrawLine {
                        text: line,
                        font_size: 10.5,
                        indent: if idx == 0 { 8.0 } else { 18.0 },
                        leading: 16.0,
                        keep_with_next: false,
                        is_divider: false,
                    });
                }
            }
            PdfBlock::MetaRow { key, value } => {
                let line_text = format!("{key}：{value}");
                for line in wrap_text(&line_text, content_width - 8.0, 9.5, &backend) {
                    draw_lines.push(DrawLine {
                        text: line,
                        font_size: 9.5,
                        indent: 4.0,
                        leading: 14.5,
                        keep_with_next: false,
                        is_divider: false,
                    });
                }
            }
            PdfBlock::Table {
                title,
                headers,
                rows,
            } => {
                draw_lines.push(blank_line(4.0));
                draw_lines.push(DrawLine {
                    text: format!("[表格] {title}"),
                    font_size: 11.0,
                    indent: 0.0,
                    leading: 17.0,
                    keep_with_next: true,
                    is_divider: false,
                });
                let hdr_line = headers.join(" | ");
                for line in wrap_text(&hdr_line, content_width - 10.0, 9.5, &backend) {
                    draw_lines.push(DrawLine {
                        text: line,
                        font_size: 9.5,
                        indent: 6.0,
                        leading: 14.5,
                        keep_with_next: true,
                        is_divider: false,
                    });
                }
                for row in rows {
                    let row_line = row.join(" | ");
                    for line in wrap_text(&row_line, content_width - 10.0, 9.5, &backend) {
                        draw_lines.push(DrawLine {
                            text: line,
                            font_size: 9.5,
                            indent: 6.0,
                            leading: 14.5,
                            keep_with_next: false,
                            is_divider: false,
                        });
                    }
                }
                draw_lines.push(blank_line(4.0));
            }
            PdfBlock::Divider => {
                draw_lines.push(DrawLine {
                    text: String::new(),
                    font_size: 10.0,
                    indent: 0.0,
                    leading: 10.0,
                    keep_with_next: false,
                    is_divider: true,
                });
            }
        }
    }

    // Paginate with keep_with_next protection so headings never orphan at page bottom.
    let mut pages: Vec<Vec<PlacedLine>> = vec![Vec::new()];
    let mut y = A4_HEIGHT_PT - MARGIN_TOP_PT;
    let min_y = MARGIN_BOTTOM_PT + 18.0;

    let mut i = 0usize;
    while i < draw_lines.len() {
        let dl = &draw_lines[i];
        let needed = if dl.keep_with_next && i + 1 < draw_lines.len() {
            dl.leading + draw_lines[i + 1].leading
        } else {
            dl.leading
        };
        if y - needed < min_y && !pages.last().map(|p| p.is_empty()).unwrap_or(true) {
            pages.push(Vec::new());
            y = A4_HEIGHT_PT - MARGIN_TOP_PT;
        }
        if !dl.text.is_empty() || dl.is_divider {
            pages.last_mut().expect("page exists").push(PlacedLine {
                x: MARGIN_LEFT_PT + dl.indent,
                y,
                font_size: dl.font_size,
                text: dl.text.clone(),
                is_divider: dl.is_divider,
            });
        }
        y -= dl.leading;
        i += 1;
    }

    let total_pages = pages.len() as u32;
    for (p_idx, page) in pages.iter_mut().enumerate() {
        page.push(PlacedLine {
            x: MARGIN_LEFT_PT,
            y: MARGIN_BOTTOM_PT - 18.0,
            font_size: 8.5,
            text: format!("RJDeskTop 导出 · 第 {} / {} 页", p_idx + 1, total_pages),
            is_divider: false,
        });
    }

    // Collect used characters across all pages for TTF subsetting & ToUnicode CMap.
    let mut used_chars: BTreeSet<char> = BTreeSet::new();
    for page in &pages {
        for line in page {
            for ch in line.text.chars() {
                used_chars.insert(ch);
            }
        }
    }

    let bytes = build_pdf_document(&pages, &backend, &used_chars, &mut warnings)?;
    Ok(PdfRenderOutput {
        bytes,
        page_count: total_pages,
        font_mode,
        font_source,
        font_path,
        warnings,
    })
}

fn blank_line(leading: f32) -> DrawLine {
    DrawLine {
        text: String::new(),
        font_size: 10.0,
        indent: 0.0,
        leading,
        keep_with_next: false,
        is_divider: false,
    }
}

fn wrap_text(text: &str, max_width: f32, font_size: f32, backend: &FontBackend<'_>) -> Vec<String> {
    let mut lines = Vec::new();
    for raw_line in text.split('\n') {
        if raw_line.is_empty() {
            lines.push(String::new());
            continue;
        }
        let mut current = String::new();
        let mut cur_width = 0.0f32;
        for ch in raw_line.chars() {
            let cw = backend.char_width(ch, font_size);
            if !current.is_empty() && cur_width + cw > max_width {
                lines.push(current);
                current = String::new();
                cur_width = 0.0;
            }
            current.push(ch);
            cur_width += cw;
        }
        if !current.is_empty() {
            lines.push(current);
        }
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

fn build_pdf_document(
    pages: &[Vec<PlacedLine>],
    backend: &FontBackend<'_>,
    used_chars: &BTreeSet<char>,
    warnings: &mut Vec<String>,
) -> Result<Vec<u8>, ArtifactError> {
    // Object numbering:
    // 1: Catalog
    // 2: Pages
    // 3: Type0 Font (F1)
    // 4: CIDFont (descendant)
    // 5..: optional FontDescriptor + FontFile2 + ToUnicode, then Page + Content pairs.
    let mut objects: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
    let mut next_id = 5usize;

    match backend {
        FontBackend::EmbeddedTtf(ttf) => {
            let mut gid_to_char: BTreeMap<u16, char> = BTreeMap::new();
            let mut used_gids: BTreeSet<u16> = BTreeSet::new();
            used_gids.insert(0);
            for &ch in used_chars {
                let gid = ttf.glyph_id(ch);
                if gid == 0 && !ch.is_whitespace() {
                    // Only warn once if missing glyphs occur
                    if warnings.is_empty() {
                        warnings.push(format!("部分字符缺少字形映射（例如 '{ch}'）"));
                    }
                }
                used_gids.insert(gid);
                gid_to_char.entry(gid).or_insert(ch);
            }

            let subset_ttf = ttf.build_subset_ttf(&used_gids)?;
            let compressed_font = zlib_compress(&subset_ttf)?;

            let font_desc_id = next_id;
            let font_file_id = next_id + 1;
            let tounicode_id = next_id + 2;
            next_id += 3;

            let scale = 1000.0 / (ttf.units_per_em.max(1) as f32);
            let ascent = (ttf.ascent as f32 * scale).round() as i32;
            let descent = (ttf.descent as f32 * scale).round() as i32;
            let bbox = format!(
                "[{} {} {} {}]",
                (ttf.x_min as f32 * scale).round() as i32,
                (ttf.y_min as f32 * scale).round() as i32,
                (ttf.x_max as f32 * scale).round() as i32,
                (ttf.y_max as f32 * scale).round() as i32,
            );

            let mut widths_entries = String::new();
            for &gid in &used_gids {
                let adv = ttf
                    .advance_widths
                    .get(gid as usize)
                    .copied()
                    .unwrap_or(ttf.units_per_em) as f32;
                let w = (adv * scale).round() as i32;
                widths_entries.push_str(&format!("{gid} [{w}] "));
            }

            let cmap_stream = zlib_compress(build_tounicode_cmap(&gid_to_char).as_bytes())?;

            objects.insert(
                3,
                format!(
                    "<< /Type /Font /Subtype /Type0 /BaseFont /RJEmbeddedCJK /Encoding /Identity-H /DescendantFonts [4 0 R] /ToUnicode {tounicode_id} 0 R >>"
                )
                .into_bytes(),
            );
            objects.insert(
                4,
                format!(
                    "<< /Type /Font /Subtype /CIDFontType2 /BaseFont /RJEmbeddedCJK /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /FontDescriptor {font_desc_id} 0 R /DW 1000 /W [{widths_entries}] /CIDToGIDMap /Identity >>"
                )
                .into_bytes(),
            );
            objects.insert(
                font_desc_id,
                format!(
                    "<< /Type /FontDescriptor /FontName /RJEmbeddedCJK /Flags 4 /FontBBox {bbox} /ItalicAngle 0 /Ascent {ascent} /Descent {descent} /CapHeight {ascent} /StemV 80 /FontFile2 {font_file_id} 0 R >>"
                )
                .into_bytes(),
            );
            objects.insert(
                font_file_id,
                make_stream_object(
                    &format!(
                        "<< /Length {} /Length1 {} /Filter /FlateDecode >>",
                        compressed_font.len(),
                        subset_ttf.len()
                    ),
                    &compressed_font,
                ),
            );
            objects.insert(
                tounicode_id,
                make_stream_object(
                    &format!("<< /Length {} /Filter /FlateDecode >>", cmap_stream.len()),
                    &cmap_stream,
                ),
            );
        }
        FontBackend::PredefinedFallback => {
            let font_desc_id = next_id;
            next_id += 1;
            objects.insert(
                3,
                b"<< /Type /Font /Subtype /Type0 /BaseFont /STSong-Light /Encoding /UniGB-UTF16-H /DescendantFonts [4 0 R] >>".to_vec(),
            );
            objects.insert(
                4,
                format!(
                    "<< /Type /Font /Subtype /CIDFontType0 /BaseFont /STSong-Light /CIDSystemInfo << /Registry (Adobe) /Ordering (GB1) /Supplement 4 >> /FontDescriptor {font_desc_id} 0 R /DW 1000 >>"
                )
                .into_bytes(),
            );
            objects.insert(
                font_desc_id,
                b"<< /Type /FontDescriptor /FontName /STSong-Light /Flags 4 /FontBBox [-250 -200 1000 900] /ItalicAngle 0 /Ascent 880 /Descent -120 /CapHeight 750 /StemV 80 >>".to_vec(),
            );
        }
    }

    let mut page_ids = Vec::with_capacity(pages.len());
    for page in pages {
        let page_id = next_id;
        let content_id = next_id + 1;
        next_id += 2;
        page_ids.push(page_id);

        let mut stream_text = String::new();
        for line in page {
            if line.is_divider {
                stream_text.push_str(&format!(
                    "q 0.85 w 0.80 0.84 0.88 RG {:.2} {:.2} m {:.2} {:.2} l S Q\n",
                    MARGIN_LEFT_PT,
                    line.y + 4.0,
                    A4_WIDTH_PT - MARGIN_RIGHT_PT,
                    line.y + 4.0
                ));
                continue;
            }
            if line.text.is_empty() {
                continue;
            }
            let hex_payload = match backend {
                FontBackend::EmbeddedTtf(ttf) => encode_gid_hex(&line.text, ttf),
                FontBackend::PredefinedFallback => encode_utf16be_hex(&line.text),
            };
            stream_text.push_str(&format!(
                "BT /F1 {:.2} Tf {:.2} {:.2} Td <{hex_payload}> Tj ET\n",
                line.font_size, line.x, line.y
            ));
        }
        let compressed_stream = zlib_compress(stream_text.as_bytes())?;
        objects.insert(
            content_id,
            make_stream_object(
                &format!(
                    "<< /Length {} /Filter /FlateDecode >>",
                    compressed_stream.len()
                ),
                &compressed_stream,
            ),
        );
        objects.insert(
            page_id,
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {A4_WIDTH_PT:.2} {A4_HEIGHT_PT:.2}] /Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>"
            )
            .into_bytes(),
        );
    }

    let kids = page_ids
        .iter()
        .map(|id| format!("{id} 0 R"))
        .collect::<Vec<_>>()
        .join(" ");
    objects.insert(1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
    objects.insert(
        2,
        format!(
            "<< /Type /Pages /Kids [{kids}] /Count {} >>",
            page_ids.len()
        )
        .into_bytes(),
    );

    let max_id = *objects.keys().max().unwrap_or(&2);
    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");

    let mut xref_offsets = vec![0usize; max_id + 1];
    for (id, slot) in xref_offsets.iter_mut().enumerate().skip(1) {
        *slot = pdf.len();
        let body = objects.get(&id).expect("sequential object id");
        pdf.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(b"\nendobj\n");
    }

    let xref_start = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n", max_id + 1).as_bytes());
    pdf.extend_from_slice(b"0000000000 65535 f \n");
    for offset in xref_offsets.iter().skip(1) {
        pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_start}\n%%EOF\n",
            max_id + 1
        )
        .as_bytes(),
    );
    Ok(pdf)
}

fn encode_gid_hex(text: &str, ttf: &ParsedTtf) -> String {
    let mut out = String::with_capacity(text.chars().count() * 4);
    for ch in text.chars() {
        let gid = ttf.glyph_id(ch);
        out.push_str(&format!("{gid:04X}"));
    }
    out
}

fn encode_utf16be_hex(text: &str) -> String {
    let mut out = String::with_capacity(text.len() * 4);
    for u in text.encode_utf16() {
        out.push_str(&format!("{u:04X}"));
    }
    out
}

fn build_tounicode_cmap(gid_to_char: &BTreeMap<u16, char>) -> String {
    let mut out = String::from(
        "/CIDInit /ProcSet findresource begin\n\
         12 dict begin\n\
         begincmap\n\
         /CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n\
         /CMapName /Adobe-Identity-UCS def\n\
         /CMapType 2 def\n\
         1 begincodespacerange\n\
         <0000> <FFFF>\n\
         endcodespacerange\n",
    );
    let entries: Vec<(u16, char)> = gid_to_char.iter().map(|(&g, &c)| (g, c)).collect();
    for chunk in entries.chunks(100) {
        out.push_str(&format!("{} beginbfchar\n", chunk.len()));
        for &(gid, ch) in chunk {
            let mut u16_hex = String::new();
            let mut buf = [0u16; 2];
            for unit in ch.encode_utf16(&mut buf) {
                u16_hex.push_str(&format!("{unit:04X}"));
            }
            out.push_str(&format!("<{gid:04X}> <{u16_hex}>\n"));
        }
        out.push_str("endbfchar\n");
    }
    out.push_str(
        "endcmap\n\
         CMapName currentdict /CMap defineresource pop\n\
         end\n\
         end\n",
    );
    out
}

fn make_stream_object(dict: &str, stream_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(dict.len() + stream_bytes.len() + 24);
    out.extend_from_slice(dict.as_bytes());
    out.extend_from_slice(b"\nstream\n");
    out.extend_from_slice(stream_bytes);
    out.extend_from_slice(b"\nendstream");
    out
}

fn zlib_compress(data: &[u8]) -> Result<Vec<u8>, ArtifactError> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data)?;
    Ok(enc.finish()?)
}

fn read_u16_be(data: &[u8], off: usize) -> Result<u16, ArtifactError> {
    if off + 2 > data.len() {
        return Err(ArtifactError::ExportFailed(
            "unexpected EOF reading u16".into(),
        ));
    }
    Ok(u16::from_be_bytes([data[off], data[off + 1]]))
}

fn read_i16_be(data: &[u8], off: usize) -> Result<i16, ArtifactError> {
    if off + 2 > data.len() {
        return Err(ArtifactError::ExportFailed(
            "unexpected EOF reading i16".into(),
        ));
    }
    Ok(i16::from_be_bytes([data[off], data[off + 1]]))
}

fn read_u32_be(data: &[u8], off: usize) -> Result<u32, ArtifactError> {
    if off + 4 > data.len() {
        return Err(ArtifactError::ExportFailed(
            "unexpected EOF reading u32".into(),
        ));
    }
    Ok(u32::from_be_bytes([
        data[off],
        data[off + 1],
        data[off + 2],
        data[off + 3],
    ]))
}
