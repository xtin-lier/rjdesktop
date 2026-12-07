//! Pure Declarative Plugin Loader & Single-Schema Validator (`05 §2 P1-P8`, P2-104).
//!
//! Uses `contracts/plugin-manifest.schema.json` directly via `include_str!` as the single
//! authoritative whitelist contract shared with cloud static checks.

use crate::market::{CompatibilityReport, MarketDependencyRef, ProjectExtensionBinding};
use base64::Engine;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

pub const EMBEDDED_PLUGIN_SCHEMA_JSON: &str =
    include_str!("../../../../contracts/plugin-manifest.schema.json");
pub const PLUGIN_ACTIVATION_MAX_OFFLINE_SECS: i64 = 300;
pub const HOST_APP_VERSION: &str = env!("CARGO_PKG_VERSION");

const SUPPORTED_WEBVIEW_FEATURES: &[&str] = &[
    "css_variables",
    "static_png",
    "static_webp",
    "readonly_table",
];
const SUPPORTED_COMPONENTS: &[&str] = &[
    "heading",
    "markdown_card",
    "key_value_list",
    "status_badge",
    "data_table",
    "static_image",
];
const SUPPORTED_DATA_VIEWS: &[&str] = &[
    "project_summary",
    "task_status_list",
    "artifact_metadata_list",
    "knowledge_overview_summary",
];
const SUPPORTED_MEDIA_TYPES: &[&str] = &[
    "image/png",
    "image/jpeg",
    "image/webp",
    "text/markdown",
    "application/json",
];

static PLUGIN_SCHEMA_CACHE: OnceLock<Value> = OnceLock::new();

pub fn load_plugin_schema() -> Result<&'static Value, String> {
    if let Some(v) = PLUGIN_SCHEMA_CACHE.get() {
        return Ok(v);
    }
    let parsed: Value = serde_json::from_str(EMBEDDED_PLUGIN_SCHEMA_JSON)
        .map_err(|e| format!("解析内置 plugin-manifest.schema.json 失败：{e}"))?;
    let _ = PLUGIN_SCHEMA_CACHE.set(parsed);
    PLUGIN_SCHEMA_CACHE
        .get()
        .ok_or_else(|| "初始化 plugin-manifest.schema.json 缓存失败".to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginValidationFinding {
    pub severity: String,
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginThemeTokens {
    pub accent_color: Option<String>,
    pub badge_color: Option<String>,
    pub surface_tone: Option<String>,
    pub density: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginKeyValueItem {
    pub label: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginDataViewTable {
    pub view_id: String,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<String>>,
    pub notice: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginStaticImageAsset {
    pub asset_id: String,
    pub media_type: String,
    pub data_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginRenderSection {
    pub id: String,
    pub component_type: String,
    pub title: Option<String>,
    pub text: Option<String>,
    pub level: Option<u64>,
    pub badge_label: Option<String>,
    pub badge_tone: Option<String>,
    pub items: Vec<PluginKeyValueItem>,
    pub columns: Vec<String>,
    pub data_view: Option<PluginDataViewTable>,
    pub image: Option<PluginStaticImageAsset>,
    pub alt: Option<String>,
    pub max_width_px: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginMarkdownDocView {
    pub id: String,
    pub title: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginCompatibilityView {
    pub compatible: bool,
    pub host_version: String,
    pub declaration_format_version: String,
    pub platform_ok: bool,
    pub cli_ok: bool,
    pub cli_applicability: String,
    pub model_ok: bool,
    pub model_applicability: String,
    pub component_ok: bool,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeclarativePluginPanelView {
    pub extension_id: String,
    pub extension_version_id: String,
    pub name: String,
    pub version: String,
    pub origin: String,
    pub title: String,
    pub placement: String,
    pub active: bool,
    pub paused_reason: Option<String>,
    pub last_verified_at: Option<String>,
    pub expires_in_seconds: Option<i64>,
    pub isolation_note: String,
    pub compatibility: PluginCompatibilityView,
    pub theme: Option<PluginThemeTokens>,
    pub sections: Vec<PluginRenderSection>,
    pub markdown_docs: Vec<PluginMarkdownDocView>,
}

#[derive(Debug, Clone, Default)]
pub struct ProjectReadonlyViewContext {
    pub account_id: String,
    pub project_id: String,
    pub project_name: String,
    pub capabilities: Vec<String>,
    pub external_network_enabled: bool,
    pub task_summaries: Vec<TaskSummaryMetadata>,
    pub artifact_summaries: Vec<ArtifactSummaryMetadata>,
    pub knowledge_overview: Option<KnowledgeOverviewSummary>,
}

#[derive(Debug, Clone)]
pub struct TaskSummaryMetadata {
    pub task_id: String,
    pub title: String,
    pub mode: String,
    pub status: String,
    pub updated_at: String,
    pub body_excerpt: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ArtifactSummaryMetadata {
    pub artifact_id: String,
    pub title: String,
    pub kind: String,
    pub status: String,
    pub updated_at: String,
    pub body_excerpt: Option<String>,
}

#[derive(Debug, Clone)]
pub struct KnowledgeOverviewSummary {
    pub knowledge_count: usize,
    pub controlled_link_count: usize,
    pub daily_quota_remaining: Option<i64>,
    pub note: String,
}

fn contains_forbidden_active_html_or_script(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    for tag in [
        "script", "iframe", "object", "embed", "svg", "style", "img", "a", "link", "meta", "base",
        "form",
    ] {
        let pat_open = format!("<{tag}");
        if let Some(idx) = lower.find(&pat_open) {
            let after = lower.as_bytes().get(idx + pat_open.len()).copied();
            if after.is_none_or(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/')) {
                return true;
            }
        }
        let spaced = format!("< {tag}");
        if lower.contains(&spaced) {
            return true;
        }
    }
    if lower.contains("javascript:")
        || lower.contains("vbscript:")
        || lower.contains("dangerouslysetinnerhtml")
        || lower.contains("__tauri__")
        || lower.contains("tauri://")
    {
        return true;
    }
    if lower.contains("data:") && lower.contains("text/html") {
        return true;
    }
    // `on<event>=` handler attribute pattern
    let bytes = lower.as_bytes();
    for i in 0..bytes.len().saturating_sub(4) {
        if bytes[i] == b'o' && bytes[i + 1] == b'n' && bytes[i + 2].is_ascii_alphabetic() {
            let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            if prev_ok {
                let mut j = i + 2;
                while j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                    j += 1;
                }
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'=' {
                    return true;
                }
            }
        }
    }
    false
}

fn contains_forbidden_dynamic_expr_or_css(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("{{") || lower.contains("}}") || lower.contains("${") {
        return true;
    }
    for kw in ["@import", "url(", "expression(", "eval(", "function("] {
        if let Some(pos) = lower.find(kw) {
            let prev_ok = if kw.starts_with('@') {
                true
            } else {
                pos == 0 || !lower.as_bytes()[pos - 1].is_ascii_alphanumeric()
            };
            if prev_ok {
                return true;
            }
        }
    }
    // Check whitespace before `(` in `url (` / `eval (` / etc.
    for fn_name in ["url", "expression", "eval", "function"] {
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find(fn_name) {
            let start = search_from + rel;
            let end = start + fn_name.len();
            let prev_ok = start == 0 || !lower.as_bytes()[start - 1].is_ascii_alphanumeric();
            if prev_ok {
                let rest = lower[end..].trim_start();
                if rest.starts_with('(') {
                    return true;
                }
            }
            search_from = end;
        }
    }
    false
}

fn matches_schema_pattern(pattern: &str, value: &str) -> bool {
    match pattern {
        "^#[0-9a-fA-F]{6}$" => {
            let b = value.as_bytes();
            b.len() == 7 && b[0] == b'#' && b[1..].iter().all(|c| c.is_ascii_hexdigit())
        }
        "^[0-9a-f]{64}$" => {
            value.len() == 64
                && value
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        }
        _ => true,
    }
}

fn validate_schema_node(
    value: &Value,
    schema: &Value,
    path: &str,
    forbidden_keys: &BTreeSet<String>,
    errors: &mut Vec<String>,
) {
    if let Some(expected_type) = schema.get("type").and_then(|v| v.as_str()) {
        let type_ok = match expected_type {
            "object" => value.is_object(),
            "array" => value.is_array(),
            "string" => value.is_string(),
            "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
            "boolean" => value.is_boolean(),
            _ => false,
        };
        if !type_ok {
            errors.push(format!("{path}: expected type '{expected_type}'"));
            return;
        }
    }

    if let Some(cval) = schema.get("const") {
        if value != cval {
            errors.push(format!("{path}: must equal {cval}"));
            return;
        }
    }

    if let Some(enum_arr) = schema.get("enum").and_then(|v| v.as_array()) {
        if !enum_arr.iter().any(|item| item == value) {
            errors.push(format!("{path}: value {value} not in allowed enum"));
            return;
        }
    }

    if let Some(s) = value.as_str() {
        let char_len = s.chars().count();
        if let Some(min_len) = schema.get("minLength").and_then(|v| v.as_u64()) {
            if (char_len as u64) < min_len {
                errors.push(format!("{path}: string length < {min_len}"));
            }
        }
        if let Some(max_len) = schema.get("maxLength").and_then(|v| v.as_u64()) {
            if (char_len as u64) > max_len {
                errors.push(format!("{path}: string length > {max_len}"));
            }
        }
        if let Some(pat) = schema.get("pattern").and_then(|v| v.as_str()) {
            if !matches_schema_pattern(pat, s) {
                errors.push(format!("{path}: value does not match pattern {pat}"));
            }
        }
        if contains_forbidden_active_html_or_script(s) {
            errors.push(format!(
                "{path}: active HTML/script/IPC/protocol payload forbidden (P2)"
            ));
        }
        if contains_forbidden_dynamic_expr_or_css(s) {
            errors.push(format!(
                "{path}: dynamic expression or CSS url()/@import forbidden (P2)"
            ));
        }
        return;
    }

    if let Some(i) = value.as_i64() {
        if let Some(min_v) = schema.get("minimum").and_then(|v| v.as_i64()) {
            if i < min_v {
                errors.push(format!("{path}: integer {i} < {min_v}"));
            }
        }
        if let Some(max_v) = schema.get("maximum").and_then(|v| v.as_i64()) {
            if i > max_v {
                errors.push(format!("{path}: integer {i} > {max_v}"));
            }
        }
        return;
    }

    if let Some(arr) = value.as_array() {
        if let Some(max_items) = schema.get("maxItems").and_then(|v| v.as_u64()) {
            if (arr.len() as u64) > max_items {
                errors.push(format!(
                    "{path}: array length {} exceeds maxItems {max_items}",
                    arr.len()
                ));
            }
        }
        if let Some(item_schema) = schema.get("items") {
            for (idx, item) in arr.iter().enumerate() {
                validate_schema_node(
                    item,
                    item_schema,
                    &format!("{path}[{idx}]"),
                    forbidden_keys,
                    errors,
                );
            }
        }
        return;
    }

    if let Some(obj) = value.as_object() {
        let props = schema.get("properties").and_then(|v| v.as_object());
        if let Some(reqs) = schema.get("required").and_then(|v| v.as_array()) {
            for r in reqs {
                if let Some(rk) = r.as_str() {
                    if !obj.contains_key(rk) {
                        errors.push(format!("{path}: missing required key '{rk}'"));
                    }
                }
            }
        }
        let forbid_extra =
            schema.get("additionalProperties").and_then(|v| v.as_bool()) == Some(false);
        for (k, v) in obj {
            if forbidden_keys.contains(k) || k == "$ref" || k == "$dynamicRef" {
                errors.push(format!("{path}.{k}: forbidden key rejected by P5/P7"));
                continue;
            }
            let Some(prop_schema) = props.and_then(|p| p.get(k)) else {
                if forbid_extra {
                    errors.push(format!(
                        "{path}.{k}: unknown field rejected by P7 whitelist schema"
                    ));
                }
                continue;
            };
            validate_schema_node(
                v,
                prop_schema,
                &format!("{path}.{k}"),
                forbidden_keys,
                errors,
            );
        }
    }
}

fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    bytes
        .get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    bytes
        .get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

pub fn inspect_zip_entries_in_memory(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let min_start = bytes.len().saturating_sub(65557);
    let mut eocd_off = None;
    if bytes.len() >= 22 {
        let mut i = bytes.len() - 22;
        loop {
            if read_u32_le(bytes, i) == Some(0x06054b50) {
                eocd_off = Some(i);
                break;
            }
            if i == min_start {
                break;
            }
            i -= 1;
        }
    }
    let eocd = eocd_off.ok_or_else(|| "无效 ZIP 归档：未找到 EOCD".to_string())?;
    let total_entries = read_u16_le(bytes, eocd + 10).unwrap_or(0) as usize;
    let cd_size = read_u32_le(bytes, eocd + 12).unwrap_or(0) as usize;
    let cd_offset = read_u32_le(bytes, eocd + 16).unwrap_or(0) as usize;
    if total_entries > crate::market::MAX_ARCHIVE_ENTRIES {
        return Err("ZIP 条目数量超过安全上限".to_string());
    }
    if cd_offset.saturating_add(cd_size) > bytes.len() {
        return Err("无效 ZIP 归档：中央目录越界".to_string());
    }
    let mut out = Vec::new();
    let mut total_uncomp: usize = 0;
    let mut pos = cd_offset;
    for _ in 0..total_entries {
        if read_u32_le(bytes, pos) != Some(0x02014b50) {
            return Err("无效 ZIP 中央目录头".to_string());
        }
        let method = read_u16_le(bytes, pos + 10).unwrap_or(0);
        let crc_expected = read_u32_le(bytes, pos + 16).unwrap_or(0);
        let comp_size = read_u32_le(bytes, pos + 20).unwrap_or(0) as usize;
        let uncomp_size = read_u32_le(bytes, pos + 24).unwrap_or(0) as usize;
        let fname_len = read_u16_le(bytes, pos + 28).unwrap_or(0) as usize;
        let extra_len = read_u16_le(bytes, pos + 30).unwrap_or(0) as usize;
        let comment_len = read_u16_le(bytes, pos + 32).unwrap_or(0) as usize;
        let external_attr = read_u32_le(bytes, pos + 38).unwrap_or(0);
        let local_off = read_u32_le(bytes, pos + 42).unwrap_or(0) as usize;
        let name_bytes = bytes
            .get(pos + 46..pos + 46 + fname_len)
            .ok_or_else(|| "ZIP 文件名越界".to_string())?;
        let raw_name = String::from_utf8_lossy(name_bytes).to_string();
        pos = pos + 46 + fname_len + extra_len + comment_len;

        if ((external_attr >> 16) & 0o170000) == 0o120000 {
            return Err(format!("插件归档禁止符号链接：{raw_name}"));
        }
        if raw_name.ends_with('/') {
            continue;
        }
        let _ = crate::market::validate_safe_archive_relpath(&raw_name)?;
        total_uncomp = total_uncomp.saturating_add(uncomp_size);
        if total_uncomp > crate::market::MAX_ARCHIVE_UNCOMPRESSED_BYTES {
            return Err("插件归档解压体积超限".to_string());
        }
        if read_u32_le(bytes, local_off) != Some(0x04034b50) {
            return Err(format!("无效 ZIP 本地文件头：{raw_name}"));
        }
        let l_fn = read_u16_le(bytes, local_off + 26).unwrap_or(0) as usize;
        let l_ex = read_u16_le(bytes, local_off + 28).unwrap_or(0) as usize;
        let start = local_off + 30 + l_fn + l_ex;
        let comp_slice = bytes
            .get(start..start + comp_size)
            .ok_or_else(|| format!("ZIP 载荷越界：{raw_name}"))?;
        let data = match method {
            0 => comp_slice.to_vec(),
            8 => {
                let mut dec = flate2::read::DeflateDecoder::new(comp_slice);
                let mut buf = Vec::with_capacity(uncomp_size.min(4 * 1024 * 1024));
                dec.by_ref()
                    .take((crate::market::MAX_ARCHIVE_UNCOMPRESSED_BYTES + 1) as u64)
                    .read_to_end(&mut buf)
                    .map_err(|e| format!("ZIP 解压失败（{raw_name}）：{e}"))?;
                buf
            }
            _ => return Err(format!("不支持的 ZIP 压缩方式 {method}：{raw_name}")),
        };
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(&data);
        if hasher.finalize() != crc_expected {
            return Err(format!("ZIP CRC 校验失败：{raw_name}"));
        }
        out.push((raw_name.replace('\\', "/"), data));
    }
    Ok(out)
}

fn has_executable_magic(head: &[u8]) -> bool {
    head.starts_with(b"\x7fELF")
        || head.starts_with(b"MZ")
        || head.starts_with(&[0xfe, 0xed, 0xfa, 0xce])
        || head.starts_with(&[0xce, 0xfa, 0xed, 0xfe])
        || head.starts_with(&[0xfe, 0xed, 0xfa, 0xcf])
        || head.starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
        || head.starts_with(&[0xca, 0xfe, 0xba, 0xbe])
        || head.starts_with(b"\x00asm")
        || head.starts_with(b"#!")
}

fn schema_string_list(schema: &Value, key: &str) -> Vec<String> {
    schema
        .get(key)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Validates a declarative plugin manifest (+ optional archive bytes) identically to
/// `cloud/app/plugin_schema.py::validate_declarative_plugin`.
pub fn validate_declarative_plugin_bytes(
    manifest: &Value,
    raw_package_bytes: Option<&[u8]>,
) -> Vec<PluginValidationFinding> {
    let mut findings = Vec::new();
    let Some(obj) = manifest.as_object() else {
        findings.push(PluginValidationFinding {
            severity: "blocking".into(),
            code: "plugin_manifest_not_object".into(),
            message: "Plugin manifest must be a JSON object".into(),
        });
        return findings;
    };
    let schema = match load_plugin_schema() {
        Ok(s) => s,
        Err(e) => {
            findings.push(PluginValidationFinding {
                severity: "blocking".into(),
                code: "plugin_schema_load_failed".into(),
                message: e,
            });
            return findings;
        }
    };

    let supported_decl = schema_string_list(schema, "x-supported-declaration-versions");
    let decl_ver = obj
        .get("declaration_format_version")
        .and_then(|v| v.as_str());
    if decl_ver.is_none_or(|v| !supported_decl.iter().any(|s| s == v)) {
        findings.push(PluginValidationFinding {
            severity: "blocking".into(),
            code: "plugin_unsupported_declaration_version".into(),
            message: format!(
                "Unsupported declaration_format_version {:?}; supported: {:?} (P7)",
                decl_ver, supported_decl
            ),
        });
    }

    let forbidden_top: BTreeSet<String> = schema_string_list(schema, "x-forbidden-top-level-keys")
        .into_iter()
        .collect();
    let forbidden_perm: BTreeSet<String> =
        schema_string_list(schema, "x-forbidden-permission-keys")
            .into_iter()
            .collect();
    let forbidden_caps: BTreeSet<String> =
        schema_string_list(schema, "x-forbidden-capability-tokens")
            .into_iter()
            .collect();
    let all_forbidden: BTreeSet<String> = forbidden_top.union(&forbidden_perm).cloned().collect();

    if let Some(perms) = obj.get("permissions").and_then(|v| v.as_object()) {
        for bad_k in &forbidden_perm {
            if perms.contains_key(bad_k) {
                findings.push(PluginValidationFinding {
                    severity: "blocking".into(),
                    code: "plugin_forbidden_permission_declared".into(),
                    message: format!(
                        "Plugin declares forbidden execution/egress permission '{bad_k}' (P5)"
                    ),
                });
            }
        }
        for cap_field in [
            "display_capabilities",
            "readonly_data_views",
            "requested_capabilities",
        ] {
            if let Some(arr) = perms.get(cap_field).and_then(|v| v.as_array()) {
                for tok in arr {
                    if let Some(ts) = tok.as_str() {
                        if forbidden_caps.contains(ts) {
                            findings.push(PluginValidationFinding {
                                severity: "blocking".into(),
                                code: "plugin_forbidden_capability_token".into(),
                                message: format!(
                                    "Plugin declares forbidden capability '{ts}' (P5)"
                                ),
                            });
                        }
                    }
                }
            }
        }
    }

    let mut schema_errors = Vec::new();
    validate_schema_node(manifest, schema, "$", &all_forbidden, &mut schema_errors);
    for err in schema_errors {
        let code = if err.contains("(P2)") || err.contains("(P5") {
            "plugin_forbidden_field_or_payload"
        } else {
            "plugin_schema_violation"
        };
        findings.push(PluginValidationFinding {
            severity: "blocking".into(),
            code: code.into(),
            message: err,
        });
    }

    let allowed_exts = schema_string_list(schema, "x-allowed-asset-extensions");
    let forbidden_exts = schema_string_list(schema, "x-forbidden-archive-extensions");

    let declared_views: BTreeSet<String> = obj
        .get("permissions")
        .and_then(|p| p.get("readonly_data_views"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let mut declared_assets = BTreeSet::new();
    if let Some(assets) = obj.get("static_assets").and_then(|v| v.as_array()) {
        for asset in assets {
            let Some(aobj) = asset.as_object() else {
                continue;
            };
            if let Some(id) = aobj.get("id").and_then(|v| v.as_str()) {
                declared_assets.insert(id.to_string());
            }
            let ap = aobj.get("path").and_then(|v| v.as_str()).unwrap_or("");
            if ap.starts_with('/')
                || ap.starts_with('\\')
                || Path::new(ap)
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                findings.push(PluginValidationFinding {
                    severity: "blocking".into(),
                    code: "plugin_asset_path_traversal".into(),
                    message: format!("Static asset path must be relative without '..': {ap:?}"),
                });
            }
            let low = ap.to_ascii_lowercase();
            if !allowed_exts.is_empty() && !allowed_exts.iter().any(|ext| low.ends_with(ext)) {
                findings.push(PluginValidationFinding {
                    severity: "blocking".into(),
                    code: "plugin_asset_disallowed_extension".into(),
                    message: format!("Static asset extension not in whitelist: {ap:?}"),
                });
            }
        }
    }

    if let Some(sections) = obj
        .get("layout")
        .and_then(|l| l.get("sections"))
        .and_then(|s| s.as_array())
    {
        for sec in sections {
            let Some(sobj) = sec.as_object() else {
                continue;
            };
            let sec_id = sobj.get("id").and_then(|v| v.as_str()).unwrap_or("");
            if let Some(dv) = sobj.get("data_view").and_then(|v| v.as_str()) {
                if !declared_views.contains(dv) {
                    findings.push(PluginValidationFinding {
                        severity: "blocking".into(),
                        code: "plugin_undeclared_data_view".into(),
                        message: format!(
                            "Layout section '{sec_id}' references undeclared data_view '{dv}' (P4/P7)"
                        ),
                    });
                }
            }
            if let Some(aid) = sobj.get("asset_id").and_then(|v| v.as_str()) {
                if !declared_assets.contains(aid) {
                    findings.push(PluginValidationFinding {
                        severity: "blocking".into(),
                        code: "plugin_undeclared_static_asset".into(),
                        message: format!(
                            "Layout section '{sec_id}' references undeclared static_asset '{aid}' (P2/P7)"
                        ),
                    });
                }
            }
        }
    }

    if let Some(bytes) = raw_package_bytes {
        if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
            match inspect_zip_entries_in_memory(bytes) {
                Ok(entries) => {
                    for (fname, data) in entries {
                        let low = fname.to_ascii_lowercase();
                        if forbidden_exts.iter().any(|ext| low.ends_with(ext)) {
                            findings.push(PluginValidationFinding {
                                severity: "blocking".into(),
                                code: "plugin_forbidden_executable_or_active_file".into(),
                                message: format!(
                                    "Declarative plugin archive cannot contain '{fname}' (P2/P5)"
                                ),
                            });
                            continue;
                        }
                        let is_whitelisted =
                            matches!(low.as_str(), "manifest.json" | "rj-manifest.json")
                                || allowed_exts.iter().any(|ext| low.ends_with(ext));
                        if !is_whitelisted {
                            findings.push(PluginValidationFinding {
                                severity: "blocking".into(),
                                code: "plugin_disallowed_archive_file_type".into(),
                                message: format!(
                                    "Archive file '{fname}' is not in declarative plugin whitelist (P7)"
                                ),
                            });
                            continue;
                        }
                        if has_executable_magic(&data) {
                            findings.push(PluginValidationFinding {
                                severity: "blocking".into(),
                                code: "plugin_executable_binary_magic_forbidden".into(),
                                message: format!(
                                    "Archive file '{fname}' contains executable binary/shebang magic (P5)"
                                ),
                            });
                        } else if low.ends_with(".md") {
                            let txt = String::from_utf8_lossy(&data);
                            if contains_forbidden_active_html_or_script(&txt)
                                || contains_forbidden_dynamic_expr_or_css(&txt)
                            {
                                findings.push(PluginValidationFinding {
                                    severity: "blocking".into(),
                                    code: "plugin_active_content_in_archive".into(),
                                    message: format!(
                                        "Archive file '{fname}' contains forbidden HTML/script/CSS/eval payload (P2)"
                                    ),
                                });
                            }
                        } else if low.ends_with(".json") {
                            match serde_json::from_slice::<Value>(&data) {
                                Ok(parsed) => {
                                    let mut stack = vec![&parsed];
                                    let mut bad_payload = false;
                                    while let Some(cur) = stack.pop() {
                                        match cur {
                                            Value::String(s) => {
                                                if contains_forbidden_active_html_or_script(s)
                                                    || contains_forbidden_dynamic_expr_or_css(s)
                                                {
                                                    bad_payload = true;
                                                    break;
                                                }
                                            }
                                            Value::Array(arr) => {
                                                for it in arr {
                                                    stack.push(it);
                                                }
                                            }
                                            Value::Object(map) => {
                                                for (k, v) in map {
                                                    if contains_forbidden_active_html_or_script(k)
                                                        || contains_forbidden_dynamic_expr_or_css(k)
                                                    {
                                                        bad_payload = true;
                                                        break;
                                                    }
                                                    stack.push(v);
                                                }
                                                if bad_payload {
                                                    break;
                                                }
                                            }
                                            _ => {}
                                        }
                                    }
                                    if bad_payload {
                                        findings.push(PluginValidationFinding {
                                            severity: "blocking".into(),
                                            code: "plugin_active_content_in_archive".into(),
                                            message: format!(
                                                "Archive JSON file '{fname}' contains forbidden HTML/script/CSS/eval payload (P2)"
                                            ),
                                        });
                                    }
                                }
                                Err(_) => findings.push(PluginValidationFinding {
                                    severity: "blocking".into(),
                                    code: "plugin_invalid_json_in_archive".into(),
                                    message: format!("Archive JSON file '{fname}' is malformed"),
                                }),
                            }
                        }
                    }
                }
                Err(e) => findings.push(PluginValidationFinding {
                    severity: "blocking".into(),
                    code: "plugin_invalid_archive".into(),
                    message: e,
                }),
            }
        } else if has_executable_magic(bytes) {
            findings.push(PluginValidationFinding {
                severity: "blocking".into(),
                code: "plugin_executable_binary_magic_forbidden".into(),
                message: "Plugin payload contains executable binary/shebang magic (P5)".into(),
            });
        }
    }

    findings
}

fn parse_semver3(v: &str) -> Option<(u64, u64, u64)> {
    let core = v.trim().trim_start_matches('v').split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some((major, minor, patch))
}

fn normalize_platform_alias(tag: &str) -> &str {
    match tag {
        "darwin-aarch64" => "macos-arm64",
        "darwin-x86_64" => "macos-x86_64",
        "windows-x86_64" => "windows-x64",
        other => other,
    }
}

/// Evaluates P8 compatibility for `category == "plugin"`: checks host version, declaration format
/// version, platforms, webview/component/media-type/view whitelist, and marks CLI/model as
/// `"通用/不适用"` whenever the plugin does not declare CLI or model dependencies.
pub fn evaluate_plugin_compatibility(
    compat: &Value,
    manifest: &Value,
    deps: &[MarketDependencyRef],
    available_clis: &[rj_agent_adapter::CliEngine],
    catalog: &[rj_roles::ModelCatalogEntry],
    platform_override: Option<&str>,
) -> (CompatibilityReport, PluginCompatibilityView) {
    let schema = load_plugin_schema().ok();
    let current_plat = platform_override
        .map(str::to_string)
        .unwrap_or_else(|| crate::market::current_platform_tag().to_string());
    let mut reasons = Vec::new();

    let decl_ver = manifest
        .get("declaration_format_version")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let supported_decl = schema
        .map(|s| schema_string_list(s, "x-supported-declaration-versions"))
        .unwrap_or_else(|| vec!["1.0.0".to_string()]);
    let decl_ok = !decl_ver.is_empty() && supported_decl.iter().any(|s| s == &decl_ver);
    if !decl_ok {
        reasons.push(format!("不支持的声明格式版本：{decl_ver}"));
    }

    let mut host_ok = true;
    let host_v = parse_semver3(HOST_APP_VERSION).unwrap_or((0, 1, 0));
    let min_host = manifest
        .pointer("/compatibility/min_host_version")
        .or_else(|| compat.get("min_host_version"))
        .and_then(|v| v.as_str());
    let max_host = manifest
        .pointer("/compatibility/max_host_version")
        .or_else(|| compat.get("max_host_version"))
        .and_then(|v| v.as_str());
    if let Some(min_s) = min_host {
        match parse_semver3(min_s) {
            Some(mv) if host_v < mv => {
                host_ok = false;
                reasons.push(format!("宿主版本 {HOST_APP_VERSION} 低于最低要求 {min_s}"));
            }
            None => {
                host_ok = false;
                reasons.push(format!("无效 min_host_version：{min_s}"));
            }
            _ => {}
        }
    }
    if let Some(max_s) = max_host {
        match parse_semver3(max_s) {
            Some(mv) if host_v > mv => {
                host_ok = false;
                reasons.push(format!("宿主版本 {HOST_APP_VERSION} 高于上限 {max_s}"));
            }
            None => {
                host_ok = false;
                reasons.push(format!("无效 max_host_version：{max_s}"));
            }
            _ => {}
        }
    }

    let mut platform_ok = true;
    if let Some(plats) = manifest
        .pointer("/compatibility/platforms")
        .or_else(|| compat.get("platforms"))
        .and_then(|v| v.as_array())
    {
        let allowed: Vec<String> = plats
            .iter()
            .filter_map(|p| p.as_str().map(str::to_string))
            .collect();
        let cur_norm = normalize_platform_alias(&current_plat);
        if !allowed.is_empty()
            && !allowed
                .iter()
                .any(|p| p == &current_plat || normalize_platform_alias(p) == cur_norm)
        {
            platform_ok = false;
            reasons.push(format!(
                "平台不兼容：当前 {current_plat}，仅支持 {}",
                allowed.join(", ")
            ));
        }
    }

    let mut component_ok = decl_ok && host_ok;
    if let Some(wf) = manifest
        .pointer("/compatibility/webview_features")
        .and_then(|v| v.as_array())
    {
        for f in wf {
            if let Some(fs) = f.as_str() {
                if !SUPPORTED_WEBVIEW_FEATURES.contains(&fs) {
                    component_ok = false;
                    reasons.push(format!("不支持的 WebView 特性：{fs}"));
                }
            }
        }
    }
    if let Some(sections) = manifest
        .pointer("/layout/sections")
        .and_then(|v| v.as_array())
    {
        for sec in sections {
            if let Some(ct) = sec.get("component_type").and_then(|v| v.as_str()) {
                if !SUPPORTED_COMPONENTS.contains(&ct) {
                    component_ok = false;
                    reasons.push(format!("不支持的宿主预定义组件：{ct}"));
                }
            }
            if let Some(dv) = sec.get("data_view").and_then(|v| v.as_str()) {
                if !SUPPORTED_DATA_VIEWS.contains(&dv) {
                    component_ok = false;
                    reasons.push(format!("不支持的只读数据视图：{dv}"));
                }
            }
        }
    }
    if let Some(assets) = manifest.get("static_assets").and_then(|v| v.as_array()) {
        for a in assets {
            if let Some(mt) = a.get("media_type").and_then(|v| v.as_str()) {
                if !SUPPORTED_MEDIA_TYPES.contains(&mt) {
                    component_ok = false;
                    reasons.push(format!("不支持的静态资源 MIME 类型：{mt}"));
                }
            }
        }
    }

    let req_clis: Vec<String> = manifest
        .pointer("/compatibility/requires_clis")
        .or_else(|| compat.get("clis"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|c| c.as_str().map(|s| s.to_ascii_lowercase()))
                .collect()
        })
        .unwrap_or_default();

    let (cli_ok, cli_applicability) = if req_clis.is_empty() && deps.is_empty() {
        (true, "通用/不适用".to_string())
    } else if req_clis.is_empty() {
        (true, "通用/不适用（依依赖单独检查）".to_string())
    } else {
        let avail: Vec<&'static str> = available_clis
            .iter()
            .map(|c| match c {
                rj_agent_adapter::CliEngine::Hermes => "hermes",
                rj_agent_adapter::CliEngine::OpenCode => "opencode",
                rj_agent_adapter::CliEngine::Codex => "codex",
            })
            .collect();
        let ok = avail.iter().any(|a| req_clis.iter().any(|x| x == a));
        if !ok {
            reasons.push(format!(
                "CLI 依赖不兼容：当前可用 {}，插件声明需要 {}",
                avail.join(", "),
                req_clis.join(", ")
            ));
        }
        (ok, req_clis.join(", "))
    };

    let req_model_caps: Vec<String> = manifest
        .pointer("/compatibility/requires_model_capabilities")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let (model_ok, model_applicability) = if req_model_caps.is_empty() && deps.is_empty() {
        (true, "通用/不适用".to_string())
    } else if req_model_caps.is_empty() {
        (true, "通用/不适用（依依赖单独检查）".to_string())
    } else {
        let req_vision = req_model_caps.iter().any(|s| s == "vision");
        let req_reasoning = req_model_caps.iter().any(|s| s == "reasoning");
        let ok = catalog.iter().any(|m| {
            m.available
                && !m.emergency_disabled
                && (!req_vision || m.supports_vision)
                && (!req_reasoning || m.supports_reasoning)
        });
        if !ok {
            reasons.push("模型能力不满足插件依赖声明".to_string());
        }
        (ok, req_model_caps.join(", "))
    };

    let all_ok = platform_ok && cli_ok && model_ok && component_ok;
    (
        CompatibilityReport {
            compatible: all_ok,
            platform_ok,
            cli_ok,
            model_ok,
            current_platform: current_plat,
            reasons: reasons.clone(),
        },
        PluginCompatibilityView {
            compatible: all_ok,
            host_version: HOST_APP_VERSION.to_string(),
            declaration_format_version: decl_ver,
            platform_ok,
            cli_ok,
            cli_applicability,
            model_ok,
            model_applicability,
            component_ok,
            reasons,
        },
    )
}

fn load_verified_static_asset(
    manifest: &Value,
    install_dir: &Path,
    asset_id: &str,
) -> Option<PluginStaticImageAsset> {
    let assets = manifest.get("static_assets")?.as_array()?;
    let asset = assets
        .iter()
        .find(|a| a.get("id").and_then(|v| v.as_str()) == Some(asset_id))?;
    let media_type = asset.get("media_type")?.as_str()?;
    if !matches!(media_type, "image/png" | "image/jpeg" | "image/webp") {
        return None;
    }
    let rel_path = asset.get("path")?.as_str()?;
    let expected_sha = asset.get("sha256")?.as_str()?;
    let safe_rel = crate::market::validate_safe_archive_relpath(rel_path).ok()?;
    let full_path = install_dir.join(safe_rel);
    let bytes = fs::read(full_path).ok()?;
    if crate::market::sha256_hex(&bytes) != expected_sha {
        return None;
    }
    let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
    Some(PluginStaticImageAsset {
        asset_id: asset_id.to_string(),
        media_type: media_type.to_string(),
        data_url: format!("data:{media_type};base64,{b64}"),
    })
}

fn build_readonly_data_view(
    view_id: &str,
    declared_views: &BTreeSet<String>,
    include_body_views: &BTreeSet<String>,
    granted_permissions: &BTreeSet<String>,
    ctx: &ProjectReadonlyViewContext,
    has_live_knowledge_auth: bool,
) -> PluginDataViewTable {
    if !declared_views.contains(view_id) {
        return PluginDataViewTable {
            view_id: view_id.to_string(),
            columns: vec![],
            rows: vec![],
            notice: Some("未在权限清单中声明此只读数据视图，拒绝读取（P4）".to_string()),
        };
    }

    match view_id {
        "project_summary" => PluginDataViewTable {
            view_id: view_id.to_string(),
            columns: vec![
                "项目 ID".into(),
                "项目名称".into(),
                "外网策略".into(),
                "能力项数".into(),
            ],
            rows: vec![vec![
                ctx.project_id.clone(),
                ctx.project_name.clone(),
                if ctx.external_network_enabled {
                    "已允许".into()
                } else {
                    "已关闭".into()
                },
                ctx.capabilities.len().to_string(),
            ]],
            notice: Some("仅当前账号当前项目的只读元数据视图".into()),
        },
        "task_status_list" => {
            let allow_body = include_body_views.contains("task_status_list")
                && granted_permissions.contains("readonly_view_body:task_status_list");
            let mut columns = vec![
                "任务 ID".into(),
                "标题".into(),
                "模式".into(),
                "状态".into(),
                "更新时间".into(),
            ];
            if allow_body {
                columns.push("摘要".into());
            }
            let rows = ctx
                .task_summaries
                .iter()
                .map(|t| {
                    let mut r = vec![
                        t.task_id.clone(),
                        t.title.clone(),
                        t.mode.clone(),
                        t.status.clone(),
                        t.updated_at.clone(),
                    ];
                    if allow_body {
                        r.push(t.body_excerpt.clone().unwrap_or_default());
                    }
                    r
                })
                .collect();
            PluginDataViewTable {
                view_id: view_id.to_string(),
                columns,
                rows,
                notice: Some(if allow_body {
                    "已获逐项正文授权的只读任务视图".into()
                } else {
                    "默认仅展示任务元数据与状态（未含正文，P4）".into()
                }),
            }
        }
        "artifact_metadata_list" => {
            let allow_body = include_body_views.contains("artifact_metadata_list")
                && granted_permissions.contains("readonly_view_body:artifact_metadata_list");
            let mut columns = vec![
                "成果 ID".into(),
                "标题".into(),
                "类别".into(),
                "状态".into(),
                "更新时间".into(),
            ];
            if allow_body {
                columns.push("摘要".into());
            }
            let rows = ctx
                .artifact_summaries
                .iter()
                .map(|a| {
                    let mut r = vec![
                        a.artifact_id.clone(),
                        a.title.clone(),
                        a.kind.clone(),
                        a.status.clone(),
                        a.updated_at.clone(),
                    ];
                    if allow_body {
                        r.push(a.body_excerpt.clone().unwrap_or_default());
                    }
                    r
                })
                .collect();
            PluginDataViewTable {
                view_id: view_id.to_string(),
                columns,
                rows,
                notice: Some(if allow_body {
                    "已获逐项正文授权的只读成果视图".into()
                } else {
                    "默认仅展示成果元数据与状态（未含正文，P4）".into()
                }),
            }
        }
        "knowledge_overview_summary" => {
            if !has_live_knowledge_auth
                || !ctx
                    .capabilities
                    .iter()
                    .any(|c| c == "knowledge.read" || c == "knowledge.search")
            {
                return PluginDataViewTable {
                    view_id: view_id.to_string(),
                    columns: vec!["状态".into(), "说明".into()],
                    rows: vec![vec![
                        "不可用".into(),
                        "知识概览仍受 01 §7 实时授权与配额约束，失联或无权限时不提供".into(),
                    ]],
                    notice: Some("知识读取权限与服务端实时授权实时复核（P4）".into()),
                };
            }
            let ov = ctx
                .knowledge_overview
                .clone()
                .unwrap_or(KnowledgeOverviewSummary {
                    knowledge_count: 0,
                    controlled_link_count: 0,
                    daily_quota_remaining: None,
                    note: "仅汇总计数（不绕过 01 §7 快照与 30 天覆盖账本）".into(),
                });
            PluginDataViewTable {
                view_id: view_id.to_string(),
                columns: vec![
                    "知识条目计数".into(),
                    "受控链接计数".into(),
                    "剩余日配额".into(),
                    "说明".into(),
                ],
                rows: vec![vec![
                    ov.knowledge_count.to_string(),
                    ov.controlled_link_count.to_string(),
                    ov.daily_quota_remaining
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "按云端策略".into()),
                    ov.note,
                ]],
                notice: Some("遵循 01 §7 授权与配额限制".into()),
            }
        }
        _ => PluginDataViewTable {
            view_id: view_id.to_string(),
            columns: vec![],
            rows: vec![],
            notice: Some("未定义的数据视图".into()),
        },
    }
}

/// Evaluates P1-P8 runtime state and renders a safe declarative panel (or paused/blocked view).
#[allow(clippy::too_many_arguments)]
pub fn render_declarative_plugin_panel(
    manifest: &Value,
    install_dir: &Path,
    extension_id: &str,
    extension_version_id: &str,
    name: &str,
    version: &str,
    origin: &str,
    is_local_unmanaged: bool,
    binding: Option<&ProjectExtensionBinding>,
    session_verified_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    revoked_version_ids: &BTreeSet<String>,
    scope_revoked_version_ids: &BTreeSet<String>,
    dependencies: &[MarketDependencyRef],
    available_clis: &[rj_agent_adapter::CliEngine],
    catalog: &[rj_roles::ModelCatalogEntry],
    ctx: &ProjectReadonlyViewContext,
    has_live_knowledge_auth: bool,
) -> DeclarativePluginPanelView {
    let validation = validate_declarative_plugin_bytes(manifest, None);
    let (_, compat_view) = evaluate_plugin_compatibility(
        &json!({}),
        manifest,
        dependencies,
        available_clis,
        catalog,
        None,
    );

    let title = manifest
        .pointer("/layout/title")
        .and_then(|v| v.as_str())
        .unwrap_or(name)
        .to_string();
    let placement = manifest
        .pointer("/layout/placement")
        .and_then(|v| v.as_str())
        .unwrap_or("sidebar_panel")
        .to_string();

    let mut paused_reason: Option<String> = None;
    if !validation.is_empty() {
        paused_reason = Some(format!(
            "声明式契约校验未通过（P5/P7）：{}",
            validation[0].message
        ));
    } else if !compat_view.compatible {
        paused_reason = Some(format!(
            "插件与当前宿主不兼容：{}",
            compat_view.reasons.join("；")
        ));
    } else if !is_local_unmanaged {
        if revoked_version_ids.contains(extension_version_id) {
            paused_reason = Some("插件版本已被安全撤销，已立即停止展示与数据供应（P6）".into());
        } else if scope_revoked_version_ids.contains(extension_version_id) {
            paused_reason = Some("当前账号/项目已失去该插件的可见范围授权（P6）".into());
        } else if dependencies
            .iter()
            .any(|d| revoked_version_ids.contains(&d.extension_version_id))
        {
            paused_reason = Some("插件必需依赖已被安全撤销，插件已同步停用（P6）".into());
        } else if dependencies
            .iter()
            .any(|d| scope_revoked_version_ids.contains(&d.extension_version_id))
        {
            paused_reason = Some("插件必需依赖可见范围已缩小，插件已同步停用（P6）".into());
        } else if binding.is_none_or(|b| !b.enabled) {
            paused_reason = Some("当前项目未启用该插件绑定（P4/P6）".into());
        } else if let Some(verified_at) = session_verified_at {
            let age = (now - verified_at).num_seconds();
            if age > PLUGIN_ACTIVATION_MAX_OFFLINE_SECS {
                paused_reason = Some(format!(
                    "插件启用绑定失联已超过 {PLUGIN_ACTIVATION_MAX_OFFLINE_SECS} 秒（已过 {age} 秒），已停止展示与数据供应，请联网重新核验（P6）"
                ));
            }
        } else {
            paused_reason = Some(
                "应用重启或新会话尚未完成在线核验，按 P6 规则当前视同已过期，请联网核验后恢复展示"
                    .into(),
            );
        }
    }

    let expires_in_seconds = if is_local_unmanaged || paused_reason.is_some() {
        None
    } else {
        session_verified_at
            .map(|v| (PLUGIN_ACTIVATION_MAX_OFFLINE_SECS - (now - v).num_seconds()).max(0))
    };
    let last_verified_at_str = session_verified_at.map(|v| v.to_rfc3339());

    if paused_reason.is_some() {
        return DeclarativePluginPanelView {
            extension_id: extension_id.to_string(),
            extension_version_id: extension_version_id.to_string(),
            name: name.to_string(),
            version: version.to_string(),
            origin: origin.to_string(),
            title,
            placement,
            active: false,
            paused_reason,
            last_verified_at: last_verified_at_str,
            expires_in_seconds: Some(0),
            isolation_note:
                "纯声明式沙箱：无子进程、无工具注册、不进入 CLI/模型上下文（05 §2 P1-P8）".into(),
            compatibility: compat_view,
            theme: None,
            sections: vec![],
            markdown_docs: vec![],
        };
    }

    let theme = manifest.get("theme").and_then(|t| {
        t.as_object().map(|tobj| PluginThemeTokens {
            accent_color: tobj
                .get("accent_color")
                .and_then(|v| v.as_str())
                .map(str::to_string),
            badge_color: tobj
                .get("badge_color")
                .and_then(|v| v.as_str())
                .map(str::to_string),
            surface_tone: tobj
                .get("surface_tone")
                .and_then(|v| v.as_str())
                .map(str::to_string),
            density: tobj
                .get("density")
                .and_then(|v| v.as_str())
                .map(str::to_string),
        })
    });

    let declared_views: BTreeSet<String> = manifest
        .pointer("/permissions/readonly_data_views")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let include_body_views: BTreeSet<String> = manifest
        .pointer("/permissions/include_body_views")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let granted_perms: BTreeSet<String> = binding
        .map(|b| b.granted_permissions.iter().cloned().collect())
        .unwrap_or_default();

    let mut sections = Vec::new();
    if let Some(raw_sections) = manifest
        .pointer("/layout/sections")
        .and_then(|v| v.as_array())
    {
        for sec in raw_sections {
            let Some(sobj) = sec.as_object() else {
                continue;
            };
            let id = sobj
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let component_type = sobj
                .get("component_type")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let sec_title = sobj
                .get("title")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let props = sobj.get("props").and_then(|v| v.as_object());
            let data_view = sobj.get("data_view").and_then(|v| v.as_str()).map(|dv| {
                build_readonly_data_view(
                    dv,
                    &declared_views,
                    &include_body_views,
                    &granted_perms,
                    ctx,
                    has_live_knowledge_auth,
                )
            });
            let image = sobj
                .get("asset_id")
                .and_then(|v| v.as_str())
                .and_then(|aid| load_verified_static_asset(manifest, install_dir, aid));
            let items = props
                .and_then(|p| p.get("items"))
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|it| {
                            Some(PluginKeyValueItem {
                                label: it.get("label")?.as_str()?.to_string(),
                                value: it.get("value")?.as_str()?.to_string(),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            let columns = props
                .and_then(|p| p.get("columns"))
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|c| c.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();

            sections.push(PluginRenderSection {
                id,
                component_type,
                title: sec_title,
                text: props
                    .and_then(|p| p.get("text"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                level: props.and_then(|p| p.get("level")).and_then(|v| v.as_u64()),
                badge_label: props
                    .and_then(|p| p.get("badge_label"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                badge_tone: props
                    .and_then(|p| p.get("badge_tone"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                items,
                columns,
                data_view,
                image,
                alt: props
                    .and_then(|p| p.get("alt"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                max_width_px: props
                    .and_then(|p| p.get("max_width_px"))
                    .and_then(|v| v.as_u64()),
            });
        }
    }

    let markdown_docs = manifest
        .get("markdown_docs")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|d| {
                    Some(PluginMarkdownDocView {
                        id: d.get("id")?.as_str()?.to_string(),
                        title: d.get("title")?.as_str()?.to_string(),
                        content: d.get("content")?.as_str()?.to_string(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    DeclarativePluginPanelView {
        extension_id: extension_id.to_string(),
        extension_version_id: extension_version_id.to_string(),
        name: name.to_string(),
        version: version.to_string(),
        origin: origin.to_string(),
        title,
        placement,
        active: true,
        paused_reason: None,
        last_verified_at: last_verified_at_str,
        expires_in_seconds,
        isolation_note: "纯声明式沙箱：无子进程、无工具注册、不进入 CLI/模型上下文（05 §2 P1-P8）"
            .into(),
        compatibility: compat_view,
        theme,
        sections,
        markdown_docs,
    }
}

/// Validates and loads a local unmanaged declarative plugin directory (`origin=local`)
/// without entering CLI/model contexts or registering tools (`P1-P8`).
pub fn load_local_declarative_plugin_preview(
    source_dir: &Path,
    available_clis: &[rj_agent_adapter::CliEngine],
    catalog: &[rj_roles::ModelCatalogEntry],
    ctx: &ProjectReadonlyViewContext,
    has_live_knowledge_auth: bool,
) -> Result<DeclarativePluginPanelView, String> {
    let manifest_path = source_dir.join("manifest.json");
    let raw = fs::read_to_string(&manifest_path).map_err(|e| {
        format!(
            "读取本地插件 manifest.json 失败（{}）：{e}",
            manifest_path.display()
        )
    })?;
    let manifest: Value =
        serde_json::from_str(&raw).map_err(|e| format!("解析本地插件 manifest.json 失败：{e}"))?;
    let findings = validate_declarative_plugin_bytes(&manifest, None);
    if !findings.is_empty() {
        return Err(format!(
            "本地插件声明式校验未通过（P5/P7）：{}",
            findings
                .iter()
                .map(|f| f.message.as_str())
                .collect::<Vec<_>>()
                .join("；")
        ));
    }
    // Enforce disk asset whitelist in local directory too (no forbidden script/html/executable files).
    let schema = load_plugin_schema()?;
    let allowed_exts = schema_string_list(schema, "x-allowed-asset-extensions");
    let forbidden_exts = schema_string_list(schema, "x-forbidden-archive-extensions");
    let mut stack = vec![source_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
            if meta.file_type().is_symlink() {
                return Err(format!("本地插件目录禁止包含符号链接：{}", path.display()));
            }
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let rel = path
                .strip_prefix(source_dir)
                .map_err(|e| e.to_string())?
                .to_string_lossy()
                .replace('\\', "/");
            let low = rel.to_ascii_lowercase();
            if forbidden_exts.iter().any(|e| low.ends_with(e)) {
                return Err(format!("本地插件目录禁止可执行或主动文件：{rel}（P5）"));
            }
            let allowed = matches!(low.as_str(), "manifest.json" | "rj-manifest.json")
                || allowed_exts.iter().any(|e| low.ends_with(e));
            if !allowed {
                return Err(format!("本地插件目录包含非白名单文件：{rel}（P7）"));
            }
            let bytes = fs::read(&path).map_err(|e| e.to_string())?;
            if has_executable_magic(&bytes) {
                return Err(format!(
                    "本地插件文件含可执行二进制/shebang 头：{rel}（P5）"
                ));
            }
        }
    }

    let ext_id = manifest
        .get("extension_id")
        .and_then(|v| v.as_str())
        .unwrap_or("local-plugin");
    let name = manifest
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or(ext_id);
    let version = manifest
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("0.0.0");

    Ok(render_declarative_plugin_panel(
        &manifest,
        source_dir,
        ext_id,
        &format!("local-{ext_id}-{version}"),
        name,
        version,
        "local",
        true,
        None,
        None,
        Utc::now(),
        &BTreeSet::new(),
        &BTreeSet::new(),
        &[],
        available_clis,
        catalog,
        ctx,
        has_live_knowledge_auth,
    ))
}

#[allow(dead_code)]
fn _unused_placeholder(_: &BTreeMap<String, String>) {}
