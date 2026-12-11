use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

static BUNDLE_TREE_HASH_COUNT: AtomicUsize = AtomicUsize::new(0);

pub fn bundle_tree_hash_call_count() -> usize {
    BUNDLE_TREE_HASH_COUNT.load(Ordering::SeqCst)
}

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::snapshot::sha256_file;
use crate::UpdateError;

pub const TARGET_MACOS_ARM64: &str = "macos-arm64";
pub const TARGET_MACOS_X86_64: &str = "macos-x86_64";
pub const TARGET_WINDOWS_X64: &str = "windows-x64";

pub const ALL_SUPPORTED_TARGETS: [&str; 3] =
    [TARGET_MACOS_ARM64, TARGET_MACOS_X86_64, TARGET_WINDOWS_X64];

pub const BUNDLE_INTEGRITY_FILENAME: &str = ".rj-bundle-integrity.json";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VerifyMode {
    FileSha256,
    BundleTree,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlatformComponentSpec {
    pub version: String,
    pub source_url: String,
    pub sha256: String,
    pub license: String,
    pub install_path: String,
    pub entrypoint: String,
    pub verify_mode: VerifyMode,
    #[serde(default)]
    pub wrapper_source_url: Option<String>,
    #[serde(default)]
    pub wrapper_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeComponentSpec {
    pub id: String,
    pub display_name: String,
    #[serde(default = "default_true")]
    pub required: bool,
    pub targets: BTreeMap<String, PlatformComponentSpec>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeManifest {
    pub schema_version: u32,
    pub manifest_version: String,
    pub generated_at: String,
    pub components: Vec<RuntimeComponentSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BundleIntegrityRecord {
    pub component_id: String,
    pub target: String,
    pub version: String,
    pub source_archive_sha256: String,
    pub entrypoint_relpath: String,
    pub entrypoint_sha256: String,
    pub tree_sha256: String,
    pub files: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedComponentSnapshot {
    pub component_id: String,
    pub entrypoint_sha256: String,
    pub integrity_record_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComponentCheckStatus {
    pub component_id: String,
    pub display_name: String,
    pub version: String,
    pub license: String,
    pub install_path: String,
    pub entrypoint: String,
    pub expected_sha256: String,
    pub actual_sha256: Option<String>,
    pub exists: bool,
    pub sha256_verified: bool,
    pub status: String,
    pub detail: String,
    #[serde(skip)]
    pub verified_entrypoint_sha256: Option<String>,
    #[serde(skip)]
    pub verified_integrity_record_sha256: Option<String>,
}

fn default_check_state_completed() -> String {
    "completed".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeSelfCheckReport {
    pub target: String,
    pub runtime_root: Option<String>,
    pub manifest_version: String,
    #[serde(default = "default_check_state_completed")]
    pub check_state: String,
    pub overall_ok: bool,
    pub missing_count: usize,
    pub failed_count: usize,
    pub summary: String,
    pub components: Vec<ComponentCheckStatus>,
}

impl RuntimeSelfCheckReport {
    pub fn checking(
        target: String,
        runtime_root: Option<String>,
        manifest_version: String,
    ) -> Self {
        Self {
            target,
            runtime_root,
            manifest_version,
            check_state: "checking".to_string(),
            overall_ok: false,
            missing_count: 0,
            failed_count: 0,
            summary: "随包运行时自检检查中，请稍候...".to_string(),
            components: Vec::new(),
        }
    }
}

pub fn host_target_id() -> String {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => TARGET_MACOS_ARM64.to_string(),
        ("macos", "x86_64") => TARGET_MACOS_X86_64.to_string(),
        ("windows", "x86_64") => TARGET_WINDOWS_X64.to_string(),
        (os, arch) => format!("{os}-{arch}"),
    }
}

pub fn validate_relative_subpath(rel: &str) -> Result<PathBuf, UpdateError> {
    if rel.trim().is_empty() {
        return Err(UpdateError::ManifestInvalid(
            "relative path must not be empty".into(),
        ));
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err(UpdateError::ManifestInvalid(format!(
            "manifest path '{rel}' must be relative"
        )));
    }
    for comp in p.components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(UpdateError::ManifestInvalid(format!(
                    "manifest path '{rel}' contains disallowed traversal"
                )));
            }
            Component::CurDir | Component::Normal(_) => {}
        }
    }
    Ok(p.to_path_buf())
}

impl RuntimeManifest {
    pub fn from_json_str(raw: &str) -> Result<Self, UpdateError> {
        let parsed: Self = serde_json::from_str(raw)
            .map_err(|e| UpdateError::ManifestInvalid(format!("parse runtime manifest: {e}")))?;
        parsed.validate_schema()?;
        Ok(parsed)
    }

    pub fn from_file(path: &Path) -> Result<Self, UpdateError> {
        let raw = fs::read_to_string(path).map_err(|e| UpdateError::Io {
            path: path.display().to_string(),
            message: e.to_string(),
        })?;
        Self::from_json_str(&raw)
    }

    pub fn validate_schema(&self) -> Result<(), UpdateError> {
        if self.schema_version != 1 {
            return Err(UpdateError::ManifestInvalid(format!(
                "unsupported runtime manifest schema_version {}",
                self.schema_version
            )));
        }
        if self.components.is_empty() {
            return Err(UpdateError::ManifestInvalid(
                "runtime manifest must list at least one component".into(),
            ));
        }
        for comp in &self.components {
            if comp.id.trim().is_empty() {
                return Err(UpdateError::ManifestInvalid(
                    "component id must not be empty".into(),
                ));
            }
            for target in ALL_SUPPORTED_TARGETS {
                let spec = comp.targets.get(target).ok_or_else(|| {
                    UpdateError::ManifestInvalid(format!(
                        "component '{}' missing target '{target}'",
                        comp.id
                    ))
                })?;
                if spec.version.trim().is_empty()
                    || spec.source_url.trim().is_empty()
                    || spec.license.trim().is_empty()
                {
                    return Err(UpdateError::ManifestInvalid(format!(
                        "component '{}' target '{target}' has empty required metadata",
                        comp.id
                    )));
                }
                if !is_valid_sha256_hex(&spec.sha256) {
                    return Err(UpdateError::ManifestInvalid(format!(
                        "component '{}' target '{target}' has invalid sha256 '{}'",
                        comp.id, spec.sha256
                    )));
                }
                if let Some(ws) = &spec.wrapper_sha256 {
                    if !is_valid_sha256_hex(ws) {
                        return Err(UpdateError::ManifestInvalid(format!(
                            "component '{}' target '{target}' has invalid wrapper_sha256 '{ws}'",
                            comp.id
                        )));
                    }
                }
                validate_relative_subpath(&spec.install_path)?;
                validate_relative_subpath(&spec.entrypoint)?;
            }
        }
        Ok(())
    }

    pub fn spec_for(&self, component_id: &str, target: &str) -> Option<&PlatformComponentSpec> {
        self.components
            .iter()
            .find(|c| c.id == component_id)
            .and_then(|c| c.targets.get(target))
    }
}

pub fn default_embedded_runtime_manifest() -> Result<RuntimeManifest, UpdateError> {
    RuntimeManifest::from_json_str(include_str!("../../../contracts/runtime-manifest.json"))
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn compute_tree_sha256(files: &BTreeMap<String, String>) -> String {
    let mut hasher = Sha256::new();
    for (rel, sha) in files {
        hasher.update(rel.as_bytes());
        hasher.update(b":");
        hasher.update(sha.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

struct VerifyOutcome {
    exists: bool,
    sha_ok: bool,
    actual_sha: Option<String>,
    status: String,
    detail: String,
    verified_entrypoint_sha256: Option<String>,
    verified_integrity_record_sha256: Option<String>,
}

impl VerifyOutcome {
    fn fail(exists: bool, actual_sha: Option<String>, status: &str, detail: String) -> Self {
        Self {
            exists,
            sha_ok: false,
            actual_sha,
            status: status.to_string(),
            detail,
            verified_entrypoint_sha256: None,
            verified_integrity_record_sha256: None,
        }
    }
}

fn verify_bundle_tree(
    comp: &RuntimeComponentSpec,
    spec: &PlatformComponentSpec,
    target: &str,
    install_abs: &Path,
    entrypoint_abs: &Path,
) -> VerifyOutcome {
    if !entrypoint_abs.exists() {
        return VerifyOutcome::fail(
            false,
            None,
            "missing",
            format!(
                "未找到随包组件 '{}' 的入口文件：{}",
                comp.id,
                entrypoint_abs.display()
            ),
        );
    }

    let integrity_path = install_abs.join(BUNDLE_INTEGRITY_FILENAME);
    if !integrity_path.is_file() {
        let ep_sha = sha256_file(entrypoint_abs).ok();
        return VerifyOutcome::fail(
            true,
            ep_sha,
            "integrity_manifest_missing",
            format!(
                "组件 '{}' 缺少完整性清单 {}",
                comp.id,
                integrity_path.display()
            ),
        );
    }

    let raw = match fs::read_to_string(&integrity_path) {
        Ok(r) => r,
        Err(e) => {
            return VerifyOutcome::fail(
                true,
                None,
                "integrity_corrupted",
                format!("无法读取完整性清单 '{}': {e}", integrity_path.display()),
            );
        }
    };
    let integrity_record_sha256 = hex::encode(Sha256::digest(raw.as_bytes()));
    let rec: BundleIntegrityRecord = match serde_json::from_str(&raw) {
        Ok(r) => r,
        Err(e) => {
            return VerifyOutcome::fail(
                true,
                None,
                "integrity_corrupted",
                format!("完整性清单 JSON 解析失败: {e}"),
            );
        }
    };

    if rec.component_id != comp.id || rec.target != target || rec.version != spec.version {
        return VerifyOutcome::fail(
            true,
            Some(rec.tree_sha256),
            "sha256_mismatch",
            format!(
                "完整性清单元数据不匹配（manifest={}/{}@{}, bundle={}/{}@{}）",
                comp.id, target, spec.version, rec.component_id, rec.target, rec.version
            ),
        );
    }
    if rec.source_archive_sha256 != spec.sha256 {
        return VerifyOutcome::fail(
            true,
            Some(rec.source_archive_sha256),
            "sha256_mismatch",
            format!(
                "组件 '{}' 归档 SHA-256 与清单不一致（期望 {}）",
                comp.id, spec.sha256
            ),
        );
    }

    let actual_ep_sha = match sha256_file(entrypoint_abs) {
        Ok(s) => s,
        Err(e) => {
            return VerifyOutcome::fail(
                true,
                None,
                "integrity_corrupted",
                format!("计算入口文件 SHA-256 失败: {e}"),
            );
        }
    };
    if actual_ep_sha != rec.entrypoint_sha256 {
        return VerifyOutcome::fail(
            true,
            Some(actual_ep_sha),
            "sha256_mismatch",
            format!(
                "组件 '{}' 入口文件 SHA-256 校验失败（预期 {}）",
                comp.id, rec.entrypoint_sha256
            ),
        );
    }

    if rec.files.is_empty() {
        return VerifyOutcome::fail(
            true,
            None,
            "integrity_corrupted",
            format!("组件 '{}' 完整性文件列表为空", comp.id),
        );
    }

    BUNDLE_TREE_HASH_COUNT.fetch_add(1, Ordering::SeqCst);

    for (rel, expected) in &rec.files {
        let Ok(sub) = validate_relative_subpath(rel) else {
            return VerifyOutcome::fail(
                true,
                None,
                "integrity_corrupted",
                format!("组件 '{}' 完整性列表包含非法路径 '{rel}'", comp.id),
            );
        };
        let fp = install_abs.join(sub);
        if !fp.is_file() {
            return VerifyOutcome::fail(
                true,
                None,
                "missing",
                format!("组件 '{}' 缺失受管文件 '{}'", comp.id, fp.display()),
            );
        }
        let actual = match sha256_file(&fp) {
            Ok(s) => s,
            Err(e) => {
                return VerifyOutcome::fail(
                    true,
                    None,
                    "integrity_corrupted",
                    format!("读取 '{}' 失败: {e}", fp.display()),
                );
            }
        };
        if &actual != expected {
            return VerifyOutcome::fail(
                true,
                Some(actual),
                "sha256_mismatch",
                format!("组件 '{}' 文件 '{rel}' SHA-256 不匹配", comp.id),
            );
        }
    }

    let recomputed_tree = compute_tree_sha256(&rec.files);
    if recomputed_tree != rec.tree_sha256 {
        return VerifyOutcome::fail(
            true,
            Some(recomputed_tree),
            "sha256_mismatch",
            format!("组件 '{}' 目录树 SHA-256 不匹配", comp.id),
        );
    }

    // P2-105: Traverse `install_abs` on disk and fail if ANY regular file exists outside `rec.files`.
    // Note on trust root: `.rj-bundle-integrity.json` catches accidental corruption and unindexed
    // extra files (e.g. `.pth` / `sitecustomize.py`); OS-level tamper resistance relies on macOS
    // outer `.app` CodeSignature (`_CodeSignature/CodeResources`) sealing `Resources/runtime/**`,
    // and on Windows Authenticode signing of PE binaries (non-PE scripts/manifests without a signed
    // catalog remain a documented local-write limitation).
    let mut stack = vec![install_abs.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) => {
                return VerifyOutcome::fail(
                    true,
                    None,
                    "integrity_corrupted",
                    format!("遍历组件 '{}' 目录 '{}' 失败: {e}", comp.id, dir.display()),
                );
            }
        };
        for entry_res in entries {
            let entry = match entry_res {
                Ok(en) => en,
                Err(e) => {
                    return VerifyOutcome::fail(
                        true,
                        None,
                        "integrity_corrupted",
                        format!("读取组件 '{}' 目录项失败: {e}", comp.id),
                    );
                }
            };
            let path = entry.path();
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) => {
                    return VerifyOutcome::fail(
                        true,
                        None,
                        "integrity_corrupted",
                        format!("读取 '{}' 元数据失败: {e}", path.display()),
                    );
                }
            };
            let ftype = meta.file_type();
            if ftype.is_symlink() {
                continue;
            }
            if ftype.is_dir() {
                stack.push(path);
                continue;
            }
            if ftype.is_file() {
                if path.file_name().and_then(|n| n.to_str()) == Some(BUNDLE_INTEGRITY_FILENAME) {
                    continue;
                }
                let Ok(rel_path) = path.strip_prefix(install_abs) else {
                    continue;
                };
                let rel_norm = rel_path
                    .components()
                    .filter_map(|c| match c {
                        Component::Normal(s) => s.to_str(),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join("/");
                if !rec.files.contains_key(&rel_norm) {
                    return VerifyOutcome::fail(
                        true,
                        None,
                        "unexpected_extra_file",
                        format!(
                            "组件 '{}' 发现完整性清单之外的未受管文件 '{}'",
                            comp.id, rel_norm
                        ),
                    );
                }
            }
        }
    }

    VerifyOutcome {
        exists: true,
        sha_ok: true,
        actual_sha: Some(rec.source_archive_sha256),
        status: "ok".to_string(),
        detail: format!(
            "已就绪（{} v{}，{} 个文件 SHA-256 校验通过）",
            comp.display_name,
            spec.version,
            rec.files.len()
        ),
        verified_entrypoint_sha256: Some(actual_ep_sha),
        verified_integrity_record_sha256: Some(integrity_record_sha256),
    }
}

/// Evaluates integrity of a single component in `RuntimeManifest` for `target`.
fn verify_single_component(
    comp: &RuntimeComponentSpec,
    runtime_root: Option<&Path>,
    target: &str,
) -> ComponentCheckStatus {
    let root_exists = runtime_root.is_some_and(Path::is_dir);
    let Some(spec) = comp.targets.get(target) else {
        return ComponentCheckStatus {
            component_id: comp.id.clone(),
            display_name: comp.display_name.clone(),
            version: String::new(),
            license: String::new(),
            install_path: String::new(),
            entrypoint: String::new(),
            expected_sha256: String::new(),
            actual_sha256: None,
            exists: false,
            sha256_verified: false,
            status: "unsupported_platform".to_string(),
            detail: format!("清单未声明目标平台 '{target}'"),
            verified_entrypoint_sha256: None,
            verified_integrity_record_sha256: None,
        };
    };

    if !root_exists {
        return ComponentCheckStatus {
            component_id: comp.id.clone(),
            display_name: comp.display_name.clone(),
            version: spec.version.clone(),
            license: spec.license.clone(),
            install_path: spec.install_path.clone(),
            entrypoint: spec.entrypoint.clone(),
            expected_sha256: spec.sha256.clone(),
            actual_sha256: None,
            exists: false,
            sha256_verified: false,
            status: "missing".to_string(),
            detail: match runtime_root {
                Some(r) => format!("随包运行时根目录不存在：{}", r.display()),
                None => "未配置或未发现随包运行时根目录（禁止回退到系统 PATH）".to_string(),
            },
            verified_entrypoint_sha256: None,
            verified_integrity_record_sha256: None,
        };
    }

    let root = runtime_root.expect("checked root_exists");
    let (install_sub, ep_sub) = match (
        validate_relative_subpath(&spec.install_path),
        validate_relative_subpath(&spec.entrypoint),
    ) {
        (Ok(i), Ok(e)) => (i, e),
        (Err(err), _) | (_, Err(err)) => {
            return ComponentCheckStatus {
                component_id: comp.id.clone(),
                display_name: comp.display_name.clone(),
                version: spec.version.clone(),
                license: spec.license.clone(),
                install_path: spec.install_path.clone(),
                entrypoint: spec.entrypoint.clone(),
                expected_sha256: spec.sha256.clone(),
                actual_sha256: None,
                exists: false,
                sha256_verified: false,
                status: "integrity_corrupted".to_string(),
                detail: err.to_string(),
                verified_entrypoint_sha256: None,
                verified_integrity_record_sha256: None,
            };
        }
    };

    let install_abs = root.join(install_sub);
    let entrypoint_abs = root.join(ep_sub);

    let outcome = match spec.verify_mode {
        VerifyMode::FileSha256 => {
            if !entrypoint_abs.is_file() {
                VerifyOutcome::fail(
                    false,
                    None,
                    "missing",
                    format!(
                        "未找到随包组件 '{}' 文件：{}",
                        comp.id,
                        entrypoint_abs.display()
                    ),
                )
            } else {
                match sha256_file(&entrypoint_abs) {
                    Ok(actual) if actual == spec.sha256 => VerifyOutcome {
                        exists: true,
                        sha_ok: true,
                        actual_sha: Some(actual.clone()),
                        status: "ok".to_string(),
                        detail: format!(
                            "已就绪（{} v{}，SHA-256 校验通过）",
                            comp.display_name, spec.version
                        ),
                        verified_entrypoint_sha256: Some(actual),
                        verified_integrity_record_sha256: None,
                    },
                    Ok(actual) => VerifyOutcome::fail(
                        true,
                        Some(actual.clone()),
                        "sha256_mismatch",
                        format!(
                            "组件 '{}' SHA-256 校验失败（期望 {}，实际 {actual}）",
                            comp.id, spec.sha256
                        ),
                    ),
                    Err(e) => VerifyOutcome::fail(
                        true,
                        None,
                        "integrity_corrupted",
                        format!("读取 '{}' 失败: {e}", entrypoint_abs.display()),
                    ),
                }
            }
        }
        VerifyMode::BundleTree => {
            verify_bundle_tree(comp, spec, target, &install_abs, &entrypoint_abs)
        }
    };

    ComponentCheckStatus {
        component_id: comp.id.clone(),
        display_name: comp.display_name.clone(),
        version: spec.version.clone(),
        license: spec.license.clone(),
        install_path: spec.install_path.clone(),
        entrypoint: spec.entrypoint.clone(),
        expected_sha256: spec.sha256.clone(),
        actual_sha256: outcome.actual_sha,
        exists: outcome.exists,
        sha256_verified: outcome.sha_ok,
        status: outcome.status,
        detail: outcome.detail,
        verified_entrypoint_sha256: outcome.verified_entrypoint_sha256,
        verified_integrity_record_sha256: outcome.verified_integrity_record_sha256,
    }
}

/// Runs startup self-check over all components in `RuntimeManifest` for `target`.
/// Never inspects global `PATH`.
pub fn verify_bundled_runtime(
    manifest: &RuntimeManifest,
    runtime_root: Option<&Path>,
    target: &str,
) -> RuntimeSelfCheckReport {
    let root_str = runtime_root.map(|p| p.display().to_string());
    let mut statuses = Vec::with_capacity(manifest.components.len());
    let mut missing_count = 0usize;
    let mut failed_count = 0usize;

    for comp in &manifest.components {
        let st = verify_single_component(comp, runtime_root, target);
        if !st.exists {
            missing_count += 1;
        } else if !st.sha256_verified {
            failed_count += 1;
        }
        statuses.push(st);
    }

    let overall_ok = missing_count == 0 && failed_count == 0;
    let summary = if overall_ok {
        format!(
            "随包运行时自检通过（目标 {target}，{} 个组件全部存在且 SHA-256 校验一致）",
            statuses.len()
        )
    } else {
        format!(
            "随包运行时自检未通过（目标 {target}：缺失 {missing_count} 项，校验失败 {failed_count} 项；禁止回退系统 PATH）"
        )
    };

    RuntimeSelfCheckReport {
        target: target.to_string(),
        runtime_root: root_str,
        manifest_version: manifest.manifest_version.clone(),
        check_state: "completed".to_string(),
        overall_ok,
        missing_count,
        failed_count,
        summary,
        components: statuses,
    }
}

/// Fast-path verification of ONLY a component's entrypoint file + `.rj-bundle-integrity.json`
/// digest against the in-memory `VerifiedComponentSnapshot` captured during full startup
/// self-check (without re-hashing the full component directory tree and without trusting newly
/// modified values in `.rj-bundle-integrity.json` on disk; P2-110).
pub fn verify_component_entrypoint_only(
    manifest: &RuntimeManifest,
    runtime_root: Option<&Path>,
    target: &str,
    component_id: &str,
    expected: &VerifiedComponentSnapshot,
) -> Result<PathBuf, String> {
    let Some(comp) = manifest.components.iter().find(|c| c.id == component_id) else {
        return Err(format!("随包组件 '{component_id}' 未在运行时清单中声明"));
    };
    let Some(spec) = comp.targets.get(target) else {
        return Err(format!("清单未声明目标平台 '{target}'"));
    };
    if expected.component_id != comp.id {
        return Err(format!(
            "随包组件 '{}' ({}) 未就绪 [sha256_mismatch]: 内存缓存组件标识不匹配",
            comp.display_name, component_id
        ));
    }
    let Some(root) = runtime_root.filter(|r| r.is_dir()) else {
        return Err(format!(
            "随包组件 '{}' ({}) 未就绪 [missing]: 未配置或未发现随包运行时根目录（禁止回退到系统 PATH）",
            comp.display_name, component_id
        ));
    };
    let install_sub = validate_relative_subpath(&spec.install_path).map_err(|e| e.to_string())?;
    let ep_sub = validate_relative_subpath(&spec.entrypoint).map_err(|e| e.to_string())?;
    let install_abs = root.join(install_sub);
    let ep_abs = root.join(ep_sub);
    if !ep_abs.is_file() {
        return Err(format!(
            "随包组件 '{}' ({}) 未就绪 [missing]: 未找到入口文件 {}",
            comp.display_name,
            component_id,
            ep_abs.display()
        ));
    }

    let actual_ep = sha256_file(&ep_abs).map_err(|e| format!("计算入口文件 SHA-256 失败: {e}"))?;
    if actual_ep != expected.entrypoint_sha256 {
        return Err(format!(
            "随包组件 '{}' ({}) 未就绪 [sha256_mismatch]: 入口文件 SHA-256 与启动自检内存缓存不匹配",
            comp.display_name, component_id
        ));
    }

    match spec.verify_mode {
        VerifyMode::FileSha256 => {
            if actual_ep != spec.sha256 {
                return Err(format!(
                    "随包组件 '{}' ({}) 未就绪 [sha256_mismatch]: SHA-256 校验失败",
                    comp.display_name, component_id
                ));
            }
            Ok(ep_abs)
        }
        VerifyMode::BundleTree => {
            let Some(ref expected_rec_sha) = expected.integrity_record_sha256 else {
                return Err(format!(
                    "随包组件 '{}' ({}) 未就绪 [sha256_mismatch]: 缺少启动自检缓存的完整性清单摘要",
                    comp.display_name, component_id
                ));
            };
            let integrity_path = install_abs.join(BUNDLE_INTEGRITY_FILENAME);
            let actual_rec_sha = sha256_file(&integrity_path).map_err(|e| {
                format!(
                    "随包组件 '{}' ({}) 未就绪 [sha256_mismatch]: 无法计算完整性清单摘要 {}: {e}",
                    comp.display_name,
                    component_id,
                    integrity_path.display()
                )
            })?;
            if actual_rec_sha != *expected_rec_sha {
                return Err(format!(
                    "随包组件 '{}' ({}) 未就绪 [sha256_mismatch]: 完整性清单摘要与启动自检内存缓存不匹配",
                    comp.display_name, component_id
                ));
            }
            Ok(ep_abs)
        }
    }
}

/// Resolves a bundled component entrypoint strictly from `runtime_root` and verifies ONLY the
/// requested component's integrity tree (avoiding hashing unrelated multi-hundred-MB runtimes on
/// every resolution call). Never falls back to global `PATH`.
pub fn resolve_bundled_component(
    manifest: &RuntimeManifest,
    runtime_root: Option<&Path>,
    target: &str,
    component_id: &str,
) -> Result<PathBuf, String> {
    let Some(comp) = manifest.components.iter().find(|c| c.id == component_id) else {
        return Err(format!("随包组件 '{component_id}' 未在运行时清单中声明"));
    };

    let comp_status = verify_single_component(comp, runtime_root, target);
    if comp_status.exists && comp_status.sha256_verified {
        let root = runtime_root.ok_or_else(|| comp_status.detail.clone())?;
        return Ok(root.join(&comp_status.entrypoint));
    }

    Err(format!(
        "随包组件 '{}' ({}) 未就绪 [{}]: {}。自检未通过，禁止回退系统 PATH",
        comp_status.display_name, component_id, comp_status.status, comp_status.detail,
    ))
}

/// Discovers an existing bundled runtime root from explicit env `RJ_RUNTIME_ROOT` or
/// executable-adjacent directories (`<exe_dir>/runtime`, `<exe_dir>/../Resources/runtime`).
/// Never searches global `PATH`.
pub fn discover_bundled_runtime_root() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("RJ_RUNTIME_ROOT") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            let macos_res = exe_dir.join("../Resources/runtime");
            if macos_res.is_dir() {
                return Some(macos_res);
            }
            let adjacent = exe_dir.join("runtime");
            if adjacent.is_dir() {
                return Some(adjacent);
            }
        }
    }
    None
}
