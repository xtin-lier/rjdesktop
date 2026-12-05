use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, RwLock};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroize;

use crate::error::ManagedGitError;

#[cfg(target_os = "macos")]
const KEYCHAIN_SERVICE_NAME: &str = "com.rjdesktop.credentials";
#[cfg(windows)]
const WINDOWS_TARGET_PREFIX: &str = "RJDeskTop:";

/// In-memory secret wrapper that zeroizes on drop, redacts Debug, and never implements Serialize.
#[derive(Clone)]
pub struct SecretString {
    inner: String,
}

impl Zeroize for SecretString {
    fn zeroize(&mut self) {
        self.inner.zeroize();
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.inner.zeroize();
    }
}

impl SecretString {
    pub fn new(secret: impl Into<String>) -> Result<Self, ManagedGitError> {
        let s = secret.into();
        if s.trim().is_empty() {
            return Err(ManagedGitError::CredentialStore(
                "secret token must not be empty".into(),
            ));
        }
        Ok(Self { inner: s })
    }

    pub fn expose(&self) -> &str {
        &self.inner
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

/// Abstract OS credential store backend (macOS Keychain, Windows Credential Manager, or test store).
pub trait CredentialStore: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn store_secret(&self, key: &str, secret: &SecretString) -> Result<(), ManagedGitError>;
    fn load_secret(&self, key: &str) -> Result<Option<SecretString>, ManagedGitError>;
    fn delete_secret(&self, key: &str) -> Result<bool, ManagedGitError>;
}

/// In-memory store strictly for automated tests (never persisted to disk or frontend).
#[derive(Debug, Default)]
pub struct MemoryCredentialStore {
    entries: RwLock<BTreeMap<String, SecretString>>,
}

impl MemoryCredentialStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl CredentialStore for MemoryCredentialStore {
    fn backend_name(&self) -> &'static str {
        "memory_test_store"
    }

    fn store_secret(&self, key: &str, secret: &SecretString) -> Result<(), ManagedGitError> {
        let mut g = self
            .entries
            .write()
            .map_err(|_| ManagedGitError::CredentialStore("memory store lock poisoned".into()))?;
        g.insert(key.to_string(), secret.clone());
        Ok(())
    }

    fn load_secret(&self, key: &str) -> Result<Option<SecretString>, ManagedGitError> {
        let g = self
            .entries
            .read()
            .map_err(|_| ManagedGitError::CredentialStore("memory store lock poisoned".into()))?;
        Ok(g.get(key).cloned())
    }

    fn delete_secret(&self, key: &str) -> Result<bool, ManagedGitError> {
        let mut g = self
            .entries
            .write()
            .map_err(|_| ManagedGitError::CredentialStore("memory store lock poisoned".into()))?;
        Ok(g.remove(key).is_some())
    }
}

/// Native OS credential store:
/// - macOS: Keychain (`Security.framework` `SecItemAdd` / `SecItemCopyMatching` / `SecItemDelete`).
///   Note (A05): signed Data Protection Keychain / ACL isolation requires Stage C Step 38 verification.
/// - Windows: Credential Manager (`CredWriteW` / `CredReadW` / `CredDeleteW`).
///   Note (A05): Windows Credential Manager / DPAPI is an OS user-level boundary, NOT a same-user sandbox.
/// - Other platforms (e.g. Linux CI): returns `CredentialStore` unavailable error (never writes plaintext).
#[derive(Debug, Default, Clone, Copy)]
pub struct OsCredentialStore;

impl OsCredentialStore {
    pub fn new() -> Self {
        Self
    }
}

impl CredentialStore for OsCredentialStore {
    fn backend_name(&self) -> &'static str {
        #[cfg(target_os = "macos")]
        {
            "macos_keychain"
        }
        #[cfg(windows)]
        {
            "windows_credential_manager"
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            "unsupported_os_credential_store"
        }
    }

    fn store_secret(&self, key: &str, secret: &SecretString) -> Result<(), ManagedGitError> {
        #[cfg(target_os = "macos")]
        {
            macos_keychain::store(KEYCHAIN_SERVICE_NAME, key, secret)
        }
        #[cfg(windows)]
        {
            windows_credman::store(&format!("{WINDOWS_TARGET_PREFIX}{key}"), secret)
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            let _ = (key, secret);
            Err(ManagedGitError::CredentialStore(
                "OS credential store is only supported on macOS Keychain and Windows Credential Manager"
                    .into(),
            ))
        }
    }

    fn load_secret(&self, key: &str) -> Result<Option<SecretString>, ManagedGitError> {
        #[cfg(target_os = "macos")]
        {
            macos_keychain::load(KEYCHAIN_SERVICE_NAME, key)
        }
        #[cfg(windows)]
        {
            windows_credman::load(&format!("{WINDOWS_TARGET_PREFIX}{key}"))
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            let _ = key;
            Err(ManagedGitError::CredentialStore(
                "OS credential store is only supported on macOS Keychain and Windows Credential Manager"
                    .into(),
            ))
        }
    }

    fn delete_secret(&self, key: &str) -> Result<bool, ManagedGitError> {
        #[cfg(target_os = "macos")]
        {
            macos_keychain::delete(KEYCHAIN_SERVICE_NAME, key)
        }
        #[cfg(windows)]
        {
            windows_credman::delete(&format!("{WINDOWS_TARGET_PREFIX}{key}"))
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            let _ = key;
            Err(ManagedGitError::CredentialStore(
                "OS credential store is only supported on macOS Keychain and Windows Credential Manager"
                    .into(),
            ))
        }
    }
}

#[cfg(target_os = "macos")]
mod macos_keychain {
    use core_foundation::base::{CFRelease, CFTypeRef, TCFType};
    use core_foundation::boolean::CFBoolean;
    use core_foundation::data::CFData;
    use core_foundation::dictionary::CFMutableDictionary;
    use core_foundation::string::CFString;
    use zeroize::Zeroize;

    use super::SecretString;
    use crate::error::ManagedGitError;

    type OSStatus = i32;
    const ERR_SEC_SUCCESS: OSStatus = 0;
    const ERR_SEC_ITEM_NOT_FOUND: OSStatus = -25300;

    #[link(name = "Security", kind = "framework")]
    extern "C" {
        static kSecClass: CFTypeRef;
        static kSecClassGenericPassword: CFTypeRef;
        static kSecAttrService: CFTypeRef;
        static kSecAttrAccount: CFTypeRef;
        static kSecValueData: CFTypeRef;
        static kSecReturnData: CFTypeRef;
        static kSecMatchLimit: CFTypeRef;
        static kSecMatchLimitOne: CFTypeRef;

        fn SecItemAdd(
            attributes: core_foundation::dictionary::CFDictionaryRef,
            result: *mut CFTypeRef,
        ) -> OSStatus;
        fn SecItemCopyMatching(
            query: core_foundation::dictionary::CFDictionaryRef,
            result: *mut CFTypeRef,
        ) -> OSStatus;
        fn SecItemDelete(query: core_foundation::dictionary::CFDictionaryRef) -> OSStatus;
    }

    pub fn store(
        service: &str,
        account: &str,
        secret: &SecretString,
    ) -> Result<(), ManagedGitError> {
        let _ = delete(service, account)?;
        let cf_service = CFString::new(service);
        let cf_account = CFString::new(account);
        let cf_data = CFData::from_buffer(secret.expose().as_bytes());
        let mut dict = CFMutableDictionary::new();
        unsafe {
            dict.set(kSecClass, kSecClassGenericPassword);
            dict.set(kSecAttrService, cf_service.as_CFTypeRef());
            dict.set(kSecAttrAccount, cf_account.as_CFTypeRef());
            dict.set(kSecValueData, cf_data.as_CFTypeRef());
            let status = SecItemAdd(dict.as_concrete_TypeRef(), std::ptr::null_mut());
            if status != ERR_SEC_SUCCESS {
                return Err(ManagedGitError::CredentialStore(format!(
                    "macOS Keychain SecItemAdd failed (OSStatus={status})"
                )));
            }
        }
        Ok(())
    }

    pub fn load(service: &str, account: &str) -> Result<Option<SecretString>, ManagedGitError> {
        let cf_service = CFString::new(service);
        let cf_account = CFString::new(account);
        let cf_true = CFBoolean::true_value();
        let mut dict = CFMutableDictionary::new();
        let mut result: CFTypeRef = std::ptr::null();
        let status = unsafe {
            dict.set(kSecClass, kSecClassGenericPassword);
            dict.set(kSecAttrService, cf_service.as_CFTypeRef());
            dict.set(kSecAttrAccount, cf_account.as_CFTypeRef());
            dict.set(kSecReturnData, cf_true.as_CFTypeRef());
            dict.set(kSecMatchLimit, kSecMatchLimitOne);
            SecItemCopyMatching(dict.as_concrete_TypeRef(), &mut result)
        };
        if status == ERR_SEC_ITEM_NOT_FOUND {
            return Ok(None);
        }
        if status != ERR_SEC_SUCCESS {
            return Err(ManagedGitError::CredentialStore(format!(
                "macOS Keychain SecItemCopyMatching failed (OSStatus={status})"
            )));
        }
        if result.is_null() {
            return Ok(None);
        }
        let data = unsafe { CFData::wrap_under_create_rule(result as *const _) };
        let mut raw_str = String::from_utf8(data.bytes().to_vec()).map_err(|e| {
            ManagedGitError::CredentialStore(format!("invalid UTF-8 secret in Keychain: {e}"))
        })?;
        let res = SecretString::new(raw_str.clone());
        raw_str.zeroize();
        res.map(Some)
    }

    pub fn delete(service: &str, account: &str) -> Result<bool, ManagedGitError> {
        let cf_service = CFString::new(service);
        let cf_account = CFString::new(account);
        let mut dict = CFMutableDictionary::new();
        let status = unsafe {
            dict.set(kSecClass, kSecClassGenericPassword);
            dict.set(kSecAttrService, cf_service.as_CFTypeRef());
            dict.set(kSecAttrAccount, cf_account.as_CFTypeRef());
            SecItemDelete(dict.as_concrete_TypeRef())
        };
        if status == ERR_SEC_ITEM_NOT_FOUND {
            return Ok(false);
        }
        if status != ERR_SEC_SUCCESS {
            return Err(ManagedGitError::CredentialStore(format!(
                "macOS Keychain SecItemDelete failed (OSStatus={status})"
            )));
        }
        Ok(true)
    }

    #[allow(dead_code)]
    fn _unused_cf_release(r: CFTypeRef) {
        if !r.is_null() {
            unsafe { CFRelease(r) };
        }
    }
}

#[cfg(windows)]
mod windows_credman {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::ERROR_NOT_FOUND;
    use windows_sys::Win32::Security::Credentials::{
        CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE,
        CRED_TYPE_GENERIC,
    };
    use zeroize::Zeroize;

    use super::SecretString;
    use crate::error::ManagedGitError;

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    pub fn store(target: &str, secret: &SecretString) -> Result<(), ManagedGitError> {
        let mut target_w = to_wide_null(target);
        let mut user_w = to_wide_null("rjdesktop");
        let mut bytes = secret.expose().as_bytes().to_vec();
        let cred = CREDENTIALW {
            Flags: 0,
            Type: CRED_TYPE_GENERIC,
            TargetName: target_w.as_mut_ptr(),
            Comment: std::ptr::null_mut(),
            LastWritten: unsafe { std::mem::zeroed() },
            CredentialBlobSize: bytes.len() as u32,
            CredentialBlob: bytes.as_mut_ptr(),
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            AttributeCount: 0,
            Attributes: std::ptr::null_mut(),
            TargetAlias: std::ptr::null_mut(),
            UserName: user_w.as_mut_ptr(),
        };
        let ok = unsafe { CredWriteW(&cred, 0) };
        bytes.zeroize();
        if ok == 0 {
            return Err(ManagedGitError::CredentialStore(format!(
                "Windows CredWriteW failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    pub fn load(target: &str) -> Result<Option<SecretString>, ManagedGitError> {
        let target_w = to_wide_null(target);
        let mut pcred: *mut CREDENTIALW = std::ptr::null_mut();
        let ok = unsafe { CredReadW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0, &mut pcred) };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_NOT_FOUND as i32) {
                return Ok(None);
            }
            return Err(ManagedGitError::CredentialStore(format!(
                "Windows CredReadW failed: {err}"
            )));
        }
        if pcred.is_null() {
            return Ok(None);
        }
        let res = unsafe {
            let cred = &*pcred;
            if cred.CredentialBlob.is_null() || cred.CredentialBlobSize == 0 {
                Ok(None)
            } else {
                let slice = std::slice::from_raw_parts(
                    cred.CredentialBlob,
                    cred.CredentialBlobSize as usize,
                );
                let mut raw = String::from_utf8(slice.to_vec()).map_err(|e| {
                    ManagedGitError::CredentialStore(format!(
                        "invalid UTF-8 secret in Windows Credential Manager: {e}"
                    ))
                })?;
                let sec = SecretString::new(raw.clone());
                raw.zeroize();
                sec.map(Some)
            }
        };
        unsafe { CredFree(pcred.cast()) };
        res
    }

    pub fn delete(target: &str) -> Result<bool, ManagedGitError> {
        let target_w = to_wide_null(target);
        let ok = unsafe { CredDeleteW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0) };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_NOT_FOUND as i32) {
                return Ok(false);
            }
            return Err(ManagedGitError::CredentialStore(format!(
                "Windows CredDeleteW failed: {err}"
            )));
        }
        Ok(true)
    }
}

/// Cloud-registered GitLab instance metadata (read-only metadata from `/desktop/v1/bootstrap`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitLabInstanceRegistration {
    pub gitlab_instance_id: String,
    pub canonical_https_host: String,
    #[serde(default = "default_https_port")]
    pub port: u16,
}

fn default_https_port() -> u16 {
    443
}

impl GitLabInstanceRegistration {
    pub fn canonical_origin(&self) -> String {
        let host = self.canonical_https_host.trim().to_ascii_lowercase();
        if self.port == 443 {
            format!("https://{host}")
        } else {
            format!("https://{host}:{}", self.port)
        }
    }

    /// Validates that `raw_url` uses `https://` and matches this registered host & port exactly.
    pub fn validate_repo_https_url(&self, raw_url: &str) -> Result<Url, ManagedGitError> {
        let parsed = Url::parse(raw_url.trim()).map_err(|e| {
            ManagedGitError::InvalidHttpsUrl(format!("invalid URL '{raw_url}': {e}"))
        })?;
        if parsed.scheme() != "https" {
            return Err(ManagedGitError::InvalidHttpsUrl(format!(
                "only https:// is permitted for managed Git (got '{}')",
                parsed.scheme()
            )));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(ManagedGitError::InvalidHttpsUrl(
                "embedded credentials in repository URL are forbidden".into(),
            ));
        }
        let Some(host) = parsed.host_str() else {
            return Err(ManagedGitError::InvalidHttpsUrl(
                "repository URL missing host".into(),
            ));
        };
        let expected_host = self.canonical_https_host.trim().to_ascii_lowercase();
        if host.to_ascii_lowercase() != expected_host {
            return Err(ManagedGitError::CrossAccountOrInstanceDenied(format!(
                "repository host '{host}' does not match registered instance '{}' ('{expected_host}')",
                self.gitlab_instance_id
            )));
        }
        let actual_port = parsed.port_or_known_default().unwrap_or(443);
        if actual_port != self.port {
            return Err(ManagedGitError::CrossAccountOrInstanceDenied(format!(
                "repository port {actual_port} does not match registered port {} for '{}'",
                self.port, self.gitlab_instance_id
            )));
        }
        if parsed.path().trim_matches('/').is_empty() {
            return Err(ManagedGitError::InvalidHttpsUrl(
                "repository URL missing repository path".into(),
            ));
        }
        Ok(parsed)
    }

    /// Validates the URL extracted from a `GIT_ASKPASS` `Password for '...'` prompt:
    /// allows `username == "oauth2"` (added by `git` after the `Username` step), forbids any
    /// embedded password, and enforces exact `https://` + registered host + port.
    pub fn validate_askpass_prompt_url(&self, raw_url: &str) -> Result<Url, ManagedGitError> {
        let parsed = Url::parse(raw_url.trim()).map_err(|e| {
            ManagedGitError::InvalidHttpsUrl(format!("invalid URL '{raw_url}': {e}"))
        })?;
        if parsed.scheme() != "https" {
            return Err(ManagedGitError::InvalidHttpsUrl(format!(
                "only https:// is permitted for managed Git (got '{}')",
                parsed.scheme()
            )));
        }
        if parsed.password().is_some()
            || (!parsed.username().is_empty() && parsed.username() != "oauth2")
        {
            return Err(ManagedGitError::InvalidHttpsUrl(
                "unexpected credentials in GIT_ASKPASS prompt URL".into(),
            ));
        }
        let Some(host) = parsed.host_str() else {
            return Err(ManagedGitError::InvalidHttpsUrl(
                "askpass prompt URL missing host".into(),
            ));
        };
        let expected_host = self.canonical_https_host.trim().to_ascii_lowercase();
        if host.to_ascii_lowercase() != expected_host {
            return Err(ManagedGitError::CrossAccountOrInstanceDenied(format!(
                "prompt host '{host}' does not match registered instance '{}' ('{expected_host}')",
                self.gitlab_instance_id
            )));
        }
        let actual_port = parsed.port_or_known_default().unwrap_or(443);
        if actual_port != self.port {
            return Err(ManagedGitError::CrossAccountOrInstanceDenied(format!(
                "prompt port {actual_port} does not match registered port {} for '{}'",
                self.port, self.gitlab_instance_id
            )));
        }
        Ok(parsed)
    }
}

/// Masked status returned to UI / App Settings (NEVER includes PAT plaintext).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitLabTokenStatus {
    pub gitlab_instance_id: String,
    pub canonical_https_host: String,
    pub port: u16,
    pub configured: bool,
    pub invalidated: bool,
    pub invalidated_reason: Option<String>,
    pub updated_at: Option<DateTime<Utc>>,
    pub storage_backend: String,
    pub os_boundary_note: String,
    pub remote_revocation_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalDeleteOutcome {
    pub gitlab_instance_id: String,
    pub deleted_from_os_store: bool,
    pub remotely_revoked_on_gitlab: bool,
    pub notice: String,
}

#[derive(Debug, Clone)]
struct TokenMetadataEntry {
    updated_at: DateTime<Utc>,
    invalidated: bool,
    invalidated_reason: Option<String>,
}

/// Manages per-account, per-registered-GitLab-instance personal tokens strictly inside the
/// OS credential store (A05, D04, 01 §6).
pub struct GitLabCredentialManager {
    store: Arc<dyn CredentialStore>,
    registered_instances: RwLock<BTreeMap<String, GitLabInstanceRegistration>>,
    metadata: RwLock<BTreeMap<(String, String), TokenMetadataEntry>>,
}

impl GitLabCredentialManager {
    pub fn new(store: Arc<dyn CredentialStore>) -> Self {
        Self {
            store,
            registered_instances: RwLock::new(BTreeMap::new()),
            metadata: RwLock::new(BTreeMap::new()),
        }
    }

    pub fn credential_store(&self) -> &Arc<dyn CredentialStore> {
        &self.store
    }

    fn key_for(account_id: &str, gitlab_instance_id: &str) -> Result<String, ManagedGitError> {
        rj_env_runtime::validate_safe_id(account_id)?;
        rj_env_runtime::validate_safe_id(gitlab_instance_id)?;
        Ok(format!("gitlab:{account_id}:{gitlab_instance_id}"))
    }

    /// Replaces registered GitLab instances from cloud `/desktop/v1/bootstrap`.
    pub fn sync_registered_instances(
        &self,
        instances: Vec<GitLabInstanceRegistration>,
    ) -> Result<(), ManagedGitError> {
        let mut map = BTreeMap::new();
        for inst in instances {
            rj_env_runtime::validate_safe_id(&inst.gitlab_instance_id)?;
            map.insert(inst.gitlab_instance_id.clone(), inst);
        }
        let mut guard = self.registered_instances.write().map_err(|_| {
            ManagedGitError::CredentialStore("registered_instances lock poisoned".into())
        })?;
        *guard = map;
        Ok(())
    }

    pub fn get_registered_instance(
        &self,
        gitlab_instance_id: &str,
    ) -> Result<GitLabInstanceRegistration, ManagedGitError> {
        let guard = self.registered_instances.read().map_err(|_| {
            ManagedGitError::CredentialStore("registered_instances lock poisoned".into())
        })?;
        guard
            .get(gitlab_instance_id)
            .cloned()
            .ok_or_else(|| ManagedGitError::UnknownGitLabInstance(gitlab_instance_id.to_string()))
    }

    /// Saves or replaces a user's GitLab PAT for a cloud-registered instance ONLY.
    /// Rejects arbitrary host inputs and never returns or persists the token outside the OS store.
    pub fn set_token(
        &self,
        account_id: &str,
        gitlab_instance_id: &str,
        token: SecretString,
    ) -> Result<GitLabTokenStatus, ManagedGitError> {
        let inst = self.get_registered_instance(gitlab_instance_id)?;
        let key = Self::key_for(account_id, gitlab_instance_id)?;
        self.store.store_secret(&key, &token)?;
        let now = Utc::now();
        {
            let mut meta = self
                .metadata
                .write()
                .map_err(|_| ManagedGitError::CredentialStore("metadata lock poisoned".into()))?;
            meta.insert(
                (account_id.to_string(), gitlab_instance_id.to_string()),
                TokenMetadataEntry {
                    updated_at: now,
                    invalidated: false,
                    invalidated_reason: None,
                },
            );
        }
        self.status_for_instance(account_id, &inst)
    }

    /// Deletes only the local OS credential store entry; explicitly reports `remotely_revoked_on_gitlab = false`.
    pub fn delete_token(
        &self,
        account_id: &str,
        gitlab_instance_id: &str,
    ) -> Result<LocalDeleteOutcome, ManagedGitError> {
        let _ = self.get_registered_instance(gitlab_instance_id)?;
        let key = Self::key_for(account_id, gitlab_instance_id)?;
        let deleted = self.store.delete_secret(&key)?;
        if let Ok(mut meta) = self.metadata.write() {
            meta.remove(&(account_id.to_string(), gitlab_instance_id.to_string()));
        }
        Ok(LocalDeleteOutcome {
            gitlab_instance_id: gitlab_instance_id.to_string(),
            deleted_from_os_store: deleted,
            remotely_revoked_on_gitlab: false,
            notice: "已从本机 OS 凭据库删除；此操作不会自动撤销 GitLab 远端 PAT，请前往 GitLab 个人设置撤销该 token。".into(),
        })
    }

    /// Marks the user's token as invalidated (e.g., expired or rejected by GitLab 401/403).
    /// Never switches to another user's or service account's token.
    pub fn mark_invalidated(
        &self,
        account_id: &str,
        gitlab_instance_id: &str,
        reason: impl Into<String>,
    ) -> Result<(), ManagedGitError> {
        let mut meta = self
            .metadata
            .write()
            .map_err(|_| ManagedGitError::CredentialStore("metadata lock poisoned".into()))?;
        let entry = meta
            .entry((account_id.to_string(), gitlab_instance_id.to_string()))
            .or_insert_with(|| TokenMetadataEntry {
                updated_at: Utc::now(),
                invalidated: true,
                invalidated_reason: None,
            });
        entry.invalidated = true;
        entry.invalidated_reason = Some(reason.into());
        Ok(())
    }

    /// Loads the PAT strictly for `(account_id, gitlab_instance_id)` if configured and not invalidated.
    pub(crate) fn load_valid_token(
        &self,
        account_id: &str,
        gitlab_instance_id: &str,
    ) -> Result<SecretString, ManagedGitError> {
        let _ = self.get_registered_instance(gitlab_instance_id)?;
        if let Ok(meta) = self.metadata.read() {
            if let Some(entry) = meta.get(&(account_id.to_string(), gitlab_instance_id.to_string()))
            {
                if entry.invalidated {
                    return Err(ManagedGitError::CredentialInvalidated {
                        reason: entry
                            .invalidated_reason
                            .clone()
                            .unwrap_or_else(|| "token marked invalid".into()),
                    });
                }
            }
        }
        let key = Self::key_for(account_id, gitlab_instance_id)?;
        self.store
            .load_secret(&key)?
            .ok_or_else(|| ManagedGitError::CredentialNotFound {
                account_id: account_id.to_string(),
                target_id: gitlab_instance_id.to_string(),
            })
    }

    pub fn list_statuses(
        &self,
        account_id: &str,
    ) -> Result<Vec<GitLabTokenStatus>, ManagedGitError> {
        rj_env_runtime::validate_safe_id(account_id)?;
        let instances: Vec<GitLabInstanceRegistration> = self
            .registered_instances
            .read()
            .map_err(|_| {
                ManagedGitError::CredentialStore("registered_instances lock poisoned".into())
            })?
            .values()
            .cloned()
            .collect();
        let mut out = Vec::with_capacity(instances.len());
        for inst in instances {
            out.push(self.status_for_instance(account_id, &inst)?);
        }
        Ok(out)
    }

    fn status_for_instance(
        &self,
        account_id: &str,
        inst: &GitLabInstanceRegistration,
    ) -> Result<GitLabTokenStatus, ManagedGitError> {
        let key = Self::key_for(account_id, &inst.gitlab_instance_id)?;
        let configured = self.store.load_secret(&key)?.is_some();
        let meta = self.metadata.read().ok().and_then(|m| {
            m.get(&(account_id.to_string(), inst.gitlab_instance_id.clone()))
                .cloned()
        });
        Ok(GitLabTokenStatus {
            gitlab_instance_id: inst.gitlab_instance_id.clone(),
            canonical_https_host: inst.canonical_https_host.clone(),
            port: inst.port,
            configured,
            invalidated: meta.as_ref().is_some_and(|m| m.invalidated),
            invalidated_reason: meta.as_ref().and_then(|m| m.invalidated_reason.clone()),
            updated_at: meta.map(|m| m.updated_at),
            storage_backend: self.store.backend_name().to_string(),
            os_boundary_note: os_boundary_disclaimer(),
            remote_revocation_note: "个人 PAT 仅保存在本机 OS 凭据库；本地删除不等于 GitLab 远端撤销，保存 token 也不授予项目/仓库权限。".into(),
        })
    }
}

fn os_boundary_disclaimer() -> String {
    if cfg!(windows) {
        "Windows Credential Manager / DPAPI 为 OS 用户级边界，同用户未沙箱化进程仍可能调用系统凭据 API；不构成绝对同用户隔离。".into()
    } else if cfg!(target_os = "macos") {
        "macOS Keychain 隔离依赖于签名后 Data Protection Keychain / ACL（待第 38 步实测）；不宣称为同用户绝对隔离。".into()
    } else {
        "OS 凭据存储仅防止明文落盘与 CLI 环境变量泄露，不构成同 OS 用户硬沙箱。".into()
    }
}

/// Supported private artifact registry types for `ArtifactProxy` (06 §15.3).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactRegistryKind {
    Maven,
    Npm,
    Generic,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactAuthScheme {
    Bearer,
    Basic,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegisteredArtifactRegistry {
    pub registry_id: String,
    pub kind: ArtifactRegistryKind,
    pub canonical_base_url: String,
    pub auth_scheme: ArtifactAuthScheme,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArtifactRegistryStatus {
    pub registry_id: String,
    pub kind: ArtifactRegistryKind,
    pub canonical_base_url: String,
    pub auth_scheme: ArtifactAuthScheme,
    pub configured: bool,
    pub updated_at: Option<DateTime<Utc>>,
    pub storage_backend: String,
}

/// Manages private Maven/npm artifact registry credentials in the OS credential store (06 §15.3).
pub struct ArtifactCredentialManager {
    store: Arc<dyn CredentialStore>,
    registries: RwLock<BTreeMap<String, RegisteredArtifactRegistry>>,
    updated_at: RwLock<BTreeMap<(String, String), DateTime<Utc>>>,
}

impl ArtifactCredentialManager {
    pub fn new(store: Arc<dyn CredentialStore>) -> Self {
        Self {
            store,
            registries: RwLock::new(BTreeMap::new()),
            updated_at: RwLock::new(BTreeMap::new()),
        }
    }

    fn key_for(account_id: &str, registry_id: &str) -> Result<String, ManagedGitError> {
        rj_env_runtime::validate_safe_id(account_id)?;
        rj_env_runtime::validate_safe_id(registry_id)?;
        Ok(format!("artifact:{account_id}:{registry_id}"))
    }

    pub fn register_registry(
        &self,
        reg: RegisteredArtifactRegistry,
    ) -> Result<(), ManagedGitError> {
        rj_env_runtime::validate_safe_id(&reg.registry_id)?;
        let parsed = Url::parse(&reg.canonical_base_url)
            .map_err(|e| ManagedGitError::InvalidHttpsUrl(format!("invalid registry URL: {e}")))?;
        if parsed.scheme() != "https" && parsed.scheme() != "http" {
            return Err(ManagedGitError::InvalidHttpsUrl(format!(
                "unsupported registry scheme '{}'",
                parsed.scheme()
            )));
        }
        let mut g = self
            .registries
            .write()
            .map_err(|_| ManagedGitError::CredentialStore("registries lock poisoned".into()))?;
        g.insert(reg.registry_id.clone(), reg);
        Ok(())
    }

    pub fn get_registry(
        &self,
        registry_id: &str,
    ) -> Result<RegisteredArtifactRegistry, ManagedGitError> {
        let g = self
            .registries
            .read()
            .map_err(|_| ManagedGitError::CredentialStore("registries lock poisoned".into()))?;
        g.get(registry_id)
            .cloned()
            .ok_or_else(|| ManagedGitError::CredentialNotFound {
                account_id: "*".into(),
                target_id: registry_id.to_string(),
            })
    }

    pub fn list_registries(&self) -> Vec<RegisteredArtifactRegistry> {
        self.registries
            .read()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn set_credential(
        &self,
        account_id: &str,
        registry_id: &str,
        secret: SecretString,
    ) -> Result<ArtifactRegistryStatus, ManagedGitError> {
        let reg = self.get_registry(registry_id)?;
        let key = Self::key_for(account_id, registry_id)?;
        self.store.store_secret(&key, &secret)?;
        let now = Utc::now();
        if let Ok(mut u) = self.updated_at.write() {
            u.insert((account_id.to_string(), registry_id.to_string()), now);
        }
        self.status_for(account_id, &reg)
    }

    pub fn delete_credential(
        &self,
        account_id: &str,
        registry_id: &str,
    ) -> Result<bool, ManagedGitError> {
        let _ = self.get_registry(registry_id)?;
        let key = Self::key_for(account_id, registry_id)?;
        if let Ok(mut u) = self.updated_at.write() {
            u.remove(&(account_id.to_string(), registry_id.to_string()));
        }
        self.store.delete_secret(&key)
    }

    pub fn load_credential(
        &self,
        account_id: &str,
        registry_id: &str,
    ) -> Result<Option<SecretString>, ManagedGitError> {
        let _ = self.get_registry(registry_id)?;
        let key = Self::key_for(account_id, registry_id)?;
        self.store.load_secret(&key)
    }

    pub fn list_statuses(
        &self,
        account_id: &str,
    ) -> Result<Vec<ArtifactRegistryStatus>, ManagedGitError> {
        rj_env_runtime::validate_safe_id(account_id)?;
        let regs = self.list_registries();
        let mut out = Vec::with_capacity(regs.len());
        for reg in regs {
            out.push(self.status_for(account_id, &reg)?);
        }
        Ok(out)
    }

    fn status_for(
        &self,
        account_id: &str,
        reg: &RegisteredArtifactRegistry,
    ) -> Result<ArtifactRegistryStatus, ManagedGitError> {
        let key = Self::key_for(account_id, &reg.registry_id)?;
        let configured = self.store.load_secret(&key)?.is_some();
        let updated_at = self.updated_at.read().ok().and_then(|u| {
            u.get(&(account_id.to_string(), reg.registry_id.clone()))
                .cloned()
        });
        Ok(ArtifactRegistryStatus {
            registry_id: reg.registry_id.clone(),
            kind: reg.kind,
            canonical_base_url: reg.canonical_base_url.clone(),
            auth_scheme: reg.auth_scheme,
            configured,
            updated_at,
            storage_backend: self.store.backend_name().to_string(),
        })
    }
}
