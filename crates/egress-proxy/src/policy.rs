use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::error::EgressError;

pub const DEFAULT_MAX_QUERY_CHARS: usize = 200;
pub const DEFAULT_MAX_URL_CHARS: usize = 2048;
pub const DEFAULT_MAX_REDIRECTS: usize = 5;
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum RunModeKind {
    #[default]
    Research,
    Design,
    Development,
    Testing,
    Ops,
    Custom,
}

impl RunModeKind {
    /// Only Testing and Ops modes may declare explicit internal targets (01 §8).
    pub fn allows_explicit_internal_targets(self) -> bool {
        matches!(self, Self::Testing | Self::Ops)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EgressPolicy {
    pub project_id: String,
    pub mode: RunModeKind,
    /// Admin project-level external network toggle (D10, `contracts/desktop-api.yaml`).
    pub external_network_enabled: bool,
    /// High-sensitivity projects block all outbound until an explicit exception is approved (01 §8).
    pub high_sensitivity: bool,
    pub high_sensitivity_exception_approved: bool,
    /// Controlled search query character ceiling (01 §8: 200 chars).
    pub max_query_chars: usize,
    /// Outbound URL length ceiling (01 §8 / A02).
    pub max_url_chars: usize,
    /// Maximum redirect hops for `fetch_url`.
    pub max_redirects: usize,
    /// Maximum downloaded body bytes for `fetch_url`.
    pub max_response_bytes: usize,
    /// Whether cross-origin redirects are allowed (default false per 06 §14 / A18).
    pub allow_cross_origin_redirects: bool,
    /// Whether non-GET HTTP methods are permitted on the forward proxy (default false per 01 §8).
    pub allow_non_get: bool,
    /// Optional domain allowlist (exact domain or `*.suffix`).
    pub allowed_domains: Option<BTreeSet<String>>,
    /// Explicit blocked domains.
    pub blocked_domains: BTreeSet<String>,
    /// Project identifiers (project_id, slug, project name, repo URLs, internal codenames).
    pub project_identifiers: Vec<String>,
    /// Custom sensitive terms blocked in outbound queries, URLs, and proxy payloads.
    pub sensitive_terms: Vec<String>,
    /// Explicit internal targets (`host:port`, `ip:port`, or `host`) allowed ONLY in Testing/Ops mode.
    pub authorized_internal_targets: BTreeSet<String>,
    /// Allowed destination ports for HTTP `CONNECT` tunneling (default `{443}` per P2-62).
    #[serde(default = "default_allowed_connect_ports")]
    pub allowed_connect_ports: BTreeSet<u16>,
}

fn default_allowed_connect_ports() -> BTreeSet<u16> {
    BTreeSet::from([443])
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self {
            project_id: "default".to_string(),
            mode: RunModeKind::Research,
            external_network_enabled: false,
            high_sensitivity: false,
            high_sensitivity_exception_approved: false,
            max_query_chars: DEFAULT_MAX_QUERY_CHARS,
            max_url_chars: DEFAULT_MAX_URL_CHARS,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            allow_cross_origin_redirects: false,
            allow_non_get: false,
            allowed_domains: None,
            blocked_domains: BTreeSet::new(),
            project_identifiers: Vec::new(),
            sensitive_terms: Vec::new(),
            authorized_internal_targets: BTreeSet::new(),
            allowed_connect_ports: default_allowed_connect_ports(),
        }
    }
}

impl EgressPolicy {
    pub fn check_outbound_enabled(&self) -> Result<(), EgressError> {
        if !self.external_network_enabled {
            return Err(EgressError::ExternalNetworkDisabled);
        }
        if self.high_sensitivity && !self.high_sensitivity_exception_approved {
            return Err(EgressError::HighSensitivityBlocked);
        }
        Ok(())
    }
}

/// Normalizes a hostname: lowercases, removes surrounding `[`/`]`, and strips trailing dots.
pub fn normalize_host(host: &str) -> String {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.trim_end_matches('.').to_ascii_lowercase()
}

/// Normalizes an IP address, unwrapping IPv4-mapped IPv6 (`::ffff:a.b.c.d`) into IPv4.
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                IpAddr::V6(v6)
            }
        }
    }
}

fn classify_blocked_ipv4(v4: Ipv4Addr) -> Option<&'static str> {
    let o = v4.octets();
    if o[0] == 0 {
        return Some("unspecified_0_0_0_0_8");
    }
    if o[0] == 127 {
        return Some("loopback_127_0_0_0_8");
    }
    if o[0] == 10 {
        return Some("rfc1918_10_0_0_0_8");
    }
    if o[0] == 172 && (16..=31).contains(&o[1]) {
        return Some("rfc1918_172_16_0_0_12");
    }
    if o[0] == 192 && o[1] == 168 {
        return Some("rfc1918_192_168_0_0_16");
    }
    if o[0] == 169 && o[1] == 254 {
        return Some("link_local_or_cloud_metadata_169_254_0_0_16");
    }
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return Some("cgnat_100_64_0_0_10");
    }
    if (224..=239).contains(&o[0]) {
        return Some("multicast_224_0_0_0_4");
    }
    if o[0] >= 240 {
        return Some("reserved_or_broadcast_240_0_0_0_4");
    }
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        return Some("ietf_protocol_192_0_0_0_24");
    }
    None
}

fn classify_blocked_ipv6(v6: Ipv6Addr) -> Option<String> {
    let segs = v6.segments();
    // IPv4-mapped IPv6 ::ffff:0:0/96 is ALWAYS blocked (01 §8, A02).
    if segs[0..5] == [0, 0, 0, 0, 0] && segs[5] == 0xffff {
        let v4 = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            segs[6] as u8,
            (segs[7] >> 8) as u8,
            segs[7] as u8,
        );
        if let Some(inner) = classify_blocked_ipv4(v4) {
            return Some(format!("ipv4_mapped_ipv6_::ffff:0:0/96({inner})"));
        }
        return Some("ipv4_mapped_ipv6_::ffff:0:0/96".to_string());
    }
    // ::/96 includes ::/128 (unspecified), ::1/128 (loopback), and IPv4-compatible ::a.b.c.d.
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        if v6.is_unspecified() {
            return Some("ipv6_unspecified_::/128".to_string());
        }
        if v6.is_loopback() {
            return Some("ipv6_loopback_::1/128".to_string());
        }
        return Some("ipv6_ipv4_compatible_::/96".to_string());
    }
    // fc00::/7 (Unique Local Addresses)
    if (segs[0] & 0xfe00) == 0xfc00 {
        return Some("ipv6_ula_fc00::/7".to_string());
    }
    // fe80::/10 (Link-Local)
    if (segs[0] & 0xffc0) == 0xfe80 {
        return Some("ipv6_link_local_fe80::/10".to_string());
    }
    // ff00::/8 (Multicast)
    if v6.is_multicast() {
        return Some("ipv6_multicast_ff00::/8".to_string());
    }
    None
}

/// Checks if an IP address belongs to any SSRF/internal/reserved range required by 01 §8.
pub fn classify_blocked_ip(ip: IpAddr) -> Option<String> {
    match ip {
        IpAddr::V4(v4) => classify_blocked_ipv4(v4).map(str::to_string),
        IpAddr::V6(v6) => classify_blocked_ipv6(v6),
    }
}

/// Checks whether a normalized hostname is inherently a local/metadata/internal hostname.
pub fn classify_blocked_hostname(host: &str) -> Option<&'static str> {
    let norm = normalize_host(host);
    if norm.is_empty() {
        return Some("empty_host");
    }
    if norm == "localhost" || norm.ends_with(".localhost") {
        return Some("localhost_hostname");
    }
    if norm == "metadata"
        || norm == "metadata.google.internal"
        || norm == "instance-data"
        || norm.ends_with(".internal")
        || norm.ends_with(".local")
    {
        return Some("internal_or_metadata_hostname");
    }
    None
}

fn domain_matches_pattern(host: &str, pattern: &str) -> bool {
    let h = normalize_host(host);
    let p = normalize_host(pattern);
    if let Some(suffix) = p.strip_prefix("*.") {
        h == suffix || h.ends_with(&format!(".{suffix}"))
    } else {
        h == p
    }
}

/// Evaluates whether `host` + `port` is allowed by `allowed_domains` / `blocked_domains`.
pub fn check_domain_policy(policy: &EgressPolicy, host: &str) -> Result<(), EgressError> {
    let norm = normalize_host(host);
    if policy
        .blocked_domains
        .iter()
        .any(|pat| domain_matches_pattern(&norm, pat))
    {
        return Err(EgressError::BlockedHost {
            host: norm,
            reason: "explicitly blocked domain".to_string(),
        });
    }
    if let Some(allowlist) = &policy.allowed_domains {
        if !allowlist
            .iter()
            .any(|pat| domain_matches_pattern(&norm, pat))
        {
            return Err(EgressError::DomainNotAllowed(norm));
        }
    }
    Ok(())
}

/// Checks if an internal target (`host:port` or resolved IP) is explicitly authorized
/// under `Testing` or `Ops` mode (01 §8). Never allows cloud metadata (`169.254.0.0/16`)
/// or IPv4-mapped IPv6 (`::ffff:0:0/96`).
pub fn is_authorized_internal_target(
    policy: &EgressPolicy,
    host: &str,
    port: u16,
    ip: IpAddr,
) -> bool {
    if !policy.mode.allows_explicit_internal_targets() {
        return false;
    }
    if let IpAddr::V6(v6) = ip {
        if v6.to_ipv4_mapped().is_some() {
            return false;
        }
    }
    if let IpAddr::V4(v4) = normalize_ip(ip) {
        if v4.is_link_local() {
            return false;
        }
    }
    let norm_host = normalize_host(host);
    let host_port = format!("{norm_host}:{port}");
    let ip_str = ip.to_string();
    let ip_port = match ip {
        IpAddr::V4(_) => format!("{ip_str}:{port}"),
        IpAddr::V6(_) => format!("[{ip_str}]:{port}"),
    };
    policy.authorized_internal_targets.contains(&host_port)
        || policy.authorized_internal_targets.contains(&ip_port)
        || policy.authorized_internal_targets.contains(&ip_str)
        || policy.authorized_internal_targets.contains(&norm_host)
}

/// Validates URL scheme, credentials, length, and returns parsed `(Url, normalized_host, port)`.
pub fn parse_and_precheck_url(
    raw_url: &str,
    policy: &EgressPolicy,
) -> Result<(Url, String, u16), EgressError> {
    let char_len = raw_url.chars().count();
    if char_len > policy.max_url_chars {
        return Err(EgressError::UrlTooLong {
            len: char_len,
            max: policy.max_url_chars,
        });
    }

    let url = Url::parse(raw_url).map_err(|e| EgressError::InvalidUrl(e.to_string()))?;

    let scheme = url.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(EgressError::BlockedScheme(scheme));
    }

    if !url.username().is_empty() || url.password().is_some() {
        return Err(EgressError::EmbeddedCredentialsForbidden);
    }

    let host_str = match url.host() {
        Some(Host::Domain(d)) => normalize_host(d),
        Some(Host::Ipv4(v4)) => v4.to_string(),
        Some(Host::Ipv6(v6)) => v6.to_string(),
        None => {
            return Err(EgressError::InvalidUrl("URL missing host".to_string()));
        }
    };

    if host_str.is_empty() {
        return Err(EgressError::InvalidUrl("URL host is empty".to_string()));
    }

    let port = url
        .port_or_known_default()
        .ok_or_else(|| EgressError::InvalidUrl("URL missing port".to_string()))?;

    Ok((url, host_str, port))
}

/// Validates redirect transition from `prev` to `next` (A18 / 06 §14).
pub fn validate_redirect_transition(
    prev: &Url,
    next: &Url,
    policy: &EgressPolicy,
) -> Result<(), EgressError> {
    let prev_scheme = prev.scheme().to_ascii_lowercase();
    let next_scheme = next.scheme().to_ascii_lowercase();
    if prev_scheme == "https" && next_scheme != "https" {
        return Err(EgressError::DowngradeRedirectBlocked {
            from_scheme: prev_scheme,
            to_scheme: next_scheme,
        });
    }

    if !policy.allow_cross_origin_redirects {
        let prev_host = prev.host_str().map(normalize_host).unwrap_or_default();
        let next_host = next.host_str().map(normalize_host).unwrap_or_default();
        let prev_port = prev.port_or_known_default().unwrap_or(0);
        let next_port = next.port_or_known_default().unwrap_or(0);
        let safe_http_upgrade = prev_scheme == "http"
            && next_scheme == "https"
            && prev_host == next_host
            && prev_port == 80
            && next_port == 443;
        if !safe_http_upgrade && (prev_host != next_host || prev_port != next_port) {
            return Err(EgressError::CrossOriginRedirectBlocked {
                from_origin: format!("{prev_scheme}://{prev_host}:{prev_port}"),
                to_origin: format!("{next_scheme}://{next_host}:{next_port}"),
            });
        }
    }

    Ok(())
}
