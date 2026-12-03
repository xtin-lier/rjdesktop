use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;

use crate::error::EgressError;
use crate::policy::{
    check_domain_policy, classify_blocked_hostname, classify_blocked_ip,
    is_authorized_internal_target, normalize_host, EgressPolicy,
};

pub type DnsFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, EgressError>> + Send + 'a>>;

/// Abstracts DNS resolution so `EgressProxyService` resolves once per hop, validates ALL
/// candidate IPs, and pins the chosen IP directly (preventing DNS Rebinding TOCTOU).
pub trait DnsResolver: Send + Sync {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> DnsFuture<'a>;
}

/// Default OS resolver backed by `tokio::net::lookup_host`.
#[derive(Debug, Default)]
pub struct SystemDnsResolver;

impl DnsResolver for SystemDnsResolver {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> DnsFuture<'a> {
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((host, port)).await.map_err(|e| {
                EgressError::DnsResolutionFailed {
                    host: host.to_string(),
                    reason: e.to_string(),
                }
            })?;
            Ok(addrs.map(|sa| sa.ip()).collect())
        })
    }
}

/// Result of resolving & validating all candidate IPs for a single hop.
#[derive(Debug, Clone)]
pub struct ValidatedResolution {
    pub normalized_host: String,
    pub port: u16,
    pub all_ips: Vec<IpAddr>,
    pub pinned_ip: IpAddr,
}

/// Resolves `host` once, checks hostname rules, validates EVERY returned IP against the SSRF
/// policy, and returns `(pinned_ip, all_ips)`. If ANY candidate IP is blocked (and not explicitly
/// authorized for `Testing`/`Ops`), the entire resolution fails.
pub async fn resolve_and_validate_all_ips(
    resolver: &Arc<dyn DnsResolver>,
    host: &str,
    port: u16,
    policy: &EgressPolicy,
) -> Result<ValidatedResolution, EgressError> {
    let norm_host = normalize_host(host);
    if norm_host.is_empty() {
        return Err(EgressError::InvalidUrl("empty destination host".into()));
    }

    // Domain allowlist / blocklist applies before DNS resolution.
    check_domain_policy(policy, &norm_host)?;

    // Check literal IP host directly without calling DNS.
    if let Ok(literal_ip) = norm_host.parse::<IpAddr>() {
        validate_candidate_ip(&norm_host, port, literal_ip, policy)?;
        return Ok(ValidatedResolution {
            normalized_host: norm_host,
            port,
            all_ips: vec![literal_ip],
            pinned_ip: literal_ip,
        });
    }

    // Check blocked local/metadata hostnames unless explicitly authorized in Testing/Ops mode.
    if let Some(reason) = classify_blocked_hostname(&norm_host) {
        let maybe_authorized = policy.mode.allows_explicit_internal_targets()
            && policy
                .authorized_internal_targets
                .contains(&format!("{norm_host}:{port}"));
        if !maybe_authorized {
            return Err(EgressError::BlockedHost {
                host: norm_host,
                reason: reason.to_string(),
            });
        }
    }

    let ips = resolver.resolve(&norm_host, port).await?;
    if ips.is_empty() {
        return Err(EgressError::DnsNoAddresses(norm_host));
    }

    // Validate EVERY candidate IP returned by DNS (multi-A/AAAA SSRF protection).
    for ip in &ips {
        validate_candidate_ip(&norm_host, port, *ip, policy)?;
    }

    let pinned_ip = ips[0];
    Ok(ValidatedResolution {
        normalized_host: norm_host,
        port,
        all_ips: ips,
        pinned_ip,
    })
}

fn validate_candidate_ip(
    norm_host: &str,
    port: u16,
    ip: IpAddr,
    policy: &EgressPolicy,
) -> Result<(), EgressError> {
    if let Some(reason) = classify_blocked_ip(ip) {
        if !is_authorized_internal_target(policy, norm_host, port, ip) {
            return Err(EgressError::BlockedAddress {
                host: norm_host.to_string(),
                ip: ip.to_string(),
                reason,
            });
        }
    }
    Ok(())
}
