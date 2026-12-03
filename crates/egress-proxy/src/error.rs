use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EgressError {
    #[error("external network is disabled for this project")]
    ExternalNetworkDisabled,

    #[error(
        "high-sensitivity project requires an approved outbound exception before external access"
    )]
    HighSensitivityBlocked,

    #[error("outbound scheme blocked: {0}")]
    BlockedScheme(String),

    #[error("embedded credentials in outbound URL are forbidden")]
    EmbeddedCredentialsForbidden,

    #[error("destination address blocked by SSRF policy ({host} -> {ip}): {reason}")]
    BlockedAddress {
        host: String,
        ip: String,
        reason: String,
    },

    #[error("destination host blocked by policy ({host}): {reason}")]
    BlockedHost { host: String, reason: String },

    #[error("DNS resolution failed for {host}: {reason}")]
    DnsResolutionFailed { host: String, reason: String },

    #[error("DNS resolution returned no addresses for {0}")]
    DnsNoAddresses(String),

    #[error("outbound URL exceeds max length ({len} > {max})")]
    UrlTooLong { len: usize, max: usize },

    #[error("outbound query exceeds max length ({len} > {max})")]
    QueryTooLong { len: usize, max: usize },

    #[error("empty search query is not allowed")]
    EmptyQuery,

    #[error("attachments or source bodies are forbidden in controlled web search")]
    AttachmentsNotAllowed,

    #[error("outbound content blocked by {category} filter ({rule})")]
    SensitiveContentBlocked { category: String, rule: String },

    #[error("non-GET outbound method blocked: {0}")]
    NonGetBlocked(String),

    #[error("WebSocket outbound upgrade blocked by policy")]
    WebSocketBlocked,

    #[error("domain not in allowlist: {0}")]
    DomainNotAllowed(String),

    #[error("cross-origin redirect blocked: {from_origin} -> {to_origin}")]
    CrossOriginRedirectBlocked {
        from_origin: String,
        to_origin: String,
    },

    #[error("scheme downgrade redirect blocked: {from_scheme} -> {to_scheme}")]
    DowngradeRedirectBlocked {
        from_scheme: String,
        to_scheme: String,
    },

    #[error("redirect chain exceeded maximum of {0} hops")]
    TooManyRedirects(usize),

    #[error("response exceeded maximum allowed size of {limit_bytes} bytes")]
    ResponseTooLarge { limit_bytes: usize },

    #[error("invalid outbound URL: {0}")]
    InvalidUrl(String),

    #[error("upstream HTTP error: {0}")]
    UpstreamHttp(String),

    #[error("proxy internal error: {0}")]
    ProxyIo(String),
}
