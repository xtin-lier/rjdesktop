use std::sync::LazyLock;

use percent_encoding::percent_decode_str;
use regex::Regex;

use crate::error::EgressError;
use crate::policy::EgressPolicy;

struct SecretRule {
    name: &'static str,
    regex: Regex,
}

static SECRET_RULES: LazyLock<Vec<SecretRule>> = LazyLock::new(|| {
    vec![
        SecretRule {
            name: "gitlab_pat",
            regex: Regex::new(r"glpat-[A-Za-z0-9_\-]{12,}").expect("valid regex"),
        },
        SecretRule {
            name: "api_sk_key",
            regex: Regex::new(r"\bsk-[A-Za-z0-9_\-]{16,}").expect("valid regex"),
        },
        SecretRule {
            name: "aws_access_key",
            regex: Regex::new(r"\bAKIA[0-9A-Z]{16}\b").expect("valid regex"),
        },
        SecretRule {
            name: "github_pat",
            regex: Regex::new(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}\b")
                .expect("valid regex"),
        },
        SecretRule {
            name: "slack_token",
            regex: Regex::new(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}").expect("valid regex"),
        },
        SecretRule {
            name: "jwt_token",
            regex: Regex::new(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")
                .expect("valid regex"),
        },
        SecretRule {
            name: "private_key_pem",
            regex: Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----").expect("valid regex"),
        },
        SecretRule {
            name: "credential_assignment",
            regex: Regex::new(
                r"(?i)(?:api[_-]?key|secret|token|password|passwd|private_key|client_secret|access_token)\s*[:=]\s*[^\s&;]{6,}",
            )
            .expect("valid regex"),
        },
        SecretRule {
            name: "bearer_auth",
            regex: Regex::new(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{12,}").expect("valid regex"),
        },
        SecretRule {
            name: "rj_internal_secret_marker",
            regex: Regex::new(r"(?i)(?:RJ_BROKER_TOKEN|slot_nonce|rj_auth_nonce)")
                .expect("valid regex"),
        },
    ]
});

/// Inspects raw and percent-decoded forms of `text` against secret patterns,
/// project identifiers, and custom sensitive terms.
pub fn check_sensitive_content(text: &str, policy: &EgressPolicy) -> Result<(), EgressError> {
    let decoded = percent_decode_str(text).decode_utf8_lossy();
    let candidates = [text, decoded.as_ref()];

    for candidate in candidates {
        for rule in SECRET_RULES.iter() {
            if rule.regex.is_match(candidate) {
                return Err(EgressError::SensitiveContentBlocked {
                    category: "secret_pattern".to_string(),
                    rule: rule.name.to_string(),
                });
            }
        }

        let lower = candidate.to_ascii_lowercase();
        for (idx, ident) in policy.project_identifiers.iter().enumerate() {
            let trimmed = ident.trim();
            if trimmed.len() >= 3 && lower.contains(&trimmed.to_ascii_lowercase()) {
                return Err(EgressError::SensitiveContentBlocked {
                    category: "project_identifier".to_string(),
                    rule: format!("project_identifier_{idx}"),
                });
            }
        }

        for (idx, term) in policy.sensitive_terms.iter().enumerate() {
            let trimmed = term.trim();
            if !trimmed.is_empty() && lower.contains(&trimmed.to_ascii_lowercase()) {
                return Err(EgressError::SensitiveContentBlocked {
                    category: "sensitive_term".to_string(),
                    rule: format!("sensitive_term_{idx}"),
                });
            }
        }
    }

    Ok(())
}

/// Validates a controlled web search query (01 §8: <= 200 chars, no attachments/source/secrets).
pub fn validate_search_query(
    query: &str,
    has_attachments: bool,
    policy: &EgressPolicy,
) -> Result<(), EgressError> {
    if has_attachments {
        return Err(EgressError::AttachmentsNotAllowed);
    }

    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err(EgressError::EmptyQuery);
    }

    let char_count = query.chars().count();
    if char_count > policy.max_query_chars {
        return Err(EgressError::QueryTooLong {
            len: char_count,
            max: policy.max_query_chars,
        });
    }

    if query.contains('\0') || query.contains('\n') || query.contains('\r') {
        return Err(EgressError::SensitiveContentBlocked {
            category: "multiline_or_binary_payload".to_string(),
            rule: "single_line_query_only".to_string(),
        });
    }

    if query.contains("```") {
        return Err(EgressError::SensitiveContentBlocked {
            category: "source_code_block".to_string(),
            rule: "code_fence_forbidden".to_string(),
        });
    }

    check_sensitive_content(query, policy)
}

/// Masks sensitive terms, project identifiers, and secret matches before writing audit logs.
pub fn redact_for_audit(text: &str, policy: &EgressPolicy) -> String {
    let mut redacted = text.to_string();
    for rule in SECRET_RULES.iter() {
        redacted = rule.regex.replace_all(&redacted, "[REDACTED]").into_owned();
    }
    for term in policy
        .project_identifiers
        .iter()
        .chain(policy.sensitive_terms.iter())
    {
        let trimmed = term.trim();
        if trimmed.len() >= 3 {
            if let Ok(re) = Regex::new(&regex::escape(trimmed)) {
                redacted = re.replace_all(&redacted, "[REDACTED]").into_owned();
            }
            // Case-insensitive fallback
            if let Ok(re_ci) = Regex::new(&format!("(?i){}", regex::escape(trimmed))) {
                redacted = re_ci.replace_all(&redacted, "[REDACTED]").into_owned();
            }
        }
    }
    redacted
}
