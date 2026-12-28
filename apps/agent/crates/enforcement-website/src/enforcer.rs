//! [`WebsiteFilterEnforcer`] — implements [`Enforcer`] using the OS hosts file.

use std::collections::HashSet;

use tracing::{info, warn};

use veyonix_enforcement::{EnforcementContext, EnforcementError, EnforcementResult, Enforcer};

use crate::hosts::{
    hosts_path, hosts_write_mutex, read_unmanaged_section, write_with_named_block,
    FOCUS_MANAGED_BEGIN, FOCUS_MANAGED_END, MANAGED_BEGIN, MANAGED_END,
};
use crate::rule::WebsiteFilterRule;

/// Strictly validate an RFC 1123 hostname before writing to the OS hosts file.
/// Prevents newline injection, whitespace splitting, comment injection, and malformed entries.
pub fn is_valid_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 {
        return false;
    }
    if domain.starts_with('.') || domain.ends_with('.') || !domain.contains('.') {
        return false;
    }
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return false;
        }
    }
    true
}

/// Enforcer that blocks domains by injecting `0.0.0.0` entries into the OS
/// hosts file inside an isolated delimiter section (`VEYONIX-MANAGED` for global
/// policy or `VEYONIX-FOCUS-MANAGED` for Focus Mode — T0K-RUST-011).
pub struct WebsiteFilterEnforcer {
    begin_marker: &'static str,
    end_marker: &'static str,
}

impl WebsiteFilterEnforcer {
    pub fn new() -> Self {
        Self {
            begin_marker: MANAGED_BEGIN,
            end_marker: MANAGED_END,
        }
    }

    /// Creates an isolated delegate enforcer for Focus Mode so lifting Focus Mode
    /// never removes permanent organization website filter entries.
    pub fn new_focus_mode() -> Self {
        Self {
            begin_marker: FOCUS_MANAGED_BEGIN,
            end_marker: FOCUS_MANAGED_END,
        }
    }
}

impl Default for WebsiteFilterEnforcer {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl Enforcer for WebsiteFilterEnforcer {
    fn name(&self) -> &'static str {
        "website_filter"
    }

    async fn apply(&self, ctx: &EnforcementContext) -> Result<EnforcementResult, EnforcementError> {
        // Collect all domains from enabled rules
        let mut domains: HashSet<String> = HashSet::new();

        for rule in ctx.rules.iter().filter(|r| r.enabled) {
            match serde_json::from_value::<WebsiteFilterRule>(rule.payload.clone()) {
                Ok(wf_rule) => {
                    for domain in &wf_rule.domains {
                        let d = domain.trim().to_lowercase();
                        if !is_valid_domain(&d) {
                            warn!(domain = %domain, rule_id = %rule.id, "rejecting invalid domain in website_filter rule");
                            continue;
                        }
                        domains.insert(d.clone());
                        if wf_rule.also_block_www && !d.starts_with("www.") {
                            domains.insert(format!("www.{}", d));
                        }
                    }
                }
                Err(e) => {
                    warn!(rule_id = %rule.id, error = %e, "failed to parse website_filter rule — skipping");
                }
            }
        }

        let mut sorted_domains: Vec<String> = domains.into_iter().collect();
        sorted_domains.sort();

        let managed_entries: Vec<String> = sorted_domains
            .iter()
            .map(|d| format!("0.0.0.0 {}", d))
            .collect();

        let rules_applied = managed_entries.len();
        let path = hosts_path();
        let begin_marker = self.begin_marker;
        let end_marker = self.end_marker;

        // T0K-RUST-011 / T0K-RUST-012: Serialize concurrent hosts-file updates across
        // global & focus enforcers and execute blocking file I/O on spawn_blocking.
        let _lock = hosts_write_mutex().lock().await;
        tokio::task::spawn_blocking(move || -> Result<(), EnforcementError> {
            let (before, after) = read_unmanaged_section(&path, begin_marker, end_marker)?;
            write_with_named_block(
                &path,
                begin_marker,
                end_marker,
                &before,
                &managed_entries,
                &after,
            )
        })
        .await
        .map_err(|e| EnforcementError::ModuleFailed {
            module: "website_filter",
            reason: format!("hosts write task failed: {e}"),
        })??;

        info!(
            domains = rules_applied,
            device_id = %ctx.device_id,
            policy_version = ctx.policy_version,
            "website filter applied"
        );

        Ok(EnforcementResult {
            rules_applied,
            rules_removed: 0,
            summary: Some(format!("blocking {} domains", rules_applied)),
        })
    }

    async fn rollback(&self) -> Result<(), EnforcementError> {
        let path = hosts_path();

        // If the hosts file doesn't exist or isn't writable (e.g. in tests
        // without elevation), treat this as a no-op rather than an error.
        if !path.exists() {
            tracing::warn!(path = %path.display(), "website filter: hosts file not found during rollback — skipping");
            return Ok(());
        }

        let begin_marker = self.begin_marker;
        let end_marker = self.end_marker;
        let _lock = hosts_write_mutex().lock().await;
        tokio::task::spawn_blocking(move || -> Result<(), EnforcementError> {
            let (before, after) = match read_unmanaged_section(&path, begin_marker, end_marker) {
                Ok(v) => v,
                Err(EnforcementError::Io(ref e))
                    if e.kind() == std::io::ErrorKind::PermissionDenied =>
                {
                    tracing::warn!("website filter: permission denied reading hosts file during rollback — skipping");
                    return Ok(());
                }
                Err(e) => return Err(e),
            };

            write_with_named_block(&path, begin_marker, end_marker, &before, &[], &after)
        })
        .await
        .map_err(|e| EnforcementError::RollbackFailed {
            module: "website_filter",
            reason: format!("hosts rollback task failed: {e}"),
        })??;
        tracing::info!("website filter: hosts file block removed");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_rfc1123_domains_and_blocks_hosts_injection() {
        assert!(is_valid_domain("youtube.com"));
        assert!(is_valid_domain("sub-domain.example.co.uk"));

        // Reject newline/hosts-file injections, comments, whitespace, and malformed labels
        assert!(!is_valid_domain("evil.com\n127.0.0.1 bank.com"));
        assert!(!is_valid_domain("evil.com 127.0.0.1"));
        assert!(!is_valid_domain("#comment.com"));
        assert!(!is_valid_domain("-bad.com"));
        assert!(!is_valid_domain("localhost"));
        assert!(!is_valid_domain(""));
    }
}
