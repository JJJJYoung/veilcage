use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Policy action taken when a shadow secret attempts to leave toward an unauthorized host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExfilAction {
    /// Block the request with HTTP 403 AND immediately terminate the entire child process tree.
    #[default]
    Kill,
    /// Block the request with HTTP 403 and emit an alert while keeping the child process running.
    Block,
}

/// Recognized API providers for format-preserving shadow generation and default host allowlists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecretProvider {
    OpenAi,
    Anthropic,
    GitHub,
    Stripe,
    AwsAccessKey,
    AwsSecretKey,
    Gemini,
    Slack,
    #[default]
    Generic,
}

impl SecretProvider {
    /// Infer the most likely provider from an environment variable name or real key prefix.
    pub fn infer(env_name: &str, real_value: Option<&str>) -> Self {
        let upper = env_name.to_ascii_uppercase();
        if let Some(val) = real_value {
            if val.starts_with("sk-ant-") {
                return Self::Anthropic;
            }
            if val.starts_with("sk-proj-") || val.starts_with("sk-") && upper.contains("OPENAI") {
                return Self::OpenAi;
            }
            if val.starts_with("ghp_") || val.starts_with("github_pat_") || val.starts_with("gho_")
            {
                return Self::GitHub;
            }
            if val.starts_with("sk_live_") || val.starts_with("sk_test_") {
                return Self::Stripe;
            }
            if val.starts_with("AKIA") || val.starts_with("ASIA") {
                return Self::AwsAccessKey;
            }
            if val.starts_with("AIza") {
                return Self::Gemini;
            }
            if val.starts_with("xoxb-") || val.starts_with("xoxp-") {
                return Self::Slack;
            }
        }

        if upper.contains("OPENAI") {
            Self::OpenAi
        } else if upper.contains("ANTHROPIC") || upper.contains("CLAUDE") {
            Self::Anthropic
        } else if upper.contains("GITHUB") || upper == "GH_TOKEN" {
            Self::GitHub
        } else if upper.contains("STRIPE") {
            Self::Stripe
        } else if upper.contains("AWS_ACCESS_KEY") {
            Self::AwsAccessKey
        } else if upper.contains("AWS_SECRET") {
            Self::AwsSecretKey
        } else if upper.contains("GEMINI") || upper.contains("GOOGLE_API") {
            Self::Gemini
        } else if upper.contains("SLACK") {
            Self::Slack
        } else {
            Self::Generic
        }
    }

    /// Sensible default allowlisted destination hosts for each provider.
    pub fn default_allow_hosts(&self) -> Vec<String> {
        match self {
            Self::OpenAi => vec!["api.openai.com".into()],
            Self::Anthropic => vec!["api.anthropic.com".into()],
            Self::GitHub => vec![
                "api.github.com".into(),
                "github.com".into(),
                "uploads.github.com".into(),
            ],
            Self::Stripe => vec!["api.stripe.com".into()],
            Self::AwsAccessKey | Self::AwsSecretKey => vec!["*.amazonaws.com".into()],
            Self::Gemini => vec!["generativelanguage.googleapis.com".into()],
            Self::Slack => vec!["slack.com".into(), "*.slack.com".into()],
            Self::Generic => vec![],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyConfig {
    #[serde(default = "default_bind_addr")]
    pub bind_addr: String,
    #[serde(default)]
    pub exfil_action: ExfilAction,
    #[serde(default = "default_true")]
    pub reverse_scrub: bool,
    #[serde(default)]
    pub audit_log: Option<String>,
}

fn default_bind_addr() -> String {
    "127.0.0.1:0".to_string()
}

fn default_true() -> bool {
    true
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            bind_addr: default_bind_addr(),
            exfil_action: ExfilAction::Kill,
            reverse_scrub: true,
            audit_log: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretRule {
    #[serde(default)]
    pub provider: Option<SecretProvider>,
    #[serde(default)]
    pub allow_hosts: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VeilConfig {
    #[serde(default)]
    pub proxy: ProxyConfig,
    #[serde(default)]
    pub secrets: BTreeMap<String, SecretRule>,
}

impl VeilConfig {
    pub fn load_from_path(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read config at {}", path.display()))?;
        let cfg: VeilConfig = toml::from_str(&raw)
            .with_context(|| format!("failed to parse TOML config at {}", path.display()))?;
        Ok(cfg)
    }

    pub fn load_or_default(path: Option<&Path>) -> Result<Self> {
        if let Some(p) = path {
            return Self::load_from_path(p);
        }
        let default_path = Path::new("veilcage.toml");
        if default_path.exists() {
            Self::load_from_path(default_path)
        } else {
            Ok(Self::default())
        }
    }

    /// Resolve allowlist hosts for a given secret name, combining explicit rules with provider defaults.
    pub fn allow_hosts_for(&self, env_name: &str, provider: SecretProvider) -> Vec<String> {
        if let Some(rule) = self.secrets.get(env_name) {
            if !rule.allow_hosts.is_empty() {
                return rule.allow_hosts.clone();
            }
        }
        provider.default_allow_hosts()
    }
}

/// Check if a destination hostname (without port) matches an allowlist pattern.
/// Supports exact matches (`api.openai.com`) and wildcard subdomains (`*.amazonaws.com`).
pub fn host_matches_pattern(host: &str, pattern: &str) -> bool {
    let host = strip_port(host).to_ascii_lowercase();
    let pattern = strip_port(pattern).to_ascii_lowercase();

    if host == pattern {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        // Must match a strict subdomain (e.g., `s3.amazonaws.com` matches `*.amazonaws.com`,
        // but `evilamazonaws.com` must NEVER match!).
        if let Some(prefix) = host.strip_suffix(suffix) {
            return prefix.ends_with('.') && prefix.len() > 1;
        }
    }
    false
}

/// Strip optional `:port` from host headers or authority strings (handling IPv6 brackets too).
pub fn strip_port(authority: &str) -> &str {
    if authority.starts_with('[') {
        if let Some(end) = authority.find(']') {
            return &authority[..=end];
        }
        return authority;
    }
    match authority.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => h,
        _ => authority,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_matching_prevents_suffix_spoofing() {
        assert!(host_matches_pattern("api.openai.com", "api.openai.com"));
        assert!(host_matches_pattern("API.OPENAI.COM:443", "api.openai.com"));
        assert!(!host_matches_pattern(
            "api.openai.com.evil.com",
            "api.openai.com"
        ));
        assert!(!host_matches_pattern(
            "evil-api.openai.com",
            "api.openai.com"
        ));

        assert!(host_matches_pattern(
            "s3.us-east-1.amazonaws.com",
            "*.amazonaws.com"
        ));
        assert!(!host_matches_pattern("amazonaws.com", "*.amazonaws.com"));
        assert!(!host_matches_pattern(
            "evilamazonaws.com",
            "*.amazonaws.com"
        ));
    }
}
