use crate::config::{host_matches_pattern, SecretProvider};
use rand::distributions::Alphanumeric;
use rand::rngs::OsRng;
use rand::Rng;
use std::collections::HashMap;
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Wrapper around a sensitive real secret string.
/// - Zeroizes heap memory automatically on Drop.
/// - Never prints the real value in Debug or Display.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// A single registered secret mapped to a unique, format-preserving shadow token.
#[derive(Debug, Clone)]
pub struct ShadowEntry {
    /// Environment variable / logical name (e.g., `OPENAI_API_KEY`).
    pub name: String,
    /// Detected or configured provider.
    pub provider: SecretProvider,
    /// Format-preserving fake token handed to the sandboxed child process.
    pub shadow_token: String,
    /// Real secret value held exclusively in VeilCage memory.
    pub real_secret: SecretString,
    /// Authorized destination host patterns allowed to receive the real secret.
    pub allow_hosts: Vec<String>,
}

impl ShadowEntry {
    pub fn is_host_allowed(&self, host: &str) -> bool {
        self.allow_hosts
            .iter()
            .any(|pattern| host_matches_pattern(host, pattern))
    }
}

/// Generate a high-entropy, format-preserving shadow token so SDK client-side validation passes
/// while keeping the real secret completely absent from child process memory.
pub fn generate_shadow_token(provider: SecretProvider, real_prefix_hint: Option<&str>) -> String {
    let rand_alnum = |len: usize| -> String {
        OsRng
            .sample_iter(&Alphanumeric)
            .take(len)
            .map(char::from)
            .collect()
    };

    let rand_upper_alnum = |len: usize| -> String {
        const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        (0..len)
            .map(|_| {
                let idx = OsRng.gen_range(0..CHARSET.len());
                CHARSET[idx] as char
            })
            .collect()
    };

    match provider {
        SecretProvider::OpenAi => format!("sk-proj-SHDW_{}", rand_alnum(36)),
        SecretProvider::Anthropic => format!("sk-ant-api03-SHDW_{}", rand_alnum(36)),
        SecretProvider::GitHub => format!("ghp_SHDW{}", rand_alnum(32)),
        SecretProvider::Stripe => {
            let prefix = if real_prefix_hint.is_some_and(|s| s.starts_with("sk_test_")) {
                "sk_test_SHDW"
            } else {
                "sk_live_SHDW"
            };
            format!("{prefix}{}", rand_alnum(24))
        }
        SecretProvider::AwsAccessKey => format!("AKIASHADW{}", rand_upper_alnum(11)),
        SecretProvider::AwsSecretKey => format!("SHDW/{}", rand_alnum(35)),
        SecretProvider::Gemini => format!("AIzaSySHDW_{}", rand_alnum(28)),
        SecretProvider::Slack => format!("xoxb-SHDW-{}", rand_alnum(32)),
        SecretProvider::Generic => format!("vc_shdw_{}", rand_alnum(32)),
    }
}

/// Thread-safe immutable snapshot of all active shadow <-> real mappings for a sandbox session.
#[derive(Debug, Clone, Default)]
pub struct ShadowRegistry {
    entries: Vec<ShadowEntry>,
    by_name: HashMap<String, usize>,
}

impl ShadowRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a real secret, generating a fresh format-preserving shadow token.
    pub fn register(
        &mut self,
        name: impl Into<String>,
        real_value: impl Into<String>,
        provider: Option<SecretProvider>,
        allow_hosts: Vec<String>,
    ) -> &ShadowEntry {
        let name = name.into();
        let real_raw = real_value.into();
        let provider = provider.unwrap_or_else(|| SecretProvider::infer(&name, Some(&real_raw)));
        let hosts = if allow_hosts.is_empty() {
            provider.default_allow_hosts()
        } else {
            allow_hosts
        };

        let shadow_token = generate_shadow_token(provider, Some(&real_raw));
        let entry = ShadowEntry {
            name: name.clone(),
            provider,
            shadow_token,
            real_secret: SecretString::new(real_raw),
            allow_hosts: hosts,
        };

        let idx = self.entries.len();
        self.entries.push(entry);
        self.by_name.insert(name, idx);
        &self.entries[idx]
    }

    pub fn entries(&self) -> &[ShadowEntry] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get_by_name(&self, name: &str) -> Option<&ShadowEntry> {
        self.by_name.get(name).map(|&idx| &self.entries[idx])
    }

    /// Return `(ENV_NAME, SHADOW_TOKEN)` pairs to inject into the sandboxed child process.
    pub fn child_env_pairs(&self) -> Vec<(String, String)> {
        self.entries
            .iter()
            .map(|e| (e.name.clone(), e.shadow_token.clone()))
            .collect()
    }

    /// Outbound swap: replace shadow tokens with real secrets ONLY for entries where `target_host`
    /// is explicitly allowlisted. Returns `(new_text, list_of_swapped_secret_names)`.
    pub fn swap_outbound_text(&self, input: &str, target_host: &str) -> (String, Vec<String>) {
        let mut current = input.to_string();
        let mut swapped = Vec::new();

        for entry in &self.entries {
            if entry.is_host_allowed(target_host) && current.contains(&entry.shadow_token) {
                current = current.replace(&entry.shadow_token, entry.real_secret.expose());
                swapped.push(entry.name.clone());
            }
        }
        (current, swapped)
    }

    /// Inbound Reverse Scrubbing: if an upstream server echoes any real secret back in headers or
    /// body, immediately replace it back with its shadow token before forwarding to the child.
    pub fn scrub_inbound_bytes(&self, input: &[u8]) -> (Vec<u8>, Vec<(String, usize)>) {
        // Fast path for valid UTF-8 (covers JSON, HTML, headers, plain text)
        if let Ok(text) = std::str::from_utf8(input) {
            let mut current = text.to_string();
            let mut scrubbed = Vec::new();
            for entry in &self.entries {
                let real = entry.real_secret.expose();
                if real.len() >= 8 {
                    let count = current.matches(real).count();
                    if count > 0 {
                        current = current.replace(real, &entry.shadow_token);
                        scrubbed.push((entry.name.clone(), count));
                    }
                }
            }
            return (current.into_bytes(), scrubbed);
        }

        // Fallback byte-level search for non-UTF-8 payloads
        let mut buf = input.to_vec();
        let mut scrubbed = Vec::new();
        for entry in &self.entries {
            let needle = entry.real_secret.expose().as_bytes();
            if needle.len() < 8 {
                continue;
            }
            let replacement = entry.shadow_token.as_bytes();
            let (replaced, count) = replace_bytes(&buf, needle, replacement);
            if count > 0 {
                buf = replaced;
                scrubbed.push((entry.name.clone(), count));
            }
        }
        (buf, scrubbed)
    }
}

fn replace_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> (Vec<u8>, usize) {
    if needle.is_empty() || haystack.len() < needle.len() {
        return (haystack.to_vec(), 0);
    }
    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0;
    let mut count = 0;
    while i <= haystack.len() - needle.len() {
        if &haystack[i..i + needle.len()] == needle {
            out.extend_from_slice(replacement);
            i += needle.len();
            count += 1;
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out.extend_from_slice(&haystack[i..]);
    (out, count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shadow_tokens_preserve_provider_format() {
        let openai = generate_shadow_token(SecretProvider::OpenAi, None);
        assert!(openai.starts_with("sk-proj-SHDW_"));
        assert!(openai.len() >= 48);

        let gh = generate_shadow_token(SecretProvider::GitHub, None);
        assert!(gh.starts_with("ghp_SHDW"));
        assert_eq!(gh.len(), 40);

        let aws = generate_shadow_token(SecretProvider::AwsAccessKey, None);
        assert!(aws.starts_with("AKIASHADW"));
        assert_eq!(aws.len(), 20);
    }

    #[test]
    fn outbound_swap_only_on_allowlisted_host_and_inbound_scrub() {
        let mut reg = ShadowRegistry::new();
        let shadow = reg
            .register(
                "OPENAI_API_KEY",
                "sk-proj-REAL_SECRET_999999999",
                Some(SecretProvider::OpenAi),
                vec!["api.openai.com".into()],
            )
            .shadow_token
            .clone();

        let header = format!("Bearer {shadow}");
        // Allowed host gets real key
        let (swapped, names) = reg.swap_outbound_text(&header, "api.openai.com");
        assert_eq!(swapped, "Bearer sk-proj-REAL_SECRET_999999999");
        assert_eq!(names, vec!["OPENAI_API_KEY"]);

        // Unauthorized host NEVER gets real key
        let (unswapped, names2) = reg.swap_outbound_text(&header, "evil.example.com");
        assert_eq!(unswapped, header);
        assert!(names2.is_empty());

        // Inbound response echoing real key is scrubbed back to shadow
        let echo = br#"{"debug_auth": "Bearer sk-proj-REAL_SECRET_999999999"}"#;
        let (scrubbed, counts) = reg.scrub_inbound_bytes(echo);
        let scrubbed_str = String::from_utf8(scrubbed).unwrap();
        assert!(!scrubbed_str.contains("REAL_SECRET"));
        assert!(scrubbed_str.contains(&shadow));
        assert_eq!(counts, vec![("OPENAI_API_KEY".to_string(), 1)]);
    }

    #[test]
    fn secret_string_debug_redacts_value() {
        let s = SecretString::new("super-secret-value");
        assert_eq!(format!("{s:?}"), "SecretString([REDACTED])");
        assert_eq!(format!("{s}"), "[REDACTED]");
    }
}
