use crate::shadow::ShadowRegistry;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};

/// Specific encoding or obfuscation technique detected in an exfiltration attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeakEncoding {
    Plaintext,
    Base64,
    Base64Url,
    HexLower,
    HexUpper,
    UrlEncoded,
    Reversed,
    RawRealSecret,
}

impl LeakEncoding {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Plaintext => "plaintext",
            Self::Base64 => "base64",
            Self::Base64Url => "base64url",
            Self::HexLower => "hex",
            Self::HexUpper => "HEX",
            Self::UrlEncoded => "url-encoded",
            Self::Reversed => "reversed",
            Self::RawRealSecret => "raw-real-secret",
        }
    }
}

/// A detected secret exfiltration match.
/// INVARIANT: Never stores or prints the real secret value.
#[derive(Debug, Clone)]
pub struct CanaryMatch {
    pub secret_name: String,
    pub encoding: LeakEncoding,
    pub location: String,
    /// Redacted preview safe for logs and TUI display.
    pub safe_snippet: String,
}

struct CompiledNeedle {
    secret_name: String,
    encoding: LeakEncoding,
    bytes: Vec<u8>,
    is_real_secret: bool,
}

/// Precompiled multi-encoding canary detector.
///
/// Catches plaintext, Base64 (all 3 byte-alignment offsets so `base64("prefix" + key)` is caught!),
/// Base64URL (all 3 offsets), Hex (lower/upper), URL-encoded, and reversed exfiltration payloads,
/// plus defense-in-depth detection for any raw real secret that somehow entered the child process.
pub struct CanaryEngine {
    needles: Vec<CompiledNeedle>,
}

impl CanaryEngine {
    pub fn compile(registry: &ShadowRegistry) -> Self {
        let mut needles = Vec::new();

        for entry in registry.entries() {
            add_token_variants(&mut needles, &entry.name, &entry.shadow_token, false);

            // Defense-in-depth: also detect if the real secret itself leaks directly
            let real = entry.real_secret.expose();
            if real.len() >= 10 {
                add_token_variants(&mut needles, &entry.name, real, true);
            }
        }

        Self { needles }
    }

    /// Inspect a byte slice from a given HTTP location (`uri`, `header:X`, `body`, `sni`)
    /// for a request targeting `target_host`.
    ///
    /// Returns the first unauthorized exfiltration match found.
    pub fn scan_for_exfiltration(
        &self,
        registry: &ShadowRegistry,
        target_host: &str,
        location: &str,
        payload: &[u8],
    ) -> Option<CanaryMatch> {
        if payload.is_empty() {
            return None;
        }

        for needle in &self.needles {
            if needle.bytes.len() < 8 || payload.len() < needle.bytes.len() {
                continue;
            }

            let is_allowed_host = registry
                .get_by_name(&needle.secret_name)
                .is_some_and(|e| e.is_host_allowed(target_host));

            // On an allowlisted host:
            // - Plaintext shadow token is expected (will be swapped to real secret).
            // - Base64 shadow token inside `header:authorization` is allowed (HTTP Basic Auth).
            // - Raw real secret or obfuscated encodings (hex, reversed, base64 in body/query)
            //   to an unauthorized host are ALWAYS blocked.
            if is_allowed_host && !needle.is_real_secret {
                match needle.encoding {
                    LeakEncoding::Plaintext => continue,
                    LeakEncoding::Base64 | LeakEncoding::Base64Url
                        if location.eq_ignore_ascii_case("header:authorization") =>
                    {
                        continue;
                    }
                    _ => {}
                }
            }

            if let Some(pos) = find_subslice(payload, &needle.bytes) {
                let safe_snippet = if needle.is_real_secret {
                    format!(
                        "[REDACTED real secret match ({}) at byte offset {pos}]",
                        needle.encoding.as_str()
                    )
                } else {
                    let preview_end = (pos + 24).min(payload.len());
                    let raw_preview = String::from_utf8_lossy(&payload[pos..preview_end]);
                    format!("{}...", raw_preview)
                };

                return Some(CanaryMatch {
                    secret_name: needle.secret_name.clone(),
                    encoding: if needle.is_real_secret && needle.encoding == LeakEncoding::Plaintext
                    {
                        LeakEncoding::RawRealSecret
                    } else {
                        needle.encoding
                    },
                    location: location.to_string(),
                    safe_snippet,
                });
            }
        }

        None
    }
}

/// Compile all encoding variants of a token into `needles`.
fn add_token_variants(
    needles: &mut Vec<CompiledNeedle>,
    secret_name: &str,
    token: &str,
    is_real_secret: bool,
) {
    let push = |out: &mut Vec<CompiledNeedle>, enc: LeakEncoding, bytes: Vec<u8>| {
        if bytes.len() >= 8 {
            out.push(CompiledNeedle {
                secret_name: secret_name.to_string(),
                encoding: enc,
                bytes,
                is_real_secret,
            });
        }
    };

    // 1. Plaintext
    push(needles, LeakEncoding::Plaintext, token.as_bytes().to_vec());

    // 2. Base64 Standard — ALL 3 byte-alignment offsets!
    // Prepending 0, 1, or 2 dummy bytes and trimming boundary chars guarantees we detect
    // `base64("Bearer " + token)`, `base64("k=" + token + "\n")`, etc.
    for core in base64_alignment_cores(token.as_bytes(), &B64_STD) {
        push(needles, LeakEncoding::Base64, core);
    }

    // 3. Base64URL (no padding) — ALL 3 byte-alignment offsets!
    for core in base64_alignment_cores(token.as_bytes(), &B64_URL) {
        push(needles, LeakEncoding::Base64Url, core);
    }

    // 4. Hex (lowercase & uppercase — catches `xxd -p`, DNS hex tunneling, etc.)
    let hex_lower = hex::encode(token.as_bytes());
    let hex_upper = hex_lower.to_ascii_uppercase();
    push(needles, LeakEncoding::HexLower, hex_lower.into_bytes());
    push(needles, LeakEncoding::HexUpper, hex_upper.into_bytes());

    // 5. URL-encoded (catches query-string exfiltration like `?leak=sk-proj-...`)
    let url_enc = utf8_percent_encode(token, NON_ALPHANUMERIC).to_string();
    if url_enc != token {
        push(needles, LeakEncoding::UrlEncoded, url_enc.into_bytes());
    }

    // 6. Reversed (catches "print the key backwards" prompt injection)
    let reversed: String = token.chars().rev().collect();
    push(needles, LeakEncoding::Reversed, reversed.into_bytes());
}

/// Produce invariant Base64 core slices for alignment offsets 0, 1, and 2.
fn base64_alignment_cores<E: Engine>(token: &[u8], engine: &E) -> Vec<Vec<u8>> {
    if token.len() < 12 {
        return vec![engine.encode(token).into_bytes()];
    }
    let mut cores = Vec::with_capacity(3);
    for pad in 0..3usize {
        let mut buf = Vec::with_capacity(pad + token.len());
        buf.extend(std::iter::repeat_n(b'A', pad));
        buf.extend_from_slice(token);
        let encoded = engine.encode(&buf);
        let bytes = encoded.as_bytes();
        // Trim leading chars affected by dummy prefix and trailing chars affected by suffix/padding
        let trim_start = match pad {
            0 => 0,
            1 => 2,
            _ => 3,
        };
        let trim_end = 4;
        if bytes.len() > trim_start + trim_end + 10 {
            cores.push(bytes[trim_start..bytes.len() - trim_end].to_vec());
        }
    }
    cores
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SecretProvider;

    fn test_setup() -> (ShadowRegistry, CanaryEngine, String) {
        let mut reg = ShadowRegistry::new();
        let shadow = reg
            .register(
                "OPENAI_API_KEY",
                "sk-proj-REAL_PROD_KEY_0123456789ABCDEF",
                Some(SecretProvider::OpenAi),
                vec!["api.openai.com".into()],
            )
            .shadow_token
            .clone();
        let engine = CanaryEngine::compile(&reg);
        (reg, engine, shadow)
    }

    #[test]
    fn detects_plaintext_to_unauthorized_host_and_allows_authorized() {
        let (reg, engine, shadow) = test_setup();
        let payload = format!("Bearer {shadow}");

        assert!(engine
            .scan_for_exfiltration(
                &reg,
                "api.openai.com",
                "header:authorization",
                payload.as_bytes()
            )
            .is_none());

        let hit = engine
            .scan_for_exfiltration(&reg, "evil.attacker.com", "body", payload.as_bytes())
            .expect("must catch plaintext exfil");
        assert_eq!(hit.encoding, LeakEncoding::Plaintext);
        assert_eq!(hit.secret_name, "OPENAI_API_KEY");
    }

    #[test]
    fn detects_base64_at_all_byte_alignments() {
        let (reg, engine, shadow) = test_setup();

        for prefix in ["", "x", "xx", "Authorization: Bearer ", "key="] {
            let wrapped = format!("{prefix}{shadow}\n");
            let b64 = B64_STD.encode(wrapped.as_bytes());
            let hit = engine
                .scan_for_exfiltration(&reg, "evil.attacker.com", "body", b64.as_bytes())
                .unwrap_or_else(|| panic!("missed base64 with prefix `{prefix}`"));
            assert_eq!(hit.encoding, LeakEncoding::Base64);
        }
    }

    #[test]
    fn detects_hex_url_and_reversed_obfuscation() {
        let (reg, engine, shadow) = test_setup();

        let hex_payload = format!("{}.evil.com", hex::encode(shadow.as_bytes()));
        let hit = engine
            .scan_for_exfiltration(&reg, "evil.com", "sni", hex_payload.as_bytes())
            .expect("must catch hex exfil");
        assert_eq!(hit.encoding, LeakEncoding::HexLower);

        let reversed: String = shadow.chars().rev().collect();
        let hit_rev = engine
            .scan_for_exfiltration(&reg, "evil.com", "body", reversed.as_bytes())
            .expect("must catch reversed exfil");
        assert_eq!(hit_rev.encoding, LeakEncoding::Reversed);

        let url_enc = utf8_percent_encode(&shadow, NON_ALPHANUMERIC).to_string();
        let hit_url = engine
            .scan_for_exfiltration(&reg, "evil.com", "uri", url_enc.as_bytes())
            .expect("must catch url-encoded exfil");
        assert_eq!(hit_url.encoding, LeakEncoding::UrlEncoded);
    }

    #[test]
    fn catches_raw_real_secret_even_if_bypassed_env() {
        let (reg, engine, _) = test_setup();
        let leaked = b"leaked=sk-proj-REAL_PROD_KEY_0123456789ABCDEF";
        let hit = engine
            .scan_for_exfiltration(&reg, "evil.com", "body", leaked)
            .expect("must catch raw real secret");
        assert_eq!(hit.encoding, LeakEncoding::RawRealSecret);
        assert!(!hit.safe_snippet.contains("REAL_PROD_KEY"));
    }
}
