use crate::config::SecretProvider;
use crate::shadow::ShadowRegistry;
use anyhow::{anyhow, Result};
use hyper::header::{HeaderName, HeaderValue, AUTHORIZATION, HOST};
use hyper::HeaderMap;
use ring::{digest, hmac};

/// Parsed fields from an `Authorization: AWS4-HMAC-SHA256 ...` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSigV4Auth {
    pub access_key: String,
    pub date: String,
    pub region: String,
    pub service: String,
    pub signed_headers: Vec<String>,
    pub signature: String,
}

/// Outcome of a successful AWS SigV4 shadow-to-real cryptographic re-signing operation.
#[derive(Debug, Clone)]
pub struct ResignedSigV4 {
    pub service: String,
    pub region: String,
    pub new_authorization: String,
    pub signed_headers: Vec<String>,
    pub new_session_token: Option<String>,
}

/// Parse an `Authorization: AWS4-HMAC-SHA256 ...` header into its components.
pub fn parse_sigv4_authorization(header_val: &str) -> Option<ParsedSigV4Auth> {
    let rest = header_val.trim().strip_prefix("AWS4-HMAC-SHA256")?.trim();

    let mut credential: Option<&str> = None;
    let mut signed_headers: Option<&str> = None;
    let mut signature: Option<&str> = None;

    for part in rest.split(',') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix("Credential=") {
            credential = Some(v.trim());
        } else if let Some(v) = part.strip_prefix("SignedHeaders=") {
            signed_headers = Some(v.trim());
        } else if let Some(v) = part.strip_prefix("Signature=") {
            signature = Some(v.trim());
        }
    }

    let cred_parts: Vec<&str> = credential?.split('/').collect();
    if cred_parts.len() != 5 || cred_parts[4] != "aws4_request" {
        return None;
    }

    let signed: Vec<String> = signed_headers?
        .split(';')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if signed.is_empty() {
        return None;
    }

    Some(ParsedSigV4Auth {
        access_key: cred_parts[0].to_string(),
        date: cred_parts[1].to_string(),
        region: cred_parts[2].to_string(),
        service: cred_parts[3].to_string(),
        signed_headers: signed,
        signature: signature?.to_ascii_lowercase(),
    })
}

/// Compute an AWS SigV4 (`AWS4-HMAC-SHA256`) signature and full `Authorization` header value.
#[allow(clippy::too_many_arguments)]
pub fn compute_sigv4_authorization(
    method: &str,
    path_and_query: &str,
    headers: &HeaderMap,
    fallback_host: &str,
    body: &[u8],
    access_key: &str,
    secret_key: &str,
    amz_date: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
    signed_headers: &[String],
) -> Result<(String, String)> {
    let (raw_path, raw_query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, q),
        None => (path_and_query, ""),
    };

    let canonical_uri = if raw_path.is_empty() { "/" } else { raw_path };
    let canonical_query = build_canonical_query(raw_query);

    let mut canonical_headers = String::new();
    for hname in signed_headers {
        let mut vals: Vec<String> = headers
            .get_all(hname.as_str())
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(collapse_whitespace)
            .collect();

        if vals.is_empty() && hname == "host" {
            vals.push(fallback_host.to_string());
        }

        canonical_headers.push_str(hname);
        canonical_headers.push(':');
        canonical_headers.push_str(&vals.join(","));
        canonical_headers.push('\n');
    }

    let signed_headers_str = signed_headers.join(";");

    let payload_hash = headers
        .get("x-amz-content-sha256")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| sha256_hex(body));

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers_str}\n{payload_hash}"
    );

    let credential_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_date = hmac_sha256(
        format!("AWS4{secret_key}").as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");

    let sig_bytes = hmac_sha256(&k_signing, string_to_sign.as_bytes());
    let sig_hex = hex::encode(sig_bytes);

    let auth_header = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, SignedHeaders={signed_headers_str}, Signature={sig_hex}"
    );

    Ok((sig_hex, auth_header))
}

/// Inspect an outgoing HTTP request. If it carries an AWS SigV4 header signed with a registered
/// shadow `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY` and targets an allowlisted AWS host:
/// 1. Cryptographically verifies the incoming signature against the shadow secret key.
/// 2. Re-signs the exact canonical request on-the-fly using the real AWS credentials.
/// 3. Returns the replacement `Authorization` (and optional `x-amz-security-token`) header.
///
/// Returns:
/// - `Ok(None)` if this request is not a shadowed SigV4 request.
/// - `Ok(Some(ResignedSigV4))` if verified and re-signed cleanly.
/// - `Err(...)` if the shadow signature was forged/invalid or paired credentials are missing.
pub fn try_resign_sigv4(
    registry: &ShadowRegistry,
    target_host: &str,
    method: &str,
    path_and_query: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Option<ResignedSigV4>> {
    let Some(auth_val) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return Ok(None);
    };

    let Some(parsed) = parse_sigv4_authorization(auth_val) else {
        return Ok(None);
    };

    // Match the shadow AWS Access Key ID in our registry
    let Some(access_entry) = registry
        .entries()
        .iter()
        .find(|e| e.shadow_token == parsed.access_key)
    else {
        return Ok(None);
    };

    if !access_entry.is_host_allowed(target_host) {
        return Err(anyhow!(
            "SigV4 host `{target_host}` is not allowlisted for `{}`",
            access_entry.name
        ));
    }

    // Locate the paired AWS Secret Access Key entry
    let secret_entry = registry
        .get_by_name("AWS_SECRET_ACCESS_KEY")
        .or_else(|| {
            registry
                .entries()
                .iter()
                .find(|e| e.provider == SecretProvider::AwsSecretKey)
        })
        .ok_or_else(|| {
            anyhow!(
                "matched shadow `{}` but no paired AWS_SECRET_ACCESS_KEY is registered",
                access_entry.name
            )
        })?;

    if !secret_entry.is_host_allowed(target_host) {
        return Err(anyhow!(
            "SigV4 host `{target_host}` is not allowlisted for `{}`",
            secret_entry.name
        ));
    }

    let amz_date = headers
        .get("x-amz-date")
        .or_else(|| headers.get("date"))
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| anyhow!("SigV4 request missing `x-amz-date` header"))?
        .trim()
        .to_string();

    let fallback_host = headers
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or(target_host);

    // 1. Cryptographically verify that the child signed this request with the shadow secret
    let (expected_shadow_sig, _) = compute_sigv4_authorization(
        method,
        path_and_query,
        headers,
        fallback_host,
        body,
        &access_entry.shadow_token,
        &secret_entry.shadow_token,
        &amz_date,
        &parsed.date,
        &parsed.region,
        &parsed.service,
        &parsed.signed_headers,
    )?;

    if !constant_time_eq(expected_shadow_sig.as_bytes(), parsed.signature.as_bytes()) {
        return Err(anyhow!(
            "incoming AWS SigV4 shadow signature verification failed — refusing to re-sign"
        ));
    }

    // 2. If `x-amz-security-token` holds a shadowed AWS_SESSION_TOKEN, swap it before re-signing
    let mut resign_headers = headers.clone();
    let mut new_session_token: Option<String> = None;
    if let Some(session_entry) = registry.get_by_name("AWS_SESSION_TOKEN") {
        if session_entry.is_host_allowed(target_host) {
            if let Some(tok_val) = headers
                .get("x-amz-security-token")
                .and_then(|v| v.to_str().ok())
            {
                if tok_val.contains(&session_entry.shadow_token) {
                    let swapped = tok_val.replace(
                        &session_entry.shadow_token,
                        session_entry.real_secret.expose(),
                    );
                    if let Ok(hv) = HeaderValue::from_str(&swapped) {
                        resign_headers.insert(HeaderName::from_static("x-amz-security-token"), hv);
                        new_session_token = Some(swapped);
                    }
                }
            }
        }
    }

    // 3. Re-sign the exact canonical request with REAL AWS credentials
    let (_, real_auth_header) = compute_sigv4_authorization(
        method,
        path_and_query,
        &resign_headers,
        fallback_host,
        body,
        access_entry.real_secret.expose(),
        secret_entry.real_secret.expose(),
        &amz_date,
        &parsed.date,
        &parsed.region,
        &parsed.service,
        &parsed.signed_headers,
    )?;

    Ok(Some(ResignedSigV4 {
        service: parsed.service,
        region: parsed.region,
        new_authorization: real_auth_header,
        signed_headers: parsed.signed_headers,
        new_session_token,
    }))
}

fn build_canonical_query(raw_query: &str) -> String {
    if raw_query.is_empty() {
        return String::new();
    }
    let mut pairs: Vec<(String, String)> = raw_query
        .split('&')
        .filter(|s| !s.is_empty())
        .map(|part| match part.split_once('=') {
            Some((k, v)) => (k.to_string(), v.to_string()),
            None => (part.to_string(), String::new()),
        })
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn collapse_whitespace(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_space = false;
    for ch in s.trim().chars() {
        if ch == ' ' || ch == '\t' {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out
}

fn sha256_hex(data: &[u8]) -> String {
    let d = digest::digest(&digest::SHA256, data);
    hex::encode(d.as_ref())
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&k, msg).as_ref().to_vec()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Official AWS Signature Version 4 test vector (GetObject / IAM example from AWS docs).
    #[test]
    fn matches_official_aws_sigv4_reference_vector() {
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static("iam.amazonaws.com"));
        headers.insert(
            HeaderName::from_static("content-type"),
            HeaderValue::from_static("application/x-www-form-urlencoded; charset=utf-8"),
        );
        headers.insert(
            HeaderName::from_static("x-amz-date"),
            HeaderValue::from_static("20150830T123600Z"),
        );

        let signed_headers = vec![
            "content-type".to_string(),
            "host".to_string(),
            "x-amz-date".to_string(),
        ];

        let (sig, _) = compute_sigv4_authorization(
            "GET",
            "/?Action=ListUsers&Version=2010-05-08",
            &headers,
            "iam.amazonaws.com",
            b"",
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            "20150830T123600Z",
            "20150830",
            "us-east-1",
            "iam",
            &signed_headers,
        )
        .unwrap();

        assert_eq!(
            sig,
            "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
        );
    }

    #[test]
    fn resigns_valid_shadow_sigv4_and_rejects_forged_signature() {
        let dummy_real_ak = concat!("AKIA", "DEMO00000000TEST");
        let dummy_real_sk = concat!("demo-aws-secret-key-", "0123456789abcdef-test");

        let mut reg = ShadowRegistry::new();
        let shadow_ak = reg
            .register(
                "AWS_ACCESS_KEY_ID",
                dummy_real_ak,
                Some(SecretProvider::AwsAccessKey),
                vec!["*.amazonaws.com".into()],
            )
            .shadow_token
            .clone();
        let shadow_sk = reg
            .register(
                "AWS_SECRET_ACCESS_KEY",
                dummy_real_sk,
                Some(SecretProvider::AwsSecretKey),
                vec!["*.amazonaws.com".into()],
            )
            .shadow_token
            .clone();

        let body = br#"{"prompt":"hello bedrock"}"#;
        let mut headers = HeaderMap::new();
        headers.insert(
            HOST,
            HeaderValue::from_static("bedrock-runtime.us-east-1.amazonaws.com"),
        );
        headers.insert(
            HeaderName::from_static("x-amz-date"),
            HeaderValue::from_static("20261221T020000Z"),
        );
        let signed = vec!["host".to_string(), "x-amz-date".to_string()];

        let (_, shadow_auth) = compute_sigv4_authorization(
            "POST",
            "/model/anthropic.claude-v4/invoke",
            &headers,
            "bedrock-runtime.us-east-1.amazonaws.com",
            body,
            &shadow_ak,
            &shadow_sk,
            "20261221T020000Z",
            "20261221",
            "us-east-1",
            "bedrock",
            &signed,
        )
        .unwrap();
        headers.insert(AUTHORIZATION, HeaderValue::from_str(&shadow_auth).unwrap());

        // Re-sign should succeed and match real credentials
        let resigned = try_resign_sigv4(
            &reg,
            "bedrock-runtime.us-east-1.amazonaws.com",
            "POST",
            "/model/anthropic.claude-v4/invoke",
            &headers,
            body,
        )
        .unwrap()
        .expect("must re-sign valid shadow SigV4");

        let (_, expected_real_auth) = compute_sigv4_authorization(
            "POST",
            "/model/anthropic.claude-v4/invoke",
            &headers,
            "bedrock-runtime.us-east-1.amazonaws.com",
            body,
            dummy_real_ak,
            dummy_real_sk,
            "20261221T020000Z",
            "20261221",
            "us-east-1",
            "bedrock",
            &signed,
        )
        .unwrap();

        assert_eq!(resigned.service, "bedrock");
        assert_eq!(resigned.region, "us-east-1");
        assert_eq!(resigned.new_authorization, expected_real_auth);

        // Tampered body must FAIL shadow signature verification!
        let err = try_resign_sigv4(
            &reg,
            "bedrock-runtime.us-east-1.amazonaws.com",
            "POST",
            "/model/anthropic.claude-v4/invoke",
            &headers,
            b"tampered body!",
        );
        assert!(err.is_err());
    }
}
