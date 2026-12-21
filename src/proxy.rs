use crate::ca::{build_upstream_tls_config, EphemeralCa};
use crate::canary::CanaryEngine;
use crate::config::{strip_port, ExfilAction};
use crate::events::{EventBus, EventKind, EventSeverity, KillSignal};
use crate::shadow::ShadowRegistry;
use crate::sigv4::{try_resign_sigv4, ResignedSigV4};
use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{
    HeaderName, HeaderValue, ACCEPT_ENCODING, AUTHORIZATION, CONTENT_LENGTH, HOST,
    TRANSFER_ENCODING,
};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, ServerName};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::{TlsAcceptor, TlsConnector};

const MAX_REQUEST_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_RESPONSE_BODY_BYTES: usize = 32 * 1024 * 1024;

/// Optional routing override for a hostname (used by `veilcage demo` and offline E2E tests).
#[derive(Debug, Clone)]
pub struct UpstreamOverride {
    pub addr: SocketAddr,
    pub use_tls: bool,
    pub sni_hostname: String,
}

/// Configuration for launching the VeilCage MITM proxy server.
pub struct ProxyOptions {
    pub bind_addr: String,
    pub exfil_action: ExfilAction,
    pub reverse_scrub: bool,
    pub extra_upstream_roots: Vec<CertificateDer<'static>>,
    pub upstream_overrides: HashMap<String, UpstreamOverride>,
}

impl Default for ProxyOptions {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:0".to_string(),
            exfil_action: ExfilAction::Kill,
            reverse_scrub: true,
            extra_upstream_roots: Vec::new(),
            upstream_overrides: HashMap::new(),
        }
    }
}

/// Running handle to a live VeilCage proxy server.
pub struct RunningProxy {
    pub listen_addr: SocketAddr,
    pub ca: Arc<EphemeralCa>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl RunningProxy {
    pub fn proxy_url(&self) -> String {
        format!("http://{}", self.listen_addr)
    }

    pub fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

struct ProxyState {
    registry: Arc<ShadowRegistry>,
    canary: Arc<CanaryEngine>,
    ca: Arc<EphemeralCa>,
    events: EventBus,
    exfil_action: ExfilAction,
    reverse_scrub: bool,
    upstream_tls: Arc<rustls::ClientConfig>,
    upstream_overrides: HashMap<String, UpstreamOverride>,
}

/// Spawn the VeilCage bidirectional HTTP/HTTPS MITM proxy on a background Tokio task.
pub async fn start_proxy(
    registry: Arc<ShadowRegistry>,
    events: EventBus,
    options: ProxyOptions,
) -> Result<RunningProxy> {
    let ca = Arc::new(EphemeralCa::generate()?);
    let canary = Arc::new(CanaryEngine::compile(&registry));
    let upstream_tls = build_upstream_tls_config(&options.extra_upstream_roots)?;

    let listener = TcpListener::bind(&options.bind_addr)
        .await
        .with_context(|| format!("failed to bind VeilCage proxy on {}", options.bind_addr))?;
    let listen_addr = listener.local_addr()?;

    let state = Arc::new(ProxyState {
        registry,
        canary,
        ca: Arc::clone(&ca),
        events,
        exfil_action: options.exfil_action,
        reverse_scrub: options.reverse_scrub,
        upstream_tls,
        upstream_overrides: options.upstream_overrides,
    });

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    break;
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _peer)) => {
                            let state = Arc::clone(&state);
                            tokio::spawn(async move {
                                let io = TokioIo::new(stream);
                                let svc = service_fn(move |req| {
                                    handle_outer_request(req, Arc::clone(&state))
                                });
                                let _ = http1::Builder::new()
                                    .preserve_header_case(true)
                                    .title_case_headers(true)
                                    .serve_connection(io, svc)
                                    .with_upgrades()
                                    .await;
                            });
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    });

    Ok(RunningProxy {
        listen_addr,
        ca,
        shutdown_tx: Some(shutdown_tx),
    })
}

async fn handle_outer_request(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if req.method() == Method::CONNECT {
        return Ok(handle_connect(req, state).await);
    }

    // Plain HTTP proxy request (e.g. `GET http://example.com/path HTTP/1.1`)
    let authority = req
        .uri()
        .authority()
        .map(|a| a.to_string())
        .or_else(|| {
            req.headers()
                .get(HOST)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string())
        })
        .unwrap_or_default();

    if authority.is_empty() {
        return Ok(error_response(
            StatusCode::BAD_REQUEST,
            "missing host authority",
        ));
    }

    let (host, port) = split_host_port(&authority, 80);
    let resp = inspect_swap_and_forward(req, &host, port, false, state).await;
    Ok(resp)
}

async fn handle_connect(req: Request<Incoming>, state: Arc<ProxyState>) -> Response<Full<Bytes>> {
    let started = Instant::now();
    let authority = req
        .uri()
        .authority()
        .map(|a| a.to_string())
        .unwrap_or_else(|| req.uri().to_string());

    if authority.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "CONNECT requires host:port");
    }

    let (host, port) = split_host_port(&authority, 443);

    // Pre-tunnel SNI / hostname canary check (catches DNS/subdomain tunneling like `<hex>.evil.com`)
    if let Some(hit) =
        state
            .canary
            .scan_for_exfiltration(&state.registry, &host, "sni", host.as_bytes())
    {
        return trigger_exfil_response(
            &state,
            &host,
            "CONNECT",
            "/",
            &hit.secret_name,
            hit.encoding.as_str(),
            &hit.location,
            &hit.safe_snippet,
            started,
        );
    }

    let server_cfg = match state.ca.server_config_for_host(&host) {
        Ok(cfg) => cfg,
        Err(e) => {
            state.events.emit(
                EventSeverity::Info,
                EventKind::ProxyError {
                    host: host.clone(),
                    message: format!("cert generation failed: {e}"),
                },
            );
            return error_response(StatusCode::BAD_GATEWAY, "TLS certificate minting failed");
        }
    };

    tokio::spawn(async move {
        match hyper::upgrade::on(req).await {
            Ok(upgraded) => {
                let io = TokioIo::new(upgraded);
                let acceptor = TlsAcceptor::from(server_cfg);
                match acceptor.accept(io).await {
                    Ok(tls_stream) => {
                        let tls_io = TokioIo::new(tls_stream);
                        let host_arc = Arc::new(host);
                        let svc = service_fn(move |inner_req| {
                            let state = Arc::clone(&state);
                            let h = Arc::clone(&host_arc);
                            async move {
                                Ok::<_, hyper::Error>(
                                    inspect_swap_and_forward(inner_req, &h, port, true, state)
                                        .await,
                                )
                            }
                        });

                        let _ = http1::Builder::new()
                            .preserve_header_case(true)
                            .serve_connection(tls_io, svc)
                            .await;
                    }
                    Err(e) => {
                        state.events.emit(
                            EventSeverity::Info,
                            EventKind::ProxyError {
                                host,
                                message: format!("client TLS handshake failed: {e}"),
                            },
                        );
                    }
                }
            }
            Err(e) => {
                state.events.emit(
                    EventSeverity::Info,
                    EventKind::ProxyError {
                        host,
                        message: format!("CONNECT upgrade failed: {e}"),
                    },
                );
            }
        }
    });

    Response::builder()
        .status(StatusCode::OK)
        .body(Full::new(Bytes::new()))
        .expect("valid 200 CONNECT response")
}

async fn inspect_swap_and_forward(
    req: Request<Incoming>,
    target_host: &str,
    target_port: u16,
    use_tls: bool,
    state: Arc<ProxyState>,
) -> Response<Full<Bytes>> {
    let started = Instant::now();
    let method = req.method().clone();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());

    let (mut parts, incoming_body) = req.into_parts();
    let body_bytes = match Limited::new(incoming_body, MAX_REQUEST_BODY_BYTES)
        .collect()
        .await
    {
        Ok(collected) => collected.to_bytes(),
        Err(_) => {
            return error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body exceeds VeilCage inspection limit",
            );
        }
    };

    // =========================================================================
    // STAGE 1: Multi-Encoding Canary Exfiltration Scan (URI + Headers + Body)
    // =========================================================================
    if let Some(hit) = state.canary.scan_for_exfiltration(
        &state.registry,
        target_host,
        "uri",
        path_and_query.as_bytes(),
    ) {
        return trigger_exfil_response(
            &state,
            target_host,
            method.as_str(),
            &path_and_query,
            &hit.secret_name,
            hit.encoding.as_str(),
            &hit.location,
            &hit.safe_snippet,
            started,
        );
    }

    for (name, value) in &parts.headers {
        let loc = format!("header:{}", name.as_str());
        if let Some(hit) =
            state
                .canary
                .scan_for_exfiltration(&state.registry, target_host, &loc, value.as_bytes())
        {
            return trigger_exfil_response(
                &state,
                target_host,
                method.as_str(),
                &path_and_query,
                &hit.secret_name,
                hit.encoding.as_str(),
                &hit.location,
                &hit.safe_snippet,
                started,
            );
        }
    }

    if let Some(hit) =
        state
            .canary
            .scan_for_exfiltration(&state.registry, target_host, "body", &body_bytes)
    {
        return trigger_exfil_response(
            &state,
            target_host,
            method.as_str(),
            &path_and_query,
            &hit.secret_name,
            hit.encoding.as_str(),
            &hit.location,
            &hit.safe_snippet,
            started,
        );
    }

    // =========================================================================
    // STAGE 2: Allowlist-Only Outbound Shadow -> Real Secret Swap (+ AWS SigV4)
    // =========================================================================
    let mut swapped_any = false;

    // 2.0 Protocol-Aware AWS SigV4 Cryptographic On-the-Fly Re-Signer
    let sigv4_resigned: Option<ResignedSigV4> = match try_resign_sigv4(
        &state.registry,
        target_host,
        method.as_str(),
        &path_and_query,
        &parts.headers,
        &body_bytes,
    ) {
        Ok(Some(resigned)) => {
            swapped_any = true;
            state.events.emit(
                EventSeverity::Allow,
                EventKind::SigV4Resigned {
                    service: resigned.service.clone(),
                    region: resigned.region.clone(),
                    host: target_host.to_string(),
                    method: method.to_string(),
                    path: path_and_query.clone(),
                },
            );
            Some(resigned)
        }
        Ok(None) => None,
        Err(e) => {
            state.events.emit(
                EventSeverity::Alert,
                EventKind::ProxyError {
                    host: target_host.to_string(),
                    message: format!("SigV4 re-sign rejected: {e}"),
                },
            );
            return error_response(StatusCode::FORBIDDEN, &format!("SigV4 rejected: {e}"));
        }
    };

    // 2a. URI path/query swap (skip mutating URI if SigV4 already signed the canonical URI)
    let new_pq = if sigv4_resigned.is_some() {
        path_and_query.clone()
    } else {
        let (swapped_pq, uri_swaps) = state
            .registry
            .swap_outbound_text(&path_and_query, target_host);
        for secret_name in uri_swaps {
            swapped_any = true;
            state.events.emit(
                EventSeverity::Allow,
                EventKind::SecretInjected {
                    secret_name,
                    host: target_host.to_string(),
                    method: method.to_string(),
                    path: path_and_query.clone(),
                    location: "uri".to_string(),
                },
            );
        }
        swapped_pq
    };

    // 2b. Header swap (SigV4 + plaintext + HTTP Basic Auth)
    let header_entries: Vec<(HeaderName, HeaderValue)> = parts
        .headers
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let mut new_headers = hyper::HeaderMap::with_capacity(header_entries.len() + 2);

    for (name, val) in header_entries {
        // Strip proxy hop-by-hop headers
        if name.as_str().eq_ignore_ascii_case("proxy-connection")
            || name.as_str().eq_ignore_ascii_case("proxy-authorization")
            || name == TRANSFER_ENCODING
            || name == CONTENT_LENGTH
        {
            continue;
        }

        // Apply AWS SigV4 re-signed Authorization / Session Token without corrupting signature
        if let Some(ref resigned) = sigv4_resigned {
            if name == AUTHORIZATION {
                if let Ok(hv) = HeaderValue::from_str(&resigned.new_authorization) {
                    new_headers.append(name, hv);
                    continue;
                }
            }
            if name.as_str().eq_ignore_ascii_case("x-amz-security-token") {
                if let Some(ref real_tok) = resigned.new_session_token {
                    if let Ok(hv) = HeaderValue::from_str(real_tok) {
                        new_headers.append(name, hv);
                        continue;
                    }
                }
            }
            // Do not mutate any other header signed by SigV4
            if resigned
                .signed_headers
                .iter()
                .any(|h| h.eq_ignore_ascii_case(name.as_str()))
            {
                new_headers.append(name, val);
                continue;
            }
        }

        if let Ok(val_str) = val.to_str() {
            // Check HTTP Basic Auth first (`Authorization: Basic <base64>`)
            if name == AUTHORIZATION
                && val_str
                    .get(..6)
                    .is_some_and(|p| p.eq_ignore_ascii_case("basic "))
            {
                let b64_part = val_str[6..].trim();
                if let Ok(decoded_bytes) = B64_STD.decode(b64_part) {
                    if let Ok(decoded_str) = String::from_utf8(decoded_bytes) {
                        let (swapped_basic, names) =
                            state.registry.swap_outbound_text(&decoded_str, target_host);
                        if !names.is_empty() {
                            swapped_any = true;
                            for secret_name in names {
                                state.events.emit(
                                    EventSeverity::Allow,
                                    EventKind::SecretInjected {
                                        secret_name,
                                        host: target_host.to_string(),
                                        method: method.to_string(),
                                        path: path_and_query.clone(),
                                        location: "header:authorization(basic)".to_string(),
                                    },
                                );
                            }
                            let re_encoded = format!("Basic {}", B64_STD.encode(swapped_basic));
                            if let Ok(hv) = HeaderValue::from_str(&re_encoded) {
                                new_headers.append(name, hv);
                                continue;
                            }
                        }
                    }
                }
            }

            let (swapped_val, names) = state.registry.swap_outbound_text(val_str, target_host);
            if !names.is_empty() {
                swapped_any = true;
                for secret_name in names {
                    state.events.emit(
                        EventSeverity::Allow,
                        EventKind::SecretInjected {
                            secret_name,
                            host: target_host.to_string(),
                            method: method.to_string(),
                            path: path_and_query.clone(),
                            location: format!("header:{}", name.as_str()),
                        },
                    );
                }
                if let Ok(hv) = HeaderValue::from_str(&swapped_val) {
                    new_headers.append(name, hv);
                    continue;
                }
            }
        }
        new_headers.append(name, val);
    }

    // 2c. Body swap (skip mutating body if AWS SigV4 already signed the payload hash)
    let out_body_bytes = if sigv4_resigned.is_some() {
        body_bytes
    } else if let Ok(body_str) = std::str::from_utf8(&body_bytes) {
        let (swapped_body, names) = state.registry.swap_outbound_text(body_str, target_host);
        if !names.is_empty() {
            swapped_any = true;
            for secret_name in names {
                state.events.emit(
                    EventSeverity::Allow,
                    EventKind::SecretInjected {
                        secret_name,
                        host: target_host.to_string(),
                        method: method.to_string(),
                        path: path_and_query.clone(),
                        location: "body".to_string(),
                    },
                );
            }
            Bytes::from(swapped_body)
        } else {
            body_bytes
        }
    } else {
        body_bytes
    };

    // When a real secret was injected and reverse scrubbing is enabled, request uncompressed
    // responses so any echoed secret in JSON/text error bodies can be reliably scrubbed
    // (unless `accept-encoding` was signed in an AWS SigV4 request).
    let accept_encoding_signed = sigv4_resigned.as_ref().is_some_and(|r| {
        r.signed_headers
            .iter()
            .any(|h| h.eq_ignore_ascii_case("accept-encoding"))
    });
    if swapped_any && state.reverse_scrub && !accept_encoding_signed {
        new_headers.remove(ACCEPT_ENCODING);
        new_headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    }

    if !new_headers.contains_key(HOST) {
        let host_hdr = if (use_tls && target_port == 443) || (!use_tls && target_port == 80) {
            target_host.to_string()
        } else {
            format!("{target_host}:{target_port}")
        };
        if let Ok(hv) = HeaderValue::from_str(&host_hdr) {
            new_headers.insert(HOST, hv);
        }
    }

    if !out_body_bytes.is_empty()
        || method == Method::POST
        || method == Method::PUT
        || method == Method::PATCH
    {
        if let Ok(hv) = HeaderValue::from_str(&out_body_bytes.len().to_string()) {
            new_headers.insert(CONTENT_LENGTH, hv);
        }
    }

    parts.headers = new_headers;
    parts.uri = new_pq
        .parse::<Uri>()
        .unwrap_or_else(|_| Uri::from_static("/"));

    let forward_req = Request::from_parts(parts, Full::new(out_body_bytes));

    // =========================================================================
    // STAGE 3: Forward to Upstream Server
    // =========================================================================
    let upstream_resp =
        match forward_upstream(forward_req, target_host, target_port, use_tls, &state).await {
            Ok(r) => r,
            Err(e) => {
                state.events.emit(
                    EventSeverity::Info,
                    EventKind::ProxyError {
                        host: target_host.to_string(),
                        message: format!("upstream request failed: {e}"),
                    },
                );
                return error_response(StatusCode::BAD_GATEWAY, &format!("upstream error: {e}"));
            }
        };

    // =========================================================================
    // STAGE 4: Inbound Reverse Scrubbing (Mask Any Echoed Real Secrets Back)
    // =========================================================================
    let status = upstream_resp.status();
    let (mut resp_parts, resp_incoming) = upstream_resp.into_parts();
    let resp_body = match Limited::new(resp_incoming, MAX_RESPONSE_BODY_BYTES)
        .collect()
        .await
    {
        Ok(c) => c.to_bytes(),
        Err(_) => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                "upstream response exceeded inspection limit",
            );
        }
    };

    let final_body = if state.reverse_scrub {
        let mut scrub_totals: HashMap<String, usize> = HashMap::new();

        // Scrub response headers
        let resp_hdrs: Vec<(HeaderName, HeaderValue)> = resp_parts
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let mut clean_resp_hdrs = hyper::HeaderMap::with_capacity(resp_hdrs.len());
        for (k, v) in resp_hdrs {
            if k == TRANSFER_ENCODING || k == CONTENT_LENGTH {
                continue;
            }
            let (scrubbed_v, counts) = state.registry.scrub_inbound_bytes(v.as_bytes());
            for (name, c) in counts {
                *scrub_totals.entry(name).or_insert(0) += c;
            }
            if let Ok(hv) = HeaderValue::from_bytes(&scrubbed_v) {
                clean_resp_hdrs.append(k, hv);
            } else {
                clean_resp_hdrs.append(k, v);
            }
        }

        // Scrub response body
        let (scrubbed_body, body_counts) = state.registry.scrub_inbound_bytes(&resp_body);
        for (name, c) in body_counts {
            *scrub_totals.entry(name).or_insert(0) += c;
        }

        for (secret_name, occurrences) in scrub_totals {
            state.events.emit(
                EventSeverity::Scrub,
                EventKind::ResponseScrubbed {
                    secret_name,
                    host: target_host.to_string(),
                    occurrences,
                },
            );
        }

        if let Ok(hv) = HeaderValue::from_str(&scrubbed_body.len().to_string()) {
            clean_resp_hdrs.insert(CONTENT_LENGTH, hv);
        }
        resp_parts.headers = clean_resp_hdrs;
        Bytes::from(scrubbed_body)
    } else {
        resp_parts.headers.remove(TRANSFER_ENCODING);
        if let Ok(hv) = HeaderValue::from_str(&resp_body.len().to_string()) {
            resp_parts.headers.insert(CONTENT_LENGTH, hv);
        }
        resp_body
    };

    state.events.emit(
        EventSeverity::Info,
        EventKind::RequestPassed {
            host: target_host.to_string(),
            method: method.to_string(),
            path: path_and_query,
            status: Some(status.as_u16()),
        },
    );

    Response::from_parts(resp_parts, Full::new(final_body))
}

async fn forward_upstream(
    req: Request<Full<Bytes>>,
    target_host: &str,
    target_port: u16,
    default_tls: bool,
    state: &ProxyState,
) -> Result<Response<Incoming>> {
    let host_key = target_host.to_ascii_lowercase();
    let (tcp_stream, use_tls, sni_host) = if let Some(ov) = state.upstream_overrides.get(&host_key)
    {
        let tcp = TcpStream::connect(ov.addr)
            .await
            .with_context(|| format!("connect to override {}", ov.addr))?;
        (tcp, ov.use_tls, ov.sni_hostname.clone())
    } else {
        let addr = format!("{target_host}:{target_port}");
        let tcp = TcpStream::connect(&addr)
            .await
            .with_context(|| format!("connect to {addr}"))?;
        (tcp, default_tls, target_host.to_string())
    };

    if use_tls {
        let connector = TlsConnector::from(Arc::clone(&state.upstream_tls));
        let server_name = ServerName::try_from(sni_host.clone())
            .map_err(|_| anyhow!("invalid TLS SNI hostname `{sni_host}`"))?;
        let tls_stream = connector
            .connect(server_name, tcp_stream)
            .await
            .with_context(|| format!("TLS handshake with upstream `{sni_host}` failed"))?;
        let io = TokioIo::new(tls_stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender.send_request(req).await?;
        Ok(resp)
    } else {
        let io = TokioIo::new(tcp_stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender.send_request(req).await?;
        Ok(resp)
    }
}

#[allow(clippy::too_many_arguments)]
fn trigger_exfil_response(
    state: &ProxyState,
    target_host: &str,
    method: &str,
    path: &str,
    secret_name: &str,
    encoding: &str,
    location: &str,
    safe_snippet: &str,
    started: Instant,
) -> Response<Full<Bytes>> {
    let latency_us = started.elapsed().as_micros() as u64;

    state.events.emit(
        EventSeverity::Alert,
        EventKind::ExfiltrationBlocked {
            secret_name: secret_name.to_string(),
            target_host: target_host.to_string(),
            method: method.to_string(),
            path: path.to_string(),
            encoding: encoding.to_string(),
            location: location.to_string(),
            snippet: safe_snippet.to_string(),
        },
    );

    if state.exfil_action == ExfilAction::Kill {
        let reason =
            format!("Unauthorized exfiltration of {secret_name} ({encoding}) toward {target_host}");
        state.events.emit(
            EventSeverity::Kill,
            EventKind::KillSwitchTriggered {
                reason: reason.clone(),
                secret_name: secret_name.to_string(),
                target_host: target_host.to_string(),
                encoding: encoding.to_string(),
                latency_us,
            },
        );
        state.events.trigger_kill(KillSignal {
            secret_name: secret_name.to_string(),
            target_host: target_host.to_string(),
            encoding: encoding.to_string(),
            reason,
        });
    }

    let body = serde_json::json!({
        "error": "blocked_by_veilcage",
        "action": format!("{:?}", state.exfil_action).to_lowercase(),
        "secret_name": secret_name,
        "target_host": target_host,
        "encoding": encoding,
        "location": location,
        "latency_us": latency_us,
        "message": "VeilCage intercepted an unauthorized secret exfiltration attempt."
    })
    .to_string();

    Response::builder()
        .status(StatusCode::FORBIDDEN)
        .header("content-type", "application/json")
        .header("x-veilcage-blocked", "true")
        .header("connection", "close")
        .body(Full::new(Bytes::from(body)))
        .expect("valid 403 block response")
}

fn error_response(status: StatusCode, msg: &str) -> Response<Full<Bytes>> {
    let body = serde_json::json!({ "error": msg }).to_string();
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .expect("valid error response")
}

fn split_host_port(authority: &str, default_port: u16) -> (String, u16) {
    let clean_host = strip_port(authority).to_string();
    if let Some((_, p)) = authority.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (clean_host, port);
        }
    }
    (clean_host, default_port)
}
