use anyhow::{Context, Result};
use dashmap::DashMap;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use time::{Duration, OffsetDateTime};

/// Ephemeral session Root Certificate Authority + cached dynamic per-host leaf cert issuer.
///
/// The CA private key exists ONLY in memory for the lifetime of the VeilCage session and is
/// never written to disk; only the public Root CA certificate `.pem` is exported to a temporary
/// file so sandboxed child processes trust VeilCage's local MITM TLS termination.
pub struct EphemeralCa {
    ca_cert: Certificate,
    ca_key: KeyPair,
    ca_cert_der: CertificateDer<'static>,
    ca_pem: String,
    cache: DashMap<String, Arc<ServerConfig>>,
}

impl EphemeralCa {
    /// Generate a fresh in-memory ECDSA P-256 Root CA for this sandbox session.
    pub fn generate() -> Result<Self> {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        params
            .distinguished_name
            .push(DnType::CommonName, "VeilCage Ephemeral Session CA");
        params
            .distinguished_name
            .push(DnType::OrganizationName, "VeilCage Shadow Sandbox");

        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::minutes(5);
        params.not_after = now + Duration::days(2);

        let ca_key = KeyPair::generate().context("failed to generate ephemeral CA keypair")?;
        let ca_cert = params
            .self_signed(&ca_key)
            .context("failed to self-sign ephemeral CA cert")?;
        let ca_cert_der = ca_cert.der().clone();
        let ca_pem = ca_cert.pem();

        Ok(Self {
            ca_cert,
            ca_key,
            ca_cert_der,
            ca_pem,
            cache: DashMap::new(),
        })
    }

    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    pub fn ca_cert_der(&self) -> CertificateDer<'static> {
        self.ca_cert_der.clone()
    }

    /// Write the public CA certificate PEM to disk so child runtimes (`curl`, `node`, `python`, etc.)
    /// can trust it via `SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS`.
    pub fn write_public_pem(&self, path: &Path) -> Result<PathBuf> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, &self.ca_pem)
            .with_context(|| format!("failed to write CA cert to {}", path.display()))?;
        Ok(path.to_path_buf())
    }

    /// Issue (or retrieve from cache) a `rustls::ServerConfig` signed for `hostname`.
    pub fn server_config_for_host(&self, hostname: &str) -> Result<Arc<ServerConfig>> {
        let normalized = hostname.to_ascii_lowercase();
        if let Some(existing) = self.cache.get(&normalized) {
            return Ok(Arc::clone(existing.value()));
        }

        let mut leaf_params = CertificateParams::new(vec![normalized.clone()])
            .with_context(|| format!("invalid SAN hostname `{normalized}`"))?;
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, normalized.clone());
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

        let now = OffsetDateTime::now_utc();
        leaf_params.not_before = now - Duration::minutes(5);
        leaf_params.not_after = now + Duration::days(2);

        let leaf_key = KeyPair::generate().context("failed to generate leaf keypair")?;
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &self.ca_cert, &self.ca_key)
            .with_context(|| format!("failed to sign leaf cert for `{normalized}`"))?;

        let cert_chain = vec![leaf_cert.der().clone(), self.ca_cert_der.clone()];
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .context("failed to configure TLS versions")?
            .with_no_client_auth()
            .with_single_cert(cert_chain, key_der)
            .context("failed to build rustls ServerConfig")?;

        // Force HTTP/1.1 inside the local MITM tunnel for universal client compatibility
        config.alpn_protocols = vec![b"http/1.1".to_vec()];

        let arc = Arc::new(config);
        self.cache.insert(normalized, Arc::clone(&arc));
        Ok(arc)
    }
}

/// Build a `rustls::ClientConfig` for upstream HTTPS connections, trusting standard WebPKI roots
/// plus any extra local root certificates (used by `veilcage demo` and integration tests).
pub fn build_upstream_tls_config(
    extra_roots: &[CertificateDer<'static>],
) -> Result<Arc<rustls::ClientConfig>> {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for cert in extra_roots {
        root_store
            .add(cert.clone())
            .context("failed to add extra root cert to upstream trust store")?;
    }

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("failed to configure upstream TLS versions")?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

    Ok(Arc::new(cfg))
}
