use crate::error::{CurlCode, RcurlError, Result};
use crate::types::{CertInfo, TlsConfig, TlsVersionPref};
use aws_lc_rs::signature as aws_sig;
use base64::Engine;
use p12_keystore::{KeyStore, KeyStoreEntry, Pkcs12Archive, Pkcs12ImportPolicy};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{
    EchConfig, EchGreaseConfig, EchMode, ResolvesClientCert, Resumption, WebPkiServerVerifier,
};
use rustls::crypto::aws_lc_rs::hpke;
use rustls::crypto::hpke::HpkePublicKey;
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, EchConfigListBytes, PrivateKeyDer,
    PrivatePkcs8KeyDer, ServerName, UnixTime,
};
use rustls::sign::{CertifiedKey, Signer, SigningKey, SingleCertAndKey};
use rustls::{
    ClientConfig, DigitallySignedStruct, KeyLogFile, RootCertStore, SignatureAlgorithm,
    SignatureScheme, SupportedCipherSuite,
};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

#[derive(Debug, Default, Clone)]
pub struct TlsCapture {
    pub verify_result: i64,
    pub certs: Vec<CertInfo>,
    pub pin_failed: bool,
    pub ocsp_failed: bool,
    pub issuer_failed: bool,
}

static DEFAULT_CRYPTO_PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
static DEFAULT_ROOT_STORE: OnceLock<Arc<RootCertStore>> = OnceLock::new();
static CA_NATIVE_ROOT_STORE: OnceLock<Arc<RootCertStore>> = OnceLock::new();

fn match_single_cipher_token(iana: &str, raw_tok: &str) -> bool {
    let tok = raw_tok.trim().to_ascii_uppercase().replace('-', "_");
    if tok.is_empty() {
        return false;
    }
    if tok == "ALL" || tok == "DEFAULT" || tok == iana || iana.contains(&tok) {
        return true;
    }
    let mapped = match tok.as_str() {
        "ECDHE_RSA_AES128_GCM_SHA256" => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "ECDHE_RSA_AES256_GCM_SHA384" => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        "ECDHE_ECDSA_AES128_GCM_SHA256" => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        "ECDHE_ECDSA_AES256_GCM_SHA384" => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        "ECDHE_RSA_CHACHA20_POLY1305" => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        "ECDHE_ECDSA_CHACHA20_POLY1305" => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        "AESGCM" => "_GCM_",
        _ => "",
    };
    !mapped.is_empty() && (iana == mapped || iana.contains(mapped))
}

fn match_cipher_suite(suite: SupportedCipherSuite, filter: &str) -> bool {
    let iana = format!("{:?}", suite.suite()).to_ascii_uppercase();
    let mut matched = false;
    let mut permanently_excluded = false;
    for raw_tok in filter.split([':', ',', ' ']).map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(excl) = raw_tok.strip_prefix('!') {
            if match_single_cipher_token(&iana, excl) {
                permanently_excluded = true;
                matched = false;
            }
        } else if let Some(rem) = raw_tok.strip_prefix('-') {
            if match_single_cipher_token(&iana, rem) {
                matched = false;
            }
        } else if raw_tok.contains('+') {
            if raw_tok.split('+').all(|p| match_single_cipher_token(&iana, p)) {
                matched = true;
            }
        } else if match_single_cipher_token(&iana, raw_tok) {
            matched = true;
        }
    }
    matched && !permanently_excluded
}

fn parse_sigalgs(spec: &str) -> Result<Vec<SignatureScheme>> {
    let mut out = Vec::new();
    for raw in spec.split([':', ',', ' ']).map(str::trim).filter(|s| !s.is_empty()) {
        let up = raw.to_ascii_uppercase().replace('-', "_");
        let schemes: &[SignatureScheme] = match up.as_str() {
            "ECDSA+SHA256" | "ECDSA_SECP256R1_SHA256" => &[SignatureScheme::ECDSA_NISTP256_SHA256],
            "ECDSA+SHA384" | "ECDSA_SECP384R1_SHA384" => &[SignatureScheme::ECDSA_NISTP384_SHA384],
            "ECDSA+SHA512" | "ECDSA_SECP521R1_SHA512" => &[SignatureScheme::ECDSA_NISTP521_SHA512],
            "RSA+SHA256" | "RSA_PKCS1_SHA256" => &[SignatureScheme::RSA_PKCS1_SHA256],
            "RSA+SHA384" | "RSA_PKCS1_SHA384" => &[SignatureScheme::RSA_PKCS1_SHA384],
            "RSA+SHA512" | "RSA_PKCS1_SHA512" => &[SignatureScheme::RSA_PKCS1_SHA512],
            "RSA_PSS+SHA256" | "RSA_PSS_RSAE_SHA256" => &[SignatureScheme::RSA_PSS_SHA256],
            "RSA_PSS+SHA384" | "RSA_PSS_RSAE_SHA384" => &[SignatureScheme::RSA_PSS_SHA384],
            "RSA_PSS+SHA512" | "RSA_PSS_RSAE_SHA512" => &[SignatureScheme::RSA_PSS_SHA512],
            "ED25519" => &[SignatureScheme::ED25519],
            "ED448" => &[SignatureScheme::ED448],
            _ => {
                return Err(RcurlError::new(
                    CurlCode::SslCipher,
                    format!("Unsupported TLS signature algorithm '{raw}'"),
                ));
            }
        };
        for s in schemes {
            if !out.contains(s) {
                out.push(*s);
            }
        }
    }
    if out.is_empty() {
        return Err(RcurlError::new(
            CurlCode::SslCipher,
            format!("No signature algorithms specified in '{spec}'"),
        ));
    }
    Ok(out)
}

fn match_kx_group(group: &dyn SupportedKxGroup, filter: &str) -> bool {
    let gname = format!("{:?}", group.name()).to_ascii_uppercase();
    for raw_tok in filter.split([':', ',', ' ']).map(str::trim).filter(|s| !s.is_empty()) {
        let tok = raw_tok.to_ascii_uppercase();
        if tok == gname
            || ((tok == "P-256" || tok == "PRIME256V1") && gname == "SECP256R1")
            || ((tok == "P-384" || tok == "SECP384R1") && gname == "SECP384R1")
        {
            return true;
        }
    }
    false
}

fn build_custom_provider(tls: &TlsConfig) -> Result<Arc<CryptoProvider>> {
    if tls.ciphers.is_none() && tls.tls13_ciphers.is_none() && tls.curves.is_none() {
        return Ok(DEFAULT_CRYPTO_PROVIDER
            .get_or_init(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .clone());
    }
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    let cipher_filter = match (&tls.ciphers, &tls.tls13_ciphers) {
        (Some(a), Some(b)) => Some(format!("{a}:{b}")),
        (Some(a), None) => Some(a.clone()),
        (None, Some(b)) => Some(b.clone()),
        (None, None) => None,
    };
    if let Some(ref filter) = cipher_filter {
        provider
            .cipher_suites
            .retain(|s| match_cipher_suite(*s, filter));
        if provider.cipher_suites.is_empty() {
            return Err(RcurlError::new(
                CurlCode::SslCipher,
                format!("No supported TLS cipher suites matched '{filter}'"),
            ));
        }
    }
    if let Some(ref curves) = tls.curves {
        provider.kx_groups.retain(|g| match_kx_group(*g, curves));
        if provider.kx_groups.is_empty() {
            return Err(RcurlError::new(
                CurlCode::SslCipher,
                format!("No supported TLS curves matched '{curves}'"),
            ));
        }
    }
    Ok(Arc::new(provider))
}

fn load_crls_from_file(path: &Path) -> Result<Vec<CertificateRevocationListDer<'static>>> {
    let bytes = fs::read(path).map_err(|e| {
        RcurlError::new(
            CurlCode::SslCrlBadFile,
            format!("cannot read CRL file {}: {e}", path.display()),
        )
    })?;
    let mut out = Vec::new();
    for c in CertificateRevocationListDer::pem_slice_iter(&bytes).flatten() {
        out.push(c);
    }
    if out.is_empty() && !bytes.is_empty() {
        out.push(CertificateRevocationListDer::from(bytes));
    }
    if out.is_empty() {
        return Err(RcurlError::new(
            CurlCode::SslCrlBadFile,
            format!("no CRL entries found in {}", path.display()),
        ));
    }
    Ok(out)
}

fn parse_ech_mode(spec: &str) -> Result<Option<EchMode>> {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("false") {
        return Ok(None);
    }
    if trimmed.eq_ignore_ascii_case("grease") || trimmed.eq_ignore_ascii_case("true") {
        let grease = EchGreaseConfig::new(
            hpke::DH_KEM_X25519_HKDF_SHA256_AES_128,
            HpkePublicKey(vec![0x11; 32]),
        );
        return Ok(Some(EchMode::Grease(grease)));
    }
    let b64 = trimmed.strip_prefix("ecl:").unwrap_or(trimmed);
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|e| {
            RcurlError::new(
                CurlCode::BadFunctionArgument,
                format!("invalid --ech base64 config: {e}"),
            )
        })?;
    let cfg = EchConfig::new(EchConfigListBytes::from(raw), hpke::ALL_SUPPORTED_SUITES).map_err(|e| {
        RcurlError::new(
            CurlCode::SslConnectError,
            format!("incompatible --ech config: {e}"),
        )
    })?;
    Ok(Some(EchMode::Enable(cfg)))
}

pub fn build_client_config(
    tls: &TlsConfig,
    alpn_protocols: Vec<Vec<u8>>,
    capture: Arc<Mutex<TlsCapture>>,
) -> Result<Arc<ClientConfig>> {
    let provider = build_custom_provider(tls)?;
    let ech_mode = match &tls.ech {
        Some(spec) => parse_ech_mode(spec)?,
        None => None,
    };

    let builder_base = ClientConfig::builder_with_provider(provider.clone());
    let builder = if let Some(ech) = ech_mode {
        builder_base
            .with_ech(ech)
            .map_err(|e| RcurlError::new(CurlCode::SslCipher, format!("ECH config error: {e}")))?
    } else {
        let versions = select_tls_versions(tls)?;
        builder_base
            .with_protocol_versions(&versions)
            .map_err(|e| RcurlError::new(CurlCode::SslCipher, format!("TLS version config error: {e}")))?
    };

    let roots = load_root_store_cached(tls)?;
    let expected_issuers = load_expected_issuers(tls)?;
    let allowed_sigalgs = match &tls.sigalgs {
        Some(s) => Some(parse_sigalgs(s)?),
        None => None,
    };
    let verifier: Arc<dyn ServerCertVerifier> = if tls.insecure {
        Arc::new(InsecureOrPinnedVerifier {
            inner: None,
            roots: roots.clone(),
            pinned_pubkey: tls.pinned_pubkey.clone(),
            expected_issuers,
            cert_status: tls.cert_status,
            revoke_best_effort: tls.revoke_best_effort,
            disable_verify_host: tls.disable_verify_host,
            allowed_sigalgs,
            capture,
            supported: provider.signature_verification_algorithms,
        })
    } else {
        let mut wp_builder = WebPkiServerVerifier::builder_with_provider(roots.clone(), provider.clone());
        if let Some(crl_path) = &tls.crl_file
            && !tls.ssl_no_revoke
        {
            let crls = load_crls_from_file(crl_path)?;
            wp_builder = wp_builder.with_crls(crls);
            if tls.revoke_best_effort {
                wp_builder = wp_builder.allow_unknown_revocation_status();
            }
        }
        let webpki = wp_builder
            .build()
            .map_err(|e| RcurlError::new(CurlCode::SslCacertBadFile, format!("verifier error: {e}")))?;
        Arc::new(InsecureOrPinnedVerifier {
            inner: Some(webpki),
            roots,
            pinned_pubkey: tls.pinned_pubkey.clone(),
            expected_issuers,
            cert_status: tls.cert_status,
            revoke_best_effort: tls.revoke_best_effort,
            disable_verify_host: tls.disable_verify_host,
            allowed_sigalgs,
            capture,
            supported: provider.signature_verification_algorithms,
        })
    };

    let cfg_builder = builder.dangerous().with_custom_certificate_verifier(verifier);

    let mut config = if let Some(cert_blob) = &tls.client_cert_blob {
        let is_p12 = tls
            .cert_type
            .as_deref()
            .is_some_and(|t| t.eq_ignore_ascii_case("P12") || t.eq_ignore_ascii_case("PFX"));
        let (cert_chain, key) =
            load_client_identity_bytes(cert_blob.clone(), "client_cert_blob", is_p12, tls)?;
        cfg_builder
            .with_client_auth_cert(cert_chain, key)
            .map_err(|e| RcurlError::new(CurlCode::SslCertProblem, format!("client cert error: {e}")))?
    } else if let Some(cert_path) = &tls.client_cert {
        #[cfg(target_os = "macos")]
        {
            if is_keychain_cert_spec(cert_path, tls) {
                let spec = cert_path.to_string_lossy();
                let ck = load_macos_keychain_identity(&spec)?;
                cfg_builder.with_client_cert_resolver(Arc::new(SingleCertAndKey::from(ck)))
            } else {
                let (cert_chain, key) = load_client_identity(cert_path, tls)?;
                cfg_builder
                    .with_client_auth_cert(cert_chain, key)
                    .map_err(|e| {
                        RcurlError::new(CurlCode::SslCertProblem, format!("client cert error: {e}"))
                    })?
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let (cert_chain, key) = load_client_identity(cert_path, tls)?;
            cfg_builder
                .with_client_auth_cert(cert_chain, key)
                .map_err(|e| {
                    RcurlError::new(CurlCode::SslCertProblem, format!("client cert error: {e}"))
                })?
        }
    } else if tls.auto_client_cert {
        #[cfg(target_os = "macos")]
        {
            cfg_builder.with_client_cert_resolver(Arc::new(KeychainAutoResolver))
        }
        #[cfg(not(target_os = "macos"))]
        {
            cfg_builder.with_no_client_auth()
        }
    } else {
        cfg_builder.with_no_client_auth()
    };

    if !tls.no_alpn && !alpn_protocols.is_empty() {
        config.alpn_protocols = alpn_protocols;
    }
    if tls.no_sessionid {
        config.resumption = Resumption::disabled();
    } else if let Some(sess_path) = &tls.ssl_sessions {
        config.resumption = Resumption::in_memory_sessions(1024);
        // rustls stores cryptographic session tickets in-memory; validate/initialize metadata file if accessible.
        if sess_path.exists() {
            let _ = fs::metadata(sess_path);
        } else if sess_path.parent().is_none_or(|p| p.as_os_str().is_empty() || p.exists()) {
            let _ = fs::write(
                sess_path,
                b"# rcurl TLS session cache metadata (in-memory rustls resumption active)\n",
            );
        }
    }
    if tls.early_data {
        config.enable_early_data = true;
    }

    if std::env::var_os("SSLKEYLOGFILE").is_some() {
        config.key_log = Arc::new(KeyLogFile::new());
    }

    Ok(Arc::new(config))
}

fn select_tls_versions(tls: &TlsConfig) -> Result<Vec<&'static rustls::SupportedProtocolVersion>> {
    let min = match tls.min_version {
        TlsVersionPref::Default | TlsVersionPref::Tls12 => 12,
        TlsVersionPref::Tls13 => 13,
    };
    let max = match tls.max_version {
        TlsVersionPref::Default | TlsVersionPref::Tls13 => 13,
        TlsVersionPref::Tls12 => 12,
    };
    if min > max {
        return Err(RcurlError::new(
            CurlCode::BadFunctionArgument,
            "minimum TLS version exceeds maximum TLS version",
        ));
    }
    let mut versions = Vec::new();
    if min <= 13 && max >= 13 {
        versions.push(&rustls::version::TLS13);
    }
    if min <= 12 && max >= 12 {
        versions.push(&rustls::version::TLS12);
    }
    Ok(versions)
}

fn load_root_store_cached(tls: &TlsConfig) -> Result<Arc<RootCertStore>> {
    let has_custom = tls.cacert_blob.is_some() || tls.cacert.is_some() || tls.capath.is_some();
    let cache_enabled = tls.ca_cache_timeout != Some(0);
    if !has_custom && cache_enabled {
        if tls.ca_native {
            return Ok(CA_NATIVE_ROOT_STORE
                .get_or_init(|| Arc::new(build_native_only_store()))
                .clone());
        }
        return Ok(DEFAULT_ROOT_STORE
            .get_or_init(|| Arc::new(build_default_root_store()))
            .clone());
    }
    Ok(Arc::new(load_root_store(tls)?))
}

fn build_native_only_store() -> RootCertStore {
    let mut store = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = store.add(cert);
    }
    store
}

fn build_default_root_store() -> RootCertStore {
    let mut store = build_native_only_store();
    store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    store
}

fn load_expected_issuers(tls: &TlsConfig) -> Result<Option<Vec<Vec<u8>>>> {
    let mut out = Vec::new();
    if let Some(blob) = &tls.issuer_cert_blob {
        collect_pem_or_der_certs(blob, "issuer_cert_blob", &mut out)?;
    }
    if let Some(path) = &tls.issuer_cert {
        let bytes = fs::read(path).map_err(|e| {
            RcurlError::new(
                CurlCode::SslIssuerError,
                format!("cannot read issuer cert {}: {e}", path.display()),
            )
        })?;
        collect_pem_or_der_certs(&bytes, &path.display().to_string(), &mut out)?;
    }
    if out.is_empty() {
        Ok(None)
    } else {
        Ok(Some(out))
    }
}

fn collect_pem_or_der_certs(bytes: &[u8], label: &str, out: &mut Vec<Vec<u8>>) -> Result<()> {
    let mut count = 0usize;
    for cert in CertificateDer::pem_slice_iter(bytes).flatten() {
        out.push(cert.as_ref().to_vec());
        count += 1;
    }
    if count == 0 && !bytes.is_empty() {
        out.push(bytes.to_vec());
        count = 1;
    }
    if count == 0 {
        return Err(RcurlError::new(
            CurlCode::SslIssuerError,
            format!("no issuer certificates found in {label}"),
        ));
    }
    Ok(())
}

fn load_root_store(tls: &TlsConfig) -> Result<RootCertStore> {
    let mut store = RootCertStore::empty();
    let mut custom_loaded = false;

    if let Some(cacert_blob) = &tls.cacert_blob {
        load_pem_bytes_into_store(cacert_blob, "cacert_blob", &mut store)?;
        custom_loaded = true;
    }

    if let Some(cacert) = &tls.cacert {
        load_pem_certs_into_store(cacert, &mut store)?;
        custom_loaded = true;
    }

    if let Some(capath) = &tls.capath {
        let entries = fs::read_dir(capath).map_err(|e| {
            RcurlError::new(
                CurlCode::SslCacertBadFile,
                format!("cannot read capath {}: {e}", capath.display()),
            )
        })?;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() {
                let _ = load_pem_certs_into_store(&path, &mut store);
            }
        }
        custom_loaded = true;
    }

    if tls.ca_native || !custom_loaded {
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = store.add(cert);
        }
    }

    if !custom_loaded && !tls.ca_native {
        store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }

    Ok(store)
}

fn load_pem_certs_into_store(path: &Path, store: &mut RootCertStore) -> Result<()> {
    let bytes = fs::read(path).map_err(|e| {
        RcurlError::new(
            CurlCode::SslCacertBadFile,
            format!("cannot open cacert file {}: {e}", path.display()),
        )
    })?;
    load_pem_bytes_into_store(&bytes, &path.display().to_string(), store)
}

fn load_pem_bytes_into_store(
    bytes: &[u8],
    source_label: &str,
    store: &mut RootCertStore,
) -> Result<()> {
    let mut count = 0usize;
    for cert in CertificateDer::pem_slice_iter(bytes) {
        let cert = cert.map_err(|e| {
            RcurlError::new(
                CurlCode::SslCacertBadFile,
                format!("invalid PEM cert in {source_label}: {e}"),
            )
        })?;
        store.add(cert).map_err(|e| {
            RcurlError::new(
                CurlCode::SslCacertBadFile,
                format!("failed adding CA cert from {source_label}: {e}"),
            )
        })?;
        count += 1;
    }
    if count == 0 && !bytes.is_empty() {
        let cert = CertificateDer::from(bytes.to_vec());
        if store.add(cert).is_ok() {
            count = 1;
        }
    }
    if count == 0 {
        return Err(RcurlError::new(
            CurlCode::SslCacertBadFile,
            format!("no certificates found in {source_label}"),
        ));
    }
    Ok(())
}

fn load_client_identity(
    cert_path: &Path,
    tls: &TlsConfig,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let cert_bytes = fs::read(cert_path).map_err(|e| {
        RcurlError::new(
            CurlCode::SslCertProblem,
            format!("cannot read client cert {}: {e}", cert_path.display()),
        )
    })?;
    let is_p12 = tls
        .cert_type
        .as_deref()
        .is_some_and(|t| t.eq_ignore_ascii_case("P12") || t.eq_ignore_ascii_case("PFX"))
        || cert_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("p12") || e.eq_ignore_ascii_case("pfx"));
    load_client_identity_bytes(cert_bytes, &cert_path.display().to_string(), is_p12, tls)
}

fn load_client_identity_bytes(
    cert_bytes: Vec<u8>,
    source_label: &str,
    is_p12: bool,
    tls: &TlsConfig,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    if is_p12 {
        let pass = tls.key_passwd.as_deref().unwrap_or("");
        if let Ok(ks) = KeyStore::from_pkcs12(&cert_bytes, pass, Pkcs12ImportPolicy::Relaxed) {
            for (_, entry) in ks.entries() {
                if let KeyStoreEntry::PrivateKeyChain(chain) = entry {
                    let certs: Vec<CertificateDer<'static>> = chain
                        .certs()
                        .iter()
                        .map(|c| CertificateDer::from(c.as_der().to_vec()))
                        .collect();
                    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                        chain.key().as_der().to_vec(),
                    ));
                    if !certs.is_empty() {
                        return Ok((certs, key));
                    }
                }
            }
        }
        let archive = Pkcs12Archive::from_pkcs12(&cert_bytes, pass).map_err(|e| {
            RcurlError::new(
                CurlCode::SslCertProblem,
                format!("invalid PKCS#12 keystore {source_label}: {e}"),
            )
        })?;
        let certs: Vec<CertificateDer<'static>> = archive
            .certs
            .into_iter()
            .map(|c| CertificateDer::from(c.cert.as_der().to_vec()))
            .collect();
        let key_bag = archive.keys.into_iter().next().ok_or_else(|| {
            RcurlError::new(
                CurlCode::SslCertProblem,
                format!("no private key in PKCS#12 {source_label}"),
            )
        })?;
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_bag.key.as_der().to_vec()));
        if certs.is_empty() {
            return Err(RcurlError::new(
                CurlCode::SslCertProblem,
                format!("no certificates in PKCS#12 {source_label}"),
            ));
        }
        return Ok((certs, key));
    }

    let is_der_cert = tls
        .cert_type
        .as_deref()
        .is_some_and(|t| t.eq_ignore_ascii_case("DER"));

    let certs: Vec<CertificateDer<'static>> = if is_der_cert {
        vec![CertificateDer::from(cert_bytes.clone())]
    } else {
        CertificateDer::pem_slice_iter(&cert_bytes)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| {
                RcurlError::new(
                    CurlCode::SslCertProblem,
                    format!("invalid client cert PEM {source_label}: {e}"),
                )
            })?
    };

    if certs.is_empty() {
        return Err(RcurlError::new(
            CurlCode::SslCertProblem,
            format!("no client certificates in {source_label}"),
        ));
    }

    let key_bytes = if let Some(kb) = &tls.client_key_blob {
        kb.clone()
    } else if let Some(kp) = &tls.client_key {
        fs::read(kp).map_err(|e| {
            RcurlError::new(
                CurlCode::SslCertProblem,
                format!("cannot read client key {}: {e}", kp.display()),
            )
        })?
    } else {
        cert_bytes
    };

    let is_der_key = tls
        .key_type
        .as_deref()
        .is_some_and(|t| t.eq_ignore_ascii_case("DER"));

    let key = if is_der_key {
        PrivateKeyDer::try_from(key_bytes).map_err(|e| {
            RcurlError::new(
                CurlCode::SslCertProblem,
                format!("invalid DER private key: {e}"),
            )
        })?
    } else {
        PrivateKeyDer::from_pem_slice(&key_bytes).map_err(|e| {
            RcurlError::new(
                CurlCode::SslCertProblem,
                format!("invalid PEM private key: {e}"),
            )
        })?
    };

    Ok((certs, key))
}

/// Infers supported TLS `SignatureAlgorithm` and ordered `SignatureScheme`s from an X.509 cert's SPKI.
pub fn infer_sig_schemes_for_cert(cert_der: &[u8]) -> Option<(SignatureAlgorithm, Vec<SignatureScheme>)> {
    let fields = parse_cert_tbs_fields(cert_der)?;
    let (_, alg_oid, alg_param) = extract_spki_key_bytes_and_alg(fields.spki_raw)?;
    match alg_oid {
        // rsaEncryption (1.2.840.113549.1.1.1) or id-RSASSA-PSS (1.2.840.113549.1.1.10)
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]
        | [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a] => Some((
            SignatureAlgorithm::RSA,
            vec![
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PSS_SHA512,
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::RSA_PKCS1_SHA384,
                SignatureScheme::RSA_PKCS1_SHA512,
            ],
        )),
        // id-ecPublicKey (1.2.840.10045.2.1)
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01] => {
            let schemes = match alg_param {
                // secp384r1: 1.3.132.0.34
                Some([0x2b, 0x81, 0x04, 0x00, 0x22]) => vec![SignatureScheme::ECDSA_NISTP384_SHA384],
                // secp521r1: 1.3.132.0.35
                Some([0x2b, 0x81, 0x04, 0x00, 0x23]) => vec![SignatureScheme::ECDSA_NISTP521_SHA512],
                // prime256v1: 1.2.840.10045.3.1.7 (or default EC)
                _ => vec![SignatureScheme::ECDSA_NISTP256_SHA256],
            };
            Some((SignatureAlgorithm::ECDSA, schemes))
        }
        _ => None,
    }
}

#[cfg(target_os = "macos")]
fn is_keychain_cert_spec(cert_path: &Path, tls: &TlsConfig) -> bool {
    if tls
        .cert_type
        .as_deref()
        .is_some_and(|t| t.eq_ignore_ascii_case("KEYCHAIN") || t.eq_ignore_ascii_case("ENG"))
    {
        return true;
    }
    if cert_path.exists() || tls.client_key.is_some() || tls.client_key_blob.is_some() {
        return false;
    }
    let s = cert_path.to_string_lossy();
    let lower = s.to_ascii_lowercase();
    !s.contains('/')
        && !s.contains('\\')
        && !lower.ends_with(".pem")
        && !lower.ends_with(".der")
        && !lower.ends_with(".p12")
        && !lower.ends_with(".pfx")
        && !lower.ends_with(".crt")
}

#[cfg(target_os = "macos")]
fn map_scheme_to_seckey_algorithm(
    scheme: SignatureScheme,
) -> Option<security_framework::key::Algorithm> {
    use security_framework::key::Algorithm;
    match scheme {
        SignatureScheme::RSA_PKCS1_SHA256 => Some(Algorithm::RSASignatureMessagePKCS1v15SHA256),
        SignatureScheme::RSA_PKCS1_SHA384 => Some(Algorithm::RSASignatureMessagePKCS1v15SHA384),
        SignatureScheme::RSA_PKCS1_SHA512 => Some(Algorithm::RSASignatureMessagePKCS1v15SHA512),
        SignatureScheme::RSA_PSS_SHA256 => Some(Algorithm::RSASignatureMessagePSSSHA256),
        SignatureScheme::RSA_PSS_SHA384 => Some(Algorithm::RSASignatureMessagePSSSHA384),
        SignatureScheme::RSA_PSS_SHA512 => Some(Algorithm::RSASignatureMessagePSSSHA512),
        SignatureScheme::ECDSA_NISTP256_SHA256 => Some(Algorithm::ECDSASignatureMessageX962SHA256),
        SignatureScheme::ECDSA_NISTP384_SHA384 => Some(Algorithm::ECDSASignatureMessageX962SHA384),
        SignatureScheme::ECDSA_NISTP521_SHA512 => Some(Algorithm::ECDSASignatureMessageX962SHA512),
        _ => None,
    }
}

#[cfg(target_os = "macos")]
#[derive(Debug)]
struct KeychainSigningKey {
    key: security_framework::key::SecKey,
    alg: SignatureAlgorithm,
    schemes: Vec<SignatureScheme>,
}

#[cfg(target_os = "macos")]
#[derive(Debug)]
struct KeychainSigner {
    key: security_framework::key::SecKey,
    scheme: SignatureScheme,
}

#[cfg(target_os = "macos")]
impl SigningKey for KeychainSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        for &scheme in &self.schemes {
            if offered.contains(&scheme) && map_scheme_to_seckey_algorithm(scheme).is_some() {
                return Some(Box::new(KeychainSigner {
                    key: self.key.clone(),
                    scheme,
                }));
            }
        }
        None
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.alg
    }
}

#[cfg(target_os = "macos")]
impl Signer for KeychainSigner {
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, rustls::Error> {
        let sec_alg = map_scheme_to_seckey_algorithm(self.scheme)
            .ok_or_else(|| rustls::Error::General("unsupported Keychain scheme".to_string()))?;
        self.key
            .create_signature(sec_alg, message)
            .map_err(|e| rustls::Error::General(format!("macOS Keychain signing failed: {e}")))
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

#[cfg(target_os = "macos")]
fn identity_to_certified_key(
    identity: &security_framework::identity::SecIdentity,
) -> std::result::Result<(Arc<CertifiedKey>, security_framework::certificate::SecCertificate), String>
{
    let cert = identity
        .certificate()
        .map_err(|e| format!("SecIdentity certificate error: {e}"))?;
    let priv_key = identity
        .private_key()
        .map_err(|e| format!("SecIdentity private key error: {e}"))?;
    let der = cert.to_der();
    let (alg, schemes) = infer_sig_schemes_for_cert(&der)
        .ok_or_else(|| "unsupported Keychain certificate public key algorithm".to_string())?;
    let key: Arc<dyn SigningKey> = Arc::new(KeychainSigningKey {
        key: priv_key,
        alg,
        schemes,
    });
    let ck = Arc::new(CertifiedKey::new(vec![CertificateDer::from(der)], key));
    Ok((ck, cert))
}

#[cfg(target_os = "macos")]
fn load_macos_keychain_identity(spec: &str) -> Result<Arc<CertifiedKey>> {
    use security_framework::item::{ItemClass, ItemSearchOptions, Limit, Reference, SearchResult};

    // Match explicit Keychain certificate label (`kSecAttrLabel`) into exact DER bytes,
    // because macOS `SecItemCopyMatching` on `kSecClassIdentity` can ignore `kSecAttrLabel`.
    let labeled_cert_ders: Vec<Vec<u8>> = ItemSearchOptions::new()
        .class(ItemClass::certificate())
        .label(spec)
        .skip_authenticated_items(true)
        .load_refs(true)
        .limit(Limit::All)
        .search()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|item| match item {
            SearchResult::Ref(Reference::Certificate(c)) => Some(c.to_der()),
            _ => None,
        })
        .collect();

    let results = ItemSearchOptions::new()
        .class(ItemClass::identity())
        .load_refs(true)
        .limit(Limit::All)
        .search()
        .map_err(|e| {
            RcurlError::new(
                CurlCode::SslCertProblem,
                format!("macOS Keychain search failed for '{spec}': {e}"),
            )
        })?;
    let spec_lower = spec.to_ascii_lowercase();
    for item in results {
        if let SearchResult::Ref(Reference::Identity(id)) = item
            && let Ok((ck, cert)) = identity_to_certified_key(&id)
        {
            let cert_der = cert.to_der();
            let summary = cert.subject_summary();
            if labeled_cert_ders.iter().any(|d| d == &cert_der)
                || summary == spec
                || summary.to_ascii_lowercase().contains(&spec_lower)
            {
                return Ok(ck);
            }
        }
    }

    Err(RcurlError::new(
        CurlCode::SslCertProblem,
        format!("client certificate '{spec}' not found as file or macOS Keychain identity"),
    ))
}

#[cfg(target_os = "macos")]
#[derive(Debug)]
struct KeychainAutoResolver;

#[cfg(target_os = "macos")]
impl ResolvesClientCert for KeychainAutoResolver {
    fn resolve(
        &self,
        root_hint_subjects: &[&[u8]],
        sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        use security_framework::item::{ItemClass, ItemSearchOptions, Limit, Reference, SearchResult};

        let results = ItemSearchOptions::new()
            .class(ItemClass::identity())
            .skip_authenticated_items(true)
            .load_refs(true)
            .limit(Limit::All)
            .search()
            .ok()?;

        for item in results {
            let SearchResult::Ref(Reference::Identity(id)) = item else {
                continue;
            };
            let Ok((ck, cert)) = identity_to_certified_key(&id) else {
                continue;
            };
            if ck.key.choose_scheme(sigschemes).is_none() {
                continue;
            }
            if root_hint_subjects.is_empty() {
                return Some(ck);
            }
            let norm_issuer = cert.issuer();
            let raw_issuer = ck
                .cert
                .first()
                .and_then(|c| parse_cert_tbs_fields(c.as_ref()))
                .map(|f| f.issuer_raw);
            let matches_hint = root_hint_subjects.iter().any(|hint| {
                norm_issuer.as_slice() == *hint
                    || raw_issuer.is_some_and(|raw| raw == *hint)
            });
            if matches_hint {
                return Some(ck);
            }
        }
        None
    }

    fn has_certs(&self) -> bool {
        use security_framework::item::{ItemClass, ItemSearchOptions, Limit};
        ItemSearchOptions::new()
            .class(ItemClass::identity())
            .skip_authenticated_items(true)
            .limit(Limit::Max(1))
            .search()
            .is_ok_and(|items| !items.is_empty())
    }
}

pub fn dump_embedded_ca_pem() -> String {
    let native = rustls_native_certs::load_native_certs();
    let mut out = String::new();
    for cert in native.certs {
        out.push_str(&der_to_pem("CERTIFICATE", cert.as_ref()));
    }
    out
}

fn der_to_pem(label: &str, der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        pem.push('\n');
    }
    pem.push_str(&format!("-----END {label}-----\n"));
    pem
}

#[derive(Debug)]
struct InsecureOrPinnedVerifier {
    inner: Option<Arc<WebPkiServerVerifier>>,
    roots: Arc<RootCertStore>,
    pinned_pubkey: Option<String>,
    expected_issuers: Option<Vec<Vec<u8>>>,
    cert_status: bool,
    revoke_best_effort: bool,
    disable_verify_host: bool,
    allowed_sigalgs: Option<Vec<SignatureScheme>>,
    capture: Arc<Mutex<TlsCapture>>,
    supported: rustls::crypto::WebPkiSupportedAlgorithms,
}

pub fn verify_ocsp_der(der: &[u8]) -> std::result::Result<(), &'static str> {
    if der.first().copied() != Some(0x30) {
        return Err("invalid OCSPResponse outer SEQUENCE");
    }
    let (_, resp_body) = read_der_tlv(der).ok_or("truncated OCSPResponse")?;
    if resp_body.first().copied() != Some(0x0a) {
        return Err("missing OCSP responseStatus");
    }
    let (after_status, status_val) = read_der_tlv(resp_body).ok_or("invalid OCSP responseStatus")?;
    if status_val != [0] {
        return Err("OCSP responseStatus unsuccessful");
    }
    if after_status.first().copied() != Some(0xa0) {
        return Err("missing OCSP responseBytes");
    }
    let (_, rb_wrap) = read_der_tlv(after_status).ok_or("invalid OCSP responseBytes")?;
    let (_, rb_seq) = read_der_tlv(rb_wrap).ok_or("invalid OCSPResponseBytes SEQUENCE")?;
    let (after_oid, _) = read_der_tlv(rb_seq).ok_or("missing OCSP responseType OID")?;
    if after_oid.first().copied() != Some(0x04) {
        return Err("missing OCSP OCTET STRING response");
    }
    let (_, basic_der) = read_der_tlv(after_oid).ok_or("invalid OCSP BasicOCSPResponse octet")?;
    let (_, basic_seq) = read_der_tlv(basic_der).ok_or("invalid BasicOCSPResponse")?;
    let (_, tbs_seq) = read_der_tlv(basic_seq).ok_or("invalid tbsResponseData")?;
    let mut rest = tbs_seq;
    if rest.first().copied() == Some(0xa0) {
        let (next, _) = read_der_tlv(rest).ok_or("invalid tbsResponseData version")?;
        rest = next;
    }
    // Skip responderID and producedAt
    let (next, _) = read_der_tlv(rest).ok_or("missing OCSP responderID")?;
    let (next, _) = read_der_tlv(next).ok_or("missing OCSP producedAt")?;
    if next.first().copied() != Some(0x30) {
        return Err("missing OCSP responses sequence");
    }
    let (_, mut responses) = read_der_tlv(next).ok_or("invalid OCSP responses sequence")?;
    let mut saw_good = false;
    while !responses.is_empty() {
        let (next_resp, single) = read_der_tlv(responses).ok_or("invalid SingleResponse")?;
        responses = next_resp;
        let (after_cert_id, _) = read_der_tlv(single).ok_or("missing OCSP CertID")?;
        let tag = after_cert_id.first().copied().unwrap_or(0);
        match tag {
            0x80 => saw_good = true,                                // good [0]
            0x81 | 0xa1 => return Err("OCSP reports certificate REVOKED"), // revoked [1]
            0x82 | 0xa2 => return Err("OCSP reports certificate status UNKNOWN"), // unknown [2]
            _ => return Err("invalid OCSP CertStatus tag"),
        }
    }
    if !saw_good {
        return Err("OCSP response contains no good certificate entry");
    }
    Ok(())
}

impl ServerCertVerifier for InsecureOrPinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let mut certs_info = Vec::new();
        for cert in std::iter::once(end_entity).chain(intermediates.iter()) {
            let pem = der_to_pem("CERTIFICATE", cert.as_ref());
            let hash = Sha256::digest(cert.as_ref());
            let fp = hex_lower(&hash);
            certs_info.push(CertInfo {
                subject: format!("sha256:{fp}"),
                issuer: "X.509".to_string(),
                pem,
            });
        }

        let mut verify_result = 0i64;
        if let Some(inner) = &self.inner {
            match inner.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now) {
                Ok(_) => {}
                Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::NotValidForName
                    | rustls::CertificateError::NotValidForNameContext { .. },
                )) if self.disable_verify_host => {}
                Err(e) => {
                    if let Ok(mut guard) = self.capture.lock() {
                        guard.verify_result = 1;
                        guard.certs = certs_info;
                    }
                    return Err(e);
                }
            }
        } else {
            verify_result = 1;
            if !self.disable_verify_host && !verify_hostname_against_cert(end_entity.as_ref(), server_name) {
                if let Ok(mut guard) = self.capture.lock() {
                    guard.verify_result = 1;
                    guard.certs = certs_info;
                }
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::NotValidForName,
                ));
            }
        }

        if let Some(expected_issuers) = &self.expected_issuers {
            let issuer_matched = intermediates
                .iter()
                .any(|c| expected_issuers.iter().any(|exp| exp.as_slice() == c.as_ref()))
                || expected_issuers
                    .iter()
                    .any(|exp| verify_cert_issued_by(end_entity.as_ref(), exp).is_ok());
            if !issuer_matched {
                if let Ok(mut guard) = self.capture.lock() {
                    guard.verify_result = 1;
                    guard.issuer_failed = true;
                    guard.certs = certs_info;
                }
                return Err(rustls::Error::General(
                    "Issuer certificate check failed".to_string(),
                ));
            }
        }

        if self.cert_status {
            if ocsp_response.is_empty() {
                if !self.revoke_best_effort {
                    if let Ok(mut guard) = self.capture.lock() {
                        guard.verify_result = 1;
                        guard.ocsp_failed = true;
                        guard.certs = certs_info;
                    }
                    return Err(rustls::Error::General(
                        "OCSP stapling response required (--cert-status) but none received"
                            .to_string(),
                    ));
                }
            } else if let Err(reason) = verify_ocsp_for_cert(
                ocsp_response,
                end_entity.as_ref(),
                intermediates,
                &self.roots,
                now.as_secs(),
            ) && (!self.revoke_best_effort || reason.contains("REVOKED"))
            {
                if let Ok(mut guard) = self.capture.lock() {
                    guard.verify_result = 1;
                    guard.ocsp_failed = true;
                    guard.certs = certs_info;
                }
                return Err(rustls::Error::General(reason.to_string()));
            }
        }

        if let Some(pin_spec) = &self.pinned_pubkey {
            let ok = verify_pinned_pubkey(end_entity.as_ref(), pin_spec);
            if !ok {
                if let Ok(mut guard) = self.capture.lock() {
                    guard.verify_result = 1;
                    guard.pin_failed = true;
                    guard.certs = certs_info;
                }
                return Err(rustls::Error::General("pinned public key mismatch".to_string()));
            }
        }

        if let Ok(mut guard) = self.capture.lock() {
            guard.verify_result = verify_result;
            guard.certs = certs_info;
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        if let Some(allowed) = &self.allowed_sigalgs
            && !allowed.contains(&dss.scheme)
        {
            return Err(rustls::Error::General(
                "TLS 1.2 signature algorithm not permitted by --sigalgs".to_string(),
            ));
        }
        if let Some(inner) = &self.inner {
            inner.verify_tls12_signature(message, cert, dss)
        } else {
            rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported)
        }
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        if let Some(allowed) = &self.allowed_sigalgs
            && !allowed.contains(&dss.scheme)
        {
            return Err(rustls::Error::General(
                "TLS 1.3 signature algorithm not permitted by --sigalgs".to_string(),
            ));
        }
        if let Some(inner) = &self.inner {
            inner.verify_tls13_signature(message, cert, dss)
        } else {
            rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported)
        }
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        let base = if let Some(inner) = &self.inner {
            inner.supported_verify_schemes()
        } else {
            self.supported.supported_schemes()
        };
        if let Some(allowed) = &self.allowed_sigalgs {
            base.into_iter().filter(|s| allowed.contains(s)).collect()
        } else {
            base
        }
    }
}

pub fn verify_pinned_pubkey(cert_der: &[u8], spec: &str) -> bool {
    let Some(spki_der) = extract_spki_from_cert_der(cert_der) else {
        return false;
    };
    let actual_hash = Sha256::digest(spki_der);
    let actual_b64 = base64::engine::general_purpose::STANDARD.encode(actual_hash);

    if spec.starts_with("sha256//") || spec.contains(";sha256//") {
        for pin in spec.split(';') {
            if let Some(b64) = pin.trim().strip_prefix("sha256//")
                && b64 == actual_b64
            {
                return true;
            }
        }
        return false;
    }

    // File path containing PEM/DER public key or certificate
    let Ok(bytes) = fs::read(spec) else {
        return false;
    };
    if let Ok(text) = std::str::from_utf8(&bytes)
        && text.contains("-----BEGIN PUBLIC KEY-----")
    {
        for pem_part in text.split("-----BEGIN PUBLIC KEY-----").skip(1) {
            if let Some((body, _)) = pem_part.split_once("-----END PUBLIC KEY-----") {
                let clean: String = body.chars().filter(|c| !c.is_whitespace()).collect();
                if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(&clean)
                    && Sha256::digest(&der) == actual_hash
                {
                    return true;
                }
            }
        }
        return false;
    }
    if let Some(file_spki) = extract_spki_from_cert_der(&bytes) {
        return Sha256::digest(file_spki) == actual_hash;
    }
    for cert in CertificateDer::pem_slice_iter(&bytes).flatten() {
        if let Some(file_spki) = extract_spki_from_cert_der(cert.as_ref())
            && Sha256::digest(file_spki) == actual_hash
        {
            return true;
        }
    }
    // Raw DER SubjectPublicKeyInfo file fallback (starts with SEQUENCE 0x30)
    bytes.first().copied() == Some(0x30)
        && der_tlv_total_len(&bytes) == Some(bytes.len())
        && Sha256::digest(&bytes) == actual_hash
}

/// Cryptographically verifies an OCSP stapling response against `end_entity`, its `intermediates`,
/// and current time `now_secs` (checking CertID, validity window, and BasicOCSPResponse signature).
pub fn verify_ocsp_for_cert(
    der: &[u8],
    end_entity: &[u8],
    intermediates: &[CertificateDer<'_>],
    _roots: &RootCertStore,
    now_secs: u64,
) -> std::result::Result<(), &'static str> {
    verify_ocsp_der(der)?;

    let (_, resp_body) = read_der_tlv(der).ok_or("truncated OCSPResponse")?;
    let (after_status, _) = read_der_tlv(resp_body).ok_or("invalid OCSP responseStatus")?;
    let (_, rb_wrap) = read_der_tlv(after_status).ok_or("invalid OCSP responseBytes")?;
    let (_, rb_seq) = read_der_tlv(rb_wrap).ok_or("invalid OCSPResponseBytes SEQUENCE")?;
    let (after_oid, oid_bytes) = read_der_tlv(rb_seq).ok_or("missing OCSP responseType OID")?;
    // id-pkix-ocsp-basic: 1.3.6.1.5.5.7.48.1.1 -> 2b 06 01 05 05 07 30 01 01
    if oid_bytes != [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01] {
        return Err("unsupported OCSP responseType OID");
    }
    let (_, basic_der) = read_der_tlv(after_oid).ok_or("invalid OCSP BasicOCSPResponse octet")?;
    let (_, basic_seq) = read_der_tlv(basic_der).ok_or("invalid BasicOCSPResponse")?;

    let tbs_total_len = der_tlv_total_len(basic_seq).ok_or("invalid tbsResponseData TLV")?;
    let tbs_raw = &basic_seq[..tbs_total_len];
    let (after_tbs, tbs_body) = read_der_tlv(basic_seq).ok_or("invalid tbsResponseData")?;
    let (after_sigalg, sigalg_body) = read_der_tlv(after_tbs).ok_or("missing OCSP signatureAlgorithm")?;
    let (after_sig, sig_bitstr) = read_der_tlv(after_sigalg).ok_or("missing OCSP signature")?;
    if sig_bitstr.is_empty() {
        return Err("empty OCSP signature");
    }
    let sig_bytes = &sig_bitstr[1..];

    let mut stapled_certs: Vec<&[u8]> = Vec::new();
    if after_sig.first().copied() == Some(0xa0)
        && let Some((_, certs_wrap)) = read_der_tlv(after_sig)
        && let Some((_, mut cert_seq)) = read_der_tlv(certs_wrap)
    {
        while !cert_seq.is_empty() {
            let Some(clen) = der_tlv_total_len(cert_seq) else {
                break;
            };
            stapled_certs.push(&cert_seq[..clen]);
            cert_seq = &cert_seq[clen..];
        }
    }

    // Parse ResponseData fields
    let mut rest = tbs_body;
    if rest.first().copied() == Some(0xa0) {
        let (next, _) = read_der_tlv(rest).ok_or("invalid tbsResponseData version")?;
        rest = next;
    }
    let responder_id_tlv_len = der_tlv_total_len(rest).ok_or("missing OCSP responderID")?;
    let responder_id_raw = &rest[..responder_id_tlv_len];
    let (after_rid, _) = read_der_tlv(rest).ok_or("missing OCSP responderID")?;
    let (after_prod, _) = read_der_tlv(after_rid).ok_or("missing OCSP producedAt")?;
    let (_, mut responses) = read_der_tlv(after_prod).ok_or("invalid OCSP responses sequence")?;

    let ee_fields = parse_cert_tbs_fields(end_entity).ok_or("invalid end-entity certificate")?;

    let mut matched_single = false;
    while !responses.is_empty() {
        let (next_resp, single) = read_der_tlv(responses).ok_or("invalid SingleResponse")?;
        responses = next_resp;
        let (after_cid, cid_body) = read_der_tlv(single).ok_or("missing OCSP CertID")?;

        if cert_id_matches(cid_body, &ee_fields, intermediates) {
            matched_single = true;
            let (after_cstatus, _) = read_der_tlv(after_cid).ok_or("missing OCSP CertStatus")?;
            let (after_this_upd, this_upd) =
                read_der_tlv(after_cstatus).ok_or("missing OCSP thisUpdate")?;
            if let Some(ts) = parse_asn1_generalized_time(this_upd)
                && ts > now_secs.saturating_add(300)
            {
                return Err("OCSP thisUpdate is in the future");
            }
            if after_this_upd.first().copied() == Some(0xa0)
                && let Some((_, nu_wrap)) = read_der_tlv(after_this_upd)
                && let Some((_, nu_bytes)) = read_der_tlv(nu_wrap)
                && let Some(nu_ts) = parse_asn1_generalized_time(nu_bytes)
                && now_secs > nu_ts.saturating_add(300)
            {
                return Err("OCSP response expired");
            }
        }
    }
    if !matched_single {
        return Err("OCSP response does not match server certificate CertID");
    }

    // Verify BasicOCSPResponse signature against issuer or delegated OCSP responder cert
    let sig_oid = read_der_tlv(sigalg_body)
        .map(|(_, o)| o)
        .ok_or("missing OCSP signatureAlgorithm OID")?;

    let mut signer_verified = false;
    for issuer in intermediates {
        if responder_matches_cert(responder_id_raw, issuer.as_ref())
            && verify_der_signature_with_cert(issuer.as_ref(), sig_oid, tbs_raw, sig_bytes)
        {
            signer_verified = true;
            break;
        }
        for resp_cert in &stapled_certs {
            if responder_matches_cert(responder_id_raw, resp_cert)
                && verify_cert_issued_by(resp_cert, issuer.as_ref()).is_ok()
                && verify_der_signature_with_cert(resp_cert, sig_oid, tbs_raw, sig_bytes)
            {
                signer_verified = true;
                break;
            }
        }
        if signer_verified {
            break;
        }
    }
    // Self-signed or single-cert fallback: responder may match end_entity's issuer if self-signed
    if !signer_verified
        && intermediates.is_empty()
        && responder_matches_cert(responder_id_raw, end_entity)
        && verify_der_signature_with_cert(end_entity, sig_oid, tbs_raw, sig_bytes)
    {
        signer_verified = true;
    }

    if !signer_verified {
        return Err("OCSP response signature verification failed");
    }
    Ok(())
}

struct CertTbsFields<'a> {
    serial: &'a [u8],
    issuer_raw: &'a [u8],
    subject_raw: &'a [u8],
    spki_raw: &'a [u8],
    extensions_body: Option<&'a [u8]>,
}

fn parse_cert_tbs_fields(cert_der: &[u8]) -> Option<CertTbsFields<'_>> {
    let (_, cert_body) = read_der_tlv(cert_der)?;
    let (_, tbs_body) = read_der_tlv(cert_body)?;
    let mut rest = tbs_body;
    if rest.first().copied() == Some(0xa0) {
        let (next, _) = read_der_tlv(rest)?;
        rest = next;
    }
    let (next, serial) = read_der_tlv(rest)?;
    let (next, _) = read_der_tlv(next)?; // signature alg
    let issuer_len = der_tlv_total_len(next)?;
    let issuer_raw = &next[..issuer_len];
    let (next, _) = read_der_tlv(next)?; // issuer
    let (next, _) = read_der_tlv(next)?; // validity
    let subject_len = der_tlv_total_len(next)?;
    let subject_raw = &next[..subject_len];
    let (next, _) = read_der_tlv(next)?; // subject
    let spki_len = der_tlv_total_len(next)?;
    let spki_raw = &next[..spki_len];
    let (mut next, _) = read_der_tlv(next)?;
    let mut extensions_body = None;
    while !next.is_empty() {
        let tag = next[0];
        let (after, body) = read_der_tlv(next)?;
        if tag == 0xa3 {
            extensions_body = read_der_tlv(body).map(|(_, b)| b);
        }
        next = after;
    }
    Some(CertTbsFields {
        serial,
        issuer_raw,
        subject_raw,
        spki_raw,
        extensions_body,
    })
}

type SpkiParts<'a> = (&'a [u8], &'a [u8], Option<&'a [u8]>);

fn extract_spki_key_bytes_and_alg(spki_raw: &[u8]) -> Option<SpkiParts<'_>> {
    let (_, spki_body) = read_der_tlv(spki_raw)?;
    let (after_alg, alg_body) = read_der_tlv(spki_body)?;
    let (after_oid, alg_oid) = read_der_tlv(alg_body)?;
    let alg_param = if !after_oid.is_empty() {
        read_der_tlv(after_oid).map(|(_, p)| p)
    } else {
        None
    };
    let (_, key_bits) = read_der_tlv(after_alg)?;
    if key_bits.is_empty() {
        return None;
    }
    Some((&key_bits[1..], alg_oid, alg_param))
}

fn cert_id_matches(
    cid_body: &[u8],
    ee: &CertTbsFields<'_>,
    intermediates: &[CertificateDer<'_>],
) -> bool {
    let Some((r1, hash_alg_seq)) = read_der_tlv(cid_body) else { return false };
    let Some((_, hash_oid)) = read_der_tlv(hash_alg_seq) else { return false };
    let Some((r2, issuer_name_hash)) = read_der_tlv(r1) else { return false };
    let Some((r3, issuer_key_hash)) = read_der_tlv(r2) else { return false };
    let Some((_, serial)) = read_der_tlv(r3) else { return false };
    if serial != ee.serial {
        return false;
    }
    let hash_fn: fn(&[u8]) -> Vec<u8> = match hash_oid {
        [0x2b, 0x0e, 0x03, 0x02, 0x1a] => |d| Sha1::digest(d).to_vec(),
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01] => |d| Sha256::digest(d).to_vec(),
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02] => |d| Sha384::digest(d).to_vec(),
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03] => |d| Sha512::digest(d).to_vec(),
        _ => return false,
    };
    if hash_fn(ee.issuer_raw) != issuer_name_hash {
        return false;
    }
    for iss in intermediates {
        if let Some(iss_fields) = parse_cert_tbs_fields(iss.as_ref())
            && let Some((key_bytes, _, _)) = extract_spki_key_bytes_and_alg(iss_fields.spki_raw)
            && hash_fn(key_bytes) == issuer_key_hash
        {
            return true;
        }
    }
    if intermediates.is_empty()
        && let Some((key_bytes, _, _)) = extract_spki_key_bytes_and_alg(ee.spki_raw)
        && hash_fn(key_bytes) == issuer_key_hash
    {
        return true;
    }
    false
}

fn responder_matches_cert(responder_id_raw: &[u8], cert_der: &[u8]) -> bool {
    let Some(fields) = parse_cert_tbs_fields(cert_der) else {
        return false;
    };
    match responder_id_raw.first().copied() {
        Some(0xa1) => {
            read_der_tlv(responder_id_raw).is_some_and(|(_, name)| name == fields.subject_raw)
        }
        Some(0xa2) => {
            if let Some((_, key_hash)) = read_der_tlv(responder_id_raw)
                && let Some((_, oct)) = read_der_tlv(key_hash)
                && let Some((key_bytes, _, _)) = extract_spki_key_bytes_and_alg(fields.spki_raw)
            {
                return Sha1::digest(key_bytes).as_slice() == oct;
            }
            false
        }
        _ => false,
    }
}

fn verify_cert_issued_by(child_der: &[u8], issuer_der: &[u8]) -> std::result::Result<(), &'static str> {
    let (_, cert_body) = read_der_tlv(child_der).ok_or("invalid child cert")?;
    let tbs_len = der_tlv_total_len(cert_body).ok_or("invalid child tbs")?;
    let tbs_raw = &cert_body[..tbs_len];
    let (after_tbs, _) = read_der_tlv(cert_body).ok_or("invalid child tbs")?;
    let (after_alg, sigalg_body) = read_der_tlv(after_tbs).ok_or("invalid child sigalg")?;
    let (_, sig_bits) = read_der_tlv(after_alg).ok_or("invalid child sig")?;
    if sig_bits.is_empty() {
        return Err("empty child signature");
    }
    let sig_oid = read_der_tlv(sigalg_body).map(|(_, o)| o).ok_or("missing child sig oid")?;
    if verify_der_signature_with_cert(issuer_der, sig_oid, tbs_raw, &sig_bits[1..]) {
        Ok(())
    } else {
        Err("certificate signature not issued by expected issuer")
    }
}

fn verify_der_signature_with_cert(
    signer_cert_der: &[u8],
    sig_oid: &[u8],
    tbs_raw: &[u8],
    sig_bytes: &[u8],
) -> bool {
    let Some(fields) = parse_cert_tbs_fields(signer_cert_der) else {
        return false;
    };
    let Some((key_bytes, key_alg_oid, key_param)) = extract_spki_key_bytes_and_alg(fields.spki_raw)
    else {
        return false;
    };
    let alg: &dyn aws_sig::VerificationAlgorithm = match sig_oid {
        // sha256WithRSAEncryption: 1.2.840.113549.1.1.11
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b] => {
            &aws_sig::RSA_PKCS1_2048_8192_SHA256
        }
        // sha384WithRSAEncryption: 1.2.840.113549.1.1.12
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c] => {
            &aws_sig::RSA_PKCS1_2048_8192_SHA384
        }
        // sha512WithRSAEncryption: 1.2.840.113549.1.1.13
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d] => {
            &aws_sig::RSA_PKCS1_2048_8192_SHA512
        }
        // sha1WithRSAEncryption: 1.2.840.113549.1.1.5
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05] => {
            &aws_sig::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY
        }
        // ecdsa-with-SHA256: 1.2.840.10045.4.3.2
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02] => {
            if key_param == Some(&[0x2b, 0x81, 0x04, 0x00, 0x22][..]) {
                &aws_sig::ECDSA_P384_SHA384_ASN1
            } else {
                &aws_sig::ECDSA_P256_SHA256_ASN1
            }
        }
        // ecdsa-with-SHA384: 1.2.840.10045.4.3.3
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03] => &aws_sig::ECDSA_P384_SHA384_ASN1,
        // id-Ed25519: 1.3.101.112
        [0x2b, 0x65, 0x70] => {
            let _ = key_alg_oid;
            &aws_sig::ED25519
        }
        _ => return false,
    };
    aws_sig::UnparsedPublicKey::new(alg, key_bytes)
        .verify(tbs_raw, sig_bytes)
        .is_ok()
}

fn parse_asn1_generalized_time(bytes: &[u8]) -> Option<u64> {
    let s = std::str::from_utf8(bytes).ok()?;
    if s.len() < 14 {
        return None;
    }
    let y: i64 = s[0..4].parse().ok()?;
    let m: u32 = s[4..6].parse().ok()?;
    let d: u32 = s[6..8].parse().ok()?;
    let hh: u32 = s[8..10].parse().ok()?;
    let mm: u32 = s[10..12].parse().ok()?;
    let ss: u32 = s[12..14].parse().ok()?;
    crate::cookie::civil_to_unix(y, m, d, hh, mm, ss).map(|v| v.max(0) as u64)
}

fn verify_hostname_against_cert(cert_der: &[u8], server_name: &ServerName<'_>) -> bool {
    let Some(fields) = parse_cert_tbs_fields(cert_der) else {
        return false;
    };
    if let Some(mut exts) = fields.extensions_body {
        while !exts.is_empty() {
            let Some((next_ext, ext_body)) = read_der_tlv(exts) else {
                break;
            };
            exts = next_ext;
            let Some((after_oid, oid)) = read_der_tlv(ext_body) else {
                continue;
            };
            // subjectAltName OID 2.5.29.17 -> 55 1d 11
            if oid == [0x55, 0x1d, 0x11] {
                let mut rem = after_oid;
                if rem.first().copied() == Some(0x01)
                    && let Some((next, _)) = read_der_tlv(rem)
                {
                    rem = next;
                }
                if let Some((_, san_oct)) = read_der_tlv(rem)
                    && let Some((_, mut san_seq)) = read_der_tlv(san_oct)
                {
                    let mut saw_san = false;
                    while !san_seq.is_empty() {
                        let tag = san_seq[0];
                        let Some((next_gn, val)) = read_der_tlv(san_seq) else {
                            break;
                        };
                        san_seq = next_gn;
                        saw_san = true;
                        match (tag, server_name) {
                            (0x82, ServerName::DnsName(dns)) => {
                                let pat = String::from_utf8_lossy(val);
                                if dns_wildcard_match(&pat, dns.as_ref()) {
                                    return true;
                                }
                            }
                            (0x87, ServerName::IpAddress(ip)) => {
                                let srv_ip = IpAddr::from(*ip);
                                let matched = match (srv_ip, val.len()) {
                                    (IpAddr::V4(v4), 4) => v4.octets() == val,
                                    (IpAddr::V6(v6), 16) => v6.octets() == val,
                                    _ => false,
                                };
                                if matched {
                                    return true;
                                }
                            }
                            _ => {}
                        }
                    }
                    if saw_san {
                        return false;
                    }
                }
            }
        }
    }
    false
}

fn dns_wildcard_match(pattern: &str, host: &str) -> bool {
    let p = pattern.to_ascii_lowercase();
    let h = host.to_ascii_lowercase();
    if p == h {
        return true;
    }
    if let Some(suffix) = p.strip_prefix("*.")
        && let Some((_, host_rest)) = h.split_once('.')
    {
        return !host_rest.is_empty() && host_rest == suffix;
    }
    false
}

/// Navigates X.509 DER `Certificate -> tbsCertificate -> subjectPublicKeyInfo` and returns the raw SPKI DER bytes.
pub fn extract_spki_from_cert_der(cert_der: &[u8]) -> Option<&[u8]> {
    let (_, cert_body) = read_der_tlv(cert_der)?;
    let (_, tbs_body) = read_der_tlv(cert_body)?;
    let mut rest = tbs_body;

    // Optional explicit [0] version tag (0xA0)
    if rest.first().copied() == Some(0xA0) {
        let (next, _) = read_der_tlv(rest)?;
        rest = next;
    }
    // Skip: serialNumber, signature, issuer, validity, subject (5 TLVs)
    for _ in 0..5 {
        let (next, _) = read_der_tlv(rest)?;
        rest = next;
    }
    // Next TLV is subjectPublicKeyInfo
    let spki_len = der_tlv_total_len(rest)?;
    Some(&rest[..spki_len])
}

fn read_der_tlv(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let (hdr_len, content_len) = der_header(input)?;
    let total = hdr_len.checked_add(content_len)?;
    if total > input.len() {
        return None;
    }
    Some((&input[total..], &input[hdr_len..total]))
}

fn der_tlv_total_len(input: &[u8]) -> Option<usize> {
    let (hdr_len, content_len) = der_header(input)?;
    let total = hdr_len.checked_add(content_len)?;
    (total <= input.len()).then_some(total)
}

fn der_header(input: &[u8]) -> Option<(usize, usize)> {
    if input.len() < 2 {
        return None;
    }
    let len_byte = input[1];
    if len_byte & 0x80 == 0 {
        Some((2, len_byte as usize))
    } else {
        let num_octets = (len_byte & 0x7f) as usize;
        if num_octets == 0 || num_octets > std::mem::size_of::<usize>() || input.len() < 2 + num_octets {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | (b as usize);
        }
        Some((2 + num_octets, len))
    }
}

pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

pub fn format_crypto_provider_info() -> String {
    let _ = CryptoProvider::get_default();
    "rustls/0.23 (aws-lc-rs)".to_string()
}
