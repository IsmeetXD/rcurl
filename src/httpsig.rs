use crate::error::{CurlCode, RcurlError, Result};
use crate::types::OperationConfig;
use aws_lc_rs::signature::Ed25519KeyPair;
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

type HmacSha256 = Hmac<Sha256>;

/// Computes RFC 9421 `Signature-Input` and `Signature` headers for `--httpsig-*`.
pub fn build_httpsig_headers(
    cfg: &OperationConfig,
    method: &str,
    url: &Url,
    headers: &[(String, String)],
) -> Result<Vec<(String, String)>> {
    if cfg.httpsig_algo.is_none() && cfg.httpsig_key.is_none() && cfg.httpsig_keyid.is_none() {
        return Ok(Vec::new());
    }
    let algo_raw = cfg.httpsig_algo.as_deref().unwrap_or("ed25519");
    if headers.iter().any(|(k, _)| {
        k.eq_ignore_ascii_case("signature") || k.eq_ignore_ascii_case("signature-input")
    }) {
        return Ok(Vec::new());
    }

    let alg = match algo_raw.trim().to_ascii_lowercase().as_str() {
        "ed25519" => "ed25519",
        "hmac-sha256" => "hmac-sha256",
        other => {
            return Err(RcurlError::new(
                CurlCode::BadFunctionArgument,
                format!("httpsig: unsupported algorithm '{other}' (supported: ed25519, hmac-sha256)"),
            ))
        }
    };

    let key_spec = cfg.httpsig_key.as_deref().filter(|s| !s.is_empty()).ok_or_else(|| {
        RcurlError::new(CurlCode::BadFunctionArgument, "httpsig: --httpsig-key is required")
    })?;
    let keyid = cfg
        .httpsig_keyid
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            RcurlError::new(CurlCode::BadFunctionArgument, "httpsig: --httpsig-keyid is required")
        })?;

    let hex_str = if let Some(path) = key_spec.strip_prefix('@') {
        fs::read_to_string(path).map_err(|e| {
            RcurlError::new(
                CurlCode::ReadError,
                format!("httpsig: failed reading key file '{path}': {e}"),
            )
        })?
    } else {
        key_spec.to_string()
    };
    let key_bytes = decode_hex_key(hex_str.trim())?;

    let components = parse_components(cfg.httpsig_headers.as_deref(), url.query().is_some())?;
    let authority = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.trim().to_string())
        .unwrap_or_else(|| match url.port() {
            Some(p) => format!("{}:{p}", url.host_str().unwrap_or("")),
            None => url.host_str().unwrap_or("").to_string(),
        });
    let path = if url.path().is_empty() { "/" } else { url.path() };
    let query = match url.query() {
        Some(q) => format!("?{q}"),
        None => "?".to_string(),
    };

    let created = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let comp_list = components
        .iter()
        .map(|c| format!("\"{}\"", escape_sf(c)))
        .collect::<Vec<_>>()
        .join(" ");
    let sig_params = format!(
        "({comp_list});created={created};keyid=\"{}\";alg=\"{alg}\"",
        escape_sf(keyid)
    );

    let mut base = String::new();
    for comp in &components {
        let val = resolve_component(comp, method, &authority, path, &query, headers)?;
        base.push_str(&format!("\"{comp}\": {val}\n"));
    }
    base.push_str(&format!("\"@signature-params\": {sig_params}"));

    let raw_sig = sign_base(alg, &key_bytes, base.as_bytes())?;
    let b64 = base64::engine::general_purpose::STANDARD.encode(raw_sig);

    Ok(vec![
        ("Signature-Input".to_string(), format!("sig1={sig_params}")),
        ("Signature".to_string(), format!("sig1=:{b64}:")),
    ])
}

fn sign_base(alg: &str, key: &[u8], base: &[u8]) -> Result<Vec<u8>> {
    match alg {
        "hmac-sha256" => {
            let mut mac = HmacSha256::new_from_slice(key)
                .map_err(|e| RcurlError::new(CurlCode::AuthError, format!("httpsig HMAC error: {e}")))?;
            mac.update(base);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        "ed25519" => {
            if key.len() != 32 {
                return Err(RcurlError::new(
                    CurlCode::BadFunctionArgument,
                    format!("httpsig: ed25519 requires a 32-byte key (got {})", key.len()),
                ));
            }
            let kp = Ed25519KeyPair::from_seed_unchecked(key).map_err(|_| {
                RcurlError::new(CurlCode::BadFunctionArgument, "httpsig: invalid ed25519 seed")
            })?;
            Ok(kp.sign(base).as_ref().to_vec())
        }
        _ => Err(RcurlError::new(
            CurlCode::BadFunctionArgument,
            "httpsig: unknown algorithm",
        )),
    }
}

fn parse_components(spec: Option<&str>, has_query: bool) -> Result<Vec<String>> {
    let Some(s) = spec.filter(|v| !v.trim().is_empty()) else {
        let mut defaults = vec![
            "@method".to_string(),
            "@authority".to_string(),
            "@path".to_string(),
        ];
        if has_query {
            defaults.push("@query".to_string());
        }
        return Ok(defaults);
    };

    let mut out = Vec::new();
    for tok in s.split_whitespace() {
        let normalized = if let Some(hdr) = tok.strip_suffix(':') {
            if hdr.is_empty() {
                return Err(RcurlError::new(
                    CurlCode::BadFunctionArgument,
                    "httpsig: empty header component name",
                ));
            }
            hdr.to_ascii_lowercase()
        } else {
            match tok.to_ascii_lowercase().as_str() {
                "method" | "@method" => "@method".to_string(),
                "authority" | "@authority" => "@authority".to_string(),
                "path" | "@path" => "@path".to_string(),
                "query" | "@query" => "@query".to_string(),
                other => {
                    return Err(RcurlError::new(
                        CurlCode::BadFunctionArgument,
                        format!("httpsig: unknown component '{other}'"),
                    ))
                }
            }
        };
        if out.contains(&normalized) {
            return Err(RcurlError::new(
                CurlCode::BadFunctionArgument,
                format!("httpsig: duplicate signature component '{normalized}'"),
            ));
        }
        out.push(normalized);
    }
    Ok(out)
}

fn resolve_component(
    comp: &str,
    method: &str,
    authority: &str,
    path: &str,
    query: &str,
    headers: &[(String, String)],
) -> Result<String> {
    match comp {
        "@method" => Ok(method.to_string()),
        "@authority" => Ok(authority.to_string()),
        "@path" => Ok(path.to_string()),
        "@query" => Ok(query.to_string()),
        hdr_name => {
            let vals: Vec<&str> = headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(hdr_name))
                .map(|(_, v)| v.trim())
                .collect();
            if vals.is_empty() {
                return Err(RcurlError::new(
                    CurlCode::BadFunctionArgument,
                    format!("httpsig: header '{hdr_name}' not found in request"),
                ));
            }
            Ok(vals.join(", "))
        }
    }
}

fn decode_hex_key(hex: &str) -> Result<Vec<u8>> {
    let hex = hex.trim();
    if hex.is_empty() || !hex.len().is_multiple_of(2) {
        return Err(RcurlError::new(
            CurlCode::BadFunctionArgument,
            format!("httpsig: invalid hex key length {}", hex.len()),
        ));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for i in (0..hex.len()).step_by(2) {
        let byte = u8::from_str_radix(&hex[i..i + 2], 16).map_err(|_| {
            RcurlError::new(
                CurlCode::BadFunctionArgument,
                format!("httpsig: invalid hex bytes at offset {i}"),
            )
        })?;
        out.push(byte);
    }
    Ok(out)
}

fn escape_sf(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}
