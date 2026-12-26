use crate::cookie::unix_days_to_civil;
use crate::error::{CurlCode, RcurlError, Result};
use crate::tls::hex_lower;
use crate::types::AuthPreference;
use base64::Engine;
use hmac::{Hmac, Mac};
use md5::Md5;
use sha2::{Digest, Sha256, Sha512_256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

#[derive(Debug, Clone)]
pub struct Credentials {
    pub username: String,
    pub password: String,
}

pub fn parse_userpwd(raw: &str) -> Credentials {
    match raw.split_once(':') {
        Some((u, p)) => Credentials {
            username: u.to_string(),
            password: p.to_string(),
        },
        None => Credentials {
            username: raw.to_string(),
            password: String::new(),
        },
    }
}

pub fn basic_auth_header(creds: &Credentials) -> String {
    let raw = format!("{}:{}", creds.username, creds.password);
    let encoded = base64::engine::general_purpose::STANDARD.encode(raw.as_bytes());
    format!("Basic {encoded}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestAlgo {
    Md5,
    Md5Sess,
    Sha256,
    Sha256Sess,
    Sha512_256,
    Sha512_256Sess,
}

impl DigestAlgo {
    fn from_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "" | "MD5" => Some(Self::Md5),
            "MD5-SESS" => Some(Self::Md5Sess),
            "SHA-256" => Some(Self::Sha256),
            "SHA-256-SESS" => Some(Self::Sha256Sess),
            "SHA-512-256" => Some(Self::Sha512_256),
            "SHA-512-256-SESS" => Some(Self::Sha512_256Sess),
            _ => None,
        }
    }

    fn as_header_value(self) -> &'static str {
        match self {
            Self::Md5 => "MD5",
            Self::Md5Sess => "MD5-sess",
            Self::Sha256 => "SHA-256",
            Self::Sha256Sess => "SHA-256-sess",
            Self::Sha512_256 => "SHA-512-256",
            Self::Sha512_256Sess => "SHA-512-256-sess",
        }
    }

    fn is_session(self) -> bool {
        matches!(self, Self::Md5Sess | Self::Sha256Sess | Self::Sha512_256Sess)
    }

    fn hash_hex(self, data: &[u8]) -> String {
        match self {
            Self::Md5 | Self::Md5Sess => hex_lower(&Md5::digest(data)),
            Self::Sha256 | Self::Sha256Sess => hex_lower(&Sha256::digest(data)),
            Self::Sha512_256 | Self::Sha512_256Sess => hex_lower(&Sha512_256::digest(data)),
        }
    }
}

#[derive(Debug, Clone)]
pub struct DigestChallenge {
    pub realm: String,
    pub nonce: String,
    pub opaque: Option<String>,
    pub algorithm: DigestAlgo,
    pub qop: Option<String>,
    pub userhash: bool,
    pub nc: u32,
}

impl DigestChallenge {
    pub fn parse(header_value: &str) -> Option<Self> {
        let rest = header_value.trim();
        let rest = rest
            .strip_prefix("Digest")
            .or_else(|| rest.strip_prefix("digest"))?;
        if !rest.starts_with(char::is_whitespace) {
            return None;
        }
        let params = parse_auth_params(rest.trim());
        let realm = params.get("realm")?.clone();
        let nonce = params.get("nonce")?.clone();
        let algorithm = params
            .get("algorithm")
            .and_then(|s| DigestAlgo::from_str(s))
            .unwrap_or(DigestAlgo::Md5);
        let qop = params.get("qop").map(|q| {
            let choices: Vec<&str> = q.split(',').map(str::trim).collect();
            if choices.iter().any(|c| c.eq_ignore_ascii_case("auth")) {
                "auth".to_string()
            } else if choices.iter().any(|c| c.eq_ignore_ascii_case("auth-int")) {
                "auth-int".to_string()
            } else {
                choices.first().copied().unwrap_or("auth").to_string()
            }
        });
        let userhash = params
            .get("userhash")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        Some(Self {
            realm,
            nonce,
            opaque: params.get("opaque").cloned(),
            algorithm,
            qop,
            userhash,
            nc: 0,
        })
    }

    pub fn build_authorization(
        &mut self,
        creds: &Credentials,
        method: &str,
        uri: &str,
        body: &[u8],
    ) -> String {
        self.nc = self.nc.saturating_add(1);
        let nc_hex = format!("{:08x}", self.nc);
        let cnonce = generate_cnonce();

        let mut ha1 = self
            .algorithm
            .hash_hex(format!("{}:{}:{}", creds.username, self.realm, creds.password).as_bytes());
        if self.algorithm.is_session() {
            ha1 = self
                .algorithm
                .hash_hex(format!("{ha1}:{}:{cnonce}", self.nonce).as_bytes());
        }

        let ha2 = if self.qop.as_deref() == Some("auth-int") {
            let body_hash = self.algorithm.hash_hex(body);
            self.algorithm
                .hash_hex(format!("{method}:{uri}:{body_hash}").as_bytes())
        } else {
            self.algorithm
                .hash_hex(format!("{method}:{uri}").as_bytes())
        };

        let response = match self.qop.as_deref() {
            Some(qop) => self.algorithm.hash_hex(
                format!("{ha1}:{}:{nc_hex}:{cnonce}:{qop}:{ha2}", self.nonce).as_bytes(),
            ),
            None => self
                .algorithm
                .hash_hex(format!("{ha1}:{}:{ha2}", self.nonce).as_bytes()),
        };

        let display_user = if self.userhash {
            self.algorithm
                .hash_hex(format!("{}:{}", creds.username, self.realm).as_bytes())
        } else {
            creds.username.clone()
        };

        let mut parts = vec![
            format!("username=\"{}\"", escape_quoted(&display_user)),
            format!("realm=\"{}\"", escape_quoted(&self.realm)),
            format!("nonce=\"{}\"", escape_quoted(&self.nonce)),
            format!("uri=\"{}\"", escape_quoted(uri)),
            format!("algorithm={}", self.algorithm.as_header_value()),
            format!("response=\"{response}\""),
        ];
        if let Some(qop) = &self.qop {
            parts.push(format!("qop={qop}"));
            parts.push(format!("nc={nc_hex}"));
            parts.push(format!("cnonce=\"{cnonce}\""));
        }
        if let Some(opaque) = &self.opaque {
            parts.push(format!("opaque=\"{}\"", escape_quoted(opaque)));
        }
        if self.userhash {
            parts.push("userhash=true".to_string());
        }
        format!("Digest {}", parts.join(", "))
    }
}

pub fn pick_auth_from_challenges<'a>(
    challenges: impl IntoIterator<Item = &'a str>,
    pref: AuthPreference,
) -> Option<AuthPreference> {
    let mut has_negotiate = false;
    let mut has_digest = false;
    let mut has_ntlm = false;
    let mut has_basic = false;
    for ch in challenges {
        let trimmed = ch.trim();
        if trimmed.len() >= 9 && trimmed[..9].eq_ignore_ascii_case("negotiate") {
            has_negotiate = true;
        } else if trimmed.len() >= 6 && trimmed[..6].eq_ignore_ascii_case("digest") {
            has_digest = true;
        } else if trimmed.len() >= 4 && trimmed[..4].eq_ignore_ascii_case("ntlm") {
            has_ntlm = true;
        } else if trimmed.len() >= 5 && trimmed[..5].eq_ignore_ascii_case("basic") {
            has_basic = true;
        }
    }
    match pref {
        AuthPreference::Negotiate => has_negotiate.then_some(AuthPreference::Negotiate),
        AuthPreference::Digest => has_digest.then_some(AuthPreference::Digest),
        AuthPreference::Ntlm => has_ntlm.then_some(AuthPreference::Ntlm),
        AuthPreference::Basic => has_basic.then_some(AuthPreference::Basic),
        AuthPreference::Any | AuthPreference::None => {
            if has_negotiate {
                Some(AuthPreference::Negotiate)
            } else if has_digest {
                Some(AuthPreference::Digest)
            } else if has_ntlm {
                Some(AuthPreference::Ntlm)
            } else if has_basic {
                Some(AuthPreference::Basic)
            } else {
                None
            }
        }
        other => Some(other),
    }
}

fn parse_auth_params(input: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b',' || bytes[i].is_ascii_whitespace()) {
            i += 1;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b',' {
            i += 1;
        }
        let key = input[key_start..i].trim().to_ascii_lowercase();
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let val = if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let mut v = String::new();
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                }
                v.push(bytes[i] as char);
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
            }
            v
        } else {
            let v_start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            input[v_start..i].trim().to_string()
        };
        if !key.is_empty() {
            map.insert(key, val);
        }
    }
    map
}

fn escape_quoted(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn generate_cnonce() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(1);
    let pid = std::process::id() as u128;
    let hash = Sha256::digest(format!("{nanos}:{pid}").as_bytes());
    hex_lower(&hash[..8])
}

/// Computes AWS Signature Version 4 headers (`Authorization`, `X-<Provider>-Date`, optional content hash).
pub fn sign_aws_sigv4(
    spec: &str,
    creds: &Credentials,
    method: &str,
    url: &Url,
    headers: &[(String, String)],
    payload: &[u8],
) -> Result<Vec<(String, String)>> {
    if spec.starts_with(':') {
        return Err(RcurlError::new(
            CurlCode::BadFunctionArgument,
            "first aws-sigv4 provider cannot be empty",
        ));
    }
    let effective_spec = if spec.is_empty() { "aws:amz" } else { spec };
    let parts: Vec<&str> = effective_spec.split(':').collect();
    let provider0 = parts.first().copied().filter(|s| !s.is_empty()).unwrap_or("aws");
    let provider1 = parts.get(1).copied().filter(|s| !s.is_empty()).unwrap_or(provider0);

    let host = url.host_str().unwrap_or("");
    let host_labels: Vec<&str> = host.split('.').collect();
    let service = parts
        .get(3)
        .copied()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            if host_labels.len() >= 2 {
                host_labels.first().copied().filter(|s| !s.is_empty())
            } else {
                None
            }
        })
        .ok_or_else(|| {
            RcurlError::new(
                CurlCode::UrlMalformat,
                "aws-sigv4: service missing in parameters and hostname",
            )
        })?
        .to_string();
    let region = parts
        .get(2)
        .copied()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            if host_labels.len() >= 4 && host.ends_with("amazonaws.com") {
                Some(host_labels[host_labels.len() - 3])
            } else {
                None
            }
        })
        .unwrap_or("us-east-1")
        .to_string();

    let p1_title = ucfirst_lower_rest(provider1);
    let date_header_name = format!("X-{p1_title}-Date");
    let date_header_lower = date_header_name.to_ascii_lowercase();
    let content_sha_name = format!("X-{p1_title}-Content-Sha256");

    let mut existing_date: Option<String> = None;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case(&date_header_lower) || k.eq_ignore_ascii_case("date") {
            existing_date = Some(v.trim().to_string());
        }
    }
    let timestamp = existing_date.unwrap_or_else(current_amz_timestamp);
    let date_stamp = timestamp.get(..8).unwrap_or("19700101");

    let double_encode = !matches!(
        service.as_str(),
        "s3" | "s3express" | "s3-outposts" | "s3-object-lambda"
    );
    let canonical_uri = canonicalize_uri_path(url.path(), double_encode);
    let canonical_query = canonicalize_query(url.query().unwrap_or(""));

    let payload_hash = hex_lower(&Sha256::digest(payload));

    let mut header_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let host_header_val = match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    };
    header_map
        .entry("host".to_string())
        .or_default()
        .push(host_header_val);

    let mut added_headers = Vec::new();
    if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(&date_header_lower)) {
        header_map
            .entry(date_header_lower.clone())
            .or_default()
            .push(timestamp.clone());
        added_headers.push((date_header_name, timestamp.clone()));
    }

    let is_s3 = matches!(
        service.as_str(),
        "s3" | "s3express" | "s3-outposts" | "s3-object-lambda"
    );
    if is_s3
        && !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(&content_sha_name))
    {
        header_map
            .entry(content_sha_name.to_ascii_lowercase())
            .or_default()
            .push(payload_hash.clone());
        added_headers.push((content_sha_name, payload_hash.clone()));
    }

    for (k, v) in headers {
        let kl = k.trim().to_ascii_lowercase();
        if kl == "authorization" || kl == "user-agent" || kl == "connection" {
            continue;
        }
        header_map
            .entry(kl)
            .or_default()
            .push(collapse_ws(v.trim()));
    }

    let mut canonical_headers = String::new();
    let mut signed_headers_list = Vec::new();
    for (k, vals) in &header_map {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(&vals.join(","));
        canonical_headers.push('\n');
        signed_headers_list.push(k.as_str());
    }
    let signed_headers = signed_headers_list.join(";");

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        canonical_uri,
        canonical_query,
        canonical_headers,
        signed_headers,
        payload_hash
    );

    let p0_upper = provider0.to_ascii_uppercase();
    let p0_lower = provider0.to_ascii_lowercase();
    let algorithm = format!("{p0_upper}4-HMAC-SHA256");
    let credential_scope = format!("{date_stamp}/{region}/{service}/{p0_lower}4_request");
    let string_to_sign = format!(
        "{algorithm}\n{timestamp}\n{credential_scope}\n{}",
        hex_lower(&Sha256::digest(canonical_request.as_bytes()))
    );

    let k_secret = format!("{p0_upper}4{}", creds.password);
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes())?;
    let k_region = hmac_sha256(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, service.as_bytes())?;
    let k_signing = hmac_sha256(&k_service, format!("{p0_lower}4_request").as_bytes())?;
    let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes())?);

    const AWS_UNRESERVED: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'_')
        .remove(b'.')
        .remove(b'~');
    let escaped_user = percent_encoding::utf8_percent_encode(&creds.username, AWS_UNRESERVED);
    let auth_header = format!(
        "{algorithm} Credential={escaped_user}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );
    added_headers.push(("Authorization".to_string(), auth_header));
    Ok(added_headers)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|e| RcurlError::new(CurlCode::AuthError, format!("HMAC error: {e}")))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn ucfirst_lower_rest(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for (idx, ch) in s.chars().enumerate() {
        if idx == 0 {
            out.extend(ch.to_uppercase());
        } else {
            out.extend(ch.to_lowercase());
        }
    }
    out
}

fn current_amz_timestamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86400);
    let tod = secs.rem_euclid(86400);
    let (y, m, d, _) = unix_days_to_civil(days);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60
    )
}

fn collapse_ws(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_space = false;
    for ch in s.chars() {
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

fn canonicalize_uri_path(path: &str, double_encode: bool) -> String {
    if path.is_empty() {
        return "/".to_string();
    }
    let bytes = path.as_bytes();
    let mut out = String::with_capacity(path.len());
    let mut i = 0;
    while i < bytes.len() {
        let mut c = bytes[i];
        if !double_encode
            && c == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
            && let Ok(val) = u8::from_str_radix(&path[i + 1..i + 3], 16)
        {
            c = val;
            i += 2;
        }
        if is_aws_unreserved(c) || c == b'/' {
            out.push(c as char);
        } else {
            out.push_str(&format!("%{c:02X}"));
        }
        i += 1;
    }
    out
}

fn canonicalize_query(query: &str) -> String {
    if query.is_empty() {
        return String::new();
    }
    let mut pairs: Vec<(String, String)> = query
        .split('&')
        .filter(|s| !s.is_empty())
        .map(|part| match part.split_once('=') {
            Some((k, v)) => (aws_encode_component(k), aws_encode_component(v)),
            None => (aws_encode_component(part), String::new()),
        })
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn aws_encode_component(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        let c = if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
            && let Ok(val) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            i += 3;
            val
        } else if bytes[i] == b'+' {
            i += 1;
            b' '
        } else {
            let b = bytes[i];
            i += 1;
            b
        };
        if is_aws_unreserved(c) {
            out.push(c as char);
        } else {
            out.push_str(&format!("%{c:02X}"));
        }
    }
    out
}

fn is_aws_unreserved(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'~')
}

/// Looks up credentials in a `.netrc` file for `host`.
pub fn lookup_netrc(path: Option<&Path>, host: &str) -> Result<Option<Credentials>> {
    let resolved = match path {
        Some(p) => p.to_path_buf(),
        None => match std::env::var_os("NETRC").or_else(|| std::env::var_os("HOME")) {
            Some(base) => {
                let p = Path::new(&base);
                if std::env::var_os("NETRC").is_some() {
                    p.to_path_buf()
                } else {
                    p.join(".netrc")
                }
            }
            None => return Ok(None),
        },
    };

    let content = match fs::read_to_string(&resolved) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(RcurlError::new(
                CurlCode::ReadError,
                format!("failed reading netrc {}: {e}", resolved.display()),
            ))
        }
    };

    let tokens = tokenize_netrc(&content);
    let mut default_creds: Option<Credentials> = None;
    let mut current_match = false;
    let mut current_default = false;
    let mut login: Option<String> = None;
    let mut password: Option<String> = None;

    let mut i = 0;
    while i < tokens.len() {
        match tokens[i].as_str() {
            "machine" => {
                if current_default && let Some(u) = login.take() {
                    default_creds = Some(Credentials {
                        username: u,
                        password: password.take().unwrap_or_default(),
                    });
                }
                if current_match && let Some(u) = login.take() {
                    return Ok(Some(Credentials {
                        username: u,
                        password: password.take().unwrap_or_default(),
                    }));
                }
                current_default = false;
                login = None;
                password = None;
                i += 1;
                current_match = tokens
                    .get(i)
                    .is_some_and(|m| m.eq_ignore_ascii_case(host));
            }
            "default" => {
                if current_match && let Some(u) = login.take() {
                    return Ok(Some(Credentials {
                        username: u,
                        password: password.take().unwrap_or_default(),
                    }));
                }
                current_match = false;
                current_default = true;
                login = None;
                password = None;
            }
            "login" => {
                i += 1;
                if let Some(val) = tokens.get(i) {
                    login = Some(val.clone());
                }
            }
            "password" => {
                i += 1;
                if let Some(val) = tokens.get(i) {
                    password = Some(val.clone());
                }
            }
            "account" => {
                i += 1;
            }
            "macdef" => {
                break;
            }
            _ => {}
        }
        i += 1;
    }

    if current_match && let Some(u) = login {
        return Ok(Some(Credentials {
            username: u,
            password: password.unwrap_or_default(),
        }));
    }
    if current_default && let Some(u) = login {
        default_creds = Some(Credentials {
            username: u,
            password: password.unwrap_or_default(),
        });
    }
    Ok(default_creds)
}

fn tokenize_netrc(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if !in_quotes && c == '#' {
            for nc in chars.by_ref() {
                if nc == '\n' {
                    break;
                }
            }
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            continue;
        }
        if c == '"' {
            in_quotes = !in_quotes;
            continue;
        }
        if !in_quotes && c.is_whitespace() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}
