use crate::auth::{Credentials, lookup_netrc, parse_userpwd};
use crate::error::{CurlCode, RcurlError, Result};
use crate::gssapi::generate_gss_token_b64;
use crate::net::{BoxedStream, connect_for_url, wrap_tls_stream};
use crate::simple_protos::SimpleProtoResponse;
use crate::tls::{TlsCapture, hex_lower};
use crate::trace::Tracer;
use crate::types::{FtpSslLevel, HeaderItem, OperationConfig, TransferStats};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine;
use hmac::{Hmac, Mac};
use md5::{Digest as _, Md5};
use sha1::Sha1;
use sha2::Sha256;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use url::Url;

type HmacMd5 = Hmac<Md5>;
type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;

struct MailConn {
    stream: BoxedStream,
    buf: Vec<u8>,
    host: String,
    tls_capture: Arc<Mutex<TlsCapture>>,
    read_timeout: Option<Duration>,
}

impl MailConn {
    async fn connect(
        url: &Url,
        cfg: &OperationConfig,
        tracer: &Tracer,
        stats: &mut TransferStats,
    ) -> Result<Self> {
        let host = url
            .host_str()
            .unwrap_or("localhost")
            .trim_matches(['[', ']'])
            .to_string();
        let conn = connect_for_url(
            url,
            cfg,
            Vec::new(),
            true,
            tracer,
            stats.xfer_id,
            stats.conn_id,
        )
        .await?;
        stats.remote_ip = Some(conn.remote_ip);
        stats.remote_port = Some(conn.remote_port);
        stats.local_ip = Some(conn.local_ip);
        stats.local_port = Some(conn.local_port);
        stats.proxy_used = conn.proxy_used;
        stats.http_connect = conn.http_connect_code;
        stats.num_connects += 1;
        stats.time_namelookup = conn.time_namelookup;
        stats.time_connect = conn.time_connect;
        stats.time_appconnect = conn.time_appconnect;

        Ok(Self {
            stream: conn.stream,
            buf: Vec::new(),
            host,
            tls_capture: conn.tls_capture,
            read_timeout: cfg.server_response_timeout,
        })
    }

    async fn upgrade_tls(
        mut self,
        cfg: &OperationConfig,
        stats: &mut TransferStats,
    ) -> Result<Self> {
        self.buf.clear();
        let t0 = Instant::now();
        let (tls_stream, _) = wrap_tls_stream(
            self.stream,
            &self.host,
            &cfg.tls,
            Vec::new(),
            self.tls_capture.clone(),
            cfg.connect_timeout,
        )
        .await?;
        stats.time_appconnect += t0.elapsed();
        self.stream = tls_stream;
        Ok(self)
    }

    async fn send_line(
        &mut self,
        line: &str,
        masked: bool,
        tracer: &Tracer,
        stats: &TransferStats,
    ) -> Result<()> {
        crate::util::reject_crlf_nul(line, "mail command")?;
        if masked {
            let prefix = line.split_whitespace().next().unwrap_or("AUTH");
            tracer.header_out(stats.xfer_id, stats.conn_id, &format!("{prefix} *****\r\n"));
        } else {
            tracer.header_out(stats.xfer_id, stats.conn_id, &format!("{line}\r\n"));
        }
        let wire = format!("{line}\r\n");
        self.stream
            .write_all(wire.as_bytes())
            .await
            .map_err(|e| RcurlError::new(CurlCode::SendError, format!("Mail send error: {e}")))?;
        self.stream
            .flush()
            .await
            .map_err(|e| RcurlError::new(CurlCode::SendError, format!("Mail flush error: {e}")))
    }

    async fn write_raw(&mut self, data: &[u8]) -> Result<()> {
        self.stream
            .write_all(data)
            .await
            .map_err(|e| RcurlError::new(CurlCode::SendError, format!("Mail write error: {e}")))?;
        self.stream
            .flush()
            .await
            .map_err(|e| RcurlError::new(CurlCode::SendError, format!("Mail flush error: {e}")))
    }

    async fn read_line(&mut self, tracer: &Tracer, stats: &TransferStats) -> Result<String> {
        loop {
            if let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                let raw: Vec<u8> = self.buf.drain(..=pos).collect();
                let s = String::from_utf8_lossy(&raw).to_string();
                tracer.header_in(stats.xfer_id, stats.conn_id, &s);
                return Ok(s.trim_end_matches(['\r', '\n']).to_string());
            }
            let mut tmp = [0u8; 4096];
            let n = match self.read_timeout {
                Some(t) => tokio::time::timeout(t, self.stream.read(&mut tmp))
                    .await
                    .map_err(|_| {
                        RcurlError::new(
                            CurlCode::OperationTimedout,
                            "Mail server response timed out",
                        )
                    })?
                    .map_err(|e| {
                        RcurlError::new(CurlCode::RecvError, format!("Mail read error: {e}"))
                    })?,
                None => self
                    .stream
                    .read(&mut tmp)
                    .await
                    .map_err(|e| {
                        RcurlError::new(CurlCode::RecvError, format!("Mail read error: {e}"))
                    })?,
            };
            if n == 0 {
                if !self.buf.is_empty() {
                    let rem = std::mem::take(&mut self.buf);
                    let s = String::from_utf8_lossy(&rem).to_string();
                    tracer.header_in(stats.xfer_id, stats.conn_id, &s);
                    return Ok(s.trim_end_matches(['\r', '\n']).to_string());
                }
                return Err(RcurlError::new(CurlCode::RecvError, "Mail server closed connection unexpectedly"));
            }
            self.buf.extend_from_slice(&tmp[..n]);
            if self.buf.len() > 1024 * 1024 {
                return Err(RcurlError::new(
                    CurlCode::TooLarge,
                    "Mail control line exceeded 1 MiB limit",
                ));
            }
        }
    }

    async fn read_exact_bytes(&mut self, len: usize) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        if !self.buf.is_empty() {
            let take = len.min(self.buf.len());
            out.extend_from_slice(&self.buf.drain(..take).collect::<Vec<_>>());
        }
        while out.len() < len {
            let need = len - out.len();
            let mut tmp = vec![0u8; need.min(16384)];
            let n = self
                .stream
                .read(&mut tmp)
                .await
                .map_err(|e| RcurlError::new(CurlCode::RecvError, format!("Mail literal read error: {e}")))?;
            if n == 0 {
                return Err(RcurlError::new(CurlCode::RecvError, "Truncated IMAP literal from server"));
            }
            out.extend_from_slice(&tmp[..n]);
        }
        Ok(out)
    }
}

fn resolve_mail_credentials(url: &Url, cfg: &OperationConfig) -> Result<Option<Credentials>> {
    let url_user = if !url.username().is_empty() {
        Some(
            percent_encoding::percent_decode_str(url.username())
                .decode_utf8_lossy()
                .to_string(),
        )
    } else {
        None
    };
    let url_pass = url.password().map(|p| {
        percent_encoding::percent_decode_str(p)
            .decode_utf8_lossy()
            .to_string()
    });
    if let Some(u) = url_user {
        return Ok(Some(Credentials {
            username: u,
            password: url_pass.unwrap_or_default(),
        }));
    }
    if let Some(up) = &cfg.userpwd {
        return Ok(Some(parse_userpwd(up)));
    }
    if cfg.netrc || cfg.netrc_optional {
        let host = url.host_str().unwrap_or("");
        if let Some(creds) = lookup_netrc(cfg.netrc_file.as_deref(), host)? {
            return Ok(Some(creds));
        }
    }
    Ok(None)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SaslMech {
    ScramSha256,
    ScramSha1,
    Gssapi,
    DigestMd5,
    CramMd5,
    External,
    Plain,
    Login,
    XOAuth2,
    OAuthBearer,
    Apop,
}

impl SaslMech {
    fn as_wire(self) -> &'static str {
        match self {
            Self::ScramSha256 => "SCRAM-SHA-256",
            Self::ScramSha1 => "SCRAM-SHA-1",
            Self::Gssapi => "GSSAPI",
            Self::DigestMd5 => "DIGEST-MD5",
            Self::CramMd5 => "CRAM-MD5",
            Self::External => "EXTERNAL",
            Self::Plain => "PLAIN",
            Self::Login => "LOGIN",
            Self::XOAuth2 => "XOAUTH2",
            Self::OAuthBearer => "OAUTHBEARER",
            Self::Apop => "APOP",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_uppercase().as_str() {
            "SCRAM-SHA-256" => Some(Self::ScramSha256),
            "SCRAM-SHA-1" => Some(Self::ScramSha1),
            "GSSAPI" => Some(Self::Gssapi),
            "DIGEST-MD5" => Some(Self::DigestMd5),
            "CRAM-MD5" => Some(Self::CramMd5),
            "EXTERNAL" => Some(Self::External),
            "PLAIN" => Some(Self::Plain),
            "LOGIN" => Some(Self::Login),
            "XOAUTH2" => Some(Self::XOAuth2),
            "OAUTHBEARER" => Some(Self::OAuthBearer),
            "APOP" => Some(Self::Apop),
            _ => None,
        }
    }

    fn supports_ir(self) -> bool {
        matches!(
            self,
            Self::Plain
                | Self::XOAuth2
                | Self::OAuthBearer
                | Self::External
                | Self::ScramSha256
                | Self::ScramSha1
                | Self::Gssapi
                | Self::Login
        )
    }
}

fn parse_login_options_auth(login_options: Option<&str>) -> Vec<SaslMech> {
    let Some(opts) = login_options else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for part in opts.split([';', ' ']).map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(val) = part
            .strip_prefix("AUTH=")
            .or_else(|| part.strip_prefix("auth="))
        {
            for m in val.split(',').map(str::trim) {
                if let Some(mech) = SaslMech::from_name(m) {
                    out.push(mech);
                }
            }
        }
    }
    out
}

fn select_sasl_mech(
    server_mechs: &[String],
    cfg: &OperationConfig,
    allow_apop: bool,
) -> Option<SaslMech> {
    let forced = parse_login_options_auth(cfg.login_options.as_deref());
    let has_server = |m: SaslMech| {
        server_mechs
            .iter()
            .any(|s| s.eq_ignore_ascii_case(m.as_wire()))
    };
    if !forced.is_empty() {
        for m in forced {
            if m == SaslMech::Apop && allow_apop {
                return Some(SaslMech::Apop);
            }
            if server_mechs.is_empty() || has_server(m) {
                return Some(m);
            }
        }
        return None;
    }

    if cfg.oauth2_bearer.is_some() {
        if has_server(SaslMech::XOAuth2) {
            return Some(SaslMech::XOAuth2);
        }
        if has_server(SaslMech::OAuthBearer) {
            return Some(SaslMech::OAuthBearer);
        }
        if server_mechs.is_empty() {
            return Some(SaslMech::XOAuth2);
        }
    }

    [
        SaslMech::ScramSha256,
        SaslMech::ScramSha1,
        SaslMech::DigestMd5,
        SaslMech::CramMd5,
        SaslMech::Plain,
        SaslMech::Login,
        SaslMech::External,
        SaslMech::Gssapi,
    ]
    .into_iter()
    .find(|&cand| has_server(cand))
}

fn resolve_mail_creds_or_external(
    url: &Url,
    cfg: &OperationConfig,
    server_mechs: &[String],
) -> Result<Option<Credentials>> {
    if let Some(c) = resolve_mail_credentials(url, cfg)? {
        return Ok(Some(c));
    }
    let forced = parse_login_options_auth(cfg.login_options.as_deref());
    let ext_or_gss = forced
        .iter()
        .any(|m| matches!(m, SaslMech::External | SaslMech::Gssapi))
        || (cfg.tls.client_cert.is_some()
            && server_mechs
                .iter()
                .any(|s| s.eq_ignore_ascii_case("EXTERNAL")));
    if ext_or_gss {
        return Ok(Some(Credentials {
            username: cfg.sasl_authzid.clone().unwrap_or_default(),
            password: String::new(),
        }));
    }
    Ok(None)
}

fn encode_b64(s: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(s.as_bytes())
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn random_hex(bytes: usize) -> String {
    let mut raw = vec![0u8; bytes];
    let _ = SystemRandom::new().fill(&mut raw);
    hex_lower(&raw)
}

fn sasl_plain_b64(creds: &Credentials, authzid: Option<&str>) -> String {
    let zid = authzid.unwrap_or("");
    let payload = format!("{zid}\0{}\0{}", creds.username, creds.password);
    encode_b64(&payload)
}

fn sasl_xoauth2_b64(user: &str, token: &str) -> String {
    let payload = format!("user={user}\x01auth=Bearer {token}\x01\x01");
    encode_b64(&payload)
}

fn sasl_oauthbearer_b64(user: &str, token: &str) -> String {
    let payload = format!("n,a={user},\x01auth=Bearer {token}\x01\x01");
    encode_b64(&payload)
}

fn sasl_cram_md5_b64(creds: &Credentials, b64_challenge: &str) -> Result<String> {
    let challenge = base64::engine::general_purpose::STANDARD
        .decode(b64_challenge.trim())
        .map_err(|e| RcurlError::new(CurlCode::AuthError, format!("Invalid CRAM-MD5 challenge: {e}")))?;
    let mut mac = HmacMd5::new_from_slice(creds.password.as_bytes())
        .map_err(|_| RcurlError::new(CurlCode::AuthError, "CRAM-MD5 key error"))?;
    mac.update(&challenge);
    let digest = hex_lower(&mac.finalize().into_bytes());
    Ok(encode_b64(&format!("{} {digest}", creds.username)))
}

fn parse_digest_md5_directives(raw: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b',' || bytes[i].is_ascii_whitespace()) {
            i += 1;
        }
        let k_start = i;
        while i < bytes.len() && bytes[i] != b'=' {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key = raw[k_start..i].trim().to_ascii_lowercase();
        i += 1;
        let val = if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let mut s = String::new();
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                }
                s.push(bytes[i] as char);
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            s
        } else {
            let v_start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            raw[v_start..i].trim().to_string()
        };
        out.push((key, val));
    }
    out
}

fn sasl_digest_md5_response(
    creds: &Credentials,
    authzid: Option<&str>,
    service: &str,
    host: &str,
    b64_challenge: &str,
) -> Result<(String, String)> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64_challenge.trim())
        .map_err(|e| RcurlError::new(CurlCode::AuthError, format!("Invalid DIGEST-MD5 challenge: {e}")))?;
    let text = String::from_utf8_lossy(&raw);
    let dirs = parse_digest_md5_directives(&text);
    let get = |k: &str| dirs.iter().find(|(dk, _)| dk == k).map(|(_, v)| v.as_str());

    let realm = get("realm").unwrap_or("");
    let nonce = get("nonce").ok_or_else(|| {
        RcurlError::new(CurlCode::AuthError, "DIGEST-MD5 challenge missing nonce")
    })?;
    let cnonce = random_hex(16);
    let nc = "00000001";
    let digest_uri = format!("{service}/{host}");

    let mut a1_base = Md5::new();
    a1_base.update(format!("{}:{realm}:{}", creds.username, creds.password).as_bytes());
    let h_user_realm_pw = a1_base.finalize();

    let mut a1 = Md5::new();
    a1.update(h_user_realm_pw);
    a1.update(format!(":{nonce}:{cnonce}").as_bytes());
    if let Some(zid) = authzid
        && !zid.is_empty()
    {
        a1.update(format!(":{zid}").as_bytes());
    }
    let ha1 = hex_lower(&a1.finalize());

    let ha2 = hex_lower(&Md5::digest(format!("AUTHENTICATE:{digest_uri}").as_bytes()));
    let resp_hex = hex_lower(&Md5::digest(
        format!("{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}").as_bytes(),
    ));
    let ha2_srv = hex_lower(&Md5::digest(format!(":{digest_uri}").as_bytes()));
    let rspauth_hex = hex_lower(&Md5::digest(
        format!("{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2_srv}").as_bytes(),
    ));

    let q = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let mut msg = format!(
        "username=\"{}\",realm=\"{}\",nonce=\"{}\",cnonce=\"{}\",nc={nc},qop=auth,digest-uri=\"{}\",response={resp_hex},charset=utf-8",
        q(&creds.username),
        q(realm),
        q(nonce),
        q(&cnonce),
        q(&digest_uri)
    );
    if let Some(zid) = authzid
        && !zid.is_empty()
    {
        msg.push_str(&format!(",authzid=\"{}\"", q(zid)));
    }
    Ok((encode_b64(&msg), rspauth_hex))
}

#[derive(Clone, Copy)]
enum ScramHash {
    Sha1,
    Sha256,
}

impl ScramHash {
    fn hmac(self, key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Sha1 => {
                let mut m = HmacSha1::new_from_slice(key)
                    .map_err(|_| RcurlError::new(CurlCode::AuthError, "SCRAM HMAC key error"))?;
                m.update(data);
                Ok(m.finalize().into_bytes().to_vec())
            }
            Self::Sha256 => {
                let mut m = HmacSha256::new_from_slice(key)
                    .map_err(|_| RcurlError::new(CurlCode::AuthError, "SCRAM HMAC key error"))?;
                m.update(data);
                Ok(m.finalize().into_bytes().to_vec())
            }
        }
    }

    fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => Sha1::digest(data).to_vec(),
            Self::Sha256 => Sha256::digest(data).to_vec(),
        }
    }

    fn hi(self, password: &[u8], salt: &[u8], iterations: u32) -> Result<Vec<u8>> {
        let mut s_one = Vec::with_capacity(salt.len() + 4);
        s_one.extend_from_slice(salt);
        s_one.extend_from_slice(&1u32.to_be_bytes());
        let mut u = self.hmac(password, &s_one)?;
        let mut result = u.clone();
        for _ in 1..iterations {
            u = self.hmac(password, &u)?;
            for (r, x) in result.iter_mut().zip(u.iter()) {
                *r ^= *x;
            }
        }
        Ok(result)
    }
}

fn scram_escape_name(name: &str) -> String {
    name.replace('=', "=3D").replace(',', "=2C")
}

struct SaslSession {
    mech: SaslMech,
    service: String,
    host: String,
    creds: Credentials,
    authzid: Option<String>,
    token: String,
    service_override: Option<String>,
    delegate: bool,
    step: u8,
    expected_digest_rspauth: Option<String>,
    scram_client_nonce: String,
    scram_gs2_header: String,
    scram_client_first_bare: String,
    scram_expected_srv_sig: Option<Vec<u8>>,
}

impl SaslSession {
    fn new(
        mech: SaslMech,
        service: &str,
        host: &str,
        creds: Credentials,
        cfg: &OperationConfig,
    ) -> Self {
        let token = cfg
            .oauth2_bearer
            .as_deref()
            .unwrap_or(&creds.password)
            .to_string();
        let c_nonce = random_hex(18);
        let gs2 = match cfg.sasl_authzid.as_deref() {
            Some(z) if !z.is_empty() => format!("n,a={},", scram_escape_name(z)),
            _ => "n,,".to_string(),
        };
        let bare = format!("n={},r={c_nonce}", scram_escape_name(&creds.username));
        Self {
            mech,
            service: service.to_string(),
            host: host.to_string(),
            creds,
            authzid: cfg.sasl_authzid.clone(),
            token,
            service_override: cfg.service_name.clone(),
            delegate: cfg.delegation.is_some(),
            step: 0,
            expected_digest_rspauth: None,
            scram_client_nonce: c_nonce,
            scram_gs2_header: gs2,
            scram_client_first_bare: bare,
            scram_expected_srv_sig: None,
        }
    }

    fn initial_response(&mut self, send_ir: bool) -> Result<Option<String>> {
        if !send_ir || !self.mech.supports_ir() {
            return Ok(None);
        }
        let val = match self.mech {
            SaslMech::Plain => sasl_plain_b64(&self.creds, self.authzid.as_deref()),
            SaslMech::XOAuth2 => sasl_xoauth2_b64(&self.creds.username, &self.token),
            SaslMech::OAuthBearer => sasl_oauthbearer_b64(&self.creds.username, &self.token),
            SaslMech::Login => {
                self.step = 1;
                encode_b64(&self.creds.username)
            }
            SaslMech::External => match self.authzid.as_deref() {
                Some(z) if !z.is_empty() => encode_b64(z),
                _ => "=".to_string(),
            },
            SaslMech::ScramSha256 | SaslMech::ScramSha1 => {
                self.step = 1;
                encode_b64(&format!("{}{}", self.scram_gs2_header, self.scram_client_first_bare))
            }
            SaslMech::Gssapi => {
                self.step = 1;
                let svc = self.service_override.as_deref().unwrap_or(&self.service);
                generate_gss_token_b64(svc, &self.host, None, false, self.delegate)?
            }
            _ => return Ok(None),
        };
        Ok(Some(val))
    }

    fn step(&mut self, challenge_b64: &str) -> Result<String> {
        let chal = challenge_b64.trim();
        match self.mech {
            SaslMech::CramMd5 => sasl_cram_md5_b64(&self.creds, chal),
            SaslMech::Plain => Ok(sasl_plain_b64(&self.creds, self.authzid.as_deref())),
            SaslMech::XOAuth2 => Ok(sasl_xoauth2_b64(&self.creds.username, &self.token)),
            SaslMech::OAuthBearer => Ok(sasl_oauthbearer_b64(&self.creds.username, &self.token)),
            SaslMech::External => match self.authzid.as_deref() {
                Some(z) if !z.is_empty() => Ok(encode_b64(z)),
                _ => Ok(String::new()),
            },
            SaslMech::Login => {
                self.step += 1;
                if self.step == 1 {
                    Ok(encode_b64(&self.creds.username))
                } else {
                    Ok(encode_b64(&self.creds.password))
                }
            }
            SaslMech::DigestMd5 => {
                if self.step == 0 {
                    self.step = 1;
                    let (resp, exp_rsp) = sasl_digest_md5_response(
                        &self.creds,
                        self.authzid.as_deref(),
                        &self.service,
                        &self.host,
                        chal,
                    )?;
                    self.expected_digest_rspauth = Some(exp_rsp);
                    Ok(resp)
                } else {
                    let raw = base64::engine::general_purpose::STANDARD
                        .decode(chal)
                        .map_err(|e| {
                            RcurlError::new(CurlCode::AuthError, format!("Invalid DIGEST-MD5 rspauth: {e}"))
                        })?;
                    let txt = String::from_utf8_lossy(&raw);
                    let got = parse_digest_md5_directives(&txt)
                        .into_iter()
                        .find(|(k, _)| k == "rspauth")
                        .map(|(_, v)| v)
                        .ok_or_else(|| {
                            RcurlError::new(CurlCode::AuthError, "DIGEST-MD5 final missing rspauth")
                        })?;
                    if let Some(exp) = &self.expected_digest_rspauth
                        && !ct_eq(got.as_bytes(), exp.as_bytes())
                    {
                        return Err(RcurlError::new(
                            CurlCode::LoginDenied,
                            "DIGEST-MD5 server rspauth verification failed",
                        ));
                    }
                    self.step = 2;
                    Ok(String::new())
                }
            }
            SaslMech::ScramSha256 | SaslMech::ScramSha1 => {
                let hash = if self.mech == SaslMech::ScramSha256 {
                    ScramHash::Sha256
                } else {
                    ScramHash::Sha1
                };
                if self.step == 0 {
                    self.step = 1;
                    return Ok(encode_b64(&format!(
                        "{}{}",
                        self.scram_gs2_header, self.scram_client_first_bare
                    )));
                }
                if self.step == 1 {
                    self.step = 2;
                    let srv_first_bytes = base64::engine::general_purpose::STANDARD
                        .decode(chal)
                        .map_err(|e| {
                            RcurlError::new(CurlCode::AuthError, format!("Invalid SCRAM challenge: {e}"))
                        })?;
                    let srv_first = String::from_utf8(srv_first_bytes).map_err(|_| {
                        RcurlError::new(CurlCode::AuthError, "Non-UTF8 SCRAM server-first-message")
                    })?;
                    let mut nonce = None;
                    let mut salt_b64 = None;
                    let mut iters: Option<u32> = None;
                    for kv in srv_first.split(',') {
                        if let Some(v) = kv.strip_prefix("r=") {
                            nonce = Some(v.to_string());
                        } else if let Some(v) = kv.strip_prefix("s=") {
                            salt_b64 = Some(v.to_string());
                        } else if let Some(v) = kv.strip_prefix("i=") {
                            iters = v.parse::<u32>().ok();
                        }
                    }
                    let combined_nonce = nonce.ok_or_else(|| {
                        RcurlError::new(CurlCode::AuthError, "SCRAM server missing r= nonce")
                    })?;
                    if !combined_nonce.starts_with(&self.scram_client_nonce)
                        || combined_nonce.len() <= self.scram_client_nonce.len()
                    {
                        return Err(RcurlError::new(
                            CurlCode::LoginDenied,
                            "SCRAM server nonce does not match client nonce",
                        ));
                    }
                    let salt = base64::engine::general_purpose::STANDARD
                        .decode(salt_b64.as_deref().unwrap_or(""))
                        .map_err(|e| {
                            RcurlError::new(CurlCode::AuthError, format!("Invalid SCRAM salt: {e}"))
                        })?;
                    let iter_cnt = iters.filter(|&i| (1..=1_000_000).contains(&i)).ok_or_else(|| {
                        RcurlError::new(CurlCode::AuthError, "Invalid SCRAM iteration count")
                    })?;
                    let salted_pw = hash.hi(self.creds.password.as_bytes(), &salt, iter_cnt)?;
                    let client_key = hash.hmac(&salted_pw, b"Client Key")?;
                    let stored_key = hash.hash(&client_key);
                    let final_no_proof = format!(
                        "c={},r={combined_nonce}",
                        encode_b64(&self.scram_gs2_header)
                    );
                    let auth_msg = format!(
                        "{},{srv_first},{final_no_proof}",
                        self.scram_client_first_bare
                    );
                    let client_sig = hash.hmac(&stored_key, auth_msg.as_bytes())?;
                    let proof: Vec<u8> = client_key
                        .iter()
                        .zip(client_sig.iter())
                        .map(|(a, b)| a ^ b)
                        .collect();
                    let server_key = hash.hmac(&salted_pw, b"Server Key")?;
                    self.scram_expected_srv_sig =
                        Some(hash.hmac(&server_key, auth_msg.as_bytes())?);
                    let final_msg = format!(
                        "{final_no_proof},p={}",
                        base64::engine::general_purpose::STANDARD.encode(&proof)
                    );
                    return Ok(encode_b64(&final_msg));
                }
                let srv_final_bytes = base64::engine::general_purpose::STANDARD
                    .decode(chal)
                    .map_err(|e| {
                        RcurlError::new(CurlCode::AuthError, format!("Invalid SCRAM final message: {e}"))
                    })?;
                let srv_final = String::from_utf8(srv_final_bytes).map_err(|_| {
                    RcurlError::new(CurlCode::AuthError, "Non-UTF8 SCRAM server-final-message")
                })?;
                for kv in srv_final.split(',') {
                    if let Some(e_msg) = kv.strip_prefix("e=") {
                        return Err(RcurlError::new(
                            CurlCode::LoginDenied,
                            format!("SCRAM authentication error: {e_msg}"),
                        ));
                    }
                    if let Some(v_b64) = kv.strip_prefix("v=") {
                        let got = base64::engine::general_purpose::STANDARD
                            .decode(v_b64.trim())
                            .map_err(|_| {
                                RcurlError::new(CurlCode::LoginDenied, "Invalid SCRAM server signature")
                            })?;
                        if let Some(exp) = &self.scram_expected_srv_sig
                            && !ct_eq(&got, exp)
                        {
                            return Err(RcurlError::new(
                                CurlCode::LoginDenied,
                                "SCRAM server signature mismatch",
                            ));
                        }
                        self.step = 3;
                        return Ok(String::new());
                    }
                }
                Err(RcurlError::new(
                    CurlCode::LoginDenied,
                    "SCRAM server-final missing verifier",
                ))
            }
            SaslMech::Gssapi => {
                if self.step == 0 {
                    self.step = 1;
                    let svc = self.service_override.as_deref().unwrap_or(&self.service);
                    return generate_gss_token_b64(
                        svc,
                        &self.host,
                        if chal.is_empty() { None } else { Some(chal) },
                        false,
                        self.delegate,
                    );
                }
                let raw_sec = base64::engine::general_purpose::STANDARD
                    .decode(chal)
                    .unwrap_or_default();
                if raw_sec.len() == 4 {
                    self.step = 2;
                    let mut reply = vec![0x01u8, 0x00, 0x00, 0x00];
                    if let Some(zid) = self.authzid.as_deref() {
                        reply.extend_from_slice(zid.as_bytes());
                    }
                    return Ok(base64::engine::general_purpose::STANDARD.encode(&reply));
                }
                let svc = self.service_override.as_deref().unwrap_or(&self.service);
                generate_gss_token_b64(
                    svc,
                    &self.host,
                    if chal.is_empty() { None } else { Some(chal) },
                    false,
                    self.delegate,
                )
            }
            SaslMech::Apop => Err(RcurlError::new(
                CurlCode::AuthError,
                "APOP invalid in SASL challenge exchange",
            )),
        }
    }
}

// ---------------------------------------------------------------------------
// SMTP / SMTPS
// ---------------------------------------------------------------------------

struct SmtpReply {
    code: u16,
    lines: Vec<String>,
}

async fn smtp_read_reply(
    conn: &mut MailConn,
    tracer: &Tracer,
    stats: &TransferStats,
) -> Result<SmtpReply> {
    let mut lines = Vec::new();
    let code;
    loop {
        let line = conn.read_line(tracer, stats).await?;
        if line.len() < 3 {
            return Err(RcurlError::new(
                CurlCode::WeirdServerReply,
                format!("Malformed SMTP reply: '{line}'"),
            ));
        }
        let c: u16 = line[..3].parse().map_err(|_| {
            RcurlError::new(CurlCode::WeirdServerReply, format!("Malformed SMTP code: '{line}'"))
        })?;
        let sep = line.as_bytes().get(3).copied();
        let text = if line.len() > 4 {
            line[4..].to_string()
        } else {
            String::new()
        };
        lines.push(text);
        if sep != Some(b'-') {
            code = c;
            break;
        }
    }
    Ok(SmtpReply { code, lines })
}

#[derive(Default)]
struct SmtpCaps {
    starttls: bool,
    smtputf8: bool,
    auth_mechs: Vec<String>,
    auth_supported: bool,
}

fn parse_smtp_ehlo_caps(lines: &[String]) -> SmtpCaps {
    let mut caps = SmtpCaps::default();
    for line in lines.iter().skip(1) {
        let upper = line.trim().to_ascii_uppercase();
        if upper == "STARTTLS" {
            caps.starttls = true;
        } else if upper == "SMTPUTF8" {
            caps.smtputf8 = true;
        } else if upper == "AUTH" || upper.starts_with("AUTH ") || upper.starts_with("AUTH=") {
            caps.auth_supported = true;
            let rest = upper
                .strip_prefix("AUTH")
                .unwrap_or("")
                .trim_start_matches([' ', '=']);
            for tok in rest.split_whitespace() {
                caps.auth_mechs.push(tok.to_string());
            }
        }
    }
    caps
}

fn format_smtp_addr(addr: &str) -> String {
    let t = addr.trim();
    if t.starts_with('<') && t.ends_with('>') {
        t.to_string()
    } else {
        format!("<{t}>")
    }
}

fn dot_stuff_smtp(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 32);
    let mut at_line_start = true;
    let mut i = 0;
    while i < data.len() {
        let b = data[i];
        if at_line_start && b == b'.' {
            out.push(b'.');
        }
        if b == b'\n' {
            if out.last().copied() != Some(b'\r') {
                out.push(b'\r');
            }
            out.push(b'\n');
            at_line_start = true;
        } else if b == b'\r' {
            out.push(b'\r');
            if data.get(i + 1).copied() == Some(b'\n') {
                out.push(b'\n');
                i += 1;
            } else {
                out.push(b'\n');
            }
            at_line_start = true;
        } else {
            out.push(b);
            at_line_start = false;
        }
        i += 1;
    }
    if !out.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b".\r\n");
    out
}

/// Executes `smtp://` and `smtps://` transfers.
pub async fn execute_smtp(
    url: &Url,
    cfg: &OperationConfig,
    upload_data: Option<&[u8]>,
    tracer: &Tracer,
    stats: &mut TransferStats,
) -> Result<SimpleProtoResponse> {
    let start = Instant::now();
    let is_implicit_tls = url.scheme().eq_ignore_ascii_case("smtps");
    stats.scheme = if is_implicit_tls { "SMTPS" } else { "SMTP" }.to_string();
    stats.effective_url = url.to_string();
    stats.method = cfg.method.clone().unwrap_or_else(|| "MAIL".to_string());

    let mut conn = MailConn::connect(url, cfg, tracer, stats).await?;

    let greeting = smtp_read_reply(&mut conn, tracer, stats).await?;
    if greeting.code != 220 {
        return Err(RcurlError::new(
            CurlCode::WeirdServerReply,
            format!("SMTP unexpected greeting {}", greeting.code),
        ));
    }

    let helo_domain = url
        .path()
        .trim_matches('/')
        .split('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("localhost")
        .to_string();

    conn.send_line(&format!("EHLO {helo_domain}"), false, tracer, stats)
        .await?;
    let mut ehlo_reply = smtp_read_reply(&mut conn, tracer, stats).await?;
    if matches!(ehlo_reply.code, 500 | 502) {
        conn.send_line(&format!("HELO {helo_domain}"), false, tracer, stats)
            .await?;
        ehlo_reply = smtp_read_reply(&mut conn, tracer, stats).await?;
    }
    if ehlo_reply.code != 250 {
        return Err(RcurlError::new(
            CurlCode::WeirdServerReply,
            format!("SMTP EHLO failed: {}", ehlo_reply.code),
        ));
    }
    let mut caps = parse_smtp_ehlo_caps(&ehlo_reply.lines);

    if !is_implicit_tls && cfg.ftp_ssl_level != FtpSslLevel::None {
        if caps.starttls {
            conn.send_line("STARTTLS", false, tracer, stats).await?;
            let tls_reply = smtp_read_reply(&mut conn, tracer, stats).await?;
            if tls_reply.code != 220 {
                return Err(RcurlError::new(
                    CurlCode::UseSslFailed,
                    format!("SMTP STARTTLS rejected: {}", tls_reply.code),
                ));
            }
            conn = conn.upgrade_tls(cfg, stats).await?;
            conn.send_line(&format!("EHLO {helo_domain}"), false, tracer, stats)
                .await?;
            let ehlo2 = smtp_read_reply(&mut conn, tracer, stats).await?;
            if ehlo2.code != 250 {
                return Err(RcurlError::new(
                    CurlCode::WeirdServerReply,
                    format!("SMTP post-TLS EHLO failed: {}", ehlo2.code),
                ));
            }
            caps = parse_smtp_ehlo_caps(&ehlo2.lines);
        } else if cfg.ftp_ssl_level != FtpSslLevel::Try {
            return Err(RcurlError::new(
                CurlCode::UseSslFailed,
                "SMTP server does not support STARTTLS",
            ));
        }
    }

    if let Some(creds) = resolve_mail_creds_or_external(url, cfg, &caps.auth_mechs)? {
        let mech = select_sasl_mech(&caps.auth_mechs, cfg, false).ok_or_else(|| {
            RcurlError::new(CurlCode::LoginDenied, "No supported SMTP AUTH mechanism offered")
        })?;
        smtp_authenticate(&mut conn, mech, &creds, cfg, tracer, stats).await?;
    } else if cfg.oauth2_bearer.is_some() {
        return Err(RcurlError::new(
            CurlCode::LoginDenied,
            "XOAUTH2/OAUTHBEARER requires a username (-u user)",
        ));
    }

    let mut body_out = Vec::new();
    let final_code: u16;

    if let Some(custom_req) = &cfg.method {
        let cmd_upper = custom_req.trim().to_ascii_uppercase();
        let line = if (cmd_upper == "VRFY" || cmd_upper == "EXPN")
            && !custom_req.contains(' ')
            && let Some(first_rcpt) = cfg.mail_rcpt.first()
        {
            format!("{custom_req} {first_rcpt}")
        } else {
            custom_req.clone()
        };
        conn.send_line(&line, false, tracer, stats).await?;
        let reply = smtp_read_reply(&mut conn, tracer, stats).await?;
        final_code = reply.code;
        if reply.code >= 400 {
            return Err(RcurlError::new(
                CurlCode::QuoteError,
                format!("SMTP {custom_req} failed with {}", reply.code),
            ));
        }
        for l in &reply.lines {
            body_out.extend_from_slice(l.as_bytes());
            body_out.extend_from_slice(b"\r\n");
        }
    } else if cfg.list_only && !cfg.mail_rcpt.is_empty() {
        let target = &cfg.mail_rcpt[0];
        conn.send_line(&format!("EXPN {target}"), false, tracer, stats).await?;
        let reply = smtp_read_reply(&mut conn, tracer, stats).await?;
        final_code = reply.code;
        if reply.code >= 400 {
            return Err(RcurlError::new(
                CurlCode::QuoteError,
                format!("SMTP EXPN failed with {}", reply.code),
            ));
        }
        for l in &reply.lines {
            body_out.extend_from_slice(l.as_bytes());
            body_out.extend_from_slice(b"\r\n");
        }
    } else {
        let mail_from = cfg
            .mail_from
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                RcurlError::new(CurlCode::UrlMalformat, "SMTP upload requires --mail-from")
            })?;
        if cfg.mail_rcpt.is_empty() {
            return Err(RcurlError::new(
                CurlCode::UrlMalformat,
                "SMTP upload requires at least one --mail-rcpt",
            ));
        }

        let payload = upload_data.unwrap_or(&[]);
        let mut from_cmd = format!("MAIL FROM:{}", format_smtp_addr(mail_from));
        if let Some(auth) = &cfg.mail_auth {
            from_cmd.push_str(&format!(" AUTH={}", format_smtp_addr(auth)));
        }
        if caps.smtputf8
            && (!mail_from.is_ascii() || cfg.mail_rcpt.iter().any(|r| !r.is_ascii()))
        {
            from_cmd.push_str(" SMTPUTF8");
        }
        conn.send_line(&from_cmd, false, tracer, stats).await?;
        let mf_reply = smtp_read_reply(&mut conn, tracer, stats).await?;
        if mf_reply.code >= 400 {
            return Err(RcurlError::new(
                CurlCode::SendError,
                format!("SMTP MAIL FROM rejected ({}): {}", mf_reply.code, mf_reply.lines.join(" ")),
            ));
        }

        let mut accepted_rcpt = 0usize;
        for rcpt in &cfg.mail_rcpt {
            conn.send_line(&format!("RCPT TO:{}", format_smtp_addr(rcpt)), false, tracer, stats)
                .await?;
            let rcpt_reply = smtp_read_reply(&mut conn, tracer, stats).await?;
            if rcpt_reply.code >= 400 {
                if !cfg.mail_rcpt_allowfails {
                    return Err(RcurlError::new(
                        CurlCode::SendError,
                        format!(
                            "SMTP RCPT TO {} rejected ({}): {}",
                            rcpt,
                            rcpt_reply.code,
                            rcpt_reply.lines.join(" ")
                        ),
                    ));
                }
            } else {
                accepted_rcpt += 1;
            }
        }
        if accepted_rcpt == 0 {
            return Err(RcurlError::new(
                CurlCode::SendError,
                "SMTP failed: all recipients rejected",
            ));
        }

        conn.send_line("DATA", false, tracer, stats).await?;
        let data_reply = smtp_read_reply(&mut conn, tracer, stats).await?;
        if data_reply.code != 354 {
            return Err(RcurlError::new(
                CurlCode::SendError,
                format!("SMTP DATA rejected ({})", data_reply.code),
            ));
        }

        let stuffed = dot_stuff_smtp(payload);
        conn.write_raw(&stuffed).await?;
        stats.size_upload = payload.len() as u64;
        let done_reply = smtp_read_reply(&mut conn, tracer, stats).await?;
        final_code = done_reply.code;
        if done_reply.code >= 400 {
            return Err(RcurlError::new(
                CurlCode::SendError,
                format!("SMTP message rejected ({})", done_reply.code),
            ));
        }
    }

    let _ = conn.send_line("QUIT", false, tracer, stats).await;
    let _ = smtp_read_reply(&mut conn, tracer, stats).await;

    stats.http_code = final_code;
    stats.size_download = body_out.len() as u64;
    stats.size_delivered = body_out.len() as u64;
    stats.time_total = start.elapsed();

    Ok(SimpleProtoResponse {
        status_code: final_code,
        headers: Vec::new(),
        raw_headers: String::new(),
        body: body_out,
    })
}

async fn smtp_authenticate(
    conn: &mut MailConn,
    mech: SaslMech,
    creds: &Credentials,
    cfg: &OperationConfig,
    tracer: &Tracer,
    stats: &TransferStats,
) -> Result<()> {
    let host = conn.host.clone();
    let mut session = SaslSession::new(mech, "smtp", &host, creds.clone(), cfg);
    let send_ir = cfg.sasl_ir
        || matches!(
            mech,
            SaslMech::Plain | SaslMech::XOAuth2 | SaslMech::OAuthBearer
        );
    let ir = session.initial_response(send_ir && cfg.sasl_ir)?;

    let cmd = match &ir {
        Some(b64) => format!("AUTH {} {b64}", mech.as_wire()),
        None => format!("AUTH {}", mech.as_wire()),
    };
    conn.send_line(&cmd, ir.is_some(), tracer, stats).await?;

    loop {
        let reply = smtp_read_reply(conn, tracer, stats).await?;
        match reply.code {
            235 => return Ok(()),
            334 => {
                let chal = reply.lines.first().map(String::as_str).unwrap_or("");
                let resp = session.step(chal)?;
                conn.send_line(&resp, true, tracer, stats).await?;
            }
            _ => {
                return Err(RcurlError::new(
                    CurlCode::LoginDenied,
                    format!("SMTP authentication failed ({}): {}", reply.code, reply.lines.join(" ")),
                ));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// IMAP / IMAPS
// ---------------------------------------------------------------------------

struct ImapTarget {
    mailbox: String,
    uidvalidity: Option<String>,
    uid: Option<String>,
    mailindex: Option<String>,
    section: Option<String>,
    partial: Option<String>,
    query: Option<String>,
}

fn parse_imap_url(url: &Url) -> ImapTarget {
    let raw_path = url.path().trim_start_matches('/');
    let decoded_path = percent_encoding::percent_decode_str(raw_path)
        .decode_utf8_lossy()
        .to_string();

    let mut mailbox_parts: Vec<String> = Vec::new();
    let mut uidvalidity = None;
    let mut uid = None;
    let mut mailindex = None;
    let mut section = None;
    let mut partial = None;

    for seg in decoded_path.split('/').filter(|s| !s.is_empty()) {
        let mut sub_iter = seg.split(';');
        let first = sub_iter.next().unwrap_or("");
        let mut consumed_as_param = false;
        if let Some((k, v)) = first.split_once('=') {
            match k.to_ascii_uppercase().as_str() {
                "UIDVALIDITY" => {
                    uidvalidity = Some(v.to_string());
                    consumed_as_param = true;
                }
                "UID" => {
                    uid = Some(v.to_string());
                    consumed_as_param = true;
                }
                "MAILINDEX" => {
                    mailindex = Some(v.to_string());
                    consumed_as_param = true;
                }
                "SECTION" => {
                    section = Some(v.to_string());
                    consumed_as_param = true;
                }
                "PARTIAL" => {
                    partial = Some(v.to_string());
                    consumed_as_param = true;
                }
                _ => {}
            }
        }
        if !consumed_as_param && !first.is_empty() {
            mailbox_parts.push(first.to_string());
        }
        for param in sub_iter {
            if let Some((k, v)) = param.split_once('=') {
                match k.to_ascii_uppercase().as_str() {
                    "UIDVALIDITY" => uidvalidity = Some(v.to_string()),
                    "UID" => uid = Some(v.to_string()),
                    "MAILINDEX" => mailindex = Some(v.to_string()),
                    "SECTION" => section = Some(v.to_string()),
                    "PARTIAL" => partial = Some(v.to_string()),
                    _ => {}
                }
            }
        }
    }

    let query = url.query().map(|q| {
        percent_encoding::percent_decode_str(q)
            .decode_utf8_lossy()
            .to_string()
    });

    ImapTarget {
        mailbox: mailbox_parts.join("/"),
        uidvalidity,
        uid,
        mailindex,
        section,
        partial,
        query,
    }
}

fn imap_quote(s: &str) -> String {
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

struct ImapCaps {
    starttls: bool,
    sasl_ir: bool,
    login_disabled: bool,
    auth_mechs: Vec<String>,
}

fn parse_imap_caps(lines: &[String]) -> ImapCaps {
    let mut caps = ImapCaps {
        starttls: false,
        sasl_ir: false,
        login_disabled: false,
        auth_mechs: Vec::new(),
    };
    for line in lines {
        let content = if let (Some(a), Some(b)) = (line.find('['), line.find(']')) {
            if a < b { &line[a + 1..b] } else { line.as_str() }
        } else {
            line.as_str()
        };
        for tok in content.split_whitespace() {
            let up = tok.to_ascii_uppercase();
            if up == "STARTTLS" {
                caps.starttls = true;
            } else if up == "SASL-IR" {
                caps.sasl_ir = true;
            } else if up == "LOGINDISABLED" {
                caps.login_disabled = true;
            } else if let Some(mech) = up.strip_prefix("AUTH=") {
                caps.auth_mechs.push(mech.to_string());
            }
        }
    }
    caps
}

fn parse_literal_len(line: &str) -> Option<usize> {
    let stripped = line.trim_end();
    if !stripped.ends_with('}') {
        return None;
    }
    let open = stripped.rfind('{')?;
    stripped[open + 1..stripped.len() - 1].parse::<usize>().ok()
}

/// Reads an IMAP command response until `<tag> OK/NO/BAD`, capturing untagged lines and literals.
async fn imap_read_response(
    conn: &mut MailConn,
    tag: &str,
    tracer: &Tracer,
    stats: &TransferStats,
) -> Result<(String, Vec<String>, Vec<Vec<u8>>)> {
    let mut untagged = Vec::new();
    let mut literals = Vec::new();
    loop {
        let line = conn.read_line(tracer, stats).await?;
        if let Some(rest) = line.strip_prefix(tag) {
            let rest_trim = rest.trim();
            let status = rest_trim
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_ascii_uppercase();
            if status == "OK" {
                return Ok((line, untagged, literals));
            }
            return Err(RcurlError::new(
                CurlCode::QuoteError,
                format!("IMAP command {tag} failed: {line}"),
            ));
        }
        if let Some(lit_len) = parse_literal_len(&line) {
            let lit = conn.read_exact_bytes(lit_len).await?;
            literals.push(lit);
            // Trailing text after literal on same logical response line
            let tail = conn.read_line(tracer, stats).await?;
            untagged.push(format!("{line} {tail}"));
        } else {
            untagged.push(line);
        }
    }
}

/// Executes `imap://` and `imaps://` transfers.
pub async fn execute_imap(
    url: &Url,
    cfg: &OperationConfig,
    upload_data: Option<&[u8]>,
    tracer: &Tracer,
    stats: &mut TransferStats,
) -> Result<SimpleProtoResponse> {
    let start = Instant::now();
    let is_implicit_tls = url.scheme().eq_ignore_ascii_case("imaps");
    stats.scheme = if is_implicit_tls { "IMAPS" } else { "IMAP" }.to_string();
    stats.effective_url = url.to_string();
    stats.method = cfg.method.clone().unwrap_or_else(|| "FETCH".to_string());

    let mut conn = MailConn::connect(url, cfg, tracer, stats).await?;
    let mut tag_num: u32 = 0;
    let mut next_tag = || {
        tag_num += 1;
        format!("A{tag_num:03}")
    };

    let greeting = conn.read_line(tracer, stats).await?;
    let preauth = greeting.to_ascii_uppercase().starts_with("* PREAUTH");
    if !preauth && !greeting.to_ascii_uppercase().starts_with("* OK") {
        return Err(RcurlError::new(
            CurlCode::WeirdServerReply,
            format!("IMAP unexpected greeting: {greeting}"),
        ));
    }

    let t = next_tag();
    conn.send_line(&format!("{t} CAPABILITY"), false, tracer, stats).await?;
    let (_, cap_lines, _) = imap_read_response(&mut conn, &t, tracer, stats).await?;
    let mut caps = parse_imap_caps(&cap_lines);

    if !is_implicit_tls && cfg.ftp_ssl_level != FtpSslLevel::None {
        if caps.starttls {
            let t = next_tag();
            conn.send_line(&format!("{t} STARTTLS"), false, tracer, stats).await?;
            imap_read_response(&mut conn, &t, tracer, stats).await?;
            conn = conn.upgrade_tls(cfg, stats).await?;
            let t2 = next_tag();
            conn.send_line(&format!("{t2} CAPABILITY"), false, tracer, stats).await?;
            let (_, cap2, _) = imap_read_response(&mut conn, &t2, tracer, stats).await?;
            caps = parse_imap_caps(&cap2);
        } else if cfg.ftp_ssl_level != FtpSslLevel::Try {
            return Err(RcurlError::new(
                CurlCode::UseSslFailed,
                "IMAP server does not support STARTTLS",
            ));
        }
    }

    if !preauth && let Some(creds) = resolve_mail_creds_or_external(url, cfg, &caps.auth_mechs)? {
        if let Some(mech) = select_sasl_mech(&caps.auth_mechs, cfg, false) {
            let t = next_tag();
            let host = conn.host.clone();
            let mut session = SaslSession::new(mech, "imap", &host, creds, cfg);
            let ir = session.initial_response(cfg.sasl_ir || caps.sasl_ir)?;
            let cmd = match &ir {
                Some(b64) => format!("{t} AUTHENTICATE {} {b64}", mech.as_wire()),
                None => format!("{t} AUTHENTICATE {}", mech.as_wire()),
            };
            conn.send_line(&cmd, ir.is_some(), tracer, stats).await?;
            loop {
                let line = conn.read_line(tracer, stats).await?;
                if line.starts_with(&t) {
                    if line[t.len()..].trim().to_ascii_uppercase().starts_with("OK") {
                        break;
                    }
                    return Err(RcurlError::new(
                        CurlCode::LoginDenied,
                        format!("IMAP authentication failed: {line}"),
                    ));
                }
                if let Some(chal_raw) = line.strip_prefix('+') {
                    let resp = session.step(chal_raw.trim())?;
                    conn.send_line(&resp, true, tracer, stats).await?;
                }
            }
        } else if !caps.login_disabled {
            let t = next_tag();
            conn.send_line(
                &format!("{t} LOGIN {} {}", imap_quote(&creds.username), imap_quote(&creds.password)),
                true,
                tracer,
                stats,
            )
            .await?;
            imap_read_response(&mut conn, &t, tracer, stats)
                .await
                .map_err(|e| RcurlError::new(CurlCode::LoginDenied, e.message))?;
        } else {
            return Err(RcurlError::new(
                CurlCode::LoginDenied,
                "IMAP LOGIN disabled and no SASL mechanism matched",
            ));
        }
    }

    let target = parse_imap_url(url);
    let mut body_out = Vec::new();
    let mut raw_headers = String::new();
    let mut resp_headers = Vec::new();

    if let Some(upload) = upload_data {
        let mbox = if target.mailbox.is_empty() {
            "INBOX"
        } else {
            &target.mailbox
        };
        let t = next_tag();
        let mut imap_flags = Vec::new();
        for (bit, label) in [
            (1u8, "\\Answered"),
            (2u8, "\\Deleted"),
            (4u8, "\\Draft"),
            (8u8, "\\Flagged"),
            (16u8, "\\Seen"),
        ] {
            if cfg.upload_flags & bit != 0 {
                imap_flags.push(label);
            }
        }
        let append_cmd = if imap_flags.is_empty() {
            format!("{t} APPEND {} {{{}}}", imap_quote(mbox), upload.len())
        } else {
            format!(
                "{t} APPEND {} ({}) {{{}}}",
                imap_quote(mbox),
                imap_flags.join(" "),
                upload.len()
            )
        };
        conn.send_line(&append_cmd, false, tracer, stats).await?;
        let cont = conn.read_line(tracer, stats).await?;
        if !cont.starts_with('+') {
            return Err(RcurlError::new(
                CurlCode::UploadFailed,
                format!("IMAP APPEND expected '+' continuation, got: {cont}"),
            ));
        }
        conn.write_raw(upload).await?;
        conn.write_raw(b"\r\n").await?;
        stats.size_upload = upload.len() as u64;
        imap_read_response(&mut conn, &t, tracer, stats)
            .await
            .map_err(|e| RcurlError::new(CurlCode::UploadFailed, e.message))?;
    } else if let Some(custom) = &cfg.method {
        if !target.mailbox.is_empty() {
            let t = next_tag();
            conn.send_line(&format!("{t} SELECT {}", imap_quote(&target.mailbox)), false, tracer, stats)
                .await?;
            imap_read_response(&mut conn, &t, tracer, stats).await?;
        }
        let t = next_tag();
        conn.send_line(&format!("{t} {custom}"), false, tracer, stats).await?;
        let (_, lines, lits) = imap_read_response(&mut conn, &t, tracer, stats).await?;
        if !lits.is_empty() {
            for lit in lits {
                body_out.extend_from_slice(&lit);
            }
        } else {
            for l in lines {
                body_out.extend_from_slice(l.as_bytes());
                body_out.extend_from_slice(b"\r\n");
            }
        }
    } else if target.uid.is_some() || target.mailindex.is_some() {
        let mbox = if target.mailbox.is_empty() {
            "INBOX"
        } else {
            &target.mailbox
        };
        let t = next_tag();
        conn.send_line(&format!("{t} SELECT {}", imap_quote(mbox)), false, tracer, stats)
            .await?;
        let (_, sel_lines, _) = imap_read_response(&mut conn, &t, tracer, stats).await?;
        if let Some(expected_uv) = &target.uidvalidity {
            for sl in &sel_lines {
                if let Some(idx) = sl.to_ascii_uppercase().find("UIDVALIDITY ") {
                    let rest = &sl[idx + 12..];
                    let actual: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                    if !actual.is_empty() && &actual != expected_uv {
                        return Err(RcurlError::new(
                            CurlCode::RemoteFileNotFound,
                            format!("IMAP UIDVALIDITY mismatch: expected {expected_uv}, got {actual}"),
                        ));
                    }
                }
            }
        }
        let sec = target.section.as_deref().unwrap_or("");
        let item = match &target.partial {
            Some(p) => format!("BODY[{sec}]<{p}>"),
            None => format!("BODY[{sec}]"),
        };
        let fetch_cmd = if let Some(uid) = &target.uid {
            format!("UID FETCH {uid} {item}")
        } else {
            format!("FETCH {} {item}", target.mailindex.as_deref().unwrap_or("1"))
        };
        let t2 = next_tag();
        conn.send_line(&format!("{t2} {fetch_cmd}"), false, tracer, stats)
            .await?;
        let (_, lines, lits) = imap_read_response(&mut conn, &t2, tracer, stats)
            .await
            .map_err(|e| RcurlError::new(CurlCode::RemoteFileNotFound, e.message))?;
        for l in &lines {
            raw_headers.push_str(l);
            raw_headers.push_str("\r\n");
            resp_headers.push(HeaderItem {
                name: "IMAP".to_string(),
                value: l.clone(),
            });
        }
        for lit in lits {
            body_out.extend_from_slice(&lit);
        }
    } else if let Some(query) = &target.query {
        if !target.mailbox.is_empty() {
            let t = next_tag();
            conn.send_line(&format!("{t} SELECT {}", imap_quote(&target.mailbox)), false, tracer, stats)
                .await?;
            imap_read_response(&mut conn, &t, tracer, stats).await?;
        }
        let t = next_tag();
        conn.send_line(&format!("{t} SEARCH {query}"), false, tracer, stats).await?;
        let (_, lines, _) = imap_read_response(&mut conn, &t, tracer, stats).await?;
        for l in lines {
            body_out.extend_from_slice(l.as_bytes());
            body_out.extend_from_slice(b"\r\n");
        }
    } else {
        let reference = imap_quote(&target.mailbox);
        let t = next_tag();
        conn.send_line(&format!("{t} LIST {reference} \"*\""), false, tracer, stats)
            .await?;
        let (_, lines, _) = imap_read_response(&mut conn, &t, tracer, stats).await?;
        for l in lines {
            body_out.extend_from_slice(l.as_bytes());
            body_out.extend_from_slice(b"\r\n");
        }
    }

    let t_out = next_tag();
    let _ = conn.send_line(&format!("{t_out} LOGOUT"), false, tracer, stats).await;
    let _ = imap_read_response(&mut conn, &t_out, tracer, stats).await;

    stats.http_code = 200;
    stats.size_download = body_out.len() as u64;
    stats.size_delivered = body_out.len() as u64;
    stats.time_total = start.elapsed();

    Ok(SimpleProtoResponse {
        status_code: 200,
        headers: resp_headers,
        raw_headers,
        body: body_out,
    })
}

// ---------------------------------------------------------------------------
// POP3 / POP3S
// ---------------------------------------------------------------------------

async fn pop3_read_multiline(
    conn: &mut MailConn,
    tracer: &Tracer,
    stats: &TransferStats,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line = conn.read_line(tracer, stats).await?;
        if line == "." {
            break;
        }
        let unstuffed = line.strip_prefix('.').unwrap_or(&line);
        out.extend_from_slice(unstuffed.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    Ok(out)
}

fn extract_apop_timestamp(greeting: &str) -> Option<String> {
    let start = greeting.find('<')?;
    let end = greeting[start..].find('>')? + start;
    Some(greeting[start..=end].to_string())
}

fn parse_pop3_capa(text: &[u8]) -> (bool, Vec<String>, bool) {
    let mut stls = false;
    let mut user_cmd = false;
    let mut sasl = Vec::new();
    for line in String::from_utf8_lossy(text).lines() {
        let t = line.trim();
        let up = t.to_ascii_uppercase();
        if up == "STLS" {
            stls = true;
        } else if up == "USER" {
            user_cmd = true;
        } else if up == "SASL" || up.starts_with("SASL ") {
            for tok in up.strip_prefix("SASL").unwrap_or("").split_whitespace() {
                sasl.push(tok.to_string());
            }
        }
    }
    (stls, sasl, user_cmd)
}

async fn pop3_fetch_capa(
    c: &mut MailConn,
    tracer: &Tracer,
    stats: &TransferStats,
) -> (bool, Vec<String>, bool) {
    let _ = c.send_line("CAPA", false, tracer, stats).await;
    match c.read_line(tracer, stats).await {
        Ok(line) if line.starts_with("+OK") => {
            let data = pop3_read_multiline(c, tracer, stats)
                .await
                .unwrap_or_default();
            parse_pop3_capa(&data)
        }
        _ => (false, Vec::new(), true),
    }
}

/// Executes `pop3://` and `pop3s://` transfers.
pub async fn execute_pop3(
    url: &Url,
    cfg: &OperationConfig,
    tracer: &Tracer,
    stats: &mut TransferStats,
) -> Result<SimpleProtoResponse> {
    let start = Instant::now();
    let is_implicit_tls = url.scheme().eq_ignore_ascii_case("pop3s");
    stats.scheme = if is_implicit_tls { "POP3S" } else { "POP3" }.to_string();
    stats.effective_url = url.to_string();

    let mut conn = MailConn::connect(url, cfg, tracer, stats).await?;

    let greeting = conn.read_line(tracer, stats).await?;
    if !greeting.starts_with("+OK") {
        return Err(RcurlError::new(
            CurlCode::WeirdServerReply,
            format!("POP3 unexpected greeting: {greeting}"),
        ));
    }
    let apop_ts = extract_apop_timestamp(&greeting);

    let (has_stls, mut sasl_mechs, _) = pop3_fetch_capa(&mut conn, tracer, stats).await;

    if !is_implicit_tls && cfg.ftp_ssl_level != FtpSslLevel::None {
        if has_stls {
            conn.send_line("STLS", false, tracer, stats).await?;
            let resp = conn.read_line(tracer, stats).await?;
            if !resp.starts_with("+OK") {
                return Err(RcurlError::new(
                    CurlCode::UseSslFailed,
                    format!("POP3 STLS rejected: {resp}"),
                ));
            }
            conn = conn.upgrade_tls(cfg, stats).await?;
            let (_, sasl2, _) = pop3_fetch_capa(&mut conn, tracer, stats).await;
            sasl_mechs = sasl2;
        } else if cfg.ftp_ssl_level != FtpSslLevel::Try {
            return Err(RcurlError::new(
                CurlCode::UseSslFailed,
                "POP3 server does not support STLS",
            ));
        }
    }

    if let Some(creds) = resolve_mail_creds_or_external(url, cfg, &sasl_mechs)? {
        let selected = select_sasl_mech(&sasl_mechs, cfg, apop_ts.is_some());
        if selected == Some(SaslMech::Apop) {
            let ts = apop_ts.as_deref().ok_or_else(|| {
                RcurlError::new(CurlCode::LoginDenied, "POP3 server did not offer APOP timestamp")
            })?;
            let digest = hex_lower(&Md5::digest(format!("{ts}{}", creds.password).as_bytes()));
            conn.send_line(&format!("APOP {} {digest}", creds.username), true, tracer, stats)
                .await?;
            let line = conn.read_line(tracer, stats).await?;
            if !line.starts_with("+OK") {
                return Err(RcurlError::new(
                    CurlCode::LoginDenied,
                    format!("POP3 APOP failed: {line}"),
                ));
            }
        } else if let Some(mech) = selected {
            let host = conn.host.clone();
            let mut session = SaslSession::new(mech, "pop", &host, creds, cfg);
            let ir = session.initial_response(cfg.sasl_ir)?;
            let cmd = match &ir {
                Some(b64) => format!("AUTH {} {b64}", mech.as_wire()),
                None => format!("AUTH {}", mech.as_wire()),
            };
            conn.send_line(&cmd, ir.is_some(), tracer, stats).await?;
            loop {
                let line = conn.read_line(tracer, stats).await?;
                if line.starts_with("+OK") {
                    break;
                }
                if let Some(chal_raw) = line.strip_prefix('+') {
                    let resp = session.step(chal_raw.trim())?;
                    conn.send_line(&resp, true, tracer, stats).await?;
                } else {
                    return Err(RcurlError::new(
                        CurlCode::LoginDenied,
                        format!("POP3 AUTH {} failed: {line}", mech.as_wire()),
                    ));
                }
            }
        } else {
            conn.send_line(&format!("USER {}", creds.username), false, tracer, stats)
                .await?;
            let u_resp = conn.read_line(tracer, stats).await?;
            if !u_resp.starts_with("+OK") {
                return Err(RcurlError::new(
                    CurlCode::LoginDenied,
                    format!("POP3 USER rejected: {u_resp}"),
                ));
            }
            conn.send_line(&format!("PASS {}", creds.password), true, tracer, stats)
                .await?;
            let p_resp = conn.read_line(tracer, stats).await?;
            if !p_resp.starts_with("+OK") {
                return Err(RcurlError::new(
                    CurlCode::LoginDenied,
                    format!("POP3 PASS rejected: {p_resp}"),
                ));
            }
        }
    }

    let msg_id = url.path().trim_matches('/').to_string();
    let (cmd, expect_multiline) = if let Some(custom) = &cfg.method {
        let up = custom.trim().to_ascii_uppercase();
        let has_arg = custom.contains(' ');
        let built = if !has_arg && !msg_id.is_empty() {
            format!("{custom} {msg_id}")
        } else {
            custom.clone()
        };
        let multi = matches!(up.split_whitespace().next(), Some("RETR" | "TOP" | "CAPA"))
            || (matches!(up.split_whitespace().next(), Some("LIST" | "UIDL")) && !built.contains(' '));
        (built, multi)
    } else if cfg.list_only || msg_id.is_empty() {
        if msg_id.is_empty() {
            ("LIST".to_string(), true)
        } else {
            (format!("LIST {msg_id}"), false)
        }
    } else {
        (format!("RETR {msg_id}"), true)
    };

    stats.method = cmd.split_whitespace().next().unwrap_or("RETR").to_string();
    conn.send_line(&cmd, false, tracer, stats).await?;
    let status_line = conn.read_line(tracer, stats).await?;
    if !status_line.starts_with("+OK") {
        let code = if cmd.starts_with("RETR") || cmd.starts_with("TOP") {
            CurlCode::RemoteFileNotFound
        } else {
            CurlCode::QuoteError
        };
        return Err(RcurlError::new(code, format!("POP3 error: {status_line}")));
    }

    let body_out = if expect_multiline {
        pop3_read_multiline(&mut conn, tracer, stats).await?
    } else {
        let rest = status_line.strip_prefix("+OK").unwrap_or(&status_line).trim();
        if rest.is_empty() {
            Vec::new()
        } else {
            format!("{rest}\r\n").into_bytes()
        }
    };

    let _ = conn.send_line("QUIT", false, tracer, stats).await;
    let _ = conn.read_line(tracer, stats).await;

    stats.http_code = 200;
    stats.size_download = body_out.len() as u64;
    stats.size_delivered = body_out.len() as u64;
    stats.time_total = start.elapsed();

    Ok(SimpleProtoResponse {
        status_code: 200,
        headers: Vec::new(),
        raw_headers: format!("{status_line}\r\n"),
        body: body_out,
    })
}
