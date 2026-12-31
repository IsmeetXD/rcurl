use crate::auth::{Credentials, lookup_netrc, parse_userpwd};
use crate::error::{CurlCode, RcurlError, Result};
use crate::net::connect_for_url;
use crate::simple_protos::SimpleProtoResponse;
use crate::tls::hex_lower;
use crate::trace::Tracer;
use crate::types::{HeaderItem, OperationConfig, ResumeOffset, TransferCallbacks, TransferStats};
use base64::Engine;
use md5::{Digest as _, Md5};
use russh::client::{self, AuthResult, Handler, KeyboardInteractiveAuthResponse};
use russh::keys::agent::AgentIdentity;
use russh::keys::agent::client::AgentClient;
use russh::keys::{
    HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKeyBase64, PublicKeyOrCertificate,
    check_known_hosts, check_known_hosts_path, load_secret_key,
};
use russh::{Disconnect, Preferred};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags, StatusCode};
use sha2::Sha256;
use std::borrow::Cow;
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use url::Url;

struct SshClientHandler {
    host: String,
    port: u16,
    insecure: bool,
    knownhosts: Option<PathBuf>,
    hostpubmd5: Option<String>,
    hostpubsha256: Option<String>,
    callbacks: Option<Arc<dyn TransferCallbacks>>,
    tracer: Tracer,
    xfer_id: u64,
    conn_id: u64,
}

impl Handler for SshClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        let pubkey = server_public_key.public_key();
        let raw_blob = pubkey.public_key_bytes();

        if let Some(expected_md5) = &self.hostpubmd5 {
            let actual_md5 = hex_lower(&Md5::digest(&raw_blob));
            let normalized_expected: String = expected_md5
                .chars()
                .filter(|c| *c != ':')
                .collect::<String>()
                .to_ascii_lowercase();
            if actual_md5 != normalized_expected {
                self.tracer.info(
                    self.xfer_id,
                    self.conn_id,
                    &format!("SSH host MD5 mismatch: got {actual_md5}, expected {normalized_expected}"),
                );
                return Ok(false);
            }
        }

        if let Some(expected_sha) = &self.hostpubsha256 {
            let sha_bytes = Sha256::digest(&raw_blob);
            let actual_std = base64::engine::general_purpose::STANDARD.encode(sha_bytes);
            let actual_nopad = actual_std.trim_end_matches('=');
            let norm_expected = expected_sha
                .trim()
                .strip_prefix("SHA256:")
                .unwrap_or(expected_sha.trim())
                .trim_end_matches('=');
            if actual_nopad != norm_expected {
                self.tracer.info(
                    self.xfer_id,
                    self.conn_id,
                    &format!("SSH host SHA256 mismatch: got {actual_nopad}, expected {norm_expected}"),
                );
                return Ok(false);
            }
        }

        if let Some(cb) = &self.callbacks {
            let alg = pubkey.algorithm().as_str().to_ascii_lowercase();
            let keytype = if alg.contains("ed25519") {
                5
            } else if alg.contains("ecdsa") {
                4
            } else if alg.contains("dss") || alg.contains("dsa") {
                3
            } else if alg.contains("rsa") {
                2
            } else {
                0
            };
            let known_res = if let Some(kh_path) = &self.knownhosts {
                match check_known_hosts_path(&self.host, self.port, &pubkey, kh_path) {
                    Ok(true) => Some((0, raw_blob.clone(), keytype)),
                    Ok(false) | Err(_) => Some((2, Vec::new(), keytype)),
                }
            } else {
                match check_known_hosts(&self.host, self.port, &pubkey) {
                    Ok(true) => Some((0, raw_blob.clone(), keytype)),
                    Ok(false) | Err(_) => Some((2, Vec::new(), keytype)),
                }
            };
            if let Some(accepted) = cb.on_ssh_hostkey(keytype, &raw_blob, known_res) {
                return Ok(accepted);
            }
        }

        // If explicit hash pins were verified and no knownhosts file was requested, allow immediately.
        if (self.hostpubmd5.is_some() || self.hostpubsha256.is_some())
            && self.knownhosts.is_none()
        {
            return Ok(true);
        }

        if self.insecure {
            return Ok(true);
        }

        if let Some(kh_path) = &self.knownhosts {
            match check_known_hosts_path(&self.host, self.port, &pubkey, kh_path) {
                Ok(true) => return Ok(true),
                Ok(false) | Err(_) => return Ok(false),
            }
        }

        match check_known_hosts(&self.host, self.port, &pubkey) {
            Ok(true) => Ok(true),
            Ok(false) | Err(_) => Ok(false),
        }
    }
}

fn resolve_ssh_credentials(url: &Url, cfg: &OperationConfig) -> Result<Credentials> {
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
        return Ok(Credentials {
            username: u,
            password: url_pass.unwrap_or_default(),
        });
    }
    if let Some(up) = &cfg.userpwd {
        return Ok(parse_userpwd(up));
    }
    if cfg.netrc || cfg.netrc_optional {
        let host = url.host_str().unwrap_or("");
        if let Some(creds) = lookup_netrc(cfg.netrc_file.as_deref(), host)? {
            return Ok(creds);
        }
    }
    let fallback_user = std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "root".to_string());
    Ok(Credentials {
        username: fallback_user,
        password: String::new(),
    })
}

fn load_ssh_private_key(cfg: &OperationConfig) -> Result<Option<PrivateKey>> {
    if let Some(pub_path) = &cfg.pubkey {
        let _ = russh::keys::load_public_key(pub_path).map_err(|e| {
            RcurlError::new(
                CurlCode::SslCertProblem,
                format!("Failed loading SSH public key '{}': {e}", pub_path.display()),
            )
        })?;
    }
    if let Some(key_path) = &cfg.tls.client_key {
        let key = load_secret_key(key_path, cfg.tls.key_passwd.as_deref()).map_err(|e| {
            RcurlError::new(
                CurlCode::SslCertProblem,
                format!("Failed loading SSH private key '{}': {e}", key_path.display()),
            )
        })?;
        return Ok(Some(key));
    }
    if let Some(home) = std::env::var_os("HOME") {
        let ssh_dir = Path::new(&home).join(".ssh");
        for name in ["id_ed25519", "id_ecdsa", "id_rsa"] {
            let cand = ssh_dir.join(name);
            if cand.exists()
                && let Ok(key) = load_secret_key(&cand, cfg.tls.key_passwd.as_deref())
            {
                return Ok(Some(key));
            }
        }
    }
    Ok(None)
}

async fn establish_ssh_session(
    url: &Url,
    cfg: &OperationConfig,
    tracer: &Tracer,
    stats: &mut TransferStats,
) -> Result<(client::Handle<SshClientHandler>, String)> {
    let host = url
        .host_str()
        .unwrap_or("localhost")
        .trim_matches(['[', ']'])
        .to_string();
    let port = url.port().unwrap_or(22);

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

    let ssh_cfg = Arc::new(client::Config {
        inactivity_timeout: Some(cfg.connect_timeout.max(Duration::from_secs(30))),
        nodelay: cfg.tcp_nodelay,
        preferred: if cfg.compressed_ssh {
            Preferred::COMPRESSED
        } else {
            Preferred::DEFAULT
        },
        ..client::Config::default()
    });

    let handler = SshClientHandler {
        host: host.clone(),
        port,
        insecure: cfg.tls.insecure,
        knownhosts: cfg.knownhosts.clone(),
        hostpubmd5: cfg.hostpubmd5.clone(),
        hostpubsha256: cfg.hostpubsha256.clone(),
        callbacks: cfg.callbacks.clone(),
        tracer: tracer.clone(),
        xfer_id: stats.xfer_id,
        conn_id: stats.conn_id,
    };

    let t_handshake = Instant::now();
    let mut session = tokio::time::timeout(
        cfg.connect_timeout,
        client::connect_stream(ssh_cfg, conn.stream, handler),
    )
    .await
    .map_err(|_| RcurlError::new(CurlCode::OperationTimedout, "SSH handshake timed out"))?
    .map_err(|e| {
        let msg = e.to_string();
        if msg.to_ascii_lowercase().contains("server key") || msg.contains("Unknown") {
            RcurlError::new(
                CurlCode::PeerFailedVerification,
                format!("SSH host key verification failed: {msg}"),
            )
        } else {
            RcurlError::new(CurlCode::Ssh, format!("SSH connect failed: {msg}"))
        }
    })?;
    stats.time_appconnect = t_handshake.elapsed();

    let creds = resolve_ssh_credentials(url, cfg)?;
    let mut authed = false;

    if let Some(key) = load_ssh_private_key(cfg)? {
        let hash_alg: Option<HashAlg> = if key.algorithm().is_rsa() {
            session
                .best_supported_rsa_hash()
                .await
                .unwrap_or(None)
                .flatten()
        } else {
            None
        };
        let key_with_alg = PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg);
        if let Ok(AuthResult::Success) = session.authenticate_publickey(&creds.username, key_with_alg).await {
            authed = true;
        }
    }

    if !authed && cfg.tls.client_key.is_none() {
        authed = try_ssh_agent_auth(&mut session, &creds.username).await;
    }

    if !authed && !creds.password.is_empty() {
        match session
            .authenticate_password(&creds.username, &creds.password)
            .await
        {
            Ok(AuthResult::Success) => authed = true,
            Ok(AuthResult::Failure { .. }) => {}
            Err(e) => {
                return Err(RcurlError::new(
                    CurlCode::LoginDenied,
                    format!("SSH password auth error: {e}"),
                ))
            }
        }
    }

    if !authed {
        authed = try_ssh_keyboard_interactive(&mut session, &creds).await;
    }

    if !authed
        && let Ok(AuthResult::Success) = session.authenticate_none(&creds.username).await
    {
        authed = true;
    }

    if !authed {
        return Err(RcurlError::new(
            CurlCode::LoginDenied,
            format!("SSH authentication failed for user '{}'", creds.username),
        ));
    }

    Ok((session, host))
}

#[cfg(unix)]
async fn try_ssh_agent_auth(session: &mut client::Handle<SshClientHandler>, username: &str) -> bool {
    let Ok(mut agent) = AgentClient::connect_env().await else {
        return false;
    };
    let Ok(identities) = agent.request_identities().await else {
        return false;
    };
    for identity in identities {
        match identity {
            AgentIdentity::PublicKey { key, .. } => {
                let hash_alg = if key.algorithm().is_rsa() {
                    session
                        .best_supported_rsa_hash()
                        .await
                        .unwrap_or(None)
                        .flatten()
                } else {
                    None
                };
                if let Ok(AuthResult::Success) = session
                    .authenticate_publickey_with(username, key, hash_alg, &mut agent)
                    .await
                {
                    return true;
                }
            }
            AgentIdentity::Certificate { certificate, .. } => {
                let hash_alg = if certificate.algorithm().is_rsa() {
                    session
                        .best_supported_rsa_hash()
                        .await
                        .unwrap_or(None)
                        .flatten()
                } else {
                    None
                };
                if let Ok(AuthResult::Success) = session
                    .authenticate_certificate_with(username, certificate, hash_alg, &mut agent)
                    .await
                {
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(not(unix))]
async fn try_ssh_agent_auth(_session: &mut client::Handle<SshClientHandler>, _username: &str) -> bool {
    false
}

async fn try_ssh_keyboard_interactive(
    session: &mut client::Handle<SshClientHandler>,
    creds: &Credentials,
) -> bool {
    if creds.password.is_empty() {
        return false;
    }
    let Ok(mut resp) = session
        .authenticate_keyboard_interactive_start(&creds.username, None)
        .await
    else {
        return false;
    };
    for _ in 0..4 {
        match resp {
            KeyboardInteractiveAuthResponse::Success => return true,
            KeyboardInteractiveAuthResponse::Failure { .. } => return false,
            KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                let answers: Vec<String> = prompts
                    .iter()
                    .map(|_| creds.password.clone())
                    .collect();
                match session.authenticate_keyboard_interactive_respond(answers).await {
                    Ok(next) => resp = next,
                    Err(_) => return false,
                }
            }
        }
    }
    false
}

async fn resolve_sftp_path(sftp: &SftpSession, url: &Url) -> Result<String> {
    let raw = url.path();
    let decoded = percent_encoding::percent_decode_str(raw)
        .decode_utf8_lossy()
        .to_string();
    if decoded == "/~" || decoded == "/~/" {
        let home = sftp.canonicalize(".").await.unwrap_or_else(|_| ".".to_string());
        return Ok(if decoded.ends_with('/') {
            format!("{}/", home.trim_end_matches('/'))
        } else {
            home
        });
    }
    if let Some(rel) = decoded.strip_prefix("/~/") {
        let home = sftp.canonicalize(".").await.unwrap_or_else(|_| ".".to_string());
        return Ok(format!("{}/{}", home.trim_end_matches('/'), rel));
    }
    if decoded.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(decoded)
    }
}

fn map_sftp_err(err: russh_sftp::client::error::Error, context: &str) -> RcurlError {
    use russh_sftp::client::error::Error as SftpErr;
    match &err {
        SftpErr::Status(st) if st.status_code == StatusCode::NoSuchFile => {
            RcurlError::new(CurlCode::RemoteFileNotFound, format!("{context}: {err}"))
        }
        SftpErr::Status(st) if st.status_code == StatusCode::PermissionDenied => {
            RcurlError::new(CurlCode::RemoteAccessDenied, format!("{context}: {err}"))
        }
        _ => RcurlError::new(CurlCode::Ssh, format!("{context}: {err}")),
    }
}

fn split_sftp_quote_args(cmd: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for ch in cmd.chars() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => cur.push(ch),
            None if ch == '\'' || ch == '"' => quote = Some(ch),
            None if ch.is_whitespace() => {
                if !cur.is_empty() {
                    args.push(std::mem::take(&mut cur));
                }
            }
            None => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        args.push(cur);
    }
    args
}

async fn run_sftp_quote_cmds(sftp: &SftpSession, cmds: &[(bool, &str)]) -> Result<()> {
    for &(ignore_err, cmd_str) in cmds {
        let parts = split_sftp_quote_args(cmd_str);
        if parts.is_empty() {
            continue;
        }
        let op = parts[0].to_ascii_lowercase();
        let res: Result<()> = match op.as_str() {
            "mkdir" => {
                let p = parts.get(1).ok_or_else(|| {
                    RcurlError::new(CurlCode::QuoteError, "SFTP mkdir missing path")
                })?;
                sftp.create_dir(p.as_str())
                    .await
                    .map_err(|e| RcurlError::new(CurlCode::QuoteError, format!("SFTP mkdir: {e}")))
            }
            "rmdir" => {
                let p = parts.get(1).ok_or_else(|| {
                    RcurlError::new(CurlCode::QuoteError, "SFTP rmdir missing path")
                })?;
                sftp.remove_dir(p.as_str())
                    .await
                    .map_err(|e| RcurlError::new(CurlCode::QuoteError, format!("SFTP rmdir: {e}")))
            }
            "rm" => {
                let p = parts.get(1).ok_or_else(|| {
                    RcurlError::new(CurlCode::QuoteError, "SFTP rm missing path")
                })?;
                sftp.remove_file(p.as_str())
                    .await
                    .map_err(|e| RcurlError::new(CurlCode::QuoteError, format!("SFTP rm: {e}")))
            }
            "rename" => {
                if parts.len() < 3 {
                    Err(RcurlError::new(CurlCode::QuoteError, "SFTP rename needs src and dst"))
                } else {
                    sftp.rename(parts[1].as_str(), parts[2].as_str())
                        .await
                        .map_err(|e| RcurlError::new(CurlCode::QuoteError, format!("SFTP rename: {e}")))
                }
            }
            "ln" | "symlink" => {
                if parts.len() < 3 {
                    Err(RcurlError::new(CurlCode::QuoteError, "SFTP symlink needs target and link"))
                } else {
                    sftp.symlink(parts[2].as_str(), parts[1].as_str())
                        .await
                        .map_err(|e| RcurlError::new(CurlCode::QuoteError, format!("SFTP symlink: {e}")))
                }
            }
            "chmod" => {
                if parts.len() < 3 {
                    Err(RcurlError::new(CurlCode::QuoteError, "SFTP chmod needs mode and path"))
                } else {
                    let mode = u32::from_str_radix(&parts[1], 8).map_err(|_| {
                        RcurlError::new(CurlCode::QuoteError, format!("Invalid chmod mode '{}'", parts[1]))
                    })?;
                    let attrs = FileAttributes {
                        permissions: Some(mode),
                        ..FileAttributes::default()
                    };
                    sftp.set_metadata(parts[2].as_str(), attrs)
                        .await
                        .map_err(|e| RcurlError::new(CurlCode::QuoteError, format!("SFTP chmod: {e}")))
                }
            }
            "pwd" => {
                let _ = sftp.canonicalize(".").await;
                Ok(())
            }
            _ => Err(RcurlError::new(
                CurlCode::QuoteError,
                format!("Unsupported SFTP quote command '{op}'"),
            )),
        };
        if let Err(e) = res
            && !ignore_err
        {
            return Err(e);
        }
    }
    Ok(())
}

async fn sftp_ensure_parent_dirs(sftp: &SftpSession, remote_path: &str) {
    let Some((parent, _)) = remote_path.rsplit_once('/') else {
        return;
    };
    if parent.is_empty() || parent == "/" {
        return;
    }
    let mut cur = if parent.starts_with('/') {
        String::from("/")
    } else {
        String::new()
    };
    for comp in parent.split('/').filter(|s| !s.is_empty()) {
        if !cur.is_empty() && !cur.ends_with('/') {
            cur.push('/');
        }
        cur.push_str(comp);
        if !sftp.try_exists(cur.as_str()).await.unwrap_or(false) {
            let _ = sftp.create_dir(cur.as_str()).await;
        }
    }
}

fn parse_sftp_byte_range(spec: &str, total: Option<u64>) -> Result<(u64, Option<u64>)> {
    let s = spec.trim();
    let Some((a, b)) = s.split_once('-') else {
        return Err(RcurlError::new(CurlCode::RangeError, format!("Invalid range '{spec}'")));
    };
    if a.is_empty() && b.is_empty() {
        return Err(RcurlError::new(CurlCode::RangeError, format!("Invalid range '{spec}'")));
    }
    if a.is_empty() {
        let suffix: u64 = b
            .parse()
            .map_err(|_| RcurlError::new(CurlCode::RangeError, format!("Invalid range '{spec}'")))?;
        let total_sz = total.ok_or_else(|| {
            RcurlError::new(CurlCode::RangeError, "Suffix range requires known file size")
        })?;
        let start = total_sz.saturating_sub(suffix);
        Ok((start, Some(total_sz.saturating_sub(start))))
    } else {
        let start: u64 = a
            .parse()
            .map_err(|_| RcurlError::new(CurlCode::RangeError, format!("Invalid range '{spec}'")))?;
        if b.is_empty() {
            Ok((start, None))
        } else {
            let end: u64 = b.parse().map_err(|_| {
                RcurlError::new(CurlCode::RangeError, format!("Invalid range '{spec}'"))
            })?;
            if end < start {
                return Err(RcurlError::new(
                    CurlCode::RangeError,
                    format!("Range end < start in '{spec}'"),
                ));
            }
            Ok((start, Some(end - start + 1)))
        }
    }
}

/// Executes `sftp://` downloads, directory listings, quote commands, and uploads.
pub async fn execute_sftp(
    url: &Url,
    cfg: &OperationConfig,
    upload_data: Option<&[u8]>,
    tracer: &Tracer,
    stats: &mut TransferStats,
) -> Result<SimpleProtoResponse> {
    let start = Instant::now();
    stats.scheme = "SFTP".to_string();
    stats.effective_url = url.to_string();
    stats.method = cfg.method.clone().unwrap_or_else(|| {
        if upload_data.is_some() {
            "PUT".to_string()
        } else {
            "GET".to_string()
        }
    });

    let (session, _) = establish_ssh_session(url, cfg, tracer, stats).await?;
    let channel = session
        .channel_open_session()
        .await
        .map_err(|e| RcurlError::new(CurlCode::Ssh, format!("SFTP open channel failed: {e}")))?;
    channel
        .request_subsystem(true, "sftp")
        .await
        .map_err(|e| RcurlError::new(CurlCode::Ssh, format!("SFTP subsystem request failed: {e}")))?;
    let sftp = SftpSession::new(channel.into_stream())
        .await
        .map_err(|e| RcurlError::new(CurlCode::Ssh, format!("SFTP session init failed: {e}")))?;

    let mut pre_quotes = Vec::new();
    let mut mid_quotes = Vec::new();
    let mut post_quotes = Vec::new();
    for q in &cfg.quote {
        let (phase, ignore_err, cmd) = crate::util::parse_quote_command(q);
        if cmd.is_empty() {
            continue;
        }
        match phase {
            crate::util::QuotePhase::PreTransfer => pre_quotes.push((ignore_err, cmd)),
            crate::util::QuotePhase::MidTransfer => mid_quotes.push((ignore_err, cmd)),
            crate::util::QuotePhase::PostTransfer => post_quotes.push((ignore_err, cmd)),
        }
    }

    run_sftp_quote_cmds(&sftp, &pre_quotes).await?;
    run_sftp_quote_cmds(&sftp, &mid_quotes).await?;

    let mut speed_mon = crate::util::SpeedMonitor::new(cfg.speed_limit, cfg.speed_time);
    let remote_path = resolve_sftp_path(&sftp, url).await?;
    let mut body = Vec::new();
    let mut raw_headers = String::new();
    let mut headers = Vec::new();

    if let Some(payload) = upload_data {
        if cfg.ftp_create_dirs {
            sftp_ensure_parent_dirs(&sftp, &remote_path).await;
        }
        let flags = if cfg.append {
            OpenFlags::CREATE | OpenFlags::WRITE | OpenFlags::APPEND
        } else {
            OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE
        };
        let mut attrs = FileAttributes::default();
        if let Some(mode) = cfg.create_file_mode {
            attrs.permissions = Some(mode);
        }
        let mut file = sftp
            .open_with_flags_and_attributes(remote_path.as_str(), flags, attrs)
            .await
            .map_err(|e| map_sftp_err(e, "SFTP open for upload"))?;
        if cfg.append {
            let _ = file.seek(SeekFrom::End(0)).await;
        }
        for chunk in payload.chunks(16384) {
            file.write_all(chunk)
                .await
                .map_err(|e| RcurlError::new(CurlCode::UploadFailed, format!("SFTP write failed: {e}")))?;
            speed_mon.record(chunk.len() as u64)?;
        }
        file.flush()
            .await
            .map_err(|e| RcurlError::new(CurlCode::UploadFailed, format!("SFTP flush failed: {e}")))?;
        let _ = file.close().await;
        stats.size_upload = payload.len() as u64;
    } else {
        let meta = sftp
            .metadata(remote_path.as_str())
            .await
            .map_err(|e| map_sftp_err(e, "SFTP stat failed"))?;

        if cfg.list_only || remote_path.ends_with('/') || meta.is_dir() {
            let entries = sftp
                .read_dir(remote_path.as_str())
                .await
                .map_err(|e| map_sftp_err(e, "SFTP readdir failed"))?;
            for entry in entries {
                let name = entry.file_name();
                if cfg.list_only {
                    body.extend_from_slice(name.as_bytes());
                    body.push(b'\n');
                } else {
                    let m = entry.metadata();
                    let kind_ch = if m.is_dir() {
                        'd'
                    } else if m.is_symlink() {
                        'l'
                    } else {
                        '-'
                    };
                    let sz = m.size.unwrap_or(0);
                    let perms = m.permissions.unwrap_or(0o644) & 0o7777;
                    let line = format!("{kind_ch} {:04o} {sz:>10} {name}\n", perms);
                    body.extend_from_slice(line.as_bytes());
                }
            }
        } else {
            if let Some(max) = cfg.max_filesize
                && let Some(sz) = meta.size
                && sz > max
            {
                return Err(RcurlError::from_code(CurlCode::FilesizeExceeded));
            }
            if let Some(mtime) = meta.mtime {
                raw_headers.push_str(&format!("Last-Modified: {mtime}\r\n"));
                headers.push(HeaderItem {
                    name: "Last-Modified".to_string(),
                    value: mtime.to_string(),
                });
            }
            let (start_off, read_len) = match (&cfg.continue_at, &cfg.range) {
                (Some(ResumeOffset::Exact(off)), _) => (*off, None),
                (_, Some(r)) => parse_sftp_byte_range(r, meta.size)?,
                _ => (0, None),
            };
            let mut file = sftp
                .open(remote_path.as_str())
                .await
                .map_err(|e| map_sftp_err(e, "SFTP open failed"))?;
            if start_off > 0 {
                file.seek(SeekFrom::Start(start_off)).await.map_err(|e| {
                    RcurlError::new(CurlCode::RangeError, format!("SFTP seek failed: {e}"))
                })?;
            }
            let mut remaining = read_len;
            let mut tmp = vec![0u8; 16384];
            loop {
                let to_read = match remaining {
                    Some(0) => break,
                    Some(r) => tmp.len().min(r as usize),
                    None => tmp.len(),
                };
                let n = file
                    .read(&mut tmp[..to_read])
                    .await
                    .map_err(|e| RcurlError::new(CurlCode::RecvError, format!("SFTP read failed: {e}")))?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&tmp[..n]);
                speed_mon.record(n as u64)?;
                if let Some(max) = cfg.max_filesize
                    && (body.len() as u64) > max
                {
                    let _ = file.close().await;
                    return Err(RcurlError::from_code(CurlCode::FilesizeExceeded));
                }
                if let Some(rem) = remaining.as_mut() {
                    *rem = rem.saturating_sub(n as u64);
                }
            }
            let _ = file.close().await;
        }
    }

    run_sftp_quote_cmds(&sftp, &post_quotes).await?;
    let _ = sftp.close().await;
    let _ = session
        .disconnect(Disconnect::ByApplication, "", "en")
        .await;

    stats.http_code = 200;
    stats.size_download = body.len() as u64;
    stats.size_delivered = body.len() as u64;
    stats.time_total = start.elapsed();

    Ok(SimpleProtoResponse {
        status_code: 200,
        headers,
        raw_headers,
        body,
    })
}

// ---------------------------------------------------------------------------
// SCP
// ---------------------------------------------------------------------------

fn shell_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\"'\"'");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

async fn read_scp_line(stream: &mut (impl AsyncReadExt + Unpin)) -> Result<Vec<u8>> {
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    loop {
        let n = stream
            .read(&mut b)
            .await
            .map_err(|e| RcurlError::new(CurlCode::Ssh, format!("SCP read failed: {e}")))?;
        if n == 0 {
            if line.is_empty() {
                return Err(RcurlError::new(CurlCode::Ssh, "SCP stream closed unexpectedly"));
            }
            break;
        }
        line.push(b[0]);
        if b[0] == b'\n' {
            break;
        }
        if line.len() > 8192 {
            return Err(RcurlError::new(CurlCode::Ssh, "SCP header line too long"));
        }
    }
    Ok(line)
}

async fn expect_scp_ack(stream: &mut (impl AsyncReadExt + Unpin)) -> Result<()> {
    let mut b = [0u8; 1];
    let n = stream
        .read(&mut b)
        .await
        .map_err(|e| RcurlError::new(CurlCode::Ssh, format!("SCP ack read failed: {e}")))?;
    if n == 0 {
        return Err(RcurlError::new(CurlCode::Ssh, "SCP missing acknowledgement"));
    }
    match b[0] {
        0 => Ok(()),
        1 | 2 => {
            let rest = read_scp_line(stream).await.unwrap_or_default();
            let msg = String::from_utf8_lossy(&rest).trim().to_string();
            let code = if msg.to_ascii_lowercase().contains("no such file") {
                CurlCode::RemoteFileNotFound
            } else {
                CurlCode::Ssh
            };
            Err(RcurlError::new(code, format!("SCP error: {msg}")))
        }
        other => Err(RcurlError::new(
            CurlCode::Ssh,
            format!("SCP unexpected byte 0x{other:02x}"),
        )),
    }
}

/// Executes `scp://` file downloads and uploads.
pub async fn execute_scp(
    url: &Url,
    cfg: &OperationConfig,
    upload_data: Option<&[u8]>,
    tracer: &Tracer,
    stats: &mut TransferStats,
) -> Result<SimpleProtoResponse> {
    let start = Instant::now();
    stats.scheme = "SCP".to_string();
    stats.effective_url = url.to_string();
    stats.method = cfg.method.clone().unwrap_or_else(|| {
        if upload_data.is_some() {
            "PUT".to_string()
        } else {
            "GET".to_string()
        }
    });

    let raw_path = url.path();
    let decoded_path = percent_encoding::percent_decode_str(raw_path)
        .decode_utf8_lossy()
        .to_string();
    let remote_path = if decoded_path.starts_with("/~/") {
        decoded_path.trim_start_matches('/').to_string()
    } else if decoded_path.is_empty() {
        "/".to_string()
    } else {
        decoded_path
    };

    let (session, _) = establish_ssh_session(url, cfg, tracer, stats).await?;
    let channel = session
        .channel_open_session()
        .await
        .map_err(|e| RcurlError::new(CurlCode::Ssh, format!("SCP open channel failed: {e}")))?;

    let mut body = Vec::new();
    let quoted_remote = shell_quote(&remote_path);

    if let Some(payload) = upload_data {
        channel
            .exec(true, format!("scp -t {quoted_remote}"))
            .await
            .map_err(|e| RcurlError::new(CurlCode::Ssh, format!("SCP exec failed: {e}")))?;
        let mut stream = channel.into_stream();
        expect_scp_ack(&mut stream).await?;

        let filename = remote_path
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("upload");
        let mode = cfg.create_file_mode.unwrap_or(0o644) & 0o7777;
        let hdr = format!("C{mode:04o} {} {filename}\n", payload.len());
        stream
            .write_all(hdr.as_bytes())
            .await
            .map_err(|e| RcurlError::new(CurlCode::UploadFailed, format!("SCP header write: {e}")))?;
        stream.flush().await.ok();
        expect_scp_ack(&mut stream).await?;

        stream
            .write_all(payload)
            .await
            .map_err(|e| RcurlError::new(CurlCode::UploadFailed, format!("SCP data write: {e}")))?;
        stream
            .write_all(&[0u8])
            .await
            .map_err(|e| RcurlError::new(CurlCode::UploadFailed, format!("SCP eof write: {e}")))?;
        stream.flush().await.ok();
        expect_scp_ack(&mut stream).await?;
        let _ = stream.shutdown().await;
        stats.size_upload = payload.len() as u64;
    } else {
        channel
            .exec(true, format!("scp -f {quoted_remote}"))
            .await
            .map_err(|e| RcurlError::new(CurlCode::Ssh, format!("SCP exec failed: {e}")))?;
        let mut stream = channel.into_stream();
        stream
            .write_all(&[0u8])
            .await
            .map_err(|e| RcurlError::new(CurlCode::Ssh, format!("SCP ready write failed: {e}")))?;
        stream.flush().await.ok();

        let size: usize = loop {
            let line = read_scp_line(&mut stream).await?;
            match line.first().copied() {
                Some(b'T') => {
                    stream.write_all(&[0u8]).await.map_err(|e| {
                        RcurlError::new(CurlCode::Ssh, format!("SCP T ack write failed: {e}"))
                    })?;
                    stream.flush().await.ok();
                }
                Some(b'C') => {
                    let s = String::from_utf8_lossy(&line);
                    let mut parts = s.trim_end().splitn(3, ' ');
                    let _mode = parts.next();
                    let sz_str = parts.next().ok_or_else(|| {
                        RcurlError::new(CurlCode::Ssh, format!("Malformed SCP header: {s}"))
                    })?;
                    let parsed_sz: usize = sz_str.parse().map_err(|_| {
                        RcurlError::new(CurlCode::Ssh, format!("Invalid SCP size '{sz_str}'"))
                    })?;
                    break parsed_sz;
                }
                Some(1) | Some(2) => {
                    let msg = String::from_utf8_lossy(&line[1..]).trim().to_string();
                    let code = if msg.to_ascii_lowercase().contains("no such file") {
                        CurlCode::RemoteFileNotFound
                    } else {
                        CurlCode::Ssh
                    };
                    return Err(RcurlError::new(code, format!("SCP error: {msg}")));
                }
                _ => {
                    return Err(RcurlError::new(
                        CurlCode::Ssh,
                        format!("SCP unexpected line: {:?}", Cow::from(&line[..])),
                    ));
                }
            }
        };

        if let Some(max) = cfg.max_filesize
            && (size as u64) > max
        {
            return Err(RcurlError::from_code(CurlCode::FilesizeExceeded));
        }

        stream
            .write_all(&[0u8])
            .await
            .map_err(|e| RcurlError::new(CurlCode::Ssh, format!("SCP start ack failed: {e}")))?;
        stream.flush().await.ok();

        body.resize(size, 0);
        stream
            .read_exact(&mut body)
            .await
            .map_err(|e| RcurlError::new(CurlCode::RecvError, format!("SCP body read failed: {e}")))?;
        expect_scp_ack(&mut stream).await?;
        let _ = stream.write_all(&[0u8]).await;
        let _ = stream.shutdown().await;
    }

    let _ = session
        .disconnect(Disconnect::ByApplication, "", "en")
        .await;

    stats.http_code = 200;
    stats.size_download = body.len() as u64;
    stats.size_delivered = body.len() as u64;
    stats.time_total = start.elapsed();

    Ok(SimpleProtoResponse {
        status_code: 200,
        headers: Vec::new(),
        raw_headers: String::new(),
        body,
    })
}
