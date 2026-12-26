use crate::auth::{Credentials, lookup_netrc};
use crate::cookie::{civil_to_unix, format_http_date};
use crate::error::{CurlCode, RcurlError, Result};
use crate::http_pool::ResponseSink;
use crate::net::{
    BoxedStream, connect_for_url, connect_plain_addr, effective_proxy_for_url, resolve_host_addrs,
    wrap_tls_stream,
};
use crate::progress::ProgressReporter;
use crate::tls::TlsCapture;
use crate::trace::Tracer;
use crate::types::{
    FtpFileInfo, FtpMethod, FtpSslLevel, HeaderItem, OperationConfig, ResumeOffset, TimeCondKind,
    TransferStats,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

pub struct FtpResponse {
    pub status_code: u16,
    pub headers: Vec<HeaderItem>,
    pub raw_headers: String,
    pub body: Vec<u8>,
    pub modified_secs: Option<i64>,
}

struct FtpConn {
    stream: BoxedStream,
    read_buf: Vec<u8>,
    peer_ip: String,
    host: String,
    is_tls: bool,
    read_timeout: Option<std::time::Duration>,
}

impl FtpConn {
    async fn send_cmd(
        &mut self,
        cmd: &str,
        tracer: &Tracer,
        xfer_id: u64,
        conn_id: u64,
    ) -> Result<()> {
        let cmd_clean = cmd;
        crate::util::reject_crlf_nul(cmd_clean, "FTP command")?;
        let log_cmd = if cmd.starts_with("PASS ") {
            "PASS *****\r\n".to_string()
        } else {
            format!("{cmd}\r\n")
        };
        tracer.header_out(xfer_id, conn_id, &log_cmd);
        self.stream
            .write_all(format!("{cmd}\r\n").as_bytes())
            .await
            .map_err(|e| RcurlError::new(CurlCode::SendError, format!("FTP send error: {e}")))?;
        self.stream
            .flush()
            .await
            .map_err(|e| RcurlError::new(CurlCode::SendError, format!("FTP flush error: {e}")))
    }

    async fn read_reply(&mut self, tracer: &Tracer, xfer_id: u64, conn_id: u64) -> Result<(u16, String)> {
        let mut full = String::new();
        let mut target_code: Option<u16> = None;

        loop {
            let line = self.read_line().await?;
            tracer.header_in(xfer_id, conn_id, &format!("{line}\r\n"));
            full.push_str(&line);
            full.push('\n');

            if line.len() >= 3 && line.as_bytes()[..3].iter().all(u8::is_ascii_digit) {
                let code: u16 = line[..3].parse().unwrap_or(0);
                let fourth = line.as_bytes().get(3).copied().unwrap_or(b' ');
                if target_code.is_none() {
                    if fourth == b'-' {
                        target_code = Some(code);
                    } else {
                        return Ok((code, full.trim_end().to_string()));
                    }
                } else if Some(code) == target_code && fourth == b' ' {
                    return Ok((code, full.trim_end().to_string()));
                }
            } else if target_code.is_none() {
                return Err(RcurlError::new(
                    CurlCode::WeirdServerReply,
                    format!("weird FTP reply: {line}"),
                ));
            }
        }
    }

    async fn read_line(&mut self) -> Result<String> {
        let mut tmp = [0u8; 1024];
        loop {
            if let Some(pos) = self.read_buf.iter().position(|&b| b == b'\n') {
                let line_bytes: Vec<u8> = self.read_buf.drain(..=pos).collect();
                let s = String::from_utf8_lossy(&line_bytes)
                    .trim_end_matches(['\r', '\n'])
                    .to_string();
                return Ok(s);
            }
            let n = match self.read_timeout {
                Some(t) => tokio::time::timeout(t, self.stream.read(&mut tmp))
                    .await
                    .map_err(|_| {
                        RcurlError::new(
                            CurlCode::OperationTimedout,
                            "FTP server response timed out",
                        )
                    })?
                    .map_err(|e| {
                        RcurlError::new(CurlCode::RecvError, format!("FTP recv error: {e}"))
                    })?,
                None => self
                    .stream
                    .read(&mut tmp)
                    .await
                    .map_err(|e| {
                        RcurlError::new(CurlCode::RecvError, format!("FTP recv error: {e}"))
                    })?,
            };
            if n == 0 {
                return Err(RcurlError::new(
                    CurlCode::WeirdServerReply,
                    "FTP control connection closed unexpectedly",
                ));
            }
            self.read_buf.extend_from_slice(&tmp[..n]);
            if self.read_buf.len() > 256 * 1024 {
                return Err(RcurlError::new(
                    CurlCode::TooLarge,
                    "FTP control reply exceeded 256 KiB limit",
                ));
            }
        }
    }

    async fn cmd(
        &mut self,
        cmd: &str,
        tracer: &Tracer,
        xfer_id: u64,
        conn_id: u64,
    ) -> Result<(u16, String)> {
        self.send_cmd(cmd, tracer, xfer_id, conn_id).await?;
        self.read_reply(tracer, xfer_id, conn_id).await
    }
}

pub async fn execute_ftp(
    url: &Url,
    cfg: &OperationConfig,
    upload_data: Option<&[u8]>,
    tracer: &Tracer,
    progress: &mut ProgressReporter,
    stats: &mut TransferStats,
) -> Result<FtpResponse> {
    execute_ftp_with_sink(url, cfg, upload_data, None, tracer, progress, stats).await
}

pub async fn execute_ftp_with_sink(
    url: &Url,
    cfg: &OperationConfig,
    upload_data: Option<&[u8]>,
    mut sink: Option<&mut dyn ResponseSink>,
    tracer: &Tracer,
    progress: &mut ProgressReporter,
    stats: &mut TransferStats,
) -> Result<FtpResponse> {
    let start = Instant::now();
    let is_implicit_ftps = url.scheme().eq_ignore_ascii_case("ftps");
    stats.scheme = url.scheme().to_ascii_uppercase();
    stats.effective_url = url.to_string();
    stats.method = if upload_data.is_some() {
        "PUT"
    } else if cfg.head_only {
        "HEAD"
    } else {
        "GET"
    }
    .to_string();

    let host = url
        .host_str()
        .ok_or_else(|| RcurlError::new(CurlCode::UrlMalformat, "FTP URL missing host"))?
        .trim_matches(['[', ']'])
        .to_string();

    let conn_stream = connect_for_url(
        url,
        cfg,
        Vec::new(),
        true,
        tracer,
        stats.xfer_id,
        stats.conn_id,
    )
    .await?;

    stats.remote_ip = Some(conn_stream.remote_ip.clone());
    stats.remote_port = Some(conn_stream.remote_port);
    stats.local_ip = Some(conn_stream.local_ip.clone());
    stats.local_port = Some(conn_stream.local_port);
    stats.proxy_used = conn_stream.proxy_used;
    stats.num_connects += 1;
    stats.time_namelookup = conn_stream.time_namelookup;
    stats.time_connect = conn_stream.time_connect;
    stats.time_appconnect = conn_stream.time_appconnect;

    let mut ftp = FtpConn {
        stream: conn_stream.stream,
        read_buf: Vec::new(),
        peer_ip: conn_stream.remote_ip,
        host: host.clone(),
        is_tls: is_implicit_ftps,
        read_timeout: cfg.server_response_timeout,
    };

    // 220 Greeting
    let (greet_code, _) = ftp.read_reply(tracer, stats.xfer_id, stats.conn_id).await?;
    if greet_code != 220 {
        return Err(RcurlError::new(
            CurlCode::WeirdServerReply,
            format!("unexpected FTP greeting: {greet_code}"),
        ));
    }

    let mut data_tls = is_implicit_ftps;
    if !is_implicit_ftps && cfg.ftp_ssl_level != FtpSslLevel::None {
        let (code, _) = ftp.cmd("AUTH TLS", tracer, stats.xfer_id, stats.conn_id).await?;
        if code == 234 {
            let cap = Arc::new(Mutex::new(TlsCapture::default()));
            let (tls_s, _) = wrap_tls_stream(
                ftp.stream,
                &host,
                &cfg.tls,
                Vec::new(),
                cap.clone(),
                cfg.connect_timeout,
            )
            .await?;
            ftp.stream = tls_s;
            ftp.is_tls = true;
            if let Ok(g) = cap.lock() {
                stats.ssl_verify_result = g.verify_result;
                stats.certs = g.certs.clone();
            }
            data_tls = cfg.ftp_ssl_level != FtpSslLevel::Control;
        } else if cfg.ftp_ssl_level != FtpSslLevel::Try {
            return Err(RcurlError::new(
                CurlCode::UseSslFailed,
                format!("AUTH TLS rejected with {code}"),
            ));
        }
    }

    // Login
    let creds = resolve_ftp_creds(url, cfg)?;
    let (ucode, _) = ftp
        .cmd(
            &format!("USER {}", creds.username),
            tracer,
            stats.xfer_id,
            stats.conn_id,
        )
        .await?;
    let mut logged_in = ucode == 230;
    if ucode == 331 {
        let (pcode, _) = ftp
            .cmd(
                &format!("PASS {}", creds.password),
                tracer,
                stats.xfer_id,
                stats.conn_id,
            )
            .await?;
        if pcode == 230 {
            logged_in = true;
        } else if pcode == 332 {
            let acct = cfg.ftp_account.as_deref().unwrap_or("");
            let (acode, _) = ftp
                .cmd(&format!("ACCT {acct}"), tracer, stats.xfer_id, stats.conn_id)
                .await?;
            logged_in = acode == 230;
        } else {
            return Err(RcurlError::new(
                CurlCode::FtpWeirdPassReply,
                format!("FTP PASS rejected with {pcode}"),
            ));
        }
    } else if ucode == 332 {
        let acct = cfg.ftp_account.as_deref().unwrap_or("");
        let (acode, _) = ftp
            .cmd(&format!("ACCT {acct}"), tracer, stats.xfer_id, stats.conn_id)
            .await?;
        logged_in = acode == 230;
    }

    if !logged_in {
        if let Some(alt) = &cfg.ftp_alternative_to_user {
            let (acode, _) = ftp.cmd(alt, tracer, stats.xfer_id, stats.conn_id).await?;
            logged_in = (200..300).contains(&acode);
        }
        if !logged_in {
            return Err(RcurlError::new(
                CurlCode::LoginDenied,
                format!("FTP login denied ({ucode})"),
            ));
        }
    }

    if ftp.is_tls {
        let _ = ftp.cmd("PBSZ 0", tracer, stats.xfer_id, stats.conn_id).await?;
        let prot = if data_tls { "PROT P" } else { "PROT C" };
        let (pcode, _) = ftp.cmd(prot, tracer, stats.xfer_id, stats.conn_id).await?;
        if !(200..300).contains(&pcode) && data_tls {
            return Err(RcurlError::new(
                CurlCode::UseSslFailed,
                format!("FTP {prot} failed with {pcode}"),
            ));
        }
        if cfg.ftp_ssl_ccc {
            let (ccc_code, _) = ftp.cmd("CCC", tracer, stats.xfer_id, stats.conn_id).await?;
            if (200..300).contains(&ccc_code) {
                let _ = cfg.ftp_ssl_ccc_mode;
                ftp.is_tls = false;
            }
        }
    }

    if let Ok((257, pwd_msg)) = ftp.cmd("PWD", tracer, stats.xfer_id, stats.conn_id).await
        && let Some(q1) = pwd_msg.find('"')
        && let Some(q2_rel) = pwd_msg[q1 + 1..].find('"')
    {
        stats.ftp_entry_path = Some(pwd_msg[q1 + 1..q1 + 1 + q2_rel].to_string());
    }

    // Pre-quote commands (no '-' or '+' prefix)
    for q in &cfg.quote {
        let (phase, ignore_err, cmd_str) = crate::util::parse_quote_command(q);
        if phase == crate::util::QuotePhase::PreTransfer && !cmd_str.is_empty() {
            let (qc, msg) = ftp.cmd(cmd_str, tracer, stats.xfer_id, stats.conn_id).await?;
            if qc >= 400 && !ignore_err {
                return Err(RcurlError::new(
                    CurlCode::QuoteError,
                    format!("FTP quote '{cmd_str}' failed: {msg}"),
                ));
            }
        }
    }

    // Transfer type
    let type_cmd = if cfg.use_ascii { "TYPE A" } else { "TYPE I" };
    let (tcode, _) = ftp.cmd(type_cmd, tracer, stats.xfer_id, stats.conn_id).await?;
    if !(200..300).contains(&tcode) {
        return Err(RcurlError::new(
            CurlCode::FtpCouldntSetType,
            format!("FTP {type_cmd} failed with {tcode}"),
        ));
    }

    // Path handling
    let decoded_path = percent_encoding::percent_decode_str(url.path())
        .decode_utf8_lossy()
        .to_string();
    let rel_path = decoded_path.trim_start_matches('/');
    let is_dir_url = rel_path.is_empty() || decoded_path.ends_with('/');
    let target_name = navigate_ftp_path(&mut ftp, rel_path, cfg, upload_data.is_some(), tracer, stats).await?;

    let wildcard_active = upload_data.is_none()
        && !cfg.list_only
        && !is_dir_url
        && cfg.callbacks.as_ref().is_some_and(|c| c.wildcard_enabled())
        && !target_name.is_empty();

    if wildcard_active {
        return execute_ftp_wildcard(
            &mut ftp,
            url,
            &target_name,
            data_tls,
            cfg,
            sink,
            tracer,
            progress,
            stats,
            start,
        )
        .await;
    }

    // Check SIZE & MDTM
    let mut size_opt: Option<u64> = None;
    let mut mod_secs: Option<i64> = None;
    if !is_dir_url && upload_data.is_none() {
        if let Ok((213, msg)) = ftp
            .cmd(&format!("SIZE {target_name}"), tracer, stats.xfer_id, stats.conn_id)
            .await
        {
            size_opt = msg
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u64>().ok());
        }
        if let Ok((213, msg)) = ftp
            .cmd(&format!("MDTM {target_name}"), tracer, stats.xfer_id, stats.conn_id)
            .await
            && let Some(ts) = msg.split_whitespace().nth(1).and_then(parse_ftp_mdtm)
        {
            mod_secs = Some(ts);
        }
    }

    if let (Some(cond_ts), Some(m_ts)) = (cfg.time_cond_secs, mod_secs) {
        let skip = match cfg.time_cond {
            TimeCondKind::IfModifiedSince => m_ts <= cond_ts,
            TimeCondKind::IfUnmodifiedSince => m_ts > cond_ts,
            TimeCondKind::None => false,
        };
        if skip {
            let _ = ftp.cmd("QUIT", tracer, stats.xfer_id, stats.conn_id).await;
            return Ok(FtpResponse {
                status_code: 304,
                headers: Vec::new(),
                raw_headers: String::new(),
                body: Vec::new(),
                modified_secs: mod_secs,
            });
        }
    }

    let mut headers = Vec::new();
    let mut raw_headers = String::new();
    if let Some(sz) = size_opt {
        headers.push(HeaderItem {
            name: "Content-Length".to_string(),
            value: sz.to_string(),
        });
        raw_headers.push_str(&format!("Content-Length: {sz}\r\n"));
        if let Some(max) = cfg.max_filesize
            && sz > max
        {
            return Err(RcurlError::new(
                CurlCode::FilesizeExceeded,
                format!("FTP file size {sz} exceeds --max-filesize {max}"),
            ));
        }
    }
    if let Some(m) = mod_secs {
        let dt = format_http_date(m);
        headers.push(HeaderItem {
            name: "Last-Modified".to_string(),
            value: dt.clone(),
        });
        raw_headers.push_str(&format!("Last-Modified: {dt}\r\n"));
    }
    if let Some(ctype) = Some("Accept-ranges: bytes") {
        let _ = ctype;
        raw_headers.push_str("Accept-ranges: bytes\r\n");
    }

    if cfg.head_only && upload_data.is_none() {
        let _ = ftp.cmd("QUIT", tracer, stats.xfer_id, stats.conn_id).await;
        stats.size_header = raw_headers.len() as u64;
        stats.http_code = 213;
        stats.time_total = start.elapsed();
        return Ok(FtpResponse {
            status_code: 213,
            headers,
            raw_headers,
            body: Vec::new(),
            modified_secs: mod_secs,
        });
    }

    let transfer_cmd = if upload_data.is_some() {
        if cfg.append {
            format!("APPE {target_name}")
        } else {
            format!("STOR {target_name}")
        }
    } else if is_dir_url || cfg.list_only {
        if cfg.list_only {
            if target_name.is_empty() {
                "NLST".to_string()
            } else {
                format!("NLST {target_name}")
            }
        } else if target_name.is_empty() {
            "LIST".to_string()
        } else {
            format!("LIST {target_name}")
        }
    } else {
        format!("RETR {target_name}")
    };

    if cfg.ftp_pret {
        let (pcode, _) = ftp
            .cmd(&format!("PRET {transfer_cmd}"), tracer, stats.xfer_id, stats.conn_id)
            .await?;
        if pcode >= 400 {
            return Err(RcurlError::new(
                CurlCode::FtpPretFailed,
                format!("FTP PRET failed with {pcode}"),
            ));
        }
    }

    // Open data channel (active PORT/EPRT or passive EPSV/PASV)
    enum DataChannel {
        Connected(BoxedStream),
        Listening(TcpListener),
    }

    let data_chan = if cfg.ftp_port.is_some() || !cfg.ftp_pasv {
        let listener = open_active_listener(&mut ftp, cfg, tracer, stats).await?;
        DataChannel::Listening(listener)
    } else {
        let stream = open_passive_stream(&mut ftp, url, cfg, tracer, stats).await?;
        DataChannel::Connected(stream)
    };

    if let Some(ResumeOffset::Exact(off)) = cfg.continue_at
        && off > 0
    {
        let (rcode, _) = ftp
            .cmd(&format!("REST {off}"), tracer, stats.xfer_id, stats.conn_id)
            .await?;
        if rcode != 350 {
            return Err(RcurlError::new(
                CurlCode::FtpCouldntUseRest,
                format!("FTP REST {off} failed with {rcode}"),
            ));
        }
    }

    for q in &cfg.quote {
        let (phase, ignore_err, cmd_str) = crate::util::parse_quote_command(q);
        if phase == crate::util::QuotePhase::MidTransfer && !cmd_str.is_empty() {
            let (qc, msg) = ftp.cmd(cmd_str, tracer, stats.xfer_id, stats.conn_id).await?;
            if qc >= 400 && !ignore_err {
                return Err(RcurlError::new(
                    CurlCode::QuoteError,
                    format!("FTP pre-transfer quote '{cmd_str}' failed: {msg}"),
                ));
            }
        }
    }

    stats.time_pretransfer = start.elapsed();
    let (start_code, start_msg) = ftp
        .cmd(&transfer_cmd, tracer, stats.xfer_id, stats.conn_id)
        .await?;
    if !matches!(start_code, 125 | 150) {
        let err_code = if upload_data.is_some() {
            CurlCode::UploadFailed
        } else {
            CurlCode::FtpCouldntRetrFile
        };
        return Err(RcurlError::new(
            err_code,
            format!("FTP transfer command '{transfer_cmd}' failed: {start_msg}"),
        ));
    }

    let plain_data = match data_chan {
        DataChannel::Connected(s) => s,
        DataChannel::Listening(listener) => {
            let (tcp, _) = tokio::time::timeout(cfg.connect_timeout, listener.accept())
                .await
                .map_err(|_| RcurlError::new(CurlCode::FtpAcceptTimeout, "FTP active accept timed out"))?
                .map_err(|e| RcurlError::new(CurlCode::FtpAcceptFailed, format!("FTP accept error: {e}")))?;
            Box::new(crate::net::throttled_stream(tcp, cfg))
        }
    };
    let mut data_stream = if data_tls {
        let (tls_s, _) = wrap_tls_stream(
            plain_data,
            &ftp.host,
            &cfg.tls,
            Vec::new(),
            Arc::new(Mutex::new(TlsCapture::default())),
            cfg.connect_timeout,
        )
        .await?;
        tls_s
    } else {
        plain_data
    };

    stats.time_starttransfer = start.elapsed();
    let mut speed_mon = crate::util::SpeedMonitor::new(cfg.speed_limit, cfg.speed_time);
    let mut body = Vec::new();
    if let Some(up) = upload_data {
        let payload = if cfg.crlf || cfg.use_ascii {
            convert_lf_to_crlf(up)
        } else {
            up.to_vec()
        };
        progress.set_totals(None, Some(payload.len() as u64));
        let mut uploaded: u64 = 0;
        for chunk in payload.chunks(16384) {
            cfg.pause.wait_send_unpaused().await;
            data_stream
                .write_all(chunk)
                .await
                .map_err(|e| RcurlError::new(CurlCode::SendError, format!("FTP upload error: {e}")))?;
            uploaded += chunk.len() as u64;
            speed_mon.record(chunk.len() as u64)?;
            progress.update(0, uploaded, false);
        }
        let _ = data_stream.shutdown().await;
        stats.size_upload = payload.len() as u64;
        progress.update(0, stats.size_upload, false);
    } else {
        if let Some(s) = sink.as_deref_mut() {
            s.on_final_headers(200, &raw_headers, &headers, &stats.effective_url, stats)?;
        }
        progress.set_totals(size_opt, None);
        let mut downloaded: u64 = 0;
        let mut tmp = vec![0u8; 16384];
        loop {
            let n = data_stream
                .read(&mut tmp)
                .await
                .map_err(|e| RcurlError::new(CurlCode::RecvError, format!("FTP data read error: {e}")))?;
            if n == 0 {
                break;
            }
            downloaded += n as u64;
            speed_mon.record(n as u64)?;
            if let Some(max) = cfg.max_filesize
                && downloaded > max
            {
                return Err(RcurlError::new(
                    CurlCode::FilesizeExceeded,
                    format!("Maximum FTP file size exceeded ({downloaded} > {max})"),
                ));
            }
            if let Some(s) = sink.as_deref_mut() {
                loop {
                    cfg.pause.wait_recv_unpaused().await;
                    match s.write_body(&tmp[..n], cfg.no_buffer) {
                        Ok(()) => break,
                        Err(e) if e.code == CurlCode::Again => continue,
                        Err(e) => return Err(e),
                    }
                }
            } else {
                cfg.pause.wait_recv_unpaused().await;
                body.extend_from_slice(&tmp[..n]);
            }
            progress.update(downloaded, 0, cfg.no_buffer);
        }
        stats.size_download = downloaded;
        stats.size_delivered = downloaded;
    }

    drop(data_stream);
    let (done_code, done_msg) = ftp.read_reply(tracer, stats.xfer_id, stats.conn_id).await?;
    if !matches!(done_code, 226 | 250) {
        return Err(RcurlError::new(
            CurlCode::PartialFile,
            format!("FTP transfer did not complete cleanly: {done_msg}"),
        ));
    }

    if upload_data.is_none()
        && let Some(s) = sink
    {
        s.finish(mod_secs, &stats.effective_url)?;
    }

    // Post-transfer quote ('-' prefix)
    for q in &cfg.quote {
        let (phase, ignore_err, cmd_str) = crate::util::parse_quote_command(q);
        if phase == crate::util::QuotePhase::PostTransfer && !cmd_str.is_empty() {
            let (qc, msg) = ftp.cmd(cmd_str, tracer, stats.xfer_id, stats.conn_id).await?;
            if qc >= 400 && !ignore_err {
                return Err(RcurlError::new(
                    CurlCode::QuoteError,
                    format!("FTP post-quote '{cmd_str}' failed: {msg}"),
                ));
            }
        }
    }

    let _ = ftp.cmd("QUIT", tracer, stats.xfer_id, stats.conn_id).await;
    stats.http_code = done_code;
    stats.size_header = raw_headers.len() as u64;
    stats.num_headers = headers.len() as u32;
    stats.time_total = start.elapsed();

    Ok(FtpResponse {
        status_code: done_code,
        headers,
        raw_headers,
        body,
        modified_secs: mod_secs,
    })
}

async fn navigate_ftp_path(
    ftp: &mut FtpConn,
    rel_path: &str,
    cfg: &OperationConfig,
    is_upload: bool,
    tracer: &Tracer,
    stats: &TransferStats,
) -> Result<String> {
    if rel_path.is_empty() {
        return Ok(String::new());
    }
    let is_dir = rel_path.ends_with('/');
    let trimmed = rel_path.trim_end_matches('/');
    let segs: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        return Ok(String::new());
    }

    let (dir_segs, file_part) = if is_dir {
        (&segs[..], "")
    } else {
        (&segs[..segs.len() - 1], segs[segs.len() - 1])
    };

    match cfg.ftp_method {
        FtpMethod::NoCwd => Ok(rel_path.to_string()),
        FtpMethod::SingleCwd => {
            if !dir_segs.is_empty() {
                let dir_joined = dir_segs.join("/");
                cwd_or_create(ftp, &dir_joined, is_upload && cfg.ftp_create_dirs, tracer, stats).await?;
            }
            Ok(file_part.to_string())
        }
        FtpMethod::MultiCwd => {
            for seg in dir_segs {
                cwd_or_create(ftp, seg, is_upload && cfg.ftp_create_dirs, tracer, stats).await?;
            }
            Ok(file_part.to_string())
        }
    }
}

async fn cwd_or_create(
    ftp: &mut FtpConn,
    dir: &str,
    create: bool,
    tracer: &Tracer,
    stats: &TransferStats,
) -> Result<()> {
    let (code, msg) = ftp
        .cmd(&format!("CWD {dir}"), tracer, stats.xfer_id, stats.conn_id)
        .await?;
    if (200..300).contains(&code) {
        return Ok(());
    }
    if create {
        let (mcode, _) = ftp
            .cmd(&format!("MKD {dir}"), tracer, stats.xfer_id, stats.conn_id)
            .await?;
        if (200..300).contains(&mcode) {
            let (code2, _) = ftp
                .cmd(&format!("CWD {dir}"), tracer, stats.xfer_id, stats.conn_id)
                .await?;
            if (200..300).contains(&code2) {
                return Ok(());
            }
        }
    }
    Err(RcurlError::new(
        CurlCode::RemoteAccessDenied,
        format!("FTP CWD '{dir}' failed: {msg}"),
    ))
}

async fn open_passive_stream(
    ftp: &mut FtpConn,
    ctrl_url: &Url,
    cfg: &OperationConfig,
    tracer: &Tracer,
    stats: &TransferStats,
) -> Result<BoxedStream> {
    let mut target_addr: Option<SocketAddr> = None;

    if !cfg.disable_epsv {
        let (code, msg) = ftp.cmd("EPSV", tracer, stats.xfer_id, stats.conn_id).await?;
        if code == 229 && let Some(port) = parse_epsv_port(&msg) {
            let ip: IpAddr = ftp.peer_ip.parse().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
            target_addr = Some(SocketAddr::new(ip, port));
        }
    }

    if target_addr.is_none() {
        let (code, msg) = ftp.cmd("PASV", tracer, stats.xfer_id, stats.conn_id).await?;
        if code != 227 {
            return Err(RcurlError::new(
                CurlCode::FtpWeirdPasvReply,
                format!("FTP PASV failed: {msg}"),
            ));
        }
        let (mut ip, port) = parse_pasv_addr(&msg)?;
        if cfg.ftp_skip_pasv_ip
            && let Ok(peer) = ftp.peer_ip.parse::<IpAddr>()
        {
            ip = peer;
        }
        target_addr = Some(SocketAddr::new(ip, port));
    }

    let addr = target_addr.unwrap();
    if effective_proxy_for_url(cfg, ctrl_url)?.is_some() {
        let mut data_url = ctrl_url.clone();
        let _ = data_url.set_scheme("http");
        let _ = data_url.set_host(Some(&addr.ip().to_string()));
        let _ = data_url.set_port(Some(addr.port()));
        let conn = connect_for_url(
            &data_url,
            cfg,
            Vec::new(),
            true,
            tracer,
            stats.xfer_id,
            stats.conn_id,
        )
        .await?;
        return Ok(conn.stream);
    }
    connect_plain_addr(addr, cfg).await
}

async fn open_active_listener(
    ftp: &mut FtpConn,
    cfg: &OperationConfig,
    tracer: &Tracer,
    stats: &TransferStats,
) -> Result<TcpListener> {
    let default_local_ip = || {
        stats
            .local_ip
            .as_deref()
            .and_then(|s| s.parse::<IpAddr>().ok())
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
    };
    let bind_ip: IpAddr = if let Some(spec) = &cfg.ftp_port {
        if let Ok(ip) = spec.parse::<IpAddr>() {
            ip
        } else if !spec.is_empty() && spec != "-" {
            resolve_host_addrs(spec, 0, cfg.ip_version, &cfg.resolve, false)
                .await?
                .first()
                .map(|sa| sa.ip())
                .unwrap_or_else(default_local_ip)
        } else {
            default_local_ip()
        }
    } else {
        default_local_ip()
    };

    let listener = TcpListener::bind(SocketAddr::new(bind_ip, 0))
        .await
        .map_err(|e| RcurlError::new(CurlCode::FtpPortFailed, format!("FTP bind failed: {e}")))?;
    let local = listener
        .local_addr()
        .map_err(|e| RcurlError::new(CurlCode::FtpPortFailed, format!("local_addr error: {e}")))?;

    let mut ok = false;
    if !cfg.disable_eprt {
        let proto = if local.is_ipv4() { 1 } else { 2 };
        let cmd = format!("EPRT |{proto}|{}|{}|", local.ip(), local.port());
        let (code, _) = ftp.cmd(&cmd, tracer, stats.xfer_id, stats.conn_id).await?;
        if (200..300).contains(&code) {
            ok = true;
        }
    }
    if !ok {
        if let IpAddr::V4(v4) = local.ip() {
            let oct = v4.octets();
            let p1 = local.port() >> 8;
            let p2 = local.port() & 0xff;
            let cmd = format!("PORT {},{},{},{},{p1},{p2}", oct[0], oct[1], oct[2], oct[3]);
            let (code, msg) = ftp.cmd(&cmd, tracer, stats.xfer_id, stats.conn_id).await?;
            if !(200..300).contains(&code) {
                return Err(RcurlError::new(
                    CurlCode::FtpPortFailed,
                    format!("FTP PORT failed: {msg}"),
                ));
            }
        } else {
            return Err(RcurlError::new(
                CurlCode::FtpPortFailed,
                "FTP active PORT not supported on IPv6 without EPRT",
            ));
        }
    }
    Ok(listener)
}

fn parse_epsv_port(msg: &str) -> Option<u16> {
    let start = msg.find('(')?;
    let end = msg[start + 1..].find(')')?;
    let inside = &msg[start + 1..start + 1 + end];
    let delim = inside.chars().next()?;
    let parts: Vec<&str> = inside.split(delim).collect();
    parts.get(3)?.parse().ok()
}

fn parse_pasv_addr(msg: &str) -> Result<(IpAddr, u16)> {
    let start = msg
        .find('(')
        .ok_or_else(|| RcurlError::new(CurlCode::FtpWeird227Format, format!("bad 227 reply: {msg}")))?;
    let end = msg[start + 1..]
        .find(')')
        .ok_or_else(|| RcurlError::new(CurlCode::FtpWeird227Format, format!("bad 227 reply: {msg}")))?;
    let nums: Vec<u8> = msg[start + 1..start + 1 + end]
        .split(',')
        .filter_map(|s| s.trim().parse::<u8>().ok())
        .collect();
    if nums.len() != 6 {
        return Err(RcurlError::new(
            CurlCode::FtpWeird227Format,
            format!("bad 227 numbers in: {msg}"),
        ));
    }
    let ip = IpAddr::V4(Ipv4Addr::new(nums[0], nums[1], nums[2], nums[3]));
    let port = ((nums[4] as u16) << 8) | (nums[5] as u16);
    Ok((ip, port))
}

fn parse_ftp_mdtm(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.len() < 14 {
        return None;
    }
    let y: i64 = s[0..4].parse().ok()?;
    let m: u32 = s[4..6].parse().ok()?;
    let d: u32 = s[6..8].parse().ok()?;
    let hh: u32 = s[8..10].parse().ok()?;
    let mm: u32 = s[10..12].parse().ok()?;
    let ss: u32 = s[12..14].parse().ok()?;
    civil_to_unix(y, m, d, hh, mm, ss)
}

fn resolve_ftp_creds(url: &Url, cfg: &OperationConfig) -> Result<Credentials> {
    if let Some(up) = &cfg.userpwd {
        return Ok(crate::auth::parse_userpwd(up));
    }
    if !cfg.disallow_username_in_url && !url.username().is_empty() {
        return Ok(Credentials {
            username: percent_encoding::percent_decode_str(url.username())
                .decode_utf8_lossy()
                .to_string(),
            password: url
                .password()
                .map(|p| {
                    percent_encoding::percent_decode_str(p)
                        .decode_utf8_lossy()
                        .to_string()
                })
                .unwrap_or_default(),
        });
    }
    if (cfg.netrc || cfg.netrc_optional)
        && let Some(host) = url.host_str()
        && let Some(c) = lookup_netrc(cfg.netrc_file.as_deref(), host)?
    {
        return Ok(c);
    }
    Ok(Credentials {
        username: "anonymous".to_string(),
        password: "ftp@example.com".to_string(),
    })
}

fn convert_lf_to_crlf(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() + input.len() / 16);
    for (i, &b) in input.iter().enumerate() {
        if b == b'\n' && (i == 0 || input[i - 1] != b'\r') {
            out.push(b'\r');
        }
        out.push(b);
    }
    out
}

#[allow(clippy::too_many_arguments)]
async fn ftp_download_command_bytes(
    ftp: &mut FtpConn,
    ctrl_url: &Url,
    data_tls: bool,
    cmd: &str,
    cfg: &OperationConfig,
    sink: &mut Option<&mut dyn ResponseSink>,
    tracer: &Tracer,
    stats: &mut TransferStats,
) -> Result<(u16, Vec<u8>)> {
    let data_chan_stream = if cfg.ftp_port.is_some() || !cfg.ftp_pasv {
        let listener = open_active_listener(ftp, cfg, tracer, stats).await?;
        let (tcp, _) = tokio::time::timeout(cfg.connect_timeout, listener.accept())
            .await
            .map_err(|_| RcurlError::new(CurlCode::FtpAcceptTimeout, "FTP active accept timed out"))?
            .map_err(|e| RcurlError::new(CurlCode::FtpAcceptFailed, format!("FTP accept error: {e}")))?;
        Box::new(crate::net::throttled_stream(tcp, cfg))
    } else {
        open_passive_stream(ftp, ctrl_url, cfg, tracer, stats).await?
    };

    let (start_code, start_msg) = ftp.cmd(cmd, tracer, stats.xfer_id, stats.conn_id).await?;
    if !matches!(start_code, 125 | 150) {
        return Err(RcurlError::new(
            CurlCode::FtpCouldntRetrFile,
            format!("FTP command '{cmd}' failed: {start_msg}"),
        ));
    }

    let mut data_stream = if data_tls {
        let (tls_s, _) = wrap_tls_stream(
            data_chan_stream,
            &ftp.host,
            &cfg.tls,
            Vec::new(),
            Arc::new(Mutex::new(TlsCapture::default())),
            cfg.connect_timeout,
        )
        .await?;
        tls_s
    } else {
        data_chan_stream
    };

    let mut out = Vec::new();
    let mut tmp = vec![0u8; 16384];
    loop {
        let n = data_stream
            .read(&mut tmp)
            .await
            .map_err(|e| RcurlError::new(CurlCode::RecvError, format!("FTP data read error: {e}")))?;
        if n == 0 {
            break;
        }
        stats.size_download += n as u64;
        if let Some(s) = sink.as_deref_mut() {
            loop {
                cfg.pause.wait_recv_unpaused().await;
                match s.write_body(&tmp[..n], cfg.no_buffer) {
                    Ok(()) => break,
                    Err(e) if e.code == CurlCode::Again => continue,
                    Err(e) => return Err(e),
                }
            }
        } else {
            cfg.pause.wait_recv_unpaused().await;
            out.extend_from_slice(&tmp[..n]);
        }
    }
    stats.size_delivered = stats.size_download;
    drop(data_stream);

    let (done_code, done_msg) = ftp.read_reply(tracer, stats.xfer_id, stats.conn_id).await?;
    if !matches!(done_code, 226 | 250) {
        return Err(RcurlError::new(
            CurlCode::PartialFile,
            format!("FTP transfer did not complete cleanly: {done_msg}"),
        ));
    }
    Ok((done_code, out))
}

#[allow(clippy::too_many_arguments)]
async fn execute_ftp_wildcard(
    ftp: &mut FtpConn,
    url: &Url,
    pattern: &str,
    data_tls: bool,
    cfg: &OperationConfig,
    mut sink: Option<&mut dyn ResponseSink>,
    tracer: &Tracer,
    _progress: &mut ProgressReporter,
    stats: &mut TransferStats,
    start: Instant,
) -> Result<FtpResponse> {
    let cb = cfg.callbacks.as_ref().expect("wildcard requires callbacks");
    let mut no_sink: Option<&mut dyn ResponseSink> = None;
    let (_, list_raw) =
        ftp_download_command_bytes(ftp, url, data_tls, "LIST", cfg, &mut no_sink, tracer, stats).await?;
    let list_text = String::from_utf8_lossy(&list_raw);
    let parsed_entries = parse_ftp_listing(&list_text);

    let mut matched = Vec::new();
    for entry in parsed_entries {
        if entry.filename == "." || entry.filename == ".." {
            continue;
        }
        let m = match cb.on_fnmatch(pattern, &entry.filename) {
            Some(0) => true,
            Some(1) => false,
            Some(_) => {
                return Err(RcurlError::new(
                    CurlCode::ChunkFailed,
                    "FTP wildcard fnmatch callback returned error",
                ));
            }
            None => ftp_glob_match(pattern, &entry.filename),
        };
        if m {
            matched.push(entry);
        }
    }

    let mut combined_body = Vec::new();
    let total_matched = matched.len();
    for (idx, finfo) in matched.iter().enumerate() {
        let remains = (total_matched - 1 - idx) as i32;
        let bgn = cb.on_chunk_bgn(finfo, remains).unwrap_or(0);
        if bgn == 1 {
            return Err(RcurlError::new(
                CurlCode::ChunkFailed,
                "FTP chunk_bgn callback returned FAIL",
            ));
        }
        if bgn == 2 {
            let end_rc = cb.on_chunk_end().unwrap_or(0);
            if end_rc != 0 {
                return Err(RcurlError::new(
                    CurlCode::ChunkFailed,
                    "FTP chunk_end callback returned FAIL",
                ));
            }
            continue;
        }
        let cmd = format!("RETR {}", finfo.filename);
        let (_, chunk_data) = ftp_download_command_bytes(
            ftp,
            url,
            data_tls,
            &cmd,
            cfg,
            &mut sink,
            tracer,
            stats,
        )
        .await?;
        if sink.is_none() {
            combined_body.extend_from_slice(&chunk_data);
        }
        let end_rc = cb.on_chunk_end().unwrap_or(0);
        if end_rc != 0 {
            return Err(RcurlError::new(
                CurlCode::ChunkFailed,
                "FTP chunk_end callback returned FAIL",
            ));
        }
    }

    if let Some(s) = sink {
        s.finish(None, &stats.effective_url)?;
    }
    let _ = ftp.cmd("QUIT", tracer, stats.xfer_id, stats.conn_id).await;
    stats.http_code = 226;
    stats.time_total = start.elapsed();
    Ok(FtpResponse {
        status_code: 226,
        headers: Vec::new(),
        raw_headers: String::new(),
        body: combined_body,
        modified_secs: None,
    })
}

fn parse_ftp_listing(listing: &str) -> Vec<FtpFileInfo> {
    let mut out = Vec::new();
    for raw_line in listing.lines() {
        let line = raw_line.trim_end_matches(['\r', '\n']).trim();
        if line.is_empty() || line.starts_with("total ") {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 9 && parts[0].len() >= 10 {
            let perm_str = parts[0];
            let first = perm_str.as_bytes()[0];
            if matches!(first, b'-' | b'd' | b'l' | b'b' | b'c' | b'p' | b's') {
                let filetype = match first {
                    b'-' => 0,
                    b'd' => 1,
                    b'l' => 2,
                    b'b' => 3,
                    b'c' => 4,
                    b'p' => 5,
                    b's' => 6,
                    _ => 8,
                };
                let hardlinks = parts[1].parse::<i64>().unwrap_or(1);
                let user = parts[2].to_string();
                let group = parts[3].to_string();
                let size = parts[4].parse::<i64>().unwrap_or(0);
                let raw_time = format!("{} {} {}", parts[5], parts[6], parts[7]);
                let mut rest = line;
                for tok in &parts[..8] {
                    if let Some(pos) = rest.find(tok) {
                        rest = rest[pos + tok.len()..].trim_start();
                    }
                }
                let (filename, target) = if filetype == 2
                    && let Some((lhs, rhs)) = rest.split_once(" -> ")
                {
                    (lhs.trim().to_string(), Some(rhs.trim().to_string()))
                } else {
                    (rest.to_string(), None)
                };
                let mut flags = (1 << 0) | (1 << 1) | (1 << 3) | (1 << 6) | (1 << 7);
                if target.is_some() {
                    flags |= 1 << 2;
                }
                out.push(FtpFileInfo {
                    filename,
                    filetype,
                    time: 0,
                    perm: 0o644,
                    size,
                    hardlinks,
                    target,
                    raw_perm: Some(perm_str.to_string()),
                    raw_user: Some(user),
                    raw_group: Some(group),
                    raw_time: Some(raw_time),
                    flags,
                });
                continue;
            }
        }
        out.push(FtpFileInfo {
            filename: line.to_string(),
            filetype: 0,
            time: 0,
            perm: 0,
            size: 0,
            hardlinks: 1,
            target: None,
            raw_perm: None,
            raw_user: None,
            raw_group: None,
            raw_time: None,
            flags: 1 << 0,
        });
    }
    out
}

fn ftp_glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}
