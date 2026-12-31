use crate::error::{CurlCode, RcurlError, Result};
use crate::http_pool::ResponseSink;
use crate::net::connect_for_url;
use crate::trace::Tracer;
use crate::types::{HeaderItem, OperationConfig, TransferStats};
use crate::ws::spawn_stdin_reader;
use std::io::Read;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use url::Url;

pub struct SimpleProtoResponse {
    pub status_code: u16,
    pub headers: Vec<HeaderItem>,
    pub raw_headers: String,
    pub body: Vec<u8>,
}

/// Executes `dict://` transfers per RFC 2229.
pub async fn execute_dict(
    url: &Url,
    cfg: &OperationConfig,
    tracer: &Tracer,
    stats: &mut TransferStats,
) -> Result<SimpleProtoResponse> {
    let start = Instant::now();
    stats.scheme = "DICT".to_string();
    stats.effective_url = url.to_string();
    stats.method = cfg.method.clone().unwrap_or_else(|| "GET".to_string());

    let mut conn = connect_for_url(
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
    stats.num_connects += 1;
    stats.time_connect = conn.time_connect;

    let cmd = if let Some(custom) = &cfg.method {
        crate::util::reject_crlf_nul(custom, "DICT command")?;
        custom.clone()
    } else {
        let built = build_dict_command(url.path())?;
        crate::util::reject_crlf_nul(&built, "DICT command")?;
        built
    };

    let wire = format!("CLIENT rcurl\r\n{cmd}\r\nQUIT\r\n");
    tracer.header_out(stats.xfer_id, stats.conn_id, &wire);
    conn.stream
        .write_all(wire.as_bytes())
        .await
        .map_err(|e| RcurlError::new(CurlCode::SendError, format!("DICT send failed: {e}")))?;
    conn.stream
        .flush()
        .await
        .map_err(|e| RcurlError::new(CurlCode::SendError, format!("DICT flush failed: {e}")))?;

    let mut raw = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let n = conn
            .stream
            .read(&mut tmp)
            .await
            .map_err(|e| RcurlError::new(CurlCode::RecvError, format!("DICT recv failed: {e}")))?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&tmp[..n]);
    }
    stats.size_download = raw.len() as u64;
    stats.size_delivered = raw.len() as u64;
    stats.time_total = start.elapsed();

    Ok(SimpleProtoResponse {
        status_code: 250,
        headers: Vec::new(),
        raw_headers: String::new(),
        body: raw,
    })
}

fn build_dict_command(raw_path: &str) -> Result<String> {
    let decoded = percent_encoding::percent_decode_str(raw_path)
        .decode_utf8_lossy()
        .to_string();
    let upper = decoded.to_ascii_uppercase();
    if upper.starts_with("/MATCH:") || upper.starts_with("/M:") || upper.starts_with("/FIND:") {
        let rest = decoded.split_once(':').map(|x| x.1).unwrap_or("");
        let mut parts = rest.split(':');
        let word = dict_escape(parts.next().unwrap_or(""));
        let db = parts.next().filter(|s| !s.is_empty()).unwrap_or("!");
        let strat = parts.next().filter(|s| !s.is_empty()).unwrap_or(".");
        return Ok(format!("MATCH {db} {strat} {word}"));
    }
    if upper.starts_with("/DEFINE:") || upper.starts_with("/D:") || upper.starts_with("/LOOKUP:") {
        let rest = decoded.split_once(':').map(|x| x.1).unwrap_or("");
        let mut parts = rest.split(':');
        let word = dict_escape(parts.next().unwrap_or(""));
        let db = parts.next().filter(|s| !s.is_empty()).unwrap_or("!");
        return Ok(format!("DEFINE {db} {word}"));
    }
    let trimmed = decoded.trim_start_matches('/');
    if trimmed.is_empty() {
        Ok("SHOW DB".to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

fn dict_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if (ch as u32) <= 32 || ch == '\'' || ch == '"' || ch == '\\' {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Executes `gopher://` and `gophers://` transfers per RFC 1436.
pub async fn execute_gopher(
    url: &Url,
    cfg: &OperationConfig,
    tracer: &Tracer,
    stats: &mut TransferStats,
) -> Result<SimpleProtoResponse> {
    let start = Instant::now();
    stats.scheme = url.scheme().to_ascii_uppercase();
    stats.effective_url = url.to_string();
    stats.method = "GET".to_string();

    let mut conn = connect_for_url(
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
    stats.num_connects += 1;

    let path = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_string(),
    };
    let selector = if path.len() <= 2 {
        String::new()
    } else {
        let dec = percent_encoding::percent_decode_str(&path[2..])
            .decode_utf8_lossy()
            .to_string();
        if dec.contains(['\r', '\n']) {
            return Err(RcurlError::new(
                CurlCode::UrlMalformat,
                "Bad gopher selector, CR or LF not allowed",
            ));
        }
        dec
    };

    let wire = format!("{selector}\r\n");
    tracer.header_out(stats.xfer_id, stats.conn_id, &wire);
    conn.stream
        .write_all(wire.as_bytes())
        .await
        .map_err(|e| RcurlError::new(CurlCode::SendError, format!("gopher send failed: {e}")))?;
    conn.stream
        .flush()
        .await
        .map_err(|e| RcurlError::new(CurlCode::SendError, format!("gopher flush failed: {e}")))?;

    let mut body = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        let n = conn
            .stream
            .read(&mut tmp)
            .await
            .map_err(|e| RcurlError::new(CurlCode::RecvError, format!("gopher recv failed: {e}")))?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }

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

/// Executes `telnet://` session with RFC 854 IAC option negotiation.
pub async fn execute_telnet(
    url: &Url,
    cfg: &OperationConfig,
    upload_data: Option<&[u8]>,
    tracer: &Tracer,
    stats: &mut TransferStats,
) -> Result<SimpleProtoResponse> {
    execute_telnet_with_sink(url, cfg, upload_data, None, false, tracer, stats).await
}

/// Executes `telnet://` session, streaming output to `sink` and optional interactive stdin.
pub async fn execute_telnet_with_sink(
    url: &Url,
    cfg: &OperationConfig,
    upload_data: Option<&[u8]>,
    mut sink: Option<&mut dyn ResponseSink>,
    interactive_stdin: bool,
    tracer: &Tracer,
    stats: &mut TransferStats,
) -> Result<SimpleProtoResponse> {
    let start = Instant::now();
    stats.scheme = "TELNET".to_string();
    stats.effective_url = url.to_string();
    stats.method = "GET".to_string();

    let mut conn = connect_for_url(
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
    stats.num_connects += 1;

    if let Some(s) = sink.as_deref_mut() {
        s.on_final_headers(200, "", &[], &stats.effective_url, stats)?;
    }

    let mut ttype: Option<String> = None;
    let mut xdisploc: Option<String> = None;
    for opt in &cfg.telnet_options {
        if let Some((k, v)) = opt.split_once('=') {
            if k.eq_ignore_ascii_case("TTYPE") {
                ttype = Some(v.to_string());
            } else if k.eq_ignore_ascii_case("XDISPLOC") {
                xdisploc = Some(v.to_string());
            }
        }
    }

    let has_one_shot = upload_data.is_some() || !cfg.data_parts.is_empty();
    if let Some(up) = upload_data {
        conn.stream
            .write_all(up)
            .await
            .map_err(|e| RcurlError::new(CurlCode::SendError, format!("telnet send failed: {e}")))?;
        stats.size_upload = up.len() as u64;
    } else if !cfg.data_parts.is_empty() {
        let joined = cfg
            .data_parts
            .iter()
            .map(|d| d.value.as_str())
            .collect::<Vec<_>>()
            .join("\r\n");
        conn.stream
            .write_all(joined.as_bytes())
            .await
            .map_err(|e| RcurlError::new(CurlCode::SendError, format!("telnet send failed: {e}")))?;
        stats.size_upload = joined.len() as u64;
    }
    let _ = conn.stream.flush().await;

    const IAC: u8 = 255;
    const DONT: u8 = 254;
    const DO: u8 = 253;
    const WONT: u8 = 252;
    const WILL: u8 = 251;
    const SB: u8 = 250;
    const SE: u8 = 240;
    const OPT_ECHO: u8 = 1;
    const OPT_SGA: u8 = 3;
    const OPT_TTYPE: u8 = 24;
    const OPT_XDISPLOC: u8 = 35;

    let mut stdin_rx = if interactive_stdin && !has_one_shot {
        Some(spawn_stdin_reader())
    } else {
        None
    };
    let mut stdin_closed = stdin_rx.is_none();

    let mut out = Vec::new();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let deadline = cfg.max_time.map(|d| tokio::time::Instant::now() + d);
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);

    loop {
        let sleep_fut = async {
            if let Some(dl) = deadline {
                tokio::time::sleep_until(dl).await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            _ = &mut ctrl_c => break,
            _ = sleep_fut => break,
            in_opt = async {
                match stdin_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            }, if !stdin_closed => {
                match in_opt {
                    Some(bytes) if !bytes.is_empty() => {
                        conn.stream.write_all(&bytes).await.map_err(|e| {
                            RcurlError::new(CurlCode::SendError, format!("telnet send failed: {e}"))
                        })?;
                        let _ = conn.stream.flush().await;
                        stats.size_upload += bytes.len() as u64;
                    }
                    Some(_) => {}
                    None => stdin_closed = true,
                }
            }
            read_res = conn.stream.read(&mut tmp) => {
                let n = match read_res {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) => {
                        return Err(RcurlError::new(CurlCode::RecvError, format!("telnet recv failed: {e}")))
                    }
                };
                buf.extend_from_slice(&tmp[..n]);

                let mut i = 0;
                let mut replies = Vec::new();
                let mut emit = Vec::new();
                while i < buf.len() {
                    if buf[i] != IAC {
                        emit.push(buf[i]);
                        i += 1;
                        continue;
                    }
                    if i + 1 >= buf.len() {
                        break;
                    }
                    let cmd = buf[i + 1];
                    match cmd {
                        IAC => {
                            emit.push(IAC);
                            i += 2;
                        }
                        WILL | WONT | DO | DONT => {
                            if i + 2 >= buf.len() {
                                break;
                            }
                            let opt = buf[i + 2];
                            match cmd {
                                DO => {
                                    if (opt == OPT_TTYPE && ttype.is_some())
                                        || (opt == OPT_XDISPLOC && xdisploc.is_some())
                                        || opt == OPT_SGA
                                    {
                                        replies.extend_from_slice(&[IAC, WILL, opt]);
                                    } else {
                                        replies.extend_from_slice(&[IAC, WONT, opt]);
                                    }
                                }
                                WILL => {
                                    if opt == OPT_ECHO || opt == OPT_SGA {
                                        replies.extend_from_slice(&[IAC, DO, opt]);
                                    } else {
                                        replies.extend_from_slice(&[IAC, DONT, opt]);
                                    }
                                }
                                _ => {}
                            }
                            i += 3;
                        }
                        SB => {
                            let Some(rel_end) = buf[i + 2..].windows(2).position(|w| w == [IAC, SE]) else {
                                break;
                            };
                            let sub_opt = buf.get(i + 2).copied().unwrap_or(0);
                            if sub_opt == OPT_TTYPE && let Some(t) = &ttype {
                                replies.extend_from_slice(&[IAC, SB, OPT_TTYPE, 0]);
                                replies.extend_from_slice(t.as_bytes());
                                replies.extend_from_slice(&[IAC, SE]);
                            } else if sub_opt == OPT_XDISPLOC && let Some(x) = &xdisploc {
                                replies.extend_from_slice(&[IAC, SB, OPT_XDISPLOC, 0]);
                                replies.extend_from_slice(x.as_bytes());
                                replies.extend_from_slice(&[IAC, SE]);
                            }
                            i += 2 + rel_end + 2;
                        }
                        _ => i += 2,
                    }
                }
                buf.drain(..i);
                if !emit.is_empty() {
                    stats.size_download += emit.len() as u64;
                    stats.size_delivered += emit.len() as u64;
                    if let Some(s) = sink.as_deref_mut() {
                        s.write_body(&emit, true)?;
                    } else {
                        out.extend_from_slice(&emit);
                    }
                }
                if !replies.is_empty() {
                    let _ = conn.stream.write_all(&replies).await;
                    let _ = conn.stream.flush().await;
                }
            }
        }
    }

    if let Some(s) = sink {
        s.finish(None, &stats.effective_url)?;
    }
    stats.time_total = start.elapsed();

    Ok(SimpleProtoResponse {
        status_code: 200,
        headers: Vec::new(),
        raw_headers: String::new(),
        body: out,
    })
}

/// Executes `rtsp://` and `rtsps://` requests per RFC 2326.
pub async fn execute_rtsp(
    url: &Url,
    cfg: &OperationConfig,
    upload_data: Option<&[u8]>,
    tracer: &Tracer,
    stats: &mut TransferStats,
) -> Result<SimpleProtoResponse> {
    let start = Instant::now();
    stats.scheme = url.scheme().to_ascii_uppercase();
    stats.effective_url = url.to_string();

    let is_receive = cfg.rtsp_request == Some(11);
    let method = match cfg.rtsp_request {
        Some(1) => "OPTIONS".to_string(),
        Some(2) => "DESCRIBE".to_string(),
        Some(3) => "ANNOUNCE".to_string(),
        Some(4) => "SETUP".to_string(),
        Some(5) => "PLAY".to_string(),
        Some(6) => "PAUSE".to_string(),
        Some(7) => "TEARDOWN".to_string(),
        Some(8) => "GET_PARAMETER".to_string(),
        Some(9) => "SET_PARAMETER".to_string(),
        Some(10) => "RECORD".to_string(),
        Some(11) => "RECEIVE".to_string(),
        Some(v) if v != 0 => {
            return Err(RcurlError::new(
                CurlCode::BadFunctionArgument,
                format!("unsupported RTSP request code {v}"),
            ));
        }
        _ => cfg
            .method
            .clone()
            .unwrap_or_else(|| if cfg.head_only { "DESCRIBE" } else { "OPTIONS" }.to_string()),
    };
    stats.method = method.clone();

    let mut conn = connect_for_url(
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
    stats.num_connects += 1;

    let body_bytes: Vec<u8> = if let Some(up) = upload_data {
        up.to_vec()
    } else if !cfg.data_parts.is_empty() {
        cfg.data_parts
            .iter()
            .map(|d| d.value.as_str())
            .collect::<Vec<_>>()
            .join("&")
            .into_bytes()
    } else {
        Vec::new()
    };

    let cseq = cfg.rtsp_client_cseq.unwrap_or(1);
    stats.rtsp_client_cseq = if is_receive { cseq } else { cseq.saturating_add(1) };
    stats.rtsp_server_cseq = cfg.rtsp_server_cseq.unwrap_or(0);
    stats.rtsp_session_id = cfg.rtsp_session_id.clone();

    if !is_receive {
        let target = cfg
            .request_target
            .as_deref()
            .or(cfg.rtsp_stream_uri.as_deref())
            .unwrap_or(url.as_str());
        crate::util::reject_crlf_nul(&method, "RTSP method")?;
        crate::util::reject_crlf_nul(target, "RTSP target")?;
        let mut req = format!("{method} {target} RTSP/1.0\r\nCSeq: {cseq}\r\n");
        if let Some(ua) = &cfg.user_agent {
            crate::util::reject_crlf_nul(ua, "RTSP User-Agent")?;
            req.push_str(&format!("User-Agent: {ua}\r\n"));
        } else {
            req.push_str(concat!("User-Agent: rcurl/", env!("CARGO_PKG_VERSION"), "\r\n"));
        }
        let has_hdr = |name: &str| {
            cfg.headers.iter().any(|h| {
                h.split_once(':')
                    .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case(name))
            })
        };
        if !has_hdr("session")
            && let Some(sid) = &cfg.rtsp_session_id
        {
            crate::util::reject_crlf_nul(sid, "RTSP Session")?;
            req.push_str(&format!("Session: {sid}\r\n"));
        }
        if !has_hdr("transport")
            && let Some(tr) = &cfg.rtsp_transport
        {
            crate::util::reject_crlf_nul(tr, "RTSP Transport")?;
            req.push_str(&format!("Transport: {tr}\r\n"));
        }
        if !body_bytes.is_empty() {
            req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
        }
        for h in &cfg.headers {
            crate::util::reject_crlf_nul(h, "RTSP header")?;
            if let Some((k, v)) = h.split_once(':') {
                req.push_str(&format!("{}: {}\r\n", k.trim(), v.trim()));
            }
        }
        req.push_str("\r\n");

        tracer.header_out(stats.xfer_id, stats.conn_id, &req);
        conn.stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| RcurlError::new(CurlCode::SendError, format!("RTSP write failed: {e}")))?;
        if !body_bytes.is_empty() {
            conn.stream
                .write_all(&body_bytes)
                .await
                .map_err(|e| RcurlError::new(CurlCode::SendError, format!("RTSP body failed: {e}")))?;
            stats.size_upload = body_bytes.len() as u64;
        }
        conn.stream
            .flush()
            .await
            .map_err(|e| RcurlError::new(CurlCode::SendError, format!("RTSP flush failed: {e}")))?;
    }

    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let has_interleave = cfg.callbacks.as_ref().is_some_and(|c| c.has_interleave());
    let mut interleave_bytes = 0u64;

    let hdr_end_opt: Option<usize> = loop {
        // Consume any leading `$ch<u16-len><payload>` interleaved RTP frames first
        while buf.starts_with(b"$") {
            while buf.len() < 4 {
                let n = read_rtsp_chunk(&mut conn.stream, &mut tmp, cfg.server_response_timeout).await?;
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            if buf.len() < 4 {
                break;
            }
            let ch = buf[1];
            let pkt_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
            while buf.len() < 4 + pkt_len {
                let n = read_rtsp_chunk(&mut conn.stream, &mut tmp, cfg.server_response_timeout).await?;
                if n == 0 {
                    return Err(RcurlError::new(
                        CurlCode::PartialFile,
                        "Truncated RTSP interleaved RTP frame",
                    ));
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            if let Some(cb) = &cfg.callbacks
                && cb.has_interleave()
            {
                cb.on_interleave(ch, &buf[4..4 + pkt_len])?;
            }
            interleave_bytes += (4 + pkt_len) as u64;
            buf.drain(..4 + pkt_len);
        }

        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break Some(pos + 4);
        }
        let n = read_rtsp_chunk(&mut conn.stream, &mut tmp, cfg.server_response_timeout).await?;
        if n == 0 {
            if is_receive && interleave_bytes > 0 && buf.is_empty() {
                break None;
            }
            return Err(RcurlError::new(CurlCode::GotNothing, "Empty RTSP reply"));
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 1024 * 1024 {
            return Err(RcurlError::new(
                CurlCode::TooLarge,
                "RTSP response headers exceeded 1 MiB limit",
            ));
        }
    };

    let Some(hdr_end) = hdr_end_opt else {
        stats.http_code = 200;
        stats.size_download = interleave_bytes;
        stats.size_delivered = interleave_bytes;
        stats.time_total = start.elapsed();
        return Ok(SimpleProtoResponse {
            status_code: 200,
            headers: Vec::new(),
            raw_headers: String::new(),
            body: Vec::new(),
        });
    };

    let raw_headers = String::from_utf8_lossy(&buf[..hdr_end]).to_string();
    tracer.header_in(stats.xfer_id, stats.conn_id, &raw_headers);
    let mut lines = raw_headers.lines();
    let status_line = lines.next().unwrap_or("").to_string();
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(200);

    let mut headers = Vec::new();
    let mut content_len: Option<usize> = None;
    let mut recv_cseq: Option<u32> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let name = k.trim().to_string();
            let value = v.trim().to_string();
            if name.eq_ignore_ascii_case("content-length") {
                content_len = value.parse().ok();
            } else if name.eq_ignore_ascii_case("cseq") {
                recv_cseq = value.parse().ok();
            } else if name.eq_ignore_ascii_case("session") {
                let sid = value.split(';').next().unwrap_or("").trim();
                if !sid.is_empty() {
                    stats.rtsp_session_id = Some(sid.to_string());
                }
            }
            headers.push(HeaderItem { name, value });
        }
    }
    if let Some(rc) = recv_cseq {
        stats.rtsp_cseq_recv = rc;
        if is_receive {
            stats.rtsp_server_cseq = rc.saturating_add(1);
        } else if rc != cseq {
            return Err(RcurlError::new(
                CurlCode::RtspCseqError,
                format!("RTSP CSeq mismatch: expected {cseq}, got {rc}"),
            ));
        }
    }

    let mut rem = buf[hdr_end..].to_vec();
    let mut body = Vec::new();
    if let Some(cl) = content_len {
        while rem.len() < cl {
            let n = read_rtsp_chunk(&mut conn.stream, &mut tmp, cfg.server_response_timeout).await?;
            if n == 0 {
                break;
            }
            rem.extend_from_slice(&tmp[..n]);
        }
        let take = rem.len().min(cl);
        body.extend_from_slice(&rem[..take]);
        rem.drain(..take);
    } else if !has_interleave && !rem.starts_with(b"$") {
        body.extend_from_slice(&rem);
        rem.clear();
    }

    if has_interleave {
        // Drain any `$ch<u16-len><payload>` interleaved RTP frames after response headers/body
        loop {
            while rem.starts_with(b"$") {
                while rem.len() < 4 {
                    let n = match tokio::time::timeout(
                        Duration::from_millis(200),
                        conn.stream.read(&mut tmp),
                    )
                    .await
                    {
                        Ok(Ok(n)) => n,
                        _ => 0,
                    };
                    if n == 0 {
                        break;
                    }
                    rem.extend_from_slice(&tmp[..n]);
                }
                if rem.len() < 4 {
                    break;
                }
                let ch = rem[1];
                let pkt_len = u16::from_be_bytes([rem[2], rem[3]]) as usize;
                while rem.len() < 4 + pkt_len {
                    let n = read_rtsp_chunk(&mut conn.stream, &mut tmp, cfg.server_response_timeout).await?;
                    if n == 0 {
                        return Err(RcurlError::new(
                            CurlCode::PartialFile,
                            "Truncated RTSP interleaved RTP frame",
                        ));
                    }
                    rem.extend_from_slice(&tmp[..n]);
                }
                if let Some(cb) = &cfg.callbacks {
                    cb.on_interleave(ch, &rem[4..4 + pkt_len])?;
                }
                interleave_bytes += (4 + pkt_len) as u64;
                rem.drain(..4 + pkt_len);
            }
            if !rem.is_empty() {
                break;
            }
            // Wait briefly for trailing interleaved RTP frames if server follows PLAY/RECEIVE with RTP
            let wait_dur = if is_receive {
                cfg.server_response_timeout.unwrap_or(Duration::from_millis(250))
            } else {
                Duration::from_millis(50)
            };
            match tokio::time::timeout(wait_dur, conn.stream.read(&mut tmp)).await {
                Ok(Ok(n)) if n > 0 => rem.extend_from_slice(&tmp[..n]),
                _ => break,
            }
        }
    }

    stats.http_code = status_code;
    stats.last_status_line = status_line;
    stats.size_header = raw_headers.len() as u64;
    stats.num_headers = headers.len() as u32;
    stats.size_download = body.len() as u64 + interleave_bytes;
    stats.size_delivered = body.len() as u64 + interleave_bytes;
    stats.time_total = start.elapsed();

    Ok(SimpleProtoResponse {
        status_code,
        headers,
        raw_headers,
        body,
    })
}

async fn read_rtsp_chunk(
    stream: &mut crate::net::BoxedStream,
    tmp: &mut [u8],
    timeout: Option<Duration>,
) -> Result<usize> {
    match timeout {
        Some(t) => tokio::time::timeout(t, stream.read(tmp))
            .await
            .map_err(|_| RcurlError::new(CurlCode::OperationTimedout, "RTSP server response timed out"))?
            .map_err(|e| RcurlError::new(CurlCode::RecvError, format!("RTSP recv failed: {e}"))),
        None => stream
            .read(tmp)
            .await
            .map_err(|e| RcurlError::new(CurlCode::RecvError, format!("RTSP recv failed: {e}"))),
    }
}

/// Executes `mqtt://` and `mqtts://` (MQTT v3.1.1) publish/subscribe transfers.
pub async fn execute_mqtt(
    url: &Url,
    cfg: &OperationConfig,
    upload_data: Option<&[u8]>,
    tracer: &Tracer,
    stats: &mut TransferStats,
) -> Result<SimpleProtoResponse> {
    execute_mqtt_with_sink(url, cfg, upload_data, None, tracer, stats).await
}

/// Executes `mqtt://` and `mqtts://`, streaming subscribed `PUBLISH` messages directly to `sink`.
pub async fn execute_mqtt_with_sink(
    url: &Url,
    cfg: &OperationConfig,
    upload_data: Option<&[u8]>,
    mut sink: Option<&mut dyn ResponseSink>,
    tracer: &Tracer,
    stats: &mut TransferStats,
) -> Result<SimpleProtoResponse> {
    let start = Instant::now();
    stats.scheme = url.scheme().to_ascii_uppercase();
    stats.effective_url = url.to_string();

    let topic = percent_encoding::percent_decode_str(url.path().trim_start_matches('/'))
        .decode_utf8_lossy()
        .to_string();
    if topic.is_empty() {
        return Err(RcurlError::new(
            CurlCode::UrlMalformat,
            "MQTT URL missing topic path",
        ));
    }

    let pub_payload: Option<Vec<u8>> = if let Some(up) = upload_data {
        Some(up.to_vec())
    } else if !cfg.data_parts.is_empty() {
        let s = cfg
            .data_parts
            .iter()
            .map(|d| d.value.as_str())
            .collect::<Vec<_>>()
            .join("&");
        Some(s.into_bytes())
    } else {
        None
    };

    stats.method = if pub_payload.is_some() { "PUBLISH" } else { "SUBSCRIBE" }.to_string();

    let mut conn = connect_for_url(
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
    stats.num_connects += 1;

    let creds = cfg
        .userpwd
        .as_deref()
        .map(crate::auth::parse_userpwd)
        .or_else(|| {
            (!url.username().is_empty()).then(|| crate::auth::Credentials {
                username: url.username().to_string(),
                password: url.password().unwrap_or("").to_string(),
            })
        });

    let connect_pkt = build_mqtt_connect(creds.as_ref());
    conn.stream
        .write_all(&connect_pkt)
        .await
        .map_err(|e| RcurlError::new(CurlCode::SendError, format!("MQTT CONNECT error: {e}")))?;
    conn.stream
        .flush()
        .await
        .map_err(|e| RcurlError::new(CurlCode::SendError, format!("MQTT flush error: {e}")))?;

    let (pkt_type, connack) = read_mqtt_packet(&mut conn.stream).await?;
    if pkt_type != 0x20 || connack.len() < 2 || connack[1] != 0 {
        return Err(RcurlError::new(
            CurlCode::LoginDenied,
            format!("MQTT CONNACK rejected (type=0x{pkt_type:02x})"),
        ));
    }

    if let Some(s) = sink.as_deref_mut() {
        s.on_final_headers(200, "", &[], &stats.effective_url, stats)?;
    }

    let mut out = Vec::new();
    if let Some(payload) = pub_payload {
        let pub_pkt = build_mqtt_publish(&topic, &payload);
        conn.stream
            .write_all(&pub_pkt)
            .await
            .map_err(|e| RcurlError::new(CurlCode::SendError, format!("MQTT PUBLISH error: {e}")))?;
        stats.size_upload = payload.len() as u64;
        let _ = conn.stream.write_all(&[0xE0, 0x00]).await; // DISCONNECT
        let _ = conn.stream.flush().await;
    } else {
        let sub_pkt = build_mqtt_subscribe(1, &topic);
        conn.stream
            .write_all(&sub_pkt)
            .await
            .map_err(|e| RcurlError::new(CurlCode::SendError, format!("MQTT SUBSCRIBE error: {e}")))?;
        let _ = conn.stream.flush().await;

        let deadline = cfg.max_time.map(|d| tokio::time::Instant::now() + d);
        let ctrl_c = tokio::signal::ctrl_c();
        tokio::pin!(ctrl_c);
        loop {
            let sleep_fut = async {
                if let Some(dl) = deadline {
                    tokio::time::sleep_until(dl).await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! {
                _ = &mut ctrl_c => break,
                _ = sleep_fut => break,
                pkt_res = read_mqtt_packet(&mut conn.stream) => {
                    match pkt_res {
                        Ok((ptype, payload)) => {
                            match ptype & 0xF0 {
                                0x90 => {} // SUBACK
                                0x30 => {
                                    stats.size_download += payload.len() as u64;
                                    stats.size_delivered += payload.len() as u64;
                                    if let Some(s) = sink.as_deref_mut() {
                                        s.write_body(&payload, true)?;
                                    } else {
                                        out.extend_from_slice(&payload);
                                    }
                                }
                                0xE0 => break, // DISCONNECT
                                _ => {}
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        }
        let _ = conn.stream.write_all(&[0xE0, 0x00]).await;
    }

    if let Some(s) = sink {
        s.finish(None, &stats.effective_url)?;
    }
    stats.time_total = start.elapsed();

    Ok(SimpleProtoResponse {
        status_code: 200,
        headers: Vec::new(),
        raw_headers: String::new(),
        body: out,
    })
}

fn push_mqtt_str(buf: &mut Vec<u8>, s: &str) {
    let len = s.len() as u16;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn push_mqtt_varlen(buf: &mut Vec<u8>, mut len: usize) {
    loop {
        let mut byte = (len % 128) as u8;
        len /= 128;
        if len > 0 {
            byte |= 0x80;
        }
        buf.push(byte);
        if len == 0 {
            break;
        }
    }
}

fn build_mqtt_connect(creds: Option<&crate::auth::Credentials>) -> Vec<u8> {
    let mut vh_payload = Vec::new();
    push_mqtt_str(&mut vh_payload, "MQTT");
    vh_payload.push(4); // Protocol level 3.1.1
    let mut flags = 0x02u8; // CleanSession
    if let Some(c) = creds {
        flags |= 0x80;
        if !c.password.is_empty() {
            flags |= 0x40;
        }
    }
    vh_payload.push(flags);
    vh_payload.extend_from_slice(&60u16.to_be_bytes()); // KeepAlive
    push_mqtt_str(&mut vh_payload, "rcurl0123abcd");
    if let Some(c) = creds {
        push_mqtt_str(&mut vh_payload, &c.username);
        if !c.password.is_empty() {
            push_mqtt_str(&mut vh_payload, &c.password);
        }
    }
    let mut pkt = vec![0x10];
    push_mqtt_varlen(&mut pkt, vh_payload.len());
    pkt.extend_from_slice(&vh_payload);
    pkt
}

fn build_mqtt_publish(topic: &str, payload: &[u8]) -> Vec<u8> {
    let mut inner = Vec::with_capacity(2 + topic.len() + payload.len());
    push_mqtt_str(&mut inner, topic);
    inner.extend_from_slice(payload);
    let mut pkt = vec![0x30];
    push_mqtt_varlen(&mut pkt, inner.len());
    pkt.extend_from_slice(&inner);
    pkt
}

fn build_mqtt_subscribe(packet_id: u16, topic: &str) -> Vec<u8> {
    let mut inner = Vec::with_capacity(5 + topic.len());
    inner.extend_from_slice(&packet_id.to_be_bytes());
    push_mqtt_str(&mut inner, topic);
    inner.push(0); // QoS 0
    let mut pkt = vec![0x82];
    push_mqtt_varlen(&mut pkt, inner.len());
    pkt.extend_from_slice(&inner);
    pkt
}

async fn read_mqtt_packet(stream: &mut (impl AsyncReadExt + Unpin)) -> Result<(u8, Vec<u8>)> {
    let mut first = [0u8; 1];
    stream
        .read_exact(&mut first)
        .await
        .map_err(|e| RcurlError::new(CurlCode::RecvError, format!("MQTT read failed: {e}")))?;
    let mut multiplier = 1usize;
    let mut rem_len = 0usize;
    for _ in 0..4 {
        let mut b = [0u8; 1];
        stream
            .read_exact(&mut b)
            .await
            .map_err(|e| RcurlError::new(CurlCode::RecvError, format!("MQTT len read failed: {e}")))?;
        rem_len += ((b[0] & 0x7F) as usize) * multiplier;
        if (b[0] & 0x80) == 0 {
            break;
        }
        multiplier *= 128;
    }
    let mut payload = vec![0u8; rem_len];
    if rem_len > 0 {
        stream
            .read_exact(&mut payload)
            .await
            .map_err(|e| RcurlError::new(CurlCode::RecvError, format!("MQTT payload read failed: {e}")))?;
    }
    Ok((first[0], payload))
}

/// Utility helper for `file://` or other callers reading upload bytes.
pub fn read_stdin_all() -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    std::io::stdin()
        .read_to_end(&mut buf)
        .map_err(|e| RcurlError::new(CurlCode::ReadError, format!("stdin read failed: {e}")))?;
    Ok(buf)
}
