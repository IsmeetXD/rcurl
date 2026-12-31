use crate::cookie::parse_http_date;
use crate::dns::resolve_via_custom_dns;
use crate::error::{CurlCode, RcurlError, Result};
use crate::http_client::{BodyPayload, HttpResponse};
use crate::http_pool::StreamBodyConsumer;
use crate::net::{apply_connect_to, resolve_host_addrs_ex, shuffle_addrs_if_needed};
use crate::progress::ProgressReporter;
use crate::tls::{TlsCapture, build_client_config};
use crate::trace::Tracer;
use crate::types::{HeaderItem, OperationConfig, TlsConfig, TlsVersionPref, TransferStats};
use bytes::{Buf, Bytes};
use futures_util::future;
use http::header::{HeaderName, HeaderValue};
use http::{Method, Request};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use url::Url;

pub struct Http3Conn {
    conn: quinn::Connection,
    overall_start: Instant,
    target_addr: SocketAddr,
    local_addr: SocketAddr,
    t_namelookup: Duration,
    t_appconnect: Duration,
    tls_capture: Arc<Mutex<TlsCapture>>,
}

/// Validates HTTP/3 eligibility and completes the QUIC + TLS 1.3 handshake.
pub async fn connect_http3(
    url: &Url,
    cfg: &OperationConfig,
    tracer: &Tracer,
    xfer_id: u64,
    conn_id: u64,
) -> Result<Http3Conn> {
    if cfg.unix_socket.is_some() || cfg.abstract_unix_socket.is_some() {
        return Err(RcurlError::new(
            CurlCode::QuicConnectError,
            "HTTP/3 cannot be used over UNIX domain sockets",
        ));
    }
    if !url.scheme().eq_ignore_ascii_case("https") {
        return Err(RcurlError::new(
            CurlCode::UrlMalformat,
            "HTTP/3 requested for non-HTTPS URL",
        ));
    }

    let orig_host = url
        .host_str()
        .ok_or_else(|| RcurlError::new(CurlCode::UrlMalformat, "URL missing host"))?
        .trim_matches(['[', ']'])
        .to_string();
    let orig_port = url.port().unwrap_or(443);
    let (connect_host, connect_port) = apply_connect_to(&orig_host, orig_port, &cfg.connect_to);

    let overall_start = Instant::now();
    let addrs = if let Some(custom) =
        resolve_via_custom_dns(&connect_host, connect_port, cfg, tracer, false).await?
    {
        let mut a = custom;
        shuffle_addrs_if_needed(&mut a, cfg.dns_shuffle_addresses);
        a
    } else {
        resolve_host_addrs_ex(
            &connect_host,
            connect_port,
            cfg.ip_version,
            &cfg.resolve,
            false,
            cfg.dns_cache_timeout,
            cfg.dns_shuffle_addresses,
        )
        .await?
    };
    let t_namelookup = overall_start.elapsed();
    let eff_tls = cfg.effective_tls();
    let (endpoint, conn, target_addr, tls_capture) = connect_quic_addrs(
        &addrs,
        &orig_host,
        &eff_tls,
        cfg.connect_timeout,
        tracer,
        xfer_id,
        conn_id,
        false,
    )
    .await?;
    let t_appconnect = overall_start.elapsed();
    let local_addr = endpoint.local_addr().unwrap_or(target_addr);

    Ok(Http3Conn {
        conn,
        overall_start,
        target_addr,
        local_addr,
        t_namelookup,
        t_appconnect,
        tls_capture,
    })
}

/// Connects to the first reachable QUIC/HTTP/3 address using TLS 1.3 and `h3` ALPN.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn connect_quic_addrs(
    addrs: &[SocketAddr],
    sni_host: &str,
    base_tls: &TlsConfig,
    connect_timeout: Duration,
    tracer: &Tracer,
    xfer_id: u64,
    conn_id: u64,
    is_proxy: bool,
) -> Result<(
    quinn::Endpoint,
    quinn::Connection,
    SocketAddr,
    Arc<Mutex<TlsCapture>>,
)> {
    let mut h3_tls = base_tls.clone();
    h3_tls.min_version = TlsVersionPref::Tls13;
    h3_tls.max_version = TlsVersionPref::Tls13;
    let tls_capture = Arc::new(Mutex::new(TlsCapture::default()));
    let tls_cfg = build_client_config(&h3_tls, vec![b"h3".to_vec()], tls_capture.clone())?;
    let quic_cfg = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg).map_err(|e| {
        RcurlError::new(
            CurlCode::QuicConnectError,
            format!("QUIC TLS config error: {e}"),
        )
    })?;
    let client_cfg = quinn::ClientConfig::new(Arc::new(quic_cfg));

    let mut last_err: Option<RcurlError> = None;
    for &target_addr in addrs {
        if let Ok(mut g) = tls_capture.lock() {
            *g = TlsCapture::default();
        }
        tracer.info(
            xfer_id,
            conn_id,
            &format!(
                "Trying HTTP/3 (QUIC){} {target_addr}...",
                if is_proxy { " proxy" } else { "" }
            ),
        );

        let bind_addr = if target_addr.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let mut endpoint = match quinn::Endpoint::client(bind_addr) {
            Ok(ep) => ep,
            Err(e) => {
                last_err = Some(RcurlError::new(
                    if is_proxy { CurlCode::Proxy } else { CurlCode::CouldntConnect },
                    format!("QUIC UDP bind failed: {e}"),
                ));
                continue;
            }
        };
        endpoint.set_default_client_config(client_cfg.clone());

        let connecting = match endpoint.connect(target_addr, sni_host) {
            Ok(c) => c,
            Err(e) => {
                last_err = Some(RcurlError::new(
                    if is_proxy { CurlCode::Proxy } else { CurlCode::CouldntConnect },
                    format!("QUIC connect error: {e}"),
                ));
                continue;
            }
        };

        match tokio::time::timeout(connect_timeout, connecting).await {
            Ok(Ok(conn)) => return Ok((endpoint, conn, target_addr, tls_capture)),
            Ok(Err(e)) => {
                let (pin_failed, ocsp_failed, issuer_failed) = tls_capture
                    .lock()
                    .map(|g| (g.pin_failed, g.ocsp_failed, g.issuer_failed))
                    .unwrap_or((false, false, false));
                if pin_failed {
                    return Err(RcurlError::new(
                        CurlCode::SslPinnedPubKeyNotMatch,
                        format!("QUIC TLS error: {e}"),
                    ));
                }
                if ocsp_failed {
                    return Err(RcurlError::new(
                        CurlCode::SslInvalidCertStatus,
                        format!("QUIC TLS error: {e}"),
                    ));
                }
                if issuer_failed {
                    return Err(RcurlError::new(
                        CurlCode::SslIssuerError,
                        format!("QUIC TLS error: {e}"),
                    ));
                }
                if e.to_string().contains("certificate") || e.to_string().contains("UnknownIssuer") {
                    return Err(RcurlError::new(
                        if is_proxy { CurlCode::Proxy } else { CurlCode::PeerFailedVerification },
                        format!("QUIC certificate error: {e}"),
                    ));
                }
                last_err = Some(RcurlError::new(
                    if is_proxy { CurlCode::Proxy } else { CurlCode::QuicConnectError },
                    format!("QUIC connect failed: {e}"),
                ));
            }
            Err(_) => {
                last_err = Some(RcurlError::new(
                    CurlCode::OperationTimedout,
                    "QUIC handshake timed out",
                ));
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        RcurlError::new(
            if is_proxy { CurlCode::Proxy } else { CurlCode::QuicConnectError },
            "QUIC connect failed",
        )
    }))
}

/// Sends an HTTP/3 request over an established QUIC connection, optionally streaming body chunks.
#[allow(clippy::too_many_arguments)]
pub async fn send_http3_with_sink<'a, 'obj: 'a>(
    h3: Http3Conn,
    url: &Url,
    method: &str,
    headers: &[(String, String)],
    body: &BodyPayload,
    cfg: &OperationConfig,
    tracer: &Tracer,
    progress: &mut ProgressReporter,
    stats: &mut TransferStats,
    on_headers: impl FnOnce(u16, &str, &str, &[HeaderItem], &mut TransferStats) -> Result<Option<StreamBodyConsumer<'a, 'obj>>>,
) -> Result<(HttpResponse, u64)> {
    let mut consumer_opt: Option<StreamBodyConsumer<'a, 'obj>> = None;
    let Http3Conn {
        conn,
        overall_start,
        target_addr,
        local_addr,
        t_namelookup,
        t_appconnect,
        tls_capture,
    } = h3;

    stats.scheme = "HTTPS".to_string();
    stats.effective_url = url.to_string();
    stats.method = method.to_string();
    stats.remote_ip = Some(target_addr.ip().to_string());
    stats.remote_port = Some(target_addr.port());
    stats.local_ip = Some(local_addr.ip().to_string());
    stats.local_port = Some(local_addr.port());
    stats.time_namelookup = t_namelookup;
    stats.time_connect = t_appconnect;
    stats.time_appconnect = t_appconnect;
    stats.time_pretransfer = t_appconnect;
    stats.num_connects += 1;
    stats.http_version = "3".to_string();

    if let Ok(g) = tls_capture.lock() {
        stats.ssl_verify_result = g.verify_result;
        stats.certs = g.certs.clone();
    }

    let quic_conn = h3_quinn::Connection::new(conn.clone());
    let (mut driver, mut send_request) = h3::client::new(quic_conn)
        .await
        .map_err(|e| RcurlError::new(CurlCode::Http3, format!("HTTP/3 init failed: {e}")))?;

    let driver_task = tokio::spawn(async move {
        let _ = future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let req_method = Method::from_bytes(method.as_bytes()).map_err(|_| {
        RcurlError::new(CurlCode::BadFunctionArgument, format!("invalid HTTP method '{method}'"))
    })?;
    let mut builder = Request::builder().method(req_method).uri(url.as_str());
    let mut req_log = format!("{method} {} HTTP/3\r\n", url.path());
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("host")
            || k.eq_ignore_ascii_case("connection")
            || k.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        req_log.push_str(&format!("{k}: {v}\r\n"));
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            builder = builder.header(hn, hv);
        }
    }
    req_log.push_str("\r\n");
    tracer.header_out(stats.xfer_id, stats.conn_id, &req_log);
    stats.size_request = req_log.len() as u64;

    let req = builder
        .body(())
        .map_err(|e| RcurlError::new(CurlCode::FailedInit, format!("HTTP/3 request build error: {e}")))?;

    let mut stream = send_request
        .send_request(req)
        .await
        .map_err(|e| RcurlError::new(CurlCode::Http3, format!("HTTP/3 send_request failed: {e}")))?;

    if !body.is_empty() {
        progress.set_totals(None, Some(body.len()));
        let send_limit = cfg.max_send_speed.or(cfg.limit_rate);
        let chunk_cap = match send_limit {
            Some(bps) if bps > 0 => (bps / 10).clamp(1024, 65536) as usize,
            _ => 65536usize,
        };
        let upload_start = Instant::now();
        match body {
            BodyPayload::Bytes(b) => {
                for chunk in b.chunks(chunk_cap) {
                    cfg.pause.wait_send_unpaused().await;
                    stream
                        .send_data(Bytes::copy_from_slice(chunk))
                        .await
                        .map_err(|e| {
                            RcurlError::new(CurlCode::Http3, format!("HTTP/3 send_data failed: {e}"))
                        })?;
                    tracer.data_out(stats.xfer_id, stats.conn_id, chunk);
                    stats.size_upload += chunk.len() as u64;
                    stats.size_request += chunk.len() as u64;
                    progress.update(0, stats.size_upload, cfg.no_buffer);
                    pace_h3_upload(send_limit, upload_start, stats.size_upload).await;
                }
            }
            BodyPayload::File { path, .. } => {
                let mut file = tokio::fs::File::open(path).await.map_err(|e| {
                    RcurlError::new(
                        CurlCode::ReadError,
                        format!("failed opening upload file {}: {e}", path.display()),
                    )
                })?;
                let mut buf = vec![0u8; chunk_cap];
                loop {
                    cfg.pause.wait_send_unpaused().await;
                    let n = file.read(&mut buf).await.map_err(|e| {
                        RcurlError::new(
                            CurlCode::ReadError,
                            format!("failed reading upload file {}: {e}", path.display()),
                        )
                    })?;
                    if n == 0 {
                        break;
                    }
                    stream
                        .send_data(Bytes::copy_from_slice(&buf[..n]))
                        .await
                        .map_err(|e| {
                            RcurlError::new(CurlCode::Http3, format!("HTTP/3 send_data failed: {e}"))
                        })?;
                    tracer.data_out(stats.xfer_id, stats.conn_id, &buf[..n]);
                    stats.size_upload += n as u64;
                    stats.size_request += n as u64;
                    progress.update(0, stats.size_upload, cfg.no_buffer);
                    pace_h3_upload(send_limit, upload_start, stats.size_upload).await;
                }
            }
            BodyPayload::Callback { .. } => {
                if let Some(cb) = &cfg.callbacks {
                    let mut buf = vec![0u8; chunk_cap.min(16384)];
                    loop {
                        cfg.pause.wait_send_unpaused().await;
                        match cb.on_read(&mut buf)? {
                            crate::types::ReadCbResult::Bytes(0) => break,
                            crate::types::ReadCbResult::Bytes(n) => {
                                stream
                                    .send_data(Bytes::copy_from_slice(&buf[..n]))
                                    .await
                                    .map_err(|e| {
                                        RcurlError::new(CurlCode::Http3, format!("HTTP/3 send_data failed: {e}"))
                                    })?;
                                tracer.data_out(stats.xfer_id, stats.conn_id, &buf[..n]);
                                stats.size_upload += n as u64;
                                stats.size_request += n as u64;
                                progress.update(0, stats.size_upload, cfg.no_buffer);
                                pace_h3_upload(send_limit, upload_start, stats.size_upload).await;
                            }
                            crate::types::ReadCbResult::Pause => cfg.pause.pause_send(true),
                            crate::types::ReadCbResult::Abort => {
                                return Err(RcurlError::from_code(CurlCode::AbortedByCallback));
                            }
                        }
                    }
                }
            }
        }
    }
    stream
        .finish()
        .await
        .map_err(|e| RcurlError::new(CurlCode::Http3, format!("HTTP/3 finish failed: {e}")))?;
    stats.time_posttransfer = overall_start.elapsed();

    let resp = stream
        .recv_response()
        .await
        .map_err(|e| RcurlError::new(CurlCode::Http3, format!("HTTP/3 recv_response failed: {e}")))?;
    stats.time_starttransfer = overall_start.elapsed();

    let status_code = resp.status().as_u16();
    stats.http_code = status_code;
    let status_line = format!(
        "HTTP/3 {} {}",
        status_code,
        resp.status().canonical_reason().unwrap_or("")
    )
    .trim_end()
    .to_string();

    let mut resp_headers = Vec::new();
    let mut raw_headers = format!("{status_line}\r\n");
    let mut last_modified_secs = None;
    for (k, v) in resp.headers() {
        let name = k.as_str().to_string();
        let value = String::from_utf8_lossy(v.as_bytes()).to_string();
        if name.eq_ignore_ascii_case("last-modified") {
            last_modified_secs = parse_http_date(&value);
        }
        raw_headers.push_str(&format!("{name}: {value}\r\n"));
        resp_headers.push(HeaderItem { name, value });
    }
    raw_headers.push_str("\r\n");
    stats.size_header += raw_headers.len() as u64;
    tracer.header_in(stats.xfer_id, stats.conn_id, &raw_headers);

    if let Some(c) = on_headers(status_code, &status_line, &raw_headers, &resp_headers, stats)? {
        consumer_opt = Some(c);
    }

    let mut wire_total = 0u64;
    let mut fallback_buf = Vec::new();
    while let Some(mut chunk) = stream
        .recv_data()
        .await
        .map_err(|e| RcurlError::new(CurlCode::Http3, format!("HTTP/3 recv_data failed: {e}")))?
    {
        while chunk.has_remaining() {
            let slice = chunk.chunk();
            wire_total += slice.len() as u64;
            if let Some(max) = cfg.max_filesize
                && wire_total > max
            {
                return Err(RcurlError::from_code(CurlCode::FilesizeExceeded));
            }
            tracer.data_in(stats.xfer_id, stats.conn_id, slice);
            if let Some(c) = consumer_opt.as_mut() {
                loop {
                    cfg.pause.wait_recv_unpaused().await;
                    match c.push(slice) {
                        Ok(()) => break,
                        Err(e) if e.code == CurlCode::Again => continue,
                        Err(e) => return Err(e),
                    }
                }
            } else {
                fallback_buf.extend_from_slice(slice);
            }
            let n = slice.len();
            chunk.advance(n);
        }
        progress.update(wire_total, stats.size_upload, cfg.no_buffer);
    }
    stats.size_download = wire_total;

    let (body_out, delivered) = if let Some(c) = consumer_opt {
        c.finish()?
    } else {
        let len = fallback_buf.len() as u64;
        (fallback_buf, len)
    };
    stats.size_delivered = delivered;

    drop(send_request);
    conn.close(0u32.into(), b"done");
    let _ = tokio::time::timeout(Duration::from_millis(200), driver_task).await;

    Ok((
        HttpResponse {
            status_code,
            status_line,
            headers: resp_headers,
            raw_headers,
            body: body_out,
            last_modified_secs,
        },
        delivered,
    ))
}

/// Executes a single HTTPS request over HTTP/3 (QUIC via `quinn` + `h3`).
#[allow(clippy::too_many_arguments)]
pub async fn execute_http3_request(
    url: &Url,
    method: &str,
    headers: &[(String, String)],
    body: &[u8],
    cfg: &OperationConfig,
    tracer: &Tracer,
    progress: &mut ProgressReporter,
    stats: &mut TransferStats,
) -> Result<HttpResponse> {
    let h3 = connect_http3(url, cfg, tracer, stats.xfer_id, stats.conn_id).await?;
    let payload = BodyPayload::Bytes(body.to_vec());
    let (resp, _) = send_http3_with_sink(
        h3,
        url,
        method,
        headers,
        &payload,
        cfg,
        tracer,
        progress,
        stats,
        |_, _, _, hdrs, _| {
            Ok(Some(StreamBodyConsumer::new(
                None,
                true,
                false,
                hdrs,
                false,
                cfg.no_buffer,
            )?))
        },
    )
    .await?;
    Ok(resp)
}

async fn pace_h3_upload(limit_bps: Option<u64>, start: Instant, uploaded: u64) {
    if let Some(bps) = limit_bps
        && bps > 0
    {
        let expected = std::time::Duration::from_secs_f64(uploaded as f64 / bps as f64);
        if let Some(wait) = expected.checked_sub(start.elapsed())
            && wait > std::time::Duration::from_millis(1)
        {
            tokio::time::sleep(wait).await;
        }
    }
}
