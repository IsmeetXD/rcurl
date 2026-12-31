use crate::auth::{basic_auth_header, lookup_netrc, parse_userpwd};
use crate::cookie::CookieJar;
use crate::error::{CurlCode, RcurlError, Result};
use crate::http_pool::ResponseSink;
use crate::net::connect_for_url;
use crate::trace::Tracer;
use crate::types::{HeaderItem, OperationConfig, TransferStats};
use futures_util::{SinkExt, StreamExt};
use std::io::Read;
use std::time::Instant;
use tokio_tungstenite::client_async;
use tungstenite::Message;
use tungstenite::handshake::client::Request;
use url::Url;

pub struct WsResponse {
    pub status_code: u16,
    pub headers: Vec<HeaderItem>,
    pub raw_headers: String,
    pub body: Vec<u8>,
}

/// Opens an authenticated WebSocket connection and returns the stream and handshake metadata.
pub async fn connect_websocket(
    url: &Url,
    cfg: &OperationConfig,
    cookies: &CookieJar,
    tracer: &Tracer,
    stats: &mut TransferStats,
) -> Result<(
    tokio_tungstenite::WebSocketStream<crate::net::BoxedStream>,
    u16,
    Vec<HeaderItem>,
    String,
)> {
    let start = Instant::now();
    stats.scheme = url.scheme().to_ascii_uppercase();
    stats.effective_url = url.to_string();
    stats.method = "GET".to_string();

    let conn = connect_for_url(
        url,
        cfg,
        vec![b"http/1.1".to_vec()],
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
    stats.time_namelookup = conn.time_namelookup;
    stats.time_connect = conn.time_connect;
    stats.time_appconnect = conn.time_appconnect;
    stats.num_connects += 1;

    if let Ok(g) = conn.tls_capture.lock() {
        stats.ssl_verify_result = g.verify_result;
        stats.certs = g.certs.clone();
    }

    let host = url.host_str().unwrap_or("localhost");
    let host_hdr = match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    };

    let ws_ua = cfg
        .user_agent
        .as_deref()
        .unwrap_or(concat!("rcurl/", env!("CARGO_PKG_VERSION")));
    crate::util::reject_crlf_nul(ws_ua, "WebSocket User-Agent")?;

    let mut builder = Request::builder()
        .method("GET")
        .uri(url.as_str())
        .header("Host", host_hdr)
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", tungstenite::handshake::client::generate_key())
        .header("User-Agent", ws_ua);

    if let Some(cookie_hdr) = cookies.cookie_header_for(url) {
        builder = builder.header("Cookie", cookie_hdr);
    }
    if let Some(token) = &cfg.oauth2_bearer {
        crate::util::reject_crlf_nul(token, "WebSocket bearer token")?;
        builder = builder.header("Authorization", format!("Bearer {token}"));
    } else if let Some(creds) = resolve_ws_creds(url, cfg)? {
        builder = builder.header("Authorization", basic_auth_header(&creds));
    }

    for h in &cfg.headers {
        crate::util::reject_crlf_nul(h, "WebSocket header")?;
        if let Some((k, v)) = h.split_once(':') {
            builder = builder.header(k.trim(), v.trim());
        }
    }

    let request = builder
        .body(())
        .map_err(|e| RcurlError::new(CurlCode::UrlMalformat, format!("WS request error: {e}")))?;

    let (ws, resp) = client_async(request, conn.stream).await.map_err(|e| {
        RcurlError::new(
            CurlCode::WeirdServerReply,
            format!("WebSocket handshake failed: {e}"),
        )
    })?;

    let status_code = resp.status().as_u16();
    stats.http_code = status_code;
    stats.http_version = "1.1".to_string();
    stats.time_pretransfer = start.elapsed();
    stats.time_starttransfer = start.elapsed();

    let mut raw_headers = format!(
        "HTTP/1.1 {} {}\r\n",
        status_code,
        resp.status().canonical_reason().unwrap_or("")
    );
    let mut headers = Vec::new();
    for (k, v) in resp.headers() {
        let val = v.to_str().unwrap_or("");
        raw_headers.push_str(&format!("{}: {}\r\n", k.as_str(), val));
        headers.push(HeaderItem {
            name: k.as_str().to_string(),
            value: val.to_string(),
        });
    }
    raw_headers.push_str("\r\n");
    tracer.header_in(stats.xfer_id, stats.conn_id, &raw_headers);
    stats.size_header = raw_headers.len() as u64;
    stats.num_headers = headers.len() as u32;

    Ok((ws, status_code, headers, raw_headers))
}

pub async fn execute_websocket(
    url: &Url,
    cfg: &OperationConfig,
    cookies: &CookieJar,
    tracer: &Tracer,
    stats: &mut TransferStats,
) -> Result<WsResponse> {
    execute_websocket_with_sink(url, cfg, cookies, None, false, tracer, stats).await
}

pub async fn execute_websocket_with_sink(
    url: &Url,
    cfg: &OperationConfig,
    cookies: &CookieJar,
    mut sink: Option<&mut dyn ResponseSink>,
    interactive_stdin: bool,
    tracer: &Tracer,
    stats: &mut TransferStats,
) -> Result<WsResponse> {
    let start = Instant::now();
    let (mut ws, status_code, headers, raw_headers) =
        connect_websocket(url, cfg, cookies, tracer, stats).await?;

    if let Some(s) = sink.as_deref_mut() {
        s.on_final_headers(status_code, &raw_headers, &headers, &stats.effective_url, stats)?;
    }

    let one_shot_payload = collect_ws_send_payload(cfg)?;
    let has_one_shot = one_shot_payload.is_some();
    if let Some(payload) = one_shot_payload {
        let text = String::from_utf8(payload);
        let msg = match text {
            Ok(s) => {
                stats.size_upload = s.len() as u64;
                Message::Text(s.into())
            }
            Err(e) => {
                let bytes = e.into_bytes();
                stats.size_upload = bytes.len() as u64;
                Message::Binary(bytes.into())
            }
        };
        ws.send(msg)
            .await
            .map_err(|e| RcurlError::new(CurlCode::SendError, format!("WS send error: {e}")))?;
    }

    let mut stdin_rx = if interactive_stdin && !has_one_shot {
        Some(spawn_stdin_reader())
    } else {
        None
    };
    let mut stdin_closed = stdin_rx.is_none();

    let mut received = Vec::new();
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
            _ = &mut ctrl_c => {
                let _ = ws.close(None).await;
                break;
            }
            _ = sleep_fut => {
                let _ = ws.close(None).await;
                break;
            }
            in_opt = async {
                match stdin_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            }, if !stdin_closed => {
                match in_opt {
                    Some(bytes) if !bytes.is_empty() => {
                        let msg = match String::from_utf8(bytes) {
                            Ok(s) => {
                                stats.size_upload += s.len() as u64;
                                Message::Text(s.into())
                            }
                            Err(e) => {
                                let b = e.into_bytes();
                                stats.size_upload += b.len() as u64;
                                Message::Binary(b.into())
                            }
                        };
                        ws.send(msg)
                            .await
                            .map_err(|e| RcurlError::new(CurlCode::SendError, format!("WS send error: {e}")))?;
                    }
                    Some(_) => {}
                    None => {
                        stdin_closed = true;
                    }
                }
            }
            frame_res = ws.next() => {
                match frame_res {
                    Some(Ok(msg)) => match msg {
                        Message::Text(t) => {
                            let b = t.as_bytes();
                            stats.size_download += b.len() as u64;
                            stats.size_delivered += b.len() as u64;
                            if let Some(s) = sink.as_deref_mut() {
                                s.write_body(b, true)?;
                            } else {
                                received.extend_from_slice(b);
                            }
                            if cfg.ws_send.is_some() || !cfg.data_parts.is_empty() {
                                let _ = ws.close(None).await;
                                break;
                            }
                        }
                        Message::Binary(b) => {
                            stats.size_download += b.len() as u64;
                            stats.size_delivered += b.len() as u64;
                            if let Some(s) = sink.as_deref_mut() {
                                s.write_body(&b, true)?;
                            } else {
                                received.extend_from_slice(&b);
                            }
                            if cfg.ws_send.is_some() || !cfg.data_parts.is_empty() {
                                let _ = ws.close(None).await;
                                break;
                            }
                        }
                        Message::Ping(p) => {
                            let _ = ws.send(Message::Pong(p)).await;
                        }
                        Message::Pong(_) => {}
                        Message::Close(_) => break,
                        Message::Frame(_) => {}
                    },
                    Some(Err(e)) => {
                        return Err(RcurlError::new(CurlCode::RecvError, format!("WS recv error: {e}")));
                    }
                    None => break,
                }
            }
        }
    }

    if let Some(s) = sink {
        s.finish(None, &stats.effective_url)?;
    }
    stats.time_total = start.elapsed();

    Ok(WsResponse {
        status_code,
        headers,
        raw_headers,
        body: received,
    })
}

pub(crate) fn spawn_stdin_reader() -> tokio::sync::mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
    std::thread::spawn(move || {
        let mut stdin = std::io::stdin();
        let mut buf = [0u8; 4096];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    rx
}

fn collect_ws_send_payload(cfg: &OperationConfig) -> Result<Option<Vec<u8>>> {
    if let Some(bytes) = &cfg.ws_send {
        return Ok(Some(bytes.clone()));
    }
    if !cfg.data_parts.is_empty() {
        let joined = cfg
            .data_parts
            .iter()
            .map(|d| d.value.as_str())
            .collect::<Vec<_>>()
            .join("&");
        return Ok(Some(joined.into_bytes()));
    }
    if cfg.targets.first().and_then(|t| t.upload_file.as_deref()) == Some("-") {
        let mut buf = Vec::new();
        std::io::stdin()
            .read_to_end(&mut buf)
            .map_err(|e| RcurlError::new(CurlCode::ReadError, format!("stdin read failed: {e}")))?;
        return Ok(Some(buf));
    }
    Ok(None)
}

fn resolve_ws_creds(url: &Url, cfg: &OperationConfig) -> Result<Option<crate::auth::Credentials>> {
    if let Some(up) = &cfg.userpwd {
        return Ok(Some(parse_userpwd(up)));
    }
    if !cfg.disallow_username_in_url && !url.username().is_empty() {
        return Ok(Some(crate::auth::Credentials {
            username: url.username().to_string(),
            password: url.password().unwrap_or("").to_string(),
        }));
    }
    if (cfg.netrc || cfg.netrc_optional)
        && let Some(host) = url.host_str()
    {
        return lookup_netrc(cfg.netrc_file.as_deref(), host);
    }
    Ok(None)
}
