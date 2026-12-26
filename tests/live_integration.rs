use base64::Engine;
use bytes::Bytes;
use flate2::Compression;
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
use futures_util::{SinkExt, StreamExt};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rcurl::tls::extract_spki_from_cert_der;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};
use tokio_rustls::TlsAcceptor;
use tungstenite::Message;

fn rcurl_bin() -> &'static str {
    env!("CARGO_BIN_EXE_rcurl")
}

async fn run_rcurl(args: &[&str]) -> Output {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    tokio::task::spawn_blocking(move || {
        Command::new(rcurl_bin())
            .env_remove("http_proxy")
            .env_remove("https_proxy")
            .env_remove("all_proxy")
            .env_remove("HTTP_PROXY")
            .env_remove("HTTPS_PROXY")
            .env_remove("ALL_PROXY")
            .arg("-q")
            .args(&owned)
            .output()
            .expect("spawn rcurl")
    })
    .await
    .expect("join rcurl")
}

async fn read_http1_request(stream: &mut (impl AsyncReadExt + AsyncWriteExt + Unpin)) -> (String, Vec<(String, String)>, Vec<u8>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF reading HTTP request");
        buf.extend_from_slice(&tmp[..n]);
    };

    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or("").to_string();
    let mut hdrs = Vec::new();
    let mut content_len = 0usize;
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim().to_string();
            if kl == "content-length" {
                content_len = vt.parse().unwrap_or(0);
            } else if kl == "transfer-encoding" && vt.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
            hdrs.push((kl, vt));
        }
    }
    let mut body = buf[header_end..].to_vec();
    let wants_100 = hdrs
        .iter()
        .any(|(k, v)| k == "expect" && v.to_ascii_lowercase().contains("100-continue"));
    if wants_100 && body.len() < content_len {
        let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await;
        let _ = stream.flush().await;
    }
    if !is_chunked {
        while body.len() < content_len {
            let n = stream.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(content_len);
    }
    (req_line, hdrs, body)
}

async fn spawn_http1_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let retry_hits = Arc::new(AtomicUsize::new(0));

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let retry_hits = retry_hits.clone();
            tokio::spawn(async move {
                let (req_line, hdrs, body) = read_http1_request(&mut stream).await;
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/");

                let resp: Vec<u8> = match path {
                    "/hello" => {
                        let body_bytes = b"hello from rcurl test";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Method: {method}\r\nContent-Length: {}\r\n\r\n",
                            body_bytes.len()
                        )
                        .into_bytes()
                        .into_iter()
                        .chain(body_bytes.iter().copied())
                        .collect()
                    }
                    "/echo" => {
                        let hdr_val = hdrs
                            .iter()
                            .find(|(k, _)| k == "x-custom")
                            .map(|(_, v)| v.as_str())
                            .unwrap_or("");
                        let ct = hdrs
                            .iter()
                            .find(|(k, _)| k == "content-type")
                            .map(|(_, v)| v.as_str())
                            .unwrap_or("");
                        let payload = format!("method={method};x-custom={hdr_val};ct={ct};body={}", String::from_utf8_lossy(&body));
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{payload}",
                            payload.len()
                        )
                        .into_bytes()
                    }
                    "/query?a=1&b=hello+world" | "/query?b=hello+world&a=1" => {
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{method} {path}",
                            method.len() + 1 + path.len()
                        )
                        .into_bytes()
                    }
                    "/chunked" => {
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n".to_vec()
                    }
                    "/http09" => b"RAW_HTTP09_BODY".to_vec(),
                    "/gzip" => {
                        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
                        enc.write_all(b"compressed-gzip-payload").unwrap();
                        let gz = enc.finish().unwrap();
                        let mut out = format!(
                            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
                            gz.len()
                        )
                        .into_bytes();
                        out.extend_from_slice(&gz);
                        out
                    }
                    "/deflate" => {
                        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
                        enc.write_all(b"compressed-deflate-payload").unwrap();
                        let z = enc.finish().unwrap();
                        let mut out = format!(
                            "HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Length: {}\r\n\r\n",
                            z.len()
                        )
                        .into_bytes();
                        out.extend_from_slice(&z);
                        out
                    }
                    "/deflate-raw" => {
                        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
                        enc.write_all(b"compressed-raw-deflate").unwrap();
                        let z = enc.finish().unwrap();
                        let mut out = format!(
                            "HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Length: {}\r\n\r\n",
                            z.len()
                        )
                        .into_bytes();
                        out.extend_from_slice(&z);
                        out
                    }
                    "/zstd" => {
                        let z = zstd::stream::encode_all(&b"compressed-zstd-payload"[..], 3).unwrap();
                        let mut out = format!(
                            "HTTP/1.1 200 OK\r\nContent-Encoding: zstd\r\nContent-Length: {}\r\n\r\n",
                            z.len()
                        )
                        .into_bytes();
                        out.extend_from_slice(&z);
                        out
                    }
                    "/brotli" => {
                        let br = [0x40u8, 0x00, 0x10, b'b', b'r', b'-', b'o', b'k', 0x03];
                        let mut out = format!(
                            "HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: {}\r\n\r\n",
                            br.len()
                        )
                        .into_bytes();
                        out.extend_from_slice(&br);
                        out
                    }
                    "/aws" => {
                        let auth = hdrs
                            .iter()
                            .find(|(k, _)| k == "authorization")
                            .map(|(_, v)| v.as_str())
                            .unwrap_or("");
                        let amz_date = hdrs
                            .iter()
                            .find(|(k, _)| k == "x-amz-date")
                            .map(|(_, v)| v.as_str())
                            .unwrap_or("");
                        let payload = format!("auth={auth};date={amz_date}");
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{payload}",
                            payload.len()
                        )
                        .into_bytes()
                    }
                    "/big" => {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789".to_vec()
                    }
                    "/redir1" => {
                        b"HTTP/1.1 302 Found\r\nLocation: /redir2\r\nContent-Length: 0\r\n\r\n".to_vec()
                    }
                    "/redir2" => {
                        let ref_hdr = hdrs
                            .iter()
                            .find(|(k, _)| k == "referer")
                            .map(|(_, v)| v.as_str())
                            .unwrap_or("");
                        let payload = format!("final:{method}:{ref_hdr}");
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{payload}",
                            payload.len()
                        )
                        .into_bytes()
                    }
                    "/redir307" => {
                        b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /echo\r\nContent-Length: 0\r\n\r\n".to_vec()
                    }
                    "/redir-loop" => {
                        b"HTTP/1.1 302 Found\r\nLocation: /redir-loop\r\nContent-Length: 0\r\n\r\n".to_vec()
                    }
                    "/set-cookie" => {
                        b"HTTP/1.1 200 OK\r\nSet-Cookie: session=abc123; Path=/\r\nContent-Length: 2\r\n\r\nok".to_vec()
                    }
                    "/check-cookie" => {
                        let c = hdrs
                            .iter()
                            .find(|(k, _)| k == "cookie")
                            .map(|(_, v)| v.as_str())
                            .unwrap_or("");
                        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{c}", c.len()).into_bytes()
                    }
                    "/basic-auth" => {
                        let expected = format!(
                            "Basic {}",
                            base64::engine::general_purpose::STANDARD.encode("user1:pass1")
                        );
                        let auth = hdrs
                            .iter()
                            .find(|(k, _)| k == "authorization")
                            .map(|(_, v)| v.as_str());
                        if auth == Some(expected.as_str()) {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nauthorized".to_vec()
                        } else {
                            b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\n\r\n".to_vec()
                        }
                    }
                    "/digest-auth" => {
                        let auth = hdrs
                            .iter()
                            .find(|(k, _)| k == "authorization")
                            .map(|(_, v)| v.as_str());
                        if let Some(a) = auth
                            && a.starts_with("Digest ")
                            && a.contains("algorithm=SHA-256")
                            && a.contains("username=\"duser\"")
                        {
                            // Verify actual SHA-256 response digest
                            let ha1 = format!("{:x}", Sha256::digest(b"duser:drealm:dpass"));
                            let ha2 = format!("{:x}", Sha256::digest(b"GET:/digest-auth"));
                            let nc = extract_kv(a, "nc").unwrap_or_default();
                            let cnonce = extract_kv(a, "cnonce").unwrap_or_default();
                            let expected = format!(
                                "{:x}",
                                Sha256::digest(format!("{ha1}:testnonce:{nc}:{cnonce}:auth:{ha2}").as_bytes())
                            );
                            if extract_kv(a, "response").as_deref() == Some(expected.as_str()) {
                                b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\ndigest-ok".to_vec()
                            } else {
                                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n".to_vec()
                            }
                        } else {
                            b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"drealm\", nonce=\"testnonce\", qop=\"auth\", algorithm=SHA-256\r\nContent-Length: 0\r\n\r\n".to_vec()
                        }
                    }
                    "/bearer" => {
                        let auth = hdrs
                            .iter()
                            .find(|(k, _)| k == "authorization")
                            .map(|(_, v)| v.as_str());
                        if auth == Some("Bearer tok-999") {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nbearer-ok".to_vec()
                        } else {
                            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n".to_vec()
                        }
                    }
                    "/etag" => {
                        let inm = hdrs
                            .iter()
                            .find(|(k, _)| k == "if-none-match")
                            .map(|(_, v)| v.as_str());
                        if inm == Some("\"v42\"") {
                            b"HTTP/1.1 304 Not Modified\r\nETag: \"v42\"\r\nContent-Length: 0\r\n\r\n".to_vec()
                        } else {
                            b"HTTP/1.1 200 OK\r\nETag: \"v42\"\r\nContent-Length: 9\r\n\r\netag-body".to_vec()
                        }
                    }
                    "/range-file" => {
                        let full = b"0123456789";
                        if let Some((_, rng)) = hdrs.iter().find(|(k, _)| k == "range")
                            && let Some(start_str) = rng.strip_prefix("bytes=").and_then(|s| s.strip_suffix('-'))
                            && let Ok(start) = start_str.parse::<usize>()
                        {
                            let slice = &full[start..];
                            let mut out = format!(
                                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-9/10\r\nContent-Length: {}\r\n\r\n",
                                slice.len()
                            )
                            .into_bytes();
                            out.extend_from_slice(slice);
                            out
                        } else {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789".to_vec()
                        }
                    }
                    "/retry" => {
                        let hit = retry_hits.fetch_add(1, Ordering::SeqCst);
                        if hit < 2 {
                            b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 0\r\nContent-Length: 4\r\n\r\nbusy".to_vec()
                        } else {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nretry-ok".to_vec()
                        }
                    }
                    "/fail-404" => {
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot-found".to_vec()
                    }
                    "/disposition" => {
                        b"HTTP/1.1 200 OK\r\nContent-Disposition: attachment; filename=\"server_named.txt\"\r\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\nContent-Length: 7\r\n\r\ndisp-ok".to_vec()
                    }
                    _ if path.starts_with("/item/") => {
                        let id = path.trim_start_matches("/item/");
                        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\nitem={id}", id.len() + 5).into_bytes()
                    }
                    _ => b"HTTP/1.1 404 Not Found\r\nContent-Length: 7\r\n\r\nunknown".to_vec(),
                };

                let _ = stream.write_all(&resp).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

fn extract_kv(header: &str, key: &str) -> Option<String> {
    for part in header.split(',').map(str::trim) {
        let part = part.strip_prefix("Digest ").unwrap_or(part);
        if let Some((k, v)) = part.split_once('=')
            && k.trim().eq_ignore_ascii_case(key)
        {
            return Some(v.trim().trim_matches('"').to_string());
        }
    }
    None
}

struct TestPki {
    ca_pem: String,
    server_cert_der: Vec<u8>,
    server_key_der: Vec<u8>,
    client_cert_pem: String,
    client_key_pem: String,
    server_spki_pin: String,
}

fn generate_test_pki() -> TestPki {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.distinguished_name = DistinguishedName::new();
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut srv_params = CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()]).unwrap();
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

    let mut cli_params = CertificateParams::new(vec!["rcurl-client".to_string()]).unwrap();
    cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cli_key = KeyPair::generate().unwrap();
    let cli_cert = cli_params.signed_by(&cli_key, &ca_cert, &ca_key).unwrap();

    let spki = extract_spki_from_cert_der(srv_cert.der().as_ref()).unwrap();
    let pin = format!(
        "sha256//{}",
        base64::engine::general_purpose::STANDARD.encode(Sha256::digest(spki))
    );

    TestPki {
        ca_pem: ca_cert.pem(),
        server_cert_der: srv_cert.der().to_vec(),
        server_key_der: srv_key.serialize_der(),
        client_cert_pem: cli_cert.pem(),
        client_key_pem: cli_key.serialize_pem(),
        server_spki_pin: pin,
    }
}

async fn spawn_https_h2_server(pki: &TestPki, require_client_auth: bool) -> SocketAddr {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap();

    let mut cfg = if require_client_auth {
        let mut roots = rustls::RootCertStore::empty();
        for c in rustls_pki_types::pem::PemObject::pem_slice_iter(pki.ca_pem.as_bytes()).flatten() {
            roots.add(c).unwrap();
        }
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            provider.clone(),
        )
        .build()
        .unwrap();
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![CertificateDer::from(pki.server_cert_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.server_key_der.clone())),
            )
            .unwrap()
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(pki.server_cert_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.server_key_der.clone())),
            )
            .unwrap()
    };
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let alpn = tls.get_ref().1.alpn_protocol().map(|p| p.to_vec());
                if alpn.as_deref() == Some(b"h2") {
                    if let Ok(mut conn) = h2::server::handshake(tls).await {
                        while let Some(Ok((req, mut respond))) = conn.accept().await {
                            tokio::spawn(async move {
                                let mut body_bytes = Vec::new();
                                let mut recv = req.into_body();
                                while let Some(Ok(chunk)) = recv.data().await {
                                    body_bytes.extend_from_slice(&chunk);
                                    let _ = recv.flow_control().release_capacity(chunk.len());
                                }
                                let reply = format!("h2-ok:{}", String::from_utf8_lossy(&body_bytes));
                                let resp = http::Response::builder()
                                    .status(200)
                                    .header("content-length", reply.len().to_string())
                                    .body(())
                                    .unwrap();
                                if let Ok(mut send) = respond.send_response(resp, false) {
                                    let _ = send.send_data(Bytes::from(reply), true);
                                }
                            });
                        }
                    }
                } else {
                    let (req_line, _, _) = read_http1_request(&mut tls).await;
                    let body = format!("tls-h1-ok:{req_line}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = tls.write_all(resp.as_bytes()).await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });
    addr
}

async fn spawn_h2c_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                if let Ok(mut conn) = h2::server::handshake(tcp).await {
                    while let Some(Ok((_req, mut respond))) = conn.accept().await {
                        let resp = http::Response::builder().status(200).body(()).unwrap();
                        if let Ok(mut send) = respond.send_response(resp, false) {
                            let _ = send.send_data(Bytes::from_static(b"h2c-prior-ok"), true);
                        }
                    }
                }
            });
        }
    });
    addr
}

async fn spawn_ws_server(pki: Option<&TestPki>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = pki.map(|p| {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(p.server_cert_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(p.server_key_der.clone())),
            )
            .unwrap();
        TlsAcceptor::from(Arc::new(cfg))
    });

    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Some(acc) = acceptor {
                    if let Ok(tls) = acc.accept(tcp).await
                        && let Ok(mut ws) = tokio_tungstenite::accept_async(tls).await
                        && let Some(Ok(msg)) = ws.next().await
                    {
                        let reply = format!("wss-echo:{}", msg.to_text().unwrap_or(""));
                        let _ = ws.send(Message::Text(reply.into())).await;
                        let _ = ws.close(None).await;
                    }
                } else if let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await
                    && let Some(Ok(msg)) = ws.next().await
                {
                    let reply = format!("ws-echo:{}", msg.to_text().unwrap_or(""));
                    let _ = ws.send(Message::Text(reply.into())).await;
                    let _ = ws.close(None).await;
                }
            });
        }
    });
    addr
}

async fn spawn_http_proxy_server(require_auth: bool) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (req_line, hdrs, body) = read_http1_request(&mut client).await;
                if require_auth {
                    let expected = format!(
                        "Basic {}",
                        base64::engine::general_purpose::STANDARD.encode("puser:ppass")
                    );
                    let got = hdrs
                        .iter()
                        .find(|(k, _)| k == "proxy-authorization")
                        .map(|(_, v)| v.as_str());
                    if got != Some(expected.as_str()) {
                        let _ = client
                            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\"\r\nContent-Length: 0\r\n\r\n")
                            .await;
                        return;
                    }
                }
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let target = parts.next().unwrap_or("");
                if method == "CONNECT" {
                    let Ok(mut upstream) = tokio::net::TcpStream::connect(target).await else {
                        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                        return;
                    };
                    let _ = client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await;
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                } else {
                    let parsed = url::Url::parse(target).unwrap();
                    let host = parsed.host_str().unwrap();
                    let port = parsed.port_or_known_default().unwrap();
                    let mut upstream = tokio::net::TcpStream::connect((host, port)).await.unwrap();
                    let pq = match parsed.query() {
                        Some(q) => format!("{}?{q}", parsed.path()),
                        None => parsed.path().to_string(),
                    };
                    let req = format!("{method} {pq} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n");
                    upstream.write_all(req.as_bytes()).await.unwrap();
                    if !body.is_empty() {
                        upstream.write_all(&body).await.unwrap();
                    }
                    let _ = tokio::io::copy(&mut upstream, &mut client).await;
                    let _ = client.shutdown().await;
                }
            });
        }
    });
    addr
}

async fn spawn_socks5_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut head = [0u8; 2];
                if client.read_exact(&mut head).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; head[1] as usize];
                client.read_exact(&mut methods).await.unwrap();
                if methods.contains(&2) {
                    client.write_all(&[5, 2]).await.unwrap();
                    let mut ver = [0u8; 2];
                    client.read_exact(&mut ver).await.unwrap();
                    let mut u = vec![0u8; ver[1] as usize];
                    client.read_exact(&mut u).await.unwrap();
                    let mut plen = [0u8; 1];
                    client.read_exact(&mut plen).await.unwrap();
                    let mut p = vec![0u8; plen[0] as usize];
                    client.read_exact(&mut p).await.unwrap();
                    if u != b"suser" || p != b"spass" {
                        client.write_all(&[1, 1]).await.unwrap();
                        return;
                    }
                    client.write_all(&[1, 0]).await.unwrap();
                } else {
                    client.write_all(&[5, 0]).await.unwrap();
                }

                let mut req = [0u8; 4];
                client.read_exact(&mut req).await.unwrap();
                let target = match req[3] {
                    1 => {
                        let mut ip = [0u8; 4];
                        client.read_exact(&mut ip).await.unwrap();
                        let mut port = [0u8; 2];
                        client.read_exact(&mut port).await.unwrap();
                        format!("{}.{}.{}.{}:{}", ip[0], ip[1], ip[2], ip[3], u16::from_be_bytes(port))
                    }
                    3 => {
                        let mut l = [0u8; 1];
                        client.read_exact(&mut l).await.unwrap();
                        let mut dom = vec![0u8; l[0] as usize];
                        client.read_exact(&mut dom).await.unwrap();
                        let mut port = [0u8; 2];
                        client.read_exact(&mut port).await.unwrap();
                        format!("{}:{}", String::from_utf8_lossy(&dom), u16::from_be_bytes(port))
                    }
                    _ => return,
                };
                let mut upstream = tokio::net::TcpStream::connect(&target).await.unwrap();
                client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_http1_methods_compression_auth_cookies_redirects_and_outputs() {
    let addr = spawn_http1_server().await;
    let base = format!("http://{addr}");
    let dir = tempdir().unwrap();

    // 1. GET & -I HEAD & -w write-out & chunked & http0.9
    let out = run_rcurl(&["-s", &format!("{base}/hello")]).await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"hello from rcurl test");

    let out = run_rcurl(&["-s", "-I", &format!("{base}/hello")]).await;
    assert_eq!(out.status.code(), Some(0));
    let head_txt = String::from_utf8_lossy(&out.stdout);
    assert!(head_txt.contains("HTTP/1.1 200 OK"));
    assert!(head_txt.contains("X-Method: HEAD"));

    let out = run_rcurl(&["-s", &format!("{base}/chunked")]).await;
    assert_eq!(out.stdout, b"hello world");

    let out = run_rcurl(&["-s", "--http0.9", &format!("{base}/http09")]).await;
    assert_eq!(out.stdout, b"RAW_HTTP09_BODY");

    // 2. POST -d, --json, -G --data-urlencode, -H
    let out = run_rcurl(&[
        "-s",
        "-H",
        "X-Custom: abc",
        "--json",
        "{\"k\":1}",
        &format!("{base}/echo"),
    ])
    .await;
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "method=POST;x-custom=abc;ct=application/json;body={\"k\":1}"
    );

    let out = run_rcurl(&[
        "-s",
        "-G",
        "-d",
        "a=1",
        "--data-urlencode",
        "b=hello world",
        &format!("{base}/query"),
    ])
    .await;
    assert!(String::from_utf8_lossy(&out.stdout).contains("GET /query?a=1&b=hello+world"));

    // 3. Compression: gzip, deflate, raw-deflate, zstd
    for ep in ["gzip", "deflate", "deflate-raw", "zstd"] {
        let out = run_rcurl(&["-s", "--compressed", &format!("{base}/{ep}")]).await;
        assert_eq!(out.status.code(), Some(0), "failed compressed /{ep}");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.starts_with("compressed-"), "unexpected {ep}: {text}");
    }

    // 4. Redirects (-L, -e ;auto, 307 method preserve, --max-redirs, --proto-redir)
    let out = run_rcurl(&["-s", "-L", "-e", ";auto", "-d", "x=1", &format!("{base}/redir1")]).await;
    let s = String::from_utf8_lossy(&out.stdout);
    assert_eq!(s, format!("final:GET:{base}/redir1"));

    let out = run_rcurl(&["-s", "-L", "-d", "stay=1", &format!("{base}/redir307")]).await;
    assert!(String::from_utf8_lossy(&out.stdout).contains("method=POST"));
    assert!(String::from_utf8_lossy(&out.stdout).contains("body=stay=1"));

    let out = run_rcurl(&["-s", "-L", "--max-redirs", "2", &format!("{base}/redir-loop")]).await;
    assert_eq!(out.status.code(), Some(47));

    let out = run_rcurl(&["-s", "-L", "--proto-redir", "-all,+https", &format!("{base}/redir1")]).await;
    assert_eq!(out.status.code(), Some(1));

    // 5. Cookies (-c jar, -b jar)
    let jar = dir.path().join("jar.txt");
    let out = run_rcurl(&["-s", "-c", jar.to_str().unwrap(), &format!("{base}/set-cookie")]).await;
    assert_eq!(out.stdout, b"ok");
    let out = run_rcurl(&["-s", "-b", jar.to_str().unwrap(), &format!("{base}/check-cookie")]).await;
    assert_eq!(out.stdout, b"session=abc123");

    // 6. Auth: Basic, Digest SHA-256, Bearer
    let out = run_rcurl(&["-s", "-u", "user1:pass1", &format!("{base}/basic-auth")]).await;
    assert_eq!(out.stdout, b"authorized");

    let out = run_rcurl(&["-s", "--digest", "-u", "duser:dpass", &format!("{base}/digest-auth")]).await;
    assert_eq!(out.stdout, b"digest-ok");

    let out = run_rcurl(&["-s", "--oauth2-bearer", "tok-999", &format!("{base}/bearer")]).await;
    assert_eq!(out.stdout, b"bearer-ok");

    // 7. ETag save/compare, resume -C -, retry, -f vs --fail-with-body
    let etag_file = dir.path().join("etag.txt");
    let out = run_rcurl(&["-s", "--etag-save", etag_file.to_str().unwrap(), &format!("{base}/etag")]).await;
    assert_eq!(out.stdout, b"etag-body");
    let out = run_rcurl(&[
        "-s",
        "--etag-compare",
        etag_file.to_str().unwrap(),
        "-w",
        "%{http_code}",
        &format!("{base}/etag"),
    ])
    .await;
    assert_eq!(out.stdout, b"304");

    let resume_file = dir.path().join("resume.bin");
    fs::write(&resume_file, b"0123").unwrap();
    let out = run_rcurl(&[
        "-s",
        "-C",
        "-",
        "-o",
        resume_file.to_str().unwrap(),
        &format!("{base}/range-file"),
    ])
    .await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(fs::read(&resume_file).unwrap(), b"0123456789");

    let out = run_rcurl(&["-s", "--retry", "3", "--retry-delay", "0", &format!("{base}/retry")]).await;
    assert_eq!(out.stdout, b"retry-ok");

    let fail_out = dir.path().join("fail.txt");
    let out = run_rcurl(&["-s", "-f", "-o", fail_out.to_str().unwrap(), &format!("{base}/fail-404")]).await;
    assert_eq!(out.status.code(), Some(22));
    assert!(!fail_out.exists());

    let out = run_rcurl(&[
        "-s",
        "--fail-with-body",
        "-o",
        fail_out.to_str().unwrap(),
        &format!("{base}/fail-404"),
    ])
    .await;
    assert_eq!(out.status.code(), Some(22));
    assert_eq!(fs::read(&fail_out).unwrap(), b"not-found");

    // 8. -J, -R, --output-dir, --no-clobber, -Z parallel glob, -w json, --libcurl
    let outdir = dir.path().join("downloads");
    let out = run_rcurl(&[
        "-s",
        "-O",
        "-J",
        "-R",
        "--create-dirs",
        "--output-dir",
        outdir.to_str().unwrap(),
        &format!("{base}/disposition"),
    ])
    .await;
    assert_eq!(out.status.code(), Some(0));
    let named = outdir.join("server_named.txt");
    assert_eq!(fs::read(&named).unwrap(), b"disp-ok");

    let out = run_rcurl(&[
        "-s",
        "-O",
        "-J",
        "--no-clobber",
        "--output-dir",
        outdir.to_str().unwrap(),
        &format!("{base}/disposition"),
    ])
    .await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(fs::read(outdir.join("server_named-1.txt")).unwrap(), b"disp-ok");

    let glob_out = dir.path().join("item_#1.txt");
    let out = run_rcurl(&[
        "-s",
        "-Z",
        "-o",
        glob_out.to_str().unwrap(),
        &format!("{base}/item/[1-3]"),
    ])
    .await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(fs::read(dir.path().join("item_1.txt")).unwrap(), b"item=1");
    assert_eq!(fs::read(dir.path().join("item_2.txt")).unwrap(), b"item=2");
    assert_eq!(fs::read(dir.path().join("item_3.txt")).unwrap(), b"item=3");

    let libcurl_c = dir.path().join("gen.c");
    let out = run_rcurl(&[
        "-s",
        "-o",
        "/dev/null",
        "--libcurl",
        libcurl_c.to_str().unwrap(),
        "-w",
        "%{http_code} %{json}",
        &format!("{base}/hello"),
    ])
    .await;
    assert_eq!(out.status.code(), Some(0));
    let wo_str = String::from_utf8_lossy(&out.stdout);
    assert!(wo_str.starts_with("200 {"));
    assert!(wo_str.contains("\"http_code\":200"));
    assert!(fs::read_to_string(&libcurl_c).unwrap().contains("curl_easy_perform"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_tls_http2_websocket_proxy_unix_and_file() {
    let pki = generate_test_pki();
    let dir = tempdir().unwrap();
    let ca_path = dir.path().join("ca.pem");
    let cli_cert_path = dir.path().join("client.pem");
    let cli_key_path = dir.path().join("client.key");
    fs::write(&ca_path, &pki.ca_pem).unwrap();
    fs::write(&cli_cert_path, &pki.client_cert_pem).unwrap();
    fs::write(&cli_key_path, &pki.client_key_pem).unwrap();

    let h2_addr = spawn_https_h2_server(&pki, false).await;
    let mtls_addr = spawn_https_h2_server(&pki, true).await;
    let h2c_addr = spawn_h2c_server().await;
    let ws_addr = spawn_ws_server(None).await;
    let wss_addr = spawn_ws_server(Some(&pki)).await;
    let http_addr = spawn_http1_server().await;
    let proxy_addr = spawn_http_proxy_server(true).await;
    let socks_addr = spawn_socks5_server().await;

    // 1. HTTPS + untrusted reject (60) + -k + --cacert + --pinnedpubkey + HTTP/2 ALPN
    let out = run_rcurl(&["-s", &format!("https://127.0.0.1:{}/test", h2_addr.port())]).await;
    assert_eq!(out.status.code(), Some(60));

    let out = run_rcurl(&["-s", "-k", "-d", "ping", &format!("https://127.0.0.1:{}/test", h2_addr.port())]).await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"h2-ok:ping");

    let out = run_rcurl(&[
        "-s",
        "--cacert",
        ca_path.to_str().unwrap(),
        "--pinnedpubkey",
        &pki.server_spki_pin,
        "-w",
        " %{http_version}",
        "-d",
        "ver",
        &format!("https://localhost:{}/test", h2_addr.port()),
        "--resolve",
        &format!("localhost:{}:127.0.0.1", h2_addr.port()),
    ])
    .await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"h2-ok:ver 2");

    let out = run_rcurl(&[
        "-s",
        "--cacert",
        ca_path.to_str().unwrap(),
        "--pinnedpubkey",
        "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        &format!("https://127.0.0.1:{}/test", h2_addr.port()),
    ])
    .await;
    assert_eq!(out.status.code(), Some(90));

    // 2. HTTPS HTTP/1.1 forced (--http1.1) + mTLS client cert (-E + --key)
    let out = run_rcurl(&[
        "-s",
        "--http1.1",
        "--cacert",
        ca_path.to_str().unwrap(),
        "-E",
        cli_cert_path.to_str().unwrap(),
        "--key",
        cli_key_path.to_str().unwrap(),
        &format!("https://127.0.0.1:{}/mtls", mtls_addr.port()),
    ])
    .await;
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("tls-h1-ok:GET /mtls"));

    // 3. HTTP/2 prior knowledge (h2c)
    let out = run_rcurl(&[
        "-s",
        "--http2-prior-knowledge",
        &format!("http://{h2c_addr}/h2c"),
    ])
    .await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"h2c-prior-ok");

    // 4. WebSocket ws:// and wss://
    let out = run_rcurl(&["-s", "-d", "hello-ws", &format!("ws://{ws_addr}/chat")]).await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"ws-echo:hello-ws");

    let out = run_rcurl(&[
        "-s",
        "--cacert",
        ca_path.to_str().unwrap(),
        "-d",
        "hello-wss",
        &format!("wss://127.0.0.1:{}/chat", wss_addr.port()),
    ])
    .await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"wss-echo:hello-wss");

    // 5. HTTP proxy (direct + CONNECT tunnel + auth) & SOCKS5 proxy
    let out = run_rcurl(&[
        "-s",
        "-x",
        &format!("http://{proxy_addr}"),
        "-U",
        "puser:ppass",
        &format!("http://{http_addr}/hello"),
    ])
    .await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"hello from rcurl test");

    let out = run_rcurl(&[
        "-s",
        "-p",
        "-x",
        &format!("http://{proxy_addr}"),
        "-U",
        "puser:ppass",
        "--cacert",
        ca_path.to_str().unwrap(),
        "-d",
        "tunneled",
        &format!("https://127.0.0.1:{}/test", h2_addr.port()),
    ])
    .await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"h2-ok:tunneled");

    let out = run_rcurl(&[
        "-s",
        "--socks5",
        &format!("suser:spass@{socks_addr}"),
        &format!("http://{http_addr}/hello"),
    ])
    .await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"hello from rcurl test");

    // 6. Unix domain socket
    let sock_path = dir.path().join("test.sock");
    let unix_listener = UnixListener::bind(&sock_path).unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = unix_listener.accept().await {
            let _ = read_http1_request(&mut s).await;
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nunix-ok").await;
        }
    });
    let out = run_rcurl(&[
        "-s",
        "--unix-socket",
        sock_path.to_str().unwrap(),
        "http://localhost/unix",
    ])
    .await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"unix-ok");

    // 7. file:// protocol (read, range, upload)
    let local_file = dir.path().join("local.txt");
    fs::write(&local_file, b"abcdefghij").unwrap();
    let file_url = url::Url::from_file_path(&local_file).unwrap();
    let out = run_rcurl(&["-s", "-r", "2-5", file_url.as_str()]).await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"cdef");

    let upload_src = dir.path().join("up_src.txt");
    let upload_dst = dir.path().join("up_dst.txt");
    fs::write(&upload_src, b"uploaded-via-file").unwrap();
    let dst_url = url::Url::from_file_path(&upload_dst).unwrap();
    let out = run_rcurl(&["-s", "-T", upload_src.to_str().unwrap(), dst_url.as_str()]).await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(fs::read(&upload_dst).unwrap(), b"uploaded-via-file");

    // 8. --connect-to routing
    let out = run_rcurl(&[
        "-s",
        "--connect-to",
        &format!("fake.invalid:80:127.0.0.1:{}", http_addr.port()),
        "http://fake.invalid/hello",
    ])
    .await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"hello from rcurl test");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_advanced_features_and_library_api() {
    let addr = spawn_http1_server().await;
    let base = format!("http://{addr}");
    let dir = tempdir().unwrap();

    // 1. Brotli decompression
    let out = run_rcurl(&["-s", "--compressed", &format!("{base}/brotli")]).await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"br-ok");

    // 2. --anyauth picking Digest, --netrc-file for Basic, --aws-sigv4
    let out = run_rcurl(&["-s", "--anyauth", "-u", "duser:dpass", &format!("{base}/digest-auth")]).await;
    assert_eq!(out.stdout, b"digest-ok");

    let netrc = dir.path().join(".netrc");
    fs::write(&netrc, "machine 127.0.0.1 login user1 password pass1\n").unwrap();
    let out = run_rcurl(&["-s", "--netrc-file", netrc.to_str().unwrap(), &format!("{base}/basic-auth")]).await;
    assert_eq!(out.stdout, b"authorized");

    let out = run_rcurl(&[
        "-s",
        "--aws-sigv4",
        "aws:amz:us-west-2:s3",
        "-u",
        "AKIA123:secret",
        &format!("{base}/aws"),
    ])
    .await;
    let aws_resp = String::from_utf8_lossy(&out.stdout);
    assert!(aws_resp.contains("AWS4-HMAC-SHA256 Credential=AKIA123/"));
    assert!(aws_resp.contains("/us-west-2/s3/aws4_request"));

    // 3. Multipart -F + PUT -T + Expect: 100-continue
    let up_file = dir.path().join("upload.txt");
    fs::write(&up_file, b"multipart-bytes").unwrap();
    let out = run_rcurl(&[
        "-s",
        "-F",
        "k=v",
        "-F",
        &format!("f=@{}", up_file.display()),
        &format!("{base}/echo"),
    ])
    .await;
    let mp = String::from_utf8_lossy(&out.stdout);
    assert!(mp.contains("ct=multipart/form-data; boundary="));
    assert!(mp.contains("multipart-bytes"));

    let out = run_rcurl(&[
        "-s",
        "-T",
        up_file.to_str().unwrap(),
        "-H",
        "Expect: 100-continue",
        &format!("{base}/echo"),
    ])
    .await;
    assert!(String::from_utf8_lossy(&out.stdout).contains("method=PUT;"));
    assert!(String::from_utf8_lossy(&out.stdout).contains("body=multipart-bytes"));

    // 4. --max-filesize (exit code 63), --noproxy bypassing bogus proxy, -K config + --variable + --next
    let out = run_rcurl(&["-s", "--max-filesize", "10", &format!("{base}/big")]).await;
    assert_eq!(out.status.code(), Some(63));

    let out = run_rcurl(&[
        "-s",
        "-x",
        "http://127.0.0.1:9",
        "--noproxy",
        "127.0.0.1",
        &format!("{base}/hello"),
    ])
    .await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"hello from rcurl test");

    let cfg = dir.path().join("req.cfg");
    fs::write(&cfg, format!("silent\nurl = \"{base}/hello\"\n")).unwrap();
    let dump_hdr = dir.path().join("hdrs.txt");
    let trace_file = dir.path().join("trace.txt");
    let out = run_rcurl(&[
        "-K",
        cfg.to_str().unwrap(),
        "-D",
        dump_hdr.to_str().unwrap(),
        "--trace-ascii",
        trace_file.to_str().unwrap(),
        "--trace-time",
        "--trace-ids",
        "--next",
        "--variable",
        "ep=hello",
        "--expand-url",
        &format!("{base}/{{{{ep}}}}"),
    ])
    .await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"hello from rcurl testhello from rcurl test");
    assert!(fs::read_to_string(&dump_hdr).unwrap().contains("X-Method: GET"));
    let trace_txt = fs::read_to_string(&trace_file).unwrap();
    assert!(trace_txt.contains("<= Recv header"));
    assert!(trace_txt.contains("[0-0]"));

    // 5. --version, --help, unknown option (48), Easy library API
    let ver = run_rcurl(&["--version"]).await;
    assert_eq!(ver.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&ver.stdout).starts_with("rcurl "));

    let help = run_rcurl(&["--help"]).await;
    assert_eq!(help.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&help.stdout).contains("Usage: rcurl"));

    let bad = run_rcurl(&["-s", "--definitely-invalid-flag", &format!("{base}/hello")]).await;
    assert_eq!(bad.status.code(), Some(48));

    let outcome = rcurl::Easy::new(format!("{base}/hello"))
        .perform()
        .await
        .unwrap();
    assert_eq!(outcome.stats.http_code, 200);
    assert_eq!(outcome.body, b"hello from rcurl test");
}
