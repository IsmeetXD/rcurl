use base64::Engine;
use bytes::{Buf, Bytes};
use futures_util::{SinkExt, StreamExt};
use http::{Response, StatusCode};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::ffi::{CStr, CString};
use std::fs;
use std::net::SocketAddr;
use std::os::raw::{c_char, c_double, c_int, c_long, c_void};
use std::process::{Command, Output};
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::accept_async;
use tungstenite::Message;

unsafe extern "C" {
    fn curl_easy_setopt(curl: *mut c_void, option: c_int, ...) -> c_int;
    fn curl_easy_getinfo(curl: *mut c_void, info: c_int, ...) -> c_int;
    fn curl_share_setopt(share: *mut c_void, option: c_int, ...) -> c_int;
    fn curl_formadd(httppost: *mut *mut c_void, last_post: *mut *mut c_void, ...) -> c_int;
    fn curl_formfree(form: *mut c_void);
}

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

struct TestPki {
    ca_pem: String,
    cert_der: CertificateDer<'static>,
    key_der: PrivateKeyDer<'static>,
}

fn generate_test_pki() -> TestPki {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.distinguished_name = DistinguishedName::new();
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut srv_params = CertificateParams::new(vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
    ])
    .unwrap();
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

    TestPki {
        ca_pem: ca_cert.pem(),
        cert_der: CertificateDer::from(srv_cert.der().to_vec()),
        key_der: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_key.serialize_der())),
    }
}

fn server_tls_config(pki: &TestPki, alpn: Vec<Vec<u8>>) -> rustls::ServerConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![pki.cert_der.clone()], pki.key_der.clone_key())
        .unwrap();
    cfg.alpn_protocols = alpn;
    cfg
}

#[tokio::test]
async fn test_http3_live_and_fallback_and_validation() {
    let pki = generate_test_pki();
    let dir = tempdir().unwrap();
    let ca_path = dir.path().join("ca.pem");
    fs::write(&ca_path, &pki.ca_pem).unwrap();

    let tls_cfg = server_tls_config(&pki, vec![b"h3".to_vec()]);
    let quic_srv = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls_cfg)).unwrap();
    let srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_srv));

    let endpoint = quinn::Endpoint::server(srv_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();

    let srv_task = tokio::spawn(async move {
        if let Some(incoming) = endpoint.accept().await
            && let Ok(conn) = incoming.await
            && let Ok(mut h3_conn) = h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
        {
            while let Ok(Some(resolver)) = h3_conn.accept().await {
                if let Ok((req, mut stream)) = resolver.resolve_request().await {
                    let mut req_body = Vec::new();
                    while let Ok(Some(mut chunk)) = stream.recv_data().await {
                        while chunk.has_remaining() {
                            let s = chunk.chunk();
                            req_body.extend_from_slice(s);
                            let n = s.len();
                            chunk.advance(n);
                        }
                    }
                    let hdr = req
                        .headers()
                        .get("x-test")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("none");
                    let payload = format!(
                        "h3:{}|{}|{}|{}",
                        req.method(),
                        req.uri().path(),
                        hdr,
                        String::from_utf8_lossy(&req_body)
                    );
                    let resp = Response::builder()
                        .status(StatusCode::OK)
                        .header("x-proto", "h3")
                        .body(())
                        .unwrap();
                    let _ = stream.send_response(resp).await;
                    let _ = stream.send_data(Bytes::from(payload)).await;
                    let _ = stream.finish().await;
                }
            }
        }
    });

    let url = format!("https://127.0.0.1:{}/h3test", addr.port());
    let ca_str = ca_path.to_str().unwrap();
    let out = run_rcurl(&[
        "--http3-only",
        "--cacert",
        ca_str,
        "-H",
        "x-test: quic-ok",
        "-d",
        "hello-h3",
        &url,
    ])
    .await;
    assert!(
        out.status.success(),
        "HTTP/3 live request failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"h3:POST|/h3test|quic-ok|hello-h3");

    // Validation errors aligned with curl 8.25.0 Curl_conn_may_http3
    let non_tls = run_rcurl(&["--http3-only", "http://127.0.0.1:1/"]).await;
    assert_eq!(non_tls.status.code(), Some(3));
    let unix_h3 = run_rcurl(&["--http3-only", "--unix-socket", "/tmp/none.sock", "https://127.0.0.1:1/"]).await;
    assert_eq!(unix_h3.status.code(), Some(96));
    let socks_h3 = run_rcurl(&["--http3-only", "-x", "socks5://127.0.0.1:1080", "https://127.0.0.1:1/"]).await;
    assert_eq!(socks_h3.status.code(), Some(3));

    // --http3 fallback: TCP server responds HTTP/1.1 when UDP QUIC endpoint is closed/refused
    drop(srv_task);
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    let tcp_tls = TlsAcceptor::from(Arc::new(server_tls_config(&pki, vec![b"http/1.1".to_vec()])));
    tokio::spawn(async move {
        if let Ok((sock, _)) = tcp_listener.accept().await
            && let Ok(mut tls_s) = tcp_tls.accept(sock).await
        {
            let mut buf = [0u8; 2048];
            let _ = tls_s.read(&mut buf).await;
            let _ = tls_s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nh1-fallback")
                .await;
        }
    });
    let fallback_url = format!("https://127.0.0.1:{}/fallback", tcp_addr.port());
    let fb_out = run_rcurl(&["--http3", "--cacert", ca_str, &fallback_url]).await;
    assert!(
        fb_out.status.success(),
        "HTTP/3 fallback failed: {}",
        String::from_utf8_lossy(&fb_out.stderr)
    );
    assert_eq!(fb_out.stdout, b"h1-fallback");
}

fn ber_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else {
        let mut bytes = Vec::new();
        let mut n = len;
        while n > 0 {
            bytes.push((n & 0xff) as u8);
            n >>= 8;
        }
        bytes.reverse();
        let mut out = vec![0x80 | (bytes.len() as u8)];
        out.extend_from_slice(&bytes);
        out
    }
}

fn ber_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + val.len());
    out.push(tag);
    out.extend_from_slice(&ber_len(val.len()));
    out.extend_from_slice(val);
    out
}

fn ber_int(v: i64) -> Vec<u8> {
    if v == 0 {
        return vec![0x02, 0x01, 0x00];
    }
    let bytes = v.to_be_bytes();
    let mut start = 0;
    while start + 1 < bytes.len() {
        let cur = bytes[start];
        let next = bytes[start + 1];
        if (cur == 0x00 && (next & 0x80) == 0) || (cur == 0xff && (next & 0x80) != 0) {
            start += 1;
        } else {
            break;
        }
    }
    ber_tlv(0x02, &bytes[start..])
}

fn ber_msg(msg_id: i64, op_tag: u8, body: &[u8]) -> Vec<u8> {
    let mut m = ber_int(msg_id);
    m.extend_from_slice(&ber_tlv(op_tag, body));
    ber_tlv(0x30, &m)
}

fn ber_result_body(code: i64, diag: &[u8]) -> Vec<u8> {
    let mut b = ber_tlv(0x0a, &[code as u8]);
    b.extend_from_slice(&ber_tlv(0x04, b""));
    b.extend_from_slice(&ber_tlv(0x04, diag));
    b
}

#[derive(Clone, Copy)]
enum LdapScenario {
    NormalAndLdifEscape,
    BadCreds,
    AnonBindFail,
    SearchFail,
    BadAttrNameInjection,
}

async fn handle_ldap_session(
    mut stream: Box<dyn rcurl::net::AsyncStream>,
    scenario: LdapScenario,
    tls_acceptor: Option<TlsAcceptor>,
) {
    loop {
        let mut peek = [0u8; 2];
        if stream.read_exact(&mut peek).await.is_err() {
            break;
        }
        // Parse remainder using small wrapper
        let len = if (peek[1] & 0x80) == 0 {
            peek[1] as usize
        } else {
            let cnt = (peek[1] & 0x7f) as usize;
            let mut lb = vec![0u8; cnt];
            stream.read_exact(&mut lb).await.unwrap();
            lb.iter().fold(0usize, |acc, &b| (acc << 8) | (b as usize))
        };
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await.unwrap();
        let id_len = payload[1] as usize;
        let msg_id = payload[2..2 + id_len]
            .iter()
            .fold(0i64, |acc, &b| (acc << 8) | (b as i64));
        let op_tag = payload[2 + id_len];

        match op_tag {
            0x77 => {
                // StartTLS ExtendedRequest
                let mut body = ber_result_body(0, b"");
                body.extend_from_slice(&ber_tlv(0x8a, b"1.3.6.1.4.1.1466.20037"));
                stream.write_all(&ber_msg(msg_id, 0x78, &body)).await.unwrap();
                if let Some(acc) = tls_acceptor.clone() {
                    let tls_s = acc.accept(stream).await.unwrap();
                    stream = Box::new(tls_s);
                }
            }
            0x60 => {
                // BindRequest
                match scenario {
                    LdapScenario::BadCreds => {
                        stream
                            .write_all(&ber_msg(msg_id, 0x61, &ber_result_body(49, b"invalid")))
                            .await
                            .unwrap();
                        break;
                    }
                    LdapScenario::AnonBindFail => {
                        stream
                            .write_all(&ber_msg(msg_id, 0x61, &ber_result_body(53, b"unwilling")))
                            .await
                            .unwrap();
                        break;
                    }
                    _ => {
                        stream
                            .write_all(&ber_msg(msg_id, 0x61, &ber_result_body(0, b"")))
                            .await
                            .unwrap();
                    }
                }
            }
            0x63 => {
                // SearchRequest
                match scenario {
                    LdapScenario::SearchFail => {
                        stream
                            .write_all(&ber_msg(msg_id, 0x65, &ber_result_body(51, b"busy")))
                            .await
                            .unwrap();
                    }
                    LdapScenario::BadAttrNameInjection => {
                        let attr_bad = {
                            let mut pa = ber_tlv(0x04, b"cn\nEvil");
                            let v = ber_tlv(0x31, &ber_tlv(0x04, b"val"));
                            pa.extend_from_slice(&v);
                            ber_tlv(0x30, &pa)
                        };
                        let mut entry = ber_tlv(0x04, b"cn=ok,dc=example");
                        entry.extend_from_slice(&ber_tlv(0x30, &attr_bad));
                        stream.write_all(&ber_msg(msg_id, 0x64, &entry)).await.unwrap();
                    }
                    _ => {
                        let attr1 = {
                            let mut pa = ber_tlv(0x04, b"cn");
                            pa.extend_from_slice(&ber_tlv(0x31, &ber_tlv(0x04, b"Alice\nInjected: yes")));
                            ber_tlv(0x30, &pa)
                        };
                        let attr2 = {
                            let mut pa = ber_tlv(0x04, b"mail");
                            pa.extend_from_slice(&ber_tlv(0x31, &ber_tlv(0x04, b"alice@example.com")));
                            ber_tlv(0x30, &pa)
                        };
                        let mut attrs = Vec::new();
                        attrs.extend_from_slice(&attr1);
                        attrs.extend_from_slice(&attr2);
                        let mut entry = ber_tlv(0x04, b"cn=alice\nEvil: 1,dc=example");
                        entry.extend_from_slice(&ber_tlv(0x30, &attrs));
                        stream.write_all(&ber_msg(msg_id, 0x64, &entry)).await.unwrap();
                        stream
                            .write_all(&ber_msg(msg_id, 0x65, &ber_result_body(0, b"")))
                            .await
                            .unwrap();
                    }
                }
            }
            0x42 => break, // Unbind
            _ => break,
        }
    }
}

#[tokio::test]
async fn test_ldap_ldaps_starttls_ldif_and_errors() {
    let pki = generate_test_pki();
    let dir = tempdir().unwrap();
    let ca_path = dir.path().join("ca.pem");
    fs::write(&ca_path, &pki.ca_pem).unwrap();
    let ca_str = ca_path.to_str().unwrap();

    // 1. Plain LDAP + StartTLS + LDIF base64 escaping of newlines in DN/values
    let ldap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ldap_addr: SocketAddr = ldap_listener.local_addr().unwrap();
    let starttls_acc = TlsAcceptor::from(Arc::new(server_tls_config(&pki, vec![])));
    tokio::spawn(async move {
        for scenario in [
            LdapScenario::NormalAndLdifEscape,
            LdapScenario::BadCreds,
            LdapScenario::AnonBindFail,
            LdapScenario::BadAttrNameInjection,
            LdapScenario::SearchFail,
        ] {
            if let Ok((sock, _)) = ldap_listener.accept().await {
                let acc = starttls_acc.clone();
                tokio::spawn(handle_ldap_session(Box::new(sock), scenario, Some(acc)));
            }
        }
    });

    let starttls_url = format!(
        "ldap://127.0.0.1:{}/dc=example?cn,mail?sub?(cn=alice)?bindname=ignored",
        ldap_addr.port()
    );
    let out = run_rcurl(&["--ssl-reqd", "--cacert", ca_str, &starttls_url]).await;
    assert!(
        out.status.success(),
        "LDAP StartTLS failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let ldif = String::from_utf8_lossy(&out.stdout);
    let dn_b64 = base64::engine::general_purpose::STANDARD.encode(b"cn=alice\nEvil: 1,dc=example");
    let cn_b64 = base64::engine::general_purpose::STANDARD.encode(b"Alice\nInjected: yes");
    assert!(ldif.contains(&format!("DN:: {dn_b64}\n")), "DN not base64-escaped: {ldif}");
    assert!(ldif.contains(&format!("\tcn:: {cn_b64}\n")), "attr val not base64-escaped: {ldif}");
    assert!(ldif.contains("\tmail: alice@example.com\n"), "safe attr missing: {ldif}");

    // Bad creds -> LoginDenied (67)
    let bad_creds_url = format!("ldap://127.0.0.1:{}/dc=example", ldap_addr.port());
    let bad_creds = run_rcurl(&["-u", "cn=bad:wrong", &bad_creds_url]).await;
    assert_eq!(bad_creds.status.code(), Some(67));

    // Anonymous bind fail -> LdapCannotBind (38)
    let anon_fail = run_rcurl(&[&bad_creds_url]).await;
    assert_eq!(anon_fail.status.code(), Some(38));

    // Hostile attribute name injection -> WeirdServerReply (8)
    let attr_inj = run_rcurl(&[&bad_creds_url]).await;
    assert_eq!(attr_inj.status.code(), Some(8));

    // Search failure (busy=51) -> LdapSearchFailed (39)
    let search_fail = run_rcurl(&[&bad_creds_url]).await;
    assert_eq!(search_fail.status.code(), Some(39));

    // 2. LDAPS (TLS from byte 0) + search fail (LdapSearchFailed = 39? code 50 maps to RemoteAccessDenied = 9)
    let ldaps_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ldaps_addr = ldaps_listener.local_addr().unwrap();
    let ldaps_acc = TlsAcceptor::from(Arc::new(server_tls_config(&pki, vec![])));
    tokio::spawn(async move {
        if let Ok((sock, _)) = ldaps_listener.accept().await
            && let Ok(tls_s) = ldaps_acc.accept(sock).await
        {
            handle_ldap_session(Box::new(tls_s), LdapScenario::NormalAndLdifEscape, None).await;
        }
    });
    let ldaps_url = format!("ldaps://127.0.0.1:{}/dc=example", ldaps_addr.port());
    let ldaps_out = run_rcurl(&["--cacert", ca_str, &ldaps_url]).await;
    assert!(
        ldaps_out.status.success(),
        "LDAPS failed: {}",
        String::from_utf8_lossy(&ldaps_out.stderr)
    );
}

#[test]
fn test_gssapi_and_ffi_core_safety() {
    // Check GSSAPI probing works safely without panicking or leaking handle
    let _avail = rcurl::gssapi::has_gssapi_library();
    let _tok_res = rcurl::gssapi::generate_spnego_token("HTTP", "127.0.0.1", None, false);

    unsafe {
        assert_eq!(rcurl::ffi::curl_global_init(0), 0);

        // Verify curl_easy_strerror covers all new CurlCode values cleanly
        let s38 = CStr::from_ptr(rcurl::ffi::curl_easy_strerror(38)).to_str().unwrap();
        assert_eq!(s38, "LDAP: cannot bind");
        let s95 = CStr::from_ptr(rcurl::ffi::curl_easy_strerror(95)).to_str().unwrap();
        assert_eq!(s95, "HTTP/3 error");
        let s96 = CStr::from_ptr(rcurl::ffi::curl_easy_strerror(96)).to_str().unwrap();
        assert_eq!(s96, "QUIC connection error");
        let s101 = CStr::from_ptr(rcurl::ffi::curl_easy_strerror(101)).to_str().unwrap();
        assert_eq!(s101, "ECH attempted but failed");

        // Live HTTP server for C FFI easy + duphandle + multi + info_read
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut s, _)) = listener.accept() {
                    let mut buf = [0u8; 1024];
                    let _ = std::io::Read::read(&mut s, &mut buf);
                    let resp = b"HTTP/1.1 200 OK\r\nX-Custom-Hdr: alpha\r\nContent-Length: 7\r\nConnection: close\r\n\r\nffi-ok!";
                    let _ = std::io::Write::write_all(&mut s, resp);
                }
            }
        });

        extern "C" fn write_cb(
            ptr: *const c_char,
            size: usize,
            nmemb: usize,
            userdata: *mut c_void,
        ) -> usize {
            let total = size * nmemb;
            let vec = unsafe { &mut *(userdata as *mut Vec<u8>) };
            let slice = unsafe { std::slice::from_raw_parts(ptr as *const u8, total) };
            vec.extend_from_slice(slice);
            total
        }

        let easy = rcurl::ffi::curl_easy_init();
        assert!(!easy.is_null());
        let url_c = CString::new(format!("http://127.0.0.1:{}/test", addr.port())).unwrap();
        let mut captured: Vec<u8> = Vec::new();
        assert_eq!(rcurl::ffi::rcurl_easy_setopt_ptr(easy, 10002, url_c.as_ptr() as *const c_void), 0);
        assert_eq!(
            rcurl::ffi::rcurl_easy_setopt_ptr(easy, 20011, write_cb as *const c_void),
            0
        );
        assert_eq!(
            rcurl::ffi::rcurl_easy_setopt_ptr(
                easy,
                10001,
                (&mut captured as *mut Vec<u8>) as *const c_void
            ),
            0
        );
        assert_eq!(rcurl::ffi::curl_easy_perform(easy), 0);
        assert_eq!(captured, b"ffi-ok!");

        // Inspect header via curl_easy_header
        let hname = CString::new("X-Custom-Hdr").unwrap();
        let mut hptr: *mut rcurl::ffi::CurlHeader = ptr::null_mut();
        assert_eq!(
            rcurl::ffi::curl_easy_header(easy, hname.as_ptr(), 0, 1, 0, &mut hptr),
            0
        );
        assert!(!hptr.is_null());
        assert_eq!(CStr::from_ptr((*hptr).value).to_str().unwrap(), "alpha");

        // Verify curl_easy_duphandle safely rebinds header pointers without UAF
        let dup = rcurl::ffi::curl_easy_duphandle(easy);
        assert!(!dup.is_null());
        let mut dup_hptr: *mut rcurl::ffi::CurlHeader = ptr::null_mut();
        assert_eq!(
            rcurl::ffi::curl_easy_header(dup, hname.as_ptr(), 0, 1, 0, &mut dup_hptr),
            0
        );
        assert!(!dup_hptr.is_null());
        assert_ne!((*dup_hptr).value, (*hptr).value);
        assert_eq!(CStr::from_ptr((*dup_hptr).value).to_str().unwrap(), "alpha");

        // Free original handle FIRST to prove dup has independent memory (would UAF before fix)
        rcurl::ffi::curl_easy_cleanup(easy);
        assert_eq!(CStr::from_ptr((*dup_hptr).value).to_str().unwrap(), "alpha");

        // Test curl_multi_perform + curl_multi_info_read
        let mut multi_cap: Vec<u8> = Vec::new();
        assert_eq!(
            rcurl::ffi::rcurl_easy_setopt_ptr(
                dup,
                10001,
                (&mut multi_cap as *mut Vec<u8>) as *const c_void
            ),
            0
        );
        let multi = rcurl::ffi::curl_multi_init();
        assert!(!multi.is_null());
        assert_eq!(rcurl::ffi::curl_multi_add_handle(multi, dup), 0);
        let mut running: c_int = -1;
        assert_eq!(rcurl::ffi::curl_multi_perform(multi, &mut running), 0);
        assert_eq!(running, 0);
        let mut in_q: c_int = -1;
        let msg = rcurl::ffi::curl_multi_info_read(multi, &mut in_q);
        assert!(!msg.is_null());
        assert_eq!(in_q, 0);
        assert_eq!((*msg).easy_handle, dup);
        assert_eq!((*msg).data.result, 0);
        assert_eq!(multi_cap, b"ffi-ok!");

        let mut code_out: c_long = 0;
        assert_eq!(
            rcurl::ffi::rcurl_easy_getinfo_ptr(dup, 0x200002, (&mut code_out as *mut c_long) as *mut c_void),
            0
        );
        assert_eq!(code_out, 200);

        rcurl::ffi::curl_multi_remove_handle(multi, dup);
        rcurl::ffi::curl_multi_cleanup(multi);
        rcurl::ffi::curl_easy_cleanup(dup);
        rcurl::ffi::curl_global_cleanup();
    }
}

#[tokio::test]
async fn test_cli_parity_and_security_guards() {
    // 1. Live HTTP server testing JSON concat, raw query, smuggling, -J traversal, redirects (--follow vs -L), -T {a,b}, -w proto-default & json
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let uploaded_bodies: Arc<std::sync::Mutex<Vec<String>>> = Default::default();
    let uploaded_ref = uploaded_bodies.clone();

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let up = uploaded_ref.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let first_line = req.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                let body = req.split("\r\n\r\n").nth(1).unwrap_or("");

                if path == "/smuggle-cl" {
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 8\r\nConnection: close\r\n\r\nhello")
                        .await;
                    return;
                }
                if path == "/smuggle-te-cl" {
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 99\r\n\r\n2\r\nok\r\n0\r\n\r\n")
                        .await;
                    return;
                }
                if path == "/trav" {
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Disposition: attachment; filename=\"evil\\\\..\\\\safe.txt\"\r\nContent-Length: 4\r\n\r\nDATA",
                        )
                        .await;
                    return;
                }
                if path == "/redir" {
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: /landed/{method}\r\nContent-Length: 0\r\n\r\n"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }
                if let Some(landed) = path.strip_prefix("/landed/") {
                    let out = format!("{landed}->{method}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{out}",
                        out.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }
                if path.starts_with("/upload") {
                    up.lock().unwrap().push(body.to_string());
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                    return;
                }
                let out = format!("{method}|{path}|{body}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{out}",
                    out.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let base = format!("http://{addr}");

    // CRLF header injection rejected cleanly (exit 43 = BadFunctionArgument)
    let crlf_out = run_rcurl(&["-s", "-H", "X-Bad: a\r\nb", &format!("{base}/echo")]).await;
    assert_eq!(crlf_out.status.code(), Some(43));

    // --path-as-is + --aws-sigv4 rejected (exit 43)
    let sig_out = run_rcurl(&[
        "-s",
        "--path-as-is",
        "--aws-sigv4",
        "aws:amz:us-east-1:s3",
        "-u",
        "ak:sk",
        &format!("{base}/echo"),
    ])
    .await;
    assert_eq!(sig_out.status.code(), Some(43));

    // Response Content-Length mismatch smuggling rejected cleanly
    let smug = run_rcurl(&["-s", &format!("{base}/smuggle-cl")]).await;
    assert!(!smug.status.success());

    // --json parts concatenate without '&'; --url-query '+raw' skips encoding
    let json_out = run_rcurl(&[
        "-s",
        "--json",
        "{\"a\":1}",
        "--json",
        ",{\"b\":2}",
        "--url-query",
        "+raw=x&y",
        "--url-query",
        "q=a b",
        &format!("{base}/j"),
    ])
    .await;
    assert!(json_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&json_out.stdout),
        "POST|/j?raw=x&y&q=a+b|{\"a\":1},{\"b\":2}"
    );

    // -L -X POST keeps POST; --follow -X POST switches to GET
    let l_out = run_rcurl(&["-s", "-L", "-X", "POST", &format!("{base}/redir")]).await;
    assert_eq!(String::from_utf8_lossy(&l_out.stdout), "POST->POST");
    let f_out = run_rcurl(&["-s", "--follow", "-X", "POST", &format!("{base}/redir")]).await;
    assert_eq!(String::from_utf8_lossy(&f_out.stdout), "POST->GET");

    // -J filename sanitization strips backslash traversal
    let dir = tempdir().unwrap();
    let j_out = run_rcurl(&[
        "-s",
        "-J",
        "-O",
        "--output-dir",
        dir.path().to_str().unwrap(),
        &format!("{base}/trav"),
    ])
    .await;
    assert!(j_out.status.success());
    assert_eq!(fs::read(dir.path().join("safe.txt")).unwrap(), b"DATA");

    // Single URL with multiple -T "{a.txt,b.txt}" uploads
    let f1 = dir.path().join("u1.txt");
    let f2 = dir.path().join("u2.txt");
    fs::write(&f1, "FIRST_UP").unwrap();
    fs::write(&f2, "SECOND_UP").unwrap();
    let multi_t = format!("{{{},{}}}", f1.display(), f2.display());
    let up_out = run_rcurl(&["-s", "-T", &multi_t, &format!("{base}/upload")]).await;
    assert!(up_out.status.success());
    let ups = uploaded_bodies.lock().unwrap().clone();
    assert_eq!(ups.len(), 2);
    assert!(ups.contains(&"FIRST_UP".to_string()) && ups.contains(&"SECOND_UP".to_string()));

    // --write-out url.scheme honors --proto-default + json errormsg is null on success
    let wo_out = run_rcurl(&[
        "-s",
        "--proto-default",
        "http",
        "-w",
        "|%{url.scheme}|%{json}",
        &format!("{addr}/ok"),
    ])
    .await;
    assert!(wo_out.status.success());
    let wo_str = String::from_utf8_lossy(&wo_out.stdout);
    assert!(wo_str.contains("|http|{"));
    assert!(wo_str.contains("\"errormsg\":null"));

    // Bogus --interface returns error cleanly (exit 45 = InterfaceFailed)
    let if_err = run_rcurl(&["-s", "--interface", "no_such_iface_99", &format!("{base}/ok")]).await;
    assert_eq!(if_err.status.code(), Some(45));

    // -sS suppresses normal stderr unless error; combined -s in config suppresses errors cleanly
    let bad_if = run_rcurl(&["-sS", "--interface", "no_such_iface_99", &format!("{base}/ok")]).await;
    assert!(!bad_if.stderr.is_empty());

    // Live TLS test for --sigalgs (accept valid ECDSA+SHA256, reject RSA-only against ECDSA cert)
    let pki = generate_test_pki();
    let ca_pem_path = dir.path().join("ca.pem");
    fs::write(&ca_pem_path, &pki.ca_pem).unwrap();

    let tls_cfg = server_tls_config(&pki, vec![b"http/1.1".to_vec()]);
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = tls_listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut s) = acc.accept(tcp).await {
                    let mut b = [0u8; 512];
                    let _ = s.read(&mut b).await;
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\ntls-ok")
                        .await;
                }
            });
        }
    });

    let tls_ok = run_rcurl(&[
        "-s",
        "--cacert",
        ca_pem_path.to_str().unwrap(),
        "--resolve",
        &format!("localhost:{}:127.0.0.1", tls_addr.port()),
        "--sigalgs",
        "ECDSA+SHA256:ECDSA+SHA384",
        &format!("https://localhost:{}/", tls_addr.port()),
    ])
    .await;
    assert!(tls_ok.status.success());
    assert_eq!(tls_ok.stdout, b"tls-ok");

    let tls_bad_sig = run_rcurl(&[
        "-s",
        "--cacert",
        ca_pem_path.to_str().unwrap(),
        "--resolve",
        &format!("localhost:{}:127.0.0.1", tls_addr.port()),
        "--sigalgs",
        "RSA+SHA256",
        &format!("https://localhost:{}/", tls_addr.port()),
    ])
    .await;
    assert!(!tls_bad_sig.status.success());
}

#[test]
fn test_ffi_full_abi_parity() {
    extern "C" fn capture_write(
        ptr: *const c_char,
        size: usize,
        nmemb: usize,
        userdata: *mut c_void,
    ) -> usize {
        let total = size * nmemb;
        let out = unsafe { &mut *(userdata as *mut Vec<u8>) };
        out.extend_from_slice(unsafe { std::slice::from_raw_parts(ptr as *const u8, total) });
        total
    }
    extern "C" fn dbg_cb(
        _handle: *mut c_void,
        kind: c_int,
        _data: *mut c_char,
        size: usize,
        userdata: *mut c_void,
    ) -> c_int {
        let cnt = unsafe { &*(userdata as *const AtomicUsize) };
        if size > 0 && kind >= 0 {
            cnt.fetch_add(1, Ordering::Relaxed);
        }
        0
    }
    extern "C" fn xfer_cb(
        userdata: *mut c_void,
        _dltotal: i64,
        _dlnow: i64,
        _ultotal: i64,
        _ulnow: i64,
    ) -> c_int {
        let cnt = unsafe { &*(userdata as *const AtomicUsize) };
        cnt.fetch_add(1, Ordering::Relaxed);
        0
    }
    extern "C" fn share_lock(
        _handle: *mut c_void,
        _data: c_int,
        _access: c_int,
        userdata: *mut c_void,
    ) {
        let cnt = unsafe { &*(userdata as *const AtomicUsize) };
        cnt.fetch_add(1, Ordering::Relaxed);
    }
    extern "C" fn share_unlock(_handle: *mut c_void, _data: c_int, userdata: *mut c_void) {
        let cnt = unsafe { &*(userdata as *const AtomicUsize) };
        cnt.fetch_add(1, Ordering::Relaxed);
    }

    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async move {
            // 1. Live HTTP server with Set-Cookie, Retry-After, Last-Modified, 160ms /slow endpoints
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 8192];
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        let req = String::from_utf8_lossy(&buf[..n]).to_string();
                        let path = req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/");
                        if path.starts_with("/slow/") {
                            tokio::time::sleep(Duration::from_millis(160)).await;
                            let _ = sock
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nslow")
                                .await;
                            return;
                        }
                        if path == "/binpost" {
                            let cl: usize = req
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.trim()
                                        .eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse::<usize>().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            let mut total = n;
                            let hdr_end = buf[..total]
                                .windows(4)
                                .position(|w| w == b"\r\n\r\n")
                                .unwrap_or(total);
                            while total < hdr_end + 4 + cl {
                                let prev = total;
                                buf.resize(prev + 4096, 0);
                                let more = sock.read(&mut buf[prev..]).await.unwrap_or(0);
                                if more == 0 {
                                    buf.truncate(prev);
                                    break;
                                }
                                total = prev + more;
                                buf.truncate(total);
                            }
                            let body = &buf[hdr_end + 4..(hdr_end + 4 + cl).min(total)];
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nSet-Cookie: sid=xyz; Path=/\r\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\nRetry-After: 42\r\nContent-Length: {}\r\n\r\n",
                                body.len()
                            );
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            let _ = sock.write_all(body).await;
                            return;
                        }
                        if path == "/raw" {
                            if req.starts_with("PING_RAW") {
                                let _ = sock.write_all(b"PONG_RAW").await;
                            }
                            return;
                        }
                        let has_cookie = req.to_ascii_lowercase().contains("cookie: sid=xyz");
                        let out = format!("cookie={has_cookie}");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{out}",
                            out.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    });
                }
            });

            // 2. Live WebSocket server
            let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let ws_addr = ws_listener.local_addr().unwrap();
            tokio::spawn(async move {
                if let Ok((tcp, _)) = ws_listener.accept().await
                    && let Ok(mut ws) = accept_async(tcp).await
                {
                    while let Some(Ok(msg)) = ws.next().await {
                        if let Message::Text(t) = msg {
                            let _ = ws.send(Message::Text(format!("echo:{t}").into())).await;
                            break;
                        }
                    }
                }
            });

            addr_tx.send((addr, ws_addr)).unwrap();
            std::future::pending::<()>().await;
        });
    });
    let (addr, ws_addr) = addr_rx.recv().unwrap();

    unsafe {
        // A. EASY_OPTIONS table lookup & iteration
        assert!(!rcurl::ffi::curl_easy_option_by_name(c"CAINFO_BLOB".as_ptr()).is_null());
        assert!(!rcurl::ffi::curl_easy_option_by_id(40309).is_null());
        let mut opt_ptr = rcurl::ffi::curl_easy_option_next(ptr::null());
        let mut opt_count = 0usize;
        while !opt_ptr.is_null() {
            opt_count += 1;
            opt_ptr = rcurl::ffi::curl_easy_option_next(opt_ptr);
        }
        assert!(opt_count >= 100);

        // B. CURLU parts & flags (ZONEID, OPTIONS, PATH_AS_IS, DISALLOW_USER, GET_EMPTY, NO_DEFAULT_PORT)
        let curlu = rcurl::ffi::curl_url();
        assert_eq!(
            rcurl::ffi::curl_url_set(curlu, 0, c"http://user:pw@localhost:80/a/../b?".as_ptr(), 1 << 4),
            0
        );
        let mut p: *mut c_char = ptr::null_mut();
        assert_eq!(rcurl::ffi::curl_url_get(curlu, 7, &mut p, 0), 0);
        assert_eq!(CStr::from_ptr(p).to_str().unwrap(), "/a/../b");
        rcurl::ffi::curl_free(p as *mut c_void);
        assert_eq!(rcurl::ffi::curl_url_get(curlu, 8, &mut p, 1 << 14), 0);
        assert_eq!(CStr::from_ptr(p).to_str().unwrap(), "");
        rcurl::ffi::curl_free(p as *mut c_void);
        assert_eq!(rcurl::ffi::curl_url_get(curlu, 6, &mut p, 1 << 1), 15);
        assert_eq!(
            rcurl::ffi::curl_url_set(curlu, 0, c"http://user:pw@localhost/".as_ptr(), 1 << 5),
            8
        );
        assert_eq!(
            rcurl::ffi::curl_url_set(curlu, 0, c"http://[fe80::1%25eth0]/".as_ptr(), 0),
            0
        );
        assert_eq!(rcurl::ffi::curl_url_get(curlu, 10, &mut p, 0), 0);
        assert_eq!(CStr::from_ptr(p).to_str().unwrap(), "eth0");
        rcurl::ffi::curl_free(p as *mut c_void);
        assert_eq!(rcurl::ffi::curl_url_set(curlu, 4, c"type=a".as_ptr(), 0), 0);
        assert_eq!(rcurl::ffi::curl_url_get(curlu, 4, &mut p, 0), 0);
        assert_eq!(CStr::from_ptr(p).to_str().unwrap(), "type=a");
        rcurl::ffi::curl_free(p as *mut c_void);
        rcurl::ffi::curl_url_cleanup(curlu);

        // C. Share lock/unlock + cookies shared across easy handles + binary POSTFIELDSIZE + info checks
        let share = rcurl::ffi::curl_share_init();
        let lock_hits = AtomicUsize::new(0);
        assert_eq!(curl_share_setopt(share, 1, 2 as c_long), 0); // SHARE COOKIE
        assert_eq!(curl_share_setopt(share, 1, 5 as c_long), 0); // SHARE CONNECT
        assert_eq!(curl_share_setopt(share, 3, share_lock as *const c_void), 0);
        assert_eq!(curl_share_setopt(share, 4, share_unlock as *const c_void), 0);
        assert_eq!(
            curl_share_setopt(share, 5, &lock_hits as *const AtomicUsize as *const c_void),
            0
        );

        let e1 = rcurl::ffi::curl_easy_init();
        let u1 = CString::new(format!("http://{addr}/binpost")).unwrap();
        let bin_payload = b"ab\0cd\xfe";
        let mut cap1: Vec<u8> = Vec::new();
        let dbg_hits = AtomicUsize::new(0);
        let xfer_hits = AtomicUsize::new(0);
        assert_eq!(curl_easy_setopt(e1, 10002, u1.as_ptr()), 0);
        assert_eq!(curl_easy_setopt(e1, 10100, share), 0);
        assert_eq!(curl_easy_setopt(e1, 47, 1 as c_long), 0); // POST
        assert_eq!(curl_easy_setopt(e1, 60, bin_payload.len() as c_long), 0); // POSTFIELDSIZE
        assert_eq!(curl_easy_setopt(e1, 10015, bin_payload.as_ptr()), 0); // POSTFIELDS
        assert_eq!(curl_easy_setopt(e1, 20011, capture_write as *const c_void), 0);
        assert_eq!(curl_easy_setopt(e1, 10001, &mut cap1 as *mut Vec<u8>), 0);
        assert_eq!(curl_easy_setopt(e1, 41, 1 as c_long), 0); // VERBOSE
        assert_eq!(curl_easy_setopt(e1, 43, 0 as c_long), 0); // NOPROGRESS = 0
        assert_eq!(curl_easy_setopt(e1, 20094, dbg_cb as *const c_void), 0);
        assert_eq!(curl_easy_setopt(e1, 10095, &dbg_hits as *const AtomicUsize), 0);
        assert_eq!(curl_easy_setopt(e1, 20219, xfer_cb as *const c_void), 0);
        assert_eq!(curl_easy_setopt(e1, 10057, &xfer_hits as *const AtomicUsize), 0);
        assert_eq!(rcurl::ffi::curl_easy_perform(e1), 0);
        assert_eq!(cap1, bin_payload);
        assert!(dbg_hits.load(Ordering::Relaxed) > 0);
        assert!(xfer_hits.load(Ordering::Relaxed) > 0);
        assert!(lock_hits.load(Ordering::Relaxed) >= 4);

        let mut ft: i64 = -1;
        let mut cl_dl: i64 = -1;
        let mut retry_after: i64 = 0;
        let mut size_dl_d: c_double = 0.0;
        let mut cookies_out: *mut rcurl::ffi::CurlSlist = ptr::null_mut();
        assert_eq!(curl_easy_getinfo(e1, 0x60000e, &mut ft), 0);
        assert!(ft > 1_400_000_000);
        assert_eq!(curl_easy_getinfo(e1, 0x60000f, &mut cl_dl), 0);
        assert_eq!(cl_dl, bin_payload.len() as i64);
        assert_eq!(curl_easy_getinfo(e1, 0x600039, &mut retry_after), 0);
        assert_eq!(retry_after, 42);
        assert_eq!(curl_easy_getinfo(e1, 0x300008, &mut size_dl_d), 0);
        assert_eq!(size_dl_d as usize, bin_payload.len());
        assert_eq!(curl_easy_getinfo(e1, 0x40001c, &mut cookies_out), 0);
        assert!(!cookies_out.is_null());
        rcurl::ffi::curl_slist_free_all(cookies_out);

        // Second easy handle sharing cookies receives cookie=true automatically
        let e2 = rcurl::ffi::curl_easy_init();
        let u2 = CString::new(format!("http://{addr}/checkcookie")).unwrap();
        let mut cap2: Vec<u8> = Vec::new();
        assert_eq!(curl_easy_setopt(e2, 10002, u2.as_ptr()), 0);
        assert_eq!(curl_easy_setopt(e2, 10100, share), 0);
        assert_eq!(curl_easy_setopt(e2, 20011, capture_write as *const c_void), 0);
        assert_eq!(curl_easy_setopt(e2, 10001, &mut cap2 as *mut Vec<u8>), 0);
        assert_eq!(rcurl::ffi::curl_easy_perform(e2), 0);
        assert_eq!(cap2, b"cookie=true");
        rcurl::ffi::curl_easy_cleanup(e1);
        rcurl::ffi::curl_easy_cleanup(e2);
        rcurl::ffi::curl_share_cleanup(share);

        // D. Concurrent curl_multi_perform across two 160ms endpoints finishes in <280ms
        let m = rcurl::ffi::curl_multi_init();
        let m1 = rcurl::ffi::curl_easy_init();
        let m2 = rcurl::ffi::curl_easy_init();
        let su1 = CString::new(format!("http://{addr}/slow/1")).unwrap();
        let su2 = CString::new(format!("http://{addr}/slow/2")).unwrap();
        let mut mc1: Vec<u8> = Vec::new();
        let mut mc2: Vec<u8> = Vec::new();
        curl_easy_setopt(m1, 10002, su1.as_ptr());
        curl_easy_setopt(m1, 20011, capture_write as *const c_void);
        curl_easy_setopt(m1, 10001, &mut mc1 as *mut Vec<u8>);
        curl_easy_setopt(m2, 10002, su2.as_ptr());
        curl_easy_setopt(m2, 20011, capture_write as *const c_void);
        curl_easy_setopt(m2, 10001, &mut mc2 as *mut Vec<u8>);
        rcurl::ffi::curl_multi_add_handle(m, m1);
        rcurl::ffi::curl_multi_add_handle(m, m2);
        let t0 = Instant::now();
        let mut running: c_int = 0;
        assert_eq!(rcurl::ffi::curl_multi_perform(m, &mut running), 0);
        let elapsed = t0.elapsed();
        assert!(elapsed < Duration::from_millis(290), "multi took {elapsed:?}");
        assert_eq!(mc1, b"slow");
        assert_eq!(mc2, b"slow");
        rcurl::ffi::curl_multi_cleanup(m);
        rcurl::ffi::curl_easy_cleanup(m1);
        rcurl::ffi::curl_easy_cleanup(m2);

        // E. CONNECT_ONLY=1 + ACTIVESOCKET + curl_easy_send / curl_easy_recv
        let raw_e = rcurl::ffi::curl_easy_init();
        let raw_u = CString::new(format!("http://{addr}/raw")).unwrap();
        curl_easy_setopt(raw_e, 10002, raw_u.as_ptr());
        curl_easy_setopt(raw_e, 141, 1 as c_long); // CONNECT_ONLY = 1
        assert_eq!(rcurl::ffi::curl_easy_perform(raw_e), 0);
        let mut sock_fd: c_int = -1;
        assert_eq!(curl_easy_getinfo(raw_e, 0x50002c, &mut sock_fd), 0);
        assert!(sock_fd >= 0);
        let msg = b"PING_RAW /raw HTTP/1.1\r\nHost: x\r\n\r\n";
        let mut sent_n: usize = 0;
        assert_eq!(
            rcurl::ffi::curl_easy_send(raw_e, msg.as_ptr() as *const c_void, msg.len(), &mut sent_n),
            0
        );
        assert_eq!(sent_n, msg.len());
        let mut rbuf = [0u8; 32];
        let mut recvd_n: usize = 0;
        assert_eq!(
            rcurl::ffi::curl_easy_recv(raw_e, rbuf.as_mut_ptr() as *mut c_void, rbuf.len(), &mut recvd_n),
            0
        );
        assert_eq!(&rbuf[..recvd_n], b"PONG_RAW");
        rcurl::ffi::curl_easy_cleanup(raw_e);

        // F. CONNECT_ONLY=2 + curl_ws_send / curl_ws_recv / curl_ws_meta
        let ws_e = rcurl::ffi::curl_easy_init();
        let ws_u = CString::new(format!("ws://{ws_addr}/chat")).unwrap();
        curl_easy_setopt(ws_e, 10002, ws_u.as_ptr());
        curl_easy_setopt(ws_e, 141, 2 as c_long); // CONNECT_ONLY = 2
        assert_eq!(rcurl::ffi::curl_easy_perform(ws_e), 0);
        let mut ws_sent: usize = 0;
        assert_eq!(
            rcurl::ffi::curl_ws_send(ws_e, b"hi-ws".as_ptr() as *const c_void, 5, &mut ws_sent, 0, 1 << 0),
            0
        );
        assert_eq!(ws_sent, 5);
        let mut ws_buf = [0u8; 4];
        let mut ws_recvd: usize = 0;
        let mut meta_ptr: *const rcurl::ffi::CurlWsFrame = ptr::null();
        assert_eq!(
            rcurl::ffi::curl_ws_recv(ws_e, ws_buf.as_mut_ptr() as *mut c_void, ws_buf.len(), &mut ws_recvd, &mut meta_ptr),
            0
        );
        assert_eq!(&ws_buf[..ws_recvd], b"echo");
        assert!((*meta_ptr).bytesleft > 0);
        let mut ws_buf2 = [0u8; 16];
        let mut ws_recvd2: usize = 0;
        assert_eq!(
            rcurl::ffi::curl_ws_recv(ws_e, ws_buf2.as_mut_ptr() as *mut c_void, ws_buf2.len(), &mut ws_recvd2, &mut meta_ptr),
            0
        );
        assert_eq!(&ws_buf2[..ws_recvd2], b":hi-ws");
        assert_eq!((*meta_ptr).bytesleft, 0);
        assert!(!rcurl::ffi::curl_ws_meta(ws_e).is_null());
        rcurl::ffi::curl_easy_cleanup(ws_e);

        // G. curl_formadd + curl_formfree
        let mut post: *mut c_void = ptr::null_mut();
        let mut last: *mut c_void = ptr::null_mut();
        assert_eq!(
            curl_formadd(&mut post, &mut last, 1 as c_int, c"f1".as_ptr(), 4 as c_int, c"v1".as_ptr(), 17 as c_int),
            0
        );
        assert!(!post.is_null());
        let fe = rcurl::ffi::curl_easy_init();
        assert_eq!(curl_easy_setopt(fe, 10024, post), 0); // CURLOPT_HTTPPOST
        rcurl::ffi::curl_easy_cleanup(fe);
        curl_formfree(post);
    }
}
