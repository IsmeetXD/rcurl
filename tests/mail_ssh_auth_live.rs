use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};
use base64::Engine;
use hmac::{Hmac, Mac};
use md5::{Digest as _, Md5};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rcurl::ffi::{curl_easy_cleanup, curl_easy_init, curl_easy_perform};
use russh::keys::agent::client::AgentClient;
use russh::keys::agent::server as agent_server;
use russh::keys::ssh_key::LineEnding;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::{PrivateKey, PublicKeyBase64};
use russh::server::{Auth, Msg, Server as _, Session};
use russh::{Channel, ChannelId};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, FileMode, Handle, Name, OpenFlags, Status, StatusCode,
    Version,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::Sha256;
use std::borrow::Cow;
use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::process::Output;
use std::sync::{Arc, Mutex};
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

fn rcurl_bin() -> &'static str {
    env!("CARGO_BIN_EXE_rcurl")
}

async fn run_rcurl(args: &[&str]) -> Output {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    tokio::task::spawn_blocking(move || {
        std::process::Command::new(rcurl_bin())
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

trait AsyncRw: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncRw for T {}

struct TestTls {
    ca_pem: String,
    acceptor: TlsAcceptor,
}

fn make_test_tls() -> TestTls {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.distinguished_name = DistinguishedName::new();
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut srv_params =
        CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()]).unwrap();
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(srv_cert.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_key.serialize_der())),
        )
        .unwrap();

    TestTls {
        ca_pem: ca_cert.pem(),
        acceptor: TlsAcceptor::from(Arc::new(cfg)),
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------------
// 1. Live SMTP & SMTPS Server
// ---------------------------------------------------------------------------

#[derive(Default)]
struct SmtpLog {
    used_tls: bool,
    auth_mech: String,
    mail_from: String,
    rcpts: Vec<String>,
    body: String,
}

async fn spawn_smtp_server(
    acceptor: Option<TlsAcceptor>,
    implicit_tls: bool,
    log: Arc<Mutex<Vec<SmtpLog>>>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            let log = log.clone();
            tokio::spawn(async move {
                let mut stream: Box<dyn AsyncRw> = if implicit_tls {
                    let Some(a) = acc.clone() else { return };
                    match a.accept(tcp).await {
                        Ok(tls) => Box::new(tls),
                        Err(_) => return,
                    }
                } else {
                    Box::new(tcp)
                };
                let mut cur = SmtpLog {
                    used_tls: implicit_tls,
                    ..SmtpLog::default()
                };
                let _ = stream.write_all(b"220 mail.test ESMTP\r\n").await;
                let mut reader = BufReader::new(stream);
                let mut authed = false;
                let mut line = String::new();
                loop {
                    line.clear();
                    let n = reader.read_line(&mut line).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    let cmd_trim = line.trim_end_matches(['\r', '\n']);
                    let upper = cmd_trim.to_ascii_uppercase();
                    let s = reader.get_mut();
                    if upper.starts_with("EHLO ") || upper.starts_with("HELO ") {
                        let _ = s
                            .write_all(
                                b"250-mail.test\r\n250-STARTTLS\r\n250-SMTPUTF8\r\n250 AUTH CRAM-MD5 PLAIN LOGIN\r\n",
                            )
                            .await;
                    } else if upper == "STARTTLS" {
                        let _ = s.write_all(b"220 Ready to start TLS\r\n").await;
                        let inner = reader.into_inner();
                        let Some(a) = acc.clone() else { return };
                        let tls = match a.accept(inner).await {
                            Ok(t) => t,
                            Err(_) => return,
                        };
                        cur.used_tls = true;
                        reader = BufReader::new(Box::new(tls));
                    } else if upper.starts_with("AUTH ") {
                        let parts: Vec<&str> = cmd_trim.splitn(3, ' ').collect();
                        let mech = parts.get(1).copied().unwrap_or("").to_ascii_uppercase();
                        cur.auth_mech = mech.clone();
                        match mech.as_str() {
                            "PLAIN" => {
                                let b64 = if let Some(ir) = parts.get(2) {
                                    (*ir).to_string()
                                } else {
                                    let _ = s.write_all(b"334 \r\n").await;
                                    let mut resp = String::new();
                                    let _ = reader.read_line(&mut resp).await;
                                    resp.trim().to_string()
                                };
                                let raw = base64::engine::general_purpose::STANDARD
                                    .decode(b64.trim())
                                    .unwrap_or_default();
                                let s = reader.get_mut();
                                if raw == b"zid\0alice\0secret" || raw == b"\0alice\0secret" {
                                    authed = true;
                                    let _ = s.write_all(b"235 Authentication successful\r\n").await;
                                } else {
                                    let _ = s.write_all(b"535 Invalid credentials\r\n").await;
                                }
                            }
                            "CRAM-MD5" => {
                                let chal = "<cram-123@mail.test>";
                                let b64_chal = base64::engine::general_purpose::STANDARD.encode(chal);
                                let _ = s.write_all(format!("334 {b64_chal}\r\n").as_bytes()).await;
                                let mut resp = String::new();
                                let _ = reader.read_line(&mut resp).await;
                                let dec = String::from_utf8(
                                    base64::engine::general_purpose::STANDARD
                                        .decode(resp.trim())
                                        .unwrap_or_default(),
                                )
                                .unwrap_or_default();
                                let mut mac = <Hmac<Md5>>::new_from_slice(b"secret").unwrap();
                                mac.update(chal.as_bytes());
                                let expected = format!("alice {}", hex_lower(&mac.finalize().into_bytes()));
                                let s = reader.get_mut();
                                if dec == expected {
                                    authed = true;
                                    let _ = s.write_all(b"235 CRAM-MD5 OK\r\n").await;
                                } else {
                                    let _ = s.write_all(b"535 CRAM-MD5 failed\r\n").await;
                                }
                            }
                            _ => {
                                let _ = s.write_all(b"504 Unsupported mech\r\n").await;
                            }
                        }
                    } else if upper.starts_with("MAIL FROM:") {
                        if !authed {
                            let _ = s.write_all(b"530 Auth required\r\n").await;
                            continue;
                        }
                        cur.mail_from = cmd_trim[10..].to_string();
                        let _ = s.write_all(b"250 Ok\r\n").await;
                    } else if upper.starts_with("RCPT TO:") {
                        let rcpt = cmd_trim[8..].trim();
                        if rcpt.contains("bad@") {
                            let _ = s.write_all(b"550 User unknown\r\n").await;
                        } else {
                            cur.rcpts.push(rcpt.to_string());
                            let _ = s.write_all(b"250 Ok\r\n").await;
                        }
                    } else if upper == "DATA" {
                        let _ = s.write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n").await;
                        let mut body = String::new();
                        let mut dline = String::new();
                        loop {
                            dline.clear();
                            let n = reader.read_line(&mut dline).await.unwrap_or(0);
                            if n == 0 {
                                break;
                            }
                            let trimmed = dline.trim_end_matches(['\r', '\n']);
                            if trimmed == "." {
                                break;
                            }
                            let unstuffed = trimmed.strip_prefix('.').unwrap_or(trimmed);
                            body.push_str(unstuffed);
                            body.push('\n');
                        }
                        cur.body = body;
                        let _ = reader.get_mut().write_all(b"250 Queued\r\n").await;
                    } else if upper == "QUIT" {
                        let _ = s.write_all(b"221 Bye\r\n").await;
                        break;
                    } else {
                        let _ = s.write_all(b"500 Unknown command\r\n").await;
                    }
                }
                log.lock().unwrap().push(cur);
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_smtp_starttls_and_smtps_cram_md5_and_plain() {
    let tls = make_test_tls();
    let dir = tempdir().unwrap();
    let ca_path = dir.path().join("ca.pem");
    fs::write(&ca_path, &tls.ca_pem).unwrap();

    let eml_path = dir.path().join("msg.eml");
    fs::write(&eml_path, "Subject: Test\r\n\r\nHello SMTP!\r\n.dot-line\r\n").unwrap();

    let logs = Arc::new(Mutex::new(Vec::new()));
    let smtp_addr = spawn_smtp_server(Some(tls.acceptor.clone()), false, logs.clone()).await;

    // 1. STARTTLS + CRAM-MD5 + allowfails + dot stuffing
    let url = format!("smtp://localhost:{}/client.domain", smtp_addr.port());
    let out = run_rcurl(&[
        "--ssl-reqd",
        "--cacert",
        ca_path.to_str().unwrap(),
        "--user",
        "alice:secret",
        "--mail-from",
        "alice@example.com",
        "--mail-rcpt",
        "bad@example.com",
        "--mail-rcpt",
        "bob@example.com",
        "--mail-rcpt-allowfails",
        "--mail-auth",
        "alice@example.com",
        "-T",
        eml_path.to_str().unwrap(),
        &url,
    ])
    .await;
    assert!(
        out.status.success(),
        "SMTP STARTTLS failed: {:?}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. SMTPS implicit TLS + PLAIN + --sasl-ir + --sasl-authzid
    let smtps_addr = spawn_smtp_server(Some(tls.acceptor.clone()), true, logs.clone()).await;
    let url2 = format!("smtps://localhost:{}", smtps_addr.port());
    let out2 = run_rcurl(&[
        "--cacert",
        ca_path.to_str().unwrap(),
        "--user",
        "alice:secret",
        "--login-options",
        "AUTH=PLAIN",
        "--sasl-authzid",
        "zid",
        "--sasl-ir",
        "--mail-from",
        "alice@example.com",
        "--mail-rcpt",
        "bob@example.com",
        "-T",
        eml_path.to_str().unwrap(),
        &url2,
    ])
    .await;
    assert!(
        out2.status.success(),
        "SMTPS failed: {:?}",
        String::from_utf8_lossy(&out2.stderr)
    );

    let recorded = logs.lock().unwrap();
    assert_eq!(recorded.len(), 2);
    assert!(recorded[0].used_tls);
    assert_eq!(recorded[0].auth_mech, "CRAM-MD5");
    assert!(recorded[0].mail_from.contains("AUTH=<alice@example.com>"));
    assert_eq!(recorded[0].rcpts, vec!["<bob@example.com>"]);
    assert!(recorded[0].body.contains("\n.dot-line\n"));

    assert!(recorded[1].used_tls);
    assert_eq!(recorded[1].auth_mech, "PLAIN");
}

// ---------------------------------------------------------------------------
// 2. Live IMAP & IMAPS Server
// ---------------------------------------------------------------------------

async fn spawn_imap_server(acceptor: Option<TlsAcceptor>, implicit_tls: bool) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let store: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(vec![
        b"From: a@test\r\nSubject: First\r\n\r\nBody-with-{42}-and-)parens!\r\n".to_vec(),
    ]));

    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            let store = store.clone();
            tokio::spawn(async move {
                let mut stream: Box<dyn AsyncRw> = if implicit_tls {
                    let Some(a) = acc.clone() else { return };
                    match a.accept(tcp).await {
                        Ok(t) => Box::new(t),
                        Err(_) => return,
                    }
                } else {
                    Box::new(tcp)
                };
                let _ = stream
                    .write_all(b"* OK [CAPABILITY IMAP4rev1 STARTTLS SASL-IR AUTH=PLAIN AUTH=CRAM-MD5] Test IMAP\r\n")
                    .await;
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                loop {
                    line.clear();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let trim = line.trim_end_matches(['\r', '\n']);
                    let mut sp = trim.splitn(3, ' ');
                    let tag = sp.next().unwrap_or("A001").to_string();
                    let cmd = sp.next().unwrap_or("").to_ascii_uppercase();
                    let rest = sp.next().unwrap_or("").to_string();
                    let s = reader.get_mut();
                    match cmd.as_str() {
                        "CAPABILITY" => {
                            let _ = s
                                .write_all(b"* CAPABILITY IMAP4rev1 STARTTLS SASL-IR AUTH=PLAIN AUTH=CRAM-MD5\r\n")
                                .await;
                            let _ = s.write_all(format!("{tag} OK CAPABILITY completed\r\n").as_bytes()).await;
                        }
                        "STARTTLS" => {
                            let _ = s.write_all(format!("{tag} OK Begin TLS\r\n").as_bytes()).await;
                            let inner = reader.into_inner();
                            let Some(a) = acc.clone() else { return };
                            let tls = match a.accept(inner).await {
                                Ok(t) => t,
                                Err(_) => return,
                            };
                            reader = BufReader::new(Box::new(tls));
                        }
                        "AUTHENTICATE" | "LOGIN" => {
                            let _ = s.write_all(format!("{tag} OK Logged in\r\n").as_bytes()).await;
                        }
                        "SELECT" => {
                            let _ = s.write_all(b"* 1 EXISTS\r\n* OK [UIDVALIDITY 99] Ok\r\n").await;
                            let _ = s.write_all(format!("{tag} OK [READ-WRITE] SELECT completed\r\n").as_bytes()).await;
                        }
                        "LIST" => {
                            let _ = s.write_all(b"* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n").await;
                            let _ = s.write_all(format!("{tag} OK LIST completed\r\n").as_bytes()).await;
                        }
                        "SEARCH" => {
                            let _ = s.write_all(b"* SEARCH 1 42\r\n").await;
                            let _ = s.write_all(format!("{tag} OK SEARCH completed\r\n").as_bytes()).await;
                        }
                        "UID" => {
                            let msg = store.lock().unwrap()[0].clone();
                            let hdr = format!("* 1 FETCH (UID 42 BODY[] {{{}}}\r\n", msg.len());
                            let _ = s.write_all(hdr.as_bytes()).await;
                            let _ = s.write_all(&msg).await;
                            let _ = s.write_all(b")\r\n").await;
                            let _ = s.write_all(format!("{tag} OK UID FETCH completed\r\n").as_bytes()).await;
                        }
                        "APPEND" => {
                            let sz: usize = rest
                                .rsplit_once('{')
                                .and_then(|(_, b)| b.strip_suffix('}'))
                                .and_then(|n| n.parse().ok())
                                .unwrap_or(0);
                            let _ = s.write_all(b"+ Ready for literal data\r\n").await;
                            let mut buf = vec![0u8; sz];
                            let _ = reader.read_exact(&mut buf).await;
                            let mut crlf = String::new();
                            let _ = reader.read_line(&mut crlf).await;
                            store.lock().unwrap().push(buf);
                            let _ = reader
                                .get_mut()
                                .write_all(format!("{tag} OK APPEND completed\r\n").as_bytes())
                                .await;
                        }
                        "LOGOUT" => {
                            let _ = s.write_all(b"* BYE Logout\r\n").await;
                            let _ = s.write_all(format!("{tag} OK LOGOUT completed\r\n").as_bytes()).await;
                            break;
                        }
                        _ => {
                            let _ = s.write_all(format!("{tag} BAD Unsupported\r\n").as_bytes()).await;
                        }
                    }
                }
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_imap_and_imaps_fetch_list_append_search() {
    let tls = make_test_tls();
    let dir = tempdir().unwrap();
    let ca_path = dir.path().join("ca.pem");
    fs::write(&ca_path, &tls.ca_pem).unwrap();

    let imap_addr = spawn_imap_server(Some(tls.acceptor.clone()), false).await;
    // Fetch message with UIDVALIDITY & UID
    let url = format!("imap://alice:secret@localhost:{}/INBOX;UIDVALIDITY=99/;UID=42", imap_addr.port());
    let out = run_rcurl(&["--ssl-reqd", "--cacert", ca_path.to_str().unwrap(), &url]).await;
    assert!(out.status.success(), "IMAP fetch failed: {:?}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Body-with-{42}-and-)parens!"));

    // SEARCH query on IMAPS
    let imaps_addr = spawn_imap_server(Some(tls.acceptor.clone()), true).await;
    let search_url = format!("imaps://alice:secret@localhost:{}/INBOX?ALL", imaps_addr.port());
    let out_s = run_rcurl(&["--cacert", ca_path.to_str().unwrap(), &search_url]).await;
    assert!(out_s.status.success());
    assert!(String::from_utf8_lossy(&out_s.stdout).contains("* SEARCH 1 42"));

    // APPEND upload
    let up_file = dir.path().join("append.eml");
    fs::write(&up_file, "Subject: Appended\r\n\r\nNew msg").unwrap();
    let append_url = format!("imaps://alice:secret@localhost:{}/INBOX", imaps_addr.port());
    let out_a = run_rcurl(&[
        "--cacert",
        ca_path.to_str().unwrap(),
        "-T",
        up_file.to_str().unwrap(),
        &append_url,
    ])
    .await;
    assert!(out_a.status.success());
}

// ---------------------------------------------------------------------------
// 3. Live POP3 Server (APOP + RETR + LIST)
// ---------------------------------------------------------------------------

async fn spawn_pop3_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ts = "<12345.999@pop3.test>";
    tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _ = tcp
                    .write_all(format!("+OK POP3 server ready {ts}\r\n").as_bytes())
                    .await;
                let mut reader = BufReader::new(tcp);
                let mut line = String::new();
                let mut authed = false;
                loop {
                    line.clear();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let trim = line.trim_end_matches(['\r', '\n']);
                    let up = trim.to_ascii_uppercase();
                    let s = reader.get_mut();
                    if up == "CAPA" {
                        let _ = s.write_all(b"+OK Capability list follows\r\nUSER\r\nTOP\r\n.\r\n").await;
                    } else if let Some(rest) = trim.strip_prefix("APOP ") {
                        let mut parts = rest.split_whitespace();
                        let u = parts.next().unwrap_or("");
                        let h = parts.next().unwrap_or("");
                        let expect = hex_lower(&Md5::digest(format!("{ts}secret").as_bytes()));
                        if u == "alice" && h == expect {
                            authed = true;
                            let _ = s.write_all(b"+OK APOP maildrop locked\r\n").await;
                        } else {
                            let _ = s.write_all(b"-ERR APOP auth failed\r\n").await;
                        }
                    } else if up == "LIST" {
                        if !authed {
                            let _ = s.write_all(b"-ERR Not authenticated\r\n").await;
                            continue;
                        }
                        let _ = s.write_all(b"+OK 1 messages\r\n1 55\r\n.\r\n").await;
                    } else if up == "RETR 1" {
                        if !authed {
                            let _ = s.write_all(b"-ERR Not authenticated\r\n").await;
                            continue;
                        }
                        let _ = s
                            .write_all(b"+OK 55 octets\r\nFrom: pop@test\r\n\r\nHello POP3!\r\n..escaped-dot\r\n.\r\n")
                            .await;
                    } else if up == "QUIT" {
                        let _ = s.write_all(b"+OK Bye\r\n").await;
                        break;
                    } else {
                        let _ = s.write_all(b"-ERR Unknown\r\n").await;
                    }
                }
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_pop3_apop_retr_and_list() {
    let addr = spawn_pop3_server().await;
    let url_list = format!("pop3://alice:secret@127.0.0.1:{}/", addr.port());
    let out_l = run_rcurl(&["--login-options", "AUTH=APOP", &url_list]).await;
    assert!(out_l.status.success(), "POP3 LIST failed: {:?}", String::from_utf8_lossy(&out_l.stderr));
    assert!(String::from_utf8_lossy(&out_l.stdout).contains("1 55"));

    let url_retr = format!("pop3://alice:secret@127.0.0.1:{}/1", addr.port());
    let out_r = run_rcurl(&["--login-options", "AUTH=APOP", &url_retr]).await;
    assert!(out_r.status.success());
    let txt = String::from_utf8_lossy(&out_r.stdout);
    assert!(txt.contains("Hello POP3!\r\n.escaped-dot\r\n"));
}

// ---------------------------------------------------------------------------
// 4. Live SFTP & SCP Server (via russh + russh-sftp)
// ---------------------------------------------------------------------------

type SftpHandleMap = Arc<Mutex<HashMap<String, (String, Vec<u8>)>>>;

#[derive(Clone)]
struct MemSftpServer {
    files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    handles: SftpHandleMap,
    next_id: Arc<Mutex<u64>>,
}

impl russh_sftp::server::Handler for MemSftpServer {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        Ok(Version::new())
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        let p = if path == "." { "/home/tester".to_string() } else { path };
        Ok(Name {
            id,
            files: vec![File::dummy(p)],
        })
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let files = self.files.lock().unwrap();
        if let Some(data) = files.get(&path) {
            Ok(Attrs {
                id,
                attrs: FileAttributes {
                    size: Some(data.len() as u64),
                    permissions: Some(FileMode::REG.bits() | 0o644),
                    ..FileAttributes::default()
                },
            })
        } else if path == "/" || path == "/home/tester" || files.keys().any(|k| k.starts_with(&format!("{}/", path.trim_end_matches('/')))) {
            Ok(Attrs {
                id,
                attrs: FileAttributes {
                    permissions: Some(FileMode::DIR.bits() | 0o755),
                    ..FileAttributes::default()
                },
            })
        } else {
            Err(StatusCode::NoSuchFile)
        }
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        self.stat(id, path).await
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        let mut nid = self.next_id.lock().unwrap();
        *nid += 1;
        let h = format!("dir-{}", *nid);
        self.handles.lock().unwrap().insert(h.clone(), (format!("DIR:{path}"), Vec::new()));
        Ok(Handle { id, handle: h.into() })
    }

    async fn readdir(&mut self, id: u32, handle: russh_sftp::protocol::SftpHandle) -> Result<Name, Self::Error> {
        let h_str = String::from_utf8_lossy(handle.as_bytes()).to_string();
        let entry = self.handles.lock().unwrap().remove(&h_str);
        let Some((dir_path, _)) = entry else {
            return Err(StatusCode::Eof);
        };
        let prefix = dir_path.strip_prefix("DIR:").unwrap_or("/");
        let norm_prefix = if prefix == "/" {
            "/".to_string()
        } else {
            format!("{}/", prefix.trim_end_matches('/'))
        };
        let mut out = Vec::new();
        for (k, v) in self.files.lock().unwrap().iter() {
            if let Some(rest) = k.strip_prefix(&norm_prefix)
                && !rest.contains('/')
            {
                out.push(File::new(
                    rest.to_string(),
                    FileAttributes {
                        size: Some(v.len() as u64),
                        permissions: Some(FileMode::REG.bits() | 0o644),
                        ..FileAttributes::default()
                    },
                ));
            }
        }
        Ok(Name { id, files: out })
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let data = if pflags.contains(OpenFlags::CREATE) || pflags.contains(OpenFlags::WRITE) {
            if pflags.contains(OpenFlags::TRUNCATE) {
                self.files.lock().unwrap().insert(filename.clone(), Vec::new());
            }
            self.files.lock().unwrap().get(&filename).cloned().unwrap_or_default()
        } else {
            self.files
                .lock()
                .unwrap()
                .get(&filename)
                .cloned()
                .ok_or(StatusCode::NoSuchFile)?
        };
        let mut nid = self.next_id.lock().unwrap();
        *nid += 1;
        let h = format!("file-{}", *nid);
        self.handles.lock().unwrap().insert(h.clone(), (filename, data));
        Ok(Handle { id, handle: h.into() })
    }

    async fn read(
        &mut self,
        id: u32,
        handle: russh_sftp::protocol::SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let h_str = String::from_utf8_lossy(handle.as_bytes()).to_string();
        let handles = self.handles.lock().unwrap();
        let Some((_, data)) = handles.get(&h_str) else {
            return Err(StatusCode::Failure);
        };
        let off = offset as usize;
        if off >= data.len() {
            return Err(StatusCode::Eof);
        }
        let end = (off + len as usize).min(data.len());
        Ok(Data {
            id,
            data: data[off..end].to_vec(),
        })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: russh_sftp::protocol::SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let h_str = String::from_utf8_lossy(handle.as_bytes()).to_string();
        let mut handles = self.handles.lock().unwrap();
        let Some((path, buf)) = handles.get_mut(&h_str) else {
            return Err(StatusCode::Failure);
        };
        let off = offset as usize;
        if buf.len() < off + data.len() {
            buf.resize(off + data.len(), 0);
        }
        buf[off..off + data.len()].copy_from_slice(&data);
        self.files.lock().unwrap().insert(path.clone(), buf.clone());
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: String::new(),
            language_tag: "en-US".to_string(),
        })
    }

    async fn close(&mut self, id: u32, handle: russh_sftp::protocol::SftpHandle) -> Result<Status, Self::Error> {
        let h_str = String::from_utf8_lossy(handle.as_bytes()).to_string();
        self.handles.lock().unwrap().remove(&h_str);
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: String::new(),
            language_tag: "en-US".to_string(),
        })
    }

    async fn mkdir(&mut self, id: u32, _path: String, _attrs: FileAttributes) -> Result<Status, Self::Error> {
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: String::new(),
            language_tag: "en-US".to_string(),
        })
    }

    async fn rename(&mut self, id: u32, old: String, new: String) -> Result<Status, Self::Error> {
        let mut files = self.files.lock().unwrap();
        if let Some(d) = files.remove(&old) {
            files.insert(new, d);
            Ok(Status {
                id,
                status_code: StatusCode::Ok,
                error_message: String::new(),
                language_tag: "en-US".to_string(),
            })
        } else {
            Err(StatusCode::NoSuchFile)
        }
    }
}

struct TestSshServer {
    files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    accepted_pubkey: russh::keys::PublicKey,
}

impl russh::server::Server for TestSshServer {
    type Handler = TestSshConn;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self::Handler {
        TestSshConn {
            files: self.files.clone(),
            accepted_pubkey: self.accepted_pubkey.clone(),
            channels: HashMap::new(),
        }
    }
}

struct TestSshConn {
    files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    accepted_pubkey: russh::keys::PublicKey,
    channels: HashMap<ChannelId, Channel<Msg>>,
}

impl russh::server::Handler for TestSshConn {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == "tester" && password == "sshpass" {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if user == "tester" && key.public_key == &self.accepted_pubkey {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<russh::server::Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        if user != "kbuser" {
            return Ok(Auth::reject());
        }
        match response {
            None => Ok(Auth::Partial {
                name: Cow::Borrowed("Auth"),
                instructions: Cow::Borrowed("Enter password"),
                prompts: Cow::Owned(vec![(Cow::Borrowed("Password: "), false)]),
            }),
            Some(mut resp) => {
                let ans = resp.next().map(|b| String::from_utf8_lossy(&b).to_string());
                if ans.as_deref() == Some("kbpass") {
                    Ok(Auth::Accept)
                } else {
                    Ok(Auth::reject())
                }
            }
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let id = channel.id();
        self.channels.insert(id, channel);
        reply.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name == "sftp"
            && let Some(ch) = self.channels.remove(&channel_id)
        {
            let _ = session.channel_success(channel_id);
            let sftp_handler = MemSftpServer {
                files: self.files.clone(),
                handles: Arc::new(Mutex::new(HashMap::new())),
                next_id: Arc::new(Mutex::new(1)),
            };
            russh_sftp::server::run(ch.into_stream(), sftp_handler).await;
        } else {
            let _ = session.channel_failure(channel_id);
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel_id: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).to_string();
        let Some(ch) = self.channels.remove(&channel_id) else {
            let _ = session.channel_failure(channel_id);
            return Ok(());
        };
        let _ = session.channel_success(channel_id);
        let files = self.files.clone();
        tokio::spawn(async move {
            let mut stream = ch.into_stream();
            if let Some(raw_path) = cmd.strip_prefix("scp -f ") {
                let path = raw_path.trim().trim_matches('\'').to_string();
                let mut ack = [0u8; 1];
                let _ = stream.read_exact(&mut ack).await;
                let maybe = files.lock().unwrap().get(&path).cloned();
                match maybe {
                    Some(content) => {
                        let fname = path.rsplit('/').next().unwrap_or("file");
                        let _ = stream
                            .write_all(format!("C0644 {} {fname}\n", content.len()).as_bytes())
                            .await;
                        let _ = stream.read_exact(&mut ack).await;
                        let _ = stream.write_all(&content).await;
                        let _ = stream.write_all(&[0u8]).await;
                        let _ = stream.read_exact(&mut ack).await;
                    }
                    None => {
                        let _ = stream.write_all(b"\x01No such file\n").await;
                    }
                }
            } else if let Some(raw_path) = cmd.strip_prefix("scp -t ") {
                let path = raw_path.trim().trim_matches('\'').to_string();
                let _ = stream.write_all(&[0u8]).await;
                let mut hdr = Vec::new();
                let mut b = [0u8; 1];
                while stream.read(&mut b).await.unwrap_or(0) > 0 {
                    hdr.push(b[0]);
                    if b[0] == b'\n' {
                        break;
                    }
                }
                let s = String::from_utf8_lossy(&hdr);
                let sz: usize = s
                    .trim_end()
                    .split(' ')
                    .nth(1)
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                let _ = stream.write_all(&[0u8]).await;
                let mut body = vec![0u8; sz];
                let _ = stream.read_exact(&mut body).await;
                let mut eof = [0u8; 1];
                let _ = stream.read_exact(&mut eof).await;
                files.lock().unwrap().insert(path, body);
                let _ = stream.write_all(&[0u8]).await;
            }
            let _ = stream.shutdown().await;
        });
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_sftp_and_scp_live() {
    let dir = tempdir().unwrap();

    let host_kp = PrivateKey::from(Ed25519Keypair::from_seed(&[11u8; 32]));
    let host_pub_blob = host_kp.public_key().public_key_bytes();
    let host_md5 = hex_lower(&Md5::digest(&host_pub_blob));
    let host_sha256 = base64::engine::general_purpose::STANDARD
        .encode(Sha256::digest(&host_pub_blob))
        .trim_end_matches('=')
        .to_string();

    let client_kp = PrivateKey::from(Ed25519Keypair::from_seed(&[22u8; 32]));
    let client_key_path = dir.path().join("id_ed25519");
    fs::write(
        &client_key_path,
        client_kp.to_openssh(LineEnding::LF).unwrap().as_str(),
    )
    .unwrap();

    let known_hosts_path = dir.path().join("known_hosts");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let kh_entry = format!(
        "[127.0.0.1]:{} {}\n",
        addr.port(),
        host_kp.public_key().to_openssh().unwrap()
    );
    fs::write(&known_hosts_path, kh_entry).unwrap();

    let files = Arc::new(Mutex::new({
        let mut m = HashMap::new();
        m.insert("/home/tester/hello.txt".to_string(), b"hello-sftp-and-scp!".to_vec());
        m
    }));

    let mut srv_cfg = russh::server::Config::default();
    srv_cfg.keys.push(host_kp);
    let srv_cfg = Arc::new(srv_cfg);
    let mut server = TestSshServer {
        files: files.clone(),
        accepted_pubkey: client_kp.public_key().clone(),
    };
    tokio::spawn(async move {
        let _ = server.run_on_socket(srv_cfg, &listener).await;
    });

    // 1. SFTP download via password + --hostpubsha256 + --hostpubmd5
    let sftp_url = format!("sftp://tester:sshpass@127.0.0.1:{}/~/hello.txt", addr.port());
    let out = run_rcurl(&[
        "--hostpubmd5",
        &host_md5,
        "--hostpubsha256",
        &host_sha256,
        &sftp_url,
    ])
    .await;
    assert!(out.status.success(), "SFTP failed: {:?}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.stdout, b"hello-sftp-and-scp!");

    // 2. Host key mismatch MUST fail with exit code 60 (PeerFailedVerification)
    let bad = run_rcurl(&["--hostpubmd5", "00000000000000000000000000000000", &sftp_url]).await;
    assert_eq!(bad.status.code(), Some(60));

    // 3. SFTP range + --key + --knownhosts
    let sftp_key_url = format!("sftp://tester@127.0.0.1:{}/home/tester/hello.txt", addr.port());
    let out_r = run_rcurl(&[
        "--key",
        client_key_path.to_str().unwrap(),
        "--knownhosts",
        known_hosts_path.to_str().unwrap(),
        "-r",
        "6-9",
        &sftp_key_url,
    ])
    .await;
    assert!(out_r.status.success(), "SFTP key auth failed: {:?}", String::from_utf8_lossy(&out_r.stderr));
    assert_eq!(out_r.stdout, b"sftp");

    // 4. SFTP upload + -Q rename
    let up_file = dir.path().join("up.txt");
    fs::write(&up_file, b"uploaded-via-sftp").unwrap();
    let up_url = format!("sftp://tester:sshpass@127.0.0.1:{}/home/tester/up.txt", addr.port());
    let out_u = run_rcurl(&[
        "-k",
        "-T",
        up_file.to_str().unwrap(),
        "--ftp-create-dirs",
        "-Q",
        "-rename /home/tester/up.txt /home/tester/renamed.txt",
        &up_url,
    ])
    .await;
    assert!(out_u.status.success(), "SFTP upload failed: {:?}", String::from_utf8_lossy(&out_u.stderr));
    assert_eq!(
        files.lock().unwrap().get("/home/tester/renamed.txt").map(Vec::as_slice),
        Some(&b"uploaded-via-sftp"[..])
    );

    // 5. SFTP directory listing (-l)
    let list_url = format!("sftp://tester:sshpass@127.0.0.1:{}/home/tester/", addr.port());
    let out_l = run_rcurl(&["-k", "-l", &list_url]).await;
    assert!(out_l.status.success());
    let list_s = String::from_utf8_lossy(&out_l.stdout);
    assert!(list_s.contains("hello.txt") && list_s.contains("renamed.txt"));

    // 6. SCP download and upload
    let scp_dl_url = format!("scp://tester:sshpass@127.0.0.1:{}/home/tester/hello.txt", addr.port());
    let out_scp = run_rcurl(&["-k", &scp_dl_url]).await;
    assert!(out_scp.status.success(), "SCP dl failed: {:?}", String::from_utf8_lossy(&out_scp.stderr));
    assert_eq!(out_scp.stdout, b"hello-sftp-and-scp!");

    let scp_up_url = format!("scp://tester:sshpass@127.0.0.1:{}/home/tester/scp.txt", addr.port());
    let out_scp_u = run_rcurl(&["-k", "-T", up_file.to_str().unwrap(), &scp_up_url]).await;
    assert!(out_scp_u.status.success(), "SCP upload failed: {:?}", String::from_utf8_lossy(&out_scp_u.stderr));
    assert_eq!(
        files.lock().unwrap().get("/home/tester/scp.txt").map(Vec::as_slice),
        Some(&b"uploaded-via-sftp"[..])
    );

    // 7. C FFI CURLOPT_SSH_HOSTKEYFUNCTION (accept vs reject)
    use std::ffi::CString;
    use std::os::raw::{c_char, c_int, c_long, c_void};
    unsafe extern "C" {
        fn curl_easy_setopt(curl: *mut c_void, option: c_int, ...) -> c_int;
    }
    unsafe extern "C" fn accept_ssh_hostkey(
        clientp: *mut c_void,
        keytype: c_int,
        key: *const c_char,
        keylen: usize,
    ) -> c_int {
        let state = unsafe { &mut *(clientp as *mut (c_int, usize)) };
        state.0 = keytype;
        state.1 = if key.is_null() { 0 } else { keylen };
        0
    }
    unsafe extern "C" fn reject_ssh_hostkey(
        _clientp: *mut c_void,
        _keytype: c_int,
        _key: *const c_char,
        _keylen: usize,
    ) -> c_int {
        1
    }
    unsafe extern "C" fn discard_write(
        _ptr: *mut c_char,
        size: usize,
        nmemb: usize,
        _userdata: *mut c_void,
    ) -> usize {
        size * nmemb
    }

    unsafe {
        let e = curl_easy_init();
        let u_c = CString::new(format!("sftp://tester:sshpass@127.0.0.1:{}/home/tester/hello.txt", addr.port())).unwrap();
        let mut seen: (c_int, usize) = (-1, 0);
        assert_eq!(curl_easy_setopt(e, 10002, u_c.as_ptr()), 0);
        assert_eq!(curl_easy_setopt(e, 20011, discard_write as *const c_void), 0);
        assert_eq!(curl_easy_setopt(e, 20316, accept_ssh_hostkey as *const c_void), 0);
        assert_eq!(curl_easy_setopt(e, 10317, &mut seen as *mut (c_int, usize) as *mut c_void), 0);
        assert_eq!(curl_easy_perform(e), 0);
        assert_eq!(seen.0, 5); // CURLKHTYPE_ED25519
        assert!(seen.1 > 0);

        let e_rej = curl_easy_init();
        assert_eq!(curl_easy_setopt(e_rej, 10002, u_c.as_ptr()), 0);
        assert_eq!(curl_easy_setopt(e_rej, 64, 0 as c_long), 0);
        assert_eq!(curl_easy_setopt(e_rej, 20011, discard_write as *const c_void), 0);
        assert_eq!(curl_easy_setopt(e_rej, 20316, reject_ssh_hostkey as *const c_void), 0);
        assert_ne!(curl_easy_perform(e_rej), 0);
        curl_easy_cleanup(e);
        curl_easy_cleanup(e_rej);
    }

    // 8. SSH keyboard-interactive + SSH_AUTH_SOCK agent authentication
    let kb_url = format!("sftp://kbuser:kbpass@127.0.0.1:{}/home/tester/hello.txt", addr.port());
    let out_kb = run_rcurl(&["-k", &kb_url]).await;
    assert!(out_kb.status.success(), "SSH keyboard-interactive failed: {:?}", String::from_utf8_lossy(&out_kb.stderr));
    assert_eq!(out_kb.stdout, b"hello-sftp-and-scp!");

    #[derive(Clone)]
    struct DummyAgent;
    impl agent_server::Agent for DummyAgent {}
    let agent_sock = dir.path().join("ssh_agent.sock");
    let agent_listener = tokio::net::UnixListener::bind(&agent_sock).unwrap();
    let listener_stream = Box::pin(futures_util::stream::unfold(agent_listener, |l| async move {
        let item = l.accept().await.map(|(s, _)| s);
        Some((item, l))
    }));
    tokio::spawn(async move {
        let _ = agent_server::serve(listener_stream, DummyAgent).await;
    });
    let mut aclient = AgentClient::connect_uds(&agent_sock).await.unwrap();
    aclient.add_identity(&client_kp, &[]).await.unwrap();

    let agent_url = format!("sftp://tester@127.0.0.1:{}/home/tester/hello.txt", addr.port());
    let sock_str = agent_sock.to_string_lossy().to_string();
    let out_agent = tokio::task::spawn_blocking(move || {
        std::process::Command::new(rcurl_bin())
            .env("SSH_AUTH_SOCK", &sock_str)
            .env("HOME", dir.path())
            .args(["-q", "-k", &agent_url])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        out_agent.status.success(),
        "SSH agent auth failed: {:?}",
        String::from_utf8_lossy(&out_agent.stderr)
    );
    assert_eq!(out_agent.stdout, b"hello-sftp-and-scp!");
}

// ---------------------------------------------------------------------------
// 5. NTLM (HTTP + Proxy), RFC 9421 HTTP Signatures, and --preproxy
// ---------------------------------------------------------------------------

fn build_test_ntlm_type2(challenge: [u8; 8]) -> String {
    let mut msg = Vec::with_capacity(64);
    msg.extend_from_slice(b"NTLMSSP\0");
    msg.extend_from_slice(&2u32.to_le_bytes()); // Type 2
    msg.extend_from_slice(&[0u8; 8]); // TargetName empty
    msg.extend_from_slice(&0x0008_8201u32.to_le_bytes()); // Unicode | NTLM | AlwaysSign | ESS
    msg.extend_from_slice(&challenge);
    msg.extend_from_slice(&[0u8; 8]); // Reserved
    // TargetInfo AV_PAIR: EOL
    let ti = [0u8, 0u8, 0u8, 0u8];
    msg.extend_from_slice(&(ti.len() as u16).to_le_bytes());
    msg.extend_from_slice(&(ti.len() as u16).to_le_bytes());
    msg.extend_from_slice(&48u32.to_le_bytes());
    msg.extend_from_slice(&ti);
    format!("NTLM {}", base64::engine::general_purpose::STANDARD.encode(&msg))
}

async fn spawn_ntlm_and_httpsig_server(ed25519_pub: Vec<u8>, hmac_key: Vec<u8>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                break;
            };
            let ed_pub = ed25519_pub.clone();
            let hkey = hmac_key.clone();
            tokio::spawn(async move {
                loop {
                    let mut buf = Vec::new();
                    let mut b = [0u8; 1];
                    while tcp.read(&mut b).await.unwrap_or(0) > 0 {
                        buf.push(b[0]);
                        if buf.ends_with(b"\r\n\r\n") {
                            break;
                        }
                    }
                    if buf.is_empty() {
                        break;
                    }
                    let req = String::from_utf8_lossy(&buf).to_string();
                    let first = req.lines().next().unwrap_or("");
                    let mut hdrs = HashMap::new();
                    for l in req.lines().skip(1) {
                        if let Some((k, v)) = l.split_once(':') {
                            hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                        }
                    }

                    if first.starts_with("GET /ntlm") {
                        match hdrs.get("authorization") {
                            Some(a) if a.starts_with("NTLM ") => {
                                let raw = base64::engine::general_purpose::STANDARD
                                    .decode(a.trim_start_matches("NTLM ").trim())
                                    .unwrap_or_default();
                                if raw.len() >= 12 && raw[8..12] == 1u32.to_le_bytes() {
                                    let t2 = build_test_ntlm_type2([1, 2, 3, 4, 5, 6, 7, 8]);
                                    let resp = format!("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: {t2}\r\nContent-Length: 0\r\n\r\n");
                                    let _ = tcp.write_all(resp.as_bytes()).await;
                                    continue;
                                } else if raw.len() >= 64 && raw[8..12] == 3u32.to_le_bytes() {
                                    let _ = tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nntlm-ok").await;
                                    break;
                                }
                            }
                            _ => {
                                let _ = tcp.write_all(b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n").await;
                                continue;
                            }
                        }
                    } else if first.starts_with("GET /sig") {
                        let sig_in = hdrs.get("signature-input").cloned().unwrap_or_default();
                        let sig_v = hdrs.get("signature").cloned().unwrap_or_default();
                        let params = sig_in.strip_prefix("sig1=").unwrap_or("");
                        let sig_b64 = sig_v.strip_prefix("sig1=:").and_then(|s| s.strip_suffix(':')).unwrap_or("");
                        let sig_bytes = base64::engine::general_purpose::STANDARD.decode(sig_b64).unwrap_or_default();

                        let authority = hdrs.get("host").cloned().unwrap_or_default();
                        let x_test = hdrs.get("x-test").cloned().unwrap_or_default();
                        let target_raw = first.split_whitespace().nth(1).unwrap_or("/");
                        let (path, query) = match target_raw.split_once('?') {
                            Some((p, q)) => (p, format!("?{q}")),
                            None => (target_raw, "?".to_string()),
                        };
                        let mut base = format!("\"@method\": GET\n\"@authority\": {authority}\n\"@path\": {path}\n");
                        if sig_in.contains("\"@query\"") {
                            base.push_str(&format!("\"@query\": {query}\n"));
                        }
                        if sig_in.contains("\"x-test\"") {
                            base.push_str(&format!("\"x-test\": {x_test}\n"));
                        }
                        base.push_str(&format!("\"@signature-params\": {params}"));

                        let ok = if sig_in.contains("alg=\"ed25519\"") {
                            UnparsedPublicKey::new(&ED25519, &ed_pub)
                                .verify(base.as_bytes(), &sig_bytes)
                                .is_ok()
                        } else if sig_in.contains("alg=\"hmac-sha256\"") {
                            let mut mac = <Hmac<Sha256>>::new_from_slice(&hkey).unwrap();
                            mac.update(base.as_bytes());
                            mac.verify_slice(&sig_bytes).is_ok()
                        } else {
                            false
                        };
                        if ok {
                            let _ = tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsig-ok").await;
                        } else {
                            let dbg = format!("REQ:\n{req}\nBASE:\n{base}");
                            let resp = format!("HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\n\r\n{dbg}", dbg.len());
                            let _ = tcp.write_all(resp.as_bytes()).await;
                        }
                        break;
                    } else {
                        let _ = tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nproxied!").await;
                        break;
                    }
                }
            });
        }
    });
    addr
}

async fn spawn_ntlm_connect_proxy() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                loop {
                    let mut buf = Vec::new();
                    let mut b = [0u8; 1];
                    while client.read(&mut b).await.unwrap_or(0) > 0 {
                        buf.push(b[0]);
                        if buf.ends_with(b"\r\n\r\n") {
                            break;
                        }
                    }
                    if buf.is_empty() {
                        break;
                    }
                    let req = String::from_utf8_lossy(&buf);
                    let target = req.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("");
                    let pauth = req
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("proxy-authorization:"))
                        .and_then(|l| l.split_once(':').map(|(_, v)| v.trim().to_string()));
                    match pauth {
                        Some(a) if a.starts_with("NTLM ") => {
                            let raw = base64::engine::general_purpose::STANDARD
                                .decode(a.trim_start_matches("NTLM ").trim())
                                .unwrap_or_default();
                            if raw.len() >= 12 && raw[8..12] == 1u32.to_le_bytes() {
                                let t2 = build_test_ntlm_type2([9, 8, 7, 6, 5, 4, 3, 2]);
                                let resp = format!("HTTP/1.1 407 Proxy Auth Required\r\nProxy-Authenticate: {t2}\r\nContent-Length: 0\r\n\r\n");
                                let _ = client.write_all(resp.as_bytes()).await;
                                continue;
                            }
                            if let Ok(mut up) = TcpStream::connect(target).await {
                                let _ = client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await;
                                let _ = tokio::io::copy_bidirectional(&mut client, &mut up).await;
                            }
                            break;
                        }
                        _ => {
                            let _ = client.write_all(b"HTTP/1.1 407 Proxy Auth Required\r\nProxy-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n").await;
                        }
                    }
                }
            });
        }
    });
    addr
}

async fn spawn_socks5_preproxy() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut hdr = [0u8; 2];
                if client.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; hdr[1] as usize];
                let _ = client.read_exact(&mut methods).await;
                let _ = client.write_all(&[5, 0]).await;

                let mut req = [0u8; 4];
                if client.read_exact(&mut req).await.is_err() {
                    return;
                }
                let host = match req[3] {
                    1 => {
                        let mut ip = [0u8; 4];
                        let _ = client.read_exact(&mut ip).await;
                        std::net::Ipv4Addr::from(ip).to_string()
                    }
                    3 => {
                        let mut len = [0u8; 1];
                        let _ = client.read_exact(&mut len).await;
                        let mut name = vec![0u8; len[0] as usize];
                        let _ = client.read_exact(&mut name).await;
                        String::from_utf8_lossy(&name).to_string()
                    }
                    _ => return,
                };
                let mut pbytes = [0u8; 2];
                let _ = client.read_exact(&mut pbytes).await;
                let port = u16::from_be_bytes(pbytes);
                if let Ok(mut target) = TcpStream::connect((host.as_str(), port)).await {
                    let _ = client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await;
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut target).await;
                }
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_ntlm_httpsig_and_preproxy() {
    let seed = [0x42u8; 32];
    let kp = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    let ed_pub = kp.public_key().as_ref().to_vec();
    let hmac_key = vec![0x11u8; 32];

    let srv = spawn_ntlm_and_httpsig_server(ed_pub, hmac_key.clone()).await;
    let proxy = spawn_ntlm_connect_proxy().await;
    let preproxy = spawn_socks5_preproxy().await;

    // 1. Direct NTLM (--ntlm) and --anyauth negotiating NTLM
    let ntlm_url = format!("http://127.0.0.1:{}/ntlm", srv.port());
    let out1 = run_rcurl(&["--ntlm", "-u", "CORP\\alice:secret", &ntlm_url]).await;
    assert!(out1.status.success(), "NTLM failed: {:?}", String::from_utf8_lossy(&out1.stderr));
    assert_eq!(out1.stdout, b"ntlm-ok");

    let out2 = run_rcurl(&["--anyauth", "-u", "alice@corp.local:secret", &ntlm_url]).await;
    assert!(out2.status.success(), "anyauth NTLM failed: {:?}", String::from_utf8_lossy(&out2.stderr));
    assert_eq!(out2.stdout, b"ntlm-ok");

    // 2. HTTP Message Signatures (Ed25519 + HMAC-SHA256)
    let sig_url = format!("http://127.0.0.1:{}/sig/test?a=1", srv.port());
    let seed_hex = hex_lower(&seed);
    let out_ed = run_rcurl(&[
        "--httpsig-algo",
        "ed25519",
        "--httpsig-key",
        &seed_hex,
        "--httpsig-keyid",
        "k1",
        "--httpsig-headers",
        "@method @authority @path @query x-test:",
        "-H",
        "X-Test: val1",
        &sig_url,
    ])
    .await;
    assert!(out_ed.status.success(), "Ed25519 httpsig failed: {:?}", String::from_utf8_lossy(&out_ed.stderr));
    assert_eq!(String::from_utf8_lossy(&out_ed.stdout), "sig-ok");

    let hmac_hex = hex_lower(&hmac_key);
    let out_hmac = run_rcurl(&[
        "--httpsig-algo",
        "hmac-sha256",
        "--httpsig-key",
        &hmac_hex,
        "--httpsig-keyid",
        "k2",
        "-H",
        "X-Test: val2",
        "--httpsig-headers",
        "@method @authority @path x-test:",
        &sig_url,
    ])
    .await;
    assert!(out_hmac.status.success(), "HMAC httpsig failed: {:?}", String::from_utf8_lossy(&out_hmac.stderr));
    assert_eq!(String::from_utf8_lossy(&out_hmac.stdout), "sig-ok");

    // 3. --preproxy (SOCKS5) chained into --proxy (HTTP CONNECT with --proxy-ntlm)
    let target_url = format!("http://127.0.0.1:{}/final", srv.port());
    let pre_str = format!("socks5://127.0.0.1:{}", preproxy.port());
    let proxy_str = format!("http://127.0.0.1:{}", proxy.port());
    let out_chain = run_rcurl(&[
        "--preproxy",
        &pre_str,
        "--proxy",
        &proxy_str,
        "--proxytunnel",
        "--proxy-ntlm",
        "--proxy-user",
        "puser:ppass",
        &target_url,
    ])
    .await;
    assert!(out_chain.status.success(), "preproxy+NTLM failed: {:?}", String::from_utf8_lossy(&out_chain.stderr));
    assert_eq!(out_chain.stdout, b"proxied!");

    // 4. --version lists all 26 protocols + HTTP3 + NTLM, --sslv2 exits 4, --http3-only http:// exits 3 (CURLE_URL_MALFORMAT)
    let ver = run_rcurl(&["--version"]).await;
    assert!(ver.status.success());
    let vtxt = String::from_utf8_lossy(&ver.stdout);
    for p in ["smtp", "smtps", "imap", "imaps", "pop3", "pop3s", "sftp", "scp", "ldap", "ldaps", "HTTP3", "NTLM"] {
        assert!(vtxt.contains(p), "missing '{p}' in --version output:\n{vtxt}");
    }
    let sslv2 = run_rcurl(&["--sslv2", "http://127.0.0.1:1/"]).await;
    assert_eq!(sslv2.status.code(), Some(4));
    let h3only = run_rcurl(&["--http3-only", "http://127.0.0.1:1/"]).await;
    assert_eq!(h3only.status.code(), Some(3));
}
