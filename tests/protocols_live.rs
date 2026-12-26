use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::process::Output;
use std::sync::{Arc, Mutex};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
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

    let mut srv_params = CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()]).unwrap();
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

trait AsyncRw: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> AsyncRw for T {}

async fn spawn_ftp_server(acceptor: Option<TlsAcceptor>, implicit_tls: bool) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let files: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new({
        let mut m = HashMap::new();
        m.insert("hello.txt".to_string(), b"hello ftp world!".to_vec());
        m.insert("dir/nested.txt".to_string(), b"nested-ftp-file".to_vec());
        m
    }));

    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let files = files.clone();
            tokio::spawn(async move {
                let mut ctrl: Box<dyn AsyncRw> = if implicit_tls {
                    Box::new(acceptor.as_ref().unwrap().accept(tcp).await.unwrap())
                } else {
                    Box::new(tcp)
                };
                let _ = ctrl.write_all(b"220 rcurl-test FTP ready\r\n").await;
                let _ = ctrl.flush().await;

                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                let mut cwd = String::new();
                let mut data_tls = implicit_tls;
                let mut rest_offset = 0usize;
                let mut pasv_listener: Option<TcpListener> = None;
                let mut active_target: Option<SocketAddr> = None;

                loop {
                    let line = loop {
                        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                            let l: Vec<u8> = buf.drain(..=pos).collect();
                            break String::from_utf8_lossy(&l).trim().to_string();
                        }
                        let Ok(n) = ctrl.read(&mut tmp).await else { return };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    };

                    let (cmd, arg) = match line.split_once(' ') {
                        Some((c, a)) => (c.to_ascii_uppercase(), a.trim().to_string()),
                        None => (line.to_ascii_uppercase(), String::new()),
                    };

                    match cmd.as_str() {
                        "AUTH" if arg.eq_ignore_ascii_case("TLS") => {
                            let _ = ctrl.write_all(b"500 use explicit server\r\n").await;
                            return;
                        }
                        "USER" => {
                            let _ = ctrl.write_all(b"331 Password required\r\n").await;
                        }
                        "PASS" => {
                            let _ = ctrl.write_all(b"230 Logged in\r\n").await;
                        }
                        "PBSZ" => {
                            let _ = ctrl.write_all(b"200 PBSZ=0\r\n").await;
                        }
                        "PROT" => {
                            data_tls = arg.eq_ignore_ascii_case("P");
                            let _ = ctrl.write_all(b"200 PROT OK\r\n").await;
                        }
                        "TYPE" => {
                            let _ = ctrl.write_all(b"200 Type set\r\n").await;
                        }
                        "NOOP" => {
                            let _ = ctrl.write_all(b"200 NOOP OK\r\n").await;
                        }
                        "CWD" => {
                            cwd = if cwd.is_empty() {
                                arg.trim_matches('/').to_string()
                            } else {
                                format!("{}/{}", cwd, arg.trim_matches('/'))
                            };
                            let _ = ctrl.write_all(b"250 CWD OK\r\n").await;
                        }
                        "MKD" => {
                            let _ = ctrl.write_all(b"257 Created\r\n").await;
                        }
                        "SIZE" => {
                            let key = if cwd.is_empty() { arg } else { format!("{cwd}/{arg}") };
                            let sz = files.lock().unwrap().get(&key).map(|v| v.len());
                            match sz {
                                Some(n) => {
                                    let _ = ctrl.write_all(format!("213 {n}\r\n").as_bytes()).await;
                                }
                                None => {
                                    let _ = ctrl.write_all(b"550 Not found\r\n").await;
                                }
                            }
                        }
                        "MDTM" => {
                            let _ = ctrl.write_all(b"213 20250101000000\r\n").await;
                        }
                        "REST" => {
                            rest_offset = arg.parse().unwrap_or(0);
                            let _ = ctrl.write_all(b"350 Restarting\r\n").await;
                        }
                        "EPSV" => {
                            let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
                            let dp = dl.local_addr().unwrap().port();
                            pasv_listener = Some(dl);
                            active_target = None;
                            let _ = ctrl.write_all(format!("229 Entering Extended Passive Mode (|||{dp}|)\r\n").as_bytes()).await;
                        }
                        "PASV" => {
                            let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
                            let dp = dl.local_addr().unwrap().port();
                            pasv_listener = Some(dl);
                            active_target = None;
                            let _ = ctrl.write_all(format!("227 Entering Passive Mode (127,0,0,1,{},{})\r\n", dp >> 8, dp & 0xff).as_bytes()).await;
                        }
                        "EPRT" => {
                            let parts: Vec<&str> = arg.split('|').collect();
                            let ip: std::net::IpAddr = parts[2].parse().unwrap();
                            let port: u16 = parts[3].parse().unwrap();
                            active_target = Some(SocketAddr::new(ip, port));
                            pasv_listener = None;
                            let _ = ctrl.write_all(b"200 EPRT OK\r\n").await;
                        }
                        "RETR" | "NLST" | "LIST" | "STOR" | "APPE" => {
                            let _ = ctrl.write_all(b"150 Opening data connection\r\n").await;
                            let tcp_data = if let Some(dl) = pasv_listener.take() {
                                dl.accept().await.unwrap().0
                            } else if let Some(sa) = active_target.take() {
                                TcpStream::connect(sa).await.unwrap()
                            } else {
                                return;
                            };
                            let mut ds: Box<dyn AsyncRw> = if data_tls {
                                Box::new(acceptor.as_ref().unwrap().accept(tcp_data).await.unwrap())
                            } else {
                                Box::new(tcp_data)
                            };
                            let key = if cwd.is_empty() { arg.clone() } else { format!("{cwd}/{arg}") };
                            match cmd.as_str() {
                                "RETR" => {
                                    let data = files.lock().unwrap().get(&key).cloned().unwrap_or_default();
                                    let slice = &data[rest_offset.min(data.len())..];
                                    let _ = ds.write_all(slice).await;
                                    rest_offset = 0;
                                }
                                "NLST" | "LIST" => {
                                    let mut list: Vec<String> = files.lock().unwrap().keys().cloned().collect();
                                    list.sort();
                                    let _ = ds.write_all(format!("{}\r\n", list.join("\r\n")).as_bytes()).await;
                                }
                                "STOR" => {
                                    let mut up = Vec::new();
                                    let _ = ds.read_to_end(&mut up).await;
                                    files.lock().unwrap().insert(key, up);
                                }
                                "APPE" => {
                                    let mut up = Vec::new();
                                    let _ = ds.read_to_end(&mut up).await;
                                    let mut map = files.lock().unwrap();
                                    map.entry(key).or_default().extend_from_slice(&up);
                                }
                                _ => {}
                            }
                            let _ = ds.flush().await;
                            let _ = ds.shutdown().await;
                            drop(ds);
                            let _ = ctrl.write_all(b"226 Transfer complete\r\n").await;
                            let _ = ctrl.flush().await;
                        }
                        "DELE" => {
                            let key = if cwd.is_empty() { arg } else { format!("{cwd}/{arg}") };
                            files.lock().unwrap().remove(&key);
                            let _ = ctrl.write_all(b"250 Deleted\r\n").await;
                        }
                        "QUIT" => {
                            let _ = ctrl.write_all(b"221 Bye\r\n").await;
                            return;
                        }
                        _ => {
                            let _ = ctrl.write_all(b"500 Unknown\r\n").await;
                        }
                    }
                }
            });
        }
    });
    addr
}

async fn spawn_explicit_ftps_server(acceptor: TlsAcceptor) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let _ = tcp.write_all(b"220 Explicit FTPS ready\r\n").await;
                let mut line_buf = [0u8; 256];
                let n = tcp.read(&mut line_buf).await.unwrap();
                let first = String::from_utf8_lossy(&line_buf[..n]);
                assert!(first.starts_with("AUTH TLS"));
                let _ = tcp.write_all(b"234 Proceed with TLS\r\n").await;

                let mut tls = acceptor.accept(tcp).await.unwrap();
                let mut data_listener: Option<TcpListener> = None;
                let mut buf = Vec::new();
                let mut tmp = [0u8; 512];
                loop {
                    let line = loop {
                        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                            let l: Vec<u8> = buf.drain(..=pos).collect();
                            break String::from_utf8_lossy(&l).trim().to_string();
                        }
                        let n = tls.read(&mut tmp).await.unwrap();
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    };
                    let cmd = line.split_whitespace().next().unwrap_or("").to_ascii_uppercase();
                    match cmd.as_str() {
                        "USER" => { let _ = tls.write_all(b"331 OK\r\n").await; }
                        "PASS" => { let _ = tls.write_all(b"230 OK\r\n").await; }
                        "PBSZ" | "PROT" | "TYPE" => { let _ = tls.write_all(b"200 OK\r\n").await; }
                        "SIZE" => { let _ = tls.write_all(b"213 12\r\n").await; }
                        "MDTM" => { let _ = tls.write_all(b"550 No\r\n").await; }
                        "EPSV" => {
                            let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
                            let dp = dl.local_addr().unwrap().port();
                            data_listener = Some(dl);
                            let _ = tls.write_all(format!("229 (|||{dp}|)\r\n").as_bytes()).await;
                        }
                        "RETR" => {
                            let _ = tls.write_all(b"150 Data\r\n").await;
                            let dl = data_listener.take().unwrap();
                            let dtcp = dl.accept().await.unwrap().0;
                            let mut dtls = acceptor.accept(dtcp).await.unwrap();
                            let _ = dtls.write_all(b"ftps-explicit").await;
                            let _ = dtls.shutdown().await;
                            let _ = tls.write_all(b"226 Done\r\n").await;
                        }
                        "QUIT" => {
                            let _ = tls.write_all(b"221 Bye\r\n").await;
                            return;
                        }
                        _ => { let _ = tls.write_all(b"500 Unknown\r\n").await; }
                    }
                }
            });
        }
    });
    addr
}

async fn spawn_tftp_server() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let files: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new({
        let mut m = HashMap::new();
        m.insert("big.bin".to_string(), vec![b'T'; 1500]);
        m
    }));

    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else { break };
            if n < 4 { continue; }
            let op = u16::from_be_bytes([buf[0], buf[1]]);
            let parts: Vec<&[u8]> = buf[2..n].split(|&b| b == 0).collect();
            let filename = String::from_utf8_lossy(parts[0]).to_string();
            let mut blksize = 512usize;
            let mut has_blksize = false;
            let mut i = 2;
            while i + 1 < parts.len() {
                if parts[i].eq_ignore_ascii_case(b"blksize")
                    && let Ok(v) = std::str::from_utf8(parts[i + 1]).unwrap_or("").parse::<usize>()
                {
                    blksize = v;
                    has_blksize = true;
                }
                i += 2;
            }
            let files = files.clone();
            tokio::spawn(async move {
                let tsock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                if op == 1 {
                    let Some(data) = files.lock().unwrap().get(&filename).cloned() else {
                        let mut err = vec![0, 5, 0, 1];
                        err.extend_from_slice(b"File not found\0");
                        let _ = tsock.send_to(&err, peer).await;
                        return;
                    };
                    let mut abuf = [0u8; 1024];
                    if has_blksize {
                        let mut oack = vec![0, 6];
                        oack.extend_from_slice(format!("blksize\0{blksize}\0").as_bytes());
                        let _ = tsock.send_to(&oack, peer).await;
                        let _ = tsock.recv_from(&mut abuf).await;
                    }
                    let mut block = 1u16;
                    let mut off = 0usize;
                    loop {
                        let end = (off + blksize).min(data.len());
                        let chunk = &data[off..end];
                        let mut pkt = vec![0, 3];
                        pkt.extend_from_slice(&block.to_be_bytes());
                        pkt.extend_from_slice(chunk);
                        let _ = tsock.send_to(&pkt, peer).await;
                        let _ = tsock.recv_from(&mut abuf).await;
                        if chunk.len() < blksize { break; }
                        off = end;
                        block += 1;
                    }
                } else if op == 2 {
                    let mut abuf = [0u8; 2048];
                    if has_blksize {
                        let mut oack = vec![0, 6];
                        oack.extend_from_slice(format!("blksize\0{blksize}\0").as_bytes());
                        let _ = tsock.send_to(&oack, peer).await;
                    } else {
                        let _ = tsock.send_to(&[0, 4, 0, 0], peer).await;
                    }
                    let mut received = Vec::new();
                    loop {
                        let Ok((dn, _)) = tsock.recv_from(&mut abuf).await else { break };
                        if dn >= 4 && u16::from_be_bytes([abuf[0], abuf[1]]) == 3 {
                            let bnum = &abuf[2..4];
                            received.extend_from_slice(&abuf[4..dn]);
                            let mut ack = vec![0, 4];
                            ack.extend_from_slice(bnum);
                            let _ = tsock.send_to(&ack, peer).await;
                            if dn - 4 < blksize { break; }
                        }
                    }
                    files.lock().unwrap().insert(filename, received);
                }
            });
        }
    });
    addr
}

async fn spawn_dict_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let n = s.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let resp = format!("220 dictd ready\r\n150 1 definitions\r\n{req}250 ok\r\n221 bye\r\n");
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

async fn spawn_gopher_server(acceptor: Option<TlsAcceptor>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else { break };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let mut s: Box<dyn AsyncRw> = match acceptor {
                    Some(acc) => Box::new(acc.accept(tcp).await.unwrap()),
                    None => Box::new(tcp),
                };
                let mut buf = [0u8; 512];
                let n = s.read(&mut buf).await.unwrap();
                let sel = String::from_utf8_lossy(&buf[..n]).trim().to_string();
                let _ = s.write_all(format!("gopher-reply:{sel}").as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    addr
}

async fn spawn_telnet_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                // Ask client for TTYPE (IAC DO 24)
                let _ = s.write_all(&[255, 253, 24]).await;
                let mut buf = [0u8; 128];
                let n = s.read(&mut buf).await.unwrap();
                if buf[..n].windows(3).any(|w| w == [255, 251, 24]) {
                    // Ask subnegotiation TTYPE SEND
                    let _ = s.write_all(&[255, 250, 24, 1, 255, 240]).await;
                    let n2 = s.read(&mut buf).await.unwrap();
                    let ttype = String::from_utf8_lossy(&buf[4..n2.saturating_sub(2)]).to_string();
                    let _ = s.write_all(format!("ttype={ttype}").as_bytes()).await;
                }
                let _ = s.shutdown().await;
            });
        }
    });
    addr
}

async fn spawn_rtsp_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let body = format!("rtsp-ok:{}", req.lines().next().unwrap_or(""));
                let resp = format!(
                    "RTSP/1.0 200 OK\r\nCSeq: 1\r\nPublic: OPTIONS, DESCRIBE\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

async fn spawn_mqtt_server(acceptor: Option<TlsAcceptor>) -> (SocketAddr, Arc<Mutex<Vec<(String, Vec<u8>)>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let published = Arc::new(Mutex::new(Vec::new()));
    let pub_clone = published.clone();

    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else { break };
            let acceptor = acceptor.clone();
            let published = pub_clone.clone();
            tokio::spawn(async move {
                let mut s: Box<dyn AsyncRw> = match acceptor {
                    Some(acc) => Box::new(acc.accept(tcp).await.unwrap()),
                    None => Box::new(tcp),
                };
                let mut buf = [0u8; 1024];
                let _n = s.read(&mut buf).await.unwrap();
                assert_eq!(buf[0], 0x10); // CONNECT
                let _ = s.write_all(&[0x20, 0x02, 0x00, 0x00]).await; // CONNACK

                let n2 = s.read(&mut buf).await.unwrap();
                if n2 > 0 && (buf[0] & 0xF0) == 0x80 {
                    // SUBSCRIBE -> send SUBACK then PUBLISH "hello-mqtt" on "sensors/temp"
                    let pid = &buf[2..4];
                    let _ = s.write_all(&[0x90, 0x03, pid[0], pid[1], 0x00]).await;
                    let topic = b"sensors/temp";
                    let payload = b"hello-mqtt";
                    let rem = 2 + topic.len() + payload.len();
                    let mut pub_pkt = vec![0x30, rem as u8, 0, topic.len() as u8];
                    pub_pkt.extend_from_slice(topic);
                    pub_pkt.extend_from_slice(payload);
                    let _ = s.write_all(&pub_pkt).await;
                } else if n2 > 2 && (buf[0] & 0xF0) == 0x30 {
                    // PUBLISH
                    let rem_len = buf[1] as usize;
                    let tlen = u16::from_be_bytes([buf[2], buf[3]]) as usize;
                    let topic = String::from_utf8_lossy(&buf[4..4 + tlen]).to_string();
                    let payload = buf[4 + tlen..(2 + rem_len).min(n2)].to_vec();
                    published.lock().unwrap().push((topic, payload));
                }
            });
        }
    });
    (addr, published)
}

async fn spawn_dns_and_doh_servers(acceptor: TlsAcceptor) -> (SocketAddr, SocketAddr, SocketAddr) {
    // 1. Target HTTP server
    let http_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = http_l.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 2048];
                loop {
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                    let Ok(n) = s.read(&mut tmp).await else { return };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let first_line = String::from_utf8_lossy(&buf).lines().next().unwrap_or("").to_string();
                let body = format!("ok:{first_line}");
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });

    // Helper building RFC 1035 A=127.0.0.1 answer from a query packet
    fn build_dns_a_reply(query: &[u8]) -> Vec<u8> {
        let mut resp = Vec::new();
        resp.extend_from_slice(&query[0..2]); // tx id
        resp.extend_from_slice(&[0x81, 0x80]); // standard response
        resp.extend_from_slice(&query[4..6]); // QDCOUNT=1
        resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
        resp.extend_from_slice(&[0, 0, 0, 0]); // NS/AR
        resp.extend_from_slice(&query[12..]); // Echo question
        resp.extend_from_slice(&[0xC0, 0x0C]); // Name pointer
        resp.extend_from_slice(&1u16.to_be_bytes()); // A
        resp.extend_from_slice(&1u16.to_be_bytes()); // IN
        resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
        resp.extend_from_slice(&4u16.to_be_bytes()); // RDLEN
        resp.extend_from_slice(&[127, 0, 0, 1]);
        resp
    }

    // 2. UDP DNS server
    let dns_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_addr = dns_sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let Ok((n, peer)) = dns_sock.recv_from(&mut buf).await else { break };
            if n > 12 {
                let qtype = u16::from_be_bytes([buf[n - 4], buf[n - 3]]);
                let reply = if qtype == 1 {
                    build_dns_a_reply(&buf[..n])
                } else {
                    let mut empty = buf[..n].to_vec();
                    empty[2] = 0x81;
                    empty[3] = 0x80;
                    empty
                };
                let _ = dns_sock.send_to(&reply, peer).await;
            }
        }
    });

    // 3. DoH HTTPS server
    let doh_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let doh_addr = doh_l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = doh_l.accept().await else { break };
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let mut tls = acc.accept(tcp).await.unwrap();
                let mut buf = Vec::new();
                let mut tmp = [0u8; 2048];
                let hdr_end = loop {
                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break p + 4;
                    }
                    let n = tls.read(&mut tmp).await.unwrap();
                    if n == 0 { return; }
                    buf.extend_from_slice(&tmp[..n]);
                };
                let head = String::from_utf8_lossy(&buf[..hdr_end]);
                let cl: usize = head
                    .lines()
                    .find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("content-length")).and_then(|(_, v)| v.trim().parse().ok()))
                    .unwrap_or(0);
                let mut body = buf[hdr_end..].to_vec();
                while body.len() < cl {
                    let n = tls.read(&mut tmp).await.unwrap();
                    if n == 0 { break; }
                    body.extend_from_slice(&tmp[..n]);
                }
                let qtype = u16::from_be_bytes([body[body.len() - 4], body[body.len() - 3]]);
                let dns_resp = if qtype == 1 {
                    build_dns_a_reply(&body)
                } else {
                    let mut empty = body.clone();
                    empty[2] = 0x81;
                    empty[3] = 0x80;
                    empty
                };
                let resp_hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
                    dns_resp.len()
                );
                let _ = tls.write_all(resp_hdr.as_bytes()).await;
                let _ = tls.write_all(&dns_resp).await;
                let _ = tls.shutdown().await;
            });
        }
    });

    (http_addr, dns_addr, doh_addr)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_ftp_ftps_tftp_dict_gopher_telnet_rtsp_mqtt_doh_haproxy_ipfs() {
    let tls = make_test_tls();
    let dir = tempdir().unwrap();
    let ca_path = dir.path().join("ca.pem");
    fs::write(&ca_path, &tls.ca_pem).unwrap();

    // 1. FTP & FTPS (passive EPSV, PASV, active EPRT, upload STOR/APPE, quote, REST resume, NLST, implicit FTPS, explicit FTPS)
    let ftp_addr = spawn_ftp_server(None, false).await;
    let ftps_impl_addr = spawn_ftp_server(Some(tls.acceptor.clone()), true).await;
    let ftps_expl_addr = spawn_explicit_ftps_server(tls.acceptor.clone()).await;

    let out = run_rcurl(&["-s", &format!("ftp://u:p@{ftp_addr}/hello.txt")]).await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"hello ftp world!");

    let out = run_rcurl(&["-s", "--disable-epsv", "-C", "6", &format!("ftp://u:p@{ftp_addr}/hello.txt")]).await;
    assert_eq!(out.stdout, b"ftp world!");

    let out = run_rcurl(&["-s", "-P", "127.0.0.1", &format!("ftp://u:p@{ftp_addr}/dir/nested.txt")]).await;
    assert_eq!(out.stdout, b"nested-ftp-file");

    let up = dir.path().join("ftp_up.txt");
    fs::write(&up, b"part1").unwrap();
    let out = run_rcurl(&["-s", "-T", up.to_str().unwrap(), &format!("ftp://u:p@{ftp_addr}/up.txt")]).await;
    assert_eq!(out.status.code(), Some(0));
    fs::write(&up, b"+part2").unwrap();
    let out = run_rcurl(&["-s", "-a", "-T", up.to_str().unwrap(), &format!("ftp://u:p@{ftp_addr}/up.txt")]).await;
    assert_eq!(out.status.code(), Some(0));
    let out = run_rcurl(&["-s", &format!("ftp://u:p@{ftp_addr}/up.txt")]).await;
    assert_eq!(out.stdout, b"part1+part2");

    let out = run_rcurl(&["-s", "-l", "-Q", "NOOP", &format!("ftp://u:p@{ftp_addr}/")]).await;
    assert!(String::from_utf8_lossy(&out.stdout).contains("up.txt"));

    let out = run_rcurl(&[
        "-s",
        "--cacert",
        ca_path.to_str().unwrap(),
        &format!("ftps://u:p@127.0.0.1:{}/hello.txt", ftps_impl_addr.port()),
    ])
    .await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"hello ftp world!");

    let out = run_rcurl(&[
        "-s",
        "--ssl-reqd",
        "--cacert",
        ca_path.to_str().unwrap(),
        &format!("ftp://u:p@127.0.0.1:{}/f.txt", ftps_expl_addr.port()),
    ])
    .await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"ftps-explicit");

    // 2. TFTP (RRQ blksize=1024, --tftp-no-options, WRQ upload, error 68)
    let tftp_addr = spawn_tftp_server().await;
    let out = run_rcurl(&["-s", "--tftp-blksize", "1024", &format!("tftp://{tftp_addr}/big.bin")]).await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout.len(), 1500);

    let out = run_rcurl(&["-s", "--tftp-no-options", &format!("tftp://{tftp_addr}/big.bin")]).await;
    assert_eq!(out.stdout.len(), 1500);

    let tftp_up = dir.path().join("tftp_up.bin");
    fs::write(&tftp_up, vec![b'U'; 700]).unwrap();
    let out = run_rcurl(&["-s", "-T", tftp_up.to_str().unwrap(), &format!("tftp://{tftp_addr}/up.bin")]).await;
    assert_eq!(out.status.code(), Some(0));
    let out = run_rcurl(&["-s", &format!("tftp://{tftp_addr}/up.bin")]).await;
    assert_eq!(out.stdout, vec![b'U'; 700]);

    let out = run_rcurl(&["-s", &format!("tftp://{tftp_addr}/missing.bin")]).await;
    assert_eq!(out.status.code(), Some(68));

    // 3. DICT, GOPHER/GOPHERS, TELNET, RTSP, MQTT/MQTTS
    let dict_addr = spawn_dict_server().await;
    let out = run_rcurl(&["-s", &format!("dict://{dict_addr}/d:rust:foldoc")]).await;
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("DEFINE foldoc rust"));

    let gopher_addr = spawn_gopher_server(None).await;
    let gophers_addr = spawn_gopher_server(Some(tls.acceptor.clone())).await;
    let out = run_rcurl(&["-s", &format!("gopher://{gopher_addr}/1/menu")]).await;
    assert_eq!(out.stdout, b"gopher-reply:/menu");
    let out = run_rcurl(&[
        "-s",
        "--cacert",
        ca_path.to_str().unwrap(),
        &format!("gophers://127.0.0.1:{}/0/sec", gophers_addr.port()),
    ])
    .await;
    assert_eq!(out.stdout, b"gopher-reply:/sec");

    let telnet_addr = spawn_telnet_server().await;
    let out = run_rcurl(&[
        "-s",
        "-t",
        "TTYPE=xterm-256color",
        &format!("telnet://{telnet_addr}"),
    ])
    .await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"ttype=xterm-256color");

    let rtsp_addr = spawn_rtsp_server().await;
    let out = run_rcurl(&["-s", "-X", "DESCRIBE", &format!("rtsp://{rtsp_addr}/live/stream")]).await;
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("rtsp-ok:DESCRIBE "));

    let (mqtt_addr, mqtt_pub) = spawn_mqtt_server(None).await;
    let (mqtts_addr, _) = spawn_mqtt_server(Some(tls.acceptor.clone())).await;
    let out = run_rcurl(&[
        "-s",
        "-d",
        "23.5C",
        &format!("mqtt://muser:mpass@{mqtt_addr}/sensors/temp"),
    ])
    .await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        mqtt_pub.lock().unwrap().as_slice(),
        &[("sensors/temp".to_string(), b"23.5C".to_vec())]
    );

    let out = run_rcurl(&[
        "-s",
        "--cacert",
        ca_path.to_str().unwrap(),
        &format!("mqtts://127.0.0.1:{}/sensors/temp", mqtts_addr.port()),
    ])
    .await;
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.ends_with(b"hello-mqtt"));

    // 4. DoH (--doh-url), UDP DNS (--dns-servers), HAProxy (--haproxy-protocol), IPFS (--ipfs-gateway), --create-file-mode
    let (http_addr, dns_addr, doh_addr) = spawn_dns_and_doh_servers(tls.acceptor.clone()).await;

    let out = run_rcurl(&[
        "-s",
        "--doh-url",
        &format!("https://127.0.0.1:{}/dns-query", doh_addr.port()),
        "--doh-insecure",
        &format!("http://doh.test.local:{}/from-doh", http_addr.port()),
    ])
    .await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"ok:GET /from-doh HTTP/1.1");

    let out = run_rcurl(&[
        "-s",
        "--dns-servers",
        &dns_addr.to_string(),
        &format!("http://udp.test.local:{}/from-udp-dns", http_addr.port()),
    ])
    .await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout, b"ok:GET /from-udp-dns HTTP/1.1");

    let out = run_rcurl(&[
        "-s",
        "--haproxy-protocol",
        "--haproxy-clientip",
        "10.1.2.3",
        &format!("http://{http_addr}/hp"),
    ])
    .await;
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("ok:PROXY TCP4 10.1.2.3 127.0.0.1 "));

    let mode_file = dir.path().join("ipfs_out.txt");
    let out = run_rcurl(&[
        "-s",
        "--ipfs-gateway",
        &format!("http://{http_addr}"),
        "--create-file-mode",
        "0600",
        "-o",
        mode_file.to_str().unwrap(),
        "ipfs://QmTestCid123/readme.txt",
    ])
    .await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        fs::read(&mode_file).unwrap(),
        b"ok:GET /ipfs/QmTestCid123/readme.txt HTTP/1.1"
    );
    #[cfg(unix)]
    {
        let mode = fs::metadata(&mode_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
