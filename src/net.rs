use crate::auth::{DigestChallenge, basic_auth_header, parse_userpwd, pick_auth_from_challenges};
use crate::dns::resolve_via_custom_dns;
use crate::error::{CurlCode, RcurlError, Result};
use crate::gssapi::{
    GSS_C_CONF_FLAG, GSS_C_DELEG_FLAG, GSS_C_INTEG_FLAG, GSS_C_MUTUAL_FLAG, GSS_C_REPLAY_FLAG,
    GSS_C_SEQUENCE_FLAG, GssClientContext, GssSession, generate_spnego_token,
};
use crate::ntlm::{build_ntlm_type1, build_ntlm_type3};
use crate::tls::{TlsCapture, build_client_config};
use crate::trace::Tracer;
use crate::types::{
    AuthPreference, ConnectToEntry, IpVersionPref, OperationConfig, ProxyConfig, ProxyKind,
    ResolveEntry, TlsConfig, TransferCallbacks,
};
use crate::util::normalize_domain_ascii;
use base64::Engine;
use bytes::{Buf, Bytes};
use http::{Method, Request};
use rustls::pki_types::ServerName;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, UnixStream};
use tokio_rustls::TlsConnector;
use url::Url;

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

pub type BoxedStream = Box<dyn AsyncStream>;

pub struct ConnectedStream {
    pub stream: BoxedStream,
    pub raw_fd: Option<i32>,
    pub remote_ip: String,
    pub remote_port: u16,
    pub local_ip: String,
    pub local_port: u16,
    pub negotiated_alpn: Option<String>,
    pub proxy_used: bool,
    pub http_connect_code: u16,
    pub connect_headers_raw: Option<String>,
    pub tls_capture: Arc<Mutex<TlsCapture>>,
    pub proxy_tls_capture: Arc<Mutex<TlsCapture>>,
    pub time_namelookup: Duration,
    pub time_connect: Duration,
    pub time_appconnect: Duration,
}

struct CloseHookTcpStream {
    inner: Option<TcpStream>,
    callbacks: Arc<dyn TransferCallbacks>,
}

impl AsyncRead for CloseHookTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(self.inner.as_mut().expect("closed tcp stream")).poll_read(cx, buf)
    }
}

impl AsyncWrite for CloseHookTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.inner.as_mut().expect("closed tcp stream")).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.inner.as_mut().expect("closed tcp stream")).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.inner.as_mut().expect("closed tcp stream")).poll_shutdown(cx)
    }
}

impl Drop for CloseHookTcpStream {
    fn drop(&mut self) {
        if let Some(tcp) = self.inner.take()
            && let Ok(std_s) = tcp.into_std()
        {
            use std::os::unix::io::IntoRawFd;
            let fd = std_s.into_raw_fd();
            let _ = self.callbacks.on_closesocket(fd);
        }
    }
}

fn wrap_tcp_with_close_hook(tcp: TcpStream, cfg: &OperationConfig) -> BoxedStream {
    if let Some(cb) = &cfg.callbacks
        && cb.has_closesocket()
    {
        let hooked = CloseHookTcpStream {
            inner: Some(tcp),
            callbacks: cb.clone(),
        };
        Box::new(throttled_stream(hooked, cfg))
    } else {
        Box::new(throttled_stream(tcp, cfg))
    }
}

/// Rate-limited async stream wrapper enforcing `--limit-rate` and `--max-send-speed`.
pub struct ThrottledStream<S> {
    inner: S,
    recv_limit_bps: Option<u64>,
    send_limit_bps: Option<u64>,
    start: Instant,
    bytes_rx: u64,
    bytes_tx: u64,
    rx_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    tx_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<S> ThrottledStream<S> {
    pub fn new(inner: S, limit_bps: Option<u64>) -> Self {
        Self::with_limits(inner, limit_bps, limit_bps)
    }

    pub fn with_limits(
        inner: S,
        recv_limit_bps: Option<u64>,
        send_limit_bps: Option<u64>,
    ) -> Self {
        Self {
            inner,
            recv_limit_bps,
            send_limit_bps,
            start: Instant::now(),
            bytes_rx: 0,
            bytes_tx: 0,
            rx_sleep: None,
            tx_sleep: None,
        }
    }

    fn delay_for(&self, limit_bps: Option<u64>, total_bytes: u64) -> Option<Duration> {
        let bps = limit_bps?;
        if bps == 0 {
            return None;
        }
        let expected = Duration::from_secs_f64(total_bytes as f64 / bps as f64);
        let elapsed = self.start.elapsed();
        expected.checked_sub(elapsed)
    }
}

pub(crate) fn throttled_stream<S>(inner: S, cfg: &OperationConfig) -> ThrottledStream<S> {
    let send_limit = cfg.max_send_speed.or(cfg.limit_rate);
    ThrottledStream::with_limits(inner, cfg.limit_rate, send_limit)
}

impl<S: AsyncRead + Unpin> AsyncRead for ThrottledStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(sleep) = self.rx_sleep.as_mut() {
            match sleep.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(()) => self.rx_sleep = None,
            }
        }
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let added = (buf.filled().len() - before) as u64;
            if added > 0 {
                self.bytes_rx = self.bytes_rx.saturating_add(added);
                let total = self.bytes_rx;
                let lim = self.recv_limit_bps;
                if let Some(wait) = self.delay_for(lim, total)
                    && wait > Duration::from_millis(1)
                {
                    self.rx_sleep = Some(Box::pin(tokio::time::sleep(wait)));
                }
            }
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ThrottledStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(sleep) = self.tx_sleep.as_mut() {
            match sleep.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(()) => self.tx_sleep = None,
            }
        }
        let max_chunk = match self.send_limit_bps {
            Some(bps) if bps > 0 => (bps / 10).clamp(1024, 65536) as usize,
            _ => buf.len(),
        };
        let slice = &buf[..buf.len().min(max_chunk)];
        let res = Pin::new(&mut self.inner).poll_write(cx, slice);
        if let Poll::Ready(Ok(n)) = &res
            && *n > 0
        {
            self.bytes_tx = self.bytes_tx.saturating_add(*n as u64);
            let total = self.bytes_tx;
            let lim = self.send_limit_bps;
            if let Some(wait) = self.delay_for(lim, total)
                && wait > Duration::from_millis(1)
            {
                self.tx_sleep = Some(Box::pin(tokio::time::sleep(wait)));
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(sleep) = self.tx_sleep.as_mut() {
            match sleep.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(()) => self.tx_sleep = None,
            }
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub fn parse_proxy_url(raw: &str, default_kind: ProxyKind) -> Result<ProxyConfig> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RcurlError::new(CurlCode::BadFunctionArgument, "empty proxy string"));
    }
    let normalized = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        let prefix = match default_kind {
            ProxyKind::Https => "https",
            ProxyKind::Socks4 => "socks4",
            ProxyKind::Socks4a => "socks4a",
            ProxyKind::Socks5 => "socks5",
            ProxyKind::Socks5h => "socks5h",
            ProxyKind::Http => "http",
        };
        format!("{prefix}://{trimmed}")
    };
    let parsed = Url::parse(&normalized).map_err(|e| {
        RcurlError::new(CurlCode::CouldntResolveProxy, format!("invalid proxy URL '{raw}': {e}"))
    })?;
    let kind = match parsed.scheme().to_ascii_lowercase().as_str() {
        "http" => ProxyKind::Http,
        "https" => ProxyKind::Https,
        "socks4" => ProxyKind::Socks4,
        "socks4a" => ProxyKind::Socks4a,
        "socks" | "socks5" => ProxyKind::Socks5,
        "socks5h" => ProxyKind::Socks5h,
        other => {
            return Err(RcurlError::new(
                CurlCode::UnsupportedProtocol,
                format!("unsupported proxy scheme '{other}'"),
            ))
        }
    };
    let host = parsed
        .host_str()
        .ok_or_else(|| RcurlError::new(CurlCode::CouldntResolveProxy, "proxy URL missing host"))?
        .trim_matches(['[', ']'])
        .to_string();
    let port = parsed.port().unwrap_or(match kind {
        ProxyKind::Https => 443,
        ProxyKind::Http => 1080,
        ProxyKind::Socks4 | ProxyKind::Socks4a | ProxyKind::Socks5 | ProxyKind::Socks5h => 1080,
    });
    let username = if parsed.username().is_empty() {
        None
    } else {
        Some(
            percent_encoding::percent_decode_str(parsed.username())
                .decode_utf8_lossy()
                .to_string(),
        )
    };
    let password = parsed.password().map(|p| {
        percent_encoding::percent_decode_str(p)
            .decode_utf8_lossy()
            .to_string()
    });
    Ok(ProxyConfig {
        kind,
        host,
        port,
        username,
        password,
        ..ProxyConfig::default()
    })
}

pub fn effective_proxy_for_url(cfg: &OperationConfig, target: &Url) -> Result<Option<ProxyConfig>> {
    if is_noproxy(cfg, target) {
        return Ok(None);
    }

    if let Some(p) = &cfg.proxy
        && !p.host.is_empty()
    {
        return Ok(Some(p.clone()));
    }

    let scheme = target.scheme().to_ascii_lowercase();
    let env_keys: &[&str] = match scheme.as_str() {
        "https" | "wss" | "ftps" | "smtps" | "imaps" | "pop3s" | "gophers" | "rtsps" | "mqtts"
        | "ldaps" => {
            &["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"]
        }
        _ => &["http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"],
    };
    for key in env_keys {
        if let Ok(val) = std::env::var(key)
            && !val.trim().is_empty()
        {
            let mut p = parse_proxy_url(&val, ProxyKind::Http)?;
            if let Some(cli_proxy) = &cfg.proxy {
                if let Some(u) = &cli_proxy.username {
                    p.username = Some(u.clone());
                }
                if let Some(pw) = &cli_proxy.password {
                    p.password = Some(pw.clone());
                }
                p.tunnel |= cli_proxy.tunnel;
                p.http10 |= cli_proxy.http10;
                p.suppress_connect_headers |= cli_proxy.suppress_connect_headers;
                if !cli_proxy.headers.is_empty() {
                    p.headers.extend(cli_proxy.headers.clone());
                }
                if cli_proxy.auth_preference != AuthPreference::Basic {
                    p.auth_preference = cli_proxy.auth_preference;
                }
                p.tls = cli_proxy.tls.clone();
            }
            return Ok(Some(p));
        }
    }
    Ok(None)
}

fn is_noproxy(cfg: &OperationConfig, target: &Url) -> bool {
    let host = target.host_str().unwrap_or("");
    let port = target
        .port()
        .or_else(|| default_port_for_scheme(target.scheme()))
        .unwrap_or(80);
    let noproxy = cfg
        .noproxy
        .clone()
        .or_else(|| std::env::var("no_proxy").ok())
        .or_else(|| std::env::var("NO_PROXY").ok());
    matches!(noproxy, Some(ref np) if matches_noproxy(host, port, np))
}

pub fn matches_noproxy(host: &str, port: u16, noproxy: &str) -> bool {
    let host_lower = normalize_domain_ascii(host);
    for entry in noproxy.split([',', ' ']).map(str::trim).filter(|s| !s.is_empty()) {
        if entry == "*" {
            return true;
        }
        let (pat_host, pat_port) = match entry.rsplit_once(':') {
            Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => {
                (h.trim_matches(['[', ']']), p.parse::<u16>().ok())
            }
            _ => (entry.trim_matches(['[', ']']), None),
        };
        if let Some(pp) = pat_port
            && pp != port
        {
            continue;
        }
        if let Some((net_ip, prefix)) = pat_host.split_once('/')
            && let (Ok(target_ip), Ok(base_ip), Ok(bits)) = (
                host_lower.parse::<IpAddr>(),
                net_ip.parse::<IpAddr>(),
                prefix.parse::<u32>(),
            )
            && ip_in_cidr(target_ip, base_ip, bits)
        {
            return true;
        }
        let pat_clean = normalize_domain_ascii(pat_host.trim_start_matches('.'));
        if pat_clean.is_empty() {
            continue;
        }
        if host_lower == pat_clean
            || (host_lower.len() > pat_clean.len()
                && host_lower.ends_with(&pat_clean)
                && host_lower.as_bytes()[host_lower.len() - pat_clean.len() - 1] == b'.')
        {
            return true;
        }
    }
    false
}

fn ip_in_cidr(ip: IpAddr, net: IpAddr, prefix: u32) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                !0u32 << (32 - prefix)
            };
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                !0u128 << (128 - prefix)
            };
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

pub fn apply_connect_to(
    host: &str,
    port: u16,
    entries: &[ConnectToEntry],
) -> (String, u16) {
    let host_norm = normalize_domain_ascii(host);
    for e in entries {
        let src_norm = if e.source_host.is_empty() || e.source_host == "*" {
            String::new()
        } else {
            normalize_domain_ascii(&e.source_host)
        };
        let host_match = e.source_host.is_empty()
            || e.source_host == "*"
            || src_norm == host_norm;
        let port_match = e.source_port.is_none() || e.source_port == Some(port);
        if host_match && port_match {
            let target_h = if e.target_host.is_empty() {
                host.to_string()
            } else {
                e.target_host.clone()
            };
            let target_p = e.target_port.unwrap_or(port);
            return (target_h, target_p);
        }
    }
    (host.to_string(), port)
}

pub async fn resolve_host_addrs(
    host: &str,
    port: u16,
    ip_pref: IpVersionPref,
    resolve_entries: &[ResolveEntry],
    is_proxy: bool,
) -> Result<Vec<SocketAddr>> {
    resolve_host_addrs_ex(
        host,
        port,
        ip_pref,
        resolve_entries,
        is_proxy,
        Duration::from_secs(60),
        false,
    )
    .await
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DnsCacheKey {
    host: String,
    port: u16,
    ip_pref: u8,
}

type DnsCacheMap = HashMap<DnsCacheKey, (Instant, Vec<SocketAddr>)>;

static DNS_CACHE: OnceLock<Mutex<DnsCacheMap>> = OnceLock::new();

fn dns_cache_get(host: &str, port: u16, ip_pref: IpVersionPref, ttl: Duration) -> Option<Vec<SocketAddr>> {
    if ttl.is_zero() {
        return None;
    }
    let cache = DNS_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = DnsCacheKey {
        host: host.to_ascii_lowercase(),
        port,
        ip_pref: ip_pref as u8,
    };
    let mut g = cache.lock().ok()?;
    if let Some((inserted, addrs)) = g.get(&key) {
        if inserted.elapsed() <= ttl {
            return Some(addrs.clone());
        }
        g.remove(&key);
    }
    None
}

pub fn dns_cache_put(host: &str, port: u16, ip_pref: IpVersionPref, addrs: &[SocketAddr]) {
    let cache = DNS_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = DnsCacheKey {
        host: host.to_ascii_lowercase(),
        port,
        ip_pref: ip_pref as u8,
    };
    if let Ok(mut g) = cache.lock() {
        if g.len() > 1024 {
            g.clear();
        }
        g.insert(key, (Instant::now(), addrs.to_vec()));
    }
}

pub fn shuffle_addrs_if_needed(addrs: &mut [SocketAddr], shuffle: bool) {
    if shuffle && addrs.len() > 1 {
        let mut rnd = [0u8; 8];
        if aws_lc_rs::rand::fill(&mut rnd).is_ok() {
            let mut seed = u64::from_le_bytes(rnd);
            for i in (1..addrs.len()).rev() {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                let j = ((seed >> 32) as usize) % (i + 1);
                addrs.swap(i, j);
            }
        }
    }
}

pub async fn resolve_host_addrs_ex(
    host: &str,
    port: u16,
    ip_pref: IpVersionPref,
    resolve_entries: &[ResolveEntry],
    is_proxy: bool,
    cache_ttl: Duration,
    shuffle: bool,
) -> Result<Vec<SocketAddr>> {
    let clean_host = normalize_domain_ascii(host);
    for entry in resolve_entries {
        if (entry.host == "*" || normalize_domain_ascii(&entry.host) == clean_host)
            && (entry.port == 0 || entry.port == port)
        {
            let mut filtered: Vec<SocketAddr> = entry
                .addrs
                .iter()
                .filter(|ip| ip_matches_pref(ip, ip_pref))
                .map(|&ip| SocketAddr::new(ip, port))
                .collect();
            if !filtered.is_empty() {
                shuffle_addrs_if_needed(&mut filtered, shuffle);
                return Ok(filtered);
            }
        }
    }

    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        if !ip_matches_pref(&ip, ip_pref) {
            return Err(RcurlError::new(
                if is_proxy {
                    CurlCode::CouldntResolveProxy
                } else {
                    CurlCode::CouldntResolveHost
                },
                format!("address {clean_host} incompatible with IP family preference"),
            ));
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    if let Some(mut cached) = dns_cache_get(&clean_host, port, ip_pref, cache_ttl) {
        shuffle_addrs_if_needed(&mut cached, shuffle);
        return Ok(cached);
    }

    let lookup = tokio::net::lookup_host((clean_host.as_str(), port))
        .await
        .map_err(|e| {
            RcurlError::new(
                if is_proxy {
                    CurlCode::CouldntResolveProxy
                } else {
                    CurlCode::CouldntResolveHost
                },
                format!("Could not resolve host: {clean_host} ({e})"),
            )
        })?;

    let mut addrs: Vec<SocketAddr> = lookup
        .filter(|sa| ip_matches_pref(&sa.ip(), ip_pref))
        .collect();
    if addrs.is_empty() {
        return Err(RcurlError::new(
            if is_proxy {
                CurlCode::CouldntResolveProxy
            } else {
                CurlCode::CouldntResolveHost
            },
            format!("Could not resolve host: {clean_host}"),
        ));
    }
    if !cache_ttl.is_zero() {
        dns_cache_put(&clean_host, port, ip_pref, &addrs);
    }
    shuffle_addrs_if_needed(&mut addrs, shuffle);
    Ok(addrs)
}

fn ip_matches_pref(ip: &IpAddr, pref: IpVersionPref) -> bool {
    match pref {
        IpVersionPref::Any => true,
        IpVersionPref::V4 => ip.is_ipv4(),
        IpVersionPref::V6 => ip.is_ipv6(),
    }
}

pub async fn connect_for_url(
    target: &Url,
    cfg: &OperationConfig,
    alpn_protocols: Vec<Vec<u8>>,
    force_tunnel: bool,
    tracer: &Tracer,
    xfer_id: u64,
    conn_id: u64,
) -> Result<ConnectedStream> {
    let overall_start = Instant::now();
    let tls_capture = Arc::new(Mutex::new(TlsCapture::default()));
    let proxy_tls_capture = Arc::new(Mutex::new(TlsCapture::default()));

    if let Some(_abstract_name) = &cfg.abstract_unix_socket {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::net::SocketAddr as StdUnixAddr;
            let addr = StdUnixAddr::from_abstract_name(_abstract_name.as_bytes()).map_err(|e| {
                RcurlError::new(
                    CurlCode::InterfaceFailed,
                    format!("invalid abstract unix socket name: {e}"),
                )
            })?;
            let std_sock = std::os::unix::net::UnixStream::connect_addr(&addr).map_err(|e| {
                RcurlError::new(CurlCode::CouldntConnect, format!("abstract unix connect error: {e}"))
            })?;
            let raw_fd = Some(std::os::unix::io::AsRawFd::as_raw_fd(&std_sock));
            std_sock.set_nonblocking(true).ok();
            let unix = UnixStream::from_std(std_sock).map_err(|e| {
                RcurlError::new(CurlCode::CouldntConnect, format!("abstract unix error: {e}"))
            })?;
            let t_connect = overall_start.elapsed();
            let stream: BoxedStream = Box::new(throttled_stream(unix, cfg));
            return Ok(ConnectedStream {
                stream,
                raw_fd,
                remote_ip: format!("@{_abstract_name}"),
                remote_port: 0,
                local_ip: "unix".to_string(),
                local_port: 0,
                negotiated_alpn: None,
                proxy_used: false,
                http_connect_code: 0,
                connect_headers_raw: None,
                tls_capture,
                proxy_tls_capture,
                time_namelookup: Duration::ZERO,
                time_connect: t_connect,
                time_appconnect: Duration::ZERO,
            });
        }
        #[cfg(not(target_os = "linux"))]
        {
            return Err(RcurlError::new(
                CurlCode::InterfaceFailed,
                "Abstract Unix domain sockets (--abstract-unix-socket) are only supported on Linux",
            ));
        }
    }

    if let Some(unix_path) = &cfg.unix_socket {
        tracer.info(xfer_id, conn_id, &format!("Connecting to unix socket {}", unix_path.display()));
        let unix = tokio::time::timeout(cfg.connect_timeout, UnixStream::connect(unix_path))
            .await
            .map_err(|_| RcurlError::new(CurlCode::OperationTimedout, "Unix socket connect timed out"))?
            .map_err(|e| RcurlError::new(CurlCode::CouldntConnect, format!("Unix socket error: {e}")))?;
        let t_connect = overall_start.elapsed();
        let is_tls = matches!(
            target.scheme(),
            "https"
                | "wss"
                | "ftps"
                | "gophers"
                | "rtsps"
                | "mqtts"
                | "smtps"
                | "imaps"
                | "pop3s"
                | "ldaps"
        );
        let raw_fd = Some(std::os::unix::io::AsRawFd::as_raw_fd(&unix));
        let mut stream: BoxedStream = Box::new(throttled_stream(unix, cfg));
        let mut negotiated_alpn = None;
        let mut t_appconnect = Duration::ZERO;
        if is_tls {
            let host = target.host_str().unwrap_or("localhost");
            let eff_tls = cfg.effective_tls();
            let (tls_stream, alpn) =
                wrap_tls(stream, host, &eff_tls, alpn_protocols, tls_capture.clone(), cfg.connect_timeout)
                    .await?;
            stream = Box::new(tls_stream);
            negotiated_alpn = alpn;
            t_appconnect = overall_start.elapsed();
        }
        return Ok(ConnectedStream {
            stream,
            raw_fd,
            remote_ip: unix_path.display().to_string(),
            remote_port: 0,
            local_ip: "unix".to_string(),
            local_port: 0,
            negotiated_alpn,
            proxy_used: false,
            http_connect_code: 0,
            connect_headers_raw: None,
            tls_capture,
            proxy_tls_capture,
            time_namelookup: Duration::ZERO,
            time_connect: t_connect,
            time_appconnect: t_appconnect,
        });
    }

    let orig_host = target
        .host_str()
        .ok_or_else(|| RcurlError::new(CurlCode::UrlMalformat, "URL missing host"))?
        .trim_matches(['[', ']'])
        .to_string();
    let orig_port = target
        .port()
        .or_else(|| default_port_for_scheme(target.scheme()))
        .ok_or_else(|| RcurlError::new(CurlCode::UrlMalformat, "URL missing port"))?;
    let is_tls = matches!(
        target.scheme(),
        "https"
            | "wss"
            | "ftps"
            | "gophers"
            | "rtsps"
            | "mqtts"
            | "smtps"
            | "imaps"
            | "pop3s"
            | "ldaps"
    );

    let main_proxy = effective_proxy_for_url(cfg, target)?;
    let preproxy = if is_noproxy(cfg, target) {
        None
    } else {
        cfg.preproxy.clone()
    };

    let active_chain: Option<(Option<ProxyConfig>, ProxyConfig)> = match (preproxy, main_proxy) {
        (Some(pre), Some(main)) => Some((Some(pre), main)),
        (None, Some(main)) => Some((None, main)),
        (Some(pre), None) => Some((None, pre)),
        (None, None) => None,
    };

    if let Some((pre_opt, proxy_cfg)) = active_chain {
        let first_hop = pre_opt.as_ref().unwrap_or(&proxy_cfg);
        if let Some(cb) = &cfg.callbacks {
            cb.on_resolver_start()?;
        }
        let lookup_start = Instant::now();
        let first_addrs = resolve_host_addrs_ex(
            &first_hop.host,
            first_hop.port,
            cfg.ip_version,
            &cfg.resolve,
            true,
            cfg.dns_cache_timeout,
            cfg.dns_shuffle_addresses,
        )
        .await?;
        let t_namelookup = lookup_start.elapsed();
        tracer.info(
            xfer_id,
            conn_id,
            &format!("Uses proxy {}:{}", first_hop.host, first_hop.port),
        );

        let need_tunnel = force_tunnel
            || is_tls
            || proxy_cfg.tunnel
            || (cfg.proxy_http3 && proxy_cfg.kind == ProxyKind::Https)
            || matches!(
                proxy_cfg.kind,
                ProxyKind::Socks4 | ProxyKind::Socks4a | ProxyKind::Socks5 | ProxyKind::Socks5h
            );

        if cfg.proxy_http3 && proxy_cfg.kind == ProxyKind::Https {
            if pre_opt.is_some() {
                return Err(RcurlError::new(
                    CurlCode::Proxy,
                    "--proxy-http3 cannot be combined with a TCP preproxy",
                ));
            }
            let (http_connect_code, raw_hdrs, h3_tunnel, remote_addr, local_addr, t_connect, h3_tls_cap) =
                http3_connect_tunnel(
                    &first_addrs,
                    &proxy_cfg,
                    &orig_host,
                    orig_port,
                    cfg.connect_timeout,
                    tracer,
                    xfer_id,
                    conn_id,
                )
                .await?;
            let connect_headers_raw = (!proxy_cfg.suppress_connect_headers).then_some(raw_hdrs);
            let mut stream: BoxedStream = Box::new(throttled_stream(h3_tunnel, cfg));
            let mut negotiated_alpn = None;
            let mut t_appconnect = Duration::ZERO;
            if is_tls {
                let eff_tls = cfg.effective_tls();
                let (tls_stream, alpn) = wrap_tls(
                    stream,
                    &orig_host,
                    &eff_tls,
                    alpn_protocols,
                    tls_capture.clone(),
                    cfg.connect_timeout,
                )
                .await?;
                stream = Box::new(tls_stream);
                negotiated_alpn = alpn;
                t_appconnect = overall_start.elapsed();
            }
            return Ok(ConnectedStream {
                stream,
                raw_fd: None,
                remote_ip: remote_addr.ip().to_string(),
                remote_port: remote_addr.port(),
                local_ip: local_addr.ip().to_string(),
                local_port: local_addr.port(),
                negotiated_alpn,
                proxy_used: true,
                http_connect_code,
                connect_headers_raw,
                tls_capture,
                proxy_tls_capture: h3_tls_cap,
                time_namelookup: t_namelookup,
                time_connect: t_connect,
                time_appconnect: t_appconnect,
            });
        }

        let (tcp, remote_addr, local_addr) = connect_tcp_addrs(&first_addrs, cfg).await?;
        let t_connect = overall_start.elapsed();
        let raw_fd = Some(std::os::unix::io::AsRawFd::as_raw_fd(&tcp));
        let mut stream: BoxedStream = wrap_tcp_with_close_hook(tcp, cfg);

        if let Some(pre_cfg) = &pre_opt {
            if pre_cfg.kind == ProxyKind::Https {
                let (tls_proxy, _) = wrap_tls(
                    stream,
                    &pre_cfg.host,
                    &pre_cfg.tls,
                    vec![b"http/1.1".to_vec()],
                    proxy_tls_capture.clone(),
                    cfg.connect_timeout,
                )
                .await
                .map_err(|e| {
                    RcurlError::new(CurlCode::Proxy, format!("Preproxy TLS error: {}", e.message))
                })?;
                stream = Box::new(tls_proxy);
            }
            let (_, _, s) = run_proxy_tunnel(
                stream,
                pre_cfg,
                &proxy_cfg.host,
                proxy_cfg.port,
                cfg,
                true,
                tracer,
                xfer_id,
                conn_id,
            )
            .await?;
            stream = s;
            tracer.info(
                xfer_id,
                conn_id,
                &format!("Uses proxy {}:{} via preproxy", proxy_cfg.host, proxy_cfg.port),
            );
        }

        let mut proxy_h2_client: Option<h2::client::SendRequest<Bytes>> = None;
        let mut opt_stream = Some(stream);
        if proxy_cfg.kind == ProxyKind::Https {
            let proxy_alpn = if cfg.proxy_http2 && need_tunnel {
                vec![b"h2".to_vec(), b"http/1.1".to_vec()]
            } else {
                vec![b"http/1.1".to_vec()]
            };
            let (tls_proxy, alpn_opt) = wrap_tls(
                opt_stream.take().expect("proxy stream"),
                &proxy_cfg.host,
                &proxy_cfg.tls,
                proxy_alpn,
                proxy_tls_capture.clone(),
                cfg.connect_timeout,
            )
            .await
            .map_err(|e| RcurlError::new(CurlCode::Proxy, format!("Proxy TLS error: {}", e.message)))?;
            if alpn_opt.as_deref() == Some("h2") {
                let (client, h2_conn) = h2::client::handshake(tls_proxy)
                    .await
                    .map_err(|e| {
                        RcurlError::new(
                            CurlCode::Proxy,
                            format!("HTTP/2 proxy handshake failed: {e}"),
                        )
                    })?;
                tokio::spawn(async move {
                    let _ = h2_conn.await;
                });
                proxy_h2_client = Some(client);
            } else {
                opt_stream = Some(Box::new(tls_proxy));
            }
        }

        let (http_connect_code, connect_headers_raw, mut stream) =
            if let Some(h2_client) = proxy_h2_client {
                let (code, raw_hdrs, h2_tunnel) = http2_connect_tunnel(
                    h2_client,
                    &orig_host,
                    orig_port,
                    &proxy_cfg,
                    tracer,
                    xfer_id,
                    conn_id,
                )
                .await?;
                let conn_hdrs = (!proxy_cfg.suppress_connect_headers).then_some(raw_hdrs);
                let boxed: BoxedStream = Box::new(throttled_stream(h2_tunnel, cfg));
                (code, conn_hdrs, boxed)
            } else {
                let s = opt_stream.take().expect("proxy stream");
                run_proxy_tunnel(
                    s,
                    &proxy_cfg,
                    &orig_host,
                    orig_port,
                    cfg,
                    need_tunnel,
                    tracer,
                    xfer_id,
                    conn_id,
                )
                .await?
            };

        let mut negotiated_alpn = None;
        let mut t_appconnect = Duration::ZERO;
        if is_tls {
            let eff_tls = cfg.effective_tls();
            let (tls_stream, alpn) = wrap_tls(
                stream,
                &orig_host,
                &eff_tls,
                alpn_protocols,
                tls_capture.clone(),
                cfg.connect_timeout,
            )
            .await?;
            stream = Box::new(tls_stream);
            negotiated_alpn = alpn;
            t_appconnect = overall_start.elapsed();
        }

        return Ok(ConnectedStream {
            stream,
            raw_fd,
            remote_ip: remote_addr.ip().to_string(),
            remote_port: remote_addr.port(),
            local_ip: local_addr.ip().to_string(),
            local_port: local_addr.port(),
            negotiated_alpn,
            proxy_used: true,
            http_connect_code,
            connect_headers_raw,
            tls_capture,
            proxy_tls_capture,
            time_namelookup: t_namelookup,
            time_connect: t_connect,
            time_appconnect: t_appconnect,
        });
    }

    // Direct connection (with --connect-to, --resolve, and --doh-url / --dns-servers)
    let (connect_host, connect_port) = apply_connect_to(&orig_host, orig_port, &cfg.connect_to);
    if let Some(cb) = &cfg.callbacks {
        cb.on_resolver_start()?;
    }
    let lookup_start = Instant::now();
    let addrs = if let Some(custom) = resolve_via_custom_dns(&connect_host, connect_port, cfg, tracer, false).await? {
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
    let t_namelookup = lookup_start.elapsed();
    tracer.info(
        xfer_id,
        conn_id,
        &format!("Trying {}:{}...", addrs[0].ip(), addrs[0].port()),
    );
    let (tcp, remote_addr, local_addr) = connect_tcp_addrs(&addrs, cfg).await?;
    let t_connect = overall_start.elapsed();
    tracer.info(
        xfer_id,
        conn_id,
        &format!("Connected to {connect_host} ({}) port {}", remote_addr.ip(), remote_addr.port()),
    );

    let raw_fd = Some(std::os::unix::io::AsRawFd::as_raw_fd(&tcp));
    let mut stream: BoxedStream = wrap_tcp_with_close_hook(tcp, cfg);
    if cfg.haproxy_protocol {
        send_haproxy_v1(&mut stream, local_addr, remote_addr, cfg.haproxy_clientip.as_deref()).await?;
    }
    let mut negotiated_alpn = None;
    let mut t_appconnect = Duration::ZERO;
    if is_tls {
        let eff_tls = cfg.effective_tls();
        let (tls_stream, alpn) = wrap_tls(
            stream,
            &orig_host,
            &eff_tls,
            alpn_protocols,
            tls_capture.clone(),
            cfg.connect_timeout,
        )
        .await?;
        stream = Box::new(tls_stream);
        negotiated_alpn = alpn;
        t_appconnect = overall_start.elapsed();
        if let Some(a) = &negotiated_alpn {
            tracer.info(xfer_id, conn_id, &format!("ALPN: server accepted {a}"));
        }
    }

    Ok(ConnectedStream {
        stream,
        raw_fd,
        remote_ip: remote_addr.ip().to_string(),
        remote_port: remote_addr.port(),
        local_ip: local_addr.ip().to_string(),
        local_port: local_addr.port(),
        negotiated_alpn,
        proxy_used: false,
        http_connect_code: 0,
        connect_headers_raw: None,
        tls_capture,
        proxy_tls_capture,
        time_namelookup: t_namelookup,
        time_connect: t_connect,
        time_appconnect: t_appconnect,
    })
}

pub async fn wrap_tls_stream(
    stream: BoxedStream,
    host: &str,
    tls: &TlsConfig,
    alpn_protocols: Vec<Vec<u8>>,
    capture: Arc<Mutex<TlsCapture>>,
    timeout: Duration,
) -> Result<(BoxedStream, Option<String>)> {
    let (tls_s, alpn) = wrap_tls(stream, host, tls, alpn_protocols, capture, timeout).await?;
    Ok((Box::new(tls_s), alpn))
}

pub async fn connect_plain_addr(addr: SocketAddr, cfg: &OperationConfig) -> Result<BoxedStream> {
    let (tcp, _, _) = connect_tcp_addrs(&[addr], cfg).await?;
    Ok(wrap_tcp_with_close_hook(tcp, cfg))
}

async fn send_haproxy_v1(
    stream: &mut BoxedStream,
    local: SocketAddr,
    remote: SocketAddr,
    client_ip_override: Option<&str>,
) -> Result<()> {
    let src_ip: IpAddr = match client_ip_override {
        Some(s) => s.parse().map_err(|_| {
            RcurlError::new(
                CurlCode::BadFunctionArgument,
                format!("invalid --haproxy-clientip '{s}'"),
            )
        })?,
        None => local.ip(),
    };
    let line = match (src_ip, remote.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            format!("PROXY TCP4 {s} {d} {} {}\r\n", local.port(), remote.port())
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            format!("PROXY TCP6 {s} {d} {} {}\r\n", local.port(), remote.port())
        }
        _ => "PROXY UNKNOWN\r\n".to_string(),
    };
    stream
        .write_all(line.as_bytes())
        .await
        .map_err(|e| RcurlError::new(CurlCode::SendError, format!("HAProxy write failed: {e}")))
}

#[derive(Clone)]
struct TcpSockOpts {
    mptcp: bool,
    tcp_nodelay: bool,
    no_keepalive: bool,
    keepalive_time: Option<u64>,
    keepalive_intvl: Option<u64>,
    keepalive_cnt: Option<u32>,
    tcp_fastopen: bool,
    vlan_priority: Option<i32>,
    ip_tos: Option<i32>,
    interface: Option<String>,
    local_port: Option<(u16, u16)>,
    callbacks: Option<Arc<dyn TransferCallbacks>>,
}

#[cfg(unix)]
fn lookup_ifaddrs_ip(ifname: &str, want_v4: bool) -> io::Result<Option<IpAddr>> {
    use std::ffi::CStr;
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut cur = ifap;
    let mut found = None;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        if !ifa.ifa_name.is_null() {
            let name = unsafe { CStr::from_ptr(ifa.ifa_name) }.to_string_lossy();
            if name == ifname && !ifa.ifa_addr.is_null() {
                let family = unsafe { (*ifa.ifa_addr).sa_family } as i32;
                if want_v4 && family == libc::AF_INET {
                    let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                    found = Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr))));
                    break;
                } else if !want_v4 && family == libc::AF_INET6 {
                    let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                    found = Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)));
                    break;
                }
            }
        }
        cur = ifa.ifa_next;
    }
    unsafe { libc::freeifaddrs(ifap) };
    Ok(found)
}

pub fn resolve_interface_bind_ip(iface_spec: &str, want_v4: bool) -> io::Result<IpAddr> {
    let (force_if, force_host, name) = if let Some(rest) = iface_spec.strip_prefix("if!") {
        (true, false, rest)
    } else if let Some(rest) = iface_spec.strip_prefix("host!") {
        (false, true, rest)
    } else {
        (false, false, iface_spec)
    };
    if !force_if && let Ok(ip) = name.parse::<IpAddr>() {
        if ip.is_ipv4() == want_v4 {
            return Ok(ip);
        }
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("interface bind failed: address family mismatch for '{name}'"),
        ));
    }
    if force_host {
        use std::net::ToSocketAddrs;
        if let Ok(mut it) = (name, 0).to_socket_addrs()
            && let Some(sa) = it.find(|sa| sa.ip().is_ipv4() == want_v4)
        {
            return Ok(sa.ip());
        }
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("interface bind failed: host '{name}' unavailable"),
        ));
    }
    #[cfg(unix)]
    if let Some(ip) = lookup_ifaddrs_ip(name, want_v4)? {
        return Ok(ip);
    }
    if !force_if {
        use std::net::ToSocketAddrs;
        if let Ok(mut it) = (name, 0).to_socket_addrs()
            && let Some(sa) = it.find(|sa| sa.ip().is_ipv4() == want_v4)
        {
            return Ok(sa.ip());
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        format!("interface bind failed: '{iface_spec}' not found"),
    ))
}

async fn connect_single_addr(
    addr: SocketAddr,
    opts: Arc<TcpSockOpts>,
) -> io::Result<(TcpStream, SocketAddr, SocketAddr)> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    #[cfg(target_os = "linux")]
    let proto = if opts.mptcp {
        Protocol::from(262) // IPPROTO_MPTCP
    } else {
        Protocol::TCP
    };
    #[cfg(not(target_os = "linux"))]
    let _ = opts.mptcp;
    #[cfg(not(target_os = "linux"))]
    let proto = Protocol::TCP;

    let sock = if let Some(cb) = &opts.callbacks {
        match cb.on_opensocket(0, addr, libc::SOCK_STREAM, libc::IPPROTO_TCP) {
            Ok(Some(fd)) => {
                use std::os::unix::io::FromRawFd;
                unsafe { Socket::from_raw_fd(fd) }
            }
            Ok(None) => Socket::new(domain, Type::STREAM, Some(proto))
                .or_else(|_| Socket::new(domain, Type::STREAM, Some(Protocol::TCP)))?,
            Err(e) => return Err(io::Error::new(io::ErrorKind::ConnectionRefused, e.message)),
        }
    } else {
        Socket::new(domain, Type::STREAM, Some(proto))
            .or_else(|_| Socket::new(domain, Type::STREAM, Some(Protocol::TCP)))?
    };
    sock.set_nonblocking(true)?;
    let _ = sock.set_nodelay(opts.tcp_nodelay);
    if !opts.no_keepalive {
        let mut ka = socket2::TcpKeepalive::new();
        if let Some(secs) = opts.keepalive_time {
            ka = ka.with_time(Duration::from_secs(secs));
        }
        if let Some(intvl) = opts.keepalive_intvl {
            ka = ka.with_interval(Duration::from_secs(intvl));
        }
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
        if let Some(cnt) = opts.keepalive_cnt {
            unsafe {
                let val = cnt as libc::c_int;
                let _ = libc::setsockopt(
                    std::os::unix::io::AsRawFd::as_raw_fd(&sock),
                    libc::IPPROTO_TCP,
                    libc::TCP_KEEPCNT,
                    &val as *const libc::c_int as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
        let _ = sock.set_tcp_keepalive(&ka);
    }
    if opts.tcp_fastopen {
        #[cfg(target_os = "linux")]
        unsafe {
            let enable: libc::c_int = 1;
            let _ = libc::setsockopt(
                std::os::unix::io::AsRawFd::as_raw_fd(&sock),
                libc::IPPROTO_TCP,
                30, // TCP_FASTOPEN_CONNECT
                &enable as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    if let Some(prio) = opts.vlan_priority {
        #[cfg(target_os = "linux")]
        unsafe {
            let val: libc::c_int = prio;
            let _ = libc::setsockopt(
                std::os::unix::io::AsRawFd::as_raw_fd(&sock),
                libc::SOL_SOCKET,
                libc::SO_PRIORITY,
                &val as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        #[cfg(not(target_os = "linux"))]
        let _ = prio;
    }
    if let Some(tos) = opts.ip_tos {
        if addr.is_ipv4() {
            let _ = sock.set_tos(tos as u32);
        } else {
            #[cfg(any(target_os = "macos", target_os = "linux", target_os = "freebsd"))]
            unsafe {
                let val: libc::c_int = tos;
                let _ = libc::setsockopt(
                    std::os::unix::io::AsRawFd::as_raw_fd(&sock),
                    libc::IPPROTO_IPV6,
                    libc::IPV6_TCLASS,
                    &val as *const libc::c_int as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
    }
    if let Some(iface) = &opts.interface {
        let bind_ip = resolve_interface_bind_ip(iface, addr.is_ipv4())?;
        sock.bind(&SocketAddr::new(bind_ip, 0).into()).map_err(|e| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("interface bind failed: {e}"),
            )
        })?;
    }
    if let Some((min_p, max_p)) = opts.local_port {
        let mut bound = false;
        for p in min_p..=max_p {
            let bind_ip = if addr.is_ipv4() {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            } else {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            };
            if sock.bind(&SocketAddr::new(bind_ip, p).into()).is_ok() {
                bound = true;
                break;
            }
        }
        if !bound {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "could not bind requested local port",
            ));
        }
    }
    let mut already_connected = false;
    if let Some(cb) = &opts.callbacks {
        let rc = cb.on_sockopt(std::os::unix::io::AsRawFd::as_raw_fd(&sock), 0);
        if rc == 2 {
            already_connected = true;
        } else if rc != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "ABORTED_BY_CALLBACK: sockopt callback returned error",
            ));
        }
    }
    if !already_connected {
        match sock.connect(&addr.into()) {
            Ok(()) => {}
            Err(e)
                if e.raw_os_error() == Some(libc::EINPROGRESS)
                    || e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
    }
    let std_stream: std::net::TcpStream = sock.into();
    let tcp = TcpStream::from_std(std_stream)?;
    tcp.writable().await?;
    if let Some(err) = tcp.take_error()? {
        return Err(err);
    }
    let remote = tcp.peer_addr().unwrap_or(addr);
    let local = tcp
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
    Ok((tcp, remote, local))
}

fn map_connect_io_error(err: io::Error) -> RcurlError {
    let msg = err.to_string();
    if msg.contains("ABORTED_BY_CALLBACK") {
        RcurlError::new(CurlCode::AbortedByCallback, msg)
    } else if msg.starts_with("interface bind failed") {
        RcurlError::new(CurlCode::InterfaceFailed, msg)
    } else {
        RcurlError::new(CurlCode::CouldntConnect, format!("Failed to connect: {msg}"))
    }
}

async fn connect_tcp_addrs(
    addrs: &[SocketAddr],
    cfg: &OperationConfig,
) -> Result<(TcpStream, SocketAddr, SocketAddr)> {
    if addrs.is_empty() {
        return Err(RcurlError::new(
            CurlCode::CouldntConnect,
            "Failed to connect: no addresses resolved",
        ));
    }
    let timeout = cfg.connect_timeout;
    let opts = Arc::new(TcpSockOpts {
        mptcp: cfg.mptcp,
        tcp_nodelay: cfg.tcp_nodelay,
        no_keepalive: cfg.no_keepalive,
        keepalive_time: cfg.keepalive_time,
        keepalive_intvl: cfg.keepalive_intvl,
        keepalive_cnt: cfg.keepalive_cnt,
        tcp_fastopen: cfg.tcp_fastopen,
        vlan_priority: cfg.vlan_priority,
        ip_tos: cfg.ip_tos,
        interface: cfg.interface.clone(),
        local_port: cfg.local_port,
        callbacks: cfg.callbacks.clone(),
    });

    if addrs.len() == 1 {
        return match tokio::time::timeout(timeout, connect_single_addr(addrs[0], opts)).await {
            Ok(Ok(res)) => Ok(res),
            Ok(Err(e)) => Err(map_connect_io_error(e)),
            Err(_) => Err(RcurlError::new(
                CurlCode::OperationTimedout,
                format!("Connection timed out after {} ms", timeout.as_millis()),
            )),
        };
    }

    let deadline = tokio::time::Instant::now() + timeout;
    let stagger = Duration::from_millis(cfg.happy_eyeballs_timeout_ms.max(10));
    let mut set = tokio::task::JoinSet::new();
    let opts0 = opts.clone();
    let first_addr = addrs[0];
    set.spawn(async move { connect_single_addr(first_addr, opts0).await });

    let mut last_err: Option<io::Error> = None;
    match tokio::time::timeout(stagger.min(timeout), set.join_next()).await {
        Ok(Some(Ok(Ok(res)))) => return Ok(res),
        Ok(Some(Ok(Err(e)))) => last_err = Some(e),
        Ok(Some(Err(_))) => {}
        Ok(None) => {}
        Err(_) => {}
    }

    for &alt in &addrs[1..] {
        let oa = opts.clone();
        set.spawn(async move { connect_single_addr(alt, oa).await });
    }

    loop {
        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remain.is_zero() {
            return Err(RcurlError::new(
                CurlCode::OperationTimedout,
                format!("Connection timed out after {} ms", timeout.as_millis()),
            ));
        }
        match tokio::time::timeout(remain, set.join_next()).await {
            Ok(Some(Ok(Ok(res)))) => return Ok(res),
            Ok(Some(Ok(Err(e)))) => last_err = Some(e),
            Ok(Some(Err(_))) => {}
            Ok(None) => break,
            Err(_) => {
                return Err(RcurlError::new(
                    CurlCode::OperationTimedout,
                    format!("Connection timed out after {} ms", timeout.as_millis()),
                ))
            }
        }
    }

    match last_err {
        Some(e) => Err(map_connect_io_error(e)),
        None => Err(RcurlError::new(
            CurlCode::CouldntConnect,
            "Failed to connect: connection failed",
        )),
    }
}

async fn wrap_tls(
    stream: BoxedStream,
    host: &str,
    tls: &TlsConfig,
    alpn_protocols: Vec<Vec<u8>>,
    capture: Arc<Mutex<TlsCapture>>,
    timeout: Duration,
) -> Result<(tokio_rustls::client::TlsStream<BoxedStream>, Option<String>)> {
    let config = build_client_config(tls, alpn_protocols, capture.clone())?;
    let connector = TlsConnector::from(config);
    let server_name = ServerName::try_from(host.to_string()).map_err(|_| {
        RcurlError::new(CurlCode::UrlMalformat, format!("invalid TLS server name '{host}'"))
    })?;
    let tls_stream = tokio::time::timeout(timeout, connector.connect(server_name, stream))
        .await
        .map_err(|_| RcurlError::new(CurlCode::OperationTimedout, "TLS handshake timed out"))?
        .map_err(|e| {
            let (pin_failed, ocsp_failed, issuer_failed) = capture
                .lock()
                .map(|g| (g.pin_failed, g.ocsp_failed, g.issuer_failed))
                .unwrap_or((false, false, false));
            if pin_failed {
                RcurlError::new(CurlCode::SslPinnedPubKeyNotMatch, format!("TLS error: {e}"))
            } else if ocsp_failed {
                RcurlError::new(CurlCode::SslInvalidCertStatus, format!("TLS error: {e}"))
            } else if issuer_failed {
                RcurlError::new(CurlCode::SslIssuerError, format!("TLS error: {e}"))
            } else {
                let msg_low = e.to_string().to_ascii_lowercase();
                let code = if msg_low.contains("revoked") {
                    CurlCode::SslCrlBadFile
                } else if msg_low.contains("certificate") || e.to_string().contains("UnknownIssuer") {
                    CurlCode::PeerFailedVerification
                } else {
                    CurlCode::SslConnectError
                };
                RcurlError::new(code, format!("TLS handshake failed: {e}"))
            }
        })?;
    let alpn = tls_stream
        .get_ref()
        .1
        .alpn_protocol()
        .map(|b| String::from_utf8_lossy(b).to_string());
    Ok((tls_stream, alpn))
}

#[allow(clippy::too_many_arguments)]
async fn run_proxy_tunnel(
    mut stream: BoxedStream,
    proxy_cfg: &ProxyConfig,
    dest_host: &str,
    dest_port: u16,
    cfg: &OperationConfig,
    need_tunnel: bool,
    tracer: &Tracer,
    xfer_id: u64,
    conn_id: u64,
) -> Result<(u16, Option<String>, BoxedStream)> {
    let mut http_connect_code = 0u16;
    let mut connect_headers_raw = None;
    match proxy_cfg.kind {
        ProxyKind::Socks4 | ProxyKind::Socks4a => {
            let is_4a = proxy_cfg.kind == ProxyKind::Socks4a;
            socks4_handshake(
                &mut stream,
                dest_host,
                dest_port,
                is_4a,
                proxy_cfg.username.as_deref(),
                cfg.ip_version,
                &cfg.resolve,
            )
            .await?;
        }
        ProxyKind::Socks5 | ProxyKind::Socks5h => {
            let remote_dns = proxy_cfg.kind == ProxyKind::Socks5h;
            let svc = cfg.proxy_service_name.as_deref().unwrap_or("rcmd");
            let delegate = cfg
                .delegation
                .as_deref()
                .is_some_and(|d| d.eq_ignore_ascii_case("always"));
            stream = socks5_handshake(
                stream,
                dest_host,
                dest_port,
                remote_dns,
                proxy_cfg.username.as_deref(),
                proxy_cfg.password.as_deref(),
                cfg.socks5_basic,
                cfg.socks5_gssapi,
                cfg.socks5_gssapi_nec,
                &proxy_cfg.host,
                svc,
                delegate,
                cfg.ip_version,
                &cfg.resolve,
            )
            .await?;
        }
        ProxyKind::Http | ProxyKind::Https if need_tunnel => {
            let (code, raw_hdrs) = http_connect_handshake(
                &mut stream,
                dest_host,
                dest_port,
                proxy_cfg,
                tracer,
                xfer_id,
                conn_id,
            )
            .await?;
            http_connect_code = code;
            if !proxy_cfg.suppress_connect_headers {
                connect_headers_raw = Some(raw_hdrs);
            }
        }
        ProxyKind::Http | ProxyKind::Https => {}
    }
    Ok((http_connect_code, connect_headers_raw, stream))
}

fn format_authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn initial_proxy_connect_auth(proxy: &ProxyConfig) -> (Option<String>, bool) {
    if proxy.auth_preference == AuthPreference::Negotiate {
        let tok = generate_spnego_token("HTTP", &proxy.host, None, false).ok();
        return (tok, false);
    }
    if let Some(u) = &proxy.username {
        let creds = parse_userpwd(&format!("{u}:{}", proxy.password.as_deref().unwrap_or("")));
        return match proxy.auth_preference {
            AuthPreference::Ntlm => (Some(build_ntlm_type1("", "")), true),
            AuthPreference::Digest => (None, false),
            _ => (Some(basic_auth_header(&creds)), false),
        };
    }
    (None, false)
}

fn solve_proxy_407_challenge(
    proxy: &ProxyConfig,
    authority: &str,
    proxy_auth_hdrs: &[String],
    ntlm_type1_sent: &mut bool,
) -> Result<Option<String>> {
    let pref = pick_auth_from_challenges(
        proxy_auth_hdrs.iter().map(String::as_str),
        proxy.auth_preference,
    );
    if pref == Some(AuthPreference::Negotiate) {
        let chal = proxy_auth_hdrs
            .iter()
            .find(|h| h.to_ascii_lowercase().starts_with("negotiate "))
            .and_then(|h| h.split_once(' ').map(|(_, v)| v.trim()));
        if let Ok(tok) = generate_spnego_token("HTTP", &proxy.host, chal, false) {
            return Ok(Some(tok));
        }
    }
    if let Some(u) = &proxy.username {
        let creds = parse_userpwd(&format!("{u}:{}", proxy.password.as_deref().unwrap_or("")));
        match pref {
            Some(AuthPreference::Ntlm) => {
                if let Some(ntlm_chal) = proxy_auth_hdrs
                    .iter()
                    .find(|h| h.to_ascii_lowercase().starts_with("ntlm "))
                {
                    return Ok(Some(build_ntlm_type3(ntlm_chal, &creds)?));
                }
                if !*ntlm_type1_sent {
                    *ntlm_type1_sent = true;
                    return Ok(Some(build_ntlm_type1("", "")));
                }
            }
            Some(AuthPreference::Digest) => {
                if let Some(digest_chal) = proxy_auth_hdrs
                    .iter()
                    .find(|h| h.to_ascii_lowercase().starts_with("digest"))
                    && let Some(mut digest) = DigestChallenge::parse(digest_chal)
                {
                    return Ok(Some(digest.build_authorization(
                        &creds,
                        "CONNECT",
                        authority,
                        &[],
                    )));
                }
            }
            Some(AuthPreference::Basic) => {
                return Ok(Some(basic_auth_header(&creds)));
            }
            _ => {}
        }
    }
    Ok(None)
}

struct H2TunnelStream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    read_buf: Bytes,
    eof: bool,
}

impl AsyncRead for H2TunnelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.read_buf.is_empty() {
                let n = buf.remaining().min(self.read_buf.len());
                buf.put_slice(&self.read_buf[..n]);
                self.read_buf.advance(n);
                let _ = self.recv.flow_control().release_capacity(n);
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            match self.recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    if !chunk.is_empty() {
                        self.read_buf = chunk;
                    }
                }
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(io::Error::other(e))),
            }
        }
    }
}

impl AsyncWrite for H2TunnelStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let want = buf.len().min(65536);
        self.send.reserve_capacity(want);
        let avail = loop {
            let cap = self.send.capacity();
            if cap > 0 {
                break cap;
            }
            match self.send.poll_capacity(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "HTTP/2 proxy tunnel closed",
                    )));
                }
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(io::Error::other(e))),
                Poll::Ready(Some(Ok(granted))) => {
                    if granted > 0 {
                        break granted;
                    }
                    self.send.reserve_capacity(want);
                }
            }
        };
        let n = buf.len().min(avail);
        self.send
            .send_data(Bytes::copy_from_slice(&buf[..n]), false)
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

fn build_connect_request(
    proto_label: &str,
    authority: &str,
    auth_header: Option<&str>,
    proxy: &ProxyConfig,
    tracer: &Tracer,
    xfer_id: u64,
    conn_id: u64,
) -> Result<Request<()>> {
    let mut req_builder = Request::builder().method(Method::CONNECT).uri(authority);
    let mut req_log = format!("CONNECT {authority} {proto_label}\r\n");
    if let Some(auth) = auth_header {
        crate::util::reject_crlf_nul(auth, "Proxy-Authorization header")?;
        req_builder = req_builder.header("proxy-authorization", auth);
        req_log.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
    }
    for ph in &proxy.headers {
        crate::util::reject_crlf_nul(ph, "proxy header")?;
        if let Some((k, v)) = ph.split_once(':') {
            req_builder = req_builder.header(k.trim(), v.trim());
            req_log.push_str(&format!("{}: {}\r\n", k.trim(), v.trim()));
        }
    }
    req_log.push_str("\r\n");
    tracer.header_out(xfer_id, conn_id, &req_log);
    req_builder
        .body(())
        .map_err(|e| RcurlError::new(CurlCode::Proxy, format!("{proto_label} CONNECT request error: {e}")))
}

fn collect_connect_response_headers(
    proto_label: &str,
    resp: &http::Response<()>,
    tracer: &Tracer,
    xfer_id: u64,
    conn_id: u64,
) -> (u16, String, Vec<String>) {
    let code = resp.status().as_u16();
    let mut raw_hdrs = format!("{proto_label} {code}\r\n");
    let mut proxy_auth_hdrs = Vec::new();
    for (k, v) in resp.headers() {
        let val = v.to_str().unwrap_or("");
        raw_hdrs.push_str(&format!("{}: {}\r\n", k.as_str(), val));
        if k.as_str().eq_ignore_ascii_case("proxy-authenticate") {
            proxy_auth_hdrs.push(val.to_string());
        }
    }
    raw_hdrs.push_str("\r\n");
    tracer.header_in(xfer_id, conn_id, &raw_hdrs);
    (code, raw_hdrs, proxy_auth_hdrs)
}

async fn http2_connect_tunnel(
    mut h2_client: h2::client::SendRequest<Bytes>,
    target_host: &str,
    target_port: u16,
    proxy: &ProxyConfig,
    tracer: &Tracer,
    xfer_id: u64,
    conn_id: u64,
) -> Result<(u16, String, H2TunnelStream)> {
    let authority = format_authority(target_host, target_port);
    crate::util::reject_crlf_nul(&authority, "proxy CONNECT authority")?;
    let (mut auth_header, mut ntlm_type1_sent) = initial_proxy_connect_auth(proxy);

    for attempt in 0..3 {
        let mut ready = h2_client
            .clone()
            .ready()
            .await
            .map_err(|e| RcurlError::new(CurlCode::Proxy, format!("HTTP/2 proxy closed: {e}")))?;

        let req = build_connect_request(
            "HTTP/2",
            &authority,
            auth_header.as_deref(),
            proxy,
            tracer,
            xfer_id,
            conn_id,
        )?;
        let (resp_fut, send_stream) = ready
            .send_request(req, false)
            .map_err(|e| RcurlError::new(CurlCode::Proxy, format!("HTTP/2 CONNECT send failed: {e}")))?;

        let resp = resp_fut
            .await
            .map_err(|e| RcurlError::new(CurlCode::Proxy, format!("HTTP/2 CONNECT response failed: {e}")))?;
        let (parts, recv_stream) = resp.into_parts();
        let meta = http::Response::from_parts(parts, ());
        let (code, raw_hdrs, proxy_auth_hdrs) =
            collect_connect_response_headers("HTTP/2", &meta, tracer, xfer_id, conn_id);

        if (200..300).contains(&code) {
            let tunnel = H2TunnelStream {
                send: send_stream,
                recv: recv_stream,
                read_buf: Bytes::new(),
                eof: false,
            };
            return Ok((code, raw_hdrs, tunnel));
        }

        if code == 407
            && attempt < 2
            && !proxy_auth_hdrs.is_empty()
            && let Some(next_auth) = solve_proxy_407_challenge(
                proxy,
                &authority,
                &proxy_auth_hdrs,
                &mut ntlm_type1_sent,
            )?
        {
            auth_header = Some(next_auth);
            h2_client = ready;
            continue;
        }

        return Err(RcurlError::new(
            CurlCode::Proxy,
            format!("HTTP/2 CONNECT tunnel failed, response {code}"),
        ));
    }

    Err(RcurlError::new(
        CurlCode::Proxy,
        "HTTP/2 proxy CONNECT authentication failed",
    ))
}

type H3SendStream = h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
type H3RecvStream = h3::client::RequestStream<h3_quinn::RecvStream, Bytes>;
type H3SendFuture = Pin<
    Box<
        dyn std::future::Future<
                Output = (Box<H3SendStream>, std::result::Result<(), h3::error::StreamError>),
            > + Send,
    >,
>;
type H3FinishFuture =
    Pin<Box<dyn std::future::Future<Output = std::result::Result<(), h3::error::StreamError>> + Send>>;

enum H3WriteState {
    Idle(Box<H3SendStream>),
    Sending(H3SendFuture),
    Finishing(H3FinishFuture),
    Closed,
}

struct H3TunnelStream {
    write_state: H3WriteState,
    recv: H3RecvStream,
    read_buf: Bytes,
    eof: bool,
    _endpoint: quinn::Endpoint,
    _conn: quinn::Connection,
    _send_request: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    _driver_task: tokio::task::JoinHandle<()>,
}

impl Drop for H3TunnelStream {
    fn drop(&mut self) {
        self._driver_task.abort();
    }
}

impl H3TunnelStream {
    fn poll_drive_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.write_state {
            H3WriteState::Idle(_) | H3WriteState::Closed => Poll::Ready(Ok(())),
            H3WriteState::Sending(fut) => match fut.as_mut().poll(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready((send, res)) => {
                    self.write_state = H3WriteState::Idle(send);
                    if let Err(e) = res {
                        Poll::Ready(Err(io::Error::other(e)))
                    } else {
                        Poll::Ready(Ok(()))
                    }
                }
            },
            H3WriteState::Finishing(fut) => match fut.as_mut().poll(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(res) => {
                    self.write_state = H3WriteState::Closed;
                    if let Err(e) = res {
                        Poll::Ready(Err(io::Error::other(e)))
                    } else {
                        Poll::Ready(Ok(()))
                    }
                }
            },
        }
    }
}

impl AsyncRead for H3TunnelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.read_buf.is_empty() {
                let n = buf.remaining().min(self.read_buf.len());
                buf.put_slice(&self.read_buf[..n]);
                self.read_buf.advance(n);
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            match self.recv.poll_recv_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
                Poll::Ready(Ok(None)) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Ok(Some(mut chunk))) => {
                    let copied = chunk.copy_to_bytes(chunk.remaining());
                    if copied.is_empty() {
                        continue;
                    }
                    self.read_buf = copied;
                }
            }
        }
    }
}

impl AsyncWrite for H3TunnelStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.poll_drive_write(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let H3WriteState::Idle(mut send) =
            std::mem::replace(&mut self.write_state, H3WriteState::Closed)
        else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/3 CONNECT tunnel closed",
            )));
        };
        let chunk_len = buf.len().min(32768);
        let chunk = Bytes::copy_from_slice(&buf[..chunk_len]);
        let n = chunk.len();
        let mut fut = Box::pin(async move {
            let res = send.send_data(chunk).await;
            (send, res)
        });
        match fut.as_mut().poll(cx) {
            Poll::Ready((send, res)) => {
                self.write_state = H3WriteState::Idle(send);
                match res {
                    Ok(()) => Poll::Ready(Ok(n)),
                    Err(e) => Poll::Ready(Err(io::Error::other(e))),
                }
            }
            Poll::Pending => {
                self.write_state = H3WriteState::Sending(fut);
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_drive_write(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.poll_drive_write(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        if matches!(self.write_state, H3WriteState::Idle(_)) {
            let H3WriteState::Idle(mut send) =
                std::mem::replace(&mut self.write_state, H3WriteState::Closed)
            else {
                unreachable!()
            };
            let mut fut = Box::pin(async move { send.finish().await });
            match fut.as_mut().poll(cx) {
                Poll::Ready(res) => {
                    self.write_state = H3WriteState::Closed;
                    return Poll::Ready(res.map_err(io::Error::other));
                }
                Poll::Pending => {
                    self.write_state = H3WriteState::Finishing(fut);
                    return Poll::Pending;
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
async fn http3_connect_tunnel(
    proxy_addrs: &[SocketAddr],
    proxy: &ProxyConfig,
    target_host: &str,
    target_port: u16,
    connect_timeout: Duration,
    tracer: &Tracer,
    xfer_id: u64,
    conn_id: u64,
) -> Result<(
    u16,
    String,
    H3TunnelStream,
    SocketAddr,
    SocketAddr,
    Duration,
    Arc<Mutex<TlsCapture>>,
)> {
    let connect_start = Instant::now();
    let (endpoint, conn, remote_addr, proxy_tls_capture) = crate::http3::connect_quic_addrs(
        proxy_addrs,
        &proxy.host,
        &proxy.tls,
        connect_timeout,
        tracer,
        xfer_id,
        conn_id,
        true,
    )
    .await?;
    let t_connect = connect_start.elapsed();
    let local_addr = endpoint.local_addr().unwrap_or(remote_addr);

    let quic_conn = h3_quinn::Connection::new(conn.clone());
    let (mut driver, mut send_request) = h3::client::new(quic_conn)
        .await
        .map_err(|e| RcurlError::new(CurlCode::Proxy, format!("HTTP/3 proxy init failed: {e}")))?;
    let driver_task = tokio::spawn(async move {
        let _ = futures_util::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let authority = format_authority(target_host, target_port);
    crate::util::reject_crlf_nul(&authority, "proxy CONNECT authority")?;
    let (mut auth_header, mut ntlm_type1_sent) = initial_proxy_connect_auth(proxy);

    for attempt in 0..3 {
        let req = build_connect_request(
            "HTTP/3",
            &authority,
            auth_header.as_deref(),
            proxy,
            tracer,
            xfer_id,
            conn_id,
        )?;
        let mut req_stream = send_request
            .send_request(req)
            .await
            .map_err(|e| RcurlError::new(CurlCode::Proxy, format!("HTTP/3 CONNECT send failed: {e}")))?;
        let resp = req_stream
            .recv_response()
            .await
            .map_err(|e| RcurlError::new(CurlCode::Proxy, format!("HTTP/3 CONNECT response failed: {e}")))?;
        let (code, raw_hdrs, proxy_auth_hdrs) =
            collect_connect_response_headers("HTTP/3", &resp, tracer, xfer_id, conn_id);

        if (200..300).contains(&code) {
            let (send, recv) = req_stream.split();
            let tunnel = H3TunnelStream {
                write_state: H3WriteState::Idle(Box::new(send)),
                recv,
                read_buf: Bytes::new(),
                eof: false,
                _endpoint: endpoint,
                _conn: conn,
                _send_request: send_request,
                _driver_task: driver_task,
            };
            return Ok((
                code,
                raw_hdrs,
                tunnel,
                remote_addr,
                local_addr,
                t_connect,
                proxy_tls_capture,
            ));
        }

        if code == 407
            && attempt < 2
            && !proxy_auth_hdrs.is_empty()
            && let Some(next_auth) = solve_proxy_407_challenge(
                proxy,
                &authority,
                &proxy_auth_hdrs,
                &mut ntlm_type1_sent,
            )?
        {
            auth_header = Some(next_auth);
            continue;
        }

        driver_task.abort();
        return Err(RcurlError::new(
            CurlCode::Proxy,
            format!("HTTP/3 CONNECT tunnel failed, response {code}"),
        ));
    }

    driver_task.abort();
    Err(RcurlError::new(
        CurlCode::Proxy,
        "HTTP/3 proxy CONNECT authentication failed",
    ))
}

async fn http_connect_handshake(
    stream: &mut BoxedStream,
    target_host: &str,
    target_port: u16,
    proxy: &ProxyConfig,
    tracer: &Tracer,
    xfer_id: u64,
    conn_id: u64,
) -> Result<(u16, String)> {
    let authority = format_authority(target_host, target_port);
    let (mut auth_header, mut ntlm_type1_sent) = initial_proxy_connect_auth(proxy);

    for attempt in 0..3 {
        crate::util::reject_crlf_nul(&authority, "proxy CONNECT authority")?;
        let ver = if proxy.http10 { "HTTP/1.0" } else { "HTTP/1.1" };
        let mut req = format!("CONNECT {authority} {ver}\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n");
        if let Some(auth) = &auth_header {
            crate::util::reject_crlf_nul(auth, "Proxy-Authorization header")?;
            req.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
        }
        for h in &proxy.headers {
            crate::util::reject_crlf_nul(h, "proxy header")?;
            req.push_str(h);
            req.push_str("\r\n");
        }
        req.push_str("\r\n");

        tracer.header_out(xfer_id, conn_id, &req);
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| RcurlError::new(CurlCode::Proxy, format!("proxy CONNECT write failed: {e}")))?;
        stream
            .flush()
            .await
            .map_err(|e| RcurlError::new(CurlCode::Proxy, format!("proxy CONNECT flush failed: {e}")))?;

        let (code, raw_hdrs, proxy_auth_hdrs) = read_connect_response(stream).await?;
        tracer.header_in(xfer_id, conn_id, &raw_hdrs);

        if (200..300).contains(&code) {
            return Ok((code, raw_hdrs));
        }
        if code == 407
            && attempt < 2
            && !proxy_auth_hdrs.is_empty()
            && let Some(next_auth) = solve_proxy_407_challenge(
                proxy,
                &authority,
                &proxy_auth_hdrs,
                &mut ntlm_type1_sent,
            )?
        {
            auth_header = Some(next_auth);
            continue;
        }
        return Err(RcurlError::new(
            CurlCode::Proxy,
            format!("CONNECT tunnel failed, response {code}"),
        ));
    }

    Err(RcurlError::new(CurlCode::Proxy, "proxy CONNECT authentication failed"))
}

async fn read_connect_response(stream: &mut BoxedStream) -> Result<(u16, String, Vec<String>)> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let hdr_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if let Some(pos) = buf.windows(2).position(|w| w == b"\n\n") {
            break pos + 2;
        }
        if buf.len() > 64 * 1024 {
            return Err(RcurlError::new(CurlCode::Proxy, "proxy CONNECT response headers too large"));
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| RcurlError::new(CurlCode::Proxy, format!("proxy CONNECT read failed: {e}")))?;
        if n == 0 {
            return Err(RcurlError::new(CurlCode::Proxy, "proxy closed during CONNECT"));
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let raw = String::from_utf8_lossy(&buf[..hdr_end]).to_string();
    let mut lines = raw.lines();
    let status_line = lines.next().unwrap_or("");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| RcurlError::new(CurlCode::Proxy, "invalid proxy CONNECT status line"))?;
    let mut proxy_auths = Vec::new();
    let mut content_len: usize = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim();
            let vt = v.trim();
            if kt.eq_ignore_ascii_case("proxy-authenticate") {
                proxy_auths.push(vt.to_string());
            } else if kt.eq_ignore_ascii_case("content-length") {
                content_len = vt.parse().unwrap_or(0);
            }
        }
    }
    if !(200..300).contains(&code) && content_len > 0 && content_len <= 1024 * 1024 {
        let mut drained = buf.len().saturating_sub(hdr_end);
        while drained < content_len {
            let need = (content_len - drained).min(tmp.len());
            let n = stream.read(&mut tmp[..need]).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            drained += n;
        }
    }
    Ok((code, raw, proxy_auths))
}

async fn socks4_handshake(
    stream: &mut BoxedStream,
    host: &str,
    port: u16,
    is_4a: bool,
    username: Option<&str>,
    ip_pref: IpVersionPref,
    resolve_entries: &[ResolveEntry],
) -> Result<()> {
    let mut req = Vec::with_capacity(64);
    req.push(4);
    req.push(1); // CONNECT
    req.extend_from_slice(&port.to_be_bytes());

    let mut append_domain = false;
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        req.extend_from_slice(&ip.octets());
    } else if is_4a {
        req.extend_from_slice(&[0, 0, 0, 1]);
        append_domain = true;
    } else {
        let addrs = resolve_host_addrs(host, port, ip_pref, resolve_entries, false).await?;
        let v4 = addrs
            .into_iter()
            .find_map(|sa| match sa {
                SocketAddr::V4(v4) => Some(*v4.ip()),
                SocketAddr::V6(_) => None,
            })
            .ok_or_else(|| RcurlError::new(CurlCode::Proxy, "SOCKS4 requires IPv4 address"))?;
        req.extend_from_slice(&v4.octets());
    }

    if let Some(u) = username {
        req.extend_from_slice(u.as_bytes());
    }
    req.push(0);
    if append_domain {
        req.extend_from_slice(host.as_bytes());
        req.push(0);
    }

    stream
        .write_all(&req)
        .await
        .map_err(|e| RcurlError::new(CurlCode::Proxy, format!("SOCKS4 write error: {e}")))?;
    let mut resp = [0u8; 8];
    stream
        .read_exact(&mut resp)
        .await
        .map_err(|e| RcurlError::new(CurlCode::Proxy, format!("SOCKS4 read error: {e}")))?;
    if resp[1] != 90 {
        return Err(RcurlError::new(
            CurlCode::Proxy,
            format!("SOCKS4 connect rejected with code {}", resp[1]),
        ));
    }
    Ok(())
}

const RFC1961_VER: u8 = 1;
const RFC1961_MTYP_AUTH: u8 = 1;
const RFC1961_MTYP_PROT: u8 = 2;
const RFC1961_MTYP_ENCAP: u8 = 3;
const RFC1961_MTYP_ABORT: u8 = 0xFF;

async fn write_rfc1961_msg<W: AsyncWrite + Unpin>(
    stream: &mut W,
    mtyp: u8,
    payload: &[u8],
) -> Result<()> {
    let len = u16::try_from(payload.len())
        .map_err(|_| RcurlError::new(CurlCode::Proxy, "SOCKS5 GSSAPI token exceeds 64 KiB"))?;
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.push(RFC1961_VER);
    frame.push(mtyp);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(payload);
    stream
        .write_all(&frame)
        .await
        .map_err(|e| RcurlError::new(CurlCode::Proxy, format!("SOCKS5 GSSAPI write error: {e}")))
}

async fn read_rfc1961_msg<R: AsyncRead + Unpin>(stream: &mut R) -> Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 2];
    stream
        .read_exact(&mut hdr)
        .await
        .map_err(|e| RcurlError::new(CurlCode::Proxy, format!("SOCKS5 GSSAPI read error: {e}")))?;
    if hdr[0] != RFC1961_VER {
        return Err(RcurlError::new(
            CurlCode::Proxy,
            format!("invalid SOCKS5 GSSAPI version {}", hdr[0]),
        ));
    }
    if hdr[1] == RFC1961_MTYP_ABORT {
        return Err(RcurlError::new(
            CurlCode::Proxy,
            "SOCKS5 GSSAPI authentication aborted by proxy",
        ));
    }
    let mut len_be = [0u8; 2];
    stream
        .read_exact(&mut len_be)
        .await
        .map_err(|e| RcurlError::new(CurlCode::Proxy, format!("SOCKS5 GSSAPI length read error: {e}")))?;
    let len = u16::from_be_bytes(len_be) as usize;
    let mut payload = vec![0u8; len];
    if len > 0 {
        stream
            .read_exact(&mut payload)
            .await
            .map_err(|e| RcurlError::new(CurlCode::Proxy, format!("SOCKS5 GSSAPI payload read error: {e}")))?;
    }
    Ok((hdr[1], payload))
}

/// Async stream wrapper implementing RFC 1961 section 5 per-message GSSAPI encapsulation.
pub struct GssProtectedStream<S> {
    inner: S,
    session: Box<dyn GssSession>,
    encrypt: bool,
    rd_hdr: [u8; 4],
    rd_hdr_pos: usize,
    rd_body: Vec<u8>,
    rd_body_pos: usize,
    rd_plain: Vec<u8>,
    rd_plain_pos: usize,
    wr_frame: Vec<u8>,
    wr_pos: usize,
}

impl<S> GssProtectedStream<S> {
    pub fn new(inner: S, session: Box<dyn GssSession>, encrypt: bool) -> Self {
        Self {
            inner,
            session,
            encrypt,
            rd_hdr: [0u8; 4],
            rd_hdr_pos: 0,
            rd_body: Vec::new(),
            rd_body_pos: 0,
            rd_plain: Vec::new(),
            rd_plain_pos: 0,
            wr_frame: Vec::new(),
            wr_pos: 0,
        }
    }

    fn poll_flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while self.wr_pos < self.wr_frame.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.wr_frame[self.wr_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "SOCKS5 GSSAPI underlying write returned 0 bytes",
                    )));
                }
                Poll::Ready(Ok(n)) => self.wr_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
        self.wr_frame.clear();
        self.wr_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for GssProtectedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if this.rd_plain_pos < this.rd_plain.len() {
                let avail = this.rd_plain.len() - this.rd_plain_pos;
                let to_copy = avail.min(buf.remaining());
                buf.put_slice(&this.rd_plain[this.rd_plain_pos..this.rd_plain_pos + to_copy]);
                this.rd_plain_pos += to_copy;
                if this.rd_plain_pos >= this.rd_plain.len() {
                    this.rd_plain.clear();
                    this.rd_plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            if this.rd_hdr_pos < 4 {
                let mut tmp = ReadBuf::new(&mut this.rd_hdr[this.rd_hdr_pos..]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut tmp) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = tmp.filled().len();
                        if n == 0 {
                            if this.rd_hdr_pos == 0 {
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated SOCKS5 GSSAPI frame header",
                            )));
                        }
                        this.rd_hdr_pos += n;
                        if this.rd_hdr_pos == 4 {
                            if this.rd_hdr[0] != RFC1961_VER || this.rd_hdr[1] != RFC1961_MTYP_ENCAP {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!(
                                        "unexpected SOCKS5 GSSAPI frame type {}.{}",
                                        this.rd_hdr[0], this.rd_hdr[1]
                                    ),
                                )));
                            }
                            let len = u16::from_be_bytes([this.rd_hdr[2], this.rd_hdr[3]]) as usize;
                            this.rd_body.resize(len, 0);
                            this.rd_body_pos = 0;
                        }
                    }
                }
            }

            if this.rd_hdr_pos == 4 {
                while this.rd_body_pos < this.rd_body.len() {
                    let mut tmp = ReadBuf::new(&mut this.rd_body[this.rd_body_pos..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut tmp) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = tmp.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated SOCKS5 GSSAPI encapsulated payload",
                                )));
                            }
                            this.rd_body_pos += n;
                        }
                    }
                }
                let (plain, _) = this
                    .session
                    .unwrap(&this.rd_body)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.message))?;
                this.rd_hdr_pos = 0;
                this.rd_body.clear();
                this.rd_body_pos = 0;
                this.rd_plain = plain;
                this.rd_plain_pos = 0;
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for GssProtectedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.poll_flush_pending(cx)?.is_pending() {
            return Poll::Pending;
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk = &buf[..buf.len().min(16384)];
        let encrypt = self.encrypt;
        let wrapped = self
            .session
            .wrap(encrypt, chunk)
            .map_err(|e| io::Error::other(e.message))?;
        let len = u16::try_from(wrapped.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "wrapped GSSAPI token too large"))?;
        self.wr_frame.reserve(4 + wrapped.len());
        self.wr_frame.push(RFC1961_VER);
        self.wr_frame.push(RFC1961_MTYP_ENCAP);
        self.wr_frame.extend_from_slice(&len.to_be_bytes());
        self.wr_frame.extend_from_slice(&wrapped);
        self.wr_pos = 0;
        let _ = self.poll_flush_pending(cx)?;
        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.poll_flush_pending(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.poll_flush_pending(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
        }
    }
}

/// Executes RFC 1961 SOCKS5 GSS-API subnegotiation and returns a protected stream if negotiated.
pub async fn negotiate_socks5_gssapi_stream(
    mut stream: BoxedStream,
    mut session: Box<dyn GssSession>,
    nec: bool,
) -> Result<BoxedStream> {
    let (tok, mut cont) = session.step(None)?;
    write_rfc1961_msg(&mut stream, RFC1961_MTYP_AUTH, &tok).await?;

    while cont {
        let (mtyp, srv_tok) = read_rfc1961_msg(&mut stream).await?;
        if mtyp != RFC1961_MTYP_AUTH {
            return Err(RcurlError::new(
                CurlCode::Proxy,
                format!("unexpected SOCKS5 GSSAPI auth message type {mtyp}"),
            ));
        }
        let (out_tok, next_cont) = session.step(Some(&srv_tok))?;
        if !out_tok.is_empty() || next_cont {
            write_rfc1961_msg(&mut stream, RFC1961_MTYP_AUTH, &out_tok).await?;
        }
        cont = next_cont;
    }

    let chosen_level = if nec {
        write_rfc1961_msg(&mut stream, RFC1961_MTYP_PROT, &[0]).await?;
        let (mtyp, reply) = read_rfc1961_msg(&mut stream).await?;
        if mtyp != RFC1961_MTYP_PROT {
            return Err(RcurlError::new(
                CurlCode::Proxy,
                format!("unexpected SOCKS5 GSSAPI protection reply type {mtyp}"),
            ));
        }
        if reply.len() == 1 {
            reply[0]
        } else {
            let (plain, _) = session.unwrap(&reply)?;
            *plain.first().ok_or_else(|| {
                RcurlError::new(CurlCode::Proxy, "empty SOCKS5 GSSAPI protection reply")
            })?
        }
    } else {
        let wrapped_req = session.wrap(false, &[0])?;
        write_rfc1961_msg(&mut stream, RFC1961_MTYP_PROT, &wrapped_req).await?;
        let (mtyp, reply) = read_rfc1961_msg(&mut stream).await?;
        if mtyp != RFC1961_MTYP_PROT {
            return Err(RcurlError::new(
                CurlCode::Proxy,
                format!("unexpected SOCKS5 GSSAPI protection reply type {mtyp}"),
            ));
        }
        let (plain, _) = session.unwrap(&reply)?;
        *plain.first().ok_or_else(|| {
            RcurlError::new(CurlCode::Proxy, "empty SOCKS5 GSSAPI protection reply")
        })?
    };

    match chosen_level {
        0 => Ok(stream),
        1 => Ok(Box::new(GssProtectedStream::new(stream, session, false))),
        2 => Ok(Box::new(GssProtectedStream::new(stream, session, true))),
        other => Err(RcurlError::new(
            CurlCode::Proxy,
            format!("unsupported SOCKS5 GSSAPI protection level {other}"),
        )),
    }
}

#[allow(clippy::too_many_arguments)]
async fn socks5_handshake(
    mut stream: BoxedStream,
    host: &str,
    port: u16,
    remote_dns: bool,
    username: Option<&str>,
    password: Option<&str>,
    socks5_basic: bool,
    socks5_gssapi: bool,
    socks5_gssapi_nec: bool,
    proxy_host: &str,
    proxy_service_name: &str,
    delegate: bool,
    ip_pref: IpVersionPref,
    resolve_entries: &[ResolveEntry],
) -> Result<BoxedStream> {
    let has_auth = username.is_some() || password.is_some();
    let mut method_buf = [5u8, 0, 0, 0, 0];
    let mut mcount = 0usize;
    if socks5_gssapi {
        method_buf[2 + mcount] = 1;
        mcount += 1;
    }
    if !socks5_basic && (!socks5_gssapi || !has_auth) {
        method_buf[2 + mcount] = 0;
        mcount += 1;
    }
    if has_auth {
        method_buf[2 + mcount] = 2;
        mcount += 1;
    }
    if mcount == 0 {
        method_buf[2] = 0;
        mcount = 1;
    }
    method_buf[1] = mcount as u8;
    let methods = &method_buf[..2 + mcount];
    stream
        .write_all(methods)
        .await
        .map_err(|e| RcurlError::new(CurlCode::Proxy, format!("SOCKS5 greeting write error: {e}")))?;
    let mut chosen = [0u8; 2];
    stream
        .read_exact(&mut chosen)
        .await
        .map_err(|e| RcurlError::new(CurlCode::Proxy, format!("SOCKS5 greeting read error: {e}")))?;
    if chosen[0] != 5 {
        return Err(RcurlError::new(CurlCode::Proxy, "invalid SOCKS5 version reply"));
    }
    if chosen[1] == 0xFF {
        return Err(RcurlError::new(CurlCode::Proxy, "SOCKS5 no acceptable auth method"));
    }
    if chosen[1] == 1 {
        if !socks5_gssapi {
            return Err(RcurlError::new(
                CurlCode::Proxy,
                "SOCKS5 server selected GSSAPI without --socks5-gssapi",
            ));
        }
        let mut flags = GSS_C_MUTUAL_FLAG
            | GSS_C_REPLAY_FLAG
            | GSS_C_SEQUENCE_FLAG
            | GSS_C_CONF_FLAG
            | GSS_C_INTEG_FLAG;
        if delegate {
            flags |= GSS_C_DELEG_FLAG;
        }
        let gss = GssClientContext::new(proxy_service_name, proxy_host, false, flags)?;
        stream = negotiate_socks5_gssapi_stream(stream, Box::new(gss), socks5_gssapi_nec).await?;
    } else if chosen[1] == 2 {
        let u = username.unwrap_or("").as_bytes();
        let p = password.unwrap_or("").as_bytes();
        if u.len() > 255 || p.len() > 255 {
            return Err(RcurlError::new(CurlCode::Proxy, "SOCKS5 credentials too long"));
        }
        let mut auth = Vec::with_capacity(3 + u.len() + p.len());
        auth.push(1);
        auth.push(u.len() as u8);
        auth.extend_from_slice(u);
        auth.push(p.len() as u8);
        auth.extend_from_slice(p);
        stream
            .write_all(&auth)
            .await
            .map_err(|e| RcurlError::new(CurlCode::Proxy, format!("SOCKS5 auth write error: {e}")))?;
        let mut auth_resp = [0u8; 2];
        stream
            .read_exact(&mut auth_resp)
            .await
            .map_err(|e| RcurlError::new(CurlCode::Proxy, format!("SOCKS5 auth read error: {e}")))?;
        if auth_resp[1] != 0 {
            return Err(RcurlError::new(CurlCode::Proxy, "SOCKS5 authentication rejected"));
        }
    }

    let mut req = vec![5u8, 1, 0];
    if let Ok(ip) = host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                req.push(1);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(4);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else if remote_dns {
        let hb = host.as_bytes();
        if hb.len() > 255 {
            return Err(RcurlError::new(CurlCode::Proxy, "SOCKS5 hostname too long"));
        }
        req.push(3);
        req.push(hb.len() as u8);
        req.extend_from_slice(hb);
    } else {
        let addrs = resolve_host_addrs(host, port, ip_pref, resolve_entries, false).await?;
        match addrs[0].ip() {
            IpAddr::V4(v4) => {
                req.push(1);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(4);
                req.extend_from_slice(&v6.octets());
            }
        }
    }
    req.extend_from_slice(&port.to_be_bytes());

    stream
        .write_all(&req)
        .await
        .map_err(|e| RcurlError::new(CurlCode::Proxy, format!("SOCKS5 connect write error: {e}")))?;
    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .map_err(|e| RcurlError::new(CurlCode::Proxy, format!("SOCKS5 connect read error: {e}")))?;
    if head[1] != 0 {
        return Err(RcurlError::new(
            CurlCode::Proxy,
            format!("SOCKS5 connect rejected with reply code {}", head[1]),
        ));
    }
    let addr_len = match head[3] {
        1 => 4,
        3 => {
            let mut l = [0u8; 1];
            stream
                .read_exact(&mut l)
                .await
                .map_err(|e| RcurlError::new(CurlCode::Proxy, format!("SOCKS5 read error: {e}")))?;
            l[0] as usize
        }
        4 => 16,
        _ => return Err(RcurlError::new(CurlCode::Proxy, "invalid SOCKS5 address type")),
    };
    let mut discard = vec![0u8; addr_len + 2];
    stream
        .read_exact(&mut discard)
        .await
        .map_err(|e| RcurlError::new(CurlCode::Proxy, format!("SOCKS5 bind read error: {e}")))?;
    Ok(stream)
}

fn default_port_for_scheme(scheme: &str) -> Option<u16> {
    match scheme.to_ascii_lowercase().as_str() {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        "ftp" => Some(21),
        "ftps" => Some(990),
        "tftp" => Some(69),
        "dict" => Some(2628),
        "gopher" | "gophers" => Some(70),
        "telnet" => Some(23),
        "rtsp" => Some(554),
        "rtsps" => Some(322),
        "mqtt" => Some(1883),
        "mqtts" => Some(8883),
        "smtp" => Some(25),
        "smtps" => Some(465),
        "imap" => Some(143),
        "imaps" => Some(993),
        "pop3" => Some(110),
        "pop3s" => Some(995),
        "sftp" | "scp" => Some(22),
        "ldap" => Some(389),
        "ldaps" => Some(636),
        _ => None,
    }
}

pub fn decode_base64_basic_creds(header_val: &str) -> Option<(String, String)> {
    let encoded = header_val.strip_prefix("Basic ")?;
    let bytes = base64::engine::general_purpose::STANDARD.decode(encoded).ok()?;
    let text = String::from_utf8(bytes).ok()?;
    let (u, p) = text.split_once(':')?;
    Some((u.to_string(), p.to_string()))
}
