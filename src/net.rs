use crate::auth::{DigestChallenge, basic_auth_header, parse_userpwd, pick_auth_from_challenges};
use crate::dns::resolve_via_custom_dns;
use crate::error::{CurlCode, RcurlError, Result};
use crate::gssapi::generate_spnego_token;
use crate::ntlm::{build_ntlm_type1, build_ntlm_type3};
use crate::tls::{TlsCapture, build_client_config};
use crate::trace::Tracer;
use crate::types::{
    AuthPreference, ConnectToEntry, IpVersionPref, OperationConfig, ProxyConfig, ProxyKind,
    ResolveEntry, TlsConfig, TransferCallbacks,
};
use base64::Engine;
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

fn effective_tls_for_cfg(cfg: &OperationConfig) -> std::borrow::Cow<'_, TlsConfig> {
    if (cfg.ssl_sessions.is_some() && cfg.tls.ssl_sessions.is_none())
        || (cfg.ssl_auto_client_cert && !cfg.tls.auto_client_cert)
    {
        let mut t = cfg.tls.clone();
        if t.ssl_sessions.is_none() {
            t.ssl_sessions = cfg.ssl_sessions.clone();
        }
        if cfg.ssl_auto_client_cert {
            t.auto_client_cert = true;
        }
        std::borrow::Cow::Owned(t)
    } else {
        std::borrow::Cow::Borrowed(&cfg.tls)
    }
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
    let host_lower = host.trim_matches(['[', ']']).to_ascii_lowercase();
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
        let pat_clean = pat_host.trim_start_matches('.').to_ascii_lowercase();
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
    for e in entries {
        let host_match = e.source_host.is_empty()
            || e.source_host == "*"
            || e.source_host.eq_ignore_ascii_case(host);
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
    let clean_host = host.trim_matches(['[', ']']);
    for entry in resolve_entries {
        if (entry.host == "*" || entry.host.eq_ignore_ascii_case(clean_host))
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

    if let Some(mut cached) = dns_cache_get(clean_host, port, ip_pref, cache_ttl) {
        shuffle_addrs_if_needed(&mut cached, shuffle);
        return Ok(cached);
    }

    let lookup = tokio::net::lookup_host((clean_host, port))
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
        dns_cache_put(clean_host, port, ip_pref, &addrs);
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
            let eff_tls = effective_tls_for_cfg(cfg);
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
            let _ = run_proxy_tunnel(
                &mut stream,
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
            tracer.info(
                xfer_id,
                conn_id,
                &format!("Uses proxy {}:{} via preproxy", proxy_cfg.host, proxy_cfg.port),
            );
        }

        if proxy_cfg.kind == ProxyKind::Https {
            let proxy_alpn = if cfg.proxy_http2 {
                vec![b"h2".to_vec(), b"http/1.1".to_vec()]
            } else {
                vec![b"http/1.1".to_vec()]
            };
            let (tls_proxy, _) = wrap_tls(
                stream,
                &proxy_cfg.host,
                &proxy_cfg.tls,
                proxy_alpn,
                proxy_tls_capture.clone(),
                cfg.connect_timeout,
            )
            .await
            .map_err(|e| RcurlError::new(CurlCode::Proxy, format!("Proxy TLS error: {}", e.message)))?;
            stream = Box::new(tls_proxy);
        }

        let need_tunnel = force_tunnel
            || is_tls
            || proxy_cfg.tunnel
            || matches!(
                proxy_cfg.kind,
                ProxyKind::Socks4 | ProxyKind::Socks4a | ProxyKind::Socks5 | ProxyKind::Socks5h
            );

        let (http_connect_code, connect_headers_raw) = run_proxy_tunnel(
            &mut stream,
            &proxy_cfg,
            &orig_host,
            orig_port,
            cfg,
            need_tunnel,
            tracer,
            xfer_id,
            conn_id,
        )
        .await?;

        let mut negotiated_alpn = None;
        let mut t_appconnect = Duration::ZERO;
        if is_tls {
            let (tls_stream, alpn) = wrap_tls(
                stream,
                &orig_host,
                &cfg.tls,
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
        let eff_tls = effective_tls_for_cfg(cfg);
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
    stream: &mut BoxedStream,
    proxy_cfg: &ProxyConfig,
    dest_host: &str,
    dest_port: u16,
    cfg: &OperationConfig,
    need_tunnel: bool,
    tracer: &Tracer,
    xfer_id: u64,
    conn_id: u64,
) -> Result<(u16, Option<String>)> {
    let mut http_connect_code = 0u16;
    let mut connect_headers_raw = None;
    match proxy_cfg.kind {
        ProxyKind::Socks4 | ProxyKind::Socks4a => {
            let is_4a = proxy_cfg.kind == ProxyKind::Socks4a;
            socks4_handshake(
                stream,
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
            socks5_handshake(
                stream,
                dest_host,
                dest_port,
                remote_dns,
                proxy_cfg.username.as_deref(),
                proxy_cfg.password.as_deref(),
                cfg.socks5_basic,
                cfg.ip_version,
                &cfg.resolve,
            )
            .await?;
        }
        ProxyKind::Http | ProxyKind::Https if need_tunnel => {
            let (code, raw_hdrs) = http_connect_handshake(
                stream,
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
    Ok((http_connect_code, connect_headers_raw))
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
    let authority = if target_host.contains(':') && !target_host.starts_with('[') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };
    let mut auth_header: Option<String> = None;
    let mut ntlm_type1_sent = false;
    if proxy.auth_preference == AuthPreference::Negotiate {
        let svc = &proxy.host;
        if let Ok(tok) = generate_spnego_token("HTTP", svc, None, false) {
            auth_header = Some(tok);
        }
    } else if let Some(u) = &proxy.username {
        let creds = parse_userpwd(&format!("{u}:{}", proxy.password.as_deref().unwrap_or("")));
        match proxy.auth_preference {
            AuthPreference::Ntlm => {
                auth_header = Some(build_ntlm_type1("", ""));
                ntlm_type1_sent = true;
            }
            AuthPreference::Digest => {}
            _ => {
                auth_header = Some(basic_auth_header(&creds));
            }
        }
    }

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
        if code == 407 && attempt < 2 && !proxy_auth_hdrs.is_empty() {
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
                    auth_header = Some(tok);
                    continue;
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
                            auth_header = Some(build_ntlm_type3(ntlm_chal, &creds)?);
                            continue;
                        }
                        if !ntlm_type1_sent {
                            auth_header = Some(build_ntlm_type1("", ""));
                            ntlm_type1_sent = true;
                            continue;
                        }
                    }
                    Some(AuthPreference::Digest) => {
                        if let Some(digest_chal) = proxy_auth_hdrs
                            .iter()
                            .find(|h| h.to_ascii_lowercase().starts_with("digest"))
                            && let Some(mut digest) = DigestChallenge::parse(digest_chal)
                        {
                            auth_header = Some(digest.build_authorization(&creds, "CONNECT", &authority, &[]));
                            continue;
                        }
                    }
                    Some(AuthPreference::Basic) => {
                        auth_header = Some(basic_auth_header(&creds));
                        continue;
                    }
                    _ => {}
                }
            }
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

#[allow(clippy::too_many_arguments)]
async fn socks5_handshake(
    stream: &mut BoxedStream,
    host: &str,
    port: u16,
    remote_dns: bool,
    username: Option<&str>,
    password: Option<&str>,
    socks5_basic: bool,
    ip_pref: IpVersionPref,
    resolve_entries: &[ResolveEntry],
) -> Result<()> {
    let has_auth = username.is_some() || password.is_some();
    let methods: &[u8] = if socks5_basic && has_auth {
        &[5, 1, 2]
    } else if has_auth {
        &[5, 2, 0, 2]
    } else {
        &[5, 1, 0]
    };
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
    if chosen[1] == 2 {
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
    Ok(())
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
