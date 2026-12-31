use crate::error::{CurlCode, RcurlError, Result};
use crate::net::BoxedStream;
use crate::tls::TlsCapture;
use crate::types::{
    HeaderItem, HttpVersionPref, OperationConfig, ProxyConfig, ProxyKind, TlsConfig, TransferStats,
};
use bytes::Bytes;
use flate2::write::{DeflateDecoder, GzDecoder, ZlibDecoder};
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use url::Url;

pub const CURL_MAX_WRITE_SIZE: usize = 16384;
const DEFAULT_MAX_IDLE_AGE: Duration = Duration::from_secs(118);
const MAX_IDLE_PER_KEY: usize = 8;
const MAX_IDLE_TOTAL: usize = 128;
const MAX_ENCODE_STACK: usize = 5;

#[derive(Debug, Clone, Copy)]
pub enum UploadSource<'a> {
    None,
    File(&'a Path),
    Bytes(&'a [u8]),
    Callback { len: Option<u64> },
}

/// Incremental response consumer used to stream headers and decoded body chunks
/// directly to disk, stdout, or C FFI callbacks without buffering multi-GB payloads.
pub trait ResponseSink: Send {
    fn on_hop_headers(&mut self, _raw_hop_headers: &str) -> Result<()> {
        Ok(())
    }

    fn on_final_headers(
        &mut self,
        _status_code: u16,
        _all_raw_headers: &str,
        _final_headers: &[HeaderItem],
        _effective_url: &str,
        _stats: &TransferStats,
    ) -> Result<()> {
        Ok(())
    }

    fn write_body(&mut self, chunk: &[u8], no_buffer: bool) -> Result<()>;

    fn finish(&mut self, _last_modified_secs: Option<i64>, _effective_url: &str) -> Result<()> {
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PoolKey {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub http_mode: u8,
    pub tls_sig: u64,
    pub proxy_sig: u64,
    pub net_sig: u64,
    pub auth_scope: String,
}

fn hash_tls(t: &TlsConfig) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    t.insecure.hash(&mut h);
    t.disable_verify_host.hash(&mut h);
    t.cacert.hash(&mut h);
    t.capath.hash(&mut h);
    t.ca_native.hash(&mut h);
    t.client_cert.hash(&mut h);
    t.client_key.hash(&mut h);
    t.key_passwd.hash(&mut h);
    t.cert_type.hash(&mut h);
    t.key_type.hash(&mut h);
    t.pinned_pubkey.hash(&mut h);
    (t.min_version as u8).hash(&mut h);
    (t.max_version as u8).hash(&mut h);
    t.no_alpn.hash(&mut h);
    t.no_sessionid.hash(&mut h);
    t.ciphers.hash(&mut h);
    t.tls13_ciphers.hash(&mut h);
    t.curves.hash(&mut h);
    t.sigalgs.hash(&mut h);
    t.crl_file.hash(&mut h);
    t.cert_status.hash(&mut h);
    t.ssl_no_revoke.hash(&mut h);
    t.revoke_best_effort.hash(&mut h);
    t.ech.hash(&mut h);
    t.early_data.hash(&mut h);
    t.cacert_blob.hash(&mut h);
    t.client_cert_blob.hash(&mut h);
    t.client_key_blob.hash(&mut h);
    t.issuer_cert.hash(&mut h);
    t.issuer_cert_blob.hash(&mut h);
    h.finish()
}

fn hash_proxy(p: Option<&ProxyConfig>) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    if let Some(p) = p {
        true.hash(&mut h);
        let kind_id: u8 = match p.kind {
            ProxyKind::Http => 1,
            ProxyKind::Https => 2,
            ProxyKind::Socks4 => 3,
            ProxyKind::Socks4a => 4,
            ProxyKind::Socks5 => 5,
            ProxyKind::Socks5h => 6,
        };
        kind_id.hash(&mut h);
        p.host.hash(&mut h);
        p.port.hash(&mut h);
        p.username.hash(&mut h);
        p.password.hash(&mut h);
        p.tunnel.hash(&mut h);
        p.http10.hash(&mut h);
        (p.auth_preference as u8).hash(&mut h);
        p.suppress_connect_headers.hash(&mut h);
        hash_tls(&p.tls).hash(&mut h);
    } else {
        false.hash(&mut h);
    }
    h.finish()
}

fn hash_net(cfg: &OperationConfig) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    cfg.interface.hash(&mut h);
    cfg.unix_socket.hash(&mut h);
    cfg.abstract_unix_socket.hash(&mut h);
    (cfg.ip_version as u8).hash(&mut h);
    cfg.local_port.hash(&mut h);
    cfg.haproxy_protocol.hash(&mut h);
    cfg.haproxy_clientip.hash(&mut h);
    cfg.dns_servers.hash(&mut h);
    cfg.dns_interface.hash(&mut h);
    cfg.dns_ipv4_addr.hash(&mut h);
    cfg.dns_ipv6_addr.hash(&mut h);
    cfg.doh_url.hash(&mut h);
    cfg.doh_insecure.hash(&mut h);
    cfg.doh_cert_status.hash(&mut h);
    cfg.tcp_nodelay.hash(&mut h);
    cfg.no_keepalive.hash(&mut h);
    cfg.socks5_basic.hash(&mut h);
    cfg.socks5_gssapi.hash(&mut h);
    cfg.socks5_gssapi_nec.hash(&mut h);
    cfg.proxy_service_name.hash(&mut h);
    cfg.proxy_http2.hash(&mut h);
    cfg.proxy_http3.hash(&mut h);
    for r in &cfg.resolve {
        r.force.hash(&mut h);
        r.host.hash(&mut h);
        r.port.hash(&mut h);
        r.addrs.hash(&mut h);
    }
    for c in &cfg.connect_to {
        c.source_host.hash(&mut h);
        c.source_port.hash(&mut h);
        c.target_host.hash(&mut h);
        c.target_port.hash(&mut h);
    }
    h.finish()
}

pub fn build_pool_key(
    url: &Url,
    proxy: Option<&ProxyConfig>,
    cfg: &OperationConfig,
    auth_scope: &str,
) -> PoolKey {
    let scheme = url.scheme().to_ascii_lowercase();
    let host = url.host_str().unwrap_or("").to_ascii_lowercase();
    let port = url
        .port_or_known_default()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    let http_mode = match cfg.http_version {
        HttpVersionPref::Http10 => 1,
        HttpVersionPref::Http11 => 2,
        HttpVersionPref::Http2PriorKnowledge => 3,
        _ => 4,
    };
    let tls_sig = if scheme == "https" { hash_tls(&cfg.tls) } else { 0 };
    PoolKey {
        scheme,
        host,
        port,
        http_mode,
        tls_sig,
        proxy_sig: hash_proxy(proxy),
        net_sig: hash_net(cfg),
        auth_scope: auth_scope.to_string(),
    }
}

pub struct PooledH1Conn {
    pub stream: BoxedStream,
    pub remote_ip: String,
    pub remote_port: u16,
    pub local_ip: String,
    pub local_port: u16,
    pub proxy_used: bool,
    pub http_connect_code: u16,
    pub tls_capture: Arc<Mutex<TlsCapture>>,
    pub proxy_tls_capture: Arc<Mutex<TlsCapture>>,
    pub last_used: Instant,
    pub created_at: Instant,
}

#[derive(Clone)]
pub struct PooledH2Conn {
    pub client: h2::client::SendRequest<Bytes>,
    pub remote_ip: String,
    pub remote_port: u16,
    pub local_ip: String,
    pub local_port: u16,
    pub proxy_used: bool,
    pub http_connect_code: u16,
    pub tls_capture: Arc<Mutex<TlsCapture>>,
    pub proxy_tls_capture: Arc<Mutex<TlsCapture>>,
    pub last_used: Instant,
    pub created_at: Instant,
}

#[derive(Default)]
struct PoolInner {
    h1: HashMap<PoolKey, Vec<PooledH1Conn>>,
    h2: HashMap<PoolKey, PooledH2Conn>,
}

/// Thread-safe HTTP/1.1 keep-alive and HTTP/2 multiplexed connection pool.
#[derive(Clone, Default)]
pub struct HttpConnPool {
    inner: Arc<Mutex<PoolInner>>,
}

impl HttpConnPool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn take_h2(&self, key: &PoolKey) -> Option<PooledH2Conn> {
        self.take_h2_with_limits(key, Some(DEFAULT_MAX_IDLE_AGE), None)
    }

    pub fn take_h2_with_limits(
        &self,
        key: &PoolKey,
        max_idle: Option<Duration>,
        max_life: Option<Duration>,
    ) -> Option<PooledH2Conn> {
        let mut g = self.inner.lock().ok()?;
        let c = g.h2.get(key)?.clone();
        if let Some(idle) = max_idle
            && c.last_used.elapsed() > idle
        {
            g.h2.remove(key);
            return None;
        }
        if let Some(life) = max_life
            && c.created_at.elapsed() > life
        {
            g.h2.remove(key);
            return None;
        }
        if let Some(entry) = g.h2.get_mut(key) {
            entry.last_used = Instant::now();
        }
        Some(c)
    }

    pub fn put_h2(&self, key: PoolKey, conn: PooledH2Conn) {
        if let Ok(mut g) = self.inner.lock() {
            g.h2.insert(key, conn);
        }
    }

    pub fn remove_h2(&self, key: &PoolKey) {
        if let Ok(mut g) = self.inner.lock() {
            g.h2.remove(key);
        }
    }

    pub fn take_h1(&self, key: &PoolKey) -> Option<PooledH1Conn> {
        self.take_h1_with_limits(key, Some(DEFAULT_MAX_IDLE_AGE), None)
    }

    pub fn take_h1_with_limits(
        &self,
        key: &PoolKey,
        max_idle: Option<Duration>,
        max_life: Option<Duration>,
    ) -> Option<PooledH1Conn> {
        let mut g = self.inner.lock().ok()?;
        let list = g.h1.get_mut(key)?;
        while let Some(c) = list.pop() {
            let idle_ok = max_idle.is_none_or(|d| c.last_used.elapsed() <= d);
            let life_ok = max_life.is_none_or(|d| c.created_at.elapsed() <= d);
            if idle_ok && life_ok {
                if list.is_empty() {
                    g.h1.remove(key);
                }
                return Some(c);
            }
        }
        g.h1.remove(key);
        None
    }

    pub fn upkeep(&self) -> usize {
        let Ok(mut g) = self.inner.lock() else {
            return 0;
        };
        g.h1.retain(|_, list| {
            list.retain(|c| c.last_used.elapsed() <= DEFAULT_MAX_IDLE_AGE);
            !list.is_empty()
        });
        g.h2.retain(|_, c| c.last_used.elapsed() <= DEFAULT_MAX_IDLE_AGE);
        g.h1.values().map(Vec::len).sum::<usize>() + g.h2.len()
    }

    pub fn put_h1(&self, key: PoolKey, conn: PooledH1Conn) {
        if let Ok(mut g) = self.inner.lock() {
            let total: usize = g.h1.values().map(Vec::len).sum();
            if total >= MAX_IDLE_TOTAL
                && let Some(oldest_k) = g.h1.keys().next().cloned()
            {
                g.h1.remove(&oldest_k);
            }
            let list = g.h1.entry(key).or_default();
            list.retain(|c| c.last_used.elapsed() <= DEFAULT_MAX_IDLE_AGE);
            if list.len() < MAX_IDLE_PER_KEY {
                list.push(conn);
            }
        }
    }
}

trait FinishWrite: Write + Send {
    fn finish_layer(&mut self) -> std::io::Result<()>;
}

struct GzFinishWriter<W: Write + Send>(GzDecoder<W>);
impl<W: Write + Send> Write for GzFinishWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}
impl<W: Write + Send> FinishWrite for GzFinishWriter<W> {
    fn finish_layer(&mut self) -> std::io::Result<()> {
        self.0.try_finish()?;
        self.0.flush()
    }
}

struct BrotliFinishWriter<W: Write + Send>(brotli_decompressor::DecompressorWriter<W>);
impl<W: Write + Send> Write for BrotliFinishWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}
impl<W: Write + Send> FinishWrite for BrotliFinishWriter<W> {
    fn finish_layer(&mut self) -> std::io::Result<()> {
        self.0.flush()?;
        self.0.close()
    }
}

struct ZstdFinishWriter<W: Write + Send>(Option<zstd::stream::write::Decoder<'static, W>>);
impl<W: Write + Send> Write for ZstdFinishWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match &mut self.0 {
            Some(d) => d.write(buf),
            None => Err(std::io::Error::other("zstd decoder finished")),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match &mut self.0 {
            Some(d) => d.flush(),
            None => Ok(()),
        }
    }
}
impl<W: Write + Send> FinishWrite for ZstdFinishWriter<W> {
    fn finish_layer(&mut self) -> std::io::Result<()> {
        if let Some(mut d) = self.0.take() {
            d.flush()?;
            let mut inner = d.into_inner();
            inner.flush()?;
        }
        Ok(())
    }
}

enum DeflateKind<W: Write + Send> {
    Pending(Option<u8>, W),
    Zlib(ZlibDecoder<W>),
    Raw(DeflateDecoder<W>),
    Done,
}

struct AutoDeflateWriter<W: Write + Send>(DeflateKind<W>);

impl<W: Write + Send> AutoDeflateWriter<W> {
    fn new(inner: W) -> Self {
        Self(DeflateKind::Pending(None, inner))
    }
}

impl<W: Write + Send> Write for AutoDeflateWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let state = std::mem::replace(&mut self.0, DeflateKind::Done);
        match state {
            DeflateKind::Pending(None, w) => {
                if buf.len() >= 2 {
                    let is_zlib = (buf[0] & 0x0f) == 8
                        && (((buf[0] as u16) << 8) | (buf[1] as u16)).is_multiple_of(31);
                    if is_zlib {
                        let mut d = ZlibDecoder::new(w);
                        let res = d.write(buf);
                        self.0 = DeflateKind::Zlib(d);
                        res
                    } else {
                        let mut d = DeflateDecoder::new(w);
                        let res = d.write(buf);
                        self.0 = DeflateKind::Raw(d);
                        res
                    }
                } else {
                    self.0 = DeflateKind::Pending(Some(buf[0]), w);
                    Ok(1)
                }
            }
            DeflateKind::Pending(Some(b0), w) => {
                let b1 = buf[0];
                let is_zlib =
                    (b0 & 0x0f) == 8 && (((b0 as u16) << 8) | (b1 as u16)).is_multiple_of(31);
                if is_zlib {
                    let mut d = ZlibDecoder::new(w);
                    d.write_all(&[b0])?;
                    let res = d.write(buf);
                    self.0 = DeflateKind::Zlib(d);
                    res
                } else {
                    let mut d = DeflateDecoder::new(w);
                    d.write_all(&[b0])?;
                    let res = d.write(buf);
                    self.0 = DeflateKind::Raw(d);
                    res
                }
            }
            DeflateKind::Zlib(mut d) => {
                let res = d.write(buf);
                self.0 = DeflateKind::Zlib(d);
                res
            }
            DeflateKind::Raw(mut d) => {
                let res = d.write(buf);
                self.0 = DeflateKind::Raw(d);
                res
            }
            DeflateKind::Done => Err(std::io::Error::other("decoder already finished")),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match &mut self.0 {
            DeflateKind::Zlib(d) => d.flush(),
            DeflateKind::Raw(d) => d.flush(),
            DeflateKind::Pending(Some(b0), _) => {
                let b0 = *b0;
                let state = std::mem::replace(&mut self.0, DeflateKind::Done);
                if let DeflateKind::Pending(_, inner) = state {
                    let mut d = DeflateDecoder::new(inner);
                    d.write_all(&[b0])?;
                    d.flush()?;
                    self.0 = DeflateKind::Raw(d);
                }
                Ok(())
            }
            DeflateKind::Pending(None, w) => w.flush(),
            DeflateKind::Done => Ok(()),
        }
    }
}

impl<W: Write + Send> FinishWrite for AutoDeflateWriter<W> {
    fn finish_layer(&mut self) -> std::io::Result<()> {
        self.flush()?;
        match &mut self.0 {
            DeflateKind::Zlib(d) => {
                d.try_finish()?;
                d.flush()
            }
            DeflateKind::Raw(d) => {
                d.try_finish()?;
                d.flush()
            }
            _ => Ok(()),
        }
    }
}

struct SharedSinkWriter<'a, 'obj> {
    delivered: Arc<Mutex<u64>>,
    sink_err: Arc<Mutex<Option<RcurlError>>>,
    inner: &'a mut (dyn ResponseSink + 'obj),
    no_buffer: bool,
    max_filesize: Option<u64>,
}

impl Write for SharedSinkWriter<'_, '_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if let Ok(mut d) = self.delivered.lock() {
            *d = d.saturating_add(buf.len() as u64);
            if let Some(max) = self.max_filesize
                && *d > max
            {
                let err = RcurlError::from_code(CurlCode::FilesizeExceeded);
                let msg = err.message.clone();
                if let Ok(mut se) = self.sink_err.lock() {
                    *se = Some(err);
                }
                return Err(std::io::Error::other(msg));
            }
        }
        if let Err(err) = self.inner.write_body(buf, self.no_buffer) {
            let msg = err.message.clone();
            if let Ok(mut se) = self.sink_err.lock() {
                *se = Some(err);
            }
            return Err(std::io::Error::other(msg));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl FinishWrite for SharedSinkWriter<'_, '_> {
    fn finish_layer(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct VecSinkWriter {
    buf: Arc<Mutex<Vec<u8>>>,
    delivered: Arc<Mutex<u64>>,
    sink_err: Arc<Mutex<Option<RcurlError>>>,
    max_filesize: Option<u64>,
}

impl Write for VecSinkWriter {
    fn write(&mut self, chunk: &[u8]) -> std::io::Result<usize> {
        if let Ok(mut d) = self.delivered.lock() {
            *d = d.saturating_add(chunk.len() as u64);
            if let Some(max) = self.max_filesize
                && *d > max
            {
                let err = RcurlError::from_code(CurlCode::FilesizeExceeded);
                let msg = err.message.clone();
                if let Ok(mut se) = self.sink_err.lock() {
                    *se = Some(err);
                }
                return Err(std::io::Error::other(msg));
            }
        }
        if let Ok(mut g) = self.buf.lock() {
            g.extend_from_slice(chunk);
        }
        Ok(chunk.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl FinishWrite for VecSinkWriter {
    fn finish_layer(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Unified streaming consumer supporting optional multi-layer decompression,
/// in-memory collection, or direct streaming to a `ResponseSink`.
pub struct StreamBodyConsumer<'a, 'obj> {
    writer: Option<Box<dyn FinishWrite + 'a>>,
    plain_sink: Option<(&'a mut (dyn ResponseSink + 'obj), bool)>,
    plain_vec: Option<Vec<u8>>,
    discard: bool,
    delivered: Arc<Mutex<u64>>,
    sink_err: Arc<Mutex<Option<RcurlError>>>,
    collected: Option<Arc<Mutex<Vec<u8>>>>,
    any_wire_bytes: bool,
    max_filesize: Option<u64>,
}

impl<'a, 'obj: 'a> StreamBodyConsumer<'a, 'obj> {
    pub fn new(
        sink: Option<&'a mut (dyn ResponseSink + 'obj)>,
        collect_vec: bool,
        discard: bool,
        headers: &[HeaderItem],
        decode_content: bool,
        no_buffer: bool,
    ) -> Result<Self> {
        Self::new_with_limit(sink, collect_vec, discard, headers, decode_content, no_buffer, None)
    }

    pub fn new_with_limit(
        sink: Option<&'a mut (dyn ResponseSink + 'obj)>,
        collect_vec: bool,
        discard: bool,
        headers: &[HeaderItem],
        decode_content: bool,
        no_buffer: bool,
        max_filesize: Option<u64>,
    ) -> Result<Self> {
        let delivered = Arc::new(Mutex::new(0u64));
        let sink_err = Arc::new(Mutex::new(None));
        if discard {
            return Ok(Self {
                writer: None,
                plain_sink: None,
                plain_vec: None,
                discard: true,
                delivered,
                sink_err,
                collected: None,
                any_wire_bytes: false,
                max_filesize,
            });
        }

        let encodings: Vec<String> = if decode_content {
            headers
                .iter()
                .filter(|h| h.name.eq_ignore_ascii_case("content-encoding"))
                .flat_map(|h| h.value.split(','))
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty() && s != "identity")
                .collect()
        } else {
            Vec::new()
        };

        if encodings.len() > MAX_ENCODE_STACK {
            return Err(RcurlError::new(
                CurlCode::BadContentEncoding,
                format!(
                    "Content-Encoding stack depth ({}) exceeds maximum ({MAX_ENCODE_STACK})",
                    encodings.len()
                ),
            ));
        }

        if encodings.is_empty() {
            if let Some(s) = sink {
                return Ok(Self {
                    writer: None,
                    plain_sink: Some((s, no_buffer)),
                    plain_vec: None,
                    discard: false,
                    delivered,
                    sink_err,
                    collected: None,
                    any_wire_bytes: false,
                    max_filesize,
                });
            }
            return Ok(Self {
                writer: None,
                plain_sink: None,
                plain_vec: if collect_vec { Some(Vec::new()) } else { None },
                discard: false,
                delivered,
                sink_err,
                collected: None,
                any_wire_bytes: false,
                max_filesize,
            });
        }

        let collected = if sink.is_none() && collect_vec {
            Some(Arc::new(Mutex::new(Vec::new())))
        } else {
            None
        };

        let mut writer: Box<dyn FinishWrite + 'a> = if let Some(s) = sink {
            Box::new(SharedSinkWriter {
                delivered: delivered.clone(),
                sink_err: sink_err.clone(),
                inner: s,
                no_buffer,
                max_filesize,
            })
        } else {
            let target = collected
                .clone()
                .unwrap_or_else(|| Arc::new(Mutex::new(Vec::new())));
            Box::new(VecSinkWriter {
                buf: target,
                delivered: delivered.clone(),
                sink_err: sink_err.clone(),
                max_filesize,
            })
        };

        for enc in encodings {
            writer = match enc.as_str() {
                "gzip" | "x-gzip" => Box::new(GzFinishWriter(GzDecoder::new(writer))),
                "deflate" => Box::new(AutoDeflateWriter::new(writer)),
                "br" => Box::new(BrotliFinishWriter(
                    brotli_decompressor::DecompressorWriter::new(writer, 4096),
                )),
                "zstd" => {
                    let dec = zstd::stream::write::Decoder::new(writer).map_err(|e| {
                        RcurlError::new(CurlCode::BadContentEncoding, format!("zstd init failed: {e}"))
                    })?;
                    Box::new(ZstdFinishWriter(Some(dec)))
                }
                other => {
                    return Err(RcurlError::new(
                        CurlCode::BadContentEncoding,
                        format!("Unrecognized content encoding '{other}'"),
                    ));
                }
            };
        }

        Ok(Self {
            writer: Some(writer),
            plain_sink: None,
            plain_vec: None,
            discard: false,
            delivered,
            sink_err,
            collected,
            any_wire_bytes: false,
            max_filesize,
        })
    }

    pub fn push(&mut self, chunk: &[u8]) -> Result<()> {
        if self.discard || chunk.is_empty() {
            return Ok(());
        }
        self.any_wire_bytes = true;
        if let Some(w) = &mut self.writer {
            if let Err(e) = w.write_all(chunk) {
                if let Ok(mut se) = self.sink_err.lock()
                    && let Some(orig) = se.take()
                {
                    return Err(orig);
                }
                return Err(RcurlError::new(
                    CurlCode::BadContentEncoding,
                    format!("content decode failed: {e}"),
                ));
            }
            return Ok(());
        }
        if let Some((sink, no_buf)) = &mut self.plain_sink {
            if let Ok(mut d) = self.delivered.lock() {
                *d += chunk.len() as u64;
                if let Some(max) = self.max_filesize
                    && *d > max
                {
                    return Err(RcurlError::from_code(CurlCode::FilesizeExceeded));
                }
            }
            return sink.write_body(chunk, *no_buf);
        }
        if let Some(v) = &mut self.plain_vec {
            v.extend_from_slice(chunk);
            if let Ok(mut d) = self.delivered.lock() {
                *d = v.len() as u64;
                if let Some(max) = self.max_filesize
                    && *d > max
                {
                    return Err(RcurlError::from_code(CurlCode::FilesizeExceeded));
                }
            }
        }
        Ok(())
    }

    pub fn finish(mut self) -> Result<(Vec<u8>, u64)> {
        if let Some(mut w) = self.writer.take() {
            if self.any_wire_bytes
                && let Err(e) = w.finish_layer()
            {
                if let Ok(mut se) = self.sink_err.lock()
                    && let Some(orig) = se.take()
                {
                    return Err(orig);
                }
                return Err(RcurlError::new(
                    CurlCode::BadContentEncoding,
                    format!("content decode finish failed: {e}"),
                ));
            }
            drop(w);
        }
        let delivered = self.delivered.lock().map(|g| *g).unwrap_or(0);
        let body = if let Some(v) = self.plain_vec.take() {
            v
        } else if let Some(arc_v) = self.collected.take() {
            std::mem::take(&mut *arc_v.lock().unwrap())
        } else {
            Vec::new()
        };
        Ok((body, delivered))
    }
}
