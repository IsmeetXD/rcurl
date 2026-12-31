use crate::cookie::now_unix;
use crate::error::{CurlCode, RcurlError, Result};
use crate::util::{
    format_compact_timestamp, normalize_domain_ascii, parse_compact_timestamp,
    write_file_with_parents,
};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct AltSvcEntry {
    pub src_alpn: String,
    pub src_host: String,
    pub src_port: u16,
    pub dst_alpn: String,
    pub dst_host: String,
    pub dst_port: u16,
    pub expires: i64,
}

#[derive(Debug, Clone, Default)]
pub struct AltSvcCache {
    pub entries: Vec<AltSvcEntry>,
}

impl AltSvcCache {
    pub fn load(path: &Path) -> Result<Self> {
        let mut cache = Self::default();
        let content = match fs::read_to_string(path) {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(cache),
            Err(e) => {
                return Err(RcurlError::new(
                    CurlCode::ReadError,
                    format!("failed reading alt-svc file {}: {e}", path.display()),
                ))
            }
        };
        let now = now_unix();
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 8 {
                continue;
            }
            let Ok(src_port) = parts[2].parse::<u16>() else { continue };
            let Ok(dst_port) = parts[5].parse::<u16>() else { continue };
            let ts_str = format!("{} {}", parts[6].trim_matches('"'), parts[7].trim_matches('"'));
            let Some(expires) = parse_compact_timestamp(&ts_str) else { continue };
            if expires <= now {
                continue;
            }
            cache.entries.push(AltSvcEntry {
                src_alpn: parts[0].to_string(),
                src_host: normalize_domain_ascii(parts[1]),
                src_port,
                dst_alpn: parts[3].to_string(),
                dst_host: normalize_domain_ascii(parts[4]),
                dst_port,
                expires,
            });
        }
        Ok(cache)
    }

    pub fn parse_header(&mut self, src_alpn: &str, src_host: &str, src_port: u16, header: &str) {
        let trimmed = header.trim();
        let host_lower = normalize_domain_ascii(src_host);
        if trimmed.eq_ignore_ascii_case("clear") {
            self.entries
                .retain(|e| !(e.src_host == host_lower && e.src_port == src_port));
            return;
        }
        let now = now_unix();
        for item in trimmed.split(',') {
            let mut segs = item.trim().split(';');
            let Some(proto_auth) = segs.next() else { continue };
            let Some((alpn, auth)) = proto_auth.trim().split_once('=') else { continue };
            let auth = auth.trim().trim_matches('"');
            let (dst_host, dst_port_str) = match auth.rsplit_once(':') {
                Some((h, p)) => (
                    if h.is_empty() {
                        host_lower.clone()
                    } else {
                        normalize_domain_ascii(h)
                    },
                    p,
                ),
                None => continue,
            };
            let Ok(dst_port) = dst_port_str.parse::<u16>() else { continue };
            let mut ma: i64 = 86400;
            for param in segs {
                if let Some((k, v)) = param.trim().split_once('=')
                    && k.trim().eq_ignore_ascii_case("ma")
                    && let Ok(secs) = v.trim().parse::<i64>()
                {
                    ma = secs;
                }
            }
            if ma <= 0 {
                continue;
            }
            let entry = AltSvcEntry {
                src_alpn: src_alpn.to_string(),
                src_host: host_lower.clone(),
                src_port,
                dst_alpn: alpn.trim().to_string(),
                dst_host,
                dst_port,
                expires: now.saturating_add(ma),
            };
            self.entries.retain(|e| {
                !(e.src_host == entry.src_host
                    && e.src_port == entry.src_port
                    && e.dst_alpn == entry.dst_alpn)
            });
            self.entries.push(entry);
        }
    }

    /// Looks up the highest-priority unexpired alternative endpoint (`h3`, then `h2`) for `src_host:src_port`.
    pub fn lookup(
        &self,
        src_host: &str,
        src_port: u16,
        allow_h3: bool,
        allow_h2: bool,
        failed: &[(String, String, u16)],
    ) -> Option<AltSvcEntry> {
        let host_lower = normalize_domain_ascii(src_host);
        let now = now_unix();
        let mut best_h2: Option<&AltSvcEntry> = None;
        for e in &self.entries {
            if e.expires <= now || e.src_host != host_lower || e.src_port != src_port {
                continue;
            }
            if failed
                .iter()
                .any(|(a, h, p)| a == &e.dst_alpn && h == &e.dst_host && *p == e.dst_port)
            {
                continue;
            }
            if allow_h3 && e.dst_alpn.eq_ignore_ascii_case("h3") {
                return Some(e.clone());
            }
            if allow_h2 && e.dst_alpn.eq_ignore_ascii_case("h2") && best_h2.is_none() {
                best_h2 = Some(e);
            }
        }
        best_h2.cloned()
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let mut out = String::from("# Your alt-svc cache. https://curl.se/docs/alt-svc.html\n");
        let now = now_unix();
        for e in &self.entries {
            if e.expires <= now {
                continue;
            }
            let ts = format_compact_timestamp(e.expires);
            out.push_str(&format!(
                "{} {} {} {} {} {} \"{ts}\" 0 0\n",
                e.src_alpn, e.src_host, e.src_port, e.dst_alpn, e.dst_host, e.dst_port
            ));
        }
        write_file_with_parents(path, out, "alt-svc file")
    }
}
