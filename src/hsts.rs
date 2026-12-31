use crate::cookie::now_unix;
use crate::error::{CurlCode, RcurlError, Result};
use crate::util::{
    format_compact_timestamp, normalize_domain_ascii, parse_compact_timestamp,
    write_file_with_parents,
};
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use url::Url;

#[derive(Debug, Clone)]
pub struct HstsEntry {
    pub host: String,
    pub include_subdomains: bool,
    pub expires: Option<i64>, // None = unlimited
}

#[derive(Debug, Clone, Default)]
pub struct HstsCache {
    entries: Vec<HstsEntry>,
}

impl HstsCache {
    pub fn load(path: &Path) -> Result<Self> {
        let mut cache = Self::default();
        let content = match fs::read_to_string(path) {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(cache),
            Err(e) => {
                return Err(RcurlError::new(
                    CurlCode::ReadError,
                    format!("failed reading HSTS file {}: {e}", path.display()),
                ))
            }
        };
        let now = now_unix();
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (raw_host, rest) = match line.split_once(char::is_whitespace) {
                Some(pair) => pair,
                None => continue,
            };
            let include_subdomains = raw_host.starts_with('.');
            let host = normalize_domain_ascii(raw_host.trim_start_matches('.'));
            let rest = rest.trim().trim_matches('"');
            let expires = if rest.eq_ignore_ascii_case("unlimited") {
                None
            } else if let Some(ts) = parse_compact_timestamp(rest) {
                if ts <= now {
                    continue;
                }
                Some(ts)
            } else {
                continue;
            };
            cache.upsert(HstsEntry {
                host,
                include_subdomains,
                expires,
            });
        }
        Ok(cache)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let mut out = String::from("# Your HSTS cache. https://curl.se/docs/hsts.html\n");
        let now = now_unix();
        for e in &self.entries {
            if let Some(exp) = e.expires
                && exp <= now
            {
                continue;
            }
            let host = if e.include_subdomains {
                format!(".{}", e.host)
            } else {
                e.host.clone()
            };
            let ts = match e.expires {
                None => "unlimited".to_string(),
                Some(t) => format!("\"{}\"", format_compact_timestamp(t)),
            };
            out.push_str(&format!("{host} {ts}\n"));
        }
        write_file_with_parents(path, out, "HSTS file")
    }

    pub fn parse_header(&mut self, host: &str, header: &str) {
        let host_lower = normalize_domain_ascii(host);
        if host_lower.parse::<IpAddr>().is_ok() {
            return;
        }
        let mut max_age: Option<i64> = None;
        let mut include_subdomains = false;
        for part in header.split(';') {
            let part = part.trim();
            if part.eq_ignore_ascii_case("includesubdomains") {
                include_subdomains = true;
            } else if let Some((k, v)) = part.split_once('=')
                && k.trim().eq_ignore_ascii_case("max-age")
                && let Ok(secs) = v.trim().trim_matches('"').parse::<i64>()
            {
                max_age = Some(secs);
            }
        }
        let Some(secs) = max_age else {
            return;
        };
        if secs <= 0 {
            self.entries.retain(|e| e.host != host_lower);
        } else {
            self.upsert(HstsEntry {
                host: host_lower,
                include_subdomains,
                expires: Some(now_unix().saturating_add(secs)),
            });
        }
    }

    pub fn maybe_upgrade_url(&self, url: &mut Url) -> bool {
        if url.scheme() != "http" {
            return false;
        }
        let Some(host) = url.host_str() else {
            return false;
        };
        let host_lower = normalize_domain_ascii(host);
        if host_lower.parse::<IpAddr>().is_ok() {
            return false;
        }
        let now = now_unix();
        let active = self.entries.iter().any(|e| {
            if let Some(exp) = e.expires
                && exp <= now
            {
                return false;
            }
            host_lower == e.host
                || (e.include_subdomains
                    && host_lower.len() > e.host.len()
                    && host_lower.ends_with(&e.host)
                    && host_lower.as_bytes()[host_lower.len() - e.host.len() - 1] == b'.')
        });
        if active {
            let _ = url.set_scheme("https");
            if url.port() == Some(80) {
                let _ = url.set_port(Some(443));
            }
            return true;
        }
        false
    }

    pub fn entries(&self) -> &[HstsEntry] {
        &self.entries
    }

    pub fn upsert_entry(&mut self, entry: HstsEntry) {
        self.upsert(entry);
    }

    fn upsert(&mut self, entry: HstsEntry) {
        if let Some(existing) = self.entries.iter_mut().find(|e| e.host == entry.host) {
            *existing = entry;
        } else {
            self.entries.push(entry);
        }
    }
}
