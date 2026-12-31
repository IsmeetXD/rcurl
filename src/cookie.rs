use crate::error::{CurlCode, RcurlError, Result};
use crate::util::{normalize_domain_ascii, write_file_with_parents};
use publicsuffix::{List as PslList, Psl};
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

static PSL_DATA: &str = include_str!("data/public_suffix_list.dat");
static PSL_LIST: OnceLock<PslList> = OnceLock::new();

fn public_suffix_list() -> &'static PslList {
    PSL_LIST.get_or_init(|| PSL_DATA.parse::<PslList>().unwrap_or_default())
}

#[derive(Debug, Clone)]
pub struct Cookie {
    pub domain: String,
    pub tailmatch: bool,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
    pub expires: Option<i64>, // None => session cookie
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Default)]
pub struct CookieJar {
    cookies: Vec<Cookie>,
    literal_headers: Vec<String>,
}

impl CookieJar {
    pub fn is_empty(&self) -> bool {
        self.cookies.is_empty() && self.literal_headers.is_empty()
    }

    pub fn load_cookie_inputs(&mut self, inputs: &[String], junk_session: bool) -> Result<()> {
        for input in inputs {
            if input.contains('=') && !Path::new(input).exists() {
                self.literal_headers.push(input.clone());
            } else {
                self.load_file(Path::new(input), junk_session)?;
            }
        }
        Ok(())
    }

    pub fn load_file(&mut self, path: &Path, junk_session: bool) -> Result<()> {
        let content = match fs::read_to_string(path) {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(RcurlError::new(
                    CurlCode::ReadError,
                    format!("failed reading cookie file {}: {e}", path.display()),
                ))
            }
        };

        let now = now_unix();
        for raw_line in content.lines() {
            let mut line = raw_line.trim_end_matches(['\r', '\n']);
            if line.is_empty() {
                continue;
            }
            let mut http_only = false;
            if let Some(rest) = line.strip_prefix("#HttpOnly_") {
                http_only = true;
                line = rest;
            } else if line.starts_with('#') {
                continue;
            }

            let fields: Vec<&str> = line.split('\t').collect();
            if fields.len() < 7 {
                continue;
            }
            let domain = normalize_domain_ascii(fields[0].trim_start_matches('.'));
            let tailmatch = fields[1].eq_ignore_ascii_case("TRUE");
            let path = if fields[2].is_empty() {
                "/".to_string()
            } else {
                fields[2].to_string()
            };
            let secure = fields[3].eq_ignore_ascii_case("TRUE");
            let exp_val: i64 = fields[4].parse().unwrap_or(0);
            let expires = if exp_val == 0 { None } else { Some(exp_val) };
            if junk_session && expires.is_none() {
                continue;
            }
            if let Some(exp) = expires
                && exp <= now
            {
                continue;
            }
            let name = fields[5].to_string();
            let value = fields[6].to_string();
            self.upsert(Cookie {
                domain,
                tailmatch,
                path,
                secure,
                http_only,
                expires,
                name,
                value,
            });
        }
        Ok(())
    }

    pub fn parse_set_cookie(&mut self, header_val: &str, url: &Url) {
        let Some(host) = url.host_str() else {
            return;
        };
        let host_lower = normalize_domain_ascii(host);
        let mut parts = header_val.split(';');
        let Some(nv) = parts.next() else {
            return;
        };
        let Some((raw_name, raw_val)) = nv.split_once('=') else {
            return;
        };
        let name = raw_name.trim().to_string();
        if name.is_empty() || name.bytes().any(|b| b <= 0x1f || b == 0x7f || b == b';') {
            return;
        }
        let value = raw_val.trim().to_string();
        if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return;
        }

        let is_https_origin = matches!(url.scheme(), "https" | "wss");
        let mut domain = host_lower.clone();
        let mut tailmatch = false;
        let mut has_domain_attr = false;
        let mut path = default_cookie_path(url.path());
        let mut secure = false;
        let mut http_only = false;
        let mut expires: Option<i64> = None;
        let mut max_age: Option<i64> = None;
        let now = now_unix();

        for attr in parts {
            let attr = attr.trim();
            if attr.is_empty() {
                continue;
            }
            if let Some((k, v)) = attr.split_once('=') {
                let k = k.trim();
                let v = v.trim();
                if k.eq_ignore_ascii_case("domain") {
                    let dom = normalize_domain_ascii(v.trim_start_matches('.'));
                    if dom.is_empty() || !domain_matches(&dom, true, &host_lower) {
                        return;
                    }
                    if is_public_suffix_domain(&dom, &host_lower) {
                        return;
                    }
                    domain = dom;
                    // RFC 6265 §5.3 step 5: if host itself equals a public suffix, store as host-only.
                    tailmatch = !is_exact_public_suffix(&domain);
                    has_domain_attr = true;
                } else if k.eq_ignore_ascii_case("path") {
                    if v.starts_with('/') {
                        path = v.to_string();
                    }
                } else if k.eq_ignore_ascii_case("max-age") {
                    if let Ok(secs) = v.parse::<i64>() {
                        max_age = Some(if secs <= 0 { 1 } else { now.saturating_add(secs) });
                    }
                } else if k.eq_ignore_ascii_case("expires")
                    && let Some(ts) = parse_http_date(v)
                {
                    expires = Some(ts);
                }
            } else if attr.eq_ignore_ascii_case("secure") {
                secure = true;
            } else if attr.eq_ignore_ascii_case("httponly") {
                http_only = true;
            }
        }

        if let Some(ma) = max_age {
            expires = Some(ma);
        }

        // RFC 6265bis: enforce __Secure- and __Host- cookie prefixes
        if name.starts_with("__Secure-") && (!secure || !is_https_origin) {
            return;
        }
        if name.starts_with("__Host-") && (!secure || !is_https_origin || has_domain_attr || path != "/") {
            return;
        }

        let cookie = Cookie {
            domain,
            tailmatch,
            path,
            secure,
            http_only,
            expires,
            name,
            value,
        };

        if let Some(exp) = cookie.expires
            && exp <= now
        {
            self.cookies.retain(|c| {
                !(c.name == cookie.name && c.domain == cookie.domain && c.path == cookie.path)
            });
            return;
        }
        self.upsert(cookie);
    }

    fn upsert(&mut self, cookie: Cookie) {
        if let Some(existing) = self.cookies.iter_mut().find(|c| {
            c.name == cookie.name && c.domain == cookie.domain && c.path == cookie.path
        }) {
            *existing = cookie;
        } else {
            self.cookies.push(cookie);
        }
    }

    pub fn cookie_header_for(&self, url: &Url) -> Option<String> {
        self.cookie_header_for_origin(url, true)
    }

    pub fn cookie_header_for_origin(&self, url: &Url, include_literals: bool) -> Option<String> {
        let mut pairs: Vec<String> = Vec::new();
        if include_literals {
            for lit in &self.literal_headers {
                if !lit.trim().is_empty() {
                    pairs.push(lit.trim().to_string());
                }
            }
        }

        if let Some(host) = url.host_str() {
            let host_lower = normalize_domain_ascii(host);
            let req_path = if url.path().is_empty() { "/" } else { url.path() };
            let is_https = matches!(url.scheme(), "https" | "wss");
            let is_http = matches!(url.scheme(), "http" | "https" | "ws" | "wss");
            let now = now_unix();

            let mut matched: Vec<&Cookie> = self
                .cookies
                .iter()
                .filter(|c| {
                    if let Some(exp) = c.expires
                        && exp <= now
                    {
                        return false;
                    }
                    if c.secure && !is_https {
                        return false;
                    }
                    if c.http_only && !is_http {
                        return false;
                    }
                    domain_matches(&c.domain, c.tailmatch, &host_lower)
                        && path_matches(&c.path, req_path)
                })
                .collect();

            matched.sort_by_key(|a| std::cmp::Reverse(a.path.len()));
            for c in matched {
                pairs.push(format!("{}={}", c.name, c.value));
            }
        }

        if pairs.is_empty() {
            None
        } else {
            Some(pairs.join("; "))
        }
    }

    pub fn clear_all(&mut self) {
        self.cookies.clear();
        self.literal_headers.clear();
    }

    pub fn clear_session(&mut self) {
        self.cookies.retain(|c| c.expires.is_some());
    }

    pub fn to_netscape_lines(&self) -> Vec<String> {
        let now = now_unix();
        let mut lines = Vec::new();
        for c in &self.cookies {
            if let Some(exp) = c.expires
                && exp <= now
            {
                continue;
            }
            let prefix = if c.http_only { "#HttpOnly_" } else { "" };
            let domain = if c.tailmatch && !c.domain.starts_with('.') {
                format!(".{}", c.domain)
            } else {
                c.domain.clone()
            };
            let exp = c.expires.unwrap_or(0);
            lines.push(format!(
                "{prefix}{domain}\t{}\t{}\t{}\t{exp}\t{}\t{}",
                if c.tailmatch { "TRUE" } else { "FALSE" },
                c.path,
                if c.secure { "TRUE" } else { "FALSE" },
                c.name,
                c.value
            ));
        }
        lines
    }

    pub fn save_netscape(&self, path: &Path) -> Result<()> {
        let mut out = String::from(
            "# Netscape HTTP Cookie File\n# https://curl.se/docs/http-cookies.html\n# This file was generated by rcurl! Edit at your own risk.\n\n",
        );
        for line in self.to_netscape_lines() {
            out.push_str(&line);
            out.push('\n');
        }
        write_file_with_parents(path, out, "cookie jar")
    }
}

fn is_exact_public_suffix(dom: &str) -> bool {
    let clean = dom.trim_end_matches('.');
    if clean.is_empty() || clean.parse::<IpAddr>().is_ok() {
        return false;
    }
    if !clean.contains('.') {
        return true;
    }
    let list = public_suffix_list();
    list.suffix(clean.as_bytes())
        .is_some_and(|s| s.is_known() && s.as_bytes() == clean.as_bytes())
}

fn is_public_suffix_domain(dom: &str, host_lower: &str) -> bool {
    if dom == host_lower || dom.parse::<IpAddr>().is_ok() {
        return false;
    }
    is_exact_public_suffix(dom)
}

fn default_cookie_path(uri_path: &str) -> String {
    if !uri_path.starts_with('/') {
        return "/".to_string();
    }
    match uri_path.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(idx) => uri_path[..idx].to_string(),
    }
}

fn domain_matches(cookie_domain: &str, tailmatch: bool, host: &str) -> bool {
    if host == cookie_domain {
        return true;
    }
    if !tailmatch || host.parse::<IpAddr>().is_ok() {
        return false;
    }
    host.len() > cookie_domain.len()
        && host.ends_with(cookie_domain)
        && host.as_bytes()[host.len() - cookie_domain.len() - 1] == b'.'
}

fn path_matches(cookie_path: &str, req_path: &str) -> bool {
    if cookie_path == "/" {
        return true;
    }
    if !req_path.starts_with(cookie_path) {
        return false;
    }
    req_path.len() == cookie_path.len()
        || cookie_path.ends_with('/')
        || req_path.as_bytes().get(cookie_path.len()) == Some(&b'/')
}

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Parses RFC 1123, RFC 850, and asctime HTTP-date formats into Unix seconds (UTC).
pub fn parse_http_date(raw: &str) -> Option<i64> {
    let s = raw.trim();
    if let Ok(ts) = s.parse::<i64>() {
        return Some(ts);
    }
    let clean = s.replace([',', '-'], " ");
    let tokens: Vec<&str> = clean.split_whitespace().collect();
    if tokens.len() < 4 {
        return None;
    }
    // Check ISO-like YYYY MM DD HH:MM:SS
    if let Some((y, m, d, hh, mm, ss)) = parse_iso_tokens(&tokens) {
        return civil_to_unix(y, m, d, hh, mm, ss);
    }
    // RFC 1123 / 850: [Day] DD Mon YYYY HH:MM:SS [GMT]
    let start = if month_from_str(tokens[0]).is_none() && tokens[0].parse::<u32>().is_err() {
        1
    } else {
        0
    };
    let rest = &tokens[start..];
    if rest.len() >= 4
        && let Ok(day) = rest[0].parse::<u32>()
        && let Some(month) = month_from_str(rest[1])
        && let Ok(mut year) = rest[2].parse::<i64>()
        && let Some((hh, mm, ss)) = parse_hms(rest[3])
    {
        if year < 100 {
            year += if year >= 70 { 1900 } else { 2000 };
        }
        return civil_to_unix(year, month, day, hh, mm, ss);
    }
    // asctime: [Day] Mon DD HH:MM:SS YYYY
    if rest.len() >= 4
        && let Some(month) = month_from_str(rest[0])
        && let Ok(day) = rest[1].parse::<u32>()
        && let Some((hh, mm, ss)) = parse_hms(rest[2])
        && let Ok(year) = rest[3].parse::<i64>()
    {
        return civil_to_unix(year, month, day, hh, mm, ss);
    }
    None
}

fn parse_iso_tokens(tokens: &[&str]) -> Option<(i64, u32, u32, u32, u32, u32)> {
    if tokens.len() >= 4
        && tokens[0].len() == 4
        && let Ok(y) = tokens[0].parse::<i64>()
        && let Ok(m) = tokens[1].parse::<u32>()
        && let Ok(d) = tokens[2].parse::<u32>()
        && let Some((hh, mm, ss)) = parse_hms(tokens[3])
    {
        return Some((y, m, d, hh, mm, ss));
    }
    None
}

fn parse_hms(s: &str) -> Option<(u32, u32, u32)> {
    let mut it = s.split(':');
    let h: u32 = it.next()?.parse().ok()?;
    let m: u32 = it.next()?.parse().ok()?;
    let sec_str = it.next()?;
    let sec: u32 = sec_str.trim_end_matches('Z').parse().ok()?;
    if h < 24 && m < 60 && sec <= 60 {
        Some((h, m, sec))
    } else {
        None
    }
}

fn month_from_str(m: &str) -> Option<u32> {
    let m = m.to_ascii_lowercase();
    match m.get(..3).unwrap_or(&m) {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

pub fn civil_to_unix(year: i64, month: u32, day: u32, hour: u32, min: u32, sec: u32) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = month as i64;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + hour as i64 * 3600 + min as i64 * 60 + sec as i64)
}

pub fn format_http_date(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86400);
    let tod = unix_secs.rem_euclid(86400);
    let hh = tod / 3600;
    let mm = (tod % 3600) / 60;
    let ss = tod % 60;
    let (y, m, d, dow) = unix_days_to_civil(days);
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let day_name = DAYS[(days.rem_euclid(7)) as usize];
    let _ = dow;
    format!(
        "{day_name}, {d:02} {} {y:04} {hh:02}:{mm:02}:{ss:02} GMT",
        MONTHS[(m - 1) as usize]
    )
}

pub fn unix_days_to_civil(days: i64) -> (i64, u32, u32, u32) {
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (mp + if mp < 10 { 3 } else { -9 }) as u32;
    let y = y + i64::from(m <= 2);
    let dow = (days + 4).rem_euclid(7) as u32;
    (y, m, d, dow)
}
