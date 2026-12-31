use crate::cookie::{civil_to_unix, unix_days_to_civil};
use crate::error::{CurlCode, RcurlError, Result};
use std::fs;
use std::path::Path;

pub fn write_file_with_parents(path: &Path, contents: impl AsRef<[u8]>, label: &str) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| {
            RcurlError::new(
                CurlCode::WriteError,
                format!("failed creating directory for {label} {}: {e}", path.display()),
            )
        })?;
    }
    fs::write(path, contents).map_err(|e| {
        RcurlError::new(
            CurlCode::WriteError,
            format!("failed writing {label} {}: {e}", path.display()),
        )
    })
}

pub fn parse_compact_timestamp(s: &str) -> Option<i64> {
    let (date, time) = s.split_once(' ')?;
    if date.len() != 8 {
        return None;
    }
    let y: i64 = date[0..4].parse().ok()?;
    let m: u32 = date[4..6].parse().ok()?;
    let d: u32 = date[6..8].parse().ok()?;
    let mut it = time.split(':');
    let hh: u32 = it.next()?.parse().ok()?;
    let mm: u32 = it.next()?.parse().ok()?;
    let ss: u32 = it.next()?.parse().ok()?;
    civil_to_unix(y, m, d, hh, mm, ss)
}

pub fn format_compact_timestamp(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86400);
    let tod = unix_secs.rem_euclid(86400);
    let (y, m, d, _) = unix_days_to_civil(days);
    format!(
        "{y:04}{m:02}{d:02} {:02}:{:02}:{:02}",
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60
    )
}

/// Parses byte-size / rate suffixes like `1024`, `10k`, `5M`, `1G` (binary 1024 multipliers like curl).
pub fn parse_byte_size(raw: &str) -> Result<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(RcurlError::new(CurlCode::BadFunctionArgument, "empty size value"));
    }
    let last = s.as_bytes()[s.len() - 1];
    let (num_str, has_suffix, mult): (&str, bool, u64) = match last {
        b'b' | b'B' => (&s[..s.len() - 1], true, 1),
        b'k' | b'K' => (&s[..s.len() - 1], true, 1024),
        b'm' | b'M' => (&s[..s.len() - 1], true, 1024 * 1024),
        b'g' | b'G' => (&s[..s.len() - 1], true, 1024 * 1024 * 1024),
        b't' | b'T' => (&s[..s.len() - 1], true, 1024 * 1024 * 1024 * 1024),
        b'p' | b'P' => (&s[..s.len() - 1], true, 1024 * 1024 * 1024 * 1024 * 1024),
        b if b.is_ascii_digit() => (s, false, 1),
        _ => {
            return Err(RcurlError::new(
                CurlCode::BadFunctionArgument,
                format!("unsupported size unit in '{raw}'"),
            ))
        }
    };

    let (int_str, frac_str) = match num_str.split_once('.') {
        Some((i, f)) => {
            if i.is_empty() || f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
                return Err(RcurlError::new(CurlCode::BadFunctionArgument, format!("invalid size '{raw}'")));
            }
            if !has_suffix || mult == 1 {
                return Err(RcurlError::new(
                    CurlCode::BadFunctionArgument,
                    format!("fractional bytes not allowed in '{raw}'"),
                ));
            }
            (i, Some(f))
        }
        None => (num_str, None),
    };

    if int_str.is_empty() || !int_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RcurlError::new(CurlCode::BadFunctionArgument, format!("invalid size '{raw}'")));
    }

    let val: u64 = int_str.parse().map_err(|e: std::num::ParseIntError| {
        if *e.kind() == std::num::IntErrorKind::PosOverflow {
            RcurlError::new(CurlCode::TooLarge, format!("size overflow '{raw}'"))
        } else {
            RcurlError::new(CurlCode::BadFunctionArgument, format!("invalid size '{raw}'"))
        }
    })?;

    let add: u64 = if let Some(frac) = frac_str {
        let mut acc: u128 = 0;
        let m = mult as u128;
        for b in frac.bytes().rev() {
            acc = ((b - b'0') as u128 * m + acc) / 10;
        }
        acc as u64
    } else {
        0
    };

    val.checked_mul(mult)
        .and_then(|v| v.checked_add(add))
        .ok_or_else(|| RcurlError::new(CurlCode::TooLarge, format!("size overflow '{raw}'")))
}

/// Parses `--rate` strings like `10/s`, `30/2m`, `100/h`, `1000/d`, or bare `10` (per hour).
pub fn parse_transfer_rate(raw: &str) -> Result<f64> {
    let s = raw.trim();
    let (num_str, unit_spec) = match s.split_once('/') {
        Some((n, u)) => (n.trim(), u.trim()),
        None => (s, "h"),
    };
    let count: f64 = num_str.parse().map_err(|_| {
        RcurlError::new(CurlCode::BadFunctionArgument, format!("invalid rate '{raw}'"))
    })?;
    if !count.is_finite() || count <= 0.0 {
        return Err(RcurlError::new(CurlCode::BadFunctionArgument, format!("invalid rate '{raw}'")));
    }

    let digit_end = unit_spec
        .bytes()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(unit_spec.len());
    let num_units: f64 = if digit_end == 0 {
        1.0
    } else {
        let n: u64 = unit_spec[..digit_end].parse().map_err(|_| {
            RcurlError::new(CurlCode::BadFunctionArgument, format!("invalid rate unit in '{raw}'"))
        })?;
        if n == 0 {
            return Err(RcurlError::new(
                CurlCode::BadFunctionArgument,
                format!("invalid rate unit in '{raw}'"),
            ));
        }
        n as f64
    };

    let unit_secs = match &unit_spec[digit_end..] {
        "s" | "S" => 1.0,
        "m" | "M" => 60.0,
        "h" | "H" => 3600.0,
        "d" | "D" => 86400.0,
        _ => {
            return Err(RcurlError::new(
                CurlCode::BadFunctionArgument,
                format!("invalid rate unit in '{raw}'"),
            ))
        }
    };
    Ok(count / (unit_secs * num_units))
}

/// Tracks transfer throughput over a rolling window and aborts if below `--speed-limit` for `--speed-time`.
pub struct SpeedMonitor {
    limit_bps: Option<u64>,
    window: std::time::Duration,
    below_since: Option<std::time::Instant>,
    window_start: std::time::Instant,
    window_bytes: u64,
}

impl SpeedMonitor {
    pub fn new(limit_bps: Option<u64>, window: std::time::Duration) -> Self {
        let now = std::time::Instant::now();
        Self {
            limit_bps,
            window,
            below_since: None,
            window_start: now,
            window_bytes: 0,
        }
    }

    pub fn record(&mut self, bytes: u64) -> Result<()> {
        let Some(limit) = self.limit_bps else {
            return Ok(());
        };
        if limit == 0 || self.window.is_zero() {
            return Ok(());
        }
        self.window_bytes = self.window_bytes.saturating_add(bytes);
        let elapsed = self.window_start.elapsed();
        if elapsed < std::time::Duration::from_secs(1) {
            return Ok(());
        }
        let speed = (self.window_bytes as f64 / elapsed.as_secs_f64()) as u64;
        self.window_start = std::time::Instant::now();
        self.window_bytes = 0;

        if speed < limit {
            let since = *self.below_since.get_or_insert_with(std::time::Instant::now);
            if since.elapsed() >= self.window {
                return Err(RcurlError::new(
                    CurlCode::OperationTimedout,
                    format!(
                        "Operation too slow. Less than {limit} bytes/sec transferred the last {} seconds",
                        self.window.as_secs()
                    ),
                ));
            }
        } else {
            self.below_since = None;
        }
        Ok(())
    }
}

/// Quote execution phase relative to protocol transfer setup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotePhase {
    PreTransfer,
    MidTransfer,
    PostTransfer,
}

/// Parses `-Q`/`--quote` command prefixes (`-` post-transfer, `+` pre-transfer/post-login, `*` ignore error).
pub fn parse_quote_command(raw: &str) -> (QuotePhase, bool, &str) {
    let mut s = raw.trim();
    let mut ignore_err = false;
    if let Some(rest) = s.strip_prefix('*') {
        ignore_err = true;
        s = rest.trim_start();
    }
    let phase = if let Some(rest) = s.strip_prefix('-') {
        s = rest.trim_start();
        QuotePhase::PostTransfer
    } else if let Some(rest) = s.strip_prefix('+') {
        s = rest.trim_start();
        QuotePhase::MidTransfer
    } else {
        QuotePhase::PreTransfer
    };
    if !ignore_err && let Some(rest) = s.strip_prefix('*') {
        ignore_err = true;
        s = rest.trim_start();
    }
    (phase, ignore_err, s)
}

/// Rejects CR, LF, or NUL bytes to prevent header and protocol command injection.
pub fn reject_crlf_nul(s: &str, context: &str) -> Result<()> {
    if s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(RcurlError::new(
            CurlCode::BadFunctionArgument,
            format!("rejected control character (CR/LF/NUL) in {context}"),
        ));
    }
    Ok(())
}

/// Checks whether `raw` begins with an explicit `scheme://` (or `file:/`) prefix.
pub fn has_explicit_scheme(raw: &str) -> bool {
    if raw.len() >= 6 && raw[..6].eq_ignore_ascii_case("file:/") {
        return true;
    }
    if let Some(pos) = raw.find("://") {
        let prefix = &raw[..pos];
        let mut bytes = prefix.bytes();
        return bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
            && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    }
    false
}

/// Normalizes a schemeless URL string using `--proto-default`, unix socket fallback, or curl's host-prefix scheme guesser.
pub fn normalize_url_with_default_scheme(
    raw: &str,
    proto_default: Option<&str>,
    has_unix_socket: bool,
) -> String {
    if has_explicit_scheme(raw) {
        return raw.to_string();
    }
    if raw.starts_with('/') && has_unix_socket {
        return format!("http://localhost{raw}");
    }
    if let Some(def) = proto_default {
        return format!("{def}://{raw}");
    }
    let host_part = raw.split(['/', '?', '#', ':']).next().unwrap_or("");
    let low = host_part.trim_start_matches('[').to_ascii_lowercase();
    let guessed = if low.starts_with("ftp.") {
        "ftp"
    } else if low.starts_with("dict.") {
        "dict"
    } else if low.starts_with("ldap.") {
        "ldap"
    } else if low.starts_with("imap.") {
        "imap"
    } else if low.starts_with("pop3.") {
        "pop3"
    } else if low.starts_with("smtp.") {
        "smtp"
    } else if low.starts_with("gopher.") {
        "gopher"
    } else {
        "http"
    };
    format!("{guessed}://{raw}")
}

/// Normalizes an internationalized domain name (IDN) to lowercase ASCII punycode (UTS #46),
/// preserving bracket-stripped IP literals and zone suffixes cleanly.
pub fn normalize_domain_ascii(host: &str) -> String {
    let trimmed = host.trim().trim_matches(['[', ']']);
    if trimmed.is_empty() {
        return String::new();
    }
    let ip_base = trimmed.split('%').next().unwrap_or(trimmed);
    if ip_base.parse::<std::net::IpAddr>().is_ok() {
        return trimmed.to_ascii_lowercase();
    }
    let stripped_dot = trimmed.trim_end_matches('.');
    let trailing = if trimmed.ends_with('.') && !stripped_dot.is_empty() {
        "."
    } else {
        ""
    };
    let ascii = idna::domain_to_ascii(stripped_dot)
        .unwrap_or_else(|_| stripped_dot.to_ascii_lowercase());
    format!("{}{}", ascii.to_ascii_lowercase(), trailing)
}
