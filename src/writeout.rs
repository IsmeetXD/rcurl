use crate::cookie::unix_days_to_civil;
use crate::error::{CurlCode, RcurlError, Result};
use crate::trace::Tracer;
use crate::types::TransferStats;
use serde_json::{Map, Value, json};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;

pub fn format_write_out(
    spec: &str,
    stats: &TransferStats,
    exit_code: CurlCode,
    err_msg: Option<&str>,
    tracer: &Tracer,
) -> Result<()> {
    let raw = if let Some(path) = spec.strip_prefix('@') {
        if path == "-" {
            use std::io::Read;
            let mut s = String::new();
            std::io::stdin().read_to_string(&mut s).map_err(|e| {
                RcurlError::new(CurlCode::ReadError, format!("failed reading write-out stdin: {e}"))
            })?;
            s
        } else {
            fs::read_to_string(path).map_err(|e| {
                RcurlError::new(
                    CurlCode::ReadError,
                    format!("failed reading write-out file '{path}': {e}"),
                )
            })?
        }
    } else {
        spec.to_string()
    };

    enum OutDest {
        Stdout,
        Stderr,
        File(fs::File),
    }

    impl OutDest {
        fn write_str(&mut self, s: &str, tracer: &Tracer) {
            match self {
                Self::Stdout => {
                    let _ = io::stdout().write_all(s.as_bytes());
                    let _ = io::stdout().flush();
                }
                Self::Stderr => tracer.write_err_raw(s),
                Self::File(f) => {
                    let _ = f.write_all(s.as_bytes());
                    let _ = f.flush();
                }
            }
        }
    }

    let mut dest = OutDest::Stdout;
    let bytes = raw.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'%' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'%' {
                dest.write_str("%", tracer);
                i += 2;
                continue;
            }
            if bytes[i + 1] == b'{' {
                if let Some(rel_end) = raw[i + 2..].find('}') {
                    let var = &raw[i + 2..i + 2 + rel_end];
                    match var {
                        "onerror" => {
                            if exit_code == CurlCode::Ok {
                                break;
                            }
                        }
                        "stdout" => dest = OutDest::Stdout,
                        "stderr" => dest = OutDest::Stderr,
                        "json" => {
                            let val = build_writeout_json(stats, exit_code, err_msg);
                            dest.write_str(&val.to_string(), tracer);
                        }
                        "header_json" => {
                            let val = build_header_json(stats);
                            dest.write_str(&val.to_string(), tracer);
                        }
                        _ => match resolve_var(var, stats, exit_code, err_msg) {
                            Some(v) => dest.write_str(&v, tracer),
                            None => tracer.error_msg(&format!(
                                "rcurl: unknown --write-out variable: '{var}'"
                            )),
                        },
                    }
                    i += 3 + rel_end;
                    continue;
                }
                dest.write_str("%{", tracer);
                i += 2;
                continue;
            }
            if raw[i + 1..].starts_with("header{") {
                let start = i + 8;
                if let Some(end) = find_unescaped_brace(&raw[start..]) {
                    let inner = &raw[start..start + end];
                    let out = resolve_header_expr(inner, stats);
                    dest.write_str(&out, tracer);
                    i = start + end + 1;
                    continue;
                }
            }
            if raw[i + 1..].starts_with("time{") {
                let start = i + 6;
                if let Some(rel_end) = raw[start..].find('}') {
                    let fmt = &raw[start..start + rel_end];
                    dest.write_str(&format_utc_time(fmt), tracer);
                    i = start + rel_end + 1;
                    continue;
                }
            }
            if raw[i + 1..].starts_with("output{") {
                let mut start = i + 8;
                let append = raw[start..].starts_with(">>");
                if append {
                    start += 2;
                }
                if let Some(rel_end) = raw[start..].find('}') {
                    let fname = &raw[start..start + rel_end];
                    let mut opts = OpenOptions::new();
                    opts.create(true).write(true);
                    if append {
                        opts.append(true);
                    } else {
                        opts.truncate(true);
                    }
                    if let Ok(f) = opts.open(fname) {
                        dest = OutDest::File(f);
                    }
                    i = start + rel_end + 1;
                    continue;
                }
            }
            let ch = raw[i + 1..].chars().next().unwrap();
            dest.write_str(&format!("%{ch}"), tracer);
            i += 1 + ch.len_utf8();
        } else if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'n' => dest.write_str("\n", tracer),
                b'r' => dest.write_str("\r", tracer),
                b't' => dest.write_str("\t", tracer),
                other => dest.write_str(&format!("\\{}", other as char), tracer),
            }
            i += 2;
        } else {
            let ch = raw[i..].chars().next().unwrap();
            let mut buf = [0u8; 4];
            dest.write_str(ch.encode_utf8(&mut buf), tracer);
            i += ch.len_utf8();
        }
    }
    Ok(())
}

fn find_unescaped_brace(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == b'}' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn resolve_header_expr(inner: &str, stats: &TransferStats) -> String {
    if let Some((name, sep)) = inner.split_once(":all:") {
        let sep = sep
            .replace("\\r", "\r")
            .replace("\\n", "\n")
            .replace("\\t", "\t")
            .replace("\\}", "}");
        let mut vals = Vec::new();
        for (_, hdrs) in &stats.response_header_sets {
            for h in hdrs {
                if h.name.eq_ignore_ascii_case(name) {
                    vals.push(h.value.as_str());
                }
            }
        }
        return vals.join(&sep);
    }
    if let Some((_, hdrs)) = stats.response_header_sets.last() {
        for h in hdrs {
            if h.name.eq_ignore_ascii_case(inner) {
                return h.value.clone();
            }
        }
    }
    String::new()
}

fn resolve_var(
    var: &str,
    stats: &TransferStats,
    exit_code: CurlCode,
    err_msg: Option<&str>,
) -> Option<String> {
    let total_secs = stats.time_total.as_secs_f64().max(0.000001);
    let speed_dl = (stats.size_download as f64 / total_secs) as u64;
    let speed_ul = (stats.size_upload as f64 / total_secs) as u64;

    if let Some(part) = var.strip_prefix("url.") {
        return url_part(&stats.input_url, part, stats.proto_default.as_deref());
    }
    if let Some(part) = var.strip_prefix("urle.") {
        return url_part(&stats.effective_url, part, stats.proto_default.as_deref());
    }

    match var {
        "certs" => Some(
            stats
                .certs
                .iter()
                .map(|c| c.pem.as_str())
                .collect::<Vec<_>>()
                .join(""),
        ),
        "conn_id" => Some(stats.conn_id.to_string()),
        "content_type" => Some(stats.content_type.clone().unwrap_or_default()),
        "errormsg" => Some(
            if exit_code == CurlCode::Ok {
                String::new()
            } else {
                err_msg
                    .map(str::to_string)
                    .unwrap_or_else(|| exit_code.description().to_string())
            },
        ),
        "exitcode" => Some(exit_code.code().to_string()),
        "filename_effective" => Some(stats.filename_effective.clone().unwrap_or_default()),
        "ftp_entry_path" => Some(stats.ftp_entry_path.clone().unwrap_or_default()),
        "http_code" | "response_code" => Some(format!("{:03}", stats.http_code)),
        "http_connect" => Some(format!("{:03}", stats.http_connect)),
        "http_version" => Some(if stats.http_version.is_empty() {
            "0".to_string()
        } else {
            stats.http_version.clone()
        }),
        "local_ip" => Some(stats.local_ip.clone().unwrap_or_default()),
        "local_port" => Some(stats.local_port.unwrap_or(0).to_string()),
        "method" => Some(stats.method.clone()),
        "num_certs" => Some(stats.certs.len().to_string()),
        "num_connects" => Some(stats.num_connects.to_string()),
        "num_headers" => Some(stats.num_headers.to_string()),
        "num_redirects" => Some(stats.num_redirects.to_string()),
        "num_retries" => Some(stats.num_retries.to_string()),
        "proxy_ssl_verify_result" => Some(stats.proxy_ssl_verify_result.to_string()),
        "proxy_used" => Some(i32::from(stats.proxy_used).to_string()),
        "redirect_url" => Some(stats.redirect_url.clone().unwrap_or_default()),
        "referer" => Some(stats.referer.clone().unwrap_or_default()),
        "remote_ip" => Some(stats.remote_ip.clone().unwrap_or_default()),
        "remote_port" => Some(stats.remote_port.unwrap_or(0).to_string()),
        "scheme" => Some(stats.scheme.clone()),
        "size_delivered" => Some(stats.size_delivered.to_string()),
        "size_download" => Some(stats.size_download.to_string()),
        "size_header" => Some(stats.size_header.to_string()),
        "size_request" => Some(stats.size_request.to_string()),
        "size_upload" => Some(stats.size_upload.to_string()),
        "speed_download" => Some(speed_dl.to_string()),
        "speed_upload" => Some(speed_ul.to_string()),
        "ssl_verify_result" => Some(stats.ssl_verify_result.to_string()),
        "time_appconnect" => Some(fmt_duration(stats.time_appconnect)),
        "time_connect" => Some(fmt_duration(stats.time_connect)),
        "time_namelookup" => Some(fmt_duration(stats.time_namelookup)),
        "time_posttransfer" => Some(fmt_duration(stats.time_posttransfer)),
        "time_pretransfer" => Some(fmt_duration(stats.time_pretransfer)),
        "time_queue" => Some(fmt_duration(stats.time_queue)),
        "time_redirect" => Some(fmt_duration(stats.time_redirect)),
        "time_starttransfer" => Some(fmt_duration(stats.time_starttransfer)),
        "time_total" => Some(fmt_duration(stats.time_total)),
        "tls_earlydata" => Some(stats.tls_earlydata_sent.to_string()),
        "url" => Some(stats.input_url.clone()),
        "url_effective" => Some(stats.effective_url.clone()),
        "urlnum" => Some(stats.urlnum.to_string()),
        "xfer_id" => Some(stats.xfer_id.to_string()),
        _ => None,
    }
}

fn url_part(raw: &str, part: &str, proto_default: Option<&str>) -> Option<String> {
    let normalized = crate::util::normalize_url_with_default_scheme(raw, proto_default, false);
    let parsed = Url::parse(&normalized).ok()?;
    let has_scheme_options = matches!(
        parsed.scheme(),
        "imap" | "imaps" | "pop3" | "pop3s" | "smtp" | "smtps"
    );
    let val = match part {
        "scheme" => parsed.scheme().to_string(),
        "user" => parsed.username().to_string(),
        "password" => parsed.password().unwrap_or("").to_string(),
        "options" => {
            if has_scheme_options {
                parsed
                    .path()
                    .split_once(';')
                    .map(|(_, o)| o.to_string())
                    .unwrap_or_default()
            } else {
                String::new()
            }
        }
        "host" => {
            let h = parsed.host_str().unwrap_or("");
            match h.find("%25") {
                Some(idx) => h[..idx].to_string(),
                None => h.to_string(),
            }
        }
        "port" => parsed
            .port()
            .or_else(|| known_scheme_default_port(parsed.scheme()))
            .map(|p| p.to_string())
            .unwrap_or_default(),
        "path" => {
            if has_scheme_options {
                parsed
                    .path()
                    .split_once(';')
                    .map(|(p, _)| p.to_string())
                    .unwrap_or_else(|| parsed.path().to_string())
            } else {
                parsed.path().to_string()
            }
        }
        "query" => parsed.query().unwrap_or("").to_string(),
        "fragment" => parsed.fragment().unwrap_or("").to_string(),
        "zoneid" => {
            let h = parsed.host_str().unwrap_or("");
            match h.find("%25") {
                Some(idx) => h[idx + 3..].trim_end_matches(']').to_string(),
                None => String::new(),
            }
        }
        _ => return None,
    };
    Some(val)
}

fn known_scheme_default_port(scheme: &str) -> Option<u16> {
    match scheme.to_ascii_lowercase().as_str() {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        "ftp" => Some(21),
        "ftps" => Some(990),
        "sftp" | "scp" => Some(22),
        "telnet" => Some(23),
        "smtp" => Some(25),
        "smtps" => Some(465),
        "tftp" => Some(69),
        "gopher" | "gophers" => Some(70),
        "pop3" => Some(110),
        "pop3s" => Some(995),
        "imap" => Some(143),
        "imaps" => Some(993),
        "ldap" => Some(389),
        "ldaps" => Some(636),
        "rtsp" => Some(554),
        "rtsps" => Some(322),
        "mqtt" => Some(1883),
        "mqtts" => Some(8883),
        "dict" => Some(2628),
        _ => None,
    }
}

fn fmt_duration(d: Duration) -> String {
    let us = d.as_micros();
    format!("{}.{:06}", us / 1_000_000, us % 1_000_000)
}

fn build_writeout_json(
    stats: &TransferStats,
    exit_code: CurlCode,
    err_msg: Option<&str>,
) -> Value {
    let total_secs = stats.time_total.as_secs_f64().max(0.000001);
    let speed_dl = (stats.size_download as f64 / total_secs) as u64;
    let speed_ul = (stats.size_upload as f64 / total_secs) as u64;

    let mut map = Map::new();
    map.insert("conn_id".into(), json!(stats.conn_id));
    map.insert("content_type".into(), opt_str(stats.content_type.as_deref()));
    map.insert(
        "errormsg".into(),
        if exit_code == CurlCode::Ok {
            Value::Null
        } else {
            Value::String(
                err_msg
                    .map(str::to_string)
                    .unwrap_or_else(|| exit_code.description().to_string()),
            )
        },
    );
    map.insert("exitcode".into(), json!(exit_code.code()));
    map.insert(
        "filename_effective".into(),
        opt_str(stats.filename_effective.as_deref()),
    );
    map.insert(
        "ftp_entry_path".into(),
        opt_str(stats.ftp_entry_path.as_deref()),
    );
    map.insert("http_code".into(), json!(stats.http_code));
    map.insert("http_connect".into(), json!(stats.http_connect));
    map.insert("http_version".into(), json!(stats.http_version));
    map.insert("local_ip".into(), opt_str(stats.local_ip.as_deref()));
    map.insert("local_port".into(), json!(stats.local_port.unwrap_or(0)));
    map.insert("method".into(), json!(stats.method));
    map.insert("num_certs".into(), json!(stats.certs.len()));
    map.insert("num_connects".into(), json!(stats.num_connects));
    map.insert("num_headers".into(), json!(stats.num_headers));
    map.insert("num_redirects".into(), json!(stats.num_redirects));
    map.insert("num_retries".into(), json!(stats.num_retries));
    map.insert(
        "proxy_ssl_verify_result".into(),
        json!(stats.proxy_ssl_verify_result),
    );
    map.insert("proxy_used".into(), json!(i32::from(stats.proxy_used)));
    map.insert("redirect_url".into(), opt_str(stats.redirect_url.as_deref()));
    map.insert("referer".into(), opt_str(stats.referer.as_deref()));
    map.insert("remote_ip".into(), opt_str(stats.remote_ip.as_deref()));
    map.insert("remote_port".into(), json!(stats.remote_port.unwrap_or(0)));
    map.insert("response_code".into(), json!(stats.http_code));
    map.insert("scheme".into(), json!(stats.scheme));
    map.insert("size_delivered".into(), json!(stats.size_delivered));
    map.insert("size_download".into(), json!(stats.size_download));
    map.insert("size_header".into(), json!(stats.size_header));
    map.insert("size_request".into(), json!(stats.size_request));
    map.insert("size_upload".into(), json!(stats.size_upload));
    map.insert("speed_download".into(), json!(speed_dl));
    map.insert("speed_upload".into(), json!(speed_ul));
    map.insert("ssl_verify_result".into(), json!(stats.ssl_verify_result));
    map.insert("time_appconnect".into(), json!(stats.time_appconnect.as_secs_f64()));
    map.insert("time_connect".into(), json!(stats.time_connect.as_secs_f64()));
    map.insert("time_namelookup".into(), json!(stats.time_namelookup.as_secs_f64()));
    map.insert("time_posttransfer".into(), json!(stats.time_posttransfer.as_secs_f64()));
    map.insert("time_pretransfer".into(), json!(stats.time_pretransfer.as_secs_f64()));
    map.insert("time_queue".into(), json!(stats.time_queue.as_secs_f64()));
    map.insert("time_redirect".into(), json!(stats.time_redirect.as_secs_f64()));
    map.insert("time_starttransfer".into(), json!(stats.time_starttransfer.as_secs_f64()));
    map.insert("time_total".into(), json!(stats.time_total.as_secs_f64()));
    map.insert("tls_earlydata".into(), json!(stats.tls_earlydata_sent));
    map.insert("url".into(), json!(stats.input_url));
    map.insert("url_effective".into(), json!(stats.effective_url));
    map.insert("urlnum".into(), json!(stats.urlnum));
    map.insert("xfer_id".into(), json!(stats.xfer_id));
    map.insert("rcurl_version".into(), json!(env!("CARGO_PKG_VERSION")));
    Value::Object(map)
}

fn build_header_json(stats: &TransferStats) -> Value {
    let mut map = Map::new();
    if let Some((_, hdrs)) = stats.response_header_sets.last() {
        for h in hdrs {
            let key = h.name.to_ascii_lowercase();
            let entry = map.entry(key).or_insert_with(|| Value::Array(Vec::new()));
            if let Value::Array(arr) = entry {
                arr.push(Value::String(h.value.clone()));
            }
        }
    }
    Value::Object(map)
}

fn opt_str(s: Option<&str>) -> Value {
    match s {
        Some(v) => Value::String(v.to_string()),
        None => Value::Null,
    }
}

fn format_utc_time(fmt: &str) -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs() as i64;
    let micros = dur.subsec_micros();
    let days = secs.div_euclid(86400);
    let tod = secs.rem_euclid(86400);
    let hh = tod / 3600;
    let mm = (tod % 3600) / 60;
    let ss = tod % 60;
    let (y, m, d, _) = unix_days_to_civil(days);

    let mut out = String::new();
    let bytes = fmt.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'Y' => out.push_str(&format!("{y:04}")),
                b'm' => out.push_str(&format!("{m:02}")),
                b'd' => out.push_str(&format!("{d:02}")),
                b'H' => out.push_str(&format!("{hh:02}")),
                b'M' => out.push_str(&format!("{mm:02}")),
                b'S' => out.push_str(&format!("{ss:02}")),
                b'f' => out.push_str(&format!("{micros:06}")),
                b's' => out.push_str(&secs.to_string()),
                b'Z' => out.push_str("UTC"),
                b'z' => out.push_str("+0000"),
                b'%' => out.push('%'),
                other => {
                    out.push('%');
                    out.push(other as char);
                }
            }
            i += 2;
        } else {
            let ch = fmt[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}
