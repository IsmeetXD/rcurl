use crate::error::{CurlCode, RcurlError, Result};
use crate::types::{FormField, FormSource};
use base64::Engine;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static BOUNDARY_SEQ: AtomicU64 = AtomicU64::new(1);

pub fn parse_form_arg(raw: &str, is_string: bool, form_escape: bool) -> Result<FormField> {
    let (name, rest) = raw.split_once('=').ok_or_else(|| {
        RcurlError::new(
            CurlCode::BadFunctionArgument,
            format!("invalid form field '{raw}': missing '='"),
        )
    })?;
    let name = name.to_string();

    if is_string {
        return Ok(FormField {
            name,
            source: FormSource::Text(rest.to_string()),
            filename: None,
            content_type: None,
            headers: Vec::new(),
            encoder: None,
        });
    }

    let (val_part, params) = split_form_value_and_params(rest);
    let mut filename: Option<String> = None;
    let mut content_type: Option<String> = None;
    let mut headers: Vec<String> = Vec::new();
    let mut encoder: Option<String> = None;

    for param in params {
        if let Some((pk, pv)) = param.split_once('=') {
            let pk = pk.trim();
            let pv = unquote_param(pv.trim(), form_escape);
            if pk.eq_ignore_ascii_case("filename") {
                filename = if pv.is_empty() { None } else { Some(pv) };
            } else if pk.eq_ignore_ascii_case("type") {
                content_type = Some(pv);
            } else if pk.eq_ignore_ascii_case("encoder") {
                encoder = Some(pv.to_ascii_lowercase());
            } else if pk.eq_ignore_ascii_case("headers") {
                if let Some(hpath) = pv.strip_prefix('@') {
                    let hcontent = fs::read_to_string(hpath).map_err(|e| {
                        RcurlError::new(
                            CurlCode::ReadError,
                            format!("failed reading form headers {hpath}: {e}"),
                        )
                    })?;
                    for line in hcontent.lines() {
                        let line = line.trim();
                        if !line.is_empty() && !line.starts_with('#') {
                            headers.push(line.to_string());
                        }
                    }
                } else {
                    headers.push(pv);
                }
            }
        }
    }

    let source = if let Some(file_spec) = val_part.strip_prefix('@') {
        let spec = unquote_param(file_spec, form_escape);
        if spec == "-" {
            FormSource::Stdin {
                show_filename: true,
            }
        } else {
            FormSource::File {
                path: PathBuf::from(spec),
                show_filename: true,
            }
        }
    } else if let Some(file_spec) = val_part.strip_prefix('<') {
        let spec = unquote_param(file_spec, form_escape);
        if spec == "-" {
            FormSource::Stdin {
                show_filename: false,
            }
        } else {
            FormSource::File {
                path: PathBuf::from(spec),
                show_filename: false,
            }
        }
    } else {
        FormSource::Text(unquote_param(val_part, form_escape))
    };

    Ok(FormField {
        name,
        source,
        filename,
        content_type,
        headers,
        encoder,
    })
}

fn split_form_value_and_params(input: &str) -> (&str, Vec<&str>) {
    let mut parts = Vec::new();
    let bytes = input.as_bytes();
    let mut in_quotes = false;
    let mut start = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            in_quotes = !in_quotes;
        } else if !in_quotes && bytes[i] == b';' {
            parts.push(&input[start..i]);
            start = i + 1;
        }
        i += 1;
    }
    parts.push(&input[start..]);
    let val = parts.first().copied().unwrap_or("");
    let params = if parts.len() > 1 {
        parts[1..].to_vec()
    } else {
        Vec::new()
    };
    (val, params)
}

fn unquote_param(raw: &str, escape: bool) -> String {
    let trimmed = if raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2 {
        &raw[1..raw.len() - 1]
    } else {
        raw
    };
    if !escape && !trimmed.contains("\\\"") && !trimmed.contains("\\\\") {
        return trimmed.to_string();
    }
    let mut out = String::with_capacity(trimmed.len());
    let mut chars = trimmed.chars();
    while let Some(c) = chars.next() {
        if c == '\\'
            && let Some(next) = chars.next()
        {
            out.push(next);
            continue;
        }
        out.push(c);
    }
    out
}

pub fn build_multipart_body(fields: &[FormField]) -> Result<(String, Vec<u8>)> {
    build_multipart_with_subtype(fields, "form-data")
}

fn build_multipart_with_subtype(
    fields: &[FormField],
    default_subtype: &str,
) -> Result<(String, Vec<u8>)> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = BOUNDARY_SEQ.fetch_add(1, Ordering::Relaxed);
    let boundary = format!("------------------------rcurl{:016x}{:04x}", nanos as u64, seq);
    let mut body = Vec::new();

    for field in fields {
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        let mut owned_sub_ct: Option<String> = None;
        let (raw_data, default_filename, default_ct) = match &field.source {
            FormSource::Text(s) => (s.as_bytes().to_vec(), None, None),
            FormSource::Bytes(b) => (b.clone(), None, None),
            FormSource::Subparts(sub) => {
                let sub_kind = match field.content_type.as_deref() {
                    Some(ct) => ct
                        .split(';')
                        .next()
                        .unwrap_or("multipart/mixed")
                        .trim()
                        .strip_prefix("multipart/")
                        .unwrap_or("mixed"),
                    None => "mixed",
                };
                let (ct_full, sub_bytes) = build_multipart_with_subtype(sub, sub_kind)?;
                owned_sub_ct = Some(ct_full);
                (sub_bytes, None, None)
            }
            FormSource::File {
                path,
                show_filename,
            } => {
                let bytes = fs::read(path).map_err(|e| {
                    RcurlError::new(
                        CurlCode::ReadError,
                        format!("failed reading form file {}: {e}", path.display()),
                    )
                })?;
                let fname = if *show_filename {
                    path.file_name()
                        .and_then(|n| n.to_str())
                        .map(str::to_string)
                } else {
                    None
                };
                let ct = guess_mime_from_path(path);
                (bytes, fname, Some(ct))
            }
            FormSource::Stdin { show_filename } => {
                let mut bytes = Vec::new();
                std::io::stdin().read_to_end(&mut bytes).map_err(|e| {
                    RcurlError::new(CurlCode::ReadError, format!("failed reading stdin: {e}"))
                })?;
                let fname = if *show_filename {
                    Some("-".to_string())
                } else {
                    None
                };
                (bytes, fname, Some("application/octet-stream"))
            }
        };

        let is_subpart = matches!(field.source, FormSource::Subparts(_));
        let effective_filename = field.filename.as_deref().or(default_filename.as_deref());
        if !(is_subpart && field.name.is_empty() && effective_filename.is_none()) {
            let escaped_name = field.name.replace('"', "\\\"");
            if let Some(fname) = effective_filename {
                let escaped_fname = fname.replace('"', "\\\"");
                body.extend_from_slice(
                    format!(
                        "Content-Disposition: form-data; name=\"{escaped_name}\"; filename=\"{escaped_fname}\"\r\n"
                    )
                    .as_bytes(),
                );
            } else {
                body.extend_from_slice(
                    format!("Content-Disposition: form-data; name=\"{escaped_name}\"\r\n").as_bytes(),
                );
            }
        }

        if let Some(sub_ct) = owned_sub_ct.as_deref() {
            body.extend_from_slice(format!("Content-Type: {sub_ct}\r\n").as_bytes());
        } else if let Some(ct) = field.content_type.as_deref().or(default_ct) {
            body.extend_from_slice(format!("Content-Type: {ct}\r\n").as_bytes());
        }
        let (encoded_data, cte_hdr): (Vec<u8>, Option<String>) = match field
            .encoder
            .as_deref()
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("base64") => (
                encode_base64_mime(&raw_data),
                Some("base64".to_string()),
            ),
            Some("quoted-printable") => (
                encode_quoted_printable(&raw_data),
                Some("quoted-printable".to_string()),
            ),
            Some(enc @ ("binary" | "8bit" | "7bit")) => (raw_data, Some(enc.to_string())),
            _ => (raw_data, None),
        };
        if let Some(cte) = cte_hdr {
            body.extend_from_slice(format!("Content-Transfer-Encoding: {cte}\r\n").as_bytes());
        }
        for h in &field.headers {
            body.extend_from_slice(format!("{h}\r\n").as_bytes());
        }
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(&encoded_data);
        body.extend_from_slice(b"\r\n");
    }

    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    let content_type = format!("multipart/{default_subtype}; boundary={boundary}");
    Ok((content_type, body))
}

fn encode_base64_mime(data: &[u8]) -> Vec<u8> {
    let raw = base64::engine::general_purpose::STANDARD.encode(data);
    let mut out = Vec::with_capacity(raw.len() + raw.len() / 38 + 4);
    for (i, chunk) in raw.as_bytes().chunks(76).enumerate() {
        if i > 0 {
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(chunk);
    }
    out
}

fn encode_quoted_printable(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 16);
    let mut col = 0usize;
    for (idx, &b) in data.iter().enumerate() {
        if b == b'\r' && data.get(idx + 1).copied() == Some(b'\n') {
            continue;
        }
        if b == b'\n' {
            out.extend_from_slice(b"\r\n");
            col = 0;
            continue;
        }
        let next_is_eol = matches!(data.get(idx + 1).copied(), None | Some(b'\r' | b'\n'));
        let must_encode = b == b'='
            || !(0x20..0x7f).contains(&b)
            || ((b == b' ' || b == b'\t') && next_is_eol);
        let token_len = if must_encode { 3 } else { 1 };
        if col + token_len > 75 {
            out.extend_from_slice(b"=\r\n");
            col = 0;
        }
        if must_encode {
            let enc = format!("={b:02X}");
            out.extend_from_slice(enc.as_bytes());
        } else {
            out.push(b);
        }
        col += token_len;
    }
    out
}

fn guess_mime_from_path(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("txt" | "log") => "text/plain",
        Some("html" | "htm") => "text/html",
        Some("css") => "text/css",
        Some("js" | "mjs") => "application/javascript",
        Some("json") => "application/json",
        Some("xml") => "application/xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("svg") => "image/svg+xml",
        Some("pdf") => "application/pdf",
        Some("zip") => "application/zip",
        Some("gz") => "application/gzip",
        _ => "application/octet-stream",
    }
}
