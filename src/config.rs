use crate::error::{CurlCode, RcurlError, Result};
use base64::Engine;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct ConfigToken {
    pub option: String,
    pub param: Option<String>,
}

pub fn parse_config_file(path: Option<&Path>) -> Result<Vec<ConfigToken>> {
    let content = match path {
        None => {
            let Some(home) = std::env::var_os("CURL_HOME").or_else(|| std::env::var_os("HOME"))
            else {
                return Ok(Vec::new());
            };
            let candidate = Path::new(&home).join(".curlrc");
            if !candidate.exists() {
                return Ok(Vec::new());
            }
            fs::read_to_string(&candidate).map_err(|e| {
                RcurlError::new(
                    CurlCode::ReadError,
                    format!("cannot read config '{}': {e}", candidate.display()),
                )
            })?
        }
        Some(p) if p == Path::new("-") => {
            let mut s = String::new();
            std::io::stdin()
                .read_to_string(&mut s)
                .map_err(|e| RcurlError::new(CurlCode::ReadError, format!("cannot read stdin config: {e}")))?;
            s
        }
        Some(p) => fs::read_to_string(p).map_err(|e| {
            RcurlError::new(
                CurlCode::ReadError,
                format!("cannot read config '{}': {e}", p.display()),
            )
        })?,
    };

    let mut tokens = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let dashed = trimmed.starts_with('-');
        let mut split_at = trimmed.len();
        for (idx, ch) in trimmed.char_indices() {
            if ch.is_whitespace() || (!dashed && (ch == '=' || ch == ':')) {
                split_at = idx;
                break;
            }
        }
        let raw_opt = &trimmed[..split_at];
        let option = if raw_opt.starts_with('-') {
            raw_opt.to_string()
        } else {
            format!("--{raw_opt}")
        };

        let mut rest = &trimmed[split_at..];
        rest = rest.trim_start_matches(|c: char| c.is_whitespace() || (!dashed && (c == '=' || c == ':')));
        let param = if rest.is_empty() || rest.starts_with('#') {
            None
        } else if let Some(inner) = rest.strip_prefix('"') {
            Some(unslash_quoted(inner))
        } else {
            let val = rest.split_whitespace().next().unwrap_or("");
            if val.is_empty() {
                None
            } else {
                Some(val.to_string())
            }
        };
        tokens.push(ConfigToken { option, param });
    }
    Ok(tokens)
}

fn unslash_quoted(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '"' {
            break;
        }
        if c == '\\' {
            match chars.next() {
                None => break,
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('v') => out.push('\x0b'),
                Some(other) => out.push(other),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn parse_var_slice(spec: &str) -> Result<(usize, usize, &str)> {
    let close = spec.find(']').ok_or_else(|| {
        RcurlError::new(
            CurlCode::BadFunctionArgument,
            format!("unclosed slice in --variable '{spec}'"),
        )
    })?;
    let inner = &spec[1..close];
    let (start_str, end_str) = inner.split_once('-').ok_or_else(|| {
        RcurlError::new(
            CurlCode::BadFunctionArgument,
            format!("invalid slice range in --variable '{spec}'"),
        )
    })?;
    let start: usize = start_str.parse().map_err(|_| {
        RcurlError::new(
            CurlCode::BadFunctionArgument,
            format!("invalid slice start in --variable '{spec}'"),
        )
    })?;
    let end: usize = if end_str.is_empty() {
        usize::MAX
    } else {
        end_str.parse().map_err(|_| {
            RcurlError::new(
                CurlCode::BadFunctionArgument,
                format!("invalid slice end in --variable '{spec}'"),
            )
        })?
    };
    if start > end {
        return Err(RcurlError::new(
            CurlCode::BadFunctionArgument,
            format!("inverted slice range in --variable '{spec}'"),
        ));
    }
    Ok((start, end, &spec[close + 1..]))
}

fn slice_var_bytes(bytes: &[u8], slice: Option<(usize, usize)>) -> String {
    match slice {
        Some((start, end)) => {
            if start >= bytes.len() {
                String::new()
            } else {
                let end_clamped = end.min(bytes.len() - 1);
                String::from_utf8_lossy(&bytes[start..=end_clamped]).into_owned()
            }
        }
        None => String::from_utf8_lossy(bytes).into_owned(),
    }
}

pub fn set_variable(vars: &mut HashMap<String, String>, spec: &str) -> Result<()> {
    let (import_env, rest) = if let Some(stripped) = spec.strip_prefix('%') {
        (true, stripped)
    } else {
        (false, spec)
    };

    let name_len = rest
        .bytes()
        .position(|b| !(b.is_ascii_alphanumeric() || b == b'_'))
        .unwrap_or(rest.len());
    let name = &rest[..name_len];
    if name.is_empty() {
        return Err(RcurlError::new(
            CurlCode::BadFunctionArgument,
            format!("invalid --variable syntax '{spec}'"),
        ));
    }
    let after_name = &rest[name_len..];
    let (slice_range, tail) = if after_name.starts_with('[') {
        let (s, e, rem) = parse_var_slice(after_name)?;
        (Some((s, e)), rem)
    } else {
        (None, after_name)
    };

    let env_val = if import_env {
        std::env::var(name).ok()
    } else {
        None
    };

    if import_env && env_val.is_none() && tail.is_empty() {
        return Err(RcurlError::new(
            CurlCode::BadFunctionArgument,
            format!("Variable '{name}' import fail, not set"),
        ));
    }

    let raw_bytes: Vec<u8> = if let Some(val) = env_val {
        val.into_bytes()
    } else if let Some(path) = tail.strip_prefix('@') {
        if path == "-" {
            let mut buf = Vec::new();
            std::io::stdin()
                .read_to_end(&mut buf)
                .map_err(|e| RcurlError::new(CurlCode::ReadError, format!("stdin read failed: {e}")))?;
            buf
        } else {
            fs::read(path).map_err(|e| {
                RcurlError::new(
                    CurlCode::ReadError,
                    format!("failed reading variable file '{path}': {e}"),
                )
            })?
        }
    } else if let Some(lit) = tail.strip_prefix('=') {
        lit.as_bytes().to_vec()
    } else {
        return Err(RcurlError::new(
            CurlCode::BadFunctionArgument,
            format!("invalid --variable syntax '{spec}'"),
        ));
    };

    let value = slice_var_bytes(&raw_bytes, slice_range);
    vars.insert(name.to_string(), value);
    Ok(())
}

pub fn expand_variables(input: &str, vars: &HashMap<String, String>) -> String {
    expand_variables_inner(input, vars, false).unwrap_or_else(|_| input.to_string())
}

/// Expands `{{var[:func...]}}` templates, failing if an unknown transformation function is named.
pub fn expand_variables_checked(input: &str, vars: &HashMap<String, String>) -> Result<String> {
    expand_variables_inner(input, vars, true)
}

fn expand_variables_inner(
    input: &str,
    vars: &HashMap<String, String>,
    strict: bool,
) -> Result<String> {
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    let bytes = input.as_bytes();
    while let Some(rel) = input[pos..].find("{{") {
        let open = pos + rel;
        if open > pos && bytes[open - 1] == b'\\' {
            out.push_str(&input[pos..open - 1]);
            out.push_str("{{");
            pos = open + 2;
            continue;
        }
        out.push_str(&input[pos..open]);
        let after = &input[open + 2..];
        if let Some(end) = after.find("}}") {
            let expr = &after[..end];
            let mut segs = expr.split(':');
            let var_name = segs.next().unwrap_or("");
            let valid_name = !var_name.is_empty()
                && var_name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_');
            if valid_name && let Some(val) = vars.get(var_name) {
                let mut cur = val.clone();
                for func in segs {
                    cur = match func {
                        "trim" => cur.trim().to_string(),
                        "json" => serde_json::to_string(&cur)
                            .map(|s| s[1..s.len() - 1].to_string())
                            .unwrap_or(cur),
                        "url" => utf8_percent_encode(&cur, NON_ALPHANUMERIC).to_string(),
                        "b64" => base64::engine::general_purpose::STANDARD.encode(cur.as_bytes()),
                        "64dec" => {
                            if cur.is_empty() {
                                String::new()
                            } else {
                                match base64::engine::general_purpose::STANDARD.decode(cur.as_bytes()) {
                                    Ok(dec) => String::from_utf8_lossy(&dec).into_owned(),
                                    Err(_) => "[64dec-fail]".to_string(),
                                }
                            }
                        }
                        other => {
                            if strict {
                                return Err(RcurlError::new(
                                    CurlCode::BadFunctionArgument,
                                    format!("unknown variable function ':{other}' in '{expr}'"),
                                ));
                            }
                            cur
                        }
                    };
                }
                out.push_str(&cur);
            } else {
                out.push_str("{{");
                out.push_str(expr);
                out.push_str("}}");
            }
            pos = open + 2 + end + 2;
        } else {
            out.push_str("{{");
            pos = open + 2;
            break;
        }
    }
    out.push_str(&input[pos..]);
    Ok(out)
}
