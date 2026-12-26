use crate::error::{CurlCode, RcurlError, Result};
use std::net::Ipv6Addr;

#[derive(Debug, Clone)]
enum Pattern {
    Literal(String),
    Set {
        name: Option<String>,
        glob_index: usize,
        items: Vec<String>,
    },
    AlphaRange {
        name: Option<String>,
        glob_index: usize,
        start: u8,
        stop: u8,
        step: i16,
    },
    NumRange {
        name: Option<String>,
        glob_index: usize,
        start: i64,
        stop: i64,
        step: i64,
        pad: usize,
    },
}

impl Pattern {
    fn len(&self) -> usize {
        match self {
            Self::Literal(_) => 1,
            Self::Set { items, .. } => items.len(),
            Self::AlphaRange { start, stop, step, .. } => {
                let diff = (*stop as i16 - *start as i16).unsigned_abs() as usize;
                let step_abs = step.unsigned_abs() as usize;
                (diff / step_abs) + 1
            }
            Self::NumRange { start, stop, step, .. } => {
                let diff = (*stop as i128 - *start as i128).unsigned_abs();
                let step_abs = step.unsigned_abs() as u128;
                ((diff / step_abs) + 1) as usize
            }
        }
    }

    fn value_at(&self, idx: usize) -> String {
        match self {
            Self::Literal(s) => s.clone(),
            Self::Set { items, .. } => items[idx].clone(),
            Self::AlphaRange { start, step, .. } => {
                let c = (*start as i16 + (idx as i16) * *step) as u8;
                (c as char).to_string()
            }
            Self::NumRange { start, step, pad, .. } => {
                let v = (*start as i128 + (idx as i128) * (*step as i128)) as i64;
                if *pad > 0 {
                    format!("{v:0width$}", width = *pad)
                } else {
                    v.to_string()
                }
            }
        }
    }

    fn name(&self) -> Option<&str> {
        match self {
            Self::Literal(_) => None,
            Self::Set { name, .. }
            | Self::AlphaRange { name, .. }
            | Self::NumRange { name, .. } => name.as_deref(),
        }
    }

    fn glob_index(&self) -> Option<usize> {
        match self {
            Self::Literal(_) => None,
            Self::Set { glob_index, .. }
            | Self::AlphaRange { glob_index, .. }
            | Self::NumRange { glob_index, .. } => Some(*glob_index),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ExpandedUrl {
    pub url: String,
    values: Vec<(Option<String>, usize, String)>,
}

impl ExpandedUrl {
    pub fn resolve_output(&self, template: &str) -> Result<String> {
        let mut out = String::with_capacity(template.len());
        let bytes = template.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'#' && i + 1 < bytes.len() {
                if bytes[i + 1] == b'<' {
                    if let Some(rel_end) = template[i + 2..].find('>') {
                        let name = &template[i + 2..i + 2 + rel_end];
                        if let Some((_, _, val)) =
                            self.values.iter().find(|(n, _, _)| n.as_deref() == Some(name))
                        {
                            out.push_str(val);
                            i += 3 + rel_end;
                            continue;
                        }
                        return Err(RcurlError::new(
                            CurlCode::BadFunctionArgument,
                            format!("no glob exists with name '{name}'"),
                        ));
                    }
                } else if bytes[i + 1].is_ascii_digit() {
                    let mut end = i + 1;
                    while end < bytes.len() && bytes[end].is_ascii_digit() {
                        end += 1;
                    }
                    if let Ok(num) = template[i + 1..end].parse::<usize>()
                        && num >= 1
                        && let Some((_, _, val)) = self.values.iter().find(|(_, gi, _)| *gi == num - 1)
                    {
                        out.push_str(val);
                        i = end;
                        continue;
                    }
                }
            }
            let ch = template[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        Ok(out)
    }
}

pub fn expand_url_glob(input: &str, globoff: bool) -> Result<Vec<ExpandedUrl>> {
    if globoff || !input.contains(['{', '}', '[', ']']) {
        return Ok(vec![ExpandedUrl {
            url: input.to_string(),
            values: Vec::new(),
        }]);
    }

    let patterns = parse_patterns(input)?;
    let total: usize = patterns.iter().try_fold(1usize, |acc, p| {
        acc.checked_mul(p.len())
            .filter(|&n| n <= 100_000)
            .ok_or_else(|| RcurlError::new(CurlCode::UrlMalformat, "glob range overflow"))
    })?;

    if patterns.iter().all(|p| matches!(p, Pattern::Literal(_))) {
        let joined: String = patterns.iter().map(|p| p.value_at(0)).collect();
        return Ok(vec![ExpandedUrl {
            url: joined,
            values: Vec::new(),
        }]);
    }

    let mut indices = vec![0usize; patterns.len()];
    let mut results = Vec::with_capacity(total);

    for iter in 0..total {
        if iter > 0 {
            for pos in (0..patterns.len()).rev() {
                indices[pos] += 1;
                if indices[pos] < patterns[pos].len() {
                    break;
                }
                indices[pos] = 0;
            }
        }

        let mut url = String::new();
        let mut values = Vec::new();
        for (p, &idx) in patterns.iter().zip(indices.iter()) {
            let val = p.value_at(idx);
            url.push_str(&val);
            if let Some(gi) = p.glob_index() {
                values.push((p.name().map(str::to_string), gi, val));
            }
        }
        results.push(ExpandedUrl { url, values });
    }

    Ok(results)
}

fn is_ipv6_literal(slice: &str) -> Option<usize> {
    let end = slice.find(']')?;
    let inner = &slice[1..end];
    if inner.contains('-') {
        return None;
    }
    let addr_part = inner.split('%').next().unwrap_or(inner);
    if addr_part.parse::<Ipv6Addr>().is_ok() {
        Some(end + 1)
    } else {
        None
    }
}

fn parse_glob_name(rest: &str, existing: &[Pattern]) -> Result<(Option<String>, usize)> {
    if !rest.starts_with('<') {
        return Ok((None, 0));
    }
    let Some(end) = rest[1..].find('>') else {
        return Ok((None, 0));
    };
    if end == 0 || end > 64 {
        return Ok((None, 0));
    }
    let name = &rest[1..1 + end];
    if existing.iter().any(|p| p.name() == Some(name)) {
        return Err(RcurlError::new(
            CurlCode::UrlMalformat,
            format!("Duplicate glob name '{name}'"),
        ));
    }
    Ok((Some(name.to_string()), end + 2))
}

fn parse_patterns(input: &str) -> Result<Vec<Pattern>> {
    let mut patterns = Vec::new();
    let mut literal = String::new();
    let mut glob_index = 0usize;
    let bytes = input.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        match bytes[i] {
            b'\\' if i + 1 < bytes.len()
                && matches!(bytes[i + 1], b'{' | b'[' | b'}' | b']') =>
            {
                literal.push(bytes[i + 1] as char);
                i += 2;
            }
            b'[' => {
                if let Some(skip) = is_ipv6_literal(&input[i..]) {
                    literal.push_str(&input[i..i + skip]);
                    i += skip;
                    continue;
                }
                if i + 1 < bytes.len() && bytes[i + 1] == b']' {
                    literal.push_str("[]");
                    i += 2;
                    continue;
                }
                if !literal.is_empty() {
                    patterns.push(Pattern::Literal(std::mem::take(&mut literal)));
                }
                i += 1;
                let (name, adv) = parse_glob_name(&input[i..], &patterns)?;
                i += adv;
                let (pat, consumed) = parse_range(&input[i..], name, glob_index)?;
                i += consumed;
                glob_index += 1;
                patterns.push(pat);
            }
            b'{' => {
                if !literal.is_empty() {
                    patterns.push(Pattern::Literal(std::mem::take(&mut literal)));
                }
                i += 1;
                let (name, adv) = parse_glob_name(&input[i..], &patterns)?;
                i += adv;
                let (pat, consumed) = parse_set(&input[i..], name, glob_index)?;
                i += consumed;
                glob_index += 1;
                patterns.push(pat);
            }
            b'}' | b']' => {
                return Err(RcurlError::new(
                    CurlCode::UrlMalformat,
                    format!("unmatched close brace/bracket at position {}", i + 1),
                ));
            }
            _ => {
                let ch = input[i..].chars().next().unwrap();
                literal.push(ch);
                i += ch.len_utf8();
            }
        }
    }

    if !literal.is_empty() {
        patterns.push(Pattern::Literal(literal));
    }
    Ok(patterns)
}

fn parse_set(rest: &str, name: Option<String>, glob_index: usize) -> Result<(Pattern, usize)> {
    let mut items = Vec::new();
    let mut cur = String::new();
    let bytes = rest.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        match bytes[i] {
            b'\\' if i + 1 < bytes.len() => {
                let ch = rest[i + 1..].chars().next().unwrap();
                cur.push(ch);
                i += 1 + ch.len_utf8();
            }
            b'{' | b'[' => {
                return Err(RcurlError::new(CurlCode::UrlMalformat, "nested brace in glob"));
            }
            b']' => {
                return Err(RcurlError::new(
                    CurlCode::UrlMalformat,
                    "unexpected close bracket in set glob",
                ));
            }
            b',' => {
                items.push(std::mem::take(&mut cur));
                i += 1;
            }
            b'}' => {
                if items.is_empty() && cur.is_empty() {
                    return Err(RcurlError::new(
                        CurlCode::UrlMalformat,
                        "empty string within braces",
                    ));
                }
                items.push(cur);
                return Ok((
                    Pattern::Set {
                        name,
                        glob_index,
                        items,
                    },
                    i + 1,
                ));
            }
            _ => {
                let ch = rest[i..].chars().next().unwrap();
                cur.push(ch);
                i += ch.len_utf8();
            }
        }
    }

    Err(RcurlError::new(CurlCode::UrlMalformat, "unmatched brace in glob"))
}

fn parse_range(rest: &str, name: Option<String>, glob_index: usize) -> Result<(Pattern, usize)> {
    let Some(end) = rest.find(']') else {
        return Err(RcurlError::new(CurlCode::UrlMalformat, "unmatched bracket in range glob"));
    };
    let body = &rest[..end];
    let consumed = end + 1;

    let (range_part, step_part) = match body.split_once(':') {
        Some((r, s)) => (r, Some(s)),
        None => (body, None),
    };
    let Some((start_str, stop_str)) = range_part.split_once('-') else {
        return Err(RcurlError::new(CurlCode::UrlMalformat, "bad range specification"));
    };

    if start_str.len() == 1
        && stop_str.len() == 1
        && start_str.as_bytes()[0].is_ascii_alphabetic()
        && stop_str.as_bytes()[0].is_ascii_alphabetic()
    {
        let start = start_str.as_bytes()[0];
        let stop = stop_str.as_bytes()[0];
        if start.is_ascii_lowercase() != stop.is_ascii_lowercase() {
            return Err(RcurlError::new(CurlCode::UrlMalformat, "bad character range"));
        }
        let step_u: u16 = match step_part {
            Some(s) => s
                .parse()
                .map_err(|_| RcurlError::new(CurlCode::UrlMalformat, "bad range step"))?,
            None => 1,
        };
        let diff = (stop as i16 - start as i16).unsigned_abs();
        if step_u == 0 || (start == stop && step_u != 1) || (start != stop && step_u > diff) {
            return Err(RcurlError::new(CurlCode::UrlMalformat, "bad character range"));
        }
        let step = if start <= stop {
            step_u as i16
        } else {
            -(step_u as i16)
        };
        return Ok((
            Pattern::AlphaRange {
                name,
                glob_index,
                start,
                stop,
                step,
            },
            consumed,
        ));
    }

    if !start_str.is_empty()
        && !stop_str.is_empty()
        && start_str.bytes().all(|b| b.is_ascii_digit())
        && stop_str.bytes().all(|b| b.is_ascii_digit())
    {
        let pad = if start_str.starts_with('0') && start_str.len() > 1 {
            start_str.len()
        } else if stop_str.starts_with('0') && stop_str.len() > 1 {
            stop_str.len()
        } else {
            0
        };
        let start: i64 = start_str
            .parse()
            .map_err(|_| RcurlError::new(CurlCode::UrlMalformat, "bad range number"))?;
        let stop: i64 = stop_str
            .parse()
            .map_err(|_| RcurlError::new(CurlCode::UrlMalformat, "bad range number"))?;
        let step_u: i64 = match step_part {
            Some(s) => s
                .parse()
                .map_err(|_| RcurlError::new(CurlCode::UrlMalformat, "bad range step"))?,
            None => 1,
        };
        let diff = (stop as i128 - start as i128).unsigned_abs();
        if step_u <= 0
            || (start == stop && step_u != 1)
            || (start != stop && (step_u as u128) > diff)
        {
            return Err(RcurlError::new(CurlCode::UrlMalformat, "bad numeric range"));
        }
        let step = if start <= stop { step_u } else { -step_u };
        return Ok((
            Pattern::NumRange {
                name,
                glob_index,
                start,
                stop,
                step,
                pad,
            },
            consumed,
        ));
    }

    Err(RcurlError::new(CurlCode::UrlMalformat, "bad range specification"))
}
