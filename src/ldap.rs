use crate::auth::{Credentials, lookup_netrc, parse_userpwd};
use crate::error::{CurlCode, RcurlError, Result};
use crate::net::{BoxedStream, connect_for_url, wrap_tls_stream};
use crate::simple_protos::SimpleProtoResponse;
use crate::trace::Tracer;
use crate::types::{FtpSslLevel, HeaderItem, OperationConfig, TransferStats};
use base64::Engine;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use url::Url;

#[derive(Debug, Clone)]
enum LdapFilter {
    And(Vec<LdapFilter>),
    Or(Vec<LdapFilter>),
    Not(Box<LdapFilter>),
    Equality(String, String),
    Present(String),
    Approx(String, String),
    GreaterOrEqual(String, String),
    LessOrEqual(String, String),
    Substring(String, Option<String>, Vec<String>, Option<String>),
}

struct LdapUrlQuery {
    base_dn: String,
    attrs: Vec<String>,
    scope: i64,
    filter_str: String,
}

fn parse_ldap_url(url: &Url) -> LdapUrlQuery {
    let base_dn = percent_encoding::percent_decode_str(url.path().trim_start_matches('/'))
        .decode_utf8_lossy()
        .to_string();

    let raw_query = url.query().unwrap_or("");
    let mut parts = raw_query.splitn(5, '?');
    let attrs_raw = parts.next().unwrap_or("");
    let scope_raw = parts.next().unwrap_or("");
    let filter_raw = parts.next().unwrap_or("");
    let _extensions_raw = parts.next().unwrap_or("");

    let attrs: Vec<String> = attrs_raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            percent_encoding::percent_decode_str(s)
                .decode_utf8_lossy()
                .to_string()
        })
        .collect();

    let scope = match scope_raw.trim().to_ascii_lowercase().as_str() {
        "" | "base" => 0,
        "one" => 1,
        "sub" => 2,
        _ => 0,
    };

    let filter_str = if filter_raw.trim().is_empty() {
        "(objectClass=*)".to_string()
    } else {
        percent_encoding::percent_decode_str(filter_raw)
            .decode_utf8_lossy()
            .to_string()
    };

    LdapUrlQuery {
        base_dn,
        attrs,
        scope,
        filter_str,
    }
}

fn ber_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else {
        let mut bytes = Vec::new();
        let mut n = len;
        while n > 0 {
            bytes.push((n & 0xff) as u8);
            n >>= 8;
        }
        bytes.reverse();
        let mut out = vec![0x80 | (bytes.len() as u8)];
        out.extend_from_slice(&bytes);
        out
    }
}

fn ber_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + val.len());
    out.push(tag);
    out.extend_from_slice(&ber_len(val.len()));
    out.extend_from_slice(val);
    out
}

fn ber_int_tagged(tag: u8, val: i64) -> Vec<u8> {
    let be = val.to_be_bytes();
    let mut start = 0;
    while start + 1 < be.len() {
        if (val >= 0 && be[start] == 0 && (be[start + 1] & 0x80) == 0)
            || (val < 0 && be[start] == 0xff && (be[start + 1] & 0x80) != 0)
        {
            start += 1;
        } else {
            break;
        }
    }
    ber_tlv(tag, &be[start..])
}

fn ber_int(val: i64) -> Vec<u8> {
    ber_int_tagged(0x02, val)
}

fn ber_enum(val: i64) -> Vec<u8> {
    ber_int_tagged(0x0a, val)
}

fn ber_bool(val: bool) -> Vec<u8> {
    ber_tlv(0x01, &[if val { 0xff } else { 0x00 }])
}

fn ber_octet(val: &[u8]) -> Vec<u8> {
    ber_tlv(0x04, val)
}

fn parse_ldap_filter(input: &str) -> Result<LdapFilter> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(LdapFilter::Present("objectClass".to_string()));
    }
    let inner = if trimmed.starts_with('(') && trimmed.ends_with(')') {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    if let Some(rest) = inner.strip_prefix('&') {
        let kids = split_filter_group(rest)?;
        return Ok(LdapFilter::And(kids));
    }
    if let Some(rest) = inner.strip_prefix('|') {
        let kids = split_filter_group(rest)?;
        return Ok(LdapFilter::Or(kids));
    }
    if let Some(rest) = inner.strip_prefix('!') {
        let sub = parse_ldap_filter(rest)?;
        return Ok(LdapFilter::Not(Box::new(sub)));
    }
    if let Some((a, v)) = inner.split_once(">=") {
        return Ok(LdapFilter::GreaterOrEqual(a.trim().to_string(), v.to_string()));
    }
    if let Some((a, v)) = inner.split_once("<=") {
        return Ok(LdapFilter::LessOrEqual(a.trim().to_string(), v.to_string()));
    }
    if let Some((a, v)) = inner.split_once("~=") {
        return Ok(LdapFilter::Approx(a.trim().to_string(), v.to_string()));
    }
    if let Some((a, v)) = inner.split_once('=') {
        let attr = a.trim().to_string();
        if v == "*" {
            return Ok(LdapFilter::Present(attr));
        }
        if v.contains('*') {
            let segs: Vec<&str> = v.split('*').collect();
            let initial = (!segs[0].is_empty()).then(|| segs[0].to_string());
            let final_part = segs.last().and_then(|s| (!s.is_empty()).then(|| s.to_string()));
            let any: Vec<String> = if segs.len() > 2 {
                segs[1..segs.len() - 1]
                    .iter()
                    .filter(|s| !s.is_empty())
                    .map(|s| (*s).to_string())
                    .collect()
            } else {
                Vec::new()
            };
            return Ok(LdapFilter::Substring(attr, initial, any, final_part));
        }
        return Ok(LdapFilter::Equality(attr, v.to_string()));
    }
    Err(RcurlError::new(
        CurlCode::UrlMalformat,
        format!("Invalid LDAP filter '{input}'"),
    ))
}

fn split_filter_group(s: &str) -> Result<Vec<LdapFilter>> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] != b'(' {
            return Err(RcurlError::new(
                CurlCode::UrlMalformat,
                format!("Expected '(' in composite LDAP filter '{s}'"),
            ));
        }
        let start = i;
        let mut depth = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'(' {
                depth += 1;
            } else if bytes[i] == b')' {
                depth -= 1;
                if depth == 0 {
                    i += 1;
                    break;
                }
            }
            i += 1;
        }
        if depth != 0 {
            return Err(RcurlError::new(
                CurlCode::UrlMalformat,
                format!("Unbalanced parentheses in LDAP filter '{s}'"),
            ));
        }
        out.push(parse_ldap_filter(&s[start..i])?);
    }
    Ok(out)
}

fn encode_filter(f: &LdapFilter) -> Vec<u8> {
    match f {
        LdapFilter::And(items) => {
            let mut body = Vec::new();
            for it in items {
                body.extend_from_slice(&encode_filter(it));
            }
            ber_tlv(0xa0, &body)
        }
        LdapFilter::Or(items) => {
            let mut body = Vec::new();
            for it in items {
                body.extend_from_slice(&encode_filter(it));
            }
            ber_tlv(0xa1, &body)
        }
        LdapFilter::Not(sub) => ber_tlv(0xa2, &encode_filter(sub)),
        LdapFilter::Equality(a, v) => {
            let mut body = ber_octet(a.as_bytes());
            body.extend_from_slice(&ber_octet(v.as_bytes()));
            ber_tlv(0xa3, &body)
        }
        LdapFilter::Substring(a, init, any, fin) => {
            let mut subs = Vec::new();
            if let Some(s) = init {
                subs.extend_from_slice(&ber_tlv(0x80, s.as_bytes()));
            }
            for s in any {
                subs.extend_from_slice(&ber_tlv(0x81, s.as_bytes()));
            }
            if let Some(s) = fin {
                subs.extend_from_slice(&ber_tlv(0x82, s.as_bytes()));
            }
            let mut body = ber_octet(a.as_bytes());
            body.extend_from_slice(&ber_tlv(0x30, &subs));
            ber_tlv(0xa4, &body)
        }
        LdapFilter::GreaterOrEqual(a, v) => {
            let mut body = ber_octet(a.as_bytes());
            body.extend_from_slice(&ber_octet(v.as_bytes()));
            ber_tlv(0xa5, &body)
        }
        LdapFilter::LessOrEqual(a, v) => {
            let mut body = ber_octet(a.as_bytes());
            body.extend_from_slice(&ber_octet(v.as_bytes()));
            ber_tlv(0xa6, &body)
        }
        LdapFilter::Present(a) => ber_tlv(0x87, a.as_bytes()),
        LdapFilter::Approx(a, v) => {
            let mut body = ber_octet(a.as_bytes());
            body.extend_from_slice(&ber_octet(v.as_bytes()));
            ber_tlv(0xa8, &body)
        }
    }
}

fn encode_ldap_message(msg_id: i64, protocol_op: &[u8]) -> Vec<u8> {
    let mut inner = ber_int(msg_id);
    inner.extend_from_slice(protocol_op);
    ber_tlv(0x30, &inner)
}

#[derive(Debug)]
struct BerNode<'a> {
    tag: u8,
    val: &'a [u8],
}

fn parse_ber_node(data: &[u8]) -> Option<(BerNode<'_>, &[u8])> {
    if data.len() < 2 {
        return None;
    }
    let tag = data[0];
    let (len, hdr_len) = if (data[1] & 0x80) == 0 {
        (data[1] as usize, 2)
    } else {
        let count = (data[1] & 0x7f) as usize;
        if count == 0 || data.len() < 2 + count {
            return None;
        }
        let mut l = 0usize;
        for &b in &data[2..2 + count] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + count)
    };
    if data.len() < hdr_len + len {
        return None;
    }
    Some((
        BerNode {
            tag,
            val: &data[hdr_len..hdr_len + len],
        },
        &data[hdr_len + len..],
    ))
}

fn parse_ber_children(mut data: &[u8]) -> Vec<BerNode<'_>> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let Some((node, rest)) = parse_ber_node(data) else {
            break;
        };
        out.push(node);
        data = rest;
    }
    out
}

fn decode_ber_int(bytes: &[u8]) -> i64 {
    if bytes.is_empty() {
        return 0;
    }
    let mut val: i64 = if (bytes[0] & 0x80) != 0 { -1 } else { 0 };
    for &b in bytes {
        val = (val << 8) | (b as i64);
    }
    val
}

async fn read_ldap_packet(stream: &mut BoxedStream) -> Result<Vec<u8>> {
    let mut head = [0u8; 2];
    stream
        .read_exact(&mut head)
        .await
        .map_err(|e| RcurlError::new(CurlCode::RecvError, format!("LDAP read header failed: {e}")))?;
    let mut hdr = head.to_vec();
    let len = if (head[1] & 0x80) == 0 {
        head[1] as usize
    } else {
        let count = (head[1] & 0x7f) as usize;
        if count == 0 || count > 4 {
            return Err(RcurlError::new(
                CurlCode::WeirdServerReply,
                "Invalid LDAP BER indefinite or huge length",
            ));
        }
        let mut lb = vec![0u8; count];
        stream
            .read_exact(&mut lb)
            .await
            .map_err(|e| RcurlError::new(CurlCode::RecvError, format!("LDAP read length failed: {e}")))?;
        let mut l = 0usize;
        for &b in &lb {
            l = (l << 8) | (b as usize);
        }
        hdr.extend_from_slice(&lb);
        l
    };
    if len > 16 * 1024 * 1024 {
        return Err(RcurlError::new(CurlCode::TooLarge, "LDAP message exceeds 16 MiB"));
    }
    let mut payload = vec![0u8; len];
    stream
        .read_exact(&mut payload)
        .await
        .map_err(|e| RcurlError::new(CurlCode::RecvError, format!("LDAP read payload failed: {e}")))?;
    hdr.extend_from_slice(&payload);
    Ok(hdr)
}

fn ldif_needs_base64(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    if matches!(bytes[0], b':' | b'<' | b' ' | b'\t')
        || matches!(bytes[bytes.len() - 1], b' ' | b'\t')
    {
        return true;
    }
    bytes.iter().any(|&b| !(0x20..=0x7e).contains(&b))
}

fn resolve_ldap_creds(url: &Url, cfg: &OperationConfig) -> Result<Option<Credentials>> {
    if !url.username().is_empty() {
        return Ok(Some(Credentials {
            username: percent_encoding::percent_decode_str(url.username())
                .decode_utf8_lossy()
                .to_string(),
            password: url
                .password()
                .map(|p| {
                    percent_encoding::percent_decode_str(p)
                        .decode_utf8_lossy()
                        .to_string()
                })
                .unwrap_or_default(),
        }));
    }
    if let Some(up) = &cfg.userpwd {
        return Ok(Some(parse_userpwd(up)));
    }
    if (cfg.netrc || cfg.netrc_optional)
        && let Some(host) = url.host_str()
    {
        return lookup_netrc(cfg.netrc_file.as_deref(), host);
    }
    Ok(None)
}

/// Executes `ldap://` and `ldaps://` queries (RFC 4511/4516).
pub async fn execute_ldap(
    url: &Url,
    cfg: &OperationConfig,
    tracer: &Tracer,
    stats: &mut TransferStats,
) -> Result<SimpleProtoResponse> {
    let start = Instant::now();
    let is_tls = url.scheme().eq_ignore_ascii_case("ldaps");
    stats.scheme = if is_tls { "LDAPS" } else { "LDAP" }.to_string();
    stats.effective_url = url.to_string();
    stats.method = "SEARCH".to_string();

    let mut conn = connect_for_url(
        url,
        cfg,
        Vec::new(),
        true,
        tracer,
        stats.xfer_id,
        stats.conn_id,
    )
    .await?;
    stats.remote_ip = Some(conn.remote_ip);
    stats.remote_port = Some(conn.remote_port);
    stats.local_ip = Some(conn.local_ip);
    stats.local_port = Some(conn.local_port);
    stats.proxy_used = conn.proxy_used;
    stats.http_connect = conn.http_connect_code;
    stats.num_connects += 1;
    stats.time_namelookup = conn.time_namelookup;
    stats.time_connect = conn.time_connect;
    stats.time_appconnect = conn.time_appconnect;
    if let Ok(g) = conn.tls_capture.lock() {
        stats.ssl_verify_result = g.verify_result;
        stats.certs = g.certs.clone();
    }

    let mut msg_id = 1i64;
    if !is_tls && cfg.ftp_ssl_level != FtpSslLevel::None {
        // RFC 4511/4513 StartTLS ExtendedRequest (OID 1.3.6.1.4.1.1466.20037)
        let ext_body = ber_tlv(0x80, b"1.3.6.1.4.1.1466.20037");
        let ext_req = encode_ldap_message(msg_id, &ber_tlv(0x77, &ext_body));
        msg_id += 1;
        tracer.info(stats.xfer_id, stats.conn_id, "LDAP sending StartTLS");
        conn.stream
            .write_all(&ext_req)
            .await
            .map_err(|e| RcurlError::new(CurlCode::SendError, format!("LDAP StartTLS write failed: {e}")))?;
        let ext_pkt = read_ldap_packet(&mut conn.stream).await?;
        let ext_ok = parse_ber_node(&ext_pkt)
            .and_then(|(root, _)| parse_ber_children(root.val).into_iter().nth(1))
            .filter(|op| op.tag == 0x78)
            .and_then(|op| parse_ber_children(op.val).into_iter().next())
            .map(|res| decode_ber_int(res.val) == 0)
            .unwrap_or(false);
        if ext_ok {
            let tls_host = url.host_str().unwrap_or("").trim_matches(['[', ']']);
            let (tls_stream, _) = wrap_tls_stream(
                conn.stream,
                tls_host,
                &cfg.tls,
                Vec::new(),
                conn.tls_capture.clone(),
                cfg.connect_timeout,
            )
            .await?;
            conn.stream = tls_stream;
            stats.time_appconnect = start.elapsed();
            if let Ok(g) = conn.tls_capture.lock() {
                stats.ssl_verify_result = g.verify_result;
                stats.certs = g.certs.clone();
            }
        } else if cfg.ftp_ssl_level != FtpSslLevel::Try {
            return Err(RcurlError::new(
                CurlCode::UseSslFailed,
                "LDAP server rejected StartTLS request",
            ));
        }
    }

    let creds = resolve_ldap_creds(url, cfg)?;
    let has_explicit_creds = creds.is_some();
    let (bind_dn, bind_pw) = match creds {
        Some(c) => (c.username, c.password),
        None => (String::new(), String::new()),
    };

    // 1. BindRequest
    let bind_msg_id = msg_id;
    msg_id += 1;
    let mut bind_body = ber_int(3); // LDAP v3
    bind_body.extend_from_slice(&ber_octet(bind_dn.as_bytes()));
    bind_body.extend_from_slice(&ber_tlv(0x80, bind_pw.as_bytes())); // simple auth
    let bind_msg = encode_ldap_message(bind_msg_id, &ber_tlv(0x60, &bind_body));
    tracer.info(
        stats.xfer_id,
        stats.conn_id,
        &format!("LDAP bind as '{}'", if bind_dn.is_empty() { "<anonymous>" } else { &bind_dn }),
    );
    conn.stream
        .write_all(&bind_msg)
        .await
        .map_err(|e| RcurlError::new(CurlCode::SendError, format!("LDAP bind write failed: {e}")))?;

    let bind_pkt = read_ldap_packet(&mut conn.stream).await?;
    let (root, _) = parse_ber_node(&bind_pkt)
        .ok_or_else(|| RcurlError::new(CurlCode::WeirdServerReply, "Invalid LDAP BindResponse BER"))?;
    let top_children = parse_ber_children(root.val);
    let bind_op = top_children
        .get(1)
        .filter(|n| n.tag == 0x61)
        .ok_or_else(|| RcurlError::new(CurlCode::WeirdServerReply, "Expected LDAP BindResponse (0x61)"))?;
    let bind_fields = parse_ber_children(bind_op.val);
    let bind_code = bind_fields.first().map(|n| decode_ber_int(n.val)).unwrap_or(-1);
    if bind_code != 0 {
        let diag = bind_fields
            .get(2)
            .map(|n| String::from_utf8_lossy(n.val).to_string())
            .unwrap_or_default();
        let err_code = if has_explicit_creds && bind_code == 49 {
            CurlCode::LoginDenied
        } else {
            CurlCode::LdapCannotBind
        };
        return Err(RcurlError::new(
            err_code,
            format!("LDAP bind failed (code {bind_code}): {diag}"),
        ));
    }

    // 2. SearchRequest
    let search_msg_id = msg_id;
    msg_id += 1;
    let query = parse_ldap_url(url);
    let parsed_filter = parse_ldap_filter(&query.filter_str)?;
    let mut attr_seq_body = Vec::new();
    for a in &query.attrs {
        attr_seq_body.extend_from_slice(&ber_octet(a.as_bytes()));
    }
    let mut search_body = Vec::new();
    search_body.extend_from_slice(&ber_octet(query.base_dn.as_bytes()));
    search_body.extend_from_slice(&ber_enum(query.scope));
    search_body.extend_from_slice(&ber_enum(0)); // neverDerefAliases
    search_body.extend_from_slice(&ber_int(0)); // sizeLimit
    search_body.extend_from_slice(&ber_int(0)); // timeLimit
    search_body.extend_from_slice(&ber_bool(false)); // typesOnly
    search_body.extend_from_slice(&encode_filter(&parsed_filter));
    search_body.extend_from_slice(&ber_tlv(0x30, &attr_seq_body));

    let search_msg = encode_ldap_message(search_msg_id, &ber_tlv(0x63, &search_body));
    conn.stream
        .write_all(&search_msg)
        .await
        .map_err(|e| RcurlError::new(CurlCode::SendError, format!("LDAP search write failed: {e}")))?;

    let mut out = Vec::new();
    let headers = Vec::<HeaderItem>::new();
    loop {
        let pkt = read_ldap_packet(&mut conn.stream).await?;
        let (msg_node, _) = parse_ber_node(&pkt).ok_or_else(|| {
            RcurlError::new(CurlCode::WeirdServerReply, "Malformed LDAP SearchResponse BER")
        })?;
        let fields = parse_ber_children(msg_node.val);
        let Some(op) = fields.get(1) else {
            break;
        };
        match op.tag {
            0x64 => {
                // SearchResultEntry: objectName OCTET STRING, attributes PartialAttributeList SEQUENCE
                let entry_fields = parse_ber_children(op.val);
                if let Some(dn_node) = entry_fields.first() {
                    if ldif_needs_base64(dn_node.val) {
                        let b64 = base64::engine::general_purpose::STANDARD.encode(dn_node.val);
                        out.extend_from_slice(format!("DN:: {b64}\n").as_bytes());
                    } else {
                        let dn = String::from_utf8_lossy(dn_node.val);
                        out.extend_from_slice(format!("DN: {dn}\n").as_bytes());
                    }
                }
                if let Some(attrs_seq) = entry_fields.get(1) {
                    for pattr in parse_ber_children(attrs_seq.val) {
                        let pa = parse_ber_children(pattr.val);
                        let name_bytes = pa.first().map(|n| n.val).unwrap_or(&[]);
                        if ldif_needs_base64(name_bytes) {
                            return Err(RcurlError::new(
                                CurlCode::WeirdServerReply,
                                "LDAP attribute type contains illegal bytes",
                            ));
                        }
                        let name = String::from_utf8_lossy(name_bytes);
                        let is_binary = name.len() > 7
                            && name[name.len() - 7..].eq_ignore_ascii_case(";binary");
                        if let Some(vals_set) = pa.get(1) {
                            for val in parse_ber_children(vals_set.val) {
                                if is_binary || ldif_needs_base64(val.val) {
                                    let b64 =
                                        base64::engine::general_purpose::STANDARD.encode(val.val);
                                    out.extend_from_slice(
                                        format!("\t{name}:: {b64}\n").as_bytes(),
                                    );
                                } else {
                                    let v_str = String::from_utf8_lossy(val.val);
                                    out.extend_from_slice(
                                        format!("\t{name}: {v_str}\n").as_bytes(),
                                    );
                                }
                            }
                        }
                    }
                }
                out.push(b'\n');
            }
            0x65 => {
                // SearchResultDone
                let res_fields = parse_ber_children(op.val);
                let code = res_fields.first().map(|n| decode_ber_int(n.val)).unwrap_or(-1);
                if code != 0 {
                    let diag = res_fields
                        .get(2)
                        .map(|n| String::from_utf8_lossy(n.val).to_string())
                        .unwrap_or_default();
                    let curl_err = if code == 32 {
                        CurlCode::RemoteFileNotFound
                    } else if code == 49 || code == 50 {
                        CurlCode::RemoteAccessDenied
                    } else {
                        CurlCode::LdapSearchFailed
                    };
                    return Err(RcurlError::new(
                        curl_err,
                        format!("LDAP search failed (code {code}): {diag}"),
                    ));
                }
                break;
            }
            0x73 => {
                // SearchResultReference: continue reading until SearchResultDone
            }
            other => {
                return Err(RcurlError::new(
                    CurlCode::WeirdServerReply,
                    format!("Unexpected LDAP op tag 0x{other:02x}"),
                ));
            }
        }
    }

    // Best-effort UnbindRequest (APPLICATION 2, NULL)
    let unbind = encode_ldap_message(msg_id, &[0x42, 0x00]);
    let _ = conn.stream.write_all(&unbind).await;

    stats.http_code = 200;
    stats.size_download = out.len() as u64;
    stats.size_delivered = out.len() as u64;
    stats.time_total = start.elapsed();

    Ok(SimpleProtoResponse {
        status_code: 200,
        headers,
        raw_headers: String::new(),
        body: out,
    })
}
