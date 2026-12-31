use crate::altsvc::AltSvcCache;
use crate::auth::{
    Credentials, DigestChallenge, basic_auth_header, lookup_netrc, parse_userpwd,
    pick_auth_from_challenges, sign_aws_sigv4,
};
use crate::cookie::{CookieJar, format_http_date, now_unix, parse_http_date};
use crate::error::{CurlCode, RcurlError, Result};
use crate::gssapi::generate_spnego_token;
use crate::hsts::HstsCache;
use crate::http3::{Http3Conn, connect_http3, send_http3_with_sink};
use crate::http_pool::{
    HttpConnPool, PooledH1Conn, PooledH2Conn, ResponseSink, StreamBodyConsumer, UploadSource,
    build_pool_key,
};
use crate::httpsig::build_httpsig_headers;
use crate::mime::build_multipart_body;
use crate::net::{BoxedStream, ConnectedStream, connect_for_url, effective_proxy_for_url};
use crate::ntlm::{build_ntlm_type1, build_ntlm_type3};
use crate::progress::ProgressReporter;
use crate::tls::TlsCapture;
use crate::trace::Tracer;
use crate::types::{
    AuthPreference, DataPart, DataPartKind, FailMode, HeaderItem, HttpVersionPref, OperationConfig,
    ProxyConfig, ProxyKind, ResumeOffset, TimeCondKind, TransferStats,
};
use crate::util::{SpeedMonitor, write_file_with_parents};
use bytes::Bytes;
use http::Method;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use url::Url;

pub struct HttpResponse {
    pub status_code: u16,
    pub status_line: String,
    pub headers: Vec<HeaderItem>,
    pub raw_headers: String,
    pub body: Vec<u8>,
    pub last_modified_secs: Option<i64>,
}

pub struct TransferOutcome {
    pub stats: TransferStats,
    pub body: Vec<u8>,
    pub raw_headers: String,
    pub last_modified_secs: Option<i64>,
    pub headers: Vec<HeaderItem>,
}

const STREAM_UPLOAD_THRESHOLD: u64 = 1024 * 1024;

#[derive(Debug, Clone)]
pub enum BodyPayload {
    Bytes(Vec<u8>),
    File { path: PathBuf, len: u64 },
    Callback { known_len: Option<u64> },
}

impl BodyPayload {
    pub fn known_len(&self) -> Option<u64> {
        match self {
            Self::Bytes(b) => Some(b.len() as u64),
            Self::File { len, .. } => Some(*len),
            Self::Callback { known_len } => *known_len,
        }
    }

    pub fn len(&self) -> u64 {
        self.known_len().unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        match self {
            Self::Bytes(b) => b.is_empty(),
            Self::File { len, .. } => *len == 0,
            Self::Callback { known_len: Some(0) } => true,
            Self::Callback { .. } => false,
        }
    }

    fn as_bytes_or_empty(&self) -> &[u8] {
        match self {
            Self::Bytes(b) => b,
            Self::File { .. } | Self::Callback { .. } => &[],
        }
    }

    fn clear(&mut self) {
        *self = Self::Bytes(Vec::new());
    }

    fn materialize(&mut self) -> Result<&[u8]> {
        if let Self::File { path, .. } = self {
            let bytes = fs::read(&*path).map_err(|e| {
                RcurlError::new(
                    CurlCode::ReadError,
                    format!("failed reading upload file {}: {e}", path.display()),
                )
            })?;
            *self = Self::Bytes(bytes);
        }
        Ok(self.as_bytes_or_empty())
    }
}

#[derive(Debug, Clone)]
struct PreparedBody {
    payload: BodyPayload,
    default_content_type: Option<String>,
    has_explicit_body: bool,
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_http_with_retries(
    initial_url: &str,
    upload_file_override: Option<&Path>,
    cfg: &OperationConfig,
    cookies: &mut CookieJar,
    hsts: &mut HstsCache,
    altsvc: &mut AltSvcCache,
    tracer: &Tracer,
    progress: &mut ProgressReporter,
    xfer_id: u64,
    conn_id: u64,
    urlnum: usize,
) -> Result<TransferOutcome> {
    let upload = match upload_file_override {
        Some(p) => UploadSource::File(p),
        None => UploadSource::None,
    };
    execute_http_with_options(
        initial_url,
        upload,
        None,
        None,
        cfg,
        cookies,
        hsts,
        altsvc,
        tracer,
        progress,
        xfer_id,
        conn_id,
        urlnum,
    )
    .await
}

fn is_retryable_http_status(code: u16, cfg: &OperationConfig) -> bool {
    matches!(code, 408 | 429 | 500 | 502 | 503 | 504) || (cfg.retry_all_errors && code >= 400)
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_http_with_options<'obj>(
    initial_url: &str,
    upload: UploadSource<'_>,
    mut sink: Option<&mut (dyn ResponseSink + 'obj)>,
    pool: Option<&HttpConnPool>,
    cfg: &OperationConfig,
    cookies: &mut CookieJar,
    hsts: &mut HstsCache,
    altsvc: &mut AltSvcCache,
    tracer: &Tracer,
    progress: &mut ProgressReporter,
    xfer_id: u64,
    conn_id: u64,
    urlnum: usize,
) -> Result<TransferOutcome> {
    let local_pool;
    let pool = match pool {
        Some(p) => p,
        None => {
            local_pool = HttpConnPool::new();
            &local_pool
        }
    };
    let retry_start = Instant::now();
    let mut attempts = 0u32;

    loop {
        let can_retry_status = attempts < cfg.retry
            && cfg
                .retry_max_time
                .is_none_or(|max_t| retry_start.elapsed() < max_t);

        let res = execute_http_once(
            initial_url,
            upload,
            sink.as_deref_mut(),
            pool,
            can_retry_status,
            cfg,
            cookies,
            hsts,
            altsvc,
            tracer,
            progress,
            xfer_id,
            conn_id,
            urlnum,
            attempts,
        )
        .await;

        match res {
            Ok(outcome) => {
                let code = outcome.stats.http_code;
                let transient_status = is_retryable_http_status(code, cfg);
                if transient_status && attempts < cfg.retry {
                    let mut wait = retry_sleep_duration(cfg, attempts, &outcome.headers);
                    if let Some(max_t) = cfg.retry_max_time {
                        let rem = max_t.saturating_sub(retry_start.elapsed());
                        if rem.is_zero() {
                            return finalize_http_outcome(outcome, cfg);
                        }
                        wait = wait.min(rem);
                    }
                    tracer.info(
                        xfer_id,
                        conn_id,
                        &format!(
                            "Transient HTTP problem ({code}), retrying in {:.3}s ({}/{})",
                            wait.as_secs_f64(),
                            attempts + 1,
                            cfg.retry
                        ),
                    );
                    tokio::time::sleep(wait).await;
                    attempts += 1;
                    continue;
                }
                return finalize_http_outcome(outcome, cfg);
            }
            Err(err) => {
                let transient_err = err.code.is_transient()
                    || (cfg.retry_connrefused && err.code == CurlCode::CouldntConnect)
                    || (cfg.retry_all_errors && err.code != CurlCode::AbortedByCallback);
                if transient_err && attempts < cfg.retry {
                    let mut wait = retry_sleep_duration(cfg, attempts, &[]);
                    if let Some(max_t) = cfg.retry_max_time {
                        let rem = max_t.saturating_sub(retry_start.elapsed());
                        if rem.is_zero() {
                            return Err(err);
                        }
                        wait = wait.min(rem);
                    }
                    tracer.info(
                        xfer_id,
                        conn_id,
                        &format!(
                            "Transient error ({}), retrying in {:.3}s ({}/{})",
                            err.message,
                            wait.as_secs_f64(),
                            attempts + 1,
                            cfg.retry
                        ),
                    );
                    tokio::time::sleep(wait).await;
                    attempts += 1;
                    continue;
                }
                return Err(err);
            }
        }
    }
}

fn finalize_http_outcome(outcome: TransferOutcome, cfg: &OperationConfig) -> Result<TransferOutcome> {
    let code = outcome.stats.http_code;
    if code >= 400 {
        match cfg.fail_mode {
            FailMode::FailNoBody => {
                return Err(RcurlError::new(
                    CurlCode::HttpReturnedError,
                    format!("The requested URL returned error: {code}"),
                ))
            }
            FailMode::FailWithBody => {
                // Caller outputs body first if FailWithBody; signal via error while carrying outcome if needed.
                // Handled directly in runner via fail_mode check or return Err after saving output.
            }
            FailMode::None => {}
        }
    }
    Ok(outcome)
}

fn retry_sleep_duration(
    cfg: &OperationConfig,
    attempt: u32,
    headers: &[HeaderItem],
) -> Duration {
    if let Some(h) = headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("retry-after"))
    {
        if let Ok(secs) = h.value.trim().parse::<u64>() {
            return Duration::from_secs(secs);
        }
        if let Some(ts) = parse_http_date(&h.value) {
            let delta = ts - now_unix();
            if delta > 0 {
                return Duration::from_secs(delta as u64);
            }
        }
    }
    if let Some(fixed) = cfg.retry_delay {
        return fixed;
    }
    let secs = 1u64.checked_shl(attempt.min(10)).unwrap_or(1024);
    Duration::from_secs(secs)
}

#[allow(clippy::too_many_arguments)]
async fn execute_http_once<'s, 'obj: 's>(
    initial_url: &str,
    upload: UploadSource<'_>,
    mut sink: Option<&'s mut (dyn ResponseSink + 'obj)>,
    pool: &HttpConnPool,
    can_retry_status: bool,
    cfg: &OperationConfig,
    cookies: &mut CookieJar,
    hsts: &mut HstsCache,
    altsvc: &mut AltSvcCache,
    tracer: &Tracer,
    progress: &mut ProgressReporter,
    xfer_id: u64,
    conn_id: u64,
    urlnum: usize,
    num_retries: u32,
) -> Result<TransferOutcome> {
    let total_start = Instant::now();
    let mut current_url = parse_and_normalize_url(initial_url, cfg)?;
    check_proto_allowed(current_url.scheme(), cfg.proto_spec.as_deref())?;

    if hsts.maybe_upgrade_url(&mut current_url) {
        tracer.info(xfer_id, conn_id, &format!("HSTS upgraded URL to {current_url}"));
    }

    let prepared_body = prepare_body(cfg, upload)?;
    let has_upload = !matches!(upload, UploadSource::None);
    let mut method = resolve_initial_method(cfg, has_upload, prepared_body.has_explicit_body);

    if cfg.get_with_data && !cfg.data_parts.is_empty() {
        let qs = join_data_parts(&cfg.data_parts)?;
        append_query_string(&mut current_url, &qs);
    }
    if !cfg.url_queries.is_empty() {
        let qs = join_data_parts(&cfg.url_queries)?;
        append_query_string(&mut current_url, &qs);
    }

    let mut body_payload = if cfg.get_with_data {
        BodyPayload::Bytes(Vec::new())
    } else {
        prepared_body.payload
    };
    let mut default_ct = if cfg.get_with_data {
        None
    } else {
        prepared_body.default_content_type
    };

    let mut referer = cfg.referer.clone().filter(|r| !r.eq_ignore_ascii_case(";auto"));
    let auto_referer = cfg.auto_referer
        || cfg
            .referer
            .as_deref()
            .is_some_and(|r| r.eq_ignore_ascii_case(";auto"));

    let mut stats = TransferStats {
        input_url: initial_url.to_string(),
        effective_url: current_url.to_string(),
        scheme: current_url.scheme().to_ascii_uppercase(),
        method: method.clone(),
        urlnum,
        xfer_id,
        conn_id,
        num_retries,
        ..TransferStats::default()
    };

    let initial_origin = origin_key(&current_url);
    let mut redirects_followed = 0u32;
    let mut all_raw_headers = String::new();
    let last_resp: HttpResponse;

    loop {
        stats.effective_url = current_url.to_string();
        stats.scheme = current_url.scheme().to_ascii_uppercase();
        stats.method = method.clone();
        stats.referer = referer.clone();

        let same_origin = origin_key(&current_url) == initial_origin;
        let allow_auth = same_origin || cfg.location_trusted;

        let mut digest_challenge: Option<DigestChallenge> = None;
        let mut proxy_digest_challenge: Option<DigestChallenge> = None;
        let mut ntlm_challenge: Option<String> = None;
        let mut proxy_ntlm_challenge: Option<String> = None;
        let mut negotiate_challenge: Option<String> = None;
        let mut proxy_negotiate_challenge: Option<String> = None;
        let mut selected_auth = cfg.auth_pref;
        let mut selected_proxy_auth = cfg
            .proxy
            .as_ref()
            .map(|p| p.auth_preference)
            .unwrap_or(AuthPreference::Basic);
        let creds = if allow_auth {
            resolve_http_creds(&current_url, cfg)?
        } else {
            None
        };
        let mut pinned_h1: Option<PooledH1Conn> = None;

        let resp = {
            let mut auth_attempts = 0u8;
            loop {
                if selected_auth == AuthPreference::Digest
                    && digest_challenge
                        .as_ref()
                        .is_some_and(|d| d.qop.as_deref() == Some("auth-int"))
                {
                    body_payload.materialize()?;
                }
                let auth_body = body_payload.as_bytes_or_empty();
                let auth_header = build_auth_header(
                    cfg,
                    &creds,
                    allow_auth,
                    selected_auth,
                    digest_challenge.as_mut(),
                    ntlm_challenge.as_deref(),
                    negotiate_challenge.as_deref(),
                    &method,
                    &current_url,
                    auth_body,
                )?;
                let proxy_auth_header = build_direct_proxy_auth_header(
                    cfg,
                    &current_url,
                    selected_proxy_auth,
                    proxy_digest_challenge.as_mut(),
                    proxy_ntlm_challenge.as_deref(),
                    proxy_negotiate_challenge.as_deref(),
                    &method,
                    auth_body,
                )?;

                let headers = build_request_headers(
                    &current_url,
                    cfg,
                    &method,
                    body_payload.known_len(),
                    body_payload.is_empty(),
                    auth_body,
                    default_ct.as_deref(),
                    referer.as_deref(),
                    cookies,
                    auth_header.as_deref(),
                    proxy_auth_header.as_deref(),
                    &creds,
                    allow_auth,
                )?;

                let proxy_cfg_now = effective_proxy_for_url(cfg, &current_url)?;
                let has_origin_auth_cred = creds.is_some() || cfg.auth_pref == AuthPreference::Negotiate;
                let has_proxy_auth_cred = proxy_cfg_now.as_ref().is_some_and(|p| {
                    p.username.is_some() || p.auth_preference == AuthPreference::Negotiate
                });
                let auth_scope = if matches!(selected_auth, AuthPreference::Ntlm | AuthPreference::Negotiate)
                    || matches!(cfg.auth_pref, AuthPreference::Ntlm | AuthPreference::Negotiate)
                {
                    creds.as_ref().map(|c| c.username.as_str()).unwrap_or("")
                } else {
                    ""
                };

                let mut failed_altsvc: Vec<(String, String, u16)> = Vec::new();
                let alt_entry_opt = if cfg.alt_svc_file.is_some()
                    && current_url.scheme() == "https"
                    && proxy_cfg_now.is_none()
                    && cfg.unix_socket.is_none()
                    && cfg.abstract_unix_socket.is_none()
                    && pinned_h1.is_none()
                    && let Some(host) = current_url.host_str()
                {
                    let port = current_url.port_or_known_default().unwrap_or(443);
                    let allow_h3 = matches!(
                        cfg.http_version,
                        HttpVersionPref::Any | HttpVersionPref::Http3 | HttpVersionPref::Http3Only
                    );
                    let allow_h2 = matches!(
                        cfg.http_version,
                        HttpVersionPref::Any | HttpVersionPref::Http2 | HttpVersionPref::Http2PriorKnowledge
                    );
                    altsvc.lookup(host, port, allow_h3, allow_h2, &failed_altsvc)
                } else {
                    None
                };

                let (effective_cfg_cow, alt_used): (std::borrow::Cow<'_, OperationConfig>, Option<(String, String, u16)>) =
                    if let Some(entry) = alt_entry_opt {
                        let mut c = cfg.clone();
                        let src_host = current_url.host_str().unwrap_or("").trim_matches(['[', ']']);
                        let src_port = current_url.port_or_known_default().unwrap_or(443);
                        if !entry.dst_host.eq_ignore_ascii_case(src_host) || entry.dst_port != src_port {
                            c.connect_to.insert(
                                0,
                                crate::types::ConnectToEntry {
                                    source_host: src_host.to_string(),
                                    source_port: Some(src_port),
                                    target_host: entry.dst_host.clone(),
                                    target_port: Some(entry.dst_port),
                                },
                            );
                        }
                        if entry.dst_alpn.eq_ignore_ascii_case("h3") {
                            c.http_version = HttpVersionPref::Http3Only;
                        } else if entry.dst_alpn.eq_ignore_ascii_case("h2")
                            && c.http_version == HttpVersionPref::Any
                        {
                            c.http_version = HttpVersionPref::Http2;
                        }
                        tracer.info(
                            xfer_id,
                            conn_id,
                            &format!(
                                "Alt-Svc upgrading {}:{} to {} via {}:{}",
                                src_host, src_port, entry.dst_alpn, entry.dst_host, entry.dst_port
                            ),
                        );
                        let key = (entry.dst_alpn, entry.dst_host, entry.dst_port);
                        (std::borrow::Cow::Owned(c), Some(key))
                    } else {
                        (std::borrow::Cow::Borrowed(cfg), None)
                    };

                let mut delivery_ctx = DeliveryCtx {
                    sink: sink.as_deref_mut(),
                    prior_raw_headers: &all_raw_headers,
                    can_retry_status,
                    redirects_followed,
                    auth_attempts,
                    has_origin_auth_cred,
                    has_proxy_auth_cred,
                    proxy_auth_pref: proxy_cfg_now.as_ref().map(|p| p.auth_preference),
                    delivered_bytes: 0,
                };

                let single_res = send_single_http_request_timed(
                    &current_url,
                    &method,
                    &headers,
                    &body_payload,
                    effective_cfg_cow.as_ref(),
                    pool,
                    auth_scope,
                    &mut pinned_h1,
                    &mut delivery_ctx,
                    tracer,
                    progress,
                    &mut stats,
                    cfg.max_time,
                    total_start,
                )
                .await;

                let (resp, returned_h1) = match single_res {
                    Ok(ok) => ok,
                    Err(e) if alt_used.is_some() && delivery_ctx.delivered_bytes == 0 => {
                        let key = alt_used.unwrap();
                        tracer.info(
                            xfer_id,
                            conn_id,
                            &format!("Alt-Svc target {}:{} failed ({}), falling back to origin", key.1, key.2, e.message),
                        );
                        failed_altsvc.push(key);
                        rewind_upload_if_needed(cfg, &body_payload)?;
                        send_single_http_request_timed(
                            &current_url,
                            &method,
                            &headers,
                            &body_payload,
                            cfg,
                            pool,
                            auth_scope,
                            &mut pinned_h1,
                            &mut delivery_ctx,
                            tracer,
                            progress,
                            &mut stats,
                            cfg.max_time,
                            total_start,
                        )
                        .await?
                    }
                    Err(e) => return Err(e),
                };
                stats.size_delivered = delivery_ctx.delivered_bytes;
                let returned_pool_key = build_pool_key(&current_url, proxy_cfg_now.as_ref(), cfg, auth_scope);

                if auth_header.is_some() {
                    stats.httpauth_used = if cfg.oauth2_bearer.is_some() {
                        64
                    } else if cfg.aws_sigv4.is_some() {
                        128
                    } else {
                        auth_pref_bit(selected_auth)
                    };
                }
                if proxy_auth_header.is_some() {
                    stats.proxyauth_used = auth_pref_bit(selected_proxy_auth);
                }

                if resp.status_code == 401
                    && auth_attempts < 2
                    && has_origin_auth_cred
                    && matches!(
                        cfg.auth_pref,
                        AuthPreference::Digest
                            | AuthPreference::Ntlm
                            | AuthPreference::Negotiate
                            | AuthPreference::Any
                    )
                {
                    let www_auths: Vec<&str> = resp
                        .headers
                        .iter()
                        .filter(|h| h.name.eq_ignore_ascii_case("www-authenticate"))
                        .map(|h| h.value.as_str())
                        .collect();
                    stats.httpauth_avail |= parse_auth_avail_mask(www_auths.iter().copied());
                    if let Some(chosen) = pick_auth_from_challenges(www_auths.iter().copied(), cfg.auth_pref)
                    {
                        selected_auth = chosen;
                        if chosen == AuthPreference::Digest {
                            for ch in www_auths {
                                if let Some(parsed) = DigestChallenge::parse(ch) {
                                    digest_challenge = Some(parsed);
                                    break;
                                }
                            }
                            if let Some(h1) = returned_h1 {
                                pool.put_h1(returned_pool_key, h1);
                            }
                        } else if chosen == AuthPreference::Ntlm {
                            ntlm_challenge = www_auths
                                .into_iter()
                                .find(|ch| ch.to_ascii_lowercase().starts_with("ntlm "))
                                .map(str::to_string);
                            pinned_h1 = returned_h1;
                        } else if chosen == AuthPreference::Negotiate {
                            negotiate_challenge = www_auths
                                .into_iter()
                                .find(|ch| ch.to_ascii_lowercase().starts_with("negotiate "))
                                .and_then(|ch| ch.split_once(' ').map(|(_, v)| v.trim().to_string()));
                            pinned_h1 = returned_h1;
                        }
                        auth_attempts += 1;
                        rewind_upload_if_needed(cfg, &body_payload)?;
                        continue;
                    }
                }
                if resp.status_code == 407
                    && auth_attempts < 2
                    && let Some(proxy_cfg) = proxy_cfg_now.as_ref()
                    && has_proxy_auth_cred
                {
                    let proxy_auths: Vec<&str> = resp
                        .headers
                        .iter()
                        .filter(|h| h.name.eq_ignore_ascii_case("proxy-authenticate"))
                        .map(|h| h.value.as_str())
                        .collect();
                    stats.proxyauth_avail |= parse_auth_avail_mask(proxy_auths.iter().copied());
                    if let Some(chosen) = pick_auth_from_challenges(
                        proxy_auths.iter().copied(),
                        proxy_cfg.auth_preference,
                    ) {
                        selected_proxy_auth = chosen;
                        if chosen == AuthPreference::Digest {
                            for ch in proxy_auths {
                                if let Some(parsed) = DigestChallenge::parse(ch) {
                                    proxy_digest_challenge = Some(parsed);
                                    break;
                                }
                            }
                            if let Some(h1) = returned_h1 {
                                pool.put_h1(returned_pool_key, h1);
                            }
                        } else if chosen == AuthPreference::Ntlm {
                            proxy_ntlm_challenge = proxy_auths
                                .into_iter()
                                .find(|ch| ch.to_ascii_lowercase().starts_with("ntlm "))
                                .map(str::to_string);
                            pinned_h1 = returned_h1;
                        } else if chosen == AuthPreference::Negotiate {
                            proxy_negotiate_challenge = proxy_auths
                                .into_iter()
                                .find(|ch| ch.to_ascii_lowercase().starts_with("negotiate "))
                                .and_then(|ch| ch.split_once(' ').map(|(_, v)| v.trim().to_string()));
                            pinned_h1 = returned_h1;
                        }
                        auth_attempts += 1;
                        rewind_upload_if_needed(cfg, &body_payload)?;
                        continue;
                    }
                }
                if let Some(h1) = returned_h1 {
                    pool.put_h1(returned_pool_key, h1);
                }
                break resp;
            }
        };

        // Process Set-Cookie, HSTS, Alt-Svc, ETag
        for h in &resp.headers {
            if h.name.eq_ignore_ascii_case("set-cookie") {
                cookies.parse_set_cookie(&h.value, &current_url);
            } else if h.name.eq_ignore_ascii_case("strict-transport-security")
                && cfg.hsts_file.is_some()
                && current_url.scheme() == "https"
                && let Some(host) = current_url.host_str()
            {
                hsts.parse_header(host, &h.value);
            } else if h.name.eq_ignore_ascii_case("alt-svc")
                && cfg.alt_svc_file.is_some()
                && let Some(host) = current_url.host_str()
            {
                let alpn = match stats.http_version.as_str() {
                    "3" => "h3",
                    "2" => "h2",
                    _ => "http/1.1",
                };
                let port = current_url.port_or_known_default().unwrap_or(80);
                altsvc.parse_header(alpn, host, port, &h.value);
            }
        }

        all_raw_headers.push_str(&resp.raw_headers);
        stats.response_header_sets.push((resp.status_line.clone(), resp.headers.clone()));
        stats.num_headers = resp.headers.len() as u32;
        stats.size_header += resp.raw_headers.len() as u64;
        stats.last_status_line = resp.status_line.clone();
        stats.http_code = resp.status_code;
        stats.filetime = resp.last_modified_secs;
        stats.condition_unmet = resp.status_code == 304;
        stats.content_length_download = if cfg.ignore_content_length {
            None
        } else {
            resp.headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case("content-length"))
                .and_then(|h| h.value.trim().parse::<i64>().ok())
        };
        stats.content_length_upload = if !body_payload.is_empty() {
            Some(body_payload.len() as i64)
        } else {
            None
        };
        stats.retry_after = resp
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("retry-after"))
            .and_then(|h| {
                h.value.trim().parse::<i64>().ok().or_else(|| {
                    parse_http_date(&h.value).map(|ts| (ts - now_unix()).max(0))
                })
            });
        let resp_www_avail = parse_auth_avail_mask(
            resp.headers
                .iter()
                .filter(|h| h.name.eq_ignore_ascii_case("www-authenticate"))
                .map(|h| h.value.as_str()),
        );
        if resp_www_avail != 0 {
            stats.httpauth_avail |= resp_www_avail;
        }
        let resp_proxy_avail = parse_auth_avail_mask(
            resp.headers
                .iter()
                .filter(|h| h.name.eq_ignore_ascii_case("proxy-authenticate"))
                .map(|h| h.value.as_str()),
        );
        if resp_proxy_avail != 0 {
            stats.proxyauth_avail |= resp_proxy_avail;
        }
        stats.content_type = resp
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("content-type"))
            .map(|h| h.value.clone());

        let location = resp
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("location"))
            .map(|h| h.value.trim().to_string());

        let is_redirect = matches!(resp.status_code, 300 | 301 | 302 | 303 | 307 | 308)
            && location.is_some();

        if is_redirect {
            if let Some(loc) = &location
                && let Ok(resolved) = current_url.join(loc)
            {
                stats.redirect_url = Some(resolved.to_string());
            }
        } else {
            stats.redirect_url = None;
        }

        if is_redirect && cfg.follow_location {
            stats.redirect_url = None;
            if redirects_followed >= cfg.max_redirs as u32 {
                return Err(RcurlError::new(
                    CurlCode::TooManyRedirects,
                    format!("Maximum ({}) redirects followed", cfg.max_redirs),
                ));
            }
            let loc = location.unwrap();
            let mut next_url = current_url.join(&loc).map_err(|e| {
                RcurlError::new(CurlCode::UrlMalformat, format!("invalid redirect URL '{loc}': {e}"))
            })?;
            check_proto_allowed(
                next_url.scheme(),
                cfg.proto_redir_spec
                    .as_deref()
                    .or(cfg.proto_spec.as_deref()),
            )?;
            let _ = hsts.maybe_upgrade_url(&mut next_url);

            if auto_referer {
                if current_url.scheme() == "https" && next_url.scheme() == "http" {
                    referer = None;
                } else {
                    let mut clean_ref = current_url.clone();
                    let _ = clean_ref.set_username("");
                    let _ = clean_ref.set_password(None);
                    clean_ref.set_fragment(None);
                    referer = Some(clean_ref.to_string());
                }
            }

            let keep_post = match resp.status_code {
                301 => cfg.post301,
                302 => cfg.post302,
                303 => cfg.post303,
                307 | 308 => true,
                _ => false,
            };
            if !keep_post && !matches!(method.as_str(), "GET" | "HEAD") {
                if cfg.follow_obey_code || cfg.method.is_none() {
                    method = "GET".to_string();
                }
                body_payload.clear();
                default_ct = None;
            } else {
                rewind_upload_if_needed(cfg, &body_payload)?;
            }

            redirects_followed += 1;
            stats.num_redirects = redirects_followed;
            stats.time_redirect = total_start.elapsed();
            tracer.info(
                xfer_id,
                conn_id,
                &format!("Issue another request to this URL: '{next_url}'"),
            );
            current_url = next_url;
            continue;
        }

        if let Some(etag_path) = &cfg.etag_save
            && let Some(etag) = resp
                .headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case("etag"))
        {
            write_file_with_parents(etag_path, etag.value.trim().as_bytes(), "ETag file")?;
        }

        if let Some(s) = sink.as_deref_mut()
            && !(cfg.fail_mode == FailMode::FailNoBody && resp.status_code >= 400)
            && !(can_retry_status && is_retryable_http_status(resp.status_code, cfg))
        {
            s.finish(resp.last_modified_secs, &stats.effective_url)?;
        }

        if sink.is_none() {
            stats.size_delivered = resp.body.len() as u64;
        }
        stats.time_total = total_start.elapsed();
        last_resp = resp;
        break;
    }

    let final_resp = last_resp;
    Ok(TransferOutcome {
        stats,
        body: final_resp.body,
        raw_headers: all_raw_headers,
        last_modified_secs: final_resp.last_modified_secs,
        headers: final_resp.headers,
    })
}

fn parse_and_normalize_url(raw: &str, cfg: &OperationConfig) -> Result<Url> {
    crate::util::reject_crlf_nul(raw, "URL")?;
    let candidate = crate::util::normalize_url_with_default_scheme(
        raw,
        cfg.proto_default.as_deref(),
        cfg.unix_socket.is_some() || cfg.abstract_unix_socket.is_some(),
    );

    let mut url = Url::parse(&candidate).map_err(|e| {
        RcurlError::new(
            CurlCode::UrlMalformat,
            format!("URL rejected: Malformed input '{raw}': {e}"),
        )
    })?;

    if cfg.disallow_username_in_url && (!url.username().is_empty() || url.password().is_some()) {
        return Err(RcurlError::new(
            CurlCode::UrlMalformat,
            "Username in URL is disallowed",
        ));
    }

    if cfg.path_as_is {
        // Note: `url::Url` normalizes dot-segments; path_as_is preserves raw path directly during HTTP/1.1 request line building
    }
    if url.path().is_empty() && matches!(url.scheme(), "http" | "https" | "ws" | "wss") {
        url.set_path("/");
    }
    Ok(url)
}

pub fn check_proto_allowed(scheme: &str, spec: Option<&str>) -> Result<()> {
    let s = scheme.to_ascii_lowercase();
    let known = matches!(
        s.as_str(),
        "http"
            | "https"
            | "ws"
            | "wss"
            | "file"
            | "ftp"
            | "ftps"
            | "tftp"
            | "dict"
            | "gopher"
            | "gophers"
            | "telnet"
            | "rtsp"
            | "rtsps"
            | "mqtt"
            | "mqtts"
            | "smtp"
            | "smtps"
            | "imap"
            | "imaps"
            | "pop3"
            | "pop3s"
            | "sftp"
            | "scp"
            | "ldap"
            | "ldaps"
            | "ipfs"
            | "ipns"
    );
    if !known {
        return Err(RcurlError::new(
            CurlCode::UnsupportedProtocol,
            format!("Protocol \"{scheme}\" not supported"),
        ));
    }
    let Some(spec) = spec else {
        return Ok(());
    };
    let mut allowed: Option<bool> = None;
    let mut explicit_whitelist = false;
    for tok in spec.split([',', ' ']).map(str::trim).filter(|t| !t.is_empty()) {
        if tok == "all" || tok == "+all" {
            allowed = Some(true);
        } else if tok == "-all" {
            allowed = Some(false);
        } else if let Some(name) = tok.strip_prefix('-') {
            if name.eq_ignore_ascii_case(&s) {
                allowed = Some(false);
            }
        } else if let Some(name) = tok.strip_prefix('+') {
            if name.eq_ignore_ascii_case(&s) {
                allowed = Some(true);
            }
        } else if tok.eq_ignore_ascii_case(&s) {
            explicit_whitelist = true;
            allowed = Some(true);
        } else if !tok.starts_with(['+', '-']) {
            explicit_whitelist = true;
        }
    }
    let is_ok = match allowed {
        Some(v) => v,
        None => !explicit_whitelist,
    };
    if !is_ok {
        return Err(RcurlError::new(
            CurlCode::UnsupportedProtocol,
            format!("Protocol \"{scheme}\" disabled by --proto"),
        ));
    }
    Ok(())
}

fn resolve_initial_method(cfg: &OperationConfig, has_upload: bool, has_body: bool) -> String {
    if let Some(m) = &cfg.method {
        return m.clone();
    }
    if cfg.head_only {
        return "HEAD".to_string();
    }
    if has_upload {
        return "PUT".to_string();
    }
    if cfg.get_with_data {
        return "GET".to_string();
    }
    if has_body {
        return "POST".to_string();
    }
    "GET".to_string()
}

fn prepare_body(cfg: &OperationConfig, upload: UploadSource<'_>) -> Result<PreparedBody> {
    if !cfg.form_fields.is_empty() {
        let (ct, bytes) = build_multipart_body(&cfg.form_fields)?;
        return Ok(PreparedBody {
            payload: BodyPayload::Bytes(bytes),
            default_content_type: Some(ct),
            has_explicit_body: true,
        });
    }
    match upload {
        UploadSource::Bytes(b) => {
            return Ok(PreparedBody {
                payload: BodyPayload::Bytes(b.to_vec()),
                default_content_type: None,
                has_explicit_body: true,
            });
        }
        UploadSource::Callback { len } => {
            return Ok(PreparedBody {
                payload: BodyPayload::Callback { known_len: len },
                default_content_type: None,
                has_explicit_body: true,
            });
        }
        UploadSource::File(up) => {
            if up == Path::new("-") {
                let mut b = Vec::new();
                std::io::stdin().read_to_end(&mut b).map_err(|e| {
                    RcurlError::new(CurlCode::ReadError, format!("failed reading stdin: {e}"))
                })?;
                return Ok(PreparedBody {
                    payload: BodyPayload::Bytes(b),
                    default_content_type: None,
                    has_explicit_body: true,
                });
            }
            let meta = fs::metadata(up).map_err(|e| {
                RcurlError::new(
                    CurlCode::ReadError,
                    format!("failed reading upload file {}: {e}", up.display()),
                )
            })?;
            let needs_in_mem_digest = cfg.aws_sigv4.is_some()
                || cfg.httpsig_algo.is_some()
                || matches!(cfg.auth_pref, AuthPreference::Digest);
            if meta.len() > STREAM_UPLOAD_THRESHOLD && !cfg.get_with_data && !needs_in_mem_digest {
                return Ok(PreparedBody {
                    payload: BodyPayload::File {
                        path: up.to_path_buf(),
                        len: meta.len(),
                    },
                    default_content_type: None,
                    has_explicit_body: true,
                });
            }
            let bytes = fs::read(up).map_err(|e| {
                RcurlError::new(
                    CurlCode::ReadError,
                    format!("failed reading upload file {}: {e}", up.display()),
                )
            })?;
            return Ok(PreparedBody {
                payload: BodyPayload::Bytes(bytes),
                default_content_type: None,
                has_explicit_body: true,
            });
        }
        UploadSource::None => {}
    }
    if let Some(raw_bytes) = &cfg.raw_post_body {
        return Ok(PreparedBody {
            payload: BodyPayload::Bytes(raw_bytes.clone()),
            default_content_type: Some("application/x-www-form-urlencoded".to_string()),
            has_explicit_body: true,
        });
    }
    if !cfg.data_parts.is_empty() {
        let bytes = join_data_parts(&cfg.data_parts)?.into_bytes();
        let ct = if cfg.json_body {
            "application/json"
        } else {
            "application/x-www-form-urlencoded"
        };
        return Ok(PreparedBody {
            payload: BodyPayload::Bytes(bytes),
            default_content_type: Some(ct.to_string()),
            has_explicit_body: true,
        });
    }
    Ok(PreparedBody {
        payload: BodyPayload::Bytes(Vec::new()),
        default_content_type: None,
        has_explicit_body: false,
    })
}

fn join_data_parts(parts: &[DataPart]) -> Result<String> {
    let mut out = String::new();
    for part in parts {
        let item = match part.kind {
            DataPartKind::Raw | DataPartKind::UrlQueryRaw => part.value.clone(),
            DataPartKind::Ascii => {
                let bytes = read_data_spec(&part.value, true)?;
                String::from_utf8_lossy(&bytes).into_owned()
            }
            DataPartKind::Binary | DataPartKind::Json => {
                let bytes = read_data_spec(&part.value, false)?;
                String::from_utf8_lossy(&bytes).into_owned()
            }
            DataPartKind::UrlEncode => encode_data_urlencode(&part.value)?,
        };
        if !out.is_empty() && !matches!(part.kind, DataPartKind::Json) {
            out.push('&');
        }
        out.push_str(&item);
    }
    Ok(out)
}

fn read_data_spec(val: &str, strip_newlines: bool) -> Result<Vec<u8>> {
    if let Some(path_str) = val.strip_prefix('@') {
        let mut bytes = if path_str == "-" {
            let mut b = Vec::new();
            std::io::stdin().read_to_end(&mut b).map_err(|e| {
                RcurlError::new(CurlCode::ReadError, format!("failed reading stdin: {e}"))
            })?;
            b
        } else {
            fs::read(path_str).map_err(|e| {
                RcurlError::new(
                    CurlCode::ReadError,
                    format!("couldn't read data file '{path_str}': {e}"),
                )
            })?
        };
        if strip_newlines {
            bytes.retain(|&b| b != b'\r' && b != b'\n');
        }
        Ok(bytes)
    } else {
        Ok(val.as_bytes().to_vec())
    }
}

fn encode_data_urlencode(val: &str) -> Result<String> {
    if let Some((name, content)) = val.split_once('=') {
        let enc = percent_encode_component(content);
        if name.is_empty() {
            Ok(enc)
        } else {
            Ok(format!("{name}={enc}"))
        }
    } else if let Some((name, path)) = val.split_once('@') {
        let content = if path == "-" {
            use std::io::Read;
            let mut s = String::new();
            std::io::stdin().read_to_string(&mut s).map_err(|e| {
                RcurlError::new(
                    CurlCode::ReadError,
                    format!("couldn't read urlencode stdin: {e}"),
                )
            })?;
            s
        } else {
            fs::read_to_string(path).map_err(|e| {
                RcurlError::new(
                    CurlCode::ReadError,
                    format!("couldn't read urlencode file '{path}': {e}"),
                )
            })?
        };
        let enc = percent_encode_component(&content);
        if name.is_empty() {
            Ok(enc)
        } else {
            Ok(format!("{name}={enc}"))
        }
    } else {
        Ok(percent_encode_component(val))
    }
}

fn percent_encode_component(s: &str) -> String {
    const CURL_UNRESERVED: &percent_encoding::AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'_')
        .remove(b'.')
        .remove(b'~');
    utf8_percent_encode(s, CURL_UNRESERVED)
        .to_string()
        .replace("%20", "+")
}

fn append_query_string(url: &mut Url, qs: &str) {
    if qs.is_empty() {
        return;
    }
    let combined = match url.query() {
        Some(existing) if !existing.is_empty() => format!("{existing}&{qs}"),
        _ => qs.to_string(),
    };
    url.set_query(Some(&combined));
}

fn origin_key(url: &Url) -> (String, String, u16) {
    (
        url.scheme().to_ascii_lowercase(),
        url.host_str().unwrap_or("").to_ascii_lowercase(),
        url.port_or_known_default().unwrap_or(0),
    )
}

fn auth_pref_bit(pref: AuthPreference) -> u32 {
    match pref {
        AuthPreference::Basic => 1,
        AuthPreference::Digest => 2,
        AuthPreference::Negotiate => 4,
        AuthPreference::Ntlm => 8,
        AuthPreference::Bearer => 64,
        AuthPreference::AwsSigV4 => 128,
        AuthPreference::Any | AuthPreference::None => 0,
    }
}

fn parse_auth_avail_mask<'a>(hdrs: impl Iterator<Item = &'a str>) -> u32 {
    let mut mask = 0u32;
    for h in hdrs {
        let low = h.trim_start().to_ascii_lowercase();
        if low.starts_with("basic") {
            mask |= 1;
        } else if low.starts_with("digest") {
            mask |= 2;
        } else if low.starts_with("negotiate") {
            mask |= 4;
        } else if low.starts_with("ntlm") {
            mask |= 8;
        } else if low.starts_with("bearer") {
            mask |= 64;
        }
    }
    mask
}

fn resolve_http_creds(url: &Url, cfg: &OperationConfig) -> Result<Option<Credentials>> {
    if let Some(up) = &cfg.userpwd {
        return Ok(Some(parse_userpwd(up)));
    }
    if !cfg.disallow_username_in_url && !url.username().is_empty() {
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
    if (cfg.netrc || cfg.netrc_optional)
        && let Some(host) = url.host_str()
    {
        return lookup_netrc(cfg.netrc_file.as_deref(), host);
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
fn build_auth_header(
    cfg: &OperationConfig,
    creds: &Option<Credentials>,
    allow_auth: bool,
    selected_auth: AuthPreference,
    digest: Option<&mut DigestChallenge>,
    ntlm_challenge: Option<&str>,
    negotiate_challenge: Option<&str>,
    method: &str,
    url: &Url,
    body: &[u8],
) -> Result<Option<String>> {
    if !allow_auth {
        return Ok(None);
    }
    if let Some(token) = &cfg.oauth2_bearer {
        return Ok(Some(format!("Bearer {token}")));
    }
    if selected_auth == AuthPreference::Negotiate {
        let svc = cfg.service_name.as_deref().unwrap_or("HTTP");
        let host = url.host_str().unwrap_or("localhost");
        return Ok(Some(generate_spnego_token(
            svc,
            host,
            negotiate_challenge,
            cfg.delegation.is_some(),
        )?));
    }
    let Some(c) = creds else {
        return Ok(None);
    };
    match selected_auth {
        AuthPreference::Basic | AuthPreference::None => Ok(Some(basic_auth_header(c))),
        AuthPreference::Digest => {
            if let Some(d) = digest {
                let uri = match url.query() {
                    Some(q) => format!("{}?{q}", url.path()),
                    None => url.path().to_string(),
                };
                Ok(Some(d.build_authorization(c, method, &uri, body)))
            } else {
                Ok(None)
            }
        }
        AuthPreference::Ntlm => match ntlm_challenge {
            Some(ch) => Ok(Some(build_ntlm_type3(ch, c)?)),
            None => Ok(Some(build_ntlm_type1("", ""))),
        },
        AuthPreference::Negotiate => unreachable!(),
        AuthPreference::Any => Ok(None),
        AuthPreference::Bearer => Ok(cfg.oauth2_bearer.as_ref().map(|t| format!("Bearer {t}"))),
        AuthPreference::AwsSigV4 => Ok(None),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_direct_proxy_auth_header(
    cfg: &OperationConfig,
    url: &Url,
    selected_proxy_auth: AuthPreference,
    digest: Option<&mut DigestChallenge>,
    ntlm_challenge: Option<&str>,
    negotiate_challenge: Option<&str>,
    method: &str,
    body: &[u8],
) -> Result<Option<String>> {
    let Some(pc) = effective_proxy_for_url(cfg, url)? else {
        return Ok(None);
    };
    let is_direct = matches!(pc.kind, ProxyKind::Http | ProxyKind::Https)
        && !pc.tunnel
        && url.scheme() == "http";
    if !is_direct {
        return Ok(None);
    }
    if selected_proxy_auth == AuthPreference::Negotiate {
        let svc = cfg.proxy_service_name.as_deref().unwrap_or("HTTP");
        return Ok(Some(generate_spnego_token(
            svc,
            &pc.host,
            negotiate_challenge,
            cfg.delegation.is_some(),
        )?));
    }
    let Some(u) = &pc.username else {
        return Ok(None);
    };
    let creds = parse_userpwd(&format!("{u}:{}", pc.password.as_deref().unwrap_or("")));
    match selected_proxy_auth {
        AuthPreference::Digest => {
            if let Some(d) = digest {
                let mut clean_u = url.clone();
                let _ = clean_u.set_username("");
                let _ = clean_u.set_password(None);
                clean_u.set_fragment(None);
                Ok(Some(d.build_authorization(&creds, method, clean_u.as_str(), body)))
            } else {
                Ok(None)
            }
        }
        AuthPreference::Ntlm => match ntlm_challenge {
            Some(ch) => Ok(Some(build_ntlm_type3(ch, &creds)?)),
            None => Ok(Some(build_ntlm_type1("", ""))),
        },
        AuthPreference::Negotiate => unreachable!(),
        AuthPreference::Any => Ok(None),
        _ => Ok(Some(basic_auth_header(&creds))),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_request_headers(
    url: &Url,
    cfg: &OperationConfig,
    method: &str,
    body_known_len: Option<u64>,
    body_is_empty: bool,
    auth_body: &[u8],
    default_ct: Option<&str>,
    referer: Option<&str>,
    cookies: &CookieJar,
    auth_header: Option<&str>,
    proxy_auth_header: Option<&str>,
    creds: &Option<Credentials>,
    allow_auth: bool,
) -> Result<Vec<(String, String)>> {
    let mut headers: Vec<(String, String)> = Vec::new();
    let host = url.host_str().unwrap_or("localhost");
    let default_port = if url.scheme() == "https" { 443 } else { 80 };
    let host_val = match url.port() {
        Some(p) if p != default_port => format!("{host}:{p}"),
        _ => host.to_string(),
    };
    headers.push(("Host".to_string(), host_val));
    headers.push((
        "User-Agent".to_string(),
        cfg.user_agent
            .clone()
            .unwrap_or_else(|| concat!("rcurl/", env!("CARGO_PKG_VERSION")).to_string()),
    ));
    headers.push(("Accept".to_string(), if cfg.json_body {
        "application/json".to_string()
    } else {
        "*/*".to_string()
    }));

    if cfg.compressed {
        headers.push((
            "Accept-Encoding".to_string(),
            "deflate, gzip, br, zstd".to_string(),
        ));
    }
    if cfg.tr_encoding {
        headers.push(("TE".to_string(), "deflate, gzip".to_string()));
    }
    if let Some(ref_val) = referer {
        headers.push(("Referer".to_string(), ref_val.to_string()));
    }
    if let Some(cookie_hdr) = cookies.cookie_header_for_origin(url, allow_auth) {
        headers.push(("Cookie".to_string(), cookie_hdr));
    }
    if let Some(auth) = auth_header {
        headers.push(("Authorization".to_string(), auth.to_string()));
    }
    if let Some(pauth) = proxy_auth_header {
        headers.push(("Proxy-Authorization".to_string(), pauth.to_string()));
    }
    if let Some(ct) = default_ct {
        headers.push(("Content-Type".to_string(), ct.to_string()));
    }
    let explicit_chunked = cfg.headers.iter().any(|h| {
        h.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });
    let wants_trailer = cfg.callbacks.as_ref().is_some_and(|c| c.has_trailer()) && !body_is_empty;
    let use_chunked = !body_is_empty
        && cfg.http_version != HttpVersionPref::Http10
        && (body_known_len.is_none() || explicit_chunked || wants_trailer);
    if use_chunked {
        headers.push(("Transfer-Encoding".to_string(), "chunked".to_string()));
    } else if body_known_len.is_some_and(|l| l > 0) || matches!(method, "POST" | "PUT" | "PATCH") {
        headers.push((
            "Content-Length".to_string(),
            body_known_len.unwrap_or(0).to_string(),
        ));
    }
    let auto_expect_100 = !body_is_empty
        && cfg.http_version != HttpVersionPref::Http10
        && !cfg.expect100_timeout.is_zero()
        && !cfg.keep_sending_on_error
        && matches!(method, "POST" | "PUT")
        && (body_known_len.is_none() || body_known_len.is_some_and(|l| l > STREAM_UPLOAD_THRESHOLD));
    if auto_expect_100 {
        headers.push(("Expect".to_string(), "100-continue".to_string()));
    }
    if let Some(range) = &cfg.range {
        let val = if range.contains('=') {
            range.clone()
        } else {
            format!("bytes={range}")
        };
        headers.push(("Range".to_string(), val));
    } else if let Some(ResumeOffset::Exact(off)) = cfg.continue_at
        && off > 0
    {
        headers.push(("Range".to_string(), format!("bytes={off}-")));
    }
    if let Some(etag_path) = &cfg.etag_compare
        && let Ok(etag) = fs::read_to_string(etag_path)
    {
        let trimmed = etag.trim();
        if !trimmed.is_empty() {
            headers.push(("If-None-Match".to_string(), trimmed.to_string()));
        }
    }
    if let Some(ts) = cfg.time_cond_secs {
        let formatted = format_http_date(ts);
        match cfg.time_cond {
            TimeCondKind::IfModifiedSince => headers.push(("If-Modified-Since".to_string(), formatted)),
            TimeCondKind::IfUnmodifiedSince => headers.push(("If-Unmodified-Since".to_string(), formatted)),
            TimeCondKind::None => {}
        }
    }

    // Apply user custom headers (-H), stripping sensitive Authorization/Cookie across redirects unless --location-trusted
    for raw in &cfg.headers {
        if let Some(path) = raw.strip_prefix('@') {
            let content = if path == "-" {
                let mut s = String::new();
                std::io::stdin().read_to_string(&mut s).map_err(|e| {
                    RcurlError::new(
                        CurlCode::ReadError,
                        format!("cannot read headers from stdin: {e}"),
                    )
                })?;
                s
            } else {
                fs::read_to_string(path).map_err(|e| {
                    RcurlError::new(
                        CurlCode::ReadError,
                        format!("cannot read header file '{path}': {e}"),
                    )
                })?
            };
            for line in content.lines() {
                if !line.trim().is_empty() {
                    apply_custom_header_scoped(&mut headers, line, allow_auth)?;
                }
            }
        } else {
            apply_custom_header_scoped(&mut headers, raw, allow_auth)?;
        }
    }

    for (k, v) in &headers {
        crate::util::reject_crlf_nul(k, "HTTP header name")?;
        crate::util::reject_crlf_nul(v, "HTTP header value")?;
    }

    if allow_auth
        && let (Some(sigv4_spec), Some(c)) = (&cfg.aws_sigv4, creds)
    {
        if cfg.path_as_is {
            return Err(RcurlError::new(
                CurlCode::BadFunctionArgument,
                "Cannot use sigv4 authentication with path-as-is flag",
            ));
        }
        let extra = sign_aws_sigv4(sigv4_spec, c, method, url, &headers, auth_body)?;
        for (k, v) in extra {
            headers.retain(|(ek, _)| !ek.eq_ignore_ascii_case(&k));
            headers.push((k, v));
        }
    }

    if allow_auth
        && (cfg.httpsig_algo.is_some() || cfg.httpsig_key.is_some() || cfg.httpsig_keyid.is_some())
    {
        let extra = build_httpsig_headers(cfg, method, url, &headers)?;
        for (k, v) in extra {
            headers.retain(|(ek, _)| !ek.eq_ignore_ascii_case(&k));
            headers.push((k, v));
        }
    }

    Ok(headers)
}

fn apply_custom_header_scoped(
    headers: &mut Vec<(String, String)>,
    raw: &str,
    allow_auth: bool,
) -> Result<()> {
    crate::util::reject_crlf_nul(raw, "custom HTTP header")?;
    if let Some((name, val)) = raw.split_once(':') {
        let name = name.trim();
        if name.is_empty() || name.bytes().any(|b| b <= b' ' || b >= 0x7f) {
            return Err(RcurlError::new(
                CurlCode::BadFunctionArgument,
                format!("invalid HTTP header name '{name}'"),
            ));
        }
        if !allow_auth
            && (name.eq_ignore_ascii_case("authorization") || name.eq_ignore_ascii_case("cookie"))
        {
            return Ok(());
        }
        let val_trimmed = val.trim();
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        if !val_trimmed.is_empty() {
            headers.push((name.to_string(), val_trimmed.to_string()));
        }
    } else if let Some(name) = raw.strip_suffix(';') {
        let name = name.trim();
        if name.is_empty() || name.bytes().any(|b| b <= b' ' || b >= 0x7f) {
            return Err(RcurlError::new(
                CurlCode::BadFunctionArgument,
                format!("invalid HTTP header name '{name}'"),
            ));
        }
        if !allow_auth
            && (name.eq_ignore_ascii_case("authorization") || name.eq_ignore_ascii_case("cookie"))
        {
            return Ok(());
        }
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        headers.push((name.to_string(), String::new()));
    }
    Ok(())
}

struct DeliveryCtx<'a, 'h, 'obj> {
    sink: Option<&'a mut (dyn ResponseSink + 'obj)>,
    prior_raw_headers: &'h str,
    can_retry_status: bool,
    redirects_followed: u32,
    auth_attempts: u8,
    has_origin_auth_cred: bool,
    has_proxy_auth_cred: bool,
    proxy_auth_pref: Option<AuthPreference>,
    delivered_bytes: u64,
}

impl<'a, 'h, 'obj> DeliveryCtx<'a, 'h, 'obj> {
    fn will_retry_auth(&self, status_code: u16, hdrs: &[HeaderItem], cfg: &OperationConfig) -> bool {
        if self.auth_attempts >= 2 {
            return false;
        }
        if status_code == 401
            && self.has_origin_auth_cred
            && matches!(
                cfg.auth_pref,
                AuthPreference::Digest
                    | AuthPreference::Ntlm
                    | AuthPreference::Negotiate
                    | AuthPreference::Any
            )
        {
            let auths: Vec<&str> = hdrs
                .iter()
                .filter(|h| h.name.eq_ignore_ascii_case("www-authenticate"))
                .map(|h| h.value.as_str())
                .collect();
            return pick_auth_from_challenges(auths, cfg.auth_pref).is_some();
        }
        if status_code == 407
            && self.has_proxy_auth_cred
            && let Some(pref) = self.proxy_auth_pref
        {
            let auths: Vec<&str> = hdrs
                .iter()
                .filter(|h| h.name.eq_ignore_ascii_case("proxy-authenticate"))
                .map(|h| h.value.as_str())
                .collect();
            return pick_auth_from_challenges(auths, pref).is_some();
        }
        false
    }

    fn begin_response<'b>(
        &'b mut self,
        status_code: u16,
        hop_raw: &str,
        hdrs: &[HeaderItem],
        cfg: &OperationConfig,
        stats: &TransferStats,
    ) -> Result<StreamBodyConsumer<'b, 'obj>>
    where
        'obj: 'b,
    {
        if let Some(s) = self.sink.as_deref_mut() {
            s.on_hop_headers(hop_raw)?;
        }
        if status_code == 200
            && cfg.range.is_none()
            && matches!(cfg.continue_at, Some(ResumeOffset::Exact(off)) if off > 0)
            && !stats.method.eq_ignore_ascii_case("HEAD")
            && !matches!(stats.method.as_str(), "PUT" | "POST")
        {
            return Err(RcurlError::new(
                CurlCode::RangeError,
                "HTTP server doesn't seem to support byte ranges. Cannot resume.",
            ));
        }
        let will_auth = self.will_retry_auth(status_code, hdrs, cfg);
        let is_redir = matches!(status_code, 300 | 301 | 302 | 303 | 307 | 308)
            && hdrs.iter().any(|h| h.name.eq_ignore_ascii_case("location"));
        let will_redir =
            is_redir && cfg.follow_location && self.redirects_followed < cfg.max_redirs as u32;
        let will_retry = self.can_retry_status && is_retryable_http_status(status_code, cfg);
        let fail_no_body = cfg.fail_mode == FailMode::FailNoBody && status_code >= 400;
        let deliver = !will_auth && !will_redir && !will_retry && !fail_no_body;

        if !deliver {
            return StreamBodyConsumer::new_with_limit(
                None,
                false,
                true,
                hdrs,
                false,
                cfg.no_buffer,
                cfg.max_filesize,
            );
        }

        let decode_content = !cfg.raw && (cfg.compressed || cfg.tr_encoding);
        if let Some(s) = self.sink.as_deref_mut() {
            let combined_raw = format!("{}{hop_raw}", self.prior_raw_headers);
            s.on_final_headers(status_code, &combined_raw, hdrs, &stats.effective_url, stats)?;
            StreamBodyConsumer::new_with_limit(
                Some(s),
                false,
                false,
                hdrs,
                decode_content,
                cfg.no_buffer,
                cfg.max_filesize,
            )
        } else {
            StreamBodyConsumer::new_with_limit(
                None,
                true,
                false,
                hdrs,
                decode_content,
                cfg.no_buffer,
                cfg.max_filesize,
            )
        }
    }
}

struct H1Meta {
    remote_ip: String,
    remote_port: u16,
    local_ip: String,
    local_port: u16,
    proxy_used: bool,
    http_connect_code: u16,
    tls_capture: Arc<Mutex<TlsCapture>>,
    proxy_tls_capture: Arc<Mutex<TlsCapture>>,
}

enum H1AttemptErr {
    RetryFresh(RcurlError),
    Fatal(RcurlError),
}

impl From<RcurlError> for H1AttemptErr {
    fn from(e: RcurlError) -> Self {
        Self::Fatal(e)
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_single_http_request_timed<'a, 'h, 'obj>(
    url: &Url,
    method: &str,
    headers: &[(String, String)],
    body: &BodyPayload,
    cfg: &OperationConfig,
    pool: &HttpConnPool,
    auth_scope: &str,
    pinned_h1: &mut Option<PooledH1Conn>,
    delivery: &mut DeliveryCtx<'a, 'h, 'obj>,
    tracer: &Tracer,
    progress: &mut ProgressReporter,
    stats: &mut TransferStats,
    max_time: Option<Duration>,
    total_start: Instant,
) -> Result<(HttpResponse, Option<PooledH1Conn>)> {
    let fut = send_single_http_request(
        url, method, headers, body, cfg, pool, auth_scope, pinned_h1, delivery, tracer, progress,
        stats,
    );
    match max_time {
        Some(max_t) => {
            let rem = max_t.saturating_sub(total_start.elapsed());
            if rem.is_zero() {
                return Err(RcurlError::new(
                    CurlCode::OperationTimedout,
                    "Operation timed out",
                ));
            }
            tokio::time::timeout(rem, fut)
                .await
                .map_err(|_| RcurlError::new(CurlCode::OperationTimedout, "Operation timed out"))?
        }
        None => fut.await,
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_single_http_request<'a, 'h, 'obj>(
    url: &Url,
    method: &str,
    headers: &[(String, String)],
    body: &BodyPayload,
    cfg: &OperationConfig,
    pool: &HttpConnPool,
    auth_scope: &str,
    pinned_h1: &mut Option<PooledH1Conn>,
    delivery: &mut DeliveryCtx<'a, 'h, 'obj>,
    tracer: &Tracer,
    progress: &mut ProgressReporter,
    stats: &mut TransferStats,
) -> Result<(HttpResponse, Option<PooledH1Conn>)> {
    let proxy = effective_proxy_for_url(cfg, url)?;
    if cfg.http_version == HttpVersionPref::Http3Only {
        if !url.scheme().eq_ignore_ascii_case("https") {
            return Err(RcurlError::new(
                CurlCode::UrlMalformat,
                "HTTP/3 requested for non-HTTPS URL",
            ));
        }
        if cfg.unix_socket.is_some() || cfg.abstract_unix_socket.is_some() {
            return Err(RcurlError::new(
                CurlCode::QuicConnectError,
                "HTTP/3 cannot be used over UNIX domain sockets",
            ));
        }
        if let Some(p) = &proxy {
            let code = match p.kind {
                ProxyKind::Socks4 | ProxyKind::Socks4a | ProxyKind::Socks5 | ProxyKind::Socks5h => {
                    CurlCode::UrlMalformat
                }
                _ => CurlCode::QuicConnectError,
            };
            return Err(RcurlError::new(
                code,
                "HTTP/3 direct QUIC cannot be used over this proxy",
            ));
        }
        let h3 = connect_http3(url, cfg, tracer, stats.xfer_id, stats.conn_id).await?;
        let (resp, delivered) = send_http3_with_sink(
            h3,
            url,
            method,
            headers,
            body,
            cfg,
            tracer,
            progress,
            stats,
            |code, _, raw, hdrs, st| delivery.begin_response(code, raw, hdrs, cfg, st).map(Some),
        )
        .await?;
        delivery.delivered_bytes = delivered;
        return Ok((resp, None));
    }

    let pool_key = build_pool_key(url, proxy.as_ref(), cfg, auth_scope);
    let is_direct_http_proxy = proxy.as_ref().is_some_and(|p| {
        matches!(p.kind, ProxyKind::Http | ProxyKind::Https)
            && !p.tunnel
            && url.scheme() == "http"
    });

    // 1. Reuse connection pinned for multi-step NTLM/Negotiate auth handshake on HTTP/1.1
    if let Some(p_conn) = pinned_h1.take() {
        let req_start = Instant::now();
        apply_pooled_h1_stats(&p_conn, stats);
        let meta = H1Meta::from_pooled(&p_conn);
        match send_http1_stream(
            p_conn.stream,
            None,
            meta,
            true,
            url,
            method,
            headers,
            body,
            cfg,
            is_direct_http_proxy,
            proxy.as_ref(),
            delivery,
            tracer,
            progress,
            stats,
            req_start,
        )
        .await
        {
            Ok(res) => return Ok(res),
            Err(H1AttemptErr::Fatal(e)) => return Err(e),
            Err(H1AttemptErr::RetryFresh(_)) => {
                // Pinned keep-alive closed cleanly between challenge rounds; fall through to reconnect.
            }
        }
    }

    // 2. Try pooled HTTP/2 multiplexed connection if available
    if !cfg.no_keepalive
        && !cfg.fresh_connect
        && !matches!(
            cfg.http_version,
            HttpVersionPref::Http10 | HttpVersionPref::Http11
        )
        && let Some(mut h2c) = pool.take_h2_with_limits(&pool_key, cfg.maxage_conn, cfg.maxlifetime_conn)
    {
        let req_start = Instant::now();
        if h2c.client.clone().ready().await.is_ok() {
            apply_pooled_h2_stats(&h2c, stats);
            stats.http_version = "2".to_string();
            match send_http2_on_client(
                &mut h2c.client,
                url,
                method,
                headers,
                body,
                cfg,
                delivery,
                tracer,
                progress,
                stats,
                req_start,
            )
            .await
            {
                Ok(resp) => return Ok((resp, None)),
                Err(_) => {
                    pool.remove_h2(&pool_key);
                }
            }
        } else {
            pool.remove_h2(&pool_key);
        }
    }

    // 3. Try pooled idle HTTP/1.1 keep-alive connection
    if !cfg.no_keepalive
        && !cfg.fresh_connect
        && cfg.http_version != HttpVersionPref::Http2PriorKnowledge
        && let Some(p_conn) = pool.take_h1_with_limits(&pool_key, cfg.maxage_conn, cfg.maxlifetime_conn)
    {
        let req_start = Instant::now();
        apply_pooled_h1_stats(&p_conn, stats);
        let meta = H1Meta::from_pooled(&p_conn);
        match send_http1_stream(
            p_conn.stream,
            None,
            meta,
            true,
            url,
            method,
            headers,
            body,
            cfg,
            is_direct_http_proxy,
            proxy.as_ref(),
            delivery,
            tracer,
            progress,
            stats,
            req_start,
        )
        .await
        {
            Ok(res) => return Ok(res),
            Err(H1AttemptErr::Fatal(e)) => return Err(e),
            Err(H1AttemptErr::RetryFresh(_)) => {
                // Idle keep-alive closed before response headers arrived; fall through to fresh connect.
            }
        }
    }

    let alpn = match cfg.http_version {
        HttpVersionPref::Http10 | HttpVersionPref::Http11 => vec![b"http/1.1".to_vec()],
        HttpVersionPref::Http2
        | HttpVersionPref::Http2PriorKnowledge
        | HttpVersionPref::Http3
        | HttpVersionPref::Http3Only
        | HttpVersionPref::Any => {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        }
    };

    let req_start = Instant::now();
    // 4. Happy Eyeballs race for `--http3` vs TCP (HTTP/2 / HTTP/1.1) when eligible
    let try_h3_race = cfg.http_version == HttpVersionPref::Http3
        && url.scheme().eq_ignore_ascii_case("https")
        && proxy.is_none()
        && cfg.unix_socket.is_none()
        && cfg.abstract_unix_socket.is_none();

    let conn = if try_h3_race {
        enum RaceConn {
            H3(Http3Conn),
            Tcp(ConnectedStream),
        }
        let h3_fail = Arc::new(tokio::sync::Notify::new());
        let h3_fail_tx = h3_fail.clone();
        let he_delay = Duration::from_millis(cfg.happy_eyeballs_timeout_ms);
        let xid = stats.xfer_id;
        let cid = stats.conn_id;
        let h3_fut = async move {
            let r = connect_http3(url, cfg, tracer, xid, cid).await;
            if r.is_err() {
                h3_fail_tx.notify_one();
            }
            r
        };
        let tcp_fut = async {
            tokio::select! {
                _ = tokio::time::sleep(he_delay) => {}
                _ = h3_fail.notified() => {}
            }
            connect_for_url(url, cfg, alpn.clone(), false, tracer, xid, cid).await
        };
        tokio::pin!(h3_fut);
        tokio::pin!(tcp_fut);
        let mut h3_done = false;
        let mut tcp_done = false;
        let mut tcp_err: Option<RcurlError> = None;
        let winner = loop {
            tokio::select! {
                r = &mut h3_fut, if !h3_done => {
                    match r {
                        Ok(h3) => break Ok(RaceConn::H3(h3)),
                        Err(e) => {
                            tracer.info(
                                xid,
                                cid,
                                &format!("HTTP/3 attempt failed ({}), falling back to HTTP/2 or HTTP/1.1", e.message),
                            );
                            if tcp_done {
                                break Err(tcp_err.take().unwrap_or(e));
                            }
                            h3_done = true;
                        }
                    }
                }
                r = &mut tcp_fut, if !tcp_done => {
                    match r {
                        Ok(c) => break Ok(RaceConn::Tcp(c)),
                        Err(e) => {
                            if h3_done {
                                break Err(e);
                            }
                            tcp_err = Some(e);
                            tcp_done = true;
                        }
                    }
                }
            }
        }?;
        match winner {
            RaceConn::H3(h3) => {
                let (resp, delivered) = send_http3_with_sink(
                    h3,
                    url,
                    method,
                    headers,
                    body,
                    cfg,
                    tracer,
                    progress,
                    stats,
                    |code, _, raw, hdrs, st| delivery.begin_response(code, raw, hdrs, cfg, st).map(Some),
                )
                .await?;
                delivery.delivered_bytes = delivered;
                return Ok((resp, None));
            }
            RaceConn::Tcp(c) => c,
        }
    } else {
        connect_for_url(url, cfg, alpn, false, tracer, stats.xfer_id, stats.conn_id).await?
    };

    apply_connected_stats(&conn, stats);
    if let Some(cb) = &cfg.callbacks {
        cb.on_prereq(
            &conn.remote_ip,
            &conn.local_ip,
            conn.remote_port,
            conn.local_port,
        )?;
    }

    let use_h2 = cfg.http_version == HttpVersionPref::Http2PriorKnowledge
        || conn.negotiated_alpn.as_deref() == Some("h2");

    if use_h2 {
        stats.http_version = "2".to_string();
        let meta = H1Meta::from_connected(&conn);
        let (mut client, h2_conn) = h2::client::handshake(conn.stream)
            .await
            .map_err(|e| RcurlError::new(CurlCode::Http2Stream, format!("HTTP/2 handshake failed: {e}")))?;
        tokio::spawn(async move {
            let _ = h2_conn.await;
        });
        if !cfg.no_keepalive && !cfg.forbid_reuse {
            let now = Instant::now();
            pool.put_h2(
                pool_key,
                PooledH2Conn {
                    client: client.clone(),
                    remote_ip: meta.remote_ip,
                    remote_port: meta.remote_port,
                    local_ip: meta.local_ip,
                    local_port: meta.local_port,
                    proxy_used: meta.proxy_used,
                    http_connect_code: meta.http_connect_code,
                    tls_capture: meta.tls_capture,
                    proxy_tls_capture: meta.proxy_tls_capture,
                    last_used: now,
                    created_at: now,
                },
            );
        }
        let resp = send_http2_on_client(
            &mut client,
            url,
            method,
            headers,
            body,
            cfg,
            delivery,
            tracer,
            progress,
            stats,
            req_start,
        )
        .await?;
        Ok((resp, None))
    } else {
        stats.http_version = if cfg.http_version == HttpVersionPref::Http10 {
            "1".to_string()
        } else {
            "1.1".to_string()
        };
        let meta = H1Meta::from_connected(&conn);
        match send_http1_stream(
            conn.stream,
            conn.connect_headers_raw,
            meta,
            false,
            url,
            method,
            headers,
            body,
            cfg,
            is_direct_http_proxy,
            proxy.as_ref(),
            delivery,
            tracer,
            progress,
            stats,
            req_start,
        )
        .await
        {
            Ok(res) => Ok(res),
            Err(H1AttemptErr::Fatal(e) | H1AttemptErr::RetryFresh(e)) => Err(e),
        }
    }
}

impl H1Meta {
    fn from_connected(conn: &ConnectedStream) -> Self {
        Self {
            remote_ip: conn.remote_ip.clone(),
            remote_port: conn.remote_port,
            local_ip: conn.local_ip.clone(),
            local_port: conn.local_port,
            proxy_used: conn.proxy_used,
            http_connect_code: conn.http_connect_code,
            tls_capture: conn.tls_capture.clone(),
            proxy_tls_capture: conn.proxy_tls_capture.clone(),
        }
    }

    fn from_pooled(conn: &PooledH1Conn) -> Self {
        Self {
            remote_ip: conn.remote_ip.clone(),
            remote_port: conn.remote_port,
            local_ip: conn.local_ip.clone(),
            local_port: conn.local_port,
            proxy_used: conn.proxy_used,
            http_connect_code: conn.http_connect_code,
            tls_capture: conn.tls_capture.clone(),
            proxy_tls_capture: conn.proxy_tls_capture.clone(),
        }
    }
}

fn apply_connected_stats(conn: &ConnectedStream, stats: &mut TransferStats) {
    stats.remote_ip = Some(conn.remote_ip.clone());
    stats.remote_port = Some(conn.remote_port);
    stats.local_ip = Some(conn.local_ip.clone());
    stats.local_port = Some(conn.local_port);
    stats.proxy_used = conn.proxy_used;
    stats.http_connect = conn.http_connect_code;
    stats.time_namelookup = conn.time_namelookup;
    stats.time_connect = conn.time_connect;
    stats.time_appconnect = conn.time_appconnect;
    stats.num_connects += 1;
    if let Ok(g) = conn.tls_capture.lock() {
        stats.ssl_verify_result = g.verify_result;
        stats.certs = g.certs.clone();
    }
    if let Ok(g) = conn.proxy_tls_capture.lock() {
        stats.proxy_ssl_verify_result = g.verify_result;
    }
}

fn apply_pooled_h1_stats(conn: &PooledH1Conn, stats: &mut TransferStats) {
    stats.remote_ip = Some(conn.remote_ip.clone());
    stats.remote_port = Some(conn.remote_port);
    stats.local_ip = Some(conn.local_ip.clone());
    stats.local_port = Some(conn.local_port);
    stats.proxy_used = conn.proxy_used;
    stats.http_connect = conn.http_connect_code;
    if let Ok(g) = conn.tls_capture.lock() {
        stats.ssl_verify_result = g.verify_result;
        stats.certs = g.certs.clone();
    }
    if let Ok(g) = conn.proxy_tls_capture.lock() {
        stats.proxy_ssl_verify_result = g.verify_result;
    }
}

fn apply_pooled_h2_stats(conn: &PooledH2Conn, stats: &mut TransferStats) {
    stats.remote_ip = Some(conn.remote_ip.clone());
    stats.remote_port = Some(conn.remote_port);
    stats.local_ip = Some(conn.local_ip.clone());
    stats.local_port = Some(conn.local_port);
    stats.proxy_used = conn.proxy_used;
    stats.http_connect = conn.http_connect_code;
    if let Ok(g) = conn.tls_capture.lock() {
        stats.ssl_verify_result = g.verify_result;
        stats.certs = g.certs.clone();
    }
    if let Ok(g) = conn.proxy_tls_capture.lock() {
        stats.proxy_ssl_verify_result = g.verify_result;
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_http1_stream<'a, 'h, 'obj>(
    mut stream: BoxedStream,
    mut connect_headers_raw: Option<String>,
    meta: H1Meta,
    was_reused: bool,
    url: &Url,
    method: &str,
    headers: &[(String, String)],
    body: &BodyPayload,
    cfg: &OperationConfig,
    is_direct_http_proxy: bool,
    proxy_cfg: Option<&ProxyConfig>,
    delivery: &mut DeliveryCtx<'a, 'h, 'obj>,
    tracer: &Tracer,
    progress: &mut ProgressReporter,
    stats: &mut TransferStats,
    req_start: Instant,
) -> std::result::Result<(HttpResponse, Option<PooledH1Conn>), H1AttemptErr> {
    let target = if let Some(rt) = &cfg.request_target {
        rt.clone()
    } else if is_direct_http_proxy {
        let mut u = url.clone();
        let _ = u.set_username("");
        let _ = u.set_password(None);
        u.set_fragment(None);
        u.to_string()
    } else if cfg.path_as_is {
        raw_path_and_query(&stats.input_url, url)
    } else {
        match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_string(),
        }
    };

    let proto_ver = if cfg.http_version == HttpVersionPref::Http10 {
        "HTTP/1.0"
    } else {
        "HTTP/1.1"
    };

    crate::util::reject_crlf_nul(method, "HTTP method")?;
    crate::util::reject_crlf_nul(&target, "HTTP request target")?;
    if target.bytes().any(|b| b == b' ' || b == b'\t') {
        return Err(H1AttemptErr::Fatal(RcurlError::new(
            CurlCode::BadFunctionArgument,
            "HTTP request target cannot contain whitespace",
        )));
    }

    let mut req_head = format!("{method} {target} {proto_ver}\r\n");
    for (k, v) in headers {
        crate::util::reject_crlf_nul(k, "HTTP header name")?;
        crate::util::reject_crlf_nul(v, "HTTP header value")?;
        if v.is_empty() {
            req_head.push_str(&format!("{k}:\r\n"));
        } else {
            req_head.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    if is_direct_http_proxy && let Some(pc) = proxy_cfg {
        for ph in &pc.headers {
            crate::util::reject_crlf_nul(ph, "proxy HTTP header")?;
            req_head.push_str(ph);
            req_head.push_str("\r\n");
        }
    }
    let user_conn_hdr = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("connection"))
        .map(|(_, v)| v.to_ascii_lowercase());
    let mut req_closed = user_conn_hdr.as_deref().is_some_and(|v| v.contains("close"));
    if user_conn_hdr.is_none() && (proto_ver == "HTTP/1.0" || cfg.no_keepalive) {
        req_head.push_str("Connection: close\r\n");
        req_closed = true;
    }
    req_head.push_str("\r\n");

    let has_expect_100 = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("expect") && v.to_ascii_lowercase().contains("100-continue")
    });

    tracer.header_out(stats.xfer_id, stats.conn_id, &req_head);
    stats.size_request += req_head.len() as u64;
    stats.time_pretransfer = req_start.elapsed();

    let req_chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding")
            && v.to_ascii_lowercase().contains("chunked")
    });
    let mut read_buf = Vec::with_capacity(8192);
    let mut pre_100_raw = String::new();
    let has_body = !body.is_empty();
    let mut send_body = has_body;

    if has_expect_100 && has_body {
        if let Err(e) = stream.write_all(req_head.as_bytes()).await {
            let err = RcurlError::new(CurlCode::SendError, format!("send request failed: {e}"));
            if was_reused {
                return Err(H1AttemptErr::RetryFresh(err));
            }
            return Err(H1AttemptErr::Fatal(err));
        }
        let _ = stream.flush().await;
        match tokio::time::timeout(cfg.expect100_timeout, read_interim_100(&mut stream, &mut read_buf)).await {
            Ok(Ok(Interim100::Continue(raw))) => {
                tracer.header_in(stats.xfer_id, stats.conn_id, &raw);
                pre_100_raw.push_str(&raw);
            }
            Ok(Ok(Interim100::NonContinue)) => {
                // Server already sent a final status (e.g. 417/401/413); skip uploading body.
                send_body = false;
            }
            Ok(Ok(Interim100::Eof)) | Ok(Err(_)) | Err(_) => {}
        }
    } else if !req_chunked
        && let BodyPayload::Bytes(b) = body
        && !b.is_empty()
        && b.len() <= 65536
    {
        // Coalesce headers and small/medium body into a single write to avoid TCP Nagle/delayed-ACK stalls.
        progress.set_totals(None, Some(b.len() as u64));
        let mut combined = Vec::with_capacity(req_head.len() + b.len());
        combined.extend_from_slice(req_head.as_bytes());
        combined.extend_from_slice(b);
        if let Err(e) = stream.write_all(&combined).await {
            let err = RcurlError::new(CurlCode::SendError, format!("send request failed: {e}"));
            if was_reused {
                return Err(H1AttemptErr::RetryFresh(err));
            }
            return Err(H1AttemptErr::Fatal(err));
        }
        tracer.data_out(stats.xfer_id, stats.conn_id, b);
        stats.size_upload += b.len() as u64;
        stats.size_request += b.len() as u64;
        progress.update(0, stats.size_upload, cfg.no_buffer);
        send_body = false;
    } else if let Err(e) = stream.write_all(req_head.as_bytes()).await {
        let err = RcurlError::new(CurlCode::SendError, format!("send request failed: {e}"));
        if was_reused {
            return Err(H1AttemptErr::RetryFresh(err));
        }
        return Err(H1AttemptErr::Fatal(err));
    }

    let mut aborted_early = false;
    if send_body {
        if cfg.keep_sending_on_error {
            send_h1_body_payload(
                &mut stream,
                body,
                cfg,
                req_chunked,
                stats,
                tracer,
                progress,
                was_reused,
            )
            .await?;
        } else {
            let (s, aborted) = send_h1_body_with_early_check(
                stream,
                body,
                cfg,
                req_chunked,
                &mut read_buf,
                &cfg.http200_aliases,
                stats,
                tracer,
                progress,
                was_reused,
            )
            .await?;
            stream = s;
            aborted_early = aborted;
            if aborted_early {
                req_closed = true;
            }
        }
    }
    if !aborted_early && let Err(e) = stream.flush().await {
        let err = RcurlError::new(CurlCode::SendError, format!("flush failed: {e}"));
        if was_reused {
            return Err(H1AttemptErr::RetryFresh(err));
        }
        return Err(H1AttemptErr::Fatal(err));
    }
    stats.time_posttransfer = req_start.elapsed();

    // Read status + headers (looping past any 1xx interim responses)
    let (status_code, status_line, parsed_headers, mut raw_headers, body_prefix) = loop {
        let hdr_res = read_until_header_end(
            &mut stream,
            &mut read_buf,
            cfg.http09_allowed,
            &cfg.http200_aliases,
        )
        .await;
        let hdr_opt = match hdr_res {
            Ok(v) => v,
            Err(e) => {
                if was_reused && matches!(e.code, CurlCode::GotNothing | CurlCode::RecvError) {
                    return Err(H1AttemptErr::RetryFresh(e));
                }
                return Err(H1AttemptErr::Fatal(e));
            }
        };
        let Some((hdr_bytes, rest)) = hdr_opt else {
            // HTTP/0.9 raw response
            let mut consumer = delivery.begin_response(200, "", &[], cfg, stats)?;
            let mut wire_total = 0u64;
            if !read_buf.is_empty() {
                wire_total += read_buf.len() as u64;
                check_max_filesize(wire_total, cfg.max_filesize)?;
                tracer.data_in(stats.xfer_id, stats.conn_id, &read_buf);
                consumer.push(&read_buf)?;
            }
            read_to_eof_stream(&mut stream, &mut wire_total, &mut consumer, cfg, tracer, stats.xfer_id, stats.conn_id, progress, stats.size_upload).await?;
            stats.size_download = wire_total;
            let (body, delivered) = consumer.finish()?;
            delivery.delivered_bytes = delivered;
            return Ok((
                HttpResponse {
                    status_code: 200,
                    status_line: "HTTP/0.9 200 OK".to_string(),
                    headers: Vec::new(),
                    raw_headers: String::new(),
                    body,
                    last_modified_secs: None,
                },
                None,
            ));
        };

        let hdr_str = String::from_utf8_lossy(&hdr_bytes).to_string();
        tracer.header_in(stats.xfer_id, stats.conn_id, &hdr_str);
        let (code, sline, hdrs) = parse_http1_head(&hdr_bytes, &cfg.http200_aliases)?;
        if (100..200).contains(&code) && code != 101 {
            pre_100_raw.push_str(&hdr_str);
            read_buf = rest;
            continue;
        }
        let mut combined_raw = pre_100_raw;
        combined_raw.push_str(&hdr_str);
        if let Some(ch) = connect_headers_raw.take() {
            combined_raw = format!("{ch}{combined_raw}");
        }
        break (code, sline, hdrs, combined_raw, rest);
    };

    stats.time_starttransfer = req_start.elapsed();
    if raw_headers.is_empty() {
        raw_headers = format!("{status_line}\r\n\r\n");
    }

    let is_head = method.eq_ignore_ascii_case("HEAD");
    let no_body = is_head || matches!(status_code, 204 | 304) || (100..200).contains(&status_code);

    let is_chunked = !cfg.raw
        && parsed_headers.iter().any(|h| {
            h.name.eq_ignore_ascii_case("transfer-encoding")
                && h.value.to_ascii_lowercase().contains("chunked")
        });
    let mut parsed_cl: Option<u64> = None;
    if !cfg.ignore_content_length {
        for h in parsed_headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("content-length"))
        {
            let trimmed = h.value.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(H1AttemptErr::Fatal(RcurlError::new(
                    CurlCode::WeirdServerReply,
                    format!("Malformed Content-Length header '{}'", h.value),
                )));
            }
            let val = trimmed.parse::<u64>().map_err(|_| {
                H1AttemptErr::Fatal(RcurlError::new(
                    CurlCode::TooLarge,
                    "Content-Length header overflow",
                ))
            })?;
            if let Some(prev) = parsed_cl
                && prev != val
            {
                return Err(H1AttemptErr::Fatal(RcurlError::new(
                    CurlCode::WeirdServerReply,
                    format!("Conflicting Content-Length headers ({prev} vs {val})"),
                )));
            }
            parsed_cl = Some(val);
        }
    }
    let cl_te_ambiguous = is_chunked && parsed_cl.is_some();
    if cl_te_ambiguous && !cfg.raw {
        return Err(H1AttemptErr::Fatal(RcurlError::new(
            CurlCode::WeirdServerReply,
            "Response contains both Transfer-Encoding: chunked and Content-Length",
        )));
    }
    let content_length = if is_chunked { None } else { parsed_cl };
    if let Some(max) = cfg.max_filesize
        && let Some(cl) = content_length
        && cl > max
    {
        return Err(H1AttemptErr::Fatal(RcurlError::new(
            CurlCode::FilesizeExceeded,
            format!("Maximum file size exceeded ({cl} > {max})"),
        )));
    }
    progress.set_totals(content_length, Some(stats.size_upload));

    let resp_conn_hdr = parsed_headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("connection"))
        .map(|h| h.value.to_ascii_lowercase());
    let resp_closed = cl_te_ambiguous
        || resp_conn_hdr.as_deref().is_some_and(|v| v.contains("close"))
        || (status_line.starts_with("HTTP/1.0")
            && !resp_conn_hdr.as_deref().is_some_and(|v| v.contains("keep-alive")));

    let mut consumer = delivery.begin_response(status_code, &raw_headers, &parsed_headers, cfg, stats)?;
    let mut wire_total = 0u64;
    let (body_delimited, leftover) = if no_body {
        (true, body_prefix)
    } else if is_chunked {
        let rest = read_chunked_stream(
            &mut stream,
            body_prefix,
            &mut wire_total,
            &mut consumer,
            cfg,
            tracer,
            stats.xfer_id,
            stats.conn_id,
            progress,
            stats.size_upload,
        )
        .await?;
        (true, rest)
    } else if let Some(cl) = content_length {
        let rest = read_exact_stream(
            &mut stream,
            body_prefix,
            cl,
            &mut wire_total,
            &mut consumer,
            cfg,
            tracer,
            stats.xfer_id,
            stats.conn_id,
            progress,
            stats.size_upload,
        )
        .await?;
        (true, rest)
    } else {
        if !body_prefix.is_empty() {
            wire_total += body_prefix.len() as u64;
            check_max_filesize(wire_total, cfg.max_filesize)?;
            tracer.data_in(stats.xfer_id, stats.conn_id, &body_prefix);
            push_with_pause(&mut consumer, &body_prefix, cfg).await?;
        }
        read_to_eof_stream(
            &mut stream,
            &mut wire_total,
            &mut consumer,
            cfg,
            tracer,
            stats.xfer_id,
            stats.conn_id,
            progress,
            stats.size_upload,
        )
        .await?;
        (false, Vec::new())
    };
    stats.size_download = wire_total;
    let (body_out, delivered) = consumer.finish()?;
    delivery.delivered_bytes = delivered;

    let reusable = if proto_ver == "HTTP/1.1"
        && !cfg.no_keepalive
        && !cfg.forbid_reuse
        && body_delimited
        && leftover.is_empty()
        && !req_closed
        && !resp_closed
    {
        let now = Instant::now();
        Some(PooledH1Conn {
            stream,
            remote_ip: meta.remote_ip,
            remote_port: meta.remote_port,
            local_ip: meta.local_ip,
            local_port: meta.local_port,
            proxy_used: meta.proxy_used,
            http_connect_code: meta.http_connect_code,
            tls_capture: meta.tls_capture,
            proxy_tls_capture: meta.proxy_tls_capture,
            last_used: now,
            created_at: now,
        })
    } else {
        None
    };

    let last_modified_secs = parsed_headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("last-modified"))
        .and_then(|h| parse_http_date(&h.value));

    Ok((
        HttpResponse {
            status_code,
            status_line,
            headers: parsed_headers,
            raw_headers,
            body: body_out,
            last_modified_secs,
        },
        reusable,
    ))
}

enum Interim100 {
    Continue(String),
    NonContinue,
    Eof,
}

async fn read_interim_100(
    stream: &mut BoxedStream,
    buf: &mut Vec<u8>,
) -> Result<Interim100> {
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(pos) = find_header_end(buf) {
            let hdr = String::from_utf8_lossy(&buf[..pos]).to_string();
            let code = hdr
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|c| c.parse::<u16>().ok())
                .unwrap_or(0);
            if code == 100 {
                buf.drain(..pos);
                return Ok(Interim100::Continue(hdr));
            }
            return Ok(Interim100::NonContinue);
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| RcurlError::new(CurlCode::RecvError, format!("recv error: {e}")))?;
        if n == 0 {
            return Ok(Interim100::Eof);
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 64 * 1024 {
            return Ok(Interim100::NonContinue);
        }
    }
}

fn matches_http200_prefix(buf: &[u8], aliases: &[String]) -> bool {
    aliases.iter().any(|a| {
        !a.is_empty() && (buf.starts_with(a.as_bytes()) || a.as_bytes().starts_with(buf))
    })
}

async fn read_until_header_end(
    stream: &mut BoxedStream,
    buf: &mut Vec<u8>,
    http09_allowed: bool,
    http200_aliases: &[String],
) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut tmp = [0u8; 8192];
    let mut scan_from = 0usize;
    loop {
        if let Some(end) = find_header_end_from(buf, scan_from) {
            let hdr = buf[..end].to_vec();
            let rest = buf[end..].to_vec();
            return Ok(Some((hdr, rest)));
        }
        scan_from = buf.len().saturating_sub(3);
        if http09_allowed
            && buf.len() >= 5
            && !buf.starts_with(b"HTTP/")
            && !matches_http200_prefix(buf, http200_aliases)
        {
            return Ok(None);
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| RcurlError::new(CurlCode::RecvError, format!("recv header error: {e}")))?;
        if n == 0 {
            if buf.is_empty() {
                return Err(RcurlError::new(
                    CurlCode::GotNothing,
                    "Empty reply from server",
                ));
            }
            if http09_allowed
                && !buf.starts_with(b"HTTP/")
                && !matches_http200_prefix(buf, http200_aliases)
            {
                return Ok(None);
            }
            return Err(RcurlError::new(
                CurlCode::WeirdServerReply,
                "Unexpected EOF reading HTTP headers",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 1024 * 1024 {
            return Err(RcurlError::new(
                CurlCode::TooLarge,
                "Response headers exceeded 1 MiB limit",
            ));
        }
    }
}

fn find_header_end_from(buf: &[u8], start: usize) -> Option<usize> {
    let s = start.min(buf.len());
    if let Some(pos) = buf[s..].windows(4).position(|w| w == b"\r\n\r\n") {
        return Some(s + pos + 4);
    }
    if let Some(pos) = buf[s..].windows(2).position(|w| w == b"\n\n") {
        return Some(s + pos + 2);
    }
    None
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    find_header_end_from(buf, 0)
}

fn parse_http1_head(raw: &[u8], http200_aliases: &[String]) -> Result<(u16, String, Vec<HeaderItem>)> {
    let mut alias_override: Option<(String, Vec<u8>)> = None;
    if !http200_aliases.is_empty()
        && let Some(eol) = raw.iter().position(|&b| b == b'\n')
    {
        let status_trimmed = raw[..eol].strip_suffix(b"\r").unwrap_or(&raw[..eol]);
        if http200_aliases
            .iter()
            .any(|a| !a.is_empty() && status_trimmed.starts_with(a.as_bytes()))
        {
            let mut normalized = Vec::with_capacity(17 + raw.len() - eol);
            normalized.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
            normalized.extend_from_slice(&raw[eol + 1..]);
            alias_override = Some((
                String::from_utf8_lossy(status_trimmed).to_string(),
                normalized,
            ));
        }
    }
    let parse_buf = match &alias_override {
        Some((_, norm)) => norm.as_slice(),
        None => raw,
    };

    let mut cap = 256usize;
    loop {
        let mut headers_storage = vec![httparse::EMPTY_HEADER; cap];
        let mut req = httparse::Response::new(&mut headers_storage);
        match req.parse(parse_buf) {
            Ok(httparse::Status::Complete(_)) => {
                let code = req.code.unwrap_or(0);
                let reason = req.reason.unwrap_or("");
                let ver = if req.version == Some(0) { "1.0" } else { "1.1" };
                let status_line = match &alias_override {
                    Some((orig, _)) => orig.clone(),
                    None => format!("HTTP/{ver} {code} {reason}").trim_end().to_string(),
                };
                let headers = req
                    .headers
                    .iter()
                    .map(|h| HeaderItem {
                        name: h.name.to_string(),
                        value: String::from_utf8_lossy(h.value).trim().to_string(),
                    })
                    .collect();
                return Ok((code, status_line, headers));
            }
            Err(httparse::Error::TooManyHeaders) if cap < 4096 => {
                cap *= 2;
            }
            Ok(httparse::Status::Partial) | Err(_) => {
                return Err(RcurlError::new(
                    CurlCode::WeirdServerReply,
                    "Malformed HTTP response header",
                ));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn write_h1_body_chunk<W: AsyncWrite + Unpin>(
    stream: &mut W,
    data: &[u8],
    req_chunked: bool,
    cfg: &OperationConfig,
    stats: &mut TransferStats,
    tracer: &Tracer,
    progress: &mut ProgressReporter,
    was_reused: bool,
) -> std::result::Result<(), H1AttemptErr> {
    if data.is_empty() {
        return Ok(());
    }
    cfg.pause.wait_send_unpaused().await;
    let map_send = |e: std::io::Error| {
        let err = RcurlError::new(CurlCode::SendError, format!("send body failed: {e}"));
        if was_reused {
            H1AttemptErr::RetryFresh(err)
        } else {
            H1AttemptErr::Fatal(err)
        }
    };
    if req_chunked {
        let prefix = format!("{:x}\r\n", data.len());
        stream.write_all(prefix.as_bytes()).await.map_err(map_send)?;
        stream.write_all(data).await.map_err(map_send)?;
        stream.write_all(b"\r\n").await.map_err(map_send)?;
    } else {
        stream.write_all(data).await.map_err(map_send)?;
    }
    tracer.data_out(stats.xfer_id, stats.conn_id, data);
    stats.size_upload += data.len() as u64;
    stats.size_request += data.len() as u64;
    progress.update(0, stats.size_upload, cfg.no_buffer);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn send_h1_body_payload<W: AsyncWrite + Unpin>(
    stream: &mut W,
    body: &BodyPayload,
    cfg: &OperationConfig,
    req_chunked: bool,
    stats: &mut TransferStats,
    tracer: &Tracer,
    progress: &mut ProgressReporter,
    was_reused: bool,
) -> std::result::Result<(), H1AttemptErr> {
    progress.set_totals(None, body.known_len());
    let map_send = |e: std::io::Error| {
        let err = RcurlError::new(CurlCode::SendError, format!("send body failed: {e}"));
        if was_reused {
            H1AttemptErr::RetryFresh(err)
        } else {
            H1AttemptErr::Fatal(err)
        }
    };
    match body {
        BodyPayload::Bytes(b) => {
            for chunk in b.chunks(65536) {
                write_h1_body_chunk(stream, chunk, req_chunked, cfg, stats, tracer, progress, was_reused).await?;
            }
        }
        BodyPayload::File { path, len } => {
            let mut file = tokio::fs::File::open(path).await.map_err(|e| {
                H1AttemptErr::Fatal(RcurlError::new(
                    CurlCode::ReadError,
                    format!("failed opening upload file {}: {e}", path.display()),
                ))
            })?;
            let mut buf = vec![0u8; 65536];
            let mut sent = 0u64;
            loop {
                let n = file.read(&mut buf).await.map_err(|e| {
                    H1AttemptErr::Fatal(RcurlError::new(
                        CurlCode::ReadError,
                        format!("failed reading upload file {}: {e}", path.display()),
                    ))
                })?;
                if n == 0 {
                    break;
                }
                write_h1_body_chunk(
                    stream,
                    &buf[..n],
                    req_chunked,
                    cfg,
                    stats,
                    tracer,
                    progress,
                    was_reused,
                )
                .await?;
                sent += n as u64;
            }
            if sent != *len {
                return Err(H1AttemptErr::Fatal(RcurlError::new(
                    CurlCode::ReadError,
                    "upload file size changed during transfer",
                )));
            }
        }
        BodyPayload::Callback { .. } => {
            if let Some(cb) = &cfg.callbacks {
                let mut buf = vec![0u8; 16384];
                loop {
                    cfg.pause.wait_send_unpaused().await;
                    match cb.on_read(&mut buf)? {
                        crate::types::ReadCbResult::Bytes(0) => break,
                        crate::types::ReadCbResult::Bytes(n) => {
                            write_h1_body_chunk(
                                stream,
                                &buf[..n],
                                req_chunked,
                                cfg,
                                stats,
                                tracer,
                                progress,
                                was_reused,
                            )
                            .await?;
                        }
                        crate::types::ReadCbResult::Pause => {
                            cfg.pause.pause_send(true);
                        }
                        crate::types::ReadCbResult::Abort => {
                            return Err(H1AttemptErr::Fatal(RcurlError::from_code(
                                CurlCode::AbortedByCallback,
                            )));
                        }
                    }
                }
            }
        }
    }
    if req_chunked {
        stream.write_all(b"0\r\n").await.map_err(map_send)?;
        if let Some(cb) = &cfg.callbacks
            && cb.has_trailer()
        {
            for (k, v) in cb.on_trailer()? {
                crate::util::reject_crlf_nul(&k, "HTTP trailer name")?;
                crate::util::reject_crlf_nul(&v, "HTTP trailer value")?;
                let line = format!("{k}: {v}\r\n");
                tracer.header_out(stats.xfer_id, stats.conn_id, &line);
                stream.write_all(line.as_bytes()).await.map_err(map_send)?;
            }
        }
        stream.write_all(b"\r\n").await.map_err(map_send)?;
    }
    Ok(())
}

/// Streams HTTP/1 body while monitoring the response half for early `>= 300` status
/// when `--keep-sending-on-error` is disabled.
#[allow(clippy::too_many_arguments)]
async fn send_h1_body_with_early_check(
    stream: BoxedStream,
    body: &BodyPayload,
    cfg: &OperationConfig,
    req_chunked: bool,
    read_buf: &mut Vec<u8>,
    http200_aliases: &[String],
    stats: &mut TransferStats,
    tracer: &Tracer,
    progress: &mut ProgressReporter,
    was_reused: bool,
) -> std::result::Result<(BoxedStream, bool), H1AttemptErr> {
    let (mut rh, mut wh) = tokio::io::split(stream);
    let mut tmp = vec![0u8; 8192];
    let mut checked_pos = 0usize;
    let mut read_done = false;
    let mut aborted_early = false;
    let send_res = {
        let send_fut = send_h1_body_payload(
            &mut wh,
            body,
            cfg,
            req_chunked,
            stats,
            tracer,
            progress,
            was_reused,
        );
        tokio::pin!(send_fut);
        loop {
            if read_done {
                break (&mut send_fut).await;
            }
            tokio::select! {
                res = &mut send_fut => break res,
                r = rh.read(&mut tmp) => {
                    match r {
                        Ok(0) => {
                            read_done = true;
                        }
                        Ok(n) => {
                            read_buf.extend_from_slice(&tmp[..n]);
                            while let Some(end_rel) = find_header_end(&read_buf[checked_pos..]) {
                                let hdr_slice = &read_buf[checked_pos..checked_pos + end_rel];
                                if let Ok((code, _, _)) = parse_http1_head(hdr_slice, http200_aliases) {
                                    if (100..200).contains(&code) && code != 101 {
                                        checked_pos += end_rel;
                                        continue;
                                    }
                                    if code >= 300 {
                                        aborted_early = true;
                                        break;
                                    }
                                }
                                checked_pos += end_rel;
                            }
                            if aborted_early {
                                break Ok(());
                            }
                        }
                        Err(_) => {
                            read_done = true;
                        }
                    }
                }
            }
        }
    };
    let mut reunited = rh.unsplit(wh);
    if aborted_early {
        return Ok((reunited, true));
    }
    if let Err(err) = send_res {
        // If write failed (e.g. server closed upload pipe after sending an error response), try reading headers.
        if !read_done && find_header_end(&read_buf[checked_pos..]).is_none() {
            while let Ok(Ok(n)) = tokio::time::timeout(
                Duration::from_millis(200),
                reunited.read(&mut tmp),
            ).await {
                if n == 0 {
                    break;
                }
                read_buf.extend_from_slice(&tmp[..n]);
                if find_header_end(&read_buf[checked_pos..]).is_some() {
                    break;
                }
            }
        }
        if find_header_end(&read_buf[checked_pos..]).is_some() {
            return Ok((reunited, true));
        }
        return Err(err);
    }
    Ok((reunited, false))
}

#[allow(clippy::too_many_arguments)]
async fn read_exact_stream(
    stream: &mut BoxedStream,
    prefix: Vec<u8>,
    len: u64,
    wire_total: &mut u64,
    consumer: &mut StreamBodyConsumer<'_, '_>,
    cfg: &OperationConfig,
    tracer: &Tracer,
    xfer_id: u64,
    conn_id: u64,
    progress: &mut ProgressReporter,
    uploaded: u64,
) -> Result<Vec<u8>> {
    let take = prefix.len().min(len as usize);
    let mut tracker = SpeedMonitor::new(cfg.speed_limit, cfg.speed_time);
    if take > 0 {
        *wire_total += take as u64;
        check_max_filesize(*wire_total, cfg.max_filesize)?;
        tracer.data_in(xfer_id, conn_id, &prefix[..take]);
        push_with_pause(consumer, &prefix[..take], cfg).await?;
        tracker.record(take as u64)?;
        progress.update(*wire_total, uploaded, cfg.no_buffer);
    }
    let leftover = if prefix.len() > take {
        prefix[take..].to_vec()
    } else {
        Vec::new()
    };

    let mut tmp = vec![0u8; 65536];
    while *wire_total < len {
        let need = ((len - *wire_total) as usize).min(tmp.len());
        let n = stream
            .read(&mut tmp[..need])
            .await
            .map_err(|e| RcurlError::new(CurlCode::RecvError, format!("recv body error: {e}")))?;
        if n == 0 {
            return Err(RcurlError::new(
                CurlCode::PartialFile,
                format!("transfer closed with {} bytes remaining to read", len - *wire_total),
            ));
        }
        *wire_total += n as u64;
        check_max_filesize(*wire_total, cfg.max_filesize)?;
        tracer.data_in(xfer_id, conn_id, &tmp[..n]);
        push_with_pause(consumer, &tmp[..n], cfg).await?;
        tracker.record(n as u64)?;
        progress.update(*wire_total, uploaded, cfg.no_buffer);
    }
    Ok(leftover)
}

#[allow(clippy::too_many_arguments)]
async fn read_to_eof_stream(
    stream: &mut BoxedStream,
    wire_total: &mut u64,
    consumer: &mut StreamBodyConsumer<'_, '_>,
    cfg: &OperationConfig,
    tracer: &Tracer,
    xfer_id: u64,
    conn_id: u64,
    progress: &mut ProgressReporter,
    uploaded: u64,
) -> Result<()> {
    let mut tracker = SpeedMonitor::new(cfg.speed_limit, cfg.speed_time);
    tracker.record(*wire_total)?;
    let mut tmp = vec![0u8; 65536];
    loop {
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| RcurlError::new(CurlCode::RecvError, format!("recv error: {e}")))?;
        if n == 0 {
            break;
        }
        *wire_total += n as u64;
        check_max_filesize(*wire_total, cfg.max_filesize)?;
        tracer.data_in(xfer_id, conn_id, &tmp[..n]);
        push_with_pause(consumer, &tmp[..n], cfg).await?;
        tracker.record(n as u64)?;
        progress.update(*wire_total, uploaded, cfg.no_buffer);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn read_chunked_stream(
    stream: &mut BoxedStream,
    mut buf: Vec<u8>,
    wire_total: &mut u64,
    consumer: &mut StreamBodyConsumer<'_, '_>,
    cfg: &OperationConfig,
    tracer: &Tracer,
    xfer_id: u64,
    conn_id: u64,
    progress: &mut ProgressReporter,
    uploaded: u64,
) -> Result<Vec<u8>> {
    let mut tracker = SpeedMonitor::new(cfg.speed_limit, cfg.speed_time);
    let mut tmp = vec![0u8; 65536];

    loop {
        // Read chunk size line (bounded to 64 KiB)
        let mut scan_from = 0usize;
        let line_end = loop {
            let s = scan_from.min(buf.len());
            if let Some(pos) = buf[s..].windows(2).position(|w| w == b"\r\n") {
                break s + pos;
            }
            if buf.len() > 64 * 1024 {
                return Err(RcurlError::new(
                    CurlCode::TooLarge,
                    "HTTP chunk size line exceeded 64 KiB limit",
                ));
            }
            scan_from = buf.len().saturating_sub(1);
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| RcurlError::new(CurlCode::RecvError, format!("chunk read error: {e}")))?;
            if n == 0 {
                return Err(RcurlError::new(CurlCode::PartialFile, "unexpected EOF in chunked encoding"));
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let size_line = String::from_utf8_lossy(&buf[..line_end]).to_string();
        buf.drain(..line_end + 2);
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(hex_part, 16).map_err(|_| {
            RcurlError::new(
                CurlCode::BadContentEncoding,
                format!("invalid chunk size '{hex_part}'"),
            )
        })?;

        if chunk_size == 0 {
            // Consume trailing empty line or optional trailer block (bounded to 1 MiB)
            let mut tr_scan = 0usize;
            loop {
                if buf.starts_with(b"\r\n") {
                    buf.drain(..2);
                    break;
                }
                if buf.starts_with(b"\n") {
                    buf.drain(..1);
                    break;
                }
                let s = tr_scan.min(buf.len());
                if let Some(pos) = buf[s..].windows(4).position(|w| w == b"\r\n\r\n") {
                    buf.drain(..s + pos + 4);
                    break;
                }
                if buf.len() > 1024 * 1024 {
                    return Err(RcurlError::new(
                        CurlCode::TooLarge,
                        "HTTP chunked trailers exceeded 1 MiB limit",
                    ));
                }
                tr_scan = buf.len().saturating_sub(3);
                let n = stream.read(&mut tmp).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            break;
        }

        // Emit available buffered bytes up to chunk_size first, then stream remaining directly
        let mut remaining_in_chunk = chunk_size;
        while remaining_in_chunk > 0 {
            if !buf.is_empty() {
                let take = buf.len().min(remaining_in_chunk);
                *wire_total += take as u64;
                check_max_filesize(*wire_total, cfg.max_filesize)?;
                tracer.data_in(xfer_id, conn_id, &buf[..take]);
                push_with_pause(consumer, &buf[..take], cfg).await?;
                tracker.record(take as u64)?;
                progress.update(*wire_total, uploaded, cfg.no_buffer);
                buf.drain(..take);
                remaining_in_chunk -= take;
                continue;
            }
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| RcurlError::new(CurlCode::RecvError, format!("chunk data error: {e}")))?;
            if n == 0 {
                return Err(RcurlError::new(CurlCode::PartialFile, "unexpected EOF inside chunk"));
            }
            let take = n.min(remaining_in_chunk);
            *wire_total += take as u64;
            check_max_filesize(*wire_total, cfg.max_filesize)?;
            tracer.data_in(xfer_id, conn_id, &tmp[..take]);
            push_with_pause(consumer, &tmp[..take], cfg).await?;
            tracker.record(take as u64)?;
            progress.update(*wire_total, uploaded, cfg.no_buffer);
            remaining_in_chunk -= take;
            if n > take {
                buf.extend_from_slice(&tmp[take..n]);
            }
        }

        // Consume chunk-terminating CRLF (or LF)
        while buf.is_empty() {
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| RcurlError::new(CurlCode::RecvError, format!("chunk CRLF read error: {e}")))?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        if buf.starts_with(b"\r\n") {
            buf.drain(..2);
        } else if buf.starts_with(b"\r") {
            while buf.len() < 2 {
                let n = stream.read(&mut tmp).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            if buf.starts_with(b"\r\n") {
                buf.drain(..2);
            } else {
                buf.drain(..1);
            }
        } else if buf.starts_with(b"\n") {
            buf.drain(..1);
        }
    }

    Ok(buf)
}

#[allow(clippy::too_many_arguments)]
async fn send_http2_on_client<'a, 'h, 'obj>(
    client: &mut h2::client::SendRequest<Bytes>,
    url: &Url,
    method: &str,
    headers: &[(String, String)],
    body: &BodyPayload,
    cfg: &OperationConfig,
    delivery: &mut DeliveryCtx<'a, 'h, 'obj>,
    tracer: &Tracer,
    progress: &mut ProgressReporter,
    stats: &mut TransferStats,
    req_start: Instant,
) -> Result<HttpResponse> {
    let mut ready_client = client
        .clone()
        .ready()
        .await
        .map_err(|e| RcurlError::new(CurlCode::Http2Stream, format!("HTTP/2 connection closed: {e}")))?;

    let method_parsed = Method::from_bytes(method.as_bytes()).map_err(|_| {
        RcurlError::new(CurlCode::BadFunctionArgument, format!("invalid HTTP method '{method}'"))
    })?;

    let mut uri_clean = url.clone();
    let _ = uri_clean.set_username("");
    let _ = uri_clean.set_password(None);
    uri_clean.set_fragment(None);

    let mut req_builder = http::Request::builder()
        .method(method_parsed)
        .uri(uri_clean.as_str());

    let mut out_trace = format!("{method} {} HTTP/2\r\n", url.path());
    for (k, v) in headers {
        let kl = k.to_ascii_lowercase();
        if matches!(
            kl.as_str(),
            "host" | "connection" | "keep-alive" | "transfer-encoding" | "upgrade" | "proxy-connection"
        ) {
            continue;
        }
        out_trace.push_str(&format!("{k}: {v}\r\n"));
        req_builder = req_builder.header(k.as_str(), v.as_str());
    }
    out_trace.push_str("\r\n");
    tracer.header_out(stats.xfer_id, stats.conn_id, &out_trace);
    stats.size_request += out_trace.len() as u64;

    let req = req_builder
        .body(())
        .map_err(|e| RcurlError::new(CurlCode::UrlMalformat, format!("HTTP/2 request error: {e}")))?;

    stats.time_pretransfer = req_start.elapsed();
    let has_body = !body.is_empty();
    let end_of_stream = !has_body;
    let (mut resp_fut, mut send_stream) = ready_client
        .send_request(req, end_of_stream)
        .map_err(|e| RcurlError::new(CurlCode::Http2Stream, format!("HTTP/2 send error: {e}")))?;
    let mut push_promises = if cfg.callbacks.as_ref().is_some_and(|c| c.has_push()) {
        Some(resp_fut.push_promises())
    } else {
        None
    };

    let resp = if has_body {
        if cfg.keep_sending_on_error {
            send_h2_body_payload(
                &mut send_stream,
                body,
                cfg,
                stats,
                tracer,
                progress,
            )
            .await?;
            stats.time_posttransfer = req_start.elapsed();
            resp_fut
                .await
                .map_err(|e| RcurlError::new(CurlCode::Http2Stream, format!("HTTP/2 response error: {e}")))?
        } else {
            tokio::pin!(resp_fut);
            let mut reset_stream = false;
            let r = {
                let send_fut = send_h2_body_payload(
                    &mut send_stream,
                    body,
                    cfg,
                    stats,
                    tracer,
                    progress,
                );
                tokio::pin!(send_fut);
                let mut send_done = false;
                loop {
                    if send_done {
                        break (&mut resp_fut).await.map_err(|e| {
                            RcurlError::new(CurlCode::Http2Stream, format!("HTTP/2 response error: {e}"))
                        })?;
                    }
                    tokio::select! {
                        res = &mut send_fut => {
                            res?;
                            send_done = true;
                        }
                        r = &mut resp_fut => {
                            let resp = r.map_err(|e| {
                                RcurlError::new(CurlCode::Http2Stream, format!("HTTP/2 response error: {e}"))
                            })?;
                            if resp.status().as_u16() >= 300 {
                                reset_stream = true;
                                break resp;
                            }
                            (&mut send_fut).await?;
                            break resp;
                        }
                    }
                }
            };
            if reset_stream {
                send_stream.send_reset(h2::Reason::CANCEL);
            }
            stats.time_posttransfer = req_start.elapsed();
            r
        }
    } else {
        stats.time_posttransfer = req_start.elapsed();
        resp_fut
            .await
            .map_err(|e| RcurlError::new(CurlCode::Http2Stream, format!("HTTP/2 response error: {e}")))?
    };

    stats.time_starttransfer = req_start.elapsed();
    let status_code = resp.status().as_u16();
    let status_line = format!("HTTP/2 {status_code}");

    let mut raw_headers = format!("{status_line}\r\n");
    let mut parsed_headers = Vec::new();
    for (k, v) in resp.headers() {
        let val = v.to_str().unwrap_or("");
        raw_headers.push_str(&format!("{}: {}\r\n", k.as_str(), val));
        parsed_headers.push(HeaderItem {
            name: k.as_str().to_string(),
            value: val.to_string(),
        });
    }
    raw_headers.push_str("\r\n");
    tracer.header_in(stats.xfer_id, stats.conn_id, &raw_headers);

    let content_length = if cfg.ignore_content_length {
        None
    } else {
        parsed_headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("content-length"))
            .and_then(|h| h.value.trim().parse::<u64>().ok())
    };
    if let Some(max) = cfg.max_filesize
        && let Some(cl) = content_length
        && cl > max
    {
        return Err(RcurlError::new(
            CurlCode::FilesizeExceeded,
            format!("Maximum file size exceeded ({cl} > {max})"),
        ));
    }
    progress.set_totals(content_length, Some(stats.size_upload));

    let mut consumer =
        delivery.begin_response(status_code, &raw_headers, &parsed_headers, cfg, stats)?;
    let mut wire_total = 0u64;
    let mut recv_body = resp.into_body();
    let mut tracker = SpeedMonitor::new(cfg.speed_limit, cfg.speed_time);
    let mut push_tasks: Vec<tokio::task::JoinHandle<Result<()>>> = Vec::new();
    let mut pushes_done = push_promises.is_none();
    loop {
        if let Some(pp_stream) = push_promises.as_mut()
            && !pushes_done
        {
            tokio::select! {
                chunk_opt = recv_body.data() => {
                    let Some(chunk) = chunk_opt else {
                        break;
                    };
                    let chunk = chunk.map_err(|e| {
                        RcurlError::new(CurlCode::Http2Stream, format!("HTTP/2 data error: {e}"))
                    })?;
                    wire_total += chunk.len() as u64;
                    check_max_filesize(wire_total, cfg.max_filesize)?;
                    tracer.data_in(stats.xfer_id, stats.conn_id, &chunk);
                    push_with_pause(&mut consumer, &chunk, cfg).await?;
                    let _ = recv_body.flow_control().release_capacity(chunk.len());
                    tracker.record(chunk.len() as u64)?;
                    progress.update(wire_total, stats.size_upload, cfg.no_buffer);
                }
                pp_opt = pp_stream.push_promise() => {
                    match pp_opt {
                        Some(Ok(pp)) => {
                            if let Some(handle) = handle_h2_push_promise(pp, cfg, tracer)? {
                                push_tasks.push(handle);
                            }
                        }
                        Some(Err(_)) | None => {
                            pushes_done = true;
                        }
                    }
                }
            }
        } else {
            let Some(chunk) = recv_body.data().await else {
                break;
            };
            let chunk = chunk.map_err(|e| {
                RcurlError::new(CurlCode::Http2Stream, format!("HTTP/2 data error: {e}"))
            })?;
            wire_total += chunk.len() as u64;
            check_max_filesize(wire_total, cfg.max_filesize)?;
            tracer.data_in(stats.xfer_id, stats.conn_id, &chunk);
            push_with_pause(&mut consumer, &chunk, cfg).await?;
            let _ = recv_body.flow_control().release_capacity(chunk.len());
            tracker.record(chunk.len() as u64)?;
            progress.update(wire_total, stats.size_upload, cfg.no_buffer);
        }
    }
    if let Some(pp_stream) = push_promises.as_mut()
        && !pushes_done
    {
        use futures_util::FutureExt;
        while let Some(res) = pp_stream.push_promise().now_or_never() {
            match res {
                Some(Ok(pp)) => {
                    if let Some(handle) = handle_h2_push_promise(pp, cfg, tracer)? {
                        push_tasks.push(handle);
                    }
                }
                _ => break,
            }
        }
    }
    for task in push_tasks {
        let _ = task.await;
    }
    stats.size_download = wire_total;
    let (body_out, delivered) = consumer.finish()?;
    delivery.delivered_bytes = delivered;

    let last_modified_secs = parsed_headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("last-modified"))
        .and_then(|h| parse_http_date(&h.value));

    Ok(HttpResponse {
        status_code,
        status_line,
        headers: parsed_headers,
        raw_headers,
        body: body_out,
        last_modified_secs,
    })
}

#[allow(clippy::too_many_arguments)]
async fn send_h2_chunk(
    send_stream: &mut h2::SendStream<Bytes>,
    mut data: &[u8],
    eof_after: bool,
    is_first: &mut bool,
    cfg: &OperationConfig,
    stats: &mut TransferStats,
    tracer: &Tracer,
    progress: &mut ProgressReporter,
) -> Result<()> {
    while !data.is_empty() {
        cfg.pause.wait_send_unpaused().await;
        let remaining = data.len();
        send_stream.reserve_capacity(remaining.min(65536));
        let avail = if send_stream.capacity() > 0 {
            send_stream.capacity()
        } else if *is_first {
            // Initial chunk avoids `h2` pending-open deadlock if SETTINGS hasn't opened stream yet.
            remaining.min(16384)
        } else {
            match futures_util::future::poll_fn(|cx| send_stream.poll_capacity(cx)).await {
                Some(Ok(n)) if n > 0 => n,
                Some(Ok(_)) => continue,
                Some(Err(e)) => {
                    return Err(RcurlError::new(
                        CurlCode::Http2Stream,
                        format!("HTTP/2 flow control error: {e}"),
                    ));
                }
                None => {
                    return Err(RcurlError::new(
                        CurlCode::Http2Stream,
                        "HTTP/2 stream reset during upload",
                    ));
                }
            }
        };
        *is_first = false;
        let grant = avail.min(remaining);
        let eos = eof_after && grant == remaining;
        send_stream
            .send_data(Bytes::copy_from_slice(&data[..grant]), eos)
            .map_err(|e| RcurlError::new(CurlCode::Http2Stream, format!("HTTP/2 body error: {e}")))?;
        tracer.data_out(stats.xfer_id, stats.conn_id, &data[..grant]);
        stats.size_upload += grant as u64;
        stats.size_request += grant as u64;
        progress.update(0, stats.size_upload, cfg.no_buffer);
        data = &data[grant..];
    }
    Ok(())
}

async fn send_h2_body_payload(
    send_stream: &mut h2::SendStream<Bytes>,
    body: &BodyPayload,
    cfg: &OperationConfig,
    stats: &mut TransferStats,
    tracer: &Tracer,
    progress: &mut ProgressReporter,
) -> Result<()> {
    progress.set_totals(None, body.known_len());
    let has_trailer = cfg.callbacks.as_ref().is_some_and(|c| c.has_trailer());
    let mut is_first = true;
    match body {
        BodyPayload::Bytes(b) => {
            send_h2_chunk(send_stream, b, !has_trailer, &mut is_first, cfg, stats, tracer, progress).await?;
        }
        BodyPayload::File { path, len } => {
            let mut file = tokio::fs::File::open(path).await.map_err(|e| {
                RcurlError::new(
                    CurlCode::ReadError,
                    format!("failed opening upload file {}: {e}", path.display()),
                )
            })?;
            let mut buf = vec![0u8; 65536];
            let mut next_buf = vec![0u8; 65536];
            let mut sent = 0u64;
            let mut pending_len = file.read(&mut buf).await.map_err(|e| {
                RcurlError::new(
                    CurlCode::ReadError,
                    format!("failed reading upload file {}: {e}", path.display()),
                )
            })?;
            while pending_len > 0 {
                let next_len = file.read(&mut next_buf).await.map_err(|e| {
                    RcurlError::new(
                        CurlCode::ReadError,
                        format!("failed reading upload file {}: {e}", path.display()),
                    )
                })?;
                let eof_after = !has_trailer && next_len == 0;
                send_h2_chunk(
                    send_stream,
                    &buf[..pending_len],
                    eof_after,
                    &mut is_first,
                    cfg,
                    stats,
                    tracer,
                    progress,
                )
                .await?;
                sent += pending_len as u64;
                std::mem::swap(&mut buf, &mut next_buf);
                pending_len = next_len;
            }
            if sent != *len {
                return Err(RcurlError::new(
                    CurlCode::ReadError,
                    "upload file size changed during transfer",
                ));
            }
        }
        BodyPayload::Callback { .. } => {
            if let Some(cb) = &cfg.callbacks {
                let mut buf = vec![0u8; 16384];
                loop {
                    cfg.pause.wait_send_unpaused().await;
                    match cb.on_read(&mut buf)? {
                        crate::types::ReadCbResult::Bytes(0) => break,
                        crate::types::ReadCbResult::Bytes(n) => {
                            send_h2_chunk(
                                send_stream,
                                &buf[..n],
                                false,
                                &mut is_first,
                                cfg,
                                stats,
                                tracer,
                                progress,
                            )
                            .await?;
                        }
                        crate::types::ReadCbResult::Pause => cfg.pause.pause_send(true),
                        crate::types::ReadCbResult::Abort => {
                            return Err(RcurlError::from_code(CurlCode::AbortedByCallback));
                        }
                    }
                }
            }
            if !has_trailer {
                send_stream
                    .send_data(Bytes::new(), true)
                    .map_err(|e| RcurlError::new(CurlCode::Http2Stream, format!("HTTP/2 finish error: {e}")))?;
            }
        }
    }
    if has_trailer
        && let Some(cb) = &cfg.callbacks
    {
        let mut hmap = http::HeaderMap::new();
        for (k, v) in cb.on_trailer()? {
            if let (Ok(hn), Ok(hv)) = (
                http::header::HeaderName::from_lowercase(k.to_ascii_lowercase().as_bytes()),
                http::header::HeaderValue::from_str(&v),
            ) {
                hmap.insert(hn, hv);
            }
        }
        if hmap.is_empty() {
            send_stream
                .send_data(Bytes::new(), true)
                .map_err(|e| RcurlError::new(CurlCode::Http2Stream, format!("HTTP/2 finish error: {e}")))?;
        } else {
            send_stream
                .send_trailers(hmap)
                .map_err(|e| RcurlError::new(CurlCode::Http2Stream, format!("HTTP/2 trailer error: {e}")))?;
        }
    }
    Ok(())
}

async fn push_with_pause(
    consumer: &mut StreamBodyConsumer<'_, '_>,
    chunk: &[u8],
    cfg: &OperationConfig,
) -> Result<()> {
    loop {
        cfg.pause.wait_recv_unpaused().await;
        match consumer.push(chunk) {
            Ok(()) => return Ok(()),
            Err(e) if e.code == CurlCode::Again => continue,
            Err(e) => return Err(e),
        }
    }
}

fn rewind_upload_if_needed(cfg: &OperationConfig, body: &BodyPayload) -> Result<()> {
    if !matches!(body, BodyPayload::Callback { .. }) || body.is_empty() {
        return Ok(());
    }
    if let Some(cb) = &cfg.callbacks
        && cb.has_seek()
        && cb.on_seek(0, 0) == 0
    {
        return Ok(());
    }
    Err(RcurlError::from_code(CurlCode::SendFailRewind))
}

fn handle_h2_push_promise(
    pp: h2::client::PushPromise,
    cfg: &OperationConfig,
    _tracer: &Tracer,
) -> Result<Option<tokio::task::JoinHandle<Result<()>>>> {
    let Some(parent_cb) = &cfg.callbacks else {
        return Ok(None);
    };
    let (req, resp_fut) = pp.into_parts();
    let mut hdrs = Vec::new();
    hdrs.push((":method".to_string(), req.method().as_str().to_string()));
    hdrs.push((":path".to_string(), req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/").to_string()));
    if let Some(s) = req.uri().scheme_str() {
        hdrs.push((":scheme".to_string(), s.to_string()));
    }
    if let Some(a) = req.uri().authority() {
        hdrs.push((":authority".to_string(), a.as_str().to_string()));
    }
    for (k, v) in req.headers() {
        hdrs.push((
            k.as_str().to_string(),
            String::from_utf8_lossy(v.as_bytes()).to_string(),
        ));
    }
    let Some((decision, child_cb, child_pause)) = parent_cb.on_push_promise(&hdrs) else {
        return Ok(None);
    };
    match decision {
        crate::types::PushDecision::Deny => Ok(None),
        crate::types::PushDecision::ErrorOut => Err(RcurlError::new(
            CurlCode::Http2Stream,
            "HTTP/2 push rejected with CURL_PUSH_ERROROUT",
        )),
        crate::types::PushDecision::Ok => {
            let handle = tokio::spawn(async move {
                let Ok(resp) = resp_fut.await else {
                    child_cb.on_push_finish(CurlCode::Http2Stream.code(), 0);
                    return Ok(());
                };
                let mut raw_h = format!("HTTP/2 {}\r\n", resp.status().as_u16());
                for (k, v) in resp.headers() {
                    raw_h.push_str(&format!("{}: {}\r\n", k.as_str(), v.to_str().unwrap_or("")));
                }
                raw_h.push_str("\r\n");
                if let Err(e) = child_cb.on_push_headers(&raw_h) {
                    child_cb.on_push_finish(e.code.code(), 0);
                    return Ok(());
                }
                let mut recv = resp.into_body();
                let mut total = 0u64;
                while let Some(chunk_res) = recv.data().await {
                    let Ok(chunk) = chunk_res else {
                        child_cb.on_push_finish(CurlCode::Http2Stream.code(), total);
                        return Ok(());
                    };
                    total += chunk.len() as u64;
                    let _ = recv.flow_control().release_capacity(chunk.len());
                    loop {
                        child_pause.wait_recv_unpaused().await;
                        match child_cb.on_push_body(&chunk) {
                            Ok(()) => break,
                            Err(e) if e.code == CurlCode::Again => continue,
                            Err(e) => {
                                child_cb.on_push_finish(e.code.code(), total);
                                return Ok(());
                            }
                        }
                    }
                }
                child_cb.on_push_finish(CurlCode::Ok.code(), total);
                Ok(())
            });
            Ok(Some(handle))
        }
    }
}

fn check_max_filesize(current: u64, max: Option<u64>) -> Result<()> {
    if let Some(m) = max
        && current > m
    {
        return Err(RcurlError::new(
            CurlCode::FilesizeExceeded,
            format!("Maximum file size exceeded ({current} > {m})"),
        ));
    }
    Ok(())
}

fn raw_path_and_query(input: &str, parsed: &Url) -> String {
    if let Some(idx) = input.find("://") {
        let rest = &input[idx + 3..];
        if let Some(slash) = rest.find('/') {
            let path_part = &rest[slash..];
            return path_part.split('#').next().unwrap_or("/").to_string();
        }
    }
    match parsed.query() {
        Some(q) => format!("{}?{q}", parsed.path()),
        None => parsed.path().to_string(),
    }
}
