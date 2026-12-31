use crate::config::{expand_variables_checked, parse_config_file, set_variable};
use crate::cookie::parse_http_date;
use crate::error::{CurlCode, RcurlError, Result};
use crate::net::parse_proxy_url;
use crate::tls::{dump_embedded_ca_pem, format_crypto_provider_info};
use crate::types::{
    AuthPreference, ClobberMode, ConnectToEntry, DataPart, DataPartKind, FailMode, FtpCccMode,
    FtpMethod, FtpSslLevel, GlobalConfig, HttpVersionPref, IpVersionPref, OperationConfig,
    ProgressMode, ProxyKind, ResolveEntry, ResumeOffset, TimeCondKind, TlsVersionPref, TraceMode,
    UrlTarget,
};
use crate::mime::parse_form_arg;
use crate::util::{parse_byte_size, parse_transfer_rate};
use std::collections::VecDeque;
use std::fs;
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

#[derive(Debug)]
pub enum CliAction {
    Run(GlobalConfig),
    ExitOk(String),
}

struct ParseState {
    global: GlobalConfig,
    url_idx: usize,
    out_idx: usize,
    ul_idx: usize,
    config_depth: usize,
    arg_opt_count: usize,
}

impl ParseState {
    fn new(disable_curlrc: bool) -> Self {
        let global = GlobalConfig {
            disable_curlrc,
            ..GlobalConfig::default()
        };
        Self {
            global,
            url_idx: 0,
            out_idx: 0,
            ul_idx: 0,
            config_depth: 0,
            arg_opt_count: 0,
        }
    }

    fn current_op(&mut self) -> &mut OperationConfig {
        self.global.operations.last_mut().unwrap()
    }

    fn ensure_slot(&mut self, idx: usize) -> &mut UrlTarget {
        let op = self.current_op();
        while op.targets.len() <= idx {
            op.targets.push(UrlTarget {
                url: String::new(),
                output: None,
                remote_name: false,
                upload_file: None,
                globoff: false,
            });
        }
        &mut op.targets[idx]
    }

    fn push_url(&mut self, url: String) {
        self.push_url_ex(url, false, false);
    }

    fn push_url_ex(&mut self, url: String, remote_name: bool, globoff: bool) {
        let idx = self.url_idx;
        let slot = self.ensure_slot(idx);
        slot.url = url;
        if remote_name {
            slot.remote_name = true;
        }
        if globoff {
            slot.globoff = true;
        }
        self.url_idx += 1;
    }

    fn push_output(&mut self, out: String) {
        let idx = self.out_idx;
        self.ensure_slot(idx).output = Some(out);
        self.out_idx += 1;
    }

    fn push_remote_name(&mut self, enabled: bool) {
        let idx = self.out_idx;
        self.ensure_slot(idx).remote_name = enabled;
        self.out_idx += 1;
    }

    fn push_upload(&mut self, file: String) {
        let idx = self.ul_idx;
        self.ensure_slot(idx).upload_file = Some(file);
        self.ul_idx += 1;
    }

    fn next_operation(&mut self) {
        if let Some(last) = self.global.operations.last()
            && !last.targets.is_empty()
        {
            self.global.operations.push(OperationConfig::default());
            self.url_idx = 0;
            self.out_idx = 0;
            self.ul_idx = 0;
        }
    }
}

pub fn parse_cli_args(args: &[String]) -> Result<CliAction> {
    let disable_rc = args
        .first()
        .is_some_and(|a| a == "-q" || a == "--disable");
    let mut state = ParseState::new(disable_rc);

    if !disable_rc {
        let rc_tokens = parse_config_file(None)?;
        for tok in rc_tokens {
            state.arg_opt_count = 0;
            let mut q = VecDeque::new();
            if let Some(p) = tok.param {
                q.push_back(p);
            }
            if let Some(action) = apply_option(&mut state, &tok.option, &mut q, true)? {
                return Ok(action);
            }
        }
    }

    let mut queue: VecDeque<String> = args.iter().cloned().collect();
    let mut only_urls = false;

    while let Some(arg) = queue.pop_front() {
        state.arg_opt_count = 0;
        if only_urls {
            state.push_url(arg);
            continue;
        }
        if arg == "--" {
            only_urls = true;
            continue;
        }
        if arg == "-:" {
            state.next_operation();
            continue;
        }
        if arg.starts_with("--") {
            let (opt, inline_val) = match arg.split_once('=') {
                Some((o, v)) => (o.to_string(), Some(v.to_string())),
                None => (arg, None),
            };
            if let Some(val) = inline_val {
                queue.push_front(val);
            }
            if let Some(action) = apply_option(&mut state, &opt, &mut queue, false)? {
                return Ok(action);
            }
        } else if arg.starts_with('-') && arg.len() > 1 {
            let chars: Vec<char> = arg[1..].chars().collect();
            let mut idx = 0usize;
            while idx < chars.len() {
                let ch = chars[idx];
                let short_opt = format!("-{ch}");
                if short_takes_arg(ch) {
                    if idx + 1 < chars.len() {
                        let rest: String = chars[idx + 1..].iter().collect();
                        queue.push_front(rest);
                    }
                    if let Some(action) = apply_option(&mut state, &short_opt, &mut queue, false)? {
                        return Ok(action);
                    }
                    break;
                } else {
                    if let Some(action) = apply_option(&mut state, &short_opt, &mut queue, false)? {
                        return Ok(action);
                    }
                    idx += 1;
                }
            }
        } else {
            state.push_url(arg);
        }
    }

    for op in &mut state.global.operations {
        op.targets.retain(|t| !t.url.is_empty());
    }
    state.global.operations.retain(|op| !op.targets.is_empty());

    if state.global.dump_ca_embed {
        return Ok(CliAction::ExitOk(dump_embedded_ca_pem()));
    }

    if state.global.operations.is_empty() {
        return Err(RcurlError::new(
            CurlCode::UrlMalformat,
            "no URL specified! Try 'rcurl --help' for more information.",
        ));
    }

    Ok(CliAction::Run(state.global))
}

fn short_takes_arg(ch: char) -> bool {
    matches!(
        ch,
        'A' | 'b' | 'c' | 'C' | 'd' | 'D' | 'e' | 'E' | 'F' | 'H' | 'K' | 'm' | 'o' | 'P' | 'Q'
            | 'r' | 't' | 'T' | 'u' | 'U' | 'w' | 'x' | 'X' | 'y' | 'Y' | 'z'
    )
}

fn need_param(opt: &str, queue: &mut VecDeque<String>) -> Result<String> {
    queue.pop_front().ok_or_else(|| {
        RcurlError::new(
            CurlCode::BadFunctionArgument,
            format!("option {opt}: requires parameter"),
        )
    })
}

fn apply_option(
    state: &mut ParseState,
    raw_opt: &str,
    queue: &mut VecDeque<String>,
    from_config: bool,
) -> Result<Option<CliAction>> {
    if let Some(opt_rest) = raw_opt.strip_prefix("--expand-") {
        let raw_val = need_param(raw_opt, queue)?;
        let expanded = expand_variables_checked(&raw_val, &state.global.variables)?;
        let mut inner_q = VecDeque::new();
        inner_q.push_back(expanded);
        let target_opt = format!("--{opt_rest}");
        return apply_option(state, &target_opt, &mut inner_q, from_config);
    }
    let (opt, negated) = if let Some(rest) = raw_opt.strip_prefix("--no-") {
        (format!("--{rest}"), true)
    } else {
        (raw_opt.to_string(), false)
    };
    let flag_val = !negated;

    match opt.as_str() {
        "-h" | "--help" => {
            let topic = if !from_config { queue.pop_front() } else { None };
            return Ok(Some(CliAction::ExitOk(render_help(topic.as_deref()))));
        }
        "-V" | "--version" => {
            return Ok(Some(CliAction::ExitOk(render_version())));
        }
        "-M" | "--manual" => {
            return Ok(Some(CliAction::ExitOk(render_manual())));
        }
        "--dump-ca-embed" => {
            state.global.dump_ca_embed = true;
        }
        "-q" | "--disable" => {
            state.global.disable_curlrc = flag_val;
        }
        "-:" | "--next" => {
            state.next_operation();
        }
        "-K" | "--config" => {
            let p = need_param(raw_opt, queue)?;
            if state.config_depth >= 16 {
                return Err(RcurlError::new(
                    CurlCode::FailedInit,
                    "config file recursion limit exceeded",
                ));
            }
            state.config_depth += 1;
            let tokens = parse_config_file(Some(Path::new(&p)))?;
            for tok in tokens {
                state.arg_opt_count = 0;
                let mut inner_q = VecDeque::new();
                if let Some(val) = tok.param {
                    inner_q.push_back(val);
                }
                if let Some(action) = apply_option(state, &tok.option, &mut inner_q, true)? {
                    return Ok(Some(action));
                }
            }
            state.config_depth -= 1;
        }
        "--variable" => {
            let spec = need_param(raw_opt, queue)?;
            set_variable(&mut state.global.variables, &spec)?;
        }
        "--libcurl" => {
            let p = need_param(raw_opt, queue)?;
            state.global.libcurl_out = Some(PathBuf::from(p));
        }
        "--url" => {
            let u = need_param(raw_opt, queue)?;
            if let Some(file_spec) = u.strip_prefix('@') {
                for url_line in read_url_file(file_spec)? {
                    state.push_url_ex(url_line, true, true);
                }
            } else {
                state.push_url(u);
            }
        }
        "--url-query" => {
            let q = need_param(raw_opt, queue)?;
            if let Some(raw_q) = q.strip_prefix('+') {
                state.current_op().url_queries.push(DataPart {
                    kind: DataPartKind::UrlQueryRaw,
                    value: raw_q.to_string(),
                });
            } else {
                state.current_op().url_queries.push(DataPart {
                    kind: DataPartKind::UrlEncode,
                    value: q,
                });
            }
        }
        "-X" | "--request" => {
            let m = need_param(raw_opt, queue)?;
            state.current_op().method = Some(m);
        }
        "--request-target" => {
            let t = need_param(raw_opt, queue)?;
            state.current_op().request_target = Some(t);
        }
        "--path-as-is" => state.current_op().path_as_is = flag_val,
        "-I" | "--head" => {
            let op = state.current_op();
            op.head_only = flag_val;
            op.include_headers = flag_val;
        }
        "-G" | "--get" => state.current_op().get_with_data = flag_val,
        "-H" | "--header" => {
            let h = need_param(raw_opt, queue)?;
            state.current_op().headers.push(h);
        }
        "-A" | "--user-agent" => {
            let ua = need_param(raw_opt, queue)?;
            state.current_op().user_agent = Some(ua);
        }
        "-e" | "--referer" => {
            let r = need_param(raw_opt, queue)?;
            if let Some(stripped) = r.strip_suffix(";auto") {
                state.current_op().auto_referer = true;
                if !stripped.is_empty() {
                    state.current_op().referer = Some(stripped.to_string());
                }
            } else {
                state.current_op().referer = Some(r);
            }
        }
        "-d" | "--data" | "--data-ascii" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().data_parts.push(DataPart {
                kind: DataPartKind::Ascii,
                value: v,
            });
        }
        "--data-binary" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().data_parts.push(DataPart {
                kind: DataPartKind::Binary,
                value: v,
            });
        }
        "--data-raw" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().data_parts.push(DataPart {
                kind: DataPartKind::Raw,
                value: v,
            });
        }
        "--data-urlencode" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().data_parts.push(DataPart {
                kind: DataPartKind::UrlEncode,
                value: v,
            });
        }
        "--json" => {
            let v = need_param(raw_opt, queue)?;
            let op = state.current_op();
            op.json_body = true;
            op.data_parts.push(DataPart {
                kind: DataPartKind::Json,
                value: v,
            });
        }
        "-F" | "--form" => {
            let v = need_param(raw_opt, queue)?;
            let esc = state.current_op().form_escape;
            let field = parse_form_arg(&v, false, esc)?;
            state.current_op().form_fields.push(field);
        }
        "--form-string" => {
            let v = need_param(raw_opt, queue)?;
            let esc = state.current_op().form_escape;
            let field = parse_form_arg(&v, true, esc)?;
            state.current_op().form_fields.push(field);
        }
        "--form-escape" => state.current_op().form_escape = flag_val,
        "-L" | "--location" => {
            let op = state.current_op();
            op.follow_location = flag_val;
            if flag_val {
                op.follow_obey_code = false;
            }
        }
        "--follow" => {
            let op = state.current_op();
            op.follow_location = flag_val;
            op.follow_obey_code = flag_val;
        }
        "--location-trusted" => {
            state.current_op().location_trusted = flag_val;
            if flag_val {
                state.current_op().follow_location = true;
            }
        }
        "--max-redirs" => {
            let v = need_param(raw_opt, queue)?;
            let n: isize = v.parse().map_err(|_| {
                RcurlError::new(CurlCode::BadFunctionArgument, format!("invalid --max-redirs '{v}'"))
            })?;
            state.current_op().max_redirs = if n < 0 { usize::MAX } else { n as usize };
        }
        "--post301" => state.current_op().post301 = flag_val,
        "--post302" => state.current_op().post302 = flag_val,
        "--post303" => state.current_op().post303 = flag_val,
        "-0" | "--http1.0" => state.current_op().http_version = HttpVersionPref::Http10,
        "--http1.1" => state.current_op().http_version = HttpVersionPref::Http11,
        "--http2" => state.current_op().http_version = HttpVersionPref::Http2,
        "--http2-prior-knowledge" => {
            state.current_op().http_version = HttpVersionPref::Http2PriorKnowledge
        }
        "--http0.9" => state.current_op().http09_allowed = flag_val,
        "--compressed" => state.current_op().compressed = flag_val,
        "--tr-encoding" => state.current_op().tr_encoding = flag_val,
        "--raw" => state.current_op().raw = flag_val,
        "--ignore-content-length" => state.current_op().ignore_content_length = flag_val,
        "--expect100-timeout" => {
            let secs = parse_secs_param(raw_opt, &need_param(raw_opt, queue)?)?;
            state.current_op().expect100_timeout = secs;
        }
        "--max-filesize" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().max_filesize = Some(parse_byte_size(&v)?);
        }
        "-u" | "--user" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().userpwd = Some(v);
        }
        "--disallow-username-in-url" => state.current_op().disallow_username_in_url = flag_val,
        "--basic" => state.current_op().auth_pref = AuthPreference::Basic,
        "--digest" => state.current_op().auth_pref = AuthPreference::Digest,
        "--ntlm" | "--ntlm-wb" => state.current_op().auth_pref = AuthPreference::Ntlm,
        "--anyauth" => state.current_op().auth_pref = AuthPreference::Any,
        "--negotiate" => state.current_op().auth_pref = AuthPreference::Negotiate,
        "--httpsig-algo" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().httpsig_algo = Some(v);
        }
        "--httpsig-headers" => {
            let v = need_param(raw_opt, queue)?;
            let op = state.current_op();
            match &mut op.httpsig_headers {
                Some(existing) if !existing.is_empty() => {
                    existing.push(' ');
                    existing.push_str(&v);
                }
                _ => op.httpsig_headers = Some(v),
            }
        }
        "--httpsig-key" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().httpsig_key = Some(v);
        }
        "--httpsig-keyid" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().httpsig_keyid = Some(v);
        }
        "--oauth2-bearer" => {
            let tok = need_param(raw_opt, queue)?;
            let op = state.current_op();
            op.oauth2_bearer = Some(tok);
            op.auth_pref = AuthPreference::Bearer;
        }
        "--aws-sigv4" => {
            let spec = need_param(raw_opt, queue)?;
            let op = state.current_op();
            op.aws_sigv4 = Some(spec);
            op.auth_pref = AuthPreference::AwsSigV4;
        }
        "-n" | "--netrc" => state.current_op().netrc = flag_val,
        "--netrc-optional" => state.current_op().netrc_optional = flag_val,
        "--netrc-file" => {
            let p = need_param(raw_opt, queue)?;
            let op = state.current_op();
            op.netrc_file = Some(PathBuf::from(p));
            op.netrc = true;
        }
        "-b" | "--cookie" => {
            let c = need_param(raw_opt, queue)?;
            state.current_op().cookies.push(c);
        }
        "-c" | "--cookie-jar" => {
            let c = need_param(raw_opt, queue)?;
            state.current_op().cookie_jar = Some(PathBuf::from(c));
        }
        "-j" | "--junk-session-cookies" => state.current_op().junk_session_cookies = flag_val,
        "--hsts" => {
            let p = need_param(raw_opt, queue)?;
            state.current_op().hsts_file = Some(PathBuf::from(p));
        }
        "--alt-svc" => {
            let p = need_param(raw_opt, queue)?;
            state.current_op().alt_svc_file = Some(PathBuf::from(p));
        }
        "--etag-save" => {
            let p = need_param(raw_opt, queue)?;
            state.current_op().etag_save = Some(PathBuf::from(p));
        }
        "--etag-compare" => {
            let p = need_param(raw_opt, queue)?;
            state.current_op().etag_compare = Some(PathBuf::from(p));
        }
        "-z" | "--time-cond" => {
            let v = need_param(raw_opt, queue)?;
            let (kind, expr) = if let Some(rest) = v.strip_prefix('-') {
                (TimeCondKind::IfUnmodifiedSince, rest)
            } else {
                (TimeCondKind::IfModifiedSince, v.as_str())
            };
            let ts = if Path::new(expr).exists() {
                fs::metadata(expr)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
            } else {
                parse_http_date(expr)
            };
            let ts = ts.ok_or_else(|| {
                RcurlError::new(
                    CurlCode::BadFunctionArgument,
                    format!("unrecognized date/file in --time-cond '{v}'"),
                )
            })?;
            let op = state.current_op();
            op.time_cond = kind;
            op.time_cond_secs = Some(ts);
        }
        "-r" | "--range" => {
            let r = need_param(raw_opt, queue)?;
            let op = state.current_op();
            if op.continue_at.is_some() {
                return Err(RcurlError::new(
                    CurlCode::BadFunctionArgument,
                    "--continue-at is mutually exclusive with --range",
                ));
            }
            op.range = Some(if !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()) {
                format!("{r}-")
            } else {
                r
            });
        }
        "-C" | "--continue-at" => {
            let c = need_param(raw_opt, queue)?;
            let op = state.current_op();
            if op.range.is_some() {
                return Err(RcurlError::new(
                    CurlCode::BadFunctionArgument,
                    "--continue-at is mutually exclusive with --range",
                ));
            }
            if op.remove_on_error {
                return Err(RcurlError::new(
                    CurlCode::BadFunctionArgument,
                    "--continue-at is mutually exclusive with --remove-on-error",
                ));
            }
            if op.clobber_mode == ClobberMode::Never {
                return Err(RcurlError::new(
                    CurlCode::BadFunctionArgument,
                    "--continue-at is mutually exclusive with --no-clobber",
                ));
            }
            op.continue_at = if c == "-" {
                Some(ResumeOffset::Auto)
            } else {
                let off: u64 = c.parse().map_err(|_| {
                    RcurlError::new(
                        CurlCode::BadFunctionArgument,
                        format!("invalid --continue-at offset '{c}'"),
                    )
                })?;
                Some(ResumeOffset::Exact(off))
            };
        }
        "-T" | "--upload-file" => {
            let f = need_param(raw_opt, queue)?;
            state.push_upload(f);
        }
        "-o" | "--output" => {
            let o = need_param(raw_opt, queue)?;
            state.push_output(o);
        }
        "-O" | "--remote-name" => state.push_remote_name(flag_val),
        "--remote-name-all" => state.current_op().remote_name_all = flag_val,
        "-J" | "--remote-header-name" => {
            let op = state.current_op();
            op.remote_header_name = flag_val;
            if let Some(p) = op.proxy.as_mut() {
                p.suppress_connect_headers = flag_val;
            }
        }
        "-R" | "--remote-time" => state.current_op().remote_time = flag_val,
        "--output-dir" => {
            let d = need_param(raw_opt, queue)?;
            state.current_op().output_dir = Some(PathBuf::from(d));
        }
        "--create-dirs" => state.current_op().create_dirs = flag_val,
        "--clobber" => {
            let op = state.current_op();
            if !flag_val && op.continue_at.is_some() {
                return Err(RcurlError::new(
                    CurlCode::BadFunctionArgument,
                    "--continue-at is mutually exclusive with --no-clobber",
                ));
            }
            op.clobber_mode = if flag_val {
                ClobberMode::Always
            } else {
                ClobberMode::Never
            };
        }
        "--skip-existing" => state.current_op().skip_existing = flag_val,
        "--remove-on-error" => {
            let op = state.current_op();
            if flag_val && op.continue_at.is_some() {
                return Err(RcurlError::new(
                    CurlCode::BadFunctionArgument,
                    "--continue-at is mutually exclusive with --remove-on-error",
                ));
            }
            op.remove_on_error = flag_val;
        }
        "--out-null" => state.current_op().out_null = flag_val,
        "-N" | "--buffer" => state.current_op().no_buffer = !negated && opt == "-N" || negated && opt == "--buffer",
        "-l" | "--list-only" => state.current_op().list_only = flag_val,
        "-D" | "--dump-header" => {
            let d = need_param(raw_opt, queue)?;
            state.current_op().dump_header = Some(PathBuf::from(d));
        }
        "-i" | "--include" | "--show-headers" => state.current_op().include_headers = flag_val,
        "-f" | "--fail" => {
            state.current_op().fail_mode = if flag_val {
                FailMode::FailNoBody
            } else {
                FailMode::None
            };
        }
        "--fail-with-body" => {
            state.current_op().fail_mode = if flag_val {
                FailMode::FailWithBody
            } else {
                FailMode::None
            };
        }
        "--fail-early" => state.global.fail_early = flag_val,
        "-g" | "--globoff" => state.current_op().globoff = flag_val,
        "--proto" => {
            let p = need_param(raw_opt, queue)?;
            state.current_op().proto_spec = Some(p);
        }
        "--proto-redir" => {
            let p = need_param(raw_opt, queue)?;
            state.current_op().proto_redir_spec = Some(p);
        }
        "--proto-default" => {
            let p = need_param(raw_opt, queue)?;
            state.current_op().proto_default = Some(p);
        }
        "-k" | "--insecure" => {
            let op = state.current_op();
            op.tls.insecure = flag_val;
            op.tls.disable_verify_host = flag_val;
        }
        "--cacert" => {
            let p = need_param(raw_opt, queue)?;
            state.current_op().tls.cacert = Some(PathBuf::from(p));
        }
        "--capath" => {
            let p = need_param(raw_opt, queue)?;
            state.current_op().tls.capath = Some(PathBuf::from(p));
        }
        "--ca-native" => state.current_op().tls.ca_native = flag_val,
        "-E" | "--cert" => {
            let v = need_param(raw_opt, queue)?;
            if !v.is_empty() {
                let (path, pass) = parse_cert_parameter(&v);
                let op = state.current_op();
                op.tls.client_cert = Some(PathBuf::from(path));
                if let Some(pw) = pass {
                    op.tls.key_passwd = Some(pw);
                }
            }
        }
        "--key" => {
            let p = need_param(raw_opt, queue)?;
            state.current_op().tls.client_key = Some(PathBuf::from(p));
        }
        "--cert-type" => {
            let t = need_param(raw_opt, queue)?;
            state.current_op().tls.cert_type = Some(t);
        }
        "--key-type" => {
            let t = need_param(raw_opt, queue)?;
            state.current_op().tls.key_type = Some(t);
        }
        "--pass" => {
            let pw = need_param(raw_opt, queue)?;
            state.current_op().tls.key_passwd = Some(pw);
        }
        "--pinnedpubkey" => {
            let p = need_param(raw_opt, queue)?;
            state.current_op().tls.pinned_pubkey = Some(p);
        }
        "-1" | "--tlsv1" | "--tlsv1.0" | "--tlsv1.1" | "--tlsv1.2" => {
            state.current_op().tls.min_version = TlsVersionPref::Tls12;
        }
        "--tlsv1.3" => state.current_op().tls.min_version = TlsVersionPref::Tls13,
        "-2" | "--sslv2" | "-3" | "--sslv3" => {
            return Err(RcurlError::new(
                CurlCode::NotBuiltIn,
                "SSLv2/SSLv3 is disabled in rcurl",
            ));
        }
        "--http3" => state.current_op().http_version = HttpVersionPref::Http3,
        "--http3-only" => state.current_op().http_version = HttpVersionPref::Http3Only,
        "--false-start" | "--npn" | "--metalink" | "--wdebug" => {}
        "--ech" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().tls.ech = Some(v);
        }
        "--ssl-allow-beast" => state.current_op().ssl_allow_beast = flag_val,
        "--ssl-auto-client-cert" => state.current_op().ssl_auto_client_cert = flag_val,
        "--ssl-no-revoke" => {
            let op = state.current_op();
            op.ssl_no_revoke = flag_val;
            op.tls.ssl_no_revoke = flag_val;
        }
        "--ssl-revoke-best-effort" => {
            let op = state.current_op();
            op.ssl_revoke_best_effort = flag_val;
            op.tls.revoke_best_effort = flag_val;
        }
        "--tls-earlydata" => {
            let op = state.current_op();
            op.tls_earlydata = flag_val;
            op.tls.early_data = flag_val;
        }
        "--tlsauthtype" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().tls_auth_type = Some(v);
        }
        "--tlsuser" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().tls_user = Some(v);
        }
        "--tlspassword" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().tls_password = Some(v);
        }
        "--pubkey" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().pubkey = Some(PathBuf::from(v));
        }
        "--knownhosts" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().knownhosts = Some(PathBuf::from(v));
        }
        "--hostpubmd5" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().hostpubmd5 = Some(v);
        }
        "--hostpubsha256" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().hostpubsha256 = Some(v);
        }
        "--compressed-ssh" => state.current_op().compressed_ssh = flag_val,
        "--mail-from" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().mail_from = Some(v);
        }
        "--mail-rcpt" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().mail_rcpt.push(v);
        }
        "--mail-auth" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().mail_auth = Some(v);
        }
        "--mail-rcpt-allowfails" => state.current_op().mail_rcpt_allowfails = flag_val,
        "--login-options" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().login_options = Some(v);
        }
        "--sasl-authzid" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().sasl_authzid = Some(v);
        }
        "--sasl-ir" => state.current_op().sasl_ir = flag_val,
        "--ftp-pasv" => state.current_op().ftp_pasv = flag_val,
        "--tls-max" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().tls.max_version = match v.as_str() {
                "1.2" | "tlsv1.2" => TlsVersionPref::Tls12,
                "1.3" | "tlsv1.3" | "default" => TlsVersionPref::Tls13,
                _ => {
                    return Err(RcurlError::new(
                        CurlCode::BadFunctionArgument,
                        format!("unsupported --tls-max '{v}' (supported: 1.2, 1.3)"),
                    ))
                }
            };
        }
        "--alpn" => state.current_op().tls.no_alpn = !flag_val,
        "--sessionid" => state.current_op().tls.no_sessionid = !flag_val,
        "--ciphers" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().tls.ciphers = Some(v);
        }
        "--tls13-ciphers" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().tls.tls13_ciphers = Some(v);
        }
        "--curves" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().tls.curves = Some(v);
        }
        "--sigalgs" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().tls.sigalgs = Some(v);
        }
        "--crlfile" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().tls.crl_file = Some(PathBuf::from(v));
        }
        "--cert-status" => state.current_op().tls.cert_status = flag_val,
        "--ssl" | "--ftp-ssl" => {
            state.current_op().ftp_ssl_level = if flag_val {
                FtpSslLevel::Try
            } else {
                FtpSslLevel::None
            };
        }
        "--ssl-reqd" | "--ftp-ssl-reqd" => {
            state.current_op().ftp_ssl_level = if flag_val {
                FtpSslLevel::All
            } else {
                FtpSslLevel::None
            };
        }
        "--ftp-ssl-control" => {
            state.current_op().ftp_ssl_level = if flag_val {
                FtpSslLevel::Control
            } else {
                FtpSslLevel::None
            };
        }
        "--ftp-ssl-ccc" => state.current_op().ftp_ssl_ccc = flag_val,
        "--ftp-ssl-ccc-mode" => {
            let m = need_param(raw_opt, queue)?;
            state.current_op().ftp_ssl_ccc_mode = if m.eq_ignore_ascii_case("active") {
                FtpCccMode::Active
            } else {
                FtpCccMode::Passive
            };
        }
        "-a" | "--append" => state.current_op().append = flag_val,
        "-B" | "--use-ascii" => state.current_op().use_ascii = flag_val,
        "--crlf" => state.current_op().crlf = flag_val,
        "--create-file-mode" => {
            let v = need_param(raw_opt, queue)?;
            let mode = u32::from_str_radix(v.trim_start_matches("0o"), 8).map_err(|_| {
                RcurlError::new(
                    CurlCode::BadFunctionArgument,
                    format!("invalid --create-file-mode '{v}'"),
                )
            })?;
            state.current_op().create_file_mode = Some(mode);
        }
        "--xattr" => state.current_op().xattr = flag_val,
        "-Q" | "--quote" => {
            let q = need_param(raw_opt, queue)?;
            state.current_op().quote.push(q);
        }
        "-P" | "--ftp-port" => {
            let p = need_param(raw_opt, queue)?;
            state.current_op().ftp_port = Some(p);
        }
        "--disable-epsv" => state.current_op().disable_epsv = flag_val,
        "--epsv" => state.current_op().disable_epsv = !flag_val,
        "--disable-eprt" => state.current_op().disable_eprt = flag_val,
        "--eprt" => state.current_op().disable_eprt = !flag_val,
        "--ftp-pret" => state.current_op().ftp_pret = flag_val,
        "--ftp-skip-pasv-ip" => state.current_op().ftp_skip_pasv_ip = flag_val,
        "--ftp-create-dirs" => state.current_op().ftp_create_dirs = flag_val,
        "--ftp-method" => {
            let m = need_param(raw_opt, queue)?;
            state.current_op().ftp_method = match m.to_ascii_lowercase().as_str() {
                "nocwd" => FtpMethod::NoCwd,
                "singlecwd" => FtpMethod::SingleCwd,
                "multicwd" => FtpMethod::MultiCwd,
                _ => {
                    return Err(RcurlError::new(
                        CurlCode::BadFunctionArgument,
                        format!("unknown --ftp-method '{m}'"),
                    ))
                }
            };
        }
        "--ftp-account" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().ftp_account = Some(v);
        }
        "--ftp-alternative-to-user" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().ftp_alternative_to_user = Some(v);
        }
        "--tftp-blksize" => {
            let v = need_param(raw_opt, queue)?;
            let n: u16 = v.parse().map_err(|_| {
                RcurlError::new(CurlCode::BadFunctionArgument, format!("invalid --tftp-blksize '{v}'"))
            })?;
            state.current_op().tftp_blksize = n;
        }
        "--tftp-no-options" => state.current_op().tftp_no_options = flag_val,
        "-t" | "--telnet-option" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().telnet_options.push(v);
        }
        "--doh-url" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().doh_url = Some(v);
        }
        "--doh-insecure" => state.current_op().doh_insecure = flag_val,
        "--doh-cert-status" => state.current_op().doh_cert_status = flag_val,
        "--dns-servers" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().dns_servers = Some(v);
        }
        "--dns-interface" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().dns_interface = Some(v);
        }
        "--dns-ipv4-addr" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().dns_ipv4_addr = Some(v);
        }
        "--dns-ipv6-addr" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().dns_ipv6_addr = Some(v);
        }
        "--haproxy-protocol" => state.current_op().haproxy_protocol = flag_val,
        "--haproxy-clientip" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().haproxy_clientip = Some(v);
        }
        "--ipfs-gateway" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().ipfs_gateway = Some(v);
        }
        "--interface" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().interface = Some(v);
        }
        "--abstract-unix-socket" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().abstract_unix_socket = Some(v);
        }
        "--ip-tos" => {
            let v = need_param(raw_opt, queue)?;
            let tos = parse_ip_tos(&v)?;
            state.current_op().ip_tos = Some(tos);
        }
        "--keepalive-time" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().keepalive_time = v.parse().ok();
        }
        "--keepalive-cnt" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().keepalive_cnt = v.parse().ok();
        }
        "--happy-eyeballs-timeout-ms" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().happy_eyeballs_timeout_ms = v.parse().unwrap_or(200);
        }
        "--upload-flags" => {
            let v = need_param(raw_opt, queue)?;
            let mut flags = 0u8;
            for tok in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                match tok.to_ascii_lowercase().as_str() {
                    "all" => flags |= 31,
                    "answered" => flags |= 1,
                    "deleted" => flags |= 2,
                    "draft" => flags |= 4,
                    "flagged" => flags |= 8,
                    "seen" => flags |= 16,
                    other => {
                        if let Ok(n) = other.parse::<u8>() {
                            flags |= n;
                        }
                    }
                }
            }
            state.current_op().upload_flags = flags;
        }
        "--keep-sending-on-error" => state.current_op().keep_sending_on_error = flag_val,
        "--ssl-sessions" => {
            let v = need_param(raw_opt, queue)?;
            let p = PathBuf::from(&v);
            state.current_op().ssl_sessions = Some(p.clone());
            state.current_op().tls.ssl_sessions = Some(p);
        }
        "--styled-output" | "--krb" => {
            if opt == "--krb" {
                let _ = need_param(raw_opt, queue)?;
            }
        }
        "-x" | "--proxy" => {
            let p = need_param(raw_opt, queue)?;
            let parsed = parse_proxy_url(&p, ProxyKind::Http)?;
            let op = state.current_op();
            let merged = merge_proxy(op.proxy.take(), parsed);
            op.proxy = Some(merged);
        }
        "--proxy1.0" => {
            let p = need_param(raw_opt, queue)?;
            let mut parsed = parse_proxy_url(&p, ProxyKind::Http)?;
            parsed.http10 = true;
            let op = state.current_op();
            op.proxy = Some(merge_proxy(op.proxy.take(), parsed));
        }
        "--socks4" => {
            let p = need_param(raw_opt, queue)?;
            let parsed = parse_proxy_url(&p, ProxyKind::Socks4)?;
            let op = state.current_op();
            op.proxy = Some(merge_proxy(op.proxy.take(), parsed));
        }
        "--socks4a" => {
            let p = need_param(raw_opt, queue)?;
            let parsed = parse_proxy_url(&p, ProxyKind::Socks4a)?;
            let op = state.current_op();
            op.proxy = Some(merge_proxy(op.proxy.take(), parsed));
        }
        "--socks5" => {
            let p = need_param(raw_opt, queue)?;
            let parsed = parse_proxy_url(&p, ProxyKind::Socks5)?;
            let op = state.current_op();
            op.proxy = Some(merge_proxy(op.proxy.take(), parsed));
        }
        "--socks5-hostname" => {
            let p = need_param(raw_opt, queue)?;
            let parsed = parse_proxy_url(&p, ProxyKind::Socks5h)?;
            let op = state.current_op();
            op.proxy = Some(merge_proxy(op.proxy.take(), parsed));
        }
        "-p" | "--proxytunnel" => {
            let op = state.current_op();
            op.proxy.get_or_insert_with(Default::default).tunnel = flag_val;
        }
        "-U" | "--proxy-user" => {
            let up = need_param(raw_opt, queue)?;
            let (u, p) = match up.split_once(':') {
                Some((u, p)) => (u.to_string(), Some(p.to_string())),
                None => (up, Some(String::new())),
            };
            let proxy = state.current_op().proxy.get_or_insert_with(Default::default);
            proxy.username = Some(u);
            proxy.password = p;
        }
        "--proxy-header" => {
            let h = need_param(raw_opt, queue)?;
            state
                .current_op()
                .proxy
                .get_or_insert_with(Default::default)
                .headers
                .push(h);
        }
        "--proxy-basic" => {
            state
                .current_op()
                .proxy
                .get_or_insert_with(Default::default)
                .auth_preference = AuthPreference::Basic;
        }
        "--proxy-digest" => {
            state
                .current_op()
                .proxy
                .get_or_insert_with(Default::default)
                .auth_preference = AuthPreference::Digest;
        }
        "--proxy-ntlm" => {
            state
                .current_op()
                .proxy
                .get_or_insert_with(Default::default)
                .auth_preference = AuthPreference::Ntlm;
        }
        "--proxy-anyauth" => {
            state
                .current_op()
                .proxy
                .get_or_insert_with(Default::default)
                .auth_preference = AuthPreference::Any;
        }
        "--preproxy" => {
            let p = need_param(raw_opt, queue)?;
            let parsed = parse_proxy_url(&p, ProxyKind::Socks5)?;
            let op = state.current_op();
            op.preproxy = Some(merge_proxy(op.preproxy.take(), parsed));
        }
        "--proxy-insecure" => {
            let proxy = state.current_op().proxy.get_or_insert_with(Default::default);
            proxy.tls.insecure = flag_val;
            proxy.tls.disable_verify_host = flag_val;
        }
        "--proxy-cacert" => {
            let p = need_param(raw_opt, queue)?;
            state
                .current_op()
                .proxy
                .get_or_insert_with(Default::default)
                .tls
                .cacert = Some(PathBuf::from(p));
        }
        "--proxy-capath" => {
            let p = need_param(raw_opt, queue)?;
            state
                .current_op()
                .proxy
                .get_or_insert_with(Default::default)
                .tls
                .capath = Some(PathBuf::from(p));
        }
        "--proxy-ca-native" => {
            state
                .current_op()
                .proxy
                .get_or_insert_with(Default::default)
                .tls
                .ca_native = flag_val;
        }
        "--proxy-cert" => {
            let v = need_param(raw_opt, queue)?;
            let (path, pass) = match v.rsplit_once(':') {
                Some((c, p)) if !c.is_empty() && Path::new(c).exists() => (c, Some(p.to_string())),
                _ => (v.as_str(), None),
            };
            let proxy = state.current_op().proxy.get_or_insert_with(Default::default);
            proxy.tls.client_cert = Some(PathBuf::from(path));
            if let Some(pw) = pass {
                proxy.tls.key_passwd = Some(pw);
            }
        }
        "--proxy-cert-type" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().proxy.get_or_insert_with(Default::default).tls.cert_type = Some(v);
        }
        "--proxy-key" => {
            let p = need_param(raw_opt, queue)?;
            state.current_op().proxy.get_or_insert_with(Default::default).tls.client_key =
                Some(PathBuf::from(p));
        }
        "--proxy-key-type" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().proxy.get_or_insert_with(Default::default).tls.key_type = Some(v);
        }
        "--proxy-pass" => {
            let pw = need_param(raw_opt, queue)?;
            state.current_op().proxy.get_or_insert_with(Default::default).tls.key_passwd = Some(pw);
        }
        "--proxy-ciphers" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().proxy.get_or_insert_with(Default::default).tls.ciphers = Some(v);
        }
        "--proxy-tls13-ciphers" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().proxy.get_or_insert_with(Default::default).tls.tls13_ciphers =
                Some(v);
        }
        "--proxy-crlfile" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().proxy.get_or_insert_with(Default::default).tls.crl_file =
                Some(PathBuf::from(v));
        }
        "--proxy-tlsv1" => {
            state.current_op().proxy.get_or_insert_with(Default::default).tls.min_version =
                TlsVersionPref::Tls12;
        }
        "--proxy-http2" => state.current_op().proxy_http2 = flag_val,
        "--proxy-negotiate" => {
            state
                .current_op()
                .proxy
                .get_or_insert_with(Default::default)
                .auth_preference = AuthPreference::Negotiate;
        }
        "--proxy-http3" => state.current_op().proxy_http3 = flag_val,
        "--proxy-ssl-allow-beast" => state.current_op().proxy_ssl_allow_beast = flag_val,
        "--proxy-ssl-auto-client-cert" => {
            let op = state.current_op();
            op.proxy_ssl_auto_client_cert = flag_val;
            op.proxy.get_or_insert_with(Default::default).tls.auto_client_cert = flag_val;
        }
        "--proxy-ssl-revoke-best-effort" => {
            state
                .current_op()
                .proxy
                .get_or_insert_with(Default::default)
                .tls
                .revoke_best_effort = flag_val;
        }
        "--proxy-service-name" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().proxy_service_name = Some(v);
        }
        "--proxy-tlsauthtype" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().proxy_tls_auth_type = Some(v);
        }
        "--proxy-tlsuser" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().proxy_tls_user = Some(v);
        }
        "--proxy-tlspassword" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().proxy_tls_password = Some(v);
        }
        "--socks5-basic" => state.current_op().socks5_basic = flag_val,
        "--socks5-gssapi" => state.current_op().socks5_gssapi = flag_val,
        "--socks5-gssapi-nec" => state.current_op().socks5_gssapi_nec = flag_val,
        "--delegation" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().delegation = Some(v);
        }
        "--egd-file" | "--random-file" | "--engine" | "--krb4" => {
            let _ = need_param(raw_opt, queue)?;
        }
        "--test-duphandle" => state.current_op().test_duphandle = flag_val,
        "--test-event" => state.current_op().test_event = flag_val,
        "--service-name" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().service_name = Some(v);
        }
        "--tcp-fastopen" => state.current_op().tcp_fastopen = flag_val,
        "--mptcp" => state.current_op().mptcp = flag_val,
        "--vlan-priority" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().vlan_priority = v.parse().ok();
        }
        "--proxy-pinnedpubkey" => {
            let p = need_param(raw_opt, queue)?;
            state
                .current_op()
                .proxy
                .get_or_insert_with(Default::default)
                .tls
                .pinned_pubkey = Some(p);
        }
        "--suppress-connect-headers" => {
            state
                .current_op()
                .proxy
                .get_or_insert_with(Default::default)
                .suppress_connect_headers = flag_val;
        }
        "--noproxy" => {
            let np = need_param(raw_opt, queue)?;
            state.current_op().noproxy = Some(np);
        }
        "--unix-socket" => {
            let p = need_param(raw_opt, queue)?;
            state.current_op().unix_socket = Some(PathBuf::from(p));
        }
        "--resolve" => {
            let spec = need_param(raw_opt, queue)?;
            state.current_op().resolve.push(parse_resolve_entry(&spec)?);
        }
        "--connect-to" => {
            let spec = need_param(raw_opt, queue)?;
            state
                .current_op()
                .connect_to
                .push(parse_connect_to_entry(&spec)?);
        }
        "-4" | "--ipv4" => state.current_op().ip_version = IpVersionPref::V4,
        "-6" | "--ipv6" => state.current_op().ip_version = IpVersionPref::V6,
        "--local-port" => {
            let spec = need_param(raw_opt, queue)?;
            state.current_op().local_port = Some(parse_port_range(&spec)?);
        }
        "--tcp-nodelay" => state.current_op().tcp_nodelay = flag_val,
        "--keepalive" => state.current_op().no_keepalive = !flag_val,
        "--connect-timeout" => {
            let d = parse_secs_param(raw_opt, &need_param(raw_opt, queue)?)?;
            state.current_op().connect_timeout = d;
        }
        "--server-response-timeout" | "--ftp-response-timeout" => {
            let d = parse_secs_param(raw_opt, &need_param(raw_opt, queue)?)?;
            state.current_op().server_response_timeout = Some(d);
        }
        "-m" | "--max-time" => {
            let d = parse_secs_param(raw_opt, &need_param(raw_opt, queue)?)?;
            state.current_op().max_time = Some(d);
        }
        "--limit-rate" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().limit_rate = Some(parse_byte_size(&v)?);
        }
        "-Y" | "--speed-limit" => {
            let v = need_param(raw_opt, queue)?;
            let lim = parse_byte_size(&v)?;
            let op = state.current_op();
            op.speed_limit = Some(lim);
            if lim > 0 && op.speed_time.is_zero() {
                op.speed_time = Duration::from_secs(30);
            }
        }
        "-y" | "--speed-time" => {
            let d = parse_secs_param(raw_opt, &need_param(raw_opt, queue)?)?;
            let op = state.current_op();
            op.speed_time = d;
            if op.speed_limit.is_none() {
                op.speed_limit = Some(1);
            }
        }
        "--retry" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().retry = v.parse().map_err(|_| {
                RcurlError::new(CurlCode::BadFunctionArgument, format!("invalid --retry '{v}'"))
            })?;
        }
        "--retry-delay" => {
            let d = parse_secs_param(raw_opt, &need_param(raw_opt, queue)?)?;
            state.current_op().retry_delay = Some(d);
        }
        "--retry-max-time" => {
            let d = parse_secs_param(raw_opt, &need_param(raw_opt, queue)?)?;
            state.current_op().retry_max_time = Some(d);
        }
        "--retry-all-errors" => state.current_op().retry_all_errors = flag_val,
        "--retry-connrefused" => state.current_op().retry_connrefused = flag_val,
        "--rate" => {
            let v = need_param(raw_opt, queue)?;
            state.global.rate_per_sec = Some(parse_transfer_rate(&v)?);
        }
        "-Z" | "--parallel" => state.global.parallel = flag_val,
        "--parallel-immediate" => state.global.parallel_immediate = flag_val,
        "--parallel-max" => {
            let v = need_param(raw_opt, queue)?;
            state.global.parallel_max = v.parse().map_err(|_| {
                RcurlError::new(CurlCode::BadFunctionArgument, format!("invalid --parallel-max '{v}'"))
            })?;
        }
        "--parallel-max-host" => {
            let v = need_param(raw_opt, queue)?;
            state.global.parallel_max_host = v.parse().map_err(|_| {
                RcurlError::new(
                    CurlCode::BadFunctionArgument,
                    format!("invalid --parallel-max-host '{v}'"),
                )
            })?;
        }
        "-s" | "--silent" => {
            state.global.silent = flag_val;
            if flag_val {
                state.global.progress_mode = ProgressMode::None;
            }
        }
        "-S" | "--show-error" => state.global.show_error = flag_val,
        "-#" | "--progress-bar" => {
            state.global.progress_mode = if flag_val {
                ProgressMode::Bar
            } else {
                ProgressMode::Stats
            };
        }
        "--progress-meter" => {
            state.global.progress_mode = if flag_val {
                ProgressMode::Stats
            } else {
                ProgressMode::None
            };
        }
        "-v" | "--verbose" => {
            if !flag_val {
                state.global.verbosity = 0;
                state.global.trace_mode = TraceMode::None;
                state.global.trace_ids = false;
                state.global.trace_time = false;
                state.global.trace_config = vec!["-all".to_string()];
            } else {
                state.global.trace_config.retain(|t| t != "-all");
                if state.arg_opt_count == 0 {
                    state.global.verbosity = 0;
                }
                state.arg_opt_count += 1;
                match state.global.verbosity {
                    0 => {
                        state.global.verbosity = 1;
                        state.global.trace_mode = TraceMode::Verbose;
                    }
                    1 => {
                        state.global.verbosity = 2;
                        state.global.trace_ids = true;
                        state.global.trace_time = true;
                        state.global.trace_config.push("protocol".to_string());
                    }
                    2 => {
                        state.global.verbosity = 3;
                        state.global.trace_mode = TraceMode::Ascii;
                        state.global.trace_config.extend([
                            "ssl".to_string(),
                            "read".to_string(),
                            "write".to_string(),
                        ]);
                    }
                    3 => {
                        state.global.verbosity = 4;
                        state.global.trace_config.push("network".to_string());
                    }
                    _ => {}
                }
            }
        }
        "--trace" => {
            let p = need_param(raw_opt, queue)?;
            state.global.trace_mode = TraceMode::Hex;
            state.global.trace_file = Some(PathBuf::from(p));
        }
        "--trace-ascii" => {
            let p = need_param(raw_opt, queue)?;
            state.global.trace_mode = TraceMode::Ascii;
            state.global.trace_file = Some(PathBuf::from(p));
        }
        "--trace-time" => state.global.trace_time = flag_val,
        "--trace-ids" => state.global.trace_ids = flag_val,
        "--trace-config" => {
            let c = need_param(raw_opt, queue)?;
            state.global.trace_config.push(c);
        }
        "--socks5-gssapi-service" => {
            let v = need_param(raw_opt, queue)?;
            state.current_op().proxy_service_name = Some(v);
        }
        "--stderr" => {
            let p = need_param(raw_opt, queue)?;
            state.global.stderr_file = Some(PathBuf::from(p));
        }
        "-w" | "--write-out" => {
            let w = need_param(raw_opt, queue)?;
            state.current_op().write_out = Some(w);
        }
        _ => {
            return Err(RcurlError::new(
                CurlCode::UnknownOption,
                format!("option {raw_opt}: is unknown"),
            ));
        }
    }

    Ok(None)
}

fn merge_proxy(existing: Option<crate::types::ProxyConfig>, mut new_p: crate::types::ProxyConfig) -> crate::types::ProxyConfig {
    if let Some(old) = existing {
        if new_p.username.is_none() {
            new_p.username = old.username;
            new_p.password = old.password;
        }
        new_p.tunnel |= old.tunnel;
        new_p.http10 |= old.http10;
        new_p.suppress_connect_headers |= old.suppress_connect_headers;
        if new_p.headers.is_empty() {
            new_p.headers = old.headers;
        }
        if new_p.auth_preference == AuthPreference::Basic && old.auth_preference != AuthPreference::Basic {
            new_p.auth_preference = old.auth_preference;
        }
        if old.tls.insecure {
            new_p.tls.insecure = true;
        }
        new_p.tls.disable_verify_host |= old.tls.disable_verify_host;
        new_p.tls.ssl_no_revoke |= old.tls.ssl_no_revoke;
        new_p.tls.revoke_best_effort |= old.tls.revoke_best_effort;
        new_p.tls.auto_client_cert |= old.tls.auto_client_cert;
        new_p.tls.cert_status |= old.tls.cert_status;
        if new_p.tls.cert_type.is_none() {
            new_p.tls.cert_type = old.tls.cert_type;
        }
        if new_p.tls.key_type.is_none() {
            new_p.tls.key_type = old.tls.key_type;
        }
        if new_p.tls.ech.is_none() {
            new_p.tls.ech = old.tls.ech;
        }
        if new_p.tls.ca_cache_timeout.is_none() {
            new_p.tls.ca_cache_timeout = old.tls.ca_cache_timeout;
        }
        if new_p.tls.issuer_cert.is_none() {
            new_p.tls.issuer_cert = old.tls.issuer_cert;
        }
        if new_p.tls.issuer_cert_blob.is_none() {
            new_p.tls.issuer_cert_blob = old.tls.issuer_cert_blob;
        }
        if new_p.tls.cacert.is_none() {
            new_p.tls.cacert = old.tls.cacert;
        }
        if new_p.tls.capath.is_none() {
            new_p.tls.capath = old.tls.capath;
        }
        new_p.tls.ca_native |= old.tls.ca_native;
        if new_p.tls.client_cert.is_none() {
            new_p.tls.client_cert = old.tls.client_cert;
        }
        if new_p.tls.client_key.is_none() {
            new_p.tls.client_key = old.tls.client_key;
        }
        if new_p.tls.key_passwd.is_none() {
            new_p.tls.key_passwd = old.tls.key_passwd;
        }
        if new_p.tls.ciphers.is_none() {
            new_p.tls.ciphers = old.tls.ciphers;
        }
        if new_p.tls.tls13_ciphers.is_none() {
            new_p.tls.tls13_ciphers = old.tls.tls13_ciphers;
        }
        if new_p.tls.crl_file.is_none() {
            new_p.tls.crl_file = old.tls.crl_file;
        }
        if new_p.tls.pinned_pubkey.is_none() {
            new_p.tls.pinned_pubkey = old.tls.pinned_pubkey;
        }
    }
    new_p
}

fn read_url_file(spec: &str) -> Result<Vec<String>> {
    let content = if spec == "-" {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s).map_err(|e| {
            RcurlError::new(
                CurlCode::ReadError,
                format!("failed reading URLs from stdin: {e}"),
            )
        })?;
        s
    } else {
        fs::read_to_string(spec).map_err(|e| {
            RcurlError::new(
                CurlCode::ReadError,
                format!("couldn't read URL file '{spec}': {e}"),
            )
        })?
    };
    Ok(content
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.is_empty())
        .map(|l| l.to_string())
        .collect())
}

fn parse_cert_parameter(raw: &str) -> (String, Option<String>) {
    if raw.len() >= 7 && raw[..7].eq_ignore_ascii_case("pkcs11:") {
        return (raw.to_string(), None);
    }
    let mut cert = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.peek().copied() {
                None => cert.push('\\'),
                Some('\\') => {
                    chars.next();
                    cert.push('\\');
                }
                Some(':') => {
                    chars.next();
                    cert.push(':');
                }
                Some(other) => {
                    chars.next();
                    cert.push('\\');
                    cert.push(other);
                }
            },
            ':' => {
                let pass: String = chars.collect();
                return if pass.is_empty() {
                    (cert, None)
                } else {
                    (cert, Some(pass))
                };
            }
            _ => cert.push(c),
        }
    }
    (cert, None)
}

fn parse_ip_tos(raw: &str) -> Result<i32> {
    let up = raw.trim().to_ascii_uppercase();
    let named = match up.as_str() {
        "AF11" => Some(0x28),
        "AF12" => Some(0x30),
        "AF13" => Some(0x38),
        "AF21" => Some(0x48),
        "AF22" => Some(0x50),
        "AF23" => Some(0x58),
        "AF31" => Some(0x68),
        "AF32" => Some(0x70),
        "AF33" => Some(0x78),
        "AF41" => Some(0x88),
        "AF42" => Some(0x90),
        "AF43" => Some(0x98),
        "CE" => Some(0x03),
        "CS0" => Some(0x00),
        "CS1" => Some(0x20),
        "CS2" => Some(0x40),
        "CS3" => Some(0x60),
        "CS4" => Some(0x80),
        "CS5" => Some(0xa0),
        "CS6" => Some(0xc0),
        "CS7" => Some(0xe0),
        "ECT0" => Some(0x02),
        "ECT1" => Some(0x01),
        "EF" => Some(0xb8),
        "LE" => Some(0x04),
        "LOWCOST" => Some(0x02),
        "LOWDELAY" => Some(0x10),
        "MINCOST" => Some(0x02),
        "RELIABILITY" => Some(0x04),
        "THROUGHPUT" => Some(0x08),
        "VOICE-ADMIT" => Some(0xb0),
        _ => None,
    };
    if let Some(v) = named {
        return Ok(v);
    }
    let val: i32 = raw.trim().parse().map_err(|_| {
        RcurlError::new(
            CurlCode::BadFunctionArgument,
            format!("invalid --ip-tos value '{raw}'"),
        )
    })?;
    if !(0..=255).contains(&val) {
        return Err(RcurlError::new(
            CurlCode::BadFunctionArgument,
            format!("--ip-tos value out of range (0..255): '{raw}'"),
        ));
    }
    Ok(val)
}

fn parse_secs_param(opt: &str, raw: &str) -> Result<Duration> {
    let secs: f64 = raw.parse().map_err(|_| {
        RcurlError::new(
            CurlCode::BadFunctionArgument,
            format!("option {opt}: invalid seconds value '{raw}'"),
        )
    })?;
    if !secs.is_finite() || secs < 0.0 {
        return Err(RcurlError::new(
            CurlCode::BadFunctionArgument,
            format!("option {opt}: negative duration '{raw}'"),
        ));
    }
    Ok(Duration::from_secs_f64(secs))
}

fn parse_resolve_entry(raw: &str) -> Result<ResolveEntry> {
    let (force, spec) = if let Some(s) = raw.strip_prefix('+') {
        (true, s)
    } else {
        (false, raw)
    };
    let mut it = spec.splitn(3, ':');
    let host = crate::util::normalize_domain_ascii(
        it.next()
            .ok_or_else(|| RcurlError::new(CurlCode::BadFunctionArgument, "invalid --resolve format"))?,
    );
    let port_str = it
        .next()
        .ok_or_else(|| RcurlError::new(CurlCode::BadFunctionArgument, "invalid --resolve port"))?;
    let addrs_str = it
        .next()
        .ok_or_else(|| RcurlError::new(CurlCode::BadFunctionArgument, "invalid --resolve address"))?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| RcurlError::new(CurlCode::BadFunctionArgument, "invalid --resolve port"))?;
    let mut addrs = Vec::new();
    for a in addrs_str.split(',') {
        let clean = a.trim().trim_matches(['[', ']']);
        let ip: IpAddr = clean.parse().map_err(|_| {
            RcurlError::new(
                CurlCode::BadFunctionArgument,
                format!("invalid IP '{clean}' in --resolve"),
            )
        })?;
        addrs.push(ip);
    }
    Ok(ResolveEntry {
        force,
        host,
        port,
        addrs,
    })
}

pub(crate) fn parse_connect_to_entry(raw: &str) -> Result<ConnectToEntry> {
    let parts: Vec<&str> = raw.splitn(4, ':').collect();
    if parts.len() != 4 {
        return Err(RcurlError::new(
            CurlCode::BadFunctionArgument,
            format!("invalid --connect-to '{raw}' (expected HOST1:PORT1:HOST2:PORT2)"),
        ));
    }
    let source_port = if parts[1].is_empty() {
        None
    } else {
        Some(parts[1].parse::<u16>().map_err(|_| {
            RcurlError::new(CurlCode::BadFunctionArgument, "invalid --connect-to source port")
        })?)
    };
    let target_port = if parts[3].is_empty() {
        None
    } else {
        Some(parts[3].parse::<u16>().map_err(|_| {
            RcurlError::new(CurlCode::BadFunctionArgument, "invalid --connect-to target port")
        })?)
    };
    let source_host = if parts[0].is_empty() || parts[0] == "*" {
        parts[0].to_string()
    } else {
        crate::util::normalize_domain_ascii(parts[0])
    };
    Ok(ConnectToEntry {
        source_host,
        source_port,
        target_host: parts[2].to_string(),
        target_port,
    })
}

fn parse_port_range(raw: &str) -> Result<(u16, u16)> {
    match raw.split_once('-') {
        Some((a, b)) => {
            let min_p: u16 = a.parse().map_err(|_| {
                RcurlError::new(CurlCode::BadFunctionArgument, "invalid --local-port start")
            })?;
            let max_p: u16 = b.parse().map_err(|_| {
                RcurlError::new(CurlCode::BadFunctionArgument, "invalid --local-port end")
            })?;
            Ok((min_p, max_p.max(min_p)))
        }
        None => {
            let p: u16 = raw.parse().map_err(|_| {
                RcurlError::new(CurlCode::BadFunctionArgument, "invalid --local-port")
            })?;
            Ok((p, p))
        }
    }
}

fn render_version() -> String {
    format!(
        "rcurl {} ({}) {}\nProtocols: dict file ftp ftps gopher gophers http https imap imaps ipfs ipns ldap ldaps mqtt mqtts pop3 pop3s rtsp rtsps scp sftp smtp smtps telnet tftp ws wss\nFeatures: alt-svc AsynchDNS DoH HSTS HTTP2 HTTP3 HTTPS-proxy IDN IPv6 Largefile libz brotli zstd NTLM PSL SPNEGO SSL threadsafe UnixSockets\n",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::ARCH,
        format_crypto_provider_info(),
    )
}

fn render_help(topic: Option<&str>) -> String {
    let header = "Usage: rcurl [options...] <url>\n";
    let http_help = "\
HTTP options:\n \
  -0, --http1.0              Use HTTP/1.0\n \
      --http1.1              Use HTTP/1.1\n \
      --http2                Use HTTP/2\n \
      --http2-prior-knowledge Use HTTP/2 without Upgrade\n \
      --http3 / --http3-only Use HTTP/3 (QUIC)\n \
      --compressed           Request compressed response (gzip, deflate, br, zstd)\n \
  -d, --data <data>          HTTP POST data\n \
  -F, --form <name=content>  Specify multipart MIME data\n \
  -G, --get                  Put POST data in URL and use GET\n \
  -H, --header <header/@file> Pass custom header(s)\n \
  -I, --head                 Show document info only\n \
      --json <data>          HTTP POST JSON\n \
  -L, --location             Follow redirects\n \
      --alt-svc / --hsts / --etag-save / --etag-compare\n";
    let tls_help = "\
TLS options:\n \
  -k, --insecure             Allow insecure TLS connections\n \
      --cacert <file>        CA certificate to verify peer against\n \
      --capath <dir>         CA directory to verify peer against\n \
      --ca-native            Use system native CA root store\n \
  -E, --cert <cert[:pass]>   Client certificate file\n \
      --key <file>           Client private key file\n \
      --crlfile <file>       Certificate revocation list\n \
      --pinnedpubkey <file>  Public key hash/file to verify peer against\n \
      --cert-status          Verify server certificate status (OCSP)\n \
      --ssl-no-revoke        Disable CRL revocation checks\n \
      --ssl-revoke-best-effort Ignore missing CRL/OCSP distribution points\n \
      --ssl-auto-client-cert Auto-select client cert from OS keychain (macOS)\n \
      --tlsv1.2 / --tlsv1.3  Minimum TLS version\n \
      --ech <config>         Encrypted Client Hello configuration\n";
    let ftp_help = "\
FTP / SFTP / TFTP options:\n \
  -a, --append               Append to target file when uploading\n \
  -B, --use-ascii            Use ASCII/text transfer mode\n \
      --disable-eprt / --disable-epsv  Disable EPRT / EPSV\n \
      --ftp-pasv / --ftp-skip-pasv-ip / --ftp-pret / --ftp-create-dirs\n \
      --ftp-method <method>  Control CWD behavior (multicwd, nocwd, singlecwd)\n \
  -P, --ftp-port <addr>      Use PORT instead of PASV\n \
  -Q, --quote <cmd>          Send FTP/SFTP quote commands\n \
      --ssl / --ssl-reqd / --ftp-ssl-ccc  Control STARTTLS/AUTH TLS\n";
    let mail_help = "\
Mail (SMTP / IMAP / POP3) options:\n \
      --mail-from <addr>     Sender email address (SMTP)\n \
      --mail-rcpt <addr>     Recipient email address (SMTP)\n \
      --mail-rcpt-allowfails Allow RCPT TO failures for bulk mail\n \
      --mail-auth <addr>     Originator address for SMTP AUTH\n \
      --login-options <opts> Server login options (e.g. AUTH=SCRAM-SHA-256)\n \
      --sasl-ir              Enable initial response in SASL authentication\n \
      --sasl-authzid <id>    Identity for PLAIN / SCRAM / DIGEST-MD5 / EXTERNAL\n";
    let ssh_help = "\
SSH (SCP / SFTP) options:\n \
      --pubkey <file>        SSH public key file\n \
      --key <file>           SSH private key file\n \
      --knownhosts <file>    SSH known_hosts file\n \
      --hostpubmd5 / --hostpubsha256  Verify SSH host key fingerprint\n \
      --compressed-ssh       Enable SSH compression\n";
    let proxy_help = "\
Proxy options:\n \
  -x, --proxy <url>          Use specified proxy (HTTP, HTTPS, SOCKS4/5)\n \
      --preproxy <url>       Socks proxy before HTTP proxy\n \
      --noproxy <list>       Comma-separated hosts bypassing proxy\n \
  -p, --proxytunnel          Tunnel via HTTP CONNECT\n \
  -U, --proxy-user <u:p>     Proxy username and password\n \
      --proxy-anyauth / --proxy-basic / --proxy-digest / --proxy-ntlm / --proxy-negotiate\n \
      --proxy-http2 / --proxy-http3  Use HTTP/2 or HTTP/3 CONNECT tunneling\n \
      --socks5-gssapi / --socks5-gssapi-nec / --socks5-gssapi-service <name>\n \
      --proxy-insecure / --proxy-cacert / --proxy-capath / --proxy-cert / --proxy-key\n";
    let auth_help = "\
Authentication options:\n \
  -u, --user <user:password> Server user and password\n \
  -n, --netrc / --netrc-optional / --netrc-file <file>\n \
      --anyauth / --basic / --digest / --ntlm / --negotiate\n \
      --oauth2-bearer <tok>  OAuth 2.0 Bearer token\n \
      --aws-sigv4 <spec>     AWS Signature Version 4\n \
      --location-trusted     Send credentials across redirects to other hosts\n";
    let dns_help = "\
DNS & Network options:\n \
      --dns-servers <addrs>  Custom DNS servers\n \
      --dns-interface <name> Interface for DNS requests\n \
      --dns-ipv4-addr / --dns-ipv6-addr\n \
      --doh-url <url>        Resolve hostnames via DNS-over-HTTPS\n \
      --resolve <h:p:addr>   Provide custom IP for host:port\n \
      --connect-to <h:p:h2:p2> Connect to alternate host/port\n \
  -4, --ipv4 / -6, --ipv6    Resolve names to IPv4 or IPv6 only\n \
      --interface <name>     Use network interface/IP\n \
      --unix-socket / --abstract-unix-socket\n";
    let output_help = "\
Output options:\n \
  -o, --output <file>        Write output to file\n \
  -O, --remote-name          Write output named as remote file\n \
  -J, --remote-header-name   Use Content-Disposition filename\n \
      --output-dir <dir>     Directory to store output files\n \
      --create-dirs          Create necessary local directory hierarchy\n \
      --no-clobber / --skip-existing / --remove-on-error\n \
  -D, --dump-header <file>   Write headers to file\n \
  -w, --write-out <fmt>      Display transfer metadata on stdout/stderr\n \
  -s, --silent / -S, --show-error / -v, --verbose / --trace / --trace-ascii\n";
    let core_help = "\
Core options:\n \
  -A, --user-agent <name>    Send User-Agent <name> to server\n \
  -b, --cookie <data|file>   Send cookies from string/file\n \
  -c, --cookie-jar <file>    Write cookies to <file>\n \
  -C, --continue-at <offset> Resumed transfer offset\n \
  -d, --data <data>          HTTP POST data\n \
  -D, --dump-header <file>   Write received headers to <file>\n \
  -e, --referer <URL>        Referrer URL\n \
  -E, --cert <cert[:pass]>   Client certificate file\n \
  -f, --fail                 Fail fast with no output on HTTP errors\n \
  -F, --form <name=content>  Specify multipart MIME data\n \
  -g, --globoff              Disable URL globbing {} and []\n \
  -G, --get                  Put POST data in URL and use GET\n \
  -H, --header <header/@file> Pass custom header(s)\n \
  -h, --help [category]      Get help for commands ('-h category' lists categories)\n \
  -i, --show-headers         Include response headers in output\n \
  -I, --head                 Show document info only\n \
  -J, --remote-header-name   Use header-provided filename\n \
  -k, --insecure             Allow insecure TLS connections\n \
  -K, --config <file>        Read config from a file\n \
  -L, --location             Follow redirects\n \
  -m, --max-time <seconds>   Maximum time allowed for transfer\n \
  -n, --netrc                Read .netrc for credentials\n \
  -o, --output <file>        Write to file instead of stdout\n \
  -O, --remote-name          Write output to remote filename\n \
  -p, --proxytunnel          Tunnel through HTTP proxy (CONNECT)\n \
  -q, --disable              Disable .curlrc\n \
  -r, --range <range>        Retrieve only byte range\n \
  -R, --remote-time          Set remote timestamp on output file\n \
  -s, --silent               Silent mode\n \
  -S, --show-error           Show error even when -s is used\n \
  -T, --upload-file <file>   Upload local file\n \
  -u, --user <user:password> Server user and password\n \
  -U, --proxy-user <u:p>     Proxy user and password\n \
  -v, --verbose              Verbose output\n \
  -V, --version              Show version number and quit\n \
  -w, --write-out <format>   Output format after completion\n \
  -x, --proxy <url>          Use this proxy\n \
  -X, --request <method>     Specify request method\n \
  -z, --time-cond <time>     Conditional transfer by time\n \
  -Z, --parallel             Perform transfers in parallel\n \
  -:, --next                 Start new operation options\n";

    let body = match topic.map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("all") => format!(
            "{core_help}\n{http_help}\n{tls_help}\n{ftp_help}\n{mail_help}\n{ssh_help}\n{proxy_help}\n{auth_help}\n{dns_help}\n{output_help}"
        ),
        Some("category" | "categories") => "\
Help categories:\n \
  all, auth, dns, ftp, http, mail, output, proxy, ssh, tls\n \
  Use 'rcurl -h <category>' for category-specific options.\n"
            .to_string(),
        Some("http") => http_help.to_string(),
        Some("tls" | "ssl") => tls_help.to_string(),
        Some("ftp" | "sftp" | "tftp") => ftp_help.to_string(),
        Some("mail" | "smtp" | "imap" | "pop3") => mail_help.to_string(),
        Some("ssh" | "scp") => ssh_help.to_string(),
        Some("proxy") => proxy_help.to_string(),
        Some("auth") => auth_help.to_string(),
        Some("dns" | "connection" | "network") => dns_help.to_string(),
        Some("output") => output_help.to_string(),
        _ => core_help.to_string(),
    };
    format!("{header}{body}")
}

fn render_manual() -> String {
    format!(
        "\
RCURL(1)                         User Commands                         RCURL(1)

NAME
    rcurl - transfer a URL (pure-Rust curl-compatible client)

SYNOPSIS
    rcurl [options...] <url>

DESCRIPTION
    rcurl transfers data from or to a server using 28 URL schemes:
    dict, file, ftp, ftps, gopher, gophers, http, https, imap, imaps, ipfs,
    ipns, ldap, ldaps, mqtt, mqtts, pop3, pop3s, rtsp, rtsps, scp, sftp,
    smtp, smtps, telnet, tftp, ws, and wss.

OPTIONS
{}

ENVIRONMENT
    http_proxy, https_proxy, all_proxy, no_proxy (and uppercase variants)
    CURL_HOME / HOME       Directory searched for .curlrc and .netrc
    SSLKEYLOGFILE          Path to export TLS key log secrets (NSS format)
    IPFS_GATEWAY/IPFS_PATH Gateway URL or directory for ipfs:// / ipns://
    SSH_AUTH_SOCK          Unix socket for SSH agent authentication

FILES
    ~/.curlrc              Default per-user configuration file (-q disables)
    ~/.netrc               Default authentication credentials file (-n enables)

EXIT STATUS
    0    Success
    2    Invalid CLI usage or syntax error
    1-101 Standard libcurl CURLE_* exit codes for transfer failures
",
        render_help(Some("all"))
    )
}
