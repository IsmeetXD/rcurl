use crate::altsvc::AltSvcCache;
use crate::cookie::CookieJar;
use crate::error::{CurlCode, RcurlError, Result};
use crate::file_proto::execute_file_transfer;
use crate::ftp::execute_ftp_with_sink;
use crate::hsts::HstsCache;
use crate::http_client::{check_proto_allowed, execute_http_with_options};
use crate::http_pool::{HttpConnPool, ResponseSink, UploadSource};
use crate::ipfs::rewrite_ipfs_url;
use crate::ldap::execute_ldap;
use crate::libcurl_gen::generate_libcurl_c_ops;
use crate::mail::{execute_imap, execute_pop3, execute_smtp};
use crate::progress::ProgressReporter;
use crate::simple_protos::{
    execute_dict, execute_gopher, execute_mqtt_with_sink, execute_rtsp, execute_telnet_with_sink,
};
use crate::ssh::{execute_scp, execute_sftp};
use crate::tftp::execute_tftp;
use crate::trace::Tracer;
use crate::types::{
    ClobberMode, FailMode, GlobalConfig, HeaderItem, OperationConfig, ResumeOffset, TransferStats,
};
use crate::urlglob::{ExpandedUrl, expand_url_glob};
use crate::util::write_file_with_parents;
use crate::writeout::format_write_out;
use crate::ws::execute_websocket_with_sink;
use std::collections::HashMap;
use std::fs::{self, FileTimes, OpenOptions};
use std::io::{self, IsTerminal, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};
use tokio::sync::Semaphore;
use url::Url;

#[derive(Debug, Clone)]
struct TransferJob {
    op_index: usize,
    expanded: ExpandedUrl,
    output_template: Option<String>,
    remote_name: bool,
    upload_file: Option<String>,
    xfer_id: u64,
    conn_id: u64,
    urlnum: usize,
}

pub async fn run_global_config(global: &GlobalConfig) -> Result<()> {
    let tracer = Tracer::new(
        global.trace_mode,
        global.trace_file.as_deref(),
        global.stderr_file.as_deref(),
        global.trace_time,
        global.trace_ids,
        global.silent,
        global.show_error,
    )
    .map_err(|e| RcurlError::new(CurlCode::WriteError, format!("trace/stderr open failed: {e}")))?;
    if !global.trace_config.is_empty() {
        tracer.set_trace_config(&global.trace_config);
    }

    if let Some(libcurl_path) = &global.libcurl_out
        && !global.operations.is_empty()
    {
        generate_libcurl_c_ops(&global.operations, libcurl_path)?;
    }

    let mut jobs = Vec::new();
    let mut next_id = 0u64;
    for (op_index, op) in global.operations.iter().enumerate() {
        let mut urlnum = 0usize;
        for target in &op.targets {
            let expanded_urls = expand_url_glob(&target.url, op.globoff || target.globoff)?;
            let upload_expanded = match &target.upload_file {
                Some(u) if u == "-" => expand_url_glob(u, true)?,
                Some(u) => expand_url_glob(u, op.globoff || target.globoff)?,
                None => Vec::new(),
            };

            if expanded_urls.len() == 1 && upload_expanded.len() > 1 {
                let only_url = &expanded_urls[0];
                for up_exp in upload_expanded {
                    jobs.push(TransferJob {
                        op_index,
                        expanded: only_url.clone(),
                        output_template: target.output.clone(),
                        remote_name: target.remote_name || op.remote_name_all,
                        upload_file: Some(up_exp.url),
                        xfer_id: next_id,
                        conn_id: next_id,
                        urlnum,
                    });
                    next_id += 1;
                    urlnum += 1;
                }
            } else {
                for (idx, exp) in expanded_urls.into_iter().enumerate() {
                    let up = if upload_expanded.is_empty() {
                        None
                    } else {
                        Some(upload_expanded[idx.min(upload_expanded.len() - 1)].url.clone())
                    };
                    jobs.push(TransferJob {
                        op_index,
                        expanded: exp,
                        output_template: target.output.clone(),
                        remote_name: target.remote_name || op.remote_name_all,
                        upload_file: up,
                        xfer_id: next_id,
                        conn_id: next_id,
                        urlnum,
                    });
                    next_id += 1;
                    urlnum += 1;
                }
            }
        }
    }

    let pool = HttpConnPool::new();
    if global.parallel && jobs.len() > 1 {
        run_parallel(global, jobs, &tracer, &pool).await
    } else {
        run_sequential(global, jobs, &tracer, &pool).await
    }
}

async fn run_sequential(
    global: &GlobalConfig,
    jobs: Vec<TransferJob>,
    tracer: &Tracer,
    pool: &HttpConnPool,
) -> Result<()> {
    let mut first_error: Option<RcurlError> = None;
    let pace_interval = global
        .rate_per_sec
        .map(|r| Duration::from_secs_f64(1.0 / r));
    let mut last_start: Option<Instant> = None;

    for job in jobs {
        let enqueued_at = Instant::now();
        if let (Some(interval), Some(prev)) = (pace_interval, last_start) {
            let elapsed = prev.elapsed();
            if elapsed < interval {
                tokio::time::sleep(interval - elapsed).await;
            }
        }
        last_start = Some(Instant::now());
        let queue_delay = enqueued_at.elapsed();

        let op = &global.operations[job.op_index];
        if let Err(err) = execute_single_job(global, op, &job, tracer, pool, queue_delay).await {
            tracer.error_msg(&err.to_string());
            if global.fail_early {
                return Err(err);
            }
            if first_error.is_none() {
                first_error = Some(err);
            }
        }
    }

    match first_error {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

async fn run_parallel(
    global: &GlobalConfig,
    jobs: Vec<TransferJob>,
    tracer: &Tracer,
    pool: &HttpConnPool,
) -> Result<()> {
    if !global.parallel_immediate {
        tokio::task::yield_now().await;
    }
    let global_sem = Arc::new(Semaphore::new(global.parallel_max.max(1)));
    let mut host_sems: HashMap<String, Arc<Semaphore>> = HashMap::new();
    let pace_interval = global
        .rate_per_sec
        .map(|r| Duration::from_secs_f64(1.0 / r));
    let pace_next: Option<Arc<tokio::sync::Mutex<Option<Instant>>>> = pace_interval
        .map(|_| Arc::new(tokio::sync::Mutex::new(None)));
    let mut set = tokio::task::JoinSet::new();
    let batch_start = Instant::now();

    for job in jobs {
        let op = global.operations[job.op_index].clone();
        let host_sem = if global.parallel_max_host > 0 {
            let norm = crate::util::normalize_url_with_default_scheme(
                &job.expanded.url,
                op.proto_default.as_deref(),
                op.unix_socket.is_some() || op.abstract_unix_socket.is_some(),
            );
            let host = Url::parse(&norm)
                .ok()
                .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
                .unwrap_or_default();
            Some(
                host_sems
                    .entry(host)
                    .or_insert_with(|| Arc::new(Semaphore::new(global.parallel_max_host)))
                    .clone(),
            )
        } else {
            None
        };

        let g_sem = global_sem.clone();
        let g_clone = global.clone();
        let t_clone = tracer.clone();
        let p_clone = pool.clone();
        let p_next = pace_next.clone();

        set.spawn(async move {
            let _g_permit = g_sem.acquire_owned().await.ok();
            let _h_permit = match host_sem {
                Some(hs) => hs.acquire_owned().await.ok(),
                None => None,
            };
            if let (Some(interval), Some(p_lock)) = (pace_interval, p_next) {
                let sleep_dur = {
                    let mut guard = p_lock.lock().await;
                    let now = Instant::now();
                    let target = match *guard {
                        Some(next) if next > now => next,
                        _ => now,
                    };
                    *guard = Some(target + interval);
                    target.saturating_duration_since(now)
                };
                if !sleep_dur.is_zero() {
                    tokio::time::sleep(sleep_dur).await;
                }
            }
            let queue_delay = batch_start.elapsed();
            execute_single_job(&g_clone, &op, &job, &t_clone, &p_clone, queue_delay).await
        });
    }

    let mut first_error: Option<RcurlError> = None;
    while let Some(res) = set.join_next().await {
        match res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                tracer.error_msg(&err.to_string());
                if global.fail_early {
                    set.abort_all();
                    return Err(err);
                }
                if first_error.is_none() {
                    first_error = Some(err);
                }
            }
            Err(join_err) if join_err.is_cancelled() => {}
            Err(join_err) => {
                let err = RcurlError::new(
                    CurlCode::FailedInit,
                    format!("parallel task panic: {join_err}"),
                );
                if global.fail_early {
                    set.abort_all();
                    return Err(err);
                }
                if first_error.is_none() {
                    first_error = Some(err);
                }
            }
        }
    }

    match first_error {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

enum OutputDest {
    File(fs::File, PathBuf),
    Stdout,
    Skip,
}

struct RunnerOutputSink<'a> {
    cfg: &'a OperationConfig,
    job: &'a TransferJob,
    pre_output_path: Option<PathBuf>,
    dest: Option<OutputDest>,
    final_path: Option<PathBuf>,
    raw_headers_captured: String,
    streamed: bool,
    explicit_stdout: bool,
    stdout_is_tty: bool,
}

impl<'a> RunnerOutputSink<'a> {
    fn new(cfg: &'a OperationConfig, job: &'a TransferJob, pre_output_path: Option<PathBuf>) -> Self {
        Self {
            cfg,
            job,
            pre_output_path,
            dest: None,
            final_path: None,
            raw_headers_captured: String::new(),
            streamed: false,
            explicit_stdout: job.output_template.as_deref() == Some("-"),
            stdout_is_tty: io::stdout().is_terminal(),
        }
    }
}

impl ResponseSink for RunnerOutputSink<'_> {
    fn on_final_headers(
        &mut self,
        status_code: u16,
        all_raw_headers: &str,
        final_headers: &[HeaderItem],
        effective_url: &str,
        _stats: &TransferStats,
    ) -> Result<()> {
        self.streamed = true;
        self.raw_headers_captured = all_raw_headers.to_string();
        if self.cfg.out_null {
            self.dest = Some(OutputDest::Skip);
            return Ok(());
        }
        let final_output = resolve_post_output_path(
            self.cfg,
            self.job,
            self.pre_output_path.clone(),
            final_headers,
            effective_url,
        )?;
        let append =
            matches!(self.cfg.continue_at, Some(ResumeOffset::Exact(_))) && status_code == 206;
        if let Some(path) = final_output {
            if self.cfg.skip_existing && path.exists() && !append {
                self.final_path = Some(path);
                self.dest = Some(OutputDest::Skip);
                return Ok(());
            }
            let (mut f, target_path) =
                open_output_file_atomic(&path, self.cfg.clobber_mode, append, self.cfg.create_dirs)?;
            self.final_path = Some(target_path.clone());
            if self.cfg.include_headers {
                f.write_all(all_raw_headers.as_bytes()).map_err(|e| {
                    RcurlError::new(CurlCode::WriteError, format!("write failed: {e}"))
                })?;
                if self.cfg.no_buffer {
                    let _ = f.flush();
                }
            }
            self.dest = Some(OutputDest::File(f, target_path));
        } else {
            let mut stdout = io::stdout().lock();
            if self.cfg.include_headers {
                stdout.write_all(all_raw_headers.as_bytes()).map_err(|e| {
                    RcurlError::new(CurlCode::WriteError, format!("stdout write failed: {e}"))
                })?;
                if self.cfg.no_buffer {
                    let _ = stdout.flush();
                }
            }
            self.dest = Some(OutputDest::Stdout);
        }
        Ok(())
    }

    fn write_body(&mut self, chunk: &[u8], no_buffer: bool) -> Result<()> {
        match self.dest.as_mut() {
            Some(OutputDest::File(f, _)) => {
                f.write_all(chunk).map_err(|e| {
                    RcurlError::new(CurlCode::WriteError, format!("write failed: {e}"))
                })?;
                if no_buffer {
                    let _ = f.flush();
                }
            }
            Some(OutputDest::Stdout) => {
                if !self.explicit_stdout && self.stdout_is_tty && chunk.contains(&0) {
                    return Err(RcurlError::new(
                        CurlCode::WriteError,
                        "Binary output can mess up your terminal. Use \"--output -\" to tell rcurl to output it to your terminal anyway, or consider \"--output <FILE>\" to save to a file.",
                    ));
                }
                let mut stdout = io::stdout().lock();
                stdout.write_all(chunk).map_err(|e| {
                    RcurlError::new(CurlCode::WriteError, format!("stdout write failed: {e}"))
                })?;
                if no_buffer {
                    let _ = stdout.flush();
                }
            }
            Some(OutputDest::Skip) | None => {}
        }
        Ok(())
    }

    fn finish(&mut self, last_modified_secs: Option<i64>, effective_url: &str) -> Result<()> {
        match self.dest.as_mut() {
            Some(OutputDest::File(f, target_path)) => {
                let _ = f.flush();
                if self.cfg.xattr {
                    set_origin_xattr(target_path, effective_url);
                }
                #[cfg(unix)]
                if let Some(mode) = self.cfg.create_file_mode {
                    let _ = f.set_permissions(fs::Permissions::from_mode(mode));
                }
                if self.cfg.remote_time
                    && let Some(mod_secs) = last_modified_secs
                {
                    let st = UNIX_EPOCH + Duration::from_secs(mod_secs.max(0) as u64);
                    let _ = f.set_times(FileTimes::new().set_modified(st));
                }
            }
            Some(OutputDest::Stdout) => {
                let _ = io::stdout().flush();
            }
            Some(OutputDest::Skip) | None => {}
        }
        Ok(())
    }
}

async fn execute_single_job(
    global: &GlobalConfig,
    cfg: &OperationConfig,
    job: &TransferJob,
    tracer: &Tracer,
    pool: &HttpConnPool,
    queue_delay: Duration,
) -> Result<()> {
    let mut cfg = cfg.clone();

    let pre_output_path = resolve_pre_output_path(&cfg, job)?;
    if let Some(path) = &pre_output_path {
        if cfg.skip_existing && path.exists() {
            tracer.info(
                job.xfer_id,
                job.conn_id,
                &format!("Skipping existing file '{}'", path.display()),
            );
            return Ok(());
        }
        if cfg.continue_at == Some(ResumeOffset::Auto) {
            let existing_len = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            cfg.continue_at = Some(ResumeOffset::Exact(existing_len));
        }
    }

    let stdout_is_target = pre_output_path.is_none() && !cfg.remote_header_name && !cfg.out_null;
    let mut progress = ProgressReporter::new(
        global.progress_mode,
        global.silent,
        stdout_is_target,
        tracer.clone(),
    );

    let mut cookies = CookieJar::default();
    cookies.load_cookie_inputs(&cfg.cookies, cfg.junk_session_cookies)?;
    let mut hsts = match &cfg.hsts_file {
        Some(p) => HstsCache::load(p)?,
        None => HstsCache::default(),
    };
    let mut altsvc = match &cfg.alt_svc_file {
        Some(p) => AltSvcCache::load(p)?,
        None => AltSvcCache::default(),
    };

    let rewritten_url = if job.expanded.url.starts_with("ipfs://")
        || job.expanded.url.starts_with("ipns://")
    {
        rewrite_ipfs_url(&job.expanded.url, &cfg)?
    } else {
        job.expanded.url.clone()
    };

    let candidate_url = crate::util::normalize_url_with_default_scheme(
        &rewritten_url,
        cfg.proto_default.as_deref(),
        cfg.unix_socket.is_some() || cfg.abstract_unix_socket.is_some(),
    );
    let parsed_scheme = Url::parse(&candidate_url)
        .ok()
        .map(|u| u.scheme().to_ascii_lowercase())
        .or_else(|| cfg.proto_default.as_ref().map(|s| s.to_ascii_lowercase()))
        .unwrap_or_else(|| "http".to_string());

    check_proto_allowed(&parsed_scheme, cfg.proto_spec.as_deref())?;

    let make_url = || -> Result<Url> {
        Url::parse(&candidate_url).map_err(|e| {
            RcurlError::new(CurlCode::UrlMalformat, format!("invalid URL '{candidate_url}': {e}"))
        })
    };

    if cfg.test_duphandle {
        let dup = cfg.clone();
        cfg = dup;
    }
    if cfg.test_event {
        tokio::task::yield_now().await;
    }

    let base_stats = || TransferStats {
        input_url: job.expanded.url.clone(),
        urlnum: job.urlnum,
        xfer_id: job.xfer_id,
        conn_id: job.conn_id,
        proto_default: cfg.proto_default.clone(),
        ..TransferStats::default()
    };

    let mut out_sink = RunnerOutputSink::new(&cfg, job, pre_output_path.clone());
    let mut is_ftp_upload = false;

    let res = match parsed_scheme.as_str() {
        "file" => {
            let url = make_url()?;
            let upload_bytes = match &job.upload_file {
                Some(p) => Some(read_upload_bytes(Path::new(p))?),
                None => None,
            };
            let mut stats = base_stats();
            let resp = execute_file_transfer(&url, &cfg, upload_bytes.as_deref(), &mut stats)?;
            Ok((stats, resp.body, resp.raw_headers, resp.modified_secs, resp.headers))
        }
        "ws" | "wss" => {
            let url = make_url()?;
            let mut stats = base_stats();
            let resp = execute_websocket_with_sink(
                &url,
                &cfg,
                &cookies,
                Some(&mut out_sink),
                true,
                tracer,
                &mut stats,
            )
            .await?;
            Ok((stats, resp.body, resp.raw_headers, None, resp.headers))
        }
        "ftp" | "ftps" => {
            let url = make_url()?;
            let upload_bytes = match &job.upload_file {
                Some(p) => Some(read_upload_bytes(Path::new(p))?),
                None => None,
            };
            is_ftp_upload = upload_bytes.is_some();
            let mut stats = base_stats();
            let fut = execute_ftp_with_sink(
                &url,
                &cfg,
                upload_bytes.as_deref(),
                Some(&mut out_sink),
                tracer,
                &mut progress,
                &mut stats,
            );
            let resp = run_with_max_time(cfg.max_time, fut).await?;
            Ok((stats, resp.body, resp.raw_headers, resp.modified_secs, resp.headers))
        }
        "tftp" => {
            let url = make_url()?;
            let upload_bytes = match &job.upload_file {
                Some(p) => Some(read_upload_bytes(Path::new(p))?),
                None => None,
            };
            let mut stats = base_stats();
            let fut = execute_tftp(
                &url,
                &cfg,
                upload_bytes.as_deref(),
                tracer,
                &mut progress,
                &mut stats,
            );
            let body = run_with_max_time(cfg.max_time, fut).await?;
            Ok((stats, body, String::new(), None, Vec::new()))
        }
        "dict" => {
            let url = make_url()?;
            let mut stats = base_stats();
            let resp = run_with_max_time(cfg.max_time, execute_dict(&url, &cfg, tracer, &mut stats)).await?;
            Ok((stats, resp.body, resp.raw_headers, None, resp.headers))
        }
        "gopher" | "gophers" => {
            let url = make_url()?;
            let mut stats = base_stats();
            let resp = run_with_max_time(cfg.max_time, execute_gopher(&url, &cfg, tracer, &mut stats)).await?;
            Ok((stats, resp.body, resp.raw_headers, None, resp.headers))
        }
        "telnet" => {
            let url = make_url()?;
            let upload_bytes = match &job.upload_file {
                Some(p) => Some(read_upload_bytes(Path::new(p))?),
                None => None,
            };
            let mut stats = base_stats();
            let resp = run_with_max_time(
                cfg.max_time,
                execute_telnet_with_sink(
                    &url,
                    &cfg,
                    upload_bytes.as_deref(),
                    Some(&mut out_sink),
                    true,
                    tracer,
                    &mut stats,
                ),
            )
            .await?;
            Ok((stats, resp.body, resp.raw_headers, None, resp.headers))
        }
        "rtsp" | "rtsps" => {
            let url = make_url()?;
            let upload_bytes = match &job.upload_file {
                Some(p) => Some(read_upload_bytes(Path::new(p))?),
                None => None,
            };
            let mut stats = base_stats();
            let resp = run_with_max_time(
                cfg.max_time,
                execute_rtsp(&url, &cfg, upload_bytes.as_deref(), tracer, &mut stats),
            )
            .await?;
            Ok((stats, resp.body, resp.raw_headers, None, resp.headers))
        }
        "mqtt" | "mqtts" => {
            let url = make_url()?;
            let upload_bytes = match &job.upload_file {
                Some(p) => Some(read_upload_bytes(Path::new(p))?),
                None => None,
            };
            let mut stats = base_stats();
            let resp = run_with_max_time(
                cfg.max_time,
                execute_mqtt_with_sink(
                    &url,
                    &cfg,
                    upload_bytes.as_deref(),
                    Some(&mut out_sink),
                    tracer,
                    &mut stats,
                ),
            )
            .await?;
            Ok((stats, resp.body, resp.raw_headers, None, resp.headers))
        }
        "smtp" | "smtps" => {
            let url = make_url()?;
            let upload_bytes = match &job.upload_file {
                Some(p) => Some(read_upload_bytes(Path::new(p))?),
                None if !cfg.data_parts.is_empty() => {
                    let combined = cfg
                        .data_parts
                        .iter()
                        .map(|d| d.value.as_str())
                        .collect::<Vec<_>>()
                        .join("\r\n");
                    Some(combined.into_bytes())
                }
                None => None,
            };
            let mut stats = base_stats();
            let resp = run_with_max_time(
                cfg.max_time,
                execute_smtp(&url, &cfg, upload_bytes.as_deref(), tracer, &mut stats),
            )
            .await?;
            Ok((stats, resp.body, resp.raw_headers, None, resp.headers))
        }
        "imap" | "imaps" => {
            let url = make_url()?;
            let upload_bytes = match &job.upload_file {
                Some(p) => Some(read_upload_bytes(Path::new(p))?),
                None => None,
            };
            let mut stats = base_stats();
            let resp = run_with_max_time(
                cfg.max_time,
                execute_imap(&url, &cfg, upload_bytes.as_deref(), tracer, &mut stats),
            )
            .await?;
            Ok((stats, resp.body, resp.raw_headers, None, resp.headers))
        }
        "pop3" | "pop3s" => {
            let url = make_url()?;
            let mut stats = base_stats();
            let resp = run_with_max_time(
                cfg.max_time,
                execute_pop3(&url, &cfg, tracer, &mut stats),
            )
            .await?;
            Ok((stats, resp.body, resp.raw_headers, None, resp.headers))
        }
        "sftp" => {
            let url = make_url()?;
            let upload_bytes = match &job.upload_file {
                Some(p) => Some(read_upload_bytes(Path::new(p))?),
                None => None,
            };
            let mut stats = base_stats();
            let resp = run_with_max_time(
                cfg.max_time,
                execute_sftp(&url, &cfg, upload_bytes.as_deref(), tracer, &mut stats),
            )
            .await?;
            Ok((stats, resp.body, resp.raw_headers, None, resp.headers))
        }
        "scp" => {
            let url = make_url()?;
            let upload_bytes = match &job.upload_file {
                Some(p) => Some(read_upload_bytes(Path::new(p))?),
                None => None,
            };
            let mut stats = base_stats();
            let resp = run_with_max_time(
                cfg.max_time,
                execute_scp(&url, &cfg, upload_bytes.as_deref(), tracer, &mut stats),
            )
            .await?;
            Ok((stats, resp.body, resp.raw_headers, None, resp.headers))
        }
        "ldap" | "ldaps" => {
            let url = make_url()?;
            let mut stats = base_stats();
            let resp = run_with_max_time(
                cfg.max_time,
                execute_ldap(&url, &cfg, tracer, &mut stats),
            )
            .await?;
            Ok((stats, resp.body, resp.raw_headers, None, resp.headers))
        }
        _ => {
            let upload_src = match job.upload_file.as_deref() {
                Some(p) => UploadSource::File(Path::new(p)),
                None => UploadSource::None,
            };
            execute_http_with_options(
                &rewritten_url,
                upload_src,
                Some(&mut out_sink),
                Some(pool),
                &cfg,
                &mut cookies,
                &mut hsts,
                &mut altsvc,
                tracer,
                &mut progress,
                job.xfer_id,
                job.conn_id,
                job.urlnum,
            )
            .await
            .map(|o| (o.stats, o.body, o.raw_headers, o.last_modified_secs, o.headers))
        }
    };

    progress.finish();

    let (mut stats, body, raw_headers, last_modified_secs, resp_headers) = match res {
        Ok(tuple) => tuple,
        Err(err) => {
            if cfg.remove_on_error
                && let Some(p) = out_sink.final_path.as_ref().or(pre_output_path.as_ref())
                && p.exists()
            {
                let _ = fs::remove_file(p);
            }
            if let Some(wo) = &cfg.write_out {
                let err_stats = TransferStats {
                    input_url: job.expanded.url.clone(),
                    urlnum: job.urlnum,
                    xfer_id: job.xfer_id,
                    conn_id: job.conn_id,
                    proto_default: cfg.proto_default.clone(),
                    time_queue: queue_delay,
                    ..TransferStats::default()
                };
                let _ = format_write_out(wo, &err_stats, err.code, Some(&err.message), tracer);
            }
            return Err(err);
        }
    };
    stats.time_queue = queue_delay;

    if let Some(cj) = &cfg.cookie_jar {
        cookies.save_netscape(cj)?;
    }
    if let Some(hf) = &cfg.hsts_file {
        hsts.save(hf)?;
    }
    if let Some(af) = &cfg.alt_svc_file {
        altsvc.save(af)?;
    }
    if let Some(dump_path) = &cfg.dump_header {
        if dump_path == Path::new("-") {
            let _ = io::stdout().write_all(raw_headers.as_bytes());
        } else {
            write_file_with_parents(dump_path, raw_headers.as_bytes(), "dump headers")?;
        }
    }

    let mut transfer_err: Option<RcurlError> = None;
    if stats.http_code >= 400 && cfg.fail_mode == FailMode::FailWithBody {
        transfer_err = Some(RcurlError::new(
            CurlCode::HttpReturnedError,
            format!("The requested URL returned error: {}", stats.http_code),
        ));
    }

    if out_sink.streamed {
        if let Some(p) = &out_sink.final_path {
            stats.filename_effective = Some(p.display().to_string());
        }
    } else if !is_ftp_upload {
        out_sink.on_final_headers(
            stats.http_code,
            &raw_headers,
            &resp_headers,
            &stats.effective_url,
            &stats,
        )?;
        if let Some(p) = &out_sink.final_path {
            stats.filename_effective = Some(p.display().to_string());
        }
        if !body.is_empty() {
            out_sink.write_body(&body, cfg.no_buffer)?;
        }
        out_sink.finish(last_modified_secs, &stats.effective_url)?;
    }

    let _ = is_ftp_upload;

    let final_code = transfer_err
        .as_ref()
        .map(|e| e.code)
        .unwrap_or(CurlCode::Ok);
    if let Some(wo) = &cfg.write_out {
        format_write_out(
            wo,
            &stats,
            final_code,
            transfer_err.as_ref().map(|e| e.message.as_str()),
            tracer,
        )?;
    }

    match transfer_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

async fn run_with_max_time<T, F>(max_time: Option<Duration>, fut: F) -> Result<T>
where
    F: std::future::Future<Output = Result<T>>,
{
    match max_time {
        Some(d) => tokio::time::timeout(d, fut)
            .await
            .map_err(|_| RcurlError::new(CurlCode::OperationTimedout, "Operation timed out"))?,
        None => fut.await,
    }
}

fn read_upload_bytes(path: &Path) -> Result<Vec<u8>> {
    if path == Path::new("-") {
        let mut buf = Vec::new();
        std::io::stdin()
            .read_to_end(&mut buf)
            .map_err(|e| RcurlError::new(CurlCode::ReadError, format!("stdin read failed: {e}")))?;
        Ok(buf)
    } else {
        fs::read(path).map_err(|e| {
            RcurlError::new(
                CurlCode::ReadError,
                format!("failed reading upload file {}: {e}", path.display()),
            )
        })
    }
}

fn resolve_pre_output_path(cfg: &OperationConfig, job: &TransferJob) -> Result<Option<PathBuf>> {
    if cfg.out_null {
        return Ok(None);
    }
    if let Some(tmpl) = &job.output_template {
        let resolved = job.expanded.resolve_output(tmpl)?;
        if resolved == "-" {
            return Ok(None);
        }
        return Ok(Some(apply_output_dir(cfg, PathBuf::from(resolved))));
    }
    if job.remote_name && !cfg.remote_header_name {
        let name = derive_remote_filename(&job.expanded.url);
        return Ok(Some(apply_output_dir(cfg, PathBuf::from(name))));
    }
    Ok(None)
}

fn resolve_post_output_path(
    cfg: &OperationConfig,
    job: &TransferJob,
    pre: Option<PathBuf>,
    headers: &[HeaderItem],
    effective_url: &str,
) -> Result<Option<PathBuf>> {
    if cfg.remote_header_name && job.output_template.is_none() {
        if let Some(cd) = headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("content-disposition"))
            && let Some(fname) = extract_content_disposition_filename(&cd.value)
        {
            return Ok(Some(apply_output_dir(cfg, PathBuf::from(fname))));
        }
        if job.remote_name {
            let name = derive_remote_filename(effective_url);
            return Ok(Some(apply_output_dir(cfg, PathBuf::from(name))));
        }
    }
    Ok(pre)
}

fn apply_output_dir(cfg: &OperationConfig, p: PathBuf) -> PathBuf {
    match &cfg.output_dir {
        Some(dir) if p.is_relative() => dir.join(p),
        _ => p,
    }
}

fn open_output_file_atomic(
    path: &Path,
    mode: ClobberMode,
    append: bool,
    create_dirs: bool,
) -> Result<(fs::File, PathBuf)> {
    let ensure_parents = |p: &Path| -> Result<()> {
        if create_dirs
            && let Some(parent) = p.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| {
                RcurlError::new(CurlCode::WriteError, format!("create dir failed: {e}"))
            })?;
        }
        Ok(())
    };

    if append {
        ensure_parents(path)?;
        let f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| {
                RcurlError::new(
                    CurlCode::WriteError,
                    format!("failed opening output {}: {e}", path.display()),
                )
            })?;
        return Ok((f, path.to_path_buf()));
    }

    if mode == ClobberMode::Never {
        ensure_parents(path)?;
        match OpenOptions::new().write(true).create_new(true).open(path) {
            Ok(f) => return Ok((f, path.to_path_buf())),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(RcurlError::new(
                    CurlCode::WriteError,
                    format!("failed opening output {}: {e}", path.display()),
                ));
            }
        }
        let parent = path.parent().unwrap_or_else(|| Path::new(""));
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("output");
        let ext = path.extension().and_then(|e| e.to_str());
        for n in 1..=9999 {
            let candidate_name = match ext {
                Some(e) if !e.is_empty() => format!("{stem}-{n}.{e}"),
                _ => format!(
                    "{}.{n}",
                    path.file_name().and_then(|f| f.to_str()).unwrap_or("output")
                ),
            };
            let cand = parent.join(candidate_name);
            match OpenOptions::new().write(true).create_new(true).open(&cand) {
                Ok(f) => return Ok((f, cand)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(RcurlError::new(
                        CurlCode::WriteError,
                        format!("failed opening output {}: {e}", cand.display()),
                    ));
                }
            }
        }
        return Err(RcurlError::new(
            CurlCode::WriteError,
            format!("output file {} exists and clobber limit reached", path.display()),
        ));
    }

    ensure_parents(path)?;
    let f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
        .map_err(|e| {
            RcurlError::new(
                CurlCode::WriteError,
                format!("failed opening output {}: {e}", path.display()),
            )
        })?;
    Ok((f, path.to_path_buf()))
}

fn derive_remote_filename(raw_url: &str) -> String {
    let parsed = Url::parse(raw_url).ok();
    let path = parsed
        .as_ref()
        .map(|u| u.path())
        .unwrap_or("");
    let seg = path
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or("");
    let decoded = percent_encoding::percent_decode_str(seg)
        .decode_utf8_lossy()
        .to_string();
    sanitize_basename(&decoded).unwrap_or_else(|| "index.html".to_string())
}

fn extract_content_disposition_filename(val: &str) -> Option<String> {
    for part in val.split(';').map(str::trim) {
        if let Some(rest) = part
            .strip_prefix("filename*=")
            .or_else(|| part.strip_prefix("FILENAME*="))
        {
            let cleaned = rest.trim().trim_matches('"');
            let encoded = cleaned.rsplit("''").next().unwrap_or(cleaned);
            let decoded = percent_encoding::percent_decode_str(encoded)
                .decode_utf8_lossy()
                .to_string();
            if let Some(safe) = sanitize_basename(&decoded) {
                return Some(safe);
            }
        }
    }
    for part in val.split(';').map(str::trim) {
        if let Some(rest) = part
            .strip_prefix("filename=")
            .or_else(|| part.strip_prefix("FILENAME="))
        {
            let cleaned = rest.trim().trim_matches('"');
            if let Some(safe) = sanitize_basename(cleaned) {
                return Some(safe);
            }
        }
    }
    None
}

fn sanitize_basename(raw: &str) -> Option<String> {
    let base = raw.rsplit(['/', '\\']).next()?;
    let clean: String = base
        .chars()
        .filter(|&c| !c.is_control())
        .collect();
    if clean.is_empty() || clean == "." || clean == ".." {
        None
    } else {
        Some(clean)
    }
}

#[cfg(target_os = "macos")]
fn set_origin_xattr(path: &Path, raw_url: &str) {
    let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) else {
        return;
    };
    let clean_url = match Url::parse(raw_url) {
        Ok(mut u) => {
            let _ = u.set_username("");
            let _ = u.set_password(None);
            u.to_string()
        }
        Err(_) => raw_url.to_string(),
    };
    for attr in [b"user.xdg.origin.url\0".as_slice(), b"user.rcurl.url\0".as_slice()] {
        unsafe {
            let _ = libc::setxattr(
                c_path.as_ptr(),
                attr.as_ptr() as *const libc::c_char,
                clean_url.as_ptr() as *const libc::c_void,
                clean_url.len(),
                0,
                0,
            );
        }
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn set_origin_xattr(path: &Path, raw_url: &str) {
    let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) else {
        return;
    };
    let clean_url = match Url::parse(raw_url) {
        Ok(mut u) => {
            let _ = u.set_username("");
            let _ = u.set_password(None);
            u.to_string()
        }
        Err(_) => raw_url.to_string(),
    };
    let attr = b"user.xdg.origin.url\0";
    unsafe {
        let _ = libc::setxattr(
            c_path.as_ptr(),
            attr.as_ptr() as *const libc::c_char,
            clean_url.as_ptr() as *const libc::c_void,
            clean_url.len(),
            0,
        );
    }
}

#[cfg(not(unix))]
fn set_origin_xattr(_path: &Path, _raw_url: &str) {}
