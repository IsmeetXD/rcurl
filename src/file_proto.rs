use crate::cookie::format_http_date;
use crate::error::{CurlCode, RcurlError, Result};
use crate::types::{HeaderItem, OperationConfig, ResumeOffset, TimeCondKind, TransferStats};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::time::{Instant, UNIX_EPOCH};
use url::Url;

pub struct FileResponse {
    pub headers: Vec<HeaderItem>,
    pub raw_headers: String,
    pub body: Vec<u8>,
    pub modified_secs: Option<i64>,
    pub status_code: u16,
}

pub fn execute_file_transfer(
    url: &Url,
    cfg: &OperationConfig,
    upload_data: Option<&[u8]>,
    stats: &mut TransferStats,
) -> Result<FileResponse> {
    let start = Instant::now();
    let path = url.to_file_path().map_err(|_| {
        RcurlError::new(
            CurlCode::UrlMalformat,
            format!("invalid file:// URL '{}'", url.as_str()),
        )
    })?;

    stats.scheme = "FILE".to_string();
    stats.effective_url = url.to_string();

    if let Some(data) = upload_data {
        stats.method = "PUT".to_string();
        if let Some(parent) = path.parent()
            && cfg.create_dirs
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| {
                RcurlError::new(CurlCode::WriteError, format!("create dir failed: {e}"))
            })?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(cfg.continue_at.is_none())
            .open(&path)
            .map_err(|e| {
                RcurlError::new(
                    CurlCode::WriteError,
                    format!("cannot open file {} for writing: {e}", path.display()),
                )
            })?;
        if let Some(ResumeOffset::Exact(off)) = cfg.continue_at {
            file.seek(SeekFrom::Start(off)).map_err(|e| {
                RcurlError::new(CurlCode::WriteError, format!("file seek error: {e}"))
            })?;
        } else if cfg.continue_at == Some(ResumeOffset::Auto) {
            file.seek(SeekFrom::End(0)).map_err(|e| {
                RcurlError::new(CurlCode::WriteError, format!("file seek error: {e}"))
            })?;
        }
        file.write_all(data).map_err(|e| {
            RcurlError::new(CurlCode::WriteError, format!("file write error: {e}"))
        })?;
        stats.size_upload = data.len() as u64;
        stats.time_total = start.elapsed();
        return Ok(FileResponse {
            headers: Vec::new(),
            raw_headers: String::new(),
            body: Vec::new(),
            modified_secs: None,
            status_code: 200,
        });
    }

    stats.method = if cfg.head_only { "HEAD" } else { "GET" }.to_string();
    let meta = fs::metadata(&path).map_err(|e| {
        RcurlError::new(
            CurlCode::FileCouldntReadFile,
            format!("Couldn't open file {}: {e}", path.display()),
        )
    })?;

    if meta.is_dir() {
        return list_directory(&path, cfg, stats, start);
    }

    let file_len = meta.len();
    let modified_secs = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64);

    if let (Some(cond_ts), Some(mod_ts)) = (cfg.time_cond_secs, modified_secs) {
        let skip = match cfg.time_cond {
            TimeCondKind::IfModifiedSince => mod_ts <= cond_ts,
            TimeCondKind::IfUnmodifiedSince => mod_ts > cond_ts,
            TimeCondKind::None => false,
        };
        if skip {
            let mut headers = Vec::new();
            let mut raw = String::new();
            if let Some(m) = modified_secs {
                let dt = format_http_date(m);
                raw.push_str(&format!("Last-Modified: {dt}\r\n"));
                headers.push(HeaderItem {
                    name: "Last-Modified".to_string(),
                    value: dt,
                });
            }
            stats.size_header = raw.len() as u64;
            stats.time_total = start.elapsed();
            return Ok(FileResponse {
                headers,
                raw_headers: raw,
                body: Vec::new(),
                modified_secs,
                status_code: 304,
            });
        }
    }

    let (start_off, read_len) = compute_file_range(file_len, cfg)?;

    if let Some(max) = cfg.max_filesize
        && read_len > max
    {
        return Err(RcurlError::new(
            CurlCode::FilesizeExceeded,
            format!("Maximum file size exceeded ({read_len} > {max})"),
        ));
    }

    let mut headers = vec![
        HeaderItem {
            name: "Content-Length".to_string(),
            value: read_len.to_string(),
        },
        HeaderItem {
            name: "Accept-Ranges".to_string(),
            value: "bytes".to_string(),
        },
    ];
    let mut raw = format!("Content-Length: {read_len}\r\nAccept-Ranges: bytes\r\n");
    if let Some(m) = modified_secs {
        let dt = format_http_date(m);
        raw.push_str(&format!("Last-Modified: {dt}\r\n"));
        headers.push(HeaderItem {
            name: "Last-Modified".to_string(),
            value: dt,
        });
    }

    let body = if cfg.head_only {
        Vec::new()
    } else {
        let mut f = fs::File::open(&path).map_err(|e| {
            RcurlError::new(
                CurlCode::FileCouldntReadFile,
                format!("failed reading file {}: {e}", path.display()),
            )
        })?;
        f.seek(SeekFrom::Start(start_off)).map_err(|e| {
            RcurlError::new(CurlCode::FileCouldntReadFile, format!("seek failed: {e}"))
        })?;
        let mut buf = vec![0u8; read_len as usize];
        f.read_exact(&mut buf).map_err(|e| {
            RcurlError::new(CurlCode::FileCouldntReadFile, format!("read failed: {e}"))
        })?;
        buf
    };

    stats.size_header = raw.len() as u64;
    stats.size_download = body.len() as u64;
    stats.size_delivered = body.len() as u64;
    stats.num_headers = headers.len() as u32;
    stats.time_starttransfer = start.elapsed();
    stats.time_total = start.elapsed();

    Ok(FileResponse {
        headers,
        raw_headers: raw,
        body,
        modified_secs,
        status_code: 200,
    })
}

fn list_directory(
    path: &PathBuf,
    cfg: &OperationConfig,
    stats: &mut TransferStats,
    start: Instant,
) -> Result<FileResponse> {
    let mut names = Vec::new();
    let entries = fs::read_dir(path).map_err(|e| {
        RcurlError::new(
            CurlCode::FileCouldntReadFile,
            format!("cannot read directory {}: {e}", path.display()),
        )
    })?;
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str() {
            let suffix = if entry.file_type().is_ok_and(|t| t.is_dir()) && !cfg.list_only {
                "/"
            } else {
                ""
            };
            names.push(format!("{name}{suffix}\n"));
        }
    }
    names.sort();
    let body = if cfg.head_only {
        Vec::new()
    } else {
        names.concat().into_bytes()
    };
    stats.size_download = body.len() as u64;
    stats.size_delivered = body.len() as u64;
    stats.time_total = start.elapsed();
    Ok(FileResponse {
        headers: Vec::new(),
        raw_headers: String::new(),
        body,
        modified_secs: None,
        status_code: 200,
    })
}

fn compute_file_range(file_len: u64, cfg: &OperationConfig) -> Result<(u64, u64)> {
    if let Some(ResumeOffset::Exact(off)) = cfg.continue_at {
        if off > file_len {
            return Err(RcurlError::new(
                CurlCode::RangeError,
                "resume offset exceeds file length",
            ));
        }
        return Ok((off, file_len - off));
    }
    if let Some(range) = &cfg.range {
        let spec = range.trim();
        let (a, b) = spec.split_once('-').ok_or_else(|| {
            RcurlError::new(CurlCode::RangeError, format!("invalid range '{range}'"))
        })?;
        if a.is_empty() {
            let suffix: u64 = b
                .parse()
                .map_err(|_| RcurlError::new(CurlCode::RangeError, "invalid range suffix"))?;
            let start = file_len.saturating_sub(suffix);
            return Ok((start, file_len - start));
        }
        let start: u64 = a
            .parse()
            .map_err(|_| RcurlError::new(CurlCode::RangeError, "invalid range start"))?;
        if start >= file_len && file_len > 0 {
            return Err(RcurlError::new(CurlCode::RangeError, "range start past EOF"));
        }
        let end = if b.is_empty() {
            file_len.saturating_sub(1)
        } else {
            let e: u64 = b
                .parse()
                .map_err(|_| RcurlError::new(CurlCode::RangeError, "invalid range end"))?;
            e.min(file_len.saturating_sub(1))
        };
        if file_len == 0 {
            return Ok((0, 0));
        }
        if end < start {
            return Err(RcurlError::new(CurlCode::RangeError, "range end < start"));
        }
        return Ok((start, end - start + 1));
    }
    Ok((0, file_len))
}
