use crate::error::{CurlCode, RcurlError, Result};
use crate::types::OperationConfig;
use std::fs;
use std::path::Path;
use url::Url;

/// Rewrites `ipfs://<cid>/...` or `ipns://<name>/...` into an HTTP(S) gateway URL.
pub fn rewrite_ipfs_url(raw: &str, cfg: &OperationConfig) -> Result<String> {
    let parsed = Url::parse(raw).map_err(|e| {
        RcurlError::new(CurlCode::UrlMalformat, format!("invalid IPFS URL '{raw}': {e}"))
    })?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "ipfs" && scheme != "ipns" {
        return Ok(raw.to_string());
    }

    let cid = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| RcurlError::new(CurlCode::UrlMalformat, "IPFS URL missing CID/host"))?;

    let gateway_raw = detect_gateway(cfg)?;
    let normalized_gw = if gateway_raw.contains("://") {
        gateway_raw
    } else {
        format!("http://{gateway_raw}")
    };
    let mut gw = Url::parse(&normalized_gw).map_err(|_| {
        RcurlError::new(
            CurlCode::BadFunctionArgument,
            format!("--ipfs-gateway was given a malformed URL '{normalized_gw}'"),
        )
    })?;
    if gw.query().is_some() {
        return Err(RcurlError::new(
            CurlCode::UrlMalformat,
            "IPFS gateway URL must not contain query string",
        ));
    }

    let gw_path = gw.path().trim_end_matches('/');
    let sub_path = match parsed.path() {
        "/" | "" => "",
        p => p,
    };
    let new_path = format!("{gw_path}/{scheme}/{cid}{sub_path}");
    gw.set_path(&new_path);
    gw.set_query(parsed.query());
    gw.set_fragment(parsed.fragment());
    Ok(gw.to_string())
}

fn detect_gateway(cfg: &OperationConfig) -> Result<String> {
    if let Some(gw) = &cfg.ipfs_gateway {
        return Ok(gw.clone());
    }
    if let Ok(env_gw) = std::env::var("IPFS_GATEWAY")
        && !env_gw.trim().is_empty()
    {
        return Ok(env_gw.trim().to_string());
    }
    let ipfs_dir = if let Ok(p) = std::env::var("IPFS_PATH") {
        Path::new(&p).to_path_buf()
    } else if let Some(home) = std::env::var_os("HOME") {
        Path::new(&home).join(".ipfs")
    } else {
        return Err(RcurlError::new(
            CurlCode::FileCouldntReadFile,
            "IPFS automatic gateway detection failed (set --ipfs-gateway or IPFS_GATEWAY)",
        ));
    };

    let gw_file = ipfs_dir.join("gateway");
    let content = fs::read_to_string(&gw_file).map_err(|_| {
        RcurlError::new(
            CurlCode::FileCouldntReadFile,
            "IPFS automatic gateway detection failed (no gateway file or --ipfs-gateway)",
        )
    })?;
    let line = content
        .lines()
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            RcurlError::new(
                CurlCode::FileCouldntReadFile,
                "IPFS gateway file is empty",
            )
        })?;
    Ok(line.to_string())
}
