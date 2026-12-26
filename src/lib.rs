//! `rcurl`: pure-Rust curl-compatible transfer tool and library.

pub mod altsvc;
pub mod auth;
pub mod cli;
pub mod config;
pub mod cookie;
pub mod dns;
pub mod error;
pub mod ffi;
pub mod file_proto;
pub mod ftp;
pub mod gssapi;
pub mod hsts;
pub mod http3;
pub mod http_client;
pub mod http_pool;
pub mod httpsig;
pub mod ipfs;
pub mod ldap;
pub mod libcurl_gen;
pub mod mail;
pub mod mime;
pub mod net;
pub mod ntlm;
pub mod progress;
pub mod runner;
pub mod simple_protos;
pub mod ssh;
pub mod tftp;
pub mod tls;
pub mod trace;
pub mod types;
pub mod urlglob;
pub mod util;
pub mod writeout;
pub mod ws;

use altsvc::AltSvcCache;
use cli::{CliAction, parse_cli_args};
use cookie::CookieJar;
use error::Result;
use hsts::HstsCache;
use http_client::{TransferOutcome, execute_http_with_retries};
use progress::ProgressReporter;
use runner::run_global_config;
use trace::Tracer;
use types::{GlobalConfig, OperationConfig, ProgressMode, TraceMode, UrlTarget};

/// High-level Rust transfer handle modeled after libcurl's easy interface.
#[derive(Debug, Clone)]
pub struct Easy {
    pub config: OperationConfig,
}

impl Easy {
    pub fn new(url: impl Into<String>) -> Self {
        let mut config = OperationConfig::default();
        config.targets.push(UrlTarget {
            url: url.into(),
            output: None,
            remote_name: false,
            upload_file: None,
            globoff: false,
        });
        Self { config }
    }

    pub fn method(mut self, method: impl Into<String>) -> Self {
        self.config.method = Some(method.into());
        self
    }

    pub fn header(mut self, header: impl Into<String>) -> Self {
        self.config.headers.push(header.into());
        self
    }

    pub fn follow_location(mut self, follow: bool) -> Self {
        self.config.follow_location = follow;
        self
    }

    pub fn insecure(mut self, insecure: bool) -> Self {
        self.config.tls.insecure = insecure;
        self
    }

    pub async fn perform(&self) -> Result<TransferOutcome> {
        let url = self
            .config
            .targets
            .first()
            .map(|t| t.url.as_str())
            .unwrap_or("");
        let tracer = Tracer::new(TraceMode::None, None, None, false, false, true, false)
            .map_err(|e| error::RcurlError::new(error::CurlCode::FailedInit, e.to_string()))?;
        let mut progress = ProgressReporter::new(ProgressMode::None, true, false, tracer.clone());
        let mut cookies = CookieJar::default();
        let mut hsts = HstsCache::default();
        let mut altsvc = AltSvcCache::default();
        execute_http_with_retries(
            url,
            None,
            &self.config,
            &mut cookies,
            &mut hsts,
            &mut altsvc,
            &tracer,
            &mut progress,
            0,
            0,
            0,
        )
        .await
    }
}

/// Runs `rcurl` with CLI arguments (excluding argv[0]), returning optional info text (`--help`/`--version`) or executing transfers.
pub async fn run_args(args: &[String]) -> Result<Option<String>> {
    match parse_cli_args(args)? {
        CliAction::ExitOk(text) => Ok(Some(text)),
        CliAction::Run(global) => {
            run_global_config(&global).await?;
            Ok(None)
        }
    }
}

pub async fn run_global(global: &GlobalConfig) -> Result<()> {
    run_global_config(global).await
}
