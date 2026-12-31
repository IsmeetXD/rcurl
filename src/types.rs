use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HttpVersionPref {
    #[default]
    Any,
    Http10,
    Http11,
    Http2,
    Http2PriorKnowledge,
    Http3,
    Http3Only,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IpVersionPref {
    #[default]
    Any,
    V4,
    V6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TlsVersionPref {
    #[default]
    Default,
    Tls12,
    Tls13,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthPreference {
    #[default]
    None,
    Basic,
    Digest,
    Bearer,
    Ntlm,
    Negotiate,
    Any,
    AwsSigV4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FailMode {
    #[default]
    None,
    FailNoBody,
    FailWithBody,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClobberMode {
    #[default]
    Default,
    Never,
    Always,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProgressMode {
    #[default]
    Stats,
    Bar,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TraceMode {
    #[default]
    None,
    Verbose,
    Ascii,
    Hex,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TimeCondKind {
    #[default]
    None,
    IfModifiedSince,
    IfUnmodifiedSince,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyKind {
    Http,
    Https,
    Socks4,
    Socks4a,
    Socks5,
    Socks5h,
}

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub tunnel: bool,
    pub http10: bool,
    pub headers: Vec<String>,
    pub auth_preference: AuthPreference,
    pub tls: TlsConfig,
    pub suppress_connect_headers: bool,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            kind: ProxyKind::Http,
            host: String::new(),
            port: 1080,
            username: None,
            password: None,
            tunnel: false,
            http10: false,
            headers: Vec::new(),
            auth_preference: AuthPreference::Basic,
            tls: TlsConfig::default(),
            suppress_connect_headers: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FtpMethod {
    #[default]
    MultiCwd,
    NoCwd,
    SingleCwd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FtpSslLevel {
    #[default]
    None,
    Try,
    Control,
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FtpCccMode {
    #[default]
    Passive,
    Active,
}

#[derive(Debug, Clone, Default)]
pub struct TlsConfig {
    pub insecure: bool,
    pub cacert: Option<PathBuf>,
    pub capath: Option<PathBuf>,
    pub ca_native: bool,
    pub client_cert: Option<PathBuf>,
    pub client_key: Option<PathBuf>,
    pub key_passwd: Option<String>,
    pub cert_type: Option<String>,
    pub key_type: Option<String>,
    pub pinned_pubkey: Option<String>,
    pub min_version: TlsVersionPref,
    pub max_version: TlsVersionPref,
    pub no_alpn: bool,
    pub no_sessionid: bool,
    pub ciphers: Option<String>,
    pub tls13_ciphers: Option<String>,
    pub curves: Option<String>,
    pub sigalgs: Option<String>,
    pub crl_file: Option<PathBuf>,
    pub cert_status: bool,
    pub ssl_no_revoke: bool,
    pub ech: Option<String>,
    pub early_data: bool,
    pub disable_verify_host: bool,
    pub cacert_blob: Option<Vec<u8>>,
    pub client_cert_blob: Option<Vec<u8>>,
    pub client_key_blob: Option<Vec<u8>>,
    pub issuer_cert: Option<PathBuf>,
    pub issuer_cert_blob: Option<Vec<u8>>,
    pub ca_cache_timeout: Option<u64>,
    pub revoke_best_effort: bool,
    pub ssl_sessions: Option<PathBuf>,
    pub auto_client_cert: bool,
}

#[derive(Debug, Clone)]
pub enum FormSource {
    Text(String),
    Bytes(Vec<u8>),
    File { path: PathBuf, show_filename: bool },
    Stdin { show_filename: bool },
    Subparts(Vec<FormField>),
}

#[derive(Debug, Clone)]
pub struct FormField {
    pub name: String,
    pub source: FormSource,
    pub filename: Option<String>,
    pub content_type: Option<String>,
    pub headers: Vec<String>,
    pub encoder: Option<String>,
}

#[derive(Debug, Clone)]
pub enum BodyInput {
    None,
    Bytes(Vec<u8>),
    File(PathBuf),
    Stdin,
    Form(Vec<FormField>),
}

#[derive(Debug, Clone)]
pub struct ResolveEntry {
    pub force: bool,
    pub host: String,
    pub port: u16,
    pub addrs: Vec<std::net::IpAddr>,
}

#[derive(Debug, Clone)]
pub struct ConnectToEntry {
    pub source_host: String,
    pub source_port: Option<u16>,
    pub target_host: String,
    pub target_port: Option<u16>,
}

#[derive(Debug, Clone)]
pub struct UrlTarget {
    pub url: String,
    pub output: Option<String>,
    pub remote_name: bool,
    pub upload_file: Option<String>,
    pub globoff: bool,
}

#[derive(Debug, Clone)]
pub struct OperationConfig {
    pub targets: Vec<UrlTarget>,
    pub method: Option<String>,
    pub request_target: Option<String>,
    pub path_as_is: bool,
    pub head_only: bool,
    pub get_with_data: bool,
    pub headers: Vec<String>,
    pub user_agent: Option<String>,
    pub referer: Option<String>,
    pub auto_referer: bool,
    pub data_parts: Vec<DataPart>,
    pub raw_post_body: Option<Vec<u8>>,
    pub url_queries: Vec<DataPart>,
    pub json_body: bool,
    pub form_fields: Vec<FormField>,
    pub form_escape: bool,
    pub follow_location: bool,
    pub follow_obey_code: bool,
    pub location_trusted: bool,
    pub max_redirs: usize,
    pub post301: bool,
    pub post302: bool,
    pub post303: bool,
    pub http_version: HttpVersionPref,
    pub http09_allowed: bool,
    pub compressed: bool,
    pub tr_encoding: bool,
    pub raw: bool,
    pub ignore_content_length: bool,
    pub expect100_timeout: Duration,
    pub userpwd: Option<String>,
    pub disallow_username_in_url: bool,
    pub auth_pref: AuthPreference,
    pub oauth2_bearer: Option<String>,
    pub aws_sigv4: Option<String>,
    pub netrc: bool,
    pub netrc_optional: bool,
    pub netrc_file: Option<PathBuf>,
    pub cookies: Vec<String>,
    pub cookie_jar: Option<PathBuf>,
    pub junk_session_cookies: bool,
    pub hsts_file: Option<PathBuf>,
    pub alt_svc_file: Option<PathBuf>,
    pub etag_save: Option<PathBuf>,
    pub etag_compare: Option<PathBuf>,
    pub time_cond: TimeCondKind,
    pub time_cond_secs: Option<i64>,
    pub range: Option<String>,
    pub continue_at: Option<ResumeOffset>,
    pub max_filesize: Option<u64>,
    pub dump_header: Option<PathBuf>,
    pub include_headers: bool,
    pub remote_name_all: bool,
    pub remote_header_name: bool,
    pub remote_time: bool,
    pub output_dir: Option<PathBuf>,
    pub create_dirs: bool,
    pub clobber_mode: ClobberMode,
    pub skip_existing: bool,
    pub remove_on_error: bool,
    pub out_null: bool,
    pub no_buffer: bool,
    pub list_only: bool,
    pub fail_mode: FailMode,
    pub globoff: bool,
    pub proto_spec: Option<String>,
    pub proto_redir_spec: Option<String>,
    pub proto_default: Option<String>,
    pub tls: TlsConfig,
    pub proxy: Option<ProxyConfig>,
    pub preproxy: Option<ProxyConfig>,
    pub noproxy: Option<String>,
    pub unix_socket: Option<PathBuf>,
    pub abstract_unix_socket: Option<String>,
    pub interface: Option<String>,
    pub ip_tos: Option<i32>,
    pub haproxy_protocol: bool,
    pub haproxy_clientip: Option<String>,
    pub ip_version: IpVersionPref,
    pub resolve: Vec<ResolveEntry>,
    pub connect_to: Vec<ConnectToEntry>,
    pub dns_servers: Option<String>,
    pub dns_interface: Option<String>,
    pub dns_ipv4_addr: Option<String>,
    pub dns_ipv6_addr: Option<String>,
    pub doh_url: Option<String>,
    pub doh_insecure: bool,
    pub doh_cert_status: bool,
    pub happy_eyeballs_timeout_ms: u64,
    pub local_port: Option<(u16, u16)>,
    pub tcp_nodelay: bool,
    pub no_keepalive: bool,
    pub keepalive_time: Option<u64>,
    pub keepalive_intvl: Option<u64>,
    pub keepalive_cnt: Option<u32>,
    pub connect_timeout: Duration,
    pub max_time: Option<Duration>,
    pub server_response_timeout: Option<Duration>,
    pub limit_rate: Option<u64>,
    pub max_send_speed: Option<u64>,
    pub speed_limit: Option<u64>,
    pub speed_time: Duration,
    pub fresh_connect: bool,
    pub forbid_reuse: bool,
    pub maxage_conn: Option<Duration>,
    pub maxlifetime_conn: Option<Duration>,
    pub dns_cache_timeout: Duration,
    pub dns_shuffle_addresses: bool,
    pub http200_aliases: Vec<String>,
    pub keep_sending_on_error: bool,
    pub rtsp_request: Option<i32>,
    pub rtsp_session_id: Option<String>,
    pub rtsp_stream_uri: Option<String>,
    pub rtsp_transport: Option<String>,
    pub rtsp_client_cseq: Option<u32>,
    pub rtsp_server_cseq: Option<u32>,
    pub retry: u32,
    pub retry_delay: Option<Duration>,
    pub retry_max_time: Option<Duration>,
    pub retry_all_errors: bool,
    pub retry_connrefused: bool,
    pub write_out: Option<String>,
    pub ws_send: Option<Vec<u8>>,
    // FTP / TFTP / Telnet / File / IPFS options
    pub append: bool,
    pub use_ascii: bool,
    pub crlf: bool,
    pub create_file_mode: Option<u32>,
    pub xattr: bool,
    pub quote: Vec<String>,
    pub ftp_port: Option<String>,
    pub disable_epsv: bool,
    pub disable_eprt: bool,
    pub ftp_pret: bool,
    pub ftp_skip_pasv_ip: bool,
    pub ftp_create_dirs: bool,
    pub ftp_method: FtpMethod,
    pub ftp_account: Option<String>,
    pub ftp_alternative_to_user: Option<String>,
    pub ftp_ssl_level: FtpSslLevel,
    pub ftp_ssl_ccc: bool,
    pub ftp_ssl_ccc_mode: FtpCccMode,
    pub tftp_blksize: u16,
    pub tftp_no_options: bool,
    pub telnet_options: Vec<String>,
    pub ipfs_gateway: Option<String>,
    pub upload_flags: u8,
    // Mail (SMTP / IMAP / POP3)
    pub mail_from: Option<String>,
    pub mail_rcpt: Vec<String>,
    pub mail_auth: Option<String>,
    pub mail_rcpt_allowfails: bool,
    pub login_options: Option<String>,
    pub sasl_authzid: Option<String>,
    pub sasl_ir: bool,
    // HTTP Message Signatures (RFC 9421)
    pub httpsig_algo: Option<String>,
    pub httpsig_headers: Option<String>,
    pub httpsig_key: Option<String>,
    pub httpsig_keyid: Option<String>,
    // SSH (SFTP / SCP)
    pub pubkey: Option<PathBuf>,
    pub knownhosts: Option<PathBuf>,
    pub hostpubmd5: Option<String>,
    pub hostpubsha256: Option<String>,
    pub compressed_ssh: bool,
    // Additional Proxy / TLS / Network options
    pub ftp_pasv: bool,
    pub socks5_basic: bool,
    pub socks5_gssapi: bool,
    pub socks5_gssapi_nec: bool,
    pub service_name: Option<String>,
    pub proxy_service_name: Option<String>,
    pub tcp_fastopen: bool,
    pub mptcp: bool,
    pub vlan_priority: Option<i32>,
    pub tls_earlydata: bool,
    pub ssl_allow_beast: bool,
    pub ssl_no_revoke: bool,
    pub ssl_revoke_best_effort: bool,
    pub ssl_auto_client_cert: bool,
    pub delegation: Option<String>,
    pub ssl_sessions: Option<PathBuf>,
    pub test_duphandle: bool,
    pub test_event: bool,
    pub proxy_http2: bool,
    pub proxy_http3: bool,
    pub tls_auth_type: Option<String>,
    pub tls_user: Option<String>,
    pub tls_password: Option<String>,
    pub proxy_tls_auth_type: Option<String>,
    pub proxy_tls_user: Option<String>,
    pub proxy_tls_password: Option<String>,
    pub proxy_ssl_allow_beast: bool,
    pub proxy_ssl_auto_client_cert: bool,
    pub pause: Arc<PauseState>,
    pub callbacks: Option<Arc<dyn TransferCallbacks>>,
}

#[derive(Debug, Clone)]
pub enum DataPartKind {
    Ascii,
    Binary,
    Raw,
    UrlEncode,
    Json,
    UrlQueryRaw,
}

#[derive(Debug, Clone)]
pub struct DataPart {
    pub kind: DataPartKind,
    pub value: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResumeOffset {
    Auto,
    Exact(u64),
}

impl Default for OperationConfig {
    fn default() -> Self {
        Self {
            targets: Vec::new(),
            method: None,
            request_target: None,
            path_as_is: false,
            head_only: false,
            get_with_data: false,
            headers: Vec::new(),
            user_agent: None,
            referer: None,
            auto_referer: false,
            data_parts: Vec::new(),
            raw_post_body: None,
            url_queries: Vec::new(),
            json_body: false,
            form_fields: Vec::new(),
            form_escape: false,
            follow_location: false,
            follow_obey_code: false,
            location_trusted: false,
            max_redirs: 30,
            post301: false,
            post302: false,
            post303: false,
            http_version: HttpVersionPref::Any,
            http09_allowed: false,
            compressed: false,
            tr_encoding: false,
            raw: false,
            ignore_content_length: false,
            expect100_timeout: Duration::from_secs(1),
            userpwd: None,
            disallow_username_in_url: false,
            auth_pref: AuthPreference::None,
            oauth2_bearer: None,
            aws_sigv4: None,
            netrc: false,
            netrc_optional: false,
            netrc_file: None,
            cookies: Vec::new(),
            cookie_jar: None,
            junk_session_cookies: false,
            hsts_file: None,
            alt_svc_file: None,
            etag_save: None,
            etag_compare: None,
            time_cond: TimeCondKind::None,
            time_cond_secs: None,
            range: None,
            continue_at: None,
            max_filesize: None,
            dump_header: None,
            include_headers: false,
            remote_name_all: false,
            remote_header_name: false,
            remote_time: false,
            output_dir: None,
            create_dirs: false,
            clobber_mode: ClobberMode::Default,
            skip_existing: false,
            remove_on_error: false,
            out_null: false,
            no_buffer: false,
            list_only: false,
            fail_mode: FailMode::None,
            globoff: false,
            proto_spec: None,
            proto_redir_spec: None,
            proto_default: None,
            tls: TlsConfig::default(),
            proxy: None,
            preproxy: None,
            noproxy: None,
            unix_socket: None,
            abstract_unix_socket: None,
            interface: None,
            ip_tos: None,
            haproxy_protocol: false,
            haproxy_clientip: None,
            ip_version: IpVersionPref::Any,
            resolve: Vec::new(),
            connect_to: Vec::new(),
            dns_servers: None,
            dns_interface: None,
            dns_ipv4_addr: None,
            dns_ipv6_addr: None,
            doh_url: None,
            doh_insecure: false,
            doh_cert_status: false,
            happy_eyeballs_timeout_ms: 200,
            local_port: None,
            tcp_nodelay: true,
            no_keepalive: false,
            keepalive_time: None,
            keepalive_intvl: None,
            keepalive_cnt: None,
            connect_timeout: Duration::from_secs(300),
            max_time: None,
            server_response_timeout: None,
            limit_rate: None,
            max_send_speed: None,
            speed_limit: None,
            speed_time: Duration::from_secs(30),
            fresh_connect: false,
            forbid_reuse: false,
            maxage_conn: Some(Duration::from_secs(118)),
            maxlifetime_conn: None,
            dns_cache_timeout: Duration::from_secs(60),
            dns_shuffle_addresses: false,
            http200_aliases: Vec::new(),
            keep_sending_on_error: false,
            rtsp_request: None,
            rtsp_session_id: None,
            rtsp_stream_uri: None,
            rtsp_transport: None,
            rtsp_client_cseq: None,
            rtsp_server_cseq: None,
            retry: 0,
            retry_delay: None,
            retry_max_time: None,
            retry_all_errors: false,
            retry_connrefused: false,
            write_out: None,
            ws_send: None,
            append: false,
            use_ascii: false,
            crlf: false,
            create_file_mode: None,
            xattr: false,
            quote: Vec::new(),
            ftp_port: None,
            disable_epsv: false,
            disable_eprt: false,
            ftp_pret: false,
            ftp_skip_pasv_ip: true,
            ftp_create_dirs: false,
            ftp_method: FtpMethod::MultiCwd,
            ftp_account: None,
            ftp_alternative_to_user: None,
            ftp_ssl_level: FtpSslLevel::None,
            ftp_ssl_ccc: false,
            ftp_ssl_ccc_mode: FtpCccMode::Passive,
            tftp_blksize: 512,
            tftp_no_options: false,
            telnet_options: Vec::new(),
            ipfs_gateway: None,
            upload_flags: 0,
            mail_from: None,
            mail_rcpt: Vec::new(),
            mail_auth: None,
            mail_rcpt_allowfails: false,
            login_options: None,
            sasl_authzid: None,
            sasl_ir: false,
            httpsig_algo: None,
            httpsig_headers: None,
            httpsig_key: None,
            httpsig_keyid: None,
            pubkey: None,
            knownhosts: None,
            hostpubmd5: None,
            hostpubsha256: None,
            compressed_ssh: false,
            ftp_pasv: true,
            socks5_basic: false,
            socks5_gssapi: false,
            socks5_gssapi_nec: false,
            service_name: None,
            proxy_service_name: None,
            tcp_fastopen: false,
            mptcp: false,
            vlan_priority: None,
            tls_earlydata: false,
            ssl_allow_beast: false,
            ssl_no_revoke: false,
            ssl_revoke_best_effort: false,
            ssl_auto_client_cert: false,
            delegation: None,
            ssl_sessions: None,
            test_duphandle: false,
            test_event: false,
            proxy_http2: false,
            proxy_http3: false,
            tls_auth_type: None,
            tls_user: None,
            tls_password: None,
            proxy_tls_auth_type: None,
            proxy_tls_user: None,
            proxy_tls_password: None,
            proxy_ssl_allow_beast: false,
            proxy_ssl_auto_client_cert: false,
            pause: Arc::new(PauseState::default()),
            callbacks: None,
        }
    }
}

impl OperationConfig {
    /// Returns a `TlsConfig` synchronized with top-level operation TLS overrides.
    pub fn effective_tls(&self) -> std::borrow::Cow<'_, TlsConfig> {
        if (self.ssl_sessions.is_some() && self.tls.ssl_sessions.is_none())
            || (self.ssl_auto_client_cert && !self.tls.auto_client_cert)
            || (self.ssl_no_revoke && !self.tls.ssl_no_revoke)
            || (self.ssl_revoke_best_effort && !self.tls.revoke_best_effort)
        {
            let mut t = self.tls.clone();
            if t.ssl_sessions.is_none() {
                t.ssl_sessions = self.ssl_sessions.clone();
            }
            if self.ssl_auto_client_cert {
                t.auto_client_cert = true;
            }
            if self.ssl_no_revoke {
                t.ssl_no_revoke = true;
            }
            if self.ssl_revoke_best_effort {
                t.revoke_best_effort = true;
            }
            std::borrow::Cow::Owned(t)
        } else {
            std::borrow::Cow::Borrowed(&self.tls)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadCbResult {
    Bytes(usize),
    Pause,
    Abort,
}

#[derive(Debug, Clone)]
pub struct FtpFileInfo {
    pub filename: String,
    pub filetype: i32,
    pub time: i64,
    pub perm: u32,
    pub size: i64,
    pub hardlinks: i64,
    pub target: Option<String>,
    pub raw_perm: Option<String>,
    pub raw_user: Option<String>,
    pub raw_group: Option<String>,
    pub raw_time: Option<String>,
    pub flags: u32,
}

#[derive(Debug, Default)]
pub struct PauseState {
    recv_paused: AtomicBool,
    send_paused: AtomicBool,
    notify: tokio::sync::Notify,
}

impl PauseState {
    pub fn set_action(&self, action: i32) {
        self.recv_paused.store((action & 1) != 0, Ordering::Release);
        self.send_paused.store((action & 4) != 0, Ordering::Release);
        self.notify.notify_waiters();
    }

    pub fn pause_recv(&self, paused: bool) {
        self.recv_paused.store(paused, Ordering::Release);
        if !paused {
            self.notify.notify_waiters();
        }
    }

    pub fn pause_send(&self, paused: bool) {
        self.send_paused.store(paused, Ordering::Release);
        if !paused {
            self.notify.notify_waiters();
        }
    }

    pub fn is_recv_paused(&self) -> bool {
        self.recv_paused.load(Ordering::Acquire)
    }

    pub fn is_send_paused(&self) -> bool {
        self.send_paused.load(Ordering::Acquire)
    }

    pub async fn wait_recv_unpaused(&self) {
        while self.recv_paused.load(Ordering::Acquire) {
            self.notify.notified().await;
        }
    }

    pub async fn wait_send_unpaused(&self) {
        while self.send_paused.load(Ordering::Acquire) {
            self.notify.notified().await;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushDecision {
    Ok,
    Deny,
    ErrorOut,
}

pub trait TransferCallbacks: Send + Sync + std::fmt::Debug {
    fn on_resolver_start(&self) -> crate::error::Result<()> {
        Ok(())
    }
    fn on_opensocket(
        &self,
        _purpose: i32,
        _addr: std::net::SocketAddr,
        _socktype: i32,
        _proto: i32,
    ) -> crate::error::Result<Option<i32>> {
        Ok(None)
    }
    fn on_sockopt(&self, _fd: i32, _purpose: i32) -> i32 {
        0
    }
    fn has_closesocket(&self) -> bool {
        false
    }
    fn on_closesocket(&self, _fd: i32) -> i32 {
        0
    }
    fn on_prereq(
        &self,
        _remote_ip: &str,
        _local_ip: &str,
        _remote_port: u16,
        _local_port: u16,
    ) -> crate::error::Result<()> {
        Ok(())
    }
    fn has_read(&self) -> bool {
        false
    }
    fn read_total_len(&self) -> Option<u64> {
        None
    }
    fn on_read(&self, _buf: &mut [u8]) -> crate::error::Result<ReadCbResult> {
        Ok(ReadCbResult::Bytes(0))
    }
    fn has_seek(&self) -> bool {
        false
    }
    fn on_seek(&self, _offset: i64, _origin: i32) -> i32 {
        2
    }
    fn has_trailer(&self) -> bool {
        false
    }
    fn on_trailer(&self) -> crate::error::Result<Vec<(String, String)>> {
        Ok(Vec::new())
    }
    fn on_ssh_hostkey(
        &self,
        _keytype: i32,
        _key_bytes: &[u8],
        _known_match: Option<(i32, Vec<u8>, i32)>,
    ) -> Option<bool> {
        None
    }
    fn wildcard_enabled(&self) -> bool {
        false
    }
    fn on_fnmatch(&self, _pattern: &str, _candidate: &str) -> Option<i32> {
        None
    }
    fn on_chunk_bgn(&self, _info: &FtpFileInfo, _remains: i32) -> Option<i32> {
        None
    }
    fn on_chunk_end(&self) -> Option<i32> {
        None
    }
    fn has_interleave(&self) -> bool {
        false
    }
    fn on_interleave(&self, _channel: u8, _payload: &[u8]) -> crate::error::Result<()> {
        Ok(())
    }
    fn has_push(&self) -> bool {
        false
    }
    fn on_push_promise(
        &self,
        _headers: &[(String, String)],
    ) -> Option<(PushDecision, Arc<dyn TransferCallbacks>, Arc<PauseState>)> {
        None
    }
    fn on_push_headers(&self, _raw_headers: &str) -> crate::error::Result<()> {
        Ok(())
    }
    fn on_push_body(&self, _chunk: &[u8]) -> crate::error::Result<()> {
        Ok(())
    }
    fn on_push_finish(&self, _result_code: i32, _total_bytes: u64) {}
}

#[derive(Debug, Clone)]
pub struct GlobalConfig {
    pub operations: Vec<OperationConfig>,
    pub silent: bool,
    pub show_error: bool,
    pub fail_early: bool,
    pub parallel: bool,
    pub parallel_immediate: bool,
    pub parallel_max: usize,
    pub parallel_max_host: usize,
    pub rate_per_sec: Option<f64>,
    pub progress_mode: ProgressMode,
    pub trace_mode: TraceMode,
    pub verbosity: u8,
    pub trace_file: Option<PathBuf>,
    pub trace_time: bool,
    pub trace_ids: bool,
    pub trace_config: Vec<String>,
    pub stderr_file: Option<PathBuf>,
    pub libcurl_out: Option<PathBuf>,
    pub dump_ca_embed: bool,
    pub variables: HashMap<String, String>,
    pub disable_curlrc: bool,
}

impl Default for GlobalConfig {
    fn default() -> Self {
        Self {
            operations: vec![OperationConfig::default()],
            silent: false,
            show_error: false,
            fail_early: false,
            parallel: false,
            parallel_immediate: false,
            parallel_max: 50,
            parallel_max_host: 0,
            rate_per_sec: None,
            progress_mode: ProgressMode::Stats,
            trace_mode: TraceMode::None,
            verbosity: 0,
            trace_file: None,
            trace_time: false,
            trace_ids: false,
            trace_config: Vec::new(),
            stderr_file: None,
            libcurl_out: None,
            dump_ca_embed: false,
            variables: HashMap::new(),
            disable_curlrc: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct HeaderItem {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Default)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub pem: String,
}

#[derive(Debug, Clone, Default)]
pub struct TransferStats {
    pub input_url: String,
    pub effective_url: String,
    pub scheme: String,
    pub method: String,
    pub http_code: u16,
    pub http_connect: u16,
    pub http_version: String,
    pub content_type: Option<String>,
    pub redirect_url: Option<String>,
    pub referer: Option<String>,
    pub remote_ip: Option<String>,
    pub remote_port: Option<u16>,
    pub local_ip: Option<String>,
    pub local_port: Option<u16>,
    pub filename_effective: Option<String>,
    pub size_download: u64,
    pub size_upload: u64,
    pub size_header: u64,
    pub size_request: u64,
    pub size_delivered: u64,
    pub num_redirects: u32,
    pub num_connects: u32,
    pub num_headers: u32,
    pub num_retries: u32,
    pub proxy_used: bool,
    pub ssl_verify_result: i64,
    pub proxy_ssl_verify_result: i64,
    pub certs: Vec<CertInfo>,
    pub time_namelookup: Duration,
    pub time_connect: Duration,
    pub time_appconnect: Duration,
    pub time_pretransfer: Duration,
    pub time_redirect: Duration,
    pub time_starttransfer: Duration,
    pub time_total: Duration,
    pub response_header_sets: Vec<(String, Vec<HeaderItem>)>,
    pub last_status_line: String,
    pub urlnum: usize,
    pub xfer_id: u64,
    pub conn_id: u64,
    pub proto_default: Option<String>,
    pub filetime: Option<i64>,
    pub content_length_download: Option<i64>,
    pub content_length_upload: Option<i64>,
    pub httpauth_avail: u32,
    pub httpauth_used: u32,
    pub proxyauth_avail: u32,
    pub proxyauth_used: u32,
    pub condition_unmet: bool,
    pub retry_after: Option<i64>,
    pub os_errno: i32,
    pub ftp_entry_path: Option<String>,
    pub rtsp_session_id: Option<String>,
    pub rtsp_client_cseq: u32,
    pub rtsp_server_cseq: u32,
    pub rtsp_cseq_recv: u32,
    pub proxy_error: i32,
    pub time_queue: Duration,
    pub time_posttransfer: Duration,
    pub tls_earlydata_sent: i64,
}
