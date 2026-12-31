#![allow(clippy::missing_safety_doc)]

use crate::altsvc::AltSvcCache;
use crate::cookie::CookieJar;
use crate::error::CurlCode;
use crate::file_proto::execute_file_transfer;
use crate::ftp::execute_ftp;
use crate::hsts::{HstsCache, HstsEntry};
use crate::http_client::execute_http_with_options;
use crate::http_pool::{CURL_MAX_WRITE_SIZE, HttpConnPool, ResponseSink, UploadSource};
use crate::ipfs::rewrite_ipfs_url;
use crate::ldap::execute_ldap;
use crate::mail::{execute_imap, execute_pop3, execute_smtp};
use crate::net::{BoxedStream, connect_for_url, parse_proxy_url};
use crate::progress::ProgressReporter;
use crate::simple_protos::{execute_dict, execute_gopher, execute_mqtt, execute_rtsp, execute_telnet};
use crate::ssh::{execute_scp, execute_sftp};
use crate::tftp::execute_tftp;
use crate::trace::Tracer;
use crate::types::{
    AuthPreference, DataPart, DataPartKind, FailMode, FormField, FormSource, FtpFileInfo,
    FtpMethod, FtpSslLevel, HttpVersionPref, IpVersionPref, OperationConfig, PauseState,
    ProgressMode, ProxyConfig, ProxyKind, PushDecision, ReadCbResult, ResumeOffset, TimeCondKind,
    TlsVersionPref, TraceMode, TransferCallbacks, TransferStats, UrlTarget,
};
use crate::util::{format_compact_timestamp, parse_compact_timestamp};
use crate::ws::{connect_websocket, execute_websocket};
use futures_util::{SinkExt, StreamExt};
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString};
use std::io::{self, Write};
use std::os::raw::{c_char, c_double, c_int, c_long, c_uint, c_void};
use std::path::PathBuf;
use std::ptr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;
use tokio_tungstenite::WebSocketStream;
use tungstenite::Message;
use url::Url;

static FFI_RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
static GLOBAL_INIT_FLAGS: Mutex<c_long> = Mutex::new(0);

unsafe extern "C" {
    fn curl_easy_setopt(curl: *mut c_void, option: c_int, ...) -> c_int;
    fn curl_easy_getinfo(curl: *mut c_void, info: c_int, ...) -> c_int;
    fn curl_multi_setopt(multi: *mut c_void, option: c_int, ...) -> c_int;
    fn curl_share_setopt(share: *mut c_void, option: c_int, ...) -> c_int;
    fn curl_formadd(httppost: *mut *mut c_void, last_post: *mut *mut c_void, ...) -> c_int;
    fn curl_formfree(form: *mut c_void);
    fn rcurl_fwrite_stderr(fp: *mut c_void, buf: *const c_char, len: usize);
    fn curl_mprintf(format: *const c_char, ...) -> c_int;
    fn curl_mfprintf(fd: *mut c_void, format: *const c_char, ...) -> c_int;
    fn curl_msprintf(buffer: *mut c_char, format: *const c_char, ...) -> c_int;
    fn curl_msnprintf(buffer: *mut c_char, maxlength: usize, format: *const c_char, ...) -> c_int;
    fn curl_mvprintf(format: *const c_char, args: *mut c_void) -> c_int;
    fn curl_mvfprintf(fd: *mut c_void, format: *const c_char, args: *mut c_void) -> c_int;
    fn curl_mvsprintf(buffer: *mut c_char, format: *const c_char, args: *mut c_void) -> c_int;
    fn curl_mvsnprintf(
        buffer: *mut c_char,
        maxlength: usize,
        format: *const c_char,
        args: *mut c_void,
    ) -> c_int;
    fn curl_maprintf(format: *const c_char, ...) -> *mut c_char;
    fn curl_mvaprintf(format: *const c_char, args: *mut c_void) -> *mut c_char;
}

#[repr(transparent)]
struct SyncFnPtr(*const c_void);
unsafe impl Sync for SyncFnPtr {}

/// Keeps C variadic shim symbols linked into `cdylib` output on all linkers.
#[used]
static C_SHIM_ANCHOR: [SyncFnPtr; 16] = [
    SyncFnPtr(curl_easy_setopt as *const c_void),
    SyncFnPtr(curl_easy_getinfo as *const c_void),
    SyncFnPtr(curl_multi_setopt as *const c_void),
    SyncFnPtr(curl_share_setopt as *const c_void),
    SyncFnPtr(curl_formadd as *const c_void),
    SyncFnPtr(curl_formfree as *const c_void),
    SyncFnPtr(curl_mprintf as *const c_void),
    SyncFnPtr(curl_mfprintf as *const c_void),
    SyncFnPtr(curl_msprintf as *const c_void),
    SyncFnPtr(curl_msnprintf as *const c_void),
    SyncFnPtr(curl_mvprintf as *const c_void),
    SyncFnPtr(curl_mvfprintf as *const c_void),
    SyncFnPtr(curl_mvsprintf as *const c_void),
    SyncFnPtr(curl_mvsnprintf as *const c_void),
    SyncFnPtr(curl_maprintf as *const c_void),
    SyncFnPtr(curl_mvaprintf as *const c_void),
];

fn runtime() -> &'static tokio::runtime::Runtime {
    FFI_RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio FFI runtime")
    })
}

fn run_ffi_future<F, T>(fut: F) -> T
where
    F: std::future::Future<Output = T> + Send,
    T: Send,
{
    if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::scope(|s| {
            s.spawn(|| runtime().block_on(fut))
                .join()
                .expect("ffi worker thread")
        })
    } else {
        runtime().block_on(fut)
    }
}

fn alloc_c_bytes(bytes: &[u8]) -> *mut c_char {
    unsafe {
        let ptr = libc::malloc(bytes.len() + 1) as *mut u8;
        if ptr.is_null() {
            return ptr::null_mut();
        }
        if !bytes.is_empty() {
            ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
        }
        *ptr.add(bytes.len()) = 0;
        ptr as *mut c_char
    }
}

fn alloc_c_str(s: &str) -> *mut c_char {
    alloc_c_bytes(s.as_bytes())
}

unsafe fn cstr_to_string(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    Some(unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned())
}

// ---------------------------------------------------------------------------
// C Struct Definitions matching curl 8.25.0 ABI
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct CurlSlist {
    pub data: *mut c_char,
    pub next: *mut CurlSlist,
}

#[repr(C)]
pub struct CurlBlob {
    pub data: *mut c_void,
    pub len: usize,
    pub flags: c_uint,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CurlHeader {
    pub name: *mut c_char,
    pub value: *mut c_char,
    pub amount: usize,
    pub index: usize,
    pub origin: c_uint,
    pub anchor: *mut c_void,
}

#[repr(C)]
pub struct CurlEasyOption {
    pub name: *const c_char,
    pub id: c_int,
    pub opt_type: c_int,
    pub flags: c_uint,
}

#[repr(C)]
pub struct CurlWaitFd {
    pub fd: c_int,
    pub events: i16,
    pub revents: i16,
}

#[repr(C)]
pub union CurlMsgData {
    pub whatever: *mut c_void,
    pub result: c_int,
}

#[repr(C)]
pub struct CurlMsg {
    pub msg: c_int,
    pub easy_handle: *mut c_void,
    pub data: CurlMsgData,
}

#[repr(C)]
pub struct CurlWsFrame {
    pub age: c_int,
    pub flags: c_int,
    pub offset: i64,
    pub bytesleft: i64,
    pub len: usize,
}

#[repr(C)]
pub struct CurlCertInfo {
    pub num_of_certs: c_int,
    pub certinfo: *mut *mut CurlSlist,
}

#[repr(C)]
pub struct CurlTlsSessionInfo {
    pub backend: c_int,
    pub internals: *mut c_void,
}

#[repr(C)]
struct RcurlTlsInternals {
    magic: u32,
    tls_version_num: u32,
    alpn: *const c_char,
    cert_count: c_int,
}

#[repr(C)]
struct CurlSockAddrWrap {
    family: c_int,
    socktype: c_int,
    protocol: c_int,
    addrlen: c_uint,
    addr: libc::sockaddr_storage,
}

#[repr(C)]
struct CurlHstsEntryC {
    name: *mut c_char,
    namelen: usize,
    bitfield: c_uint,
    expire: [c_char; 18],
}

#[repr(C)]
struct CurlIndexC {
    index: usize,
    total: usize,
}

#[repr(C)]
struct CurlKhKeyC {
    key: *const c_char,
    len: usize,
    keytype: c_int,
}

#[repr(C)]
struct CurlFileInfoStringsC {
    time: *mut c_char,
    perm: *mut c_char,
    user: *mut c_char,
    group: *mut c_char,
    target: *mut c_char,
}

#[repr(C)]
struct CurlFileInfoC {
    filename: *mut c_char,
    filetype: c_int,
    time: libc::time_t,
    perm: c_uint,
    uid: c_int,
    gid: c_int,
    size: i64,
    hardlinks: c_long,
    strings: CurlFileInfoStringsC,
    flags: c_uint,
    b_data: *mut c_char,
    b_size: usize,
    b_used: usize,
}

#[repr(C)]
struct CurlHttpPostC {
    next: *mut CurlHttpPostC,
    name: *mut c_char,
    namelength: c_long,
    contents: *mut c_char,
    contentslength: c_long,
    buffer: *mut c_char,
    bufferlength: c_long,
    contenttype: *mut c_char,
    contentheader: *mut CurlSlist,
    more: *mut CurlHttpPostC,
    flags: c_long,
    showfilename: *mut c_char,
    userp: *mut c_void,
    contentlen: i64,
}

#[repr(C)]
pub struct CurlVersionInfoData {
    pub age: c_int,
    pub version: *const c_char,
    pub version_num: c_uint,
    pub host: *const c_char,
    pub features: c_int,
    pub ssl_version: *const c_char,
    pub ssl_version_num: c_long,
    pub libz_version: *const c_char,
    pub protocols: *const *const c_char,
    pub ares: *const c_char,
    pub ares_num: c_int,
    pub libidn: *const c_char,
    pub iconv_ver_num: c_int,
    pub libssh_version: *const c_char,
    pub brotli_ver_num: c_uint,
    pub brotli_version: *const c_char,
    pub nghttp2_ver_num: c_uint,
    pub nghttp2_version: *const c_char,
    pub quic_version: *const c_char,
    pub cainfo: *const c_char,
    pub capath: *const c_char,
    pub zstd_ver_num: c_uint,
    pub zstd_version: *const c_char,
    pub hyper_version: *const c_char,
    pub gsasl_version: *const c_char,
    pub feature_names: *const *const c_char,
    pub rtmp_version: *const c_char,
}

unsafe impl Sync for CurlVersionInfoData {}
unsafe impl Send for CurlVersionInfoData {}

type WriteFn = Option<unsafe extern "C" fn(*mut c_char, usize, usize, *mut c_void) -> usize>;
type ReadFn = Option<unsafe extern "C" fn(*mut c_char, usize, usize, *mut c_void) -> usize>;
type ProgressFn = Option<unsafe extern "C" fn(*mut c_void, f64, f64, f64, f64) -> c_int>;
type XferInfoFn = Option<unsafe extern "C" fn(*mut c_void, i64, i64, i64, i64) -> c_int>;
type DebugFn = Option<unsafe extern "C" fn(*mut c_void, c_int, *mut c_char, usize, *mut c_void) -> c_int>;
type SeekFn = Option<unsafe extern "C" fn(*mut c_void, i64, c_int) -> c_int>;
type PrereqFn =
    Option<unsafe extern "C" fn(*mut c_void, *mut c_char, *mut c_char, c_int, c_int) -> c_int>;
type SockoptFn = Option<unsafe extern "C" fn(*mut c_void, c_int, c_int) -> c_int>;
type ShareLockFn = Option<unsafe extern "C" fn(*mut c_void, c_int, c_int, *mut c_void)>;
type ShareUnlockFn = Option<unsafe extern "C" fn(*mut c_void, c_int, *mut c_void)>;
type MimeReadFn = unsafe extern "C" fn(*mut c_char, usize, usize, *mut c_void) -> usize;
type MimeSeekFn = unsafe extern "C" fn(*mut c_void, i64, c_int) -> c_int;
type MimeFreeFn = unsafe extern "C" fn(*mut c_void);
type MultiNotifyFn = unsafe extern "C" fn(*mut c_void, c_uint, *mut c_void, *mut c_void);

// ---------------------------------------------------------------------------
// Global, Version, String, Memory & Slist Functions
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_global_init(flags: c_long) -> c_int {
    if let Ok(mut g) = GLOBAL_INIT_FLAGS.lock() {
        *g = flags;
    }
    let _ = runtime();
    CurlCode::Ok.code()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_global_init_mem(
    flags: c_long,
    _m: *const c_void,
    _f: *const c_void,
    _r: *const c_void,
    _s: *const c_void,
    _c: *const c_void,
) -> c_int {
    unsafe { curl_global_init(flags) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_global_cleanup() {}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_global_trace(_config: *const c_char) -> c_int {
    CurlCode::Ok.code()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_global_sslset(
    _id: c_int,
    _name: *const c_char,
    _avail: *mut *const *const c_void,
) -> c_int {
    0 // CURLSSLSET_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_version() -> *const c_char {
    static VER: OnceLock<CString> = OnceLock::new();
    VER.get_or_init(|| {
        CString::new(format!(
            "libcurl/8.25.0 rcurl/{} rustls/0.23 quinn/0.11 russh/0.66",
            env!("CARGO_PKG_VERSION")
        ))
        .unwrap()
    })
    .as_ptr()
}

struct SyncPtr<T>(T);
unsafe impl<T> Sync for SyncPtr<T> {}
unsafe impl<T> Send for SyncPtr<T> {}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_version_info(_stamp: c_int) -> *mut CurlVersionInfoData {
    static PROTO_LIST: &[&[u8]] = &[
        b"dict\0", b"file\0", b"ftp\0", b"ftps\0", b"gopher\0", b"gophers\0", b"http\0",
        b"https\0", b"imap\0", b"imaps\0", b"ldap\0", b"ldaps\0", b"mqtt\0", b"mqtts\0",
        b"pop3\0", b"pop3s\0", b"rtsp\0", b"rtsps\0", b"scp\0", b"sftp\0", b"smtp\0",
        b"smtps\0", b"telnet\0", b"tftp\0", b"ws\0", b"wss\0",
    ];
    static FEAT_NAMES: &[&[u8]] = &[
        b"alt-svc\0",
        b"AsynchDNS\0",
        b"HSTS\0",
        b"HTTP2\0",
        b"HTTP3\0",
        b"HTTPS-proxy\0",
        b"IDN\0",
        b"IPv6\0",
        b"Largefile\0",
        b"libz\0",
        b"brotli\0",
        b"zstd\0",
        b"NTLM\0",
        b"PSL\0",
        b"SPNEGO\0",
        b"SSL\0",
        b"threadsafe\0",
        b"UnixSockets\0",
    ];
    static PROTO_PTRS: OnceLock<SyncPtr<Vec<*const c_char>>> = OnceLock::new();
    static FEAT_PTRS: OnceLock<SyncPtr<Vec<*const c_char>>> = OnceLock::new();
    static DATA: OnceLock<Mutex<CurlVersionInfoData>> = OnceLock::new();

    let p_ptrs = PROTO_PTRS
        .get_or_init(|| {
            let mut v: Vec<*const c_char> = PROTO_LIST
                .iter()
                .map(|b| b.as_ptr() as *const c_char)
                .collect();
            v.push(ptr::null());
            SyncPtr(v)
        })
        .0
        .as_ptr();
    let f_ptrs = FEAT_PTRS
        .get_or_init(|| {
            let mut v: Vec<*const c_char> = FEAT_NAMES
                .iter()
                .map(|b| b.as_ptr() as *const c_char)
                .collect();
            v.push(ptr::null());
            SyncPtr(v)
        })
        .0
        .as_ptr();

    let info_mutex = DATA.get_or_init(|| {
        Mutex::new(CurlVersionInfoData {
            age: 11, // CURLVERSION_TWELFTH
            version: c"8.25.0-rcurl".as_ptr(),
            version_num: 0x081900,
            host: c"aarch64-apple-darwin".as_ptr(),
            features: (1 << 0)
                | (1 << 2)
                | (1 << 3)
                | (1 << 4)
                | (1 << 7)
                | (1 << 8)
                | (1 << 9)
                | (1 << 10)
                | (1 << 16)
                | (1 << 19)
                | (1 << 20)
                | (1 << 21)
                | (1 << 22)
                | (1 << 23)
                | (1 << 24)
                | (1 << 25)
                | (1 << 26)
                | (1 << 28)
                | (1 << 30),
            ssl_version: c"rustls/0.23 (aws-lc-rs)".as_ptr(),
            ssl_version_num: 0,
            libz_version: c"flate2/zlib".as_ptr(),
            protocols: p_ptrs,
            ares: ptr::null(),
            ares_num: 0,
            libidn: c"idna/1.1".as_ptr(),
            iconv_ver_num: 0,
            libssh_version: c"russh/0.66".as_ptr(),
            brotli_ver_num: 0,
            brotli_version: c"brotli-decompressor/5".as_ptr(),
            nghttp2_ver_num: 0,
            nghttp2_version: c"h2/0.4".as_ptr(),
            quic_version: c"quinn/0.11+h3/0.0.9".as_ptr(),
            cainfo: ptr::null(),
            capath: ptr::null(),
            zstd_ver_num: 0,
            zstd_version: c"zstd/0.13".as_ptr(),
            hyper_version: ptr::null(),
            gsasl_version: ptr::null(),
            feature_names: f_ptrs,
            rtmp_version: ptr::null(),
        })
    });
    let mut g = info_mutex.lock().unwrap();
    &mut *g as *mut CurlVersionInfoData
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_strequal(s1: *const c_char, s2: *const c_char) -> c_int {
    match (unsafe { cstr_to_string(s1) }, unsafe { cstr_to_string(s2) }) {
        (Some(a), Some(b)) => c_int::from(a.eq_ignore_ascii_case(&b)),
        (None, None) => 1,
        _ => 0,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_strnequal(
    s1: *const c_char,
    s2: *const c_char,
    n: usize,
) -> c_int {
    match (unsafe { cstr_to_string(s1) }, unsafe { cstr_to_string(s2) }) {
        (Some(a), Some(b)) => {
            let ac: String = a.chars().take(n).collect();
            let bc: String = b.chars().take(n).collect();
            c_int::from(ac.eq_ignore_ascii_case(&bc))
        }
        (None, None) => 1,
        _ => 0,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_getenv(variable: *const c_char) -> *mut c_char {
    let Some(name) = (unsafe { cstr_to_string(variable) }) else {
        return ptr::null_mut();
    };
    match std::env::var(name) {
        Ok(val) => alloc_c_str(&val),
        Err(_) => ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_free(p: *mut c_void) {
    if !p.is_null() {
        unsafe { libc::free(p) };
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_getdate(p: *const c_char, _unused: *const libc::time_t) -> libc::time_t {
    let Some(s) = (unsafe { cstr_to_string(p) }) else {
        return -1;
    };
    crate::cookie::parse_http_date(&s).map(|v| v as libc::time_t).unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_easy_escape(
    _curl: *mut c_void,
    string: *const c_char,
    length: c_int,
) -> *mut c_char {
    if string.is_null() {
        return ptr::null_mut();
    }
    let slice = if length > 0 {
        unsafe { std::slice::from_raw_parts(string as *const u8, length as usize) }
    } else {
        unsafe { CStr::from_ptr(string) }.to_bytes()
    };
    let s = String::from_utf8_lossy(slice);
    let enc = utf8_percent_encode(&s, NON_ALPHANUMERIC).to_string();
    alloc_c_str(&enc)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_escape(string: *const c_char, length: c_int) -> *mut c_char {
    unsafe { curl_easy_escape(ptr::null_mut(), string, length) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_easy_unescape(
    _curl: *mut c_void,
    string: *const c_char,
    inlength: c_int,
    outlength: *mut c_int,
) -> *mut c_char {
    if string.is_null() {
        return ptr::null_mut();
    }
    let slice = if inlength > 0 {
        unsafe { std::slice::from_raw_parts(string as *const u8, inlength as usize) }
    } else {
        unsafe { CStr::from_ptr(string) }.to_bytes()
    };
    let decoded: Vec<u8> = percent_decode_str(&String::from_utf8_lossy(slice)).collect();
    if !outlength.is_null() {
        unsafe { *outlength = decoded.len() as c_int };
    }
    alloc_c_bytes(&decoded)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_unescape(string: *const c_char, length: c_int) -> *mut c_char {
    unsafe { curl_easy_unescape(ptr::null_mut(), string, length, ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_slist_append(
    list: *mut CurlSlist,
    data: *const c_char,
) -> *mut CurlSlist {
    if data.is_null() {
        return list;
    }
    unsafe {
        let node = libc::malloc(std::mem::size_of::<CurlSlist>()) as *mut CurlSlist;
        if node.is_null() {
            return ptr::null_mut();
        }
        let s = CStr::from_ptr(data);
        (*node).data = alloc_c_bytes(s.to_bytes());
        (*node).next = ptr::null_mut();
        if list.is_null() {
            return node;
        }
        let mut cur = list;
        while !(*cur).next.is_null() {
            cur = (*cur).next;
        }
        (*cur).next = node;
        list
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_slist_free_all(list: *mut CurlSlist) {
    let mut cur = list;
    unsafe {
        while !cur.is_null() {
            let next = (*cur).next;
            if !(*cur).data.is_null() {
                libc::free((*cur).data as *mut c_void);
            }
            libc::free(cur as *mut c_void);
            cur = next;
        }
    }
}

unsafe fn slist_to_vec(list: *const CurlSlist) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = list;
    unsafe {
        while !cur.is_null() {
            if !(*cur).data.is_null() {
                out.push(CStr::from_ptr((*cur).data).to_string_lossy().into_owned());
            }
            cur = (*cur).next;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// MIME API
// ---------------------------------------------------------------------------

static LIVE_MIMES: OnceLock<Mutex<HashSet<usize>>> = OnceLock::new();

fn live_mimes() -> &'static Mutex<HashSet<usize>> {
    LIVE_MIMES.get_or_init(|| Mutex::new(HashSet::new()))
}

struct CurlMime {
    #[allow(clippy::vec_box)] // C pointers returned by curl_mime_addpart must remain address-stable across pushes
    parts: Vec<Box<CurlMimePart>>,
}

struct CurlMimePart {
    name: Option<String>,
    filename: Option<String>,
    mimetype: Option<String>,
    encoder: Option<String>,
    data: Option<Vec<u8>>,
    filepath: Option<PathBuf>,
    headers: Vec<String>,
    datasize: i64,
    read_fn: Option<MimeReadFn>,
    seek_fn: Option<MimeSeekFn>,
    free_fn: Option<MimeFreeFn>,
    cb_arg: usize,
    subparts: Option<Box<CurlMime>>,
}

impl Drop for CurlMimePart {
    fn drop(&mut self) {
        if let Some(ff) = self.free_fn {
            unsafe { ff(self.cb_arg as *mut c_void) };
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_mime_init(_easy: *mut c_void) -> *mut c_void {
    let m = Box::new(CurlMime { parts: Vec::new() });
    let ptr = Box::into_raw(m) as *mut c_void;
    if let Ok(mut g) = live_mimes().lock() {
        g.insert(ptr as usize);
    }
    ptr
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_mime_free(mime: *mut c_void) {
    if !mime.is_null() {
        if let Ok(mut g) = live_mimes().lock() {
            g.remove(&(mime as usize));
        }
        unsafe { drop(Box::from_raw(mime as *mut CurlMime)) };
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_mime_addpart(mime: *mut c_void) -> *mut c_void {
    if mime.is_null() {
        return ptr::null_mut();
    }
    let m = unsafe { &mut *(mime as *mut CurlMime) };
    let mut part = Box::new(CurlMimePart {
        name: None,
        filename: None,
        mimetype: None,
        encoder: None,
        data: None,
        filepath: None,
        headers: Vec::new(),
        datasize: -1,
        read_fn: None,
        seek_fn: None,
        free_fn: None,
        cb_arg: 0,
        subparts: None,
    });
    let ptr = &mut *part as *mut CurlMimePart;
    m.parts.push(part);
    ptr as *mut c_void
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_mime_name(part: *mut c_void, name: *const c_char) -> c_int {
    if part.is_null() {
        return CurlCode::BadFunctionArgument.code();
    }
    let p = unsafe { &mut *(part as *mut CurlMimePart) };
    p.name = unsafe { cstr_to_string(name) };
    CurlCode::Ok.code()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_mime_filename(part: *mut c_void, filename: *const c_char) -> c_int {
    if part.is_null() {
        return CurlCode::BadFunctionArgument.code();
    }
    let p = unsafe { &mut *(part as *mut CurlMimePart) };
    p.filename = unsafe { cstr_to_string(filename) };
    CurlCode::Ok.code()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_mime_type(part: *mut c_void, mimetype: *const c_char) -> c_int {
    if part.is_null() {
        return CurlCode::BadFunctionArgument.code();
    }
    let p = unsafe { &mut *(part as *mut CurlMimePart) };
    p.mimetype = unsafe { cstr_to_string(mimetype) };
    CurlCode::Ok.code()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_mime_encoder(part: *mut c_void, encoding: *const c_char) -> c_int {
    if part.is_null() {
        return CurlCode::BadFunctionArgument.code();
    }
    let p = unsafe { &mut *(part as *mut CurlMimePart) };
    let Some(enc) = (unsafe { cstr_to_string(encoding) }) else {
        p.encoder = None;
        return CurlCode::Ok.code();
    };
    let low = enc.trim().to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "binary" | "8bit" | "7bit" | "base64" | "quoted-printable"
    ) {
        p.encoder = Some(low);
        CurlCode::Ok.code()
    } else {
        CurlCode::BadFunctionArgument.code()
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_mime_data(
    part: *mut c_void,
    data: *const c_char,
    datasize: usize,
) -> c_int {
    if part.is_null() {
        return CurlCode::BadFunctionArgument.code();
    }
    let p = unsafe { &mut *(part as *mut CurlMimePart) };
    p.filepath = None;
    p.read_fn = None;
    p.subparts = None;
    if data.is_null() {
        p.data = None;
    } else if datasize == usize::MAX {
        p.data = Some(unsafe { CStr::from_ptr(data) }.to_bytes().to_vec());
    } else {
        p.data = Some(unsafe { std::slice::from_raw_parts(data as *const u8, datasize) }.to_vec());
    }
    CurlCode::Ok.code()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_mime_filedata(part: *mut c_void, filename: *const c_char) -> c_int {
    if part.is_null() {
        return CurlCode::BadFunctionArgument.code();
    }
    let p = unsafe { &mut *(part as *mut CurlMimePart) };
    p.data = None;
    p.read_fn = None;
    p.subparts = None;
    p.filepath = unsafe { cstr_to_string(filename) }.map(PathBuf::from);
    CurlCode::Ok.code()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_mime_data_cb(
    part: *mut c_void,
    datasize: i64,
    readfunc: *const c_void,
    seekfunc: *const c_void,
    freefunc: *const c_void,
    arg: *mut c_void,
) -> c_int {
    if part.is_null() {
        return CurlCode::BadFunctionArgument.code();
    }
    let p = unsafe { &mut *(part as *mut CurlMimePart) };
    p.data = None;
    p.filepath = None;
    p.subparts = None;
    p.datasize = datasize;
    p.read_fn = if readfunc.is_null() {
        None
    } else {
        Some(unsafe { std::mem::transmute::<*const c_void, MimeReadFn>(readfunc) })
    };
    p.seek_fn = if seekfunc.is_null() {
        None
    } else {
        Some(unsafe { std::mem::transmute::<*const c_void, MimeSeekFn>(seekfunc) })
    };
    p.free_fn = if freefunc.is_null() {
        None
    } else {
        Some(unsafe { std::mem::transmute::<*const c_void, MimeFreeFn>(freefunc) })
    };
    p.cb_arg = arg as usize;
    CurlCode::Ok.code()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_mime_subparts(part: *mut c_void, subparts: *mut c_void) -> c_int {
    if part.is_null() {
        return CurlCode::BadFunctionArgument.code();
    }
    let p = unsafe { &mut *(part as *mut CurlMimePart) };
    p.data = None;
    p.filepath = None;
    p.read_fn = None;
    if subparts.is_null() {
        p.subparts = None;
        return CurlCode::Ok.code();
    }
    if let Ok(mut g) = live_mimes().lock() {
        g.remove(&(subparts as usize));
    }
    p.subparts = Some(unsafe { Box::from_raw(subparts as *mut CurlMime) });
    CurlCode::Ok.code()
}

fn mime_to_form_fields(mime: &CurlMime) -> Result<Vec<FormField>, CurlCode> {
    let mut fields = Vec::with_capacity(mime.parts.len());
    for part in &mime.parts {
        let name = part.name.clone().unwrap_or_default();
        let source = if let Some(sub) = &part.subparts {
            FormSource::Subparts(mime_to_form_fields(sub)?)
        } else if let Some(fp) = &part.filepath {
            FormSource::File {
                path: fp.clone(),
                show_filename: true,
            }
        } else if let Some(rfn) = part.read_fn {
            if let Some(sfn) = part.seek_fn {
                let _ = unsafe { sfn(part.cb_arg as *mut c_void, 0, 0) };
            }
            let mut buf = Vec::new();
            let mut chunk = vec![0u8; 16384];
            loop {
                let max_read = if part.datasize >= 0 {
                    let rem = (part.datasize as usize).saturating_sub(buf.len());
                    if rem == 0 {
                        break;
                    }
                    chunk.len().min(rem)
                } else {
                    chunk.len()
                };
                let n = unsafe {
                    rfn(
                        chunk.as_mut_ptr() as *mut c_char,
                        1,
                        max_read,
                        part.cb_arg as *mut c_void,
                    )
                };
                if n == 0x1000_0000 {
                    return Err(CurlCode::AbortedByCallback);
                }
                if n == 0 || n == usize::MAX {
                    break;
                }
                buf.extend_from_slice(&chunk[..n.min(max_read)]);
            }
            FormSource::Bytes(buf)
        } else if let Some(b) = &part.data {
            FormSource::Bytes(b.clone())
        } else {
            FormSource::Bytes(Vec::new())
        };
        fields.push(FormField {
            name: if matches!(source, FormSource::Subparts(_)) {
                part.name.clone().unwrap_or_default()
            } else if name.is_empty() {
                "field".to_string()
            } else {
                name
            },
            source,
            filename: part.filename.clone(),
            content_type: part.mimetype.clone(),
            headers: part.headers.clone(),
            encoder: part.encoder.clone(),
        });
    }
    Ok(fields)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_mime_headers(
    part: *mut c_void,
    headers: *mut CurlSlist,
    take_ownership: c_int,
) -> c_int {
    if part.is_null() {
        return CurlCode::BadFunctionArgument.code();
    }
    let p = unsafe { &mut *(part as *mut CurlMimePart) };
    p.headers = unsafe { slist_to_vec(headers) };
    if take_ownership != 0 && !headers.is_null() {
        unsafe { curl_slist_free_all(headers) };
    }
    CurlCode::Ok.code()
}

unsafe fn formget_emit(
    cb: unsafe extern "C" fn(*mut c_void, *const c_char, usize) -> usize,
    arg: *mut c_void,
    bytes: &[u8],
) -> bool {
    if bytes.is_empty() {
        return true;
    }
    unsafe { cb(arg, bytes.as_ptr() as *const c_char, bytes.len()) == bytes.len() }
}

unsafe fn serialize_form_post_node(
    node: &CurlHttpPostC,
    boundary: &str,
    cb: unsafe extern "C" fn(*mut c_void, *const c_char, usize) -> usize,
    arg: *mut c_void,
) -> bool {
    if !node.more.is_null() {
        let mut cur = node.more;
        while !cur.is_null() {
            let sub = unsafe { &*cur };
            if !unsafe { serialize_form_post_node(sub, boundary, cb, arg) } {
                return false;
            }
            cur = sub.more;
        }
    }
    let name_bytes: &[u8] = if node.name.is_null() {
        &[]
    } else if node.namelength > 0 {
        unsafe { std::slice::from_raw_parts(node.name as *const u8, node.namelength as usize) }
    } else {
        unsafe { CStr::from_ptr(node.name) }.to_bytes()
    };
    let name_str = String::from_utf8_lossy(name_bytes);
    let is_filename = (node.flags & (1 << 0)) != 0;
    let is_readfile = (node.flags & (1 << 1)) != 0;
    let is_buffer = (node.flags & (1 << 4)) != 0;
    let is_large = (node.flags & (1 << 7)) != 0;

    let mut hdr = format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{name_str}\"");
    let show_name = unsafe { cstr_to_string(node.showfilename) };
    let data: Vec<u8> = if is_buffer && !node.buffer.is_null() {
        if let Some(sn) = show_name.as_deref() {
            hdr.push_str(&format!("; filename=\"{sn}\""));
        } else if !node.contents.is_null() {
            let fname = String::from_utf8_lossy(unsafe { CStr::from_ptr(node.contents) }.to_bytes());
            hdr.push_str(&format!("; filename=\"{fname}\""));
        }
        let blen = node.bufferlength.max(0) as usize;
        unsafe { std::slice::from_raw_parts(node.buffer as *const u8, blen) }.to_vec()
    } else if is_filename || is_readfile {
        let path_str = if !node.contents.is_null() {
            String::from_utf8_lossy(unsafe { CStr::from_ptr(node.contents) }.to_bytes()).into_owned()
        } else {
            String::new()
        };
        if is_filename {
            let fname = show_name.as_deref().unwrap_or(path_str.as_str());
            hdr.push_str(&format!("; filename=\"{fname}\""));
        }
        std::fs::read(&path_str).unwrap_or_default()
    } else if !node.contents.is_null() {
        let clen = if is_large && node.contentlen >= 0 {
            node.contentlen as usize
        } else if node.contentslength > 0
            || ((node.flags & (1 << 8)) != 0 && node.contentslength >= 0)
        {
            node.contentslength as usize
        } else {
            unsafe { CStr::from_ptr(node.contents) }.to_bytes().len()
        };
        unsafe { std::slice::from_raw_parts(node.contents as *const u8, clen) }.to_vec()
    } else {
        Vec::new()
    };
    hdr.push_str("\r\n");
    if let Some(ct) = unsafe { cstr_to_string(node.contenttype) } {
        hdr.push_str(&format!("Content-Type: {ct}\r\n"));
    } else if is_filename || is_buffer {
        hdr.push_str("Content-Type: application/octet-stream\r\n");
    }
    for extra in unsafe { slist_to_vec(node.contentheader) } {
        hdr.push_str(&extra);
        hdr.push_str("\r\n");
    }
    hdr.push_str("\r\n");

    if !unsafe { formget_emit(cb, arg, hdr.as_bytes()) } {
        return false;
    }
    if !unsafe { formget_emit(cb, arg, &data) } {
        return false;
    }
    unsafe { formget_emit(cb, arg, b"\r\n") }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_formget(
    form: *mut c_void,
    arg: *mut c_void,
    append: *const c_void,
) -> c_int {
    if form.is_null() || append.is_null() {
        return 1;
    }
    let cb: unsafe extern "C" fn(*mut c_void, *const c_char, usize) -> usize =
        unsafe { std::mem::transmute(append) };
    let boundary = "------------------------rcurlformboundary";
    let mut cur = form as *const CurlHttpPostC;
    while !cur.is_null() {
        let node = unsafe { &*cur };
        if !unsafe { serialize_form_post_node(node, boundary, cb, arg) } {
            return 1;
        }
        cur = node.next;
    }
    let end_marker = format!("--{boundary}--\r\n");
    if !unsafe { formget_emit(cb, arg, end_marker.as_bytes()) } {
        return 1;
    }
    0
}

// ---------------------------------------------------------------------------
// URL API (CURLU)
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct CurlUrlHandle {
    raw: String,
    parsed: Option<Url>,
    options: Option<String>,
    zoneid: Option<String>,
    raw_path: Option<String>,
    empty_query: bool,
    empty_fragment: bool,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_url() -> *mut c_void {
    Box::into_raw(Box::new(CurlUrlHandle::default())) as *mut c_void
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_url_cleanup(u: *mut c_void) {
    if !u.is_null() {
        unsafe { drop(Box::from_raw(u as *mut CurlUrlHandle)) };
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_url_dup(u: *const c_void) -> *mut c_void {
    if u.is_null() {
        return ptr::null_mut();
    }
    let cloned = unsafe { &*(u as *const CurlUrlHandle) }.clone();
    Box::into_raw(Box::new(cloned)) as *mut c_void
}

fn curl_u_encode(s: &str, keep_eq: bool) -> String {
    const CURLU_UNRESERVED: &percent_encoding::AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'_')
        .remove(b'.')
        .remove(b'~');
    if keep_eq && let Some((k, v)) = s.split_once('=') {
        let ke = utf8_percent_encode(k, CURLU_UNRESERVED).to_string();
        let ve = utf8_percent_encode(v, CURLU_UNRESERVED).to_string();
        return format!("{ke}={ve}");
    }
    utf8_percent_encode(s, CURLU_UNRESERVED).to_string()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_url_set(
    u: *mut c_void,
    what: c_int,
    part: *const c_char,
    flags: c_uint,
) -> c_int {
    if u.is_null() {
        return 1; // CURLUE_BAD_HANDLE
    }
    let handle = unsafe { &mut *(u as *mut CurlUrlHandle) };
    let val_opt = unsafe { cstr_to_string(part) };
    let disallow_user = (flags & (1 << 5)) != 0;
    let urlencode = (flags & (1 << 7)) != 0;
    let allow_space = (flags & (1 << 11)) != 0;
    let path_as_is = (flags & (1 << 4)) != 0;

    match what {
        0 => {
            // CURLUPART_URL
            let Some(mut raw) = val_opt else {
                *handle = CurlUrlHandle::default();
                return 0;
            };
            if allow_space {
                raw = raw.replace(' ', "%20");
            }
            let candidate_raw = if !raw.contains("://") && (flags & ((1 << 2) | (1 << 9))) != 0 {
                format!("http://{raw}")
            } else {
                raw.clone()
            };
            let mut extracted_zone: Option<String> = None;
            let candidate = if let Some(lb) = candidate_raw.find('[')
                && let Some(rb_rel) = candidate_raw[lb..].find(']')
            {
                let rb = lb + rb_rel;
                let bracket_inner = &candidate_raw[lb + 1..rb];
                if let Some(pct) = bracket_inner.find("%25") {
                    extracted_zone = Some(bracket_inner[pct + 3..].to_string());
                    format!(
                        "{}[{}]{}",
                        &candidate_raw[..lb],
                        &bracket_inner[..pct],
                        &candidate_raw[rb + 1..]
                    )
                } else {
                    candidate_raw.clone()
                }
            } else {
                candidate_raw.clone()
            };
            match Url::parse(&candidate) {
                Ok(parsed) => {
                    if disallow_user && (!parsed.username().is_empty() || parsed.password().is_some()) {
                        return 8; // CURLUE_USER_NOT_ALLOWED
                    }
                    let extracted_raw_path = if path_as_is {
                        candidate
                            .split_once("://")
                            .and_then(|(_, rest)| rest.find('/').map(|i| rest[i..].to_string()))
                            .map(|p| p.split(['?', '#']).next().unwrap_or("/").to_string())
                    } else {
                        None
                    };
                    handle.empty_query = raw.ends_with('?') || raw.contains("?#");
                    handle.empty_fragment = raw.ends_with('#');
                    handle.raw = parsed.to_string();
                    handle.parsed = Some(parsed);
                    handle.raw_path = extracted_raw_path;
                    handle.zoneid = extracted_zone;
                    handle.options = None;
                    0
                }
                Err(_) => 3, // CURLUE_MALFORMED_INPUT
            }
        }
        1..=10 => {
            let Some(parsed) = handle.parsed.as_mut() else {
                return 3;
            };
            let val = val_opt.unwrap_or_default();
            match what {
                1 => {
                    if parsed.set_scheme(&val).is_err() {
                        return 27;
                    }
                }
                2 => {
                    if disallow_user && !val.is_empty() {
                        return 8;
                    }
                    let enc = if urlencode { curl_u_encode(&val, false) } else { val };
                    if parsed.set_username(&enc).is_err() {
                        return 29;
                    }
                }
                3 => {
                    if disallow_user && !val.is_empty() {
                        return 8;
                    }
                    let enc = if urlencode { curl_u_encode(&val, false) } else { val };
                    let pw = if enc.is_empty() { None } else { Some(enc.as_str()) };
                    if parsed.set_password(pw).is_err() {
                        return 24;
                    }
                }
                4 => {
                    handle.options = if val.is_empty() { None } else { Some(val) };
                }
                5 => {
                    let host_clean = if allow_space { val.replace(' ', "%20") } else { val };
                    let host_val = if host_clean.is_empty() {
                        None
                    } else {
                        Some(host_clean.as_str())
                    };
                    if parsed.set_host(host_val).is_err() {
                        return 21;
                    }
                    handle.zoneid = parsed.host_str().and_then(|h| {
                        h.find("%25")
                            .map(|idx| h[idx + 3..].trim_end_matches(']').to_string())
                    });
                }
                6 => {
                    let port_val = if val.is_empty() {
                        None
                    } else if let Ok(p) = val.parse::<u16>() {
                        Some(p)
                    } else {
                        return 4;
                    };
                    if parsed.set_port(port_val).is_err() {
                        return 4;
                    }
                }
                7 => {
                    let p_val = if urlencode {
                        val.split('/')
                            .map(|seg| curl_u_encode(seg, false))
                            .collect::<Vec<_>>()
                            .join("/")
                    } else {
                        val
                    };
                    if path_as_is {
                        handle.raw_path = Some(if p_val.starts_with('/') {
                            p_val.clone()
                        } else {
                            format!("/{p_val}")
                        });
                    } else {
                        handle.raw_path = None;
                    }
                    parsed.set_path(&p_val);
                }
                8 => {
                    if val.is_empty() {
                        handle.empty_query = false;
                        parsed.set_query(None);
                    } else {
                        let q_piece = if urlencode {
                            curl_u_encode(val.trim_start_matches('?'), true)
                        } else {
                            val.trim_start_matches('?').to_string()
                        };
                        let q_piece = if allow_space {
                            q_piece.replace(' ', "%20")
                        } else {
                            q_piece
                        };
                        handle.empty_query = q_piece.is_empty();
                        if (flags & (1 << 8)) != 0 {
                            let combined = match parsed.query() {
                                Some(q) if !q.is_empty() => format!("{q}&{q_piece}"),
                                _ => q_piece,
                            };
                            parsed.set_query(Some(&combined));
                        } else {
                            parsed.set_query(Some(&q_piece));
                        }
                    }
                }
                9 => {
                    if val.is_empty() {
                        handle.empty_fragment = false;
                        parsed.set_fragment(None);
                    } else {
                        let frag = if urlencode { curl_u_encode(&val, false) } else { val };
                        handle.empty_fragment = frag.is_empty();
                        parsed.set_fragment(Some(&frag));
                    }
                }
                10 => {
                    if val.is_empty() {
                        handle.zoneid = None;
                    } else {
                        handle.zoneid = Some(val.clone());
                    }
                }
                _ => {}
            }
            handle.raw = parsed.to_string();
            0
        }
        _ => 9, // CURLUE_UNKNOWN_PART
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_url_get(
    u: *const c_void,
    what: c_int,
    part: *mut *mut c_char,
    flags: c_uint,
) -> c_int {
    if u.is_null() {
        return 1;
    }
    if part.is_null() {
        return 2;
    }
    let handle = unsafe { &*(u as *const CurlUrlHandle) };
    let Some(parsed) = &handle.parsed else {
        unsafe { *part = ptr::null_mut() };
        return 3;
    };
    let get_empty = (flags & (1 << 14)) != 0;
    let no_default_port = (flags & (1 << 1)) != 0;

    let s: Option<String> = match what {
        0 => {
            let mut u_clone = parsed.clone();
            if no_default_port
                && u_clone.port().is_some()
                && u_clone.port() == u_clone.port_or_known_default()
            {
                let _ = u_clone.set_port(None);
            }
            let mut full = u_clone.to_string();
            if let Some(z) = &handle.zoneid
                && let Some(lb) = full.find('[')
                && let Some(rb_rel) = full[lb..].find(']')
            {
                let rb = lb + rb_rel;
                full = format!("{}%25{}{}", &full[..rb], z, &full[rb..]);
            }
            if let Some(rp) = &handle.raw_path {
                let norm_path = u_clone.path();
                if let Some(pos) = full.find(norm_path) {
                    let mut rebuilt = String::new();
                    rebuilt.push_str(&full[..pos]);
                    rebuilt.push_str(rp);
                    rebuilt.push_str(&full[pos + norm_path.len()..]);
                    full = rebuilt;
                }
            }
            Some(full)
        }
        1 => Some(parsed.scheme().to_string()),
        2 => (!parsed.username().is_empty()).then(|| parsed.username().to_string()),
        3 => parsed.password().map(str::to_string),
        4 => handle.options.clone(),
        5 => parsed.host_str().map(|h| {
            if let Some(idx) = h.find("%25") {
                let base = &h[..idx];
                if base.starts_with('[') {
                    format!("{base}]")
                } else {
                    base.to_string()
                }
            } else {
                h.to_string()
            }
        }),
        6 => {
            if let Some(p) = parsed.port() {
                if no_default_port && parsed.port() == parsed.port_or_known_default() {
                    None
                } else {
                    Some(p.to_string())
                }
            } else if (flags & (1 << 0)) != 0 && !no_default_port {
                parsed.port_or_known_default().map(|p| p.to_string())
            } else {
                None
            }
        }
        7 => Some(
            handle
                .raw_path
                .clone()
                .unwrap_or_else(|| parsed.path().to_string()),
        ),
        8 => parsed
            .query()
            .filter(|q| !q.is_empty() || get_empty)
            .map(str::to_string)
            .or_else(|| (get_empty && handle.empty_query).then(String::new)),
        9 => parsed
            .fragment()
            .filter(|f| !f.is_empty() || get_empty)
            .map(str::to_string)
            .or_else(|| (get_empty && handle.empty_fragment).then(String::new)),
        10 => handle.zoneid.clone(),
        _ => return 9,
    };
    let Some(mut text) = s else {
        unsafe { *part = ptr::null_mut() };
        return match what {
            2 => 11,
            3 => 12,
            4 => 13,
            5 => 14,
            6 => 15,
            8 => 16,
            9 => 17,
            10 => 18,
            _ => 9,
        };
    };
    if (flags & (1 << 6)) != 0 {
        // CURLU_URLDECODE
        text = percent_decode_str(&text).decode_utf8_lossy().into_owned();
    }
    unsafe { *part = alloc_c_str(&text) };
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_url_strerror(error: c_int) -> *const c_char {
    match error {
        0 => c"No error".as_ptr(),
        1 => c"An invalid CURLU pointer was passed as argument".as_ptr(),
        2 => c"An invalid 'part' argument was passed".as_ptr(),
        3 => c"Malformed input to a URL function".as_ptr(),
        4 => c"Port number was not a decimal number between 0 and 65535".as_ptr(),
        _ => c"Unknown CURLU error".as_ptr(),
    }
}

// ---------------------------------------------------------------------------
// Share API (CURLSH)
// ---------------------------------------------------------------------------

struct CurlShare {
    cookies: Mutex<CookieJar>,
    hsts: Mutex<HstsCache>,
    pool: HttpConnPool,
    share_mask: Mutex<u32>,
    lock_fn: Mutex<ShareLockFn>,
    unlock_fn: Mutex<ShareUnlockFn>,
    userdata: Mutex<usize>,
}

impl CurlShare {
    fn lock_data(&self, data: c_int) {
        if let (Ok(lfn), Ok(ud)) = (self.lock_fn.lock(), self.userdata.lock())
            && let Some(f) = *lfn
        {
            unsafe { f(ptr::null_mut(), data, 2 /* CURL_LOCK_ACCESS_SINGLE */, *ud as *mut c_void) };
        }
    }

    fn unlock_data(&self, data: c_int) {
        if let (Ok(ufn), Ok(ud)) = (self.unlock_fn.lock(), self.userdata.lock())
            && let Some(f) = *ufn
        {
            unsafe { f(ptr::null_mut(), data, *ud as *mut c_void) };
        }
    }

    fn is_shared(&self, data: c_int) -> bool {
        self.share_mask
            .lock()
            .map(|m| (*m & (1u32 << (data as u32))) != 0)
            .unwrap_or(false)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_share_init() -> *mut c_void {
    Box::into_raw(Box::new(CurlShare {
        cookies: Mutex::new(CookieJar::default()),
        hsts: Mutex::new(HstsCache::default()),
        pool: HttpConnPool::new(),
        share_mask: Mutex::new(0),
        lock_fn: Mutex::new(None),
        unlock_fn: Mutex::new(None),
        userdata: Mutex::new(0),
    })) as *mut c_void
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn rcurl_share_setopt_long(sh: *mut c_void, opt: c_int, val: c_long) -> c_int {
    if sh.is_null() {
        return 3; // CURLSHE_INVALID
    }
    let share = unsafe { &*(sh as *const CurlShare) };
    if !(2..=7).contains(&val) {
        return 1; // CURLSHE_BAD_OPTION
    }
    let bit = 1u32 << (val as u32);
    match opt {
        1 => {
            if let Ok(mut m) = share.share_mask.lock() {
                *m |= bit;
            }
            0
        }
        2 => {
            if let Ok(mut m) = share.share_mask.lock() {
                *m &= !bit;
            }
            0
        }
        _ => 1,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn rcurl_share_setopt_ptr(sh: *mut c_void, opt: c_int, val: *const c_void) -> c_int {
    if sh.is_null() {
        return 3;
    }
    let share = unsafe { &*(sh as *const CurlShare) };
    match opt {
        3 => {
            if let Ok(mut lf) = share.lock_fn.lock() {
                *lf = if val.is_null() {
                    None
                } else {
                    Some(unsafe {
                        std::mem::transmute::<
                            *const c_void,
                            unsafe extern "C" fn(*mut c_void, c_int, c_int, *mut c_void),
                        >(val)
                    })
                };
            }
            0
        }
        4 => {
            if let Ok(mut uf) = share.unlock_fn.lock() {
                *uf = if val.is_null() {
                    None
                } else {
                    Some(unsafe {
                        std::mem::transmute::<
                            *const c_void,
                            unsafe extern "C" fn(*mut c_void, c_int, *mut c_void),
                        >(val)
                    })
                };
            }
            0
        }
        5 => {
            if let Ok(mut ud) = share.userdata.lock() {
                *ud = val as usize;
            }
            0
        }
        _ => 1,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_share_cleanup(sh: *mut c_void) -> c_int {
    if !sh.is_null() {
        unsafe { drop(Box::from_raw(sh as *mut CurlShare)) };
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_share_strerror(error: c_int) -> *const c_char {
    if error == 0 {
        c"No error".as_ptr()
    } else {
        c"Share error".as_ptr()
    }
}

// ---------------------------------------------------------------------------
// Easy Handle (CURL *)
// ---------------------------------------------------------------------------

struct CachedHeaderC {
    name: CString,
    value: CString,
    request_idx: usize,
    node: CurlHeader,
}

impl Clone for CachedHeaderC {
    fn clone(&self) -> Self {
        let name = self.name.clone();
        let value = self.value.clone();
        let node = CurlHeader {
            name: name.as_ptr() as *mut c_char,
            value: value.as_ptr() as *mut c_char,
            amount: self.node.amount,
            index: self.node.index,
            origin: self.node.origin,
            anchor: ptr::null_mut(),
        };
        Self {
            name,
            value,
            request_idx: self.request_idx,
            node,
        }
    }
}

struct WsConnState {
    stream: WebSocketStream<BoxedStream>,
    fd: Option<i32>,
    meta: Box<CurlWsFrame>,
    pending_buf: Vec<u8>,
    pending_pos: usize,
    pending_flags: c_int,
    pending_out_flags: c_uint,
    pending_out_expected: i64,
    pending_out_buf: Vec<u8>,
}

enum ActiveConn {
    Raw {
        stream: Arc<tokio::sync::Mutex<BoxedStream>>,
        fd: Option<i32>,
    },
    Ws(Arc<tokio::sync::Mutex<WsConnState>>),
}

impl ActiveConn {
    fn fd(&self) -> Option<i32> {
        match self {
            Self::Raw { fd, .. } => *fd,
            Self::Ws(ws) => ws.try_lock().ok().and_then(|g| g.fd),
        }
    }
}

type PushDoneQueue = Arc<Mutex<Vec<(usize, c_int)>>>;

pub struct CurlEasy {
    config: OperationConfig,
    url: String,
    proxy_url: Option<String>,
    proxy_port: Option<u16>,
    proxy_kind: ProxyKind,
    username: Option<String>,
    password: Option<String>,
    proxy_user: Option<String>,
    proxy_pass: Option<String>,
    post_mode: Option<bool>,
    upload_mode: bool,
    cookie_session: bool,
    postfields_ptr: usize,
    postfields_copy: Option<Vec<u8>>,
    postfieldsize: isize,
    infilesize: isize,
    mime_ptr: usize,
    mime_options: c_long,
    local_port_base: Option<u16>,
    local_port_range: u16,
    headeropt: c_long,
    ssh_auth_types: c_long,
    verbose: bool,
    noprogress: bool,
    certinfo_enabled: bool,
    connect_only: c_long,
    ws_options: c_long,
    nosignal: bool,
    stderr_ptr: usize,
    private_ptr: usize,
    error_buf: usize,
    write_fn: WriteFn,
    write_data: usize,
    header_fn: WriteFn,
    header_data: usize,
    read_fn: ReadFn,
    read_data: usize,
    progress_fn: ProgressFn,
    xferinfo_fn: XferInfoFn,
    xferinfo_data: usize,
    debug_fn: DebugFn,
    debug_data: usize,
    seek_fn: SeekFn,
    seek_data: usize,
    prereq_fn: PrereqFn,
    prereq_data: usize,
    sockopt_fn: SockoptFn,
    sockopt_data: usize,
    opensocket_fn: usize,
    opensocket_data: usize,
    closesocket_fn: usize,
    closesocket_data: usize,
    trailer_fn: usize,
    trailer_data: usize,
    hstsread_fn: usize,
    hstsread_data: usize,
    hstswrite_fn: usize,
    hstswrite_data: usize,
    ssh_hostkey_fn: usize,
    ssh_hostkey_data: usize,
    ssh_key_fn: usize,
    ssh_key_data: usize,
    resolver_start_fn: usize,
    resolver_start_data: usize,
    interleave_fn: usize,
    interleave_data: usize,
    wildcard_match: bool,
    chunk_bgn_fn: usize,
    chunk_end_fn: usize,
    chunk_data: usize,
    fnmatch_fn: usize,
    fnmatch_data: usize,
    multi_wake_wr: Option<c_int>,
    multi_push_fn: usize,
    multi_push_data: usize,
    multi_push_msgs: Option<PushDoneQueue>,
    share_ptr: usize,
    last_stats: TransferStats,
    last_headers: Vec<(String, String)>,
    last_cookies: CookieJar,
    #[allow(clippy::vec_box)] // CurlHeader nodes contain raw pointers returned to C callers via curl_easy_header
    cached_headers: Vec<Box<CachedHeaderC>>,
    num_header_requests: usize,
    c_eff_url: CString,
    c_content_type: CString,
    c_redirect_url: CString,
    c_primary_ip: CString,
    c_local_ip: CString,
    c_scheme: CString,
    c_method: CString,
    c_referer: CString,
    c_cainfo: CString,
    c_capath: CString,
    c_ftp_entry_path: CString,
    c_rtsp_session_id: CString,
    c_tls_alpn: CString,
    c_tls_internals: Box<RcurlTlsInternals>,
    c_tls_info: Box<CurlTlsSessionInfo>,
    err_desc: CString,
    c_certinfo: Box<CurlCertInfo>,
    c_certinfo_arr: Vec<*mut CurlSlist>,
    conn_pool: HttpConnPool,
    active_conn: Option<Arc<ActiveConn>>,
}

unsafe impl Send for CurlEasy {}
unsafe impl Sync for CurlEasy {}

impl Drop for CurlEasy {
    fn drop(&mut self) {
        for sl in self.c_certinfo_arr.drain(..) {
            if !sl.is_null() {
                unsafe { curl_slist_free_all(sl) };
            }
        }
    }
}

impl Clone for CurlEasy {
    fn clone(&self) -> Self {
        let mut config = self.config.clone();
        config.pause = Arc::new(PauseState::default());
        Self {
            config,
            url: self.url.clone(),
            proxy_url: self.proxy_url.clone(),
            proxy_port: self.proxy_port,
            proxy_kind: self.proxy_kind.clone(),
            username: self.username.clone(),
            password: self.password.clone(),
            proxy_user: self.proxy_user.clone(),
            proxy_pass: self.proxy_pass.clone(),
            post_mode: self.post_mode,
            upload_mode: self.upload_mode,
            cookie_session: self.cookie_session,
            postfields_ptr: self.postfields_ptr,
            postfields_copy: self.postfields_copy.clone(),
            postfieldsize: self.postfieldsize,
            infilesize: self.infilesize,
            mime_ptr: 0,
            mime_options: self.mime_options,
            local_port_base: self.local_port_base,
            local_port_range: self.local_port_range,
            headeropt: self.headeropt,
            ssh_auth_types: self.ssh_auth_types,
            verbose: self.verbose,
            noprogress: self.noprogress,
            certinfo_enabled: self.certinfo_enabled,
            connect_only: self.connect_only,
            ws_options: self.ws_options,
            nosignal: self.nosignal,
            stderr_ptr: self.stderr_ptr,
            private_ptr: self.private_ptr,
            error_buf: self.error_buf,
            write_fn: self.write_fn,
            write_data: self.write_data,
            header_fn: self.header_fn,
            header_data: self.header_data,
            read_fn: self.read_fn,
            read_data: self.read_data,
            progress_fn: self.progress_fn,
            xferinfo_fn: self.xferinfo_fn,
            xferinfo_data: self.xferinfo_data,
            debug_fn: self.debug_fn,
            debug_data: self.debug_data,
            seek_fn: self.seek_fn,
            seek_data: self.seek_data,
            prereq_fn: self.prereq_fn,
            prereq_data: self.prereq_data,
            sockopt_fn: self.sockopt_fn,
            sockopt_data: self.sockopt_data,
            opensocket_fn: self.opensocket_fn,
            opensocket_data: self.opensocket_data,
            closesocket_fn: self.closesocket_fn,
            closesocket_data: self.closesocket_data,
            trailer_fn: self.trailer_fn,
            trailer_data: self.trailer_data,
            hstsread_fn: self.hstsread_fn,
            hstsread_data: self.hstsread_data,
            hstswrite_fn: self.hstswrite_fn,
            hstswrite_data: self.hstswrite_data,
            ssh_hostkey_fn: self.ssh_hostkey_fn,
            ssh_hostkey_data: self.ssh_hostkey_data,
            ssh_key_fn: self.ssh_key_fn,
            ssh_key_data: self.ssh_key_data,
            resolver_start_fn: self.resolver_start_fn,
            resolver_start_data: self.resolver_start_data,
            interleave_fn: self.interleave_fn,
            interleave_data: self.interleave_data,
            wildcard_match: self.wildcard_match,
            chunk_bgn_fn: self.chunk_bgn_fn,
            chunk_end_fn: self.chunk_end_fn,
            chunk_data: self.chunk_data,
            fnmatch_fn: self.fnmatch_fn,
            fnmatch_data: self.fnmatch_data,
            multi_wake_wr: None,
            multi_push_fn: 0,
            multi_push_data: 0,
            multi_push_msgs: None,
            share_ptr: self.share_ptr,
            last_stats: self.last_stats.clone(),
            last_headers: self.last_headers.clone(),
            last_cookies: self.last_cookies.clone(),
            cached_headers: self.cached_headers.clone(),
            num_header_requests: self.num_header_requests,
            c_eff_url: self.c_eff_url.clone(),
            c_content_type: self.c_content_type.clone(),
            c_redirect_url: self.c_redirect_url.clone(),
            c_primary_ip: self.c_primary_ip.clone(),
            c_local_ip: self.c_local_ip.clone(),
            c_scheme: self.c_scheme.clone(),
            c_method: self.c_method.clone(),
            c_referer: self.c_referer.clone(),
            c_cainfo: self.c_cainfo.clone(),
            c_capath: self.c_capath.clone(),
            c_ftp_entry_path: self.c_ftp_entry_path.clone(),
            c_rtsp_session_id: self.c_rtsp_session_id.clone(),
            c_tls_alpn: self.c_tls_alpn.clone(),
            c_tls_internals: Box::new(RcurlTlsInternals {
                magic: 0x5254_4C53,
                tls_version_num: self.c_tls_internals.tls_version_num,
                alpn: ptr::null(),
                cert_count: self.c_tls_internals.cert_count,
            }),
            c_tls_info: Box::new(CurlTlsSessionInfo {
                backend: self.c_tls_info.backend,
                internals: ptr::null_mut(),
            }),
            err_desc: self.err_desc.clone(),
            c_certinfo: Box::new(CurlCertInfo {
                num_of_certs: 0,
                certinfo: ptr::null_mut(),
            }),
            c_certinfo_arr: Vec::new(),
            conn_pool: self.conn_pool.clone(),
            active_conn: None,
        }
    }
}

impl Default for CurlEasy {
    fn default() -> Self {
        Self {
            config: OperationConfig::default(),
            url: String::new(),
            proxy_url: None,
            proxy_port: None,
            proxy_kind: ProxyKind::Http,
            username: None,
            password: None,
            proxy_user: None,
            proxy_pass: None,
            post_mode: None,
            upload_mode: false,
            cookie_session: false,
            postfields_ptr: 0,
            postfields_copy: None,
            postfieldsize: -1,
            infilesize: -1,
            mime_ptr: 0,
            mime_options: 0,
            local_port_base: None,
            local_port_range: 1,
            headeropt: 1,
            ssh_auth_types: -1,
            verbose: false,
            noprogress: true,
            certinfo_enabled: false,
            connect_only: 0,
            ws_options: 0,
            nosignal: false,
            stderr_ptr: 0,
            private_ptr: 0,
            error_buf: 0,
            write_fn: None,
            write_data: 0,
            header_fn: None,
            header_data: 0,
            read_fn: None,
            read_data: 0,
            progress_fn: None,
            xferinfo_fn: None,
            xferinfo_data: 0,
            debug_fn: None,
            debug_data: 0,
            seek_fn: None,
            seek_data: 0,
            prereq_fn: None,
            prereq_data: 0,
            sockopt_fn: None,
            sockopt_data: 0,
            opensocket_fn: 0,
            opensocket_data: 0,
            closesocket_fn: 0,
            closesocket_data: 0,
            trailer_fn: 0,
            trailer_data: 0,
            hstsread_fn: 0,
            hstsread_data: 0,
            hstswrite_fn: 0,
            hstswrite_data: 0,
            ssh_hostkey_fn: 0,
            ssh_hostkey_data: 0,
            ssh_key_fn: 0,
            ssh_key_data: 0,
            resolver_start_fn: 0,
            resolver_start_data: 0,
            interleave_fn: 0,
            interleave_data: 0,
            wildcard_match: false,
            chunk_bgn_fn: 0,
            chunk_end_fn: 0,
            chunk_data: 0,
            fnmatch_fn: 0,
            fnmatch_data: 0,
            multi_wake_wr: None,
            multi_push_fn: 0,
            multi_push_data: 0,
            multi_push_msgs: None,
            share_ptr: 0,
            last_stats: TransferStats::default(),
            last_headers: Vec::new(),
            last_cookies: CookieJar::default(),
            cached_headers: Vec::new(),
            num_header_requests: 0,
            c_eff_url: CString::default(),
            c_content_type: CString::default(),
            c_redirect_url: CString::default(),
            c_primary_ip: CString::default(),
            c_local_ip: CString::default(),
            c_scheme: CString::default(),
            c_method: CString::default(),
            c_referer: CString::default(),
            c_cainfo: CString::default(),
            c_capath: CString::default(),
            c_ftp_entry_path: CString::default(),
            c_rtsp_session_id: CString::default(),
            c_tls_alpn: CString::default(),
            c_tls_internals: Box::new(RcurlTlsInternals {
                magic: 0x5254_4C53,
                tls_version_num: 0,
                alpn: ptr::null(),
                cert_count: 0,
            }),
            c_tls_info: Box::new(CurlTlsSessionInfo {
                backend: 0,
                internals: ptr::null_mut(),
            }),
            err_desc: CString::default(),
            c_certinfo: Box::new(CurlCertInfo {
                num_of_certs: 0,
                certinfo: ptr::null_mut(),
            }),
            c_certinfo_arr: Vec::new(),
            conn_pool: HttpConnPool::new(),
            active_conn: None,
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_easy_init() -> *mut c_void {
    Box::into_raw(Box::new(CurlEasy::default())) as *mut c_void
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_easy_cleanup(curl: *mut c_void) {
    if !curl.is_null() {
        unsafe { drop(Box::from_raw(curl as *mut CurlEasy)) };
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_easy_duphandle(curl: *const c_void) -> *mut c_void {
    if curl.is_null() {
        return ptr::null_mut();
    }
    let cloned = unsafe { &*(curl as *const CurlEasy) }.clone();
    Box::into_raw(Box::new(cloned)) as *mut c_void
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_easy_reset(curl: *mut c_void) {
    if curl.is_null() {
        return;
    }
    let h = unsafe { &mut *(curl as *mut CurlEasy) };
    *h = CurlEasy::default();
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_easy_strerror(error: c_int) -> *const c_char {
    static CACHE: OnceLock<Mutex<HashMap<c_int, CString>>> = OnceLock::new();
    let map = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut g = map.lock().unwrap();
    g.entry(error)
        .or_insert_with(|| {
            let msg = CurlCode::from_i32(error)
                .map(|c| c.description())
                .unwrap_or("Unknown error");
            CString::new(msg).unwrap()
        })
        .as_ptr()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_easy_pause(curl: *mut c_void, action: c_int) -> c_int {
    if curl.is_null() {
        return CurlCode::BadFunctionArgument.code();
    }
    let h = unsafe { &*(curl as *const CurlEasy) };
    h.config.pause.set_action(action);
    if let Some(wr) = h.multi_wake_wr {
        wake_pipe_signal(wr);
    }
    CurlCode::Ok.code()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_easy_recv(
    curl: *mut c_void,
    buf: *mut c_void,
    buflen: usize,
    n: *mut usize,
) -> c_int {
    if !n.is_null() {
        unsafe { *n = 0 };
    }
    if curl.is_null() || buf.is_null() {
        return CurlCode::BadFunctionArgument.code();
    }
    let h = unsafe { &*(curl as *const CurlEasy) };
    let Some(ActiveConn::Raw { stream, .. }) = h.active_conn.as_deref() else {
        return CurlCode::UnsupportedProtocol.code();
    };
    let slice = unsafe { std::slice::from_raw_parts_mut(buf as *mut u8, buflen) };
    let stream_arc = stream.clone();
    let res = run_ffi_future(async move {
        let mut guard = stream_arc.lock().await;
        guard.read(slice).await
    });
    match res {
        Ok(read_bytes) => {
            if !n.is_null() {
                unsafe { *n = read_bytes };
            }
            CurlCode::Ok.code()
        }
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => CurlCode::Again.code(),
        Err(_) => CurlCode::RecvError.code(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_easy_send(
    curl: *mut c_void,
    buf: *const c_void,
    buflen: usize,
    n: *mut usize,
) -> c_int {
    if !n.is_null() {
        unsafe { *n = 0 };
    }
    if curl.is_null() || (buflen > 0 && buf.is_null()) {
        return CurlCode::BadFunctionArgument.code();
    }
    let h = unsafe { &*(curl as *const CurlEasy) };
    let Some(ActiveConn::Raw { stream, .. }) = h.active_conn.as_deref() else {
        return CurlCode::UnsupportedProtocol.code();
    };
    let slice = if buflen == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(buf as *const u8, buflen) }
    };
    let stream_arc = stream.clone();
    let res = run_ffi_future(async move {
        let mut guard = stream_arc.lock().await;
        let written = guard.write(slice).await?;
        guard.flush().await?;
        Ok::<usize, io::Error>(written)
    });
    match res {
        Ok(written) => {
            if !n.is_null() {
                unsafe { *n = written };
            }
            CurlCode::Ok.code()
        }
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => CurlCode::Again.code(),
        Err(_) => CurlCode::SendError.code(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_easy_upkeep(curl: *mut c_void) -> c_int {
    if curl.is_null() {
        return CurlCode::BadFunctionArgument.code();
    }
    let h = unsafe { &*(curl as *const CurlEasy) };
    let _ = h.conn_pool.upkeep();
    if h.share_ptr != 0 {
        let sh = unsafe { &*(h.share_ptr as *const CurlShare) };
        let _ = sh.pool.upkeep();
    }
    if let Some(ActiveConn::Ws(ws)) = h.active_conn.as_deref() {
        let ws_arc = ws.clone();
        let _ = run_ffi_future(async move {
            let mut guard = ws_arc.lock().await;
            guard.stream.send(Message::Ping(Vec::new().into())).await
        });
    }
    CurlCode::Ok.code()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_easy_ssls_import(
    _curl: *mut c_void,
    _key: *const c_char,
    _shmac: *const u8,
    _shmac_len: usize,
    _sdata: *const u8,
    _sdata_len: usize,
) -> c_int {
    CurlCode::Ok.code()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_easy_ssls_export(
    _curl: *mut c_void,
    _export_fn: *const c_void,
    _userptr: *mut c_void,
) -> c_int {
    CurlCode::Ok.code()
}

fn ensure_proxy(h: &mut CurlEasy) -> &mut ProxyConfig {
    let kind = h.proxy_kind.clone();
    h.config.proxy.get_or_insert_with(|| ProxyConfig {
        kind,
        ..ProxyConfig::default()
    })
}

fn proto_bitmask_to_spec(mask: c_long) -> String {
    if mask < 0 || (mask as u64 & 0x3fff_ffff) == 0x3fff_ffff {
        return "all".to_string();
    }
    let table: &[(u32, &str)] = &[
        (1 << 0, "http"),
        (1 << 1, "https"),
        (1 << 2, "ftp"),
        (1 << 3, "ftps"),
        (1 << 4, "scp"),
        (1 << 5, "sftp"),
        (1 << 6, "telnet"),
        (1 << 7, "ldap"),
        (1 << 8, "ldaps"),
        (1 << 9, "dict"),
        (1 << 10, "file"),
        (1 << 11, "tftp"),
        (1 << 12, "imap"),
        (1 << 13, "imaps"),
        (1 << 14, "pop3"),
        (1 << 15, "pop3s"),
        (1 << 16, "smtp"),
        (1 << 17, "smtps"),
        (1 << 18, "rtsp"),
        (1 << 25, "gopher"),
        (1 << 28, "mqtt"),
        (1 << 29, "gophers"),
    ];
    let m = mask as u32;
    let mut parts = vec!["-all".to_string()];
    for &(bit, name) in table {
        if (m & bit) != 0 {
            parts.push(format!("+{name}"));
        }
    }
    parts.join(",")
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn rcurl_easy_setopt_long(
    curl: *mut c_void,
    option: c_int,
    val: c_long,
) -> c_int {
    if curl.is_null() {
        return CurlCode::BadFunctionArgument.code();
    }
    let h = unsafe { &mut *(curl as *mut CurlEasy) };
    let yes = val != 0;
    match option {
        3 => {
            if let Ok(mut u) = Url::parse(&h.url) {
                let _ = u.set_port(Some(val as u16));
                h.url = u.to_string();
            }
        }
        13 => h.config.max_time = if val > 0 { Some(Duration::from_secs(val as u64)) } else { None },
        14 => h.infilesize = val as isize,
        19 => h.config.speed_limit = if val > 0 { Some(val as u64) } else { None },
        20 => h.config.speed_time = Duration::from_secs(val.max(0) as u64),
        21 => h.config.continue_at = if val >= 0 { Some(ResumeOffset::Exact(val as u64)) } else { None },
        27 => h.config.crlf = yes,
        32 => {
            h.config.tls.min_version = match val {
                6 => TlsVersionPref::Tls12,
                7 => TlsVersionPref::Tls13,
                _ => TlsVersionPref::Default,
            };
        }
        33 => {
            h.config.time_cond = match val {
                1 => TimeCondKind::IfModifiedSince,
                2 => TimeCondKind::IfUnmodifiedSince,
                _ => TimeCondKind::None,
            };
        }
        34 => h.config.time_cond_secs = Some(val),
        41 => h.verbose = yes,
        42 => h.config.include_headers = yes,
        43 => h.noprogress = yes,
        44 => h.config.head_only = yes,
        45 => h.config.fail_mode = if yes { FailMode::FailNoBody } else { FailMode::None },
        46 => h.upload_mode = yes,
        47 => h.post_mode = Some(yes),
        48 => h.config.list_only = yes,
        50 => h.config.append = yes,
        51 => h.config.netrc = yes,
        52 => h.config.follow_location = yes,
        53 => h.config.use_ascii = yes,
        54 => h.upload_mode = yes,
        58 => h.config.auto_referer = yes,
        59 => h.proxy_port = Some(val as u16),
        60 => h.postfieldsize = val as isize,
        61 => ensure_proxy(h).tunnel = yes,
        64 => h.config.tls.insecure = !yes,
        68 => h.config.max_redirs = if val < 0 { usize::MAX } else { val as usize },
        69 => h.config.remote_time = yes,
        71 => {} // CURLOPT_MAXCONNECTS
        74 => h.config.fresh_connect = yes,
        75 => h.config.forbid_reuse = yes,
        78 => h.config.connect_timeout = Duration::from_secs(val.max(1) as u64),
        80 => {
            if yes {
                h.post_mode = Some(false);
                h.upload_mode = false;
            }
        }
        81 => h.config.tls.disable_verify_host = val == 0,
        84 => {
            h.config.http_version = match val {
                1 => HttpVersionPref::Http10,
                2 => HttpVersionPref::Http11,
                3 | 4 => HttpVersionPref::Http2,
                5 => HttpVersionPref::Http2PriorKnowledge,
                30 => HttpVersionPref::Http3,
                31 => HttpVersionPref::Http3Only,
                _ => HttpVersionPref::Any,
            };
        }
        85 => h.config.disable_epsv = !yes,
        91 => {} // CURLOPT_DNS_USE_GLOBAL_CACHE
        92 => {
            h.config.dns_cache_timeout = if val < 0 {
                Duration::from_secs(365 * 24 * 3600)
            } else {
                Duration::from_secs(val as u64)
            };
        }
        96 => h.cookie_session = yes,
        98 => {} // CURLOPT_BUFFERSIZE
        99 => h.nosignal = yes,
        101 => {
            h.proxy_kind = match val {
                4 => ProxyKind::Socks4,
                5 => ProxyKind::Socks5,
                6 => ProxyKind::Socks4a,
                7 => ProxyKind::Socks5h,
                3 => {
                    h.config.proxy_http2 = true;
                    ProxyKind::Https
                }
                2 => ProxyKind::Https,
                _ => ProxyKind::Http,
            };
            if let Some(p) = h.config.proxy.as_mut() {
                p.kind = h.proxy_kind.clone();
            }
        }
        105 => h.config.location_trusted = yes,
        106 => h.config.disable_eprt = !yes,
        107 => {
            h.config.auth_pref = match val {
                1 => AuthPreference::Basic,
                2 => AuthPreference::Digest,
                4 => AuthPreference::Negotiate,
                8 => AuthPreference::Ntlm,
                _ => AuthPreference::Any,
            };
        }
        110 => h.config.ftp_create_dirs = yes,
        111 => {
            ensure_proxy(h).auth_preference = match val {
                1 => AuthPreference::Basic,
                2 => AuthPreference::Digest,
                4 => AuthPreference::Negotiate,
                8 => AuthPreference::Ntlm,
                _ => AuthPreference::Any,
            };
        }
        112 => {
            h.config.server_response_timeout = if val > 0 {
                Some(Duration::from_secs(val as u64))
            } else {
                None
            };
        }
        113 => {
            h.config.ip_version = match val {
                1 => IpVersionPref::V4,
                2 => IpVersionPref::V6,
                _ => IpVersionPref::Any,
            };
        }
        114 => h.config.max_filesize = if val > 0 { Some(val as u64) } else { None },
        119 => {
            h.config.ftp_ssl_level = match val {
                1 => FtpSslLevel::Try,
                2 => FtpSslLevel::Control,
                3 => FtpSslLevel::All,
                _ => FtpSslLevel::None,
            };
        }
        121 => h.config.tcp_nodelay = yes,
        129 => {} // CURLOPT_FTPSSLAUTH
        136 => h.config.ignore_content_length = yes,
        137 => h.config.ftp_skip_pasv_ip = yes,
        138 => {
            h.config.ftp_method = match val {
                2 => FtpMethod::NoCwd,
                3 => FtpMethod::SingleCwd,
                _ => FtpMethod::MultiCwd,
            };
        }
        139 => {
            h.local_port_base = (val > 0).then_some(val as u16);
            h.config.local_port = h.local_port_base.map(|b| {
                (b, b.saturating_add(h.local_port_range.saturating_sub(1)))
            });
        }
        140 => {
            h.local_port_range = val.clamp(1, u16::MAX as c_long) as u16;
            h.config.local_port = h.local_port_base.map(|b| {
                (b, b.saturating_add(h.local_port_range.saturating_sub(1)))
            });
        }
        141 => h.connect_only = val,
        150 => h.config.tls.no_sessionid = !yes,
        151 => h.ssh_auth_types = val,
        154 => h.config.ftp_ssl_ccc = yes,
        155 => h.config.max_time = if val > 0 { Some(Duration::from_millis(val as u64)) } else { None },
        156 => h.config.connect_timeout = Duration::from_millis(val.max(1) as u64),
        157 => h.config.tr_encoding = yes,
        158 => h.config.raw = !yes,
        159 => h.config.create_file_mode = Some(val as u32),
        160 => {} // CURLOPT_NEW_DIRECTORY_PERMS
        161 => {
            h.config.post301 = (val & 1) != 0;
            h.config.post302 = (val & 2) != 0;
            h.config.post303 = (val & 4) != 0;
        }
        172 => h.certinfo_enabled = yes,
        178 => h.config.tftp_blksize = val.max(8) as u16,
        180 => h.config.socks5_gssapi_nec = yes,
        181 => h.config.proto_spec = Some(proto_bitmask_to_spec(val)),
        182 => h.config.proto_redir_spec = Some(proto_bitmask_to_spec(val)),
        188 => h.config.ftp_pret = yes,
        189 => h.config.rtsp_request = Some(val as i32),
        193 => h.config.rtsp_client_cseq = (val > 0).then_some(val as u32),
        194 => h.config.rtsp_server_cseq = (val >= 0).then_some(val as u32),
        197 => h.wildcard_match = yes,
        210 => {
            h.config.delegation = if yes {
                Some("always".to_string())
            } else {
                None
            };
        }
        213 => h.config.no_keepalive = !yes,
        214 => h.config.keepalive_time = if val > 0 { Some(val as u64) } else { None },
        215 => h.config.keepalive_intvl = if val > 0 { Some(val as u64) } else { None },
        216 => {
            let no_rev = (val & (1 << 1)) != 0;
            let best_eff = (val & (1 << 3)) != 0;
            let native = (val & (1 << 4)) != 0;
            let auto_cert = (val & (1 << 5)) != 0;
            h.config.ssl_no_revoke = no_rev;
            h.config.tls.ssl_no_revoke = no_rev;
            h.config.ssl_revoke_best_effort = best_eff;
            h.config.tls.revoke_best_effort = best_eff;
            h.config.ssl_auto_client_cert = auto_cert;
            h.config.tls.auto_client_cert = auto_cert;
            if native {
                h.config.tls.ca_native = true;
            }
        }
        218 => h.config.sasl_ir = yes,
        226 => h.config.tls.no_alpn = !yes,
        227 => h.config.expect100_timeout = Duration::from_millis(val.max(0) as u64),
        229 => h.headeropt = val,
        232 => h.config.tls.cert_status = yes,
        234 => h.config.path_as_is = yes,
        242 => h.config.tftp_no_options = yes,
        244 => h.config.tcp_fastopen = yes,
        245 => h.config.keep_sending_on_error = yes,
        248 => ensure_proxy(h).tls.insecure = !yes,
        249 => ensure_proxy(h).tls.disable_verify_host = val == 0,
        250 => {
            ensure_proxy(h).tls.min_version = match val {
                6 => TlsVersionPref::Tls12,
                7 => TlsVersionPref::Tls13,
                _ => TlsVersionPref::Default,
            };
        }
        261 => {
            let p_tls = &mut ensure_proxy(h).tls;
            p_tls.ssl_no_revoke = (val & (1 << 1)) != 0;
            p_tls.revoke_best_effort = (val & (1 << 3)) != 0;
            p_tls.auto_client_cert = (val & (1 << 5)) != 0;
            if (val & (1 << 4)) != 0 {
                p_tls.ca_native = true;
            }
        }
        265 => ensure_proxy(h).suppress_connect_headers = yes,
        267 => {
            h.config.socks5_basic = (val & 1) != 0;
            h.config.socks5_gssapi = (val & 4) != 0;
        }
        268 => h.config.compressed_ssh = yes,
        271 => h.config.happy_eyeballs_timeout_ms = val.max(0) as u64,
        274 => h.config.haproxy_protocol = yes,
        275 => h.config.dns_shuffle_addresses = yes,
        278 => h.config.disallow_username_in_url = yes,
        280 => {} // CURLOPT_UPLOAD_BUFFERSIZE
        285 => h.config.http09_allowed = yes,
        286 => {
            if val == 0 {
                h.config.alt_svc_file = None;
            }
        }
        288 => {
            h.config.maxage_conn = if val <= 0 {
                None
            } else {
                Some(Duration::from_secs(val as u64))
            };
        }
        290 => h.config.mail_rcpt_allowfails = yes,
        299 => {
            if val == 0 {
                h.config.hsts_file = None;
            }
        }
        306 => h.config.doh_insecure = !yes,
        307 => {} // CURLOPT_DOH_SSL_VERIFYHOST
        308 => h.config.doh_cert_status = yes,
        314 => {
            h.config.maxlifetime_conn = if val <= 0 {
                None
            } else {
                Some(Duration::from_secs(val as u64))
            };
        }
        315 => h.mime_options = val,
        320 => h.ws_options = val,
        321 => h.config.tls.ca_cache_timeout = (val >= 0).then_some(val as u64),
        322 => {} // CURLOPT_QUICK_EXIT
        324 => {
            h.config.server_response_timeout = if val > 0 {
                Some(Duration::from_millis(val as u64))
            } else {
                None
            };
        }
        326 => h.config.keepalive_cnt = if val > 0 { Some(val as u32) } else { None },
        327 => h.config.upload_flags = val as u8,
        329 => {
            h.config.httpsig_algo = Some(match val {
                2 => "hmac-sha256".to_string(),
                _ => "ed25519".to_string(),
            });
        }
        333 => {} // CURLOPT_HTTP_PRIO
        _ => return CurlCode::UnknownOption.code(),
    }
    CurlCode::Ok.code()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn rcurl_easy_setopt_offt(
    curl: *mut c_void,
    option: c_int,
    val: i64,
) -> c_int {
    if curl.is_null() {
        return CurlCode::BadFunctionArgument.code();
    }
    let h = unsafe { &mut *(curl as *mut CurlEasy) };
    match option {
        30115 => h.infilesize = val as isize,
        30116 => h.config.continue_at = if val >= 0 { Some(ResumeOffset::Exact(val as u64)) } else { None },
        30117 => h.config.max_filesize = if val > 0 { Some(val as u64) } else { None },
        30120 => h.postfieldsize = val as isize,
        30145 => h.config.max_send_speed = if val > 0 { Some(val as u64) } else { None },
        30146 => h.config.limit_rate = if val > 0 { Some(val as u64) } else { None },
        30270 => h.config.time_cond_secs = Some(val),
        _ => return CurlCode::UnknownOption.code(),
    }
    CurlCode::Ok.code()
}

unsafe fn blob_to_vec(val: *const c_void) -> Option<Vec<u8>> {
    if val.is_null() {
        return None;
    }
    let b = unsafe { &*(val as *const CurlBlob) };
    if b.data.is_null() {
        return Some(Vec::new());
    }
    Some(unsafe { std::slice::from_raw_parts(b.data as *const u8, b.len) }.to_vec())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn rcurl_easy_setopt_ptr(
    curl: *mut c_void,
    option: c_int,
    val: *const c_void,
) -> c_int {
    if curl.is_null() {
        return CurlCode::BadFunctionArgument.code();
    }
    let h = unsafe { &mut *(curl as *mut CurlEasy) };
    let str_opt = || unsafe { cstr_to_string(val as *const c_char) };
    match option {
        10001 => h.write_data = val as usize,
        10002 => {
            if let Some(u) = str_opt() {
                h.url = u;
            }
        }
        10004 => h.proxy_url = str_opt(),
        10005 => h.config.userpwd = str_opt(),
        10006 => {
            if let Some(up) = str_opt() {
                let (u, p) = match up.split_once(':') {
                    Some((u, p)) => (u.to_string(), Some(p.to_string())),
                    None => (up, None),
                };
                h.proxy_user = Some(u);
                h.proxy_pass = p;
            }
        }
        10007 => h.config.range = str_opt(),
        10009 => h.read_data = val as usize,
        10010 => h.error_buf = val as usize,
        20011 => {
            h.write_fn = if val.is_null() {
                None
            } else {
                Some(unsafe {
                    std::mem::transmute::<
                        *const c_void,
                        unsafe extern "C" fn(*mut c_char, usize, usize, *mut c_void) -> usize,
                    >(val)
                })
            };
        }
        20012 => {
            h.read_fn = if val.is_null() {
                None
            } else {
                Some(unsafe {
                    std::mem::transmute::<
                        *const c_void,
                        unsafe extern "C" fn(*mut c_char, usize, usize, *mut c_void) -> usize,
                    >(val)
                })
            };
        }
        10015 => {
            h.postfields_ptr = val as usize;
            h.postfields_copy = None;
            h.config.data_parts.clear();
            if h.postfieldsize < 0
                && !val.is_null()
                && let Some(s) = str_opt()
            {
                h.config.data_parts.push(DataPart {
                    kind: DataPartKind::Raw,
                    value: s,
                });
            }
        }
        10165 => {
            h.postfields_ptr = 0;
            h.config.data_parts.clear();
            if val.is_null() {
                h.postfields_copy = None;
            } else if h.postfieldsize >= 0 {
                let bytes =
                    unsafe { std::slice::from_raw_parts(val as *const u8, h.postfieldsize as usize) }
                        .to_vec();
                h.postfields_copy = Some(bytes);
            } else {
                h.postfields_copy =
                    Some(unsafe { CStr::from_ptr(val as *const c_char) }.to_bytes().to_vec());
            }
        }
        10024 => {
            h.mime_ptr = 0;
            h.config.form_fields.clear();
            let mut cur = val as *const CurlHttpPostC;
            while !cur.is_null() {
                let node = unsafe { &*cur };
                let name = if !node.name.is_null() {
                    if node.namelength > 0 {
                        String::from_utf8_lossy(unsafe {
                            std::slice::from_raw_parts(
                                node.name as *const u8,
                                node.namelength as usize,
                            )
                        })
                        .into_owned()
                    } else {
                        unsafe { CStr::from_ptr(node.name) }
                            .to_string_lossy()
                            .into_owned()
                    }
                } else {
                    "field".to_string()
                };
                let is_file = (node.flags & 0x3) != 0;
                let source = if is_file && !node.contents.is_null() {
                    let path = unsafe { CStr::from_ptr(node.contents) }
                        .to_string_lossy()
                        .into_owned();
                    FormSource::File {
                        path: PathBuf::from(path),
                        show_filename: true,
                    }
                } else if !node.contents.is_null() {
                    let clen = if (node.flags & (1 << 7)) != 0 && node.contentlen >= 0 {
                        node.contentlen as usize
                    } else if node.contentslength > 0
                        || ((node.flags & (1 << 8)) != 0 && node.contentslength >= 0)
                    {
                        node.contentslength as usize
                    } else {
                        unsafe { CStr::from_ptr(node.contents) }.to_bytes().len()
                    };
                    let bytes = unsafe {
                        std::slice::from_raw_parts(node.contents as *const u8, clen)
                    };
                    FormSource::Bytes(bytes.to_vec())
                } else {
                    FormSource::Bytes(Vec::new())
                };
                h.config.form_fields.push(FormField {
                    name,
                    source,
                    filename: unsafe { cstr_to_string(node.showfilename) },
                    content_type: unsafe { cstr_to_string(node.contenttype) },
                    headers: unsafe { slist_to_vec(node.contentheader) },
                    encoder: None,
                });
                cur = node.next;
            }
        }
        10037 => h.stderr_ptr = val as usize,
        10039 => {
            h.config.quote.retain(|q| !q.starts_with('-'));
            for q in unsafe { slist_to_vec(val as *const CurlSlist) } {
                h.config.quote.push(if q.starts_with('-') { q } else { format!("-{q}") });
            }
        }
        20056 => {
            h.progress_fn = if val.is_null() {
                None
            } else {
                Some(unsafe {
                    std::mem::transmute::<
                        *const c_void,
                        unsafe extern "C" fn(*mut c_void, f64, f64, f64, f64) -> c_int,
                    >(val)
                })
            };
        }
        20094 => {
            h.debug_fn = if val.is_null() {
                None
            } else {
                Some(unsafe {
                    std::mem::transmute::<
                        *const c_void,
                        unsafe extern "C" fn(*mut c_void, c_int, *mut c_char, usize, *mut c_void) -> c_int,
                    >(val)
                })
            };
        }
        10095 => h.debug_data = val as usize,
        20148 => {
            h.sockopt_fn = if val.is_null() {
                None
            } else {
                Some(unsafe {
                    std::mem::transmute::<
                        *const c_void,
                        unsafe extern "C" fn(*mut c_void, c_int, c_int) -> c_int,
                    >(val)
                })
            };
        }
        10149 => h.sockopt_data = val as usize,
        20167 => {
            h.seek_fn = if val.is_null() {
                None
            } else {
                Some(unsafe {
                    std::mem::transmute::<
                        *const c_void,
                        unsafe extern "C" fn(*mut c_void, i64, c_int) -> c_int,
                    >(val)
                })
            };
        }
        10168 => h.seek_data = val as usize,
        10016 => h.config.referer = str_opt(),
        10017 => h.config.ftp_port = str_opt(),
        10018 => h.config.user_agent = str_opt(),
        10022 => {
            if let Some(c) = str_opt() {
                h.config.cookies.push(c);
            }
        }
        10023 => {
            h.config.headers = unsafe { slist_to_vec(val as *const CurlSlist) };
        }
        10025 => h.config.tls.client_cert = str_opt().map(PathBuf::from),
        10026 => h.config.tls.key_passwd = str_opt(),
        10028 => {
            let post_only: Vec<String> = h
                .config
                .quote
                .iter()
                .filter(|q| q.starts_with('-'))
                .cloned()
                .collect();
            let mut next = unsafe { slist_to_vec(val as *const CurlSlist) };
            next.extend(post_only);
            h.config.quote = next;
        }
        10029 => h.header_data = val as usize,
        10031 => {
            if let Some(c) = str_opt() {
                h.config.cookies.push(c);
            }
        }
        10036 => h.config.method = str_opt(),
        10057 => h.xferinfo_data = val as usize,
        10062 => h.config.interface = str_opt(),
        10063 => {} // CURLOPT_KRBLEVEL
        10065 => h.config.tls.cacert = str_opt().map(PathBuf::from),
        10070 => h.config.telnet_options = unsafe { slist_to_vec(val as *const CurlSlist) },
        20079 => {
            h.header_fn = if val.is_null() {
                None
            } else {
                Some(unsafe {
                    std::mem::transmute::<
                        *const c_void,
                        unsafe extern "C" fn(*mut c_char, usize, usize, *mut c_void) -> usize,
                    >(val)
                })
            };
        }
        10082 => h.config.cookie_jar = str_opt().map(PathBuf::from),
        10083 => h.config.tls.ciphers = str_opt(),
        10086 => h.config.tls.cert_type = str_opt(),
        10087 => h.config.tls.client_key = str_opt().map(PathBuf::from),
        10088 => h.config.tls.key_type = str_opt(),
        10093 => {
            let mut pre = unsafe { slist_to_vec(val as *const CurlSlist) };
            pre.append(&mut h.config.quote);
            h.config.quote = pre;
        }
        10097 => h.config.tls.capath = str_opt().map(PathBuf::from),
        10100 => h.share_ptr = val as usize,
        10102 => {
            if let Some(s) = str_opt() {
                h.config.compressed = s.is_empty()
                    || s.contains("gzip")
                    || s.contains("deflate")
                    || s.contains("br")
                    || s.contains("zstd");
            }
        }
        10103 => h.private_ptr = val as usize,
        10104 => h.config.http200_aliases = unsafe { slist_to_vec(val as *const CurlSlist) },
        10118 => {
            h.config.netrc_file = str_opt().map(PathBuf::from);
            h.config.netrc = true;
        }
        10134 => h.config.ftp_account = str_opt(),
        10135 => {
            if let Some(cmd) = str_opt() {
                let up = cmd.trim();
                if up.eq_ignore_ascii_case("ALL") {
                    h.last_cookies.clear_all();
                } else if up.eq_ignore_ascii_case("SESS") {
                    h.last_cookies.clear_session();
                } else if up.eq_ignore_ascii_case("FLUSH") {
                    if let Some(cj) = &h.config.cookie_jar {
                        let _ = h.last_cookies.save_netscape(cj);
                    }
                } else if up.eq_ignore_ascii_case("RELOAD") {
                    let _ = h.last_cookies.load_cookie_inputs(&h.config.cookies, h.cookie_session);
                } else {
                    h.config.cookies.push(cmd);
                    let _ = h
                        .last_cookies
                        .load_cookie_inputs(&h.config.cookies, h.cookie_session);
                }
            }
        }
        10147 => h.config.ftp_alternative_to_user = str_opt(),
        10152 => h.config.pubkey = str_opt().map(PathBuf::from),
        10153 => h.config.tls.client_key = str_opt().map(PathBuf::from),
        10162 => h.config.hostpubmd5 = str_opt(),
        20163 => h.opensocket_fn = val as usize,
        10164 => h.opensocket_data = val as usize,
        10169 => h.config.tls.crl_file = str_opt().map(PathBuf::from),
        10170 => h.config.tls.issuer_cert = str_opt().map(PathBuf::from),
        10173 => h.username = str_opt(),
        10174 => h.password = str_opt(),
        10175 => h.proxy_user = str_opt(),
        10176 => h.proxy_pass = str_opt(),
        10177 => h.config.noproxy = str_opt(),
        10179 => h.config.proxy_service_name = str_opt(),
        10183 => h.config.knownhosts = str_opt().map(PathBuf::from),
        20184 => h.ssh_key_fn = val as usize,
        10185 => h.ssh_key_data = val as usize,
        10186 => h.config.mail_from = str_opt(),
        10187 => h.config.mail_rcpt = unsafe { slist_to_vec(val as *const CurlSlist) },
        10190 => h.config.rtsp_session_id = str_opt(),
        10191 => h.config.rtsp_stream_uri = str_opt(),
        10192 => h.config.rtsp_transport = str_opt(),
        10195 => h.interleave_data = val as usize,
        20196 => h.interleave_fn = val as usize,
        20198 => h.chunk_bgn_fn = val as usize,
        20199 => h.chunk_end_fn = val as usize,
        20200 => h.fnmatch_fn = val as usize,
        10201 => h.chunk_data = val as usize,
        10202 => h.fnmatch_data = val as usize,
        20208 => h.closesocket_fn = val as usize,
        10209 => h.closesocket_data = val as usize,
        10203 => {
            for raw in unsafe { slist_to_vec(val as *const CurlSlist) } {
                let mut it = raw.splitn(3, ':');
                if let (Some(host), Some(p), Some(ips)) = (it.next(), it.next(), it.next())
                    && let Ok(port) = p.parse::<u16>()
                {
                    let addrs = ips.split(',').filter_map(|s| s.trim().parse().ok()).collect();
                    h.config.resolve.push(crate::types::ResolveEntry {
                        force: raw.starts_with('+'),
                        host: host.trim_start_matches('+').to_string(),
                        port,
                        addrs,
                    });
                }
            }
        }
        10211 => h.config.dns_servers = str_opt(),
        10217 => h.config.mail_auth = str_opt(),
        20219 => {
            h.xferinfo_fn = if val.is_null() {
                None
            } else {
                Some(unsafe {
                    std::mem::transmute::<
                        *const c_void,
                        unsafe extern "C" fn(*mut c_void, i64, i64, i64, i64) -> c_int,
                    >(val)
                })
            };
        }
        10220 => {
            h.config.oauth2_bearer = str_opt();
            h.config.auth_pref = AuthPreference::Bearer;
        }
        10221 => h.config.dns_interface = str_opt(),
        10222 => h.config.dns_ipv4_addr = str_opt(),
        10223 => h.config.dns_ipv6_addr = str_opt(),
        10224 => h.config.login_options = str_opt(),
        10228 => ensure_proxy(h).headers = unsafe { slist_to_vec(val as *const CurlSlist) },
        10230 => h.config.tls.pinned_pubkey = str_opt(),
        10231 => h.config.unix_socket = str_opt().map(PathBuf::from),
        10235 => h.config.proxy_service_name = str_opt(),
        10236 => h.config.service_name = str_opt(),
        10238 => h.config.proto_default = str_opt(),
        10243 => {
            h.config.connect_to.clear();
            for raw in unsafe { slist_to_vec(val as *const CurlSlist) } {
                if let Ok(entry) = crate::cli::parse_connect_to_entry(&raw) {
                    h.config.connect_to.push(entry);
                }
            }
        }
        10246 => ensure_proxy(h).tls.cacert = str_opt().map(PathBuf::from),
        10247 => ensure_proxy(h).tls.capath = str_opt().map(PathBuf::from),
        10254 => ensure_proxy(h).tls.client_cert = str_opt().map(PathBuf::from),
        10255 => ensure_proxy(h).tls.cert_type = str_opt(),
        10256 => ensure_proxy(h).tls.client_key = str_opt().map(PathBuf::from),
        10257 => ensure_proxy(h).tls.key_type = str_opt(),
        10258 => ensure_proxy(h).tls.key_passwd = str_opt(),
        10259 => ensure_proxy(h).tls.ciphers = str_opt(),
        10260 => ensure_proxy(h).tls.crl_file = str_opt().map(PathBuf::from),
        10296 => ensure_proxy(h).tls.issuer_cert = str_opt().map(PathBuf::from),
        10262 => {
            if let Some(p) = str_opt()
                && let Ok(parsed) = parse_proxy_url(&p, ProxyKind::Socks5)
            {
                h.config.preproxy = Some(parsed);
            }
        }
        10263 => ensure_proxy(h).tls.pinned_pubkey = str_opt(),
        10264 => h.config.abstract_unix_socket = str_opt(),
        10266 => h.config.request_target = str_opt(),
        10269 => {
            h.config.form_fields.clear();
            h.mime_ptr = val as usize;
            if !val.is_null() {
                let mime = unsafe { &*(val as *const CurlMime) };
                if let Ok(fields) = mime_to_form_fields(mime) {
                    h.config.form_fields = fields;
                }
            }
        }
        10276 => h.config.tls.tls13_ciphers = str_opt(),
        10277 => ensure_proxy(h).tls.tls13_ciphers = str_opt(),
        20272 => h.resolver_start_fn = val as usize,
        10273 => h.resolver_start_data = val as usize,
        10279 => h.config.doh_url = str_opt(),
        10282 => {
            if !val.is_null() {
                let curlu = unsafe { &*(val as *const CurlUrlHandle) };
                h.url = curlu.raw.clone();
            }
        }
        20283 => h.trailer_fn = val as usize,
        10284 => h.trailer_data = val as usize,
        10287 => h.config.alt_svc_file = str_opt().map(PathBuf::from),
        10289 => h.config.sasl_authzid = str_opt(),
        10298 => h.config.tls.curves = str_opt(),
        10300 => h.config.hsts_file = str_opt().map(PathBuf::from),
        20301 => h.hstsread_fn = val as usize,
        10302 => h.hstsread_data = val as usize,
        20303 => h.hstswrite_fn = val as usize,
        10304 => h.hstswrite_data = val as usize,
        10305 => {
            h.config.aws_sigv4 = str_opt();
            h.config.auth_pref = AuthPreference::AwsSigV4;
        }
        10311 => h.config.hostpubsha256 = str_opt(),
        10318 => h.config.proto_spec = str_opt(),
        10319 => h.config.proto_redir_spec = str_opt(),
        10323 => h.config.haproxy_clientip = str_opt(),
        10325 => h.config.tls.ech = str_opt(),
        20312 => {
            h.prereq_fn = if val.is_null() {
                None
            } else {
                Some(unsafe {
                    std::mem::transmute::<
                        *const c_void,
                        unsafe extern "C" fn(*mut c_void, *mut c_char, *mut c_char, c_int, c_int) -> c_int,
                    >(val)
                })
            };
        }
        10313 => h.prereq_data = val as usize,
        20316 => h.ssh_hostkey_fn = val as usize,
        10317 => h.ssh_hostkey_data = val as usize,
        10328 => h.config.tls.sigalgs = str_opt(),
        10329 => h.config.httpsig_algo = str_opt(),
        10330 => h.config.httpsig_key = str_opt(),
        10331 => h.config.httpsig_keyid = str_opt(),
        10332 => h.config.httpsig_headers = str_opt(),
        40291 => h.config.tls.client_cert_blob = unsafe { blob_to_vec(val) },
        40292 => h.config.tls.client_key_blob = unsafe { blob_to_vec(val) },
        40293 => ensure_proxy(h).tls.client_cert_blob = unsafe { blob_to_vec(val) },
        40294 => ensure_proxy(h).tls.client_key_blob = unsafe { blob_to_vec(val) },
        40295 => h.config.tls.issuer_cert_blob = unsafe { blob_to_vec(val) },
        40297 => ensure_proxy(h).tls.issuer_cert_blob = unsafe { blob_to_vec(val) },
        40309 => h.config.tls.cacert_blob = unsafe { blob_to_vec(val) },
        40310 => ensure_proxy(h).tls.cacert_blob = unsafe { blob_to_vec(val) },
        _ => return CurlCode::UnknownOption.code(),
    }
    CurlCode::Ok.code()
}

#[derive(Debug)]
struct FfiTransferCallbacks {
    easy_ptr: usize,
    resolver_start_fn: usize,
    resolver_start_data: usize,
    opensocket_fn: usize,
    opensocket_data: usize,
    closesocket_fn: usize,
    closesocket_data: usize,
    sockopt_fn: SockoptFn,
    sockopt_data: usize,
    prereq_fn: PrereqFn,
    prereq_data: usize,
    read_fn: ReadFn,
    read_data: usize,
    infilesize: isize,
    read_remaining: Mutex<Option<u64>>,
    seek_fn: SeekFn,
    seek_data: usize,
    trailer_fn: usize,
    trailer_data: usize,
    ssh_hostkey_fn: usize,
    ssh_hostkey_data: usize,
    ssh_key_fn: usize,
    ssh_key_data: usize,
    wildcard_match: bool,
    chunk_bgn_fn: usize,
    chunk_end_fn: usize,
    chunk_data: usize,
    fnmatch_fn: usize,
    fnmatch_data: usize,
    interleave_fn: usize,
    interleave_data: usize,
    push_fn: usize,
    push_data: usize,
    push_done_msgs: Option<PushDoneQueue>,
    multi_wake_wr: c_int,
}

struct CurlPushHeadersC {
    pairs: Vec<(String, String)>,
    raw_lines: Vec<CString>,
    val_cache: Mutex<HashMap<String, CString>>,
}

#[derive(Debug)]
struct FfiPushChildCallbacks {
    child_ptr: usize,
    write_fn: WriteFn,
    write_data: usize,
    header_fn: WriteFn,
    header_data: usize,
    done_msgs: Option<PushDoneQueue>,
    wake_wr: c_int,
}

impl TransferCallbacks for FfiPushChildCallbacks {
    fn on_push_headers(&self, raw_headers: &str) -> crate::error::Result<()> {
        if let Some(hdr_cb) = self.header_fn {
            for line in raw_headers.split_inclusive('\n') {
                let b = line.as_bytes();
                let written = unsafe {
                    hdr_cb(
                        b.as_ptr() as *mut c_char,
                        1,
                        b.len(),
                        self.header_data as *mut c_void,
                    )
                };
                if written != b.len() {
                    return Err(crate::error::RcurlError::from_code(CurlCode::WriteError));
                }
            }
        }
        Ok(())
    }

    fn on_push_body(&self, chunk: &[u8]) -> crate::error::Result<()> {
        if let Some(w_cb) = self.write_fn {
            for piece in chunk.chunks(CURL_MAX_WRITE_SIZE) {
                let written = unsafe {
                    w_cb(
                        piece.as_ptr() as *mut c_char,
                        1,
                        piece.len(),
                        self.write_data as *mut c_void,
                    )
                };
                if written == 0x1000_0001 {
                    return Err(crate::error::RcurlError::from_code(CurlCode::Again));
                }
                if written != piece.len() {
                    return Err(crate::error::RcurlError::from_code(CurlCode::WriteError));
                }
            }
        }
        Ok(())
    }

    fn on_push_finish(&self, result_code: i32, total_bytes: u64) {
        let child = unsafe { &mut *(self.child_ptr as *mut CurlEasy) };
        child.last_stats.size_download = total_bytes;
        child.last_stats.size_delivered = total_bytes;
        child.last_stats.http_code = 200;
        if let Some(msgs) = &self.done_msgs
            && let Ok(mut g) = msgs.lock()
        {
            g.push((self.child_ptr, result_code));
        }
        wake_pipe_signal(self.wake_wr);
    }
}

impl TransferCallbacks for FfiTransferCallbacks {
    fn on_resolver_start(&self) -> crate::error::Result<()> {
        if self.resolver_start_fn != 0 {
            let cb: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> c_int =
                unsafe { std::mem::transmute(self.resolver_start_fn) };
            let rc = unsafe {
                cb(
                    ptr::null_mut(),
                    ptr::null_mut(),
                    self.resolver_start_data as *mut c_void,
                )
            };
            if rc != 0 {
                return Err(crate::error::RcurlError::new(
                    CurlCode::CouldntResolveHost,
                    "resolver_start_callback aborted name resolution",
                ));
            }
        }
        Ok(())
    }

    fn on_opensocket(
        &self,
        purpose: i32,
        addr: std::net::SocketAddr,
        socktype: i32,
        proto: i32,
    ) -> crate::error::Result<Option<i32>> {
        if self.opensocket_fn == 0 {
            return Ok(None);
        }
        let mut wrap = CurlSockAddrWrap {
            family: if addr.is_ipv4() {
                libc::AF_INET
            } else {
                libc::AF_INET6
            },
            socktype,
            protocol: proto,
            addrlen: match addr {
                std::net::SocketAddr::V4(_) => std::mem::size_of::<libc::sockaddr_in>() as c_uint,
                std::net::SocketAddr::V6(_) => std::mem::size_of::<libc::sockaddr_in6>() as c_uint,
            },
            addr: unsafe { std::mem::zeroed() },
        };
        match addr {
            std::net::SocketAddr::V4(v4) => {
                let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
                sa.sin_family = libc::AF_INET as libc::sa_family_t;
                sa.sin_port = v4.port().to_be();
                sa.sin_addr = libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                };
                unsafe {
                    ptr::write(
                        &mut wrap.addr as *mut libc::sockaddr_storage as *mut libc::sockaddr_in,
                        sa,
                    );
                }
            }
            std::net::SocketAddr::V6(v6) => {
                let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
                sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sa.sin6_port = v6.port().to_be();
                sa.sin6_addr.s6_addr = v6.ip().octets();
                sa.sin6_scope_id = v6.scope_id();
                unsafe {
                    ptr::write(
                        &mut wrap.addr as *mut libc::sockaddr_storage as *mut libc::sockaddr_in6,
                        sa,
                    );
                }
            }
        }
        let cb: unsafe extern "C" fn(*mut c_void, c_int, *mut c_void) -> c_int =
            unsafe { std::mem::transmute(self.opensocket_fn) };
        let fd = unsafe {
            cb(
                self.opensocket_data as *mut c_void,
                purpose,
                &mut wrap as *mut CurlSockAddrWrap as *mut c_void,
            )
        };
        if fd < 0 {
            return Err(crate::error::RcurlError::new(
                CurlCode::CouldntConnect,
                "opensocket callback returned CURL_SOCKET_BAD",
            ));
        }
        Ok(Some(fd))
    }

    fn on_sockopt(&self, fd: i32, purpose: i32) -> i32 {
        if let Some(cb) = self.sockopt_fn {
            unsafe { cb(self.sockopt_data as *mut c_void, fd, purpose) }
        } else {
            0
        }
    }

    fn has_closesocket(&self) -> bool {
        self.closesocket_fn != 0
    }

    fn on_closesocket(&self, fd: i32) -> i32 {
        if self.closesocket_fn != 0 {
            let cb: unsafe extern "C" fn(*mut c_void, c_int) -> c_int =
                unsafe { std::mem::transmute(self.closesocket_fn) };
            unsafe { cb(self.closesocket_data as *mut c_void, fd) }
        } else {
            0
        }
    }

    fn on_prereq(
        &self,
        remote_ip: &str,
        local_ip: &str,
        remote_port: u16,
        local_port: u16,
    ) -> crate::error::Result<()> {
        if let Some(cb) = self.prereq_fn {
            let rip = CString::new(remote_ip).unwrap_or_default();
            let lip = CString::new(local_ip).unwrap_or_default();
            let rc = unsafe {
                cb(
                    self.prereq_data as *mut c_void,
                    rip.as_ptr() as *mut c_char,
                    lip.as_ptr() as *mut c_char,
                    remote_port as c_int,
                    local_port as c_int,
                )
            };
            if rc != 0 {
                return Err(crate::error::RcurlError::from_code(CurlCode::AbortedByCallback));
            }
        }
        Ok(())
    }

    fn has_read(&self) -> bool {
        self.read_fn.is_some()
    }

    fn read_total_len(&self) -> Option<u64> {
        (self.infilesize >= 0).then_some(self.infilesize as u64)
    }

    fn on_read(&self, buf: &mut [u8]) -> crate::error::Result<ReadCbResult> {
        let Some(cb) = self.read_fn else {
            return Ok(ReadCbResult::Bytes(0));
        };
        let rem_cap = if let Ok(g) = self.read_remaining.lock()
            && let Some(rem) = *g
        {
            if rem == 0 {
                return Ok(ReadCbResult::Bytes(0));
            }
            buf.len().min(rem as usize)
        } else {
            buf.len()
        };
        let n = unsafe {
            cb(
                buf.as_mut_ptr() as *mut c_char,
                1,
                rem_cap,
                self.read_data as *mut c_void,
            )
        };
        if n == 0x1000_0000 || n == usize::MAX {
            return Ok(ReadCbResult::Abort);
        }
        if n == 0x1000_0001 {
            return Ok(ReadCbResult::Pause);
        }
        let take = n.min(rem_cap);
        if let Ok(mut g) = self.read_remaining.lock()
            && let Some(rem) = g.as_mut()
        {
            *rem = rem.saturating_sub(take as u64);
        }
        Ok(ReadCbResult::Bytes(take))
    }

    fn has_seek(&self) -> bool {
        self.seek_fn.is_some()
    }

    fn on_seek(&self, offset: i64, origin: i32) -> i32 {
        let Some(cb) = self.seek_fn else {
            return 2;
        };
        let rc = unsafe { cb(self.seek_data as *mut c_void, offset, origin) };
        if rc == 0
            && offset == 0
            && origin == 0
            && let Ok(mut g) = self.read_remaining.lock()
        {
            *g = (self.infilesize >= 0).then_some(self.infilesize as u64);
        }
        rc
    }

    fn has_trailer(&self) -> bool {
        self.trailer_fn != 0
    }

    fn on_trailer(&self) -> crate::error::Result<Vec<(String, String)>> {
        if self.trailer_fn == 0 {
            return Ok(Vec::new());
        }
        let cb: unsafe extern "C" fn(*mut *mut CurlSlist, *mut c_void) -> c_int =
            unsafe { std::mem::transmute(self.trailer_fn) };
        let mut slist: *mut CurlSlist = ptr::null_mut();
        let rc = unsafe { cb(&mut slist, self.trailer_data as *mut c_void) };
        let raw_items = unsafe { slist_to_vec(slist) };
        if !slist.is_null() {
            unsafe { curl_slist_free_all(slist) };
        }
        if rc != 0 {
            return Err(crate::error::RcurlError::from_code(CurlCode::AbortedByCallback));
        }
        let mut out = Vec::new();
        for item in raw_items {
            if let Some((k, v)) = item.split_once(':') {
                out.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
        Ok(out)
    }

    fn on_ssh_hostkey(
        &self,
        keytype: i32,
        key_bytes: &[u8],
        known_match: Option<(i32, Vec<u8>, i32)>,
    ) -> Option<bool> {
        if self.ssh_hostkey_fn != 0 {
            let cb: unsafe extern "C" fn(*mut c_void, c_int, *const c_char, usize) -> c_int =
                unsafe { std::mem::transmute(self.ssh_hostkey_fn) };
            let rc = unsafe {
                cb(
                    self.ssh_hostkey_data as *mut c_void,
                    keytype,
                    key_bytes.as_ptr() as *const c_char,
                    key_bytes.len(),
                )
            };
            return Some(rc == 0);
        }
        if self.ssh_key_fn != 0 {
            let cb: unsafe extern "C" fn(
                *mut c_void,
                *const CurlKhKeyC,
                *const CurlKhKeyC,
                c_int,
                *mut c_void,
            ) -> c_int = unsafe { std::mem::transmute(self.ssh_key_fn) };
            let found_c = CurlKhKeyC {
                key: key_bytes.as_ptr() as *const c_char,
                len: key_bytes.len(),
                keytype,
            };
            let (known_ptr, known_holder, match_status) = match &known_match {
                Some((m_code, k_bytes, k_type)) => {
                    let kh = CurlKhKeyC {
                        key: if k_bytes.is_empty() {
                            ptr::null()
                        } else {
                            k_bytes.as_ptr() as *const c_char
                        },
                        len: k_bytes.len(),
                        keytype: *k_type,
                    };
                    let b = Box::new(kh);
                    (&*b as *const CurlKhKeyC, Some(b), *m_code)
                }
                None => (ptr::null(), None, 2),
            };
            let _keep_known = &known_holder;
            let rc = unsafe {
                cb(
                    self.easy_ptr as *mut c_void,
                    known_ptr,
                    &found_c,
                    match_status,
                    self.ssh_key_data as *mut c_void,
                )
            };
            return Some(matches!(rc, 0 | 1 | 4));
        }
        None
    }

    fn wildcard_enabled(&self) -> bool {
        self.wildcard_match
    }

    fn on_fnmatch(&self, pattern: &str, candidate: &str) -> Option<i32> {
        if self.fnmatch_fn == 0 {
            return None;
        }
        let cb: unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> c_int =
            unsafe { std::mem::transmute(self.fnmatch_fn) };
        let pat_c = CString::new(pattern).unwrap_or_default();
        let cand_c = CString::new(candidate).unwrap_or_default();
        Some(unsafe { cb(self.fnmatch_data as *mut c_void, pat_c.as_ptr(), cand_c.as_ptr()) })
    }

    fn on_chunk_bgn(&self, info: &FtpFileInfo, remains: i32) -> Option<i32> {
        if self.chunk_bgn_fn == 0 {
            return None;
        }
        let cb: unsafe extern "C" fn(*const c_void, *mut c_void, c_int) -> c_long =
            unsafe { std::mem::transmute(self.chunk_bgn_fn) };
        let fname_c = CString::new(info.filename.as_str()).unwrap_or_default();
        let perm_c = info.raw_perm.as_deref().and_then(|s| CString::new(s).ok());
        let user_c = info.raw_user.as_deref().and_then(|s| CString::new(s).ok());
        let group_c = info.raw_group.as_deref().and_then(|s| CString::new(s).ok());
        let time_c = info.raw_time.as_deref().and_then(|s| CString::new(s).ok());
        let target_c = info.target.as_deref().and_then(|s| CString::new(s).ok());
        let c_info = CurlFileInfoC {
            filename: fname_c.as_ptr() as *mut c_char,
            filetype: info.filetype,
            time: info.time as libc::time_t,
            perm: info.perm,
            uid: 0,
            gid: 0,
            size: info.size,
            hardlinks: info.hardlinks as c_long,
            strings: CurlFileInfoStringsC {
                time: time_c.as_ref().map_or(ptr::null_mut(), |c| c.as_ptr() as *mut c_char),
                perm: perm_c.as_ref().map_or(ptr::null_mut(), |c| c.as_ptr() as *mut c_char),
                user: user_c.as_ref().map_or(ptr::null_mut(), |c| c.as_ptr() as *mut c_char),
                group: group_c.as_ref().map_or(ptr::null_mut(), |c| c.as_ptr() as *mut c_char),
                target: target_c.as_ref().map_or(ptr::null_mut(), |c| c.as_ptr() as *mut c_char),
            },
            flags: info.flags,
            b_data: ptr::null_mut(),
            b_size: 0,
            b_used: 0,
        };
        Some(unsafe {
            cb(
                &c_info as *const CurlFileInfoC as *const c_void,
                self.chunk_data as *mut c_void,
                remains,
            )
        } as i32)
    }

    fn on_chunk_end(&self) -> Option<i32> {
        if self.chunk_end_fn == 0 {
            return None;
        }
        let cb: unsafe extern "C" fn(*mut c_void) -> c_long =
            unsafe { std::mem::transmute(self.chunk_end_fn) };
        Some(unsafe { cb(self.chunk_data as *mut c_void) } as i32)
    }

    fn has_interleave(&self) -> bool {
        self.interleave_fn != 0
    }

    fn on_interleave(&self, channel: u8, payload: &[u8]) -> crate::error::Result<()> {
        if self.interleave_fn == 0 {
            return Ok(());
        }
        let cb: unsafe extern "C" fn(*mut c_void, usize, usize, *mut c_void) -> usize =
            unsafe { std::mem::transmute(self.interleave_fn) };
        let mut frame = Vec::with_capacity(4 + payload.len());
        frame.push(b'$');
        frame.push(channel);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(payload);
        let written = unsafe {
            cb(
                frame.as_ptr() as *mut c_void,
                1,
                frame.len(),
                self.interleave_data as *mut c_void,
            )
        };
        if written != frame.len() {
            return Err(crate::error::RcurlError::from_code(CurlCode::WriteError));
        }
        Ok(())
    }

    fn has_push(&self) -> bool {
        self.push_fn != 0
    }

    fn on_push_promise(
        &self,
        headers: &[(String, String)],
    ) -> Option<(PushDecision, Arc<dyn TransferCallbacks>, Arc<PauseState>)> {
        if self.push_fn == 0 {
            return None;
        }
        let child_box = Box::new(CurlEasy::default());
        let child_ptr = Box::into_raw(child_box) as *mut c_void;
        let raw_lines = headers
            .iter()
            .filter_map(|(k, v)| CString::new(format!("{k}: {v}")).ok())
            .collect();
        let ph = CurlPushHeadersC {
            pairs: headers.to_vec(),
            raw_lines,
            val_cache: Mutex::new(HashMap::new()),
        };
        let push_cb: unsafe extern "C" fn(
            *mut c_void,
            *mut c_void,
            usize,
            *mut c_void,
            *mut c_void,
        ) -> c_int = unsafe { std::mem::transmute(self.push_fn) };
        let rc = unsafe {
            push_cb(
                self.easy_ptr as *mut c_void,
                child_ptr,
                headers.len(),
                &ph as *const CurlPushHeadersC as *mut c_void,
                self.push_data as *mut c_void,
            )
        };
        let decision = match rc {
            0 => PushDecision::Ok,
            1 => PushDecision::Deny,
            _ => PushDecision::ErrorOut,
        };
        if decision != PushDecision::Ok {
            unsafe { drop(Box::from_raw(child_ptr as *mut CurlEasy)) };
            return Some((
                decision,
                Arc::new(FfiPushChildCallbacks {
                    child_ptr: 0,
                    write_fn: None,
                    write_data: 0,
                    header_fn: None,
                    header_data: 0,
                    done_msgs: None,
                    wake_wr: -1,
                }),
                Arc::new(PauseState::default()),
            ));
        }
        let child = unsafe { &*(child_ptr as *const CurlEasy) };
        let child_pause = child.config.pause.clone();
        let child_cb = Arc::new(FfiPushChildCallbacks {
            child_ptr: child_ptr as usize,
            write_fn: child.write_fn,
            write_data: child.write_data,
            header_fn: child.header_fn,
            header_data: child.header_data,
            done_msgs: self.push_done_msgs.clone(),
            wake_wr: self.multi_wake_wr,
        });
        Some((decision, child_cb, child_pause))
    }
}

fn prepare_operation_from_easy(h: &CurlEasy) -> Result<(OperationConfig, Option<Vec<u8>>), CurlCode> {
    if h.url.is_empty() {
        return Err(CurlCode::UrlMalformat);
    }
    let mut cfg = h.config.clone();
    if h.mime_ptr != 0
        && live_mimes()
            .lock()
            .map(|g| g.contains(&h.mime_ptr))
            .unwrap_or(false)
    {
        let mime = unsafe { &*(h.mime_ptr as *const CurlMime) };
        cfg.form_fields = mime_to_form_fields(mime)?;
    }
    if let Some(copy_bytes) = &h.postfields_copy {
        cfg.data_parts.clear();
        cfg.raw_post_body = Some(copy_bytes.clone());
    } else if h.postfields_ptr != 0 && h.postfieldsize >= 0 {
        let bytes = unsafe {
            std::slice::from_raw_parts(h.postfields_ptr as *const u8, h.postfieldsize as usize)
        }
        .to_vec();
        cfg.data_parts.clear();
        cfg.raw_post_body = Some(bytes);
    }
    if cfg.userpwd.is_none()
        && let Some(u) = &h.username
    {
        cfg.userpwd = Some(format!("{u}:{}", h.password.as_deref().unwrap_or("")));
    }
    if let Some(p_raw) = &h.proxy_url {
        let mut pc = parse_proxy_url(p_raw, h.proxy_kind.clone()).map_err(|e| e.code)?;
        if let Some(existing) = &cfg.proxy {
            pc.tunnel |= existing.tunnel;
            pc.auth_preference = existing.auth_preference;
            pc.headers = existing.headers.clone();
            pc.tls = existing.tls.clone();
            pc.suppress_connect_headers = existing.suppress_connect_headers;
        }
        if h.headeropt == 0 && pc.headers.is_empty() && !cfg.headers.is_empty() {
            pc.headers = cfg.headers.clone();
        }
        if let Some(port) = h.proxy_port {
            pc.port = port;
        }
        if let Some(u) = &h.proxy_user {
            pc.username = Some(u.clone());
            pc.password = h.proxy_pass.clone();
        }
        cfg.proxy = Some(pc);
    } else if h.headeropt == 0
        && let Some(pc) = cfg.proxy.as_mut()
        && pc.headers.is_empty()
        && !cfg.headers.is_empty()
    {
        pc.headers = cfg.headers.clone();
    }
    match h.post_mode {
        Some(true) if cfg.method.is_none() => cfg.method = Some("POST".to_string()),
        Some(false) if cfg.method.is_none() => cfg.method = Some("GET".to_string()),
        _ => {}
    }
    let norm_url = crate::util::normalize_url_with_default_scheme(
        &h.url,
        cfg.proto_default.as_deref(),
        cfg.unix_socket.is_some() || cfg.abstract_unix_socket.is_some(),
    );
    let url_scheme = Url::parse(&norm_url)
        .ok()
        .map(|u| u.scheme().to_ascii_lowercase())
        .or_else(|| cfg.proto_default.as_ref().map(|s| s.to_ascii_lowercase()))
        .unwrap_or_else(|| "http".to_string());
    let is_http_scheme = matches!(url_scheme.as_str(), "http" | "https" | "ipfs" | "ipns");
    let has_read_upload = h.upload_mode
        || (h.post_mode == Some(true)
            && h.postfields_ptr == 0
            && h.postfields_copy.is_none()
            && cfg.raw_post_body.is_none()
            && cfg.form_fields.is_empty());

    let mut upload_bytes = None;
    if has_read_upload
        && let Some(read_cb) = h.read_fn
        && !is_http_scheme
    {
        let mut collected = Vec::new();
        let mut tmp = vec![0u8; 16384];
        loop {
            if h.infilesize >= 0 && (collected.len() as isize) >= h.infilesize {
                break;
            }
            let max_chunk = if h.infilesize >= 0 {
                let rem = (h.infilesize as usize).saturating_sub(collected.len());
                tmp.len().min(rem)
            } else {
                tmp.len()
            };
            let n = unsafe {
                read_cb(
                    tmp.as_mut_ptr() as *mut c_char,
                    1,
                    max_chunk,
                    h.read_data as *mut c_void,
                )
            };
            if n == 0x1000_0000 || n == usize::MAX {
                return Err(CurlCode::AbortedByCallback);
            }
            if n == 0 || n == 0x1000_0001 {
                break;
            }
            collected.extend_from_slice(&tmp[..n.min(max_chunk)]);
        }
        upload_bytes = Some(collected);
    } else if h.upload_mode && !cfg.data_parts.is_empty() {
        let joined = cfg
            .data_parts
            .iter()
            .map(|d| d.value.as_str())
            .collect::<Vec<_>>()
            .join("");
        upload_bytes = Some(joined.into_bytes());
    }
    cfg.targets = vec![UrlTarget {
        url: h.url.clone(),
        output: None,
        remote_name: false,
        upload_file: None,
        globoff: false,
    }];
    Ok((cfg, upload_bytes))
}

struct EasyRunInput {
    easy_ptr: usize,
    url: String,
    cfg: OperationConfig,
    upload_bytes: Option<Vec<u8>>,
    upload_callback_len: Option<Option<u64>>,
    pool: HttpConnPool,
    share_ptr: usize,
    connect_only: c_long,
    verbose: bool,
    noprogress: bool,
    stderr_ptr: usize,
    header_fn: WriteFn,
    header_data: usize,
    write_fn: WriteFn,
    write_data: usize,
    progress_fn: ProgressFn,
    xferinfo_fn: XferInfoFn,
    xferinfo_data: usize,
    debug_fn: DebugFn,
    debug_data: usize,
    hstsread_fn: usize,
    hstsread_data: usize,
    hstswrite_fn: usize,
    hstswrite_data: usize,
}

type EasyRunOutcome = Result<
    (
        TransferStats,
        Vec<u8>,
        String,
        Vec<crate::types::HeaderItem>,
        bool,
        Option<Arc<ActiveConn>>,
        CookieJar,
        HstsCache,
    ),
    crate::error::RcurlError,
>;

fn invoke_debug(
    debug_fn: DebugFn,
    debug_data: usize,
    easy_ptr: usize,
    stderr_ptr: usize,
    verbose: bool,
    kind: c_int,
    msg: &[u8],
) {
    if !verbose {
        return;
    }
    if let Some(df) = debug_fn {
        unsafe {
            df(
                easy_ptr as *mut c_void,
                kind,
                msg.as_ptr() as *mut c_char,
                msg.len(),
                debug_data as *mut c_void,
            );
        }
    } else if stderr_ptr != 0 {
        unsafe {
            rcurl_fwrite_stderr(stderr_ptr as *mut c_void, msg.as_ptr() as *const c_char, msg.len());
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_ffi_progress(
    noprogress: bool,
    progress_fn: ProgressFn,
    xferinfo_fn: XferInfoFn,
    xferinfo_data: usize,
    dltotal: i64,
    dlnow: i64,
    ultotal: i64,
    ulnow: i64,
) -> crate::error::Result<()> {
    if noprogress {
        return Ok(());
    }
    const CURL_PROGRESSFUNC_CONTINUE: c_int = 0x1000_0001;
    if let Some(xf) = xferinfo_fn {
        let rc = unsafe { xf(xferinfo_data as *mut c_void, dltotal, dlnow, ultotal, ulnow) };
        if rc != 0 && rc != CURL_PROGRESSFUNC_CONTINUE {
            return Err(crate::error::RcurlError::from_code(CurlCode::AbortedByCallback));
        }
    } else if let Some(pf) = progress_fn {
        let rc = unsafe {
            pf(
                xferinfo_data as *mut c_void,
                dltotal as f64,
                dlnow as f64,
                ultotal as f64,
                ulnow as f64,
            )
        };
        if rc != 0 && rc != CURL_PROGRESSFUNC_CONTINUE {
            return Err(crate::error::RcurlError::from_code(CurlCode::AbortedByCallback));
        }
    }
    Ok(())
}

fn build_easy_run_input(h: &mut CurlEasy) -> Result<EasyRunInput, CurlCode> {
    let (mut cfg, upload_bytes) = prepare_operation_from_easy(h)?;
    let easy_ptr = h as *mut CurlEasy as usize;
    let callbacks = Arc::new(FfiTransferCallbacks {
        easy_ptr,
        resolver_start_fn: h.resolver_start_fn,
        resolver_start_data: h.resolver_start_data,
        opensocket_fn: h.opensocket_fn,
        opensocket_data: h.opensocket_data,
        closesocket_fn: h.closesocket_fn,
        closesocket_data: h.closesocket_data,
        sockopt_fn: h.sockopt_fn,
        sockopt_data: h.sockopt_data,
        prereq_fn: h.prereq_fn,
        prereq_data: h.prereq_data,
        read_fn: h.read_fn,
        read_data: h.read_data,
        infilesize: h.infilesize,
        read_remaining: Mutex::new((h.infilesize >= 0).then_some(h.infilesize as u64)),
        seek_fn: h.seek_fn,
        seek_data: h.seek_data,
        trailer_fn: h.trailer_fn,
        trailer_data: h.trailer_data,
        ssh_hostkey_fn: h.ssh_hostkey_fn,
        ssh_hostkey_data: h.ssh_hostkey_data,
        ssh_key_fn: h.ssh_key_fn,
        ssh_key_data: h.ssh_key_data,
        wildcard_match: h.wildcard_match,
        chunk_bgn_fn: h.chunk_bgn_fn,
        chunk_end_fn: h.chunk_end_fn,
        chunk_data: h.chunk_data,
        fnmatch_fn: h.fnmatch_fn,
        fnmatch_data: h.fnmatch_data,
        interleave_fn: h.interleave_fn,
        interleave_data: h.interleave_data,
        push_fn: h.multi_push_fn,
        push_data: h.multi_push_data,
        push_done_msgs: h.multi_push_msgs.clone(),
        multi_wake_wr: h.multi_wake_wr.unwrap_or(-1),
    });
    cfg.callbacks = Some(callbacks);
    let has_http_read_cb = upload_bytes.is_none()
        && h.read_fn.is_some()
        && (h.upload_mode
            || (h.post_mode == Some(true)
                && h.postfields_ptr == 0
                && h.postfields_copy.is_none()
                && cfg.raw_post_body.is_none()
                && cfg.form_fields.is_empty()));
    let upload_callback_len = has_http_read_cb
        .then_some((h.infilesize >= 0).then_some(h.infilesize as u64));

    let pool = if h.share_ptr != 0 {
        let sh = unsafe { &*(h.share_ptr as *const CurlShare) };
        if sh.is_shared(5) {
            sh.pool.clone()
        } else {
            h.conn_pool.clone()
        }
    } else {
        h.conn_pool.clone()
    };
    Ok(EasyRunInput {
        easy_ptr,
        url: h.url.clone(),
        cfg,
        upload_bytes,
        upload_callback_len,
        pool,
        share_ptr: h.share_ptr,
        connect_only: h.connect_only,
        verbose: h.verbose,
        noprogress: h.noprogress,
        stderr_ptr: h.stderr_ptr,
        header_fn: h.header_fn,
        header_data: h.header_data,
        write_fn: h.write_fn,
        write_data: h.write_data,
        progress_fn: h.progress_fn,
        xferinfo_fn: h.xferinfo_fn,
        xferinfo_data: h.xferinfo_data,
        debug_fn: h.debug_fn,
        debug_data: h.debug_data,
        hstsread_fn: h.hstsread_fn,
        hstsread_data: h.hstsread_data,
        hstswrite_fn: h.hstswrite_fn,
        hstswrite_data: h.hstswrite_data,
    })
}

fn invoke_hstsread(
    easy_ptr: usize,
    hstsread_fn: usize,
    hstsread_data: usize,
    hsts: &mut HstsCache,
) -> crate::error::Result<()> {
    if hstsread_fn == 0 {
        return Ok(());
    }
    let cb: unsafe extern "C" fn(*mut c_void, *mut CurlHstsEntryC, *mut c_void) -> c_int =
        unsafe { std::mem::transmute(hstsread_fn) };
    loop {
        let mut name_buf = [0 as c_char; 256];
        let mut entry = CurlHstsEntryC {
            name: name_buf.as_mut_ptr(),
            namelen: name_buf.len() - 1,
            bitfield: 0,
            expire: [0; 18],
        };
        let rc = unsafe { cb(easy_ptr as *mut c_void, &mut entry, hstsread_data as *mut c_void) };
        match rc {
            0 => {
                if !entry.name.is_null() {
                    let raw_name = unsafe { CStr::from_ptr(entry.name) }
                        .to_string_lossy()
                        .trim_start_matches('.')
                        .to_ascii_lowercase();
                    if !raw_name.is_empty() {
                        let exp_str = unsafe { CStr::from_ptr(entry.expire.as_ptr()) }
                            .to_string_lossy()
                            .trim()
                            .to_string();
                        let expires = if exp_str.is_empty() || exp_str.eq_ignore_ascii_case("unlimited") {
                            None
                        } else {
                            parse_compact_timestamp(&exp_str)
                        };
                        hsts.upsert_entry(HstsEntry {
                            host: raw_name,
                            include_subdomains: (entry.bitfield & 1) != 0,
                            expires,
                        });
                    }
                }
            }
            1 => break,
            _ => return Err(crate::error::RcurlError::from_code(CurlCode::AbortedByCallback)),
        }
    }
    Ok(())
}

fn invoke_hstswrite(
    easy_ptr: usize,
    hstswrite_fn: usize,
    hstswrite_data: usize,
    hsts: &HstsCache,
) -> crate::error::Result<()> {
    if hstswrite_fn == 0 {
        return Ok(());
    }
    let cb: unsafe extern "C" fn(
        *mut c_void,
        *mut CurlHstsEntryC,
        *mut CurlIndexC,
        *mut c_void,
    ) -> c_int = unsafe { std::mem::transmute(hstswrite_fn) };
    let entries = hsts.entries();
    let total = entries.len();
    for (idx, e) in entries.iter().enumerate() {
        let cname = CString::new(e.host.as_str()).unwrap_or_default();
        let mut expire = [0 as c_char; 18];
        if let Some(ts) = e.expires {
            let formatted = format_compact_timestamp(ts);
            let b = formatted.as_bytes();
            let copy_len = b.len().min(17);
            for (dst, &src) in expire[..copy_len].iter_mut().zip(&b[..copy_len]) {
                *dst = src as c_char;
            }
        }
        let mut ce = CurlHstsEntryC {
            name: cname.as_ptr() as *mut c_char,
            namelen: e.host.len(),
            bitfield: if e.include_subdomains { 1 } else { 0 },
            expire,
        };
        let mut ci = CurlIndexC { index: idx, total };
        let rc = unsafe {
            cb(
                easy_ptr as *mut c_void,
                &mut ce,
                &mut ci,
                hstswrite_data as *mut c_void,
            )
        };
        if rc == 1 {
            break;
        }
        if rc != 0 {
            return Err(crate::error::RcurlError::from_code(CurlCode::AbortedByCallback));
        }
    }
    Ok(())
}

async fn perform_easy_async(inp: EasyRunInput) -> EasyRunOutcome {
    let trace_mode = if inp.verbose && inp.debug_fn.is_none() && inp.stderr_ptr == 0 {
        TraceMode::Verbose
    } else {
        TraceMode::None
    };
    let tracer = Tracer::new(trace_mode, None, None, false, false, !inp.verbose, false)
        .map_err(|e| crate::error::RcurlError::new(CurlCode::FailedInit, e.to_string()))?;
    let mut progress = ProgressReporter::new(ProgressMode::None, true, false, tracer.clone());

    let rewritten_url = rewrite_ipfs_url(&inp.url, &inp.cfg).unwrap_or_else(|_| inp.url.clone());
    let normalized_url = crate::util::normalize_url_with_default_scheme(
        &rewritten_url,
        inp.cfg.proto_default.as_deref(),
        inp.cfg.unix_socket.is_some() || inp.cfg.abstract_unix_socket.is_some(),
    );
    let scheme = Url::parse(&normalized_url)
        .ok()
        .map(|u| u.scheme().to_ascii_lowercase())
        .or_else(|| inp.cfg.proto_default.as_ref().map(|s| s.to_ascii_lowercase()))
        .unwrap_or_else(|| "http".to_string());
    let make_url = || {
        Url::parse(&normalized_url)
            .map_err(|e| crate::error::RcurlError::new(CurlCode::UrlMalformat, e.to_string()))
    };
    let mut stats = TransferStats {
        input_url: inp.url.clone(),
        proto_default: inp.cfg.proto_default.clone(),
        ..TransferStats::default()
    };

    let mut cookies = CookieJar::default();
    let mut hsts = HstsCache::default();
    invoke_hstswrite(inp.easy_ptr, inp.hstswrite_fn, inp.hstswrite_data, &hsts)?;
    if inp.share_ptr != 0 {
        let sh = unsafe { &*(inp.share_ptr as *const CurlShare) };
        if sh.is_shared(2) {
            sh.lock_data(2);
            if let Ok(g) = sh.cookies.lock() {
                cookies = g.clone();
            }
            sh.unlock_data(2);
        }
        if sh.is_shared(7) {
            sh.lock_data(7);
            if let Ok(g) = sh.hsts.lock() {
                hsts = g.clone();
            }
            sh.unlock_data(7);
        }
    }
    if cookies.is_empty() && !inp.cfg.cookies.is_empty() {
        let _ = cookies.load_cookie_inputs(&inp.cfg.cookies, false);
    }
    invoke_hstsread(inp.easy_ptr, inp.hstsread_fn, inp.hstsread_data, &mut hsts)?;
    let mut altsvc = AltSvcCache::default();

    if inp.connect_only == 2 {
        let url = make_url()?;
        let (ws, _status, hdrs, raw_hdrs) =
            connect_websocket(&url, &inp.cfg, &cookies, &tracer, &mut stats).await?;
        let active = Arc::new(ActiveConn::Ws(Arc::new(tokio::sync::Mutex::new(WsConnState {
            stream: ws,
            fd: None,
            meta: Box::new(CurlWsFrame {
                age: 0,
                flags: 0,
                offset: 0,
                bytesleft: 0,
                len: 0,
            }),
            pending_buf: Vec::new(),
            pending_pos: 0,
            pending_flags: 0,
            pending_out_flags: 0,
            pending_out_expected: 0,
            pending_out_buf: Vec::new(),
        }))));
        return Ok((stats, Vec::new(), raw_hdrs, hdrs, false, Some(active), cookies, hsts));
    }

    if inp.connect_only == 1 {
        let url = make_url()?;
        let conn = connect_for_url(&url, &inp.cfg, Vec::new(), false, &tracer, 0, 0).await?;
        stats.effective_url = url.to_string();
        stats.scheme = url.scheme().to_ascii_uppercase();
        stats.remote_ip = Some(conn.remote_ip);
        stats.remote_port = Some(conn.remote_port);
        stats.local_ip = Some(conn.local_ip);
        stats.local_port = Some(conn.local_port);
        stats.proxy_used = conn.proxy_used;
        stats.http_connect = conn.http_connect_code;
        stats.time_namelookup = conn.time_namelookup;
        stats.time_connect = conn.time_connect;
        stats.time_appconnect = conn.time_appconnect;
        stats.num_connects = 1;
        if let Ok(g) = conn.tls_capture.lock() {
            stats.ssl_verify_result = g.verify_result;
            stats.certs = g.certs.clone();
        }
        let active = Arc::new(ActiveConn::Raw {
            stream: Arc::new(tokio::sync::Mutex::new(conn.stream)),
            fd: conn.raw_fd,
        });
        return Ok((
            stats,
            Vec::new(),
            String::new(),
            Vec::new(),
            true,
            Some(active),
            cookies,
            hsts,
        ));
    }

    struct FfiHttpSink {
        easy_ptr: usize,
        header_fn: WriteFn,
        header_data: usize,
        write_fn: WriteFn,
        write_data: usize,
        head_only: bool,
        include_headers: bool,
        noprogress: bool,
        progress_fn: ProgressFn,
        xferinfo_fn: XferInfoFn,
        xferinfo_data: usize,
        debug_fn: DebugFn,
        debug_data: usize,
        stderr_ptr: usize,
        verbose: bool,
        dlnow: i64,
        pause: Arc<PauseState>,
        deferred_offset: usize,
    }
    impl ResponseSink for FfiHttpSink {
        fn on_hop_headers(&mut self, raw_hop_headers: &str) -> crate::error::Result<()> {
            invoke_debug(
                self.debug_fn,
                self.debug_data,
                self.easy_ptr,
                self.stderr_ptr,
                self.verbose,
                1,
                raw_hop_headers.as_bytes(),
            );
            if let Some(hdr_cb) = self.header_fn {
                for line in raw_hop_headers.split_inclusive('\n') {
                    let b = line.as_bytes();
                    let written = unsafe {
                        hdr_cb(
                            b.as_ptr() as *mut c_char,
                            1,
                            b.len(),
                            self.header_data as *mut c_void,
                        )
                    };
                    if written != b.len() {
                        return Err(crate::error::RcurlError::from_code(CurlCode::WriteError));
                    }
                }
            }
            Ok(())
        }
        fn on_final_headers(
            &mut self,
            _status_code: u16,
            all_raw_headers: &str,
            _final_headers: &[crate::types::HeaderItem],
            _effective_url: &str,
            _stats: &TransferStats,
        ) -> crate::error::Result<()> {
            if self.write_fn.is_none() && self.include_headers {
                io::stdout()
                    .write_all(all_raw_headers.as_bytes())
                    .map_err(|e| {
                        crate::error::RcurlError::new(
                            CurlCode::WriteError,
                            format!("stdout write failed: {e}"),
                        )
                    })?;
            }
            Ok(())
        }
        fn write_body(&mut self, chunk: &[u8], _no_buffer: bool) -> crate::error::Result<()> {
            if self.deferred_offset == 0 {
                self.dlnow += chunk.len() as i64;
                check_ffi_progress(
                    self.noprogress,
                    self.progress_fn,
                    self.xferinfo_fn,
                    self.xferinfo_data,
                    0,
                    self.dlnow,
                    0,
                    0,
                )?;
                if self.head_only || chunk.is_empty() {
                    return Ok(());
                }
                invoke_debug(
                    self.debug_fn,
                    self.debug_data,
                    self.easy_ptr,
                    self.stderr_ptr,
                    self.verbose,
                    3,
                    chunk,
                );
            }
            if self.head_only || chunk.is_empty() {
                return Ok(());
            }
            if let Some(w_cb) = self.write_fn {
                let mut offset = self.deferred_offset;
                while offset < chunk.len() {
                    let end = (offset + CURL_MAX_WRITE_SIZE).min(chunk.len());
                    let piece = &chunk[offset..end];
                    let written = unsafe {
                        w_cb(
                            piece.as_ptr() as *mut c_char,
                            1,
                            piece.len(),
                            self.write_data as *mut c_void,
                        )
                    };
                    if written == 0x1000_0001 {
                        self.deferred_offset = offset;
                        self.pause.pause_recv(true);
                        return Err(crate::error::RcurlError::from_code(CurlCode::Again));
                    }
                    if written != piece.len() {
                        self.deferred_offset = 0;
                        return Err(crate::error::RcurlError::from_code(CurlCode::WriteError));
                    }
                    offset = end;
                }
                self.deferred_offset = 0;
            } else {
                io::stdout().write_all(chunk).map_err(|e| {
                    crate::error::RcurlError::new(
                        CurlCode::WriteError,
                        format!("stdout write failed: {e}"),
                    )
                })?;
                let _ = io::stdout().flush();
            }
            Ok(())
        }
    }

    let mut already_streamed = false;
    let out = match scheme.as_str() {
        "file" => {
            let url = make_url()?;
            let r = execute_file_transfer(&url, &inp.cfg, inp.upload_bytes.as_deref(), &mut stats)?;
            (stats, r.body, r.raw_headers, r.headers)
        }
        "ws" | "wss" => {
            let url = make_url()?;
            let r = execute_websocket(&url, &inp.cfg, &cookies, &tracer, &mut stats).await?;
            (stats, r.body, r.raw_headers, r.headers)
        }
        "ftp" | "ftps" => {
            let url = make_url()?;
            let r = execute_ftp(
                &url,
                &inp.cfg,
                inp.upload_bytes.as_deref(),
                &tracer,
                &mut progress,
                &mut stats,
            )
            .await?;
            (stats, r.body, r.raw_headers, r.headers)
        }
        "tftp" => {
            let url = make_url()?;
            let b = execute_tftp(
                &url,
                &inp.cfg,
                inp.upload_bytes.as_deref(),
                &tracer,
                &mut progress,
                &mut stats,
            )
            .await?;
            (stats, b, String::new(), Vec::new())
        }
        "dict" => {
            let url = make_url()?;
            let r = execute_dict(&url, &inp.cfg, &tracer, &mut stats).await?;
            (stats, r.body, r.raw_headers, r.headers)
        }
        "gopher" | "gophers" => {
            let url = make_url()?;
            let r = execute_gopher(&url, &inp.cfg, &tracer, &mut stats).await?;
            (stats, r.body, r.raw_headers, r.headers)
        }
        "telnet" => {
            let url = make_url()?;
            let r = execute_telnet(&url, &inp.cfg, inp.upload_bytes.as_deref(), &tracer, &mut stats)
                .await?;
            (stats, r.body, r.raw_headers, r.headers)
        }
        "rtsp" | "rtsps" => {
            let url = make_url()?;
            let r = execute_rtsp(&url, &inp.cfg, inp.upload_bytes.as_deref(), &tracer, &mut stats)
                .await?;
            (stats, r.body, r.raw_headers, r.headers)
        }
        "mqtt" | "mqtts" => {
            let url = make_url()?;
            let r = execute_mqtt(&url, &inp.cfg, inp.upload_bytes.as_deref(), &tracer, &mut stats)
                .await?;
            (stats, r.body, r.raw_headers, r.headers)
        }
        "smtp" | "smtps" => {
            let url = make_url()?;
            let r = execute_smtp(&url, &inp.cfg, inp.upload_bytes.as_deref(), &tracer, &mut stats)
                .await?;
            (stats, r.body, r.raw_headers, r.headers)
        }
        "imap" | "imaps" => {
            let url = make_url()?;
            let r = execute_imap(&url, &inp.cfg, inp.upload_bytes.as_deref(), &tracer, &mut stats)
                .await?;
            (stats, r.body, r.raw_headers, r.headers)
        }
        "pop3" | "pop3s" => {
            let url = make_url()?;
            let r = execute_pop3(&url, &inp.cfg, &tracer, &mut stats).await?;
            (stats, r.body, r.raw_headers, r.headers)
        }
        "sftp" => {
            let url = make_url()?;
            let r = execute_sftp(&url, &inp.cfg, inp.upload_bytes.as_deref(), &tracer, &mut stats)
                .await?;
            (stats, r.body, r.raw_headers, r.headers)
        }
        "scp" => {
            let url = make_url()?;
            let r = execute_scp(&url, &inp.cfg, inp.upload_bytes.as_deref(), &tracer, &mut stats)
                .await?;
            (stats, r.body, r.raw_headers, r.headers)
        }
        "ldap" | "ldaps" => {
            let url = make_url()?;
            let r = execute_ldap(&url, &inp.cfg, &tracer, &mut stats).await?;
            (stats, r.body, r.raw_headers, r.headers)
        }
        _ => {
            let upload_src = match inp.upload_bytes.as_deref() {
                Some(b) => UploadSource::Bytes(b),
                None => match inp.upload_callback_len {
                    Some(len) => UploadSource::Callback { len },
                    None => UploadSource::None,
                },
            };
            let mut ffi_sink = FfiHttpSink {
                easy_ptr: inp.easy_ptr,
                header_fn: inp.header_fn,
                header_data: inp.header_data,
                write_fn: inp.write_fn,
                write_data: inp.write_data,
                head_only: inp.cfg.head_only,
                include_headers: inp.cfg.include_headers,
                noprogress: inp.noprogress,
                progress_fn: inp.progress_fn,
                xferinfo_fn: inp.xferinfo_fn,
                xferinfo_data: inp.xferinfo_data,
                debug_fn: inp.debug_fn,
                debug_data: inp.debug_data,
                stderr_ptr: inp.stderr_ptr,
                verbose: inp.verbose,
                dlnow: 0,
                pause: inp.cfg.pause.clone(),
                deferred_offset: 0,
            };
            already_streamed = true;
            let o = execute_http_with_options(
                &rewritten_url,
                upload_src,
                Some(&mut ffi_sink),
                Some(&inp.pool),
                &inp.cfg,
                &mut cookies,
                &mut hsts,
                &mut altsvc,
                &tracer,
                &mut progress,
                0,
                0,
                0,
            )
            .await?;
            (o.stats, o.body, o.raw_headers, o.headers)
        }
    };

    invoke_hstswrite(inp.easy_ptr, inp.hstswrite_fn, inp.hstswrite_data, &hsts)?;
    if inp.share_ptr != 0 {
        let sh = unsafe { &*(inp.share_ptr as *const CurlShare) };
        if sh.is_shared(2) {
            sh.lock_data(2);
            if let Ok(mut g) = sh.cookies.lock() {
                *g = cookies.clone();
            }
            sh.unlock_data(2);
        }
        if sh.is_shared(7) {
            sh.lock_data(7);
            if let Ok(mut g) = sh.hsts.lock() {
                *g = hsts.clone();
            }
            sh.unlock_data(7);
        }
    }

    Ok((
        out.0,
        out.1,
        out.2,
        out.3,
        already_streamed,
        None,
        cookies,
        hsts,
    ))
}

unsafe fn finish_easy_perform(h: &mut CurlEasy, outcome: EasyRunOutcome) -> c_int {
    for sl in h.c_certinfo_arr.drain(..) {
        if !sl.is_null() {
            unsafe { curl_slist_free_all(sl) };
        }
    }
    h.c_certinfo.num_of_certs = 0;
    h.c_certinfo.certinfo = ptr::null_mut();

    match outcome {
        Ok((stats, body, raw_headers, resp_headers, already_streamed, active_conn, cookies, _hsts)) => {
            h.active_conn = active_conn;
            h.last_cookies = cookies;
            if !already_streamed {
                if let Some(hdr_cb) = h.header_fn {
                    for line in raw_headers.split_inclusive('\n') {
                        let b = line.as_bytes();
                        let written = unsafe {
                            hdr_cb(
                                b.as_ptr() as *mut c_char,
                                1,
                                b.len(),
                                h.header_data as *mut c_void,
                            )
                        };
                        if written != b.len() {
                            return CurlCode::WriteError.code();
                        }
                    }
                }
                if !h.config.head_only && h.connect_only == 0 {
                    if let Err(e) = check_ffi_progress(
                        h.noprogress,
                        h.progress_fn,
                        h.xferinfo_fn,
                        h.xferinfo_data,
                        stats.size_download as i64,
                        stats.size_download as i64,
                        stats.size_upload as i64,
                        stats.size_upload as i64,
                    ) {
                        return e.code.code();
                    }
                    let mut write_failed = false;
                    if let Some(w_cb) = h.write_fn {
                        for piece in body.chunks(CURL_MAX_WRITE_SIZE) {
                            let written = unsafe {
                                w_cb(
                                    piece.as_ptr() as *mut c_char,
                                    1,
                                    piece.len(),
                                    h.write_data as *mut c_void,
                                )
                            };
                            if written != piece.len() {
                                write_failed = true;
                                break;
                            }
                        }
                    } else if !body.is_empty() || h.config.include_headers {
                        if h.config.include_headers {
                            let _ = io::stdout().write_all(raw_headers.as_bytes());
                        }
                        if io::stdout().write_all(&body).is_err() {
                            write_failed = true;
                        }
                        let _ = io::stdout().flush();
                    }
                    if write_failed {
                        return CurlCode::WriteError.code();
                    }
                }
            } else if let Err(e) = check_ffi_progress(
                h.noprogress,
                h.progress_fn,
                h.xferinfo_fn,
                h.xferinfo_data,
                stats.size_download as i64,
                stats.size_download as i64,
                stats.size_upload as i64,
                stats.size_upload as i64,
            ) {
                return e.code.code();
            }

            if h.certinfo_enabled && !stats.certs.is_empty() {
                for ci in &stats.certs {
                    let mut sl: *mut CurlSlist = ptr::null_mut();
                    let subj = CString::new(format!("Subject:{}", ci.subject)).unwrap_or_default();
                    let iss = CString::new(format!("Issuer:{}", ci.issuer)).unwrap_or_default();
                    let cert = CString::new(format!("Cert:{}", ci.pem)).unwrap_or_default();
                    unsafe {
                        sl = curl_slist_append(sl, subj.as_ptr());
                        sl = curl_slist_append(sl, iss.as_ptr());
                        sl = curl_slist_append(sl, cert.as_ptr());
                    }
                    h.c_certinfo_arr.push(sl);
                }
                h.c_certinfo.num_of_certs = h.c_certinfo_arr.len() as c_int;
                h.c_certinfo.certinfo = h.c_certinfo_arr.as_mut_ptr();
            }

            h.c_eff_url = CString::new(stats.effective_url.clone()).unwrap_or_default();
            h.c_content_type = stats
                .content_type
                .as_deref()
                .and_then(|s| CString::new(s).ok())
                .unwrap_or_default();
            h.c_redirect_url = stats
                .redirect_url
                .as_deref()
                .and_then(|s| CString::new(s).ok())
                .unwrap_or_default();
            h.c_primary_ip = stats
                .remote_ip
                .as_deref()
                .and_then(|s| CString::new(s).ok())
                .unwrap_or_default();
            h.c_local_ip = stats
                .local_ip
                .as_deref()
                .and_then(|s| CString::new(s).ok())
                .unwrap_or_default();
            h.c_scheme = CString::new(stats.scheme.clone()).unwrap_or_default();
            h.c_method = CString::new(stats.method.clone()).unwrap_or_default();
            h.c_referer = stats
                .referer
                .as_deref()
                .and_then(|s| CString::new(s).ok())
                .unwrap_or_default();
            h.c_cainfo = h
                .config
                .tls
                .cacert
                .as_deref()
                .and_then(|p| p.to_str())
                .and_then(|s| CString::new(s).ok())
                .unwrap_or_default();
            h.c_capath = h
                .config
                .tls
                .capath
                .as_deref()
                .and_then(|p| p.to_str())
                .and_then(|s| CString::new(s).ok())
                .unwrap_or_default();
            h.c_ftp_entry_path = stats
                .ftp_entry_path
                .as_deref()
                .and_then(|s| CString::new(s).ok())
                .unwrap_or_default();
            h.c_rtsp_session_id = stats
                .rtsp_session_id
                .as_deref()
                .and_then(|s| CString::new(s).ok())
                .unwrap_or_default();
            let tls_used = matches!(
                stats.scheme.as_str(),
                "HTTPS" | "FTPS" | "IMAPS" | "POP3S" | "SMTPS" | "LDAPS" | "WSS" | "MQTTS" | "RTSPS" | "GOPHERS"
            ) || stats.time_appconnect > Duration::ZERO;
            if tls_used {
                h.c_tls_alpn = CString::new(stats.http_version.as_str()).unwrap_or_default();
                h.c_tls_internals.magic = 0x5254_4C53;
                h.c_tls_internals.tls_version_num = 0x0304;
                h.c_tls_internals.alpn = h.c_tls_alpn.as_ptr();
                h.c_tls_internals.cert_count = stats.certs.len() as c_int;
                h.c_tls_info.backend = 14;
                h.c_tls_info.internals = (&*h.c_tls_internals as *const RcurlTlsInternals) as *mut c_void;
            } else {
                h.c_tls_info.backend = 0;
                h.c_tls_info.internals = ptr::null_mut();
            }

            h.last_headers = resp_headers
                .into_iter()
                .map(|hi| (hi.name, hi.value))
                .collect();
            populate_cached_headers_for_easy(h, &raw_headers, &stats);
            h.last_stats = stats;
            CurlCode::Ok.code()
        }
        Err(e) => {
            h.active_conn = None;
            h.err_desc = CString::new(e.message.clone()).unwrap_or_default();
            if h.error_buf != 0 {
                let dest = h.error_buf as *mut c_char;
                let bytes = e.message.as_bytes();
                let copy_len = bytes.len().min(255);
                unsafe {
                    ptr::copy_nonoverlapping(bytes.as_ptr() as *const c_char, dest, copy_len);
                    *dest.add(copy_len) = 0;
                }
            }
            e.code.code()
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_easy_perform(curl: *mut c_void) -> c_int {
    if curl.is_null() {
        return CurlCode::BadFunctionArgument.code();
    }
    let h = unsafe { &mut *(curl as *mut CurlEasy) };
    let inp = match build_easy_run_input(h) {
        Ok(v) => v,
        Err(c) => return c.code(),
    };
    let outcome = run_ffi_future(perform_easy_async(inp));
    unsafe { finish_easy_perform(h, outcome) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn rcurl_easy_getinfo_ptr(
    curl: *mut c_void,
    info: c_int,
    out: *mut c_void,
) -> c_int {
    if curl.is_null() || out.is_null() {
        return CurlCode::BadFunctionArgument.code();
    }
    let h = unsafe { &*(curl as *const CurlEasy) };
    let st = &h.last_stats;
    let total_secs = st.time_total.as_secs_f64().max(0.000001);
    let speed_dl = st.size_download as f64 / total_secs;
    let speed_ul = st.size_upload as f64 / total_secs;
    let active_fd = h.active_conn.as_deref().and_then(ActiveConn::fd).unwrap_or(-1);

    unsafe {
        match info {
            // STRING
            0x100001 => *(out as *mut *const c_char) = h.c_eff_url.as_ptr(),
            0x100012 => {
                *(out as *mut *const c_char) = if h.c_content_type.is_empty() {
                    ptr::null()
                } else {
                    h.c_content_type.as_ptr()
                };
            }
            0x100015 => *(out as *mut *mut c_void) = h.private_ptr as *mut c_void,
            0x10001e => {
                *(out as *mut *const c_char) = if h.c_ftp_entry_path.is_empty() {
                    ptr::null()
                } else {
                    h.c_ftp_entry_path.as_ptr()
                };
            }
            0x10001f => {
                *(out as *mut *const c_char) = if h.c_redirect_url.is_empty() {
                    ptr::null()
                } else {
                    h.c_redirect_url.as_ptr()
                };
            }
            0x100020 => *(out as *mut *const c_char) = h.c_primary_ip.as_ptr(),
            0x100024 => {
                *(out as *mut *const c_char) = if h.c_rtsp_session_id.is_empty() {
                    ptr::null()
                } else {
                    h.c_rtsp_session_id.as_ptr()
                };
            }
            0x100029 => *(out as *mut *const c_char) = h.c_local_ip.as_ptr(),
            0x100031 => *(out as *mut *const c_char) = h.c_scheme.as_ptr(),
            0x10003a => *(out as *mut *const c_char) = h.c_method.as_ptr(),
            0x10003c => *(out as *mut *const c_char) = h.c_referer.as_ptr(),
            0x10003d => {
                *(out as *mut *const c_char) = if h.c_cainfo.is_empty() {
                    ptr::null()
                } else {
                    h.c_cainfo.as_ptr()
                };
            }
            0x10003e => {
                *(out as *mut *const c_char) = if h.c_capath.is_empty() {
                    ptr::null()
                } else {
                    h.c_capath.as_ptr()
                };
            }
            // LONG
            0x200002 => *(out as *mut c_long) = st.http_code as c_long,
            0x20000b => *(out as *mut c_long) = st.size_header as c_long,
            0x20000c => *(out as *mut c_long) = st.size_request as c_long,
            0x20000d => *(out as *mut c_long) = st.ssl_verify_result as c_long,
            0x20000e => *(out as *mut c_long) = st.filetime.unwrap_or(-1) as c_long,
            0x200014 => *(out as *mut c_long) = st.num_redirects as c_long,
            0x200016 => *(out as *mut c_long) = st.http_connect as c_long,
            0x200017 => *(out as *mut c_long) = st.httpauth_avail as c_long,
            0x200018 => *(out as *mut c_long) = st.proxyauth_avail as c_long,
            0x200019 => *(out as *mut c_long) = st.os_errno as c_long,
            0x20001a => *(out as *mut c_long) = st.num_connects as c_long,
            0x20001d => *(out as *mut c_long) = active_fd as c_long,
            0x200023 => *(out as *mut c_long) = c_long::from(st.condition_unmet),
            0x200025 => *(out as *mut c_long) = st.rtsp_client_cseq as c_long,
            0x200026 => *(out as *mut c_long) = st.rtsp_server_cseq as c_long,
            0x200027 => *(out as *mut c_long) = st.rtsp_cseq_recv as c_long,
            0x200028 => *(out as *mut c_long) = st.remote_port.unwrap_or(0) as c_long,
            0x20002a => *(out as *mut c_long) = st.local_port.unwrap_or(0) as c_long,
            0x20002e => {
                *(out as *mut c_long) = match st.http_version.as_str() {
                    "1" => 1,
                    "1.1" => 2,
                    "2" => 3,
                    "3" => 30,
                    _ => 0,
                };
            }
            0x20002f => *(out as *mut c_long) = st.proxy_ssl_verify_result as c_long,
            0x20003b => *(out as *mut c_long) = st.proxy_error as c_long,
            0x200042 => *(out as *mut c_long) = c_long::from(st.proxy_used),
            0x200045 => *(out as *mut c_long) = st.httpauth_used as c_long,
            0x200046 => *(out as *mut c_long) = st.proxyauth_used as c_long,
            // DOUBLE
            0x300003 => *(out as *mut c_double) = st.time_total.as_secs_f64(),
            0x300004 => *(out as *mut c_double) = st.time_namelookup.as_secs_f64(),
            0x300005 => *(out as *mut c_double) = st.time_connect.as_secs_f64(),
            0x300006 => *(out as *mut c_double) = st.time_pretransfer.as_secs_f64(),
            0x300007 => *(out as *mut c_double) = st.size_upload as c_double,
            0x300008 => *(out as *mut c_double) = st.size_download as c_double,
            0x300009 => *(out as *mut c_double) = speed_dl,
            0x30000a => *(out as *mut c_double) = speed_ul,
            0x30000f => *(out as *mut c_double) = st.content_length_download.unwrap_or(-1) as c_double,
            0x300010 => *(out as *mut c_double) = st.content_length_upload.unwrap_or(-1) as c_double,
            0x300011 => *(out as *mut c_double) = st.time_starttransfer.as_secs_f64(),
            0x300013 => *(out as *mut c_double) = st.time_redirect.as_secs_f64(),
            0x300021 => *(out as *mut c_double) = st.time_appconnect.as_secs_f64(),
            // SLIST / PTR
            0x40001b => *(out as *mut *mut CurlSlist) = ptr::null_mut(),
            0x40001c => {
                let mut list: *mut CurlSlist = ptr::null_mut();
                for line in h.last_cookies.to_netscape_lines() {
                    if let Ok(cs) = CString::new(line) {
                        list = curl_slist_append(list, cs.as_ptr());
                    }
                }
                *(out as *mut *mut CurlSlist) = list;
            }
            0x400022 => {
                *(out as *mut *const CurlCertInfo) = &*h.c_certinfo as *const CurlCertInfo;
            }
            0x40002b | 0x40002d => {
                *(out as *mut *const CurlTlsSessionInfo) =
                    &*h.c_tls_info as *const CurlTlsSessionInfo;
            }
            // SOCKET
            0x50002c => *(out as *mut c_int) = active_fd,
            // OFF_T
            0x600007 => *(out as *mut i64) = st.size_upload as i64,
            0x600008 => *(out as *mut i64) = st.size_download as i64,
            0x600009 => *(out as *mut i64) = speed_dl as i64,
            0x60000a => *(out as *mut i64) = speed_ul as i64,
            0x60000e => *(out as *mut i64) = st.filetime.unwrap_or(-1),
            0x60000f => *(out as *mut i64) = st.content_length_download.unwrap_or(-1),
            0x600010 => *(out as *mut i64) = st.content_length_upload.unwrap_or(-1),
            0x600032 => *(out as *mut i64) = st.time_total.as_micros() as i64,
            0x600033 => *(out as *mut i64) = st.time_namelookup.as_micros() as i64,
            0x600034 => *(out as *mut i64) = st.time_connect.as_micros() as i64,
            0x600035 => *(out as *mut i64) = st.time_pretransfer.as_micros() as i64,
            0x600036 => *(out as *mut i64) = st.time_starttransfer.as_micros() as i64,
            0x600037 => *(out as *mut i64) = st.time_redirect.as_micros() as i64,
            0x600038 => *(out as *mut i64) = st.time_appconnect.as_micros() as i64,
            0x600039 => *(out as *mut i64) = st.retry_after.unwrap_or(0),
            0x60003f => *(out as *mut i64) = st.xfer_id as i64,
            0x600040 => *(out as *mut i64) = st.conn_id as i64,
            0x600041 => *(out as *mut i64) = st.time_queue.as_micros() as i64,
            0x600043 => *(out as *mut i64) = st.time_posttransfer.as_micros() as i64,
            0x600044 => *(out as *mut i64) = st.tls_earlydata_sent,
            0x600047 => *(out as *mut i64) = st.size_delivered as i64,
            _ => {
                // Zero-fill unknown pointer types gracefully
                let masked = (info as u32) & 0xf00000;
                match masked {
                    0x100000 | 0x400000 => *(out as *mut *mut c_void) = ptr::null_mut(),
                    0x200000 => *(out as *mut c_long) = 0,
                    0x300000 => *(out as *mut c_double) = 0.0,
                    0x500000 => *(out as *mut c_int) = -1,
                    0x600000 => *(out as *mut i64) = 0,
                    _ => {}
                }
            }
        }
    }
    CurlCode::Ok.code()
}

// ---------------------------------------------------------------------------
// Header Inspection API
// ---------------------------------------------------------------------------

fn split_header_stanzas(raw: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = raw.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"\r\n\r\n") {
            let chunk = raw[start..i].trim();
            if !chunk.is_empty() {
                out.push(chunk);
            }
            i += 4;
            start = i;
        } else if bytes[i..].starts_with(b"\n\n") {
            let chunk = raw[start..i].trim();
            if !chunk.is_empty() {
                out.push(chunk);
            }
            i += 2;
            start = i;
        } else {
            i += 1;
        }
    }
    let tail = raw[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn populate_cached_headers_for_easy(
    h: &mut CurlEasy,
    raw_headers: &str,
    stats: &TransferStats,
) {
    h.cached_headers.clear();
    let mut raw_items: Vec<(usize, c_uint, String, String)> = Vec::new();
    let stanzas = split_header_stanzas(raw_headers);
    if !stanzas.is_empty() {
        let mut req_idx = 0usize;
        let expected_hops = &stats.response_header_sets;
        let mut remaining_stanzas = stanzas.len();
        for stanza in stanzas {
            remaining_stanzas -= 1;
            let mut lines = stanza.lines();
            let first = lines.next().unwrap_or("");
            let code = first
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(0);
            let is_1xx = (100..200).contains(&code) && code != 101;
            let is_connect = !is_1xx
                && remaining_stanzas >= expected_hops.len().saturating_sub(req_idx)
                && (first.to_ascii_lowercase().contains("connection established")
                    || (code == 200
                        && expected_hops
                            .get(req_idx)
                            .is_some_and(|(sline, _)| {
                                !sline.starts_with(first.split_whitespace().next().unwrap_or(""))
                                    || expected_hops.len().saturating_sub(req_idx) <= remaining_stanzas
                            })));

            let base_origin: c_uint = if is_1xx {
                1 << 3 // CURLH_1XX
            } else if is_connect {
                1 << 2 // CURLH_CONNECT
            } else {
                1 << 0 // CURLH_HEADER
            };

            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    let name = k.trim();
                    let val = v.trim();
                    if name.is_empty() {
                        continue;
                    }
                    let origin = if base_origin == (1 << 0) && name.starts_with(':') {
                        1 << 4 // CURLH_PSEUDO
                    } else {
                        base_origin
                    };
                    raw_items.push((req_idx, origin, name.to_string(), val.to_string()));
                }
            }
            if !is_1xx && !is_connect {
                req_idx += 1;
            }
        }
        h.num_header_requests = req_idx.max(1);
    } else if !h.last_headers.is_empty() {
        h.num_header_requests = 1;
        for (k, v) in &h.last_headers {
            let origin = if k.starts_with(':') { 1 << 4 } else { 1 << 0 };
            raw_items.push((0, origin, k.clone(), v.clone()));
        }
    } else {
        h.num_header_requests = 0;
    }

    let mut counts: HashMap<(usize, c_uint, String), usize> = HashMap::new();
    for (req, orig, k, _) in &raw_items {
        *counts
            .entry((*req, *orig, k.to_ascii_lowercase()))
            .or_default() += 1;
    }
    let mut seen: HashMap<(usize, c_uint, String), usize> = HashMap::new();
    for (req, orig, k, v) in raw_items {
        let key = (req, orig, k.to_ascii_lowercase());
        let idx = *seen.get(&key).unwrap_or(&0);
        seen.insert(key.clone(), idx + 1);
        let amount = *counts.get(&key).unwrap_or(&1);
        let cn = CString::new(k).unwrap_or_default();
        let cv = CString::new(v).unwrap_or_default();
        let np = cn.as_ptr() as *mut c_char;
        let vp = cv.as_ptr() as *mut c_char;
        h.cached_headers.push(Box::new(CachedHeaderC {
            name: cn,
            value: cv,
            request_idx: req,
            node: CurlHeader {
                name: np,
                value: vp,
                amount,
                index: idx,
                origin: orig,
                anchor: ptr::null_mut(),
            },
        }));
    }
}

fn resolve_header_request(h: &CurlEasy, request: c_int) -> Result<usize, c_int> {
    if h.cached_headers.is_empty() || h.num_header_requests == 0 {
        return Err(3); // CURLHE_NOHEADERS
    }
    if request == -1 {
        Ok(h.num_header_requests - 1)
    } else if request < -1 || (request as usize) >= h.num_header_requests {
        Err(4) // CURLHE_NOREQUEST
    } else {
        Ok(request as usize)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_easy_header(
    curl: *mut c_void,
    name: *const c_char,
    index: usize,
    origin: c_uint,
    request: c_int,
    hout: *mut *mut CurlHeader,
) -> c_int {
    if curl.is_null() || name.is_null() || hout.is_null() {
        return 6; // CURLHE_BAD_ARGUMENT
    }
    let h = unsafe { &mut *(curl as *mut CurlEasy) };
    let req_idx = match resolve_header_request(h, request) {
        Ok(r) => r,
        Err(rc) => {
            unsafe { *hout = ptr::null_mut() };
            return rc;
        }
    };
    let target = unsafe { CStr::from_ptr(name) }.to_string_lossy();
    let mut matched: Vec<*mut CurlHeader> = Vec::new();
    for ch in &mut h.cached_headers {
        if ch.request_idx == req_idx
            && (origin & ch.node.origin) != 0
            && ch.name.to_string_lossy().eq_ignore_ascii_case(&target)
        {
            matched.push(&mut ch.node as *mut CurlHeader);
        }
    }
    if matched.is_empty() {
        unsafe { *hout = ptr::null_mut() };
        return 2; // CURLHE_MISSING
    }
    if index >= matched.len() {
        unsafe { *hout = ptr::null_mut() };
        return 1; // CURLHE_BADINDEX
    }
    let total = matched.len();
    for (i, ptr_node) in matched.iter().enumerate() {
        unsafe {
            (**ptr_node).amount = total;
            (**ptr_node).index = i;
        }
    }
    unsafe { *hout = matched[index] };
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_easy_nextheader(
    curl: *mut c_void,
    origin: c_uint,
    request: c_int,
    prev: *mut CurlHeader,
) -> *mut CurlHeader {
    if curl.is_null() {
        return ptr::null_mut();
    }
    let h = unsafe { &mut *(curl as *mut CurlEasy) };
    let Ok(req_idx) = resolve_header_request(h, request) else {
        return ptr::null_mut();
    };
    let mut seen_prev = prev.is_null();
    for ch in &mut h.cached_headers {
        let p = &mut ch.node as *mut CurlHeader;
        if seen_prev {
            if ch.request_idx == req_idx && (origin & ch.node.origin) != 0 {
                return p;
            }
        } else if p == prev {
            seen_prev = true;
        }
    }
    ptr::null_mut()
}

// ---------------------------------------------------------------------------
// Options Metadata API
// ---------------------------------------------------------------------------

static EASY_OPTIONS: &[CurlEasyOption] = &[
    CurlEasyOption { name: c"WRITEDATA".as_ptr(), id: 10001, opt_type: 6, flags: 0 },
    CurlEasyOption { name: c"URL".as_ptr(), id: 10002, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"PROXY".as_ptr(), id: 10004, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"USERPWD".as_ptr(), id: 10005, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"PROXYUSERPWD".as_ptr(), id: 10006, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"RANGE".as_ptr(), id: 10007, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"READDATA".as_ptr(), id: 10009, opt_type: 6, flags: 0 },
    CurlEasyOption { name: c"ERRORBUFFER".as_ptr(), id: 10010, opt_type: 3, flags: 0 },
    CurlEasyOption { name: c"WRITEFUNCTION".as_ptr(), id: 20011, opt_type: 8, flags: 0 },
    CurlEasyOption { name: c"READFUNCTION".as_ptr(), id: 20012, opt_type: 8, flags: 0 },
    CurlEasyOption { name: c"TIMEOUT".as_ptr(), id: 13, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"INFILESIZE".as_ptr(), id: 14, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"INFILESIZE_LARGE".as_ptr(), id: 30115, opt_type: 2, flags: 0 },
    CurlEasyOption { name: c"POSTFIELDS".as_ptr(), id: 10015, opt_type: 3, flags: 0 },
    CurlEasyOption { name: c"REFERER".as_ptr(), id: 10016, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"FTPPORT".as_ptr(), id: 10017, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"USERAGENT".as_ptr(), id: 10018, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"LOW_SPEED_LIMIT".as_ptr(), id: 19, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"LOW_SPEED_TIME".as_ptr(), id: 20, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"RESUME_FROM".as_ptr(), id: 21, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"RESUME_FROM_LARGE".as_ptr(), id: 30116, opt_type: 2, flags: 0 },
    CurlEasyOption { name: c"COOKIE".as_ptr(), id: 10022, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"HTTPHEADER".as_ptr(), id: 10023, opt_type: 5, flags: 0 },
    CurlEasyOption { name: c"HTTPPOST".as_ptr(), id: 10024, opt_type: 3, flags: 0 },
    CurlEasyOption { name: c"SSLCERT".as_ptr(), id: 10025, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"KEYPASSWD".as_ptr(), id: 10026, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"CRLF".as_ptr(), id: 27, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"QUOTE".as_ptr(), id: 10028, opt_type: 5, flags: 0 },
    CurlEasyOption { name: c"HEADERDATA".as_ptr(), id: 10029, opt_type: 6, flags: 0 },
    CurlEasyOption { name: c"COOKIEFILE".as_ptr(), id: 10031, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"SSLVERSION".as_ptr(), id: 32, opt_type: 1, flags: 0 },
    CurlEasyOption { name: c"TIMECONDITION".as_ptr(), id: 33, opt_type: 1, flags: 0 },
    CurlEasyOption { name: c"TIMEVALUE".as_ptr(), id: 34, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"TIMEVALUE_LARGE".as_ptr(), id: 30270, opt_type: 2, flags: 0 },
    CurlEasyOption { name: c"CUSTOMREQUEST".as_ptr(), id: 10036, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"STDERR".as_ptr(), id: 10037, opt_type: 3, flags: 0 },
    CurlEasyOption { name: c"POSTQUOTE".as_ptr(), id: 10039, opt_type: 5, flags: 0 },
    CurlEasyOption { name: c"VERBOSE".as_ptr(), id: 41, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"HEADER".as_ptr(), id: 42, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"NOPROGRESS".as_ptr(), id: 43, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"NOBODY".as_ptr(), id: 44, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"FAILONERROR".as_ptr(), id: 45, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"UPLOAD".as_ptr(), id: 46, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"POST".as_ptr(), id: 47, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"DIRLISTONLY".as_ptr(), id: 48, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"APPEND".as_ptr(), id: 50, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"NETRC".as_ptr(), id: 51, opt_type: 1, flags: 0 },
    CurlEasyOption { name: c"FOLLOWLOCATION".as_ptr(), id: 52, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"TRANSFERTEXT".as_ptr(), id: 53, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"PUT".as_ptr(), id: 54, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"PROGRESSFUNCTION".as_ptr(), id: 20056, opt_type: 8, flags: 0 },
    CurlEasyOption { name: c"XFERINFODATA".as_ptr(), id: 10057, opt_type: 6, flags: 0 },
    CurlEasyOption { name: c"PROGRESSDATA".as_ptr(), id: 10057, opt_type: 6, flags: 1 },
    CurlEasyOption { name: c"AUTOREFERER".as_ptr(), id: 58, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"PROXYPORT".as_ptr(), id: 59, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"POSTFIELDSIZE".as_ptr(), id: 60, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"POSTFIELDSIZE_LARGE".as_ptr(), id: 30120, opt_type: 2, flags: 0 },
    CurlEasyOption { name: c"HTTPPROXYTUNNEL".as_ptr(), id: 61, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"INTERFACE".as_ptr(), id: 10062, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"KRBLEVEL".as_ptr(), id: 10063, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"SSL_VERIFYPEER".as_ptr(), id: 64, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"CAINFO".as_ptr(), id: 10065, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"MAXREDIRS".as_ptr(), id: 68, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"FILETIME".as_ptr(), id: 69, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"TELNETOPTIONS".as_ptr(), id: 10070, opt_type: 5, flags: 0 },
    CurlEasyOption { name: c"MAXCONNECTS".as_ptr(), id: 71, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"FRESH_CONNECT".as_ptr(), id: 74, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"FORBID_REUSE".as_ptr(), id: 75, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"CONNECTTIMEOUT".as_ptr(), id: 78, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"HEADERFUNCTION".as_ptr(), id: 20079, opt_type: 8, flags: 0 },
    CurlEasyOption { name: c"HTTPGET".as_ptr(), id: 80, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"SSL_VERIFYHOST".as_ptr(), id: 81, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"COOKIEJAR".as_ptr(), id: 10082, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"SSL_CIPHER_LIST".as_ptr(), id: 10083, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"HTTP_VERSION".as_ptr(), id: 84, opt_type: 1, flags: 0 },
    CurlEasyOption { name: c"FTP_USE_EPSV".as_ptr(), id: 85, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"SSLCERTTYPE".as_ptr(), id: 10086, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"SSLKEY".as_ptr(), id: 10087, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"SSLKEYTYPE".as_ptr(), id: 10088, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"DNS_USE_GLOBAL_CACHE".as_ptr(), id: 91, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"DNS_CACHE_TIMEOUT".as_ptr(), id: 92, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"PREQUOTE".as_ptr(), id: 10093, opt_type: 5, flags: 0 },
    CurlEasyOption { name: c"DEBUGFUNCTION".as_ptr(), id: 20094, opt_type: 8, flags: 0 },
    CurlEasyOption { name: c"DEBUGDATA".as_ptr(), id: 10095, opt_type: 6, flags: 0 },
    CurlEasyOption { name: c"COOKIESESSION".as_ptr(), id: 96, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"CAPATH".as_ptr(), id: 10097, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"BUFFERSIZE".as_ptr(), id: 98, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"NOSIGNAL".as_ptr(), id: 99, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"SHARE".as_ptr(), id: 10100, opt_type: 3, flags: 0 },
    CurlEasyOption { name: c"PROXYTYPE".as_ptr(), id: 101, opt_type: 1, flags: 0 },
    CurlEasyOption { name: c"ACCEPT_ENCODING".as_ptr(), id: 10102, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"PRIVATE".as_ptr(), id: 10103, opt_type: 3, flags: 0 },
    CurlEasyOption { name: c"HTTP200ALIASES".as_ptr(), id: 10104, opt_type: 5, flags: 0 },
    CurlEasyOption { name: c"UNRESTRICTED_AUTH".as_ptr(), id: 105, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"FTP_USE_EPRT".as_ptr(), id: 106, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"HTTPAUTH".as_ptr(), id: 107, opt_type: 1, flags: 0 },
    CurlEasyOption { name: c"FTP_CREATE_MISSING_DIRS".as_ptr(), id: 110, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"PROXYAUTH".as_ptr(), id: 111, opt_type: 1, flags: 0 },
    CurlEasyOption { name: c"SERVER_RESPONSE_TIMEOUT".as_ptr(), id: 112, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"IPRESOLVE".as_ptr(), id: 113, opt_type: 1, flags: 0 },
    CurlEasyOption { name: c"MAXFILESIZE".as_ptr(), id: 114, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"MAXFILESIZE_LARGE".as_ptr(), id: 30117, opt_type: 2, flags: 0 },
    CurlEasyOption { name: c"NETRC_FILE".as_ptr(), id: 10118, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"USE_SSL".as_ptr(), id: 119, opt_type: 1, flags: 0 },
    CurlEasyOption { name: c"TCP_NODELAY".as_ptr(), id: 121, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"FTPSSLAUTH".as_ptr(), id: 129, opt_type: 1, flags: 0 },
    CurlEasyOption { name: c"COOKIELIST".as_ptr(), id: 10135, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"IGNORE_CONTENT_LENGTH".as_ptr(), id: 136, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"FTP_SKIP_PASV_IP".as_ptr(), id: 137, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"FTP_FILEMETHOD".as_ptr(), id: 138, opt_type: 1, flags: 0 },
    CurlEasyOption { name: c"LOCALPORT".as_ptr(), id: 139, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"LOCALPORTRANGE".as_ptr(), id: 140, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"CONNECT_ONLY".as_ptr(), id: 141, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"MAX_SEND_SPEED_LARGE".as_ptr(), id: 30145, opt_type: 2, flags: 0 },
    CurlEasyOption { name: c"MAX_RECV_SPEED_LARGE".as_ptr(), id: 30146, opt_type: 2, flags: 0 },
    CurlEasyOption { name: c"SOCKOPTFUNCTION".as_ptr(), id: 20148, opt_type: 8, flags: 0 },
    CurlEasyOption { name: c"SOCKOPTDATA".as_ptr(), id: 10149, opt_type: 6, flags: 0 },
    CurlEasyOption { name: c"SSL_SESSIONID_CACHE".as_ptr(), id: 150, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"SSH_AUTH_TYPES".as_ptr(), id: 151, opt_type: 1, flags: 0 },
    CurlEasyOption { name: c"SSH_PUBLIC_KEYFILE".as_ptr(), id: 10152, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"SSH_PRIVATE_KEYFILE".as_ptr(), id: 10153, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"FTP_SSL_CCC".as_ptr(), id: 154, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"TIMEOUT_MS".as_ptr(), id: 155, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"CONNECTTIMEOUT_MS".as_ptr(), id: 156, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"HTTP_TRANSFER_DECODING".as_ptr(), id: 157, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"HTTP_CONTENT_DECODING".as_ptr(), id: 158, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"NEW_FILE_PERMS".as_ptr(), id: 159, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"NEW_DIRECTORY_PERMS".as_ptr(), id: 160, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"POSTREDIR".as_ptr(), id: 161, opt_type: 1, flags: 0 },
    CurlEasyOption { name: c"SSH_HOST_PUBLIC_KEY_MD5".as_ptr(), id: 10162, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"OPENSOCKETFUNCTION".as_ptr(), id: 20163, opt_type: 8, flags: 0 },
    CurlEasyOption { name: c"OPENSOCKETDATA".as_ptr(), id: 10164, opt_type: 6, flags: 0 },
    CurlEasyOption { name: c"COPYPOSTFIELDS".as_ptr(), id: 10165, opt_type: 3, flags: 0 },
    CurlEasyOption { name: c"SEEKFUNCTION".as_ptr(), id: 20167, opt_type: 8, flags: 0 },
    CurlEasyOption { name: c"SEEKDATA".as_ptr(), id: 10168, opt_type: 6, flags: 0 },
    CurlEasyOption { name: c"CRLFILE".as_ptr(), id: 10169, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"ISSUERCERT".as_ptr(), id: 10170, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"CERTINFO".as_ptr(), id: 172, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"USERNAME".as_ptr(), id: 10173, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"PASSWORD".as_ptr(), id: 10174, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"PROXYUSERNAME".as_ptr(), id: 10175, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"PROXYPASSWORD".as_ptr(), id: 10176, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"NOPROXY".as_ptr(), id: 10177, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"TFTP_BLKSIZE".as_ptr(), id: 178, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"SOCKS5_GSSAPI_SERVICE".as_ptr(), id: 10179, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"SOCKS5_GSSAPI_NEC".as_ptr(), id: 180, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"PROTOCOLS".as_ptr(), id: 181, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"REDIR_PROTOCOLS".as_ptr(), id: 182, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"SSH_KNOWNHOSTS".as_ptr(), id: 10183, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"MAIL_FROM".as_ptr(), id: 10186, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"MAIL_RCPT".as_ptr(), id: 10187, opt_type: 5, flags: 0 },
    CurlEasyOption { name: c"FTP_USE_PRET".as_ptr(), id: 188, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"RTSP_REQUEST".as_ptr(), id: 189, opt_type: 1, flags: 0 },
    CurlEasyOption { name: c"RTSP_SESSION_ID".as_ptr(), id: 10190, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"RTSP_STREAM_URI".as_ptr(), id: 10191, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"RTSP_TRANSPORT".as_ptr(), id: 10192, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"RTSP_CLIENT_CSEQ".as_ptr(), id: 193, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"RTSP_SERVER_CSEQ".as_ptr(), id: 194, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"RESOLVE".as_ptr(), id: 10203, opt_type: 5, flags: 0 },
    CurlEasyOption { name: c"CLOSESOCKETFUNCTION".as_ptr(), id: 20208, opt_type: 8, flags: 0 },
    CurlEasyOption { name: c"CLOSESOCKETDATA".as_ptr(), id: 10209, opt_type: 6, flags: 0 },
    CurlEasyOption { name: c"GSSAPI_DELEGATION".as_ptr(), id: 210, opt_type: 1, flags: 0 },
    CurlEasyOption { name: c"DNS_SERVERS".as_ptr(), id: 10211, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"TCP_KEEPALIVE".as_ptr(), id: 213, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"TCP_KEEPIDLE".as_ptr(), id: 214, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"TCP_KEEPINTVL".as_ptr(), id: 215, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"SSL_OPTIONS".as_ptr(), id: 216, opt_type: 1, flags: 0 },
    CurlEasyOption { name: c"MAIL_AUTH".as_ptr(), id: 10217, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"SASL_IR".as_ptr(), id: 218, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"XFERINFOFUNCTION".as_ptr(), id: 20219, opt_type: 8, flags: 0 },
    CurlEasyOption { name: c"XOAUTH2_BEARER".as_ptr(), id: 10220, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"DNS_INTERFACE".as_ptr(), id: 10221, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"DNS_LOCAL_IP4".as_ptr(), id: 10222, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"DNS_LOCAL_IP6".as_ptr(), id: 10223, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"LOGIN_OPTIONS".as_ptr(), id: 10224, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"SSL_ENABLE_ALPN".as_ptr(), id: 226, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"EXPECT_100_TIMEOUT_MS".as_ptr(), id: 227, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"PROXYHEADER".as_ptr(), id: 10228, opt_type: 5, flags: 0 },
    CurlEasyOption { name: c"HEADEROPT".as_ptr(), id: 229, opt_type: 1, flags: 0 },
    CurlEasyOption { name: c"PINNEDPUBLICKEY".as_ptr(), id: 10230, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"UNIX_SOCKET_PATH".as_ptr(), id: 10231, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"SSL_VERIFYSTATUS".as_ptr(), id: 232, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"PATH_AS_IS".as_ptr(), id: 234, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"PROXY_SERVICE_NAME".as_ptr(), id: 10235, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"SERVICE_NAME".as_ptr(), id: 10236, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"DEFAULT_PROTOCOL".as_ptr(), id: 10238, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"TFTP_NO_OPTIONS".as_ptr(), id: 242, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"CONNECT_TO".as_ptr(), id: 10243, opt_type: 5, flags: 0 },
    CurlEasyOption { name: c"TCP_FASTOPEN".as_ptr(), id: 244, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"KEEP_SENDING_ON_ERROR".as_ptr(), id: 245, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"PROXY_SSL_VERIFYPEER".as_ptr(), id: 248, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"PROXY_SSL_VERIFYHOST".as_ptr(), id: 249, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"PROXY_SSLVERSION".as_ptr(), id: 250, opt_type: 1, flags: 0 },
    CurlEasyOption { name: c"PROXY_SSL_OPTIONS".as_ptr(), id: 261, opt_type: 1, flags: 0 },
    CurlEasyOption { name: c"PRE_PROXY".as_ptr(), id: 10262, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"PROXY_PINNEDPUBLICKEY".as_ptr(), id: 10263, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"ABSTRACT_UNIX_SOCKET".as_ptr(), id: 10264, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"SUPPRESS_CONNECT_HEADERS".as_ptr(), id: 265, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"REQUEST_TARGET".as_ptr(), id: 10266, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"SOCKS5_AUTH".as_ptr(), id: 267, opt_type: 1, flags: 0 },
    CurlEasyOption { name: c"SSH_COMPRESSION".as_ptr(), id: 268, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"MIMEPOST".as_ptr(), id: 10269, opt_type: 3, flags: 0 },
    CurlEasyOption { name: c"HAPPY_EYEBALLS_TIMEOUT_MS".as_ptr(), id: 271, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"HAPROXYPROTOCOL".as_ptr(), id: 274, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"DNS_SHUFFLE_ADDRESSES".as_ptr(), id: 275, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"DISALLOW_USERNAME_IN_URL".as_ptr(), id: 278, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"DOH_URL".as_ptr(), id: 10279, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"UPLOAD_BUFFERSIZE".as_ptr(), id: 280, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"CURLU".as_ptr(), id: 10282, opt_type: 3, flags: 0 },
    CurlEasyOption { name: c"TRAILERFUNCTION".as_ptr(), id: 20283, opt_type: 8, flags: 0 },
    CurlEasyOption { name: c"TRAILERDATA".as_ptr(), id: 10284, opt_type: 6, flags: 0 },
    CurlEasyOption { name: c"HTTP09_ALLOWED".as_ptr(), id: 285, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"ALTSVC_CTRL".as_ptr(), id: 286, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"ALTSVC".as_ptr(), id: 10287, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"MAXAGE_CONN".as_ptr(), id: 288, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"SASL_AUTHZID".as_ptr(), id: 10289, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"MAIL_RCPT_ALLOWFAILS".as_ptr(), id: 290, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"SSLCERT_BLOB".as_ptr(), id: 40291, opt_type: 7, flags: 0 },
    CurlEasyOption { name: c"SSLKEY_BLOB".as_ptr(), id: 40292, opt_type: 7, flags: 0 },
    CurlEasyOption { name: c"PROXY_SSLCERT_BLOB".as_ptr(), id: 40293, opt_type: 7, flags: 0 },
    CurlEasyOption { name: c"PROXY_SSLKEY_BLOB".as_ptr(), id: 40294, opt_type: 7, flags: 0 },
    CurlEasyOption { name: c"ISSUERCERT_BLOB".as_ptr(), id: 40295, opt_type: 7, flags: 0 },
    CurlEasyOption { name: c"PROXY_ISSUERCERT".as_ptr(), id: 10296, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"PROXY_ISSUERCERT_BLOB".as_ptr(), id: 40297, opt_type: 7, flags: 0 },
    CurlEasyOption { name: c"SSL_EC_CURVES".as_ptr(), id: 10298, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"HSTS_CTRL".as_ptr(), id: 299, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"HSTS".as_ptr(), id: 10300, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"HSTSREADFUNCTION".as_ptr(), id: 20301, opt_type: 8, flags: 0 },
    CurlEasyOption { name: c"HSTSREADDATA".as_ptr(), id: 10302, opt_type: 6, flags: 0 },
    CurlEasyOption { name: c"HSTSWRITEFUNCTION".as_ptr(), id: 20303, opt_type: 8, flags: 0 },
    CurlEasyOption { name: c"HSTSWRITEDATA".as_ptr(), id: 10304, opt_type: 6, flags: 0 },
    CurlEasyOption { name: c"AWS_SIGV4".as_ptr(), id: 10305, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"DOH_SSL_VERIFYPEER".as_ptr(), id: 306, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"DOH_SSL_VERIFYHOST".as_ptr(), id: 307, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"DOH_SSL_VERIFYSTATUS".as_ptr(), id: 308, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"CAINFO_BLOB".as_ptr(), id: 40309, opt_type: 7, flags: 0 },
    CurlEasyOption { name: c"PROXY_CAINFO_BLOB".as_ptr(), id: 40310, opt_type: 7, flags: 0 },
    CurlEasyOption { name: c"PREREQFUNCTION".as_ptr(), id: 20312, opt_type: 8, flags: 0 },
    CurlEasyOption { name: c"PREREQDATA".as_ptr(), id: 10313, opt_type: 6, flags: 0 },
    CurlEasyOption { name: c"MAXLIFETIME_CONN".as_ptr(), id: 314, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"MIME_OPTIONS".as_ptr(), id: 315, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"SSH_HOSTKEYFUNCTION".as_ptr(), id: 20316, opt_type: 8, flags: 0 },
    CurlEasyOption { name: c"SSH_HOSTKEYDATA".as_ptr(), id: 10317, opt_type: 6, flags: 0 },
    CurlEasyOption { name: c"PROTOCOLS_STR".as_ptr(), id: 10318, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"REDIR_PROTOCOLS_STR".as_ptr(), id: 10319, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"WS_OPTIONS".as_ptr(), id: 320, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"CA_CACHE_TIMEOUT".as_ptr(), id: 321, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"QUICK_EXIT".as_ptr(), id: 322, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"HAPROXY_CLIENT_IP".as_ptr(), id: 10323, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"SERVER_RESPONSE_TIMEOUT_MS".as_ptr(), id: 324, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"ECH".as_ptr(), id: 10325, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"TCP_KEEPCNT".as_ptr(), id: 326, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"UPLOAD_FLAGS".as_ptr(), id: 327, opt_type: 0, flags: 0 },
    CurlEasyOption { name: c"SSL_SIGNATURE_ALGORITHMS".as_ptr(), id: 10328, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"HTTPSIG_ALGORITHM".as_ptr(), id: 329, opt_type: 1, flags: 0 },
    CurlEasyOption { name: c"HTTPSIG_KEY".as_ptr(), id: 10330, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"HTTPSIG_KEYID".as_ptr(), id: 10331, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"HTTPSIG_HEADERS".as_ptr(), id: 10332, opt_type: 4, flags: 0 },
    CurlEasyOption { name: c"HTTP_PRIO".as_ptr(), id: 333, opt_type: 0, flags: 0 },
];

unsafe impl Sync for CurlEasyOption {}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_easy_option_by_name(name: *const c_char) -> *const CurlEasyOption {
    let Some(target) = (unsafe { cstr_to_string(name) }) else {
        return ptr::null();
    };
    for opt in EASY_OPTIONS {
        if unsafe { CStr::from_ptr(opt.name) }
            .to_string_lossy()
            .eq_ignore_ascii_case(&target)
        {
            return opt as *const CurlEasyOption;
        }
    }
    ptr::null()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_easy_option_by_id(id: c_int) -> *const CurlEasyOption {
    for opt in EASY_OPTIONS {
        if opt.id == id {
            return opt as *const CurlEasyOption;
        }
    }
    ptr::null()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_easy_option_next(prev: *const CurlEasyOption) -> *const CurlEasyOption {
    if prev.is_null() {
        return EASY_OPTIONS.first().map(|o| o as *const CurlEasyOption).unwrap_or(ptr::null());
    }
    let idx = EASY_OPTIONS.iter().position(|o| std::ptr::eq(o, prev));
    match idx {
        Some(i) if i + 1 < EASY_OPTIONS.len() => &EASY_OPTIONS[i + 1] as *const CurlEasyOption,
        _ => ptr::null(),
    }
}

// ---------------------------------------------------------------------------
// Multi API (CURLM)
// ---------------------------------------------------------------------------

struct InFlightTask {
    easy_ptr: usize,
    handle: tokio::task::JoinHandle<EasyRunOutcome>,
}

struct CurlMulti {
    handles: Vec<*mut c_void>,
    in_flight: Vec<InFlightTask>,
    done_msgs: Vec<CurlMsg>,
    push_done_msgs: PushDoneQueue,
    sock_ptrs: HashMap<c_int, usize>,
    last_msg: Box<CurlMsg>,
    max_host_connections: usize,
    max_total_connections: usize,
    maxconnects: usize,
    max_concurrent_streams: usize,
    quick_exit: bool,
    notify_fn: Option<MultiNotifyFn>,
    notify_data: usize,
    notify_mask: u32,
    total_added: usize,
    socket_fn: usize,
    socket_data: usize,
    socket_announced: bool,
    timer_fn: usize,
    timer_data: usize,
    push_fn: usize,
    push_data: usize,
    wake_rd: c_int,
    wake_wr: c_int,
    total_sem: Option<Arc<Semaphore>>,
    total_sem_cap: usize,
    host_sems: HashMap<String, Arc<Semaphore>>,
    host_sem_cap: usize,
}

impl Drop for CurlMulti {
    fn drop(&mut self) {
        for task in self.in_flight.drain(..) {
            task.handle.abort();
        }
        if self.wake_rd >= 0 {
            unsafe { libc::close(self.wake_rd) };
            self.wake_rd = -1;
        }
        if self.wake_wr >= 0 {
            unsafe { libc::close(self.wake_wr) };
            self.wake_wr = -1;
        }
    }
}

fn create_nonblocking_wake_pipe() -> (c_int, c_int) {
    let mut fds = [-1 as c_int; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } == 0 {
        for &fd in &fds {
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            if flags >= 0 {
                unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
            }
            let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            if fd_flags >= 0 {
                unsafe { libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) };
            }
        }
        (fds[0], fds[1])
    } else {
        (-1, -1)
    }
}

fn wake_pipe_signal(wake_wr: c_int) {
    if wake_wr >= 0 {
        let byte = [1u8; 1];
        unsafe { libc::write(wake_wr, byte.as_ptr() as *const c_void, 1) };
    }
}

fn wake_pipe_drain(wake_rd: c_int) {
    if wake_rd >= 0 {
        let mut buf = [0u8; 64];
        while unsafe { libc::read(wake_rd, buf.as_mut_ptr() as *mut c_void, buf.len()) } > 0 {}
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_init() -> *mut c_void {
    let (wake_rd, wake_wr) = create_nonblocking_wake_pipe();
    Box::into_raw(Box::new(CurlMulti {
        handles: Vec::new(),
        in_flight: Vec::new(),
        done_msgs: Vec::new(),
        push_done_msgs: Arc::new(Mutex::new(Vec::new())),
        sock_ptrs: HashMap::new(),
        last_msg: Box::new(CurlMsg {
            msg: 0,
            easy_handle: ptr::null_mut(),
            data: CurlMsgData { result: 0 },
        }),
        max_host_connections: 0,
        max_total_connections: 0,
        maxconnects: 0,
        max_concurrent_streams: 100,
        quick_exit: false,
        notify_fn: None,
        notify_data: 0,
        notify_mask: 0,
        total_added: 0,
        socket_fn: 0,
        socket_data: 0,
        socket_announced: false,
        timer_fn: 0,
        timer_data: 0,
        push_fn: 0,
        push_data: 0,
        wake_rd,
        wake_wr,
        total_sem: None,
        total_sem_cap: 0,
        host_sems: HashMap::new(),
        host_sem_cap: 0,
    })) as *mut c_void
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_cleanup(m: *mut c_void) -> c_int {
    if !m.is_null() {
        let mut boxed = unsafe { Box::from_raw(m as *mut CurlMulti) };
        for h in boxed.handles.drain(..) {
            if !h.is_null() {
                let easy = unsafe { &mut *(h as *mut CurlEasy) };
                easy.multi_wake_wr = None;
                easy.multi_push_fn = 0;
                easy.multi_push_data = 0;
                easy.multi_push_msgs = None;
            }
        }
        drop(boxed);
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_add_handle(m: *mut c_void, curl: *mut c_void) -> c_int {
    if m.is_null() || curl.is_null() {
        return 1; // CURLM_BAD_HANDLE
    }
    let multi = unsafe { &mut *(m as *mut CurlMulti) };
    if !multi.handles.contains(&curl) {
        let easy = unsafe { &mut *(curl as *mut CurlEasy) };
        easy.multi_wake_wr = (multi.wake_wr >= 0).then_some(multi.wake_wr);
        easy.multi_push_fn = multi.push_fn;
        easy.multi_push_data = multi.push_data;
        easy.multi_push_msgs = Some(multi.push_done_msgs.clone());
        multi.handles.push(curl);
        multi.total_added += 1;
        if multi.timer_fn != 0 {
            let tcb: unsafe extern "C" fn(*mut c_void, c_long, *mut c_void) -> c_int =
                unsafe { std::mem::transmute(multi.timer_fn) };
            unsafe { tcb(m, 0, multi.timer_data as *mut c_void) };
        }
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_remove_handle(m: *mut c_void, curl: *mut c_void) -> c_int {
    if m.is_null() || curl.is_null() {
        return 1;
    }
    let multi = unsafe { &mut *(m as *mut CurlMulti) };
    multi.handles.retain(|&h| h != curl);
    let easy = unsafe { &mut *(curl as *mut CurlEasy) };
    easy.multi_wake_wr = None;
    easy.multi_push_fn = 0;
    easy.multi_push_data = 0;
    easy.multi_push_msgs = None;
    let target = curl as usize;
    let mut keep = Vec::with_capacity(multi.in_flight.len());
    for task in multi.in_flight.drain(..) {
        if task.easy_ptr == target {
            task.handle.abort();
        } else {
            keep.push(task);
        }
    }
    multi.in_flight = keep;
    multi.done_msgs.retain(|msg| msg.easy_handle != curl);
    0
}

fn multi_pending_handles(multi: &CurlMulti) -> Vec<*mut c_void> {
    multi
        .handles
        .iter()
        .copied()
        .filter(|&h| {
            let u = h as usize;
            !multi.in_flight.iter().any(|t| t.easy_ptr == u)
                && !multi.done_msgs.iter().any(|msg| msg.easy_handle == h)
        })
        .collect()
}

fn spawn_pending_multi_tasks(m: *mut c_void, multi: &mut CurlMulti) {
    let pending = multi_pending_handles(multi);
    if pending.is_empty() {
        return;
    }
    if multi.total_sem_cap != multi.max_total_connections {
        multi.total_sem_cap = multi.max_total_connections;
        multi.total_sem = (multi.max_total_connections > 0)
            .then(|| Arc::new(Semaphore::new(multi.max_total_connections)));
    }
    if multi.host_sem_cap != multi.max_host_connections {
        multi.host_sem_cap = multi.max_host_connections;
        multi.host_sems.clear();
    }

    for ptr_h in pending {
        let easy = unsafe { &mut *(ptr_h as *mut CurlEasy) };
        match build_easy_run_input(easy) {
            Err(c) => {
                multi.done_msgs.push(CurlMsg {
                    msg: 1,
                    easy_handle: ptr_h,
                    data: CurlMsgData { result: c.code() },
                });
                if let Some(nfn) = multi.notify_fn
                    && (multi.notify_mask & (1 << 1)) != 0
                {
                    unsafe { nfn(m, 1, ptr_h, multi.notify_data as *mut c_void) };
                }
            }
            Ok(inp) => {
                let h_sem = if multi.max_host_connections > 0 {
                    let norm = crate::util::normalize_url_with_default_scheme(
                        &inp.url,
                        inp.cfg.proto_default.as_deref(),
                        inp.cfg.unix_socket.is_some() || inp.cfg.abstract_unix_socket.is_some(),
                    );
                    let host = Url::parse(&norm)
                        .ok()
                        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
                        .unwrap_or_default();
                    Some(
                        multi
                            .host_sems
                            .entry(host)
                            .or_insert_with(|| Arc::new(Semaphore::new(multi.max_host_connections)))
                            .clone(),
                    )
                } else {
                    None
                };
                let t_sem = multi.total_sem.clone();
                let wake_wr = multi.wake_wr;
                let jh = runtime().spawn(async move {
                    let _tp = match t_sem {
                        Some(ref s) => s.acquire().await.ok(),
                        None => None,
                    };
                    let _hp = match h_sem {
                        Some(ref s) => s.acquire().await.ok(),
                        None => None,
                    };
                    let res = perform_easy_async(inp).await;
                    wake_pipe_signal(wake_wr);
                    res
                });
                multi.in_flight.push(InFlightTask {
                    easy_ptr: ptr_h as usize,
                    handle: jh,
                });
            }
        }
    }
}

fn drain_push_done_msgs(multi: &mut CurlMulti) {
    if let Ok(mut pg) = multi.push_done_msgs.lock() {
        for (ptr_u, res_code) in pg.drain(..) {
            multi.done_msgs.push(CurlMsg {
                msg: 1,
                easy_handle: ptr_u as *mut c_void,
                data: CurlMsgData { result: res_code },
            });
        }
    }
}

fn reap_multi_tasks(m: *mut c_void, multi: &mut CurlMulti, block_all: bool) {
    drain_push_done_msgs(multi);

    let mut remaining = Vec::with_capacity(multi.in_flight.len());
    let drained = std::mem::take(&mut multi.in_flight);
    for task in drained {
        if block_all || task.handle.is_finished() {
            let outcome = match run_ffi_future(task.handle) {
                Ok(o) => o,
                Err(e) => Err(crate::error::RcurlError::new(
                    CurlCode::AbortedByCallback,
                    format!("multi task join failed: {e}"),
                )),
            };
            let ptr_h = task.easy_ptr as *mut c_void;
            let easy = unsafe { &mut *(ptr_h as *mut CurlEasy) };
            let rc = unsafe { finish_easy_perform(easy, outcome) };
            multi.done_msgs.push(CurlMsg {
                msg: 1, // CURLMSG_DONE
                easy_handle: ptr_h,
                data: CurlMsgData { result: rc },
            });
            if let Some(nfn) = multi.notify_fn
                && (multi.notify_mask & (1 << 1)) != 0
            {
                unsafe { nfn(m, 1, ptr_h, multi.notify_data as *mut c_void) };
            }
        } else {
            remaining.push(task);
        }
    }
    multi.in_flight = remaining;

    drain_push_done_msgs(multi);
}

fn update_multi_socket_notifications(m: *mut c_void, multi: &mut CurlMulti) {
    if multi.wake_rd < 0 {
        return;
    }
    let sock_cb: Option<
        unsafe extern "C" fn(*mut c_void, c_int, c_int, *mut c_void, *mut c_void) -> c_int,
    > = if multi.socket_fn != 0 {
        Some(unsafe {
            std::mem::transmute::<
                usize,
                unsafe extern "C" fn(*mut c_void, c_int, c_int, *mut c_void, *mut c_void) -> c_int,
            >(multi.socket_fn)
        })
    } else {
        None
    };

    if !multi.in_flight.is_empty() {
        if !multi.socket_announced {
            multi.socket_announced = true;
            if let Some(cb) = sock_cb {
                let first_easy = multi
                    .in_flight
                    .first()
                    .map_or(ptr::null_mut(), |t| t.easy_ptr as *mut c_void);
                let sockp = multi
                    .sock_ptrs
                    .get(&multi.wake_rd)
                    .copied()
                    .unwrap_or(0) as *mut c_void;
                unsafe {
                    cb(
                        first_easy,
                        multi.wake_rd,
                        1, // CURL_POLL_IN
                        multi.socket_data as *mut c_void,
                        sockp,
                    );
                }
            }
        }
    } else {
        if multi.socket_announced {
            multi.socket_announced = false;
            if let Some(cb) = sock_cb {
                let sockp = multi
                    .sock_ptrs
                    .get(&multi.wake_rd)
                    .copied()
                    .unwrap_or(0) as *mut c_void;
                unsafe {
                    cb(
                        ptr::null_mut(),
                        multi.wake_rd,
                        4, // CURL_POLL_REMOVE
                        multi.socket_data as *mut c_void,
                        sockp,
                    );
                }
            }
        }
        if multi.timer_fn != 0 {
            let tcb: unsafe extern "C" fn(*mut c_void, c_long, *mut c_void) -> c_int =
                unsafe { std::mem::transmute(multi.timer_fn) };
            unsafe { tcb(m, -1, multi.timer_data as *mut c_void) };
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_perform(m: *mut c_void, running_handles: *mut c_int) -> c_int {
    if m.is_null() {
        return 1;
    }
    let multi = unsafe { &mut *(m as *mut CurlMulti) };
    wake_pipe_drain(multi.wake_rd);
    spawn_pending_multi_tasks(m, multi);
    reap_multi_tasks(m, multi, true);
    update_multi_socket_notifications(m, multi);
    if !running_handles.is_null() {
        unsafe { *running_handles = multi.in_flight.len() as c_int };
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_info_read(
    m: *mut c_void,
    msgs_in_queue: *mut c_int,
) -> *mut CurlMsg {
    if m.is_null() {
        return ptr::null_mut();
    }
    let multi = unsafe { &mut *(m as *mut CurlMulti) };
    drain_push_done_msgs(multi);
    if multi.done_msgs.is_empty() {
        if !msgs_in_queue.is_null() {
            unsafe { *msgs_in_queue = 0 };
        }
        return ptr::null_mut();
    }
    let item = multi.done_msgs.remove(0);
    if !msgs_in_queue.is_null() {
        unsafe { *msgs_in_queue = multi.done_msgs.len() as c_int };
    }
    *multi.last_msg = item;
    if let Some(nfn) = multi.notify_fn
        && (multi.notify_mask & 1) != 0
    {
        unsafe { nfn(m, 0, multi.last_msg.easy_handle, multi.notify_data as *mut c_void) };
    }
    &mut *multi.last_msg as *mut CurlMsg
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_fdset(
    m: *mut c_void,
    read_fd_set: *mut c_void,
    _write_fd_set: *mut c_void,
    _exc_fd_set: *mut c_void,
    max_fd: *mut c_int,
) -> c_int {
    if m.is_null() {
        if !max_fd.is_null() {
            unsafe { *max_fd = -1 };
        }
        return 1;
    }
    let multi = unsafe { &*(m as *const CurlMulti) };
    let has_active = !multi.in_flight.is_empty() || !multi_pending_handles(multi).is_empty();
    let mut max_val: c_int = -1;
    if has_active && multi.wake_rd >= 0 && (multi.wake_rd as usize) < libc::FD_SETSIZE {
        if !read_fd_set.is_null() {
            unsafe { libc::FD_SET(multi.wake_rd, read_fd_set as *mut libc::fd_set) };
        }
        max_val = multi.wake_rd;
    }
    if !max_fd.is_null() {
        unsafe { *max_fd = max_val };
    }
    0
}

fn poll_wait_fds(
    multi: &CurlMulti,
    extra_fds: *mut CurlWaitFd,
    extra_nfds: c_uint,
    timeout_ms: c_int,
    ret: *mut c_int,
    is_poll: bool,
) -> c_int {
    if !ret.is_null() {
        unsafe { *ret = 0 };
    }
    let extra_slice: &mut [CurlWaitFd] = if extra_nfds > 0 && !extra_fds.is_null() {
        unsafe { std::slice::from_raw_parts_mut(extra_fds, extra_nfds as usize) }
    } else {
        &mut []
    };
    let include_wake = multi.wake_rd >= 0 && (is_poll || !multi.in_flight.is_empty());
    if extra_slice.is_empty() && !include_wake {
        return 0;
    }
    let mut pfds: Vec<libc::pollfd> = extra_slice
        .iter()
        .map(|wf| {
            let mut ev = 0i16;
            if (wf.events & 1) != 0 {
                ev |= libc::POLLIN;
            }
            if (wf.events & 2) != 0 {
                ev |= libc::POLLPRI;
            }
            if (wf.events & 4) != 0 {
                ev |= libc::POLLOUT;
            }
            libc::pollfd {
                fd: wf.fd,
                events: ev,
                revents: 0,
            }
        })
        .collect();
    let wake_idx = if include_wake {
        let idx = pfds.len();
        pfds.push(libc::pollfd {
            fd: multi.wake_rd,
            events: libc::POLLIN,
            revents: 0,
        });
        Some(idx)
    } else {
        None
    };

    let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms) };
    if rc > 0 {
        let mut ready = 0i32;
        for (wf, pfd) in extra_slice.iter_mut().zip(pfds.iter()) {
            let mut rev = 0i16;
            if (pfd.revents & libc::POLLIN) != 0 {
                rev |= 1;
            }
            if (pfd.revents & libc::POLLPRI) != 0 {
                rev |= 2;
            }
            if (pfd.revents & libc::POLLOUT) != 0 {
                rev |= 4;
            }
            wf.revents = rev;
            if pfd.revents != 0 {
                ready += 1;
            }
        }
        if let Some(wi) = wake_idx
            && pfds[wi].revents != 0
        {
            wake_pipe_drain(multi.wake_rd);
            ready += 1;
        }
        if !ret.is_null() {
            unsafe { *ret = ready };
        }
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_wait(
    m: *mut c_void,
    extra_fds: *mut CurlWaitFd,
    extra_nfds: c_uint,
    timeout_ms: c_int,
    ret: *mut c_int,
) -> c_int {
    if m.is_null() {
        return 1;
    }
    let multi = unsafe { &*(m as *const CurlMulti) };
    poll_wait_fds(multi, extra_fds, extra_nfds, timeout_ms, ret, false)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_poll(
    m: *mut c_void,
    extra_fds: *mut CurlWaitFd,
    extra_nfds: c_uint,
    timeout_ms: c_int,
    ret: *mut c_int,
) -> c_int {
    if m.is_null() {
        return 1;
    }
    let multi = unsafe { &*(m as *const CurlMulti) };
    poll_wait_fds(multi, extra_fds, extra_nfds, timeout_ms, ret, true)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_wakeup(m: *mut c_void) -> c_int {
    if m.is_null() {
        return 1;
    }
    let multi = unsafe { &*(m as *const CurlMulti) };
    wake_pipe_signal(multi.wake_wr);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_strerror(error: c_int) -> *const c_char {
    if error == 0 {
        c"No error".as_ptr()
    } else {
        c"Multi error".as_ptr()
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_socket(
    m: *mut c_void,
    s: c_int,
    running_handles: *mut c_int,
) -> c_int {
    unsafe { curl_multi_socket_action(m, s, 0, running_handles) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_socket_action(
    m: *mut c_void,
    _s: c_int,
    _ev_bitmask: c_int,
    running_handles: *mut c_int,
) -> c_int {
    if m.is_null() {
        return 1;
    }
    let multi = unsafe { &mut *(m as *mut CurlMulti) };
    wake_pipe_drain(multi.wake_rd);
    spawn_pending_multi_tasks(m, multi);
    std::thread::yield_now();
    reap_multi_tasks(m, multi, false);
    update_multi_socket_notifications(m, multi);
    if !running_handles.is_null() {
        unsafe { *running_handles = multi.in_flight.len() as c_int };
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_socket_all(
    m: *mut c_void,
    running_handles: *mut c_int,
) -> c_int {
    unsafe { curl_multi_socket_action(m, -1, 0, running_handles) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_timeout(m: *mut c_void, timeout_ms: *mut c_long) -> c_int {
    if m.is_null() {
        return 1;
    }
    let multi = unsafe { &*(m as *const CurlMulti) };
    let val: c_long = if !multi_pending_handles(multi).is_empty() {
        0
    } else if !multi.in_flight.is_empty() {
        50
    } else {
        -1
    };
    if !timeout_ms.is_null() {
        unsafe { *timeout_ms = val };
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn rcurl_multi_setopt_long(m: *mut c_void, opt: c_int, val: c_long) -> c_int {
    if m.is_null() {
        return 1;
    }
    let multi = unsafe { &mut *(m as *mut CurlMulti) };
    match opt {
        6 => multi.maxconnects = val.max(0) as usize,
        7 => multi.max_host_connections = val.max(0) as usize,
        13 => multi.max_total_connections = val.max(0) as usize,
        16 => multi.max_concurrent_streams = val.max(0) as usize,
        21 => multi.quick_exit = val != 0,
        _ => {}
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn rcurl_multi_setopt_ptr(
    m: *mut c_void,
    opt: c_int,
    val: *const c_void,
) -> c_int {
    if m.is_null() {
        return 1;
    }
    let multi = unsafe { &mut *(m as *mut CurlMulti) };
    match opt {
        20001 => multi.socket_fn = val as usize,
        10002 => multi.socket_data = val as usize,
        20004 => multi.timer_fn = val as usize,
        10005 => multi.timer_data = val as usize,
        20014 => multi.push_fn = val as usize,
        10015 => multi.push_data = val as usize,
        20018 => {
            multi.notify_fn = if val.is_null() {
                None
            } else {
                Some(unsafe { std::mem::transmute::<*const c_void, MultiNotifyFn>(val) })
            };
        }
        10019 => multi.notify_data = val as usize,
        _ => {}
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn rcurl_multi_setopt_offt(_m: *mut c_void, _opt: c_int, _val: i64) -> c_int {
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_assign(
    m: *mut c_void,
    sockfd: c_int,
    sockp: *mut c_void,
) -> c_int {
    if m.is_null() {
        return 1;
    }
    let multi = unsafe { &mut *(m as *mut CurlMulti) };
    multi.sock_ptrs.insert(sockfd, sockp as usize);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_get_handles(m: *mut c_void) -> *mut *mut c_void {
    if m.is_null() {
        return ptr::null_mut();
    }
    let multi = unsafe { &*(m as *const CurlMulti) };
    let n = multi.handles.len();
    unsafe {
        let arr = libc::malloc((n + 1) * std::mem::size_of::<*mut c_void>()) as *mut *mut c_void;
        if arr.is_null() {
            return ptr::null_mut();
        }
        for (i, &h) in multi.handles.iter().enumerate() {
            *arr.add(i) = h;
        }
        *arr.add(n) = ptr::null_mut();
        arr
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_get_offt(
    m: *mut c_void,
    info: c_int,
    pvalue: *mut i64,
) -> c_int {
    if m.is_null() || pvalue.is_null() {
        return 1;
    }
    let multi = unsafe { &*(m as *const CurlMulti) };
    let val = match info {
        1 => multi.handles.len() as i64,
        2 => multi.in_flight.len() as i64,
        3 => multi_pending_handles(multi).len() as i64,
        4 => multi.done_msgs.len() as i64,
        5 => multi.total_added as i64,
        _ => multi.handles.len() as i64,
    };
    unsafe { *pvalue = val };
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_waitfds(
    m: *mut c_void,
    ufds: *mut CurlWaitFd,
    size: c_uint,
    fd_count: *mut c_uint,
) -> c_int {
    if m.is_null() {
        if !fd_count.is_null() {
            unsafe { *fd_count = 0 };
        }
        return 1;
    }
    let multi = unsafe { &*(m as *const CurlMulti) };
    let need = usize::from(
        multi.wake_rd >= 0 && (!multi.in_flight.is_empty() || !multi_pending_handles(multi).is_empty()),
    );
    if !fd_count.is_null() {
        unsafe { *fd_count = need as c_uint };
    }
    if need > 0 && size > 0 && !ufds.is_null() {
        unsafe {
            *ufds = CurlWaitFd {
                fd: multi.wake_rd,
                events: 1, // CURL_WAIT_POLLIN
                revents: 0,
            };
        }
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_notify_disable(m: *mut c_void, notification: c_uint) -> c_int {
    if m.is_null() || notification >= 32 {
        return 1;
    }
    let multi = unsafe { &mut *(m as *mut CurlMulti) };
    multi.notify_mask &= !(1u32 << notification);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_multi_notify_enable(m: *mut c_void, notification: c_uint) -> c_int {
    if m.is_null() || notification >= 32 {
        return 1;
    }
    let multi = unsafe { &mut *(m as *mut CurlMulti) };
    multi.notify_mask |= 1u32 << notification;
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_pushheader_bynum(h: *mut c_void, num: usize) -> *mut c_char {
    if h.is_null() {
        return ptr::null_mut();
    }
    let ph = unsafe { &*(h as *const CurlPushHeadersC) };
    ph.raw_lines
        .get(num)
        .map_or(ptr::null_mut(), |c| c.as_ptr() as *mut c_char)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_pushheader_byname(
    h: *mut c_void,
    name: *const c_char,
) -> *mut c_char {
    if h.is_null() || name.is_null() {
        return ptr::null_mut();
    }
    let ph = unsafe { &*(h as *const CurlPushHeadersC) };
    let key = unsafe { CStr::from_ptr(name) }.to_string_lossy();
    let Some((_, val)) = ph.pairs.iter().find(|(k, _)| k.eq_ignore_ascii_case(&key)) else {
        return ptr::null_mut();
    };
    let key_l = key.to_ascii_lowercase();
    if let Ok(mut g) = ph.val_cache.lock() {
        let entry = g
            .entry(key_l)
            .or_insert_with(|| CString::new(val.as_str()).unwrap_or_default());
        return entry.as_ptr() as *mut c_char;
    }
    ptr::null_mut()
}

// ---------------------------------------------------------------------------
// WebSockets C API
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_ws_recv(
    curl: *mut c_void,
    buffer: *mut c_void,
    buflen: usize,
    recv: *mut usize,
    metap: *mut *const CurlWsFrame,
) -> c_int {
    if !recv.is_null() {
        unsafe { *recv = 0 };
    }
    if !metap.is_null() {
        unsafe { *metap = ptr::null() };
    }
    if curl.is_null() || (buflen > 0 && buffer.is_null()) {
        return CurlCode::BadFunctionArgument.code();
    }
    let h = unsafe { &*(curl as *const CurlEasy) };
    let Some(ActiveConn::Ws(ws_arc)) = h.active_conn.as_deref() else {
        return CurlCode::UnsupportedProtocol.code();
    };
    let ws_arc = ws_arc.clone();
    let ws_options = h.ws_options;
    let out_slice = if buflen == 0 {
        &mut [][..]
    } else {
        unsafe { std::slice::from_raw_parts_mut(buffer as *mut u8, buflen) }
    };

    enum WsRecvRes {
        Ok(usize, usize),
        Close(usize),
        Err(CurlCode),
    }

    let outcome = run_ffi_future(async move {
        let mut ws = ws_arc.lock().await;
        if ws.pending_pos >= ws.pending_buf.len() {
            ws.pending_buf.clear();
            ws.pending_pos = 0;
            let next = ws.stream.next().await;
            match next {
                Some(Ok(Message::Text(t))) => {
                    ws.pending_buf = t.as_bytes().to_vec();
                    ws.pending_flags = 1 << 0;
                }
                Some(Ok(Message::Binary(b))) => {
                    ws.pending_buf = b.to_vec();
                    ws.pending_flags = 1 << 1;
                }
                Some(Ok(Message::Ping(p))) => {
                    ws.pending_buf = p.to_vec();
                    ws.pending_flags = 1 << 4;
                    if (ws_options & 2) == 0 {
                        let _ = ws.stream.send(Message::Pong(p)).await;
                    }
                }
                Some(Ok(Message::Pong(p))) => {
                    ws.pending_buf = p.to_vec();
                    ws.pending_flags = 1 << 6;
                }
                Some(Ok(Message::Close(_))) => {
                    ws.pending_buf.clear();
                    ws.pending_flags = 1 << 3;
                    *ws.meta = CurlWsFrame {
                        age: 0,
                        flags: ws.pending_flags,
                        offset: 0,
                        bytesleft: 0,
                        len: 0,
                    };
                    return WsRecvRes::Close(&*ws.meta as *const CurlWsFrame as usize);
                }
                Some(Ok(Message::Frame(_))) => {
                    ws.pending_buf.clear();
                    ws.pending_flags = 1 << 1;
                }
                Some(Err(_)) => return WsRecvRes::Err(CurlCode::RecvError),
                None => return WsRecvRes::Err(CurlCode::GotNothing),
            }
        }

        let remain = ws.pending_buf.len().saturating_sub(ws.pending_pos);
        let copied = remain.min(out_slice.len());
        if copied > 0 {
            out_slice[..copied]
                .copy_from_slice(&ws.pending_buf[ws.pending_pos..ws.pending_pos + copied]);
        }
        let off = ws.pending_pos as i64;
        ws.pending_pos += copied;
        let bytesleft = ws.pending_buf.len().saturating_sub(ws.pending_pos) as i64;
        *ws.meta = CurlWsFrame {
            age: 0,
            flags: ws.pending_flags | if bytesleft > 0 { 1 << 2 } else { 0 },
            offset: off,
            bytesleft,
            len: copied,
        };
        WsRecvRes::Ok(copied, &*ws.meta as *const CurlWsFrame as usize)
    });

    match outcome {
        WsRecvRes::Close(meta_addr) => {
            if !metap.is_null() {
                unsafe { *metap = meta_addr as *const CurlWsFrame };
            }
            CurlCode::Ok.code()
        }
        WsRecvRes::Ok(copied, meta_addr) => {
            if !recv.is_null() {
                unsafe { *recv = copied };
            }
            if !metap.is_null() {
                unsafe { *metap = meta_addr as *const CurlWsFrame };
            }
            CurlCode::Ok.code()
        }
        WsRecvRes::Err(c) => c.code(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_ws_send(
    curl: *mut c_void,
    buffer_arg: *const c_void,
    buflen: usize,
    sent: *mut usize,
    fragsize: i64,
    flags: c_uint,
) -> c_int {
    if !sent.is_null() {
        unsafe { *sent = 0 };
    }
    if curl.is_null() || (buflen > 0 && buffer_arg.is_null()) {
        return CurlCode::BadFunctionArgument.code();
    }
    let h = unsafe { &*(curl as *const CurlEasy) };
    let Some(ActiveConn::Ws(ws_arc)) = h.active_conn.as_deref() else {
        return CurlCode::UnsupportedProtocol.code();
    };
    let ws_arc = ws_arc.clone();
    let data = if buflen == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(buffer_arg as *const u8, buflen) }
    };

    let rc = run_ffi_future(async move {
        let mut ws = ws_arc.lock().await;
        let effective_flags = if flags == 0 { ws.pending_out_flags } else { flags };
        let is_cont = (flags & (1 << 2)) != 0;
        if is_cont || ws.pending_out_expected > 0 || fragsize > 0 {
            if ws.pending_out_flags == 0 {
                ws.pending_out_flags = effective_flags;
            }
            if ws.pending_out_expected == 0 && fragsize > 0 {
                ws.pending_out_expected = fragsize;
            }
            ws.pending_out_buf.extend_from_slice(data);
            let ready = if ws.pending_out_expected > 0 {
                ws.pending_out_buf.len() as i64 >= ws.pending_out_expected
            } else {
                !is_cont
            };
            if !ready {
                return CurlCode::Ok;
            }
            let full = std::mem::take(&mut ws.pending_out_buf);
            let send_flags = ws.pending_out_flags;
            ws.pending_out_flags = 0;
            ws.pending_out_expected = 0;
            let msg = if (send_flags & (1 << 0)) != 0 {
                Message::Text(String::from_utf8_lossy(&full).into_owned().into())
            } else {
                Message::Binary(full.into())
            };
            if ws.stream.send(msg).await.is_err() {
                return CurlCode::SendError;
            }
            return CurlCode::Ok;
        }

        let msg = if (effective_flags & (1 << 3)) != 0 {
            Message::Close(None)
        } else if (effective_flags & (1 << 4)) != 0 {
            Message::Ping(data.to_vec().into())
        } else if (effective_flags & (1 << 6)) != 0 {
            Message::Pong(data.to_vec().into())
        } else if (effective_flags & (1 << 0)) != 0 {
            Message::Text(String::from_utf8_lossy(data).into_owned().into())
        } else {
            Message::Binary(data.to_vec().into())
        };
        if ws.stream.send(msg).await.is_err() {
            return CurlCode::SendError;
        }
        CurlCode::Ok
    });
    if rc == CurlCode::Ok && !sent.is_null() {
        unsafe { *sent = buflen };
    }
    rc.code()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_ws_start_frame(
    curl: *mut c_void,
    flags: c_uint,
    frame_len: i64,
) -> c_int {
    if curl.is_null() || frame_len < 0 {
        return CurlCode::BadFunctionArgument.code();
    }
    let h = unsafe { &*(curl as *const CurlEasy) };
    let Some(ActiveConn::Ws(ws_mutex)) = h.active_conn.as_deref() else {
        return CurlCode::UnsupportedProtocol.code();
    };
    let Ok(mut ws) = ws_mutex.try_lock() else {
        return CurlCode::FailedInit.code();
    };
    if !ws.pending_out_buf.is_empty() || ws.pending_out_expected > 0 {
        return CurlCode::BadFunctionArgument.code();
    }
    ws.pending_out_flags = flags;
    ws.pending_out_expected = frame_len;
    CurlCode::Ok.code()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_ws_meta(curl: *mut c_void) -> *const CurlWsFrame {
    if curl.is_null() {
        return ptr::null();
    }
    let h = unsafe { &*(curl as *const CurlEasy) };
    let Some(ActiveConn::Ws(ws_mutex)) = h.active_conn.as_deref() else {
        return ptr::null();
    };
    let Ok(ws) = ws_mutex.try_lock() else {
        return ptr::null();
    };
    &*ws.meta as *const CurlWsFrame
}
