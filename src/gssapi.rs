use crate::error::{CurlCode, RcurlError, Result};
use base64::Engine;
use std::os::raw::{c_char, c_void};
use std::ptr;
use std::sync::OnceLock;

#[repr(C)]
#[derive(Clone, Copy)]
struct GssBufferDesc {
    length: usize,
    value: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct GssOidDesc {
    length: u32,
    elements: *mut c_void,
}

pub const GSS_C_DELEG_FLAG: u32 = 1;
pub const GSS_C_MUTUAL_FLAG: u32 = 2;
pub const GSS_C_REPLAY_FLAG: u32 = 4;
pub const GSS_C_SEQUENCE_FLAG: u32 = 8;
pub const GSS_C_CONF_FLAG: u32 = 16;
pub const GSS_C_INTEG_FLAG: u32 = 32;
const GSS_C_COMPLETE: u32 = 0;
const GSS_S_CONTINUE_NEEDED: u32 = 1;
const GSS_C_GSS_CODE: i32 = 1;

#[inline]
const fn gss_error(major: u32) -> bool {
    (major & 0xFFFF_0000) != 0
}

struct GssLibHandle(*mut c_void);
unsafe impl Send for GssLibHandle {}
unsafe impl Sync for GssLibHandle {}

static GSS_LIB: OnceLock<Option<GssLibHandle>> = OnceLock::new();

type FnImportName = unsafe extern "C" fn(
    minor: *mut u32,
    input_name_buffer: *const GssBufferDesc,
    input_name_type: *const GssOidDesc,
    output_name: *mut *mut c_void,
) -> u32;

type FnInitSecContext = unsafe extern "C" fn(
    minor: *mut u32,
    claimant_cred_handle: *const c_void,
    context_handle: *mut *mut c_void,
    target_name: *const c_void,
    mech_type: *const GssOidDesc,
    req_flags: u32,
    time_req: u32,
    input_chan_bindings: *const c_void,
    input_token: *const GssBufferDesc,
    actual_mech_type: *mut *mut GssOidDesc,
    output_token: *mut GssBufferDesc,
    ret_flags: *mut u32,
    time_rec: *mut u32,
) -> u32;

type FnWrap = unsafe extern "C" fn(
    minor: *mut u32,
    context_handle: *const c_void,
    conf_req_flag: std::os::raw::c_int,
    qop_req: u32,
    input_message_buffer: *const GssBufferDesc,
    conf_state: *mut std::os::raw::c_int,
    output_message_buffer: *mut GssBufferDesc,
) -> u32;
type FnUnwrap = unsafe extern "C" fn(
    minor: *mut u32,
    context_handle: *const c_void,
    input_message_buffer: *const GssBufferDesc,
    output_message_buffer: *mut GssBufferDesc,
    conf_state: *mut std::os::raw::c_int,
    qop_state: *mut u32,
) -> u32;
type FnReleaseName = unsafe extern "C" fn(minor: *mut u32, name: *mut *mut c_void) -> u32;
type FnReleaseBuffer = unsafe extern "C" fn(minor: *mut u32, buffer: *mut GssBufferDesc) -> u32;
type FnDeleteSecContext = unsafe extern "C" fn(
    minor: *mut u32,
    context_handle: *mut *mut c_void,
    output_token: *mut GssBufferDesc,
) -> u32;
type FnDisplayStatus = unsafe extern "C" fn(
    minor: *mut u32,
    status_value: u32,
    status_type: i32,
    mech_type: *const GssOidDesc,
    message_context: *mut u32,
    status_string: *mut GssBufferDesc,
) -> u32;

struct SecCtxGuard {
    ctx: *mut c_void,
    delete_fn: Option<FnDeleteSecContext>,
}

impl Drop for SecCtxGuard {
    fn drop(&mut self) {
        if !self.ctx.is_null()
            && let Some(del) = self.delete_fn
        {
            let mut minor = 0u32;
            unsafe {
                let _ = del(&mut minor, &mut self.ctx, ptr::null_mut());
            }
        }
    }
}

struct TargetNameGuard {
    name: *mut c_void,
    release_fn: FnReleaseName,
}

impl Drop for TargetNameGuard {
    fn drop(&mut self) {
        if !self.name.is_null() {
            let mut minor = 0u32;
            unsafe {
                let _ = (self.release_fn)(&mut minor, &mut self.name);
            }
        }
    }
}

fn load_gss_lib() -> Option<*mut c_void> {
    GSS_LIB
        .get_or_init(|| {
            #[cfg(target_os = "macos")]
            let candidates = [
                "/System/Library/Frameworks/GSS.framework/GSS\0",
                "/usr/lib/libgssapi_krb5.dylib\0",
            ];
            #[cfg(not(target_os = "macos"))]
            let candidates = ["libgssapi_krb5.so.2\0", "libgssapi.so.3\0"];

            for path in candidates {
                let handle = unsafe { libc::dlopen(path.as_ptr() as *const c_char, libc::RTLD_LAZY) };
                if !handle.is_null() {
                    return Some(GssLibHandle(handle));
                }
            }
            None
        })
        .as_ref()
        .map(|h| h.0)
}

unsafe fn lookup_sym(lib: *mut c_void, name: &[u8]) -> Option<*mut c_void> {
    let p = unsafe { libc::dlsym(lib, name.as_ptr() as *const c_char) };
    if p.is_null() { None } else { Some(p) }
}

unsafe fn format_gss_status(lib: *mut c_void, release_buf: FnReleaseBuffer, maj: u32, min: u32) -> String {
    let Some(display_ptr) = (unsafe { lookup_sym(lib, b"gss_display_status\0") }) else {
        return format!("major=0x{maj:x}, minor=0x{min:x}");
    };
    let display_fn: FnDisplayStatus = unsafe { std::mem::transmute(display_ptr) };
    let mut msg_ctx = 0u32;
    let mut minor = 0u32;
    let mut desc = GssBufferDesc {
        length: 0,
        value: ptr::null_mut(),
    };
    let rc = unsafe { display_fn(&mut minor, maj, GSS_C_GSS_CODE, ptr::null(), &mut msg_ctx, &mut desc) };
    let text = if rc == GSS_C_COMPLETE && !desc.value.is_null() && desc.length > 0 {
        let s = unsafe { std::slice::from_raw_parts(desc.value as *const u8, desc.length) };
        String::from_utf8_lossy(s).trim().to_string()
    } else {
        format!("major=0x{maj:x}, minor=0x{min:x}")
    };
    unsafe {
        let _ = release_buf(&mut minor, &mut desc);
    }
    text
}

/// Stateful GSS-API session operations for multi-step negotiation and message framing.
pub trait GssSession: Send {
    fn step(&mut self, in_token: Option<&[u8]>) -> Result<(Vec<u8>, bool)>;
    fn wrap(&mut self, conf_req: bool, data: &[u8]) -> Result<Vec<u8>>;
    fn unwrap(&mut self, token: &[u8]) -> Result<(Vec<u8>, bool)>;
}

/// Stateful client GSS-API context loaded dynamically via system GSSAPI (`dlopen`).
pub struct GssClientContext {
    lib: *mut c_void,
    init_sec: FnInitSecContext,
    wrap_fn: Option<FnWrap>,
    unwrap_fn: Option<FnUnwrap>,
    release_buf: FnReleaseBuffer,
    _name_guard: TargetNameGuard,
    ctx_guard: SecCtxGuard,
    spnego_bytes: [u8; 6],
    use_spnego: bool,
    req_flags: u32,
}

unsafe impl Send for GssClientContext {}

impl GssClientContext {
    /// Imports `<service>@<host>` and initializes a stateful GSS-API initiator context.
    pub fn new(service: &str, host: &str, use_spnego: bool, req_flags: u32) -> Result<Self> {
        let lib = load_gss_lib().ok_or_else(|| {
            RcurlError::new(
                CurlCode::AuthError,
                "GSS-API/Negotiate library unavailable on this system",
            )
        })?;

        unsafe {
            let import_name: FnImportName = std::mem::transmute(
                lookup_sym(lib, b"gss_import_name\0").ok_or_else(|| {
                    RcurlError::new(CurlCode::AuthError, "missing gss_import_name symbol")
                })?,
            );
            let init_sec: FnInitSecContext = std::mem::transmute(
                lookup_sym(lib, b"gss_init_sec_context\0").ok_or_else(|| {
                    RcurlError::new(CurlCode::AuthError, "missing gss_init_sec_context symbol")
                })?,
            );
            let release_name: FnReleaseName = std::mem::transmute(
                lookup_sym(lib, b"gss_release_name\0").ok_or_else(|| {
                    RcurlError::new(CurlCode::AuthError, "missing gss_release_name symbol")
                })?,
            );
            let release_buf: FnReleaseBuffer = std::mem::transmute(
                lookup_sym(lib, b"gss_release_buffer\0").ok_or_else(|| {
                    RcurlError::new(CurlCode::AuthError, "missing gss_release_buffer symbol")
                })?,
            );
            let delete_ctx: Option<FnDeleteSecContext> =
                lookup_sym(lib, b"gss_delete_sec_context\0").map(|p| std::mem::transmute(p));
            let wrap_fn: Option<FnWrap> =
                lookup_sym(lib, b"gss_wrap\0").map(|p| std::mem::transmute(p));
            let unwrap_fn: Option<FnUnwrap> =
                lookup_sym(lib, b"gss_unwrap\0").map(|p| std::mem::transmute(p));

            let hostbased_oid_sym = lookup_sym(lib, b"GSS_C_NT_HOSTBASED_SERVICE\0");
            let hostbased_ptr: *const GssOidDesc = match hostbased_oid_sym {
                Some(sym) => *(sym as *const *const GssOidDesc),
                None => ptr::null(),
            };

            let principal_str = format!("{service}@{host}");
            let mut principal_bytes = principal_str.into_bytes();
            let name_buf = GssBufferDesc {
                length: principal_bytes.len(),
                value: principal_bytes.as_mut_ptr() as *mut c_void,
            };

            let mut minor: u32 = 0;
            let mut target_name: *mut c_void = ptr::null_mut();
            let maj = import_name(&mut minor, &name_buf, hostbased_ptr, &mut target_name);
            if maj != GSS_C_COMPLETE || target_name.is_null() {
                let status = format_gss_status(lib, release_buf, maj, minor);
                return Err(RcurlError::new(
                    CurlCode::AuthError,
                    format!("gss_import_name failed: {status}"),
                ));
            }

            Ok(Self {
                lib,
                init_sec,
                wrap_fn,
                unwrap_fn,
                release_buf,
                _name_guard: TargetNameGuard {
                    name: target_name,
                    release_fn: release_name,
                },
                ctx_guard: SecCtxGuard {
                    ctx: ptr::null_mut(),
                    delete_fn: delete_ctx,
                },
                // SPNEGO OID 1.3.6.1.5.5.2 DER value
                spnego_bytes: [0x2b, 0x06, 0x01, 0x05, 0x05, 0x02],
                use_spnego,
                req_flags,
            })
        }
    }
}

impl GssSession for GssClientContext {
    fn step(&mut self, in_token: Option<&[u8]>) -> Result<(Vec<u8>, bool)> {
        unsafe {
            let mut in_raw = in_token.unwrap_or(&[]).to_vec();
            let in_desc = GssBufferDesc {
                length: in_raw.len(),
                value: if in_raw.is_empty() {
                    ptr::null_mut()
                } else {
                    in_raw.as_mut_ptr() as *mut c_void
                },
            };
            let spnego_oid = GssOidDesc {
                length: self.spnego_bytes.len() as u32,
                elements: self.spnego_bytes.as_mut_ptr() as *mut c_void,
            };
            let mech_ptr: *const GssOidDesc = if self.use_spnego {
                &spnego_oid
            } else {
                ptr::null()
            };

            let mut out_desc = GssBufferDesc {
                length: 0,
                value: ptr::null_mut(),
            };
            let mut minor: u32 = 0;
            let mut ret_flags: u32 = 0;
            let maj = (self.init_sec)(
                &mut minor,
                ptr::null(),
                &mut self.ctx_guard.ctx,
                self._name_guard.name,
                mech_ptr,
                self.req_flags,
                0,
                ptr::null(),
                if in_raw.is_empty() {
                    ptr::null()
                } else {
                    &in_desc
                },
                ptr::null_mut(),
                &mut out_desc,
                &mut ret_flags,
                ptr::null_mut(),
            );

            let token_slice = if !out_desc.value.is_null() && out_desc.length > 0 {
                std::slice::from_raw_parts(out_desc.value as *const u8, out_desc.length).to_vec()
            } else {
                Vec::new()
            };
            let _ = (self.release_buf)(&mut minor, &mut out_desc);

            if gss_error(maj) {
                let status = format_gss_status(self.lib, self.release_buf, maj, minor);
                return Err(RcurlError::new(
                    CurlCode::AuthError,
                    format!("GSS-API authentication failed: {status}"),
                ));
            }

            Ok((token_slice, (maj & GSS_S_CONTINUE_NEEDED) != 0))
        }
    }

    fn wrap(&mut self, conf_req: bool, data: &[u8]) -> Result<Vec<u8>> {
        let wrap_fn = self.wrap_fn.ok_or_else(|| {
            RcurlError::new(CurlCode::AuthError, "missing gss_wrap symbol in GSS-API library")
        })?;
        if self.ctx_guard.ctx.is_null() {
            return Err(RcurlError::new(
                CurlCode::AuthError,
                "GSS-API context is not initialized for wrap",
            ));
        }
        unsafe {
            let mut input_buf = data.to_vec();
            let in_desc = GssBufferDesc {
                length: input_buf.len(),
                value: if input_buf.is_empty() {
                    ptr::null_mut()
                } else {
                    input_buf.as_mut_ptr() as *mut c_void
                },
            };
            let mut out_desc = GssBufferDesc {
                length: 0,
                value: ptr::null_mut(),
            };
            let mut minor: u32 = 0;
            let mut conf_state: std::os::raw::c_int = 0;
            let maj = wrap_fn(
                &mut minor,
                self.ctx_guard.ctx,
                std::os::raw::c_int::from(conf_req),
                0,
                &in_desc,
                &mut conf_state,
                &mut out_desc,
            );
            let wrapped = if !out_desc.value.is_null() && out_desc.length > 0 {
                std::slice::from_raw_parts(out_desc.value as *const u8, out_desc.length).to_vec()
            } else {
                Vec::new()
            };
            let _ = (self.release_buf)(&mut minor, &mut out_desc);
            if gss_error(maj) {
                let status = format_gss_status(self.lib, self.release_buf, maj, minor);
                return Err(RcurlError::new(
                    CurlCode::AuthError,
                    format!("gss_wrap failed: {status}"),
                ));
            }
            Ok(wrapped)
        }
    }

    fn unwrap(&mut self, token: &[u8]) -> Result<(Vec<u8>, bool)> {
        let unwrap_fn = self.unwrap_fn.ok_or_else(|| {
            RcurlError::new(CurlCode::AuthError, "missing gss_unwrap symbol in GSS-API library")
        })?;
        if self.ctx_guard.ctx.is_null() {
            return Err(RcurlError::new(
                CurlCode::AuthError,
                "GSS-API context is not initialized for unwrap",
            ));
        }
        unsafe {
            let mut input_buf = token.to_vec();
            let in_desc = GssBufferDesc {
                length: input_buf.len(),
                value: if input_buf.is_empty() {
                    ptr::null_mut()
                } else {
                    input_buf.as_mut_ptr() as *mut c_void
                },
            };
            let mut out_desc = GssBufferDesc {
                length: 0,
                value: ptr::null_mut(),
            };
            let mut minor: u32 = 0;
            let mut conf_state: std::os::raw::c_int = 0;
            let mut qop_state: u32 = 0;
            let maj = unwrap_fn(
                &mut minor,
                self.ctx_guard.ctx,
                &in_desc,
                &mut out_desc,
                &mut conf_state,
                &mut qop_state,
            );
            let plain = if !out_desc.value.is_null() && out_desc.length > 0 {
                std::slice::from_raw_parts(out_desc.value as *const u8, out_desc.length).to_vec()
            } else {
                Vec::new()
            };
            let _ = (self.release_buf)(&mut minor, &mut out_desc);
            if gss_error(maj) {
                let status = format_gss_status(self.lib, self.release_buf, maj, minor);
                return Err(RcurlError::new(
                    CurlCode::AuthError,
                    format!("gss_unwrap failed: {status}"),
                ));
            }
            Ok((plain, conf_state != 0))
        }
    }
}

/// Generates an RFC 4559 SPNEGO / GSS-API `Authorization` value (`Negotiate <token>`) via system GSSAPI.
pub fn generate_spnego_token(
    service: &str,
    host: &str,
    challenge_b64: Option<&str>,
    delegate: bool,
) -> Result<String> {
    let b64 = generate_gss_token_b64(service, host, challenge_b64, true, delegate)?;
    Ok(format!("Negotiate {b64}"))
}

/// Generates a raw RFC 4559 SPNEGO or RFC 4752 GSS-API Base64 token via system GSSAPI.
pub fn generate_gss_token_b64(
    service: &str,
    host: &str,
    challenge_b64: Option<&str>,
    use_spnego: bool,
    delegate: bool,
) -> Result<String> {
    let mut req_flags = GSS_C_MUTUAL_FLAG;
    if delegate {
        req_flags |= GSS_C_DELEG_FLAG;
    }
    let mut gss = GssClientContext::new(service, host, use_spnego, req_flags)?;
    let raw_in = challenge_b64.and_then(|tok| {
        base64::engine::general_purpose::STANDARD
            .decode(tok.trim())
            .ok()
    });
    let (token_slice, _) = gss.step(raw_in.as_deref())?;
    if token_slice.is_empty() {
        return Err(RcurlError::new(
            CurlCode::AuthError,
            "GSS-API authentication produced empty token",
        ));
    }
    Ok(base64::engine::general_purpose::STANDARD.encode(&token_slice))
}

/// Checks if a local GSSAPI shared library is loadable on this system.
pub fn has_gssapi_library() -> bool {
    load_gss_lib().is_some()
}
