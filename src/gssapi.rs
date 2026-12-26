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

const GSS_C_DELEG_FLAG: u32 = 1;
const GSS_C_MUTUAL_FLAG: u32 = 2;
const GSS_C_COMPLETE: u32 = 0;
const GSS_C_GSS_CODE: i32 = 1;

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

        let hostbased_oid_sym = lookup_sym(lib, b"GSS_C_NT_HOSTBASED_SERVICE\0");
        // SPNEGO OID 1.3.6.1.5.5.2 DER value: 0x2b 0x06 0x01 0x05 0x05 0x02
        let mut spnego_bytes: [u8; 6] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
        let spnego_oid = GssOidDesc {
            length: spnego_bytes.len() as u32,
            elements: spnego_bytes.as_mut_ptr() as *mut c_void,
        };
        let mech_ptr: *const GssOidDesc = if use_spnego {
            &spnego_oid
        } else {
            ptr::null()
        };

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
        let _name_guard = TargetNameGuard {
            name: target_name,
            release_fn: release_name,
        };

        let mut in_raw = match challenge_b64 {
            Some(tok) => base64::engine::general_purpose::STANDARD
                .decode(tok.trim())
                .unwrap_or_default(),
            None => Vec::new(),
        };
        let in_desc = GssBufferDesc {
            length: in_raw.len(),
            value: if in_raw.is_empty() {
                ptr::null_mut()
            } else {
                in_raw.as_mut_ptr() as *mut c_void
            },
        };

        let mut ctx_guard = SecCtxGuard {
            ctx: ptr::null_mut(),
            delete_fn: delete_ctx,
        };
        let mut out_desc = GssBufferDesc {
            length: 0,
            value: ptr::null_mut(),
        };
        let mut req_flags = GSS_C_MUTUAL_FLAG;
        if delegate {
            req_flags |= GSS_C_DELEG_FLAG;
        }
        let mut ret_flags: u32 = 0;
        let maj2 = init_sec(
            &mut minor,
            ptr::null(),
            &mut ctx_guard.ctx,
            target_name,
            mech_ptr,
            req_flags,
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
        let _ = release_buf(&mut minor, &mut out_desc);

        // Check major == GSS_S_COMPLETE (0) or GSS_S_CONTINUE_NEEDED (1)
        if (maj2 & !1) != 0 || token_slice.is_empty() {
            let status = format_gss_status(lib, release_buf, maj2, minor);
            return Err(RcurlError::new(
                CurlCode::AuthError,
                format!("GSS-API authentication failed: {status}"),
            ));
        }

        Ok(base64::engine::general_purpose::STANDARD.encode(&token_slice))
    }
}

/// Checks if a local GSSAPI shared library is loadable on this system.
pub fn has_gssapi_library() -> bool {
    load_gss_lib().is_some()
}
