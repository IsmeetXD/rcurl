use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};
use base64::Engine;
use flate2::Compression;
use flate2::write::GzEncoder;
use hmac::{Hmac, Mac};
use http::{Response, StatusCode};
use md5::{Digest as _, Md5};
use rcgen::{CertificateParams, KeyPair as RcgenKeyPair};
use rcurl::cli::{CliAction, parse_cli_args};
use rcurl::cookie::CookieJar;
use rcurl::error::CurlCode;
use rcurl::ffi::{
    CurlHeader, CurlMsg, CurlWaitFd, curl_easy_cleanup, curl_easy_header, curl_easy_init,
    curl_easy_nextheader, curl_easy_pause, curl_easy_perform, curl_easy_upkeep, curl_formget,
    curl_global_init, curl_mime_addpart, curl_mime_data, curl_mime_data_cb, curl_mime_encoder,
    curl_mime_free, curl_mime_init, curl_mime_name, curl_mime_subparts, curl_mime_type,
    curl_multi_add_handle, curl_multi_cleanup, curl_multi_fdset, curl_multi_get_offt,
    curl_multi_info_read, curl_multi_init, curl_multi_notify_enable, curl_multi_perform,
    curl_multi_poll, curl_multi_remove_handle, curl_multi_socket_action, curl_multi_timeout,
    curl_multi_waitfds, curl_multi_wakeup, curl_pushheader_byname, curl_pushheader_bynum,
    curl_slist_append, curl_slist_free_all,
};
use rcurl::mime::build_multipart_body;
use rcurl::tls::{hex_lower, verify_ocsp_for_cert};
use rcurl::types::{FormField, FormSource, OperationConfig, ResumeOffset, TransferStats};
use rcurl::util::normalize_url_with_default_scheme;
use rcurl::writeout::format_write_out;
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::Sha256;
use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::io::Write;
use std::os::raw::{c_char, c_int, c_long, c_uint, c_void};
use std::process::Command;
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use url::Url;

const CURL_GLOBAL_DEFAULT: c_long = 3;

unsafe extern "C" {
    fn curl_easy_setopt(curl: *mut c_void, option: c_int, ...) -> c_int;
    fn curl_easy_getinfo(curl: *mut c_void, info: c_int, ...) -> c_int;
    fn curl_multi_setopt(multi: *mut c_void, option: c_int, ...) -> c_int;
    fn curl_formadd(httppost: *mut *mut c_void, last_post: *mut *mut c_void, ...) -> c_int;
    fn curl_formfree(form: *mut c_void);
}

fn rcurl_bin() -> &'static str {
    env!("CARGO_BIN_EXE_rcurl")
}

// ---------------------------------------------------------------------------
// Minimal DER builder for cryptographically signed OCSP unit test
// ---------------------------------------------------------------------------

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + body.len());
    out.push(tag);
    out.extend_from_slice(&der_len(body.len()));
    out.extend_from_slice(body);
    out
}

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let body: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
    der_tlv(0x30, &body)
}

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *input.first()?;
    let l0 = *input.get(1)?;
    let (hdr_len, len) = if l0 < 0x80 {
        (2usize, l0 as usize)
    } else {
        let n = (l0 & 0x7f) as usize;
        if input.len() < 2 + n || n > 4 {
            return None;
        }
        let mut v = 0usize;
        for &b in &input[2..2 + n] {
            v = (v << 8) | (b as usize);
        }
        (2 + n, v)
    };
    let end = hdr_len.checked_add(len)?;
    if input.len() < end {
        return None;
    }
    Some((tag, &input[hdr_len..end], &input[end..]))
}

fn extract_cert_fields_for_ocsp(cert_der: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (_, cert_body, _) = read_der_tlv(cert_der).unwrap();
    let (_, tbs_body, _) = read_der_tlv(cert_body).unwrap();
    let mut rem = tbs_body;
    if rem.first() == Some(&0xa0) {
        let (_, _, after) = read_der_tlv(rem).unwrap();
        rem = after;
    }
    let (_, serial, after_ser) = read_der_tlv(rem).unwrap();
    let (_, _, after_sig) = read_der_tlv(after_ser).unwrap();
    let (_, issuer_raw_body, after_iss) = read_der_tlv(after_sig).unwrap();
    let issuer_raw = &after_sig[..after_sig.len() - after_iss.len()];
    let (_, _, after_val) = read_der_tlv(after_iss).unwrap();
    let (_, _, after_subj) = read_der_tlv(after_val).unwrap();
    let (_, spki_body, _) = read_der_tlv(after_subj).unwrap();
    let (_, _, after_alg) = read_der_tlv(spki_body).unwrap();
    let (_, key_bits, _) = read_der_tlv(after_alg).unwrap();
    let _ = issuer_raw_body;
    (
        serial.to_vec(),
        issuer_raw.to_vec(),
        key_bits[1..].to_vec(),
    )
}

fn fmt_gen_time(unix_secs: i64) -> Vec<u8> {
    // Days from civil algorithm matching tls::parse_asn1_time
    let z = (unix_secs / 86400) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let yr = y + if m <= 2 { 1 } else { 0 };
    let rem = unix_secs.rem_euclid(86400);
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    format!("{yr:04}{m:02}{d:02}{hh:02}{mm:02}{ss:02}Z").into_bytes()
}

fn build_signed_ocsp_der(
    issuer_der: &[u8],
    issuer_pkcs8: &[u8],
    serial: &[u8],
    revoked: bool,
    now_secs: i64,
    next_update_secs: i64,
) -> Vec<u8> {
    let (_, _, issuer_key_bytes) = extract_cert_fields_for_ocsp(issuer_der);
    let (_, ee_issuer_raw, _) = extract_cert_fields_for_ocsp(issuer_der);
    // Use issuer's subject (same as ee's issuer)
    let (_, cert_body, _) = read_der_tlv(issuer_der).unwrap();
    let (_, tbs_body, _) = read_der_tlv(cert_body).unwrap();
    let mut rem = tbs_body;
    if rem.first() == Some(&0xa0) {
        let (_, _, a) = read_der_tlv(rem).unwrap();
        rem = a;
    }
    let (_, _, a1) = read_der_tlv(rem).unwrap();
    let (_, _, a2) = read_der_tlv(a1).unwrap();
    let (_, _, a3) = read_der_tlv(a2).unwrap();
    let (_, _, a4) = read_der_tlv(a3).unwrap();
    let (_, _, a5) = read_der_tlv(a4).unwrap();
    let subject_raw = &a4[..a4.len() - a5.len()];
    let _ = ee_issuer_raw;

    let name_hash = Sha256::digest(subject_raw);
    let key_hash = Sha256::digest(&issuer_key_bytes);

    // SHA-256 OID: 2.16.840.1.101.3.4.2.1
    let sha256_alg = der_seq(&[
        &der_tlv(0x06, &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]),
        &der_tlv(0x05, &[]),
    ]);
    let cert_id = der_seq(&[
        &sha256_alg,
        &der_tlv(0x04, &name_hash),
        &der_tlv(0x04, &key_hash),
        &der_tlv(0x02, serial),
    ]);
    let cert_status = if revoked {
        let revoked_time = der_tlv(0x18, &fmt_gen_time(now_secs - 10));
        der_tlv(0xa1, &revoked_time)
    } else {
        vec![0x80, 0x00]
    };
    let this_upd = der_tlv(0x18, &fmt_gen_time(now_secs - 60));
    let next_upd = der_tlv(0xa0, &der_tlv(0x18, &fmt_gen_time(next_update_secs)));
    let single_resp = der_seq(&[&cert_id, &cert_status, &this_upd, &next_upd]);
    let responses = der_seq(&[&single_resp]);
    let responder_id = der_tlv(0xa1, subject_raw);
    let produced_at = der_tlv(0x18, &fmt_gen_time(now_secs - 60));
    let tbs_resp_data = der_seq(&[&responder_id, &produced_at, &responses]);

    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, issuer_pkcs8).unwrap();
    let sig = kp.sign(&SystemRandom::new(), &tbs_resp_data).unwrap();
    let mut bitstr = Vec::with_capacity(1 + sig.as_ref().len());
    bitstr.push(0x00);
    bitstr.extend_from_slice(sig.as_ref());

    // ecdsa-with-SHA256 OID: 1.2.840.10045.4.3.2
    let ecdsa_sha256_alg = der_seq(&[&der_tlv(
        0x06,
        &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02],
    )]);
    let basic_resp = der_seq(&[&tbs_resp_data, &ecdsa_sha256_alg, &der_tlv(0x03, &bitstr)]);
    // id-pkix-ocsp-basic: 1.3.6.1.5.5.7.48.1.1
    let oid_basic = der_tlv(
        0x06,
        &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01],
    );
    let resp_bytes = der_seq(&[&oid_basic, &der_tlv(0x04, &basic_resp)]);
    der_seq(&[&[0x0a, 0x01, 0x00], &der_tlv(0xa0, &resp_bytes)])
}

#[test]
fn unit_url_writeout_cookies_mime_help_and_ocsp_crypto() {
    // 1. Schemeless URL normalization + write-out fields
    assert_eq!(
        normalize_url_with_default_scheme("localhost:8080/foo", None, false),
        "http://localhost:8080/foo"
    );
    assert_eq!(
        normalize_url_with_default_scheme("example.com/a", Some("https"), false),
        "https://example.com/a"
    );
    let mut stats = TransferStats {
        input_url: "imap://mail.example.com/INBOX;UID=42".to_string(),
        effective_url: "imap://mail.example.com/INBOX;UID=42".to_string(),
        ftp_entry_path: Some("/srv/ftp".to_string()),
        time_queue: Duration::from_micros(125_000),
        time_posttransfer: Duration::from_micros(250_000),
        tls_earlydata_sent: 128,
        conn_id: 7,
        xfer_id: 3,
        ..TransferStats::default()
    };
    let wo_dir = tempfile::tempdir().unwrap();
    let wo_file1 = wo_dir.path().join("wo1.txt");
    let wo_file2 = wo_dir.path().join("wo2.json");
    let tracer = rcurl::trace::Tracer::new(
        rcurl::types::TraceMode::None,
        None,
        None,
        false,
        false,
        true,
        false,
    )
    .unwrap();
    format_write_out(
        &format!(
            "%output{{{}}}%{{url.host}}|%{{url.port}}|%{{url.path}}|%{{url.options}}|%{{ftp_entry_path}}|%{{time_queue}}|%{{time_posttransfer}}|%{{tls_earlydata}}",
            wo_file1.display()
        ),
        &stats,
        CurlCode::Ok,
        None,
        &tracer,
    )
    .unwrap();
    let rendered = std::fs::read_to_string(&wo_file1).unwrap();
    assert_eq!(
        rendered,
        "mail.example.com|143|/INBOX|UID=42|/srv/ftp|0.125000|0.250000|128"
    );
    format_write_out(
        &format!("%output{{{}}}%{{json}}", wo_file2.display()),
        &stats,
        CurlCode::Ok,
        None,
        &tracer,
    )
    .unwrap();
    let json_s = std::fs::read_to_string(&wo_file2).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&json_s).unwrap();
    assert_eq!(parsed["ftp_entry_path"], "/srv/ftp");
    assert_eq!(parsed["tls_earlydata"], 128);
    assert_eq!(parsed["conn_id"], 7);
    assert_eq!(parsed["xfer_id"], 3);
    assert!(parsed["time_posttransfer"].as_f64().unwrap() > 0.24);
    assert!(parsed["time_queue"].as_f64().unwrap() > 0.12);
    stats.ftp_entry_path = None;

    // 2. Cookie security guards: control chars, TLD blocking, __Secure- / __Host-, origin scoping
    let mut jar = CookieJar::default();
    let http_u = Url::parse("http://evil.com/").unwrap();
    let https_u = Url::parse("https://app.example.co.uk/app").unwrap();
    jar.parse_set_cookie("bad=a\r\nb; Path=/", &http_u);
    jar.parse_set_cookie("tld=1; Domain=com; Path=/", &http_u);
    jar.parse_set_cookie("psl=1; Domain=co.uk; Path=/", &https_u);
    jar.parse_set_cookie("__Secure-tok=1; Path=/", &http_u);
    jar.parse_set_cookie("__Secure-ok=yes; Secure; Path=/", &https_u);
    jar.parse_set_cookie("__Host-bad1=1; Secure; Domain=app.example.co.uk; Path=/", &https_u);
    jar.parse_set_cookie("__Host-bad2=1; Secure; Path=/app", &https_u);
    jar.parse_set_cookie("__Host-good=1; Secure; Path=/", &https_u);
    jar.load_cookie_inputs(&["lit=secret".to_string()], false)
        .unwrap();
    assert_eq!(jar.cookie_header_for(&http_u).as_deref(), Some("lit=secret"));
    assert_eq!(
        jar.cookie_header_for_origin(&https_u, true).as_deref(),
        Some("lit=secret; __Secure-ok=yes; __Host-good=1")
    );
    assert_eq!(
        jar.cookie_header_for_origin(&https_u, false).as_deref(),
        Some("__Secure-ok=yes; __Host-good=1")
    );
    assert_eq!(
        jar.cookie_header_for_origin(&Url::parse("https://other.example.net/").unwrap(), false),
        None
    );

    // 3. Cryptographic OCSP verification (signed + forged + mismatched serial + revoked + expired)
    let mut ca_params = CertificateParams::new(vec!["Test OCSP CA".to_string()]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_kp = RcgenKeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
    let mut ee_params = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    ee_params.serial_number = Some(vec![0x11, 0x22, 0x33, 0x44].into());
    let ee_kp = RcgenKeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let ee_cert = ee_params.signed_by(&ee_kp, &ca_cert, &ca_kp).unwrap();

    let (ee_serial, _, _) = extract_cert_fields_for_ocsp(ee_cert.der());
    let now = 1_800_000_000i64;
    let ca_der = CertificateDer::from(ca_cert.der().to_vec());
    let ca_pkcs8 = ca_kp.serialize_der();
    let empty_roots = RootCertStore::empty();

    let valid_ocsp =
        build_signed_ocsp_der(ca_cert.der(), &ca_pkcs8, &ee_serial, false, now, now + 3600);
    assert!(
        verify_ocsp_for_cert(
            &valid_ocsp,
            ee_cert.der(),
            std::slice::from_ref(&ca_der),
            &empty_roots,
            now as u64,
        )
        .is_ok()
    );

    let mut forged = valid_ocsp.clone();
    let last = forged.len() - 1;
    forged[last] ^= 0x55;
    assert!(
        verify_ocsp_for_cert(
            &forged,
            ee_cert.der(),
            std::slice::from_ref(&ca_der),
            &empty_roots,
            now as u64
        )
        .is_err()
    );

    let wrong_serial_ocsp = build_signed_ocsp_der(
        ca_cert.der(),
        &ca_pkcs8,
        &[0x7f, 0x01, 0x02],
        false,
        now,
        now + 3600,
    );
    assert!(
        verify_ocsp_for_cert(
            &wrong_serial_ocsp,
            ee_cert.der(),
            std::slice::from_ref(&ca_der),
            &empty_roots,
            now as u64,
        )
        .is_err()
    );

    let revoked_ocsp =
        build_signed_ocsp_der(ca_cert.der(), &ca_pkcs8, &ee_serial, true, now, now + 3600);
    assert!(
        verify_ocsp_for_cert(
            &revoked_ocsp,
            ee_cert.der(),
            std::slice::from_ref(&ca_der),
            &empty_roots,
            now as u64,
        )
        .is_err()
    );

    let expired_ocsp =
        build_signed_ocsp_der(ca_cert.der(), &ca_pkcs8, &ee_serial, false, now - 7200, now - 600);
    assert!(
        verify_ocsp_for_cert(
            &expired_ocsp,
            ee_cert.der(),
            std::slice::from_ref(&ca_der),
            &empty_roots,
            now as u64,
        )
        .is_err()
    );

    // 4. MIME encoders & nested subparts
    let (ct, mp) = build_multipart_body(&[
        FormField {
            name: "b64".into(),
            source: FormSource::Bytes(b"Hello\x00World!".to_vec()),
            filename: None,
            content_type: Some("application/octet-stream".into()),
            headers: Vec::new(),
            encoder: Some("base64".into()),
        },
        FormField {
            name: "qp".into(),
            source: FormSource::Text("A=B C".into()),
            filename: None,
            content_type: None,
            headers: Vec::new(),
            encoder: Some("quoted-printable".into()),
        },
        FormField {
            name: String::new(),
            source: FormSource::Subparts(vec![FormField {
                name: "inner".into(),
                source: FormSource::Text("sub-value".into()),
                filename: None,
                content_type: None,
                headers: Vec::new(),
                encoder: None,
            }]),
            filename: None,
            content_type: None,
            headers: Vec::new(),
            encoder: None,
        },
    ])
    .unwrap();
    assert!(ct.starts_with("multipart/form-data; boundary="));
    let mp_str = String::from_utf8_lossy(&mp);
    assert!(mp_str.contains("Content-Transfer-Encoding: base64\r\n"));
    assert!(mp_str.contains("SGVsbG8AV29ybGQh"));
    assert!(mp_str.contains("Content-Transfer-Encoding: quoted-printable\r\n"));
    assert!(mp_str.contains("A=3DB C"));
    assert!(mp_str.contains("Content-Type: multipart/mixed; boundary="));
    assert!(mp_str.contains("sub-value"));

    // 5. CLI help topics & new flags
    let CliAction::ExitOk(help_all) =
        parse_cli_args(&["-h", "all"].map(str::to_string)).unwrap()
    else {
        panic!("expected help output");
    };
    assert!(help_all.contains("Mail (SMTP / IMAP / POP3) options:"));
    assert!(help_all.contains("DNS & Network options:"));
    let CliAction::Run(g) = parse_cli_args(
        &[
            "--ssl-revoke-best-effort",
            "--upload-flags",
            "answered",
            "localhost:8080/x",
        ]
        .map(str::to_string),
    )
    .unwrap()
    else {
        panic!("expected Run");
    };
    assert!(g.operations[0].tls.revoke_best_effort);
    assert_eq!(g.operations[0].upload_flags, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_http_security_parity_streaming_and_cancel() {
    // Server B (cross-origin target on distinct port)
    let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_b = listener_b.local_addr().unwrap();
    let saw_auth_b = Arc::new(AtomicBool::new(false));
    let saw_cookie_b = Arc::new(AtomicBool::new(false));
    let saw_sig_b = Arc::new(AtomicBool::new(false));
    let saw_referer_b = Arc::new(AtomicBool::new(false));
    let b_auth_c = saw_auth_b.clone();
    let b_cook_c = saw_cookie_b.clone();
    let b_sig_c = saw_sig_b.clone();
    let b_ref_c = saw_referer_b.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener_b.accept().await else {
                break;
            };
            let b_auth_c = b_auth_c.clone();
            let b_cook_c = b_cook_c.clone();
            let b_sig_c = b_sig_c.clone();
            let b_ref_c = b_ref_c.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = s.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let head = String::from_utf8_lossy(&buf).to_string();
                let low = head.to_ascii_lowercase();
                b_auth_c.store(low.contains("\nauthorization:"), Ordering::SeqCst);
                b_cook_c.store(low.contains("\ncookie:"), Ordering::SeqCst);
                b_sig_c.store(low.contains("\nsignature:"), Ordering::SeqCst);
                b_ref_c.store(low.contains("\nreferer:"), Ordering::SeqCst);
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nhopB";
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    // Server A (HTTP/1.1 test endpoints + redirect + TE+CL smuggling + gzip bomb + slow hang + PUT upload)
    let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_a = listener_a.local_addr().unwrap();
    let uploaded_hash = Arc::new(tokio::sync::Mutex::new(String::new()));
    let uploaded_len = Arc::new(AtomicUsize::new(0));
    let uh_c = uploaded_hash.clone();
    let ul_c = uploaded_len.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener_a.accept().await else {
                break;
            };
            let uh_c = uh_c.clone();
            let ul_c = ul_c.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = vec![0u8; 65536];
                let hdr_end = loop {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    let n = s.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                };
                let head = String::from_utf8_lossy(&buf[..hdr_end]).to_string();
                let path = head
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                if path == "/schemeless" {
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nschemeles")
                        .await;
                } else if path == "/redir" {
                    let body = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://{addr_b}/target\r\nContent-Length: 0\r\n\r\n"
                    );
                    let _ = s.write_all(body.as_bytes()).await;
                } else if path == "/smuggle" {
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
                        )
                        .await;
                } else if path == "/bomb" {
                    let mut gz = GzEncoder::new(Vec::new(), Compression::best());
                    gz.write_all(&vec![b'Z'; 64 * 1024]).unwrap();
                    let compressed = gz.finish().unwrap();
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
                        compressed.len()
                    );
                    let _ = s.write_all(hdr.as_bytes()).await;
                    let _ = s.write_all(&compressed).await;
                } else if path == "/icy" {
                    let _ = s
                        .write_all(b"ICY 200 OK\r\nX-Icy: yes\r\nContent-Length: 3\r\n\r\nicy")
                        .await;
                } else if path == "/norange" {
                    let has_range = head.to_ascii_lowercase().contains("\nrange:");
                    let tag = if has_range { "ranged!" } else { "full200" };
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n{tag}");
                    let _ = s.write_all(resp.as_bytes()).await;
                } else if path == "/missing" {
                    let _ = s
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\nno")
                        .await;
                } else if path == "/slow" {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                } else if path == "/bigput" {
                    let cl: usize = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())?
                        })
                        .unwrap_or(0);
                    let mut body = buf[hdr_end..].to_vec();
                    while body.len() < cl {
                        let n = s.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&tmp[..n]);
                    }
                    ul_c.store(body.len(), Ordering::SeqCst);
                    *uh_c.lock().await = hex_lower(&Sha256::digest(&body[..cl.min(body.len())]));
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                }
            });
        }
    });

    // TLS HTTPS Server A2 -> redirects to plain HTTP Server B (test HTTPS->HTTP Referer suppression)
    let cert_p = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    let kp_tls = RcgenKeyPair::generate().unwrap();
    let cert_tls = cert_p.self_signed(&kp_tls).unwrap();
    let rustls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(cert_tls.der().to_vec())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp_tls.serialize_der())),
    )
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(rustls_cfg));
    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((s, _)) = tls_listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls_s) = acc.accept(s).await {
                    let mut tmp = [0u8; 2048];
                    let _ = tls_s.read(&mut tmp).await;
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://{addr_b}/from-https\r\nContent-Length: 0\r\n\r\n"
                    );
                    let _ = tls_s.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    // 1. Schemeless URL `localhost:<port>/schemeless` parity with system `curl`
    let schemeless_url = format!("localhost:{}/schemeless", addr_a.port());
    let out_rc = Command::new(rcurl_bin())
        .args(["-sS", &schemeless_url])
        .output()
        .unwrap();
    assert!(out_rc.status.success(), "{out_rc:?}");
    assert_eq!(out_rc.stdout, b"schemeles");
    let out_sys = Command::new("curl")
        .args(["-sS", &schemeless_url])
        .output()
        .unwrap();
    assert_eq!(out_sys.stdout, out_rc.stdout);

    // 2. Cross-origin redirect strips Basic, custom Authorization, Cookie, -b, and RFC 9421 HTTPSig unless --location-trusted
    let key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let out_strip = Command::new(rcurl_bin())
        .args([
            "-sSL",
            "-u",
            "alice:secret",
            "-b",
            "sid=xyz",
            "-H",
            "Authorization: Bearer tok",
            "-H",
            "Cookie: c=1",
            "--httpsig-algo",
            "hmac-sha256",
            "--httpsig-key",
            key_hex,
            "--httpsig-keyid",
            "k1",
            &format!("http://{addr_a}/redir"),
        ])
        .output()
        .unwrap();
    assert!(out_strip.status.success(), "{out_strip:?}");
    assert_eq!(out_strip.stdout, b"hopB");
    assert!(!saw_auth_b.load(Ordering::SeqCst));
    assert!(!saw_cookie_b.load(Ordering::SeqCst));
    assert!(!saw_sig_b.load(Ordering::SeqCst));

    // Now with --location-trusted, cross-origin DOES receive Authorization & Cookie
    let out_trusted = Command::new(rcurl_bin())
        .args([
            "-sSL",
            "--location-trusted",
            "-u",
            "alice:secret",
            "-b",
            "sid=xyz",
            &format!("http://{addr_a}/redir"),
        ])
        .output()
        .unwrap();
    assert!(out_trusted.status.success());
    assert!(saw_auth_b.load(Ordering::SeqCst));
    assert!(saw_cookie_b.load(Ordering::SeqCst));

    // 3. HTTPS -> HTTP Referer downgrade suppression
    saw_referer_b.store(false, Ordering::SeqCst);
    let out_ref = Command::new(rcurl_bin())
        .args([
            "-sSLk",
            "-e",
            ";auto",
            &format!("https://{tls_addr}/start"),
        ])
        .output()
        .unwrap();
    assert!(out_ref.status.success());
    assert!(!saw_referer_b.load(Ordering::SeqCst));

    // 4. TE + CL response smuggling rejection vs --raw
    let out_smug = Command::new(rcurl_bin())
        .args(["-sS", &format!("http://{addr_a}/smuggle")])
        .output()
        .unwrap();
    assert_eq!(out_smug.status.code(), Some(8));

    // 5. Decompression bomb blocked at decoded size > --max-filesize
    let out_bomb = Command::new(rcurl_bin())
        .args([
            "-sS",
            "--compressed",
            "--max-filesize",
            "1024",
            &format!("http://{addr_a}/bomb"),
        ])
        .output()
        .unwrap();
    assert_eq!(out_bomb.status.code(), Some(63));

    // 6. --http200-aliases via library API (ICY 200 OK)
    let mut cookies = CookieJar::default();
    let mut hsts = rcurl::hsts::HstsCache::default();
    let mut altsvc = rcurl::altsvc::AltSvcCache::default();
    let tracer = rcurl::trace::Tracer::new(
        rcurl::types::TraceMode::None,
        None,
        None,
        false,
        false,
        true,
        false,
    )
    .unwrap();
    let mut prog = rcurl::progress::ProgressReporter::new(
        rcurl::types::ProgressMode::None,
        true,
        false,
        tracer.clone(),
    );
    let mut icy_cfg = OperationConfig {
        http200_aliases: vec!["ICY 200 OK".to_string()],
        ..OperationConfig::default()
    };
    let icy_out = rcurl::http_client::execute_http_with_retries(
        &format!("http://{addr_a}/icy"),
        None,
        &icy_cfg,
        &mut cookies,
        &mut hsts,
        &mut altsvc,
        &tracer,
        &mut prog,
        0,
        0,
        0,
    )
    .await
    .unwrap();
    assert_eq!(icy_out.stats.http_code, 200);
    assert_eq!(icy_out.body, b"icy");
    icy_cfg.http200_aliases.clear();
    assert!(
        rcurl::http_client::execute_http_with_retries(
            &format!("http://{addr_a}/icy"),
            None,
            &icy_cfg,
            &mut cookies,
            &mut hsts,
            &mut altsvc,
            &tracer,
            &mut prog,
            0,
            0,
            0,
        )
        .await
        .is_err()
    );

    // 7. -C 0 vs -C - (missing file) vs -C 10 (RangeError 33 matching curl)
    let out_c0 = Command::new(rcurl_bin())
        .args(["-sS", "-C", "0", &format!("http://{addr_a}/norange")])
        .output()
        .unwrap();
    assert!(out_c0.status.success());
    assert_eq!(out_c0.stdout, b"full200");

    let tmp_dir = tempfile::tempdir().unwrap();
    let missing_out = tmp_dir.path().join("absent.bin");
    let out_cauto = Command::new(rcurl_bin())
        .args([
            "-sS",
            "-C",
            "-",
            "-o",
            missing_out.to_str().unwrap(),
            &format!("http://{addr_a}/norange"),
        ])
        .output()
        .unwrap();
    assert!(out_cauto.status.success());
    assert_eq!(std::fs::read(&missing_out).unwrap(), b"full200");

    let out_crange_rc = Command::new(rcurl_bin())
        .args(["-sS", "-C", "10", &format!("http://{addr_a}/norange")])
        .output()
        .unwrap();
    assert_eq!(out_crange_rc.status.code(), Some(33));
    let out_crange_sys = Command::new("curl")
        .args(["-sS", "-C", "10", &format!("http://{addr_a}/norange")])
        .output()
        .unwrap();
    assert_eq!(out_crange_sys.status.code(), Some(33));

    // 8. -Z --fail-early aborts slow peer immediately
    let t_start = Instant::now();
    let out_fe = Command::new(rcurl_bin())
        .args([
            "-sSZ",
            "--fail-early",
            "-f",
            &format!("http://{addr_a}/missing"),
            &format!("http://{addr_a}/slow"),
        ])
        .output()
        .unwrap();
    assert!(!out_fe.status.success());
    assert!(t_start.elapsed() < Duration::from_secs(2));

    // 9. >1 MiB streaming file upload over HTTP/1.1 & HTTP/2
    let big_file = tmp_dir.path().join("big.bin");
    let big_bytes: Vec<u8> = (0..1_300_000u32).map(|i| (i.wrapping_mul(31) % 251) as u8).collect();
    std::fs::write(&big_file, &big_bytes).unwrap();
    let expected_sha = hex_lower(&Sha256::digest(&big_bytes));
    let out_put = Command::new(rcurl_bin())
        .args([
            "-sS",
            "-T",
            big_file.to_str().unwrap(),
            &format!("http://{addr_a}/bigput"),
        ])
        .output()
        .unwrap();
    assert!(out_put.status.success());
    assert_eq!(uploaded_len.load(Ordering::SeqCst), big_bytes.len());
    assert_eq!(*uploaded_hash.lock().await, expected_sha);

    // HTTP/2 streaming >1 MiB upload
    let h2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h2_addr = h2_listener.local_addr().unwrap();
    let h2_got = Arc::new(tokio::sync::Mutex::new(String::new()));
    let h2_got_c = h2_got.clone();
    tokio::spawn(async move {
        if let Ok((s, _)) = h2_listener.accept().await {
            let mut conn = h2::server::handshake(s).await.unwrap();
            while let Some(Ok((mut req, mut respond))) = conn.accept().await {
                let h2_got_c = h2_got_c.clone();
                tokio::spawn(async move {
                    let mut recvd = Vec::new();
                    while let Some(Ok(chunk)) = req.body_mut().data().await {
                        let _ = req.body_mut().flow_control().release_capacity(chunk.len());
                        recvd.extend_from_slice(&chunk);
                    }
                    *h2_got_c.lock().await = hex_lower(&Sha256::digest(&recvd));
                    let _ = respond.send_response(
                        Response::builder().status(StatusCode::OK).body(()).unwrap(),
                        true,
                    );
                });
            }
        }
    });
    let mut h2_cfg = OperationConfig {
        http_version: rcurl::types::HttpVersionPref::Http2PriorKnowledge,
        continue_at: Some(ResumeOffset::Exact(0)),
        ..OperationConfig::default()
    };
    h2_cfg.limit_rate = None;
    let h2_res = rcurl::http_client::execute_http_with_retries(
        &format!("http://{h2_addr}/h2big"),
        Some(&big_file),
        &h2_cfg,
        &mut cookies,
        &mut hsts,
        &mut altsvc,
        &tracer,
        &mut prog,
        0,
        0,
        0,
    )
    .await
    .unwrap();
    assert_eq!(h2_res.stats.http_code, 200);
    assert_eq!(*h2_got.lock().await, expected_sha);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_ftp_pasv_guard_mail_sasl_and_rtsp() {
    let tracer = rcurl::trace::Tracer::new(
        rcurl::types::TraceMode::None,
        None,
        None,
        false,
        false,
        true,
        false,
    )
    .unwrap();

    // 1. FTP PASV spoof guard + FTP_ENTRY_PATH
    let ftp_ctrl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ftp_data = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ctrl_addr = ftp_ctrl.local_addr().unwrap();
    let data_port = ftp_data.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut cs, _) = ftp_ctrl.accept().await.unwrap();
        let _ = cs.write_all(b"220 rcurl-ftp\r\n").await;
        let mut buf = [0u8; 512];
        loop {
            let n = cs.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            for line in String::from_utf8_lossy(&buf[..n]).lines() {
                let up = line.trim().to_ascii_uppercase();
                if up.starts_with("USER ") {
                    let _ = cs.write_all(b"331 Password\r\n").await;
                } else if up.starts_with("PASS ") {
                    let _ = cs.write_all(b"230 Logged in\r\n").await;
                } else if up == "PWD" {
                    let _ = cs.write_all(b"257 \"/home/rcurl\" is current\r\n").await;
                } else if up.starts_with("TYPE ") {
                    let _ = cs.write_all(b"200 OK\r\n").await;
                } else if up == "EPSV" {
                    let _ = cs.write_all(b"500 Unsupported\r\n").await;
                } else if up == "PASV" {
                    // Intentionally advertise spoofed IP 192.0.2.99 on the real data port!
                    let reply = format!(
                        "227 Entering Passive Mode (192,0,2,99,{},{})\r\n",
                        data_port >> 8,
                        data_port & 0xff
                    );
                    let _ = cs.write_all(reply.as_bytes()).await;
                } else if up.starts_with("SIZE ") {
                    let _ = cs.write_all(b"213 10\r\n").await;
                } else if up.starts_with("RETR ") {
                    let _ = cs.write_all(b"150 Opening data\r\n").await;
                    let (mut ds, _) = ftp_data.accept().await.unwrap();
                    let _ = ds.write_all(b"ftp-safe!\n").await;
                    drop(ds);
                    let _ = cs.write_all(b"226 Transfer complete\r\n").await;
                } else if up == "QUIT" {
                    let _ = cs.write_all(b"221 Bye\r\n").await;
                    return;
                } else {
                    let _ = cs.write_all(b"200 OK\r\n").await;
                }
            }
        }
    });
    let mut ftp_stats = TransferStats::default();
    let mut ftp_prog = rcurl::progress::ProgressReporter::new(
        rcurl::types::ProgressMode::None,
        true,
        false,
        tracer.clone(),
    );
    let ftp_resp = rcurl::ftp::execute_ftp(
        &Url::parse(&format!("ftp://user:pass@{ctrl_addr}/file.txt")).unwrap(),
        &OperationConfig::default(),
        None,
        &tracer,
        &mut ftp_prog,
        &mut ftp_stats,
    )
    .await
    .unwrap();
    assert_eq!(ftp_resp.body, b"ftp-safe!\n");
    assert_eq!(ftp_stats.ftp_entry_path.as_deref(), Some("/home/rcurl"));

    // 2. SMTP SCRAM-SHA-256 server + verifier check
    let smtp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smtp_addr = smtp_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = smtp_listener.accept().await.unwrap();
        let _ = s.write_all(b"220 smtp.local ESMTP\r\n").await;
        let mut buf = [0u8; 1024];
        let mut n = s.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("EHLO"));
        let _ = s
            .write_all(b"250-smtp.local\r\n250 AUTH SCRAM-SHA-256 PLAIN\r\n")
            .await;

        n = s.read(&mut buf).await.unwrap();
        let auth_cmd = String::from_utf8_lossy(&buf[..n]).trim().to_string();
        assert_eq!(auth_cmd, "AUTH SCRAM-SHA-256");
        let _ = s.write_all(b"334 \r\n").await;

        n = s.read(&mut buf).await.unwrap();
        let c1_b64 = String::from_utf8_lossy(&buf[..n]).trim().to_string();
        let c1 = String::from_utf8(base64::engine::general_purpose::STANDARD.decode(c1_b64).unwrap())
            .unwrap();
        let c1_bare = c1.strip_prefix("n,,").unwrap();
        let c_nonce = c1_bare
            .split(',')
            .find_map(|p| p.strip_prefix("r="))
            .unwrap();
        let comb_nonce = format!("{c_nonce}srvNonce99");
        let salt = b"somesalt";
        let salt_b64 = base64::engine::general_purpose::STANDARD.encode(salt);
        let s1 = format!("r={comb_nonce},s={salt_b64},i=4096");
        let _ = s
            .write_all(
                format!(
                    "334 {}\r\n",
                    base64::engine::general_purpose::STANDARD.encode(s1.as_bytes())
                )
                .as_bytes(),
            )
            .await;

        n = s.read(&mut buf).await.unwrap();
        let c2_b64 = String::from_utf8_lossy(&buf[..n]).trim().to_string();
        let c2 = String::from_utf8(base64::engine::general_purpose::STANDARD.decode(c2_b64).unwrap())
            .unwrap();
        let (no_proof, proof_kv) = c2.rsplit_once(",p=").unwrap();
        let got_proof = base64::engine::general_purpose::STANDARD
            .decode(proof_kv)
            .unwrap();

        let mut s_one = salt.to_vec();
        s_one.extend_from_slice(&1u32.to_be_bytes());
        let mut m0 = Hmac::<Sha256>::new_from_slice(b"hunter2").unwrap();
        m0.update(&s_one);
        let mut u = m0.finalize().into_bytes().to_vec();
        let mut salted = u.clone();
        for _ in 1..4096 {
            let mut mi = Hmac::<Sha256>::new_from_slice(b"hunter2").unwrap();
            mi.update(&u);
            u = mi.finalize().into_bytes().to_vec();
            for (a, b) in salted.iter_mut().zip(u.iter()) {
                *a ^= *b;
            }
        }
        let mut mk = Hmac::<Sha256>::new_from_slice(&salted).unwrap();
        mk.update(b"Client Key");
        let client_key = mk.finalize().into_bytes().to_vec();
        let stored_key = Sha256::digest(&client_key);
        let auth_msg = format!("{c1_bare},{s1},{no_proof}");
        let mut ms = Hmac::<Sha256>::new_from_slice(&stored_key).unwrap();
        ms.update(auth_msg.as_bytes());
        let client_sig = ms.finalize().into_bytes().to_vec();
        let exp_proof: Vec<u8> = client_key
            .iter()
            .zip(client_sig.iter())
            .map(|(a, b)| a ^ b)
            .collect();
        assert_eq!(got_proof, exp_proof);

        let mut msk = Hmac::<Sha256>::new_from_slice(&salted).unwrap();
        msk.update(b"Server Key");
        let srv_key = msk.finalize().into_bytes().to_vec();
        let mut mss = Hmac::<Sha256>::new_from_slice(&srv_key).unwrap();
        mss.update(auth_msg.as_bytes());
        let srv_sig = mss.finalize().into_bytes().to_vec();
        let s2 = format!(
            "v={}",
            base64::engine::general_purpose::STANDARD.encode(&srv_sig)
        );
        let _ = s
            .write_all(
                format!(
                    "334 {}\r\n",
                    base64::engine::general_purpose::STANDARD.encode(s2.as_bytes())
                )
                .as_bytes(),
            )
            .await;

        n = s.read(&mut buf).await.unwrap();
        assert_eq!(String::from_utf8_lossy(&buf[..n]).trim(), "");
        let _ = s.write_all(b"235 Authentication successful\r\n").await;
        n = s.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("MAIL FROM:"));
        let _ = s.write_all(b"250 OK\r\n").await;
        n = s.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("RCPT TO:"));
        let _ = s.write_all(b"250 OK\r\n").await;
        let _ = s.read(&mut buf).await.unwrap();
        let _ = s.write_all(b"354 End with .\r\n").await;
        let _ = s.read(&mut buf).await.unwrap();
        let _ = s.write_all(b"250 Queued\r\n").await;
    });
    let mut smtp_cfg = OperationConfig {
        mail_from: Some("a@b.c".into()),
        mail_rcpt: vec!["x@y.z".into()],
        ..OperationConfig::default()
    };
    smtp_cfg.userpwd = Some("bob:hunter2".into());
    let mut smtp_stats = TransferStats::default();
    let smtp_res = rcurl::mail::execute_smtp(
        &Url::parse(&format!("smtp://{smtp_addr}")).unwrap(),
        &smtp_cfg,
        Some(b"Subject: hi\r\n\r\nscram"),
        &tracer,
        &mut smtp_stats,
    )
    .await
    .unwrap();
    assert_eq!(smtp_res.status_code, 250);

    // 3. POP3 DIGEST-MD5 exchange
    let pop_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pop_addr = pop_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = pop_listener.accept().await.unwrap();
        let _ = s.write_all(b"+OK pop3.local\r\n").await;
        let mut buf = [0u8; 1024];
        let mut n = s.read(&mut buf).await.unwrap();
        assert_eq!(String::from_utf8_lossy(&buf[..n]).trim(), "CAPA");
        let _ = s.write_all(b"+OK\r\nSASL DIGEST-MD5\r\n.\r\n").await;
        n = s.read(&mut buf).await.unwrap();
        assert_eq!(String::from_utf8_lossy(&buf[..n]).trim(), "AUTH DIGEST-MD5");

        let chal = r#"realm="mail.test",nonce="nonce123",qop="auth",charset=utf-8,algorithm=md5-sess"#;
        let _ = s
            .write_all(
                format!(
                    "+ {}\r\n",
                    base64::engine::general_purpose::STANDARD.encode(chal.as_bytes())
                )
                .as_bytes(),
            )
            .await;

        n = s.read(&mut buf).await.unwrap();
        let ans_raw = String::from_utf8(
            base64::engine::general_purpose::STANDARD
                .decode(String::from_utf8_lossy(&buf[..n]).trim())
                .unwrap(),
        )
        .unwrap();
        let mut kvs: HashMap<String, String> = HashMap::new();
        for part in ans_raw.split(',') {
            if let Some((k, v)) = part.split_once('=') {
                kvs.insert(k.trim().to_string(), v.trim().trim_matches('"').to_string());
            }
        }
        assert_eq!(kvs.get("username").map(String::as_str), Some("popuser"));
        let uri = kvs.get("digest-uri").unwrap();
        let cnonce = kvs.get("cnonce").unwrap();
        let nc = kvs.get("nc").unwrap();
        let mut h_urp = Md5::new();
        h_urp.update(b"popuser:mail.test:poppass");
        let mut a1 = Md5::new();
        a1.update(h_urp.finalize());
        a1.update(format!(":nonce123:{cnonce}").as_bytes());
        let ha1 = hex_lower(&a1.finalize());
        let ha2 = hex_lower(&Md5::digest(format!("AUTHENTICATE:{uri}").as_bytes()));
        let exp_resp = hex_lower(&Md5::digest(
            format!("{ha1}:nonce123:{nc}:{cnonce}:auth:{ha2}").as_bytes(),
        ));
        assert_eq!(kvs.get("response").unwrap(), &exp_resp);
        let ha2_srv = hex_lower(&Md5::digest(format!(":{uri}").as_bytes()));
        let rspauth = hex_lower(&Md5::digest(
            format!("{ha1}:nonce123:{nc}:{cnonce}:auth:{ha2_srv}").as_bytes(),
        ));
        let _ = s
            .write_all(
                format!(
                    "+ {}\r\n",
                    base64::engine::general_purpose::STANDARD
                        .encode(format!("rspauth={rspauth}").as_bytes())
                )
                .as_bytes(),
            )
            .await;

        n = s.read(&mut buf).await.unwrap();
        assert_eq!(String::from_utf8_lossy(&buf[..n]).trim(), "");
        let _ = s.write_all(b"+OK authenticated\r\n").await;
        n = s.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("RETR 1"));
        let _ = s.write_all(b"+OK 4 octets\r\nbody\r\n.\r\n").await;
    });
    let pop_cfg = OperationConfig {
        userpwd: Some("popuser:poppass".into()),
        ..OperationConfig::default()
    };
    let mut pop_stats = TransferStats::default();
    let pop_res = rcurl::mail::execute_pop3(
        &Url::parse(&format!("pop3://{pop_addr}/1")).unwrap(),
        &pop_cfg,
        &tracer,
        &mut pop_stats,
    )
    .await
    .unwrap();
    assert_eq!(pop_res.body, b"body\r\n");

    // 4. RTSP options + CSeq/Session tracking
    let rtsp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rtsp_addr = rtsp_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = rtsp_listener.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let n = s.read(&mut buf).await.unwrap();
        let req = String::from_utf8_lossy(&buf[..n]).to_string();
        assert!(req.starts_with("SETUP rtsp://stream/track1 RTSP/1.0\r\n"));
        assert!(req.contains("CSeq: 5\r\n"));
        assert!(req.contains("Transport: RTP/AVP;unicast;client_port=8000-8001\r\n"));
        let _ = s
            .write_all(b"RTSP/1.0 200 OK\r\nCSeq: 5\r\nSession: SESS42;timeout=60\r\nContent-Length: 0\r\n\r\n")
            .await;
    });
    let rtsp_cfg = OperationConfig {
        rtsp_request: Some(4), // SETUP
        rtsp_stream_uri: Some("rtsp://stream/track1".into()),
        rtsp_transport: Some("RTP/AVP;unicast;client_port=8000-8001".into()),
        rtsp_client_cseq: Some(5),
        ..OperationConfig::default()
    };
    let mut rtsp_stats = TransferStats::default();
    let rtsp_res = execute_rtsp_wrap(&rtsp_addr, &rtsp_cfg, &tracer, &mut rtsp_stats).await;
    assert_eq!(rtsp_res, 200);
    assert_eq!(rtsp_stats.rtsp_session_id.as_deref(), Some("SESS42"));
    assert_eq!(rtsp_stats.rtsp_client_cseq, 6);
    assert_eq!(rtsp_stats.rtsp_cseq_recv, 5);
}

async fn execute_rtsp_wrap(
    addr: &std::net::SocketAddr,
    cfg: &OperationConfig,
    tracer: &rcurl::trace::Tracer,
    stats: &mut TransferStats,
) -> u16 {
    let url = Url::parse(&format!("rtsp://{addr}/media")).unwrap();
    rcurl::simple_protos::execute_rtsp(&url, cfg, None, tracer, stats)
        .await
        .unwrap()
        .status_code
}

static CB_FREED: AtomicUsize = AtomicUsize::new(0);
static CB_SEEKED: AtomicUsize = AtomicUsize::new(0);
static NOTIFY_COUNT: AtomicUsize = AtomicUsize::new(0);

#[derive(Default)]
struct MimeCbState {
    pos: usize,
    payload: &'static [u8],
}

unsafe extern "C" fn test_mime_read(
    buf: *mut c_char,
    size: usize,
    nmemb: usize,
    userp: *mut c_void,
) -> usize {
    let st = unsafe { &mut *(userp as *mut MimeCbState) };
    let cap = size * nmemb;
    if st.pos >= st.payload.len() {
        return 0;
    }
    let n = (st.payload.len() - st.pos).min(cap);
    unsafe {
        ptr::copy_nonoverlapping(
            st.payload[st.pos..].as_ptr() as *const c_char,
            buf,
            n,
        );
    }
    st.pos += n;
    n
}

unsafe extern "C" fn test_mime_seek(userp: *mut c_void, offset: i64, _origin: c_int) -> c_int {
    let st = unsafe { &mut *(userp as *mut MimeCbState) };
    st.pos = offset.max(0) as usize;
    CB_SEEKED.fetch_add(1, Ordering::SeqCst);
    0
}

unsafe extern "C" fn test_mime_free(userp: *mut c_void) {
    if !userp.is_null() {
        CB_FREED.fetch_add(1, Ordering::SeqCst);
        unsafe { drop(Box::from_raw(userp as *mut MimeCbState)) };
    }
}

unsafe extern "C" fn capture_write(
    ptr: *mut c_char,
    size: usize,
    nmemb: usize,
    userdata: *mut c_void,
) -> usize {
    let vec = unsafe { &mut *(userdata as *mut Vec<u8>) };
    let total = size * nmemb;
    vec.extend_from_slice(unsafe { std::slice::from_raw_parts(ptr as *const u8, total) });
    total
}

unsafe extern "C" fn multi_notify_cb(
    _m: *mut c_void,
    notification: c_uint,
    _easy: *mut c_void,
    _userdata: *mut c_void,
) {
    if notification == 1 {
        NOTIFY_COUNT.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn live_ffi_mime_callbacks_headers_and_multi_parity() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (addr, cap_zero, cap_bin, cap_mime) = rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cap_zero = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let cap_bin = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let cap_mime = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let zc = cap_zero.clone();
        let bc = cap_bin.clone();
        let mc = cap_mime.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let zc = zc.clone();
                let bc = bc.clone();
                let mc = mc.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let hdr_end = loop {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                        let n = s.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    };
                    let head = String::from_utf8_lossy(&buf[..hdr_end]).to_string();
                    let cl: usize = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())?
                        })
                        .unwrap_or(0);
                    let mut body = buf[hdr_end..].to_vec();
                    while body.len() < cl {
                        let n = s.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&tmp[..n]);
                    }
                    let path = head
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    if path == "/formzero" {
                        *zc.lock().unwrap() = body;
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
                    } else if path == "/formbin" {
                        *bc.lock().unwrap() = body;
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
                    } else if path == "/mimeadv" {
                        *mc.lock().unwrap() = body;
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
                    } else if path == "/h1" {
                        let resp = format!(
                            "HTTP/1.1 302 Found\r\nLocation: http://{addr}/h2\r\nX-Hop: first\r\nContent-Length: 0\r\n\r\n"
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else {
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nX-Hop: final\r\nContent-Length: 4\r\n\r\ndone",
                            )
                            .await;
                    }
                });
            }
        });
        (addr, cap_zero, cap_bin, cap_mime)
    });

    unsafe {
        curl_global_init(CURL_GLOBAL_DEFAULT);

        // 1. curl_formadd 0-length CONTENTSLENGTH on non-empty buffer + non-UTF8 binary \x00\xfe
        let easy = curl_easy_init();
        let mut head: *mut c_void = ptr::null_mut();
        let mut tail: *mut c_void = ptr::null_mut();
        let non_empty_cstr = c"IGNORED";
        assert_eq!(
            curl_formadd(
                &mut head,
                &mut tail,
                1 as c_int,
                c"z".as_ptr(),
                4 as c_int,
                non_empty_cstr.as_ptr(),
                6 as c_int,
                0 as c_long,
                17 as c_int,
            ),
            0
        );
        let url_z = CString::new(format!("http://{addr}/formzero")).unwrap();
        let mut out_z = Vec::<u8>::new();
        assert_eq!(curl_easy_setopt(easy, 10002, url_z.as_ptr()), 0);
        assert_eq!(curl_easy_setopt(easy, 10024, head), 0);
        assert_eq!(
            curl_easy_setopt(easy, 20011, capture_write as *const c_void),
            0
        );
        assert_eq!(
            curl_easy_setopt(easy, 10001, &mut out_z as *mut Vec<u8> as *mut c_void),
            0
        );
        assert_eq!(curl_easy_perform(easy), 0);
        curl_formfree(head);
        assert!(!cap_zero.lock().unwrap().windows(7).any(|w| w == b"IGNORED"));

        // Non-UTF8 \x00\xfe preservation
        let mut h2: *mut c_void = ptr::null_mut();
        let mut t2: *mut c_void = ptr::null_mut();
        let bin: [u8; 5] = *b"ab\x00\xfez";
        assert_eq!(
            curl_formadd(
                &mut h2,
                &mut t2,
                1 as c_int,
                c"b".as_ptr(),
                4 as c_int,
                bin.as_ptr() as *const c_char,
                6 as c_int,
                5 as c_long,
                17 as c_int,
            ),
            0
        );
        let url_b = CString::new(format!("http://{addr}/formbin")).unwrap();
        assert_eq!(curl_easy_setopt(easy, 10002, url_b.as_ptr()), 0);
        assert_eq!(curl_easy_setopt(easy, 10024, h2), 0);
        assert_eq!(curl_easy_perform(easy), 0);
        curl_formfree(h2);
        assert!(cap_bin.lock().unwrap().windows(5).any(|w| w == bin));
        curl_easy_cleanup(easy);

        // 2. curl_mime_encoder + curl_mime_data_cb + curl_mime_subparts
        CB_FREED.store(0, Ordering::SeqCst);
        CB_SEEKED.store(0, Ordering::SeqCst);
        let easy2 = curl_easy_init();
        let root_mime = curl_mime_init(easy2);
        let part_cb = curl_mime_addpart(root_mime);
        assert_eq!(curl_mime_name(part_cb, c"cb_b64".as_ptr()), 0);
        assert_eq!(curl_mime_encoder(part_cb, c"base64".as_ptr()), 0);
        let cb_state = Box::into_raw(Box::new(MimeCbState {
            pos: 0,
            payload: b"stream\x00cb",
        }));
        assert_eq!(
            curl_mime_data_cb(
                part_cb,
                9,
                test_mime_read as *const c_void,
                test_mime_seek as *const c_void,
                test_mime_free as *const c_void,
                cb_state as *mut c_void,
            ),
            0
        );
        let part_nest = curl_mime_addpart(root_mime);
        let sub_mime = curl_mime_init(easy2);
        let sub_part = curl_mime_addpart(sub_mime);
        assert_eq!(curl_mime_name(sub_part, c"inner_qp".as_ptr()), 0);
        assert_eq!(curl_mime_type(sub_part, c"text/plain".as_ptr()), 0);
        assert_eq!(curl_mime_encoder(sub_part, c"quoted-printable".as_ptr()), 0);
        assert_eq!(curl_mime_data(sub_part, c"x=y".as_ptr(), 3), 0);
        assert_eq!(curl_mime_subparts(part_nest, sub_mime), 0);

        let url_m = CString::new(format!("http://{addr}/mimeadv")).unwrap();
        let mut out_m = Vec::<u8>::new();
        assert_eq!(curl_easy_setopt(easy2, 10002, url_m.as_ptr()), 0);
        assert_eq!(curl_easy_setopt(easy2, 10269, root_mime), 0);
        assert_eq!(
            curl_easy_setopt(easy2, 20011, capture_write as *const c_void),
            0
        );
        assert_eq!(
            curl_easy_setopt(easy2, 10001, &mut out_m as *mut Vec<u8> as *mut c_void),
            0
        );
        assert_eq!(curl_easy_perform(easy2), 0);
        curl_mime_free(root_mime);
        assert_eq!(CB_FREED.load(Ordering::SeqCst), 1);
        assert!(CB_SEEKED.load(Ordering::SeqCst) >= 1);
        let captured = String::from_utf8_lossy(&cap_mime.lock().unwrap()).to_string();
        assert!(captured.contains("Content-Transfer-Encoding: base64\r\n"));
        assert!(captured.contains("c3RyZWFtAGNi"));
        assert!(captured.contains("Content-Type: multipart/mixed; boundary="));
        assert!(captured.contains("x=3Dy"));
        curl_easy_cleanup(easy2);

        // 3. Multi-request curl_easy_header + CURLINFO_TLS_SSL_PTR + HTTP200ALIASES + multi notify
        let e3 = curl_easy_init();
        let u_redir = CString::new(format!("http://{addr}/h1")).unwrap();
        let mut out3 = Vec::<u8>::new();
        let aliases = curl_slist_append(ptr::null_mut(), c"ICY 200 OK".as_ptr());
        assert_eq!(curl_easy_setopt(e3, 10002, u_redir.as_ptr()), 0);
        assert_eq!(curl_easy_setopt(e3, 52, 1 as c_long), 0);
        assert_eq!(curl_easy_setopt(e3, 10104, aliases), 0);
        assert_eq!(
            curl_easy_setopt(e3, 20011, capture_write as *const c_void),
            0
        );
        assert_eq!(
            curl_easy_setopt(e3, 10001, &mut out3 as *mut Vec<u8> as *mut c_void),
            0
        );
        assert_eq!(curl_easy_perform(e3), 0);
        assert_eq!(out3, b"done");

        let mut hdr_ptr: *mut CurlHeader = ptr::null_mut();
        assert_eq!(
            curl_easy_header(e3, c"X-Hop".as_ptr(), 0, 1, 0, &mut hdr_ptr),
            0
        );
        assert_eq!(
            CStr::from_ptr((*hdr_ptr).value).to_string_lossy(),
            "first"
        );
        assert_eq!(
            curl_easy_header(e3, c"X-Hop".as_ptr(), 0, 1, -1, &mut hdr_ptr),
            0
        );
        assert_eq!(
            CStr::from_ptr((*hdr_ptr).value).to_string_lossy(),
            "final"
        );
        assert_eq!(
            curl_easy_header(e3, c"X-Hop".as_ptr(), 0, 1, 9, &mut hdr_ptr),
            4 // CURLHE_NOREQUEST
        );
        assert!(!curl_easy_nextheader(e3, 1, -1, ptr::null_mut()).is_null());

        #[repr(C)]
        struct TlsInfo {
            backend: c_int,
            internals: *mut c_void,
        }
        let mut tls_info: *const TlsInfo = ptr::null();
        assert_eq!(curl_easy_getinfo(e3, 0x40002d, &mut tls_info), 0);
        assert_eq!((*tls_info).backend, 0);

        let multi = curl_multi_init();
        NOTIFY_COUNT.store(0, Ordering::SeqCst);
        assert_eq!(curl_multi_setopt(multi, 13, 2 as c_long), 0);
        assert_eq!(
            curl_multi_setopt(multi, 20018, multi_notify_cb as *const c_void),
            0
        );
        assert_eq!(curl_multi_notify_enable(multi, 1), 0);

        let e4 = curl_easy_init();
        let u_h2 = CString::new(format!("http://{addr}/h2")).unwrap();
        let mut out4 = Vec::<u8>::new();
        assert_eq!(curl_easy_setopt(e4, 10002, u_h2.as_ptr()), 0);
        assert_eq!(
            curl_easy_setopt(e4, 20011, capture_write as *const c_void),
            0
        );
        assert_eq!(
            curl_easy_setopt(e4, 10001, &mut out4 as *mut Vec<u8> as *mut c_void),
            0
        );
        assert_eq!(curl_multi_add_handle(multi, e4), 0);
        let mut added: i64 = 0;
        assert_eq!(curl_multi_get_offt(multi, 5, &mut added), 0);
        assert_eq!(added, 1);

        let mut running: c_int = 0;
        assert_eq!(curl_multi_perform(multi, &mut running), 0);
        assert_eq!(running, 0);
        assert_eq!(NOTIFY_COUNT.load(Ordering::SeqCst), 1);
        let mut left: c_int = 0;
        let msg: *mut CurlMsg = curl_multi_info_read(multi, &mut left);
        assert!(!msg.is_null());
        assert_eq!((*msg).data.result, 0);
        assert_eq!(out4, b"done");

        curl_multi_remove_handle(multi, e4);
        curl_multi_cleanup(multi);
        curl_easy_cleanup(e4);
        curl_slist_free_all(aliases);
        curl_easy_cleanup(e3);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_runtime_options_and_protocols_parity() {
    let tmp_dir = tempfile::tempdir().unwrap();

    // 1. --max-send-speed throttling + --keep-sending-on-error (abort vs keep sending)
    let big_len = 196_608usize;
    let payload_file = tmp_dir.path().join("upload192k.bin");
    std::fs::write(&payload_file, vec![b'Z'; big_len]).unwrap();

    let early_bytes_abort = Arc::new(AtomicUsize::new(0));
    let early_bytes_keep = Arc::new(AtomicUsize::new(0));
    let srv_abort = early_bytes_abort.clone();
    let srv_keep = early_bytes_keep.clone();
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = http_listener.accept().await else {
                break;
            };
            let srv_abort = srv_abort.clone();
            let srv_keep = srv_keep.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let hdr_end = loop {
                    let n = tcp.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break p + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..hdr_end]).to_string();
                let first = head.lines().next().unwrap_or("");
                let mut body_recvd = buf.len() - hdr_end;
                let cl: usize = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())?
                    })
                    .unwrap_or(0);

                if first.contains("/early-abort") {
                    // Send immediate 413 error while client is uploading
                    let _ = tcp
                        .write_all(b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 3\r\nConnection: close\r\n\r\nerr")
                        .await;
                    let _ = tcp.flush().await;
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    while let Ok(Ok(n)) =
                        tokio::time::timeout(Duration::from_millis(60), tcp.read(&mut tmp)).await
                    {
                        if n == 0 {
                            break;
                        }
                        body_recvd += n;
                    }
                    srv_abort.store(body_recvd, Ordering::SeqCst);
                } else if first.contains("/early-keep") {
                    let _ = tcp
                        .write_all(b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 4\r\nConnection: close\r\n\r\nkept")
                        .await;
                    let _ = tcp.flush().await;
                    while body_recvd < cl {
                        let n = tcp.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        body_recvd += n;
                    }
                    srv_keep.store(body_recvd, Ordering::SeqCst);
                } else {
                    while body_recvd < cl {
                        let n = tcp.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        body_recvd += n;
                    }
                    let _ = tcp
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                        .await;
                }
            });
        }
    });

    // Throttled 24 KiB upload via CLI `--limit-rate 16384` and C FFI `CURLOPT_MAX_SEND_SPEED_LARGE` -> expect >= 650 ms each
    let throttle_file = tmp_dir.path().join("throttle24k.bin");
    let thr_bytes = vec![b'T'; 24_576];
    std::fs::write(&throttle_file, &thr_bytes).unwrap();
    let t0 = Instant::now();
    let out_thr = Command::new(rcurl_bin())
        .args([
            "-sS",
            "--limit-rate",
            "16384",
            "-T",
            throttle_file.to_str().unwrap(),
            &format!("http://{http_addr}/upload"),
        ])
        .output()
        .unwrap();
    assert!(
        out_thr.status.success(),
        "throttled upload failed: code={:?} stderr={}",
        out_thr.status.code(),
        String::from_utf8_lossy(&out_thr.stderr)
    );
    assert_eq!(out_thr.stdout, b"ok");
    assert!(t0.elapsed() >= Duration::from_millis(650));

    unsafe {
        unsafe extern "C" fn max_send_read(
            buf: *mut c_char,
            size: usize,
            nmemb: usize,
            userp: *mut c_void,
        ) -> usize {
            let st = unsafe { &mut *(userp as *mut (&[u8], usize)) };
            let cap = size * nmemb;
            if st.1 >= st.0.len() {
                return 0;
            }
            let n = cap.min(st.0.len() - st.1);
            unsafe { ptr::copy_nonoverlapping(st.0[st.1..].as_ptr() as *const c_char, buf, n) };
            st.1 += n;
            n
        }
        unsafe extern "C" fn max_send_write(
            ptr: *mut c_char,
            size: usize,
            nmemb: usize,
            userp: *mut c_void,
        ) -> usize {
            let out = unsafe { &mut *(userp as *mut Vec<u8>) };
            let n = size * nmemb;
            out.extend_from_slice(unsafe { std::slice::from_raw_parts(ptr as *const u8, n) });
            n
        }
        let ems = curl_easy_init();
        let u_ms = CString::new(format!("http://{http_addr}/upload")).unwrap();
        let mut rstate: (&[u8], usize) = (&thr_bytes, 0);
        let mut wout = Vec::<u8>::new();
        assert_eq!(curl_easy_setopt(ems, 10002, u_ms.as_ptr()), 0);
        assert_eq!(curl_easy_setopt(ems, 46, 1 as c_long), 0); // UPLOAD
        assert_eq!(curl_easy_setopt(ems, 30115, thr_bytes.len() as i64), 0); // INFILESIZE_LARGE
        assert_eq!(curl_easy_setopt(ems, 30145, 16384i64), 0); // CURLOPT_MAX_SEND_SPEED_LARGE
        assert_eq!(curl_easy_setopt(ems, 20012, max_send_read as *const c_void), 0);
        assert_eq!(curl_easy_setopt(ems, 10009, &mut rstate as *mut (&[u8], usize) as *mut c_void), 0);
        assert_eq!(curl_easy_setopt(ems, 20011, max_send_write as *const c_void), 0);
        assert_eq!(curl_easy_setopt(ems, 10001, &mut wout as *mut Vec<u8> as *mut c_void), 0);
        let t_ffi = Instant::now();
        assert_eq!(curl_easy_perform(ems), 0);
        assert!(t_ffi.elapsed() >= Duration::from_millis(650));
        assert_eq!(wout, b"ok");
        curl_easy_cleanup(ems);
    }

    // Early abort without --keep-sending-on-error vs full send with --keep-sending-on-error
    let out_ea = Command::new(rcurl_bin())
        .args([
            "-sS",
            "-T",
            payload_file.to_str().unwrap(),
            &format!("http://{http_addr}/early-abort"),
        ])
        .output()
        .unwrap();
    assert!(out_ea.status.success());
    assert_eq!(out_ea.stdout, b"err");
    assert!(early_bytes_abort.load(Ordering::SeqCst) < big_len);

    let out_ek = Command::new(rcurl_bin())
        .args([
            "-sS",
            "--keep-sending-on-error",
            "-T",
            payload_file.to_str().unwrap(),
            &format!("http://{http_addr}/early-keep"),
        ])
        .output()
        .unwrap();
    assert!(
        out_ek.status.success(),
        "keep-sending failed: code={:?} stderr={}",
        out_ek.status.code(),
        String::from_utf8_lossy(&out_ek.stderr)
    );
    assert_eq!(out_ek.stdout, b"kept");
    assert_eq!(early_bytes_keep.load(Ordering::SeqCst), big_len);

    // 2. IMAP --upload-flags + silent server_response_timeout
    let imap_append_line = Arc::new(tokio::sync::Mutex::new(String::new()));
    let imap_append_c = imap_append_line.clone();
    let imap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let imap_addr = imap_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = imap_listener.accept().await {
            let _ = s.write_all(b"* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN] ready\r\n").await;
            let mut buf = Vec::new();
            let mut tmp = [0u8; 2048];
            let mut logged_in = false;
            loop {
                let n = s.read(&mut tmp).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                let text = String::from_utf8_lossy(&buf).to_string();
                if text.contains(" CAPABILITY") && text.contains("\r\n") {
                    let tag = text.split_whitespace().next().unwrap_or("A1").to_string();
                    let _ = s
                        .write_all(format!("* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\n{tag} OK CAPABILITY\r\n").as_bytes())
                        .await;
                    buf.clear();
                } else if !logged_in && text.contains(" AUTHENTICATE ") && text.contains("\r\n") {
                    let tag = text.split_whitespace().next().unwrap_or("A1").to_string();
                    if text.contains("PLAIN ") {
                        let _ = s.write_all(format!("{tag} OK AUTH\r\n").as_bytes()).await;
                    } else {
                        let _ = s.write_all(b"+ \r\n").await;
                        buf.clear();
                        while !buf.contains(&b'\n') {
                            let m = s.read(&mut tmp).await.unwrap_or(0);
                            if m == 0 {
                                break;
                            }
                            buf.extend_from_slice(&tmp[..m]);
                        }
                        let _ = s.write_all(format!("{tag} OK AUTH\r\n").as_bytes()).await;
                    }
                    buf.clear();
                    logged_in = true;
                } else if !logged_in && text.contains(" LOGIN ") {
                    let tag = text.split_whitespace().next().unwrap_or("A1");
                    let _ = s.write_all(format!("{tag} OK LOGIN\r\n").as_bytes()).await;
                    buf.clear();
                    logged_in = true;
                } else if logged_in && text.contains(" APPEND ") && text.contains("\r\n") {
                    let line = text.lines().next().unwrap_or("").to_string();
                    let tag = line.split_whitespace().next().unwrap_or("A2").to_string();
                    *imap_append_c.lock().await = line;
                    let _ = s.write_all(b"+ Ready\r\n").await;
                    buf.clear();
                    // Read literal + CRLF
                    while !String::from_utf8_lossy(&buf).contains("mail-body\r\n") {
                        let m = s.read(&mut tmp).await.unwrap_or(0);
                        if m == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..m]);
                    }
                    let _ = s.write_all(format!("{tag} OK APPEND completed\r\n").as_bytes()).await;
                    let _ = s.shutdown().await;
                    break;
                }
            }
        }
    });
    let mail_file = tmp_dir.path().join("msg.eml");
    std::fs::write(&mail_file, b"Subject: Hi\r\n\r\nmail-body").unwrap();
    let out_imap = Command::new(rcurl_bin())
        .args([
            "-sS",
            "-u",
            "user:pass",
            "-T",
            mail_file.to_str().unwrap(),
            "--upload-flags",
            "seen,flagged",
            &format!("imap://{imap_addr}/INBOX"),
        ])
        .output()
        .unwrap();
    assert!(out_imap.status.success());
    let seen_append = imap_append_line.lock().await.clone();
    assert!(seen_append.contains("APPEND \"INBOX\" (\\Flagged \\Seen) {"));

    let hang_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hang_addr = hang_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((_s, _)) = hang_listener.accept().await {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
    let out_hang = Command::new(rcurl_bin())
        .args([
            "-sS",
            "--server-response-timeout",
            "1",
            &format!("ftp://{hang_addr}/a.txt"),
        ])
        .output()
        .unwrap();
    assert_eq!(out_hang.status.code(), Some(28));

    // 3. FTP WILDCARDMATCH + CHUNK_BGN/CHUNK_END/FNMATCH callbacks
    let ftp_ctrl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ftp_ctrl_addr = ftp_ctrl.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut ctrl, _)) = ftp_ctrl.accept().await {
            let _ = ctrl.write_all(b"220 ready\r\n").await;
            let mut data_listener: Option<TcpListener> = None;
            let mut buf = Vec::new();
            let mut tmp = [0u8; 512];
            loop {
                let n = ctrl.read(&mut tmp).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                while let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                    let line = String::from_utf8_lossy(&buf[..pos]).to_string();
                    buf.drain(..pos + 2);
                    if line.starts_with("USER") {
                        let _ = ctrl.write_all(b"331 ok\r\n").await;
                    } else if line.starts_with("PASS") {
                        let _ = ctrl.write_all(b"230 logged in\r\n").await;
                    } else if line.starts_with("PWD") {
                        let _ = ctrl.write_all(b"257 \"/\"\r\n").await;
                    } else if line.starts_with("TYPE") {
                        let _ = ctrl.write_all(b"200 ok\r\n").await;
                    } else if line.starts_with("EPSV") {
                        let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
                        let p = dl.local_addr().unwrap().port();
                        data_listener = Some(dl);
                        let _ = ctrl
                            .write_all(format!("229 Entering Extended Passive Mode (|||{p}|)\r\n").as_bytes())
                            .await;
                    } else if line == "LIST" {
                        let _ = ctrl.write_all(b"150 list\r\n").await;
                        if let Some(dl) = data_listener.take()
                            && let Ok((mut ds, _)) = dl.accept().await
                        {
                            let _ = ds
                                .write_all(
                                    b"-rw-r--r-- 1 u g 3 Jan 1 00:00 a.txt\r\n\
                                      -rw-r--r-- 1 u g 3 Jan 1 00:00 b.log\r\n\
                                      -rw-r--r-- 1 u g 3 Jan 1 00:00 c.txt\r\n",
                                )
                                .await;
                            let _ = ds.shutdown().await;
                        }
                        let _ = ctrl.write_all(b"226 list done\r\n").await;
                    } else if let Some(fname) = line.strip_prefix("RETR ") {
                        let _ = ctrl.write_all(b"150 opening\r\n").await;
                        if let Some(dl) = data_listener.take()
                            && let Ok((mut ds, _)) = dl.accept().await
                        {
                            let data: &[u8] = if fname == "a.txt" { b"AAA" } else { b"CCC" };
                            let _ = ds.write_all(data).await;
                            let _ = ds.shutdown().await;
                        }
                        let _ = ctrl.write_all(b"226 done\r\n").await;
                    } else if line.starts_with("QUIT") {
                        let _ = ctrl.write_all(b"221 bye\r\n").await;
                        return;
                    } else {
                        let _ = ctrl.write_all(b"550 Unsupported\r\n").await;
                    }
                }
            }
        }
    });

    #[derive(Default)]
    struct WildState {
        begins: Vec<(String, i32)>,
        ends: usize,
        out: Vec<u8>,
    }
    unsafe extern "C" fn chunk_bgn_cb(
        transfer_info: *const c_void,
        ptr: *mut c_void,
        remains: c_int,
    ) -> c_long {
        #[repr(C)]
        struct Fi {
            filename: *mut c_char,
        }
        let fi = unsafe { &*(transfer_info as *const Fi) };
        let st = unsafe { &mut *(ptr as *mut WildState) };
        let name = unsafe { CStr::from_ptr(fi.filename) }.to_string_lossy().into_owned();
        st.begins.push((name, remains));
        0 // CURL_CHUNK_BGN_FUNC_OK
    }
    unsafe extern "C" fn chunk_end_cb(ptr: *mut c_void) -> c_long {
        let st = unsafe { &mut *(ptr as *mut WildState) };
        st.ends += 1;
        0 // CURL_CHUNK_END_FUNC_OK
    }
    unsafe extern "C" fn fnmatch_cb(
        _ptr: *mut c_void,
        pattern: *const c_char,
        string: *const c_char,
    ) -> c_int {
        let pat = unsafe { CStr::from_ptr(pattern) }.to_string_lossy();
        let s = unsafe { CStr::from_ptr(string) }.to_string_lossy();
        if pat == "*.txt" && s.ends_with(".txt") { 0 } else { 1 }
    }
    unsafe extern "C" fn wild_write_cb(
        ptr: *mut c_char,
        size: usize,
        nmemb: usize,
        userdata: *mut c_void,
    ) -> usize {
        let st = unsafe { &mut *(userdata as *mut WildState) };
        let total = size * nmemb;
        let slice = unsafe { std::slice::from_raw_parts(ptr as *const u8, total) };
        st.out.extend_from_slice(slice);
        total
    }

    unsafe {
        let ef = curl_easy_init();
        let mut wst = WildState::default();
        let u_ftp = CString::new(format!("ftp://{ftp_ctrl_addr}/*.txt")).unwrap();
        assert_eq!(curl_easy_setopt(ef, 10002, u_ftp.as_ptr()), 0);
        assert_eq!(curl_easy_setopt(ef, 197, 1 as c_long), 0); // WILDCARDMATCH
        assert_eq!(curl_easy_setopt(ef, 20198, chunk_bgn_cb as *const c_void), 0);
        assert_eq!(curl_easy_setopt(ef, 20199, chunk_end_cb as *const c_void), 0);
        assert_eq!(curl_easy_setopt(ef, 10201, &mut wst as *mut WildState as *mut c_void), 0);
        assert_eq!(curl_easy_setopt(ef, 20200, fnmatch_cb as *const c_void), 0);
        assert_eq!(curl_easy_setopt(ef, 20011, wild_write_cb as *const c_void), 0);
        assert_eq!(curl_easy_setopt(ef, 10001, &mut wst as *mut WildState as *mut c_void), 0);
        assert_eq!(curl_easy_perform(ef), 0);
        curl_easy_cleanup(ef);
        assert_eq!(wst.begins, vec![("a.txt".to_string(), 1), ("c.txt".to_string(), 0)]);
        assert_eq!(wst.ends, 2);
        assert_eq!(wst.out, b"AAACCC");
    }

    // 4. RTSP Interleaved RTP ($ch<u16-len><payload> -> INTERLEAVEFUNCTION)
    let rtsp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rtsp_addr = rtsp_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = rtsp_listener.accept().await {
            let mut tmp = [0u8; 1024];
            let _ = s.read(&mut tmp).await;
            let _ = s
                .write_all(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nSession: 77\r\n\r\n")
                .await;
            let mut rtp = Vec::new();
            rtp.extend_from_slice(&[b'$', 0, 0, 5]);
            rtp.extend_from_slice(b"hello");
            rtp.extend_from_slice(&[b'$', 1, 0, 3]);
            rtp.extend_from_slice(b"rtp");
            let _ = s.write_all(&rtp).await;
            let _ = s.shutdown().await;
        }
    });
    unsafe extern "C" fn interleave_cb(
        ptr: *mut c_void,
        size: usize,
        nmemb: usize,
        userdata: *mut c_void,
    ) -> usize {
        let out = unsafe { &mut *(userdata as *mut Vec<Vec<u8>>) };
        let total = size * nmemb;
        let slice = unsafe { std::slice::from_raw_parts(ptr as *const u8, total) };
        out.push(slice.to_vec());
        total
    }
    unsafe {
        let er = curl_easy_init();
        let mut pkts: Vec<Vec<u8>> = Vec::new();
        let u_rtsp = CString::new(format!("rtsp://{rtsp_addr}/stream")).unwrap();
        assert_eq!(curl_easy_setopt(er, 10002, u_rtsp.as_ptr()), 0);
        assert_eq!(curl_easy_setopt(er, 189, 5 as c_long), 0); // PLAY
        assert_eq!(curl_easy_setopt(er, 20196, interleave_cb as *const c_void), 0);
        assert_eq!(curl_easy_setopt(er, 10195, &mut pkts as *mut Vec<Vec<u8>> as *mut c_void), 0);
        assert_eq!(curl_easy_perform(er), 0);
        curl_easy_cleanup(er);
        assert_eq!(pkts.len(), 2);
        assert_eq!(&pkts[0][..2], b"$\x00");
        assert_eq!(&pkts[0][4..], b"hello");
        assert_eq!(&pkts[1][..2], b"$\x01");
        assert_eq!(&pkts[1][4..], b"rtp");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_ffi_callbacks_pause_and_nonblocking_multi() {
    unsafe { curl_global_init(CURL_GLOBAL_DEFAULT) };
    let tmp_dir = tempfile::tempdir().unwrap();

    // Self-signed cert for HTTP/2 + TLS + CURLINFO_TLS_SSL_PTR + Server Push
    let cert_kp = RcgenKeyPair::generate().unwrap();
    let mut cparams = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    cparams.subject_alt_names = vec![
        rcgen::SanType::DnsName("localhost".try_into().unwrap()),
        rcgen::SanType::IpAddress("127.0.0.1".parse().unwrap()),
    ];
    let cert = cparams.self_signed(&cert_kp).unwrap();
    let mut tls_srv_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(cert.der().to_vec())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert_kp.serialize_der())),
    )
    .unwrap();
    tls_srv_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let tls_acceptor = TlsAcceptor::from(Arc::new(tls_srv_cfg));

    let h2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h2_addr = h2_listener.local_addr().unwrap();
    let acc_c = tls_acceptor.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = h2_listener.accept().await else {
                break;
            };
            let acc = acc_c.clone();
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                if let Ok(mut conn) = h2::server::handshake(tls).await {
                    while let Some(Ok((_req, mut respond))) = conn.accept().await {
                        tokio::spawn(async move {
                            let push_req = http::Request::builder()
                                .method("GET")
                                .uri(format!("https://127.0.0.1:{}/pushed.txt", h2_addr.port()))
                                .body(())
                                .unwrap();
                            if let Ok(mut psend) = respond.push_request(push_req)
                                && let Ok(mut pbody) = psend.send_response(
                                    Response::builder().status(StatusCode::OK).body(()).unwrap(),
                                    false,
                                )
                            {
                                let _ = pbody.send_data(bytes::Bytes::from_static(b"pushed-body"), true);
                            }
                            if let Ok(mut body) = respond.send_response(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("strict-transport-security", "max-age=600; includeSubDomains")
                                    .body(())
                                    .unwrap(),
                                false,
                            ) {
                                let _ = body.send_data(bytes::Bytes::from_static(b"main-h2"), true);
                            }
                        });
                    }
                }
            });
        }
    });

    // H1 server for callbacks (prereq, sockopt, opensocket, closesocket, seek, trailer, slow/pause)
    let got_trailer = Arc::new(tokio::sync::Mutex::new(String::new()));
    let got_trailer_c = got_trailer.clone();
    let h1_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h1_addr = h1_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = h1_listener.accept().await else {
                break;
            };
            let gt = got_trailer_c.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let hdr_end = loop {
                    let n = tcp.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break p + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..hdr_end]).to_string();
                let first = head.lines().next().unwrap_or("");
                if first.contains("/redir1") {
                    // Drain body then return 307 to test SEEKFUNCTION rewind
                    while let Ok(Ok(n)) =
                        tokio::time::timeout(Duration::from_millis(20), tcp.read(&mut tmp)).await
                    {
                        if n == 0 {
                            break;
                        }
                    }
                    let loc = format!("http://{h1_addr}/redir2");
                    let resp = format!(
                        "HTTP/1.1 307 Temporary Redirect\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = tcp.write_all(resp.as_bytes()).await;
                } else if first.contains("/redir2") {
                    let mut rest = String::from_utf8_lossy(&buf[hdr_end..]).to_string();
                    while !rest.contains("rewind-me") {
                        let n = tcp.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        rest.push_str(&String::from_utf8_lossy(&tmp[..n]));
                    }
                    let _ = tcp
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nrewound!")
                        .await;
                } else if first.contains("/trailer") {
                    let mut raw_body = buf[hdr_end..].to_vec();
                    while !String::from_utf8_lossy(&raw_body).contains("0\r\n")
                        || !String::from_utf8_lossy(&raw_body).ends_with("\r\n\r\n")
                    {
                        let n = tcp.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        raw_body.extend_from_slice(&tmp[..n]);
                    }
                    *gt.lock().await = String::from_utf8_lossy(&raw_body).to_string();
                    let _ = tcp
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\ntok")
                        .await;
                } else if first.contains("/slow-pause") {
                    let _ = tcp
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhello")
                        .await;
                    let _ = tcp.flush().await;
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    let _ = tcp.write_all(b"world").await;
                } else {
                    let _ = tcp
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                        .await;
                }
            });
        }
    });

    // Shared FFI callback helpers
    #[derive(Default)]
    struct CbAudit {
        resolver_called: usize,
        opened_fd: i32,
        sockopt_fd: i32,
        closed_fd: i32,
        prereq_port: c_int,
        seek_called: usize,
        read_pos: usize,
        read_buf: Vec<u8>,
        out: Vec<u8>,
        hsts_read_calls: usize,
        hsts_write_hosts: Vec<String>,
    }
    unsafe extern "C" fn resolver_cb(
        _rs: *mut c_void,
        _res: *mut c_void,
        userp: *mut c_void,
    ) -> c_int {
        unsafe { (*(userp as *mut CbAudit)).resolver_called += 1 };
        0
    }
    unsafe extern "C" fn opensock_cb(
        userp: *mut c_void,
        _purpose: c_int,
        _addr: *mut c_void,
    ) -> c_int {
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
        unsafe { (*(userp as *mut CbAudit)).opened_fd = fd };
        fd
    }
    unsafe extern "C" fn sockopt_cb(userp: *mut c_void, fd: c_int, _purpose: c_int) -> c_int {
        unsafe { (*(userp as *mut CbAudit)).sockopt_fd = fd };
        0
    }
    unsafe extern "C" fn closesock_cb(userp: *mut c_void, fd: c_int) -> c_int {
        unsafe {
            (*(userp as *mut CbAudit)).closed_fd = fd;
            libc::close(fd)
        }
    }
    unsafe extern "C" fn prereq_ok_cb(
        userp: *mut c_void,
        _rip: *mut c_char,
        _lip: *mut c_char,
        rport: c_int,
        _lport: c_int,
    ) -> c_int {
        unsafe { (*(userp as *mut CbAudit)).prereq_port = rport };
        0
    }
    unsafe extern "C" fn prereq_abort_cb(
        _userp: *mut c_void,
        _rip: *mut c_char,
        _lip: *mut c_char,
        _rport: c_int,
        _lport: c_int,
    ) -> c_int {
        1
    }
    unsafe extern "C" fn read_rewind_cb(
        buf: *mut c_char,
        size: usize,
        nmemb: usize,
        userp: *mut c_void,
    ) -> usize {
        let st = unsafe { &mut *(userp as *mut CbAudit) };
        let cap = size * nmemb;
        if st.read_pos >= st.read_buf.len() {
            return 0;
        }
        let take = cap.min(st.read_buf.len() - st.read_pos);
        unsafe {
            ptr::copy_nonoverlapping(st.read_buf[st.read_pos..].as_ptr() as *const c_char, buf, take);
        }
        st.read_pos += take;
        take
    }
    unsafe extern "C" fn seek_cb(userp: *mut c_void, offset: i64, origin: c_int) -> c_int {
        let st = unsafe { &mut *(userp as *mut CbAudit) };
        st.seek_called += 1;
        if offset == 0 && origin == 0 {
            st.read_pos = 0;
            0
        } else {
            1
        }
    }
    unsafe extern "C" fn trailer_cb(list: *mut *mut rcurl::ffi::CurlSlist, _userp: *mut c_void) -> c_int {
        unsafe {
            *list = curl_slist_append(ptr::null_mut(), c"X-Checksum: deadbeef".as_ptr());
        }
        0
    }
    unsafe extern "C" fn write_cb(
        ptr: *mut c_char,
        size: usize,
        nmemb: usize,
        userp: *mut c_void,
    ) -> usize {
        let st = unsafe { &mut *(userp as *mut CbAudit) };
        let n = size * nmemb;
        st.out.extend_from_slice(unsafe { std::slice::from_raw_parts(ptr as *const u8, n) });
        n
    }

    // 1. Socket lifecycle + prereq + seek + trailer callbacks
    unsafe {
        let mut audit = CbAudit {
            read_buf: b"rewind-me".to_vec(),
            ..Default::default()
        };
        let e = curl_easy_init();
        let u = CString::new(format!("http://{h1_addr}/redir1")).unwrap();
        assert_eq!(curl_easy_setopt(e, 10002, u.as_ptr()), 0);
        assert_eq!(curl_easy_setopt(e, 46, 1 as c_long), 0); // UPLOAD
        assert_eq!(curl_easy_setopt(e, 14, 9 as c_long), 0); // INFILESIZE
        assert_eq!(curl_easy_setopt(e, 52, 1 as c_long), 0); // FOLLOWLOCATION
        assert_eq!(curl_easy_setopt(e, 75, 1 as c_long), 0); // FORBID_REUSE so closesocket fires
        assert_eq!(curl_easy_setopt(e, 20272, resolver_cb as *const c_void), 0);
        assert_eq!(curl_easy_setopt(e, 10273, &mut audit as *mut CbAudit as *mut c_void), 0);
        assert_eq!(curl_easy_setopt(e, 20163, opensock_cb as *const c_void), 0);
        assert_eq!(curl_easy_setopt(e, 10164, &mut audit as *mut CbAudit as *mut c_void), 0);
        assert_eq!(curl_easy_setopt(e, 20148, sockopt_cb as *const c_void), 0);
        assert_eq!(curl_easy_setopt(e, 10149, &mut audit as *mut CbAudit as *mut c_void), 0);
        assert_eq!(curl_easy_setopt(e, 20208, closesock_cb as *const c_void), 0);
        assert_eq!(curl_easy_setopt(e, 10209, &mut audit as *mut CbAudit as *mut c_void), 0);
        assert_eq!(curl_easy_setopt(e, 20312, prereq_ok_cb as *const c_void), 0);
        assert_eq!(curl_easy_setopt(e, 10313, &mut audit as *mut CbAudit as *mut c_void), 0);
        assert_eq!(curl_easy_setopt(e, 20012, read_rewind_cb as *const c_void), 0);
        assert_eq!(curl_easy_setopt(e, 10009, &mut audit as *mut CbAudit as *mut c_void), 0);
        assert_eq!(curl_easy_setopt(e, 20167, seek_cb as *const c_void), 0);
        assert_eq!(curl_easy_setopt(e, 10168, &mut audit as *mut CbAudit as *mut c_void), 0);
        assert_eq!(curl_easy_setopt(e, 20011, write_cb as *const c_void), 0);
        assert_eq!(curl_easy_setopt(e, 10001, &mut audit as *mut CbAudit as *mut c_void), 0);
        assert_eq!(curl_easy_perform(e), 0);
        assert_eq!(audit.out, b"rewound!");
        assert!(audit.resolver_called >= 1);
        assert!(audit.opened_fd > 0);
        assert_eq!(audit.sockopt_fd, audit.opened_fd);
        assert_eq!(audit.prereq_port, h1_addr.port() as c_int);
        assert_eq!(audit.seek_called, 1);
        curl_easy_cleanup(e);
        assert_eq!(audit.closed_fd, audit.opened_fd);

        // prereq abort returns CURLE_ABORTED_BY_CALLBACK (42)
        let ea = curl_easy_init();
        let u_ok = CString::new(format!("http://{h1_addr}/ok")).unwrap();
        assert_eq!(curl_easy_setopt(ea, 10002, u_ok.as_ptr()), 0);
        assert_eq!(curl_easy_setopt(ea, 20312, prereq_abort_cb as *const c_void), 0);
        assert_eq!(curl_easy_perform(ea), 42);
        curl_easy_cleanup(ea);

        // trailer_fn on chunked upload
        let mut tr_audit = CbAudit {
            read_buf: b"chunkbody".to_vec(),
            ..Default::default()
        };
        let et = curl_easy_init();
        let u_tr = CString::new(format!("http://{h1_addr}/trailer")).unwrap();
        assert_eq!(curl_easy_setopt(et, 10002, u_tr.as_ptr()), 0);
        assert_eq!(curl_easy_setopt(et, 46, 1 as c_long), 0);
        assert_eq!(curl_easy_setopt(et, 20012, read_rewind_cb as *const c_void), 0);
        assert_eq!(curl_easy_setopt(et, 10009, &mut tr_audit as *mut CbAudit as *mut c_void), 0);
        assert_eq!(curl_easy_setopt(et, 20283, trailer_cb as *const c_void), 0);
        assert_eq!(curl_easy_setopt(et, 20011, write_cb as *const c_void), 0);
        assert_eq!(curl_easy_setopt(et, 10001, &mut tr_audit as *mut CbAudit as *mut c_void), 0);
        assert_eq!(curl_easy_perform(et), 0);
        assert_eq!(tr_audit.out, b"tok");
        assert_eq!(curl_easy_upkeep(et), 0);
        curl_easy_cleanup(et);
    }
    let tr_wire = got_trailer.lock().await.clone();
    assert!(tr_wire.contains("chunkbody"));
    assert!(tr_wire.contains("X-Checksum: deadbeef"));

    // 2. Real curl_formget
    unsafe extern "C" fn formget_append(
        arg: *mut c_void,
        buf: *const c_char,
        len: usize,
    ) -> usize {
        let out = unsafe { &mut *(arg as *mut Vec<u8>) };
        out.extend_from_slice(unsafe { std::slice::from_raw_parts(buf as *const u8, len) });
        len
    }
    unsafe {
        let mut first: *mut c_void = ptr::null_mut();
        let mut last: *mut c_void = ptr::null_mut();
        assert_eq!(
            curl_formadd(&mut first, &mut last, 1 as c_int, c"greeting".as_ptr(), 4 as c_int, c"hello-form".as_ptr(), 17 as c_int),
            0
        );
        let mut serialized = Vec::<u8>::new();
        assert_eq!(
            curl_formget(first, &mut serialized as *mut Vec<u8> as *mut c_void, formget_append as *const c_void),
            0
        );
        let s = String::from_utf8_lossy(&serialized);
        assert!(s.contains("name=\"greeting\""));
        assert!(s.contains("hello-form"));
        curl_formfree(first);
    }

    // 3. HSTSREADFUNCTION + HSTSWRITEFUNCTION + CURLINFO_TLS_SSL_PTR + H2 Server Push (push_fn + curl_pushheader_*)
    #[repr(C)]
    struct HstsEntryC {
        name: *mut c_char,
        namelen: usize,
        bitfield: c_uint,
        expire: [c_char; 18],
    }
    #[repr(C)]
    struct IndexC {
        index: usize,
        total: usize,
    }
    unsafe extern "C" fn hsts_read_cb(
        _easy: *mut c_void,
        e: *mut HstsEntryC,
        userp: *mut c_void,
    ) -> c_int {
        let st = unsafe { &mut *(userp as *mut CbAudit) };
        if st.hsts_read_calls > 0 {
            return 1; // CURLSTS_DONE
        }
        st.hsts_read_calls += 1;
        let host = b"seeded.example\0";
        unsafe {
            ptr::copy_nonoverlapping(host.as_ptr() as *const c_char, (*e).name, host.len());
            (*e).namelen = host.len() - 1;
            (*e).bitfield = 1;
        }
        0
    }
    unsafe extern "C" fn hsts_write_cb(
        _easy: *mut c_void,
        e: *mut HstsEntryC,
        _i: *mut IndexC,
        userp: *mut c_void,
    ) -> c_int {
        let st = unsafe { &mut *(userp as *mut CbAudit) };
        let h = unsafe { CStr::from_ptr((*e).name) }.to_string_lossy().into_owned();
        st.hsts_write_hosts.push(h);
        0
    }
    #[derive(Default)]
    struct PushAudit {
        called: usize,
        by_num0: String,
        by_name_path: String,
        pushed_out: Vec<u8>,
    }
    unsafe extern "C" fn push_write_cb(
        ptr: *mut c_char,
        size: usize,
        nmemb: usize,
        userp: *mut c_void,
    ) -> usize {
        let pa = unsafe { &mut *(userp as *mut PushAudit) };
        let n = size * nmemb;
        pa.pushed_out
            .extend_from_slice(unsafe { std::slice::from_raw_parts(ptr as *const u8, n) });
        n
    }
    unsafe extern "C" fn push_cb(
        _parent: *mut c_void,
        easy: *mut c_void,
        _num_headers: usize,
        headers: *mut c_void,
        userp: *mut c_void,
    ) -> c_int {
        let pa = unsafe { &mut *(userp as *mut PushAudit) };
        pa.called += 1;
        let l0 = unsafe { curl_pushheader_bynum(headers, 0) };
        if !l0.is_null() {
            pa.by_num0 = unsafe { CStr::from_ptr(l0) }.to_string_lossy().into_owned();
        }
        let path_p = unsafe { curl_pushheader_byname(headers, c":path".as_ptr()) };
        if !path_p.is_null() {
            pa.by_name_path = unsafe { CStr::from_ptr(path_p) }.to_string_lossy().into_owned();
        }
        unsafe {
            curl_easy_setopt(easy, 20011, push_write_cb as *const c_void);
            curl_easy_setopt(easy, 10001, userp);
        }
        0 // CURL_PUSH_OK
    }
    unsafe {
        let mut h2_audit = CbAudit::default();
        let mut push_audit = PushAudit::default();
        let hsts_file = tmp_dir.path().join("hsts.txt");
        let hsts_p_c = CString::new(hsts_file.to_str().unwrap()).unwrap();
        let multi = curl_multi_init();
        assert_eq!(curl_multi_setopt(multi, 20014, push_cb as *const c_void), 0);
        assert_eq!(
            curl_multi_setopt(multi, 10015, &mut push_audit as *mut PushAudit as *mut c_void),
            0
        );

        let e_h2 = curl_easy_init();
        let u_h2 = CString::new(format!("https://127.0.0.1:{}/index", h2_addr.port())).unwrap();
        assert_eq!(curl_easy_setopt(e_h2, 10002, u_h2.as_ptr()), 0);
        assert_eq!(curl_easy_setopt(e_h2, 64, 0 as c_long), 0);
        assert_eq!(curl_easy_setopt(e_h2, 81, 0 as c_long), 0);
        assert_eq!(curl_easy_setopt(e_h2, 84, 3 as c_long), 0); // HTTP_VERSION_2_0
        assert_eq!(curl_easy_setopt(e_h2, 10300, hsts_p_c.as_ptr()), 0);
        assert_eq!(curl_easy_setopt(e_h2, 20301, hsts_read_cb as *const c_void), 0);
        assert_eq!(curl_easy_setopt(e_h2, 10302, &mut h2_audit as *mut CbAudit as *mut c_void), 0);
        assert_eq!(curl_easy_setopt(e_h2, 20303, hsts_write_cb as *const c_void), 0);
        assert_eq!(curl_easy_setopt(e_h2, 10304, &mut h2_audit as *mut CbAudit as *mut c_void), 0);
        assert_eq!(curl_easy_setopt(e_h2, 20011, write_cb as *const c_void), 0);
        assert_eq!(curl_easy_setopt(e_h2, 10001, &mut h2_audit as *mut CbAudit as *mut c_void), 0);
        assert_eq!(curl_multi_add_handle(multi, e_h2), 0);
        let mut running: c_int = 0;
        assert_eq!(curl_multi_perform(multi, &mut running), 0);
        assert_eq!(running, 0);

        let mut msgs_left = 0;
        let mut child_handles = Vec::new();
        while let Some(m) = curl_multi_info_read(multi, &mut msgs_left).as_ref() {
            assert_eq!(m.data.result, 0);
            if m.easy_handle != e_h2 {
                child_handles.push(m.easy_handle);
            }
        }
        assert_eq!(h2_audit.out, b"main-h2");
        assert!(h2_audit.hsts_write_hosts.iter().any(|h| h == "seeded.example"));
        assert_eq!(push_audit.called, 1);
        assert_eq!(push_audit.by_num0, ":method: GET");
        assert_eq!(push_audit.by_name_path, "/pushed.txt");
        assert_eq!(push_audit.pushed_out, b"pushed-body");

        // Verify non-null CURLINFO_TLS_SSL_PTR internals
        #[repr(C)]
        struct TlsInfo {
            backend: c_int,
            internals: *mut c_void,
        }
        let mut tls_info: *const TlsInfo = ptr::null();
        assert_eq!(curl_easy_getinfo(e_h2, 0x40002d, &mut tls_info), 0);
        assert_eq!((*tls_info).backend, 14); // CURLSSLBACKEND_RUSTLS
        assert!(!(*tls_info).internals.is_null());

        for ch in child_handles {
            curl_easy_cleanup(ch);
        }
        curl_multi_remove_handle(multi, e_h2);
        curl_multi_cleanup(multi);
        curl_easy_cleanup(e_h2);
    }

    // Verify CLI --ssl-sessions creates cache metadata cleanly on TLS transfer
    let sess_file = tmp_dir.path().join("ssl_sessions.cache");
    let out_sess = Command::new(rcurl_bin())
        .args([
            "-sSk",
            "--ssl-sessions",
            sess_file.to_str().unwrap(),
            &format!("https://127.0.0.1:{}/index", h2_addr.port()),
        ])
        .output()
        .unwrap();
    assert!(out_sess.status.success());
    assert_eq!(out_sess.stdout, b"main-h2");
    assert!(sess_file.exists());

    // 4. Non-blocking multi event loop (socket_fn, timer_fn, fdset, waitfds, timeout, socket_action, wakeup + poll, pause)
    #[derive(Default)]
    struct LoopAudit {
        sock_events: Vec<(c_int, c_int)>,
        timers: Vec<c_long>,
        paused_once: bool,
        pause_handle: usize,
        out: Vec<u8>,
    }
    unsafe extern "C" fn multi_sock_cb(
        _easy: *mut c_void,
        s: c_int,
        what: c_int,
        userp: *mut c_void,
        _socketp: *mut c_void,
    ) -> c_int {
        unsafe { (*(userp as *mut LoopAudit)).sock_events.push((s, what)) };
        0
    }
    unsafe extern "C" fn multi_timer_cb(
        _m: *mut c_void,
        timeout_ms: c_long,
        userp: *mut c_void,
    ) -> c_int {
        unsafe { (*(userp as *mut LoopAudit)).timers.push(timeout_ms) };
        0
    }
    unsafe extern "C" fn pause_write_cb(
        ptr: *mut c_char,
        size: usize,
        nmemb: usize,
        userp: *mut c_void,
    ) -> usize {
        let st = unsafe { &mut *(userp as *mut LoopAudit) };
        if !st.paused_once {
            st.paused_once = true;
            return 0x1000_0001; // CURL_WRITEFUNC_PAUSE
        }
        let n = size * nmemb;
        st.out
            .extend_from_slice(unsafe { std::slice::from_raw_parts(ptr as *const u8, n) });
        n
    }

    unsafe {
        let multi2 = curl_multi_init();
        let mut loop_audit = LoopAudit::default();
        assert_eq!(curl_multi_setopt(multi2, 20001, multi_sock_cb as *const c_void), 0);
        assert_eq!(curl_multi_setopt(multi2, 10002, &mut loop_audit as *mut LoopAudit as *mut c_void), 0);
        assert_eq!(curl_multi_setopt(multi2, 20004, multi_timer_cb as *const c_void), 0);
        assert_eq!(curl_multi_setopt(multi2, 10005, &mut loop_audit as *mut LoopAudit as *mut c_void), 0);

        let ep = curl_easy_init();
        loop_audit.pause_handle = ep as usize;
        let u_slow = CString::new(format!("http://{h1_addr}/slow-pause")).unwrap();
        assert_eq!(curl_easy_setopt(ep, 10002, u_slow.as_ptr()), 0);
        assert_eq!(curl_easy_setopt(ep, 20011, pause_write_cb as *const c_void), 0);
        assert_eq!(curl_easy_setopt(ep, 10001, &mut loop_audit as *mut LoopAudit as *mut c_void), 0);
        assert_eq!(curl_multi_add_handle(multi2, ep), 0);

        // add_handle notifies timer(0) and timeout() returns 0
        assert_eq!(loop_audit.timers.first().copied(), Some(0));
        let mut tmo: c_long = -99;
        assert_eq!(curl_multi_timeout(multi2, &mut tmo), 0);
        assert_eq!(tmo, 0);

        // Initial non-blocking kick with CURL_SOCKET_TIMEOUT (-1) starts background transfer
        let mut running: c_int = 0;
        assert_eq!(curl_multi_socket_action(multi2, -1, 0, &mut running), 0);
        assert_eq!(running, 1);

        // fdset and waitfds expose active wakeup fd while running > 0
        let mut rfds: libc::fd_set = std::mem::zeroed();
        libc::FD_ZERO(&mut rfds);
        let mut max_fd: c_int = -1;
        assert_eq!(
            curl_multi_fdset(
                multi2,
                &mut rfds as *mut libc::fd_set as *mut c_void,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut max_fd
            ),
            0
        );
        assert!(max_fd >= 0);
        assert!(libc::FD_ISSET(max_fd, &rfds));

        let mut wf = CurlWaitFd { fd: -1, events: 0, revents: 0 };
        let mut wcount: c_uint = 0;
        assert_eq!(curl_multi_waitfds(multi2, &mut wf, 1, &mut wcount), 0);
        assert_eq!(wcount, 1);
        assert_eq!(wf.fd, max_fd);

        // Wait until paused once, then resume with curl_easy_pause(CONT)
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut resumed = false;
        while running > 0 && Instant::now() < deadline {
            if loop_audit.paused_once && !resumed {
                resumed = true;
                assert_eq!(curl_easy_pause(ep, 0), 0); // CURLPAUSE_CONT
            }
            let mut nready = 0;
            assert_eq!(curl_multi_poll(multi2, ptr::null_mut(), 0, 50, &mut nready), 0);
            assert_eq!(curl_multi_socket_action(multi2, max_fd, 1, &mut running), 0);
        }
        assert_eq!(running, 0);
        assert!(loop_audit.paused_once);
        assert_eq!(loop_audit.out, b"helloworld");
        assert!(loop_audit.sock_events.iter().any(|&(_, what)| what == 1));
        assert!(loop_audit.sock_events.iter().any(|&(_, what)| what == 4));
        assert_eq!(loop_audit.timers.last().copied(), Some(-1));

        // curl_multi_wakeup interrupts curl_multi_poll early from another thread
        struct SendMulti(*mut c_void);
        unsafe impl Send for SendMulti {}
        let sm = SendMulti(multi2);
        let wakeup_start = Instant::now();
        std::thread::spawn(move || {
            let sm = sm;
            std::thread::sleep(Duration::from_millis(25));
            curl_multi_wakeup(sm.0);
        });
        let mut wret = 0;
        assert_eq!(curl_multi_poll(multi2, ptr::null_mut(), 0, 3000, &mut wret), 0);
        assert!(wakeup_start.elapsed() < Duration::from_millis(800));

        curl_multi_remove_handle(multi2, ep);
        curl_multi_cleanup(multi2);
        curl_easy_cleanup(ep);
    }
}
