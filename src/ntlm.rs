use crate::auth::Credentials;
use crate::error::{CurlCode, RcurlError, Result};
use base64::Engine;
use hmac::{Hmac, Mac};
use md5::Md5;
use std::time::{SystemTime, UNIX_EPOCH};

type HmacMd5 = Hmac<Md5>;

/// Generates an NTLM Type 1 (Negotiate) message in Base64 (`NTLM <b64>`).
pub fn build_ntlm_type1(domain: &str, workstation: &str) -> String {
    let mut msg = Vec::with_capacity(40);
    msg.extend_from_slice(b"NTLMSSP\0");
    msg.extend_from_slice(&1u32.to_le_bytes()); // Type 1
    // Flags: Unicode | OEM | RequestTarget | NTLM | AlwaysSign | ExtendedSessionSecurity
    let flags: u32 = 0x0000_0001 | 0x0000_0002 | 0x0000_0004 | 0x0000_0200 | 0x0000_8000 | 0x0008_0000;
    msg.extend_from_slice(&flags.to_le_bytes());

    let dom_bytes = domain.as_bytes();
    let ws_bytes = workstation.as_bytes();
    // Domain fields (len, maxlen, offset)
    msg.extend_from_slice(&(dom_bytes.len() as u16).to_le_bytes());
    msg.extend_from_slice(&(dom_bytes.len() as u16).to_le_bytes());
    msg.extend_from_slice(&32u32.to_le_bytes());
    // Workstation fields
    msg.extend_from_slice(&(ws_bytes.len() as u16).to_le_bytes());
    msg.extend_from_slice(&(ws_bytes.len() as u16).to_le_bytes());
    msg.extend_from_slice(&((32 + dom_bytes.len()) as u32).to_le_bytes());
    msg.extend_from_slice(dom_bytes);
    msg.extend_from_slice(ws_bytes);

    let b64 = base64::engine::general_purpose::STANDARD.encode(&msg);
    format!("NTLM {b64}")
}

/// Parses an NTLM Type 2 (Challenge) header and generates an NTLMv2 Type 3 (Authenticate) header.
pub fn build_ntlm_type3(challenge_header: &str, creds: &Credentials) -> Result<String> {
    let b64_part = challenge_header
        .trim()
        .strip_prefix("NTLM ")
        .or_else(|| challenge_header.trim().strip_prefix("ntlm "))
        .ok_or_else(|| RcurlError::new(CurlCode::AuthError, "missing NTLM challenge token"))?
        .trim();

    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64_part)
        .map_err(|e| RcurlError::new(CurlCode::AuthError, format!("invalid NTLM Type 2 base64: {e}")))?;

    if raw.len() < 32 || &raw[0..8] != b"NTLMSSP\0" || u32::from_le_bytes(raw[8..12].try_into().unwrap()) != 2 {
        return Err(RcurlError::new(
            CurlCode::AuthError,
            "invalid NTLM Type 2 challenge packet",
        ));
    }

    let server_challenge: [u8; 8] = raw[24..32].try_into().unwrap();
    let flags = u32::from_le_bytes(raw[20..24].try_into().unwrap());
    let target_name = read_secbuf(&raw, 12);
    let target_info = if raw.len() >= 48 && (flags & 0x0080_0000) != 0 {
        read_secbuf(&raw, 40)
    } else {
        &[]
    };

    let (domain, user) = split_domain_user(&creds.username, target_name);
    let mut client_challenge = [0u8; 8];
    aws_lc_rs::rand::fill(&mut client_challenge).map_err(|_| {
        RcurlError::new(CurlCode::AuthError, "failed generating random NTLM challenge")
    })?;

    // NTv2 hash = HMAC-MD5(MD4(UTF-16LE(password)), UTF-16LE(UPPER(user) + domain))
    let nt_hash = md4_digest(&utf16le(&creds.password));
    let mut user_dom = utf16le(&user.to_ascii_uppercase());
    user_dom.extend_from_slice(&utf16le(&domain));
    let ntlmv2_hash = hmac_md5(&nt_hash, &user_dom)?;

    // Blob: 0x01010000 + 00000000 + Windows FILETIME (8 bytes) + client_challenge (8) + 00000000 + target_info + 00000000
    let filetime = current_windows_filetime();
    let mut blob = Vec::with_capacity(28 + target_info.len() + 4);
    blob.extend_from_slice(&[0x01, 0x01, 0x00, 0x00]);
    blob.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    blob.extend_from_slice(&filetime.to_le_bytes());
    blob.extend_from_slice(&client_challenge);
    blob.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    blob.extend_from_slice(target_info);
    blob.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);

    let mut nt_input = Vec::with_capacity(8 + blob.len());
    nt_input.extend_from_slice(&server_challenge);
    nt_input.extend_from_slice(&blob);
    let nt_proof = hmac_md5(&ntlmv2_hash, &nt_input)?;

    let mut nt_resp = Vec::with_capacity(16 + blob.len());
    nt_resp.extend_from_slice(&nt_proof);
    nt_resp.extend_from_slice(&blob);

    // LMv2 response = HMAC-MD5(ntlmv2_hash, server_challenge || client_challenge) || client_challenge
    let mut lm_input = [0u8; 16];
    lm_input[..8].copy_from_slice(&server_challenge);
    lm_input[8..16].copy_from_slice(&client_challenge);
    let lm_hash = hmac_md5(&ntlmv2_hash, &lm_input)?;
    let mut lm_resp = Vec::with_capacity(24);
    lm_resp.extend_from_slice(&lm_hash);
    lm_resp.extend_from_slice(&client_challenge);

    let dom_u16 = utf16le(&domain);
    let user_u16 = utf16le(&user);
    let ws_u16 = utf16le("RCURL");

    let header_len = 64u32;
    let lm_off = header_len;
    let nt_off = lm_off + lm_resp.len() as u32;
    let dom_off = nt_off + nt_resp.len() as u32;
    let user_off = dom_off + dom_u16.len() as u32;
    let ws_off = user_off + user_u16.len() as u32;
    let sess_off = ws_off + ws_u16.len() as u32;

    let mut out = Vec::with_capacity(sess_off as usize);
    out.extend_from_slice(b"NTLMSSP\0");
    out.extend_from_slice(&3u32.to_le_bytes());
    write_secbuf(&mut out, lm_resp.len() as u16, lm_off);
    write_secbuf(&mut out, nt_resp.len() as u16, nt_off);
    write_secbuf(&mut out, dom_u16.len() as u16, dom_off);
    write_secbuf(&mut out, user_u16.len() as u16, user_off);
    write_secbuf(&mut out, ws_u16.len() as u16, ws_off);
    write_secbuf(&mut out, 0, sess_off);
    let out_flags: u32 = 0x0000_0001 | 0x0000_0200 | 0x0000_8000 | 0x0008_0000;
    out.extend_from_slice(&out_flags.to_le_bytes());

    out.extend_from_slice(&lm_resp);
    out.extend_from_slice(&nt_resp);
    out.extend_from_slice(&dom_u16);
    out.extend_from_slice(&user_u16);
    out.extend_from_slice(&ws_u16);

    let b64 = base64::engine::general_purpose::STANDARD.encode(&out);
    Ok(format!("NTLM {b64}"))
}

fn read_secbuf(raw: &[u8], pos: usize) -> &[u8] {
    if raw.len() < pos + 8 {
        return &[];
    }
    let len = u16::from_le_bytes([raw[pos], raw[pos + 1]]) as usize;
    let off = u32::from_le_bytes([raw[pos + 4], raw[pos + 5], raw[pos + 6], raw[pos + 7]]) as usize;
    if off + len <= raw.len() {
        &raw[off..off + len]
    } else {
        &[]
    }
}

fn write_secbuf(out: &mut Vec<u8>, len: u16, off: u32) {
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&off.to_le_bytes());
}

fn split_domain_user(raw_user: &str, target_name: &[u8]) -> (String, String) {
    if let Some((d, u)) = raw_user.split_once('\\').or_else(|| raw_user.split_once('/')) {
        (d.to_string(), u.to_string())
    } else if let Some((u, d)) = raw_user.split_once('@') {
        (d.to_string(), u.to_string())
    } else {
        let dom = decode_utf16le(target_name);
        (dom, raw_user.to_string())
    }
}

fn utf16le(s: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(s.len() * 2);
    for u in s.encode_utf16() {
        v.extend_from_slice(&u.to_le_bytes());
    }
    v
}

fn decode_utf16le(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    String::from_utf16_lossy(&units)
}

fn current_windows_filetime() -> u64 {
    let unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    (unix_secs + 11_644_473_600) * 10_000_000
}

fn hmac_md5(key: &[u8], data: &[u8]) -> Result<[u8; 16]> {
    let mut mac = HmacMd5::new_from_slice(key)
        .map_err(|e| RcurlError::new(CurlCode::AuthError, format!("HMAC-MD5 error: {e}")))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().into())
}

/// Pure-Rust RFC 1320 MD4 implementation used for NTLMv2 password hashing.
pub fn md4_digest(input: &[u8]) -> [u8; 16] {
    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a: u32 = 0x6745_2301;
    let mut b: u32 = 0xefcd_ab89;
    let mut c: u32 = 0x98ba_dcfe;
    let mut d: u32 = 0x1032_5476;

    let f = |x: u32, y: u32, z: u32| (x & y) | (!x & z);
    let g = |x: u32, y: u32, z: u32| (x & y) | (x & z) | (y & z);
    let h = |x: u32, y: u32, z: u32| x ^ y ^ z;

    for chunk in msg.as_chunks::<64>().0 {
        let mut x = [0u32; 16];
        for (i, word) in x.iter_mut().enumerate() {
            *word = u32::from_le_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        let (aa, bb, cc, dd) = (a, b, c, d);

        for (i, &s) in [3, 7, 11, 19].repeat(4).iter().enumerate() {
            match i % 4 {
                0 => a = a.wrapping_add(f(b, c, d)).wrapping_add(x[i]).rotate_left(s),
                1 => d = d.wrapping_add(f(a, b, c)).wrapping_add(x[i]).rotate_left(s),
                2 => c = c.wrapping_add(f(d, a, b)).wrapping_add(x[i]).rotate_left(s),
                _ => b = b.wrapping_add(f(c, d, a)).wrapping_add(x[i]).rotate_left(s),
            }
        }

        const R2_IDX: [usize; 16] = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15];
        for (i, &idx) in R2_IDX.iter().enumerate() {
            let s = [3, 5, 9, 13][i % 4];
            match i % 4 {
                0 => a = a.wrapping_add(g(b, c, d)).wrapping_add(x[idx]).wrapping_add(0x5a82_7999).rotate_left(s),
                1 => d = d.wrapping_add(g(a, b, c)).wrapping_add(x[idx]).wrapping_add(0x5a82_7999).rotate_left(s),
                2 => c = c.wrapping_add(g(d, a, b)).wrapping_add(x[idx]).wrapping_add(0x5a82_7999).rotate_left(s),
                _ => b = b.wrapping_add(g(c, d, a)).wrapping_add(x[idx]).wrapping_add(0x5a82_7999).rotate_left(s),
            }
        }

        const R3_IDX: [usize; 16] = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
        for (i, &idx) in R3_IDX.iter().enumerate() {
            let s = [3, 9, 11, 15][i % 4];
            match i % 4 {
                0 => a = a.wrapping_add(h(b, c, d)).wrapping_add(x[idx]).wrapping_add(0x6ed9_eba1).rotate_left(s),
                1 => d = d.wrapping_add(h(a, b, c)).wrapping_add(x[idx]).wrapping_add(0x6ed9_eba1).rotate_left(s),
                2 => c = c.wrapping_add(h(d, a, b)).wrapping_add(x[idx]).wrapping_add(0x6ed9_eba1).rotate_left(s),
                _ => b = b.wrapping_add(h(c, d, a)).wrapping_add(x[idx]).wrapping_add(0x6ed9_eba1).rotate_left(s),
            }
        }

        a = a.wrapping_add(aa);
        b = b.wrapping_add(bb);
        c = c.wrapping_add(cc);
        d = d.wrapping_add(dd);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a.to_le_bytes());
    out[4..8].copy_from_slice(&b.to_le_bytes());
    out[8..12].copy_from_slice(&c.to_le_bytes());
    out[12..16].copy_from_slice(&d.to_le_bytes());
    out
}
