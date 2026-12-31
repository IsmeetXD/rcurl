use base64::Engine;
use rcurl::auth::{
    Credentials, DigestChallenge, basic_auth_header, lookup_netrc, sign_aws_sigv4,
};
use rcurl::cli::{CliAction, parse_cli_args};
use rcurl::config::{expand_variables, expand_variables_checked, parse_config_file, set_variable};
use rcurl::cookie::CookieJar;
use rcurl::dns::build_dns_query;
use rcurl::error::CurlCode;
use rcurl::hsts::HstsCache;
use rcurl::libcurl_gen::generate_libcurl_c_ops;
use rcurl::mime::{build_multipart_body, parse_form_arg};
use rcurl::tls::{
    build_client_config, extract_spki_from_cert_der, infer_sig_schemes_for_cert, verify_ocsp_der,
    verify_pinned_pubkey,
};
use rcurl::types::{AuthPreference, DataPartKind, TlsConfig, TraceMode};
use rcurl::urlglob::expand_url_glob;
use rcurl::util::{
    QuotePhase, normalize_domain_ascii, parse_byte_size, parse_quote_command, parse_transfer_rate,
    reject_crlf_nul,
};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use tempfile::tempdir;
use url::Url;

#[test]
fn url_glob_sets_ranges_ipv6_and_named_refs() {
    let urls = expand_url_glob("http://example.com/{<p>a,b}/[001-003:2].txt", false).unwrap();
    let list: Vec<&str> = urls.iter().map(|u| u.url.as_str()).collect();
    assert_eq!(
        list,
        vec![
            "http://example.com/a/001.txt",
            "http://example.com/a/003.txt",
            "http://example.com/b/001.txt",
            "http://example.com/b/003.txt",
        ]
    );
    assert_eq!(urls[2].resolve_output("#<p>_#2.dat").unwrap(), "b_001.dat");

    let desc = expand_url_glob("http://host/[c-a]/[3-1]", false).unwrap();
    let desc_list: Vec<&str> = desc.iter().map(|u| u.url.as_str()).collect();
    assert_eq!(desc_list.len(), 9);
    assert_eq!(desc_list[0], "http://host/c/3");
    assert_eq!(desc_list[8], "http://host/a/1");

    let v6 = expand_url_glob("http://[::1]:8080/api/[1-2]", false).unwrap();
    assert_eq!(v6[0].url, "http://[::1]:8080/api/1");
    assert_eq!(v6[1].url, "http://[::1]:8080/api/2");

    let off = expand_url_glob("http://host/{a,b}", true).unwrap();
    assert_eq!(off.len(), 1);
    assert_eq!(off[0].url, "http://host/{a,b}");

    assert!(expand_url_glob("http://host/{a,{b,c}}", false).is_err());
}

#[test]
fn config_parser_and_variable_expansion() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("test.cfg");
    fs::write(
        &cfg_path,
        "# comment\n\
         url = \"https://example.com/path\"\n\
         -H \"X-Test: hello\\nworld\"\n\
         silent\n",
    )
    .unwrap();

    let tokens = parse_config_file(Some(&cfg_path)).unwrap();
    assert_eq!(tokens.len(), 3);
    assert_eq!(tokens[0].option, "--url");
    assert_eq!(tokens[0].param.as_deref(), Some("https://example.com/path"));
    assert_eq!(tokens[1].option, "-H");
    assert_eq!(tokens[1].param.as_deref(), Some("X-Test: hello\nworld"));
    assert_eq!(tokens[2].option, "--silent");

    let mut vars = HashMap::new();
    set_variable(&mut vars, "token=  secret/value  ").unwrap();
    assert_eq!(
        expand_variables("Bearer {{token:trim}}", &vars),
        "Bearer secret/value"
    );
    assert_eq!(
        expand_variables("q={{token:trim:url}}", &vars),
        "q=secret%2Fvalue"
    );
    assert_eq!(
        expand_variables("b={{token:trim:b64}}", &vars),
        "b=c2VjcmV0L3ZhbHVl"
    );
}

#[test]
fn auth_basic_digest_aws_and_netrc() {
    let creds = Credentials {
        username: "alice".to_string(),
        password: "wonderland".to_string(),
    };
    assert_eq!(basic_auth_header(&creds), "Basic YWxpY2U6d29uZGVybGFuZA==");

    let mut digest = DigestChallenge::parse(
        "Digest realm=\"testrealm\", qop=\"auth,auth-int\", nonce=\"abc123\", algorithm=SHA-256, opaque=\"op1\"",
    )
    .unwrap();
    let hdr = digest.build_authorization(&creds, "GET", "/protected", b"");
    assert!(hdr.starts_with("Digest "));
    assert!(hdr.contains("algorithm=SHA-256"));
    assert!(hdr.contains("qop=auth"));
    assert!(hdr.contains("opaque=\"op1\""));

    let url = Url::parse("https://s3.us-east-1.amazonaws.com/bucket/my%20file.txt?b=2&a=1").unwrap();
    let sig_hdrs = sign_aws_sigv4(
        "aws:amz:us-east-1:s3",
        &creds,
        "GET",
        &url,
        &[("X-Amz-Date".to_string(), "20260101T000000Z".to_string())],
        b"",
    )
    .unwrap();
    let auth = sig_hdrs
        .iter()
        .find(|(k, _)| k == "Authorization")
        .map(|(_, v)| v.as_str())
        .unwrap();
    assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=alice/20260101/us-east-1/s3/aws4_request"));
    assert!(auth.contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date"));

    let dir = tempdir().unwrap();
    let netrc = dir.path().join(".netrc");
    fs::write(
        &netrc,
        "# netrc\nmachine api.example.com login bob password \"pw 123\"\ndefault login fallback password defpw\n",
    )
    .unwrap();
    let found = lookup_netrc(Some(&netrc), "api.example.com").unwrap().unwrap();
    assert_eq!(found.username, "bob");
    assert_eq!(found.password, "pw 123");
    let def = lookup_netrc(Some(&netrc), "other.example.com").unwrap().unwrap();
    assert_eq!(def.username, "fallback");
}

#[test]
fn cookie_jar_and_hsts_roundtrip() {
    let dir = tempdir().unwrap();
    let jar_path = dir.path().join("cookies.txt");
    let mut jar = CookieJar::default();
    let u = Url::parse("https://sub.example.com/api/v1/items").unwrap();
    jar.parse_set_cookie("sid=xyz; Domain=example.com; Path=/api; HttpOnly; Secure; Max-Age=3600", &u);
    jar.parse_set_cookie("sess=tmp; Path=/", &u);
    jar.save_netscape(&jar_path).unwrap();

    let hdr = jar.cookie_header_for(&u).unwrap();
    assert!(hdr.contains("sid=xyz"));
    assert!(hdr.contains("sess=tmp"));

    let mut reloaded = CookieJar::default();
    reloaded.load_file(&jar_path, true).unwrap(); // junk session cookies
    let hdr_reloaded = reloaded.cookie_header_for(&u).unwrap();
    assert!(hdr_reloaded.contains("sid=xyz"));
    assert!(!hdr_reloaded.contains("sess=tmp"));

    let hsts_path = dir.path().join("hsts.txt");
    let mut hsts = HstsCache::default();
    hsts.parse_header("example.com", "max-age=3600; includeSubDomains");
    hsts.save(&hsts_path).unwrap();
    let loaded_hsts = HstsCache::load(&hsts_path).unwrap();
    let mut upgrade_url = Url::parse("http://app.example.com/home").unwrap();
    assert!(loaded_hsts.maybe_upgrade_url(&mut upgrade_url));
    assert_eq!(upgrade_url.scheme(), "https");
}

#[test]
fn spki_pinning_matches_rcgen_cert() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let der = cert.cert.der().as_ref();
    let spki = extract_spki_from_cert_der(der).expect("extract spki");
    let b64 = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(spki));
    let pin = format!("sha256//{b64}");
    assert!(verify_pinned_pubkey(der, &pin));
    assert!(!verify_pinned_pubkey(der, "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="));
}

#[test]
fn multipart_form_and_cli_parsing() {
    let dir = tempdir().unwrap();
    let fpath = dir.path().join("hello.txt");
    fs::write(&fpath, b"hello multipart").unwrap();

    let f1 = parse_form_arg("field1=value1", false, false).unwrap();
    let f2 = parse_form_arg(&format!("upload=@{};type=text/plain", fpath.display()), false, false).unwrap();
    let (ct, body) = build_multipart_body(&[f1, f2]).unwrap();
    assert!(ct.starts_with("multipart/form-data; boundary="));
    let body_str = String::from_utf8_lossy(&body);
    assert!(body_str.contains("name=\"field1\""));
    assert!(body_str.contains("value1"));
    assert!(body_str.contains("filename=\"hello.txt\""));
    assert!(body_str.contains("hello multipart"));

    let args: Vec<String> = vec![
        "-sSLk",
        "--digest",
        "-u",
        "user:pass",
        "-o",
        "out.txt",
        "https://example.com/1",
        "--next",
        "-X",
        "DELETE",
        "https://example.com/2",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();

    let CliAction::Run(global) = parse_cli_args(&args).unwrap() else {
        panic!("expected Run");
    };
    assert!(global.silent);
    assert!(global.show_error);
    assert_eq!(global.operations.len(), 2);
    assert!(global.operations[0].follow_location);
    assert!(global.operations[0].tls.insecure);
    assert_eq!(global.operations[0].auth_pref, AuthPreference::Digest);
    assert_eq!(global.operations[0].targets[0].output.as_deref(), Some("out.txt"));
    assert_eq!(global.operations[1].method.as_deref(), Some("DELETE"));

    let bad = parse_cli_args(&["--nonexistent-option".to_string(), "http://a".to_string()]).unwrap_err();
    assert_eq!(bad.code, CurlCode::UnknownOption);
}

#[test]
fn cli_config_util_sigv4_and_ocsp_parity() {
    // 1. parse_byte_size decimals + P suffix + byte rejection
    assert_eq!(parse_byte_size("1.5K").unwrap(), 1536);
    assert_eq!(parse_byte_size("2.5M").unwrap(), 2_621_440);
    assert_eq!(parse_byte_size("1P").unwrap(), 1024u64.pow(5));
    assert!(parse_byte_size("1.5B").is_err());
    assert!(parse_byte_size("1.5").is_err());

    // 2. parse_transfer_rate /h default and integer period multipliers
    let hourly = parse_transfer_rate("3600").unwrap();
    assert!((hourly - 1.0).abs() < 1e-6);
    let per_2m = parse_transfer_rate("30/2m").unwrap();
    assert!((per_2m - 0.25).abs() < 1e-6);
    let per_10s = parse_transfer_rate("100/10s").unwrap();
    assert!((per_10s - 10.0).abs() < 1e-6);

    // 3. CRLF / NUL guard & quote prefix parser
    assert!(reject_crlf_nul("X-Ok: value", "test").is_ok());
    assert!(reject_crlf_nul("X-Bad: a\r\nb", "test").is_err());
    assert!(reject_crlf_nul("X-Bad: a\nb", "test").is_err());
    assert!(reject_crlf_nul("X-Bad: a\0b", "test").is_err());
    assert_eq!(parse_quote_command("DELE a"), (QuotePhase::PreTransfer, false, "DELE a"));
    assert_eq!(parse_quote_command("+SITE X"), (QuotePhase::MidTransfer, false, "SITE X"));
    assert_eq!(parse_quote_command("-*RMD d"), (QuotePhase::PostTransfer, true, "RMD d"));
    assert_eq!(parse_quote_command("*-RMD d"), (QuotePhase::PostTransfer, true, "RMD d"));

    // 4. Variables: %ENV strict error, slicing, :64dec, \{{ escape, unknown func error
    let dir = tempdir().unwrap();
    let vfile = dir.path().join("var.txt");
    fs::write(&vfile, b"abcdefgh").unwrap();
    let mut vars = HashMap::new();
    let missing_err = set_variable(&mut vars, "%RCURL_DEFINITELY_MISSING_VAR_999").unwrap_err();
    assert_eq!(missing_err.code, CurlCode::BadFunctionArgument);
    set_variable(&mut vars, &format!("slice[2-5]@{}", vfile.display())).unwrap();
    assert_eq!(vars.get("slice").map(String::as_str), Some("cdef"));
    set_variable(&mut vars, "b=aGVsbG8=").unwrap();
    assert_eq!(
        expand_variables_checked(r"esc=\{{b}} val={{b:64dec}}", &vars).unwrap(),
        "esc={{b}} val=hello"
    );
    set_variable(&mut vars, "bad64=!!!").unwrap();
    assert_eq!(
        expand_variables_checked("{{bad64:64dec}}", &vars).unwrap(),
        "[64dec-fail]"
    );
    assert!(expand_variables_checked("{{b:unknownfunc}}", &vars).is_err());

    // 5. --expand-* inside -K config + --url @file + -E escaping + --ip-tos + -y + -vvv + -C exclusions
    let ufile = dir.path().join("urls.txt");
    fs::write(&ufile, "http://127.0.0.1:80/one\nhttp://127.0.0.1:80/two/{x}\n").unwrap();
    let cfgfile = dir.path().join("cfg.txt");
    fs::write(
        &cfgfile,
        "variable host=example.org\nexpand-url = \"https://{{host}}/fromcfg\"\n",
    )
    .unwrap();
    let args: Vec<String> = vec![
        "-q",
        "-K",
        cfgfile.to_str().unwrap(),
        "--url",
        &format!("@{}", ufile.display()),
        "-E",
        r"my\:cert.pem:my\:pass",
        "--ip-tos",
        "EF",
        "-y",
        "15",
        "-vvv",
        "--json",
        "{\"a\":1}",
        "--url-query",
        "+raw=1&2",
        "--follow",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    let CliAction::Run(g) = parse_cli_args(&args).unwrap() else {
        panic!("expected Run");
    };
    assert_eq!(g.verbosity, 3);
    assert_eq!(g.trace_mode, TraceMode::Ascii);
    let op = &g.operations[0];
    assert_eq!(op.targets.len(), 3);
    assert_eq!(op.targets[0].url, "https://example.org/fromcfg");
    assert!(op.targets[1].remote_name && op.targets[1].globoff);
    assert!(op.targets[2].remote_name && op.targets[2].globoff);
    assert_eq!(
        op.tls.client_cert.as_deref(),
        Some(std::path::Path::new("my:cert.pem"))
    );
    assert_eq!(op.tls.key_passwd.as_deref(), Some(r"my\:pass"));
    assert_eq!(op.ip_tos, Some(0xb8));
    assert_eq!(op.speed_limit, Some(1));
    assert_eq!(op.speed_time.as_secs(), 15);
    assert!(matches!(op.data_parts[0].kind, DataPartKind::Json));
    assert!(matches!(op.url_queries[0].kind, DataPartKind::UrlQueryRaw));
    assert!(op.follow_location && op.follow_obey_code);

    // pkcs11 URI preserved verbatim
    let CliAction::Run(gp) = parse_cli_args(&[
        "-q".to_string(),
        "-E".to_string(),
        "pkcs11:token=demo:slot=0".to_string(),
        "https://a".to_string(),
    ])
    .unwrap() else {
        panic!("expected Run");
    };
    assert_eq!(
        gp.operations[0].tls.client_cert.as_deref(),
        Some(std::path::Path::new("pkcs11:token=demo:slot=0"))
    );
    assert_eq!(gp.operations[0].tls.key_passwd, None);

    // Mutual exclusions for -C / --continue-at
    for bad_combo in [
        vec!["-q", "--range", "0-10", "-C", "-", "http://a"],
        vec!["-q", "--no-clobber", "-C", "5", "http://a"],
        vec!["-q", "--remove-on-error", "-C", "5", "http://a"],
        vec!["-q", "-C", "5", "--remove-on-error", "http://a"],
        vec!["-q", "--ip-tos", "NOT_A_TOS", "http://a"],
    ] {
        let argv: Vec<String> = bad_combo.into_iter().map(str::to_string).collect();
        assert!(parse_cli_args(&argv).is_err());
    }

    // 6. AWS SigV4: leading empty provider rejected + escaped username + missing host service error
    let creds = Credentials {
        username: "AK/KEY+1".to_string(),
        password: "secret".to_string(),
    };
    let u = Url::parse("https://s3.us-east-1.amazonaws.com/bucket/key").unwrap();
    assert!(sign_aws_sigv4(":amz", &creds, "GET", &u, &[], b"").is_err());
    let empty_spec_hdrs = sign_aws_sigv4("", &creds, "GET", &u, &[], b"").unwrap();
    let auth_val = &empty_spec_hdrs
        .iter()
        .find(|(k, _)| k == "Authorization")
        .unwrap()
        .1;
    assert!(auth_val.contains("Credential=AK%2FKEY%2B1/"));
    let no_dot = Url::parse("http://localhost/path").unwrap();
    assert!(sign_aws_sigv4("aws:amz", &creds, "GET", &no_dot, &[], b"").is_err());

    // 7. OCSP DER verification: good [0] passes, revoked [1] and unknown [2] and status!=0 fail
    fn build_ocsp_der(status_tag: u8, outer_status: u8) -> Vec<u8> {
        let wrap = |tag: u8, inner: &[u8]| -> Vec<u8> {
            let mut out = vec![tag, inner.len() as u8];
            out.extend_from_slice(inner);
            out
        };
        let cert_id = wrap(0x30, &[0x02, 0x01, 0x01]);
        let mut single_body = cert_id;
        single_body.extend_from_slice(&[status_tag, 0x00]);
        let single = wrap(0x30, &single_body);
        let responses = wrap(0x30, &single);
        let mut tbs = wrap(0x04, &[0x01]); // responderID placeholder
        tbs.extend_from_slice(&[0x18, 0x01, b'0']); // producedAt placeholder
        tbs.extend_from_slice(&responses);
        let tbs_seq = wrap(0x30, &tbs);
        let basic_seq = wrap(0x30, &tbs_seq);
        let basic_oct = wrap(0x04, &basic_seq);
        let mut rb_seq_inner = vec![0x06, 0x01, 0x01]; // OID placeholder
        rb_seq_inner.extend_from_slice(&basic_oct);
        let rb_seq = wrap(0x30, &rb_seq_inner);
        let rb_wrap = wrap(0xa0, &rb_seq);
        let mut outer = vec![0x0a, 0x01, outer_status];
        outer.extend_from_slice(&rb_wrap);
        wrap(0x30, &outer)
    }
    assert!(verify_ocsp_der(&build_ocsp_der(0x80, 0)).is_ok());
    assert!(verify_ocsp_der(&build_ocsp_der(0x81, 0)).is_err());
    assert!(verify_ocsp_der(&build_ocsp_der(0x82, 0)).is_err());
    assert!(verify_ocsp_der(&build_ocsp_der(0x80, 2)).is_err());
}

#[test]
fn psl_idn_libcurl_manual_and_version_parity() {
    // 1. Full PSL enforcement for cookies
    let mut jar = CookieJar::default();
    jar.parse_set_cookie("bad1=1; Domain=github.io", &Url::parse("https://app.github.io/").unwrap());
    jar.parse_set_cookie("bad2=1; Domain=s3.amazonaws.com", &Url::parse("https://b.s3.amazonaws.com/").unwrap());
    jar.parse_set_cookie("bad3=1; Domain=co.uk", &Url::parse("https://foo.co.uk/").unwrap());
    assert!(jar.is_empty());

    // Host equal to a public suffix stores host-only cookie (not tailmatch to subdomains)
    jar.parse_set_cookie("root=1; Domain=github.io", &Url::parse("https://github.io/").unwrap());
    assert_eq!(
        jar.cookie_header_for(&Url::parse("https://github.io/").unwrap()).as_deref(),
        Some("root=1")
    );
    assert_eq!(
        jar.cookie_header_for(&Url::parse("https://evil.github.io/").unwrap()),
        None
    );

    // Registrable domain allows subdomain tailmatch
    jar.parse_set_cookie("ok=2; Domain=example.com", &Url::parse("https://a.example.com/").unwrap());
    assert_eq!(
        jar.cookie_header_for(&Url::parse("https://b.example.com/").unwrap()).as_deref(),
        Some("ok=2")
    );

    // 2. IDN normalization across DNS, HSTS, Cookies, --resolve, and --connect-to
    assert_eq!(normalize_domain_ascii("münchen.de"), "xn--mnchen-3ya.de");
    let q = build_dns_query("münchen.de", 1, 0x1234);
    assert!(q.windows(19).any(|w| w == b"\x0exn--mnchen-3ya\x02de\x00"));

    let mut hsts = HstsCache::default();
    hsts.parse_header("münchen.de", "max-age=3600");
    let mut idn_url = Url::parse("http://münchen.de/test").unwrap();
    assert!(hsts.maybe_upgrade_url(&mut idn_url));
    assert_eq!(idn_url.scheme(), "https");

    let mut idn_jar = CookieJar::default();
    idn_jar.parse_set_cookie("idn=yes", &Url::parse("https://münchen.de/").unwrap());
    assert_eq!(
        idn_jar.cookie_header_for(&Url::parse("https://xn--mnchen-3ya.de/").unwrap()).as_deref(),
        Some("idn=yes")
    );

    // 3. Complete --libcurl generation across multi-ops, mime, proxy, TLS, and output file
    let dir = tempdir().unwrap();
    let out_c = dir.path().join("gen.c");
    let CliAction::Run(g) = parse_cli_args(&[
        "-q".to_string(),
        "-F".to_string(),
        "field=val".to_string(),
        "-x".to_string(),
        "http://proxy.local:8080".to_string(),
        "--cacert".to_string(),
        "/tmp/ca.pem".to_string(),
        "--pinnedpubkey".to_string(),
        "sha256//abc".to_string(),
        "-m".to_string(),
        "5".to_string(),
        "-L".to_string(),
        "-o".to_string(),
        "/tmp/resp.bin".to_string(),
        "https://example.org/a".to_string(),
        "-:".to_string(),
        "-d".to_string(),
        "x=1".to_string(),
        "https://example.org/b".to_string(),
    ])
    .unwrap() else {
        panic!("expected Run");
    };
    generate_libcurl_c_ops(&g.operations, &out_c).unwrap();
    let c_src = fs::read_to_string(&out_c).unwrap();
    for needle in [
        "curl_mime_init",
        "CURLOPT_MIMEPOST",
        "CURLOPT_PROXY",
        "CURLOPT_CAINFO",
        "CURLOPT_PINNEDPUBLICKEY",
        "CURLOPT_TIMEOUT_MS",
        "CURLOPT_FOLLOWLOCATION",
        "fopen(\"/tmp/resp.bin\", \"wb\")",
        "curl_easy_reset(hnd);",
        "CURLOPT_POSTFIELDS",
    ] {
        assert!(c_src.contains(needle), "missing {needle} in:\n{c_src}");
    }

    // 4. --version includes IDN & PSL; --manual includes full sections
    let CliAction::ExitOk(ver) = parse_cli_args(&["--version".to_string()]).unwrap() else {
        panic!("expected ExitOk");
    };
    assert!(ver.contains("IDN") && ver.contains("PSL"), "ver={ver}");
    let CliAction::ExitOk(man) = parse_cli_args(&["-M".to_string()]).unwrap() else {
        panic!("expected ExitOk");
    };
    for sec in ["RCURL(1)", "SYNOPSIS", "ENVIRONMENT", "EXIT STATUS", "--http3", "--mail-from"] {
        assert!(man.contains(sec), "missing manual section {sec}");
    }
}

#[test]
fn proxy_http3_socks5_gssapi_cli_and_keychain_helpers() {
    // 1. CLI parsing for --socks5-gssapi, --socks5-gssapi-nec, --socks5-gssapi-service, --proxy-http3, and proxy TLS flags
    let CliAction::Run(g) = parse_cli_args(&[
        "-q".to_string(),
        "-x".to_string(),
        "https://proxy.local:443".to_string(),
        "--proxy-http3".to_string(),
        "--socks5-gssapi".to_string(),
        "--socks5-gssapi-nec".to_string(),
        "--socks5-gssapi-service".to_string(),
        "customrcmd".to_string(),
        "--proxy-ssl-revoke-best-effort".to_string(),
        "--proxy-ssl-auto-client-cert".to_string(),
        "--ssl-revoke-best-effort".to_string(),
        "--ssl-auto-client-cert".to_string(),
        "https://example.org/".to_string(),
    ])
    .unwrap() else {
        panic!("expected Run");
    };
    let op = &g.operations[0];
    assert!(op.proxy_http3);
    assert!(op.socks5_gssapi);
    assert!(op.socks5_gssapi_nec);
    assert_eq!(op.proxy_service_name.as_deref(), Some("customrcmd"));
    assert!(op.ssl_revoke_best_effort);
    assert!(op.ssl_auto_client_cert);
    let p = op.proxy.as_ref().unwrap();
    assert!(p.tls.revoke_best_effort);
    assert!(p.tls.auto_client_cert);

    // 1b. Proxy TLS options passed before -x must survive merge_proxy, and --libcurl emits them cleanly
    let CliAction::Run(g_before) = parse_cli_args(&[
        "-q".to_string(),
        "--proxy-ssl-revoke-best-effort".to_string(),
        "--proxy-ssl-auto-client-cert".to_string(),
        "--proxy-cacert".to_string(),
        "/tmp/proxy-ca.pem".to_string(),
        "--proxy-http2".to_string(),
        "--socks5-gssapi".to_string(),
        "--socks5-gssapi-nec".to_string(),
        "--socks5-gssapi-service".to_string(),
        "rcmdtest".to_string(),
        "--ssl-revoke-best-effort".to_string(),
        "--ssl-auto-client-cert".to_string(),
        "-x".to_string(),
        "https://proxy.local:443".to_string(),
        "https://example.org/".to_string(),
    ])
    .unwrap() else {
        panic!("expected Run");
    };
    let merged_p = g_before.operations[0].proxy.as_ref().unwrap();
    assert!(merged_p.tls.revoke_best_effort);
    assert!(merged_p.tls.auto_client_cert);
    assert_eq!(
        merged_p.tls.cacert.as_deref(),
        Some(std::path::Path::new("/tmp/proxy-ca.pem"))
    );

    let lib_dir = tempdir().unwrap();
    let lib_c = lib_dir.path().join("opts.c");
    generate_libcurl_c_ops(&g_before.operations, &lib_c).unwrap();
    let lib_src = fs::read_to_string(&lib_c).unwrap();
    for needle in [
        "CURLOPT_SSL_OPTIONS",
        "CURLOPT_PROXYTYPE, (long)CURLPROXY_HTTPS2",
        "CURLOPT_SOCKS5_AUTH, (long)CURLAUTH_GSSAPI",
        "CURLOPT_SOCKS5_GSSAPI_NEC, 1L",
        "CURLOPT_PROXY_SERVICE_NAME, \"rcmdtest\"",
    ] {
        assert!(lib_src.contains(needle), "missing {needle} in:\n{lib_src}");
    }

    let CliAction::ExitOk(help_tls) =
        parse_cli_args(&["-h".to_string(), "tls".to_string()]).unwrap()
    else {
        panic!("expected help");
    };
    assert!(help_tls.contains("--ssl-auto-client-cert"));
    let CliAction::ExitOk(help_proxy) =
        parse_cli_args(&["-h".to_string(), "proxy".to_string()]).unwrap()
    else {
        panic!("expected help");
    };
    assert!(help_proxy.contains("--proxy-http3") && help_proxy.contains("--socks5-gssapi"));

    // 2. SPKI -> TLS SignatureScheme inference for ECDSA P-256 and P-384
    let kp256 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert256 = rcgen::CertificateParams::new(vec!["p256.local".to_string()])
        .unwrap()
        .self_signed(&kp256)
        .unwrap();
    let (alg256, schemes256) = infer_sig_schemes_for_cert(cert256.der()).unwrap();
    assert_eq!(alg256, rustls::SignatureAlgorithm::ECDSA);
    assert_eq!(schemes256, vec![rustls::SignatureScheme::ECDSA_NISTP256_SHA256]);

    let kp384 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let cert384 = rcgen::CertificateParams::new(vec!["p384.local".to_string()])
        .unwrap()
        .self_signed(&kp384)
        .unwrap();
    let (alg384, schemes384) = infer_sig_schemes_for_cert(cert384.der()).unwrap();
    assert_eq!(alg384, rustls::SignatureAlgorithm::ECDSA);
    assert_eq!(schemes384, vec![rustls::SignatureScheme::ECDSA_NISTP384_SHA384]);

    // 3. Keychain missing label error vs --ssl-auto-client-cert non-blocking config on macOS
    #[cfg(target_os = "macos")]
    {
        let missing_tls = TlsConfig {
            client_cert: Some("rcurl-missing-keychain-identity-zzz".into()),
            ..TlsConfig::default()
        };
        let err = build_client_config(&missing_tls, vec![], Default::default()).unwrap_err();
        assert_eq!(err.code, CurlCode::SslCertProblem);

        let auto_tls = TlsConfig {
            auto_client_cert: true,
            ..TlsConfig::default()
        };
        assert!(build_client_config(&auto_tls, vec![], Default::default()).is_ok());
    }
}
