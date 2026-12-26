# rcurl

Pure-Rust `curl 8.25.0` CLI, native Rust client library (`Easy`, `run_args`, `run_global`), and C `libcurl` ABI (`cdylib` / `staticlib`).

## Highlights

- **28 Protocol Tokens**: `dict`, `file`, `ftp`, `ftps`, `gopher`, `gophers`, `http`, `https`, `imap`, `imaps`, `ipfs`, `ipns`, `ldap`, `ldaps`, `mqtt`, `mqtts`, `pop3`, `pop3s`, `rtsp`, `rtsps`, `scp`, `sftp`, `smtp`, `smtps`, `telnet`, `tftp`, `ws`, `wss`
- **Modern TLS & Auth**: `rustls` + `aws-lc-rs`, HTTP/1.0–HTTP/3 (QUIC), NTLMv2, Kerberos/SPNEGO, RFC 9421 HTTP Message Signatures, AWS SigV4, Digest/Basic/Bearer, `.netrc`, and cryptographic OCSP stapling
- **Drop-In Interfaces**: `curl 8.25.0` CLI flags/config files (`.curlrc`, `-K`, `--variable`), async Rust `Easy` API, and C `-lrcurl` ABI (`curl_easy_*`, pipe-woken non-blocking `curl_multi_*`, `curl_share_*`, `curl_url_*`, `curl_mime_*`, `curl_ws_*`)

Verified `rcurl --version` capability strings:

```text
Protocols: dict file ftp ftps gopher gophers http https imap imaps ipfs ipns ldap ldaps mqtt mqtts pop3 pop3s rtsp rtsps scp sftp smtp smtps telnet tftp ws wss
Features: alt-svc AsynchDNS DoH HSTS HTTP2 HTTP3 HTTPS-proxy IPv6 Largefile libz brotli zstd NTLM SPNEGO SSL threadsafe UnixSockets
```

## Installation

### macOS (Apple Silicon / `aarch64-apple-darwin`)

Download the prebuilt binary from [GitHub Releases](https://github.com/IsmeetXD/rcurl/releases/latest):

```sh
curl -LO https://github.com/IsmeetXD/rcurl/releases/download/v0.1.0/rcurl-v0.1.0-aarch64-apple-darwin.tar.gz
tar -xzf rcurl-v0.1.0-aarch64-apple-darwin.tar.gz
sudo mv rcurl-v0.1.0-aarch64-apple-darwin/rcurl /usr/local/bin/
rcurl --version
```

*(Optional: move `librcurl.dylib` and `librcurl.a` to `/usr/local/lib/` if linking C/C++ programs with `-lrcurl`.)*

### Linux & Intel macOS (Build from Source)

Requires [Rust](https://rustup.rs/) (`cargo`) and a C compiler (`cc` / `gcc` / `clang`) + `cmake` (for `aws-lc-sys`):

```sh
cargo install --git https://github.com/IsmeetXD/rcurl.git
rcurl --version
```

Or clone and build locally:

```sh
git clone https://github.com/IsmeetXD/rcurl.git
cd rcurl
cargo build --release
sudo cp target/release/rcurl /usr/local/bin/
```

## Quick Start

```sh
cargo build --release
```

Build artifacts:
- **CLI binary**: `target/release/rcurl`
- **C `libcurl` libraries**: `target/release/librcurl.dylib` (or `.so`) and `target/release/librcurl.a`

### Rust Library

```rust
use rcurl::Easy;

#[tokio::main]
async fn main() -> rcurl::error::Result<()> {
    let outcome = Easy::new("https://example.com")
        .method("GET")
        .header("Accept: application/json")
        .follow_location(true)
        .perform()
        .await?;

    println!("HTTP {}", outcome.stats.http_code);
    println!("{}", String::from_utf8_lossy(&outcome.body));
    Ok(())
}
```

### C `libcurl` ABI

Link with `-lrcurl` (`ffi.rs` + `c_shim.c`):
- **Easy & Callbacks**: `curl_easy_*` including `pause`, `upkeep`, `header`/`nextheader`, `option_by_*`, `CURLINFO_TLS_SSL_PTR`, and `opensocket`/`closesocket`/`sockopt`/`prereq`/`resolver_start`/`seek`/`trailer`/`hstsread`/`hstswrite`/`ssh_hostkey`/`ssh_key`/`wildcard`/`interleave` callbacks
- **Multi & Push**: Non-blocking pipe-woken `curl_multi_*` (`socket_action`, `socket`, `socket_all`, `fdset`, `waitfds`, `timeout`, `poll`, `wait`, `wakeup`) with `CURLMOPT_SOCKETFUNCTION`, `TIMERFUNCTION`, `PUSHFUNCTION`, and `curl_pushheader_*`
- **Helpers**: `curl_share_*`, `curl_url_*`, `curl_mime_*`, `curl_ws_*`, `curl_formadd`/`formget`/`formfree`, `curl_slist_*`, `curl_m*printf`

## Capabilities

| Area | Implemented Features |
|---|---|
| **HTTP & WebSockets** | HTTP/1.0, HTTP/1.1, HTTP/2 (ALPN, prior knowledge, server push), HTTP/3 (QUIC via `quinn` + `h3`, Happy Eyeballs TCP fallback), `ws://`/`wss://`, connection pooling (`maxage-conn`, `maxlifetime-conn`, `--fresh-connect`, `--forbid-reuse`), redirects (`-L`, `--location-trusted`, cross-origin auth/cookie/`httpsig` & HTTPS→HTTP `Referer` stripping, `--post301`/`302`/`303`), `-d`/`--json`/`--url-query`/`-G`, `-F` multipart MIME, `gzip`/`deflate`/`br`/`zstd` decompression with `--max-filesize` guard, byte ranges (`-r`, `-C`), ETags, `--time-cond`, RFC 6265bis cookies (`__Secure-`, `__Host-`), HSTS, Alt-Svc, `--http200-aliases`, `--keep-sending-on-error`, chunked trailers, streaming >1 MiB `-T` uploads |
| **Mail (`smtp`/`imap`/`pop3`)** | Implicit TLS (`*s`) & `STARTTLS`/`STLS` (`--ssl`, `--ssl-reqd`), `--server-response-timeout`; SASL `SCRAM-SHA-256`, `SCRAM-SHA-1`, `GSSAPI`, `DIGEST-MD5`, `CRAM-MD5`, `EXTERNAL`, `PLAIN`, `LOGIN`, `XOAUTH2`, `OAUTHBEARER`, `--sasl-authzid`/`--sasl-ir`/`--login-options`; SMTP (`MAIL FROM`, `--mail-rcpt*`, `--mail-auth`, dot-stuffing, `-X`); IMAP (`SELECT`, `UID*`/`SECTION`/`PARTIAL`, literal `{size}`, `APPEND` with `--upload-flags`, `LIST`, `SEARCH`); POP3 (`CAPA`, `APOP`, `USER`/`PASS`, `LIST`, `RETR`) |
| **SSH (`sftp`/`scp`)** | Pure-Rust `russh` + `russh-sftp`: range transfers (`-r`, `-C`), listings (`-l`), uploads (`-T`, `-a`, `--ftp-create-dirs`), `-Q` commands (`mkdir`, `rmdir`, `rm`, `rename`, `ln`/`symlink`, `chmod`, `pwd`), `/~/` resolution, `--new-file-perms`, `scp -f`/`-t`, key/password auth (`--key`, `--pass`), host verification (`--hostpubmd5`, `--hostpubsha256`, `--knownhosts`, `-k`), `--compressed-ssh` |
| **FTP, TFTP, LDAP & RTSP** | FTP/FTPS (`EPSV`/`PASV` with `ftp_skip_pasv_ip`, `EPRT`/`PORT`, `AUTH TLS`, `--ftp-pret`/`ccc`/`method`, `-Q`, `PWD` entry path, `WILDCARDMATCH`, proxy tunneling); TFTP (`RRQ`/`WRQ`, `--tftp-blksize`, `--tftp-no-options`); pure-Rust ASN.1 BER LDAPv3 (`Bind`, `StartTLS`, filter search, LDIF); RTSP (`OPTIONS`–`TEARDOWN`/`RECEIVE`, `CSeq`/`Session`, `$ch` RTP interleaving); `file://`, `dict://`, `gopher(s)://`, `telnet://`, `mqtt(s)://`, `ipfs://`/`ipns://` |
| **Auth & TLS (`rustls`)** | Basic, Digest (`MD5*`, `SHA-256*`, `SHA-512-256`), Bearer, `.netrc` (`-n`, `--netrc-*`), AWS SigV4, NTLMv2 (`--ntlm*`, `--anyauth`), Kerberos/SPNEGO (`--negotiate*`), RFC 9421 HTTP Signatures (`Ed25519`, `HMAC-SHA256`); `--cacert`/`--capath`/`--ca-native` (`--ca-cache-timeout`), PEM/DER/PKCS#12 `--cert`/`--key`, SHA-256 `--pinnedpubkey`, `-k`, `--tlsv1.2`/`1.3`, `--tls-max`, `--no-alpn`, `--crlfile`, `--cert-status` OCSP verification, `--ssl-sessions`, `--issuer-cert*`, `--ech`, `--curves`, `--sigalgs`, `SSLKEYLOGFILE` |
| **Networking & CLI** | HTTP/HTTPS/SOCKS4/4a/5/5h proxies, `--preproxy`, `--noproxy`, Unix sockets (`--unix-socket`, `--abstract-unix-socket`), `--resolve`, `--connect-to`, `--dns-*`, `--doh-url`, `--haproxy-*`, `--limit-rate` / `CURLOPT_MAX_SEND_SPEED_LARGE`, `--rate`, `-Z` parallel transfers (`--fail-early`), URL globs (`{}`, `[]`, `-g`), `-K`/`.curlrc`/`--variable`/`--expand-*`, `-w`/JSON write-out, `-h <category>`, `-v`/`--trace*`, `--libcurl` |

## Architecture

```text
src/
  lib.rs, main.rs           Rust API (Easy, run_args, run_global) & CLI exit codes
  cli.rs, config.rs         CLI flags (-h, --version), .curlrc / -K config & --variable
  runner.rs, types.rs       Globbing, parallel -Z execution, retries, core structs
  error.rs, util.rs         libcurl CURLE_* exit codes, URL/rate parsing, security checks
  net.rs, tls.rs, dns.rs    Sockets, proxies, HAProxy, rustls/OCSP/SPKI/ECH, DoH & DNS cache
  auth.rs, ntlm.rs          Basic, Digest, AWS SigV4, .netrc, RFC 1320 MD4 & NTLMv2
  httpsig.rs, gssapi.rs     RFC 9421 HTTP Signatures, dynamic GSSAPI / SPNEGO
  http_client.rs, http_pool.rs, http3.rs   HTTP/1.x, HTTP/2, HTTP/3, redirects, pooling
  mime.rs, cookie.rs, hsts.rs, altsvc.rs   Multipart MIME, RFC 6265bis cookies, HSTS, Alt-Svc
  ws.rs, ftp.rs, tftp.rs    WebSockets, FTP/FTPS (WILDCARDMATCH), TFTP
  mail.rs, ssh.rs           SMTP/IMAP/POP3 + SASL; SFTP & SCP (russh / russh-sftp)
  ldap.rs, simple_protos.rs, file_proto.rs, ipfs.rs   LDAPv3, RTSP/MQTT/DICT/Gopher/Telnet, file://, IPFS
  urlglob.rs, writeout.rs, trace.rs, libcurl_gen.rs, progress.rs   Globs, -w, tracing, --libcurl, progress
  ffi.rs, c_shim.c          C libcurl ABI & variadic shims (setopt/getinfo/formadd/mprintf)
tests/                      27 unit & live integration tests across 6 test files
```

## Verification

```sh
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

| Suite | Cases | Focus |
|---|---|---|
| `tests/unit_and_core.rs` | `7` | URL globbing, config/variable expansion, SPKI pinning, MIME/CLI parsing, auth/cookies/HSTS/OCSP |
| `tests/live_integration.rs` | `3` | HTTP/1.1, compression, redirects, TLS/H2, WebSockets, HTTP/SOCKS proxies, Unix sockets, `file://`, `Easy` API |
| `tests/protocols_live.rs` | `1` | Live FTP, FTPS, TFTP, DICT, Gopher/Gophers, Telnet, RTSP, MQTT, DoH, HAProxy, IPFS/IPNS |
| `tests/mail_ssh_auth_live.rs` | `5` | SMTP/SMTPS, IMAP/IMAPS, POP3, SFTP/SCP, NTLMv2 HTTP/Proxy, RFC 9421 HTTPSig, `--preproxy` |
| `tests/h3_ldap_ffi_live.rs` | `5` | Live HTTP/3 (QUIC) + fallback, LDAP/LDAPS/StartTLS/LDIF, GSSAPI/SPNEGO, CLI & C ABI parity |
| `tests/security_and_parity.rs` | `6` | Smuggling/bomb/OCSP crypto/cross-origin guards, >1 MiB streaming, rate limits, response timeouts, early abort, FTP `WILDCARDMATCH`, RTSP `$ch` interleave, TLS sessions, FFI callbacks/`pause`/`upkeep`/`formget`/`CURLINFO_TLS_SSL_PTR`/non-blocking `curl_multi_*` + H2 push |

## Security & Compatibility Notes

- **Removed Protocols**: SSLv2 (`-2`/`--sslv2`) and SSLv3 (`-3`/`--sslv3`) are disabled and return exit code `4` (`CurlCode::NotBuiltIn`).
- **TLS & Legacy Options**: `rustls` uses TLS 1.2/1.3 AEAD suites and omits TLS-SRP (`--tlsauthtype`/`--tlsuser`) and CBC BEAST workarounds (`--ssl-allow-beast`); `--ssl-auto-client-cert` and legacy system flags (`--wdebug`, `--metalink`, `--false-start`, `--npn`) are accepted as no-ops.
- **Test Scope**: Verified with `rcurl`'s 27 native Rust unit and local live-server integration tests (the upstream `curl/tests` Perl harness was not run).
