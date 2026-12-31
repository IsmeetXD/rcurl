use crate::altsvc::AltSvcCache;
use crate::cookie::CookieJar;
use crate::error::{CurlCode, RcurlError, Result};
use crate::hsts::HstsCache;
use crate::http_client::execute_http_with_options;
use crate::http_pool::UploadSource;
use crate::net::resolve_interface_bind_ip;
use crate::progress::ProgressReporter;
use crate::trace::Tracer;
use crate::types::{IpVersionPref, OperationConfig, ProgressMode};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;

const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;

/// Resolves `host` via DoH (`--doh-url`) or explicit UDP DNS servers (`--dns-servers`).
pub async fn resolve_via_custom_dns(
    host: &str,
    port: u16,
    cfg: &OperationConfig,
    tracer: &Tracer,
    is_proxy: bool,
) -> Result<Option<Vec<SocketAddr>>> {
    if let Some(doh_url) = &cfg.doh_url {
        let addrs = resolve_doh(doh_url, host, port, cfg, tracer).await?;
        if addrs.is_empty() {
            return Err(RcurlError::new(
                if is_proxy {
                    CurlCode::CouldntResolveProxy
                } else {
                    CurlCode::CouldntResolveHost
                },
                format!("DoH could not resolve host: {host}"),
            ));
        }
        return Ok(Some(addrs));
    }

    if let Some(servers) = &cfg.dns_servers {
        let addrs = resolve_udp_dns(
            servers,
            host,
            port,
            cfg.ip_version,
            cfg.dns_ipv4_addr.as_deref(),
            cfg.dns_ipv6_addr.as_deref(),
            cfg.dns_interface.as_deref(),
        )
        .await?;
        if addrs.is_empty() {
            return Err(RcurlError::new(
                if is_proxy {
                    CurlCode::CouldntResolveProxy
                } else {
                    CurlCode::CouldntResolveHost
                },
                format!("DNS servers could not resolve host: {host}"),
            ));
        }
        return Ok(Some(addrs));
    }

    Ok(None)
}

async fn resolve_doh(
    doh_url: &str,
    host: &str,
    port: u16,
    cfg: &OperationConfig,
    tracer: &Tracer,
) -> Result<Vec<SocketAddr>> {
    let mut qtypes = Vec::new();
    if cfg.ip_version != IpVersionPref::V6 {
        qtypes.push(QTYPE_A);
    }
    if cfg.ip_version != IpVersionPref::V4 {
        qtypes.push(QTYPE_AAAA);
    }

    let mut out = Vec::new();
    for qtype in qtypes {
        let packet = build_dns_query(host, qtype, 0x1337 ^ qtype);
        let resp_bytes = send_doh_wire(doh_url, &packet, cfg, tracer).await?;
        for ip in parse_dns_response(&resp_bytes)? {
            out.push(SocketAddr::new(ip, port));
        }
    }
    Ok(out)
}

async fn send_doh_wire(
    doh_url: &str,
    wire_query: &[u8],
    cfg: &OperationConfig,
    tracer: &Tracer,
) -> Result<Vec<u8>> {
    use crate::types::TlsConfig;
    let doh_cfg = OperationConfig {
        method: Some("POST".to_string()),
        headers: vec![
            "Content-Type: application/dns-message".to_string(),
            "Accept: application/dns-message".to_string(),
        ],
        tls: TlsConfig {
            insecure: cfg.doh_insecure,
            cert_status: cfg.doh_cert_status,
            cacert: cfg.tls.cacert.clone(),
            capath: cfg.tls.capath.clone(),
            ca_native: cfg.tls.ca_native,
            ..TlsConfig::default()
        },
        proxy: cfg.proxy.clone(),
        preproxy: cfg.preproxy.clone(),
        noproxy: cfg.noproxy.clone(),
        connect_timeout: cfg.connect_timeout,
        max_time: Some(Duration::from_secs(10)),
        resolve: cfg.resolve.clone(),
        connect_to: cfg.connect_to.clone(),
        ..OperationConfig::default()
    };

    let mut cookies = CookieJar::default();
    let mut hsts = HstsCache::default();
    let mut altsvc = AltSvcCache::default();
    let mut progress = ProgressReporter::new(ProgressMode::None, true, false, tracer.clone());

    let outcome = Box::pin(execute_http_with_options(
        doh_url,
        UploadSource::Bytes(wire_query),
        None,
        None,
        &doh_cfg,
        &mut cookies,
        &mut hsts,
        &mut altsvc,
        tracer,
        &mut progress,
        0,
        0,
        0,
    ))
    .await?;
    if outcome.stats.http_code >= 400 {
        return Err(RcurlError::new(
            CurlCode::CouldntResolveHost,
            format!("DoH server returned HTTP {}", outcome.stats.http_code),
        ));
    }
    Ok(outcome.body)
}

async fn resolve_udp_dns(
    servers: &str,
    host: &str,
    port: u16,
    ip_pref: IpVersionPref,
    bind_v4: Option<&str>,
    bind_v6: Option<&str>,
    dns_iface: Option<&str>,
) -> Result<Vec<SocketAddr>> {
    let mut qtypes = Vec::new();
    if ip_pref != IpVersionPref::V6 {
        qtypes.push(QTYPE_A);
    }
    if ip_pref != IpVersionPref::V4 {
        qtypes.push(QTYPE_AAAA);
    }

    let mut server_addrs = Vec::new();
    for s in servers.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let sa: SocketAddr = if s.contains(':') && !s.starts_with('[') && s.matches(':').count() == 1 {
            s.parse().map_err(|_| {
                RcurlError::new(CurlCode::BadFunctionArgument, format!("invalid DNS server '{s}'"))
            })?
        } else if let Ok(ip) = s.trim_matches(['[', ']']).parse::<IpAddr>() {
            SocketAddr::new(ip, 53)
        } else if let Ok(sa) = s.parse::<SocketAddr>() {
            sa
        } else {
            return Err(RcurlError::new(
                CurlCode::BadFunctionArgument,
                format!("invalid DNS server '{s}'"),
            ));
        };
        server_addrs.push(sa);
    }

    let mut out = Vec::new();
    for sa in server_addrs {
        let bind_ip = if sa.is_ipv4() {
            match bind_v4.or(dns_iface) {
                Some(spec) => resolve_interface_bind_ip(spec, true)
                    .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                None => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            }
        } else {
            match bind_v6.or(dns_iface) {
                Some(spec) => resolve_interface_bind_ip(spec, false)
                    .unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
                None => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            }
        };
        let bind_addr = SocketAddr::new(bind_ip, 0);
        let Ok(sock) = UdpSocket::bind(bind_addr).await else { continue };
        for &qtype in &qtypes {
            let query = build_dns_query(host, qtype, 0x4200 ^ qtype);
            if sock.send_to(&query, sa).await.is_err() {
                continue;
            }
            let mut buf = [0u8; 4096];
            if let Ok(Ok((n, _))) =
                tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf)).await
                && let Ok(ips) = parse_dns_response(&buf[..n])
            {
                for ip in ips {
                    out.push(SocketAddr::new(ip, port));
                }
            }
        }
        if !out.is_empty() {
            break;
        }
    }
    Ok(out)
}

pub fn build_dns_query(host: &str, qtype: u16, tx_id: u16) -> Vec<u8> {
    let ascii_host = crate::util::normalize_domain_ascii(host);
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    for label in ascii_host.trim_end_matches('.').split('.') {
        let lb = label.as_bytes();
        if !lb.is_empty() && lb.len() <= 63 {
            pkt.push(lb.len() as u8);
            pkt.extend_from_slice(lb);
        }
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // IN class
    pkt
}

pub fn parse_dns_response(pkt: &[u8]) -> Result<Vec<IpAddr>> {
    if pkt.len() < 12 {
        return Err(RcurlError::new(
            CurlCode::WeirdServerReply,
            "DNS response packet too short",
        ));
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut pos = 12usize;

    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 4 > pkt.len() {
            return Err(RcurlError::new(CurlCode::WeirdServerReply, "truncated DNS question"));
        }
        pos += 4;
    }

    let mut ips = Vec::new();
    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            break;
        }
        if rtype == QTYPE_A && rdlen == 4 {
            ips.push(IpAddr::V4(Ipv4Addr::new(
                pkt[pos],
                pkt[pos + 1],
                pkt[pos + 2],
                pkt[pos + 3],
            )));
        } else if rtype == QTYPE_AAAA && rdlen == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&pkt[pos..pos + 16]);
            ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
        }
        pos += rdlen;
    }
    Ok(ips)
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Result<usize> {
    let mut steps = 0usize;
    loop {
        if pos >= pkt.len() || steps > 128 {
            return Err(RcurlError::new(CurlCode::WeirdServerReply, "invalid DNS name"));
        }
        let len = pkt[pos];
        if len == 0 {
            return Ok(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 2 > pkt.len() {
                return Err(RcurlError::new(CurlCode::WeirdServerReply, "truncated DNS pointer"));
            }
            return Ok(pos + 2);
        }
        pos += 1 + (len as usize);
        steps += 1;
    }
}
