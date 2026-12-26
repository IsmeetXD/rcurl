use crate::dns::resolve_via_custom_dns;
use crate::error::{CurlCode, RcurlError, Result};
use crate::net::{apply_connect_to, resolve_host_addrs};
use crate::progress::ProgressReporter;
use crate::trace::Tracer;
use crate::types::{OperationConfig, TransferStats};
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use url::Url;

const OP_RRQ: u16 = 1;
const OP_WRQ: u16 = 2;
const OP_DATA: u16 = 3;
const OP_ACK: u16 = 4;
const OP_ERROR: u16 = 5;
const OP_OACK: u16 = 6;

pub async fn execute_tftp(
    url: &Url,
    cfg: &OperationConfig,
    upload_data: Option<&[u8]>,
    tracer: &Tracer,
    progress: &mut ProgressReporter,
    stats: &mut TransferStats,
) -> Result<Vec<u8>> {
    let start = Instant::now();
    stats.scheme = "TFTP".to_string();
    stats.effective_url = url.to_string();
    stats.method = if upload_data.is_some() { "PUT" } else { "GET" }.to_string();

    let orig_host = url
        .host_str()
        .ok_or_else(|| RcurlError::new(CurlCode::UrlMalformat, "TFTP URL missing host"))?
        .trim_matches(['[', ']'])
        .to_string();
    let orig_port = url.port().unwrap_or(69);
    let (host, port) = apply_connect_to(&orig_host, orig_port, &cfg.connect_to);

    let addrs = if let Some(custom) = resolve_via_custom_dns(&host, port, cfg, tracer, false).await? {
        custom
    } else {
        resolve_host_addrs(&host, port, cfg.ip_version, &cfg.resolve, false).await?
    };
    let server_addr = addrs[0];
    stats.remote_ip = Some(server_addr.ip().to_string());
    stats.remote_port = Some(server_addr.port());
    stats.time_namelookup = start.elapsed();

    let bind_addr = if server_addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let sock = UdpSocket::bind(bind_addr).await.map_err(|e| {
        RcurlError::new(CurlCode::CouldntConnect, format!("TFTP UDP bind error: {e}"))
    })?;
    if let Ok(la) = sock.local_addr() {
        stats.local_ip = Some(la.ip().to_string());
        stats.local_port = Some(la.port());
    }
    stats.num_connects += 1;

    let remote_file = percent_encoding::percent_decode_str(url.path().trim_start_matches('/'))
        .decode_utf8_lossy()
        .to_string();
    if remote_file.is_empty() {
        return Err(RcurlError::new(
            CurlCode::UrlMalformat,
            "TFTP URL missing filename",
        ));
    }
    let mode = if cfg.use_ascii { "netascii" } else { "octet" };
    let req_blksize = cfg.tftp_blksize.max(8);

    let mut req = Vec::new();
    let opcode = if upload_data.is_some() { OP_WRQ } else { OP_RRQ };
    req.extend_from_slice(&opcode.to_be_bytes());
    req.extend_from_slice(remote_file.as_bytes());
    req.push(0);
    req.extend_from_slice(mode.as_bytes());
    req.push(0);

    if !cfg.tftp_no_options {
        req.extend_from_slice(b"blksize\0");
        req.extend_from_slice(req_blksize.to_string().as_bytes());
        req.push(0);
        if let Some(up) = upload_data {
            req.extend_from_slice(b"tsize\0");
            req.extend_from_slice(up.len().to_string().as_bytes());
            req.push(0);
        }
    }

    tracer.info(
        stats.xfer_id,
        stats.conn_id,
        &format!("TFTP {} '{}' ({mode}) to {server_addr}", if opcode == OP_WRQ { "WRQ" } else { "RRQ" }, remote_file),
    );

    if let Some(up_data) = upload_data {
        tftp_upload(&sock, server_addr, &req, up_data, req_blksize, cfg, progress, stats).await?;
        stats.time_total = start.elapsed();
        Ok(Vec::new())
    } else {
        let out = tftp_download(&sock, server_addr, &req, req_blksize, cfg, progress, stats).await?;
        stats.time_total = start.elapsed();
        Ok(out)
    }
}

#[allow(clippy::too_many_arguments)]
async fn tftp_download(
    sock: &UdpSocket,
    server_addr: SocketAddr,
    req_pkt: &[u8],
    default_blksize: u16,
    cfg: &OperationConfig,
    progress: &mut ProgressReporter,
    stats: &mut TransferStats,
) -> Result<Vec<u8>> {
    let mut blksize = 512usize;
    let mut peer_tid: Option<SocketAddr> = None;
    let mut out = Vec::new();
    let mut expected_block: u16 = 1;
    let mut last_sent = req_pkt.to_vec();
    let mut send_target = server_addr;
    let mut buf = vec![0u8; (default_blksize as usize).max(512) + 64];

    sock.send_to(&last_sent, send_target)
        .await
        .map_err(|e| RcurlError::new(CurlCode::SendError, format!("TFTP send error: {e}")))?;
    stats.time_pretransfer = Duration::ZERO;

    let mut retries = 0u32;
    loop {
        let recv_res = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf)).await;
        let (n, from) = match recv_res {
            Ok(Ok(pair)) => {
                retries = 0;
                pair
            }
            Ok(Err(e)) => {
                return Err(RcurlError::new(CurlCode::RecvError, format!("TFTP recv error: {e}")));
            }
            Err(_) => {
                retries += 1;
                if retries > 5 {
                    return Err(RcurlError::new(
                        CurlCode::OperationTimedout,
                        "TFTP transfer timed out",
                    ));
                }
                sock.send_to(&last_sent, send_target)
                    .await
                    .map_err(|e| RcurlError::new(CurlCode::SendError, format!("TFTP retry error: {e}")))?;
                continue;
            }
        };

        if let Some(tid) = peer_tid {
            if from != tid {
                let err_pkt = build_tftp_error(5, "Unknown transfer ID");
                let _ = sock.send_to(&err_pkt, from).await;
                continue;
            }
        } else {
            peer_tid = Some(from);
            send_target = from;
        }

        if n < 4 && (n < 2 || u16::from_be_bytes([buf[0], buf[1]]) != OP_OACK) {
            continue;
        }
        let op = u16::from_be_bytes([buf[0], buf[1]]);
        match op {
            OP_OACK => {
                if let Some(negotiated) = parse_oack_blksize(&buf[2..n]) {
                    blksize = negotiated.max(8) as usize;
                    if buf.len() < blksize + 64 {
                        buf.resize(blksize + 64, 0);
                    }
                }
                last_sent = build_tftp_ack(0);
                sock.send_to(&last_sent, send_target)
                    .await
                    .map_err(|e| RcurlError::new(CurlCode::SendError, format!("TFTP ACK error: {e}")))?;
            }
            OP_DATA => {
                let block = u16::from_be_bytes([buf[2], buf[3]]);
                let data = &buf[4..n];
                if block == expected_block {
                    out.extend_from_slice(data);
                    if let Some(max) = cfg.max_filesize
                        && (out.len() as u64) > max
                    {
                        return Err(RcurlError::new(
                            CurlCode::FilesizeExceeded,
                            format!("TFTP download exceeded max-filesize {max}"),
                        ));
                    }
                    progress.update(out.len() as u64, 0, false);
                    last_sent = build_tftp_ack(block);
                    sock.send_to(&last_sent, send_target)
                        .await
                        .map_err(|e| RcurlError::new(CurlCode::SendError, format!("TFTP ACK error: {e}")))?;
                    expected_block = expected_block.wrapping_add(1);
                    if data.len() < blksize {
                        break;
                    }
                } else if block == expected_block.wrapping_sub(1) {
                    let ack = build_tftp_ack(block);
                    let _ = sock.send_to(&ack, send_target).await;
                }
            }
            OP_ERROR => {
                return Err(map_tftp_error(&buf[..n]));
            }
            _ => {}
        }
    }

    stats.size_download = out.len() as u64;
    stats.size_delivered = out.len() as u64;
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
async fn tftp_upload(
    sock: &UdpSocket,
    server_addr: SocketAddr,
    req_pkt: &[u8],
    data: &[u8],
    default_blksize: u16,
    _cfg: &OperationConfig,
    progress: &mut ProgressReporter,
    stats: &mut TransferStats,
) -> Result<()> {
    let mut blksize = 512usize;
    let mut peer_tid: Option<SocketAddr> = None;
    let mut send_target = server_addr;
    let mut buf = vec![0u8; (default_blksize as usize).max(512) + 64];

    let mut last_sent = req_pkt.to_vec();
    sock.send_to(&last_sent, send_target)
        .await
        .map_err(|e| RcurlError::new(CurlCode::SendError, format!("TFTP WRQ error: {e}")))?;

    let mut current_block: u16 = 0;
    let mut offset: usize = 0;
    let mut sent_final = false;
    let mut retries = 0u32;
    progress.set_totals(None, Some(data.len() as u64));

    loop {
        let recv_res = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf)).await;
        let (n, from) = match recv_res {
            Ok(Ok(pair)) => {
                retries = 0;
                pair
            }
            Ok(Err(e)) => {
                return Err(RcurlError::new(CurlCode::RecvError, format!("TFTP recv error: {e}")))
            }
            Err(_) => {
                retries += 1;
                if retries > 5 {
                    return Err(RcurlError::new(
                        CurlCode::OperationTimedout,
                        "TFTP upload timed out",
                    ));
                }
                sock.send_to(&last_sent, send_target)
                    .await
                    .map_err(|e| RcurlError::new(CurlCode::SendError, format!("TFTP retry error: {e}")))?;
                continue;
            }
        };

        if let Some(tid) = peer_tid {
            if from != tid {
                continue;
            }
        } else {
            peer_tid = Some(from);
            send_target = from;
        }
        if n < 2 {
            continue;
        }
        let op = u16::from_be_bytes([buf[0], buf[1]]);
        match op {
            OP_OACK => {
                if let Some(negotiated) = parse_oack_blksize(&buf[2..n]) {
                    blksize = negotiated.max(8) as usize;
                }
                current_block = 1;
                let end = (offset + blksize).min(data.len());
                let chunk = &data[offset..end];
                sent_final = chunk.len() < blksize;
                last_sent = build_tftp_data(current_block, chunk);
                offset = end;
                sock.send_to(&last_sent, send_target)
                    .await
                    .map_err(|e| RcurlError::new(CurlCode::SendError, format!("TFTP DATA error: {e}")))?;
                progress.update(0, offset as u64, false);
            }
            OP_ACK if n >= 4 => {
                let acked = u16::from_be_bytes([buf[2], buf[3]]);
                if acked == current_block {
                    if sent_final {
                        break;
                    }
                    current_block = current_block.wrapping_add(1);
                    let end = (offset + blksize).min(data.len());
                    let chunk = &data[offset..end];
                    sent_final = chunk.len() < blksize;
                    last_sent = build_tftp_data(current_block, chunk);
                    offset = end;
                    sock.send_to(&last_sent, send_target)
                        .await
                        .map_err(|e| RcurlError::new(CurlCode::SendError, format!("TFTP DATA error: {e}")))?;
                    progress.update(0, offset as u64, false);
                }
            }
            OP_ERROR => {
                return Err(map_tftp_error(&buf[..n]));
            }
            _ => {}
        }
    }

    stats.size_upload = data.len() as u64;
    Ok(())
}

fn build_tftp_ack(block: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(4);
    pkt.extend_from_slice(&OP_ACK.to_be_bytes());
    pkt.extend_from_slice(&block.to_be_bytes());
    pkt
}

fn build_tftp_data(block: u16, data: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(4 + data.len());
    pkt.extend_from_slice(&OP_DATA.to_be_bytes());
    pkt.extend_from_slice(&block.to_be_bytes());
    pkt.extend_from_slice(data);
    pkt
}

fn build_tftp_error(code: u16, msg: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(5 + msg.len());
    pkt.extend_from_slice(&OP_ERROR.to_be_bytes());
    pkt.extend_from_slice(&code.to_be_bytes());
    pkt.extend_from_slice(msg.as_bytes());
    pkt.push(0);
    pkt
}

fn parse_oack_blksize(opts: &[u8]) -> Option<u16> {
    let parts: Vec<&[u8]> = opts.split(|&b| b == 0).collect();
    let mut i = 0;
    while i + 1 < parts.len() {
        if parts[i].eq_ignore_ascii_case(b"blksize") {
            return std::str::from_utf8(parts[i + 1]).ok()?.parse().ok();
        }
        i += 2;
    }
    None
}

fn map_tftp_error(pkt: &[u8]) -> RcurlError {
    let err_num = if pkt.len() >= 4 {
        u16::from_be_bytes([pkt[2], pkt[3]])
    } else {
        0
    };
    let msg = if pkt.len() > 4 {
        String::from_utf8_lossy(&pkt[4..])
            .trim_end_matches('\0')
            .to_string()
    } else {
        "TFTP error".to_string()
    };
    let code = match err_num {
        1 => CurlCode::TftpNotfound,
        2 => CurlCode::TftpPerm,
        3 => CurlCode::RemoteDiskFull,
        4 => CurlCode::TftpIllegal,
        5 => CurlCode::TftpUnknownid,
        6 => CurlCode::RemoteFileExists,
        7 => CurlCode::TftpNosuchuser,
        _ => CurlCode::WeirdServerReply,
    };
    RcurlError::new(code, msg)
}
