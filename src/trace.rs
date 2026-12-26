use crate::types::TraceMode;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[derive(Clone)]
pub struct Tracer {
    inner: Arc<Mutex<TracerInner>>,
}

struct TracerInner {
    mode: TraceMode,
    trace_time: bool,
    trace_ids: bool,
    trace_config: Vec<String>,
    silent: bool,
    show_error: bool,
    start: Instant,
    err_sink: Sink,
    trace_sink: Option<File>,
}

enum Sink {
    Stderr,
    Stdout,
    File(File),
}

impl Sink {
    fn write_all(&mut self, bytes: &[u8]) {
        match self {
            Self::Stderr => {
                let _ = io::stderr().write_all(bytes);
            }
            Self::Stdout => {
                let _ = io::stdout().write_all(bytes);
            }
            Self::File(f) => {
                let _ = f.write_all(bytes);
            }
        }
    }

    fn flush(&mut self) {
        match self {
            Self::Stderr => {
                let _ = io::stderr().flush();
            }
            Self::Stdout => {
                let _ = io::stdout().flush();
            }
            Self::File(f) => {
                let _ = f.flush();
            }
        }
    }
}

impl Tracer {
    pub fn new(
        mode: TraceMode,
        trace_file: Option<&Path>,
        stderr_file: Option<&Path>,
        trace_time: bool,
        trace_ids: bool,
        silent: bool,
        show_error: bool,
    ) -> io::Result<Self> {
        let err_sink = match stderr_file {
            Some(p) if p == Path::new("-") => Sink::Stdout,
            Some(p) => Sink::File(OpenOptions::new().create(true).write(true).truncate(true).open(p)?),
            None => Sink::Stderr,
        };
        let trace_sink = match trace_file {
            Some(p) if p != Path::new("-") => {
                Some(OpenOptions::new().create(true).write(true).truncate(true).open(p)?)
            }
            _ => None,
        };
        Ok(Self {
            inner: Arc::new(Mutex::new(TracerInner {
                mode,
                trace_time,
                trace_ids,
                trace_config: Vec::new(),
                silent,
                show_error,
                start: Instant::now(),
                err_sink,
                trace_sink,
            })),
        })
    }

    pub fn set_trace_config(&self, specs: &[String]) {
        if let Ok(mut g) = self.inner.lock() {
            for s in specs {
                for tok in s.split(',').map(str::trim).filter(|x| !x.is_empty()) {
                    g.trace_config.push(tok.to_ascii_lowercase());
                }
            }
        }
    }

    pub fn info(&self, xfer_id: u64, conn_id: u64, msg: &str) {
        let Ok(mut g) = self.inner.lock() else { return };
        if g.mode == TraceMode::None {
            return;
        }
        if g.trace_config.iter().any(|t| t == "-all" || t == "-tcp")
            && !g.trace_config.iter().any(|t| t == "all" || t == "tcp")
        {
            return;
        }
        let prefix = format_prefix(g.trace_time, g.trace_ids, g.start, xfer_id, conn_id);
        let line = match g.mode {
            TraceMode::Verbose => format!("{prefix}* {msg}\n"),
            TraceMode::Ascii | TraceMode::Hex => format!("{prefix}== Info: {msg}\n"),
            TraceMode::None => return,
        };
        g.write_trace(line.as_bytes());
    }

    pub fn header_out(&self, xfer_id: u64, conn_id: u64, data: &str) {
        self.trace_text_block(xfer_id, conn_id, "> ", "=> Send header", data.as_bytes());
    }

    pub fn header_in(&self, xfer_id: u64, conn_id: u64, data: &str) {
        self.trace_text_block(xfer_id, conn_id, "< ", "<= Recv header", data.as_bytes());
    }

    pub fn data_out(&self, xfer_id: u64, conn_id: u64, data: &[u8]) {
        self.trace_data_block(xfer_id, conn_id, "=> Send data", data);
    }

    pub fn data_in(&self, xfer_id: u64, conn_id: u64, data: &[u8]) {
        self.trace_data_block(xfer_id, conn_id, "<= Recv data", data);
    }

    pub fn error_msg(&self, msg: &str) {
        let Ok(mut g) = self.inner.lock() else { return };
        if g.silent && !g.show_error {
            return;
        }
        g.err_sink.write_all(msg.as_bytes());
        if !msg.ends_with('\n') {
            g.err_sink.write_all(b"\n");
        }
        g.err_sink.flush();
    }

    pub fn write_err_raw(&self, msg: &str) {
        let Ok(mut g) = self.inner.lock() else { return };
        g.err_sink.write_all(msg.as_bytes());
        g.err_sink.flush();
    }

    fn trace_text_block(&self, xfer_id: u64, conn_id: u64, v_prefix: &str, t_label: &str, data: &[u8]) {
        let Ok(mut g) = self.inner.lock() else { return };
        let prefix = format_prefix(g.trace_time, g.trace_ids, g.start, xfer_id, conn_id);
        match g.mode {
            TraceMode::None => {}
            TraceMode::Verbose => {
                let text = String::from_utf8_lossy(data);
                for line in text.lines() {
                    let out = format!("{prefix}{v_prefix}{line}\n");
                    g.write_trace(out.as_bytes());
                }
            }
            TraceMode::Ascii => {
                let hdr = format!("{prefix}{t_label}, {} bytes (0x{:x})\n", data.len(), data.len());
                g.write_trace(hdr.as_bytes());
                g.write_trace(&format_ascii_dump(data));
            }
            TraceMode::Hex => {
                let hdr = format!("{prefix}{t_label}, {} bytes (0x{:x})\n", data.len(), data.len());
                g.write_trace(hdr.as_bytes());
                g.write_trace(&format_hex_dump(data));
            }
        }
    }

    fn trace_data_block(&self, xfer_id: u64, conn_id: u64, t_label: &str, data: &[u8]) {
        let Ok(mut g) = self.inner.lock() else { return };
        let prefix = format_prefix(g.trace_time, g.trace_ids, g.start, xfer_id, conn_id);
        match g.mode {
            TraceMode::None | TraceMode::Verbose => {}
            TraceMode::Ascii => {
                let hdr = format!("{prefix}{t_label}, {} bytes (0x{:x})\n", data.len(), data.len());
                g.write_trace(hdr.as_bytes());
                g.write_trace(&format_ascii_dump(data));
            }
            TraceMode::Hex => {
                let hdr = format!("{prefix}{t_label}, {} bytes (0x{:x})\n", data.len(), data.len());
                g.write_trace(hdr.as_bytes());
                g.write_trace(&format_hex_dump(data));
            }
        }
    }
}

impl TracerInner {
    fn write_trace(&mut self, bytes: &[u8]) {
        if let Some(f) = &mut self.trace_sink {
            let _ = f.write_all(bytes);
            let _ = f.flush();
        } else {
            self.err_sink.write_all(bytes);
            self.err_sink.flush();
        }
    }
}

fn format_prefix(
    trace_time: bool,
    trace_ids: bool,
    start: Instant,
    xfer_id: u64,
    conn_id: u64,
) -> String {
    let mut s = String::new();
    if trace_time {
        let elapsed = start.elapsed();
        let secs = elapsed.as_secs();
        let micros = elapsed.subsec_micros();
        s.push_str(&format!("{:02}:{:02}:{:02}.{micros:06} ", (secs / 3600) % 24, (secs / 60) % 60, secs % 60));
    }
    if trace_ids {
        s.push_str(&format!("[{xfer_id}-{conn_id}] "));
    }
    s
}

fn format_ascii_dump(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for (idx, chunk) in data.chunks(64).enumerate() {
        let _ = write!(out, "{:04x}: ", idx * 64);
        for &b in chunk {
            let ch = if (0x20..0x7f).contains(&b) { b } else { b'.' };
            out.push(ch);
        }
        out.push(b'\n');
    }
    out
}

fn format_hex_dump(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for (idx, chunk) in data.chunks(16).enumerate() {
        let _ = write!(out, "{:04x}: ", idx * 16);
        for i in 0..16 {
            if i < chunk.len() {
                let _ = write!(out, "{:02x} ", chunk[i]);
            } else {
                out.extend_from_slice(b"   ");
            }
        }
        out.push(b' ');
        for &b in chunk {
            let ch = if (0x20..0x7f).contains(&b) { b } else { b'.' };
            out.push(ch);
        }
        out.push(b'\n');
    }
    out
}
