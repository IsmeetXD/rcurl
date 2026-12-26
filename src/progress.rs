use crate::trace::Tracer;
use crate::types::ProgressMode;
use std::io::IsTerminal;
use std::time::{Duration, Instant};

pub struct ProgressReporter {
    mode: ProgressMode,
    tracer: Tracer,
    start: Instant,
    last_emit: Instant,
    total: Option<u64>,
    downloaded: u64,
    uploaded: u64,
    upload_total: Option<u64>,
    enabled: bool,
}

impl ProgressReporter {
    pub fn new(mode: ProgressMode, silent: bool, stdout_is_target: bool, tracer: Tracer) -> Self {
        let stderr_is_tty = std::io::stderr().is_terminal();
        let enabled = !silent
            && mode != ProgressMode::None
            && (mode == ProgressMode::Bar || !stdout_is_target || stderr_is_tty);
        let now = Instant::now();
        Self {
            mode,
            tracer,
            start: now,
            last_emit: now.checked_sub(Duration::from_secs(1)).unwrap_or(now),
            total: None,
            downloaded: 0,
            uploaded: 0,
            upload_total: None,
            enabled,
        }
    }

    pub fn set_totals(&mut self, download_total: Option<u64>, upload_total: Option<u64>) {
        self.total = download_total;
        self.upload_total = upload_total;
    }

    pub fn update(&mut self, downloaded: u64, uploaded: u64, force: bool) {
        self.downloaded = downloaded;
        self.uploaded = uploaded;
        if !self.enabled {
            return;
        }
        if !force && self.last_emit.elapsed() < Duration::from_millis(200) {
            return;
        }
        self.last_emit = Instant::now();
        let elapsed = self.start.elapsed().as_secs_f64().max(0.001);
        let line = match self.mode {
            ProgressMode::Bar => {
                let pct = match self.total {
                    Some(t) if t > 0 => ((self.downloaded as f64 / t as f64) * 100.0).min(100.0),
                    _ => 0.0,
                };
                let filled = ((pct / 100.0) * 50.0).round() as usize;
                let bar = "#".repeat(filled);
                let space = " ".repeat(50usize.saturating_sub(filled));
                format!("\r{bar}{space} {pct:5.1}%")
            }
            ProgressMode::Stats => {
                let dl_speed = format_size((self.downloaded as f64 / elapsed) as u64);
                let ul_speed = format_size((self.uploaded as f64 / elapsed) as u64);
                let dl_str = format_size(self.downloaded);
                let tot_str = self
                    .total
                    .map(format_size)
                    .unwrap_or_else(|| "--".to_string());
                let pct = match self.total {
                    Some(t) if t > 0 => format!("{:3.0}", (self.downloaded as f64 * 100.0 / t as f64).min(100.0)),
                    _ => " --".to_string(),
                };
                format!(
                    "\r{pct}% {tot_str:>6} {dl_str:>6} {dl_speed:>7}/s {ul_speed:>7}/s"
                )
            }
            ProgressMode::None => return,
        };
        self.tracer.write_err_raw(&line);
    }

    pub fn finish(&mut self) {
        if self.enabled {
            self.update(self.downloaded, self.uploaded, true);
            self.tracer.write_err_raw("\n");
        }
    }
}

fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["", "k", "M", "G", "T"];
    let mut val = bytes as f64;
    let mut idx = 0usize;
    while val >= 1024.0 && idx + 1 < UNITS.len() {
        val /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes}")
    } else if val >= 100.0 {
        format!("{val:.0}{}", UNITS[idx])
    } else {
        format!("{val:.1}{}", UNITS[idx])
    }
}
