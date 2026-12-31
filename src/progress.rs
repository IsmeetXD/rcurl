use crate::trace::Tracer;
use crate::types::ProgressMode;
use std::io::IsTerminal;
use std::time::{Duration, Instant};

pub struct ProgressReporter {
    mode: ProgressMode,
    tracer: Tracer,
    start: Instant,
    last_emit: Instant,
    last_sample_at: Instant,
    last_sample_bytes: u64,
    current_speed: u64,
    header_printed: bool,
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
            last_sample_at: now,
            last_sample_bytes: 0,
            current_speed: 0,
            header_printed: false,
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

        let sample_dt = self.last_sample_at.elapsed().as_secs_f64();
        let total_moved = downloaded.saturating_add(uploaded);
        if sample_dt >= 0.2 {
            let delta = total_moved.saturating_sub(self.last_sample_bytes);
            self.current_speed = (delta as f64 / sample_dt) as u64;
            self.last_sample_at = Instant::now();
            self.last_sample_bytes = total_moved;
        }

        let elapsed = self.start.elapsed();
        let elapsed_secs = elapsed.as_secs_f64().max(0.001);
        match self.mode {
            ProgressMode::Bar => {
                let pct = match self.total {
                    Some(t) if t > 0 => ((self.downloaded as f64 / t as f64) * 100.0).min(100.0),
                    _ => 0.0,
                };
                let filled = ((pct / 100.0) * 50.0).round() as usize;
                let bar = "#".repeat(filled);
                let space = " ".repeat(50usize.saturating_sub(filled));
                self.tracer.write_err_raw(&format!("\r{bar}{space} {pct:5.1}%"));
            }
            ProgressMode::Stats => {
                if !self.header_printed {
                    self.header_printed = true;
                    self.tracer.write_err_raw(
                        "  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n\
                                                         Dload  Upload   Total   Spent    Left  Speed\n",
                    );
                }
                let expected_all = match (self.total, self.upload_total) {
                    (Some(d), Some(u)) => Some(d.saturating_add(u)),
                    (Some(d), None) => Some(d),
                    (None, Some(u)) => Some(u),
                    (None, None) => None,
                };
                let pct_total = pct_str(total_moved, expected_all);
                let pct_recv = pct_str(self.downloaded, self.total);
                let pct_xferd = pct_str(self.uploaded, self.upload_total);

                let dl_avg = format_size((self.downloaded as f64 / elapsed_secs) as u64);
                let ul_avg = format_size((self.uploaded as f64 / elapsed_secs) as u64);
                let cur_spd = format_size(if self.current_speed > 0 {
                    self.current_speed
                } else {
                    (total_moved as f64 / elapsed_secs) as u64
                });
                let tot_str = format_size(expected_all.unwrap_or(0));
                let dl_str = format_size(self.downloaded);
                let ul_str = format_size(self.uploaded);

                let spent_s = elapsed.as_secs();
                let (tot_time, left_time) = match expected_all {
                    Some(exp) if exp > 0 && total_moved > 0 => {
                        let speed = total_moved as f64 / elapsed_secs;
                        let est_total = (exp as f64 / speed).round() as u64;
                        let rem = est_total.saturating_sub(spent_s);
                        (fmt_hms(est_total), fmt_hms(rem))
                    }
                    _ => ("--:--:--".to_string(), "--:--:--".to_string()),
                };
                let spent_time = fmt_hms(spent_s);

                let line = format!(
                    "\r{pct_total:>3} {tot_str:>5}  {pct_recv:>3} {dl_str:>5}  {pct_xferd:>3} {ul_str:>5}  {dl_avg:>5}  {ul_avg:>5} {tot_time:>8} {spent_time:>8} {left_time:>8} {cur_spd:>5}"
                );
                self.tracer.write_err_raw(&line);
            }
            ProgressMode::None => {}
        }
    }

    pub fn finish(&mut self) {
        if self.enabled {
            self.update(self.downloaded, self.uploaded, true);
            self.tracer.write_err_raw("\n");
        }
    }
}

fn pct_str(done: u64, total: Option<u64>) -> String {
    match total {
        Some(t) if t > 0 => format!("{}", ((done as f64 * 100.0) / t as f64).min(100.0).round() as u64),
        _ => "0".to_string(),
    }
}

fn fmt_hms(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if h >= 100 {
        format!("{h:3}:{m:02}")
    } else {
        format!("{h:02}:{m:02}:{s:02}")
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
