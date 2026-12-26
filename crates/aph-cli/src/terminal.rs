//! Terminal effects are opt-in by capability. Never emit controls to a pipe.
use std::env;
use std::io::{self, IsTerminal, Write};
use std::time::{Duration, Instant};

pub const SPINNER_FRAMES: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

/// Zero-dependency terminal UI helper respecting `NO_COLOR`, `TERM=dumb`, TTY, and `--no-color`.
#[derive(Debug, Clone, Copy)]
pub struct TermUi {
    pub is_tty: bool,
    pub color: bool,
}

impl TermUi {
    pub fn detect(no_color_flag: bool) -> Self {
        let is_tty = io::stderr().is_terminal();
        let env_no_color = env::var_os("NO_COLOR").is_some();
        let dumb = env::var("TERM")
            .map(|t| t.eq_ignore_ascii_case("dumb"))
            .unwrap_or(false);
        let color = is_tty && !no_color_flag && !env_no_color && !dumb;
        Self {
            is_tty: color,
            color,
        }
    }

    #[cfg(test)]
    pub fn plain() -> Self {
        Self {
            is_tty: false,
            color: false,
        }
    }

    fn wrap(&self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    pub fn brand(&self, s: &str) -> String {
        self.wrap("1;36", s)
    }
    pub fn cyan(&self, s: &str) -> String {
        self.wrap("1;36", s)
    }
    pub fn amber(&self, s: &str) -> String {
        self.wrap("1;33", s)
    }
    pub fn green(&self, s: &str) -> String {
        self.wrap("1;32", s)
    }
    pub fn red(&self, s: &str) -> String {
        self.wrap("1;31", s)
    }
    pub fn dim(&self, s: &str) -> String {
        self.wrap("2", s)
    }
    pub fn bold(&self, s: &str) -> String {
        self.wrap("1", s)
    }

    pub fn clear_line(&self) {
        if self.is_tty {
            let mut err = io::stderr();
            let _ = write!(err, "\r\x1b[2K");
            let _ = err.flush();
        }
    }
}

/// Crisp Unicode progress/quota bar (`█` filled, `░` empty), safe for any float input.
pub fn render_bar(ratio: f64, width: usize) -> String {
    let w = width.max(1);
    let clamped = if ratio.is_finite() {
        ratio.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let filled = (clamped * w as f64).round() as usize;
    let filled = filled.min(w);
    let empty = w - filled;
    format!("{}{}", "█".repeat(filled), "░".repeat(empty))
}

/// Format elapsed seconds as `HH:MM:SS`.
pub fn format_duration(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

impl TermUi {
    pub fn interactive(plain: bool) -> Self {
        Self::detect(plain || !io::stdout().is_terminal() || env::var_os("CI").is_some())
    }
}

/// A transient stderr status. Completion is counted after work, including on
/// partial scans. Dropping it clears the line even on early returns.
pub struct Progress {
    ui: TermUi,
    label: &'static str,
    total: usize,
    last: Option<Instant>,
}

impl Progress {
    pub fn new(ui: TermUi, label: &'static str, total: usize) -> Self {
        let mut progress = Self {
            ui,
            label,
            total,
            last: None,
        };
        progress.show(0);
        progress
    }

    pub fn show(&mut self, done: usize) {
        if !self.ui.is_tty || self.total == 0 {
            return;
        }
        if done < self.total
            && self
                .last
                .is_some_and(|t| t.elapsed() < Duration::from_millis(80))
        {
            return;
        }
        self.last = Some(Instant::now());
        let bar = render_bar(done as f64 / self.total as f64, 14);
        let mut err = io::stderr().lock();
        let _ = write!(
            err,
            "\r\x1b[2K  {}  {}  {done}/{}",
            self.label,
            self.ui.cyan(&bar),
            self.total
        );
        let _ = err.flush();
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        if self.last.is_some() {
            self.ui.clear_line();
        }
    }
}
