//! How numbers, sizes, ages, meters and sparklines read on screen (ui-spec 2.3). Both interfaces
//! show the strings made here, so they read the same.

/// `18342` → `18,342`.
pub fn number(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// A rate with one decimal: `2.4`; negative or not-a-number reads `0.0`.
/// A measured value (a kperf counter, a time): whole numbers grouped (`8,400`), else two
/// significant decimals at most (`1.42`, `22.4`, `0.004`); `—` when not finite.
pub fn value(v: f64) -> String {
    if !v.is_finite() {
        return "—".into();
    }
    if v.abs() >= 100.0 || (v.fract() == 0.0 && v.abs() < 1e15) {
        let n = number(v.abs().round() as u64);
        return if v < 0.0 { format!("-{n}") } else { n };
    }
    let digits = if v.abs() >= 10.0 {
        1
    } else if v.abs() >= 1.0 {
        2
    } else {
        3
    };
    format!("{v:.digits$}")
}

pub fn rate(per_s: f64) -> String {
    if per_s.is_finite() && per_s > 0.0 {
        format!("{per_s:.1}")
    } else {
        "0.0".into()
    }
}

/// Bytes in the shortest useful unit: `64B`, `20K`, `7.0M`, `1.2G`, `3.4T`.
pub fn bytes(b: u64) -> String {
    const K: u64 = 1024;
    match b {
        b if b >= K.pow(4) => format!("{:.1}T", b as f64 / K.pow(4) as f64),
        b if b >= K.pow(3) => format!("{:.1}G", b as f64 / K.pow(3) as f64),
        b if b >= K.pow(2) => format!("{:.1}M", b as f64 / K.pow(2) as f64),
        b if b >= K => format!("{}K", (b as f64 / K as f64).round() as u64),
        b => format!("{b}B"),
    }
}

/// An age in its largest whole unit: `5s`, `3m`, `2h`, `4d`.
pub fn age(secs: u64) -> String {
    match secs {
        s if s < 60 => format!("{s}s"),
        s if s < 3600 => format!("{}m", s / 60),
        s if s < 86_400 => format!("{}h", s / 3600),
        s => format!("{}d", s / 86_400),
    }
}

/// The age of `then_ms` at `now_ms` ([`age`]); a time in the future reads `0s`.
pub fn age_ms(now_ms: i64, then_ms: i64) -> String {
    age((now_ms.saturating_sub(then_ms).max(0) / 1000) as u64)
}

/// Uptime as `top` shows it: `12 min`, `4:12`, `6d 4:12`.
pub fn uptime(secs: u64) -> String {
    let (days, rest) = (secs / 86_400, secs % 86_400);
    let (hours, minutes) = (rest / 3600, rest % 3600 / 60);
    match (days, hours) {
        (0, 0) => format!("{minutes} min"),
        (0, h) => format!("{h}:{minutes:02}"),
        (d, h) => format!("{d}d {h}:{minutes:02}"),
    }
}

/// A share as a percentage with one decimal: `99.2%`.
pub fn percent(fraction: f64) -> String {
    let f = if fraction.is_finite() { fraction } else { 0.0 };
    format!("{:.1}%", f * 100.0)
}

/// A meter `width` cells wide: `[|||       ]`; the share is clamped to 0–1.
pub fn meter(fraction: f64, width: usize) -> String {
    let f = if fraction.is_finite() {
        fraction.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let full = (f * width as f64).round() as usize;
    format!("[{}{}]", "|".repeat(full), " ".repeat(width - full))
}

/// Block characters, lowest to highest.
pub const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
/// The same steps for terminals without block characters (`--ascii`).
pub const ASCII_BARS: [char; 8] = ['_', '.', ':', '-', '=', '+', '*', '#'];

/// One character per value, scaled to the largest: zeros are the lowest bar, the largest the
/// highest, anything above zero at least the second.
pub fn sparkline(values: &[u64]) -> String {
    sparkline_with(values, &BARS)
}

/// [`sparkline`] with other characters, e.g. [`ASCII_BARS`].
pub fn sparkline_with(values: &[u64], bars: &[char; 8]) -> String {
    sparkline_to(values, values.iter().copied().max().unwrap_or(0), bars)
}

/// [`sparkline_with`] against a given largest value, so several lines share one scale.
pub fn sparkline_to(values: &[u64], max: u64, bars: &[char; 8]) -> String {
    values
        .iter()
        .map(|&v| {
            if v == 0 || max == 0 {
                bars[0]
            } else {
                bars[((v as f64 / max as f64 * 7.0).round() as usize).clamp(1, 7)]
            }
        })
        .collect()
}

/// Connections an hour from which each shade of a 24-hour strip starts; below the first is none.
/// Fixed steps, so a shade means the same on every row, page and refresh.
pub const SHADE_STEPS: [u64; 6] = [1, 3, 10, 30, 100, 300];

/// The shade of an hour with `conns` connections: 0 for none, up to 6.
pub fn shade(conns: u64) -> u8 {
    SHADE_STEPS.iter().filter(|&&s| conns >= s).count() as u8
}

/// What [`shades`]' characters stand for.
pub const SHADE_LEGEND: &str = "an hour: · 0  ░ 1+  ▒ 10+  ▓ 100+  █ 300+";

/// A strip as text, one character per hour: `·` none, `░` 1+, `▒` 10+, `▓` 100+, `█` 300+.
pub fn shades(levels: &[u8]) -> String {
    levels
        .iter()
        .map(|l| match l {
            0 => '·',
            1 | 2 => '░',
            3 | 4 => '▒',
            5 => '▓',
            _ => '█',
        })
        .collect()
}

/// `text` cut to `width` characters, the last one `…` when cut.
pub fn truncate(text: &str, width: usize) -> String {
    let count = text.chars().count();
    if count <= width {
        return text.to_owned();
    }
    if width == 0 {
        return String::new();
    }
    let mut out: String = text.chars().take(width - 1).collect();
    out.push('…');
    out
}

/// A path's last part: `/usr/bin/curl` → `curl`, `C:\…\example.exe` → `example.exe`.
pub fn program_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// The time of day of `ms` (Unix epoch) in UTC: `14:02:11`.
pub fn clock_utc(ms: i64) -> String {
    let secs = ms.div_euclid(1000).rem_euclid(86_400);
    format!(
        "{:02}:{:02}:{:02}",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

/// A countdown as the status bar shows it: whole seconds left, rounded up, and as many filled
/// boxes of `of`: `3 ▮▮▮`, `1 ▮▯▯`.
pub fn countdown(ms_left: u64, of: u64) -> String {
    let n = ms_left.div_ceil(1000).min(of);
    format!(
        "{n} {}{}",
        "▮".repeat(n as usize),
        "▯".repeat((of - n) as usize)
    )
}

/// A rate in bytes per second: `0B/s`, `20K/s`, `1.2M/s`.
pub fn bytes_rate(per_s: f64) -> String {
    let b = if per_s.is_finite() && per_s > 0.0 {
        per_s.round() as u64
    } else {
        0
    };
    format!("{}/s", bytes(b))
}

/// How a summary item reads against its limit (ui-spec 2.6 item 5): both interfaces colour it
/// from this (the TUI also underlines a warning and makes an error bold, for `NO_COLOR`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    #[default]
    Normal,
    Warning,
    Error,
}

/// Dropped events: any is an error (specs 6.2.1 lists drops as critical).
pub fn dropped_severity(drops: u64, critical: bool) -> Severity {
    if drops > 0 || critical {
        Severity::Error
    } else {
        Severity::Normal
    }
}

/// A count that should stay level (QUIC flows held for their handshake): rising since the
/// reading before is a warning.
pub fn rising_severity(now: u64, before: Option<u64>) -> Severity {
    match before {
        Some(b) if now > b => Severity::Warning,
        _ => Severity::Normal,
    }
}

/// A health word from scribed: `ok` is normal; `degraded`, `fallback` and other words a warning;
/// `down`, `detached` and `failed` an error.
pub fn health_severity(health: &str) -> Severity {
    match health {
        "ok" | "" | "running" => Severity::Normal,
        "down" | "detached" | "failed" => Severity::Error,
        _ => Severity::Warning,
    }
}

/// The events a sink holds in its spool, from its detail (`spooling 1,204 events (…)`, as the
/// storage manager writes it); `None` when it isn't spooling.
pub fn spool_events(detail: &str) -> Option<u64> {
    let rest = &detail[detail.find("spooling")? + "spooling".len()..];
    let digits: String = rest
        .trim_start_matches([' ', ':'])
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == ',')
        .filter(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

/// A spool: holding events is a warning, holding more than at the reading before an error (the
/// sink isn't catching up).
pub fn spool_severity(now: Option<u64>, before: Option<u64>) -> Severity {
    match (now, before) {
        (Some(n), Some(b)) if n > b => Severity::Error,
        (Some(n), _) if n > 0 => Severity::Warning,
        _ => Severity::Normal,
    }
}
