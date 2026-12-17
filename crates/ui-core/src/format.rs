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
    let max = values.iter().copied().max().unwrap_or(0);
    values
        .iter()
        .map(|&v| {
            if v == 0 || max == 0 {
                bars[0]
            } else {
                let step = (v as f64 / max as f64 * 7.0).round() as usize;
                bars[step.clamp(1, 7)]
            }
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
