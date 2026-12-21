//! Numbers, bytes, ages, meters and sparklines read as in the mockups.

use scribe_ui_core::format::*;

#[test]
fn numbers_rates_and_percentages() {
    assert_eq!(number(0), "0");
    assert_eq!(number(999), "999");
    assert_eq!(number(1000), "1,000");
    assert_eq!(number(18_342), "18,342");
    assert_eq!(number(1_234_567), "1,234,567");
    assert_eq!(rate(2.44), "2.4");
    assert_eq!(rate(-1.0), "0.0");
    assert_eq!(rate(f64::NAN), "0.0");
    assert_eq!(percent(0.992), "99.2%");
    assert_eq!(percent(f64::INFINITY), "0.0%");
}

#[test]
fn bytes_use_the_shortest_unit() {
    assert_eq!(bytes(64), "64B");
    assert_eq!(bytes(517), "517B");
    assert_eq!(bytes(20_480), "20K");
    assert_eq!(bytes(1_536), "2K");
    assert_eq!(bytes(7_340_032), "7.0M");
    assert_eq!(bytes(1 << 30), "1.0G");
    assert_eq!(bytes(3 << 40), "3.0T");
}

#[test]
fn ages_uptimes_and_clocks() {
    assert_eq!(age(5), "5s");
    assert_eq!(age(59), "59s");
    assert_eq!(age(60), "1m");
    assert_eq!(age(3_599), "59m");
    assert_eq!(age(3_600), "1h");
    assert_eq!(age(90_000), "1d");
    assert_eq!(age_ms(10_000, 4_000), "6s");
    assert_eq!(age_ms(4_000, 10_000), "0s", "a time ahead reads 0s");
    assert_eq!(uptime(59), "0 min");
    assert_eq!(uptime(12 * 60), "12 min");
    assert_eq!(uptime(4 * 3600 + 12 * 60), "4:12");
    assert_eq!(uptime(86_400), "1d 0:00");
    assert_eq!(uptime(6 * 86_400 + 4 * 3600 + 12 * 60), "6d 4:12");
    assert_eq!(clock_utc(1_700_038_800_000), "09:00:00");
    assert_eq!(clock_utc(1_700_038_800_000 + 3_723_000), "10:02:03");
}

#[test]
fn meters_sparklines_and_countdowns() {
    assert_eq!(meter(0.3, 10), "[|||       ]");
    assert_eq!(meter(0.0, 4), "[    ]");
    assert_eq!(meter(2.0, 4), "[||||]", "clamped");
    assert_eq!(meter(f64::NAN, 2), "[  ]");
    assert_eq!(sparkline(&[]), "");
    assert_eq!(sparkline(&[0, 0, 0]), "▁▁▁");
    assert_eq!(sparkline(&[0, 1, 2, 4, 8]), "▁▂▃▅█");
    assert_eq!(sparkline(&[1, 1000]), "▂█", "anything above zero shows");
    assert_eq!(sparkline_with(&[0, 8], &ASCII_BARS), "_#");
    assert_eq!(countdown(3_000, 3), "3 ▮▮▮");
    assert_eq!(countdown(2_500, 3), "3 ▮▮▮");
    assert_eq!(countdown(800, 3), "1 ▮▯▯");
    assert_eq!(countdown(0, 3), "0 ▯▯▯");
}

#[test]
fn text_is_cut_with_an_ellipsis() {
    assert_eq!(truncate("api.example.com", 20), "api.example.com");
    assert_eq!(truncate("api.example.com", 8), "api.exa…");
    assert_eq!(truncate("äöü", 2), "ä…", "characters, not bytes");
    assert_eq!(truncate("abc", 0), "");
    assert_eq!(program_name("/usr/bin/curl"), "curl");
    assert_eq!(
        program_name(r"C:\Program Files\Example Corp\bin\example.exe"),
        "example.exe"
    );
    assert_eq!(program_name("agent"), "agent");
}

#[test]
fn live_values_as_scribe_kperf_prints_them() {
    assert_eq!(value(18.0), "18");
    assert_eq!(value(125_000.0), "125,000");
    assert_eq!(value(830_000.4), "830,000");
    assert_eq!(value(21.37), "21.4");
    assert_eq!(value(1.426), "1.43");
    assert_eq!(value(0.004), "0.004");
    assert_eq!(value(-250.0), "-250");
    assert_eq!(value(f64::NAN), "—");
}
