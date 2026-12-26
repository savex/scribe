//! What `scribe` prints for people.

use std::collections::HashMap;

use scribe_api::pb;
use scribe_cli::output;

const T0: i64 = 1_700_000_000_000; // 2023-11-14T22:13:20Z

#[test]
fn tables_pad_every_column_but_the_last() {
    let text = output::table(
        &["A", "LONG HEADER", "C"],
        &[
            vec!["wide cell".into(), "x".into(), "end".into()],
            vec!["y".into(), "z".into(), "".into()],
        ],
    );
    assert_eq!(
        text,
        "A          LONG HEADER  C\nwide cell  x            end\ny          z\n"
    );
}

#[test]
fn sizes_read_in_binary_units() {
    assert_eq!(output::bytes(0), "0 B");
    assert_eq!(output::bytes(1023), "1023 B");
    assert_eq!(output::bytes(1536), "1.5 KiB");
    assert_eq!(output::bytes(7 * 1024 * 1024), "7.0 MiB");
}

fn status() -> pb::Status {
    pb::Status {
        api_version: 1,
        daemon_version: "0.1.0".into(),
        run_state: "running".into(),
        uptime_s: 93_600,
        config_path: "/etc/scribe/scribe.toml".into(),
        config_loaded_ms: T0,
        mode: "caution".into(),
        profile: "default".into(),
        sensor: Some(pb::Sensor {
            name: "pcap".into(),
            process_info: false,
            health: "fallback".into(),
            fallback: true,
            attribution: None,
        }),
        storage: Some(pb::Storage {
            state: Some(pb::StorageTarget {
                name: "state".into(),
                kind: "sqlite".into(),
                health: "ok".into(),
                detail: String::new(),
            }),
            sinks: vec![pb::StorageTarget {
                name: "central".into(),
                kind: "postgres".into(),
                health: "degraded".into(),
                detail: "spooling 1204 events (90000 bytes)".into(),
            }],
        }),
        counters_since_ms: T0,
        counters: Some(pb::Counters {
            flows: 18_342,
            flows_per_s: 2.4,
            events_per_s: 2.6,
            alerts: 2,
            new_hosts: 1,
            ..Default::default()
        }),
        critical: vec![pb::Critical {
            kind: "fallback_sensor".into(),
            detail: "pcap sensor in use: no process info".into(),
        }],
        modules: vec![
            pb::Module {
                id: "url".into(),
                version: 1,
                enabled: true,
                state: "running".into(),
                health: "ok".into(),
                ..Default::default()
            },
            pb::Module {
                id: "kperf".into(),
                version: 1,
                ..Default::default()
            },
        ],
        ..Default::default()
    }
}

#[test]
fn status_lists_critical_metrics_first() {
    let text = output::status(&status(), false);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[0], "scribed 0.1.0 (API 1): running, up 1d 2h");
    assert_eq!(
        lines[1],
        "! fallback_sensor: pcap sensor in use: no process info"
    );
    assert_eq!(lines[2], "mode       caution, profile default");
    for part in [
        "sensor     pcap, no process info, fallback",
        "config     /etc/scribe/scribe.toml, loaded 2023-11-14T22:13:20Z",
        "18342 flows (2.4/s), 2.6 events/s, 2 alerts, 1 new host",
        "storage    state: sqlite ok",
        "           sink central: postgres degraded (spooling 1204 events (90000 bytes))",
        "modules    url 1: running, ok",
        "           kperf 1: not enabled",
    ] {
        assert!(text.contains(part), "{part:?} missing in\n{text}");
    }
    let colored = output::status(&status(), true);
    assert!(colored.contains("\x1b[1;31m! fallback_sensor"), "{colored}");
}

#[test]
fn attribution_shows_the_hit_rate_and_table_reads() {
    let mut s = status();
    s.sensor = Some(pb::Sensor {
        name: "pcap+sockets".into(),
        process_info: true,
        health: "ok".into(),
        fallback: false,
        attribution: Some(pb::Attribution {
            attributed: 940,
            missed: 60,
            scans: 52,
            slow_scans: 0,
            last_scan_s: 0.003,
            max_scan_s: 0.012,
        }),
    });
    let text = output::status(&s, false);
    assert!(
        text.contains("process    940 of 1000 new flows (94%); socket table: 52 reads, last 3 ms, max 12 ms\n"),
        "{text}"
    );
    let native = pb::Attribution {
        attributed: 2,
        missed: 0,
        ..Default::default()
    };
    assert_eq!(
        output::attribution(&native),
        "2 of 2 new flows (100%)",
        "a native sensor reads no socket table"
    );
    let slow = pb::Attribution {
        attributed: 0,
        missed: 0,
        scans: 3,
        slow_scans: 2,
        last_scan_s: 0.08,
        max_scan_s: 0.12,
    };
    assert_eq!(
        output::attribution(&slow),
        "no new flows yet; socket table: 3 reads, last 80 ms, max 120 ms, 2 over budget"
    );
    assert!(!output::status(&status(), false).contains("process    "));
}

#[test]
fn hibernation_shows_since_until_and_who() {
    let s = pb::Status {
        run_state: "hibernating".into(),
        hibernating_since_ms: Some(T0),
        hibernating_until_ms: Some(T0 + 1_800_000),
        hibernated_by: "alice (uid 1000, pid 4242)".into(),
        ..status()
    };
    let text = output::status(&s, false);
    assert!(
        text.contains("hibernate  since 2023-11-14T22:13:20Z until 2023-11-14T22:43:20Z, by alice (uid 1000, pid 4242)"),
        "{text}"
    );
    assert_eq!(
        output::run_state(&s),
        "hibernating since 2023-11-14T22:13:20Z until 2023-11-14T22:43:20Z\n"
    );
    assert_eq!(output::run_state(&status()), "running\n");
}

#[test]
fn health_reads_as_one_line() {
    use pb::health_reply::Level;
    let reply = |level: Level, reasons: &[&str]| pb::HealthReply {
        level: level as i32,
        reasons: reasons.iter().map(|r| (*r).to_owned()).collect(),
    };
    assert_eq!(output::health(&reply(Level::Healthy, &[])), "healthy");
    assert_eq!(
        output::health(&reply(Level::Degraded, &["a", "b"])),
        "degraded: a; b"
    );
    assert_eq!(
        output::health(&reply(Level::Unspecified, &["x"])),
        "unhealthy: x"
    );
    assert_eq!(
        output::health_json("degraded", &["a".into()]).to_string(),
        r#"{"level":"degraded","reasons":["a"]}"#
    );
}

#[test]
fn hosts_show_counters_flags_and_processes() {
    let page = pb::HostPage {
        items: vec![pb::Host {
            name: "api.example.com".into(),
            on_list: true,
            last_seen_ms: T0,
            conn_count: 1532,
            bytes_out: 7 * 1024 * 1024,
            tls_seen: true,
            processes: vec!["/usr/bin/curl".into()],
            ..Default::default()
        }],
        total: Some(1),
    };
    let text = output::hosts(&page);
    let row = text.lines().nth(1).unwrap();
    for part in [
        "api.example.com",
        "1532",
        "7.0 MiB",
        "tls",
        "2023-11-14T22:13:20Z",
        "listed",
        "/usr/bin/curl",
    ] {
        assert!(row.contains(part), "{part:?} in {row:?}");
    }
    assert!(text.ends_with("1 host\n"), "{text}");
}

#[test]
fn alerts_carry_their_notes_below() {
    let page = pb::AlertPage {
        items: vec![pb::Alert {
            conn_type: None,
            type_guessed: false,
            id: 2,
            ts_ms: T0,
            host: None,
            dst: "198.51.100.7:8443".into(),
            process_path: Some("/opt/agent/bin/agent".into()),
            score: 80,
            reason: "raw_ip".into(),
            acknowledged: false,
            muted_until_ms: None,
            notes: HashMap::from([("url".to_owned(), "http://198.51.100.7:8443/x".to_owned())]),
        }],
        total: Some(1),
    };
    let text = output::alerts(&page);
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines[0].starts_with("ID  TIME"), "{text}");
    assert!(
        lines[1].starts_with("2   2023-11-14T22:13:20Z  80"),
        "{text}"
    );
    assert!(
        lines[1].contains("raw_ip") && lines[1].ends_with("no"),
        "{text}"
    );
    assert_eq!(lines[2], "    url: http://198.51.100.7:8443/x");
    assert_eq!(output::alerts(&pb::AlertPage::default()), "no alerts\n");
}

#[test]
fn baseline_edits_and_resets_say_what_changed() {
    let b = pb::Baseline {
        profile: "work".into(),
        entries: vec![pb::BaselineEntry {
            host: "api.example.com".into(),
            source: "manual".into(),
            added_at_ms: T0,
        }],
    };
    let text = output::baseline(&b);
    assert!(text.starts_with("profile work: 1 host\nHOST"), "{text}");
    assert!(
        text.contains("api.example.com  manual  2023-11-14T22:13:20Z"),
        "{text}"
    );
    let edit = pb::EditBaselineReply {
        added: vec!["a.example.com".into()],
        removed: vec![],
        unchanged: vec!["b.example.net".into()],
    };
    assert_eq!(
        output::edit(&edit),
        "added: a.example.com\nunchanged: b.example.net\n"
    );
    let reset = pb::ResetReply {
        done: vec!["config".into(), "counters".into()],
        applied: vec!["mode".into()],
        needs_restart: vec!["sensor".into()],
        status: None,
    };
    assert_eq!(
        output::reset(&reset),
        "reset: config, counters\nconfig applied: mode\nneeds a restart: sensor\n"
    );
}

#[test]
fn modules_list_every_built_module() {
    let list = pb::ModuleList {
        items: status().modules,
    };
    let text = output::modules(&list);
    assert!(
        text.lines()
            .nth(1)
            .unwrap()
            .starts_with("url     1        yes      running  ok"),
        "{text}"
    );
    assert!(text.contains("kperf   1        no"), "{text}");
}

#[test]
fn the_audit_report_names_each_problem() {
    let intact = pb::AuditReport {
        records: 42,
        first_seq: 1,
        last_seq: 42,
        sealed_seq: 42,
        problems: vec![],
    };
    assert_eq!(
        output::audit(&intact),
        "audit chain intact: 42 records, sequence 1 to 42 (last sealed 42)\n"
    );
    let problem = |kind: &str, seq, next| pb::AuditProblem {
        kind: kind.into(),
        seq,
        next,
    };
    let broken = pb::AuditReport {
        records: 40,
        first_seq: 5,
        last_seq: 44,
        sealed_seq: 46,
        problems: vec![
            problem("gap", 12, 15),
            problem("mismatch", 20, 0),
            problem("unlinked", 0, 0),
            problem("missing_tail", 44, 46),
        ],
    };
    assert_eq!(
        output::audit(&broken),
        "audit chain broken: 4 problems (40 records stored, sequence 5 to 44, last sealed 46)\n\
         \x20 gap: records 13 to 14 are missing\n\
         \x20 mismatch: record 20 doesn't carry the HMAC of record 19 (one of them was changed)\n\
         \x20 unlinked: a record without a chain link\n\
         \x20 missing tail: records 45 to 46 were sealed but are not stored\n\
         records before 5 are not stored (retention removes old records)\n"
    );
}

#[test]
fn hourly_counters_end_with_totals() {
    let hours = pb::HostHours {
        host: "api.example.com".into(),
        items: vec![
            pb::HostHour {
                hour_ms: 1_700_002_800_000,
                conn_count: 3,
                req_count: 0,
                bytes_out: 1536,
            },
            pb::HostHour {
                hour_ms: 1_700_006_400_000,
                conn_count: 1,
                req_count: 2,
                bytes_out: 512,
            },
        ],
    };
    assert_eq!(
        output::host_hours(&hours),
        "api.example.com\n\
         HOUR (UTC)            CONNS  REQUESTS  SENT\n\
         2023-11-14T23:00:00Z  3      0         1.5 KiB\n\
         2023-11-15T00:00:00Z  1      2         512 B\n\
         api.example.com over 2 hours: 4 connections, 2 requests, 2.0 KiB sent\n"
    );
    let empty = pb::HostHours {
        host: "quiet.example".into(),
        items: vec![],
    };
    assert_eq!(
        output::host_hours(&empty),
        "quiet.example: no traffic counted in this period\n"
    );
}

mod metrics {
    use super::*;

    fn point(ts_ms: i64, labels: &[(&str, &str)], value: f64) -> pb::MetricPoint {
        pb::MetricPoint {
            ts_ms,
            labels: labels
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            value,
        }
    }

    #[test]
    fn values_print_without_noise() {
        assert_eq!(output::number(42.0), "42");
        assert_eq!(output::number(1.23456), "1.23");
        assert_eq!(output::number(12.345), "12.3");
        assert_eq!(output::number(512.7), "513");
        assert_eq!(output::number(0.0123), "0.012");
    }

    #[test]
    fn sparklines_scale_between_the_extremes_and_average_long_runs() {
        assert_eq!(output::sparkline(&[1.0, 2.0, 3.0, 8.0], 10), "▁▂▃█");
        assert_eq!(output::sparkline(&[5.0, 5.0], 10), "▁▁");
        assert_eq!(output::sparkline(&[0.0, 0.0, 10.0, 10.0], 2), "▁█");
        assert_eq!(output::sparkline(&[], 10), "");
    }

    #[test]
    fn samples_print_one_line_per_label_set() {
        let page = pb::MetricPage {
            items: vec![
                point(T0, &[("host", "a.example.com"), ("stat", "p50")], 20.0),
                point(T0, &[("host", "b.example.com"), ("stat", "p50")], 90.0),
                point(
                    T0 + 60_000,
                    &[("host", "a.example.com"), ("stat", "p50")],
                    30.5,
                ),
            ],
            total: 7,
        };
        let text = output::metric_samples("kperf.srtt_ms", &page);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "kperf.srtt_ms");
        assert!(lines[1].starts_with("LABELS"), "{text}");
        assert!(
            lines[2].starts_with("host=a.example.com,stat=p50  2  20   30.5  30.5  ▁█"),
            "{text}"
        );
        assert!(
            lines[3].starts_with("host=b.example.com,stat=p50  1  90"),
            "{text}"
        );
        assert!(
            text.contains("3 samples from 2023-11-14T22:13:20Z to 2023-11-14T22:14:20Z"),
            "{text}"
        );
        assert!(text.contains("(the newest 3 of 7;"), "{text}");
        assert_eq!(
            output::metric_samples("kperf.srtt_ms", &pb::MetricPage::default()),
            "no samples of kperf.srtt_ms in that time\n"
        );
    }

    #[test]
    fn series_list_names_labels_and_counts() {
        let list = pb::MetricSeriesList {
            items: vec![pb::MetricSeries {
                name: "kperf.tcp_out_segs".into(),
                labels: HashMap::new(),
                samples: 1440,
                first_ms: T0,
                last_ms: T0 + 60_000,
            }],
            truncated: true,
        };
        let text = output::metric_series(&list);
        assert!(
            text.contains("kperf.tcp_out_segs  1440     2023-11-14T22:14:20Z  -"),
            "{text}"
        );
        assert!(text.contains("1 series\n"), "{text}");
        assert!(text.contains("use --prefix"), "{text}");
    }

    #[test]
    fn host_quality_takes_the_newest_rtt_and_sums_retransmits() {
        let q = output::Quality::from_points(
            &[
                point(T0, &[("host", "a.example.com")], 40.0),
                point(T0 + 60_000, &[("host", "a.example.com")], 25.0),
            ],
            &[
                point(T0, &[("host", "a.example.com")], 80.0),
                point(T0, &[("host", "b.example.com")], 12.0),
            ],
            &[
                point(T0, &[("host", "a.example.com")], 2.0),
                point(T0 + 60_000, &[("host", "a.example.com")], 1.0),
            ],
        );
        assert_eq!(
            q.rtt["a.example.com"],
            (25.0, false),
            "srtt wins over the handshake"
        );
        assert_eq!(q.rtt["b.example.com"], (12.0, true));
        assert_eq!(q.retrans["a.example.com"], 3.0);
        let page = pb::HostPage {
            items: ["a.example.com", "b.example.com", "c.example.com"]
                .iter()
                .map(|n| pb::Host {
                    name: (*n).into(),
                    last_seen_ms: T0,
                    ..Default::default()
                })
                .collect(),
            total: Some(3),
        };
        let text = output::hosts_with_quality(&page, &q);
        assert!(
            text.contains("a.example.com  0      0 B   25 ms   3"),
            "{text}"
        );
        assert!(
            text.contains("b.example.com  0      0 B   12 ms*  -"),
            "{text}"
        );
        assert!(
            text.contains("c.example.com  0      0 B   -       -"),
            "{text}"
        );
        let v = output::hosts_quality_json(&page, &q);
        assert_eq!(v["items"][0]["rtt_ms"], 25.0);
        assert_eq!(v["items"][1]["rtt_from"], "handshake");
        assert!(v["items"][2].get("rtt_ms").is_none());
    }

    #[test]
    fn kperf_status_reads_the_modules_details() {
        let module = pb::Module {
            id: "kperf".into(),
            enabled: true,
            state: "running".into(),
            health: "ok".into(),
            ..Default::default()
        };
        let details = serde_json::json!({
            "interval_s": 60, "hosts": true, "top_hosts": 20, "by_process": false,
            "runq_scope": "scribed",
            "sections": { "net": "log", "sched": "demand" },
            "sources": { "counters": "ok", "srtt": "sock_diag", "retrans": "tcp_retransmit probe" },
            "probes": { "runqlat": "off", "tcp_retransmit": "loaded" },
            "last_tick_ms": T0, "samples_last_tick": 124, "hosts_last_tick": 8,
        });
        let stored = Ok(pb::MetricSeriesList {
            items: vec![pb::MetricSeries::default(); 3],
            truncated: false,
        });
        let text = output::kperf_status(&module, &details, &stored);
        assert_eq!(
            text,
            "kperf: running, ok\n\
             interval 60s · hosts on (top 20) · by process off · run-queue scope scribed\n\
             sections: net log, sched demand\n\
             sources: counters ok · srtt sock_diag · retransmits tcp_retransmit probe\n\
             probes: runqlat off · tcp_retransmit loaded\n\
             last interval: 2023-11-14T22:13:20Z, 124 samples, 8 hosts\n\
             conditions: none\n\
             stored: 3 kperf series in the last day\n"
        );
        // With `perf = true`: the counters, the PMU and the drop probe.
        let mut with_perf = details.clone();
        with_perf["perf"] = true.into();
        with_perf["pmu"] = "yes".into();
        with_perf["probes"]["perf"] = "loaded".into();
        with_perf["probes"]["skb_drop"] = "loaded".into();
        let text = output::kperf_status(&module, &with_perf, &stored);
        assert!(
            text.contains(
                "probes: runqlat off · tcp_retransmit loaded\n\
                 perf: counters loaded · PMU yes · drops loaded\n"
            ),
            "{text}"
        );
        let text = output::kperf_status(&module, &serde_json::Value::Null, &Err("x".into()));
        assert!(text.contains("reports no details"), "{text}");
    }
}

#[test]
fn the_kperf_summary_has_a_row_per_section() {
    let sample = |section: &str, counter: &str, name: Option<&str>, value: f64| {
        let mut labels = HashMap::from([
            ("section".to_owned(), section.to_owned()),
            ("counter".to_owned(), counter.to_owned()),
        ]);
        if let Some(n) = name {
            labels.insert("name".into(), n.into());
        }
        pb::LiveSample {
            name: "kperf.summary".into(),
            labels,
            value,
        }
    };
    let frame = pb::LiveFrame {
        ts_ms: T0,
        samples: vec![
            sample("cpu", "cpu_pct", None, 12.5),
            sample("tracepoints", "top", Some("skb:kfree_skb"), 4.0),
            sample("tracepoints", "top", Some("sched:sched_switch"), 900.0),
        ],
        notes: vec![
            "sections off: fs, syscalls".into(),
            "perf counters and drops are off (perf = false in [modules.kperf])".into(),
        ],
    };
    let text = output::kperf_summary(&frame);
    let line = |section: &str| {
        text.lines()
            .find(|l| l.starts_with(&format!("{section} ")))
            .unwrap_or_else(|| panic!("no {section} row in\n{text}"))
            .to_owned()
    };
    assert!(
        line("cpu").contains("CPU 12.5%") && line("cpu").contains("IPC —"),
        "{text}"
    );
    assert!(line("fs").contains("off"), "{text}");
    assert!(line("syscalls").contains("off"), "{text}");
    assert!(line("mem").contains("available —"), "{text}");
    let tp = line("tracepoints");
    assert!(
        tp.find("sched:sched_switch").unwrap() < tp.find("skb:kfree_skb").unwrap(),
        "busiest first: {tp}"
    );
    assert!(
        !text.contains("sections off"),
        "the off note becomes the rows"
    );
    assert!(
        text.contains("note: perf counters and drops are off"),
        "{text}"
    );
    assert_eq!(text.lines().filter(|l| l.starts_with("note:")).count(), 1);
}

#[test]
fn interfaces_show_what_is_captured_and_why() {
    let adapter =
        |name: &str, description: &str, addresses: &[&str], connected, captured| pb::Interface {
            name: name.into(),
            description: description.into(),
            addresses: addresses.iter().map(|a| (*a).to_owned()).collect(),
            connected,
            captured,
        };
    let list = pb::InterfaceList {
        interfaces: vec![
            adapter(
                "en0",
                "Ethernet",
                &["192.0.2.10", "2001:db8::10"],
                true,
                true,
            ),
            adapter("en1", "Wi-Fi", &["198.51.100.7"], true, false),
        ],
        chosen: vec!["en0".into()],
        source: "scribed".into(),
    };
    let out = output::interfaces(&list);
    let lines: Vec<&str> = out.lines().collect();
    assert!(
        lines[0].starts_with("CAPTURED  CONNECTED  ADAPTER"),
        "{out}"
    );
    assert!(
        lines[1].contains("192.0.2.10 2001:db8::10") && lines[1].ends_with("en0"),
        "{out}"
    );
    assert!(lines[2].starts_with("no "), "{out}");
    assert!(
        lines[3].starts_with("capture on: en0; from chosen with `scribe interfaces set`"),
        "{out}"
    );
    let auto = pb::InterfaceList {
        chosen: vec![],
        source: "auto".into(),
        ..list
    };
    assert!(output::interfaces(&auto)
        .contains("capture on: automatic (every connected adapter); from [sensor] interfaces in scribe.toml is empty"));
    assert_eq!(
        output::interfaces(&pb::InterfaceList::default()),
        "this sensor sees every adapter itself; there are none to choose\n"
    );
}

#[test]
fn storage_shows_sizes_periods_and_rules() {
    let count = |kind: &str, count| pb::KindCount {
        kind: kind.into(),
        count,
    };
    let info = pb::StorageInfo {
        sinks: vec![pb::HistorySink {
            name: "local-history".into(),
            kind: "sqlite".into(),
            deletes: true,
            bytes: 94 << 20,
            file_bytes: 100 << 20,
            records: vec![count("audit", 31), count("flow", 86_503)],
            oldest_ms: Some(1_700_000_000_000),
            history_s: 7 * 86_400,
            alerts_s: 90 * 86_400,
            audit_s: 0,
            max_size: 500 << 20,
        }],
        keep: vec![pb::KeepRule {
            id: 2,
            text: "connections of curl".into(),
            ..Default::default()
        }],
    };
    let out = output::storage(&info);
    for part in [
        "94.0 MiB in a file of 100.0 MiB; at most 500.0 MiB",
        "audit 31, flow 86503",
        "2023-11-14T22:13:20",
        "connections 7d, alerts 90d, audit log forever",
        "2     forever  connections of curl",
    ] {
        assert!(out.contains(part), "{part}: {out}");
    }
    let reply = pb::PruneHistoryReply {
        sinks: vec![pb::PrunedSink {
            name: "local-history".into(),
            records: vec![count("flow", 1)],
            kept: 2,
            bytes_before: 2 << 20,
            bytes_after: 1 << 20,
            note: String::new(),
        }],
    };
    assert_eq!(
        output::pruned(&reply, true),
        "local-history: would delete 1 record (flow 1); 2 held by keep rules\n"
    );
    assert_eq!(
        output::pruned(&reply, false),
        "local-history: deleted 1 record (flow 1); 2 held by keep rules; 2.0 MiB → 1.0 MiB\n"
    );
}
