//! The real `scribe` against `MockApiServer` playing the UI's mock scenarios: what people see for
//! each situation the UI is designed for, without a daemon.

use std::path::Path;
use std::process::Output;

use scribe_test_support::{MockApiServer, Scenario};

const SCRIBE: &str = env!("CARGO_BIN_EXE_scribe-under-test");

fn scenario(name: &str) -> Scenario {
    Scenario::named(&scribe_tests::repo_root(), name).unwrap()
}

async fn scribe(socket: &Path, args: &[&str]) -> Output {
    let socket = socket.to_owned();
    let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
    tokio::task::spawn_blocking(move || {
        std::process::Command::new(SCRIBE)
            .args(&args)
            .env("SCRIBE_SOCKET", &socket)
            .output()
            .unwrap()
    })
    .await
    .unwrap()
}

fn out(o: &Output, code: i32) -> (String, String) {
    let (stdout, stderr) = (
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    );
    assert_eq!(
        o.status.code(),
        Some(code),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    (stdout, stderr)
}

/// Serves `name` in a temp dir for the length of `body`.
async fn with_mock<F, Fut>(name: &str, body: F)
where
    F: FnOnce(std::path::PathBuf) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let dir = scribe_test_support::tempdir().unwrap();
    let socket = dir.path().join("api.sock");
    let server = MockApiServer::start(scenario(name), &socket).unwrap();
    body(socket).await;
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn typical_day() {
    with_mock("typical", |s| async move {
        let (status, _) = out(&scribe(&s, &["status"]).await, 0);
        let lines: Vec<&str> = status.lines().collect();
        assert!(lines[0].contains("running"), "{status}");
        assert!(
            lines[1].starts_with("! sink_spooling"),
            "critical first: {status}"
        );
        let (hosts, _) = out(&scribe(&s, &["hosts"]).await, 0);
        assert!(hosts.ends_with("5 hosts\n"), "{hosts}");
        let (alerts, _) = out(&scribe(&s, &["alerts"]).await, 0);
        assert!(
            alerts.contains("    url: http://plain.example.com/"),
            "{alerts}"
        );
        let (health, _) = out(&scribe(&s, &["daemon", "health"]).await, 0);
        assert!(health.starts_with("degraded: "), "{health}");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn first_launch_in_learn_mode() {
    with_mock("empty-first-launch", |s| async move {
        let (status, _) = out(&scribe(&s, &["status"]).await, 0);
        assert!(status.contains("mode       learn"), "{status}");
        assert!(
            status.contains("learn      ends 2023-11-21T22:13:20Z"),
            "{status}"
        );
        assert_eq!(out(&scribe(&s, &["alerts"]).await, 0).0, "no alerts\n");
        assert_eq!(
            out(&scribe(&s, &["daemon", "health"]).await, 0).0,
            "healthy\n"
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn hibernating_on_purpose() {
    with_mock("hibernating", |s| async move {
        let (status, _) = out(&scribe(&s, &["status"]).await, 0);
        assert!(
            status.contains(
                "hibernate  since 2023-11-15T09:00:00Z until 2023-11-15T10:00:00Z, by root"
            ),
            "{status}"
        );
        let (woke, _) = out(&scribe(&s, &["daemon", "wakeup"]).await, 0);
        assert_eq!(woke, "running\n");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn degraded_with_drops_and_a_failed_module() {
    with_mock("degraded-drops", |s| async move {
        let (status, _) = out(&scribe(&s, &["status"]).await, 0);
        let critical: Vec<&str> = status.lines().filter(|l| l.starts_with("! ")).collect();
        assert_eq!(critical.len(), 3, "{status}");
        assert!(
            status.contains("sensor     pcap, no process info, fallback"),
            "{status}"
        );
    })
    .await;
    with_mock("module-failed", |s| async move {
        let (modules, _) = out(&scribe(&s, &["modules"]).await, 0);
        assert!(modules.contains("failed"), "{modules}");
        let (health, _) = out(&scribe(&s, &["daemon", "health", "--json"]).await, 0);
        assert!(health.contains("\"degraded\""), "{health}");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_newer_daemon_is_flagged() {
    with_mock("version-mismatch", |s| async move {
        let (_, stderr) = out(&scribe(&s, &["status"]).await, 0);
        assert!(stderr.contains("scribed speaks API version 99"), "{stderr}");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn many_hosts_page_and_filter() {
    with_mock("many-hosts", |s| async move {
        let (json, _) = out(
            &scribe(&s, &["hosts", "--json", "--filter", "host-9999."]).await,
            0,
        );
        let page: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(page["total"], 1);
        assert_eq!(page["items"][0]["name"], "host-9999.load.example.com");
    })
    .await;
    let all = scenario("many-hosts");
    assert_eq!(all.hosts.len(), 10_000);
    let listed = all.hosts.iter().filter(|h| h.on_list).count();
    assert!(
        (8_500..9_500).contains(&listed),
        "about 90% listed: {listed}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_down_daemon_is_reported() {
    assert!(scenario("daemon-down").refuses_connections);
    let dir = scribe_test_support::tempdir().unwrap();
    let (_, stderr) = out(&scribe(&dir.path().join("api.sock"), &["status"]).await, 1);
    assert!(stderr.contains("scribed is not running"), "{stderr}");
}

#[tokio::test(flavor = "multi_thread")]
async fn control_commands_change_the_mock() {
    let dir = scribe_test_support::tempdir().unwrap();
    let socket = dir.path().join("api.sock");
    let server = MockApiServer::start(scenario("typical"), &socket).unwrap();
    assert_eq!(
        out(&scribe(&socket, &["mode", "alert"]).await, 0).0,
        "mode: caution -> alert\n"
    );
    out(
        &scribe(&socket, &["baseline", "add", "new.example.net"]).await,
        0,
    );
    out(&scribe(&socket, &["alerts", "ack", "2"]).await, 0);
    let state = server.scenario();
    assert_eq!(state.status.mode, "alert");
    assert!(state
        .baseline
        .entries
        .iter()
        .any(|e| e.host == "new.example.net"));
    assert!(
        state
            .alerts
            .iter()
            .find(|a| a.id == 2)
            .unwrap()
            .acknowledged
    );
    server.stop().await;
}

/// kperf's read side (kperf spec 6): `metrics list` / `show`, `hosts --quality` and
/// `kperf status` over samples and a module status the mock serves.
#[tokio::test(flavor = "multi_thread")]
async fn kperf_quality_and_metrics() {
    use scribe_api::pb;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let point = |ago_s: i64, host: &str, stat: &str, value: f64| pb::MetricPoint {
        ts_ms: now - ago_s * 1000,
        labels: [
            ("host".to_owned(), host.to_owned()),
            ("stat".to_owned(), stat.to_owned()),
        ]
        .into(),
        value,
    };
    let mut s = scenario("typical");
    s.metrics = vec![
        (
            "kperf.srtt_ms".into(),
            point(120, "api.example.com", "p50", 41.0),
        ),
        (
            "kperf.srtt_ms".into(),
            point(60, "api.example.com", "p50", 38.5),
        ),
        (
            "kperf.srtt_ms".into(),
            point(60, "api.example.com", "max", 95.0),
        ),
        (
            "kperf.retrans".into(),
            point(60, "api.example.com", "count", 2.0),
        ),
        (
            "kperf.connect_rtt_ms".into(),
            point(60, "docs.example.com", "p50", 12.0),
        ),
    ];
    // typical lists kperf as built in but off: this one runs.
    s.status.modules.retain(|m| m.id != "kperf");
    s.status.modules.push(pb::Module {
        id: "kperf".into(),
        version: 1,
        enabled: true,
        state: "running".into(),
        health: "ok".into(),
        details_json: serde_json::json!({
            "interval_s": 60, "hosts": true, "top_hosts": 20, "by_process": false,
            "runq_scope": "scribed", "sections": { "net": "log" },
            "sources": { "counters": "ok", "srtt": "sock_diag", "retrans": "sock_diag" },
            "probes": { "runqlat": "off", "tcp_retransmit": "not on this system" },
        })
        .to_string(),
        conditions: vec![pb::ModuleCondition {
            id: "kperf.retrans_high".into(),
            detail: "7.5% of 12000 segments retransmitted".into(),
            since_ms: 1_800_000_000_000,
        }],
        ..Default::default()
    });
    let dir = scribe_test_support::tempdir().unwrap();
    let socket = dir.path().join("api.sock");
    let server = MockApiServer::start(s, &socket).unwrap();

    let (list, _) = out(
        &scribe(&socket, &["metrics", "list", "--prefix", "kperf.srtt"]).await,
        0,
    );
    assert!(list.contains("kperf.srtt_ms  2 "), "{list}");
    assert!(list.contains("2 series"), "{list}");

    let (show, _) = out(
        &scribe(
            &socket,
            &[
                "metrics",
                "show",
                "kperf.srtt_ms",
                "--host",
                "API.example.com.",
                "--label",
                "stat=p50",
            ],
        )
        .await,
        0,
    );
    assert!(
        show.contains("host=api.example.com,stat=p50  2  38.5  41   38.5"),
        "{show}"
    );
    let (json, _) = out(
        &scribe(&socket, &["metrics", "show", "kperf.srtt_ms", "--json"]).await,
        0,
    );
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["items"].as_array().unwrap().len(), 3, "{json}");

    let (hosts, _) = out(&scribe(&socket, &["hosts", "--quality"]).await, 0);
    let api = hosts
        .lines()
        .find(|l| l.starts_with("api.example.com"))
        .unwrap();
    assert!(api.contains("38.5 ms") && api.contains(" 2 "), "{hosts}");
    let docs = hosts
        .lines()
        .find(|l| l.starts_with("docs.example.com"))
        .unwrap();
    assert!(docs.contains("12 ms*"), "{hosts}");

    let (status, _) = out(&scribe(&socket, &["kperf", "status"]).await, 0);
    assert!(status.starts_with("kperf: running, ok\n"), "{status}");
    assert!(
        status.contains("probes: runqlat off · tcp_retransmit not on this system"),
        "{status}"
    );
    assert!(status.contains("last interval: none yet"), "{status}");
    assert!(
        status.contains(
            "condition: kperf.retrans_high (7.5% of 12000 segments retransmitted) since 2027-01-15T08:00:00Z"
        ),
        "{status}"
    );
    assert!(
        status.contains("stored: 4 kperf series in the last day"),
        "{status}"
    );
    server.stop().await;
}

/// `scribe kperf live` (kperf spec 12.2): frames from the stream as a table, with notes; `--frames`
/// stops it, `--json` prints one object per frame, and a step out of range is refused.
#[tokio::test(flavor = "multi_thread")]
async fn kperf_live_frames() {
    use scribe_api::pb;
    let frame = |ts_ms: i64, samples: Vec<pb::LiveSample>, notes: &[&str]| pb::LiveFrame {
        ts_ms,
        samples,
        notes: notes.iter().map(|n| (*n).to_owned()).collect(),
    };
    let sample = |name: &str, labels: &[(&str, &str)], value: f64| pb::LiveSample {
        name: name.into(),
        labels: labels
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        value,
    };
    let mut s = scenario("typical");
    s.status.modules.push(pb::Module {
        id: "kperf".into(),
        enabled: true,
        ..Default::default()
    });
    s.live = vec![
        (
            "kperf".into(),
            frame(
                1_800_000_000_000,
                vec![],
                &["first frame: rates from the next one"],
            ),
        ),
        (
            "kperf".into(),
            frame(
                1_800_000_001_000,
                vec![
                    sample("kperf.tcp_out_segs", &[], 1_250.0),
                    sample("kperf.skb_drops", &[("reason", "no_socket")], 3.0),
                    sample("kperf.ctx_switches", &[], 4_200.0),
                ],
                &[],
            ),
        ),
        ("kperf".into(), frame(1_800_000_002_000, vec![], &[])),
    ];
    let dir = scribe_test_support::tempdir().unwrap();
    let socket = dir.path().join("api.sock");
    let _server = MockApiServer::start(s, &socket).unwrap();

    let (text, _) = out(
        &scribe(&socket, &["kperf", "live", "net", "--frames", "2"]).await,
        0,
    );
    let frames: Vec<&str> = text.split("kperf live, every 1s at ").collect();
    assert_eq!(frames.len(), 3, "two frames: {text}");
    assert!(frames[1].contains("(no samples yet)"), "{text}");
    assert!(
        frames[1].contains("note: first frame: rates from the next one"),
        "{text}"
    );
    let rows: Vec<&str> = frames[2].lines().skip(2).collect();
    assert!(
        rows[0].starts_with("ctx_switches "),
        "sorted by name: {text}"
    );
    assert!(
        rows[1].starts_with("skb_drops ") && rows[1].contains("reason=no_socket"),
        "{text}"
    );
    assert!(
        rows[2].starts_with("tcp_out_segs ") && rows[2].trim_end().ends_with("1250"),
        "{text}"
    );

    let (json, _) = out(
        &scribe(&socket, &["kperf", "live", "--json", "--every", "250ms"]).await,
        0,
    );
    let lines: Vec<serde_json::Value> = json
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3, "every frame until the stream ends: {json}");
    assert_eq!(lines[1]["samples"].as_array().unwrap().len(), 3);

    let (_, err) = out(
        &scribe(&socket, &["kperf", "live", "--every", "100ms"]).await,
        2,
    );
    assert!(err.contains("between 250ms and 10s"), "{err}");
}

/// `scribe kperf capture`, `captures` and `metrics show --capture` (kperf spec 12.2): the row
/// estimate first; over 100,000 rows only with `--yes` when there's no terminal to ask on.
#[tokio::test(flavor = "multi_thread")]
async fn kperf_capture_and_captures() {
    use scribe_api::pb;
    let mut s = scenario("typical");
    s.capture_series = 40;
    s.metrics = vec![
        (
            "kperf.ctx_switches".into(),
            pb::MetricPoint {
                ts_ms: 1_800_000_001_000,
                labels: [("capture".to_owned(), "20270115-080000".to_owned())].into(),
                value: 4_200.0,
            },
        ),
        (
            "kperf.ctx_switches".into(),
            pb::MetricPoint {
                ts_ms: 1_800_000_001_000,
                labels: Default::default(),
                value: 3_000.0,
            },
        ),
    ];
    let dir = scribe_test_support::tempdir().unwrap();
    let socket = dir.path().join("api.sock");
    let _server = MockApiServer::start(s, &socket).unwrap();

    // 250 ms for 10 minutes: 40 × 2,400 = 96,000 rows, under the line.
    let (text, _) = out(
        &scribe(
            &socket,
            &[
                "kperf", "capture", "net", "sched", "--every", "250ms", "--for", "10m",
            ],
        )
        .await,
        0,
    );
    assert!(
        text.contains(
            "capture of net, sched every 250ms for 10m: about 40 samples a step, about 96000 rows"
        ),
        "{text}"
    );
    assert!(text.contains("capture 20270115-080000 started"), "{text}");
    assert!(
        text.contains("scribe metrics show <metric> --capture 20270115-080000"),
        "{text}"
    );

    let (_, err) = out(
        &scribe(&socket, &["kperf", "capture", "--for", "1m"]).await,
        1,
    );
    assert!(err.contains("is running"), "one at a time: {err}");

    let (list, _) = out(&scribe(&socket, &["kperf", "captures"]).await, 0);
    let row = list.lines().nth(1).unwrap();
    assert!(
        row.starts_with("20270115-080000  running until 2027-01-15T08:10:00"),
        "{list}"
    );
    assert!(row.contains("net,sched  250ms  10m"), "{list}");

    let (stopped, _) = out(&scribe(&socket, &["kperf", "capture", "--stop"]).await, 0);
    assert_eq!(stopped, "capture 20270115-080000 stopped after 200 rows\n");
    let (_, err) = out(&scribe(&socket, &["kperf", "capture", "--stop"]).await, 1);
    assert!(err.contains("no capture is running"), "{err}");

    // 250 ms for 20 minutes: 192,000 rows; without a terminal it needs --yes.
    let big = ["kperf", "capture", "--every", "250ms", "--for", "20m"];
    let (_, err) = out(&scribe(&socket, &big).await, 1);
    assert!(err.contains("about 192000 rows; add --yes"), "{err}");
    let mut yes = big.to_vec();
    yes.push("--yes");
    let (text, _) = out(&scribe(&socket, &yes).await, 0);
    assert!(text.contains("started"), "{text}");

    let (show, _) = out(
        &scribe(
            &socket,
            &[
                "metrics",
                "show",
                "kperf.ctx_switches",
                "--capture",
                "20270115-080000",
            ],
        )
        .await,
        0,
    );
    assert!(show.contains("capture=20270115-080000  1  4200"), "{show}");
    assert!(!show.contains("3000"), "only the capture's samples: {show}");
}
