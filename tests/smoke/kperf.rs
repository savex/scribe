//! kperf in the real `scribed` (kperf spec 9): enabled, it starts, reads this system's counters
//! and shows them without errors. Two logged ticks would take at least 20 s (the interval's floor
//! is 10 s), so the test reads two rates through the live view instead, which takes the same
//! readings every 250 ms (`scribe kperf live --frames 3 --json`).

#![cfg(unix)]

use std::process::{Child, Command};
use std::time::{Duration, Instant};

use scribe_tests::{assert_exit, text};

const SCRIBED: &str = env!("CARGO_BIN_EXE_scribed-under-test");
const SCRIBE: &str = env!("CARGO_BIN_EXE_scribe-under-test");

/// Stops scribed when the test ends, passed or not.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A group the test user is in, so the API lets the CLI read.
fn my_group() -> String {
    // SAFETY: getuid / getgid have no preconditions.
    let me = scribe_api::unix::identify(unsafe { libc::getuid() }, unsafe { libc::getgid() }, None);
    me.groups[0].clone()
}

#[test]
fn scribed_with_kperf_shows_this_systems_counters() {
    let dir = scribe_test_support::tempdir().unwrap();
    let socket = dir.path().join("run").join("api.sock");
    let extra = format!(
        "[api]\nsocket = '{}'\nadmin_group = '{}'\n[modules]\nenabled = [\"kperf\"]\n",
        socket.display(),
        my_group()
    );
    let config = scribe_tests::write_config(dir.path(), &extra);
    let mut daemon = Running(
        Command::new(SCRIBED)
            .args(["--config", config.to_str().unwrap()])
            .env_remove("SCRIBE_CONFIG")
            .env_remove("SCRIBE_LOG")
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "scribed's API never came up");
        assert!(
            daemon.0.try_wait().unwrap().is_none(),
            "scribed exited early"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    let out = Command::new(SCRIBE)
        .args(["--socket", socket.to_str().unwrap()])
        .args([
            "kperf", "live", "--every", "250ms", "--frames", "3", "--json", "net",
        ])
        .output()
        .unwrap();
    assert_exit(&out, 0);
    let frames: Vec<serde_json::Value> = text(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}")))
        .collect();
    assert_eq!(frames.len(), 3, "{frames:#?}");
    let samples = |f: &serde_json::Value| f["samples"].as_array().unwrap().clone();
    assert!(
        samples(&frames[0]).is_empty(),
        "the first frame is a baseline"
    );
    for frame in &frames[1..] {
        let samples = samples(frame);
        // Interface counters: every system has them, without root.
        for name in ["kperf.if_bytes_in", "kperf.if_bytes_out"] {
            assert!(
                samples
                    .iter()
                    .any(|s| s["name"] == name && s["labels"]["iface"].is_string()),
                "no {name} in {frame}"
            );
        }
        for s in &samples {
            let v = s["value"].as_f64().unwrap();
            assert!(v.is_finite() && v >= 0.0, "{s}");
        }
    }

    let log = std::fs::read_to_string(dir.path().join("scribed.log")).unwrap();
    assert!(log.contains("module kperf started"), "{log}");
    let errors: Vec<&str> = log
        .lines()
        .filter(|l| l.contains(" ERROR ") || (l.contains("kperf") && l.contains(" WARN ")))
        .collect();
    assert!(errors.is_empty(), "{errors:#?}");
}
