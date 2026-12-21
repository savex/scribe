//! Connection states against `MockApiServer` on a temp socket: back-off, version mismatch, an
//! unreachable daemon, and the driver reconnecting and following alerts again after a restart.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use scribe_api::pb;
use scribe_test_support::mock_api::{MockApiServer, Scenario};
use scribe_test_support::FakeClock;
use scribe_ui_core::action::Action;
use scribe_ui_core::conn::{self, Backoff, ConnState, OpenError, BACKOFF};
use scribe_ui_core::data::Event;
use scribe_ui_core::driver::{self, Options, Request};
use tokio::sync::mpsc::UnboundedReceiver;

use crate::repo;

const WAIT: Duration = Duration::from_secs(10);

/// A socket in `dir`, or a fresh named pipe on Windows.
fn endpoint(dir: &Path) -> PathBuf {
    if cfg!(windows) {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        PathBuf::from(format!(
            r"\\.\pipe\scribe-ui-core-test-{}-{n}",
            std::process::id()
        ))
    } else {
        dir.join("api.sock")
    }
}

fn scenario(name: &str) -> Scenario {
    Scenario::named(&repo(), name).unwrap()
}

#[test]
fn backoff_waits_one_two_five_seconds_then_five() {
    let mut b = Backoff::default();
    let waits: Vec<u64> = (0..5).map(|_| b.next_wait().as_secs()).collect();
    assert_eq!(waits, [1, 2, 5, 5, 5]);
    b.reset();
    assert_eq!(b.next_wait(), BACKOFF[0]);
}

#[test]
fn a_refused_socket_says_to_sign_in_again() {
    // A group joined during this sign-in (the installers add the person installing) only counts
    // from the next one: the refusal has to say so, or the app just reads "refused".
    let e = scribe_api::TransportError::Io {
        path: "scribed".into(),
        source: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
    };
    let OpenError::Refused(why) = conn::open_error(e) else {
        panic!("a permission error is a refusal")
    };
    assert!(why.contains("scribe group"), "{why}");
    assert!(why.contains("Sign out and back in"), "{why}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_daemon_with_another_api_version_is_named() {
    let dir = scribe_test_support::tempdir().unwrap();
    let socket = endpoint(dir.path());
    let server = MockApiServer::start(scenario("version-mismatch"), &socket).unwrap();
    let e = conn::open(&socket, WAIT).await.err().expect("refused");
    assert_eq!(
        e,
        OpenError::VersionMismatch {
            daemon_version: "9.0.0".into(),
            daemon_api: 99
        }
    );
    match e.state(&socket, Duration::from_secs(5)) {
        ConnState::VersionMismatch { our_api, .. } => assert_eq!(our_api, scribe_api::API_VERSION),
        other => panic!("{other:?}"),
    }
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_missing_daemon_is_unreachable() {
    let dir = scribe_test_support::tempdir().unwrap();
    let socket = endpoint(dir.path());
    match conn::open(&socket, Duration::from_secs(2)).await {
        Err(OpenError::Unreachable(_)) => {}
        Err(other) => panic!("{other:?}"),
        Ok(_) => panic!("nothing listens"),
    }
}

/// The next event that `want` accepts, skipping others.
async fn next(events: &mut UnboundedReceiver<Event>, want: impl Fn(&Event) -> bool) -> Event {
    tokio::time::timeout(WAIT, async {
        loop {
            let e = events.recv().await.expect("the driver runs");
            if want(&e) {
                return e;
            }
        }
    })
    .await
    .expect("the event arrives")
}

fn connected(e: &Event) -> bool {
    matches!(e, Event::Conn(ConnState::Connected { .. }))
}

#[tokio::test(flavor = "multi_thread")]
async fn the_driver_reconnects_after_a_restart_and_follows_alerts_again() {
    let dir = scribe_test_support::tempdir().unwrap();
    let socket = endpoint(dir.path());
    let server = MockApiServer::start(scenario("typical"), &socket).unwrap();
    let clock = FakeClock::at_unix(1_700_038_800);
    let mut options = Options::new(socket.clone());
    options.refresh = Duration::from_millis(100);
    options.backoff = Backoff::new(&[Duration::from_millis(50), Duration::from_millis(100)]);
    options.clock = Arc::new(clock);
    let (handle, mut events) = driver::spawn(options);

    next(&mut events, connected).await;
    match next(&mut events, |e| matches!(e, Event::Alerts(_))).await {
        Event::Alerts(page) => assert_eq!(page.total, Some(2)),
        _ => unreachable!(),
    }
    next(&mut events, |e| matches!(e, Event::Config(_))).await;
    match next(&mut events, |e| matches!(e, Event::HostCounts(_))).await {
        Event::HostCounts(c) => {
            assert_eq!((c.total, c.new, c.plaintext, c.unresolved), (5, 3, 2, 1))
        }
        _ => unreachable!(),
    }
    // Polled at the refresh interval.
    next(&mut events, |e| matches!(e, Event::Status(..))).await;

    // A new alert arrives through the stream.
    tokio::time::timeout(WAIT, async {
        while server.watchers() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    server.raise(pb::Alert {
        id: 3,
        dst: "203.0.113.5:443".into(),
        reason: "unlisted_host".into(),
        ..Default::default()
    });
    match next(&mut events, |e| matches!(e, Event::Alert(_))).await {
        Event::Alert(a) => assert_eq!(a.id, 3),
        _ => unreachable!(),
    }

    // An action runs and the status is read again at once.
    assert!(handle.send(Request::Act(Action::SetMode {
        mode: "alert".into()
    })));
    match next(&mut events, |e| matches!(e, Event::Done(_))).await {
        Event::Done(o) => assert_eq!(o.message.text, "mode: caution → alert (SetMode, audited)"),
        _ => unreachable!(),
    }
    match next(&mut events, |e| matches!(e, Event::Status(..))).await {
        Event::Status(s, _) => assert_eq!(s.mode, "alert"),
        _ => unreachable!(),
    }

    // scribed stops: the driver says so and retries.
    server.stop().await;
    match next(&mut events, |e| {
        matches!(e, Event::Conn(ConnState::Unreachable { .. }))
    })
    .await
    {
        Event::Conn(ConnState::Unreachable { retry_in_ms, .. }) => assert!(retry_in_ms <= 100),
        _ => unreachable!(),
    }
    // An action while it is away is refused, not queued.
    assert!(handle.send(Request::Act(Action::Wakeup)));
    match next(&mut events, |e| matches!(e, Event::Done(_))).await {
        Event::Done(o) => assert_eq!(o.message.text, "wake up: not connected to scribed"),
        _ => unreachable!(),
    }

    // It comes back: connected again, alerts listed and followed again.
    let server = MockApiServer::start(scenario("typical"), &socket).unwrap();
    next(&mut events, connected).await;
    next(&mut events, |e| matches!(e, Event::Alerts(_))).await;
    tokio::time::timeout(WAIT, async {
        while server.watchers() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the alert stream is followed again");
    drop(handle);
    drop(events);
    server.stop().await;
}
