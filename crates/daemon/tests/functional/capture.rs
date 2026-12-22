//! When capture is started again: retries after a failed start, moves off dead adapters.

use scribe_core::Interface;
use scribe_daemon::capture::{Watch, LOOK_EVERY, MAX_WAIT};

fn adapter(name: &str, connected: bool, captured: bool) -> Interface {
    Interface {
        name: name.into(),
        description: String::new(),
        addresses: Vec::new(),
        connected,
        captured,
    }
}

/// Ticks until the next retry.
fn wait(w: &mut Watch) -> u32 {
    (1..=1_000).find(|_| w.retry_now()).expect("a retry")
}

#[test]
fn retries_wait_longer_each_time_up_to_a_minute_and_start_over_after_success() {
    let mut w = Watch::default();
    let waits: Vec<u32> = (0..8).map(|_| wait(&mut w)).collect();
    assert_eq!(waits, [2, 4, 8, 16, 32, MAX_WAIT, MAX_WAIT, MAX_WAIT]);
    w.running();
    assert_eq!(wait(&mut w), 2, "capture ran in between");
}

#[test]
fn running_capture_is_looked_at_now_and_then() {
    let mut w = Watch::default();
    let looks = (0..LOOK_EVERY * 4).filter(|_| w.running()).count();
    assert_eq!(looks, 4);
}

#[test]
fn capture_on_an_unconnected_adapter_moves_once_a_connected_one_appears() {
    let mut w = Watch::default();
    // Boot on a Mac: only awdl0 was up; then Wi-Fi connects.
    let early = [adapter("awdl0", false, true), adapter("en0", false, false)];
    assert!(!w.misses_all(&early, &[]), "nothing better yet");
    let late = [adapter("awdl0", false, true), adapter("en0", true, false)];
    assert!(w.misses_all(&late, &[]));
    assert!(
        !w.misses_all(&late, &[]),
        "a restart that didn't help isn't repeated"
    );
    let more = [
        adapter("awdl0", false, true),
        adapter("en0", true, false),
        adapter("en5", true, false),
    ];
    assert!(
        w.misses_all(&more, &[]),
        "other adapters: worth another try"
    );
    // It worked; when that capture ends later, it is restarted again.
    assert!(!w.misses_all(&[adapter("en0", true, true)], &[]));
    assert!(w.misses_all(&[adapter("en0", true, false)], &[]));
}

#[test]
fn capture_on_one_connected_adapter_is_left_alone() {
    let mut w = Watch::default();
    let two = [adapter("eth0", true, true), adapter("eth1", true, false)];
    assert!(!w.misses_all(&two, &[]));
    assert!(!w.misses_all(&[], &[]), "a sensor without adapters (eBPF)");
}

#[test]
fn only_chosen_adapters_count() {
    let mut w = Watch::default();
    let list = [adapter("eth0", true, false), adapter("eth1", false, true)];
    assert!(!w.misses_all(&list, &["eth1".into()]), "eth0 wasn't chosen");
    assert!(w.misses_all(&list, &["eth0".into(), "eth1".into()]));
}
