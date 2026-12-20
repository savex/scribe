//! The switch state machine (ui-spec 2.2) driven by a `FakeClock`.

use std::time::Duration;

use scribe_core::Clock;
use scribe_test_support::FakeClock;
use scribe_ui_core::switch::*;

const MODES: [&str; 3] = ["learn", "caution", "alert"];

#[test]
fn a_switch_applies_after_its_countdown() {
    let clock = FakeClock::default();
    let mut s = Switches::default();
    assert_eq!(
        s.press(SwitchKey::Mode, "caution", &MODES, clock.now()),
        Press::Counting { to: "alert".into() }
    );
    let view = s.view(clock.now());
    assert_eq!((view.len(), view[0].ms_left), (1, 3_000));
    clock.advance(Duration::from_millis(2_900));
    assert!(s.tick(clock.now()).is_empty(), "not yet");
    assert_eq!(s.view(clock.now())[0].ms_left, 100);
    clock.advance(Duration::from_millis(100));
    assert_eq!(
        s.tick(clock.now()),
        [Apply {
            key: SwitchKey::Mode,
            from: "caution".into(),
            to: "alert".into()
        }]
    );
    assert!(s.is_empty());
}

#[test]
fn pressing_again_moves_on_and_restarts_the_countdown() {
    let clock = FakeClock::default();
    let mut s = Switches::default();
    s.press(
        SwitchKey::Refresh,
        "2s",
        SwitchKey::Refresh.values(),
        clock.now(),
    );
    clock.advance(Duration::from_secs(2));
    assert_eq!(
        s.press(
            SwitchKey::Refresh,
            "2s",
            SwitchKey::Refresh.values(),
            clock.now()
        ),
        Press::Counting { to: "10s".into() }
    );
    clock.advance(Duration::from_secs(2));
    assert!(s.tick(clock.now()).is_empty(), "the countdown restarted");
    clock.advance(Duration::from_secs(1));
    let applied = s.tick(clock.now());
    assert_eq!(
        (applied[0].from.as_str(), applied[0].to.as_str()),
        ("2s", "10s")
    );
}

#[test]
fn cycling_back_to_the_current_value_drops_the_switch() {
    let clock = FakeClock::default();
    let mut s = Switches::default();
    let values = SwitchKey::Names.values();
    s.press(SwitchKey::Names, "names", values, clock.now());
    assert_eq!(s.target(SwitchKey::Names), Some("addresses"));
    assert_eq!(
        s.press(SwitchKey::Names, "names", values, clock.now()),
        Press::Back { to: "names".into() }
    );
    assert!(s.is_empty());
}

#[test]
fn enter_applies_every_pending_switch_and_esc_cancels_them() {
    let clock = FakeClock::default();
    let mut s = Switches::default();
    s.press(SwitchKey::Mode, "learn", &MODES, clock.now());
    clock.advance(Duration::from_secs(1));
    s.press(
        SwitchKey::Sort,
        "last seen",
        SwitchKey::Sort.values(),
        clock.now(),
    );
    let applied = s.enter();
    assert_eq!(
        applied.iter().map(|a| a.key).collect::<Vec<_>>(),
        [SwitchKey::Mode, SwitchKey::Sort],
        "in the order they started"
    );
    assert!(s.is_empty());

    s.press(SwitchKey::Mode, "learn", &MODES, clock.now());
    s.press(
        SwitchKey::Freeze,
        "live",
        SwitchKey::Freeze.values(),
        clock.now(),
    );
    assert_eq!(s.escape(), 2);
    clock.advance(Duration::from_secs(10));
    assert!(s.tick(clock.now()).is_empty(), "nothing applies after Esc");
}

#[test]
fn several_switches_count_down_together() {
    let clock = FakeClock::default();
    let mut s = Switches::default();
    s.press(SwitchKey::Mode, "learn", &MODES, clock.now());
    clock.advance(Duration::from_secs(2));
    s.press(
        SwitchKey::Window,
        "24h",
        SwitchKey::Window.values(),
        clock.now(),
    );
    assert_eq!(
        s.next_deadline(),
        Some(clock.now() + Duration::from_secs(1))
    );
    clock.advance(Duration::from_secs(1));
    let first = s.tick(clock.now());
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].key, SwitchKey::Mode);
    assert_eq!(s.view(clock.now())[0].key, SwitchKey::Window);
    clock.advance(Duration::from_secs(2));
    assert_eq!(s.tick(clock.now())[0].to, "7d");
    assert!(!s.cancel(SwitchKey::Window));
}

#[test]
fn hibernation_values_follow_max_hibernate() {
    assert_eq!(hibernate_values(None), ["off", "15m", "1h", "4h"]);
    assert_eq!(
        hibernate_values(Some(Duration::from_secs(3600))),
        ["off", "15m", "1h"]
    );
    assert_eq!(duration_of("15m"), Some(Duration::from_secs(900)));
    assert_eq!(duration_of("off"), None);
    // A current value outside the list (hibernating) moves to the first: off.
    let clock = FakeClock::default();
    let mut s = Switches::default();
    let values = hibernate_values(None);
    assert_eq!(
        s.press(SwitchKey::Hibernate, "hibernating", &values, clock.now()),
        Press::Counting { to: "off".into() }
    );
}

#[test]
fn every_switch_has_its_key_and_kind() {
    for k in SwitchKey::ALL {
        assert_eq!(SwitchKey::from_key(k.key()), Some(k));
        assert!(k.values().len() >= 2, "{k:?}");
    }
    assert_eq!(SwitchKey::Mode.kind(), SwitchKind::Control);
    assert_eq!(SwitchKey::Filter.kind(), SwitchKind::View);
    assert_eq!(SwitchKey::from_key('y'), None);
    assert_eq!(SwitchKey::from_key('d'), Some(SwitchKey::Rates));
    assert_eq!(SwitchKey::from_key('x'), Some(SwitchKey::Active));
    assert_eq!(SwitchKey::from_key('g'), Some(SwitchKey::Group));
}
