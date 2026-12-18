//! Elevation in `scribe-ui-core` (ui-spec 2.4): how access is told from the system, the status
//! bar while a control call waits for the OS, and which refusals make the controls read-only.

use std::time::Duration;

use scribe_api::elevation::{Elevation, Refusal, REFUSAL_KEY};
use scribe_test_support::FakeClock;
use scribe_ui_core::access::{self, Access};
use scribe_ui_core::action::{self, Action};
use scribe_ui_core::data::Event;
use scribe_ui_core::ui::{Key, Page};
use scribe_ui_core::Level;
use tonic::metadata::{MetadataMap, MetadataValue};

use crate::scenarios::{ui_with, SCENARIO_NOW};

fn refused(kind: Option<Refusal>, why: &str) -> tonic::Status {
    let text =
        format!("permission denied: bob is not root and not in the scribe-admin group, and {why}");
    match kind {
        None => tonic::Status::permission_denied(text),
        Some(kind) => {
            let mut metadata = MetadataMap::new();
            metadata.insert(REFUSAL_KEY, MetadataValue::from_static(kind.as_str()));
            tonic::Status::with_metadata(tonic::Code::PermissionDenied, text, metadata)
        }
    }
}

const MODE: Action = Action::Wakeup;

#[test]
fn how_each_system_elevates_a_user_outside_the_admin_group() {
    let here = access::elevation_here("bob", "scribe-admin", true, true);
    if cfg!(target_os = "linux") {
        assert_eq!(here, Access::Elevate(Elevation::Polkit));
        // Without the policy file polkit doesn't know the action.
        let without = access::elevation_here("bob", "scribe-admin", false, true);
        assert!(
            without.refusal().is_some_and(|w| w.contains("use sudo")),
            "{without:?}"
        );
    } else if cfg!(target_os = "macos") {
        assert_eq!(here, Access::Elevate(Elevation::Authorization));
        let ssh = access::elevation_here("bob", "scribe-admin", true, false);
        assert!(
            ssh.refusal()
                .is_some_and(|w| w.contains("no GUI session") && w.contains("use sudo")),
            "{ssh:?}"
        );
    } else if cfg!(windows) {
        let w = here
            .refusal()
            .expect("Windows elevates with an elevated terminal");
        assert!(w.contains("elevated terminal"), "{w}");
    }
}

#[test]
fn a_control_switch_says_it_is_asking_the_os() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, _) = ui_with("typical", &clock, Access::Elevate(Elevation::Polkit));
    assert!(ui.key(Key::Char('m')).is_empty(), "a countdown first");
    clock.advance(Duration::from_secs(3));
    let requests = ui.tick();
    assert_eq!(requests.len(), 1, "{requests:?}");
    let bar = ui.screen().status_bar;
    assert_eq!(bar.tone, scribe_ui_core::view::Tone::Info, "{bar:?}");
    assert!(bar.text.starts_with("mode: asking polkit"), "{}", bar.text);

    // A view switch asks nobody.
    ui.key(Key::Char('w'));
    clock.advance(Duration::from_secs(3));
    ui.tick();
    assert!(!ui.screen().status_bar.text.contains("asking"));
}

#[test]
fn an_action_says_it_is_asking_only_when_it_elevates() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, _) = ui_with("typical", &clock, Access::Elevate(Elevation::Authorization));
    ui.act(Action::BaselineAdd {
        hosts: vec!["docs.example.com".into()],
    });
    let text = ui.screen().status_bar.text;
    assert!(
        text.starts_with("baseline add: asking for an administrator's password"),
        "{text}"
    );
    let (mut admin, _) = ui_with("typical", &clock, Access::Allowed);
    admin.act(Action::BaselineAdd {
        hosts: vec!["docs.example.com".into()],
    });
    assert!(!admin.screen().status_bar.text.contains("asking"));
}

#[test]
fn the_keys_page_says_control_needs_a_password() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, _) = ui_with("typical", &clock, Access::Elevate(Elevation::Polkit));
    ui.go(Page::Keys);
    let json = serde_json::to_string(&ui.screen()).unwrap();
    assert!(
        json.contains("after an administrator's password (polkit)"),
        "{json}"
    );
}

#[test]
fn refusals_that_may_go_another_way_keep_the_controls() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, _) = ui_with("typical", &clock, Access::Elevate(Elevation::Polkit));
    let no_agent = action::failure(
        &MODE,
        &refused(
            Some(Refusal::NoAgent),
            "polkit found no authentication agent",
        ),
    );
    assert_eq!(no_agent.effect.refused, None);
    assert_eq!(no_agent.message.level, Level::Warn);
    assert!(
        no_agent
            .message
            .text
            .starts_with("wake up: no polkit agent")
            && no_agent
                .message
                .text
                .contains(&format!("pkttyagent --process {}", std::process::id())),
        "{}",
        no_agent.message.text
    );
    let dismissed = action::failure(&MODE, &refused(Some(Refusal::Dismissed), "dismissed"));
    assert_eq!(
        dismissed.message.text,
        "wake up: not done: the password prompt was dismissed"
    );
    let denied = action::failure(&MODE, &refused(Some(Refusal::Denied), "polkit said no"));
    assert_eq!(denied.message.text, "wake up: refused: polkit said no");
    assert_eq!(denied.effect.refused, None);
    ui.event(Event::Done(Box::new(denied)));
    assert_eq!(*ui.access(), Access::Elevate(Elevation::Polkit));
}

#[test]
fn refusals_that_wont_change_make_the_controls_read_only() {
    let clock = FakeClock::at_unix(SCENARIO_NOW);
    let (mut ui, _) = ui_with("typical", &clock, Access::Elevate(Elevation::Polkit));
    let unavailable = action::failure(
        &MODE,
        &refused(
            Some(Refusal::Unavailable),
            "polkit can't be asked (system bus: gone)",
        ),
    );
    assert!(unavailable
        .effect
        .refused
        .as_deref()
        .is_some_and(|w| w.starts_with("bob is not root") && w.ends_with("(system bus: gone)")));
    ui.event(Event::Done(Box::new(unavailable)));
    assert!(matches!(ui.access(), Access::Refused(_)));
    // An older scribed attaches no kind: as before step 3.
    let old = action::failure(&MODE, &refused(None, "whatever"));
    assert!(old.effect.refused.is_some());
}
