//! `scribe://` links (phase 16 step 5) are read strictly, so a link from a notification or another
//! program can only select a page and a row; and the desktop's access on each system.

use scribe_ui_core::access::{Access, Elevation};
use scribe_ui_desktop::{desktop_access, parse_link, Link};

#[test]
fn only_alert_and_host_links_of_the_scribe_scheme_are_read() {
    assert_eq!(parse_link("scribe://alert/42"), Some(Link::Alert(42)));
    assert_eq!(parse_link("scribe://alert/42/"), Some(Link::Alert(42)));
    assert_eq!(
        parse_link("scribe://host/Docs.Example.com"),
        Some(Link::Host("docs.example.com".into()))
    );
    assert_eq!(
        parse_link("scribe://host/2001:db8::1"),
        Some(Link::Host("2001:db8::1".into()))
    );
    for bad in [
        "",
        "scribe:alert/1",
        "SCRIBE://alert/1",
        "http://alert/1",
        "scribe://alert/",
        "scribe://alert/-1",
        "scribe://alert/1x",
        "scribe://alert/99999999999999999999999",
        "scribe://alert/1/2",
        "scribe://alert/1?ack=1",
        "scribe://alert/1#x",
        "scribe://host/",
        "scribe://host/a b",
        "scribe://host/a%2Fb",
        "scribe://host/../settings",
        "scribe://settings",
        "scribe://reset/counters",
    ] {
        assert_eq!(parse_link(bad), None, "{bad:?}");
    }
    let long = format!("scribe://host/{}", "a".repeat(300));
    assert_eq!(parse_link(&long), None);
}

#[test]
fn on_windows_a_user_outside_the_admin_group_elevates_with_uac() {
    let refused = Access::Refused("not an admin".into());
    let expected = if cfg!(windows) {
        Access::Elevate(Elevation::Uac)
    } else {
        refused.clone()
    };
    assert_eq!(desktop_access(refused), expected);
    assert_eq!(desktop_access(Access::Allowed), Access::Allowed);
    assert_eq!(
        desktop_access(Access::Elevate(Elevation::Polkit)),
        Access::Elevate(Elevation::Polkit)
    );
}

#[test]
fn the_web_views_may_only_go_to_the_apps_own_pages() {
    use scribe_ui_desktop::navigation_allowed;
    for ok in [
        "tauri://localhost",
        "tauri://localhost/",
        "tauri://localhost/tray.html",
        "http://tauri.localhost/index.html",
        "https://tauri.localhost/#settings",
    ] {
        assert!(navigation_allowed(ok, None), "{ok}");
    }
    for bad in [
        "https://example.com/",
        "tauri://localhost.example.com/",
        "http://tauri.localhost.example.net/",
        "file:///etc/passwd",
        "scribe://alert/1",
        "http://127.0.0.1:5173/",
        "javascript:alert(1)",
        "data:text/html,<p>x</p>",
    ] {
        assert!(!navigation_allowed(bad, None), "{bad}");
    }
    let dev = Some("http://127.0.0.1:5173");
    assert!(navigation_allowed("http://127.0.0.1:5173/tray.html", dev));
    assert!(!navigation_allowed("http://127.0.0.1:51730/", dev));
}
