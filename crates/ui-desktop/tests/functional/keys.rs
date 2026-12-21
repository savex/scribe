//! The web view's key names (`KeyboardEvent.key`) as scribe keys.

use scribe_ui_core::ui::Key;
use scribe_ui_desktop::key_from_dom;

#[test]
fn named_keys_and_single_characters_are_scribe_keys() {
    let named = [
        ("Enter", Key::Enter),
        ("Escape", Key::Esc),
        ("ArrowUp", Key::Up),
        ("ArrowDown", Key::Down),
        ("ArrowRight", Key::Right),
        ("ArrowLeft", Key::Left),
        ("PageUp", Key::PageUp),
        ("PageDown", Key::PageDown),
        ("Home", Key::Home),
        ("End", Key::End),
        ("Backspace", Key::Backspace),
        ("F1", Key::F1),
        ("Alt+l", Key::Alt('l')),
        ("Alt+C", Key::Alt('c')),
    ];
    for (name, key) in named {
        assert_eq!(key_from_dom(name), Some(key), "{name}");
    }
    for c in ['m', 'h', '?', '/', '1', '0', 'é', ' '] {
        assert_eq!(key_from_dom(&c.to_string()), Some(Key::Char(c)));
    }
}

#[test]
fn other_keys_are_not_scribe_keys() {
    for name in [
        "", "Shift", "Meta", "Tab", "F5", "\u{7}", "ab", "Alt+", "Alt+lc", "Alt+1",
    ] {
        assert_eq!(key_from_dom(name), None, "{name:?}");
    }
}
