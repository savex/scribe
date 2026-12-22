//! Which windows get the pushed screens.

use scribe_ui_desktop::Shown;

#[test]
fn only_showing_windows_get_screens_and_an_opening_one_needs_the_current_screen() {
    let shown = Shown::new(&[]);
    assert!(shown.labels().is_empty(), "started into the tray");
    assert!(shown.show("main"), "it opens: draw it now");
    assert!(!shown.show("main"), "it already shows (focus came back)");
    assert!(shown.show("tray"));
    assert_eq!(shown.labels(), ["main", "tray"]);
    shown.hide("main");
    shown.hide("main");
    assert_eq!(shown.labels(), ["tray"]);
    assert!(shown.show("main"), "opened again");
    assert_eq!(Shown::new(&["main"]).labels(), ["main"]);
}
