//! The view switches remembered in the app's config folder.

use scribe_ui_core::settings::ViewSettings;
use scribe_ui_desktop::prefs;

#[test]
fn view_switches_are_remembered_and_a_bad_file_means_the_defaults() {
    let dir = scribe_test_support::tempdir().unwrap();
    let path = dir.path().join("app").join(prefs::FILE);
    assert_eq!(prefs::load(&path), ViewSettings::default(), "no file yet");

    let settings = ViewSettings {
        refresh: "5s".into(),
        sort: "name".into(),
        freeze: "frozen".into(),
        ..Default::default()
    };
    prefs::save(&path, &settings).unwrap();
    let back = prefs::load(&path);
    assert_eq!((back.refresh.as_str(), back.sort.as_str()), ("5s", "name"));
    assert_eq!(back.freeze, "live", "a UI always starts live");

    std::fs::write(&path, r#"{"refresh": "3m", "filter": "new"}"#).unwrap();
    let back = prefs::load(&path);
    assert_eq!(
        back.refresh, "2s",
        "a value outside the list reads as the default"
    );
    assert_eq!(back.filter, "new");

    std::fs::write(&path, "not json").unwrap();
    assert_eq!(prefs::load(&path), ViewSettings::default());
}
