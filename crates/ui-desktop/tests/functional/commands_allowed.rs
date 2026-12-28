//! The commands the web view calls (`ui/src/lib/ipc.ts`) are the ones the app has, declares in
//! its build script and allows in a capability: one left out is refused without a word on screen.

use std::collections::BTreeSet;

use crate::repo;

/// What stands between `open` and `close` after each `start` in `text`.
fn between<'a>(text: &'a str, open: &str, close: &str) -> Vec<&'a str> {
    text.split(open)
        .skip(1)
        .filter_map(|rest| rest.split(close).next())
        .collect()
}

#[test]
fn every_command_the_window_calls_is_allowed() {
    let read = |path: &str| std::fs::read_to_string(repo().join("ui").join(path)).unwrap();
    let set = |names: Vec<&str>| -> BTreeSet<String> {
        names.into_iter().map(|n| n.trim().to_owned()).collect()
    };

    let ipc = read("src/lib/ipc.ts");
    let called = set(ipc
        .split("invoke<")
        .skip(1)
        .filter_map(|rest| rest.split_once(">(\"")?.1.split('"').next())
        .collect());
    assert!(
        called.contains("clean_up") && called.len() > 20,
        "{called:?}"
    );

    let main = read("src-tauri/src/main.rs");
    let handled = set(between(&main, "generate_handler![", "]")[0]
        .split(',')
        .filter(|n| !n.trim().is_empty())
        .collect());
    let build = read("src-tauri/build.rs");
    let list = between(&build, ".commands(&[", "])")[0];
    let declared = set(list.split('"').skip(1).step_by(2).collect());
    let mut allowed = BTreeSet::new();
    for file in ["main", "tray"] {
        let text = read(&format!("src-tauri/capabilities/{file}.json"));
        for name in between(&text, "\"allow-", "\"") {
            allowed.insert(name.replace('-', "_"));
        }
    }
    assert_eq!(called, handled, "ipc.ts and main.rs");
    assert_eq!(handled, declared, "main.rs and build.rs");
    assert_eq!(declared, allowed, "build.rs and the capabilities");
}
