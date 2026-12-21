// The app's commands get permissions of their own (`allow-<command>`), so the capability names
// each one and the web view can call nothing else (ui-spec 4 *Security*).
fn main() {
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
        tauri_build::AppManifest::new().commands(&[
            "screen",
            "key",
            "click_row",
            "set_rows",
            "sort",
            "filter",
            "control",
            "set_interfaces",
            "export",
            "app_info",
            "set_autostart",
            "show_main",
        ]),
    ))
    .expect("tauri build step");
}
