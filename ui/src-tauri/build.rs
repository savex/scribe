// The app's commands get permissions of their own (`allow-<command>`), so the capability names
// each one and the web view can call nothing else (ui-spec 4 *Security*).
fn main() {
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
        tauri_build::AppManifest::new().commands(&[
            "screen",
            "key",
            "click_row",
            "set_rows",
            "scroll_hosts",
            "mark_alert",
            "sort",
            "filter",
            "control",
            "set_interfaces",
            "preview_cleanup",
            "clean_up",
            "cancel_cleanup",
            "add_keep_rule",
            "remove_keep_rule",
            "keep_history",
            "edit_config",
            "config_text",
            "cancel_config_edit",
            "save_config",
            "set_module",
            "open_tab",
            "clear_search",
            "clear_process",
            "export",
            "app_info",
            "set_autostart",
            "show_main",
        ]),
    ))
    .expect("tauri build step");
}
