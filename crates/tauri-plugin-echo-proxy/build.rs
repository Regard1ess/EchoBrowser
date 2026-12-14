const COMMANDS: &[&str] = &[
    "configure_webview_proxy",
    "mobile_open_tab",
    "mobile_switch_tab",
    "mobile_close_tab",
    "mobile_navigate_tab",
    "mobile_tab_action",
    "mobile_set_viewport",
];

fn main() {
    tauri_plugin::Builder::new(COMMANDS)
        .android_path("android")
        .ios_path("ios")
        .build();
}
