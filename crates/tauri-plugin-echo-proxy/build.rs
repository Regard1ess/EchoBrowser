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
    if std::env::var_os("MACOSX_DEPLOYMENT_TARGET").is_none() {
        // SAFETY: Single-threaded build script initialization before SwiftLinker runs.
        unsafe { std::env::set_var("MACOSX_DEPLOYMENT_TARGET", "14.0") };
    }
    if std::env::var_os("IPHONEOS_DEPLOYMENT_TARGET").is_none() {
        // SAFETY: Single-threaded build script initialization before SwiftLinker runs.
        unsafe { std::env::set_var("IPHONEOS_DEPLOYMENT_TARGET", "17.0") };
    }

    tauri_plugin::Builder::new(COMMANDS)
        .android_path("android")
        .ios_path("ios")
        .build();
}
