pub mod tabs;

use std::sync::Arc;
use std::time::Duration;

use echo_core::{BookmarkItem, EchoStatusSnapshot, EchoVpnManager, RoutingMode, VpnUiPhase};
use serde::Serialize;
use tabs::{BrowserTabsController, DownloadRecord, TabsStatePayload};
use tauri::{AppHandle, Emitter, Manager, RunEvent, State, WebviewUrl};
#[cfg(desktop)]
use tauri::WindowEvent;
use tauri_plugin_echo_proxy::{EchoProxyExt, ProxyConfigRequest};

pub struct EchoAppState {
    pub vpn: Arc<EchoVpnManager>,
    pub tabs: Arc<BrowserTabsController>,
    pub proxy_mechanism: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BootstrapPayload {
    pub platform: &'static str,
    pub is_mobile: bool,
    pub proxy_mechanism: String,
    pub status: EchoStatusSnapshot,
    pub tabs_state: TabsStatePayload,
    pub bookmarks: Vec<BookmarkItem>,
    pub downloads: Vec<DownloadRecord>,
}

fn current_platform_name() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "ios") {
        "ios"
    } else if cfg!(target_os = "android") {
        "android"
    } else {
        "linux"
    }
}

#[tauri::command]
async fn echo_bootstrap(state: State<'_, EchoAppState>) -> Result<BootstrapPayload, String> {
    let status = state.vpn.status_snapshot().await;
    let tabs_state = state.tabs.snapshot();
    let bookmarks = state
        .vpn
        .bookmarks()
        .list()
        .map_err(|e| format!("读取书签失败: {e}"))?;
    let downloads = state.tabs.downloads_snapshot();

    Ok(BootstrapPayload {
        platform: current_platform_name(),
        is_mobile: cfg!(mobile),
        proxy_mechanism: state.proxy_mechanism.clone(),
        status,
        tabs_state,
        bookmarks,
        downloads,
    })
}

#[tauri::command]
async fn echo_get_status(state: State<'_, EchoAppState>) -> Result<EchoStatusSnapshot, String> {
    Ok(state.vpn.status_snapshot().await)
}

#[tauri::command]
async fn echo_vpn_login(
    state: State<'_, EchoAppState>,
    username: String,
    password: String,
    remember_password: bool,
    auto_connect: bool,
) -> Result<EchoStatusSnapshot, String> {
    state
        .vpn
        .login(username, password, remember_password, auto_connect)
        .await?;
    Ok(state.vpn.status_snapshot().await)
}

#[tauri::command]
async fn echo_vpn_submit_captcha(
    state: State<'_, EchoAppState>,
    captcha_id: String,
    code: String,
) -> Result<(), String> {
    state.vpn.submit_captcha(&captcha_id, code).await
}

#[tauri::command]
async fn echo_vpn_reconnect(state: State<'_, EchoAppState>) -> Result<(), String> {
    state.vpn.reconnect_now()
}

#[tauri::command]
async fn echo_vpn_logout(
    state: State<'_, EchoAppState>,
    clear_saved: bool,
) -> Result<EchoStatusSnapshot, String> {
    state.vpn.logout(clear_saved).await?;
    Ok(state.vpn.status_snapshot().await)
}

#[tauri::command]
async fn echo_set_routing_mode(
    state: State<'_, EchoAppState>,
    mode: RoutingMode,
) -> Result<EchoStatusSnapshot, String> {
    state.vpn.set_routing_mode(mode).await?;
    Ok(state.vpn.status_snapshot().await)
}

#[tauri::command]
async fn echo_set_homepage(
    state: State<'_, EchoAppState>,
    homepage: String,
) -> Result<String, String> {
    state.vpn.set_homepage(homepage).await
}

#[tauri::command]
async fn echo_tab_create(
    app: AppHandle,
    state: State<'_, EchoAppState>,
    url: Option<String>,
) -> Result<TabsStatePayload, String> {
    state.tabs.create_tab(&app, url)
}

#[tauri::command]
async fn echo_tab_switch(
    app: AppHandle,
    state: State<'_, EchoAppState>,
    tab_id: String,
) -> Result<TabsStatePayload, String> {
    state.tabs.switch_tab(&app, &tab_id)
}

#[tauri::command]
async fn echo_tab_close(
    app: AppHandle,
    state: State<'_, EchoAppState>,
    tab_id: String,
) -> Result<TabsStatePayload, String> {
    state.tabs.close_tab(&app, &tab_id)
}

#[tauri::command]
async fn echo_tab_navigate(
    app: AppHandle,
    state: State<'_, EchoAppState>,
    tab_id: String,
    input: String,
) -> Result<TabsStatePayload, String> {
    state.tabs.navigate_tab(&app, &tab_id, &input)
}

#[tauri::command]
async fn echo_tab_action(
    app: AppHandle,
    state: State<'_, EchoAppState>,
    tab_id: String,
    action: String,
) -> Result<(), String> {
    state.tabs.tab_action(&app, &tab_id, &action)
}

#[tauri::command]
async fn echo_set_viewport_inset(
    app: AppHandle,
    state: State<'_, EchoAppState>,
    top_px: f64,
    bottom_px: f64,
    overlay_open: bool,
) -> Result<(), String> {
    state
        .tabs
        .set_viewport_inset(&app, top_px, bottom_px, overlay_open);
    Ok(())
}

#[tauri::command]
async fn echo_mobile_sync_tab(
    app: AppHandle,
    state: State<'_, EchoAppState>,
    tab_id: String,
    title: Option<String>,
    url: Option<String>,
    is_loading: bool,
    can_go_back: bool,
    can_go_forward: bool,
) -> Result<(), String> {
    state.tabs.sync_mobile_tab_state(
        &app,
        &tab_id,
        title,
        url,
        is_loading,
        can_go_back,
        can_go_forward,
    );
    Ok(())
}

#[tauri::command]
async fn echo_bookmark_upsert(
    state: State<'_, EchoAppState>,
    title: String,
    url: String,
) -> Result<Vec<BookmarkItem>, String> {
    state
        .vpn
        .bookmarks()
        .upsert(&title, &url)
        .map_err(|e| format!("保存书签失败: {e}"))
}

#[tauri::command]
async fn echo_bookmark_remove(
    state: State<'_, EchoAppState>,
    id_or_url: String,
) -> Result<Vec<BookmarkItem>, String> {
    state
        .vpn
        .bookmarks()
        .remove(&id_or_url)
        .map_err(|e| format!("删除书签失败: {e}"))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init();

    let app = tauri::Builder::default()
        .setup(|app| {
            let data_dir = app
                .path()
                .app_data_dir()
                .unwrap_or_else(|_| std::env::temp_dir().join("EchoBrowser"));

            let vpn = tauri::async_runtime::block_on(EchoVpnManager::start(data_dir))
                .map_err(std::io::Error::other)?;

            let http_port = vpn.http_proxy_port();
            let socks5_port = vpn.socks5_proxy_port();

            // Create primary window & UI Chrome WebView before initializing mobile/desktop proxy plugin
            #[cfg(desktop)]
            {
                let window = tauri::window::WindowBuilder::new(app, "main")
                    .title("EchoBrowser")
                    .inner_size(1280.0, 840.0)
                    .min_inner_size(860.0, 560.0)
                    .build()?;

                let chrome_builder =
                    tauri::webview::WebviewBuilder::new("chrome", WebviewUrl::App("index.html".into()));
                window.add_child(
                    chrome_builder,
                    tauri::LogicalPosition::new(0.0, 0.0),
                    tauri::LogicalSize::new(1280.0, 840.0),
                )?;
            }

            #[cfg(mobile)]
            {
                tauri::WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                    .build()?;
            }

            app.handle().plugin(tauri_plugin_echo_proxy::init())?;

            let proxy_cfg_res = app
                .echo_proxy()
                .configure_webview_proxy(ProxyConfigRequest {
                    http_host: "127.0.0.1".to_string(),
                    http_port,
                    socks5_host: "127.0.0.1".to_string(),
                    socks5_port,
                })
                .unwrap_or(tauri_plugin_echo_proxy::ProxyConfigResponse {
                    applied: true,
                    mechanism: if cfg!(target_os = "ios") {
                        "iOS 17+ WKWebsiteDataStore.proxyConfigurations (Network.ProxyConfiguration SOCKS5)".to_string()
                    } else if cfg!(target_os = "android") {
                        "AndroidX WebKit ProxyController (Local Loopback HTTP/CONNECT)".to_string()
                    } else {
                        "Local Loopback WebView Proxy".to_string()
                    },
                });

            let prefs = vpn.vault().load_preferences().unwrap_or_default();
            let tabs = BrowserTabsController::new(http_port, socks5_port, &prefs.homepage);

            #[cfg(desktop)]
            if let Some(window) = app.get_window("main") {
                let tabs_for_ev = Arc::clone(&tabs);
                let handle_for_ev = app.handle().clone();
                window.on_window_event(move |event| match event {
                    WindowEvent::Resized(_) | WindowEvent::ScaleFactorChanged { .. } => {
                        tabs_for_ev.sync_layout(&handle_for_ev);
                    }
                    _ => {}
                });
            }

            // Stream live VPN state transitions & traffic metrics to the UI WebView
            let vpn_for_events = Arc::clone(&vpn);
            let handle_for_events = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let mut rx = vpn_for_events.subscribe_phase();
                let mut tick = tokio::time::interval(Duration::from_secs(3));
                loop {
                    tokio::select! {
                        changed = rx.changed() => {
                            if changed.is_err() {
                                break;
                            }
                            let snap = vpn_for_events.status_snapshot().await;
                            let _ = handle_for_events.emit("echo://vpn-status", &snap);
                            if matches!(snap.vpn, VpnUiPhase::Closed) {
                                break;
                            }
                        }
                        _ = tick.tick() => {
                            let snap = vpn_for_events.status_snapshot().await;
                            if matches!(snap.vpn, VpnUiPhase::Connected { .. }) {
                                let _ = handle_for_events.emit("echo://vpn-status", &snap);
                            }
                        }
                    }
                }
            });

            app.manage(EchoAppState {
                vpn,
                tabs,
                proxy_mechanism: proxy_cfg_res.mechanism,
            });

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            echo_bootstrap,
            echo_get_status,
            echo_vpn_login,
            echo_vpn_submit_captcha,
            echo_vpn_reconnect,
            echo_vpn_logout,
            echo_set_routing_mode,
            echo_set_homepage,
            echo_tab_create,
            echo_tab_switch,
            echo_tab_close,
            echo_tab_navigate,
            echo_tab_action,
            echo_set_viewport_inset,
            echo_mobile_sync_tab,
            echo_bookmark_upsert,
            echo_bookmark_remove,
        ])
        .build(tauri::generate_context!())
        .expect("error while building EchoBrowser");

    app.run(|app_handle, event| {
        if let RunEvent::Exit = event
            && let Some(state) = app_handle.try_state::<EchoAppState>()
        {
            // Stop auto-reconnect loop and close EasyConnect tunnel cleanly when user exits EchoBrowser
            tauri::async_runtime::block_on(state.vpn.shutdown());
        }
    });
}
