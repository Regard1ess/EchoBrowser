pub mod logging;
pub mod tabs;

use std::sync::{Arc, RwLock};
use std::time::Duration;

use echo_core::{BookmarkItem, EchoStatusSnapshot, EchoVpnManager, RoutingMode, VpnUiPhase};
use logging::{EchoLogStore, LogsSnapshotPayload};
use serde::Serialize;
use tabs::{BrowserTabsController, DownloadRecord, TabsStatePayload};
#[cfg(desktop)]
use tauri::WindowEvent;
use tauri::{AppHandle, Emitter, Manager, RunEvent, State, WebviewUrl};
use tauri_plugin_echo_proxy::{EchoProxyExt, ProxyConfigRequest};
use tracing::{error, info, warn};

pub struct EchoAppState {
    pub vpn: Arc<EchoVpnManager>,
    pub tabs: Arc<BrowserTabsController>,
    pub proxy_mechanism: Arc<RwLock<String>>,
    pub log_store: Arc<EchoLogStore>,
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
    pub log_file_path: String,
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

fn default_platform_proxy_mechanism() -> &'static str {
    if cfg!(target_os = "macos") {
        "WKWebsiteDataStore.proxyConfigurations (Network.framework SOCKS5)"
    } else if cfg!(target_os = "windows") {
        "WebView2 CoreWebView2Environment (--proxy-server HTTP/CONNECT)"
    } else if cfg!(target_os = "ios") {
        "iOS 17+ WKWebsiteDataStore.proxyConfigurations (Network.ProxyConfiguration SOCKS5)"
    } else if cfg!(target_os = "android") {
        "AndroidX WebKit ProxyController (Local Loopback HTTP/CONNECT)"
    } else {
        "Local Loopback WebView Proxy"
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
    let proxy_mechanism = state
        .proxy_mechanism
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|_| default_platform_proxy_mechanism().to_string());
    let log_file_path = state.log_store.snapshot(None, Some(1)).log_file_path;

    Ok(BootstrapPayload {
        platform: current_platform_name(),
        is_mobile: cfg!(mobile),
        proxy_mechanism,
        status,
        tabs_state,
        bookmarks,
        downloads,
        log_file_path,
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
    info!(
        "发起校园 VPN 登录请求: user={}, remember_password={}, auto_connect={}",
        username.trim(),
        remember_password,
        auto_connect
    );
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
    info!("提交图形验证码: captcha_id={}", captcha_id);
    state.vpn.submit_captcha(&captcha_id, code).await
}

#[tauri::command]
async fn echo_vpn_reconnect(state: State<'_, EchoAppState>) -> Result<(), String> {
    info!("用户手动触发 VPN 立即重连");
    state.vpn.reconnect_now()
}

#[tauri::command]
async fn echo_vpn_logout(
    state: State<'_, EchoAppState>,
    clear_saved: bool,
) -> Result<EchoStatusSnapshot, String> {
    info!("断开校园 VPN 会话 (clear_saved={})", clear_saved);
    state.vpn.logout(clear_saved).await?;
    Ok(state.vpn.status_snapshot().await)
}

#[tauri::command]
async fn echo_set_routing_mode(
    state: State<'_, EchoAppState>,
    mode: RoutingMode,
) -> Result<EchoStatusSnapshot, String> {
    info!("切换路由分流模式: {:?}", mode);
    state.vpn.set_routing_mode(mode).await?;
    Ok(state.vpn.status_snapshot().await)
}

#[tauri::command]
async fn echo_set_homepage(
    state: State<'_, EchoAppState>,
    homepage: String,
) -> Result<String, String> {
    info!("更新默认主页: {}", homepage);
    state.vpn.set_homepage(homepage).await
}

#[tauri::command]
async fn echo_tab_create(
    app: AppHandle,
    state: State<'_, EchoAppState>,
    url: Option<String>,
) -> Result<TabsStatePayload, String> {
    state.tabs.create_tab(&app, url).await
}

#[tauri::command]
async fn echo_tab_switch(
    app: AppHandle,
    state: State<'_, EchoAppState>,
    tab_id: String,
) -> Result<TabsStatePayload, String> {
    state.tabs.switch_tab(&app, &tab_id).await
}

#[tauri::command]
async fn echo_tab_close(
    app: AppHandle,
    state: State<'_, EchoAppState>,
    tab_id: String,
) -> Result<TabsStatePayload, String> {
    state.tabs.close_tab(&app, &tab_id).await
}

#[tauri::command]
async fn echo_tab_navigate(
    app: AppHandle,
    state: State<'_, EchoAppState>,
    tab_id: String,
    input: String,
) -> Result<TabsStatePayload, String> {
    state.tabs.navigate_tab(&app, &tab_id, &input).await
}

#[tauri::command]
async fn echo_tab_action(
    app: AppHandle,
    state: State<'_, EchoAppState>,
    tab_id: String,
    action: String,
) -> Result<(), String> {
    state.tabs.tab_action(&app, &tab_id, &action).await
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

#[tauri::command]
async fn echo_get_logs(
    state: State<'_, EchoAppState>,
    level: Option<String>,
    limit: Option<usize>,
) -> Result<LogsSnapshotPayload, String> {
    Ok(state.log_store.snapshot(level.as_deref(), limit))
}

#[tauri::command]
async fn echo_clear_logs(state: State<'_, EchoAppState>) -> Result<LogsSnapshotPayload, String> {
    Ok(state.log_store.clear())
}

#[tauri::command]
async fn echo_export_diagnostic_report(state: State<'_, EchoAppState>) -> Result<String, String> {
    let status = state.vpn.status_snapshot().await;
    let tabs = state.tabs.snapshot();
    let mechanism = state
        .proxy_mechanism
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|_| default_platform_proxy_mechanism().to_string());
    let summary = format!(
        "运行平台: {} ({})\n代理机制: {}\n本地代理: HTTP={} | SOCKS5={}\n分流模式: {:?}\nVPN 状态: {:?}\n流量统计: 隧道连接={} 直连连接={} 上行={}B 下行={}B\n打开标签页数: {}",
        current_platform_name(),
        std::env::consts::ARCH,
        mechanism,
        status.http_proxy_url,
        status.socks5_proxy_url,
        status.routing_mode,
        status.vpn,
        status.traffic.vpn_connections,
        status.traffic.direct_connections,
        status.traffic.bytes_uploaded,
        status.traffic.bytes_downloaded,
        tabs.tabs.len()
    );
    Ok(state.log_store.export_diagnostic_report(&summary))
}

#[tauri::command]
async fn echo_client_log(
    state: State<'_, EchoAppState>,
    level: String,
    target: String,
    message: String,
) -> Result<(), String> {
    state.log_store.record(&level, &target, &message);
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let log_store = logging::init_logging_and_panic_hook();
    let log_store_for_setup = Arc::clone(&log_store);

    // Register `tauri_plugin_echo_proxy` on `Builder` BEFORE `setup` so iOS/Android
    // plugin registration never performs a blocking `webview.with_webview` channel wait
    // on the main UI thread during `setup()`.
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_echo_proxy::init())
        .setup(move |app| {
            let data_dir = app
                .path()
                .app_data_dir()
                .unwrap_or_else(|_| std::env::temp_dir().join("EchoBrowser"));

            log_store_for_setup.attach_storage_and_app(&data_dir, app.handle().clone());
            info!(
                "EchoBrowser 正在启动: platform={}, arch={}, data_dir={}",
                current_platform_name(),
                std::env::consts::ARCH,
                data_dir.display()
            );

            let vpn = tauri::async_runtime::block_on(EchoVpnManager::start(&data_dir)).map_err(
                |err| {
                    error!("启动内置代理与 VPN 管理器失败: {}", err);
                    std::io::Error::other(err)
                },
            )?;

            let http_port = vpn.http_proxy_port();
            let socks5_port = vpn.socks5_proxy_port();
            info!(
                "本地分流回环代理就绪: HTTP=127.0.0.1:{}, SOCKS5=127.0.0.1:{}",
                http_port, socks5_port
            );

            #[cfg(desktop)]
            {
                let window = tauri::window::WindowBuilder::new(app, "main")
                    .title("EchoBrowser")
                    .inner_size(1280.0, 840.0)
                    .min_inner_size(860.0, 560.0)
                    .build()?;

                let chrome_builder = tauri::webview::WebviewBuilder::new(
                    "chrome",
                    WebviewUrl::App("index.html".into()),
                );
                window.add_child(
                    chrome_builder,
                    tauri::LogicalPosition::new(0.0, 0.0),
                    tauri::LogicalSize::new(1280.0, 840.0),
                )?;
                info!("桌面主窗口与 Chrome UI WebView 创建完成");
            }

            #[cfg(mobile)]
            {
                tauri::WebviewWindowBuilder::new(
                    app,
                    "main",
                    WebviewUrl::App("index.html".into()),
                )
                .build()?;
                info!("移动端主界面 WebviewWindow 创建完成");
            }

            let proxy_mechanism = Arc::new(RwLock::new(
                default_platform_proxy_mechanism().to_string(),
            ));

            // Configure native WebView proxy asynchronously so `setup()` returns immediately
            // to the iOS UIKit / Android UI runloop without blocking the main thread.
            let handle_for_proxy = app.handle().clone();
            let mechanism_for_proxy = Arc::clone(&proxy_mechanism);
            tauri::async_runtime::spawn(async move {
                match handle_for_proxy
                    .echo_proxy()
                    .configure_webview_proxy(ProxyConfigRequest {
                        http_host: "127.0.0.1".to_string(),
                        http_port,
                        socks5_host: "127.0.0.1".to_string(),
                        socks5_port,
                    })
                    .await
                {
                    Ok(res) => {
                        info!(
                            "WebView 代理初始化完成: applied={}, mechanism={}",
                            res.applied, res.mechanism
                        );
                        if let Ok(mut guard) = mechanism_for_proxy.write() {
                            *guard = res.mechanism;
                        }
                    }
                    Err(err) => {
                        warn!("WebView 代理异步初始化返回告警: {}", err);
                    }
                }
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
                proxy_mechanism,
                log_store: Arc::clone(&log_store_for_setup),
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
            echo_get_logs,
            echo_clear_logs,
            echo_export_diagnostic_report,
            echo_client_log,
        ])
        .build(tauri::generate_context!())
        .expect("error while building EchoBrowser");

    app.run(|app_handle, event| {
        if let RunEvent::Exit = event
            && let Some(state) = app_handle.try_state::<EchoAppState>()
        {
            info!("EchoBrowser 正在退出，正在关闭 VPN 隧道与自动重连守护");
            tauri::async_runtime::block_on(state.vpn.shutdown());
        }
    });
}
