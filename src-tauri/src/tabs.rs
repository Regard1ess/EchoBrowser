use std::collections::HashSet;
#[cfg(desktop)]
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
#[cfg(desktop)]
use std::time::{SystemTime, UNIX_EPOCH};

use echo_core::{BrowserTabSnapshot, HistoryStore, normalize_navigation_input};
use serde::{Deserialize, Serialize};
#[cfg(desktop)]
use tauri::Manager;
use tauri::{AppHandle, Emitter, Runtime};
#[cfg(desktop)]
use tauri::{
    LogicalPosition, LogicalSize, Position, Rect, Size, WebviewUrl,
    webview::{DownloadEvent, NewWindowResponse, PageLoadEvent, WebviewBuilder},
    window::{ProgressBarState, ProgressBarStatus},
};
#[cfg(mobile)]
use tauri_plugin_echo_proxy::{
    EchoProxyExt, MobileCloseTabRequest, MobileNavigateTabRequest, MobileOpenTabRequest,
    MobileSwitchTabRequest, MobileTabActionRequest, MobileViewportRequest,
};
use tracing::{info, warn};
use url::Url;

static TAB_SEQ: AtomicU64 = AtomicU64::new(1);
#[cfg(desktop)]
static DOWNLOAD_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TabsStatePayload {
    pub tabs: Vec<BrowserTabSnapshot>,
    pub active_tab_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadRecord {
    pub id: String,
    pub url: String,
    pub file_name: String,
    pub save_path: String,
    pub status: String,
    pub started_at_ms: u64,
    #[serde(default)]
    pub downloaded_bytes: u64,
    #[serde(default)]
    pub progress: Option<u8>,
}

struct TabsInner {
    tabs: Vec<BrowserTabSnapshot>,
    active_tab_id: String,
    spawned_native_webviews: HashSet<String>,
    top_px: f64,
    bottom_px: f64,
    overlay_open: bool,
    downloads: Vec<DownloadRecord>,
}

pub struct BrowserTabsController {
    inner: Mutex<TabsInner>,
    http_proxy_port: u16,
    socks5_proxy_port: u16,
    history: HistoryStore,
}

impl BrowserTabsController {
    pub fn new(
        http_proxy_port: u16,
        socks5_proxy_port: u16,
        initial_url: &str,
        history: HistoryStore,
    ) -> Arc<Self> {
        let first_id = format!("tab-{}", TAB_SEQ.fetch_add(1, Ordering::Relaxed));
        let normalized = normalize_navigation_input(initial_url);
        let first_tab = BrowserTabSnapshot {
            id: first_id.clone(),
            title: if normalized == "echo://newtab" {
                "新标签页".to_string()
            } else {
                normalized.clone()
            },
            url: normalized,
            is_loading: false,
            can_go_back: false,
            can_go_forward: false,
        };

        Arc::new(Self {
            inner: Mutex::new(TabsInner {
                tabs: vec![first_tab],
                active_tab_id: first_id,
                spawned_native_webviews: HashSet::new(),
                top_px: 88.0,
                bottom_px: 0.0,
                overlay_open: true,
                downloads: Vec::new(),
            }),
            http_proxy_port,
            socks5_proxy_port,
            history,
        })
    }

    fn record_history_visit<R: Runtime>(&self, app: &AppHandle<R>, title: &str, url: &str) {
        if let Ok(items) = self.history.record(title, url) {
            let _ = app.emit("echo://history-updated", &items);
        }
    }

    fn sync_history_title<R: Runtime>(&self, app: &AppHandle<R>, url: &str, title: &str) {
        if let Ok(Some(items)) = self.history.update_title(url, title) {
            let _ = app.emit("echo://history-updated", &items);
        }
    }

    pub fn snapshot(&self) -> TabsStatePayload {
        let guard = self.inner.lock().unwrap();
        TabsStatePayload {
            tabs: guard.tabs.clone(),
            active_tab_id: guard.active_tab_id.clone(),
        }
    }

    pub fn downloads_snapshot(&self) -> Vec<DownloadRecord> {
        self.inner.lock().unwrap().downloads.clone()
    }

    pub fn platform_proxy_url(&self) -> Url {
        // macOS 14+ & iOS 17+ WebKit `WKWebsiteDataStore.proxyConfigurations` use SOCKS5
        // (`nw_proxy_config_create_socksv5` / `ProxyConfiguration(socksv5Proxy:)`) so both HTTPS
        // and plain-HTTP campus intranet targets (`http://10.x.x.x`, `*.sit.edu.cn`) tunnel cleanly.
        // Windows WebView2 & Android WebKit `ProxyController` use HTTP/CONNECT proxy.
        if cfg!(any(target_os = "macos", target_os = "ios")) {
            Url::parse(&format!("socks5://127.0.0.1:{}", self.socks5_proxy_port))
                .expect("valid local socks5 url")
        } else {
            Url::parse(&format!("http://127.0.0.1:{}", self.http_proxy_port))
                .expect("valid local http proxy url")
        }
    }

    pub async fn create_tab<R: Runtime>(
        self: &Arc<Self>,
        app: &AppHandle<R>,
        raw_url: Option<String>,
    ) -> Result<TabsStatePayload, String> {
        let target_url = raw_url
            .as_deref()
            .map(normalize_navigation_input)
            .unwrap_or_else(|| "echo://newtab".to_string());
        let tab_id = format!("tab-{}", TAB_SEQ.fetch_add(1, Ordering::Relaxed));

        {
            let mut guard = self.inner.lock().unwrap();
            guard.tabs.push(BrowserTabSnapshot {
                id: tab_id.clone(),
                title: if target_url == "echo://newtab" {
                    "新标签页".to_string()
                } else {
                    target_url.clone()
                },
                url: target_url.clone(),
                is_loading: target_url != "echo://newtab",
                can_go_back: false,
                can_go_forward: false,
            });
            guard.active_tab_id = tab_id.clone();
        }

        info!("新建标签页: id={}, url={}", tab_id, target_url);

        if target_url != "echo://newtab" {
            self.record_history_visit(app, &target_url, &target_url);
            self.ensure_and_navigate_native_tab(app, &tab_id, &target_url)
                .await?;
        }
        self.sync_layout(app);
        let snap = self.snapshot();
        let _ = app.emit("echo://tabs-updated", &snap);
        Ok(snap)
    }

    pub async fn switch_tab<R: Runtime>(
        self: &Arc<Self>,
        app: &AppHandle<R>,
        tab_id: &str,
    ) -> Result<TabsStatePayload, String> {
        let target_url = {
            let mut guard = self.inner.lock().unwrap();
            let Some(found) = guard.tabs.iter().find(|t| t.id == tab_id) else {
                return Err(format!("标签页不存在: {tab_id}"));
            };
            let url = found.url.clone();
            guard.active_tab_id = tab_id.to_string();
            url
        };

        if target_url != "echo://newtab" {
            self.ensure_and_navigate_native_tab_if_unspawned(app, tab_id, &target_url)
                .await?;
        }

        #[cfg(mobile)]
        {
            let _ = app
                .echo_proxy()
                .mobile_switch_tab(MobileSwitchTabRequest {
                    tab_id: tab_id.to_string(),
                })
                .await;
        }

        self.sync_layout(app);
        let snap = self.snapshot();
        let _ = app.emit("echo://tabs-updated", &snap);
        Ok(snap)
    }

    pub async fn close_tab<R: Runtime>(
        self: &Arc<Self>,
        app: &AppHandle<R>,
        tab_id: &str,
    ) -> Result<TabsStatePayload, String> {
        let was_spawned = {
            let mut guard = self.inner.lock().unwrap();
            guard.tabs.retain(|t| t.id != tab_id);
            let spawned = guard.spawned_native_webviews.remove(tab_id);
            if guard.tabs.is_empty() {
                let fresh_id = format!("tab-{}", TAB_SEQ.fetch_add(1, Ordering::Relaxed));
                guard.tabs.push(BrowserTabSnapshot {
                    id: fresh_id.clone(),
                    title: "新标签页".to_string(),
                    url: "echo://newtab".to_string(),
                    is_loading: false,
                    can_go_back: false,
                    can_go_forward: false,
                });
                guard.active_tab_id = fresh_id;
            } else if !guard.tabs.iter().any(|t| t.id == guard.active_tab_id)
                && let Some(last) = guard.tabs.last()
            {
                guard.active_tab_id = last.id.clone();
            }
            spawned
        };

        info!("关闭标签页: id={} (native_spawned={})", tab_id, was_spawned);

        if was_spawned {
            #[cfg(desktop)]
            if let Some(wv) = app.get_webview(tab_id) {
                let _ = wv.close();
            }
            #[cfg(mobile)]
            let _ = app
                .echo_proxy()
                .mobile_close_tab(MobileCloseTabRequest {
                    tab_id: tab_id.to_string(),
                })
                .await;
        }

        self.sync_layout(app);
        let snap = self.snapshot();
        let _ = app.emit("echo://tabs-updated", &snap);
        Ok(snap)
    }

    pub async fn navigate_tab<R: Runtime>(
        self: &Arc<Self>,
        app: &AppHandle<R>,
        tab_id: &str,
        raw_input: &str,
    ) -> Result<TabsStatePayload, String> {
        let normalized = normalize_navigation_input(raw_input);
        {
            let mut guard = self.inner.lock().unwrap();
            let Some(tab) = guard.tabs.iter_mut().find(|t| t.id == tab_id) else {
                return Err(format!("标签页不存在: {tab_id}"));
            };
            tab.url = normalized.clone();
            if normalized == "echo://newtab" {
                tab.title = "新标签页".to_string();
                tab.is_loading = false;
            } else {
                tab.is_loading = true;
            }
        }

        info!("标签页导航: id={} -> {}", tab_id, normalized);

        if normalized != "echo://newtab" {
            self.record_history_visit(app, &normalized, &normalized);
            if let Err(err) = self
                .ensure_and_navigate_native_tab(app, tab_id, &normalized)
                .await
            {
                warn!("标签页 {} 导航失败: {}", tab_id, err);
                return Err(err);
            }
        }

        self.sync_layout(app);
        let snap = self.snapshot();
        let _ = app.emit("echo://tabs-updated", &snap);
        Ok(snap)
    }

    pub async fn tab_action<R: Runtime>(
        &self,
        app: &AppHandle<R>,
        tab_id: &str,
        action: &str,
    ) -> Result<(), String> {
        #[cfg(desktop)]
        if let Some(wv) = app.get_webview(tab_id) {
            match action {
                "back" => {
                    wv.eval("window.history.back()").map_err(|e| e.to_string())?;
                }
                "forward" => {
                    wv.eval("window.history.forward()")
                        .map_err(|e| e.to_string())?;
                }
                "reload" => {
                    wv.reload().map_err(|e| e.to_string())?;
                }
                other => return Err(format!("不支持的标签页操作: {other}")),
            }
        }

        #[cfg(mobile)]
        {
            app.echo_proxy()
                .mobile_tab_action(MobileTabActionRequest {
                    tab_id: tab_id.to_string(),
                    action: action.to_string(),
                })
                .await?;
        }
        Ok(())
    }

    pub fn set_viewport_inset<R: Runtime>(
        &self,
        app: &AppHandle<R>,
        top_px: f64,
        bottom_px: f64,
        overlay_open: bool,
    ) {
        {
            let mut guard = self.inner.lock().unwrap();
            guard.top_px = top_px.max(40.0);
            guard.bottom_px = bottom_px.max(0.0);
            guard.overlay_open = overlay_open;
        }
        self.sync_layout(app);
    }

    pub fn update_tab_metadata<R: Runtime>(
        &self,
        app: &AppHandle<R>,
        tab_id: &str,
        new_title: Option<String>,
        new_url: Option<String>,
        is_loading: Option<bool>,
    ) {
        let mut window_title_to_sync: Option<String> = None;
        let mut history_title_update: Option<(String, String)> = None;
        let mut history_page_loaded: Option<(String, String)> = None;
        let snap = {
            let mut guard = self.inner.lock().unwrap();
            let active_id = guard.active_tab_id.clone();
            if let Some(tab) = guard.tabs.iter_mut().find(|t| t.id == tab_id) {
                if let Some(t) = new_title
                    && !t.trim().is_empty()
                {
                    let trimmed = t.trim().to_string();
                    tab.title = trimmed.clone();
                    history_title_update = Some((tab.url.clone(), trimmed));
                }
                if let Some(u) = new_url
                    && !u.trim().is_empty()
                {
                    tab.url = u;
                    tab.can_go_back = tab.url != "echo://newtab";
                }
                if let Some(loading) = is_loading {
                    tab.is_loading = loading;
                    if !loading && tab.url != "echo://newtab" {
                        history_page_loaded = Some((tab.title.clone(), tab.url.clone()));
                    }
                }
                if tab.id == active_id {
                    window_title_to_sync = Some(format!("{} — EchoBrowser", tab.title));
                }
            }
            TabsStatePayload {
                tabs: guard.tabs.clone(),
                active_tab_id: guard.active_tab_id.clone(),
            }
        };

        if let Some((title, url)) = history_page_loaded {
            self.record_history_visit(app, &title, &url);
        } else if let Some((url, title)) = history_title_update {
            self.sync_history_title(app, &url, &title);
        }

        #[cfg(not(desktop))]
        let _ = &window_title_to_sync;

        #[cfg(desktop)]
        if let Some(win_title) = window_title_to_sync
            && let Some(window) = app.get_window("main")
        {
            let _ = window.set_title(&win_title);
        }

        let _ = app.emit("echo://tabs-updated", &snap);
    }

    pub fn sync_mobile_tab_state<R: Runtime>(
        &self,
        app: &AppHandle<R>,
        tab_id: &str,
        title: Option<String>,
        url: Option<String>,
        is_loading: bool,
        can_go_back: bool,
        can_go_forward: bool,
    ) {
        let mut history_loaded: Option<(String, String)> = None;
        let snap = {
            let mut guard = self.inner.lock().unwrap();
            if let Some(tab) = guard.tabs.iter_mut().find(|t| t.id == tab_id) {
                if let Some(t) = title
                    && !t.trim().is_empty()
                {
                    tab.title = t.trim().to_string();
                }
                if let Some(u) = url
                    && !u.trim().is_empty()
                {
                    tab.url = u;
                }
                tab.is_loading = is_loading;
                tab.can_go_back = can_go_back;
                tab.can_go_forward = can_go_forward;
                if !is_loading && tab.url != "echo://newtab" {
                    history_loaded = Some((tab.title.clone(), tab.url.clone()));
                }
            }
            TabsStatePayload {
                tabs: guard.tabs.clone(),
                active_tab_id: guard.active_tab_id.clone(),
            }
        };
        if let Some((h_title, h_url)) = history_loaded {
            self.record_history_visit(app, &h_title, &h_url);
        }
        let _ = app.emit("echo://tabs-updated", &snap);
    }

    async fn ensure_and_navigate_native_tab_if_unspawned<R: Runtime>(
        self: &Arc<Self>,
        app: &AppHandle<R>,
        tab_id: &str,
        url_str: &str,
    ) -> Result<(), String> {
        let already = self
            .inner
            .lock()
            .unwrap()
            .spawned_native_webviews
            .contains(tab_id);
        if !already {
            self.ensure_and_navigate_native_tab(app, tab_id, url_str)
                .await?;
        }
        Ok(())
    }

    async fn ensure_and_navigate_native_tab<R: Runtime>(
        self: &Arc<Self>,
        app: &AppHandle<R>,
        tab_id: &str,
        url_str: &str,
    ) -> Result<(), String> {
        let parsed_url =
            Url::parse(url_str).map_err(|e| format!("无效的目标地址 {url_str}: {e}"))?;

        let already_spawned = {
            let mut guard = self.inner.lock().unwrap();
            let exists = guard.spawned_native_webviews.contains(tab_id);
            if !exists {
                guard.spawned_native_webviews.insert(tab_id.to_string());
            }
            exists
        };

        #[cfg(desktop)]
        {
            if let Err(err) =
                self.spawn_or_navigate_desktop_webview(app, tab_id, parsed_url, already_spawned)
            {
                if !already_spawned {
                    self.inner
                        .lock()
                        .unwrap()
                        .spawned_native_webviews
                        .remove(tab_id);
                }
                return Err(err);
            }
        }

        #[cfg(mobile)]
        {
            let _ = parsed_url;
            let res = if already_spawned {
                app.echo_proxy()
                    .mobile_navigate_tab(MobileNavigateTabRequest {
                        tab_id: tab_id.to_string(),
                        url: url_str.to_string(),
                    })
                    .await
            } else {
                app.echo_proxy()
                    .mobile_open_tab(MobileOpenTabRequest {
                        tab_id: tab_id.to_string(),
                        url: url_str.to_string(),
                        http_port: self.http_proxy_port,
                        socks5_port: self.socks5_proxy_port,
                    })
                    .await
            };
            if let Err(err) = res {
                // Roll back spawned marker if initial mobile open failed so retry works cleanly
                if !already_spawned {
                    self.inner
                        .lock()
                        .unwrap()
                        .spawned_native_webviews
                        .remove(tab_id);
                }
                return Err(err);
            }
        }

        Ok(())
    }

    #[cfg(desktop)]
    fn spawn_or_navigate_desktop_webview<R: Runtime>(
        self: &Arc<Self>,
        app: &AppHandle<R>,
        tab_id: &str,
        parsed_url: Url,
        already_spawned: bool,
    ) -> Result<(), String> {
        if already_spawned && let Some(wv) = app.get_webview(tab_id) {
            wv.navigate(parsed_url).map_err(|e| e.to_string())?;
            return Ok(());
        }

        let window = app
            .get_window("main")
            .ok_or_else(|| "主浏览器窗口尚未就绪".to_string())?;

        let proxy_url = self.platform_proxy_url();
        let ctrl_title = Arc::clone(self);
        let app_title = app.clone();
        let id_title = tab_id.to_string();

        let ctrl_load = Arc::clone(self);
        let app_load = app.clone();
        let id_load = tab_id.to_string();

        let ctrl_nav = Arc::clone(self);
        let app_nav = app.clone();
        let id_nav = tab_id.to_string();

        let ctrl_popup = Arc::clone(self);
        let app_popup = app.clone();

        let ctrl_dl = Arc::clone(self);
        let app_dl = app.clone();

        #[cfg(not(target_os = "macos"))]
        let builder = {
            let mut b = WebviewBuilder::new(tab_id, WebviewUrl::External(parsed_url))
                .proxy_url(proxy_url)
                .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) EchoBrowser/0.1.0 Safari/537.36");
            #[cfg(target_os = "windows")]
            {
                // WebView2 rejects creating a proxied environment in the same user_data_folder as
                // the unproxied `chrome` WebView (`ERROR_INVALID_STATE` / different browser args).
                // Isolate all proxied tab WebViews into `tabs-webview` so they share cookies/session
                // with each other without colliding with `chrome`.
                let tabs_data_dir = app
                    .path()
                    .app_local_data_dir()
                    .unwrap_or_else(|_| std::env::temp_dir().join("EchoBrowser"))
                    .join("tabs-webview");
                let _ = std::fs::create_dir_all(&tabs_data_dir);
                b = b.data_directory(tabs_data_dir);
            }
            b.initialization_script(
                r#"
                (function() {
                  if (window.__echoShortcutHooked) return;
                  window.__echoShortcutHooked = true;
                  window.addEventListener('keydown', function(e) {
                    if (e.ctrlKey && !e.altKey && !e.metaKey) {
                      var k = (e.key || '').toLowerCase();
                      var act = null;
                      if (k === 't') act = 'new-tab';
                      else if (k === 'w') act = 'close-tab';
                      else if (k === 'h') act = 'open-history';
                      else if (k === 'j') act = 'open-downloads';
                      else if (k === 'r') act = 'reload-tab';
                      if (act) {
                        e.preventDefault();
                        e.stopPropagation();
                        window.location.href = 'https://echo-shortcut.invalid/' + act;
                      }
                    }
                  }, true);
                })();
                "#,
            )
        };

        #[cfg(target_os = "macos")]
        let builder = WebviewBuilder::new(tab_id, WebviewUrl::External(parsed_url))
            .proxy_url(proxy_url)
            .user_agent("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 (KHTML, like Gecko) EchoBrowser/0.1.0 Safari/605.1.15");

        let builder = builder
            .on_navigation(move |nav_url| {
                let s = nav_url.as_str().to_string();
                if let Some(action) = s.strip_prefix("https://echo-shortcut.invalid/") {
                    let action = action.to_string();
                    let ctrl = Arc::clone(&ctrl_nav);
                    let handle = app_nav.clone();
                    let tab_id_owned = id_nav.clone();
                    tauri::async_runtime::spawn(async move {
                        match action.as_str() {
                            "new-tab" => {
                                let _ = ctrl.create_tab(&handle, None).await;
                            }
                            "close-tab" => {
                                let _ = ctrl.close_tab(&handle, &tab_id_owned).await;
                            }
                            "reload-tab" => {
                                let _ = ctrl.tab_action(&handle, &tab_id_owned, "reload").await;
                            }
                            "open-history" => {
                                let _ = handle.emit("echo://shortcut", "open-history");
                            }
                            "open-downloads" => {
                                let _ = handle.emit("echo://shortcut", "open-downloads");
                            }
                            _ => {}
                        }
                    });
                    return false;
                }
                true
            })
            .on_document_title_changed(move |_wv, title| {
                ctrl_title.update_tab_metadata(&app_title, &id_title, Some(title), None, None);
            })
            .on_page_load(move |wv, payload| {
                let loading = matches!(payload.event(), PageLoadEvent::Started);
                let top_url = wv
                    .url()
                    .map(|u| u.to_string())
                    .unwrap_or_else(|_| payload.url().as_str().to_string());
                ctrl_load.update_tab_metadata(
                    &app_load,
                    &id_load,
                    None,
                    Some(top_url),
                    Some(loading),
                );
            })
            .on_new_window(move |popup_url, _features| {
                let target = popup_url.as_str().to_string();
                let ctrl = Arc::clone(&ctrl_popup);
                let handle = app_popup.clone();
                tauri::async_runtime::spawn(async move {
                    let _ = ctrl.create_tab(&handle, Some(target)).await;
                });
                NewWindowResponse::Deny
            })
            .on_download(move |_wv, event| {
                match event {
                    DownloadEvent::Requested { url, destination } => {
                        let dl_dir = app_dl
                            .path()
                            .download_dir()
                            .unwrap_or_else(|_| std::env::temp_dir());
                        let raw_name = destination
                            .file_name()
                            .and_then(|n| n.to_str())
                            .filter(|s| !s.is_empty())
                            .map(ToString::to_string)
                            .or_else(|| {
                                url.path_segments()
                                    .and_then(|mut segs| segs.next_back())
                                    .filter(|s| !s.is_empty())
                                    .map(ToString::to_string)
                            })
                            .unwrap_or_else(|| "campus_download.bin".to_string());
                        let dest_path = unique_download_path(&dl_dir, &raw_name);
                        *destination = dest_path.clone();
                        ctrl_dl.record_download_started(&app_dl, url.as_str(), &raw_name, &dest_path);
                    }
                    DownloadEvent::Finished { url, path, success } => {
                        ctrl_dl.record_download_finished(&app_dl, url.as_str(), path.as_ref(), success);
                    }
                    _ => {}
                }
                true
            });

        let (pos, size) = self.compute_content_bounds(&window);
        window
            .add_child(builder, pos, size)
            .map_err(|e| format!("创建标签页 WebView 失败: {e}"))?;
        Ok(())
    }

    pub fn sync_layout<R: Runtime>(&self, app: &AppHandle<R>) {
        let (active_id, active_url, spawned_ids, top_px, bottom_px, overlay_open) = {
            let guard = self.inner.lock().unwrap();
            let active_url = guard
                .tabs
                .iter()
                .find(|t| t.id == guard.active_tab_id)
                .map(|t| t.url.clone())
                .unwrap_or_else(|| "echo://newtab".to_string());
            (
                guard.active_tab_id.clone(),
                active_url,
                guard
                    .spawned_native_webviews
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>(),
                guard.top_px,
                guard.bottom_px,
                guard.overlay_open,
            )
        };

        let should_hide_all_native = active_url == "echo://newtab";
        #[cfg(mobile)]
        let mobile_overlay_open = overlay_open || should_hide_all_native;

        #[cfg(desktop)]
        if let Some(window) = app.get_window("main") {
            let scale = window.scale_factor().unwrap_or(1.0);
            let phys = window
                .inner_size()
                .unwrap_or(tauri::PhysicalSize::new(1280, 840));
            let logical = phys.to_logical::<f64>(scale);

            let content_h = (logical.height - top_px - bottom_px).max(0.0);
            for id in spawned_ids {
                if let Some(wv) = app.get_webview(&id) {
                    if !should_hide_all_native && id == active_id && content_h > 10.0 {
                        let _ = wv.set_bounds(Rect {
                            position: Position::Logical(LogicalPosition::new(0.0, top_px)),
                            size: Size::Logical(LogicalSize::new(logical.width, content_h)),
                        });
                        let _ = wv.show();
                    } else {
                        let _ = wv.hide();
                    }
                }
            }

            // Resize Chrome UI webview:
            // - When an overlay/modal is open or on echo://newtab, expand to full window & bring above tab webviews
            //   so transparent modal backdrops float directly over the live webpage without hiding it.
            // - Otherwise, restrict Chrome UI to the top bar (0..top_px) so the webpage receives all input.
            if let Some(chrome_wv) = app.get_webview("chrome") {
                let chrome_h = if overlay_open || should_hide_all_native {
                    logical.height
                } else {
                    top_px.max(1.0)
                };
                let _ = chrome_wv.set_bounds(Rect {
                    position: Position::Logical(LogicalPosition::new(0.0, 0.0)),
                    size: Size::Logical(LogicalSize::new(logical.width, chrome_h)),
                });

                if overlay_open || should_hide_all_native {
                    #[cfg(target_os = "macos")]
                    {
                        let _ = chrome_wv.reparent(&window);
                    }
                    #[cfg(target_os = "windows")]
                    {
                        let _ = chrome_wv.with_webview(|wv| {
                            use windows::Win32::Foundation::HWND;
                            use windows::Win32::UI::WindowsAndMessaging::{
                                HWND_TOP, SWP_ASYNCWINDOWPOS, SWP_NOACTIVATE, SWP_NOMOVE,
                                SWP_NOSIZE, SetWindowPos,
                            };
                            let mut hwnd = HWND::default();
                            unsafe {
                                if wv.controller().ParentWindow(&mut hwnd).is_ok()
                                    && !hwnd.0.is_null()
                                {
                                    let _ = SetWindowPos(
                                        hwnd,
                                        Some(HWND_TOP),
                                        0,
                                        0,
                                        0,
                                        0,
                                        SWP_ASYNCWINDOWPOS
                                            | SWP_NOACTIVATE
                                            | SWP_NOMOVE
                                            | SWP_NOSIZE,
                                    );
                                }
                            }
                        });
                    }
                }
            }
        }

        #[cfg(mobile)]
        {
            let _ = spawned_ids;
            let _ = active_id;
            let handle = app.clone();
            tauri::async_runtime::spawn(async move {
                let _ = handle
                    .echo_proxy()
                    .mobile_set_viewport(MobileViewportRequest {
                        top_px,
                        bottom_px,
                        overlay_open: mobile_overlay_open,
                    })
                    .await;
            });
        }
    }

    #[cfg(desktop)]
    fn compute_content_bounds<R: Runtime>(
        &self,
        window: &tauri::Window<R>,
    ) -> (LogicalPosition<f64>, LogicalSize<f64>) {
        let (top_px, bottom_px) = {
            let guard = self.inner.lock().unwrap();
            (guard.top_px, guard.bottom_px)
        };
        let scale = window.scale_factor().unwrap_or(1.0);
        let phys = window
            .inner_size()
            .unwrap_or(tauri::PhysicalSize::new(1280, 840));
        let logical = phys.to_logical::<f64>(scale);
        let content_h = (logical.height - top_px - bottom_px).max(100.0);
        (
            LogicalPosition::new(0.0, top_px),
            LogicalSize::new(logical.width.max(200.0), content_h),
        )
    }

    #[cfg(desktop)]
    fn sync_dock_download_progress<R: Runtime>(&self, app: &AppHandle<R>, list: &[DownloadRecord]) {
        let has_active = list.iter().any(|d| d.status == "downloading");
        if let Some(window) = app.get_window("main") {
            let state = if has_active {
                ProgressBarState {
                    status: Some(ProgressBarStatus::Indeterminate),
                    progress: None,
                }
            } else {
                ProgressBarState {
                    status: Some(ProgressBarStatus::None),
                    progress: None,
                }
            };
            let _ = window.set_progress_bar(state);
        }
    }

    #[cfg(desktop)]
    fn record_download_started<R: Runtime>(
        self: &Arc<Self>,
        app: &AppHandle<R>,
        url: &str,
        file_name: &str,
        dest: &std::path::Path,
    ) {
        info!("开始下载文件: {} -> {}", file_name, dest.display());
        let id = format!("dl-{}", DOWNLOAD_SEQ.fetch_add(1, Ordering::Relaxed));
        let list = {
            let mut guard = self.inner.lock().unwrap();
            guard.downloads.insert(
                0,
                DownloadRecord {
                    id: id.clone(),
                    url: url.to_string(),
                    file_name: file_name.to_string(),
                    save_path: dest.display().to_string(),
                    status: "downloading".to_string(),
                    started_at_ms: now_ms(),
                    downloaded_bytes: 0,
                    progress: None,
                },
            );
            guard.downloads.clone()
        };
        self.sync_dock_download_progress(app, &list);
        let _ = app.emit("echo://downloads-updated", &list);

        let ctrl = Arc::clone(self);
        let app_handle = app.clone();
        let watch_path = dest.to_path_buf();
        let watch_download_pkg = PathBuf::from(format!("{}.download", dest.display()));
        tauri::async_runtime::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                let file_len = std::fs::metadata(&watch_path)
                    .or_else(|_| std::fs::metadata(&watch_download_pkg))
                    .map(|m| m.len())
                    .unwrap_or(0);
                let mut should_stop = false;
                let mut changed = false;
                let snap = {
                    let mut guard = ctrl.inner.lock().unwrap();
                    if let Some(rec) = guard.downloads.iter_mut().find(|d| d.id == id) {
                        if rec.status != "downloading" {
                            should_stop = true;
                        } else if file_len > rec.downloaded_bytes {
                            rec.downloaded_bytes = file_len;
                            changed = true;
                        }
                    } else {
                        should_stop = true;
                    }
                    if changed {
                        Some(guard.downloads.clone())
                    } else {
                        None
                    }
                };
                if let Some(list) = snap {
                    let _ = app_handle.emit("echo://downloads-updated", &list);
                }
                if should_stop {
                    break;
                }
            }
        });
    }

    #[cfg(desktop)]
    fn record_download_finished<R: Runtime>(
        &self,
        app: &AppHandle<R>,
        url: &str,
        final_path: Option<&PathBuf>,
        success: bool,
    ) {
        if success {
            info!("文件下载完成: {}", url);
        } else {
            warn!("文件下载失败: {}", url);
        }
        let list = {
            let mut guard = self.inner.lock().unwrap();
            if let Some(rec) = guard
                .downloads
                .iter_mut()
                .find(|d| d.url == url && d.status == "downloading")
            {
                rec.status = if success {
                    "completed".to_string()
                } else {
                    "failed".to_string()
                };
                if success {
                    rec.progress = Some(100);
                }
                if let Some(p) = final_path {
                    rec.save_path = p.display().to_string();
                    if let Ok(meta) = std::fs::metadata(p) {
                        rec.downloaded_bytes = meta.len();
                    }
                }
            }
            guard.downloads.clone()
        };
        self.sync_dock_download_progress(app, &list);
        let _ = app.emit("echo://downloads-updated", &list);
    }
}

#[cfg(desktop)]
fn unique_download_path(dir: &std::path::Path, file_name: &str) -> PathBuf {
    let _ = std::fs::create_dir_all(dir);
    let candidate = dir.join(file_name);
    if !candidate.exists() {
        return candidate;
    }
    let stem = candidate
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("download");
    let ext = candidate.extension().and_then(|e| e.to_str());
    for i in 1..1000 {
        let numbered = match ext {
            Some(e) => format!("{stem} ({i}).{e}"),
            None => format!("{stem} ({i})"),
        };
        let p = dir.join(numbered);
        if !p.exists() {
            return p;
        }
    }
    dir.join(format!("{stem}-{}", now_ms()))
}

#[cfg(desktop)]
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}
