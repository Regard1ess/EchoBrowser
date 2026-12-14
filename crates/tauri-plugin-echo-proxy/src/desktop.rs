use serde::de::DeserializeOwned;
use tauri::{AppHandle, Runtime, plugin::PluginApi};

use crate::models::*;

pub fn init<R: Runtime, C: DeserializeOwned>(
    app: &AppHandle<R>,
    _api: PluginApi<R, C>,
) -> Result<EchoProxy<R>, Box<dyn std::error::Error>> {
    Ok(EchoProxy(app.clone()))
}

/// Desktop handle (`macOS` uses `WKWebsiteDataStore.proxyConfigurations` via `WebviewBuilder::proxy_url(socks5://...)`;
/// `Windows` uses Edge WebView2 `--proxy-server=http://...` via `WebviewBuilder::proxy_url(http://...)`).
pub struct EchoProxy<R: Runtime>(AppHandle<R>);

impl<R: Runtime> EchoProxy<R> {
    pub async fn configure_webview_proxy(
        &self,
        _req: ProxyConfigRequest,
    ) -> Result<ProxyConfigResponse, String> {
        let mechanism = if cfg!(target_os = "macos") {
            "WKWebsiteDataStore.proxyConfigurations (Network.framework SOCKS5)"
        } else if cfg!(target_os = "windows") {
            "WebView2 CoreWebView2Environment (--proxy-server HTTP/CONNECT)"
        } else {
            "Desktop WebViewBuilder::proxy_url"
        };
        let _ = &self.0;
        Ok(ProxyConfigResponse {
            applied: true,
            mechanism: mechanism.to_string(),
        })
    }

    pub fn mobile_open_tab(
        &self,
        req: MobileOpenTabRequest,
    ) -> Result<MobileTabStateResponse, String> {
        Ok(MobileTabStateResponse {
            tab_id: req.tab_id,
            title: None,
            url: Some(req.url),
            can_go_back: false,
            can_go_forward: false,
        })
    }

    pub fn mobile_switch_tab(
        &self,
        req: MobileSwitchTabRequest,
    ) -> Result<MobileTabStateResponse, String> {
        Ok(MobileTabStateResponse {
            tab_id: req.tab_id,
            ..Default::default()
        })
    }

    pub fn mobile_close_tab(&self, _req: MobileCloseTabRequest) -> Result<(), String> {
        Ok(())
    }

    pub fn mobile_navigate_tab(
        &self,
        req: MobileNavigateTabRequest,
    ) -> Result<MobileTabStateResponse, String> {
        Ok(MobileTabStateResponse {
            tab_id: req.tab_id,
            url: Some(req.url),
            ..Default::default()
        })
    }

    pub fn mobile_tab_action(&self, _req: MobileTabActionRequest) -> Result<(), String> {
        Ok(())
    }

    pub fn mobile_set_viewport(&self, _req: MobileViewportRequest) -> Result<(), String> {
        Ok(())
    }
}
