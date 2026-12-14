use serde::de::DeserializeOwned;
use tauri::{
    AppHandle, Runtime,
    plugin::{PluginApi, PluginHandle},
};

use crate::models::*;

#[cfg(target_os = "ios")]
tauri::ios_plugin_binding!(init_plugin_echo_proxy);

pub fn init<R: Runtime, C: DeserializeOwned>(
    _app: &AppHandle<R>,
    api: PluginApi<R, C>,
) -> Result<EchoProxy<R>, Box<dyn std::error::Error>> {
    #[cfg(target_os = "android")]
    let handle =
        api.register_android_plugin("cn.edu.sit.echobrowser.proxy", "EchoProxyPlugin")?;
    #[cfg(target_os = "ios")]
    let handle = api.register_ios_plugin(init_plugin_echo_proxy)?;
    Ok(EchoProxy(handle))
}

/// Mobile handle delegating to Swift (`WKWebsiteDataStore.proxyConfigurations` on iOS 17+ using pure WebKit/Network.framework)
/// and Kotlin (`androidx.webkit.ProxyController` + native `WebView` tabs on Android).
pub struct EchoProxy<R: Runtime>(PluginHandle<R>);

impl<R: Runtime> EchoProxy<R> {
    pub fn configure_webview_proxy(
        &self,
        req: ProxyConfigRequest,
    ) -> Result<ProxyConfigResponse, String> {
        self.0
            .run_mobile_plugin("configureWebviewProxy", req)
            .map_err(|e| e.to_string())
    }

    pub fn mobile_open_tab(
        &self,
        req: MobileOpenTabRequest,
    ) -> Result<MobileTabStateResponse, String> {
        self.0
            .run_mobile_plugin("mobileOpenTab", req)
            .map_err(|e| e.to_string())
    }

    pub fn mobile_switch_tab(
        &self,
        req: MobileSwitchTabRequest,
    ) -> Result<MobileTabStateResponse, String> {
        self.0
            .run_mobile_plugin("mobileSwitchTab", req)
            .map_err(|e| e.to_string())
    }

    pub fn mobile_close_tab(&self, req: MobileCloseTabRequest) -> Result<(), String> {
        self.0
            .run_mobile_plugin::<serde_json::Value>("mobileCloseTab", req)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    pub fn mobile_navigate_tab(
        &self,
        req: MobileNavigateTabRequest,
    ) -> Result<MobileTabStateResponse, String> {
        self.0
            .run_mobile_plugin("mobileNavigateTab", req)
            .map_err(|e| e.to_string())
    }

    pub fn mobile_tab_action(&self, req: MobileTabActionRequest) -> Result<(), String> {
        self.0
            .run_mobile_plugin::<serde_json::Value>("mobileTabAction", req)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    pub fn mobile_set_viewport(&self, req: MobileViewportRequest) -> Result<(), String> {
        self.0
            .run_mobile_plugin::<serde_json::Value>("mobileSetViewport", req)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}
