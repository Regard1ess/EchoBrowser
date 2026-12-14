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

/// Mobile handle delegating asynchronously to Swift (`WKWebsiteDataStore.proxyConfigurations`
/// on iOS 17+ using pure WebKit/Network.framework) and Kotlin (`androidx.webkit.ProxyController`
/// + native `WebView` tabs on Android).
///
/// Always uses `run_mobile_plugin_async` (`tokio::sync::oneshot`) rather than synchronous
/// `run_mobile_plugin` (`std::sync::mpsc::Receiver::recv`) so main-thread / UI dispatches
/// on iOS and Android can never deadlock.
pub struct EchoProxy<R: Runtime>(PluginHandle<R>);

impl<R: Runtime> EchoProxy<R> {
    pub async fn configure_webview_proxy(
        &self,
        req: ProxyConfigRequest,
    ) -> Result<ProxyConfigResponse, String> {
        self.0
            .run_mobile_plugin_async("configureWebviewProxy", req)
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn mobile_open_tab(
        &self,
        req: MobileOpenTabRequest,
    ) -> Result<MobileTabStateResponse, String> {
        self.0
            .run_mobile_plugin_async("mobileOpenTab", req)
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn mobile_switch_tab(
        &self,
        req: MobileSwitchTabRequest,
    ) -> Result<MobileTabStateResponse, String> {
        self.0
            .run_mobile_plugin_async("mobileSwitchTab", req)
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn mobile_close_tab(&self, req: MobileCloseTabRequest) -> Result<(), String> {
        self.0
            .run_mobile_plugin_async::<serde_json::Value>("mobileCloseTab", req)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    pub async fn mobile_navigate_tab(
        &self,
        req: MobileNavigateTabRequest,
    ) -> Result<MobileTabStateResponse, String> {
        self.0
            .run_mobile_plugin_async("mobileNavigateTab", req)
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn mobile_tab_action(&self, req: MobileTabActionRequest) -> Result<(), String> {
        self.0
            .run_mobile_plugin_async::<serde_json::Value>("mobileTabAction", req)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    pub async fn mobile_set_viewport(&self, req: MobileViewportRequest) -> Result<(), String> {
        self.0
            .run_mobile_plugin_async::<serde_json::Value>("mobileSetViewport", req)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}
