import Foundation
import Network
import SwiftRs
import Tauri
import UIKit
import WebKit

private struct ProxyConfigArgs: Decodable {
  let httpHost: String
  let httpPort: UInt16
  let socks5Host: String
  let socks5Port: UInt16
}

private struct ProxyConfigResult: Encodable {
  let applied: Bool
  let mechanism: String
}

private struct MobileOpenTabArgs: Decodable {
  let tabId: String
  let url: String
  let httpPort: UInt16
  let socks5Port: UInt16
}

private struct MobileSwitchTabArgs: Decodable {
  let tabId: String
}

private struct MobileCloseTabArgs: Decodable {
  let tabId: String
}

private struct MobileNavigateTabArgs: Decodable {
  let tabId: String
  let url: String
}

private struct MobileTabActionArgs: Decodable {
  let tabId: String
  let action: String
}

private struct MobileViewportArgs: Decodable {
  let topPx: Double
  let bottomPx: Double
  let overlayOpen: Bool
}

private struct MobileTabStateResult: Encodable {
  let tabId: String
  let title: String?
  let url: String?
  let canGoBack: Bool
  let canGoForward: Bool
}

private final class EchoIosTabEntry: NSObject, WKNavigationDelegate, WKUIDelegate {
  let tabId: String
  let webView: WKWebView
  weak var owner: EchoProxyPlugin?
  private var observations: [NSKeyValueObservation] = []

  init(tabId: String, configuration: WKWebViewConfiguration, owner: EchoProxyPlugin) {
    self.tabId = tabId
    self.webView = WKWebView(frame: .zero, configuration: configuration)
    self.owner = owner
    super.init()

    self.webView.navigationDelegate = self
    self.webView.uiDelegate = self
    self.webView.allowsBackForwardNavigationGestures = true
    self.webView.autoresizingMask = [.flexibleWidth, .flexibleHeight]
    self.webView.customUserAgent =
      "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) EchoBrowser/0.1.0 Mobile/15E148 Safari/604.1"

    observations.append(
      webView.observe(\.title, options: [.new]) { [weak self] _, _ in
        self?.notifyStateChanged()
      }
    )
    observations.append(
      webView.observe(\.url, options: [.new]) { [weak self] _, _ in
        self?.notifyStateChanged()
      }
    )
    observations.append(
      webView.observe(\.isLoading, options: [.new]) { [weak self] _, _ in
        self?.notifyStateChanged()
      }
    )
  }

  deinit {
    observations.removeAll()
  }

  func snapshot() -> MobileTabStateResult {
    return MobileTabStateResult(
      tabId: tabId,
      title: webView.title,
      url: webView.url?.absoluteString,
      canGoBack: webView.canGoBack,
      canGoForward: webView.canGoForward
    )
  }

  private func notifyStateChanged() {
    owner?.emitTabStateToChrome(
      tabId: tabId,
      title: webView.title,
      url: webView.url?.absoluteString,
      isLoading: webView.isLoading,
      canGoBack: webView.canGoBack,
      canGoForward: webView.canGoForward
    )
  }

  func webView(_ webView: WKWebView, didStartProvisionalNavigation navigation: WKNavigation!) {
    notifyStateChanged()
  }

  func webView(_ webView: WKWebView, didCommit navigation: WKNavigation!) {
    notifyStateChanged()
  }

  func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
    notifyStateChanged()
  }

  func webView(
    _ webView: WKWebView,
    didFail navigation: WKNavigation!,
    withError error: Error
  ) {
    let nsErr = error as NSError
    if nsErr.code != NSURLErrorCancelled {
      owner?.emitNativeLogToChrome(
        level: "WARN",
        target: "ios::wkwebview",
        message: "标签页 \(tabId) 加载中断 (\(nsErr.domain) \(nsErr.code)): \(nsErr.localizedDescription)"
      )
    }
    notifyStateChanged()
  }

  func webView(
    _ webView: WKWebView,
    didFailProvisionalNavigation navigation: WKNavigation!,
    withError error: Error
  ) {
    let nsErr = error as NSError
    if nsErr.code != NSURLErrorCancelled {
      owner?.emitNativeLogToChrome(
        level: "WARN",
        target: "ios::wkwebview",
        message: "标签页 \(tabId) 连接失败 (\(nsErr.domain) \(nsErr.code)): \(nsErr.localizedDescription)"
      )
    }
    notifyStateChanged()
  }

  func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
    owner?.emitNativeLogToChrome(
      level: "WARN",
      target: "ios::wkwebview",
      message: "标签页 \(tabId) WebContent 进程被系统回收，正在自动恢复页面"
    )
    webView.reload()
  }

  func webView(
    _ webView: WKWebView,
    createWebViewWith configuration: WKWebViewConfiguration,
    for navigationAction: WKNavigationAction,
    windowFeatures: WKWindowFeatures
  ) -> WKWebView? {
    if navigationAction.targetFrame == nil, let popupUrl = navigationAction.request.url?.absoluteString {
      owner?.requestOpenTabFromChrome(url: popupUrl)
    }
    return nil
  }
}

@objc(EchoProxyPlugin)
public final class EchoProxyPlugin: Plugin {
  private static let tabDataStoreIdentifier = UUID(
    uuidString: "5C48A309-8E3B-4F6C-9D8F-EC40517EB201"
  )!

  private weak var chromeWebView: WKWebView?
  private var tabContainerView: UIView?
  private var tabs: [String: EchoIosTabEntry] = [:]
  private var activeTabId: String?
  private var socks5Host: String = "127.0.0.1"
  private var socks5Port: UInt16 = 0
  private var topPx: CGFloat = 104.0
  private var bottomPx: CGFloat = 0.0
  private var overlayOpen: Bool = true
  private var proxyConfigured: Bool = false

  private func runOnMain(_ block: @escaping () -> Void) {
    if Thread.isMainThread {
      block()
    } else {
      DispatchQueue.main.async(execute: block)
    }
  }

  @objc public override func load(webview: WKWebView) {
    self.chromeWebView = webview
    runOnMain { [weak self] in
      guard let self = self else { return }
      self.chromeWebView?.scrollView.contentInsetAdjustmentBehavior = .never
      self.ensureContainerAttached()
      self.layoutTabContainer()
      self.emitNativeLogToChrome(
        level: "INFO",
        target: "ios::plugin",
        message: "iOS EchoProxyPlugin 已挂载主界面 WKWebView"
      )
    }
  }

  private func resolveChromeWebView() -> WKWebView? {
    if let wv = chromeWebView {
      return wv
    }
    if let root = manager.viewController?.view {
      for sub in root.subviews {
        if let wv = sub as? WKWebView {
          self.chromeWebView = wv
          return wv
        }
      }
    }
    return nil
  }

  private func makeTabWebsiteDataStore() -> WKWebsiteDataStore {
    if #available(iOS 17.0, *) {
      let store = WKWebsiteDataStore(forIdentifier: Self.tabDataStoreIdentifier)
      if socks5Port > 0, let nwPort = NWEndpoint.Port(rawValue: socks5Port) {
        let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(socks5Host), port: nwPort)
        var proxyConfig = ProxyConfiguration(socksv5Proxy: endpoint)
        proxyConfig.excludedDomains = ["localhost", "127.0.0.1"]
        store.proxyConfigurations = [proxyConfig]
      }
      return store
    }
    return WKWebsiteDataStore.nonPersistent()
  }

  @discardableResult
  private func applySocks5Proxy(host: String, port: UInt16) -> Bool {
    guard port > 0 else {
      return false
    }
    self.socks5Host = host
    self.socks5Port = port

    if #available(iOS 17.0, *) {
      guard let nwPort = NWEndpoint.Port(rawValue: port) else {
        return false
      }
      let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(host), port: nwPort)
      var proxyConfig = ProxyConfiguration(socksv5Proxy: endpoint)
      proxyConfig.excludedDomains = ["localhost", "127.0.0.1"]

      // Strictly isolate proxyConfigurations to the dedicated tab WKWebsiteDataStore;
      // leave WKWebsiteDataStore.default() untouched so Tauri's Chrome UI WKWebView
      // (tauri://localhost and ipc://localhost) is never affected.
      let tabStore = WKWebsiteDataStore(forIdentifier: Self.tabDataStoreIdentifier)
      tabStore.proxyConfigurations = [proxyConfig]

      for (_, entry) in tabs {
        entry.webView.configuration.websiteDataStore.proxyConfigurations = [proxyConfig]
      }
      self.proxyConfigured = true
      emitNativeLogToChrome(
        level: "INFO",
        target: "ios::proxy",
        message: "已配置 iOS 17+ WKWebsiteDataStore SOCKS5 代理 (\(host):\(port))"
      )
      return true
    } else {
      emitNativeLogToChrome(
        level: "ERROR",
        target: "ios::proxy",
        message: "当前 iOS 系统版本低于 17.0，不支持 WKWebsiteDataStore.proxyConfigurations"
      )
      return false
    }
  }

  private func ensureContainerAttached() {
    guard let hostView = resolveChromeWebView()?.superview ?? manager.viewController?.view else {
      return
    }
    if let existing = tabContainerView, existing.superview === hostView {
      return
    }
    tabContainerView?.removeFromSuperview()
    let container = UIView(frame: .zero)
    container.backgroundColor = .systemBackground
    container.clipsToBounds = true
    container.isHidden = true
    hostView.addSubview(container)
    self.tabContainerView = container
  }

  private func layoutTabContainer() {
    ensureContainerAttached()
    guard let container = tabContainerView, let hostView = container.superview else {
      return
    }
    let bounds = hostView.bounds
    let topOffset = max(topPx, hostView.safeAreaInsets.top + 44.0)
    let bottomOffset = max(bottomPx, 0.0)
    let height = max(0.0, bounds.height - topOffset - bottomOffset)
    container.frame = CGRect(x: 0.0, y: topOffset, width: bounds.width, height: height)

    let shouldHide = overlayOpen || activeTabId == nil || tabs[activeTabId ?? ""] == nil || height < 10.0
    container.isHidden = shouldHide

    for (id, entry) in tabs {
      let isVisibleTab = !shouldHide && (id == activeTabId)
      entry.webView.isHidden = !isVisibleTab
      if isVisibleTab {
        entry.webView.frame = container.bounds
        container.bringSubviewToFront(entry.webView)
      }
    }
  }

  @objc public func configureWebviewProxy(_ invoke: Invoke) {
    do {
      let args = try invoke.parseArgs(ProxyConfigArgs.self)
      runOnMain {
        let ok = self.applySocks5Proxy(host: args.socks5Host, port: args.socks5Port)
        let mechanism: String
        if #available(iOS 17.0, *) {
          mechanism = "iOS 17+ WKWebsiteDataStore.proxyConfigurations (Network.ProxyConfiguration SOCKS5)"
        } else {
          mechanism = "iOS <17 (WKWebsiteDataStore.proxyConfigurations unavailable)"
        }
        invoke.resolve(
          ProxyConfigResult(
            applied: ok,
            mechanism: mechanism
          )
        )
      }
    } catch {
      invoke.reject("Invalid proxy configuration arguments: \(error)")
    }
  }

  @objc public func mobileOpenTab(_ invoke: Invoke) {
    do {
      let args = try invoke.parseArgs(MobileOpenTabArgs.self)
      runOnMain {
        if args.socks5Port > 0 && !self.proxyConfigured {
          self.applySocks5Proxy(host: "127.0.0.1", port: args.socks5Port)
        }
        self.ensureContainerAttached()

        let entry: EchoIosTabEntry
        if let existing = self.tabs[args.tabId] {
          entry = existing
        } else {
          let config = WKWebViewConfiguration()
          config.websiteDataStore = self.makeTabWebsiteDataStore()
          config.allowsInlineMediaPlayback = true
          config.preferences.javaScriptCanOpenWindowsAutomatically = true

          let created = EchoIosTabEntry(tabId: args.tabId, configuration: config, owner: self)
          self.tabs[args.tabId] = created
          self.tabContainerView?.addSubview(created.webView)
          entry = created
        }

        self.activeTabId = args.tabId
        if let targetUrl = URL(string: args.url) {
          entry.webView.load(URLRequest(url: targetUrl))
        }
        self.layoutTabContainer()
        invoke.resolve(entry.snapshot())
      }
    } catch {
      invoke.reject("Failed to open iOS tab: \(error)")
    }
  }

  @objc public func mobileSwitchTab(_ invoke: Invoke) {
    do {
      let args = try invoke.parseArgs(MobileSwitchTabArgs.self)
      runOnMain {
        self.activeTabId = args.tabId
        self.layoutTabContainer()
        if let entry = self.tabs[args.tabId] {
          invoke.resolve(entry.snapshot())
        } else {
          invoke.resolve(
            MobileTabStateResult(
              tabId: args.tabId,
              title: nil,
              url: nil,
              canGoBack: false,
              canGoForward: false
            )
          )
        }
      }
    } catch {
      invoke.reject("Failed to switch iOS tab: \(error)")
    }
  }

  @objc public func mobileCloseTab(_ invoke: Invoke) {
    do {
      let args = try invoke.parseArgs(MobileCloseTabArgs.self)
      runOnMain {
        if let removed = self.tabs.removeValue(forKey: args.tabId) {
          removed.webView.stopLoading()
          removed.webView.navigationDelegate = nil
          removed.webView.uiDelegate = nil
          removed.webView.removeFromSuperview()
        }
        if self.activeTabId == args.tabId {
          self.activeTabId = self.tabs.keys.first
        }
        self.layoutTabContainer()
        invoke.resolve()
      }
    } catch {
      invoke.reject("Failed to close iOS tab: \(error)")
    }
  }

  @objc public func mobileNavigateTab(_ invoke: Invoke) {
    do {
      let args = try invoke.parseArgs(MobileNavigateTabArgs.self)
      runOnMain {
        guard let entry = self.tabs[args.tabId] else {
          invoke.reject("Tab not found: \(args.tabId)")
          return
        }
        if let targetUrl = URL(string: args.url) {
          entry.webView.load(URLRequest(url: targetUrl))
        }
        self.activeTabId = args.tabId
        self.layoutTabContainer()
        invoke.resolve(entry.snapshot())
      }
    } catch {
      invoke.reject("Failed to navigate iOS tab: \(error)")
    }
  }

  @objc public func mobileTabAction(_ invoke: Invoke) {
    do {
      let args = try invoke.parseArgs(MobileTabActionArgs.self)
      runOnMain {
        if let entry = self.tabs[args.tabId] {
          switch args.action {
          case "back":
            if entry.webView.canGoBack {
              entry.webView.goBack()
            }
          case "forward":
            if entry.webView.canGoForward {
              entry.webView.goForward()
            }
          case "reload":
            entry.webView.reload()
          default:
            break
          }
        }
        invoke.resolve()
      }
    } catch {
      invoke.reject("Failed to perform iOS tab action: \(error)")
    }
  }

  @objc public func mobileSetViewport(_ invoke: Invoke) {
    do {
      let args = try invoke.parseArgs(MobileViewportArgs.self)
      runOnMain {
        self.topPx = CGFloat(max(40.0, args.topPx))
        self.bottomPx = CGFloat(max(0.0, args.bottomPx))
        self.overlayOpen = args.overlayOpen
        self.layoutTabContainer()
        invoke.resolve()
      }
    } catch {
      invoke.reject("Failed to update iOS viewport: \(error)")
    }
  }

  fileprivate func emitTabStateToChrome(
    tabId: String,
    title: String?,
    url: String?,
    isLoading: Bool,
    canGoBack: Bool,
    canGoForward: Bool
  ) {
    let payload: [String: Any] = [
      "tabId": tabId,
      "title": title ?? NSNull(),
      "url": url ?? NSNull(),
      "isLoading": isLoading,
      "canGoBack": canGoBack,
      "canGoForward": canGoForward,
    ]
    guard
      let jsonData = try? JSONSerialization.data(withJSONObject: payload, options: []),
      let jsonStr = String(data: jsonData, encoding: .utf8)
    else {
      return
    }
    let script =
      "window.__TAURI_INTERNALS__ && window.__TAURI_INTERNALS__.invoke('echo_mobile_sync_tab', \(jsonStr)).catch(function(){});"
    runOnMain { [weak self] in
      self?.resolveChromeWebView()?.evaluateJavaScript(script, completionHandler: nil)
    }
  }

  fileprivate func requestOpenTabFromChrome(url: String) {
    let payload: [String: Any] = ["url": url]
    guard
      let jsonData = try? JSONSerialization.data(withJSONObject: payload, options: []),
      let jsonStr = String(data: jsonData, encoding: .utf8)
    else {
      return
    }
    let script =
      "window.__TAURI_INTERNALS__ && window.__TAURI_INTERNALS__.invoke('echo_tab_create', \(jsonStr)).catch(function(){});"
    runOnMain { [weak self] in
      self?.resolveChromeWebView()?.evaluateJavaScript(script, completionHandler: nil)
    }
  }

  fileprivate func emitNativeLogToChrome(level: String, target: String, message: String) {
    let payload: [String: Any] = [
      "level": level,
      "target": target,
      "message": message,
    ]
    guard
      let jsonData = try? JSONSerialization.data(withJSONObject: payload, options: []),
      let jsonStr = String(data: jsonData, encoding: .utf8)
    else {
      return
    }
    let script =
      "window.__TAURI_INTERNALS__ && window.__TAURI_INTERNALS__.invoke('echo_client_log', \(jsonStr)).catch(function(){});"
    runOnMain { [weak self] in
      self?.resolveChromeWebView()?.evaluateJavaScript(script, completionHandler: nil)
    }
  }
}

@_cdecl("init_plugin_echo_proxy")
func initPlugin() -> Plugin {
  return EchoProxyPlugin()
}
