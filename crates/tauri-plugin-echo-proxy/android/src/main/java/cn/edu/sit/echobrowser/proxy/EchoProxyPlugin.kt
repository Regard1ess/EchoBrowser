package cn.edu.sit.echobrowser.proxy

import android.annotation.SuppressLint
import android.app.Activity
import android.app.DownloadManager
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.net.Uri
import android.os.Environment
import android.os.Message
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.webkit.CookieManager
import android.webkit.URLUtil
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import androidx.webkit.ProxyConfig
import androidx.webkit.ProxyController
import androidx.webkit.WebViewFeature
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import org.json.JSONObject
import java.util.concurrent.Executor

@InvokeArg
class ProxyConfigArgs {
    var httpHost: String = "127.0.0.1"
    var httpPort: Int = 0
    var socks5Host: String = "127.0.0.1"
    var socks5Port: Int = 0
}

@InvokeArg
class MobileOpenTabArgs {
    var tabId: String = ""
    var url: String = ""
    var httpPort: Int = 0
    var socks5Port: Int = 0
}

@InvokeArg
class MobileSwitchTabArgs {
    var tabId: String = ""
}

@InvokeArg
class MobileCloseTabArgs {
    var tabId: String = ""
}

@InvokeArg
class MobileNavigateTabArgs {
    var tabId: String = ""
    var url: String = ""
}

@InvokeArg
class MobileTabActionArgs {
    var tabId: String = ""
    var action: String = ""
}

@InvokeArg
class MobileViewportArgs {
    var topPx: Double = 112.0
    var bottomPx: Double = 0.0
    var overlayOpen: Boolean = true
}

@TauriPlugin
class EchoProxyPlugin(private val activity: Activity) : Plugin(activity) {
    private var chromeWebView: WebView? = null
    private var tabContainer: FrameLayout? = null
    private val tabs: LinkedHashMap<String, WebView> = LinkedHashMap()
    private var activeTabId: String? = null
    private var proxyConfigured: Boolean = false
    private var topPx: Double = 112.0
    private var bottomPx: Double = 0.0
    private var overlayOpen: Boolean = true

    override fun load(webView: WebView) {
        this.chromeWebView = webView
        activity.runOnUiThread {
            ensureTabContainer()
            updateContainerLayout()
        }
    }

    private fun applyHttpProxy(host: String, port: Int): Boolean {
        if (port <= 0) {
            return false
        }
        if (!WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)) {
            return false
        }
        val proxyConfig = ProxyConfig.Builder()
            .addProxyRule("$host:$port")
            .addBypassRule("127.0.0.1")
            .addBypassRule("localhost")
            .addBypassRule("*.localhost")
            .addBypassRule("<local>")
            .build()

        val directExecutor = Executor { runnable -> runnable.run() }
        ProxyController.getInstance().setProxyOverride(proxyConfig, directExecutor) {
            proxyConfigured = true
        }
        proxyConfigured = true
        return true
    }

    private fun ensureTabContainer(): FrameLayout? {
        val parentGroup = (chromeWebView?.parent as? ViewGroup)
            ?: activity.findViewById(android.R.id.content)
            ?: return null

        val existing = tabContainer
        if (existing != null && existing.parent === parentGroup) {
            return existing
        }
        existing?.let { (it.parent as? ViewGroup)?.removeView(it) }

        val container = FrameLayout(activity).apply {
            visibility = View.GONE
            isClickable = true
            isFocusable = true
        }
        val params = FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT,
            Gravity.TOP
        )
        parentGroup.addView(container, params)
        tabContainer = container
        return container
    }

    private fun dpToPx(cssPx: Double): Int {
        val density = activity.resources.displayMetrics.density
        return (cssPx * density).toInt().coerceAtLeast(0)
    }

    private fun updateContainerLayout() {
        val container = ensureTabContainer() ?: return
        val topMarginPx = dpToPx(topPx.coerceAtLeast(40.0))
        val bottomMarginPx = dpToPx(bottomPx.coerceAtLeast(0.0))

        val lp = (container.layoutParams as? ViewGroup.MarginLayoutParams)
            ?: FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
        lp.topMargin = topMarginPx
        lp.bottomMargin = bottomMarginPx
        container.layoutParams = lp

        val activeView = activeTabId?.let { tabs[it] }
        val shouldHide = overlayOpen || activeView == null
        container.visibility = if (shouldHide) View.GONE else View.VISIBLE

        for ((id, wv) in tabs) {
            val visible = !shouldHide && id == activeTabId
            wv.visibility = if (visible) View.VISIBLE else View.GONE
            if (visible) {
                wv.bringToFront()
            }
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun createTabWebView(tabId: String): WebView {
        val wv = WebView(activity)
        wv.layoutParams = FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT
        )

        CookieManager.getInstance().setAcceptCookie(true)
        CookieManager.getInstance().setAcceptThirdPartyCookies(wv, true)

        wv.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            databaseEnabled = true
            useWideViewPort = true
            loadWithOverviewMode = true
            builtInZoomControls = true
            displayZoomControls = false
            setSupportZoom(true)
            setSupportMultipleWindows(true)
            javaScriptCanOpenWindowsAutomatically = true
            mixedContentMode = WebSettings.MIXED_CONTENT_COMPATIBILITY_MODE
            userAgentString = "$userAgentString EchoBrowser/0.1.0"
        }

        wv.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(
                view: WebView,
                request: WebResourceRequest
            ): Boolean {
                val scheme = request.url?.scheme?.lowercase() ?: return false
                if (scheme == "http" || scheme == "https") {
                    return false
                }
                return try {
                    activity.startActivity(Intent(Intent.ACTION_VIEW, request.url))
                    true
                } catch (_: Exception) {
                    true
                }
            }

            override fun onPageStarted(view: WebView, url: String?, favicon: Bitmap?) {
                super.onPageStarted(view, url, favicon)
                emitTabStateToChrome(tabId, view, isLoading = true)
            }

            override fun onPageFinished(view: WebView, url: String?) {
                super.onPageFinished(view, url)
                emitTabStateToChrome(tabId, view, isLoading = false)
            }

            override fun doUpdateVisitedHistory(view: WebView, url: String?, isReload: Boolean) {
                super.doUpdateVisitedHistory(view, url, isReload)
                emitTabStateToChrome(tabId, view, isLoading = view.progress < 100)
            }

            override fun onReceivedError(
                view: WebView,
                request: WebResourceRequest,
                error: android.webkit.WebResourceError
            ) {
                super.onReceivedError(view, request, error)
                if (request.isForMainFrame) {
                    emitNativeLogToChrome(
                        "WARN",
                        "android::webview",
                        "标签页 $tabId 加载失败 (${error.errorCode}): ${error.description} [${request.url}]"
                    )
                }
            }
        }

        wv.webChromeClient = object : WebChromeClient() {
            override fun onReceivedTitle(view: WebView, title: String?) {
                super.onReceivedTitle(view, title)
                emitTabStateToChrome(tabId, view, isLoading = view.progress < 100, overrideTitle = title)
            }

            override fun onCreateWindow(
                view: WebView,
                isDialog: Boolean,
                isUserGesture: Boolean,
                resultMsg: Message?
            ): Boolean {
                val transport = resultMsg?.obj as? WebView.WebViewTransport ?: return false
                val tempWebView = WebView(activity)
                tempWebView.webViewClient = object : WebViewClient() {
                    override fun shouldOverrideUrlLoading(
                        v: WebView,
                        request: WebResourceRequest
                    ): Boolean {
                        val target = request.url?.toString()
                        if (!target.isNullOrBlank()) {
                            requestOpenTabFromChrome(target)
                        }
                        v.destroy()
                        return true
                    }
                }
                transport.webView = tempWebView
                resultMsg.sendToTarget()
                return true
            }
        }

        wv.setDownloadListener { url, userAgent, contentDisposition, mimeType, _ ->
            try {
                val fileName = URLUtil.guessFileName(url, contentDisposition, mimeType)
                val req = DownloadManager.Request(Uri.parse(url)).apply {
                    setMimeType(mimeType)
                    addRequestHeader("User-Agent", userAgent)
                    CookieManager.getInstance().getCookie(url)?.let { cookie ->
                        addRequestHeader("Cookie", cookie)
                    }
                    setTitle(fileName)
                    setNotificationVisibility(
                        DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED
                    )
                    setDestinationInExternalPublicDir(Environment.DIRECTORY_DOWNLOADS, fileName)
                }
                val dm = activity.getSystemService(Context.DOWNLOAD_SERVICE) as? DownloadManager
                dm?.enqueue(req)
            } catch (_: Exception) {
                try {
                    activity.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
                } catch (_: Exception) {
                }
            }
        }

        return wv
    }

    private fun buildTabSnapshot(tabId: String, wv: WebView?): JSObject {
        return JSObject().apply {
            put("tabId", tabId)
            put("title", wv?.title)
            put("url", wv?.url)
            put("canGoBack", wv?.canGoBack() ?: false)
            put("canGoForward", wv?.canGoForward() ?: false)
        }
    }

    private fun emitTabStateToChrome(
        tabId: String,
        wv: WebView,
        isLoading: Boolean,
        overrideTitle: String? = null
    ) {
        val payload = JSONObject().apply {
            put("tabId", tabId)
            put("title", overrideTitle ?: wv.title ?: JSONObject.NULL)
            put("url", wv.url ?: JSONObject.NULL)
            put("isLoading", isLoading)
            put("canGoBack", wv.canGoBack())
            put("canGoForward", wv.canGoForward())
        }
        val script =
            "window.__TAURI_INTERNALS__ && window.__TAURI_INTERNALS__.invoke('echo_mobile_sync_tab', $payload).catch(function(){});"
        chromeWebView?.post {
            chromeWebView?.evaluateJavascript(script, null)
        }
    }

    private fun requestOpenTabFromChrome(url: String) {
        val payload = JSONObject().apply {
            put("url", url)
        }
        val script =
            "window.__TAURI_INTERNALS__ && window.__TAURI_INTERNALS__.invoke('echo_tab_create', $payload).catch(function(){});"
        chromeWebView?.post {
            chromeWebView?.evaluateJavascript(script, null)
        }
    }

    private fun emitNativeLogToChrome(level: String, target: String, message: String) {
        val payload = JSONObject().apply {
            put("level", level)
            put("target", target)
            put("message", message)
        }
        val script =
            "window.__TAURI_INTERNALS__ && window.__TAURI_INTERNALS__.invoke('echo_client_log', $payload).catch(function(){});"
        chromeWebView?.post {
            chromeWebView?.evaluateJavascript(script, null)
        }
    }

    @Command
    fun configureWebviewProxy(invoke: Invoke) {
        val args = invoke.parseArgs(ProxyConfigArgs::class.java)
        activity.runOnUiThread {
            val applied = applyHttpProxy(args.httpHost, args.httpPort)
            val res = JSObject().apply {
                put("applied", applied)
                put(
                    "mechanism",
                    if (applied) {
                        "AndroidX WebKit ProxyController (Local Loopback HTTP/CONNECT)"
                    } else {
                        "Android WebView (PROXY_OVERRIDE unsupported on device WebView)"
                    }
                )
            }
            invoke.resolve(res)
        }
    }

    @Command
    fun mobileOpenTab(invoke: Invoke) {
        val args = invoke.parseArgs(MobileOpenTabArgs::class.java)
        activity.runOnUiThread {
            if (!proxyConfigured && args.httpPort > 0) {
                applyHttpProxy("127.0.0.1", args.httpPort)
            }
            val container = ensureTabContainer()
            val wv = tabs.getOrPut(args.tabId) {
                createTabWebView(args.tabId).also { created ->
                    container?.addView(created)
                }
            }
            activeTabId = args.tabId
            if (args.url.isNotBlank()) {
                wv.loadUrl(args.url)
            }
            updateContainerLayout()
            invoke.resolve(buildTabSnapshot(args.tabId, wv))
        }
    }

    @Command
    fun mobileSwitchTab(invoke: Invoke) {
        val args = invoke.parseArgs(MobileSwitchTabArgs::class.java)
        activity.runOnUiThread {
            activeTabId = args.tabId
            updateContainerLayout()
            invoke.resolve(buildTabSnapshot(args.tabId, tabs[args.tabId]))
        }
    }

    @Command
    fun mobileCloseTab(invoke: Invoke) {
        val args = invoke.parseArgs(MobileCloseTabArgs::class.java)
        activity.runOnUiThread {
            tabs.remove(args.tabId)?.let { removed ->
                removed.stopLoading()
                (removed.parent as? ViewGroup)?.removeView(removed)
                removed.destroy()
            }
            if (activeTabId == args.tabId) {
                activeTabId = tabs.keys.lastOrNull()
            }
            updateContainerLayout()
            invoke.resolve()
        }
    }

    @Command
    fun mobileNavigateTab(invoke: Invoke) {
        val args = invoke.parseArgs(MobileNavigateTabArgs::class.java)
        activity.runOnUiThread {
            val wv = tabs[args.tabId]
            if (wv == null) {
                invoke.reject("Tab not found: ${args.tabId}")
                return@runOnUiThread
            }
            if (args.url.isNotBlank()) {
                wv.loadUrl(args.url)
            }
            activeTabId = args.tabId
            updateContainerLayout()
            invoke.resolve(buildTabSnapshot(args.tabId, wv))
        }
    }

    @Command
    fun mobileTabAction(invoke: Invoke) {
        val args = invoke.parseArgs(MobileTabActionArgs::class.java)
        activity.runOnUiThread {
            val wv = tabs[args.tabId]
            when (args.action) {
                "back" -> if (wv?.canGoBack() == true) wv.goBack()
                "forward" -> if (wv?.canGoForward() == true) wv.goForward()
                "reload" -> wv?.reload()
            }
            invoke.resolve()
        }
    }

    @Command
    fun mobileSetViewport(invoke: Invoke) {
        val args = invoke.parseArgs(MobileViewportArgs::class.java)
        activity.runOnUiThread {
            topPx = args.topPx
            bottomPx = args.bottomPx
            overlayOpen = args.overlayOpen
            updateContainerLayout()
            invoke.resolve()
        }
    }
}
