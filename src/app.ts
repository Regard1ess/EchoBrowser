import { echoApi } from "./ipc";
import type {
  BookmarkItem,
  BootstrapPayload,
  BrowserTabSnapshot,
  DownloadRecord,
  EchoStatusSnapshot,
  RoutingMode,
  TabsStatePayload,
} from "./types";

export function isLikelySitCampusUrl(rawUrl: string): boolean {
  if (!rawUrl || rawUrl.startsWith("echo://")) return false;
  try {
    const parsed = new URL(rawUrl);
    const host = parsed.hostname.toLowerCase();
    if (host === "sit.edu.cn" || host.endsWith(".sit.edu.cn")) {
      return true;
    }
    const ipv4Match = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (ipv4Match) {
      const a = Number(ipv4Match[1]);
      const b = Number(ipv4Match[2]);
      return (
        a === 10 ||
        (a === 172 && b >= 16 && b <= 31) ||
        (a === 192 && b === 168) ||
        (a === 210 && b === 35)
      );
    }
    return false;
  } catch {
    return false;
  }
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024)
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

type ActiveOverlay =
  | null
  | "login"
  | "settings"
  | "downloads"
  | "mobile_tabs";

export class EchoBrowserController {
  private root: HTMLElement;
  private platform: BootstrapPayload["platform"] = "macos";
  private proxyMechanism = "";
  private status!: EchoStatusSnapshot;
  private tabsState!: TabsStatePayload;
  private bookmarks: BookmarkItem[] = [];
  private downloads: DownloadRecord[] = [];

  private activeOverlay: ActiveOverlay = null;
  private loginDismissedOnce = false;
  private loginForm = {
    username: "",
    password: "",
    rememberPassword: true,
    autoConnect: false,
    submitting: false,
    error: "",
  };
  private captchaForm = {
    captchaId: "",
    code: "",
    submitting: false,
    error: "",
  };
  private omniboxDraft: string | null = null;
  private lastViewportKey = "";
  private resizeObserver: ResizeObserver | null = null;

  constructor(root: HTMLElement) {
    this.root = root;
  }

  async mount(): Promise<void> {
    const boot = await echoApi.bootstrap();
    this.platform = boot.platform;
    this.proxyMechanism = boot.proxy_mechanism;
    this.status = boot.status;
    this.tabsState = boot.tabs_state;
    this.bookmarks = boot.bookmarks;
    this.downloads = boot.downloads;

    this.syncLoginFormFromStatus(true);
    if (this.status.vpn.phase === "needs_credentials") {
      // Prompt user on launch to configure SIT credentials
      this.activeOverlay = "login";
    }

    this.render();
    this.setupListeners();
  }

  private syncLoginFormFromStatus(initial = false): void {
    const vpn = this.status.vpn;
    if (vpn.phase === "needs_credentials") {
      if (initial || !this.loginForm.username) {
        this.loginForm.username = vpn.saved_username || "";
      }
      if (initial) {
        this.loginForm.rememberPassword = vpn.remember_password;
        this.loginForm.autoConnect = vpn.auto_connect;
      }
    } else if (vpn.phase === "auth_failed") {
      if (!this.loginForm.username) {
        this.loginForm.username = vpn.username;
      }
      this.loginForm.error = vpn.message;
      this.activeOverlay = "login";
    }
  }

  private setupListeners(): void {
    void echoApi.onStatusChanged((nextStatus) => {
      const prevPhase = this.status.vpn.phase;
      this.status = nextStatus;

      if (
        nextStatus.vpn.phase === "connected" &&
        this.activeOverlay === "login"
      ) {
        this.activeOverlay = null;
        this.loginForm.submitting = false;
        this.loginForm.error = "";
      } else if (
        nextStatus.vpn.phase === "auth_failed" &&
        prevPhase !== "auth_failed"
      ) {
        this.loginForm.submitting = false;
        this.loginForm.error = nextStatus.vpn.message;
        this.activeOverlay = "login";
      } else if (nextStatus.vpn.phase === "awaiting_captcha") {
        if (this.captchaForm.captchaId !== nextStatus.vpn.captcha_id) {
          this.captchaForm = {
            captchaId: nextStatus.vpn.captcha_id,
            code: "",
            submitting: false,
            error: "",
          };
        }
      }

      this.renderPreservingFocus();
    });

    void echoApi.onTabsChanged((nextTabs) => {
      this.tabsState = nextTabs;
      this.omniboxDraft = null;
      this.renderPreservingFocus();
    });

    void echoApi.onDownloadsChanged((nextDownloads) => {
      this.downloads = nextDownloads;
      this.renderPreservingFocus();
    });

    window.addEventListener("resize", () => this.syncNativeViewportInset());
  }

  private activeTab(): BrowserTabSnapshot {
    return (
      this.tabsState.tabs.find((t) => t.id === this.tabsState.active_tab_id) ??
      this.tabsState.tabs[0]
    );
  }

  private isBlockingOverlayVisible(): boolean {
    if (this.status.vpn.phase === "awaiting_captcha") {
      return true;
    }
    if (this.activeOverlay !== null) {
      return true;
    }
    const tab = this.activeTab();
    return !tab || tab.url === "echo://newtab";
  }

  private syncNativeViewportInset(): void {
    const topEl = this.root.querySelector<HTMLElement>("#browser-top-chrome");
    const bottomEl =
      this.root.querySelector<HTMLElement>("#mobile-bottom-bar");
    const topPx = topEl ? Math.ceil(topEl.getBoundingClientRect().height) : 88;
    const bottomRect = bottomEl?.getBoundingClientRect();
    const bottomPx =
      bottomRect && bottomRect.height > 0 ? Math.ceil(bottomRect.height) : 0;
    const overlayOpen = this.isBlockingOverlayVisible();

    const key = `${topPx}:${bottomPx}:${overlayOpen}`;
    if (key === this.lastViewportKey) return;
    this.lastViewportKey = key;

    void echoApi.setViewportInset({
      topPx,
      bottomPx,
      overlayOpen,
    });
  }

  private renderPreservingFocus(): void {
    const activeEl = document.activeElement as HTMLInputElement | null;
    const activeId = activeEl?.id ?? null;
    const selStart = activeEl?.selectionStart ?? null;
    const selEnd = activeEl?.selectionEnd ?? null;

    this.render();

    if (activeId) {
      const restored = document.getElementById(
        activeId
      ) as HTMLInputElement | null;
      if (restored) {
        restored.focus();
        if (
          selStart !== null &&
          selEnd !== null &&
          restored.type !== "checkbox"
        ) {
          try {
            restored.setSelectionRange(selStart, selEnd);
          } catch {
            // ignore non-text inputs
          }
        }
      }
    }
  }

  render(): void {
    const tab = this.activeTab();
    const displayUrl =
      this.omniboxDraft !== null
        ? this.omniboxDraft
        : tab.url === "echo://newtab"
        ? ""
        : tab.url;
    const isCampus = isLikelySitCampusUrl(tab.url);
    const isBookmarked = this.bookmarks.some((b) => b.url === tab.url);
    const vpn = this.status.vpn;

    const pillInfo = this.getVpnPillSummary();

    this.root.innerHTML = `
      <div class="echo-shell">
        <header id="browser-top-chrome" class="top-chrome">
          <div class="tab-strip" role="tablist">
            ${this.tabsState.tabs
              .map((t) => {
                const active = t.id === this.tabsState.active_tab_id;
                const campusTab = isLikelySitCampusUrl(t.url);
                return `
                  <div class="tab-item ${active ? "active" : ""}" data-switch-tab="${escapeHtml(t.id)}" role="tab">
                    ${campusTab ? `<span class="tab-badge-campus">校内</span>` : ""}
                    <span class="tab-title">${escapeHtml(t.is_loading ? "正在加载…" : t.title || "新标签页")}</span>
                    <button class="tab-close" data-close-tab="${escapeHtml(t.id)}" title="关闭标签页">×</button>
                  </div>
                `;
              })
              .join("")}
            <button id="btn-new-tab" class="tab-add-btn" title="新建标签页">+</button>
          </div>

          <div class="nav-toolbar">
            <button id="btn-back" class="nav-icon-btn desktop-only" title="后退">←</button>
            <button id="btn-forward" class="nav-icon-btn desktop-only" title="前进">→</button>
            <button id="btn-reload" class="nav-icon-btn desktop-only" title="刷新">${tab.is_loading ? "✕" : "↻"}</button>
            <button id="btn-home" class="nav-icon-btn desktop-only" title="校园导航主页">⌂</button>

            <form id="omnibox-form" class="omnibox-form">
              ${
                tab.url !== "echo://newtab"
                  ? `<span class="route-chip ${
                      isCampus || this.status.routing_mode === "global_vpn"
                        ? "campus"
                        : "direct"
                    }">${
                      isCampus || this.status.routing_mode === "global_vpn"
                        ? "校内隧道"
                        : "公网直连"
                    }</span>`
                  : `<span class="route-chip direct">Echo</span>`
              }
              <input
                id="omnibox-input"
                class="omnibox-input"
                type="text"
                autocomplete="off"
                spellcheck="false"
                placeholder="输入校内网址（如 jwxt.sit.edu.cn / 10.x.x.x）或搜索词..."
                value="${escapeHtml(displayUrl)}"
              />
              ${
                tab.url !== "echo://newtab"
                  ? `<button type="button" id="btn-bookmark-toggle" class="star-btn ${
                      isBookmarked ? "bookmarked" : ""
                    }" title="${isBookmarked ? "取消收藏" : "收藏此页"}">★</button>`
                  : ""
              }
            </form>

            <button id="btn-vpn-pill" class="vpn-pill ${vpn.phase}" title="校园网 VPN 连接状态（点击管理）">
              <span class="vpn-dot"></span>
              <span class="vpn-pill-text">${escapeHtml(pillInfo)}</span>
            </button>

            <button id="btn-downloads" class="nav-icon-btn desktop-only" title="下载管理">↓</button>
            <button id="btn-settings" class="nav-icon-btn" title="设置与连接详情">⚙</button>
          </div>

          <div class="bookmarks-bar">
            ${this.bookmarks
              .map(
                (bm) => `
                <button class="bookmark-chip" data-open-url="${escapeHtml(bm.url)}" title="${escapeHtml(bm.url)}">
                  <span>${bm.campus_intranet ? "🏛️" : "🌐"}</span>
                  <span>${escapeHtml(bm.title)}</span>
                </button>
              `
              )
              .join("")}
          </div>

          ${
            vpn.phase === "reconnecting"
              ? `
            <div class="reconnect-banner">
              <span>⚡ 校园网连接中断（${escapeHtml(vpn.last_error)}）— 正在自动重连 https://vpn1.sit.edu.cn（第 ${vpn.attempt} 次尝试${
                  vpn.next_retry_in_secs > 0
                    ? `，${vpn.next_retry_in_secs}s 后重试`
                    : ""
                }）</span>
              <button id="btn-reconnect-now" class="banner-btn">立即重连</button>
            </div>
          `
              : ""
          }
        </header>

        <main class="content-stage">
          ${tab.url === "echo://newtab" ? this.renderNewTabDashboard() : ""}
        </main>

        <footer id="mobile-bottom-bar" class="mobile-bottom-bar">
          <button id="m-btn-back" class="nav-icon-btn" title="后退">←</button>
          <button id="m-btn-forward" class="nav-icon-btn" title="前进">→</button>
          <button id="m-btn-home" class="nav-icon-btn" title="主页">⌂</button>
          <button id="m-btn-tabs" class="nav-icon-btn" title="标签页">
            <span class="mobile-tab-count">${this.tabsState.tabs.length}</span>
          </button>
          <button id="m-btn-reload" class="nav-icon-btn" title="刷新">↻</button>
        </footer>

        ${this.renderActiveModal()}
      </div>
    `;

    this.bindEvents();

    if (this.resizeObserver) {
      this.resizeObserver.disconnect();
    }
    const topChrome = this.root.querySelector("#browser-top-chrome");
    if (topChrome && typeof ResizeObserver !== "undefined") {
      this.resizeObserver = new ResizeObserver(() =>
        this.syncNativeViewportInset()
      );
      this.resizeObserver.observe(topChrome);
    }
    this.syncNativeViewportInset();
  }

  private getVpnPillSummary(): string {
    const vpn = this.status.vpn;
    switch (vpn.phase) {
      case "connected":
        return `校内已连 · ${vpn.client_ip}`;
      case "connecting":
        return `正在连接校内网…`;
      case "awaiting_captcha":
        return `请输入验证码`;
      case "reconnecting":
        return vpn.next_retry_in_secs > 0
          ? `重连中 (${vpn.next_retry_in_secs}s)`
          : `正在自动重连…`;
      case "auth_failed":
        return `认证失败 · 点击重登`;
      case "needs_credentials":
      default:
        return `未连接校内网`;
    }
  }

  private renderNewTabDashboard(): string {
    const vpn = this.status.vpn;
    const isConnected = vpn.phase === "connected";
    return `
      <div class="newtab-page">
        <div class="hero-header">
          <div class="hero-brand">
            <span>EchoBrowser</span>
          </div>
          <p class="hero-subtitle">
            内置 smelly-connect 零配置直通上海应用技术大学内网 · 无需安装系统级 VPN 客户端
          </p>
        </div>

        <form id="hero-search-form" class="hero-search">
          <input
            id="hero-search-input"
            type="text"
            placeholder="访问 *.sit.edu.cn 校内系统、内网 IP，或直接搜索全网..."
          />
          <button type="submit" class="primary-btn">前往</button>
        </form>

        <div class="section-heading">
          <span>校园内网快捷入口</span>
          <span style="color: ${isConnected ? "#34d399" : "#fbbf24"}">
            ${
              isConnected
                ? `● 已接入 vpn1.sit.edu.cn (${vpn.client_ip})`
                : `● 尚未建立内网隧道 — 点击右上角或下方登录即可访问校内资源`
            }
          </span>
        </div>

        <div class="portal-grid">
          ${this.bookmarks
            .map(
              (bm) => `
              <button class="portal-card" data-open-url="${escapeHtml(bm.url)}">
                <span class="portal-card-title">${bm.campus_intranet ? "🏛️ " : "🌐 "}${escapeHtml(bm.title)}</span>
                <span class="portal-card-url">${escapeHtml(bm.url)}</span>
              </button>
            `
            )
            .join("")}
        </div>

        <div class="section-heading">
          <span>内嵌隧道与分流引擎实时状态</span>
          <span>${
            this.status.routing_mode === "smart_split"
              ? "智能分流（仅校内走 VPN）"
              : "全局校园网代理"
          }</span>
        </div>

        <div class="diag-card">
          <div>
            <div class="diag-item-label">固定校园网网关</div>
            <div class="diag-item-val">${escapeHtml(this.status.server_url)}</div>
          </div>
          <div>
            <div class="diag-item-label">WebView 隔离代理机制</div>
            <div class="diag-item-val">${escapeHtml(this.proxyMechanism)}</div>
          </div>
          <div>
            <div class="diag-item-label">隧道连接 / 直连请求</div>
            <div class="diag-item-val">VPN ${this.status.traffic.vpn_connections} / 直连 ${this.status.traffic.direct_connections}</div>
          </div>
          <div>
            <div class="diag-item-label">累计上下行流量</div>
            <div class="diag-item-val">↑ ${formatBytes(this.status.traffic.bytes_uploaded)} · ↓ ${formatBytes(this.status.traffic.bytes_downloaded)}</div>
          </div>
        </div>
      </div>
    `;
  }

  private renderActiveModal(): string {
    // 1. Graphic CAPTCHA modal always takes top priority when `vpn1.sit.edu.cn` requests verification
    if (this.status.vpn.phase === "awaiting_captcha") {
      const cap = this.status.vpn;
      return `
        <div class="modal-backdrop" id="captcha-modal">
          <div class="modal-card">
            <h2 class="modal-title">需要输入图形验证码</h2>
            <p class="modal-desc">
              校园网网关 <strong>https://vpn1.sit.edu.cn</strong> 要求为账号 <strong>${escapeHtml(cap.username)}</strong> 完成图形验证码校验：
            </p>
            <div class="captcha-preview">
              <img src="${escapeHtml(cap.image_data_url)}" alt="VPN 图形验证码" />
            </div>
            ${
              this.captchaForm.error
                ? `<div class="error-alert">${escapeHtml(this.captchaForm.error)}</div>`
                : ""
            }
            <form id="captcha-form">
              <div class="field-group">
                <input
                  id="captcha-code-input"
                  class="field-input"
                  type="text"
                  autocomplete="off"
                  placeholder="请输入上方图片中的字符"
                  value="${escapeHtml(this.captchaForm.code)}"
                  required
                />
              </div>
              <div class="modal-actions">
                <button type="button" id="btn-captcha-cancel" class="secondary-btn">取消登录</button>
                <button type="submit" class="primary-btn" ${
                  this.captchaForm.submitting ? "disabled" : ""
                }>${this.captchaForm.submitting ? "正在提交…" : "验证并连接"}</button>
              </div>
            </form>
          </div>
        </div>
      `;
    }

    if (this.activeOverlay === "login") {
      const hasSavedPwd =
        this.status.vpn.phase === "needs_credentials" &&
        this.status.vpn.has_saved_password &&
        this.loginForm.username === this.status.vpn.saved_username;

      return `
        <div class="modal-backdrop" id="login-modal">
          <div class="modal-card">
            <h2 class="modal-title">连接上海应技大校园内网</h2>
            <p class="modal-desc">
              配置您的学号/工号与密码以启用内网访问。断线后 EchoBrowser 将在后台自动重连，直至关闭浏览器。
            </p>

            <div class="fixed-server-box">
              <span>内网网关（固定）</span>
              <span class="fixed-server-url">🔒 https://vpn1.sit.edu.cn</span>
            </div>

            ${
              this.loginForm.error
                ? `<div class="error-alert">${escapeHtml(this.loginForm.error)}</div>`
                : ""
            }

            <form id="vpn-login-form">
              <div class="field-group">
                <label class="field-label" for="login-username">学号 / 工号</label>
                <input
                  id="login-username"
                  class="field-input"
                  type="text"
                  autocomplete="username"
                  placeholder="请输入上海应技大学号或工号"
                  value="${escapeHtml(this.loginForm.username)}"
                  required
                />
              </div>

              <div class="field-group">
                <label class="field-label" for="login-password">校园网 / 统一身份认证密码</label>
                <input
                  id="login-password"
                  class="field-input"
                  type="password"
                  autocomplete="current-password"
                  placeholder="${
                    hasSavedPwd
                      ? "已加密记住密码（留空可直接使用已保存密码）"
                      : "请输入登录密码"
                  }"
                  value="${escapeHtml(this.loginForm.password)}"
                />
              </div>

              <div class="checkbox-row">
                <label class="checkbox-label">
                  <input
                    id="login-remember"
                    type="checkbox"
                    ${this.loginForm.rememberPassword ? "checked" : ""}
                  />
                  <span>记住账号密码</span>
                </label>

                <label class="checkbox-label">
                  <input
                    id="login-autoconnect"
                    type="checkbox"
                    ${
                      this.loginForm.rememberPassword &&
                      this.loginForm.autoConnect
                        ? "checked"
                        : ""
                    }
                    ${!this.loginForm.rememberPassword ? "disabled" : ""}
                  />
                  <span>启动时自动连接</span>
                </label>
              </div>

              <div class="modal-actions">
                <button type="button" id="btn-login-skip" class="secondary-btn">暂不连接</button>
                <button type="submit" id="btn-login-submit" class="primary-btn" ${
                  this.loginForm.submitting ? "disabled" : ""
                }>${
        this.loginForm.submitting ? "正在握手连接…" : "连接校园内网"
      }</button>
              </div>
            </form>
          </div>
        </div>
      `;
    }

    if (this.activeOverlay === "settings") {
      const vpn = this.status.vpn;
      return `
        <div class="modal-backdrop" id="settings-modal">
          <div class="modal-card">
            <h2 class="modal-title">EchoBrowser 连接与分流设置</h2>
            <p class="modal-desc">
              当前平台：<strong>${escapeHtml(this.platform.toUpperCase())}</strong> · 代理隔离：<strong>${escapeHtml(this.proxyMechanism)}</strong>
            </p>

            <div class="fixed-server-box">
              <span>VPN 服务端（固定不可改）</span>
              <span class="fixed-server-url">https://vpn1.sit.edu.cn</span>
            </div>

            <div class="drawer-list">
              <div class="drawer-row">
                <span>当前隧道状态</span>
                <strong>${escapeHtml(this.getVpnPillSummary())}</strong>
              </div>
              ${
                vpn.phase === "connected"
                  ? `
                <div class="drawer-row">
                  <span>已加载内网路由规则</span>
                  <span>域名 ${vpn.domain_rules_count} 条 / IP段 ${vpn.ip_rules_count} 条 (自动重连 ${vpn.reconnect_count} 次)</span>
                </div>
              `
                  : ""
              }
              <div class="drawer-row">
                <span>本地回环代理端口</span>
                <span>HTTP :${this.status.http_proxy_port} / SOCKS5 :${this.status.socks5_proxy_port}</span>
              </div>
              <div class="drawer-row">
                <span>流量分流策略</span>
                <button id="btn-toggle-routing" class="secondary-btn" style="height:30px;padding:0 10px">
                  ${
                    this.status.routing_mode === "smart_split"
                      ? "智能分流（仅校内走 VPN）"
                      : "全局代理（所有流量走 VPN）"
                  }
                </button>
              </div>
            </div>

            <div class="modal-actions">
              <button type="button" id="btn-open-login-panel" class="secondary-btn">配置账号密码</button>
              ${
                vpn.phase === "connected" ||
                vpn.phase === "connecting" ||
                vpn.phase === "reconnecting"
                  ? `<button type="button" id="btn-logout-vpn" class="secondary-btn" style="color:#fca5a5">断开内网</button>`
                  : ""
              }
              <button type="button" id="btn-clear-creds" class="secondary-btn">清除已记住密码</button>
              <button type="button" id="btn-close-overlay" class="primary-btn">完成</button>
            </div>
          </div>
        </div>
      `;
    }

    if (this.activeOverlay === "downloads") {
      return `
        <div class="modal-backdrop" id="downloads-modal">
          <div class="modal-card">
            <h2 class="modal-title">下载管理</h2>
            <p class="modal-desc">通过 EchoBrowser 下载的校内课件、文档与附件列表：</p>
            <div class="drawer-list">
              ${
                this.downloads.length === 0
                  ? `<div class="drawer-row"><span>暂无下载记录</span></div>`
                  : this.downloads
                      .map(
                        (d) => `
                        <div class="drawer-row">
                          <div style="overflow:hidden">
                            <div style="font-weight:600">${escapeHtml(d.file_name)}</div>
                            <div style="font-size:11px;color:#94a3b8;overflow:hidden;text-overflow:ellipsis">${escapeHtml(d.save_path)}</div>
                          </div>
                          <span>${
                            d.status === "completed"
                              ? "✅ 已完成"
                              : d.status === "failed"
                              ? "❌ 失败"
                              : "⏳ 下载中"
                          }</span>
                        </div>
                      `
                      )
                      .join("")
              }
            </div>
            <div class="modal-actions">
              <button type="button" id="btn-close-overlay" class="primary-btn">关闭</button>
            </div>
          </div>
        </div>
      `;
    }

    if (this.activeOverlay === "mobile_tabs") {
      return `
        <div class="modal-backdrop" id="mobile-tabs-modal">
          <div class="modal-card">
            <h2 class="modal-title">标签页管理 (${this.tabsState.tabs.length})</h2>
            <p class="modal-desc">切换或新建校园内网浏览标签：</p>
            <div class="drawer-list">
              ${this.tabsState.tabs
                .map(
                  (t) => `
                  <div class="drawer-row" data-switch-tab="${escapeHtml(t.id)}">
                    <div style="overflow:hidden;flex:1">
                      <div style="font-weight:600">${escapeHtml(t.title || "新标签页")}</div>
                      <div style="font-size:11px;color:#94a3b8;overflow:hidden;text-overflow:ellipsis">${escapeHtml(t.url)}</div>
                    </div>
                    <button class="secondary-btn" style="height:28px;padding:0 9px" data-close-tab="${escapeHtml(t.id)}">关闭</button>
                  </div>
                `
                )
                .join("")}
            </div>
            <div class="modal-actions">
              <button type="button" id="btn-mobile-new-tab" class="primary-btn">+ 新建标签页</button>
              <button type="button" id="btn-close-overlay" class="secondary-btn">返回</button>
            </div>
          </div>
        </div>
      `;
    }

    return "";
  }

  private bindEvents(): void {
    const tab = this.activeTab();

    // Tab switching & closing
    this.root.querySelectorAll<HTMLElement>("[data-switch-tab]").forEach((el) => {
      el.addEventListener("click", (ev) => {
        const target = ev.target as HTMLElement;
        if (target.closest("[data-close-tab]")) return;
        const tabId = el.dataset.switchTab;
        if (tabId) {
          this.activeOverlay = null;
          this.omniboxDraft = null;
          void echoApi.switchTab(tabId).then((next) => {
            this.tabsState = next;
            this.render();
          });
        }
      });
    });

    this.root.querySelectorAll<HTMLElement>("[data-close-tab]").forEach((el) => {
      el.addEventListener("click", (ev) => {
        ev.stopPropagation();
        const tabId = el.dataset.closeTab;
        if (tabId) {
          void echoApi.closeTab(tabId).then((next) => {
            this.tabsState = next;
            this.render();
          });
        }
      });
    });

    this.root.querySelector("#btn-new-tab")?.addEventListener("click", () => {
      this.omniboxDraft = null;
      void echoApi.createTab().then((next) => {
        this.tabsState = next;
        this.render();
      });
    });

    this.root
      .querySelector("#btn-mobile-new-tab")
      ?.addEventListener("click", () => {
        this.activeOverlay = null;
        this.omniboxDraft = null;
        void echoApi.createTab().then((next) => {
          this.tabsState = next;
          this.render();
        });
      });

    // Navigation toolbar actions (desktop & mobile)
    const bindNav = (selector: string, fn: () => void) =>
      this.root.querySelector(selector)?.addEventListener("click", fn);

    bindNav("#btn-back", () => void echoApi.tabAction(tab.id, "back"));
    bindNav("#m-btn-back", () => void echoApi.tabAction(tab.id, "back"));
    bindNav("#btn-forward", () => void echoApi.tabAction(tab.id, "forward"));
    bindNav("#m-btn-forward", () => void echoApi.tabAction(tab.id, "forward"));
    bindNav("#btn-reload", () => void echoApi.tabAction(tab.id, "reload"));
    bindNav("#m-btn-reload", () => void echoApi.tabAction(tab.id, "reload"));

    const goHome = () => {
      this.omniboxDraft = null;
      void echoApi
        .navigateTab(tab.id, this.status.homepage || "echo://newtab")
        .then((next) => {
          this.tabsState = next;
          this.render();
        });
    };
    bindNav("#btn-home", goHome);
    bindNav("#m-btn-home", goHome);
    bindNav("#m-btn-tabs", () => {
      this.activeOverlay = "mobile_tabs";
      this.render();
    });

    // Omnibox
    const omniboxInput =
      this.root.querySelector<HTMLInputElement>("#omnibox-input");
    omniboxInput?.addEventListener("input", () => {
      this.omniboxDraft = omniboxInput.value;
    });
    this.root
      .querySelector<HTMLFormElement>("#omnibox-form")
      ?.addEventListener("submit", (ev) => {
        ev.preventDefault();
        const val = omniboxInput?.value.trim() ?? "";
        if (!val) return;
        this.omniboxDraft = null;
        omniboxInput?.blur();
        void echoApi.navigateTab(tab.id, val).then((next) => {
          this.tabsState = next;
          this.render();
        });
      });

    // Hero search on echo://newtab
    this.root
      .querySelector<HTMLFormElement>("#hero-search-form")
      ?.addEventListener("submit", (ev) => {
        ev.preventDefault();
        const input = this.root.querySelector<HTMLInputElement>(
          "#hero-search-input"
        );
        const val = input?.value.trim() ?? "";
        if (!val) return;
        void echoApi.navigateTab(tab.id, val).then((next) => {
          this.tabsState = next;
          this.render();
        });
      });

    // Bookmark chips & portal cards
    this.root.querySelectorAll<HTMLElement>("[data-open-url]").forEach((el) => {
      el.addEventListener("click", () => {
        const url = el.dataset.openUrl;
        if (!url) return;
        this.omniboxDraft = null;
        void echoApi.navigateTab(tab.id, url).then((next) => {
          this.tabsState = next;
          this.render();
        });
      });
    });

    // Star / Bookmark toggle
    this.root
      .querySelector("#btn-bookmark-toggle")
      ?.addEventListener("click", () => {
        if (tab.url === "echo://newtab") return;
        const exists = this.bookmarks.some((b) => b.url === tab.url);
        const op = exists
          ? echoApi.removeBookmark(tab.url)
          : echoApi.upsertBookmark(tab.title || tab.url, tab.url);
        void op.then((next) => {
          this.bookmarks = next;
          this.render();
        });
      });

    // VPN pill & drawers
    bindNav("#btn-vpn-pill", () => {
      if (
        this.status.vpn.phase === "needs_credentials" ||
        this.status.vpn.phase === "auth_failed"
      ) {
        this.activeOverlay = "login";
      } else {
        this.activeOverlay = "settings";
      }
      this.render();
    });

    bindNav("#btn-settings", () => {
      this.activeOverlay = "settings";
      this.render();
    });

    bindNav("#btn-downloads", () => {
      this.activeOverlay = "downloads";
      this.render();
    });

    bindNav("#btn-reconnect-now", () => {
      void echoApi.reconnectNow();
    });

    bindNav("#btn-close-overlay", () => {
      this.activeOverlay = null;
      this.render();
    });

    // Login Modal bindings
    const userField =
      this.root.querySelector<HTMLInputElement>("#login-username");
    const passField =
      this.root.querySelector<HTMLInputElement>("#login-password");
    const remField =
      this.root.querySelector<HTMLInputElement>("#login-remember");
    const autoField =
      this.root.querySelector<HTMLInputElement>("#login-autoconnect");

    userField?.addEventListener("input", () => {
      this.loginForm.username = userField.value;
    });
    passField?.addEventListener("input", () => {
      this.loginForm.password = passField.value;
    });
    remField?.addEventListener("change", () => {
      this.loginForm.rememberPassword = remField.checked;
      if (!remField.checked) {
        this.loginForm.autoConnect = false;
      }
      this.renderPreservingFocus();
    });
    autoField?.addEventListener("change", () => {
      this.loginForm.autoConnect = autoField.checked;
    });

    bindNav("#btn-login-skip", () => {
      this.loginDismissedOnce = true;
      this.activeOverlay = null;
      this.render();
    });

    this.root
      .querySelector<HTMLFormElement>("#vpn-login-form")
      ?.addEventListener("submit", (ev) => {
        ev.preventDefault();
        this.loginForm.error = "";
        this.loginForm.submitting = true;
        this.render();

        void echoApi
          .login({
            username: this.loginForm.username,
            password: this.loginForm.password,
            rememberPassword: this.loginForm.rememberPassword,
            autoConnect:
              this.loginForm.rememberPassword && this.loginForm.autoConnect,
          })
          .then((nextStatus) => {
            this.status = nextStatus;
            this.loginForm.submitting = false;
            this.loginForm.password = "";
            this.activeOverlay = null;
            this.render();
          })
          .catch((err: unknown) => {
            this.loginForm.submitting = false;
            this.loginForm.error = String(err);
            this.render();
          });
      });

    // CAPTCHA Modal bindings
    const capInput =
      this.root.querySelector<HTMLInputElement>("#captcha-code-input");
    capInput?.addEventListener("input", () => {
      this.captchaForm.code = capInput.value;
    });
    bindNav("#btn-captcha-cancel", () => {
      void echoApi.logout(false).then((next) => {
        this.status = next;
        this.render();
      });
    });
    this.root
      .querySelector<HTMLFormElement>("#captcha-form")
      ?.addEventListener("submit", (ev) => {
        ev.preventDefault();
        if (this.status.vpn.phase !== "awaiting_captcha") return;
        this.captchaForm.submitting = true;
        this.captchaForm.error = "";
        this.render();

        void echoApi
          .submitCaptcha(this.status.vpn.captcha_id, this.captchaForm.code)
          .catch((err: unknown) => {
            this.captchaForm.submitting = false;
            this.captchaForm.error = String(err);
            this.render();
          });
      });

    // Settings Modal actions
    bindNav("#btn-toggle-routing", () => {
      const nextMode: RoutingMode =
        this.status.routing_mode === "smart_split"
          ? "global_vpn"
          : "smart_split";
      void echoApi.setRoutingMode(nextMode).then((next) => {
        this.status = next;
        this.render();
      });
    });

    bindNav("#btn-open-login-panel", () => {
      this.activeOverlay = "login";
      this.render();
    });

    bindNav("#btn-logout-vpn", () => {
      void echoApi.logout(false).then((next) => {
        this.status = next;
        this.render();
      });
    });

    bindNav("#btn-clear-creds", () => {
      void echoApi.logout(true).then((next) => {
        this.status = next;
        this.loginForm.username = "";
        this.loginForm.password = "";
        this.loginForm.rememberPassword = false;
        this.loginForm.autoConnect = false;
        this.render();
      });
    });
  }

  public hasDismissedInitialLogin(): boolean {
    return this.loginDismissedOnce;
  }
}

function escapeHtml(raw: string): string {
  return raw
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}
