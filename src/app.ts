import { icons } from "./icons";
import { echoApi } from "./ipc";
import type {
  BookmarkItem,
  BootstrapPayload,
  BrowserTabSnapshot,
  DownloadRecord,
  EchoStatusSnapshot,
  LogEntry,
  LogLevelFilter,
  LogsSnapshotPayload,
  RoutingMode,
  TabsStatePayload,
  ThemeMode,
} from "./types";

const THEME_STORAGE_KEY = "echo_browser_theme_mode";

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
  | "logs"
  | "mobile_tabs";

export class EchoBrowserController {
  private root: HTMLElement;
  private platform: BootstrapPayload["platform"] = "macos";
  private proxyMechanism = "";
  private status!: EchoStatusSnapshot;
  private tabsState!: TabsStatePayload;
  private bookmarks: BookmarkItem[] = [];
  private downloads: DownloadRecord[] = [];

  private themeMode: ThemeMode = "system";
  private mediaQuery: MediaQueryList | null = null;

  private logsSnapshot: LogsSnapshotPayload = {
    entries: [],
    log_file_path: "",
    error_count: 0,
    warn_count: 0,
  };
  private logLevelFilter: LogLevelFilter = "ALL";
  private logKeyword = "";
  private logCopyNotice = "";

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
    this.initTheme();
  }

  private initTheme(): void {
    try {
      const saved = localStorage.getItem(THEME_STORAGE_KEY);
      if (saved === "light" || saved === "dark" || saved === "system") {
        this.themeMode = saved;
      }
    } catch {
      // ignore storage errors
    }
    if (typeof window !== "undefined" && typeof window.matchMedia === "function") {
      this.mediaQuery = window.matchMedia("(prefers-color-scheme: dark)");
      this.mediaQuery.addEventListener?.("change", () => {
        if (this.themeMode === "system") {
          this.applyResolvedTheme();
          if (this.status) {
            this.renderPreservingFocus();
          }
        }
      });
    }
    this.applyResolvedTheme();
  }

  public getResolvedTheme(): "light" | "dark" {
    if (this.themeMode === "light" || this.themeMode === "dark") {
      return this.themeMode;
    }
    return this.mediaQuery?.matches ? "dark" : "light";
  }

  public setThemeMode(mode: ThemeMode): void {
    this.themeMode = mode;
    try {
      localStorage.setItem(THEME_STORAGE_KEY, mode);
    } catch {
      // ignore storage errors
    }
    this.applyResolvedTheme();
    if (this.status) {
      this.renderPreservingFocus();
    }
  }

  private applyResolvedTheme(): void {
    const resolved = this.getResolvedTheme();
    document.documentElement.setAttribute("data-theme", resolved);
  }

  async mount(): Promise<void> {
    const boot = await echoApi.bootstrap();
    this.platform = boot.platform;
    this.proxyMechanism = boot.proxy_mechanism;
    this.status = boot.status;
    this.tabsState = boot.tabs_state;
    this.bookmarks = boot.bookmarks;
    this.downloads = boot.downloads;
    this.logsSnapshot.log_file_path = boot.log_file_path || "";

    const initialLogs = await echoApi.getLogs("ALL", 600).catch(() => null);
    if (initialLogs) {
      this.logsSnapshot = initialLogs;
    }

    this.syncLoginFormFromStatus(true);
    if (this.status.vpn.phase === "needs_credentials") {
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

    void echoApi.onLogEntry((entry: LogEntry) => {
      this.logsSnapshot.entries.push(entry);
      if (this.logsSnapshot.entries.length > 1000) {
        this.logsSnapshot.entries.shift();
      }
      if (entry.level === "ERROR") {
        this.logsSnapshot.error_count += 1;
      } else if (entry.level === "WARN") {
        this.logsSnapshot.warn_count += 1;
      }
      if (this.activeOverlay === "logs" || entry.level === "ERROR") {
        this.renderPreservingFocus();
      }
    });

    window.addEventListener("resize", () => this.syncNativeViewportInset());
  }

  private async refreshLogsFromBackend(): Promise<void> {
    const snap = await echoApi.getLogs("ALL", 800);
    this.logsSnapshot = snap;
    this.renderPreservingFocus();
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
    const topPx = topEl ? Math.ceil(topEl.getBoundingClientRect().height) : 84;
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
    const resolvedTheme = this.getResolvedTheme();
    const pillInfo = this.getVpnPillSummary();

    const omniboxLeadingHtml =
      tab.url === "echo://newtab"
        ? `<span class="omnibox-leading">${icons.search}</span>`
        : isCampus || this.status.routing_mode === "global_vpn"
        ? `<span class="omnibox-leading campus" title="通过校园网 VPN 隧道访问">${icons.lock}<span>校内</span></span>`
        : `<span class="omnibox-leading" title="公网直连访问">${
            tab.url.startsWith("https://") ? icons.lock : icons.globe
          }</span>`;

    this.root.innerHTML = `
      <div class="echo-shell">
        <header id="browser-top-chrome" class="top-chrome">
          <div class="tab-strip" role="tablist">
            ${this.tabsState.tabs
              .map((t) => {
                const active = t.id === this.tabsState.active_tab_id;
                const campusTab = isLikelySitCampusUrl(t.url);
                const tabIcon =
                  t.url === "echo://newtab"
                    ? icons.globe
                    : campusTab
                    ? icons.campus
                    : icons.globe;
                return `
                  <div class="tab-item ${active ? "active" : ""}" data-switch-tab="${escapeHtml(t.id)}" role="tab">
                    <span class="tab-favicon ${campusTab ? "campus" : ""}">${tabIcon}</span>
                    <span class="tab-title">${escapeHtml(
                      t.is_loading ? "正在加载…" : t.title || "新标签页"
                    )}</span>
                    <button class="tab-close" data-close-tab="${escapeHtml(t.id)}" title="关闭标签页" aria-label="关闭标签页">${icons.close}</button>
                  </div>
                `;
              })
              .join("")}
            <button id="btn-new-tab" class="tab-add-btn" title="新建标签页" aria-label="新建标签页">${icons.plus}</button>
          </div>

          <div class="nav-toolbar">
            <button id="btn-back" class="nav-icon-btn desktop-only" title="后退" ${
              !tab.can_go_back && tab.url === "echo://newtab" ? "disabled" : ""
            }>${icons.back}</button>
            <button id="btn-forward" class="nav-icon-btn desktop-only" title="前进" ${
              !tab.can_go_forward && tab.url === "echo://newtab" ? "disabled" : ""
            }>${icons.forward}</button>
            <button id="btn-reload" class="nav-icon-btn desktop-only" title="${
              tab.is_loading ? "停止" : "重新加载"
            }">${tab.is_loading ? icons.close : icons.reload}</button>
            <button id="btn-home" class="nav-icon-btn desktop-only" title="主页">${icons.home}</button>

            <form id="omnibox-form" class="omnibox-form">
              ${omniboxLeadingHtml}
              <input
                id="omnibox-input"
                class="omnibox-input"
                type="text"
                autocomplete="off"
                spellcheck="false"
                placeholder="输入校内网址（如 jwxt.sit.edu.cn）或搜索内容"
                value="${escapeHtml(displayUrl)}"
              />
              ${
                tab.url !== "echo://newtab"
                  ? `<button type="button" id="btn-bookmark-toggle" class="star-btn ${
                      isBookmarked ? "bookmarked" : ""
                    }" title="${isBookmarked ? "取消收藏" : "添加书签"}">${
                      isBookmarked ? icons.starFilled : icons.starOutline
                    }</button>`
                  : ""
              }
            </form>

            <button id="btn-vpn-pill" class="vpn-pill ${vpn.phase}" title="校园网 VPN 状态（点击管理）">
              <span class="vpn-dot"></span>
              <span class="vpn-pill-text">${escapeHtml(pillInfo)}</span>
            </button>

            <button id="btn-theme-toggle" class="nav-icon-btn" title="切换浅色 / 暗色主题（当前：${
              resolvedTheme === "dark" ? "暗色" : "浅色"
            }）">
              ${resolvedTheme === "dark" ? icons.sun : icons.moon}
            </button>

            <button id="btn-logs" class="nav-icon-btn" title="运行日志与故障排查">
              ${icons.terminal}
              ${
                this.logsSnapshot.error_count > 0
                  ? `<span class="badge-dot">${
                      this.logsSnapshot.error_count > 99
                        ? "99"
                        : this.logsSnapshot.error_count
                    }</span>`
                  : ""
              }
            </button>

            <button id="btn-downloads" class="nav-icon-btn desktop-only" title="下载内容">${icons.download}</button>
            <button id="btn-settings" class="nav-icon-btn" title="设置与连接管理">${icons.moreVertical}</button>
          </div>

          <div class="bookmarks-bar">
            ${this.bookmarks
              .map(
                (bm) => `
                <button class="bookmark-chip" data-open-url="${escapeHtml(bm.url)}" title="${escapeHtml(bm.url)}">
                  ${bm.campus_intranet ? icons.campus : icons.globe}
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
              <span class="reconnect-banner-msg">
                ${icons.alertTriangle}
                <span>校园网连接中断（${escapeHtml(vpn.last_error)}）— 正在自动重连 https://vpn1.sit.edu.cn（第 ${vpn.attempt} 次${
                  vpn.next_retry_in_secs > 0
                    ? `，${vpn.next_retry_in_secs}s 后重试`
                    : ""
                }）</span>
              </span>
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
          <button id="m-btn-back" class="nav-icon-btn" title="后退">${icons.back}</button>
          <button id="m-btn-forward" class="nav-icon-btn" title="前进">${icons.forward}</button>
          <button id="m-btn-home" class="nav-icon-btn" title="主页">${icons.home}</button>
          <button id="m-btn-tabs" class="nav-icon-btn" title="标签页">
            <span class="mobile-tab-badge">
              ${icons.tabsSquare}
              <span class="mobile-tab-num">${this.tabsState.tabs.length}</span>
            </span>
          </button>
          <button id="m-btn-reload" class="nav-icon-btn" title="刷新">${icons.reload}</button>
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
        return "连接中…";
      case "awaiting_captcha":
        return "待输验证码";
      case "reconnecting":
        return vpn.next_retry_in_secs > 0
          ? `重连中 (${vpn.next_retry_in_secs}s)`
          : "自动重连中…";
      case "auth_failed":
        return "认证失败";
      case "needs_credentials":
      default:
        return "未连接 VPN";
    }
  }

  private renderNewTabDashboard(): string {
    const vpn = this.status.vpn;
    const isConnected = vpn.phase === "connected";
    return `
      <div class="newtab-page">
        <h1 class="ntp-wordmark">EchoBrowser</h1>
        <p class="ntp-subtitle">
          上海应用技术大学校园内网浏览器 · 内置智能分流（仅校内走 VPN）
        </p>

        <form id="hero-search-form" class="ntp-search">
          ${icons.search}
          <input
            id="hero-search-input"
            type="text"
            autocomplete="off"
            placeholder="输入 *.sit.edu.cn 校内网址、内网 IP 或搜索关键词"
          />
        </form>

        <div class="ntp-shortcuts">
          ${this.bookmarks
            .map(
              (bm) => `
              <button class="ntp-tile" data-open-url="${escapeHtml(bm.url)}" title="${escapeHtml(bm.url)}">
                <span class="ntp-tile-icon">
                  ${bm.campus_intranet ? icons.campus : icons.globe}
                </span>
                <span class="ntp-tile-title">${escapeHtml(bm.title)}</span>
              </button>
            `
            )
            .join("")}
        </div>

        <div class="ntp-status-strip">
          <span class="ntp-status-item">
            ${icons.shield}
            <span>${
              isConnected
                ? `已连接 ${this.status.server_url} (${vpn.client_ip})`
                : `未连接校园内网（网关 ${this.status.server_url}）`
            }</span>
          </span>
          <span class="ntp-status-item">
            <span>VPN ${this.status.traffic.vpn_connections} / 直连 ${
      this.status.traffic.direct_connections
    } · ↑ ${formatBytes(this.status.traffic.bytes_uploaded)} ↓ ${formatBytes(
      this.status.traffic.bytes_downloaded
    )}</span>
          </span>
        </div>
      </div>
    `;
  }

  private renderActiveModal(): string {
    if (this.status.vpn.phase === "awaiting_captcha") {
      const cap = this.status.vpn;
      return `
        <div class="modal-backdrop" id="captcha-modal">
          <div class="modal-card">
            <div class="modal-header-row">
              <h2 class="modal-title">图形验证码校验</h2>
            </div>
            <p class="modal-desc">
              网关 <strong>https://vpn1.sit.edu.cn</strong> 要求账号 <strong>${escapeHtml(
                cap.username
              )}</strong> 输入验证码：
            </p>
            <div class="captcha-preview">
              <img src="${escapeHtml(cap.image_data_url)}" alt="VPN 图形验证码" />
            </div>
            ${
              this.captchaForm.error
                ? `<div class="error-alert">${icons.alertTriangle}<span>${escapeHtml(
                    this.captchaForm.error
                  )}</span></div>`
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
                <button type="button" id="btn-captcha-cancel" class="secondary-btn">取消</button>
                <button type="submit" class="primary-btn" ${
                  this.captchaForm.submitting ? "disabled" : ""
                }>${this.captchaForm.submitting ? "验证中…" : "验证并连接"}</button>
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
            <div class="modal-header-row">
              <h2 class="modal-title">连接上海应技大校园内网</h2>
            </div>
            <p class="modal-desc">
              输入学号/工号与密码登录校园网 VPN。断线后自动在后台重连，关闭浏览器即自动退出。
            </p>

            <div class="fixed-server-box">
              <span>VPN 服务端（固定）</span>
              <span class="fixed-server-url">${icons.lock}<span>https://vpn1.sit.edu.cn</span></span>
            </div>

            ${
              this.loginForm.error
                ? `<div class="error-alert">${icons.alertTriangle}<span>${escapeHtml(
                    this.loginForm.error
                  )}</span></div>`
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
                  placeholder="请输入学号或工号"
                  value="${escapeHtml(this.loginForm.username)}"
                  required
                />
              </div>

              <div class="field-group">
                <label class="field-label" for="login-password">统一身份认证 / 校园网密码</label>
                <input
                  id="login-password"
                  class="field-input"
                  type="password"
                  autocomplete="current-password"
                  placeholder="${
                    hasSavedPwd
                      ? "已加密保存密码（留空可直接使用）"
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

              <div class="modal-footer-split">
                <button type="button" id="btn-open-logs-from-modal" class="text-link-btn">
                  ${icons.terminal}
                  <span>运行日志</span>
                </button>
                <div style="display:flex;gap:8px">
                  <button type="button" id="btn-login-skip" class="secondary-btn">暂不连接</button>
                  <button type="submit" id="btn-login-submit" class="primary-btn" ${
                    this.loginForm.submitting ? "disabled" : ""
                  }>${
        this.loginForm.submitting ? "正在连接…" : "登录并连接"
      }</button>
                </div>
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
            <div class="modal-header-row">
              <h2 class="modal-title">设置与连接详情</h2>
              <button type="button" id="btn-close-overlay" class="nav-icon-btn" title="关闭">${icons.close}</button>
            </div>
            <p class="modal-desc">
              平台：<strong>${escapeHtml(
                this.platform.toUpperCase()
              )}</strong> · 代理隔离：<strong>${escapeHtml(
        this.proxyMechanism
      )}</strong>
            </p>

            <div class="fixed-server-box">
              <span>VPN 服务端（固定）</span>
              <span class="fixed-server-url">${icons.lock}<span>https://vpn1.sit.edu.cn</span></span>
            </div>

            <div class="drawer-list">
              <div class="drawer-row">
                <span>外观主题</span>
                <div class="theme-segmented" role="group" aria-label="外观主题">
                  <button type="button" class="theme-seg-btn ${
                    this.themeMode === "light" ? "active" : ""
                  }" data-set-theme="light">${icons.sun}<span>浅色</span></button>
                  <button type="button" class="theme-seg-btn ${
                    this.themeMode === "dark" ? "active" : ""
                  }" data-set-theme="dark">${icons.moon}<span>暗色</span></button>
                  <button type="button" class="theme-seg-btn ${
                    this.themeMode === "system" ? "active" : ""
                  }" data-set-theme="system">${icons.monitor}<span>自动</span></button>
                </div>
              </div>

              <div class="drawer-row">
                <span>当前隧道状态</span>
                <strong>${escapeHtml(this.getVpnPillSummary())}</strong>
              </div>

              ${
                vpn.phase === "connected"
                  ? `
                <div class="drawer-row">
                  <span>已下发内网路由</span>
                  <span>域名 ${vpn.domain_rules_count} 条 / IP 段 ${vpn.ip_rules_count} 条（重连 ${vpn.reconnect_count} 次）</span>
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
                <button id="btn-toggle-routing" class="secondary-btn" style="height:28px;padding:0 10px;font-size:12px">
                  ${
                    this.status.routing_mode === "smart_split"
                      ? "仅校内走 VPN（智能分流）"
                      : "所有流量走 VPN（全局）"
                  }
                </button>
              </div>

              <div class="drawer-row">
                <span>故障排查与运行日志</span>
                <button type="button" id="btn-open-logs-from-modal" class="secondary-btn" style="height:28px;padding:0 10px;font-size:12px">
                  ${icons.terminal}
                  <span>查看日志 (${this.logsSnapshot.entries.length})</span>
                </button>
              </div>
            </div>

            <div class="modal-actions">
              <button type="button" id="btn-open-login-panel" class="secondary-btn">账号密码设置</button>
              ${
                vpn.phase === "connected" ||
                vpn.phase === "connecting" ||
                vpn.phase === "reconnecting"
                  ? `<button type="button" id="btn-logout-vpn" class="secondary-btn" style="color:var(--status-red)">断开连接</button>`
                  : ""
              }
              <button type="button" id="btn-clear-creds" class="secondary-btn">清除已存密码</button>
            </div>
          </div>
        </div>
      `;
    }

    if (this.activeOverlay === "logs") {
      const kw = this.logKeyword.trim().toLowerCase();
      const visibleLogs = this.logsSnapshot.entries.filter((e) => {
        if (this.logLevelFilter === "ERROR" && e.level !== "ERROR") return false;
        if (
          this.logLevelFilter === "WARN" &&
          e.level !== "WARN" &&
          e.level !== "ERROR"
        ) {
          return false;
        }
        if (this.logLevelFilter === "INFO" && e.level !== "INFO") return false;
        if (this.logLevelFilter === "DEBUG" && e.level !== "DEBUG") return false;
        if (kw) {
          const hay = `${e.time_text} ${e.level} ${e.target} ${e.message}`.toLowerCase();
          return hay.includes(kw);
        }
        return true;
      });

      const levels: Array<{ id: LogLevelFilter; label: string }> = [
        { id: "ALL", label: `全部 (${this.logsSnapshot.entries.length})` },
        { id: "ERROR", label: `错误 (${this.logsSnapshot.error_count})` },
        {
          id: "WARN",
          label: `警告+ (${
            this.logsSnapshot.warn_count + this.logsSnapshot.error_count
          })`,
        },
        { id: "INFO", label: "信息" },
        { id: "DEBUG", label: "调试" },
      ];

      return `
        <div class="modal-backdrop" id="logs-modal">
          <div class="modal-card wide">
            <div class="modal-header-row">
              <h2 class="modal-title">运行日志与故障诊断</h2>
              <button type="button" id="btn-close-overlay" class="nav-icon-btn" title="关闭">${icons.close}</button>
            </div>
            <p class="modal-desc">
              实时记录 VPN 握手、自动重连、代理分流及 WebView 状态（敏感凭据已自动脱敏，保留上次会话尾部日志以便排查闪退）。
            </p>

            ${
              this.logsSnapshot.log_file_path
                ? `<div class="log-path-bar selectable-text" title="本地持久化日志文件路径">日志文件：${escapeHtml(
                    this.logsSnapshot.log_file_path
                  )}</div>`
                : ""
            }

            <div class="logs-toolbar">
              <div class="log-filter-pills">
                ${levels
                  .map(
                    (lv) => `
                  <button type="button" class="log-filter-btn ${
                    this.logLevelFilter === lv.id ? "active" : ""
                  }" data-log-level="${lv.id}">${escapeHtml(lv.label)}</button>
                `
                  )
                  .join("")}
              </div>
              <input
                id="log-keyword-input"
                class="log-search-input"
                type="text"
                placeholder="搜索日志关键字…"
                value="${escapeHtml(this.logKeyword)}"
              />
            </div>

            <div id="log-console-box" class="log-console-box selectable-text">
              ${
                visibleLogs.length === 0
                  ? `<div style="color:var(--text-muted);padding:12px 4px">当前筛选条件下暂无日志记录</div>`
                  : visibleLogs
                      .map(
                        (entry) => `
                      <div class="log-line">
                        <span class="log-ts">${escapeHtml(entry.time_text)}</span>
                        <span class="log-lvl ${escapeHtml(entry.level)}">[${escapeHtml(
                          entry.level
                        )}]</span>
                        <span class="log-target">${escapeHtml(entry.target)}</span>
                        <span class="log-msg">${escapeHtml(entry.message)}</span>
                      </div>
                    `
                      )
                      .join("")
              }
            </div>

            <div class="modal-footer-split">
              <span style="font-size:12px;color:var(--status-green)">${escapeHtml(
                this.logCopyNotice
              )}</span>
              <div style="display:flex;flex-wrap:wrap;gap:8px">
                <button type="button" id="btn-logs-refresh" class="secondary-btn">
                  ${icons.reload}
                  <span>刷新</span>
                </button>
                <button type="button" id="btn-logs-clear" class="secondary-btn">
                  ${icons.trash}
                  <span>清空</span>
                </button>
                <button type="button" id="btn-logs-export" class="secondary-btn">
                  ${icons.download}
                  <span>导出 .log</span>
                </button>
                <button type="button" id="btn-logs-copy" class="primary-btn">
                  ${icons.copy}
                  <span>复制诊断报告</span>
                </button>
              </div>
            </div>
          </div>
        </div>
      `;
    }

    if (this.activeOverlay === "downloads") {
      return `
        <div class="modal-backdrop" id="downloads-modal">
          <div class="modal-card">
            <div class="modal-header-row">
              <h2 class="modal-title">下载内容</h2>
              <button type="button" id="btn-close-overlay" class="nav-icon-btn" title="关闭">${icons.close}</button>
            </div>
            <p class="modal-desc">通过 EchoBrowser 下载的校内课件与文件：</p>
            <div class="drawer-list">
              ${
                this.downloads.length === 0
                  ? `<div class="drawer-row"><span style="color:var(--text-muted)">暂无下载记录</span></div>`
                  : this.downloads
                      .map((d) => {
                        const statusHtml =
                          d.status === "completed"
                            ? `<span style="display:inline-flex;align-items:center;gap:4px;color:var(--status-green)">${icons.checkCircle}<span>已完成</span></span>`
                            : d.status === "failed"
                            ? `<span style="display:inline-flex;align-items:center;gap:4px;color:var(--status-red)">${icons.alertTriangle}<span>失败</span></span>`
                            : `<span style="display:inline-flex;align-items:center;gap:4px;color:var(--status-amber)">${icons.clock}<span>下载中</span></span>`;
                        return `
                        <div class="drawer-row">
                          <div style="overflow:hidden">
                            <div style="font-weight:500">${escapeHtml(d.file_name)}</div>
                            <div style="font-size:11px;color:var(--text-muted);overflow:hidden;text-overflow:ellipsis">${escapeHtml(
                              d.save_path
                            )}</div>
                          </div>
                          ${statusHtml}
                        </div>
                      `;
                      })
                      .join("")
              }
            </div>
          </div>
        </div>
      `;
    }

    if (this.activeOverlay === "mobile_tabs") {
      return `
        <div class="modal-backdrop" id="mobile-tabs-modal">
          <div class="modal-card">
            <div class="modal-header-row">
              <h2 class="modal-title">标签页 (${this.tabsState.tabs.length})</h2>
              <button type="button" id="btn-close-overlay" class="nav-icon-btn" title="关闭">${icons.close}</button>
            </div>
            <p class="modal-desc">切换或新建浏览标签页：</p>
            <div class="drawer-list">
              ${this.tabsState.tabs
                .map(
                  (t) => `
                  <div class="drawer-row" data-switch-tab="${escapeHtml(t.id)}">
                    <div style="overflow:hidden;flex:1">
                      <div style="font-weight:500">${escapeHtml(
                        t.title || "新标签页"
                      )}</div>
                      <div style="font-size:11px;color:var(--text-muted);overflow:hidden;text-overflow:ellipsis">${escapeHtml(
                        t.url
                      )}</div>
                    </div>
                    <button class="nav-icon-btn" data-close-tab="${escapeHtml(
                      t.id
                    )}" title="关闭标签页">${icons.close}</button>
                  </div>
                `
                )
                .join("")}
            </div>
            <div class="modal-actions">
              <button type="button" id="btn-mobile-new-tab" class="primary-btn">${icons.plus}<span>新建标签页</span></button>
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

    // Quick Light/Dark toggle on toolbar
    bindNav("#btn-theme-toggle", () => {
      const nextTheme: ThemeMode =
        this.getResolvedTheme() === "dark" ? "light" : "dark";
      this.setThemeMode(nextTheme);
    });

    // Segmented theme buttons in Settings
    this.root
      .querySelectorAll<HTMLElement>("[data-set-theme]")
      .forEach((btn) => {
        btn.addEventListener("click", () => {
          const m = btn.dataset.setTheme as ThemeMode | undefined;
          if (m === "light" || m === "dark" || m === "system") {
            this.setThemeMode(m);
          }
        });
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

    // Bookmark chips & shortcut tiles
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

    const openLogsOverlay = () => {
      this.logCopyNotice = "";
      this.activeOverlay = "logs";
      this.render();
      void this.refreshLogsFromBackend().then(() => {
        const box = this.root.querySelector<HTMLElement>("#log-console-box");
        if (box) {
          box.scrollTop = box.scrollHeight;
        }
      });
    };

    bindNav("#btn-logs", openLogsOverlay);
    bindNav("#btn-open-logs-from-modal", openLogsOverlay);

    bindNav("#btn-reconnect-now", () => {
      void echoApi.reconnectNow();
    });

    bindNav("#btn-close-overlay", () => {
      this.activeOverlay = null;
      this.render();
    });

    // Diagnostic Logs modal bindings
    this.root
      .querySelectorAll<HTMLElement>("[data-log-level]")
      .forEach((btn) => {
        btn.addEventListener("click", () => {
          const lv = btn.dataset.logLevel as LogLevelFilter | undefined;
          if (lv) {
            this.logLevelFilter = lv;
            this.render();
          }
        });
      });

    const logKwInput =
      this.root.querySelector<HTMLInputElement>("#log-keyword-input");
    logKwInput?.addEventListener("input", () => {
      this.logKeyword = logKwInput.value;
      this.renderPreservingFocus();
    });

    bindNav("#btn-logs-refresh", () => {
      void this.refreshLogsFromBackend();
    });

    bindNav("#btn-logs-clear", () => {
      void echoApi.clearLogs().then((snap) => {
        this.logsSnapshot = snap;
        this.logCopyNotice = "日志已清空";
        this.render();
      });
    });

    bindNav("#btn-logs-copy", () => {
      void echoApi.exportDiagnosticReport().then(async (report) => {
        try {
          await navigator.clipboard.writeText(report);
          this.logCopyNotice = "已复制完整诊断报告到剪贴板";
        } catch {
          this.logCopyNotice = "剪贴板不可用，请直接长按/选中日志复制或导出文件";
        }
        this.render();
      });
    });

    bindNav("#btn-logs-export", () => {
      void echoApi.exportDiagnosticReport().then((report) => {
        const blob = new Blob([report], { type: "text/plain;charset=utf-8" });
        const objUrl = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = objUrl;
        a.download = `echobrowser-diagnostics-${Date.now()}.log`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(objUrl), 2000);
        this.logCopyNotice = "已触发诊断日志文件下载";
        this.render();
      });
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
