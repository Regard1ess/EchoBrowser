import { icons } from "./icons";
import { echoApi } from "./ipc";
import type {
  BookmarkItem,
  BootstrapPayload,
  BrowserTabSnapshot,
  DownloadRecord,
  EchoStatusSnapshot,
  HistoryItem,
  LogEntry,
  LogLevelFilter,
  LogsSnapshotPayload,
  TabsStatePayload,
  TerminalPane,
  ThemeMode,
  WindowStatePayload,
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

function formatHistoryTime(timestampMs: number): string {
  if (!timestampMs) return "";
  const d = new Date(timestampMs);
  const now = new Date();
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  if (
    d.getFullYear() === now.getFullYear() &&
    d.getMonth() === now.getMonth() &&
    d.getDate() === now.getDate()
  ) {
    return `今天 ${hh}:${mm}`;
  }
  const mo = String(d.getMonth() + 1).padStart(2, "0");
  const da = String(d.getDate()).padStart(2, "0");
  return `${mo}-${da} ${hh}:${mm}`;
}

type ActiveOverlay =
  | null
  | "login"
  | "terminal"
  | "more"
  | "downloads"
  | "mobile_tabs"
  | "edit_bookmark";

type ContextMenuState =
  | {
      kind: "bookmark";
      x: number;
      y: number;
      title: string;
      url: string;
    }
  | {
      kind: "download";
      x: number;
      y: number;
      url: string;
    };

export class EchoBrowserController {
  private root: HTMLElement;
  private platform: BootstrapPayload["platform"] = "macos";
  private isMobile = false;
  private windowState: WindowStatePayload = {
    is_maximized: false,
    is_fullscreen: false,
  };
  private status!: EchoStatusSnapshot;
  private tabsState!: TabsStatePayload;
  private bookmarks: BookmarkItem[] = [];
  private history: HistoryItem[] = [];
  private downloads: DownloadRecord[] = [];

  private themeMode: ThemeMode = "system";
  private mediaQuery: MediaQueryList | null = null;

  private terminalPane: TerminalPane = "connection";
  private shouldAnimateTerminalPane = false;
  private terminalPaneTransition: "zoom-in" | "zoom-out" | null = null;
  private lastAnimatedOverlay: ActiveOverlay = null;
  private lastCreatedTabId: string | null = null;

  private logsSnapshot: LogsSnapshotPayload = {
    entries: [],
    log_file_path: "",
    error_count: 0,
    warn_count: 0,
  };
  private logLevelFilter: LogLevelFilter = "ALL";
  private logKeyword = "";
  private logCopyNotice = "";
  private logScrollTop = 0;
  private logStickToBottom = true;
  private logsScrollInitialized = false;

  private historyKeyword = "";
  private contextMenu: ContextMenuState | null = null;
  private downloadCopyNotice = "";
  private editBookmarkForm = {
    originalUrl: "",
    title: "",
    url: "",
    error: "",
  };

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

  // Guard Chinese/CJK IME composition so input DOM nodes are never recreated or overwritten mid-composition
  private isImeComposing = false;
  private pendingRenderAfterComposition = false;

  constructor(root: HTMLElement) {
    this.root = root;
    this.initTheme();
    this.initImeCompositionGuards();
  }

  private initImeCompositionGuards(): void {
    this.root.addEventListener(
      "compositionstart",
      () => {
        this.isImeComposing = true;
      },
      true
    );

    this.root.addEventListener(
      "compositionend",
      (ev) => {
        this.isImeComposing = false;
        const target = ev.target;
        if (target instanceof HTMLInputElement) {
          this.syncInputValueAfterComposition(target);
        }
        if (this.pendingRenderAfterComposition) {
          this.pendingRenderAfterComposition = false;
          this.renderPreservingFocus();
        }
      },
      true
    );

    // Prevent Enter key during IME candidate confirmation from submitting forms
    this.root.addEventListener(
      "keydown",
      (ev) => {
        if (
          ev.key === "Enter" &&
          (ev.isComposing || ev.keyCode === 229 || this.isImeComposing)
        ) {
          ev.preventDefault();
          ev.stopPropagation();
        }
      },
      true
    );
  }

  private syncInputValueAfterComposition(input: HTMLInputElement): void {
    switch (input.id) {
      case "omnibox-input":
        this.omniboxDraft = input.value;
        break;
      case "login-username":
        this.loginForm.username = input.value;
        break;
      case "login-password":
        this.loginForm.password = input.value;
        break;
      case "captcha-code-input":
        this.captchaForm.code = input.value;
        break;
      case "log-keyword-input":
        this.logKeyword = input.value;
        this.updateLogConsoleDom({ preserveScroll: false });
        break;
      case "history-search-input":
        this.historyKeyword = input.value;
        this.updateHistoryListDom();
        break;
      default:
        break;
    }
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
    if (
      typeof window !== "undefined" &&
      typeof window.matchMedia === "function"
    ) {
      this.mediaQuery = window.matchMedia("(prefers-color-scheme: dark)");
      this.mediaQuery.addEventListener?.("change", () => {
        if (this.themeMode === "system") {
          this.applyResolvedTheme();
          if (this.status) {
            this.safeRenderPreservingFocus();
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
      this.safeRenderPreservingFocus();
    }
  }

  private applyResolvedTheme(): void {
    const resolved = this.getResolvedTheme();
    document.documentElement.setAttribute("data-theme", resolved);
  }

  async mount(): Promise<void> {
    const boot = await echoApi.bootstrap();
    this.platform = boot.platform;
    this.isMobile = Boolean(boot.is_mobile);
    this.windowState = boot.window_state ?? {
      is_maximized: false,
      is_fullscreen: false,
    };
    this.status = boot.status;
    this.tabsState = boot.tabs_state;
    this.bookmarks = boot.bookmarks;
    this.history = boot.history ?? [];
    this.downloads = boot.downloads;
    this.logsSnapshot.log_file_path = boot.log_file_path || "";

    const initialLogs = await echoApi.getLogs("ALL", 600).catch(() => null);
    if (initialLogs) {
      this.logsSnapshot = initialLogs;
    }

    this.syncLoginFormFromStatus(true);
    if (this.status.vpn.phase === "needs_credentials") {
      this.openOverlay("login");
    }

    this.render();
    this.setupListeners();
  }

  private openOverlay(next: ActiveOverlay): void {
    if (this.activeOverlay !== next) {
      this.lastAnimatedOverlay = null;
      this.downloadCopyNotice = "";
    }
    this.contextMenu = null;
    this.activeOverlay = next;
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
      this.openOverlay("login");
    }
  }

  private setupListeners(): void {
    void echoApi.onStatusChanged((nextStatus) => {
      const prevPhase = this.status.vpn.phase;
      this.status = nextStatus;

      if (
        nextStatus.vpn.phase === "connected" &&
        this.activeOverlay === "login" &&
        (prevPhase !== "connected" || this.loginForm.submitting)
      ) {
        this.openOverlay(null);
        this.loginForm.submitting = false;
        this.loginForm.error = "";
        this.safeRenderPreservingFocus();
        return;
      }

      if (
        nextStatus.vpn.phase === "auth_failed" &&
        prevPhase !== "auth_failed"
      ) {
        this.loginForm.submitting = false;
        this.loginForm.error = nextStatus.vpn.message;
        this.openOverlay("login");
        this.safeRenderPreservingFocus();
        return;
      }

      if (nextStatus.vpn.phase === "awaiting_captcha") {
        if (this.captchaForm.captchaId !== nextStatus.vpn.captcha_id) {
          this.captchaForm = {
            captchaId: nextStatus.vpn.captcha_id,
            code: "",
            submitting: false,
            error: "",
          };
          this.safeRenderPreservingFocus();
          return;
        }
      }

      // If VPN phase is unchanged (e.g. 3s background traffic counter tick), update metrics surgically
      // without rebuilding DOM, disrupting IME input, or resetting scroll positions!
      if (prevPhase === nextStatus.vpn.phase) {
        this.updateStatusMetricsInPlace();
        return;
      }

      this.safeRenderPreservingFocus();
    });

    void echoApi.onTabsChanged((nextTabs) => {
      this.tabsState = nextTabs;
      if (!this.isImeComposing) {
        this.omniboxDraft = null;
      }
      this.safeRenderPreservingFocus();
    });

    void echoApi.onHistoryChanged((items) => {
      this.history = items;
      if (this.activeOverlay === "more") {
        this.updateHistoryListDom();
      }
    });

    void echoApi.onDownloadsChanged((nextDownloads) => {
      this.downloads = nextDownloads;
      if (this.activeOverlay === "downloads") {
        this.safeRenderPreservingFocus();
      }
    });

    void echoApi.onWindowStateChanged((ws) => {
      const changed =
        ws.is_maximized !== this.windowState.is_maximized ||
        ws.is_fullscreen !== this.windowState.is_fullscreen;
      this.windowState = ws;
      if (changed) {
        this.updateWindowChromeInPlace();
      }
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
      this.updateErrorBadgesInPlace();
      if (this.activeOverlay === "terminal" && this.terminalPane === "logs") {
        this.updateLogConsoleDom({ preserveScroll: true });
      }
    });

    void echoApi.onShortcut((action) => {
      this.handleShortcutAction(action);
    });

    window.addEventListener("keydown", (ev) => {
      if (!this.root.isConnected || this.isImeComposing) return;
      if (ev.altKey || ev.shiftKey) return;

      const isMac = this.platform === "macos";
      const isTauri =
        "__TAURI_INTERNALS__" in window || "__TAURI__" in window;

      // On macOS Tauri desktop, native menu accelerators handle Cmd+T/W/Y/J/Q globally;
      // in non-Tauri/test environments handle metaKey here too.
      if (isMac) {
        if (isTauri || !ev.metaKey || ev.ctrlKey) return;
        const k = ev.key.toLowerCase();
        if (k === "t") {
          ev.preventDefault();
          this.handleShortcutAction("new-tab");
        } else if (k === "w") {
          ev.preventDefault();
          this.handleShortcutAction("close-tab");
        } else if (k === "y") {
          ev.preventDefault();
          this.handleShortcutAction("open-history");
        } else if (k === "j") {
          ev.preventDefault();
          this.handleShortcutAction("open-downloads");
        }
        return;
      }

      // Windows / Linux: Ctrl+T, Ctrl+W, Ctrl+H, Ctrl+J, Ctrl+R
      if (!ev.ctrlKey || ev.metaKey) return;
      const k = ev.key.toLowerCase();
      if (k === "t") {
        ev.preventDefault();
        this.handleShortcutAction("new-tab");
      } else if (k === "w") {
        ev.preventDefault();
        this.handleShortcutAction("close-tab");
      } else if (k === "h") {
        ev.preventDefault();
        this.handleShortcutAction("open-history");
      } else if (k === "j") {
        ev.preventDefault();
        this.handleShortcutAction("open-downloads");
      } else if (k === "r") {
        ev.preventDefault();
        this.handleShortcutAction("reload-tab");
      }
    });

    window.addEventListener("resize", () => this.syncNativeViewportInset());
  }

  private handleShortcutAction(action: string): void {
    const tab = this.activeTab();
    switch (action) {
      case "new-tab": {
        this.openOverlay(null);
        this.omniboxDraft = null;
        const prevIds = new Set(this.tabsState.tabs.map((t) => t.id));
        void echoApi.createTab().then((next) => {
          const added = next.tabs.find((t) => !prevIds.has(t.id));
          this.lastCreatedTabId = added?.id ?? next.active_tab_id;
          this.tabsState = next;
          this.render();
          this.root.querySelector<HTMLInputElement>("#omnibox-input")?.focus();
        });
        break;
      }
      case "close-tab": {
        if (!tab) return;
        this.openOverlay(null);
        this.omniboxDraft = null;
        void echoApi.closeTab(tab.id).then((next) => {
          this.tabsState = next;
          this.render();
        });
        break;
      }
      case "reload-tab": {
        if (!tab) return;
        void echoApi.tabAction(tab.id, "reload");
        break;
      }
      case "open-history": {
        this.openOverlay("more");
        this.render();
        this.root
          .querySelector<HTMLInputElement>("#history-search-input")
          ?.focus();
        void echoApi.listHistory().then((items) => {
          this.history = items;
          if (this.activeOverlay === "more") {
            this.updateHistoryListDom();
          }
        });
        break;
      }
      case "open-downloads": {
        this.openOverlay("downloads");
        this.render();
        break;
      }
      default:
        break;
    }
  }

  private safeRenderPreservingFocus(): void {
    if (this.isImeComposing) {
      this.pendingRenderAfterComposition = true;
      return;
    }
    this.renderPreservingFocus();
  }

  private updateStatusMetricsInPlace(): void {
    const pill = this.root.querySelector<HTMLElement>("#btn-vpn-pill");
    if (pill) {
      pill.className = `vpn-pill ${this.status.vpn.phase}`;
      const pillText = pill.querySelector<HTMLElement>(".vpn-pill-text");
      if (pillText) {
        pillText.textContent = this.getVpnPillSummary();
      }
    }

    const ntpTraffic = this.root.querySelector<HTMLElement>("#ntp-traffic-summary");
    if (ntpTraffic) {
      ntpTraffic.textContent = this.formatTrafficSummaryText();
    }

    const ntpGateway = this.root.querySelector<HTMLElement>("#ntp-gateway-summary");
    if (ntpGateway) {
      const vpn = this.status.vpn;
      ntpGateway.textContent =
        vpn.phase === "connected"
          ? `已连接 ${this.status.server_url}`
          : `未连接校园内网（网关 ${this.status.server_url}）`;
    }

    const termStatus = this.root.querySelector<HTMLElement>(
      "#terminal-tunnel-status"
    );
    if (termStatus) {
      termStatus.textContent = this.getVpnPillSummary();
    }

    const termTraffic = this.root.querySelector<HTMLElement>(
      "#terminal-traffic-summary"
    );
    if (termTraffic) {
      termTraffic.textContent = this.formatTrafficSummaryText();
    }
  }

  private updateWindowChromeInPlace(): void {
    const macSpacer = this.root.querySelector<HTMLElement>(
      ".macos-traffic-spacer"
    );
    if (macSpacer) {
      macSpacer.classList.toggle("fullscreen", this.windowState.is_fullscreen);
    }
    const maxBtn = this.root.querySelector<HTMLButtonElement>("#btn-win-max");
    if (maxBtn) {
      maxBtn.title = this.windowState.is_maximized ? "向下还原" : "最大化";
      maxBtn.setAttribute("aria-label", maxBtn.title);
      maxBtn.innerHTML = this.windowState.is_maximized
        ? icons.winRestore
        : icons.winMaximize;
    }
  }

  private updateErrorBadgesInPlace(): void {
    const errCount = this.logsSnapshot.error_count;
    const termBtn = this.root.querySelector<HTMLElement>("#btn-terminal");
    if (termBtn) {
      const existing = termBtn.querySelector<HTMLElement>(".badge-dot");
      if (errCount > 0) {
        const text = errCount > 99 ? "99" : String(errCount);
        if (existing) {
          existing.textContent = text;
        } else {
          const span = document.createElement("span");
          span.className = "badge-dot";
          span.textContent = text;
          termBtn.appendChild(span);
        }
      } else if (existing) {
        existing.remove();
      }
    }

    const paneBadgeWrap = this.root.querySelector<HTMLElement>(
      "#terminal-logs-tab-btn"
    );
    if (paneBadgeWrap) {
      const existing = paneBadgeWrap.querySelector<HTMLElement>(".pane-badge");
      if (errCount > 0) {
        const text = errCount > 99 ? "99" : String(errCount);
        if (existing) {
          existing.textContent = text;
        } else {
          const span = document.createElement("span");
          span.className = "pane-badge";
          span.textContent = text;
          paneBadgeWrap.appendChild(span);
        }
      } else if (existing) {
        existing.remove();
      }
    }
  }

  private captureCurrentLogScroll(): {
    scrollTop: number;
    wasAtBottom: boolean;
  } {
    const box = this.root.querySelector<HTMLElement>("#log-console-box");
    if (box) {
      const dist = box.scrollHeight - box.scrollTop - box.clientHeight;
      const wasAtBottom =
        box.scrollHeight <= box.clientHeight ? this.logStickToBottom : dist <= 24;
      this.logScrollTop = box.scrollTop;
      this.logStickToBottom = wasAtBottom;
    }
    return {
      scrollTop: this.logScrollTop,
      wasAtBottom: this.logStickToBottom,
    };
  }

  private restoreLogScroll(
    box: HTMLElement,
    saved: { scrollTop: number; wasAtBottom: boolean },
    preserveExactOnRefresh = false
  ): void {
    if (!this.logsScrollInitialized) {
      box.scrollTop = box.scrollHeight;
      this.logScrollTop = box.scrollTop;
      this.logStickToBottom = true;
      this.logsScrollInitialized = true;
      return;
    }

    if (preserveExactOnRefresh) {
      if (saved.wasAtBottom && saved.scrollTop > 0) {
        box.scrollTop = box.scrollHeight;
      } else {
        box.scrollTop = saved.scrollTop;
      }
    } else if (saved.wasAtBottom) {
      box.scrollTop = box.scrollHeight;
    } else {
      box.scrollTop = saved.scrollTop;
    }
    this.logScrollTop = box.scrollTop;
  }

  private getFilteredLogs(): LogEntry[] {
    const kw = this.logKeyword.trim().toLowerCase();
    return this.logsSnapshot.entries.filter((e) => {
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
        const hay =
          `${e.time_text} ${e.level} ${e.target} ${e.message}`.toLowerCase();
        return hay.includes(kw);
      }
      return true;
    });
  }

  private renderLogLinesHtml(visibleLogs: LogEntry[]): string {
    if (visibleLogs.length === 0) {
      return `<div style="color:var(--text-muted);padding:12px 4px">当前筛选条件下暂无日志记录</div>`;
    }
    return visibleLogs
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
      .join("");
  }

  private updateLogConsoleDom(opts: {
    preserveScroll: boolean;
    preserveExactOnRefresh?: boolean;
  }): void {
    const box = this.root.querySelector<HTMLElement>("#log-console-box");
    if (!box) return;

    const saved = this.captureCurrentLogScroll();
    box.innerHTML = this.renderLogLinesHtml(this.getFilteredLogs());

    // Update filter pill counts & active state without touching #log-keyword-input
    const counts: Record<LogLevelFilter, string> = {
      ALL: `全部 (${this.logsSnapshot.entries.length})`,
      ERROR: `错误 (${this.logsSnapshot.error_count})`,
      WARN: `警告+ (${
        this.logsSnapshot.warn_count + this.logsSnapshot.error_count
      })`,
      INFO: "信息",
      DEBUG: "调试",
    };
    this.root
      .querySelectorAll<HTMLButtonElement>("[data-log-level]")
      .forEach((btn) => {
        const lv = btn.dataset.logLevel as LogLevelFilter | undefined;
        if (lv && counts[lv]) {
          btn.textContent = counts[lv];
          btn.classList.toggle("active", this.logLevelFilter === lv);
        }
      });

    const noticeEl = this.root.querySelector<HTMLElement>("#log-copy-notice");
    if (noticeEl) {
      noticeEl.textContent = this.logCopyNotice;
    }

    if (opts.preserveScroll) {
      this.restoreLogScroll(box, saved, Boolean(opts.preserveExactOnRefresh));
    }
  }

  private async refreshLogsFromBackend(): Promise<void> {
    const saved = this.captureCurrentLogScroll();
    const snap = await echoApi.getLogs("ALL", 800);
    this.logsSnapshot = snap;
    this.updateErrorBadgesInPlace();

    const box = this.root.querySelector<HTMLElement>("#log-console-box");
    if (box) {
      box.innerHTML = this.renderLogLinesHtml(this.getFilteredLogs());
      this.updateLogFilterButtonsInPlace();
      this.restoreLogScroll(box, saved, true);
    } else {
      this.safeRenderPreservingFocus();
    }
  }

  private updateLogFilterButtonsInPlace(): void {
    const counts: Record<LogLevelFilter, string> = {
      ALL: `全部 (${this.logsSnapshot.entries.length})`,
      ERROR: `错误 (${this.logsSnapshot.error_count})`,
      WARN: `警告+ (${
        this.logsSnapshot.warn_count + this.logsSnapshot.error_count
      })`,
      INFO: "信息",
      DEBUG: "调试",
    };
    this.root
      .querySelectorAll<HTMLButtonElement>("[data-log-level]")
      .forEach((btn) => {
        const lv = btn.dataset.logLevel as LogLevelFilter | undefined;
        if (lv && counts[lv]) {
          btn.textContent = counts[lv];
          btn.classList.toggle("active", this.logLevelFilter === lv);
        }
      });
  }

  private getFilteredHistory(): HistoryItem[] {
    const kw = this.historyKeyword.trim().toLowerCase();
    if (!kw) return this.history;
    return this.history.filter((item) =>
      `${item.title} ${item.url}`.toLowerCase().includes(kw)
    );
  }

  private renderHistoryItemsHtml(): string {
    const visible = this.getFilteredHistory();
    if (visible.length === 0) {
      return `<div class="history-empty">${
        this.history.length === 0
          ? "暂无浏览历史记录"
          : "未找到匹配的历史记录"
      }</div>`;
    }
    return visible
      .map((item) => {
        const timeStr = formatHistoryTime(item.visited_at_ms);
        return `
          <div class="history-item-row" data-open-history-url="${escapeHtml(
            item.url
          )}" title="${escapeHtml(item.url)}">
            <span class="history-item-icon ${
              item.campus_intranet ? "campus" : ""
            }">
              ${item.campus_intranet ? icons.campus : icons.globe}
            </span>
            <div class="history-item-main">
              <div class="history-item-title">${escapeHtml(
                item.title || item.url
              )}</div>
              <div class="history-item-meta">${
                timeStr ? `${escapeHtml(timeStr)} · ` : ""
              }${escapeHtml(item.url)}</div>
            </div>
            <button
              type="button"
              class="history-remove-btn"
              data-remove-history="${escapeHtml(item.id)}"
              title="删除此条记录"
              aria-label="删除此条记录"
            >${icons.close}</button>
          </div>
        `;
      })
      .join("");
  }

  private updateHistoryListDom(): void {
    const listBox = this.root.querySelector<HTMLElement>("#history-list-box");
    if (!listBox) return;
    const prevScroll = listBox.scrollTop;
    listBox.innerHTML = this.renderHistoryItemsHtml();
    listBox.scrollTop = prevScroll;

    const countEl = this.root.querySelector<HTMLElement>(
      "#history-count-label"
    );
    if (countEl) {
      countEl.textContent =
        this.history.length > 0 ? `(${this.history.length})` : "";
    }

    const clearBtn =
      this.root.querySelector<HTMLButtonElement>("#btn-history-clear");
    if (clearBtn) {
      clearBtn.disabled = this.history.length === 0;
    }

    this.bindHistoryListEvents(listBox);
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
    const topPx = topEl ? Math.ceil(topEl.getBoundingClientRect().height) : 116;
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
    if (this.isImeComposing) {
      this.pendingRenderAfterComposition = true;
      return;
    }

    const activeEl = document.activeElement as HTMLInputElement | null;
    const activeId =
      activeEl && this.root.contains(activeEl) ? activeEl.id || null : null;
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
    const savedLogScroll = this.captureCurrentLogScroll();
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
    const isMacDesktop = !this.isMobile && this.platform === "macos";
    const showWinControls = !this.isMobile && this.platform !== "macos";

    const omniboxLeadingHtml =
      tab.url === "echo://newtab"
        ? `<span class="omnibox-leading">${icons.search}</span>`
        : isCampus
        ? `<span class="omnibox-leading campus" title="通过校园网 VPN 隧道访问">${icons.lock}<span>校内</span></span>`
        : `<span class="omnibox-leading" title="公网直连访问">${
            tab.url.startsWith("https://") ? icons.lock : icons.globe
          }</span>`;

    const createdTabId = this.lastCreatedTabId;
    this.lastCreatedTabId = null;

    this.root.innerHTML = `
      <div class="echo-shell">
        <header id="browser-top-chrome" class="top-chrome">
          <div class="tab-strip-bar ${
            isMacDesktop ? "platform-macos" : "platform-win"
          }" data-tauri-drag-region>
            ${
              isMacDesktop
                ? `<div class="macos-traffic-spacer ${
                    this.windowState.is_fullscreen ? "fullscreen" : ""
                  }" data-tauri-drag-region aria-hidden="true"></div>`
                : ""
            }
            <div class="tabs-track" data-tauri-drag-region>
              <div class="tabs-list" role="tablist" data-tauri-drag-region>
                ${this.tabsState.tabs
                  .map((t) => {
                    const active = t.id === this.tabsState.active_tab_id;
                    const entering = t.id === createdTabId;
                    const campusTab = isLikelySitCampusUrl(t.url);
                    const tabIcon =
                      t.url === "echo://newtab"
                        ? icons.globe
                        : campusTab
                        ? icons.campus
                        : icons.globe;
                    return `
                      <div class="tab-item ${active ? "active" : ""} ${
                      entering ? "tab-enter" : ""
                    }" data-switch-tab="${escapeHtml(t.id)}" role="tab" title="${escapeHtml(
                      t.title || t.url
                    )}">
                        <span class="tab-favicon ${
                          campusTab ? "campus" : ""
                        }">${tabIcon}</span>
                        <span class="tab-title">${escapeHtml(
                          t.is_loading ? "正在加载…" : t.title || "新标签页"
                        )}</span>
                        <button class="tab-close" data-close-tab="${escapeHtml(
                          t.id
                        )}" title="关闭标签页" aria-label="关闭标签页">${
                      icons.close
                    }</button>
                      </div>
                    `;
                  })
                  .join("")}
              </div>
              <button id="btn-new-tab" class="tab-add-btn" title="新建标签页" aria-label="新建标签页">${
                icons.plus
              }</button>
              <div class="tab-drag-spacer" data-tauri-drag-region aria-hidden="true"></div>
            </div>
            ${
              showWinControls
                ? `
              <div class="win-caption-controls" role="group" aria-label="窗口控制">
                <button type="button" id="btn-win-min" class="win-caption-btn" title="最小化" aria-label="最小化">${
                  icons.winMinimize
                }</button>
                <button type="button" id="btn-win-max" class="win-caption-btn" title="${
                  this.windowState.is_maximized ? "向下还原" : "最大化"
                }" aria-label="${
                    this.windowState.is_maximized ? "向下还原" : "最大化"
                  }">${
                    this.windowState.is_maximized
                      ? icons.winRestore
                      : icons.winMaximize
                  }</button>
                <button type="button" id="btn-win-close" class="win-caption-btn win-close" title="关闭窗口" aria-label="关闭窗口">${
                  icons.winClose
                }</button>
              </div>
            `
                : ""
            }
          </div>

          <div class="nav-toolbar">
            <button id="btn-back" class="nav-icon-btn desktop-only" title="后退" ${
              !tab.can_go_back && tab.url === "echo://newtab" ? "disabled" : ""
            }>${icons.back}</button>
            <button id="btn-forward" class="nav-icon-btn desktop-only" title="前进" ${
              !tab.can_go_forward && tab.url === "echo://newtab"
                ? "disabled"
                : ""
            }>${icons.forward}</button>
            <button id="btn-reload" class="nav-icon-btn desktop-only" title="${
              tab.is_loading ? "停止" : "重新加载"
            }">${tab.is_loading ? icons.close : icons.reload}</button>
            <button id="btn-home" class="nav-icon-btn desktop-only" title="主页">${
              icons.home
            }</button>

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

            <button id="btn-vpn-pill" class="vpn-pill ${
              vpn.phase
            }" title="校园网 VPN 状态（点击管理）">
              <span class="vpn-dot"></span>
              <span class="vpn-pill-text">${escapeHtml(pillInfo)}</span>
            </button>

            <button id="btn-terminal" class="nav-icon-btn ${
              this.activeOverlay === "terminal" ? "active" : ""
            }" title="内网连接管理与运行日志">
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

            <button id="btn-downloads" class="nav-icon-btn desktop-only ${
              this.activeOverlay === "downloads" ? "active" : ""
            }" title="下载内容">${icons.download}</button>
            <button id="btn-more" class="nav-icon-btn ${
              this.activeOverlay === "more" ? "active" : ""
            }" title="菜单与历史记录">${icons.moreVertical}</button>
          </div>

          <div class="bookmarks-bar">
            ${this.bookmarks
              .map(
                (bm) => `
                <button class="bookmark-chip" data-open-url="${escapeHtml(
                  bm.url
                )}" data-bookmark-title="${escapeHtml(
                  bm.title
                )}" title="${escapeHtml(bm.url)}">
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
                <span>校园网连接中断（${escapeHtml(
                  vpn.last_error
                )}）— 正在自动重连 https://vpn1.sit.edu.cn（第 ${
                  vpn.attempt
                } 次${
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
          ${
            tab.url === "echo://newtab"
              ? this.renderNewTabDashboard()
              : this.activeOverlay !== null
                ? `
                  <div class="paused-page-placeholder">
                    <div class="paused-page-icon">${icons.globe}</div>
                    <div class="paused-page-title">${escapeHtml(
                      tab.title || tab.url
                    )}</div>
                    <div class="paused-page-url">${escapeHtml(tab.url)}</div>
                  </div>
                `
                : ""
          }
        </main>

        <footer id="mobile-bottom-bar" class="mobile-bottom-bar">
          <button id="m-btn-back" class="nav-icon-btn" title="后退">${
            icons.back
          }</button>
          <button id="m-btn-forward" class="nav-icon-btn" title="前进">${
            icons.forward
          }</button>
          <button id="m-btn-home" class="nav-icon-btn" title="主页">${
            icons.home
          }</button>
          <button id="m-btn-tabs" class="nav-icon-btn" title="标签页">
            <span class="mobile-tab-badge">
              ${icons.tabsSquare}
              <span class="mobile-tab-num">${this.tabsState.tabs.length}</span>
            </span>
          </button>
          <button id="m-btn-reload" class="nav-icon-btn" title="刷新">${
            icons.reload
          }</button>
        </footer>

        ${this.renderActiveModal()}
        ${this.renderContextMenu()}
      </div>
    `;

    this.lastAnimatedOverlay = this.activeOverlay;
    this.shouldAnimateTerminalPane = false;
    this.terminalPaneTransition = null;

    this.bindEvents();

    const logBox = this.root.querySelector<HTMLElement>("#log-console-box");
    if (logBox) {
      this.restoreLogScroll(logBox, savedLogScroll, false);
    }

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

  private formatTrafficSummaryText(): string {
    return `VPN ${this.status.traffic.vpn_connections} / 直连 ${
      this.status.traffic.direct_connections
    } · ↑ ${formatBytes(this.status.traffic.bytes_uploaded)} ↓ ${formatBytes(
      this.status.traffic.bytes_downloaded
    )}`;
  }

  private getVpnPillSummary(): string {
    const vpn = this.status.vpn;
    switch (vpn.phase) {
      case "connected":
        return "已连接校园 VPN";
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
        <p class="ntp-subtitle">上海应用技术大学校园内网浏览器</p>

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
              <button class="ntp-tile" data-open-url="${escapeHtml(
                bm.url
              )}" title="${escapeHtml(bm.url)}">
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
            <span id="ntp-gateway-summary">${
              isConnected
                ? `已连接 ${this.status.server_url}`
                : `未连接校园内网（网关 ${this.status.server_url}）`
            }</span>
          </span>
          <span class="ntp-status-item">
            <span id="ntp-traffic-summary">${escapeHtml(
              this.formatTrafficSummaryText()
            )}</span>
          </span>
        </div>
      </div>
    `;
  }

  private renderActiveModal(): string {
    const animateIn = this.activeOverlay !== this.lastAnimatedOverlay;
    const backdropAnimClass = animateIn ? "animate-in" : "";

    if (this.status.vpn.phase === "awaiting_captcha") {
      const cap = this.status.vpn;
      return `
        <div class="modal-backdrop animate-in" id="captcha-modal">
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
              <img src="${escapeHtml(
                cap.image_data_url
              )}" alt="VPN 图形验证码" />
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
                }>${
        this.captchaForm.submitting ? "验证中…" : "验证并连接"
      }</button>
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
        <div class="modal-backdrop ${backdropAnimClass}" id="login-modal" data-close-backdrop="true">
          <div class="modal-card">
            <div class="modal-header-row">
              <h2 class="modal-title">连接上海应技大校园内网</h2>
              <button type="button" id="btn-close-overlay" class="nav-icon-btn" title="关闭">${
                icons.close
              }</button>
            </div>
            <p class="modal-desc">
              输入学号/工号与密码登录校园网 VPN。断线后自动在后台重连，关闭浏览器即自动退出。
            </p>

            <div class="fixed-server-box">
              <span>VPN 服务端</span>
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
                  <span>终端与日志</span>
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

    if (this.activeOverlay === "terminal") {
      const vpn = this.status.vpn;
      const visibleLogs = this.getFilteredLogs();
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
      const paneAnimClass = this.shouldAnimateTerminalPane
        ? "animate-pane"
        : "";
      const cardZoomClass =
        this.terminalPaneTransition === "zoom-in"
          ? "pane-zoom-in"
          : this.terminalPaneTransition === "zoom-out"
            ? "pane-zoom-out"
            : "";

      return `
        <div class="modal-backdrop ${backdropAnimClass}" id="terminal-modal" data-close-backdrop="true">
          <div class="modal-card ${
            this.terminalPane === "logs" ? "wide" : ""
          } ${cardZoomClass}">
            <div class="modal-header-row">
              <h2 class="modal-title">内网连接与诊断终端</h2>
              <button type="button" id="btn-close-overlay" class="nav-icon-btn" title="关闭">${
                icons.close
              }</button>
            </div>

            <div class="pane-tabs" data-active-pane="${
              this.terminalPane
            }" role="tablist">
              <div class="pane-tabs-indicator" aria-hidden="true"></div>
              <button
                type="button"
                id="terminal-conn-tab-btn"
                class="pane-tab-btn ${
                  this.terminalPane === "connection" ? "active" : ""
                }"
                data-terminal-pane="connection"
                role="tab"
              >
                ${icons.shield}
                <span>内网连接</span>
              </button>
              <button
                type="button"
                id="terminal-logs-tab-btn"
                class="pane-tab-btn ${
                  this.terminalPane === "logs" ? "active" : ""
                }"
                data-terminal-pane="logs"
                role="tab"
              >
                ${icons.terminal}
                <span>运行日志</span>
                ${
                  this.logsSnapshot.error_count > 0
                    ? `<span class="pane-badge">${
                        this.logsSnapshot.error_count > 99
                          ? "99"
                          : this.logsSnapshot.error_count
                      }</span>`
                    : ""
                }
              </button>
            </div>

            ${
              this.terminalPane === "connection"
                ? `
              <div class="terminal-pane-body ${paneAnimClass}" id="terminal-pane-connection">
                <div class="fixed-server-box">
                  <span>VPN 服务端</span>
                  <span class="fixed-server-url">${icons.lock}<span>https://vpn1.sit.edu.cn</span></span>
                </div>

                <div class="drawer-list">
                  <div class="drawer-row">
                    <span>当前隧道状态</span>
                    <strong id="terminal-tunnel-status">${escapeHtml(
                      this.getVpnPillSummary()
                    )}</strong>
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
                    <span>实时会话流量</span>
                    <span id="terminal-traffic-summary">${escapeHtml(
                      this.formatTrafficSummaryText()
                    )}</span>
                  </div>

                  <div class="drawer-row">
                    <span>本地回环代理端口</span>
                    <span>HTTP :${this.status.http_proxy_port} / SOCKS5 :${
                    this.status.socks5_proxy_port
                  }</span>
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
            `
                : `
              <div class="terminal-pane-body ${paneAnimClass}" id="terminal-pane-logs">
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
                      }" data-log-level="${lv.id}">${escapeHtml(
                          lv.label
                        )}</button>
                    `
                      )
                      .join("")}
                  </div>
                  <input
                    id="log-keyword-input"
                    class="log-search-input"
                    type="text"
                    autocomplete="off"
                    placeholder="搜索日志关键字…"
                    value="${escapeHtml(this.logKeyword)}"
                  />
                </div>

                <div id="log-console-box" class="log-console-box selectable-text">
                  ${this.renderLogLinesHtml(visibleLogs)}
                </div>

                <div class="modal-footer-split">
                  <span id="log-copy-notice" style="font-size:12px;color:var(--status-green)">${escapeHtml(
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
            `
            }
          </div>
        </div>
      `;
    }

    if (this.activeOverlay === "more") {
      return `
        <div class="modal-backdrop popover-backdrop ${backdropAnimClass}" id="more-modal" data-close-backdrop="true">
          <div class="menu-popover-card" role="dialog" aria-label="菜单与历史记录">
            <div class="menu-section-row">
              <span class="menu-section-label">深浅外观</span>
              <div class="theme-segmented" role="group" aria-label="深浅外观">
                <button type="button" class="theme-seg-btn ${
                  this.themeMode === "light" ? "active" : ""
                }" data-set-theme="light">${icons.sun}<span>浅色</span></button>
                <button type="button" class="theme-seg-btn ${
                  this.themeMode === "dark" ? "active" : ""
                }" data-set-theme="dark">${icons.moon}<span>暗色</span></button>
                <button type="button" class="theme-seg-btn ${
                  this.themeMode === "system" ? "active" : ""
                }" data-set-theme="system">${
        icons.monitor
      }<span>自动</span></button>
              </div>
            </div>

            <div class="history-header-row">
              <span class="history-title-group">
                ${icons.history}
                <span>历史记录</span>
                <span id="history-count-label" style="font-weight:400;color:var(--text-muted)">${
                  this.history.length > 0 ? `(${this.history.length})` : ""
                }</span>
              </span>
              <button
                type="button"
                id="btn-history-clear"
                class="text-link-btn"
                ${this.history.length === 0 ? "disabled" : ""}
              >
                ${icons.trash}
                <span>清空历史</span>
              </button>
            </div>

            <div class="history-search-box">
              ${icons.search}
              <input
                id="history-search-input"
                type="text"
                autocomplete="off"
                placeholder="搜索历史记录标题或网址…"
                value="${escapeHtml(this.historyKeyword)}"
              />
            </div>

            <div id="history-list-box" class="history-list-box">
              ${this.renderHistoryItemsHtml()}
            </div>
          </div>
        </div>
      `;
    }

    if (this.activeOverlay === "downloads") {
      return `
        <div class="modal-backdrop ${backdropAnimClass}" id="downloads-modal" data-close-backdrop="true">
          <div class="modal-card">
            <div class="modal-header-row">
              <h2 class="modal-title">下载内容</h2>
              <button type="button" id="btn-close-overlay" class="nav-icon-btn" title="关闭">${
                icons.close
              }</button>
            </div>
            <p class="modal-desc">通过 EchoBrowser 下载的校内课件与文件（右键条目可复制下载来源地址）：</p>
            ${
              this.downloadCopyNotice
                ? `<div class="notice-banner" id="download-copy-notice">${escapeHtml(
                    this.downloadCopyNotice
                  )}</div>`
                : ""
            }
            <div class="drawer-list">
              ${
                this.downloads.length === 0
                  ? `<div class="drawer-row"><span style="color:var(--text-muted)">暂无下载记录</span></div>`
                  : this.downloads
                      .map((d) => {
                        const bytesText =
                          d.downloaded_bytes && d.downloaded_bytes > 0
                            ? ` · ${formatBytes(d.downloaded_bytes)}`
                            : "";
                        const pctText =
                          d.progress != null ? ` (${d.progress}%)` : "";
                        const statusHtml =
                          d.status === "completed"
                            ? `<span style="display:inline-flex;align-items:center;gap:4px;color:var(--status-green);flex-shrink:0">${icons.checkCircle}<span>已完成${bytesText}</span></span>`
                            : d.status === "failed"
                            ? `<span style="display:inline-flex;align-items:center;gap:4px;color:var(--status-red);flex-shrink:0">${icons.alertTriangle}<span>失败</span></span>`
                            : `<span style="display:inline-flex;align-items:center;gap:4px;color:var(--status-amber);flex-shrink:0">${icons.clock}<span>下载中${pctText}${bytesText}</span></span>`;
                        const progressBarHtml =
                          d.status === "downloading"
                            ? `<div class="download-progress-track"><div class="download-progress-fill ${
                                d.progress == null ? "indeterminate" : ""
                              }" ${
                                d.progress != null
                                  ? `style="width:${Math.min(
                                      100,
                                      Math.max(0, d.progress)
                                    )}%"`
                                  : ""
                              }></div></div>`
                            : "";
                        return `
                        <div class="download-item-row" data-download-url="${escapeHtml(
                          d.url
                        )}" title="右键复制下载来源地址">
                          <div class="download-item-top">
                            <div style="overflow:hidden;min-width:0;flex:1">
                              <div style="font-weight:500;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escapeHtml(
                                d.file_name
                              )}</div>
                              <div class="download-source-url">${escapeHtml(
                                d.url
                              )}</div>
                            </div>
                            ${statusHtml}
                          </div>
                          ${progressBarHtml}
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

    if (this.activeOverlay === "edit_bookmark") {
      return `
        <div class="modal-backdrop ${backdropAnimClass}" id="edit-bookmark-modal" data-close-backdrop="true">
          <div class="modal-card">
            <div class="modal-header-row">
              <h2 class="modal-title">编辑书签</h2>
              <button type="button" id="btn-close-overlay" class="nav-icon-btn" title="关闭">${
                icons.close
              }</button>
            </div>
            ${
              this.editBookmarkForm.error
                ? `<div class="error-alert">${icons.alertTriangle}<span>${escapeHtml(
                    this.editBookmarkForm.error
                  )}</span></div>`
                : ""
            }
            <form id="edit-bookmark-form">
              <div class="field-group">
                <label class="field-label" for="edit-bookmark-title">标题</label>
                <input
                  id="edit-bookmark-title"
                  class="field-input"
                  type="text"
                  value="${escapeHtml(this.editBookmarkForm.title)}"
                  required
                />
              </div>
              <div class="field-group">
                <label class="field-label" for="edit-bookmark-url">网址</label>
                <input
                  id="edit-bookmark-url"
                  class="field-input"
                  type="text"
                  value="${escapeHtml(this.editBookmarkForm.url)}"
                  required
                />
              </div>
              <div class="modal-footer-end">
                <button type="button" id="btn-cancel-edit-bookmark" class="secondary-btn">取消</button>
                <button type="submit" id="btn-save-edit-bookmark" class="primary-btn">保存</button>
              </div>
            </form>
          </div>
        </div>
      `;
    }

    if (this.activeOverlay === "mobile_tabs") {
      return `
        <div class="modal-backdrop ${backdropAnimClass}" id="mobile-tabs-modal" data-close-backdrop="true">
          <div class="modal-card">
            <div class="modal-header-row">
              <h2 class="modal-title">标签页 (${this.tabsState.tabs.length})</h2>
              <button type="button" id="btn-close-overlay" class="nav-icon-btn" title="关闭">${
                icons.close
              }</button>
            </div>
            <p class="modal-desc">切换或新建浏览标签页：</p>
            <div class="drawer-list">
              ${this.tabsState.tabs
                .map(
                  (t) => `
                  <div class="drawer-row" data-switch-tab="${escapeHtml(
                    t.id
                  )}">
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
              <button type="button" id="btn-mobile-new-tab" class="primary-btn">${
                icons.plus
              }<span>新建标签页</span></button>
            </div>
          </div>
        </div>
      `;
    }

    return "";
  }

  private renderContextMenu(): string {
    if (!this.contextMenu) return "";
    const left = Math.max(8, Math.min(this.contextMenu.x, window.innerWidth - 170));
    const top = Math.max(8, Math.min(this.contextMenu.y, window.innerHeight - 100));
    if (this.contextMenu.kind === "bookmark") {
      return `
        <div id="bookmark-context-menu" class="context-menu-popover" style="left:${left}px;top:${top}px">
          <button type="button" class="context-menu-item" id="ctx-bookmark-edit">
            <span>编辑书签</span>
          </button>
          <button type="button" class="context-menu-item danger" id="ctx-bookmark-delete">
            <span>删除书签</span>
          </button>
        </div>
      `;
    }
    return `
      <div id="download-context-menu" class="context-menu-popover" style="left:${left}px;top:${top}px">
        <button type="button" class="context-menu-item" id="ctx-download-copy-url">
          <span>复制下载来源地址</span>
        </button>
      </div>
    `;
  }

  private bindHistoryListEvents(container: ParentNode): void {
    const tab = this.activeTab();
    container
      .querySelectorAll<HTMLElement>("[data-open-history-url]")
      .forEach((row) => {
        row.addEventListener("click", (ev) => {
          const target = ev.target as HTMLElement;
          if (target.closest("[data-remove-history]")) return;
          const url = row.dataset.openHistoryUrl;
          if (!url) return;
          this.openOverlay(null);
          this.omniboxDraft = null;
          void echoApi.navigateTab(tab.id, url).then(async (next) => {
            this.tabsState = next;
            this.history = await echoApi.listHistory().catch(() => this.history);
            this.render();
          });
        });
      });

    container
      .querySelectorAll<HTMLElement>("[data-remove-history]")
      .forEach((btn) => {
        btn.addEventListener("click", (ev) => {
          ev.stopPropagation();
          const id = btn.dataset.removeHistory;
          if (!id) return;
          void echoApi.removeHistory(id).then((items) => {
            this.history = items;
            this.updateHistoryListDom();
          });
        });
      });
  }

  private bindEvents(): void {
    const tab = this.activeTab();

    // Backdrop click to dismiss popover/modals cleanly
    this.root
      .querySelectorAll<HTMLElement>("[data-close-backdrop='true']")
      .forEach((backdrop) => {
        backdrop.addEventListener("mousedown", (ev) => {
          if (ev.target === backdrop) {
            this.openOverlay(null);
            this.render();
          }
        });
      });

    // Windows borderless caption controls
    const bindNav = (selector: string, fn: () => void) =>
      this.root.querySelector(selector)?.addEventListener("click", fn);

    bindNav("#btn-win-min", () => {
      void echoApi.windowControl("minimize");
    });
    bindNav("#btn-win-max", () => {
      void echoApi.windowControl("toggle_maximize").then((ws) => {
        this.windowState = ws;
        this.updateWindowChromeInPlace();
      });
    });
    bindNav("#btn-win-close", () => {
      void echoApi.windowControl("close");
    });

    // Tab switching & closing with smooth animations
    this.root.querySelectorAll<HTMLElement>("[data-switch-tab]").forEach((el) => {
      el.addEventListener("click", (ev) => {
        const target = ev.target as HTMLElement;
        if (target.closest("[data-close-tab]")) return;
        const tabId = el.dataset.switchTab;
        if (tabId) {
          this.openOverlay(null);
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
        if (!tabId) return;
        const tabItem = el.closest<HTMLElement>(".tab-item");
        const isJsdom =
          typeof navigator !== "undefined" &&
          navigator.userAgent.toLowerCase().includes("jsdom");
        if (tabItem && this.tabsState.tabs.length > 1 && !isJsdom) {
          tabItem.classList.add("tab-closing");
          setTimeout(() => {
            void echoApi.closeTab(tabId).then((next) => {
              this.tabsState = next;
              this.render();
            });
          }, 120);
        } else {
          void echoApi.closeTab(tabId).then((next) => {
            this.tabsState = next;
            this.render();
          });
        }
      });
    });

    const createTabWithAnim = () => {
      this.omniboxDraft = null;
      const prevIds = new Set(this.tabsState.tabs.map((t) => t.id));
      void echoApi.createTab().then((next) => {
        const added = next.tabs.find((t) => !prevIds.has(t.id));
        this.lastCreatedTabId = added?.id ?? next.active_tab_id;
        this.tabsState = next;
        this.render();
      });
    };

    bindNav("#btn-new-tab", createTabWithAnim);
    bindNav("#btn-mobile-new-tab", () => {
      this.openOverlay(null);
      createTabWithAnim();
    });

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
      this.openOverlay("mobile_tabs");
      this.render();
    });

    // Segmented theme buttons inside Three-Dots Menu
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

    // Omnibox (IME-safe: never re-renders while typing)
    const omniboxInput =
      this.root.querySelector<HTMLInputElement>("#omnibox-input");
    const syncOmniboxCjkPeriod = () => {
      if (!omniboxInput) return;
      const converted = normalizeOmniboxCjkPeriod(omniboxInput.value);
      if (converted !== omniboxInput.value) {
        const selStart = omniboxInput.selectionStart;
        const selEnd = omniboxInput.selectionEnd;
        omniboxInput.value = converted;
        if (selStart !== null && selEnd !== null) {
          try {
            omniboxInput.setSelectionRange(selStart, selEnd);
          } catch {
            // ignore selection errors
          }
        }
      }
      this.omniboxDraft = omniboxInput.value;
    };
    omniboxInput?.addEventListener("input", (ev) => {
      if ((ev as InputEvent).isComposing || this.isImeComposing) return;
      syncOmniboxCjkPeriod();
    });
    omniboxInput?.addEventListener("compositionend", () => {
      syncOmniboxCjkPeriod();
    });
    this.root
      .querySelector<HTMLFormElement>("#omnibox-form")
      ?.addEventListener("submit", (ev) => {
        ev.preventDefault();
        if (this.isImeComposing) return;
        const val = normalizeOmniboxCjkPeriod(omniboxInput?.value.trim() ?? "");
        if (!val) return;
        this.omniboxDraft = null;
        omniboxInput?.blur();
        void echoApi.navigateTab(tab.id, val).then(async (next) => {
          this.tabsState = next;
          this.history = await echoApi.listHistory().catch(() => this.history);
          this.render();
        });
      });

    // Hero search on echo://newtab (IME-safe)
    this.root
      .querySelector<HTMLFormElement>("#hero-search-form")
      ?.addEventListener("submit", (ev) => {
        ev.preventDefault();
        if (this.isImeComposing) return;
        const input = this.root.querySelector<HTMLInputElement>(
          "#hero-search-input"
        );
        const val = normalizeOmniboxCjkPeriod(input?.value.trim() ?? "");
        if (!val) return;
        void echoApi.navigateTab(tab.id, val).then(async (next) => {
          this.tabsState = next;
          this.history = await echoApi.listHistory().catch(() => this.history);
          this.render();
        });
      });

    // Bookmark chips & shortcut tiles
    this.root.querySelectorAll<HTMLElement>("[data-open-url]").forEach((el) => {
      el.addEventListener("click", () => {
        const url = el.dataset.openUrl;
        if (!url) return;
        this.omniboxDraft = null;
        void echoApi.navigateTab(tab.id, url).then(async (next) => {
          this.tabsState = next;
          this.history = await echoApi.listHistory().catch(() => this.history);
          this.render();
        });
      });
    });

    // Bookmarks bar right-click context menu (Edit / Delete)
    this.root
      .querySelectorAll<HTMLElement>(".bookmark-chip[data-open-url]")
      .forEach((chip) => {
        chip.addEventListener("contextmenu", (ev) => {
          ev.preventDefault();
          ev.stopPropagation();
          const url = chip.dataset.openUrl ?? "";
          const title = chip.dataset.bookmarkTitle ?? "";
          if (!url) return;
          this.contextMenu = {
            kind: "bookmark",
            x: ev.clientX,
            y: ev.clientY,
            title,
            url,
          };
          this.render();
        });
      });

    // Downloads list right-click context menu (Copy source URL)
    this.root
      .querySelectorAll<HTMLElement>(".download-item-row[data-download-url]")
      .forEach((row) => {
        row.addEventListener("contextmenu", (ev) => {
          ev.preventDefault();
          ev.stopPropagation();
          const url = row.dataset.downloadUrl ?? "";
          if (!url) return;
          this.contextMenu = {
            kind: "download",
            x: ev.clientX,
            y: ev.clientY,
            url,
          };
          this.render();
        });
      });

    // Context menu actions
    this.root
      .querySelector<HTMLButtonElement>("#ctx-bookmark-edit")
      ?.addEventListener("click", (ev) => {
        ev.stopPropagation();
        if (this.contextMenu?.kind !== "bookmark") return;
        this.editBookmarkForm = {
          originalUrl: this.contextMenu.url,
          title: this.contextMenu.title,
          url: this.contextMenu.url,
          error: "",
        };
        this.contextMenu = null;
        this.openOverlay("edit_bookmark");
        this.render();
        this.root.querySelector<HTMLInputElement>("#edit-bookmark-title")?.focus();
      });

    this.root
      .querySelector<HTMLButtonElement>("#ctx-bookmark-delete")
      ?.addEventListener("click", (ev) => {
        ev.stopPropagation();
        if (this.contextMenu?.kind !== "bookmark") return;
        const targetUrl = this.contextMenu.url;
        this.contextMenu = null;
        void echoApi.removeBookmark(targetUrl).then((next) => {
          this.bookmarks = next;
          this.render();
        });
      });

    this.root
      .querySelector<HTMLButtonElement>("#ctx-download-copy-url")
      ?.addEventListener("click", (ev) => {
        ev.stopPropagation();
        if (this.contextMenu?.kind !== "download") return;
        const targetUrl = this.contextMenu.url;
        this.contextMenu = null;
        void (async () => {
          try {
            await navigator.clipboard.writeText(targetUrl);
          } catch {
            // fallback for non-clipboard test environments
          }
          this.downloadCopyNotice = "已复制下载来源地址";
          this.render();
        })();
      });

    // Edit bookmark modal form
    this.root
      .querySelector<HTMLButtonElement>("#btn-cancel-edit-bookmark")
      ?.addEventListener("click", () => {
        this.openOverlay(null);
        this.render();
      });

    this.root
      .querySelector<HTMLFormElement>("#edit-bookmark-form")
      ?.addEventListener("submit", (ev) => {
        ev.preventDefault();
        const titleInput = this.root.querySelector<HTMLInputElement>(
          "#edit-bookmark-title"
        );
        const urlInput = this.root.querySelector<HTMLInputElement>(
          "#edit-bookmark-url"
        );
        const newTitle = titleInput?.value.trim() ?? "";
        const rawUrl = normalizeOmniboxCjkPeriod(urlInput?.value.trim() ?? "");
        if (!newTitle || !rawUrl) {
          this.editBookmarkForm.error = "标题和网址不能为空";
          this.render();
          return;
        }
        const newUrl =
          rawUrl.startsWith("http://") ||
          rawUrl.startsWith("https://") ||
          rawUrl.startsWith("echo://")
            ? rawUrl
            : `https://${rawUrl}`;
        const origUrl = this.editBookmarkForm.originalUrl;
        void (async () => {
          if (origUrl && origUrl !== newUrl) {
            await echoApi.removeBookmark(origUrl);
          }
          const next = await echoApi.upsertBookmark(newTitle, newUrl);
          this.bookmarks = next;
          this.openOverlay(null);
          this.render();
        })();
      });

    if (this.contextMenu) {
      const dismissCtx = () => {
        if (this.contextMenu) {
          this.contextMenu = null;
          this.render();
        }
      };
      this.root.addEventListener("click", dismissCtx, { once: true });
    }

    // Star / Bookmark toggle
    bindNav("#btn-bookmark-toggle", () => {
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

    // VPN pill -> login or terminal connection pane
    bindNav("#btn-vpn-pill", () => {
      if (
        this.status.vpn.phase === "needs_credentials" ||
        this.status.vpn.phase === "auth_failed"
      ) {
        this.openOverlay("login");
      } else {
        this.terminalPane = "connection";
        this.openOverlay("terminal");
      }
      this.render();
    });

    // Terminal toolbar icon -> consolidated VPN connection + diagnostic logs panel
    const openTerminalOverlay = (pane?: TerminalPane) => {
      if (pane) {
        this.terminalPane = pane;
      }
      if (this.activeOverlay === "terminal" && !pane) {
        this.openOverlay(null);
        this.render();
        return;
      }
      this.logCopyNotice = "";
      this.openOverlay("terminal");
      this.render();
      if (this.terminalPane === "logs") {
        void this.refreshLogsFromBackend();
      }
    };

    bindNav("#btn-terminal", () => openTerminalOverlay());
    bindNav("#btn-open-logs-from-modal", () => openTerminalOverlay("logs"));

    // Terminal Hub inner pane switching (Connection <-> Diagnostic Logs)
    this.root
      .querySelectorAll<HTMLElement>("[data-terminal-pane]")
      .forEach((btn) => {
        btn.addEventListener("click", () => {
          const pane = btn.dataset.terminalPane as TerminalPane | undefined;
          if (!pane || pane === this.terminalPane) return;
          const prevPane = this.terminalPane;
          this.terminalPane = pane;
          this.shouldAnimateTerminalPane = true;
          this.terminalPaneTransition =
            prevPane === "connection" && pane === "logs"
              ? "zoom-in"
              : prevPane === "logs" && pane === "connection"
                ? "zoom-out"
                : null;
          this.logCopyNotice = "";
          this.render();
          if (pane === "logs") {
            void this.refreshLogsFromBackend();
          }
        });
      });

    // Three-dots menu button -> Appearance theme + Browsing History
    bindNav("#btn-more", () => {
      if (this.activeOverlay === "more") {
        this.openOverlay(null);
        this.render();
        return;
      }
      this.openOverlay("more");
      this.render();
      void echoApi.listHistory().then((items) => {
        this.history = items;
        if (this.activeOverlay === "more") {
          this.updateHistoryListDom();
        }
      });
    });

    // History bindings inside Three-dots menu
    const historySearchInput = this.root.querySelector<HTMLInputElement>(
      "#history-search-input"
    );
    historySearchInput?.addEventListener("input", (ev) => {
      if ((ev as InputEvent).isComposing || this.isImeComposing) return;
      this.historyKeyword = historySearchInput.value;
      this.updateHistoryListDom();
    });

    bindNav("#btn-history-clear", () => {
      void echoApi.clearHistory().then((items) => {
        this.history = items;
        this.updateHistoryListDom();
      });
    });

    const historyListBox =
      this.root.querySelector<HTMLElement>("#history-list-box");
    if (historyListBox) {
      this.bindHistoryListEvents(historyListBox);
    }

    bindNav("#btn-downloads", () => {
      if (this.activeOverlay === "downloads") {
        this.openOverlay(null);
      } else {
        this.openOverlay("downloads");
      }
      this.render();
    });

    bindNav("#btn-reconnect-now", () => {
      void echoApi.reconnectNow();
    });

    bindNav("#btn-close-overlay", () => {
      this.openOverlay(null);
      this.render();
    });

    // Diagnostic Logs console bindings (scroll-preserving & IME-safe!)
    const logConsoleBox =
      this.root.querySelector<HTMLElement>("#log-console-box");
    logConsoleBox?.addEventListener("scroll", () => {
      const dist =
        logConsoleBox.scrollHeight -
        logConsoleBox.scrollTop -
        logConsoleBox.clientHeight;
      this.logScrollTop = logConsoleBox.scrollTop;
      this.logStickToBottom = dist <= 24;
    });

    this.root
      .querySelectorAll<HTMLElement>("[data-log-level]")
      .forEach((btn) => {
        btn.addEventListener("click", () => {
          const lv = btn.dataset.logLevel as LogLevelFilter | undefined;
          if (lv && lv !== this.logLevelFilter) {
            this.logLevelFilter = lv;
            this.updateLogConsoleDom({ preserveScroll: false });
          }
        });
      });

    const logKwInput =
      this.root.querySelector<HTMLInputElement>("#log-keyword-input");
    logKwInput?.addEventListener("input", (ev) => {
      if ((ev as InputEvent).isComposing || this.isImeComposing) return;
      this.logKeyword = logKwInput.value;
      this.updateLogConsoleDom({ preserveScroll: false });
    });

    bindNav("#btn-logs-refresh", () => {
      void this.refreshLogsFromBackend();
    });

    bindNav("#btn-logs-clear", () => {
      void echoApi.clearLogs().then((snap) => {
        this.logsSnapshot = snap;
        this.logCopyNotice = "日志已清空";
        this.logScrollTop = 0;
        this.logStickToBottom = true;
        this.updateErrorBadgesInPlace();
        this.updateLogConsoleDom({ preserveScroll: true });
      });
    });

    bindNav("#btn-logs-copy", () => {
      void echoApi.exportDiagnosticReport().then(async (report) => {
        try {
          await navigator.clipboard.writeText(report);
          this.logCopyNotice = "已复制完整诊断报告到剪贴板";
        } catch {
          this.logCopyNotice =
            "剪贴板不可用，请直接选中日志复制或导出 .log 文件";
        }
        const noticeEl =
          this.root.querySelector<HTMLElement>("#log-copy-notice");
        if (noticeEl) {
          noticeEl.textContent = this.logCopyNotice;
        }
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
        const noticeEl =
          this.root.querySelector<HTMLElement>("#log-copy-notice");
        if (noticeEl) {
          noticeEl.textContent = this.logCopyNotice;
        }
      });
    });

    // Login Modal bindings (IME-safe)
    const userField =
      this.root.querySelector<HTMLInputElement>("#login-username");
    const passField =
      this.root.querySelector<HTMLInputElement>("#login-password");
    const remField =
      this.root.querySelector<HTMLInputElement>("#login-remember");
    const autoField =
      this.root.querySelector<HTMLInputElement>("#login-autoconnect");

    userField?.addEventListener("input", (ev) => {
      if ((ev as InputEvent).isComposing || this.isImeComposing) return;
      this.loginForm.username = userField.value;
    });
    passField?.addEventListener("input", (ev) => {
      if ((ev as InputEvent).isComposing || this.isImeComposing) return;
      this.loginForm.password = passField.value;
    });
    remField?.addEventListener("change", () => {
      this.loginForm.rememberPassword = remField.checked;
      if (!remField.checked) {
        this.loginForm.autoConnect = false;
      }
      if (autoField) {
        autoField.disabled = !remField.checked;
        if (!remField.checked) {
          autoField.checked = false;
        }
      }
    });
    autoField?.addEventListener("change", () => {
      this.loginForm.autoConnect = autoField.checked;
    });

    bindNav("#btn-login-skip", () => {
      this.loginDismissedOnce = true;
      this.openOverlay(null);
      this.render();
    });

    this.root
      .querySelector<HTMLFormElement>("#vpn-login-form")
      ?.addEventListener("submit", (ev) => {
        ev.preventDefault();
        if (this.isImeComposing) return;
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
            this.openOverlay(null);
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
    capInput?.addEventListener("input", (ev) => {
      if ((ev as InputEvent).isComposing || this.isImeComposing) return;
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
        if (this.isImeComposing) return;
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

    // Terminal Connection Pane actions
    bindNav("#btn-open-login-panel", () => {
      if (this.status.vpn.phase === "connected" && !this.loginForm.username) {
        this.loginForm.username = this.status.vpn.username;
      }
      this.openOverlay("login");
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

function isCjkPeriodUrlHost(candidateHostPort: string): boolean {
  const colonIdx = candidateHostPort.indexOf(":");
  const bareHost =
    colonIdx >= 0 ? candidateHostPort.slice(0, colonIdx) : candidateHostPort;
  if (!bareHost) return false;
  if (bareHost.toLowerCase() === "localhost") return true;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(bareHost)) {
    return bareHost
      .split(".")
      .every((octet) => Number(octet) >= 0 && Number(octet) <= 255);
  }
  if (!bareHost.includes(".") || bareHost.startsWith(".") || bareHost.endsWith(".")) {
    return false;
  }
  const labels = bareHost.split(".");
  if (
    labels.length < 2 ||
    labels.some((l) => !l || !/^[a-zA-Z0-9-]+$/.test(l))
  ) {
    return false;
  }
  const tld = labels[labels.length - 1] ?? "";
  return (
    (tld.length >= 2 && /^[a-zA-Z]+$/.test(tld)) ||
    tld.toLowerCase().startsWith("xn--")
  );
}

export function normalizeOmniboxCjkPeriod(raw: string): string {
  if (!raw.includes("。") || /\s/.test(raw)) {
    return raw;
  }
  for (const scheme of ["http://", "https://"]) {
    if (raw.startsWith(scheme)) {
      const rest = raw.slice(scheme.length);
      const match = rest.match(/[/?#]/);
      const splitIdx = match?.index ?? rest.length;
      const hostPort = rest.slice(0, splitIdx);
      const tail = rest.slice(splitIdx);
      const convertedHost = hostPort.replace(/。/g, ".");
      if (isCjkPeriodUrlHost(convertedHost)) {
        return `${scheme}${convertedHost}${tail}`;
      }
      return raw;
    }
  }
  const match = raw.match(/[/?#]/);
  const splitIdx = match?.index ?? raw.length;
  const hostPort = raw.slice(0, splitIdx);
  const tail = raw.slice(splitIdx);
  const convertedHost = hostPort.replace(/。/g, ".");
  if (isCjkPeriodUrlHost(convertedHost)) {
    return `${convertedHost}${tail}`;
  }
  return raw;
}

function escapeHtml(raw: string): string {
  return raw
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}
