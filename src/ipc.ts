import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  BookmarkItem,
  BootstrapPayload,
  DownloadRecord,
  EchoStatusSnapshot,
  HistoryItem,
  LogEntry,
  LogsSnapshotPayload,
  TabsStatePayload,
  WindowStatePayload,
} from "./types";

function isTauriRuntime(): boolean {
  return (
    typeof window !== "undefined" &&
    ("__TAURI_INTERNALS__" in window || "__TAURI__" in window)
  );
}

let mockLogSeq = 1;
let mockTabSeq = 2;
let mockHistSeq = 1;

const fallbackMockLogs: LogEntry[] = [
  {
    seq: mockLogSeq++,
    timestamp_ms: Date.now(),
    time_text: "2026-12-14 09:00:00.000Z",
    level: "INFO",
    target: "echo_browser::startup",
    message: "EchoBrowser 诊断日志子系统已就绪",
  },
];

function createInitialMockState(): BootstrapPayload {
  return {
    platform: "macos",
    is_mobile: false,
    proxy_mechanism: "WKWebsiteDataStore.proxyConfigurations (SOCKS5)",
    log_file_path: "/tmp/EchoBrowser/logs/echobrowser.log",
    window_state: {
      is_maximized: false,
      is_fullscreen: false,
    },
    status: {
      server_url: "https://vpn1.sit.edu.cn",
      http_proxy_url: "http://127.0.0.1:18080",
      socks5_proxy_url: "socks5://127.0.0.1:11080",
      http_proxy_port: 18080,
      socks5_proxy_port: 11080,
      routing_mode: "smart_split",
      homepage: "echo://newtab",
      vpn: {
        phase: "needs_credentials",
        saved_username: "",
        has_saved_password: false,
        remember_password: true,
        auto_connect: false,
      },
      traffic: {
        vpn_connections: 0,
        direct_connections: 0,
        bytes_uploaded: 0,
        bytes_downloaded: 0,
      },
    },
    tabs_state: {
      active_tab_id: "tab-1",
      tabs: [
        {
          id: "tab-1",
          title: "新标签页",
          url: "echo://newtab",
          is_loading: false,
          can_go_back: false,
          can_go_forward: false,
        },
      ],
    },
    bookmarks: [
      {
        id: "sit-oa",
        title: "上应大 OA 系统",
        url: "https://portal.sit.edu.cn",
        campus_intranet: true,
      },
      {
        id: "sit-jwxt",
        title: "上应大教务系统",
        url: "https://jwxt.sit.edu.cn",
        campus_intranet: true,
      },
      {
        id: "sit-xg",
        title: "上应大学工系统",
        url: "https://xg.sit.edu.cn",
        campus_intranet: true,
      },
      {
        id: "sit-lib",
        title: "上应图书馆",
        url: "https://lib.sit.edu.cn",
        campus_intranet: true,
      },
    ],
    history: [],
    downloads: [],
  };
}

let fallbackMockState: BootstrapPayload = createInitialMockState();

function recordMockHistory(title: string, url: string): void {
  if (!url || url.startsWith("echo://") || url.startsWith("about:")) return;
  const cleanUrl = url.replace(/\/$/, "");
  fallbackMockState.history = fallbackMockState.history.filter(
    (h) => h.url.replace(/\/$/, "") !== cleanUrl
  );
  fallbackMockState.history.unshift({
    id: `hist-${Date.now()}-${mockHistSeq++}`,
    title: title && title !== "新标签页" ? title : url,
    url,
    visited_at_ms: Date.now(),
    campus_intranet: url.includes("sit.edu.cn"),
  });
}

function buildMockLogsSnapshot(level?: string): LogsSnapshotPayload {
  const upper = level?.toUpperCase() ?? "ALL";
  const entries = fallbackMockLogs.filter((e) => {
    if (upper === "ALL") return true;
    if (upper === "WARN") return e.level === "WARN" || e.level === "ERROR";
    return e.level === upper;
  });
  return {
    entries: structuredClone(entries),
    log_file_path: fallbackMockState.log_file_path,
    error_count: fallbackMockLogs.filter((e) => e.level === "ERROR").length,
    warn_count: fallbackMockLogs.filter((e) => e.level === "WARN").length,
  };
}

export function resetMockStateForTests(
  platform: BootstrapPayload["platform"] = "macos"
): void {
  fallbackMockState = createInitialMockState();
  fallbackMockState.platform = platform;
}

export const echoApi = {
  async bootstrap(): Promise<BootstrapPayload> {
    if (!isTauriRuntime()) {
      return structuredClone(fallbackMockState);
    }
    return invoke<BootstrapPayload>("echo_bootstrap");
  },

  async getStatus(): Promise<EchoStatusSnapshot> {
    if (!isTauriRuntime()) {
      return structuredClone(fallbackMockState.status);
    }
    return invoke<EchoStatusSnapshot>("echo_get_status");
  },

  async login(params: {
    username: string;
    password: string;
    rememberPassword: boolean;
    autoConnect: boolean;
  }): Promise<EchoStatusSnapshot> {
    if (!isTauriRuntime()) {
      fallbackMockLogs.push({
        seq: mockLogSeq++,
        timestamp_ms: Date.now(),
        time_text: new Date().toISOString(),
        level: "INFO",
        target: "echo_core::vpn",
        message: `校园网 VPN 已连接: user=${params.username}, ip=10.251.12.34`,
      });
      fallbackMockState.status.vpn = {
        phase: "connected",
        username: params.username,
        client_ip: "10.251.12.34",
        connected_at_ms: Date.now(),
        reconnect_count: 0,
        domain_rules_count: 18,
        ip_rules_count: 12,
      };
      return structuredClone(fallbackMockState.status);
    }
    return invoke<EchoStatusSnapshot>("echo_vpn_login", {
      username: params.username,
      password: params.password,
      rememberPassword: params.rememberPassword,
      autoConnect: params.autoConnect,
    });
  },

  async submitCaptcha(captchaId: string, code: string): Promise<void> {
    if (!isTauriRuntime()) return;
    await invoke("echo_vpn_submit_captcha", {
      captchaId,
      code,
    });
  },

  async reconnectNow(): Promise<void> {
    if (!isTauriRuntime()) return;
    await invoke("echo_vpn_reconnect");
  },

  async logout(clearSaved: boolean): Promise<EchoStatusSnapshot> {
    if (!isTauriRuntime()) {
      fallbackMockState.status.vpn = {
        phase: "needs_credentials",
        saved_username: clearSaved ? "" : "2210400101",
        has_saved_password: !clearSaved,
        remember_password: !clearSaved,
        auto_connect: false,
      };
      return structuredClone(fallbackMockState.status);
    }
    return invoke<EchoStatusSnapshot>("echo_vpn_logout", { clearSaved });
  },

  async setHomepage(homepage: string): Promise<string> {
    if (!isTauriRuntime()) {
      fallbackMockState.status.homepage = homepage;
      return homepage;
    }
    return invoke<string>("echo_set_homepage", { homepage });
  },

  async createTab(url?: string): Promise<TabsStatePayload> {
    if (!isTauriRuntime()) {
      const id = `tab-${mockTabSeq++}`;
      const target = url?.trim() || "echo://newtab";
      const normalized =
        target.startsWith("http") || target.startsWith("echo://")
          ? target
          : `https://${target}`;
      fallbackMockState.tabs_state.tabs.push({
        id,
        title: normalized === "echo://newtab" ? "新标签页" : normalized,
        url: normalized,
        is_loading: false,
        can_go_back: false,
        can_go_forward: false,
      });
      fallbackMockState.tabs_state.active_tab_id = id;
      if (normalized !== "echo://newtab") {
        recordMockHistory(normalized, normalized);
      }
      return structuredClone(fallbackMockState.tabs_state);
    }
    return invoke<TabsStatePayload>("echo_tab_create", { url: url ?? null });
  },

  async switchTab(tabId: string): Promise<TabsStatePayload> {
    if (!isTauriRuntime()) {
      fallbackMockState.tabs_state.active_tab_id = tabId;
      return structuredClone(fallbackMockState.tabs_state);
    }
    return invoke<TabsStatePayload>("echo_tab_switch", { tabId });
  },

  async closeTab(tabId: string): Promise<TabsStatePayload> {
    if (!isTauriRuntime()) {
      const remaining = fallbackMockState.tabs_state.tabs.filter(
        (t) => t.id !== tabId
      );
      if (remaining.length === 0) {
        remaining.push({
          id: `tab-${mockTabSeq++}`,
          title: "新标签页",
          url: "echo://newtab",
          is_loading: false,
          can_go_back: false,
          can_go_forward: false,
        });
      }
      fallbackMockState.tabs_state.tabs = remaining;
      if (
        !remaining.some(
          (t) => t.id === fallbackMockState.tabs_state.active_tab_id
        )
      ) {
        fallbackMockState.tabs_state.active_tab_id =
          remaining[remaining.length - 1].id;
      }
      return structuredClone(fallbackMockState.tabs_state);
    }
    return invoke<TabsStatePayload>("echo_tab_close", { tabId });
  },

  async navigateTab(tabId: string, input: string): Promise<TabsStatePayload> {
    if (!isTauriRuntime()) {
      const tab = fallbackMockState.tabs_state.tabs.find((t) => t.id === tabId);
      if (tab) {
        tab.url =
          input.startsWith("http") || input.startsWith("echo://")
            ? input
            : `https://${input}`;
        const matchedBm = fallbackMockState.bookmarks.find(
          (b) => b.url.replace(/\/$/, "") === tab.url.replace(/\/$/, "")
        );
        tab.title =
          tab.url === "echo://newtab"
            ? "新标签页"
            : matchedBm?.title ?? tab.url;
        tab.can_go_back = tab.url !== "echo://newtab";
        if (tab.url !== "echo://newtab") {
          recordMockHistory(tab.title, tab.url);
        }
      }
      return structuredClone(fallbackMockState.tabs_state);
    }
    return invoke<TabsStatePayload>("echo_tab_navigate", { tabId, input });
  },

  async tabAction(
    tabId: string,
    action: "back" | "forward" | "reload"
  ): Promise<void> {
    if (!isTauriRuntime()) return;
    await invoke("echo_tab_action", { tabId, action });
  },

  async setViewportInset(params: {
    topPx: number;
    bottomPx: number;
    overlayOpen: boolean;
  }): Promise<void> {
    if (!isTauriRuntime()) return;
    await invoke("echo_set_viewport_inset", params);
  },

  async upsertBookmark(title: string, url: string): Promise<BookmarkItem[]> {
    if (!isTauriRuntime()) {
      fallbackMockState.bookmarks.push({
        id: `bm-${Date.now()}`,
        title,
        url,
        campus_intranet: url.includes("sit.edu.cn"),
      });
      return structuredClone(fallbackMockState.bookmarks);
    }
    return invoke<BookmarkItem[]>("echo_bookmark_upsert", { title, url });
  },

  async removeBookmark(idOrUrl: string): Promise<BookmarkItem[]> {
    if (!isTauriRuntime()) {
      fallbackMockState.bookmarks = fallbackMockState.bookmarks.filter(
        (b) => b.id !== idOrUrl && b.url !== idOrUrl
      );
      return structuredClone(fallbackMockState.bookmarks);
    }
    return invoke<BookmarkItem[]>("echo_bookmark_remove", { idOrUrl });
  },

  async listHistory(): Promise<HistoryItem[]> {
    if (!isTauriRuntime()) {
      return structuredClone(fallbackMockState.history);
    }
    return invoke<HistoryItem[]>("echo_history_list");
  },

  async removeHistory(idOrUrl: string): Promise<HistoryItem[]> {
    if (!isTauriRuntime()) {
      fallbackMockState.history = fallbackMockState.history.filter(
        (h) => h.id !== idOrUrl && h.url !== idOrUrl
      );
      return structuredClone(fallbackMockState.history);
    }
    return invoke<HistoryItem[]>("echo_history_remove", { idOrUrl });
  },

  async clearHistory(): Promise<HistoryItem[]> {
    if (!isTauriRuntime()) {
      fallbackMockState.history = [];
      return [];
    }
    return invoke<HistoryItem[]>("echo_history_clear");
  },

  async windowControl(
    action: "minimize" | "toggle_maximize" | "close" | "drag"
  ): Promise<WindowStatePayload> {
    if (!isTauriRuntime()) {
      if (action === "toggle_maximize") {
        fallbackMockState.window_state.is_maximized =
          !fallbackMockState.window_state.is_maximized;
      }
      return structuredClone(fallbackMockState.window_state);
    }
    return invoke<WindowStatePayload>("echo_window_control", { action });
  },

  async getLogs(level?: string, limit = 600): Promise<LogsSnapshotPayload> {
    if (!isTauriRuntime()) {
      return buildMockLogsSnapshot(level);
    }
    return invoke<LogsSnapshotPayload>("echo_get_logs", {
      level: level ?? null,
      limit,
    });
  },

  async clearLogs(): Promise<LogsSnapshotPayload> {
    if (!isTauriRuntime()) {
      fallbackMockLogs.length = 0;
      fallbackMockLogs.push({
        seq: mockLogSeq++,
        timestamp_ms: Date.now(),
        time_text: new Date().toISOString(),
        level: "INFO",
        target: "echo_browser::logging",
        message: "已清空运行日志",
      });
      return buildMockLogsSnapshot();
    }
    return invoke<LogsSnapshotPayload>("echo_clear_logs");
  },

  async exportDiagnosticReport(): Promise<string> {
    if (!isTauriRuntime()) {
      return [
        "==== EchoBrowser 诊断日志报告 ====",
        `日志文件: ${fallbackMockState.log_file_path}`,
        ...fallbackMockLogs.map(
          (l) => `${l.time_text} [${l.level}] [${l.target}] ${l.message}`
        ),
      ].join("\n");
    }
    return invoke<string>("echo_export_diagnostic_report");
  },

  async clientLog(
    level: "INFO" | "WARN" | "ERROR" | "DEBUG",
    target: string,
    message: string
  ): Promise<void> {
    if (!isTauriRuntime()) {
      fallbackMockLogs.push({
        seq: mockLogSeq++,
        timestamp_ms: Date.now(),
        time_text: new Date().toISOString(),
        level,
        target,
        message,
      });
      return;
    }
    await invoke("echo_client_log", { level, target, message });
  },

  async onStatusChanged(
    cb: (status: EchoStatusSnapshot) => void
  ): Promise<UnlistenFn> {
    if (!isTauriRuntime()) return () => {};
    return listen<EchoStatusSnapshot>("echo://vpn-status", (ev) =>
      cb(ev.payload)
    );
  },

  async onTabsChanged(
    cb: (tabs: TabsStatePayload) => void
  ): Promise<UnlistenFn> {
    if (!isTauriRuntime()) return () => {};
    return listen<TabsStatePayload>("echo://tabs-updated", (ev) =>
      cb(ev.payload)
    );
  },

  async onHistoryChanged(
    cb: (items: HistoryItem[]) => void
  ): Promise<UnlistenFn> {
    if (!isTauriRuntime()) return () => {};
    return listen<HistoryItem[]>("echo://history-updated", (ev) =>
      cb(ev.payload)
    );
  },

  async onDownloadsChanged(
    cb: (downloads: DownloadRecord[]) => void
  ): Promise<UnlistenFn> {
    if (!isTauriRuntime()) return () => {};
    return listen<DownloadRecord[]>("echo://downloads-updated", (ev) =>
      cb(ev.payload)
    );
  },

  async onWindowStateChanged(
    cb: (ws: WindowStatePayload) => void
  ): Promise<UnlistenFn> {
    if (!isTauriRuntime()) return () => {};
    return listen<WindowStatePayload>("echo://window-state", (ev) =>
      cb(ev.payload)
    );
  },

  async onLogEntry(cb: (entry: LogEntry) => void): Promise<UnlistenFn> {
    if (!isTauriRuntime()) return () => {};
    return listen<LogEntry>("echo://log-entry", (ev) => cb(ev.payload));
  },

  async onShortcut(cb: (action: string) => void): Promise<UnlistenFn> {
    if (!isTauriRuntime()) return () => {};
    return listen<string>("echo://shortcut", (ev) => cb(ev.payload));
  },
};
