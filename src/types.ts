export type RoutingMode = "smart_split";

export type ThemeMode = "system" | "light" | "dark";

export type LogLevelFilter = "ALL" | "ERROR" | "WARN" | "INFO" | "DEBUG";

export type TerminalPane = "connection" | "logs";

export type VpnUiPhase =
  | {
      phase: "needs_credentials";
      saved_username: string;
      has_saved_password: boolean;
      remember_password: boolean;
      auto_connect: boolean;
    }
  | {
      phase: "connecting";
      username: string;
      attempt: number;
    }
  | {
      phase: "awaiting_captcha";
      username: string;
      captcha_id: string;
      image_data_url: string;
    }
  | {
      phase: "connected";
      username: string;
      client_ip: string;
      connected_at_ms: number;
      reconnect_count: number;
      domain_rules_count: number;
      ip_rules_count: number;
    }
  | {
      phase: "reconnecting";
      username: string;
      attempt: number;
      reconnect_count: number;
      last_error: string;
      next_retry_in_secs: number;
    }
  | {
      phase: "auth_failed";
      username: string;
      message: string;
    }
  | {
      phase: "closed";
    };

export interface ProxyTrafficSnapshot {
  vpn_connections: number;
  direct_connections: number;
  bytes_uploaded: number;
  bytes_downloaded: number;
}

export interface EchoStatusSnapshot {
  server_url: string;
  http_proxy_url: string;
  socks5_proxy_url: string;
  http_proxy_port: number;
  socks5_proxy_port: number;
  routing_mode: RoutingMode;
  homepage: string;
  vpn: VpnUiPhase;
  traffic: ProxyTrafficSnapshot;
}

export interface BrowserTabSnapshot {
  id: string;
  title: string;
  url: string;
  is_loading: boolean;
  can_go_back: boolean;
  can_go_forward: boolean;
}

export interface TabsStatePayload {
  tabs: BrowserTabSnapshot[];
  active_tab_id: string;
}

export interface BookmarkItem {
  id: string;
  title: string;
  url: string;
  campus_intranet: boolean;
}

export interface HistoryItem {
  id: string;
  title: string;
  url: string;
  visited_at_ms: number;
  campus_intranet: boolean;
}

export interface DownloadRecord {
  id: string;
  url: string;
  file_name: string;
  save_path: string;
  status: "downloading" | "completed" | "failed";
  started_at_ms: number;
  downloaded_bytes?: number;
  progress?: number | null;
}

export interface LogEntry {
  seq: number;
  timestamp_ms: number;
  time_text: string;
  level: string;
  target: string;
  message: string;
}

export interface LogsSnapshotPayload {
  entries: LogEntry[];
  log_file_path: string;
  error_count: number;
  warn_count: number;
}

export interface WindowStatePayload {
  is_maximized: boolean;
  is_fullscreen: boolean;
}

export interface BootstrapPayload {
  platform: "macos" | "windows" | "ios" | "android" | "linux";
  is_mobile: boolean;
  proxy_mechanism: string;
  status: EchoStatusSnapshot;
  tabs_state: TabsStatePayload;
  bookmarks: BookmarkItem[];
  history: HistoryItem[];
  downloads: DownloadRecord[];
  log_file_path: string;
  window_state: WindowStatePayload;
}
