use std::collections::VecDeque;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::Context;
use tracing_subscriber::prelude::*;
use tracing_subscriber::{EnvFilter, Layer};

const MAX_MEMORY_LOGS: usize = 1500;
const MAX_LOG_FILE_BYTES: u64 = 512 * 1024;
const PREV_SESSION_TAIL_LINES: usize = 120;

static GLOBAL_LOG_STORE: OnceLock<Arc<EchoLogStore>> = OnceLock::new();
static LOG_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub time_text: String,
    pub level: String,
    pub target: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogsSnapshotPayload {
    pub entries: Vec<LogEntry>,
    pub log_file_path: String,
    pub error_count: usize,
    pub warn_count: usize,
}

struct LogStoreInner {
    entries: VecDeque<LogEntry>,
    file: Option<File>,
    log_file_path: Option<PathBuf>,
    app_handle: Option<AppHandle>,
}

pub struct EchoLogStore {
    inner: Mutex<LogStoreInner>,
}

impl EchoLogStore {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(LogStoreInner {
                entries: VecDeque::with_capacity(256),
                file: None,
                log_file_path: None,
                app_handle: None,
            }),
        })
    }

    pub fn global() -> Arc<Self> {
        GLOBAL_LOG_STORE.get_or_init(Self::new).clone()
    }

    pub fn attach_storage_and_app(&self, data_dir: &Path, app_handle: AppHandle) {
        let logs_dir = data_dir.join("logs");
        let _ = fs::create_dir_all(&logs_dir);
        let log_path = logs_dir.join("echobrowser.log");
        let prev_path = logs_dir.join("echobrowser.prev.log");

        let mut prev_tail: Vec<LogEntry> = Vec::new();
        if let Ok(meta) = fs::metadata(&log_path) {
            if meta.len() > 0 {
                prev_tail = read_previous_log_tail(&log_path, PREV_SESSION_TAIL_LINES);
            }
            if meta.len() > MAX_LOG_FILE_BYTES {
                let _ = fs::rename(&log_path, &prev_path);
            }
        }

        let opened = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .ok();

        let mut guard = self.inner.lock().unwrap();
        guard.log_file_path = Some(log_path);
        guard.app_handle = Some(app_handle);

        if !prev_tail.is_empty() {
            let early_current: Vec<LogEntry> = guard.entries.drain(..).collect();
            for item in prev_tail {
                push_bounded(&mut guard.entries, item);
            }
            for item in early_current {
                push_bounded(&mut guard.entries, item);
            }
        }

        if let Some(mut f) = opened {
            let _ = writeln!(
                f,
                "\n========== EchoBrowser Session Start ({}) ==========",
                format_utc_iso(now_ms())
            );
            for entry in guard.entries.iter().filter(|e| e.target != "prev_session") {
                let _ = writeln!(
                    f,
                    "{} [{}] [{}] {}",
                    entry.time_text, entry.level, entry.target, entry.message
                );
            }
            let _ = f.flush();
            guard.file = Some(f);
        }
    }

    pub fn record(&self, level: &str, target: &str, raw_message: &str) {
        let ts = now_ms();
        let norm_level = normalize_level(level);
        let clean_msg = redact_sensitive(raw_message.trim());
        if clean_msg.is_empty() {
            return;
        }

        let entry = LogEntry {
            seq: LOG_SEQ.fetch_add(1, Ordering::Relaxed),
            timestamp_ms: ts,
            time_text: format_utc_iso(ts),
            level: norm_level.to_string(),
            target: target.trim().to_string(),
            message: clean_msg,
        };

        let app_to_emit = {
            let mut guard = self.inner.lock().unwrap();
            if let Some(f) = guard.file.as_mut() {
                let _ = writeln!(
                    f,
                    "{} [{}] [{}] {}",
                    entry.time_text, entry.level, entry.target, entry.message
                );
                if entry.level == "ERROR" || entry.level == "WARN" || entry.target.contains("panic")
                {
                    let _ = f.flush();
                }
            }
            let app = guard.app_handle.clone();
            push_bounded(&mut guard.entries, entry.clone());
            app
        };

        if let Some(app) = app_to_emit {
            let _ = app.emit("echo://log-entry", &entry);
        }
    }

    pub fn snapshot(&self, level_filter: Option<&str>, limit: Option<usize>) -> LogsSnapshotPayload {
        let guard = self.inner.lock().unwrap();
        let mut error_count = 0usize;
        let mut warn_count = 0usize;
        for e in &guard.entries {
            if e.level == "ERROR" {
                error_count += 1;
            } else if e.level == "WARN" {
                warn_count += 1;
            }
        }

        let filter_upper = level_filter
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty() && s != "ALL");

        let max_items = limit.unwrap_or(600).min(MAX_MEMORY_LOGS);
        let filtered: Vec<LogEntry> = guard
            .entries
            .iter()
            .rev()
            .filter(|e| match filter_upper.as_deref() {
                Some("ERROR") => e.level == "ERROR",
                Some("WARN") => e.level == "WARN" || e.level == "ERROR",
                Some(exact) => e.level == exact,
                None => true,
            })
            .take(max_items)
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();

        let log_file_path = guard
            .log_file_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();

        LogsSnapshotPayload {
            entries: filtered,
            log_file_path,
            error_count,
            warn_count,
        }
    }

    pub fn clear(&self) -> LogsSnapshotPayload {
        {
            let mut guard = self.inner.lock().unwrap();
            guard.entries.clear();
            if let Some(path) = guard.log_file_path.clone() {
                guard.file = None;
                if let Ok(mut truncated) = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(&path)
                {
                    let _ = writeln!(
                        truncated,
                        "========== EchoBrowser Logs Cleared ({}) ==========",
                        format_utc_iso(now_ms())
                    );
                    let _ = truncated.flush();
                    guard.file = Some(truncated);
                }
            }
        }
        self.record("INFO", "echo_browser::logging", "已清空运行日志");
        self.snapshot(None, None)
    }

    pub fn export_diagnostic_report(&self, header_summary: &str) -> String {
        let snap = self.snapshot(None, Some(MAX_MEMORY_LOGS));
        let mut out = String::with_capacity(snap.entries.len() * 96 + 512);
        out.push_str("==== EchoBrowser 诊断日志报告 ====\n");
        out.push_str(&format!("导出时间: {}\n", format_utc_iso(now_ms())));
        out.push_str(&format!("日志文件: {}\n", snap.log_file_path));
        if !header_summary.trim().is_empty() {
            out.push_str(header_summary.trim());
            out.push('\n');
        }
        out.push_str(&format!(
            "统计: 共 {} 条记录 (ERROR: {}, WARN: {})\n",
            snap.entries.len(),
            snap.error_count,
            snap.warn_count
        ));
        out.push_str("==================================\n\n");
        for e in snap.entries {
            out.push_str(&format!(
                "{} [{:<5}] [{}] {}\n",
                e.time_text, e.level, e.target, e.message
            ));
        }
        out
    }
}

fn push_bounded(deque: &mut VecDeque<LogEntry>, entry: LogEntry) {
    if deque.len() >= MAX_MEMORY_LOGS {
        deque.pop_front();
    }
    deque.push_back(entry);
}

fn normalize_level(raw: &str) -> &'static str {
    match raw.trim().to_ascii_uppercase().as_str() {
        "ERROR" | "ERR" | "FATAL" => "ERROR",
        "WARN" | "WARNING" => "WARN",
        "DEBUG" | "TRACE" => "DEBUG",
        _ => "INFO",
    }
}

fn redact_sensitive(msg: &str) -> String {
    let mut out = msg.to_string();
    for marker in ["SVPNCOOKIE=", "password=", "passwd=", "pwd="] {
        if let Some(idx) = out.find(marker) {
            let val_start = idx + marker.len();
            let rest = &out[val_start..];
            let val_end = rest
                .find(|c: char| c.is_whitespace() || c == ';' || c == '&' || c == '"' || c == '\'')
                .unwrap_or(rest.len());
            out.replace_range(val_start..val_start + val_end, "***REDACTED***");
        }
    }
    out
}

fn read_previous_log_tail(path: &Path, max_lines: usize) -> Vec<LogEntry> {
    let Ok(file) = File::open(path) else {
        return Vec::new();
    };
    let reader = BufReader::new(file);
    let mut ring: VecDeque<String> = VecDeque::with_capacity(max_lines + 1);
    for line in reader.lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("==========") {
            continue;
        }
        if ring.len() >= max_lines {
            ring.pop_front();
        }
        ring.push_back(trimmed.to_string());
    }
    if ring.is_empty() {
        return Vec::new();
    }

    let ts = now_ms();
    ring.into_iter()
        .map(|line| {
            let level = if line.contains("[ERROR]") {
                "ERROR"
            } else if line.contains("[WARN]") {
                "WARN"
            } else if line.contains("[DEBUG]") {
                "DEBUG"
            } else {
                "INFO"
            };
            LogEntry {
                seq: LOG_SEQ.fetch_add(1, Ordering::Relaxed),
                timestamp_ms: ts,
                time_text: "上次会话".to_string(),
                level: level.to_string(),
                target: "prev_session".to_string(),
                message: line,
            }
        })
        .collect()
}

struct MessageVisitor {
    message: String,
    fields: Vec<String>,
}

impl MessageVisitor {
    fn new() -> Self {
        Self {
            message: String::new(),
            fields: Vec::new(),
        }
    }

    fn finish(self) -> String {
        if self.fields.is_empty() {
            self.message
        } else if self.message.is_empty() {
            self.fields.join(" ")
        } else {
            format!("{} ({})", self.message, self.fields.join(", "))
        }
    }
}

impl Visit for MessageVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = value.to_string();
        } else {
            self.fields.push(format!("{}={}", field.name(), value));
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let formatted = format!("{value:?}");
        if field.name() == "message" {
            self.message = formatted.trim_matches('"').to_string();
        } else {
            self.fields.push(format!("{}={}", field.name(), formatted));
        }
    }
}

struct EchoTracingLayer {
    store: Arc<EchoLogStore>,
}

impl<S: Subscriber> Layer<S> for EchoTracingLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let meta = event.metadata();
        let level = match *meta.level() {
            Level::ERROR => "ERROR",
            Level::WARN => "WARN",
            Level::INFO => "INFO",
            Level::DEBUG | Level::TRACE => "DEBUG",
        };
        let mut visitor = MessageVisitor::new();
        event.record(&mut visitor);
        let msg = visitor.finish();
        self.store.record(level, meta.target(), &msg);
    }
}

pub fn init_logging_and_panic_hook() -> Arc<EchoLogStore> {
    let store = EchoLogStore::global();

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        EnvFilter::new("info,echo_core=debug,smelly_connect=info,echo_browser_lib=debug")
    });

    let fmt_layer = tracing_subscriber::fmt::layer().with_target(true);
    let store_layer = EchoTracingLayer {
        store: Arc::clone(&store),
    };

    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(fmt_layer)
        .with(store_layer)
        .try_init();

    let panic_store = Arc::clone(&store);
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let location = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown".to_string());
        let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "Box<dyn Any>".to_string()
        };
        panic_store.record(
            "ERROR",
            "rust::panic",
            &format!("捕获到未预期 Panic @ {location}: {payload}"),
        );
        default_hook(info);
    }));

    store
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Pure-Rust civil UTC timestamp formatter (`YYYY-MM-DD HH:MM:SS.mmmZ`) with zero external crate overhead.
fn format_utc_iso(ms: u64) -> String {
    let total_secs = (ms / 1000) as i64;
    let millis = ms % 1000;
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);

    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil_from_days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02} {hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_sensitive_tokens_and_formats_timestamps() {
        let masked = redact_sensitive("Cookie: SVPNCOOKIE=abc123secret; password=MyPassword99&ok=1");
        assert!(!masked.contains("abc123secret"));
        assert!(!masked.contains("MyPassword99"));
        assert!(masked.contains("SVPNCOOKIE=***REDACTED***"));
        assert!(masked.contains("password=***REDACTED***"));

        assert_eq!(format_utc_iso(0), "1970-01-01 00:00:00.000Z");
    }

    #[test]
    fn store_records_filters_and_exports_diagnostics() {
        let store = EchoLogStore::new();
        store.record("INFO", "echo_core::vpn", "隧道握手开始");
        store.record("WARN", "ios::wkwebview", "证书校验告警");
        store.record("ERROR", "echo_core::proxy", "上游网关连接超时");

        let all = store.snapshot(None, None);
        assert_eq!(all.entries.len(), 3);
        assert_eq!(all.error_count, 1);
        assert_eq!(all.warn_count, 1);

        let only_err = store.snapshot(Some("ERROR"), None);
        assert_eq!(only_err.entries.len(), 1);
        assert_eq!(only_err.entries[0].level, "ERROR");

        let report = store.export_diagnostic_report("运行平台: ios (aarch64)");
        assert!(report.contains("运行平台: ios (aarch64)"));
        assert!(report.contains("上游网关连接超时"));
    }
}
