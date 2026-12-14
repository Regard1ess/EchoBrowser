use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use url::Url;

const BOOKMARKS_FILE_NAME: &str = "bookmarks.json";
const HISTORY_FILE_NAME: &str = "history.json";
const MAX_HISTORY_ITEMS: usize = 300;

static HISTORY_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BookmarkItem {
    pub id: String,
    pub title: String,
    pub url: String,
    pub campus_intranet: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryItem {
    pub id: String,
    pub title: String,
    pub url: String,
    pub visited_at_ms: u64,
    pub campus_intranet: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserTabSnapshot {
    pub id: String,
    pub title: String,
    pub url: String,
    pub is_loading: bool,
    pub can_go_back: bool,
    pub can_go_forward: bool,
}

/// Default Shanghai Institute of Technology (上海应用技术大学) bookmarks preloaded on first run.
pub fn default_sit_bookmarks() -> Vec<BookmarkItem> {
    vec![
        BookmarkItem {
            id: "sit-oa".to_string(),
            title: "OA 系统".to_string(),
            url: "https://portal.sit.edu.cn".to_string(),
            campus_intranet: true,
        },
        BookmarkItem {
            id: "sit-jwxt".to_string(),
            title: "教务系统".to_string(),
            url: "https://jwxt.sit.edu.cn".to_string(),
            campus_intranet: true,
        },
        BookmarkItem {
            id: "sit-xg".to_string(),
            title: "学工系统".to_string(),
            url: "https://xg.sit.edu.cn".to_string(),
            campus_intranet: true,
        },
        BookmarkItem {
            id: "sit-lib".to_string(),
            title: "图书馆".to_string(),
            url: "https://lib.sit.edu.cn".to_string(),
            campus_intranet: true,
        },
    ]
}

fn is_legacy_untouched_default_bookmarks(items: &[BookmarkItem]) -> bool {
    const LEGACY_IDS_5: [&str; 5] = ["sit-portal", "sit-jwxt", "sit-xg", "sit-lib", "sit-home"];
    const LEGACY_TITLES_5: [&str; 5] = [
        "应技大信息门户",
        "本科教务系统",
        "学生工作系统",
        "图书馆数字资源",
        "上海应技大官网",
    ];
    if items.len() == 5
        && items
            .iter()
            .zip(LEGACY_IDS_5.iter().zip(LEGACY_TITLES_5.iter()))
            .all(|(item, (id, title))| item.id == *id && item.title == *title)
    {
        return true;
    }

    const LEGACY_IDS_4: [&str; 4] = ["sit-oa", "sit-jwxt", "sit-xg", "sit-lib"];
    const LEGACY_TITLES_4: [&str; 4] = [
        "上应大 OA 系统",
        "上应大教务系统",
        "上应大学工系统",
        "上应图书馆",
    ];
    items.len() == 4
        && items
            .iter()
            .zip(LEGACY_IDS_4.iter().zip(LEGACY_TITLES_4.iter()))
            .all(|(item, (id, title))| item.id == *id && item.title == *title)
}

fn urls_equivalent(a: &str, b: &str) -> bool {
    a.trim().trim_end_matches('/') == b.trim().trim_end_matches('/')
}

#[derive(Clone)]
pub struct BookmarkStore {
    path: PathBuf,
    lock: Arc<Mutex<()>>,
}

impl BookmarkStore {
    pub fn new(data_dir: &Path) -> io::Result<Self> {
        fs::create_dir_all(data_dir)?;
        let store = Self {
            path: data_dir.join(BOOKMARKS_FILE_NAME),
            lock: Arc::new(Mutex::new(())),
        };
        if !store.path.exists() {
            store.save_all(&default_sit_bookmarks())?;
        } else if let Ok(existing) = store.list_unlocked()
            && is_legacy_untouched_default_bookmarks(&existing)
        {
            store.save_all(&default_sit_bookmarks())?;
        }
        Ok(store)
    }

    pub fn list(&self) -> io::Result<Vec<BookmarkItem>> {
        let _guard = self.lock.lock().unwrap();
        self.list_unlocked()
    }

    fn list_unlocked(&self) -> io::Result<Vec<BookmarkItem>> {
        if !self.path.exists() {
            return Ok(default_sit_bookmarks());
        }
        let raw = fs::read(&self.path)?;
        serde_json::from_slice(&raw)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    }

    pub fn upsert(&self, title: &str, raw_url: &str) -> io::Result<Vec<BookmarkItem>> {
        let _guard = self.lock.lock().unwrap();
        let normalized_url = normalize_navigation_input(raw_url);
        let mut items = self.list_unlocked()?;
        let campus_intranet = is_likely_sit_campus_url(&normalized_url);
        if let Some(existing) = items
            .iter_mut()
            .find(|b| urls_equivalent(&b.url, &normalized_url))
        {
            if !title.trim().is_empty() {
                existing.title = title.trim().to_string();
            }
            existing.campus_intranet = campus_intranet;
        } else {
            let id = format!("bm-{}-{}", now_epoch_ms(), items.len() + 1);
            items.push(BookmarkItem {
                id,
                title: if title.trim().is_empty() {
                    normalized_url.clone()
                } else {
                    title.trim().to_string()
                },
                url: normalized_url,
                campus_intranet,
            });
        }
        self.save_all(&items)?;
        Ok(items)
    }

    pub fn remove(&self, id_or_url: &str) -> io::Result<Vec<BookmarkItem>> {
        let _guard = self.lock.lock().unwrap();
        let mut items = self.list_unlocked()?;
        items.retain(|b| b.id != id_or_url && !urls_equivalent(&b.url, id_or_url));
        self.save_all(&items)?;
        Ok(items)
    }

    fn save_all(&self, items: &[BookmarkItem]) -> io::Result<()> {
        let data = serde_json::to_vec_pretty(items)
            .map_err(|e| io::Error::other(format!("serialize bookmarks failed: {e}")))?;
        fs::write(&self.path, data)
    }
}

fn should_record_history_url(raw_url: &str) -> bool {
    let trimmed = raw_url.trim();
    !(trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("echo://newtab")
        || trimmed.starts_with("echo://")
        || trimmed.starts_with("about:")
        || trimmed.starts_with("data:")
        || trimmed.starts_with("javascript:"))
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Clone)]
pub struct HistoryStore {
    path: PathBuf,
    lock: Arc<Mutex<()>>,
}

impl HistoryStore {
    pub fn new(data_dir: &Path) -> io::Result<Self> {
        fs::create_dir_all(data_dir)?;
        Ok(Self {
            path: data_dir.join(HISTORY_FILE_NAME),
            lock: Arc::new(Mutex::new(())),
        })
    }

    pub fn list(&self) -> io::Result<Vec<HistoryItem>> {
        let _guard = self.lock.lock().unwrap();
        self.list_unlocked()
    }

    fn list_unlocked(&self) -> io::Result<Vec<HistoryItem>> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read(&self.path)?;
        serde_json::from_slice(&raw)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    }

    pub fn record(&self, title: &str, raw_url: &str) -> io::Result<Vec<HistoryItem>> {
        let trimmed_url = raw_url.trim();
        if !should_record_history_url(trimmed_url) {
            return self.list();
        }

        let _guard = self.lock.lock().unwrap();
        let mut items = self.list_unlocked().unwrap_or_default();
        let clean_title = title.trim();
        let prev_title = items
            .iter()
            .find(|item| urls_equivalent(&item.url, trimmed_url))
            .map(|item| item.title.clone());

        items.retain(|item| !urls_equivalent(&item.url, trimmed_url));

        let resolved_title = if !clean_title.is_empty()
            && clean_title != "新标签页"
            && (!urls_equivalent(clean_title, trimmed_url) || prev_title.is_none())
        {
            clean_title.to_string()
        } else {
            prev_title.unwrap_or_else(|| trimmed_url.to_string())
        };

        let seq = HISTORY_SEQ.fetch_add(1, Ordering::Relaxed);
        let visited_at_ms = now_epoch_ms();
        items.insert(
            0,
            HistoryItem {
                id: format!("hist-{visited_at_ms}-{seq}"),
                title: resolved_title,
                url: trimmed_url.to_string(),
                visited_at_ms,
                campus_intranet: is_likely_sit_campus_url(trimmed_url),
            },
        );
        if items.len() > MAX_HISTORY_ITEMS {
            items.truncate(MAX_HISTORY_ITEMS);
        }
        self.save_all(&items)?;
        Ok(items)
    }

    pub fn update_title(&self, raw_url: &str, title: &str) -> io::Result<Option<Vec<HistoryItem>>> {
        let trimmed_url = raw_url.trim();
        let clean_title = title.trim();
        if !should_record_history_url(trimmed_url)
            || clean_title.is_empty()
            || clean_title == "新标签页"
        {
            return Ok(None);
        }

        let _guard = self.lock.lock().unwrap();
        let mut items = self.list_unlocked().unwrap_or_default();
        if let Some(existing) = items
            .iter_mut()
            .find(|item| urls_equivalent(&item.url, trimmed_url))
        {
            if existing.title != clean_title {
                existing.title = clean_title.to_string();
                self.save_all(&items)?;
                return Ok(Some(items));
            }
        }
        Ok(None)
    }

    pub fn remove(&self, id_or_url: &str) -> io::Result<Vec<HistoryItem>> {
        let _guard = self.lock.lock().unwrap();
        let mut items = self.list_unlocked().unwrap_or_default();
        items.retain(|item| item.id != id_or_url && !urls_equivalent(&item.url, id_or_url));
        self.save_all(&items)?;
        Ok(items)
    }

    pub fn clear(&self) -> io::Result<Vec<HistoryItem>> {
        let _guard = self.lock.lock().unwrap();
        let empty: Vec<HistoryItem> = Vec::new();
        self.save_all(&empty)?;
        Ok(empty)
    }

    fn save_all(&self, items: &[HistoryItem]) -> io::Result<()> {
        let data = serde_json::to_vec_pretty(items)
            .map_err(|e| io::Error::other(format!("serialize history failed: {e}")))?;
        fs::write(&self.path, data)
    }
}

fn is_cjk_period_url_host(candidate_host_port: &str) -> bool {
    let bare_host = candidate_host_port
        .split_once(':')
        .map(|(h, _)| h)
        .unwrap_or(candidate_host_port);
    if bare_host.is_empty() {
        return false;
    }
    if bare_host.eq_ignore_ascii_case("localhost") || bare_host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    if !bare_host.contains('.') || bare_host.starts_with('.') || bare_host.ends_with('.') {
        return false;
    }
    let labels: Vec<&str> = bare_host.split('.').collect();
    if labels.len() < 2
        || labels.iter().any(|l| {
            l.is_empty() || !l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
    {
        return false;
    }
    let tld = labels.last().copied().unwrap_or_default();
    (tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic()))
        || tld.to_ascii_lowercase().starts_with("xn--")
}

fn normalize_cjk_period_if_url(trimmed: &str) -> String {
    if !trimmed.contains('。') || trimmed.contains(char::is_whitespace) {
        return trimmed.to_string();
    }

    for scheme in ["http://", "https://"] {
        if let Some(rest) = trimmed.strip_prefix(scheme) {
            let split_idx = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            let (host_port, tail) = rest.split_at(split_idx);
            let converted_host = host_port.replace('。', ".");
            if is_cjk_period_url_host(&converted_host) {
                return format!("{scheme}{converted_host}{tail}");
            }
            return trimmed.to_string();
        }
    }

    let split_idx = trimmed.find(['/', '?', '#']).unwrap_or(trimmed.len());
    let (host_port, tail) = trimmed.split_at(split_idx);
    let converted_host = host_port.replace('。', ".");
    if is_cjk_period_url_host(&converted_host) {
        return format!("{converted_host}{tail}");
    }

    trimmed.to_string()
}

/// Convert omnibox user input (URL, domain, intranet IP:port, or search query) into a valid target URL.
pub fn normalize_navigation_input(input: &str) -> String {
    let trimmed_raw = input.trim();
    if trimmed_raw.is_empty() || trimmed_raw.eq_ignore_ascii_case("echo://newtab") {
        return "echo://newtab".to_string();
    }
    let normalized_cjk = normalize_cjk_period_if_url(trimmed_raw);
    let trimmed = normalized_cjk.as_str();
    if trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("echo://")
        || trimmed.starts_with("about:")
    {
        return trimmed.to_string();
    }

    // Check if it looks like an IPv4 address (optionally with :port/path) -> default to http:// for campus intranet IPs
    let host_part = trimmed.split(['/', '?', '#']).next().unwrap_or(trimmed);
    let bare_host = host_part
        .split_once(':')
        .map(|(h, _)| h)
        .unwrap_or(host_part);

    if bare_host.eq_ignore_ascii_case("localhost") || bare_host.parse::<Ipv4Addr>().is_ok() {
        return format!("http://{trimmed}");
    }

    // Domain name heuristic (no spaces, contains a dot with valid TLD-like suffix)
    if !trimmed.contains(char::is_whitespace) && bare_host.contains('.') {
        let candidate = format!("https://{trimmed}");
        if Url::parse(&candidate).is_ok() {
            return candidate;
        }
    }

    // Otherwise perform a web search
    let encoded: String = url::form_urlencoded::byte_serialize(trimmed.as_bytes()).collect();
    format!("https://cn.bing.com/search?q={encoded}")
}

pub fn is_likely_sit_campus_url(raw_url: &str) -> bool {
    let Ok(parsed) = Url::parse(raw_url) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    is_likely_sit_campus_host(host)
}

pub fn is_likely_sit_campus_host(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if lower == "sit.edu.cn" || lower.ends_with(".sit.edu.cn") {
        return true;
    }
    if let Ok(ipv4) = lower.parse::<Ipv4Addr>() {
        let octets = ipv4.octets();
        // RFC1918 private campus blocks & SIT CERNET public ranges (210.35.0.0/16)
        return ipv4.is_private() || (octets[0] == 210 && octets[1] == 35);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_browser_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "echobrowser-browser-test-{label}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn normalizes_campus_domains_ips_and_search_queries() {
        assert_eq!(
            normalize_navigation_input("jwxt.sit.edu.cn"),
            "https://jwxt.sit.edu.cn"
        );
        assert_eq!(
            normalize_navigation_input("10.1.20.15:8080/login"),
            "http://10.1.20.15:8080/login"
        );
        assert_eq!(
            normalize_navigation_input("https://vpn1.sit.edu.cn"),
            "https://vpn1.sit.edu.cn"
        );
        assert_eq!(
            normalize_navigation_input("应技大选课时间"),
            "https://cn.bing.com/search?q=%E5%BA%94%E6%8A%80%E5%A4%A7%E9%80%89%E8%AF%BE%E6%97%B6%E9%97%B4"
        );
        assert_eq!(
            normalize_navigation_input("jwxt。sit。edu。cn"),
            "https://jwxt.sit.edu.cn"
        );
        assert_eq!(
            normalize_navigation_input("10。1。20。15:8080/login"),
            "http://10.1.20.15:8080/login"
        );
        assert_eq!(
            normalize_navigation_input("https://jwxt。sit。edu。cn/jwglxt"),
            "https://jwxt.sit.edu.cn/jwglxt"
        );
        assert_eq!(
            normalize_navigation_input("应技大选课时间。"),
            "https://cn.bing.com/search?q=%E5%BA%94%E6%8A%80%E5%A4%A7%E9%80%89%E8%AF%BE%E6%97%B6%E9%97%B4%E3%80%82"
        );
    }

    #[test]
    fn detects_sit_campus_hosts() {
        assert!(is_likely_sit_campus_host("jwxt.sit.edu.cn"));
        assert!(is_likely_sit_campus_host("sit.edu.cn"));
        assert!(is_likely_sit_campus_host("10.20.30.40"));
        assert!(is_likely_sit_campus_host("210.35.66.210"));
        assert!(!is_likely_sit_campus_host("github.com"));
    }

    #[test]
    fn default_bookmarks_match_four_sit_systems_and_migrate_legacy_defaults() {
        let defaults = default_sit_bookmarks();
        assert_eq!(defaults.len(), 4);
        assert_eq!(defaults[0].url, "https://portal.sit.edu.cn");
        assert_eq!(defaults[0].title, "OA 系统");
        assert_eq!(defaults[1].url, "https://jwxt.sit.edu.cn");
        assert_eq!(defaults[1].title, "教务系统");
        assert_eq!(defaults[2].url, "https://xg.sit.edu.cn");
        assert_eq!(defaults[2].title, "学工系统");
        assert_eq!(defaults[3].url, "https://lib.sit.edu.cn");
        assert_eq!(defaults[3].title, "图书馆");

        let dir = temp_browser_dir("legacy-bookmarks");
        fs::create_dir_all(&dir).unwrap();
        let legacy = vec![
            BookmarkItem {
                id: "sit-portal".into(),
                title: "应技大信息门户".into(),
                url: "https://myportal.sit.edu.cn/".into(),
                campus_intranet: true,
            },
            BookmarkItem {
                id: "sit-jwxt".into(),
                title: "本科教务系统".into(),
                url: "https://jwxt.sit.edu.cn/".into(),
                campus_intranet: true,
            },
            BookmarkItem {
                id: "sit-xg".into(),
                title: "学生工作系统".into(),
                url: "https://xg.sit.edu.cn/".into(),
                campus_intranet: true,
            },
            BookmarkItem {
                id: "sit-lib".into(),
                title: "图书馆数字资源".into(),
                url: "https://lib.sit.edu.cn/".into(),
                campus_intranet: true,
            },
            BookmarkItem {
                id: "sit-home".into(),
                title: "上海应技大官网".into(),
                url: "https://www.sit.edu.cn/".into(),
                campus_intranet: true,
            },
        ];
        fs::write(
            dir.join(BOOKMARKS_FILE_NAME),
            serde_json::to_vec_pretty(&legacy).unwrap(),
        )
        .unwrap();

        let store = BookmarkStore::new(&dir).unwrap();
        let migrated = store.list().unwrap();
        assert_eq!(migrated, defaults);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn history_store_records_deduplicates_updates_titles_and_clears() {
        let dir = temp_browser_dir("history");
        let store = HistoryStore::new(&dir).unwrap();
        assert!(store.list().unwrap().is_empty());

        // Internal pages are ignored
        store.record("新标签页", "echo://newtab").unwrap();
        assert!(store.list().unwrap().is_empty());

        store
            .record("https://jwxt.sit.edu.cn", "https://jwxt.sit.edu.cn")
            .unwrap();
        store
            .update_title("https://jwxt.sit.edu.cn/", "上海应用技术大学教学管理信息服务平台")
            .unwrap();
        store
            .record("上应大 OA 系统", "https://portal.sit.edu.cn")
            .unwrap();
        // Re-visiting jwxt moves it to top while preserving resolved title when new title is raw URL
        let items = store
            .record("https://jwxt.sit.edu.cn", "https://jwxt.sit.edu.cn")
            .unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].url, "https://jwxt.sit.edu.cn");
        assert_eq!(items[0].title, "上海应用技术大学教学管理信息服务平台");
        assert!(items[0].campus_intranet);
        assert_eq!(items[1].url, "https://portal.sit.edu.cn");

        let after_remove = store.remove(&items[0].id).unwrap();
        assert_eq!(after_remove.len(), 1);
        assert_eq!(after_remove[0].url, "https://portal.sit.edu.cn");

        let after_clear = store.clear().unwrap();
        assert!(after_clear.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
