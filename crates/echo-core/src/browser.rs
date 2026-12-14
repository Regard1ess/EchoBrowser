use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use url::Url;

const BOOKMARKS_FILE_NAME: &str = "bookmarks.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BookmarkItem {
    pub id: String,
    pub title: String,
    pub url: String,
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
            id: "sit-portal".to_string(),
            title: "应技大信息门户".to_string(),
            url: "https://myportal.sit.edu.cn/".to_string(),
            campus_intranet: true,
        },
        BookmarkItem {
            id: "sit-jwxt".to_string(),
            title: "本科教务系统".to_string(),
            url: "https://jwxt.sit.edu.cn/".to_string(),
            campus_intranet: true,
        },
        BookmarkItem {
            id: "sit-xg".to_string(),
            title: "学生工作系统".to_string(),
            url: "https://xg.sit.edu.cn/".to_string(),
            campus_intranet: true,
        },
        BookmarkItem {
            id: "sit-lib".to_string(),
            title: "图书馆数字资源".to_string(),
            url: "https://lib.sit.edu.cn/".to_string(),
            campus_intranet: true,
        },
        BookmarkItem {
            id: "sit-home".to_string(),
            title: "上海应技大官网".to_string(),
            url: "https://www.sit.edu.cn/".to_string(),
            campus_intranet: true,
        },
    ]
}

#[derive(Clone)]
pub struct BookmarkStore {
    path: PathBuf,
}

impl BookmarkStore {
    pub fn new(data_dir: &Path) -> io::Result<Self> {
        fs::create_dir_all(data_dir)?;
        let store = Self {
            path: data_dir.join(BOOKMARKS_FILE_NAME),
        };
        if !store.path.exists() {
            store.save_all(&default_sit_bookmarks())?;
        }
        Ok(store)
    }

    pub fn list(&self) -> io::Result<Vec<BookmarkItem>> {
        if !self.path.exists() {
            return Ok(default_sit_bookmarks());
        }
        let raw = fs::read(&self.path)?;
        serde_json::from_slice(&raw)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    }

    pub fn upsert(&self, title: &str, raw_url: &str) -> io::Result<Vec<BookmarkItem>> {
        let normalized_url = normalize_navigation_input(raw_url);
        let mut items = self.list()?;
        let campus_intranet = is_likely_sit_campus_url(&normalized_url);
        if let Some(existing) = items.iter_mut().find(|b| b.url == normalized_url) {
            if !title.trim().is_empty() {
                existing.title = title.trim().to_string();
            }
            existing.campus_intranet = campus_intranet;
        } else {
            let id = format!("bm-{}", items.len() + 1);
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
        let mut items = self.list()?;
        items.retain(|b| b.id != id_or_url && b.url != id_or_url);
        self.save_all(&items)?;
        Ok(items)
    }

    fn save_all(&self, items: &[BookmarkItem]) -> io::Result<()> {
        let data = serde_json::to_vec_pretty(items)
            .map_err(|e| io::Error::other(format!("serialize bookmarks failed: {e}")))?;
        fs::write(&self.path, data)
    }
}

/// Convert omnibox user input (URL, domain, intranet IP:port, or search query) into a valid target URL.
pub fn normalize_navigation_input(input: &str) -> String {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("echo://newtab") {
        return "echo://newtab".to_string();
    }
    if trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("echo://")
        || trimmed.starts_with("about:")
    {
        return trimmed.to_string();
    }

    // Check if it looks like an IPv4 address (optionally with :port/path) -> default to http:// for campus intranet IPs
    let host_part = trimmed
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(trimmed);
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
        // RFC1918 private campus blocks & SIT common campus ranges
        return ipv4.is_private() || (octets[0] == 210 && octets[1] == 35);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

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
    }

    #[test]
    fn detects_sit_campus_hosts() {
        assert!(is_likely_sit_campus_host("jwxt.sit.edu.cn"));
        assert!(is_likely_sit_campus_host("sit.edu.cn"));
        assert!(is_likely_sit_campus_host("10.20.30.40"));
        assert!(!is_likely_sit_campus_host("github.com"));
    }
}
