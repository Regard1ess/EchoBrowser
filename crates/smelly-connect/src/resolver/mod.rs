use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{debug, warn};

use crate::error::ResolveError;
use crate::transport::TransportStack;

const VPN_DNS_UDP_TIMEOUT: Duration = Duration::from_millis(1_500);
const VPN_DNS_TCP_TIMEOUT: Duration = Duration::from_millis(2_400);
const OS_DNS_TIMEOUT: Duration = Duration::from_millis(3_000);
const DOH_TIMEOUT: Duration = Duration::from_millis(2_500);
const DNS_CACHE_MAX_ENTRIES: usize = 1024;
const DOH_ENDPOINTS: &[&str] = &[
    "https://223.5.5.5/dns-query",
    "https://1.12.12.12/dns-query",
];

static DNS_TX_SEQ: AtomicU16 = AtomicU16::new(0x2401);

#[derive(Clone, Copy)]
struct CachedDnsEntry {
    ip: Ipv4Addr,
    expires_at: Instant,
}

#[derive(Clone)]
struct VpnDnsUpstream {
    servers: Vec<Ipv4Addr>,
    transport: TransportStack,
}

#[derive(Clone)]
pub struct SessionResolver {
    static_dns: HashMap<String, IpAddr>,
    remote_dns: Option<HashMap<String, IpAddr>>,
    system_dns: HashMap<String, IpAddr>,
    vpn_dns: Option<VpnDnsUpstream>,
    cache: Arc<Mutex<HashMap<String, CachedDnsEntry>>>,
}

impl SessionResolver {
    pub fn new(
        static_dns: HashMap<String, IpAddr>,
        remote_dns: Option<HashMap<String, IpAddr>>,
        system_dns: HashMap<String, IpAddr>,
    ) -> Self {
        Self {
            static_dns,
            remote_dns,
            system_dns,
            vpn_dns: None,
            cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn with_vpn_dns(
        mut self,
        remote_dns_servers: Vec<Ipv4Addr>,
        transport: TransportStack,
    ) -> Self {
        if !remote_dns_servers.is_empty() {
            self.vpn_dns = Some(VpnDnsUpstream {
                servers: remote_dns_servers,
                transport,
            });
        }
        self
    }

    pub async fn resolve(&self, host: &str) -> Result<IpAddr, ResolveError> {
        self.resolve_for_vpn(host).await
    }

    /// Resolve a target hostname intended for campus VPN routing.
    ///
    /// Order of precedence:
    /// 1. Sangfor static DNS mappings (`<Dns data="..."/>`)
    /// 2. In-memory TTL cache of previously verified non-Fake-IP records
    /// 3. In-tunnel campus DNS server (`<Dns dnsserver="..."/>`) via VPN UDP:53 / TCP:53
    /// 4. Local OS resolver (`lookup_host`), strictly rejecting Fake-IP / bogon ranges (`198.18.0.0/15`, etc.)
    /// 5. Encrypted RFC 8484 DNS-over-HTTPS (`223.5.5.5` / `1.12.12.12` with `no_proxy`) to bypass local Fake-IP hijacking
    pub async fn resolve_for_vpn(&self, host: &str) -> Result<IpAddr, ResolveError> {
        if let Some(ip) = self.lookup_static_maps(host) {
            return Ok(ip);
        }

        let normalized = normalize_cache_key(host);
        if let Some(ip) = self.lookup_cache(&normalized) {
            return Ok(IpAddr::V4(ip));
        }

        let mut vpn_dns_failed = false;
        if let Some(vpn_dns) = &self.vpn_dns
            && !vpn_dns.transport.is_closed()
        {
            match query_vpn_dns_servers(vpn_dns, &normalized).await {
                VpnDnsLookup::Resolved { ip, ttl_secs } => {
                    self.insert_cache(&normalized, ip, ttl_secs);
                    return Ok(IpAddr::V4(ip));
                }
                VpnDnsLookup::NotFound => {}
                VpnDnsLookup::Failed => {
                    vpn_dns_failed = true;
                }
            }
        }

        // Fallback to clean external resolution (rejects Clash/Surge 198.18.0.0/15 Fake-IP and rescues via DoH).
        // Do not cache the external IP when campus VPN DNS had a transient failure so the next lookup retries it.
        let (ip, ttl_secs) = resolve_clean_external_ipv4_with_ttl(&normalized).await?;
        if !vpn_dns_failed {
            self.insert_cache(&normalized, ip, ttl_secs);
        }
        Ok(IpAddr::V4(ip))
    }

    /// Resolve a non-campus hostname in SmartSplit mode without sending external DNS traffic
    /// into the campus VPN tunnel and while preserving local TUN / Fake-IP compatibility for direct traffic.
    pub async fn resolve_for_direct(&self, host: &str) -> Result<IpAddr, ResolveError> {
        if let Some(ip) = self.lookup_static_maps(host) {
            return Ok(ip);
        }

        match tokio::time::timeout(OS_DNS_TIMEOUT, tokio::net::lookup_host((host, 0))).await {
            Ok(Ok(addrs)) => addrs
                .filter_map(|addr| match addr.ip() {
                    IpAddr::V4(ip) => Some(IpAddr::V4(ip)),
                    IpAddr::V6(_) => None,
                })
                .next()
                .ok_or(ResolveError::NoRecordFound),
            _ => Err(ResolveError::NoRecordFound),
        }
    }

    fn lookup_static_maps(&self, host: &str) -> Option<IpAddr> {
        if let Some(ip) = lookup_dns(&self.static_dns, host) {
            return Some(ip);
        }
        if let Some(remote_dns) = &self.remote_dns
            && let Some(ip) = lookup_dns(remote_dns, host)
        {
            return Some(ip);
        }
        lookup_dns(&self.system_dns, host)
    }

    fn lookup_cache(&self, normalized_host: &str) -> Option<Ipv4Addr> {
        let Ok(mut guard) = self.cache.lock() else {
            return None;
        };
        if let Some(entry) = guard.get(normalized_host).copied() {
            if Instant::now() < entry.expires_at {
                return Some(entry.ip);
            }
            guard.remove(normalized_host);
        }
        None
    }

    fn insert_cache(&self, normalized_host: &str, ip: Ipv4Addr, ttl_secs: u32) {
        if is_fake_or_unroutable_vpn_ipv4(ip) {
            return;
        }
        let Ok(mut guard) = self.cache.lock() else {
            return;
        };
        if guard.len() >= DNS_CACHE_MAX_ENTRIES {
            let now = Instant::now();
            guard.retain(|_, v| now < v.expires_at);
            if guard.len() >= DNS_CACHE_MAX_ENTRIES {
                guard.clear();
            }
        }
        let ttl = Duration::from_secs(u64::from(ttl_secs.clamp(30, 600)));
        guard.insert(
            normalized_host.to_string(),
            CachedDnsEntry {
                ip,
                expires_at: Instant::now() + ttl,
            },
        );
    }
}

/// Returns `true` if `ip` is a Clash/Surge/Mihomo Fake-IP (`198.18.0.0/15`, RFC 2544 benchmark)
/// or non-routable bogon address that must NEVER be encapsulated into a Sangfor L3IP VPN tunnel.
pub fn is_fake_or_unroutable_vpn_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    // 198.18.0.0/15: RFC 2544 benchmark subnet used by Clash / Mihomo / Surge / Sing-box / Shadowrocket Fake-IP
    if octets[0] == 198 && (octets[1] == 18 || octets[1] == 19) {
        return true;
    }
    octets[0] == 0
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || octets[0] >= 224
}

pub fn parse_remote_dns_servers(raw: Option<&str>) -> Vec<Ipv4Addr> {
    let Some(raw) = raw else {
        return Vec::new();
    };
    let mut servers = Vec::new();
    for part in raw.split([';', ',', ' ', '\t']) {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let ip_part = trimmed.strip_suffix(":53").unwrap_or(trimmed);
        if let Ok(ip) = ip_part.parse::<Ipv4Addr>()
            && !is_fake_or_unroutable_vpn_ipv4(ip)
            && !servers.contains(&ip)
        {
            servers.push(ip);
        }
    }
    servers
}

pub(crate) async fn resolve_clean_external_ipv4(host: &str) -> Result<Ipv4Addr, ResolveError> {
    resolve_clean_external_ipv4_with_ttl(host)
        .await
        .map(|(ip, _)| ip)
}

async fn resolve_clean_external_ipv4_with_ttl(
    host: &str,
) -> Result<(Ipv4Addr, u32), ResolveError> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return if is_fake_or_unroutable_vpn_ipv4(ip) {
            Err(ResolveError::NoRecordFound)
        } else {
            Ok((ip, 300))
        };
    }

    let mut saw_fake_ip = false;
    if let Ok(Ok(addrs)) =
        tokio::time::timeout(OS_DNS_TIMEOUT, tokio::net::lookup_host((host, 0))).await
    {
        for addr in addrs {
            if let IpAddr::V4(ip) = addr.ip() {
                if is_fake_or_unroutable_vpn_ipv4(ip) {
                    saw_fake_ip = true;
                } else {
                    return Ok((ip, 180));
                }
            }
        }
    }

    if let Some((ip, ttl)) = query_doh_ipv4(host).await {
        if saw_fake_ip {
            debug!(
                host,
                resolved_ip = %ip,
                "bypassed local Fake-IP DNS hijack via encrypted DoH"
            );
        }
        return Ok((ip, ttl));
    }

    Err(ResolveError::NoRecordFound)
}

enum VpnDnsLookup {
    Resolved { ip: Ipv4Addr, ttl_secs: u32 },
    NotFound,
    Failed,
}

async fn query_vpn_dns_servers(vpn_dns: &VpnDnsUpstream, host: &str) -> VpnDnsLookup {
    let mut saw_authoritative_miss = false;

    for &dns_ip in &vpn_dns.servers {
        let tx_id = next_dns_tx_id();
        let Some(query) = build_dns_a_query(tx_id, host) else {
            return VpnDnsLookup::NotFound;
        };

        // 1. Try fast UDP:53 over VPN smoltcp stack
        match query_vpn_dns_udp(&vpn_dns.transport, dns_ip, tx_id, &query).await {
            DnsParseOutcome::Resolved { ip, ttl_secs } => {
                debug!(
                    host,
                    resolved_ip = %ip,
                    dns_server = %dns_ip,
                    proto = "udp",
                    "resolved campus domain via in-tunnel VPN DNS"
                );
                return VpnDnsLookup::Resolved { ip, ttl_secs };
            }
            DnsParseOutcome::AuthoritativeNoRecord => {
                saw_authoritative_miss = true;
                continue;
            }
            DnsParseOutcome::Truncated | DnsParseOutcome::Invalid => {}
        }

        // 2. Fallback to TCP:53 over VPN smoltcp stack (handles truncated responses or UDP-filtered ACLs)
        if !vpn_dns.transport.is_closed() {
            let tcp_tx_id = next_dns_tx_id();
            if let Some(tcp_query) = build_dns_a_query(tcp_tx_id, host) {
                match query_vpn_dns_tcp(&vpn_dns.transport, dns_ip, tcp_tx_id, &tcp_query).await {
                    DnsParseOutcome::Resolved { ip, ttl_secs } => {
                        debug!(
                            host,
                            resolved_ip = %ip,
                            dns_server = %dns_ip,
                            proto = "tcp",
                            "resolved campus domain via in-tunnel VPN DNS"
                        );
                        return VpnDnsLookup::Resolved { ip, ttl_secs };
                    }
                    DnsParseOutcome::AuthoritativeNoRecord => {
                        saw_authoritative_miss = true;
                    }
                    DnsParseOutcome::Truncated | DnsParseOutcome::Invalid => {}
                }
            }
        }
    }

    if saw_authoritative_miss {
        VpnDnsLookup::NotFound
    } else {
        VpnDnsLookup::Failed
    }
}

async fn query_vpn_dns_udp(
    transport: &TransportStack,
    dns_ip: Ipv4Addr,
    tx_id: u16,
    query: &[u8],
) -> DnsParseOutcome {
    let Ok(socket) = transport.bind_udp().await else {
        return DnsParseOutcome::Invalid;
    };
    let target = SocketAddr::new(IpAddr::V4(dns_ip), 53);

    for _attempt in 0..2 {
        if socket.send_to(query, target).await.is_err() {
            return DnsParseOutcome::Invalid;
        }
        let mut buf = [0u8; 1500];
        match tokio::time::timeout(VPN_DNS_UDP_TIMEOUT, socket.recv_from(&mut buf)).await {
            Ok(Ok((n, _peer))) => {
                let outcome = parse_dns_a_response(tx_id, &buf[..n]);
                if !matches!(outcome, DnsParseOutcome::Invalid) {
                    return outcome;
                }
            }
            Ok(Err(_)) => return DnsParseOutcome::Invalid,
            Err(_) => continue,
        }
    }
    DnsParseOutcome::Invalid
}

async fn query_vpn_dns_tcp(
    transport: &TransportStack,
    dns_ip: Ipv4Addr,
    tx_id: u16,
    query: &[u8],
) -> DnsParseOutcome {
    let target = SocketAddr::new(IpAddr::V4(dns_ip), 53);
    let io_fut = async {
        let mut stream = transport.connect(target).await?;
        let len_bytes = (query.len() as u16).to_be_bytes();
        let mut framed = Vec::with_capacity(2 + query.len());
        framed.extend_from_slice(&len_bytes);
        framed.extend_from_slice(query);
        stream.write_all(&framed).await?;
        stream.flush().await?;

        let mut resp_len_buf = [0u8; 2];
        stream.read_exact(&mut resp_len_buf).await?;
        let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
        if resp_len < 12 || resp_len > 8192 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid TCP DNS response length",
            ));
        }
        let mut body = vec![0u8; resp_len];
        stream.read_exact(&mut body).await?;
        let _ = stream.shutdown().await;
        Ok::<Vec<u8>, std::io::Error>(body)
    };

    match tokio::time::timeout(VPN_DNS_TCP_TIMEOUT, io_fut).await {
        Ok(Ok(body)) => parse_dns_a_response(tx_id, &body),
        _ => DnsParseOutcome::Invalid,
    }
}

fn doh_http_client() -> Option<&'static reqwest::Client> {
    static CLIENT: OnceLock<Option<reqwest::Client>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .no_proxy()
                .timeout(DOH_TIMEOUT)
                .build()
                .ok()
        })
        .as_ref()
}

async fn query_doh_ipv4(host: &str) -> Option<(Ipv4Addr, u32)> {
    // RFC 8484 recommends DNS ID = 0 for DoH wireformat requests.
    let query = build_dns_a_query(0, host)?;
    let client = doh_http_client()?;

    for &endpoint in DOH_ENDPOINTS {
        let resp = match client
            .post(endpoint)
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .body(query.clone())
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                warn!(endpoint, status = %r.status(), "DoH server returned non-200");
                continue;
            }
            Err(_) => continue,
        };

        let Ok(bytes) = resp.bytes().await else {
            continue;
        };

        match parse_dns_a_response(0, &bytes) {
            DnsParseOutcome::Resolved { ip, ttl_secs } => return Some((ip, ttl_secs)),
            DnsParseOutcome::AuthoritativeNoRecord => return None,
            DnsParseOutcome::Truncated | DnsParseOutcome::Invalid => continue,
        }
    }
    None
}

fn next_dns_tx_id() -> u16 {
    let id = DNS_TX_SEQ.fetch_add(1, Ordering::Relaxed);
    if id == 0 { 1 } else { id }
}

fn normalize_cache_key(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DnsParseOutcome {
    Resolved { ip: Ipv4Addr, ttl_secs: u32 },
    AuthoritativeNoRecord,
    Truncated,
    Invalid,
}

fn build_dns_a_query(tx_id: u16, host: &str) -> Option<Vec<u8>> {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }

    let mut packet = Vec::with_capacity(18 + trimmed.len());
    // Header: ID, Flags (0x0100 = Standard query + Recursion Desired), QDCOUNT=1
    packet.extend_from_slice(&tx_id.to_be_bytes());
    packet.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);

    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return None;
        }
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0x00);
    // QTYPE = A (1), QCLASS = IN (1)
    packet.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    Some(packet)
}

fn parse_dns_a_response(expected_tx_id: u16, packet: &[u8]) -> DnsParseOutcome {
    if packet.len() < 12 {
        return DnsParseOutcome::Invalid;
    }
    let tx_id = u16::from_be_bytes([packet[0], packet[1]]);
    if tx_id != expected_tx_id {
        return DnsParseOutcome::Invalid;
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    // Must be a response (QR == 1)
    if (flags & 0x8000) == 0 {
        return DnsParseOutcome::Invalid;
    }
    let truncated = (flags & 0x0200) != 0;
    let rcode = flags & 0x000f;
    if rcode != 0 && rcode != 3 {
        return DnsParseOutcome::Invalid;
    }

    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;

    let mut offset = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(packet, offset) else {
            return DnsParseOutcome::Invalid;
        };
        if next + 4 > packet.len() {
            return DnsParseOutcome::Invalid;
        }
        offset = next + 4;
    }

    for _ in 0..ancount {
        let Some(next) = skip_dns_name(packet, offset) else {
            return if truncated {
                DnsParseOutcome::Truncated
            } else {
                DnsParseOutcome::Invalid
            };
        };
        if next + 10 > packet.len() {
            return if truncated {
                DnsParseOutcome::Truncated
            } else {
                DnsParseOutcome::Invalid
            };
        }
        let rtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
        let rclass = u16::from_be_bytes([packet[next + 2], packet[next + 3]]);
        let ttl = u32::from_be_bytes([
            packet[next + 4],
            packet[next + 5],
            packet[next + 6],
            packet[next + 7],
        ]);
        let rdlen = u16::from_be_bytes([packet[next + 8], packet[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start.saturating_add(rdlen);
        if rdata_end > packet.len() {
            return if truncated {
                DnsParseOutcome::Truncated
            } else {
                DnsParseOutcome::Invalid
            };
        }

        if rtype == 1 && rclass == 1 && rdlen == 4 {
            let ip = Ipv4Addr::new(
                packet[rdata_start],
                packet[rdata_start + 1],
                packet[rdata_start + 2],
                packet[rdata_start + 3],
            );
            if !is_fake_or_unroutable_vpn_ipv4(ip) {
                return DnsParseOutcome::Resolved {
                    ip,
                    ttl_secs: ttl.clamp(30, 600),
                };
            }
        }
        offset = rdata_end;
    }

    if truncated {
        DnsParseOutcome::Truncated
    } else {
        DnsParseOutcome::AuthoritativeNoRecord
    }
}

fn skip_dns_name(packet: &[u8], mut offset: usize) -> Option<usize> {
    let mut steps = 0usize;
    while offset < packet.len() && steps < 128 {
        steps += 1;
        let len = packet[offset];
        if len == 0 {
            return Some(offset + 1);
        }
        // RFC 1035 compression pointer: top two bits 11 (0xC0)
        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= packet.len() {
                return None;
            }
            return Some(offset + 2);
        }
        // Extended/reserved label types
        if (len & 0xC0) != 0 {
            return None;
        }
        offset = offset.checked_add(1 + usize::from(len))?;
    }
    None
}

fn lookup_dns(records: &HashMap<String, IpAddr>, host: &str) -> Option<IpAddr> {
    if let Some(ip) = records.get(host) {
        return Some(*ip);
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    records.iter().find_map(|(name, ip)| {
        let name = name.strip_suffix('.').unwrap_or(name);
        name.eq_ignore_ascii_case(host).then_some(*ip)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_records_match_case_and_root_dot() {
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let records = HashMap::from([("www.Example.com.".to_string(), ip)]);
        assert_eq!(lookup_dns(&records, "WWW.example.COM"), Some(ip));
        assert_eq!(lookup_dns(&records, "www.example.com.."), None);
    }

    #[test]
    fn detects_clash_surge_fake_ip_and_bogons() {
        // Clash / Mihomo / Surge Fake-IP pool 198.18.0.0/15
        assert!(is_fake_or_unroutable_vpn_ipv4(Ipv4Addr::new(198, 18, 0, 15)));
        assert!(is_fake_or_unroutable_vpn_ipv4(Ipv4Addr::new(198, 18, 0, 73)));
        assert!(is_fake_or_unroutable_vpn_ipv4(Ipv4Addr::new(198, 19, 255, 254)));
        assert!(is_fake_or_unroutable_vpn_ipv4(Ipv4Addr::LOCALHOST));
        assert!(is_fake_or_unroutable_vpn_ipv4(Ipv4Addr::UNSPECIFIED));

        // Legitimate SIT campus public & private IPs
        assert!(!is_fake_or_unroutable_vpn_ipv4(Ipv4Addr::new(210, 35, 66, 210)));
        assert!(!is_fake_or_unroutable_vpn_ipv4(Ipv4Addr::new(172, 24, 9, 115)));
        assert!(!is_fake_or_unroutable_vpn_ipv4(Ipv4Addr::new(10, 1, 2, 3)));
        assert!(!is_fake_or_unroutable_vpn_ipv4(Ipv4Addr::new(198, 20, 1, 1)));
    }

    #[test]
    fn parses_multiple_remote_dns_servers() {
        let servers = parse_remote_dns_servers(Some("210.35.64.1;172.24.1.53, 198.18.0.2; 210.35.64.1"));
        assert_eq!(
            servers,
            vec![Ipv4Addr::new(210, 35, 64, 1), Ipv4Addr::new(172, 24, 1, 53)]
        );
    }

    #[test]
    fn builds_and_parses_dns_wire_cname_plus_a_record() {
        let query = build_dns_a_query(0x4242, "authserver.sit.edu.cn").expect("valid query");
        assert_eq!(&query[0..2], &[0x42, 0x42]);

        // Craft response echoing question + CNAME + A record (210.35.66.100)
        let mut resp = Vec::new();
        resp.extend_from_slice(&0x4242u16.to_be_bytes());
        resp.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, RCODE=0
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        resp.extend_from_slice(&2u16.to_be_bytes()); // ANCOUNT=2
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        // Echo question section
        resp.extend_from_slice(&query[12..]);
        // Answer 1: CNAME (TYPE=5) compressed name 0xC00C -> dummy 2-byte target 0xC00C
        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0, 0, 0, 120, 0x00, 0x02, 0xC0, 0x0C]);
        // Answer 2: A (TYPE=1, CLASS=1) -> 210.35.66.100
        resp.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 180, 0x00, 0x04, 210, 35, 66, 100,
        ]);

        assert_eq!(
            parse_dns_a_response(0x4242, &resp),
            DnsParseOutcome::Resolved {
                ip: Ipv4Addr::new(210, 35, 66, 100),
                ttl_secs: 180,
            }
        );
    }

    #[test]
    fn rejects_fake_ip_inside_dns_wire_response() {
        let query = build_dns_a_query(0x1111, "xg.sit.edu.cn").unwrap();
        let mut resp = Vec::new();
        resp.extend_from_slice(&0x1111u16.to_be_bytes());
        resp.extend_from_slice(&0x8180u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&[0, 0, 0, 0]);
        resp.extend_from_slice(&query[12..]);
        // Fake-IP 198.18.0.73 must be ignored!
        resp.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x04, 198, 18, 0, 73,
        ]);

        assert_eq!(
            parse_dns_a_response(0x1111, &resp),
            DnsParseOutcome::AuthoritativeNoRecord
        );
    }

    struct MockVpnDnsUdp {
        reply_ip: Ipv4Addr,
        last_query_tx: Mutex<Option<u16>>,
    }

    impl crate::transport::datagram::AsyncDatagramSocket for MockVpnDnsUdp {
        fn send_to<'a>(
            &'a self,
            data: &'a [u8],
            target: SocketAddr,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<usize>> + Send + 'a>>
        {
            assert_eq!(target, "10.10.0.21:53".parse::<SocketAddr>().unwrap());
            let tx_id = u16::from_be_bytes([data[0], data[1]]);
            *self.last_query_tx.lock().unwrap() = Some(tx_id);
            let len = data.len();
            Box::pin(async move { Ok(len) })
        }

        fn recv_from<'a>(
            &'a self,
            buf: &'a mut [u8],
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = std::io::Result<(usize, SocketAddr)>>
                    + Send
                    + 'a,
            >,
        > {
            let tx_id = self.last_query_tx.lock().unwrap().unwrap_or(1);
            let ip = self.reply_ip.octets();
            Box::pin(async move {
                let mut pkt = Vec::new();
                pkt.extend_from_slice(&tx_id.to_be_bytes());
                pkt.extend_from_slice(&0x8180u16.to_be_bytes());
                pkt.extend_from_slice(&0u16.to_be_bytes()); // QDCOUNT=0
                pkt.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
                pkt.extend_from_slice(&[0, 0, 0, 0]);
                pkt.extend_from_slice(&[
                    0x00, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 120, 0x00, 0x04, ip[0], ip[1], ip[2],
                    ip[3],
                ]);
                buf[..pkt.len()].copy_from_slice(&pkt);
                Ok((pkt.len(), "10.10.0.21:53".parse().unwrap()))
            })
        }

        fn local_addr(&self) -> std::io::Result<SocketAddr> {
            Ok("2.0.1.10:53000".parse().unwrap())
        }
    }

    #[tokio::test]
    async fn resolves_campus_hosts_via_in_tunnel_vpn_dns_udp_and_tcp_fallback() {
        // 1. UDP:53 over VPN transport
        let udp_calls = Arc::new( std::sync::atomic::AtomicUsize::new(0) );
        let udp_calls_clone = Arc::clone(&udp_calls);
        let transport_udp = TransportStack::new(|_| async {
            Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "tcp unused",
            ))
        })
        .with_udp_binder(move || {
            udp_calls_clone.fetch_add(1, Ordering::SeqCst);
            async move {
                Ok(crate::transport::VpnUdpSocket::new(MockVpnDnsUdp {
                    reply_ip: Ipv4Addr::new(172, 24, 19, 88),
                    last_query_tx: Mutex::new(None),
                }))
            }
        });

        let resolver = SessionResolver::new(HashMap::new(), None, HashMap::new())
            .with_vpn_dns(vec![Ipv4Addr::new(10, 10, 0, 21)], transport_udp);

        let ip1 = resolver
            .resolve_for_vpn("authserver.sit.edu.cn")
            .await
            .unwrap();
        assert_eq!(ip1, IpAddr::V4(Ipv4Addr::new(172, 24, 19, 88)));
        // Second lookup must hit TTL cache without binding another UDP socket
        let ip2 = resolver
            .resolve_for_vpn("AUTHSERVER.sit.edu.cn.")
            .await
            .unwrap();
        assert_eq!(ip2, IpAddr::V4(Ipv4Addr::new(172, 24, 19, 88)));
        assert_eq!(udp_calls.load(Ordering::SeqCst), 1);

        // 2. TCP:53 fallback when UDP binder is unavailable/filtered
        let transport_tcp = TransportStack::new(|target| async move {
            assert_eq!(target.host(), "10.10.0.21");
            assert_eq!(target.port(), 53);
            let (client, mut server) = tokio::io::duplex(2048);
            tokio::spawn(async move {
                let mut len_buf = [0u8; 2];
                server.read_exact(&mut len_buf).await.unwrap();
                let qlen = u16::from_be_bytes(len_buf) as usize;
                let mut q = vec![0u8; qlen];
                server.read_exact(&mut q).await.unwrap();
                let tx_id = u16::from_be_bytes([q[0], q[1]]);

                let mut body = Vec::new();
                body.extend_from_slice(&tx_id.to_be_bytes());
                body.extend_from_slice(&0x8180u16.to_be_bytes());
                body.extend_from_slice(&0u16.to_be_bytes());
                body.extend_from_slice(&1u16.to_be_bytes());
                body.extend_from_slice(&[0, 0, 0, 0]);
                body.extend_from_slice(&[
                    0x00, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 90, 0x00, 0x04, 210, 35, 66, 73,
                ]);
                server
                    .write_all(&(body.len() as u16).to_be_bytes())
                    .await
                    .unwrap();
                server.write_all(&body).await.unwrap();
            });
            Ok(crate::transport::VpnStream::new(client))
        });

        let tcp_resolver = SessionResolver::new(HashMap::new(), None, HashMap::new())
            .with_vpn_dns(vec![Ipv4Addr::new(10, 10, 0, 21)], transport_tcp);
        let tcp_ip = tcp_resolver
            .resolve_for_vpn("xg.sit.edu.cn")
            .await
            .unwrap();
        assert_eq!(tcp_ip, IpAddr::V4(Ipv4Addr::new(210, 35, 66, 73)));
    }
}
