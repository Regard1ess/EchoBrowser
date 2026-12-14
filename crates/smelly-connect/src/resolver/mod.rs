use std::collections::HashMap;
use std::net::IpAddr;

use crate::error::ResolveError;

#[derive(Clone)]
pub struct SessionResolver {
    static_dns: HashMap<String, IpAddr>,
    remote_dns: Option<HashMap<String, IpAddr>>,
    system_dns: HashMap<String, IpAddr>,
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
        }
    }

    pub async fn resolve_for_vpn(&self, host: &str) -> Result<IpAddr, ResolveError> {
        if let Some(ip) = lookup_dns(&self.static_dns, host) {
            return Ok(ip);
        }
        if let Some(remote_dns) = &self.remote_dns
            && let Some(ip) = lookup_dns(remote_dns, host)
        {
            return Ok(ip);
        }
        if let Some(ip) = lookup_dns(&self.system_dns, host) {
            return Ok(ip);
        }

        tokio::net::lookup_host((host, 0))
            .await
            .map_err(|_| ResolveError::NoRecordFound)?
            .find_map(|addr| match addr.ip() {
                IpAddr::V4(ip) => Some(IpAddr::V4(ip)),
                IpAddr::V6(_) => None,
            })
            .ok_or(ResolveError::NoRecordFound)
    }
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
}
