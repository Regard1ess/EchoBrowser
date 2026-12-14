use std::net::IpAddr;

use crate::RouteProtocol;
use crate::resource::{DomainRule, IpRule};

pub fn domain_rule_matches(
    host: &str,
    port: u16,
    protocol: RouteProtocol,
    domain: &str,
    rule: &DomainRule,
) -> bool {
    route_protocol_matches(protocol, rule.protocol)
        && port >= rule.port_min
        && port <= rule.port_max
        && domain_matches(host, domain)
}

pub fn ip_rule_matches(ip: IpAddr, port: u16, protocol: RouteProtocol, rule: &IpRule) -> bool {
    route_protocol_matches(protocol, rule.protocol)
        && port >= rule.port_min
        && port <= rule.port_max
        && match (rule.ip_min, rule.ip_max, ip) {
            (IpAddr::V4(min), IpAddr::V4(max), IpAddr::V4(current)) => {
                current >= min && current <= max
            }
            (IpAddr::V6(min), IpAddr::V6(max), IpAddr::V6(current)) => {
                current >= min && current <= max
            }
            _ => false,
        }
}

fn route_protocol_matches(request: RouteProtocol, rule: RouteProtocol) -> bool {
    matches!(rule, RouteProtocol::All) || request == rule
}

fn domain_matches(host: &str, domain: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host).as_bytes();
    let domain = domain.strip_suffix('.').unwrap_or(domain).as_bytes();
    if host.is_empty() || domain.is_empty() || domain == b"." {
        return false;
    }

    let Some(start) = host.len().checked_sub(domain.len()) else {
        return false;
    };
    if !host[start..].eq_ignore_ascii_case(domain) {
        return false;
    }

    if domain[0] == b'.' {
        start > 0
    } else {
        start == 0 || host[start - 1] == b'.'
    }
}

#[cfg(test)]
mod tests {
    use super::domain_matches;

    #[test]
    fn matches_dns_names_case_insensitively_and_with_root_dot() {
        assert!(domain_matches("WWW.Example.COM.", "example.com."));
        assert!(domain_matches("WWW.Example.COM.", ".EXAMPLE.com."));
        assert!(!domain_matches("example.com", ".example.com"));
        assert!(!domain_matches("badexample.com", "example.com"));
        assert!(!domain_matches("example.com..", "example.com"));
        assert!(!domain_matches("host", "."));
    }
}
