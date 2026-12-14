use std::collections::HashMap;
use std::io::{self, IoSlice};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tracing::{info, warn};

use crate::domain::route_policy::RoutePolicy;
use crate::error::{Error, ProxyError, RouteDecisionError, TransportError};
use crate::proxy::http::ProxyHandle;
use crate::resolver::SessionResolver;
use crate::resource::{DomainRule, IpRule, ResourceSet};
use crate::runtime::tasks::keepalive::KeepaliveHandle;
use crate::target::TargetAddr;
use crate::transport::{TransportStack, VpnStream, VpnUdpSocket};
use crate::{RouteProtocol, domain::route_match};

fn elapsed_ms(started: std::time::Instant) -> u64 {
    started.elapsed().as_millis().try_into().unwrap_or(u64::MAX)
}

mod inner;
mod runtime;

use inner::SessionInner;
pub(crate) use runtime::SessionReqwestProxy;
use runtime::SessionRuntime;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoutePlan {
    VpnResolved(SocketAddr),
    Direct(SocketAddr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IcmpKeepAliveTarget {
    Ip(Ipv4Addr),
    Host(String),
}

#[derive(Clone)]
pub struct SessionUdpSocket {
    session: EasyConnectSession,
    socket: VpnUdpSocket,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalRouteOverrides {
    domain_rules: HashMap<String, DomainRule>,
    ip_rules: Vec<IpRule>,
}

impl LocalRouteOverrides {
    pub fn new(domain_rules: HashMap<String, DomainRule>, ip_rules: Vec<IpRule>) -> Self {
        let domain_rules = domain_rules
            .into_iter()
            .map(|(domain, rule)| (normalize_override_domain(&domain), rule))
            .collect();
        Self {
            domain_rules,
            ip_rules,
        }
    }

    pub fn domain_rules(&self) -> &HashMap<String, DomainRule> {
        &self.domain_rules
    }

    pub fn ip_rules(&self) -> &[IpRule] {
        &self.ip_rules
    }

    fn matches_domain(&self, host: &str, port: u16, protocol: RouteProtocol) -> bool {
        self.domain_rules.iter().any(|(domain, rule)| {
            route_match::domain_rule_matches(host, port, protocol, domain, rule)
        })
    }

    fn matches_exact_domain(&self, host: &str, port: u16, protocol: RouteProtocol) -> bool {
        self.domain_rules
            .iter()
            .filter(|(domain, _)| !domain.starts_with('.'))
            .any(|(domain, rule)| {
                route_match::domain_rule_matches(host, port, protocol, domain, rule)
            })
    }

    fn matches_ip(&self, ip: IpAddr, port: u16, protocol: RouteProtocol) -> bool {
        self.ip_rules
            .iter()
            .any(|rule| route_match::ip_rule_matches(ip, port, protocol, rule))
    }
}

pub fn normalize_override_domain(value: &str) -> String {
    let trimmed = value.trim();
    if let Some(rest) = trimmed.strip_prefix("*.") {
        format!(".{rest}")
    } else {
        trimmed.to_string()
    }
}

#[derive(Clone)]
pub struct EasyConnectSession {
    inner: Arc<SessionInner>,
}

struct SessionStream {
    stream: VpnStream,
    _session: Arc<SessionInner>,
}

impl AsyncRead for SessionStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for SessionStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }
}

impl EasyConnectSession {
    pub fn new(
        client_ip: Ipv4Addr,
        resources: ResourceSet,
        resolver: SessionResolver,
        transport: TransportStack,
    ) -> Self {
        Self {
            inner: Arc::new(SessionInner {
                client_ip,
                resources,
                resolver,
                transport,
                local_route_overrides: LocalRouteOverrides::default(),
                route_policy: RoutePolicy::default(),
                allow_all_routes: false,
                runtime: Arc::new(SessionRuntime::default()),
            }),
        }
    }

    pub(crate) fn with_runtime_resources(
        mut self,
        request_ip_tunnel: Option<smelly_tls::TunnelConnection>,
        keepalive: Option<KeepaliveHandle>,
    ) -> Self {
        Arc::make_mut(&mut self.inner).runtime =
            Arc::new(SessionRuntime::new(request_ip_tunnel, keepalive));
        self
    }

    pub fn client_ip(&self) -> Ipv4Addr {
        self.inner.client_ip
    }

    pub fn resources(&self) -> &ResourceSet {
        &self.inner.resources
    }

    pub fn local_route_overrides(&self) -> &LocalRouteOverrides {
        &self.inner.local_route_overrides
    }

    pub fn with_local_route_overrides(mut self, overrides: LocalRouteOverrides) -> Self {
        Arc::make_mut(&mut self.inner).local_route_overrides = overrides;
        self
    }

    pub fn with_route_policy(mut self, route_policy: RoutePolicy) -> Self {
        Arc::make_mut(&mut self.inner).route_policy = route_policy;
        self
    }

    pub fn with_allow_all_routes(mut self, allow_all_routes: bool) -> Self {
        Arc::make_mut(&mut self.inner).allow_all_routes = allow_all_routes;
        self
    }

    pub fn is_transport_closed(&self) -> bool {
        self.inner.transport.is_closed()
    }

    pub async fn wait_transport_closed(&self) {
        self.inner.transport.wait_closed().await;
    }

    pub async fn resolve_icmp_target(
        &self,
        target: IcmpKeepAliveTarget,
    ) -> Result<Ipv4Addr, Error> {
        resolve_keepalive_target(&self.inner.resolver, &target)
            .await
            .map_err(Error::Resolve)
    }

    pub async fn icmp_ping_ip(&self, target: Ipv4Addr) -> Result<(), Error> {
        self.inner
            .transport
            .icmp_ping(target)
            .await
            .map_err(|err| Error::Transport(TransportError::from_io(err)))
    }

    pub async fn icmp_ping(&self, target: IcmpKeepAliveTarget) -> Result<(), Error> {
        let ip = self.resolve_icmp_target(target).await?;
        self.icmp_ping_ip(ip).await
    }

    pub async fn connect_tcp<T>(&self, target: T) -> Result<VpnStream, Error>
    where
        T: Into<TargetAddr>,
    {
        let target = target.into();
        let host = target.host().to_string();
        let port = target.port();
        let started = std::time::Instant::now();
        let route = match self.plan_tcp_connect((host.as_str(), port)).await {
            Ok(route) => route,
            Err(err) => {
                warn!(
                    target_host = %host,
                    target_port = port,
                    elapsed_ms = elapsed_ms(started),
                    error_kind = session_plan_error_kind(&err),
                    error = ?err,
                    "session tcp connect planning failed"
                );
                return Err(err);
            }
        };
        match route {
            RoutePlan::VpnResolved(addr) => {
                info!(
                    route_kind = "vpn",
                    target_host = %host,
                    target_port = port,
                    resolved_addr = %addr,
                    plan_elapsed_ms = elapsed_ms(started),
                    "session tcp connect planned"
                );
                let _connect_permit = self.inner.runtime.acquire_connect_permit().await;
                let transport_started = std::time::Instant::now();
                match self.inner.transport.connect(addr).await {
                    Ok(stream) => {
                        info!(
                            route_kind = "vpn",
                            target_host = %host,
                            target_port = port,
                            resolved_addr = %addr,
                            connect_elapsed_ms = elapsed_ms(transport_started),
                            total_elapsed_ms = elapsed_ms(started),
                            "session tcp connect established"
                        );
                        Ok(VpnStream::new(SessionStream {
                            stream,
                            _session: Arc::clone(&self.inner),
                        }))
                    }
                    Err(err) => {
                        let mapped = Error::Transport(TransportError::from_io(err));
                        warn!(
                            route_kind = "vpn",
                            target_host = %host,
                            target_port = port,
                            resolved_addr = %addr,
                            connect_elapsed_ms = elapsed_ms(transport_started),
                            total_elapsed_ms = elapsed_ms(started),
                            error_kind = session_transport_error_kind(&mapped),
                            error = ?mapped,
                            "session tcp connect failed"
                        );
                        Err(mapped)
                    }
                }
            }
            RoutePlan::Direct(addr) => {
                info!(
                    route_kind = "direct",
                    target_host = %host,
                    target_port = port,
                    resolved_addr = %addr,
                    plan_elapsed_ms = elapsed_ms(started),
                    "session tcp connect planned"
                );
                let transport_started = std::time::Instant::now();
                match TcpStream::connect(addr).await {
                    Ok(stream) => {
                        info!(
                            route_kind = "direct",
                            target_host = %host,
                            target_port = port,
                            resolved_addr = %addr,
                            connect_elapsed_ms = elapsed_ms(transport_started),
                            total_elapsed_ms = elapsed_ms(started),
                            "session tcp connect established"
                        );
                        Ok(VpnStream::new(stream))
                    }
                    Err(err) => {
                        let mapped = Error::Transport(TransportError::from_io(err));
                        warn!(
                            route_kind = "direct",
                            target_host = %host,
                            target_port = port,
                            resolved_addr = %addr,
                            connect_elapsed_ms = elapsed_ms(transport_started),
                            total_elapsed_ms = elapsed_ms(started),
                            error_kind = session_transport_error_kind(&mapped),
                            error = ?mapped,
                            "session tcp connect failed"
                        );
                        Err(mapped)
                    }
                }
            }
        }
    }

    pub async fn bind_udp(&self) -> Result<SessionUdpSocket, Error> {
        let socket = self
            .inner
            .transport
            .bind_udp()
            .await
            .map_err(|err| Error::Transport(TransportError::from_io(err)))?;
        Ok(SessionUdpSocket {
            session: self.clone(),
            socket,
        })
    }

    pub async fn start_http_proxy(&self, bind: SocketAddr) -> Result<ProxyHandle, Error> {
        crate::integration::http_proxy::start_http_proxy(self.clone(), bind)
            .await
            .map_err(|err| Error::Proxy(ProxyError::BindFailed(err.to_string())))
    }

    pub(crate) async fn reqwest_proxy(&self) -> Result<Arc<SessionReqwestProxy>, Error> {
        self.inner
            .runtime
            .shared_reqwest_proxy(|| async {
                self.start_http_proxy(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                    .await
            })
            .await
    }

    pub fn start_icmp_keepalive<T>(&self, target: T, interval: Duration) -> KeepaliveHandle
    where
        T: Into<IcmpKeepAliveTarget>,
    {
        self.start_icmp_keepalive_with_failure_handler(target, interval, || {})
    }

    pub fn start_icmp_keepalive_with_failure_handler<T, F>(
        &self,
        target: T,
        interval: Duration,
        on_failure: F,
    ) -> KeepaliveHandle
    where
        T: Into<IcmpKeepAliveTarget>,
        F: Fn() + Send + Sync + 'static,
    {
        let target = target.into();
        let transport = self.inner.transport.clone();
        let resolver = self.inner.resolver.clone();
        let on_failure = Arc::new(on_failure);
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    _ = async {
                        let failed = match resolve_keepalive_target(&resolver, &target).await {
                            Ok(ip) => transport.icmp_ping(ip).await.is_err(),
                            Err(_) => true,
                        };
                        if failed {
                            on_failure();
                        }
                        tokio::time::sleep(interval).await;
                    } => {}
                }
            }
        });
        KeepaliveHandle {
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        }
    }

    pub async fn reqwest_client(&self) -> Result<reqwest::Client, Error> {
        crate::integration::reqwest::build_client(self).await
    }

    pub async fn plan_tcp_connect<T>(&self, target: T) -> Result<RoutePlan, Error>
    where
        T: Into<TargetAddr>,
    {
        self.plan_route(target, RouteProtocol::Tcp).await
    }

    /// 规划 UDP 出口；`Direct` 需要调用方使用自己的直连 socket。
    pub async fn plan_udp_send<T>(&self, target: T) -> Result<RoutePlan, Error>
    where
        T: Into<TargetAddr>,
    {
        self.plan_route(target, RouteProtocol::Udp).await
    }

    async fn plan_route<T>(&self, target: T, protocol: RouteProtocol) -> Result<RoutePlan, Error>
    where
        T: Into<TargetAddr>,
    {
        let target = target.into();
        let host = target.host().to_string();
        let port = target.port();

        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            return self.plan_ip_route(ip, port, protocol);
        }

        let domain_matches_server = self.inner.resources.matches_domain(&host, port, protocol)
            || self.inner.resources.has_static_dns(&host);
        let domain_matches_exact_override = self
            .inner
            .local_route_overrides
            .matches_exact_domain(&host, port, protocol);
        let domain_matches_override = domain_matches_exact_override
            || self
                .inner
                .local_route_overrides
                .matches_domain(&host, port, protocol);

        if self.inner.allow_all_routes || domain_matches_server || domain_matches_override {
            let ip = self
                .inner
                .resolver
                .resolve_for_vpn(&host)
                .await
                .map_err(Error::Resolve)?;
            self.plan_host_route(
                &host,
                ip,
                port,
                protocol,
                domain_matches_server || domain_matches_exact_override,
            )
        } else {
            let ip = self
                .inner
                .resolver
                .resolve_for_direct(&host)
                .await
                .map_err(Error::Resolve)?;
            if !is_unroutable_vpn_ip(ip) && self.matches_ip_resource(ip, port, protocol) {
                Ok(RoutePlan::VpnResolved(SocketAddr::new(ip, port)))
            } else {
                self.plan_direct_or_block(SocketAddr::new(ip, port))
            }
        }
    }

    fn plan_host_route(
        &self,
        host: &str,
        ip: IpAddr,
        port: u16,
        protocol: RouteProtocol,
        explicit_vpn_domain: bool,
    ) -> Result<RoutePlan, Error> {
        let addr = SocketAddr::new(ip, port);
        // Never send Clash/Surge Fake-IP (198.18.0.0/15) or bogon packets into Sangfor L3IP tunnel,
        // as Sangfor immediately terminates the TLS data stream on unauthorized bogon destinations.
        if is_unroutable_vpn_ip(ip) {
            return self.plan_direct_or_block(addr);
        }

        if self.inner.allow_all_routes || self.matches_any_resource(host, ip, port, protocol) {
            // If a host ONLY matched a broad local wildcard override (e.g. `.sit.edu.cn`), was NOT in
            // Sangfor's server-pushed `<Rc>` domain_rules/static_dns or an exact campus host override,
            // and resolved to an external public IP outside both server and local IP rules (such as a
            // third-party cloud CDN), route it Direct so Sangfor's L3IP ACL never drops the tunnel.
            if !self.inner.allow_all_routes
                && !explicit_vpn_domain
                && !self.matches_ip_resource(ip, port, protocol)
                && !self.inner.resources.ip_rules.is_empty()
                && !matches!(ip, IpAddr::V4(v4) if v4.is_private())
            {
                return self.plan_direct_or_block(addr);
            }
            Ok(RoutePlan::VpnResolved(addr))
        } else {
            self.plan_direct_or_block(addr)
        }
    }

    fn plan_ip_route(
        &self,
        ip: Ipv4Addr,
        port: u16,
        protocol: RouteProtocol,
    ) -> Result<RoutePlan, Error> {
        let addr = SocketAddr::new(IpAddr::V4(ip), port);
        if crate::resolver::is_fake_or_unroutable_vpn_ipv4(ip) {
            return self.plan_direct_or_block(addr);
        }
        if self.inner.allow_all_routes || self.matches_ip_resource(IpAddr::V4(ip), port, protocol) {
            Ok(RoutePlan::VpnResolved(addr))
        } else {
            self.plan_direct_or_block(addr)
        }
    }

    fn plan_direct_or_block(&self, addr: SocketAddr) -> Result<RoutePlan, Error> {
        match self.inner.route_policy {
            RoutePolicy::DirectNonResourceTargets => Ok(RoutePlan::Direct(addr)),
            RoutePolicy::RejectNonResourceTargets => {
                Err(Error::RouteDecision(RouteDecisionError::TargetNotAllowed))
            }
        }
    }

    async fn plan_socket_addr<T>(
        &self,
        target: T,
        protocol: RouteProtocol,
    ) -> Result<SocketAddr, Error>
    where
        T: Into<TargetAddr>,
    {
        let target = target.into();
        let host = target.host().to_string();
        let port = target.port();

        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            return self.plan_ip(ip, port, protocol);
        }

        let ip = self
            .inner
            .resolver
            .resolve_for_vpn(&host)
            .await
            .map_err(Error::Resolve)?;

        if is_unroutable_vpn_ip(ip)
            || (!self.inner.allow_all_routes && !self.matches_any_resource(&host, ip, port, protocol))
        {
            return Err(Error::RouteDecision(RouteDecisionError::TargetNotAllowed));
        }

        Ok(SocketAddr::new(ip, port))
    }

    fn plan_ip(
        &self,
        ip: Ipv4Addr,
        port: u16,
        protocol: RouteProtocol,
    ) -> Result<SocketAddr, Error> {
        if crate::resolver::is_fake_or_unroutable_vpn_ipv4(ip)
            || (!self.inner.allow_all_routes
                && !self.matches_ip_resource(IpAddr::V4(ip), port, protocol))
        {
            return Err(Error::RouteDecision(RouteDecisionError::TargetNotAllowed));
        }

        Ok(SocketAddr::new(IpAddr::V4(ip), port))
    }

    /// Returns true if the given host (domain name) or resolved IP matches any known
    /// resource rule, including local overrides and server-issued resources.
    fn matches_any_resource(
        &self,
        host: &str,
        ip: IpAddr,
        port: u16,
        protocol: RouteProtocol,
    ) -> bool {
        self.inner.resources.matches_domain(host, port, protocol)
            || self.inner.resources.has_static_dns(host)
            || self
                .inner
                .local_route_overrides
                .matches_domain(host, port, protocol)
            || self.matches_ip_resource(ip, port, protocol)
    }

    /// Returns true if the given IP matches any known IP-based resource rule.
    fn matches_ip_resource(&self, ip: IpAddr, port: u16, protocol: RouteProtocol) -> bool {
        self.inner.resources.matches_ip(ip, port, protocol)
            || self
                .inner
                .local_route_overrides
                .matches_ip(ip, port, protocol)
    }
}

impl SessionUdpSocket {
    /// 仅通过 VPN 发送；非资源目标即使允许直连，也会返回路由拒绝。
    pub async fn send_to<T>(&self, data: &[u8], target: T) -> Result<usize, Error>
    where
        T: Into<TargetAddr>,
    {
        let addr = self
            .session
            .plan_socket_addr(target, RouteProtocol::Udp)
            .await?;
        self.socket
            .send_to(data, addr)
            .await
            .map_err(|err| Error::Transport(TransportError::from_io(err)))
    }

    pub async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr), Error> {
        self.socket
            .recv_from(buf)
            .await
            .map_err(|err| Error::Transport(TransportError::from_io(err)))
    }

    pub fn local_addr(&self) -> Result<SocketAddr, Error> {
        self.socket
            .local_addr()
            .map_err(|err| Error::Transport(TransportError::from_io(err)))
    }
}

fn is_unroutable_vpn_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => crate::resolver::is_fake_or_unroutable_vpn_ipv4(v4),
        IpAddr::V6(_) => true,
    }
}

fn session_plan_error_kind(err: &Error) -> &'static str {
    match err {
        Error::RouteDecision(RouteDecisionError::TargetNotAllowed) => "route_rejected",
        Error::Resolve(_) => "resolve_failed",
        Error::Transport(TransportError::ConnectTimedOut) => "transport_connect_timeout",
        Error::Transport(TransportError::ConnectFailed(_)) => "transport_connect_failed",
        Error::Transport(TransportError::ConnectionClosed) => "transport_connection_closed",
        _ => "plan_failed",
    }
}

fn session_transport_error_kind(err: &Error) -> &'static str {
    match err {
        Error::Transport(TransportError::ConnectTimedOut) => "transport_connect_timeout",
        Error::Transport(TransportError::ConnectFailed(_)) => "transport_connect_failed",
        Error::Transport(TransportError::ConnectionClosed) => "transport_connection_closed",
        _ => "transport_failed",
    }
}

async fn resolve_keepalive_target(
    resolver: &SessionResolver,
    target: &IcmpKeepAliveTarget,
) -> Result<Ipv4Addr, crate::error::ResolveError> {
    match target {
        IcmpKeepAliveTarget::Ip(ip) => Ok(*ip),
        IcmpKeepAliveTarget::Host(host) => match resolver.resolve_for_vpn(host).await? {
            IpAddr::V4(ip) => Ok(ip),
            IpAddr::V6(_) => Err(crate::error::ResolveError::NoRecordFound),
        },
    }
}

impl From<Ipv4Addr> for IcmpKeepAliveTarget {
    fn from(value: Ipv4Addr) -> Self {
        Self::Ip(value)
    }
}

impl From<String> for IcmpKeepAliveTarget {
    fn from(value: String) -> Self {
        match value.parse() {
            Ok(ip) => Self::Ip(ip),
            Err(_) => Self::Host(value),
        }
    }
}

impl From<&str> for IcmpKeepAliveTarget {
    fn from(value: &str) -> Self {
        value.to_string().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn vpn_stream_keeps_session_alive() {
        let marker = Arc::new(());
        let weak = Arc::downgrade(&marker);
        let transport = TransportStack::new(move |_| {
            let marker = Arc::clone(&marker);
            async move {
                let _marker = marker;
                let (stream, _) = tokio::io::duplex(16);
                Ok(VpnStream::new(stream))
            }
        });
        let session = EasyConnectSession::new(
            Ipv4Addr::LOCALHOST,
            ResourceSet::default(),
            SessionResolver::new(HashMap::new(), None, HashMap::new()),
            transport,
        )
        .with_allow_all_routes(true);

        let stream = session.connect_tcp(("192.0.2.1", 80_u16)).await.unwrap();
        drop(session);
        assert!(weak.upgrade().is_some());
        drop(stream);
        assert!(weak.upgrade().is_none());
    }

    #[tokio::test]
    async fn fake_ip_198_18_never_enters_sangfor_vpn_tunnel() {
        let transport = TransportStack::new(|_| async {
            panic!("Fake-IP must never be dispatched into VPN packet transport!");
        });
        let poisoned_dns = HashMap::from([
            (
                "authserver.sit.edu.cn".to_string(),
                IpAddr::V4(Ipv4Addr::new(198, 18, 0, 15)),
            ),
            (
                "xg.sit.edu.cn".to_string(),
                IpAddr::V4(Ipv4Addr::new(198, 18, 0, 73)),
            ),
        ]);
        let session = EasyConnectSession::new(
            Ipv4Addr::new(2, 0, 1, 10),
            ResourceSet::default(),
            SessionResolver::new(poisoned_dns, None, HashMap::new()),
            transport,
        )
        .with_route_policy(RoutePolicy::DirectNonResourceTargets)
        .with_allow_all_routes(true);

        // Even with allow_all_routes = true, Clash/Surge Fake-IPs (198.18.0.0/15) must be diverted away from the Sangfor tunnel
        assert_eq!(
            session
                .plan_tcp_connect(("authserver.sit.edu.cn", 443_u16))
                .await
                .unwrap(),
            RoutePlan::Direct("198.18.0.15:443".parse().unwrap())
        );
        assert_eq!(
            session
                .plan_tcp_connect(("198.18.0.73", 443_u16))
                .await
                .unwrap(),
            RoutePlan::Direct("198.18.0.73:443".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn jwxt_sit_public_cernet_ip_routes_via_vpn_while_external_cdn_routes_direct() {
        let transport = TransportStack::new(|_| async {
            let (stream, _) = tokio::io::duplex(16);
            Ok(VpnStream::new(stream))
        });
        let mut resources = ResourceSet::default();
        resources.ip_rules.push(IpRule {
            ip_min: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
            ip_max: IpAddr::V4(Ipv4Addr::new(10, 255, 255, 255)),
            port_min: 1,
            port_max: 65535,
            protocol: RouteProtocol::All,
        });

        let dns_map = HashMap::from([
            (
                "jwxt.sit.edu.cn".to_string(),
                IpAddr::V4(Ipv4Addr::new(210, 35, 66, 210)),
            ),
            (
                "myportal.sit.edu.cn".to_string(),
                IpAddr::V4(Ipv4Addr::new(210, 35, 67, 5)),
            ),
            (
                "cdn.sit.edu.cn".to_string(),
                IpAddr::V4(Ipv4Addr::new(47, 100, 20, 30)),
            ),
            (
                "github.com".to_string(),
                IpAddr::V4(Ipv4Addr::new(140, 82, 114, 4)),
            ),
        ]);

        let full_rule = DomainRule {
            port_min: 1,
            port_max: 65535,
            protocol: RouteProtocol::All,
        };
        let overrides = LocalRouteOverrides::new(
            HashMap::from([
                (".sit.edu.cn".to_string(), full_rule.clone()),
                ("jwxt.sit.edu.cn".to_string(), full_rule),
            ]),
            vec![IpRule {
                ip_min: IpAddr::V4(Ipv4Addr::new(210, 35, 0, 0)),
                ip_max: IpAddr::V4(Ipv4Addr::new(210, 35, 255, 255)),
                port_min: 1,
                port_max: 65535,
                protocol: RouteProtocol::All,
            }],
        );

        let session = EasyConnectSession::new(
            Ipv4Addr::new(10, 251, 0, 18),
            resources,
            SessionResolver::new(dns_map.clone(), None, dns_map),
            transport,
        )
        .with_local_route_overrides(overrides)
        .with_route_policy(RoutePolicy::DirectNonResourceTargets)
        .with_allow_all_routes(false);

        assert_eq!(
            session
                .plan_tcp_connect(("jwxt.sit.edu.cn", 443_u16))
                .await
                .unwrap(),
            RoutePlan::VpnResolved("210.35.66.210:443".parse().unwrap())
        );
        assert_eq!(
            session
                .plan_tcp_connect(("myportal.sit.edu.cn", 443_u16))
                .await
                .unwrap(),
            RoutePlan::VpnResolved("210.35.67.5:443".parse().unwrap())
        );
        assert_eq!(
            session
                .plan_tcp_connect(("cdn.sit.edu.cn", 443_u16))
                .await
                .unwrap(),
            RoutePlan::Direct("47.100.20.30:443".parse().unwrap())
        );
        assert_eq!(
            session
                .plan_tcp_connect(("github.com", 443_u16))
                .await
                .unwrap(),
            RoutePlan::Direct("140.82.114.4:443".parse().unwrap())
        );
    }
}
