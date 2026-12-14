use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use smelly_connect::Session;
use smelly_connect::error::TransportError;
use smelly_connect::session::RoutePlan;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{RwLock, mpsc, watch};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

use crate::browser::is_likely_sit_campus_host;
use crate::vault::{FIXED_VPN_HOST, FIXED_VPN_URL, RoutingMode};

const MAX_HEADER_BYTES: usize = 32 * 1024;
const RECONNECT_WAIT_GRACE: Duration = Duration::from_secs(6);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(18);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyVpnPhase {
    NeedsCredentials,
    Connecting,
    AwaitingCaptcha,
    Connected,
    Reconnecting,
    AuthFailed,
    ShuttingDown,
}

impl ProxyVpnPhase {
    pub fn is_transitional(self) -> bool {
        matches!(self, Self::Connecting | Self::Reconnecting)
    }
}

#[derive(Debug, Default)]
pub struct ProxyTrafficCounters {
    pub vpn_connections: AtomicU64,
    pub direct_connections: AtomicU64,
    pub bytes_uploaded: AtomicU64,
    pub bytes_downloaded: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyTrafficSnapshot {
    pub vpn_connections: u64,
    pub direct_connections: u64,
    pub bytes_uploaded: u64,
    pub bytes_downloaded: u64,
}

impl ProxyTrafficCounters {
    pub fn snapshot(&self) -> ProxyTrafficSnapshot {
        ProxyTrafficSnapshot {
            vpn_connections: self.vpn_connections.load(Ordering::Relaxed),
            direct_connections: self.direct_connections.load(Ordering::Relaxed),
            bytes_uploaded: self.bytes_uploaded.load(Ordering::Relaxed),
            bytes_downloaded: self.bytes_downloaded.load(Ordering::Relaxed),
        }
    }
}

pub struct ProxySharedState {
    active_session: RwLock<Option<Session>>,
    routing_mode: RwLock<RoutingMode>,
    phase_tx: watch::Sender<ProxyVpnPhase>,
    phase_rx: watch::Receiver<ProxyVpnPhase>,
    anomaly_tx: mpsc::UnboundedSender<String>,
    pub counters: ProxyTrafficCounters,
}

impl ProxySharedState {
    pub fn new(anomaly_tx: mpsc::UnboundedSender<String>, _initial_mode: RoutingMode) -> Arc<Self> {
        let (phase_tx, phase_rx) = watch::channel(ProxyVpnPhase::NeedsCredentials);
        Arc::new(Self {
            active_session: RwLock::new(None),
            routing_mode: RwLock::new(RoutingMode::SmartSplit),
            phase_tx,
            phase_rx,
            anomaly_tx,
            counters: ProxyTrafficCounters::default(),
        })
    }

    pub async fn set_session(&self, session: Option<Session>, phase: ProxyVpnPhase) {
        *self.active_session.write().await = session;
        let _ = self.phase_tx.send(phase);
    }

    pub fn set_phase(&self, phase: ProxyVpnPhase) {
        let _ = self.phase_tx.send(phase);
    }

    pub async fn set_routing_mode(&self, _mode: RoutingMode) {
        *self.routing_mode.write().await = RoutingMode::SmartSplit;
        let mut guard = self.active_session.write().await;
        if let Some(existing) = guard.take() {
            *guard = Some(existing.with_allow_all_routes(false));
        }
    }

    pub async fn routing_mode(&self) -> RoutingMode {
        *self.routing_mode.read().await
    }

    async fn wait_for_session(&self) -> Option<Session> {
        if let Some(session) = self.active_session.read().await.clone() {
            return Some(session);
        }
        let mut rx = self.phase_rx.clone();
        if !rx.borrow().is_transitional() {
            return None;
        }
        let wait_res = tokio::time::timeout(RECONNECT_WAIT_GRACE, async {
            loop {
                let current = *rx.borrow();
                if current == ProxyVpnPhase::Connected {
                    return true;
                }
                if !current.is_transitional() {
                    return false;
                }
                if rx.changed().await.is_err() {
                    return false;
                }
            }
        })
        .await;
        if matches!(wait_res, Ok(true)) {
            self.active_session.read().await.clone()
        } else {
            None
        }
    }

    fn report_tunnel_anomaly(&self, detail: impl Into<String>) {
        let _ = self.anomaly_tx.send(detail.into());
    }
}

enum OutboundStream {
    Vpn(smelly_connect::transport::VpnStream),
    Direct(TcpStream),
}

impl AsyncRead for OutboundStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Vpn(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::Direct(s) => std::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for OutboundStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Vpn(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::Direct(s) => std::pin::Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Vpn(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::Direct(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Vpn(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::Direct(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }
}

pub struct EchoProxyServer {
    http_addr: SocketAddr,
    socks5_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    http_task: Option<tokio::task::JoinHandle<()>>,
    socks5_task: Option<tokio::task::JoinHandle<()>>,
}

impl EchoProxyServer {
    /// Start persistent loopback HTTP (`CONNECT` + forward) and SOCKS5 proxies on `127.0.0.1`.
    pub async fn start(state: Arc<ProxySharedState>) -> io::Result<Self> {
        Self::start_on(
            state,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        )
        .await
    }

    pub async fn start_on(
        state: Arc<ProxySharedState>,
        http_bind: SocketAddr,
        socks5_bind: SocketAddr,
    ) -> io::Result<Self> {
        let http_listener = TcpListener::bind(http_bind).await?;
        let socks5_listener = TcpListener::bind(socks5_bind).await?;
        let http_addr = http_listener.local_addr()?;
        let socks5_addr = socks5_listener.local_addr()?;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let http_state = Arc::clone(&state);
        let mut http_shutdown = shutdown_rx.clone();
        let http_task = tokio::spawn(async move {
            let mut tasks = JoinSet::new();
            loop {
                tokio::select! {
                    _ = http_shutdown.changed() => {
                        if *http_shutdown.borrow() {
                            break;
                        }
                    }
                    accepted = http_listener.accept() => {
                        match accepted {
                            Ok((stream, _)) => {
                                let st = Arc::clone(&http_state);
                                tasks.spawn(async move {
                                    if let Err(err) = handle_http_client(st, stream).await {
                                        debug!(error = %err, "http proxy stream closed");
                                    }
                                });
                            }
                            Err(err) => {
                                warn!(error = %err, "http proxy accept error");
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                    }
                    _ = tasks.join_next(), if !tasks.is_empty() => {}
                }
            }
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        });

        let socks_state = Arc::clone(&state);
        let mut socks_shutdown = shutdown_rx;
        let socks5_task = tokio::spawn(async move {
            let mut tasks = JoinSet::new();
            loop {
                tokio::select! {
                    _ = socks_shutdown.changed() => {
                        if *socks_shutdown.borrow() {
                            break;
                        }
                    }
                    accepted = socks5_listener.accept() => {
                        match accepted {
                            Ok((stream, _)) => {
                                let st = Arc::clone(&socks_state);
                                tasks.spawn(async move {
                                    if let Err(err) = handle_socks5_client(st, stream).await {
                                        debug!(error = %err, "socks5 proxy stream closed");
                                    }
                                });
                            }
                            Err(err) => {
                                warn!(error = %err, "socks5 proxy accept error");
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                    }
                    _ = tasks.join_next(), if !tasks.is_empty() => {}
                }
            }
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        });

        info!(
            http = %http_addr,
            socks5 = %socks5_addr,
            "EchoBrowser local split-routing proxy started"
        );

        Ok(Self {
            http_addr,
            socks5_addr,
            shutdown_tx,
            http_task: Some(http_task),
            socks5_task: Some(socks5_task),
        })
    }

    pub fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    pub fn socks5_addr(&self) -> SocketAddr {
        self.socks5_addr
    }

    pub fn http_proxy_url(&self) -> String {
        format!("http://{}", self.http_addr)
    }

    pub fn socks5_proxy_url(&self) -> String {
        format!("socks5://{}", self.socks5_addr)
    }

    pub async fn shutdown(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.http_task.take() {
            let _ = task.await;
        }
        if let Some(task) = self.socks5_task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for EchoProxyServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.http_task.take() {
            task.abort();
        }
        if let Some(task) = self.socks5_task.take() {
            task.abort();
        }
    }
}

fn is_fixed_vpn_gateway_host(host: &str) -> bool {
    host.trim()
        .trim_end_matches('.')
        .eq_ignore_ascii_case(FIXED_VPN_HOST)
}

async fn open_via_session(
    state: &ProxySharedState,
    session: &Session,
    host: &str,
    port: u16,
) -> Result<OutboundStream, OutboundError> {
    match session.plan_tcp_connect((host, port)).await {
        Ok(RoutePlan::VpnResolved(_)) => {
            match tokio::time::timeout(
                UPSTREAM_CONNECT_TIMEOUT,
                session.connect_tcp((host, port)),
            )
            .await
            {
                Ok(Ok(vpn_stream)) => {
                    state
                        .counters
                        .vpn_connections
                        .fetch_add(1, Ordering::Relaxed);
                    Ok(OutboundStream::Vpn(vpn_stream))
                }
                Ok(Err(err)) => {
                    if session.is_transport_closed()
                        || matches!(
                            err,
                            smelly_connect::Error::Transport(
                                TransportError::ConnectionClosed
                                    | TransportError::ConnectTimedOut
                            )
                        )
                    {
                        state.report_tunnel_anomaly(format!(
                            "VPN upstream failed for {host}:{port}: {err}"
                        ));
                    }
                    Err(OutboundError::UpstreamFailed(err.to_string()))
                }
                Err(_) => {
                    state.report_tunnel_anomaly(format!(
                        "VPN upstream connect timed out for {host}:{port}"
                    ));
                    Err(OutboundError::TimedOut)
                }
            }
        }
        Ok(RoutePlan::Direct(addr)) => {
            let tcp = tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(addr))
                .await
                .map_err(|_| OutboundError::TimedOut)?
                .map_err(|e| OutboundError::UpstreamFailed(e.to_string()))?;
            state
                .counters
                .direct_connections
                .fetch_add(1, Ordering::Relaxed);
            Ok(OutboundStream::Direct(tcp))
        }
        Err(smelly_connect::Error::Resolve(_))
            if state.routing_mode().await == RoutingMode::SmartSplit
                && !is_likely_sit_campus_host(host) =>
        {
            // External IPv6/dual-stack fallback when smart split is enabled
            let tcp =
                tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect((host, port)))
                    .await
                    .map_err(|_| OutboundError::TimedOut)?
                    .map_err(|e| OutboundError::UpstreamFailed(e.to_string()))?;
            state
                .counters
                .direct_connections
                .fetch_add(1, Ordering::Relaxed);
            Ok(OutboundStream::Direct(tcp))
        }
        Err(err) => Err(OutboundError::UpstreamFailed(err.to_string())),
    }
}

async fn open_routed_upstream(
    state: &ProxySharedState,
    host: &str,
    port: u16,
) -> Result<OutboundStream, OutboundError> {
    // Always connect directly to the VPN gateway itself (`vpn1.sit.edu.cn`) so opening the
    // gateway page in a browser tab never recursively enters the EasyConnect L3IP tunnel.
    if is_fixed_vpn_gateway_host(host) {
        let tcp = tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect((host, port)))
            .await
            .map_err(|_| OutboundError::TimedOut)?
            .map_err(|e| OutboundError::UpstreamFailed(e.to_string()))?;
        state
            .counters
            .direct_connections
            .fetch_add(1, Ordering::Relaxed);
        return Ok(OutboundStream::Direct(tcp));
    }

    if let Some(session) = state.active_session.read().await.clone() {
        return open_via_session(state, &session, host, port).await;
    }

    // No active VPN session right now: external hosts bypass VPN immediately without waiting
    // on Connecting/Reconnecting transitions, so normal browsing never stalls or white-screens.
    if state.routing_mode().await == RoutingMode::SmartSplit && !is_likely_sit_campus_host(host) {
        let tcp = tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect((host, port)))
            .await
            .map_err(|_| OutboundError::TimedOut)?
            .map_err(|e| OutboundError::UpstreamFailed(e.to_string()))?;
        state
            .counters
            .direct_connections
            .fetch_add(1, Ordering::Relaxed);
        return Ok(OutboundStream::Direct(tcp));
    }

    if let Some(session) = state.wait_for_session().await {
        return open_via_session(state, &session, host, port).await;
    }

    Err(OutboundError::VpnNotReady)
}

#[derive(Debug)]
enum OutboundError {
    VpnNotReady,
    TimedOut,
    UpstreamFailed(String),
}

// ============================================================================
// HTTP / HTTPS CONNECT Proxy Handler
// ============================================================================

#[derive(Debug, Clone, Copy)]
enum RequestBodyKind {
    None,
    ContentLength(usize),
    Chunked,
}

async fn handle_http_client(state: Arc<ProxySharedState>, mut client: TcpStream) -> io::Result<()> {
    let mut buffer = Vec::with_capacity(1024);
    let header_end = read_http_headers(&mut client, &mut buffer).await?;
    let header_bytes = &buffer[..header_end];
    let leftover = buffer[header_end..].to_vec();

    let mut lines = header_bytes
        .split(|b| *b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .filter(|l| !l.is_empty());

    let request_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP request line"))
        .and_then(|l| {
            std::str::from_utf8(l)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid request line"))
        })?;

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or("HTTP/1.1");
    let headers: Vec<&[u8]> = lines.collect();

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = split_host_port(target, 443)?;
        match open_routed_upstream(&state, host, port).await {
            Ok(mut upstream) => {
                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                if !leftover.is_empty() {
                    upstream.write_all(&leftover).await?;
                    state
                        .counters
                        .bytes_uploaded
                        .fetch_add(leftover.len() as u64, Ordering::Relaxed);
                }
                relay_bidirectional_counted(&mut client, &mut upstream, &state.counters).await?;
                return Ok(());
            }
            Err(OutboundError::VpnNotReady) => {
                client
                    .write_all(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                    .await?;
                return Ok(());
            }
            Err(OutboundError::TimedOut) => {
                client
                    .write_all(b"HTTP/1.1 504 Gateway Timeout\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                    .await?;
                return Ok(());
            }
            Err(OutboundError::UpstreamFailed(_)) => {
                client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                    .await?;
                return Ok(());
            }
        }
    }

    let (host, port, path) = parse_http_target(target, &headers)?;
    let mut upstream = match open_routed_upstream(&state, &host, port).await {
        Ok(stream) => stream,
        Err(err) => {
            let (status, title, desc) = match err {
                OutboundError::VpnNotReady => (
                    "503 Service Unavailable",
                    "正在连接校园内网",
                    format!(
                        "EchoBrowser 正在连接或自动重连 {FIXED_VPN_URL}，连接就绪后页面将可正常访问。"
                    ),
                ),
                OutboundError::TimedOut => (
                    "504 Gateway Timeout",
                    "校园网目标响应超时",
                    format!("连接 {host}:{port} 超时，请检查该内网服务是否在线。"),
                ),
                OutboundError::UpstreamFailed(detail) => (
                    "502 Bad Gateway",
                    "无法访问目标站点",
                    format!("连接 {host}:{port} 失败：{detail}"),
                ),
            };
            let html = format!(
                "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><title>{title}</title>\
                <style>body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}}\
                .card{{background:#1e293b;border:1px solid #334155;border-radius:14px;padding:28px 32px;max-width:460px;box-shadow:0 16px 40px rgba(0,0,0,.35)}}\
                h2{{margin:0 0 10px;font-size:20px;color:#38bdf8}}p{{margin:0 0 18px;line-height:1.6;color:#cbd5e1;font-size:14px}}\
                button{{background:#0ea5e9;color:#fff;border:0;border-radius:8px;padding:9px 18px;font-size:14px;cursor:pointer}}</style></head>\
                <body><div class=\"card\"><h2>{title}</h2><p>{desc}</p><button onclick=\"location.reload()\">立即刷新重试</button></div></body></html>"
            );
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                html.len(),
                html
            );
            client.write_all(resp.as_bytes()).await?;
            return Ok(());
        }
    };

    let body_kind = parse_body_kind(&headers);
    let expect_continue = has_expect_100_continue(&headers);

    let mut outbound_head = format!("{method} {path} {version}\r\n").into_bytes();
    let mut saw_host = false;
    for h in &headers {
        if let Some((name, _)) = split_header(h) {
            if name.eq_ignore_ascii_case(b"host") {
                saw_host = true;
            }
            if name.eq_ignore_ascii_case(b"proxy-connection")
                || name.eq_ignore_ascii_case(b"proxy-authorization")
                || name.eq_ignore_ascii_case(b"connection")
                || name.eq_ignore_ascii_case(b"keep-alive")
                || name.eq_ignore_ascii_case(b"expect")
            {
                continue;
            }
        }
        outbound_head.extend_from_slice(h);
        outbound_head.extend_from_slice(b"\r\n");
    }
    if !saw_host {
        let host_hdr = if port == 80 {
            format!("Host: {host}\r\n")
        } else {
            format!("Host: {host}:{port}\r\n")
        };
        outbound_head.extend_from_slice(host_hdr.as_bytes());
    }
    outbound_head.extend_from_slice(b"Connection: close\r\n\r\n");

    upstream.write_all(&outbound_head).await?;
    let initial_len = match body_kind {
        RequestBodyKind::None => 0,
        RequestBodyKind::ContentLength(len) => leftover.len().min(len),
        RequestBodyKind::Chunked => leftover.len(),
    };
    if initial_len > 0 {
        upstream.write_all(&leftover[..initial_len]).await?;
    }
    state
        .counters
        .bytes_uploaded
        .fetch_add((outbound_head.len() + initial_len) as u64, Ordering::Relaxed);

    if expect_continue {
        client.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
    }

    let (mut client_r, mut client_w) = tokio::io::split(client);
    let (mut up_r, mut up_w) = tokio::io::split(upstream);

    let req_upload = async {
        match body_kind {
            RequestBodyKind::None => Ok::<u64, io::Error>(0),
            RequestBodyKind::ContentLength(total) => {
                if initial_len >= total {
                    return Ok(0);
                }
                let mut rem = total - initial_len;
                let mut sent = 0u64;
                let mut buf = [0u8; 8192];
                while rem > 0 {
                    let take = rem.min(buf.len());
                    let n = client_r.read(&mut buf[..take]).await?;
                    if n == 0 {
                        break;
                    }
                    up_w.write_all(&buf[..n]).await?;
                    rem -= n;
                    sent += n as u64;
                }
                Ok(sent)
            }
            RequestBodyKind::Chunked => {
                // Forward remaining chunked stream until client EOF or response finishes
                let mut sent = 0u64;
                let mut buf = [0u8; 8192];
                loop {
                    let n = client_r.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    up_w.write_all(&buf[..n]).await?;
                    sent += n as u64;
                    if buf[..n].windows(5).any(|w| w == b"0\r\n\r\n") {
                        break;
                    }
                }
                Ok(sent)
            }
        }
    };

    let resp_download = tokio::io::copy(&mut up_r, &mut client_w);
    tokio::pin!(resp_download);
    tokio::select! {
        up_res = req_upload => {
            if let Ok(extra_up) = up_res {
                state.counters.bytes_uploaded.fetch_add(extra_up, Ordering::Relaxed);
            }
            let down = resp_download.await?;
            state.counters.bytes_downloaded.fetch_add(down, Ordering::Relaxed);
        }
        down_res = &mut resp_download => {
            let down = down_res?;
            state.counters.bytes_downloaded.fetch_add(down, Ordering::Relaxed);
        }
    }
    Ok(())
}

// ============================================================================
// RFC 1928 SOCKS5 Proxy Handler (used by iOS 17+ / macOS 14+ ProxyConfiguration & Desktop)
// ============================================================================

async fn handle_socks5_client(
    state: Arc<ProxySharedState>,
    mut client: TcpStream,
) -> io::Result<()> {
    // 1. Greeting: VER(1) | NMETHODS(1) | METHODS(1..255)
    let mut hdr = [0u8; 2];
    client.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported SOCKS version",
        ));
    }
    let nmethods = hdr[1] as usize;
    let mut methods = vec![0u8; nmethods];
    client.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        client.write_all(&[0x05, 0xff]).await?;
        return Ok(());
    }
    client.write_all(&[0x05, 0x00]).await?;

    // 2. Request: VER(1) | CMD(1) | RSV(1) | ATYP(1) | DST.ADDR | DST.PORT(2)
    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SOCKS5 request",
        ));
    }
    let cmd = req[1];
    let atyp = req[3];

    let host = match atyp {
        0x01 => {
            let mut ipv4 = [0u8; 4];
            client.read_exact(&mut ipv4).await?;
            Ipv4Addr::from(ipv4).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize];
            client.read_exact(&mut domain).await?;
            String::from_utf8(domain)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid SOCKS5 domain"))?
        }
        0x04 => {
            let mut ipv6 = [0u8; 16];
            client.read_exact(&mut ipv6).await?;
            IpAddr::V6(Ipv6Addr::from(ipv6)).to_string()
        }
        _ => {
            client
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            return Ok(());
        }
    };

    let mut port_bytes = [0u8; 2];
    client.read_exact(&mut port_bytes).await?;
    let port = u16::from_be_bytes(port_bytes);

    if cmd != 0x01 {
        // Command not supported (only TCP CONNECT 0x01 needed for WebKit / WebView2 / Browser)
        client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        return Ok(());
    }

    match open_routed_upstream(&state, &host, port).await {
        Ok(mut upstream) => {
            // Reply 0x00 succeeded
            client
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await?;
            relay_bidirectional_counted(&mut client, &mut upstream, &state.counters).await?;
            Ok(())
        }
        Err(OutboundError::VpnNotReady) => {
            // 0x03 Network unreachable
            client
                .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            Ok(())
        }
        Err(OutboundError::TimedOut) => {
            // 0x04 Host unreachable
            client
                .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            Ok(())
        }
        Err(OutboundError::UpstreamFailed(_)) => {
            // 0x05 Connection refused / general failure
            client
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            Ok(())
        }
    }
}

struct WriteCountingIo<'a, T> {
    inner: &'a mut T,
    written_counter: &'a AtomicU64,
}

impl<T: AsyncRead + Unpin> AsyncRead for WriteCountingIo<'_, T> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for WriteCountingIo<'_, T> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let poll = std::pin::Pin::new(&mut *self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = poll
            && n > 0
        {
            self.written_counter.fetch_add(n as u64, Ordering::Relaxed);
        }
        poll
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

async fn relay_bidirectional_counted<A, B>(
    client: &mut A,
    upstream: &mut B,
    counters: &ProxyTrafficCounters,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let mut counted_client = WriteCountingIo {
        inner: client,
        written_counter: &counters.bytes_downloaded,
    };
    let mut counted_upstream = WriteCountingIo {
        inner: upstream,
        written_counter: &counters.bytes_uploaded,
    };
    tokio::io::copy_bidirectional(&mut counted_client, &mut counted_upstream).await
}

// ============================================================================
// HTTP Parsing Helpers
// ============================================================================

async fn read_http_headers(stream: &mut TcpStream, buffer: &mut Vec<u8>) -> io::Result<usize> {
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "client closed before headers completed",
            ));
        }
        buffer.extend_from_slice(&chunk[..n]);
        if buffer.len() > MAX_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP header too large",
            ));
        }
        if let Some(end) = find_header_end(buffer) {
            return Ok(end);
        }
    }
}

fn split_header(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let idx = line.iter().position(|b| *b == b':')?;
    Some((line[..idx].trim_ascii(), line[idx + 1..].trim_ascii()))
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    if let Some(pos) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some(pos + 4);
    }
    buffer
        .windows(2)
        .position(|w| w == b"\n\n")
        .map(|pos| pos + 2)
}

fn has_chunked_transfer_encoding(headers: &[&str]) -> bool {
    headers.iter().any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    })
}

fn parse_content_length(headers: &[&str]) -> Option<usize> {
    headers.iter().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.trim().eq_ignore_ascii_case("content-length") {
            v.trim().parse::<usize>().ok()
        } else {
            None
        }
    })
}

fn parse_body_kind(headers: &[&[u8]]) -> RequestBodyKind {
    let str_lines: Vec<&str> = headers
        .iter()
        .filter_map(|h| std::str::from_utf8(h).ok())
        .collect();
    if has_chunked_transfer_encoding(&str_lines) {
        RequestBodyKind::Chunked
    } else if let Some(len) = parse_content_length(&str_lines) {
        RequestBodyKind::ContentLength(len)
    } else {
        RequestBodyKind::None
    }
}

fn has_expect_100_continue(headers: &[&[u8]]) -> bool {
    headers.iter().any(|h| {
        split_header(h).is_some_and(|(k, v)| {
            k.eq_ignore_ascii_case(b"expect")
                && std::str::from_utf8(v)
                    .is_ok_and(|s| s.to_ascii_lowercase().contains("100-continue"))
        })
    })
}

fn parse_http_target(target: &str, headers: &[&[u8]]) -> io::Result<(String, u16, String)> {
    if let Some(rest) = target.strip_prefix("http://") {
        let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        let suffix = &rest[authority_end..];
        let path = if suffix.is_empty() {
            "/".to_string()
        } else if suffix.starts_with('?') {
            format!("/{suffix}")
        } else {
            suffix.to_string()
        };
        let (host, port) = split_host_port(authority, 80)?;
        return Ok((host.to_string(), port, path));
    }

    // Relative origin-form path using Host header
    let host_header = headers
        .iter()
        .find_map(|h| {
            split_header(h).and_then(|(k, v)| {
                k.eq_ignore_ascii_case(b"host")
                    .then(|| std::str::from_utf8(v).ok())
                    .flatten()
            })
        })
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing Host header"))?;
    let (host, port) = split_host_port(host_header, 80)?;
    let path = if target.is_empty() { "/" } else { target };
    Ok((host.to_string(), port, path.to_string()))
}

fn split_host_port(authority: &str, default_port: u16) -> io::Result<(&str, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid IPv6 host"))?;
        let host = &rest[..end];
        let suffix = &rest[end + 1..];
        if suffix.is_empty() {
            return Ok((host, default_port));
        }
        let port = suffix
            .strip_prefix(':')
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid IPv6 port"))?
            .parse::<u16>()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid port"))?;
        return Ok((host, port));
    }
    if let Some((host, port_str)) = authority.rsplit_once(':')
        && !host.contains(':')
    {
        let port = port_str
            .parse::<u16>()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid port"))?;
        return Ok((host, port));
    }
    if authority.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty host"));
    }
    Ok((authority, default_port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn external_host_bypasses_wait_when_vpn_is_reconnecting() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let (tx, _rx) = mpsc::unbounded_channel();
        let state = ProxySharedState::new(tx, RoutingMode::SmartSplit);
        state.set_phase(ProxyVpnPhase::Reconnecting);

        // Must connect immediately (< 500ms) instead of waiting 6s RECONNECT_WAIT_GRACE
        let res = tokio::time::timeout(
            Duration::from_millis(500),
            open_routed_upstream(&state, "127.0.0.1", port),
        )
        .await;

        assert!(res.is_ok(), "external host must not stall on RECONNECT_WAIT_GRACE");
        assert!(matches!(res.unwrap(), Ok(OutboundStream::Direct(_))));
    }
}
