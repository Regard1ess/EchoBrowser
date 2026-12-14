use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};

use smelly_tls::{ServerCertPolicy, TunnelConnection};
use tokio::sync::{mpsc, watch};
use tracing::{debug, warn};

use crate::config::EasyConnectConfig;
use crate::error::{Error, TunnelBootstrapError};
use crate::transport::device::PacketDevice;

pub type ControlPlaneState = crate::runtime::control_plane::ControlPlaneState;

#[allow(dead_code)]
pub(crate) async fn run_control_plane(
    config: &EasyConnectConfig,
) -> Result<ControlPlaneState, Error> {
    crate::runtime::control_plane::run_control_plane(config).await
}

pub async fn request_token_async(
    server: &str,
    twfid: &str,
) -> Result<crate::protocol::DerivedToken, Error> {
    request_token_async_with_policy(server, twfid, ServerCertPolicy::Verify).await
}

pub async fn request_token_async_with_policy(
    server: &str,
    twfid: &str,
    server_cert_policy: ServerCertPolicy,
) -> Result<crate::protocol::DerivedToken, Error> {
    let addr = resolve_server_addr_async(server).await?;
    request_token_for_addr(
        addr,
        &configured_server_identity(server),
        twfid,
        &server_cert_policy,
    )
    .await
}

pub async fn request_ip_via_tunnel(
    addr: SocketAddr,
    token: &crate::protocol::DerivedToken,
    legacy_cipher_hint: Option<&str>,
) -> Result<Ipv4Addr, Error> {
    let (ip, _conn) = request_ip_via_tunnel_with_conn_for_identity(
        addr,
        &addr.ip().to_string(),
        token,
        legacy_cipher_hint,
        &ServerCertPolicy::Verify,
    )
    .await?;
    Ok(ip)
}

pub async fn request_ip_for_server_with_policy(
    server: &str,
    token: &crate::protocol::DerivedToken,
    legacy_cipher_hint: Option<&str>,
    server_cert_policy: ServerCertPolicy,
) -> Result<Ipv4Addr, Error> {
    let addr = resolve_server_addr_async(server).await?;
    let (ip, _conn) = request_ip_via_tunnel_with_conn_for_server(
        server,
        addr,
        token,
        legacy_cipher_hint,
        server_cert_policy,
    )
    .await?;
    Ok(ip)
}

pub async fn request_ip_via_tunnel_with_conn_debug(
    addr: SocketAddr,
    token: &crate::protocol::DerivedToken,
    legacy_cipher_hint: Option<&str>,
) -> Result<(Ipv4Addr, TunnelConnection), Error> {
    request_ip_via_tunnel_with_conn_for_identity(
        addr,
        &addr.ip().to_string(),
        token,
        legacy_cipher_hint,
        &ServerCertPolicy::Verify,
    )
    .await
}

pub(crate) async fn request_ip_via_tunnel_with_conn_for_server(
    server: &str,
    addr: SocketAddr,
    token: &crate::protocol::DerivedToken,
    legacy_cipher_hint: Option<&str>,
    server_cert_policy: ServerCertPolicy,
) -> Result<(Ipv4Addr, TunnelConnection), Error> {
    request_ip_via_tunnel_with_conn_for_identity(
        addr,
        &configured_server_identity(server),
        token,
        legacy_cipher_hint,
        &server_cert_policy,
    )
    .await
}

pub async fn request_ip_for_server(
    server: &str,
    token: &crate::protocol::DerivedToken,
    legacy_cipher_hint: Option<&str>,
) -> Result<Ipv4Addr, Error> {
    request_ip_for_server_with_policy(server, token, legacy_cipher_hint, ServerCertPolicy::Verify)
        .await
}

/// Legacy: Open a recv data tunnel (TLS handshake + 0x06 message).
pub async fn open_recv_tunnel(
    addr: SocketAddr,
    token: &crate::protocol::DerivedToken,
    client_ip: Ipv4Addr,
    legacy_cipher_hint: Option<&str>,
) -> Result<TunnelConnection, Error> {
    open_stream_tunnel(
        addr,
        &addr.ip().to_string(),
        crate::protocol::build_recv_handshake(token, client_ip),
        0x01,
        legacy_cipher_hint,
        &ServerCertPolicy::Verify,
    )
    .await
}

pub async fn open_recv_tunnel_for_server_with_policy(
    server: &str,
    token: &crate::protocol::DerivedToken,
    client_ip: Ipv4Addr,
    legacy_cipher_hint: Option<&str>,
    server_cert_policy: ServerCertPolicy,
) -> Result<TunnelConnection, Error> {
    let addr = resolve_server_addr_async(server).await?;
    open_stream_tunnel(
        addr,
        &configured_server_identity(server),
        crate::protocol::build_recv_handshake(token, client_ip),
        0x01,
        legacy_cipher_hint,
        &server_cert_policy,
    )
    .await
}

pub async fn open_send_tunnel(
    addr: SocketAddr,
    token: &crate::protocol::DerivedToken,
    client_ip: Ipv4Addr,
    legacy_cipher_hint: Option<&str>,
) -> Result<TunnelConnection, Error> {
    open_stream_tunnel(
        addr,
        &addr.ip().to_string(),
        crate::protocol::build_send_handshake(token, client_ip),
        0x02,
        legacy_cipher_hint,
        &ServerCertPolicy::Verify,
    )
    .await
}

pub async fn open_send_tunnel_for_server_with_policy(
    server: &str,
    token: &crate::protocol::DerivedToken,
    client_ip: Ipv4Addr,
    legacy_cipher_hint: Option<&str>,
    server_cert_policy: ServerCertPolicy,
) -> Result<TunnelConnection, Error> {
    let addr = resolve_server_addr_async(server).await?;
    open_stream_tunnel(
        addr,
        &configured_server_identity(server),
        crate::protocol::build_send_handshake(token, client_ip),
        0x02,
        legacy_cipher_hint,
        &server_cert_policy,
    )
    .await
}

pub async fn spawn_legacy_packet_device(
    addr: SocketAddr,
    token: &crate::protocol::DerivedToken,
    client_ip: Ipv4Addr,
    legacy_cipher_hint: Option<&str>,
) -> Result<(PacketDevice, mpsc::Receiver<Vec<u8>>), Error> {
    let recv = open_recv_tunnel(addr, token, client_ip, legacy_cipher_hint).await?;
    let send = open_send_tunnel(addr, token, client_ip, legacy_cipher_hint).await?;

    packet_device_from_tunnels(recv, send)
}

pub async fn spawn_legacy_packet_device_for_server_with_policy(
    server: &str,
    addr: SocketAddr,
    token: &crate::protocol::DerivedToken,
    client_ip: Ipv4Addr,
    legacy_cipher_hint: Option<&str>,
    server_cert_policy: ServerCertPolicy,
) -> Result<(PacketDevice, mpsc::Receiver<Vec<u8>>), Error> {
    let (recv, send) = open_packet_tunnels_for_server(
        server,
        addr,
        token,
        client_ip,
        legacy_cipher_hint,
        server_cert_policy,
    )
    .await?;
    packet_device_from_tunnels(recv, send)
}

pub(crate) async fn open_packet_tunnels_for_server(
    server: &str,
    addr: SocketAddr,
    token: &crate::protocol::DerivedToken,
    client_ip: Ipv4Addr,
    legacy_cipher_hint: Option<&str>,
    server_cert_policy: ServerCertPolicy,
) -> Result<(TunnelConnection, TunnelConnection), Error> {
    let identity = configured_server_identity(server);
    let recv = open_stream_tunnel(
        addr,
        &identity,
        crate::protocol::build_recv_handshake(token, client_ip),
        0x01,
        legacy_cipher_hint,
        &server_cert_policy,
    )
    .await?;
    let send = open_stream_tunnel(
        addr,
        &identity,
        crate::protocol::build_send_handshake(token, client_ip),
        0x02,
        legacy_cipher_hint,
        &server_cert_policy,
    )
    .await?;
    Ok((recv, send))
}

pub(crate) fn packet_device_from_tunnels(
    recv: TunnelConnection,
    send: TunnelConnection,
) -> Result<(PacketDevice, mpsc::Receiver<Vec<u8>>), Error> {
    let (inbound_tx, inbound_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(1024);

    let (stopped_tx, stopped_rx) = watch::channel(false);
    let recv_stopped = stopped_tx.clone();
    let mut recv_stop_rx = stopped_rx.clone();
    let vpn_tx = inbound_tx.clone();
    tokio::spawn(async move {
        let mut recv = recv;
        loop {
            let packet = tokio::select! {
                result = recv.read_application_data() => match result {
                    Ok(packet) => packet,
                    Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
                        debug!("recv tunnel closed");
                        return;
                    }
                    Err(err) => {
                        warn!(error = %err, "recv tunnel failed");
                        break;
                    }
                },
                _ = recv_stop_rx.changed() => break,
            };
            log_packet("vpn->stack", &packet);
            tokio::select! {
                result = vpn_tx.send(packet) => {
                    if result.is_err() {
                        break;
                    }
                }
                _ = recv_stop_rx.changed() => break,
            }
        }
        let _ = recv_stopped.send(true);
    });

    tokio::spawn(async move {
        let mut send = send;
        let mut send_stop_rx = stopped_rx;
        loop {
            let packet = tokio::select! {
                packet = outbound_rx.recv() => match packet {
                    Some(packet) => packet,
                    None => break,
                },
                _ = send_stop_rx.changed() => break,
            };
            log_packet("stack->vpn", &packet);
            tokio::select! {
                result = send.send_application_data(&packet) => {
                    if let Err(err) = result {
                        warn!(error = %err, "send tunnel failed");
                        break;
                    }
                }
                _ = send_stop_rx.changed() => break,
            }
        }
        let _ = stopped_tx.send(true);
    });

    let device = PacketDevice::new(inbound_tx, outbound_tx);
    Ok((device, inbound_rx))
}

fn log_packet(direction: &str, packet: &[u8]) {
    let description =
        describe_ipv4_packet(packet).unwrap_or_else(|| format!("len={} non-ipv4", packet.len()));
    debug!(
        direction,
        packet = %description,
        "EasyConnect legacy tunnel packet"
    );
}

fn describe_ipv4_packet(packet: &[u8]) -> Option<String> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let ihl = (packet[0] & 0x0f) as usize * 4;
    if packet.len() < ihl || ihl < 20 {
        return None;
    }
    let proto = packet[9];
    let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    Some(format!(
        "len={} proto={} src={} dst={}",
        packet.len(),
        proto,
        src,
        dst
    ))
}

pub(crate) fn resolve_server_addr(server: &str) -> Result<SocketAddr, Error> {
    let target = if server.contains(':') {
        server.to_string()
    } else {
        format!("{server}:443")
    };
    target
        .to_socket_addrs()
        .map_err(|err| {
            Error::TunnelBootstrap(TunnelBootstrapError::HandshakeFailed(err.to_string()))
        })?
        .next()
        .ok_or_else(|| {
            Error::TunnelBootstrap(TunnelBootstrapError::HandshakeFailed(
                "no resolved address".to_string(),
            ))
        })
}

pub(crate) async fn resolve_server_addr_async(server: &str) -> Result<SocketAddr, Error> {
    let target = if server.contains(':') {
        server.to_string()
    } else {
        format!("{server}:443")
    };
    if let Ok(literal) = target.parse::<SocketAddr>() {
        return Ok(literal);
    }

    let port = target
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or(443);
    let host = configured_server_identity(server);

    let server_owned = server.to_string();
    let os_resolved = tokio::task::spawn_blocking(move || resolve_server_addr(&server_owned))
        .await
        .map_err(|err| {
            Error::TunnelBootstrap(TunnelBootstrapError::HandshakeFailed(format!(
                "server resolution task join failed: {err}"
            )))
        })?;

    match os_resolved {
        Ok(addr) => {
            if let std::net::IpAddr::V4(v4) = addr.ip()
                && crate::resolver::is_fake_or_unroutable_vpn_ipv4(v4)
            {
                if let Ok(clean_v4) = crate::resolver::resolve_clean_external_ipv4(&host).await {
                    return Ok(SocketAddr::new(std::net::IpAddr::V4(clean_v4), port));
                }
            }
            Ok(addr)
        }
        Err(orig_err) => {
            if let Ok(clean_v4) = crate::resolver::resolve_clean_external_ipv4(&host).await {
                Ok(SocketAddr::new(std::net::IpAddr::V4(clean_v4), port))
            } else {
                Err(orig_err)
            }
        }
    }
}

// ============================================================
// Legacy TLS protocol (pre-sslctx, kept for backward compat)
// ============================================================

/// Legacy: Open a TLS tunnel with a handshake message and validate reply type.
async fn open_stream_tunnel(
    addr: SocketAddr,
    server_name: &str,
    handshake: Vec<u8>,
    expected_reply_type: u8,
    legacy_cipher_hint: Option<&str>,
    server_cert_policy: &ServerCertPolicy,
) -> Result<TunnelConnection, Error> {
    let mut conn =
        connect_legacy_tunnel(addr, server_name, legacy_cipher_hint, server_cert_policy).await?;
    conn.send_application_data(&handshake)
        .await
        .map_err(|err| {
            Error::TunnelBootstrap(TunnelBootstrapError::HandshakeFailed(err.to_string()))
        })?;
    let reply = conn.read_application_data().await.map_err(|err| {
        Error::TunnelBootstrap(TunnelBootstrapError::HandshakeFailed(err.to_string()))
    })?;
    let actual = reply.first().copied().unwrap_or_default();
    if actual != expected_reply_type {
        return Err(Error::TunnelBootstrap(
            TunnelBootstrapError::HandshakeFailed(format!(
                "unexpected stream handshake reply: got 0x{actual:02x}, want 0x{expected_reply_type:02x}"
            )),
        ));
    }
    Ok(conn)
}

async fn connect_legacy_tunnel(
    addr: SocketAddr,
    server_name: &str,
    legacy_cipher_hint: Option<&str>,
    server_cert_policy: &ServerCertPolicy,
) -> Result<TunnelConnection, Error> {
    let mut last_err = None;
    for cipher_suite in crate::kernel::tunnel::cipher_suite_attempts(legacy_cipher_hint) {
        match smelly_tls::connect_easyconnect_tunnel_for_server(
            addr,
            server_name,
            cipher_suite,
            server_cert_policy,
        )
        .await
        {
            Ok(conn) => return Ok(conn),
            Err(err) => last_err = Some(err.to_string()),
        }
    }

    Err(Error::TunnelBootstrap(
        TunnelBootstrapError::HandshakeFailed(
            last_err.unwrap_or_else(|| "legacy tunnel failed".to_string()),
        ),
    ))
}

async fn request_token_for_addr(
    addr: SocketAddr,
    server_name: &str,
    twfid: &str,
    server_cert_policy: &ServerCertPolicy,
) -> Result<crate::protocol::DerivedToken, Error> {
    let derived = smelly_tls::bootstrap_easyconnect_token_for_server(
        addr,
        server_name,
        twfid,
        server_cert_policy,
    )
    .await
    .map_err(|err| {
        Error::TunnelBootstrap(TunnelBootstrapError::HandshakeFailed(err.to_string()))
    })?;
    Ok(crate::protocol::DerivedToken(derived))
}

async fn request_ip_via_tunnel_with_conn_for_identity(
    addr: SocketAddr,
    server_name: &str,
    token: &crate::protocol::DerivedToken,
    legacy_cipher_hint: Option<&str>,
    server_cert_policy: &ServerCertPolicy,
) -> Result<(Ipv4Addr, TunnelConnection), Error> {
    let request_ip = crate::protocol::build_request_ip_message(token);
    let mut conn =
        connect_legacy_tunnel(addr, server_name, legacy_cipher_hint, server_cert_policy).await?;
    conn.send_application_data(&request_ip)
        .await
        .map_err(|err| {
            Error::TunnelBootstrap(TunnelBootstrapError::HandshakeFailed(err.to_string()))
        })?;
    let reply = conn.read_application_data().await.map_err(|err| {
        Error::TunnelBootstrap(TunnelBootstrapError::HandshakeFailed(err.to_string()))
    })?;
    let ip = crate::protocol::parse_assigned_ip_reply(&reply).map_err(|err| {
        Error::TunnelBootstrap(TunnelBootstrapError::HandshakeFailed(format!("{err:?}")))
    })?;
    Ok((ip, conn))
}

fn configured_server_identity(server: &str) -> String {
    if let Some(rest) = server.strip_prefix('[')
        && let Some((host, _)) = rest.split_once(']')
    {
        return host.to_string();
    }
    if let Some((host, port)) = server.rsplit_once(':')
        && !host.contains(':')
        && !port.is_empty()
        && port.chars().all(|ch| ch.is_ascii_digit())
    {
        return host.to_string();
    }
    server.to_string()
}
