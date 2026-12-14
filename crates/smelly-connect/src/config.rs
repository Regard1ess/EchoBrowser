use std::time::Duration;

use smelly_tls::ServerCertPolicy;

use crate::auth::CaptchaHandler;
use crate::error::Error;
use crate::resolver::SessionResolver;
use crate::runtime::control_plane::{ControlPlaneState, run_control_plane};
use crate::session::{EasyConnectSession, IcmpKeepAliveTarget};

#[derive(Clone)]
struct IcmpKeepAliveConfig {
    target: IcmpKeepAliveTarget,
    interval: Duration,
}

#[derive(Clone)]
pub struct EasyConnectConfig {
    pub server: String,
    pub username: String,
    pub password: String,
    pub(crate) base_url: Option<String>,
    pub(crate) captcha_handler: Option<CaptchaHandler>,
    pub(crate) server_cert_policy: ServerCertPolicy,
    icmp_keepalive: Option<IcmpKeepAliveConfig>,
}

impl EasyConnectConfig {
    pub fn new(
        server: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            server: server.into(),
            username: username.into(),
            password: password.into(),
            base_url: None,
            captcha_handler: None,
            server_cert_policy: ServerCertPolicy::Verify,
            icmp_keepalive: None,
        }
    }

    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = Some(base_url.into());
        self
    }

    pub fn with_captcha_handler(mut self, captcha_handler: CaptchaHandler) -> Self {
        self.captcha_handler = Some(captcha_handler);
        self
    }

    pub fn with_server_cert_policy(mut self, server_cert_policy: ServerCertPolicy) -> Self {
        self.server_cert_policy = server_cert_policy;
        self
    }

    pub fn with_insecure_skip_verify(mut self, insecure_skip_verify: bool) -> Self {
        self.server_cert_policy = if insecure_skip_verify {
            ServerCertPolicy::InsecureSkipVerify
        } else {
            ServerCertPolicy::Verify
        };
        self
    }

    pub fn with_icmp_keepalive(mut self, target: impl Into<String>) -> Self {
        let target = target.into();
        let target = match target.parse() {
            Ok(ip) => IcmpKeepAliveTarget::Ip(ip),
            Err(_) => IcmpKeepAliveTarget::Host(target),
        };
        self.icmp_keepalive = Some(IcmpKeepAliveConfig {
            target,
            interval: Duration::from_secs(60),
        });
        self
    }

    pub fn with_icmp_keepalive_interval(mut self, interval: Duration) -> Self {
        if let Some(keepalive) = self.icmp_keepalive.as_mut() {
            keepalive.interval = interval;
        }
        self
    }

    pub async fn connect(self) -> Result<EasyConnectSession, Error> {
        let state = run_control_plane(&self).await?;
        self.default_bootstrap(state).await
    }

    /// Authenticate and connect a raw packet session without a smoltcp stack.
    ///
    /// Resources are returned for the caller to enforce. This API currently uses
    /// the existing control/TLS connectors; platform socket protection must be
    /// supplied by an embedding adapter before use as an Android VPN backend.
    /// Stream-stack ICMP keepalive configuration is rejected in raw packet mode.
    pub async fn connect_packets(self) -> Result<crate::PacketSession, Error> {
        if self.icmp_keepalive.is_some() {
            return Err(Error::Integration(
                crate::error::IntegrationError::ClientBuildFailed(
                    "ICMP stream keepalive is not supported in raw packet mode".to_string(),
                ),
            ));
        }
        let state = run_control_plane(&self).await?;
        let addr = crate::auth::control::resolve_server_addr_async(&self.server).await?;
        let token = crate::auth::control::request_token_async_with_policy(
            &self.server,
            &state.authorized_twfid,
            self.server_cert_policy.clone(),
        )
        .await?;
        let (client_ip, lease) = crate::auth::control::request_ip_via_tunnel_with_conn_for_server(
            &self.server,
            addr,
            &token,
            state.legacy_cipher_hint.as_deref(),
            self.server_cert_policy.clone(),
        )
        .await?;
        let (recv, send) = crate::auth::control::open_packet_tunnels_for_server(
            &self.server,
            addr,
            &token,
            client_ip,
            state.legacy_cipher_hint.as_deref(),
            self.server_cert_policy.clone(),
        )
        .await?;
        Ok(crate::PacketSession::from_tunnels(
            client_ip,
            state.resources,
            lease,
            recv,
            send,
        ))
    }

    pub(crate) fn control_base_url(&self) -> String {
        self.base_url
            .clone()
            .unwrap_or_else(|| format!("https://{}", self.server))
    }

    pub(crate) fn server_cert_policy(&self) -> &ServerCertPolicy {
        &self.server_cert_policy
    }

    async fn default_bootstrap(
        self,
        state: ControlPlaneState,
    ) -> Result<EasyConnectSession, Error> {
        let server_addr = crate::auth::control::resolve_server_addr_async(&self.server).await?;

        // TLS-based protocol: token derivation → IP request → data tunnels
        let token = crate::auth::control::request_token_async_with_policy(
            &self.server,
            &state.authorized_twfid,
            self.server_cert_policy.clone(),
        )
        .await?;
        let (client_ip, request_ip_tunnel) =
            crate::auth::control::request_ip_via_tunnel_with_conn_for_server(
                &self.server,
                server_addr,
                &token,
                state.legacy_cipher_hint.as_deref(),
                self.server_cert_policy.clone(),
            )
            .await?;
        tracing::info!(%client_ip, "IP assigned via EasyConnect legacy tunnel");
        // IMPORTANT: request_ip_tunnel MUST stay alive — the server requires
        // this connection to remain open for the data tunnels to work.
        // (zju-connect: "Request IP conn CAN NOT be closed, otherwise tx/rx
        // handshake will fail")
        let (device, inbound_rx) =
            crate::auth::control::spawn_legacy_packet_device_for_server_with_policy(
                &self.server,
                server_addr,
                &token,
                client_ip,
                state.legacy_cipher_hint.as_deref(),
                self.server_cert_policy.clone(),
            )
            .await?;

        let mut system_dns = std::collections::HashMap::new();
        for (host, resolved) in &state.resources.static_dns {
            system_dns.insert(host.clone(), *resolved);
        }
        let remote_dns_servers = crate::resolver::parse_remote_dns_servers(
            state.resources.remote_dns_server.as_deref(),
        );
        tracing::info!(
            %client_ip,
            static_dns_count = state.resources.static_dns.len(),
            remote_dns_servers = ?remote_dns_servers,
            domain_rules = state.resources.domain_rules.len(),
            ip_rules = state.resources.ip_rules.len(),
            "EasyConnect session resources & campus DNS configured"
        );

        let transport = crate::transport::netstack::build_transport_from_packet_device(
            device, inbound_rx, client_ip,
        )
        .map_err(|err| Error::Transport(crate::error::TransportError::from_io(err)))?;
        let resolver = SessionResolver::new(std::collections::HashMap::new(), None, system_dns)
            .with_vpn_dns(remote_dns_servers, transport.clone());
        let session = EasyConnectSession::new(
            client_ip,
            state.resources,
            resolver,
            transport,
        );
        let keepalive = self.icmp_keepalive.as_ref().map(|keepalive| {
            session.start_icmp_keepalive(keepalive.target.clone(), keepalive.interval)
        });
        Ok(session.with_runtime_resources(Some(request_ip_tunnel), keepalive))
    }
}
