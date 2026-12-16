use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};
use smelly_connect::domain::route_policy::RoutePolicy;
use smelly_connect::resource::{DomainRule, IpRule};
use smelly_connect::session::IcmpKeepAliveTarget;
use smelly_connect::{
    CaptchaError, CaptchaHandler, EasyConnectConfig, LocalRouteOverrides, RouteProtocol, Session,
};
use tokio::sync::{Mutex, RwLock, mpsc, oneshot, watch};
use tracing::{error, info, warn};
use zeroize::Zeroize;

use crate::browser::{BookmarkStore, HistoryStore};
use crate::proxy::{EchoProxyServer, ProxySharedState, ProxyTrafficSnapshot, ProxyVpnPhase};
use crate::vault::{
    CredentialVault, DEFAULT_KEEPALIVE_HOST, FIXED_VPN_HOST, FIXED_VPN_URL, RoutingMode,
    StoredPreferences,
};

static CAPTCHA_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum VpnUiPhase {
    NeedsCredentials {
        saved_username: String,
        has_saved_password: bool,
        remember_password: bool,
        auto_connect: bool,
    },
    Connecting {
        username: String,
        attempt: u32,
    },
    AwaitingCaptcha {
        username: String,
        captcha_id: String,
        image_data_url: String,
    },
    Connected {
        username: String,
        client_ip: String,
        connected_at_ms: u64,
        reconnect_count: u32,
        domain_rules_count: usize,
        ip_rules_count: usize,
    },
    Reconnecting {
        username: String,
        attempt: u32,
        reconnect_count: u32,
        last_error: String,
        next_retry_in_secs: u64,
    },
    AuthFailed {
        username: String,
        message: String,
    },
    Closed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EchoStatusSnapshot {
    pub server_url: String,
    pub http_proxy_url: String,
    pub socks5_proxy_url: String,
    pub http_proxy_port: u16,
    pub socks5_proxy_port: u16,
    pub routing_mode: RoutingMode,
    pub homepage: String,
    pub vpn: VpnUiPhase,
    pub traffic: ProxyTrafficSnapshot,
}

#[derive(Clone)]
pub struct ConnectSessionRequest {
    pub username: String,
    pub password: String,
    pub routing_mode: RoutingMode,
    pub captcha_handler: CaptchaHandler,
}

impl Drop for ConnectSessionRequest {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

pub trait SessionConnector: Send + Sync + 'static {
    fn connect_session(
        &self,
        request: ConnectSessionRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Session, smelly_connect::Error>> + Send>>;

    fn check_session_health(
        &self,
        session: Session,
        keepalive_host: String,
    ) -> Pin<Box<dyn Future<Output = bool> + Send>> {
        Box::pin(async move {
            use smelly_connect::session::RoutePlan;
            use tokio::io::AsyncWriteExt;

            if session.is_transport_closed() {
                return false;
            }

            let mut candidates = Vec::with_capacity(3);
            if !keepalive_host.trim().is_empty() {
                candidates.push(keepalive_host);
            }
            for fallback in ["myportal.sit.edu.cn", "portal.sit.edu.cn"] {
                if !candidates
                    .iter()
                    .any(|existing| existing.eq_ignore_ascii_case(fallback))
                {
                    candidates.push(fallback.to_string());
                }
            }

            let mut attempted_vpn_tcp = false;
            for host in &candidates {
                if session.is_transport_closed() {
                    return false;
                }
                if let Ok(RoutePlan::VpnResolved(_)) =
                    session.plan_tcp_connect((host.as_str(), 443)).await
                {
                    attempted_vpn_tcp = true;
                    match tokio::time::timeout(
                        Duration::from_secs(4),
                        session.connect_tcp((host.as_str(), 443)),
                    )
                    .await
                    {
                        Ok(Ok(mut stream)) => {
                            let _ = stream.shutdown().await;
                            return true;
                        }
                        Ok(Err(_)) if session.is_transport_closed() => {
                            return false;
                        }
                        _ => {}
                    }
                }
            }

            for host in &candidates {
                let target = IcmpKeepAliveTarget::from(host.as_str());
                if let Ok(ip) = session.resolve_icmp_target(target).await
                    && tokio::time::timeout(
                        Duration::from_millis(1500),
                        session.icmp_ping_ip(ip),
                    )
                    .await
                    .is_ok_and(|res| res.is_ok())
                {
                    return true;
                }
            }

            if attempted_vpn_tcp {
                false
            } else {
                !session.is_transport_closed()
            }
        })
    }
}

/// Production `smelly-connect` connector hard-pinned to `https://vpn1.sit.edu.cn`.
pub struct SmellyConnectConnector;

impl SessionConnector for SmellyConnectConnector {
    fn connect_session(
        &self,
        request: ConnectSessionRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Session, smelly_connect::Error>> + Send>> {
        Box::pin(async move {
            let config = EasyConnectConfig::new(
                FIXED_VPN_HOST,
                request.username.clone(),
                request.password.clone(),
            )
            .with_base_url(FIXED_VPN_URL)
            .with_captcha_handler(request.captcha_handler.clone());

            let session = config.connect().await?;
            Ok(apply_sit_routing(session, request.routing_mode))
        })
    }
}

pub fn apply_sit_routing(session: Session, _routing_mode: RoutingMode) -> Session {
    // Follow the server-pushed route table (`session.resources()`), while keeping `.sit.edu.cn`
    // as a campus-DNS hint and `210.35.0.0/16` (SIT's CERNET allocation, covering services like
    // `jwxt.sit.edu.cn` and `lib3.sit.edu.cn` that resolve to campus public IPs outside RFC1918
    // even when omitted from the server's `ip_rules`). Any `.sit.edu.cn` host resolving to an
    // external public IP outside `ip_rules` and `210.35.0.0/16` still routes Direct.
    let mut domain_rules = session.local_route_overrides().domain_rules().clone();
    domain_rules.insert(
        ".sit.edu.cn".to_string(),
        DomainRule {
            port_min: 1,
            port_max: 65535,
            protocol: RouteProtocol::All,
        },
    );

    let mut ip_rules = session.local_route_overrides().ip_rules().to_vec();
    let sit_cernet_rule = IpRule {
        ip_min: std::net::IpAddr::V4(std::net::Ipv4Addr::new(210, 35, 0, 0)),
        ip_max: std::net::IpAddr::V4(std::net::Ipv4Addr::new(210, 35, 255, 255)),
        port_min: 1,
        port_max: 65535,
        protocol: RouteProtocol::All,
    };
    if !ip_rules.contains(&sit_cernet_rule) {
        ip_rules.push(sit_cernet_rule);
    }

    session
        .with_local_route_overrides(LocalRouteOverrides::new(domain_rules, ip_rules))
        .with_route_policy(RoutePolicy::DirectNonResourceTargets)
        .with_allow_all_routes(false)
}

#[derive(Debug, Clone)]
pub struct SupervisorTimingConfig {
    pub connect_timeout: Duration,
    pub captcha_timeout: Duration,
    pub healthcheck_interval: Duration,
    pub keepalive_interval: Duration,
    pub backoff_base: Duration,
    pub backoff_max: Duration,
    pub keepalive_host: String,
}

impl Default for SupervisorTimingConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(25),
            captcha_timeout: Duration::from_secs(180),
            healthcheck_interval: Duration::from_secs(30),
            keepalive_interval: Duration::from_secs(25),
            backoff_base: Duration::from_secs(1),
            backoff_max: Duration::from_secs(30),
            keepalive_host: DEFAULT_KEEPALIVE_HOST.to_string(),
        }
    }
}

enum SupervisorCommand {
    Login {
        username: String,
        password: String,
    },
    ReconnectNow,
    SetRoutingMode(RoutingMode),
    Logout,
    Shutdown {
        ack: oneshot::Sender<()>,
    },
}

struct PendingCaptchaChallenge {
    captcha_id: String,
    responder: oneshot::Sender<Result<String, String>>,
}

pub struct EchoVpnManager {
    vault: CredentialVault,
    bookmarks: BookmarkStore,
    history: HistoryStore,
    proxy_state: Arc<ProxySharedState>,
    proxy_server: Mutex<EchoProxyServer>,
    http_addr: std::net::SocketAddr,
    socks5_addr: std::net::SocketAddr,
    phase_rx: watch::Receiver<VpnUiPhase>,
    cmd_tx: mpsc::UnboundedSender<SupervisorCommand>,
    pending_captcha: Arc<Mutex<Option<PendingCaptchaChallenge>>>,
    homepage_cache: Arc<RwLock<String>>,
}

impl EchoVpnManager {
    pub async fn start(data_dir: impl Into<PathBuf>) -> Result<Arc<Self>, String> {
        Self::start_with_connector(
            data_dir,
            Arc::new(SmellyConnectConnector),
            SupervisorTimingConfig::default(),
        )
        .await
    }

    pub async fn start_with_connector(
        data_dir: impl Into<PathBuf>,
        connector: Arc<dyn SessionConnector>,
        timing: SupervisorTimingConfig,
    ) -> Result<Arc<Self>, String> {
        let data_dir = data_dir.into();
        let vault = CredentialVault::new(&data_dir).map_err(|e| e.to_string())?;
        let bookmarks = BookmarkStore::new(&data_dir).map_err(|e| e.to_string())?;
        let history = HistoryStore::new(&data_dir).map_err(|e| e.to_string())?;
        let prefs: StoredPreferences = vault.load_preferences().unwrap_or_default();

        let (anomaly_tx, anomaly_rx) = mpsc::unbounded_channel();
        let proxy_state = ProxySharedState::new(anomaly_tx, prefs.routing_mode);
        let proxy_server = EchoProxyServer::start(Arc::clone(&proxy_state))
            .await
            .map_err(|e| format!("failed to bind local EchoBrowser proxy: {e}"))?;
        let http_addr = proxy_server.http_addr();
        let socks5_addr = proxy_server.socks5_addr();

        let initial_phase = VpnUiPhase::NeedsCredentials {
            saved_username: prefs.username.clone(),
            has_saved_password: prefs.has_saved_password,
            remember_password: prefs.remember_password,
            auto_connect: prefs.auto_connect,
        };

        let (phase_tx, phase_rx) = watch::channel(initial_phase);
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let pending_captcha = Arc::new(Mutex::new(None));
        let homepage_cache = Arc::new(RwLock::new(prefs.homepage.clone()));

        spawn_supervisor_loop(
            vault.clone(),
            Arc::clone(&proxy_state),
            connector,
            timing,
            phase_tx,
            cmd_rx,
            anomaly_rx,
            Arc::clone(&pending_captcha),
        );

        let manager = Arc::new(Self {
            vault,
            bookmarks,
            history,
            proxy_state,
            proxy_server: Mutex::new(proxy_server),
            http_addr,
            socks5_addr,
            phase_rx,
            cmd_tx,
            pending_captcha,
            homepage_cache,
        });

        // If the user previously opted into both "remember_password" and "auto_connect", start connecting automatically
        if prefs.auto_connect
            && let Ok(Some(saved)) = manager.vault.load_saved_credentials()
        {
            let _ = manager.cmd_tx.send(SupervisorCommand::Login {
                username: saved.username.clone(),
                password: saved.password.clone(),
            });
        }

        Ok(manager)
    }

    pub fn vault(&self) -> &CredentialVault {
        &self.vault
    }

    pub fn bookmarks(&self) -> &BookmarkStore {
        &self.bookmarks
    }

    pub fn history(&self) -> &HistoryStore {
        &self.history
    }

    pub fn http_proxy_url(&self) -> String {
        format!("http://{}", self.http_addr)
    }

    pub fn socks5_proxy_url(&self) -> String {
        format!("socks5://{}", self.socks5_addr)
    }

    pub fn http_proxy_port(&self) -> u16 {
        self.http_addr.port()
    }

    pub fn socks5_proxy_port(&self) -> u16 {
        self.socks5_addr.port()
    }

    pub fn subscribe_phase(&self) -> watch::Receiver<VpnUiPhase> {
        self.phase_rx.clone()
    }

    pub async fn status_snapshot(&self) -> EchoStatusSnapshot {
        let routing_mode = self.proxy_state.routing_mode().await;
        let homepage = self.homepage_cache.read().await.clone();
        EchoStatusSnapshot {
            server_url: FIXED_VPN_URL.to_string(),
            http_proxy_url: self.http_proxy_url(),
            socks5_proxy_url: self.socks5_proxy_url(),
            http_proxy_port: self.http_proxy_port(),
            socks5_proxy_port: self.socks5_proxy_port(),
            routing_mode,
            homepage,
            vpn: self.phase_rx.borrow().clone(),
            traffic: self.proxy_state.counters.snapshot(),
        }
    }

    /// Load saved credentials exclusively for pre-filling the local login gate when user chose "Remember password".
    pub fn load_remembered_login(&self) -> Option<(String, String, bool)> {
        self.vault
            .load_saved_credentials()
            .ok()
            .flatten()
            .map(|c| (c.username.clone(), c.password.clone(), c.auto_connect))
    }

    /// Connect to `https://vpn1.sit.edu.cn` using user-supplied credentials, or fall back to saved vault password
    /// if `password` is empty and `has_saved_password` is true for the same username.
    pub async fn login(
        &self,
        username: String,
        password: String,
        remember_password: bool,
        auto_connect: bool,
    ) -> Result<(), String> {
        let trimmed_user = username.trim().to_string();
        if trimmed_user.is_empty() {
            return Err("请输入上海应技大学号或工号".to_string());
        }
        let effective_password = if password.is_empty() {
            if let Ok(Some(saved)) = self.vault.load_saved_credentials()
                && saved.username == trimmed_user
            {
                saved.password.clone()
            } else {
                return Err("请输入校园网 / 统一身份认证密码".to_string());
            }
        } else {
            password
        };

        self.vault
            .save_login(
                &trimmed_user,
                &effective_password,
                remember_password,
                auto_connect,
            )
            .map_err(|e| format!("保存登录配置失败: {e}"))?;

        self.cmd_tx
            .send(SupervisorCommand::Login {
                username: trimmed_user,
                password: effective_password,
            })
            .map_err(|_| "VPN 守护线程已关闭".to_string())
    }

    pub async fn submit_captcha(&self, captcha_id: &str, code: String) -> Result<(), String> {
        let trimmed = code.trim().to_string();
        if trimmed.is_empty() {
            return Err("验证码不能为空".to_string());
        }
        let mut guard = self.pending_captcha.lock().await;
        let Some(challenge) = guard.take() else {
            return Err("当前没有待输入的图形验证码，可能已超时重连".to_string());
        };
        if !captcha_id.is_empty() && challenge.captcha_id != captcha_id {
            *guard = Some(challenge);
            return Err("验证码会话已刷新，请输入最新验证码".to_string());
        }
        let _ = challenge.responder.send(Ok(trimmed));
        Ok(())
    }

    pub fn reconnect_now(&self) -> Result<(), String> {
        self.cmd_tx
            .send(SupervisorCommand::ReconnectNow)
            .map_err(|_| "VPN 守护线程已关闭".to_string())
    }

    pub async fn set_routing_mode(&self, _mode: RoutingMode) -> Result<(), String> {
        let enforced = RoutingMode::SmartSplit;
        self.vault
            .update_preferences(Some(enforced), None, None)
            .map_err(|e| e.to_string())?;
        self.proxy_state.set_routing_mode(enforced).await;
        let _ = self.cmd_tx.send(SupervisorCommand::SetRoutingMode(enforced));
        Ok(())
    }

    pub async fn set_homepage(&self, homepage: String) -> Result<String, String> {
        let prefs = self
            .vault
            .update_preferences(None, Some(homepage), None)
            .map_err(|e| e.to_string())?;
        *self.homepage_cache.write().await = prefs.homepage.clone();
        Ok(prefs.homepage)
    }

    pub async fn logout(&self, clear_saved: bool) -> Result<(), String> {
        if clear_saved {
            self.vault
                .clear_saved_credentials()
                .map_err(|e| e.to_string())?;
        }
        {
            let mut guard = self.pending_captcha.lock().await;
            if let Some(ch) = guard.take() {
                let _ = ch.responder.send(Err("用户取消登录".to_string()));
            }
        }
        self.cmd_tx
            .send(SupervisorCommand::Logout)
            .map_err(|_| "VPN 守护线程已关闭".to_string())
    }

    /// Gracefully stop auto-reconnect supervisor, active EasyConnect tunnel, and local proxy servers when browser closes.
    pub async fn shutdown(&self) {
        {
            let mut guard = self.pending_captcha.lock().await;
            if let Some(ch) = guard.take() {
                let _ = ch.responder.send(Err("浏览器已关闭".to_string()));
            }
        }
        let (ack_tx, ack_rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(SupervisorCommand::Shutdown { ack: ack_tx })
            .is_ok()
        {
            let _ = tokio::time::timeout(Duration::from_secs(3), ack_rx).await;
        }
        self.proxy_server.lock().await.shutdown().await;
    }
}

struct ActiveCredentials {
    username: String,
    password: String,
}

impl Drop for ActiveCredentials {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_supervisor_loop(
    vault: CredentialVault,
    proxy_state: Arc<ProxySharedState>,
    connector: Arc<dyn SessionConnector>,
    timing: SupervisorTimingConfig,
    phase_tx: watch::Sender<VpnUiPhase>,
    mut cmd_rx: mpsc::UnboundedReceiver<SupervisorCommand>,
    mut anomaly_rx: mpsc::UnboundedReceiver<String>,
    pending_captcha: Arc<Mutex<Option<PendingCaptchaChallenge>>>,
) {
    tokio::spawn(async move {
        let mut active_creds: Option<ActiveCredentials> = None;
        let mut reconnect_count: u32 = 0;

        'outer: loop {
            // Wait while no active credentials are running (NeedsCredentials or AuthFailed)
            if active_creds.is_none() {
                let Some(cmd) = cmd_rx.recv().await else {
                    break 'outer;
                };
                match cmd {
                    SupervisorCommand::Login { username, password } => {
                        active_creds = Some(ActiveCredentials { username, password });
                        reconnect_count = 0;
                    }
                    SupervisorCommand::SetRoutingMode(mode) => {
                        proxy_state.set_routing_mode(mode).await;
                        continue 'outer;
                    }
                    SupervisorCommand::Logout => {
                        emit_needs_credentials(&vault, &proxy_state, &phase_tx).await;
                        continue 'outer;
                    }
                    SupervisorCommand::ReconnectNow => {
                        continue 'outer;
                    }
                    SupervisorCommand::Shutdown { ack } => {
                        proxy_state
                            .set_session(None, ProxyVpnPhase::ShuttingDown)
                            .await;
                        let _ = phase_tx.send(VpnUiPhase::Closed);
                        let _ = ack.send(());
                        break 'outer;
                    }
                }
            }

            // Supervisor connection & auto-reconnect loop (runs continuously until logout, permanent auth error, or browser exit!)
            let mut attempt: u32 = 0;
            let mut current_backoff = timing.backoff_base;

            'session_loop: loop {
                let Some(creds_ref) = active_creds.as_ref() else {
                    break 'session_loop;
                };
                attempt = attempt.saturating_add(1);
                let username = creds_ref.username.clone();
                let password = creds_ref.password.clone();
                let routing_mode = proxy_state.routing_mode().await;

                if attempt == 1 && reconnect_count == 0 {
                    proxy_state.set_phase(ProxyVpnPhase::Connecting);
                    let _ = phase_tx.send(VpnUiPhase::Connecting {
                        username: username.clone(),
                        attempt,
                    });
                } else {
                    proxy_state.set_phase(ProxyVpnPhase::Reconnecting);
                    let _ = phase_tx.send(VpnUiPhase::Reconnecting {
                        username: username.clone(),
                        attempt,
                        reconnect_count,
                        last_error: "正在重新建立校园网加密隧道...".to_string(),
                        next_retry_in_secs: 0,
                    });
                }

                // Build graphic CAPTCHA bridge for `vpn1.sit.edu.cn`
                let captcha_slot = Arc::clone(&pending_captcha);
                let captcha_phase_tx = phase_tx.clone();
                let captcha_proxy_state = Arc::clone(&proxy_state);
                let captcha_user = username.clone();
                let captcha_timeout = timing.captcha_timeout;
                let awaiting_captcha_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
                let awaiting_flag_clone = Arc::clone(&awaiting_captcha_flag);

                let captcha_handler = CaptchaHandler::from_async(move |image_bytes, mime| {
                    let slot = Arc::clone(&captcha_slot);
                    let p_tx = captcha_phase_tx.clone();
                    let p_state = Arc::clone(&captcha_proxy_state);
                    let user = captcha_user.clone();
                    let flag = Arc::clone(&awaiting_flag_clone);
                    async move {
                        let seq = CAPTCHA_SEQ.fetch_add(1, Ordering::Relaxed);
                        let captcha_id = format!("captcha-{seq}");
                        let mime_str = mime.unwrap_or_else(|| "image/png".to_string());
                        let image_data_url =
                            format!("data:{mime_str};base64,{}", BASE64.encode(&image_bytes));
                        let (tx, rx) = oneshot::channel();
                        {
                            let mut guard = slot.lock().await;
                            *guard = Some(PendingCaptchaChallenge {
                                captcha_id: captcha_id.clone(),
                                responder: tx,
                            });
                        }
                        flag.store(true, Ordering::SeqCst);
                        p_state.set_phase(ProxyVpnPhase::AwaitingCaptcha);
                        let _ = p_tx.send(VpnUiPhase::AwaitingCaptcha {
                            username: user,
                            captcha_id,
                            image_data_url,
                        });

                        let res = match tokio::time::timeout(captcha_timeout, rx).await {
                            Ok(Ok(Ok(code))) => Ok(code),
                            Ok(Ok(Err(reason))) => Err(CaptchaError::new(reason)),
                            Ok(Err(_)) => Err(CaptchaError::new("验证码通道已取消")),
                            Err(_) => Err(CaptchaError::new("图形验证码输入超时")),
                        };
                        flag.store(false, Ordering::SeqCst);
                        res
                    }
                });

                let connect_req = ConnectSessionRequest {
                    username: username.clone(),
                    password,
                    routing_mode,
                    captcha_handler,
                };

                // Allow connect future to run while still responding immediately to Logout / Shutdown / New Login!
                let connect_fut = run_connect_with_dynamic_timeout(
                    Arc::clone(&connector),
                    connect_req,
                    timing.connect_timeout,
                    timing.captcha_timeout,
                    awaiting_captcha_flag,
                );
                tokio::pin!(connect_fut);

                let connect_outcome = tokio::select! {
                    res = &mut connect_fut => Some(res),
                    cmd_opt = cmd_rx.recv() => {
                        match cmd_opt {
                            Some(SupervisorCommand::Login { username: u, password: p }) => {
                                cancel_pending_captcha(&pending_captcha).await;
                                active_creds = Some(ActiveCredentials { username: u, password: p });
                                reconnect_count = 0;
                                attempt = 0;
                                current_backoff = timing.backoff_base;
                                continue 'session_loop;
                            }
                            Some(SupervisorCommand::Logout) => {
                                cancel_pending_captcha(&pending_captcha).await;
                                active_creds = None;
                                emit_needs_credentials(&vault, &proxy_state, &phase_tx).await;
                                break 'session_loop;
                            }
                            Some(SupervisorCommand::Shutdown { ack }) => {
                                cancel_pending_captcha(&pending_captcha).await;
                                proxy_state.set_session(None, ProxyVpnPhase::ShuttingDown).await;
                                let _ = phase_tx.send(VpnUiPhase::Closed);
                                let _ = ack.send(());
                                break 'outer;
                            }
                            Some(SupervisorCommand::SetRoutingMode(mode)) => {
                                proxy_state.set_routing_mode(mode).await;
                                Some(connect_fut.await)
                            }
                            Some(SupervisorCommand::ReconnectNow) => {
                                Some(connect_fut.await)
                            }
                            None => break 'outer,
                        }
                    }
                };

                let Some(connect_result) = connect_outcome else {
                    continue 'session_loop;
                };

                match connect_result {
                    Ok(session) => {
                        // Drain stale anomalies queued before connection succeeded
                        while anomaly_rx.try_recv().is_ok() {}

                        let client_ip = session.client_ip().to_string();
                        let domain_rules_count = session.resources().domain_rules.len()
                            + session.local_route_overrides().domain_rules().len();
                        let ip_rules_count = session.resources().ip_rules.len()
                            + session.local_route_overrides().ip_rules().len();
                        let connected_at_ms = now_epoch_ms();

                        proxy_state
                            .set_session(Some(session.clone()), ProxyVpnPhase::Connected)
                            .await;

                        info!(
                            server = FIXED_VPN_URL,
                            %client_ip,
                            reconnect_count,
                            "EchoBrowser connected to SIT intranet VPN"
                        );

                        let _ = phase_tx.send(VpnUiPhase::Connected {
                            username: username.clone(),
                            client_ip,
                            connected_at_ms,
                            reconnect_count,
                            domain_rules_count,
                            ip_rules_count,
                        });

                        // Reset backoff after every healthy connection
                        current_backoff = timing.backoff_base;
                        attempt = 0;

                        // Monitor live session until tunnel drops or user commands otherwise
                        let drop_reason: String = loop {
                            tokio::select! {
                                cmd_opt = cmd_rx.recv() => {
                                    match cmd_opt {
                                        Some(SupervisorCommand::Login { username: u, password: p }) => {
                                            proxy_state.set_session(None, ProxyVpnPhase::Connecting).await;
                                            active_creds = Some(ActiveCredentials { username: u, password: p });
                                            reconnect_count = 0;
                                            continue 'session_loop;
                                        }
                                        Some(SupervisorCommand::ReconnectNow) => {
                                            break "用户手动触发重连".to_string();
                                        }
                                        Some(SupervisorCommand::SetRoutingMode(mode)) => {
                                            proxy_state.set_routing_mode(mode).await;
                                        }
                                        Some(SupervisorCommand::Logout) => {
                                            proxy_state.set_session(None, ProxyVpnPhase::NeedsCredentials).await;
                                            active_creds = None;
                                            emit_needs_credentials(&vault, &proxy_state, &phase_tx).await;
                                            break 'session_loop;
                                        }
                                        Some(SupervisorCommand::Shutdown { ack }) => {
                                            proxy_state.set_session(None, ProxyVpnPhase::ShuttingDown).await;
                                            let _ = phase_tx.send(VpnUiPhase::Closed);
                                            let _ = ack.send(());
                                            break 'outer;
                                        }
                                        None => break 'outer,
                                    }
                                }
                                () = session.wait_transport_closed() => {
                                    warn!("VPN packet transport closed; scheduling immediate auto-reconnect");
                                    break "校园网加密隧道连接已断开，正在自动恢复".to_string();
                                }
                                Some(anomaly) = anomaly_rx.recv() => {
                                    // Debounce & actively probe tunnel health
                                    while anomaly_rx.try_recv().is_ok() {}
                                    let alive = connector
                                        .check_session_health(session.clone(), timing.keepalive_host.clone())
                                        .await;
                                    if !alive {
                                        warn!(reason = %anomaly, "VPN tunnel failed active health probe; scheduling auto-reconnect");
                                        break format!("内网连接中断 ({anomaly})");
                                    }
                                }
                                _ = tokio::time::sleep(timing.healthcheck_interval) => {
                                    let alive = connector
                                        .check_session_health(session.clone(), timing.keepalive_host.clone())
                                        .await;
                                    if !alive {
                                        warn!("Periodic healthcheck failed; scheduling auto-reconnect");
                                        break "检测到校园网隧道断开，正在自动恢复".to_string();
                                    }
                                }
                            }
                        };

                        // Tunnel dropped! Clear stale session and immediately enter auto-reconnect!
                        reconnect_count = reconnect_count.saturating_add(1);
                        proxy_state
                            .set_session(None, ProxyVpnPhase::Reconnecting)
                            .await;
                        let _ = phase_tx.send(VpnUiPhase::Reconnecting {
                            username: username.clone(),
                            attempt: 1,
                            reconnect_count,
                            last_error: drop_reason,
                            next_retry_in_secs: 0,
                        });
                        continue 'session_loop;
                    }
                    Err(ConnectAttemptError::PermanentAuthFailure(msg)) => {
                        error!(user = %username, error = %msg, "permanent authentication failure on vpn1.sit.edu.cn");
                        proxy_state
                            .set_session(None, ProxyVpnPhase::AuthFailed)
                            .await;
                        active_creds = None;
                        let _ = phase_tx.send(VpnUiPhase::AuthFailed {
                            username,
                            message: format!(
                                "账号或密码验证未通过（{msg}），已暂停自动重试以免锁定校园网账号，请重新核对后登录。"
                            ),
                        });
                        break 'session_loop;
                    }
                    Err(ConnectAttemptError::Transient(err_msg)) => {
                        warn!(
                            user = %username,
                            attempt,
                            backoff_ms = current_backoff.as_millis() as u64,
                            error = %err_msg,
                            "transient VPN connect failure; waiting backoff before automatic retry"
                        );
                        proxy_state
                            .set_session(None, ProxyVpnPhase::Reconnecting)
                            .await;

                        // Wait `current_backoff` with 1-second UI countdown updates, interruptible by user commands
                        let wait_duration = current_backoff;
                        current_backoff = (current_backoff * 2).min(timing.backoff_max);

                        let deadline = tokio::time::Instant::now() + wait_duration;
                        loop {
                            let now = tokio::time::Instant::now();
                            if now >= deadline {
                                break;
                            }
                            let remaining = deadline - now;
                            let secs_left = remaining.as_secs().max(u64::from(remaining.subsec_millis() > 0));
                            let _ = phase_tx.send(VpnUiPhase::Reconnecting {
                                username: username.clone(),
                                attempt,
                                reconnect_count,
                                last_error: err_msg.clone(),
                                next_retry_in_secs: secs_left,
                            });

                            let step = remaining.min(Duration::from_secs(1));
                            tokio::select! {
                                _ = tokio::time::sleep(step) => {}
                                cmd_opt = cmd_rx.recv() => {
                                    match cmd_opt {
                                        Some(SupervisorCommand::ReconnectNow) => {
                                            current_backoff = timing.backoff_base;
                                            break;
                                        }
                                        Some(SupervisorCommand::Login { username: u, password: p }) => {
                                            active_creds = Some(ActiveCredentials { username: u, password: p });
                                            reconnect_count = 0;
                                            attempt = 0;
                                            current_backoff = timing.backoff_base;
                                            break;
                                        }
                                        Some(SupervisorCommand::SetRoutingMode(mode)) => {
                                            proxy_state.set_routing_mode(mode).await;
                                        }
                                        Some(SupervisorCommand::Logout) => {
                                            active_creds = None;
                                            emit_needs_credentials(&vault, &proxy_state, &phase_tx).await;
                                            break 'session_loop;
                                        }
                                        Some(SupervisorCommand::Shutdown { ack }) => {
                                            proxy_state.set_session(None, ProxyVpnPhase::ShuttingDown).await;
                                            let _ = phase_tx.send(VpnUiPhase::Closed);
                                            let _ = ack.send(());
                                            break 'outer;
                                        }
                                        None => break 'outer,
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    });
}

enum ConnectAttemptError {
    PermanentAuthFailure(String),
    Transient(String),
}

async fn run_connect_with_dynamic_timeout(
    connector: Arc<dyn SessionConnector>,
    req: ConnectSessionRequest,
    connect_timeout: Duration,
    captcha_timeout: Duration,
    awaiting_captcha: Arc<std::sync::atomic::AtomicBool>,
) -> Result<Session, ConnectAttemptError> {
    let fut = connector.connect_session(req);
    tokio::pin!(fut);

    let started = tokio::time::Instant::now();
    loop {
        let limit = if awaiting_captcha.load(Ordering::SeqCst) {
            connect_timeout + captcha_timeout
        } else {
            connect_timeout
        };
        let elapsed = started.elapsed();
        if elapsed >= limit {
            return Err(ConnectAttemptError::Transient(
                "连接 vpn1.sit.edu.cn 超时".to_string(),
            ));
        }
        let slice = (limit - elapsed).min(Duration::from_millis(250));
        match tokio::time::timeout(slice, &mut fut).await {
            Ok(Ok(session)) => return Ok(session),
            Ok(Err(err)) => {
                if err.is_permanent_auth_failure() {
                    return Err(ConnectAttemptError::PermanentAuthFailure(err.to_string()));
                }
                return Err(ConnectAttemptError::Transient(humanize_smelly_error(&err)));
            }
            Err(_) => continue,
        }
    }
}

fn humanize_smelly_error(err: &smelly_connect::Error) -> String {
    match err {
        smelly_connect::Error::ControlPlane(cp) => format!("认证控制面异常: {cp}"),
        smelly_connect::Error::TunnelBootstrap(tb) => format!("隧道握手失败: {tb}"),
        smelly_connect::Error::Transport(tr) => format!("传输层中断: {tr}"),
        smelly_connect::Error::Resolve(re) => format!("域名解析失败: {re}"),
        other => other.to_string(),
    }
}

async fn cancel_pending_captcha(slot: &Mutex<Option<PendingCaptchaChallenge>>) {
    let mut guard = slot.lock().await;
    if let Some(ch) = guard.take() {
        let _ = ch.responder.send(Err("连接已重置".to_string()));
    }
}

async fn emit_needs_credentials(
    vault: &CredentialVault,
    proxy_state: &ProxySharedState,
    phase_tx: &watch::Sender<VpnUiPhase>,
) {
    proxy_state
        .set_session(None, ProxyVpnPhase::NeedsCredentials)
        .await;
    let prefs = vault.load_preferences().unwrap_or_default();
    let _ = phase_tx.send(VpnUiPhase::NeedsCredentials {
        saved_username: prefs.username,
        has_saved_password: prefs.has_saved_password,
        remember_password: prefs.remember_password,
        auto_connect: prefs.auto_connect,
    });
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicBool, AtomicU32};
    use smelly_connect::error::{AuthError, ControlPlaneError};
    use smelly_connect::resolver::SessionResolver;
    use smelly_connect::resource::{IpRule, ResourceSet};
    use smelly_connect::transport::{TransportStack, VpnStream};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    struct MockSitConnector {
        attempts: AtomicU32,
        healthy: Arc<AtomicBool>,
        require_captcha_first: bool,
        fail_permanently: bool,
        campus_echo_reply: &'static [u8],
    }

    impl SessionConnector for MockSitConnector {
        fn connect_session(
            &self,
            request: ConnectSessionRequest,
        ) -> Pin<Box<dyn Future<Output = Result<Session, smelly_connect::Error>> + Send>> {
            let attempt = self.attempts.fetch_add(1, Ordering::SeqCst) + 1;
            let healthy = Arc::clone(&self.healthy);
            let require_captcha = self.require_captcha_first && attempt == 1;
            let fail_perm = self.fail_permanently;
            let reply_bytes = self.campus_echo_reply;

            Box::pin(async move {
                if fail_perm {
                    return Err(smelly_connect::Error::ControlPlane(
                        ControlPlaneError::from_auth_error(AuthError::MissingSuccessMarker),
                    ));
                }
                if require_captcha {
                    let code = request
                        .captcha_handler
                        .solve(vec![0x89, b'P', b'N', b'G'], Some("image/png".to_string()))
                        .await
                        .map_err(|e| {
                            smelly_connect::Error::ControlPlane(ControlPlaneError::AuthFlowFailed(
                                e.to_string(),
                            ))
                        })?;
                    if code != "7391" {
                        return Err(smelly_connect::Error::ControlPlane(
                            ControlPlaneError::AuthFlowFailed("wrong captcha".to_string()),
                        ));
                    }
                }

                // Re-mark tunnel healthy upon fresh session creation
                healthy.store(true, Ordering::SeqCst);

                let transport = TransportStack::new(move |_addr| {
                    let reply = reply_bytes;
                    async move {
                        let (client_side, mut server_side) = tokio::io::duplex(16 * 1024);
                        tokio::spawn(async move {
                            let mut buf = [0u8; 2048];
                            let _ = server_side.read(&mut buf).await;
                            let _ = server_side.write_all(reply).await;
                            let _ = server_side.shutdown().await;
                        });
                        Ok(VpnStream::new(client_side))
                    }
                });

                let mut static_dns = HashMap::new();
                static_dns.insert(
                    "jwxt.sit.edu.cn".to_string(),
                    "10.10.20.8".parse().unwrap(),
                );
                let mut resources = ResourceSet::default();
                resources.ip_rules.push(IpRule {
                    ip_min: "10.0.0.0".parse().unwrap(),
                    ip_max: "10.255.255.255".parse().unwrap(),
                    port_min: 1,
                    port_max: 65535,
                    protocol: RouteProtocol::All,
                });

                let session = Session::new(
                    Ipv4Addr::new(10, 251, 0, attempt as u8),
                    resources,
                    SessionResolver::new(static_dns, None, HashMap::new()),
                    transport,
                );
                Ok(apply_sit_routing(session, request.routing_mode))
            })
        }

        fn check_session_health(
            &self,
            _session: Session,
            _keepalive_host: String,
        ) -> Pin<Box<dyn Future<Output = bool> + Send>> {
            let ok = self.healthy.load(Ordering::SeqCst);
            Box::pin(async move { ok })
        }
    }

    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "echobrowser-vpn-test-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn fast_timing() -> SupervisorTimingConfig {
        SupervisorTimingConfig {
            connect_timeout: Duration::from_secs(5),
            captcha_timeout: Duration::from_secs(5),
            healthcheck_interval: Duration::from_millis(80),
            keepalive_interval: Duration::from_secs(30),
            backoff_base: Duration::from_millis(40),
            backoff_max: Duration::from_millis(120),
            keepalive_host: "jwxt.sit.edu.cn".to_string(),
        }
    }

    #[tokio::test]
    async fn full_lifecycle_captcha_split_proxy_and_auto_reconnect_until_shutdown() {
        let dir = test_dir("lifecycle");
        let healthy = Arc::new(AtomicBool::new(true));
        let connector = Arc::new(MockSitConnector {
            attempts: AtomicU32::new(0),
            healthy: Arc::clone(&healthy),
            require_captcha_first: true,
            fail_permanently: false,
            campus_echo_reply:
                b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\nConnection: close\r\n\r\nSIT_INTRANET_OK",
        });

        let mgr = EchoVpnManager::start_with_connector(&dir, connector, fast_timing())
            .await
            .unwrap();
        let mut rx = mgr.subscribe_phase();

        // 1. Starts in NeedsCredentials with fixed https://vpn1.sit.edu.cn
        let init_snap = mgr.status_snapshot().await;
        assert_eq!(init_snap.server_url, "https://vpn1.sit.edu.cn");
        assert!(matches!(init_snap.vpn, VpnUiPhase::NeedsCredentials { .. }));

        // 2. User logs in with Remember Password enabled -> hits Graphic Captcha challenge
        mgr.login("2210400888".into(), "MySitSecret".into(), true, false)
            .await
            .unwrap();

        let captcha_id = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let VpnUiPhase::AwaitingCaptcha {
                    captcha_id,
                    image_data_url,
                    ..
                } = rx.borrow().clone()
                {
                    assert!(image_data_url.starts_with("data:image/png;base64,"));
                    return captcha_id;
                }
                rx.changed().await.unwrap();
            }
        })
        .await
        .unwrap();

        // 3. Submit Captcha -> transitions to Connected (10.251.0.1)
        mgr.submit_captcha(&captcha_id, "7391".into())
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let VpnUiPhase::Connected { client_ip, .. } = rx.borrow().clone() {
                    assert_eq!(client_ip, "10.251.0.1");
                    return;
                }
                rx.changed().await.unwrap();
            }
        })
        .await
        .unwrap();

        // 4. Test Campus Intranet traffic through HTTP Proxy AND SOCKS5 Proxy!
        // 4a. HTTP proxy to http://jwxt.sit.edu.cn/
        {
            let mut stream = TcpStream::connect(mgr.http_addr).await.unwrap();
            stream
                .write_all(b"GET http://jwxt.sit.edu.cn/ HTTP/1.1\r\nHost: jwxt.sit.edu.cn\r\n\r\n")
                .await
                .unwrap();
            let mut resp = String::new();
            stream.read_to_string(&mut resp).await.unwrap();
            assert!(resp.contains("SIT_INTRANET_OK"), "unexpected resp: {resp}");
        }

        // 4b. SOCKS5 proxy (ATYP=0x03 Domain, used by iOS 17+ / macOS 14+ WebKit ProxyConfiguration!)
        {
            let mut stream = TcpStream::connect(mgr.socks5_addr).await.unwrap();
            stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            let mut greet = [0u8; 2];
            stream.read_exact(&mut greet).await.unwrap();
            assert_eq!(greet, [0x05, 0x00]);

            let host = b"jwxt.sit.edu.cn";
            let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
            req.extend_from_slice(host);
            req.extend_from_slice(&80u16.to_be_bytes());
            stream.write_all(&req).await.unwrap();

            let mut reply = [0u8; 10];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[1], 0x00);

            stream
                .write_all(b"GET / HTTP/1.1\r\nHost: jwxt.sit.edu.cn\r\n\r\n")
                .await
                .unwrap();
            let mut resp = String::new();
            stream.read_to_string(&mut resp).await.unwrap();
            assert!(resp.contains("SIT_INTRANET_OK"));
        }

        // 4c. Test Smart Split Direct Routing (non-campus localhost HTTP server bypasses VPN!)
        let direct_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let direct_port = direct_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = direct_listener.accept().await {
                let mut b = [0u8; 512];
                let _ = s.read(&mut b).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nDIRECT_OK",
                    )
                    .await;
            }
        });
        {
            let mut stream = TcpStream::connect(mgr.http_addr).await.unwrap();
            let req = format!(
                "GET http://127.0.0.1:{direct_port}/ HTTP/1.1\r\nHost: 127.0.0.1:{direct_port}\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut resp = String::new();
            stream.read_to_string(&mut resp).await.unwrap();
            assert!(resp.contains("DIRECT_OK"));
        }

        let snap_before_drop = mgr.status_snapshot().await;
        assert_eq!(snap_before_drop.traffic.vpn_connections, 2);
        assert_eq!(snap_before_drop.traffic.direct_connections, 1);

        // 5. Simulate VPN disconnect! Watchdog detects drop and automatically reconnects on the SAME proxy ports!
        let old_http_port = mgr.http_proxy_port();
        let old_socks_port = mgr.socks5_proxy_port();
        healthy.store(false, Ordering::SeqCst);

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let VpnUiPhase::Connected {
                    client_ip,
                    reconnect_count,
                    ..
                } = rx.borrow().clone()
                    && reconnect_count >= 1
                {
                    assert_eq!(client_ip, "10.251.0.2");
                    return;
                }
                rx.changed().await.unwrap();
            }
        })
        .await
        .unwrap();

        assert_eq!(mgr.http_proxy_port(), old_http_port);
        assert_eq!(mgr.socks5_proxy_port(), old_socks_port);

        // 6. Browser closes -> shutdown stops reconnect loop and listeners cleanly
        mgr.shutdown().await;
        assert!(matches!(rx.borrow().clone(), VpnUiPhase::Closed));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn permanent_auth_failure_halts_auto_retry_to_protect_campus_account() {
        let dir = test_dir("perm_auth_fail");
        let connector = Arc::new(MockSitConnector {
            attempts: AtomicU32::new(0),
            healthy: Arc::new(AtomicBool::new(true)),
            require_captcha_first: false,
            fail_permanently: true,
            campus_echo_reply: b"",
        });

        let mgr = EchoVpnManager::start_with_connector(
            &dir,
            connector.clone() as Arc<dyn SessionConnector>,
            fast_timing(),
        )
        .await
        .unwrap();
        let mut rx = mgr.subscribe_phase();

        mgr.login("2210400888".into(), "WrongPass".into(), false, false)
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if matches!(rx.borrow().clone(), VpnUiPhase::AuthFailed { .. }) {
                    return;
                }
                rx.changed().await.unwrap();
            }
        })
        .await
        .unwrap();

        tokio::time::sleep(Duration::from_millis(180)).await;
        assert_eq!(connector.attempts.load(Ordering::SeqCst), 1);

        mgr.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn default_healthcheck_succeeds_via_tcp_443_when_icmp_is_filtered_and_detects_closed_transport() {
        let (closed_tx, closed_rx) = tokio::sync::watch::channel(false);
        let transport = TransportStack::new(|_target| async move {
            let (client_side, _server_side) = tokio::io::duplex(1024);
            Ok(VpnStream::new(client_side))
        })
        .with_icmp_pinger(|_ip| async move {
            // Simulate jwxt.sit.edu.cn (210.35.66.210) dropping all ICMP Echo Requests
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "ICMP filtered by campus firewall",
            ))
        })
        .with_closed_receiver(closed_rx);

        let static_dns = HashMap::from([(
            "jwxt.sit.edu.cn".to_string(),
            "210.35.66.210".parse().unwrap(),
        )]);
        let mut resources = ResourceSet::default();
        resources.ip_rules.push(IpRule {
            ip_min: "210.35.64.0".parse().unwrap(),
            ip_max: "210.35.95.255".parse().unwrap(),
            port_min: 1,
            port_max: 65535,
            protocol: RouteProtocol::All,
        });

        let session = apply_sit_routing(
            Session::new(
                Ipv4Addr::new(2, 0, 1, 10),
                resources,
                SessionResolver::new(static_dns, None, HashMap::new()),
                transport,
            ),
            RoutingMode::SmartSplit,
        );

        let prod_connector = SmellyConnectConnector;
        // Must succeed quickly via TCP:443 even though ICMP is 100% blocked!
        let healthy = prod_connector
            .check_session_health(session.clone(), "jwxt.sit.edu.cn".to_string())
            .await;
        assert!(healthy, "TCP:443 liveness must keep VPN healthy when ICMP is filtered");

        // Once packet transport closes, healthcheck immediately reports false
        closed_tx.send(true).unwrap();
        let healthy_after_close = prod_connector
            .check_session_health(session, "jwxt.sit.edu.cn".to_string())
            .await;
        assert!(!healthy_after_close, "closed packet transport must report unhealthy");
    }

    #[tokio::test]
    async fn apply_sit_routing_follows_server_pushed_route_table() {
        let mut resources = ResourceSet::default();
        let full_rule = DomainRule {
            port_min: 1,
            port_max: 65535,
            protocol: RouteProtocol::All,
        };
        resources
            .domain_rules
            .insert(".sit.edu.cn".to_string(), full_rule);
        resources.ip_rules.push(IpRule {
            ip_min: "10.0.0.0".parse().unwrap(),
            ip_max: "10.255.255.255".parse().unwrap(),
            port_min: 1,
            port_max: 65535,
            protocol: RouteProtocol::All,
        });
        let dns_map = HashMap::from([
            (
                "jwxt.sit.edu.cn".to_string(),
                "210.35.66.210".parse().unwrap(),
            ),
            (
                "lib3.sit.edu.cn".to_string(),
                "210.35.96.123".parse().unwrap(),
            ),
            (
                "public-cdn.sit.edu.cn".to_string(),
                "47.100.20.30".parse().unwrap(),
            ),
        ]);
        let resolver = SessionResolver::new(dns_map.clone(), None, dns_map);
        let transport = TransportStack::new(|_| async {
            let (stream, _) = tokio::io::duplex(16);
            Ok(VpnStream::new(stream))
        });
        let session = Session::new(
            Ipv4Addr::new(10, 251, 0, 18),
            resources,
            resolver,
            transport,
        );
        let session = apply_sit_routing(session, RoutingMode::SmartSplit);

        assert_eq!(
            session
                .plan_tcp_connect(("jwxt.sit.edu.cn", 443_u16))
                .await
                .unwrap(),
            smelly_connect::session::RoutePlan::VpnResolved("210.35.66.210:443".parse().unwrap())
        );
        assert_eq!(
            session
                .plan_tcp_connect(("lib3.sit.edu.cn", 443_u16))
                .await
                .unwrap(),
            smelly_connect::session::RoutePlan::VpnResolved("210.35.96.123:443".parse().unwrap())
        );
        assert_eq!(
            session
                .plan_tcp_connect(("public-cdn.sit.edu.cn", 443_u16))
                .await
                .unwrap(),
            smelly_connect::session::RoutePlan::Direct("47.100.20.30:443".parse().unwrap())
        );
    }
}
