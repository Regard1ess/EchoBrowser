pub mod browser;
pub mod proxy;
pub mod vault;
pub mod vpn;

pub use browser::{
    BookmarkItem, BookmarkStore, BrowserTabSnapshot, HistoryItem, HistoryStore,
    default_sit_bookmarks, is_likely_sit_campus_host, is_likely_sit_campus_url,
    normalize_navigation_input,
};
pub use proxy::{EchoProxyServer, ProxySharedState, ProxyTrafficSnapshot, ProxyVpnPhase};
pub use vault::{
    CredentialVault, DEFAULT_HOMEPAGE, DEFAULT_KEEPALIVE_HOST, DecryptedCredentials,
    FIXED_VPN_HOST, FIXED_VPN_URL, RoutingMode, StoredPreferences,
};
pub use vpn::{
    ConnectSessionRequest, EchoStatusSnapshot, EchoVpnManager, SessionConnector,
    SmellyConnectConnector, SupervisorTimingConfig, VpnUiPhase, apply_sit_routing,
};
