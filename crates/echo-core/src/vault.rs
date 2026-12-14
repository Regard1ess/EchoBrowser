use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Hard-locked campus VPN endpoint required by EchoBrowser.
pub const FIXED_VPN_URL: &str = "https://vpn1.sit.edu.cn";
pub const FIXED_VPN_HOST: &str = "vpn1.sit.edu.cn";
pub const DEFAULT_KEEPALIVE_HOST: &str = "jwxt.sit.edu.cn";
pub const DEFAULT_HOMEPAGE: &str = "echo://newtab";

const VAULT_AAD: &[u8] = b"EchoBrowser::SIT::Vault::v1";
const KEY_FILE_NAME: &str = ".echo_vault.key";
const PROFILE_FILE_NAME: &str = "profile.vault.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RoutingMode {
    /// Only campus intranet domains/IPs pushed by `vpn1.sit.edu.cn` (plus `*.sit.edu.cn`)
    /// route through the EasyConnect tunnel; external websites connect directly.
    #[default]
    SmartSplit,
    /// Force all browser traffic through `vpn1.sit.edu.cn`.
    GlobalVpn,
}

impl RoutingMode {
    /// EchoBrowser strictly enforces campus intranet split-routing:
    /// campus intranet resources go via `vpn1.sit.edu.cn`, external websites connect directly.
    pub fn allow_all_routes(self) -> bool {
        false
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct DecryptedCredentials {
    pub username: String,
    pub password: String,
    pub remember_password: bool,
    pub auto_connect: bool,
}

impl Drop for DecryptedCredentials {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

impl std::fmt::Debug for DecryptedCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecryptedCredentials")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("remember_password", &self.remember_password)
            .field("auto_connect", &self.auto_connect)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredPreferences {
    pub server_url: String,
    pub username: String,
    pub remember_password: bool,
    pub auto_connect: bool,
    pub routing_mode: RoutingMode,
    pub homepage: String,
    #[serde(default)]
    pub has_saved_password: bool,
}

impl Default for StoredPreferences {
    fn default() -> Self {
        Self {
            server_url: FIXED_VPN_URL.to_string(),
            username: String::new(),
            remember_password: true,
            auto_connect: false,
            routing_mode: RoutingMode::SmartSplit,
            homepage: DEFAULT_HOMEPAGE.to_string(),
            has_saved_password: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DiskVaultFile {
    version: u8,
    server_url: String,
    username: String,
    remember_password: bool,
    auto_connect: bool,
    routing_mode: RoutingMode,
    homepage: String,
    nonce_b64: Option<String>,
    ciphertext_b64: Option<String>,
}

#[derive(Clone)]
pub struct CredentialVault {
    data_dir: PathBuf,
}

impl CredentialVault {
    pub fn new(data_dir: impl Into<PathBuf>) -> io::Result<Self> {
        let data_dir = data_dir.into();
        fs::create_dir_all(&data_dir)?;
        Ok(Self { data_dir })
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    fn key_path(&self) -> PathBuf {
        self.data_dir.join(KEY_FILE_NAME)
    }

    fn profile_path(&self) -> PathBuf {
        self.data_dir.join(PROFILE_FILE_NAME)
    }

    fn load_or_create_master_key(&self) -> io::Result<LessSafeKey> {
        let path = self.key_path();
        let mut raw_key = [0u8; 32];
        if path.exists() {
            let encoded = fs::read_to_string(&path)?;
            let decoded = BASE64
                .decode(encoded.trim())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            if decoded.len() != 32 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid vault key length",
                ));
            }
            raw_key.copy_from_slice(&decoded);
        } else {
            let rng = SystemRandom::new();
            rng.fill(&mut raw_key)
                .map_err(|_| io::Error::other("failed to generate vault key"))?;
            let encoded = BASE64.encode(raw_key);
            write_restricted_file(&path, encoded.as_bytes())?;
        }

        let unbound = UnboundKey::new(&AES_256_GCM, &raw_key)
            .map_err(|_| io::Error::other("failed to initialize AES-256-GCM key"))?;
        raw_key.zeroize();
        Ok(LessSafeKey::new(unbound))
    }

    /// Persist user login settings. Server URL is always pinned to `https://vpn1.sit.edu.cn`.
    /// When `remember_password` is `false`, no password or username cipher is kept on disk.
    pub fn save_login(
        &self,
        username: &str,
        password: &str,
        remember_password: bool,
        auto_connect: bool,
    ) -> io::Result<StoredPreferences> {
        let existing = self.load_preferences().unwrap_or_default();
        let (stored_username, nonce_b64, ciphertext_b64) = if remember_password {
            let key = self.load_or_create_master_key()?;
            let rng = SystemRandom::new();
            let mut nonce_bytes = [0u8; NONCE_LEN];
            rng.fill(&mut nonce_bytes)
                .map_err(|_| io::Error::other("failed to generate nonce"))?;
            let mut in_out = password.as_bytes().to_vec();
            key.seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(VAULT_AAD),
                &mut in_out,
            )
            .map_err(|_| io::Error::other("failed to encrypt credentials"))?;
            (
                username.trim().to_string(),
                Some(BASE64.encode(nonce_bytes)),
                Some(BASE64.encode(in_out)),
            )
        } else {
            (String::new(), None, None)
        };

        let disk = DiskVaultFile {
            version: 1,
            server_url: FIXED_VPN_URL.to_string(),
            username: stored_username.clone(),
            remember_password,
            auto_connect: remember_password && auto_connect,
            routing_mode: RoutingMode::SmartSplit,
            homepage: existing.homepage.clone(),
            nonce_b64,
            ciphertext_b64,
        };

        let serialized = serde_json::to_vec_pretty(&disk)
            .map_err(|e| io::Error::other(format!("serialize vault failed: {e}")))?;
        write_restricted_file(&self.profile_path(), &serialized)?;

        Ok(StoredPreferences {
            server_url: FIXED_VPN_URL.to_string(),
            username: stored_username,
            remember_password,
            auto_connect: disk.auto_connect,
            routing_mode: RoutingMode::SmartSplit,
            homepage: disk.homepage,
            has_saved_password: remember_password,
        })
    }

    pub fn update_preferences(
        &self,
        _routing_mode: Option<RoutingMode>,
        homepage: Option<String>,
        auto_connect: Option<bool>,
    ) -> io::Result<StoredPreferences> {
        let mut disk = self.read_disk_file()?.unwrap_or(DiskVaultFile {
            version: 1,
            server_url: FIXED_VPN_URL.to_string(),
            username: String::new(),
            remember_password: true,
            auto_connect: false,
            routing_mode: RoutingMode::SmartSplit,
            homepage: DEFAULT_HOMEPAGE.to_string(),
            nonce_b64: None,
            ciphertext_b64: None,
        });
        disk.server_url = FIXED_VPN_URL.to_string();
        disk.routing_mode = RoutingMode::SmartSplit;
        if let Some(home) = homepage
            && !home.trim().is_empty()
        {
            disk.homepage = home.trim().to_string();
        }
        if let Some(auto_conn) = auto_connect {
            disk.auto_connect = disk.remember_password && auto_conn;
        }
        let serialized = serde_json::to_vec_pretty(&disk)
            .map_err(|e| io::Error::other(format!("serialize vault failed: {e}")))?;
        write_restricted_file(&self.profile_path(), &serialized)?;
        self.load_preferences()
    }

    pub fn clear_saved_credentials(&self) -> io::Result<StoredPreferences> {
        let existing = self.load_preferences().unwrap_or_default();
        let disk = DiskVaultFile {
            version: 1,
            server_url: FIXED_VPN_URL.to_string(),
            username: String::new(),
            remember_password: false,
            auto_connect: false,
            routing_mode: RoutingMode::SmartSplit,
            homepage: existing.homepage,
            nonce_b64: None,
            ciphertext_b64: None,
        };
        let serialized = serde_json::to_vec_pretty(&disk)
            .map_err(|e| io::Error::other(format!("serialize vault failed: {e}")))?;
        write_restricted_file(&self.profile_path(), &serialized)?;
        self.load_preferences()
    }

    pub fn load_preferences(&self) -> io::Result<StoredPreferences> {
        let Some(disk) = self.read_disk_file()? else {
            return Ok(StoredPreferences::default());
        };
        let has_saved_password =
            disk.remember_password && disk.nonce_b64.is_some() && disk.ciphertext_b64.is_some();
        Ok(StoredPreferences {
            server_url: FIXED_VPN_URL.to_string(),
            username: if disk.remember_password {
                disk.username
            } else {
                String::new()
            },
            remember_password: disk.remember_password,
            auto_connect: disk.remember_password && disk.auto_connect,
            routing_mode: RoutingMode::SmartSplit,
            homepage: if disk.homepage.trim().is_empty() {
                DEFAULT_HOMEPAGE.to_string()
            } else {
                disk.homepage
            },
            has_saved_password,
        })
    }

    pub fn load_saved_credentials(&self) -> io::Result<Option<DecryptedCredentials>> {
        let Some(disk) = self.read_disk_file()? else {
            return Ok(None);
        };
        if !disk.remember_password || disk.username.trim().is_empty() {
            return Ok(None);
        }
        let (Some(nonce_b64), Some(ciphertext_b64)) = (disk.nonce_b64, disk.ciphertext_b64) else {
            return Ok(None);
        };
        let key = self.load_or_create_master_key()?;
        let nonce_vec = BASE64
            .decode(nonce_b64.trim())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        if nonce_vec.len() != NONCE_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid vault nonce length",
            ));
        }
        let mut nonce_bytes = [0u8; NONCE_LEN];
        nonce_bytes.copy_from_slice(&nonce_vec);

        let mut in_out = BASE64
            .decode(ciphertext_b64.trim())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let plaintext = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(VAULT_AAD),
                &mut in_out,
            )
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "vault decryption failed or tampered",
                )
            })?;
        let password = String::from_utf8(plaintext.to_vec())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        in_out.zeroize();

        Ok(Some(DecryptedCredentials {
            username: disk.username,
            password,
            remember_password: true,
            auto_connect: disk.auto_connect,
        }))
    }

    fn read_disk_file(&self) -> io::Result<Option<DiskVaultFile>> {
        let path = self.profile_path();
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read(&path)?;
        let parsed: DiskVaultFile = serde_json::from_slice(&raw)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        Ok(Some(parsed))
    }
}

fn write_restricted_file(path: &Path, data: &[u8]) -> io::Result<()> {
    fs::write(path, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_vault_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "echobrowser-vault-test-{label}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn saves_and_decrypts_remembered_credentials_with_pinned_sit_url() {
        let dir = temp_vault_dir("remember");
        let vault = CredentialVault::new(&dir).unwrap();
        let prefs = vault
            .save_login("2110400101", "S!tPass#2026", true, true)
            .unwrap();
        assert_eq!(prefs.server_url, FIXED_VPN_URL);
        assert_eq!(prefs.username, "2110400101");
        assert!(prefs.remember_password);
        assert!(prefs.has_saved_password);

        // Verify plaintext password never appears in stored JSON file
        let raw_json = fs::read_to_string(dir.join(PROFILE_FILE_NAME)).unwrap();
        assert!(!raw_json.contains("S!tPass#2026"));

        let loaded = vault.load_saved_credentials().unwrap().unwrap();
        assert_eq!(loaded.username, "2110400101");
        assert_eq!(loaded.password, "S!tPass#2026");
        assert!(loaded.auto_connect);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unchecking_remember_wipes_stored_credentials_immediately() {
        let dir = temp_vault_dir("forget");
        let vault = CredentialVault::new(&dir).unwrap();
        vault
            .save_login("2110400101", "S!tPass#2026", true, true)
            .unwrap();
        assert!(vault.load_saved_credentials().unwrap().is_some());

        let prefs = vault
            .save_login("2110400101", "S!tPass#2026", false, true)
            .unwrap();
        assert!(!prefs.remember_password);
        assert!(!prefs.auto_connect);
        assert!(!prefs.has_saved_password);
        assert!(vault.load_saved_credentials().unwrap().is_none());
        let _ = fs::remove_dir_all(&dir);
    }
}
