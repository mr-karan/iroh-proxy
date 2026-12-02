use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use iroh::{EndpointId, SecretKey};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    pub key_file: PathBuf,
    #[serde(default = "default_listen_port")]
    pub listen_port: u16,
    pub allowed_clients: Vec<String>,
    #[serde(default)]
    pub allow: Vec<AllowRule>,
    #[serde(default)]
    pub hosts: BTreeMap<String, IpAddr>,
    #[serde(default)]
    pub require_interface_ip: Option<IpAddr>,
    #[serde(default = "default_max_streams")]
    pub max_streams: u32,
    #[serde(default = "default_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AllowRule {
    pub cidr: IpNet,
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ClientConfig {
    pub key_file: PathBuf,
    pub server_id: String,
    #[serde(default = "default_socks_listen")]
    pub socks_listen: SocketAddr,
    /// Serves `GET /proxy.pac` here when set; off by default.
    #[serde(default)]
    pub pac_listen: Option<SocketAddr>,
    #[serde(default)]
    pub status_socket: Option<PathBuf>,
    #[serde(default)]
    pub pac: PacConfig,
    #[serde(default)]
    pub forwards: Vec<Forward>,
    /// Accept SOCKS5 and forward connections only from processes running as this client's
    /// UID (checked through `/proc/net/tcp`). Off by default: any local process may connect.
    #[serde(default)]
    pub same_uid_only: bool,
}

/// A local TCP listener whose connections all go to one fixed target through the tunnel.
#[derive(Debug, Clone, Deserialize)]
pub struct Forward {
    pub listen: SocketAddr,
    pub target: SocketAddr,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct PacConfig {
    #[serde(default)]
    pub proxy_domains: Vec<String>,
    #[serde(default)]
    pub bypass_domains: Vec<String>,
    #[serde(default)]
    pub proxy_ips: Vec<IpAddr>,
}

fn default_listen_port() -> u16 {
    41642
}

fn default_max_streams() -> u32 {
    256
}

fn default_connect_timeout_secs() -> u64 {
    10
}

fn default_socks_listen() -> SocketAddr {
    "127.0.0.1:1080".parse().expect("valid loopback addr")
}

pub fn load_server_config(path: &Path) -> Result<ServerConfig> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read server config {}", path.display()))?;
    let cfg: ServerConfig = toml::from_str(&raw)
        .with_context(|| format!("failed to parse server config {}", path.display()))?;
    if cfg.allowed_clients.is_empty() {
        bail!("server config must specify at least one allowed_clients entry");
    }
    if cfg.max_streams == 0 {
        bail!("max_streams must be >= 1");
    }
    for rule in &cfg.allow {
        if rule.ports.is_empty() {
            bail!(
                "allow rule for {} must specify at least one explicit port",
                rule.cidr
            );
        }
        if rule.ports.contains(&0) {
            bail!("allow rule for {} cannot contain port 0", rule.cidr);
        }
    }
    Ok(cfg)
}

pub fn load_client_config(path: &Path) -> Result<ClientConfig> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read client config {}", path.display()))?;
    let cfg: ClientConfig = toml::from_str(&raw)
        .with_context(|| format!("failed to parse client config {}", path.display()))?;
    if !cfg.socks_listen.ip().is_loopback() {
        bail!(
            "socks_listen must be a loopback address, got {}",
            cfg.socks_listen
        );
    }
    if let Some(pac) = cfg.pac_listen
        && !pac.ip().is_loopback()
    {
        bail!("pac_listen must be a loopback address, got {pac}");
    }
    for fwd in &cfg.forwards {
        if !fwd.listen.ip().is_loopback() {
            bail!(
                "forward listen must be a loopback address, got {}",
                fwd.listen
            );
        }
        if fwd.target.port() == 0 {
            bail!("forward target {} cannot use port 0", fwd.target);
        }
    }
    Ok(cfg)
}

pub fn parse_endpoint_id(s: &str) -> Result<EndpointId> {
    s.trim()
        .parse::<EndpointId>()
        .with_context(|| format!("invalid EndpointId: {s}"))
}

pub fn load_secret_key(path: &Path) -> Result<SecretKey> {
    let meta = fs::metadata(path)
        .with_context(|| format!("failed to stat secret key {}", path.display()))?;
    if !meta.is_file() {
        bail!("secret key path {} is not a regular file", path.display());
    }
    let mode = meta.permissions().mode() & 0o777;
    let credentials_dir = std::env::var_os("CREDENTIALS_DIRECTORY").map(PathBuf::from);
    let forbidden = forbidden_key_mode_bits(path, credentials_dir.as_deref());
    if mode & forbidden != 0 {
        bail!(
            "secret key {} has overly permissive mode {:04o} (must have no {} permissions, e.g. 0600 or 0400)",
            path.display(),
            mode,
            if forbidden == 0o077 {
                "group/other"
            } else {
                "other"
            }
        );
    }
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read secret key {}", path.display()))?;
    parse_secret_key(&raw)
}

// systemd's LoadCredential hands DynamicUser services a 0440 file inside a
// directory only that service can open, so group read is safe there.
fn forbidden_key_mode_bits(path: &Path, credentials_dir: Option<&Path>) -> u32 {
    match credentials_dir {
        Some(dir) if path.starts_with(dir) => 0o007,
        _ => 0o077,
    }
}

pub fn parse_secret_key(raw: &str) -> Result<SecretKey> {
    let trimmed = raw.trim();
    let bytes = hex::decode(trimmed).context("secret key must be 64 hex characters (32 bytes)")?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("secret key must be exactly 32 bytes (64 hex chars)"))?;
    Ok(SecretKey::from_bytes(&arr))
}

pub fn write_secret_key(path: &Path, key: &SecretKey, force: bool) -> Result<()> {
    if path.exists() && !force {
        bail!(
            "refusing to overwrite existing key file {} (pass --force to overwrite)",
            path.display()
        );
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory {}", parent.display()))?;
    }
    let encoded = format!("{}\n", hex::encode(key.to_bytes()));
    let tmp_path = path.with_extension("tmp.iroh-key");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp_path)
        .with_context(|| format!("failed to create temporary key file {}", tmp_path.display()))?;
    use std::io::Write;
    file.write_all(encoded.as_bytes())?;
    file.sync_all()?;
    drop(file);
    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
    fs::rename(&tmp_path, path)
        .with_context(|| format!("failed to move key into place at {}", path.display()))?;
    Ok(())
}

pub fn default_status_socket_path() -> PathBuf {
    if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR")
        && !runtime_dir.is_empty()
    {
        return PathBuf::from(runtime_dir)
            .join("iroh-proxy")
            .join("status.sock");
    }
    let uid = unsafe { libc::getuid() };
    PathBuf::from(format!("/tmp/iroh-proxy-{uid}")).join("status.sock")
}

#[cfg(test)]
mod tests {
    use super::{ClientConfig, forbidden_key_mode_bits};
    use std::path::Path;

    #[test]
    fn same_uid_only_is_opt_in() {
        let base = "key_file = \"/k\"\nserver_id = \"s\"\n";
        let cfg: ClientConfig = toml::from_str(base).unwrap();
        assert!(!cfg.same_uid_only);
        let cfg: ClientConfig = toml::from_str(&format!("{base}same_uid_only = true\n")).unwrap();
        assert!(cfg.same_uid_only);
    }

    #[test]
    fn credentials_directory_allows_group_read_only_inside_it() {
        let dir = Path::new("/run/credentials/iroh-proxy.service");
        assert_eq!(
            forbidden_key_mode_bits(&dir.join("iroh-key"), Some(dir)),
            0o007
        );
        assert_eq!(
            forbidden_key_mode_bits(Path::new("/etc/iroh-key"), Some(dir)),
            0o077
        );
        assert_eq!(forbidden_key_mode_bits(&dir.join("iroh-key"), None), 0o077);
    }
}
