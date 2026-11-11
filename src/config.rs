//! Config file (TOML, written by the console). Read once at start.

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::path::PathBuf;

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub network: String,
    pub data_dir: PathBuf,
    pub status_file: PathBuf,
    pub node: NodeConfig,
    #[serde(default)]
    pub electrum: ElectrumConfig,
    #[serde(default)]
    pub index: IndexConfig,
}

/// `[index]`: tuning of the address database.
#[derive(Debug, Clone, Deserialize)]
pub struct IndexConfig {
    /// Page cache of the database in MiB (default 128, range 8 to 4096).
    #[serde(default = "default_cache_mb")]
    pub cache_mb: u64,
    /// Raw blocks kept in memory to answer wallet questions, in MiB (default 64, range 4 to 4096).
    #[serde(default = "default_block_cache_mb")]
    pub block_cache_mb: u64,
}

fn default_cache_mb() -> u64 {
    128
}

fn default_block_cache_mb() -> u64 {
    64
}

impl Default for IndexConfig {
    fn default() -> Self {
        Self { cache_mb: default_cache_mb(), block_cache_mb: default_block_cache_mb() }
    }
}

#[derive(Clone, Deserialize)]
pub struct NodeConfig {
    pub rpc_url: String,
    pub rpc_cookie_file: Option<PathBuf>,
    pub rpc_user: Option<String>,
    pub rpc_password: Option<String>,
    /// Optional: RPC token units per second the gateway may spend on average (default 5).
    pub rpc_rate: Option<f64>,
}

impl std::fmt::Debug for NodeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeConfig")
            .field("rpc_url", &self.rpc_url)
            .field("rpc_cookie_file", &self.rpc_cookie_file)
            .field("rpc_user", &self.rpc_user.as_ref().map(|_| "<set>"))
            .field("rpc_password", &self.rpc_password.as_ref().map(|_| "<set>"))
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Device,
    Lan,
    Anywhere,
}

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::Device => "device",
            Scope::Lan => "lan",
            Scope::Anywhere => "anywhere",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ElectrumConfig {
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default = "default_scope")]
    pub scope: Scope,
    #[serde(default = "default_max_clients")]
    pub max_clients: usize,
    /// Serve wallets even while the node itself is still in initial block download (the index
    /// is then only as complete as the node). Off by default; meant for testing.
    #[serde(default)]
    pub serve_during_node_sync: bool,
}

fn default_listen() -> String {
    "127.0.0.1:50001".into()
}
fn default_scope() -> Scope {
    Scope::Lan
}
fn default_max_clients() -> usize {
    32
}

impl Default for ElectrumConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            scope: default_scope(),
            max_clients: default_max_clients(),
            serve_during_node_sync: false,
        }
    }
}

/// How the node RPC is reached, split out of `rpc_url`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcEndpoint {
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl Config {
    pub fn parse(text: &str) -> Result<Config> {
        let config: Config = toml::from_str(text).context("config file")?;
        config.validate()?;
        Ok(config)
    }

    pub fn load(path: &std::path::Path) -> Result<Config> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        Self::parse(&text)
    }

    fn validate(&self) -> Result<()> {
        if self.network.trim().is_empty() {
            bail!("network is empty");
        }
        self.node.endpoint()?;
        let has_pair = self.node.rpc_user.is_some() && self.node.rpc_password.is_some();
        if self.node.rpc_cookie_file.is_none() && !has_pair {
            bail!("node needs rpc_cookie_file or rpc_user and rpc_password");
        }
        if let Some(rate) = self.node.rpc_rate {
            if !(0.1..=5000.0).contains(&rate) {
                bail!("rpc_rate must be between 0.1 and 5000");
            }
        }
        if !(8..=4096).contains(&self.index.cache_mb) {
            bail!("[index] cache_mb must be between 8 and 4096");
        }
        if !(4..=4096).contains(&self.index.block_cache_mb) {
            bail!("[index] block_cache_mb must be between 4 and 4096");
        }
        Ok(())
    }
}

impl NodeConfig {
    /// Split `http://host:port[/path]`. Only plain HTTP is supported (loopback or LAN node).
    pub fn endpoint(&self) -> Result<RpcEndpoint> {
        let rest = self
            .rpc_url
            .strip_prefix("http://")
            .context("rpc_url must start with http://")?;
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], rest[i..].to_string()),
            None => (rest, "/".to_string()),
        };
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => (host, port.parse::<u16>().context("rpc_url port")?),
            None => (authority, 80),
        };
        if authority.contains('@') {
            // Never echo the URL: it would carry the secret.
            bail!("rpc_url must not contain user:password@; use rpc_user and rpc_password or rpc_cookie_file");
        }
        if host.is_empty() {
            bail!("rpc_url has no host");
        }
        Ok(RpcEndpoint {
            host: host.to_string(),
            port,
            path,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FULL: &str = r#"
network = "testnet4"
data_dir = "/d"
status_file = "/d/status.json"
[node]
rpc_url = "http://127.0.0.1:48332"
rpc_cookie_file = "/n/.cookie"
[electrum]
listen = "0.0.0.0:50001"
scope = "lan"
max_clients = 8
"#;

    #[test]
    fn parses_the_contract_file() {
        let c = Config::parse(FULL).unwrap();
        assert_eq!(c.network, "testnet4");
        assert_eq!(c.electrum.scope, Scope::Lan);
        assert_eq!(c.electrum.max_clients, 8);
        let e = c.node.endpoint().unwrap();
        assert_eq!((e.host.as_str(), e.port, e.path.as_str()), ("127.0.0.1", 48332, "/"));
    }

    #[test]
    fn electrum_defaults_and_user_password() {
        let c = Config::parse(
            "network=\"x\"\ndata_dir=\"/d\"\nstatus_file=\"/s\"\n[node]\nrpc_url=\"http://h:1/rpc\"\nrpc_user=\"u\"\nrpc_password=\"p\"\n",
        )
        .unwrap();
        assert_eq!(c.electrum.max_clients, 32);
        assert_eq!(c.node.endpoint().unwrap().path, "/rpc");
        assert!(!format!("{:?}", c.node).contains("\"p\""));
    }

    #[test]
    fn rejects_bad_input() {
        assert!(Config::parse("network=\"x\"").is_err());
        let no_auth = "network=\"x\"\ndata_dir=\"/d\"\nstatus_file=\"/s\"\n[node]\nrpc_url=\"http://h:1\"\n";
        assert!(Config::parse(no_auth).is_err());
        let https = FULL.replace("http://", "https://");
        assert!(Config::parse(&https).is_err());
        let scope = FULL.replace("\"lan\"", "\"moon\"");
        assert!(Config::parse(&scope).is_err());
    }

    #[test]
    fn rpc_rate_is_capped_at_5000() {
        let with = |rate: &str| FULL.replace("rpc_cookie_file = \"/n/.cookie\"", &format!("rpc_cookie_file = \"/n/.cookie\"\nrpc_rate = {rate}"));
        assert!(Config::parse(&with("5000")).is_ok());
        assert!(Config::parse(&with("5000.5")).is_err());
        assert!(Config::parse(&with("0.01")).is_err());
        assert_eq!(Config::parse(FULL).unwrap().node.rpc_rate, None);
    }

    #[test]
    fn rpc_url_with_userinfo_is_refused_without_echoing_it() {
        let with_secret = FULL.replace("http://127.0.0.1", "http://alice:hunter2@127.0.0.1");
        let error = format!("{:#}", Config::parse(&with_secret).unwrap_err());
        assert!(error.contains("user:password@"), "{error}");
        assert!(!error.contains("hunter2") && !error.contains("alice"), "{error}");
    }

    #[test]
    fn new_keys_have_defaults_and_ranges() {
        let c = Config::parse(FULL).unwrap();
        assert_eq!((c.index.cache_mb, c.electrum.serve_during_node_sync), (128, false));
        let more = format!("{FULL}serve_during_node_sync = true\n[index]\ncache_mb = 64\n");
        let c = Config::parse(&more).unwrap();
        assert_eq!((c.index.cache_mb, c.electrum.serve_during_node_sync), (64, true));
        assert!(Config::parse(&format!("{FULL}[index]\ncache_mb = 1\n")).is_err());
        assert_eq!(c.index.block_cache_mb, 64);
        let c = Config::parse(&format!("{FULL}[index]\nblock_cache_mb = 16\n")).unwrap();
        assert_eq!((c.index.cache_mb, c.index.block_cache_mb), (128, 16));
        assert!(Config::parse(&format!("{FULL}[index]\nblock_cache_mb = 2\n")).is_err());
    }
}
