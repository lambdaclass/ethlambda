use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::Context;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
    pub static_dir: PathBuf,
    pub node: NodeConfig,
    pub compare: Option<CompareConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    pub name: String,
    pub api_url: String,
    pub metrics_url: String,
    /// How often `/metrics` is read. Every chart gets as fine as this.
    #[serde(default = "default_metrics_interval_ms")]
    pub metrics_interval_ms: u64,
}

fn default_metrics_interval_ms() -> u64 {
    200
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompareConfig {
    pub prometheus_url: String,
    /// Values of the `client` label; the first is [`Config::node`].
    pub clients: [String; 2],
    /// The other client's Beacon API, for the live attestations chart. Without
    /// it only the node's own line is drawn.
    pub api_url: Option<String>,
    /// Address `silver_telemetry` sends its datagrams to, for Silver's side of
    /// the Data flow pane. Without it only the node's own is drawn.
    pub telemetry_listen: Option<SocketAddr>,
    /// How alike the two hosts are, in words: shown above the comparison.
    pub setup: String,
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
    }
}
