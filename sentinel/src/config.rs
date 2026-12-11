use std::collections::HashMap;
use std::net::SocketAddr;

use anyhow::Context as _;
use sentinel_common::{MAX_MONITORED_PATHS, MAX_PATH_LEN};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Config {
    #[serde(default = "default_rules_dir")]
    pub rules_dir: String,
    #[serde(default = "default_sigma_dir")]
    pub sigma_dir: Option<String>,
    #[serde(default = "default_monitored_paths")]
    pub monitored_paths: Vec<String>,
    #[serde(default = "default_sinks")]
    pub sinks: Vec<SinkConfig>,
    #[serde(default)]
    pub triage: TriageConfig,
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_true")]
    pub emit_events: bool,
    #[serde(default)]
    pub suppression: SuppressionConfig,
    #[serde(default)]
    pub metrics: MetricsConfig,
    #[serde(default)]
    pub k8s: K8sConfig,
}

fn default_rules_dir() -> String {
    "rules".into()
}

fn default_sigma_dir() -> Option<String> {
    Some("sigma".into())
}

fn default_true() -> bool {
    true
}

fn default_sinks() -> Vec<SinkConfig> {
    vec![SinkConfig::Stdout]
}

fn default_monitored_paths() -> Vec<String> {
    vec![
        "/etc/passwd".into(),
        "/etc/shadow".into(),
        "/etc/sudoers".into(),
    ]
}

fn default_host() -> String {
    hostname()
}

fn hostname() -> String {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        let ret = unsafe { libc::gethostname(buf.as_mut_ptr().cast::<libc::c_char>(), buf.len()) };
        if ret == 0 {
            let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            if let Ok(s) = std::str::from_utf8(&buf[..end]) {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return trimmed.to_owned();
                }
            }
        }
    }
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "localhost".into())
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SinkConfig {
    Stdout,
    Ndjson { path: String },
    Grpc { endpoint: String },
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TriageConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_api_key_env")]
    pub api_key_env: String,
    #[serde(default = "default_api_url")]
    pub api_url: String,
    #[serde(default = "default_model")]
    pub model: String,
    #[serde(default = "default_max_tokens")]
    pub max_tokens: u32,
}

fn default_api_key_env() -> String {
    "ANTHROPIC_API_KEY".into()
}

fn default_api_url() -> String {
    "https://api.anthropic.com/v1/messages".into()
}

fn default_model() -> String {
    "claude-sonnet-4-20250514".into()
}

fn default_max_tokens() -> u32 {
    1024
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RateLimitConfig {
    #[serde(default = "default_max_alerts")]
    pub max_alerts: u32,
    #[serde(default = "default_window_secs")]
    pub window_secs: u64,
}

fn default_max_alerts() -> u32 {
    10
}

fn default_window_secs() -> u64 {
    60
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            max_alerts: default_max_alerts(),
            window_secs: default_window_secs(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct SuppressionConfig {
    #[serde(default)]
    pub default: RateLimitConfig,
    #[serde(default)]
    pub rules: HashMap<String, RateLimitConfig>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct MetricsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_metrics_listen")]
    pub listen: String,
}

fn default_metrics_listen() -> String {
    "127.0.0.1:9090".into()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct K8sConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_cri_socket")]
    pub cri_socket: String,
    #[serde(default = "default_cache_ttl")]
    pub cache_ttl_secs: u64,
}

fn default_cri_socket() -> String {
    "/run/containerd/containerd.sock".into()
}

fn default_cache_ttl() -> u64 {
    30
}

impl Default for K8sConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            cri_socket: default_cri_socket(),
            cache_ttl_secs: default_cache_ttl(),
        }
    }
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: default_metrics_listen(),
        }
    }
}

impl Default for TriageConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            api_key_env: default_api_key_env(),
            api_url: default_api_url(),
            model: default_model(),
            max_tokens: default_max_tokens(),
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            rules_dir: default_rules_dir(),
            sigma_dir: default_sigma_dir(),
            monitored_paths: default_monitored_paths(),
            sinks: default_sinks(),
            triage: TriageConfig::default(),
            host: default_host(),
            emit_events: true,
            suppression: SuppressionConfig::default(),
            metrics: MetricsConfig::default(),
            k8s: K8sConfig::default(),
        }
    }
}

impl Config {
    pub fn load(path: &std::path::Path) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("read config {}", path.display()))?;
        let mut cfg: Self = serde_yaml::from_str(&raw).context("parse config yaml")?;
        cfg.normalize();
        Ok(cfg)
    }

    pub fn normalize(&mut self) {
        self.host = self.host.trim().to_string();
        if self.host.is_empty() {
            self.host = default_host();
        }
    }

    /// Pure validation of configuration values (performs no filesystem mutations).
    pub fn validate(&self) -> anyhow::Result<()> {
        let rules = std::path::Path::new(&self.rules_dir);
        if !rules.is_dir() {
            anyhow::bail!("rules_dir does not exist: {}", rules.display());
        }
        if let Some(ref sigma_dir) = self.sigma_dir {
            if !sigma_dir.is_empty() && !std::path::Path::new(sigma_dir).is_dir() {
                log::warn!("sigma_dir does not exist: {sigma_dir} (skipping Sigma import)");
            }
        }
        if self.monitored_paths.len() > MAX_MONITORED_PATHS {
            log::warn!(
                "monitored_paths has {} entries (kernel BPF map limit is {}; excess unique paths will be ignored)",
                self.monitored_paths.len(),
                MAX_MONITORED_PATHS
            );
        }
        for path in &self.monitored_paths {
            if path.as_bytes().contains(&0) {
                anyhow::bail!("monitored_paths entry contains embedded NUL byte");
            }
            if path.len() >= MAX_PATH_LEN {
                anyhow::bail!(
                    "monitored_paths entry exceeds {} bytes: {path}",
                    MAX_PATH_LEN - 1
                );
            }
        }
        if self.metrics.enabled {
            self.metrics.listen.parse::<SocketAddr>().with_context(|| {
                format!("invalid metrics.listen address: {}", self.metrics.listen)
            })?;
        }
        if self.triage.enabled {
            if self.triage.max_tokens == 0 {
                anyhow::bail!("triage.max_tokens must be greater than 0");
            }
            if !self.triage.api_url.starts_with("http://")
                && !self.triage.api_url.starts_with("https://")
            {
                anyhow::bail!(
                    "triage.api_url must use http:// or https://: {}",
                    self.triage.api_url
                );
            }
            let uri: tonic::transport::Uri =
                self.triage.api_url.parse().with_context(|| {
                    format!("invalid triage.api_url URI: {}", self.triage.api_url)
                })?;
            if uri.authority().is_none() {
                anyhow::bail!(
                    "triage.api_url must include a host: {}",
                    self.triage.api_url
                );
            }
        }
        if self.k8s.enabled && self.k8s.cri_socket.trim().is_empty() {
            anyhow::bail!("k8s.cri_socket must not be empty when k8s.enabled is true");
        }
        for sink in &self.sinks {
            match sink {
                SinkConfig::Stdout => {}
                SinkConfig::Ndjson { path } => {
                    if path.trim().is_empty() {
                        anyhow::bail!("ndjson sink path must not be empty");
                    }
                }
                SinkConfig::Grpc { endpoint } => {
                    if endpoint.trim().is_empty() {
                        anyhow::bail!("grpc sink endpoint must not be empty");
                    }
                    if !endpoint.starts_with("http://") && !endpoint.starts_with("https://") {
                        anyhow::bail!(
                            "grpc sink endpoint must start with http:// or https://: {endpoint}"
                        );
                    }
                    let uri = endpoint
                        .parse::<tonic::transport::Uri>()
                        .with_context(|| format!("invalid grpc sink endpoint URI: {endpoint}"))?;
                    if uri.authority().is_none() {
                        anyhow::bail!("grpc sink endpoint must include a host: {endpoint}");
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_empty_monitored_paths_and_sinks_are_preserved() {
        let yaml = "rules_dir: rules\nmonitored_paths: []\nsinks: []\nemit_events: false\n";
        let mut cfg: Config = serde_yaml::from_str(yaml).unwrap();
        cfg.normalize();
        assert!(cfg.monitored_paths.is_empty());
        assert!(cfg.sinks.is_empty());
        assert!(!cfg.emit_events);
    }

    #[test]
    fn omitted_fields_use_sensible_defaults() {
        let yaml = "rules_dir: rules\n";
        let mut cfg: Config = serde_yaml::from_str(yaml).unwrap();
        cfg.normalize();
        assert!(!cfg.monitored_paths.is_empty());
        assert_eq!(cfg.sinks.len(), 1);
        assert!(cfg.emit_events);
        assert_eq!(cfg.metrics.listen, "127.0.0.1:9090");
    }

    #[test]
    fn validate_rejects_bad_configs() {
        let mut cfg = Config {
            rules_dir: "/nonexistent/rules".into(),
            ..Config::default()
        };
        assert!(cfg.validate().is_err());

        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        cfg.rules_dir = root.join("rules").to_string_lossy().into_owned();
        cfg.sigma_dir = None;
        cfg.metrics.enabled = true;
        cfg.metrics.listen = "not-an-addr".into();
        assert!(cfg.validate().is_err());

        cfg.metrics.enabled = false;
        cfg.sinks = vec![SinkConfig::Grpc {
            endpoint: "ftp://bad".into(),
        }];
        assert!(cfg.validate().is_err());

        cfg.sinks = vec![SinkConfig::Ndjson {
            path: String::new(),
        }];
        assert!(cfg.validate().is_err());

        cfg.sinks = vec![SinkConfig::Stdout];
        cfg.monitored_paths = vec!["a".repeat(MAX_PATH_LEN)];
        assert!(cfg.validate().is_err());

        cfg.monitored_paths = vec!["/etc/\0shadow".into()];
        assert!(cfg.validate().is_err());

        cfg.monitored_paths = vec!["/etc/shadow".into()];
        cfg.triage.enabled = true;
        cfg.triage.api_url = "https://".into();
        assert!(cfg.validate().is_err());

        cfg.triage.enabled = false;
        cfg.sinks = vec![SinkConfig::Grpc {
            endpoint: "http://".into(),
        }];
        assert!(cfg.validate().is_err());

        cfg.sinks = vec![SinkConfig::Stdout];
        assert!(cfg.validate().is_ok());
    }
}
