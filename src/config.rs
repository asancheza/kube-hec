use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, ValueEnum};
use reqwest::Url;
use std::{collections::BTreeMap, env, fs, path::PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum InputErrorPolicy {
    IsolateFile,
    Fail,
}

#[derive(Debug, Clone, Parser)]
#[command(version, about, args_override_self = true)]
pub struct Config {
    #[arg(
        long,
        env = "LOG_INPUT_PATTERN",
        default_value = "/logging-volume/*.log"
    )]
    pub input_pattern: String,
    #[arg(long, env = "LOG_STATE_DIR", default_value = "/var/lib/kube-hec")]
    pub state_dir: PathBuf,
    #[arg(long, env = "SPLUNK_HEC_URL")]
    pub hec_url: String,
    #[arg(long, env = "SPLUNK_TOKEN_FILE")]
    pub token_file: Option<PathBuf>,
    #[arg(long, env = "SPLUNK_CA_FILE")]
    pub ca_file: Option<PathBuf>,
    #[arg(long, env = "SPLUNK_INDEX")]
    pub index: String,
    #[arg(long, env = "SPLUNK_SOURCETYPE", default_value = "pod")]
    pub sourcetype: String,
    #[arg(long, env = "LOGGING_SPLUNK_REGEX", default_value = ".*")]
    pub include_regex: String,
    #[arg(long, default_value_t = 4096)]
    pub batch_events: usize,
    #[arg(long, default_value_t = 4_194_304)]
    pub batch_bytes: usize,
    #[arg(long, default_value_t = 6, value_parser = clap::value_parser!(u32).range(0..=9))]
    pub gzip_level: u32,
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u16).range(1..=16))]
    pub workers: u16,
    #[arg(long)]
    pub allow_unordered_delivery: bool,
    #[arg(long)]
    pub indexer_acks: bool,
    #[arg(long, default_value_t = 60)]
    pub ack_timeout_seconds: u64,
    #[arg(long, default_value_t = 250)]
    pub ack_poll_ms: u64,
    #[arg(long, value_enum, default_value_t = InputErrorPolicy::IsolateFile)]
    pub invalid_input: InputErrorPolicy,
    #[arg(long, default_value_t = 268_435_456)]
    pub max_spool_bytes: u64,
    #[arg(long, default_value_t = 1_048_576)]
    pub max_line_bytes: usize,
    #[arg(long, default_value_t = 4_194_304)]
    pub max_event_bytes: usize,
    #[arg(long, default_value_t = 128)]
    pub max_files: usize,
    #[arg(long, default_value_t = 200)]
    pub poll_ms: u64,
    #[arg(long, default_value_t = 500)]
    pub flush_ms: u64,
    #[arg(long, default_value_t = 10)]
    pub http_timeout_seconds: u64,
    #[arg(long, default_value_t = 30)]
    pub retry_max_seconds: u64,
    #[arg(long, default_value_t = 30)]
    pub rotation_wait_seconds: u64,
    #[arg(long, default_value_t = 20)]
    pub shutdown_seconds: u64,
    #[arg(long, default_value = "0.0.0.0:2020")]
    pub metrics_address: String,
    #[arg(long)]
    pub once: bool,
    #[arg(long)]
    pub allow_insecure_http: bool,
    #[arg(long)]
    pub no_gzip: bool,
}

impl Config {
    pub fn validate(&self) -> Result<Url> {
        let url = Url::parse(&self.hec_url).context("invalid HEC URL")?;
        ensure!(
            url.scheme() == "https" || (url.scheme() == "http" && self.allow_insecure_http),
            "HEC requires HTTPS; HTTP is allowed only with --allow-insecure-http"
        );
        ensure!(url.host_str().is_some(), "HEC URL requires a host");
        ensure!(
            url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none(),
            "HEC URL must not contain credentials, a query, or a fragment"
        );
        ensure!(
            url.path().trim_end_matches('/') == "/services/collector/event",
            "HEC URL must point to /services/collector/event"
        );
        ensure!(
            !self.index.trim().is_empty() && !self.sourcetype.trim().is_empty(),
            "index and sourcetype must not be empty"
        );
        for (name, value) in [
            ("batch-events", self.batch_events as u64),
            ("batch-bytes", self.batch_bytes as u64),
            ("max-line-bytes", self.max_line_bytes as u64),
            ("max-event-bytes", self.max_event_bytes as u64),
            ("max-files", self.max_files as u64),
            ("poll-ms", self.poll_ms),
            ("flush-ms", self.flush_ms),
            ("http-timeout-seconds", self.http_timeout_seconds),
            ("retry-max-seconds", self.retry_max_seconds),
            ("shutdown-seconds", self.shutdown_seconds),
            ("ack-timeout-seconds", self.ack_timeout_seconds),
            ("ack-poll-ms", self.ack_poll_ms),
        ] {
            ensure!(value > 0, "{name} must be greater than zero");
        }
        ensure!(
            self.workers == 1 || self.allow_unordered_delivery,
            "multiple workers require --allow-unordered-delivery; default delivery remains ordered"
        );
        ensure!(
            self.max_event_bytes as u64 <= self.max_spool_bytes,
            "max-spool-bytes must hold at least one maximum-size event"
        );
        ensure!(
            self.max_spool_bytes <= i64::MAX as u64,
            "max-spool-bytes exceeds SQLite range"
        );
        ensure!(
            self.batch_events as u64 <= i64::MAX as u64
                && self.batch_bytes as u64 <= self.max_spool_bytes,
            "batch limits exceed the SQLite range or spool capacity"
        );
        glob::Pattern::new(&self.input_pattern).context("invalid input glob")?;
        regex::Regex::new(&self.include_regex).context("invalid include regex")?;
        Ok(url)
    }

    pub fn token(&self) -> Result<String> {
        let token = if let Some(path) = &self.token_file {
            fs::read_to_string(path).context("cannot read HEC token file")?
        } else {
            env::var("SPLUNK_TOKEN").context("set SPLUNK_TOKEN or --token-file")?
        };
        let token = token.trim().to_owned();
        if token.is_empty() || token.chars().any(char::is_whitespace) {
            bail!("HEC token must be nonempty and contain no whitespace");
        }
        Ok(token)
    }
}

#[derive(Debug, Clone)]
pub struct Metadata {
    pub index: String,
    pub sourcetype: String,
    pub host: String,
    pub source: String,
    pub fields: BTreeMap<String, String>,
}

impl Metadata {
    pub fn from_env(config: &Config) -> Self {
        let mut fields = BTreeMap::new();
        for (key, variable) in [
            ("cloud_type", "CLOUD_TYPE"),
            ("container_id", "CONTAINER_ID"),
            ("deployment_version", "DEPLOYMENT_VERSION"),
            ("ethos_cluster", "ETHOS_CLUSTER"),
            ("pod_name", "POD_NAME"),
            ("pod_uid", "POD_UID_FLUENT_BIT"),
            ("pod_ip", "POD_IP"),
            ("namespace", "POD_NAMESPACE"),
            ("node_ip", "NODE_IP"),
            ("node_name", "NODE_NAME"),
            ("region", "REGION"),
            ("service_git_sha", "SERVICE_GIT_SHA"),
        ] {
            if let Ok(value) = env::var(variable)
                && !value.is_empty()
            {
                fields.insert(key.to_owned(), value);
            }
        }
        Self {
            index: config.index.clone(),
            sourcetype: config.sourcetype.clone(),
            host: env::var("NODE_IP").unwrap_or_default(),
            source: env::var("POD_NAME").unwrap_or_default(),
            fields,
        }
    }
}
