use config::{Config, File};
use miette::{IntoDiagnostic, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;
use tracing::Level;

#[derive(Debug, Deserialize, Serialize, Clone, Default)]
pub enum FilterType {
    #[serde(rename = "from_domain_filter")]
    #[default]
    FromDomain,
    #[serde(rename = "to_domain_filter")]
    ToDomain,
}

#[derive(Debug, Deserialize, Serialize, Clone, Default)]
#[serde(rename_all = "kebab-case")]
pub enum FilterAction {
    #[default]
    Allow,
    Deny,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct Cfg {
    #[serde(default)]
    pub log: CfgLog,
    pub server: CfgServer,
    pub storage: CfgStorage,
    pub filters: Option<Vec<CfgFilter>>,
    pub queue: Option<CfgQueue>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct CfgServer {
    pub listeners: Vec<CfgListener>,
    pub workers: Option<usize>,
    pub max_retries: Option<u32>,
    pub auth: Option<Vec<CfgAuth>>,
    pub dkim: Option<CfgDkim>,
    pub disable_outbound: Option<bool>,
    pub outbound_local: Option<bool>,
    pub helo_hostname: Option<String>,
    /// Hostname announced by the inbound listener in the 220 greeting and
    /// EHLO reply. Defaults to the OS hostname.
    pub hostname: Option<String>,
    pub smtp: Option<CfgSmtp>,
    /// Deprecated: use server.smtp.cache_size instead.
    pub pool_size: Option<u64>,
    pub rate_limits: Option<CfgRateLimits>,
    pub metrics: Option<CfgMetrics>,
    pub health: Option<CfgHealth>,
    pub admin: Option<CfgAdmin>,
    pub queue_buffer: Option<usize>,
    pub max_connections: Option<usize>,
    pub max_message_size: Option<usize>,
    #[serde(default, with = "humantime_serde::option")]
    pub cmd_timeout: Option<Duration>,
    #[serde(default, with = "humantime_serde::option")]
    pub data_timeout: Option<Duration>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct CfgFilter {
    #[serde(rename = "type", default)]
    pub typ: FilterType,
    pub domain: Vec<String>,
    #[serde(default)]
    pub action: FilterAction,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct CfgStorage {
    /// "log" (durable log queue, the default) or "fs" (legacy one file per
    /// message).
    #[serde(default = "default_storage_type")]
    pub storage_type: String,
    pub base_path: String,
    /// When true and `storage_type = "log"`, automatically migrate any
    /// remaining legacy `queued/` and `deferred/` mail into the log-queue
    /// spool during startup before serving traffic.
    #[serde(default, deserialize_with = "deserialize_strict_bool")]
    pub auto_migrate: bool,
    #[serde(default)]
    pub cleanup: Option<CfgCleanup>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DkimKeyType {
    #[default]
    Rsa,
    Ed25519,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct CfgLog {
    pub level: String,
    pub format: String,
}

impl Default for CfgLog {
    fn default() -> Self {
        CfgLog {
            level: Level::INFO.to_string(),
            format: "fmt".to_string(),
        }
    }
}

/// A table preserves global signing; an array opts into strict From-domain routing.
#[derive(Debug, Serialize, Clone)]
#[serde(untagged)]
pub enum CfgDkim {
    Legacy(CfgDKIM),
    Domains(Vec<CfgDKIM>),
}

// Dispatch by shape so errors inside an entry retain their field diagnostics.
impl<'de> Deserialize<'de> for CfgDkim {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = CfgDkim;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a DKIM table or an array of DKIM tables")
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                map: M,
            ) -> Result<Self::Value, M::Error> {
                CfgDKIM::deserialize(serde::de::value::MapAccessDeserializer::new(map))
                    .map(CfgDkim::Legacy)
            }
            fn visit_seq<S: serde::de::SeqAccess<'de>>(
                self,
                seq: S,
            ) -> Result<Self::Value, S::Error> {
                Vec::<CfgDKIM>::deserialize(serde::de::value::SeqAccessDeserializer::new(seq))
                    .map(CfgDkim::Domains)
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

impl From<CfgDKIM> for CfgDkim {
    fn from(value: CfgDKIM) -> Self {
        Self::Legacy(value)
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct CfgDKIM {
    pub domain: String,
    pub selector: String,
    pub private_key: String,

    #[serde(default)]
    pub key_type: DkimKeyType,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct CfgAuth {
    pub username: String,
    #[serde(skip_serializing)]
    pub password: String,
}

#[derive(Debug, Deserialize, Serialize, Clone, Default)]
pub struct CfgSmtp {
    /// Number of MX/TLS-mode transports to keep in the process-wide cache.
    pub cache_size: Option<u64>,
    /// Minimum idle connections in each process-wide MX/TLS-mode pool.
    pub min_idle: Option<u32>,
    /// Maximum connections in each process-wide MX/TLS-mode pool.
    pub max_size: Option<u32>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct CfgListener {
    pub addr: String,
    pub tls: Option<CfgTls>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct CfgTls {
    pub cert_path: String,
    pub key_path: String,
    /// How TLS is negotiated on this listener: "implicit" wraps the
    /// connection in TLS immediately (e.g. port 465), "starttls" accepts
    /// plaintext and upgrades when the client issues STARTTLS (e.g. port 587).
    #[serde(default)]
    pub mode: TlsMode,
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TlsMode {
    #[default]
    Implicit,
    Starttls,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct CfgMetrics {
    pub bind: String,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct CfgHealth {
    pub bind: String,
}

/// Optional read-only admin console and JSON API.
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct CfgAdmin {
    pub bind: String,
    /// HTTP basic auth. Required unless `bind` is a loopback address.
    pub auth: Option<CfgAuth>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct CfgRateLimits {
    #[serde(default)]
    pub enabled: bool,
    pub default_limit: Option<u32>,
    pub domain_limits: Option<HashMap<String, u32>>,
}

/// Configuration for on-disk spool cleanup.
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct CfgCleanup {
    #[serde(default, with = "humantime_serde::option")]
    pub deferred_retention: Option<Duration>,
    #[serde(default, with = "humantime_serde::option")]
    pub bounced_retention: Option<Duration>,
    #[serde(default = "default_cleanup_interval", with = "humantime_serde")]
    pub interval: Duration,
}

/// Configuration for the durable append-log mail queue (see
/// docs/plans/2026-07-20-durable-log-queue.md).
#[derive(Debug, Deserialize, Serialize, Clone, Default)]
pub struct CfgQueue {
    /// Number of shards / concurrent append writers (default: 1).
    pub append_writers: Option<u16>,
    /// Bytes of pending (not-yet-durable) append data allowed before backpressure (default: 128 MiB).
    pub pending_append_bytes: Option<u64>,
    /// Target size of each active segment file, per shard (default: 64 MiB).
    pub segment_target_bytes: Option<u64>,
    /// Fraction of dead bytes in a sealed segment that makes it eligible for compaction (default: 0.50).
    pub compaction_dead_ratio: Option<f64>,
    /// Minimum age of a sealed segment before it is eligible for compaction (default: 60s).
    #[serde(default, with = "humantime_serde::option")]
    pub compaction_min_age: Option<Duration>,
    /// Minimum free disk space required to accept new mail (default: 1 GiB).
    pub disk_reserve_bytes: Option<u64>,
    /// Bytes of appended data between durability checkpoints (default: 8 MiB).
    pub checkpoint_interval_bytes: Option<u64>,
}

impl CfgQueue {
    pub fn append_writers(&self) -> u16 {
        self.append_writers.unwrap_or(1)
    }

    pub fn pending_append_bytes(&self) -> u64 {
        self.pending_append_bytes.unwrap_or(128 * 1024 * 1024)
    }

    pub fn segment_target_bytes(&self) -> u64 {
        self.segment_target_bytes.unwrap_or(64 * 1024 * 1024)
    }

    pub fn compaction_dead_ratio(&self) -> f64 {
        self.compaction_dead_ratio.unwrap_or(0.50)
    }

    pub fn compaction_min_age(&self) -> Duration {
        self.compaction_min_age.unwrap_or(Duration::from_secs(60))
    }

    pub fn disk_reserve_bytes(&self) -> u64 {
        self.disk_reserve_bytes.unwrap_or(1024 * 1024 * 1024)
    }

    pub fn checkpoint_interval_bytes(&self) -> u64 {
        self.checkpoint_interval_bytes.unwrap_or(8 * 1024 * 1024)
    }

    /// Checked maximum encoded record length for `max_message_size`.
    pub fn max_record_len(&self, max_message_size: usize) -> miette::Result<u32> {
        crate::logqueue::spool::checked_max_record_len(max_message_size as u64)
            .map_err(miette::Report::new)
    }

    /// Validate the resolved configuration. `max_message_size` is the
    /// server's configured (or defaulted) maximum message size in bytes,
    /// since the segment target must be able to hold one worst-case record.
    pub fn validate(&self, max_message_size: usize) -> miette::Result<()> {
        if self.append_writers() < 1 {
            return Err(miette::miette!("queue.append_writers must be at least 1"));
        }

        let ratio = self.compaction_dead_ratio();
        if !(ratio > 0.0 && ratio < 1.0) {
            return Err(miette::miette!(
                "queue.compaction_dead_ratio must be between 0.0 and 1.0 (exclusive), got {ratio}"
            ));
        }

        crate::logqueue::spool::check_segment_sizing(
            self.segment_target_bytes(),
            max_message_size as u64,
        )
        .map_err(miette::Report::new)?;

        Ok(())
    }
}

impl Cfg {
    /// The resolved queue configuration, defaulted if the `[queue]` section
    /// is absent from the loaded configuration.
    pub fn queue(&self) -> CfgQueue {
        self.queue.clone().unwrap_or_default()
    }

    pub fn load(cfg_path: &str) -> Result<Self> {
        let path = Path::new(cfg_path);

        // For HUML files, deserialize directly without using the config crate
        if path.extension().and_then(|s| s.to_str()) == Some("huml") {
            let huml_content = std::fs::read_to_string(cfg_path).into_diagnostic()?;
            // Parse the document first so syntax errors report a location without echoing the configuration.
            let (_, document) = huml_rs::parse_huml(huml_content.trim())
                .map_err(|e| miette::miette!("Invalid HUML at {e}"))?;
            return Cfg::deserialize(huml_rs::serde::Deserializer::new(document.root))
                .map_err(|e| miette::miette!("Invalid HUML configuration: {e}"));
        }

        // For other formats (TOML, JSON), use the config crate
        let settings = Config::builder()
            .add_source(File::with_name(cfg_path))
            .build()
            .into_diagnostic()?;

        let cfg: Cfg = settings.try_deserialize().into_diagnostic()?;

        Ok(cfg)
    }
}

impl CfgRateLimits {
    pub fn to_rate_limit_config(&self) -> crate::worker::rate_limiter::RateLimitConfig {
        crate::worker::rate_limiter::RateLimitConfig {
            enabled: self.enabled,
            default_limit: self.default_limit,
            domain_limits: self.domain_limits.clone().unwrap_or_default(),
        }
    }
}

impl CfgCleanup {
    pub fn to_cleanup_config(&self) -> crate::storage::CleanupConfig {
        crate::storage::CleanupConfig {
            deferred_retention: self.deferred_retention,
            bounced_retention: self.bounced_retention,
            interval: self.interval,
        }
    }
}

impl CfgStorage {
    pub fn cleanup_config(&self) -> crate::storage::CleanupConfig {
        self.cleanup
            .as_ref()
            .map(|cfg| cfg.to_cleanup_config())
            .unwrap_or_default()
    }
}

/// Default cleanup interval used when the configuration omits an explicit value (1 hour).
fn default_cleanup_interval() -> Duration {
    Duration::from_secs(60 * 60)
}

/// The durable log queue is the default backend.
fn default_storage_type() -> String {
    "log".to_string()
}

/// Deserialize a boolean without accepting integer or string coercions (the
/// `config` crate's loosely-typed `deserialize_bool` otherwise coerces nonzero
/// integers like `-1` to `true`).
fn deserialize_strict_bool<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<bool, D::Error> {
    struct StrictBool;
    impl<'de> serde::de::Visitor<'de> for StrictBool {
        type Value = bool;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a boolean (true or false)")
        }
        fn visit_bool<E: serde::de::Error>(self, v: bool) -> std::result::Result<bool, E> {
            Ok(v)
        }
    }
    deserializer.deserialize_any(StrictBool)
}

#[cfg(test)]
mod tests {
    use super::*;
    use config::FileFormat;

    /// Smallest configuration that satisfies every required (non-`Option`)
    /// field on `Cfg`, so tests can focus on the `[queue]` section alone.
    const MINIMAL_CFG: &str = r#"
        [server]
        listeners = []

        [storage]
        storage_type = "fs"
        base_path = "/tmp/hedwig-test-spool"
    "#;

    fn parse(toml: &str) -> Cfg {
        let settings = Config::builder()
            .add_source(File::from_str(toml, FileFormat::Toml))
            .build()
            .expect("build config");
        settings.try_deserialize().expect("deserialize config")
    }

    #[test]
    fn unsupported_huml_version_reports_the_version_without_the_config_contents() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.huml");
        std::fs::write(&path, "%HUML v0.1.0\npassword: \"secret-fixture\"\n").unwrap();
        let error = Cfg::load(path.to_str().unwrap()).unwrap_err().to_string();
        assert!(error.contains("unsupported version"));
        assert!(!error.contains("secret-fixture"));
    }

    #[test]
    fn dkim_file_formats_preserve_field_errors() {
        for extension in ["toml", "huml"] {
            for array in [false, true] {
                let source = if extension == "toml" {
                    format!("{MINIMAL_CFG}\n{}\ndomain = \"example.com\"\nselector = \"default\"\nprivate_key = \"key.pem\"\nkey_type = \"ed25519\"\n",
                        if array { "[[server.dkim]]" } else { "[server.dkim]" })
                } else {
                    let entry = if array {
                        "    - ::\n      domain: \"example.com\"\n      selector: \"default\"\n      private_key: \"key.pem\"\n      key_type: \"ed25519\"\n"
                    } else {
                        "    domain: \"example.com\"\n    selector: \"default\"\n    private_key: \"key.pem\"\n    key_type: \"ed25519\"\n"
                    };
                    format!("server::\n  listeners::\n    - ::\n      addr: \"127.0.0.1:2525\"\n  dkim::\n{entry}storage::\n  base_path: \"/tmp/hedwig-test\"\n")
                };
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join(format!("config.{extension}"));
                std::fs::write(&path, &source).unwrap();
                let cfg = Cfg::load(path.to_str().unwrap()).unwrap();
                assert_eq!(matches!(cfg.server.dkim, Some(CfgDkim::Domains(_))), array);
                let missing = source
                    .lines()
                    .filter(|line| !line.contains("selector"))
                    .collect::<Vec<_>>()
                    .join("\n")
                    + "\n";
                for (invalid, expected) in [
                    (missing, "selector"),
                    (
                        source.replace("ed25519", "not-a-key-type"),
                        "not-a-key-type",
                    ),
                ] {
                    std::fs::write(&path, invalid).unwrap();
                    let error = format!("{:#}", Cfg::load(path.to_str().unwrap()).unwrap_err());
                    assert!(
                        error.contains(expected),
                        "{extension} array={array}: {error}"
                    );
                }
            }
        }
    }

    #[test]
    fn auth_password_deserializes_but_is_never_serialized() {
        let auth: CfgAuth =
            serde_json::from_str(r#"{"username":"reload-user","password":"candidate-secret"}"#)
                .unwrap();
        assert_eq!(auth.password, "candidate-secret");

        let serialized = serde_json::to_string(&auth).unwrap();
        assert_eq!(serialized, r#"{"username":"reload-user"}"#);
        assert!(!serialized.contains("candidate-secret"));
        assert!(!serialized.contains("password"));
    }

    #[test]
    fn storage_type_defaults_to_log() {
        let cfg = parse(
            r#"
            [server]
            listeners = []

            [storage]
            base_path = "/tmp/hedwig-test-spool"
        "#,
        );
        assert_eq!(cfg.storage.storage_type, "log");
        assert!(!cfg.storage.auto_migrate);
    }

    #[test]
    fn storage_auto_migrate_parses_in_toml_and_huml() {
        let dir = tempfile::tempdir().unwrap();
        let toml_path = dir.path().join("config.toml");
        for (val, expected) in [("true", true), ("false", false)] {
            std::fs::write(
                &toml_path,
                format!(
                    "[server]\nlisteners = []\n[storage]\nstorage_type = \"log\"\nbase_path = \"/tmp/hedwig-test-spool\"\nauto_migrate = {val}\n"
                ),
            )
            .unwrap();
            let cfg = Cfg::load(toml_path.to_str().unwrap()).unwrap();
            assert_eq!(cfg.storage.auto_migrate, expected);
        }

        for invalid in ["-1", "1", "0", "\"true\""] {
            std::fs::write(
                &toml_path,
                format!(
                    "[server]\nlisteners = []\n[storage]\nstorage_type = \"log\"\nbase_path = \"/tmp/hedwig-test-spool\"\nauto_migrate = {invalid}\n"
                ),
            )
            .unwrap();
            assert!(
                Cfg::load(toml_path.to_str().unwrap()).is_err(),
                "TOML auto_migrate = {invalid} must be rejected"
            );
        }

        let huml_path = dir.path().join("config.huml");
        std::fs::write(
            &huml_path,
            "server::\n  listeners::\n    - ::\n      addr: \"127.0.0.1:2525\"\nstorage::\n  base_path: \"/tmp/hedwig-test\"\n  auto_migrate: true\n",
        )
        .unwrap();
        let huml_cfg = Cfg::load(huml_path.to_str().unwrap()).unwrap();
        assert_eq!(huml_cfg.storage.storage_type, "log");
        assert!(huml_cfg.storage.auto_migrate);

        for invalid in ["-1", "1", "\"true\""] {
            std::fs::write(
                &huml_path,
                format!(
                    "server::\n  listeners::\n    - ::\n      addr: \"127.0.0.1:2525\"\nstorage::\n  base_path: \"/tmp/hedwig-test\"\n  auto_migrate: {invalid}\n"
                ),
            )
            .unwrap();
            assert!(
                Cfg::load(huml_path.to_str().unwrap()).is_err(),
                "HUML auto_migrate: {invalid} must be rejected"
            );
        }
    }

    #[test]
    fn queue_defaults_when_section_absent() {
        let cfg = parse(MINIMAL_CFG);
        assert!(cfg.queue.is_none());

        let queue = cfg.queue();
        assert_eq!(queue.append_writers(), 1);
        assert_eq!(queue.pending_append_bytes(), 128 * 1024 * 1024);
        assert_eq!(queue.segment_target_bytes(), 64 * 1024 * 1024);
        assert_eq!(queue.compaction_dead_ratio(), 0.50);
        assert_eq!(queue.compaction_min_age(), Duration::from_secs(60));
        assert_eq!(queue.disk_reserve_bytes(), 1024 * 1024 * 1024);
        assert_eq!(queue.checkpoint_interval_bytes(), 8 * 1024 * 1024);
    }

    #[test]
    fn queue_section_parses_from_toml() {
        let toml = format!(
            r#"{MINIMAL_CFG}
            [queue]
            append_writers = 4
            pending_append_bytes = 1048576
            segment_target_bytes = 16777216
            compaction_dead_ratio = 0.75
            compaction_min_age = "30s"
            disk_reserve_bytes = 2147483648
            checkpoint_interval_bytes = 4194304
            "#
        );
        let cfg = parse(&toml);
        let queue = cfg.queue.expect("queue section present");
        assert_eq!(queue.append_writers(), 4);
        assert_eq!(queue.pending_append_bytes(), 1_048_576);
        assert_eq!(queue.segment_target_bytes(), 16_777_216);
        assert_eq!(queue.compaction_dead_ratio(), 0.75);
        assert_eq!(queue.compaction_min_age(), Duration::from_secs(30));
        assert_eq!(queue.disk_reserve_bytes(), 2_147_483_648);
        assert_eq!(queue.checkpoint_interval_bytes(), 4_194_304);
    }

    #[test]
    fn validate_accepts_defaults() {
        let queue = CfgQueue::default();
        assert!(queue.validate(25 * 1024 * 1024).is_ok());
    }

    #[test]
    fn validate_rejects_dead_ratio_out_of_range() {
        let queue = CfgQueue {
            compaction_dead_ratio: Some(1.5),
            ..CfgQueue::default()
        };
        assert!(queue.validate(25 * 1024 * 1024).is_err());
    }

    #[test]
    fn validate_rejects_segment_smaller_than_max_message_size() {
        let queue = CfgQueue {
            segment_target_bytes: Some(1024),
            ..CfgQueue::default()
        };
        assert!(queue.validate(25 * 1024 * 1024).is_err());
    }

    #[test]
    fn validate_rejects_max_message_size_wrapping_record_limit() {
        let queue = CfgQueue {
            segment_target_bytes: Some(4_294_967_296),
            ..CfgQueue::default()
        };
        assert!(queue.validate(4_293_918_664).is_err());
        assert!(queue.max_record_len(4_293_918_664).is_err());
    }
}
