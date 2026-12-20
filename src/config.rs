// =============================================================================
// config.rs — EasyLog runtime configuration
//
// Loads server settings from a TOML file (default: config/easylog.toml): the
// syslog listener bind address/port, the web server port, and the DuckDB path.
// Source-host → log-type routing is NOT here — sources are managed in the
// database via the web UI (see src/sources.rs).
// =============================================================================

use anyhow::{Context, Result};
use serde::Deserialize;
use std::path::Path;

// Top-level configuration loaded from TOML. Fields default (see `default_*`)
// so a partial or missing config still yields a runnable server.
#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    /// Address the syslog listeners bind to (UDP + TCP).
    #[serde(default = "default_bind")]
    pub syslog_bind: String,
    /// Syslog port. Standard is 514 (requires privileges to bind <1024).
    #[serde(default = "default_syslog_port")]
    pub syslog_port: u16,
    /// Address the web UI binds to. "127.0.0.1" keeps it to this machine, for
    /// serving it only through a reverse proxy on the same host.
    #[serde(default = "default_bind")]
    pub web_bind: String,
    /// Port the Axum web/dashboard server listens on.
    #[serde(default = "default_web_port")]
    pub web_port: u16,
    /// Path to the DuckDB database file.
    #[serde(default = "default_db_path")]
    pub db_path: String,
    /// DuckDB memory limit (e.g. "256MB", "1GB"). DuckDB's own default is ~80% of
    /// system RAM, which it holds onto; capping it keeps EasyLog lightweight.
    /// Empty string leaves DuckDB's default in place.
    #[serde(default = "default_duckdb_memory_limit")]
    pub duckdb_memory_limit: String,
    /// DuckDB worker threads (0 leaves DuckDB's default of one per core).
    #[serde(default = "default_duckdb_threads")]
    pub duckdb_threads: u16,
    /// Path to an external MaxMind-format geolocation `.mmdb` (e.g. a MaxMind
    /// GeoLite2 DB). Empty uses the bundled DB-IP Lite country database.
    #[serde(default)]
    pub geo_db_path: String,
    /// Delete events older than this many days, keeping the database bounded.
    /// 0 (the default) keeps everything.
    #[serde(default)]
    pub retention_days: u32,
    /// Rewrite the database at startup when pruning has left a large share of
    /// the file as dead space — DuckDB reuses freed blocks but never shrinks the
    /// file on its own. Only runs before ingestion starts.
    #[serde(default = "default_auto_compact")]
    pub auto_compact: bool,
    /// Directory for EasyLog's own logs (easylog.log and audit.log). Empty logs
    /// to stdout only, which is all a container or a journald setup needs.
    #[serde(default = "default_log_dir")]
    pub log_dir: String,
    /// Verbosity when RUST_LOG isn't set: error, warn, info, debug or trace.
    #[serde(default = "default_log_level")]
    pub log_level: String,
    /// How many daily log files to keep before the oldest is removed.
    #[serde(default = "default_log_keep_days")]
    pub log_keep_days: u16,
    /// Always mark the session cookie `Secure`, so browsers only send it over
    /// HTTPS. Off by default because EasyLog itself serves plain HTTP; behind an
    /// HTTPS reverse proxy that sends `X-Forwarded-Proto: https` the flag is set
    /// automatically, so this is only needed for proxies that don't.
    #[serde(default)]
    pub secure_cookies: bool,
}

fn default_bind() -> String {
    "0.0.0.0".to_string()
}
fn default_syslog_port() -> u16 {
    514
}
fn default_web_port() -> u16 {
    3000
}
fn default_db_path() -> String {
    "easylog.duckdb".to_string()
}
fn default_duckdb_memory_limit() -> String {
    "256MB".to_string()
}
fn default_duckdb_threads() -> u16 {
    2
}
fn default_log_dir() -> String {
    "/var/log/easylog".to_string()
}
fn default_log_level() -> String {
    "info".to_string()
}
fn default_log_keep_days() -> u16 {
    14
}
fn default_auto_compact() -> bool {
    true
}

impl Default for Config {
    fn default() -> Self {
        Config {
            syslog_bind: default_bind(),
            syslog_port: default_syslog_port(),
            web_bind: default_bind(),
            web_port: default_web_port(),
            db_path: default_db_path(),
            duckdb_memory_limit: default_duckdb_memory_limit(),
            duckdb_threads: default_duckdb_threads(),
            geo_db_path: String::new(),
            retention_days: 0,
            auto_compact: default_auto_compact(),
            log_dir: default_log_dir(),
            log_level: default_log_level(),
            log_keep_days: default_log_keep_days(),
            secure_cookies: false,
        }
    }
}

impl Config {
    // ─────────────────────────────────────────────────────────────────────────
    // Config::load(path)
    // Reads and parses the TOML config at `path`. If the file does not exist,
    // returns defaults so the server can still boot for local experimentation.
    // ─────────────────────────────────────────────────────────────────────────
    pub fn load(path: impl AsRef<Path>) -> Result<Config> {
        let path = path.as_ref();
        if !path.exists() {
            tracing::warn!("config {} not found — using defaults", path.display());
            return Ok(Config::default());
        }
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        let cfg: Config =
            toml::from_str(&text).with_context(|| format!("parsing config {}", path.display()))?;
        Ok(cfg)
    }
}
