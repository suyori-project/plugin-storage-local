//! Configuration and error types for `suyori-plugin-storage-local`.

use std::path::PathBuf;

use suyori_plugin_sdk::{SdkError, SecretString, read_secret_file};
use thiserror::Error;
use url::Url;

/// Plugin manifest identifier registered with Suyori core.
pub const PLUGIN_ID: &str = "storage_local";

/// Default base URL used for HMAC-signed direct URLs.
pub const DEFAULT_URL_BASE: &str = "http://127.0.0.1:8081/files";

/// Default signed direct URL lifetime in seconds.
pub const DEFAULT_URL_TTL_SECS: u32 = 3600;

/// Maximum signed direct URL lifetime in seconds.
pub const MAX_URL_TTL_SECS: u32 = 86_400;

/// Default pagination size for `ListStorageItems`.
pub const DEFAULT_PAGE_SIZE: u32 = 100;

/// Maximum pagination size for `ListStorageItems`.
pub const MAX_PAGE_SIZE: u32 = 1000;

/// Errors returned by local storage configuration, path validation, hashing, or URL signing.
#[derive(Debug, Error)]
pub enum StorageError {
    /// Failed reading a `file://` secret file.
    #[error("secret load error: {0}")]
    Secret(#[from] SdkError),

    /// Invalid configuration parameter.
    #[error("invalid configuration: {0}")]
    Config(String),

    /// Requested path or symlink attempts to traverse outside `root_dir`.
    #[error("path traversal rejected: {0}")]
    PathTraversal(String),

    /// Target file does not exist inside `root_dir`.
    #[error("storage item not found: {0}")]
    NotFound(String),

    /// Filesystem I/O failure.
    #[error("filesystem I/O error: {0}")]
    Io(String),

    /// Direct URL signing key error.
    #[error("signing error: {0}")]
    Signing(String),
}

/// Runtime configuration for [`crate::LocalStoragePlugin`].
#[derive(Debug, Clone)]
pub struct LocalStorageConfig {
    /// Root local filesystem directory served strictly read-only.
    pub root_dir: PathBuf,
    /// Base HTTP/HTTPS URL used when issuing HMAC-signed direct URLs.
    pub url_base: String,
    /// Optional HMAC-SHA256 signing key loaded from a `file://` secret path.
    pub signing_key: Option<SecretString>,
    /// Whether cached streaming SHA-256 hashes are computed and advertised in capabilities.
    ///
    /// Defaults to `false` (opt-in via `SUYORI_STORAGE_ENABLE_SHA256=true` or
    /// [`LocalStorageConfig::with_sha256`]) to prevent full-file I/O spikes on large libraries.
    pub enable_sha256: bool,
    /// Default direct URL TTL in seconds when caller requests `ttl_seconds == 0`.
    pub default_url_ttl_secs: u32,
    /// Upper bound on direct URL TTL in seconds.
    pub max_url_ttl_secs: u32,
    /// Default page size when caller requests `page_size == 0`.
    pub default_page_size: u32,
    /// Upper bound on page size for `ListStorageItems`.
    pub max_page_size: u32,
}

impl LocalStorageConfig {
    /// Create a new [`LocalStorageConfig`] rooted at `root_dir` with safe defaults
    /// (`enable_sha256: false`).
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            root_dir: root_dir.into(),
            url_base: DEFAULT_URL_BASE.to_owned(),
            signing_key: None,
            enable_sha256: false,
            default_url_ttl_secs: DEFAULT_URL_TTL_SECS,
            max_url_ttl_secs: MAX_URL_TTL_SECS,
            default_page_size: DEFAULT_PAGE_SIZE,
            max_page_size: MAX_PAGE_SIZE,
        }
    }

    /// Enable or disable cached SHA-256 hashing on `ListStorageItems` and `StatStorageItem`.
    pub fn with_sha256(mut self, enabled: bool) -> Self {
        self.enable_sha256 = enabled;
        self
    }

    /// Load the HMAC-SHA256 direct URL signing key from a `file://` secret path.
    pub fn with_signing_key_file(mut self, uri_or_path: &str) -> Result<Self, StorageError> {
        self.signing_key = Some(read_secret_file(uri_or_path)?);
        Ok(self)
    }

    /// Load configuration from `SUYORI_STORAGE_*` environment variables.
    ///
    /// Signing keys are read strictly from `file://` paths via
    /// [`suyori_plugin_sdk::read_secret_file`].
    pub fn from_env() -> Result<Self, StorageError> {
        let root_raw = std::env::var("SUYORI_STORAGE_ROOT").map_err(|_| {
            StorageError::Config("SUYORI_STORAGE_ROOT environment variable is required".into())
        })?;
        if root_raw.trim().is_empty() {
            return Err(StorageError::Config(
                "SUYORI_STORAGE_ROOT must not be empty".into(),
            ));
        }

        let mut config = Self::new(PathBuf::from(root_raw.trim()));

        if let Ok(url_base) = std::env::var("SUYORI_STORAGE_URL_BASE") {
            let trimmed = url_base.trim();
            if !trimmed.is_empty() {
                Url::parse(trimmed).map_err(|err| {
                    StorageError::Config(format!(
                        "invalid SUYORI_STORAGE_URL_BASE `{trimmed}`: {err}"
                    ))
                })?;
                config.url_base = trimmed.to_owned();
            }
        }

        if let Ok(key_uri) = std::env::var("SUYORI_STORAGE_SIGNING_KEY_FILE") {
            let trimmed = key_uri.trim();
            if !trimmed.is_empty() {
                if !trimmed.starts_with("file://") {
                    return Err(StorageError::Config(
                        "SUYORI_STORAGE_SIGNING_KEY_FILE must start with `file://`".into(),
                    ));
                }
                config.signing_key = Some(read_secret_file(trimmed)?);
            }
        }

        if let Ok(raw_hash) = std::env::var("SUYORI_STORAGE_ENABLE_SHA256") {
            config.enable_sha256 = parse_env_bool("SUYORI_STORAGE_ENABLE_SHA256", &raw_hash)?;
        }

        if let Ok(raw_ttl) = std::env::var("SUYORI_STORAGE_DEFAULT_URL_TTL_SECS") {
            let ttl: u32 = raw_ttl.trim().parse().map_err(|_| {
                StorageError::Config(
                    "SUYORI_STORAGE_DEFAULT_URL_TTL_SECS must be a positive integer".into(),
                )
            })?;
            if ttl == 0 {
                return Err(StorageError::Config(
                    "SUYORI_STORAGE_DEFAULT_URL_TTL_SECS must be greater than zero".into(),
                ));
            }
            config.default_url_ttl_secs = ttl;
        }

        if let Ok(raw_max_ttl) = std::env::var("SUYORI_STORAGE_MAX_URL_TTL_SECS") {
            let ttl: u32 = raw_max_ttl.trim().parse().map_err(|_| {
                StorageError::Config(
                    "SUYORI_STORAGE_MAX_URL_TTL_SECS must be a positive integer".into(),
                )
            })?;
            if ttl == 0 {
                return Err(StorageError::Config(
                    "SUYORI_STORAGE_MAX_URL_TTL_SECS must be greater than zero".into(),
                ));
            }
            config.max_url_ttl_secs = ttl;
        }

        if config.default_url_ttl_secs > config.max_url_ttl_secs {
            config.default_url_ttl_secs = config.max_url_ttl_secs;
        }

        Ok(config)
    }
}

fn parse_env_bool(name: &str, raw: &str) -> Result<bool, StorageError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(StorageError::Config(format!(
            "{name} must be a boolean (`true` or `false`)"
        ))),
    }
}
