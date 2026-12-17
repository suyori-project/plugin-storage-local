//! Read-only local media filesystem storage plugin for Suyori.
//!
//! Implements `suyori.plugin.v1.PluginService` and `suyori.plugin.v1.StoragePluginService`
//! rooted at a configured directory (`SUYORI_STORAGE_ROOT`), with canonical path-traversal
//! and symlink-escape protection, deterministic item IDs, optional streaming SHA-256 hashing,
//! prefix-filtered pagination, and HMAC-SHA256 signed direct URLs.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufReader, ErrorKind, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use sha2::{Digest, Sha256};
use suyori_contracts::CONTRACT_VERSION;
use suyori_contracts::buffa::{EnumValue, MessageField};
use suyori_contracts::buffa_types::google::protobuf::{Struct, Timestamp, value};
use suyori_contracts::connectrpc::{
    ConnectError, Encodable, RequestContext, Response, Router, ServiceRequest, ServiceResult,
};
use suyori_contracts::suyori::common::v1::{MediaDomain, PageResponse};
use suyori_contracts::suyori::plugin::v1::{
    GetStorageCapabilitiesRequest, GetStorageCapabilitiesResponse, GetStorageDirectUrlRequest,
    GetStorageDirectUrlResponse, ListStorageItemsRequest, ListStorageItemsResponse, PluginCategory,
    PluginManifest, StatStorageItemRequest, StatStorageItemResponse, StorageCapabilities,
    StorageItem, StoragePluginService, StoragePluginServiceExt,
};
use suyori_plugin_sdk::{
    ConfigValidation, HealthReport, ManifestBuilder, PluginLifecycle, PluginServer, SdkError,
    SecretString, read_secret_file,
};
use thiserror::Error;
use tokio::sync::RwLock;
use url::Url;

type HmacSha256 = Hmac<Sha256>;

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

const ITEM_ID_PREFIX: &str = "loc_";
const HASH_READ_BUF_BYTES: usize = 64 * 1024;

/// RFC 3986 path-segment percent-encoding set preserving unreserved characters.
const PATH_SEGMENT_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'{')
    .add(b'}')
    .add(b'[')
    .add(b']')
    .add(b'^')
    .add(b'\\')
    .add(b'|')
    .add(b'&')
    .add(b'=')
    .add(b'+')
    .add(b';');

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

/// Runtime configuration for [`LocalStoragePlugin`].
#[derive(Debug, Clone)]
pub struct LocalStorageConfig {
    /// Root local filesystem directory served strictly read-only.
    pub root_dir: PathBuf,
    /// Base HTTP/HTTPS URL used when issuing HMAC-signed direct URLs.
    pub url_base: String,
    /// Optional HMAC-SHA256 signing key loaded from a `file://` secret path.
    pub signing_key: Option<SecretString>,
    /// Whether streaming SHA-256 hashes are computed and advertised in capabilities.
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
    /// Create a new [`LocalStorageConfig`] rooted at `root_dir` with sensible defaults.
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            root_dir: root_dir.into(),
            url_base: DEFAULT_URL_BASE.to_owned(),
            signing_key: None,
            enable_sha256: true,
            default_url_ttl_secs: DEFAULT_URL_TTL_SECS,
            max_url_ttl_secs: MAX_URL_TTL_SECS,
            default_page_size: DEFAULT_PAGE_SIZE,
            max_page_size: MAX_PAGE_SIZE,
        }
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

#[derive(Debug)]
struct Inner {
    config: LocalStorageConfig,
    manifest: PluginManifest,
    /// Maps deterministic `item_id` -> normalized POSIX relative path.
    id_index: RwLock<HashMap<String, String>>,
}

/// Suyori `PLUGIN_CATEGORY_STORAGE` plugin handler for a read-only local filesystem root.
#[derive(Debug, Clone)]
pub struct LocalStoragePlugin {
    inner: Arc<Inner>,
}

impl LocalStoragePlugin {
    /// Construct a [`LocalStoragePlugin`] rooted at `config.root_dir`.
    pub fn new(config: LocalStorageConfig) -> Self {
        let manifest = build_manifest();
        Self {
            inner: Arc::new(Inner {
                config,
                manifest,
                id_index: RwLock::new(HashMap::new()),
            }),
        }
    }

    async fn resolve_item(&self, item_id: &str) -> Result<(String, String, PathBuf), StorageError> {
        let trimmed = item_id.trim();
        if trimmed.is_empty() {
            return Err(StorageError::NotFound("item_id is empty".into()));
        }

        if is_deterministic_item_id(trimmed) {
            let cached_rel = self.inner.id_index.read().await.get(trimmed).cloned();
            let rel_path = if let Some(rel) = cached_rel {
                rel
            } else {
                let root = self.inner.config.root_dir.clone();
                let entries = tokio::task::spawn_blocking(move || walk_safe_files(&root))
                    .await
                    .map_err(|err| StorageError::Io(err.to_string()))??;
                let mut found = None;
                let mut index = self.inner.id_index.write().await;
                index.clear();
                for (rel, _) in entries {
                    let id = deterministic_item_id(&rel);
                    if id == trimmed {
                        found = Some(rel.clone());
                    }
                    index.insert(id, rel);
                }
                found.ok_or_else(|| StorageError::NotFound(trimmed.to_owned()))?
            };

            let root = self.inner.config.root_dir.clone();
            let rel_clone = rel_path.clone();
            let (normalized, canonical) =
                tokio::task::spawn_blocking(move || resolve_safe_file(&root, &rel_clone))
                    .await
                    .map_err(|err| StorageError::Io(err.to_string()))??;
            let canonical_id = deterministic_item_id(&normalized);
            return Ok((canonical_id, normalized, canonical));
        }

        let root = self.inner.config.root_dir.clone();
        let raw_rel = trimmed.to_owned();
        let (normalized, canonical) =
            tokio::task::spawn_blocking(move || resolve_safe_file(&root, &raw_rel))
                .await
                .map_err(|err| StorageError::Io(err.to_string()))??;
        let id = deterministic_item_id(&normalized);
        self.inner
            .id_index
            .write()
            .await
            .insert(id.clone(), normalized.clone());
        Ok((id, normalized, canonical))
    }
}

/// Assemble a [`PluginServer`] pre-registered with `PluginService` and `StoragePluginService`.
pub fn build_server(config: LocalStorageConfig) -> PluginServer {
    let plugin = LocalStoragePlugin::new(config);
    build_server_from_plugin(plugin)
}

/// Assemble a [`PluginServer`] from an existing [`LocalStoragePlugin`] handle.
pub fn build_server_from_plugin(plugin: LocalStoragePlugin) -> PluginServer {
    PluginServer::with_lifecycle(plugin.clone())
        .register(move |router| Arc::new(plugin).register(router))
}

/// Build an in-memory ConnectRPC [`Router`] exposing both `PluginService` and `StoragePluginService`.
pub fn build_router(config: LocalStorageConfig) -> Router {
    build_server(config).into_router()
}

/// Build the validated [`PluginManifest`] for `storage_local`.
pub fn build_manifest() -> PluginManifest {
    ManifestBuilder::new(
        PLUGIN_ID,
        "Local Filesystem Storage",
        env!("CARGO_PKG_VERSION"),
        "AGPL-3.0-or-later",
    )
    .category(PluginCategory::PLUGIN_CATEGORY_STORAGE)
    .domain(MediaDomain::MEDIA_DOMAIN_ANIME)
    .domain(MediaDomain::MEDIA_DOMAIN_SHOW)
    .domain(MediaDomain::MEDIA_DOMAIN_MOVIE)
    .supports_batching(false)
    .build()
    .unwrap_or_else(|_| PluginManifest {
        id: PLUGIN_ID.to_owned(),
        name: "Local Filesystem Storage".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        contract_version: CONTRACT_VERSION.to_owned(),
        license_spdx: "AGPL-3.0-or-later".to_owned(),
        categories: vec![EnumValue::from(PluginCategory::PLUGIN_CATEGORY_STORAGE)],
        supported_domains: vec![
            EnumValue::from(MediaDomain::MEDIA_DOMAIN_ANIME),
            EnumValue::from(MediaDomain::MEDIA_DOMAIN_SHOW),
            EnumValue::from(MediaDomain::MEDIA_DOMAIN_MOVIE),
        ],
        egress_hosts_hint: Vec::new(),
        supports_batching: false,
        ..Default::default()
    })
}

impl PluginLifecycle for LocalStoragePlugin {
    fn manifest(&self) -> &PluginManifest {
        &self.inner.manifest
    }

    async fn health_check(&self) -> HealthReport {
        let root = self.inner.config.root_dir.clone();
        let root_ok = tokio::task::spawn_blocking(move || {
            std::fs::canonicalize(&root)
                .and_then(|canon| std::fs::read_dir(&canon).map(|_| canon))
                .is_ok()
        })
        .await
        .unwrap_or(false);

        let signing_state = if self.inner.config.signing_key.is_some() {
            "enabled"
        } else {
            "disabled"
        };

        if root_ok {
            HealthReport::healthy("local storage ready")
                .with_detail("root_accessible", "true")
                .with_detail(
                    "file_hashing_sha256",
                    self.inner.config.enable_sha256.to_string(),
                )
                .with_detail("direct_url_signing", signing_state)
        } else {
            HealthReport::unhealthy("configured storage root_dir is missing or unreadable")
                .with_detail("root_accessible", "false")
                .with_detail("direct_url_signing", signing_state)
        }
    }

    async fn validate_config(&self, config: Option<&Struct>) -> ConfigValidation {
        let mut validation = ConfigValidation::ok();
        let Some(cfg) = config else {
            if self.inner.config.signing_key.is_none() {
                validation = validation.with_warning(
                    "signing_key is not configured; GetStorageDirectUrl will be disabled",
                );
            }
            return validation;
        };

        if let Some(root_val) = cfg.fields.get("root_dir") {
            match &root_val.kind {
                Some(value::Kind::StringValue(raw)) if !raw.trim().is_empty() => {
                    if !Path::new(raw.trim()).is_dir() {
                        validation = validation
                            .with_error("`root_dir` does not exist or is not a readable directory");
                    }
                }
                _ => {
                    validation =
                        validation.with_error("`root_dir` must be a non-empty directory path");
                }
            }
        }

        if let Some(key_val) = cfg.fields.get("signing_key_file") {
            match &key_val.kind {
                Some(value::Kind::StringValue(uri)) if uri.starts_with("file://") => {}
                _ => {
                    validation = validation
                        .with_error("`signing_key_file` must be a file:// secret reference");
                }
            }
        }

        if let Some(base_val) = cfg.fields.get("url_base") {
            match &base_val.kind {
                Some(value::Kind::StringValue(raw))
                    if Url::parse(raw).is_ok_and(|u| matches!(u.scheme(), "http" | "https")) => {}
                _ => {
                    validation =
                        validation.with_error("`url_base` must be a valid http:// or https:// URL");
                }
            }
        }

        validation
    }
}

impl StoragePluginService for LocalStoragePlugin {
    async fn get_storage_capabilities<'a>(
        &'a self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, GetStorageCapabilitiesRequest>,
    ) -> ServiceResult<impl Encodable<GetStorageCapabilitiesResponse> + Send + use<'a>> {
        let hash_algorithms = if self.inner.config.enable_sha256 {
            vec!["sha256".to_owned()]
        } else {
            Vec::new()
        };

        Ok(Response::new(GetStorageCapabilitiesResponse {
            capabilities: MessageField::some(StorageCapabilities {
                read_only: true,
                supports_direct_url: self.inner.config.signing_key.is_some(),
                supports_byte_range: true,
                supports_file_hashing: self.inner.config.enable_sha256,
                hash_algorithms,
                ..Default::default()
            }),
            ..Default::default()
        }))
    }

    async fn list_storage_items<'a>(
        &'a self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, ListStorageItemsRequest>,
    ) -> ServiceResult<impl Encodable<ListStorageItemsResponse> + Send + use<'a>> {
        let req = request.to_owned_message();
        let prefix = validate_prefix(&req.prefix).map_err(map_storage_error)?;

        let page_req = req.page.into_option().unwrap_or_default();
        let page_size = if page_req.page_size == 0 {
            self.inner.config.default_page_size
        } else {
            page_req.page_size.min(self.inner.config.max_page_size)
        }
        .max(1) as usize;

        let offset: usize = if page_req.page_token.trim().is_empty() {
            0
        } else {
            page_req.page_token.trim().parse().map_err(|_| {
                ConnectError::invalid_argument("invalid page_token cursor for ListStorageItems")
            })?
        };

        let root = self.inner.config.root_dir.clone();
        let all_files = tokio::task::spawn_blocking(move || walk_safe_files(&root))
            .await
            .map_err(|err| ConnectError::internal(err.to_string()))?
            .map_err(map_storage_error)?;

        // Refresh deterministic item ID index for all discovered files.
        {
            let mut index = self.inner.id_index.write().await;
            index.clear();
            for (rel, _) in &all_files {
                index.insert(deterministic_item_id(rel), rel.clone());
            }
        }

        let filtered: Vec<(String, PathBuf)> = all_files
            .into_iter()
            .filter(|(rel, _)| prefix.is_empty() || rel.starts_with(&prefix))
            .collect();

        let total = filtered.len();
        let start = offset.min(total);
        let end = start.saturating_add(page_size).min(total);
        let next_page_token = if end < total {
            end.to_string()
        } else {
            String::new()
        };

        let enable_sha256 = self.inner.config.enable_sha256;
        let page_slice = filtered[start..end].to_vec();

        let items = tokio::task::spawn_blocking(move || {
            let mut out = Vec::with_capacity(page_slice.len());
            for (rel, canonical) in page_slice {
                out.push(build_storage_item(rel, &canonical, enable_sha256)?);
            }
            Ok::<Vec<StorageItem>, StorageError>(out)
        })
        .await
        .map_err(|err| ConnectError::internal(err.to_string()))?
        .map_err(map_storage_error)?;

        Ok(Response::new(ListStorageItemsResponse {
            items,
            page: MessageField::some(PageResponse {
                next_page_token,
                total_size: Some(total as u64),
                ..Default::default()
            }),
            ..Default::default()
        }))
    }

    async fn stat_storage_item<'a>(
        &'a self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, StatStorageItemRequest>,
    ) -> ServiceResult<impl Encodable<StatStorageItemResponse> + Send + use<'a>> {
        let req = request.to_owned_message();
        if req.item_id.trim().is_empty() {
            return Err(ConnectError::invalid_argument("item_id is required"));
        }

        let (_id, rel, canonical) = self
            .resolve_item(&req.item_id)
            .await
            .map_err(map_storage_error)?;

        let enable_sha256 = self.inner.config.enable_sha256;
        let item =
            tokio::task::spawn_blocking(move || build_storage_item(rel, &canonical, enable_sha256))
                .await
                .map_err(|err| ConnectError::internal(err.to_string()))?
                .map_err(map_storage_error)?;

        Ok(Response::new(StatStorageItemResponse {
            item: MessageField::some(item),
            ..Default::default()
        }))
    }

    async fn get_storage_direct_url<'a>(
        &'a self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, GetStorageDirectUrlRequest>,
    ) -> ServiceResult<impl Encodable<GetStorageDirectUrlResponse> + Send + use<'a>> {
        let req = request.to_owned_message();
        if req.item_id.trim().is_empty() {
            return Err(ConnectError::invalid_argument("item_id is required"));
        }

        let signing_key = self.inner.config.signing_key.as_ref().ok_or_else(|| {
            ConnectError::failed_precondition("direct URL signing key is not configured")
        })?;

        let (item_id, rel, _canonical) = self
            .resolve_item(&req.item_id)
            .await
            .map_err(map_storage_error)?;

        let ttl_secs = if req.ttl_seconds == 0 {
            self.inner.config.default_url_ttl_secs
        } else {
            req.ttl_seconds.min(self.inner.config.max_url_ttl_secs)
        }
        .max(1);

        let now_unix = current_unix_seconds();
        let exp_unix = now_unix.saturating_add(i64::from(ttl_secs));

        let encoded_rel = encode_relative_url_path(&rel);
        let sig = sign_direct_url_token(signing_key, &encoded_rel, exp_unix)
            .map_err(map_storage_error)?;

        let base = self.inner.config.url_base.trim_end_matches('/');
        let sep = if base.contains('?') { '&' } else { '?' };
        let signed_url = format!("{base}/{encoded_rel}{sep}exp={exp_unix}&sig={sig}");

        tracing::info!(
            item_id = %item_id,
            expires_at_unix = exp_unix,
            "issued signed direct URL for local storage item"
        );

        Ok(Response::new(GetStorageDirectUrlResponse {
            url: signed_url,
            headers: Default::default(),
            expires_at: MessageField::some(Timestamp {
                seconds: exp_unix,
                nanos: 0,
                ..Default::default()
            }),
            ..Default::default()
        }))
    }
}

/// Compute the deterministic `item_id` for a normalized POSIX relative path.
pub fn deterministic_item_id(normalized_rel_path: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"suyori:storage_local:v1\0");
    hasher.update(normalized_rel_path.as_bytes());
    format!("{ITEM_ID_PREFIX}{}", hex::encode(hasher.finalize()))
}

fn is_deterministic_item_id(candidate: &str) -> bool {
    let Some(hex_part) = candidate.strip_prefix(ITEM_ID_PREFIX) else {
        return false;
    };
    hex_part.len() == 64 && hex_part.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Validate a relative path string, rejecting absolute paths, backslashes, NUL bytes, and `..`.
pub fn validate_relative_path(raw: &str) -> Result<String, StorageError> {
    if raw.is_empty() {
        return Err(StorageError::PathTraversal("path must not be empty".into()));
    }
    if raw.contains('\0') || raw.contains('\\') || raw.starts_with('/') {
        return Err(StorageError::PathTraversal(format!(
            "illegal path characters or absolute path `{raw}`"
        )));
    }

    let mut segments = Vec::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| StorageError::PathTraversal("non-UTF-8 path segment".into()))?;
                if s.is_empty() {
                    return Err(StorageError::PathTraversal("empty path segment".into()));
                }
                segments.push(s);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(StorageError::PathTraversal(format!(
                    "traversal component rejected in `{raw}`"
                )));
            }
            Component::CurDir => {
                return Err(StorageError::PathTraversal(format!(
                    "dot component rejected in `{raw}`"
                )));
            }
        }
    }

    if segments.is_empty() {
        return Err(StorageError::PathTraversal(
            "path has no file component".into(),
        ));
    }

    Ok(segments.join("/"))
}

/// Validate a prefix filter for `ListStorageItems`, rejecting path traversal attempts.
pub fn validate_prefix(raw: &str) -> Result<String, StorageError> {
    if raw.is_empty() {
        return Ok(String::new());
    }
    if raw.contains('\0') || raw.contains('\\') || raw.starts_with('/') {
        return Err(StorageError::PathTraversal(format!(
            "illegal prefix `{raw}`"
        )));
    }

    let trailing_slash = raw.ends_with('/');
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(StorageError::PathTraversal(format!(
            "illegal prefix `{raw}`"
        )));
    }

    let normalized = validate_relative_path(trimmed)?;
    if trailing_slash {
        Ok(format!("{normalized}/"))
    } else {
        Ok(normalized)
    }
}

/// Resolve `relative_path` inside `root_dir`, enforcing canonical containment and rejecting
/// directory traversal (`..`) and symlinks escaping `root_dir`.
pub fn resolve_safe_file(
    root_dir: &Path,
    relative_path: &str,
) -> Result<(String, PathBuf), StorageError> {
    let normalized = validate_relative_path(relative_path)?;
    let canonical_root = std::fs::canonicalize(root_dir)
        .map_err(|err| StorageError::Io(format!("cannot canonicalize root_dir: {err}")))?;

    let joined = canonical_root.join(&normalized);
    let sym_meta = match std::fs::symlink_metadata(&joined) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(StorageError::NotFound(normalized));
        }
        Err(err) => return Err(StorageError::Io(err.to_string())),
    };

    let canonical_target = match std::fs::canonicalize(&joined) {
        Ok(p) => p,
        Err(err) if sym_meta.file_type().is_symlink() => {
            if let Ok(link_target) = std::fs::read_link(&joined) {
                let escapes = link_target.is_absolute()
                    || link_target
                        .components()
                        .any(|c| matches!(c, Component::ParentDir));
                if escapes {
                    return Err(StorageError::PathTraversal(format!(
                        "symlink `{normalized}` escapes storage root"
                    )));
                }
            }
            if err.kind() == ErrorKind::NotFound {
                return Err(StorageError::NotFound(normalized));
            }
            return Err(StorageError::Io(err.to_string()));
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(StorageError::NotFound(normalized));
        }
        Err(err) => return Err(StorageError::Io(err.to_string())),
    };

    if !canonical_target.starts_with(&canonical_root) || canonical_target == canonical_root {
        return Err(StorageError::PathTraversal(format!(
            "resolved target for `{normalized}` escapes storage root"
        )));
    }

    let meta =
        std::fs::metadata(&canonical_target).map_err(|err| StorageError::Io(err.to_string()))?;
    if !meta.is_file() {
        return Err(StorageError::NotFound(format!(
            "`{normalized}` is not a regular file"
        )));
    }

    Ok((normalized, canonical_target))
}

fn walk_safe_files(root_dir: &Path) -> Result<Vec<(String, PathBuf)>, StorageError> {
    let canonical_root = std::fs::canonicalize(root_dir)
        .map_err(|err| StorageError::Io(format!("cannot canonicalize root_dir: {err}")))?;

    let mut visited_dirs = HashSet::new();
    visited_dirs.insert(canonical_root.clone());

    let mut stack = vec![(String::new(), canonical_root.clone())];
    let mut files = Vec::new();

    while let Some((rel_dir, dir_path)) = stack.pop() {
        let entries =
            std::fs::read_dir(&dir_path).map_err(|err| StorageError::Io(err.to_string()))?;

        for entry_res in entries {
            let entry = entry_res.map_err(|err| StorageError::Io(err.to_string()))?;
            let entry_path = entry.path();
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };

            let Ok(canonical) = std::fs::canonicalize(&entry_path) else {
                continue;
            };
            if !canonical.starts_with(&canonical_root) {
                continue;
            }

            let rel = if rel_dir.is_empty() {
                name
            } else {
                format!("{rel_dir}/{name}")
            };

            let Ok(meta) = std::fs::metadata(&canonical) else {
                continue;
            };
            if meta.is_dir() {
                if visited_dirs.insert(canonical.clone()) {
                    stack.push((rel, canonical));
                }
            } else if meta.is_file() {
                files.push((rel, canonical));
            }
        }
    }

    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(files)
}

fn build_storage_item(
    normalized_rel: String,
    canonical_path: &Path,
    enable_sha256: bool,
) -> Result<StorageItem, StorageError> {
    let meta =
        std::fs::metadata(canonical_path).map_err(|err| StorageError::Io(err.to_string()))?;
    let modified = meta
        .modified()
        .ok()
        .and_then(|ts| ts.duration_since(UNIX_EPOCH).ok())
        .map(|dur| Timestamp {
            seconds: i64::try_from(dur.as_secs()).unwrap_or(i64::MAX),
            nanos: i32::try_from(dur.subsec_nanos()).unwrap_or(0),
            ..Default::default()
        });

    let mut hashes = HashMap::new();
    if enable_sha256 {
        let digest = compute_file_sha256(canonical_path)?;
        hashes.insert("sha256".to_owned(), digest);
    }

    let item_id = deterministic_item_id(&normalized_rel);

    Ok(StorageItem {
        item_id,
        path: normalized_rel,
        size_bytes: meta.len(),
        modified_at: match modified {
            Some(ts) => MessageField::some(ts),
            None => MessageField::none(),
        },
        hashes: hashes.into_iter().collect(),
        ..Default::default()
    })
}

/// Stream a file through SHA-256 and return its lowercase hexadecimal digest.
pub fn compute_file_sha256(path: &Path) -> Result<String, StorageError> {
    let file = File::open(path).map_err(|err| StorageError::Io(err.to_string()))?;
    let mut reader = BufReader::with_capacity(HASH_READ_BUF_BYTES, file);
    let mut hasher = Sha256::new();
    let mut buf = [0_u8; HASH_READ_BUF_BYTES];

    loop {
        let read = reader
            .read(&mut buf)
            .map_err(|err| StorageError::Io(err.to_string()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }

    Ok(hex::encode(hasher.finalize()))
}

/// Percent-encode each segment of a normalized POSIX relative path for safe URL embedding.
pub fn encode_relative_url_path(normalized_rel_path: &str) -> String {
    normalized_rel_path
        .split('/')
        .map(|seg| utf8_percent_encode(seg, PATH_SEGMENT_ENCODE_SET).to_string())
        .collect::<Vec<_>>()
        .join("/")
}

/// Compute a hex-encoded HMAC-SHA256 signature for a direct storage URL.
pub fn sign_direct_url_token(
    signing_key: &SecretString,
    encoded_rel_path: &str,
    exp_unix: i64,
) -> Result<String, StorageError> {
    let mut mac = HmacSha256::new_from_slice(signing_key.expose().as_bytes())
        .map_err(|err| StorageError::Signing(err.to_string()))?;
    mac.update(encoded_rel_path.as_bytes());
    mac.update(b"\n");
    mac.update(exp_unix.to_string().as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

/// Verify an HMAC-SHA256 direct URL signature in constant time and check expiration.
pub fn verify_direct_url_signature(
    signing_key: &SecretString,
    encoded_rel_path: &str,
    exp_unix: i64,
    sig_hex: &str,
    now_unix: i64,
) -> bool {
    if exp_unix < now_unix {
        return false;
    }
    let Ok(sig_bytes) = hex::decode(sig_hex) else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(signing_key.expose().as_bytes()) else {
        return false;
    };
    mac.update(encoded_rel_path.as_bytes());
    mac.update(b"\n");
    mac.update(exp_unix.to_string().as_bytes());
    mac.verify_slice(&sig_bytes).is_ok()
}

fn map_storage_error(err: StorageError) -> ConnectError {
    match err {
        StorageError::PathTraversal(msg) => ConnectError::permission_denied(msg),
        StorageError::NotFound(msg) => ConnectError::not_found(msg),
        StorageError::Config(msg) => ConnectError::invalid_argument(msg),
        StorageError::Secret(e) => ConnectError::internal(e.to_string()),
        StorageError::Io(msg) => ConnectError::unavailable(msg),
        StorageError::Signing(msg) => ConnectError::internal(msg),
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

fn current_unix_seconds() -> i64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(dur.as_secs()).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_item_id_is_stable() {
        let id1 = deterministic_item_id("anime/Show/Episode 01.mkv");
        let id2 = deterministic_item_id("anime/Show/Episode 01.mkv");
        let id3 = deterministic_item_id("anime/Show/Episode 02.mkv");
        assert_eq!(id1, id2);
        assert_ne!(id1, id3);
        assert!(is_deterministic_item_id(&id1));
    }

    #[test]
    fn validate_relative_path_rejects_traversal_and_absolute_paths() {
        assert_eq!(
            validate_relative_path("anime/ep01.mkv").expect("valid"),
            "anime/ep01.mkv"
        );
        assert!(matches!(
            validate_relative_path("../secret.txt"),
            Err(StorageError::PathTraversal(_))
        ));
        assert!(matches!(
            validate_relative_path("anime/../../etc/passwd"),
            Err(StorageError::PathTraversal(_))
        ));
        assert!(matches!(
            validate_relative_path("/etc/passwd"),
            Err(StorageError::PathTraversal(_))
        ));
        assert!(matches!(
            validate_relative_path("anime\\ep01.mkv"),
            Err(StorageError::PathTraversal(_))
        ));
    }

    #[test]
    fn hmac_signature_roundtrip_and_expiry_checks() {
        let key = SecretString::new("test-hmac-signing-key");
        let encoded = encode_relative_url_path("anime/Show Name/Episode 01.mkv");
        let sig = sign_direct_url_token(&key, &encoded, 2_000_000_000).expect("sign");

        assert!(verify_direct_url_signature(
            &key,
            &encoded,
            2_000_000_000,
            &sig,
            1_900_000_000
        ));
        assert!(!verify_direct_url_signature(
            &key,
            &encoded,
            2_000_000_000,
            &sig,
            2_000_000_001
        ));
        assert!(!verify_direct_url_signature(
            &key,
            &encoded,
            2_000_000_001,
            &sig,
            1_900_000_000
        ));
        assert!(!verify_direct_url_signature(
            &SecretString::new("wrong-key"),
            &encoded,
            2_000_000_000,
            &sig,
            1_900_000_000
        ));
    }
}
