//! ConnectRPC `StoragePluginService` implementation for `storage_local`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use suyori_contracts::buffa::MessageField;
use suyori_contracts::buffa_types::google::protobuf::Timestamp;
use suyori_contracts::connectrpc::{
    ConnectError, Encodable, RequestContext, Response, ServiceRequest, ServiceResult,
};
use suyori_contracts::suyori::common::v1::PageResponse;
use suyori_contracts::suyori::plugin::v1::{
    GetStorageCapabilitiesRequest, GetStorageCapabilitiesResponse, GetStorageDirectUrlRequest,
    GetStorageDirectUrlResponse, ListStorageItemsRequest, ListStorageItemsResponse, PluginManifest,
    StatStorageItemRequest, StatStorageItemResponse, StorageCapabilities, StorageItem,
    StoragePluginService,
};
use tokio::sync::RwLock;

use crate::config::{LocalStorageConfig, StorageError};
use crate::fs::{
    Sha256Cache, build_storage_item, deterministic_item_id, is_deterministic_item_id,
    resolve_safe_file, validate_prefix, walk_safe_files,
};
use crate::http_files::FileServerState;
use crate::lifecycle::build_manifest;
use crate::signing::{current_unix_seconds, encode_relative_url_path, sign_direct_url_token};

#[derive(Debug)]
struct Inner {
    config: LocalStorageConfig,
    manifest: PluginManifest,
    /// Maps deterministic `item_id` -> normalized POSIX relative path.
    id_index: RwLock<HashMap<String, String>>,
    /// In-memory `(canonical_path, size, mtime_nanos)` SHA-256 digest cache.
    hash_cache: Arc<Sha256Cache>,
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
                hash_cache: Arc::new(Sha256Cache::default()),
            }),
        }
    }

    /// Return the total number of full-file SHA-256 hash computations performed (cache misses).
    pub fn sha256_computation_count(&self) -> u64 {
        self.inner.hash_cache.computation_count()
    }

    pub(crate) fn config(&self) -> &LocalStorageConfig {
        &self.inner.config
    }

    pub(crate) fn manifest_ref(&self) -> &PluginManifest {
        &self.inner.manifest
    }

    pub(crate) fn file_server_state(&self) -> FileServerState {
        FileServerState {
            root_dir: self.inner.config.root_dir.clone(),
            signing_key: self.inner.config.signing_key.clone(),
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
        let hash_cache = Arc::clone(&self.inner.hash_cache);
        let page_slice = filtered[start..end].to_vec();

        let items = tokio::task::spawn_blocking(move || {
            let mut out = Vec::with_capacity(page_slice.len());
            for (rel, canonical) in page_slice {
                out.push(build_storage_item(
                    rel,
                    &canonical,
                    enable_sha256,
                    &hash_cache,
                )?);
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
        let hash_cache = Arc::clone(&self.inner.hash_cache);
        let item = tokio::task::spawn_blocking(move || {
            build_storage_item(rel, &canonical, enable_sha256, &hash_cache)
        })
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
