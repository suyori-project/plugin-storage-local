//! Read-only local media filesystem storage plugin for Suyori.
//!
//! Implements `suyori.plugin.v1.PluginService`, `suyori.plugin.v1.StoragePluginService`,
//! `GET /healthz`, and an HMAC-SHA256-verified HTTP `206 Partial Content` streaming file server
//! mounted at `/files/{*path}`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod config;
pub mod fs;
pub mod http_files;
mod lifecycle;
pub mod service;
pub mod signing;

use std::sync::Arc;

use suyori_contracts::connectrpc::Router;
use suyori_contracts::suyori::plugin::v1::StoragePluginServiceExt;
use suyori_plugin_sdk::PluginServer;
use suyori_plugin_sdk::axum;

pub use crate::config::{
    DEFAULT_PAGE_SIZE, DEFAULT_URL_BASE, DEFAULT_URL_TTL_SECS, LocalStorageConfig, MAX_PAGE_SIZE,
    MAX_URL_TTL_SECS, PLUGIN_ID, StorageError,
};
pub use crate::fs::{
    compute_file_sha256, deterministic_item_id, resolve_safe_file, validate_prefix,
    validate_relative_path,
};
pub use crate::http_files::{ByteRange, RangeParseResult, content_type_for_path, parse_byte_range};
pub use crate::lifecycle::build_manifest;
pub use crate::service::LocalStoragePlugin;
pub use crate::signing::{
    encode_relative_url_path, sign_direct_url_token, verify_direct_url_signature,
};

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

/// Build an Axum router serving `GET /healthz`, HMAC-verified `/files/{*path}` byte-range
/// streaming (`GET`/`HEAD`/`OPTIONS`), and all ConnectRPC procedures.
pub fn build_axum_router(config: LocalStorageConfig) -> axum::Router {
    let plugin = LocalStoragePlugin::new(config);
    build_axum_router_from_plugin(plugin)
}

/// Build an Axum router from an existing [`LocalStoragePlugin`] handle.
pub fn build_axum_router_from_plugin(plugin: LocalStoragePlugin) -> axum::Router {
    let file_routes = http_files::build_file_routes(plugin.file_server_state());
    build_server_from_plugin(plugin).with_http_routes(file_routes)
}
