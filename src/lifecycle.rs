//! `PluginLifecycle` and manifest assembly for `storage_local`.

use std::path::Path;

use suyori_contracts::CONTRACT_VERSION;
use suyori_contracts::buffa::EnumValue;
use suyori_contracts::buffa_types::google::protobuf::{Struct, value};
use suyori_contracts::suyori::common::v1::MediaDomain;
use suyori_contracts::suyori::plugin::v1::{PluginCategory, PluginManifest};
use suyori_plugin_sdk::{ConfigValidation, HealthReport, ManifestBuilder, PluginLifecycle};
use url::Url;

use crate::config::PLUGIN_ID;
use crate::service::LocalStoragePlugin;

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
        self.manifest_ref()
    }

    async fn health_check(&self) -> HealthReport {
        let cfg = self.config();
        let root = cfg.root_dir.clone();
        let root_ok = tokio::task::spawn_blocking(move || {
            std::fs::canonicalize(&root)
                .and_then(|canon| std::fs::read_dir(&canon).map(|_| canon))
                .is_ok()
        })
        .await
        .unwrap_or(false);

        let signing_state = if cfg.signing_key.is_some() {
            "enabled"
        } else {
            "disabled"
        };

        if root_ok {
            HealthReport::healthy("local storage ready")
                .with_detail("root_accessible", "true")
                .with_detail("file_hashing_sha256", cfg.enable_sha256.to_string())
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
            if self.config().signing_key.is_none() {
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
