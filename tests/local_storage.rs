//! Integration tests for `suyori-plugin-storage-local` covering conformance, directory listing,
//! path-traversal & symlink escape rejection, SHA-256 verification, and HMAC-signed direct URLs.

use std::collections::HashMap;
#[cfg(unix)]
use std::os::unix::fs::symlink;

use http::Uri;
use sha2::{Digest, Sha256};
use suyori_contracts::buffa::MessageField;
use suyori_contracts::connectrpc::client::{ClientConfig, ServiceTransport};
use suyori_contracts::connectrpc::{ConnectRpcService, ErrorCode, Protocol};
use suyori_contracts::suyori::common::v1::PageRequest;
use suyori_contracts::suyori::plugin::v1::{
    GetStorageCapabilitiesRequest, GetStorageDirectUrlRequest, ListStorageItemsRequest,
    StatStorageItemRequest, StoragePluginServiceClient,
};
use suyori_plugin_sdk::conformance::assert_plugin_conformance;
use suyori_plugin_sdk::read_secret_file;
use suyori_plugin_storage_local::{
    LocalStorageConfig, build_router, encode_relative_url_path, verify_direct_url_signature,
};
use tempfile::TempDir;
use url::Url;

fn make_client(
    router: suyori_contracts::connectrpc::Router,
) -> StoragePluginServiceClient<
    ServiceTransport<ConnectRpcService<suyori_contracts::connectrpc::Router>>,
> {
    let transport = ServiceTransport::new(ConnectRpcService::new(router));
    let base_uri: Uri = "http://localhost".parse().expect("valid synthetic URI");
    let config = ClientConfig::new(base_uri).with_protocol(Protocol::Connect);
    StoragePluginServiceClient::new(transport, config)
}

#[tokio::test]
async fn plugin_conformance_passes() {
    let dir = TempDir::new().expect("tempdir");
    let router = build_router(LocalStorageConfig::new(dir.path()));
    assert_plugin_conformance(router)
        .await
        .expect("base plugin conformance must pass");
}

#[tokio::test]
async fn capabilities_reflect_hashing_and_signing_configuration() {
    let dir = TempDir::new().expect("tempdir");
    let key_file = dir.path().join("signing.key");
    std::fs::write(&key_file, "test-local-signing-key\n").expect("write key");

    let cfg_enabled = LocalStorageConfig::new(dir.path())
        .with_signing_key_file(&format!("file://{}", key_file.display()))
        .expect("load signing key");
    let client_enabled = make_client(build_router(cfg_enabled));
    let caps_enabled = client_enabled
        .get_storage_capabilities(GetStorageCapabilitiesRequest::default())
        .await
        .expect("GetStorageCapabilities")
        .into_view()
        .to_owned_message()
        .capabilities
        .into_option()
        .expect("capabilities");

    assert!(caps_enabled.read_only);
    assert!(caps_enabled.supports_direct_url);
    assert!(caps_enabled.supports_byte_range);
    assert!(caps_enabled.supports_file_hashing);
    assert_eq!(caps_enabled.hash_algorithms, vec!["sha256"]);

    let mut cfg_disabled = LocalStorageConfig::new(dir.path());
    cfg_disabled.enable_sha256 = false;
    let client_disabled = make_client(build_router(cfg_disabled));
    let caps_disabled = client_disabled
        .get_storage_capabilities(GetStorageCapabilitiesRequest::default())
        .await
        .expect("GetStorageCapabilities disabled")
        .into_view()
        .to_owned_message()
        .capabilities
        .into_option()
        .expect("capabilities");

    assert!(!caps_disabled.supports_direct_url);
    assert!(!caps_disabled.supports_file_hashing);
    assert!(caps_disabled.hash_algorithms.is_empty());
}

#[tokio::test]
async fn list_prefix_pagination_stat_sha256_and_hmac_signed_url() {
    let root = TempDir::new().expect("root tempdir");
    let secrets = TempDir::new().expect("secrets tempdir");

    std::fs::create_dir_all(root.path().join("anime/Series")).expect("mkdir anime");
    std::fs::create_dir_all(root.path().join("movies")).expect("mkdir movies");

    let ep1_bytes = b"episode-one-payload-bytes";
    let ep2_bytes = b"episode-two-payload-bytes-longer";
    let movie_bytes = b"feature-film-bytes";

    std::fs::write(root.path().join("anime/Series/Episode 01.mkv"), ep1_bytes).expect("write ep1");
    std::fs::write(root.path().join("anime/Series/Episode 02.mkv"), ep2_bytes).expect("write ep2");
    std::fs::write(root.path().join("movies/Film.2024.mkv"), movie_bytes).expect("write movie");

    let key_path = secrets.path().join("hmac.key");
    std::fs::write(&key_path, "test-hmac-signing-key\n").expect("write key");
    let key_uri = format!("file://{}", key_path.display());

    let mut cfg = LocalStorageConfig::new(root.path())
        .with_signing_key_file(&key_uri)
        .expect("load signing key");
    cfg.url_base = "https://media.example.invalid/files".into();

    let client = make_client(build_router(cfg));

    // 1. Paginated full listing (page_size = 2 across 3 files).
    let page1 = client
        .list_storage_items(ListStorageItemsRequest {
            prefix: String::new(),
            page: MessageField::some(PageRequest {
                page_size: 2,
                page_token: String::new(),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .expect("list page 1")
        .into_view()
        .to_owned_message();
    assert_eq!(page1.items.len(), 2);
    let page1_meta = page1.page.into_option().expect("page1 meta");
    assert_eq!(page1_meta.total_size, Some(3));
    assert!(!page1_meta.next_page_token.is_empty());

    let page2 = client
        .list_storage_items(ListStorageItemsRequest {
            prefix: String::new(),
            page: MessageField::some(PageRequest {
                page_size: 2,
                page_token: page1_meta.next_page_token,
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .expect("list page 2")
        .into_view()
        .to_owned_message();
    assert_eq!(page2.items.len(), 1);
    let page2_meta = page2.page.into_option().expect("page2 meta");
    assert!(page2_meta.next_page_token.is_empty());

    // 2. Prefix filtering returns only matching items.
    let anime_only = client
        .list_storage_items(ListStorageItemsRequest {
            prefix: "anime/".into(),
            ..Default::default()
        })
        .await
        .expect("list anime prefix")
        .into_view()
        .to_owned_message();
    assert_eq!(anime_only.items.len(), 2);
    assert_eq!(anime_only.items[0].path, "anime/Series/Episode 01.mkv");
    assert_eq!(anime_only.items[1].path, "anime/Series/Episode 02.mkv");

    let ep1_id = anime_only.items[0].item_id.clone();

    // 3. StatStorageItem verifies exact size_bytes, modified_at, and SHA-256 hash.
    let stat_resp = client
        .stat_storage_item(StatStorageItemRequest {
            item_id: ep1_id.clone(),
            ..Default::default()
        })
        .await
        .expect("StatStorageItem")
        .into_view()
        .to_owned_message();
    let item = stat_resp.item.into_option().expect("item set");
    assert_eq!(item.item_id, ep1_id);
    assert_eq!(item.path, "anime/Series/Episode 01.mkv");
    assert_eq!(item.size_bytes, ep1_bytes.len() as u64);
    assert!(item.modified_at.is_set());

    let expected_sha256 = hex::encode(Sha256::digest(ep1_bytes));
    assert_eq!(
        item.hashes.get("sha256").map(String::as_str),
        Some(expected_sha256.as_str())
    );

    // 4. GetStorageDirectUrl issues a valid HMAC-SHA256 signed time-limited URL.
    let url_resp = client
        .get_storage_direct_url(GetStorageDirectUrlRequest {
            item_id: ep1_id,
            ttl_seconds: 600,
            ..Default::default()
        })
        .await
        .expect("GetStorageDirectUrl")
        .into_view()
        .to_owned_message();

    let expires_at = url_resp.expires_at.into_option().expect("expires_at");
    let parsed = Url::parse(&url_resp.url).expect("valid signed URL");
    assert_eq!(parsed.scheme(), "https");
    assert_eq!(parsed.host_str(), Some("media.example.invalid"));
    assert_eq!(parsed.path(), "/files/anime/Series/Episode%2001.mkv");

    let query: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
    let exp_q: i64 = query["exp"].parse().expect("numeric exp");
    let sig_q = &query["sig"];
    assert_eq!(exp_q, expires_at.seconds);

    let key = read_secret_file(&key_uri).expect("read key");
    let encoded_rel = encode_relative_url_path("anime/Series/Episode 01.mkv");
    assert!(verify_direct_url_signature(
        &key,
        &encoded_rel,
        exp_q,
        sig_q,
        exp_q - 600
    ));
    assert!(!verify_direct_url_signature(
        &key,
        &encoded_rel,
        exp_q,
        sig_q,
        exp_q + 1
    ));
}

#[tokio::test]
async fn rejects_path_traversal_and_escaping_symlinks() {
    let root = TempDir::new().expect("root tempdir");
    let outside = TempDir::new().expect("outside tempdir");

    let secret_outside = outside.path().join("outside-secret.mkv");
    std::fs::write(&secret_outside, b"do-not-expose").expect("write outside");
    std::fs::write(root.path().join("legit.mkv"), b"allowed").expect("write legit");

    #[cfg(unix)]
    symlink(&secret_outside, root.path().join("escaped-link.mkv")).expect("create escape symlink");

    let client = make_client(build_router(LocalStorageConfig::new(root.path())));

    // 1. Escaping symlink must NOT appear in ListStorageItems.
    let listed = client
        .list_storage_items(ListStorageItemsRequest::default())
        .await
        .expect("list")
        .into_view()
        .to_owned_message();
    assert_eq!(listed.items.len(), 1);
    assert_eq!(listed.items[0].path, "legit.mkv");

    // 2. Prefix with `..` rejected with PermissionDenied.
    let prefix_err = client
        .list_storage_items(ListStorageItemsRequest {
            prefix: "../outside".into(),
            ..Default::default()
        })
        .await
        .expect_err("traversal prefix must fail");
    assert_eq!(prefix_err.code, ErrorCode::PermissionDenied);

    // 3. StatStorageItem with `..` or absolute path rejected with PermissionDenied.
    let stat_dotdot_err = client
        .stat_storage_item(StatStorageItemRequest {
            item_id: "../outside-secret.mkv".into(),
            ..Default::default()
        })
        .await
        .expect_err(".. stat must fail");
    assert_eq!(stat_dotdot_err.code, ErrorCode::PermissionDenied);

    let stat_abs_err = client
        .stat_storage_item(StatStorageItemRequest {
            item_id: secret_outside.display().to_string(),
            ..Default::default()
        })
        .await
        .expect_err("absolute path stat must fail");
    assert_eq!(stat_abs_err.code, ErrorCode::PermissionDenied);

    // 4. StatStorageItem targeting an escaping symlink rejected with PermissionDenied.
    #[cfg(unix)]
    {
        let symlink_err = client
            .stat_storage_item(StatStorageItemRequest {
                item_id: "escaped-link.mkv".into(),
                ..Default::default()
            })
            .await
            .expect_err("escaping symlink stat must fail");
        assert_eq!(symlink_err.code, ErrorCode::PermissionDenied);
    }
}
