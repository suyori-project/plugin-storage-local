//! Integration tests for `suyori-plugin-storage-local` covering SDK conformance, `/healthz`,
//! live TCP HTTP `206 Partial Content` streaming (standalone and nested under
//! `/plugins/storage_local`), HMAC-SHA256 verification, CORS, SHA-256 caching, and path-traversal
//! / symlink-escape rejection.

use std::collections::HashMap;
#[cfg(unix)]
use std::os::unix::fs::symlink;

use http::Uri;
use reqwest::header::{
    ACCEPT_RANGES, ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS,
    ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_EXPOSE_HEADERS, CONTENT_LENGTH, CONTENT_RANGE,
    CONTENT_TYPE, RANGE,
};
use sha2::{Digest, Sha256};
use suyori_contracts::buffa::MessageField;
use suyori_contracts::connectrpc::client::{ClientConfig, ServiceTransport};
use suyori_contracts::connectrpc::{ConnectRpcService, ErrorCode, Protocol};
use suyori_contracts::suyori::common::v1::PageRequest;
use suyori_contracts::suyori::plugin::v1::{
    GetStorageCapabilitiesRequest, GetStorageDirectUrlRequest, ListStorageItemsRequest,
    StatStorageItemRequest, StoragePluginServiceClient,
};
use suyori_plugin_sdk::axum;
use suyori_plugin_sdk::conformance::{
    assert_plugin_conformance, assert_plugin_conformance_tcp, assert_plugin_conformance_uri,
};
use suyori_plugin_sdk::{bind_axum, build_http_client, read_secret_file};
use suyori_plugin_storage_local::{
    LocalStorageConfig, LocalStoragePlugin, build_axum_router, build_router,
    build_server_from_plugin, encode_relative_url_path, sign_direct_url_token,
    verify_direct_url_signature,
};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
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

async fn send_raw_http_status(addr: std::net::SocketAddr, request_target: &str) -> u16 {
    let mut stream = TcpStream::connect(addr).await.expect("connect raw TCP");
    let req = format!("GET {request_target} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.expect("write raw");
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf).await;
    let text = String::from_utf8_lossy(&buf);
    text.lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .expect("HTTP status code")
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
async fn capabilities_default_sha256_off_and_opt_in_works() {
    let dir = TempDir::new().expect("tempdir");
    let key_file = dir.path().join("signing.key");
    std::fs::write(&key_file, "test-local-signing-key\n").expect("write key");

    // Default config: SHA-256 hashing is opt-in (false) and signing is off.
    let default_client = make_client(build_router(LocalStorageConfig::new(dir.path())));
    let caps_default = default_client
        .get_storage_capabilities(GetStorageCapabilitiesRequest::default())
        .await
        .expect("GetStorageCapabilities default")
        .into_view()
        .to_owned_message()
        .capabilities
        .into_option()
        .expect("capabilities");

    assert!(caps_default.read_only);
    assert!(!caps_default.supports_direct_url);
    assert!(caps_default.supports_byte_range);
    assert!(!caps_default.supports_file_hashing);
    assert!(caps_default.hash_algorithms.is_empty());

    // Opt-in SHA-256 + signing key enabled.
    let cfg_enabled = LocalStorageConfig::new(dir.path())
        .with_sha256(true)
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
}

#[tokio::test]
async fn list_prefix_pagination_cached_sha256_and_hmac_signed_url() {
    let root = TempDir::new().expect("root tempdir");
    let secrets = TempDir::new().expect("secrets tempdir");

    std::fs::create_dir_all(root.path().join("anime/Series")).expect("mkdir anime");
    std::fs::create_dir_all(root.path().join("movies")).expect("mkdir movies");

    let ep1_bytes = b"episode-one-payload-bytes";
    let ep2_bytes = b"episode-two-payload-bytes-longer";
    let movie_bytes = b"feature-film-bytes";

    let ep1_path = root.path().join("anime/Series/Episode 01.mkv");
    std::fs::write(&ep1_path, ep1_bytes).expect("write ep1");
    std::fs::write(root.path().join("anime/Series/Episode 02.mkv"), ep2_bytes).expect("write ep2");
    std::fs::write(root.path().join("movies/Film.2024.mkv"), movie_bytes).expect("write movie");

    let key_path = secrets.path().join("hmac.key");
    std::fs::write(&key_path, "test-hmac-signing-key\n").expect("write key");
    let key_uri = format!("file://{}", key_path.display());

    let mut cfg = LocalStorageConfig::new(root.path())
        .with_sha256(true)
        .with_signing_key_file(&key_uri)
        .expect("load signing key");
    cfg.url_base = "https://media.example.invalid/files".into();

    let plugin = LocalStoragePlugin::new(cfg);
    let client = make_client(build_server_from_plugin(plugin.clone()).into_router());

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
    assert_eq!(plugin.sha256_computation_count(), 3);

    // 2. Repeated prefix listing + StatStorageItem hit the SHA-256 cache (zero re-hashing!).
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
    assert_eq!(item.size_bytes, ep1_bytes.len() as u64);
    assert!(item.modified_at.is_set());

    let expected_sha256 = hex::encode(Sha256::digest(ep1_bytes));
    assert_eq!(
        item.hashes.get("sha256").map(String::as_str),
        Some(expected_sha256.as_str())
    );
    assert_eq!(
        plugin.sha256_computation_count(),
        3,
        "repeated List/Stat must reuse cached SHA-256 digests"
    );

    // 3. Modifying file size invalidates cache entry and recomputes new SHA-256.
    let updated_bytes = b"episode-one-payload-bytes-updated-v2";
    std::fs::write(&ep1_path, updated_bytes).expect("rewrite ep1");
    let stat_updated = client
        .stat_storage_item(StatStorageItemRequest {
            item_id: ep1_id.clone(),
            ..Default::default()
        })
        .await
        .expect("StatStorageItem after modify")
        .into_view()
        .to_owned_message()
        .item
        .into_option()
        .expect("item");
    assert_eq!(
        stat_updated.hashes.get("sha256").map(String::as_str),
        Some(hex::encode(Sha256::digest(updated_bytes)).as_str())
    );
    assert_eq!(plugin.sha256_computation_count(), 4);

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
}

#[tokio::test]
async fn live_tcp_signed_http_206_range_streaming_cors_and_security() {
    let root = TempDir::new().expect("root tempdir");
    let outside = TempDir::new().expect("outside tempdir");
    let secrets = TempDir::new().expect("secrets tempdir");

    std::fs::create_dir_all(root.path().join("anime/Show")).expect("mkdir");
    let payload: Vec<u8> = (0_u8..=255).cycle().take(2048).collect();
    std::fs::write(root.path().join("anime/Show/Episode 01.mp4"), &payload).expect("write video");
    std::fs::write(root.path().join("anime/Show/en.vtt"), b"WEBVTT\n\n").expect("write vtt");

    let outside_file = outside.path().join("secret.txt");
    std::fs::write(&outside_file, b"top-secret-outside").expect("write outside");
    #[cfg(unix)]
    symlink(&outside_file, root.path().join("escape.mp4")).expect("symlink");

    let key_path = secrets.path().join("hmac.key");
    std::fs::write(&key_path, "live-http-206-signing-secret\n").expect("write key");
    let key_uri = format!("file://{}", key_path.display());

    // Bind an ephemeral TCP port first, then build router with matching url_base.
    let probe_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("ephemeral bind");
    let addr = probe_listener.local_addr().expect("addr");
    drop(probe_listener);

    let mut cfg = LocalStorageConfig::new(root.path())
        .with_signing_key_file(&key_uri)
        .expect("load signing key");
    cfg.url_base = format!("http://{addr}/files");

    let bound = bind_axum(addr, build_axum_router(cfg))
        .await
        .expect("bind axum");
    let actual_addr = bound.local_addr();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let _ = bound
            .serve_until(async move {
                let _ = rx.await;
            })
            .await;
    });

    // 1. Live TCP conformance + /healthz check.
    assert_plugin_conformance_tcp(actual_addr)
        .await
        .expect("TCP conformance");

    let http = reqwest::Client::new();
    let health = http
        .get(format!("http://{actual_addr}/healthz"))
        .send()
        .await
        .expect("GET /healthz");
    assert_eq!(health.status(), reqwest::StatusCode::OK);

    // 2. ConnectRPC over live TCP: ListStorageItems -> GetStorageDirectUrl.
    let base_uri: Uri = format!("http://{actual_addr}").parse().expect("uri");
    let transport = build_http_client(&base_uri).expect("http client");
    let rpc_client = StoragePluginServiceClient::new(
        transport,
        ClientConfig::new(base_uri).with_protocol(Protocol::Connect),
    );

    let listed = rpc_client
        .list_storage_items(ListStorageItemsRequest::default())
        .await
        .expect("ListStorageItems")
        .into_view()
        .to_owned_message();
    let mp4_item = listed
        .items
        .iter()
        .find(|i| i.path == "anime/Show/Episode 01.mp4")
        .expect("mp4 listed");
    assert!(
        mp4_item.hashes.is_empty(),
        "default config must not eagerly hash files"
    );

    let direct = rpc_client
        .get_storage_direct_url(GetStorageDirectUrlRequest {
            item_id: mp4_item.item_id.clone(),
            ttl_seconds: 600,
            ..Default::default()
        })
        .await
        .expect("GetStorageDirectUrl")
        .into_view()
        .to_owned_message();

    // 3. Full GET -> 200 OK, exact bytes, accurate Content-Type, Accept-Ranges, CORS headers.
    let full_resp = http.get(&direct.url).send().await.expect("GET full");
    assert_eq!(full_resp.status(), reqwest::StatusCode::OK);
    assert_eq!(
        full_resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("video/mp4")
    );
    assert_eq!(
        full_resp
            .headers()
            .get(ACCEPT_RANGES)
            .and_then(|v| v.to_str().ok()),
        Some("bytes")
    );
    assert_eq!(
        full_resp
            .headers()
            .get(ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("*")
    );
    assert_eq!(
        full_resp
            .headers()
            .get(ACCESS_CONTROL_ALLOW_METHODS)
            .and_then(|v| v.to_str().ok()),
        Some("GET, HEAD, OPTIONS")
    );
    assert_eq!(
        full_resp
            .headers()
            .get(ACCESS_CONTROL_ALLOW_HEADERS)
            .and_then(|v| v.to_str().ok()),
        Some("Range")
    );
    assert_eq!(
        full_resp
            .headers()
            .get(ACCESS_CONTROL_EXPOSE_HEADERS)
            .and_then(|v| v.to_str().ok()),
        Some("Content-Range, Accept-Ranges, Content-Length, Content-Type")
    );
    let full_bytes = full_resp.bytes().await.expect("body");
    assert_eq!(full_bytes.as_ref(), payload.as_slice());

    // 4. Range GET bytes=10-25 -> 206 Partial Content, exact Content-Range & 16 bytes.
    let range_resp = http
        .get(&direct.url)
        .header(RANGE, "bytes=10-25")
        .send()
        .await
        .expect("GET range");
    assert_eq!(range_resp.status(), reqwest::StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        range_resp
            .headers()
            .get(CONTENT_RANGE)
            .and_then(|v| v.to_str().ok()),
        Some("bytes 10-25/2048")
    );
    assert_eq!(
        range_resp
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()),
        Some("16")
    );
    let range_bytes = range_resp.bytes().await.expect("range body");
    assert_eq!(range_bytes.len(), 16);
    assert_eq!(range_bytes.as_ref(), &payload[10..=25]);

    // 5. Suffix range bytes=-12 -> 206 Partial Content.
    let suffix_resp = http
        .get(&direct.url)
        .header(RANGE, "bytes=-12")
        .send()
        .await
        .expect("GET suffix range");
    assert_eq!(suffix_resp.status(), reqwest::StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        suffix_resp
            .headers()
            .get(CONTENT_RANGE)
            .and_then(|v| v.to_str().ok()),
        Some("bytes 2036-2047/2048")
    );
    assert_eq!(
        suffix_resp.bytes().await.expect("suffix body").as_ref(),
        &payload[2036..2048]
    );

    // 6. Invalid range -> 416 Range Not Satisfiable.
    let bad_range = http
        .get(&direct.url)
        .header(RANGE, "bytes=5000-6000")
        .send()
        .await
        .expect("GET bad range");
    assert_eq!(
        bad_range.status(),
        reqwest::StatusCode::RANGE_NOT_SATISFIABLE
    );
    assert_eq!(
        bad_range
            .headers()
            .get(CONTENT_RANGE)
            .and_then(|v| v.to_str().ok()),
        Some("bytes */2048")
    );

    // 7. HEAD -> 200 OK, Accept-Ranges: bytes, Content-Length: 2048, empty body.
    let head_resp = http.head(&direct.url).send().await.expect("HEAD");
    assert_eq!(head_resp.status(), reqwest::StatusCode::OK);
    assert_eq!(
        head_resp
            .headers()
            .get(ACCEPT_RANGES)
            .and_then(|v| v.to_str().ok()),
        Some("bytes")
    );
    assert_eq!(
        head_resp
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()),
        Some("2048")
    );
    assert!(head_resp.bytes().await.expect("head body").is_empty());

    // 8. OPTIONS CORS preflight -> 204 No Content.
    let opt_resp = http
        .request(
            reqwest::Method::OPTIONS,
            format!("http://{actual_addr}/files/anime/Show/Episode%2001.mp4"),
        )
        .send()
        .await
        .expect("OPTIONS");
    assert_eq!(opt_resp.status(), reqwest::StatusCode::NO_CONTENT);
    assert_eq!(
        opt_resp
            .headers()
            .get(ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("*")
    );

    // 9. Tampered sig -> 403 Forbidden.
    let tampered = format!("{}00", &direct.url[..direct.url.len() - 2]);
    let tampered_resp = http.get(&tampered).send().await.expect("GET tampered");
    assert_eq!(tampered_resp.status(), reqwest::StatusCode::FORBIDDEN);

    // 10. Missing signature -> 403 Forbidden.
    let unsigned_resp = http
        .get(format!(
            "http://{actual_addr}/files/anime/Show/Episode%2001.mp4"
        ))
        .send()
        .await
        .expect("GET unsigned");
    assert_eq!(unsigned_resp.status(), reqwest::StatusCode::FORBIDDEN);

    // 11. Expired `expires` timestamp -> 403 Forbidden.
    let key = read_secret_file(&key_uri).expect("key");
    let encoded_rel = encode_relative_url_path("anime/Show/Episode 01.mp4");
    let expired_ts = 1_000_000_000_i64;
    let expired_sig = sign_direct_url_token(&key, &encoded_rel, expired_ts).expect("sign expired");
    let expired_resp = http
        .get(format!(
            "http://{actual_addr}/files/{encoded_rel}?expires={expired_ts}&sig={expired_sig}"
        ))
        .send()
        .await
        .expect("GET expired");
    assert_eq!(expired_resp.status(), reqwest::StatusCode::FORBIDDEN);

    // 12. Valid `?expires=<future>&sig=<hex>` also succeeds (interoperable with `?exp=`).
    let future_ts = 4_000_000_000_i64;
    let future_sig = sign_direct_url_token(&key, &encoded_rel, future_ts).expect("sign future");
    let valid_expires_resp = http
        .head(format!(
            "http://{actual_addr}/files/{encoded_rel}?expires={future_ts}&sig={future_sig}"
        ))
        .send()
        .await
        .expect("HEAD valid expires");
    assert_eq!(valid_expires_resp.status(), reqwest::StatusCode::OK);

    // 13. Path traversal (`../` raw TCP and `%2e%2e`) -> 403/400.
    let raw_traversal_status = send_raw_http_status(actual_addr, "/files/../secret.txt").await;
    assert!(
        matches!(raw_traversal_status, 400 | 403),
        "raw ../ traversal returned {raw_traversal_status}"
    );
    let encoded_traversal_status =
        send_raw_http_status(actual_addr, "/files/%2e%2e/secret.txt").await;
    assert!(
        matches!(encoded_traversal_status, 400 | 403),
        "encoded %2e%2e traversal returned {encoded_traversal_status}"
    );

    // 14. Escaping symlink even with valid signature -> 403 Forbidden.
    #[cfg(unix)]
    {
        let sym_sig = sign_direct_url_token(&key, "escape.mp4", future_ts).expect("sign sym");
        let sym_resp = http
            .get(format!(
                "http://{actual_addr}/files/escape.mp4?exp={future_ts}&sig={sym_sig}"
            ))
            .send()
            .await
            .expect("GET escaping symlink");
        assert_eq!(sym_resp.status(), reqwest::StatusCode::FORBIDDEN);
    }

    let _ = tx.send(());
    let _ = server.await;
}

#[tokio::test]
async fn nested_under_plugin_runner_prefix_serves_rpc_healthz_and_206_files() {
    let root = TempDir::new().expect("root tempdir");
    let secrets = TempDir::new().expect("secrets tempdir");
    let payload: Vec<u8> = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".to_vec();
    std::fs::write(root.path().join("sample.mkv"), &payload).expect("write mkv");

    let key_path = secrets.path().join("hmac.key");
    std::fs::write(&key_path, "nested-runner-signing-key\n").expect("write key");
    let key_uri = format!("file://{}", key_path.display());

    let probe_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("ephemeral bind");
    let addr = probe_listener.local_addr().expect("addr");
    drop(probe_listener);

    let mut cfg = LocalStorageConfig::new(root.path())
        .with_signing_key_file(&key_uri)
        .expect("load signing key");
    cfg.url_base = format!("http://{addr}/plugins/storage_local/files");

    let multiplexed = axum::Router::new().nest("/plugins/storage_local", build_axum_router(cfg));
    let bound = bind_axum(addr, multiplexed).await.expect("bind nested");
    let actual_addr = bound.local_addr();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let _ = bound
            .serve_until(async move {
                let _ = rx.await;
            })
            .await;
    });

    let plugin_uri: Uri = format!("http://{actual_addr}/plugins/storage_local")
        .parse()
        .expect("uri");
    assert_plugin_conformance_uri(&plugin_uri)
        .await
        .expect("nested conformance must pass");

    let http = reqwest::Client::new();
    let health = http
        .get(format!(
            "http://{actual_addr}/plugins/storage_local/healthz"
        ))
        .send()
        .await
        .expect("nested healthz");
    assert_eq!(health.status(), reqwest::StatusCode::OK);

    let transport = build_http_client(&plugin_uri).expect("http client");
    let rpc_client = StoragePluginServiceClient::new(
        transport,
        ClientConfig::new(plugin_uri).with_protocol(Protocol::Connect),
    );
    let listed = rpc_client
        .list_storage_items(ListStorageItemsRequest::default())
        .await
        .expect("nested list")
        .into_view()
        .to_owned_message();
    assert_eq!(listed.items.len(), 1);

    let direct = rpc_client
        .get_storage_direct_url(GetStorageDirectUrlRequest {
            item_id: listed.items[0].item_id.clone(),
            ttl_seconds: 300,
            ..Default::default()
        })
        .await
        .expect("nested direct url")
        .into_view()
        .to_owned_message();
    assert!(
        direct
            .url
            .contains("/plugins/storage_local/files/sample.mkv")
    );

    let range_resp = http
        .get(&direct.url)
        .header(RANGE, "bytes=10-25")
        .send()
        .await
        .expect("nested range GET");
    assert_eq!(range_resp.status(), reqwest::StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        range_resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("video/x-matroska")
    );
    assert_eq!(
        range_resp
            .headers()
            .get(CONTENT_RANGE)
            .and_then(|v| v.to_str().ok()),
        Some("bytes 10-25/46")
    );
    assert_eq!(
        range_resp.bytes().await.expect("bytes").as_ref(),
        &payload[10..=25]
    );

    let _ = tx.send(());
    let _ = server.await;
}

#[tokio::test]
async fn unsigned_dev_mode_serves_files_and_still_rejects_traversal() {
    let root = TempDir::new().expect("root tempdir");
    std::fs::write(root.path().join("subs.ass"), b"[Script Info]\n").expect("write ass");

    let bound = bind_axum(
        "127.0.0.1:0".parse().expect("addr"),
        build_axum_router(LocalStorageConfig::new(root.path())),
    )
    .await
    .expect("bind");
    let addr = bound.local_addr();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let _ = bound
            .serve_until(async move {
                let _ = rx.await;
            })
            .await;
    });

    let http = reqwest::Client::new();
    let ok = http
        .get(format!("http://{addr}/files/subs.ass"))
        .send()
        .await
        .expect("GET unsigned dev");
    assert_eq!(ok.status(), reqwest::StatusCode::OK);
    assert_eq!(
        ok.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(ok.bytes().await.expect("body").as_ref(), b"[Script Info]\n");

    let traversal_status = send_raw_http_status(addr, "/files/../etc/passwd").await;
    assert!(matches!(traversal_status, 400 | 403));

    let _ = tx.send(());
    let _ = server.await;
}

#[tokio::test]
async fn rejects_path_traversal_and_escaping_symlinks_on_rpcs() {
    let root = TempDir::new().expect("root tempdir");
    let outside = TempDir::new().expect("outside tempdir");

    let secret_outside = outside.path().join("outside-secret.mkv");
    std::fs::write(&secret_outside, b"do-not-expose").expect("write outside");
    std::fs::write(root.path().join("legit.mkv"), b"allowed").expect("write legit");

    #[cfg(unix)]
    symlink(&secret_outside, root.path().join("escaped-link.mkv")).expect("create escape symlink");

    let client = make_client(build_router(LocalStorageConfig::new(root.path())));

    let listed = client
        .list_storage_items(ListStorageItemsRequest::default())
        .await
        .expect("list")
        .into_view()
        .to_owned_message();
    assert_eq!(listed.items.len(), 1);
    assert_eq!(listed.items[0].path, "legit.mkv");

    let prefix_err = client
        .list_storage_items(ListStorageItemsRequest {
            prefix: "../outside".into(),
            ..Default::default()
        })
        .await
        .expect_err("traversal prefix must fail");
    assert_eq!(prefix_err.code, ErrorCode::PermissionDenied);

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
