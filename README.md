# Suyori Local Filesystem Storage Plugin

Read-only local media filesystem storage plugin for [Suyori](https://github.com/suyori-project), licensed under `AGPL-3.0-or-later`.

`suyori-plugin-storage-local` implements `suyori.plugin.v1.PluginService`, `suyori.plugin.v1.StoragePluginService`, an HTTP `GET /healthz` probe, and an HMAC-SHA256-verified HTTP `206 Partial Content` streaming file server at `/files/{*path}` rooted at a configured directory. It enforces canonical path-traversal and symlink-escape protection on both RPCs and HTTP requests, generates deterministic item IDs, provides opt-in `(path, size, mtime)`-cached SHA-256 hashing, supports prefix-filtered paginated listings, and issues time-limited HMAC-SHA256 signed direct URLs with CORS headers for browser playback and seeking.

## Configuration

| Environment Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `SUYORI_LISTEN_ADDR` | No | `0.0.0.0:8081` | Axum + ConnectRPC + `/files` listen address |
| `SUYORI_STORAGE_ROOT` | Yes | — | Root directory served read-only |
| `SUYORI_STORAGE_URL_BASE` | No | `http://127.0.0.1:8081/files` | Base URL used when signing direct URLs |
| `SUYORI_STORAGE_SIGNING_KEY_FILE` | No | — | `file://` path to HMAC-SHA256 signing key secret (when set, `/files/{*path}` strictly requires valid unexpired signatures) |
| `SUYORI_STORAGE_ENABLE_SHA256` | No | `false` | Opt-in `(path, size, mtime)`-cached streaming SHA-256 hashing |
| `SUYORI_STORAGE_DEFAULT_URL_TTL_SECS` | No | `3600` | Default signed URL lifetime in seconds |
| `SUYORI_STORAGE_MAX_URL_TTL_SECS` | No | `86400` | Maximum allowed signed URL lifetime in seconds |

## Related Documentation

- Operator setup and plugin architecture: [`suyori-project/docs`](https://github.com/suyori-project/docs)
- Plugin wire contracts (`source.proto`, `plugin.proto`): [`suyori-project/contracts`](https://github.com/suyori-project/contracts)
- Contribution guidelines: [`CONTRIBUTING.md`](https://github.com/suyori-project/.github/blob/main/CONTRIBUTING.md)

## Building and Testing

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
```
