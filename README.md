# Suyori Local Filesystem Storage Plugin

Read-only local media filesystem storage plugin for [Suyori](https://github.com/suyori-project), licensed under `AGPL-3.0-or-later`.

`suyori-plugin-storage-local` implements `suyori.plugin.v1.PluginService` and `suyori.plugin.v1.StoragePluginService` rooted at a configured local directory. It enforces canonical path-traversal and symlink-escape protection, generates deterministic item IDs, optionally computes streaming SHA-256 file hashes, supports prefix-filtered paginated listings, and issues time-limited HMAC-SHA256 signed direct URLs.

## Configuration

| Environment Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `SUYORI_LISTEN_ADDR` | No | `0.0.0.0:8081` | ConnectRPC listen address |
| `SUYORI_STORAGE_ROOT` | Yes | — | Root directory served read-only |
| `SUYORI_STORAGE_URL_BASE` | No | `http://127.0.0.1:8081/files` | Base URL used when signing direct URLs |
| `SUYORI_STORAGE_SIGNING_KEY_FILE` | No | — | `file://` path to HMAC-SHA256 signing key secret |
| `SUYORI_STORAGE_ENABLE_SHA256` | No | `true` | Enable streaming SHA-256 file hashing |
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
