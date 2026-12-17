# Third-Party Notices

`suyori-project/plugin-storage-local` is licensed under `AGPL-3.0-or-later`.

Key upstream dependencies (audited via `deny.toml` and `cargo-deny` in CI):
- `suyori-contracts`, `suyori-plugin-sdk` (`MIT OR Apache-2.0`) — Suyori ConnectRPC v1 contracts and plugin runtime SDK
- `hmac`, `sha2`, `hex` (`MIT OR Apache-2.0`) — Streaming SHA-256 hashing and HMAC-SHA256 URL signing
- `percent-encoding`, `url`, `thiserror` (`MIT OR Apache-2.0`) — URL path encoding, URL validation, and typed errors
- `tokio`, `tracing`, `tracing-subscriber` (`MIT`) — Async runtime and structured logging
