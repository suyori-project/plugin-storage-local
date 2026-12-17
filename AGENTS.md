# Repository Instructions (`plugin-storage-local`)

## Scope
Official public Suyori `PLUGIN_CATEGORY_STORAGE` plugin (`AGPL-3.0-or-later`) providing a read-only local filesystem adapter.

## Architectural Rules
- Thin mediator only: expose read-only directory listings, file metadata/hashes, and HMAC-SHA256 signed direct URLs via `suyori.plugin.v1.StoragePluginService`. Core owns media indexing and playback orchestration.
- Keep `#![forbid(unsafe_code)]` and `#![warn(missing_docs)]` on `src/lib.rs`, with zero `.unwrap()` or `.expect()` in production paths.
- Enforce strict canonical path-traversal protection on every path, prefix, item ID, and symlink so nothing outside `root_dir` can ever be accessed or listed.
- Load HMAC signing keys strictly from `file://` paths via `suyori_plugin_sdk::read_secret_file` and `SecretString`; never log or expose signing keys.
- Remain strictly protocol-generic; never reference private repositories, unofficial scrapers, or commercial debrid providers.

## Validation
Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace --locked`, and `cargo-deny check`. Sign commits with `git commit -S`.
