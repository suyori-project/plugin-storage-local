//! Canonical filesystem containment, directory walking, and `(path, size, mtime)`-cached SHA-256.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufReader, ErrorKind, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

use sha2::{Digest, Sha256};
use suyori_contracts::buffa::MessageField;
use suyori_contracts::buffa_types::google::protobuf::Timestamp;
use suyori_contracts::suyori::plugin::v1::StorageItem;

use crate::config::StorageError;

const ITEM_ID_PREFIX: &str = "loc_";
const HASH_READ_BUF_BYTES: usize = 64 * 1024;
const MAX_HASH_CACHE_ENTRIES: usize = 16_384;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct HashCacheKey {
    canonical_path: PathBuf,
    size_bytes: u64,
    mtime_nanos: u128,
}

/// Bounded in-memory SHA-256 digest cache keyed by `(canonical_path, size_bytes, mtime_nanos)`.
#[derive(Debug, Default)]
pub(crate) struct Sha256Cache {
    entries: RwLock<HashMap<HashCacheKey, String>>,
    computations: AtomicU64,
}

impl Sha256Cache {
    pub(crate) fn get_or_compute(
        &self,
        canonical_path: &Path,
        size_bytes: u64,
        mtime_nanos: u128,
    ) -> Result<String, StorageError> {
        let key = HashCacheKey {
            canonical_path: canonical_path.to_path_buf(),
            size_bytes,
            mtime_nanos,
        };

        if let Ok(guard) = self.entries.read()
            && let Some(cached) = guard.get(&key)
        {
            return Ok(cached.clone());
        }

        let digest = compute_file_sha256(canonical_path)?;
        self.computations.fetch_add(1, Ordering::Relaxed);

        if let Ok(mut guard) = self.entries.write() {
            if guard.len() >= MAX_HASH_CACHE_ENTRIES {
                guard.clear();
            }
            guard.insert(key, digest.clone());
        }

        Ok(digest)
    }

    pub(crate) fn computation_count(&self) -> u64 {
        self.computations.load(Ordering::Relaxed)
    }
}

/// Compute the deterministic `item_id` for a normalized POSIX relative path.
pub fn deterministic_item_id(normalized_rel_path: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"suyori:storage_local:v1\0");
    hasher.update(normalized_rel_path.as_bytes());
    format!("{ITEM_ID_PREFIX}{}", hex::encode(hasher.finalize()))
}

pub(crate) fn is_deterministic_item_id(candidate: &str) -> bool {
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

pub(crate) fn walk_safe_files(root_dir: &Path) -> Result<Vec<(String, PathBuf)>, StorageError> {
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

pub(crate) fn build_storage_item(
    normalized_rel: String,
    canonical_path: &Path,
    enable_sha256: bool,
    hash_cache: &Sha256Cache,
) -> Result<StorageItem, StorageError> {
    let meta =
        std::fs::metadata(canonical_path).map_err(|err| StorageError::Io(err.to_string()))?;
    let modified_dur = meta
        .modified()
        .ok()
        .and_then(|ts| ts.duration_since(UNIX_EPOCH).ok());
    let modified = modified_dur.map(|dur| Timestamp {
        seconds: i64::try_from(dur.as_secs()).unwrap_or(i64::MAX),
        nanos: i32::try_from(dur.subsec_nanos()).unwrap_or(0),
        ..Default::default()
    });

    let size_bytes = meta.len();
    let mut hashes = HashMap::new();
    if enable_sha256 {
        let mtime_nanos = modified_dur.map_or(0, |d| d.as_nanos());
        let digest = hash_cache.get_or_compute(canonical_path, size_bytes, mtime_nanos)?;
        hashes.insert("sha256".to_owned(), digest);
    }

    let item_id = deterministic_item_id(&normalized_rel);

    Ok(StorageItem {
        item_id,
        path: normalized_rel,
        size_bytes,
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
}
