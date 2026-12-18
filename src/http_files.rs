//! HMAC-SHA256-verified HTTP `206 Partial Content` streaming file server for `/files/{*path}`.

use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use suyori_plugin_sdk::SecretString;
use suyori_plugin_sdk::axum::Router;
use suyori_plugin_sdk::axum::body::Body;
use suyori_plugin_sdk::axum::extract::{Path as AxumPath, RawQuery, State};
use suyori_plugin_sdk::axum::http::header::{
    ACCEPT_RANGES, ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS,
    ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_EXPOSE_HEADERS, ACCESS_CONTROL_MAX_AGE,
    CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, RANGE,
};
use suyori_plugin_sdk::axum::http::{HeaderMap, HeaderValue, StatusCode};
use suyori_plugin_sdk::axum::response::{IntoResponse, Response};
use suyori_plugin_sdk::axum::routing::get;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio_util::io::ReaderStream;

use crate::config::StorageError;
use crate::fs::{resolve_safe_file, validate_relative_path};
use crate::signing::{current_unix_seconds, encode_relative_url_path, verify_direct_url_signature};

const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Shared state mounted onto `/files/{*path}` HTTP routes.
#[derive(Debug, Clone)]
pub(crate) struct FileServerState {
    pub(crate) root_dir: PathBuf,
    pub(crate) signing_key: Option<SecretString>,
}

/// Parsed single inclusive byte range `[start, end]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteRange {
    /// Inclusive first byte offset.
    pub start: u64,
    /// Inclusive last byte offset.
    pub end: u64,
}

/// Outcome of evaluating an HTTP `Range` header against a file of `total_size` bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeParseResult {
    /// Serve the full object (`200 OK`).
    Full,
    /// Serve the resolved inclusive byte range (`206 Partial Content`).
    Partial(ByteRange),
    /// Range is syntactically invalid or outside `[0, total_size)` (`416 Range Not Satisfiable`).
    Unsatisfiable,
}

/// Mount `GET`, `HEAD`, and `OPTIONS` handlers at `/files/{*path}` for byte-range media streaming.
pub(crate) fn build_file_routes(state: FileServerState) -> Router {
    Router::new()
        .route(
            "/files/{*path}",
            get(handle_get).head(handle_head).options(handle_options),
        )
        .with_state(Arc::new(state))
}

async fn handle_options() -> Response {
    let mut headers = cors_headers();
    headers.insert(ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("86400"));
    (StatusCode::NO_CONTENT, headers).into_response()
}

async fn handle_get(
    State(state): State<Arc<FileServerState>>,
    AxumPath(raw_path): AxumPath<String>,
    RawQuery(raw_query): RawQuery,
    req_headers: HeaderMap,
) -> Response {
    serve_file(state, raw_path, raw_query, req_headers, false).await
}

async fn handle_head(
    State(state): State<Arc<FileServerState>>,
    AxumPath(raw_path): AxumPath<String>,
    RawQuery(raw_query): RawQuery,
    req_headers: HeaderMap,
) -> Response {
    serve_file(state, raw_path, raw_query, req_headers, true).await
}

async fn serve_file(
    state: Arc<FileServerState>,
    raw_path: String,
    raw_query: Option<String>,
    req_headers: HeaderMap,
    head_only: bool,
) -> Response {
    let normalized_rel = match validate_relative_path(&raw_path) {
        Ok(rel) => rel,
        Err(_) => return empty_status(StatusCode::FORBIDDEN),
    };

    if let Some(signing_key) = &state.signing_key
        && !verify_query_signature(signing_key, &normalized_rel, raw_query.as_deref())
    {
        return empty_status(StatusCode::FORBIDDEN);
    }

    let root = state.root_dir.clone();
    let rel_for_fs = normalized_rel.clone();
    let canonical =
        match tokio::task::spawn_blocking(move || resolve_safe_file(&root, &rel_for_fs)).await {
            Ok(Ok((_, canonical))) => canonical,
            Ok(Err(StorageError::PathTraversal(_))) => return empty_status(StatusCode::FORBIDDEN),
            Ok(Err(StorageError::NotFound(_))) => return empty_status(StatusCode::NOT_FOUND),
            Ok(Err(_)) | Err(_) => return empty_status(StatusCode::INTERNAL_SERVER_ERROR),
        };

    let mut file = match tokio::fs::File::open(&canonical).await {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return empty_status(StatusCode::NOT_FOUND);
        }
        Err(_) => return empty_status(StatusCode::INTERNAL_SERVER_ERROR),
    };

    let meta = match file.metadata().await {
        Ok(m) if m.is_file() => m,
        Ok(_) => return empty_status(StatusCode::NOT_FOUND),
        Err(_) => return empty_status(StatusCode::INTERNAL_SERVER_ERROR),
    };

    let total_size = meta.len();
    let content_type = content_type_for_path(&canonical);

    let range_result = match req_headers.get(RANGE).and_then(|v| v.to_str().ok()) {
        Some(raw_range) => parse_byte_range(raw_range, total_size),
        None => RangeParseResult::Full,
    };

    match range_result {
        RangeParseResult::Unsatisfiable => {
            let mut headers = cors_headers();
            headers.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            if let Ok(val) = HeaderValue::from_str(&format!("bytes */{total_size}")) {
                headers.insert(CONTENT_RANGE, val);
            }
            (StatusCode::RANGE_NOT_SATISFIABLE, headers, Body::empty()).into_response()
        }
        RangeParseResult::Full => {
            let mut headers = cors_headers();
            headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
            headers.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            if let Ok(val) = HeaderValue::from_str(&total_size.to_string()) {
                headers.insert(CONTENT_LENGTH, val);
            }
            let body = if head_only {
                Body::empty()
            } else {
                Body::from_stream(ReaderStream::with_capacity(file, STREAM_CHUNK_BYTES))
            };
            (StatusCode::OK, headers, body).into_response()
        }
        RangeParseResult::Partial(ByteRange { start, end }) => {
            let chunk_len = end - start + 1;
            let mut headers = cors_headers();
            headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
            headers.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            if let Ok(val) = HeaderValue::from_str(&format!("bytes {start}-{end}/{total_size}")) {
                headers.insert(CONTENT_RANGE, val);
            }
            if let Ok(val) = HeaderValue::from_str(&chunk_len.to_string()) {
                headers.insert(CONTENT_LENGTH, val);
            }

            let body = if head_only {
                Body::empty()
            } else {
                if file.seek(SeekFrom::Start(start)).await.is_err() {
                    return empty_status(StatusCode::INTERNAL_SERVER_ERROR);
                }
                let limited = file.take(chunk_len);
                Body::from_stream(ReaderStream::with_capacity(limited, STREAM_CHUNK_BYTES))
            };
            (StatusCode::PARTIAL_CONTENT, headers, body).into_response()
        }
    }
}

fn verify_query_signature(
    signing_key: &SecretString,
    normalized_rel: &str,
    raw_query: Option<&str>,
) -> bool {
    let Some(query) = raw_query else {
        return false;
    };

    let mut exp_param: Option<String> = None;
    let mut expires_param: Option<String> = None;
    let mut sig_param: Option<String> = None;

    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        match key.as_ref() {
            "exp" => exp_param = Some(value.into_owned()),
            "expires" => expires_param = Some(value.into_owned()),
            "sig" => sig_param = Some(value.into_owned()),
            _ => {}
        }
    }

    let raw_exp = match (exp_param, expires_param) {
        (Some(a), Some(b)) if a != b => return false,
        (Some(a), _) => a,
        (None, Some(b)) => b,
        (None, None) => return false,
    };

    let Ok(exp_unix) = raw_exp.trim().parse::<i64>() else {
        return false;
    };
    let Some(sig_hex) = sig_param.filter(|s| !s.is_empty()) else {
        return false;
    };

    let encoded_rel = encode_relative_url_path(normalized_rel);
    verify_direct_url_signature(
        signing_key,
        &encoded_rel,
        exp_unix,
        &sig_hex,
        current_unix_seconds(),
    )
}

/// Parse an RFC 9110 `Range` header value (`bytes=start-end`, `bytes=start-`, `bytes=-suffix`).
pub fn parse_byte_range(header: &str, total_size: u64) -> RangeParseResult {
    let trimmed = header.trim();
    let Some((unit, spec)) = trimmed.split_once('=') else {
        return RangeParseResult::Full;
    };
    if !unit.trim().eq_ignore_ascii_case("bytes") {
        return RangeParseResult::Full;
    }

    let spec = spec.trim();
    if spec.contains(',') {
        // Multi-range requests fall back to full representation per RFC 9110 §14.2.
        return RangeParseResult::Full;
    }

    let Some((start_raw, end_raw)) = spec.split_once('-') else {
        return RangeParseResult::Unsatisfiable;
    };

    if total_size == 0 {
        return RangeParseResult::Unsatisfiable;
    }

    let start_str = start_raw.trim();
    let end_str = end_raw.trim();

    if start_str.is_empty() {
        // Suffix range: bytes=-<suffix>
        let Ok(suffix) = end_str.parse::<u64>() else {
            return RangeParseResult::Unsatisfiable;
        };
        if suffix == 0 {
            return RangeParseResult::Unsatisfiable;
        }
        let start = total_size.saturating_sub(suffix);
        return RangeParseResult::Partial(ByteRange {
            start,
            end: total_size - 1,
        });
    }

    let Ok(start) = start_str.parse::<u64>() else {
        return RangeParseResult::Unsatisfiable;
    };
    if start >= total_size {
        return RangeParseResult::Unsatisfiable;
    }

    if end_str.is_empty() {
        // Open-ended range: bytes=<start>-
        return RangeParseResult::Partial(ByteRange {
            start,
            end: total_size - 1,
        });
    }

    let Ok(requested_end) = end_str.parse::<u64>() else {
        return RangeParseResult::Unsatisfiable;
    };
    if start > requested_end {
        return RangeParseResult::Unsatisfiable;
    }

    RangeParseResult::Partial(ByteRange {
        start,
        end: requested_end.min(total_size - 1),
    })
}

/// Map a media or subtitle file extension to its HTTP `Content-Type` header value.
pub fn content_type_for_path(path: &Path) -> &'static str {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return "application/octet-stream";
    };
    match ext.to_ascii_lowercase().as_str() {
        "mp4" | "m4v" => "video/mp4",
        "mkv" => "video/x-matroska",
        "mka" => "audio/x-matroska",
        "webm" => "video/webm",
        "mov" => "video/quicktime",
        "ts" | "m2ts" | "mts" => "video/mp2t",
        "avi" => "video/x-msvideo",
        "m3u8" => "application/vnd.apple.mpegurl",
        "mpd" => "application/dash+xml",
        "vtt" => "text/vtt; charset=utf-8",
        "ass" | "ssa" | "srt" | "sub" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn cors_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    headers.insert(
        ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, HEAD, OPTIONS"),
    );
    headers.insert(
        ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Range"),
    );
    headers.insert(
        ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("Content-Range, Accept-Ranges, Content-Length, Content-Type"),
    );
    headers
}

fn empty_status(status: StatusCode) -> Response {
    (status, cors_headers(), Body::empty()).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_byte_range_handles_standard_suffix_open_and_invalid_cases() {
        assert_eq!(
            parse_byte_range("bytes=10-25", 100),
            RangeParseResult::Partial(ByteRange { start: 10, end: 25 })
        );
        assert_eq!(
            parse_byte_range("bytes=90-500", 100),
            RangeParseResult::Partial(ByteRange { start: 90, end: 99 })
        );
        assert_eq!(
            parse_byte_range("bytes=50-", 100),
            RangeParseResult::Partial(ByteRange { start: 50, end: 99 })
        );
        assert_eq!(
            parse_byte_range("bytes=-16", 100),
            RangeParseResult::Partial(ByteRange { start: 84, end: 99 })
        );
        assert_eq!(
            parse_byte_range("bytes=-500", 100),
            RangeParseResult::Partial(ByteRange { start: 0, end: 99 })
        );
        assert_eq!(
            parse_byte_range("bytes=100-120", 100),
            RangeParseResult::Unsatisfiable
        );
        assert_eq!(
            parse_byte_range("bytes=25-10", 100),
            RangeParseResult::Unsatisfiable
        );
        assert_eq!(
            parse_byte_range("bytes=-0", 100),
            RangeParseResult::Unsatisfiable
        );
        assert_eq!(
            parse_byte_range("bytes=0-0", 0),
            RangeParseResult::Unsatisfiable
        );
        assert_eq!(parse_byte_range("items=0-5", 100), RangeParseResult::Full);
    }

    #[test]
    fn content_type_maps_video_and_subtitle_formats() {
        assert_eq!(content_type_for_path(Path::new("film.mp4")), "video/mp4");
        assert_eq!(
            content_type_for_path(Path::new("episode.MKV")),
            "video/x-matroska"
        );
        assert_eq!(content_type_for_path(Path::new("clip.webm")), "video/webm");
        assert_eq!(
            content_type_for_path(Path::new("en.vtt")),
            "text/vtt; charset=utf-8"
        );
        assert_eq!(
            content_type_for_path(Path::new("en.ass")),
            "text/plain; charset=utf-8"
        );
        assert_eq!(
            content_type_for_path(Path::new("en.srt")),
            "text/plain; charset=utf-8"
        );
        assert_eq!(
            content_type_for_path(Path::new("data.bin")),
            "application/octet-stream"
        );
    }
}
