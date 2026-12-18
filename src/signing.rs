//! URL path percent-encoding and constant-time HMAC-SHA256 signing/verification.

use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use sha2::Sha256;
use suyori_plugin_sdk::SecretString;

use crate::config::StorageError;

type HmacSha256 = Hmac<Sha256>;

/// RFC 3986 path-segment percent-encoding set preserving unreserved characters.
const PATH_SEGMENT_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'{')
    .add(b'}')
    .add(b'[')
    .add(b']')
    .add(b'^')
    .add(b'\\')
    .add(b'|')
    .add(b'&')
    .add(b'=')
    .add(b'+')
    .add(b';');

/// Percent-encode each segment of a normalized POSIX relative path for safe URL embedding.
pub fn encode_relative_url_path(normalized_rel_path: &str) -> String {
    normalized_rel_path
        .split('/')
        .map(|seg| utf8_percent_encode(seg, PATH_SEGMENT_ENCODE_SET).to_string())
        .collect::<Vec<_>>()
        .join("/")
}

/// Compute a hex-encoded HMAC-SHA256 signature for a direct storage URL.
pub fn sign_direct_url_token(
    signing_key: &SecretString,
    encoded_rel_path: &str,
    exp_unix: i64,
) -> Result<String, StorageError> {
    let mut mac = HmacSha256::new_from_slice(signing_key.expose().as_bytes())
        .map_err(|err| StorageError::Signing(err.to_string()))?;
    mac.update(encoded_rel_path.as_bytes());
    mac.update(b"\n");
    mac.update(exp_unix.to_string().as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

/// Verify an HMAC-SHA256 direct URL signature in constant time and check expiration.
pub fn verify_direct_url_signature(
    signing_key: &SecretString,
    encoded_rel_path: &str,
    exp_unix: i64,
    sig_hex: &str,
    now_unix: i64,
) -> bool {
    if exp_unix < now_unix {
        return false;
    }
    let Ok(sig_bytes) = hex::decode(sig_hex) else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(signing_key.expose().as_bytes()) else {
        return false;
    };
    mac.update(encoded_rel_path.as_bytes());
    mac.update(b"\n");
    mac.update(exp_unix.to_string().as_bytes());
    mac.verify_slice(&sig_bytes).is_ok()
}

pub(crate) fn current_unix_seconds() -> i64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(dur.as_secs()).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_signature_roundtrip_and_expiry_checks() {
        let key = SecretString::new("test-hmac-signing-key");
        let encoded = encode_relative_url_path("anime/Show Name/Episode 01.mkv");
        let sig = sign_direct_url_token(&key, &encoded, 2_000_000_000).expect("sign");

        assert!(verify_direct_url_signature(
            &key,
            &encoded,
            2_000_000_000,
            &sig,
            1_900_000_000
        ));
        assert!(!verify_direct_url_signature(
            &key,
            &encoded,
            2_000_000_000,
            &sig,
            2_000_000_001
        ));
        assert!(!verify_direct_url_signature(
            &key,
            &encoded,
            2_000_000_001,
            &sig,
            1_900_000_000
        ));
        assert!(!verify_direct_url_signature(
            &SecretString::new("wrong-key"),
            &encoded,
            2_000_000_000,
            &sig,
            1_900_000_000
        ));
    }
}
