//! Shared `SHA-256`, `HMAC-SHA256` (RFC 2104), and constant-time comparison primitives for host
//! crates (`stratabox-storage`, `stratabox-sandbox`, `stratabox-edge`, `stratabox-control`).
//!
//! Gated under `#[cfg(feature = "host")]` so static musl `stratabox-agent` (`default-features = false`)
//! avoids pulling cryptographic dependencies into the in-sandbox binary.

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use sha2::{Digest, Sha256};

/// Lowercase hex-encoded SHA-256 digest of an empty byte slice (`b""`).
pub const EMPTY_SHA256_HEX: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Compute raw 32-byte `SHA-256` digest of `data`.
#[inline]
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Compute lowercase hex-encoded `SHA-256` digest of `data`.
#[inline]
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Compute standard Base64-encoded `SHA-256` digest (`x-amz-checksum-sha256` format).
#[inline]
pub fn sha256_base64(data: &[u8]) -> String {
    B64_STD.encode(Sha256::digest(data))
}

/// Pure-Rust RFC 2104 `HMAC-SHA256(key, data)` built directly over `sha2::Sha256`
/// (64-byte `ipad = 0x36` / `opad = 0x5c` XOR block construction).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Compute lowercase hex-encoded RFC 2104 `HMAC-SHA256(key, data)`.
#[inline]
pub fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    hex::encode(hmac_sha256(key, data))
}

/// Constant-time byte-slice equality check immune to early-exit timing side channels
/// on equal-length digests/MACs (`std::hint::black_box` prevents compiler branch optimization).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_helpers_match_fips_vectors() {
        assert_eq!(sha256_hex(b""), EMPTY_SHA256_HEX);
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(hex::encode(sha256_bytes(b"abc")), sha256_hex(b"abc"));
        assert_eq!(
            sha256_base64(b""),
            "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
        );
    }

    #[test]
    fn rfc4231_hmac_sha256_test_vectors() {
        // RFC 4231 Test Case 1: 20 bytes of 0x0b, "Hi There"
        let key1 = [0x0bu8; 20];
        assert_eq!(
            hmac_sha256_hex(&key1, b"Hi There"),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // RFC 4231 Test Case 3: 20 bytes of 0xaa, 50 bytes of 0xdd
        let key3 = [0xaau8; 20];
        let data3 = [0xddu8; 50];
        assert_eq!(
            hmac_sha256_hex(&key3, &data3),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        );

        // RFC 4231 Test Case 6: key > 64-byte block size (131 bytes of 0xaa)
        let long_key = [0xaau8; 131];
        assert_eq!(
            hmac_sha256_hex(
                &long_key,
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            ),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );

        // RFC 4231 Test Case 7: 131-byte key + multi-block message
        assert_eq!(
            hmac_sha256_hex(
                &long_key,
                b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm."
            ),
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"
        );
    }

    #[test]
    fn constant_time_eq_handles_matches_bit_flips_and_length_mismatch() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert!(constant_time_eq(&mac, &mac));
        assert!(constant_time_eq(b"", b""));

        let mut flipped = mac;
        flipped[31] ^= 0x01;
        assert!(!constant_time_eq(&mac, &flipped));

        let mut first_flipped = mac;
        first_flipped[0] ^= 0x80;
        assert!(!constant_time_eq(&mac, &first_flipped));

        assert!(!constant_time_eq(&mac, &mac[..31]));
    }
}
