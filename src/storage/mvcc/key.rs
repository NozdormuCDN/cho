use crate::storage::StorageError;
use dredge::simd::{host_platform, vermicelli_find_byte};

fn split_at_first_null(key: &[u8]) -> (&[u8], &[u8]) {
    let index =
        vermicelli_find_byte(key, 0, false, host_platform().simd_level).unwrap_or(key.len());
    key.split_at(index)
}

/// Encodes `(key, rev)` into an order-preserving composite B-Tree key:
/// `escape_null(key) || [0x00, 0x00] || (!rev).to_be_bytes()`.
///
/// - Any `0x00` byte inside `key` is escaped as `[0x00, 0x01]`, guaranteeing that `[0x00, 0x00]`
///   uniquely terminates `key` while preserving strict bytewise lexicographical ordering for
///   arbitrary binary keys.
/// - Within the same `key`, `(!rev).to_be_bytes()` orders revisions newest-first (`u64::MAX` -> `0`).
#[must_use]
pub fn encode_composite_key(key: &[u8], rev: u64) -> Vec<u8> {
    let mut out = encode_user_key(key);
    out.extend_from_slice(&(!rev).to_be_bytes());
    out
}

pub(super) fn index_key(key: &[u8]) -> vart::VariableSizeKey {
    encode_user_key(key).into()
}

pub(super) fn encode_user_key(key: &[u8]) -> Vec<u8> {
    let (plain, escaped) = split_at_first_null(key);
    let mut out = Vec::with_capacity(key.len() + escaped.len() + 10);
    out.extend_from_slice(plain);
    for &byte in escaped {
        out.push(byte);
        if byte == 0 {
            out.push(1);
        }
    }
    out.extend_from_slice(&[0, 0]);
    out
}

/// Decodes a composite key produced by [`encode_composite_key`] back into `(user_key, rev)`.
///
/// # Errors
///
/// Returns [`StorageError::Integrity`] if `encoded` is malformed.
pub fn decode_composite_key(encoded: &[u8]) -> Result<(Vec<u8>, u64), StorageError> {
    let (key, revision) = split_composite_key(encoded)?;
    Ok((decode_user_key(key)?, revision))
}

pub(super) fn split_composite_key(encoded: &[u8]) -> Result<(&[u8], u64), StorageError> {
    if encoded.len() < 10 {
        return Err(StorageError::Integrity(
            "composite key shorter than 10 bytes".to_owned(),
        ));
    }
    let rev_off = encoded.len() - 8;
    if encoded[rev_off - 2..rev_off] != [0x00, 0x00] {
        return Err(StorageError::Integrity(
            "composite key missing 0x0000 terminator".to_owned(),
        ));
    }
    let mut inv_bytes = [0u8; 8];
    inv_bytes.copy_from_slice(&encoded[rev_off..]);
    let rev = !u64::from_be_bytes(inv_bytes);

    Ok((&encoded[..rev_off - 2], rev))
}

pub(super) fn decode_user_key(key_part: &[u8]) -> Result<Vec<u8>, StorageError> {
    let (plain, escaped) = split_at_first_null(key_part);
    let mut key = Vec::with_capacity(key_part.len());
    key.extend_from_slice(plain);
    let mut bytes = escaped.iter().copied();
    while let Some(byte) = bytes.next() {
        if byte == 0 && bytes.next() != Some(1) {
            return Err(StorageError::Integrity(
                "invalid null-escape sequence in composite key".to_owned(),
            ));
        }
        key.push(byte);
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn composite_keys_preserve_bytes_and_revision_order() {
        let keys: &[&[u8]] = &[
            b"", b"\0", b"\0\0", b"\0\x01", b"\x01", b"a", b"a\0", b"a\0b", b"a\xff", b"\xff",
        ];
        let mut previous = Vec::new();
        for &key in keys {
            for rev in [u64::MAX, 42, 0] {
                let encoded = encode_composite_key(key, rev);
                assert!(previous < encoded);
                assert_eq!(decode_composite_key(&encoded).unwrap(), (key.to_vec(), rev));
                previous = encoded;
            }
        }
        assert_eq!(
            encode_composite_key(b"x\0\xff", 1),
            b"x\0\x01\xff\0\0\xff\xff\xff\xff\xff\xff\xff\xfe"
        );
    }

    #[test]
    fn composite_keys_validate_escapes_at_vector_boundaries() {
        for len in [
            0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 1024,
        ] {
            let mut key = vec![0xff; len];
            let plain = encode_composite_key(&key, u64::MAX);
            assert_eq!(decode_composite_key(&plain).unwrap().0, key);
            key.extend_from_slice(b"\0\0z\0");
            let mut encoded = encode_composite_key(&key, u64::MAX);
            assert_eq!(decode_composite_key(&encoded).unwrap().0, key);
            encoded[len + 1] = 2;
            assert!(matches!(
                decode_composite_key(&encoded),
                Err(StorageError::Integrity(_))
            ));
        }
        for invalid in [&[0; 9][..], &[0; 11], &[0; 12], &[1; 10]] {
            assert!(matches!(
                decode_composite_key(invalid),
                Err(StorageError::Integrity(_))
            ));
        }
    }
}
