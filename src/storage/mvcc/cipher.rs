use super::StorageError;
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::rand::fill as csprng_fill;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const ENVELOPE_TAG_PLAINTEXT: u8 = 0x00;
const ENVELOPE_TAG_AES256GCM: u8 = 0x01;
const NONCE_LEN: usize = 12;

/// At-rest envelope encryption policy for values in the state image.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum EncryptMode {
    /// Store values in plaintext (tag `0x00`).
    #[default]
    None,
    /// Encrypt secret keys (keys starting with `/registry/secrets/`, `/secrets/`, or `secret/`,
    /// or containing `/secrets/`) with `AES-256-GCM`; store non-secret keys in plaintext.
    SecretsOnly,
    /// Encrypt every non-tombstone value in the state image with `AES-256-GCM`.
    AllValues,
}

impl EncryptMode {
    /// Returns `true` if `key` must be encrypted at rest under this mode.
    #[must_use]
    pub fn should_encrypt(self, key: &[u8]) -> bool {
        match self {
            Self::None => false,
            Self::AllValues => true,
            Self::SecretsOnly => {
                key.starts_with(b"/registry/secrets/")
                    || key.starts_with(b"/secrets/")
                    || key.starts_with(b"secret/")
                    || key.windows(9).any(|w| w == b"/secrets/")
            }
        }
    }
}

#[doc = "Local AES-256-GCM envelopes for namespace values and Raft commands."]
#[derive(Default)]
pub struct ValueCipher {
    mode: EncryptMode,
    aead_key: Option<LessSafeKey>,
}

impl std::fmt::Debug for ValueCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValueCipher")
            .field("mode", &self.mode)
            .field("has_key", &self.aead_key.is_some())
            .finish()
    }
}

impl ValueCipher {
    /// Constructs a [`ValueCipher`] for `mode` and optional 32-byte KEK/DEK.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Crypto`] if `mode != EncryptMode::None` and `raw_key` is missing.
    pub fn new(mode: EncryptMode, raw_key: Option<&[u8; 32]>) -> Result<Self, StorageError> {
        let aead_key = match (mode, raw_key) {
            (EncryptMode::None, None) => None,
            (_, Some(bytes)) => {
                let unbound = UnboundKey::new(&AES_256_GCM, bytes)
                    .map_err(|_| StorageError::Crypto("invalid 32B AES-256-GCM key".to_owned()))?;
                Some(LessSafeKey::new(unbound))
            }
            (EncryptMode::SecretsOnly | EncryptMode::AllValues, None) => {
                return Err(StorageError::Crypto(
                    "encryption key required when EncryptMode is SecretsOnly or AllValues"
                        .to_owned(),
                ));
            }
        };
        Ok(Self { mode, aead_key })
    }

    /// Returns the configured [`EncryptMode`].
    #[must_use]
    pub const fn mode(&self) -> EncryptMode {
        self.mode
    }

    #[doc = "Builds the value domain, binary key and little-endian revision for authentication."]
    #[must_use]
    pub fn build_aad(key: &[u8], mod_rev: u64) -> Vec<u8> {
        let mut aad = Vec::with_capacity(key.len() + 9);
        aad.push(b'V');
        aad.extend_from_slice(key);
        aad.extend_from_slice(&mod_rev.to_le_bytes());
        aad
    }

    /// Encrypts `plaintext` (or tags it plaintext according to [`EncryptMode`]) bound to `(key, mod_rev)`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Crypto`] if CSPRNG or AEAD sealing fails.
    pub fn seal(
        &self,
        key: &[u8],
        mod_rev: u64,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, StorageError> {
        if !self.mode.should_encrypt(key) {
            let mut out = Vec::with_capacity(1 + plaintext.len());
            out.push(ENVELOPE_TAG_PLAINTEXT);
            out.extend_from_slice(plaintext);
            return Ok(out);
        }
        self.seal_bound(&Self::build_aad(key, mod_rev), plaintext)
    }

    pub(in crate::storage) fn seal_bound(
        &self,
        binding: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, StorageError> {
        let Some(aead) = &self.aead_key else {
            return Err(StorageError::Crypto(
                "missing AES-256-GCM key during seal".to_owned(),
            ));
        };
        let mut nonce_bytes = [0u8; NONCE_LEN];
        csprng_fill(&mut nonce_bytes)
            .map_err(|_| StorageError::Crypto("CSPRNG failure generating nonce".to_owned()))?;
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);

        let mut out = Vec::with_capacity(1 + NONCE_LEN + plaintext.len() + AES_256_GCM.tag_len());
        out.push(ENVELOPE_TAG_AES256GCM);
        out.extend_from_slice(&nonce_bytes);
        let body_start = out.len();
        out.extend_from_slice(plaintext);
        let tag = aead
            .seal_in_place_separate_tag(nonce, Aad::from(binding), &mut out[body_start..])
            .map_err(|_| StorageError::Crypto("AES-256-GCM seal failed".to_owned()))?;
        out.extend_from_slice(tag.as_ref());
        Ok(out)
    }

    #[doc = "Authenticates the namespace policy, key and revision before opening a value."]
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Integrity`] if the envelope tag is unknown, truncated, or fails
    /// `AES-256-GCM` authentication (detecting ciphertext tampering or key/revision swap).
    pub fn open(
        &self,
        key: &[u8],
        mod_rev: u64,
        envelope: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, StorageError> {
        if !self.mode.should_encrypt(key) {
            return envelope
                .strip_prefix(&[ENVELOPE_TAG_PLAINTEXT])
                .map(|bytes| Zeroizing::new(bytes.to_vec()))
                .ok_or_else(|| StorageError::Integrity("unexpected plaintext policy".to_owned()));
        }
        self.open_bound(&Self::build_aad(key, mod_rev), envelope)
    }

    pub(in crate::storage) fn open_bound(
        &self,
        binding: &[u8],
        envelope: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, StorageError> {
        let rest = envelope
            .strip_prefix(&[ENVELOPE_TAG_AES256GCM])
            .ok_or_else(|| StorageError::Integrity("missing sealed envelope".to_owned()))?;
        let Some(aead) = &self.aead_key else {
            return Err(StorageError::Crypto(
                "encountered encrypted value without AES-256-GCM key".to_owned(),
            ));
        };
        if rest.len() < NONCE_LEN + AES_256_GCM.tag_len() {
            return Err(StorageError::Integrity(
                "truncated AES-256-GCM value envelope".to_owned(),
            ));
        }
        let mut nonce_bytes = [0u8; NONCE_LEN];
        nonce_bytes.copy_from_slice(&rest[..NONCE_LEN]);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let mut buf = Zeroizing::new(rest[NONCE_LEN..].to_vec());
        let plain_len = aead
            .open_in_place(nonce, Aad::from(binding), &mut buf)
            .map_err(|_| {
                StorageError::Integrity(
                    "AES-256-GCM authentication failed (tampered ciphertext or AAD mismatch)"
                        .to_owned(),
                )
            })?
            .len();
        buf.truncate(plain_len);
        Ok(buf)
    }
}
