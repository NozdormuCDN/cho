//! Error definitions for `cho-storage`.

use std::path::PathBuf;

use crate::proto::ChoWireError;

/// Storage engine error across Tier 0 WAL, Tier 1 cache, Tier 2 `redb` MVCC, and AEAD encryption.
#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    /// Filesystem I/O failure with path context.
    #[error("storage I/O error at {}: {source}", path.display())]
    Io {
        /// Affected path.
        path: PathBuf,
        /// Underlying OS error.
        source: std::io::Error,
    },
    /// Embedded `redb` transaction, table, or storage error.
    #[error("redb error: {0}")]
    Redb(String),
    /// `postcard` serialization error.
    #[error("postcard error: {0}")]
    Postcard(#[from] postcard::Error),
    /// Checksum, frame header, or AEAD AAD authentication failure.
    #[error("storage integrity / tamper error: {0}")]
    Integrity(String),
    /// Cryptographic key initialization or RNG failure.
    #[error("cryptography error: {0}")]
    Crypto(String),
    /// Requested MVCC revision has been compacted (`rev < compacted_revision`).
    #[error("mvcc: required revision has been compacted (compact_revision={compact_revision})")]
    Compacted {
        /// Current compacted revision floor.
        compact_revision: u64,
    },
    /// Requested MVCC revision exceeds current store revision.
    #[error("mvcc: required revision {requested} is a future revision (current={current})")]
    FutureRevision {
        /// Requested revision.
        requested: u64,
        /// Current store revision.
        current: u64,
    },
    /// Lease ID was not found.
    #[error("lease {0} not found")]
    LeaseNotFound(i64),
    /// Explicit lease ID already exists.
    #[error("lease {0} already exists")]
    LeaseAlreadyExists(i64),
    /// Invalid caller request argument.
    #[error("invalid storage argument: {0}")]
    InvalidArgument(String),
}

impl StorageError {
    /// Converts this storage error into a canonical [`ChoWireError`].
    #[must_use]
    pub fn to_wire_error(&self) -> ChoWireError {
        match self {
            Self::Compacted { compact_revision } => ChoWireError::Compacted {
                compact_revision: *compact_revision,
            },
            Self::FutureRevision { requested, current } => ChoWireError::FutureRevision {
                requested: *requested,
                current: *current,
            },
            Self::LeaseNotFound(id) => ChoWireError::LeaseNotFound { lease_id: *id },
            Self::LeaseAlreadyExists(id) => ChoWireError::LeaseAlreadyExists { lease_id: *id },
            Self::InvalidArgument(msg) => ChoWireError::InvalidArgument(msg.clone()),
            Self::Io { .. }
            | Self::Redb(_)
            | Self::Postcard(_)
            | Self::Integrity(_)
            | Self::Crypto(_) => ChoWireError::Internal(self.to_string()),
        }
    }
}
