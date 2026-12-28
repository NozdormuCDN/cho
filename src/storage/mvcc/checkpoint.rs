use super::{
    ClusterMember, Images, KeyValue, PersistedMeta, STORAGE_FORMAT, StorageError, ValueCipher,
};
use std::path::Path;

pub(crate) struct Record {
    pub(crate) lock: std::fs::File,
    pub(crate) format: u8,
    pub(crate) meta: PersistedMeta,
    pub(crate) members: Vec<ClusterMember>,
    pub(crate) kv: KeyValue,
}

pub(crate) fn read(
    path: &Path,
    cipher: &ValueCipher,
    member: u64,
    key: &[u8],
) -> Result<Record, StorageError> {
    let (lock, root) = Images::verify(path, cipher, member)?;
    let row = root
        .get(key, 0)
        .ok_or_else(|| StorageError::Integrity("checkpoint record missing".to_owned()))?;
    if row.meta.lease != 0 {
        return Err(StorageError::InvalidArgument(
            "checkpoint record has a lease".to_owned(),
        ));
    }
    Ok(Record {
        lock,
        format: STORAGE_FORMAT,
        meta: root.meta,
        members: super::descriptors(root.members.membership()),
        kv: row.project(cipher, true)?,
    })
}
