use super::{
    ClusterMember, KEY_REVS_TABLE, KeyValue, LEASES_TABLE, META_MEMBERS_KEY, META_STATE_KEY,
    META_TABLE, PersistedMeta, REV_INDEX_TABLE, ReadableDatabase, ReadableTable, StorageError,
    StoredLease, StoredRevEvent, StoredVersionRecord, ValueCipher, decode_composite_key,
    read_format,
};

pub(crate) struct Record {
    pub(crate) format: u8,
    pub(crate) meta: PersistedMeta,
    pub(crate) members: Vec<ClusterMember>,
    pub(crate) kv: KeyValue,
}

fn redb_error(error: impl std::fmt::Display) -> StorageError {
    StorageError::Redb(error.to_string())
}

pub(crate) fn read(
    db: &redb::ReadOnlyDatabase,
    cipher: &ValueCipher,
    key: &[u8],
) -> Result<Record, StorageError> {
    let txn = db.begin_read().map_err(redb_error)?;
    let metadata = txn.open_table(META_TABLE).map_err(redb_error)?;
    let format = read_format(&metadata)?;
    let required = |field| {
        metadata
            .get(field)
            .map_err(redb_error)?
            .ok_or_else(|| StorageError::Integrity(format!("missing Cho {field}")))
    };
    let meta: PersistedMeta = postcard::from_bytes(required(META_STATE_KEY)?.value())?;
    let members = super::descriptors(&postcard::from_bytes(required(META_MEMBERS_KEY)?.value())?);
    let keys = txn.open_table(KEY_REVS_TABLE).map_err(redb_error)?;
    let kv = cipher
        .lookup_key_at_rev(&keys, key, meta.current_revision, false)?
        .ok_or_else(|| StorageError::Integrity("checkpoint record missing".to_owned()))?;
    if kv.lease != 0 {
        return Err(StorageError::InvalidArgument(
            "checkpoint record has a lease".to_owned(),
        ));
    }
    for row in keys.iter().map_err(redb_error)? {
        let (encoded, value) = row.map_err(redb_error)?;
        let (key, revision) = decode_composite_key(encoded.value())?;
        let version: StoredVersionRecord = postcard::from_bytes(value.value())?;
        if revision > meta.current_revision {
            return Err(StorageError::Integrity(
                "key revision ahead of MVCC state".to_owned(),
            ));
        }
        if !version.is_tombstone {
            cipher.open(&key, revision, &version.envelope_value)?;
        }
    }
    let revisions = txn.open_table(REV_INDEX_TABLE).map_err(redb_error)?;
    for row in revisions.iter().map_err(redb_error)? {
        let (_, value) = row.map_err(redb_error)?;
        for event in postcard::from_bytes::<Vec<StoredRevEvent>>(value.value())? {
            if event.kind == super::WatchEventKind::Put {
                cipher.open(&event.key, event.mod_revision, &event.envelope_value)?;
            }
            if let Some(prev) = event.prev {
                cipher.open(&event.key, prev.mod_revision, &prev.envelope_value)?;
            }
        }
    }
    let leases = txn.open_table(LEASES_TABLE).map_err(redb_error)?;
    for row in leases.iter().map_err(redb_error)? {
        let (_, value) = row.map_err(redb_error)?;
        postcard::from_bytes::<StoredLease>(value.value())?;
    }
    Ok(Record {
        format,
        meta,
        members,
        kv,
    })
}
