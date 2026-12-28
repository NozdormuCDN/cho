use super::{
    KEY_REVS_TABLE, META_TABLE, PersistedMeta, RedbMvccEngine, StoredVersionRecord,
    encode_composite_key,
    key::{decode_user_key, split_composite_key},
};
use crate::proto::{
    KeyValue, RangeOptions, RangeRequest, RangeResponse, ResponseHeader, SortOrder, SortTarget,
};
use crate::storage::{RangeFlightKey, StorageError};
use redb::{ReadableDatabase, ReadableTable};
use std::ops::Bound;

impl RangeOptions {
    fn matches(self, create: u64, modified: u64) -> bool {
        let create = create.cast_signed();
        let modified = modified.cast_signed();
        (self.min_create_revision == 0 || create >= self.min_create_revision)
            && (self.max_create_revision == 0 || create <= self.max_create_revision)
            && (self.min_mod_revision == 0 || modified >= self.min_mod_revision)
            && (self.max_mod_revision == 0 || modified <= self.max_mod_revision)
    }
}

impl RangeRequest {
    fn point_response(&self, header: ResponseHeader, found: Option<KeyValue>) -> RangeResponse {
        let count = u64::from(found.is_some());
        let mut kvs = Vec::new();
        if let Some(mut kv) = found
            && !self.count_only
            && self.options.matches(kv.create_revision, kv.mod_revision)
        {
            if self.keys_only {
                kv.value.clear();
            }
            kvs.push(kv);
        }
        RangeResponse {
            header,
            count,
            kvs,
            more: false,
        }
    }
}

struct Page<'a> {
    req: &'a RangeRequest,
    response: RangeResponse,
    limit: usize,
    materialize: usize,
    defer_values: bool,
}

impl<'a> Page<'a> {
    fn new(req: &'a RangeRequest, header: ResponseHeader) -> Self {
        let limit = if req.limit == 0 {
            usize::MAX
        } else {
            usize::try_from(req.limit).unwrap_or(usize::MAX)
        };
        let opts = req.options;
        let materialize = if req.count_only {
            0
        } else if opts.target == SortTarget::Key && opts.order != SortOrder::Descend {
            limit
        } else if opts.order == SortOrder::None
            && opts.min_mod_revision == 0
            && opts.max_mod_revision == 0
            && opts.min_create_revision == 0
            && opts.max_create_revision == 0
        {
            limit.saturating_add(1)
        } else {
            usize::MAX
        };
        Self {
            req,
            response: RangeResponse {
                header,
                ..RangeResponse::default()
            },
            limit,
            materialize,
            defer_values: !req.keys_only && opts.target != SortTarget::Value && materialize > limit,
        }
    }

    fn wants(&mut self, create: u64, modified: u64) -> bool {
        self.response.count += 1;
        if self.req.count_only || !self.req.options.matches(create, modified) {
            return false;
        }
        if self.response.kvs.len() >= self.materialize {
            self.response.more = true;
            return false;
        }
        true
    }

    fn needs_value(&self) -> bool {
        !self.defer_values && (!self.req.keys_only || self.req.options.target == SortTarget::Value)
    }

    fn finish(mut self) -> RangeResponse {
        let options = self.req.options;
        let records = &mut self.response.kvs;
        if options.target != SortTarget::Key || options.order == SortOrder::Descend {
            records.sort_by(|left, right| {
                let order = match options.target {
                    SortTarget::Key => left.key.cmp(&right.key),
                    SortTarget::Create => left.create_revision.cmp(&right.create_revision),
                    SortTarget::Mod => left.mod_revision.cmp(&right.mod_revision),
                    SortTarget::Value => left.value.cmp(&right.value),
                    SortTarget::Version => left.version.cmp(&right.version),
                };
                if options.order == SortOrder::Descend {
                    order.reverse()
                } else {
                    order
                }
            });
        }
        if records.len() > self.limit {
            self.response.more = true;
            records.truncate(self.limit);
        }
        if self.req.keys_only && options.target == SortTarget::Value {
            for record in records {
                record.value.clear();
            }
        }
        self.response
    }
}

impl RedbMvccEngine {
    /// Synchronous MVCC `Range` query checking the `compacted_revision` `AtomicU64` fast gate,
    /// consulting Tier 1 `ShardedS3Fifo` on latest point lookups, and falling back to O(log N)
    /// multi-version B-Tree leapfrogging in `redb`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Compacted`] when `0 < req.revision < compacted_revision` or
    /// [`StorageError::FutureRevision`] when `req.revision > current_revision`.
    pub fn range(
        &self,
        req: &RangeRequest,
        member_id: u64,
        raft_term: u64,
    ) -> Result<RangeResponse, StorageError> {
        let mut fill_generation = None;
        if req.range_end.is_empty() && req.revision == 0 {
            let revision = self.current_revision();
            let (hit, generation) = self.cache.lookup(&req.key);
            if let Some(kv) = hit
                && kv.mod_revision <= revision
            {
                return Ok(
                    req.point_response(self.make_header(member_id, raft_term, revision), Some(kv))
                );
            }
            if !req.keys_only && !req.count_only {
                fill_generation = Some(generation);
            }
        }

        let rtxn = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let metadata = rtxn
            .open_table(META_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let snapshot = PersistedMeta::read(&metadata)?;
        let cur_rev = snapshot.current_revision;
        let target_rev = snapshot.resolve_revision(req.revision, cur_rev)?;
        let header = self.make_header(member_id, raft_term, cur_rev);
        let tbl = rtxn
            .open_table(KEY_REVS_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let resp = self.scan_table_at_revision(&tbl, req, target_rev, header)?;

        if let (Some(generation), Some(kv)) = (fill_generation, resp.kvs.first()) {
            self.cache.fill(kv, generation);
        }
        Ok(resp)
    }

    /// Async `Range` query that coalesces concurrent identical multi-key range reads through
    /// [`RangeSingleflight`].
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on compacted/future revision or storage failure.
    pub async fn range_coalesced(
        &self,
        req: RangeRequest,
        member_id: u64,
        raft_term: u64,
    ) -> Result<RangeResponse, StorageError> {
        if req.range_end.is_empty() {
            return self.range(&req, member_id, raft_term);
        }
        let rtxn = self
            .db
            .begin_read()
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let metadata = rtxn
            .open_table(META_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        let snapshot = PersistedMeta::read(&metadata)?;
        let head = snapshot.current_revision;
        let target = snapshot.resolve_revision(req.revision, head)?;
        let flight_key = RangeFlightKey::from_request(&req, head);
        let mut response = self
            .singleflight
            .execute(flight_key, || async {
                let table = rtxn
                    .open_table(KEY_REVS_TABLE)
                    .map_err(|e| StorageError::Redb(e.to_string()))?;
                self.scan_table_at_revision(&table, &req, target, ResponseHeader::default())
            })
            .await?;
        response.header = self.make_header(member_id, raft_term, head);
        Ok(response)
    }

    pub(super) fn scan_table_at_revision<T>(
        &self,
        tbl: &T,
        req: &RangeRequest,
        target_rev: u64,
        header: ResponseHeader,
    ) -> Result<RangeResponse, StorageError>
    where
        T: ReadableTable<&'static [u8], &'static [u8]>,
    {
        const SEEK_AFTER: usize = 8;

        if req.range_end.is_empty() {
            let found = self.cipher.lookup_key_at_rev(
                tbl,
                &req.key,
                target_rev,
                req.keys_only || req.count_only,
            )?;
            return Ok(req.point_response(header, found));
        }

        let start = encode_composite_key(&req.key, target_rev);
        let end = (req.range_end != [0]).then(|| encode_composite_key(&req.range_end, u64::MAX));
        let upper = end.as_deref().map_or(Bound::Unbounded, Bound::Excluded);
        let scan = |lower: Bound<&[u8]>| {
            tbl.range::<&[u8]>((lower, upper))
                .map_err(|e| StorageError::Redb(e.to_string()))
        };
        let mut iter = scan(Bound::Included(start.as_slice()))?;
        let mut previous = Vec::new();
        let mut resolved = false;
        let mut skipped = 0;
        let mut page = Page::new(req, header);
        while let Some(item) = iter.next() {
            let (key, record) = item.map_err(|e| StorageError::Redb(e.to_string()))?;
            let (escaped, revision) = split_composite_key(key.value())?;
            if previous != escaped {
                previous.clear();
                previous.extend_from_slice(escaped);
                resolved = false;
                skipped = 0;
            }
            if resolved || revision > target_rev {
                skipped += 1;
                if skipped == SEEK_AFTER {
                    let seek = encode_composite_key(
                        &decode_user_key(escaped)?,
                        if resolved { 0 } else { target_rev },
                    );
                    iter = scan(if resolved {
                        Bound::Excluded(&seek)
                    } else {
                        Bound::Included(&seek)
                    })?;
                    skipped = 0;
                }
                continue;
            }
            resolved = true;
            let version: StoredVersionRecord<&[u8]> = postcard::from_bytes(record.value())?;
            if version.is_tombstone || !page.wants(version.create_revision, revision) {
                continue;
            }
            let key = decode_user_key(escaped)?;
            let value = if page.needs_value() {
                std::mem::take(&mut *self.cipher.open(&key, revision, version.envelope_value)?)
            } else {
                Vec::new()
            };
            page.response.kvs.push(KeyValue {
                key,
                create_revision: version.create_revision,
                mod_revision: revision,
                version: version.version,
                lease: version.lease,
                value,
            });
        }
        let deferred = page.defer_values;
        let mut result = page.finish();
        if deferred {
            for kv in &mut result.kvs {
                let key = encode_composite_key(&kv.key, kv.mod_revision);
                let guard = tbl
                    .get(key.as_slice())
                    .map_err(|e| StorageError::Redb(e.to_string()))?
                    .ok_or_else(|| {
                        StorageError::Integrity("missing selected MVCC version".to_owned())
                    })?;
                let record: StoredVersionRecord<&[u8]> = postcard::from_bytes(guard.value())?;
                kv.value = std::mem::take(&mut *self.cipher.open(
                    &kv.key,
                    kv.mod_revision,
                    record.envelope_value,
                )?);
            }
        }
        Ok(result)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{
        PutRequest, RangeOptions, SortOrder, SortTarget, TxnOp, TxnOpResponse, TxnRequest,
    };
    use crate::storage::{EncryptMode, MvccConfig};
    use std::sync::Arc;
    use tempfile::tempdir;

    #[test]
    fn range_only_opens_values_required_for_ordering_or_projection() {
        let dir = tempdir().unwrap();
        let mut config = MvccConfig::new(dir.path().join("db"), 42);
        config.encrypt_mode = EncryptMode::AllValues;
        config.encryption_key = Some([17; 32]);
        let db = RedbMvccEngine::open(config, Arc::default()).unwrap();
        for key in [1, 2, 3, 1] {
            db.apply_put(0, 1, 1, &PutRequest::new(vec![key], vec![key; 512]))
                .unwrap();
        }
        db.corrupt_raw_version_for_test(&[1], 2, &[1], 2, true);
        let mut req = RangeRequest {
            key: vec![1],
            range_end: vec![0],
            revision: 4,
            limit: 1,
            ..Default::default()
        };
        req.options.min_mod_revision = 3;
        let result = db.range(&req, 1, 1).unwrap();
        assert_eq!(
            (result.count, result.more, result.kvs[0].key.clone()),
            (3, true, vec![2])
        );
        req.options.min_mod_revision = 0;
        req.options.order = SortOrder::Descend;
        for target in [SortTarget::Key, SortTarget::Mod, SortTarget::Create] {
            req.options.target = target;
            let result = db.range(&req, 1, 1).unwrap();
            assert_eq!(result.kvs[0].value, vec![3; 512]);
        }
        req.options.target = SortTarget::Value;
        assert!(matches!(
            db.range(&req, 1, 1),
            Err(StorageError::Integrity(_))
        ));
        req.count_only = true;
        assert_eq!(db.range(&req, 1, 1).unwrap().count, 3);
        req.count_only = false;
        req.keys_only = true;
        req.options = RangeOptions::default();
        assert_eq!(db.range(&req, 1, 1).unwrap().kvs[0].key, vec![1]);
        req.keys_only = false;
        assert!(matches!(
            db.range(&req, 1, 1),
            Err(StorageError::Integrity(_))
        ));
    }

    #[test]
    fn range_binary_history_and_pinned_snapshot_survive_concurrent_pruning() {
        use crate::proto::{CompactRequest, DeleteRangeRequest};
        let dir = tempdir().unwrap();
        let mut config = MvccConfig::new(dir.path().join("db"), 42);
        config.encrypt_mode = EncryptMode::AllValues;
        config.encryption_key = Some([71; 32]);
        let db = RedbMvccEngine::open(config, Arc::default()).unwrap();
        let keys = [
            vec![0],
            vec![0, 0],
            vec![0, 1],
            vec![1],
            vec![1, 0],
            vec![1, 255],
            vec![255],
            vec![255, 255],
        ];
        let put = |idx: usize, v| {
            db.apply_put(0, 1, 1, &PutRequest::new(keys[idx].clone(), vec![v; 64]))
                .unwrap();
        };
        for idx in 0..keys.len() {
            put(idx, 1);
        }
        let first = db.current_revision();
        for v in 2..=130 {
            put(3, v);
        }
        db.apply_delete_range(0, 1, 1, &DeleteRangeRequest::point(keys[4].clone()))
            .unwrap();
        let deleted = db.current_revision();
        put(4, 11);
        for v in 131..=251 {
            put(3, v);
        }
        let head = db.current_revision();
        for (revision, size, expected) in [(first, 8, 1), (deleted, 7, 130), (head, 8, 251)] {
            let mut req = RangeRequest {
                key: vec![0],
                range_end: vec![0],
                revision,
                limit: 2,
                ..Default::default()
            };
            let mut seen = Vec::new();
            loop {
                let page = db.range(&req, 1, 1).unwrap();
                assert_eq!(page.count, size - seen.len() as u64);
                assert_eq!(page.more, page.count > 2);
                seen.extend(page.kvs);
                if !page.more {
                    break;
                }
                req.key = seen.last().unwrap().key.clone();
                req.key.push(0);
            }
            assert_eq!(seen[3].value, vec![expected; 64]);
            assert_eq!(
                seen.iter().map(|kv| &kv.key).collect::<Vec<_>>(),
                keys.iter()
                    .filter(|key| revision != deleted || **key != keys[4])
                    .collect::<Vec<_>>()
            );
        }
        let read = db.db.begin_read().unwrap();
        let table = read.open_table(KEY_REVS_TABLE).unwrap();
        let request = RangeRequest {
            key: vec![0],
            range_end: vec![0],
            revision: first,
            ..Default::default()
        };
        std::thread::scope(|scope| {
            scope.spawn(|| {
                db.apply_compact(
                    0,
                    1,
                    1,
                    &CompactRequest {
                        revision: head,
                        physical: true,
                    },
                )
                .unwrap();
                while db.compact_step(7).unwrap() > 0 {}
            });
            for _ in 0..16 {
                let pinned = db
                    .scan_table_at_revision(&table, &request, first, ResponseHeader::default())
                    .unwrap();
                assert_eq!(pinned.kvs.len(), 8);
                assert!(pinned.kvs.iter().all(|kv| kv.value == vec![1; 64]));
            }
        });
        assert!(matches!(
            db.range(&request, 1, 1),
            Err(StorageError::Compacted { .. })
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn range_options_preserve_count_and_separate_concurrent_snapshots() {
        let dir = tempdir().unwrap();
        let mut cfg = MvccConfig::new(dir.path().join("db"), 42);
        cfg.encrypt_mode = EncryptMode::AllValues;
        cfg.encryption_key = Some([9; 32]);
        let db = Arc::new(RedbMvccEngine::open(cfg, Arc::default()).unwrap());
        for (key, value) in [(b'a', 1), (b'b', 4), (b'c', 2), (b'a', 3)] {
            db.apply_put(0, 1, 1, &PutRequest::new(vec![key], vec![value]))
                .unwrap();
        }
        let req = RangeRequest {
            key: vec![b'a'],
            range_end: vec![0],
            limit: 1,
            keys_only: true,
            options: RangeOptions {
                order: SortOrder::Descend,
                target: SortTarget::Value,
                max_create_revision: 3,
                min_mod_revision: 3,
                ..RangeOptions::default()
            },
            ..RangeRequest::default()
        };
        let mut other = req.clone();
        other.options.target = SortTarget::Key;
        other.options.max_create_revision = 0;
        other.options.min_mod_revision = 4;
        assert_ne!(
            RangeFlightKey::from_request(&req, 5),
            RangeFlightKey::from_request(&other, 5)
        );
        let mut tasks = Vec::new();
        for i in 0..32 {
            let db = db.clone();
            let (query, want) = if i % 2 == 0 {
                (req.clone(), b'b')
            } else {
                (other.clone(), b'c')
            };
            tasks.push(tokio::spawn(async move {
                let resp = db.range_coalesced(query, 1, 1).await.unwrap();
                assert_eq!(resp.count, 3);
                assert!(resp.more);
                assert_eq!(resp.kvs[0].key, [want]);
                assert_eq!(resp.kvs[0].value.len(), 0);
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        let mut point = RangeRequest::point(vec![b'a']);
        point.options.max_mod_revision = 4;
        for rev in [0, 5] {
            point.revision = rev;
            let resp = db.range(&point, 1, 1).unwrap();
            assert_eq!(resp.count, 1);
            assert_eq!(resp.kvs.len(), 0);
        }
        let query = RangeRequest { revision: 4, ..req };
        let tx = TxnRequest {
            success: vec![TxnOp::Range(query.clone())],
            ..TxnRequest::default()
        };
        let resp = db.apply_txn(0, 1, 1, &tx).unwrap().0;
        let TxnOpResponse::Range(page) = &resp.responses[0] else {
            panic!()
        };
        assert_eq!(page, &db.range(&query, 1, 1).unwrap());
        assert!(!page.more);
        assert_eq!(page.kvs[0].key, b"b");
        let count = RangeRequest {
            count_only: true,
            ..query
        };
        let resp = db.range(&count, 1, 1).unwrap();
        assert_eq!(resp.count, 3);
        assert!(!resp.more);
        assert_eq!(resp.kvs.len(), 0);
    }
}
