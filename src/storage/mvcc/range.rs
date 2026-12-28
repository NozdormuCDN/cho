use super::{
    KEY_REVS_TABLE, META_TABLE, PersistedMeta, RedbMvccEngine, StoredVersionRecord,
    decode_composite_key, encode_composite_key,
};
use crate::proto::{
    KeyValue, RangeOptions, RangeRequest, RangeResponse, ResponseHeader, SortOrder, SortTarget,
    key_in_range,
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
        !self.req.keys_only || self.req.options.target == SortTarget::Value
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
        let resp = self.scan_table_at_revision(&tbl, req, target_rev, cur_rev, header)?;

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
                self.scan_table_at_revision(&table, &req, target, head, ResponseHeader::default())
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
        _head_rev: u64,
        header: ResponseHeader,
    ) -> Result<RangeResponse, StorageError>
    where
        T: ReadableTable<&'static [u8], &'static [u8]>,
    {
        if req.range_end.is_empty() {
            let found = self.cipher.lookup_key_at_rev(
                tbl,
                &req.key,
                target_rev,
                req.keys_only || req.count_only,
            )?;
            return Ok(req.point_response(header, found));
        }

        // Multi-key range scan `[req.key, req.range_end)` using O(log N) distinct-key leapfrogging.
        let mut lower = Bound::Included(encode_composite_key(&req.key, u64::MAX));
        let upper_vec = if req.range_end == [0] {
            None
        } else {
            Some(encode_composite_key(&req.range_end, u64::MAX))
        };

        let mut page = Page::new(req, header);
        loop {
            let upper_bound = match &upper_vec {
                Some(u) => Bound::Excluded(u.as_slice()),
                None => Bound::Unbounded,
            };
            let lower_bound = match &lower {
                Bound::Included(v) => Bound::Included(v.as_slice()),
                Bound::Excluded(v) => Bound::Excluded(v.as_slice()),
                Bound::Unbounded => Bound::Unbounded,
            };

            let next_head = {
                let mut iter = tbl
                    .range::<&[u8]>((lower_bound, upper_bound))
                    .map_err(|e| StorageError::Redb(e.to_string()))?;
                match iter.next() {
                    Some(res) => {
                        let (ck, cv) = res.map_err(|e| StorageError::Redb(e.to_string()))?;
                        Some((ck.value().to_vec(), cv.value().to_vec()))
                    }
                    None => None,
                }
            };
            let Some((comp_key_bytes, val_bytes)) = next_head else {
                break;
            };
            let (cur_key, head_entry_rev) = decode_composite_key(&comp_key_bytes)?;

            if !key_in_range(&cur_key, &req.key, &req.range_end) {
                break;
            }

            if head_entry_rev <= target_rev {
                let rec: StoredVersionRecord = postcard::from_bytes(&val_bytes)?;
                if !rec.is_tombstone && page.wants(rec.create_revision, head_entry_rev) {
                    let value = if page.needs_value() {
                        self.cipher
                            .open(&cur_key, head_entry_rev, &rec.envelope_value)?
                            .to_vec()
                    } else {
                        Vec::new()
                    };
                    page.response.kvs.push(KeyValue {
                        key: cur_key.clone(),
                        create_revision: rec.create_revision,
                        mod_revision: head_entry_rev,
                        version: rec.version,
                        value,
                        lease: rec.lease,
                    });
                }
            } else if let Some(kv) = self.cipher.lookup_key_at_rev(
                tbl,
                &cur_key,
                target_rev,
                !page.needs_value() || page.response.kvs.len() >= page.materialize,
            )? && page.wants(kv.create_revision, kv.mod_revision)
            {
                page.response.kvs.push(kv);
            }

            // Leapfrog past all older historical versions of `cur_key` in O(log N)!
            lower = Bound::Excluded(encode_composite_key(&cur_key, 0));
        }

        Ok(page.finish())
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
