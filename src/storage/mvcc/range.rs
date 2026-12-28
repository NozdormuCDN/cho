use super::{
    KEY_REVS_TABLE, META_TABLE, PersistedMeta, RedbMvccEngine, StoredVersionRecord,
    decode_composite_key, encode_composite_key,
};
use crate::proto::{KeyValue, RangeRequest, RangeResponse, ResponseHeader, key_in_range};
use crate::storage::{RangeFlightKey, StorageError};
use redb::{ReadableDatabase, ReadableTable};
use std::ops::Bound;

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
            if let Some(mut kv) = hit
                && kv.mod_revision <= revision
            {
                if req.keys_only {
                    kv.value.clear();
                }
                return Ok(RangeResponse {
                    header: self.make_header(member_id, raft_term, revision),
                    kvs: if req.count_only { Vec::new() } else { vec![kv] },
                    more: false,
                    count: 1,
                });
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

    #[allow(clippy::too_many_lines)]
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
        // Single-key point query: exact O(log N) B-Tree range seek.
        if req.range_end.is_empty() {
            let found = self
                .cipher
                .lookup_key_at_rev(tbl, &req.key, target_rev, req.keys_only)?;
            return match found {
                Some(kv) => Ok(RangeResponse {
                    header,
                    kvs: if req.count_only { Vec::new() } else { vec![kv] },
                    more: false,
                    count: 1,
                }),
                None => Ok(RangeResponse {
                    header,
                    kvs: Vec::new(),
                    more: false,
                    count: 0,
                }),
            };
        }

        // Multi-key range scan `[req.key, req.range_end)` using O(log N) distinct-key leapfrogging.
        let mut lower = Bound::Included(encode_composite_key(&req.key, u64::MAX));
        let upper_vec = if req.range_end == [0] {
            None
        } else {
            Some(encode_composite_key(&req.range_end, u64::MAX))
        };

        let limit = usize::try_from(req.limit).unwrap_or(usize::MAX);
        let has_limit = req.limit > 0;
        let mut kvs = Vec::new();
        let mut total_count = 0u64;
        let mut more = false;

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

            let need_kv = !req.count_only && (!has_limit || kvs.len() < limit);
            if head_entry_rev <= target_rev {
                let rec: StoredVersionRecord = postcard::from_bytes(&val_bytes)?;
                if !rec.is_tombstone {
                    total_count += 1;
                    if need_kv {
                        let value = if req.keys_only {
                            Vec::new()
                        } else {
                            (*self
                                .cipher
                                .open(&cur_key, head_entry_rev, &rec.envelope_value)?)
                            .clone()
                        };
                        kvs.push(KeyValue {
                            key: cur_key.clone(),
                            create_revision: rec.create_revision,
                            mod_revision: head_entry_rev,
                            version: rec.version,
                            value,
                            lease: rec.lease,
                        });
                    } else if has_limit && kvs.len() >= limit {
                        more = true;
                    }
                }
            } else if let Some(hist_kv) = self.cipher.lookup_key_at_rev(
                tbl,
                &cur_key,
                target_rev,
                req.keys_only || !need_kv,
            )? {
                total_count += 1;
                if need_kv {
                    kvs.push(hist_kv);
                } else if has_limit && kvs.len() >= limit {
                    more = true;
                }
            }

            // Leapfrog past all older historical versions of `cur_key` in O(log N)!
            lower = Bound::Excluded(encode_composite_key(&cur_key, 0));
        }

        Ok(RangeResponse {
            header,
            kvs,
            more,
            count: total_count,
        })
    }
}
