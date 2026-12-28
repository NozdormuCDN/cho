use super::key::index_key;
use super::{
    Change, DeleteRangeRequest, DeleteRangeResponse, MvccEngine, Root, ValueCipher, Version,
};
use crate::proto::{
    KeyValue, RangeOptions, RangeRequest, RangeResponse, ResponseHeader, SortOrder, SortTarget,
};
use crate::storage::{RangeFlightKey, StorageError};
use std::ops::Bound;
use std::sync::Arc;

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

impl MvccEngine {
    #[doc = "Queries a single published head or retained historical revision."]
    #[doc = "# Errors"]
    #[doc = "Rejects unavailable revisions and unreadable values."]
    pub fn range(
        &self,
        req: &RangeRequest,
        member_id: u64,
        raft_term: u64,
    ) -> Result<RangeResponse, StorageError> {
        let mut fill = None;
        if req.revision == 0
            && req.range_end.is_empty()
            && let Some(cache) = self.cache()
        {
            let head = self.current_revision();
            let (found, generation) = cache.lookup(&req.key);
            if let Some(hit) = found
                && hit.mod_revision <= head
            {
                return Ok(
                    req.point_response(self.make_header(member_id, raft_term, head), Some(hit))
                );
            }
            if !req.keys_only && !req.count_only {
                fill = Some((cache, generation));
            }
        }
        let root = self.root.read();
        let head = root.meta.current_revision;
        let target = root.meta.resolve_revision(req.revision, head)?;
        let target = if target == head { 0 } else { target };
        let header = self.make_header(member_id, raft_term, head);
        if !req.range_end.is_empty() {
            let pinned = root.clone();
            drop(root);
            return pinned.scan(&self.cipher, req, target, header);
        }
        let found = root.get(&req.key, target);
        drop(root);
        let kv = found
            .map(|row| {
                let include = !req.keys_only
                    && !req.count_only
                    && req
                        .options
                        .matches(row.meta.create_revision, row.meta.mod_revision);
                row.project(&self.cipher, include)
            })
            .transpose()?;
        let response = req.point_response(header, kv);
        if let Some((cache, generation)) = fill
            && let Some(kv) = response.kvs.first()
        {
            cache.fill(kv, generation);
        }
        Ok(response)
    }

    #[doc = "Coalesces identical scans at the same pinned revision."]
    #[doc = "# Errors"]
    #[doc = "Reports the same failures as a direct range."]
    pub async fn range_coalesced(
        &self,
        req: RangeRequest,
        member_id: u64,
        raft_term: u64,
    ) -> Result<RangeResponse, StorageError> {
        if req.range_end.is_empty() {
            return self.range(&req, member_id, raft_term);
        }
        let root = self.root.read().clone();
        let head = root.meta.current_revision;
        let target = root.meta.resolve_revision(req.revision, head)?;
        let target = if target == head { 0 } else { target };
        let flight_key = RangeFlightKey::from_request(&req, head);
        let mut response = self
            .singleflight
            .execute(flight_key, || async {
                root.scan(&self.cipher, &req, target, ResponseHeader::default())
            })
            .await?;
        response.header = self.make_header(member_id, raft_term, head);
        Ok(response)
    }
}

impl Root {
    fn visit(
        &self,
        key: &[u8],
        end: &[u8],
        revision: u64,
        mut visitor: impl FnMut(&Arc<Version>) -> Result<(), StorageError>,
    ) -> Result<(), StorageError> {
        if end.is_empty() {
            if let Some(row) = self.get(key, revision) {
                visitor(&row)?;
            }
            return Ok(());
        }
        if end != [0] && key >= end {
            return Ok(());
        }
        let lower = Bound::Included(index_key(key));
        let upper = if end == [0] {
            Bound::Unbounded
        } else {
            Bound::Excluded(index_key(end))
        };
        let mut accept = |row: &Arc<Version>| {
            if row.meta.version == 0 {
                return Ok(());
            }
            visitor(row)
        };
        if revision == 0 || revision > self.meta.current_revision {
            for (_, row, _, _) in self.keys.range((lower, upper)) {
                accept(row)?;
            }
        } else {
            for (_, row, _, _) in self.keys.scan_at_ts((lower, upper), revision) {
                accept(row)?;
            }
        }
        Ok(())
    }

    pub(super) fn scan(
        &self,
        cipher: &ValueCipher,
        req: &RangeRequest,
        target: u64,
        header: ResponseHeader,
    ) -> Result<RangeResponse, StorageError> {
        let mut page = Page::new(req, header);
        self.visit(&req.key, &req.range_end, target, |row| {
            if page.wants(row.meta.create_revision, row.meta.mod_revision) {
                page.response
                    .kvs
                    .push(row.project(cipher, page.needs_value())?);
            }
            Ok(())
        })?;
        let deferred = page.defer_values;
        let mut response = page.finish();
        if deferred {
            for kv in &mut response.kvs {
                let version = self.get(&kv.key, kv.mod_revision).ok_or_else(|| {
                    StorageError::Integrity("missing selected version".to_owned())
                })?;
                *kv = version.project(cipher, true)?;
            }
        }
        Ok(response)
    }

    pub(super) fn delete(
        &mut self,
        req: &DeleteRangeRequest,
        cipher: &ValueCipher,
        events: &mut Vec<Change>,
    ) -> Result<DeleteRangeResponse, StorageError> {
        let revision = self.meta.current_revision + 1;
        let mut previous = Vec::new();
        self.visit(&req.key, &req.range_end, 0, |row| {
            previous.push(row.clone());
            Ok(())
        })?;
        let mut response = DeleteRangeResponse {
            deleted: previous.len() as u64,
            ..Default::default()
        };
        for row in previous {
            if req.prev_kv {
                response.prev_kvs.push(row.project(cipher, true)?);
            }
            let change = Change::delete(row, revision);
            self.apply(&change)?;
            events.push(change);
        }
        Ok(response)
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
        let db = MvccEngine::open(config, Arc::default()).unwrap();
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
        let db = MvccEngine::open(config, Arc::default()).unwrap();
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
        let root = db.root.read().clone();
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
                let pinned = root
                    .scan(db.cipher(), &request, first, ResponseHeader::default())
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
        let db = Arc::new(MvccEngine::open(cfg, Arc::default()).unwrap());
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
