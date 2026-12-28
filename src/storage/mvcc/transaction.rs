use super::{
    CacheChange, CommittedWatchBatch, KEY_REVS_TABLE, PersistedMeta, REV_INDEX_TABLE,
    RedbMvccEngine, StorageError, StoredRevEvent,
};
use crate::proto::{
    CompareOp, CompareTarget, DeleteRangeRequest, DeleteRangeResponse, KeyValue, PutRequest,
    PutResponse, RangeRequest, ResponseHeader, TxnCompare, TxnOp, TxnOpResponse, TxnRequest,
    TxnResponse, WatchEvent, WatchEventKind, key_in_range,
};
use redb::WriteTransaction;
use std::collections::BTreeSet;

fn validate_key(key: &[u8]) -> Result<(), StorageError> {
    if key.is_empty() {
        return Err(StorageError::InvalidArgument(
            "etcdserver: key is not provided".to_owned(),
        ));
    }
    Ok(())
}

impl RangeRequest {
    pub(crate) fn validate(&self) -> Result<(), StorageError> {
        validate_key(&self.key)
    }
}

impl DeleteRangeRequest {
    pub(crate) fn validate(&self) -> Result<(), StorageError> {
        validate_key(&self.key)
    }
}

impl PutRequest {
    pub(crate) fn validate(&self) -> Result<(), StorageError> {
        validate_key(&self.key)?;
        if self.ignore_value && !self.value.is_empty() {
            return Err(StorageError::InvalidArgument(
                "etcdserver: value is provided".to_owned(),
            ));
        }
        if self.ignore_lease && self.lease != 0 {
            return Err(StorageError::InvalidArgument(
                "etcdserver: lease is provided".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Default)]
struct Writes<'a> {
    puts: BTreeSet<&'a [u8]>,
    deletes: Vec<&'a DeleteRangeRequest>,
}

impl<'a> Writes<'a> {
    fn conflicts(&self, key: &[u8]) -> bool {
        self.puts.contains(key)
            || self
                .deletes
                .iter()
                .any(|delete| key_in_range(key, &delete.key, &delete.range_end))
    }

    fn branch(ops: &'a [TxnOp], budget: usize, depth: usize) -> Result<Self, StorageError> {
        let duplicate = || {
            StorageError::InvalidArgument(
                "etcdserver: duplicate key given in txn request".to_owned(),
            )
        };
        let mut writes = Self::default();
        for op in ops {
            match op {
                TxnOp::Put(put) => {
                    put.validate()?;
                    if writes.conflicts(&put.key) {
                        return Err(duplicate());
                    }
                    writes.puts.insert(&put.key);
                }
                TxnOp::DeleteRange(delete) => {
                    delete.validate()?;
                    if writes
                        .puts
                        .iter()
                        .any(|key| key_in_range(key, &delete.key, &delete.range_end))
                    {
                        return Err(duplicate());
                    }
                    writes.deletes.push(delete);
                }
                TxnOp::Txn(child) => {
                    let child = child.writes(budget, depth + 1)?;
                    if child.puts.iter().any(|key| writes.conflicts(key))
                        || writes.puts.iter().any(|key| child.conflicts(key))
                    {
                        return Err(duplicate());
                    }
                    writes.puts.extend(child.puts);
                    writes.deletes.extend(child.deletes);
                }
                TxnOp::Range(range) => range.validate()?,
            }
        }
        Ok(writes)
    }
}

impl TxnRequest {
    pub(crate) fn validate(&self) -> Result<(), StorageError> {
        self.writes(128, 0).map(drop)
    }

    fn writes(&self, budget: usize, depth: usize) -> Result<Writes<'_>, StorageError> {
        let count = self
            .compares
            .len()
            .max(self.success.len())
            .max(self.failure.len());
        if count > budget || depth > 16 {
            return Err(StorageError::InvalidArgument(
                "etcdserver: too many operations in txn request".to_owned(),
            ));
        }
        for cmp in &self.compares {
            validate_key(&cmp.key)?;
        }
        let mut writes = Writes::branch(&self.success, budget - count, depth)?;
        let other = Writes::branch(&self.failure, budget - count, depth)?;
        writes.puts.extend(other.puts);
        writes.deletes.extend(other.deletes);
        Ok(writes)
    }

    #[cfg(feature = "raft")]
    pub(crate) fn requires_resolution(&self) -> bool {
        self.compares
            .iter()
            .any(|cmp| cmp.target == CompareTarget::Lease)
            || self.success.iter().chain(&self.failure).any(|op| match op {
                TxnOp::Txn(_) => true,
                TxnOp::Range(req) => {
                    req.revision != 0 || req.options != crate::proto::RangeOptions::default()
                }
                _ => false,
            })
    }
}

struct Transaction<'a> {
    base: PersistedMeta,
    replay: bool,
    resolved: Option<&'a mut Vec<TxnOp>>,
    history: Vec<StoredRevEvent>,
    events: Vec<WatchEvent>,
}

impl Transaction<'_> {
    fn visible(&self) -> u64 {
        self.base.current_revision + u64::from(!self.history.is_empty())
    }
}

impl RedbMvccEngine {
    /// Applies an atomic compare-and-swap [`TxnRequest`].
    ///
    /// **Strict MVCC Determinism**: `current_revision` increments by `1` **if and only if** the
    /// executed branch performs at least one actual KV mutation (`Put`, or `DeleteRange` with
    /// `deleted > 0`). Failed CAS transactions that only return `Range` reads do **not** increment
    /// `current_revision`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on invalid lease reference or storage failure.
    pub fn apply_txn(
        &self,
        log_index: u64,
        log_term: u64,
        member_id: u64,
        req: &TxnRequest,
    ) -> Result<(TxnResponse, Option<CommittedWatchBatch>), StorageError> {
        req.validate()?;
        self.execute_transaction(log_index, log_term, member_id, req, false, None)
    }

    #[cfg(feature = "raft")]
    pub(crate) fn replay_txn(
        &self,
        log_index: u64,
        log_term: u64,
        member_id: u64,
        req: &TxnRequest,
    ) -> Result<(TxnResponse, Option<CommittedWatchBatch>), StorageError> {
        self.execute_transaction(log_index, log_term, member_id, req, true, None)
    }

    #[cfg(feature = "raft")]
    pub(crate) fn resolve_txn(
        &self,
        log_term: u64,
        member_id: u64,
        req: &TxnRequest,
    ) -> Result<(TxnResponse, TxnRequest), StorageError> {
        let mut resolved = TxnRequest::default();
        let (response, _) = self.execute_transaction(
            0,
            log_term,
            member_id,
            req,
            false,
            Some(&mut resolved.success),
        )?;
        Ok((response, resolved))
    }

    fn execute_transaction(
        &self,
        log_index: u64,
        log_term: u64,
        member_id: u64,
        req: &TxnRequest,
        replay: bool,
        resolved: Option<&mut Vec<TxnOp>>,
    ) -> Result<(TxnResponse, Option<CommittedWatchBatch>), StorageError> {
        let mut committed = self.write_gate.lock();
        let mut meta = *committed;
        if log_index != 0 && log_index <= meta.applied_log_index {
            let hdr = self.make_header(member_id, log_term, meta.current_revision);
            return Ok((
                TxnResponse {
                    header: hdr,
                    succeeded: false,
                    responses: Vec::new(),
                },
                None,
            ));
        }

        let wtxn = self.begin_amortized_write()?;
        let mut txn = Transaction {
            base: meta,
            replay,
            resolved,
            history: Vec::new(),
            events: Vec::new(),
        };
        let (succeeded, mut responses) = self.exec_txn_recursive(&wtxn, req, &mut txn, 0)?;
        meta.current_revision = txn.visible();
        let header = self.make_header(member_id, log_term, meta.current_revision);
        stamp_txn_headers(&mut responses, header);
        let response = TxnResponse {
            header,
            succeeded,
            responses,
        };
        if txn.resolved.is_some() {
            return Ok((response, None));
        }
        if !txn.history.is_empty() {
            let mut rev_tbl = wtxn
                .open_table(REV_INDEX_TABLE)
                .map_err(|e| StorageError::Redb(e.to_string()))?;
            let encoded = postcard::to_stdvec(&txn.history)?;
            rev_tbl
                .insert(meta.current_revision, encoded.as_slice())
                .map_err(|e| StorageError::Redb(e.to_string()))?;
        }
        if log_index > 0 {
            meta.applied_log_index = log_index;
            meta.applied_log_term = log_term;
        }
        self.save_meta_and_commit(&mut committed, meta, wtxn, CacheChange::Events(&txn.events))?;
        let batch = (!txn.events.is_empty()).then_some(CommittedWatchBatch {
            revision: meta.current_revision,
            events: txn.events,
        });
        Ok((response, batch))
    }

    fn exec_txn_recursive(
        &self,
        wtxn: &WriteTransaction,
        req: &TxnRequest,
        txn: &mut Transaction<'_>,
        depth: usize,
    ) -> Result<(bool, Vec<TxnOpResponse>), StorageError> {
        if depth > 16 {
            return Err(StorageError::InvalidArgument(
                "nested Txn depth exceeded limit 16".to_owned(),
            ));
        }
        let candidate_rev = txn.base.current_revision + 1;
        let visible_rev = if txn.replay {
            txn.visible()
        } else {
            txn.base.current_revision
        };
        let succeeded = self.evaluate_compares_in_wtxn(wtxn, visible_rev, &req.compares)?;
        let ops = if succeeded {
            &req.success
        } else {
            &req.failure
        };

        let mut responses = Vec::with_capacity(ops.len());
        for op in ops {
            let cur_vis = txn.visible();
            if let Some(ops) = &mut txn.resolved
                && matches!(op, TxnOp::Put(_) | TxnOp::DeleteRange(_))
            {
                ops.push(op.clone());
            }
            match op {
                TxnOp::Range(r_req) => {
                    let target_rev = if txn.replay && r_req.revision != 0 {
                        r_req.revision
                    } else {
                        txn.base.resolve_revision(r_req.revision, cur_vis)?
                    };
                    let tbl = wtxn
                        .open_table(KEY_REVS_TABLE)
                        .map_err(|e| StorageError::Redb(e.to_string()))?;
                    let resp = self.scan_table_at_revision(
                        &tbl,
                        r_req,
                        target_rev,
                        cur_vis,
                        ResponseHeader::default(),
                    )?;
                    responses.push(TxnOpResponse::Range(resp));
                }
                TxnOp::Put(p_req) => {
                    let (prev_kv, new_kv) =
                        self.exec_put_in_txn(wtxn, candidate_rev, p_req, &mut txn.history)?;
                    txn.events.push(WatchEvent {
                        kind: WatchEventKind::Put,
                        kv: new_kv,
                        prev_kv: prev_kv.clone(),
                    });
                    responses.push(TxnOpResponse::Put(PutResponse {
                        header: ResponseHeader::default(),
                        prev_kv: if p_req.prev_kv { prev_kv } else { None },
                    }));
                }
                TxnOp::DeleteRange(d_req) => {
                    let deleted_prevs = self.exec_delete_in_txn(
                        wtxn,
                        cur_vis,
                        candidate_rev,
                        d_req,
                        &mut txn.history,
                        &mut txn.events,
                    )?;
                    let deleted = deleted_prevs.len() as u64;
                    responses.push(TxnOpResponse::DeleteRange(DeleteRangeResponse {
                        header: ResponseHeader::default(),
                        deleted,
                        prev_kvs: if d_req.prev_kv {
                            deleted_prevs
                        } else {
                            Vec::new()
                        },
                    }));
                }
                TxnOp::Txn(sub_req) => {
                    let (sub_ok, sub_resps) =
                        self.exec_txn_recursive(wtxn, sub_req, txn, depth + 1)?;
                    responses.push(TxnOpResponse::Txn(TxnResponse {
                        header: ResponseHeader::default(),
                        succeeded: sub_ok,
                        responses: sub_resps,
                    }));
                }
            }
        }
        Ok((succeeded, responses))
    }

    fn evaluate_compares_in_wtxn(
        &self,
        wtxn: &WriteTransaction,
        visible_rev: u64,
        compares: &[TxnCompare],
    ) -> Result<bool, StorageError> {
        if compares.is_empty() {
            return Ok(true);
        }
        let tbl = wtxn
            .open_table(KEY_REVS_TABLE)
            .map_err(|e| StorageError::Redb(e.to_string()))?;
        for cmp in compares {
            if cmp.range_end.is_empty() {
                let kv = self
                    .cipher
                    .lookup_key_at_rev(&tbl, &cmp.key, visible_rev, false)?;
                if !eval_single_compare(cmp, kv.as_ref()) {
                    return Ok(false);
                }
            } else {
                let req = RangeRequest {
                    key: cmp.key.clone(),
                    range_end: cmp.range_end.clone(),
                    limit: 0,
                    revision: visible_rev,
                    serializable: true,
                    keys_only: cmp.target != CompareTarget::Value,
                    ..RangeRequest::default()
                };
                let range_resp = self.scan_table_at_revision(
                    &tbl,
                    &req,
                    visible_rev,
                    visible_rev,
                    ResponseHeader::default(),
                )?;
                if range_resp.kvs.is_empty() {
                    if !eval_single_compare(cmp, None) {
                        return Ok(false);
                    }
                } else {
                    for kv in &range_resp.kvs {
                        if !eval_single_compare(cmp, Some(kv)) {
                            return Ok(false);
                        }
                    }
                }
            }
        }
        Ok(true)
    }
}

fn eval_single_compare(cmp: &TxnCompare, kv: Option<&KeyValue>) -> bool {
    match cmp.target {
        CompareTarget::Version => {
            let lhs = kv.map_or(0, |k| k.version);
            compare_ord(&lhs, &cmp.int_value, cmp.op)
        }
        CompareTarget::Create => {
            let lhs = kv.map_or(0, |k| k.create_revision);
            compare_ord(&lhs, &cmp.int_value, cmp.op)
        }
        CompareTarget::Mod => {
            let lhs = kv.map_or(0, |k| k.mod_revision);
            compare_ord(&lhs, &cmp.int_value, cmp.op)
        }
        CompareTarget::Lease => compare_ord(
            &kv.map_or(0, |k| k.lease),
            &cmp.int_value.cast_signed(),
            cmp.op,
        ),
        CompareTarget::Value => {
            let Some(k) = kv else {
                return false;
            };
            compare_ord(k.value.as_slice(), cmp.byte_value.as_slice(), cmp.op)
        }
    }
}

fn compare_ord<T: Ord + ?Sized>(lhs: &T, rhs: &T, op: CompareOp) -> bool {
    match op {
        CompareOp::Equal => lhs == rhs,
        CompareOp::Greater => lhs > rhs,
        CompareOp::Less => lhs < rhs,
        CompareOp::NotEqual => lhs != rhs,
    }
}

fn stamp_txn_headers(responses: &mut [TxnOpResponse], header: ResponseHeader) {
    for r in responses {
        match r {
            TxnOpResponse::Range(x) => x.header = header,
            TxnOpResponse::Put(x) => x.header = header,
            TxnOpResponse::DeleteRange(x) => x.header = header,
            TxnOpResponse::Txn(x) => {
                x.header = header;
                stamp_txn_headers(&mut x.responses, header);
            }
        }
    }
}
