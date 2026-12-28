use super::{Change, CommittedWatchBatch, MvccEngine, Root, StorageError};
use crate::proto::{
    CompareOp, CompareTarget, DeleteRangeRequest, KeyValue, PutRequest, PutResponse, RangeRequest,
    ResponseHeader, TxnCompare, TxnOp, TxnOpResponse, TxnRequest, TxnResponse, key_in_range,
};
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
}

struct Transaction {
    root: Root,
    events: Vec<Change>,
}

impl Transaction {
    fn visible(&self) -> u64 {
        self.root.meta.current_revision + u64::from(!self.events.is_empty())
    }
}

impl MvccEngine {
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
        let mut committed = self.root.write();
        let meta = committed.meta;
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

        let mut txn = Transaction {
            root: committed.clone(),
            events: Vec::new(),
        };
        let (succeeded, mut responses) = self.exec_txn_recursive(req, &mut txn, 0)?;
        let header = self.make_header(member_id, log_term, txn.visible());
        stamp_txn_headers(&mut responses, header);
        let response = TxnResponse {
            header,
            succeeded,
            responses,
        };
        let batch = self.publish(&mut txn.root, log_index, log_term, txn.events)?;
        *committed = txn.root;
        Ok((response, batch))
    }

    fn exec_txn_recursive(
        &self,
        req: &TxnRequest,
        txn: &mut Transaction,
        depth: usize,
    ) -> Result<(bool, Vec<TxnOpResponse>), StorageError> {
        if depth > 16 {
            return Err(StorageError::InvalidArgument(
                "nested Txn depth exceeded limit 16".to_owned(),
            ));
        }
        let candidate_rev = txn.root.meta.current_revision + 1;
        let visible_rev = txn.root.meta.current_revision;
        let succeeded = self.evaluate_compares(&txn.root, visible_rev, &req.compares)?;
        let ops = if succeeded {
            &req.success
        } else {
            &req.failure
        };

        let mut responses = Vec::with_capacity(ops.len());
        for op in ops {
            let cur_vis = txn.visible();
            match op {
                TxnOp::Range(r_req) => {
                    let target_rev = txn.root.meta.resolve_revision(r_req.revision, cur_vis)?;
                    let resp = txn.root.scan(
                        &self.cipher,
                        r_req,
                        target_rev,
                        ResponseHeader::default(),
                    )?;
                    responses.push(TxnOpResponse::Range(resp));
                }
                TxnOp::Put(p_req) => {
                    let change = txn.root.prepare_put(p_req, candidate_rev, &self.cipher)?;
                    let prev_kv = change.previous_value(&self.cipher, p_req.prev_kv)?;
                    txn.root.apply(&change)?;
                    txn.events.push(change);
                    responses.push(TxnOpResponse::Put(PutResponse {
                        header: ResponseHeader::default(),
                        prev_kv,
                    }));
                }
                TxnOp::DeleteRange(d_req) => {
                    let deleted = txn.root.delete(d_req, &self.cipher, &mut txn.events)?;
                    responses.push(TxnOpResponse::DeleteRange(deleted));
                }
                TxnOp::Txn(sub_req) => {
                    let (sub_ok, sub_resps) = self.exec_txn_recursive(sub_req, txn, depth + 1)?;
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

    fn evaluate_compares(
        &self,
        root: &Root,
        visible_rev: u64,
        compares: &[TxnCompare],
    ) -> Result<bool, StorageError> {
        for cmp in compares {
            let req = RangeRequest {
                key: cmp.key.clone(),
                range_end: cmp.range_end.clone(),
                keys_only: cmp.target != CompareTarget::Value,
                ..Default::default()
            };
            let rows = root
                .scan(&self.cipher, &req, visible_rev, ResponseHeader::default())?
                .kvs;
            let matches = if rows.is_empty() {
                eval_single_compare(cmp, None)
            } else {
                rows.iter().all(|row| eval_single_compare(cmp, Some(row)))
            };
            if !matches {
                return Ok(false);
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
