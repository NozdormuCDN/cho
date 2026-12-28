use super::*;
use crate::proto::{CompareOp, TxnCompare, TxnOp, TxnOpResponse, TxnRequest};
use tempfile::tempdir;

fn put(key: &[u8]) -> TxnOp {
    TxnOp::Put(PutRequest::new(key.to_vec(), b"value".to_vec()))
}

fn transaction(ops: Vec<TxnOp>) -> TxnRequest {
    TxnRequest {
        success: ops,
        ..TxnRequest::default()
    }
}

#[test]
fn transaction_rolls_back_invalid_revisions_and_lease_attachments() {
    let dir = tempdir().unwrap();
    let db =
        RedbMvccEngine::open(MvccConfig::new(dir.path().join("db"), 42), Arc::default()).unwrap();
    let key = b"k";
    let mut req = PutRequest::new(key.to_vec(), b"first".to_vec());
    db.apply_put(1, 1, 1, &req).unwrap();
    req.value = b"second".to_vec();
    db.apply_put(2, 1, 1, &req).unwrap();
    db.apply_compact(
        3,
        1,
        1,
        &CompactRequest {
            revision: 3,
            physical: true,
        },
    )
    .unwrap();
    db.apply_lease_grant(4, 1, 1, 39, 60).unwrap();
    let before = db.unsynced_commits.load(Ordering::Relaxed);
    req.lease = 39;
    req.value = b"marker".to_vec();
    let put = TxnOp::Put(req);
    let read = |revision| {
        TxnOp::Range(RangeRequest {
            revision,
            ..RangeRequest::point(key.to_vec())
        })
    };
    let absent = TxnCompare::version(b"k".to_vec(), CompareOp::Equal, 0);
    for revision in [2, 4, 103] {
        for mut ops in [
            vec![put.clone(), read(revision)],
            vec![read(revision), put.clone()],
        ] {
            let nested = TxnOp::Txn(TxnRequest {
                compares: vec![absent.clone()],
                failure: ops.clone(),
                ..TxnRequest::default()
            });
            for txn in [
                transaction(vec![nested]),
                transaction(std::mem::take(&mut ops)),
            ] {
                let err = db.apply_txn(5, 1, 1, &txn).unwrap_err();
                if revision == 2 {
                    assert!(matches!(
                        err,
                        StorageError::Compacted {
                            compact_revision: 3
                        }
                    ));
                } else {
                    assert!(matches!(
                        err,
                        StorageError::FutureRevision { current: 3, .. }
                    ));
                }
                assert_eq!(db.applied_position(), (4, 1));
                assert_eq!(db.unsynced_commits.load(Ordering::Relaxed), before);
                assert_eq!(db.current_revision(), 3);
                assert_eq!(db.get_lease(39).unwrap().unwrap().attached_keys.len(), 0);
                assert_eq!(db.changes_in_revision_range(4, 5).unwrap().len(), 0);
                let point = RangeRequest::point(key.to_vec());
                assert_eq!(db.range(&point, 1, 1).unwrap().kvs[0].value, b"second");
                assert_eq!(
                    db.range(
                        &RangeRequest {
                            revision: 3,
                            ..point
                        },
                        1,
                        1
                    )
                    .unwrap()
                    .kvs[0]
                        .value,
                    b"second"
                );
            }
        }
    }
    let valid = TxnRequest {
        failure: vec![read(2)],
        ..transaction(vec![put, read(0), read(3)])
    };
    let (resp, batch) = db.apply_txn(5, 1, 1, &valid).unwrap();
    assert_eq!(resp.header.revision, 4);
    assert_eq!(batch.unwrap().events.len(), 1);
    let [_, TxnOpResponse::Range(latest), TxnOpResponse::Range(old)] = &resp.responses[..] else {
        panic!()
    };
    assert_eq!(latest.kvs[0].value, b"marker");
    assert_eq!(old.kvs[0].value, b"second");
}

#[test]
fn transaction_rejects_intersecting_writes_only_on_shared_paths() {
    let dir = tempdir().unwrap();
    let db =
        RedbMvccEngine::open(MvccConfig::new(dir.path().join("db"), 42), Arc::default()).unwrap();
    let delete = TxnOp::DeleteRange(DeleteRangeRequest::prefix(b"/".to_vec()));
    let branch = TxnRequest {
        success: vec![put(b"/k")],
        failure: vec![put(b"/k")],
        ..TxnRequest::default()
    };
    let nested = TxnOp::Txn(branch.clone());
    for ops in [
        vec![put(b"/k"), put(b"/k")],
        vec![delete.clone(), put(b"/k")],
        vec![nested.clone(), delete.clone()],
        vec![nested.clone(), nested],
        vec![
            put(b"/k"),
            TxnOp::Txn(TxnRequest {
                failure: vec![delete.clone()],
                ..TxnRequest::default()
            }),
        ],
    ] {
        assert!(matches!(
            db.apply_txn(1, 1, 1, &transaction(ops)),
            Err(StorageError::InvalidArgument(_))
        ));
        assert_eq!(db.current_revision(), 1);
    }
    let (resp, _) = db.apply_txn(1, 1, 1, &branch).unwrap();
    assert_eq!(resp.header.revision, 2);
    let (resp, _) = db
        .apply_txn(2, 1, 1, &transaction(vec![delete.clone(), delete]))
        .unwrap();
    assert_eq!(resp.header.revision, 3);
}

#[test]
fn transaction_checks_untaken_inputs_and_duplicate_compaction() {
    let dir = tempdir().unwrap();
    let db =
        RedbMvccEngine::open(MvccConfig::new(dir.path().join("db"), 42), Arc::default()).unwrap();
    for invalid in [
        TxnOp::Put(PutRequest {
            ignore_value: true,
            ..PutRequest::new(vec![1], vec![2])
        }),
        TxnOp::Put(PutRequest {
            ignore_lease: true,
            lease: 7,
            key: vec![1],
            ..PutRequest::default()
        }),
        TxnOp::Range(RangeRequest::default()),
        TxnOp::DeleteRange(DeleteRangeRequest::default()),
        put(b""),
    ] {
        let req = TxnRequest {
            failure: vec![invalid],
            ..transaction(vec![put(b"k")])
        };
        assert!(matches!(
            db.apply_txn(1, 1, 1, &req),
            Err(StorageError::InvalidArgument(_))
        ));
    }
    db.apply_txn(1, 1, 1, &transaction(vec![put(b"k")]))
        .unwrap();
    let req = CompactRequest {
        revision: 2,
        physical: true,
    };
    db.apply_compact(2, 1, 1, &req).unwrap();
    assert!(matches!(
        db.apply_compact(3, 1, 1, &req),
        Err(StorageError::Compacted { .. })
    ));
    assert_eq!(
        db.range(
            &RangeRequest {
                revision: 2,
                ..RangeRequest::point(b"k".to_vec())
            },
            1,
            1
        )
        .unwrap()
        .count,
        1
    );
}

#[test]
fn transaction_compares_use_the_pre_transaction_snapshot() {
    let dir = tempdir().unwrap();
    let db =
        RedbMvccEngine::open(MvccConfig::new(dir.path().join("db"), 42), Arc::default()).unwrap();
    let nested = TxnRequest {
        compares: vec![TxnCompare::version(b"a".to_vec(), CompareOp::Equal, 0)],
        ..transaction(vec![put(b"b")])
    };
    let req = transaction(vec![put(b"a"), TxnOp::Txn(nested)]);
    let (_, batch) = db.apply_txn(1, 1, 1, &req).unwrap();
    assert_eq!(batch.unwrap().events.len(), 2);
}
