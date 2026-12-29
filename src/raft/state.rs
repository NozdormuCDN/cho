use futures_util::{Stream, StreamExt};
use openraft::OptionalSend;
use openraft::entry::EntryPayload;
use openraft::storage::{EntryResponder, RaftSnapshotBuilder, RaftStateMachine};
use openraft::type_config::alias::{SnapshotMetaOf, SnapshotOf};
use parking_lot::Mutex;
use std::{collections::HashSet, io, sync::Arc};

use super::log::{RaftTypes, id};
use super::node::lease::Leases;
use super::{AppliedOutcome, RaftCommand, WatchHub};
use crate::proto::ChoWireError;
use crate::storage::{
    MvccEngine, MvccSnapshotData, StorageError,
    mvcc::{Membership, PreparedPut},
    wal::LogId,
};

pub(super) type Snapshot = SnapshotOf<RaftTypes, Image>;
pub(super) type Meta = SnapshotMetaOf<RaftTypes>;
type Pending = io::Result<EntryResponder<RaftTypes>>;

const INLINE_BATCH_ENTRIES: usize = 4;
const INLINE_BATCH_VALUE_BYTES: usize = 16 * 1024;

pub(super) enum Image {
    Pinned(crate::storage::mvcc::Root, Arc<crate::storage::ValueCipher>),
    Received(MvccSnapshotData),
}

impl Image {
    pub(super) fn export(self) -> io::Result<MvccSnapshotData> {
        match self {
            Self::Pinned(root, cipher) => root.export(&cipher).map_err(io::Error::other),
            Self::Received(snap) => Ok(snap),
        }
    }
}

#[derive(Clone)]
pub(super) struct Machine {
    member: u64,
    pub(super) workers: usize,
    pub(super) mvcc: Arc<MvccEngine>,
    pub(super) leases: Arc<Mutex<Leases>>,
    pub(super) watch_hub: Arc<WatchHub>,
}

impl Machine {
    pub(super) fn open(
        member: u64,
        mvcc: Arc<MvccEngine>,
        capacity: usize,
    ) -> Result<Self, StorageError> {
        let leases = Leases::restore(member, mvcc.list_leases()?);
        let watch_hub = Arc::new(WatchHub::new(mvcc.clone(), capacity));
        Ok(Self {
            member,
            workers: tokio::runtime::Handle::current()
                .metrics()
                .num_workers()
                .min(4),
            mvcc,
            leases: Arc::new(Mutex::new(leases)),
            watch_hub,
        })
    }

    fn independent_key<'a>(&self, item: &'a Pending) -> Option<&'a [u8]> {
        let (entry, _) = item.as_ref().ok()?;
        let EntryPayload::Normal(RaftCommand::Put(req)) = &entry.payload else {
            return None;
        };
        (req.value.len() >= 128 * 1024
            && req.lease == 0
            && !req.ignore_lease
            && !req.ignore_value
            && req.validate().is_ok()
            && self.mvcc.cipher().mode().should_encrypt(&req.key))
        .then_some(&req.key)
    }

    async fn apply_batch(&self, mut batch: Vec<Pending>) -> io::Result<()> {
        while !batch.is_empty() {
            if batch.len() <= INLINE_BATCH_ENTRIES
                && batch.iter().all(|item| {
                    let Ok((entry, _)) = item.as_ref() else {
                        return true;
                    };
                    match &entry.payload {
                        EntryPayload::Blank | EntryPayload::Membership(_) => true,
                        EntryPayload::Normal(RaftCommand::Put(req)) => {
                            req.value.len() <= INLINE_BATCH_VALUE_BYTES
                        }
                        EntryPayload::Normal(_) => false,
                    }
                })
            {
                batch
                    .into_iter()
                    .try_for_each(|item| self.publish(item?, None))?;
                return Ok(());
            }
            let mut keys = HashSet::new();
            let independent = batch
                .iter()
                .map_while(|item| self.independent_key(item))
                .take_while(|key| keys.insert(*key))
                .count();
            if self.workers == 1 || independent < 2 {
                let count = if self.workers == 1 {
                    batch.len()
                } else {
                    1 + batch[1..]
                        .iter()
                        .take_while(|item| self.independent_key(item).is_none())
                        .count()
                };
                let tail = batch.split_off(count);
                let machine = self.clone();
                tokio::task::spawn_blocking(move || {
                    batch
                        .into_iter()
                        .try_for_each(|item| machine.publish(item?, None))
                })
                .await
                .map_err(io::Error::other)??;
                batch = tail;
                continue;
            }
            let base = self.mvcc.current_revision();
            let jobs = batch
                .drain(..independent)
                .enumerate()
                .map(|(offset, item)| {
                    let db = self.mvcc.clone();
                    tokio::task::spawn_blocking(move || {
                        let (entry, response) = item?;
                        let EntryPayload::Normal(RaftCommand::Put(req)) = &entry.payload else {
                            return Err(io::Error::other("invalid parallel PUT batch"));
                        };
                        let prepared = db
                            .prepare_put(req, base + offset as u64 + 1)
                            .map_err(io::Error::other)?;
                        Ok(((entry, response), prepared))
                    })
                });
            let mut ordered = futures_util::stream::iter(jobs).buffered(self.workers);
            while let Some(result) = ordered.next().await {
                let (item, prepared) = result.map_err(io::Error::other)??;
                self.publish(item, Some(prepared))?;
            }
        }
        Ok(())
    }

    fn apply_command(
        &self,
        index: u64,
        term: u64,
        cmd: RaftCommand,
        prepared: Option<PreparedPut>,
    ) -> Result<AppliedOutcome, StorageError> {
        let (outcome, events) = match cmd {
            RaftCommand::Put(req) => {
                let (resp, events) = match prepared {
                    Some(put) => self
                        .mvcc
                        .apply_prepared_put(index, term, self.member, put)?,
                    None => self.mvcc.apply_put(index, term, self.member, &req)?,
                };
                (AppliedOutcome::Put(resp), events)
            }
            RaftCommand::DeleteRange(req) => {
                let (resp, events) =
                    self.mvcc
                        .apply_delete_range(index, term, self.member, &req)?;
                (AppliedOutcome::DeleteRange(resp), events)
            }
            RaftCommand::Txn(req) => {
                let (resp, events) = self.mvcc.apply_txn(index, term, self.member, &req)?;
                (AppliedOutcome::Txn(resp), events)
            }
            RaftCommand::Compact(req) => {
                return self
                    .mvcc
                    .apply_compact(index, term, self.member, &req)
                    .map(AppliedOutcome::Compact);
            }
            RaftCommand::LeaseGrant { id, ttl } => {
                let mut leases = self.leases.lock();
                let resp = self
                    .mvcc
                    .apply_lease_grant(index, term, self.member, id, ttl)?;
                leases.register(id, ttl, index);
                return Ok(AppliedOutcome::LeaseGrant(resp));
            }
            RaftCommand::ExpireLease { id, .. } | RaftCommand::LeaseRevoke { id } => {
                let mut leases = self.leases.lock();
                if let RaftCommand::ExpireLease { grant_index, .. } = cmd
                    && leases
                        .timers
                        .get(&id)
                        .is_none_or(|timer| timer.grant_index != grant_index)
                {
                    self.mvcc.apply_meta_only(index, term, None)?;
                    return Ok(AppliedOutcome::Noop);
                }
                let expired = matches!(cmd, RaftCommand::ExpireLease { .. });
                let (resp, events) =
                    self.mvcc
                        .apply_lease_revoke(index, term, self.member, id, expired)?;
                leases.timers.remove(&id);
                (AppliedOutcome::LeaseRevoke(resp), events)
            }
        };
        if let Some(batch) = events {
            self.watch_hub.publish(batch);
        }
        Ok(outcome)
    }

    fn publish(
        &self,
        (entry, response): EntryResponder<RaftTypes>,
        prepared: Option<PreparedPut>,
    ) -> io::Result<()> {
        let log = entry.log_id;
        let index = log.index + 1;
        let term = log.leader_id.term;
        let outcome = match entry.payload {
            EntryPayload::Normal(command) => self.apply_command(index, term, command, prepared),
            EntryPayload::Blank => self
                .mvcc
                .apply_meta_only(index, term, None)
                .map(|()| AppliedOutcome::Noop),
            EntryPayload::Membership(membership) => {
                let stored = Membership::new(Some(log), membership);
                self.mvcc
                    .apply_meta_only(index, term, Some(&stored))
                    .map(|()| AppliedOutcome::Noop)
            }
        }
        .map_err(|e| e.to_wire_error());
        if let Err(err) = &outcome {
            if matches!(err, ChoWireError::Internal(_)) {
                return Err(io::Error::other(err.to_string()));
            }
            self.mvcc
                .apply_meta_only(index, term, None)
                .map_err(io::Error::other)?;
        }
        if let Some(responder) = response {
            responder.send(outcome);
        }
        Ok(())
    }
}

#[expect(
    clippy::unused_async_trait_impl,
    reason = "OpenRaft v2 defines asynchronous storage and network interfaces"
)]
impl RaftStateMachine<RaftTypes> for Machine {
    type SnapshotData = Image;
    type SnapshotBuilder = Self;

    async fn applied_state(&mut self) -> io::Result<(Option<LogId>, Membership)> {
        Ok(self.mvcc.applied_state())
    }

    async fn apply<S>(&mut self, entries: S) -> io::Result<()>
    where
        S: Stream<Item = io::Result<EntryResponder<RaftTypes>>> + Unpin + OptionalSend,
    {
        let mut batches = entries.ready_chunks(128);
        while let Some(batch) = batches.next().await {
            self.apply_batch(batch).await?;
        }
        Ok(())
    }

    async fn get_snapshot_builder(&mut self) -> Self {
        self.clone()
    }

    async fn install_snapshot(&mut self, meta: &Meta, image: Image) -> io::Result<()> {
        let machine = self.clone();
        let meta = meta.clone();
        tokio::task::spawn_blocking(move || {
            let snap = image.export()?;
            if snap
                .last_included_index
                .checked_sub(1)
                .map(|i| id(snap.last_included_term, i))
                != meta.last_log_id
                || snap.members != meta.last_membership
            {
                return Err(io::Error::other(
                    "snapshot membership or log identity mismatch",
                ));
            }
            let mut leases = machine.leases.lock();
            machine
                .mvcc
                .install_snapshot(&snap)
                .map_err(io::Error::other)?;
            *leases = Leases::restore(machine.member, snap.leases);
            machine.watch_hub.snapshot_installed();
            Ok(())
        })
        .await
        .map_err(io::Error::other)?
    }

    async fn get_current_snapshot(&mut self) -> io::Result<Option<Snapshot>> {
        if self.mvcc.applied_position().0 == 0 {
            return Ok(None);
        }
        self.build_snapshot().await.map(Some)
    }
}

impl RaftSnapshotBuilder<RaftTypes> for Machine {
    type SnapshotData = Image;
    async fn build_snapshot(&mut self) -> io::Result<Snapshot> {
        let db = self.mvcc.clone();
        tokio::task::spawn_blocking(move || {
            let root = db.checkpoint().map_err(io::Error::other)?;
            let (last_log_id, last_membership) = root.applied_state();
            Ok(Snapshot {
                meta: Meta {
                    last_log_id,
                    last_membership,
                },
                snapshot: Image::Pinned(root, db.cipher().clone()),
            })
        })
        .await
        .map_err(io::Error::other)?
    }
}
