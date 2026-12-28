use futures_util::{Stream, StreamExt};
use openraft::OptionalSend;
use openraft::entry::EntryPayload;
use openraft::storage::{EntryResponder, RaftSnapshotBuilder, RaftStateMachine};
use openraft::type_config::alias::{SnapshotMetaOf, SnapshotOf};
use parking_lot::Mutex;
use std::{io, sync::Arc};

use super::log::{RaftTypes, id};
use super::node::lease::Leases;
use super::{AppliedOutcome, RaftCommand, WatchHub};
use crate::proto::ChoWireError;
use crate::storage::{
    MvccSnapshotData, RedbMvccEngine, StorageError, mvcc::Membership, wal::LogId,
};

pub(super) type Snapshot = SnapshotOf<RaftTypes, Image>;
pub(super) type Meta = SnapshotMetaOf<RaftTypes>;

pub(super) enum Image {
    Pinned(Arc<RedbMvccEngine>, redb::ReadTransaction),
    Received(MvccSnapshotData),
}

impl Image {
    pub(super) fn export(self) -> io::Result<MvccSnapshotData> {
        match self {
            Self::Pinned(db, txn) => db.export_pinned(&txn).map_err(io::Error::other),
            Self::Received(snap) => Ok(snap),
        }
    }
}

#[derive(Clone)]
pub(super) struct Machine {
    member: u64,
    pub(super) mvcc: Arc<RedbMvccEngine>,
    pub(super) leases: Arc<Mutex<Leases>>,
    pub(super) watch_hub: Arc<WatchHub>,
}

impl Machine {
    pub(super) fn open(
        member: u64,
        mvcc: Arc<RedbMvccEngine>,
        capacity: usize,
    ) -> Result<Self, StorageError> {
        let leases = Leases::restore(member, mvcc.list_leases()?);
        let watch_hub = Arc::new(WatchHub::new(mvcc.clone(), capacity));
        Ok(Self {
            member,
            mvcc,
            leases: Arc::new(Mutex::new(leases)),
            watch_hub,
        })
    }

    fn apply_command(
        &self,
        index: u64,
        term: u64,
        cmd: RaftCommand,
    ) -> Result<AppliedOutcome, StorageError> {
        let (outcome, events) = match cmd {
            RaftCommand::Noop => {
                self.mvcc.apply_meta_only(index, term, None)?;
                return Ok(AppliedOutcome::Noop);
            }
            RaftCommand::Put(req) => {
                let (resp, events) = self.mvcc.apply_put(index, term, self.member, &req)?;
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

    fn publish(&self, (entry, response): EntryResponder<RaftTypes>) -> io::Result<()> {
        let log = entry.log_id;
        let index = log.index + 1;
        let term = log.leader_id.term;
        let outcome = match entry.payload {
            EntryPayload::Normal(command) => self.apply_command(index, term, command),
            EntryPayload::Blank => self.apply_command(index, term, RaftCommand::Noop),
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
        let (_, meta, members) = self.mvcc.pin().map_err(io::Error::other)?;
        Ok((
            meta.applied_log_index
                .checked_sub(1)
                .map(|i| id(meta.applied_log_term, i)),
            members,
        ))
    }

    async fn apply<S>(&mut self, entries: S) -> io::Result<()>
    where
        S: Stream<Item = io::Result<EntryResponder<RaftTypes>>> + Unpin + OptionalSend,
    {
        let mut batches = entries.ready_chunks(128);
        while let Some(batch) = batches.next().await {
            let machine = self.clone();
            tokio::task::spawn_blocking(move || {
                batch
                    .into_iter()
                    .try_for_each(|item| machine.publish(item?))
            })
            .await
            .map_err(io::Error::other)??;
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
            let (txn, meta, last_membership) = db.pin().map_err(io::Error::other)?;
            db.flush_durable().map_err(io::Error::other)?;
            let last_log_id = meta
                .applied_log_index
                .checked_sub(1)
                .map(|i| id(meta.applied_log_term, i));
            Ok(Snapshot {
                meta: Meta {
                    last_log_id,
                    last_membership,
                },
                snapshot: Image::Pinned(db, txn),
            })
        })
        .await
        .map_err(io::Error::other)?
    }
}
