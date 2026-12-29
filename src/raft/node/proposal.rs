use super::{AppliedOutcome, Arc, ChoWireError, RaftCommand, RaftNode, mpsc, unavailable};
use crate::proto::fast_rpc::DEFAULT_MAX_FAST_FRAME_BYTES;
use crate::storage::wal::Term;
use futures_util::StreamExt;
use openraft::raft::WriteOption;
use std::time::Instant;
use tokio::sync::{OwnedSemaphorePermit, oneshot};

pub(super) const QUEUE_BYTES: usize = DEFAULT_MAX_FAST_FRAME_BYTES - 64 * 1024;
type Outcome = Result<AppliedOutcome, ChoWireError>;

pub(super) struct Proposal {
    term: u64,
    command: RaftCommand,
    reply: oneshot::Sender<Outcome>,
    budget: OwnedSemaphorePermit,
}

impl RaftNode {
    #[doc = "Submits one indivisible operation to the current term and waits for its own result."]
    #[doc = ""]
    #[doc = "# Errors"]
    #[doc = "Reports validation, admission, leadership and persistence failures."]
    pub async fn propose_command(
        &self,
        command: RaftCommand,
    ) -> Result<AppliedOutcome, ChoWireError> {
        self.ensure_running()?;
        self.ensure_ready()?;
        let term = self
            .consensus
            .as_leader()
            .map_err(|_| self.not_leader_error())?
            .to_committed_leader_id()
            .term;
        match &command {
            RaftCommand::Put(req) => req.validate(),
            RaftCommand::DeleteRange(req) => req.validate(),
            RaftCommand::Txn(req) => req.validate(),
            RaftCommand::LeaseGrant { id, ttl } => {
                crate::storage::StoredLease::validate_grant(*id, *ttl)
            }
            _ => Ok(()),
        }
        .map_err(|e| e.to_wire_error())?;
        let bytes = postcard::experimental::serialized_size(&command)
            .map_err(|e| ChoWireError::Internal(e.to_string()))?
            + 64;
        if bytes > QUEUE_BYTES {
            return Err(ChoWireError::InvalidArgument(
                "proposal exceeds the WAL budget".to_owned(),
            ));
        }
        let budget = self
            .queued_bytes
            .clone()
            .try_acquire_many_owned(u32::try_from(bytes).map_err(unavailable)?)
            .map_err(unavailable)?;
        let slot = self.proposals.try_reserve().map_err(unavailable)?;
        if let RaftCommand::LeaseRevoke { id } | RaftCommand::ExpireLease { id, .. } = command {
            let mut book = self.confirmed_leases(term, Some(id)).await?;
            let timer = book
                .timers
                .get_mut(&id)
                .ok_or(ChoWireError::LeaseNotFound { lease_id: id })?;
            if timer.closing {
                return Err(unavailable("lease removal in progress"));
            }
            if let RaftCommand::ExpireLease { grant_index, .. } = command
                && (timer.grant_index != grant_index || timer.expires_at > Instant::now())
            {
                return Err(unavailable("superseded lease removal"));
            }
            timer.closing = true;
        }
        let (reply, rx) = oneshot::channel();
        slot.send(Proposal {
            term,
            command,
            reply,
            budget,
        });
        tokio::select! {
            () = self.stopping() => Err(unavailable("node stopping")),
            received = tokio::time::timeout(self.commit_timeout(), rx) => {
                received.map_err(unavailable)?.map_err(unavailable)?
            }
        }
    }

    pub(super) async fn run_proposals(self: Arc<Self>, mut queue: mpsc::Receiver<Proposal>) {
        let mut batch = Vec::with_capacity(512);
        let mut streams = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                () = self.stopping() => return,
                finished = streams.join_next(), if !streams.is_empty() => {
                    if let Some(Err(error)) = finished {
                        self.halt(error);
                        return;
                    }
                    continue;
                }
                count = queue.recv_many(&mut batch, 512) => {
                    if count == 0 { return; }
                }
            }
            let term = self.current_term();
            let mut commands = Vec::with_capacity(batch.len());
            let mut receivers = Vec::with_capacity(batch.len());
            for p in batch.drain(..) {
                if p.term != term {
                    let _ = p.reply.send(Err(self.not_leader_error()));
                    continue;
                }
                if p.reply.is_closed()
                    && !matches!(
                        p.command,
                        RaftCommand::ExpireLease { .. } | RaftCommand::LeaseRevoke { .. }
                    )
                {
                    continue;
                }
                commands.push(p.command);
                receivers.push((p.reply, p.budget));
            }
            if commands.is_empty() {
                continue;
            }
            let options = WriteOption::expect_leader(Term::new(term));
            let stream = self.consensus.client_write_many(commands, options).await;
            let Ok(mut results) = stream else {
                self.halt("Raft proposal stream stopped");
                return;
            };
            streams.spawn(async move {
                let mut exhausted = false;
                for (sender, _budget) in receivers {
                    let result = if exhausted {
                        Err(unavailable("Raft proposal outcome unknown"))
                    } else {
                        match results.next().await {
                            Some(Ok(Ok(item))) => item.response,
                            Some(Ok(Err(err))) => Err(unavailable(err)),
                            Some(Err(err)) => Err(unavailable(err)),
                            None => {
                                exhausted = true;
                                Err(unavailable("Raft proposal outcome unknown"))
                            }
                        }
                    };
                    let _ = sender.send(result);
                }
            });
        }
    }
}
