use super::{
    AppliedOutcome, ChoWireError, Duration, MAX_GROUP_COMMIT_BATCH, QueuedProposal, RaftCommand,
    RaftNode, RaftRole, WalHardState, WalLogEntry, oneshot,
};
use crate::proto::TxnRequest;

impl RaftNode {
    /// Appends `cmd` to the Leader's WAL using true concurrent group-commit coalescing (up to
    /// `512` concurrent proposals per `fdatasync`), replicates to a voter quorum (or commits
    /// immediately in 1-node mode), and awaits state-machine application.
    ///
    /// # Errors
    ///
    /// Returns [`ChoWireError`] if this node is not Leader, steps down mid-commit, or apply fails.
    pub async fn propose_command(&self, cmd: RaftCommand) -> Result<AppliedOutcome, ChoWireError> {
        let term = {
            let core = self.core.lock();
            if core.role != RaftRole::Leader {
                return Err(Self::not_leader_error_locked(&core));
            }
            core.current_term
        };
        match cmd {
            RaftCommand::LeaseRevoke { id } => return self.propose_lease_end(id, term, None).await,
            RaftCommand::ExpireLease { id } => {
                let grant = self
                    .core
                    .lock()
                    .leases
                    .get(&id)
                    .map(|entry| entry.grant_index)
                    .ok_or(ChoWireError::LeaseNotFound { lease_id: id })?;
                return self.propose_lease_end(id, term, Some(grant)).await;
            }
            RaftCommand::LeaseGrant { ttl, .. } if ttl > 9_000_000_000 => {
                return Err(ChoWireError::InvalidArgument(
                    "lease TTL exceeds maximum".to_owned(),
                ));
            }
            _ => {}
        }
        match &cmd {
            RaftCommand::Put(req) => req.validate(),
            RaftCommand::DeleteRange(req) => req.validate(),
            RaftCommand::Txn(req) => req.validate(),
            _ => Ok(()),
        }
        .map_err(|err| err.to_wire_error())?;
        if let RaftCommand::Txn(req) = &cmd
            && req.requires_resolution()
        {
            return self.propose_resolved_txn(req, term).await;
        }
        let payload =
            postcard::to_stdvec(&cmd).map_err(|err| ChoWireError::Internal(err.to_string()))?;
        let (tx, rx) = oneshot::channel();
        {
            let mut queue = self.proposal_queue.lock();
            if *self.shutdown_tx.borrow() {
                return Err(ChoWireError::Unavailable("node stopping".to_owned()));
            }
            queue.push_back(QueuedProposal { term, payload, tx });
        }
        {
            let _guard = self.proposal_flush_lock.lock().await;
            if !self.proposal_queue.lock().is_empty() {
                let delay = self.congestion.group_commit_delay();
                if delay > Duration::ZERO {
                    tokio::time::sleep(delay).await;
                }
                let batch = {
                    let mut queue = self.proposal_queue.lock();
                    let take = queue.len().min(MAX_GROUP_COMMIT_BATCH);
                    queue.drain(..take).collect()
                };
                self.flush_proposals(batch, None);
            }
        }
        self.await_outcome(rx).await
    }

    pub(super) async fn propose_lease_end(
        &self,
        id: i64,
        term: u64,
        expiry: Option<u64>,
    ) -> Result<AppliedOutcome, ChoWireError> {
        let cmd = if expiry.is_some() {
            RaftCommand::ExpireLease { id }
        } else {
            RaftCommand::LeaseRevoke { id }
        };
        let payload =
            postcard::to_stdvec(&cmd).map_err(|err| ChoWireError::Internal(err.to_string()))?;
        let guard = self.proposal_flush_lock.lock().await;
        let (tip, _) = self.wal.last_index_and_term();
        self.wait_applied(tip).await?;
        {
            let mut core = self.core.lock();
            if core.role != RaftRole::Leader
                || core.current_term != term
                || core.applied_index != tip
            {
                return Err(Self::not_leader_error_locked(&core));
            }
            let timer = core
                .leases
                .get_mut(&id)
                .ok_or(ChoWireError::LeaseNotFound { lease_id: id })?;
            if timer.closing
                || expiry.is_some_and(|grant| {
                    grant != timer.grant_index || timer.expires_at > std::time::Instant::now()
                })
            {
                return Err(ChoWireError::Unavailable(
                    "lease removal superseded".to_owned(),
                ));
            }
            timer.closing = true;
        }
        let (tx, rx) = oneshot::channel();
        self.flush_proposals(vec![QueuedProposal { term, payload, tx }], Some(tip));
        drop(guard);
        self.await_outcome(rx).await
    }

    async fn propose_resolved_txn(
        &self,
        req: &TxnRequest,
        term: u64,
    ) -> Result<AppliedOutcome, ChoWireError> {
        let guard = self.proposal_flush_lock.lock().await;
        let (tip, _) = self.wal.last_index_and_term();
        self.wait_applied(tip).await?;
        let (command, expected) = match self.mvcc.resolve_txn(term, self.cfg.node_id, req) {
            Ok((resp, writes)) => (RaftCommand::Txn(writes), Ok(resp)),
            Err(error) => {
                let err = error.to_wire_error();
                if matches!(err, ChoWireError::Internal(_)) {
                    return Err(err);
                }
                (RaftCommand::Noop, Err(err))
            }
        };
        let payload =
            postcard::to_stdvec(&command).map_err(|err| ChoWireError::Internal(err.to_string()))?;
        let (tx, rx) = oneshot::channel();
        self.flush_proposals(vec![QueuedProposal { term, payload, tx }], Some(tip));
        drop(guard);
        let outcome = self.await_outcome(rx).await?;
        match (outcome, expected) {
            (AppliedOutcome::Noop, Err(err)) => Err(err),
            (AppliedOutcome::Txn(actual), Ok(resp)) if actual.header == resp.header => {
                Ok(AppliedOutcome::Txn(resp))
            }
            _ => Err(ChoWireError::Internal(
                "transaction applied at unexpected revision".to_owned(),
            )),
        }
    }

    fn flush_proposals(&self, batch: Vec<QueuedProposal>, base: Option<u64>) {
        let mut core = self.core.lock();
        let (tip, _) = self.wal.last_index_and_term();
        let single = core.voters.len() == 1 && core.voters.contains_key(&self.cfg.node_id);
        let term = core.current_term;
        let mut entries = Vec::with_capacity(batch.len());
        let mut last = tip;
        for proposal in batch {
            if *self.shutdown_tx.borrow()
                || core.role != RaftRole::Leader
                || proposal.term != term
                || base.is_some_and(|idx| idx != tip || idx != core.applied_index)
            {
                let _ = proposal.tx.send(Err(ChoWireError::Unavailable(
                    "proposal lost its leader or applied prefix".to_owned(),
                )));
                continue;
            }
            last += 1;
            core.waiters.insert(last, proposal.tx);
            entries.push(WalLogEntry {
                index: last,
                term,
                payload: proposal.payload,
            });
        }
        if entries.is_empty() {
            return;
        }
        let state = single.then_some(WalHardState {
            term,
            voted_for: Some(self.cfg.node_id),
            commit_index: last,
        });
        if let Err(err) = self.wal.append_and_sync(&entries, state) {
            for entry in &entries {
                if let Some(tx) = core.waiters.remove(&entry.index) {
                    let _ = tx.send(Err(err.to_wire_error()));
                }
            }
            return;
        }
        core.match_index.insert(self.cfg.node_id, last);
        if single {
            core.commit_index = last;
            self.apply_notify.notify_one();
        } else {
            self.replicate_notify.notify_one();
        }
    }

    async fn await_outcome(
        &self,
        rx: oneshot::Receiver<Result<AppliedOutcome, ChoWireError>>,
    ) -> Result<AppliedOutcome, ChoWireError> {
        tokio::time::timeout(self.commit_timeout(), rx)
            .await
            .map_err(|_| ChoWireError::Unavailable("Raft commit timeout".to_owned()))?
            .map_err(|_| ChoWireError::Unavailable("Raft proposal canceled".to_owned()))?
    }
}
