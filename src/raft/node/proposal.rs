use super::{
    AppliedOutcome, Arc, ChoWireError, MAX_GROUP_COMMIT_BATCH, QueuedProposal, RaftCommand,
    RaftNode, RaftRole, WalLogEntry, oneshot, watch,
};
use crate::proto::TxnRequest;
use crate::proto::fast_rpc::DEFAULT_MAX_FAST_FRAME_BYTES;

impl RaftNode {
    /// Appends `cmd` to the Leader's WAL using true concurrent group-commit coalescing (up to
    /// `512` concurrent proposals per `fdatasync`), replicates to a voter quorum (or commits
    /// immediately in 1-node mode), and awaits state-machine application.
    ///
    /// # Errors
    ///
    /// Returns [`ChoWireError`] if this node is not Leader, steps down mid-commit, or apply fails.
    pub async fn propose_command(&self, cmd: RaftCommand) -> Result<AppliedOutcome, ChoWireError> {
        self.ensure_running()?;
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
        if payload.len() > DEFAULT_MAX_FAST_FRAME_BYTES {
            return Err(ChoWireError::InvalidArgument(
                "Raft proposal exceeds the frame limit".to_owned(),
            ));
        }
        let (tx, rx) = oneshot::channel();
        {
            let mut queue = self.proposal_queue.lock();
            self.ensure_running()?;
            let bytes = queue.bytes.saturating_add(payload.len());
            if queue.items.len() >= MAX_GROUP_COMMIT_BATCH || bytes > DEFAULT_MAX_FAST_FRAME_BYTES {
                return Err(ChoWireError::Unavailable("proposal queue full".to_owned()));
            }
            queue.bytes = bytes;
            queue.items.push(QueuedProposal { term, payload, tx });
        }
        self.proposal_notify.notify_one();
        self.await_outcome(rx).await
    }

    pub(super) async fn run_proposal_loop(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                () = self.proposal_notify.notified() => {}
            }
            let guard = self.proposal_flush_lock.lock().await;
            let depth = self.proposal_queue.lock().items.len();
            if depth == 0 {
                continue;
            }
            if depth == 1 && self.congestion.active_writes() > 1 {
                let delay = self.congestion.group_commit_delay();
                if delay.is_zero() {
                    tokio::task::yield_now().await;
                } else {
                    let _ = tokio::time::timeout(delay, self.proposal_notify.notified()).await;
                }
            }
            let node = Arc::clone(&self);
            let result = tokio::task::spawn_blocking(move || {
                let batch = std::mem::take(&mut *node.proposal_queue.lock());
                node.flush_proposals(batch.items, None);
            })
            .await;
            drop(guard);
            if let Err(error) = result {
                self.halt(&mut self.core.lock(), error);
                break;
            }
        }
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
        let mut core = self.writer();
        let (tip, _) = self.wal.last_index_and_term();
        let single = core.voters.len() == 1 && core.voters.contains_key(&self.cfg.node_id);
        let term = core.current_term;
        let mut entries = Vec::with_capacity(batch.len());
        let mut last = tip;
        for proposal in batch {
            if proposal.tx.is_closed() && base.is_none() {
                continue;
            }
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
        let mut next = core.hard_state();
        if single {
            next.commit_index = last;
        }
        if self.persist(&mut core, &entries, next) {
            core.match_index.insert(self.cfg.node_id, last);
            if !single {
                self.replicate_notify.notify_one();
            }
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
