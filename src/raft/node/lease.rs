use super::{
    AppliedOutcome, Arc, ChoFastResponse, ChoWireError, Duration, LeaseGrantRequest,
    LeaseKeepAliveRequest, LeaseKeepAliveResponse, LeaseTimeToLiveRequest, LeaseTimeToLiveResponse,
    RaftCommand, RaftNode, watch,
};
use crate::storage::StoredLease;
use std::{collections::BTreeMap, time::Instant};

pub(in crate::raft) struct Timer {
    pub(super) expires_at: Instant,
    granted_ttl: i64,
    pub(in crate::raft) grant_index: u64,
    pub(super) closing: bool,
}

pub(in crate::raft) struct Leases {
    pub(in crate::raft) timers: BTreeMap<i64, Timer>,
    next_lease_seq: i64,
    term: u64,
}

impl Leases {
    pub(in crate::raft) fn restore(member: u64, leases: Vec<StoredLease>) -> Self {
        let mut book = Self {
            timers: BTreeMap::new(),
            next_lease_seq: ((member << 40).cast_signed() & i64::MAX) | 1,
            term: 0,
        };
        for lease in leases {
            book.register(lease.id, lease.granted_ttl, lease.grant_index);
        }
        book
    }

    pub(super) fn take_over(&mut self, term: u64) {
        if self.term == term {
            return;
        }
        self.term = term;
        for timer in self.timers.values_mut() {
            timer.expires_at =
                Instant::now() + Duration::from_secs(timer.granted_ttl.cast_unsigned());
            timer.closing = false;
        }
    }

    pub(in crate::raft) fn register(&mut self, id: i64, ttl: i64, grant_index: u64) {
        let granted_ttl = ttl.max(1);
        self.timers.insert(
            id,
            Timer {
                expires_at: Instant::now() + Duration::from_secs(granted_ttl.cast_unsigned()),
                granted_ttl,
                grant_index,
                closing: false,
            },
        );
    }

    fn allocate_id(&mut self) -> i64 {
        loop {
            let id = self.next_lease_seq;
            self.next_lease_seq = id.checked_add(1).unwrap_or(1);
            if !self.timers.contains_key(&id) {
                return id;
            }
        }
    }
}

impl RaftNode {
    pub(super) async fn confirmed_leases(
        &self,
        term: u64,
        id: Option<i64>,
    ) -> Result<parking_lot::MutexGuard<'_, Leases>, ChoWireError> {
        let before = Self::lease_grant(&self.machine.leases.lock(), id);
        self.confirm_read_index().await?;
        self.validate_lease_confirmation(term, id, before)
    }

    fn lease_grant(book: &Leases, id: Option<i64>) -> Option<u64> {
        id.and_then(|key| book.timers.get(&key))
            .map(|timer| timer.grant_index)
    }

    pub(super) fn validate_lease_confirmation(
        &self,
        term: u64,
        id: Option<i64>,
        before: Option<u64>,
    ) -> Result<parking_lot::MutexGuard<'_, Leases>, ChoWireError> {
        let mut book = self.machine.leases.lock();
        if !self.is_leader() || self.current_term() != term || *self.shutdown_tx.borrow() {
            return Err(self.not_leader_error());
        }
        if Self::lease_grant(&book, id) != before {
            return Err(ChoWireError::Unavailable(
                "lease grant changed during confirmation".to_owned(),
            ));
        }
        book.take_over(term);
        Ok(book)
    }

    pub(super) async fn handle_lease_grant(
        &self,
        req: LeaseGrantRequest,
    ) -> Result<ChoFastResponse, ChoWireError> {
        let ttl = req.ttl.max(1);
        let id = if req.id != 0 {
            req.id
        } else {
            self.machine.leases.lock().allocate_id()
        };
        match self
            .propose_command(RaftCommand::LeaseGrant { id, ttl })
            .await?
        {
            AppliedOutcome::LeaseGrant(resp) => Ok(ChoFastResponse::LeaseGrant(resp)),
            _ => Err(ChoWireError::Internal(
                "unexpected LeaseGrant outcome".to_owned(),
            )),
        }
    }

    pub(super) async fn handle_lease_keep_alive(
        self: &Arc<Self>,
        req: LeaseKeepAliveRequest,
    ) -> Result<ChoFastResponse, ChoWireError> {
        let term = self.current_term();
        let mut core = self.confirmed_leases(term, Some(req.id)).await?;
        let ttl = if let Some(timer) = core.timers.get_mut(&req.id) {
            if timer.closing {
                return Err(ChoWireError::Unavailable(
                    "lease removal in progress".to_owned(),
                ));
            }
            timer.expires_at =
                Instant::now() + Duration::from_secs(timer.granted_ttl.cast_unsigned());
            timer.granted_ttl
        } else {
            0
        };
        Ok(ChoFastResponse::LeaseKeepAlive(LeaseKeepAliveResponse {
            header: self.machine.mvcc.make_header(
                self.cfg.node_id,
                term,
                self.machine.mvcc.current_revision(),
            ),
            id: req.id,
            ttl,
        }))
    }

    pub(super) async fn handle_lease_ttl(
        self: &Arc<Self>,
        req: LeaseTimeToLiveRequest,
    ) -> Result<ChoFastResponse, ChoWireError> {
        let term = self.current_term();
        let book = self.confirmed_leases(term, Some(req.id)).await?;
        let (revision, lease) = self.machine.mvcc.lease_at_head(req.id);
        let (ttl, granted_ttl) = match book.timers.get(&req.id) {
            None => (-1, 0),
            Some(timer) => {
                let remaining = timer.expires_at.saturating_duration_since(Instant::now());
                let ttl = if remaining.is_zero() {
                    0
                } else {
                    remaining.as_secs().max(1).cast_signed()
                };
                (ttl, timer.granted_ttl)
            }
        };
        drop(book);
        let keys = lease.filter(|_| req.keys).map_or_else(Vec::new, |lease| {
            lease.attached_keys.iter().cloned().collect()
        });
        Ok(ChoFastResponse::LeaseTimeToLive(LeaseTimeToLiveResponse {
            header: self
                .machine
                .mvcc
                .make_header(self.cfg.node_id, term, revision),
            id: req.id,
            ttl,
            granted_ttl,
            keys,
        }))
    }

    pub(super) async fn run_lease_and_compaction_loop(
        self: Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let mut tick = tokio::time::interval(Duration::from_millis(80));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => return,
                _ = tick.tick() => {}
            }
            let term = self.current_term();
            if self.is_leader() {
                let takeover = {
                    let book = self.machine.leases.lock();
                    !book.timers.is_empty() && book.term != term
                };
                if takeover {
                    drop(self.confirmed_leases(term, None).await);
                }
                let candidates: Vec<_> = {
                    let book = self.machine.leases.lock();
                    let now = Instant::now();
                    book.timers
                        .iter()
                        .filter(|(_, timer)| {
                            book.term == term && !timer.closing && timer.expires_at <= now
                        })
                        .map(|(&id, timer)| RaftCommand::ExpireLease {
                            id,
                            grant_index: timer.grant_index,
                        })
                        .collect()
                };
                for expiry in candidates {
                    if *shutdown_rx.borrow() || self.current_term() != term {
                        break;
                    }
                    let _ = self.propose_command(expiry).await;
                }
            }
            if let Some(delay) = self.congestion.compaction_step_delay(16 * 1024) {
                match self.machine.mvcc.compact_step(64) {
                    Ok(pruned) if pruned > 0 && !delay.is_zero() => {
                        tokio::time::sleep(delay.min(Duration::from_millis(20))).await;
                    }
                    Ok(_) => {}
                    Err(error) => {
                        self.halt(error);
                        return;
                    }
                }
            }
        }
    }
}
