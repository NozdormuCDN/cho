use super::{
    AppliedOutcome, Arc, ChoFastResponse, ChoWireError, Duration, Instant, LeaseGrantRequest,
    LeaseKeepAliveRequest, LeaseKeepAliveResponse, LeaseTimeToLiveRequest, LeaseTimeToLiveResponse,
    LeaseTimerEntry, RaftCommand, RaftCore, RaftNode, RaftRole, watch,
};
use crate::storage::StoredLease;

impl RaftCore {
    pub(super) fn register_lease(&mut self, id: i64, ttl: i64, grant_index: u64) {
        let granted_ttl = ttl.max(1);
        self.leases.insert(
            id,
            LeaseTimerEntry {
                expires_at: Instant::now() + Duration::from_secs(granted_ttl.cast_unsigned()),
                granted_ttl,
                grant_index,
                closing: false,
            },
        );
        self.next_lease_seq = self
            .next_lease_seq
            .max(id.cast_unsigned().saturating_add(1));
    }

    pub(super) fn restore_leases(&mut self, leases: Vec<StoredLease>, grant_index: u64) {
        self.leases.clear();
        for lease in leases {
            self.register_lease(lease.id, lease.granted_ttl, grant_index);
        }
    }
}

impl RaftNode {
    pub(super) async fn handle_lease_grant(
        &self,
        req: LeaseGrantRequest,
    ) -> Result<ChoFastResponse, ChoWireError> {
        let ttl = req.ttl.max(1);
        let id = if req.id != 0 {
            req.id
        } else {
            let mut c = self.core.lock();
            let allocated = i64::try_from(c.next_lease_seq & 0x7FFF_FFFF_FFFF_FFFF).unwrap_or(1);
            c.next_lease_seq = c.next_lease_seq.saturating_add(1);
            allocated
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
        let index = self.confirm_read_index().await?;
        self.wait_applied(index).await?;
        let mut core = self.core.lock();
        if core.role != RaftRole::Leader || core.current_term != term || *self.shutdown_tx.borrow()
        {
            return Err(Self::not_leader_error_locked(&core));
        }
        let ttl = if let Some(timer) = core.leases.get_mut(&req.id) {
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
            header: self
                .mvcc
                .make_header(self.cfg.node_id, term, self.mvcc.current_revision()),
            id: req.id,
            ttl,
        }))
    }

    pub(super) async fn handle_lease_ttl(
        self: &Arc<Self>,
        req: LeaseTimeToLiveRequest,
    ) -> Result<ChoFastResponse, ChoWireError> {
        let idx = self.confirm_read_index().await?;
        self.wait_applied(idx).await?;

        let stored = self.mvcc.get_lease(req.id).map_err(|e| e.to_wire_error())?;
        let header = self.mvcc.make_header(
            self.cfg.node_id,
            self.current_term(),
            self.mvcc.current_revision(),
        );

        let Some(lease) = stored else {
            return Ok(ChoFastResponse::LeaseTimeToLive(LeaseTimeToLiveResponse {
                header,
                id: req.id,
                ttl: -1,
                granted_ttl: 0,
                keys: Vec::new(),
            }));
        };

        let rem_ttl = {
            let c = self.core.lock();
            c.leases.get(&req.id).map_or(lease.granted_ttl, |t| {
                let now = Instant::now();
                if t.expires_at <= now {
                    0
                } else {
                    i64::try_from(t.expires_at.duration_since(now).as_secs().max(1)).unwrap_or(1)
                }
            })
        };
        let keys = if req.keys {
            lease.attached_keys.into_iter().collect()
        } else {
            Vec::new()
        };
        Ok(ChoFastResponse::LeaseTimeToLive(LeaseTimeToLiveResponse {
            header,
            id: req.id,
            ttl: rem_ttl,
            granted_ttl: lease.granted_ttl,
            keys,
        }))
    }

    pub(super) async fn run_lease_and_compaction_loop(
        self: Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let mut tick = tokio::time::interval(Duration::from_millis(80));
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = tick.tick() => {
                    let candidates: Vec<_> = {
                        let core = self.core.lock();
                        let now = Instant::now();
                        core.leases.iter()
                            .filter(|(_, timer)| {
                                core.role == RaftRole::Leader && !timer.closing && now >= timer.expires_at
                            })
                            .map(|(&id, timer)| (id, core.current_term, timer.grant_index))
                            .collect()
                    };
                    for (id, term, grant) in candidates {
                        if *shutdown_rx.borrow() {
                            return;
                        }
                        let _ = self.propose_lease_end(id, term, Some(grant)).await;
                    }

                    if let Some(delay) = self.congestion.compaction_step_delay(16 * 1024) {
                        match self.mvcc.compact_step(64) {
                            Ok(pruned) if pruned > 0 && !delay.is_zero() => {
                                tokio::time::sleep(delay.min(Duration::from_millis(20))).await;
                            }
                            Ok(_) => {}
                            Err(error) => {
                                self.halt(&mut self.core.lock(), error);
                                return;
                            }
                        }
                    }
                }
            }
        }
    }
}
