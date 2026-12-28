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
    next_lease_seq: u64,
    term: u64,
}

impl Leases {
    pub(in crate::raft) fn restore(member: u64, leases: Vec<StoredLease>) -> Self {
        let mut book = Self {
            timers: BTreeMap::new(),
            next_lease_seq: (member << 40) | 1,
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
        self.next_lease_seq = self
            .next_lease_seq
            .max(id.cast_unsigned().saturating_add(1));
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
            let mut c = self.machine.leases.lock();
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
        self.confirm_read_index().await?;
        let mut core = self.machine.leases.lock();
        if !self.is_leader() || self.current_term() != term || *self.shutdown_tx.borrow() {
            return Err(self.not_leader_error());
        }
        core.take_over(term);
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
        self.confirm_read_index().await?;

        let stored = self
            .machine
            .mvcc
            .get_lease(req.id)
            .map_err(|e| e.to_wire_error())?;
        let header = self.machine.mvcc.make_header(
            self.cfg.node_id,
            self.current_term(),
            self.machine.mvcc.current_revision(),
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
            let c = self.machine.leases.lock();
            c.timers.get(&req.id).map_or(lease.granted_ttl, |t| {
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
                    let term=self.current_term();
                    if self.is_leader(){
                        let takeover={let leases=self.machine.leases.lock();!leases.timers.is_empty() && leases.term!=term};
                        if takeover && self.confirm_read_index().await.is_ok() && self.current_term()==term && self.is_leader(){
                            self.machine.leases.lock().take_over(term);
                        }
                        let candidates:Vec<_>={
                            let leases=self.machine.leases.lock();
                            let now=Instant::now();
                            leases.timers.iter().filter(|(_,timer)|leases.term==term && !timer.closing && timer.expires_at<=now).map(|(&id,timer)|(id,timer.grant_index)).collect()
                        };
                        for (id,grant_index) in candidates {
                            if *shutdown_rx.borrow() || self.current_term()!=term {break;}
                            let _=self.propose_command(RaftCommand::ExpireLease{id,grant_index}).await;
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
    }
}
