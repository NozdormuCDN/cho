use super::{ChoWireError, Ordering, RaftCore, RaftNode, RaftRole, WalHardState, WalLogEntry};

use parking_lot::MutexGuard;
use std::ops::{Deref, DerefMut};

pub(super) struct RaftWrite<'a> {
    core: MutexGuard<'a, RaftCore>,
    _order: MutexGuard<'a, ()>,
}

impl Deref for RaftWrite<'_> {
    type Target = RaftCore;

    fn deref(&self) -> &RaftCore {
        &self.core
    }
}

impl DerefMut for RaftWrite<'_> {
    fn deref_mut(&mut self) -> &mut RaftCore {
        &mut self.core
    }
}

impl RaftCore {
    pub(super) fn hard_state(&self) -> WalHardState {
        WalHardState {
            term: self.current_term,
            voted_for: self.voted_for,
            commit_index: self.commit_index,
        }
    }

    pub(super) fn follow(&mut self) {
        if self.role != RaftRole::Learner {
            self.role = RaftRole::Follower;
        }
        self.leader_id = None;
        self.leader_client_urls.clear();
        self.incoming_snapshot = None;
        if !self.waiters.is_empty() {
            self.fail_all_waiters(&ChoWireError::Unavailable("leadership changed".to_owned()));
        }
    }
}

impl RaftNode {
    pub(super) fn writer(&self) -> RaftWrite<'_> {
        let order = self.write_order.lock();
        RaftWrite {
            core: self.core.lock(),
            _order: order,
        }
    }

    pub(crate) fn request_stop(&self) {
        let mut core = self.writer();
        self.stop(
            &mut core,
            &ChoWireError::Unavailable("node stopping".to_owned()),
        );
    }

    pub(super) fn halt(&self, core: &mut RaftCore, error: impl std::fmt::Display) {
        let message = error.to_string();
        core.failure.get_or_insert_with(|| message.clone());
        self.stop(core, &ChoWireError::Internal(message));
    }

    fn stop(&self, core: &mut RaftCore, error: &ChoWireError) {
        self.shutdown_tx.send_replace(true);
        core.fail_all_waiters(error);
        core.follow();
        for proposal in std::mem::take(&mut *self.proposal_queue.lock()).items {
            let _ = proposal.tx.send(Err(error.clone()));
        }
        self.watch_hub.close_all();
    }

    pub(super) fn persist(
        &self,
        core: &mut RaftWrite<'_>,
        entries: &[WalLogEntry],
        next: WalHardState,
    ) -> bool {
        if *self.shutdown_tx.borrow() {
            return false;
        }
        let prior = core.hard_state();
        let state = (next != prior).then_some(next);
        if state.is_some() || !entries.is_empty() {
            let durable =
                MutexGuard::unlocked(&mut core.core, || self.wal.append_and_sync(entries, state));
            if let Err(error) = durable {
                self.halt(core, error);
                return false;
            }
            if *self.shutdown_tx.borrow() {
                return false;
            }
            debug_assert_eq!(prior, core.hard_state());
        }
        if next.term > core.current_term {
            core.follow();
            core.current_term = next.term;
            self.term_atomic.store(next.term, Ordering::Release);
        }
        core.voted_for = next.voted_for;
        if next.commit_index > core.commit_index {
            core.commit_index = next.commit_index;
            self.apply_notify.notify_one();
        }
        true
    }

    pub(super) fn step_down_if_higher_term(&self, higher_term: u64) {
        let mut core = self.writer();
        if higher_term > core.current_term {
            let next = WalHardState {
                term: higher_term,
                voted_for: None,
                commit_index: core.commit_index,
            };
            if self.persist(&mut core, &[], next) {
                core.reset_election_deadline(
                    self.cfg.election_timeout_min,
                    self.cfg.election_timeout_max,
                );
            }
        }
    }
}
