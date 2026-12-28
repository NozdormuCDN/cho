use super::{
    AppendEntriesReq, AppendEntriesResp, IncomingSnapshot, Instant, MvccSnapshotData,
    PeerRpcResponse, RaftNode, RaftRole, SnapshotChunkReq, SnapshotChunkResp, VoteReq, VoteResp,
    WalHardState, WalLogEntry,
};

impl RaftNode {
    pub(super) fn on_vote_req(&self, req: VoteReq) -> VoteResp {
        let mut core = self.writer();
        let deny = VoteResp {
            term: core.current_term,
            vote_granted: false,
        };
        if *self.shutdown_tx.borrow() || req.term < core.current_term {
            return deny;
        }
        if req.pre_vote
            && core
                .last_leader_contact
                .is_some_and(|last| last.elapsed() < self.cfg.election_timeout_min)
            && core.leader_id.is_some_and(|id| id != req.candidate_id)
        {
            return deny;
        }
        let (index, term) = self.wal.last_index_and_term();
        let mut next = core.hard_state();
        if req.term > next.term {
            next.term = req.term;
            next.voted_for = None;
        }
        let granted = core.role != RaftRole::Learner
            && core.voters.contains_key(&self.cfg.node_id)
            && (req.last_log_term, req.last_log_index) >= (term, index)
            && (req.pre_vote || next.voted_for.is_none_or(|id| id == req.candidate_id));
        if !req.pre_vote {
            if granted {
                next.voted_for = Some(req.candidate_id);
            }
            if !self.persist(&mut core, &[], next) {
                return deny;
            }
            if granted {
                core.reset_election_deadline(
                    self.cfg.election_timeout_min,
                    self.cfg.election_timeout_max,
                );
            }
        }
        VoteResp {
            term: core.current_term,
            vote_granted: granted,
        }
    }

    fn accept_leader(
        &self,
        core: &mut super::persistence::RaftWrite<'_>,
        term: u64,
        id: u64,
    ) -> bool {
        if term < core.current_term || *self.shutdown_tx.borrow() {
            return false;
        }
        if term > core.current_term {
            let state = WalHardState {
                term,
                voted_for: None,
                commit_index: core.commit_index,
            };
            if !self.persist(core, &[], state) {
                return false;
            }
        } else if !matches!(core.role, RaftRole::Follower | RaftRole::Learner) {
            core.follow();
        }
        core.leader_id = Some(id);
        core.last_leader_contact = Some(Instant::now());
        core.reset_election_deadline(self.cfg.election_timeout_min, self.cfg.election_timeout_max);
        true
    }

    pub(super) fn on_append_entries(&self, req: &AppendEntriesReq) -> AppendEntriesResp {
        let mut core = self.writer();
        let accepted = self.accept_leader(&mut core, req.term, req.leader_id);
        let mut rejection = AppendEntriesResp {
            term: core.current_term,
            success: false,
            match_index: 0,
            conflict_index: 0,
            conflict_term: None,
        };
        if !accepted {
            return rejection;
        }
        if !req.leader_client_urls.is_empty() {
            core.leader_client_urls.clone_from(&req.leader_client_urls);
            if let Some(member) = core.voters.get_mut(&req.leader_id)
                && member.client_urls.is_empty()
            {
                member.client_urls.clone_from(&req.leader_client_urls);
            }
        }
        let (floor, _) = self.wal.compacted_floor();
        if req.prev_log_index < floor {
            rejection.conflict_index = floor + 1;
            return rejection;
        }
        let Some(local) = self.wal.term_of(req.prev_log_index) else {
            rejection.conflict_index = self.wal.last_index_and_term().0 + 1;
            return rejection;
        };
        if local != req.prev_log_term {
            let mut first = req.prev_log_index;
            while first > floor + 1 && self.wal.term_of(first - 1) == Some(local) {
                first -= 1;
            }
            rejection.conflict_index = first;
            rejection.conflict_term = Some(local);
            return rejection;
        }
        let mut matched = req.prev_log_index;
        let mut previous_term = req.prev_log_term;
        let mut entries = Vec::new();
        let mut conflict = None;
        for entry in &req.entries {
            if matched.checked_add(1) != Some(entry.index)
                || entry.term > req.term
                || entry.term < previous_term
            {
                return rejection;
            }
            matched = entry.index;
            previous_term = entry.term;
            if entries.is_empty()
                && let Some(stored) = self.wal.term_of(entry.index)
            {
                if stored == entry.term {
                    continue;
                }
                if entry.index <= core.commit_index {
                    return rejection;
                }
                conflict = Some(entry.index);
            }
            entries.push(WalLogEntry {
                index: entry.index,
                term: entry.term,
                payload: entry.payload.clone(),
            });
        }
        if let Some(index) = conflict
            && let Err(error) = self.wal.truncate_from(index)
        {
            self.halt(&mut core, error);
            return rejection;
        }
        let mut next = core.hard_state();
        next.commit_index = next.commit_index.max(req.leader_commit.min(matched));
        if !self.persist(&mut core, &entries, next) {
            return rejection;
        }
        AppendEntriesResp {
            success: true,
            match_index: matched,
            ..rejection
        }
    }

    pub(super) fn on_read_quorum_ping(
        &self,
        term: u64,
        leader_id: u64,
        read_seq: u64,
        _leader_commit: u64,
    ) -> PeerRpcResponse {
        let mut core = self.writer();
        let ok = self.accept_leader(&mut core, term, leader_id);
        PeerRpcResponse::ReadQuorumAck {
            term: core.current_term,
            from_id: self.cfg.node_id,
            read_seq,
            ok,
        }
    }

    pub(super) fn on_install_snapshot_chunk(&self, req: &SnapshotChunkReq) -> SnapshotChunkResp {
        let _apply = self.apply_gate.lock();
        let mut core = self.writer();
        let leader = self.accept_leader(&mut core, req.term, req.leader_id);
        let rejected = SnapshotChunkResp {
            term: core.current_term,
            accepted: false,
        };
        let accepted = SnapshotChunkResp {
            accepted: true,
            ..rejected
        };
        if !leader
            || req.last_included_index < core.commit_index
            || req.last_included_term > req.term
        {
            return rejected;
        }
        if req.offset == 0 {
            core.incoming_snapshot = Some(IncomingSnapshot {
                term: req.term,
                last_included_index: req.last_included_index,
                last_included_term: req.last_included_term,
                buf: Vec::new(),
            });
        }
        let Some(incoming) = core.incoming_snapshot.as_mut() else {
            return rejected;
        };
        if incoming.term != req.term
            || incoming.last_included_index != req.last_included_index
            || incoming.last_included_term != req.last_included_term
            || incoming.buf.len() as u64 != req.offset
        {
            core.incoming_snapshot = None;
            return rejected;
        }
        incoming.buf.extend_from_slice(&req.data);
        if !req.done {
            return accepted;
        }
        let Some(completed) = core.incoming_snapshot.take() else {
            return rejected;
        };
        let Ok(snapshot) = postcard::from_bytes::<MvccSnapshotData>(&completed.buf) else {
            return rejected;
        };
        let index = snapshot.last_included_index;
        let term = snapshot.last_included_term;
        if index != completed.last_included_index
            || term != completed.last_included_term
            || snapshot.cluster_id != self.cfg.cluster_id
        {
            return rejected;
        }
        if self.wal.term_of(index) != Some(term) && self.wal.last_index_and_term().0 >= index {
            if index == core.commit_index {
                return rejected;
            }
            if let Err(error) = self.wal.truncate_from(core.commit_index + 1) {
                self.halt(&mut core, error);
                return rejected;
            }
        }
        if let Err(error) = self.mvcc.install_snapshot(&snapshot) {
            self.halt(&mut core, error);
            return rejected;
        }
        let state = WalHardState {
            commit_index: index,
            ..core.hard_state()
        };
        if !self.persist(&mut core, &[], state) {
            return rejected;
        }
        self.wal.set_compacted_floor(index, term);
        if let Err(error) = self.wal.purge_segments_up_to(index) {
            self.halt(&mut core, error);
            return rejected;
        }
        core.restore_leases(snapshot.leases, index);
        core.applied_index = index;
        if !snapshot.members.is_empty() {
            core.voters.clear();
            core.learners.clear();
            for member in snapshot.members {
                if member.is_learner {
                    core.learners.insert(member.id, member);
                } else {
                    core.voters.insert(member.id, member);
                }
            }
            core.role = if core.voters.contains_key(&self.cfg.node_id) {
                RaftRole::Follower
            } else {
                RaftRole::Learner
            };
        }
        self.applied_tx.send_replace(index);
        accepted
    }
}
