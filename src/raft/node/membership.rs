use super::{Duration, RaftError, RaftNode, unavailable};
use crate::proto::{
    ChoFastResponse, ChoWireError, ClusterMember, MemberAddRequest, MemberAddResponse,
    MemberListRequest, MemberListResponse, MemberPromoteRequest, MemberPromoteResponse,
    MemberRemoveRequest, MemberRemoveResponse, ResponseHeader,
};
use crate::storage::mvcc::descriptors;
use openraft::impls::ChangeMembers;
use openraft::type_config::async_runtime::WatchReceiver;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash, Hasher};

impl RaftNode {
    pub(super) async fn bootstrap(&self) -> Result<(), RaftError> {
        if self.cfg.join_as_learner {
            return Ok(());
        }
        let id = self.node_id();
        if !self.consensus.is_initialized().await.map_err(unavailable)? {
            let mut members = BTreeMap::new();
            for m in &self.cfg.initial_members {
                if m.id == 0 || members.insert(m.id, m.clone()).is_some() {
                    return Err(ChoWireError::InvalidArgument(
                        "invalid initial member ID".to_owned(),
                    )
                    .into());
                }
            }
            if members.is_empty() {
                members.insert(
                    id,
                    ClusterMember {
                        id,
                        name: self.cfg.node_name.clone(),
                        peer_urls: self.cfg.advertise_peer_urls.clone(),
                        client_urls: self.cfg.advertise_client_urls.clone(),
                        is_learner: false,
                    },
                );
            }
            let voters: BTreeSet<_> = members
                .values()
                .filter(|m| !m.is_learner)
                .map(|m| m.id)
                .collect();
            let seed = voters
                .first()
                .ok_or_else(|| ChoWireError::InvalidArgument("missing initial voter".to_owned()))?;
            if *seed != id {
                return Ok(());
            }
            let membership =
                openraft::Membership::new(vec![voters], members).map_err(unavailable)?;
            self.consensus
                .initialize(membership)
                .await
                .map_err(unavailable)?;
        }
        let single = self
            .consensus
            .with_raft_state(move |state| state.membership_state.effective().voter_ids().eq([id]))
            .await
            .map_err(unavailable)?;
        if single {
            self.consensus
                .wait(Some(Duration::from_secs(5)))
                .metrics(
                    |m| {
                        m.state.is_leader()
                            && m.last_applied
                                .is_some_and(|i| i.leader_id.term == m.current_term)
                    },
                    "single-voter leadership",
                )
                .await
                .map_err(unavailable)?;
        }
        Ok(())
    }

    fn members(&self) -> Result<Vec<ClusterMember>, ChoWireError> {
        let membership = self
            .mvcc()
            .load_persisted_members()
            .map_err(|e| e.to_wire_error())?
            .unwrap_or_default();
        Ok(descriptors(&membership))
    }

    fn header(&self) -> ResponseHeader {
        self.mvcc().make_header(
            self.node_id(),
            self.current_term(),
            self.mvcc().current_revision(),
        )
    }

    pub(super) async fn handle_member_list(
        &self,
        req: MemberListRequest,
    ) -> Result<ChoFastResponse, ChoWireError> {
        if req.linearizable {
            self.confirm_read_index().await?;
        }
        Ok(ChoFastResponse::MemberList(MemberListResponse {
            header: self.header(),
            members: self.members()?,
        }))
    }

    pub(super) async fn handle_member_add(
        &self,
        req: MemberAddRequest,
    ) -> Result<ChoFastResponse, ChoWireError> {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        req.peer_urls.hash(&mut hasher);
        let id = hasher.finish().max(2);
        let member = ClusterMember {
            id,
            name: format!("cho-{id:x}"),
            peer_urls: req.peer_urls,
            client_urls: Vec::new(),
            is_learner: req.is_learner,
        };
        self.add_member_explicit(member)
            .await
            .map(ChoFastResponse::MemberAdd)
    }

    #[doc = "Adds an explicit member through the consensus membership API."]
    #[doc = ""]
    #[doc = "# Errors"]
    #[doc = "Rejects conflicts and uncommitted changes."]
    pub async fn add_member_explicit(
        &self,
        member: ClusterMember,
    ) -> Result<MemberAddResponse, ChoWireError> {
        let _gate = self.membership_change.lock().await;
        self.confirm_read_index().await?;
        if member.id == 0
            || member.peer_urls.is_empty()
            || self.members()?.iter().any(|m| {
                m.id == member.id || m.peer_urls.iter().any(|url| member.peer_urls.contains(url))
            })
        {
            return Err(ChoWireError::InvalidArgument(
                "invalid or duplicate cluster member".to_owned(),
            ));
        }
        let nodes = BTreeMap::from([(member.id, member.clone())]);
        let change = if member.is_learner {
            ChangeMembers::AddNodes(nodes)
        } else {
            ChangeMembers::AddVoters(nodes)
        };
        self.change_members(change).await?;
        Ok(MemberAddResponse {
            header: self.header(),
            member,
            members: self.members()?,
        })
    }

    async fn change_members(
        &self,
        change: ChangeMembers<u64, ClusterMember>,
    ) -> Result<(), ChoWireError> {
        let result = tokio::time::timeout(
            self.commit_timeout(),
            self.consensus.change_membership(change, false),
        )
        .await
        .map_err(unavailable)?
        .map_err(unavailable)?;
        result.data?;
        Ok(())
    }

    pub(super) async fn handle_member_remove(
        &self,
        req: MemberRemoveRequest,
    ) -> Result<ChoFastResponse, ChoWireError> {
        let _gate = self.membership_change.lock().await;
        self.confirm_read_index().await?;
        let members = self.members()?;
        let node = members
            .iter()
            .find(|m| m.id == req.id)
            .ok_or(ChoWireError::MemberNotFound { member_id: req.id })?;
        let ids = BTreeSet::from([req.id]);
        let change = if node.is_learner {
            ChangeMembers::RemoveNodes(ids)
        } else {
            ChangeMembers::RemoveVoters(ids)
        };
        self.change_members(change).await?;
        Ok(ChoFastResponse::MemberRemove(MemberRemoveResponse {
            header: self.header(),
            members: self.members()?,
        }))
    }

    pub(super) async fn handle_member_promote(
        &self,
        req: MemberPromoteRequest,
    ) -> Result<ChoFastResponse, ChoWireError> {
        let _gate = self.membership_change.lock().await;
        self.confirm_read_index().await?;
        let members = self.members()?;
        let node = members
            .iter()
            .find(|m| m.id == req.id)
            .ok_or(ChoWireError::MemberNotFound { member_id: req.id })?;
        if !node.is_learner {
            return Err(ChoWireError::InvalidArgument(
                "member is already a voter".to_owned(),
            ));
        }
        let (last, _) = self.wal.last_index_and_term();
        let matched = self
            .consensus
            .metrics()
            .borrow_watched()
            .replication
            .as_ref()
            .and_then(|r| r.get(&req.id).copied().flatten())
            .map_or(0, |i| i.index + 1);
        if matched == 0 || matched.saturating_add(16) < last {
            return Err(ChoWireError::LearnerNotCaughtUp {
                member_id: req.id,
                match_index: matched,
                leader_last_index: last,
            });
        }
        self.change_members(ChangeMembers::AddVoterIds(BTreeSet::from([req.id])))
            .await?;
        Ok(ChoFastResponse::MemberPromote(MemberPromoteResponse {
            header: self.header(),
            members: self.members()?,
        }))
    }
}
