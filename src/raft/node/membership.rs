use super::{Duration, RaftError, RaftNode, unavailable};
use crate::proto::{
    ChoFastResponse, ChoWireError, ClusterMember, MemberAddRequest, MemberAddResponse,
    MemberListRequest, MemberListResponse, MemberPromoteRequest, MemberPromoteResponse,
    MemberRemoveRequest, MemberRemoveResponse, ResponseHeader,
};
use crate::raft::transport::peer_address;
use crate::storage::mvcc::{ClusterMembership, descriptors};
use crate::storage::wal::Term;
use openraft::Precondition;
use openraft::impls::ChangeMembers;
use openraft::type_config::async_runtime::WatchReceiver;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{BuildHasher, RandomState};

fn check_peers<'a>(
    members: impl IntoIterator<Item = &'a ClusterMember>,
) -> Result<(), ChoWireError> {
    let mut addresses = BTreeSet::new();
    for member in members {
        if member.id == 0 || member.peer_urls.is_empty() {
            return Err(ChoWireError::InvalidArgument(
                "missing member ID or peer URL".to_owned(),
            ));
        }
        for url in &member.peer_urls {
            let address =
                peer_address(url).map_err(|e| ChoWireError::InvalidArgument(e.to_string()))?;
            if !addresses.insert(address) {
                return Err(ChoWireError::InvalidArgument(
                    "duplicate peer address".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

impl RaftNode {
    pub(super) async fn bootstrap(&self) -> Result<(), RaftError> {
        if self.cfg.join_as_learner {
            return Ok(());
        }
        let id = self.node_id();
        if !self.consensus.is_initialized().await.map_err(unavailable)? {
            let mut members = BTreeMap::new();
            for m in &self.cfg.initial_members {
                if members.insert(m.id, m.clone()).is_some() {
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
            check_peers(members.values())?;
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
            members: self.mvcc().members(),
        }))
    }

    pub(super) async fn handle_member_add(
        &self,
        req: MemberAddRequest,
    ) -> Result<ChoFastResponse, ChoWireError> {
        let id = (RandomState::new().hash_one(&req.peer_urls) >> 1).max(2);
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
        let members = self
            .change_members(|current| {
                if current.get_node(&member.id).is_some() {
                    return Err(ChoWireError::InvalidArgument(
                        "duplicate member ID".to_owned(),
                    ));
                }
                check_peers(current.nodes().map(|(_, m)| m).chain([&member]))?;
                let nodes = BTreeMap::from([(member.id, member.clone())]);
                Ok(if member.is_learner {
                    ChangeMembers::AddNodes(nodes)
                } else {
                    ChangeMembers::AddVoters(nodes)
                })
            })
            .await?;
        Ok(MemberAddResponse {
            header: self.header(),
            member,
            members,
        })
    }

    async fn change_members(
        &self,
        edit: impl FnOnce(&ClusterMembership) -> Result<ChangeMembers<u64, ClusterMember>, ChoWireError>,
    ) -> Result<Vec<ClusterMember>, ChoWireError> {
        let term = self.current_term();
        self.confirm_read_index().await?;
        let (_, current) = self.mvcc().applied_state();
        let change = edit(current.membership())?;
        let preconditions = [
            Precondition::CommittedLeaderId {
                committed_leader_id: Term::new(term),
            },
            Precondition::LastMembershipLogId {
                last_membership_log_id: *current.log_id(),
            },
        ];
        let result = tokio::time::timeout(
            self.commit_timeout(),
            self.consensus
                .change_membership_if(change, false, preconditions),
        )
        .await
        .map_err(unavailable)?
        .map_err(unavailable)?;
        result.data?;
        result
            .membership
            .as_ref()
            .map(descriptors)
            .ok_or_else(|| unavailable("missing applied membership"))
    }

    pub(super) async fn handle_member_remove(
        &self,
        req: MemberRemoveRequest,
    ) -> Result<ChoFastResponse, ChoWireError> {
        let members = self
            .change_members(|current| {
                current
                    .get_node(&req.id)
                    .ok_or(ChoWireError::MemberNotFound { member_id: req.id })?;
                let ids = BTreeSet::from([req.id]);
                Ok(if current.voter_ids().any(|id| id == req.id) {
                    ChangeMembers::RemoveVoters(ids)
                } else {
                    ChangeMembers::RemoveNodes(ids)
                })
            })
            .await?;
        Ok(ChoFastResponse::MemberRemove(MemberRemoveResponse {
            header: self.header(),
            members,
        }))
    }

    pub(super) async fn handle_member_promote(
        &self,
        req: MemberPromoteRequest,
    ) -> Result<ChoFastResponse, ChoWireError> {
        let members = self
            .change_members(|current| {
                current
                    .get_node(&req.id)
                    .ok_or(ChoWireError::MemberNotFound { member_id: req.id })?;
                if current
                    .get_joint_config()
                    .first()
                    .is_some_and(|voters| voters.contains(&req.id))
                {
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
                Ok(ChangeMembers::AddVoterIds(BTreeSet::from([req.id])))
            })
            .await?;
        Ok(ChoFastResponse::MemberPromote(MemberPromoteResponse {
            header: self.header(),
            members,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raft::tests::single_node;

    #[tokio::test]
    async fn concurrent_add_and_address_reuse_fence_the_removed_member() {
        let dir = tempfile::tempdir().unwrap();
        let node = single_node(&dir).await;
        let request = MemberAddRequest {
            peer_urls: vec!["quic://127.0.0.1:44201".to_owned()],
            is_learner: true,
        };
        let (a, b) = tokio::join!(
            node.handle_member_add(request.clone()),
            node.handle_member_add(request.clone())
        );
        assert_ne!(a.is_ok(), b.is_ok());
        let ChoFastResponse::MemberAdd(first) = a.or(b).unwrap() else {
            panic!()
        };
        assert_eq!(first.members.len(), 2);
        let remove = MemberRemoveRequest {
            id: first.member.id,
        };
        node.handle_member_remove(remove).await.unwrap();
        let ChoFastResponse::MemberAdd(next) = node.handle_member_add(request).await.unwrap()
        else {
            panic!()
        };
        assert_ne!(first.member.id, next.member.id);
        assert!(i64::try_from(next.member.id).is_ok());
        assert!(matches!(
            node.handle_member_remove(remove).await,
            Err(ChoWireError::MemberNotFound { .. })
        ));
        assert_eq!(node.mvcc().members(), next.members);
        assert_eq!(node.leader_id(), Some(node.node_id()));
        node.shutdown().await.unwrap();
        assert_eq!(node.leader_id(), None);
    }

    #[tokio::test]
    async fn invalid_peer_addresses_never_reach_the_membership_log() {
        let dir = tempfile::tempdir().unwrap();
        let node = single_node(&dir).await;
        let before = node.mvcc().applied_state();
        for url in [
            "",
            "tcp://localhost:1234",
            "quic://127.0.0.1:0",
            "https://127.0.0.1:2380",
        ] {
            let request = MemberAddRequest {
                peer_urls: vec![url.to_owned()],
                is_learner: true,
            };
            assert!(matches!(
                node.handle_member_add(request).await,
                Err(ChoWireError::InvalidArgument(_))
            ));
        }
        assert_eq!(node.mvcc().applied_state(), before);
        node.shutdown().await.unwrap();
    }
}
