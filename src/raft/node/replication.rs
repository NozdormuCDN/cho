use super::{
    AppendEntriesReq, AppendEntriesResp, Arc, Duration, PIPELINE_BATCH_MAX_BYTES,
    PIPELINE_BATCH_MAX_ENTRIES, PeerRpcRequest, PeerRpcResponse, RaftNode, RaftRole,
    ReplicatedEntry, watch,
};
use crate::proto::fast_rpc::{DEFAULT_MAX_FAST_FRAME_BYTES, FastFrameDecoder, encode_fast_frame};
use bytes::Bytes;

impl RaftNode {
    pub(super) async fn run_replication_loop(
        self: Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let mut hb = tokio::time::interval(self.cfg.heartbeat_interval);
        hb.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let periodic = tokio::select! {
                _ = shutdown_rx.changed() => break,
                _ = hb.tick() => true,
                () = self.replicate_notify.notified() => false,
            };
            self.broadcast_replication_round(periodic);
        }
    }

    fn broadcast_replication_round(self: &Arc<Self>, periodic: bool) {
        let (last_wal_idx, _) = self.wal.last_index_and_term();
        let peers: Vec<(u64, Vec<String>, u64, u64, u64)> = {
            let c = self.core.lock();
            if c.role != RaftRole::Leader {
                return;
            }
            let term = c.current_term;
            let commit = c.commit_index;
            c.voters
                .values()
                .chain(c.learners.values())
                .filter(|m| m.id != self.cfg.node_id)
                .map(|m| {
                    let next_i = c.next_index.get(&m.id).copied().unwrap_or(1).max(1);
                    (m.id, m.peer_urls.clone(), next_i, term, commit)
                })
                .collect()
        };

        let mut subs = self.subtasks.lock();
        while subs.try_join_next().is_some() {}
        if *self.shutdown_tx.borrow() {
            return;
        }
        for (peer_id, peer_urls, next_idx, term, leader_commit) in peers {
            let has_backlog = last_wal_idx >= next_idx;
            let (comp_idx, _) = self.wal.compacted_floor();
            let needs_snapshot = next_idx <= comp_idx;

            if has_backlog || needs_snapshot {
                if !self.replicating_peers.lock().insert(peer_id) {
                    if periodic && self.contact_probes.lock().insert(peer_id) {
                        let node = Arc::clone(self);
                        subs.spawn(async move {
                            let heartbeat = PeerRpcRequest::ReadQuorumPing {
                                term,
                                leader_id: node.cfg.node_id,
                                read_seq: 0,
                                commit_index: leader_commit,
                            };
                            let timeout =
                                node.peer_rpc_timeout(&peer_urls, Duration::from_millis(500));
                            if let Ok(PeerRpcResponse::ReadQuorumAck {
                                term: peer_term, ..
                            }) = node
                                .peer_client
                                .send_rpc(&peer_urls, &heartbeat, timeout)
                                .await
                                && peer_term > term
                            {
                                node.step_down_if_higher_term(peer_term);
                            }
                            node.contact_probes.lock().remove(&peer_id);
                        });
                    }
                    continue;
                }
                let node_c = Arc::clone(self);
                subs.spawn(async move {
                    node_c
                        .replicate_peer_pipelined(peer_id, peer_urls, term)
                        .await;
                    node_c.replicating_peers.lock().remove(&peer_id);
                    let tip = node_c.wal.last_index_and_term().0;
                    if tip > last_wal_idx
                        && node_c
                            .core
                            .lock()
                            .next_index
                            .get(&peer_id)
                            .is_some_and(|&next| next <= tip)
                    {
                        node_c.replicate_notify.notify_one();
                    }
                });
            } else {
                // Lightweight empty heartbeat / commit_index advance on an independent QUIC stream.
                let node_c = Arc::clone(self);
                subs.spawn(async move {
                    node_c
                        .send_peer_heartbeat(peer_id, peer_urls, next_idx, term, leader_commit)
                        .await;
                });
            }
        }
    }

    async fn send_peer_heartbeat(
        self: &Arc<Self>,
        peer_id: u64,
        peer_urls: Vec<String>,
        next_idx: u64,
        term: u64,
        leader_commit: u64,
    ) {
        let prev_idx = next_idx.saturating_sub(1);
        let prev_term = self.wal.term_of(prev_idx).unwrap_or(0);
        let rpc = PeerRpcRequest::AppendEntries(AppendEntriesReq {
            term,
            leader_id: self.cfg.node_id,
            leader_client_urls: self.cfg.advertise_client_urls.clone(),
            prev_log_index: prev_idx,
            prev_log_term: prev_term,
            entries: Vec::new(),
            leader_commit,
        });
        let timeout = self.peer_rpc_timeout(&peer_urls, Duration::from_millis(500));
        let Ok(PeerRpcResponse::AppendEntries(resp)) =
            self.peer_client.send_rpc(&peer_urls, &rpc, timeout).await
        else {
            return;
        };
        if resp.term > term {
            self.step_down_if_higher_term(resp.term);
            return;
        }
        let need_followup = self.apply_append_entries_response(peer_id, prev_idx, term, resp);
        if need_followup {
            self.replicate_notify.notify_one();
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn replicate_peer_pipelined(
        self: &Arc<Self>,
        peer_id: u64,
        peer_urls: Vec<String>,
        term: u64,
    ) {
        let max_inflight = self.cfg.max_pipeline_inflight.max(1);

        loop {
            if *self.shutdown_tx.borrow() {
                return;
            }
            let (next_idx, leader_commit) = {
                let c = self.core.lock();
                if c.role != RaftRole::Leader || c.current_term != term {
                    return;
                }
                (
                    c.next_index.get(&peer_id).copied().unwrap_or(1).max(1),
                    c.commit_index,
                )
            };

            let (comp_idx, _) = self.wal.compacted_floor();
            if next_idx <= comp_idx {
                self.send_snapshot_to_peer(peer_id, &peer_urls, term).await;
                return;
            }

            let (last_wal_idx, _) = self.wal.last_index_and_term();
            if last_wal_idx < next_idx {
                return;
            }

            // Build up to `max_inflight` pipelined `AppendEntries` frames from WAL.
            let mut frames: Vec<(u64, Bytes)> = Vec::with_capacity(max_inflight);
            let mut cursor = next_idx;
            for _ in 0..max_inflight {
                if cursor > last_wal_idx {
                    break;
                }
                let prev_idx = cursor.saturating_sub(1);
                let prev_term = self.wal.term_of(prev_idx).unwrap_or(0);
                let raw_entries = match self.wal.read_range(
                    cursor,
                    PIPELINE_BATCH_MAX_ENTRIES,
                    PIPELINE_BATCH_MAX_BYTES,
                ) {
                    Ok(entries) => entries,
                    Err(error) => {
                        self.halt(&mut self.core.lock(), error);
                        return;
                    }
                };
                if raw_entries.is_empty() {
                    break;
                }
                let batch_last = raw_entries.last().map_or(prev_idx, |e| e.index);
                let entries: Vec<ReplicatedEntry> = raw_entries
                    .into_iter()
                    .map(|e| ReplicatedEntry {
                        index: e.index,
                        term: e.term,
                        payload: e.payload,
                    })
                    .collect();
                let rpc = PeerRpcRequest::AppendEntries(AppendEntriesReq {
                    term,
                    leader_id: self.cfg.node_id,
                    leader_client_urls: self.cfg.advertise_client_urls.clone(),
                    prev_log_index: prev_idx,
                    prev_log_term: prev_term,
                    entries,
                    leader_commit,
                });
                let Ok(frame) = encode_fast_frame(&rpc, DEFAULT_MAX_FAST_FRAME_BYTES) else {
                    return;
                };
                frames.push((prev_idx, frame));
                cursor = batch_last + 1;
            }

            if frames.is_empty() {
                return;
            }

            let open_timeout = self.peer_rpc_timeout(&peer_urls, Duration::from_millis(500));
            let Ok((mut send, mut recv, active_url)) = self
                .peer_client
                .open_replication_stream(&peer_urls, open_timeout)
                .await
            else {
                return;
            };

            let resp_timeout = self
                .peer_rpc_timeout(&peer_urls, Duration::from_millis(750))
                .saturating_mul(u32::try_from(frames.len().min(4)).unwrap_or(1));
            let prev_indices: Vec<u64> = frames.iter().map(|(pi, _)| *pi).collect();
            let outbound: Vec<Bytes> = frames.into_iter().map(|(_, f)| f).collect();

            let write_fut = async move {
                for frame in outbound {
                    send.write_all(&frame).await.map_err(|_| ())?;
                }
                send.finish().map_err(|_| ())
            };
            let read_fut = async {
                let mut decoder = FastFrameDecoder::new(DEFAULT_MAX_FAST_FRAME_BYTES);
                let mut buf = vec![0u8; 32 * 1024];
                let mut received = Vec::with_capacity(prev_indices.len());
                while received.len() < prev_indices.len() {
                    let n = recv.read(&mut buf).await.map_err(|_| ())?.ok_or(())?;
                    decoder.push_chunk(&buf[..n]);
                    while let Some(response) =
                        decoder.next_frame::<PeerRpcResponse>().map_err(|_| ())?
                    {
                        received.push(response);
                    }
                }
                Ok(received)
            };
            let exchange = async { tokio::try_join!(write_fut, read_fut) };
            let Ok(Ok(((), responses))) = tokio::time::timeout(resp_timeout, exchange).await else {
                self.peer_client.evict_peer(&active_url);
                return;
            };

            let mut retry_needed = false;
            for (prev_idx, rpc_resp) in prev_indices.into_iter().zip(responses) {
                let PeerRpcResponse::AppendEntries(resp) = rpc_resp else {
                    return;
                };
                if resp.term > term {
                    self.step_down_if_higher_term(resp.term);
                    return;
                }
                if !resp.success {
                    let _ = self.apply_append_entries_response(peer_id, prev_idx, term, resp);
                    retry_needed = true;
                    break;
                }
                let _ = self.apply_append_entries_response(peer_id, prev_idx, term, resp);
            }

            let (new_last_wal, _) = self.wal.last_index_and_term();
            let cur_next = self
                .core
                .lock()
                .next_index
                .get(&peer_id)
                .copied()
                .unwrap_or(1);
            if !retry_needed && cur_next > new_last_wal {
                return;
            }
        }
    }

    async fn send_snapshot_to_peer(
        self: &Arc<Self>,
        peer_id: u64,
        peer_urls: &[String],
        term: u64,
    ) {
        let snap_res = self.mvcc.export_snapshot();
        if let Ok(snap) = snap_res
            && let Ok(blob) = postcard::to_stdvec(&snap)
        {
            let res = self
                .peer_client
                .send_snapshot_paced(
                    peer_urls,
                    term,
                    self.cfg.node_id,
                    snap.last_included_index,
                    snap.last_included_term,
                    &blob,
                    self.cfg.snapshot_chunk_bytes,
                )
                .await;
            match res {
                Ok(peer_term) if peer_term > term => {
                    self.step_down_if_higher_term(peer_term);
                }
                Ok(_) => {
                    let mut c = self.core.lock();
                    if c.role == RaftRole::Leader && c.current_term == term {
                        c.match_index.insert(peer_id, snap.last_included_index);
                        c.next_index.insert(peer_id, snap.last_included_index + 1);
                    }
                }
                Err(_) => {}
            }
        }
        self.advance_leader_commit_index();
    }

    fn apply_append_entries_response(
        &self,
        peer_id: u64,
        prev_idx: u64,
        term: u64,
        resp: AppendEntriesResp,
    ) -> bool {
        let (comp_idx, _) = self.wal.compacted_floor();
        let mut need_immediate_followup = false;
        {
            let mut c = self.core.lock();
            if c.role != RaftRole::Leader || c.current_term != term {
                return false;
            }
            if resp.success {
                let prev_match = c.match_index.get(&peer_id).copied().unwrap_or(0);
                if resp.match_index >= prev_match {
                    c.match_index.insert(peer_id, resp.match_index);
                    c.next_index.insert(peer_id, resp.match_index + 1);
                }
                let (last_idx, _) = self.wal.last_index_and_term();
                if resp.match_index < last_idx {
                    need_immediate_followup = true;
                }
            } else {
                let new_next = if let Some(ct) = resp.conflict_term {
                    let mut scan = prev_idx;
                    let mut found = None;
                    while scan > comp_idx {
                        if self.wal.term_of(scan) == Some(ct) {
                            found = Some(scan + 1);
                            break;
                        }
                        scan -= 1;
                    }
                    found.unwrap_or_else(|| resp.conflict_index.max(1))
                } else {
                    resp.conflict_index.max(1)
                };
                c.next_index.insert(peer_id, new_next);
                need_immediate_followup = true;
            }
        }

        self.advance_leader_commit_index();
        need_immediate_followup
    }

    pub(super) fn advance_leader_commit_index(&self) {
        let mut core = self.writer();
        if core.role != RaftRole::Leader || !core.voters.contains_key(&self.cfg.node_id) {
            return;
        }
        let mut matches: Vec<_> = core
            .voters
            .keys()
            .map(|id| core.match_index.get(id).copied().unwrap_or(0))
            .collect();
        matches.sort_unstable_by(|a, b| b.cmp(a));
        let candidate = matches[core.quorum_size() - 1];
        if candidate > core.commit_index && self.wal.term_of(candidate) == Some(core.current_term) {
            let mut next = core.hard_state();
            next.commit_index = candidate;
            if self.persist(&mut core, &[], next) {
                self.replicate_notify.notify_one();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raft::{
        RaftCommand, build_quic_mtls_server_config,
        tests::{single_node_with_tls, test_tls_material},
    };
    use quinn::{Endpoint, ServerConfig, crypto::rustls::QuicServerConfig};

    #[tokio::test]
    async fn replication_backlog_keeps_leader_contact_without_publishing_progress() {
        let dir = tempfile::tempdir().unwrap();
        let tls = test_tls_material();
        let node = single_node_with_tls(&dir, &tls);
        node.propose_command(RaftCommand::Noop).await.unwrap();
        let config =
            QuicServerConfig::try_from(build_quic_mtls_server_config(&tls).unwrap()).unwrap();
        let endpoint = Endpoint::server(
            ServerConfig::with_crypto(Arc::new(config)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let peer = crate::proto::ClusterMember {
            id: 2,
            peer_urls: vec![format!("quic://{}", endpoint.local_addr().unwrap())],
            ..Default::default()
        };
        node.replicating_peers.lock().insert(peer.id);
        node.core.lock().voters.insert(peer.id, peer);
        let term = node.current_term();
        tokio::time::timeout(Duration::from_secs(1), async {
            let connection = endpoint.accept().await.unwrap().await.unwrap();
            for _ in 0..2 {
                let (mut reply, mut receive) = connection.accept_bi().await.unwrap();
                let raw = receive.read_to_end(4096).await.unwrap();
                let rpc = crate::proto::fast_rpc::decode_fast_frame::<PeerRpcRequest>(
                    &raw,
                    DEFAULT_MAX_FAST_FRAME_BYTES,
                )
                .unwrap();
                let PeerRpcRequest::ReadQuorumPing {
                    term: seen,
                    leader_id,
                    read_seq,
                    ..
                } = rpc
                else {
                    panic!("backlog triggered duplicate replication")
                };
                assert_eq!((seen, leader_id), (term, node.node_id()));
                let ack = PeerRpcResponse::ReadQuorumAck {
                    term,
                    from_id: 2,
                    read_seq,
                    ok: true,
                };
                reply
                    .write_all(&encode_fast_frame(&ack, DEFAULT_MAX_FAST_FRAME_BYTES).unwrap())
                    .await
                    .unwrap();
                reply.finish().unwrap();
            }
        })
        .await
        .unwrap();
        assert_eq!(node.core.lock().match_index.get(&2), None);
        node.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn replication_timeout_evicts_a_peer_that_accepted_the_stream_without_replying() {
        let dir = tempfile::tempdir().unwrap();
        let tls = test_tls_material();
        let node = single_node_with_tls(&dir, &tls);
        node.propose_command(RaftCommand::Noop).await.unwrap();
        let config =
            QuicServerConfig::try_from(build_quic_mtls_server_config(&tls).unwrap()).unwrap();
        let endpoint = Endpoint::server(
            ServerConfig::with_crypto(Arc::new(config)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let urls = vec![format!("quic://{}", endpoint.local_addr().unwrap())];
        let stalled = async {
            let connection = endpoint.accept().await.unwrap().await.unwrap();
            let (reply, mut read) = connection.accept_bi().await.unwrap();
            let body = read.read_to_end(4096).await.unwrap();
            assert!(matches!(
                crate::proto::fast_rpc::decode_fast_frame::<PeerRpcRequest>(
                    &body,
                    DEFAULT_MAX_FAST_FRAME_BYTES
                ),
                Ok(PeerRpcRequest::AppendEntries(_))
            ));
            (connection, reply)
        };
        let replication = node.replicate_peer_pipelined(2, urls.clone(), node.current_term());
        let ((), held) = tokio::time::timeout(Duration::from_secs(4), async {
            tokio::join!(replication, stalled)
        })
        .await
        .unwrap();
        assert!(node.peer_rtt(&urls).is_none());
        drop(held);
        node.shutdown().await.unwrap();
    }
}
