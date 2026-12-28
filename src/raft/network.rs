mod pipeline;
#[cfg(test)]
mod tests;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{Stream, StreamExt, stream};
use openraft::OptionalSend;
use openraft::base::{BoxFuture, BoxStream};
use openraft::errors::{RPCError, ReplicationClosed, StreamingError, Unreachable};
use openraft::network::{RPCOption, RaftNetworkFactory, RaftNetworkV2};
use openraft::raft::{
    AppendEntriesRequest, AppendResult, SnapshotResponse, StreamAppendResult,
    TransferLeaderRequest, TransferLeaderResponse, VoteRequest, VoteResponse,
};
use quinn::{RecvStream, SendStream};
use serde::{Deserialize, Serialize};

use super::log::{RaftTypes, Vote};
use super::state::{Image, Meta, Snapshot};
use super::{PeerClient, RaftNode};
use crate::proto::fast_rpc::{
    DEFAULT_MAX_FAST_FRAME_BYTES as FRAME, read_fast_frame, write_fast_frame,
};
use crate::proto::{ChoFastRequest, ChoFastResponse, ClusterMember};

const MAX_IMAGE: usize = 1 << 30;
type Failure = RPCError<RaftTypes>;

#[derive(Serialize, Deserialize)]
enum Request {
    Vote(VoteRequest<RaftTypes>),
    PreVote(VoteRequest<RaftTypes>),
    Append(AppendEntriesRequest<RaftTypes>),
    Transfer(TransferLeaderRequest<RaftTypes>),
    Snapshot(Vote, Meta, usize),
    Forward(ChoFastRequest),
    Pipeline,
}

#[derive(Serialize, Deserialize)]
enum Response {
    Vote(VoteResponse<RaftTypes>),
    Append(StreamAppendResult<RaftTypes>),
    Transfer(TransferLeaderResponse<RaftTypes>),
    Snapshot(SnapshotResponse<RaftTypes>),
    Forward(ChoFastResponse),
}

#[derive(Clone)]
pub(super) struct Network {
    pub(super) client: Arc<PeerClient>,
    pub(super) cluster: u64,
    pub(super) inflight: usize,
    pub(super) progress_timeout: Duration,
}

pub(super) struct Link {
    net: Network,
    target: u64,
    urls: Vec<String>,
    heartbeat: bool,
}

#[expect(
    clippy::unused_async_trait_impl,
    reason = "OpenRaft v2 defines asynchronous storage and network interfaces"
)]
impl RaftNetworkFactory<RaftTypes> for Network {
    type Network = Link;

    async fn new_client(&mut self, target: u64, node: &ClusterMember) -> Link {
        Link {
            net: self.clone(),
            target,
            urls: node.peer_urls.clone(),
            heartbeat: false,
        }
    }

    async fn new_heartbeat_client(&mut self, target: u64, node: &ClusterMember) -> Link {
        let mut link = self.new_client(target, node).await;
        link.heartbeat = true;
        link
    }
}

fn unreachable(error: impl std::fmt::Display) -> Failure {
    Failure::Unreachable(Unreachable::from_string(error))
}

impl Link {
    async fn call(
        &self,
        request: Request,
        body: &[u8],
        timeout: Duration,
    ) -> Result<Response, Failure> {
        let (mut send, mut recv, peer) = self
            .net
            .client
            .open_stream(&self.urls, timeout)
            .await
            .map_err(unreachable)?;
        let result = tokio::time::timeout(timeout, async {
            write_fast_frame(&mut send, &(self.net.cluster, self.target, request), FRAME)
                .await
                .map_err(unreachable)?;
            if !body.is_empty() {
                send.write_all(body).await.map_err(unreachable)?;
            }
            send.finish().map_err(unreachable)?;
            read_fast_frame(&mut recv, FRAME)
                .await
                .map_err(unreachable)?
                .ok_or_else(|| unreachable("missing peer reply"))
        })
        .await
        .map_err(unreachable)
        .and_then(std::convert::identity);
        if result.is_err() {
            self.net.client.evict(&peer);
        }
        result
    }

    pub(super) async fn forward(&self, req: ChoFastRequest) -> Result<ChoFastResponse, Failure> {
        match self
            .call(Request::Forward(req), &[], Duration::from_secs(3))
            .await?
        {
            Response::Forward(resp) => Ok(resp),
            _ => Err(unreachable("invalid forwarding response")),
        }
    }

    async fn send_vote(
        &self,
        req: Request,
        option: RPCOption,
    ) -> Result<VoteResponse<RaftTypes>, Failure> {
        match self.call(req, &[], option.soft_ttl()).await? {
            Response::Vote(resp) => Ok(resp),
            _ => Err(unreachable("invalid vote reply")),
        }
    }
}

impl RaftNetworkV2<RaftTypes> for Link {
    type SnapshotData = Image;

    async fn append_entries(
        &mut self,
        req: AppendEntriesRequest<RaftTypes>,
        option: RPCOption,
    ) -> Result<AppendResult<RaftTypes>, Failure> {
        match self
            .call(Request::Append(req), &[], option.soft_ttl())
            .await?
        {
            Response::Append(resp) => Ok(resp.map_err(Into::into)),
            _ => Err(unreachable("invalid append reply")),
        }
    }

    fn stream_append<S>(
        &mut self,
        input: S,
        option: RPCOption,
    ) -> BoxFuture<'_, Result<BoxStream<'_, Result<AppendResult<RaftTypes>, Failure>>, Failure>>
    where
        S: Stream<Item = AppendEntriesRequest<RaftTypes>> + OptionalSend + Unpin + 'static,
    {
        if self.heartbeat {
            return openraft::network::stream_append_sequential(self, input, option);
        }
        Box::pin(async move {
            let pipe = pipeline::Pipeline::open(self, input, option.soft_ttl()).await?;
            Ok(stream::try_unfold(pipe, pipeline::Pipeline::advance).boxed())
        })
    }

    async fn vote(
        &mut self,
        req: VoteRequest<RaftTypes>,
        option: RPCOption,
    ) -> Result<VoteResponse<RaftTypes>, Failure> {
        self.send_vote(Request::Vote(req), option).await
    }

    async fn pre_vote(
        &mut self,
        req: VoteRequest<RaftTypes>,
        option: RPCOption,
    ) -> Result<VoteResponse<RaftTypes>, Failure> {
        self.send_vote(Request::PreVote(req), option).await
    }

    async fn transfer_leader(
        &mut self,
        req: TransferLeaderRequest<RaftTypes>,
        option: RPCOption,
    ) -> Result<TransferLeaderResponse<RaftTypes>, Failure> {
        match self
            .call(Request::Transfer(req), &[], option.soft_ttl())
            .await?
        {
            Response::Transfer(resp) => Ok(resp),
            _ => Err(unreachable("invalid transfer reply")),
        }
    }

    async fn full_snapshot(
        &mut self,
        vote: Vote,
        snapshot: Snapshot,
        cancel: impl Future<Output = ReplicationClosed> + OptionalSend + 'static,
        option: RPCOption,
    ) -> Result<SnapshotResponse<RaftTypes>, StreamingError<RaftTypes>> {
        let send = async {
            let image = tokio::task::spawn_blocking(move || {
                match snapshot.snapshot {
                    Image::Pinned(root, cipher) => {
                        let view = root.snapshot_view(&cipher).map_err(io::Error::other)?;
                        postcard::to_stdvec(&view)
                    }
                    Image::Received(image) => postcard::to_stdvec(&image),
                }
                .map_err(io::Error::other)
            })
            .await
            .map_err(unreachable)?
            .map_err(unreachable)?;
            if image.len() > MAX_IMAGE {
                return Err(unreachable("peer snapshot too large").into());
            }
            let request = Request::Snapshot(vote, snapshot.meta, image.len());
            match self.call(request, &image, option.soft_ttl()).await? {
                Response::Snapshot(resp) => Ok(resp),
                _ => Err(unreachable("invalid snapshot reply").into()),
            }
        };
        tokio::select! { error=cancel=>Err(error.into()), result=send=>result }
    }
}

pub(super) async fn serve_peer(
    node: Arc<RaftNode>,
    mut send: SendStream,
    mut recv: RecvStream,
) -> io::Result<()> {
    let Some((cluster, target, request)): Option<(u64, u64, Request)> =
        read_fast_frame(&mut recv, FRAME)
            .await
            .map_err(io::Error::other)?
    else {
        return Ok(());
    };
    if target != node.node_id() || cluster != node.mvcc().cluster_id() {
        return Err(io::Error::other("wrong Raft group or member"));
    }
    let raft = &node.consensus;
    let response = match request {
        Request::Vote(req) => Response::Vote(raft.vote(req).await.map_err(io::Error::other)?),
        Request::PreVote(req) => {
            Response::Vote(raft.pre_vote(req).await.map_err(io::Error::other)?)
        }
        Request::Append(req) => Response::Append(
            raft.append_entries(req)
                .await
                .map_err(io::Error::other)?
                .map_err(Into::into),
        ),
        Request::Pipeline => {
            let input = stream::unfold(recv, |mut stream| async move {
                let request = read_fast_frame(&mut stream, FRAME).await.ok()??;
                Some((request, stream))
            });
            let mut replies = std::pin::pin!(raft.stream_append(input));
            while let Some(result) = replies.next().await {
                let response: StreamAppendResult<RaftTypes> =
                    result.map_err(io::Error::other)?.map_err(Into::into);
                write_fast_frame(&mut send, &response, FRAME)
                    .await
                    .map_err(io::Error::other)?;
            }
            return send.finish().map_err(io::Error::other);
        }
        Request::Transfer(req) => Response::Transfer(
            raft.handle_transfer_leader(req)
                .await
                .map_err(io::Error::other)?,
        ),
        Request::Forward(req) => Response::Forward(node.execute_fast(req, false).await),
        Request::Snapshot(vote, meta, len) => {
            if len > MAX_IMAGE
                || !vote.committed
                || meta
                    .last_log_id
                    .is_none_or(|id| id.leader_id.term > vote.leader_id.term)
            {
                return Err(io::Error::other("invalid peer snapshot"));
            }
            let _guard = node.receiving.try_lock().map_err(io::Error::other)?;
            let bytes = recv.read_to_end(len).await.map_err(io::Error::other)?;
            if bytes.len() != len {
                return Err(io::Error::other("truncated snapshot"));
            }
            let data = tokio::task::spawn_blocking(move || postcard::from_bytes(&bytes))
                .await
                .map_err(io::Error::other)?
                .map_err(io::Error::other)?;
            let snapshot = Snapshot {
                meta,
                snapshot: Image::Received(data),
            };
            Response::Snapshot(
                raft.install_full_snapshot(vote, snapshot)
                    .await
                    .map_err(io::Error::other)?,
            )
        }
    };
    write_fast_frame(&mut send, &response, FRAME)
        .await
        .map_err(io::Error::other)?;
    send.finish().map_err(io::Error::other)
}
