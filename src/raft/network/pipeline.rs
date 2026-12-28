use crate::raft::transport::Peer;
use std::collections::VecDeque;
use std::sync::Arc;

use bytes::Bytes;
use futures_util::stream::{Fuse, FusedStream};
use openraft::raft::StreamAppendError;
use tokio::time::timeout;

use super::{
    AppendEntriesRequest, AppendResult, Duration, FRAME, Failure, Link, RaftTypes, RecvStream,
    Request, SendStream, Stream, StreamAppendResult, StreamExt, read_fast_frame, unreachable,
    write_fast_frame,
};
use crate::proto::fast_rpc::{FAST_HEADER_LEN, encode_fast_frame};
use crate::storage::wal::LogId;

struct Inflight {
    term: u64,
    previous: Option<LogId>,
    last: Option<LogId>,
    bytes: usize,
}

impl Inflight {
    fn encode(req: &AppendEntriesRequest<RaftTypes>) -> Result<(Self, Bytes), Failure> {
        let frame = encode_fast_frame(req, FRAME - FAST_HEADER_LEN).map_err(unreachable)?;
        let item = Self {
            term: req.vote.leader_id.term,
            previous: req.prev_log_id,
            last: req.last_log_id(),
            bytes: frame.len(),
        };
        Ok((item, frame))
    }
}

pub(super) struct Pipeline<'a, S> {
    peer: &'a Link,
    connection: Arc<Peer>,
    send: SendStream,
    recv: RecvStream,
    input: Fuse<S>,
    waiting: VecDeque<Inflight>,
    bytes: usize,
    staged: Option<(Inflight, Bytes)>,
    rejected: bool,
}

impl<'a, S> Pipeline<'a, S>
where
    S: Stream<Item = AppendEntriesRequest<RaftTypes>> + Unpin,
{
    pub(super) async fn open(
        peer: &'a Link,
        input: S,
        deadline: Duration,
    ) -> Result<Self, Failure> {
        let (mut send, recv, connection) = peer
            .net
            .client
            .open_stream(&peer.urls, deadline)
            .await
            .map_err(unreachable)?;
        let header = (peer.net.cluster, peer.target, Request::Pipeline);
        timeout(deadline, write_fast_frame(&mut send, &header, FRAME))
            .await
            .map_err(unreachable)
            .and_then(|result| result.map_err(unreachable))
            .inspect_err(|_| peer.net.client.evict(&connection))?;
        Ok(Self {
            peer,
            connection,
            send,
            recv,
            input: input.fuse(),
            waiting: VecDeque::with_capacity(peer.net.inflight),
            bytes: 0,
            staged: None,
            rejected: false,
        })
    }

    pub(super) async fn advance(
        mut self,
    ) -> Result<Option<(AppendResult<RaftTypes>, Self)>, Failure> {
        if self.rejected {
            return Ok(None);
        }
        if self.waiting.is_empty() && self.staged.is_none() {
            let Some(request) = self.input.next().await else {
                return Ok(None);
            };
            self.staged = Some(Inflight::encode(&request)?);
        }
        let result = timeout(self.peer.net.progress_timeout, self.next_ack())
            .await
            .map_err(unreachable)
            .and_then(std::convert::identity);
        if result.is_err() {
            self.peer.net.client.evict(&self.connection);
        }
        let ack = result?;
        self.rejected = ack.is_err();
        Ok(Some((ack, self)))
    }

    async fn next_ack(&mut self) -> Result<AppendResult<RaftTypes>, Failure> {
        let mut reply = std::pin::pin!(read_fast_frame::<_, StreamAppendResult<RaftTypes>>(
            &mut self.recv,
            1024
        ));
        let received = loop {
            if let Some((_, frame)) = self
                .staged
                .as_mut()
                .filter(|(item, _)| self.bytes + item.bytes <= FRAME)
            {
                tokio::select! {
                    biased;
                    received = &mut reply, if !self.waiting.is_empty() => break received,
                    sent = self.send.write_chunks(std::slice::from_mut(frame)) => sent.map_err(unreachable)?,
                };
                if frame.is_empty()
                    && let Some((item, _)) = self.staged.take()
                {
                    self.bytes += item.bytes;
                    self.waiting.push_back(item);
                }
                continue;
            }
            let ready = self.staged.is_none()
                && self.waiting.len() < self.peer.net.inflight
                && !self.input.is_terminated();
            tokio::select! {
                biased;
                received = &mut reply => break received,
                request = self.input.next(), if ready => {
                    self.staged = request.as_ref().map(Inflight::encode).transpose()?;
                }
            }
        };
        let ack = received
            .map_err(unreachable)?
            .ok_or_else(|| unreachable("missing replication reply"))?;
        let sent = self
            .waiting
            .pop_front()
            .ok_or_else(|| unreachable("unsolicited acknowledgement"))?;
        self.bytes -= sent.bytes;
        match ack {
            Ok(log) if log != sent.last => Err(unreachable("unexpected acknowledged log")),
            Err(StreamAppendError::Conflict(log)) if Some(log) != sent.previous => {
                Err(unreachable("unexpected log conflict"))
            }
            Ok(Some(log)) => {
                self.connection.observe(sent.term, log.index + 1);
                Ok(Ok(Some(log)))
            }
            _ => Ok(ack.map_err(Into::into)),
        }
    }
}
