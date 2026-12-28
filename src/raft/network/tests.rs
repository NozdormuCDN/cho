use super::*;
use crate::raft::build_quic_mtls_server_config;
use crate::raft::log::{Entry, id};
use crate::raft::tests::test_tls_material;
use futures_util::{StreamExt, stream};
use openraft::entry::RaftEntry;
use quinn::{Endpoint, ServerConfig, crypto::rustls::QuicServerConfig};
use tokio::time::timeout;

fn peers() -> (Link, Endpoint) {
    let tls = test_tls_material();
    let config = QuicServerConfig::try_from(build_quic_mtls_server_config(&tls).unwrap()).unwrap();
    let mut transport = quinn::TransportConfig::default();
    transport.stream_receive_window(65_536u32.into());
    let mut server = ServerConfig::with_crypto(Arc::new(config));
    server.transport_config(Arc::new(transport));
    let endpoint = Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap();
    let link = Link {
        net: Network {
            cluster: 42,
            client: Arc::new(PeerClient::new(&tls).unwrap()),
            inflight: 2,
            progress_timeout: Duration::from_millis(400),
        },
        target: 3,
        heartbeat: false,
        urls: vec![format!("quic://{}", endpoint.local_addr().unwrap())],
    };
    (link, endpoint)
}

fn request(index: u64) -> AppendEntriesRequest<RaftTypes> {
    AppendEntriesRequest {
        vote: Vote::new_committed(2, 1),
        entries: vec![Entry::new_blank(id(2, index))],
        prev_log_id: Some(id(2, index - 1)),
        leader_commit: None,
    }
}

async fn header(connection: &quinn::Connection) -> (SendStream, RecvStream) {
    let (send, mut recv) = connection.accept_bi().await.unwrap();
    assert!(matches!(
        read_fast_frame(&mut recv, FRAME).await.unwrap(),
        Some((42_u64, 3_u64, Request::Pipeline))
    ));
    (send, recv)
}

#[tokio::test]
async fn pipeline_bounds_the_window_and_isolates_cancelled_replies() {
    let (mut link, server) = peers();
    let server = async {
        let connection = server.accept().await.unwrap().await.unwrap();
        let (mut send, mut recv) = header(&connection).await;
        for index in 1..=2 {
            let req: AppendEntriesRequest<RaftTypes> =
                read_fast_frame(&mut recv, FRAME).await.unwrap().unwrap();
            assert_eq!(req.last_log_id(), Some(id(2, index)));
        }
        assert!(
            timeout(Duration::from_millis(10), recv.read_chunk(1, true))
                .await
                .is_err()
        );
        tokio::time::sleep(Duration::from_millis(125)).await;
        let ack: StreamAppendResult<RaftTypes> = Ok(Some(id(2, 1)));
        write_fast_frame(&mut send, &ack, FRAME).await.unwrap();
        let req: AppendEntriesRequest<RaftTypes> =
            read_fast_frame(&mut recv, FRAME).await.unwrap().unwrap();
        assert_eq!(req.last_log_id(), Some(id(2, 3)));
        let ack: StreamAppendResult<RaftTypes> = Ok(Some(id(2, 2)));
        write_fast_frame(&mut send, &ack, FRAME).await.unwrap();
        let (mut next, mut reader) = header(&connection).await;
        let req: AppendEntriesRequest<RaftTypes> =
            read_fast_frame(&mut reader, FRAME).await.unwrap().unwrap();
        assert_eq!(req.last_log_id(), Some(id(2, 8)));
        let ack: StreamAppendResult<RaftTypes> = Ok(Some(id(2, 8)));
        write_fast_frame(&mut next, &ack, FRAME).await.unwrap();
        next.finish().unwrap();
        connection
    };
    let replica = async {
        let options = RPCOption::new(Duration::from_millis(120));
        let mut first = link
            .stream_append(stream::iter((1..=5).map(request)), options.clone())
            .await
            .unwrap();
        for index in 1..=2 {
            assert_eq!(
                first.next().await.unwrap().unwrap().unwrap(),
                Some(id(2, index))
            );
        }
        drop(first);
        let mut second = link
            .stream_append(stream::iter([request(8)]), options)
            .await
            .unwrap();
        assert_eq!(
            second.next().await.unwrap().unwrap().unwrap(),
            Some(id(2, 8))
        );
        assert!(second.next().await.is_none());
        drop(second);
        let observed = link.net.client.observed_ack(&link.urls).unwrap();
        assert_eq!((observed.leader_term, observed.log_index), (2, 9));
    };
    timeout(Duration::from_secs(3), async {
        tokio::join!(server, replica)
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn invalid_or_missing_progress_evicts_the_peer() {
    for stall in [true, false] {
        let (mut link, server) = peers();
        let server = async {
            let connection = server.accept().await.unwrap().await.unwrap();
            let (mut send, mut recv) = header(&connection).await;
            let _: AppendEntriesRequest<RaftTypes> =
                read_fast_frame(&mut recv, FRAME).await.unwrap().unwrap();
            if !stall {
                let ack: StreamAppendResult<RaftTypes> = Ok(Some(id(2, 500)));
                write_fast_frame(&mut send, &ack, FRAME).await.unwrap();
            }
            (connection, send)
        };
        let replica = async {
            let input = stream::iter([request(1)]).chain(stream::pending());
            let mut replies = link
                .stream_append(input, RPCOption::new(Duration::from_millis(150)))
                .await
                .unwrap();
            assert!(replies.next().await.unwrap().is_err());
            assert!(replies.next().await.is_none());
        };
        let (_held, ()) = timeout(Duration::from_secs(3), async {
            tokio::join!(server, replica)
        })
        .await
        .unwrap();
        assert!(link.net.client.observed_rtt(&link.urls).is_none());
    }
}

#[tokio::test]
async fn a_single_inflight_append_can_span_heartbeat_intervals() {
    let (mut link, server) = peers();
    link.net.inflight = 1;
    let mut heartbeat = link
        .net
        .new_heartbeat_client(
            3,
            &ClusterMember {
                id: 3,
                peer_urls: link.urls.clone(),
                ..ClusterMember::default()
            },
        )
        .await;
    let (started, waiting) = tokio::sync::oneshot::channel();
    let server = async {
        let connection = server.accept().await.unwrap().await.unwrap();
        let (mut send, mut recv) = header(&connection).await;
        let append: AppendEntriesRequest<RaftTypes> =
            read_fast_frame(&mut recv, FRAME).await.unwrap().unwrap();
        started.send(()).unwrap();
        let (mut tx, mut rx) = connection.accept_bi().await.unwrap();
        let Some((42_u64, 3_u64, Request::Append(ping))) =
            read_fast_frame(&mut rx, FRAME).await.unwrap()
        else {
            panic!("expected an independent heartbeat");
        };
        assert_eq!(ping.entries, []);
        write_fast_frame(&mut tx, &Response::Append(Ok(ping.last_log_id())), FRAME)
            .await
            .unwrap();
        tx.finish().unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        let ack: StreamAppendResult<RaftTypes> = Ok(append.last_log_id());
        write_fast_frame(&mut send, &ack, FRAME).await.unwrap();
        send.finish().unwrap();
        connection
    };
    let append = async {
        let mut stream = link
            .stream_append(
                stream::iter([request(7)]),
                RPCOption::new(Duration::from_millis(100)),
            )
            .await
            .unwrap();
        assert_eq!(
            stream.next().await.unwrap().unwrap().unwrap(),
            Some(id(2, 7))
        );
    };
    let heartbeat = async {
        waiting.await.unwrap();
        let mut empty = request(7);
        empty.entries.clear();
        let mut stream = heartbeat
            .stream_append(
                stream::iter([empty]),
                RPCOption::new(Duration::from_millis(100)),
            )
            .await
            .unwrap();
        assert_eq!(
            stream.next().await.unwrap().unwrap().unwrap(),
            Some(id(2, 6))
        );
    };
    timeout(Duration::from_secs(2), async {
        tokio::join!(server, append, heartbeat)
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_flow_controlled_frame_cannot_block_an_earlier_ack() {
    let (mut link, server) = peers();
    let (received, resume) = tokio::sync::oneshot::channel();
    let server = async {
        let connection = server.accept().await.unwrap().await.unwrap();
        let (mut send, mut recv) = header(&connection).await;
        let first: AppendEntriesRequest<RaftTypes> =
            read_fast_frame(&mut recv, FRAME).await.unwrap().unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        let ack: StreamAppendResult<RaftTypes> = Ok(first.last_log_id());
        write_fast_frame(&mut send, &ack, FRAME).await.unwrap();
        resume.await.unwrap();
        let second: AppendEntriesRequest<RaftTypes> =
            read_fast_frame(&mut recv, FRAME).await.unwrap().unwrap();
        let ack: StreamAppendResult<RaftTypes> = Ok(second.last_log_id());
        write_fast_frame(&mut send, &ack, FRAME).await.unwrap();
        send.finish().unwrap();
        connection
    };
    let send = async {
        let mut large = request(2);
        large.entries[0].payload = openraft::entry::EntryPayload::Normal(
            crate::raft::RaftCommand::Put(crate::proto::PutRequest::new(vec![1], vec![7; 1 << 20])),
        );
        let mut replies = link
            .stream_append(
                stream::iter([request(1), large]),
                RPCOption::new(Duration::from_millis(100)),
            )
            .await
            .unwrap();
        assert_eq!(
            replies.next().await.unwrap().unwrap().unwrap(),
            Some(id(2, 1))
        );
        received.send(()).unwrap();
        assert_eq!(
            replies.next().await.unwrap().unwrap().unwrap(),
            Some(id(2, 2))
        );
    };
    timeout(Duration::from_secs(3), async { tokio::join!(server, send) })
        .await
        .unwrap();
}

#[tokio::test]
async fn acknowledgement_observations_converge_only_within_their_connection() {
    use crate::raft::transport::PeerAck;
    let (link, server) = peers();
    let client = &link.net.client;
    let accept = async {
        let first = server.accept().await.unwrap().await.unwrap();
        let next = server.accept().await.unwrap().await.unwrap();
        (first, next)
    };
    let observe = async {
        let open = || client.open_stream(&link.urls, Duration::from_secs(1));
        let (_, _, first) = open().await.unwrap();
        let ack = |leader_term, log_index| PeerAck {
            leader_term,
            log_index,
        };
        for (term, index) in [(3, 50), (3, 49), (3, 50), (2, 60), (4, 10), (3, 77)] {
            first.observe(term, index);
        }
        assert_eq!(client.observed_ack(&link.urls), Some(ack(4, 10)));
        client.evict(&first);
        let (_, _, next) = open().await.unwrap();
        assert_eq!(client.observed_ack(&link.urls), None);
        for (term, index) in [(4, 10), (2, 60), (3, 49), (3, 77), (3, 50)] {
            next.observe(term, index);
        }
        first.observe(5, 110);
        client.evict(&first);
        assert_eq!(client.observed_ack(&link.urls), Some(ack(4, 10)));
        next.observe(4, 11);
        assert_eq!(client.observed_ack(&link.urls), Some(ack(4, 11)));
    };
    timeout(Duration::from_secs(3), async {
        tokio::join!(accept, observe)
    })
    .await
    .unwrap();
}
