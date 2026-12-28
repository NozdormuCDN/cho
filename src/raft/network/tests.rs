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
    let endpoint = Endpoint::server(
        ServerConfig::with_crypto(Arc::new(config)),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let link = Link {
        net: Network {
            cluster: 42,
            client: Arc::new(PeerClient::new(&tls, true).unwrap()),
            inflight: 2,
            progress_timeout: Duration::from_millis(400),
        },
        target: 3,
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
