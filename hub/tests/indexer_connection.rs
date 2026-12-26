//! The hub keeps its connection to an indexer and dials again when it closes.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use bytes::{BufMut, Bytes, BytesMut};
use http_body_util::Full;
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper::Response;
use hyper_util::rt::{TokioExecutor, TokioIo};
use prost::Message;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use zero_indexer_hub::chain::ChainClient;
use zero_indexer_proto::service::BlockId;

/// An indexer that answers every call with a tip height. It counts the
/// connections made to it, and closes the open ones on `close`.
async fn indexer(
    connections: Arc<AtomicUsize>,
    requests: Arc<AtomicUsize>,
    close: Arc<Notify>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            connections.fetch_add(1, Ordering::SeqCst);
            let close = close.clone();
            let requests = requests.clone();
            tokio::spawn(async move {
                let service = service_fn(move |_| {
                    requests.fetch_add(1, Ordering::SeqCst);
                    async {
                        let message = BlockId {
                            height: 100,
                            ..Default::default()
                        }
                        .encode_to_vec();
                        let mut body = BytesMut::new();
                        body.put_u8(0);
                        body.put_u32(message.len() as u32);
                        body.extend_from_slice(&message);
                        Ok::<_, Infallible>(Response::new(Full::<Bytes>::new(body.freeze())))
                    }
                });
                let connection = http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service);
                tokio::select! {
                    _ = connection => {}
                    _ = close.notified() => {}
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn calls_share_a_connection_and_a_closed_one_is_redialled() {
    let connections = Arc::new(AtomicUsize::new(0));
    let close = Arc::new(Notify::new());
    let addr = indexer(connections.clone(), Default::default(), close.clone()).await;
    let chain = ChainClient::new(vec![addr], None).unwrap();

    for _ in 0..3 {
        assert_eq!(chain.tip_heights().await.unwrap(), vec![100]);
    }
    assert_eq!(connections.load(Ordering::SeqCst), 1);

    close.notify_waiters();
    // The next call may run before the hub has seen the close, so it has to
    // succeed either way.
    assert_eq!(chain.tip_heights().await.unwrap(), vec![100]);
    assert_eq!(connections.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn monitored_tips_are_read_without_a_query_of_their_own() {
    let requests = Arc::new(AtomicUsize::new(0));
    let close = Arc::new(Notify::new());
    let addr = indexer(Default::default(), requests.clone(), close).await;
    let chain = Arc::new(ChainClient::new(vec![addr], None).unwrap());

    assert_eq!(chain.tip_heights().await.unwrap(), vec![100]);
    chain.spawn_tip_monitors();
    for _ in 0..3 {
        assert_eq!(chain.tip_heights().await.unwrap(), vec![100]);
        assert_eq!(chain.tip_height_of(addr).await.unwrap(), 100);
    }
    assert_eq!(requests.load(Ordering::SeqCst), 1);

    // One poll interval later the monitor has asked once more.
    tokio::time::sleep(std::time::Duration::from_millis(5_500)).await;
    assert_eq!(requests.load(Ordering::SeqCst), 2);
}
