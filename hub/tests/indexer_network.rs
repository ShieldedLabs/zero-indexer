//! The hub can tell that an indexer serves another network.

use std::convert::Infallible;
use std::net::SocketAddr;

use bytes::{BufMut, Bytes, BytesMut};
use http_body_util::Full;
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper::Response;
use hyper_util::rt::{TokioExecutor, TokioIo};
use prost::Message;
use tokio::net::TcpListener;
use zero_indexer_hub::chain::ChainClient;
use zero_indexer_proto::service::LightdInfo;

/// An indexer that answers every call as serving `chain_name`.
async fn indexer(chain_name: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let service = service_fn(move |_| async move {
                    let message = LightdInfo {
                        chain_name: chain_name.to_owned(),
                        ..Default::default()
                    }
                    .encode_to_vec();
                    let mut body = BytesMut::new();
                    body.put_u8(0);
                    body.put_u32(message.len() as u32);
                    body.extend_from_slice(&message);
                    Ok::<_, Infallible>(Response::new(Full::<Bytes>::new(body.freeze())))
                });
                let _ = http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn only_an_indexer_of_another_network_is_listed() {
    let main = indexer("main").await;
    let test = indexer("test").await;
    let chain = ChainClient::new(vec![main, test], None).unwrap();

    assert_eq!(
        chain.other_chains("main").await,
        vec![(test, "test".to_owned())]
    );
}
