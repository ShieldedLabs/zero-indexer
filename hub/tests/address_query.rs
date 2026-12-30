//! The clearnet address-query path, `POST /query/<method>`, end to end against
//! a mock indexer.
//!
//! The hub relays the five transparent-address methods to its indexer and
//! returns the reply messages with their gRPC status in `x-grpc-status`. A
//! status that describes the request is an answer; any other failure moves on
//! to the next endpoint, and a hub with no endpoint that answers says `502`.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper::{HeaderMap, Request, Response, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use prost::Message;
use tokio::net::TcpListener;
use zero_indexer_proto::service::{
    AddressList, Balance, BlockId, BlockRange, GetAddressUtxosArg, GetAddressUtxosReply,
    GetAddressUtxosReplyList, RawTransaction, TransparentAddressBlockFilter,
};

use zero_indexer_hub::batcher::{BatchParams, TipGuard, TipTracker};
use zero_indexer_hub::chain::ChainClient;
use zero_indexer_hub::queue::Queue;
use zero_indexer_hub::server::{self, Hub, ServeOptions};

mod common;
use common::spawn_hanging_indexer_counting;

const SERVICE: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer";
const ADDRESS: &str = "t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs";

/// `server::MAX_CONCURRENT_HTTP_QUERIES`.
const QUERY_SLOTS: usize = 48;

// ------------------------------------------------------------- mock indexer

/// How the mock indexer answers one method: these messages, then this status.
#[derive(Clone)]
struct Answer {
    messages: Vec<Vec<u8>>,
    status: &'static str,
    /// The status in the reply's headers, with no trailers.
    in_headers: bool,
    /// With `in_headers`, trailers that carry no status.
    stray_trailers: bool,
}

impl Answer {
    fn ok(messages: Vec<Vec<u8>>) -> Self {
        Self {
            messages,
            status: "0",
            in_headers: false,
            stray_trailers: false,
        }
    }

    fn status(status: &'static str) -> Self {
        Self {
            messages: Vec::new(),
            status,
            in_headers: false,
            stray_trailers: false,
        }
    }

    /// These messages and no `grpc-status` at all.
    fn no_status(messages: Vec<Vec<u8>>) -> Self {
        Self {
            messages,
            status: "",
            in_headers: false,
            stray_trailers: false,
        }
    }

    /// These messages with `grpc-status: 0` in the headers and no trailers.
    fn status_in_headers(messages: Vec<Vec<u8>>) -> Self {
        Self {
            messages,
            status: "0",
            in_headers: true,
            stray_trailers: false,
        }
    }
}

/// Every request the mock received: its gRPC path and its message, unframed.
type Seen = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

/// A mock indexer that answers every path with `answer` and records each
/// request in `seen`.
async fn spawn_indexer(answer: Answer, seen: Seen) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let answer = answer.clone();
            let seen = seen.clone();
            tokio::spawn(async move {
                let _ = http2::Builder::new(TokioExecutor::new())
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(move |req: Request<Incoming>| {
                            let answer = answer.clone();
                            let seen = seen.clone();
                            async move {
                                let path = req.uri().path().to_owned();
                                let body = req.into_body().collect().await.unwrap().to_bytes();
                                let message = body.get(5..).unwrap_or_default().to_vec();
                                seen.lock().unwrap().push((path, message));
                                Ok::<_, Infallible>(grpc_reply(&answer))
                            }
                        }),
                    )
                    .await;
            });
        }
    });
    addr
}

fn framed(messages: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for message in messages {
        body.push(0);
        body.extend_from_slice(&(message.len() as u32).to_be_bytes());
        body.extend_from_slice(message);
    }
    body
}

fn grpc_reply(answer: &Answer) -> Response<BoxBody<Bytes, Infallible>> {
    if answer.in_headers {
        let body = Full::new(Bytes::from(framed(&answer.messages)));
        let body = if answer.stray_trailers {
            let mut trailers = HeaderMap::new();
            trailers.insert("x-stray", "1".parse().unwrap());
            body.with_trailers(async move { Some(Ok(trailers)) })
                .boxed()
        } else {
            body.boxed()
        };
        return Response::builder()
            .status(200)
            .header("content-type", "application/grpc")
            .header("grpc-status", answer.status)
            .body(body)
            .unwrap();
    }
    let mut trailers = HeaderMap::new();
    if !answer.status.is_empty() {
        trailers.insert("grpc-status", answer.status.parse().unwrap());
    }
    Response::builder()
        .status(200)
        .header("content-type", "application/grpc")
        .body(
            Full::new(Bytes::from(framed(&answer.messages)))
                .with_trailers(async move { Some(Ok(trailers)) })
                .boxed(),
        )
        .unwrap()
}

// ---------------------------------------------------------------- harness

async fn spawn_hub(indexers: Vec<SocketAddr>, http_submit: bool) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let chain = Arc::new(ChainClient::new(indexers, None).unwrap());
    let tip = Arc::new(TipTracker::new(TipGuard::Unguarded));
    tip.observe(&[100]);
    tokio::spawn(server::serve(
        listener,
        Hub::new(Arc::new(Queue::new()), tip, BatchParams::default(), chain),
        ServeOptions {
            http_submit,
            ..Default::default()
        },
    ));
    addr.to_string()
}

struct Reply {
    status: StatusCode,
    grpc_status: Option<u16>,
    body: Vec<u8>,
}

async fn send(hub: &str, http_method: &str, method: &str, request: Vec<u8>) -> Reply {
    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
    let req = Request::builder()
        .method(http_method)
        .uri(format!("http://{hub}/query/{method}"))
        .body(Full::new(Bytes::from(request)))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    let status = resp.status();
    let grpc_status = resp
        .headers()
        .get("x-grpc-status")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok());
    let body = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    Reply {
        status,
        grpc_status,
        body,
    }
}

async fn query(hub: &str, method: &str, request: Vec<u8>) -> Reply {
    send(hub, "POST", method, request).await
}

fn history_filter() -> Vec<u8> {
    TransparentAddressBlockFilter {
        address: ADDRESS.to_owned(),
        range: Some(BlockRange {
            start: Some(BlockId {
                height: 1,
                hash: Vec::new(),
            }),
            end: Some(BlockId {
                height: 9,
                hash: Vec::new(),
            }),
            pool_types: Vec::new(),
        }),
    }
    .encode_to_vec()
}

fn utxos_arg() -> Vec<u8> {
    GetAddressUtxosArg {
        addresses: vec![ADDRESS.to_owned()],
        start_height: 0,
        max_entries: 10,
    }
    .encode_to_vec()
}

fn raw_tx(byte: u8, height: u64) -> Vec<u8> {
    RawTransaction {
        data: vec![byte; 40].into(),
        height,
    }
    .encode_to_vec()
}

fn utxo(value_zat: i64) -> GetAddressUtxosReply {
    GetAddressUtxosReply {
        address: ADDRESS.to_owned(),
        txid: vec![7; 32],
        index: 0,
        script: vec![0x76, 0xa9],
        value_zat,
        height: 5,
    }
}

// ------------------------------------------------------------------ tests

#[tokio::test]
async fn each_method_reaches_the_indexer_and_its_reply_comes_back_unchanged() {
    let cases: Vec<(&str, Vec<u8>, Vec<Vec<u8>>)> = vec![
        (
            "GetTaddressTxids",
            history_filter(),
            vec![raw_tx(1, 3), raw_tx(2, 4)],
        ),
        (
            "GetTaddressTransactions",
            history_filter(),
            vec![raw_tx(3, 5)],
        ),
        (
            "GetTaddressBalance",
            AddressList {
                addresses: vec![ADDRESS.to_owned(), ADDRESS.to_owned()],
            }
            .encode_to_vec(),
            vec![Balance { value_zat: 12_345 }.encode_to_vec()],
        ),
        (
            "GetAddressUtxos",
            utxos_arg(),
            vec![GetAddressUtxosReplyList {
                address_utxos: vec![utxo(1), utxo(2)],
            }
            .encode_to_vec()],
        ),
        (
            "GetAddressUtxosStream",
            utxos_arg(),
            vec![utxo(1).encode_to_vec(), utxo(2).encode_to_vec()],
        ),
    ];

    for (method, request, messages) in cases {
        let seen: Seen = Arc::new(Mutex::new(Vec::new()));
        let indexer = spawn_indexer(Answer::ok(messages.clone()), seen.clone()).await;
        let hub = spawn_hub(vec![indexer], true).await;

        let reply = query(&hub, method, request.clone()).await;

        assert_eq!(reply.status, StatusCode::OK, "{method}");
        assert_eq!(reply.grpc_status, Some(0), "{method}");
        assert_eq!(reply.body, framed(&messages), "{method}");
        assert_eq!(
            *seen.lock().unwrap(),
            vec![(format!("{SERVICE}/{method}"), request)],
            "{method}: the indexer gets the same method and request"
        );
    }
}

#[tokio::test]
async fn a_status_that_describes_the_request_is_relayed_with_no_body() {
    for status in ["3", "5", "9", "11"] {
        let indexer = spawn_indexer(Answer::status(status), Arc::default()).await;
        let hub = spawn_hub(vec![indexer], true).await;

        let reply = query(&hub, "GetTaddressTxids", history_filter()).await;

        assert_eq!(reply.status, StatusCode::OK, "status {status}");
        assert_eq!(reply.grpc_status, status.parse().ok(), "status {status}");
        assert!(reply.body.is_empty(), "status {status}");
    }
}

#[tokio::test]
async fn any_other_status_moves_on_to_the_next_endpoint() {
    let first_seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let first = spawn_indexer(Answer::status("12"), first_seen.clone()).await;
    let messages = vec![Balance { value_zat: 7 }.encode_to_vec()];
    let second = spawn_indexer(Answer::ok(messages.clone()), Arc::default()).await;
    let hub = spawn_hub(vec![first, second], true).await;

    let request = AddressList {
        addresses: vec![ADDRESS.to_owned()],
    }
    .encode_to_vec();
    let reply = query(&hub, "GetTaddressBalance", request).await;

    assert_eq!(
        first_seen.lock().unwrap().len(),
        1,
        "the first endpoint was asked"
    );
    assert_eq!(reply.grpc_status, Some(0));
    assert_eq!(reply.body, framed(&messages));
}

#[tokio::test]
async fn a_failure_at_every_endpoint_is_502() {
    for answer in [Answer::status("14"), Answer::status("12")] {
        let indexer = spawn_indexer(answer, Arc::default()).await;
        let hub = spawn_hub(vec![indexer], true).await;

        let reply = query(&hub, "GetTaddressTransactions", history_filter()).await;

        assert_eq!(reply.status, StatusCode::BAD_GATEWAY);
        assert_eq!(reply.grpc_status, None);
    }
}

#[tokio::test]
async fn an_unreachable_indexer_is_502() {
    let dead = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let hub = spawn_hub(vec![dead], true).await;

    let reply = query(&hub, "GetAddressUtxos", utxos_arg()).await;

    assert_eq!(reply.status, StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn a_unary_reply_without_exactly_one_message_is_502() {
    let balance = Balance { value_zat: 1 }.encode_to_vec();
    for messages in [Vec::new(), vec![balance.clone(), balance]] {
        let indexer = spawn_indexer(Answer::ok(messages), Arc::default()).await;
        let hub = spawn_hub(vec![indexer], true).await;
        let request = AddressList {
            addresses: vec![ADDRESS.to_owned()],
        }
        .encode_to_vec();

        let reply = query(&hub, "GetTaddressBalance", request).await;

        assert_eq!(reply.status, StatusCode::BAD_GATEWAY);
    }
}

#[tokio::test]
async fn a_reply_over_the_size_limit_is_resource_exhausted() {
    // Three 1.5 MiB transactions: over the hub's 4 MiB reply limit together.
    let big = RawTransaction {
        data: vec![0; 3 * 512 * 1024].into(),
        height: 1,
    }
    .encode_to_vec();
    let indexer = spawn_indexer(Answer::ok(vec![big; 3]), Arc::default()).await;
    let hub = spawn_hub(vec![indexer], true).await;

    let reply = query(&hub, "GetTaddressTransactions", history_filter()).await;

    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.grpc_status, Some(8));
    assert!(reply.body.is_empty());
}

#[tokio::test]
async fn other_methods_and_undecodable_requests_never_reach_the_indexer() {
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let indexer = spawn_indexer(Answer::ok(Vec::new()), seen.clone()).await;
    let hub = spawn_hub(vec![indexer], true).await;

    // The client-streaming method has no hub form: the shim sends its
    // addresses as one GetTaddressBalance.
    for method in ["GetTaddressBalanceStream", "GetBlock", "GetTransaction", ""] {
        let reply = query(&hub, method, Vec::new()).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{method}");
    }
    let reply = query(&hub, "GetTaddressBalance", vec![0xff]).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    let reply = query(&hub, "GetTaddressBalance", vec![0; 15 * 1024 + 1]).await;
    assert_eq!(reply.status, StatusCode::PAYLOAD_TOO_LARGE);
    let reply = send(&hub, "GET", "GetTaddressBalance", Vec::new()).await;
    assert_eq!(reply.status, StatusCode::METHOD_NOT_ALLOWED);

    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_query_paths_are_closed_with_the_clearnet_hop() {
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let indexer = spawn_indexer(Answer::ok(Vec::new()), seen.clone()).await;
    let hub = spawn_hub(vec![indexer], false).await;

    let reply = query(&hub, "GetTaddressTxids", history_filter()).await;

    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_stream_with_its_status_only_in_the_headers_needs_no_body_and_no_trailers() {
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let indexer = spawn_indexer(Answer::status_in_headers(vec![raw_tx(1, 7)]), seen.clone()).await;
    let hub = spawn_hub(vec![indexer], true).await;
    let reply = query(&hub, "GetTaddressTxids", history_filter()).await;
    assert_eq!(reply.status, StatusCode::BAD_GATEWAY);

    // No body, but trailers without a status: not a trailers-only reply.
    let answer = Answer {
        stray_trailers: true,
        ..Answer::status_in_headers(Vec::new())
    };
    let indexer = spawn_indexer(answer, seen.clone()).await;
    let hub = spawn_hub(vec![indexer], true).await;
    let reply = query(&hub, "GetTaddressTxids", history_filter()).await;
    assert_eq!(reply.status, StatusCode::BAD_GATEWAY);

    // Trailers-only: no body, the status in the headers.
    let indexer = spawn_indexer(Answer::status_in_headers(Vec::new()), seen.clone()).await;
    let hub = spawn_hub(vec![indexer], true).await;
    let reply = query(&hub, "GetTaddressTxids", history_filter()).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.grpc_status, Some(0));
}

#[tokio::test]
async fn a_stream_without_a_grpc_status_is_502_and_a_unary_reply_is_not() {
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let indexer = spawn_indexer(Answer::no_status(vec![raw_tx(1, 7)]), seen.clone()).await;
    let hub = spawn_hub(vec![indexer], true).await;
    let reply = query(&hub, "GetTaddressTxids", history_filter()).await;
    assert_eq!(reply.status, StatusCode::BAD_GATEWAY);

    let balance = Balance { value_zat: 5 }.encode_to_vec();
    let indexer = spawn_indexer(Answer::no_status(vec![balance]), seen.clone()).await;
    let hub = spawn_hub(vec![indexer], true).await;
    let list = AddressList {
        addresses: vec![ADDRESS.to_owned()],
    }
    .encode_to_vec();
    let reply = query(&hub, "GetTaddressBalance", list).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.grpc_status, Some(0));
}

#[tokio::test]
async fn stalled_bodies_and_unknown_methods_hold_no_query_slot() {
    use tokio::io::AsyncWriteExt;

    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let indexer = spawn_indexer(Answer::ok(Vec::new()), seen.clone()).await;
    let hub = spawn_hub(vec![indexer], true).await;

    // More stalled bodies than there are query slots: headers sent, body never.
    let mut stalled = Vec::new();
    for _ in 0..QUERY_SLOTS + 1 {
        let mut stream = tokio::net::TcpStream::connect(&hub).await.unwrap();
        stream
            .write_all(
                b"POST /query/GetTaddressTxids HTTP/1.1\r\nhost: hub\r\ncontent-length: 64\r\n\r\n",
            )
            .await
            .unwrap();
        stalled.push(stream);
    }
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    let reply = query(&hub, "GetNothing", Vec::new()).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    let reply = query(&hub, "GetTaddressTxids", history_filter()).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.grpc_status, Some(0));
    drop(stalled);
}

/// A hub whose every query slot is held by a query that its indexer never
/// answers, and the count of connections that indexer has accepted.
async fn hub_with_full_query_slots() -> (String, Arc<AtomicUsize>) {
    let accepted = Arc::new(AtomicUsize::new(0));
    let indexer = spawn_hanging_indexer_counting(accepted.clone()).await;
    let hub = spawn_hub(vec![indexer], true).await;
    for _ in 0..QUERY_SLOTS {
        let hub = hub.clone();
        tokio::spawn(async move { query(&hub, "GetTaddressTxids", history_filter()).await });
    }
    wait_for_dials(&accepted, QUERY_SLOTS).await;
    (hub, accepted)
}

async fn wait_for_dials(accepted: &AtomicUsize, count: usize) {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while accepted.load(Ordering::SeqCst) < count {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{count} calls reach the indexer: {accepted:?}"));
}

#[tokio::test]
async fn a_query_past_the_bound_waits_then_is_refused_without_a_dial() {
    let (hub, accepted) = hub_with_full_query_slots().await;

    let asked = std::time::Instant::now();
    let reply = query(&hub, "GetTaddressTxids", history_filter()).await;

    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        asked.elapsed() >= std::time::Duration::from_secs(3),
        "refused after the wait for a query slot"
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        QUERY_SLOTS,
        "the query past the bound never dialled"
    );
}

#[tokio::test]
async fn a_lookup_reaches_the_indexer_while_every_query_slot_is_held() {
    let (hub, accepted) = hub_with_full_query_slots().await;

    let lookup = tokio::spawn(async move {
        let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
        let req = Request::post(format!("http://{hub}/transaction"))
            .body(Full::new(Bytes::from(vec![0xEE; 32])))
            .unwrap();
        client.request(req).await
    });

    wait_for_dials(&accepted, QUERY_SLOTS + 1).await;
    lookup.abort();
}
