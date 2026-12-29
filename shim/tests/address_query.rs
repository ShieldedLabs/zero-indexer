//! The six transparent-address methods over the clearnet HTTP transport, end
//! to end.
//!
//! With a hub configured, each is answered by the hub and the operator's
//! indexer is never connected: the connection-counting backend stays at zero.
//! The shim posts the decoded request to `POST /query/<method>` and relays the
//! hub's reply messages, or its gRPC status. Every failure on the hub side
//! fails closed. Forward-only mode (no hub) passes the six through.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1 as server_h1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use prost::Message;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Semaphore};
use zero_indexer_proto::service::{
    Address, AddressList, Balance, BlockId, BlockRange, GetAddressUtxosArg, GetAddressUtxosReply,
    GetAddressUtxosReplyList, RawTransaction, TransparentAddressBlockFilter,
};

use zero_indexer_shim::hub::{HubClient, HubTransport};
use zero_indexer_shim::intercept::Diversion;
use zero_indexer_shim::nym::NymHandle;

mod common;
use common::{
    connect_h2, dead_addr, grpc_call, grpc_frame, spawn_counting_backend, spawn_forward_only_shim,
    GrpcReply,
};

const SERVICE: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer";
const ADDRESS: &str = "t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs";
const OTHER_ADDRESS: &str = "t3Vz22vK5z2LcKEdg16Yv4FFneEL1zg9ojd";

/// `intercept::MAX_ADDRESS_QUERIES_IN_FLIGHT`.
const QUERY_SLOTS: usize = 32;

// ---------------------------------------------------------------- mock hub

/// How the mock hub answers `POST /query/<method>`.
#[derive(Clone)]
enum HubAnswer {
    /// `200`, `x-grpc-status`, and these messages, framed.
    Reply { status: u16, messages: Vec<Vec<u8>> },
    /// `200` with no `x-grpc-status`: not the reply shape of a hub that serves
    /// the query paths.
    NoStatusHeader,
    /// `404 unknown path`: a hub with its clearnet hop closed, or one from
    /// before the query paths.
    PathNotFound,
    /// No reply: the request is recorded and the connection held open.
    Hang,
    /// `200` with status 0 and no messages, once a permit is free.
    Gated(Arc<Semaphore>),
}

impl HubAnswer {
    fn ok(messages: Vec<Vec<u8>>) -> Self {
        HubAnswer::Reply {
            status: 0,
            messages,
        }
    }
}

/// Every request the mock hub received: its path and its body.
type Seen = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

async fn spawn_mock_hub(answer: HubAnswer, seen: Seen) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let answer = answer.clone();
            let seen = seen.clone();
            tokio::spawn(async move {
                let _ = server_h1::Builder::new()
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(move |req: Request<Incoming>| {
                            let answer = answer.clone();
                            let seen = seen.clone();
                            async move {
                                let path = req.uri().path().to_owned();
                                let body = req.into_body().collect().await.unwrap().to_bytes();
                                seen.lock().unwrap().push((path, body.to_vec()));
                                match &answer {
                                    HubAnswer::Hang => std::future::pending::<()>().await,
                                    HubAnswer::Gated(gate) => {
                                        gate.acquire().await.unwrap().forget()
                                    }
                                    _ => {}
                                }
                                Ok::<_, Infallible>(hub_reply(&answer))
                            }
                        }),
                    )
                    .await;
            });
        }
    });
    addr
}

fn hub_reply(answer: &HubAnswer) -> Response<Full<Bytes>> {
    match answer {
        HubAnswer::Reply { status, messages } => Response::builder()
            .status(200)
            .header("content-type", "application/octet-stream")
            .header("x-grpc-status", status.to_string())
            .body(Full::new(framed(messages)))
            .unwrap(),
        HubAnswer::NoStatusHeader => Response::builder()
            .status(200)
            .header("content-type", "application/octet-stream")
            .body(Full::new(Bytes::new()))
            .unwrap(),
        HubAnswer::PathNotFound => Response::builder()
            .status(404)
            .body(Full::new(Bytes::from("unknown path")))
            .unwrap(),
        HubAnswer::Gated(_) => hub_reply(&HubAnswer::ok(Vec::new())),
        HubAnswer::Hang => unreachable!("a hanging hub never replies"),
    }
}

fn framed(messages: &[Vec<u8>]) -> Bytes {
    let mut body = Vec::new();
    for message in messages {
        body.extend_from_slice(&grpc_frame(message));
    }
    Bytes::from(body)
}

// ------------------------------------------------------------------ harness

async fn spawn_shim(backend: SocketAddr, hub: HubTransport, broadcast_only: bool) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let diversion = Some(Arc::new(Diversion::new(hub)));
    tokio::spawn(async move {
        let _ = zero_indexer_shim::serve_with_shutdown(
            listener,
            backend,
            None,
            diversion,
            zero_indexer_shim::CautionRelay::default(),
            broadcast_only,
            zero_indexer_shim::nym::MixnetStatus::default(),
            std::future::pending::<()>(),
        )
        .await;
    });
    addr
}

async fn spawn_diverting_shim(backend: SocketAddr, hub: SocketAddr) -> SocketAddr {
    spawn_shim(backend, HubClient::new(hub, None).into(), false).await
}

/// Call `method` on `shim` with `body`, already framed.
async fn call(shim: SocketAddr, method: &'static str, body: Bytes) -> GrpcReply {
    let mut sender = connect_h2(shim).await;
    let path = format!("{SERVICE}/{method}");
    grpc_call(&mut sender, shim, &path, Full::new(body).boxed()).await
}

fn history_filter() -> Vec<u8> {
    TransparentAddressBlockFilter {
        address: ADDRESS.to_owned(),
        range: Some(BlockRange {
            start: Some(BlockId {
                height: 2_000_000,
                hash: Vec::new(),
            }),
            end: Some(BlockId {
                height: 2_001_000,
                hash: Vec::new(),
            }),
            pool_types: Vec::new(),
        }),
    }
    .encode_to_vec()
}

fn address_list() -> Vec<u8> {
    AddressList {
        addresses: vec![ADDRESS.to_owned(), OTHER_ADDRESS.to_owned()],
    }
    .encode_to_vec()
}

fn utxos_arg() -> Vec<u8> {
    GetAddressUtxosArg {
        addresses: vec![ADDRESS.to_owned()],
        start_height: 0,
        max_entries: 100,
    }
    .encode_to_vec()
}

fn raw_tx(byte: u8) -> Vec<u8> {
    RawTransaction {
        data: vec![byte; 40].into(),
        height: 2_000_100,
    }
    .encode_to_vec()
}

fn utxo(value_zat: i64) -> GetAddressUtxosReply {
    GetAddressUtxosReply {
        address: ADDRESS.to_owned(),
        txid: vec![7; 32],
        index: 1,
        script: vec![0x76, 0xa9, 0x14],
        value_zat,
        height: 2_000_100,
    }
}

fn balance() -> Vec<u8> {
    Balance { value_zat: 50_000 }.encode_to_vec()
}

/// The wallet's method and framed body, the hub method and body the shim must
/// send, and the hub's reply messages.
type Case = (&'static str, Bytes, &'static str, Vec<u8>, Vec<Vec<u8>>);

/// One case per method.
fn cases() -> Vec<Case> {
    let streamed_addresses = framed(&[
        Address {
            address: ADDRESS.to_owned(),
        }
        .encode_to_vec(),
        Address {
            address: OTHER_ADDRESS.to_owned(),
        }
        .encode_to_vec(),
    ]);
    vec![
        (
            "GetTaddressTxids",
            grpc_frame(&history_filter()),
            "GetTaddressTxids",
            history_filter(),
            vec![raw_tx(1), raw_tx(2)],
        ),
        (
            "GetTaddressTransactions",
            grpc_frame(&history_filter()),
            "GetTaddressTransactions",
            history_filter(),
            vec![raw_tx(3)],
        ),
        (
            "GetTaddressBalance",
            grpc_frame(&address_list()),
            "GetTaddressBalance",
            address_list(),
            vec![balance()],
        ),
        // The client stream goes to the hub as one unary call with the same
        // addresses.
        (
            "GetTaddressBalanceStream",
            streamed_addresses,
            "GetTaddressBalance",
            address_list(),
            vec![balance()],
        ),
        (
            "GetAddressUtxos",
            grpc_frame(&utxos_arg()),
            "GetAddressUtxos",
            utxos_arg(),
            vec![GetAddressUtxosReplyList {
                address_utxos: vec![utxo(1), utxo(2)],
            }
            .encode_to_vec()],
        ),
        (
            "GetAddressUtxosStream",
            grpc_frame(&utxos_arg()),
            "GetAddressUtxosStream",
            utxos_arg(),
            vec![utxo(1).encode_to_vec(), utxo(2).encode_to_vec()],
        ),
    ]
}

// -------------------------------------------------------------------- tests

#[tokio::test]
async fn each_method_is_answered_by_the_hub_and_the_operator_is_never_dialled() {
    for (method, body, hub_method, hub_body, messages) in cases() {
        let seen: Seen = Arc::default();
        let hub = spawn_mock_hub(HubAnswer::ok(messages.clone()), seen.clone()).await;
        let backend_conns = Arc::new(AtomicUsize::new(0));
        let backend = spawn_counting_backend(backend_conns.clone()).await;
        let shim = spawn_diverting_shim(backend, hub).await;

        let reply = call(shim, method, body).await;

        assert_eq!(reply.status, 0, "{method}");
        assert_eq!(reply.body, framed(&messages), "{method}");
        assert_eq!(
            *seen.lock().unwrap(),
            vec![(format!("/query/{hub_method}"), hub_body)],
            "{method}"
        );
        assert_eq!(
            backend_conns.load(Ordering::SeqCst),
            0,
            "{method} must not dial the operator"
        );
    }
}

#[tokio::test]
async fn an_empty_balance_stream_asks_for_an_empty_list() {
    let seen: Seen = Arc::default();
    let hub = spawn_mock_hub(HubAnswer::ok(vec![balance()]), seen.clone()).await;
    let backend = spawn_counting_backend(Arc::default()).await;
    let shim = spawn_diverting_shim(backend, hub).await;

    let reply = call(shim, "GetTaddressBalanceStream", Bytes::new()).await;

    assert_eq!(reply.status, 0);
    let expected = AddressList { addresses: vec![] }.encode_to_vec();
    assert_eq!(
        *seen.lock().unwrap(),
        vec![("/query/GetTaddressBalance".to_owned(), expected)]
    );
}

#[tokio::test]
async fn a_status_from_the_hub_is_relayed_and_the_operator_is_never_dialled() {
    let hub = spawn_mock_hub(
        HubAnswer::Reply {
            status: 3,
            messages: Vec::new(),
        },
        Arc::default(),
    )
    .await;
    let backend_conns = Arc::new(AtomicUsize::new(0));
    let backend = spawn_counting_backend(backend_conns.clone()).await;
    let shim = spawn_diverting_shim(backend, hub).await;

    let reply = call(shim, "GetTaddressTxids", grpc_frame(&history_filter())).await;

    assert_eq!(reply.status, 3);
    assert!(reply.body.is_empty());
    assert_eq!(backend_conns.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_hub_reply_that_does_not_fit_the_method_fails_closed() {
    let bad: Vec<(&str, Bytes, HubAnswer)> = vec![
        // A unary method with two messages.
        (
            "GetTaddressBalance",
            grpc_frame(&address_list()),
            HubAnswer::ok(vec![balance(), balance()]),
        ),
        // A unary method with none.
        (
            "GetAddressUtxos",
            grpc_frame(&utxos_arg()),
            HubAnswer::ok(Vec::new()),
        ),
        // A message that does not decode: a truncated varint.
        (
            "GetTaddressTxids",
            grpc_frame(&history_filter()),
            HubAnswer::ok(vec![vec![0xff, 0xff]]),
        ),
        // A gRPC status outside the 17 defined.
        (
            "GetTaddressTxids",
            grpc_frame(&history_filter()),
            HubAnswer::Reply {
                status: 99,
                messages: Vec::new(),
            },
        ),
        (
            "GetTaddressTxids",
            grpc_frame(&history_filter()),
            HubAnswer::NoStatusHeader,
        ),
        (
            "GetTaddressTxids",
            grpc_frame(&history_filter()),
            HubAnswer::PathNotFound,
        ),
    ];
    for (method, body, answer) in bad {
        let hub = spawn_mock_hub(answer, Arc::default()).await;
        let backend_conns = Arc::new(AtomicUsize::new(0));
        let backend = spawn_counting_backend(backend_conns.clone()).await;
        let shim = spawn_diverting_shim(backend, hub).await;

        let reply = call(shim, method, body).await;

        assert_eq!(reply.status, 14, "{method}");
        assert!(reply.body.is_empty(), "{method}");
        assert_eq!(backend_conns.load(Ordering::SeqCst), 0, "{method}");
    }
}

#[tokio::test]
async fn hub_down_fails_closed() {
    let backend_conns = Arc::new(AtomicUsize::new(0));
    let backend = spawn_counting_backend(backend_conns.clone()).await;
    let shim = spawn_diverting_shim(backend, dead_addr().await).await;

    let reply = call(shim, "GetAddressUtxosStream", grpc_frame(&utxos_arg())).await;

    assert_eq!(reply.status, 14);
    assert_eq!(backend_conns.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_request_that_does_not_decode_is_invalid_argument_and_dials_no_one() {
    let mut compressed = grpc_frame(&history_filter()).to_vec();
    compressed[0] = 1;
    let mut overrun = grpc_frame(&history_filter()).to_vec();
    overrun.pop();
    let bad: Vec<(&str, Bytes)> = vec![
        ("GetTaddressTxids", grpc_frame(&[0xff, 0xff])),
        ("GetTaddressTxids", Bytes::from(compressed)),
        ("GetTaddressTxids", Bytes::from(overrun)),
        ("GetTaddressTxids", Bytes::new()),
        // Two messages to a method that takes one.
        ("GetAddressUtxos", framed(&[utxos_arg(), utxos_arg()])),
        ("GetTaddressBalanceStream", grpc_frame(&[0xff, 0xff])),
    ];
    for (method, body) in bad {
        let seen: Seen = Arc::default();
        let hub = spawn_mock_hub(HubAnswer::ok(Vec::new()), seen.clone()).await;
        let backend_conns = Arc::new(AtomicUsize::new(0));
        let backend = spawn_counting_backend(backend_conns.clone()).await;
        let shim = spawn_diverting_shim(backend, hub).await;

        let reply = call(shim, method, body).await;

        assert_eq!(reply.status, 3, "{method}");
        assert!(seen.lock().unwrap().is_empty(), "{method}");
        assert_eq!(backend_conns.load(Ordering::SeqCst), 0, "{method}");
    }
}

#[tokio::test]
async fn an_oversized_request_is_refused_before_it_reaches_the_hub() {
    let seen: Seen = Arc::default();
    let hub = spawn_mock_hub(HubAnswer::ok(Vec::new()), seen.clone()).await;
    let backend_conns = Arc::new(AtomicUsize::new(0));
    let backend = spawn_counting_backend(backend_conns.clone()).await;
    let shim = spawn_diverting_shim(backend, hub).await;

    let list = AddressList {
        addresses: vec![ADDRESS.to_owned(); 2_000],
    };
    let reply = call(
        shim,
        "GetTaddressBalance",
        grpc_frame(&list.encode_to_vec()),
    )
    .await;

    assert_eq!(reply.status, 1);
    assert!(seen.lock().unwrap().is_empty());
    assert_eq!(backend_conns.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn over_the_mixnet_the_six_fail_closed_and_dial_no_one() {
    let (req_tx, mut req_rx) = mpsc::channel(8);
    let timeout = Duration::from_secs(5);
    let nym = NymHandle::new(req_tx, timeout, timeout, Arc::new(AtomicUsize::new(1)));
    let backend_conns = Arc::new(AtomicUsize::new(0));
    let backend = spawn_counting_backend(backend_conns.clone()).await;
    let shim = spawn_shim(backend, nym.into(), false).await;

    for (method, body, ..) in cases() {
        let reply = call(shim, method, body).await;
        assert_eq!(reply.status, 14, "{method}");
    }
    assert!(req_rx.try_recv().is_err(), "nothing went to the mixnet");
    assert_eq!(backend_conns.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_burst_past_the_in_flight_bound_waits_and_is_all_answered() {
    let gate = Arc::new(Semaphore::new(0));
    let seen: Seen = Arc::default();
    let hub = spawn_mock_hub(HubAnswer::Gated(gate.clone()), seen.clone()).await;
    let backend_conns = Arc::new(AtomicUsize::new(0));
    let backend = spawn_counting_backend(backend_conns.clone()).await;
    let shim = spawn_diverting_shim(backend, hub).await;
    let body = grpc_frame(&history_filter());

    let calls: Vec<_> = (0..QUERY_SLOTS + 16)
        .map(|_| tokio::spawn(call(shim, "GetTaddressTxids", body.clone())))
        .collect();
    tokio::time::timeout(Duration::from_secs(5), async {
        while seen.lock().unwrap().len() < QUERY_SLOTS {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("a query for each slot reaches the hub");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        seen.lock().unwrap().len(),
        QUERY_SLOTS,
        "the rest wait in the shim"
    );

    gate.add_permits(QUERY_SLOTS + 16);
    for call in calls {
        assert_eq!(call.await.unwrap().status, 0);
    }
    assert_eq!(seen.lock().unwrap().len(), QUERY_SLOTS + 16);
    assert_eq!(backend_conns.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_query_past_the_in_flight_bound_waits_then_fails_closed() {
    let seen: Seen = Arc::default();
    let hub = spawn_mock_hub(HubAnswer::Hang, seen.clone()).await;
    let backend_conns = Arc::new(AtomicUsize::new(0));
    let backend = spawn_counting_backend(backend_conns.clone()).await;
    let shim = spawn_shim(backend, HubClient::new(hub, None).into(), false).await;
    let (method, body, ..) = cases().remove(0);

    for _ in 0..QUERY_SLOTS {
        let body = body.clone();
        tokio::spawn(async move { call(shim, method, body).await });
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while seen.lock().unwrap().len() < QUERY_SLOTS {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("a query for each slot reaches the hub");

    let asked = std::time::Instant::now();
    let reply = call(shim, method, body).await;

    assert_eq!(reply.status, 14);
    assert!(
        asked.elapsed() >= Duration::from_secs(5),
        "refused after the wait for a slot"
    );
    assert_eq!(
        seen.lock().unwrap().len(),
        QUERY_SLOTS,
        "the query past the bound never reached the hub"
    );
    assert_eq!(backend_conns.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn broadcast_only_refuses_the_six_and_asks_no_one() {
    let seen: Seen = Arc::default();
    let hub = spawn_mock_hub(HubAnswer::ok(Vec::new()), seen.clone()).await;
    let backend_conns = Arc::new(AtomicUsize::new(0));
    let backend = spawn_counting_backend(backend_conns.clone()).await;
    let shim = spawn_shim(backend, HubClient::new(hub, None).into(), true).await;

    for (method, body, ..) in cases() {
        let reply = call(shim, method, body).await;
        assert_eq!(reply.status, 12, "{method}");
    }
    assert!(seen.lock().unwrap().is_empty());
    assert_eq!(backend_conns.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn forward_only_passes_the_six_through() {
    for (method, body, ..) in cases() {
        let backend_conns = Arc::new(AtomicUsize::new(0));
        let backend = spawn_counting_backend(backend_conns.clone()).await;
        let shim = spawn_forward_only_shim(backend).await;

        let reply = call(shim, method, body).await;

        assert_eq!(reply.status, 0, "{method}");
        assert_eq!(backend_conns.load(Ordering::SeqCst), 1, "{method}");
    }
}
