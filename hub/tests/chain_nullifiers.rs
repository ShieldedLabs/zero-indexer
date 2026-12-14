//! The chain nullifier set end to end: mock indexers serve `GetLightdInfo` and
//! `GetBlockRangeNullifiers`, one sync round reads them, and the queue refuses a
//! copy of a transaction they report mined. The pinned Sapling file holds the
//! blocks below the live range.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper::{HeaderMap, Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use prost::Message;
use tokio::net::TcpListener;
use zero_indexer_hub::admission;
use zero_indexer_hub::chain::ChainClient;
use zero_indexer_hub::queue::{Admission, Queue, Refusal};
use zero_indexer_hub::spent::{encode_pinned, sync_from, sync_once, ChainNullifiers, RESYNC_DEPTH};
use zero_indexer_proto::compact_formats::{
    CompactBlock, CompactOrchardAction, CompactSaplingSpend, CompactTx,
};
use zero_indexer_proto::service::{BlockRange, LightdInfo, PoolType};

const PROVEN_A: &[u8] = include_bytes!("fixtures/v6_proven_a.bin");
const PROVEN_B: &[u8] = include_bytes!("fixtures/v6_proven_b.bin");
const SAPLING_TO_IRONWOOD: &[u8] =
    include_bytes!("../../shim/tests/fixtures/v6_sapling_to_ironwood.bin");
const SAPLING_TO_IRONWOOD_RESIGNED: &[u8] =
    include_bytes!("fixtures/v6_sapling_to_ironwood_resigned.bin");

/// Regtest reads from height 1, which keeps the chunk arithmetic readable.
const FROM: u32 = 1;
const TIP: u32 = 12_500;

struct MockIndexer {
    addr: SocketAddr,
    /// Every `start..=end` it was asked for, in order.
    ranges: Arc<Mutex<Vec<(u64, u64)>>>,
    /// Whether each entry of `ranges` asked for `PoolType::Ironwood`.
    asked_ironwood: Arc<Mutex<Vec<bool>>>,
}

/// Nullifiers by height.
type Mined = BTreeMap<u64, Vec<[u8; 32]>>;

/// An indexer at `TIP` whose chain carries `orchard` nullifiers at the given
/// heights, and nothing else.
async fn spawn_indexer(orchard: Mined) -> MockIndexer {
    spawn_limited_indexer(orchard, Mined::new(), u64::MAX, false).await
}

/// An indexer at `TIP` whose chain carries `sapling` spend nullifiers at the
/// given heights, and nothing else.
async fn spawn_sapling_indexer(sapling: Mined) -> MockIndexer {
    spawn_limited_indexer(Mined::new(), sapling, u64::MAX, false).await
}

/// As [`spawn_indexer`], with Sapling spends too, but a range wider than
/// `max_blocks` fails, as a dense chunk past the body limit or the call budget
/// does.
async fn spawn_limited_indexer(
    orchard: Mined,
    sapling: Mined,
    max_blocks: u64,
    reject_ironwood: bool,
) -> MockIndexer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ranges = Arc::new(Mutex::new(Vec::new()));
    let asked_ironwood = Arc::new(Mutex::new(Vec::new()));
    let (orchard, seen, asked) = (
        Arc::new((orchard, sapling)),
        ranges.clone(),
        asked_ironwood.clone(),
    );
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (orchard, seen, asked) = (orchard.clone(), seen.clone(), asked.clone());
            tokio::spawn(async move {
                let _ = http2::Builder::new(TokioExecutor::new())
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(move |req: Request<Incoming>| {
                            let (orchard, seen, asked) =
                                (orchard.clone(), seen.clone(), asked.clone());
                            async move {
                                let path = req.uri().path().to_owned();
                                let body = req.into_body().collect().await.unwrap().to_bytes();
                                let message = if body.len() > 5 { &body[5..] } else { &[][..] };
                                let messages = if path.ends_with("/GetBlockRangeNullifiers") {
                                    let range = BlockRange::decode(message).unwrap();
                                    let (start, end) =
                                        (range.start.unwrap().height, range.end.unwrap().height);
                                    let wants_ironwood =
                                        range.pool_types.contains(&(PoolType::Ironwood as i32));
                                    seen.lock().unwrap().push((start, end));
                                    asked.lock().unwrap().push(wants_ironwood);
                                    if reject_ironwood && wants_ironwood {
                                        return Ok(grpc_status("12"));
                                    }
                                    if end - start + 1 > max_blocks {
                                        return Ok(grpc_status("8"));
                                    }
                                    (start..=end)
                                        .map(|height| compact_block(height, &orchard.0, &orchard.1))
                                        .collect()
                                } else {
                                    vec![LightdInfo {
                                        block_height: u64::from(TIP),
                                        ..Default::default()
                                    }
                                    .encode_to_vec()]
                                };
                                Ok::<_, Infallible>(grpc_ok(&messages))
                            }
                        }),
                    )
                    .await;
            });
        }
    });
    MockIndexer {
        addr,
        ranges,
        asked_ironwood,
    }
}

fn compact_block(height: u64, orchard: &Mined, sapling: &Mined) -> Vec<u8> {
    let spends = sapling
        .get(&height)
        .into_iter()
        .flatten()
        .map(|nf| CompactSaplingSpend { nf: nf.to_vec() })
        .collect();
    let actions = orchard
        .get(&height)
        .into_iter()
        .flatten()
        .map(|nf| CompactOrchardAction {
            nullifier: nf.to_vec(),
            ..Default::default()
        })
        .collect();
    CompactBlock {
        height,
        vtx: vec![CompactTx {
            spends,
            actions,
            ..Default::default()
        }],
        ..Default::default()
    }
    .encode_to_vec()
}

/// Every message framed in one body, with a `grpc-status: 0` trailer.
fn grpc_ok(messages: &[Vec<u8>]) -> Response<BoxBody<Bytes, Infallible>> {
    let mut framed = Vec::new();
    for message in messages {
        framed.push(0);
        framed.extend_from_slice(&(message.len() as u32).to_be_bytes());
        framed.extend_from_slice(message);
    }
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", "0".parse().unwrap());
    Response::builder()
        .status(200)
        .header("content-type", "application/grpc")
        .body(
            Full::new(Bytes::from(framed))
                .with_trailers(async move { Some(Ok(trailers)) })
                .boxed(),
        )
        .unwrap()
}

/// A trailers-only gRPC error reply.
fn grpc_status(code: &str) -> Response<BoxBody<Bytes, Infallible>> {
    Response::builder()
        .status(200)
        .header("content-type", "application/grpc")
        .header("grpc-status", code)
        .body(Full::new(Bytes::new()).boxed())
        .unwrap()
}

fn mined(height: u64, tx: &[u8]) -> Mined {
    BTreeMap::from([(height, admission::inspect(tx).orchard_nullifiers)])
}

fn mined_sapling(height: u64, tx: &[u8]) -> Mined {
    BTreeMap::from([(height, admission::inspect(tx).sapling_nullifiers)])
}

fn admit(queue: &Queue, tx: &[u8]) -> Admission {
    queue.admit(tx, 100, 20, 4)
}

#[tokio::test]
async fn a_copy_of_a_transaction_every_indexer_reports_mined_is_refused() {
    let a = spawn_indexer(mined(1500, PROVEN_A)).await;
    let b = spawn_indexer(mined(1500, PROVEN_A)).await;
    let chain = ChainClient::new(vec![a.addr, b.addr], None).unwrap();
    let revealed = Arc::new(ChainNullifiers::new(2));
    let queue = Queue::watching(revealed.clone());

    assert_eq!(
        sync_once(&revealed, &chain, FROM, TIP).await,
        2,
        "both views current"
    );
    assert_eq!(revealed.synced_to(), vec![Some(TIP), Some(TIP)]);

    assert_eq!(
        admit(&queue, PROVEN_A),
        Admission::Refused(Refusal::Rejected)
    );
    assert!(matches!(
        admit(&queue, PROVEN_B),
        Admission::Admitted { .. }
    ));
}

#[tokio::test]
async fn an_indexer_that_rejects_the_ironwood_pool_still_refuses_a_mined_orchard_copy() {
    let a = spawn_limited_indexer(mined(1500, PROVEN_A), Mined::new(), u64::MAX, true).await;
    let b = spawn_limited_indexer(mined(1500, PROVEN_A), Mined::new(), u64::MAX, true).await;
    let chain = ChainClient::new(vec![a.addr, b.addr], None).unwrap();
    let revealed = Arc::new(ChainNullifiers::new(2));
    let queue = Queue::watching(revealed.clone());

    assert_eq!(sync_once(&revealed, &chain, FROM, TIP).await, 2);
    assert_eq!(
        admit(&queue, PROVEN_A),
        Admission::Refused(Refusal::Rejected)
    );
    for indexer in [&a, &b] {
        let ranges = indexer.ranges.lock().unwrap().clone();
        let asked = indexer.asked_ironwood.lock().unwrap().clone();
        assert!(
            ranges
                .windows(2)
                .enumerate()
                .any(|(i, pair)| { pair[0] == pair[1] && asked[i] && !asked[i + 1] }),
            "a shielded-only retry of the same range"
        );
    }
}

#[tokio::test]
async fn one_indexer_alone_blocks_nothing() {
    // It sees every migration the hub publishes, so one that lies could invent
    // a published migration's nullifier and block the wallet's resend.
    let liar = spawn_indexer(mined(1500, PROVEN_A)).await;
    let honest = spawn_indexer(BTreeMap::new()).await;
    let chain = ChainClient::new(vec![liar.addr, honest.addr], None).unwrap();
    let revealed = Arc::new(ChainNullifiers::new(2));
    let queue = Queue::watching(revealed.clone());

    sync_once(&revealed, &chain, FROM, TIP).await;
    assert!(matches!(
        admit(&queue, PROVEN_A),
        Admission::Admitted { .. }
    ));
}

#[tokio::test]
async fn a_sync_reads_in_chunks_and_resumes_inside_the_reorg_window() {
    let indexer = spawn_indexer(BTreeMap::new()).await;
    let chain = ChainClient::new(vec![indexer.addr], None).unwrap();
    let revealed = ChainNullifiers::new(1);

    sync_once(&revealed, &chain, FROM, TIP).await;
    sync_once(&revealed, &chain, FROM, TIP).await;
    let resume = u64::from(TIP - RESYNC_DEPTH + 1);
    assert_eq!(
        *indexer.ranges.lock().unwrap(),
        vec![
            (1, 5000),
            (5001, 10_000),
            (10_001, 12_500),
            (resume, 12_500)
        ]
    );
}

#[test]
fn mainnet_starts_where_the_proofs_do() {
    assert_eq!(
        sync_from(zero_indexer_hub::config::Network::Mainnet),
        3_428_143
    );
}

#[tokio::test]
async fn a_chunk_too_dense_to_read_shrinks_until_it_passes() {
    // Every range over 1,500 blocks fails. The sync shrinks its chunk until its
    // reads pass, and reaches the tip.
    let indexer = spawn_limited_indexer(mined(1500, PROVEN_A), Mined::new(), 1500, false).await;
    let chain = ChainClient::new(vec![indexer.addr], None).unwrap();
    let revealed = ChainNullifiers::new(1);

    let mut rounds = 0;
    while sync_once(&revealed, &chain, FROM, TIP).await == 0 {
        rounds += 1;
        assert!(rounds < 20, "the read never reached the tip");
    }
    assert_eq!(revealed.synced_to(), vec![Some(TIP)]);
    assert_eq!(
        revealed.held(),
        vec![admission::inspect(PROVEN_A).orchard_nullifiers.len()]
    );
}

#[tokio::test]
async fn a_read_stops_at_the_cap_above_the_tracked_tip() {
    // The indexer reports TIP; the hub's tracked tip allows no more than 6,000.
    let indexer = spawn_indexer(BTreeMap::new()).await;
    let chain = ChainClient::new(vec![indexer.addr], None).unwrap();
    let revealed = ChainNullifiers::new(1);

    sync_once(&revealed, &chain, FROM, 6000).await;
    assert_eq!(revealed.synced_to(), vec![Some(6000)]);
    assert_eq!(
        *indexer.ranges.lock().unwrap(),
        vec![(1, 5000), (5001, 6000)]
    );
}

/// The first height of the live range in the Sapling tests. The pinned file
/// holds `FROM..LIVE_FROM`.
const LIVE_FROM: u32 = 10_000;

#[tokio::test]
async fn a_reused_pre_nu6_3_sapling_bundle_is_refused_by_the_pinned_file() {
    // The bundle was mined below the live range, so only the pinned file holds
    // its nullifier.
    let a = spawn_sapling_indexer(mined_sapling(500, SAPLING_TO_IRONWOOD)).await;
    let b = spawn_sapling_indexer(mined_sapling(500, SAPLING_TO_IRONWOOD)).await;
    let chain = ChainClient::new(vec![a.addr, b.addr], None).unwrap();
    let pinned = encode_pinned(admission::inspect(SAPLING_TO_IRONWOOD).sapling_nullifiers).leak();
    let revealed = Arc::new(ChainNullifiers::new(2).with_pinned(pinned));
    let queue = Queue::watching(revealed.clone());

    assert_eq!(sync_once(&revealed, &chain, LIVE_FROM, TIP).await, 2);
    assert_eq!(
        admit(&queue, SAPLING_TO_IRONWOOD_RESIGNED),
        Admission::Refused(Refusal::Rejected)
    );
}

#[tokio::test]
async fn a_copy_of_a_mined_sapling_transaction_is_refused() {
    let a = spawn_sapling_indexer(mined_sapling(11_000, SAPLING_TO_IRONWOOD)).await;
    let b = spawn_sapling_indexer(mined_sapling(11_000, SAPLING_TO_IRONWOOD)).await;
    let chain = ChainClient::new(vec![a.addr, b.addr], None).unwrap();
    let revealed = Arc::new(ChainNullifiers::new(2));
    let queue = Queue::watching(revealed.clone());

    assert_eq!(sync_once(&revealed, &chain, LIVE_FROM, TIP).await, 2);
    assert_eq!(
        admit(&queue, SAPLING_TO_IRONWOOD),
        Admission::Refused(Refusal::Rejected)
    );
    assert!(matches!(
        admit(&queue, PROVEN_B),
        Admission::Admitted { .. }
    ));
}
