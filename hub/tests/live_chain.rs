//! Integration check against a real indexer. Ignored by default: it needs a
//! reachable `CompactTxStreamer`. The daily `zero-indexer-hub-indexers` workflow
//! runs it against mainnet indexers.
//!
//! Plaintext h2c against a local indexer:
//!   ZIH_TEST_INDEXER=127.0.0.1:9067 cargo test --test live_chain -- --ignored --nocapture
//!
//! Or over TLS, which is what a deployed enclave does (dial the address, verify
//! the NAME, resolve nothing):
//!   ZIH_TEST_INDEXER=66.42.124.202:443 ZIH_TEST_INDEXER_TLS=lwd.shieldedinfra.net \
//!     cargo test --test live_chain -- --ignored --nocapture

use std::net::SocketAddr;

use zero_indexer_hub::admission;
use zero_indexer_hub::chain::{AddressAnswer, AddressQuery, ChainClient, Publish, TxLookup};
use zero_indexer_hub::tip_guard;
use zero_indexer_hub::tls::IndexerTls;

/// A mined mainnet transaction, the one `smoke.sh` looks up.
const MINED_TXID: &str = "d8250be3873370cba3eb34b283444a67dfe367f4774b22f3ea1846c056efcb28";
const MINED_HEIGHT: u64 = 3_444_122;
const MINED_BYTES: usize = 15_150;

fn real_indexer() -> (SocketAddr, ChainClient) {
    let addr: SocketAddr = std::env::var("ZIH_TEST_INDEXER")
        .expect("set ZIH_TEST_INDEXER=ip:port")
        .parse()
        .expect("a literal IPv4:port, since an enclave resolves no DNS");
    let tls = std::env::var("ZIH_TEST_INDEXER_TLS")
        .ok()
        .map(|name| IndexerTls::new(&name).expect("a valid DNS name"));
    (addr, ChainClient::new(vec![addr], tls).expect("client"))
}

#[tokio::test]
#[ignore = "needs a reachable indexer; set ZIH_TEST_INDEXER"]
async fn reads_the_tip_from_a_real_indexer() {
    let (addr, client) = real_indexer();

    let heights = client.tip_heights().await.expect("tip query failed");
    let height = heights[0];
    println!("tip height from {addr}: {height}");

    // A real mainnet tip must sit inside the band the hub judges it by, or a
    // mainnet hub would drop every answer this indexer gives.
    let (low, high) = tip_guard::unix_now()
        .and_then(tip_guard::mainnet_band)
        .expect("a clock past the mainnet anchor");
    assert!(
        (low..=high).contains(&height),
        "height {height} outside the mainnet band {low}..={high}"
    );
}

#[tokio::test]
#[ignore = "needs a reachable mainnet indexer; set ZIH_TEST_INDEXER"]
async fn syncs_the_orchard_nullifiers_since_nu6_3_from_a_real_indexer() {
    use zero_indexer_hub::config::Network;
    use zero_indexer_hub::spent::{sync_from, sync_once, ChainNullifiers};

    let (_, client) = real_indexer();

    // A read that fails ends the round where it stopped, and the next round
    // resumes there, as the hub's own loop does.
    let revealed = ChainNullifiers::new(1);
    let started = std::time::Instant::now();
    let mut rounds = 1;
    while sync_once(&revealed, &client, sync_from(Network::Mainnet), u32::MAX).await == 0 {
        assert!(rounds < 5, "the read never reached the tip");
        rounds += 1;
    }
    println!(
        "synced {:?} from {} in {:?} over {rounds} round(s), holding {:?} Orchard nullifiers",
        revealed.synced_to(),
        sync_from(Network::Mainnet),
        started.elapsed(),
        revealed.held()
    );
    assert!(
        revealed.held()[0] > 0,
        "mainnet has spent Orchard notes since NU6.3"
    );

    // Optionally, a raw mined NU6.3 Orchard transaction with an expiry still
    // ahead: its real proofs verify, and the synced set refuses the copy.
    if let Ok(path) = std::env::var("ZIH_TEST_MINED_TX") {
        use std::sync::Arc;
        use zero_indexer_hub::queue::{Admission, Queue, Refusal};

        let mined = std::fs::read(path).expect("a raw transaction file");
        // Judged at height 0, so any expiry past the first flush is admissible.
        assert!(
            matches!(
                Queue::new().admit(&mined, 0, 20, 4),
                Admission::Admitted { .. }
            ),
            "a mined transaction's proofs and signatures verify"
        );
        let watching = Queue::watching(Arc::new(revealed));
        assert_eq!(
            watching.admit(&mined, 0, 20, 4),
            Admission::Refused(Refusal::Rejected),
            "the copy is refused once its nullifiers are on chain"
        );
        println!("mined transaction verified, and refused as a copy");
    }
}

/// The lookup and publish replies the batcher acts on, from a real indexer.
/// The hub reads them by gRPC status and by node text, and both differ between
/// indexers and between nodes. This test sends two transactions that no node
/// accepts: bytes that do not parse, and a copy of a mined transaction.
#[tokio::test]
#[ignore = "needs a reachable mainnet indexer; set ZIH_TEST_INDEXER"]
async fn reads_lookups_and_publish_verdicts_from_a_real_indexer() {
    let (addr, client) = real_indexer();

    // `TxFilter.hash` is the txid in wire order.
    let mut wire_hash = hex::decode(MINED_TXID).expect("hex");
    wire_hash.reverse();
    let mined = match client.get_transaction(&wire_hash).await.expect("lookup") {
        TxLookup::Found { data, height } => {
            assert_eq!(height, MINED_HEIGHT);
            data
        }
        TxLookup::NotFound => panic!("{addr} does not hold a mined mainnet transaction"),
    };
    assert_eq!(mined.len(), MINED_BYTES);
    // The txid of the bytes, as the hub's own parser computes it.
    assert_eq!(admission::inspect(&mined).txid.as_deref(), Some(MINED_TXID));

    // Any status but NOT_FOUND here is an error to the hub, and the shim then
    // fails every wallet lookup of a transaction that is not mined yet.
    assert_eq!(
        client.get_transaction(&[0x5a; 32]).await.expect("lookup"),
        TxLookup::NotFound
    );

    // Retryable for either of these holds a queue entry for more flushes and
    // sends the same bytes again at each one.
    let unparseable = client.broadcast(&[1, 2, 3, 4, 5, 6, 7, 8]).await;
    println!("unparseable bytes: {unparseable:?}");
    assert!(matches!(unparseable, Publish::Rejected { .. }));

    let copy = client.broadcast(&mined).await;
    println!("copy of a mined transaction: {copy:?}");
    assert!(matches!(
        copy,
        Publish::AlreadyMined | Publish::Rejected { .. }
    ));
}

/// Times transparent-address queries at a fixed arrival rate for 60 s: the
/// measurement that sizes `server::MAX_CONCURRENT_HTTP_QUERIES`.
///
/// It loads the indexer, so it runs only with `ZIH_TEST_ADDRESSES`, a file of
/// one `<method> <address>` per line, taken in turn. `ZIH_TEST_QUERY_RATE` is
/// the queries per second. A history query covers the whole chain. The output
/// has no address and no indexer message, which can echo one.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "loads an indexer; set ZIH_TEST_INDEXER, ZIH_TEST_ADDRESSES and ZIH_TEST_QUERY_RATE"]
async fn times_address_queries_from_a_real_indexer() {
    use prost::Message;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use zero_indexer_proto::service::{
        AddressList, BlockId, BlockRange, GetAddressUtxosArg, TransparentAddressBlockFilter,
    };

    let Ok(path) = std::env::var("ZIH_TEST_ADDRESSES") else {
        println!("skipped: ZIH_TEST_ADDRESSES is not set");
        return;
    };
    let rate: u32 = std::env::var("ZIH_TEST_QUERY_RATE")
        .expect("set ZIH_TEST_QUERY_RATE=<queries per second>")
        .parse()
        .expect("a whole number of queries per second");
    let (_, client) = real_indexer();
    let client = Arc::new(client);
    let tip = client.tip_heights().await.expect("tip query failed")[0];

    let block = |height: u32| {
        Some(BlockId {
            height: height.into(),
            hash: Vec::new(),
        })
    };
    let queries: Vec<AddressQuery> = std::fs::read_to_string(path)
        .expect("a readable address file")
        .lines()
        .map(|line| {
            let (method, address) = line.split_once(' ').expect("<method> <address>");
            let address = address.trim().to_owned();
            // The shim sends this method to the hub as the unary one.
            let method = match method {
                "GetTaddressBalanceStream" => "GetTaddressBalance",
                other => other,
            };
            let request = match method {
                "GetTaddressBalance" => AddressList {
                    addresses: vec![address],
                }
                .encode_to_vec(),
                "GetAddressUtxos" | "GetAddressUtxosStream" => GetAddressUtxosArg {
                    addresses: vec![address],
                    start_height: 0,
                    max_entries: 0,
                }
                .encode_to_vec(),
                _ => TransparentAddressBlockFilter {
                    address,
                    range: Some(BlockRange {
                        start: block(1),
                        end: block(tip),
                        pool_types: Vec::new(),
                    }),
                }
                .encode_to_vec(),
            };
            AddressQuery::decode(method, &request)
                .expect("a method that the hub answers")
                .expect("a request that decodes")
        })
        .collect();

    let open = Arc::new(AtomicUsize::new(0));
    let mut peak = 0;
    let mut calls = tokio::task::JoinSet::new();
    let mut arrivals = tokio::time::interval(Duration::from_secs(1) / rate);
    for query in queries.iter().cycle().take(rate as usize * 60) {
        arrivals.tick().await;
        let (client, query, open) = (client.clone(), query.clone(), open.clone());
        peak = peak.max(open.fetch_add(1, Ordering::SeqCst) + 1);
        calls.spawn(async move {
            let started = Instant::now();
            let answer = client.address_query(&query, || Some(tip)).await;
            let took = started.elapsed();
            open.fetch_sub(1, Ordering::SeqCst);
            match answer {
                Ok(AddressAnswer::Messages(body)) => ("ok".to_owned(), took, body.len()),
                Ok(AddressAnswer::Status(code)) => (format!("answered {code}"), took, 0),
                Err(err) => {
                    // The status code alone: the message can echo the address.
                    let err = err.to_string();
                    let code = err
                        .strip_prefix("grpc-status ")
                        .map_or("none", |rest| rest.split(':').next().unwrap_or_default());
                    (format!("failed, status {code}"), took, 0)
                }
            }
        });
    }
    let results = calls.join_all().await;
    assert!(!results.is_empty(), "no query was sent");

    let sent = results.len();
    let mut outcomes = std::collections::BTreeMap::<String, Vec<Duration>>::new();
    let mut sizes = Vec::new();
    for (outcome, took, bytes) in results {
        if outcome == "ok" {
            sizes.push(bytes);
        }
        outcomes.entry(outcome).or_default().push(took);
    }
    sizes.sort();
    println!("{sent} queries at {rate}/s; peak in flight {peak}");
    // Per outcome: the limits are set from the mean of the `ok` row alone.
    for (outcome, times) in &mut outcomes {
        times.sort();
        let time = |percent: usize| times[(times.len() - 1) * percent / 100];
        println!(
            "{outcome}: {} queries, time: mean {:?}, p50 {:?}, p95 {:?}, p99 {:?}, max {:?}",
            times.len(),
            times.iter().sum::<Duration>() / times.len() as u32,
            time(50),
            time(95),
            time(99),
            time(100),
        );
    }
    if !sizes.is_empty() {
        println!(
            "reply bytes: mean {}, p99 {}",
            sizes.iter().sum::<usize>() / sizes.len(),
            sizes[(sizes.len() - 1) * 99 / 100]
        );
    }
}

/// Publishes one batch as a flush does, through `broadcast_batch`, and prints
/// the verdicts and the time of the whole batch. Run it beside a query load to
/// measure flush safety.
///
/// It publishes each transaction, so it runs only with `ZIH_TEST_BATCH`, a file
/// of one raw transaction in hex per line. On mainnet, use copies of mined
/// transactions. From v0.38.0 Zinder gives a receive slot only to a request
/// over 16 KiB, so the output has the count of those. The verdicts print
/// without the node's text.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "publishes transactions; set ZIH_TEST_INDEXER and ZIH_TEST_BATCH"]
async fn publishes_a_batch_to_a_real_indexer() {
    let Ok(path) = std::env::var("ZIH_TEST_BATCH") else {
        println!("skipped: ZIH_TEST_BATCH is not set");
        return;
    };
    let txs: Vec<Vec<u8>> = std::fs::read_to_string(path)
        .expect("a readable batch file")
        .lines()
        .map(|line| hex::decode(line.trim()).expect("one hex transaction per line"))
        .collect();
    assert!(!txs.is_empty(), "the batch file is empty");
    let (_, client) = real_indexer();

    let started = std::time::Instant::now();
    let outcomes = client.broadcast_batch(&txs).await;
    let took = started.elapsed();

    let large = txs.iter().filter(|tx| tx.len() > 16 * 1024).count();
    println!(
        "{} transactions in {took:?}, {large} over 16 KiB",
        txs.len()
    );
    let mut verdicts = std::collections::BTreeMap::<String, usize>::new();
    for outcome in outcomes {
        let verdict = match outcome {
            Publish::Accepted { .. } => "accepted".to_owned(),
            Publish::AlreadyKnown => "already known".to_owned(),
            Publish::AlreadyMined => "already mined".to_owned(),
            Publish::Rejected { .. } => "rejected".to_owned(),
            Publish::Anchor => "unknown anchor".to_owned(),
            Publish::Retryable { reason } => format!("to retry, {reason}"),
        };
        *verdicts.entry(verdict).or_default() += 1;
    }
    for (verdict, count) in &verdicts {
        println!("{verdict}: {count}");
    }
    assert!(
        !verdicts
            .keys()
            .any(|verdict| verdict.starts_with("to retry")),
        "a flush puts these members back for a later batch"
    );
}
