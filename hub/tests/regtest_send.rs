//! `SendTransaction` through the hub's indexer on regtest, timed: Zinder
//! v0.33.2 with the `light-wallet` preset, in front of one Zebra 7.1.0 node.
//!
//! Ignored by default. `tests/regtest/run.sh` starts both in Docker, mines the
//! coinbase this test spends, runs the test, and removes both:
//!
//!   hub/tests/regtest/run.sh
//!
//! A frozen chain with no mempool cannot test a broadcast, so this runs on
//! regtest. Every transaction is a V6 transparent spend of a mature coinbase
//! output, signed, the shape of the hub's transparent lane. The baseline sends
//! the same kind of spend straight to the node's `sendrawtransaction`. Then
//! the test measures, through the indexer:
//!
//! 1. The reply to an accepted, a duplicate and a rejected transaction: its
//!    time, its code, and an uncompressed frame.
//! 2. The time from the call until the node lists the transaction in
//!    `getrawmempool`. The indexer's part of a broadcast ends there.
//! 3. One full hub batch, published with `ChainClient::broadcast_batch`.
//!    Zinder may turn members away at its receive limit. The test checks
//!    that the limit is the only cause, and that the hub's resend lands them.
//! 4. The node stopped, then a node behind Zinder's served tip as a syncing
//!    node is: a fast retryable `UNAVAILABLE` each time, and never an
//!    acceptance of a spend the node does not hold.
//! 5. The node at the tip started again: no acceptance until the node holds
//!    the spend, and no hub verdict that burns it.
//!
//! Zebra keeps its mempool on at every height on regtest, so the node behind
//! the tip accepts a spend that reaches it. Zinder refuses to send through a
//! node whose best chain lacks the served tip, and that check is what part 4
//! tests. A mainnet node that is syncing has its mempool off, which regtest
//! cannot show.
//!
//! Block inclusion is out of scope, because a miner decides it.

use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http2;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use percent_encoding::percent_decode_str;
use prost::Message;
use serde_json::{json, Value};
use tokio::net::TcpStream;
use zcash_primitives::transaction::{Authorized as TxAuthorized, TransactionData};
use zcash_protocol::consensus::{BlockHeight, BranchId};
use zcash_protocol::value::Zatoshis;
use zcash_transparent::address::{Script as ZcashScript, TransparentAddress};
use zcash_transparent::builder::{TransparentBuilder, TransparentSigningSet};
use zcash_transparent::bundle::{Authorized, Bundle, OutPoint, TxIn, TxOut};
use zebra_chain::amount::Amount;
use zebra_chain::parameters::NetworkKind;
use zebra_chain::serialization::ZcashDeserialize;
use zebra_chain::transaction::{HashType, Transaction};
use zebra_chain::transparent;
use zero_indexer_hub::admission;
use zero_indexer_hub::chain::{ChainClient, Publish};
use zero_indexer_hub::queue::TRANSPARENT_LANE_ENTRIES;
use zero_indexer_proto::service::{RawTransaction, SendResponse};

const SEND_TRANSACTION: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/SendTransaction";

/// The key every regtest coinbase pays, and the key that signs every spend.
const MINER_KEY: [u8; 32] = [0x5a; 32];

/// The P2PKH address of [`MINER_KEY`]. `regtest/zebra.toml` mines to it.
const MINER_ADDRESS: &str = "tmVsAoEiZdSKZhAP99pExURWo4qBGnggCkn";

/// ZIP 317's conventional fee for one transparent input and one output.
const FEE: u64 = 10_000;

/// A coinbase output is spendable this many blocks after its own.
const COINBASE_MATURITY: u64 = 100;

/// Accepted transactions, sent one at a time.
const SINGLES: usize = 20;

/// Rejected sends of each kind.
const REJECTS: usize = 10;

/// Sends while the node is stopped.
const OUTAGE_SENDS: usize = 5;

/// One full hub batch: the transparent lane at its entry cap. A flush drains
/// the whole queue, so this is the most transparent spends one flush holds.
const BATCH: usize = TRANSPARENT_LANE_ENTRIES;

/// Zinder's budget for one unary call (zinder#908). A reply that a node outage
/// caused must come inside it.
const ZINDER_UNARY_BUDGET: Duration = Duration::from_secs(9);

/// The hub's per-call budget (`chain::RPC_TIMEOUT`). Every reply must come
/// inside it, or the hub times the call out first.
const HUB_CALL_BUDGET: Duration = Duration::from_secs(10);

/// How often the test reads `getrawmempool`. A mempool time is an upper bound
/// that is at most one interval plus one read late.
const MEMPOOL_POLL: Duration = Duration::from_millis(2);

/// The longest wait for a node to list a transaction it accepted.
const MEMPOOL_DEADLINE: Duration = Duration::from_secs(60);

/// How the indexer answered one `SendTransaction`, read the way the hub reads
/// it (`chain::round_trip` and `chain::unframe`).
#[derive(Debug, Clone)]
enum Answer {
    /// grpc-status OK and one uncompressed `SendResponse`.
    Reply(SendResponse),
    /// grpc-status OK and a compressed frame, which the hub cannot read.
    Compressed { encoding: Option<String> },
    /// A non-OK grpc-status.
    Status { code: String, message: String },
    /// No gRPC answer: refused, reset, unreadable, or out of time.
    Transport(String),
}

impl Answer {
    /// The node took the transaction.
    fn is_acceptance(&self) -> bool {
        matches!(self, Answer::Reply(response) if response.error_code == 0)
    }

    /// A short label for the results table.
    fn label(&self) -> String {
        match self {
            Answer::Reply(response) => format!("SendResponse code {}", response.error_code),
            Answer::Compressed { encoding } => format!("compressed ({encoding:?})"),
            Answer::Status { code, message } => format!("grpc-status {code}: {}", short(message)),
            Answer::Transport(reason) => format!("transport failure: {}", short(reason)),
        }
    }
}

/// The first 100 characters of `text`, for one table cell.
fn short(text: &str) -> String {
    let mut cell: String = text.chars().take(100).collect();
    if cell.len() < text.len() {
        cell.push_str("...");
    }
    cell.replace('|', "/")
}

/// One `SendTransaction` and how long it took, from the dial to the trailers.
#[derive(Debug, Clone)]
struct Sent {
    elapsed: Duration,
    answer: Answer,
}

/// One `SendTransaction` exactly as the hub makes it
/// (`chain::ChainClient::call_inner`): a fresh h2c connection, the same two
/// headers, and no compression offered.
async fn send(indexer: SocketAddr, tx: &[u8]) -> Sent {
    let started = Instant::now();
    let answer = match tokio::time::timeout(Duration::from_secs(30), exchange(indexer, tx)).await {
        Ok(answer) => answer,
        Err(_) => Answer::Transport("no answer in 30 s".into()),
    };
    Sent {
        elapsed: started.elapsed(),
        answer,
    }
}

async fn exchange(indexer: SocketAddr, tx: &[u8]) -> Answer {
    let transport = |err: &dyn std::fmt::Display| Answer::Transport(err.to_string());

    let stream = match TcpStream::connect(indexer).await {
        Ok(stream) => stream,
        Err(err) => return transport(&err),
    };
    if let Err(err) = stream.set_nodelay(true) {
        return transport(&err);
    }
    let (mut sender, conn) = match http2::Builder::new(TokioExecutor::new())
        .handshake(TokioIo::new(stream))
        .await
    {
        Ok(handshake) => handshake,
        Err(err) => return transport(&err),
    };
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let message = RawTransaction {
        data: tx.to_vec().into(),
        height: 0,
    }
    .encode_to_vec();
    let mut framed = BytesMut::with_capacity(5 + message.len());
    framed.extend_from_slice(&[0]);
    framed.extend_from_slice(&u32::try_from(message.len()).expect("small").to_be_bytes());
    framed.extend_from_slice(&message);
    let request = hyper::Request::builder()
        .method("POST")
        .uri(format!("http://{indexer}{SEND_TRANSACTION}"))
        .header(hyper::header::CONTENT_TYPE, "application/grpc")
        .header("te", "trailers")
        .body(Full::new(framed.freeze()))
        .expect("a valid request");

    let response = match sender.send_request(request).await {
        Ok(response) => response,
        Err(err) => return transport(&err),
    };
    let (parts, body) = response.into_parts();
    let collected = match body.collect().await {
        Ok(collected) => collected,
        Err(err) => return transport(&err),
    };
    let trailers = collected.trailers().cloned();
    let body = collected.to_bytes();

    // A trailers-only reply carries its status in the headers.
    let field = |name: &str| {
        trailers
            .as_ref()
            .and_then(|map| map.get(name))
            .or_else(|| parts.headers.get(name))
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    match field("grpc-status").as_deref() {
        None | Some("0") => {}
        Some(code) => {
            let message = field("grpc-message")
                .map(|value| percent_decode_str(&value).decode_utf8_lossy().into_owned())
                .unwrap_or_default();
            return Answer::Status {
                code: code.to_owned(),
                message,
            };
        }
    }

    if body.len() < 5 {
        return Answer::Transport("an OK reply with no frame".into());
    }
    if body[0] != 0 {
        return Answer::Compressed {
            encoding: field("grpc-encoding"),
        };
    }
    let declared = u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
    match body.get(5..5 + declared).map(SendResponse::decode) {
        Some(Ok(response)) => Answer::Reply(response),
        _ => Answer::Transport("an unreadable SendResponse frame".into()),
    }
}

/// The regtest stack that `regtest/run.sh` starts.
struct Regtest {
    indexer: SocketAddr,
    /// Zinder's Prometheus metrics, on its ops listener.
    indexer_metrics: String,
    zebra_rpc: String,
    /// The node Zinder reads, at the tip.
    zebra: String,
    /// A copy of that node's state from some blocks below the tip, under the
    /// same Docker network name and host port. Stopped until the test starts
    /// it.
    zebra_behind: String,
    rpc: Client<HttpConnector, Full<Bytes>>,
}

impl Regtest {
    fn from_env() -> Self {
        let var = |name: &str| {
            std::env::var(name).unwrap_or_else(|_| panic!("set {name}; regtest/run.sh does"))
        };
        Self {
            indexer: var("ZIH_REGTEST_INDEXER").parse().expect("ip:port"),
            indexer_metrics: format!("http://{}/metrics", var("ZIH_REGTEST_INDEXER_OPS")),
            zebra_rpc: format!("http://{}", var("ZIH_REGTEST_ZEBRA_RPC")),
            zebra: var("ZIH_REGTEST_ZEBRA"),
            zebra_behind: var("ZIH_REGTEST_ZEBRA_BEHIND"),
            rpc: Client::builder(TokioExecutor::new()).build_http(),
        }
    }

    /// One JSON-RPC call to the running node, bypassing the indexer.
    async fn rpc(&self, method: &str, params: Value) -> Result<Value, String> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let request = hyper::Request::post(&self.zebra_rpc)
            .header(hyper::header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body.to_string())))
            .map_err(|err| err.to_string())?;
        let response = self
            .rpc
            .request(request)
            .await
            .map_err(|err| err.to_string())?;
        let bytes = response
            .into_body()
            .collect()
            .await
            .map_err(|err| err.to_string())?
            .to_bytes();
        let reply: Value = serde_json::from_slice(&bytes).map_err(|err| err.to_string())?;
        match reply.get("error") {
            Some(error) if !error.is_null() => Err(error.to_string()),
            _ => Ok(reply["result"].clone()),
        }
    }

    /// The unary requests Zinder has turned away at its receive limit so far:
    /// refused at a full pool, or evicted from one by a newer client. Zinder
    /// answers both `UNAVAILABLE`, and exports a counter only once it counts.
    async fn receive_limit_count(&self) -> u64 {
        let response = self
            .rpc
            .get(self.indexer_metrics.parse().expect("metrics url"))
            .await
            .expect("zinder's metrics");
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("zinder's metrics")
            .to_bytes();
        String::from_utf8_lossy(&bytes)
            .lines()
            .filter(|line| {
                (line.starts_with("zinder_grpc_request_receive_refusals_total{")
                    || line.starts_with("zinder_grpc_request_receive_evictions_total{"))
                    && line.contains("pool=\"request\"")
            })
            .map(|line| {
                let value = line.rsplit(' ').next().expect("a value");
                value.parse::<f64>().expect("a count") as u64
            })
            .sum()
    }

    async fn height(&self) -> Result<u64, String> {
        self.rpc("getblockcount", json!([]))
            .await?
            .as_u64()
            .ok_or_else(|| "getblockcount is not a height".into())
    }

    /// The node's height, once its RPC answers.
    async fn wait_for_node(&self) -> u64 {
        let since = Instant::now();
        loop {
            if let Ok(height) = self.height().await {
                return height;
            }
            assert!(
                since.elapsed() < Duration::from_secs(120),
                "the node's RPC never came up"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn mempool(&self) -> Result<HashSet<String>, String> {
        Ok(self
            .rpc("getrawmempool", json!([]))
            .await?
            .as_array()
            .ok_or("getrawmempool is not an array")?
            .iter()
            .filter_map(|txid| txid.as_str().map(str::to_owned))
            .collect())
    }

    /// The time from `since` until the node lists every one of `txids`.
    async fn in_mempool_after(&self, txids: &[String], since: Instant) -> Duration {
        loop {
            let pool = self.mempool().await.expect("getrawmempool");
            if txids.iter().all(|txid| pool.contains(txid)) {
                return since.elapsed();
            }
            let missing = txids.iter().filter(|txid| !pool.contains(*txid)).count();
            assert!(
                since.elapsed() < MEMPOOL_DEADLINE,
                "{missing} of {} accepted transactions never reached the mempool",
                txids.len()
            );
            tokio::time::sleep(MEMPOOL_POLL).await;
        }
    }

    /// A reply to a spend the node could not take: never an acceptance of a
    /// spend the node does not hold, and a fast `UNAVAILABLE`.
    async fn assert_held_back(&self, sent: &Sent, txid: &str, case: &str) {
        if sent.answer.is_acceptance() {
            let held = self.mempool().await.is_ok_and(|pool| pool.contains(txid));
            assert!(
                held,
                "{case}: the indexer acknowledged a spend the node does not hold: {:?}",
                sent.answer
            );
        }
        assert!(
            matches!(&sent.answer, Answer::Status { code, .. } if code == "14"),
            "{case}: not UNAVAILABLE: {:?}",
            sent.answer
        );
        assert!(
            sent.elapsed < ZINDER_UNARY_BUDGET,
            "{case}: UNAVAILABLE took {:?}",
            sent.elapsed
        );
    }

    /// Every coinbase output paid to [`MINER_ADDRESS`] that a transaction in
    /// the next block may spend, oldest first.
    async fn mature_coins(&self) -> Vec<Coin> {
        let tip = self.height().await.expect("getblockcount");
        let utxos = self
            .rpc("getaddressutxos", json!([{ "addresses": [MINER_ADDRESS] }]))
            .await
            .expect("getaddressutxos");
        let mut coins: Vec<(u64, Coin)> = utxos
            .as_array()
            .expect("an array of outputs")
            .iter()
            .filter_map(|utxo| {
                let height = utxo["height"].as_u64()?;
                if height + COINBASE_MATURITY > tip {
                    return None;
                }
                let mut txid: [u8; 32] =
                    hex::decode(utxo["txid"].as_str()?).ok()?.try_into().ok()?;
                // Displayed txids are byte-reversed.
                txid.reverse();
                Some((
                    height,
                    Coin {
                        txid,
                        index: u32::try_from(utxo["outputIndex"].as_u64()?).ok()?,
                        value: utxo["satoshis"].as_u64()?,
                        script: hex::decode(utxo["script"].as_str()?).ok()?,
                    },
                ))
            })
            .collect();
        coins.sort_by_key(|(height, _)| *height);
        coins.into_iter().map(|(_, coin)| coin).collect()
    }

    fn docker(verb: &str, container: &str) {
        let status = Command::new("docker")
            .args([verb, container])
            .stdout(std::process::Stdio::null())
            .status()
            .expect("docker runs");
        assert!(status.success(), "docker {verb} {container} failed");
    }
}

/// One spendable coinbase output.
struct Coin {
    /// In wire order.
    txid: [u8; 32],
    index: u32,
    value: u64,
    script: Vec<u8>,
}

/// The miner's key, address and signing set.
struct Key {
    signing: TransparentSigningSet,
    pubkey: secp256k1::PublicKey,
    address: TransparentAddress,
}

impl Key {
    fn miner() -> Self {
        let mut signing = TransparentSigningSet::new();
        let pubkey = signing.add_key(
            secp256k1::SecretKey::from_secret_bytes(MINER_KEY).expect("a valid secret key"),
        );
        Self {
            signing,
            pubkey,
            address: TransparentAddress::from_pubkey(&pubkey),
        }
    }

    /// The address as `regtest/zebra.toml` writes it.
    fn encoded(&self) -> String {
        match self.address {
            TransparentAddress::PublicKeyHash(hash) => {
                transparent::Address::from_pub_key_hash(NetworkKind::Regtest, hash).to_string()
            }
            TransparentAddress::ScriptHash(_) => unreachable!("a key derives a P2PKH address"),
        }
    }

    /// A V6 transaction that spends `coin` to this key, less [`FEE`], and its
    /// txid. Signed over `sign_over` in place of the real sighash, when given.
    fn spend(&self, coin: &Coin, sign_over: Option<[u8; 32]>) -> (Vec<u8>, String) {
        let script_pubkey: ZcashScript = self.address.script().into();
        assert_eq!(
            transparent::Script::from(script_pubkey.clone()).as_raw_bytes(),
            coin.script.as_slice(),
            "the coin pays this key"
        );
        let mut builder = TransparentBuilder::empty();
        builder
            .add_p2pkh_input(
                self.pubkey,
                OutPoint::new(coin.txid, coin.index),
                TxOut::new(
                    Zatoshis::from_u64(coin.value).expect("a coinbase value"),
                    script_pubkey,
                ),
            )
            .expect("a P2PKH input");
        builder
            .add_output(
                &self.address,
                Zatoshis::from_u64(coin.value - FEE).expect("the coin covers the fee"),
            )
            .expect("a P2PKH output");
        let unsigned = builder.build().expect("one input and one output");

        // ZIP 244 leaves scriptSigs out of the sighash, so the bytes with empty
        // scriptSigs give the sighash that the signed bytes keep.
        let placeholder = Bundle {
            vin: unsigned
                .vin
                .iter()
                .map(|txin| {
                    TxIn::from_parts(
                        txin.prevout().clone(),
                        transparent::Script::new(&[]).into(),
                        txin.sequence(),
                    )
                })
                .collect(),
            vout: unsigned.vout.clone(),
            authorization: Authorized,
        };
        let sighash = sighash_of(&v6(placeholder), coin);
        let signed = unsigned
            .apply_signatures(|_| sign_over.unwrap_or(sighash), &self.signing)
            .expect("the coin's key signs");
        let bytes = v6(signed);
        assert_eq!(sighash_of(&bytes, coin), sighash);
        let txid = admission::inspect(&bytes)
            .txid
            .expect("the hub parses the spend");
        (bytes, txid)
    }
}

/// The serialized V6 transaction around a transparent bundle, with no expiry.
fn v6(transparent: Bundle<Authorized>) -> Vec<u8> {
    let mut bytes = Vec::new();
    TransactionData::<TxAuthorized>::from_parts_v6(
        BranchId::Nu6_3,
        0,
        BlockHeight::from_u32(0),
        Some(transparent),
        None,
        None,
        None,
    )
    .freeze()
    .expect("a V6 transaction freezes")
    .write(&mut bytes)
    .expect("writing to a Vec cannot fail");
    bytes
}

/// The sighash of input 0 of `bytes`, which spends `coin`, as zebra computes it.
fn sighash_of(bytes: &[u8], coin: &Coin) -> [u8; 32] {
    let tx = Transaction::zcash_deserialize(bytes).expect("zebra parses the spend");
    let nu = tx.network_upgrade().expect("V6 carries its branch id");
    let prevout = transparent::Output::new(
        Amount::try_from(coin.value).expect("a coinbase value"),
        transparent::Script::new(&coin.script),
    );
    tx.sighash(
        nu,
        HashType::ALL,
        Arc::new(vec![prevout]),
        Some((0, coin.script.clone())),
    )
    .expect("the input has its prevout")
    .0
}

/// Minimum, median, 90th percentile and maximum, in milliseconds.
fn spread(samples: &[Duration]) -> String {
    let mut ms: Vec<f64> = samples.iter().map(|d| d.as_secs_f64() * 1e3).collect();
    ms.sort_by(f64::total_cmp);
    let at = |q: f64| ms[((ms.len() - 1) as f64 * q).round() as usize];
    format!(
        "{:.1} / {:.1} / {:.1} / {:.1}",
        at(0.0),
        at(0.5),
        at(0.9),
        at(1.0)
    )
}

/// The rows of the results table.
#[derive(Default)]
struct Results {
    rows: Vec<[String; 4]>,
}

impl Results {
    fn row(&mut self, case: &str, answers: &BTreeMap<String, usize>, times: &[Duration]) {
        let answer = answers
            .iter()
            .map(|(label, n)| format!("{label} ({n})"))
            .collect::<Vec<_>>()
            .join("; ");
        self.rows.push([
            case.to_owned(),
            times.len().to_string(),
            answer,
            spread(times),
        ]);
    }

    fn print(&self) {
        println!("\n| case | n | answer (count) | ms min / median / p90 / max |");
        println!("|---|---|---|---|");
        for [case, n, answer, times] in &self.rows {
            println!("| {case} | {n} | {answer} | {times} |");
        }
    }
}

/// One answer label, counted once per sample.
fn tally(label: &str, n: usize) -> BTreeMap<String, usize> {
    BTreeMap::from([(label.to_owned(), n)])
}

#[test]
fn the_miner_address_is_the_miner_keys() {
    assert_eq!(Key::miner().encoded(), MINER_ADDRESS);
}

#[tokio::test]
#[ignore = "needs the regtest stack; run tests/regtest/run.sh"]
async fn send_transaction_through_a_regtest_indexer() {
    let regtest = Regtest::from_env();
    let key = Key::miner();
    let client = ChainClient::new(vec![regtest.indexer], None).expect("client");
    let mut results = Results::default();

    let coins = regtest.mature_coins().await;
    let needed = 2 * SINGLES + 1 + BATCH + 1;
    assert!(
        coins.len() >= needed,
        "{} mature coins, {needed} needed; mine more in run.sh",
        coins.len()
    );
    let mut coins = coins.into_iter();
    let mut next_coin = move || coins.next().expect("counted above");

    // The baseline: valid spends sent straight to the node's
    // `sendrawtransaction`, over a kept-alive HTTP/1.1 connection.
    let (mut replies, mut pooled) = (Vec::new(), Vec::new());
    for _ in 0..SINGLES {
        let (bytes, txid) = key.spend(&next_coin(), None);
        let since = Instant::now();
        let answer = regtest
            .rpc("sendrawtransaction", json!([hex::encode(&bytes)]))
            .await;
        replies.push(since.elapsed());
        assert_eq!(answer, Ok(json!(txid)), "the node accepts a valid spend");
        pooled.push(regtest.in_mempool_after(&[txid], since).await);
    }
    results.row(
        "node direct: sendrawtransaction reply",
        &tally("txid", SINGLES),
        &replies,
    );
    results.row(
        "node direct: call to listed in getrawmempool",
        &tally("listed", SINGLES),
        &pooled,
    );

    // 1 and 2: valid spends through the indexer, one at a time. The reply,
    // then the mempool.
    let mut singles = Vec::new();
    let (mut replies, mut pooled) = (Vec::new(), Vec::new());
    for _ in 0..SINGLES {
        let (bytes, txid) = key.spend(&next_coin(), None);
        let since = Instant::now();
        let sent = send(regtest.indexer, &bytes).await;
        match &sent.answer {
            Answer::Reply(response) => {
                assert_eq!(response.error_code, 0, "a valid spend: {response:?}");
                assert_eq!(response.error_message, txid, "the reply names the txid");
            }
            other => panic!("a valid spend was not accepted: {other:?}"),
        }
        replies.push(sent.elapsed);
        pooled.push(
            regtest
                .in_mempool_after(std::slice::from_ref(&txid), since)
                .await,
        );
        singles.push(bytes);
    }
    results.row(
        "accepted: reply",
        &tally("SendResponse code 0, message is the txid", SINGLES),
        &replies,
    );
    results.row(
        "accepted: call to listed in getrawmempool",
        &tally("listed", SINGLES),
        &pooled,
    );

    // 1: duplicates. Zinder v0.32.0+ relays the node's -27 (zinder#924), and
    // the hub reads it as already known, which is a success.
    let mut replies = Vec::new();
    let mut answers = BTreeMap::new();
    for bytes in &singles {
        let sent = send(regtest.indexer, bytes).await;
        match &sent.answer {
            Answer::Reply(response) => {
                assert_eq!(response.error_code, -27, "a duplicate: {response:?}");
                assert!(!response.error_message.is_empty(), "the node's message");
                let label = format!("code -27: {}", short(&response.error_message));
                *answers.entry(label).or_insert(0) += 1;
            }
            other => panic!("a duplicate was not answered -27: {other:?}"),
        }
        replies.push(sent.elapsed);
    }
    results.row("duplicate: reply", &answers, &replies);
    assert_eq!(
        client.broadcast(&singles[0]).await,
        Publish::AlreadyKnown,
        "the hub reads a duplicate as already known"
    );

    // 1: rejected. A spend signed over the wrong sighash parses and fails
    // script verification. Bytes that do not parse fail before that.
    let coin = next_coin();
    let mut replies = Vec::new();
    let mut answers = BTreeMap::new();
    let mut bad_txids = Vec::new();
    for n in 0..REJECTS {
        let (bytes, txid) = key.spend(&coin, Some([u8::try_from(n).expect("small"); 32]));
        let sent = send(regtest.indexer, &bytes).await;
        assert!(!sent.answer.is_acceptance(), "a bad signature was accepted");
        if let Answer::Reply(response) = &sent.answer {
            if n == 0 {
                println!("the node's answer to a bad signature: {response:?}");
            }
            let label = format!(
                "code {}: {}",
                response.error_code,
                short(&response.error_message)
            );
            *answers.entry(label).or_insert(0) += 1;
        } else {
            *answers.entry(sent.answer.label()).or_insert(0) += 1;
        }
        replies.push(sent.elapsed);
        bad_txids.push(txid);
    }
    results.row("rejected: bad signature", &answers, &replies);
    let (bytes, _) = key.spend(&coin, Some([0xff; 32]));
    let verdict = client.broadcast(&bytes).await;
    println!("the hub's verdict on a bad signature: {verdict:?}");
    assert!(
        !matches!(
            verdict,
            Publish::Accepted { .. } | Publish::AlreadyKnown | Publish::AlreadyMined
        ),
        "the hub counted a bad signature as published: {verdict:?}"
    );

    let mut replies = Vec::new();
    let mut answers = BTreeMap::new();
    for n in 0..REJECTS {
        let junk = [u8::try_from(n).expect("small"); 8];
        let sent = send(regtest.indexer, &junk).await;
        assert!(
            !sent.answer.is_acceptance(),
            "unparseable bytes were accepted"
        );
        if let Answer::Reply(response) = &sent.answer {
            let label = format!(
                "code {}: {}",
                response.error_code,
                short(&response.error_message)
            );
            *answers.entry(label).or_insert(0) += 1;
        } else {
            *answers.entry(sent.answer.label()).or_insert(0) += 1;
        }
        replies.push(sent.elapsed);
    }
    results.row("rejected: unparseable", &answers, &replies);
    assert!(matches!(
        client.broadcast(&[1, 2, 3, 4, 5, 6, 7, 8]).await,
        Publish::Rejected { .. }
    ));

    let pool = regtest.mempool().await.expect("getrawmempool");
    assert!(
        bad_txids.iter().all(|txid| !pool.contains(txid)),
        "a rejected spend is in the mempool"
    );

    // 3: one full hub batch, through the hub's own publish. The hub sends 64
    // at once, each on a connection of its own. Zinder v0.33.2 receives 32
    // unary requests at once. A new client at a full pool evicts the oldest
    // request of a client that holds more slots, and that request fails
    // `UNAVAILABLE` before Zinder reads it. So a member may come back
    // Retryable, and the hub puts it back for the next flush. Every member
    // must be accepted or turned away at that limit, and nothing else.
    let batch: Vec<(Vec<u8>, String)> = (0..BATCH).map(|_| key.spend(&next_coin(), None)).collect();
    let turned_away_before = regtest.receive_limit_count().await;
    let since = Instant::now();
    let txs: Vec<Vec<u8>> = batch.iter().map(|(bytes, _)| bytes.clone()).collect();
    let verdicts = client.broadcast_batch(&txs).await;
    let replied = since.elapsed();
    let turned_away = regtest.receive_limit_count().await - turned_away_before;
    let (mut accepted, mut retryable) = (Vec::new(), Vec::new());
    for (verdict, (bytes, txid)) in verdicts.iter().zip(&batch) {
        match verdict {
            Publish::Accepted { txid: named } if named == txid => accepted.push(txid.clone()),
            Publish::Retryable { reason } if reason == "grpc-status 14" => {
                retryable.push((bytes, txid));
            }
            other => panic!("a batch member got {other:?}"),
        }
    }
    assert_eq!(
        retryable.len() as u64,
        turned_away,
        "every Retryable member was turned away at Zinder's receive limit"
    );
    let pooled = regtest.in_mempool_after(&accepted, since).await;
    let pool = regtest.mempool().await.expect("getrawmempool");
    for (bytes, txid) in &retryable {
        assert!(
            !pool.contains(*txid),
            "a member turned away is in the mempool"
        );
        assert_eq!(
            client.broadcast(bytes).await,
            Publish::Accepted {
                txid: (*txid).clone()
            },
            "a member turned away is accepted when the hub sends it again"
        );
    }
    let mut answers = tally("Publish::Accepted", accepted.len());
    if !retryable.is_empty() {
        answers.insert(
            "Publish::Retryable, turned away at Zinder's receive limit".to_owned(),
            retryable.len(),
        );
    }
    results.row(
        &format!("full batch of {BATCH}: call to every verdict"),
        &answers,
        &[replied],
    );
    results.row(
        &format!("full batch of {BATCH}: call to every accepted member listed in getrawmempool"),
        &tally("listed", accepted.len()),
        &[pooled],
    );

    // 4: the node stopped. Fast, retryable, and never an acceptance.
    let (pending, pending_txid) = key.spend(&next_coin(), None);
    Regtest::docker("stop", &regtest.zebra);
    let mut replies = Vec::new();
    let mut answers = BTreeMap::new();
    for _ in 0..OUTAGE_SENDS {
        let sent = send(regtest.indexer, &pending).await;
        regtest
            .assert_held_back(&sent, &pending_txid, "node stopped")
            .await;
        *answers.entry(sent.answer.label()).or_insert(0) += 1;
        replies.push(sent.elapsed);
    }
    results.row("node stopped: reply", &answers, &replies);
    let since = Instant::now();
    let verdict = client.broadcast(&pending).await;
    assert!(
        matches!(verdict, Publish::Retryable { .. }),
        "the hub must hold a spend the node never saw: {verdict:?}"
    );
    assert!(since.elapsed() < HUB_CALL_BUDGET);

    // 5: the node behind the tip. The copy at the same address runs from
    // stored state some blocks below Zinder's served tip, as a node still
    // syncing does.
    Regtest::docker("start", &regtest.zebra_behind);
    let behind_at = regtest.wait_for_node().await;
    let served = client.tip_heights().await.expect("the indexer's tip")[0];
    assert!(
        behind_at < u64::from(served),
        "the copy at {behind_at} is not behind the served tip {served}"
    );
    let mut replies = Vec::new();
    let mut answers = BTreeMap::new();
    for _ in 0..OUTAGE_SENDS {
        let sent = send(regtest.indexer, &pending).await;
        regtest
            .assert_held_back(&sent, &pending_txid, "node behind")
            .await;
        *answers.entry(sent.answer.label()).or_insert(0) += 1;
        replies.push(sent.elapsed);
    }
    results.row(
        &format!(
            "node {} blocks behind: reply",
            u64::from(served) - behind_at
        ),
        &answers,
        &replies,
    );
    let verdict = client.broadcast(&pending).await;
    assert!(
        matches!(verdict, Publish::Retryable { .. }),
        "the hub must hold a spend the node never took: {verdict:?}"
    );
    assert!(
        !regtest
            .mempool()
            .await
            .expect("getrawmempool")
            .contains(&pending_txid),
        "the node behind holds the spend"
    );
    Regtest::docker("stop", &regtest.zebra_behind);

    // 6: the node at the tip started again. Send the spend from the first
    // moment, by both paths, until the node takes it. Nothing before that
    // may be an acceptance, and nothing may burn a valid spend.
    Regtest::docker("start", &regtest.zebra);
    let restarted = Instant::now();
    let mut answers: BTreeMap<String, usize> = BTreeMap::new();
    let mut replies = Vec::new();
    let mut verdicts: BTreeMap<String, usize> = BTreeMap::new();
    let accepted_after = loop {
        assert!(
            restarted.elapsed() < Duration::from_secs(180),
            "the restarted node never took the spend: {answers:?}"
        );
        let sent = send(regtest.indexer, &pending).await;
        assert!(sent.elapsed < HUB_CALL_BUDGET, "{sent:?}");
        if sent.answer.is_acceptance() {
            regtest
                .in_mempool_after(std::slice::from_ref(&pending_txid), Instant::now())
                .await;
            break restarted.elapsed();
        }
        assert!(
            !matches!(sent.answer, Answer::Compressed { .. }),
            "a compressed reply"
        );
        *answers.entry(sent.answer.label()).or_insert(0) += 1;
        replies.push(sent.elapsed);

        let verdict = client.broadcast(&pending).await;
        match &verdict {
            Publish::Accepted { .. } => {
                regtest
                    .in_mempool_after(std::slice::from_ref(&pending_txid), Instant::now())
                    .await;
                break restarted.elapsed();
            }
            Publish::Retryable { .. } => {}
            burned => panic!("the hub burned a valid spend while the node started: {burned:?}"),
        }
        *verdicts.entry(format!("{verdict:?}")).or_insert(0) += 1;
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    if !replies.is_empty() {
        results.row("node restarting: reply", &answers, &replies);
    }
    println!("hub verdicts while the node restarted: {verdicts:?}");
    println!("the restarted node took the spend {accepted_after:?} after docker start");

    results.print();
}
