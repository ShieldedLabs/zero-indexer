//! Model-based test of the shim: traces of `spec/quint/protocol.qnt`, replayed
//! against the real shim.
//!
//! quint-connect runs `quint run --mbt` on the protocol specification and hands
//! each step of each trace to [`ShimDriver`]. The driver plays the parties
//! around a real shim, as `divert_nym.rs` does:
//!
//! * the wallet is a gRPC client on the shim's listener, one connection a call;
//! * the hub is the driver itself, on the channel ends of the shim's mixnet
//!   transport (`run_transport`);
//! * the operator's indexer is a stub that records every request it gets.
//!
//! The steps of the shim function of `shim.qnt` are driven: `walletSend`,
//! `walletGet`, `shimReceive` and `shimLookupTimeoutOldest`. The hub, the chain
//! and the observer stay the specification's: their steps change nothing here,
//! and the replies they produce reach the shim through `shimReceive`, with the
//! payload of each reply's body mapped to fixture bytes.
//!
//! After every step the driver's view is compared with the specification's:
//!
//! * the lookups the shim waits on, by the model's nonce, through the nonce of
//!   the frame the code sent for it;
//! * how many requests the transport holds a waiter for (its own count);
//! * how many frames went to the hub (the model's `nextNonce`);
//! * the payloads the hub was handed, and those the operator's indexer was;
//! * every answer the wallet got, in order.
//!
//! G1 (`operatorBlind`), G3 (`txidAuthenticity`), G9
//! (`forwardedSpendsNoDiverted`) and G10 (`oneAnswerPerLookup`) are predicates
//! over these views, so on every replayed step the code produces states in
//! which they hold exactly when they hold in the model.
//!
//! Time. The model has no clock, and any lookup may time out at any moment.
//! The code gives every lookup one fixed timeout, so it times lookups out
//! oldest first, and the traces come from `shimMbtStep`, which does the same.
//! The runtime's clock is paused: the timeout is long, the driver moves the
//! clock to the oldest lookup's deadline when the trace times it out, and
//! every wait is paced in small steps of virtual time, so real socket I/O
//! completes before any deadline (as in `upstream_stall.rs`).
//!
//! Known divergences between the model and the code are listed in the
//! specification's README, section "Model-based test of the shim". The
//! driver checks the code's side of each and then follows the model.
//! `MBT_STRICT=1` fails on them instead.
//!
//! Run, with `quint` on PATH at the version `spec/quint/check.sh` pins:
//!
//! ```text
//! MBT_TRACES=25 MBT_STEPS=40 MBT_SEED=0x2a cargo test --test mbt_shim -- --ignored --nocapture
//! ```
//!
//! `MBT_TRACES` is per configuration; `MBT_SEED` defaults to a random one,
//! printed first. The test binds 127.0.0.1.

mod common;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, bail, ensure, Context};
use bytes::Bytes;
use http::{HeaderMap, Request, Response};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http2 as client_h2;
use hyper::server::conn::http2 as server_h2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use itf::de::{self as itf_de, As};
use prost::Message;
use quint_connect::runner::{run_test, Config as RunnerConfig, RunConfig};
use quint_connect::{switch, Config, Driver, Result, State, Step};
use serde::Deserialize;
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Runtime;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use zero_indexer_proto::service::{RawTransaction, SendResponse, TxFilter};
use zero_indexer_shim::intercept::Diversion;
use zero_indexer_shim::nym::{run_transport, NymHandle, OutFrame};
use zero_indexer_shim::proxy::{GET_TRANSACTION, SEND_TRANSACTION};
use zero_indexer_wire::{self as wire, LookupReply};
use zeroize::Zeroizing;

use common::{expected_txid, grpc_frame, wire_hash, GrpcReply};

// ---------------------------------------------------------------------------
// The model's payloads, as bytes
// ---------------------------------------------------------------------------

/// The bytes that stand for each payload of `protocol.qnt`. Each has the class
/// the model gives it, and a txid of its own.
///
/// `autoShield` is an Ironwood payment with no transparent input: no fixture
/// spends a transparent output into Ironwood. The shim forwards a transaction
/// with an Ironwood bundle whatever its inputs, so its routing is the same.
const PAYLOADS: &[(&str, &[u8])] = &[
    // Orchard and Ironwood: a migration.
    ("early", include_bytes!("fixtures/v6_migration.bin")),
    // Orchard only: a deshield.
    ("late", include_bytes!("fixtures/v6_orchard_only.bin")),
    // Orchard at zero value balance.
    ("tight", include_bytes!("fixtures/v6_orchard_zero.bin")),
    // Ironwood only: forwarded.
    ("plain", include_bytes!("fixtures/v6_ironwood_only.bin")),
    // Transparent only, one prevout: the second leg of a TEX payment.
    ("tex", include_bytes!("fixtures/v6_transparent_only.bin")),
    // Ironwood only, on the NU7 branch: forwarded.
    (
        "autoShield",
        include_bytes!("fixtures/mainnet_nu7_ironwood_only.bin"),
    ),
    // Bytes no parser accepts.
    ("junk", b"not a transaction, and never one"),
];

/// The `TxFilter.hash` a wallet sends for `junk`, whose bytes have no txid:
/// a name no party computes, as `walletTxid` in `types.qnt` has it.
const JUNK_QUERY: [u8; 32] = [0x6a; 32];

/// The height a reply carries for a mined transaction (`AtMined`).
const MINED_HEIGHT: u64 = 7;

fn fixture(id: &str) -> Result<&'static [u8]> {
    PAYLOADS
        .iter()
        .find(|(name, _)| *name == id)
        .map(|(_, bytes)| *bytes)
        .ok_or_else(|| anyhow!("no fixture for the model's payload `{id}`"))
}

fn id_of(bytes: &[u8]) -> Result<String> {
    PAYLOADS
        .iter()
        .find(|(_, fixture)| *fixture == bytes)
        .map(|(name, _)| name.to_string())
        .ok_or_else(|| {
            anyhow!(
                "{} bytes that stand for no payload of the model",
                bytes.len()
            )
        })
}

/// The payload `bytes` stand for, or a name no payload has, so that bytes
/// the model never sent show in the comparison of views.
fn name_of(bytes: &[u8]) -> String {
    id_of(bytes).unwrap_or_else(|_| format!("<{} bytes of no payload>", bytes.len()))
}

/// The wire-order hash a wallet asks for, for a txid of the model.
fn query_hash(txid: &str) -> Result<Vec<u8>> {
    if txid == "junk" {
        Ok(JUNK_QUERY.to_vec())
    } else {
        Ok(wire_hash(fixture(txid)?))
    }
}

// ---------------------------------------------------------------------------
// The model's types, as the traces carry them
// ---------------------------------------------------------------------------

/// A payload, known by its `id`: the fixture table maps it to bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
struct PayloadRef {
    id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum SendInput {
    Clean(PayloadRef),
    Unreadable,
    EmptyBody,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(tag = "tag")]
enum SendObs {
    SentOk,
    SentToOperator,
    SendUnavailable,
    SendInvalid,
    SendTooLarge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(tag = "tag")]
enum WireHeight {
    AtZero,
    AtMined,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct Served {
    payload: PayloadRef,
    height: WireHeight,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum LookupObs {
    Pending,
    Tx(Served),
    NotFound,
    Unavailable,
    /// An answer the model has no value for, as the code gave it. Never in a
    /// trace: it is there so that such an answer shows in the views' diff.
    #[serde(skip_deserializing)]
    Unexpected(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct Sent {
    input: SendInput,
    obs: SendObs,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct Got {
    query: String,
    obs: LookupObs,
    #[serde(with = "As::<itf_de::Option::<_>>")]
    via: Option<i64>,
}

/// One answer the wallet got (`WalletEvent`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Event {
    Sent(Sent),
    Got(Got),
}

// Variants keep the specification's names, which the traces carry.
#[allow(clippy::enum_variant_names)]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "tag")]
enum Addr {
    ShimAddr,
    HubAddr,
    ObserverAddr,
}

#[derive(Debug, Clone, Deserialize)]
struct Found {
    #[serde(with = "As::<itf_de::Option::<_>>")]
    body: Option<PayloadRef>,
    height: WireHeight,
}

#[allow(clippy::enum_variant_names)]
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum WireReply {
    WFound(Found),
    WNotFound,
    WError,
}

#[derive(Debug, Clone, Deserialize)]
struct SubmitMsg {
    payload: PayloadRef,
}

#[derive(Debug, Clone, Deserialize)]
struct ReplyMsg {
    nonce: i64,
    reply: WireReply,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "tag", content = "value")]
enum Msg {
    Submit(SubmitMsg),
    Ack(serde::de::IgnoredAny),
    Lookup(serde::de::IgnoredAny),
    LookupReply(ReplyMsg),
}

#[derive(Debug, Clone, Deserialize)]
struct Mail {
    src: Addr,
    msg: Msg,
}

#[derive(Deserialize)]
struct SpecShim {
    waiters: BTreeMap<i64, String>,
    #[serde(rename = "nextNonce")]
    next_nonce: i64,
}

#[derive(Deserialize)]
struct SpecWallet {
    log: Vec<Event>,
}

/// The part of the model's `System` the shim's view is computed from.
#[derive(Deserialize)]
struct SpecSystem {
    shim: SpecShim,
    wallet: SpecWallet,
    operator: Vec<PayloadRef>,
    net: Vec<Mail>,
}

// ---------------------------------------------------------------------------
// The view both sides are compared on
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(from = "SpecSystem")]
struct View {
    /// The lookups waiting for an answer: nonce to the txid asked for.
    waiters: BTreeMap<i64, String>,
    /// How many requests the transport holds a waiter for. In the model, the
    /// lookups the shim waits on: a submission leaves no waiter.
    transport_waiters: usize,
    /// Frames sent to the hub: the model's `nextNonce`.
    frames: i64,
    /// Payloads the shim handed the hub.
    diverted: BTreeSet<String>,
    /// Payloads the shim handed the operator's indexer.
    forwarded: BTreeSet<String>,
    /// The wallet's answers, in order.
    log: Vec<Event>,
}

impl From<SpecSystem> for View {
    fn from(s: SpecSystem) -> Self {
        let diverted = s
            .net
            .iter()
            .filter(|mail| mail.src == Addr::ShimAddr)
            .filter_map(|mail| match &mail.msg {
                Msg::Submit(submit) => Some(submit.payload.id.clone()),
                _ => None,
            })
            .collect();
        View {
            transport_waiters: s.shim.waiters.len(),
            waiters: s.shim.waiters,
            frames: s.shim.next_nonce,
            diverted,
            forwarded: s.operator.into_iter().map(|p| p.id).collect(),
            log: s.wallet.log,
        }
    }
}

thread_local! {
    /// The last views of each side, printed when they differ.
    static LAST_VIEWS: RefCell<(String, String)> = RefCell::new(Default::default());
}

impl State<ShimDriver> for View {
    fn from_driver(driver: &ShimDriver) -> Result<Self> {
        let view = driver.view()?;
        LAST_VIEWS.with(|last| last.borrow_mut().1 = format!("{view:#?}"));
        Ok(view)
    }

    fn from_spec(value: itf::Value) -> Result<Self> {
        let view = View::deserialize(value).context("decoding the specification's state")?;
        LAST_VIEWS.with(|last| last.borrow_mut().0 = format!("{view:#?}"));
        Ok(view)
    }
}

// ---------------------------------------------------------------------------
// The harness around one shim
// ---------------------------------------------------------------------------

/// A lookup's timeout. Long: the driver ends a lookup by moving the clock.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(4 * 3600);
/// How far the clock moves at a time while the driver waits for the code.
const PACE: Duration = Duration::from_millis(1);
/// The real time each such move waits too. The runtime moves a paused clock
/// whenever it has nothing to run, including while a socket's bytes are still
/// in the kernel; with a real pause per move, a busy machine moves the clock
/// about ten times its own delay, not thousands of times.
const REAL_PACE: Duration = Duration::from_micros(100);
/// The most moves the driver waits for the code: 60 s of virtual time, and at
/// least 6 s of real time.
const WAIT_TICKS: u32 = 60_000;
/// The clock's jump after each step of the shim: past the transport's sweep of
/// abandoned waiters (1 s), so its count is current. Nothing is in flight
/// then, so the jump needs no pacing.
const SETTLE: Duration = Duration::from_millis(1200);
/// The most lookups a wallet makes in a trace (`maxRequests` in every
/// configuration of `protocol.qnt`).
const MAX_LOOKUPS: u32 = 3;

/// The gap after the `k`-th lookup of a trace, from 0. One clock serves every
/// lookup, so when the driver moves it to the oldest lookup's deadline, each
/// younger lookup is left only its head start on the oldest. The gaps shrink,
/// 2u then u for three lookups, and u is more than every settle of a trace
/// takes, so whatever the clock does after a timeout cannot reach a younger
/// lookup's deadline: the code times out only what the trace times out.
fn lookup_gap(k: u32, steps: usize) -> Result<Duration> {
    ensure!(
        k < MAX_LOOKUPS,
        "more than {MAX_LOOKUPS} lookups in a trace"
    );
    // A step's settle, and a wide margin for the moves its waits make.
    let unit = (SETTLE + Duration::from_secs(4)) * steps as u32;
    Ok(unit * (MAX_LOOKUPS - 1 - k))
}

/// What the operator's indexer was asked.
enum OperatorSaw {
    Send(Vec<u8>),
    Other(String),
}

struct Pending {
    query: String,
    sent_at: Instant,
    call: JoinHandle<std::result::Result<GrpcReply, String>>,
}

/// One shim, with its wallet, hub and operator, for one trace.
struct Harness {
    rt: Runtime,
    shim: SocketAddr,
    targets: Arc<AtomicUsize>,
    transport_waiters: Arc<AtomicUsize>,
    from_transport: mpsc::Receiver<OutFrame>,
    to_transport: mpsc::Sender<Zeroizing<Vec<u8>>>,
    operator: Arc<Mutex<Vec<OperatorSaw>>>,
    /// For each frame the model sent, by its nonce: the code's nonce, or none
    /// where a known divergence left the code without the frame.
    nonces: Vec<Option<wire::Nonce>>,
    pending: BTreeMap<i64, Pending>,
    /// Lookups sent in this trace.
    lookups: u32,
    /// The trace's longest run of steps.
    steps: usize,
    diverted: BTreeSet<String>,
    forwarded: BTreeSet<String>,
    log: Vec<Event>,
}

impl Harness {
    fn start(steps: usize) -> Result<Self> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()?;
        let operator = Arc::new(Mutex::new(Vec::new()));
        let targets = Arc::new(AtomicUsize::new(1));
        let transport_waiters = Arc::new(AtomicUsize::new(0));
        let (req_tx, req_rx) = mpsc::channel(8);
        let (out_tx, from_transport) = mpsc::channel(8);
        let (to_transport, in_rx) = mpsc::channel(8);
        let shim = rt.block_on(async {
            tokio::spawn(run_transport(
                req_rx,
                out_tx,
                in_rx,
                transport_waiters.clone(),
            ));
            let backend = spawn_operator(operator.clone()).await?;
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let shim = listener.local_addr()?;
            let diversion = Some(Arc::new(Diversion::new(
                NymHandle::new(req_tx, LOOKUP_TIMEOUT, LOOKUP_TIMEOUT, targets.clone()).into(),
            )));
            tokio::spawn(zero_indexer_shim::serve_with_shutdown(
                listener,
                backend,
                None,
                diversion,
                zero_indexer_shim::CautionRelay::default(),
                false,
                zero_indexer_shim::nym::MixnetStatus::default(),
                std::future::pending::<()>(),
            ));
            anyhow::Ok(shim)
        })?;
        Ok(Harness {
            rt,
            shim,
            targets,
            transport_waiters,
            from_transport,
            to_transport,
            operator,
            nonces: Vec::new(),
            pending: BTreeMap::new(),
            lookups: 0,
            steps,
            diverted: BTreeSet::new(),
            forwarded: BTreeSet::new(),
            log: Vec::new(),
        })
    }

    fn wait<F: std::future::Future>(&self, what: &str, fut: F) -> Result<F::Output> {
        wait(&self.rt, what, fut)
    }

    fn settle(&self) -> Result {
        self.rt.block_on(async {
            tokio::time::advance(SETTLE).await;
            for _ in 0..32 {
                tokio::task::yield_now().await;
            }
        });
        Ok(())
    }

    /// Every frame the transport handed the hub since the last call.
    fn frames(&mut self) -> Vec<OutFrame> {
        let mut frames = Vec::new();
        while let Ok(frame) = self.from_transport.try_recv() {
            frames.push(frame);
        }
        frames
    }

    /// Nothing reached the hub or the operator that the last step did not
    /// account for.
    fn quiet(&mut self, after: &str) -> Result {
        let frames = self.frames().len();
        ensure!(frames == 0, "{frames} frames reached the hub after {after}");
        let operator = self.operator.lock().unwrap().len();
        ensure!(
            operator == 0,
            "{operator} requests reached the operator after {after}"
        );
        Ok(())
    }

    fn view(&self) -> View {
        View {
            waiters: self
                .pending
                .iter()
                .filter(|(_, pending)| !pending.call.is_finished())
                .map(|(nonce, pending)| (*nonce, pending.query.clone()))
                .collect(),
            transport_waiters: self.transport_waiters.load(Ordering::SeqCst),
            frames: self.nonces.len() as i64,
            diverted: self.diverted.clone(),
            forwarded: self.forwarded.clone(),
            log: self.log.clone(),
        }
    }
}

/// Run `fut` to completion on the paused clock, moving it `PACE` at a time.
/// The limit counts the driver's own moves of the clock, so a jump that `fut`
/// makes (to a deadline) does not use it up.
fn wait<F: std::future::Future>(rt: &Runtime, what: &str, fut: F) -> Result<F::Output> {
    rt.block_on(async {
        let mut fut = std::pin::pin!(fut);
        let mut paced = 0;
        loop {
            tokio::select! {
                biased;
                out = &mut fut => return Ok(out),
                _ = tokio::time::sleep(PACE) => {
                    std::thread::sleep(REAL_PACE);
                    paced += 1;
                    if paced > WAIT_TICKS {
                        bail!("{what}: nothing after {WAIT_TICKS} moves of the clock");
                    }
                }
            }
        }
    })
}

/// The operator's indexer: it records each request and answers a
/// `SendTransaction` as a real indexer would.
async fn spawn_operator(seen: Arc<Mutex<Vec<OperatorSaw>>>) -> Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| {
                    let seen = seen.clone();
                    async move {
                        let path = req.uri().path().to_owned();
                        let body = req.into_body().collect().await.map(|b| b.to_bytes());
                        let saw = match (path.as_str(), body) {
                            (SEND_TRANSACTION, Ok(body)) if body.len() >= 5 => {
                                match RawTransaction::decode(&body[5..]) {
                                    Ok(raw) => OperatorSaw::Send(raw.data.to_vec()),
                                    Err(_) => OperatorSaw::Other(format!("{path} (undecodable)")),
                                }
                            }
                            _ => OperatorSaw::Other(path),
                        };
                        seen.lock().unwrap().push(saw);
                        Ok::<_, Infallible>(operator_answer())
                    }
                });
                let _ = server_h2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    Ok(addr)
}

/// The message the operator's indexer answers with, so a forwarded send can be
/// told from a diverted one.
const OPERATOR_ANSWER: &str = "operator-answered";

fn operator_answer() -> Response<BoxBody<Bytes, Infallible>> {
    let message = SendResponse {
        error_code: 0,
        error_message: OPERATOR_ANSWER.to_owned(),
    }
    .encode_to_vec();
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", "0".parse().unwrap());
    Response::builder()
        .status(200)
        .header("content-type", "application/grpc")
        .body(
            Full::new(grpc_frame(&message))
                .with_trailers(async move { Some(Ok(trailers)) })
                .boxed(),
        )
        .unwrap()
}

/// One wallet call on a connection of its own, with no deadline: a lookup
/// waits as long as the trace keeps it waiting.
async fn wallet_call(
    shim: SocketAddr,
    path: &'static str,
    body: Bytes,
) -> std::result::Result<GrpcReply, String> {
    let stream = TcpStream::connect(shim).await.map_err(|e| e.to_string())?;
    let (mut sender, conn) = client_h2::Builder::new(TokioExecutor::new())
        .handshake::<_, Full<Bytes>>(TokioIo::new(stream))
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let request = Request::builder()
        .method("POST")
        .uri(format!("http://{shim}{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(Full::new(body))
        .map_err(|e| e.to_string())?;
    sender.ready().await.map_err(|e| e.to_string())?;
    let response = sender
        .send_request(request)
        .await
        .map_err(|e| e.to_string())?;
    let header = |name: &str| {
        response
            .headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let (header_status, header_message) = (header("grpc-status"), header("grpc-message"));
    let collected = response
        .into_body()
        .collect()
        .await
        .map_err(|e| e.to_string())?;
    let trailer = |name: &str| {
        collected
            .trailers()
            .and_then(|map| map.get(name))
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let (trailer_status, trailer_message) = (trailer("grpc-status"), trailer("grpc-message"));
    Ok(GrpcReply {
        status: trailer_status
            .or(header_status)
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
        message: trailer_message.or(header_message),
        body: collected.to_bytes(),
    })
}

/// What the code answered a `SendTransaction`.
enum SendOutcome {
    Obs(SendObs),
    /// The refusal of bytes that do not parse, which the model does not have.
    UnparseableRefused,
}

fn send_outcome(reply: &GrpcReply, payload: Option<&str>) -> Result<SendOutcome> {
    let obs = match reply.status {
        0 => {
            ensure!(
                reply.body.len() >= 5,
                "a SendTransaction answer with no message"
            );
            let response = SendResponse::decode(&reply.body[5..])?;
            match (response.error_code, response.error_message.as_str()) {
                (0, OPERATOR_ANSWER) => SendObs::SentToOperator,
                (0, txid) => {
                    let id = payload.ok_or_else(|| anyhow!("sent ok without a payload"))?;
                    let expected = expected_txid(fixture(id)?);
                    ensure!(
                        txid == expected,
                        "sent ok for {id} with txid {txid}, not {expected}"
                    );
                    SendObs::SentOk
                }
                (-1, message) if message.contains("do not parse") => {
                    return Ok(SendOutcome::UnparseableRefused)
                }
                (code, message) => bail!("SendResponse {code} {message:?}"),
            }
        }
        14 => SendObs::SendUnavailable,
        3 => SendObs::SendInvalid,
        8 => SendObs::SendTooLarge,
        status => bail!(
            "SendTransaction answered status {status} {:?}",
            reply.message
        ),
    };
    Ok(SendOutcome::Obs(obs))
}

fn lookup_obs(reply: &GrpcReply) -> Result<LookupObs> {
    Ok(match reply.status {
        0 => {
            ensure!(
                reply.body.len() >= 5,
                "a GetTransaction answer with no message"
            );
            let raw = RawTransaction::decode(&reply.body[5..])?;
            if raw.data.is_empty() && raw.height != 0 {
                LookupObs::Unexpected(format!("no bytes at height {}", raw.height))
            } else if raw.data.is_empty() {
                LookupObs::Pending
            } else {
                LookupObs::Tx(Served {
                    payload: PayloadRef {
                        id: name_of(&raw.data),
                    },
                    height: if raw.height == 0 {
                        WireHeight::AtZero
                    } else {
                        WireHeight::AtMined
                    },
                })
            }
        }
        5 => LookupObs::NotFound,
        14 => LookupObs::Unavailable,
        status => LookupObs::Unexpected(format!("status {status} {:?}", reply.message)),
    })
}

/// A model reply as the hub's wire frame, under the code's nonce.
fn reply_frame(nonce: &wire::Nonce, reply: &WireReply) -> Result<Zeroizing<Vec<u8>>> {
    let height = |h: WireHeight| match h {
        WireHeight::AtZero => 0,
        WireHeight::AtMined => MINED_HEIGHT,
    };
    let reply = match reply {
        WireReply::WFound(found) => LookupReply::Found {
            height: height(found.height),
            tx: Zeroizing::new(match &found.body {
                Some(payload) => fixture(&payload.id)?.to_vec(),
                None => Vec::new(),
            }),
        },
        WireReply::WNotFound => LookupReply::NotFound,
        WireReply::WError => LookupReply::Error,
    };
    Ok(Zeroizing::new(
        wire::encode_lookup_reply(nonce, &reply)?.to_vec(),
    ))
}

// ---------------------------------------------------------------------------
// The driver
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Stats {
    traces: usize,
    steps: usize,
    shim_steps: BTreeMap<&'static str, usize>,
    known_divergences: usize,
}

struct ShimDriver {
    harness: Option<Harness>,
    /// `--max-steps` of the traces.
    steps: usize,
    strict: bool,
    stats: Arc<Mutex<Stats>>,
    /// The current trace's steps, printed when it fails.
    trail: Arc<Mutex<Vec<String>>>,
}

impl ShimDriver {
    fn harness(&mut self) -> Result<&mut Harness> {
        self.harness
            .as_mut()
            .ok_or_else(|| anyhow!("a step before the trace's init"))
    }

    fn view(&self) -> Result<View> {
        Ok(self
            .harness
            .as_ref()
            .ok_or_else(|| anyhow!("no trace started"))?
            .view())
    }

    fn count(&self, action: &'static str) {
        *self
            .stats
            .lock()
            .unwrap()
            .shim_steps
            .entry(action)
            .or_default() += 1;
    }

    fn init(&mut self) -> Result {
        // Dropping the runtime ends every task of the last trace.
        self.harness = None;
        self.harness = Some(Harness::start(self.steps)?);
        self.stats.lock().unwrap().traces += 1;
        Ok(())
    }

    fn wallet_send(&mut self, input: SendInput, handed_over: bool) -> Result {
        self.count("walletSend");
        let strict = self.strict;
        let h = self.harness()?;
        h.quiet("the last step")?;
        let (body, payload) = match &input {
            SendInput::Clean(payload) => {
                let message = RawTransaction {
                    data: fixture(&payload.id)?.to_vec().into(),
                    height: 0,
                }
                .encode_to_vec();
                (grpc_frame(&message), Some(payload.id.as_str()))
            }
            // A body the shim cannot unwrap: a message with the compression
            // flag set.
            SendInput::Unreadable => {
                let mut frame = grpc_frame(b"\x0a\x00").to_vec();
                frame[0] = 1;
                (Bytes::from(frame), None)
            }
            SendInput::EmptyBody => {
                let message = RawTransaction {
                    data: Bytes::new(),
                    height: 0,
                }
                .encode_to_vec();
                (grpc_frame(&message), None)
            }
        };
        // The transport takes the frame for the hub, or has no hub to take it
        // to.
        h.targets.store(usize::from(handed_over), Ordering::SeqCst);
        let reply = h.wait(
            "SendTransaction",
            wallet_call(h.shim, SEND_TRANSACTION, body),
        );
        h.targets.store(1, Ordering::SeqCst);
        let reply = reply?.map_err(|e| anyhow!("SendTransaction: {e}"))?;
        h.settle()?;

        let frames = h.frames();
        let handed = frames.len() + h.operator.lock().unwrap().len();
        for out in frames {
            ensure!(
                wire::peek_lookup_nonce(&out.frame).is_none(),
                "a lookup frame after a SendTransaction"
            );
            let (nonce, tx) = wire::decode_submit(&out.frame)?;
            h.diverted.insert(name_of(&tx));
            h.nonces.push(Some(nonce));
        }
        for saw in h.operator.lock().unwrap().drain(..) {
            h.forwarded.insert(match saw {
                OperatorSaw::Send(tx) => name_of(&tx),
                OperatorSaw::Other(path) => format!("<{path}>"),
            });
        }

        let obs = match send_outcome(&reply, payload)? {
            SendOutcome::Obs(obs) => obs,
            SendOutcome::UnparseableRefused => {
                // Known divergence 1. The code refuses bytes that do not
                // parse; the model diverts them. Checked: the refusal is for
                // `junk`, and the bytes reached neither the hub nor the
                // operator. Then the model's outcome is taken, so the trace
                // can go on.
                ensure!(
                    payload == Some("junk"),
                    "the unparseable refusal for {payload:?}"
                );
                ensure!(handed == 0, "refused bytes reached the hub or the operator");
                ensure!(
                    !strict,
                    "known divergence 1 (MBT_STRICT): the code refused unparseable bytes, the model diverts them"
                );
                self.stats.lock().unwrap().known_divergences += 1;
                let h = self.harness()?;
                if handed_over {
                    h.nonces.push(None);
                    h.diverted.insert("junk".to_owned());
                    SendObs::SentOk
                } else {
                    SendObs::SendUnavailable
                }
            }
        };
        self.harness()?.log.push(Event::Sent(Sent { input, obs }));
        Ok(())
    }

    fn wallet_get(&mut self, query: String) -> Result {
        self.count("walletGet");
        let h = self.harness()?;
        h.quiet("the last step")?;
        let hash = query_hash(&query)?;
        let filter = TxFilter {
            block: None,
            index: 0,
            hash: hash.clone(),
        };
        let call = h.rt.spawn(wallet_call(
            h.shim,
            GET_TRANSACTION,
            grpc_frame(&filter.encode_to_vec()),
        ));
        let out = wait(&h.rt, "the lookup frame", h.from_transport.recv())?
            .ok_or_else(|| anyhow!("the transport is gone"))?;
        let (nonce, asked) = wire::decode_lookup(&out.frame)
            .context("the frame after a GetTransaction is not a lookup")?;
        ensure!(
            asked == hash,
            "the lookup for {query} asks for another hash"
        );
        let sent_at = h.rt.block_on(async { Instant::now() });
        let model_nonce = h.nonces.len() as i64;
        h.nonces.push(Some(nonce));
        h.pending.insert(
            model_nonce,
            Pending {
                query,
                sent_at,
                call,
            },
        );
        let gap = lookup_gap(h.lookups, h.steps)?;
        h.lookups += 1;
        h.wait("the gap after a lookup", async move {
            tokio::time::advance(gap).await
        })?;
        h.settle()
    }

    fn shim_receive(&mut self, mail: Mail) -> Result {
        self.count("shimReceive");
        let h = self.harness()?;
        h.quiet("the last step")?;
        let Msg::LookupReply(reply) = mail.msg else {
            bail!(
                "shimReceive delivered {:?}: the shim waits on lookup replies only",
                mail.msg
            );
        };
        let pending = h
            .pending
            .remove(&reply.nonce)
            .ok_or_else(|| anyhow!("a reply under nonce {} with no lookup waiting", reply.nonce))?;
        let nonce = h.nonces[reply.nonce as usize].ok_or_else(|| {
            anyhow!(
                "a reply under nonce {}, a frame the code never sent",
                reply.nonce
            )
        })?;
        let frame = reply_frame(&nonce, &reply.reply)?;
        let to_transport = h.to_transport.clone();
        let answer = h.wait("the lookup's answer", async move {
            to_transport.send(frame).await.ok();
            pending.call.await
        })?;
        let answer = answer?.map_err(|e| anyhow!("GetTransaction: {e}"))?;
        let obs = lookup_obs(&answer)?;
        h.log.push(Event::Got(Got {
            query: pending.query,
            obs,
            via: Some(reply.nonce),
        }));
        h.settle()
    }

    fn lookup_timeout(&mut self, nonce: i64) -> Result {
        self.count("shimLookupTimeoutOldest");
        let h = self.harness()?;
        h.quiet("the last step")?;
        ensure!(
            h.pending.keys().next() == Some(&nonce),
            "the trace times out lookup {nonce}, not the oldest"
        );
        let pending = h.pending.remove(&nonce).expect("checked above");
        let deadline = pending.sent_at + LOOKUP_TIMEOUT;
        let answer = h.wait("the lookup's timeout", async move {
            let now = Instant::now();
            if deadline > now {
                tokio::time::advance(deadline - now).await;
            }
            pending.call.await
        })?;
        let answer = answer?.map_err(|e| anyhow!("GetTransaction: {e}"))?;
        let obs = lookup_obs(&answer)?;
        h.log.push(Event::Got(Got {
            query: pending.query,
            obs,
            via: None,
        }));
        h.settle()
    }
}

impl Driver for ShimDriver {
    type State = View;

    fn config() -> Config {
        Config {
            state: &["s"],
            nondet: &[],
        }
    }

    // The nondet picks keep the specification's names, `handedOver` among them.
    #[allow(non_snake_case)]
    fn step(&mut self, step: &Step) -> Result {
        {
            let mut trail = self.trail.lock().unwrap();
            if step.action_taken.starts_with("init") {
                trail.clear();
            }
            trail.push(format!("{}\n{}", step.action_taken, step.nondet_picks));
        }
        self.stats.lock().unwrap().steps += 1;
        switch!(step {
            initBaseline => self.init()?,
            initByzHub => self.init()?,
            initByzIndexer => self.init()?,
            initShieldedSpend => self.init()?,
            walletSend(input: SendInput, handedOver: bool) => self.wallet_send(input, handedOver)?,
            walletGet(query: String) => self.wallet_get(query)?,
            shimReceive(mail: Mail) => self.shim_receive(mail)?,
            shimLookupTimeoutOldest(nonce: i64) => self.lookup_timeout(nonce)?,
            // The hub, the chain, the observer and the hub's crash: the
            // specification's, with nothing of the shim's to drive. They are
            // listed, with no `_` arm, so that `switch!` fails on any other
            // action: one that is new, renamed or misspelled.
            hubReceive => {},
            hubTake => {},
            indexerVerdict => {},
            hubReturn => {},
            hubLose => {},
            chainMine => {},
            observerLearnsTxid => {},
            observerLookup => {},
            observerSubmit => {},
        })
    }
}

fn env_number(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

#[test]
#[ignore = "needs `quint` on PATH; the spec-mbt-shim job runs it with --ignored"]
fn the_shim_follows_the_protocol_model() {
    let seed =
        std::env::var("MBT_SEED").unwrap_or_else(|_| quint_connect::runner::gen_random_seed());
    let traces = env_number("MBT_TRACES", 25);
    let steps = env_number("MBT_STEPS", 30);
    let strict = std::env::var("MBT_STRICT").is_ok_and(|v| v == "1");
    let spec = format!("{}/../spec/quint/protocol.qnt", env!("CARGO_MANIFEST_DIR"));
    eprintln!("mbt_shim: MBT_SEED={seed} MBT_TRACES={traces} MBT_STEPS={steps}");

    let stats = Arc::new(Mutex::new(Stats::default()));
    let started = std::time::Instant::now();
    // `shimMbtStep` has every step, timeouts and the observer among them.
    // `quietStep` has no fault and no observer, so more of its lookups are
    // answered: it is where the shim's reading of replies gets exercised.
    let runs: Vec<_> = [
        "initBaseline",
        "initByzHub",
        "initByzIndexer",
        "initShieldedSpend",
    ]
    .into_iter()
    .flat_map(|init| [(init, "shimMbtStep"), (init, "quietStep")])
    .collect();
    // One thread a run: generating traces is most of the time, and each run
    // has its own shims.
    let failures: Vec<String> = std::thread::scope(|scope| {
        let threads: Vec<_> = runs
            .into_iter()
            .map(|(init, relation)| {
                let (stats, spec, seed) = (stats.clone(), spec.clone(), seed.clone());
                scope.spawn(move || {
                    let trail = Arc::new(Mutex::new(Vec::new()));
                    let driver = ShimDriver {
                        harness: None,
                        steps,
                        strict,
                        stats,
                        trail: trail.clone(),
                    };
                    let result = run_test(
                        driver,
                        RunnerConfig {
                            test_name: format!("shim, {init}, {relation}"),
                            gen_config: RunConfig {
                                spec,
                                main: Some("protocol".to_owned()),
                                init: Some(init.to_owned()),
                                step: Some(relation.to_owned()),
                                max_samples: Some(traces),
                                max_steps: Some(steps),
                                seed,
                            },
                        },
                    );
                    let err = result.err()?;
                    let mut report = format!(
                        "\n==== {init}, {relation}: {err:#}\nThe failing trace, step by step:\n"
                    );
                    for (i, line) in trail.lock().unwrap().iter().enumerate() {
                        report.push_str(&format!("[{i}] {line}\n"));
                    }
                    LAST_VIEWS.with(|last| {
                        let (spec, code) = &*last.borrow();
                        report.push_str(&format!(
                            "\nThe specification's view:\n{spec}\n\nThe code's view:\n{code}\n"
                        ));
                    });
                    Some(report)
                })
            })
            .collect();
        threads
            .into_iter()
            .filter_map(|thread| thread.join().expect("a run's thread panicked"))
            .collect()
    });
    for report in &failures {
        eprintln!("{report}");
    }
    assert!(
        failures.is_empty(),
        "{} of the runs failed. Reproduce with MBT_SEED={seed} MBT_TRACES={traces} MBT_STEPS={steps}",
        failures.len()
    );
    let stats = stats.lock().unwrap();
    eprintln!(
        "mbt_shim: {} traces, {} steps, shim steps {:?}, known divergences {}, {:.1} s",
        stats.traces,
        stats.steps,
        stats.shim_steps,
        stats.known_divergences,
        started.elapsed().as_secs_f64()
    );
}
