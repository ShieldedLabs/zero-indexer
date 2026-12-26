//! The hub's connection to the Zcash network, through an indexer.
//!
//! `GetLightdInfo` gives the height that drives flush scheduling and expiry
//! admission, `SendTransaction` publishes each member of a flushed batch,
//! `GetTransaction` answers a lookup that missed the queue, the five methods of
//! [`AddressQuery`] answer a shim's transparent-address queries, and
//! `GetBlockRangeNullifiers` feeds the sets of Orchard, Ironwood, and Sapling nullifiers the chain has
//! revealed ([`crate::spent`]). The hub deliberately does NOT run a validator
//! in-enclave: mainnet state is hundreds of gigabytes and an enclave is
//! diskless, so it speaks to infrastructure that already exists.
//!
//! **Why an indexer rather than a node's JSON-RPC.** The indexer endpoint is
//! already published over TLS, which the enclave requires: without TLS on this
//! hop the enclave's parent host reads every batch in the clear moments before
//! it is public. Speaking `CompactTxStreamer` also means the hub broadcasts
//! through exactly the interface wallets use, so nothing about a batched
//! migration looks different from an ordinary submission at the point it enters
//! the network.
//!
//! The honest cost, recorded rather than hidden: an indexer is a single funnel
//! in front of a single node, so the "publish to every node" property in
//! `REVIEW.md` #6 is weaker here than with direct multi-node broadcast. Configure
//! more than one endpoint where you can; a batch that entered only one mempool
//! is one outage away from never being mined.
//!
//! gRPC is spoken directly over hyper rather than through tonic. The surface is
//! a few unary and server-streaming calls with no client stream, and the enclave constraint (dial a literal address, verify a
//! DNS NAME, resolve nothing) is awkward to express through a tonic channel but
//! trivial here.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use futures_util::future::join_all;
use futures_util::stream::StreamExt;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use percent_encoding::percent_decode_str;
use prost::Message;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use zero_indexer_proto::compact_formats::CompactBlock;
use zero_indexer_proto::service::{
    AddressList, Balance, BlockId, BlockRange, ChainSpec, GetAddressUtxosArg, GetAddressUtxosReply,
    GetAddressUtxosReplyList, PoolType, RawTransaction, SendResponse,
    TransparentAddressBlockFilter, TxFilter,
};

use crate::tls::IndexerTls;
use crate::BoxError;

/// Per-request ceiling. An endpoint that hangs must not stall a flush, because
/// the flush is on a block-cadence deadline: late is not merely slow here, it
/// can push a migration past its expiry height.
const RPC_TIMEOUT: Duration = Duration::from_secs(10);

/// How often an idle indexer connection is pinged, and how long the ping may go
/// unanswered before the connection counts as closed. The same values as the
/// shim's connection to its indexer.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// How often each tip monitor polls its indexer. A block takes 25 s, and the
/// cadence and the nullifier sync read the last answer on their own timers.
const TIP_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// How many of a flush's transactions may be in flight at once to one endpoint.
///
/// Each endpoint has a window of its own. Bounded because the queue's entry cap
/// (`queue::MAX_QUEUE_ENTRIES`) is an order of magnitude larger, and an indexer
/// receives only so many calls at once. See `broadcast_batch` for why bounding this does not weaken the
/// simultaneity the anonymity set depends on.
///
/// The value is 8 below the indexer's receive pool. Zinder v0.33.2 receives 32
/// unary requests at once (`DEFAULT_GRPC_RECEIVE_SLOTS`). At a full pool, a
/// request from a new client evicts an older one with `UNAVAILABLE`. The flush reads that as `Retryable` and puts the entry back
/// for the next flush, apart from its batch, and the entry uses one of its
/// `MAX_REQUEUE_ATTEMPTS`. On regtest, 64 in flight lost up to 25 members of a
/// 112-member batch that way, and 32 lost none. The 8 free slots are for the
/// requests that share the pool during a flush: the hub's own `GetTransaction`
/// lookups and other wallets.
const MAX_PUBLISHES_IN_FLIGHT: usize = 24;

/// Zinder's receive pool: 32 calls at once, and a new client evicts an older
/// one past that.
const INDEXER_RECEIVE_SLOTS: usize = 32;

/// The receive slots that lookups and address queries share, from every
/// ingress path, clearnet and mixnet: the pool less a flush's publishes and the
/// nullifier sync, which makes one call per indexer at a time.
const MAX_LOOKUP_AND_QUERY_CALLS: usize = INDEXER_RECEIVE_SLOTS - MAX_PUBLISHES_IN_FLIGHT - 1;

/// How far an endpoint's tip may sit below the tip the hub accepted and still
/// answer an address query: one poll's worth of blocks arriving at different
/// moments.
const FRESHNESS_MARGIN: u32 = 2;

/// gRPC length-prefixed message header: 1 compression flag + 4 big-endian bytes.
const GRPC_PREFIX_LEN: usize = 5;

const SEND_TRANSACTION: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/SendTransaction";
const GET_LATEST_BLOCK: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLatestBlock";
const GET_TRANSACTION: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTransaction";
const GET_BLOCK_RANGE_NULLIFIERS: &str =
    "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetBlockRangeNullifiers";
const GET_TADDRESS_TXIDS: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTaddressTxids";
const GET_TADDRESS_TRANSACTIONS: &str =
    "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTaddressTransactions";
const GET_TADDRESS_BALANCE: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTaddressBalance";
const GET_ADDRESS_UTXOS: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetAddressUtxos";
const GET_ADDRESS_UTXOS_STREAM: &str =
    "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetAddressUtxosStream";

/// Ceiling on answering one [`AddressQuery`], over every endpoint it tries. The
/// server counts the wait for a query slot against it too. It stays under the
/// shim's 15 s query timeout, so the shim reads the hub's answer rather than
/// its own timeout.
pub(crate) const ADDRESS_QUERY_BUDGET: Duration = Duration::from_secs(12);

/// Ceiling on one transaction lookup, the wait for an indexer slot and the
/// calls together. It stays under the shim's 15 s lookup timeout, so the shim
/// reads the hub's answer rather than its own timeout.
const LOOKUP_BUDGET: Duration = Duration::from_secs(12);

/// Orchard actions one block can hold: a 2 MB block over the ~820 bytes of one
/// action description is about 2 500, an upper bound that leaves out each
/// action's 2 272 proof bytes. A reply past this is malformed or hostile, and is
/// refused before it can grow the nullifier set.
const MAX_ORCHARD_ACTIONS_PER_BLOCK: usize = 4096;

/// Sapling spends one block can hold: a 2 MB block over the ~350 bytes of one
/// V5 spend is about 5 700. A reply past this is refused, for the same reason.
const MAX_SAPLING_SPENDS_PER_BLOCK: usize = 8192;

/// Ceiling on an indexer response body, unary or streamed. The three unary
/// calls this client makes are `GetLightdInfo`, a `SendResponse`, and a
/// `RawTransaction` -- a mined transaction is at most ~2 MB and the other two
/// are tiny, so nothing legitimate approaches this. The streamed
/// `GetBlockRangeNullifiers` read shrinks its range until it fits (see
/// [`crate::spent::SYNC_CHUNK_BLOCKS`]). Without it a ~100-byte unauthenticated lookup
/// buys an unbounded allocation in a fixed-size enclave, because the response
/// was collected with no limit at all. Same value and same reasoning as the
/// shim's `MAX_HUB_RESPONSE_BYTES`, which bounds the mirror-image hop.
const MAX_INDEXER_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// The HTTP/2 receive window of an indexer connection, per stream and for all
/// its streams together: what an indexer can send ahead of what the hub has
/// read. It bounds the unread DATA frames queued in h2, which cost far more heap
/// than their bytes when they are small. `tests/indexer_small_frames.rs`
/// measures it.
const INDEXER_RECEIVE_WINDOW: u32 = 256 * 1024;

/// The same window for the calls with a large honest reply, which go on a
/// connection of their own:
/// `GetBlockRangeNullifiers`, `GetTransaction` for a mined transaction of
/// up to 2 MB, and the two transparent-history calls, which stream such
/// transactions.
///
/// For `GetBlockRangeNullifiers`, an indexer sends one DATA frame per block,
/// about 84 bytes for a block with no shielded spend. h2 charges each unread
/// frame under 256 bytes `256 - len` against half this window, and ends the
/// connection when that is spent. 2 MiB holds a whole chunk of `SYNC_CHUNK_BLOCKS` such frames
/// unread (860 000 of 1 048 576).
///
/// It also carries a reply of [`MAX_INDEXER_RESPONSE_BYTES`] in two windows, so
/// TCP slow start sets the round trips of a large read, and the window adds
/// few. A 2 MB read still needs about 10 of them with the handshakes, so a
/// round-trip time near 1 s reaches [`RPC_TIMEOUT`] at any window.
///
/// The calls on a connection share it, so a hostile indexer holds about 3 MiB
/// per endpoint in 1-byte frames. A full reply of
/// [`MAX_INDEXER_RESPONSE_BYTES`] costs about 8 MiB (the body and its copy) at
/// any window, so the window does not set the worst case.
const LARGE_REPLY_RECEIVE_WINDOW: u32 = 2 * 1024 * 1024;

/// gRPC NOT_FOUND. The one status a transaction lookup treats as "the indexer
/// answered, and this txid is not one it knows", distinct from the indexer being
/// unreachable. lightwalletd returns exactly this for an unknown txid.
const GRPC_NOT_FOUND: &str = "5";

/// The outcome of a transaction lookup against the indexer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxLookup {
    Found { data: Vec<u8>, height: u64 },
    NotFound,
}

/// A transparent-address query that the hub answers for a shim, so that the
/// operator's indexer does not see the address. `GetTaddressBalanceStream` has
/// no variant: the shim sends its addresses as one `GetTaddressBalance`.
#[derive(Debug, Clone, PartialEq)]
pub enum AddressQuery {
    TaddressTxids(TransparentAddressBlockFilter),
    TaddressTransactions(TransparentAddressBlockFilter),
    TaddressBalance(AddressList),
    AddressUtxos(GetAddressUtxosArg),
    AddressUtxosStream(GetAddressUtxosArg),
}

impl AddressQuery {
    /// Decode the request of `method`, a method name such as
    /// `GetTaddressTxids`. `None` for a method that the hub does not answer.
    pub fn decode(method: &str, request: &[u8]) -> Option<Result<Self, prost::DecodeError>> {
        Some(match method {
            "GetTaddressTxids" => {
                TransparentAddressBlockFilter::decode(request).map(Self::TaddressTxids)
            }
            "GetTaddressTransactions" => {
                TransparentAddressBlockFilter::decode(request).map(Self::TaddressTransactions)
            }
            "GetTaddressBalance" => AddressList::decode(request).map(Self::TaddressBalance),
            "GetAddressUtxos" => GetAddressUtxosArg::decode(request).map(Self::AddressUtxos),
            "GetAddressUtxosStream" => {
                GetAddressUtxosArg::decode(request).map(Self::AddressUtxosStream)
            }
            _ => return None,
        })
    }

    /// Whether [`Self::decode`] answers `method`, before any body is read.
    pub fn knows(method: &str) -> bool {
        Self::decode(method, &[]).is_some()
    }
}

/// An indexer's answer to an [`AddressQuery`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddressAnswer {
    /// The reply messages in order, each with its gRPC length prefix. A unary
    /// method has exactly one.
    Messages(Bytes),
    /// A non-zero gRPC status that is an answer to the request rather than a
    /// failure to reach one. See [`ChainClient::address_query`].
    Status(u16),
}

/// gRPC RESOURCE_EXHAUSTED: the answer to an address query whose reply is over
/// [`MAX_INDEXER_RESPONSE_BYTES`].
const GRPC_RESOURCE_EXHAUSTED: u16 = 8;

/// The gRPC statuses that describe the request, and so answer an
/// [`AddressQuery`] for every endpoint: INVALID_ARGUMENT, NOT_FOUND,
/// FAILED_PRECONDITION and OUT_OF_RANGE. A bad address or block range gets one
/// of these.
fn request_status(code: &str) -> Option<u16> {
    match code {
        "3" | "5" | "9" | "11" => code.parse().ok(),
        _ => None,
    }
}

/// Why a call to an indexer failed. Each variant displays its cause alone, so
/// the flush log's `sample_failure` reads as the cause does.
#[derive(Debug)]
pub enum Error {
    /// No whole reply came back: the dial, TLS, HTTP/2, a budget, or no
    /// indexer able to take the call.
    Transport(BoxError),
    /// The indexer answered with a non-zero gRPC status.
    Status(GrpcStatusError),
    /// A reply came back that is not what the call returns.
    Malformed(String),
    /// The reply is over [`MAX_INDEXER_RESPONSE_BYTES`]. An address query
    /// answers RESOURCE_EXHAUSTED rather than try the next endpoint.
    TooLarge,
}

impl Error {
    fn transport(cause: impl Into<BoxError>) -> Self {
        Self::Transport(cause.into())
    }

    fn malformed(what: impl Into<String>) -> Self {
        Self::Malformed(what.into())
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(cause) => cause.fmt(f),
            Self::Status(status) => status.fmt(f),
            Self::Malformed(what) => f.write_str(what),
            Self::TooLarge => f.write_str("indexer response exceeded the size limit"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Self {
        Self::transport(err)
    }
}

impl From<hyper::Error> for Error {
    fn from(err: hyper::Error) -> Self {
        Self::transport(err)
    }
}

impl From<hyper::http::Error> for Error {
    fn from(err: hyper::http::Error) -> Self {
        Self::transport(err)
    }
}

impl From<prost::DecodeError> for Error {
    fn from(err: prost::DecodeError) -> Self {
        Self::malformed(err.to_string())
    }
}

/// A non-zero gRPC status from an endpoint, kept apart so a caller
/// can tell a real answer (NOT_FOUND on a lookup, INVALID_ARGUMENT on a publish)
/// from a transport failure. Its `Display` is byte-for-byte the string
/// the response reader used to format, so `tip_heights`, which only stringifies errors,
/// is unchanged.
#[derive(Debug)]
pub struct GrpcStatusError {
    /// The `grpc-status` code, as sent.
    pub code: String,
    /// The `grpc-message`, percent-decoded.
    pub message: Option<String>,
}

impl std::fmt::Display for GrpcStatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "grpc-status {}", self.code)?;
        if let Some(message) = &self.message {
            write!(f, ": {message}")?;
        }
        Ok(())
    }
}

/// Whether `err` is a gRPC status that means the indexer rejected a pool.
///
/// `3` is INVALID_ARGUMENT, `12` is UNIMPLEMENTED. lightwalletd and Zaino use
/// one of these when `PoolType::Ironwood` is not a pool they serve. A size
/// limit and a dropped connection are other errors, and the sync retries those
/// with a smaller chunk instead of giving up on the pool.
pub(crate) fn grpc_status_rejects_pool(err: &Error) -> bool {
    matches!(err, Error::Status(status) if matches!(status.code.as_str(), "3" | "12"))
}

/// The outcome of publishing one transaction.
///
/// `AlreadyKnown` and `AlreadyMined` are successes, and saying so explicitly
/// is load-bearing. Every shim submits every migration to every hub, so the second
/// hub's publish is a duplicate by construction. Treating that as an error would make normal
/// operation look like a fault and could drive a re-submission loop, and
/// re-submissions are a fresh timing signal tied to one transaction.
///
/// `Rejected` and `Retryable` are both failures, and the split between them is
/// what the batcher acts on. `Rejected` is a verdict: the indexer read the
/// transaction and refused it. `Retryable` means this endpoint did not deliver
/// one: the connection was refused or reset, TLS or the gRPC call timed out,
/// the endpoint said it was unavailable or overloaded, or it answered something
/// this client could not read. `Anchor` is an unknown anchor.
///
/// `AlreadyMined` names a block. `AlreadyKnown` is every other already-known
/// reply, a mempool among them, and leaves the proofs unburned so a resend can
/// follow an eviction. A unanimous `Anchor` is not yet a burn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Publish {
    Accepted {
        txid: String,
    },
    AlreadyKnown,
    AlreadyMined,
    Rejected {
        reason: String,
    },
    /// A unanimous unknown anchor. Not yet a burn.
    Anchor,
    Retryable {
        reason: String,
    },
}

/// gRPC INVALID_ARGUMENT and FAILED_PRECONDITION: the two statuses under which
/// a non-OK gRPC reply is still a verdict on the transaction rather than a
/// failure to reach one. Every other status is treated as transport (see
/// [`classify_publish_failure`]).
const GRPC_INVALID_ARGUMENT: &str = "3";
const GRPC_FAILED_PRECONDITION: &str = "9";

/// gRPC INTERNAL, which zaino answers every node rejection with.
const GRPC_INTERNAL: &str = "13";

/// The code zcashd and zebrad answer `sendrawtransaction` with when the bytes do
/// not deserialize (`RPC_DESERIALIZATION_ERROR`). lightwalletd relays it as the
/// `SendResponse` code.
const NODE_DESERIALIZATION_ERROR: i32 = -22;

/// What zaino puts in a gRPC INTERNAL message when its node answered
/// [`NODE_DESERIALIZATION_ERROR`]: the `Display` of its `Malformed` rejection
/// (`zaino-source/src/send_raw_transaction.rs`).
const ZAINO_MALFORMED: &str = "malformed transaction:";

/// What zaino puts in a gRPC INTERNAL message before its node's own rejection
/// text: the `Display` of its `Rejected` variant (same file). The text after
/// it is read like a lightwalletd `SendResponse` message.
const ZAINO_REJECTED: &str = "rejected by validator:";

/// A client over one or more indexer endpoints.
pub struct ChainClient {
    endpoints: Vec<SocketAddr>,
    /// Two slots per endpoint, in configured order: one for each receive
    /// window.
    connections: Vec<[tokio::sync::Mutex<Connection>; 2]>,
    /// Each endpoint's last tip answer, in configured order: `None` when the
    /// last poll failed, so that a silent endpoint stops counting.
    tips: Vec<tokio::sync::watch::Sender<Option<u32>>>,
    /// Set once [`Self::spawn_tip_monitors`] keeps `tips` current.
    monitored: AtomicBool,
    /// `None` means plaintext h2c, which is correct only for a test or a
    /// trusted local path. A deployed enclave always sets this.
    tls: Option<Arc<IndexerTls>>,
    /// [`MAX_LOOKUP_AND_QUERY_CALLS`]: one permit per lookup or address query,
    /// held through its indexer calls.
    lookup_and_query_slots: tokio::sync::Semaphore,
    /// Each endpoint's tip from the last [`Self::tip_heights`] round, in
    /// configured order: `None` for one that did not answer. `None` as a whole
    /// before the first round.
    last_tips: std::sync::Mutex<Option<Vec<Option<u32>>>>,
}

impl ChainClient {
    /// How many indexers a batch is published through.
    ///
    /// Read by the flush to decide whether a mixed outcome is explicable. With
    /// several endpoints a partial failure is ordinary; with ONE it is not.
    pub fn endpoint_count(&self) -> usize {
        self.endpoints.len()
    }

    pub fn new(endpoints: Vec<SocketAddr>, tls: Option<IndexerTls>) -> Result<Self, BoxError> {
        if endpoints.is_empty() {
            // Refused at construction rather than at the first flush, when the
            // failure would coincide with transactions being at risk of expiry.
            return Err("at least one indexer endpoint is required".into());
        }
        Ok(Self {
            connections: endpoints.iter().map(|_| Default::default()).collect(),
            tips: endpoints.iter().map(|_| Default::default()).collect(),
            monitored: AtomicBool::new(false),
            endpoints,
            tls: tls.map(Arc::new),
            lookup_and_query_slots: tokio::sync::Semaphore::new(MAX_LOOKUP_AND_QUERY_CALLS),
            last_tips: std::sync::Mutex::new(None),
        })
    }

    /// One of the [`MAX_LOOKUP_AND_QUERY_CALLS`] slots, waited for within
    /// [`RPC_TIMEOUT`]. Each call it covers holds one receive slot on each
    /// indexer it dials.
    async fn lookup_or_query_slot(&self) -> Result<tokio::sync::SemaphorePermit<'_>, Error> {
        tokio::time::timeout(RPC_TIMEOUT, self.lookup_and_query_slots.acquire())
            .await
            .map_err(|_| -> Error {
                Error::transport("no indexer slot came free for a lookup or query")
            })?
            .map_err(|_| Error::transport("the indexer slots are closed"))
    }

    /// Every endpoint's best-chain height, one per endpoint that answered. An
    /// error only when none did.
    ///
    /// All of them, for the tracker to take the MAX of those it trusts
    /// (`TipTracker::observe`). The MAX means an adversary must slow down every
    /// endpoint to slow the flush clock. It favours whoever reports HIGHEST,
    /// though, so the tracker judges each answer before the MAX, and an honest
    /// answer survives beside a dropped one.
    pub async fn tip_heights(&self) -> Result<Vec<u32>, Error> {
        if !self.monitored.load(Ordering::Acquire) {
            join_all((0..self.endpoints.len()).map(|index| self.refresh_tip(index))).await;
        }
        let results: Vec<Option<u32>> = self.tips.iter().map(|tip| *tip.borrow()).collect();
        *self.last_tips.lock().unwrap_or_else(|e| e.into_inner()) = Some(results.clone());
        let heights: Vec<u32> = results.into_iter().flatten().collect();
        if heights.is_empty() {
            return Err(Error::transport("no indexer answered a tip query"));
        }
        Ok(heights)
    }

    /// The endpoints, in configured order, fit to answer an address query: those
    /// whose tip in the last [`Self::tip_heights`] round is at most
    /// [`FRESHNESS_MARGIN`] below `accepted`, the tip the hub's `TipTracker`
    /// accepted, and at most the climb the tracker accepts in one poll above
    /// it. A lagging indexer cannot hand a wallet stale balances or UTXOs, an
    /// indexer that saw new blocks first stays in, and one whose tip the
    /// tracker would refuse, far ahead, cannot push the honest ones out. An
    /// endpoint that did not answer that round is left out, and none is fit
    /// while the accepted tip is stale (`None`). Every endpoint before the
    /// first round.
    fn fresh_endpoints(&self, accepted: Option<u32>) -> Vec<SocketAddr> {
        let last = self.last_tips.lock().unwrap_or_else(|e| e.into_inner());
        let Some(tips) = last.as_ref() else {
            return self.endpoints.clone();
        };
        let Some(accepted) = accepted else {
            return Vec::new();
        };
        let ahead = crate::tip_guard::max_new_blocks(crate::batcher::POLL_INTERVAL);
        let near = accepted.saturating_sub(FRESHNESS_MARGIN)..=accepted.saturating_add(ahead);
        self.endpoints
            .iter()
            .zip(tips)
            .filter(|(_, tip)| tip.is_some_and(|tip| near.contains(&tip)))
            .map(|(addr, _)| *addr)
            .collect()
    }

    /// The configured endpoints, in order, for a caller that reads each one on
    /// its own ([`crate::spent`]).
    pub fn endpoints(&self) -> &[SocketAddr] {
        &self.endpoints
    }

    /// The TLS client every call uses, for the TLS probe task. `None` on a
    /// plaintext chain.
    pub fn tls(&self) -> Option<&Arc<IndexerTls>> {
        self.tls.as_ref()
    }

    /// One endpoint's best-chain height.
    pub async fn tip_height_of(&self, addr: SocketAddr) -> Result<u32, Error> {
        let index = self
            .endpoints
            .iter()
            .position(|endpoint| *endpoint == addr)
            .ok_or_else(|| Error::transport(format!("{addr} is not a configured indexer")))?;
        if !self.monitored.load(Ordering::Acquire) {
            self.refresh_tip(index).await;
        }
        let tip = *self.tips[index].borrow();
        tip.ok_or_else(|| Error::transport("the last tip query failed"))
    }

    /// Poll each indexer's tip every [`TIP_POLL_INTERVAL`] from now on. Until
    /// this is called, each read of a tip queries the indexer itself.
    pub fn spawn_tip_monitors(self: &Arc<Self>) {
        self.monitored.store(true, Ordering::Release);
        for index in 0..self.endpoints.len() {
            let chain = self.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(TIP_POLL_INTERVAL).await;
                    chain.refresh_tip(index).await;
                }
            });
        }
    }

    /// Ask one indexer for its tip and publish the answer.
    async fn refresh_tip(&self, index: usize) {
        let addr = self.endpoints[index];
        let tip = self
            .unary::<_, BlockId>(addr, GET_LATEST_BLOCK, ChainSpec {})
            .await
            .and_then(|block| {
                // Checked, not `as`: a wrapped u64 is still a height, just a wrong one.
                u32::try_from(block.height).map_err(|_| -> Error {
                    Error::malformed(format!(
                        "indexer reported height {} beyond u32",
                        block.height
                    ))
                })
            });
        let tip = tip
            .inspect_err(|err| tracing::debug!(%addr, %err, "tip query failed"))
            .ok();
        self.tips[index].send_replace(tip);
    }

    /// The nullifiers of `pools` in blocks `start..=end` as one endpoint
    /// reports them, one entry per block it returned, in height order.
    ///
    /// `pools` holds `Sapling`, `Orchard`, `Ironwood`, or a combination: the
    /// pools whose nullifiers say whether the chain already has a proven-lane
    /// transaction. The request filters to them. Sapling spends and Orchard
    /// actions come back in [`HeightNullifiers::shielded`], in that order, and
    /// only when `pools` names that pool. Ironwood actions come back in
    /// [`HeightNullifiers::ironwood`], and only when `pools` names Ironwood.
    /// A server that ignores the filter still has the unrequested pools
    /// skipped here.
    pub async fn nullifiers(
        &self,
        addr: SocketAddr,
        start: u32,
        end: u32,
        pools: &[PoolType],
    ) -> Result<Vec<(u32, HeightNullifiers)>, Error> {
        let range = BlockRange {
            start: Some(BlockId {
                height: u64::from(start),
                hash: Vec::new(),
            }),
            end: Some(BlockId {
                height: u64::from(end),
                hash: Vec::new(),
            }),
            pool_types: pools.iter().map(|pool| *pool as i32).collect(),
        };
        let body = self.call(addr, GET_BLOCK_RANGE_NULLIFIERS, range).await?;
        nullifiers_of(&unframe_all::<CompactBlock>(&body)?, start, end, pools)
    }

    /// Publish one raw transaction to every configured endpoint.
    pub async fn broadcast(&self, tx_bytes: &[u8]) -> Publish {
        // Concurrent, not sequential. A flush publishes k transactions across n
        // endpoints with a 10 s per-call ceiling; done in sequence, one hung
        // endpoint pushes the total past a block interval, which would
        // reintroduce the very ordering the shuffle exists to remove.
        let calls = self.endpoints.iter().map(|addr| self.send(*addr, tx_bytes));
        best_of(join_all(calls).await)
    }

    /// Publish a whole flushed batch, every transaction to every endpoint,
    /// concurrently.
    ///
    /// Simultaneity is the property: the batch is the anonymity set only if its
    /// members hit the network together. Publishing them one after another would
    /// re-expose exactly the arrival ordering the shuffle just destroyed, so the
    /// (transaction x endpoint) product is issued concurrently and the verdicts
    /// are positional, one per input transaction.
    ///
    /// Concurrency is bounded, though, because "all at once" and "unbounded" are
    /// not the same requirement. Each in-flight publish dials its own connection,
    /// so an unbounded product exhausts file descriptors before it finishes, and
    /// a flush that dies of fd exhaustion publishes nothing at all. The bound is
    /// chosen so it does not weaken the property: what the anonymity set needs is
    /// that the batch lands in the same BLOCK, not the same microsecond, and
    /// `MAX_PUBLISHES_IN_FLIGHT` transactions clear in well under a second
    /// against a healthy indexer -- against a whole queue at its entry cap, still
    /// far inside one block interval, let alone the flush interval.
    ///
    /// Each endpoint moves through the batch in a window of its own. A shared
    /// window moves on only when every endpoint has answered its calls, so one
    /// hung endpoint holds each window for the full `RPC_TIMEOUT`: a 112-member
    /// batch reaches the healthy endpoints over 5 such steps, about 40 s, which
    /// spreads the batch across blocks. With a window per endpoint, a hung
    /// endpoint delays only its own calls. The verdicts still wait for every
    /// endpoint, because `best_of` folds one verdict per endpoint.
    ///
    /// `buffered`, not `buffer_unordered`: the verdicts are positional and the
    /// caller zips them against the batch by index.
    pub async fn broadcast_batch(&self, txs: &[Vec<u8>]) -> Vec<Publish> {
        // Collected into a `Vec` before streaming, not mapped lazily. A lazy
        // `iter().map(|tx| self.send(addr, tx))` makes the stream's item type
        // borrow `self` under a higher-ranked lifetime, and the resulting future
        // fails `tokio::spawn`'s `Send` bound ("implementation of `Send` is not
        // general enough") at the CALLER, several layers away. Collecting first
        // pins one concrete lifetime and keeps the error where it belongs.
        let windows: Vec<_> = self
            .endpoints
            .iter()
            .map(|addr| {
                let calls: Vec<_> = txs.iter().map(|tx| self.send(*addr, tx)).collect();
                futures_util::stream::iter(calls)
                    .buffered(MAX_PUBLISHES_IN_FLIGHT)
                    .collect::<Vec<_>>()
            })
            .collect();
        let mut per_endpoint: Vec<_> = join_all(windows)
            .await
            .into_iter()
            .map(Vec::into_iter)
            .collect();
        txs.iter()
            .map(|_| best_of(per_endpoint.iter_mut().filter_map(Iterator::next).collect()))
            .collect()
    }

    /// One endpoint's verdict on one raw transaction.
    async fn send(&self, addr: SocketAddr, tx_bytes: &[u8]) -> Publish {
        let raw = RawTransaction {
            data: tx_bytes.to_vec().into(),
            height: 0,
        };
        match self
            .unary::<_, SendResponse>(addr, SEND_TRANSACTION, raw)
            .await
        {
            Ok(resp) => classify_send_response(&resp),
            Err(err) => classify_publish_failure(&err),
        }
    }

    /// Fetch one transaction by the wallet's `TxFilter.hash` bytes.
    ///
    /// The bytes are passed through unmodified (the indexer reverses them to a
    /// display txid itself, exactly as it would for a wallet talking to it
    /// directly), so behaviour is identical to a direct query by construction.
    /// Queried against every endpoint concurrently, folded like `broadcast`: any
    /// `Found` wins, `NotFound` only if every endpoint that answered said so, and
    /// an error only if none answered. A single endpoint returning NOT_FOUND does
    /// not mask another that has the transaction. An OK answer with no body, at
    /// any height, counts as that endpoint failing, not as `Found`. The whole
    /// lookup, the slot wait included, runs within [`LOOKUP_BUDGET`].
    pub async fn get_transaction(&self, wire_hash: &[u8]) -> Result<TxLookup, Error> {
        tokio::time::timeout(LOOKUP_BUDGET, self.lookup_in_slot(wire_hash))
            .await
            .map_err(|_| -> Error { Error::transport("transaction lookup exceeded its budget") })?
    }

    /// [`Self::get_transaction`] without its budget.
    async fn lookup_in_slot(&self, wire_hash: &[u8]) -> Result<TxLookup, Error> {
        let _slot = self.lookup_or_query_slot().await?;
        let calls = self.endpoints.iter().map(|addr| {
            let filter = TxFilter {
                block: None,
                index: 0,
                hash: wire_hash.to_vec(),
            };
            async move {
                match self
                    .unary::<_, RawTransaction>(*addr, GET_TRANSACTION, filter)
                    .await
                {
                    // Found with no bytes is the hub's own queue-hit reply, and
                    // only the queue may say it. An indexer that answers OK with
                    // nothing in it has not answered.
                    Ok(raw) if raw.data.is_empty() => Err(Error::malformed(
                        "an indexer answered a lookup with an empty transaction",
                    )),
                    Ok(raw) => Ok(TxLookup::Found {
                        // `RawTransaction.data` is `Bytes` (see proto/gen);
                        // copy it out because `TxLookup` feeds `Zeroizing`, which
                        // needs a buffer it owns exclusively.
                        data: raw.data.to_vec(),
                        height: raw.height,
                    }),
                    // NOT_FOUND is a real answer, not a fault; anything else is a
                    // transport or protocol failure the caller must surface as 502.
                    Err(Error::Status(status)) if status.code == GRPC_NOT_FOUND => {
                        Ok(TxLookup::NotFound)
                    }
                    Err(err) => Err(err),
                }
            }
        });

        let mut saw_not_found = false;
        let mut last_error: Option<Error> = None;
        for outcome in join_all(calls).await {
            match outcome {
                Ok(found @ TxLookup::Found { .. }) => return Ok(found),
                Ok(TxLookup::NotFound) => saw_not_found = true,
                Err(err) => last_error = Some(err),
            }
        }

        if saw_not_found {
            Ok(TxLookup::NotFound)
        } else {
            Err(last_error.unwrap_or_else(|| Error::transport("no indexer answered the lookup")))
        }
    }

    /// Answer `query` from the first endpoint, in configured order, that
    /// answers it, within [`ADDRESS_QUERY_BUDGET`].
    ///
    /// An answer is a reply whose messages decode as the method's reply type
    /// (exactly one for a unary method), a status from [`request_status`], or a
    /// reply over [`MAX_INDEXER_RESPONSE_BYTES`] as RESOURCE_EXHAUSTED. Any
    /// other failure moves on to the next endpoint, and the result is an error
    /// only if no endpoint answered.
    ///
    /// One endpoint at a time, unlike [`Self::get_transaction`]: wallets send
    /// these queries on every sync, and each call holds one of the indexer's
    /// receive slots, which the flush's publishes also use.
    pub async fn address_query(
        &self,
        query: &AddressQuery,
        accepted_tip: impl Fn() -> Option<u32>,
    ) -> Result<AddressAnswer, Error> {
        if self.fresh_endpoints(accepted_tip()).is_empty() {
            return Err(Error::transport("no indexer has a current tip"));
        }
        let tries = async {
            let _slot = self.lookup_or_query_slot().await?;
            // The tip can go stale during the wait for a slot, so the
            // endpoints are chosen again once the slot is held.
            let fresh = self.fresh_endpoints(accepted_tip());
            if fresh.is_empty() {
                return Err(Error::transport("no indexer has a current tip"));
            }
            let mut last_error: Option<Error> = None;
            for addr in &fresh {
                let reply = match query {
                    AddressQuery::TaddressTxids(filter) => self
                        .call_streaming(*addr, GET_TADDRESS_TXIDS, filter.clone())
                        .await
                        .and_then(checked::<RawTransaction>(false)),
                    AddressQuery::TaddressTransactions(filter) => self
                        .call_streaming(*addr, GET_TADDRESS_TRANSACTIONS, filter.clone())
                        .await
                        .and_then(checked::<RawTransaction>(false)),
                    AddressQuery::TaddressBalance(list) => self
                        .call(*addr, GET_TADDRESS_BALANCE, list.clone())
                        .await
                        .and_then(checked::<Balance>(true)),
                    AddressQuery::AddressUtxos(arg) => self
                        .call(*addr, GET_ADDRESS_UTXOS, arg.clone())
                        .await
                        .and_then(checked::<GetAddressUtxosReplyList>(true)),
                    AddressQuery::AddressUtxosStream(arg) => self
                        .call_streaming(*addr, GET_ADDRESS_UTXOS_STREAM, arg.clone())
                        .await
                        .and_then(checked::<GetAddressUtxosReply>(false)),
                };
                match reply {
                    Ok(body) => return Ok(AddressAnswer::Messages(body)),
                    Err(Error::TooLarge) => {
                        return Ok(AddressAnswer::Status(GRPC_RESOURCE_EXHAUSTED))
                    }
                    Err(err) => {
                        let answer = match &err {
                            Error::Status(status) => request_status(&status.code),
                            _ => None,
                        };
                        if let Some(code) = answer {
                            return Ok(AddressAnswer::Status(code));
                        }
                        last_error = Some(err);
                    }
                }
            }
            Err(last_error
                .unwrap_or_else(|| Error::transport("no indexer answered the address query")))
        };
        tokio::time::timeout(ADDRESS_QUERY_BUDGET, tries)
            .await
            .map_err(|_| -> Error { Error::transport("address query exceeded its budget") })?
    }

    /// One unary gRPC call: dial, optionally wrap in TLS, frame, send, unframe.
    async fn unary<Req, Resp>(
        &self,
        addr: SocketAddr,
        path: &str,
        message: Req,
    ) -> Result<Resp, Error>
    where
        Req: Message,
        Resp: Message + Default,
    {
        unframe(&self.call(addr, path, message).await?)
    }

    /// One gRPC call, returning the response body with its frames still on. A
    /// reply with no `grpc-status` counts as OK.
    async fn call<Req: Message>(
        &self,
        addr: SocketAddr,
        path: &str,
        message: Req,
    ) -> Result<Bytes, Error> {
        self.call_with(addr, path, message, false).await
    }

    /// One server-streaming call. Its reply must end with a `grpc-status`:
    /// without one, a stream cut short would read as a complete answer.
    async fn call_streaming<Req: Message>(
        &self,
        addr: SocketAddr,
        path: &str,
        message: Req,
    ) -> Result<Bytes, Error> {
        self.call_with(addr, path, message, true).await
    }

    async fn call_with<Req: Message>(
        &self,
        addr: SocketAddr,
        path: &str,
        message: Req,
        require_status: bool,
    ) -> Result<Bytes, Error> {
        // ONE deadline over the whole call -- connect, TLS handshake, h2
        // handshake, request, and body -- not a timer on the connect alone.
        // Before this only TcpStream::connect was inside RPC_TIMEOUT; the TLS
        // handshake (a bare tokio-rustls await with no timeout of its own) and
        // the h2 handshake were not, so an endpoint that ACKed the TCP connect
        // and then went silent before ServerHello hung this future forever. And
        // this future is awaited INLINE by the flush cadence and by tip_heights,
        // so one such endpoint stopped every future flush; once the tip went
        // stale, is_stale() refused every submission as TipStale. Worse after the
        // requeue-on-transport-failure change: a hung flush never returns, so
        // nothing requeues either. The whole call now fails closed inside the
        // budget, which is what "per-call budget" was always meant to mean.
        let mut used = None;
        match tokio::time::timeout(
            RPC_TIMEOUT,
            self.call_inner(addr, path, message, require_status, &mut used),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => {
                // It may be dead without the keepalive having noticed yet, so
                // the next call dials afresh. Calls already on it carry on.
                if let Some(generation) = used {
                    self.discard(addr, path, generation).await;
                }
                Err(Error::transport(format!(
                    "{path} to {addr} exceeded the {RPC_TIMEOUT:?} call budget"
                )))
            }
        }
    }

    /// The body of [`Self::call`], without the deadline; kept separate so the
    /// deadline wraps EVERY await below, including the handshakes. `used` is set
    /// to the connection the request went out on.
    async fn call_inner<Req: Message>(
        &self,
        addr: SocketAddr,
        path: &str,
        message: Req,
        require_status: bool,
        used: &mut Option<u64>,
    ) -> Result<Bytes, Error> {
        // The :authority is the VERIFIED NAME, not the dialled address. Any
        // ingress in front of the indexer routes on it, so an address here
        // matches no host rule and answers 404 over a healthy connection.
        let authority = match &self.tls {
            Some(tls) => tls.authority().to_owned(),
            None => addr.to_string(),
        };

        let request = hyper::Request::builder()
            .method("POST")
            .uri(format!("http://{authority}{path}"))
            .header(hyper::header::CONTENT_TYPE, "application/grpc")
            .header("te", "trailers")
            .body(Full::new(frame(&message)))?;

        let (mut sender, generation, reused) = self.connection(addr, path).await?;
        *used = Some(generation);
        let response = match sender.send_request(request.clone()).await {
            Ok(response) => response,
            // A connection kept from an earlier call may have been closed while
            // it sat idle. No response arrived, so try once on a fresh one. Every
            // call here is safe to repeat: the indexer answers a second
            // `SendTransaction` as already known.
            Err(_) if reused => {
                self.discard(addr, path, generation).await;
                let (mut sender, generation, _) = self.connection(addr, path).await?;
                *used = Some(generation);
                sender.send_request(request).await?
            }
            Err(err) => return Err(err.into()),
        };
        read_response(response, require_status).await
    }

    /// The connection to `addr` for calls to `path`, dialled if there is none or it has closed, with
    /// its generation and whether an earlier call made it. The lock is held
    /// across the dial, so that concurrent calls share one dial.
    async fn connection(&self, addr: SocketAddr, path: &str) -> Result<(Sender, u64, bool), Error> {
        let (slot, window) = self.slot(addr, path)?;
        let mut connection = slot.lock().await;
        if let Some(sender) = &connection.sender {
            if !sender.is_closed() {
                return Ok((sender.clone(), connection.generation, true));
            }
        }
        let stream = TcpStream::connect(addr).await?;
        stream.set_nodelay(true)?;
        let sender = match &self.tls {
            Some(tls) => {
                handshake(
                    tls.connect(addr, stream).await.map_err(Error::Transport)?,
                    window,
                )
                .await?
            }
            None => handshake(stream, window).await?,
        };
        connection.generation += 1;
        connection.sender = Some(sender.clone());
        Ok((sender, connection.generation, false))
    }

    /// Drop the connection of this generation, unless a newer one replaced it.
    async fn discard(&self, addr: SocketAddr, path: &str, generation: u64) {
        if let Ok((slot, _)) = self.slot(addr, path) {
            let mut connection = slot.lock().await;
            if connection.generation == generation {
                connection.sender = None;
            }
        }
    }

    /// The slot for calls to `path` on `addr`, and its receive window.
    fn slot(
        &self,
        addr: SocketAddr,
        path: &str,
    ) -> Result<(&tokio::sync::Mutex<Connection>, u32), Error> {
        let index = self
            .endpoints
            .iter()
            .position(|endpoint| *endpoint == addr)
            .ok_or_else(|| Error::transport(format!("{addr} is not a configured indexer")))?;
        let [small, large] = &self.connections[index];
        Ok(match path {
            GET_BLOCK_RANGE_NULLIFIERS
            | GET_TRANSACTION
            | GET_TADDRESS_TXIDS
            | GET_TADDRESS_TRANSACTIONS => (large, LARGE_REPLY_RECEIVE_WINDOW),
            _ => (small, INDEXER_RECEIVE_WINDOW),
        })
    }
}

/// The request half of an HTTP/2 connection.
type Sender = http2::SendRequest<Full<Bytes>>;

/// One of an endpoint's connections, shared by the calls that use its window.
#[derive(Default)]
struct Connection {
    sender: Option<Sender>,
    /// Counts the dials, to tell a connection from the one that replaced it.
    generation: u64,
}

/// Start HTTP/2 on an already-connected stream, TLS or not.
async fn handshake<IO>(stream: IO, window: u32) -> Result<Sender, Error>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sender, conn) = http2::Builder::new(TokioExecutor::new())
        .timer(TokioTimer::new())
        .keep_alive_interval(KEEPALIVE_INTERVAL)
        .keep_alive_timeout(KEEPALIVE_TIMEOUT)
        .keep_alive_while_idle(true)
        .initial_stream_window_size(window)
        .initial_connection_window_size(window)
        .handshake(TokioIo::new(stream))
        .await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(sender)
}

/// Read one call's response.
///
/// Returns the response body only after checking `grpc-status`, so a call that
/// failed at the gRPC layer is an `Err` here rather than an empty success.
async fn read_response(
    response: hyper::Response<hyper::body::Incoming>,
    require_status: bool,
) -> Result<Bytes, Error> {
    // A gRPC error can arrive in the HEADERS (a trailers-only response) or in
    // the trailers after the body. Capture the header form before consuming the
    // body, because collecting it discards the parts.
    let header_status = response
        .headers()
        .get("grpc-status")
        .and_then(|value| value.to_str().ok())
        .map(|value| value.to_owned());
    let header_message = response
        .headers()
        .get("grpc-message")
        .and_then(|value| value.to_str().ok())
        .map(|value| value.to_owned());

    // Each DATA frame is copied into one buffer as it arrives. A received
    // frame shares the connection's read buffer, so holding it would keep that
    // whole buffer alive: an indexer that sends 1-byte frames would make each
    // byte of the body cost a read buffer of hub memory.
    let mut incoming = response.into_body();
    let mut buffer: Vec<u8> = Vec::new();
    let mut trailers = None;
    while let Some(frame) = incoming.frame().await {
        match frame?.into_data() {
            Ok(data) => {
                let needed = buffer.len().saturating_add(data.len());
                if needed > MAX_INDEXER_RESPONSE_BYTES {
                    return Err(Error::TooLarge);
                }
                // Double the buffer, but never past the limit.
                if needed > buffer.capacity() {
                    let target = (2 * buffer.capacity()).clamp(needed, MAX_INDEXER_RESPONSE_BYTES);
                    buffer.reserve_exact(target - buffer.len());
                }
                buffer.extend_from_slice(&data);
            }
            Err(frame) => {
                if let Ok(map) = frame.into_trailers() {
                    trailers = Some(map);
                }
            }
        }
    }
    let body = Bytes::from(buffer);

    let trailer_status = trailers
        .as_ref()
        .and_then(|map| map.get("grpc-status"))
        .and_then(|value| value.to_str().ok())
        .map(|value| value.to_owned());
    // A stream must end with its status. A status in the headers stands for it
    // only on a trailers-only reply, which carries no body and no trailers.
    let trailers_only = body.is_empty() && trailers.is_none();
    if require_status && trailer_status.is_none() && !(trailers_only && header_status.is_some()) {
        return Err(Error::malformed(
            "a streaming reply ended without a grpc-status",
        ));
    }
    let status = trailer_status.or(header_status);
    // Percent-encoded on the wire, so a space arrives as `%20`. Decoded here so
    // the publish classifier reads the indexer's words.
    let message = trailers
        .as_ref()
        .and_then(|map| map.get("grpc-message"))
        .and_then(|value| value.to_str().ok())
        .map(|value| value.to_owned())
        .or(header_message)
        .map(|value| percent_decode_str(&value).decode_utf8_lossy().into_owned());

    match status.as_deref() {
        // Absent is tolerated: some servers omit it on a successful unary reply.
        None | Some("0") => Ok(body),
        // Typed so a lookup can distinguish NOT_FOUND from a transport fault. The
        // Display of this error is the same string this arm used to build.
        Some(code) => Err(Error::Status(GrpcStatusError {
            code: code.to_owned(),
            message,
        })),
    }
}

/// Wrap a protobuf message in the gRPC length prefix.
fn frame<M: Message>(message: &M) -> Bytes {
    let encoded = message.encode_to_vec();
    let mut framed = BytesMut::with_capacity(GRPC_PREFIX_LEN + encoded.len());
    framed.extend_from_slice(&[0]); // not compressed
    framed.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
    framed.extend_from_slice(&encoded);
    framed.freeze()
}

/// Strip the gRPC length prefix and decode the message.
fn unframe<M: Message + Default>(body: &[u8]) -> Result<M, Error> {
    if body.len() < GRPC_PREFIX_LEN {
        return Err(Error::malformed(
            "gRPC response shorter than its frame header",
        ));
    }
    if body[0] != 0 {
        // The hub never advertises compression, so a compressed reply means the
        // peer ignored that. Refuse rather than guess at an encoding.
        return Err(Error::malformed(
            "gRPC response is compressed, which was not negotiated",
        ));
    }
    let declared = u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
    let message = GRPC_PREFIX_LEN
        .checked_add(declared)
        .and_then(|end| body.get(GRPC_PREFIX_LEN..end))
        .ok_or_else(|| -> Error { Error::malformed("gRPC frame length overruns the body") })?;
    Ok(M::decode(message)?)
}

/// A check that a reply body holds messages of type `M`, exactly one when
/// `unary`, and that passes the body on unchanged. Each message is decoded and
/// dropped in turn, so a reply of many small frames holds one at a time.
fn checked<M: Message + Default>(unary: bool) -> impl FnOnce(Bytes) -> Result<Bytes, Error> {
    move |body| {
        let count = for_each_frame::<M>(&body, |seen, _| {
            if unary && seen > 1 {
                return Err(Error::malformed(
                    "a unary reply carried more than one message",
                ));
            }
            Ok(())
        })?;
        if unary && count != 1 {
            return Err(Error::malformed(format!(
                "a unary reply carried {count} messages"
            )));
        }
        Ok(body)
    }
}

/// Every message of a server-streaming response body, in order.
fn unframe_all<M: Message + Default>(body: &[u8]) -> Result<Vec<M>, Error> {
    let mut messages = Vec::new();
    for_each_frame(body, |_, message| {
        messages.push(message);
        Ok(())
    })?;
    Ok(messages)
}

/// Decode the messages of a server-streaming response body in order, hand each
/// to `each` with its position from 1, and return how many there were.
fn for_each_frame<M: Message + Default>(
    mut body: &[u8],
    mut each: impl FnMut(usize, M) -> Result<(), Error>,
) -> Result<usize, Error> {
    let mut seen = 0;
    while !body.is_empty() {
        if body.len() < GRPC_PREFIX_LEN {
            return Err(Error::malformed("gRPC response ends inside a frame header"));
        }
        let declared = u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
        let end = GRPC_PREFIX_LEN
            .checked_add(declared)
            .filter(|end| *end <= body.len())
            .ok_or_else(|| -> Error { Error::malformed("gRPC frame length overruns the body") })?;
        seen += 1;
        each(seen, unframe(&body[..end])?)?;
        body = &body[end..];
    }
    Ok(seen)
}

/// Nullifiers of one height, split so Ironwood never joins the Orchard set.
///
/// [`Self::shielded`] is Sapling spends, then Orchard actions. [`Self::ironwood`]
/// is Ironwood actions. A pool that was not requested contributes an empty vec.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeightNullifiers {
    /// Sapling spend nullifiers, then Orchard action nullifiers.
    pub shielded: Vec<[u8; 32]>,
    /// Ironwood action nullifiers.
    pub ironwood: Vec<[u8; 32]>,
}

impl HeightNullifiers {
    /// Sapling and Orchard nullifiers. The Ironwood list is empty.
    pub fn shielded(shielded: Vec<[u8; 32]>) -> Self {
        Self {
            shielded,
            ironwood: Vec::new(),
        }
    }

    /// Ironwood nullifiers. The shielded list is empty.
    pub fn ironwood(ironwood: Vec<[u8; 32]>) -> Self {
        Self {
            shielded: Vec::new(),
            ironwood,
        }
    }
}

/// The nullifiers of `pools` in `blocks`, checked against the range they
/// answer. Sapling spend nullifiers, then Orchard action nullifiers, are the
/// shielded list, and only when `pools` names that pool. Ironwood action
/// nullifiers are the ironwood list, and only when `pools` names Ironwood.
///
/// Refused whole unless it holds exactly one block per height of `start..=end`,
/// in order, each with 32-byte nullifiers and at most the spends and actions a
/// block can hold. lightwalletd and zaino send every block of the range, empty ones too,
/// and fail a range above their tip. Recording part of an answer would be
/// guessing, and a later read resumes above `end`.
fn nullifiers_of(
    blocks: &[CompactBlock],
    start: u32,
    end: u32,
    pools: &[PoolType],
) -> Result<Vec<(u32, HeightNullifiers)>, Error> {
    let sapling = pools.contains(&PoolType::Sapling);
    let orchard = pools.contains(&PoolType::Orchard);
    let ironwood = pools.contains(&PoolType::Ironwood);
    let mut out: Vec<(u32, HeightNullifiers)> = Vec::with_capacity(blocks.len());
    for block in blocks {
        let height = u32::try_from(block.height)
            .ok()
            .filter(|height| (start..=end).contains(height))
            .ok_or_else(|| -> Error {
                Error::malformed(format!(
                    "indexer returned block {} for {start}..={end}",
                    block.height
                ))
            })?;
        let expected = out.last().map_or(start, |(last, _)| last.saturating_add(1));
        if height != expected {
            return Err(Error::malformed(format!(
                "indexer returned block {height} where {expected} was due"
            )));
        }
        let spends = block
            .vtx
            .iter()
            .flat_map(|tx| &tx.spends)
            .filter(|_| sapling);
        if spends.clone().count() > MAX_SAPLING_SPENDS_PER_BLOCK {
            return Err(Error::malformed(format!(
                "indexer returned too many Sapling spends at {height}"
            )));
        }
        let actions = block
            .vtx
            .iter()
            .flat_map(|tx| &tx.actions)
            .filter(|_| orchard);
        if actions.clone().count() > MAX_ORCHARD_ACTIONS_PER_BLOCK {
            return Err(Error::malformed(format!(
                "indexer returned too many Orchard actions at {height}"
            )));
        }
        let ironwood_actions = block
            .vtx
            .iter()
            .flat_map(|tx| &tx.ironwood_actions)
            .filter(|_| ironwood);
        if ironwood_actions.clone().count() > MAX_ORCHARD_ACTIONS_PER_BLOCK {
            return Err(Error::malformed(format!(
                "indexer returned too many Ironwood actions at {height}"
            )));
        }
        let shielded = spends
            .map(|spend| {
                <[u8; 32]>::try_from(spend.nf.as_slice()).map_err(|_| -> Error {
                    Error::malformed("a Sapling nullifier is not 32 bytes")
                })
            })
            .chain(actions.map(|action| {
                <[u8; 32]>::try_from(action.nullifier.as_slice()).map_err(|_| -> Error {
                    Error::malformed("an Orchard nullifier is not 32 bytes")
                })
            }))
            .collect::<Result<Vec<_>, _>>()?;
        let ironwood_nullifiers = ironwood_actions
            .map(|action| {
                <[u8; 32]>::try_from(action.nullifier.as_slice()).map_err(|_| -> Error {
                    Error::malformed("an Ironwood nullifier is not 32 bytes")
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        out.push((
            height,
            HeightNullifiers {
                shielded,
                ironwood: ironwood_nullifiers,
            },
        ));
    }
    if out.last().map(|(last, _)| *last) != Some(end) {
        return Err(Error::malformed(format!(
            "indexer reply stopped short of {end}"
        )));
    }
    Ok(out)
}

/// Map a `SendResponse` onto [`Publish`].
///
/// lightwalletd's convention, which zaino follows: `error_code == 0` means
/// success and `error_message` carries the txid. A non-zero code carries the
/// node's rejection, read by [`classify_publish_error`].
///
/// A node that could not deserialize the bytes has judged them: the bytes stay
/// unreadable at every later flush. Retrying that answer let one burst of junk,
/// which has no expiry, hold the queue's entry cap for `MAX_REQUEUE_ATTEMPTS`
/// more flushes and reach every indexer that many more times. A node too old to
/// read a new transaction version answers the same, and a few more flushes do
/// not upgrade it.
fn classify_send_response(resp: &SendResponse) -> Publish {
    if resp.error_code == 0 {
        return Publish::Accepted {
            txid: resp.error_message.clone(),
        };
    }
    if resp.error_code == NODE_DESERIALIZATION_ERROR {
        return Publish::Rejected {
            reason: resp.error_message.clone(),
        };
    }
    classify_publish_error(&resp.error_message)
}

/// Reason on a split [`Publish::Retryable`] that had no transport reason.
pub(crate) const SPLIT_VERDICT: &str = "split verdict";

/// Reason on a [`Publish::Retryable`] for a node message this client does not
/// read. A [`Publish::Retryable`] reason is logged, so it is a fixed string or a
/// gRPC status code, and never text a node or an indexer sent.
const UNRECOGNISED_NODE_RESPONSE: &str = "unrecognised node response";

/// Fold one verdict per configured endpoint into the verdict for the transaction.
///
/// `broadcast` and `broadcast_batch` pass one verdict per endpoint. A failed call
/// is [`Publish::Retryable`]. There is no absent slot.
///
/// Any [`Publish::Accepted`] wins. Otherwise any [`Publish::AlreadyKnown`] wins.
/// Otherwise a burn is every verdict [`Publish::AlreadyMined`] or
/// [`Publish::Rejected`]: [`Publish::AlreadyMined`] if any of them is, otherwise
/// one [`Publish::Rejected`]. Otherwise a unanimous [`Publish::Anchor`] stays
/// [`Publish::Anchor`]. Anything else is [`Publish::Retryable`]. An empty vec is
/// [`Publish::Rejected`] with reason `no endpoints configured`. A split
/// [`Publish::Retryable`] keeps a transport reason when an endpoint returned
/// one, and never a [`Publish::Rejected`] reason.
fn best_of(outcomes: Vec<Publish>) -> Publish {
    if outcomes.is_empty() {
        return Publish::Rejected {
            reason: "no endpoints configured".into(),
        };
    }
    if let Some(accepted) = outcomes
        .iter()
        .find(|outcome| matches!(outcome, Publish::Accepted { .. }))
    {
        return accepted.clone();
    }
    if outcomes
        .iter()
        .any(|outcome| matches!(outcome, Publish::AlreadyKnown))
    {
        return Publish::AlreadyKnown;
    }
    if outcomes
        .iter()
        .all(|outcome| matches!(outcome, Publish::AlreadyMined | Publish::Rejected { .. }))
    {
        let mut rejected = None;
        for outcome in outcomes {
            if matches!(outcome, Publish::AlreadyMined) {
                return Publish::AlreadyMined;
            }
            if rejected.is_none() {
                rejected = Some(outcome);
            }
        }
        return rejected.unwrap_or(Publish::AlreadyMined);
    }
    if outcomes
        .iter()
        .all(|outcome| matches!(outcome, Publish::Anchor))
    {
        return Publish::Anchor;
    }
    Publish::Retryable {
        reason: outcomes
            .iter()
            .find_map(|outcome| match outcome {
                Publish::Retryable { reason } => Some(reason.clone()),
                _ => None,
            })
            .unwrap_or_else(|| SPLIT_VERDICT.into()),
    }
}

/// Map a failed `SendTransaction` call (no `SendResponse` came back) onto
/// [`Publish`].
///
/// This is the seam between "the indexer judged the transaction" and "the
/// indexer was never really asked", and the batcher's requeue depends on it
/// being drawn honestly. INVALID_ARGUMENT and FAILED_PRECONDITION are verdicts
/// here: they are what a gRPC service returns when it read the request and
/// refuses its content. So is an INTERNAL carrying zaino's `Malformed`
/// rejection, its relay of the node's deserialization failure (see
/// [`classify_send_response`]). Everything else, a refused or reset connection,
/// a TLS failure, the call timeout, UNAVAILABLE, DEADLINE_EXCEEDED,
/// RESOURCE_EXHAUSTED, an unframeable reply, is a failure to obtain a verdict,
/// and is classed retryable on purpose even where it might be permanent (an
/// UNIMPLEMENTED or UNAUTHENTICATED endpoint): re-offering an entry costs one
/// call per flush until its expiry or `MAX_REQUEUE_ATTEMPTS`, while dropping a
/// valid migration on a misread error is unrecoverable, because the shim has
/// already told the wallet it was sent.
fn classify_publish_failure(err: &Error) -> Publish {
    let reason = err.to_string();
    let status = match err {
        Error::Status(status) => Some(status),
        _ => None,
    };
    match status {
        Some(status)
            if status.code == GRPC_INVALID_ARGUMENT || status.code == GRPC_FAILED_PRECONDITION =>
        {
            Publish::Rejected { reason }
        }
        Some(status)
            if status.code == GRPC_INTERNAL
                && status
                    .message
                    .as_deref()
                    .is_some_and(|message| message.contains(ZAINO_MALFORMED)) =>
        {
            Publish::Rejected { reason }
        }
        Some(status) if status.code == GRPC_INTERNAL => match status
            .message
            .as_deref()
            .and_then(|message| message.split_once(ZAINO_REJECTED))
        {
            Some((_, node_says)) => classify_publish_error(node_says.trim()),
            None => Publish::Retryable {
                reason: format!("grpc-status {}", status.code),
            },
        },
        Some(status) => Publish::Retryable {
            reason: format!("grpc-status {}", status.code),
        },
        None => Publish::Retryable { reason },
    }
}

/// Map a node's rejection message onto [`Publish`].
///
/// Matched on text because the error codes for these cases are not consistent
/// between zebrad and zcashd, nor through an indexer that relays them. Kept in
/// one place; anything unrecognised is retryable, never a silent success, and
/// never a rejection. Note that a rejection here is a VERDICT
/// and is dropped by the batcher, not retried: the indexer answered OK with a
/// non-zero code, which is exactly how lightwalletd and zaino relay the node
/// saying no, and offering the same bytes again would buy the same answer every
/// flush until expiry (or forever, for an unparseable payload).
/// Node rejections that CANNOT become acceptances by waiting, so re-offering the
/// same bytes buys the same answer at every flush.
///
/// Matched against the message lowercased with hyphens folded to spaces, so both
/// the hyphenated reject reasons and the prose forms hit.
///
/// Deliberately short, and every entry has to be a property of the SIGNED BYTES
/// themselves. Anything time-dependent is excluded on purpose and retries: a
/// missing parent may arrive, a full mempool may drain, a syncing node may catch
/// up. Adding a time-dependent pattern here converts a recoverable failure back
/// into a lost migration, which is the mistake this list exists to prevent.
const PERMANENT_REJECTIONS: &[&str] = &[
    // The consensus-failure family: signatures, bindings, spent inputs, values.
    "bad txns",
    // Size and fee are fixed by the bytes; waiting changes neither.
    "tx size",
    "oversize",
    "insufficient fee",
    "min relay fee",
    "absurdly high fee",
    "fee out of range",
    "dust",
    // ZIP 317: zebrad's two static ZIP-317 refusal reasons (unpaid actions, or
    // a fee below the minimum rate) and zcashd's "tx unpaid action limit
    // exceeded". Fee and action count are both fixed by the bytes.
    "unpaid actions is higher than the limit",
    "transaction fee is below the minimum fee rate",
    "tx unpaid action limit",
    // Past its expiry height, and it can only get further past it.
    "expired",
    // The inputs are gone. A retry re-offers bytes that can never be valid.
    "conflict",
    "already spent",
    // Zebra's transparent script check: `zebra-script`'s `ScriptInvalid`, which
    // Zebra wraps as "could not verify a transparent script". A bad signature,
    // or a script that fails against the output it spends. The bytes name that
    // output, and its script and value never change.
    "script verification failed",
];

/// Both word orders, for each pool. Matched before [`PERMANENT_REJECTIONS`]:
/// zcashd's `bad-txns-orchard-unknown-anchor` folds to a string that contains
/// `orchard unknown anchor` and also `bad txns`.
const UNKNOWN_ANCHORS: &[&str] = &[
    "unknown sprout anchor",
    "sprout unknown anchor",
    "unknown sapling anchor",
    "sapling unknown anchor",
    "unknown orchard anchor",
    "orchard unknown anchor",
    "unknown ironwood anchor",
    "ironwood unknown anchor",
];

fn is_unknown_anchor(message: &str) -> bool {
    UNKNOWN_ANCHORS
        .iter()
        .any(|pattern| message.contains(pattern))
}

fn classify_publish_error(message: &str) -> Publish {
    // Hyphens folded to spaces before matching. Bitcoin-derived nodes report
    // these as hyphenated reject reasons (`txn-already-known`) while the longer
    // prose forms use spaces, and matching only one shape silently misses the
    // other. That mistake is not cosmetic: an already-known transaction
    // classified as a rejection would be re-submitted forever, and the retries
    // would be a fresh timing signal tied to one transaction, which is exactly
    // what this component exists to avoid emitting.
    let m = message.to_ascii_lowercase().replace('-', " ");

    if is_unknown_anchor(&m) {
        return Publish::Anchor;
    }

    // A NAMED CONSENSUS FAILURE IS CHECKED FIRST, and the order is load-bearing.
    // `bad-txns-inputs-duplicate` is a consensus rejection that happens to
    // contain the substring "duplicate", so with already-known matched first it
    // was classified `AlreadyKnown` -- which the batcher counts as ACHIEVED and
    // does not hold. A transaction the network refused was being recorded as
    // successfully published, and the wallet had already been told it was sent.
    // No already-known message contains any of these patterns, so this ordering
    // costs nothing and closes that.
    if PERMANENT_REJECTIONS
        .iter()
        .any(|pattern| m.contains(pattern))
    {
        Publish::Rejected {
            reason: message.to_string(),
        }
    } else if m.contains("duplicate nullifier") && !m.contains("in finalized state: false") {
        // Zebra's spelling of a spent note (`orchard double-spend: duplicate
        // nullifier: ...`), which lacks the `bad txns` prefix and would
        // otherwise match the already-known pattern "duplicate". Spent in a
        // block, or twice in these bytes: permanent. `in finalized state:
        // false` is the non-finalized best chain, so that string falls through
        // to `AlreadyKnown`. A mempool-versus-mempool conflict does not contain
        // `duplicate`. A missing prevout (`possible double-spend`) stays
        // retryable.
        Publish::Rejected {
            reason: message.to_string(),
        }
    } else if m.contains("already in block chain")
        || m.contains("committed to the best chain")
        || m.contains("already in state")
    {
        Publish::AlreadyMined
    } else if m.contains("already known")
        || m.contains("already in mempool")
        || m.contains("duplicate")
        // ZEBRA'S VOCABULARY, which shares none of zcashd's spellings. Note in
        // particular that "already exists in mempool" does NOT contain the
        // substring "already in mempool" -- the two look alike and match
        // differently, which is how this was missed.
        //
        // These had to land with the Retryable default, not after it. The
        // review is explicit: "Applying (1) without (2) converts silent
        // destruction into permanent republication." We shipped (1) in 8fb91b9
        // and left this, so behind a zebra-backed indexer an already-published
        // transaction fell through to Retryable and was re-broadcast on every
        // flush -- bounded to MAX_REQUEUE_ATTEMPTS by d700e90, then recorded as
        // a migration that "exists nowhere else", which it does. Two costs: the
        // repeated per-transaction timing signal this branch exists to prevent,
        // and an error-level report of loss that never happened.
        || m.contains("already exists in mempool")
        || m.contains("already queued for download")
    {
        Publish::AlreadyKnown
    } else {
        // UNRECOGNISED IS RETRYABLE, not rejected.
        //
        // This default used to be the other way round, which put this function
        // in direct contradiction with `classify_publish_failure` above it: the
        // same trade, resolved oppositely, in two adjacent functions.
        //
        // The costs are not symmetric. A transient error misread as a rejection
        // drops the migration for good -- the shim has already told the wallet
        // it was sent and keeps no copy, so nothing anywhere retries it. A
        // permanent error misread as retryable costs one indexer call per flush
        // for up to `MAX_REQUEUE_ATTEMPTS` flushes. Expiry rarely ends it first:
        // a ZIP 318 migration expires a month or more out.
        //
        // It also makes the verdict independent of WHICH INDEXER answered, which
        // it never was: lightwalletd relays zebra's transient errors as
        // `SendResponse` with a non-zero code, and they arrived here and were
        // dropped as rejections; zaino maps everything to gRPC INTERNAL, which
        // never reaches this function and was retried instead. The same node
        // failure had opposite outcomes decided by deployment. Biasing toward
        // retry, and bounding the retry at the queue, removes the need to tell
        // the two apart at all.
        Publish::Retryable {
            reason: UNRECOGNISED_NODE_RESPONSE.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fee is fixed by the signed bytes, so a ZIP 317 refusal is final.
    #[test]
    fn zip317_refusals_are_rejections() {
        for m in [
            "failed to verify ZIP-317 transaction rules, transaction was not inserted to mempool: Unpaid actions is higher than the limit",
            "failed to verify ZIP-317 transaction rules, transaction was not inserted to mempool: Transaction fee is below the minimum fee rate",
            "66: tx unpaid action limit exceeded",
        ] {
            assert!(matches!(classify_publish_error(m), Publish::Rejected { .. }), "{m}");
        }
        // The outer wrapper alone and block-level unpaid-action messages stay
        // retryable so a future dynamic policy error does not burn honest txs.
        for m in [
            "failed to verify ZIP-317 transaction rules",
            "block unpaid action limit exceeded",
        ] {
            assert!(
                matches!(classify_publish_error(m), Publish::Retryable { .. }),
                "{m}"
            );
        }
    }

    #[test]
    fn empty_endpoint_list_is_refused_at_construction() {
        assert!(ChainClient::new(vec![], None).is_err());
    }

    #[test]
    fn a_zero_error_code_is_an_acceptance_carrying_the_txid() {
        // lightwalletd's convention: the txid rides in error_message on success.
        let resp = SendResponse {
            error_code: 0,
            error_message: "aabbcc".into(),
        };
        assert_eq!(
            classify_send_response(&resp),
            Publish::Accepted {
                txid: "aabbcc".into()
            }
        );
    }

    #[test]
    fn duplicate_submissions_are_success_not_failure() {
        // Every shim submits to every hub, so duplicates are normal operation.
        let resp = SendResponse {
            error_code: -25,
            error_message: "txn-already-known".into(),
        };
        assert_eq!(classify_send_response(&resp), Publish::AlreadyKnown);
        assert_eq!(
            classify_publish_error("transaction already in block chain"),
            Publish::AlreadyMined
        );
        assert_eq!(
            classify_publish_error("txn-already-in-mempool"),
            Publish::AlreadyKnown
        );
    }

    #[test]
    fn mined_burns_only_when_every_endpoint_says_mined_or_rejected() {
        let mined = || Publish::AlreadyMined;
        let mempool = || Publish::AlreadyKnown;
        let down = || Publish::Retryable {
            reason: "connection refused".into(),
        };
        let rejected = || Publish::Rejected {
            reason: "bad-txns-orchard-duplicate-nullifier".into(),
        };
        // One endpoint's "mined" cannot outvote another's mempool or accept.
        assert_eq!(best_of(vec![mined(), mempool()]), Publish::AlreadyKnown);
        assert!(matches!(
            best_of(vec![mined(), Publish::Accepted { txid: "t".into() }]),
            Publish::Accepted { .. }
        ));
        // A split is not a burn.
        assert!(matches!(
            best_of(vec![mined(), down()]),
            Publish::Retryable { .. }
        ));
        assert!(matches!(
            best_of(vec![rejected(), down()]),
            Publish::Retryable { .. }
        ));
        // Mined and rejected agree: the bytes cannot be accepted.
        assert_eq!(best_of(vec![mined(), rejected()]), Publish::AlreadyMined);
        assert_eq!(
            best_of(vec![Publish::AlreadyMined, Publish::AlreadyMined]),
            Publish::AlreadyMined
        );
        assert_eq!(
            best_of(vec![
                Publish::Rejected {
                    reason: "bad-txns".into(),
                },
                Publish::Rejected {
                    reason: "other".into(),
                },
            ]),
            Publish::Rejected {
                reason: "bad-txns".into(),
            }
        );
        assert!(matches!(
            best_of(vec![]),
            Publish::Rejected { reason } if reason == "no endpoints configured"
        ));
        assert!(matches!(
            best_of(vec![down(), down()]),
            Publish::Retryable { .. }
        ));
    }

    #[test]
    fn zebras_already_known_vocabulary_is_recognised_too() {
        // The two vocabularies share NO spellings, and one pair looks alike
        // while matching differently: "already exists in mempool" does not
        // contain "already in mempool". That near-miss is how a zebra-backed
        // hub fell through to Retryable.
        //
        // This had to land with the Retryable default rather than after it.
        // With the default inverted and these missing, an already-published
        // transaction was re-broadcast on every flush until the attempt cap and
        // then reported as lost -- the review's "converts silent destruction
        // into permanent republication", bounded but not avoided.
        for (message, known) in [
            (
                "transaction already exists in mempool",
                Publish::AlreadyKnown,
            ),
            ("already queued for download", Publish::AlreadyKnown),
            (
                "transaction committed to the best chain",
                Publish::AlreadyMined,
            ),
            (
                "failed to validate tx: abc, error: transaction is already in state",
                Publish::AlreadyMined,
            ),
        ] {
            assert_eq!(
                classify_publish_error(message),
                known,
                "zebra reports success as {message:?}; treating it as anything else                  republishes a transaction that is already published"
            );
        }
    }

    #[test]
    fn zebras_double_spend_is_a_rejection_except_on_the_non_finalized_chain() {
        // zebra-consensus's spellings, bare and as the mempool wraps them.
        for message in [
            "orchard double-spend: duplicate nullifier: Nullifier(..)",
            "ironwood double-spend: duplicate nullifier: Nullifier(..)",
            "orchard double-spend: duplicate nullifier: Nullifier(..), in finalized state: true",
        ] {
            assert!(
                matches!(classify_publish_error(message), Publish::Rejected { .. }),
                "{message:?}"
            );
        }
        // `in finalized state: false` is the non-finalized best chain. The arm
        // still returns AlreadyKnown. A missing prevout stays retryable.
        assert_eq!(
            classify_publish_error(
                "orchard double-spend: duplicate nullifier: Nullifier(..), in finalized state: false"
            ),
            Publish::AlreadyKnown
        );
        assert!(matches!(
            classify_publish_error(
                "missing transparent output: possible double-spend of OutPoint(..)"
            ),
            Publish::Retryable { .. }
        ));
    }

    #[test]
    fn a_consensus_rejection_still_wins_over_the_already_known_patterns() {
        // Rejections are matched FIRST, deliberately: `bad-txns-inputs-duplicate`
        // contains "duplicate" and was once counted as ACHIEVED. Adding four more
        // already-known patterns must not reopen that.
        match classify_publish_error("bad-txns-inputs-duplicate") {
            Publish::Rejected { .. } => {}
            other => panic!("a consensus rejection must not read as already-known: {other:?}"),
        }
    }

    #[test]
    fn an_unrecognised_node_error_is_retried_not_dropped() {
        // INVERTED DELIBERATELY. This used to require a rejection, on the
        // reasoning that the node answered and said no, so the entry should not
        // be held. The reasoning is right and the conclusion was still wrong,
        // because it ignored which way the mistake costs.
        //
        // We cannot tell, from words we have never seen, whether the node is
        // refusing these bytes forever or reporting something momentary. Guess
        // "permanent" and a recoverable migration is dropped for good: the shim
        // already told the wallet it was sent and keeps no copy, so nothing
        // anywhere retries it. Guess "transient" and we spend one indexer call
        // per flush until the entry expires.
        //
        // Unrecoverable versus bounded and cheap. So the default is to retry,
        // and `PERMANENT_REJECTIONS` carries the cases we can actually name.
        match classify_publish_error("some node we have never seen says no") {
            Publish::Retryable { .. } => {}
            other => panic!("an unrecognised node error must be retried: {other:?}"),
        }
    }

    #[test]
    fn a_named_consensus_failure_is_still_a_rejection() {
        // The other half of the same decision: biasing toward retry must not
        // turn into retrying everything forever. Anything we can positively
        // identify as a property of the signed bytes is still a verdict, and
        // the batcher drops it.
        for permanent in [
            "16: bad-txns-sapling-binding-signature-invalid",
            "bad-txns-inputs-duplicate",
            "tx-size",
            "insufficient fee, rejecting replacement",
            "absurdly-high-fee",
            "dust",
            "tx expired",
            "txn-mempool-conflict",
            // Zebra 7.1.0 through Zinder v0.33.2, code -25, a transparent spend
            // with a bad signature. It used to fall through to the retry default
            // and burn `MAX_REQUEUE_ATTEMPTS` flushes.
            "failed to validate tx: WtxId(\"private\"), error: transaction did not pass \
             consensus validation: could not verify a transparent script: script \
             verification failed",
        ] {
            match classify_publish_error(permanent) {
                Publish::Rejected { .. } => {}
                other => panic!("{permanent:?} must be a rejection, got {other:?}"),
            }
        }
    }

    #[test]
    fn an_unknown_anchor_is_its_own_verdict_in_both_word_orders() {
        for message in [
            "16: bad-txns-orchard-unknown-anchor",
            "16: bad-txns-sprout-unknown-anchor",
            "16: bad-txns-sapling-unknown-anchor",
            "16: bad-txns-ironwood-unknown-anchor",
            "unknown Orchard anchor: Root(..)",
            "consensus validation: unknown Orchard anchor: Root(..)",
            "unknown Ironwood anchor: Root(..)",
            "unknown sprout anchor",
            "unknown sapling anchor",
            "orchard unknown anchor",
            "sapling unknown anchor",
        ] {
            assert_eq!(
                classify_publish_error(message),
                Publish::Anchor,
                "{message:?}"
            );
        }
        assert!(matches!(
            classify_publish_error("16: bad-txns-orchard-duplicate-nullifier"),
            Publish::Rejected { .. }
        ));
    }

    #[test]
    fn an_anchor_beside_a_burn_verdict_is_retried() {
        let anchor = || Publish::Anchor;
        let rejected = || Publish::Rejected {
            reason: "bad-txns".into(),
        };
        assert!(matches!(
            best_of(vec![anchor(), rejected()]),
            Publish::Retryable { .. }
        ));
        assert!(matches!(
            best_of(vec![anchor(), Publish::AlreadyMined]),
            Publish::Retryable { .. }
        ));
        assert!(matches!(
            best_of(vec![
                anchor(),
                Publish::Retryable {
                    reason: "down".into()
                }
            ]),
            Publish::Retryable { .. }
        ));
        assert_eq!(best_of(vec![anchor(), anchor()]), Publish::Anchor);
        assert_eq!(
            best_of(vec![anchor(), Publish::AlreadyKnown]),
            Publish::AlreadyKnown
        );
    }

    #[test]
    fn a_time_dependent_failure_is_not_treated_as_permanent() {
        // The list must stay free of anything that waiting could fix. These are
        // the ones most likely to be added to it by mistake: each looks like a
        // hard failure and each can resolve on its own.
        for transient in [
            "mempool full",
            "node is still syncing",
            "missing inputs",
            "too many unconfirmed ancestors",
        ] {
            match classify_publish_error(transient) {
                Publish::Retryable { .. } => {}
                other => panic!("{transient:?} must be retried, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_child_published_before_its_parent_is_retried() {
        // The shim diverts the second leg of a TEX payment, whose only input is
        // the first leg's output. If the second leg reaches an earlier flush
        // than the first, zebra answers with its missing-input error, and the
        // entry must be requeued to go out with its parent next flush. Dropping
        // it loses a payment the wallet was told was sent.
        //
        // zebra's wording, from `zebra-consensus/src/error.rs`
        // (`TransparentInputNotFound`), bare and as the mempool's
        // `TransactionDownloadVerifyError::Invalid` wraps it. lightwalletd
        // relays either as a `SendResponse` with a non-zero code.
        for message in [
            "could not find transparent input UTXO in the best chain or mempool",
            "transaction did not pass consensus validation: could not find transparent input \
             UTXO in the best chain or mempool",
        ] {
            match classify_send_response(&SendResponse {
                error_code: -25,
                error_message: message.into(),
            }) {
                Publish::Retryable { .. } => {}
                other => panic!("{message:?} must be retried, got {other:?}"),
            }
        }

        // zaino relays the same node error as gRPC INTERNAL.
        let status = Error::Status(GrpcStatusError {
            code: "13".into(),
            message: Some(
                "RPC error: could not find transparent input UTXO in the best chain or mempool"
                    .into(),
            ),
        });
        assert!(matches!(
            classify_publish_failure(&status),
            Publish::Retryable { .. }
        ));
    }

    #[test]
    fn a_node_that_cannot_parse_the_bytes_has_rejected_them() {
        // zebrad and zcashd, each through lightwalletd, which relays the node's
        // own code.
        for message in [
            "parse error: bad tx header",
            "io error: failed to fill whole buffer",
            "TX decode failed",
        ] {
            match classify_send_response(&SendResponse {
                error_code: NODE_DESERIALIZATION_ERROR,
                error_message: message.into(),
            }) {
                Publish::Rejected { .. } => {}
                other => panic!("{message:?} must be a rejection, got {other:?}"),
            }
        }

        // zaino names the same answer as its own `Malformed` rejection, inside
        // an INTERNAL.
        let status = Error::Status(GrpcStatusError {
            code: GRPC_INTERNAL.into(),
            message: Some(
                "InternalServerError: error receiving data from backing node: critical error \
                 in backing block source: validator rejected the query: malformed transaction: \
                 parse error: bad tx header"
                    .into(),
            ),
        });
        assert!(matches!(
            classify_publish_failure(&status),
            Publish::Rejected { .. }
        ));
    }

    #[test]
    fn zaino_relays_the_nodes_verdict_and_it_is_read_like_any_other() {
        for (node_says, burned) in [
            ("bad-txns-orchard-binding-signature-invalid", true),
            (
                "orchard double-spend: duplicate nullifier: Nullifier(..)",
                true,
            ),
            ("transaction already exists in mempool", false),
        ] {
            let status = Error::Status(GrpcStatusError {
                code: GRPC_INTERNAL.into(),
                message: Some(format!(
                    "InternalServerError: error receiving data from backing node: critical \
                     error in backing block source: validator rejected the query: rejected \
                     by validator: {node_says}"
                )),
            });
            let verdict = classify_publish_failure(&status);
            assert_eq!(
                matches!(verdict, Publish::Rejected { .. }),
                burned,
                "{node_says:?}: {verdict:?}"
            );
            if !burned {
                assert_eq!(verdict, Publish::AlreadyKnown);
            }
        }
    }

    #[test]
    fn zainos_other_internal_answers_stay_retryable() {
        for message in [
            // Its own transport failure.
            "IO error: connection reset by peer",
            "InternalServerError: error receiving data from backing node: critical error in \
             backing block source: validator unreachable: connection refused",
            // A node verdict the hub does not read as permanent.
            "InternalServerError: error receiving data from backing node: critical error in \
             backing block source: validator rejected the query: rejected by validator: \
             transaction did not pass consensus validation",
        ] {
            let status = Error::Status(GrpcStatusError {
                code: GRPC_INTERNAL.into(),
                message: Some(message.into()),
            });
            assert!(
                matches!(classify_publish_failure(&status), Publish::Retryable { .. }),
                "{message:?} must be retried"
            );
        }
    }

    #[test]
    fn a_retryable_reason_is_a_fixed_string_or_a_status_code() {
        let text = "orchard verifier said: Nullifier(0123456789abcdef)";
        assert_eq!(
            classify_publish_error(text),
            Publish::Retryable {
                reason: UNRECOGNISED_NODE_RESPONSE.into(),
            }
        );
        for message in [
            format!("rejected by validator: {text}"),
            format!("validator unreachable: {text}"),
        ] {
            let status = Error::Status(GrpcStatusError {
                code: GRPC_INTERNAL.into(),
                message: Some(message.clone()),
            });
            match classify_publish_failure(&status) {
                Publish::Retryable { reason } => {
                    assert!(!reason.contains("0123456789abcdef"), "{reason:?}")
                }
                other => panic!("{message:?} gave {other:?}"),
            }
        }
        let status = Error::Status(GrpcStatusError {
            code: "14".into(),
            message: Some(text.into()),
        });
        assert_eq!(
            classify_publish_failure(&status),
            Publish::Retryable {
                reason: "grpc-status 14".into(),
            }
        );
    }

    #[test]
    fn a_failure_to_reach_a_verdict_is_retryable() {
        // The shapes `unary` produces when nothing judged the transaction: the
        // call timeout and a raw I/O error carry no gRPC status at all, and
        // UNAVAILABLE / DEADLINE_EXCEEDED are the transport-flavoured statuses.
        let plain = Error::transport(format!(
            "/x/SendTransaction to 127.0.0.1:9 exceeded the {RPC_TIMEOUT:?} call budget"
        ));
        assert!(matches!(
            classify_publish_failure(&plain),
            Publish::Retryable { .. }
        ));
        for code in ["14", "4", "8", "2", "13"] {
            let status = Error::Status(GrpcStatusError {
                code: code.into(),
                message: None,
            });
            assert!(
                matches!(classify_publish_failure(&status), Publish::Retryable { .. }),
                "grpc-status {code} must be retryable"
            );
        }
    }

    #[test]
    fn invalid_argument_and_failed_precondition_are_verdicts() {
        for code in [GRPC_INVALID_ARGUMENT, GRPC_FAILED_PRECONDITION] {
            let status = Error::Status(GrpcStatusError {
                code: code.into(),
                message: Some("bad anchor".into()),
            });
            assert!(
                matches!(classify_publish_failure(&status), Publish::Rejected { .. }),
                "grpc-status {code} is the indexer refusing the transaction"
            );
        }
    }

    #[test]
    fn a_rejection_beside_a_transport_failure_is_retried() {
        // A burn is unanimous.
        let node = "orchard double-spend: duplicate nullifier: Nullifier(deadbeef)";
        assert_eq!(
            best_of(vec![
                Publish::Rejected {
                    reason: node.into(),
                },
                Publish::Retryable {
                    reason: "connection refused".into(),
                },
            ]),
            Publish::Retryable {
                reason: "connection refused".into(),
            }
        );
        assert_eq!(
            best_of(vec![
                Publish::Anchor,
                Publish::Rejected {
                    reason: node.into(),
                },
            ]),
            Publish::Retryable {
                reason: SPLIT_VERDICT.into(),
            }
        );
        let outcomes = vec![
            Publish::Retryable {
                reason: "connection refused".into(),
            },
            Publish::Rejected {
                reason: "bad-txns".into(),
            },
        ];
        assert_eq!(
            best_of(outcomes),
            Publish::Retryable {
                reason: "connection refused".into(),
            }
        );

        // And any success beats both.
        let outcomes = vec![
            Publish::Retryable {
                reason: "connection refused".into(),
            },
            Publish::AlreadyKnown,
            Publish::Rejected {
                reason: "bad-txns".into(),
            },
        ];
        assert_eq!(best_of(outcomes), Publish::AlreadyKnown);

        // Only transport failures means only transport failures.
        let outcomes = vec![
            Publish::Retryable {
                reason: "connection refused".into(),
            },
            Publish::Retryable {
                reason: "gRPC call timed out".into(),
            },
        ];
        assert!(matches!(best_of(outcomes), Publish::Retryable { .. }));
    }

    #[test]
    fn a_framed_message_round_trips() {
        let original = SendResponse {
            error_code: 0,
            error_message: "deadbeef".into(),
        };
        let framed = frame(&original);
        assert_eq!(framed[0], 0, "compression flag clear");
        let decoded: SendResponse = unframe(&framed).expect("round trip");
        assert_eq!(decoded, original);
    }

    #[test]
    fn a_truncated_or_compressed_frame_is_an_error_not_a_panic() {
        assert!(unframe::<SendResponse>(&[]).is_err());
        assert!(unframe::<SendResponse>(&[0, 0, 0, 0]).is_err());
        // Declares 99 bytes, carries none.
        assert!(unframe::<SendResponse>(&[0, 0, 0, 0, 99]).is_err());
        // Compression flag set.
        assert!(unframe::<SendResponse>(&[1, 0, 0, 0, 0]).is_err());
    }

    fn block(
        height: u64,
        spends: &[[u8; 32]],
        orchard: &[[u8; 32]],
        ironwood: &[[u8; 32]],
    ) -> CompactBlock {
        use zero_indexer_proto::compact_formats::{
            CompactOrchardAction, CompactSaplingSpend, CompactTx,
        };
        let actions = |nullifiers: &[[u8; 32]]| {
            nullifiers
                .iter()
                .map(|nf| CompactOrchardAction {
                    nullifier: nf.to_vec(),
                    ..Default::default()
                })
                .collect()
        };
        CompactBlock {
            height,
            vtx: vec![CompactTx {
                spends: spends
                    .iter()
                    .map(|nf| CompactSaplingSpend { nf: nf.to_vec() })
                    .collect(),
                actions: actions(orchard),
                ironwood_actions: actions(ironwood),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    #[test]
    fn only_endpoints_near_the_accepted_tip_answer_address_queries() {
        let a: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:2".parse().unwrap();
        let c: SocketAddr = "127.0.0.1:3".parse().unwrap();
        let chain = ChainClient::new(vec![a, b, c], None).unwrap();
        assert_eq!(
            chain.fresh_endpoints(Some(100)),
            vec![a, b, c],
            "before the first round"
        );

        let set = |tips: Vec<Option<u32>>| *chain.last_tips.lock().unwrap() = Some(tips);
        set(vec![Some(100), Some(98), Some(97)]);
        assert_eq!(chain.fresh_endpoints(Some(100)), vec![a, b]);
        set(vec![Some(90), None, Some(100)]);
        assert_eq!(chain.fresh_endpoints(Some(100)), vec![c]);
        // Ahead as far as the tracker climbs in one poll, 9 blocks, and no
        // further.
        let ahead = crate::tip_guard::max_new_blocks(crate::batcher::POLL_INTERVAL);
        assert_eq!(ahead, 9);
        set(vec![Some(100 + ahead), Some(101 + ahead), Some(103)]);
        assert_eq!(chain.fresh_endpoints(Some(100)), vec![a, c]);
        // A tip the tracker refused does not push the honest endpoints out.
        set(vec![Some(u32::MAX), Some(100), Some(99)]);
        assert_eq!(chain.fresh_endpoints(Some(100)), vec![b, c]);
        assert!(
            chain.fresh_endpoints(None).is_empty(),
            "a stale accepted tip"
        );
        set(vec![None, None, None]);
        assert!(chain.fresh_endpoints(Some(100)).is_empty());
    }

    #[tokio::test]
    async fn an_address_query_with_no_current_tip_fails_closed() {
        let chain = ChainClient::new(vec!["127.0.0.1:1".parse().unwrap()], None).unwrap();
        *chain.last_tips.lock().unwrap() = Some(vec![None]);
        let query = AddressQuery::decode("GetTaddressBalance", &[])
            .unwrap()
            .unwrap();
        let err = chain.address_query(&query, || Some(100)).await.unwrap_err();
        assert!(err.to_string().contains("current tip"), "{err}");
    }

    #[tokio::test]
    async fn a_tip_gone_stale_during_the_slot_wait_fails_closed() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let chain = Arc::new(ChainClient::new(vec!["127.0.0.1:1".parse().unwrap()], None).unwrap());
        *chain.last_tips.lock().unwrap() = Some(vec![Some(100)]);
        let held: Vec<_> = (0..MAX_LOOKUP_AND_QUERY_CALLS)
            .map(|_| chain.lookup_and_query_slots.try_acquire().unwrap())
            .collect();
        let stale = Arc::new(AtomicBool::new(false));
        let query = AddressQuery::decode("GetTaddressBalance", &[])
            .unwrap()
            .unwrap();
        let waiting = {
            let chain = chain.clone();
            let stale = stale.clone();
            tokio::spawn(async move {
                let tip = || (!stale.load(Ordering::SeqCst)).then_some(100);
                chain.address_query(&query, tip).await
            })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        stale.store(true, Ordering::SeqCst);
        drop(held);

        let err = waiting.await.unwrap().unwrap_err();
        assert!(err.to_string().contains("current tip"), "{err}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_lookup_whose_slot_comes_late_fails_inside_its_budget() {
        // An indexer that takes the connection and never answers.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut open = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                open.push(stream);
            }
        });
        let chain = Arc::new(ChainClient::new(vec![addr], None).unwrap());
        let held: Vec<_> = (0..MAX_LOOKUP_AND_QUERY_CALLS)
            .map(|_| chain.lookup_and_query_slots.try_acquire().unwrap())
            .collect();
        let start = tokio::time::Instant::now();
        let lookup = {
            let chain = chain.clone();
            tokio::spawn(async move { chain.get_transaction(&[0; 32]).await })
        };
        // The slot frees just inside its own wait, so the call alone would run
        // the lookup past the shim's 15 s.
        tokio::time::sleep(RPC_TIMEOUT - Duration::from_secs(1)).await;
        drop(held);

        let err = lookup.await.unwrap().unwrap_err();
        assert!(err.to_string().contains("budget"), "{err}");
        let elapsed = start.elapsed();
        assert!(
            elapsed >= LOOKUP_BUDGET && elapsed < LOOKUP_BUDGET + Duration::from_millis(10),
            "{elapsed:?}"
        );
    }

    #[test]
    fn publishes_lookups_queries_and_the_sync_fit_the_receive_pool() {
        assert_eq!(
            MAX_PUBLISHES_IN_FLIGHT + MAX_LOOKUP_AND_QUERY_CALLS + 1,
            INDEXER_RECEIVE_SLOTS
        );
    }

    #[test]
    fn a_reply_of_many_empty_frames_is_checked_one_frame_at_a_time() {
        let empty_frame = [0u8; GRPC_PREFIX_LEN];
        let many = empty_frame.repeat(100_000);
        assert!(checked::<GetAddressUtxosReply>(false)(Bytes::from(many)).is_ok());
        assert!(checked::<Balance>(true)(Bytes::from(empty_frame.to_vec())).is_ok());
        let two = empty_frame.repeat(2);
        assert!(checked::<Balance>(true)(Bytes::from(two)).is_err());
    }

    #[test]
    fn a_streamed_reply_unframes_every_message_in_order() {
        let mut body = Vec::new();
        for height in [7, 8, 9] {
            body.extend_from_slice(&frame(&block(height, &[], &[], &[])));
        }
        let blocks = unframe_all::<CompactBlock>(&body).unwrap();
        assert_eq!(
            blocks.iter().map(|b| b.height).collect::<Vec<_>>(),
            [7, 8, 9]
        );
        assert!(unframe_all::<CompactBlock>(&[]).unwrap().is_empty());
        body.extend_from_slice(&[0, 0, 0]);
        assert!(
            unframe_all::<CompactBlock>(&body).is_err(),
            "a cut-off frame"
        );
    }

    #[test]
    fn the_requested_pools_are_read() {
        let blocks = [
            block(10, &[[4; 32]], &[[1; 32]], &[[2; 32]]),
            block(11, &[], &[], &[[3; 32]]),
        ];
        let split = |shielded: Vec<[u8; 32]>, ironwood: Vec<[u8; 32]>| HeightNullifiers {
            shielded,
            ironwood,
        };
        // A Sapling+Orchard request drops `ironwood_actions`.
        assert_eq!(
            nullifiers_of(&blocks, 10, 11, &[PoolType::Sapling, PoolType::Orchard]).unwrap(),
            vec![
                (10, split(vec![[4; 32], [1; 32]], vec![])),
                (11, split(vec![], vec![]))
            ]
        );
        assert_eq!(
            nullifiers_of(&blocks, 10, 11, &[PoolType::Sapling]).unwrap(),
            vec![
                (10, split(vec![[4; 32]], vec![])),
                (11, split(vec![], vec![]))
            ]
        );
        assert_eq!(
            nullifiers_of(&blocks, 10, 11, &[PoolType::Orchard]).unwrap(),
            vec![
                (10, split(vec![[1; 32]], vec![])),
                (11, split(vec![], vec![]))
            ]
        );
        assert_eq!(
            nullifiers_of(&blocks, 10, 11, &[PoolType::Ironwood]).unwrap(),
            vec![
                (10, split(vec![], vec![[2; 32]])),
                (11, split(vec![], vec![[3; 32]]))
            ]
        );
        assert_eq!(
            nullifiers_of(
                &blocks,
                10,
                11,
                &[PoolType::Sapling, PoolType::Orchard, PoolType::Ironwood]
            )
            .unwrap(),
            vec![
                (10, split(vec![[4; 32], [1; 32]], vec![[2; 32]])),
                (11, split(vec![], vec![[3; 32]]))
            ]
        );
    }

    #[test]
    fn a_view_reads_ironwood_nullifiers_from_a_compact_block() {
        let orchard = [1; 32];
        let ironwood = [2; 32];
        let blocks = [block(10, &[], &[orchard], &[ironwood])];
        let read = nullifiers_of(
            &blocks,
            10,
            10,
            &[PoolType::Sapling, PoolType::Orchard, PoolType::Ironwood],
        )
        .unwrap();
        let set = crate::spent::ChainNullifiers::new(1);
        set.record(0, 10, 10, read);
        assert!(set.any_ironwood_revealed(&[ironwood], 10));
        assert!(!set.any_revealed(&[ironwood], 10));
        assert!(set.any_revealed(&[orchard], 10));
        assert!(!set.any_ironwood_revealed(&[orchard], 10));
    }

    #[test]
    fn a_sapling_flood_or_a_short_sapling_nullifier_is_refused() {
        let pools = [PoolType::Sapling];
        let flood = vec![[1; 32]; MAX_SAPLING_SPENDS_PER_BLOCK + 1];
        assert!(nullifiers_of(&[block(10, &flood, &[], &[])], 10, 10, &pools).is_err());
        let mut short = block(10, &[[1; 32]], &[], &[]);
        short.vtx[0].spends[0].nf.pop();
        assert!(nullifiers_of(&[short], 10, 10, &pools).is_err());
    }

    #[test]
    fn a_reply_that_does_not_answer_the_range_is_refused_whole() {
        let outside = [block(9, &[], &[[1; 32]], &[])];
        assert!(nullifiers_of(&outside, 10, 11, &[PoolType::Orchard]).is_err());
        let backwards = [block(11, &[], &[], &[]), block(10, &[], &[], &[])];
        assert!(nullifiers_of(&backwards, 10, 11, &[PoolType::Orchard]).is_err());
        let mut short = block(10, &[], &[[1; 32]], &[]);
        short.vtx[0].actions[0].nullifier.pop();
        assert!(nullifiers_of(&[short], 10, 10, &[PoolType::Orchard]).is_err());
        let flood = vec![[1; 32]; MAX_ORCHARD_ACTIONS_PER_BLOCK + 1];
        assert!(
            nullifiers_of(&[block(10, &[], &flood, &[])], 10, 10, &[PoolType::Orchard]).is_err()
        );
        let mut short_ironwood = block(10, &[], &[], &[[1; 32]]);
        short_ironwood.vtx[0].ironwood_actions[0].nullifier.pop();
        assert!(nullifiers_of(&[short_ironwood], 10, 10, &[PoolType::Ironwood]).is_err());
        assert!(nullifiers_of(
            &[block(10, &[], &[], &flood)],
            10,
            10,
            &[PoolType::Ironwood]
        )
        .is_err());
    }

    #[test]
    fn a_reply_must_cover_every_height_of_the_range() {
        let stops_early = [block(10, &[], &[], &[])];
        assert!(nullifiers_of(&stops_early, 10, 11, &[PoolType::Orchard]).is_err());
        let gap = [block(10, &[], &[], &[]), block(12, &[], &[], &[])];
        assert!(nullifiers_of(&gap, 10, 12, &[PoolType::Orchard]).is_err());
        assert!(nullifiers_of(&[], 10, 10, &[PoolType::Orchard]).is_err());
    }
}
