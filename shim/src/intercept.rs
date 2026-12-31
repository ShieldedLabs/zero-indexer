//! The intercepted methods: `SendTransaction`, `GetTransaction` and the six
//! transparent-address methods.
//!
//! **`SendTransaction`** is buffered, the 5-byte gRPC length prefix stripped, the
//! `RawTransaction` decoded, and its `data` field handed to [`crate::classify`].
//! A transaction the classifier marks is DIVERTED to the hub (never dialling the
//! operator), and the wallet gets a synthesized `SendResponse` carrying the hub's
//! txid, as a real indexer's reply does. A marked V1 to V4 transaction, a V1 to
//! V4 transaction that carries Sapling data, and unparseable bytes are REFUSED
//! first and reach neither. Any other pass-through, or any verdict when no hub
//! is configured, is replayed to the operator unchanged.
//!
//! **`GetTransaction`**, when a hub is configured, is answered by the hub (from
//! its queue, or its own indexer), never by the operator's. The shim keeps NO
//! record of what it diverted, so it cannot tell a migration's txid from any
//! other; routing every `GetTransaction` to the hub is what keeps a migration's
//! follow-up query off the operator's indexer. With no hub it passes through.
//!
//! **The transparent-address methods** ([`AddressMethod`]), when a hub is
//! configured, are answered by the hub's indexer, for the same reason: the shim
//! cannot tell a migration's address from any other. A wallet checks each TEX
//! address it paid within about a day, and that check, sent to the operator,
//! ties the wallet to the TEX payment's first leg. With no hub they pass
//! through.
//!
//! Fail-safe for privacy binds at every layer above the classifier. A
//! `SendTransaction` the shim cannot read cleanly is treated as a migration and
//! diverted or refused, never handed to the operator; these cases are decided
//! here rather than in the classifier:
//!
//! * a body shorter than the 5-byte prefix,
//! * the gRPC compression flag set, or a `grpc-encoding` other than `identity`,
//! * a declared message length that overruns or underruns the body,
//! * a `RawTransaction` that does not decode,
//! * a body over [`MAX_SEND_TX_BYTES`], or a client body stream that errored.
//!
//! And every failure on the divert or lookup path fails CLOSED: an unreachable
//! hub is a gRPC error to the wallet, never a fall-back to the operator, because
//! answering there is the exact leak this component exists to prevent.

use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Request, Response};
use http_body::{Body, Frame};
use http_body_util::BodyExt;
use prost::Message;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, SemaphorePermit};
use zero_indexer_proto::service::{
    Address, AddressList, Balance, GetAddressUtxosArg, GetAddressUtxosReply,
    GetAddressUtxosReplyList, RawTransaction, SendResponse, TransparentAddressBlockFilter,
    TxFilter,
};

use crate::classify::{classify_with_evidence, parse_exact, Class, Evidence};
use crate::hub::{HubTransport, Lookup, QueryReply, Submit, MAX_HUB_RESPONSE_BYTES};
use crate::proxy::{
    forward, grpc_error, pass_through, InboundBody, ProxyBody, UpstreamPool, GRPC_CANCELLED,
    GRPC_DEADLINE_EXCEEDED, GRPC_INVALID_ARGUMENT, GRPC_NOT_FOUND, GRPC_RESOURCE_EXHAUSTED,
    GRPC_UNAVAILABLE,
};
use crate::BoxError;

/// The context that turns a classifying, forward-only shim into a diverting
/// shim: just where to send migrations and look them back up. Present only when
/// `--hub` or `--hub-nym` is configured; absent means forward-only, the
/// proof-of-concept behaviour.
///
/// Deliberately holds NO state about what it diverted. A stateless shim survives
/// a restart and can run as more than one instance without a follow-up query
/// leaking to the operator, because it recognises nothing: every
/// `GetTransaction` goes to the hub regardless.
pub struct Diversion {
    pub hub: HubTransport,
    /// A slot is held from the hub call until the reply is charged to
    /// `replies`.
    address_queries: QuerySlots,
    /// [`REPLY_BUDGET_BYTES`], for the hub's address-query replies.
    replies: BodyBudget,
}

impl Diversion {
    pub fn new(hub: HubTransport) -> Self {
        Self::with_reply_budget(hub, BodyBudget::with_bytes(REPLY_BUDGET_BYTES))
    }

    fn with_reply_budget(hub: HubTransport, replies: BodyBudget) -> Self {
        Self {
            hub,
            address_queries: QuerySlots::new(),
            replies,
        }
    }
}

/// How many address queries may be at the hub at once. A reply is buffered
/// whole, up to 4 MiB, before it is charged to [`REPLY_BUDGET_BYTES`], so this
/// bounds the buffers outside it: up to 8 MiB a query, the body and its copy,
/// so 256 MiB. Two thirds of the hub's 48, so one shim leaves a third of the
/// hub's slots for others.
///
/// The rule is peak rate x mean query time x 1.4, rounded up to a multiple of
/// 8. One indexer operator's wallets peak at 72 queries a second.
///
/// PROVISIONAL: the mean query time is an assumed 0.3 s. That time is
/// unmeasured. Set this limit and the hub's again from the measured time.
pub(crate) const MAX_ADDRESS_QUERIES_IN_FLIGHT: usize = 32;

/// How many address queries may wait for one of those slots. Wallets sync when
/// a block arrives, so queries come in bursts, and one refused query ends a
/// wallet's sync. At the assumed 0.3 s a query, 32 slots clear 512 in about
/// [`QUERY_SLOT_WAIT`], so a longer line would only time out. Each one holds a
/// request of at most [`MAX_ADDRESS_QUERY_BYTES`], charged to
/// [`BODY_BUDGET_BYTES`]. Provisional, as [`MAX_ADDRESS_QUERIES_IN_FLIGHT`] is.
const MAX_ADDRESS_QUERIES_WAITING: usize = 512;

/// How long an address query waits for a slot before it is refused.
const QUERY_SLOT_WAIT: Duration = Duration::from_secs(5);

/// The address-query slots, and the bounded line for them.
struct QuerySlots {
    in_flight: Semaphore,
    waiting: Semaphore,
}

impl QuerySlots {
    fn new() -> Self {
        Self {
            in_flight: Semaphore::new(MAX_ADDRESS_QUERIES_IN_FLIGHT),
            waiting: Semaphore::new(MAX_ADDRESS_QUERIES_WAITING),
        }
    }

    /// A slot, in order of arrival. `None` when the line is full, or when no
    /// slot came free within [`QUERY_SLOT_WAIT`].
    async fn take(&self) -> Option<SemaphorePermit<'_>> {
        let _place = self.waiting.try_acquire().ok()?;
        tokio::time::timeout(QUERY_SLOT_WAIT, self.in_flight.acquire())
            .await
            .ok()?
            .ok()
    }
}

/// Bytes of address-query replies the shim holds at once, apart from
/// [`BODY_BUDGET_BYTES`]. A wallet that does not read a reply keeps its charge
/// until the response is dropped, so replies on the request budget let slow
/// readers starve `SendTransaction` bodies. One maximum-size reply for each
/// query in flight, 128 MiB, so a full set that ends together fits. A reply
/// over the budget is answered UNAVAILABLE.
pub(crate) const REPLY_BUDGET_BYTES: usize = MAX_ADDRESS_QUERIES_IN_FLIGHT * MAX_HUB_RESPONSE_BYTES;

/// gRPC length-prefixed message header: 1 flag byte + 4 big-endian length bytes.
const GRPC_PREFIX_LEN: usize = 5;

/// Cap on a buffered `SendTransaction` body. Well above the 2 MB Zcash
/// transaction limit, so a legitimate wallet never reaches it, while a hostile
/// client cannot make the shim buffer unbounded memory.
const MAX_SEND_TX_BYTES: usize = 4 * 1024 * 1024;

/// Cap on a buffered `GetTransaction` body, which is a `TxFilter`: a block id, an
/// index and a 32-byte hash, roughly 100 bytes at the very most. This used to
/// share `MAX_SEND_TX_BYTES`, which was 4000x looser than the request can ever
/// legitimately be, and the looseness had a price: hyper allows ~200 streams per
/// connection and connections are uncapped, so a hostile client trickling
/// near-4 MiB bodies on many streams could pin gigabytes in an enclave whose
/// memory is mostly EnclaveOS. A kilobyte refuses nothing a wallet sends and
/// takes that lever away.
const MAX_TX_FILTER_BYTES: usize = 1024;

/// Ceiling on reading a request body off the wire.
///
/// The size caps above bound how MUCH a client may send; they do not bound how
/// LONG it may take. A client that sends one byte a minute stays under every
/// size limit forever while holding a connection and a task. hyper's
/// `header_read_timeout` does not help: it covers the head only, and stops
/// applying the moment the body starts.
///
/// Thirty seconds is far above any honest client on the slowest path measured
/// (an enclave sustains ~220 KB/s outbound, so even a maximum-size body is ~10 s)
/// and far below the forever a slow-loris wants.
pub(crate) const BODY_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Bytes of request body the shim buffers at once, across every connection and
/// every stream.
///
/// The caps above bound one request. HTTP/2 multiplies them: each connection
/// carries many streams, and each `SendTransaction` stream could hold 4 MiB for
/// 30 s. One connection pinned about 800 MiB, and three exceeded the 2048 MB
/// enclave (external report, @ouicate).
///
/// Every buffered request body draws on this one budget as its bytes arrive and returns
/// them when its handler returns. A forwarded body returns them when the
/// upstream has taken its bytes or ended the stream. A request over the budget
/// is answered UNAVAILABLE (503 on `/attestation`), which a wallet retries, and
/// is never forwarded. The budget counts bytes, so a stream holds budget only for bytes it has
/// delivered: a slow, nearly empty stream takes nothing from an honest wallet,
/// whose transaction is tens of kilobytes.
///
/// 256 MiB holds 32 maximum-size transactions at once (each charges its body
/// and its decoded copy), or thousands of ordinary ones. To keep it spent, a
/// client must deliver about 256 MiB every 30 s. Not configurable, for the same
/// reason as `MAX_INFLIGHT_CONNECTIONS`.
pub(crate) const BODY_BUDGET_BYTES: usize = 256 * 1024 * 1024;

/// The least time between two "budget spent" warnings. A flood refuses many
/// requests a second, and one line per refusal would bury the log.
const BUDGET_WARN_INTERVAL_SECS: u64 = 10;

/// The shared budget behind [`BODY_BUDGET_BYTES`]. One per listener.
#[derive(Clone)]
pub(crate) struct BodyBudget(Arc<Semaphore>);

impl BodyBudget {
    pub(crate) fn new() -> Self {
        Self::with_bytes(BODY_BUDGET_BYTES)
    }

    fn with_bytes(bytes: usize) -> Self {
        Self(Arc::new(Semaphore::new(bytes)))
    }
}

/// The part of the budget one request holds. Returned when dropped.
#[derive(Default)]
pub(crate) struct Charge(Option<OwnedSemaphorePermit>);

/// The shared budget had too little left.
#[derive(Debug)]
struct BudgetSpent;

impl Charge {
    /// Take `bytes` more from `budget`, or fail at once when it is spent.
    fn add(&mut self, budget: &BodyBudget, bytes: usize) -> Result<(), BudgetSpent> {
        if bytes == 0 {
            return Ok(());
        }
        let bytes = u32::try_from(bytes).map_err(|_| BudgetSpent)?;
        let permit = budget
            .0
            .clone()
            .try_acquire_many_owned(bytes)
            .map_err(|_| BudgetSpent)?;
        match &mut self.0 {
            Some(held) => held.merge(permit),
            None => self.0 = Some(permit),
        }
        Ok(())
    }
}

/// A request body in one owned buffer, and the budget it holds.
pub(crate) struct Buffered {
    pub(crate) bytes: Bytes,
    pub(crate) trailers: Option<HeaderMap>,
    pub(crate) charge: Charge,
}

/// Why a bounded body read stopped.
#[derive(Debug)]
pub(crate) enum ReadFailure {
    /// Over the per-body cap.
    TooLarge,
    /// The shared budget is spent.
    BudgetSpent,
    /// The client's body stream failed.
    Client(BoxError),
}

/// Read a request body into one owned buffer of at most `limit` bytes, and
/// charge `budget` for the buffer before it grows and for any trailers.
///
/// Each chunk is COPIED into the buffer and dropped at once. h2 hands over a
/// chunk as a slice of the connection's read buffer, so a held 1-byte chunk
/// keeps that whole allocation alive, and a body of many tiny chunks pinned
/// far more memory than its length. One owned buffer makes the charge the real
/// footprint, and replaces the copy `Collected::to_bytes` made of a body that
/// arrived in more than one chunk.
pub(crate) async fn read_body(
    mut body: InboundBody,
    limit: usize,
    budget: &BodyBudget,
) -> Result<Buffered, ReadFailure> {
    let mut buf = Vec::new();
    let mut charged = 0;
    let mut charge = Charge::default();
    let mut trailers: Option<HeaderMap> = None;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|err| ReadFailure::Client(err.into()))?;
        match frame.into_data() {
            Ok(data) => {
                let needed = buf.len() + data.len();
                if needed > limit {
                    return Err(ReadFailure::TooLarge);
                }
                if needed > charged {
                    // Double, as a Vec would, but charge before allocating.
                    let target = needed.max(charged * 2).min(limit);
                    charge
                        .add(budget, target - charged)
                        .map_err(|_| ReadFailure::BudgetSpent)?;
                    buf.reserve_exact(target - buf.len());
                    charged = target;
                }
                buf.extend_from_slice(&data);
            }
            Err(frame) => {
                if let Ok(more) = frame.into_trailers() {
                    // Held as long as the body, through the divert or the
                    // forward. hyper bounds each header block at 16 KiB, so
                    // without a charge 32 streams on each of 256 connections
                    // could hold 128 MiB of trailers outside the budget.
                    charge
                        .add(budget, header_list_size(&more))
                        .map_err(|_| ReadFailure::BudgetSpent)?;
                    match &mut trailers {
                        Some(held) => held.extend(more),
                        None => trailers = Some(more),
                    }
                }
            }
        }
    }
    Ok(Buffered {
        bytes: Bytes::from(buf),
        trailers,
        charge,
    })
}

/// A header block's size as HTTP/2 counts it (RFC 9113, section 6.5.2), the
/// measure hyper's 16 KiB `max_header_list_size` bounds.
fn header_list_size(headers: &HeaderMap) -> usize {
    headers
        .iter()
        .map(|(name, value)| name.as_str().len() + value.len() + 32)
        .sum()
}

/// Warn that the shared body budget is spent, at most once per
/// [`BUDGET_WARN_INTERVAL_SECS`].
pub(crate) fn warn_budget_spent() {
    static LAST_WARN: AtomicU64 = AtomicU64::new(0);
    if due(&LAST_WARN) {
        tracing::warn!(
            budget_bytes = BODY_BUDGET_BYTES,
            interval_secs = BUDGET_WARN_INTERVAL_SECS,
            "request refused: the shared request-body budget is spent. Logged at most once per \
             interval"
        );
    }
}

/// Warn that the address-reply budget is spent, at most once per
/// [`BUDGET_WARN_INTERVAL_SECS`].
fn warn_reply_budget_spent() {
    static LAST_WARN: AtomicU64 = AtomicU64::new(0);
    if due(&LAST_WARN) {
        tracing::warn!(
            budget_bytes = REPLY_BUDGET_BYTES,
            interval_secs = BUDGET_WARN_INTERVAL_SECS,
            "address query refused: the address-reply budget is spent. Logged at most once per \
             interval"
        );
    }
}

/// Whether a warning last logged at `last` may log again, and if so, record
/// now as its last time.
fn due(last: &AtomicU64) -> bool {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let then = last.load(Ordering::Relaxed);
    now.saturating_sub(then) >= BUDGET_WARN_INTERVAL_SECS
        && last
            .compare_exchange(then, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
}

/// The answer when the shared body budget is spent. UNAVAILABLE, because a
/// wallet retries it, and the condition passes once the load does.
fn budget_spent() -> Response<ProxyBody> {
    warn_budget_spent();
    grpc_error(
        GRPC_UNAVAILABLE,
        "zero-indexer-shim: too many request bodies in flight",
    )
}

/// Set once the hub has handed back a transaction on a consensus branch this
/// build does not know, and not cleared while the process runs: the build
/// cannot learn the branch. [`crate::proxy::SHIM_HEALTH`] reads it.
///
/// Set from a lookup reply and never from `SendTransaction`, although the same
/// parse failure shows up there first. A wallet chooses the bytes it sends, so
/// one request from anyone would turn `/healthz` red until a restart, and each
/// restart of an attested shim spends a certificate issuance. A lookup reply
/// that carries bytes comes from one of the hub's indexers, because the hub
/// answers for a queued transaction with none. An indexer that lies to the hub
/// can still set this. A wallet cannot.
pub(crate) static BEHIND_THE_CHAIN: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Handle a request routed to the `SendTransaction` method.
///
/// The HTTP method is not checked here or by the caller, on purpose: see rule 3
/// in [`crate::proxy`]. A backend that acts on a `GET` must not be handed one
/// the classifier never saw.
pub(crate) async fn send_transaction(
    req: Request<InboundBody>,
    pool: Arc<UpstreamPool>,
    diversion: Option<Arc<Diversion>>,
    budget: BodyBudget,
) -> Result<Response<ProxyBody>, BoxError> {
    let (parts, body) = req.into_parts();

    // One of the shim's three buffered bodies, bounded per body and in
    // aggregate. `get_transaction` and the attestation relay
    // (`proxy::forward_to_bootproofd`) buffer the other two.
    let read = read_body(body, MAX_SEND_TX_BYTES, &budget);
    let Buffered {
        bytes: frame,
        trailers,
        charge,
    } = match tokio::time::timeout(BODY_READ_TIMEOUT, read).await {
        Ok(Ok(buffered)) => buffered,
        Ok(Err(failure)) => return Ok(body_read_failed(failure)),
        // Fail closed, exactly as an oversized body does: an unclassifiable
        // transaction is never forwarded to the operator, because forwarding it
        // is the one outcome the whole component exists to prevent.
        Err(_) => {
            tracing::warn!(
                target: "zis::classify",
                "MIGRATION-FAILSAFE: SendTransaction body read timed out,                  refusing to forward a body that could not be classified"
            );
            return Ok(grpc_error(
                GRPC_DEADLINE_EXCEEDED,
                "zero-indexer-shim: SendTransaction body read timed out",
            ));
        }
    };

    // The decoded transaction is a second copy of most of the body, and it
    // lives as long as the body does, through the divert or the forward. Its
    // bound, the body's length, is charged before decoding, so a refused
    // request makes no copy. A body that yields no transaction returns it.
    let mut copy = Charge::default();
    if copy.add(&budget, frame.len()).is_err() {
        return Ok(budget_spent());
    }
    let (inspection, tx_data) = inspect(&parts.headers, &frame);
    let _copy = tx_data.is_some().then_some(copy);
    log_verdict(&inspection, &frame);

    // A network upgrade looks exactly like garbage to a shim built before it, and
    // both fold into `treat_as_migration`. Separating them costs nothing and is
    // the difference between "someone is sending junk" and "this shim can no
    // longer read the network's traffic because it was never redeployed".
    //
    // Reported ONCE, not per request. At an upgrade every transaction on the
    // network takes this arm, so a line each would flood the log for as long as
    // the shim runs -- and per-request lines are exactly what this file is
    // otherwise careful not to write. The condition is a property of the BUILD,
    // so saying it once says all of it, and the remedy it names is a redeploy.
    if inspection.is_unrecognised_branch() {
        static REPORTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if !REPORTED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            tracing::warn!(
                target: "zis::classify",
                "UNRECOGNISED CONSENSUS BRANCH: a transaction names a consensus branch this build does not know. With a hub it is refused, without one it is forwarded. If a network upgrade is live, every V5, V6 and V7 transaction on its branch is one of these: redeploy against a zebra that knows the branch. Reported once per process"
            );
        }
    }

    // A format NU7 retired can never be mined. With a hub, refuse one the
    // classifier would divert, and also one that carries Sapling data but
    // missed its lane: that verdict is PassThrough, and forwarding it hands
    // the operator the bytes. No node accepts either. Without a hub, both
    // still forward. Reported once: a line per refusal would tell the parent
    // host which connection sent one.
    if diversion.is_some()
        && inspection.is_retired_version()
        && (inspection.treat_as_migration() || inspection.has_sapling_data())
    {
        static REPORTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if !REPORTED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            tracing::warn!(
                target: "zis::classify",
                "RETIRED FORMAT: refused a V1 to V4 transaction, since no node accepts one after NU7. This is one the classifier would divert, or one with Sapling data that missed its lane. Reported once per process"
            );
        }
        return Ok(grpc_send_response(-1, RETIRED_VERSION));
    }

    // A migration bound for the hub is diverted here, and ONLY here does the
    // operator's indexer stay undialled: this function holds the pool and dials
    // it (below) solely on a pass-through verdict, or on a migration when no hub
    // is configured. Moving the dial out of `handle` is what makes that true.
    if inspection.treat_as_migration() {
        if let Some(diversion) = diversion {
            // A consensus branch this build does not know. If the bytes are
            // wrong, no node takes them. If a network upgrade is live and this
            // build predates it, every V5, V6 and V7 transaction on the new branch
            // looks like this one, ordinary payments included, and this shim
            // would divert them all (Hornby review, 2026-08-19). The ordinary
            // ones land in the hub's unverified lane, 16 entries a flush
            // window, and over the mixnet the wallet is told "sent" before the
            // hub can refuse. Forwarding bytes the shim could not read is the
            // leak it exists to prevent. So the wallet gets an error it can
            // act on. Reported once, above.
            if inspection.is_unrecognised_branch() {
                return Ok(grpc_send_response(-1, UNKNOWN_BRANCH));
            }
            // A zero-length transaction gets its own status, in `divert`.
            let empty = tx_data.as_ref().is_some_and(Bytes::is_empty);
            // Any other bytes that do not parse. No node accepts a transaction
            // its own parser rejects, so diverting these only published junk
            // through the hub's unverified lane, and the wallet was told "sent"
            // for bytes that never could be. Forwarding stays out: the shim
            // never hands the operator bytes it could not read. So the wallet
            // gets the refusal a node would give, and neither the hub nor the
            // operator sees the bytes. This replaces REVIEW #5 for the shim:
            // since the shim fails closed (#11), a refusal costs availability
            // and leaks nothing.
            if inspection.is_unparseable() && !empty {
                return Ok(grpc_send_response(-1, UNPARSEABLE));
            }
            return divert(&diversion, tx_data).await;
        }
        // Forward-only: no hub configured, so behave exactly like the merged
        // proof of concept and forward the migration to the operator. No
        // privacy, but no behaviour change until an operator sets `--hub`.
    }

    // Pass-through, or a migration with no hub: replay the ORIGINAL bytes to the
    // backing indexer, which sees exactly what the wallet sent, trailers and all.
    // The replayed bytes carry the charge, because h2 may hold them after this
    // handler returns.
    let upstream = pool.get().await?;
    let replay = ReplayBody::new(frame, trailers, charge).boxed_unsync();
    let resp = forward(upstream, Request::from_parts(parts, replay)).await?;
    Ok(resp.map(|body| body.map_err(BoxError::from).boxed_unsync()))
}

/// Send a migration to the hub instead of the operator's indexer, then answer
/// the wallet with a synthesized `SendResponse`. The operator's indexer is never
/// contacted on this path.
async fn divert(
    diversion: &Diversion,
    tx_data: Option<Bytes>,
) -> Result<Response<ProxyBody>, BoxError> {
    // A fail-safe verdict with no clean transaction bytes (compression flag,
    // truncated frame, undecodable RawTransaction): the shim cannot broadcast
    // what it could not read, and must not forward it to the operator. Fail
    // closed, per REVIEW #11: the wallet retries, and a migration is never leaked
    // to recover an availability failure.
    let Some(tx_data) = tx_data else {
        tracing::warn!(
            target: "zis::classify",
            "MIGRATION: body could not be read cleanly; failing closed rather than diverting or forwarding"
        );
        return Ok(grpc_error(
            GRPC_UNAVAILABLE,
            "zero-indexer-shim: could not divert transaction",
        ));
    };

    // EMPTY is not the same as absent, and it used to slip through here. A
    // five-byte gRPC frame decodes to a `RawTransaction` with empty `data`,
    // which is `Some(empty)` rather than `None`, so the guard above did not
    // fire; `Unparseable` then folds into `treat_as_migration`, and the empty
    // body was padded into a full `FRAME_BYTES` submission and dispatched to
    // every configured hub. That is roughly 45 Sphinx packets of the shim's one
    // throttled egress bought for five bytes in, from an unauthenticated
    // internet-facing listener -- about a byte per second holds the divert path
    // full (Hornby review, 2026-08-19).
    //
    // A wallet never sends a zero-length transaction, so refusing costs nothing
    // real. An unparseable payload with actual bytes never reaches here:
    // `send_transaction` refuses it with a `SendResponse` error.
    if tx_data.is_empty() {
        tracing::warn!(
            target: "zis::classify",
            "MIGRATION-FAILSAFE: empty transaction body; refusing rather than spending a \
             mixnet frame on it"
        );
        return Ok(grpc_error(
            GRPC_INVALID_ARGUMENT,
            "zero-indexer-shim: empty transaction",
        ));
    }

    match diversion.hub.submit(&tx_data).await {
        // Too large for the transport's fixed frame. RESOURCE_EXHAUSTED, not
        // UNAVAILABLE: this can never succeed, and UNAVAILABLE is the status
        // that tells a wallet to retry. It is never forwarded to the operator
        // and never broadcast another way; not fitting the frame is the price
        // of leaking zero bits of length.
        //
        // The log line carries the LIMIT, never the transaction's own size:
        // that number would otherwise reach the parent host, which is the one
        // reader D4 exists to keep it from.
        Ok(Submit::TooLarge { limit }) => {
            tracing::warn!(
                target: "zis::classify",
                limit,
                "MIGRATION: too large for the hub frame; refusing rather than diverting or forwarding"
            );
            Ok(grpc_error(
                GRPC_RESOURCE_EXHAUSTED,
                &format!("zero-indexer-shim: transaction exceeds the {limit}-byte hub frame limit"),
            ))
        }
        Ok(submit) => {
            // The SendTransaction reply is a `SendResponse { error_code,
            // error_message }`: on success `error_code` is 0 and `error_message`
            // carries the txid, exactly as lightwalletd answers, so an unmodified
            // wallet reads the txid it expects.
            let (error_code, message) = match submit {
                Submit::Accepted { txid } => (0, txid),
                Submit::AlreadyKnown { txid } => (0, txid.unwrap_or_default()),
                Submit::Rejected { reason } => (-1, reason),
                // Answered above, as a gRPC status rather than a SendResponse.
                Submit::TooLarge { .. } => unreachable!("handled in its own arm"),
            };

            // Nothing is recorded: the shim keeps no map of what it diverted. A
            // follow-up GetTransaction is answered by the hub, not from local
            // state, which is what makes this shim safe to restart or replicate.

            tracing::info!(
                target: "zis::classify",
                accepted = error_code == 0,
                "migration diverted to the hub"
            );
            Ok(grpc_send_response(error_code, &message))
        }
        Err(err) => {
            // Hub unreachable after the client's own attempt. Fail closed; do NOT
            // fall back to the operator's indexer (that is the leak) or to direct
            // broadcast (off by default, REVIEW #11).
            tracing::warn!(target: "zis::classify", %err, "hub unreachable; failing closed");
            Ok(grpc_error(
                GRPC_UNAVAILABLE,
                "zero-indexer-shim: hub unreachable",
            ))
        }
    }
}

/// What a wallet is told, when a hub is configured, for a V1 to V4 transaction
/// the classifier would divert, or a V1 to V4 transaction with Sapling data.
/// `error_code` -1, as for a hub refusal.
const RETIRED_VERSION: &str =
    "zero-indexer-shim: transaction versions before 5 are not valid since NU7 (ZIP 2003)";

/// What a wallet is told when it sends a transaction on a consensus branch
/// this build does not know and a hub is configured. `error_code` -1, as for a
/// hub refusal.
const UNKNOWN_BRANCH: &str =
    "zero-indexer-shim: this server does not know the transaction's consensus branch ID";

/// What a wallet is told when it sends bytes that do not parse as a Zcash
/// transaction on a known branch and a hub is configured. `error_code` -1, as
/// for a hub refusal.
const UNPARSEABLE: &str = "zero-indexer-shim: the transaction bytes do not parse";

/// A synthesized unary `SendTransaction` response: the framed `SendResponse`
/// message with a `grpc-status: 0` trailer, the exact shape a real indexer's
/// reply has, so the wallet cannot tell the transaction was diverted.
fn grpc_send_response(error_code: i32, error_message: &str) -> Response<ProxyBody> {
    let message = SendResponse {
        error_code,
        error_message: error_message.to_owned(),
    }
    .encode_to_vec();
    grpc_unary(&message)
}

/// Handle `GetTransaction`.
///
/// With a hub configured, EVERY `GetTransaction` is answered via the hub and NONE
/// reaches the operator's indexer. A stateless shim cannot tell a migration's
/// txid from any other, so the only way to keep a migration's follow-up query
/// off the operator is to route them all to the hub, which answers from its
/// queue (a diverted, unflushed migration) or from its own indexer. Forward-only
/// mode (no hub) passes through to the operator unchanged.
pub(crate) async fn get_transaction(
    req: Request<InboundBody>,
    pool: Arc<UpstreamPool>,
    diversion: Option<Arc<Diversion>>,
    budget: BodyBudget,
) -> Result<Response<ProxyBody>, BoxError> {
    // No hub: nothing is diverted and there is nothing to hide, so relay
    // untouched, without buffering.
    let Some(diversion) = diversion else {
        return pass_through(req, pool).await;
    };

    let (parts, body) = req.into_parts();
    // `_charge` holds this request's share of the budget until it returns.
    let Buffered {
        bytes: frame,
        charge: _charge,
        ..
    } = match buffer_request(body, MAX_TX_FILTER_BYTES, &budget, "GetTransaction").await {
        Ok(buffered) => buffered,
        Err(refusal) => return Ok(*refusal),
    };

    let filter = match decode_tx_filter(&parts.headers, &frame) {
        Ok(filter) => filter,
        // With a hub configured this path may never dial the operator, so an
        // undecodable request is a terminal INVALID_ARGUMENT, not a forward.
        Err(reason) => {
            return Ok(grpc_error(
                GRPC_INVALID_ARGUMENT,
                &format!("zero-indexer-shim: GetTransaction: {reason}"),
            ))
        }
    };

    // Validate the filter locally, matching lightwalletd and Zaino, so a bad
    // filter never becomes a hub round trip.
    if filter.hash.is_empty() {
        let message = if filter.block.is_some() {
            "GetTransaction: specify a txid, not a blockhash+num"
        } else {
            "GetTransaction: specify a txid"
        };
        return Ok(grpc_error(
            GRPC_INVALID_ARGUMENT,
            &format!("zero-indexer-shim: {message}"),
        ));
    }
    if filter.hash.len() != 32 {
        return Ok(grpc_error(
            GRPC_INVALID_ARGUMENT,
            &format!(
                "zero-indexer-shim: GetTransaction: transaction ID has invalid length: {}",
                filter.hash.len()
            ),
        ));
    }

    match diversion.hub.get_transaction(&filter.hash).await {
        // The hub's queue-hit sentinel: found, height 0, no bytes. Since
        // 45e408f0ff the hub answers a lookup for a QUEUED migration this way,
        // because the lookup is unauthenticated on both transports and serving
        // a not-yet-published migration's bytes to whoever asks would let a
        // third party broadcast it first. Relaying the sentinel is the whole
        // point of it: height 0 is the mempool sentinel, and it is the
        // existence-and-status signal this stateless shim has nothing else to
        // answer from. A wallet renders "pending" from it.
        //
        // It must not go through the L4 guard below. The guard verifies the
        // RETURNED BYTES against the queried txid, and there are none here; it
        // would deserialize an empty body, fail, and turn every queued
        // migration into NOT_FOUND. Nor is there anything for it to protect:
        // the attack L4 exists to stop is a hub substituting a DIFFERENT
        // transaction's bytes, which an empty body cannot do.
        //
        // Height 0 only. A mined transaction always has bytes, so an empty body
        // at a nonzero height is not a queue hit and is not something to hand a
        // wallet as a transaction; it falls through to the arm below, where the
        // guard refuses it.
        Ok(Lookup::Found { data, height }) if data.is_empty() && height == 0 => {
            Ok(get_transaction_response(&data, height))
        }
        Ok(Lookup::Found { data, height }) => {
            // L4: verify the hub returned the transaction that was ASKED for. A
            // hub, buggy or hostile, that answers a query with a DIFFERENT
            // transaction must not have it served to the wallet as the answer:
            // the wallet asked for one txid and would take whatever bytes came
            // back as that txid. On a mismatch, fail closed as not_found rather
            // than serve the wrong transaction. This binds both transports, since
            // both arrive here as `Lookup::Found`.
            if lookup_is_for_query(&data, &filter.hash) {
                Ok(get_transaction_response(&data, height))
            } else if classify_with_evidence(&data).is_unrecognised_branch() {
                // Not a different transaction: one this build cannot read,
                // because it does not know its consensus branch. Either the
                // chain has moved past the build or one of the hub's indexers
                // is lying. `/healthz` reports it. Logged once, for the reason
                // `send_transaction` gives: at an upgrade every lookup of a
                // mined transaction lands here.
                if !BEHIND_THE_CHAIN.swap(true, std::sync::atomic::Ordering::Relaxed) {
                    tracing::warn!(
                        target: "zis::classify",
                        "UNRECOGNISED CONSENSUS BRANCH: the hub returned a transaction on a consensus branch this build does not know, so lookups of such transactions answer NOT_FOUND. Reported once per process"
                    );
                }
                Ok(grpc_error(GRPC_NOT_FOUND, &not_found_message(&filter.hash)))
            } else {
                tracing::warn!(
                    target: "zis::classify",
                    "the hub returned a transaction whose txid does not match the query; refusing it"
                );
                Ok(grpc_error(GRPC_NOT_FOUND, &not_found_message(&filter.hash)))
            }
        }
        Ok(Lookup::NotFound) => Ok(grpc_error(GRPC_NOT_FOUND, &not_found_message(&filter.hash))),
        Err(err) => {
            // Fail closed. Never fall back to the operator's indexer: answering a
            // migration's follow-up query there is the exact leak this prevents.
            tracing::warn!(target: "zis::classify", %err, "hub lookup failed; failing closed");
            Ok(grpc_error(
                GRPC_UNAVAILABLE,
                "zero-indexer-shim: hub unreachable",
            ))
        }
    }
}

/// Buffer a request body of at most `cap` bytes for `method`, or answer with
/// the refusal for a body that cannot be read.
async fn buffer_request(
    body: InboundBody,
    cap: usize,
    budget: &BodyBudget,
    method: &str,
) -> Result<Buffered, Box<Response<ProxyBody>>> {
    match tokio::time::timeout(BODY_READ_TIMEOUT, read_body(body, cap, budget)).await {
        Ok(Ok(buffered)) => Ok(buffered),
        Ok(Err(ReadFailure::BudgetSpent)) => Err(Box::new(budget_spent())),
        Ok(Err(_)) => Err(Box::new(grpc_error(
            GRPC_CANCELLED,
            &format!("zero-indexer-shim: {method} body could not be read"),
        ))),
        Err(_) => Err(Box::new(grpc_error(
            GRPC_DEADLINE_EXCEEDED,
            &format!("zero-indexer-shim: {method} body read timed out"),
        ))),
    }
}

/// Unwrap a single gRPC-framed `TxFilter` out of a `GetTransaction` request.
///
/// Strict, like `inspect`: identity encoding only, the 5-byte length prefix must
/// exactly account for the rest of the body, and the message must decode. A
/// request that fails any of these is INVALID_ARGUMENT, never forwarded.
fn decode_tx_filter(headers: &HeaderMap, frame: &[u8]) -> Result<TxFilter, &'static str> {
    TxFilter::decode(single_message(headers, frame)?).map_err(|_| "could not decode TxFilter")
}

/// The one message of a unary or server-streaming request body. See
/// [`for_each_message`].
fn single_message<'a>(headers: &HeaderMap, body: &'a [u8]) -> Result<&'a [u8], &'static str> {
    let mut first = None;
    let count = for_each_message(headers, body, |message| {
        first.get_or_insert(message);
        Ok(())
    })?;
    match (count, first) {
        (1, Some(message)) => Ok(message),
        _ => Err("request is not a single identity-coded frame"),
    }
}

/// Hand each message of a gRPC body to `each`, in order, and return how many
/// there were. Identity encoding only: a `grpc-encoding` other than `identity`
/// or a frame with its compression flag set is refused, and so is a length
/// prefix that overruns the body.
fn for_each_message<'a>(
    headers: &HeaderMap,
    mut body: &'a [u8],
    mut each: impl FnMut(&'a [u8]) -> Result<(), &'static str>,
) -> Result<usize, &'static str> {
    if let Some(encoding) = headers.get("grpc-encoding") {
        if encoding.as_bytes() != b"identity" {
            return Err("a compressed request is not supported");
        }
    }
    let mut count = 0;
    while !body.is_empty() {
        if body.len() < GRPC_PREFIX_LEN || body[0] != 0 {
            return Err("request is not a single identity-coded frame");
        }
        let declared = u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
        let end = GRPC_PREFIX_LEN
            .checked_add(declared)
            .filter(|end| *end <= body.len())
            .ok_or("request frame length does not match its body")?;
        each(&body[GRPC_PREFIX_LEN..end])?;
        count += 1;
        body = &body[end..];
    }
    Ok(count)
}

/// The six transparent-address methods. With a hub configured, each is
/// answered by the hub's indexer and never reaches the operator's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressMethod {
    TaddressTxids,
    TaddressTransactions,
    TaddressBalance,
    TaddressBalanceStream,
    AddressUtxos,
    AddressUtxosStream,
}

/// The gRPC service of every method this shim decodes, as a path prefix.
const SERVICE_PATH: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/";

impl AddressMethod {
    pub const ALL: [Self; 6] = [
        Self::TaddressTxids,
        Self::TaddressTransactions,
        Self::TaddressBalance,
        Self::TaddressBalanceStream,
        Self::AddressUtxos,
        Self::AddressUtxosStream,
    ];

    /// The gRPC method name.
    pub fn name(self) -> &'static str {
        match self {
            Self::TaddressTxids => "GetTaddressTxids",
            Self::TaddressTransactions => "GetTaddressTransactions",
            Self::TaddressBalance => "GetTaddressBalance",
            Self::TaddressBalanceStream => "GetTaddressBalanceStream",
            Self::AddressUtxos => "GetAddressUtxos",
            Self::AddressUtxosStream => "GetAddressUtxosStream",
        }
    }

    /// The method whose gRPC path is exactly `path`.
    pub fn from_path(path: &str) -> Option<Self> {
        let name = path.strip_prefix(SERVICE_PATH)?;
        Self::ALL.into_iter().find(|method| method.name() == name)
    }
}

/// Cap on a buffered transparent-address request: the hub's own cap. A
/// wallet's address list is a few dozen addresses of about 36 bytes each.
const MAX_ADDRESS_QUERY_BYTES: usize = 15 * 1024;

/// Handle a transparent-address method.
///
/// With a hub configured, the request is decoded, encoded again, and sent to
/// the hub, which answers it from its own indexer. The operator's indexer gets
/// no connection. `GetTaddressBalanceStream` goes to the hub as one
/// `GetTaddressBalance` for the same addresses, which has the same answer. The
/// hub's reply messages must decode as the method's reply type, or the shim
/// fails closed. Forward-only mode (no hub) passes through.
pub(crate) async fn address_query(
    req: Request<InboundBody>,
    pool: Arc<UpstreamPool>,
    diversion: Option<Arc<Diversion>>,
    budget: BodyBudget,
    method: AddressMethod,
) -> Result<Response<ProxyBody>, BoxError> {
    let Some(diversion) = diversion else {
        return pass_through(req, pool).await;
    };
    let name = method.name();

    let (parts, body) = req.into_parts();
    // `_charge` holds this request's share of the budget until it returns.
    let Buffered {
        bytes: frame,
        charge: _charge,
        ..
    } = match buffer_request(body, MAX_ADDRESS_QUERY_BYTES, &budget, name).await {
        Ok(buffered) => buffered,
        Err(refusal) => return Ok(*refusal),
    };

    let (hub_method, request) = match hub_request(method, &parts.headers, &frame) {
        Ok(request) => request,
        Err(reason) => {
            return Ok(grpc_error(
                GRPC_INVALID_ARGUMENT,
                &format!("zero-indexer-shim: {name}: {reason}"),
            ))
        }
    };

    let Some(_in_flight) = diversion.address_queries.take().await else {
        return Ok(grpc_error(
            GRPC_UNAVAILABLE,
            &format!("zero-indexer-shim: {name}: too many address queries in flight"),
        ));
    };
    match diversion
        .hub
        .address_query(hub_method.name(), &request)
        .await
    {
        Ok(QueryReply {
            status: 0,
            messages,
        }) => match check_reply(method, &messages) {
            Ok(()) => Ok(charged_reply(messages, &diversion.replies)),
            Err(reason) => {
                tracing::warn!(
                    target: "zis::classify",
                    method = name,
                    reason,
                    "the hub's address-query reply does not fit the method; refusing it"
                );
                Ok(grpc_error(
                    GRPC_UNAVAILABLE,
                    "zero-indexer-shim: the hub's reply could not be used",
                ))
            }
        },
        Ok(QueryReply { status, .. }) if status <= 16 => Ok(grpc_error(
            status,
            &format!(
                "zero-indexer-shim: {name}: the hub's indexer answered with gRPC status {status}"
            ),
        )),
        Ok(QueryReply { status, .. }) => {
            tracing::warn!(target: "zis::classify", method = name, status, "the hub answered an address query with an unknown gRPC status; failing closed");
            Ok(grpc_error(
                GRPC_UNAVAILABLE,
                "zero-indexer-shim: the hub's reply could not be used",
            ))
        }
        Err(err) => {
            // Fail closed. Never fall back to the operator's indexer.
            tracing::warn!(target: "zis::classify", method = name, %err, "hub address query failed; failing closed");
            Ok(grpc_error(
                GRPC_UNAVAILABLE,
                "zero-indexer-shim: hub unreachable",
            ))
        }
    }
}

/// The method to ask the hub and its request message, encoded from the
/// decoded request, so that only fields this build knows reach the hub.
fn hub_request(
    method: AddressMethod,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(AddressMethod, Vec<u8>), &'static str> {
    const UNDECODABLE: &str = "could not decode the request";
    let request = match method {
        AddressMethod::TaddressTxids | AddressMethod::TaddressTransactions => {
            TransparentAddressBlockFilter::decode(single_message(headers, body)?)
                .map_err(|_| UNDECODABLE)?
                .encode_to_vec()
        }
        AddressMethod::TaddressBalance => AddressList::decode(single_message(headers, body)?)
            .map_err(|_| UNDECODABLE)?
            .encode_to_vec(),
        AddressMethod::TaddressBalanceStream => {
            let mut addresses = Vec::new();
            for_each_message(headers, body, |message| {
                let address = Address::decode(message).map_err(|_| UNDECODABLE)?;
                addresses.push(address.address);
                Ok(())
            })?;
            let list = AddressList { addresses }.encode_to_vec();
            return Ok((AddressMethod::TaddressBalance, list));
        }
        AddressMethod::AddressUtxos | AddressMethod::AddressUtxosStream => {
            GetAddressUtxosArg::decode(single_message(headers, body)?)
                .map_err(|_| UNDECODABLE)?
                .encode_to_vec()
        }
    };
    Ok((method, request))
}

/// Whether the hub's reply `messages` fit `method`: each decodes as the
/// method's reply type, and a unary method has exactly one. Each message is
/// decoded and dropped in turn, so a reply of many small frames holds one.
fn check_reply(method: AddressMethod, messages: &[u8]) -> Result<(), &'static str> {
    const NOT_THE_REPLY: &str = "the messages do not decode as the method's reply";
    let unary = matches!(
        method,
        AddressMethod::TaddressBalance
            | AddressMethod::TaddressBalanceStream
            | AddressMethod::AddressUtxos
    );
    let mut seen = 0;
    let count = for_each_message(&HeaderMap::new(), messages, |message| {
        seen += 1;
        let decodes = match method {
            AddressMethod::TaddressTxids | AddressMethod::TaddressTransactions => {
                RawTransaction::decode(message).is_ok()
            }
            AddressMethod::TaddressBalance | AddressMethod::TaddressBalanceStream => {
                Balance::decode(message).is_ok()
            }
            AddressMethod::AddressUtxos => GetAddressUtxosReplyList::decode(message).is_ok(),
            AddressMethod::AddressUtxosStream => GetAddressUtxosReply::decode(message).is_ok(),
        };
        if decodes && !(unary && seen > 1) {
            Ok(())
        } else {
            Err(NOT_THE_REPLY)
        }
    })?;
    if unary && count != 1 {
        return Err(NOT_THE_REPLY);
    }
    Ok(())
}

/// Whether the transaction the hub returned is actually the one that was queried
/// (L4). Compute the returned transaction's txid and compare it to the queried
/// hash. Bytes that do not parse cannot be verified and do not match. Bytes with
/// anything after the transaction count as unparsed. Both byte orders are
/// accepted, because a txid's wire (internal) order is the reverse of its display
/// order and the hub checks both against its queue; matching either confirms
/// identity, and a different transaction matches neither.
fn lookup_is_for_query(tx_bytes: &[u8], wire_hash: &[u8]) -> bool {
    let Ok(tx) = parse_exact(tx_bytes) else {
        return false;
    };
    let txid = tx.hash().to_string();
    let direct = hex_prefix(wire_hash, wire_hash.len());
    let mut reversed = wire_hash.to_vec();
    reversed.reverse();
    let reversed = hex_prefix(&reversed, reversed.len());
    txid.eq_ignore_ascii_case(&direct) || txid.eq_ignore_ascii_case(&reversed)
}

/// The message lightwalletd returns for an unknown txid, naming the DISPLAY txid
/// (the byte-reverse of the wire hash). The wallet already knows its own txid, so
/// echoing it here reveals nothing, and it goes only to the wallet over its TLS
/// link, never to a log.
fn not_found_message(wire_hash: &[u8]) -> String {
    let mut display = wire_hash.to_vec();
    display.reverse();
    format!(
        "zero-indexer-shim: GetTransaction: getrawtransaction {} failed: -5: No such mempool or main chain transaction",
        hex_prefix(&display, display.len())
    )
}

/// A synthesized `GetTransaction` reply carrying what the hub returned. Height 0
/// is the mempool sentinel; a mined transaction relays the indexer's height. The
/// bytes are the hub's verbatim, and for a queue hit there are none: the hub
/// withholds a queued migration's bytes, and the wallet that sent it already has
/// them.
fn get_transaction_response(tx_bytes: &[u8], height: u64) -> Response<ProxyBody> {
    let message = RawTransaction {
        data: tx_bytes.to_vec().into(),
        height,
    }
    .encode_to_vec();
    grpc_unary(&message)
}

/// Frame one unary protobuf message into a gRPC response with a `grpc-status: 0`
/// trailer, the shape a real indexer's unary reply has.
fn grpc_unary(message: &[u8]) -> Response<ProxyBody> {
    let mut framed = Vec::with_capacity(GRPC_PREFIX_LEN + message.len());
    framed.push(0);
    framed.extend_from_slice(&(message.len() as u32).to_be_bytes());
    framed.extend_from_slice(message);
    grpc_messages(Bytes::from(framed), Charge::default())
}

/// The hub's address-query reply, charged to `replies` until the response is
/// dropped, or UNAVAILABLE when that budget is spent. A wallet can hold a
/// reply unread long after the hub has answered.
fn charged_reply(messages: Bytes, replies: &BodyBudget) -> Response<ProxyBody> {
    let mut charge = Charge::default();
    match charge.add(replies, messages.len()) {
        Ok(()) => grpc_messages(messages, charge),
        Err(BudgetSpent) => {
            warn_reply_budget_spent();
            grpc_error(
                GRPC_UNAVAILABLE,
                "zero-indexer-shim: too many address-query replies held",
            )
        }
    }
}

/// A gRPC response of messages that are already framed, with a
/// `grpc-status: 0` trailer. The body holds `charge` until it is dropped.
fn grpc_messages(framed: Bytes, charge: Charge) -> Response<ProxyBody> {
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static("0"));

    let body = ReplayBody::new(framed, Some(trailers), charge).boxed_unsync();
    let mut resp = Response::new(body);
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/grpc"),
    );
    resp
}

/// A `SendTransaction` body read that failed, refused in every mode, by cause.
///
/// A body read fails for three different reasons, and telling an operator the
/// wrong one costs them an afternoon: the body really did exceed
/// [`MAX_SEND_TX_BYTES`], the shared budget was spent, or the CLIENT's body
/// stream errored (a reset mid-upload, a broken connection, a content-length
/// mismatch). The first and last are fail-safes with the fail-safe log line;
/// each reason gets its own gRPC status.
fn body_read_failed(failure: ReadFailure) -> Response<ProxyBody> {
    let err = match failure {
        ReadFailure::TooLarge => {
            tracing::warn!(
                target: "zis::classify",
                limit = MAX_SEND_TX_BYTES,
                "MIGRATION-FAILSAFE: SendTransaction body exceeded the buffer limit, \
                 refusing to forward a body that could not be classified"
            );
            return grpc_error(
                GRPC_RESOURCE_EXHAUSTED,
                "zero-indexer-shim: SendTransaction body too large to classify",
            );
        }
        ReadFailure::BudgetSpent => return budget_spent(),
        ReadFailure::Client(err) => err,
    };

    tracing::warn!(
        target: "zis::classify",
        %err,
        "MIGRATION-FAILSAFE: SendTransaction body could not be read from the client, \
         refusing to forward a body that could not be classified"
    );
    grpc_error(
        GRPC_CANCELLED,
        "zero-indexer-shim: SendTransaction body could not be read",
    )
}

/// What the shim was able to learn about one `SendTransaction` body.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Inspection {
    /// The transaction bytes reached the classifier. Carries its verdict.
    Classified(Evidence),
    /// The body could not be unwrapped far enough to classify it. Fail-safe:
    /// production treats this as a migration.
    Failsafe {
        reason: &'static str,
        detail: Option<String>,
    },
}

impl Inspection {
    fn failsafe(reason: &'static str) -> Self {
        Inspection::Failsafe {
            reason,
            detail: None,
        }
    }

    fn failsafe_with(reason: &'static str, detail: impl Into<String>) -> Self {
        Inspection::Failsafe {
            reason,
            detail: Some(detail.into()),
        }
    }

    /// True when the body failed to parse specifically because it names a
    /// consensus branch this build does not know. A `Failsafe` never qualifies:
    /// it never reached the classifier, so there is no branch to complain about.
    fn is_unrecognised_branch(&self) -> bool {
        match self {
            Inspection::Classified(evidence) => evidence.is_unrecognised_branch(),
            Inspection::Failsafe { .. } => false,
        }
    }

    /// The routing decision. `true` means "do not hand this to the backing
    /// indexer": with a hub, divert or refuse it. A forward-only shim (no hub)
    /// forwards regardless and only logs this.
    fn treat_as_migration(&self) -> bool {
        match self {
            // Note the call: branching on `treat_as_migration()` rather than on
            // `== Class::Migration` is what folds `Unparseable` into the
            // migration arm. A match that let `Unparseable` fall through to
            // pass-through would be the leak.
            Inspection::Classified(evidence) => evidence.class.treat_as_migration(),
            Inspection::Failsafe { .. } => true,
        }
    }

    /// True when the transaction bytes reached the classifier and did not
    /// parse as one transaction that occupies every byte. A transaction
    /// followed by more bytes qualifies: a retired format with one extra byte
    /// would otherwise skip the version check and reach the hub. A `Failsafe`
    /// never qualifies: its body never yielded transaction bytes, and `divert`
    /// fails it closed.
    fn is_unparseable(&self) -> bool {
        match self {
            Inspection::Classified(evidence) => evidence.class == Class::Unparseable,
            Inspection::Failsafe { .. } => false,
        }
    }

    /// True for a V1 to V4 transaction. ZIP 2003 retired V4 at NU7 and the
    /// older formats went before it, so no node accepts one. A body that did
    /// not parse has no version to judge and is `false`.
    fn is_retired_version(&self) -> bool {
        match self {
            Inspection::Classified(evidence) => {
                matches!(evidence.version.as_str(), "V1" | "V2" | "V3" | "V4")
            }
            Inspection::Failsafe { .. } => false,
        }
    }

    /// Sapling shielded data. A bundle is non-empty, so spends or outputs
    /// above zero is the presence check (`classify::is_sapling_touching`).
    fn has_sapling_data(&self) -> bool {
        match self {
            Inspection::Classified(evidence) => {
                evidence.sapling_spends > 0 || evidence.sapling_outputs > 0
            }
            Inspection::Failsafe { .. } => false,
        }
    }
}

/// Unwrap one buffered unary request body down to the transaction bytes and
/// classify them. Pure: no I/O, no state.
fn inspect(headers: &HeaderMap, frame: &[u8]) -> (Inspection, Option<Bytes>) {
    // Message-level compression is negotiated by header and flagged per
    // message. A compressed body is not the protobuf we would decode, so it
    // fails safe here. Note that this is the SECOND line of defence, not the
    // first: `proxy::normalize_response_encoding` rewrites the indexer's
    // advertised `grpc-accept-encoding` to `identity` on the way back, so a
    // wallet never negotiates message compression through the shim in the first
    // place. Without that, an operator could blind the classifier by turning
    // compression on in their own indexer.
    if let Some(encoding) = headers.get("grpc-encoding") {
        if encoding.as_bytes() != b"identity" {
            return (
                Inspection::failsafe_with(
                    "grpc-encoding is not identity",
                    String::from_utf8_lossy(encoding.as_bytes()).into_owned(),
                ),
                None,
            );
        }
    }

    if frame.len() < GRPC_PREFIX_LEN {
        return (
            Inspection::failsafe("gRPC frame shorter than its 5-byte prefix"),
            None,
        );
    }
    if frame[0] != 0 {
        return (Inspection::failsafe("gRPC compression flag set"), None);
    }

    let declared = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize;
    // `checked_add`, because `declared` is attacker-controlled and 32-bit
    // targets exist: `GRPC_PREFIX_LEN + declared` can wrap, which in a debug
    // build panics inside the proxy instead of landing in this fail-safe.
    let Some(message) = GRPC_PREFIX_LEN
        .checked_add(declared)
        .and_then(|end| frame.get(GRPC_PREFIX_LEN..end))
    else {
        return (
            Inspection::failsafe_with(
                "gRPC message truncated",
                format!(
                    "declared {declared} bytes, body carries {}",
                    frame.len() - GRPC_PREFIX_LEN
                ),
            ),
            None,
        );
    };
    // A unary request carries exactly one message and nothing after it.
    if message.len() != frame.len() - GRPC_PREFIX_LEN {
        return (
            Inspection::failsafe_with(
                "trailing bytes after the unary gRPC message",
                format!(
                    "declared {declared} bytes, body carries {}",
                    frame.len() - GRPC_PREFIX_LEN
                ),
            ),
            None,
        );
    }

    match RawTransaction::decode(message) {
        // `data` is the serialized Zcash transaction: the only value the
        // classifier ever sees, and the exact bytes the hub broadcasts.
        Ok(raw) => {
            let evidence = classify_with_evidence(&raw.data);
            (Inspection::Classified(evidence), Some(raw.data))
        }
        Err(err) => (
            Inspection::failsafe_with("RawTransaction decode failed", err.to_string()),
            None,
        ),
    }
}

/// Log the classification verdict -- as a COUNT, not a description.
///
/// This used to be "the proof of concept's visible output" and logged, at INFO
/// (the default level), every diverted transaction's expiry height, its
/// Orchard/Ironwood/Sapling value balances, action count, input/output counts
/// and length; the failsafe arms additionally logged a hex prefix of the raw
/// body. In an enclave the log reaches the parent host, so that was a
/// fingerprint the operator could hold until the flush and match against the
/// batch when it published -- exactly the wallet-to-txid link the shim exists to
/// break. The `TooLarge` arm in `send_transaction` already refused to log the
/// size for this reason; the rest of the file had not caught up.
///
/// So: the INFO line carries the class and the disposition and nothing else,
/// which is what an operator needs to see that diversion is happening. Every
/// per-transaction field is on a DEBUG line, which is off by default and which
/// the operator guide already says never to raise in a deployed enclave. The
/// hex body prefix is gone entirely: there is no diagnostic value in raw
/// transaction bytes that justifies writing them where the operator can read
/// them.
fn log_verdict(inspection: &Inspection, frame: &[u8]) {
    // What a shim with a hub does with it. It diverts a migration, except the
    // kinds `send_transaction` refuses first, and the line must not claim a
    // diversion that does not happen. An unknown branch is one kind of
    // unparseable.
    let diverted_in_production = inspection.treat_as_migration()
        && !inspection.is_retired_version()
        && !inspection.is_unparseable();

    match inspection {
        Inspection::Classified(evidence) => {
            let class = match evidence.class {
                Class::Migration => "migration",
                Class::PassThrough => "passthrough",
                Class::Unparseable => "unparseable",
            };
            tracing::info!(
                target: "zis::classify",
                class,
                diverted_in_production,
                "SendTransaction classified"
            );
            // The evidence behind the verdict, for local debugging only. Never
            // at info: see the doc comment above.
            tracing::debug!(
                target: "zis::classify",
                class,
                version = %evidence.version,
                orchard_actions = evidence.orchard_actions,
                transparent_only = evidence.transparent_only,
                orchard_vb = %format!("{:+}", evidence.orchard_vb),
                ironwood_vb = %format!("{:+}", evidence.ironwood_vb),
                sapling_vb = %format!("{:+}", evidence.sapling_vb),
                sapling_spends = evidence.sapling_spends,
                sapling_outputs = evidence.sapling_outputs,
                expiry = ?evidence.expiry_height,
                inputs = evidence.inputs,
                outputs = evidence.outputs,
                tx_len = evidence.len,
                error = evidence.error.as_deref().unwrap_or("(none)"),
                frame_len = frame.len(),
                "classification evidence"
            );
        }
        Inspection::Failsafe { reason, detail } => {
            // A failsafe is a real operational signal (the classifier could not
            // run at all), so it stays at warn -- but with the REASON, not the
            // body. `frame_len` alone is not a fingerprint; a body prefix is.
            tracing::warn!(
                target: "zis::classify",
                reason,
                detail = detail.as_deref().unwrap_or("(none)"),
                frame_len = frame.len(),
                diverted_in_production,
                "MIGRATION-FAILSAFE: SendTransaction body could not be classified, \
                 treating as migration"
            );
        }
    }
}

/// Lowercase hex of the first `n` bytes. Local so the shipped binary does not
/// link a hex crate for one log line.
fn hex_prefix(bytes: &[u8], n: usize) -> String {
    use std::fmt::Write;

    let mut out = String::with_capacity(2 * n);
    for byte in bytes.iter().take(n) {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Replays a buffered request body: one DATA frame, then the client's trailers
/// if it sent any. Byte-exact, which is what makes the interception invisible
/// to the backing indexer.
///
/// The frame's bytes own the body's budget charge, and the body keeps a
/// reference to them until it is dropped, after its trailers are handed off.
/// h2 holds the bytes until the upstream takes them or the stream ends, so the
/// charge is returned when both are done with them.
pub struct ReplayBody {
    data: Option<Bytes>,
    trailers: Option<HeaderMap>,
    _charged: Bytes,
}

impl ReplayBody {
    pub(crate) fn new(data: Bytes, trailers: Option<HeaderMap>, charge: Charge) -> Self {
        let charged = Bytes::from_owner(Charged {
            bytes: data,
            _charge: charge,
        });
        ReplayBody {
            data: Some(charged.clone()),
            trailers,
            _charged: charged,
        }
    }
}

/// A buffer and its budget charge, dropped together.
struct Charged {
    bytes: Bytes,
    _charge: Charge,
}

impl AsRef<[u8]> for Charged {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Body for ReplayBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        if let Some(data) = this.data.take() {
            if !data.is_empty() {
                return Poll::Ready(Some(Ok(Frame::data(data))));
            }
        }
        if let Some(trailers) = this.trailers.take() {
            return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
        }
        Poll::Ready(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A real V6 carrying Orchard actions: Orchard(+250_000),
    /// Ironwood(-240_000). Same fixture the classifier's own vector tests use.
    const V6_MIGRATION: &[u8] = include_bytes!("../tests/fixtures/v6_migration.bin");

    /// The same shape reversed: Orchard(-250_000), Ironwood(+240_000). The
    /// Orchard actions are still there, so the verdict is unchanged.
    const V6_REVERSE: &[u8] = include_bytes!("../tests/fixtures/v6_reverse.bin");

    /// V6 with an Ironwood bundle and NO Orchard bundle: ordinary commerce in
    /// the new pool, and the pass-through case at this layer.
    const V6_IRONWOOD_ONLY: &[u8] = include_bytes!("../tests/fixtures/v6_ironwood_only.bin");

    /// V6 with transparent parts only, spending one prevout: the second leg of a
    /// TEX payment.
    const V6_TRANSPARENT_ONLY: &[u8] = include_bytes!("../tests/fixtures/v6_transparent_only.bin");

    /// Wrap transaction bytes in a `RawTransaction` inside a gRPC length prefix,
    /// the way a wallet's gRPC client does.
    fn framed(tx: &[u8]) -> Vec<u8> {
        let message = RawTransaction {
            data: tx.to_vec().into(),
            height: 0,
        }
        .encode_to_vec();

        let mut frame = Vec::with_capacity(GRPC_PREFIX_LEN + message.len());
        frame.push(0);
        frame.extend_from_slice(&(message.len() as u32).to_be_bytes());
        frame.extend_from_slice(&message);
        frame
    }

    fn classified(inspection: &Inspection) -> Class {
        match inspection {
            Inspection::Classified(evidence) => evidence.class,
            other => panic!("expected a classified body, got {other:?}"),
        }
    }

    #[test]
    fn a_framed_migration_reaches_the_classifier() {
        let (inspection, _) = inspect(&HeaderMap::new(), &framed(V6_MIGRATION));
        assert_eq!(classified(&inspection), Class::Migration);
        assert!(inspection.treat_as_migration());
    }

    #[test]
    fn a_framed_ironwood_only_transaction_is_a_pass_through() {
        // No Orchard bundle, so nothing about legacy Orchard holdings is on the
        // wire and the transaction is forwarded. This is ordinary commerce in
        // the new pool, which the widened rule must not swallow.
        let (inspection, _) = inspect(&HeaderMap::new(), &framed(V6_IRONWOOD_ONLY));
        assert_eq!(classified(&inspection), Class::PassThrough);
        assert!(!inspection.treat_as_migration());
    }

    #[test]
    fn a_framed_transparent_only_spend_is_a_migration() {
        let (inspection, _) = inspect(&HeaderMap::new(), &framed(V6_TRANSPARENT_ONLY));
        assert_eq!(classified(&inspection), Class::Migration);
        assert!(inspection.treat_as_migration());
    }

    #[test]
    fn a_framed_orchard_bundle_is_a_migration_whichever_way_its_balance_points() {
        // Same fixture pair, opposite Orchard value balances, one verdict. The
        // sign stopped mattering when the predicate became presence of actions.
        let (inspection, _) = inspect(&HeaderMap::new(), &framed(V6_REVERSE));
        assert_eq!(classified(&inspection), Class::Migration);
        assert!(inspection.treat_as_migration());
    }

    #[test]
    fn compression_flag_fails_safe() {
        let mut frame = framed(V6_MIGRATION);
        frame[0] = 1;
        let (inspection, _) = inspect(&HeaderMap::new(), &frame);
        assert!(matches!(inspection, Inspection::Failsafe { .. }));
        assert!(inspection.treat_as_migration());
    }

    #[test]
    fn grpc_encoding_header_fails_safe() {
        let mut headers = HeaderMap::new();
        headers.insert("grpc-encoding", "gzip".parse().unwrap());
        let (inspection, _) = inspect(&headers, &framed(V6_MIGRATION));
        assert!(matches!(inspection, Inspection::Failsafe { .. }));
        assert!(inspection.treat_as_migration());
    }

    #[test]
    fn identity_encoding_is_not_treated_as_compression() {
        let mut headers = HeaderMap::new();
        headers.insert("grpc-encoding", "identity".parse().unwrap());
        assert_eq!(
            classified(&inspect(&headers, &framed(V6_MIGRATION)).0),
            Class::Migration
        );
    }

    #[test]
    fn short_truncated_and_trailing_frames_fail_safe() {
        let frame = framed(V6_MIGRATION);

        for body in [
            &[][..],
            &[0][..],
            &frame[..GRPC_PREFIX_LEN - 1],
            // Declared length overruns the body.
            &frame[..frame.len() - 1],
        ] {
            let (inspection, _) = inspect(&HeaderMap::new(), body);
            assert!(
                matches!(inspection, Inspection::Failsafe { .. }),
                "expected a fail-safe for a {}-byte body",
                body.len()
            );
            assert!(inspection.treat_as_migration());
        }

        // A second message appended after the unary one.
        let mut trailing = frame.clone();
        trailing.extend_from_slice(&[0, 0, 0, 0, 0]);
        let (inspection, _) = inspect(&HeaderMap::new(), &trailing);
        assert!(matches!(inspection, Inspection::Failsafe { .. }));
        assert!(inspection.treat_as_migration());
    }

    #[test]
    fn a_reply_of_many_empty_frames_is_checked_one_frame_at_a_time() {
        let empty_frame = [0u8; GRPC_PREFIX_LEN];
        let many = empty_frame.repeat(100_000);
        assert!(check_reply(AddressMethod::AddressUtxosStream, &many).is_ok());
        assert!(check_reply(AddressMethod::TaddressBalance, &empty_frame).is_ok());
        assert!(check_reply(AddressMethod::TaddressBalance, &empty_frame.repeat(2)).is_err());
    }

    #[test]
    fn an_address_reply_holds_its_charge_until_dropped() {
        let budget = BodyBudget::with_bytes(1024);
        let reply = charged_reply(Bytes::from(vec![0u8; 100]), &budget);
        assert_eq!(budget.0.available_permits(), 1024 - 100);
        drop(reply);
        assert_eq!(budget.0.available_permits(), 1024);

        let small = BodyBudget::with_bytes(50);
        let refused = charged_reply(Bytes::from(vec![0u8; 100]), &small);
        assert_eq!(small.0.available_permits(), 50);
        assert_eq!(refused.headers().get("grpc-status").unwrap(), "14");
    }

    /// A clearnet hub that answers every query `200` with `x-grpc-status: 0`
    /// and `messages`.
    async fn hub_answering(messages: Bytes) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let messages = messages.clone();
                let service =
                    hyper::service::service_fn(move |_: Request<hyper::body::Incoming>| {
                        let mut resp = Response::new(http_body_util::Full::new(messages.clone()));
                        resp.headers_mut().insert(
                            http::header::CONTENT_TYPE,
                            HeaderValue::from_static("application/octet-stream"),
                        );
                        resp.headers_mut()
                            .insert("x-grpc-status", HeaderValue::from_static("0"));
                        async move { Ok::<_, std::convert::Infallible>(resp) }
                    });
                tokio::spawn(
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), service),
                );
            }
        });
        addr
    }

    #[tokio::test(start_paused = true)]
    async fn a_query_waits_for_a_slot_and_gives_up_after_the_wait() {
        let slots = QuerySlots::new();
        let mut held = Vec::new();
        for _ in 0..MAX_ADDRESS_QUERIES_IN_FLIGHT {
            held.push(slots.take().await.unwrap());
        }
        let start = tokio::time::Instant::now();
        assert!(slots.take().await.is_none());
        assert_eq!(start.elapsed(), QUERY_SLOT_WAIT);

        let freed = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            held.pop();
        };
        let start = tokio::time::Instant::now();
        let (slot, ()) = tokio::join!(slots.take(), freed);
        assert!(slot.is_some());
        assert_eq!(start.elapsed(), Duration::from_secs(1));
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_line_refuses_at_once_and_a_wallet_that_leaves_frees_its_place() {
        let slots = Arc::new(QuerySlots::new());
        let mut held = Vec::new();
        for _ in 0..MAX_ADDRESS_QUERIES_IN_FLIGHT {
            held.push(slots.take().await.unwrap());
        }
        let line: Vec<_> = (0..MAX_ADDRESS_QUERIES_WAITING)
            .map(|_| {
                let slots = slots.clone();
                tokio::spawn(async move { slots.take().await.is_some() })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(slots.waiting.available_permits(), 0);

        let start = tokio::time::Instant::now();
        assert!(slots.take().await.is_none());
        assert_eq!(start.elapsed(), Duration::ZERO, "the line is full");

        line[0].abort();
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(slots.waiting.available_permits(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn the_peak_rate_of_one_operator_gets_a_slot_for_every_query() {
        /// The mean query time that sized the limits: assumed, unmeasured.
        const QUERY_TIME: Duration = Duration::from_millis(300);
        const PER_SECOND: u32 = 72;

        let slots = Arc::new(QuerySlots::new());
        let mut queries = tokio::task::JoinSet::new();
        for n in 0..PER_SECOND * 30 {
            let slots = slots.clone();
            queries.spawn(async move {
                tokio::time::sleep(Duration::from_secs(1) * n / PER_SECOND).await;
                let slot = slots.take().await;
                tokio::time::sleep(QUERY_TIME).await;
                slot.is_some()
            });
        }
        assert!(queries.join_all().await.into_iter().all(|served| served));
    }

    #[tokio::test]
    async fn address_replies_draw_on_their_own_budget_and_leave_request_bodies_theirs() {
        let balance = Balance { value_zat: 50_000 }.encode_to_vec();
        let mut messages = vec![0];
        messages.extend_from_slice(&(balance.len() as u32).to_be_bytes());
        messages.extend_from_slice(&balance);
        let hub = hub_answering(Bytes::from(messages.clone())).await;
        let diversion = Arc::new(Diversion::with_reply_budget(
            crate::hub::HubClient::new(hub, None).into(),
            BodyBudget::with_bytes(messages.len()),
        ));
        let requests = BodyBudget::with_bytes(1024);
        let pool = Arc::new(UpstreamPool::new(hub.into()));
        let list = AddressList {
            addresses: vec!["t1Hsc1LR8yKnbbe3twRp88p6vFfC5t7DLbs".to_owned()],
        }
        .encode_to_vec();
        let mut frame = vec![0];
        frame.extend_from_slice(&(list.len() as u32).to_be_bytes());
        frame.extend_from_slice(&list);
        let frame: &'static [u8] = Box::leak(frame.into_boxed_slice());
        let ask = || {
            address_query(
                Request::new(inbound(&[frame], None)),
                pool.clone(),
                Some(diversion.clone()),
                requests.clone(),
                AddressMethod::TaddressBalance,
            )
        };

        let unread = ask().await.unwrap();
        assert!(unread.headers().get("grpc-status").is_none(), "answered");
        assert_eq!(diversion.replies.0.available_permits(), 0);
        assert_eq!(
            requests.0.available_permits(),
            1024,
            "an unread reply holds none of the request budget"
        );

        let refused = ask().await.unwrap();
        assert_eq!(grpc_status(&refused), "14", "the reply budget is spent");
        assert_eq!(requests.0.available_permits(), 1024);

        drop(unread);
        assert_eq!(diversion.replies.0.available_permits(), messages.len());
    }

    #[test]
    fn a_declared_length_that_would_overflow_fails_safe() {
        // u32::MAX declared on a 5-byte body. `GRPC_PREFIX_LEN + declared`
        // wraps on a 32-bit target, which panicked in a debug build (a denial
        // of service in the proxy) instead of landing here.
        let frame = [0u8, 0xff, 0xff, 0xff, 0xff];
        let (inspection, _) = inspect(&HeaderMap::new(), &frame);
        assert!(matches!(inspection, Inspection::Failsafe { .. }));
        assert!(inspection.treat_as_migration());
    }

    fn grpc_status(resp: &Response<ProxyBody>) -> &HeaderValue {
        resp.headers().get("grpc-status").unwrap()
    }

    /// An inbound body that arrives as `chunks`, then `trailers` if any.
    fn inbound(chunks: &[&'static [u8]], trailers: Option<HeaderMap>) -> InboundBody {
        let frames: Vec<Result<Frame<Bytes>, std::convert::Infallible>> = chunks
            .iter()
            .map(|chunk| Ok(Frame::data(Bytes::from_static(chunk))))
            .chain(trailers.map(|trailers| Ok(Frame::trailers(trailers))))
            .collect();
        InboundBody::new(http_body_util::StreamBody::new(futures_util::stream::iter(
            frames,
        )))
    }

    #[tokio::test]
    async fn the_three_read_failures_are_reported_differently() {
        assert_eq!(
            grpc_status(&body_read_failed(ReadFailure::TooLarge)),
            "8",
            "an over-limit body is RESOURCE_EXHAUSTED: it can never succeed"
        );
        assert_eq!(
            grpc_status(&body_read_failed(ReadFailure::BudgetSpent)),
            "14",
            "a spent budget is UNAVAILABLE: the wallet retries, and it passes with the load"
        );

        // A client that broke its own upload. Reporting this as "body too
        // large" sends the operator hunting for a 200-byte transaction that
        // was never too large.
        let broken: BoxError = Box::new(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "client went away",
        ));
        assert_eq!(
            grpc_status(&body_read_failed(ReadFailure::Client(broken))),
            "1",
            "a client body error is CANCELLED"
        );
    }

    #[tokio::test]
    async fn a_body_is_joined_into_one_buffer_with_its_trailers() {
        let budget = BodyBudget::with_bytes(1024);
        let mut trailers = HeaderMap::new();
        trailers.insert("x-test", "1".parse().unwrap());

        let read = read_body(inbound(&[b"ab", b"cd", b"e"], Some(trailers)), 64, &budget)
            .await
            .unwrap();
        assert_eq!(read.bytes.as_ref(), b"abcde");
        assert_eq!(read.trailers.as_ref().unwrap().get("x-test").unwrap(), "1");
        // The buffer grew 2, 4, 8; the trailer is "x-test" + "1" + 32.
        assert_eq!(budget.0.available_permits(), 1024 - 8 - 39);
    }

    #[tokio::test]
    async fn trailers_past_the_budget_refuse_the_body_and_return_its_charge() {
        let budget = BodyBudget::with_bytes(40);
        let mut trailers = HeaderMap::new();
        trailers.insert("x-test", "1".parse().unwrap());

        let read = read_body(inbound(&[b"ab"], Some(trailers)), 64, &budget).await;
        assert!(matches!(read, Err(ReadFailure::BudgetSpent)));
        assert_eq!(budget.0.available_permits(), 40);
    }

    #[tokio::test]
    async fn a_body_over_the_cap_is_too_large() {
        let budget = BodyBudget::with_bytes(1024);
        let read = read_body(inbound(&[b"abc", b"def"], None), 5, &budget).await;
        assert!(matches!(read, Err(ReadFailure::TooLarge)));
        assert_eq!(
            budget.0.available_permits(),
            1024,
            "a refused read returns its charge"
        );
    }

    #[tokio::test]
    async fn the_budget_is_shared_held_while_the_body_lives_and_returned_on_drop() {
        let budget = BodyBudget::with_bytes(10);

        let first = read_body(inbound(&[b"123456"], None), 64, &budget)
            .await
            .unwrap();
        assert_eq!(
            budget.0.available_permits(),
            4,
            "the first body holds its bytes"
        );

        let second = read_body(inbound(&[b"123456"], None), 64, &budget).await;
        assert!(
            matches!(second, Err(ReadFailure::BudgetSpent)),
            "a second body is refused while the first holds the budget"
        );

        drop(first);
        assert_eq!(
            budget.0.available_permits(),
            10,
            "dropping the body returns its bytes"
        );
        read_body(inbound(&[b"123456"], None), 64, &budget)
            .await
            .expect("the returned budget serves the next body");
    }

    #[tokio::test]
    async fn the_charge_grows_by_doubling_and_never_past_the_cap() {
        let budget = BodyBudget::with_bytes(1024);
        let read = read_body(
            inbound(&[b"abcd", b"e", b"f", b"g", b"h", b"i"], None),
            9,
            &budget,
        )
        .await
        .unwrap();
        assert_eq!(read.bytes.as_ref(), b"abcdefghi");
        // 4, doubled to 8, then capped at 9: three reservations for six
        // chunks, and never more than the cap.
        assert_eq!(budget.0.available_permits(), 1024 - 9);
    }

    #[test]
    fn undecodable_protobuf_fails_safe() {
        // Field 1, varint wire type, then nothing: a truncated protobuf.
        let message = [0x08u8];
        let mut frame = vec![0, 0, 0, 0, message.len() as u8];
        frame.extend_from_slice(&message);

        let (inspection, _) = inspect(&HeaderMap::new(), &frame);
        assert!(matches!(inspection, Inspection::Failsafe { .. }));
        assert!(inspection.treat_as_migration());
    }

    #[test]
    fn an_empty_transaction_is_unparseable_not_a_pass_through() {
        let (inspection, _) = inspect(&HeaderMap::new(), &framed(&[]));
        assert_eq!(classified(&inspection), Class::Unparseable);
        assert!(inspection.treat_as_migration());
    }

    #[tokio::test]
    async fn replay_body_emits_data_then_trailers() {
        let mut trailers = HeaderMap::new();
        trailers.insert("x-test", "1".parse().unwrap());

        let body = ReplayBody::new(
            Bytes::from_static(b"abc"),
            Some(trailers),
            Charge::default(),
        );
        let collected = body.collect().await.unwrap();
        assert_eq!(collected.trailers().unwrap().get("x-test").unwrap(), "1");
        assert_eq!(collected.to_bytes().as_ref(), b"abc");
    }

    #[tokio::test]
    async fn replay_body_without_trailers_is_just_the_bytes() {
        let body = ReplayBody::new(Bytes::from_static(b"abc"), None, Charge::default());
        let collected = body.collect().await.unwrap();
        assert!(collected.trailers().is_none());
        assert_eq!(collected.to_bytes().as_ref(), b"abc");
    }

    #[tokio::test]
    async fn replayed_bytes_hold_their_charge_after_the_body_is_dropped() {
        let budget = BodyBudget::with_bytes(1024);
        let mut charge = Charge::default();
        charge.add(&budget, 100).unwrap();
        let mut body = ReplayBody::new(Bytes::from_static(b"abc"), None, charge);

        let data = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert!(body.frame().await.is_none());
        drop(body);
        assert_eq!(data.as_ref(), b"abc");
        assert_eq!(
            budget.0.available_permits(),
            924,
            "bytes h2 still holds keep their charge"
        );

        // A slice of the bytes holds the charge too.
        let tail = data.slice(2..);
        drop(data);
        assert_eq!(budget.0.available_permits(), 924);
        drop(tail);
        assert_eq!(budget.0.available_permits(), 1024);
    }

    #[tokio::test]
    async fn the_body_holds_its_charge_until_its_trailers_are_handed_off() {
        let budget = BodyBudget::with_bytes(1024);
        let mut trailers = HeaderMap::new();
        trailers.insert("x-test", "1".parse().unwrap());

        for data in [Bytes::new(), Bytes::from_static(b"abc")] {
            let mut charge = Charge::default();
            charge.add(&budget, 100).unwrap();
            let empty = data.is_empty();
            let mut body = ReplayBody::new(data, Some(trailers.clone()), charge);

            if !empty {
                drop(body.frame().await.unwrap().unwrap().into_data().unwrap());
            }
            let handed_off = body.frame().await.unwrap().unwrap();
            assert!(handed_off.is_trailers());
            assert_eq!(
                budget.0.available_permits(),
                924,
                "the trailers left with their charge held (empty body: {empty})"
            );
            drop(body);
            assert_eq!(budget.0.available_permits(), 1024);
        }
    }

    #[test]
    fn a_real_nu7_transaction_passes_the_lookup_guard() {
        // A migration mined on mainnet after NU7. The wire hash a wallet sends
        // is its txid reversed.
        let tx = include_bytes!("../tests/fixtures/mainnet_nu7_migration.bin");
        let mut wire =
            hex::decode("0f7de50277a5fa67cbd3f6c9df4e8edfca561879b8784f46356c931300764773")
                .unwrap();
        wire.reverse();
        assert!(lookup_is_for_query(tx, &wire));
        assert!(!lookup_is_for_query(tx, &[0; 32]));
        assert!(!lookup_is_for_query(&[&tx[..], &[0x00]].concat(), &wire));
    }

    #[test]
    fn only_a_parsed_v1_to_v4_transaction_is_a_retired_version() {
        // A real V4 spend from mainnet, mined three days before NU7.
        let v4 = include_bytes!("../tests/fixtures/mainnet_v4_transparent_spend.bin");
        let (inspection, _) = inspect(&HeaderMap::new(), &framed(v4));
        assert!(inspection.treat_as_migration(), "it must not be forwarded");
        assert!(inspection.is_retired_version());

        // The same shape in V6 is a TEX second leg and goes to the hub.
        let (inspection, _) = inspect(&HeaderMap::new(), &framed(V6_TRANSPARENT_ONLY));
        assert!(!inspection.is_retired_version());

        // Bytes that do not parse have no version. They keep the fail-safe.
        let (inspection, _) = inspect(&HeaderMap::new(), &framed(&[0xff; 64]));
        assert!(inspection.treat_as_migration());
        assert!(!inspection.is_retired_version());
    }
}
