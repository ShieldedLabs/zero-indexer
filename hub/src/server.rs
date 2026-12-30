//! The inbound serving path: receive a diverted migration, hold it for the batch.
//!
//! A submission is **admitted, not broadcast**. It joins the queue and is
//! published at the next cadence boundary together with everything else admitted
//! in that window (see [`crate::batcher`]). The HTTP acknowledgement carries the txid
//! the hub computes from the bytes, so the wallet gets the txid it expects
//! immediately even though publication is minutes away.
//!
//! Safety rails from `REVIEW.md` that bind on this path:
//!
//! * **A parse failure is never a refusal (#5).** The rule dates from a shim
//!   that diverted what it could not read. The shim now refuses those bytes.
//!   The hub still queues them, in the small unverified lane. Amended
//!   2026-10-28: a submission that touches Orchard or Sapling must carry Halo2
//!   or Groth16 proofs that verify ([`crate::admission`]), so junk costs its
//!   sender a proof. Everything
//!   that needs chain state stays with `sendrawtransaction` at the node.
//! * **Never log a txid or a transaction body (#157).** In an enclave the log
//!   reaches the parent host, and the txid is the one fact this system exists to
//!   withhold. Only counts and dispositions are logged.
//! * **Zeroize the decrypted bytes (#161).** Held bytes live in
//!   [`zeroize::Zeroizing`] for as long as they are queued.
//! * **Never return a queue depth or batch size down this channel.** That would
//!   be a live anonymity-set-size oracle for anyone who can run a shim, and a
//!   real-time "the fleet is unprotected right now" feed for an adversary
//!   choosing when to correlate. The response says admitted or refused, and
//!   nothing about how much company the entry has.

use std::convert::Infallible;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{HeaderValue, CONTENT_TYPE};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

use crate::batcher::{BatchParams, TipTracker};
use crate::chain::{AddressAnswer, AddressQuery, ChainClient, TxLookup, ADDRESS_QUERY_BUDGET};
use crate::queue::{Admission, Queue, Refusal, MAX_TX_BYTES};
use crate::BoxError;

/// Ceiling on reading a request body off the wire.
///
/// `MAX_TX_BYTES` bounds how MUCH a client may send. This ceiling bounds how
/// LONG it may take. A client that sends one byte a minute stays under every
/// size limit forever while holding a connection and a task. hyper's
/// `header_read_timeout` does not help: it covers the head only, and stops
/// applying the moment the body starts.
///
/// Thirty seconds is far above any honest client on the slowest path measured
/// (an enclave sustains ~220 KB/s outbound, so even a maximum-size body is ~10 s)
/// and far below the forever a slow-loris wants.
const BODY_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// The submission path: `POST /` with a raw transaction body. The transitional
/// clearnet hop, and OFF unless [`ServeOptions::http_submit`] turns it on: with
/// the mixnet path working, nothing legitimate posts here, while the enclave
/// declares `ingress 0.0.0.0/0` and the hub has no submitter ACL by design. Kept
/// reachable by explicit config for tests and local demos (NYM_PLAN M7).
const SUBMIT_PATH: &str = "/";

/// The lookup path: `POST /transaction` with a raw `TxFilter.hash` body. Gated
/// with [`SUBMIT_PATH`] on [`ServeOptions::http_submit`]: a clearnet shim uses
/// both, and a Nym shim looks up over the mixnet. Open, it tells anyone whether
/// a txid sits in the queue.
const TRANSACTION_PATH: &str = "/transaction";

/// How many clearnet lookups may be in flight at once.
///
/// The mixnet arm has had this bound since it was written, with the reasoning in
/// `nym::MAX_CONCURRENT_LOOKUPS`; the clearnet arm was simply never given one, so
/// a ~100-byte unauthenticated `POST /transaction` bought a fresh TCP + TLS +
/// HTTP/2 dial to the indexer with nothing above it (Hornby review, 2026-08-19).
/// Descriptors exhaust, the accept loop hits its EMFILE backoff, and the flush's
/// own `broadcast_batch` then competes for the same descriptors -- so a lookup
/// flood degrades PUBLICATION, not just lookups.
///
/// Same value as the mixnet arm deliberately: the two ingress paths answer the
/// same question with the same machinery behind them, and a reader comparing
/// them should not have to wonder why the numbers differ.
const MAX_CONCURRENT_HTTP_LOOKUPS: usize = 64;

/// The address-query paths: `POST /query/<method>`, where `<method>` is one of
/// [`AddressQuery`]'s methods and the body is its request message, without
/// the gRPC length prefix. Gated with [`SUBMIT_PATH`] on
/// [`ServeOptions::http_submit`]. A shim sends every transparent-address query
/// here, so that the operator's indexer does not see the address.
const QUERY_PATH_PREFIX: &str = "/query/";

/// Ceiling on an address-query body. A wallet's address list is a few dozen
/// addresses of about 37 bytes each; 15 KiB holds about 400.
///
/// Under the 16 KiB at which Zinder gives a request a receive slot
/// (`chain::INDEXER_RECEIVE_SLOTS`), so queries cannot evict a flush's
/// publishes. The last KiB is room for the hub's own encoding of the request.
const MAX_QUERY_BYTES: usize = 15 * 1024;

/// How many clearnet address queries may be in flight at once, apart from the
/// lookups. Past the bound a query waits ([`QuerySlots`]). A slot frees when the
/// indexer answers, so a client that is slow to read its reply holds none.
///
/// 1.5 times the 32 that one shim sends at once, so one shim leaves a third of
/// the slots for others. A reply costs up to 8 MiB while it is read, so 48 cost
/// up to 384 MiB.
///
/// PROVISIONAL: the shim's 32 assume a mean of 0.3 s a query. That time is
/// unmeasured. Set both limits again from the measured time.
const MAX_CONCURRENT_HTTP_QUERIES: usize = 48;

/// How many address queries may wait for a query slot. Each one keeps its
/// connection open, so the assertion below keeps room in
/// [`MAX_INFLIGHT_CONNECTIONS`] for lookups, submissions and the status paths.
/// Provisional, as [`MAX_CONCURRENT_HTTP_QUERIES`] is.
const MAX_WAITING_HTTP_QUERIES: usize = 64;

/// Connections kept for the status paths, such as [`HEALTH_PATH`].
const SPARE_CONNECTIONS: usize = 16;
const _: () = assert!(
    MAX_CONCURRENT_HTTP_QUERIES
        + MAX_WAITING_HTTP_QUERIES
        + MAX_CONCURRENT_HTTP_LOOKUPS
        + MAX_HTTP_ADMISSIONS
        + SPARE_CONNECTIONS
        <= MAX_INFLIGHT_CONNECTIONS
);

/// How long an address query waits for a query slot before it is refused. The
/// wait counts against [`ADDRESS_QUERY_BUDGET`].
const QUERY_SLOT_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

/// The address-query slots, and the bounded line for them.
struct QuerySlots {
    in_flight: tokio::sync::Semaphore,
    waiting: tokio::sync::Semaphore,
}

impl QuerySlots {
    fn new(in_flight: usize, waiting: usize) -> Self {
        Self {
            in_flight: tokio::sync::Semaphore::new(in_flight),
            waiting: tokio::sync::Semaphore::new(waiting),
        }
    }

    /// A slot, in order of arrival. `None` when the line is full, or when no
    /// slot came free within [`QUERY_SLOT_WAIT`].
    async fn take(&self) -> Option<tokio::sync::SemaphorePermit<'_>> {
        let _place = self.waiting.try_acquire().ok()?;
        tokio::time::timeout(QUERY_SLOT_WAIT, self.in_flight.acquire())
            .await
            .ok()?
            .ok()
    }
}

/// Bytes of address-query replies the hub holds while it sends them. Each
/// reply holds its length here until hyper has taken its last chunk or dropped
/// it, and a reply that does not fit is refused `503`, so slow readers cannot
/// pile up replies once their query slots are free. One maximum-size reply for
/// each query in flight, 192 MiB, so a full set that ends together fits.
const MAX_REPLY_BYTES: usize =
    MAX_CONCURRENT_HTTP_QUERIES * crate::chain::MAX_INDEXER_RESPONSE_BYTES;

/// Header carrying the gRPC status on a `200` address-query reply: `0` with
/// the indexer's reply messages in the body, or a non-zero status with no body.
const GRPC_STATUS_HEADER: &str = "x-grpc-status";

/// The hub's current Nym address: `GET /nym-address`.
///
/// Exists because an ATTESTED enclave has no console. The address is minted
/// inside the enclave and was previously written only to a log the operator
/// cannot read without debug mode — which disables attestation, so reading it
/// and proving it were mutually exclusive. Publishing it costs nothing: it is
/// the one value in this system that is meant to be public, since every shim
/// must know it to submit at all.
const NYM_ADDRESS_PATH: &str = "/nym-address";

/// `GET /healthz`: 200 while the hub trusts its chain tip, 503 while it does
/// not. Caution's `/.well-known/caution/health` is the platform's own.
const HEALTH_PATH: &str = "/healthz";

/// Live mixnet status: `GET /nym-status`.
///
/// Neither of the two endpoints above can answer "is this hub reachable over the
/// mixnet right now". `/healthz` follows the tip alone, and `/nym-address` returns
/// a value that OUTLIVES the client that published it, deliberately — so both
/// answered 200 for hours on a hub that was answering no mixnet traffic at all
/// (measured 2026-08-14). This is the endpoint that distinguishes them.
const NYM_STATUS_PATH: &str = "/nym-status";

/// Ceiling on a lookup body. A `TxFilter.hash` is 32 bytes; 64 leaves slack
/// without letting the lookup path be used to buffer anything meaningful.
const MAX_LOOKUP_BYTES: usize = 64;

/// Header carrying the transaction's height on a `200` lookup reply. `0` means
/// mempool (a queued, unflushed transaction), matching lightwalletd's sentinel.
const TX_HEIGHT_HEADER: &str = "x-tx-height";

/// The hub's current Nym address, shared between the mixnet driver (which mints
/// it) and the serving path (which publishes it at [`NYM_ADDRESS_PATH`]).
///
/// Deliberately NOT a field on [`Hub`]: that type is constructed in both ingress
/// paths, in four test files and in the localnet probe, and none of those care
/// about a clearnet endpoint. Threading it through [`serve`] keeps the blast
/// radius to the one caller that serves HTTP.
///
/// `None` until the driver's first successful connect, and answered as such
/// rather than as an empty string — an operator pasting `""` into a shim's
/// `--hub-nym` would get a config that fails at the first divert instead of at
/// assemble time.
#[derive(Clone, Default)]
pub struct NymAddress(Arc<NymState>);

#[derive(Default)]
struct NymState {
    address: std::sync::RwLock<Option<String>>,
    /// Whether a client is connected RIGHT NOW, as opposed to whether one ever
    /// was. See [`NymAddress::set_died`] for why the distinction is load-bearing.
    connected: std::sync::atomic::AtomicBool,
    deaths: std::sync::atomic::AtomicU64,
    consecutive_failures: std::sync::atomic::AtomicU64,
    /// How many DISTINCT addresses this hub has published, counting the first.
    ///
    /// Not the same as `deaths`. A client can die and come back on the same
    /// address, which costs nothing: the address is what shims are baked with,
    /// and it survives a client death deliberately. But a fresh IDENTITY mints a
    /// new address, and at that moment every shim's configuration is stale --
    /// their submits go to an address nobody is listening at, and because a
    /// submit is answered on dispatch, no error reaches anyone.
    ///
    /// So this is the one number that tells an operator their fleet has been
    /// invalidated. `deaths` moving is routine; this moving means go and look
    /// (Hornby review, 2026-08-19).
    address_generation: std::sync::atomic::AtomicU64,
    /// Whether the driver TASK itself is gone -- returned or panicked -- as
    /// opposed to a client that died and will be rebuilt. `set_died` describes a
    /// recoverable state the driver is actively working out of; this describes
    /// nobody working on it at all, which no other field can express.
    driver_exited: std::sync::atomic::AtomicBool,
    /// The latest indexer TLS probe round: 0 = unknown, 1 = X25519MLKEM768,
    /// 2 = a classical group, 3 = the hop has no TLS. The probe task in `main`
    /// writes 0 to 2; `main` writes 3 once when the hop has no TLS, and then no
    /// probe runs.
    indexer_tls_probe_group: std::sync::atomic::AtomicU8,
}

const PROBE_GROUP_UNKNOWN: u8 = 0;
const PROBE_GROUP_PQ: u8 = 1;
const PROBE_GROUP_CLASSICAL: u8 = 2;
const PROBE_GROUP_PLAINTEXT: u8 = 3;

impl NymAddress {
    /// A handle with no address yet.
    pub fn unknown() -> Self {
        Self::default()
    }

    /// Record the address the driver just built, and mark the client live.
    /// Called on every (re)build, so it is idempotent for the common case where
    /// the address did not change.
    pub fn set(&self, address: String) {
        if let Ok(mut slot) = self.0.address.write() {
            // Counted on CHANGE, not on every publish: a client that reconnects
            // on the same address has invalidated nothing, and counting those
            // would bury the case that matters in noise.
            let changed = slot.as_deref() != Some(address.as_str());
            if changed {
                let generation = self
                    .0
                    .address_generation
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    + 1;
                if generation > 1 {
                    tracing::error!(
                        generation,
                        "NYM ADDRESS CHANGED: every shim baked with the previous address is \
                         now misconfigured, and their submits are answered success while \
                         reaching nobody"
                    );
                }
            }
            *slot = Some(address);
        }
        self.0
            .connected
            .store(true, std::sync::atomic::Ordering::Relaxed);
        self.0
            .consecutive_failures
            .store(0, std::sync::atomic::Ordering::Relaxed);
    }

    /// The client died. The address is deliberately KEPT — shims are baked
    /// against it and it is still the right value to hand out once the client
    /// comes back with the same identity — but the hub is no longer reachable
    /// over the mixnet until it does.
    ///
    /// This distinction is why the endpoint below exists. Measured 2026-08-14:
    /// the attested hub answered `/nym-address` 200 and `/healthz` 200 for hours
    /// while answering no mixnet traffic at all, because a published address
    /// survives the client that published it. "It has an address" was mistaken
    /// for "it is working", and a whole afternoon went into suspecting the
    /// mixnet, which a local pair then round-tripped in 5.6 s.
    pub fn set_died(&self) {
        self.0
            .connected
            .store(false, std::sync::atomic::Ordering::Relaxed);
        self.0
            .deaths
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// The driver task is gone for good: it returned or panicked, and no rebuild
    /// is coming.
    ///
    /// A panicking task is silent by default. `tokio::spawn` returns a
    /// `JoinHandle` that carries the panic, and dropping it discards that -- the
    /// process stays up, `/healthz` keeps answering 200, and the hub accepts
    /// nothing over the mixnet while looking healthy from outside. That is the
    /// same failure `set_died` was written for, one level up, and the same
    /// afternoon of misdirected suspicion if it is not surfaced.
    pub fn set_driver_exited(&self) {
        self.0
            .connected
            .store(false, std::sync::atomic::Ordering::Relaxed);
        self.0
            .driver_exited
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// A rebuild attempt failed: still down, and the run of failures grows.
    pub fn set_rebuild_failed(&self) {
        self.0
            .connected
            .store(false, std::sync::atomic::Ordering::Relaxed);
        self.0
            .consecutive_failures
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Store the latest indexer TLS probe round, as `tls::pq_state` gives it.
    pub fn set_indexer_tls_probe_group(&self, v: Option<bool>) {
        let encoded = match v {
            None => PROBE_GROUP_UNKNOWN,
            Some(true) => PROBE_GROUP_PQ,
            Some(false) => PROBE_GROUP_CLASSICAL,
        };
        self.0
            .indexer_tls_probe_group
            .store(encoded, std::sync::atomic::Ordering::Relaxed);
    }

    /// Mark the indexer hop as plaintext. A config fact, set once at startup.
    pub fn set_indexer_tls_plaintext(&self) {
        self.0
            .indexer_tls_probe_group
            .store(PROBE_GROUP_PLAINTEXT, std::sync::atomic::Ordering::Relaxed);
    }

    /// The current address, if the mixnet client has connected at least once.
    ///
    /// A poisoned lock reads as `None`: the endpoint then reports "not yet
    /// known", which is the honest answer and cannot mislead a shim's config.
    pub fn get(&self) -> Option<String> {
        self.0.address.read().ok().and_then(|slot| slot.clone())
    }

    /// The live mixnet status, as [`NYM_STATUS_PATH`] serves it.
    ///
    /// Same discipline as the address endpoint: this is CLIENT LIFECYCLE only.
    /// No queue depth, no admission counts, no txids — those would be an oracle
    /// for how many migrations are in flight, which is the anonymity-set size.
    /// `indexer_tls_probe_group` is a peer property, from a probe on a random
    /// timer that no wallet event starts.
    pub fn status_json(&self) -> serde_json::Value {
        use std::sync::atomic::Ordering;
        let probe_group = match self.0.indexer_tls_probe_group.load(Ordering::Relaxed) {
            PROBE_GROUP_PQ => serde_json::json!("X25519MLKEM768"),
            PROBE_GROUP_CLASSICAL => serde_json::json!("classical"),
            PROBE_GROUP_PLAINTEXT => serde_json::json!("plaintext"),
            _ => serde_json::Value::Null,
        };
        serde_json::json!({
            "mixnet_connected": self.0.connected.load(Ordering::Relaxed),
            "address_published": self.get().is_some(),
            "client_deaths": self.0.deaths.load(Ordering::Relaxed),
            "consecutive_rebuild_failures": self.0.consecutive_failures.load(Ordering::Relaxed),
            // False here means the hub is not merely disconnected but has nobody
            // trying to reconnect it. An operator seeing `mixnet_connected:false`
            // with `driver_running:true` should wait; with `driver_running:false`
            // they should restart the hub.
            "driver_running": !self.0.driver_exited.load(Ordering::Relaxed),
            // Anything above 1 means the address shims were baked with has been
            // replaced at least once. See the field's own comment: this is the
            // number that says the fleet is stale, and `client_deaths` is not.
            "address_generation": self.0.address_generation.load(Ordering::Relaxed),
            "indexer_tls_probe_group": probe_group,
        })
    }
}

/// Serving-path configuration that is not part of the batching core.
#[derive(Clone, Default)]
pub struct ServeOptions {
    /// The hub's Nym address, published at [`NYM_ADDRESS_PATH`].
    pub nym_address: NymAddress,
    /// Serve the clearnet hop: submissions at [`SUBMIT_PATH`], lookups at
    /// [`TRANSACTION_PATH`] and address queries under [`QUERY_PATH_PREFIX`].
    /// **Off by default**: the mixnet is the submit path
    /// now, and an open unauthenticated `POST /` on a `0.0.0.0/0` ingress is
    /// attack surface with no legitimate user. Turn it on only for a
    /// transitional clearnet shim, a local demo, or a test.
    pub http_submit: bool,
}

/// Everything the serving path needs.
///
/// It reaches the network in exactly one way, through [`ChainClient`]: to
/// publish a flushed batch and to answer a transaction lookup that missed the
/// queue. Admission itself never touches a node (calling `testmempoolaccept` or
/// any per-submission query would leak each transaction individually at arrival,
/// the timing signal the batch exists to destroy).
#[derive(Clone)]
pub struct Hub {
    pub queue: Arc<Queue>,
    pub tip: Arc<TipTracker>,
    pub params: BatchParams,
    pub chain: Arc<ChainClient>,
    /// HTTP submissions in flight, at most [`MAX_HTTP_ADMISSIONS`]. See
    /// [`Hub::http_slot`].
    http_slots: Arc<tokio::sync::Semaphore>,
}

/// How many HTTP submissions may be in flight at once, from the body read to
/// the answer, each holding its body and possibly a blocking task.
///
/// An HTTP connection serves one request at a time, so this caps how many of
/// the open connections (`MAX_INFLIGHT_CONNECTIONS`) hold a body. Past it a
/// submission is refused `Full` before its body is read, and the caller is
/// still there to retry. The Nym listener bounds itself and never takes one of
/// these, so HTTP load cannot refuse a mixnet submission.
pub const MAX_HTTP_ADMISSIONS: usize = 64;

/// The outcome of the transport-independent lookup core, rendered by each
/// transport in its own wire shape (HTTP status plus header, or a
/// `LookupReplyV1` disposition).
pub enum LookupOutcome {
    /// The transaction, at `height` (`0` = mempool, the sentinel a wallet sees
    /// for an unmined transaction). [`Zeroizing`] because a queue hit is a
    /// diverted, not-yet-published migration.
    Found {
        data: Zeroizing<Vec<u8>>,
        height: u64,
    },
    /// Neither the queue nor the indexer knows it.
    NotFound,
    /// The indexer could not answer. Every transport renders this closed
    /// (HTTP 502, wire `error`); the caller must never fall back to the
    /// operator's indexer.
    Unavailable,
}

impl Hub {
    pub fn new(
        queue: Arc<Queue>,
        tip: Arc<TipTracker>,
        params: BatchParams,
        chain: Arc<ChainClient>,
    ) -> Self {
        Self {
            queue,
            tip,
            params,
            chain,
            http_slots: Arc::new(tokio::sync::Semaphore::new(MAX_HTTP_ADMISSIONS)),
        }
    }

    /// One of [`MAX_HTTP_ADMISSIONS`], held by an HTTP submission until it is
    /// answered, or `None` when every one is held.
    pub fn http_slot(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.http_slots.clone().try_acquire_owned().ok()
    }

    /// Admit one migration's bytes into the batch, or refuse it. This is the
    /// transport-independent core of the serving path: the stale-tip gate, the
    /// queue admission, and the counts-only logging, with no HTTP and no framing
    /// in it, so the mixnet listener admits through exactly this call and cannot
    /// drift from the HTTP path.
    ///
    /// `Ok(txid)` means the hub holds these bytes and will publish them; the txid
    /// is computed from the bytes and is `None` when they did not parse (queued
    /// and published regardless, REVIEW #5). `Err(refusal)` is a typed refusal
    /// the caller renders in its own wire shape, `Rejected` among them when a
    /// proof fails. It must never be answered by handing the migration to the
    /// operator.
    pub async fn admit(&self, tx_bytes: &[u8]) -> Result<Option<String>, Refusal> {
        // A stale tip means neither the flush schedule nor the expiry check can
        // be trusted, so admission stops. Fail-closed: the shim holds and
        // retries, or tries another hub.
        let Some(tip) = self.tip.admission_tip() else {
            return Err(Refusal::TipStale);
        };

        // The queue may verify proofs, which blocks, so it runs on the blocking
        // pool. The queue bounds how many verify at once ([`VERIFY_SLOTS`]).
        let queue = self.queue.clone();
        let bytes = Zeroizing::new(tx_bytes.to_vec());
        let params = self.params;
        let admitted = tokio::task::spawn_blocking(move || {
            queue.admit(&bytes, tip, params.flush_interval, params.mining_margin)
        })
        .await;
        let admitted = match admitted {
            Ok(admitted) => admitted,
            // Only a panic inside the check gets here. The entry is not held, so
            // the honest answer is that this hub cannot take it.
            Err(err) => {
                tracing::error!(reason = %err, "admission task failed");
                return Err(Refusal::Full);
            }
        };

        match admitted {
            // Both are success: the hub holds these bytes and will publish them.
            // Duplicate is not an error, because honest resends and cross-hub
            // submission are the designed behaviour, and identical bytes collapse.
            Admission::Admitted { txid } | Admission::Duplicate { txid } => {
                // No txid, no body reaches the log (#157) -- and, since 2026-08-18,
                // no per-event TIMESTAMP at the default level either. A line per
                // admission carries no content, but in an enclave the parent host
                // reads the log, and "a migration arrived at T" is the batch's
                // arrival-time distribution -- below the "aggregates only" bar
                // even though it names nothing. In clearnet mode it adds nothing
                // the host does not already see; in Nym mode it is the one thing
                // the mixnet was hiding from the host. The aggregate the design
                // wants -- how many were admitted -- is logged once per flush by
                // the batcher. Whether this one parsed stays as the single
                // telemetry bit, at debug.
                tracing::debug!(
                    parseable = txid.is_some(),
                    "migration admitted to the batch"
                );
                Ok(txid)
            }
            Admission::Refused(refusal) => {
                // A refusal is operationally urgent (TipStale means the hub cannot
                // see the chain; QueueFull means it is being flooded) and rare, so
                // it stays at warn, by reason. Be honest that this IS still a
                // per-event timestamped line: it leaks "someone was refused at T"
                // to the parent host. That is accepted, because a refusal is the
                // signal an operator must act on now, and because the successful
                // path -- the steady-state signal an observer would actually
                // count -- is what carried the arrival-time distribution and is
                // now silent above debug.
                tracing::warn!(reason = refusal.as_str(), "submission refused at admission");
                Err(refusal)
            }
        }
    }

    /// Answer a transaction lookup: the queue first (a diverted, not-yet-flushed
    /// migration exists nowhere else; height 0 is the mempool sentinel), then
    /// the hub's indexer. This is the transport-independent core of the lookup
    /// path, factored the way [`Hub::admit`] was, so the mixnet listener answers
    /// through exactly this call and cannot drift from the HTTP path.
    ///
    /// Disposition only in every log arm: an indexer's error message can echo
    /// the txid, so nothing but the outcome word reaches the log (#157).
    ///
    /// Note the flush-in-flight gap: `flush()` drains the queue before
    /// `broadcast_batch` has reached the indexer, so a lookup in that window
    /// gets a queue miss then an indexer NOT_FOUND for a transaction it was
    /// told height-0 about seconds earlier. Wallets poll on multi-second
    /// intervals and tolerate a transient NOT_FOUND. A resubmit's PUBLISH is
    /// harmless (deduped pre-flush, already-known post-flush), but its lookup
    /// is not: the queue only deduplicates against what it holds now, so
    /// resubmitted bytes that were already published are admitted again, and
    /// until the next flush a lookup is answered from the queue as "found,
    /// height 0, no bytes" for a transaction the indexer may have at a real
    /// height. Holding entries until broadcast returns would extend how long
    /// the hub remembers a txid, which is the wrong trade.
    pub async fn lookup(&self, wire_hash: &[u8]) -> LookupOutcome {
        if self.queue.contains_txid(wire_hash) {
            // FOUND, HEIGHT 0, AND NO BYTES.
            //
            // This used to return the queued transaction's raw bytes to whoever
            // asked. The lookup is unauthenticated on both transports by design
            // -- the mixnet address is published at `/nym-address` and clearnet
            // `POST /transaction` answers anyone while `http_submit` is on --
            // so those bytes were available to anyone, for a migration that has
            // not been broadcast anywhere yet. A third party could take them and
            // publish first, which destroys the batching this hub exists to
            // provide, and does it before the batch that was supposed to hide
            // the transaction ever forms (Hornby review, 2026-08-19).
            //
            // What the design actually needs from this path is preserved. The
            // shim is stateless BECAUSE the hub can answer "yes, height 0" for a
            // diverted migration; that is the existence-and-status signal, and a
            // wallet renders "pending" from it. The BYTES were never the
            // load-bearing part -- the wallet that sent the transaction already
            // has them, and nobody else has any business with them before
            // publication.
            //
            // What this does NOT close: the 200-versus-NotFound distinction
            // still discloses that a given txid is queued here. Closing that too
            // means answering NotFound, which costs a wallet the ability to tell
            // "pending" from "never seen". That is a product decision, not a
            // code one, and it is left open deliberately. A Nym hub answers it
            // on the mixnet only: the clearnet lookup path closes with the
            // clearnet submit path (external report, @ouicate).
            tracing::debug!(source = "queue", "transaction lookup answered");
            return LookupOutcome::Found {
                data: Zeroizing::new(Vec::new()),
                height: 0,
            };
        }

        match self.chain.get_transaction(wire_hash).await {
            Ok(TxLookup::Found { data, height }) => {
                tracing::debug!(source = "indexer", "transaction lookup answered");
                LookupOutcome::Found {
                    data: Zeroizing::new(data),
                    height,
                }
            }
            Ok(TxLookup::NotFound) => {
                tracing::debug!(source = "miss", "transaction lookup: not found");
                LookupOutcome::NotFound
            }
            Err(_) => {
                tracing::debug!(source = "indexer_error", "transaction lookup failed");
                LookupOutcome::Unavailable
            }
        }
    }
}

/// How long the accept loop pauses when the process is out of descriptors,
/// before trying again. Short, because the point is to stop spinning on EMFILE
/// (which returns instantly and would otherwise be a hot loop), not to wait for
/// the condition to clear -- that happens when connections close.
const ACCEPT_BACKOFF: std::time::Duration = std::time::Duration::from_millis(100);

/// The longest an inbound connection stays open: a body read
/// ([`BODY_READ_TIMEOUT`], 30 s), an address query's indexer budget (12 s), and
/// about 48 s to send a 4 MiB reply. Past it the connection is dropped, which
/// closes the socket and frees its reply and the reply's share of
/// [`MAX_REPLY_BYTES`], so a client that stops reading cannot keep them. It
/// also ends a keep-alive connection that would re-arm `header_read_timeout`
/// forever.
const CONNECTION_DEADLINE: std::time::Duration = std::time::Duration::from_secs(90);

/// Serve one connection until it ends or `deadline` passes.
async fn serve_until<E: std::fmt::Display>(
    deadline: std::time::Duration,
    conn: impl std::future::Future<Output = Result<(), E>>,
) {
    match tokio::time::timeout(deadline, conn).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => tracing::debug!(%err, "connection closed with error"),
        Err(_) => tracing::debug!("connection closed at its deadline"),
    }
}

/// How many inbound connections may be open at once.
///
/// Each connection holds a task and a descriptor for its whole life, and
/// hyper re-arms `header_read_timeout` on every keep-alive request, so one
/// request every 29 s holds a connection indefinitely. Uncapped, enough of them
/// take every descriptor the process has. The flush's publish dials and the tip
/// reads then fail as EMFILE: each entry requeues until `MAX_REQUEUE_ATTEMPTS`
/// drops it, and admission refuses `TipStale` (external report, @ouicate).
///
/// 256 matches the shim's bound. It leaves the outbound side its own room under
/// an assumed 1024 soft limit. Each endpoint takes up to
/// `MAX_PUBLISHES_IN_FLIGHT` (24) publish dials, `MAX_LOOKUP_CALLS` (7) lookups,
/// the nullifier sync and the tip poll. The `MAX_CONCURRENT_HTTP_QUERIES` (48)
/// address queries dial one endpoint each. Three endpoints need about
/// 3 x (24 + 7 + 1 + 1) + 48 = 147 descriptors, 403 with the inbound 256.
///
/// A connection over the limit is closed at once. Parking it would rebuild the
/// same pile one layer up, and a refused shim retries. The mixnet listener sits
/// outside this bound, so a full cap leaves mixnet submissions and publication
/// working.
const MAX_INFLIGHT_CONNECTIONS: usize = 256;

/// The accept() errors that say something about ONE connection, not the
/// listener: the peer went away between the SYN and the accept, or the call was
/// interrupted. Continuing is the only correct answer.
fn is_transient_accept_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::Interrupted
    )
}

/// EMFILE (24, this process is out of descriptors) and ENFILE (23, the system
/// is). Both are transient, and both are self-inflicted denial of service if
/// the loop treats them as fatal, because on this hub "fatal" means the held
/// batch is lost.
fn is_fd_exhaustion(err: &std::io::Error) -> bool {
    matches!(err.raw_os_error(), Some(23) | Some(24))
}

/// Accept and serve submissions on an already-bound listener until it errors.
/// Taking the listener rather than an address lets the caller (and tests) choose
/// and observe the bound port.
pub async fn serve(listener: TcpListener, hub: Hub, options: ServeOptions) -> Result<(), BoxError> {
    // Created here rather than in `ServeOptions` so that every caller gets the
    // bound without having to know it exists. There is no configuration for it:
    // an operator who could raise it could re-open the hole.
    let lookups = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_HTTP_LOOKUPS));
    let queries = std::sync::Arc::new(QuerySlots::new(
        MAX_CONCURRENT_HTTP_QUERIES,
        MAX_WAITING_HTTP_QUERIES,
    ));
    let replies = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_REPLY_BYTES));
    let inflight = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT_CONNECTIONS));
    tracing::info!(
        local = ?listener.local_addr().ok(),
        flush_interval = hub.params.flush_interval,
        http_submit = options.http_submit,
        "hub listening: submissions are queued and published on the flush cadence"
    );

    loop {
        // A transient accept() error must not take the hub down. This is the
        // ingress on 0.0.0.0/0, so ECONNABORTED (the peer left between SYN and
        // accept), EINTR, and descriptor exhaustion are all reachable, and none
        // of them says the listener is unusable. Before this, `accept().await?`
        // returned from serve() on ANY of them, main's select! then exited the
        // process, and the RAM-only queue -- every migration already acked to a
        // wallet and waiting for the next flush -- went with it. One EMFILE was
        // a total loss of the held batch. Same classification as the shim's loop.
        let (stream, _peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(err) if is_transient_accept_error(&err) => {
                tracing::debug!(%err, "transient accept error, continuing");
                continue;
            }
            Err(err) if is_fd_exhaustion(&err) => {
                tracing::warn!(%err, "out of file descriptors, pausing the accept loop");
                tokio::time::sleep(ACCEPT_BACKOFF).await;
                continue;
            }
            Err(err) => return Err(err.into()),
        };
        // Taken before the task is spawned and held until the connection ends,
        // so the bound covers idle keep-alive connections as well as busy ones.
        // The peer address stays out of the log: in an enclave the parent host
        // reads it.
        let Ok(permit) = inflight.clone().try_acquire_owned() else {
            tracing::warn!(
                limit = MAX_INFLIGHT_CONNECTIONS,
                "connection refused: every inbound connection slot is held"
            );
            continue;
        };
        let hub = hub.clone();
        let options = options.clone();
        let lookups = lookups.clone();
        let queries = queries.clone();
        let replies = replies.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let io = TokioIo::new(stream);
            // `.timer()` is load-bearing, not decoration. hyper 1.x defaults
            // header_read_timeout to 30 s but silently DISABLES it (a warn!, no
            // error) when no timer is installed, so without this line a client
            // that opens a connection and never sends headers holds a task and a
            // descriptor forever, and enough of them reach the EMFILE arm above.
            let conn = http1::Builder::new()
                .timer(TokioTimer::new())
                .serve_connection(
                    io,
                    service_fn(move |req| {
                        handle(
                            req,
                            hub.clone(),
                            options.clone(),
                            lookups.clone(),
                            queries.clone(),
                            replies.clone(),
                        )
                    }),
                );
            serve_until(CONNECTION_DEADLINE, conn).await;
        });
    }
}

/// Route one request. Never returns `Err`: a bad request is a response, not a
/// connection fault.
///
/// Dispatch on the PATH first, then the method within it, which keeps the two
/// answers distinct: a path that exists but was asked with the wrong verb is
/// `405`, and a path that does not exist is `404`. The write paths stay `POST`;
/// the two read-only endpoints are `GET`, because their callers are a human with
/// `curl` and an uptime monitor, and a POST-only health check is one most
/// checkers cannot be pointed at.
///
/// An unknown path is `404`, a deliberate narrowing kept from the original: the
/// old hub treated EVERY POST as a submission, so a path typo (or a shim posting
/// a lookup to the wrong URL) silently queued garbage.
///
/// `SUBMIT_PATH`, `TRANSACTION_PATH` and the query paths fall through to that `404` arm unless
/// [`ServeOptions::http_submit`] is set, so a disabled clearnet hop is
/// indistinguishable from one that never existed, and a scanner learns nothing
/// about whether this hub could have accepted a submission or a lookup.
async fn handle(
    req: Request<Incoming>,
    hub: Hub,
    options: ServeOptions,
    lookups: std::sync::Arc<tokio::sync::Semaphore>,
    queries: std::sync::Arc<QuerySlots>,
    replies: std::sync::Arc<tokio::sync::Semaphore>,
) -> Result<Response<Reply>, Infallible> {
    let mut held = None;
    let response = route(req, hub, options, lookups, queries, replies, &mut held).await?;
    let (parts, body) = response.into_parts();
    let rest = match body.collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(never) => match never {},
    };
    Ok(Response::from_parts(parts, Reply { rest, held }))
}

/// How much of a reply hyper takes at a time. Hyper asks for the next chunk
/// only when its write buffer has room, so a slow reader holds at most about
/// this much past the charge a reply returns.
const REPLY_CHUNK_BYTES: usize = 64 * 1024;

/// A reply body, sent in [`REPLY_CHUNK_BYTES`] chunks, and an address-query
/// reply's share of [`MAX_REPLY_BYTES`], held until hyper has taken its last
/// chunk or dropped it.
pub struct Reply {
    rest: Bytes,
    held: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl hyper::body::Body for Reply {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Infallible>>> {
        let this = self.get_mut();
        if this.rest.is_empty() {
            this.held = None;
            return std::task::Poll::Ready(None);
        }
        let chunk = this.rest.split_to(this.rest.len().min(REPLY_CHUNK_BYTES));
        std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(chunk))))
    }

    fn is_end_stream(&self) -> bool {
        self.rest.is_empty()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        hyper::body::SizeHint::with_exact(self.rest.len() as u64)
    }
}

/// [`handle`]'s routing. An address query puts its reply's charge in `held`,
/// for the reply body to keep.
async fn route(
    req: Request<Incoming>,
    hub: Hub,
    options: ServeOptions,
    lookups: std::sync::Arc<tokio::sync::Semaphore>,
    queries: std::sync::Arc<QuerySlots>,
    replies: std::sync::Arc<tokio::sync::Semaphore>,
    held: &mut Option<tokio::sync::OwnedSemaphorePermit>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    // Cloned up front: the handlers below consume `req`, so the method cannot
    // be borrowed from it at the same time. `Method` is cheap to clone.
    let method = req.method().clone();
    match req.uri().path() {
        SUBMIT_PATH if options.http_submit => match method {
            Method::POST => submit(req, hub).await,
            _ => Ok(text(StatusCode::METHOD_NOT_ALLOWED, "POST only")),
        },
        TRANSACTION_PATH if options.http_submit => match method {
            // REFUSED, not queued, when every slot is held. Parking it would
            // rebuild the unbounded pile the bound exists to prevent -- the same
            // reasoning the mixnet arm records. 503 is the honest answer: the
            // caller learns to come back, and a shim treats it as a failed
            // lookup and fails closed, which is the correct outcome.
            Method::POST => match lookups.clone().try_acquire_owned() {
                Ok(permit) => {
                    let response = lookup(req, hub).await;
                    drop(permit);
                    response
                }
                Err(_) => {
                    tracing::warn!(
                        limit = MAX_CONCURRENT_HTTP_LOOKUPS,
                        "clearnet lookup refused: every lookup slot is held"
                    );
                    Ok(text(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "too many lookups in flight",
                    ))
                }
            },
            _ => Ok(text(StatusCode::METHOD_NOT_ALLOWED, "POST only")),
        },
        path if options.http_submit && path.starts_with(QUERY_PATH_PREFIX) => match method {
            Method::POST => {
                let name = path[QUERY_PATH_PREFIX.len()..].to_owned();
                if AddressQuery::knows(&name) {
                    address_query(req, hub, &name, &queries, &replies, held).await
                } else {
                    Ok(text(StatusCode::NOT_FOUND, "unknown path"))
                }
            }
            _ => Ok(text(StatusCode::METHOD_NOT_ALLOWED, "POST only")),
        },
        NYM_ADDRESS_PATH => match method {
            Method::GET => Ok(nym_address(&options.nym_address)),
            _ => Ok(text(StatusCode::METHOD_NOT_ALLOWED, "GET only")),
        },
        HEALTH_PATH => match method {
            // The same test `Hub::admit` makes, so the two cannot disagree: a
            // hub that would refuse a send as `tip_stale` never says `ok`. It
            // used to say `ok` whenever the process was up, and after NU7 a
            // hub that never accepted a height did, while it refused every
            // send. The verdict is on the status code because that is all an
            // uptime monitor reads. It says nothing about the queue, and
            // nothing a submitter is not told already.
            Method::GET if hub.tip.is_stale() => {
                Ok(text(StatusCode::SERVICE_UNAVAILABLE, "tip stale"))
            }
            Method::GET => Ok(text(StatusCode::OK, "ok")),
            _ => Ok(text(StatusCode::METHOD_NOT_ALLOWED, "GET only")),
        },
        NYM_STATUS_PATH => match method {
            Method::GET => Ok(json(StatusCode::OK, &options.nym_address.status_json())),
            _ => Ok(text(StatusCode::METHOD_NOT_ALLOWED, "GET only")),
        },
        _ => Ok(text(StatusCode::NOT_FOUND, "unknown path")),
    }
}

/// Publish the hub's Nym address, and nothing else.
///
/// The response body is the bare address so `curl` output can be pasted
/// straight into a shim's `--hub-nym`. It carries no queue depth, no batch
/// size, no counts: those would be a live anonymity-set-size oracle for anyone
/// who can reach the hub (see this module's header), and this endpoint is
/// reachable by everyone.
fn nym_address(address: &NymAddress) -> Response<Full<Bytes>> {
    match address.get() {
        Some(address) => text(StatusCode::OK, &address),
        // Not an empty 200: an operator pasting "" into a shim config would get
        // a deployment that fails at the first divert rather than at assemble.
        None => text(
            StatusCode::SERVICE_UNAVAILABLE,
            "the mixnet client has not connected yet; no address to publish",
        ),
    }
}

/// Answer a transaction lookup over HTTP. The queue-then-indexer core is
/// [`Hub::lookup`], shared with the mixnet listener; this handler only buffers
/// the key and shapes the outcome as a status code plus the height header.
///
/// This is why the shim can be stateless: it holds nothing about the migrations
/// it diverted, and routes every `GetTransaction` here instead.
async fn lookup(req: Request<Incoming>, hub: Hub) -> Result<Response<Full<Bytes>>, Infallible> {
    let read = Limited::new(req.into_body(), MAX_LOOKUP_BYTES).collect();
    let collected = match tokio::time::timeout(BODY_READ_TIMEOUT, read).await {
        Ok(Ok(collected)) => collected,
        Ok(Err(_)) => return Ok(text(StatusCode::PAYLOAD_TOO_LARGE, "lookup key too large")),
        Err(_) => {
            return Ok(text(
                StatusCode::REQUEST_TIMEOUT,
                "lookup body read timed out",
            ))
        }
    };
    let wire_hash = collected.to_bytes();
    if wire_hash.is_empty() {
        return Ok(text(StatusCode::BAD_REQUEST, "empty lookup key"));
    }

    match hub.lookup(&wire_hash).await {
        LookupOutcome::Found { data, height } => Ok(found(&data, height)),
        LookupOutcome::NotFound => Ok(text(StatusCode::NOT_FOUND, "transaction not found")),
        LookupOutcome::Unavailable => Ok(text(StatusCode::BAD_GATEWAY, "indexer unavailable")),
    }
}

/// A `200` lookup reply carrying the raw transaction and its height.
fn found(tx_bytes: &[u8], height: u64) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::copy_from_slice(tx_bytes)));
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    resp.headers_mut()
        .insert(TX_HEIGHT_HEADER, HeaderValue::from(height));
    resp
}

/// Answer one address query over HTTP, from the indexer. `method` is the path
/// after [`QUERY_PATH_PREFIX`]. The reply is a `200` with
/// [`GRPC_STATUS_HEADER`], or `502` when no indexer answered.
///
/// The queue is not consulted. An answer by address would tell anyone who
/// knows an address that a migration paying it is held here, and the wallet
/// that sent the migration has it already. Disposition only in the log: an
/// indexer's error message can echo the address.
///
/// The query slot is taken after the body is read and decoded, so a stalled
/// or undecodable body holds none.
async fn address_query(
    req: Request<Incoming>,
    hub: Hub,
    method: &str,
    queries: &QuerySlots,
    replies: &Arc<tokio::sync::Semaphore>,
    held: &mut Option<tokio::sync::OwnedSemaphorePermit>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let read = Limited::new(req.into_body(), MAX_QUERY_BYTES).collect();
    let collected = match tokio::time::timeout(BODY_READ_TIMEOUT, read).await {
        Ok(Ok(collected)) => collected,
        Ok(Err(_)) => return Ok(text(StatusCode::PAYLOAD_TOO_LARGE, "query too large")),
        Err(_) => {
            return Ok(text(
                StatusCode::REQUEST_TIMEOUT,
                "query body read timed out",
            ))
        }
    };
    let query = match AddressQuery::decode(method, &collected.to_bytes()) {
        Some(Ok(query)) => query,
        Some(Err(_)) => return Ok(text(StatusCode::BAD_REQUEST, "query does not decode")),
        None => return Ok(text(StatusCode::NOT_FOUND, "unknown path")),
    };
    let answer = hub.chain.address_query(&query, || hub.tip.admission_tip());
    Ok(answer_in_slot(answer, queries, replies, held).await)
}

/// Await `answer`, the indexer's answer to one address query, in a query slot,
/// and shape it as the reply. The wait for the slot and the answer together end
/// within [`ADDRESS_QUERY_BUDGET`]. The slot frees when the indexer answers. The
/// reply's bytes are charged to `replies` and the charge goes into `held`, for
/// the reply body to keep until it is sent.
async fn answer_in_slot<E>(
    answer: impl std::future::Future<Output = Result<AddressAnswer, E>>,
    queries: &QuerySlots,
    replies: &Arc<tokio::sync::Semaphore>,
    held: &mut Option<tokio::sync::OwnedSemaphorePermit>,
) -> Response<Full<Bytes>> {
    let deadline = tokio::time::Instant::now() + ADDRESS_QUERY_BUDGET;
    let Some(slot) = queries.take().await else {
        tracing::warn!(
            limit = MAX_CONCURRENT_HTTP_QUERIES,
            waiting = MAX_WAITING_HTTP_QUERIES,
            "address query refused: no query slot came free"
        );
        return text(
            StatusCode::SERVICE_UNAVAILABLE,
            "too many address queries in flight",
        );
    };
    let answer = tokio::time::timeout_at(deadline, answer).await;
    drop(slot);

    match answer {
        Ok(Ok(AddressAnswer::Messages(body))) => {
            let charge = u32::try_from(body.len())
                .ok()
                .and_then(|bytes| replies.clone().try_acquire_many_owned(bytes).ok());
            let Some(charge) = charge else {
                tracing::warn!(
                    limit = MAX_REPLY_BYTES,
                    "address query refused: the reply budget is spent"
                );
                return text(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "too many address-query replies waiting to be sent",
                );
            };
            *held = Some(charge);
            tracing::debug!(source = "indexer", "address query answered");
            address_answer(0, body)
        }
        Ok(Ok(AddressAnswer::Status(code))) => {
            tracing::debug!(
                source = "indexer",
                code,
                "address query answered with a status"
            );
            address_answer(code, Bytes::new())
        }
        Ok(Err(_)) | Err(_) => {
            tracing::debug!(source = "indexer_error", "address query failed");
            text(StatusCode::BAD_GATEWAY, "indexer unavailable")
        }
    }
}

/// A `200` address-query reply: the gRPC status and the framed reply messages.
fn address_answer(code: u16, messages: Bytes) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(messages));
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    resp.headers_mut()
        .insert(GRPC_STATUS_HEADER, HeaderValue::from(code));
    resp
}

/// Admit one transaction into the batch. Never returns `Err`: a bad request is a
/// response, not a connection fault.
async fn submit(req: Request<Incoming>, hub: Hub) -> Result<Response<Full<Bytes>>, Infallible> {
    // Held until this returns. Taken before the body is read, so a flood of
    // connections holds at most `MAX_HTTP_ADMISSIONS` bodies.
    let Some(_slot) = hub.http_slot() else {
        tracing::warn!(
            in_flight = MAX_HTTP_ADMISSIONS,
            "submission refused at admission: every HTTP admission slot is held"
        );
        return Ok(refused(Refusal::Full));
    };

    // Buffer the body under a hard cap, refused strictly before anything else.
    let read = Limited::new(req.into_body(), MAX_TX_BYTES).collect();
    let collected = match tokio::time::timeout(BODY_READ_TIMEOUT, read).await {
        Ok(Ok(collected)) => collected,
        Ok(Err(_)) => {
            return Ok(text(
                StatusCode::PAYLOAD_TOO_LARGE,
                "transaction exceeds the frame size",
            ))
        }
        Err(_) => return Ok(text(StatusCode::REQUEST_TIMEOUT, "body read timed out")),
    };
    // A padded `SubmitV1` frame, or a bare transaction from an older shim.
    //
    // The frame exists so that the SIZE of a clearnet submission says nothing
    // about the transaction inside it. On the mixnet every submit is padded to
    // `FRAME_BYTES` for exactly that reason, but the clearnet hop had no
    // equivalent: a fresh dial per migration, carrying a body whose length is
    // the transaction's length, is a timestamped size fingerprint -- and
    // transaction sizes are public on-chain, so it joins straight to the
    // published batch. TLS does not help; ciphertext length tracks plaintext
    // length. Padding closes it at the cost of one fixed 64 KiB body.
    //
    // Both shapes are accepted so the shim and hub can be deployed in either
    // order; the shim always sends the frame.
    let raw = collected.to_bytes();
    let tx_bytes = if zero_indexer_wire::is_submit_frame(&raw) {
        match zero_indexer_wire::decode_submit(&raw) {
            Ok((_nonce, tx)) => tx,
            // Shaped like a frame but not a valid one. Never fall back to
            // treating it as a raw transaction: that would hand the queue the
            // header and the padding as if they were consensus bytes.
            Err(_) => return Ok(text(StatusCode::BAD_REQUEST, "malformed submission frame")),
        }
    } else {
        Zeroizing::new(raw.to_vec())
    };

    if tx_bytes.is_empty() {
        return Ok(text(StatusCode::BAD_REQUEST, "empty body"));
    }

    // The transport-independent core does the stale-tip gate, the queue
    // admission and the counts-only logging; this HTTP handler only shapes the
    // result as JSON. The mixnet listener admits through the same `Hub::admit`.
    match hub.admit(tx_bytes.as_slice()).await {
        // `accepted` because the hub has taken responsibility for it, which is
        // what the shim needs in order to answer the wallet. The txid is computed
        // from the bytes, so it is correct now even though the transaction will
        // not reach a node until the next flush.
        Ok(txid) => Ok(json(
            StatusCode::OK,
            &serde_json::json!({
                "disposition": "accepted",
                "txid": txid,
                "reason": serde_json::Value::Null,
            }),
        )),
        Err(refusal) => Ok(refused(refusal)),
    }
}

/// A typed refusal. The reason is a stable machine-readable token so the shim
/// can tell "hold and retry" from "try another hub", and it carries nothing
/// about the entry or the queue.
fn refused(refusal: Refusal) -> Response<Full<Bytes>> {
    json(
        StatusCode::OK,
        &serde_json::json!({
            "disposition": "rejected",
            "txid": serde_json::Value::Null,
            "reason": refusal.as_str(),
        }),
    )
}

/// A `text/plain` response, built without a fallible builder so no serving path
/// can panic.
fn text(code: StatusCode, msg: &str) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from(msg.to_owned())));
    *resp.status_mut() = code;
    resp
}

/// A `application/json` response, likewise panic-free.
fn json(code: StatusCode, value: &serde_json::Value) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from(value.to_string())));
    *resp.status_mut() = code;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::batcher::TipGuard;
    use crate::chain::HeightNullifiers;
    use crate::spent::ChainNullifiers;

    #[tokio::test(start_paused = true)]
    async fn a_connection_that_never_ends_frees_its_slot_at_the_deadline() {
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let permit = slots.clone().try_acquire_owned().unwrap();
        let stalled = async move {
            let _held = permit;
            std::future::pending::<Result<(), std::io::Error>>().await
        };
        serve_until(CONNECTION_DEADLINE, stalled).await;
        assert_eq!(slots.available_permits(), 1);
    }

    #[tokio::test]
    async fn a_reply_holds_its_charge_until_its_last_chunk_is_taken() {
        let budget = Arc::new(tokio::sync::Semaphore::new(3 * REPLY_CHUNK_BYTES));
        let mut reply = Reply {
            rest: Bytes::from(vec![0u8; 3 * REPLY_CHUNK_BYTES]),
            held: Some(
                budget
                    .clone()
                    .try_acquire_many_owned(3 * REPLY_CHUNK_BYTES as u32)
                    .unwrap(),
            ),
        };
        for _ in 0..3 {
            let frame = reply.frame().await.unwrap().unwrap();
            assert_eq!(frame.into_data().unwrap().len(), REPLY_CHUNK_BYTES);
            assert_eq!(budget.available_permits(), 0);
        }
        assert!(reply.frame().await.is_none());
        assert_eq!(budget.available_permits(), 3 * REPLY_CHUNK_BYTES);
    }

    #[tokio::test]
    async fn a_query_slot_frees_when_the_indexer_answers_and_the_reply_holds_its_bytes() {
        let queries = Arc::new(QuerySlots::new(1, 1));
        let replies = Arc::new(tokio::sync::Semaphore::new(100));
        let answer = |len: usize| {
            let queries = queries.clone();
            async move {
                assert_eq!(
                    queries.in_flight.available_permits(),
                    0,
                    "the indexer call holds the slot"
                );
                Ok::<_, Infallible>(AddressAnswer::Messages(Bytes::from(vec![0u8; len])))
            }
        };

        let mut held = None;
        let unsent = answer_in_slot(answer(60), &queries, &replies, &mut held).await;
        assert_eq!(unsent.status(), StatusCode::OK);
        assert_eq!(
            queries.in_flight.available_permits(),
            1,
            "free before the reply is sent"
        );
        assert_eq!(replies.available_permits(), 40);

        let mut none = None;
        let refused = answer_in_slot(answer(60), &queries, &replies, &mut none).await;
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(none.is_none(), "a refused reply holds nothing");
        assert_eq!(queries.in_flight.available_permits(), 1);
        assert_eq!(replies.available_permits(), 40);

        let mut reply = Reply {
            rest: unsent.into_body().collect().await.unwrap().to_bytes(),
            held,
        };
        while reply.frame().await.is_some() {}
        assert_eq!(replies.available_permits(), 100);
    }

    #[tokio::test(start_paused = true)]
    async fn a_query_past_the_slots_waits_for_one_and_is_answered() {
        let queries = QuerySlots::new(1, 1);
        let replies = Arc::new(tokio::sync::Semaphore::new(100));
        let answer = |after: std::time::Duration| async move {
            tokio::time::sleep(after).await;
            Ok::<_, Infallible>(AddressAnswer::Messages(Bytes::new()))
        };
        let (mut first, mut second) = (None, None);
        let start = tokio::time::Instant::now();
        let each = std::time::Duration::from_secs(1);
        let (one, two) = tokio::join!(
            answer_in_slot(answer(each), &queries, &replies, &mut first),
            answer_in_slot(answer(each), &queries, &replies, &mut second),
        );
        assert_eq!(one.status(), StatusCode::OK);
        assert_eq!(two.status(), StatusCode::OK);
        assert_eq!(start.elapsed(), 2 * each, "one at a time");
    }

    #[tokio::test(start_paused = true)]
    async fn a_query_is_refused_after_the_wait_or_at_once_when_the_line_is_full() {
        let queries = QuerySlots::new(1, 1);
        let held = queries.take().await.unwrap();
        let start = tokio::time::Instant::now();
        let (waited, over) = tokio::join!(queries.take(), async {
            let over = queries.take().await.is_none();
            (over, start.elapsed())
        });
        assert!(waited.is_none());
        assert_eq!(start.elapsed(), QUERY_SLOT_WAIT);
        assert_eq!(over, (true, std::time::Duration::ZERO), "the line is full");
        drop(held);
        assert!(queries.take().await.is_some(), "a refused query leaves");
    }

    #[tokio::test(start_paused = true)]
    async fn the_wait_for_a_slot_counts_against_the_query_budget() {
        let queries = QuerySlots::new(1, 1);
        let replies = Arc::new(tokio::sync::Semaphore::new(100));
        let never = std::future::pending::<Result<AddressAnswer, Infallible>>();
        let held = queries.take().await.unwrap();
        let start = tokio::time::Instant::now();
        let mut none = None;
        let (response, ()) = tokio::join!(
            answer_in_slot(never, &queries, &replies, &mut none),
            async {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                drop(held);
            }
        );
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(start.elapsed(), ADDRESS_QUERY_BUDGET);
        assert_eq!(queries.in_flight.available_permits(), 1);
    }

    #[tokio::test]
    async fn a_tip_gone_stale_during_the_slot_wait_fails_closed() {
        // The kernel completes a dial to this listener, so `accept` shows it.
        let indexer = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        indexer.set_nonblocking(true).unwrap();
        let chain = ChainClient::new(vec![indexer.local_addr().unwrap()], None).unwrap();
        chain.set_last_tips(vec![Some(100)]);
        let query = AddressQuery::decode("GetTaddressBalance", &[])
            .unwrap()
            .unwrap();
        let queries = QuerySlots::new(1, 1);
        let replies = Arc::new(tokio::sync::Semaphore::new(100));
        let stale = std::cell::Cell::new(false);
        let answer = chain.address_query(&query, || (!stale.get()).then_some(100));

        let held = queries.take().await.unwrap();
        let mut none = None;
        let (response, ()) = tokio::join!(
            answer_in_slot(answer, &queries, &replies, &mut none),
            async {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                stale.set(true);
                drop(held);
            }
        );

        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert!(indexer.accept().is_err(), "the indexer gets no dial");
    }

    #[test]
    fn the_indexer_tls_probe_group_holds_the_latest_round() {
        let status = NymAddress::unknown();
        let field = |status: &NymAddress| status.status_json()["indexer_tls_probe_group"].clone();
        assert!(status
            .status_json()
            .as_object()
            .is_some_and(|o| o.contains_key("indexer_tls_probe_group")));
        assert_eq!(field(&status), serde_json::Value::Null);

        status.set_indexer_tls_probe_group(Some(true));
        assert_eq!(field(&status), serde_json::json!("X25519MLKEM768"));
        status.set_indexer_tls_probe_group(Some(false));
        assert_eq!(field(&status), serde_json::json!("classical"));
        status.set_indexer_tls_probe_group(None);
        assert_eq!(field(&status), serde_json::Value::Null);

        let plaintext = NymAddress::unknown();
        plaintext.set_indexer_tls_plaintext();
        assert_eq!(field(&plaintext), serde_json::json!("plaintext"));
    }

    #[tokio::test]
    async fn http_slots_run_out_without_refusing_the_mixnet_path() {
        let tip = Arc::new(TipTracker::new(TipGuard::Unguarded));
        tip.observe(&[100]);
        let chain = match ChainClient::new(vec!["127.0.0.1:1".parse().expect("addr")], None) {
            Ok(chain) => Arc::new(chain),
            Err(err) => panic!("chain client: {err}"),
        };
        let hub = Hub::new(Arc::new(Queue::new()), tip, BatchParams::default(), chain);
        let held: Vec<_> = (0..MAX_HTTP_ADMISSIONS)
            .map(|_| hub.http_slot().expect("a free slot"))
            .collect();
        assert!(hub.http_slot().is_none(), "past the cap HTTP is refused");
        // The Nym listener admits through `admit` alone.
        assert!(hub.admit(&[0; 64]).await.is_ok());
        drop(held);
        assert!(hub.http_slot().is_some());
    }

    #[tokio::test]
    async fn views_are_judged_at_the_observed_tip_and_expiry_at_the_spent_boundary() {
        const PROVEN_A: &[u8] = include_bytes!("../tests/fixtures/v6_proven_a.bin");
        const PROVEN_B: &[u8] = include_bytes!("../tests/fixtures/v6_proven_b.bin");
        // A transparent-only fixture with its nExpiryHeight overwritten.
        let expiring_at = |expiry: u32| {
            let mut bytes =
                include_bytes!("../../shim/tests/fixtures/v6_transparent_only.bin").to_vec();
            bytes[16..20].copy_from_slice(&expiry.to_le_bytes());
            bytes
        };

        let mined = crate::admission::inspect(PROVEN_A).orchard_nullifiers;
        let revealed = Arc::new(ChainNullifiers::new(2));
        for endpoint in 0..2 {
            revealed.record(
                endpoint,
                1,
                100,
                vec![(1, HeightNullifiers::shielded(mined.clone()))],
            );
        }
        // The tracker stays unbound, so the queue has no holdoff.
        let queue = Arc::new(Queue::watching(revealed));
        let tip = Arc::new(TipTracker::new(TipGuard::Unguarded));
        tip.observe(&[100]);
        queue.note_boundary(120);
        let chain = match ChainClient::new(vec!["127.0.0.1:1".parse().expect("addr")], None) {
            Ok(chain) => Arc::new(chain),
            Err(err) => panic!("chain client: {err}"),
        };
        let hub = Hub::new(queue, tip, BatchParams::default(), chain);

        // Both views are current at the observed tip, 100.
        assert_eq!(hub.admit(PROVEN_A).await, Err(Refusal::Rejected));
        assert!(hub.admit(PROVEN_B).await.is_ok());

        // From the spent boundary, 120, the next flush is 180 and the deadline
        // is 192.
        assert_eq!(
            hub.admit(&expiring_at(191)).await,
            Err(Refusal::ExpiryTooTight)
        );
        assert!(hub.admit(&expiring_at(192)).await.is_ok());
    }
}
