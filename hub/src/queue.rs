//! The batching queue: what is held between flushes, and what is refused entry.
//!
//! This module and [`crate::batcher`] are where the anonymity property lives. A
//! migration is not broadcast when it arrives; it waits for the next scheduled
//! flush and is published simultaneously with everything else admitted in that
//! window, in an order nobody can predict. The batch IS the anonymity set.
//!
//! Every rule here comes from the adversarial review in `REVIEW.md`, and each
//! one closes an attack rather than expressing a preference:
//!
//! * **Admission control instead of an early-expiry flush (#2).** There is no
//!   "flush early because something is about to expire" trigger, because that is
//!   an attacker-operated flush clock: one cheap junk transaction per block with
//!   a tight expiry would collapse every window network-wide, permanently.
//!   Instead an entry is admitted only if it provably survives the next
//!   scheduled flush, which makes urgency unreachable rather than rate-limited.
//! * **Keyed on the payload hash, not the txid (#4).** Under ZIP 244 a v5/v6
//!   txid is a digest over transaction effects and excludes authorizing data, so
//!   two different byte strings can legitimately share a txid. A txid is
//!   therefore the wrong identity for a byte-level dedup, and a submitter-chosen
//!   key would let an attacker suppress someone else's entry by colliding with
//!   it. A payload hash is unforgeable by the submitter.
//! * **A parse failure is a refusal (#5, amended).** Bytes that are not one
//!   whole transaction are refused `unparseable`: no node can decode them, so
//!   a batch slot for them buys nothing. The shim refuses the same bytes. A
//!   submission that touches Orchard or Sapling must carry proofs that verify
//!   ([`crate::admission`]), so junk costs its sender a proof. The node
//!   remains the only authority on everything that needs chain state.
//! * **Three lanes, one cap.** The entry cap is split by what a submission
//!   costs to forge: proven, transparent-only, and unverified. Free junk fills
//!   only the lane it can reach, and the proven lane costs a proof per entry.
//! * **One entry per proof, and one publish per proof.** Entries are keyed on
//!   their payload hash AND on their bundle keys, so re-signing one proof
//!   collapses into the held entry. A bundle key is burned on a unanimous
//!   `AlreadyMined` or `Rejected`, or on a later unanimous `Anchor` once the
//!   tip is fresh and the observed height is above the mark. A keyless
//!   `Anchor` on that path burns the payload hash.
//! * **One verified entry per note.** A verified entry also indexes its
//!   Orchard, Ironwood and Sapling nullifiers, resident and in flight, and a
//!   candidate with proofs to verify that spends one of them is refused. Only
//!   a verified entry adds nullifiers, and only such a candidate is checked.
//! * **A shielded-cost budget per flush.** From NU7 a block holds 330 units
//!   of ZIP 218 shielded cost, and at most
//!   [`SAPLING_BLOCK_IO_LIMIT`](zero_indexer_wire::lane::SAPLING_BLOCK_IO_LIMIT)
//!   of it Sapling. The queue keeps [`RESERVE`](zero_indexer_wire::lane::RESERVE)
//!   of that for other traffic, so one batch fits one block, Sapling only
//!   included. Proven and transparent entries share
//!   [`PROVEN_FLUSH_BUDGET`](zero_indexer_wire::lane::PROVEN_FLUSH_BUDGET), the
//!   part of [`FLUSH_BUDGET`](zero_indexer_wire::lane::FLUSH_BUDGET) that the
//!   unverified lane does not take. Unverified entries have
//!   [`UNVERIFIED_FLUSH_BUDGET`](zero_indexer_wire::lane::UNVERIFIED_FLUSH_BUDGET)
//!   alone, so free bytes cannot
//!   spend the proven room. A batch in flight counts until its flush ends.
//!   Past a cap, admission refuses `Full`.
//! * **A holdoff after each relay.** After a non-empty flush, and from the
//!   tip that made the hub ready, the next flush waits [`HOLDOFF_BLOCKS`].
//!   Admission and requeue judge expiry at the later of the next boundary and
//!   the end of that hold. Both judge the consensus branch at the block after
//!   that height.
//! * **Bytes are the budget, not entries.** Real Orchard migrations are 2 to
//!   16 KB, so fixed-size slots would waste most of the budget and hand an
//!   attacker a cheaper occupancy attack than the memory attack.
//! * **Never evict an admitted entry.** An admission is a promise. Refuse at the
//!   door instead; oldest-first eviction would evict exactly the entries closest
//!   to expiry, which is the attacker's selection lever.
//!
//! **There is deliberately no contributor, channel or session identifier on an
//! entry, and there must never be one.** An operator-to-migration mapping inside
//! the enclave is precisely the linkage this system exists to destroy, and it
//! would become exposure to enclave compromise, side channels and legal
//! compulsion.

// A panic in a diskless enclave destroys the queue, and every shim then walks
// its retry ladder simultaneously: an enclave panic is a fleet-wide privacy
// event, not a crash.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::ops::Range;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use hashlink::LinkedHashMap;
use rand::seq::SliceRandom;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::admission::{self, Inspected, Lane};
use crate::config::Network;
use crate::spent::{ChainNullifiers, Seen};
use zebra_chain::block::Height;
use zebra_chain::parameters::constants::activation_heights;
use zebra_chain::parameters::{Network as ChainNetwork, NetworkUpgrade};
use zebra_chain::transparent::OutPoint;
use zero_indexer_wire::lane::{PROVEN_FLUSH_BUDGET, UNVERIFIED_FLUSH_BUDGET};

/// Per-entry ceiling, matching the fixed frame the batching design pads to.
///
/// A deliberate, tight bound, and NOT the shim's 4 MiB HTTP-body limit, which
/// bounds a wallet's request into a shim and is unrelated. 64 KiB holds about
/// 19 Orchard actions; a transaction larger than the frame cannot be
/// privately batched at all, which is the price of leaking zero bits of length.
pub const MAX_TX_BYTES: usize = 64 * 1024;

// The HTTP submit path reads up to `MAX_TX_BYTES` and then requires a frame of
// exactly `FRAME_BYTES`, so the two sizes must be equal.
const _: () = assert!(MAX_TX_BYTES == zero_indexer_wire::FRAME_BYTES);

/// Total resident bytes the queue will hold. Bounds enclave memory against a
/// submitter who simply keeps submitting.
pub const MAX_QUEUE_BYTES: usize = 64 * 1024 * 1024;

/// The entry cap's share for transactions whose proofs verified. Junk here
/// costs its sender about 2.6 core-seconds per entry. Honest migrations run
/// about 15 per window network-wide.
///
/// One window's [`PROVEN_FLUSH_BUDGET`], with legs, fits if the lane starts
/// empty. A leg put back keeps its slot, at no cost, for up to nine flushes.
pub const PROVEN_LANE_ENTRIES: usize = 448;

const _: () = assert!(
    PROVEN_LANE_ENTRIES >= 2 * PROVEN_FLUSH_BUDGET as usize,
    "an empty proven lane must hold a full flush budget of one-unit proofs, each with its leg"
);

/// The share for transparent-only spends that no held parent vouches for:
/// Ironwood-funded TEX payments and ordinary transparent sends, which the shim
/// diverts and which carry nothing to verify. Free to fill, so a flood here
/// shuts this lane alone.
///
/// About twice the busiest 60-block window measured on mainnet: 282 such
/// spends, heights 3,701,100 to 3,708,779.
///
/// Accepted: one burst of entries that the nodes do not judge can hold a free
/// lane for `MAX_REQUEUE_ATTEMPTS + 1` flushes, because the batch in flight
/// counts against the cap. `OPERATORS.md` gives the time.
pub const TRANSPARENT_LANE_ENTRIES: usize = 560;

/// The share for transactions the hub cannot price: a circuit era this build
/// has no key for, a shielded transaction with transparent inputs, a class no
/// honest shim sends. Honest traffic here is close to zero.
pub const UNVERIFIED_LANE_ENTRIES: usize = 16;

/// Total ENTRIES the queue will hold, independently of their size.
///
/// The byte budget alone does not bound the batch: a submitter sending
/// minimum-size transactions fills 64 MB with tens of thousands of entries, and
/// a flush publishes every entry to every endpoint at once, so the entry count
/// -- not the byte count -- is what sizes the flush's concurrent dials. Left
/// unbounded that is a file-descriptor exhaustion path reachable by anyone who
/// can submit.
///
/// The total is the sum of the three lane caps. The byte budget is set on its
/// own and must equal this total in full-size frames, so the entry cap
/// tightens nothing for the traffic the queue was sized for. It only removes
/// the small-transaction blow-up.
/// Refusing past it is strictly better than the alternative: a submitter who can
/// flood the queue has already destroyed the anonymity set for that window, so
/// the batch is worth nothing anyway, and refusal at least keeps the hub alive
/// to serve the next one.
pub const MAX_QUEUE_ENTRIES: usize =
    PROVEN_LANE_ENTRIES + TRANSPARENT_LANE_ENTRIES + UNVERIFIED_LANE_ENTRIES;

const _: () = assert!(
    MAX_QUEUE_ENTRIES * MAX_TX_BYTES == MAX_QUEUE_BYTES,
    "the lane caps and MAX_QUEUE_BYTES must bind at the same point: a lane-cap change must also set the byte budget"
);

/// Cap for the burn set and for the anchor-mark set.
///
/// Each is oldest first out, about 100 MB at the cap, and lost on restart.
pub const MAX_BURNED_KEYS: usize = 1 << 20;

/// How many admissions may verify proofs at once.
///
/// Three on the four-vCPU enclave, leaving a core for the mixnet driver and the
/// flush. A proof check costs the hub about 30 ms of one core, and a sender
/// with valid signatures over a garbage proof pays close to nothing for it, so
/// the check must be bounded: past this many in flight a submission is refused
/// `Full` at once, the same choice `MAX_CONCURRENT_LOOKUPS` makes for lookups.
/// A slot covers the proof check alone, so a refusal that needs no proof never
/// waits on one.
pub const VERIFY_SLOTS: usize = 3;

/// Blocks a flush waits after the hold starts: the reorg allowance (10) plus
/// the mining margin (12). `batcher` owns both constants.
pub const HOLDOFF_BLOCKS: u32 = crate::batcher::REORG_ALLOWANCE + crate::batcher::MINING_MARGIN;

/// A lane's share of [`MAX_QUEUE_ENTRIES`].
pub fn lane_cap(lane: Lane) -> usize {
    match lane {
        Lane::Proven => PROVEN_LANE_ENTRIES,
        Lane::Transparent => TRANSPARENT_LANE_ENTRIES,
        Lane::Unverified => UNVERIFIED_LANE_ENTRIES,
    }
}

/// Whether `lane` spends the unverified budget. Proven and transparent share
/// the other one.
fn is_unverified(lane: Lane) -> bool {
    lane == Lane::Unverified
}

fn lane_index(lane: Lane) -> usize {
    match lane {
        Lane::Proven => 0,
        Lane::Transparent => 1,
        Lane::Unverified => 2,
    }
}

/// How many flushes may put one entry back before it is given up on.
///
/// A unanimous `AlreadyMined` or `Rejected` is a burn, and so is a later
/// unanimous `Anchor` once the tip is fresh and the observed height is above
/// the mark. A split answer and an `Anchor` that is not due are put back, and
/// this counts those flushes on the entry. A resend starts at zero.
/// Eight flushes are about 3 h 20 min at the production cadence.
pub const MAX_REQUEUE_ATTEMPTS: u32 = 8;

/// Why a submission was not admitted.
///
/// Typed rather than a string because the shim reacts differently to each: a
/// tight expiry means hold and retry, an unavailable hub means try another hub.
/// Neither may ever be answered by broadcasting through the operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The transaction would expire on or before the flush that would publish
    /// it. Publishing it late is worse than not accepting it, because the wallet
    /// can still hold and retry into a later window.
    ExpiryTooTight,
    /// Larger than the fixed frame. Cannot be batched without leaking its size.
    TooLarge,
    /// The bytes are not one whole transaction, by this build's parser: they
    /// do not deserialize, or bytes follow the transaction. No node decodes
    /// them. A transaction version newer than this build is refused too, until
    /// the hub is rebuilt. Over HTTP the reason is `unparseable`; on the wire
    /// it shares `Full`'s code for the reason [`Refusal::Draining`] gives.
    Unparseable,
    /// The hub cannot take it now: a lane, the byte budget, the entry cap or
    /// the flush budget is full, or no verification or HTTP slot is free.
    Full,
    /// The chain tip is stale, so neither the flush schedule nor the expiry
    /// check can be trusted. Refusing is the fail-closed answer.
    TipStale,
    /// The hub is shutting down and has stopped admitting, so that the final
    /// flush is genuinely final. Distinct from [`Refusal::Full`] in this hub's
    /// own logs, but it deliberately shares `Full`'s code ON THE WIRE: a shim
    /// does the same thing with both (this hub cannot take it, try another or
    /// tell the wallet), and minting a new code would make an older shim answer
    /// `UnknownRefusal` for the length of any rolling deploy.
    Draining,
    /// The transaction underpays ZIP 317, a V7 transaction breaks a
    /// transaction-local consensus rule (ZIP 248, ZIP 219), a transaction of
    /// any version pays into the Sapling pool from NU8 (ZIP 219), its
    /// consensus branch id is not that of the block after its flush, a proof or
    /// signature did not verify, this hub already published these
    /// proofs to a verdict, or the chain has revealed one of its nullifiers, or
    /// this hub holds or relays another verified transaction that spends the
    /// same note. Over HTTP the reason is `rejected`; on the wire it
    /// shares `Full`'s code for the reason [`Refusal::Draining`] gives.
    Rejected,
}

impl Refusal {
    /// A stable machine-readable reason, safe to log and to return. Carries no
    /// per-entry information.
    pub fn as_str(self) -> &'static str {
        match self {
            Refusal::ExpiryTooTight => "expiry_too_tight",
            Refusal::TooLarge => "too_large",
            Refusal::Unparseable => "unparseable",
            Refusal::Full => "queue_full",
            Refusal::TipStale => "tip_stale",
            Refusal::Draining => "draining",
            Refusal::Rejected => "rejected",
        }
    }
}

/// The outcome of offering a transaction to the queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admission {
    /// Held for the next flush. The txid is computed from the bytes, not
    /// supplied by the submitter.
    Admitted {
        txid: Option<String>,
    },
    /// These exact bytes, or another signing of the same proofs, are already
    /// queued. Idempotent by construction: honest resends and cross-hub
    /// duplicates collapse, because identical bytes hash identically, and a
    /// re-signing collapses on its bundle keys. `txid` is the held entry's,
    /// which is what the hub will publish and a lookup will find.
    Duplicate {
        txid: Option<String>,
    },
    Refused(Refusal),
}

/// How many blocks after a flush its entries are looked up on chain.
const CONFIRM_BLOCKS: u32 = crate::batcher::MINING_MARGIN + crate::batcher::REORG_ALLOWANCE;

/// How many blocks after a flush the hub stops waiting for enough views to
/// have read its window.
pub(crate) const CONFIRM_DEADLINE_BLOCKS: u32 = 2 * CONFIRM_BLOCKS;

/// What one flush placed and the chain has yet to be asked about. Nullifier
/// prefixes only: no bytes and no txid.
struct Watch {
    flushed_at: u32,
    entries: Vec<Watched>,
}

/// The nullifier prefixes of one flushed entry, in the two sets a view keeps.
pub(crate) struct Watched {
    /// Orchard and Sapling.
    pub(crate) shielded: Vec<[u8; 16]>,
    pub(crate) ironwood: Vec<[u8; 16]>,
}

/// What the chain showed for one flush. Aggregates only.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Confirmation {
    /// Too few indexer views had read the window by the deadline.
    Unknown { entries: usize },
    Counted {
        confirmed: usize,
        /// Distinct blocks the confirmed entries were mined in.
        blocks: usize,
        unconfirmed: usize,
        /// Entries with Ironwood nullifiers only, where too few of the views
        /// that read the window had read Ironwood by the deadline.
        unknown: usize,
    },
}

/// The nullifier prefixes to watch `entry` by, or `None` outside the proven
/// lane, which carries no nullifier to look for.
pub(crate) fn watch_prefixes(entry: &Entry) -> Option<Watched> {
    if entry.lane != Lane::Proven || entry.nullifiers.is_empty() {
        return None;
    }
    let mut watched = Watched {
        shielded: Vec::new(),
        ironwood: Vec::new(),
    };
    for (index, nullifier) in entry.nullifiers.iter().enumerate() {
        let mut prefix = [0; 16];
        prefix.copy_from_slice(&nullifier[..16]);
        if entry.ironwood_nullifiers.contains(&index) {
            watched.ironwood.push(prefix);
        } else {
            watched.shielded.push(prefix);
        }
    }
    Some(watched)
}

/// One queued migration.
///
/// Note what is absent: any identifier of who submitted it. See the module docs.
///
/// Every field is crate-private, so code outside the crate can neither build
/// an entry nor alter one between a flush and its requeue.
pub struct Entry {
    /// `sha256(tx_bytes)`. The dedup identity, unforgeable by the submitter.
    pub(crate) key: [u8; 32],
    /// Computed by the hub from the bytes. Every admitted entry has one.
    pub(crate) txid: Option<String>,
    /// `None` means NO expiry, i.e. infinitely far away. Never fold this to 0:
    /// under an `expiry >= bound` test that would reject every legal no-expiry
    /// transaction, and under an `expiry <= bound` test it would pin the hub
    /// into permanent early flush.
    pub(crate) expiry: Option<u32>,
    /// Wiped on drop: the hub holds migrations in plaintext and a freed copy
    /// lingering in enclave memory is exactly what attestation cannot excuse.
    pub(crate) tx_bytes: Zeroizing<Vec<u8>>,
    /// How many flushes have offered this entry to the network without getting
    /// a verdict. Zero on admission, incremented on every requeue, and the
    /// backstop bound for a payload that has no expiry.
    pub(crate) attempts: u32,
    /// The tip when this was admitted. Nothing reads it: the hub has no
    /// confirmation deadline (`REVIEW.md`).
    #[expect(dead_code)]
    pub(crate) received_height: u32,
    /// Which share of the entry cap this holds.
    pub(crate) lane: Lane,
    /// One per verified proof: per Orchard or Ironwood bundle, and per Sapling
    /// description (see [`crate::admission`]). Indexed while the entry is
    /// held, burned once the network has judged it.
    pub(crate) bundle_keys: Vec<[u8; 32]>,
    /// The Orchard, Ironwood and Sapling nullifiers of a verified entry, padding
    /// actions included; empty for other entries. Indexed while the entry is
    /// held. The burn set keeps bundle keys and payload hashes only.
    pub(crate) nullifiers: Vec<[u8; 32]>,
    /// Where the Ironwood nullifiers are in `nullifiers`. An indexer view
    /// holds those in a set of their own.
    pub(crate) ironwood_nullifiers: Range<usize>,
    /// How many transparent outputs this entry has for a second leg to spend.
    pub(crate) transparent_outputs: usize,
    /// Whether a second leg already rides on this entry's proofs.
    pub(crate) has_child: bool,
    /// The outpoints a transparent-only spend consumes, so a parent that
    /// arrives or returns after it knows a leg already spends it.
    pub(crate) spends: Vec<OutPoint>,
    /// The ZIP 218 shielded cost, from [`Inspected::shielded_cost`].
    pub(crate) shielded_cost: u32,
    /// From [`Inspected::branch`]. `None` for V4 and older, for a branch id
    /// unknown to this build, and for bytes that fail to parse.
    pub(crate) branch: Option<NetworkUpgrade>,
}

impl Entry {
    pub fn lane(&self) -> Lane {
        self.lane
    }
}

/// What a drained entry still spends of the budget while its flush runs, and
/// which proofs it still holds so a re-signing collapses as a duplicate.
struct InFlight {
    cost: u32,
    lane: Lane,
    bytes: usize,
    bundle_keys: Vec<[u8; 32]>,
    nullifiers: Vec<[u8; 32]>,
    /// Set when a burn judges the entry: `nullifiers` no longer count as
    /// held, so the note is free again.
    released: bool,
    txid: Option<String>,
    /// The id of the flight that holds the entry, from
    /// [`Inner::begin_flight`].
    flight: u64,
}

struct Inner {
    /// The network whose upgrade heights say which consensus branch the block
    /// after a flush uses. `None`, as in a queue built by `new`, turns that
    /// check off.
    branch_network: Option<ChainNetwork>,
    entries: HashMap<[u8; 32], Entry>,
    bytes: usize,
    /// Held entries per lane, indexed by [`lane_index`].
    lanes: [usize; 3],
    /// Bundle key to the payload hash of the entry that holds it.
    bundle_keys: HashMap<[u8; 32], [u8; 32]>,
    /// Nullifier to the payload hash of the verified entry that holds it.
    nullifiers: HashMap<[u8; 32], [u8; 32]>,
    burned: Burned,
    /// Keys seen in a unanimous `Anchor`, with the observed height of that
    /// flush. A later unanimous `Anchor` burns when the tip is fresh and the
    /// observed height is above the mark. A later `Accepted` does not remove a
    /// key. A burn does.
    anchored: AnchorMarks,
    /// The batch of the open flight, by payload hash. Filled in
    /// [`Queue::begin_flight`], which takes nothing until the flight's
    /// [`FlightGuard`] drops and its records go.
    in_flight: HashMap<[u8; 32], InFlight>,
    /// The id of the last flight begun. Each [`FlightGuard`] carries the id
    /// of its own flight.
    flights: u64,
    /// The tip the holdoff counts from. `None` until the cadence binds the
    /// queue and the tip is ready, or a flush starts.
    hold_from: Option<u32>,
    /// When `hold_from` was written. The final flush limits its wait from here.
    hold_started: Option<Instant>,
    /// Blocks from `hold_from` until a flush may run. The schedule sets it;
    /// [`HOLDOFF_BLOCKS`] is the value a queue built on its own uses.
    hold_span: u32,
    /// The highest flush boundary the cadence has spent, and the one record
    /// of it. The cadence writes it from the best height. It is the floor of
    /// the schedule: admission and requeue judge from here when it is above
    /// the height the caller passes.
    spent_boundary: Option<u32>,
    /// The cost cap of the proven and transparent lanes together.
    proven_budget: u32,
    /// The cost cap of the unverified lane.
    unverified_budget: u32,
}

/// The key of an entry with these bytes.
pub(crate) fn payload_hash(tx_bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(tx_bytes).into()
}

/// Keys an anchor mark tracks. A keyless entry uses the hash of its bytes.
fn anchor_keys(entry: &Entry) -> Vec<[u8; 32]> {
    if entry.bundle_keys.is_empty() {
        vec![entry.key]
    } else {
        entry.bundle_keys.clone()
    }
}

/// Whether `spends` is a TEX second leg of `parent_txid`: exactly one input,
/// spending one of the parent's `outputs` transparent outputs. The shape
/// [`Inner::parent_of`] promotes, and the only one that counts as a leg.
fn is_leg_of(spends: &[OutPoint], parent_txid: &str, outputs: usize) -> bool {
    let [spend] = spends else {
        return false;
    };
    spend.hash.to_string() == parent_txid
        && usize::try_from(spend.index).is_ok_and(|index| index < outputs)
}

impl Inner {
    fn insert(&mut self, mut entry: Entry) {
        // One leg per parent, in whatever order they arrive, so `has_child`
        // is read off the legs held now, never carried: a leg held before its
        // parent (admitted first, or while the parent was out in a flush)
        // already spends it, and a leg that left with a verdict no longer does.
        if !entry.bundle_keys.is_empty() {
            entry.has_child = entry.txid.as_deref().is_some_and(|txid| {
                self.entries
                    .values()
                    .any(|held| is_leg_of(&held.spends, txid, entry.transparent_outputs))
            });
        }
        if let [spend] = entry.spends.as_slice() {
            let parent_txid = spend.hash.to_string();
            if let Some(parent) = self.entries.values_mut().find(|held| {
                !held.bundle_keys.is_empty()
                    && held.txid.as_deref() == Some(parent_txid.as_str())
                    && is_leg_of(&entry.spends, &parent_txid, held.transparent_outputs)
            }) {
                parent.has_child = true;
            }
        }
        self.bytes = self.bytes.saturating_add(entry.tx_bytes.len());
        self.lanes[lane_index(entry.lane)] += 1;
        for bundle_key in &entry.bundle_keys {
            self.bundle_keys.insert(*bundle_key, entry.key);
        }
        for nullifier in &entry.nullifiers {
            self.nullifiers.insert(*nullifier, entry.key);
        }
        self.entries.insert(entry.key, entry);
    }

    /// Hold a candidate that [`Self::screen`] placed, and return its txid.
    /// The tail of [`Queue::admit`], under the lock that screened it.
    fn hold(
        &mut self,
        key: [u8; 32],
        inspected: Inspected,
        tx_bytes: &[u8],
        tip: u32,
        (lane, parent): (Lane, Option<[u8; 32]>),
    ) -> Option<String> {
        if let Some(parent) = parent.and_then(|parent| self.entries.get_mut(&parent)) {
            parent.has_child = true;
        }
        // Only a verified proof is held and burned by its keys, and only a
        // verified proof holds its notes.
        let (bundle_keys, nullifiers, ironwood_nullifiers) = if inspected.needs_proof() {
            let nullifiers = inspected
                .orchard_nullifiers
                .iter()
                .chain(&inspected.ironwood_nullifiers)
                .chain(&inspected.sapling_nullifiers)
                .copied()
                .collect();
            let ironwood_from = inspected.orchard_nullifiers.len();
            let ironwood_to = ironwood_from + inspected.ironwood_nullifiers.len();
            (
                inspected.bundle_keys,
                nullifiers,
                ironwood_from..ironwood_to,
            )
        } else {
            (Vec::new(), Vec::new(), 0..0)
        };
        let txid = inspected.txid;
        self.insert(Entry {
            key,
            txid: txid.clone(),
            expiry: inspected.expiry,
            tx_bytes: Zeroizing::new(tx_bytes.to_vec()),
            attempts: 0,
            received_height: tip,
            lane,
            bundle_keys,
            nullifiers,
            ironwood_nullifiers,
            transparent_outputs: inspected.transparent_outputs,
            has_child: false,
            spends: inspected.spends,
            shielded_cost: inspected.shielded_cost,
            branch: inspected.branch,
        });
        txid
    }

    /// Take every entry and release the counts they held.
    fn drain(&mut self) -> Vec<Entry> {
        let batch = self.entries.drain().map(|(_, entry)| entry).collect();
        self.bytes = 0;
        self.lanes = [0; 3];
        self.bundle_keys.clear();
        self.nullifiers.clear();
        batch
    }

    /// Start the holdoff at `height`, now.
    fn start_hold(&mut self, height: u32) {
        self.hold_from = Some(height);
        self.hold_started = Some(Instant::now());
    }

    /// The locked body of [`Queue::begin_flight`]: spend `boundary`, drain,
    /// and record a non-empty batch in flight, with the holdoff from
    /// `hold_at`. The batch is not shuffled. Returns the batch and the id of
    /// its flight.
    fn begin_flight(&mut self, hold_at: u32, boundary: Option<u32>) -> (Vec<Entry>, u64) {
        self.flights += 1;
        let flight = self.flights;
        if let Some(boundary) = boundary {
            self.spend(boundary);
        }
        // One flight at a time. Admission takes a keyless resend of bytes in
        // flight, and `in_flight` has one record per payload hash, so a
        // second flight's record would replace the first's.
        if !self.in_flight.is_empty() {
            return (Vec::new(), flight);
        }
        let batch = self.drain();
        if !batch.is_empty() {
            self.start_hold(hold_at);
            for entry in &batch {
                self.in_flight.insert(
                    entry.key,
                    InFlight {
                        cost: entry.shielded_cost,
                        lane: entry.lane,
                        bytes: entry.tx_bytes.len(),
                        bundle_keys: entry.bundle_keys.clone(),
                        nullifiers: entry.nullifiers.clone(),
                        released: false,
                        txid: entry.txid.clone(),
                        flight,
                    },
                );
            }
        }
        (batch, flight)
    }

    /// Whether flight `flight` holds the entry with payload hash `key`.
    fn flies_in(&self, key: &[u8; 32], flight: u64) -> bool {
        self.in_flight
            .get(key)
            .is_some_and(|held| held.flight == flight)
    }

    /// Whether `entry` has the bundle keys and nullifiers of its flight
    /// record, which [`Self::insert`] indexes. The other fields are not
    /// compared. Only this crate can change them, and a hash of the bytes
    /// here would run under the queue lock.
    fn is_as_flown(&self, entry: &Entry) -> bool {
        self.in_flight.get(&entry.key).is_some_and(|held| {
            held.bundle_keys == entry.bundle_keys && held.nullifiers == entry.nullifiers
        })
    }

    /// The locked body of [`FlightGuard`]'s drop: forget the records of
    /// flight `flight` and of no other.
    fn end_flight(&mut self, flight: u64) {
        self.in_flight.retain(|_, held| held.flight != flight);
    }

    /// Undo [`Self::insert`].
    fn remove(&mut self, key: &[u8; 32]) -> Option<Entry> {
        let entry = self.entries.remove(key)?;
        self.bytes = self.bytes.saturating_sub(entry.tx_bytes.len());
        self.lanes[lane_index(entry.lane)] = self.lanes[lane_index(entry.lane)].saturating_sub(1);
        for bundle_key in &entry.bundle_keys {
            self.bundle_keys.remove(bundle_key);
        }
        for nullifier in &entry.nullifiers {
            self.nullifiers.remove(nullifier);
        }
        Some(entry)
    }

    fn forget_anchor(&mut self, entry: &Entry) {
        for key in anchor_keys(entry) {
            self.anchored.forget(&key);
        }
    }

    /// Free the notes of a burned entry still in flight. The burn set
    /// holds bundle keys and payload hashes, so a new proof of the note is
    /// admitted.
    fn release_notes(&mut self, key: &[u8; 32]) {
        if let Some(flight) = self.in_flight.get_mut(key) {
            flight.released = true;
        }
    }

    fn remember_burn(&mut self, key: [u8; 32]) {
        self.burned.insert(key);
        if let Some(resident) = self.bundle_keys.get(&key).copied() {
            self.remove(&resident);
        } else if self.entries.contains_key(&key) {
            self.remove(&key);
        }
    }

    /// The txid of the entry that holds this bundle key, resident or still
    /// in flight. `None` means nobody holds it; `Some(None)` means a holder
    /// with no txid.
    fn holder_txid(&self, bundle_key: &[u8; 32]) -> Option<Option<String>> {
        if let Some(held) = self.bundle_keys.get(bundle_key) {
            return Some(self.entries.get(held).and_then(|entry| entry.txid.clone()));
        }
        self.in_flight
            .values()
            .find(|flight| flight.bundle_keys.iter().any(|held| held == bundle_key))
            .map(|flight| flight.txid.clone())
    }

    /// Whether a resident entry holds one of `entry`'s bundle keys or
    /// nullifiers. Used by requeue: the returning batch is still in
    /// `in_flight`, so that map must not count. Admission uses
    /// [`Self::holder_txid`] and [`Self::spends_held_note`] instead, which do.
    fn holds_any(&self, entry: &Entry) -> bool {
        entry
            .bundle_keys
            .iter()
            .any(|key| self.bundle_keys.contains_key(key))
            || entry
                .nullifiers
                .iter()
                .any(|nullifier| self.nullifiers.contains_key(nullifier))
    }

    /// The upgrade that the block after a flush at `at` uses. `None` means
    /// that the branch check is off (regtest, a queue built by `new`).
    fn branch_at(&self, at: u32) -> Option<NetworkUpgrade> {
        self.branch_network
            .as_ref()
            .map(|network| NetworkUpgrade::current(network, Height(at.saturating_add(1))))
    }

    /// The locked body of [`FlightGuard::requeue`], for flight `flight`.
    /// `draining` is read under the same lock.
    fn requeue(
        &mut self,
        flight: u64,
        entries: Vec<Entry>,
        tip: u32,
        flush_interval: u32,
        mining_margin: u32,
        draining: bool,
    ) -> Requeued {
        // A clean flush puts back two empty batches.
        if entries.is_empty() {
            return Requeued::default();
        }
        // `tip` is the best height, the height the scheduler runs on, so
        // requeue and the scheduler agree on the next flush.
        let at = self.flush_at(tip, flush_interval, draining);
        let mined_from = self.branch_at(at);

        let mut out = Requeued::default();
        for mut entry in entries {
            // This flight's batch only. Another entry, such as a drained one,
            // can spend the note of an unreleased in-flight entry, and
            // `holds_any` reads resident holders only. Another flight's
            // entry is that flight's to take back.
            if !self.flies_in(&entry.key, flight) {
                out.dropped_foreign += 1;
                continue;
            }
            // `insert` indexes an entry's keys and nullifiers. One that this
            // crate altered while it was out never passed the screen.
            if !self.is_as_flown(&entry) {
                out.dropped_foreign += 1;
                continue;
            }
            if self.entries.contains_key(&entry.key) || self.holds_any(&entry) {
                continue;
            }
            // Burned while this entry was out, through another signing judged
            // in the same window: the burn set refuses these proofs.
            if anchor_keys(&entry)
                .iter()
                .any(|key| self.burned.contains(key))
            {
                continue;
            }

            entry.attempts = entry.attempts.saturating_add(1);

            // The next scheduled flush is mined under a later upgrade. An
            // entry signed for a later branch stays, because the best height
            // can be below the chain.
            if let (Some(branch), Some(mined_from)) = (entry.branch, mined_from) {
                if branch < mined_from {
                    out.dropped_branch += 1;
                    continue;
                }
            }

            // Bounded, and this bound is what makes biasing every ambiguous
            // publish failure toward "retry" safe rather than reckless. Without
            // it, "retry" means "forever": a transaction the network will never
            // accept would be re-offered at every flush for the life of the
            // process, and each re-offer is another emission on a throttled lane
            // and another timing signal about one transaction.
            //
            // Expiry ends a tight one. The attempt count ends the rest: a ZIP 318
            // migration expires a month or more out, and a payload that does not
            // parse has no expiry.
            if !survives_flush_at(entry.expiry, at, mining_margin) {
                out.dropped_expired += 1;
                continue;
            }
            if entry.attempts > MAX_REQUEUE_ATTEMPTS {
                // Dropped, never burned. A burn is a unanimous AlreadyMined or
                // Rejected, or a later unanimous Anchor once the tip is fresh
                // and the observed height is above the mark. A split Rejected
                // is put back, and so is an Anchor that is not yet due. A
                // resend starts clean.
                out.dropped_exhausted += 1;
                continue;
            }

            self.insert(entry);
            out.held += 1;
        }
        out
    }

    /// The index invariant. [`Self::screen`] and [`Self::requeue`] read the
    /// indexes, not the entries, so their answers are right only while it
    /// holds:
    /// - every resident entry is filed under its own payload hash;
    /// - each index maps exactly the bundle keys, or the nullifiers, of the
    ///   resident entries to the entry that holds them, so no two resident
    ///   entries hold one;
    /// - the byte and lane counts are those of the resident entries;
    /// - a nullifier of an in-flight entry that no burn has released is held
    ///   under no other payload hash, resident or in flight.
    ///
    /// `Err` names the first part that fails.
    #[cfg(test)]
    fn well_formed(&self) -> Result<(), String> {
        fn file(
            index: &mut HashMap<[u8; 32], [u8; 32]>,
            keys: &[[u8; 32]],
            holder: [u8; 32],
            what: &str,
        ) -> Result<(), String> {
            for key in keys {
                if index.insert(*key, holder).is_some_and(|had| had != holder) {
                    return Err(format!("two resident entries hold one {what}"));
                }
            }
            Ok(())
        }
        let mut bundle_keys = HashMap::new();
        let mut nullifiers = HashMap::new();
        let mut bytes = 0usize;
        let mut lanes = [0usize; 3];
        for (key, entry) in &self.entries {
            if *key != entry.key {
                return Err("an entry is filed under another payload hash".into());
            }
            file(
                &mut bundle_keys,
                &entry.bundle_keys,
                entry.key,
                "bundle key",
            )?;
            file(&mut nullifiers, &entry.nullifiers, entry.key, "nullifier")?;
            bytes += entry.tx_bytes.len();
            lanes[lane_index(entry.lane)] += 1;
        }
        if bundle_keys != self.bundle_keys {
            return Err("the bundle-key index is not the resident entries' bundle keys".into());
        }
        if nullifiers != self.nullifiers {
            return Err("the nullifier index is not the resident entries' nullifiers".into());
        }
        if bytes != self.bytes || lanes != self.lanes {
            return Err("the byte or lane counts are not the resident entries'".into());
        }
        let unreleased = || self.in_flight.iter().filter(|(_, flown)| !flown.released);
        for (key, flight) in unreleased() {
            for nullifier in &flight.nullifiers {
                if self
                    .nullifiers
                    .get(nullifier)
                    .is_some_and(|holder| holder != key)
                {
                    return Err("another resident entry holds an unreleased flight's note".into());
                }
                if unreleased()
                    .any(|(other, flown)| other != key && flown.nullifiers.contains(nullifier))
                {
                    return Err("two in-flight entries hold one unreleased note".into());
                }
            }
        }
        Ok(())
    }

    /// Whether a verified entry, resident or in flight, spends one of these
    /// nullifiers.
    fn spends_held_note<'a>(&self, mut nullifiers: impl Iterator<Item = &'a [u8; 32]>) -> bool {
        nullifiers.any(|nullifier| {
            self.nullifiers.contains_key(nullifier)
                || self
                    .in_flight
                    .values()
                    .any(|flight| !flight.released && flight.nullifiers.contains(nullifier))
        })
    }

    /// The held parent a transparent-only spend can ride on, if any.
    ///
    /// The TEX shape exactly: one input, spending an existing transparent output
    /// of a held entry whose own proofs verified, which carries no second leg
    /// yet. One proof then pays for at most two entries. A child is never a
    /// parent, because it carries no proof of its own.
    fn parent_of(&self, inspected: &Inspected) -> Option<[u8; 32]> {
        let [spend] = inspected.spends.as_slice() else {
            return None;
        };
        let parent_txid = spend.hash.to_string();
        let index = usize::try_from(spend.index).ok()?;
        self.entries
            .values()
            .find(|entry| {
                !entry.bundle_keys.is_empty()
                    && !entry.has_child
                    && index < entry.transparent_outputs
                    && entry.txid.as_deref() == Some(parent_txid.as_str())
            })
            .map(|entry| entry.key)
    }

    /// The cheap half of admission, run once before the proof check and again
    /// after it: everything that collapses or refuses without verifying.
    /// `Ok` carries the lane the entry would hold.
    /// The height at which a flush publishes what is held now. `None` hold is
    /// the boundary rule alone. While draining the final flush waits for the
    /// hold and nothing else. `tip` is the caller's height, a lower bound:
    /// the observed tip for admission, the best height for requeue. The spent
    /// boundary is the floor of the schedule, and the observed tip can sit
    /// below it after a dip inside the reorg allowance. The scheduler writes
    /// the spent boundary and the hold from the best height. Once a boundary
    /// is spent, the result is at or above the next scheduled flush.
    fn flush_at(&self, tip: u32, flush_interval: u32, draining: bool) -> u32 {
        let tip = self
            .spent_boundary
            .map_or(tip, |boundary| tip.max(boundary));
        let next = next_flush_height(tip, flush_interval);
        match self.hold_from {
            None => next,
            Some(from) => {
                let hold_until = from.saturating_add(self.hold_span);
                if draining {
                    hold_until
                } else {
                    next.max(hold_until)
                }
            }
        }
    }

    /// Remember a flush boundary the cadence will not publish again.
    fn spend(&mut self, boundary: u32) {
        self.spent_boundary = Some(match self.spent_boundary {
            Some(had) => had.max(boundary),
            None => boundary,
        });
    }

    /// The shielded cost `lane`'s group holds now, resident and in flight,
    /// with an entry of `cost` under `key` added. A key both resident and in
    /// flight counts once.
    fn group_cost(&self, lane: Lane, key: &[u8; 32], cost: u32) -> u32 {
        let group = is_unverified(lane);
        let resident = self
            .entries
            .values()
            .filter(|entry| is_unverified(entry.lane) == group)
            .fold(0u32, |sum, entry| sum.saturating_add(entry.shielded_cost));
        let in_flight = self
            .in_flight
            .iter()
            .filter(|(held, flight)| {
                is_unverified(flight.lane) == group && !self.entries.contains_key(*held)
            })
            .fold(0u32, |sum, (_, flight)| sum.saturating_add(flight.cost));
        let new = if self.in_flight.contains_key(key) {
            0
        } else {
            cost
        };
        resident.saturating_add(in_flight).saturating_add(new)
    }

    /// Lane counts and bytes of the batch in flight, less the entries
    /// resident again and `key`. Admission charges them, as
    /// [`Self::group_cost`] charges their cost, so a requeue stays within
    /// the caps.
    fn flight_load(&self, key: &[u8; 32]) -> ([usize; 3], usize) {
        let mut lanes = [0; 3];
        let mut bytes = 0usize;
        for (held, flight) in &self.in_flight {
            if held != key && !self.entries.contains_key(held) {
                lanes[lane_index(flight.lane)] += 1;
                bytes = bytes.saturating_add(flight.bytes);
            }
        }
        (lanes, bytes)
    }

    #[allow(clippy::too_many_arguments)]
    fn screen(
        &self,
        key: &[u8; 32],
        inspected: &Inspected,
        len: usize,
        max_bytes: usize,
        tip: u32,
        flush_interval: u32,
        mining_margin: u32,
    ) -> Result<(Lane, Option<[u8; 32]>), Admission> {
        if self.entries.contains_key(key) {
            return Err(Admission::Duplicate {
                txid: inspected.txid.clone(),
            });
        }
        // Before the holders: a burned batch stays in flight until its guard
        // drops. The payload hash and each bundle key are read.
        let burned = self.burned.contains(key)
            || inspected
                .bundle_keys
                .iter()
                .any(|bundle_key| self.burned.contains(bundle_key));
        if burned {
            return Err(Admission::Refused(Refusal::Rejected));
        }
        // Another signing of proofs already held, including ones still in
        // flight, or a new grouping of held Sapling descriptions: the held
        // entry will be published, so its txid is the answer. The drain clears the resident
        // index; the flight record keeps the keys until the guard drops.
        if let Some(txid) = inspected
            .bundle_keys
            .iter()
            .find_map(|bundle_key| self.holder_txid(bundle_key))
        {
            return Err(Admission::Duplicate { txid });
        }
        // Another verified transaction that spends the same note: a re-proof
        // has a new bundle key and the same nullifier. Only a candidate whose
        // proofs the hub verifies next is checked.
        if inspected.needs_proof()
            && self.spends_held_note(
                inspected
                    .orchard_nullifiers
                    .iter()
                    .chain(&inspected.ironwood_nullifiers)
                    .chain(&inspected.sapling_nullifiers),
            )
        {
            return Err(Admission::Refused(Refusal::Rejected));
        }

        let parent = match inspected.lane {
            Lane::Transparent => self.parent_of(inspected),
            Lane::Proven | Lane::Unverified => None,
        };
        let lane = if parent.is_some() {
            Lane::Proven
        } else {
            inspected.lane
        };

        // Admission control: admit only if this entry provably survives the
        // flush that would publish it, which is what makes the early-flush
        // trigger unreachable rather than merely rate-limited (REVIEW #2). Run
        // under the lock, so it sees a hold or a spent boundary a flush stored
        // meanwhile.
        let at = self.flush_at(tip, flush_interval, false);
        // A consensus branch id that the block after the flush does not use.
        // The node judges the branch at publication, up to a flush interval
        // after `tip + 1`, so near an upgrade the two heights differ. A wallet
        // that does not know an upgrade signs for the branch before it. Over
        // HTTP the shim hands this refusal to the wallet. A V4 transaction has
        // no branch id and is not judged here.
        if let Some(branch) = inspected.branch {
            if self
                .branch_at(at)
                .is_some_and(|mined_from| branch != mined_from)
            {
                return Err(Admission::Refused(Refusal::Rejected));
            }
        }
        if !survives_flush_at(inspected.expiry, at, mining_margin) {
            return Err(Admission::Refused(Refusal::ExpiryTooTight));
        }

        let cap = if is_unverified(lane) {
            self.unverified_budget
        } else {
            self.proven_budget
        };
        if self.group_cost(lane, key, inspected.shielded_cost) > cap {
            return Err(Admission::Refused(Refusal::Full));
        }

        // Reserve the budget and insert BEFORE the caller acknowledges. An
        // acknowledgement is a promise; never emit one for an entry that is not
        // resident. Full by bytes and by the lane's count, each with the batch
        // in flight charged, because a requeue puts that batch back; and by the
        // total count. The same refusal for each, because the shim reacts to
        // "this hub cannot take it" identically.
        let (flight_lanes, flight_bytes) = self.flight_load(key);
        let i = lane_index(lane);
        if self.bytes.saturating_add(flight_bytes).saturating_add(len) > max_bytes
            || self.lanes[i] + flight_lanes[i] >= lane_cap(lane)
            || self.entries.len() >= MAX_QUEUE_ENTRIES
        {
            return Err(Admission::Refused(Refusal::Full));
        }
        Ok((lane, parent))
    }
}

/// Oldest first out, capped at [`MAX_BURNED_KEYS`].
///
/// The burn set holds bundle keys from a unanimous `AlreadyMined` or
/// `Rejected`, and the keys of an `Anchor` that burns. A keyless `Anchor`
/// burn stores the payload hash.
#[derive(Default)]
struct Burned {
    keys: HashSet<[u8; 32]>,
    order: VecDeque<[u8; 32]>,
}

impl Burned {
    fn contains(&self, key: &[u8; 32]) -> bool {
        self.keys.contains(key)
    }

    fn insert(&mut self, key: [u8; 32]) {
        if self.keys.insert(key) {
            self.order.push_back(key);
        }
        if self.order.len() > MAX_BURNED_KEYS {
            if let Some(oldest) = self.order.pop_front() {
                self.keys.remove(&oldest);
            }
        }
    }
}

/// Anchor marks. Same FIFO and cap as [`Burned`]. An existing key keeps the
/// height it was first recorded at.
#[derive(Default)]
struct AnchorMarks {
    height: LinkedHashMap<[u8; 32], u32>,
}

impl AnchorMarks {
    fn height(&self, key: &[u8; 32]) -> Option<u32> {
        self.height.get(key).copied()
    }

    fn insert(&mut self, key: [u8; 32], at: u32) {
        if self.height.contains_key(&key) {
            return;
        }
        self.height.insert(key, at);
        if self.height.len() > MAX_BURNED_KEYS {
            self.height.pop_front();
        }
    }

    /// Remove the mark for `key`, from the map and from the FIFO order.
    fn forget(&mut self, key: &[u8; 32]) {
        self.height.remove(key);
    }
}

/// What one requeue did with the entries a flush could not place.
///
/// Counts only. An operator needs to see that entries are being given up on and
/// why; a per-entry line here would be a timing oracle over exactly the
/// migrations in flight.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Requeued {
    /// Put back, and offered again at the next flush.
    pub held: usize,
    /// Dropped: cannot survive the flush that would publish it.
    pub dropped_expired: usize,
    /// Dropped: out of attempts.
    pub dropped_exhausted: usize,
    /// Dropped: signed for a consensus branch that ends before the block
    /// after the next scheduled flush. That branch can still be live on the
    /// chain.
    pub dropped_branch: usize,
    /// Dropped: from outside the flight, or altered while it was out. `flush`
    /// passes back its own batch unchanged, so a count here is a defect.
    pub dropped_foreign: usize,
}

/// The in-memory batching queue.
pub struct Queue {
    inner: Mutex<Inner>,
    max_bytes: usize,
    /// Set once, at shutdown, before the final flush runs. See
    /// [`Queue::begin_draining`].
    draining: std::sync::atomic::AtomicBool,
    /// Proof checks in flight, at most [`VERIFY_SLOTS`]. See [`Queue::admit`].
    verify_slots: tokio::sync::Semaphore,
    /// Runs in [`Queue::admit`] between the proof check and the lock that
    /// inserts, so a test can act inside that window.
    #[cfg(test)]
    after_verify: Option<Box<dyn Fn() + Send + Sync>>,
    /// The nullifiers the chain has revealed. A queue built by `new` holds no
    /// views, so its check is off.
    revealed: Arc<ChainNullifiers>,
    /// Flushes waiting for their confirmation window to close.
    watches: Mutex<Vec<Watch>>,
    /// NU8's activation height on the hub's network, from which ZIP 219
    /// closes the Sapling pool to new value. `None`, as in a queue built by
    /// `new`, turns that check off.
    sapling_closed_from: Option<u32>,
}

/// The network whose activation heights judge a transaction's consensus
/// branch. `None` on regtest, whose upgrades activate where its node's config
/// says; there the node alone judges the branch.
pub fn branch_network(network: Network) -> Option<ChainNetwork> {
    match network {
        Network::Mainnet => Some(ChainNetwork::Mainnet),
        Network::Testnet => Some(ChainNetwork::new_default_testnet()),
        Network::Regtest => None,
    }
}

/// NU8's activation height on `network`, as `zebra-chain` sets it: where
/// ZIP 219 starts. `None` on regtest, whose upgrades activate where its node's
/// config says; there the node alone judges ZIP 219.
pub fn nu8_activation(network: Network) -> Option<u32> {
    match network {
        Network::Mainnet => Some(activation_heights::mainnet::NU8.0),
        Network::Testnet => Some(activation_heights::testnet::NU8.0),
        Network::Regtest => None,
    }
}

impl Queue {
    pub fn new() -> Self {
        Self::with_capacity(MAX_QUEUE_BYTES)
    }

    /// A queue that refuses a transaction whose Orchard nullifier the chain
    /// already holds: a copy of a mined transaction, which can never be mined
    /// again. [`crate::spent::run`] keeps `revealed` current.
    pub fn watching(revealed: Arc<ChainNullifiers>) -> Self {
        Self {
            revealed,
            ..Self::new()
        }
    }

    fn watches(&self) -> std::sync::MutexGuard<'_, Vec<Watch>> {
        match self.watches.lock() {
            Ok(watches) => watches,
            Err(poison) => poison.into_inner(),
        }
    }

    /// Remember what a flush at `flushed_at` placed, to look for it later.
    pub(crate) fn watch(&self, flushed_at: u32, entries: Vec<Watched>) {
        if !entries.is_empty() {
            self.watches().push(Watch {
                flushed_at,
                entries,
            });
        }
    }

    /// Judge, once each, the flushes whose window has closed at `tip`. A
    /// flush with an entry that too few views can judge stays in the list for
    /// the next call, until [`CONFIRM_DEADLINE_BLOCKS`].
    pub(crate) fn confirmations(&self, tip: u32) -> Vec<Confirmation> {
        let mut verdicts = Vec::new();
        self.watches().retain(|watch| {
            let through = watch.flushed_at.saturating_add(CONFIRM_BLOCKS);
            if tip < through {
                return true;
            }
            let waiting = tip < watch.flushed_at.saturating_add(CONFIRM_DEADLINE_BLOCKS);
            let Some(found) = self.revealed.mined_at(&watch.entries, through, tip) else {
                if waiting {
                    return true;
                }
                verdicts.push(Confirmation::Unknown {
                    entries: watch.entries.len(),
                });
                return false;
            };
            let unknown = found.iter().filter(|seen| **seen == Seen::Unknown).count();
            if waiting && unknown > 0 {
                return true;
            }
            let mined = found.iter().filter_map(|seen| match seen {
                Seen::Mined(height) => Some(*height),
                Seen::Absent | Seen::Unknown => None,
            });
            let confirmed = mined.clone().count();
            let blocks: HashSet<u32> = mined.flatten().collect();
            verdicts.push(Confirmation::Counted {
                confirmed,
                blocks: blocks.len(),
                unconfirmed: found.len() - confirmed - unknown,
                unknown,
            });
            false
        });
        verdicts
    }

    pub fn with_capacity(max_bytes: usize) -> Self {
        Self {
            inner: Mutex::new(Inner {
                branch_network: None,
                entries: HashMap::new(),
                bytes: 0,
                lanes: [0; 3],
                bundle_keys: HashMap::new(),
                nullifiers: HashMap::new(),
                burned: Burned::default(),
                anchored: AnchorMarks::default(),
                in_flight: HashMap::new(),
                flights: 0,
                hold_from: None,
                hold_started: None,
                hold_span: HOLDOFF_BLOCKS,
                spent_boundary: None,
                proven_budget: PROVEN_FLUSH_BUDGET,
                unverified_budget: UNVERIFIED_FLUSH_BUDGET,
            }),
            max_bytes,
            draining: std::sync::atomic::AtomicBool::new(false),
            verify_slots: tokio::sync::Semaphore::new(VERIFY_SLOTS),
            #[cfg(test)]
            after_verify: None,
            revealed: Arc::new(ChainNullifiers::new(0)),
            watches: Mutex::new(Vec::new()),
            sapling_closed_from: None,
        }
    }

    /// The same queue, refusing from `height` on a transaction of any version
    /// that pays into the Sapling pool (ZIP 219). Give it [`nu8_activation`].
    pub fn closing_sapling_from(mut self, height: Option<u32>) -> Self {
        self.sapling_closed_from = height;
        self
    }

    /// The same queue, refusing a transaction whose consensus branch id is not
    /// the one the block after its flush uses on `network`. Give it
    /// [`branch_network`].
    pub fn judging_branch_on(mut self, network: Option<ChainNetwork>) -> Self {
        self.inner
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .branch_network = network;
        self
    }

    /// The same queue with other cost caps, so a test can reach them.
    #[cfg(test)]
    pub(crate) fn with_lane_budgets(mut self, proven_budget: u32, unverified_budget: u32) -> Self {
        let inner = self
            .inner
            .get_mut()
            .unwrap_or_else(|poison| poison.into_inner());
        inner.proven_budget = proven_budget;
        inner.unverified_budget = unverified_budget;
        self
    }

    /// Hold `entry` as built, unscreened, so a test can start from an entry
    /// that no committed fixture gives.
    #[cfg(test)]
    pub(crate) fn hold_unscreened(&self, entry: Entry) {
        self.lock().insert(entry);
    }

    /// Start the holdoff at `height`. The tip tracker calls this when it
    /// becomes ready, while it still holds its own lock.
    pub fn note_hold(&self, height: u32) {
        self.lock().start_hold(height);
    }

    /// When the current holdoff started, `None` before the first.
    pub(crate) fn hold_started(&self) -> Option<Instant> {
        self.lock().hold_started
    }

    /// Age the holdoff by `by`, so a test can reach the limit of the final
    /// flush without waiting for it.
    #[cfg(test)]
    pub(crate) fn age_hold_for_test(&self, by: std::time::Duration) {
        let mut inner = self.lock();
        inner.hold_started = inner.hold_started.map(|at| at - by);
    }

    /// The cadence has spent `boundary` and will not flush there again.
    /// The first observation calls this on its own; a flush spends the same
    /// boundary inside [`Self::begin_flight`], under the drain lock.
    pub fn note_boundary(&self, boundary: u32) {
        self.lock().spend(boundary);
    }

    /// The highest boundary the cadence has spent, `None` before the first.
    /// The cadence loop reads its own record here.
    pub(crate) fn spent_boundary(&self) -> Option<u32> {
        self.lock().spent_boundary
    }

    /// Install the schedule admission actually enforces. `proven_budget` is
    /// whatever of `flush_budget` the unverified lane does not take.
    pub fn set_schedule(&self, flush_budget: u32, hold_span: u32) {
        let mut inner = self.lock();
        inner.hold_span = hold_span;
        inner.unverified_budget = UNVERIFIED_FLUSH_BUDGET.min(flush_budget);
        inner.proven_budget = flush_budget.saturating_sub(UNVERIFIED_FLUSH_BUDGET);
    }

    /// The tip the holdoff counts from, `None` before the first.
    pub fn hold_from(&self) -> Option<u32> {
        self.lock().hold_from
    }

    /// Stop admitting, permanently. Called on the shutdown signal and BEFORE the
    /// cadence runs its final flush.
    ///
    /// The ordering is the whole point and it is not decoration. Without it the
    /// serving path keeps accepting right up to the instant the process exits:
    /// the cadence publishes what it holds, returns, `main`'s `select!` resolves,
    /// and every migration admitted in the window between that flush and the
    /// exit is dropped -- each one already acked to a wallet that believes it is
    /// on its way to the network, and held nowhere else, because the shim keeps
    /// no copy. That is a silent loss of funds bounded only by how long the
    /// runtime takes to wind down.
    ///
    /// Refusing is the safe half of the trade: a refused submission is one the
    /// wallet can retry, against this hub when it comes back or another hub now.
    pub fn begin_draining(&self) {
        self.draining
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether [`begin_draining`](Self::begin_draining) has been called.
    pub fn is_draining(&self) -> bool {
        self.draining.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Offer a transaction to the queue.
    ///
    /// `tip` is the observed tip. The nullifier views start from it. For the
    /// schedule it is a lower bound: the queue record sets the schedule. That
    /// record is the spent boundary and the hold, which the cadence writes
    /// from the best height. With `flush_interval` it decides whether this
    /// entry provably survives the flush that would publish it.
    ///
    /// Blocking: a submission that touches Orchard or Sapling has its proofs verified here,
    /// about 9 ms on four cores and 30 ms on one. Every refusal that costs less
    /// runs first, and the queue's lock is never held across the proof check.
    /// The check takes one of [`VERIFY_SLOTS`], and is refused `Full` when none
    /// is free. A candidate with proofs to verify that spends a note a verified
    /// entry holds, resident or in flight, is refused `Rejected` before its
    /// proof check.
    pub fn admit(
        &self,
        tx_bytes: &[u8],
        tip: u32,
        flush_interval: u32,
        mining_margin: u32,
    ) -> Admission {
        // Before every other check: once draining, this hub admits nothing, so
        // the flush that is about to run is the last word on what it holds.
        if self.is_draining() {
            return Admission::Refused(Refusal::Draining);
        }

        if tx_bytes.len() > self.max_bytes.min(MAX_TX_BYTES) {
            return Admission::Refused(Refusal::TooLarge);
        }

        let inspected = admission::inspect(tx_bytes);
        // Bytes no node can decode take no slot (REVIEW #5, amended).
        if !inspected.parsed() {
            return Admission::Refused(Refusal::Unparseable);
        }

        // Cheap byte-static checks before proof verification: refuse
        // transactions that fail zebra-chain's ZIP 317 mempool fee rules, and
        // a V7 transaction that breaks a transaction-local consensus rule of
        // ZIP 248 or ZIP 219 (such as value into the Sapling pool), which the
        // node would refuse after it took a slot.
        if inspected.underpaid || inspected.breaks_v7_rules {
            return Admission::Refused(Refusal::Rejected);
        }
        // ZIP 219, in every version: from NU8 no value enters the Sapling
        // pool. Judged at the next block, `tip + 1`. An entry admitted just
        // below NU8 and published at or above it still fails at the node.
        if inspected.pays_into_sapling
            && self
                .sapling_closed_from
                .is_some_and(|nu8| tip.saturating_add(1) >= nu8)
        {
            return Admission::Refused(Refusal::Rejected);
        }

        // A copy of a mined transaction: its proofs verify, and it can never be
        // mined again. Checked before the queue's lock, and before any proof,
        // for Orchard, Ironwood, and Sapling nullifiers alike.
        if self
            .revealed
            .any_revealed(&inspected.orchard_nullifiers, tip)
            || self
                .revealed
                .any_ironwood_revealed(&inspected.ironwood_nullifiers, tip)
            || self
                .revealed
                .any_sapling_revealed(&inspected.sapling_nullifiers, tip)
        {
            return Admission::Refused(Refusal::Rejected);
        }

        let key = payload_hash(tx_bytes);

        // First look: a duplicate, a burned proof, a tight expiry or a full
        // lane is answered before any proof is verified.
        if let Err(decided) = self.lock().screen(
            &key,
            &inspected,
            tx_bytes.len(),
            self.max_bytes,
            tip,
            flush_interval,
            mining_margin,
        ) {
            return decided;
        }

        if inspected.needs_proof() {
            let Ok(_slot) = self.verify_slots.try_acquire() else {
                tracing::warn!(
                    slots = VERIFY_SLOTS,
                    "submission refused at admission: every verification slot is busy"
                );
                return Admission::Refused(Refusal::Full);
            };
            if !inspected.verify() {
                return Admission::Refused(Refusal::Rejected);
            }
        }
        #[cfg(test)]
        if let Some(hook) = &self.after_verify {
            hook();
        }

        // Second look, under the lock that inserts: the queue moved while the
        // proofs were checked.
        let mut inner = self.lock();
        // Draining may have begun during the check. Read under the lock the
        // final drain also takes: either that drain sees this entry, or this
        // sees the flag.
        if self.is_draining() {
            return Admission::Refused(Refusal::Draining);
        }
        let placed = match inner.screen(
            &key,
            &inspected,
            tx_bytes.len(),
            self.max_bytes,
            tip,
            flush_interval,
            mining_margin,
        ) {
            Ok(placed) => placed,
            Err(decided) => return decided,
        };
        let txid = inner.hold(key, inspected, tx_bytes, tip, placed);

        Admission::Admitted { txid }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        match self.inner.lock() {
            Ok(inner) => inner,
            // A poisoned lock means a thread panicked while holding it. Recover
            // the data rather than propagating the panic: dropping the queue
            // would push every pending migration onto its shim's retry ladder.
            Err(poison) => poison.into_inner(),
        }
    }

    /// Take everything pending, in an order nobody can predict.
    ///
    /// Shuffled with `rand::rng()`, which is a ChaCha-based CSPRNG seeded from
    /// the operating system and periodically reseeded. The requirement is that
    /// the permutation be cryptographically unpredictable and NOT reproducible:
    /// an observer who could predict intra-batch ordering could re-derive
    /// arrival order, which is the very thing simultaneous publication hides.
    /// Never seed this from a height, a counter, a timestamp or anything else an
    /// observer can also see. Iterating a `HashMap` is NOT a shuffle, and
    /// neither is sorting by any key.
    pub fn drain_shuffled(&self) -> Vec<Entry> {
        let mut inner = self.lock();
        let mut batch = inner.drain();
        drop(inner);

        batch.shuffle(&mut rand::rng());
        batch
    }

    /// [`drain_shuffled`](Self::drain_shuffled) for a flush. In the same
    /// critical section as the drain, `boundary` is spent even when the batch
    /// is empty: the epoch is spent whether or not anything was held. A
    /// non-empty batch also starts the holdoff at `hold_at` and counts
    /// against the budget until the returned guard drops.
    ///
    /// One flight is open at a time. Until the guard of a non-empty batch
    /// drops, a second call takes nothing: it spends `boundary`, returns an
    /// empty batch, and the entries held wait for the next flush.
    pub fn begin_flight(
        &self,
        hold_at: u32,
        boundary: Option<u32>,
    ) -> (Vec<Entry>, FlightGuard<'_>) {
        let (mut batch, flight) = self.lock().begin_flight(hold_at, boundary);
        let armed = !batch.is_empty();

        batch.shuffle(&mut rand::rng());
        let guard = FlightGuard {
            queue: self,
            flight,
            armed,
        };
        (batch, guard)
    }

    /// Remove each entry that a flush at `at` cannot get mined in time, and
    /// return how many. Run before the final flush.
    pub fn drop_expiring(&self, at: u32, mining_margin: u32) -> usize {
        let mut inner = self.lock();
        let doomed: Vec<[u8; 32]> = inner
            .entries
            .values()
            .filter(|entry| !survives_flush_at(entry.expiry, at, mining_margin))
            .map(|entry| entry.key)
            .collect();
        for key in &doomed {
            inner.remove(key);
        }
        doomed.len()
    }

    /// Burn bundle keys from a unanimous `AlreadyMined` or `Rejected`.
    ///
    /// The anchor mark for each entry is removed. A keyless entry has no bundle
    /// key, so this does not store its payload hash. An accepted or
    /// already-known entry is not passed here.
    ///
    /// A resend admitted while the batch was out holds the same proofs, and the
    /// next flush would offer it again; it is dropped here with them.
    pub fn burn<'a>(&self, entries: impl IntoIterator<Item = &'a Entry>) {
        let mut inner = self.lock();
        for entry in entries {
            inner.forget_anchor(entry);
            for bundle_key in &entry.bundle_keys {
                inner.remember_burn(*bundle_key);
            }
            inner.release_notes(&entry.key);
        }
    }

    /// Burn a unanimous `Anchor` that is due. A keyless entry is stored by its
    /// payload hash. The anchor mark for each entry is removed.
    pub fn burn_anchor<'a>(&self, entries: impl IntoIterator<Item = &'a Entry>) {
        let mut inner = self.lock();
        for entry in entries {
            inner.forget_anchor(entry);
            for key in anchor_keys(entry) {
                inner.remember_burn(key);
            }
            inner.release_notes(&entry.key);
        }
    }

    /// Whether a unanimous `Anchor` for `entry` is a burn at `height`.
    ///
    /// The tip must be fresh, and `height` must be above the observed height
    /// stored with a marked key. Any one such key is enough.
    pub fn anchor_due(&self, entry: &Entry, height: u32, fresh: bool) -> bool {
        if !fresh {
            return false;
        }
        let inner = self.lock();
        anchor_keys(entry).iter().any(|key| {
            inner
                .anchored
                .height(key)
                .is_some_and(|marked| height > marked)
        })
    }

    /// Record a unanimous `Anchor` at `height`. Called before
    /// [`FlightGuard::requeue`], so a returning copy dropped because a resend
    /// is already resident still leaves its keys here. A key already recorded
    /// keeps its height.
    pub fn note_anchor<'a>(&self, entries: impl IntoIterator<Item = &'a Entry>, height: u32) {
        let mut inner = self.lock();
        for entry in entries {
            for key in anchor_keys(entry) {
                inner.anchored.insert(key, height);
            }
        }
    }

    /// Number of entries currently held. For the hub operator's own metrics
    /// only: this is an anonymity-set-size oracle and must never be returned
    /// down a shim channel.
    pub fn len(&self) -> usize {
        match self.inner.lock() {
            Ok(inner) => inner.entries.len(),
            Err(poison) => poison.into_inner().entries.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether this hub holds, unbroadcast, the transaction named by a wallet's
    /// `TxFilter.hash`.
    ///
    /// BOTH byte orders are checked: an `Entry.txid` is display-order hex (from
    /// zebra's `Display`), while the wire hash is internal/little-endian order,
    /// its reverse. Depending on one order alone would silently stop answering
    /// for half the callers. Both candidate strings are computed BEFORE the lock
    /// so the critical section is two `==` per entry, and the scan never holds
    /// the lock across an await.
    ///
    /// Linear scan on purpose: the modal queue is 0 to 1 entries, and the two
    /// hex strings are precomputed. If junk-stuffing ever makes the queue large
    /// enough for this to matter, add a `txid -> key` index maintained in
    /// `admit`/`drain_shuffled`/`requeue`; deferred until measured.
    pub fn contains_txid(&self, wire_hash: &[u8]) -> bool {
        let forward = hex::encode(wire_hash);
        let mut reversed = wire_hash.to_vec();
        reversed.reverse();
        let reversed = hex::encode(reversed);

        let inner = match self.inner.lock() {
            Ok(inner) => inner,
            Err(poison) => poison.into_inner(),
        };
        inner.entries.values().any(|entry| {
            entry
                .txid
                .as_deref()
                .is_some_and(|txid| txid == forward || txid == reversed)
        })
    }
}

/// Holds a flush's batch against the budget. Dropping it clears the flight,
/// also when the `flush` future is dropped part way.
///
/// Each guard carries the id of its own flight. One flight is open at a time
/// (see [`Queue::begin_flight`]), so the guard of a call that took nothing
/// puts back and clears nothing of the open flight.
pub struct FlightGuard<'a> {
    queue: &'a Queue,
    flight: u64,
    armed: bool,
}

impl FlightGuard<'_> {
    /// Put back entries of this flight that got no verdict, so the next
    /// flush offers them again. Returns how many were reinserted.
    ///
    /// Only this flight's batch comes back. Any other entry, such as one from
    /// [`Queue::drain_shuffled`] or another flight's batch, is dropped. So is
    /// an entry whose bundle keys or nullifiers are not those the flight
    /// took. [`Requeued::dropped_foreign`] counts both.
    ///
    /// An entry whose consensus branch ends before the block after the next
    /// scheduled flush is dropped. [`Requeued::dropped_branch`] counts it.
    ///
    /// The byte budget and the lane counts are charged again, and stay within
    /// their caps: admission during the flight charged the batch (see
    /// `Inner::flight_load`), so the queue refilled only into the room the
    /// batch left.
    ///
    /// An entry whose bytes, proofs or notes are resident again (a shim
    /// resent during the window) is dropped, so no key is ever counted twice.
    pub fn requeue(
        &self,
        entries: Vec<Entry>,
        tip: u32,
        flush_interval: u32,
        mining_margin: u32,
    ) -> Requeued {
        let mut inner = self.queue.lock();
        let draining = self.queue.is_draining();
        inner.requeue(
            self.flight,
            entries,
            tip,
            flush_interval,
            mining_margin,
            draining,
        )
    }
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.queue.lock().end_flight(self.flight);
        }
    }
}

impl Default for Queue {
    fn default() -> Self {
        Self::new()
    }
}

/// The next height at which a flush is scheduled, strictly after `h`.
///
/// Bounding admission against this rather than against `h + N` is strictly more
/// permissive and equally safe: the wait until publication is uniform over
/// `0..N` rather than always `N`, which matters because the tightest wallet
/// expiry is the binding constraint on the whole design.
pub fn next_flush_height(h: u32, n: u32) -> u32 {
    if n == 0 {
        return h;
    }
    ((h / n).saturating_add(1)).saturating_mul(n)
}

/// Whether an entry admitted at `tip` provably survives the flush that would
/// publish it.
///
/// This is the whole of admission control, kept as a pure function because it is
/// the rule that makes every early-flush trigger unreachable: if every admitted
/// entry survives its scheduled flush, no entry can ever become urgent, so there
/// is nothing for an attacker to make urgent.
///
/// `expiry == None` means the transaction does not expire, so it always
/// survives. Never fold that to zero.
pub fn survives_next_flush(
    expiry: Option<u32>,
    tip: u32,
    flush_interval: u32,
    mining_margin: u32,
) -> bool {
    survives_flush_at(
        expiry,
        next_flush_height(tip, flush_interval),
        mining_margin,
    )
}

/// Whether an entry published at height `at` gets `mining_margin` blocks to
/// be mined before it expires. `None` never expires.
pub fn survives_flush_at(expiry: Option<u32>, at: u32, mining_margin: u32) -> bool {
    match expiry {
        None => true,
        Some(expiry) => expiry >= at.saturating_add(mining_margin),
    }
}

#[cfg(test)]
// The module-level deny above is about PRODUCTION paths: a panic in a diskless
// enclave is a fleet-wide privacy event. In tests, panicking IS the failure
// report, so the assertion macros are allowed here and nowhere else.
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::chain::HeightNullifiers;
    use crate::spent::RESYNC_DEPTH;

    const N: u32 = 20;
    const MARGIN: u32 = 4;

    #[test]
    fn next_flush_height_lands_on_the_following_multiple() {
        // The two boundaries the review calls out by name.
        assert_eq!(
            next_flush_height(100, 20),
            120,
            "h % N == 0 must not return h"
        );
        assert_eq!(next_flush_height(119, 20), 120, "h % N == N-1");
        assert_eq!(next_flush_height(101, 20), 120);
        assert_eq!(next_flush_height(0, 20), 20);
    }

    #[test]
    fn next_flush_height_is_saturating_not_panicking() {
        // A hostile or corrupt tip must not take the enclave down.
        let _ = next_flush_height(u32::MAX, 20);
        assert_eq!(next_flush_height(5, 0), 5);
    }

    #[test]
    fn a_transaction_with_no_expiry_is_always_admissible() {
        // None means infinitely far away, NOT height zero. Folding it to 0 would
        // reject every legal no-expiry transaction forever, which is the mirror
        // of the `unwrap_or(0)` mistake the review warns about. Note that
        // `nExpiryHeight == 0` on the wire means exactly this (ZIP 203) and is
        // folded to None at parse time.
        assert!(survives_next_flush(None, 0, N, MARGIN));
        assert!(survives_next_flush(None, u32::MAX - 1, N, MARGIN));
    }

    #[test]
    fn admission_requires_surviving_the_flush_that_would_publish_it() {
        // Tip 100 with N=20: the next flush is at 120, plus 4 blocks to get
        // mined, so 124 is the first expiry that survives.
        assert_eq!(next_flush_height(100, N) + MARGIN, 124);
        assert!(!survives_next_flush(Some(123), 100, N, MARGIN), "one short");
        assert!(
            survives_next_flush(Some(124), 100, N, MARGIN),
            "exactly enough"
        );
        assert!(survives_next_flush(Some(200), 100, N, MARGIN));
    }

    #[test]
    fn the_admission_bound_is_uniform_over_the_window_not_always_a_full_interval() {
        // Bounding against next_flush_height rather than tip + N is strictly
        // more permissive and equally safe: late in a window the wait until
        // publication is short, so a tighter expiry is still admissible. That
        // matters because the wallet expiry ceiling is the binding constraint on
        // the whole design.
        //
        // At tip 119 the next flush is one block away, so expiry 124 works; at
        // tip 100 it is twenty blocks away and 124 is the minimum. A naive
        // tip + N bound would demand 143 at tip 119 and needlessly refuse.
        assert!(survives_next_flush(Some(124), 119, N, MARGIN));
        assert!(!survives_next_flush(Some(124 - 1), 119, N, MARGIN));
        assert!(
            survives_next_flush(Some(124), 119, N, MARGIN)
                && !survives_next_flush(Some(142), 119 + 1, N, MARGIN),
            "the bound moves with the window boundary, not with the tip"
        );
    }

    #[test]
    fn admission_boundaries_at_both_ends_of_a_window() {
        // The two cases the review names explicitly.
        // h % N == 0: the next flush is a full interval away, never `h` itself.
        assert!(!survives_next_flush(Some(100 + MARGIN), 100, N, MARGIN));
        assert!(survives_next_flush(Some(120 + MARGIN), 100, N, MARGIN));
        // h % N == N - 1: the next flush is one block away.
        assert!(survives_next_flush(Some(120 + MARGIN), 119, N, MARGIN));
    }

    #[test]
    fn admission_arithmetic_saturates_rather_than_overflowing() {
        // A hostile or corrupt tip must not take the enclave down, and must not
        // wrap into accidentally admitting everything.
        let _ = survives_next_flush(Some(u32::MAX), u32::MAX, N, MARGIN);
        let _ = survives_next_flush(Some(0), u32::MAX, N, MARGIN);
    }

    /// Free junk: 64 bytes that parse and that no lane prices.
    fn junk(seed: u8) -> Vec<u8> {
        admission::tests::unpriced(u32::from(seed))
    }

    /// A migration whose proofs verify (tests/proven_fixtures.rs). Admitting it
    /// gives an entry with a genuine display-order txid, which is what
    /// `contains_txid` keys on.
    const V6_ORCHARD_ONLY: &[u8] = include_bytes!("../tests/fixtures/v6_proven_a.bin");
    const V7_PROVEN_A: &[u8] = include_bytes!("../tests/fixtures/v7_proven_a.bin");
    /// The same proofs as [`V6_ORCHARD_ONLY`] under fresh signatures.
    const PROVEN_A_RESIGNED: &[u8] = include_bytes!("../tests/fixtures/v6_proven_a_resigned.bin");
    /// The same proofs signed over the wrong sighash.
    const PROVEN_A_BAD_SIG: &[u8] = include_bytes!("../tests/fixtures/v6_proven_a_bad_sig.bin");
    /// An independent migration.
    const PROVEN_B: &[u8] = include_bytes!("../tests/fixtures/v6_proven_b.bin");
    /// The shim's migration fixture: it parses, and its proofs are zero-filled.
    const ZERO_PROOF: &[u8] = include_bytes!("../../shim/tests/fixtures/v6_migration.bin");
    /// A transparent-only spend of an output no held entry has.
    const TRANSPARENT_ONLY: &[u8] =
        include_bytes!("../../shim/tests/fixtures/v6_transparent_only.bin");

    /// A transparent-only spend of `(txid(parent), 0)`, the second leg of a TEX
    /// payment. `value` tells two such legs apart.
    fn second_leg(parent: &[u8], value: u64) -> Vec<u8> {
        second_leg_at(parent, 0, value)
    }

    fn second_leg_at(parent: &[u8], index: u32, value: u64) -> Vec<u8> {
        use zcash_primitives::transaction::{TransactionData, TxVersion};
        use zcash_protocol::consensus::{BlockHeight, BranchId};
        use zcash_protocol::value::Zatoshis;
        use zcash_transparent::bundle::{Authorized, Bundle, OutPoint, TxIn, TxOut};
        use zebra_chain::serialization::ZcashDeserialize;
        use zebra_chain::transaction::Transaction;
        use zebra_chain::transparent::Script;

        let parent = Transaction::zcash_deserialize(parent).unwrap();
        let transparent = Bundle::from_legacy_parts(
            vec![TxIn::from_parts(
                OutPoint::new(parent.hash().0, index),
                Script::new(&[0x51]).into(),
                u32::MAX,
            )],
            vec![TxOut::new(
                Zatoshis::from_u64(value).unwrap(),
                Script::new(&[0x51]).into(),
            )],
            Authorized,
        );
        let mut bytes = Vec::new();
        TransactionData::from_parts(
            TxVersion::V5,
            BranchId::Nu6_3,
            0,
            BlockHeight::from_u32(0),
            Some(transparent),
            None,
            None,
            None,
        )
        .unwrap()
        .freeze()
        .unwrap()
        .write(&mut bytes)
        .unwrap();
        bytes
    }

    /// A V7 transparent-only spend (ZIP 248) of `(txid(parent), index)` by a
    /// post-quantum input (ZIP 273), stating a 10 000 zat fee. `value` tells
    /// two such legs apart.
    fn pq_second_leg_at(parent: &[u8], index: u32, value: u64) -> Vec<u8> {
        use zcash_primitives::transaction::TransactionData;
        use zcash_protocol::consensus::{BlockHeight, BranchId};
        use zcash_protocol::value::{ZatBalance, Zatoshis};
        use zcash_transparent::bundle::{pq, Authorized, Bundle, OutPoint, TxOut};
        use zebra_chain::serialization::ZcashDeserialize;
        use zebra_chain::transaction::Transaction;
        use zebra_chain::transparent::Script;

        const FEE: u64 = 10_000;
        let parent = Transaction::zcash_deserialize(parent).unwrap();
        let input = pq::Input::new(
            OutPoint::new(parent.hash().0, index),
            Script::new(&[0x51]).into(),
            u32::MAX,
        )
        .unwrap();
        let output = TxOut::new(
            Zatoshis::from_u64(value).unwrap(),
            Script::new(&[0x51]).into(),
        );
        let mut bytes = Vec::new();
        TransactionData::from_parts_v7(
            BranchId::Nu8,
            0,
            BlockHeight::from_u32(0),
            ZatBalance::from_u64(FEE).unwrap(),
            |_| Zatoshis::from_u64(value + FEE).ok(),
            Zatoshis::ZERO,
            Zatoshis::from_u64(FEE).unwrap(),
            Some(Bundle::from_parts(
                vec![],
                vec![output],
                vec![input],
                vec![],
                Authorized,
            )),
            None,
            None,
            None,
        )
        .unwrap()
        .freeze()
        .unwrap()
        .write(&mut bytes)
        .unwrap();
        bytes
    }

    fn admitted(admission: Admission) -> bool {
        matches!(admission, Admission::Admitted { .. })
    }

    #[test]
    fn a_proven_migration_is_admitted_and_a_failed_proof_is_refused() {
        let q = Queue::new();
        assert!(matches!(
            q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN),
            Admission::Admitted { txid: Some(_) }
        ));
        // Zero-filled proofs, and real proofs under bad signatures: both cost
        // their sender zero work, and both are refused.
        let q = Queue::new();
        for refused in [ZERO_PROOF, PROVEN_A_BAD_SIG] {
            assert_eq!(
                q.admit(refused, 100, N, MARGIN),
                Admission::Refused(Refusal::Rejected)
            );
        }
        assert!(q.is_empty());
    }

    #[test]
    fn re_signing_a_held_proof_buys_no_second_entry() {
        // The attack bundle keys close: the queue keys on the payload hash, and
        // fresh signatures make fresh bytes from one proof.
        let q = Queue::new();
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
        assert!(matches!(
            q.admit(PROVEN_A_RESIGNED, 100, N, MARGIN),
            Admission::Duplicate { txid: Some(_) }
        ));
        assert!(admitted(q.admit(PROVEN_B, 100, N, MARGIN)));
        assert_eq!(q.len(), 2);
    }

    #[test]
    fn a_collapsed_signing_answers_with_the_held_txid() {
        // Same proofs, different effects, so a different txid. The answer must
        // name what the hub holds and will publish.
        let q = Queue::new();
        let held = admission::inspect(V6_ORCHARD_ONLY);
        q.lock().insert(Entry {
            key: [7; 32],
            txid: Some("held".into()),
            expiry: None,
            tx_bytes: Zeroizing::new(vec![0; 8]),
            attempts: 0,
            received_height: 100,
            lane: Lane::Proven,
            bundle_keys: held.bundle_keys,
            nullifiers: Vec::new(),
            ironwood_nullifiers: 0..0,
            transparent_outputs: 0,
            has_child: false,
            spends: Vec::new(),
            shielded_cost: 0,
            branch: None,
        });
        assert_eq!(
            q.admit(PROVEN_A_RESIGNED, 100, N, MARGIN),
            Admission::Duplicate {
                txid: Some("held".into())
            }
        );
    }

    #[test]
    fn a_verify_slot_is_held_for_the_proof_check_alone() {
        let q = Queue::new();
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
        let _held = q
            .verify_slots
            .try_acquire_many(VERIFY_SLOTS as u32)
            .expect("every slot is free");
        // With every slot busy, only a new proof waits on one.
        assert_eq!(
            q.admit(PROVEN_B, 100, N, MARGIN),
            Admission::Refused(Refusal::Full)
        );
        assert!(matches!(
            q.admit(PROVEN_A_RESIGNED, 100, N, MARGIN),
            Admission::Duplicate { .. }
        ));
        assert!(admitted(q.admit(&junk(1), 100, N, MARGIN)));
    }

    #[test]
    fn a_held_transparent_input_variant_leaves_the_bundle_free() {
        // Held in the unverified lane, it claims no bundle key, so the bytes
        // that do verify are still admitted to the proven lane.
        let q = Queue::new();
        let variant = admission::tests::with_transparent_input(V6_ORCHARD_ONLY);
        assert!(admitted(q.admit(&variant, 100, N, MARGIN)));
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
        assert_eq!(q.len(), 2);
        let mut lanes: Vec<Lane> = q.drain_shuffled().iter().map(|entry| entry.lane).collect();
        lanes.sort_by_key(|lane| *lane as u8);
        assert_eq!(lanes, [Lane::Proven, Lane::Unverified]);
    }

    #[test]
    fn a_proof_published_to_a_verdict_is_refused_for_good() {
        // One proof buys one window: after the flush that judged it, no signing
        // of it is admitted again.
        let q = Queue::new();
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
        let judged = q.drain_shuffled();
        q.burn(&judged);
        for burned in [V6_ORCHARD_ONLY, PROVEN_A_RESIGNED] {
            assert_eq!(
                q.admit(burned, 100, N, MARGIN),
                Admission::Refused(Refusal::Rejected)
            );
        }
        assert!(admitted(q.admit(PROVEN_B, 100, N, MARGIN)));
    }

    #[test]
    fn any_one_marked_bundle_key_is_the_anchor_repeat() {
        let q = Queue::new();
        let marked = [1u8; 32];
        let fresh = [2u8; 32];
        let entry = Entry {
            key: [3u8; 32],
            txid: None,
            expiry: None,
            tx_bytes: Zeroizing::new(vec![1]),
            attempts: 0,
            received_height: 100,
            lane: Lane::Proven,
            bundle_keys: vec![marked],
            nullifiers: Vec::new(),
            ironwood_nullifiers: 0..0,
            transparent_outputs: 0,
            has_child: false,
            spends: Vec::new(),
            shielded_cost: 0,
            branch: None,
        };
        q.note_anchor([&entry], 100);
        let beside = Entry {
            key: [4u8; 32],
            bundle_keys: vec![marked, fresh],
            tx_bytes: Zeroizing::new(vec![2]),
            ..entry
        };
        assert!(q.anchor_due(&beside, 101, true));
        let only_fresh = Entry {
            key: [5u8; 32],
            bundle_keys: vec![fresh],
            ..beside
        };
        assert!(!q.anchor_due(&only_fresh, 101, true));
    }

    #[test]
    fn an_anchor_mark_burns_only_after_the_height_rises_on_a_fresh_tip() {
        let q = Queue::new();
        let entry = Entry {
            key: [7u8; 32],
            txid: None,
            expiry: None,
            tx_bytes: Zeroizing::new(vec![1]),
            attempts: 0,
            received_height: 100,
            lane: Lane::Proven,
            bundle_keys: vec![[8u8; 32]],
            nullifiers: Vec::new(),
            ironwood_nullifiers: 0..0,
            transparent_outputs: 0,
            has_child: false,
            spends: Vec::new(),
            shielded_cost: 0,
            branch: None,
        };
        q.note_anchor([&entry], 100);
        assert!(!q.anchor_due(&entry, 100, true));
        assert!(!q.anchor_due(&entry, 101, false));
        assert!(q.anchor_due(&entry, 101, true));
        q.note_anchor([&entry], 105);
        assert!(q.anchor_due(&entry, 101, true));
    }

    #[test]
    fn a_forgotten_mark_leaves_the_fifo_order() {
        let mut marks = AnchorMarks::default();
        let key = [7u8; 32];
        marks.insert(key, 100);
        marks.forget(&key);
        marks.insert(key, 200);
        for n in 0..MAX_BURNED_KEYS - 1 {
            let mut other = [0u8; 32];
            other[..8].copy_from_slice(&(n as u64).to_le_bytes());
            other[31] = 1;
            marks.insert(other, 300);
        }
        assert_eq!(marks.height(&key), Some(200));
        marks.insert([9u8; 32], 300);
        assert_eq!(marks.height(&key), None);
    }

    #[test]
    fn a_burn_removes_the_anchor_mark_and_a_keyless_rejection_does_not_store_the_hash() {
        let q = Queue::new();
        let payload = junk(9);
        assert!(admitted(q.admit(&payload, 100, N, MARGIN)));
        let held = q.drain_shuffled();
        q.note_anchor(&held, 100);
        assert!(q.anchor_due(&held[0], 101, true));
        q.burn(&held);
        assert!(!q.anchor_due(&held[0], 101, true));
        assert!(admitted(q.admit(&payload, 100, N, MARGIN)));

        let held = q.drain_shuffled();
        q.note_anchor(&held, 100);
        q.burn_anchor(&held);
        assert!(!q.anchor_due(&held[0], 101, true));
        assert_eq!(
            q.admit(&payload, 100, N, MARGIN),
            Admission::Refused(Refusal::Rejected)
        );
    }

    #[test]
    fn a_copy_of_a_mined_transaction_is_refused_once_every_indexer_has_it() {
        let revealed = Arc::new(ChainNullifiers::new(2));
        let mined = admission::inspect(V6_ORCHARD_ONLY).orchard_nullifiers;
        let q = Queue::watching(revealed.clone());

        // One indexer alone decides nothing: it sees every published migration,
        // and could otherwise block any wallet's resend.
        revealed.record(
            0,
            1,
            100,
            vec![(1, HeightNullifiers::shielded(mined.clone()))],
        );
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
        let _ = q.drain_shuffled();

        revealed.record(1, 1, 100, vec![(1, HeightNullifiers::shielded(mined))]);
        for copy in [V6_ORCHARD_ONLY, PROVEN_A_RESIGNED] {
            assert_eq!(
                q.admit(copy, 100, N, MARGIN),
                Admission::Refused(Refusal::Rejected)
            );
        }
        assert!(admitted(q.admit(PROVEN_B, 100, N, MARGIN)));
    }

    #[test]
    fn a_copy_of_a_mined_ironwood_transaction_is_refused_once_every_indexer_has_it() {
        let revealed = Arc::new(ChainNullifiers::new(2));
        let mined = admission::inspect(IRONWOOD_TO_SAPLING).ironwood_nullifiers;
        let q = Queue::watching(revealed.clone());

        revealed.record(
            0,
            1,
            100,
            vec![(1, HeightNullifiers::ironwood(mined.clone()))],
        );
        assert!(admitted(q.admit(IRONWOOD_TO_SAPLING, 100, N, MARGIN)));
        let _ = q.drain_shuffled();

        revealed.record(1, 1, 100, vec![(1, HeightNullifiers::ironwood(mined))]);
        assert_eq!(
            q.admit(IRONWOOD_TO_SAPLING, 100, N, MARGIN),
            Admission::Refused(Refusal::Rejected)
        );
        assert!(admitted(q.admit(PROVEN_B, 100, N, MARGIN)));
    }

    /// A proven Sapling spend into Sapling (tests/sapling_fixtures.rs).
    const SAPLING_TO_SAPLING: &[u8] = admission::tests::SAPLING_TO_SAPLING;
    const SAPLING_TO_IRONWOOD: &[u8] = admission::tests::SAPLING_TO_IRONWOOD;
    /// The bundle of [`SAPLING_TO_IRONWOOD`] with new signatures.
    const SAPLING_TO_IRONWOOD_RESIGNED: &[u8] = admission::tests::SAPLING_TO_IRONWOOD_RESIGNED;

    /// A flushed entry with one Orchard or Sapling prefix.
    fn shielded(prefix: [u8; 16]) -> Watched {
        Watched {
            shielded: vec![prefix],
            ironwood: Vec::new(),
        }
    }

    /// A flushed entry with one Ironwood prefix.
    fn ironwood(prefix: [u8; 16]) -> Watched {
        Watched {
            shielded: Vec::new(),
            ironwood: vec![prefix],
        }
    }

    #[test]
    fn a_flushed_entry_is_watched_by_pool() {
        let inspected = admission::inspect(SAPLING_TO_IRONWOOD);
        let prefixes = |nullifiers: &[[u8; 32]]| -> Vec<[u8; 16]> {
            nullifiers
                .iter()
                .map(|nullifier| nullifier[..16].try_into().unwrap())
                .collect()
        };
        assert!(!inspected.sapling_nullifiers.is_empty());
        assert!(!inspected.ironwood_nullifiers.is_empty());
        let q = Queue::new();
        assert!(admitted(q.admit(SAPLING_TO_IRONWOOD, 100, N, MARGIN)));
        let watched = watch_prefixes(&q.drain_shuffled()[0]).unwrap();
        assert_eq!(watched.shielded, prefixes(&inspected.sapling_nullifiers));
        assert_eq!(watched.ironwood, prefixes(&inspected.ironwood_nullifiers));
    }

    #[test]
    fn a_flush_is_counted_once_when_its_window_closes() {
        let (mined, dropped) = ([7u8; 32], [8u8; 32]);
        let revealed = Arc::new(ChainNullifiers::new(2));
        let q = Queue::watching(revealed.clone());
        q.watch(
            100,
            vec![
                shielded([7; 16]),
                shielded([7; 16]),
                shielded(dropped[..16].try_into().unwrap()),
            ],
        );
        for endpoint in 0..2 {
            revealed.record(
                endpoint,
                1,
                100 + CONFIRM_BLOCKS,
                vec![(105, HeightNullifiers::shielded(vec![mined]))],
            );
        }
        assert!(q.confirmations(100 + CONFIRM_BLOCKS - 1).is_empty());
        assert_eq!(
            q.confirmations(100 + CONFIRM_BLOCKS),
            [Confirmation::Counted {
                confirmed: 2,
                blocks: 1,
                unconfirmed: 1,
                unknown: 0
            }]
        );
        assert!(q.confirmations(100 + CONFIRM_BLOCKS).is_empty());
    }

    #[test]
    fn a_flush_waits_for_views_to_read_its_window() {
        let revealed = Arc::new(ChainNullifiers::new(2));
        let q = Queue::watching(revealed.clone());
        q.watch(100, vec![shielded([7; 16])]);
        let through = 100 + CONFIRM_BLOCKS;
        let mined = || vec![(through - 7, HeightNullifiers::shielded(vec![[7u8; 32]]))];
        revealed.record(0, 1, through, mined());
        // Current at `through`, but not yet read as far as the mining block.
        revealed.record(1, 1, through - RESYNC_DEPTH, Vec::new());
        assert!(q.confirmations(through).is_empty());
        revealed.record(1, 1, through, mined());
        assert_eq!(
            q.confirmations(through + 1),
            [Confirmation::Counted {
                confirmed: 1,
                blocks: 1,
                unconfirmed: 0,
                unknown: 0
            }]
        );
        assert!(q.confirmations(through + 1).is_empty());
    }

    #[test]
    fn a_view_blind_to_ironwood_does_not_judge_an_ironwood_only_entry() {
        let revealed = Arc::new(ChainNullifiers::new(2));
        let q = Queue::watching(revealed.clone());
        q.watch(100, vec![ironwood([7; 16]), shielded([8; 16])]);
        let deadline = 100 + CONFIRM_DEADLINE_BLOCKS;
        let mined = || {
            vec![(
                105,
                HeightNullifiers {
                    shielded: vec![[8; 32]],
                    ironwood: vec![[7; 32]],
                },
            )]
        };
        revealed.record(0, 1, deadline, mined());
        revealed.record(1, 1, deadline, mined());
        revealed.set_ironwood_blind(1);
        // The flush waits for a second view that reads Ironwood.
        assert!(q.confirmations(deadline - 1).is_empty());
        assert_eq!(
            q.confirmations(deadline),
            [Confirmation::Counted {
                confirmed: 1,
                blocks: 1,
                unconfirmed: 0,
                unknown: 1
            }]
        );
        assert!(q.confirmations(deadline).is_empty());
    }

    #[test]
    fn a_view_blind_to_ironwood_judges_an_orchard_entry() {
        let revealed = Arc::new(ChainNullifiers::new(2));
        let q = Queue::watching(revealed.clone());
        let migration = Watched {
            shielded: vec![[7; 16]],
            ironwood: vec![[9; 16]],
        };
        q.watch(100, vec![migration, shielded([8; 16])]);
        let through = 100 + CONFIRM_BLOCKS;
        revealed.record(
            0,
            1,
            through,
            vec![(
                105,
                HeightNullifiers {
                    shielded: vec![[7; 32]],
                    ironwood: vec![[9; 32]],
                },
            )],
        );
        // The blind view stored the same block without its Ironwood nullifiers.
        revealed.record(
            1,
            1,
            through,
            vec![(105, HeightNullifiers::shielded(vec![[7; 32]]))],
        );
        revealed.set_ironwood_blind(1);
        assert_eq!(
            q.confirmations(through),
            [Confirmation::Counted {
                confirmed: 1,
                blocks: 1,
                unconfirmed: 1,
                unknown: 0
            }]
        );
        assert!(q.confirmations(through).is_empty());
    }

    #[test]
    fn a_flush_no_view_can_judge_is_counted_unknown_at_the_deadline() {
        let q = Queue::watching(Arc::new(ChainNullifiers::new(2)));
        q.watch(100, vec![shielded([7; 16])]);
        let deadline = 100 + CONFIRM_DEADLINE_BLOCKS;
        assert!(q.confirmations(deadline - 1).is_empty());
        assert_eq!(
            q.confirmations(deadline),
            [Confirmation::Unknown { entries: 1 }]
        );
        assert!(q.confirmations(deadline).is_empty());
    }

    /// Live views at 100 for `endpoints` indexers.
    fn live_views(endpoints: usize, mined: &[[u8; 32]]) -> Arc<ChainNullifiers> {
        let revealed = Arc::new(ChainNullifiers::new(endpoints));
        for endpoint in 0..endpoints {
            revealed.record(
                endpoint,
                1,
                100,
                vec![(1, HeightNullifiers::shielded(mined.to_vec()))],
            );
        }
        revealed
    }

    /// `tx`'s bundles with the Sapling bundle of `sapling` added. The
    /// signatures no longer verify; the nullifier refusal runs first.
    fn with_sapling_of(tx: &[u8], sapling: &[u8]) -> Vec<u8> {
        use zcash_primitives::transaction::{Transaction as RawTx, TransactionData};
        use zcash_protocol::consensus::BranchId;
        let tx = RawTx::read(tx, BranchId::Nu6_3).unwrap().into_data();
        let sapling = RawTx::read(sapling, BranchId::Nu6_3).unwrap().into_data();
        let mut bytes = Vec::new();
        TransactionData::from_parts_v6(
            tx.consensus_branch_id(),
            tx.lock_time(),
            tx.expiry_height(),
            tx.transparent_bundle().cloned(),
            sapling.sapling_bundle().cloned(),
            tx.orchard_bundle().cloned(),
            tx.ironwood_bundle().cloned(),
        )
        .freeze()
        .unwrap()
        .write(&mut bytes)
        .unwrap();
        bytes
    }

    #[test]
    fn a_queue_without_views_admits_sapling_as_proven() {
        let q = Queue::new();
        assert!(admitted(q.admit(SAPLING_TO_SAPLING, 100, N, MARGIN)));
        assert_eq!(q.drain_shuffled()[0].lane, Lane::Proven);
    }

    #[test]
    fn a_re_signed_pre_nu6_3_sapling_bundle_is_refused_by_the_pinned_file() {
        let mined = admission::inspect(SAPLING_TO_IRONWOOD).sapling_nullifiers;
        assert!(!mined.is_empty());
        let pinned = crate::spent::encode_pinned(mined).leak();
        let q = Queue::watching(Arc::new(ChainNullifiers::new(2).with_pinned(pinned)));
        assert_eq!(
            q.admit(SAPLING_TO_IRONWOOD_RESIGNED, 100, N, MARGIN),
            Admission::Refused(Refusal::Rejected)
        );
        assert!(admitted(q.admit(SAPLING_TO_SAPLING, 100, N, MARGIN)));
        assert_eq!(q.drain_shuffled()[0].lane, Lane::Proven);
    }

    #[test]
    fn a_copy_of_a_mined_sapling_transaction_is_refused_once_every_indexer_has_it() {
        let mined = admission::inspect(SAPLING_TO_SAPLING).sapling_nullifiers;
        let revealed = live_views(2, &[]);
        let q = Queue::watching(revealed.clone());
        revealed.record(
            0,
            1,
            100,
            vec![(1, HeightNullifiers::shielded(mined.clone()))],
        );
        assert!(
            admitted(q.admit(SAPLING_TO_SAPLING, 100, N, MARGIN)),
            "one indexer alone decides nothing"
        );
        let _ = q.drain_shuffled();

        revealed.record(1, 1, 100, vec![(1, HeightNullifiers::shielded(mined))]);
        assert_eq!(
            q.admit(SAPLING_TO_SAPLING, 100, N, MARGIN),
            Admission::Refused(Refusal::Rejected)
        );
    }

    #[test]
    fn a_burned_orchard_bundle_with_a_sapling_bundle_attached_is_refused() {
        let q = Queue::watching(live_views(2, &[]));
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
        let judged = q.drain_shuffled();
        q.burn(&judged);
        let attached = with_sapling_of(V6_ORCHARD_ONLY, SAPLING_TO_SAPLING);
        assert_eq!(
            q.admit(&attached, 100, N, MARGIN),
            Admission::Refused(Refusal::Rejected),
            "the burned Orchard key still refuses"
        );
    }

    #[test]
    fn a_burned_sapling_bundle_re_signed_is_refused() {
        let q = Queue::watching(live_views(2, &[]));
        assert!(admitted(q.admit(SAPLING_TO_IRONWOOD, 100, N, MARGIN)));
        let judged = q.drain_shuffled();
        assert_eq!(judged[0].lane, Lane::Proven);
        q.burn(&judged);
        assert_ne!(SAPLING_TO_IRONWOOD, SAPLING_TO_IRONWOOD_RESIGNED);
        assert_eq!(
            q.admit(SAPLING_TO_IRONWOOD_RESIGNED, 100, N, MARGIN),
            Admission::Refused(Refusal::Rejected)
        );
    }

    #[test]
    fn a_burn_drops_a_resend_admitted_while_the_batch_was_out() {
        let q = Queue::new();
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
        let judged = q.drain_shuffled();
        // The drain released the proofs, so a resend is admitted mid-flush.
        assert!(admitted(q.admit(PROVEN_A_RESIGNED, 100, N, MARGIN)));
        q.burn(&judged);
        assert!(
            q.drain_shuffled().is_empty(),
            "the burned proofs must not be offered again"
        );
        // The lane and the bundle keys were released with it.
        assert!(admitted(q.admit(PROVEN_B, 100, N, MARGIN)));
        assert_eq!(q.len(), 1);
    }

    #[test]
    fn a_requeue_drops_an_entry_whose_proofs_were_burned_meanwhile() {
        let q = Queue::new();
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
        let (out, flight) = q.begin_flight(100, None);
        // Another signing of the same proofs, judged while the first was out.
        // The flight refuses that signing at the door, so its burn is
        // recorded directly.
        for key in admission::inspect(PROVEN_A_RESIGNED).bundle_keys {
            q.lock().remember_burn(key);
        }
        assert_eq!(flight.requeue(out, 100, N, MARGIN).held, 0);
        assert!(q.is_empty());
    }

    #[test]
    fn a_proof_out_of_attempts_is_dropped_and_its_resend_admitted() {
        // Attempts count transport failures too: an indexer down for every
        // attempt says nothing about the proofs.
        let q = Queue::new();
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
        let mut last = Requeued::default();
        for _ in 0..=MAX_REQUEUE_ATTEMPTS {
            let (batch, flight) = q.begin_flight(100, None);
            last = flight.requeue(batch, 100, N, MARGIN);
        }
        assert_eq!(last.dropped_exhausted, 1);
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
    }

    #[test]
    fn a_requeue_drops_a_copy_whose_proofs_are_held_again() {
        // A re-signing is resident when the batch comes back. Both carry the
        // same proofs, so one entry is all they may hold. The flight refuses
        // the re-signing at the door, so it is inserted directly.
        let q = Queue::new();
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
        let (batch, flight) = q.begin_flight(100, None);
        let resigned = Queue::new();
        assert!(admitted(resigned.admit(PROVEN_A_RESIGNED, 100, N, MARGIN)));
        for entry in resigned.drain_shuffled() {
            q.lock().insert(entry);
        }
        assert_eq!(flight.requeue(batch, 100, N, MARGIN).held, 0);
        assert_eq!(q.len(), 1);
    }

    /// The Ironwood bundle of a proven Ironwood spend into Sapling outputs.
    const IRONWOOD_TO_SAPLING: &[u8] =
        include_bytes!("../../shim/tests/fixtures/v6_ironwood_to_sapling.bin");

    /// A verified entry that spends `nullifiers` under a bundle key of its
    /// own: a re-proof of the same notes.
    fn note_holder(nullifiers: Vec<[u8; 32]>) -> Entry {
        Entry {
            key: payload_hash(&[0; 8]),
            txid: Some("held".into()),
            expiry: None,
            tx_bytes: Zeroizing::new(vec![0; 8]),
            attempts: 0,
            received_height: 100,
            lane: Lane::Proven,
            bundle_keys: vec![[0xEE; 32]],
            nullifiers,
            ironwood_nullifiers: 0..0,
            transparent_outputs: 0,
            has_child: false,
            spends: Vec::new(),
            shielded_cost: 0,
            branch: None,
        }
    }

    #[test]
    fn a_second_spend_of_a_held_orchard_note_is_refused() {
        let q = Queue::new();
        let spent = admission::inspect(V6_ORCHARD_ONLY).orchard_nullifiers;
        q.lock().insert(note_holder(spent));
        assert_eq!(
            q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN),
            Admission::Refused(Refusal::Rejected)
        );
        assert_eq!(q.len(), 1);
    }

    #[test]
    fn a_second_spend_of_a_held_sapling_note_is_refused() {
        let q = Queue::new();
        let spent = admission::inspect(SAPLING_TO_IRONWOOD).sapling_nullifiers;
        q.lock().insert(note_holder(spent));
        assert_eq!(
            q.admit(SAPLING_TO_IRONWOOD, 100, N, MARGIN),
            Admission::Refused(Refusal::Rejected)
        );
    }

    #[test]
    fn a_second_spend_of_a_held_ironwood_note_is_refused() {
        let q = Queue::new();
        let spent = admission::inspect(IRONWOOD_TO_SAPLING).ironwood_nullifiers;
        q.lock().insert(note_holder(spent));
        assert_eq!(
            q.admit(IRONWOOD_TO_SAPLING, 100, N, MARGIN),
            Admission::Refused(Refusal::Rejected)
        );
    }

    #[test]
    fn a_second_spend_of_a_note_in_flight_is_refused() {
        let q = Queue::new();
        q.lock().in_flight.insert(
            [7; 32],
            InFlight {
                cost: 0,
                lane: Lane::Proven,
                bytes: 0,
                bundle_keys: vec![[0xEE; 32]],
                nullifiers: admission::inspect(V6_ORCHARD_ONLY).orchard_nullifiers,
                released: false,
                txid: Some("held".into()),
                flight: 1,
            },
        );
        assert_eq!(
            q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN),
            Admission::Refused(Refusal::Rejected)
        );
    }

    #[test]
    fn a_burn_in_flight_frees_the_note() {
        // `None` is the control: the flight still holds the note.
        for burn in [None, Some(false), Some(true)] {
            let q = Queue::new();
            let spent = admission::inspect(V6_ORCHARD_ONLY).orchard_nullifiers;
            q.lock().insert(note_holder(spent));
            let (batch, _flight) = q.begin_flight(100, None);
            match burn {
                None => {}
                Some(false) => q.burn(&batch),
                Some(true) => q.burn_anchor(&batch),
            }
            let answer = q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN);
            if burn.is_some() {
                assert!(admitted(answer), "{burn:?}");
            } else {
                assert_eq!(answer, Admission::Refused(Refusal::Rejected));
            }
        }
    }

    #[test]
    fn a_requeue_drops_an_entry_whose_note_is_held_again() {
        // A re-proof of the same note is resident when the batch comes back.
        // The flight refuses it at the door, so it is inserted directly.
        let q = Queue::new();
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
        let (batch, flight) = q.begin_flight(100, None);
        let spent = admission::inspect(V6_ORCHARD_ONLY).orchard_nullifiers;
        q.lock().insert(note_holder(spent));
        assert_eq!(flight.requeue(batch, 100, N, MARGIN).held, 0);
        assert_eq!(q.len(), 1);
    }

    #[test]
    fn a_drained_entry_cannot_take_back_a_note_in_flight() {
        // The sequence `state_machine` found: an entry drained outside any
        // flight, a re-proof of its note admitted and flown, and the drained
        // entry requeued during that flight. `holds_any` reads resident
        // holders only, so the requeue held the note a second time beside the
        // unreleased flight entry. No fixture re-proves the note, so the
        // re-proof is inserted directly.
        let q = Queue::new();
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
        let drained = q.drain_shuffled();
        let spent = admission::inspect(V6_ORCHARD_ONLY).orchard_nullifiers;
        q.lock().insert(note_holder(spent));
        let (batch, flight) = q.begin_flight(100, None);
        let foreign = Requeued {
            dropped_foreign: 1,
            ..Requeued::default()
        };
        assert_eq!(flight.requeue(drained, 100, N, MARGIN), foreign);
        assert!(q.is_empty());
        assert_eq!(q.lock().well_formed(), Ok(()));
        assert_eq!(flight.requeue(batch, 100, N, MARGIN).held, 1);
    }

    #[test]
    fn a_flush_during_a_flight_takes_nothing() {
        // The cadence runs one flush at a time, but `flush` and
        // `begin_flight` are public. The second call spends its boundary and
        // takes nothing, and its guard neither takes back nor clears the open
        // flight's batch.
        let q = Queue::new();
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
        let (first, open) = q.begin_flight(100, Some(100));
        assert!(admitted(q.admit(PROVEN_B, 100, N, MARGIN)));
        let (second, refused) = q.begin_flight(120, Some(120));
        assert!(second.is_empty());
        assert_eq!(q.len(), 1, "the second flush's entry waits");
        assert_eq!(q.hold_from(), Some(100));
        assert_eq!(q.lock().spent_boundary, Some(120));

        let foreign = Requeued {
            dropped_foreign: 1,
            ..Requeued::default()
        };
        assert_eq!(refused.requeue(first, 100, N, MARGIN), foreign);
        drop(refused);
        assert_eq!(q.lock().in_flight.len(), 1);
        drop(open);
        let (next, _flight) = q.begin_flight(120, None);
        assert_eq!(next.len(), 1, "the next flush takes it");
    }

    #[test]
    fn a_keyless_resend_during_a_flight_waits_for_it_to_end() {
        // Admission takes the resend, because a keyless entry has no bundle
        // key for the flight record to hold. A second flight with the same
        // bytes would replace the first one's record.
        let q = Queue::new();
        assert!(admitted(q.admit(&junk(1), 100, N, MARGIN)));
        let (batch, flight) = q.begin_flight(100, None);
        let key = batch[0].key;
        assert!(admitted(q.admit(&junk(1), 100, N, MARGIN)));
        assert!(q.begin_flight(100, None).0.is_empty());
        assert!(q.lock().entries.contains_key(&key));
        assert!(q.lock().flies_in(&key, flight.flight));

        // The resident copy is the one held, so the returning copy goes.
        assert_eq!(flight.requeue(batch, 100, N, MARGIN).held, 0);
        drop(flight);
        let (next, _flight) = q.begin_flight(100, None);
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].key, key);
    }

    #[test]
    fn a_requeue_drops_an_entry_altered_while_it_was_out() {
        // Code in this crate can alter an entry. Each alteration keeps the
        // key, so the flight check passes. The verified entry has every field
        // set; the keyless one has no bundle keys or nullifiers of its own. A
        // record whose notes a burn released refuses them too.
        type Alter = fn(&mut Entry);
        let alterations: [(&str, Alter); 3] = [
            ("nothing", |_| {}),
            ("bundle keys", |entry| entry.bundle_keys.push([0xEE; 32])),
            ("nullifiers", |entry| entry.nullifiers.push([0xEE; 32])),
        ];
        let keyless = junk(1);
        for (tx, released) in [
            (V6_ORCHARD_ONLY, false),
            (&keyless, false),
            (&keyless, true),
        ] {
            for (what, alter) in alterations {
                let q = Queue::new();
                assert!(admitted(q.admit(tx, 100, N, MARGIN)));
                let (mut batch, flight) = q.begin_flight(100, None);
                if released {
                    q.burn(&batch);
                }
                alter(&mut batch[0]);
                let held = usize::from(what == "nothing");
                let want = Requeued {
                    held,
                    dropped_foreign: 1 - held,
                    ..Requeued::default()
                };
                assert_eq!(flight.requeue(batch, 100, N, MARGIN), want, "{what}");
                assert_eq!(q.len(), held, "{what}");
            }
        }
    }

    #[test]
    fn two_spends_of_one_note_admitted_at_once_hold_one_entry() {
        // Both pass the first look before either is inserted. The other one
        // is inserted while this one's proofs are checked, so the second look
        // must refuse this one. `false` is the control: nothing is inserted.
        for raced in [false, true] {
            let verified = std::sync::Arc::new(std::sync::Barrier::new(2));
            let inserted = std::sync::Arc::new(std::sync::Barrier::new(2));
            let mut q = Queue::new();
            q.after_verify = Some(Box::new({
                let (verified, inserted) = (verified.clone(), inserted.clone());
                move || {
                    verified.wait();
                    inserted.wait();
                }
            }));
            let answer = std::thread::scope(|s| {
                let admitting = s.spawn(|| q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN));
                verified.wait();
                if raced {
                    let spent = admission::inspect(V6_ORCHARD_ONLY).orchard_nullifiers;
                    q.lock().insert(note_holder(spent));
                }
                inserted.wait();
                admitting.join().expect("admission thread")
            });
            if raced {
                assert_eq!(answer, Admission::Refused(Refusal::Rejected));
                let inner = q.lock();
                assert_eq!(inner.entries.len(), 1);
                assert!(
                    inner.entries.contains_key(&payload_hash(&[0; 8])),
                    "the first insert holds the note"
                );
            } else {
                assert!(admitted(answer));
                assert_eq!(q.len(), 1);
            }
        }
    }

    #[test]
    fn a_requeued_entry_holds_its_note_again() {
        // A split verdict or a Retryable puts the batch back while its flight
        // still runs. The requeued entry must index its nullifiers again, so
        // a re-proof stays refused after the flight ends. `false` is the
        // control: the batch is not put back, and the note is free.
        for requeued in [false, true] {
            let q = Queue::new();
            let spent = admission::inspect(V6_ORCHARD_ONLY).orchard_nullifiers;
            q.lock().insert(note_holder(spent.clone()));
            let (batch, flight) = q.begin_flight(100, None);
            assert!(q.lock().nullifiers.is_empty());
            if requeued {
                assert_eq!(flight.requeue(batch, 100, N, MARGIN).held, 1);
            }
            drop(flight);
            assert_eq!(
                spent
                    .iter()
                    .all(|nullifier| q.lock().nullifiers.contains_key(nullifier)),
                requeued
            );
            let answer = q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN);
            if requeued {
                assert_eq!(answer, Admission::Refused(Refusal::Rejected));
                assert_eq!(q.len(), 1);
            } else {
                assert!(admitted(answer));
            }
        }
    }

    #[test]
    fn a_leg_held_before_its_parent_counts_as_its_one_leg() {
        // Admitted first, or while the parent was out in a flush: either way
        // the parent's proofs then pay for no further leg.
        let first = second_leg(V6_ORCHARD_ONLY, 1000);
        let other = second_leg(V6_ORCHARD_ONLY, 2000);

        let q = Queue::new();
        assert!(admitted(q.admit(&first, 100, N, MARGIN)));
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
        assert!(admitted(q.admit(&other, 100, N, MARGIN)));
        let lanes: Vec<Lane> = q
            .drain_shuffled()
            .iter()
            .filter(|entry| entry.bundle_keys.is_empty())
            .map(|entry| entry.lane)
            .collect();
        assert_eq!(lanes, [Lane::Transparent; 2]);

        let q = Queue::new();
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
        let (out, flight) = q.begin_flight(100, None);
        assert!(admitted(q.admit(&first, 100, N, MARGIN)));
        assert_eq!(flight.requeue(out, 100, N, MARGIN).held, 1);
        drop(flight);
        assert!(admitted(q.admit(&other, 100, N, MARGIN)));
        let lanes: Vec<Lane> = q
            .drain_shuffled()
            .iter()
            .filter(|entry| entry.bundle_keys.is_empty())
            .map(|entry| entry.lane)
            .collect();
        assert_eq!(lanes, [Lane::Transparent; 2]);
    }

    #[test]
    fn a_second_leg_of_a_pq_output_rides_on_its_held_parent() {
        // V7_PROVEN_A has a legacy output and a PQ output. ZIP 248 numbers the
        // PQ output after the legacy one, so a spend of it names index 1, and
        // index 2 is no output at all. The child is V7 too, and its only input
        // is a PQ input, the shape a wallet that spends PQ coins sends.
        let legs = |q: &Queue| -> Vec<Lane> {
            q.drain_shuffled()
                .iter()
                .filter(|entry| entry.bundle_keys.is_empty())
                .map(|entry| entry.lane)
                .collect()
        };
        assert_eq!(admission::inspect(V7_PROVEN_A).transparent_outputs, 2);
        let child = pq_second_leg_at(V7_PROVEN_A, 1, 1000);
        let inspected = admission::inspect(&child);
        assert_eq!(inspected.lane, Lane::Transparent);
        assert!(!inspected.underpaid);
        assert_eq!(inspected.spends.len(), 1);
        assert_eq!(inspected.spends[0].index, 1);
        {
            use zebra_chain::serialization::ZcashDeserialize;
            let tx = zebra_chain::transaction::Transaction::zcash_deserialize(&child[..]).unwrap();
            assert!(tx.inputs().is_empty(), "no legacy input");
            assert_eq!(tx.pq_inputs().len(), 1);
        }

        let q = Queue::new();
        assert!(admitted(q.admit(V7_PROVEN_A, 100, N, MARGIN)));
        assert!(admitted(q.admit(&child, 100, N, MARGIN)));
        assert_eq!(legs(&q), [Lane::Proven]);

        let q = Queue::new();
        assert!(admitted(q.admit(V7_PROVEN_A, 100, N, MARGIN)));
        assert!(admitted(q.admit(
            &pq_second_leg_at(V7_PROVEN_A, 2, 1000),
            100,
            N,
            MARGIN
        )));
        assert_eq!(legs(&q), [Lane::Transparent]);
    }

    #[test]
    fn a_parent_reads_its_leg_off_what_is_held_now() {
        let lanes = |q: &Queue| -> Vec<Lane> {
            q.drain_shuffled()
                .iter()
                .filter(|entry| entry.bundle_keys.is_empty())
                .map(|entry| entry.lane)
                .collect()
        };

        // The parent's leg left with a verdict while both were out: the
        // returning parent pays for the next leg.
        let q = Queue::new();
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
        assert!(admitted(q.admit(
            &second_leg(V6_ORCHARD_ONLY, 1000),
            100,
            N,
            MARGIN
        )));
        let (batch, flight) = q.begin_flight(100, None);
        let parent: Vec<Entry> = batch
            .into_iter()
            .filter(|entry| !entry.bundle_keys.is_empty())
            .collect();
        assert!(parent[0].has_child);
        assert_eq!(flight.requeue(parent, 100, N, MARGIN).held, 1);
        drop(flight);
        assert!(admitted(q.admit(
            &second_leg(V6_ORCHARD_ONLY, 2000),
            100,
            N,
            MARGIN
        )));
        assert_eq!(lanes(&q), [Lane::Proven]);

        // A spend of an output the parent does not have is no leg of it.
        let q = Queue::new();
        assert!(admitted(q.admit(
            &second_leg_at(V6_ORCHARD_ONLY, 9, 1000),
            100,
            N,
            MARGIN
        )));
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
        assert!(admitted(q.admit(
            &second_leg(V6_ORCHARD_ONLY, 2000),
            100,
            N,
            MARGIN
        )));
        let mut got = lanes(&q);
        got.sort_by_key(|lane| *lane as u8);
        assert_eq!(got, [Lane::Proven, Lane::Transparent]);

        // A leg reinserted while its parent is held marks the parent.
        let q = Queue::new();
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
        assert!(admitted(q.admit(
            &second_leg(V6_ORCHARD_ONLY, 1000),
            100,
            N,
            MARGIN
        )));
        let (batch, flight) = q.begin_flight(100, None);
        let (parent, leg): (Vec<Entry>, Vec<Entry>) = batch
            .into_iter()
            .partition(|entry| !entry.bundle_keys.is_empty());
        let mut parent = parent;
        parent[0].has_child = false;
        assert_eq!(flight.requeue(parent, 100, N, MARGIN).held, 1);
        assert_eq!(flight.requeue(leg, 100, N, MARGIN).held, 1);
        drop(flight);
        assert!(admitted(q.admit(
            &second_leg(V6_ORCHARD_ONLY, 2000),
            100,
            N,
            MARGIN
        )));
        let mut got = lanes(&q);
        got.sort_by_key(|lane| *lane as u8);
        assert_eq!(got, [Lane::Proven, Lane::Transparent]);
    }

    #[test]
    fn a_second_leg_rides_on_its_held_parent_once() {
        let q = Queue::new();
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
        assert!(admitted(q.admit(
            &second_leg(V6_ORCHARD_ONLY, 1000),
            100,
            N,
            MARGIN
        )));
        // Another leg of the same parent is admitted, in the transparent lane:
        // the parent's proofs pay for one leg only.
        assert!(admitted(q.admit(
            &second_leg(V6_ORCHARD_ONLY, 2000),
            100,
            N,
            MARGIN
        )));
        // So is a leg whose parent the queue does not hold.
        // The lane counts below are the check.
        assert!(admitted(q.admit(
            &second_leg(PROVEN_B, 1000),
            100,
            N,
            MARGIN
        )));

        let lanes: Vec<(u64, Lane)> = q
            .drain_shuffled()
            .iter()
            .filter(|entry| entry.bundle_keys.is_empty())
            .map(|entry| (entry.tx_bytes.len() as u64, entry.lane))
            .collect();
        assert_eq!(lanes.len(), 3);
        assert_eq!(
            lanes
                .iter()
                .filter(|(_, lane)| *lane == Lane::Proven)
                .count(),
            1,
            "exactly one leg rides on the held parent"
        );
    }

    /// The wire-order (internal, little-endian) bytes a wallet's `TxFilter.hash`
    /// would carry for a display-order txid hex: decode, then reverse.
    fn wire_hash(display_txid: &str) -> Vec<u8> {
        let mut bytes = hex::decode(display_txid).expect("txid is hex");
        bytes.reverse();
        bytes
    }

    #[test]
    fn contains_txid_matches_both_byte_orders() {
        let q = Queue::new();
        let txid = match q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN) {
            Admission::Admitted { txid: Some(txid) } => txid,
            other => panic!("expected an admitted tx with a txid, got {other:?}"),
        };

        // What a wallet actually sends (internal order) hits.
        let internal = wire_hash(&txid);
        assert!(q.contains_txid(&internal), "internal-order lookup must hit");

        // Display order also hits, so a wallet that sends the reverse still works.
        let display = hex::decode(&txid).expect("txid is hex");
        assert!(q.contains_txid(&display), "display-order lookup must hit");
    }

    #[test]
    fn contains_txid_misses_an_unrelated_hash() {
        let q = Queue::new();
        let _ = q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN);
        assert!(!q.contains_txid(&[0xab; 32]));
    }

    #[test]
    fn contains_txid_misses_after_the_queue_is_drained() {
        let q = Queue::new();
        let txid = match q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN) {
            Admission::Admitted { txid: Some(txid) } => txid,
            other => panic!("expected an admitted tx, got {other:?}"),
        };
        let internal = wire_hash(&txid);
        assert!(q.contains_txid(&internal));
        let _ = q.drain_shuffled();
        assert!(
            !q.contains_txid(&internal),
            "a flushed transaction is no longer held; the lookup must fall through to the indexer"
        );
    }

    #[test]
    fn an_unparseable_payload_is_refused_and_takes_no_slot() {
        // No node can decode these bytes, and the shim refuses them too
        // (REVIEW #5, amended): filler, an unknown version, a truncated
        // transaction, and a transaction with one byte after it.
        let q = Queue::new();
        let mut trailing = V6_ORCHARD_ONLY.to_vec();
        trailing.push(0);
        let truncated = &V6_ORCHARD_ONLY[..V6_ORCHARD_ONLY.len() - 1];
        for bytes in [&[1u8; 64][..], &[0xff; 64], truncated, &trailing] {
            assert_eq!(
                q.admit(bytes, 100, N, MARGIN),
                Admission::Refused(Refusal::Unparseable)
            );
        }
        assert!(q.is_empty());
        assert_eq!(q.lock().lanes, [0; 3]);
    }

    #[test]
    fn a_flood_of_unparseable_bytes_leaves_the_unverified_lane_open() {
        let q = Queue::new();
        for seed in 0..4 * UNVERIFIED_LANE_ENTRIES as u8 {
            assert_eq!(
                q.admit(&[seed; 64], 100, N, MARGIN),
                Admission::Refused(Refusal::Unparseable)
            );
        }
        // The lane still has every slot, for a transaction that parses.
        for seed in 0..UNVERIFIED_LANE_ENTRIES as u8 {
            assert!(admitted(q.admit(&junk(seed), 100, N, MARGIN)));
        }
        assert_eq!(
            q.lock().lanes[lane_index(Lane::Unverified)],
            UNVERIFIED_LANE_ENTRIES
        );
    }

    #[test]
    fn identical_bytes_collapse_to_one_entry() {
        // Honest resends and cross-hub duplicates must not inflate a batch.
        let q = Queue::new();
        assert!(matches!(
            q.admit(&junk(7), 100, N, MARGIN),
            Admission::Admitted { .. }
        ));
        assert!(matches!(
            q.admit(&junk(7), 100, N, MARGIN),
            Admission::Duplicate { .. }
        ));
        assert_eq!(q.len(), 1);
    }

    #[test]
    fn distinct_bytes_are_distinct_entries() {
        let q = Queue::new();
        assert!(matches!(
            q.admit(&junk(1), 100, N, MARGIN),
            Admission::Admitted { .. }
        ));
        assert!(matches!(
            q.admit(&junk(2), 100, N, MARGIN),
            Admission::Admitted { .. }
        ));
        assert_eq!(q.len(), 2);
    }

    #[test]
    fn an_oversized_payload_is_refused_rather_than_batched() {
        // Batching it would leak its length; the shim must surface this to the
        // wallet rather than fall back to a direct broadcast.
        let q = Queue::new();
        let huge = vec![0u8; MAX_TX_BYTES + 1];
        assert_eq!(
            q.admit(&huge, 100, N, MARGIN),
            Admission::Refused(Refusal::TooLarge)
        );
    }

    #[test]
    fn the_byte_budget_refuses_at_the_door_and_keeps_what_it_admitted() {
        // Never evict an admitted entry: an admission is a promise, and
        // oldest-first eviction would drop exactly the entries nearest expiry.
        let q = Queue::with_capacity(200);
        assert!(matches!(
            q.admit(&junk(1), 100, N, MARGIN),
            Admission::Admitted { .. }
        ));
        assert!(matches!(
            q.admit(&junk(2), 100, N, MARGIN),
            Admission::Admitted { .. }
        ));
        assert!(matches!(
            q.admit(&junk(3), 100, N, MARGIN),
            Admission::Admitted { .. }
        ));
        // Fourth would exceed 200 bytes.
        assert_eq!(
            q.admit(&junk(4), 100, N, MARGIN),
            Admission::Refused(Refusal::Full)
        );
        assert_eq!(
            q.len(),
            3,
            "admitted entries are never evicted to make room"
        );
    }

    #[test]
    fn draining_empties_the_queue_and_releases_the_budget() {
        let q = Queue::with_capacity(200);
        let _ = q.admit(&junk(1), 100, N, MARGIN);
        let _ = q.admit(&junk(2), 100, N, MARGIN);
        let batch = q.drain_shuffled();
        assert_eq!(batch.len(), 2);
        assert!(q.is_empty());
        // The budget came back with them.
        assert!(matches!(
            q.admit(&junk(3), 100, N, MARGIN),
            Admission::Admitted { .. }
        ));
        assert!(matches!(
            q.admit(&junk(4), 100, N, MARGIN),
            Admission::Admitted { .. }
        ));
        assert!(matches!(
            q.admit(&junk(5), 100, N, MARGIN),
            Admission::Admitted { .. }
        ));
    }

    #[test]
    fn requeued_entries_are_held_again_and_charged_to_the_budget_again() {
        // The batch came back unpublished; it must be resident (a flush will
        // offer it again) and it must occupy the bytes it did before, otherwise
        // the budget silently doubles every time an indexer is down.
        let q = Queue::with_capacity(200);
        let _ = q.admit(&junk(1), 100, N, MARGIN);
        let _ = q.admit(&junk(2), 100, N, MARGIN);
        let _ = q.admit(&junk(3), 100, N, MARGIN);
        let (batch, flight) = q.begin_flight(100, None);
        assert!(q.is_empty());

        assert_eq!(flight.requeue(batch, 100, N, MARGIN).held, 3);
        drop(flight);
        assert_eq!(q.len(), 3);
        assert_eq!(
            q.admit(&junk(4), 100, N, MARGIN),
            Admission::Refused(Refusal::Full),
            "requeued bytes count against the budget"
        );

        // And they come out again on the next drain, budget released.
        assert_eq!(q.drain_shuffled().len(), 3);
        assert!(matches!(
            q.admit(&junk(4), 100, N, MARGIN),
            Admission::Admitted { .. }
        ));
    }

    #[test]
    fn a_requeue_never_double_counts_bytes_that_were_resent_meanwhile() {
        // A shim that resent the same bytes during the flush window has an
        // entry resident already; the returning copy is dropped, not stacked.
        let q = Queue::with_capacity(200);
        let _ = q.admit(&junk(1), 100, N, MARGIN);
        let (batch, flight) = q.begin_flight(100, None);
        let _ = q.admit(&junk(1), 100, N, MARGIN);
        assert_eq!(flight.requeue(batch, 100, N, MARGIN).held, 0);
        drop(flight);
        assert_eq!(q.len(), 1);
        // 64 held, so two more 64-byte entries fit under 200 and a third does not.
        let _ = q.admit(&junk(2), 100, N, MARGIN);
        let _ = q.admit(&junk(3), 100, N, MARGIN);
        assert_eq!(q.len(), 3, "only one copy of the resent bytes was charged");
    }

    #[test]
    fn draining_an_empty_queue_is_an_empty_batch_not_a_panic() {
        let q = Queue::new();
        assert!(q.drain_shuffled().is_empty());
    }

    #[test]
    fn the_order_a_batch_comes_out_in_is_not_the_order_it_went_in() {
        // Statistical, and deliberately generous: the point is that SOME
        // shuffling happens, not that a particular permutation appears. With 16
        // entries the chance of the identity permutation is 1/16!, so a run that
        // never permutes across 8 drains means the shuffle is not wired up.
        let mut ever_differed = false;
        for _ in 0..8 {
            let q = Queue::new();
            let inputs: Vec<Vec<u8>> = (0..UNVERIFIED_LANE_ENTRIES as u8).map(junk).collect();
            for input in &inputs {
                let _ = q.admit(input, 100, N, MARGIN);
            }
            let batch = q.drain_shuffled();
            assert_eq!(batch.len(), UNVERIFIED_LANE_ENTRIES);
            let out: Vec<Vec<u8>> = batch.iter().map(|e| e.tx_bytes.to_vec()).collect();
            if out != inputs {
                ever_differed = true;
                break;
            }
        }
        assert!(
            ever_differed,
            "drain_shuffled must not preserve insertion order"
        );
    }

    /// A distinct 64-byte payload per index, as [`junk`].
    fn distinct(seed: u32) -> Vec<u8> {
        admission::tests::unpriced(seed)
    }

    #[test]
    fn a_flood_of_free_junk_fills_only_its_own_lane() {
        // 64-byte payloads cost nothing to forge, and 1024 of them used to shut
        // the whole queue for a window while holding ~64 KiB of a 64 MiB budget.
        // They now fill the unverified lane, and the other lanes stay open.
        let q = Queue::new();
        for i in 0..UNVERIFIED_LANE_ENTRIES {
            assert!(
                admitted(q.admit(&distinct(i as u32), 100, N, MARGIN)),
                "entry {i} fits the unverified lane"
            );
        }
        assert_eq!(
            q.admit(&distinct(u32::MAX), 100, N, MARGIN),
            Admission::Refused(Refusal::Full),
            "past its lane's share the junk is refused"
        );
        assert!(admitted(q.admit(TRANSPARENT_ONLY, 100, N, MARGIN)));
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
        assert_eq!(
            q.len(),
            UNVERIFIED_LANE_ENTRIES + 2,
            "a refusal must not evict: an admission is a promise"
        );
    }

    #[test]
    fn a_draining_queue_refuses_new_work_but_still_yields_what_it_holds() {
        // The shutdown sequence in one test. Everything admitted before the
        // drain must still come out of the final flush; everything offered after
        // it must be refused rather than accepted into a batch that will never
        // be published.
        let q = Queue::new();
        assert!(matches!(
            q.admit(&junk(1), 100, N, MARGIN),
            Admission::Admitted { .. }
        ));
        assert!(matches!(
            q.admit(&junk(2), 100, N, MARGIN),
            Admission::Admitted { .. }
        ));

        q.begin_draining();
        assert!(q.is_draining());

        assert_eq!(
            q.admit(&junk(3), 100, N, MARGIN),
            Admission::Refused(Refusal::Draining),
            "after the drain begins nothing new may be admitted: the flush that \
             is about to run is the last one, and an admission after it is a \
             migration acked to a wallet and then dropped on exit"
        );

        // The two admitted before the drain are still there to be published.
        let batch = q.drain_shuffled();
        assert_eq!(
            batch.len(),
            2,
            "draining must not discard what was promised"
        );
    }

    #[test]
    fn an_admission_verifying_across_the_final_drain_is_not_left_behind() {
        // Shutdown flags the drain, then takes the final batch. Run both while
        // an admission sits between its proof check and its insert: it must be
        // refused, because anything inserted now was acked and is never
        // published.
        let verified = std::sync::Arc::new(std::sync::Barrier::new(2));
        let drained = std::sync::Arc::new(std::sync::Barrier::new(2));
        let mut q = Queue::new();
        q.after_verify = Some(Box::new({
            let (verified, drained) = (verified.clone(), drained.clone());
            move || {
                verified.wait();
                drained.wait();
            }
        }));
        let (admission, batch) = std::thread::scope(|s| {
            let admitting = s.spawn(|| q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN));
            verified.wait();
            q.begin_draining();
            let batch = q.drain_shuffled();
            drained.wait();
            (admitting.join().expect("admission thread"), batch)
        });
        assert_eq!(admission, Admission::Refused(Refusal::Draining));
        assert!(batch.is_empty());
        assert_eq!(q.len(), 0, "an entry outlived the final drain");
    }

    #[test]
    fn draining_is_checked_before_every_other_refusal() {
        // Ordering inside `admit` matters for the operator reading the log. A
        // shutting-down hub that reports `too_large` or `expiry_too_tight` sends
        // whoever is debugging it after the transaction instead of the hub.
        let q = Queue::new();
        q.begin_draining();

        let huge = vec![0u8; MAX_TX_BYTES + 1];
        assert_eq!(
            q.admit(&huge, 100, N, MARGIN),
            Admission::Refused(Refusal::Draining),
            "a draining hub says so, whatever else is also wrong with the request"
        );
    }

    #[test]
    fn a_requeue_still_works_while_draining() {
        // The final flush requeues anything it could not get a verdict on, and
        // that path runs entirely inside the drain. Gating it would throw away
        // exactly the entries the ordered shutdown exists to protect.
        let q = Queue::new();
        let _ = q.admit(&junk(1), 100, N, MARGIN);
        let (batch, flight) = q.begin_flight(100, None);
        assert_eq!(batch.len(), 1);

        q.begin_draining();
        assert_eq!(
            flight.requeue(batch, 100, N, MARGIN).held,
            1,
            "a drain closes the door to NEW work, not to work already promised"
        );
        assert_eq!(q.len(), 1);
    }

    #[test]
    fn a_requeue_gives_up_on_an_entry_that_can_no_longer_be_mined() {
        // The bound that makes "retry anything ambiguous" safe rather than
        // reckless. `chain::classify_publish_error` deliberately treats an
        // unrecognised node error as retryable, because dropping a recoverable
        // migration is unrecoverable while retrying a doomed one is cheap. That
        // is only true if the retrying STOPS.
        // Built directly rather than admitted, because every committed fixture
        // has `nExpiryHeight == 0` -- no expiry at all -- and admitting one would
        // make this test pass without exercising the branch it is named for.
        let q = Queue::new();
        let entry = Entry {
            key: payload_hash(&[7; 64]),
            txid: Some("a1".repeat(32)),
            expiry: Some(150),
            tx_bytes: Zeroizing::new(vec![7u8; 64]),
            attempts: 0,
            received_height: 100,
            lane: Lane::Unverified,
            bundle_keys: Vec::new(),
            nullifiers: Vec::new(),
            ironwood_nullifiers: 0..0,
            transparent_outputs: 0,
            has_child: false,
            spends: Vec::new(),
            shielded_cost: 0,
            branch: None,
        };

        // Tip 200 is past the entry's expiry of 150, so no future flush can
        // publish it.
        let (batch, flight) = flown(&q, vec![entry], 100);
        let outcome = flight.requeue(batch, 200, N, MARGIN);
        assert_eq!(
            outcome,
            Requeued {
                dropped_expired: 1,
                ..Requeued::default()
            },
            "an entry that cannot survive its next flush is given up on, not held"
        );
        assert!(q.is_empty());
    }

    #[test]
    fn a_payload_with_no_expiry_is_bounded_by_attempts_instead() {
        // The case expiry cannot bound at all. A payload that does not
        // deserialize has no expiry -- correctly, since "no expiry" means "never
        // expires" -- so nothing about the chain will ever retire it. Without a
        // count it would be re-offered to the network for the life of the
        // process, and every re-offer is another emission on a throttled lane
        // and another timing signal about one transaction.
        let q = Queue::new();
        let _ = q.admit(&junk(1), 100, N, MARGIN);

        // Round-trip it through a flight and a requeue until the attempts run
        // out. Each pass is one flush that failed to place it.
        let mut last = Requeued::default();
        for _ in 0..MAX_REQUEUE_ATTEMPTS + 1 {
            let (batch, flight) = q.begin_flight(100, None);
            assert_eq!(batch.len(), 1);
            last = flight.requeue(batch, 100, N, MARGIN);
        }

        assert_eq!(
            last,
            Requeued {
                dropped_exhausted: 1,
                ..Requeued::default()
            },
            "a no-expiry payload must still stop being retried"
        );
        assert!(q.is_empty(), "and it must actually be gone");
    }

    /// The shim's transparent-only fixture with its `nExpiryHeight` set. It
    /// parses, carries no proof, and costs nothing.
    fn expiring_at(expiry: u32) -> Vec<u8> {
        let mut bytes = TRANSPARENT_ONLY.to_vec();
        bytes[16..20].copy_from_slice(&expiry.to_le_bytes());
        bytes
    }

    fn cost(bytes: &[u8]) -> u32 {
        admission::inspect(bytes).shielded_cost
    }

    #[test]
    fn admission_refuses_full_when_the_flush_budget_is_spent() {
        let q = Queue::new().with_lane_budgets(cost(V6_ORCHARD_ONLY), UNVERIFIED_FLUSH_BUDGET);
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
        assert_eq!(
            q.admit(PROVEN_B, 100, N, MARGIN),
            Admission::Refused(Refusal::Full)
        );
        assert_eq!(q.len(), 1);
    }

    #[test]
    fn the_flight_counts_toward_the_budget_until_it_ends() {
        let q = Queue::new().with_lane_budgets(cost(V6_ORCHARD_ONLY), UNVERIFIED_FLUSH_BUDGET);
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
        let (batch, flight) = q.begin_flight(100, None);
        assert_eq!(batch.len(), 1);
        assert_eq!(
            q.admit(PROVEN_B, 100, N, MARGIN),
            Admission::Refused(Refusal::Full)
        );
        drop(flight);
        assert!(admitted(q.admit(PROVEN_B, 100, N, MARGIN)));
    }

    #[test]
    fn a_resend_of_bytes_in_flight_counts_once() {
        // Same bytes share the flight's proofs, so they collapse as a
        // duplicate and the budget stays the one cost already in flight.
        let q = Queue::new().with_lane_budgets(cost(V6_ORCHARD_ONLY), UNVERIFIED_FLUSH_BUDGET);
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
        let published = q
            .lock()
            .entries
            .values()
            .next()
            .and_then(|e| e.txid.clone());
        let (_batch, _flight) = q.begin_flight(100, None);
        assert_eq!(
            q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN),
            Admission::Duplicate { txid: published }
        );
        assert_eq!(
            q.admit(PROVEN_B, 100, N, MARGIN),
            Admission::Refused(Refusal::Full)
        );
    }

    #[test]
    fn re_signing_a_proof_in_flight_buys_no_second_entry() {
        // The flight still holds these proofs: a re-signing collapses onto
        // the published txid and spends no budget.
        let q = Queue::new().with_lane_budgets(cost(V6_ORCHARD_ONLY), UNVERIFIED_FLUSH_BUDGET);
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
        let published = q
            .lock()
            .entries
            .values()
            .next()
            .and_then(|e| e.txid.clone());
        let (_batch, flight) = q.begin_flight(100, None);
        assert_eq!(
            q.admit(PROVEN_A_RESIGNED, 100, N, MARGIN),
            Admission::Duplicate { txid: published }
        );
        assert!(q.is_empty());
        drop(flight);
        assert!(admitted(q.admit(PROVEN_A_RESIGNED, 100, N, MARGIN)));
    }

    #[test]
    fn a_burned_proof_in_flight_is_refused() {
        // The batch is burned while its flight is out: the burn is the answer
        // for every signing, before and after the guard drops.
        for anchor in [false, true] {
            let q = Queue::new();
            assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
            let (batch, flight) = q.begin_flight(100, None);
            if anchor {
                q.burn_anchor(&batch);
            } else {
                q.burn(&batch);
            }
            // With every slot busy, a copy that reaches its proof check is
            // answered `Full`.
            let _held = q
                .verify_slots
                .try_acquire_many(VERIFY_SLOTS as u32)
                .expect("every slot is free");
            let assert_refused = || {
                for copy in [V6_ORCHARD_ONLY, PROVEN_A_RESIGNED, PROVEN_A_BAD_SIG] {
                    assert_eq!(
                        q.admit(copy, 100, N, MARGIN),
                        Admission::Refused(Refusal::Rejected)
                    );
                }
                assert!(q.is_empty());
            };
            assert_refused();
            drop(flight);
            assert_refused();
        }
    }

    #[test]
    fn one_burned_key_outranks_a_held_key() {
        // Two bundles: one burned, one held by another entry.
        let q = Queue::new();
        let keys = admission::inspect(V6_ORCHARD_ONLY).bundle_keys;
        q.lock().insert(Entry {
            key: [7; 32],
            txid: Some("held".into()),
            expiry: None,
            tx_bytes: Zeroizing::new(vec![0; 8]),
            attempts: 0,
            received_height: 100,
            lane: Lane::Proven,
            bundle_keys: vec![keys[1]],
            nullifiers: Vec::new(),
            ironwood_nullifiers: 0..0,
            transparent_outputs: 0,
            has_child: false,
            spends: Vec::new(),
            shielded_cost: 0,
            branch: None,
        });
        q.lock().remember_burn(keys[0]);
        assert_eq!(
            q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN),
            Admission::Refused(Refusal::Rejected)
        );
        assert_eq!(q.len(), 1);
    }

    #[test]
    fn junk_costs_nothing_toward_the_budget() {
        let q = Queue::new().with_lane_budgets(cost(V6_ORCHARD_ONLY), UNVERIFIED_FLUSH_BUDGET);
        for i in 0..UNVERIFIED_LANE_ENTRIES {
            assert!(admitted(q.admit(&distinct(i as u32), 100, N, MARGIN)));
        }
        assert!(admitted(q.admit(TRANSPARENT_ONLY, 100, N, MARGIN)));
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
    }

    #[test]
    fn an_unverified_cost_does_not_spend_the_proven_budget() {
        // A transparent input keeps a bundle out of the proven lane, and the
        // bytes still parse, so they carry the bundle's cost.
        let a = admission::tests::with_transparent_input(V6_ORCHARD_ONLY);
        let b = admission::tests::with_transparent_input(PROVEN_B);
        let q = Queue::new().with_lane_budgets(PROVEN_FLUSH_BUDGET, cost(&a));
        assert!(admitted(q.admit(&a, 100, N, MARGIN)));
        assert_eq!(
            q.admit(&b, 100, N, MARGIN),
            Admission::Refused(Refusal::Full),
            "the unverified budget is spent"
        );
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
    }

    #[test]
    fn a_cost_above_the_budget_is_full_on_an_empty_queue() {
        let q = Queue::new().with_lane_budgets(0, UNVERIFIED_FLUSH_BUDGET);
        assert_eq!(
            q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN),
            Admission::Refused(Refusal::Full)
        );
        assert!(q.is_empty());
    }

    #[test]
    fn dropping_the_flight_guard_frees_the_budget() {
        let q = Queue::new().with_lane_budgets(cost(V6_ORCHARD_ONLY), UNVERIFIED_FLUSH_BUDGET);
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
        {
            let (_batch, _flight) = q.begin_flight(100, None);
            assert!(!q.lock().in_flight.is_empty());
        }
        assert!(q.lock().in_flight.is_empty());
        assert!(admitted(q.admit(PROVEN_B, 100, N, MARGIN)));
    }

    #[test]
    fn an_empty_flight_leaves_the_hold_and_the_budget_alone() {
        let q = Queue::new();
        q.note_hold(90);
        let (batch, _flight) = q.begin_flight(100, None);
        assert!(batch.is_empty());
        assert_eq!(q.hold_from(), Some(90));
        assert!(q.lock().in_flight.is_empty());
    }

    #[test]
    fn admission_judges_expiry_at_the_end_of_the_hold() {
        // Tip 119: the next boundary is 120, so 124 is enough without a hold.
        // A hold from 119 ends at 141, and the deadline is 145.
        let q = Queue::new();
        assert!(admitted(q.admit(&expiring_at(124), 119, N, MARGIN)));
        let q = Queue::new();
        q.note_hold(119);
        assert_eq!(
            q.admit(&expiring_at(144), 119, N, MARGIN),
            Admission::Refused(Refusal::ExpiryTooTight)
        );
        assert!(admitted(q.admit(&expiring_at(145), 119, N, MARGIN)));
    }

    #[test]
    fn admission_rechecks_the_hold_under_the_insert_lock() {
        // The first look sees a hold from 90: the deadline is
        // max(120, 112) + 4 = 124, and 124 passes. A flush stores a hold from
        // 120 while the admission is between its two looks. The second look
        // sees max(120, 142) + 4 = 146, and refuses.
        let verified = std::sync::Arc::new(std::sync::Barrier::new(2));
        let held = std::sync::Arc::new(std::sync::Barrier::new(2));
        let mut q = Queue::new();
        q.after_verify = Some(Box::new({
            let (verified, held) = (verified.clone(), held.clone());
            move || {
                verified.wait();
                held.wait();
            }
        }));
        q.note_hold(90);
        let tx = expiring_at(124);
        let admission = std::thread::scope(|s| {
            let admitting = s.spawn(|| q.admit(&tx, 100, N, MARGIN));
            verified.wait();
            q.note_hold(120);
            held.wait();
            admitting.join().expect("admission thread")
        });
        assert_eq!(admission, Admission::Refused(Refusal::ExpiryTooTight));
        assert!(q.is_empty());
    }

    #[test]
    fn requeue_judges_expiry_at_the_end_of_the_hold_this_relay_starts() {
        // A flush at 119 starts a hold that ends at 141. Expiry 125 survives
        // the boundary at 120 (124) and misses 141 + 4.
        let q = Queue::new();
        assert!(admitted(q.admit(&expiring_at(125), 100, N, MARGIN)));
        let (batch, flight) = q.begin_flight(119, None);
        let out = flight.requeue(batch, 119, N, MARGIN);
        assert_eq!(out.dropped_expired, 1);
        assert!(q.is_empty());
    }

    #[test]
    fn a_draining_requeue_judges_at_the_end_of_the_hold_alone() {
        // Hold from 100 ends at 122. Draining judges there alone, so the
        // deadline is 126. At tip 120 the next boundary is 140 and its
        // deadline is 144, which drops both. These never pass admission at
        // tip 120; they are already out with a flush.
        let q = Queue::new();
        let (batch, flight) = flown(&q, vec![returning(1, 126), returning(2, 125)], 100);
        q.begin_draining();
        let out = flight.requeue(batch, 120, N, MARGIN);
        assert_eq!(out.held, 1);
        assert_eq!(out.dropped_expired, 1);
    }

    /// Hold `entries` as built, then take them in a flight whose hold starts
    /// at `hold_at`, as a flush does.
    fn flown(q: &Queue, entries: Vec<Entry>, hold_at: u32) -> (Vec<Entry>, FlightGuard<'_>) {
        for entry in entries {
            q.hold_unscreened(entry);
        }
        q.begin_flight(hold_at, None)
    }

    fn returning(seed: u8, expiry: u32) -> Entry {
        Entry {
            key: payload_hash(&[seed; 64]),
            txid: None,
            expiry: Some(expiry),
            tx_bytes: Zeroizing::new(vec![seed; 64]),
            attempts: 0,
            received_height: 100,
            lane: Lane::Unverified,
            bundle_keys: Vec::new(),
            nullifiers: Vec::new(),
            ironwood_nullifiers: 0..0,
            transparent_outputs: 0,
            has_child: false,
            spends: Vec::new(),
            shielded_cost: 0,
            branch: None,
        }
    }

    /// A queue that judges the branch on mainnet, with NU7 and NU8 heights.
    fn judging_mainnet() -> (Queue, u32, u32) {
        (
            Queue::new().judging_branch_on(Some(ChainNetwork::Mainnet)),
            activation_heights::mainnet::NU7.0,
            activation_heights::mainnet::NU8.0,
        )
    }

    #[test]
    fn a_requeue_drops_an_entry_signed_for_a_branch_that_has_ended() {
        // The hold of 22 blocks from `nu7 - 23` ends at `nu7 - 1`, later than
        // the boundary at `nu7 - 15`. Block `nu7` uses NU7.
        let (q, nu7, _) = judging_mainnet();
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, nu7 - 25, 10, 10)));
        let (batch, flight) = q.begin_flight(nu7 - 23, None);
        assert_eq!(
            flight.requeue(batch, nu7 - 23, 10, 10),
            Requeued {
                dropped_branch: 1,
                ..Requeued::default()
            }
        );
        assert!(q.is_empty());
        // The property test runs with the branch check off, so this drop is
        // checked here: the indexes and the lane and byte counts are clear,
        // during the flight and after it, and the burn set stays empty.
        assert_eq!(q.lock().well_formed(), Ok(()));
        drop(flight);
        assert_eq!(q.lock().well_formed(), Ok(()));
        assert!(q.lock().burned.keys.is_empty());

        // One block lower the hold ends at `nu7 - 2`. Block `nu7 - 1` uses
        // NU6.3.
        let (q, nu7, _) = judging_mainnet();
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, nu7 - 25, 10, 10)));
        let (batch, flight) = q.begin_flight(nu7 - 24, None);
        assert_eq!(
            flight.requeue(batch, nu7 - 24, 10, 10),
            Requeued {
                held: 1,
                ..Requeued::default()
            }
        );

        // An entry signed for NU8 comes back at a stale observed tip. Block
        // `nu8 - 2` uses NU7, and the entry stays.
        let (q, _, nu8) = judging_mainnet();
        assert!(admitted(q.admit(V7_PROVEN_A, nu8 - 5, 10, 10)));
        let (batch, flight) = q.begin_flight(nu8 - 25, None);
        assert_eq!(
            flight.requeue(batch, nu8 - 25, 10, 10),
            Requeued {
                held: 1,
                ..Requeued::default()
            }
        );

        // An entry that carries no branch stays, as a V4 transaction does.
        let (q, nu7, _) = judging_mainnet();
        let no_branch = Entry {
            expiry: None,
            ..returning(1, 0)
        };
        let (batch, flight) = flown(&q, vec![no_branch], nu7 - 23);
        assert_eq!(
            flight.requeue(batch, nu7 - 23, 10, 10),
            Requeued {
                held: 1,
                ..Requeued::default()
            }
        );
    }

    #[test]
    fn an_ended_branch_is_counted_before_a_passed_expiry() {
        let (q, nu7, _) = judging_mainnet();
        let entry = Entry {
            branch: Some(NetworkUpgrade::Nu6_3),
            ..returning(1, nu7)
        };
        let (batch, flight) = flown(&q, vec![entry], nu7 - 23);
        assert_eq!(
            flight.requeue(batch, nu7 - 23, 10, 10),
            Requeued {
                dropped_branch: 1,
                ..Requeued::default()
            }
        );
    }

    /// An entry signed for NU6.3, with no expiry.
    fn signed_for_nu6_3() -> Entry {
        Entry {
            expiry: None,
            branch: Some(NetworkUpgrade::Nu6_3),
            ..returning(1, 0)
        }
    }

    fn dropped_for_branch() -> Requeued {
        Requeued {
            dropped_branch: 1,
            ..Requeued::default()
        }
    }

    fn held_one() -> Requeued {
        Requeued {
            held: 1,
            ..Requeued::default()
        }
    }

    #[test]
    fn a_requeue_judges_the_branch_at_the_next_boundary_when_it_is_later() {
        // The hold from `nu7 - 100` ended long ago. At interval 1 the next
        // boundary is `tip + 1`. Boundary `nu7 - 1`: block `nu7` uses NU7.
        let (q, nu7, _) = judging_mainnet();
        let (batch, flight) = flown(&q, vec![signed_for_nu6_3()], nu7 - 100);
        assert_eq!(flight.requeue(batch, nu7 - 2, 1, 10), dropped_for_branch());

        // Boundary `nu7 - 2`: block `nu7 - 1` uses NU6.3.
        let (q, nu7, _) = judging_mainnet();
        let (batch, flight) = flown(&q, vec![signed_for_nu6_3()], nu7 - 100);
        assert_eq!(flight.requeue(batch, nu7 - 3, 1, 10), held_one());
    }

    #[test]
    fn a_draining_requeue_judges_the_branch_at_the_end_of_the_hold_alone() {
        // The hold from `nu7 - 24` ends at `nu7 - 2`, where NU6.3 is live.
        // NU7 is at 5 modulo 10, so from tip `nu7 - 5` the next boundary is
        // `nu7 + 5`.
        let (q, nu7, _) = judging_mainnet();
        assert_eq!(next_flush_height(nu7 - 5, 10), nu7 + 5);
        let (batch, flight) = flown(&q, vec![signed_for_nu6_3()], nu7 - 24);
        assert_eq!(flight.requeue(batch, nu7 - 5, 10, 10), dropped_for_branch());

        // Draining judges at the end of the hold alone, and the entry stays
        // for the final flush.
        let (q, nu7, _) = judging_mainnet();
        let (batch, flight) = flown(&q, vec![signed_for_nu6_3()], nu7 - 24);
        q.begin_draining();
        assert_eq!(flight.requeue(batch, nu7 - 5, 10, 10), held_one());
    }

    #[test]
    fn upgrades_activate_in_enum_order_on_each_judged_network() {
        // The requeue rule compares upgrades with `<`.
        for network in [Network::Mainnet, Network::Testnet] {
            let upgrades: Vec<NetworkUpgrade> = branch_network(network)
                .expect("a judged network")
                .activation_list()
                .into_values()
                .collect();
            assert!(upgrades.len() >= 2, "{upgrades:?}");
            assert!(upgrades.windows(2).all(|pair| pair[0] < pair[1]));
        }
    }

    #[test]
    fn an_empty_flush_spends_its_boundary_before_the_second_look() {
        // Tip 119, hold from 90: the first look's deadline is
        // max(120, 112) + 4 = 124. The tip rises to 120 during the proof
        // check. An empty flush spends boundary 120 and does not move the hold. The second look judges at 120, whose next
        // boundary is 140, and 124 misses it.
        let verified = std::sync::Arc::new(std::sync::Barrier::new(2));
        let held = std::sync::Arc::new(std::sync::Barrier::new(2));
        let mut q = Queue::new();
        q.after_verify = Some(Box::new({
            let (verified, held) = (verified.clone(), held.clone());
            move || {
                verified.wait();
                held.wait();
            }
        }));
        q.note_hold(90);
        let tx = expiring_at(124);
        let admission = std::thread::scope(|s| {
            let admitting = s.spawn(|| q.admit(&tx, 119, N, MARGIN));
            verified.wait();
            let (batch, _flight) = q.begin_flight(120, Some(120));
            assert!(batch.is_empty(), "the flush held nothing");
            assert_eq!(
                q.hold_from(),
                Some(90),
                "an empty flush does not move the hold"
            );
            held.wait();
            admitting.join().expect("admission thread")
        });
        assert_eq!(admission, Admission::Refused(Refusal::ExpiryTooTight));
        assert!(q.is_empty());
    }

    #[test]
    fn admission_judges_expiry_from_the_spent_boundary() {
        // Tip 100, boundary 120 spent: the next flush is 140, so the deadline
        // is 144.
        let q = Queue::new();
        q.note_boundary(120);
        assert_eq!(
            q.admit(&expiring_at(143), 100, N, MARGIN),
            Admission::Refused(Refusal::ExpiryTooTight)
        );
        assert!(admitted(q.admit(&expiring_at(144), 100, N, MARGIN)));
    }

    #[test]
    fn set_schedule_is_what_admission_enforces() {
        // A budget of 32 leaves the proven cap at 0. A span of 20 from a hold
        // at 101 ends at 121, so the deadline is 125. The const span of 22
        // would refuse 125, and the const proven cap would still accept the
        // fixture.
        let q = Queue::new();
        q.set_schedule(UNVERIFIED_FLUSH_BUDGET, 20);
        q.note_hold(101);
        assert_eq!(
            q.admit(V6_ORCHARD_ONLY, 101, N, MARGIN),
            Admission::Refused(Refusal::Full)
        );
        assert_eq!(
            q.admit(&expiring_at(124), 101, N, MARGIN),
            Admission::Refused(Refusal::ExpiryTooTight)
        );
        assert!(admitted(q.admit(&expiring_at(125), 101, N, MARGIN)));
    }

    #[test]
    fn drop_expiring_removes_what_misses_the_margin() {
        let q = Queue::new();
        assert!(admitted(q.admit(&expiring_at(124), 100, N, MARGIN)));
        assert!(admitted(q.admit(&junk(1), 100, N, MARGIN)));
        assert_eq!(q.drop_expiring(120, MARGIN), 0);
        assert_eq!(q.drop_expiring(121, MARGIN), 1);
        assert_eq!(q.len(), 1);
    }

    #[test]
    fn a_requeue_within_its_budget_is_still_held() {
        // The other side of the bound: the common case is an indexer that was
        // briefly unreachable, and that entry must survive to the next flush.
        let q = Queue::new();
        let _ = q.admit(&junk(1), 100, N, MARGIN);
        let (batch, flight) = q.begin_flight(100, None);

        let outcome = flight.requeue(batch, 100, N, MARGIN);
        assert_eq!(
            outcome,
            Requeued {
                held: 1,
                ..Requeued::default()
            }
        );
        assert_eq!(q.len(), 1);
    }

    /// The batch in flight holds its bytes, so the queue refills only to the
    /// byte budget and the requeue lands exactly on it.
    #[test]
    fn a_requeue_lands_within_the_byte_budget() {
        let budget = 3 * junk(1).len();
        let q = Queue::with_capacity(budget);
        assert!(admitted(q.admit(&junk(1), 100, N, MARGIN)));
        assert!(admitted(q.admit(&junk(2), 100, N, MARGIN)));
        let (batch, flight) = q.begin_flight(100, None);
        assert!(admitted(q.admit(&junk(3), 100, N, MARGIN)));
        assert_eq!(
            q.admit(&junk(4), 100, N, MARGIN),
            Admission::Refused(Refusal::Full),
            "the bytes in flight count against the budget"
        );
        assert_eq!(flight.requeue(batch, 100, N, MARGIN).held, 2);
        drop(flight);
        assert_eq!(q.lock().bytes, budget);
    }

    /// A resend of bytes in flight takes the place of its own copy, so a lane
    /// full in flight still admits it, and then admits nothing else.
    #[test]
    fn a_resend_of_bytes_in_flight_is_not_charged_twice() {
        let q = Queue::new();
        for i in 0..UNVERIFIED_LANE_ENTRIES as u8 {
            assert!(admitted(q.admit(&junk(i), 100, N, MARGIN)));
        }
        let (batch, flight) = q.begin_flight(100, None);
        assert!(admitted(q.admit(&junk(0), 100, N, MARGIN)));
        assert!(admitted(q.admit(&junk(1), 100, N, MARGIN)));
        assert_eq!(
            q.admit(&junk(0xfe), 100, N, MARGIN),
            Admission::Refused(Refusal::Full)
        );
        flight.requeue(batch, 100, N, MARGIN);
        drop(flight);
        assert_eq!(q.len(), UNVERIFIED_LANE_ENTRIES);
    }

    /// Mainnet's busiest 60-block window from 3,701,100 to 3,708,779.
    #[test]
    fn the_busiest_measured_window_fits_the_transparent_lane() {
        const BUSIEST_WINDOW: u64 = 282;
        let q = Queue::new();
        for value in 0..BUSIEST_WINDOW {
            assert!(
                admitted(q.admit(&second_leg(V6_ORCHARD_ONLY, value), 100, N, MARGIN)),
                "spend {value} of {BUSIEST_WINDOW}"
            );
        }
        assert_eq!(
            q.lock().lanes[lane_index(Lane::Transparent)],
            BUSIEST_WINDOW as usize
        );
    }

    /// Free junk admitted while a batch is out, and the batch put back, stay
    /// within every lane cap, so the proven lane keeps its room.
    #[test]
    fn requeued_junk_stays_within_the_lane_caps() {
        let q = Queue::new();
        let (mut leg, mut seed) = (1u64, 0u32);
        for _ in 0..10 {
            let (batch, flight) = q.begin_flight(100, None);
            while admitted(q.admit(&second_leg(V6_ORCHARD_ONLY, leg), 100, N, MARGIN)) {
                leg += 1;
            }
            leg += 1;
            loop {
                let junk = admission::tests::unpriced(seed);
                seed += 1;
                if !admitted(q.admit(&junk, 100, N, MARGIN)) {
                    break;
                }
            }
            flight.requeue(batch, 100, N, MARGIN);
            drop(flight);
            let lanes = q.lock().lanes;
            assert!(
                lanes[lane_index(Lane::Transparent)] <= TRANSPARENT_LANE_ENTRIES,
                "{lanes:?}"
            );
            assert!(
                lanes[lane_index(Lane::Unverified)] <= UNVERIFIED_LANE_ENTRIES,
                "{lanes:?}"
            );
        }
        assert!(admitted(q.admit(PROVEN_B, 100, N, MARGIN)));
    }
}

/// A state-machine property test of the queue's indexes and its screen.
///
/// Each case draws a universe of six payloads. A payload hash is the `sha256`
/// of its bytes, and fixes the content. Bundle keys come from a pool of six and
/// nullifiers from a pool of four, so re-signings (a shared bundle key) and
/// re-proofs (a shared nullifier) are common. The case then runs up to 64
/// operations on [`Inner`]: those of admission, of `batcher::flush`, and of
/// `Queue::drain_shuffled` and `Queue::drop_expiring`. Admissions, burns,
/// requeues and further flushes fall anywhere in a flight; a flush during a
/// flight takes nothing. A requeue offers any entries outside the queue:
/// drained or flown, from the open flight or an earlier one, and only the
/// open flight's come back, through its own guard. A requeue may alter a
/// bundle key or a nullifier of what it offers, and an altered entry does not
/// come back. The requeue counts every entry that either rule drops. After
/// every operation, [`Inner::well_formed`] holds. On every candidate, the
/// screen answers as a scan of the entries, the flight and the burns says it
/// must.
/// `PROPTEST_CASES` overrides the case count.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod state_machine {
    use super::*;
    use proptest::collection::{btree_set, vec};
    use proptest::prelude::*;
    use proptest::test_runner::TestRunner;
    use std::cell::RefCell;
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::LazyLock;

    const CASES: u32 = 4096;
    const PAYLOADS: usize = 6;
    const BUNDLE_KEYS: usize = 6;
    const NULLIFIERS: usize = 4;
    const TIP: u32 = 100;
    const INTERVAL: u32 = 10;
    const MARGIN: u32 = 2;

    /// A requeue offered an entry from outside the open flight that spends
    /// the note of an unreleased flight entry, and that every other check of
    /// the requeue passes.
    const GAP: &str = "a requeue refused an entry that spends a flight entry's note";
    /// A requeue offered a flight entry while a resident held one of its
    /// bundle keys or notes.
    const MET: &str = "a requeue met a flight entry whose key or note a resident holds";
    /// A flush began during a flight while the queue held an entry whose
    /// payload is in that flight.
    const RESENT: &str = "a flush during a flight left a resend of its bytes in the queue";
    /// The guard of a refused flush offered back an entry of the open flight.
    const REFUSED: &str = "a refused flush's guard offered an entry of the open flight";
    /// A requeue offered an altered entry of its own flight that every other
    /// check of the requeue passes.
    const ALTERED: &str = "a requeue refused an altered entry";

    fn key(pool: u8, index: usize) -> [u8; 32] {
        let mut key = [0; 32];
        key[0] = pool;
        key[31] = u8::try_from(index).unwrap();
        key
    }

    fn tx_bytes(p: usize) -> Vec<u8> {
        vec![u8::try_from(p).unwrap(); 64 + p]
    }

    static PAYLOAD_KEYS: LazyLock<[[u8; 32]; PAYLOADS]> =
        LazyLock::new(|| std::array::from_fn(|p| payload_hash(&tx_bytes(p))));

    fn payload_key(p: usize) -> [u8; 32] {
        PAYLOAD_KEYS[p]
    }

    fn bundle_key(b: usize) -> [u8; 32] {
        key(b'b', b)
    }

    fn nullifier(n: usize) -> [u8; 32] {
        key(b'n', n)
    }

    fn payload_of(key: &[u8; 32]) -> usize {
        PAYLOAD_KEYS
            .iter()
            .position(|payload| payload == key)
            .expect("not a payload hash")
    }

    #[derive(Clone, Debug)]
    enum Kind {
        /// Proofs to verify, by bundle key.
        Verified(BTreeSet<usize>),
        Transparent,
        Unverified,
    }

    #[derive(Clone, Debug)]
    struct Payload {
        kind: Kind,
        expiry: Option<u32>,
    }

    #[derive(Clone, Debug)]
    struct Universe {
        /// The nullifiers each bundle key's proof spends.
        proofs: Vec<BTreeSet<usize>>,
        payloads: Vec<Payload>,
    }

    impl Universe {
        fn bundle_keys(&self, p: usize) -> BTreeSet<usize> {
            match &self.payloads[p].kind {
                Kind::Verified(keys) => keys.clone(),
                Kind::Transparent | Kind::Unverified => BTreeSet::new(),
            }
        }

        fn needs_proof(&self, p: usize) -> bool {
            matches!(self.payloads[p].kind, Kind::Verified(_))
        }

        fn nullifiers(&self, p: usize) -> BTreeSet<usize> {
            self.bundle_keys(p)
                .iter()
                .flat_map(|b| self.proofs[*b].iter().copied())
                .collect()
        }

        fn txid(&self, p: usize) -> Option<String> {
            Some(format!("{p:064x}"))
        }

        /// What `admission::inspect` would read of the payload. Its
        /// nullifiers are spread over the three pools.
        fn inspect(&self, p: usize) -> Inspected {
            let lane = match self.payloads[p].kind {
                Kind::Verified(_) => Lane::Proven,
                Kind::Transparent => Lane::Transparent,
                Kind::Unverified => Lane::Unverified,
            };
            let mut inspected = Inspected::for_test(lane, self.needs_proof(p));
            inspected.txid = self.txid(p);
            inspected.expiry = self.payloads[p].expiry;
            inspected.bundle_keys = self.bundle_keys(p).into_iter().map(bundle_key).collect();
            for n in self.nullifiers(p) {
                match n % 3 {
                    0 => &mut inspected.orchard_nullifiers,
                    1 => &mut inspected.ironwood_nullifiers,
                    _ => &mut inspected.sapling_nullifiers,
                }
                .push(nullifier(n));
            }
            inspected.shielded_cost = u32::from(self.needs_proof(p));
            inspected
        }
    }

    fn universe() -> impl Strategy<Value = Universe> {
        let proof = btree_set(0..NULLIFIERS, 0..=2);
        let kind = prop_oneof![
            3 => btree_set(0..BUNDLE_KEYS, 1..=2).prop_map(Kind::Verified),
            1 => Just(Kind::Transparent),
            1 => Just(Kind::Unverified),
        ];
        // Tight is refused at the door; soon expires on a requeue after the
        // tip moves; far survives both.
        let expiry = prop_oneof![
            Just(None),
            Just(Some(TIP + 5)),
            Just(Some(TIP + 40)),
            Just(Some(TIP + 1000)),
        ];
        let payload = (kind, expiry).prop_map(|(kind, expiry)| Payload { kind, expiry });
        (vec(proof, BUNDLE_KEYS), vec(payload, PAYLOADS))
            .prop_map(|(proofs, payloads)| Universe { proofs, payloads })
    }

    /// One change to an entry outside the queue that keeps its key. A bundle
    /// key or nullifier the entry has is removed, and one it lacks is added.
    #[derive(Clone, Copy, Debug)]
    enum Alter {
        BundleKey(usize),
        Nullifier(usize),
    }

    impl Alter {
        fn apply(self, entry: &mut Entry) {
            fn toggle(keys: &mut Vec<[u8; 32]>, key: [u8; 32]) {
                match keys.iter().position(|had| *had == key) {
                    Some(i) => {
                        keys.remove(i);
                    }
                    None => keys.push(key),
                }
            }
            match self {
                Self::BundleKey(b) => toggle(&mut entry.bundle_keys, bundle_key(b)),
                Self::Nullifier(n) => toggle(&mut entry.nullifiers, nullifier(n)),
            }
        }
    }

    #[derive(Clone, Debug)]
    enum Op {
        /// `Inner::screen`, then `Inner::hold` if the screen placed it: the
        /// second look of `Queue::admit`.
        Admit(usize),
        /// `Inner::remove`, as `Queue::drop_expiring` calls it.
        Remove(usize),
        /// `Inner::drain`, as `Queue::drain_shuffled` calls it. The entries
        /// wait outside the queue beside a flight's.
        Drain,
        /// `Inner::begin_flight`. During a flight it takes nothing.
        BeginFlight,
        /// `Queue::burn` on one entry outside the queue.
        Burn(usize),
        /// `Queue::burn_anchor` on one entry outside the queue.
        BurnAnchor(usize),
        /// `Inner::requeue`, the body of `FlightGuard::requeue`, on the
        /// entries outside the queue that `mask` picks, each with `alter`
        /// applied. `refused` calls it on the guard of the last flush that a
        /// flight refused, if there is one.
        Requeue {
            mask: u8,
            tip: u32,
            draining: bool,
            refused: bool,
            alter: Option<Alter>,
        },
        /// The flight guard drops. The entries outside the queue stay, as a
        /// `Vec<Entry>` can outlive its guard.
        EndFlight,
        /// `Inner::end_flight` for the last flush that a flight refused.
        EndRefused,
        /// `Inner::remember_burn` on any payload hash or bundle key.
        RememberBurn([u8; 32]),
        /// `Inner::release_notes` on one payload in flight.
        ReleaseNotes(usize),
    }

    fn op() -> impl Strategy<Value = Op> {
        let burnable = prop_oneof![
            (0..PAYLOADS).prop_map(payload_key),
            (0..BUNDLE_KEYS).prop_map(bundle_key),
        ];
        let alter = prop_oneof![
            (0..BUNDLE_KEYS).prop_map(Alter::BundleKey),
            (0..NULLIFIERS).prop_map(Alter::Nullifier),
        ];
        prop_oneof![
            6 => (0..PAYLOADS).prop_map(Op::Admit),
            1 => (0..PAYLOADS).prop_map(Op::Remove),
            2 => Just(Op::Drain),
            3 => Just(Op::BeginFlight),
            1 => (0..8usize).prop_map(Op::Burn),
            1 => (0..8usize).prop_map(Op::BurnAnchor),
            4 => (
                any::<u8>(),
                prop_oneof![Just(TIP), Just(TIP + 30)],
                any::<bool>(),
                prop_oneof![3 => Just(false), 1 => Just(true)],
                prop_oneof![3 => Just(None), 1 => alter.prop_map(Some)],
            )
                .prop_map(|(mask, tip, draining, refused, alter)| Op::Requeue {
                    mask,
                    tip,
                    draining,
                    refused,
                    alter,
                }),
            2 => Just(Op::EndFlight),
            1 => Just(Op::EndRefused),
            1 => burnable.prop_map(Op::RememberBurn),
            2 => (0..PAYLOADS).prop_map(Op::ReleaseNotes),
        ]
    }

    /// Which screen rule decides a candidate, by a scan of the entries, the
    /// flight and the burns, in the screen's order.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum Rule {
        /// The payload hash is resident: `Duplicate`.
        HeldPayload,
        /// The payload hash or a bundle key is burned: `Rejected`.
        BurnedKey,
        /// A resident entry holds a bundle key: `Duplicate`.
        HeldBundleKey,
        /// Only the flight holds a bundle key: `Duplicate`.
        FlownBundleKey,
        /// A resident verified entry spends a nullifier: `Rejected`.
        HeldNote,
        /// Only an unreleased flight entry spends a nullifier: `Rejected`.
        FlownNote,
        /// None of these: admitted, or refused for expiry or room.
        Other,
    }

    struct Model {
        universe: Universe,
        inner: Inner,
        /// The entries outside the queue: what `begin_flight` and `drain`
        /// returned, less what a burn or requeue took.
        batch: Vec<Entry>,
        /// The flight's payloads, and whether a burn released its notes.
        flight: BTreeMap<usize, bool>,
        /// The id that the flight guard carries, from the last
        /// `begin_flight` that no flight refused; 0 before the first.
        guard: u64,
        /// The id that the guard of the last refused `begin_flight` carries.
        refused: Option<u64>,
        /// Every key passed to `remember_burn`.
        burned: BTreeSet<[u8; 32]>,
        /// How often each rule decided, and each other state the test must
        /// reach.
        seen: BTreeMap<String, usize>,
    }

    impl Model {
        fn new(universe: Universe) -> Self {
            Self {
                universe,
                inner: Queue::new().inner.into_inner().unwrap(),
                batch: Vec::new(),
                flight: BTreeMap::new(),
                guard: 0,
                refused: None,
                burned: BTreeSet::new(),
                seen: BTreeMap::new(),
            }
        }

        fn saw(&mut self, what: impl Into<String>) {
            *self.seen.entry(what.into()).or_default() += 1;
        }

        fn resident(&self) -> BTreeSet<usize> {
            self.inner.entries.keys().map(payload_of).collect()
        }

        fn rule(&self, p: usize) -> (Rule, BTreeSet<Option<String>>) {
            let u = &self.universe;
            let resident = self.resident();
            if resident.contains(&p) {
                return (Rule::HeldPayload, BTreeSet::from([u.txid(p)]));
            }
            let burned = self.burned.contains(&payload_key(p))
                || u.bundle_keys(p)
                    .iter()
                    .any(|b| self.burned.contains(&bundle_key(*b)));
            if burned {
                return (Rule::BurnedKey, BTreeSet::new());
            }
            // The screen answers for the first held bundle key, in the
            // candidate's order. A resident holder is looked up first.
            for b in u.bundle_keys(p) {
                let held: BTreeSet<_> = resident
                    .iter()
                    .filter(|q| u.bundle_keys(**q).contains(&b))
                    .map(|q| u.txid(*q))
                    .collect();
                if !held.is_empty() {
                    return (Rule::HeldBundleKey, held);
                }
                let flown: BTreeSet<_> = self
                    .flight
                    .keys()
                    .filter(|q| u.bundle_keys(**q).contains(&b))
                    .map(|q| u.txid(*q))
                    .collect();
                if !flown.is_empty() {
                    return (Rule::FlownBundleKey, flown);
                }
            }
            if u.needs_proof(p) {
                let notes = u.nullifiers(p);
                let spent_by = |q: &usize| !u.nullifiers(*q).is_disjoint(&notes);
                if resident.iter().any(spent_by) {
                    return (Rule::HeldNote, BTreeSet::new());
                }
                if self
                    .flight
                    .iter()
                    .any(|(q, released)| !released && spent_by(q))
                {
                    return (Rule::FlownNote, BTreeSet::new());
                }
            }
            (Rule::Other, BTreeSet::new())
        }

        fn admit(&mut self, p: usize) -> Result<(), TestCaseError> {
            let key = payload_key(p);
            let inspected = self.universe.inspect(p);
            let tx_bytes = tx_bytes(p);
            let (rule, txids) = self.rule(p);
            let screened = self.inner.screen(
                &key,
                &inspected,
                tx_bytes.len(),
                MAX_QUEUE_BYTES,
                TIP,
                INTERVAL,
                MARGIN,
            );
            let answered = match rule {
                Rule::HeldPayload | Rule::HeldBundleKey | Rule::FlownBundleKey => matches!(
                    &screened,
                    Err(Admission::Duplicate { txid }) if txids.contains(txid)
                ),
                Rule::BurnedKey | Rule::HeldNote | Rule::FlownNote => {
                    matches!(screened, Err(Admission::Refused(Refusal::Rejected)))
                }
                Rule::Other => !matches!(
                    screened,
                    Err(Admission::Duplicate { .. } | Admission::Refused(Refusal::Rejected))
                ),
            };
            prop_assert!(
                answered,
                "payload {p} under {rule:?} was screened {screened:?}"
            );
            self.saw(format!("rule {rule:?}"));
            if let Ok(placed) = screened {
                self.saw("admitted");
                self.inner.hold(key, inspected, &tx_bytes, TIP, placed);
            }
            Ok(())
        }

        /// Whether an unreleased in-flight entry spends one of `entry`'s
        /// notes.
        fn spends_flown_note(&self, entry: &Entry) -> bool {
            self.inner.in_flight.values().any(|flight| {
                !flight.released
                    && flight
                        .nullifiers
                        .iter()
                        .any(|nullifier| entry.nullifiers.contains(nullifier))
            })
        }

        fn take(&mut self, i: usize) -> Option<Entry> {
            (!self.batch.is_empty()).then(|| self.batch.remove(i % self.batch.len()))
        }

        fn remember_burn(&mut self, key: [u8; 32]) {
            let before = self.inner.entries.len();
            self.inner.remember_burn(key);
            self.burned.insert(key);
            if self.inner.entries.len() < before {
                self.saw("a burn removed a resident entry");
            }
        }

        fn release_notes(&mut self, key: [u8; 32]) {
            self.inner.release_notes(&key);
            if let Some(released) = self.flight.get_mut(&payload_of(&key)) {
                *released = true;
            }
        }

        fn apply(&mut self, op: &Op) -> Result<(), TestCaseError> {
            match *op {
                Op::Admit(p) => self.admit(p)?,
                Op::Remove(p) => {
                    self.inner.remove(&payload_key(p));
                }
                // A drained batch and a flight wait together. Before requeue
                // was narrowed, this test found a gap: Admit(P0), Drain,
                // Admit(P1) with P1 a re-proof of P0's note, BeginFlight,
                // Requeue(P0). `holds_any` reads resident holders only, so
                // the requeue held the note a second time beside the
                // unreleased flight entry. That path is closed:
                // `Inner::requeue` takes back only entries of the open flight,
                // and `FlightGuard::requeue` is the one way to call it.
                Op::Drain => {
                    let drained = self.inner.drain();
                    self.batch.extend(drained);
                }
                Op::BeginFlight => {
                    let boundary = next_flush_height(TIP, INTERVAL);
                    let before = self.resident();
                    let (batch, guard) = self.inner.begin_flight(TIP, Some(boundary));
                    if !self.flight.is_empty() {
                        prop_assert!(batch.is_empty(), "a flush during a flight took entries");
                        prop_assert_eq!(self.resident(), before.clone());
                        self.refused = Some(guard);
                        if before.iter().any(|p| self.flight.contains_key(p)) {
                            self.saw(RESENT);
                        }
                    } else {
                        self.guard = guard;
                        self.flight = batch
                            .iter()
                            .map(|entry| (payload_of(&entry.key), false))
                            .collect();
                        self.batch.extend(batch);
                    }
                }
                Op::Burn(i) => {
                    if let Some(entry) = self.take(i) {
                        self.inner.forget_anchor(&entry);
                        for bundle_key in &entry.bundle_keys {
                            self.remember_burn(*bundle_key);
                        }
                        self.release_notes(entry.key);
                    }
                }
                Op::BurnAnchor(i) => {
                    if let Some(entry) = self.take(i) {
                        self.inner.forget_anchor(&entry);
                        for key in anchor_keys(&entry) {
                            self.remember_burn(key);
                        }
                        self.release_notes(entry.key);
                    }
                }
                Op::Requeue {
                    mask,
                    tip,
                    draining,
                    refused,
                    alter,
                } => {
                    let guard = match self.refused {
                        Some(id) if refused => id,
                        _ => self.guard,
                    };
                    let (back, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.batch)
                        .into_iter()
                        .enumerate()
                        .partition(|(i, _)| *i < 8 && mask & (1 << i) != 0);
                    self.batch = kept.into_iter().map(|(_, entry)| entry).collect();
                    let mut back: Vec<Entry> = back.into_iter().map(|(_, entry)| entry).collect();
                    if let Some(alter) = alter {
                        back.iter_mut().for_each(|entry| alter.apply(entry));
                    }
                    for entry in &back {
                        let resident = self.inner.entries.contains_key(&entry.key);
                        let held = !resident && self.inner.holds_any(entry);
                        let burned = anchor_keys(entry)
                            .iter()
                            .any(|key| self.inner.burned.contains(key));
                        if self.inner.flies_in(&entry.key, guard) {
                            if alter.is_some() {
                                if !resident && !held && !burned {
                                    self.saw(ALTERED);
                                }
                            } else if held {
                                self.saw(MET);
                            }
                        } else if self.inner.flies_in(&entry.key, self.guard) {
                            self.saw(REFUSED);
                        } else if alter.is_none()
                            && !resident
                            && !held
                            && !burned
                            && self.spends_flown_note(entry)
                        {
                            self.saw(GAP);
                        }
                    }
                    let foreign = back
                        .iter()
                        .filter(|entry| {
                            alter.is_some()
                                || guard != self.guard
                                || !self.flight.contains_key(&payload_of(&entry.key))
                        })
                        .count();
                    let before = self.resident();
                    let out = self
                        .inner
                        .requeue(guard, back, tip, INTERVAL, MARGIN, draining);
                    prop_assert_eq!(out.dropped_foreign, foreign);
                    let after = self.resident();
                    for p in after.difference(&before) {
                        prop_assert!(
                            alter.is_none(),
                            "a requeue put back payload {p} with {alter:?}"
                        );
                        prop_assert!(
                            guard == self.guard && self.flight.contains_key(p),
                            "guard {guard} put back payload {p}, which is not in its flight"
                        );
                        self.saw("a requeue put back an entry of an open flight");
                    }
                }
                Op::EndFlight => {
                    self.inner.end_flight(self.guard);
                    self.flight.clear();
                }
                Op::EndRefused => {
                    if let Some(id) = self.refused {
                        self.inner.end_flight(id);
                    }
                }
                Op::RememberBurn(key) => self.remember_burn(key),
                Op::ReleaseNotes(i) => {
                    let flown = self.flight.keys().copied().cycle().nth(i);
                    if let Some(p) = flown {
                        self.release_notes(payload_key(p));
                    }
                }
            }
            Ok(())
        }

        /// After every operation: the invariant, and the records against
        /// the universe.
        fn check(&self) -> Result<(), TestCaseError> {
            let u = &self.universe;
            self.inner.well_formed().map_err(TestCaseError::fail)?;
            let keys = |keys: &[[u8; 32]]| keys.iter().copied().collect::<BTreeSet<_>>();
            let notes = |p: usize| -> BTreeSet<[u8; 32]> {
                if u.needs_proof(p) {
                    u.nullifiers(p).into_iter().map(nullifier).collect()
                } else {
                    BTreeSet::new()
                }
            };
            // A resident entry holds its payload's keys if it is verified.
            for entry in self.inner.entries.values() {
                let p = payload_of(&entry.key);
                let bundle_keys: BTreeSet<_> =
                    u.bundle_keys(p).into_iter().map(bundle_key).collect();
                prop_assert_eq!(&*entry.tx_bytes, &tx_bytes(p));
                prop_assert_eq!(keys(&entry.bundle_keys), bundle_keys);
                prop_assert_eq!(keys(&entry.nullifiers), notes(p));
            }
            // One flight record per payload of the flight, with its notes,
            // released once a burn judges it.
            let flown: BTreeSet<usize> = self.inner.in_flight.keys().map(payload_of).collect();
            let planned: BTreeSet<usize> = self.flight.keys().copied().collect();
            prop_assert_eq!(flown, planned);
            for (p, released) in &self.flight {
                let record = &self.inner.in_flight[&payload_key(*p)];
                prop_assert_eq!(record.flight, self.guard);
                prop_assert_eq!(record.released, *released);
                prop_assert_eq!(keys(&record.nullifiers), notes(*p));
            }
            for key in &self.burned {
                prop_assert!(self.inner.burned.contains(key), "a burn was forgotten");
            }
            Ok(())
        }
    }

    #[test]
    fn every_operation_keeps_the_indexes_and_the_screen_rules() {
        // As `proptest!` sets it: a failing case is kept in
        // `hub/proptest-regressions/` and runs first the next time.
        let config = ProptestConfig {
            cases: std::env::var("PROPTEST_CASES")
                .ok()
                .and_then(|cases| cases.parse().ok())
                .unwrap_or(CASES),
            source_file: Some(file!()),
            ..ProptestConfig::default()
        };
        let cases = config.cases;
        let seen = RefCell::new(BTreeMap::<String, usize>::new());
        let result =
            TestRunner::new(config).run(&(universe(), vec(op(), 1..=64)), |(universe, ops)| {
                let mut model = Model::new(universe);
                for op in &ops {
                    model.apply(op)?;
                    model.check()?;
                }
                for (what, count) in model.seen {
                    *seen.borrow_mut().entry(what).or_default() += count;
                }
                Ok(())
            });
        if let Err(failure) = result {
            panic!("{failure}");
        }
        let seen = seen.into_inner();
        println!("{cases} cases: {seen:#?}");
        // Each rule decided, and the cases reached the states that matter.
        let mut want: Vec<String> = [
            Rule::HeldPayload,
            Rule::BurnedKey,
            Rule::HeldBundleKey,
            Rule::FlownBundleKey,
            Rule::HeldNote,
            Rule::FlownNote,
            Rule::Other,
        ]
        .iter()
        .map(|rule| format!("rule {rule:?}"))
        .collect();
        want.extend(
            [
                "admitted",
                "a burn removed a resident entry",
                "a requeue put back an entry of an open flight",
                GAP,
                RESENT,
                REFUSED,
                ALTERED,
            ]
            .map(String::from),
        );
        for what in want {
            assert!(
                seen.get(&what).is_some_and(|n| *n > 0),
                "never seen: {what}"
            );
        }
    }

    /// Two requeues, each in a universe where payloads 0 and 1 spend one note
    /// under bundle keys of their own:
    /// - [`GAP`], the sequence in the comment in `Model::apply`. The flight
    ///   check refuses the drained P0.
    /// - [`MET`], which the random cases reach a few times a run: a flight
    ///   entry's notes released with no burn, and a re-proof admitted
    ///   meanwhile. `holds_any` refuses P0. In production only a burn
    ///   releases notes, and a burned entry is not requeued.
    #[test]
    fn the_rare_requeues_put_back_nothing() {
        let universe = Universe {
            proofs: vec![BTreeSet::from([0]), BTreeSet::from([0])],
            payloads: [0, 1]
                .map(|b| Payload {
                    kind: Kind::Verified(BTreeSet::from([b])),
                    expiry: None,
                })
                .to_vec(),
        };
        let requeue_first = Op::Requeue {
            mask: 1,
            tip: TIP,
            draining: false,
            refused: false,
            alter: None,
        };
        let cases = [
            (
                GAP,
                [Op::Admit(0), Op::Drain, Op::Admit(1), Op::BeginFlight],
            ),
            (
                MET,
                [
                    Op::Admit(0),
                    Op::BeginFlight,
                    Op::ReleaseNotes(0),
                    Op::Admit(1),
                ],
            ),
        ];
        for (what, ops) in cases {
            let mut model = Model::new(universe.clone());
            for op in ops.iter().chain([&requeue_first]) {
                model.apply(op).unwrap();
                model.check().unwrap();
            }
            assert_eq!(model.seen.get(what), Some(&1), "{what}");
            assert!(!model.resident().contains(&0), "{what}");
        }
    }
}

/// Kani proof harnesses for the queue's saturating arithmetic. Run with
/// `cargo kani --lib -Z stubbing` from `hub`. Each one checks that a comparison
/// made on saturated `u32` values decides as the same arithmetic in `u64` does,
/// for every input within its stated bound.
#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use std::sync::PoisonError;

    /// `flush_at`, for every tip, hold, spent boundary and mode, at interval
    /// `n`, is the schedule computed in `u64` and clamped to `u32::MAX`: the
    /// next multiple of `n` above the floor (the tip, raised to the spent
    /// boundary), or the hold's end if that is later; while draining, the
    /// hold's end alone.
    ///
    /// Then `survives_flush_at` on it decides as `expiry >= schedule +
    /// margin` in `u64` does, except for one input: an expiry of `u32::MAX`
    /// against a schedule plus margin past `u32::MAX`, which the saturated
    /// sum admits and the wide sum refuses.
    ///
    /// The interval is fixed per harness: a symbolic divisor is beyond what
    /// the solver finishes here.
    fn check_flush_at(n: u32) {
        // Not through `set_schedule`: a lock calls into pthreads on macOS,
        // which Kani does not model. `flush_at` reads only these fields.
        let mut queue = Queue::new();
        let q = queue
            .inner
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        q.hold_span = kani::any();
        q.hold_from = kani::any();
        q.spent_boundary = kani::any();
        let tip: u32 = kani::any();
        let draining: bool = kani::any();

        let at = q.flush_at(tip, n, draining);

        // The schedule in u64: the next multiple of `n` above the floor, or
        // the hold's end if later; while draining, the hold's end alone.
        // `n` is a constant, so the u64 division and product stay cheap.
        let wide = u64::from;
        let max = wide(u32::MAX);
        let floor = q.spent_boundary.map_or(tip, |boundary| tip.max(boundary));
        let next = (wide(floor) / wide(n) + 1) * wide(n);
        let hold = q.hold_from.map(|from| wide(from) + wide(q.hold_span));
        let exact = match hold {
            None => next,
            Some(until) if draining => until,
            Some(until) => next.max(until),
        };
        assert_eq!(
            wide(at),
            exact.min(max),
            "flush_at is not the u64 schedule, clamped"
        );
        if !draining {
            assert!(
                at > floor || at == u32::MAX,
                "a flush at or below the floor"
            );
        }
        if let Some(until) = hold {
            assert!(wide(at) >= until.min(max), "a flush before the hold ends");
        }
        kani::cover!(
            n == 1 || (!draining && hold == Some(exact) && exact % wide(n) != 0),
            "the hold's end, off the cadence"
        );
        kani::cover!(exact > max, "the schedule saturates");

        let expiry: u32 = kani::any();
        let margin: u32 = kani::any();
        let saturated = survives_flush_at(Some(expiry), at, margin);
        let exactly = wide(expiry) >= exact + wide(margin);
        assert!(
            saturated == exactly || (expiry == u32::MAX && exact + wide(margin) > max),
            "survives_flush_at disagrees with u64 outside the one known input"
        );
        kani::cover!(saturated != exactly, "the expiry u32::MAX disagreement");
        kani::cover!(saturated && exactly, "survives");
        kani::cover!(!saturated && !exactly, "expires");
        // The queue's drop is not what this proof is about.
        std::mem::forget(queue);
    }

    /// [`check_flush_at`] at the shipped interval, which does not divide 2^32.
    #[kani::proof]
    #[kani::stub(std::hash::RandomState::new, crate::kani_stubs::fixed_random_state)]
    fn flush_at_at_the_shipped_interval() {
        check_flush_at(crate::batcher::FLUSH_INTERVAL_BLOCKS);
    }

    /// [`check_flush_at`] at an interval that divides 2^32, so the boundary
    /// past the last one is exactly 2^32.
    #[kani::proof]
    #[kani::stub(std::hash::RandomState::new, crate::kani_stubs::fixed_random_state)]
    fn flush_at_at_an_interval_dividing_2_32() {
        check_flush_at(64);
    }

    /// [`check_flush_at`] at interval 1, where every height is a boundary.
    #[kani::proof]
    #[kani::stub(std::hash::RandomState::new, crate::kani_stubs::fixed_random_state)]
    fn flush_at_at_interval_one() {
        check_flush_at(1);
    }
}
