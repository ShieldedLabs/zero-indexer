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
//! * **A parse failure is never a refusal (#5, amended 2026-10-28).** The
//!   rule dates from a shim that diverted what it could not read. The shim
//!   now refuses those bytes; the hub rule stays. Unparseable payloads are
//!   queued with `expiry = None` and published, in the small unverified lane.
//!   The amendment: a submission that touches Orchard or Sapling must carry
//!   proofs that verify ([`crate::admission`]), so junk costs its sender a
//!   proof. The node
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
//!   the end of that hold.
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

use std::collections::VecDeque;
#[cfg(not(kani))]
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

#[cfg(not(kani))]
use hashlink::LinkedHashMap;
use rand::seq::SliceRandom;
use sha2::{Digest, Sha256};
#[cfg(not(kani))]
use zeroize::Zeroizing;

use crate::admission::{self, Inspected, Lane};
use crate::config::Network;
use crate::spent::ChainNullifiers;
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
/// costs its sender about 2.6 core-seconds per entry, so this lane gets most of
/// the cap. Honest migrations run about 15 per window network-wide.
pub const PROVEN_LANE_ENTRIES: usize = 896;

/// The share for transparent-only spends that no held parent vouches for:
/// Ironwood-funded TEX payments and ordinary transparent sends, which the shim
/// diverts and which carry nothing to verify. Free to fill, so a flood here
/// shuts this lane alone.
///
/// Accepted: one burst of entries that the nodes do not judge can hold a free
/// lane for `MAX_REQUEUE_ATTEMPTS + 1` flushes, because the batch in flight
/// counts against the cap. `OPERATORS.md` gives the time.
pub const TRANSPARENT_LANE_ENTRIES: usize = 112;

/// The share for what the hub cannot price: unparseable bytes (REVIEW #5), a
/// circuit era this build has no key for, a class no honest shim sends. Honest
/// traffic here is close to zero while hub and shim share one parser.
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
    /// supplied by the submitter, and is `None` when the payload did not parse.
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

/// The bytes of a held migration, wiped on drop. Under Kani a plain `Vec`:
/// the wipe is a volatile loop and an inline-assembly barrier, which Kani
/// does not model, and no harness is about wiping.
#[cfg(not(kani))]
pub type TxBytes = Zeroizing<Vec<u8>>;
#[cfg(kani)]
pub type TxBytes = Vec<u8>;

/// One queued migration.
///
/// Note what is absent: any identifier of who submitted it. See the module docs.
pub struct Entry {
    /// `sha256(tx_bytes)`. The dedup identity, unforgeable by the submitter.
    pub key: [u8; 32],
    /// Computed by the hub from the bytes. `None` when the payload did not
    /// parse, which is queued and published like any other.
    pub txid: Option<String>,
    /// `None` means NO expiry, i.e. infinitely far away. Never fold this to 0:
    /// under an `expiry >= bound` test that would reject every legal no-expiry
    /// transaction, and under an `expiry <= bound` test it would pin the hub
    /// into permanent early flush.
    pub expiry: Option<u32>,
    /// Wiped on drop: the hub holds migrations in plaintext and a freed copy
    /// lingering in enclave memory is exactly what attestation cannot excuse.
    pub tx_bytes: TxBytes,
    /// How many flushes have offered this entry to the network without getting
    /// a verdict. Zero on admission, incremented on every requeue, and the
    /// backstop bound for a payload that has no expiry.
    pub attempts: u32,
    /// The tip when this was admitted. Drives the confirmation deadline.
    pub received_height: u32,
    /// Which share of the entry cap this holds.
    pub lane: Lane,
    /// One per verified proof: per Orchard or Ironwood bundle, and per Sapling
    /// description (see [`crate::admission`]). Indexed while the entry is
    /// held, burned once the network has judged it.
    pub bundle_keys: Vec<[u8; 32]>,
    /// The Orchard, Ironwood and Sapling nullifiers of a verified entry, padding
    /// actions included; empty for other entries. Indexed while the entry is
    /// held. The burn set keeps bundle keys and payload hashes only.
    pub nullifiers: Vec<[u8; 32]>,
    /// How many transparent outputs this entry has for a second leg to spend.
    pub transparent_outputs: usize,
    /// Whether a second leg already rides on this entry's proofs.
    pub has_child: bool,
    /// The outpoints a transparent-only spend consumes, so a parent that
    /// arrives or returns after it knows a leg already spends it.
    pub spends: Vec<OutPoint>,
    /// The ZIP 218 shielded cost, from [`Inspected::shielded_cost`].
    pub shielded_cost: u32,
}

/// What a drained entry still spends of the budget while its flush runs, and
/// which proofs it still holds so a re-signing collapses as a duplicate.
struct InFlight {
    cost: u32,
    lane: Lane,
    bytes: usize,
    bundle_keys: Vec<[u8; 32]>,
    /// Cleared when a burn judges the entry, so the note is free again.
    nullifiers: Vec<[u8; 32]>,
    txid: Option<String>,
}

/// A map keyed by a payload hash, a bundle key or a nullifier. Under Kani it
/// is [`slots::Map`]: the probe loop of `std`'s `HashMap` has no bound a
/// harness can give it, so a lookup of a symbolic key does not finish.
#[cfg(not(kani))]
type KeyMap<V> = HashMap<[u8; 32], V>;
#[cfg(kani)]
type KeyMap<V> = slots::Map<V>;
#[cfg(not(kani))]
type KeySet = HashSet<[u8; 32]>;
#[cfg(kani)]
type KeySet = slots::Set;

// Reads for `Inner::well_formed`. Under Kani they are written out with no
// loop: the solver unrolls a loop over a map or a key list to the harness
// bound, and the check nests them. A Kani key list holds at most two keys.

/// `a == b`. Under Kani [`slots::same`]: `==` is a `memcmp` loop.
#[cfg(all(test, not(kani)))]
fn same_key(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a == b
}
#[cfg(kani)]
use slots::same as same_key;

/// Whether `f` holds for every key and value of `map`.
#[cfg(all(test, not(kani)))]
fn every_entry<V>(map: &KeyMap<V>, f: impl Fn(&[u8; 32], &V) -> bool) -> bool {
    map.iter().all(|(key, value)| f(key, value))
}
#[cfg(kani)]
fn every_entry<V>(map: &KeyMap<V>, f: impl Fn(&[u8; 32], &V) -> bool) -> bool {
    map.all(f)
}

/// Whether `f` holds for every key of `list`.
#[cfg(all(test, not(kani)))]
fn every_key(list: &[[u8; 32]], f: impl Fn(&[u8; 32]) -> bool) -> bool {
    list.iter().all(f)
}
#[cfg(kani)]
fn every_key(list: &[[u8; 32]], f: impl Fn(&[u8; 32]) -> bool) -> bool {
    list.len() <= 2 && list.first().is_none_or(&f) && list.get(1).is_none_or(&f)
}

/// Whether `list` holds `key`.
#[cfg(all(test, not(kani)))]
fn lists(list: &[[u8; 32]], key: &[u8; 32]) -> bool {
    list.contains(key)
}
#[cfg(kani)]
fn lists(list: &[[u8; 32]], key: &[u8; 32]) -> bool {
    list.first().is_some_and(|held| same_key(held, key))
        || list.get(1).is_some_and(|held| same_key(held, key))
}

/// The Kani stand-ins for [`KeyMap`] and [`KeySet`]: a fixed array of
/// [`slots::SLOTS`] slots, searched in order by steps written out, with no
/// loop for the solver to unroll. Each method
/// has the meaning of the `HashMap` or `HashSet` method of the same name, and
/// an insert into a full map panics, so a harness that outgrows the slots
/// fails. Iteration order differs from `HashMap`'s, and nothing in this
/// module depends on that order.
#[cfg(kani)]
mod slots {
    /// As many keys as any harness holds in one map. A harness that needs
    /// more fails on the panic in `insert`.
    pub(super) const SLOTS: usize = 4;

    pub(super) struct Map<V> {
        slots: [Option<([u8; 32], V)>; SLOTS],
    }

    impl<V> Default for Map<V> {
        fn default() -> Self {
            Self {
                slots: [const { None }; SLOTS],
            }
        }
    }

    impl<V> Map<V> {
        pub(super) fn new() -> Self {
            Self::default()
        }

        // No loops: each scan is its four steps written out. A loop would
        // count against the harness's unwind bound, and the solver does not
        // always see where one ends.
        fn find(&self, at: impl Fn(&Option<([u8; 32], V)>) -> bool) -> Option<usize> {
            if at(&self.slots[0]) {
                Some(0)
            } else if at(&self.slots[1]) {
                Some(1)
            } else if at(&self.slots[2]) {
                Some(2)
            } else if at(&self.slots[3]) {
                Some(3)
            } else {
                None
            }
        }

        fn slot(&self, key: &[u8; 32]) -> Option<usize> {
            self.find(|slot| matches!(slot, Some((held, _)) if same(held, key)))
        }

        pub(super) fn contains_key(&self, key: &[u8; 32]) -> bool {
            self.slot(key).is_some()
        }

        pub(super) fn get(&self, key: &[u8; 32]) -> Option<&V> {
            let i = self.slot(key)?;
            self.slots[i].as_ref().map(|(_, value)| value)
        }

        pub(super) fn get_mut(&mut self, key: &[u8; 32]) -> Option<&mut V> {
            let i = self.slot(key)?;
            self.slots[i].as_mut().map(|(_, value)| value)
        }

        /// A new key goes to its home slot, set by its first byte, when that
        /// slot is free: where a key lands then does not hang on which other
        /// keys are present, and the solver keeps an entry of a fixed key in
        /// a fixed slot. Otherwise it goes to the first free slot.
        pub(super) fn insert(&mut self, key: [u8; 32], value: V) -> Option<V> {
            if let Some(i) = self.slot(&key) {
                return self.slots[i].replace((key, value)).map(|(_, old)| old);
            }
            let home = usize::from(key[0]) % SLOTS;
            let i = if self.slots[home].is_none() {
                home
            } else {
                let Some(i) = self.find(Option::is_none) else {
                    panic!("a Kani map outgrew its slots");
                };
                i
            };
            self.slots[i] = Some((key, value));
            None
        }

        pub(super) fn remove(&mut self, key: &[u8; 32]) -> Option<V> {
            let i = self.slot(key)?;
            self.slots[i].take().map(|(_, value)| value)
        }

        /// Whether `f` holds for every key and its value.
        pub(super) fn all(&self, f: impl Fn(&[u8; 32], &V) -> bool) -> bool {
            let at = |i: usize| {
                self.slots[i]
                    .as_ref()
                    .is_none_or(|(key, value)| f(key, value))
            };
            at(0) && at(1) && at(2) && at(3)
        }

        pub(super) fn len(&self) -> usize {
            usize::from(self.slots[0].is_some())
                + usize::from(self.slots[1].is_some())
                + usize::from(self.slots[2].is_some())
                + usize::from(self.slots[3].is_some())
        }

        pub(super) fn clear(&mut self) {
            self.slots = [const { None }; SLOTS];
        }

        pub(super) fn iter(&self) -> Iter<'_, V> {
            Iter { map: self, next: 0 }
        }

        pub(super) fn values(&self) -> Values<'_, V> {
            Values(self.iter())
        }

        pub(super) fn values_mut(&mut self) -> impl Iterator<Item = &mut V> {
            self.slots
                .iter_mut()
                .filter_map(|slot| slot.as_mut().map(|(_, value)| value))
        }

        /// Remove the first occupied slot. The `LinkedHashMap` this stands
        /// in for removes the oldest key; no harness reaches the cap that
        /// calls this.
        pub(super) fn pop_front(&mut self) -> Option<([u8; 32], V)> {
            let i = self.find(Option::is_some)?;
            self.slots[i].take()
        }

        pub(super) fn drain(&mut self) -> Drain<V> {
            Drain {
                slots: std::mem::replace(&mut self.slots, [const { None }; SLOTS]),
                next: 0,
            }
        }
    }

    // The scans above are written for four slots.
    const _: () = assert!(SLOTS == 4);

    /// `a == b` for every key a harness can make. A harness draws each key
    /// from the pools in `kani_proofs`, where every key is `[b; 32]` and no
    /// two keys share `b` (a const check there holds the pools to that), and
    /// nothing under proof derives a new key. So the first byte decides.
    /// `==` on `[u8; 32]` is CBMC's 32-step `memcmp` loop; this is one
    /// compare.
    pub(super) fn same(a: &[u8; 32], b: &[u8; 32]) -> bool {
        a[0] == b[0]
    }

    /// The occupied slots in slot order. A named type with no drop glue, as
    /// `HashMap`'s iterators have none: `Queue::contains_txid` returns a
    /// `values()` call that borrows from a guard dropped at the end of the
    /// same block.
    pub(super) struct Iter<'a, V> {
        map: &'a Map<V>,
        next: usize,
    }

    impl<'a, V> Iter<'a, V> {
        /// The next slot, occupied or not.
        fn step(&mut self) -> Option<Option<(&'a [u8; 32], &'a V)>> {
            let slot = self.map.slots.get(self.next)?;
            self.next += 1;
            Some(slot.as_ref().map(|(key, value)| (key, value)))
        }
    }

    impl<'a, V> Iterator for Iter<'a, V> {
        type Item = (&'a [u8; 32], &'a V);

        fn next(&mut self) -> Option<Self::Item> {
            // Four steps written out: at most four slots remain.
            if let Some(found) = self.step()? {
                return Some(found);
            }
            if let Some(found) = self.step()? {
                return Some(found);
            }
            if let Some(found) = self.step()? {
                return Some(found);
            }
            self.step()?
        }
    }

    pub(super) struct Values<'a, V>(Iter<'a, V>);

    impl<'a, V> Iterator for Values<'a, V> {
        type Item = &'a V;

        fn next(&mut self) -> Option<&'a V> {
            self.0.next().map(|(_, value)| value)
        }
    }

    impl<'a, V> IntoIterator for &'a Map<V> {
        type Item = (&'a [u8; 32], &'a V);
        type IntoIter = Iter<'a, V>;

        fn into_iter(self) -> Iter<'a, V> {
            self.iter()
        }
    }

    /// What [`Map::drain`] took, yielded in slot order.
    pub(super) struct Drain<V> {
        slots: [Option<([u8; 32], V)>; SLOTS],
        next: usize,
    }

    impl<V> Drain<V> {
        fn step(&mut self) -> Option<Option<([u8; 32], V)>> {
            let slot = self.slots.get_mut(self.next)?;
            self.next += 1;
            Some(slot.take())
        }
    }

    impl<V> Iterator for Drain<V> {
        type Item = ([u8; 32], V);

        fn next(&mut self) -> Option<Self::Item> {
            if let Some(found) = self.step()? {
                return Some(found);
            }
            if let Some(found) = self.step()? {
                return Some(found);
            }
            if let Some(found) = self.step()? {
                return Some(found);
            }
            self.step()?
        }
    }

    #[derive(Default)]
    pub(super) struct Set(Map<()>);

    impl Set {
        pub(super) fn contains(&self, key: &[u8; 32]) -> bool {
            self.0.contains_key(key)
        }

        pub(super) fn insert(&mut self, key: [u8; 32]) -> bool {
            self.0.insert(key, ()).is_none()
        }

        pub(super) fn remove(&mut self, key: &[u8; 32]) -> bool {
            self.0.remove(key).is_some()
        }
    }
}

struct Inner {
    /// The network whose upgrade heights say which consensus branch the block
    /// after a flush uses. `None`, as in a queue built by `new`, turns that
    /// check off.
    branch_network: Option<ChainNetwork>,
    entries: KeyMap<Entry>,
    bytes: usize,
    /// Held entries per lane, indexed by [`lane_index`].
    lanes: [usize; 3],
    /// Bundle key to the payload hash of the entry that holds it.
    bundle_keys: KeyMap<[u8; 32]>,
    /// Nullifier to the payload hash of the verified entry that holds it.
    nullifiers: KeyMap<[u8; 32]>,
    burned: Burned,
    /// Keys seen in a unanimous `Anchor`, with the observed height of that
    /// flush. A later unanimous `Anchor` burns when the tip is fresh and the
    /// observed height is above the mark. A later `Accepted` does not remove a
    /// key. A burn does.
    anchored: AnchorMarks,
    /// The batch of the flush that runs now, by payload hash. Filled in
    /// [`Queue::begin_flight`] and cleared when its [`FlightGuard`] drops.
    in_flight: KeyMap<InFlight>,
    /// The tip the holdoff counts from. `None` until the cadence binds the
    /// queue and the tip is ready, or a flush starts.
    hold_from: Option<u32>,
    /// Blocks from `hold_from` until a flush may run. The schedule sets it;
    /// [`HOLDOFF_BLOCKS`] is the value a queue built on its own uses.
    hold_span: u32,
    /// The highest flush boundary the cadence has spent. It is the floor of
    /// the admission schedule: admission judges from here when it is above the
    /// observed tip.
    /// Requeue does not: an acknowledged entry is not dropped on a boundary
    /// recorded ahead of the chain.
    spent_boundary: Option<u32>,
    /// The cost cap of the proven and transparent lanes together.
    proven_budget: u32,
    /// The cost cap of the unverified lane.
    unverified_budget: u32,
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
    /// An empty queue's state, with the default schedule and budgets.
    fn new() -> Self {
        Self {
            branch_network: None,
            entries: KeyMap::new(),
            bytes: 0,
            lanes: [0; 3],
            bundle_keys: KeyMap::new(),
            nullifiers: KeyMap::new(),
            burned: Burned::default(),
            anchored: AnchorMarks::default(),
            in_flight: KeyMap::new(),
            hold_from: None,
            hold_span: HOLDOFF_BLOCKS,
            spent_boundary: None,
            proven_budget: PROVEN_FLUSH_BUDGET,
            unverified_budget: UNVERIFIED_FLUSH_BUDGET,
        }
    }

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

    /// Take every entry and release the counts they held.
    fn drain(&mut self) -> Vec<Entry> {
        let batch = self.entries.drain().map(|(_, entry)| entry).collect();
        self.bytes = 0;
        self.lanes = [0; 3];
        self.bundle_keys.clear();
        self.nullifiers.clear();
        batch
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

    /// The locked body of [`Queue::requeue`]. `draining` is read under the
    /// same lock.
    fn requeue(
        &mut self,
        entries: Vec<Entry>,
        tip: u32,
        flush_interval: u32,
        mining_margin: u32,
        draining: bool,
    ) -> Requeued {
        // The observed tip, not the spent boundary. An entry already
        // acknowledged is not dropped because the cadence recorded a
        // boundary ahead of the chain.
        let at = self.flush_at(tip, flush_interval, draining, false);

        let mut out = Requeued::default();
        for mut entry in entries {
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

    /// The locked body of [`Queue::begin_flight`]: drain, spend `boundary`,
    /// and record a non-empty batch in flight, the holdoff counted from
    /// `hold_at`. The batch comes back unshuffled.
    fn begin_flight(&mut self, hold_at: u32, boundary: Option<u32>) -> Vec<Entry> {
        let batch = self.drain();
        if let Some(boundary) = boundary {
            self.spend(boundary);
        }
        if !batch.is_empty() {
            self.hold_from = Some(hold_at);
            for entry in &batch {
                self.in_flight.insert(
                    entry.key,
                    InFlight {
                        cost: entry.shielded_cost,
                        lane: entry.lane,
                        bytes: entry.tx_bytes.len(),
                        bundle_keys: entry.bundle_keys.clone(),
                        nullifiers: entry.nullifiers.clone(),
                        txid: entry.txid.clone(),
                    },
                );
            }
        }
        batch
    }

    /// Hold a candidate the screen placed in `lane`, under the `parent` it
    /// rides on if any, and return its txid. The tail of [`Queue::admit`].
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
        let (bundle_keys, nullifiers) = if inspected.needs_proof() {
            let nullifiers = inspected
                .orchard_nullifiers
                .iter()
                .chain(&inspected.ironwood_nullifiers)
                .chain(&inspected.sapling_nullifiers)
                .copied()
                .collect();
            (inspected.bundle_keys, nullifiers)
        } else {
            (Vec::new(), Vec::new())
        };
        let txid = inspected.txid;
        self.insert(Entry {
            key,
            txid: txid.clone(),
            expiry: inspected.expiry,
            tx_bytes: TxBytes::from(tx_bytes.to_vec()),
            attempts: 0,
            received_height: tip,
            lane,
            bundle_keys,
            nullifiers,
            transparent_outputs: inspected.transparent_outputs,
            has_child: false,
            spends: inspected.spends,
            shielded_cost: inspected.shielded_cost,
        });
        txid
    }

    fn forget_anchor(&mut self, entry: &Entry) {
        for key in anchor_keys(entry) {
            self.anchored.forget(&key);
        }
    }

    /// Clear the nullifiers of a burned entry still in flight. The burn set
    /// holds bundle keys and payload hashes, so a new proof of the note is
    /// admitted.
    fn release_notes(&mut self, key: &[u8; 32]) {
        if let Some(flight) = self.in_flight.get_mut(key) {
            flight.nullifiers.clear();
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
    /// in flight. `None` means nobody holds it; `Some(None)` means a keyless
    /// or unparseable holder.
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

    /// The index invariant. Every resident entry is filed under its own
    /// payload hash. Each index holds exactly the keys of the resident
    /// entries, each under the entry that holds it, so no two resident
    /// entries hold one bundle key or one nullifier. A nullifier of a flight
    /// not yet released is held under no other payload hash, resident or in
    /// flight. The screen and requeue read the indexes, not the entries:
    /// their answers are right only while this holds. The Kani harnesses in
    /// `kani_proofs` prove that each operation keeps it, within their bound.
    #[cfg(any(test, kani))]
    fn well_formed(&self) -> bool {
        let filed = every_entry(&self.entries, |key, entry| same_key(key, &entry.key));
        let held_by = |index: &KeyMap<[u8; 32]>, key: &[u8; 32], holder: &[u8; 32]| {
            index.get(key).is_some_and(|held| same_key(held, holder))
        };
        let indexed = every_entry(&self.entries, |_, entry| {
            every_key(&entry.bundle_keys, |bundle_key| {
                held_by(&self.bundle_keys, bundle_key, &entry.key)
            }) && every_key(&entry.nullifiers, |nullifier| {
                held_by(&self.nullifiers, nullifier, &entry.key)
            })
        });
        let exact = every_entry(&self.bundle_keys, |bundle_key, holder| {
            self.entries
                .get(holder)
                .is_some_and(|entry| lists(&entry.bundle_keys, bundle_key))
        }) && every_entry(&self.nullifiers, |nullifier, holder| {
            self.entries
                .get(holder)
                .is_some_and(|entry| lists(&entry.nullifiers, nullifier))
        });
        let one_holder = every_entry(&self.in_flight, |key, flight| {
            every_key(&flight.nullifiers, |nullifier| {
                self.nullifiers
                    .get(nullifier)
                    .is_none_or(|holder| same_key(holder, key))
                    && every_entry(&self.in_flight, |other, flown| {
                        same_key(other, key) || !lists(&flown.nullifiers, nullifier)
                    })
            })
        });
        filed && indexed && exact && one_holder
    }

    /// Whether a verified entry, resident or in flight, spends one of these
    /// nullifiers.
    fn spends_held_note<'a>(&self, mut nullifiers: impl Iterator<Item = &'a [u8; 32]>) -> bool {
        nullifiers.any(|nullifier| {
            self.nullifiers.contains_key(nullifier)
                || self
                    .in_flight
                    .values()
                    .any(|flight| flight.nullifiers.contains(nullifier))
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
    /// hold and nothing else. `admission` raises the tip to a boundary this
    /// queue has already spent, which is what a proof overlapping that flush
    /// cannot see on the copy it was given. The spent boundary is the floor of
    /// the admission schedule. The observed tip can sit below it: a tip that
    /// dipped inside the reorg allowance, or a free-running clock that ran
    /// ahead while the tip was stale. The next flush worked out from that tip
    /// would be one the cadence has already spent.
    fn flush_at(&self, tip: u32, flush_interval: u32, draining: bool, admission: bool) -> u32 {
        let tip = if admission {
            self.spent_boundary
                .map_or(tip, |boundary| tip.max(boundary))
        } else {
            tip
        };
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
        let at = self.flush_at(tip, flush_interval, false, true);
        // A consensus branch id that the block after the flush does not use.
        // The node judges the branch at publication, up to a flush interval
        // after `tip + 1`, so near an upgrade the two heights differ. A wallet
        // that does not know an upgrade signs for the branch before it. Over
        // HTTP the shim hands this refusal to the wallet. A V4 transaction has
        // no branch id and is not judged here.
        if let (Some(branch), Some(network)) = (inspected.branch, &self.branch_network) {
            let mined_from = NetworkUpgrade::current(network, Height(at.saturating_add(1)));
            if branch.branch_id() != mined_from.branch_id() {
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
    keys: KeySet,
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
    height: AnchorHeights,
}

/// Under Kani a [`slots::Map`]: building a `LinkedHashMap` seeds foldhash,
/// and after that seeding Kani 0.68 reports a failed dealloc for the drop of
/// any later `Vec::new()`. No harness reaches the anchor marks.
#[cfg(not(kani))]
type AnchorHeights = LinkedHashMap<[u8; 32], u32>;
#[cfg(kani)]
type AnchorHeights = slots::Map<u32>;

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
    /// Dropped: out of attempts. On a stale hub the expiry may have passed.
    pub dropped_exhausted: usize,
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

    pub fn with_capacity(max_bytes: usize) -> Self {
        Self {
            inner: Mutex::new(Inner::new()),
            max_bytes,
            draining: std::sync::atomic::AtomicBool::new(false),
            verify_slots: tokio::sync::Semaphore::new(VERIFY_SLOTS),
            #[cfg(test)]
            after_verify: None,
            revealed: Arc::new(ChainNullifiers::new(0)),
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

    /// Start the holdoff at `height`. The tip tracker calls this when it
    /// becomes ready, while it still holds its own lock.
    pub fn note_hold(&self, height: u32) {
        self.lock().hold_from = Some(height);
    }

    /// The cadence has spent `boundary` and will not flush there again.
    /// The first observation calls this on its own; a flush spends the same
    /// boundary inside [`Self::begin_flight`], under the drain lock.
    pub fn note_boundary(&self, boundary: u32) {
        self.lock().spend(boundary);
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
    /// `tip` is the observed tip. The nullifier views and the schedule both
    /// start from it. With `flush_interval`, the cadence, and the boundaries
    /// this queue has spent, it decides whether this entry provably survives
    /// the flush that would publish it.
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

        // A parse failure is never a refusal (REVIEW #5): such a payload is
        // admitted with no txid and no expiry, in the unverified lane.
        let inspected = admission::inspect(tx_bytes);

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

        let key: [u8; 32] = Sha256::digest(tx_bytes).into();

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
    pub fn begin_flight(
        &self,
        hold_at: u32,
        boundary: Option<u32>,
    ) -> (Vec<Entry>, FlightGuard<'_>) {
        let mut batch = self.lock().begin_flight(hold_at, boundary);
        let armed = !batch.is_empty();
        batch.shuffle(&mut rand::rng());
        (batch, FlightGuard { queue: self, armed })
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

    /// Record a unanimous `Anchor` at `height`. Called before [`Self::requeue`],
    /// so a returning copy dropped because a resend is already resident still
    /// leaves its keys here. A key already recorded keeps its height.
    pub fn note_anchor<'a>(&self, entries: impl IntoIterator<Item = &'a Entry>, height: u32) {
        let mut inner = self.lock();
        for entry in entries {
            for key in anchor_keys(entry) {
                inner.anchored.insert(key, height);
            }
        }
    }

    /// Put back entries a flush drained but could not get a verdict on, so the
    /// next flush offers them again. Returns how many were reinserted.
    ///
    /// The byte budget and the lane counts are charged again. For a batch from
    /// [`begin_flight`](Self::begin_flight) they stay within their caps:
    /// admission during the flight charged that batch (see
    /// `Inner::flight_load`), so the queue refilled only into the room the
    /// batch left. A batch from [`drain_shuffled`](Self::drain_shuffled) is
    /// not charged, and can overrun them.
    ///
    /// Same bytes or same proofs already resident (a shim resent during the
    /// window) win, and the returning copy is dropped, so no key is ever counted
    /// twice.
    pub fn requeue(
        &self,
        entries: Vec<Entry>,
        tip: u32,
        flush_interval: u32,
        mining_margin: u32,
    ) -> Requeued {
        let mut inner = self.lock();
        // Read under the lock the final drain also takes.
        let draining = self.is_draining();
        inner.requeue(entries, tip, flush_interval, mining_margin, draining)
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
pub struct FlightGuard<'a> {
    queue: &'a Queue,
    armed: bool,
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.queue.lock().in_flight.clear();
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

    /// A minimal payload that will not deserialize as a transaction.
    fn junk(seed: u8) -> Vec<u8> {
        vec![seed; 64]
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
            transparent_outputs: 0,
            has_child: false,
            spends: Vec::new(),
            shielded_cost: 0,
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
            transparent_outputs: 0,
            has_child: false,
            spends: Vec::new(),
            shielded_cost: 0,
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
            transparent_outputs: 0,
            has_child: false,
            spends: Vec::new(),
            shielded_cost: 0,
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
        let payload = vec![9u8; 64];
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
        let out = q.drain_shuffled();
        // Another signing of the same proofs, judged while the first was out.
        assert!(admitted(q.admit(PROVEN_A_RESIGNED, 100, N, MARGIN)));
        q.burn(&q.drain_shuffled());
        assert_eq!(q.requeue(out, 100, N, MARGIN).held, 0);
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
            last = q.requeue(q.drain_shuffled(), 100, N, MARGIN);
        }
        assert_eq!(last.dropped_exhausted, 1);
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
    }

    #[test]
    fn a_requeue_drops_a_copy_whose_proofs_are_held_again() {
        // A shim resent a re-signing while the batch was out. Both carry the same
        // proofs, so one entry is all they may hold.
        let q = Queue::new();
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
        let batch = q.drain_shuffled();
        assert!(admitted(q.admit(PROVEN_A_RESIGNED, 100, N, MARGIN)));
        assert_eq!(q.requeue(batch, 100, N, MARGIN).held, 0);
        assert_eq!(q.len(), 1);
    }

    /// The Ironwood bundle of a proven Ironwood spend into Sapling outputs.
    const IRONWOOD_TO_SAPLING: &[u8] =
        include_bytes!("../../shim/tests/fixtures/v6_ironwood_to_sapling.bin");

    /// A verified entry that spends `nullifiers` under a bundle key of its
    /// own: a re-proof of the same notes.
    fn note_holder(nullifiers: Vec<[u8; 32]>) -> Entry {
        Entry {
            key: [7; 32],
            txid: Some("held".into()),
            expiry: None,
            tx_bytes: Zeroizing::new(vec![0; 8]),
            attempts: 0,
            received_height: 100,
            lane: Lane::Proven,
            bundle_keys: vec![[0xEE; 32]],
            nullifiers,
            transparent_outputs: 0,
            has_child: false,
            spends: Vec::new(),
            shielded_cost: 0,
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
                txid: Some("held".into()),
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
        // A re-proof of the same note was admitted while the batch was out.
        let q = Queue::new();
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
        let batch = q.drain_shuffled();
        let spent = admission::inspect(V6_ORCHARD_ONLY).orchard_nullifiers;
        q.lock().insert(note_holder(spent));
        assert_eq!(q.requeue(batch, 100, N, MARGIN).held, 0);
        assert_eq!(q.len(), 1);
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
                    inner.entries.contains_key(&[7; 32]),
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
                assert_eq!(q.requeue(batch, 100, N, MARGIN).held, 1);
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
        let out = q.drain_shuffled();
        assert!(admitted(q.admit(&first, 100, N, MARGIN)));
        assert_eq!(q.requeue(out, 100, N, MARGIN).held, 1);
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
        let parent: Vec<Entry> = q
            .drain_shuffled()
            .into_iter()
            .filter(|entry| !entry.bundle_keys.is_empty())
            .collect();
        assert!(parent[0].has_child);
        assert_eq!(q.requeue(parent, 100, N, MARGIN).held, 1);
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
        let (parent, leg): (Vec<Entry>, Vec<Entry>) = q
            .drain_shuffled()
            .into_iter()
            .partition(|entry| !entry.bundle_keys.is_empty());
        let mut parent = parent;
        parent[0].has_child = false;
        assert_eq!(q.requeue(parent, 100, N, MARGIN).held, 1);
        assert_eq!(q.requeue(leg, 100, N, MARGIN).held, 1);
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
    fn contains_txid_skips_entries_with_no_txid() {
        // An unparseable payload is queued with txid None (REVIEW #5). It must be
        // present but never match a lookup, so a poll for it falls through to the
        // indexer rather than matching the wrong entry.
        let q = Queue::new();
        let _ = q.admit(&junk(1), 100, N, MARGIN);
        assert_eq!(q.len(), 1, "the None-txid entry is held");
        assert!(!q.contains_txid(&[0x11; 32]));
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
    fn an_unparseable_payload_is_queued_not_refused() {
        // The shim diverts what it cannot read; refusing it here would invert
        // that fail-safe into a leak (REVIEW #5).
        let q = Queue::new();
        match q.admit(&junk(1), 100, N, MARGIN) {
            Admission::Admitted { txid } => {
                assert!(txid.is_none(), "no txid for an unparseable body")
            }
            other => panic!("an unparseable payload must be admitted, got {other:?}"),
        }
        assert_eq!(q.len(), 1);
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
        let batch = q.drain_shuffled();
        assert!(q.is_empty());

        assert_eq!(q.requeue(batch, 100, N, MARGIN).held, 3);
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
        let batch = q.drain_shuffled();
        let _ = q.admit(&junk(1), 100, N, MARGIN);
        assert_eq!(q.requeue(batch, 100, N, MARGIN).held, 0);
        assert_eq!(q.len(), 1);
        // 64 held, so two more 64-byte entries fit under 200 and a third does not.
        let _ = q.admit(&junk(2), 100, N, MARGIN);
        let _ = q.admit(&junk(3), 100, N, MARGIN);
        assert_eq!(q.len(), 3, "only one copy of the resent bytes was charged");
    }

    #[test]
    fn an_uncharged_requeue_may_overrun_the_budget_and_admit_then_refuses_until_a_flush() {
        // `drain_shuffled` charges no flight, so the queue refilled while the
        // batch was out. Both sets were admitted,
        // both admissions were promises; the older one is honoured by holding
        // it, the door refuses until the next flush clears the overrun.
        let q = Queue::with_capacity(200);
        let _ = q.admit(&junk(1), 100, N, MARGIN);
        let _ = q.admit(&junk(2), 100, N, MARGIN);
        let batch = q.drain_shuffled();
        let _ = q.admit(&junk(3), 100, N, MARGIN);
        let _ = q.admit(&junk(4), 100, N, MARGIN);
        let _ = q.admit(&junk(5), 100, N, MARGIN);
        assert_eq!(q.requeue(batch, 100, N, MARGIN).held, 2);
        assert_eq!(
            q.len(),
            5,
            "an admitted entry is never evicted, from either side"
        );
        assert_eq!(
            q.admit(&junk(6), 100, N, MARGIN),
            Admission::Refused(Refusal::Full)
        );
        assert_eq!(q.drain_shuffled().len(), 5);
        assert!(matches!(
            q.admit(&junk(6), 100, N, MARGIN),
            Admission::Admitted { .. }
        ));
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

    /// A distinct 64-byte payload per index.
    fn distinct(seed: u32) -> Vec<u8> {
        let mut v = vec![0u8; 64];
        v[..4].copy_from_slice(&seed.to_le_bytes());
        v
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
        let batch = q.drain_shuffled();
        assert_eq!(batch.len(), 1);

        q.begin_draining();
        assert_eq!(
            q.requeue(batch, 100, N, MARGIN).held,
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
            key: [0xA1; 32],
            txid: Some("a1".repeat(32)),
            expiry: Some(150),
            tx_bytes: Zeroizing::new(vec![7u8; 64]),
            attempts: 0,
            received_height: 100,
            lane: Lane::Unverified,
            bundle_keys: Vec::new(),
            nullifiers: Vec::new(),
            transparent_outputs: 0,
            has_child: false,
            spends: Vec::new(),
            shielded_cost: 0,
        };

        // Tip 200 is past the entry's expiry of 150, so no future flush can
        // publish it.
        let outcome = q.requeue(vec![entry], 200, N, MARGIN);
        assert_eq!(
            outcome,
            Requeued {
                held: 0,
                dropped_expired: 1,
                dropped_exhausted: 0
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

        // Round-trip it through drain/requeue until the attempts run out. Each
        // pass is one flush that failed to place it.
        let mut last = Requeued::default();
        for _ in 0..MAX_REQUEUE_ATTEMPTS + 1 {
            let batch = q.drain_shuffled();
            assert_eq!(batch.len(), 1);
            last = q.requeue(batch, 100, N, MARGIN);
        }

        assert_eq!(
            last,
            Requeued {
                held: 0,
                dropped_expired: 0,
                dropped_exhausted: 1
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
            transparent_outputs: 0,
            has_child: false,
            spends: Vec::new(),
            shielded_cost: 0,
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
        let (batch, _flight) = q.begin_flight(119, None);
        let out = q.requeue(batch, 119, N, MARGIN);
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
        q.note_hold(100);
        q.begin_draining();
        let out = q.requeue(vec![returning(1, 126), returning(2, 125)], 120, N, MARGIN);
        assert_eq!(out.held, 1);
        assert_eq!(out.dropped_expired, 1);
    }

    fn returning(seed: u8, expiry: u32) -> Entry {
        Entry {
            key: [seed; 32],
            txid: None,
            expiry: Some(expiry),
            tx_bytes: Zeroizing::new(vec![seed; 64]),
            attempts: 0,
            received_height: 100,
            lane: Lane::Unverified,
            bundle_keys: Vec::new(),
            nullifiers: Vec::new(),
            transparent_outputs: 0,
            has_child: false,
            spends: Vec::new(),
            shielded_cost: 0,
        }
    }

    #[test]
    fn an_empty_flush_spends_its_boundary_before_the_second_look() {
        // Tip 119, hold from 90: the first look's deadline is
        // max(120, 112) + 4 = 124. An empty flush spends boundary 120 and
        // does not move the hold. The second look judges at 120, whose next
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
            let (batch, _flight) = q.begin_flight(119, Some(120));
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
        let batch = q.drain_shuffled();

        let outcome = q.requeue(batch, 100, N, MARGIN);
        assert_eq!(
            outcome,
            Requeued {
                held: 1,
                dropped_expired: 0,
                dropped_exhausted: 0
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
        assert_eq!(q.requeue(batch, 100, N, MARGIN).held, 2);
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
        q.requeue(batch, 100, N, MARGIN);
        drop(flight);
        assert_eq!(q.len(), UNVERIFIED_LANE_ENTRIES);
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
                let mut junk = vec![0xffu8; 64];
                junk[..4].copy_from_slice(&seed.to_le_bytes());
                seed += 1;
                if !admitted(q.admit(&junk, 100, N, MARGIN)) {
                    break;
                }
            }
            q.requeue(batch, 100, N, MARGIN);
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

    #[test]
    fn every_queue_operation_keeps_the_index_invariant() {
        // The Kani harnesses prove each operation within a bound; this walks
        // one flush with real proofs and checks the same invariant.
        let q = Queue::new();
        let checked = |q: &Queue| assert!(q.lock().well_formed());
        assert!(admitted(q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN)));
        checked(&q);
        assert!(admitted(q.admit(PROVEN_B, 100, N, MARGIN)));
        checked(&q);
        assert!(admitted(q.admit(&junk(1), 100, N, MARGIN)));
        checked(&q);
        let (batch, flight) = q.begin_flight(100, None);
        checked(&q);
        // A re-proof of a note in flight is refused, and nothing moves.
        assert_eq!(
            q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN),
            Admission::Duplicate {
                txid: admission::inspect(V6_ORCHARD_ONLY).txid
            }
        );
        checked(&q);
        // A verdict judges the first proof; the rest come back.
        let first = admission::inspect(V6_ORCHARD_ONLY).bundle_keys;
        let (judged, unplaced): (Vec<Entry>, Vec<Entry>) = batch
            .into_iter()
            .partition(|entry| entry.bundle_keys == first);
        assert_eq!(judged.len(), 1);
        q.burn(&judged);
        checked(&q);
        assert_eq!(q.requeue(unplaced, 100, N, MARGIN).held, 2);
        checked(&q);
        drop(flight);
        checked(&q);
        // The judged proof is burned: a resend of it is rejected.
        assert_eq!(
            q.admit(V6_ORCHARD_ONLY, 100, N, MARGIN),
            Admission::Refused(Refusal::Rejected)
        );
        checked(&q);
        assert_eq!(q.drop_expiring(100, MARGIN), 0);
        let drained = q.drain_shuffled();
        assert_eq!(drained.len(), 2);
        checked(&q);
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
    /// boundary while admitting), or the hold's end if that is later; while
    /// draining, the hold's end alone.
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
        let admission: bool = kani::any();

        let at = q.flush_at(tip, n, draining, admission);

        // The schedule in u64: the next multiple of `n` above the floor, or
        // the hold's end if later; while draining, the hold's end alone.
        // `n` is a constant, so the u64 division and product stay cheap.
        let wide = u64::from;
        let max = wide(u32::MAX);
        let floor = match q.spent_boundary {
            Some(boundary) if admission => tip.max(boundary),
            _ => tip,
        };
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

    // The admission screen. Under Kani the queue's maps are `slots::Map`.
    // The state is concrete and holds each kind of key once; the candidate
    // is symbolic, and picks each of its keys from every value the state
    // holds or has burned, plus one fresh value. The screen compares keys for
    // equality only, so this reaches every relation between a candidate and
    // a state: a renaming of keys maps another state's relations onto these.
    // The harness compares the pool indexes it drew, never keys. A
    // `[u8; 32]` comparison in the code is CBMC's `memcmp` loop, 32 steps;
    // CI bounds that loop alone at 33 (`--unwindset memcmp.0:33`), so these
    // harnesses keep a bound of 4: a list here holds at most three keys, a
    // map at most three entries.

    /// Payload hashes: three resident entries (the third keyless), two in
    /// flight (the second burned), one burned and nowhere held, one fresh.
    const PAYLOADS: [[u8; 32]; 7] = [
        [1; 32], [2; 32], [3; 32], [4; 32], [5; 32], [6; 32], [7; 32],
    ];
    /// Bundle keys: two for each verified entry, in the order of
    /// [`PAYLOADS`], then one burned and nowhere held, then one fresh.
    const BUNDLE_KEYS: [[u8; 32]; 10] = [
        [0x10; 32], [0x11; 32], [0x12; 32], [0x13; 32], [0x14; 32], [0x15; 32], [0x16; 32],
        [0x17; 32], [0x18; 32], [0x19; 32],
    ];
    /// Nullifiers: two for each verified entry, in the order of
    /// [`PAYLOADS`], then one fresh.
    const NULLIFIERS: [[u8; 32]; 9] = [
        [0x20; 32], [0x21; 32], [0x22; 32], [0x23; 32], [0x24; 32], [0x25; 32], [0x26; 32],
        [0x27; 32], [0x28; 32],
    ];

    // `slots::same` compares first bytes: every pool key is `[b; 32]`, and
    // no two keys of the three pools share `b`.
    const _: () = {
        let pools: [&[[u8; 32]]; 3] = [&PAYLOADS, &BUNDLE_KEYS, &NULLIFIERS];
        let mut seen = [false; 256];
        let mut p = 0;
        while p < pools.len() {
            let mut k = 0;
            while k < pools[p].len() {
                let key = pools[p][k];
                let mut i = 1;
                while i < 32 {
                    assert!(key[i] == key[0], "a pool key is not [b; 32]");
                    i += 1;
                }
                assert!(!seen[key[0] as usize], "two pool keys share a first byte");
                seen[key[0] as usize] = true;
                k += 1;
            }
            p += 1;
        }
    };

    /// A symbolic index into a pool of `n` keys.
    fn draw(n: usize) -> usize {
        let i: usize = kani::any();
        kani::assume(i < n);
        i
    }

    /// An entry under `key`: verified, with two bundle keys and two
    /// nullifiers, or keyless. Admission indexes the keys of a verified entry
    /// alone.
    fn entry(key: [u8; 32], keys: Option<([[u8; 32]; 2], [[u8; 32]; 2])>) -> Entry {
        let (lane, bundle_keys, nullifiers) = match keys {
            Some((bundle_keys, nullifiers)) => {
                (Lane::Proven, bundle_keys.to_vec(), nullifiers.to_vec())
            }
            None => (Lane::Unverified, Vec::new(), Vec::new()),
        };
        Entry {
            key,
            txid: None,
            expiry: None,
            tx_bytes: TxBytes::from(Vec::new()),
            attempts: 0,
            received_height: 0,
            lane,
            bundle_keys,
            nullifiers,
            transparent_outputs: 0,
            has_child: false,
            spends: Vec::new(),
            shielded_cost: 0,
        }
    }

    /// The `n`th verified entry's keys.
    fn keys_of(n: usize) -> ([[u8; 32]; 2], [[u8; 32]; 2]) {
        (
            [BUNDLE_KEYS[2 * n], BUNDLE_KEYS[2 * n + 1]],
            [NULLIFIERS[2 * n], NULLIFIERS[2 * n + 1]],
        )
    }

    /// An empty burn set with room for the bound. A `VecDeque` that grows
    /// from empty gives the solver its reallocation path, which costs it
    /// minutes; a fixed capacity does not.
    fn burn_set() -> Burned {
        Burned {
            keys: KeySet::default(),
            order: VecDeque::with_capacity(slots::SLOTS),
        }
    }

    /// The record `Queue::begin_flight` keeps for `entry`.
    fn flight_of(entry: &Entry) -> InFlight {
        InFlight {
            cost: entry.shielded_cost,
            lane: entry.lane,
            bytes: entry.tx_bytes.len(),
            bundle_keys: entry.bundle_keys.clone(),
            nullifiers: entry.nullifiers.clone(),
            txid: entry.txid.clone(),
        }
    }

    /// The screen state. Resident: two verified entries and a keyless one.
    /// In flight: a verified entry, and one a burn judged, so its bundle keys
    /// are burned and its nullifiers released. Burned besides: a payload
    /// hash and a bundle key that nothing holds.
    fn screen_state(q: &mut Inner) {
        q.burned = burn_set();
        q.insert(entry(PAYLOADS[0], Some(keys_of(0))));
        q.insert(entry(PAYLOADS[1], Some(keys_of(1))));
        q.insert(entry(PAYLOADS[2], None));
        let flying = entry(PAYLOADS[3], Some(keys_of(2)));
        q.in_flight.insert(flying.key, flight_of(&flying));
        let judged = entry(PAYLOADS[4], Some(keys_of(3)));
        q.in_flight.insert(judged.key, flight_of(&judged));
        q.release_notes(&judged.key);
        // The burn set as `remember_burn` leaves it: no resident entry holds
        // these keys, so it removes nothing.
        q.burned.insert(BUNDLE_KEYS[6]);
        q.burned.insert(BUNDLE_KEYS[7]);
        q.burned.insert(PAYLOADS[5]);
        q.burned.insert(BUNDLE_KEYS[8]);
        std::mem::forget((flying, judged));
    }

    /// A candidate's draws: its payload hash, two bundle keys, and an
    /// Orchard, an Ironwood and a Sapling nullifier, as pool indexes.
    struct Draws {
        key: usize,
        bundle_keys: [usize; 2],
        notes: [usize; 3],
    }

    /// A candidate: any payload hash, two bundle keys, and one nullifier of
    /// each pool, in any lane, with or without proofs to verify. Two equal
    /// keys stand for one. A candidate with no bundle key takes the screen's
    /// path of one whose keys are fresh.
    fn any_candidate() -> (Draws, [u8; 32], Inspected) {
        let draws = Draws {
            key: draw(PAYLOADS.len()),
            bundle_keys: [draw(BUNDLE_KEYS.len()), draw(BUNDLE_KEYS.len())],
            notes: [
                draw(NULLIFIERS.len()),
                draw(NULLIFIERS.len()),
                draw(NULLIFIERS.len()),
            ],
        };
        let lane = if kani::any() {
            Lane::Proven
        } else {
            Lane::Unverified
        };
        let mut inspected = Inspected::for_kani(lane, kani::any());
        inspected.bundle_keys = vec![
            BUNDLE_KEYS[draws.bundle_keys[0]],
            BUNDLE_KEYS[draws.bundle_keys[1]],
        ];
        inspected.orchard_nullifiers = vec![NULLIFIERS[draws.notes[0]]];
        inspected.ironwood_nullifiers = vec![NULLIFIERS[draws.notes[1]]];
        inspected.sapling_nullifiers = vec![NULLIFIERS[draws.notes[2]]];
        let key = PAYLOADS[draws.key];
        (draws, key, inspected)
    }

    /// One screen of a symbolic candidate against the screen state. A flush
    /// budget, a byte budget and an expiry far from binding, so a refusal
    /// here is one of the ones these harnesses prove.
    fn screened() -> (
        Draws,
        Inspected,
        Result<(Lane, Option<[u8; 32]>), Admission>,
    ) {
        let mut inner = Inner::new();
        let q = &mut inner;
        screen_state(q);
        let (draws, key, inspected) = any_candidate();
        let screened = q.screen(
            &key,
            &inspected,
            0,
            MAX_QUEUE_BYTES,
            100,
            crate::batcher::FLUSH_INTERVAL_BLOCKS,
            crate::batcher::MINING_MARGIN,
        );
        // The queue's drop is not what these proofs are about.
        std::mem::forget(inner);
        (draws, inspected, screened)
    }

    /// What the screen's refusals read off a candidate, from its draws and
    /// the layout of the pools: its payload hash resident (the first three);
    /// it or a bundle key burned (the sixth payload hash; the seventh to
    /// ninth bundle keys); a bundle key held, resident or in flight (the
    /// first eight); a nullifier held, resident or unreleased in flight (the
    /// first six).
    struct Relations {
        resident: bool,
        burned: bool,
        shares_bundle_key: bool,
        shares_note: bool,
    }

    fn relations(d: &Draws) -> Relations {
        let burned_key = |i: usize| (6..9).contains(&i);
        let held_key = |i: usize| i < 8;
        let held_note = |i: usize| i < 6;
        Relations {
            resident: d.key < 3,
            burned: d.key == 5 || burned_key(d.bundle_keys[0]) || burned_key(d.bundle_keys[1]),
            shares_bundle_key: held_key(d.bundle_keys[0]) || held_key(d.bundle_keys[1]),
            shares_note: held_note(d.notes[0]) || held_note(d.notes[1]) || held_note(d.notes[2]),
        }
    }

    /// The screen against every relation a candidate can have to the
    /// state, with the budgets and the expiry far from binding:
    ///
    /// * The same payload hash resident, or an unburned bundle key held
    ///   resident or in flight, is a `Duplicate`.
    /// * A burned payload hash or bundle key is `Rejected`, unless the same
    ///   payload hash is resident.
    /// * A candidate with proofs to verify that spends a note a verified
    ///   entry holds, resident or in flight and unreleased, is `Rejected`,
    ///   unless a duplicate is found first.
    /// * Every other candidate is admitted, and a candidate with nothing to
    ///   verify is not checked for notes.
    ///
    /// One harness, not four: each would pay for the same symbolic screen.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::stub(std::hash::RandomState::new, crate::kani_stubs::fixed_random_state)]
    fn the_screen_refuses_by_what_a_candidate_shares() {
        let (draws, inspected, screened) = screened();
        let r = relations(&draws);
        let proven = inspected.needs_proof();
        if r.resident || (r.shares_bundle_key && !r.burned) {
            assert!(
                matches!(screened, Err(Admission::Duplicate { .. })),
                "a held payload hash or bundle key is not a duplicate"
            );
        }
        if r.burned && !r.resident {
            assert!(
                screened == Err(Admission::Refused(Refusal::Rejected)),
                "a burned key is not rejected"
            );
        }
        if proven && r.shares_note && !r.resident && !r.shares_bundle_key {
            assert!(
                screened == Err(Admission::Refused(Refusal::Rejected)),
                "a second spend of a held note is not rejected"
            );
        }
        let refused = r.resident || r.burned || r.shares_bundle_key || (proven && r.shares_note);
        assert_eq!(
            screened.is_ok(),
            !refused,
            "the screen admits other than exactly what no refusal reads"
        );
        kani::cover!(
            proven && r.shares_note && !r.resident && !r.burned && !r.shares_bundle_key,
            "a second spend is rejected for its note alone"
        );
        kani::cover!(
            proven && draws.notes.iter().any(|&i| i == 6 || i == 7) && screened.is_ok(),
            "a note a burn released is free again"
        );
        kani::cover!(
            !proven && r.shares_note && screened.is_ok(),
            "a candidate with nothing to verify is not checked for notes"
        );
        kani::cover!(
            r.shares_bundle_key
                && !r.resident
                && !r.burned
                && draws.bundle_keys.iter().any(|&i| i == 4 || i == 5),
            "a re-signing of a proof in flight collapses"
        );
        kani::cover!(r.burned && draws.key != 5, "a burned bundle key alone");
        kani::cover!(
            proven && screened.is_ok(),
            "a verified candidate is admitted"
        );
        // Nor are the candidate's drop and the answer's.
        std::mem::forget((inspected, screened));
    }

    /// The index invariant (`Inner::well_formed`), by induction. These
    /// harnesses take minutes each, so they are Kani proofs only with the
    /// `kani-induction` feature, which CI sets when the queue or admission
    /// code changes.
    #[cfg_attr(not(feature = "kani-induction"), allow(dead_code))]
    mod index_invariant {
        use super::*;

        // The index invariant (`Inner::well_formed`), by induction: each harness
        // starts from any state within the bound that keeps the invariant,
        // applies one operation, and checks that it still holds. Here the state
        // is symbolic. Bundle keys and nullifiers are drawn from the first three
        // values of their pools, so two entries share one or do not, and no
        // index holds more than three keys.

        /// Two keys drawn from the first three of `pool`.
        fn two_of(pool: &[[u8; 32]]) -> [[u8; 32]; 2] {
            [pool[draw(3)], pool[draw(3)]]
        }

        /// An entry under `key`: verified, with two drawn bundle keys and two
        /// drawn nullifiers, or keyless.
        fn any_entry(key: [u8; 32]) -> Entry {
            let keys = if kani::any() {
                Some((two_of(&BUNDLE_KEYS), two_of(&NULLIFIERS)))
            } else {
                None
            };
            entry(key, keys)
        }

        /// A state within the bound that keeps the index invariant: up to two
        /// resident entries, verified or keyless, under the first two payload
        /// hashes (a renaming of payload hashes reaches any other pair); up to
        /// one entry in flight under any of the first three, its nullifiers
        /// released or not; and up to one burned key. Built through
        /// `Inner::insert`, with `Inner::well_formed` assumed. Also returns the
        /// flight's entry when its nullifiers are unreleased: what a requeue
        /// puts back.
        fn any_well_formed() -> (Inner, Option<Entry>) {
            let mut q = Inner::new();
            q.burned = burn_set();
            if kani::any() {
                q.insert(any_entry(PAYLOADS[0]));
            }
            if kani::any() {
                q.insert(any_entry(PAYLOADS[1]));
            }
            let mut returning = None;
            if kani::any() {
                let entry = any_entry(PAYLOADS[draw(3)]);
                let released: bool = kani::any();
                let key = entry.key;
                let mut flight = flight_of(&entry);
                if released {
                    flight.nullifiers.clear();
                    std::mem::forget(entry);
                } else {
                    returning = Some(entry);
                }
                q.in_flight.insert(key, flight);
            }
            if kani::any() {
                let key = if kani::any() {
                    PAYLOADS[draw(4)]
                } else {
                    BUNDLE_KEYS[draw(3)]
                };
                q.burned.insert(key);
            }
            kani::assume(q.well_formed());
            (q, returning)
        }

        /// Removing an entry keeps the invariant.
        #[cfg_attr(feature = "kani-induction", kani::proof)]
        #[cfg_attr(feature = "kani-induction", kani::unwind(4))]
        fn removing_keeps_the_index_invariant() {
            let (mut q, returning) = any_well_formed();
            let removed = q.remove(&PAYLOADS[draw(3)]);
            let hit = removed.is_some();
            std::mem::forget(removed);
            assert!(q.well_formed(), "a removal broke the index invariant");
            kani::cover!(hit, "an entry is removed");
            std::mem::forget((q, returning));
        }

        /// A drain keeps the invariant. A bound of 5: the drain drops an
        /// array of four entry slots, a loop of four steps.
        #[cfg_attr(feature = "kani-induction", kani::proof)]
        #[cfg_attr(feature = "kani-induction", kani::unwind(5))]
        fn draining_keeps_the_index_invariant() {
            let (mut q, returning) = any_well_formed();
            let batch = q.drain();
            let drained = batch.len();
            std::mem::forget(batch);
            assert!(q.well_formed(), "a drain broke the index invariant");
            kani::cover!(drained == 2, "a drain of two");
            std::mem::forget((q, returning));
        }

        /// Burning a bundle key or a payload hash keeps the invariant.
        #[cfg_attr(feature = "kani-induction", kani::proof)]
        #[cfg_attr(feature = "kani-induction", kani::unwind(4))]
        fn a_burn_keeps_the_index_invariant() {
            let (mut q, returning) = any_well_formed();
            let before = q.entries.len();
            let key = if kani::any() {
                PAYLOADS[draw(3)]
            } else {
                BUNDLE_KEYS[draw(3)]
            };
            q.remember_burn(key);
            assert!(q.well_formed(), "a burn broke the index invariant");
            kani::cover!(q.entries.len() < before, "a burn removes a resident");
            std::mem::forget((q, returning));
        }

        /// Releasing the notes of an entry in flight keeps the invariant.
        #[cfg_attr(feature = "kani-induction", kani::proof)]
        #[cfg_attr(feature = "kani-induction", kani::unwind(4))]
        fn releasing_notes_keeps_the_index_invariant() {
            let (mut q, returning) = any_well_formed();
            q.release_notes(&PAYLOADS[draw(3)]);
            assert!(q.well_formed(), "a release broke the index invariant");
            std::mem::forget((q, returning));
        }

        /// Putting back the entry in flight, as a flush does for a retryable
        /// verdict, keeps the invariant: with any expiry and attempt count, and
        /// draining or not.
        #[cfg_attr(feature = "kani-induction", kani::proof)]
        #[cfg_attr(feature = "kani-induction", kani::unwind(4))]
        fn a_requeue_keeps_the_index_invariant() {
            let (mut q, returning) = any_well_formed();
            let mut held = false;
            if let Some(mut entry) = returning {
                entry.expiry = kani::any();
                entry.attempts = kani::any();
                let out = q.requeue(
                    vec![entry],
                    100,
                    crate::batcher::FLUSH_INTERVAL_BLOCKS,
                    crate::batcher::MINING_MARGIN,
                    kani::any(),
                );
                held = out.held == 1;
                assert!(q.well_formed(), "a requeue broke the index invariant");
            }
            kani::cover!(held, "the entry is put back");
            std::mem::forget(q);
        }
    }
}
