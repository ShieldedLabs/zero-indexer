//! The Orchard, Ironwood, and Sapling nullifiers the chain has already revealed, so a copy
//! of a mined transaction buys no place in the queue.
//!
//! A proof check prices forged junk, and leaves one free source of valid
//! proofs: transactions already on chain. Every NU6.3-era Orchard transaction
//! carries proofs that verify, and a ZIP 318 migration expires 30 to 60 days
//! after it is built, so on 2026-10-28 about 1,740 mined ones were still
//! admissible at the tip. Each could fill a proven-lane slot for free. The burn
//! set catches a copy after this hub publishes it once, and a restart empties
//! the burn set. This module refuses the copy before it is ever admitted: a
//! transaction whose Orchard, Ironwood, or Sapling nullifier the chain already
//! holds can never be mined again.
//!
//! The sets are read on the hub's own clock, never per submission, so it tells an
//! indexer nothing about what arrives (the same rule REVIEW.md sets against
//! `testmempoolaccept`). Each indexer is read on its own, through
//! `GetBlockRangeNullifiers` filtered to Sapling, Orchard, and Ironwood, from
//! NU6.3 activation (no older Orchard proof verifies under the hub's key) to
//! that indexer's tip, about 15 s of reads on mainnet, inside the 5-minute tip
//! warm-up. Orchard and Sapling share one set. Ironwood has its own, from the
//! same [`sync_from`]. Then every
//! [`SYNC_INTERVAL`] it re-reads from [`RESYNC_DEPTH`] blocks back, so a reorg
//! inside the tip tracker's allowance replaces what it saw. Each indexer runs
//! on its own task, and reads no higher than the tracked tip plus
//! [`RESYNC_DEPTH`].
//!
//! **Pinned Sapling nullifiers.** The Sapling verifying keys are unchanged
//! since Sapling activation, so a mined Sapling bundle from any year, re-signed
//! into a new transaction, still verifies, and only its old nullifiers refuse
//! it. The range from Sapling activation to NU6.3 is frozen. The hub binary
//! therefore carries the Sapling nullifiers of mainnet and testnet, compiled in
//! from `hub/data/sapling-nullifiers-<network>.bin`. Thus `EXPECTED_SHA256`
//! covers them. [`pinned`] gives the set of a network. A nullifier in the set
//! refuses a Sapling candidate with no quorum, because the build pins the file
//! and no indexer takes part in it. On regtest the pinned set is empty.
//!
//! Admission does not wait for the first read. The check is on when at least
//! `min(2, configured endpoints)` views are current. A full view and a view
//! that is not current abstain. The hub logs which state it is in on each
//! change.
//!
//! **Unanimity.** A nullifier refuses admission only when at least
//! `min(2, configured endpoints)` views are current and every one of them
//! reports it. A full view and a view that is not current abstain. Fewer
//! current views, or no views, refuses nothing.
//! One indexer sees every transaction this hub publishes, so a single view
//! does not refuse when another endpoint is configured.

// A panic in a diskless enclave destroys the queue (see `queue.rs`).
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use futures_util::future::join_all;
use zebra_chain::parameters::constants::activation_heights;

use crate::batcher::TipTracker;
use crate::chain::{ChainClient, HeightNullifiers};
use crate::config::Network;
use crate::queue::Watched;
use zero_indexer_proto::service::PoolType;

/// How often the set catches up with the tip. A block every 25 s since NU7,
/// so a copy of a just-mined transaction passes for at most about two blocks.
pub const SYNC_INTERVAL: Duration = Duration::from_secs(30);

/// How many blocks below what it last read each sync reads again. The tip
/// tracker allows a 10-block reorg; this matches it. Also how far an indexer's
/// tip may run above the tracked tip, and how far a view may lag it and still
/// count as current.
pub const RESYNC_DEPTH: u32 = crate::batcher::REORG_ALLOWANCE;

/// How far below its tip a view keeps each block's height, so that
/// [`ChainNullifiers::mined_at`] can say which block mined a flushed entry: the
/// latest it is asked, plus [`RESYNC_DEPTH`] for a view ahead of the tip.
const HEIGHT_DEPTH: u32 = crate::queue::CONFIRM_DEADLINE_BLOCKS + RESYNC_DEPTH;

/// How often an indexer's task looks for the tracked tip before its first read.
const FIRST_TIP_POLL: Duration = Duration::from_secs(1);

/// The most blocks per `GetBlockRangeNullifiers` call. The chain client dials a
/// new connection for each call, so a call costs about six round trips (TCP,
/// TLS, the request, TCP slow start) before its body arrives, and the read is
/// faster with fewer, larger calls. Measured 2026-11-23 from NU6.3 to the tip
/// (177 000 blocks) against an indexer 50 ms away: 53 s at 1 000 blocks a
/// call, 15 s at 5 000.
///
/// The densest 5 000 blocks, right after NU6.3 activation, came to 3.1 MB,
/// inside the chain client's 4 MiB body limit. 10 000 blocks there came to
/// 4.9 MB, over it.
///
/// A failed call halves its indexer's chunk, down to one block (at most about
/// 5,700 Sapling spends or 2,440 Orchard actions, a few hundred KB), and each
/// read that succeeds doubles it again up to
/// this size.
pub const SYNC_CHUNK_BLOCKS: u32 = 5000;

/// Nullifiers one indexer's view may hold. Mainnet had revealed 251,421
/// Orchard nullifiers since NU6.3 on 2026-10-29 (about 2.35 a block, so about
/// 2,700 a day), read in 67 s from a public lightwalletd. The cap leaves about
/// four years at that Orchard rate. That figure is Orchard only; Ironwood
/// nullifiers count toward the same cap. With Sapling the headroom is smaller
/// and is not measured. The cap bounds a hostile indexer to about 150 MB held.
///
/// The live Sapling, Orchard, and Ironwood nullifiers count toward it. A view that reaches
/// it stops recording and abstains. The check refuses only while at least
/// `min(2, configured endpoints)` views are not full and current. The hub logs
/// a full view at error, once. A full view clears when a reorg retreats it.
pub const MAX_NULLIFIERS_PER_INDEXER: usize = 1 << 22;

/// What the views show for one flushed entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Seen {
    /// Mined, at this height if a view still keeps it.
    Mined(Option<u32>),
    /// The views that vote on its prefixes do not all hold one of them.
    Absent,
    /// It has Ironwood prefixes only, and too few voting views read Ironwood.
    Unknown,
}

/// A nullifier as a view holds it: its first 16 bytes. Half the memory of the
/// full 32. A false match needs every indexer to report a chain nullifier that
/// shares 128 bits with the submitted one, which is about 2^-106 at the cap.
type Held = u128;

/// Views that must be voting before a nullifier can refuse admission.
fn voters_required(endpoints: usize) -> usize {
    endpoints.min(2)
}

fn held(nullifier: &[u8; 32]) -> Held {
    let mut prefix = [0; 16];
    prefix.copy_from_slice(&nullifier[..16]);
    Held::from_le_bytes(prefix)
}

/// The bytes of a pinned nullifier file: each nullifier in the [`Held`] form,
/// sorted ascending, with duplicates removed, 16 bytes each, with no header.
pub fn encode_pinned(nullifiers: impl IntoIterator<Item = [u8; 32]>) -> Vec<u8> {
    let mut held: Vec<Held> = nullifiers.into_iter().map(|nf| held(&nf)).collect();
    held.sort_unstable();
    held.dedup();
    held.iter().flat_map(|value| value.to_le_bytes()).collect()
}

/// Entries in [`PINNED_MAINNET`].
const PINNED_MAINNET_ENTRIES: usize = 2_125_756;

/// Entries in [`PINNED_TESTNET`].
const PINNED_TESTNET_ENTRIES: usize = 40_075;

/// The Sapling spend nullifiers of mainnet blocks 419,200 to 3,428,142, as
/// [`encode_pinned`] writes them. Git LFS stores the file.
static PINNED_MAINNET: &[u8] = include_bytes!("../data/sapling-nullifiers-mainnet.bin");

/// The Sapling spend nullifiers of testnet blocks 280,000 to 4,133,999, as
/// [`encode_pinned`] writes them. Git LFS stores the file.
static PINNED_TESTNET: &[u8] = include_bytes!("../data/sapling-nullifiers-testnet.bin");

// When Git LFS is absent, the checkout holds short pointer files in place of the data.
const _: () = assert!(
    PINNED_MAINNET.len() == PINNED_MAINNET_ENTRIES * 16,
    "hub/data/sapling-nullifiers-mainnet.bin has the wrong length: run `git lfs pull`"
);
const _: () = assert!(
    PINNED_TESTNET.len() == PINNED_TESTNET_ENTRIES * 16,
    "hub/data/sapling-nullifiers-testnet.bin has the wrong length: run `git lfs pull`"
);

/// The pinned Sapling nullifiers of `network`, below [`sync_from`]. Empty on
/// regtest.
pub fn pinned(network: Network) -> &'static [u8] {
    match network {
        Network::Mainnet => PINNED_MAINNET,
        Network::Testnet => PINNED_TESTNET,
        Network::Regtest => &[],
    }
}

/// Whether `pinned`, bytes that [`encode_pinned`] wrote, holds `nullifier`.
fn pinned_holds(pinned: &[u8], nullifier: &[u8; 32]) -> bool {
    let (entries, _) = pinned.as_chunks::<16>();
    entries
        .binary_search_by_key(&held(nullifier), |entry| Held::from_le_bytes(*entry))
        .is_ok()
}

/// The first height whose Orchard proofs verify under the hub's key, and the
/// start of the live read. The pinned Sapling file holds the blocks below it.
pub fn sync_from(network: Network) -> u32 {
    match network {
        Network::Mainnet => activation_heights::mainnet::NU6_3.0,
        Network::Testnet => activation_heights::testnet::NU6_3.0,
        // A regtest chain is short, and its upgrades activate where its config
        // says, so it is read from the start.
        Network::Regtest => 1,
    }
}

/// One upward read of an indexer's nullifiers: what it holds, how far it
/// reached, the size of its next read, and whether it reached the cap.
///
/// Orchard and Sapling share `nullifiers`. Ironwood is `ironwood`. A hit in
/// one set is not a hit in the other. Both count toward the one cap.
struct Scan {
    nullifiers: HashSet<Held>,
    ironwood: HashSet<Held>,
    /// The highest height read so far. `None` before the first read.
    to: Option<u32>,
    /// Blocks in the next read. See [`SYNC_CHUNK_BLOCKS`].
    chunk: u32,
    /// Set when this scan dropped nullifiers at [`MAX_NULLIFIERS_PER_INDEXER`].
    full: bool,
}

impl Default for Scan {
    fn default() -> Self {
        Self {
            nullifiers: HashSet::new(),
            ironwood: HashSet::new(),
            to: None,
            chunk: SYNC_CHUNK_BLOCKS,
            full: false,
        }
    }
}

impl Scan {
    /// Halve the chunk after a failed read, or double it after one that
    /// succeeded, within `1..=SYNC_CHUNK_BLOCKS`.
    fn adapt_chunk(&mut self, read_ok: bool) {
        self.chunk = if read_ok {
            self.chunk.saturating_mul(2).min(SYNC_CHUNK_BLOCKS)
        } else {
            (self.chunk / 2).max(1)
        };
    }
}

/// Both lists of one height, as prefixes, so a reorg removes each from its
/// own set.
struct Stored {
    shielded: Vec<Held>,
    ironwood: Vec<Held>,
}

/// One indexer's account of the chain's Orchard, Ironwood, and Sapling
/// nullifiers: the live range from [`sync_from`].
#[derive(Default)]
struct View {
    /// The Sapling and Orchard nullifiers from [`sync_from`], and the Ironwood
    /// nullifiers beside them.
    live: Scan,
    /// The live blocks a later read can replace: those inside
    /// [`RESYNC_DEPTH`] of `live.to`. Older blocks live in the sets alone.
    by_height: BTreeMap<u32, Stored>,
    /// Whether this indexer's last live read succeeded. A view whose indexer
    /// failed, or fell back, holds what it saw before and may hold a block a
    /// reorg has since taken back.
    fresh: bool,
    /// Set when a range was stored without Ironwood. The view still votes for
    /// Orchard and Sapling. It abstains for Ironwood. A 200 with empty
    /// `ironwood_actions` does not set this: that vote says those prefixes are
    /// absent. [`Default`] leaves this false.
    ironwood_blind: bool,
    /// The indexer answered gRPC 3 or 12 for `PoolType::Ironwood`. Later reads
    /// skip that pool and do not shrink the chunk. Cleared only by process
    /// start. [`Default`] leaves this false.
    ironwood_unsupported: bool,
    /// Lowest height stored with no Ironwood nullifiers after a one-block
    /// fallback. The next round re-reads from here. `None` when the gap is
    /// closed, or when the pool was rejected and there is nothing to retry.
    ironwood_hole: Option<u32>,
}

impl View {
    /// Whether the live scan dropped nullifiers at the cap.
    fn full(&self) -> bool {
        self.live.full
    }

    /// Current at `tip`: within [`RESYNC_DEPTH`] of it, last read
    /// successfully, and not full.
    fn is_current(&self, tip: u32) -> bool {
        self.fresh
            && !self.full()
            && self
                .live
                .to
                .is_some_and(|synced| synced >= tip.saturating_sub(RESYNC_DEPTH))
    }

    /// Whether the view holds `nullifier` in the Orchard and Sapling set.
    fn holds(&self, nullifier: &Held) -> bool {
        self.live.nullifiers.contains(nullifier)
    }

    /// The kept height whose block holds `nullifier`, in either set.
    fn height_of(&self, nullifier: Held) -> Option<u32> {
        self.by_height
            .iter()
            .find(|(_, block)| {
                block.shielded.contains(&nullifier) || block.ironwood.contains(&nullifier)
            })
            .map(|(height, _)| *height)
    }

    /// Whether the view holds `nullifier` in the Ironwood set.
    fn holds_ironwood(&self, nullifier: &Held) -> bool {
        self.live.ironwood.contains(nullifier)
    }

    /// Whether `more` nullifiers would take the view past the cap. Both sets
    /// count.
    fn over_cap(&self, more: usize) -> bool {
        self.live
            .nullifiers
            .len()
            .saturating_add(self.live.ironwood.len())
            .saturating_add(more)
            > MAX_NULLIFIERS_PER_INDEXER
    }

    /// Replace everything held from `start` up with `blocks`, read for
    /// `start..=end`. Reads run upward, so anything above `end` is a block a
    /// reorg took back, or one the next read in this round brings back.
    ///
    /// A height is stored when either list is non-empty. Removing a height
    /// takes each prefix out of its own set: an Ironwood prefix never leaves
    /// the Orchard set, and the reverse.
    ///
    /// A height that would pass the cap is skipped whole, and the view is
    /// marked full. Returns whether this read made the view full.
    fn replace(&mut self, start: u32, end: u32, blocks: Vec<(u32, HeightNullifiers)>) -> bool {
        let was_full = self.full();
        let stale: Vec<u32> = self.by_height.range(start..).map(|(h, _)| *h).collect();
        for height in stale {
            if let Some(old) = self.by_height.remove(&height) {
                for nullifier in old.shielded {
                    self.live.nullifiers.remove(&nullifier);
                }
                for nullifier in old.ironwood {
                    self.live.ironwood.remove(&nullifier);
                }
            }
        }
        for (height, block) in blocks {
            if block.shielded.is_empty() && block.ironwood.is_empty() {
                continue;
            }
            let more = block.shielded.len().saturating_add(block.ironwood.len());
            if self.full() || self.over_cap(more) {
                self.live.full = true;
                continue;
            }
            let shielded: Vec<Held> = block.shielded.iter().map(held).collect();
            let ironwood: Vec<Held> = block.ironwood.iter().map(held).collect();
            self.live.nullifiers.extend(shielded.iter().copied());
            self.live.ironwood.extend(ironwood.iter().copied());
            self.by_height.insert(height, Stored { shielded, ironwood });
        }
        self.live.to = Some(end);
        self.fresh = true;
        // A later read starts no lower than `end - RESYNC_DEPTH + 1`.
        self.by_height = self
            .by_height
            .split_off(&end.saturating_sub(HEIGHT_DEPTH).saturating_add(1));
        self.full() && !was_full
    }
}

/// Whether the nullifier check is refusing copies, and why it is not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NullifierCheck {
    On,
    /// Fewer than `min(2, configured endpoints)` views are current.
    Quorum,
}

impl NullifierCheck {
    fn reason(self) -> Option<&'static str> {
        match self {
            Self::On => None,
            Self::Quorum => Some("quorum"),
        }
    }
}

/// The Orchard, Ironwood, and Sapling nullifiers every indexer has seen revealed.
pub struct ChainNullifiers {
    /// One per endpoint, in [`ChainClient::endpoints`] order.
    views: Vec<Mutex<View>>,
    /// The Sapling nullifiers below [`sync_from`], as [`encode_pinned`] writes
    /// them. Empty unless [`Self::with_pinned`] sets them.
    pinned: &'static [u8],
}

impl ChainNullifiers {
    pub fn new(endpoints: usize) -> Self {
        Self {
            views: (0..endpoints)
                .map(|_| Mutex::new(View::default()))
                .collect(),
            pinned: &[],
        }
    }

    /// Refuse a Sapling candidate whose nullifier is in `pinned`, bytes that
    /// [`encode_pinned`] wrote.
    pub fn with_pinned(self, pinned: &'static [u8]) -> Self {
        Self { pinned, ..self }
    }

    fn view(&self, endpoint: usize) -> Option<MutexGuard<'_, View>> {
        self.views.get(endpoint).map(|view| match view.lock() {
            Ok(view) => view,
            Err(poison) => poison.into_inner(),
        })
    }

    /// Every view, locked in endpoint order, for one decision. The guards stay
    /// held together so a view cannot become full after it has been counted.
    fn locked(&self) -> Vec<MutexGuard<'_, View>> {
        self.views
            .iter()
            .map(|view| match view.lock() {
                Ok(view) => view,
                Err(poison) => poison.into_inner(),
            })
            .collect()
    }

    /// Whether enough current views report one of `nullifiers` as revealed.
    ///
    /// A view that is not current at `tip` abstains, and so does a full view.
    /// At least `min(2, configured endpoints)` views must be voting, and every
    /// voting view must contain the candidate. Fewer voting views, or no views,
    /// returns false. [`View::ironwood_blind`] does not abstain here: this
    /// reads the Orchard and Sapling set.
    pub fn any_revealed(&self, nullifiers: &[[u8; 32]], tip: u32) -> bool {
        self.revealed_by_quorum(nullifiers, tip, false)
    }

    /// Whether enough current views report one of `nullifiers` as a mined
    /// Ironwood nullifier.
    ///
    /// Same quorum as [`Self::any_revealed`]: one prefix that every voting view
    /// holds. A view with [`View::ironwood_blind`] abstains the way a view that
    /// is not current does: it is not counted, and the candidate is not
    /// required to be in it. This reads only the Ironwood set. It does not
    /// consult the pinned Sapling file.
    pub fn any_ironwood_revealed(&self, nullifiers: &[[u8; 32]], tip: u32) -> bool {
        self.revealed_by_quorum(nullifiers, tip, true)
    }

    /// One candidate prefix that every voting view holds, then
    /// `voting >= voters_required`. `ironwood` selects the set and makes a
    /// blind view abstain.
    fn revealed_by_quorum(&self, nullifiers: &[[u8; 32]], tip: u32, ironwood: bool) -> bool {
        if self.views.is_empty() {
            return false;
        }
        let views = self.locked();
        let mut candidates: Vec<Held> = nullifiers.iter().map(held).collect();
        let mut voting = 0usize;
        for view in &views {
            if !view.is_current(tip) || (ironwood && view.ironwood_blind) {
                continue;
            }
            voting += 1;
            candidates.retain(|nullifier| {
                if ironwood {
                    view.holds_ironwood(nullifier)
                } else {
                    view.holds(nullifier)
                }
            });
            if candidates.is_empty() {
                return false;
            }
        }
        voting >= voters_required(views.len())
    }

    /// [`Self::any_revealed`] for Sapling nullifiers, or true when the pinned
    /// set holds one of them. The pinned set needs no quorum.
    pub fn any_sapling_revealed(&self, nullifiers: &[[u8; 32]], tip: u32) -> bool {
        nullifiers
            .iter()
            .any(|nullifier| pinned_holds(self.pinned, nullifier))
            || self.any_revealed(nullifiers, tip)
    }

    /// On, or `Quorum` when fewer than `min(2, configured endpoints)` views
    /// are current.
    fn nullifier_check(&self, tip: u32) -> NullifierCheck {
        if self.views.is_empty() {
            return NullifierCheck::Quorum;
        }
        if self.current(tip) >= voters_required(self.views.len()) {
            NullifierCheck::On
        } else {
            NullifierCheck::Quorum
        }
    }

    /// What the views show for each of `entries`. The quorum is that of
    /// [`Self::any_revealed`] and [`Self::any_ironwood_revealed`]: one prefix
    /// that every voting view holds. A view votes only if it is current at
    /// `tip` and has read through `through`, since its missing a prefix is
    /// read as the chain missing it. A view blind to Ironwood votes on the
    /// Orchard and Sapling prefixes and abstains for the Ironwood ones. `None`
    /// when too few views can vote. Otherwise one item per entry.
    pub(crate) fn mined_at(
        &self,
        entries: &[Watched],
        through: u32,
        tip: u32,
    ) -> Option<Vec<Seen>> {
        if self.views.is_empty() {
            return None;
        }
        let views = self.locked();
        let required = voters_required(views.len());
        let voting: Vec<&View> = views
            .iter()
            .map(|view| &**view)
            .filter(|view| view.is_current(tip) && view.live.to.is_some_and(|read| read >= through))
            .collect();
        if voting.len() < required {
            return None;
        }
        let sighted: Vec<&View> = voting
            .iter()
            .copied()
            .filter(|view| !view.ironwood_blind)
            .collect();
        let ironwood_judged = sighted.len() >= required;
        Some(
            entries
                .iter()
                .map(|entry| {
                    let shielded = entry
                        .shielded
                        .iter()
                        .copied()
                        .map(Held::from_le_bytes)
                        .find(|p| voting.iter().all(|view| view.holds(p)));
                    if let Some(p) = shielded {
                        return Seen::Mined(voting.iter().find_map(|view| view.height_of(p)));
                    }
                    if !ironwood_judged {
                        // A mined entry shows every nullifier it has, so it is
                        // judged by an Orchard or Sapling prefix alone.
                        return if entry.shielded.is_empty() {
                            Seen::Unknown
                        } else {
                            Seen::Absent
                        };
                    }
                    entry
                        .ironwood
                        .iter()
                        .copied()
                        .map(Held::from_le_bytes)
                        .find(|p| sighted.iter().all(|view| view.holds_ironwood(p)))
                        .map_or(Seen::Absent, |p| {
                            Seen::Mined(sighted.iter().find_map(|view| view.height_of(p)))
                        })
                })
                .collect(),
        )
    }

    /// How many views are current at `tip`: within [`RESYNC_DEPTH`] of it,
    /// last read successfully, and not full.
    fn current(&self, tip: u32) -> usize {
        self.locked()
            .iter()
            .filter(|view| view.is_current(tip))
            .count()
    }

    /// Record what `endpoint` reported for `start..=end`, replacing whatever it
    /// reported there before. Returns whether this read made its view full.
    pub fn record(
        &self,
        endpoint: usize,
        start: u32,
        end: u32,
        blocks: Vec<(u32, HeightNullifiers)>,
    ) -> bool {
        self.view(endpoint)
            .is_some_and(|mut view| view.replace(start, end, blocks))
    }

    /// Record a Sapling+Orchard retry and mark the view blind to Ironwood,
    /// under the one view lock. Returns whether this read made the view full.
    fn record_blind(
        &self,
        endpoint: usize,
        start: u32,
        end: u32,
        blocks: Vec<(u32, HeightNullifiers)>,
    ) -> bool {
        self.view(endpoint).is_some_and(|mut view| {
            let became_full = view.replace(start, end, blocks);
            view.ironwood_blind = true;
            became_full
        })
    }

    /// The round started at `start` and every chunk included Ironwood. Drop the
    /// blind flag when that range covers the hole. A pool the indexer rejected
    /// stays blind.
    fn clear_ironwood_blind(&self, endpoint: usize, start: u32) {
        if let Some(mut view) = self.view(endpoint) {
            if view.ironwood_unsupported {
                return;
            }
            if view.ironwood_hole.is_some_and(|hole| start <= hole) {
                view.ironwood_blind = false;
                view.ironwood_hole = None;
            }
        }
    }

    /// Remember that `height` was stored with no Ironwood nullifiers.
    fn note_ironwood_hole(&self, endpoint: usize, height: u32) {
        if let Some(mut view) = self.view(endpoint) {
            view.ironwood_hole = Some(view.ironwood_hole.map_or(height, |hole| hole.min(height)));
        }
    }

    /// This indexer rejects the Ironwood pool. Stop asking, and do not rewind.
    fn mark_ironwood_unsupported(&self, endpoint: usize) {
        if let Some(mut view) = self.view(endpoint) {
            view.ironwood_unsupported = true;
            view.ironwood_blind = true;
        }
    }

    fn ironwood_unsupported(&self, endpoint: usize) -> bool {
        self.view(endpoint)
            .is_some_and(|view| view.ironwood_unsupported)
    }

    /// Where the next read starts. A hole pulls it back so the gap is filled.
    /// A rejected pool does not: re-reading it would only fail again.
    fn ironwood_resume(&self, endpoint: usize, from: u32) -> u32 {
        let resume = self.resume_from(endpoint, from);
        self.view(endpoint).map_or(resume, |view| {
            if view.ironwood_unsupported {
                resume
            } else {
                view.ironwood_hole
                    .map_or(resume, |hole| resume.min(hole).max(from))
            }
        })
    }

    /// Enough current views are voting for Ironwood. A blind view abstains.
    fn ironwood_check_on(&self, tip: u32) -> bool {
        if self.views.is_empty() {
            return false;
        }
        let voting = self
            .locked()
            .iter()
            .filter(|view| view.is_current(tip) && !view.ironwood_blind)
            .count();
        voting >= voters_required(self.views.len())
    }

    /// Blind one view to Ironwood. Tests use this; a live view is blinded only
    /// by [`Self::record_blind`].
    #[cfg(test)]
    pub(crate) fn set_ironwood_blind(&self, endpoint: usize) {
        if let Some(mut view) = self.view(endpoint) {
            view.ironwood_blind = true;
        }
    }

    /// Whether `endpoint`'s tip fell more than [`RESYNC_DEPTH`] below what its
    /// view already read. Blocks that deep have left `by_height`, so no read
    /// can replace them, and their nullifiers may be a reorg's orphans. The
    /// view's live range is then emptied, and the next round re-reads it from
    /// `from`; until that read is current it refuses nothing.
    fn retreated(&self, endpoint: usize, from: u32, tip: u32) -> bool {
        let synced = self.view(endpoint).and_then(|view| view.live.to);
        let retreated = synced.is_some() && self.resume_from(endpoint, from) > tip;
        if retreated {
            if let Some(mut view) = self.view(endpoint) {
                view.live = Scan {
                    chunk: view.live.chunk,
                    ..Scan::default()
                };
                view.by_height.clear();
                view.fresh = false;
            }
        }
        retreated
    }

    /// Mark `endpoint`'s view not current until its next successful read.
    fn mark_stale(&self, endpoint: usize) {
        if let Some(mut view) = self.view(endpoint) {
            view.fresh = false;
        }
    }

    fn chunk(&self, endpoint: usize) -> u32 {
        self.view(endpoint)
            .map_or(SYNC_CHUNK_BLOCKS, |view| view.live.chunk)
    }

    /// Halve `endpoint`'s chunk after a failed read, or double it after one
    /// that succeeded, within `1..=SYNC_CHUNK_BLOCKS`.
    fn adapt_chunk(&self, endpoint: usize, read_ok: bool) {
        if let Some(mut view) = self.view(endpoint) {
            view.live.adapt_chunk(read_ok);
        }
    }

    /// How many nullifiers each indexer's view holds, for the operator's log.
    pub fn held(&self) -> Vec<usize> {
        (0..self.views.len())
            .map(|endpoint| {
                self.view(endpoint).map_or(0, |view| {
                    view.live
                        .nullifiers
                        .len()
                        .saturating_add(view.live.ironwood.len())
                })
            })
            .collect()
    }

    /// The height each indexer's view reaches, for the operator's log.
    pub fn synced_to(&self) -> Vec<Option<u32>> {
        (0..self.views.len())
            .map(|endpoint| self.view(endpoint).and_then(|view| view.live.to))
            .collect()
    }

    /// Where `endpoint`'s next read starts.
    fn resume_from(&self, endpoint: usize, from: u32) -> u32 {
        self.view(endpoint)
            .and_then(|view| view.live.to)
            .map_or(from, |synced| {
                synced
                    .saturating_sub(RESYNC_DEPTH)
                    .saturating_add(1)
                    .max(from)
            })
    }
}

/// Bring every indexer's view up to its own tip, capped at `max_tip`, all at
/// once. Returns how many views ended the round current. [`run`] reads each
/// indexer on its own task instead; this is one round of all of them.
pub async fn sync_once(
    spent: &ChainNullifiers,
    chain: &ChainClient,
    from: u32,
    max_tip: u32,
) -> usize {
    let rounds = chain
        .endpoints()
        .iter()
        .enumerate()
        .map(|(endpoint, addr)| sync_endpoint(spent, chain, endpoint, *addr, from, max_tip));
    join_all(rounds).await.into_iter().filter(|ok| *ok).count()
}

/// Bring one indexer's view up to its tip, capped at `max_tip`.
///
/// An indexer that fails keeps what it had and is retried next round. Logged at
/// warn, by endpoint and reason, never by anything a submission carried.
async fn sync_endpoint(
    spent: &ChainNullifiers,
    chain: &ChainClient,
    endpoint: usize,
    addr: SocketAddr,
    from: u32,
    max_tip: u32,
) -> bool {
    let tip = match chain.tip_height_of(addr).await {
        Ok(tip) => tip.min(max_tip),
        Err(err) => {
            spent.mark_stale(endpoint);
            tracing::warn!(%addr, reason = %err, "nullifier sync: no tip from this indexer");
            return false;
        }
    };
    if spent.retreated(endpoint, from, tip) {
        tracing::warn!(
            %addr,
            tip,
            "nullifier sync: this indexer's tip fell past the reorg window; its view is \
             emptied and re-read from the start"
        );
        return false;
    }
    let mut start = spent.ironwood_resume(endpoint, from);
    // A window-only reread does not cover a hole below it, so it does not
    // clear the blind flag. A rejected pool never clears it.
    let started = start;
    let mut every_chunk_combined = true;
    while start <= tip {
        if spent.ironwood_unsupported(endpoint) {
            let end = chunk_end(spent, endpoint, start, tip);
            if !fallback_shielded(spent, chain, endpoint, addr, start, end, false).await {
                return false;
            }
            every_chunk_combined = false;
            start = end.saturating_add(1);
            continue;
        }
        let end = chunk_end(spent, endpoint, start, tip);
        match chain.nullifiers(addr, start, end, LIVE_POOLS).await {
            Ok(blocks) => {
                if spent.record(endpoint, start, end, blocks) {
                    tracing::error!(
                        %addr,
                        cap = MAX_NULLIFIERS_PER_INDEXER,
                        height = end,
                        "nullifier set full for this indexer; this view abstains"
                    );
                }
                spent.adapt_chunk(endpoint, true);
                start = end.saturating_add(1);
            }
            Err(err) if crate::chain::grpc_status_rejects_pool(&err) => {
                // The pool is not served. Record Sapling and Orchard at this
                // chunk size. Shrinking would walk the rest of the chain one
                // block at a time, and the Orchard check would stay off.
                every_chunk_combined = false;
                spent.mark_ironwood_unsupported(endpoint);
                tracing::warn!(
                    %addr,
                    start,
                    end,
                    reason = %err,
                    "nullifier sync: indexer rejected the Ironwood pool; reading Sapling and Orchard"
                );
                if !fallback_shielded(spent, chain, endpoint, addr, start, end, false).await {
                    return false;
                }
                start = end.saturating_add(1);
            }
            Err(err) if spent.chunk(endpoint) > 1 => {
                // Same start, smaller end, still asking for Ironwood. The
                // range is not recorded until a combined read fits. This
                // attempt is not a stored chunk, so a later combined record
                // of the hole can still clear the blind flag.
                spent.adapt_chunk(endpoint, false);
                tracing::warn!(
                    %addr,
                    start,
                    end,
                    next_chunk = spent.chunk(endpoint),
                    reason = %err,
                    "nullifier sync: Ironwood read failed; retrying a smaller range"
                );
            }
            Err(err) => {
                every_chunk_combined = false;
                tracing::warn!(
                    %addr,
                    start,
                    end,
                    reason = %err,
                    "nullifier sync: one-block Ironwood read failed; reading Sapling and Orchard"
                );
                if !fallback_shielded(spent, chain, endpoint, addr, start, end, true).await {
                    return false;
                }
                start = end.saturating_add(1);
            }
        }
    }
    if every_chunk_combined {
        spent.clear_ironwood_blind(endpoint, started);
    }
    true
}

fn chunk_end(spent: &ChainNullifiers, endpoint: usize, start: u32, tip: u32) -> u32 {
    start
        .saturating_add(spent.chunk(endpoint).saturating_sub(1))
        .min(tip)
}

/// Record `start..=end` with Sapling and Orchard only, and keep the chunk.
/// `hole` remembers `start` so the next round re-reads it with Ironwood.
/// Returns false when that read failed and the view is stale.
async fn fallback_shielded(
    spent: &ChainNullifiers,
    chain: &ChainClient,
    endpoint: usize,
    addr: SocketAddr,
    start: u32,
    end: u32,
    hole: bool,
) -> bool {
    match chain.nullifiers(addr, start, end, SHIELDED_POOLS).await {
        Ok(blocks) => {
            if spent.record_blind(endpoint, start, end, blocks) {
                tracing::error!(
                    %addr,
                    cap = MAX_NULLIFIERS_PER_INDEXER,
                    height = end,
                    "nullifier set full for this indexer; this view abstains"
                );
            }
            if hole {
                spent.note_ironwood_hole(endpoint, start);
            }
            spent.adapt_chunk(endpoint, true);
            true
        }
        Err(err) => {
            spent.mark_stale(endpoint);
            spent.adapt_chunk(endpoint, false);
            tracing::warn!(
                %addr,
                start,
                end,
                next_chunk = spent.chunk(endpoint),
                reason = %err,
                "nullifier sync: read failed"
            );
            false
        }
    }
}

/// The pools the live range reads: Sapling, Orchard, and Ironwood, in one call.
const LIVE_POOLS: &[PoolType] = &[PoolType::Sapling, PoolType::Orchard, PoolType::Ironwood];

/// The retry when that call fails: today's Sapling and Orchard read, with no
/// Ironwood. The view then abstains for Ironwood only.
const SHIELDED_POOLS: &[PoolType] = &[PoolType::Sapling, PoolType::Orchard];

/// Keep the set current for the life of the process: one task per indexer,
/// and this one logging whether the check is on, at each change.
pub async fn run(
    spent: Arc<ChainNullifiers>,
    chain: Arc<ChainClient>,
    tip: Arc<TipTracker>,
    network: Network,
) {
    let from = sync_from(network);
    for (endpoint, addr) in chain.endpoints().iter().copied().enumerate() {
        tokio::spawn(sync_forever(
            spent.clone(),
            chain.clone(),
            tip.clone(),
            endpoint,
            addr,
            from,
        ));
    }

    let started = Instant::now();
    let mut state: Option<(NullifierCheck, bool)> = None;
    loop {
        let observed = tip.observed_height();
        if observed > 0 {
            let current = spent.current(observed);
            let now = spent.nullifier_check(observed);
            let ironwood = spent.ironwood_check_on(observed);
            if state != Some((now, ironwood)) {
                state = Some((now, ironwood));
                if now == NullifierCheck::On && ironwood {
                    tracing::info!(
                        synced_to = ?spent.synced_to(),
                        held = ?spent.held(),
                        elapsed_s = started.elapsed().as_secs(),
                        "nullifier set synced; copies of mined Orchard, Ironwood, and Sapling transactions are refused"
                    );
                } else if now == NullifierCheck::On {
                    tracing::info!(
                        synced_to = ?spent.synced_to(),
                        held = ?spent.held(),
                        elapsed_s = started.elapsed().as_secs(),
                        "nullifier set synced; copies of mined Orchard and Sapling transactions are refused; Ironwood copies pass"
                    );
                } else if let Some(reason) = now.reason() {
                    tracing::warn!(
                        current,
                        indexers = spent.views.len(),
                        tip = observed,
                        reason,
                        synced_to = ?spent.synced_to(),
                        held = ?spent.held(),
                        "nullifier check is off; copies of mined Orchard, Ironwood, and Sapling transactions pass"
                    );
                }
            }
        }
        tokio::time::sleep(SYNC_INTERVAL).await;
    }
}

/// One indexer's reads, for the life of the process. Waits for the tip
/// tracker's first answer, which caps each read.
async fn sync_forever(
    spent: Arc<ChainNullifiers>,
    chain: Arc<ChainClient>,
    tip: Arc<TipTracker>,
    endpoint: usize,
    addr: SocketAddr,
    from: u32,
) {
    loop {
        let observed = tip.observed_height();
        if observed == 0 {
            tokio::time::sleep(FIRST_TIP_POLL).await;
            continue;
        }
        let max_tip = observed.saturating_add(RESYNC_DEPTH);
        sync_endpoint(&spent, &chain, endpoint, addr, from, max_tip).await;
        tokio::time::sleep(SYNC_INTERVAL).await;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn nf(seed: u8) -> [u8; 32] {
        [seed; 32]
    }

    #[test]
    fn a_nullifier_counts_only_when_every_indexer_reports_it() {
        let set = ChainNullifiers::new(2);
        set.record(
            0,
            100,
            101,
            vec![(100, HeightNullifiers::shielded(vec![nf(1), nf(2)]))],
        );
        assert!(
            !set.any_revealed(&[nf(1)], 101),
            "one indexer alone decides nothing"
        );

        set.record(
            1,
            100,
            101,
            vec![(101, HeightNullifiers::shielded(vec![nf(1)]))],
        );
        assert!(
            set.any_revealed(&[nf(9), nf(1)], 101),
            "any revealed nullifier is enough"
        );
        assert!(
            !set.any_revealed(&[nf(2)], 101),
            "the second indexer never reported it"
        );
    }

    #[test]
    fn a_split_ironwood_report_refuses_nothing() {
        let set = ChainNullifiers::new(2);
        set.record(
            0,
            100,
            101,
            vec![(100, HeightNullifiers::ironwood(vec![nf(1)]))],
        );
        set.record(
            1,
            100,
            101,
            vec![(101, HeightNullifiers::ironwood(vec![nf(2)]))],
        );
        assert!(!set.any_ironwood_revealed(&[nf(1), nf(2)], 101));
        assert!(!set.any_revealed(&[nf(1), nf(2)], 101));
    }

    #[test]
    fn ironwood_and_shielded_do_not_answer_for_each_other() {
        let set = ChainNullifiers::new(1);
        set.record(
            0,
            100,
            101,
            vec![(
                100,
                HeightNullifiers {
                    shielded: vec![nf(2)],
                    ironwood: vec![nf(1)],
                },
            )],
        );
        assert!(set.any_ironwood_revealed(&[nf(1)], 101));
        assert!(!set.any_revealed(&[nf(1)], 101));
        assert!(set.any_revealed(&[nf(2)], 101));
        assert!(!set.any_ironwood_revealed(&[nf(2)], 101));
    }

    #[test]
    fn an_ironwood_blind_view_abstains_and_is_not_a_vote_against() {
        let one = ChainNullifiers::new(1);
        one.record(
            0,
            100,
            101,
            vec![(
                101,
                HeightNullifiers {
                    shielded: vec![nf(2)],
                    ironwood: vec![nf(1)],
                },
            )],
        );
        one.set_ironwood_blind(0);
        assert!(!one.any_ironwood_revealed(&[nf(1)], 101));
        assert!(one.any_revealed(&[nf(2)], 101));

        // The blind view does not hold the Ironwood prefix. Retaining against
        // it would empty the candidate. It abstains, so the other two votes
        // are enough.
        let set = ChainNullifiers::new(3);
        set.record(
            0,
            100,
            101,
            vec![(101, HeightNullifiers::shielded(vec![nf(2)]))],
        );
        for endpoint in 1..3 {
            set.record(
                endpoint,
                100,
                101,
                vec![(
                    101,
                    HeightNullifiers {
                        shielded: vec![nf(2)],
                        ironwood: vec![nf(1)],
                    },
                )],
            );
        }
        set.set_ironwood_blind(0);
        assert!(set.any_ironwood_revealed(&[nf(1)], 101));
        assert!(set.any_revealed(&[nf(2)], 101));
    }

    #[test]
    fn the_pinned_encoding_sorts_dedups_and_writes_the_held_form() {
        let mut high = [0; 32];
        high[15] = 1; // The most significant byte of the little-endian prefix.
        let mut low = [0xff; 32];
        low[15] = 0;
        let bytes = encode_pinned([high, low, high]);
        assert_eq!(bytes.len(), 32, "the duplicate is removed");
        assert_eq!(bytes[..16], low[..16], "the smaller value is first");
        assert_eq!(bytes[16..], high[..16], "each entry is the 16-byte prefix");
        assert_eq!(
            bytes,
            encode_pinned([low, high]),
            "each input order gives the same bytes"
        );
        assert!(encode_pinned([]).is_empty());
    }

    #[test]
    fn no_indexers_reveal_nothing() {
        assert!(!ChainNullifiers::new(0).any_revealed(&[nf(1)], 100));
        assert!(!ChainNullifiers::new(0).any_ironwood_revealed(&[nf(1)], 100));
    }

    #[test]
    fn a_re_read_replaces_what_a_reorg_took_back() {
        let set = ChainNullifiers::new(1);
        set.record(
            0,
            100,
            110,
            vec![
                (105, HeightNullifiers::shielded(vec![nf(1)])),
                (110, HeightNullifiers::shielded(vec![nf(2)])),
            ],
        );
        assert!(set.any_revealed(&[nf(2)], 110));

        // Blocks 101.. re-read after a reorg: 110 now holds a different
        // transaction, and 105 stays as it was.
        set.record(
            0,
            101,
            111,
            vec![
                (105, HeightNullifiers::shielded(vec![nf(1)])),
                (111, HeightNullifiers::shielded(vec![nf(3)])),
            ],
        );
        assert!(set.any_revealed(&[nf(1)], 111));
        assert!(
            !set.any_revealed(&[nf(2)], 111),
            "the reorged-out nullifier is gone"
        );
        assert!(set.any_revealed(&[nf(3)], 111));
        assert_eq!(set.synced_to(), vec![Some(111)]);
    }

    #[test]
    fn a_re_read_drops_an_ironwood_nullifier_a_reorg_took_back() {
        let set = ChainNullifiers::new(1);
        set.record(
            0,
            100,
            110,
            vec![
                (105, HeightNullifiers::ironwood(vec![nf(1)])),
                (110, HeightNullifiers::ironwood(vec![nf(2)])),
            ],
        );
        assert!(set.any_ironwood_revealed(&[nf(2)], 110));
        assert!(!set.any_revealed(&[nf(2)], 110));

        set.record(
            0,
            101,
            111,
            vec![
                (105, HeightNullifiers::ironwood(vec![nf(1)])),
                (111, HeightNullifiers::ironwood(vec![nf(3)])),
            ],
        );
        assert!(set.any_ironwood_revealed(&[nf(1)], 111));
        assert!(!set.any_ironwood_revealed(&[nf(2)], 111));
        assert!(set.any_ironwood_revealed(&[nf(3)], 111));
        assert!(!set.any_revealed(&[nf(1)], 111));
    }

    #[test]
    fn a_reorg_removes_a_prefix_only_from_its_own_set() {
        let set = ChainNullifiers::new(1);
        // Height 100 ages out of `by_height`. Height 105 stays in the window
        // and holds the same prefix in the other set.
        set.record(
            0,
            90,
            110,
            vec![
                (100, HeightNullifiers::shielded(vec![nf(1)])),
                (105, HeightNullifiers::ironwood(vec![nf(1)])),
            ],
        );
        assert!(set.any_revealed(&[nf(1)], 110));
        assert!(set.any_ironwood_revealed(&[nf(1)], 110));
        set.record(
            0,
            101,
            111,
            vec![(111, HeightNullifiers::shielded(vec![nf(3)]))],
        );
        assert!(set.any_revealed(&[nf(1)], 111));
        assert!(!set.any_ironwood_revealed(&[nf(1)], 111));

        let set = ChainNullifiers::new(1);
        set.record(
            0,
            90,
            110,
            vec![
                (100, HeightNullifiers::ironwood(vec![nf(2)])),
                (105, HeightNullifiers::shielded(vec![nf(2)])),
            ],
        );
        set.record(0, 101, 111, vec![]);
        assert!(set.any_ironwood_revealed(&[nf(2)], 111));
        assert!(!set.any_revealed(&[nf(2)], 111));
    }

    #[test]
    fn a_view_that_is_not_current_refuses_nothing() {
        let set = ChainNullifiers::new(2);
        set.record(
            0,
            100,
            110,
            vec![(105, HeightNullifiers::shielded(vec![nf(1)]))],
        );
        set.record(
            1,
            100,
            110,
            vec![(105, HeightNullifiers::shielded(vec![nf(1)]))],
        );
        assert!(set.any_revealed(&[nf(1)], 110));

        // Behind the hub's tip by more than the reorg window.
        assert!(!set.any_revealed(&[nf(1)], 110 + RESYNC_DEPTH + 1));

        // Its last read failed: it may hold a block a reorg took back.
        set.mark_stale(1);
        assert!(!set.any_revealed(&[nf(1)], 110));
        set.record(
            1,
            101,
            110,
            vec![(105, HeightNullifiers::shielded(vec![nf(1)]))],
        );
        assert!(set.any_revealed(&[nf(1)], 110));
    }

    #[test]
    fn a_tip_that_falls_past_the_reorg_window_makes_the_view_stale() {
        let set = ChainNullifiers::new(1);
        set.record(
            0,
            900,
            1000,
            vec![(950, HeightNullifiers::shielded(vec![nf(1)]))],
        );
        assert!(set.any_revealed(&[nf(1)], 1000));

        // Inside the window a read replaces the blocks the indexer lost.
        assert!(!set.retreated(0, 900, 1000 - RESYNC_DEPTH + 1));
        assert!(set.any_revealed(&[nf(1)], 1000));

        // Past it, nothing can: the view starts over from `from`, and
        // refuses nothing until that read is current.
        assert!(set.retreated(0, 900, 900));
        assert!(!set.any_revealed(&[nf(1)], 900));
        assert_eq!(set.synced_to(), vec![None]);
        assert_eq!(set.held(), vec![0]);
        assert_eq!(set.resume_from(0, 900), 900);
    }

    #[test]
    fn a_resumed_sync_re_reads_the_reorg_window() {
        let set = ChainNullifiers::new(1);
        assert_eq!(
            set.resume_from(0, 1000),
            1000,
            "a fresh view starts at NU6.3"
        );
        set.record(0, 1000, 1500, Vec::new());
        assert_eq!(set.resume_from(0, 1000), 1500 - RESYNC_DEPTH + 1);
    }

    #[test]
    fn a_full_view_stops_recording() {
        let set = ChainNullifiers::new(1);
        let flood: Vec<[u8; 32]> = (0..=MAX_NULLIFIERS_PER_INDEXER as u32)
            .map(|i| {
                let mut nullifier = [0; 32];
                nullifier[..4].copy_from_slice(&i.to_le_bytes());
                nullifier
            })
            .collect();
        assert!(
            set.record(0, 1, 1, vec![(1, HeightNullifiers::shielded(flood))]),
            "reported once"
        );
        assert!(
            !set.record(0, 2, 2, vec![(2, HeightNullifiers::shielded(vec![nf(1)]))]),
            "and only once"
        );
        let view = set.view(0).unwrap();
        assert!(view.live.full);
        assert!(
            view.live.nullifiers.is_empty(),
            "the oversized block is refused whole"
        );
        drop(view);

        let set = ChainNullifiers::new(1);
        let flood: Vec<[u8; 32]> = (0..=MAX_NULLIFIERS_PER_INDEXER as u32)
            .map(|i| {
                let mut nullifier = [0; 32];
                nullifier[..4].copy_from_slice(&i.to_le_bytes());
                nullifier
            })
            .collect();
        assert!(
            set.record(0, 1, 1, vec![(1, HeightNullifiers::ironwood(flood))]),
            "reported once"
        );
        let view = set.view(0).unwrap();
        assert!(view.live.full);
        assert!(
            view.live.ironwood.is_empty(),
            "the ironwood flood is refused whole"
        );
        assert!(view.live.nullifiers.is_empty());
        drop(view);
        assert!(!set.any_ironwood_revealed(&[nf(1)], 1));
    }

    #[test]
    fn only_the_reorg_window_is_kept_by_height() {
        let set = ChainNullifiers::new(1);
        set.record(
            0,
            1,
            1000,
            vec![
                (500, HeightNullifiers::shielded(vec![nf(1)])),
                (995, HeightNullifiers::shielded(vec![nf(2)])),
            ],
        );
        let view = set.view(0).unwrap();
        assert_eq!(
            view.by_height.keys().copied().collect::<Vec<_>>(),
            vec![995]
        );
        assert_eq!(
            view.live.nullifiers.len(),
            2,
            "older blocks stay in the set"
        );
    }

    #[test]
    fn a_failed_read_halves_the_chunk_and_a_good_one_doubles_it() {
        let set = ChainNullifiers::new(1);
        for _ in 0..20 {
            set.adapt_chunk(0, false);
        }
        assert_eq!(set.chunk(0), 1, "never below one block");
        set.adapt_chunk(0, true);
        assert_eq!(set.chunk(0), 2);
        for _ in 0..20 {
            set.adapt_chunk(0, true);
        }
        assert_eq!(set.chunk(0), SYNC_CHUNK_BLOCKS);
    }

    #[test]
    fn a_view_is_current_within_the_reorg_window_and_not_full() {
        let set = ChainNullifiers::new(2);
        set.record(0, 1, 100, Vec::new());
        set.record(1, 1, 80, Vec::new());
        assert_eq!(set.current(100 + RESYNC_DEPTH), 1);
        set.view(0).unwrap().live.full = true;
        assert_eq!(set.current(100), 0);
    }

    #[test]
    fn a_full_view_abstains() {
        let set = ChainNullifiers::new(3);
        set.record(
            0,
            100,
            101,
            vec![(101, HeightNullifiers::shielded(vec![nf(1)]))],
        );
        set.record(
            1,
            100,
            101,
            vec![(101, HeightNullifiers::shielded(vec![nf(1)]))],
        );
        set.record(
            2,
            100,
            101,
            vec![(101, HeightNullifiers::shielded(vec![nf(1)]))],
        );
        set.view(0).unwrap().live.full = true;
        assert!(
            set.any_revealed(&[nf(1)], 101),
            "one full view plus two current views that hold the candidate"
        );

        let one_voter = ChainNullifiers::new(2);
        one_voter.record(
            0,
            100,
            101,
            vec![(101, HeightNullifiers::shielded(vec![nf(1)]))],
        );
        one_voter.record(
            1,
            100,
            101,
            vec![(101, HeightNullifiers::shielded(vec![nf(1)]))],
        );
        one_voter.view(0).unwrap().live.full = true;
        assert!(!one_voter.any_revealed(&[nf(1)], 101));

        let missing = ChainNullifiers::new(3);
        missing.record(
            0,
            100,
            101,
            vec![(101, HeightNullifiers::shielded(vec![nf(1)]))],
        );
        missing.record(
            1,
            100,
            101,
            vec![(101, HeightNullifiers::shielded(vec![nf(1)]))],
        );
        missing.record(
            2,
            100,
            101,
            vec![(101, HeightNullifiers::shielded(vec![nf(2)]))],
        );
        missing.view(0).unwrap().live.full = true;
        assert!(!missing.any_revealed(&[nf(1)], 101));

        let stale = ChainNullifiers::new(3);
        stale.record(
            0,
            100,
            101,
            vec![(101, HeightNullifiers::shielded(vec![nf(1)]))],
        );
        stale.record(
            1,
            100,
            101,
            vec![(101, HeightNullifiers::shielded(vec![nf(1)]))],
        );
        stale.record(
            2,
            100,
            101,
            vec![(101, HeightNullifiers::shielded(vec![nf(1)]))],
        );
        stale.view(0).unwrap().live.full = true;
        stale.mark_stale(1);
        assert!(!stale.any_revealed(&[nf(1)], 101));

        let one_stale = ChainNullifiers::new(3);
        one_stale.record(
            0,
            100,
            101,
            vec![(101, HeightNullifiers::shielded(vec![nf(1)]))],
        );
        one_stale.record(
            1,
            100,
            101,
            vec![(101, HeightNullifiers::shielded(vec![nf(1)]))],
        );
        one_stale.record(
            2,
            100,
            101,
            vec![(101, HeightNullifiers::shielded(vec![nf(1)]))],
        );
        one_stale.mark_stale(0);
        assert!(
            one_stale.any_revealed(&[nf(1)], 101),
            "one stale view plus two current views that hold the candidate"
        );
        assert_eq!(one_stale.nullifier_check(101), NullifierCheck::On);

        let stale_and_missing = ChainNullifiers::new(3);
        stale_and_missing.record(
            0,
            100,
            101,
            vec![(101, HeightNullifiers::shielded(vec![nf(1)]))],
        );
        stale_and_missing.record(
            1,
            100,
            101,
            vec![(101, HeightNullifiers::shielded(vec![nf(1)]))],
        );
        stale_and_missing.record(
            2,
            100,
            101,
            vec![(101, HeightNullifiers::shielded(vec![nf(2)]))],
        );
        stale_and_missing.mark_stale(0);
        assert!(!stale_and_missing.any_revealed(&[nf(1)], 101));

        let lone = ChainNullifiers::new(1);
        lone.record(
            0,
            100,
            101,
            vec![(101, HeightNullifiers::shielded(vec![nf(1)]))],
        );
        lone.view(0).unwrap().live.full = true;
        assert!(!lone.any_revealed(&[nf(1)], 101));

        let only = ChainNullifiers::new(1);
        only.record(
            0,
            100,
            101,
            vec![(101, HeightNullifiers::shielded(vec![nf(1)]))],
        );
        assert!(only.any_revealed(&[nf(1)], 101));

        let two_full = ChainNullifiers::new(3);
        two_full.record(
            0,
            100,
            101,
            vec![(101, HeightNullifiers::shielded(vec![nf(1)]))],
        );
        two_full.record(
            1,
            100,
            101,
            vec![(101, HeightNullifiers::shielded(vec![nf(1)]))],
        );
        two_full.record(
            2,
            100,
            101,
            vec![(101, HeightNullifiers::shielded(vec![nf(1)]))],
        );
        two_full.view(0).unwrap().live.full = true;
        two_full.view(1).unwrap().live.full = true;
        assert!(!two_full.any_revealed(&[nf(1)], 101));
    }

    #[test]
    fn nullifier_check_follows_the_quorum() {
        let unread = ChainNullifiers::new(3);
        assert_eq!(unread.nullifier_check(101), NullifierCheck::Quorum);

        let set = ChainNullifiers::new(3);
        set.record(0, 100, 101, vec![]);
        set.record(1, 100, 101, vec![]);
        set.record(2, 100, 101, vec![]);
        assert_eq!(set.nullifier_check(101), NullifierCheck::On);

        set.view(0).unwrap().live.full = true;
        set.view(1).unwrap().live.full = true;
        assert_eq!(set.nullifier_check(101), NullifierCheck::Quorum);

        let stale = ChainNullifiers::new(2);
        stale.record(0, 100, 101, vec![]);
        stale.record(1, 100, 101, vec![]);
        stale.mark_stale(1);
        assert_eq!(stale.nullifier_check(101), NullifierCheck::Quorum);

        let only = ChainNullifiers::new(1);
        only.record(0, 100, 101, vec![]);
        assert_eq!(only.nullifier_check(101), NullifierCheck::On);

        assert_eq!(
            ChainNullifiers::new(0).nullifier_check(101),
            NullifierCheck::Quorum
        );
    }

    #[test]
    fn mainnet_reads_from_nu6_3() {
        assert_eq!(sync_from(Network::Mainnet), 3_428_143);
    }

    #[test]
    fn a_retreat_keeps_the_pinned_set() {
        let set = ChainNullifiers::new(1).with_pinned(pinned(&[nf(7)]));
        set.record(0, 50, 1000, vec![]);
        assert!(set.retreated(0, 50, 900));
        assert!(set.any_sapling_revealed(&[nf(7)], 900));
    }

    fn pinned(nullifiers: &[[u8; 32]]) -> &'static [u8] {
        encode_pinned(nullifiers.iter().copied()).leak()
    }

    #[test]
    fn the_pinned_bytes_hold_what_the_encoder_writes() {
        let bytes = pinned(&[nf(3), nf(1), nf(2), nf(1)]);
        assert_eq!(bytes, encode_pinned([nf(1), nf(2), nf(3)]));
        for seed in 1..=3 {
            assert!(pinned_holds(bytes, &nf(seed)));
        }
        assert!(!pinned_holds(bytes, &nf(4)));
        assert!(!pinned_holds(&[], &nf(1)));
    }

    /// The two pinned files, with their reviewed SHA-256 and entry count.
    const PINNED_FILES: [(Network, &str, usize); 2] = [
        (
            Network::Mainnet,
            "a377cdc22c6157f3cccbc152253df795ecb90078a36b037a41beae95e53129d1",
            PINNED_MAINNET_ENTRIES,
        ),
        (
            Network::Testnet,
            "c8309dbdd81ff3d0ab866da34ea53dd597f0a3f6204a6921ad5533238ca6ff7f",
            PINNED_TESTNET_ENTRIES,
        ),
    ];

    #[test]
    fn the_pinned_files_are_the_reviewed_files() {
        for (network, sha, _) in PINNED_FILES {
            let got = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(super::pinned(
                network,
            )));
            assert_eq!(got, sha, "{network:?}");
        }
        assert!(super::pinned(Network::Regtest).is_empty());
    }

    #[test]
    fn the_pinned_files_are_strictly_ascending() {
        for (network, _, count) in PINNED_FILES {
            let (entries, rest) = super::pinned(network).as_chunks::<16>();
            assert!(rest.is_empty(), "{network:?}");
            assert_eq!(entries.len(), count, "{network:?}");
            assert!(
                entries
                    .windows(2)
                    .all(|pair| Held::from_le_bytes(pair[0]) < Held::from_le_bytes(pair[1])),
                "{network:?}"
            );
        }
    }

    #[test]
    fn the_pinned_files_hold_their_entries_and_no_other_value() {
        for (network, _, count) in PINNED_FILES {
            let bytes = super::pinned(network);
            let (entries, _) = bytes.as_chunks::<16>();
            for entry in [entries[0], entries[count / 2], entries[count - 1]] {
                let mut nullifier = [0xa5; 32];
                nullifier[..16].copy_from_slice(&entry);
                assert!(pinned_holds(bytes, &nullifier), "{network:?}");
            }
            // One below the smallest entry.
            let below = Held::from_le_bytes(entries[0]) - 1;
            let mut outside = [0; 32];
            outside[..16].copy_from_slice(&below.to_le_bytes());
            assert!(!pinned_holds(bytes, &outside), "{network:?}");
        }
    }

    #[test]
    fn a_pinned_nullifier_refuses_with_no_current_view() {
        let set = ChainNullifiers::new(2).with_pinned(pinned(&[nf(7)]));
        assert!(set.any_sapling_revealed(&[nf(1), nf(7)], 100));
        assert!(!set.any_sapling_revealed(&[nf(1)], 100));
        assert!(!set.any_revealed(&[nf(1)], 100));
    }
}

/// Kani proof harnesses for the nullifier views' saturating arithmetic. Run
/// with `cargo kani --lib -Z stubbing` from `hub`. Each one checks that a
/// comparison made on saturated values decides as the same arithmetic in
/// `u64` or `i64` does, for every input within its stated bound.
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// From any chunk in `1..=SYNC_CHUNK_BLOCKS`, `adapt_chunk` stays in that
    /// range and is the `u64` double, capped, or the half, floored at one. A
    /// new scan starts in the range, so every scan stays in it.
    #[kani::proof]
    #[kani::stub(std::hash::RandomState::new, crate::kani_stubs::fixed_random_state)]
    fn adapt_chunk_stays_in_range() {
        assert!((1..=SYNC_CHUNK_BLOCKS).contains(&Scan::default().chunk));
        let chunk: u32 = kani::any();
        kani::assume((1..=SYNC_CHUNK_BLOCKS).contains(&chunk));
        let read_ok: bool = kani::any();
        let mut scan = Scan {
            chunk,
            ..Scan::default()
        };
        scan.adapt_chunk(read_ok);
        assert!((1..=SYNC_CHUNK_BLOCKS).contains(&scan.chunk));
        let expected = if read_ok {
            (u64::from(chunk) * 2).min(u64::from(SYNC_CHUNK_BLOCKS))
        } else {
            u64::from((chunk / 2).max(1))
        };
        assert_eq!(u64::from(scan.chunk), expected);
        kani::cover!(
            read_ok && scan.chunk == SYNC_CHUNK_BLOCKS,
            "doubled to the cap"
        );
        kani::cover!(!read_ok && scan.chunk == 1, "halved to one");
    }

    /// `is_current` compares the synced height with `tip - RESYNC_DEPTH`
    /// as `i64` does, for every height and tip, including tips below
    /// `RESYNC_DEPTH`.
    #[kani::proof]
    #[kani::stub(std::hash::RandomState::new, crate::kani_stubs::fixed_random_state)]
    fn is_current_agrees_with_i64() {
        let mut view = View::default();
        view.live.to = kani::any();
        view.live.full = kani::any();
        view.fresh = kani::any();
        let tip: u32 = kani::any();
        let wide = i64::from;
        let expected = view.fresh
            && !view.live.full
            && view
                .live
                .to
                .is_some_and(|synced| wide(synced) >= wide(tip) - wide(RESYNC_DEPTH));
        assert_eq!(view.is_current(tip), expected);
        kani::cover!(expected && tip < RESYNC_DEPTH, "current below RESYNC_DEPTH");
    }

    /// `pinned_holds` on a file of `N` strictly ascending entries, the form
    /// `encode_pinned` writes, finds a nullifier exactly when its first 16
    /// bytes are an entry. The file has a fixed length, so the solver
    /// finishes. The unit test
    /// `the_pinned_encoding_sorts_dedups_and_writes_the_held_form` covers
    /// `encode_pinned` itself.
    fn check_holds<const N: usize>() {
        let entries: [Held; N] = kani::any();
        kani::assume(entries.windows(2).all(|pair| pair[0] < pair[1]));
        let mut pinned = Vec::with_capacity(N * 16);
        for entry in &entries {
            pinned.extend_from_slice(&entry.to_le_bytes());
        }
        let query: [u8; 32] = kani::any();
        let found = pinned_holds(&pinned, &query);
        // A nullifier's held form is its first 16 bytes, little-endian. The
        // last 16 are symbolic too, so the lookup is shown to ignore them.
        let mut prefix = [0; 16];
        prefix.copy_from_slice(&query[..16]);
        assert_eq!(found, entries.contains(&Held::from_le_bytes(prefix)));
        kani::cover!(found, "a query is found");
        kani::cover!(!found, "a query is absent");
    }

    /// [`check_holds`] on a file of three entries.
    #[kani::proof]
    #[kani::unwind(50)]
    fn pinned_holds_finds_exactly_three_entries() {
        check_holds::<3>();
    }
}
