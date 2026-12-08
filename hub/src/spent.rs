//! The Orchard and Sapling nullifiers the chain has already revealed, so a copy
//! of a mined transaction buys no place in the queue.
//!
//! A proof check prices forged junk, and leaves one free source of valid
//! proofs: transactions already on chain. Every NU6.3-era Orchard transaction
//! carries proofs that verify, and a ZIP 318 migration expires 30 to 60 days
//! after it is built, so on 2026-10-28 about 1,740 mined ones were still
//! admissible at the tip. Each could fill a proven-lane slot for free. The burn
//! set catches a copy after this hub publishes it once, and a restart empties
//! the burn set. This module refuses the copy before it is ever admitted: a
//! transaction whose Orchard nullifier the chain already holds can never be
//! mined again.
//!
//! The set is read on the hub's own clock, never per submission, so it tells an
//! indexer nothing about what arrives (the same rule REVIEW.md sets against
//! `testmempoolaccept`). Each indexer is read on its own, through
//! `GetBlockRangeNullifiers` filtered to Orchard, from NU6.3 activation (no
//! older proof verifies under the hub's key) to that indexer's tip, about 15 s
//! of reads on mainnet, inside the 5-minute tip warm-up. Then every
//! [`SYNC_INTERVAL`] it re-reads from [`RESYNC_DEPTH`] blocks back, so a reorg
//! inside the tip tracker's allowance replaces what it saw. Each indexer runs
//! on its own task, and reads no higher than the tracked tip plus
//! [`RESYNC_DEPTH`]. The live read asks for the Sapling and Orchard pools.
//!
//! **Sapling backfill.** The Sapling verifying keys are unchanged since Sapling
//! activation, so a mined Sapling bundle from any year, re-signed into a new
//! transaction, still verifies, and only its old nullifiers refuse it. A second
//! task per indexer therefore reads the Sapling nullifiers from Sapling
//! activation up to NU6.3 once, into the view's `backfill`. A Sapling candidate counts as checked only when
//! enough views are [`View::is_sapling_ready`]; until then the queue puts it in
//! the unverified lane.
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
use crate::chain::ChainClient;
use crate::config::Network;
use zero_indexer_proto::service::PoolType;

/// How often the set catches up with the tip. A block every 25 s since NU7,
/// so a copy of a just-mined transaction passes for at most about two blocks.
pub const SYNC_INTERVAL: Duration = Duration::from_secs(30);

/// How many blocks below what it last read each sync reads again. The tip
/// tracker allows a 10-block reorg; this matches it. Also how far an indexer's
/// tip may run above the tracked tip, and how far a view may lag it and still
/// count as current.
pub const RESYNC_DEPTH: u32 = crate::batcher::REORG_ALLOWANCE;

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
/// A failed call halves its indexer's chunk, down to one block (at most 2,440
/// actions, under 100 KB), and each read that succeeds doubles it again up to
/// this size.
pub const SYNC_CHUNK_BLOCKS: u32 = 5000;

/// Nullifiers one indexer's view may hold. Mainnet had revealed 251,421
/// Orchard nullifiers since NU6.3 on 2026-10-29 (about 2.35 a block, so about
/// 2,700 a day), read in 67 s from a public lightwalletd. The cap leaves about
/// four years at that rate, and bounds what a hostile indexer can make the
/// enclave hold: about 150 MB at the cap, 9 MB today.
///
/// The live Sapling and Orchard nullifiers and the Sapling backfill all count
/// toward it. A view that reaches it stops recording and abstains. The check refuses
/// only while at least `min(2, configured endpoints)` views are not full and
/// current. The hub logs a full view at error, once.
///
/// A full live scan clears when a reorg retreats it. A full Sapling backfill
/// stays until the process restarts. With 2 endpoints, one such view turns
/// off the Orchard and the Sapling checks until a restart.
pub const MAX_NULLIFIERS_PER_INDEXER: usize = 1 << 22;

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

/// The first height whose Orchard proofs verify under the hub's key, and the
/// start of the live read. The Sapling backfill reads the blocks below it.
pub fn sync_from(network: Network) -> u32 {
    match network {
        Network::Mainnet => activation_heights::mainnet::NU6_3.0,
        Network::Testnet => activation_heights::testnet::NU6_3.0,
        // A regtest chain is short, and its upgrades activate where its config
        // says, so it is read from the start.
        Network::Regtest => 1,
    }
}

/// The first height of the Sapling backfill: Sapling activation.
pub fn sapling_backfill_from(network: Network) -> u32 {
    match network {
        Network::Mainnet => activation_heights::mainnet::SAPLING.0,
        Network::Testnet => activation_heights::testnet::SAPLING.0,
        // `sync_from` reads a regtest chain from 1, so the backfill is empty.
        Network::Regtest => 1,
    }
}

/// One upward read of an indexer's nullifiers: what it holds, how far it
/// reached, the size of its next read, and whether it reached the cap.
struct Scan {
    nullifiers: HashSet<Held>,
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

/// One indexer's account of the chain's Orchard and Sapling nullifiers: the
/// live range from [`sync_from`], and the Sapling backfill below it.
#[derive(Default)]
struct View {
    /// The Sapling and Orchard nullifiers from [`sync_from`].
    live: Scan,
    /// The live blocks a later read can replace: those inside
    /// [`RESYNC_DEPTH`] of `live.to`. Older blocks live in `live.nullifiers`
    /// alone.
    by_height: BTreeMap<u32, Vec<Held>>,
    /// Whether this indexer's last live read succeeded. A view whose indexer
    /// failed, or fell back, holds what it saw before and may hold a block a
    /// reorg has since taken back.
    fresh: bool,
    /// The Sapling nullifiers below [`sync_from`]. A reorg cannot reach these
    /// blocks, so nothing replaces them, and a retreat keeps them.
    backfill: Scan,
    /// The first height above the backfill. `None` before its first read.
    backfill_until: Option<u32>,
}

impl View {
    /// Whether either scan dropped nullifiers at the cap.
    fn full(&self) -> bool {
        self.live.full || self.backfill.full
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

    /// Whether the backfill read its last block.
    fn sapling_backfilled(&self) -> bool {
        self.backfill
            .to
            .zip(self.backfill_until)
            .is_some_and(|(to, until)| to.saturating_add(1) >= until)
    }

    /// Current at `tip`, with the Sapling backfill complete.
    fn is_sapling_ready(&self, tip: u32) -> bool {
        self.sapling_backfilled() && self.is_current(tip)
    }

    /// Whether the view holds `nullifier`, in the live range or the backfill.
    fn holds(&self, nullifier: &Held) -> bool {
        self.live.nullifiers.contains(nullifier) || self.backfill.nullifiers.contains(nullifier)
    }

    /// Whether `more` nullifiers would take the view past the cap.
    fn over_cap(&self, more: usize) -> bool {
        self.live
            .nullifiers
            .len()
            .saturating_add(self.backfill.nullifiers.len())
            .saturating_add(more)
            > MAX_NULLIFIERS_PER_INDEXER
    }

    /// Replace everything held from `start` up with `blocks`, read for
    /// `start..=end`. Reads run upward, so anything above `end` is a block a
    /// reorg took back, or one the next read in this round brings back.
    ///
    /// Returns whether this read made the view full.
    fn replace(&mut self, start: u32, end: u32, blocks: Vec<(u32, Vec<[u8; 32]>)>) -> bool {
        let was_full = self.full();
        let stale: Vec<u32> = self.by_height.range(start..).map(|(h, _)| *h).collect();
        for height in stale {
            if let Some(old) = self.by_height.remove(&height) {
                for nullifier in old {
                    self.live.nullifiers.remove(&nullifier);
                }
            }
        }
        for (height, nullifiers) in blocks {
            if nullifiers.is_empty() {
                continue;
            }
            if self.full() || self.over_cap(nullifiers.len()) {
                self.live.full = true;
                continue;
            }
            let nullifiers: Vec<Held> = nullifiers.iter().map(held).collect();
            self.live.nullifiers.extend(nullifiers.iter().copied());
            self.by_height.insert(height, nullifiers);
        }
        self.live.to = Some(end);
        self.fresh = true;
        // A later read starts no lower than `end - RESYNC_DEPTH + 1`.
        self.by_height = self
            .by_height
            .split_off(&end.saturating_sub(RESYNC_DEPTH).saturating_add(1));
        self.full() && !was_full
    }

    /// Add the Sapling backfill's `blocks`, read up to `end`, out of a
    /// backfill that stops below `until`.
    ///
    /// Returns whether this read made the view full.
    fn add_backfill(&mut self, end: u32, until: u32, blocks: Vec<(u32, Vec<[u8; 32]>)>) -> bool {
        let was_full = self.full();
        for (_, nullifiers) in blocks {
            if self.full() || self.over_cap(nullifiers.len()) {
                self.backfill.full = true;
                continue;
            }
            self.backfill.nullifiers.extend(nullifiers.iter().map(held));
        }
        self.backfill.to = Some(end);
        self.backfill_until = Some(until);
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

/// The Orchard nullifiers every indexer has seen revealed.
pub struct ChainNullifiers {
    /// One per endpoint, in [`ChainClient::endpoints`] order.
    views: Vec<Mutex<View>>,
}

impl ChainNullifiers {
    pub fn new(endpoints: usize) -> Self {
        Self {
            views: (0..endpoints)
                .map(|_| Mutex::new(View::default()))
                .collect(),
        }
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
    /// returns false.
    pub fn any_revealed(&self, nullifiers: &[[u8; 32]], tip: u32) -> bool {
        self.revealed_in(nullifiers, |view| view.is_current(tip))
    }

    /// [`Self::any_revealed`] for Sapling nullifiers: only views that are
    /// [`View::is_sapling_ready`] vote.
    pub fn any_sapling_revealed(&self, nullifiers: &[[u8; 32]], tip: u32) -> bool {
        self.revealed_in(nullifiers, |view| view.is_sapling_ready(tip))
    }

    /// The unanimity rule over the views that `votes` admits.
    fn revealed_in(&self, nullifiers: &[[u8; 32]], votes: impl Fn(&View) -> bool) -> bool {
        if self.views.is_empty() {
            return false;
        }
        let views = self.locked();
        let mut candidates: Vec<Held> = nullifiers.iter().map(held).collect();
        let mut voting = 0usize;
        for view in &views {
            if !votes(view) {
                continue;
            }
            voting += 1;
            candidates.retain(|nullifier| view.holds(nullifier));
            if candidates.is_empty() {
                return false;
            }
        }
        voting >= voters_required(views.len())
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

    /// How many views are current at `tip`: within [`RESYNC_DEPTH`] of it,
    /// last read successfully, and not full.
    fn current(&self, tip: u32) -> usize {
        self.locked()
            .iter()
            .filter(|view| view.is_current(tip))
            .count()
    }

    /// Whether the Sapling check is on: at least `min(2, configured endpoints)`
    /// views are [`View::is_sapling_ready`]. False with no views.
    pub fn sapling_check_on(&self, tip: u32) -> bool {
        !self.views.is_empty() && self.sapling_ready(tip) >= voters_required(self.views.len())
    }

    /// How many views are [`View::is_sapling_ready`] at `tip`.
    fn sapling_ready(&self, tip: u32) -> usize {
        self.locked()
            .iter()
            .filter(|view| view.is_sapling_ready(tip))
            .count()
    }

    /// Record the Sapling backfill that `endpoint` reported for blocks up to
    /// `end`, out of a backfill that stops below `until`. Returns whether this
    /// read made its view full.
    pub fn record_backfill(
        &self,
        endpoint: usize,
        end: u32,
        until: u32,
        blocks: Vec<(u32, Vec<[u8; 32]>)>,
    ) -> bool {
        self.view(endpoint)
            .is_some_and(|mut view| view.add_backfill(end, until, blocks))
    }

    /// Whether `endpoint`'s backfill over `from..until` is complete. An empty
    /// range is complete at once.
    pub fn sapling_backfill_done(&self, endpoint: usize, from: u32, until: u32) -> bool {
        self.view(endpoint).is_some_and(|mut view| {
            if from >= until && view.backfill.to.is_none() {
                // Nothing to read: the backfill reached the height below `until`.
                view.backfill.to = Some(until.saturating_sub(1));
                view.backfill_until = Some(until);
            }
            view.sapling_backfilled()
        })
    }

    /// Whether each indexer's Sapling backfill is complete, for the log.
    pub fn sapling_backfilled(&self) -> Vec<bool> {
        (0..self.views.len())
            .map(|endpoint| {
                self.view(endpoint)
                    .is_some_and(|view| view.sapling_backfilled())
            })
            .collect()
    }

    /// Where `endpoint`'s next backfill read starts.
    fn backfill_resume_from(&self, endpoint: usize, from: u32) -> u32 {
        self.view(endpoint)
            .and_then(|view| view.backfill.to)
            .map_or(from, |done| done.saturating_add(1).max(from))
    }

    fn backfill_chunk(&self, endpoint: usize) -> u32 {
        self.view(endpoint)
            .map_or(SYNC_CHUNK_BLOCKS, |view| view.backfill.chunk)
    }

    /// [`Self::adapt_chunk`] for the backfill's chunk.
    fn adapt_backfill_chunk(&self, endpoint: usize, read_ok: bool) {
        if let Some(mut view) = self.view(endpoint) {
            view.backfill.adapt_chunk(read_ok);
        }
    }

    /// Record what `endpoint` reported for `start..=end`, replacing whatever it
    /// reported there before. Returns whether this read made its view full.
    pub fn record(
        &self,
        endpoint: usize,
        start: u32,
        end: u32,
        blocks: Vec<(u32, Vec<[u8; 32]>)>,
    ) -> bool {
        self.view(endpoint)
            .is_some_and(|mut view| view.replace(start, end, blocks))
    }

    /// Whether `endpoint`'s tip fell more than [`RESYNC_DEPTH`] below what its
    /// view already read. Blocks that deep have left `by_height`, so no read
    /// can replace them, and their nullifiers may be a reorg's orphans. The
    /// view's live range is then emptied, and the next round re-reads it from
    /// `from`; until that read is current it refuses nothing. The Sapling
    /// backfill lies below `from`, where a reorg cannot reach, so it is kept.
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

    /// How many nullifiers each indexer's view holds, live range and backfill,
    /// for the operator's log.
    pub fn held(&self) -> Vec<usize> {
        (0..self.views.len())
            .map(|endpoint| {
                self.view(endpoint).map_or(0, |view| {
                    view.live
                        .nullifiers
                        .len()
                        .saturating_add(view.backfill.nullifiers.len())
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
    let mut start = spent.resume_from(endpoint, from);
    while start <= tip {
        let end = start
            .saturating_add(spent.chunk(endpoint).saturating_sub(1))
            .min(tip);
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
            }
            Err(err) => {
                // Retried from the same start next round, with half the blocks.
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
                return false;
            }
        }
        start = end.saturating_add(1);
    }
    true
}

/// Read one chunk of `endpoint`'s Sapling backfill over `from..until`.
/// Returns false when the read failed; the next call resumes at the same
/// height with half the blocks. Does nothing once the backfill is complete.
pub async fn backfill_once(
    spent: &ChainNullifiers,
    chain: &ChainClient,
    endpoint: usize,
    from: u32,
    until: u32,
) -> bool {
    if spent.sapling_backfill_done(endpoint, from, until) {
        return true;
    }
    let Some(addr) = chain.endpoints().get(endpoint).copied() else {
        return false;
    };
    let start = spent.backfill_resume_from(endpoint, from);
    let end = start
        .saturating_add(spent.backfill_chunk(endpoint).saturating_sub(1))
        .min(until.saturating_sub(1));
    match chain
        .nullifiers(addr, start, end, &[PoolType::Sapling])
        .await
    {
        Ok(blocks) => {
            if spent.record_backfill(endpoint, end, until, blocks) {
                tracing::error!(
                    %addr,
                    cap = MAX_NULLIFIERS_PER_INDEXER,
                    height = end,
                    "nullifier set full for this indexer; this view abstains"
                );
            }
            spent.adapt_backfill_chunk(endpoint, true);
            true
        }
        Err(err) => {
            spent.adapt_backfill_chunk(endpoint, false);
            tracing::warn!(
                %addr,
                start,
                end,
                next_chunk = spent.backfill_chunk(endpoint),
                reason = %err,
                "Sapling backfill: read failed"
            );
            false
        }
    }
}

/// The pools the live range reads.
const LIVE_POOLS: &[PoolType] = &[PoolType::Sapling, PoolType::Orchard];

/// Keep the set current for the life of the process: one live task and one
/// backfill task per indexer, and this one logging whether each check is on,
/// at each change.
pub async fn run(
    spent: Arc<ChainNullifiers>,
    chain: Arc<ChainClient>,
    tip: Arc<TipTracker>,
    network: Network,
) {
    let from = sync_from(network);
    let backfill_from = sapling_backfill_from(network);
    for (endpoint, addr) in chain.endpoints().iter().copied().enumerate() {
        tokio::spawn(sync_forever(
            spent.clone(),
            chain.clone(),
            tip.clone(),
            endpoint,
            addr,
            from,
        ));
        tokio::spawn(backfill_forever(
            spent.clone(),
            chain.clone(),
            endpoint,
            backfill_from,
            from,
        ));
    }

    let started = Instant::now();
    let mut state: Option<NullifierCheck> = None;
    let mut sapling_state: Option<NullifierCheck> = None;
    loop {
        let observed = tip.observed_height();
        if observed > 0 {
            let sapling_now = if spent.sapling_check_on(observed) {
                NullifierCheck::On
            } else {
                NullifierCheck::Quorum
            };
            if sapling_state != Some(sapling_now) {
                sapling_state = Some(sapling_now);
                if let Some(reason) = sapling_now.reason() {
                    tracing::warn!(
                        ready = spent.sapling_ready(observed),
                        indexers = spent.views.len(),
                        tip = observed,
                        reason,
                        backfilled = ?spent.sapling_backfilled(),
                        "Sapling check is off; Sapling candidates enter the unverified lane"
                    );
                } else {
                    tracing::info!(
                        held = ?spent.held(),
                        elapsed_s = started.elapsed().as_secs(),
                        "Sapling check is on; copies of mined Sapling transactions are refused"
                    );
                }
            }
            let current = spent.current(observed);
            let now = spent.nullifier_check(observed);
            if state != Some(now) {
                state = Some(now);
                if now == NullifierCheck::On {
                    tracing::info!(
                        synced_to = ?spent.synced_to(),
                        held = ?spent.held(),
                        elapsed_s = started.elapsed().as_secs(),
                        "nullifier set synced; copies of mined Orchard transactions are refused"
                    );
                } else if let Some(reason) = now.reason() {
                    tracing::warn!(
                        current,
                        indexers = spent.views.len(),
                        tip = observed,
                        reason,
                        synced_to = ?spent.synced_to(),
                        held = ?spent.held(),
                        "nullifier check is off; copies of mined Orchard transactions pass"
                    );
                }
            }
        }
        tokio::time::sleep(SYNC_INTERVAL).await;
    }
}

/// One indexer's Sapling backfill over `from..until`, for the life of the
/// process. A failed read waits [`SYNC_INTERVAL`] and resumes at its cursor.
/// Once complete, it checks the flag every [`SYNC_INTERVAL`].
async fn backfill_forever(
    spent: Arc<ChainNullifiers>,
    chain: Arc<ChainClient>,
    endpoint: usize,
    from: u32,
    until: u32,
) {
    let addr = chain.endpoints().get(endpoint).copied();
    loop {
        if spent.sapling_backfill_done(endpoint, from, until) {
            tokio::time::sleep(SYNC_INTERVAL).await;
            continue;
        }
        let started = Instant::now();
        while !spent.sapling_backfill_done(endpoint, from, until) {
            if !backfill_once(&spent, &chain, endpoint, from, until).await {
                tokio::time::sleep(SYNC_INTERVAL).await;
            }
        }
        tracing::info!(
            addr = ?addr,
            from,
            to = until.saturating_sub(1),
            elapsed_s = started.elapsed().as_secs(),
            "Sapling backfill complete for this indexer"
        );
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
        set.record(0, 100, 101, vec![(100, vec![nf(1), nf(2)])]);
        assert!(
            !set.any_revealed(&[nf(1)], 101),
            "one indexer alone decides nothing"
        );

        set.record(1, 100, 101, vec![(101, vec![nf(1)])]);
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
    }

    #[test]
    fn a_re_read_replaces_what_a_reorg_took_back() {
        let set = ChainNullifiers::new(1);
        set.record(0, 100, 110, vec![(105, vec![nf(1)]), (110, vec![nf(2)])]);
        assert!(set.any_revealed(&[nf(2)], 110));

        // Blocks 101.. re-read after a reorg: 110 now holds a different
        // transaction, and 105 stays as it was.
        set.record(0, 101, 111, vec![(105, vec![nf(1)]), (111, vec![nf(3)])]);
        assert!(set.any_revealed(&[nf(1)], 111));
        assert!(
            !set.any_revealed(&[nf(2)], 111),
            "the reorged-out nullifier is gone"
        );
        assert!(set.any_revealed(&[nf(3)], 111));
        assert_eq!(set.synced_to(), vec![Some(111)]);
    }

    #[test]
    fn a_view_that_is_not_current_refuses_nothing() {
        let set = ChainNullifiers::new(2);
        set.record(0, 100, 110, vec![(105, vec![nf(1)])]);
        set.record(1, 100, 110, vec![(105, vec![nf(1)])]);
        assert!(set.any_revealed(&[nf(1)], 110));

        // Behind the hub's tip by more than the reorg window.
        assert!(!set.any_revealed(&[nf(1)], 110 + RESYNC_DEPTH + 1));

        // Its last read failed: it may hold a block a reorg took back.
        set.mark_stale(1);
        assert!(!set.any_revealed(&[nf(1)], 110));
        set.record(1, 101, 110, vec![(105, vec![nf(1)])]);
        assert!(set.any_revealed(&[nf(1)], 110));
    }

    #[test]
    fn a_tip_that_falls_past_the_reorg_window_makes_the_view_stale() {
        let set = ChainNullifiers::new(1);
        set.record(0, 900, 1000, vec![(950, vec![nf(1)])]);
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
        assert!(set.record(0, 1, 1, vec![(1, flood)]), "reported once");
        assert!(
            !set.record(0, 2, 2, vec![(2, vec![nf(1)])]),
            "and only once"
        );
        let view = set.view(0).unwrap();
        assert!(view.live.full);
        assert!(
            view.live.nullifiers.is_empty(),
            "the oversized block is refused whole"
        );
    }

    #[test]
    fn only_the_reorg_window_is_kept_by_height() {
        let set = ChainNullifiers::new(1);
        set.record(0, 1, 1000, vec![(500, vec![nf(1)]), (995, vec![nf(2)])]);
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
        set.record(0, 100, 101, vec![(101, vec![nf(1)])]);
        set.record(1, 100, 101, vec![(101, vec![nf(1)])]);
        set.record(2, 100, 101, vec![(101, vec![nf(1)])]);
        set.view(0).unwrap().live.full = true;
        assert!(
            set.any_revealed(&[nf(1)], 101),
            "one full view plus two current views that hold the candidate"
        );

        let one_voter = ChainNullifiers::new(2);
        one_voter.record(0, 100, 101, vec![(101, vec![nf(1)])]);
        one_voter.record(1, 100, 101, vec![(101, vec![nf(1)])]);
        one_voter.view(0).unwrap().live.full = true;
        assert!(!one_voter.any_revealed(&[nf(1)], 101));

        let missing = ChainNullifiers::new(3);
        missing.record(0, 100, 101, vec![(101, vec![nf(1)])]);
        missing.record(1, 100, 101, vec![(101, vec![nf(1)])]);
        missing.record(2, 100, 101, vec![(101, vec![nf(2)])]);
        missing.view(0).unwrap().live.full = true;
        assert!(!missing.any_revealed(&[nf(1)], 101));

        let stale = ChainNullifiers::new(3);
        stale.record(0, 100, 101, vec![(101, vec![nf(1)])]);
        stale.record(1, 100, 101, vec![(101, vec![nf(1)])]);
        stale.record(2, 100, 101, vec![(101, vec![nf(1)])]);
        stale.view(0).unwrap().live.full = true;
        stale.mark_stale(1);
        assert!(!stale.any_revealed(&[nf(1)], 101));

        let one_stale = ChainNullifiers::new(3);
        one_stale.record(0, 100, 101, vec![(101, vec![nf(1)])]);
        one_stale.record(1, 100, 101, vec![(101, vec![nf(1)])]);
        one_stale.record(2, 100, 101, vec![(101, vec![nf(1)])]);
        one_stale.mark_stale(0);
        assert!(
            one_stale.any_revealed(&[nf(1)], 101),
            "one stale view plus two current views that hold the candidate"
        );
        assert_eq!(one_stale.nullifier_check(101), NullifierCheck::On);

        let stale_and_missing = ChainNullifiers::new(3);
        stale_and_missing.record(0, 100, 101, vec![(101, vec![nf(1)])]);
        stale_and_missing.record(1, 100, 101, vec![(101, vec![nf(1)])]);
        stale_and_missing.record(2, 100, 101, vec![(101, vec![nf(2)])]);
        stale_and_missing.mark_stale(0);
        assert!(!stale_and_missing.any_revealed(&[nf(1)], 101));

        let lone = ChainNullifiers::new(1);
        lone.record(0, 100, 101, vec![(101, vec![nf(1)])]);
        lone.view(0).unwrap().live.full = true;
        assert!(!lone.any_revealed(&[nf(1)], 101));

        let only = ChainNullifiers::new(1);
        only.record(0, 100, 101, vec![(101, vec![nf(1)])]);
        assert!(only.any_revealed(&[nf(1)], 101));

        let two_full = ChainNullifiers::new(3);
        two_full.record(0, 100, 101, vec![(101, vec![nf(1)])]);
        two_full.record(1, 100, 101, vec![(101, vec![nf(1)])]);
        two_full.record(2, 100, 101, vec![(101, vec![nf(1)])]);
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
    fn the_sapling_backfill_starts_at_sapling_activation() {
        assert_eq!(sapling_backfill_from(Network::Mainnet), 419_200);
        assert_eq!(sapling_backfill_from(Network::Testnet), 280_000);
        assert_eq!(sapling_backfill_from(Network::Regtest), 1);
    }

    #[test]
    fn a_backfill_sets_sapling_ready_only_when_done_and_current() {
        let set = ChainNullifiers::new(1);
        set.record_backfill(0, 19, 50, vec![(15, vec![nf(7)])]);
        set.record(0, 50, 100, vec![]);
        assert!(set.any_revealed(&[nf(7)], 100), "the backfill is read");
        assert!(!set.sapling_check_on(100), "the backfill is not done");
        assert!(!set.any_sapling_revealed(&[nf(7)], 100));

        set.record_backfill(0, 49, 50, vec![]);
        assert_eq!(set.sapling_backfilled(), vec![true]);
        assert!(set.sapling_check_on(100));
        assert!(set.any_sapling_revealed(&[nf(7)], 100));
        assert!(
            !set.sapling_check_on(100 + RESYNC_DEPTH + 1),
            "the live view must be current too"
        );
    }

    #[test]
    fn a_backfill_is_kept_when_the_live_range_re_reads_the_reorg_window() {
        let set = ChainNullifiers::new(1);
        set.record_backfill(0, 49, 50, vec![(15, vec![nf(7)])]);
        set.record(0, 50, 100, vec![(95, vec![nf(1)])]);
        set.record(0, 91, 101, vec![]);
        assert!(set.any_sapling_revealed(&[nf(7)], 101));
        assert!(!set.any_sapling_revealed(&[nf(1)], 101));
    }

    #[test]
    fn a_retreat_keeps_the_backfill() {
        let set = ChainNullifiers::new(1);
        set.record_backfill(0, 49, 50, vec![(15, vec![nf(7)])]);
        set.record(0, 50, 1000, vec![]);
        assert!(set.retreated(0, 50, 900));
        assert!(!set.sapling_check_on(900), "the live view is gone");
        assert_eq!(set.sapling_backfilled(), vec![true]);
        set.record(0, 50, 900, vec![]);
        assert!(set.any_sapling_revealed(&[nf(7)], 900));
    }

    #[test]
    fn a_backfill_counts_toward_the_cap() {
        let set = ChainNullifiers::new(1);
        let flood: Vec<[u8; 32]> = (0..MAX_NULLIFIERS_PER_INDEXER as u32)
            .map(|i| {
                let mut nullifier = [0; 32];
                nullifier[..4].copy_from_slice(&i.to_le_bytes());
                nullifier
            })
            .collect();
        assert!(!set.record_backfill(0, 1, 50, vec![(1, flood)]));
        assert!(set.record(0, 50, 50, vec![(50, vec![nf(0xff)])]), "full");
        assert!(!set.sapling_check_on(50));
        assert!(!set.any_revealed(&[nf(0xff)], 50), "a full view abstains");
    }

    #[test]
    fn a_backfill_cut_at_the_cap_stays_not_ready_after_a_retreat() {
        let set = ChainNullifiers::new(1);
        let flood: Vec<[u8; 32]> = (0..=MAX_NULLIFIERS_PER_INDEXER as u32)
            .map(|i| {
                let mut nullifier = [0; 32];
                nullifier[..4].copy_from_slice(&i.to_le_bytes());
                nullifier
            })
            .collect();
        assert!(set.record_backfill(0, 49, 50, vec![(1, flood)]), "full");
        set.record(0, 50, 1000, vec![]);
        assert!(set.retreated(0, 50, 900));
        set.record(0, 50, 900, vec![]);
        assert!(
            !set.sapling_check_on(900),
            "a sparse backfill is never ready"
        );
        assert_eq!(set.current(900), 0, "a full view abstains for Orchard too");
    }

    #[test]
    fn an_empty_backfill_range_is_done_at_once() {
        let set = ChainNullifiers::new(1);
        assert!(set.sapling_backfill_done(0, 1, 1));
        assert_eq!(set.sapling_backfilled(), vec![true]);
    }

    #[test]
    fn sapling_check_needs_the_quorum_of_ready_views() {
        assert!(!ChainNullifiers::new(0).sapling_check_on(100));
        let set = ChainNullifiers::new(3);
        for endpoint in 0..3 {
            set.record(endpoint, 50, 100, vec![]);
        }
        set.record_backfill(0, 49, 50, vec![]);
        assert!(!set.sapling_check_on(100));
        set.record_backfill(1, 49, 50, vec![]);
        assert!(set.sapling_check_on(100));
    }
}
