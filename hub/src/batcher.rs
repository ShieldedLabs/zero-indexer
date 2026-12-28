//! The flush cadence: when a batch is published, and what drives the clock.
//!
//! The queue holds; this drives. A flush happens at the first multiple of
//! `flush_interval` blocks after the holdoff ends, and at no other time. The
//! holdoff is `REORG_ALLOWANCE + MINING_MARGIN` blocks from the tip of the last
//! relay, or from the tip that made the hub ready. It gives a batch time to be
//! mined before the next one competes for the same block space. There is
//! deliberately **no** other trigger: not a queue depth, not an approaching
//! expiry, not an operator command.
//!
//! **Why the cadence is unconditional (REVIEW #2, #8).** Every conditional
//! trigger is a lever someone else can pull. Count-based flushing lets an
//! attacker submit 99 of their own migrations to isolate a target's. An
//! early-expiry trigger lets one cheap junk transaction per block collapse every
//! window network-wide. A stale-tip trigger lets a few minutes of packet
//! interference against the hub's node force a near-empty batch containing the
//! targeted transaction. A deterministic clock nobody can influence is the only
//! shape with no lever on it, and the cost (the schedule is public) is
//! acceptable because simultaneity, not surprise, is what hides intra-batch
//! ordering.
//!
//! **Tip acquisition is adversarial too.** The height is taken as the MAX over
//! all nodes that answer, so one lagging or stalled node cannot slow the flush
//! clock. The MAX protects that direction only: the highest answer wins, so one
//! node that LEADS would flush on demand with a single answer, or saturate
//! admission for the life of the process. On mainnet the tracker therefore
//! drops any answer outside the band a compiled anchor and the clock allow, and
//! any new high faster than the chain can climb over every window it remembers
//! ([`crate::tip_guard`]). Liveness counts only new highs, so an oscillating tip
//! goes stale and the cadence free-runs. Staleness is a wall-clock fact (no
//! node has advanced for [`TIP_STALE_AFTER`]), not an absence of answers, and
//! it stops *admission* rather than causing a flush. The threshold is 12 blocks
//! at the target, 5 minutes since NU7: arrivals are Poisson, so 3 blocks would
//! fire about 170 times a day and 12 about once in 47 days. A stall holds the
//! cadence back that long, so it has to stay inside a flush interval.
//!
//! **What is left inside the bounds.** One operator answering for every
//! endpoint can still (a) shift flush timing within the plausible rate, about
//! twice the flush rate in a burst and 9% faster over a day; (b) hold a steady
//! lead of about 16 blocks, which refuses tight expiries for as long as it is
//! held, and which moves the branch drop of requeue earlier by the size of the
//! lead, when a flush in the intervals before an upgrade comes back unjudged;
//! (c) hold the tip still, or keep it jumping through the warm-up, which closes
//! admission; (d) drip low answers slowly enough to keep liveness while the
//! chain runs ahead, which can expire what is queued; and (e) pick any in-band
//! height at boot, which sticks until the chain catches up. Indexers from
//! several operators close (c) and (d), because the MAX follows the honest
//! ones. (a), (b) and (e) need only the highest answer, so closing them takes a
//! majority rule across independent operators. Each of the three puts the tip
//! ahead of the chain, so (a) and (e) also move that branch drop earlier. In
//! Nym mode a refusal reaches neither shim nor wallet, so (b) and (c) are
//! silent losses. A branch drop at requeue is silent in each mode, because the
//! wallet already has its answer.

// See queue.rs: a panic here is a fleet-wide privacy event, not a crash.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::VecDeque;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};

use crate::admission::Lane;
use crate::chain::{ChainClient, Publish, SPLIT_VERDICT};
use crate::queue::{self, Confirmation, Queue};
use crate::tip_guard;
use zero_indexer_wire::lane::{
    BLOCK_SHIELDED_BUDGET, FLUSH_BUDGET, RESERVE, UNVERIFIED_FLUSH_BUDGET,
};

/// Blocks between flushes. Sixty blocks is about 25 minutes at 25 s.
pub const FLUSH_INTERVAL_BLOCKS: u32 = 60;

/// Blocks reserved for the batch to actually get mined after publication. Twelve
/// blocks is about 5 minutes at 25 s, the wall-clock margin before NU7.
pub const MINING_MARGIN: u32 = 12;

/// Blocks reserved for wallet-to-shim lag, Nym round trips (measured 9 to 10 s
/// unary), acknowledgement retries and hub failover. Eighteen blocks is about
/// 7.5 minutes at 25 s.
pub const MAX_DELIVERY_LAG: u32 = 18;

/// The tightest wallet expiry the design commits to supporting, in blocks.
///
/// This is the ZIP 218 default expiry delta from NU7 activation (120 blocks),
/// about 50 minutes at 25 s. Wallets that reach the shim must stamp an expiry
/// of 120 blocks or more, so they must use a librustzcash release that has
/// this constant. If a wallet with a smaller expiry comes into scope,
/// `FLUSH_INTERVAL_BLOCKS` must come back down and the batch shrinks with it.
pub const MIN_WALLET_EXPIRY: u32 =
    zcash_primitives::transaction::builder::NU7_DEFAULT_TX_EXPIRY_DELTA;

/// How far the tip may legitimately move backwards. Real reorgs happen; a drop
/// larger than this is a lagging or hostile node and is ignored.
pub(crate) const REORG_ALLOWANCE: u32 = 10;

/// No node advancing for 12 target block times means the tip is stale.
const TIP_STALE_BLOCKS: u32 = 12;

/// The wall-clock form of [`TIP_STALE_BLOCKS`]. `u64::from` is not a `const fn`,
/// so the widening uses `as`.
const TIP_STALE_AFTER: Duration = Duration::from_secs(TIP_STALE_BLOCKS as u64 * NOMINAL_BLOCK_SECS);

/// Nominal block interval, used only to free-run the cadence while the tip is
/// stale. During a real stall blocks arrive slower than this, so the free-running
/// clock runs ahead of the true height, which publishes EARLIER relative to true
/// expiry. That is the safe direction to err.
const NOMINAL_BLOCK_SECS: u64 = crate::tip_guard::TARGET_BLOCK_SECS;

/// The longest wait of the final flush for the holdoff: 22 blocks at the
/// 25 s target. The time starts when the loop sees the shutdown. The last
/// tip query can add one RPC timeout. About 47% of full-length waits on a
/// healthy chain end here, short by a few blocks. With every indexer
/// silent, each wait ends here. The SIGTERM grace period of the enclave is
/// unknown (#42), so this is one constant. `u64::from` is not a `const fn`,
/// so the widening uses `as`.
const FINAL_HOLD_WAIT: Duration =
    Duration::from_secs((REORG_ALLOWANCE + MINING_MARGIN) as u64 * NOMINAL_BLOCK_SECS);

/// How often the tip is polled.
pub(crate) const POLL_INTERVAL: Duration = Duration::from_secs(30);

/// The scheduling parameters, validated against the wallet expiry ceiling,
/// the holdoff and the block's shielded budget.
#[derive(Debug, Clone, Copy)]
pub struct BatchParams {
    pub flush_interval: u32,
    pub mining_margin: u32,
    pub delivery_lag: u32,
    pub min_wallet_expiry: u32,
    /// The ZIP 218 shielded cost one flush may carry. At most
    /// `BLOCK_SHIELDED_BUDGET - RESERVE`.
    pub flush_budget: u32,
}

/// The shipped schedule, built from the named consts.
const SHIPPED: BatchParams = BatchParams {
    flush_interval: FLUSH_INTERVAL_BLOCKS,
    mining_margin: MINING_MARGIN,
    delivery_lag: MAX_DELIVERY_LAG,
    min_wallet_expiry: MIN_WALLET_EXPIRY,
    flush_budget: FLUSH_BUDGET,
};

const _: () = assert!(
    SHIPPED.validate().is_ok(),
    "the shipped schedule fails BatchParams::validate"
);

impl Default for BatchParams {
    fn default() -> Self {
        SHIPPED
    }
}

impl BatchParams {
    /// The schedule relations, checked rather than trusted.
    ///
    /// This checks `shippedRelationsKept` from `spec/quint/hubMachine.qnt`.
    /// The check runs at compile time for the shipped values and at startup
    /// for the values `main` uses. The expiry ceiling is real and every
    /// mitigation in this space silently spends it, so a future parameter
    /// change must fail loudly instead of quietly pushing a percentage of real
    /// traffic past its expiry and into the shim's last-resort path.
    pub const fn validate(&self) -> Result<(), &'static str> {
        let budget = self
            .flush_interval
            .saturating_add(self.mining_margin)
            .saturating_add(self.delivery_lag);
        // shippedRelationsKept, conjunct 1:
        // min_wallet_expiry - budget > REORG_ALLOWANCE + (TIP_STALE_BLOCKS - 1).
        if budget
            .saturating_add(REORG_ALLOWANCE)
            .saturating_add(TIP_STALE_BLOCKS.saturating_sub(1))
            >= self.min_wallet_expiry
        {
            return Err(
                "expiry budget exceeded (shippedRelationsKept): flush_interval + \
                 mining_margin + delivery_lag + REORG_ALLOWANCE + (TIP_STALE_BLOCKS - 1) \
                 must be below min_wallet_expiry. Lower the flush interval or raise the \
                 supported wallet expiry; do not ship this.",
            );
        }
        // shippedRelationsKept, conjunct 2.
        if TIP_STALE_BLOCKS < self.mining_margin {
            return Err("TIP_STALE_BLOCKS must be at least mining_margin (shippedRelationsKept)");
        }
        // shippedRelationsKept, conjunct 3.
        if TIP_STALE_BLOCKS <= REORG_ALLOWANCE {
            return Err("TIP_STALE_BLOCKS must exceed REORG_ALLOWANCE (shippedRelationsKept)");
        }
        if self.flush_interval == 0 {
            return Err("flush_interval must be at least one block");
        }
        // A flush interval shorter than the holdoff would skip boundaries.
        if self.flush_interval < self.hold_span() {
            return Err(
                "flush_interval is shorter than the holdoff (REORG_ALLOWANCE + mining_margin)",
            );
        }
        if self.flush_budget > BLOCK_SHIELDED_BUDGET - RESERVE {
            return Err(
                "flush_budget leaves less than the RESERVE of a block's BLOCK_SHIELDED_BUDGET",
            );
        }
        if self.flush_budget < UNVERIFIED_FLUSH_BUDGET {
            return Err(
                "flush_budget is below the unverified lane's share (UNVERIFIED_FLUSH_BUDGET)",
            );
        }
        Ok(())
    }

    /// Blocks a flush waits after the hold starts.
    pub const fn hold_span(&self) -> u32 {
        REORG_ALLOWANCE.saturating_add(self.mining_margin)
    }

    /// The first height at which a flush may run, for a hold from `from`.
    pub fn hold_until(&self, from: u32) -> u32 {
        from.saturating_add(self.hold_span())
    }
}

/// How long accepted new highs stay in the rate history. The boot sample stays
/// for the life of the process, so the lead a liar can build stays bounded by
/// the whole uptime too.
const RATE_HISTORY: Duration = Duration::from_secs(24 * 60 * 60);

/// The shortest warm-up a mainnet tracker runs after its first answer, with
/// admission closed. While it warms, every new high re-anchors the rate
/// history instead of being checked against it. Once this has passed, the
/// first new high the chain could have climbed to from the anchor ends the
/// warm-up; one it could not have re-anchors again. So an indexer behind at
/// boot is followed as it catches up, however long that takes, instead of its
/// catch-up reading as an implausible jump that holds the hub stale for hours
/// (PR review, 2026-10-26).
const WARMUP: Duration = Duration::from_secs(5 * 60);

/// How the tracker judges the heights indexers report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TipGuard {
    /// Drop answers outside the mainnet band, and new highs faster than the
    /// chain can climb ([`crate::tip_guard`]), after a [`WARMUP`].
    Mainnet,
    /// Take answers as reported. For testnet and regtest, whose blocks follow
    /// a different rate.
    Unguarded,
}

#[derive(Debug, Clone)]
struct TipState {
    height: u32,
    /// The highest height ever adopted. Only a height above this is the chain
    /// advancing; anything at or below it has been seen before.
    best: u32,
    /// When `best` was set.
    last_advance: Instant,
    /// False until the first successful tip query. Before that the hub cannot
    /// schedule or expiry-check anything, so it admits nothing.
    observed: bool,
    /// `Some` while a mainnet tracker warms up: the instant after which a
    /// plausible new high ends the warm-up ([`WARMUP`]). `None` before the
    /// first answer, once warm, and always when unguarded.
    warm_until: Option<Instant>,
    /// New highs a mainnet tracker accepted, oldest first: the boot sample at
    /// the front, then every one from the last [`RATE_HISTORY`]. Each starts a
    /// window the next new high must be plausible over.
    history: VecDeque<(Instant, u32)>,
}

impl TipState {
    fn warming(&self) -> bool {
        self.warm_until.is_some()
    }

    fn is_stale(&self) -> bool {
        !self.observed || self.warming() || self.last_advance.elapsed() > TIP_STALE_AFTER
    }

    /// Whether the chain could have climbed to `height` from every sample in
    /// the history, each over the time since it was taken.
    fn plausible_climb(&self, height: u32, now: Instant) -> bool {
        self.history.iter().all(|&(at, from)| {
            height.saturating_sub(from)
                <= tip_guard::max_new_blocks(now.saturating_duration_since(at))
        })
    }
}

/// The hub's view of the chain tip, and whether it can still be trusted.
pub struct TipTracker {
    guard: TipGuard,
    inner: RwLock<TipState>,
    /// The queue whose holdoff starts when this tracker becomes ready.
    queue: OnceLock<Arc<Queue>>,
}

impl TipTracker {
    pub fn new(guard: TipGuard) -> Self {
        Self {
            guard,
            inner: RwLock::new(TipState {
                height: 0,
                best: 0,
                last_advance: Instant::now(),
                observed: false,
                warm_until: None,
                history: VecDeque::new(),
            }),
            queue: OnceLock::new(),
        }
    }

    /// Start `queue`'s holdoff when this tracker becomes ready. Call before
    /// the first [`observe`](Self::observe). A second bind keeps the first
    /// queue.
    pub fn bind(&self, queue: Arc<Queue>) {
        let _ = self.queue.set(queue);
    }

    /// Store the hold under the tip's write guard, so it is in place before
    /// [`is_ready`](Self::is_ready) can be true. Lock order: tip, then queue.
    fn start_hold(&self, height: u32) {
        if let Some(queue) = self.queue.get() {
            queue.note_hold(height);
        }
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, TipState> {
        match self.inner.write() {
            Ok(guard) => guard,
            Err(poison) => poison.into_inner(),
        }
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, TipState> {
        match self.inner.read() {
            Ok(guard) => guard,
            Err(poison) => poison.into_inner(),
        }
    }

    /// Record one poll's answers, one per endpoint that answered.
    ///
    /// The MAX of the answers that pass the guard is adopted. A dropped answer
    /// counts as that endpoint not answering, so an honest answer in the same
    /// poll still wins over a liar's.
    pub fn observe(&self, answers: &[u32]) {
        self.observe_at(answers, Instant::now(), tip_guard::unix_now());
    }

    /// [`observe`](Self::observe) at an explicit time, so a test can move the
    /// clocks forward instead of waiting on them.
    fn observe_at(&self, answers: &[u32], now: Instant, unix_secs: Option<u64>) {
        let mut state = self.write();

        let band = match self.guard {
            TipGuard::Mainnet => unix_secs.and_then(tip_guard::mainnet_band),
            TipGuard::Unguarded => Some((0, u32::MAX)),
        };
        let Some((low, high)) = band else {
            tracing::warn!("the clock reads before the mainnet anchor; no tip can be judged");
            return;
        };
        let rate_checked = self.guard == TipGuard::Mainnet && !state.warming();

        let mut adopted = None;
        for &height in answers {
            let dropped = if height < low || height > high {
                Some("outside the mainnet band")
            } else if rate_checked && height > state.best && !state.plausible_climb(height, now) {
                Some("a faster climb than the chain can make")
            } else {
                None
            };
            match dropped {
                // Heights are public chain data, unlike anything about a batch.
                Some(reason) => tracing::warn!(height, reason, "dropping a tip answer"),
                None => adopted = adopted.max(Some(height)),
            }
        }
        if let Some(height) = adopted {
            self.adopt(&mut state, height, now);
        }
    }

    fn adopt(&self, state: &mut TipState, height: u32, now: Instant) {
        if !state.observed {
            state.height = height;
            state.best = height;
            state.last_advance = now;
            state.observed = true;
            if self.guard == TipGuard::Mainnet {
                state.warm_until = Some(now + WARMUP);
                state.history.push_back((now, height));
                tracing::info!(height, "tip warm-up started; admission opens when it ends");
            } else {
                self.start_hold(height);
            }
            return;
        }

        // Liveness is a new HIGH, not a step up. `last_advance` means "the last
        // time the chain reached a height it had never reached", which is what
        // staleness asks about. Refreshing it on any upward step let a tip
        // oscillating inside the reorg allowance -- 999, 1000, 999, 1000 -- look
        // live forever: the reorg down did not refresh it (Hornby review,
        // 2026-08-19), but the climb back to 1000 did, so `is_stale` never fired
        // and the cadence froze with nothing saying why.
        if height > state.best {
            state.height = height;
            state.best = height;
            state.last_advance = now;
            if self.guard == TipGuard::Mainnet {
                match state.warm_until {
                    Some(until) if now >= until && state.plausible_climb(height, now) => {
                        state.warm_until = None;
                        self.start_hold(height);
                        tracing::info!(height, "tip warm-up complete; admission open");
                    }
                    // Still finding the tip: this high replaces the anchor.
                    Some(_) => state.history.clear(),
                    None => {}
                }
                state.history.push_back((now, height));
                // The boot sample at the front stays; the rest age out.
                while state
                    .history
                    .get(1)
                    .is_some_and(|&(at, _)| now.saturating_duration_since(at) > RATE_HISTORY)
                {
                    state.history.remove(1);
                }
            }
            return;
        }

        // Every other height is judged against `best`, so a reorg cannot be
        // walked downward one allowance at a time.
        let depth = state.best - height;
        if depth > REORG_ALLOWANCE {
            // Beyond any plausible reorg: a lagging or hostile node won the
            // max, or a node is lying. Do not follow it.
            tracing::warn!(
                depth,
                "ignoring a tip more than the reorg allowance below the best seen"
            );
            return;
        }
        if height < state.height {
            // A real reorg. Follow it, and say so: this is rare enough that a
            // quiet regression would be the wrong default.
            tracing::warn!(
                depth,
                "chain tip moved backwards within the reorg allowance; following it"
            );
        }
        // Down into a reorg, or back up to a height already seen: followed, and
        // not progress.
        state.height = height;
    }

    /// Age `last_advance` by `by`, so a test can reach a staleness threshold
    /// without waiting for it. Test-only: there is no other way to observe that
    /// a code path did or did not refresh the advance clock.
    #[cfg(test)]
    pub fn age_last_advance_for_test(&self, by: Duration) {
        let mut state = self.write();
        state.last_advance -= by;
    }

    /// True once a tip has been observed and, on mainnet, the warm-up is over.
    pub fn is_ready(&self) -> bool {
        let state = self.read();
        state.observed && !state.warming()
    }

    /// The hub cannot trust its tip: none yet, still warming up, or no node has
    /// advanced for [`TIP_STALE_AFTER`].
    pub fn is_stale(&self) -> bool {
        self.read().is_stale()
    }

    /// The observed height admission judges from, or `None` while the tip is
    /// stale. One read answers both.
    pub fn admission_tip(&self) -> Option<u32> {
        let state = self.read();
        (!state.is_stale()).then_some(state.height)
    }

    /// The last observed height, without extrapolation. Admission reads it
    /// through [`TipTracker::admission_tip`].
    pub fn observed_height(&self) -> u32 {
        self.read().height
    }

    /// The height the cadence runs on: the observed height, or, while the tip is
    /// stale, a free-running estimate from the last known good height.
    fn cadence_height(&self) -> u32 {
        let state = self.read();
        if !state.observed {
            return 0;
        }
        let elapsed = state.last_advance.elapsed();
        if elapsed <= TIP_STALE_AFTER {
            return state.height;
        }
        // From `best`, the height `last_advance` timed, so the estimate and its
        // clock start at the same block.
        let estimated_blocks = (elapsed.as_secs() / NOMINAL_BLOCK_SECS) as u32;
        state.best.saturating_add(estimated_blocks)
    }
}

/// Run the flush cadence until `shutdown` resolves.
///
/// Polls the tip, and whenever the height crosses into a new flush epoch
/// (`height / flush_interval`) after the holdoff ends, publishes everything
/// the queue holds. On shutdown, finishes any flush in progress, waits for the
/// holdoff if the queue holds anything, for at most [`FINAL_HOLD_WAIT`], drops
/// what can no longer be mined, and flushes once more.
///
/// The caller binds `tip` to `queue` and sets the queue's schedule from
/// `params` before the first `tip.observe` and before this starts. Otherwise
/// the first ready tip starts no holdoff.
pub async fn run(
    queue: Arc<Queue>,
    chain: Arc<ChainClient>,
    tip: Arc<TipTracker>,
    params: BatchParams,
    shutdown: impl std::future::Future<Output = ()>,
) {
    run_with_poll_interval(
        queue,
        chain,
        tip,
        params,
        shutdown,
        POLL_INTERVAL,
        FINAL_HOLD_WAIT,
    )
    .await
}

/// [`run`] with the poll interval and the deadline of the final flush as
/// parameters, so a test can drive the loop through a real flush-then-shutdown
/// sequence in milliseconds. Production has exactly one of each and never
/// reaches for this directly.
async fn run_with_poll_interval(
    queue: Arc<Queue>,
    chain: Arc<ChainClient>,
    tip: Arc<TipTracker>,
    params: BatchParams,
    shutdown: impl std::future::Future<Output = ()>,
    poll_interval: Duration,
    final_hold_wait: Duration,
) {
    tracing::info!(
        flush_interval = params.flush_interval,
        mining_margin = params.mining_margin,
        "batching cadence started"
    );

    let mut shutdown = std::pin::pin!(shutdown);
    let mut next_poll = tokio::time::Instant::now();
    loop {
        // The shutdown signal is observed here, between iterations, and nowhere
        // else. It used to race the whole ticker in a `select!`, which meant a
        // SIGTERM landing during a flush dropped the ticker future mid-await:
        // the batch had already been drained out of the queue, so the shutdown
        // flush that followed found nothing to publish and the batch was simply
        // gone. Now a flush in progress always runs to its end, its transport
        // failures go back into the queue, and only then is shutdown noticed.
        // `biased` so the signal is polled (and its handler registered) before
        // the sleep is looked at, on the very first pass.
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            _ = tokio::time::sleep_until(next_poll) => {}
        }

        poll_tip(&chain, &tip).await;
        report_confirmations(&queue, tip.observed_height());

        if tip.is_ready() {
            // The boundary of the epoch the cadence height is in. Rounding a
            // height down, so it cannot overflow.
            let interval = params.flush_interval.max(1);
            let boundary = tip.cadence_height() / interval * interval;
            // The queue holds the one record of the spent epoch.
            match queue.spent_boundary() {
                // First observation: adopt the current epoch without
                // flushing, so a restart does not publish a partial batch
                // off-cadence.
                None => queue.note_boundary(boundary),
                // The holdoff waits on the cadence clock, as the spec's
                // `isFlushDue` does, so it runs ahead while the tip is stale.
                // A held boundary is not recorded: the first poll past the
                // hold flushes.
                Some(previous) if boundary > previous && hold_over(&queue, &tip, params) => {
                    // The flush spends the boundary under the drain lock.
                    flush(&queue, &chain, &tip, params).await;
                }
                _ => {}
            }
        }

        next_poll = tokio::time::Instant::now() + poll_interval;
    }

    tracing::info!("cadence shutting down; publishing what is held rather than dropping it");
    if !queue.is_empty() {
        match queue.hold_from() {
            // The same cadence clock as the scheduled arm.
            Some(from) => {
                let target = params.hold_until(from);
                let deadline = tokio::time::Instant::now() + final_hold_wait;
                if tip.cadence_height() < target {
                    tracing::info!(target, "final flush waits for the holdoff");
                }
                while tip.cadence_height() < target {
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        tracing::warn!(
                            target,
                            "final flush stops waiting for the holdoff: deadline"
                        );
                        break;
                    }
                    tokio::time::sleep_until((now + poll_interval).min(deadline)).await;
                    // The poll after the last sleep can show that the hold
                    // ended.
                    poll_tip(&chain, &tip).await;
                }
            }
            None => tracing::error!(
                "final flush has no holdoff to wait for: the tip never became ready for this queue"
            ),
        }
        let dropped_expiring = queue.drop_expiring(tip.cadence_height(), params.mining_margin);
        if dropped_expiring > 0 {
            tracing::error!(
                dropped_expiring,
                "dropped migrations the final flush cannot get mined in time; they exist nowhere else"
            );
        }
    }
    flush(&queue, &chain, &tip, params).await;

    // What the shutdown flush could not place is still in the queue, and the
    // queue is about to die with the process. The enclave is diskless by
    // design, so there is nowhere to put it; the honest thing left is to say
    // how much was lost, as a count and nothing more.
    let unpublished = queue.len();
    if unpublished > 0 {
        tracing::error!(
            unpublished,
            "shutting down with migrations the indexer could not be reached for; they are lost"
        );
    }
}

/// Log what the chain shows for each flush that can now be judged. Aggregates
/// only, as for the flush itself.
fn report_confirmations(queue: &Queue, tip: u32) {
    for confirmation in queue.confirmations(tip) {
        match confirmation {
            Confirmation::Unknown { entries } => tracing::warn!(
                entries,
                "flush confirmation unknown: too few indexer views read its window"
            ),
            Confirmation::Counted {
                confirmed,
                blocks,
                unconfirmed: 0,
                unknown: 0,
            } => tracing::info!(confirmed, blocks, unconfirmed = 0, "flush confirmed"),
            Confirmation::Counted {
                confirmed,
                blocks,
                unconfirmed: 0,
                unknown,
            } => tracing::warn!(
                confirmed,
                blocks,
                unknown,
                "flush confirmation unknown for Ironwood-only entries: too few indexer views read Ironwood"
            ),
            Confirmation::Counted {
                confirmed,
                blocks,
                unconfirmed,
                unknown,
            } => tracing::error!(
                confirmed,
                blocks,
                unconfirmed,
                unknown,
                "flushed entries were not seen mined; an indexer may have dropped them"
            ),
        }
    }
}

/// Ask every node for its tip and record the answers. The only caller of
/// [`TipTracker::observe`] in the cadence; [`flush`] never calls it.
async fn poll_tip(chain: &ChainClient, tip: &TipTracker) {
    match chain.tip_heights().await {
        Ok(heights) => tip.observe(&heights),
        Err(err) => {
            // Not an error condition on its own: staleness is decided by
            // elapsed time since the last advance, not by one failure.
            tracing::debug!(%err, "tip query failed on every node");
        }
    }
}

/// Whether the holdoff has ended on the cadence clock. No hold yet means the
/// tip never became ready for this queue, and nothing flushes.
fn hold_over(queue: &Queue, tip: &TipTracker, params: BatchParams) -> bool {
    queue
        .hold_from()
        .is_some_and(|from| tip.cadence_height() >= params.hold_until(from))
}

/// Publish everything held, all at once, in an unpredictable order.
///
/// Returns the achieved batch size, which is the honest measure of the privacy
/// the flush actually delivered. A unanimous `AlreadyMined` or `Rejected`, and
/// a unanimous `Anchor` once the tip is fresh and the observed height is above
/// the mark, are gone. Anything else is back in the queue.
/// A flush that starts while another is out takes nothing and returns 0; what
/// is held waits for the next one.
/// Public so the cadence is not the only thing that can exercise it: a
/// flush is the security-critical operation here and it must be testable
/// directly.
pub async fn flush(
    queue: &Arc<Queue>,
    chain: &Arc<ChainClient>,
    tip: &Arc<TipTracker>,
    params: BatchParams,
) -> usize {
    // The holdoff starts at the tip read before the relay. Nothing observes
    // the tip during a flush, so blocks mined in flight are not counted.
    // It starts before any verdict: a relay can land while its answer is lost.
    let hold_at = tip.observed_height();
    // The boundary of the cadence height. Spent here, under the drain lock,
    // including when the batch is empty.
    let interval = params.flush_interval.max(1);
    let (batch, flight) =
        queue.begin_flight(hold_at, Some(tip.cadence_height() / interval * interval));
    let size = batch.len();

    if size == 0 {
        // Still a flush event, and worth recording: a run of empty flushes is
        // what "the anonymity claim does not hold at this adoption level" looks
        // like in the metrics.
        tracing::info!(flush_size = 0, "flush: nothing held");
        return 0;
    }

    let started = Instant::now();
    let payloads: Vec<Vec<u8>> = batch.iter().map(|entry| entry.tx_bytes.to_vec()).collect();
    let outcomes = chain.broadcast_batch(&payloads).await;

    // Verdicts are positional, one per input transaction. Achieved is counted as
    // node-accepted OR already-known: with every shim submitting to every hub,
    // the second hub's publish is already-known by construction, so counting
    // only Accepted would report zero on one side of every honest batch.
    let mut achieved = 0usize;
    let mut rejected = 0usize;
    let mut sample_failure: Option<String> = None;
    let mut unplaced = Vec::new();
    // A burn is a unanimous AlreadyMined or Rejected, or a later unanimous
    // Anchor once the tip is fresh and the observed height is above the mark.
    // An accepted or already-known entry stays unburned.
    let mut judged = Vec::new();
    let mut anchor_burns = Vec::new();
    let mut anchors = Vec::new();
    // What an indexer took into its mempool, to be looked for on chain. An
    // already-mined entry is left out: the chain had it before this flush.
    let mut watched = Vec::new();
    // The verdict is judged against the height the hub held when it asked.
    // That is the conservative choice.
    let marked_at = tip.observed_height();
    let fresh = !tip.is_stale();
    let proven = batch.iter().filter(|e| e.lane == Lane::Proven).count();
    let transparent = batch.iter().filter(|e| e.lane == Lane::Transparent).count();
    let shielded_cost = batch
        .iter()
        .fold(0u32, |sum, e| sum.saturating_add(e.shielded_cost));
    for (i, entry) in batch.into_iter().enumerate() {
        match outcomes.get(i) {
            Some(Publish::Accepted { .. }) | Some(Publish::AlreadyKnown) => {
                achieved += 1;
                watched.extend(queue::watch_prefixes(&entry));
            }
            Some(Publish::AlreadyMined) => {
                achieved += 1;
                judged.push(entry);
            }
            Some(Publish::Rejected { .. }) => {
                rejected += 1;
                judged.push(entry);
            }
            Some(Publish::Anchor) => {
                if queue.anchor_due(&entry, marked_at, fresh) {
                    rejected += 1;
                    anchor_burns.push(entry);
                } else {
                    anchors.push(entry);
                }
            }
            Some(Publish::Retryable { reason }) => {
                if reason != SPLIT_VERDICT {
                    sample_failure.get_or_insert_with(|| reason.clone());
                }
                unplaced.push(entry);
            }
            // No verdict at all for this position cannot happen (join_all is
            // positional), but if it ever did, "nothing judged it" is the truthful
            // reading and the safe one.
            None => unplaced.push(entry),
        }
    }
    queue.watch(hold_at, watched);
    queue.burn(&judged);
    queue.burn_anchor(&anchor_burns);
    // Before requeue: a resend already resident makes requeue drop the
    // returning copy, and the mark has to outlive that skip.
    queue.note_anchor(&anchors, marked_at);

    // A Retryable goes back into the queue for the next cadence. This is the
    // only place such a failure can be recovered: the shim answered the wallet
    // error_code 0 the moment the frame reached the mixnet and keeps no record,
    // so once the entry left this queue there is no other copy anywhere that
    // anyone will retry. Dropping it because the indexer restarted during the
    // flush window would lose the migration outright while the wallet believes
    // it was sent. The entry keeps its original expiry; when the indexer
    // answers again a stale one gets the node's verdict and leaves. A burn is
    // a unanimous AlreadyMined or Rejected. A split Rejected is put back. A
    // unanimous Anchor is put back. A later one burns when the tip is fresh
    // and the observed height is above the mark.
    //
    // The observed height alone. The spent boundary is the floor of admission.
    // On a stale hub that boundary follows the free-running estimate, which
    // runs ahead of a stalled chain. Judging a new arrival on that clock only
    // refuses it, and the wallet can rebuild; judging an acknowledged entry on
    // it would drop one that may still be mined. Read the height again:
    // publishing can take the whole call budget, and expiry is judged on the
    // height after it.
    let height = tip.observed_height();
    // Counted before requeue, which can drop some of them.
    let unplaced_count = unplaced.len();
    let requeued = flight.requeue(
        unplaced,
        height,
        params.flush_interval,
        params.mining_margin,
    );
    let anchored = flight.requeue(anchors, height, params.flush_interval, params.mining_margin);
    // The flight ends here. Every returning entry is resident again.
    drop(flight);

    // Aggregates only. Never a txid, never a body, never a per-entry
    // identifier: in a Nitro enclave the tracing output reaches the parent host,
    // which is exactly who this system withholds the txid from. The sample
    // reason is a transport failure. A split fold is not sampled.
    tracing::info!(
        flush_size = size,
        proven,
        transparent,
        unverified = size - proven - transparent,
        shielded_cost,
        achieved_batch_size = achieved,
        rejected,
        requeued = requeued.held,
        anchor_requeued = anchored.held,
        dropped_expired = requeued.dropped_expired,
        dropped_exhausted = requeued.dropped_exhausted,
        dropped_branch = requeued.dropped_branch,
        elapsed_ms = started.elapsed().as_millis() as u64,
        "flush published"
    );
    if anchored.held > 0 {
        tracing::info!(
            anchor_requeued = anchored.held,
            "unknown anchor held for the next flush"
        );
    }
    if requeued.held > 0 {
        if let Some(reason) = sample_failure.as_deref() {
            tracing::warn!(
                requeued = requeued.held,
                reason,
                "indexer could not be reached for part of the batch; held for the next flush"
            );
        }
    }
    // A SHAPE WITH NO BENIGN EXPLANATION, when there is only one endpoint.
    //
    // The batch goes out as `k` simultaneous requests to the same indexer. If it
    // is up, they all reach it; if it is down, none do. So "some placed, some
    // held" from a SINGLE endpoint is not an outage -- it is that endpoint
    // choosing which members of the batch reach the chain, which sets the
    // on-chain batch size regardless of how large the hub's batch was (Hornby
    // review, 2026-08-19). Every other defence in this file protects the
    // DECISION to publish; nothing protected what happens after.
    //
    // Only meaningful with one endpoint. With several, a partial failure is
    // ordinary and this would cry wolf on every routine outage.
    //
    // The count is what the endpoint left unplaced. Requeue can drop some of
    // those entries, and the endpoint still chose them.
    if chain.endpoint_count() == 1 && achieved >= 1 && unplaced_count >= 1 {
        tracing::error!(
            achieved_batch_size = achieved,
            unplaced = unplaced_count,
            requeued = requeued.held,
            "SELECTIVE HOLD-BACK: one indexer placed part of a simultaneous batch and \
             held the rest. An outage cannot do this; the endpoint is choosing what \
             reaches the chain, and the on-chain batch is smaller than this hub's"
        );
    }

    // Louder than the requeue, because this is where a migration stops existing.
    // A wallet was told these were on their way and nothing else holds a copy,
    // so a non-zero count here is the signal that someone has lost a migration,
    // not routine housekeeping.
    if requeued.dropped_expired > 0
        || requeued.dropped_exhausted > 0
        || requeued.dropped_branch > 0
        || requeued.dropped_foreign > 0
    {
        tracing::error!(
            dropped_expired = requeued.dropped_expired,
            dropped_exhausted = requeued.dropped_exhausted,
            dropped_branch = requeued.dropped_branch,
            dropped_foreign = requeued.dropped_foreign,
            reason = sample_failure.as_deref().unwrap_or(SPLIT_VERDICT),
            "gave up on migrations that could not be placed; they exist nowhere else"
        );
    }
    if anchored.dropped_expired > 0
        || anchored.dropped_exhausted > 0
        || anchored.dropped_branch > 0
        || anchored.dropped_foreign > 0
    {
        tracing::error!(
            dropped_expired = anchored.dropped_expired,
            dropped_exhausted = anchored.dropped_exhausted,
            dropped_branch = anchored.dropped_branch,
            dropped_foreign = anchored.dropped_foreign,
            "gave up on an unknown anchor; it exists nowhere else"
        );
    }

    if achieved <= 1 {
        // Honest telemetry, not an error. At batch size 1 the anonymity set is
        // the transaction itself and the shuffle, the simultaneous publish, Nym
        // and the enclave are all irrelevant to it.
        tracing::warn!(
            achieved_batch_size = achieved,
            "batch provides no batching anonymity at this size"
        );
    }

    achieved
}

#[cfg(test)]
// The module-level deny above is about PRODUCTION paths: a panic in a diskless
// enclave is a fleet-wide privacy event. In tests, panicking IS the failure
// report, so the assertion macros are allowed here and nowhere else.
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn the_shipped_parameters_satisfy_the_expiry_budget() {
        // 60 + 12 + 18 + 10 + (12 - 1) = 111 < 120.
        BatchParams::default()
            .validate()
            .expect("the shipped parameters must fit the expiry ceiling");
    }

    #[test]
    fn a_parameter_change_that_overspends_the_budget_fails_at_startup() {
        // The whole point of the assertion: this must not be discoverable in
        // production as transactions quietly expiring.
        let bad = BatchParams {
            flush_interval: MIN_WALLET_EXPIRY,
            ..BatchParams::default()
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn the_expiry_must_exceed_the_budget_plus_reorg_and_stale_slack() {
        // shippedRelationsKept, conjunct 1, at the edge:
        // 60 + 12 + 18 + 10 + (12 - 1) = 111.
        let at_the_edge = BatchParams {
            min_wallet_expiry: 111,
            ..BatchParams::default()
        };
        assert!(at_the_edge.validate().is_err());
        let one_above = BatchParams {
            min_wallet_expiry: 112,
            ..BatchParams::default()
        };
        assert!(one_above.validate().is_ok());
    }

    #[test]
    fn a_budget_that_overflows_u32_is_refused_even_against_the_largest_expiry() {
        // The counterexample Kani found against an earlier copy of this check,
        // which compared a saturating sum with `>`: the sum capped at u32::MAX
        // and passed against an expiry of u32::MAX. Every saturated sum here
        // meets `>=` and is refused.
        let bad = BatchParams {
            flush_interval: 1 << 31,
            mining_margin: 0,
            delivery_lag: 1 << 31,
            min_wallet_expiry: u32::MAX,
            ..BatchParams::default()
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn a_mining_margin_above_the_stale_window_is_refused() {
        // shippedRelationsKept, conjunct 2: TIP_STALE_BLOCKS (12) >= mining_margin.
        let bad = BatchParams {
            mining_margin: TIP_STALE_BLOCKS + 1,
            ..BatchParams::default()
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn a_zero_flush_interval_is_refused() {
        let bad = BatchParams {
            flush_interval: 0,
            ..BatchParams::default()
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn brave_s_twenty_block_expiry_would_not_fit_and_the_assertion_says_so() {
        // Recorded because a 20-block expiry is far below the 120-block floor:
        // at Brave's default the shipped cadence does not fit, which is exactly
        // what the ask to Brave is about.
        let brave = BatchParams {
            min_wallet_expiry: 20,
            ..BatchParams::default()
        };
        assert!(brave.validate().is_err());
    }

    #[test]
    fn a_fresh_tracker_admits_nothing_because_it_knows_no_height() {
        let tip = TipTracker::new(TipGuard::Unguarded);
        assert!(!tip.is_ready());
        assert!(
            tip.is_stale(),
            "an unobserved tip must count as stale, not as height 0"
        );
    }

    #[test]
    fn the_tip_follows_advances() {
        let tip = TipTracker::new(TipGuard::Unguarded);
        tip.observe(&[1000]);
        assert_eq!(tip.observed_height(), 1000);
        tip.observe(&[1001]);
        assert_eq!(tip.observed_height(), 1001);
        assert!(tip.is_ready() && !tip.is_stale());
    }

    #[test]
    fn a_small_regression_is_followed_as_a_reorg() {
        let tip = TipTracker::new(TipGuard::Unguarded);
        tip.observe(&[1000]);
        tip.observe(&[995]);
        assert_eq!(tip.observed_height(), 995, "a real reorg must be followed");
    }

    #[test]
    fn a_reorg_does_not_count_as_the_tip_advancing() {
        // An oscillating tip inside the reorg allowance used to refresh
        // `last_advance` on every backward step, so a chain that was not
        // advancing at all looked live forever and the flush cadence froze.
        let tip = TipTracker::new(TipGuard::Unguarded);
        tip.observe(&[1000]);
        tip.age_last_advance_for_test(TIP_STALE_AFTER + Duration::from_secs(1));
        assert!(
            tip.is_stale(),
            "precondition: the tip is stale before the reorg"
        );

        tip.observe(&[999]);
        assert_eq!(tip.observed_height(), 999, "the reorg is still followed");
        assert!(
            tip.is_stale(),
            "following a reorg must not reset the staleness clock"
        );

        tip.observe(&[1001]);
        assert!(
            !tip.is_stale(),
            "real forward progress is what clears staleness"
        );
    }

    #[test]
    fn an_oscillating_tip_goes_stale_and_the_cadence_free_runs() {
        // The sequence the fix above names: the climb back to a height already
        // seen must not count as progress either, or the oscillation still looks
        // live and the cadence never flushes.
        let tip = TipTracker::new(TipGuard::Unguarded);
        tip.observe(&[1000]);
        tip.age_last_advance_for_test(TIP_STALE_AFTER + Duration::from_secs(1));
        for height in [999, 1000, 999, 1000] {
            tip.observe(&[height]);
            assert!(tip.is_stale(), "re-reaching {height} counted as progress");
        }
        assert!(
            tip.cadence_height() > 1000,
            "the stale cadence must free-run past the oscillation"
        );
    }

    #[test]
    fn a_stalled_tip_holds_the_cadence_back_by_at_most_twelve_blocks() {
        // A stall freezes the cadence until the tip goes stale, and every block
        // mined meanwhile comes out of a queued expiry. The stale window is 12
        // blocks (5 minutes at 25 s), well inside the 60-block flush interval.
        let tip = TipTracker::new(TipGuard::Unguarded);
        tip.observe(&[1000]);
        tip.age_last_advance_for_test(Duration::from_secs(11 * NOMINAL_BLOCK_SECS));
        assert!(!tip.is_stale(), "an 11-block gap is not a stall");
        assert_eq!(tip.cadence_height(), 1000);

        tip.age_last_advance_for_test(Duration::from_secs(2 * NOMINAL_BLOCK_SECS));
        assert!(tip.is_stale(), "a 13-block gap is a stall");
        assert!(
            tip.cadence_height() > 1000,
            "the cadence still stood at 1000 after 13 blocks"
        );
    }

    #[test]
    fn a_reorg_cannot_be_walked_down_one_allowance_at_a_time() {
        let tip = TipTracker::new(TipGuard::Unguarded);
        tip.observe(&[1000]);
        tip.observe(&[1000 - REORG_ALLOWANCE]);
        assert_eq!(tip.observed_height(), 1000 - REORG_ALLOWANCE);
        tip.observe(&[1000 - 2 * REORG_ALLOWANCE]);
        assert_eq!(
            tip.observed_height(),
            1000 - REORG_ALLOWANCE,
            "depth is measured from the best height seen, not the last step"
        );
    }

    // ---- the mainnet guard ---------------------------------------------------
    //
    // Driven through `observe_at` with clocks moved FORWARD from now, so no
    // test waits and none subtracts from an `Instant` near process start.

    /// Sixty days past the anchor, and the height on schedule then.
    const UNIX: u64 = tip_guard::ANCHOR_EPOCH + 60 * 24 * 60 * 60;
    const ON_SCHEDULE: u32 = tip_guard::ANCHOR_HEIGHT + 207_360;

    /// A warm mainnet tracker: it boots one block behind ON_SCHEDULE and warms
    /// at ON_SCHEDULE once the minimum warm-up has passed. Returns the instant
    /// it warmed; `at(warm, s)` is `s` seconds after that.
    fn warm_mainnet() -> (TipTracker, Instant) {
        let tip = TipTracker::new(TipGuard::Mainnet);
        let start = Instant::now();
        tip.observe_at(&[ON_SCHEDULE - 1], start, Some(UNIX));
        let warm = start + WARMUP;
        tip.observe_at(&[ON_SCHEDULE], warm, Some(UNIX + WARMUP.as_secs()));
        assert!(tip.is_ready(), "precondition: the warm-up is over");
        (tip, warm)
    }

    fn at(warm: Instant, secs: u64) -> (Instant, Option<u64>) {
        let elapsed = WARMUP.as_secs() + secs;
        (warm + Duration::from_secs(secs), Some(UNIX + elapsed))
    }

    #[test]
    fn an_answer_outside_the_mainnet_band_is_dropped_at_boot() {
        let tip = TipTracker::new(TipGuard::Mainnet);
        let now = Instant::now();
        // The report's brick, a wrapped-looking value, and a height below the
        // anchor.
        tip.observe_at(&[u32::MAX], now, Some(UNIX));
        tip.observe_at(&[4_000_000_000], now, Some(UNIX));
        tip.observe_at(&[tip_guard::ANCHOR_HEIGHT - 1], now, Some(UNIX));
        assert!(
            !tip.is_ready(),
            "a boot answer outside the band was adopted"
        );

        tip.observe_at(&[ON_SCHEDULE], now, Some(UNIX));
        assert_eq!(tip.observed_height(), ON_SCHEDULE);
        assert!(
            !tip.is_ready() && tip.is_stale(),
            "admission opens only after the warm-up"
        );
    }

    #[test]
    fn a_jump_to_the_top_of_the_range_cannot_brick_admission() {
        // The report's brick: one answer near u32::MAX saturated the flush
        // arithmetic and refused every finite expiry until a restart.
        let (tip, warm) = warm_mainnet();
        assert_eq!(tip.admission_tip(), Some(ON_SCHEDULE));
        for liar in [u32::MAX, 4_000_000_000, ON_SCHEDULE + 1_000] {
            let (now, unix) = at(warm, 30);
            tip.observe_at(&[liar], now, unix);
        }
        assert_eq!(tip.observed_height(), ON_SCHEDULE);
        assert_eq!(tip.admission_tip(), Some(ON_SCHEDULE));
    }

    #[test]
    fn a_jump_across_the_next_flush_boundary_is_dropped() {
        // The report's drain: any jump past the next flush boundary flushed
        // at once. One interval plus one block in the 30 s since the last new
        // high is past what the chain can climb (9).
        let (tip, warm) = warm_mainnet();
        let (now, unix) = at(warm, 30);
        tip.observe_at(&[ON_SCHEDULE + FLUSH_INTERVAL_BLOCKS + 1], now, unix);
        assert_eq!(tip.observed_height(), ON_SCHEDULE);

        tip.observe_at(&[ON_SCHEDULE + 2], now, unix);
        assert_eq!(tip.observed_height(), ON_SCHEDULE + 2, "an honest step");
    }

    #[test]
    fn small_steps_cannot_compound_past_the_longest_window() {
        // Six blocks a poll passes any one 30 s window, so only the longer
        // windows can stop it. A liar trying it for 25 minutes gains no more
        // than the chain could have climbed since the boot sample.
        let (tip, warm) = warm_mainnet();
        let mut refused = 0;
        for poll in 1..=50 {
            let (now, unix) = at(warm, 30 * poll);
            let before = tip.observed_height();
            tip.observe_at(&[before + 6], now, unix);
            if tip.observed_height() == before {
                refused += 1;
            }
        }
        let since_boot = WARMUP + Duration::from_secs(30 * 50);
        let climbed = tip.observed_height() - (ON_SCHEDULE - 1);
        assert!(refused > 0, "every +6 step was accepted");
        assert!(
            climbed <= tip_guard::max_new_blocks(since_boot),
            "climbed {climbed} in {since_boot:?}"
        );
    }

    #[test]
    fn an_honest_answer_beside_a_liar_wins() {
        let (tip, warm) = warm_mainnet();
        let (now, unix) = at(warm, 30);
        tip.observe_at(&[ON_SCHEDULE + 1, u32::MAX, ON_SCHEDULE + 500], now, unix);
        assert_eq!(tip.observed_height(), ON_SCHEDULE + 1);
    }

    #[test]
    fn an_honest_streak_dropped_once_passes_on_a_later_poll() {
        // The window grows with every poll, so a real burst is only delayed.
        let (tip, warm) = warm_mainnet();
        let (now, unix) = at(warm, 30);
        tip.observe_at(&[ON_SCHEDULE + 18], now, unix);
        assert_eq!(tip.observed_height(), ON_SCHEDULE);
        let (now, unix) = at(warm, 420);
        tip.observe_at(&[ON_SCHEDULE + 18], now, unix);
        assert_eq!(tip.observed_height(), ON_SCHEDULE + 18);
    }

    #[test]
    fn the_warm_up_follows_an_indexer_still_behind_when_its_time_runs_out() {
        // The indexer is 200 blocks behind at boot and catches up only after
        // the minimum warm-up. That catch-up is faster than the chain climbs
        // from the boot anchor, so it re-anchors instead of being dropped, and
        // the next plausible block ends the warm-up.
        let tip = TipTracker::new(TipGuard::Mainnet);
        let start = Instant::now();
        tip.observe_at(&[ON_SCHEDULE - 200], start, Some(UNIX));

        let caught_up = start + WARMUP + Duration::from_secs(30);
        let unix = UNIX + WARMUP.as_secs() + 30;
        tip.observe_at(&[ON_SCHEDULE], caught_up, Some(unix));
        assert_eq!(
            tip.observed_height(),
            ON_SCHEDULE,
            "the catch-up re-anchors"
        );
        assert!(!tip.is_ready(), "a re-anchor keeps the warm-up going");

        let next = caught_up + Duration::from_secs(60);
        tip.observe_at(&[ON_SCHEDULE + 1], next, Some(unix + 60));
        assert!(tip.is_ready(), "a plausible block ends the warm-up");

        // From here the same kind of jump is dropped.
        let later = next + Duration::from_secs(30);
        tip.observe_at(&[ON_SCHEDULE + 50], later, Some(unix + 90));
        assert_eq!(tip.observed_height(), ON_SCHEDULE + 1);
    }

    #[test]
    fn a_syncing_indexer_at_boot_is_followed_up_to_the_tip() {
        // The floor is the anchor, so an indexer still syncing far behind is in
        // the band. Thousands of blocks a poll is never plausible, so every
        // poll re-anchors until it reaches the tip.
        let tip = TipTracker::new(TipGuard::Mainnet);
        let start = Instant::now();
        let mut height = tip_guard::ANCHOR_HEIGHT + 10;
        let mut secs = 0;
        while height < ON_SCHEDULE {
            tip.observe_at(
                &[height],
                start + Duration::from_secs(secs),
                Some(UNIX + secs),
            );
            assert_eq!(tip.observed_height(), height);
            height = (height + 5_000).min(ON_SCHEDULE);
            secs += 30;
        }
        tip.observe_at(
            &[ON_SCHEDULE],
            start + Duration::from_secs(secs),
            Some(UNIX + secs),
        );
        assert!(!tip.is_ready());
        secs += 60;
        tip.observe_at(
            &[ON_SCHEDULE + 1],
            start + Duration::from_secs(secs),
            Some(UNIX + secs),
        );
        assert!(tip.is_ready());
    }

    #[test]
    fn a_clock_before_the_anchor_judges_nothing() {
        let tip = TipTracker::new(TipGuard::Mainnet);
        tip.observe_at(
            &[ON_SCHEDULE],
            Instant::now(),
            Some(tip_guard::ANCHOR_EPOCH - 1),
        );
        tip.observe_at(&[ON_SCHEDULE], Instant::now(), None);
        assert!(!tip.is_ready());
    }

    #[test]
    fn an_unguarded_tracker_takes_any_height() {
        // Testnet and regtest: the same jump a mainnet tracker drops.
        let tip = TipTracker::new(TipGuard::Unguarded);
        tip.observe(&[100]);
        tip.observe(&[100_000]);
        assert_eq!(tip.observed_height(), 100_000);
        assert!(tip.is_ready());
    }

    #[test]
    fn a_large_regression_is_ignored_rather_than_followed() {
        // Otherwise one lagging or hostile node winning the max would be a lever
        // on the flush clock.
        let tip = TipTracker::new(TipGuard::Unguarded);
        tip.observe(&[1000]);
        tip.observe(&[500]);
        assert_eq!(tip.observed_height(), 1000);
    }

    #[test]
    fn the_cadence_height_equals_the_observed_height_while_fresh() {
        let tip = TipTracker::new(TipGuard::Unguarded);
        tip.observe(&[1000]);
        assert_eq!(tip.cadence_height(), 1000);
    }

    #[test]
    fn the_admission_tip_is_the_observed_tip_while_fresh() {
        let tip = TipTracker::new(TipGuard::Unguarded);
        assert_eq!(tip.admission_tip(), None, "no tip observed yet");
        tip.observe(&[995]);
        assert_eq!(tip.admission_tip(), Some(995));
        tip.observe(&[1003]);
        assert_eq!(tip.admission_tip(), Some(1003));
        tip.age_last_advance_for_test(TIP_STALE_AFTER + Duration::from_secs(1));
        assert_eq!(tip.admission_tip(), None, "the tip is stale");

        let tip = TipTracker::new(TipGuard::Mainnet);
        tip.observe_at(&[ON_SCHEDULE], Instant::now(), Some(UNIX));
        assert_eq!(tip.observed_height(), ON_SCHEDULE);
        assert_eq!(tip.admission_tip(), None, "the tip is warming up");
    }

    #[test]
    fn flush_epochs_advance_once_per_interval_not_once_per_block() {
        // The scheduling arithmetic the cadence loop runs on.
        let n = FLUSH_INTERVAL_BLOCKS;
        let k = 50;
        assert_eq!((k * n) / n, k);
        let last_of_epoch = (k + 1) * n - 1;
        assert_eq!(last_of_epoch / n, k, "still the same epoch one block short");
        assert_eq!(
            ((k + 1) * n) / n,
            k + 1,
            "a new epoch exactly at the multiple"
        );
    }

    /// One honest indexer polled across three hours of real post-NU7 blocks.
    /// Each poll answers with the last block mined by then.
    #[test]
    fn an_honest_indexer_replayed_over_real_post_nu7_blocks_is_followed() {
        let blocks = tip_guard::tests::mainnet_nu7_blocks();
        let (first, last) = (blocks[0].1, blocks[blocks.len() - 1].1);
        let tip = TipTracker::new(TipGuard::Mainnet);
        let start = Instant::now();

        let mut mined = 0;
        for elapsed in (0..=last - first).step_by(POLL_INTERVAL.as_secs() as usize) {
            let unix = first + elapsed;
            while blocks.get(mined + 1).is_some_and(|&(_, time)| time <= unix) {
                mined += 1;
            }
            let honest = blocks[mined].0;
            tip.observe_at(&[honest], start + Duration::from_secs(elapsed), Some(unix));
            assert_eq!(
                tip.observed_height(),
                honest,
                "the honest tip was dropped {elapsed} s in"
            );
        }
        assert!(tip.is_ready(), "the warm-up never ended");
    }

    // ---- flush against a real ChainClient ------------------------------------
    //
    // `ChainClient` is not a trait, so it is faked the way the integration tests
    // fake it: with an in-process gRPC responder on an ephemeral port. This one
    // is smaller than `tests/common`: it answers `GetLightdInfo` from a shared
    // height (so the cadence loop can be driven) and `SendTransaction` from a
    // script, so a test can say "fail this call, then accept the next".

    use std::collections::VecDeque;
    use std::convert::Infallible;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Mutex;

    use bytes::Bytes;
    use http_body_util::combinators::BoxBody;
    use http_body_util::{BodyExt, Full};
    use hyper::body::Incoming;
    use hyper::server::conn::http2;
    use hyper::service::service_fn;
    use hyper::{HeaderMap, Request, Response};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use prost::Message;
    use tokio::net::TcpListener;
    use tokio::sync::Notify;
    use zero_indexer_proto::service::{LightdInfo, RawTransaction, SendResponse};

    const GET_LIGHTD_INFO_PATH: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLightdInfo";
    const TIP: u32 = 1020;
    const N: u32 = FLUSH_INTERVAL_BLOCKS;
    const MARGIN: u32 = MINING_MARGIN;

    /// A payload that will not deserialize as a transaction, so it has no expiry
    /// and is admissible at any tip.
    fn junk(seed: u8) -> Vec<u8> {
        vec![seed; 64]
    }

    /// A tip tracker parked at [`TIP`], which is the height `queue_holding`
    /// admits against. `flush` needs one because the requeue is bounded by the
    /// same expiry test admission uses.
    fn test_tip() -> Arc<TipTracker> {
        let tip = Arc::new(TipTracker::new(TipGuard::Unguarded));
        tip.observe(&[TIP]);
        tip
    }

    /// How the mock answers one `SendTransaction`.
    #[derive(Clone, Copy)]
    enum Answer {
        /// gRPC OK carrying `SendResponse { code, message }`: the indexer's
        /// verdict, in the shape lightwalletd and zaino relay a node's answer.
        Send(i32, &'static str),
        /// A trailers-only non-zero gRPC status with no `SendResponse` at all.
        Status(&'static str),
    }

    struct MockIndexer {
        addr: SocketAddr,
        /// What `GetLightdInfo` reports; a test moves it to advance the epoch.
        height: Arc<AtomicU64>,
        /// Every raw transaction the mock was asked to broadcast, in arrival
        /// order, whatever it answered.
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
        /// Fires once per `SendTransaction` received, before it is answered.
        on_send: Arc<Notify>,
    }

    /// Answers `SendTransaction` from `script` in order, repeating the last entry
    /// once the script is exhausted, after `answer_delay`.
    async fn spawn_mock_indexer(script: Vec<Answer>, answer_delay: Duration) -> MockIndexer {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let height = Arc::new(AtomicU64::new(u64::from(TIP)));
        let sent: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let on_send = Arc::new(Notify::new());
        let script = Arc::new(Mutex::new(VecDeque::from(script)));

        let (height_s, sent_s, on_send_s) = (height.clone(), sent.clone(), on_send.clone());
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (height, sent, on_send, script) = (
                    height_s.clone(),
                    sent_s.clone(),
                    on_send_s.clone(),
                    script.clone(),
                );
                tokio::spawn(async move {
                    let _ = http2::Builder::new(TokioExecutor::new())
                        .serve_connection(
                            TokioIo::new(stream),
                            service_fn(move |req: Request<Incoming>| {
                                let (height, sent, on_send, script) = (
                                    height.clone(),
                                    sent.clone(),
                                    on_send.clone(),
                                    script.clone(),
                                );
                                async move {
                                    let path = req.uri().path().to_owned();
                                    let body = req.into_body().collect().await.unwrap().to_bytes();
                                    let message = if body.len() > 5 { &body[5..] } else { &[][..] };
                                    if path == GET_LIGHTD_INFO_PATH {
                                        let info = LightdInfo {
                                            block_height: height.load(Ordering::SeqCst),
                                            ..Default::default()
                                        };
                                        return Ok::<_, Infallible>(grpc_ok(info.encode_to_vec()));
                                    }
                                    if let Ok(raw) = RawTransaction::decode(message) {
                                        sent.lock().unwrap().push(raw.data.to_vec());
                                    }
                                    on_send.notify_one();
                                    let answer = {
                                        let mut script = script.lock().unwrap();
                                        if script.len() > 1 {
                                            script.pop_front().unwrap()
                                        } else {
                                            *script.front().expect("script must not be empty")
                                        }
                                    };
                                    tokio::time::sleep(answer_delay).await;
                                    Ok(match answer {
                                        Answer::Send(code, text) => grpc_ok(
                                            SendResponse {
                                                error_code: code,
                                                error_message: text.to_owned(),
                                            }
                                            .encode_to_vec(),
                                        ),
                                        Answer::Status(code) => grpc_status(code),
                                    })
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        MockIndexer {
            addr,
            height,
            sent,
            on_send,
        }
    }

    /// Frame `payload` as a gRPC unary body with a `grpc-status: 0` trailer.
    fn grpc_ok(payload: Vec<u8>) -> Response<BoxBody<Bytes, Infallible>> {
        let mut framed = Vec::with_capacity(5 + payload.len());
        framed.push(0);
        framed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        framed.extend_from_slice(&payload);
        let mut trailers = HeaderMap::new();
        trailers.insert("grpc-status", "0".parse().unwrap());
        Response::builder()
            .status(200)
            .header("content-type", "application/grpc")
            .body(
                Full::new(Bytes::from(framed))
                    .with_trailers(async move { Some(Ok(trailers)) })
                    .boxed(),
            )
            .unwrap()
    }

    /// A trailers-only gRPC error: status in the headers, empty body.
    fn grpc_status(code: &str) -> Response<BoxBody<Bytes, Infallible>> {
        Response::builder()
            .status(200)
            .header("content-type", "application/grpc")
            .header("grpc-status", code)
            .body(Full::new(Bytes::new()).boxed())
            .unwrap()
    }

    /// An address nothing listens on: bound, read, released. A connection to it
    /// is refused at once, which is the cheapest real transport failure there
    /// is.
    async fn unreachable_addr() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    }

    fn client(addr: SocketAddr) -> Arc<ChainClient> {
        Arc::new(ChainClient::new(vec![addr], None).unwrap())
    }

    fn queue_holding(payloads: &[Vec<u8>]) -> Arc<Queue> {
        let queue = Arc::new(Queue::new());
        for payload in payloads {
            assert!(matches!(
                queue.admit(payload, TIP, N, MARGIN),
                crate::queue::Admission::Admitted { .. }
            ));
        }
        queue
    }

    #[tokio::test]
    async fn a_transport_failed_publish_is_held_and_published_on_the_next_flush() {
        // The property this whole change exists for. The shim has already told
        // the wallet the migration was sent, so an entry that leaves the queue
        // without a verdict must come back to it, and the next cadence must
        // actually publish it.
        let queue = queue_holding(&[junk(1), junk(2)]);

        let dead = client(unreachable_addr().await);
        assert_eq!(
            flush(&queue, &dead, &test_tip(), BatchParams::default()).await,
            0
        );
        assert_eq!(
            queue.len(),
            2,
            "nothing judged these transactions, so both must still be held"
        );

        let mock = spawn_mock_indexer(vec![Answer::Send(0, "txid")], Duration::ZERO).await;
        let live = client(mock.addr);
        assert_eq!(
            flush(&queue, &live, &test_tip(), BatchParams::default()).await,
            2,
            "the held entries are the next batch"
        );
        assert!(queue.is_empty());
        assert_eq!(mock.sent.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn an_indexer_verdict_is_dropped_not_requeued() {
        // The indexer answered OK with a non-zero code: the node said no. Holding
        // it would cost an indexer call every flush for the same answer.
        let mock = spawn_mock_indexer(
            vec![Answer::Send(
                -26,
                "16: bad-txns-sapling-binding-signature-invalid",
            )],
            Duration::ZERO,
        )
        .await;
        let chain = client(mock.addr);
        let queue = queue_holding(&[junk(1)]);

        assert_eq!(
            flush(&queue, &chain, &test_tip(), BatchParams::default()).await,
            0
        );
        assert!(queue.is_empty(), "a rejected transaction is not held");
        assert_eq!(
            flush(&queue, &chain, &test_tip(), BatchParams::default()).await,
            0
        );
        assert_eq!(
            mock.sent.lock().unwrap().len(),
            1,
            "the second flush must not have offered it again"
        );
    }

    #[tokio::test]
    async fn a_flush_burns_the_proofs_the_network_judged_and_spares_the_ones_it_took() {
        // A migration whose proofs verify (tests/proven_fixtures.rs).
        const PROVEN: &[u8] = include_bytes!("../tests/fixtures/v6_proven_a.bin");
        for (answer, burned) in [
            // Accepted: if it later drops out of every mempool, the wallet's
            // resend must get through.
            (Answer::Send(0, "txid"), false),
            (
                Answer::Send(-26, "16: bad-txns-orchard-binding-signature-invalid"),
                true,
            ),
            // A first unanimous unknown anchor is put back, not burned.
            (
                Answer::Send(-26, "16: bad-txns-orchard-unknown-anchor"),
                false,
            ),
            // Mined: a copy off the chain buys one window.
            (
                Answer::Send(-27, "transaction already in block chain"),
                true,
            ),
            // In a mempool: it can still drop out, and the wallet's resend
            // must then get through.
            (Answer::Send(-26, "txn-already-in-mempool"), false),
            (
                Answer::Send(-26, "transaction already exists in mempool"),
                false,
            ),
        ] {
            let mock = spawn_mock_indexer(vec![answer], Duration::ZERO).await;
            let queue = queue_holding(&[PROVEN.to_vec()]);
            let _ = flush(
                &queue,
                &client(mock.addr),
                &test_tip(),
                BatchParams::default(),
            )
            .await;
            let again = queue.admit(PROVEN, TIP, N, MARGIN);
            assert_eq!(
                again == crate::queue::Admission::Refused(crate::queue::Refusal::Rejected),
                burned,
                "after this verdict the proofs are burned: {burned}, got {again:?}"
            );
        }
    }

    /// A ZIP 317 refusal burns the proof at the first flush, so the same
    /// bytes are not admitted again.
    #[tokio::test]
    async fn a_zip317_refusal_burns_the_proof() {
        const PROVEN: &[u8] = include_bytes!("../tests/fixtures/v6_proven_a.bin");
        const ZIP317: &str = "failed to verify ZIP-317 transaction rules, transaction was not inserted to mempool: Unpaid actions is higher than the limit";
        let mock = spawn_mock_indexer(vec![Answer::Send(-26, ZIP317)], Duration::ZERO).await;
        let queue = queue_holding(&[PROVEN.to_vec()]);
        let _ = flush(
            &queue,
            &client(mock.addr),
            &test_tip(),
            BatchParams::default(),
        )
        .await;
        assert!(queue.is_empty(), "burned at the first flush, not requeued");
        assert!(refused_rejected(queue.admit(PROVEN, TIP, N, MARGIN)));
    }

    fn refused_rejected(admission: crate::queue::Admission) -> bool {
        matches!(
            admission,
            crate::queue::Admission::Refused(crate::queue::Refusal::Rejected)
        )
    }

    struct LogBuf(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for LogBuf {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn error_log(max: tracing::Level) -> (tracing::subscriber::DefaultGuard, Arc<Mutex<Vec<u8>>>) {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let writer = buf.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(max)
            .with_ansi(false)
            .with_writer(move || LogBuf(writer.clone()))
            .finish();
        (tracing::subscriber::set_default(subscriber), buf)
    }

    #[tokio::test]
    async fn a_split_burn_verdict_requeues_and_a_resend_is_not_rejected() {
        const PROVEN: &[u8] = include_bytes!("../tests/fixtures/v6_proven_a.bin");
        for answer in [
            Answer::Send(-27, "transaction already in block chain"),
            Answer::Send(-26, "16: bad-txns-orchard-binding-signature-invalid"),
        ] {
            let live = spawn_mock_indexer(vec![answer], Duration::ZERO).await;
            let chain = Arc::new(
                ChainClient::new(vec![live.addr, unreachable_addr().await], None).unwrap(),
            );
            let queue = queue_holding(&[PROVEN.to_vec()]);
            let _ = flush(&queue, &chain, &test_tip(), BatchParams::default()).await;
            assert_eq!(queue.len(), 1);
            assert!(!refused_rejected(queue.admit(PROVEN, TIP, N, MARGIN)));
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_split_rejection_does_not_log_the_node_text() {
        const MARK: &str = "Nullifier(deadbeef)";
        let live = spawn_mock_indexer(
            vec![Answer::Send(
                -26,
                "orchard double-spend: duplicate nullifier: Nullifier(deadbeef)",
            )],
            Duration::ZERO,
        )
        .await;
        let chain =
            Arc::new(ChainClient::new(vec![live.addr, unreachable_addr().await], None).unwrap());
        let queue = queue_holding(&[junk(4)]);
        let (_guard, buf) = error_log(tracing::Level::WARN);
        let _ = flush(&queue, &chain, &test_tip(), BatchParams::default()).await;
        let text = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        assert_eq!(queue.len(), 1);
        assert!(!text.contains(MARK), "{text}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_split_verdict_is_not_logged_as_unreachable() {
        let anchor = spawn_mock_indexer(
            vec![Answer::Send(-26, "16: bad-txns-orchard-unknown-anchor")],
            Duration::ZERO,
        )
        .await;
        let rejected = spawn_mock_indexer(
            vec![Answer::Send(
                -26,
                "16: bad-txns-orchard-binding-signature-invalid",
            )],
            Duration::ZERO,
        )
        .await;
        let chain = Arc::new(ChainClient::new(vec![anchor.addr, rejected.addr], None).unwrap());
        let queue = queue_holding(&[junk(5)]);
        let (_guard, buf) = error_log(tracing::Level::WARN);
        let _ = flush(&queue, &chain, &test_tip(), BatchParams::default()).await;
        let text = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        assert_eq!(queue.len(), 1);
        assert!(!text.contains("could not be reached"), "{text}");
        assert!(!text.contains("binding-signature"), "{text}");
    }

    #[tokio::test]
    async fn an_unknown_anchor_requeues_until_the_height_rises_then_burns() {
        const PROVEN: &[u8] = include_bytes!("../tests/fixtures/v6_proven_a.bin");
        let anchor = Answer::Send(-26, "16: bad-txns-orchard-unknown-anchor");
        let queue = queue_holding(&[PROVEN.to_vec()]);

        let one = spawn_mock_indexer(vec![anchor], Duration::ZERO).await;
        let split =
            Arc::new(ChainClient::new(vec![one.addr, unreachable_addr().await], None).unwrap());
        let _ = flush(&queue, &split, &test_tip(), BatchParams::default()).await;
        assert_eq!(queue.len(), 1, "a mixed anchor poll does not record");
        assert!(!refused_rejected(queue.admit(PROVEN, TIP, N, MARGIN)));

        let record = |a, b| async move { Arc::new(ChainClient::new(vec![a, b], None).unwrap()) };
        let tip = test_tip();
        let left = spawn_mock_indexer(vec![anchor], Duration::ZERO).await;
        let right = spawn_mock_indexer(vec![anchor], Duration::ZERO).await;
        let _ = flush(
            &queue,
            &record(left.addr, right.addr).await,
            &tip,
            BatchParams::default(),
        )
        .await;
        assert_eq!(queue.len(), 1, "the first unanimous anchor requeues");
        assert!(!refused_rejected(queue.admit(PROVEN, TIP, N, MARGIN)));

        let left = spawn_mock_indexer(vec![anchor], Duration::ZERO).await;
        let right = spawn_mock_indexer(vec![anchor], Duration::ZERO).await;
        let _ = flush(
            &queue,
            &record(left.addr, right.addr).await,
            &tip,
            BatchParams::default(),
        )
        .await;
        assert_eq!(queue.len(), 1, "the same observed height does not burn");

        tip.observe(&[TIP + 1]);
        let left = spawn_mock_indexer(vec![anchor], Duration::ZERO).await;
        let right = spawn_mock_indexer(vec![anchor], Duration::ZERO).await;
        let _ = flush(
            &queue,
            &record(left.addr, right.addr).await,
            &tip,
            BatchParams::default(),
        )
        .await;
        assert!(
            queue.is_empty(),
            "the unanimous anchor burns once the height has risen"
        );
        assert!(refused_rejected(queue.admit(PROVEN, TIP, N, MARGIN)));
    }

    #[tokio::test]
    async fn a_resend_during_the_recording_flush_does_not_clear_the_mark() {
        const PROVEN: &[u8] = include_bytes!("../tests/fixtures/v6_proven_a.bin");
        let anchor = Answer::Send(-26, "16: bad-txns-orchard-unknown-anchor");
        let queue = queue_holding(&[PROVEN.to_vec()]);

        let one = spawn_mock_indexer(vec![anchor], Duration::ZERO).await;
        let split =
            Arc::new(ChainClient::new(vec![one.addr, unreachable_addr().await], None).unwrap());
        let _ = flush(&queue, &split, &test_tip(), BatchParams::default()).await;

        let left = spawn_mock_indexer(vec![anchor], Duration::from_secs(3)).await;
        let right = spawn_mock_indexer(vec![anchor], Duration::from_secs(3)).await;
        let both = Arc::new(ChainClient::new(vec![left.addr, right.addr], None).unwrap());
        let tip = test_tip();
        let wait = left.on_send.notified();
        tokio::pin!(wait);
        let flushing = flush(&queue, &both, &tip, BatchParams::default());
        tokio::pin!(flushing);
        tokio::select! {
            () = &mut wait => {}
            _ = &mut flushing => panic!("the flush returned before the indexer was asked"),
        }
        // The proofs are still in flight: a resend collapses and cannot
        // replace the mark the returning original will keep.
        assert!(matches!(
            queue.admit(PROVEN, TIP, N, MARGIN),
            crate::queue::Admission::Duplicate { .. }
        ));
        flushing.await;
        assert_eq!(queue.len(), 1);

        tip.observe(&[TIP + 1]);
        let left = spawn_mock_indexer(vec![anchor], Duration::ZERO).await;
        let right = spawn_mock_indexer(vec![anchor], Duration::ZERO).await;
        let both = Arc::new(ChainClient::new(vec![left.addr, right.addr], None).unwrap());
        let _ = flush(&queue, &both, &tip, BatchParams::default()).await;
        assert!(queue.is_empty());
        assert!(refused_rejected(queue.admit(PROVEN, TIP, N, MARGIN)));
    }

    #[tokio::test]
    async fn a_keyless_unknown_anchor_requeues_once_then_burns() {
        let payload = junk(7);
        let queue = queue_holding(std::slice::from_ref(&payload));
        let anchor = Answer::Send(-26, "16: bad-txns-orchard-unknown-anchor");
        let mock = spawn_mock_indexer(vec![anchor], Duration::ZERO).await;
        let chain = client(mock.addr);
        let tip = test_tip();
        let _ = flush(&queue, &chain, &tip, BatchParams::default()).await;
        assert_eq!(queue.len(), 1);
        assert!(!refused_rejected(queue.admit(&payload, TIP, N, MARGIN)));
        tip.observe(&[TIP + 1]);
        let _ = flush(&queue, &chain, &tip, BatchParams::default()).await;
        assert!(queue.is_empty());
        assert!(refused_rejected(queue.admit(&payload, TIP, N, MARGIN)));
    }

    #[tokio::test]
    async fn a_stale_tip_does_not_burn_an_anchor_mark() {
        let payload = junk(8);
        let queue = queue_holding(std::slice::from_ref(&payload));
        let anchor = Answer::Send(-26, "16: bad-txns-orchard-unknown-anchor");
        let mock = spawn_mock_indexer(vec![anchor], Duration::ZERO).await;
        let tip = test_tip();
        let _ = flush(&queue, &client(mock.addr), &tip, BatchParams::default()).await;
        tip.observe(&[TIP + 1]);
        tip.age_last_advance_for_test(TIP_STALE_AFTER + Duration::from_secs(1));
        let _ = flush(&queue, &client(mock.addr), &tip, BatchParams::default()).await;
        assert!(tip.is_stale());
        assert_eq!(queue.len(), 1);
        assert!(!refused_rejected(queue.admit(&payload, TIP, N, MARGIN)));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn an_anchor_requeue_beside_an_acceptance_is_not_a_selective_hold_back() {
        let mock = spawn_mock_indexer(
            vec![
                Answer::Send(0, "txid"),
                Answer::Send(-26, "16: bad-txns-orchard-unknown-anchor"),
            ],
            Duration::ZERO,
        )
        .await;
        let queue = queue_holding(&[junk(1), junk(2)]);
        let (_guard, buf) = error_log(tracing::Level::ERROR);
        let _ = flush(
            &queue,
            &client(mock.addr),
            &test_tip(),
            BatchParams::default(),
        )
        .await;
        let text = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        assert_eq!(queue.len(), 1);
        assert!(!text.contains("SELECTIVE HOLD-BACK"), "{text}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn an_anchor_that_expires_logs_the_anchor_give_up() {
        let tx = fixture_expiring_at(TIP + N + MARGIN);
        let queue = Arc::new(Queue::new());
        let tip = Arc::new(TipTracker::new(TipGuard::Unguarded));
        tip.observe(&[TIP]);
        assert!(matches!(
            queue.admit(&tx, TIP, N, MARGIN),
            crate::queue::Admission::Admitted { .. }
        ));
        tip.observe(&[TIP + N]);
        let mock = spawn_mock_indexer(
            vec![Answer::Send(-26, "16: bad-txns-orchard-unknown-anchor")],
            Duration::ZERO,
        )
        .await;
        let (guard, buf) = error_log(tracing::Level::ERROR);
        let _ = flush(&queue, &client(mock.addr), &tip, BatchParams::default()).await;
        drop(guard);
        let text = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        assert!(queue.is_empty());
        assert!(!text.contains("no verdict"), "{text}");
        assert!(text.contains("unknown anchor"), "{text}");
    }

    /// An entry of junk bytes that skips the screen, for a requeue to judge.
    fn unscreened(
        seed: u8,
        received_height: u32,
        expiry: Option<u32>,
        branch: Option<zebra_chain::parameters::NetworkUpgrade>,
    ) -> crate::queue::Entry {
        crate::queue::Entry {
            key: crate::queue::payload_hash(&junk(seed)),
            txid: None,
            expiry,
            tx_bytes: zeroize::Zeroizing::new(junk(seed)),
            attempts: 0,
            received_height,
            lane: Lane::Unverified,
            bundle_keys: Vec::new(),
            nullifiers: Vec::new(),
            ironwood_nullifiers: 0..0,
            transparent_outputs: 0,
            has_child: false,
            spends: Vec::new(),
            shielded_cost: 0,
            branch,
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_hold_back_is_reported_when_requeue_drops_the_entry_held_back() {
        use zebra_chain::parameters::{
            constants::activation_heights::mainnet::NU7, Network, NetworkUpgrade,
        };
        // One endpoint places one entry and answers the other with a transport
        // status. Requeue then drops that entry: for its branch in the first
        // case, and for its expiry in the second.
        let at = NU7.0 - 45;
        for (network, expiry, branch) in [
            (Some(Network::Mainnet), None, Some(NetworkUpgrade::Nu6_3)),
            (None, Some(at + 1), None),
        ] {
            let queue = Arc::new(Queue::new().judging_branch_on(network));
            for seed in [1, 2] {
                queue.hold_unscreened(unscreened(seed, at, expiry, branch));
            }
            let tip = Arc::new(TipTracker::new(TipGuard::Unguarded));
            tip.observe(&[at]);
            let mock = spawn_mock_indexer(
                vec![Answer::Send(0, "txid"), Answer::Status("14")],
                Duration::ZERO,
            )
            .await;
            let (guard, buf) = error_log(tracing::Level::ERROR);
            let _ = flush(&queue, &client(mock.addr), &tip, BatchParams::default()).await;
            drop(guard);
            let text = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
            assert!(queue.is_empty());
            assert!(text.contains("SELECTIVE HOLD-BACK"), "{text}");
            assert!(text.contains("unplaced=1"), "{text}");
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_requeue_that_drops_an_ended_branch_logs_the_give_up() {
        use zebra_chain::parameters::{
            constants::activation_heights::mainnet::NU7, Network, NetworkUpgrade,
        };
        for (answer, line) in [
            (Answer::Status("14"), "could not be placed"),
            (
                Answer::Send(-26, "16: bad-txns-orchard-unknown-anchor"),
                "unknown anchor",
            ),
        ] {
            let queue = Arc::new(Queue::new().judging_branch_on(Some(Network::Mainnet)));
            queue.hold_unscreened(unscreened(7, NU7.0 - 1, None, Some(NetworkUpgrade::Nu6_3)));
            let tip = Arc::new(TipTracker::new(TipGuard::Unguarded));
            tip.observe(&[NU7.0 - 1]);
            let mock = spawn_mock_indexer(vec![answer], Duration::ZERO).await;
            let (guard, buf) = error_log(tracing::Level::ERROR);
            let _ = flush(&queue, &client(mock.addr), &tip, BatchParams::default()).await;
            drop(guard);
            let text = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
            assert!(queue.is_empty());
            assert!(text.contains("dropped_branch=1"), "{text}");
            assert!(text.contains(line), "{text}");
        }
    }

    #[tokio::test]
    async fn a_transport_flavoured_grpc_status_is_held_but_invalid_argument_is_not() {
        // The same wire (a non-OK gRPC status) carries both kinds of failure;
        // the split is by status code and this pins where it falls.
        let unavailable = spawn_mock_indexer(vec![Answer::Status("14")], Duration::ZERO).await;
        let queue = queue_holding(&[junk(1)]);
        assert_eq!(
            flush(
                &queue,
                &client(unavailable.addr),
                &test_tip(),
                BatchParams::default()
            )
            .await,
            0
        );
        assert_eq!(queue.len(), 1, "UNAVAILABLE is no verdict; hold it");

        let refusing = spawn_mock_indexer(vec![Answer::Status("3")], Duration::ZERO).await;
        assert_eq!(
            flush(
                &queue,
                &client(refusing.addr),
                &test_tip(),
                BatchParams::default()
            )
            .await,
            0
        );
        assert!(
            queue.is_empty(),
            "INVALID_ARGUMENT is the indexer refusing it"
        );
    }

    #[tokio::test]
    async fn a_dead_endpoint_beside_a_live_one_does_not_hold_a_placed_batch() {
        // Two entries, one endpoint that accepts and one that is unreachable.
        // Any acceptance wins per transaction, so both are achieved and nothing
        // is held; the dead endpoint must not turn a placed batch into a
        // re-offered one.
        let mock = spawn_mock_indexer(vec![Answer::Send(0, "txid")], Duration::ZERO).await;
        let chain =
            Arc::new(ChainClient::new(vec![mock.addr, unreachable_addr().await], None).unwrap());
        let queue = queue_holding(&[junk(1), junk(2)]);
        assert_eq!(
            flush(&queue, &chain, &test_tip(), BatchParams::default()).await,
            2
        );
        assert!(queue.is_empty());
    }

    #[tokio::test]
    async fn a_height_beyond_u32_counts_as_that_endpoint_failing() {
        // 2^32 + TIP: a cast would have read it as exactly TIP.
        let wrapped = spawn_mock_indexer(vec![Answer::Send(0, "txid")], Duration::ZERO).await;
        wrapped
            .height
            .store((1u64 << 32) + u64::from(TIP), Ordering::SeqCst);
        assert!(client(wrapped.addr).tip_heights().await.is_err());

        let honest = spawn_mock_indexer(vec![Answer::Send(0, "txid")], Duration::ZERO).await;
        let both = ChainClient::new(vec![wrapped.addr, honest.addr], None).unwrap();
        assert_eq!(both.tip_heights().await.unwrap(), vec![TIP]);
    }

    #[tokio::test]
    async fn a_shutdown_during_an_in_flight_flush_does_not_drop_the_batch() {
        // The mock fires the shutdown signal the moment the first publish
        // reaches it, then answers UNAVAILABLE after a delay: shutdown lands
        // squarely inside a flush whose batch has already left the queue. The
        // old `select!` dropped the ticker there and the batch with it, and the
        // shutdown flush then found an empty queue. Now the in-flight flush must
        // finish, put the entry back, and the shutdown flush must publish it,
        // which the mock sees as a SECOND SendTransaction that it accepts.
        let mock = spawn_mock_indexer(
            vec![Answer::Status("14"), Answer::Send(0, "txid")],
            Duration::from_millis(200),
        )
        .await;
        let chain = client(mock.addr);
        let queue = queue_holding(&[junk(1)]);
        let tip = Arc::new(TipTracker::new(TipGuard::Unguarded));

        let signal = mock.on_send.clone();
        let height = mock.height.clone();
        tip.bind(queue.clone());
        let cadence = tokio::spawn(run_with_poll_interval(
            queue.clone(),
            chain,
            tip.clone(),
            BatchParams::default(),
            async move {
                signal.notified().await;
                // The flush at TIP + N starts a holdoff to TIP + N + 14, which
                // the shutdown flush waits for. Moved after the send, so the
                // hold is already stored at TIP + N.
                height.store(
                    u64::from(TIP + N + REORG_ALLOWANCE + MARGIN),
                    Ordering::SeqCst,
                );
            },
            Duration::from_millis(20),
            FINAL_HOLD_WAIT,
        ));

        // First tick adopts the epoch at TIP without flushing; only then does
        // moving the height into the next epoch make the following tick flush.
        let deadline = Instant::now() + Duration::from_secs(10);
        while tip.observed_height() != TIP {
            assert!(
                Instant::now() < deadline,
                "the cadence never observed the tip"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        mock.height.store(u64::from(TIP + N), Ordering::SeqCst);

        tokio::time::timeout(Duration::from_secs(30), cadence)
            .await
            .expect("the cadence must exit once shutdown is observed")
            .expect("the cadence must not panic");

        assert_eq!(
            mock.sent.lock().unwrap().len(),
            2,
            "the batch drained by the interrupted flush must be offered again by the shutdown flush"
        );
        assert!(queue.is_empty(), "and the shutdown flush placed it");
    }

    // ---- admission and the cadence agree on which flush is next ---------------

    /// Poll `ready` until it holds. The cadence loop has no "a poll completed"
    /// hook, so tests watch for its effect, as the shutdown test above does.
    async fn wait_until(what: &str, ready: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !ready() {
            assert!(Instant::now() < deadline, "timed out waiting for: {what}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// A committed fixture with its `nExpiryHeight` field overwritten, because
    /// every committed fixture has no expiry and a refusal needs one. The field
    /// is the fifth little-endian word of the header (after the version, the
    /// version group id, the branch id and the lock time). A transparent-only
    /// spend, because nothing checks its signatures, so the bytes still parse
    /// and are admitted.
    fn fixture_expiring_at(expiry: u32) -> Vec<u8> {
        let mut bytes =
            include_bytes!("../../shim/tests/fixtures/v6_transparent_only.bin").to_vec();
        bytes[16..20].copy_from_slice(&expiry.to_le_bytes());
        bytes
    }

    /// The hub starts at TIP = 1020 and adopts epoch 17 without flushing, as a
    /// restart does. The tip is then reported as 1019. From 1019 alone the
    /// holdoff puts the next flush at 1042, which an expiry of 1054 survives.
    /// The epoch at 1020 is spent, so the next flush is 1080 and the hub must
    /// refuse.
    #[tokio::test]
    async fn the_hub_refuses_an_expiry_counting_on_a_boundary_adopted_before_a_tip_regression() {
        let mock = spawn_mock_indexer(vec![Answer::Send(0, "txid")], Duration::ZERO).await;
        let queue = Arc::new(Queue::new());
        let tip = Arc::new(TipTracker::new(TipGuard::Unguarded));
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        tip.bind(queue.clone());
        let cadence = tokio::spawn(run_with_poll_interval(
            queue.clone(),
            client(mock.addr),
            tip.clone(),
            BatchParams::default(),
            async move {
                let _ = stopped.await;
            },
            Duration::from_millis(10),
            FINAL_HOLD_WAIT,
        ));
        wait_until("the adoption", || queue.spent_boundary() == Some(TIP)).await;
        mock.height.store(u64::from(TIP - 1), Ordering::SeqCst);
        wait_until("the regression", || tip.observed_height() == TIP - 1).await;

        let hub = crate::server::Hub::new(
            queue.clone(),
            tip.clone(),
            BatchParams::default(),
            client(mock.addr),
        );
        let tx = fixture_expiring_at(TIP + REORG_ALLOWANCE + 2 * MARGIN);
        assert!(
            matches!(
                Queue::new().admit(&tx, tip.observed_height(), N, MARGIN),
                crate::queue::Admission::Admitted { txid: Some(_) }
            ),
            "precondition: the fixture parses, and judged at the observed tip it is accepted"
        );
        assert!(
            matches!(
                hub.admit(&tx).await,
                Err(crate::queue::Refusal::ExpiryTooTight)
            ),
            "the hub accepted an expiry counting on a flush in the spent epoch at {TIP}"
        );

        // And the cadence does not flush inside the epoch it adopted. The second
        // height only shows that the poll which saw the first has finished.
        assert!(matches!(
            queue.admit(&junk(1), tip.observed_height(), N, MARGIN),
            crate::queue::Admission::Admitted { .. }
        ));
        for height in [TIP + 1, TIP + 2] {
            mock.height.store(u64::from(height), Ordering::SeqCst);
            wait_until("the tip to move on", || tip.observed_height() == height).await;
        }
        assert!(
            mock.sent.lock().unwrap().is_empty(),
            "flushed inside a spent epoch"
        );
        // The end of the holdoff from TIP, still in the epoch of TIP, so the
        // shutdown flush need not wait.
        let hold_until = TIP + REORG_ALLOWANCE + MARGIN;
        mock.height.store(u64::from(hold_until), Ordering::SeqCst);
        wait_until("the end of the holdoff", || {
            tip.observed_height() == hold_until
        })
        .await;
        let _ = stop.send(());
        let _ = cadence.await;
    }

    /// The tip stops at 1015 with an entry expiring at 1049 held. The hub goes
    /// stale, its clock free-runs into the epoch at 1020, past the end of the
    /// holdoff at 1037, and the loop flushes; the indexer cannot be reached.
    /// That epoch is spent for admission, but not for an entry already
    /// acknowledged:
    ///
    /// - the requeue inside that flush judges at the observed 1015, so the
    ///   entry is held and offered again, not dropped on the estimate's clock.
    ///   With the holdoff from 1015 that is max(1020, 1037) + 12 = 1049;
    /// - when the tip returns at 1018, the hub refuses an expiry of 1054. From
    ///   1018 alone the next flush is 1037, which 1054 survives. The next flush
    ///   is 1080.
    ///
    /// The tip then moves to 1037, the one height that ends the shutdown wait
    /// and keeps 1049 through the final drop.
    #[tokio::test]
    async fn a_free_running_flush_spends_its_epoch_for_admission_not_for_requeue() {
        let mock = spawn_mock_indexer(vec![Answer::Status("14")], Duration::ZERO).await;
        mock.height.store(u64::from(TIP - 5), Ordering::SeqCst);
        let queue = Arc::new(Queue::new());
        queue.hold_unscreened(crate::queue::Entry {
            key: crate::queue::payload_hash(&junk(7)),
            txid: None,
            expiry: Some(TIP - 5 + REORG_ALLOWANCE + 2 * MARGIN),
            tx_bytes: zeroize::Zeroizing::new(junk(7)),
            attempts: 0,
            received_height: TIP - 5,
            lane: Lane::Unverified,
            bundle_keys: Vec::new(),
            nullifiers: Vec::new(),
            ironwood_nullifiers: 0..0,
            transparent_outputs: 0,
            has_child: false,
            spends: Vec::new(),
            shielded_cost: 0,
            branch: None,
        });

        let tip = Arc::new(TipTracker::new(TipGuard::Unguarded));
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        tip.bind(queue.clone());
        let cadence = tokio::spawn(run_with_poll_interval(
            queue.clone(),
            client(mock.addr),
            tip.clone(),
            BatchParams::default(),
            async move {
                let _ = stopped.await;
            },
            Duration::from_millis(10),
            FINAL_HOLD_WAIT,
        ));
        wait_until("the adoption", || queue.spent_boundary() == Some(TIP - N)).await;
        tip.age_last_advance_for_test(
            TIP_STALE_AFTER + Duration::from_secs(14 * NOMINAL_BLOCK_SECS),
        );
        wait_until("the free-running flush to offer the entry", || {
            !mock.sent.lock().unwrap().is_empty()
        })
        .await;

        mock.height.store(u64::from(TIP - 2), Ordering::SeqCst);
        wait_until("the tip to return", || tip.observed_height() == TIP - 2).await;
        let hub = crate::server::Hub::new(
            queue.clone(),
            tip.clone(),
            BatchParams::default(),
            client(mock.addr),
        );
        assert!(
            matches!(
                hub.admit(&fixture_expiring_at(TIP + REORG_ALLOWANCE + 2 * MARGIN))
                    .await,
                Err(crate::queue::Refusal::ExpiryTooTight)
            ),
            "the hub accepted an expiry counting on a flush in the spent epoch at {TIP}"
        );

        // The shutdown flush offers whatever the free-running flush held.
        let hold_until = TIP - 5 + REORG_ALLOWANCE + MARGIN;
        mock.height.store(u64::from(hold_until), Ordering::SeqCst);
        wait_until("the end of the holdoff", || {
            tip.observed_height() == hold_until
        })
        .await;
        let _ = stop.send(());
        let _ = cadence.await;
        assert_eq!(
            mock.sent.lock().unwrap().len(),
            2,
            "the entry was dropped by the flush at {TIP} instead of held"
        );
    }

    #[test]
    fn a_budget_above_the_reserve_fails_at_startup() {
        for flush_budget in [281, BLOCK_SHIELDED_BUDGET] {
            let bad = BatchParams {
                flush_budget,
                ..BatchParams::default()
            };
            assert!(bad.validate().is_err(), "{flush_budget} passed");
        }
        let below_the_unverified_share = BatchParams {
            flush_budget: UNVERIFIED_FLUSH_BUDGET - 1,
            ..BatchParams::default()
        };
        assert!(below_the_unverified_share.validate().is_err());
        assert_eq!(BatchParams::default().flush_budget, 280);
    }

    #[test]
    fn the_first_ready_tip_starts_the_holdoff() {
        let queue = Arc::new(Queue::new());
        let tip = TipTracker::new(TipGuard::Unguarded);
        tip.bind(queue.clone());
        tip.observe(&[TIP]);
        assert_eq!(queue.hold_from(), Some(TIP));
        tip.observe(&[TIP + 5]);
        assert_eq!(queue.hold_from(), Some(TIP), "a new high restarted it");
    }

    #[test]
    fn the_warm_up_end_starts_the_holdoff() {
        let queue = Arc::new(Queue::new());
        let tip = TipTracker::new(TipGuard::Mainnet);
        tip.bind(queue.clone());
        let start = Instant::now();
        tip.observe_at(&[ON_SCHEDULE - 1], start, Some(UNIX));
        assert_eq!(queue.hold_from(), None, "admission is still closed");
        tip.observe_at(
            &[ON_SCHEDULE],
            start + WARMUP,
            Some(UNIX + WARMUP.as_secs()),
        );
        assert!(tip.is_ready());
        assert_eq!(queue.hold_from(), Some(ON_SCHEDULE));
    }

    #[tokio::test]
    async fn a_flush_that_comes_back_retryable_still_starts_the_holdoff() {
        let mock = spawn_mock_indexer(vec![Answer::Status("14")], Duration::ZERO).await;
        let queue = queue_holding(&[junk(1)]);
        assert_eq!(queue.hold_from(), None);
        let _ = flush(
            &queue,
            &client(mock.addr),
            &test_tip(),
            BatchParams::default(),
        )
        .await;
        assert_eq!(queue.len(), 1, "precondition: the entry came back");
        assert_eq!(queue.hold_from(), Some(TIP));
    }

    #[test]
    fn a_flush_interval_shorter_than_the_holdoff_fails_at_startup() {
        let short = BatchParams {
            flush_interval: REORG_ALLOWANCE + MINING_MARGIN - 1,
            ..BatchParams::default()
        };
        assert!(short.validate().is_err());
        let exact = BatchParams {
            flush_interval: REORG_ALLOWANCE + MINING_MARGIN,
            ..BatchParams::default()
        };
        assert!(exact.validate().is_ok());
    }

    /// Start the cadence on `queue` against `mock`, polling every 10 ms. The
    /// returned sender stops it.
    fn start_cadence(
        queue: &Arc<Queue>,
        mock: &MockIndexer,
        tip: &Arc<TipTracker>,
    ) -> (
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        tip.bind(queue.clone());
        let cadence = tokio::spawn(run_with_poll_interval(
            queue.clone(),
            client(mock.addr),
            tip.clone(),
            BatchParams::default(),
            async move {
                let _ = stopped.await;
            },
            Duration::from_millis(10),
            FINAL_HOLD_WAIT,
        ));
        (stop, cadence)
    }

    /// The first observe at 1070 records the boundary 1020, and the holdoff
    /// ends at 1070 + 22 = 1092. The boundary at 1080 waits for it.
    #[tokio::test]
    async fn a_scheduled_flush_waits_for_the_holdoff() {
        let mock = spawn_mock_indexer(vec![Answer::Send(0, "txid")], Duration::ZERO).await;
        mock.height.store(1070, Ordering::SeqCst);
        let queue = queue_holding(&[junk(1)]);
        let tip = Arc::new(TipTracker::new(TipGuard::Unguarded));
        let (stop, cadence) = start_cadence(&queue, &mock, &tip);
        wait_until("the adoption", || queue.spent_boundary() == Some(TIP)).await;

        // The second height only shows that the poll which saw 1080 has ended.
        for height in [1080, 1081] {
            mock.height.store(height, Ordering::SeqCst);
            wait_until("the tip to move on", || {
                u64::from(tip.observed_height()) == height
            })
            .await;
        }
        assert!(
            mock.sent.lock().unwrap().is_empty(),
            "flushed inside the holdoff"
        );

        mock.height.store(1092, Ordering::SeqCst);
        wait_until("the flush at the end of the holdoff", || {
            mock.sent.lock().unwrap().len() == 1
        })
        .await;
        let _ = stop.send(());
        let _ = cadence.await;
        assert_eq!(mock.sent.lock().unwrap().len(), 1);
    }

    /// The first observe at TIP starts a holdoff that ends at TIP + 22. A
    /// shutdown before that height waits for it, then publishes.
    #[tokio::test]
    async fn the_final_flush_waits_for_the_holdoff() {
        let mock = spawn_mock_indexer(vec![Answer::Send(0, "txid")], Duration::ZERO).await;
        let queue = queue_holding(&[junk(1)]);
        let tip = Arc::new(TipTracker::new(TipGuard::Unguarded));
        let (stop, mut cadence) = start_cadence(&queue, &mock, &tip);
        wait_until("the adoption", || queue.spent_boundary() == Some(TIP)).await;

        let _ = stop.send(());
        assert!(
            tokio::time::timeout(Duration::from_millis(200), &mut cadence)
                .await
                .is_err(),
            "the cadence exited inside the holdoff"
        );
        assert!(
            mock.sent.lock().unwrap().is_empty(),
            "published inside the holdoff"
        );

        mock.height
            .store(u64::from(TIP + REORG_ALLOWANCE + MARGIN), Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(10), cadence)
            .await
            .expect("the cadence must exit once the holdoff ends")
            .expect("the cadence must not panic");
        assert_eq!(mock.sent.lock().unwrap().len(), 1);
        assert!(queue.is_empty());
    }

    /// The first observe at TIP starts a holdoff that ends at TIP + 22. The
    /// tip stays at TIP after the shutdown, so the wait ends at the deadline,
    /// here 100 ms. The final flush then drops the entry that misses the
    /// margin at TIP and publishes the other one.
    #[tokio::test]
    async fn the_final_flush_stops_waiting_at_the_deadline() {
        let mock = spawn_mock_indexer(vec![Answer::Send(0, "txid")], Duration::ZERO).await;
        let queue = queue_holding(&[junk(1)]);
        queue.hold_unscreened(unscreened(2, TIP, Some(TIP + MARGIN - 1), None));
        let tip = Arc::new(TipTracker::new(TipGuard::Unguarded));
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        tip.bind(queue.clone());
        let cadence = tokio::spawn(run_with_poll_interval(
            queue.clone(),
            client(mock.addr),
            tip.clone(),
            BatchParams::default(),
            async move {
                let _ = stopped.await;
            },
            Duration::from_millis(10),
            Duration::from_millis(100),
        ));
        wait_until("the adoption", || queue.spent_boundary() == Some(TIP)).await;

        let _ = stop.send(());
        tokio::time::timeout(Duration::from_secs(10), cadence)
            .await
            .expect("the cadence must exit at the deadline")
            .expect("the cadence must not panic");
        assert_eq!(
            tip.observed_height(),
            TIP,
            "the tip stayed inside the holdoff"
        );
        assert_eq!(*mock.sent.lock().unwrap(), vec![junk(1)]);
        assert!(queue.is_empty());
    }

    /// An entry expiring at 1050 is held beside junk. The shutdown wait ends
    /// at 1045, where 1050 is less than 1045 + MARGIN. The final flush
    /// publishes the junk alone.
    #[tokio::test]
    async fn the_final_flush_drops_an_entry_that_misses_the_margin() {
        let mock = spawn_mock_indexer(vec![Answer::Send(0, "txid")], Duration::ZERO).await;
        let queue = queue_holding(&[junk(1)]);
        assert!(matches!(
            queue.admit(&fixture_expiring_at(1050), TIP - 10, N, MARGIN),
            crate::queue::Admission::Admitted { .. }
        ));
        let tip = Arc::new(TipTracker::new(TipGuard::Unguarded));
        let (stop, cadence) = start_cadence(&queue, &mock, &tip);
        wait_until("the adoption", || queue.spent_boundary() == Some(TIP)).await;

        let _ = stop.send(());
        // Inside the epoch of 1020, so no scheduled flush runs first.
        mock.height.store(1045, Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(10), cadence)
            .await
            .expect("the cadence must exit once the holdoff ends")
            .expect("the cadence must not panic");
        assert_eq!(*mock.sent.lock().unwrap(), vec![junk(1)]);
        assert!(queue.is_empty());
    }

    #[tokio::test]
    async fn an_empty_queue_exits_without_the_holdoff() {
        let mock = spawn_mock_indexer(vec![Answer::Send(0, "txid")], Duration::ZERO).await;
        let queue = Arc::new(Queue::new());
        let tip = Arc::new(TipTracker::new(TipGuard::Unguarded));
        let (stop, cadence) = start_cadence(&queue, &mock, &tip);
        wait_until("the adoption", || queue.spent_boundary() == Some(TIP)).await;

        let _ = stop.send(());
        tokio::time::timeout(Duration::from_secs(2), cadence)
            .await
            .expect("an empty queue must not wait for the holdoff")
            .expect("the cadence must not panic");
        assert!(mock.sent.lock().unwrap().is_empty());
    }
}

/// Kani proof harness for `BatchParams::validate`. Run with `cargo kani --lib`
/// from `hub`. The harness covers every input, not a sample.
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// For every `BatchParams`, `validate` returns `Ok` exactly when every check
    /// it documents holds: the three conjuncts of `shippedRelationsKept`, a
    /// nonzero flush interval no shorter than the holdoff, and a flush budget
    /// between the unverified lane's share and the block's budget less the
    /// reserve. Every sum is taken in `u64`, so none can wrap or saturate.
    #[kani::proof]
    fn validate_is_ok_exactly_when_every_documented_check_holds() {
        let p = BatchParams {
            flush_interval: kani::any(),
            mining_margin: kani::any(),
            delivery_lag: kani::any(),
            min_wallet_expiry: kani::any(),
            flush_budget: kani::any(),
        };
        let wide = u64::from;
        let budget = wide(p.flush_interval) + wide(p.mining_margin) + wide(p.delivery_lag);
        let expected = budget + wide(REORG_ALLOWANCE) + (wide(TIP_STALE_BLOCKS) - 1)
            < wide(p.min_wallet_expiry)
            && TIP_STALE_BLOCKS >= p.mining_margin
            && TIP_STALE_BLOCKS > REORG_ALLOWANCE
            && p.flush_interval != 0
            && wide(p.flush_interval) >= wide(REORG_ALLOWANCE) + wide(p.mining_margin)
            && p.flush_budget <= BLOCK_SHIELDED_BUDGET - RESERVE
            && p.flush_budget >= UNVERIFIED_FLUSH_BUDGET;
        assert_eq!(p.validate().is_ok(), expected);
    }

    /// The hold check, `height >= hold_until(from)`, decides as the `u64` sum
    /// `from + REORG_ALLOWANCE + mining_margin` does, for every parameter
    /// set, every `from` and every height, except for one input: a height of
    /// `u32::MAX` against a sum past `u32::MAX`, which the saturated sum
    /// lets through and the wide sum holds forever.
    #[kani::proof]
    fn the_hold_check_agrees_with_u64() {
        let p = BatchParams {
            flush_interval: kani::any(),
            mining_margin: kani::any(),
            delivery_lag: kani::any(),
            min_wallet_expiry: kani::any(),
            flush_budget: kani::any(),
        };
        let from: u32 = kani::any();
        let height: u32 = kani::any();
        let wide = u64::from;
        let until = wide(from) + wide(REORG_ALLOWANCE) + wide(p.mining_margin);
        let held_over = height >= p.hold_until(from);
        let exactly = wide(height) >= until;
        assert!(
            held_over == exactly || (height == u32::MAX && until > wide(u32::MAX)),
            "the hold check disagrees with u64 outside the one known input"
        );
        kani::cover!(held_over != exactly, "the height u32::MAX disagreement");
        kani::cover!(held_over && exactly, "the hold is over");
        kani::cover!(!held_over && !exactly, "still held");
    }
}
