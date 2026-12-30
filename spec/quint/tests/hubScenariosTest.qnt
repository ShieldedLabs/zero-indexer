// -*- mode: Bluespec; -*-

/// Scripted runs of the hub specification.
///
/// A run is a sequence of the machine's own steps from `initWith(c)`. Where a
/// run says a property fails, it also says what in the state makes it fail.
/// Where a Byzantine choice breaks a property, the run asserts the property
/// just before that choice.
///
/// The schedule in every configuration: the chain starts at height 1, a flush
/// is scheduled at heights 3, 6, 9 and 12, and the mining margin is 2 blocks.
module hubScenariosTest {
  import basicSpells.* from "../spells/basicSpells"
  import types.* from "../types"
  import indexer.* from "../indexer"
  import hub.* from "../hub"
  import hubMachine.* from "../hubMachine"

  // ------------------------------------------------------------------------
  // Run vocabulary
  // ------------------------------------------------------------------------
  //
  // Each is a `...With` step with the choice an honest hub and a truthful,
  // reachable indexer would make, or a short sequence of such steps. A run
  // that needs another choice uses the `...With` step itself.

  /// What an honest hub does with a submission of `payload` now.
  def honestly(payload: Payload): HubResult =
    hub(h, SubmitHInput({ nonce: 0, payload: payload, revealed: false }))

  /// The decision an honest hub would give `payload` now.
  def decision(payload: Payload): AckKind =
    admission(h, payload, false)

  /// A submission of `payload` reaches the hub, which acts as it should.
  action deliver(payload: Payload): bool =
    submitWith(payload, honestly(payload))

  /// The hub observes the true height.
  action see = observeWith(height)

  /// The hub of configuration `c`, running at the genesis height.
  run started(c: HubConfig): bool = initWith(c).then(see)

  /// One block arrives and the hub sees it.
  run block = advance.then(see)

  /// `count` blocks arrive, each seen by the hub. No flush may fall due on the
  /// way.
  run blocks(count: int): bool = count.reps(_ => block)

  /// `count` blocks arrive and the hub hears of none.
  run unseenBlocks(count: int): bool = count.reps(_ => advance)

  /// An honest indexer gives `given` on `payload`, with the effect that
  /// verdict has.
  action judge(payload: Payload, given: Verdict): bool =
    verdictWith(payload, given, given == Accepted)

  /// The hub flushes `batch`, and the indexer gives every entry `given`.
  run flush(batch: List[Payload], given: Verdict): bool =
    flushBegin
      .then(batch.length().reps(i => judge(batch[i], given)))
      .then(flushEnd)

  /// What the requeue at the end of the flush in flight would report.
  def requeueReport: HubOutput =
    hub(h, FlushDoneHInput).out

  /// The hub is publishing a scheduled batch for an epoch the chain has not
  /// reached: its best height is ahead of the true height.
  def flushesAheadOfChain: bool =
    h.flush != Idle and h.bestEpoch() > height / cfg.params.flushInterval

  /// Whether a node would take `payload` now.
  def nodeWouldTake(payload: Payload): bool =
    verdictsOn(payload).contains((Accepted, true))

  pure def requeued(held: int, droppedExpired: int, droppedExhausted: int): HubOutput =
    RequeuedOutput({ held: held, droppedExpired: droppedExpired, droppedExhausted: droppedExhausted })

  // ------------------------------------------------------------------------
  // Configurations
  // ------------------------------------------------------------------------

  /// Every named init has an initial state. A configuration that does not
  /// meet the assumptions in its guard stops this run.
  run liveInitsTest =
    initTimely
      .then(initFlakyTip)
      .then(initFlakyTipNoSlack)
      .then(initStaleLag)
      .then(initStaleLagWithSlack)
      .then(initByzIndexer)
      .then(initFlakyTipBudget)
      .then(initStaleLagBudget)
      .then(initUnknownUpgrade)
      .expect(cfg == unknownUpgrade and h == startingHub(unknownUpgrade.params) and height == GENESIS_HEIGHT)

  // ------------------------------------------------------------------------
  // The schedule under a timely tip
  // ------------------------------------------------------------------------

  /// A supported wallet's transaction, from admission to the mempool: offered
  /// at the first boundary after it arrived, and accepted after a block in
  /// flight.
  run admittedThenPublishedTest =
    started(timely)
      .then(block)
      .then(deliver(early))
      .expect(h.queued() == Set(early) and seen == Set(early) and onTime == Set(early) and owed == Set(early))
      .then(block)
      .then(flushBegin)
      .expect(h.inFlight() == Set(early) and flightStart == 3)
      .expect(wConformingFirstOffer)
      .then(advance)
      .expect(height == 4 and not(mayAdvance) and wBlockInFlight)
      .then(judge(early, Accepted))
      .then(flushEnd)
      .expect(onChain == Set(early) and offered == Set(early) and owed == Set() and flightStart == 0)
      .expect(conformingFirstOfferBeforeExpiry)
      .expect(conformingEveryOfferBeforeExpiry and ackedIsHeldOrSettled)

  // ------------------------------------------------------------------------
  // K5. Acknowledged, then lost
  // ------------------------------------------------------------------------

  /// K5a. The hub crashes after the ack. The queue was in memory.
  run ackedThenCrashedTest =
    started(timely)
      .then(block)
      .then(deliver(early))
      .expect(owed == Set(early) and ackedIsHeldOrSettled)
      .then(crash)
      .expect(h == downHub(timely.params) and onChain == Set() and offered == Set())
      .expect(not(ackedIsHeldOrSettled))

  /// K5b. The final flush of a draining hub finds the indexer unreachable.
  /// The entry was offered and nothing judged it; the hub stops, forgetting
  /// the offer with the rest of its run, and the transaction is held nowhere.
  run ackedThenLostAtDrainTest =
    started(timely)
      .then(block)
      .then(deliver(early))
      .then(drain)
      .then(flush([early], Retryable))
      .expect(h.phase == Stopped and h.queued() == Set() and h.inFlight() == Set() and onChain == Set())
      .expect(offered == Set() and owed == Set(early))
      .expect(not(ackedIsHeldOrSettled))

  /// K5c. A requeue gives an acknowledged entry up as expired. No crash and
  /// no shutdown: the flushes at 3, 6 and 9 all come back unjudged, and an
  /// expiry of 12 does not survive the flush at 12.
  run requeueDropsAckedAsExpiredTest =
    started(timely)
      .then(block)
      .then(deliver(early))
      .then(block)
      .then(flushBegin)
      .then(judge(early, Retryable))
      .expect(requeueReport == requeued(1, 0, 0))
      .then(flushEnd)
      .then(blocks(3))
      .then(flushBegin)
      .then(judge(early, Retryable))
      .expect(requeueReport == requeued(1, 0, 0))
      .then(flushEnd)
      .then(blocks(3))
      .then(flushBegin)
      .then(judge(early, Retryable))
      .expect(requeueReport == requeued(0, 1, 0))
      .then(flushEnd)
      .expect(h.phase == Running and h.queue == Map())
      .expect(owed == Set(early) and not(ackedIsHeldOrSettled))

  // ------------------------------------------------------------------------
  // The unknown upgrade
  // ------------------------------------------------------------------------

  /// The hub refuses bytes it cannot parse. A transaction with no expiry
  /// is admitted, and the expiry rule never gives it up, so the attempt bound
  /// is the only limit on its requeue: after the third unjudged flush it is
  /// dropped as exhausted. On the way `tight`, acknowledged, is dropped as
  /// expired.
  run requeueAndDropTest =
    started(unknownUpgrade)
      .then(deliver(junk))
      .expect(h.queue == Map() and not(owed.contains(junk)))
      .then(deliver(unpriced))
      .then(block)
      .then(deliver(tight))
      .then(block)
      .then(flushBegin)
      // A fresh admission while the batch is out.
      .then(deliver(early))
      .expect(h.queued() == Set(early) and h.inFlight() == Set(unpriced, tight))
      .then(judge(unpriced, Retryable))
      .then(judge(tight, Retryable))
      .expect(requeueReport == requeued(1, 1, 0))
      .then(flushEnd)
      .expect(h.queue == Map(early -> 0, unpriced -> 1) and wRequeued)
      .expect(owed.contains(tight) and not(ackedIsHeldOrSettled))
      .then(blocks(3))
      .then(flushBegin)
      .then(judge(early, Accepted))
      .then(judge(unpriced, Retryable))
      .then(flushEnd)
      .expect(h.queue == Map(unpriced -> 2))
      // The third failure is one more than the attempts allowed.
      .then(blocks(3))
      .then(flushBegin)
      .then(judge(unpriced, Retryable))
      .expect(requeueReport == requeued(0, 0, 1))
      .then(flushEnd)
      .expect(h.queue == Map() and owed.contains(unpriced))

  // ------------------------------------------------------------------------
  // A tip reported behind the chain
  // ------------------------------------------------------------------------

  /// A supported wallet's transaction is admitted against a tip reported one
  /// block back, below a boundary the hub has already flushed, and so flushed
  /// one block late.
  run regressedTipDelaysFlush(c: HubConfig, payload: Payload): bool =
    started(c)
      .then(blocks(2))
      .then(flushBegin)
      .then(observeWith(2))
      .then(deliver(payload))
      .expect(height == 3 and onTime == Set(payload))
      .then(blocks(2))
      .then(unseenBlocks(2))
      .then(observeWith(6))
      .then(flushBegin)
      .expect(flightStart == 7 and h.inFlight() == Set(payload))
      .expect(conforming(payload, cfg.params.minWalletExpiry))

  /// K3'. The expiry floor equals the three-term budget, with no slack for
  /// the reorg allowance. The flush is one block late and the transaction
  /// misses the mining margin by that block. With the slack, G6b holds
  /// on `flakyTip` in every reachable state.
  run conformingMissesMarginWithoutSlackTest =
    regressedTipDelaysFlush(flakyTipNoSlack, orchard("early", 2, 8, 2))
      .expect(not(reorgSlackFits(cfg)))
      .expect(not(conformingFirstOfferBeforeExpiry))

  /// A supported wallet's transaction is admitted on time at height 2. At
  /// height 9 the hub, having adopted that epoch without flushing, is told
  /// the tip is 8, and a duplicate of the submission arrives. Admission judges
  /// at the recorded boundary 9, not 8: the next flush is at 12, which an
  /// expiry of 12 does not survive, so the duplicate is refused. At 11
  /// nothing is waiting to be offered late.
  run duplicateBehindTheBoundary(lost: bool): bool =
    started(flakyTip)
      .then(block)
      .then(deliver(early))
      .expect(onTime == Set(early))
      .then(
        if (lost) crash.then(unseenBlocks(7)).then(restart).then(see)
        else block.then(flush([early], Accepted)).then(blocks(3)).then(flushBegin).then(blocks(3)).then(flushBegin)
      )
      .expect(height == 9 and h.lastEpoch == Some(3))
      .then(observeWith(8))
      .expect(h.admissionHeight() == 9 and decision(early) == Refused(ExpiryTooTight))
      .then(deliver(early))
      .expect(h.queued() == Set())
      .then(see)
      .then(blocks(2))
      .expect(height == 11 and h.queued() == Set() and h.inFlight() == Set())

  /// Finding 6, fixed by the admission fix. The hub crashed in between and lost its queue,
  /// as K5 says. The resend is refused, not offered with one block of margin
  /// where two are reserved, as it was before the admission fix.
  run crashThenLateDuplicateTest =
    duplicateBehindTheBoundary(true)
      .expect(onTime == Set() and offered == Set())
      .expect(admissionMatchesCadence and conformingEveryOfferBeforeExpiry)

  /// Control. No crash: the transaction is published by the flush at 3, and
  /// the duplicate is refused rather than offered a second time.
  run lateDuplicateWithoutCrashTest =
    duplicateBehindTheBoundary(false)
      .expect(onTime == Set(early) and offered == Set(early))
      .expect(admissionMatchesCadence and conformingEveryOfferBeforeExpiry)

  /// A hub that comes back up owes a fresh arrival the whole margin, even
  /// with the tip reported one block behind throughout. The hub restarts at
  /// height 3 and is told the tip is 2; `early` arrives then, on time. The
  /// flush falls due when the hub hears of height 6, which is at 7, and the
  /// offer leaves exactly the margin.
  run freshAfterRestartMeetsMarginTest =
    initWith(flakyTip)
      .then(crash)
      .then(unseenBlocks(2))
      .then(restart)
      .then(see)
      .then(observeWith(2))
      .then(deliver(early))
      .expect(height == 3 and onTime == Set(early))
      .then(4.reps(i => advance.then(observeWith(3 + i))))
      .expect(height == 7 and h.tip == Some(6) and not(mayAdvance))
      .then(flushBegin)
      .expect(flightStart == 7 and wConformingFirstOffer and conformingFirstOfferBeforeExpiry)
      .then(advance)
      .expect(height == 8 and not(mayAdvance))
      .then(judge(early, Accepted))

  // ------------------------------------------------------------------------
  // Block capacity
  // ------------------------------------------------------------------------

  /// K12. The flushes at 3 and 6 pass with nothing queued. At 9 the tip is
  /// reported one behind, and `early` and `late` arrive then, late but each
  /// at the floor. The flush begins at 10. One block arrives in flight, and
  /// the indexer relays both at 11. Together they cost 4, and a block holds 3.
  /// Block 12 takes `late`; `early` would overflow it. Block 12 was `early`'s
  /// last, so at height 12 it is lost.
  run batchSpillsPastExpiryTest =
    started(flakyTip)
      .then(blocks(2))
      .then(flushBegin)
      .then(blocks(3))
      .then(flushBegin)
      .then(blocks(2))
      .then(advance.then(observeWith(8)))
      .then(deliver(early))
      .then(deliver(late))
      .expect(height == 9 and h.queued() == Set(early, late))
      .then(advance.then(observeWith(9)))
      .then(flushBegin)
      .expect(flightStart == 10 and h.inFlight() == Set(early, late) and conformingFirstOfferBeforeExpiry)
      .then(advance)
      .then(judge(early, Accepted))
      .then(judge(late, Accepted))
      .then(flushEnd)
      .expect(height == 11 and onChain == Set(early, late) and mined == Set())
      .then(see)
      .expect(maximalBlocks(0) == Set(Set(early), Set(late)))
      .then(advanceWith(0, Set(late)))
      .expect(height == 12 and mined == Set(late) and early.expiry == Some(12) and wHeldOver)
      .expect(not(conformingMinedBeforeExpiry))

  /// The candidate fix on the same arrivals. Adopted at 1, the hub holds off
  /// its first flush to cadence 4, so it falls due at 5 with the tip one
  /// behind. `late` arrives then, while `early` is queued, and the budget
  /// refuses it. After the relay of `early` the resend is admitted for the
  /// flush at 7, and each block takes one of them.
  run budgetRefusesSpillTest =
    started(flakyTipBudget)
      .then(blocks(2))
      .then(deliver(early))
      .expect(height == 3 and h.queued() == Set(early))
      .then(advance.then(observeWith(3)))
      .then(advance.then(observeWith(4)))
      .expect(height == 5 and h.isFlushDue())
      .expect(decision(late) == Refused(BatchFull))
      .then(deliver(late))
      .expect(h.queued() == Set(early) and not(seen.contains(late)))
      .then(flush([early], Accepted))
      .expect(h.holdFrom == 4 and onChain == Set(early))
      .then(deliver(late))
      .expect(h.queued() == Set(late) and onTime.contains(late) and withinBudget)
      .then(advanceWith(1, Set(early)))
      .then(see)
      .expect(height == 6 and mined == Set(early) and not(h.isFlushDue()))
      .then(block)
      .then(flushBegin)
      .expect(flightStart == 7 and wConformingFirstOffer and conformingFirstOfferBeforeExpiry)
      .then(judge(late, Accepted))
      .then(flushEnd)
      .expect(mined == Set(early) and wDeferred)
      .then(advanceWith(1, Set(late)))
      .expect(height == 8 and mined == Set(early, late) and onChain == Set(early, late))
      .expect(conformingMinedBeforeExpiry)

  // ------------------------------------------------------------------------
  // A hub that hears nothing for a while
  // ------------------------------------------------------------------------

  /// The hub hears nothing after height 5, one block short of the flush at 6,
  /// while the chain goes on. The schedule stays on the best height, 5, so
  /// nothing is flushed. At height 8, one block before the hub would go
  /// stale, it hears of the tip again, and the flush for 6 starts then.
  run silenceAcrossBoundary(c: HubConfig, payload: Payload): bool =
    started(c)
      .then(blocks(2))
      .then(flushBegin)
      .then(deliver(payload))
      .expect(height == 3 and onTime == Set(payload))
      .then(blocks(2))
      .then(unseenBlocks(3))
      .expect(height == 8 and h.tip == Some(5) and not(h.isFlushDue()))
      .then(see)
      .then(flushBegin)
      .expect(flightStart == 8 and h.inFlight() == Set(payload) and heldStale == Set())
      .expect(conforming(payload, cfg.params.minWalletExpiry))

  /// K4. A supported wallet's transaction, expiring at 9, is offered at 8:
  /// not yet expired, with one block of margin where two are reserved. One
  /// block arrives while the batch is in flight, as the margin allows for,
  /// and the node can no longer take it.
  run silenceAcrossBoundaryMissesMarginTest =
    silenceAcrossBoundary(staleLag, earlyBeforeNu7)
      .expect(not(conformingFirstOfferBeforeExpiry) and not(conformingFirstOfferUnlessHeldStale))
      .then(advance)
      .expect(height == 9 and not(mayAdvance))
      .expect(not(nodeWouldTake(earlyBeforeNu7)))
      .then(judge(earlyBeforeNu7, Rejected))

  /// K4, contrast. The same steps with an expiry floor one block higher,
  /// which is the relation `staleSlackFits` asks for. The same late flush
  /// leaves the margin, and after a block in flight the node accepts.
  run sameSilenceWithSlackKeepsMarginTest =
    silenceAcrossBoundary(staleLagWithSlack, orchard("early", 2, 10, 2))
      .expect(staleSlackFits(cfg) and wConformingFirstOffer and conformingFirstOfferBeforeExpiry)
      .then(advance)
      .expect(height == 9)
      .then(judge(orchard("early", 2, 10, 2), Accepted))
      .expect(onChain == Set(orchard("early", 2, 10, 2)))

  /// K6. A requeue keeps zero slack for tip lag. The hub starts at height 5
  /// and admits `late`, on time. It hears nothing until 8, where the flush
  /// for 6 starts and comes back unjudged. Requeue judges at the best height,
  /// 8: the next flush is at 9, and an expiry of 12 leaves the margin. A
  /// second silence makes that flush start at 11, with one block of margin
  /// where two are reserved. The hub was fresh throughout. The first offer
  /// was in time, which is all G6b covers.
  run requeueKeepsZeroSlackTest =
    val lateAtFloor = orchard("late", 4, 12, 2)
    initWith(staleLagWithSlack)
      .then(unseenBlocks(4))
      .then(see)
      .then(deliver(lateAtFloor))
      .expect(height == 5 and onTime == Set(lateAtFloor))
      .then(unseenBlocks(3))
      .then(see)
      .then(flushBegin)
      .expect(flightStart == 8 and conformingEveryOfferUnlessHeldStale)
      .then(judge(lateAtFloor, Retryable))
      .expect(requeueReport == requeued(1, 0, 0))
      .then(flushEnd)
      .expect(h.queue == Map(lateAtFloor -> 1) and h.best == 8 and admissionMatchesCadence)
      .then(unseenBlocks(3))
      .then(see)
      .then(flushBegin)
      .expect(flightStart == 11 and heldStale == Set())
      .expect(not(conformingEveryOfferUnlessHeldStale) and conformingFirstOfferUnlessHeldStale)

  /// K9. A stale hub holds its batch. After its first tip the hub hears
  /// nothing: its best height is 1. `early` arrives on time at 2. The hub
  /// goes stale at 4 and flushes nothing while the chain goes on. The tip
  /// returns at 9, and the flush starts then: an expiry of 10 leaves one
  /// block of margin where two are reserved. G6b' sets this entry apart,
  /// because the hub held it through a stale period.
  run staleHubHoldsItsBatchTest =
    val earlyAtFloor = orchard("early", 2, 10, 2)
    started(staleLagWithSlack)
      .then(advance)
      .then(deliver(earlyAtFloor))
      .expect(height == 2 and h.best == 1 and onTime == Set(earlyAtFloor))
      .then(unseenBlocks(2))
      .then(stale)
      .expect(height == 4 and wStale and heldStale == Set(earlyAtFloor))
      .then(unseenBlocks(5))
      .expect(height == 9 and not(h.isFlushDue()) and h.queued() == Set(earlyAtFloor) and h.lastEpoch == Some(0))
      .then(see)
      .then(flushBegin)
      .expect(flightStart == 9 and conforming(earlyAtFloor, cfg.params.minWalletExpiry) and staleSlackFits(cfg))
      .expect(not(conformingFirstOfferBeforeExpiry))
      .expect(conformingFirstOfferUnlessHeldStale)

  /// A stale hub refuses submissions until it sees the tip move again.
  run staleHubRefusesTest =
    started(staleLag)
      .then(unseenBlocks(3))
      .then(stale)
      .expect(wStale and decision(earlyBeforeNu7) == Refused(TipStale))
      .then(deliver(earlyBeforeNu7))
      .expect(h.queued() == Set())
      .then(see)
      .expect(h.phase == Running and not(h.stale))
      .then(deliver(earlyBeforeNu7))
      .expect(h.queued() == Set(earlyBeforeNu7))

  /// Finding 2, fixed. A stale hub spends no epoch that the chain has yet to
  /// reach. The hub goes stale at height 4 and flushes nothing. The tip
  /// returns at 5. The flush for the epoch of 3 runs first, with nothing to
  /// publish. `late` arrives then, and admission counts on the flush at 6.
  /// That flush is unspent: the transaction goes out at 6 with its margin.
  run tipReturnsToAnUnspentEpochTest =
    val lateAtFloor = orchard("late", 4, 12, 2)
    started(staleLagWithSlack)
      .then(unseenBlocks(3))
      .then(stale)
      .expect(height == 4 and not(h.isFlushDue()) and h.lastEpoch == Some(0))
      .then(block)
      .expect(not(h.stale) and h.tip == Some(5))
      .then(flushBegin)
      .expect(h.lastEpoch == Some(1) and h.flush == Idle and spentAtMostBest)
      .then(deliver(lateAtFloor))
      .expect(onTime == Set(lateAtFloor) and admissionMatchesCadence)
      .then(block)
      .then(flushBegin)
      .expect(flightStart == 6 and h.inFlight() == Set(lateAtFloor))
      .expect(wConformingFirstOffer and conformingFirstOfferBeforeExpiry)
      .then(advance)
      .expect(height == 7 and nodeWouldTake(lateAtFloor))
      .then(judge(lateAtFloor, Accepted))

  /// The shutdown deadline after a silence. A hub with a budget drains inside
  /// its holdoff, then hears nothing and goes stale. Its final flush would
  /// wait for a best height of 4, and the best height stays at 1. The
  /// deadline starts the flush, with the chain more than the staleness
  /// window past the best height.
  run finalFlushAtDeadlineAfterSilenceTest =
    started(staleLagBudget)
      .then(advance)
      .then(deliver(early))
      .then(drain)
      .expect(h.phase == Draining and h.holdUntil() == 4 and not(h.isFlushDue()))
      .then(unseenBlocks(2))
      .then(stale)
      .expect(h.phase == Draining and h.stale and heldStale == Set(early))
      .then(advance)
      .expect(height == 5 and h.best == 1 and wStaleDraining and not(h.isFlushDue()))
      .then(finalFlushAtDeadline)
      .expect(flightStart == 5 and h.inFlight() == Set(early))
      .expect(wFinalAtDeadline and wFinalAtDeadlineAfterSilence)
      .then(judge(early, Accepted))
      .then(flushEnd)
      .expect(h.phase == Stopped and onChain == Set(early))

  // ------------------------------------------------------------------------
  // A Byzantine indexer
  // ------------------------------------------------------------------------

  /// Premature flush. The indexer reports tip 3 at true height 2; the hub
  /// believes the boundary has come and publishes what it holds. One lying
  /// endpoint is enough for this: the tip is the maximum over endpoints. The
  /// transaction is published early, which costs it nothing.
  run tipAheadOfChainFlushesEarlyTest =
    started(byzIndexer)
      .then(block)
      .then(deliver(earlyBeforeNu7))
      .then(observeWith(3))
      .then(flushBegin)
      .expect(height == 2 and h.tip == Some(3) and h.inFlight() == Set(earlyBeforeNu7))
      .expect(flushesAheadOfChain)
      .expect(conformingFirstOfferBeforeExpiry)

  /// The hub asks for the tip at every block. The indexer goes on answering 2
  /// while `silence` more blocks arrive, and then answers truthfully. The
  /// flush scheduled for 3 runs then.
  run tipWithheld(payload: Payload, silence: int): bool =
    started(byzIndexer)
      .then(block)
      .then(deliver(payload))
      .expect(conformingFirstOfferBeforeExpiry)
      .then((silence - 1).reps(_ => advance.then(observeWith(2))))
      .then(advance)
      .expect(height == 2 + silence and h.tip == Some(2) and not(mayAdvance))
      .then(see)
      .then(flushBegin)
      .expect(flightStart == 2 + silence and h.inFlight() == Set(payload))

  /// G6b needs the indexer. With the tip withheld up to height 8, a
  /// supported wallet's transaction is offered at 8 with expiry 9, and after
  /// one block in flight the node cannot take it.
  run indexerWithholdsTipFromConformingTest =
    tipWithheld(earlyBeforeNu7, 6)
      .expect(conforming(earlyBeforeNu7, cfg.params.minWalletExpiry) and onTime == Set(earlyBeforeNu7))
      .expect(not(conformingFirstOfferBeforeExpiry))
      .then(advance)
      .expect(not(nodeWouldTake(earlyBeforeNu7)))
      .then(judge(earlyBeforeNu7, Rejected))
}
