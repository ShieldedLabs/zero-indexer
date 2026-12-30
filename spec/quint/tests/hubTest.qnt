// -*- mode: Bluespec; -*-

/// The hub function, checked on a small schedule: a flush every 3 blocks, a
/// mining margin of 1, at most 2 requeues.
module hubTest {
  import basicSpells.* from "../spells/basicSpells"
  import types.* from "../types"
  import hub.* from "../hub"
  import wire.* from "../wire"
  import abstractHub.* from "../abstractHub"
  import hubMachine as machine from "../hubMachine"

  pure val PARAMS: HubParams = {
    flushInterval: 3,
    miningMargin: 1,
    deliveryLag: 1,
    minWalletExpiry: 6,
    reorgAllowance: 1,
    maxAttempts: 2,
    blockBudget: None,
  }

  pure def orchard(id: str, expiry: Option[Height]): Payload =
    { id: id, txid: Some(id), created: 1, expiry: expiry, class: ProofCarrying, spends: Set(), oversize: false, actions: 2 }

  pure val pA = orchard("a", Some(9))
  pure val pB = orchard("b", Some(9))
  pure val pC = orchard("c", None)
  /// A second signing of `pC`: different bytes, the same txid.
  pure val pCSigned = { ...pC, id: "c-signed" }
  pure val pTight = orchard("tight", Some(6))
  /// A transaction with no expiry and no proof that the hub can read.
  pure val pJunk = { id: "junk", txid: Some("jj"), created: 1, expiry: None, class: TransparentOnly, spends: Set(), oversize: false, actions: 0 }
  /// Bytes that no parser reads: no txid.
  pure val pNoParse = { ...pJunk, id: "no-parse", txid: None, class: Unparseable }
  /// A transaction with bytes after it. A parser that stops at its end
  /// computes a txid; the shim's parser and the hub's fail.
  pure val pTrailing = { ...pNoParse, id: "trailing", txid: Some("tt") }

  pure val PAYLOADS = Set(pA, pB, pC, pTight, pJunk, pNoParse)
  pure val REFUSALS = Set(TipStale, HubDraining, NoParse, ExpiryTooTight, SpentProof, BatchFull)

  /// The state after `input`.
  pure def after(state: HubState, input: HubInput): HubState =
    hub(state, input).state

  /// The output of `input`.
  pure def outputOf(state: HubState, input: HubInput): HubOutput =
    hub(state, input).out

  pure def isError(output: HubOutput): bool =
    match output {
      | HubErrorOutput(_) => true
      | _ => false
    }

  pure def submit(payload: Payload): HubInput =
    SubmitHInput({ nonce: 0, payload: payload, revealed: false })

  /// A submission whose nullifiers every current view reports mined.
  pure def submitRevealed(payload: Payload): HubInput =
    SubmitHInput({ nonce: 0, payload: payload, revealed: true })

  pure def verdict(payload: Payload, given: Verdict): HubInput =
    VerdictHInput({ payload: payload, verdict: given })

  pure val down = downHub(PARAMS)
  pure val starting = startingHub(PARAMS)
  pure def running(tip: Height): HubState = starting.after(TipHInput(tip))

  /// Running at tip 5 with `pA` and `pJunk` queued.
  pure val holding = running(5).after(submit(pA)).after(submit(pJunk))
  /// The same hub one block later, with its flush in flight.
  pure val flushing = holding.after(TipHInput(6)).after(FlushDueHInput)
  pure val stale = running(5).after(StaleHInput)
  pure val draining = holding.after(DrainHInput)
  pure val stopped = draining.after(FlushDueHInput).after(verdict(pA, Accepted))
    .after(verdict(pJunk, Rejected)).after(FlushDoneHInput)

  /// `pC`, which never expires, out with a flush at tip 6, and resent while
  /// it is out.
  pure val flushingC = running(5).after(submit(pC)).after(TipHInput(6)).after(FlushDueHInput)
  pure val resent = flushingC.after(submit(pC))
  /// After a node rejected `pC`: its proofs are burned.
  pure val burnedC = flushingC.after(verdict(pC, Rejected))

  pure val STATES = Set(down, starting, running(2), running(5), holding, flushing, stale, draining, stopped,
    stale.after(DrainHInput), flushing.after(verdict(pA, Retryable)), burnedC)

  /// The schedule with the flush-budget fix: a per-flush budget of 2, and
  /// a mining margin of 2, so the holdoff ends 1 + 2 blocks after it starts.
  pure val BUDGET_PARAMS: HubParams = { ...PARAMS, miningMargin: 2, blockBudget: Some(2) }
  pure def budgeted(tip: Height): HubState = startingHub(BUDGET_PARAMS).after(TipHInput(tip))
  /// Budgeted, running at tip 2, with `pA` queued: the budget is spent.
  pure val budgetFull = budgeted(2).after(submit(pA))

  pure val INPUTS: Set[HubInput] =
    PAYLOADS.map(payload => submit(payload))
      .union(PAYLOADS.map(payload => submitRevealed(payload)))
      .union(Set(
        LookupHInput({ nonce: 1, txid: "a", answer: INotFound }),
        LookupHInput({ nonce: 1, txid: "zz", answer: IFound({ body: Some(pB), height: AtMined }) }),
        TipHInput(0), TipHInput(4), TipHInput(5), TipHInput(6), TipHInput(9),
        StaleHInput, DrainDeadlineHInput,
        FlushDueHInput, FlushDoneHInput, DrainHInput, CrashHInput, RestartHInput,
      ))
      .union(tuples(Set(pA, pB, pJunk), Set(Accepted, AlreadyKnown, AlreadyMined, Rejected, Retryable))
        .map(((payload, given)) => verdict(payload, given)))

  // ------------------------------------------------------------------------
  // Admission
  // ------------------------------------------------------------------------

  /// Under the startup budget, a conforming payload that arrives within
  /// the delivery lag passes the expiry check. The lemma is about admission at
  /// one tip. It does not say at what height the flush later happens.
  run conformingTimelyPayloadIsAdmissibleTest = all {
    assert(scheduleFitsBudget(PARAMS)),
    assert(tuples(0.to(9), 0.to(PARAMS.deliveryLag), 0.to(2)).forall(((created, lag, extra)) =>
      survivesNextFlush(
        Some(created + PARAMS.minWalletExpiry + extra), created + lag,
        PARAMS.flushInterval, PARAMS.miningMargin))),
    // The budget is what makes it true: one block less and a payload built
    // one block before a boundary, arriving on it, is refused.
    assert(not(scheduleFitsBudget({ ...PARAMS, minWalletExpiry: 4 }))),
    assert(not(survivesNextFlush(Some(2 + 4), 2 + 1, PARAMS.flushInterval, PARAMS.miningMargin))),
  }

  run nextFlushHeightTest = all {
    assert(nextFlushHeight(0, 3) == 3),
    assert(nextFlushHeight(2, 3) == 3),
    // Strictly after: a tip on a boundary waits a whole interval.
    assert(nextFlushHeight(3, 3) == 6),
    assert(survivesNextFlush(None, 100, 3, 1)),
    assert(survivesNextFlush(Some(7), 5, 3, 1)),
    assert(not(survivesNextFlush(Some(6), 5, 3, 1))),
  }

  /// Each refusal, and the order the checks are made in.
  run admissionDecisionTableTest = all {
    // No tip yet, or a stale one: nothing else is looked at.
    assert(PAYLOADS.forall(payload => admission(starting, payload, false) == Refused(TipStale))),
    assert(PAYLOADS.forall(payload => admission(stale, payload, false) == Refused(TipStale))),
    assert(PAYLOADS.forall(payload => admission(stale.after(DrainHInput), payload, false) == Refused(TipStale))),
    // Draining comes before anything about the payload.
    assert(PAYLOADS.forall(payload => admission(draining, payload, false) == Refused(HubDraining))),
    // Expiry before the queue is looked at. At tip 5 the next flush is at 6.
    assert(admission(running(5), pTight, false) == Refused(ExpiryTooTight)),
    assert(admission(holding, pTight, false) == Refused(ExpiryTooTight)),
    assert(admission(running(2), pTight, false) == Admitted),
    // A duplicate is recognised; anything else that passes is admitted.
    assert(admission(holding, pA, false) == Duplicate),
    assert(admission(holding, pB, false) == Admitted),
    assert(admission(running(5), pA, false) == Admitted),
    // Bytes that do not parse are refused after the drain check and before
    // expiry.
    assert(Set(pNoParse, pTrailing, { ...pTight, class: Unparseable }).forall(payload =>
      admission(running(5), payload, false) == Refused(NoParse))),
    assert(admission(stale, pNoParse, false) == Refused(TipStale)),
    // A transaction with no expiry and no proof is admitted like any other.
    assert(admission(running(5), pJunk, false) == Admitted),
    // Mined nullifiers refuse a payload with proofs, after expiry and before
    // the queue; a payload with no proofs to read is not refused for them.
    assert(admission(holding, pA, true) == Refused(SpentProof)),
    assert(admission(holding, pTight, true) == Refused(ExpiryTooTight)),
    assert(admission(running(5), pJunk, true) == Admitted),
    // Burned proofs are refused after the duplicate check, including a second
    // signing of the same txid.
    assert(admission(burnedC, pC, false) == Refused(SpentProof)),
    assert(admission(burnedC, pCSigned, false) == Refused(SpentProof)),
    assert(admission(burnedC, pJunk, false) == Admitted),
    // With a budget, a payload that would take the batch past it is refused,
    // after the duplicate check. The flight counts toward the budget.
    assert(admission(budgeted(2), pB, false) == Admitted),
    assert(admission(budgetFull, pB, false) == Refused(BatchFull)),
    assert(admission(budgetFull, pA, false) == Duplicate),
    assert(admission(budgetFull, pJunk, false) == Admitted),
    assert(admission(budgetFull.after(TipHInput(5)).after(FlushDueHInput), pC, false) == Refused(BatchFull)),
    // A resend of bytes in flight is admitted under a full budget: it costs once.
    assert(admission(budgeted(2).after(submit(pC)).after(TipHInput(5)).after(FlushDueHInput), pC, false) == Admitted),
    // Every refusal is produced, and a refusal changes nothing.
    assert(REFUSALS.forall(refusal =>
      tuples(STATES.union(Set(budgetFull)), PAYLOADS).exists(((state, payload)) =>
        state.isServing() and outputOf(state, submit(payload)) == AckOutput({ nonce: 0, kind: Refused(refusal) })))),
    assert(tuples(STATES.union(Set(budgetFull)), PAYLOADS).forall(((state, payload)) =>
      match outputOf(state, submit(payload)) {
        | AckOutput(ack) => ack.kind == Admitted or state.after(submit(payload)) == state
        | _ => true
      })),
  }

  // ------------------------------------------------------------------------
  // Lookup
  // ------------------------------------------------------------------------

  run lookupTest = all {
    // A queue hit, whatever the indexer would have said.
    assert(outputOf(holding, LookupHInput({ nonce: 7, txid: "a", answer: IFound({ body: Some(pA), height: AtMined }) }))
      == LookupReplyOutput({ nonce: 7, outcome: QueueHit })),
    // A miss forwards the indexer's answer as it came.
    assert(Set(INotFound, IUnavailable, IFound({ body: Some(pB), height: AtMined }), IFound({ body: None, height: AtZero }))
      .forall(answer =>
        outputOf(holding, LookupHInput({ nonce: 7, txid: "b", answer: answer }))
          == LookupReplyOutput({ nonce: 7, outcome: FromIndexer(answer) }))),
    // A queued payload is hit by its txid, never by its bytes' name.
    assert(holding.queued().contains(pJunk) and holding.isQueuedTxid("jj") and not(holding.isQueuedTxid("junk"))),
    // Once the flush has taken the queue, the same lookup misses.
    assert(outputOf(flushing, LookupHInput({ nonce: 7, txid: "a", answer: INotFound }))
      == LookupReplyOutput({ nonce: 7, outcome: FromIndexer(INotFound) })),
    assert(STATES.forall(state =>
      after(state, LookupHInput({ nonce: 7, txid: "a", answer: INotFound })) == state)),
  }

  /// The hub refuses a transaction with bytes after it and queues nothing, so
  /// a lookup by the txid of the transaction misses.
  run trailingBytesAreRefusedTest =
    val offered = running(5).after(submit(pTrailing))
    all {
      assert(outputOf(running(5), submit(pTrailing)) == AckOutput({ nonce: 0, kind: Refused(NoParse) })),
      assert(offered == running(5) and not(offered.isQueuedTxid("tt"))),
      assert(outputOf(offered, LookupHInput({ nonce: 7, txid: "tt", answer: INotFound }))
        == LookupReplyOutput({ nonce: 7, outcome: FromIndexer(INotFound) })),
    }

  // ------------------------------------------------------------------------
  // Tip
  // ------------------------------------------------------------------------

  /// The tip rule.
  run tipRuleTest = all {
    // The first observation is adopted with its epoch, and nothing is due.
    assert(running(5).tip == Some(5) and running(5).phase == Running),
    assert(running(5).lastEpoch == Some(1) and not(running(5).isFlushDue())),
    // Forward: followed.
    assert(running(5).after(TipHInput(6)).tip == Some(6)),
    // Back within the allowance: followed, and the best is kept.
    assert(running(5).after(TipHInput(4)).tip == Some(4) and running(5).after(TipHInput(4)).best == 5),
    // Back beyond it: ignored.
    assert(running(5).after(TipHInput(3)) == running(5)),
    assert(outputOf(running(5), TipHInput(3)) == NoHubOutput),
    // Depth is measured from the best, so a reorg is not walked down one
    // allowance at a time.
    assert(running(5).after(TipHInput(4)).after(TipHInput(3)) == running(5).after(TipHInput(4))),
    // A new high ends staleness; a move back does not, and neither does a
    // climb back to the best.
    assert(stale.after(TipHInput(6)).phase == Running and not(stale.after(TipHInput(6)).stale)),
    assert(stale.after(TipHInput(4)).phase == Stale and stale.after(TipHInput(4)).stale),
    assert(stale.after(TipHInput(4)).after(TipHInput(5)).phase == Stale),
    assert(stale.after(TipHInput(5)).phase == Stale and stale.after(TipHInput(5)).stale),
    // Never during a flush, and never without a cadence loop.
    assert(isError(outputOf(flushing, TipHInput(7)))),
    assert(isError(outputOf(down, TipHInput(7)))),
    assert(isError(outputOf(draining, TipHInput(7)))),
  }

  run staleHoldsTheScheduleTest =
    val drainingBudgeted = budgeted(5).after(DrainHInput)
    all {
      assert(stale.phase == Stale and stale.stale),
      // The schedule stays on `best`: a stale hub has no flush due.
      assert(stale.observedTip() == 5 and stale.best == 5 and stale.lastEpoch == Some(1)),
      assert(not(stale.isFlushDue()) and isError(outputOf(stale, FlushDueHInput))),
      // A hub goes stale once. `best` and the recorded epoch stay.
      assert(isError(outputOf(stale, StaleHInput))),
      assert(stale.after(StaleHInput) == stale),
      assert(isError(outputOf(starting, StaleHInput))),
      assert(isError(outputOf(flushing, StaleHInput))),
      // A dip below the best height leaves the hub able to go stale.
      assert(running(5).after(TipHInput(4)).after(StaleHInput).best == 5),
      // A draining hub with a budget waits on the tip, so it goes stale too,
      // once. It stays draining. Without a budget it has no wait.
      assert(drainingBudgeted.after(StaleHInput).phase == Draining and drainingBudgeted.after(StaleHInput).stale),
      assert(isError(outputOf(drainingBudgeted.after(StaleHInput), StaleHInput))),
      assert(isError(outputOf(draining, StaleHInput))),
    }

  // ------------------------------------------------------------------------
  // Flush and requeue
  // ------------------------------------------------------------------------

  run flushCycleTest = all {
    assert(not(holding.isFlushDue()) and isError(outputOf(holding, FlushDueHInput))),
    assert(holding.after(TipHInput(6)).isFlushDue()),
    // The whole queue moves out at once.
    assert(outputOf(holding.after(TipHInput(6)), FlushDueHInput) == BroadcastOutput(Set(pA, pJunk))),
    assert(flushing.queue == Map() and flushing.inFlight() == Set(pA, pJunk)),
    // Published, already known, mined and rejected entries leave.
    assert(Set(Accepted, AlreadyKnown, AlreadyMined, Rejected).forall(given =>
      flushing.after(verdict(pA, given)).inFlight() == Set(pJunk))),
    // A retryable entry stays out until the flush ends.
    assert(flushing.after(verdict(pA, Retryable)).inFlight() == Set(pA, pJunk)),
    assert(isError(outputOf(flushing, verdict(pB, Accepted)))),
    assert(isError(outputOf(flushing.after(verdict(pA, Accepted)), verdict(pA, Accepted)))),
    assert(isError(outputOf(holding, verdict(pA, Accepted)))),
    // The flush cannot end while a verdict is outstanding.
    assert(isError(outputOf(flushing, FlushDoneHInput))),
    assert(isError(outputOf(holding, FlushDoneHInput))),
    // A rejected or mined entry with proofs burns its txid, and every queued
    // entry with that txid leaves with it: the same bytes, or a second
    // signing. Without proofs nothing is burned.
    assert(Set(Rejected, AlreadyMined).forall(given =>
      val judged = resent.after(verdict(pC, given))
      val signed = flushingC.after(submit(pCSigned)).after(verdict(pC, given))
      and {
        judged.burned == Set("c") and judged.queue == Map(),
        signed.burned == Set("c") and signed.queue == Map(),
      })),
    assert(Set(Accepted, AlreadyKnown).forall(given =>
      val judged = resent.after(verdict(pC, given))
      judged.burned == Set() and judged.queued() == Set(pC))),
    assert(flushing.after(verdict(pJunk, Rejected)).burned == Set()),
    // A restart forgets the burn set with the queue.
    assert(burnedC.after(CrashHInput) == down),
    // An empty queue is still a flush event: the epoch is recorded.
    assert(running(5).after(TipHInput(6)).after(FlushDueHInput).lastEpoch == Some(2)),
    assert(outputOf(running(5).after(TipHInput(6)), FlushDueHInput) == NoHubOutput),
  }

  /// A flush at tip 5 that left four entries unjudged, with three resident.
  pure val pExpired = orchard("expired", Some(6))
  pure val pResident = orchard("resident", Some(9))
  pure val pWornOut = { ...pJunk, id: "worn-out", txid: Some("ww") }
  pure val pWornOutTight = { ...pExpired, id: "worn-out-tight" }
  pure val returning: HubState = {
    ...running(5),
    queue: Map(pResident -> 0, pB -> 0, pC -> 0),
    flush: Broadcasting({
      batch: Map(),
      unplaced: Map(pA -> 0, pExpired -> 0, pWornOut -> 2, pResident -> 1, pJunk -> 1, pWornOutTight -> 2),
      final: false,
    }),
  }

  /// Requeue, entry by entry, and the counts it reports.
  run requeueTest = all {
    assert(outputOf(returning, FlushDoneHInput)
      == RequeuedOutput({ held: 2, droppedExpired: 2, droppedExhausted: 1 })),
    // Held entries come back with one more attempt. The resident copy of the
    // same bytes wins and keeps its own count.
    assert(returning.after(FlushDoneHInput).queue
      == Map(pResident -> 0, pB -> 0, pC -> 0, pA -> 1, pJunk -> 2)),
    assert(returning.after(FlushDoneHInput).flush == Idle),
    assert(returning.after(FlushDoneHInput).lastEpoch == Some(1)),
    // Expiry is judged at `best`, the scheduler's height. A dip of the
    // observed tip changes nothing.
    assert({ ...returning, tip: Some(4) }.after(FlushDoneHInput).queued().contains(pA)),
    // The epoch was recorded when the flush began; its end leaves it alone.
    assert({ ...returning, tip: Some(4) }.after(FlushDoneHInput).lastEpoch == Some(1)),
    assert(not({ ...returning, best: 8 }.after(FlushDoneHInput).queued().contains(pA))),
  }

  run drainTest = all {
    assert(draining.phase == Draining and draining.isFlushDue()),
    assert(isError(outputOf(starting, DrainHInput))),
    assert(isError(outputOf(draining, DrainHInput))),
    assert(stale.after(DrainHInput).phase == Draining),
    // The final flush publishes what is held; what it cannot place is lost.
    assert(stopped.phase == Stopped and stopped.queue == Map()),
    assert(draining.after(FlushDueHInput).after(verdict(pA, Retryable)).after(verdict(pJunk, Retryable))
      .after(FlushDoneHInput).queue == Map()),
    assert(outputOf(
      draining.after(FlushDueHInput).after(verdict(pA, Retryable)).after(verdict(pJunk, Retryable)),
      FlushDoneHInput) == RequeuedOutput({ held: 2, droppedExpired: 0, droppedExhausted: 0 })),
    // With nothing held, the final flush stops the hub at once.
    assert(running(5).after(DrainHInput).after(FlushDueHInput).phase == Stopped),
    // A flush already in flight finishes first, and the final one follows.
    assert(flushing.after(DrainHInput).after(verdict(pA, Accepted)).after(verdict(pJunk, Retryable))
      .after(FlushDoneHInput).phase == Draining),
    assert(flushing.after(DrainHInput).after(verdict(pA, Accepted)).after(verdict(pJunk, Retryable))
      .after(FlushDoneHInput).isFlushDue()),
  }

  /// The holdoff, on `BUDGET_PARAMS`: a flush waits until the best height is
  /// the reorg allowance plus the mining margin past `holdFrom`.
  pure val pTen = orchard("ten", Some(10))
  pure val pEleven = orchard("eleven", Some(11))

  run holdoffTest =
    // Adopted at tip 3, with `pC` queued; the flush at 6 relays it.
    val flying = budgeted(3).after(submit(pC)).after(TipHInput(6)).after(FlushDueHInput)
    val relayed = flying.after(verdict(pC, Accepted)).after(FlushDoneHInput)
    val drainingAt9 = relayed.after(DrainHInput).after(TipHInput(9))
    val both = { ...drainingAt9, queue: Map(pTen -> 0, pEleven -> 0) }
    val onlyTen = { ...drainingAt9, queue: Map(pTen -> 0) }
    // Draining at 8, inside the holdoff, with one entry that survives at 8.
    val waiting = { ...relayed.after(DrainHInput).after(TipHInput(8)), queue: Map(pEleven -> 0) }
    all {
      // A start adopts the tip as `holdFrom`. Adopted at 5, in epoch 1: no
      // flush at 6 or 7, and one at 8.
      assert(budgeted(5).holdFrom == 5 and budgeted(5).lastEpoch == Some(1)),
      assert(not(budgeted(5).after(TipHInput(6)).isFlushDue())),
      assert(not(budgeted(5).after(TipHInput(7)).isFlushDue())),
      assert(budgeted(5).after(TipHInput(8)).isFlushDue()),
      // Without a budget the same hub flushes at the boundary, 6.
      assert(running(5).after(TipHInput(6)).isFlushDue() and running(5).holdFrom == 0),
      // A flush that begins leaves `holdFrom` alone; the relay's end sets it
      // to the best height.
      assert(flying.holdFrom == 3 and flying.inFlight() == Set(pC)),
      assert(relayed.holdFrom == 6 and relayed.flush == Idle),
      // A draining hub observes the tip, and its final flush waits out the
      // holdoff: not due at 8, due at 9.
      assert(relayed.after(DrainHInput).after(TipHInput(8)).phase == Draining),
      assert(not(relayed.after(DrainHInput).after(TipHInput(8)).isFlushDue())),
      assert(drainingAt9.phase == Draining and drainingAt9.isFlushDue()),
      // The final flush at 9 publishes what clears the margin, and drops the
      // rest.
      assert(outputOf(both, FlushDueHInput) == BroadcastOutput(Set(pEleven))),
      assert(both.after(FlushDueHInput).inFlight() == Set(pEleven) and both.after(FlushDueHInput).queue == Map()),
      // With nothing left to publish it stops the hub.
      assert(onlyTen.after(FlushDueHInput).phase == Stopped and onlyTen.after(FlushDueHInput).queue == Map()),
      // The deadline starts the final flush with the holdoff still open. It
      // is a step of the abstract hub. A due flush and a running hub refuse
      // the deadline.
      assert(not(waiting.isFlushDue()) and isError(outputOf(waiting, FlushDueHInput))),
      assert(outputOf(waiting, DrainDeadlineHInput) == BroadcastOutput(Set(pEleven))),
      assert(waiting.after(DrainDeadlineHInput).inFlight() == Set(pEleven)),
      assert(isAbstracted(waiting, DrainDeadlineHInput, hub(waiting, DrainDeadlineHInput), honestAnswers)),
      assert(isError(outputOf(drainingAt9, DrainDeadlineHInput))),
      assert(isError(outputOf(relayed.after(TipHInput(8)), DrainDeadlineHInput))),
    }

  /// `budgetFitsBlock` holds of the budgeted configuration, and fails once
  /// the budget is more than one block's share.
  run budgetFitsBlockTest = all {
    assert(machine::budgetFitsBlock(machine::flakyTipBudget)),
    assert(not(machine::budgetFitsBlock(
      { ...machine::flakyTipBudget, params: { ...machine::flakyTipBudget.params, blockBudget: Some(3) } }))),
  }

  run crashAndRestartTest = all {
    assert(STATES.exclude(Set(down)).forall(state => state.after(CrashHInput) == down)),
    assert(isError(outputOf(down, CrashHInput))),
    assert(down.after(RestartHInput) == starting),
    assert(STATES.exclude(Set(down)).forall(state => isError(outputOf(state, RestartHInput)))),
    // A hub that is not serving answers nothing.
    assert(Set(down, stopped).forall(state =>
      isError(outputOf(state, submit(pA)))
        and isError(outputOf(state, LookupHInput({ nonce: 1, txid: "a", answer: INotFound }))))),
  }

  // ------------------------------------------------------------------------
  // Totality
  // ------------------------------------------------------------------------

  /// The function answers every input in every state, and an input that
  /// is invalid in a state leaves that state unchanged.
  run totalityTest =
    assert(tuples(STATES, INPUTS).forall(((state, input)) =>
      val result = hub(state, input)
      and {
        result.state.params == state.params,
        isError(result.out) implies result.state == state,
      }))

  // ------------------------------------------------------------------------
  // Every reachable state
  // ------------------------------------------------------------------------
  //
  // `REACH` is every hub state reachable from a starting hub under
  // `REACH_INPUTS`. The
  // properties below are exhaustive over it, for these parameters: two
  // payloads, one with no proof and no expiry; tips 0, 4, 5, 6 and 9; every
  // verdict on either payload.

  pure val REACH_PAYLOADS = Set(pA, pJunk)
  pure val REACH_INPUTS: Set[HubInput] =
    REACH_PAYLOADS.map(payload => submit(payload))
      .union(REACH_PAYLOADS.map(payload => submitRevealed(payload)))
      .union(Set(
        TipHInput(0), TipHInput(4), TipHInput(5), TipHInput(6), TipHInput(9),
        StaleHInput, DrainDeadlineHInput,
        FlushDueHInput, FlushDoneHInput, DrainHInput, CrashHInput, RestartHInput,
      ))
      .union(tuples(REACH_PAYLOADS, Set(Accepted, AlreadyKnown, AlreadyMined, Rejected, Retryable))
        .map(((payload, given)) => verdict(payload, given)))

  pure def successors(state: HubState): Set[HubState] =
    REACH_INPUTS.map(input => hub(state, input).state)

  /// The closure, breadth first. The bound on rounds is a budget, not a
  /// depth bound: `reachTest` fails unless the result is closed.
  pure val REACH: Set[HubState] =
    1.to(60).fold({ reached: Set(starting), frontier: Set(starting) }, (acc, _) =>
      val fresh = acc.frontier.map(state => successors(state)).flatten().exclude(acc.reached)
      { reached: acc.reached.union(fresh), frontier: fresh }).reached

  /// `REACH` is a fixpoint: no input leaves it.
  run reachTest = assert(REACH.forall(state => successors(state).subseteq(REACH)))

  /// A2. An entry leaves the queue only into a flush, because a node judged an
  /// entry with its txid and the hub burned that txid, or because the hub went
  /// down or exited after its final flush.
  run neverEvictTest =
    assert(REACH.forall(state =>
      successors(state).forall(stepped =>
        stepped.phase == Down or stepped.phase == Stopped
          or state.queued().subseteq(stepped.queued().union(stepped.inFlight()).union(
            state.queued().filter(payload => isBurned(stepped.burned, payload)))))))

  /// A3. A draining hub admits nothing: its queue gains only what a flush
  /// hands back.
  run drainIsFinalTest =
    assert(REACH.forall(state =>
      state.phase == Draining implies REACH_INPUTS.forall(input =>
        hub(state, input).state.queued().subseteq(state.queued().union(state.inFlight())))))

  /// G7's hub half: a queued entry is within its attempts, a hub that is
  /// down holds nothing and knows nothing, and a hub that has stopped holds
  /// nothing. The stale flag goes with the phase: a stale hub has it, and
  /// only a stale hub, or one that drained or stopped after, has it.
  run wellFormedTest =
    assert(REACH.forall(state => and {
      state.queued().forall(payload => state.queue.get(payload) >= 0 and state.queue.get(payload) <= PARAMS.maxAttempts),
      state.phase == Down implies state == down,
      state.phase == Stopped implies (state.queue == Map() and state.flush == Idle),
      state.phase == Stale implies state.stale,
      state.stale implies (state.phase == Stale or state.phase == Draining or state.phase == Stopped),
    }))

  /// The observed tip is the best, or within the reorg allowance below it.
  run tipNearBestTest =
    assert(REACH.forall(state =>
      match state.tip {
        | Some(tip) => tip <= state.best and state.best - tip <= PARAMS.reorgAllowance
        | None => state.best == 0
      }))

  // ------------------------------------------------------------------------
  // The abstraction lemma
  // ------------------------------------------------------------------------

  pure def project(state: HubState): AHub =
    { queue: state.queued(), held: state.inFlight() }

  pure def requestOf(input: HubInput): Option[ARequest] =
    match input {
      | SubmitHInput(submitted) => Some(ASubmit(submitted.payload))
      | LookupHInput(lookup) => Some(ALookup({ txid: lookup.txid, answer: lookup.answer }))
      | _ => None
    }

  pure def replyOf(output: HubOutput): Option[AReply] =
    match output {
      | AckOutput(ack) => Some(AAck(renderAck(ack.kind)))
      | LookupReplyOutput(reply) => Some(AWire(render(reply.outcome)))
      | _ => None
    }

  pure val LOOKUPS: Set[HubInput] =
    Set(INotFound, IUnavailable, IFound({ body: Some(pA), height: AtMined }))
      .map(answer => LookupHInput({ nonce: 1, txid: "a", answer: answer }))
      .union(Set(LookupHInput({ nonce: 1, txid: "zz", answer: IFound({ body: Some(pB), height: AtMined }) })))

  /// An error changes nothing. A request is one of `answers`; anything else
  /// is an internal move with no reply.
  pure def isAbstracted(state: HubState, input: HubInput, result: HubResult, answers: (AHub, ARequest) => Set[AAnswer]): bool =
    val before = state.project()
    val after = result.state.project()
    if (result.out.isError()) result.state == state
    else match input.requestOf() {
      | Some(request) =>
        match result.out.replyOf() {
          | Some(reply) => answers(before, request).contains({ hub: after, reply: reply })
          | None => false
        }
      | None => result.out.replyOf() == None and isInternal(before, after)
    }

  /// Every step of the real hub from a reachable state is a step of the
  /// abstract one.
  run abstractionTest =
    assert(REACH.forall(state =>
      REACH_INPUTS.union(LOOKUPS).forall(input =>
        isAbstracted(state, input, hub(state, input), honestAnswers))))

  /// Each abstract move has a concrete step that projects onto it.
  pure def realises(state: HubState, input: HubInput, move: AHub, reply: Option[AReply]): bool =
    val result = hub(state, input)
    and { not(result.out.isError()), result.state.project() == move, result.out.replyOf() == reply }

  run realisesTest = all {
    // accept, refuse
    assert(realises(running(5), submit(pA), { queue: Set(pA), held: Set() }, Some(AAck(WAccepted)))),
    assert(realises(draining, submit(pB), draining.project(), Some(AAck(WRefused(WQueueFull))))),
    // refuse bytes that do not parse, which the abstract hub never accepts
    assert(Set(pNoParse, pTrailing).forall(payload =>
      realises(running(5), submit(payload), running(5).project(), Some(AAck(WRefused(WQueueFull)))))),
    assert(Set(pNoParse, pTrailing).forall(payload =>
      honestAnswers(emptyAHub, ASubmit(payload)).forall(answer => answer.hub == emptyAHub))),
    // take, settle, a retryable verdict that moves nothing
    assert(realises(holding.after(TipHInput(6)), FlushDueHInput, holding.project().take(), None)),
    assert(realises(flushing, verdict(pA, Accepted), flushing.project().settle(pA), None)),
    assert(realises(flushing, verdict(pA, Retryable), flushing.project(), None)),
    // settle with the copy resent meanwhile, and with a second signing of it
    assert(realises(resent, verdict(pC, Rejected), resent.project().settleWithCopy(pC), None)),
    val signed = flushingC.after(submit(pCSigned))
    assert(realises(signed, verdict(pC, Rejected), signed.project().settleWithCopy(pC), None)),
    // give back what is kept: `pJunk` is held, `pA` was settled
    val ending = flushing.after(verdict(pA, Accepted)).after(verdict(pJunk, Retryable))
    assert(realises(ending, FlushDoneHInput, ending.project().giveBack(Set(pJunk)), None)),
    // lose
    assert(realises(holding, CrashHInput, emptyAHub, None)),
    // answer a lookup from the queue, and from the indexer
    val fromQueue = LookupHInput({ nonce: 1, txid: "a", answer: INotFound })
    assert(realises(holding, fromQueue, holding.project(), Some(AWire(render(QueueHit))))),
    val fromIndexer = LookupHInput({ nonce: 1, txid: "zz", answer: INotFound })
    assert(realises(holding, fromIndexer, holding.project(),
      Some(AWire(render(FromIndexer(INotFound)))))),
  }

  /// `isInternal` refuses moves the protocol's hub never makes, so loosening
  /// it cannot let a real step through unnoticed.
  run isInternalIsTightTest = {
    val out = { queue: Set(pA), held: Set(pB) }
    all {
      // a payload joins the queue with no submission
      assert(not(isInternal(out, { queue: Set(pA, pC), held: Set(pB) }))),
      // the flush comes back with a payload it never held
      assert(not(isInternal(out, { queue: Set(pA, pC), held: Set() }))),
      // a second take while a flush is out
      assert(not(isInternal(out, out.take()))),
    }
  }
}
