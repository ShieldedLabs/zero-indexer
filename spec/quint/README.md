# The zero-indexer protocol, specified in Quint

This directory has a [Quint][quint] specification of the zero-indexer protocol. The protocol is between a wallet, the shim in front of an operator's indexer, the hub that batches diverted transactions, and the chain.

> [!NOTE]
> Code citations name a file and a symbol in the same commit as this file. CI runs the gate (`check.sh`) on every push and pull request. A citation "before" a named fix refers to code that is no longer in the tree.

- [System][system]
- [Assumptions][assumptions]
- [Out of scope][out-of-scope]
- [Threat model][threat-model]
- [Guarantees][guarantees]
- [Trust matrix][trust-matrix]
- [Known gaps][known-gaps]
- [Findings][findings]
- [How it is checked][how-it-is-checked]
- [Future work][future-work]

## System

> The actors, what each one does, and where each one is in the specification.

[`README.md`][zero-indexer-readme] has the architecture diagram and a description of the deployment. The specification models the mixnet transport only. The HTTP transport is out of scope (see [Out of scope][out-of-scope]).

There are two specifications, and they share one hub function:

- The [protocol spec][protocol-spec] has every actor. Its hub is abstract: a queue that can flush at any time. Random simulation and scripted runs check this spec.
- The [hub spec][hub-spec] models one concrete hub, the chain, and the two things that the hub asks its indexer: the tip, and a verdict on each broadcast. It contains what the abstract hub leaves out: the schedule, expiry, requeue, crash and drain. TLC visits every reachable state of each of its configurations.

Each component is one total function from its state and one input to its next state and one output. An input that is not valid in the current state gives an error output and does not change the state. The state machines hold no protocol logic. A step picks an input, calls the function, and sends the output to its destination. `hub.qnt` and `shim.qnt` are the precise statement of what each component does.

<details>
<summary><b>Indexer, network and observer</b></summary>

- **Chain and indexer** (`indexer.qnt`). The status of a transaction only moves forward: absent, in the mempool, mined. The indexer answers lookups and gives a verdict on each broadcast.
- **Network** (`spells/soup.qnt`). A message goes into the soup and stays there. The network can deliver it any number of times, in any order, or never.
- **Observer.** A client of the hub's public, unauthenticated address. It can learn a txid out of band, look it up, and send again any payload that the chain has published.

</details>

<details>
<summary><b>Wire</b>: the three lookup replies and what the wallet sees</summary>

A hub answers a lookup with one of three wire replies. The shim changes that reply into what the wallet sees (`wire.qnt`).

| The hub's situation | Reply on the wire | What the wallet sees |
|---|---|---|
| The transaction is queued here | found, height 0, no body | Pending |
| Its indexer has the transaction | found, with the height and the body | The transaction, if the whole body parses and its txid is the one asked for; else not found |
| Its indexer says not found | not found | Not found |
| Its indexer cannot be reached | error | Unavailable |
| Its indexer says "found" with no body, at any height (a fault) | error | Unavailable |

</details>

## Assumptions

> What must be true of the world for the claims to apply.

- **Roles.** An honest component takes exactly the transition that its function gives. A Byzantine component takes any member of a finite set that contains the honest transition (`byzantineContainsHonestTest`). No message or state field records which member it took. The set holds protocol moves only. Thus a component that leaks what it sees (in logs, extra bytes, sizes or timing) is outside the model; see [Out of scope][out-of-scope].
- **Attestation.** The shim and the hub both run attested. An honest shim or hub runs a binary built from this repository. The binary reproduces to the hash in its `deploy/EXPECTED_SHA256` and passes the auditor procedure in [`AUDITING.md`](../../AUDITING.md) (step 2 is `caution verify`).
- **Which component can be Byzantine.** The shim is honest in every configuration. It sees every migration in plaintext and controls everything that the wallet observes, so no wallet-facing guarantee survives a compromised shim. The hub is honest or Byzantine, to measure how much each guarantee depends on the hub's enclave. The indexer runs outside any enclave, so a Byzantine indexer is the realistic adversary. Only one component is Byzantine at a time.
- **Byzantine hub** (protocol specification only). It admits or refuses a submission, whatever the admission rules are, and can send any reply to a lookup. Its ack is truthful in the model: a real hub can ack anything, but nothing reads an ack. Every other move is the honest one. It cannot evict or withhold a queued entry, flush off schedule, or send a frame that nobody asked for.
- **Byzantine indexer.** It gives any verdict, and relays the transaction or not. It gives any answer from its nullifier view. It answers a lookup with a payload that it was offered or that the chain published. In the hub specification it also reports any tip in the model's range. On mainnet the tip guard (`tip_guard.rs`) drops a tip outside a band or above the plausible climb rate. Thus the model over-approximates the guard.
- **Network.** It can lose, duplicate, delay and reorder frames. It cannot forge or read them.
- **Observer.** It looks up txids that it knows, and sends payloads that it has learned or that the chain has published. It cannot read or forge frames. Thus it does not know a nonce and cannot answer the shim.
- **Nonces** are unique. A counter stands for an unguessable value.
- **Chain.** There is no reorg of an included transaction and no mempool eviction. The operator's indexer publishes nothing. A block holds a bounded ZIP 218 shielded cost (`blockActions`): 330 units on mainnet, 3 in the model. Other traffic takes up to `maxCompeting` of it. The miner is honest and fills each block: it adds mempool transactions until no other one fits in the remaining shielded cost. The miner is free to choose among those that fit.
- **Wallets.** A supported ("conforming") wallet sets an expiry at least `MIN_WALLET_EXPIRY` after the height it builds at. Its frame gets to the hub within `MAX_DELIVERY_LAG` blocks. A wallet asks only about transactions that it has sent. The model also has wallets below the floor, and submissions later than the delivery lag.
- **Hub schedule** (hub specification only). The configuration sets how promptly the hub learns the tip: at every block, up to the reorg allowance behind, or not at all for a time. During one flush, fewer blocks arrive than the mining margin reserves. The code enforces neither of these (findings 1 and 4). The deadline of the final flush is a timeout: it can occur at any moment while a draining hub waits for its holdoff. The flush-budget fix also depends on three relations (`budgetFitsBlock`):
  - The per-flush budget is at most the block capacity minus the competing reserve. Shipped: 280 = 330 minus 50 (`FLUSH_BUDGET`, `RESERVE`). Model (`flakyTipBudget`): 2 <= 3 minus 1.
  - The mining margin is at least one block more than the longest flight. Model: 2 >= 1 + 1. The code has no bound on a flight in blocks (finding 4).
  - The flush interval is at least the reorg allowance plus the mining margin. Shipped: 60 >= 10 + 12 = 22. Model: 3 >= 1 + 2.

  `BatchParams::validate` (`hub/src/batcher.rs`) checks the first and third relations at compile time and at startup.
- **Time.** There is no clock. A timeout can occur at any moment, and the deadline of the final flush is one. The staleness window is a count of blocks.

## Out of scope

> What the specification does not cover, and why.

### Not modelled

| Item | Reason |
|---|---|
| Several hubs | In production, every shim sends every submission to every hub (`NymHandle::submit` in `shim/src/nym.rs`). Thus these are not checked: two hubs that disagree about one transaction; duplicate publication, and a second enclave that holds the plaintext (production accepts both); an ok after a partial send; a lookup that moves to the next address on a timeout (finding 9); one Byzantine replica that breaks G2 and G4 |
| Attestation, PCRs, TLS, STEVE | These have no in-protocol messages. The roles represent them |
| Mixnet internals; the shim's client rotation; both `nym_driver.rs` | Their protocol-visible effect is loss and delay |
| The hub's lookup concurrency bound, reply deadline and dropped acks | Each is a refinement of "the network lost the message" |
| Multiple indexer endpoints | One abstract indexer stands for all of a hub's endpoints. For each Byzantine-indexer cell, the trust matrix tells if one lying endpoint is sufficient |
| Wire codecs, byte layout, malformed frames | The Rust tests and golden vectors in `wire/` pin these. The specification works at the level of what a reply means, and does not bind the codec |
| Anonymity-set size, shuffle, simultaneity | These are not properties of a single run |
| Covert channels: extra bytes on the real wire, sizes and timing | Messages are strictly typed. A message carries only the fields of its type, so the model cannot represent a message with extra data |
| The inputs and outputs of a transaction beyond the txids it spends from: output indices, values, scripts, addresses | A payload carries the txids that its transparent inputs spend (`spends`), and what the shim's parser reads of its pools (`class`). Orchard and Sapling are one class, `ProofCarrying`: the shim diverts both, and the hub reads proofs in both. Sprout and Ironwood are one class, `OtherShielded`: the classifier forwards both. `shim/tests/classify_vectors.rs` maps each pool to its class. A Sapling payload stands for one with a Sapling spend or a Halo2-proven bundle. Payloads carry no nullifiers, and distinct payloads stand for distinct notes. The code refuses a candidate with proofs to verify that spends a note that a verified entry it holds or relays also spends (`Inner::screen` in `hub/src/queue.rs`). The model has no such pair of payloads, so this rule is property-tested in the code: `state_machine` in `hub/src/queue.rs` runs random sequences of queue operations. It tests the screen's answer on every candidate, and the indexes that the screen reads (`Inner::well_formed`) after every operation |
| A Sapling transaction too large for its hub lane | The shim passes through a Sapling transaction whose ZIP 218 cost is more than its hub lane's share of a flush (`fits_a_flush` in `wire/src/lane.rs`). The hub can never relay such a transaction. The model has no costs and diverts every `ProofCarrying` payload. Thus the shim forwards a superset of what the model forwards, by these large transactions only |
| The hub's lanes, and the readiness of its nullifier views | The model has no lanes and no view readiness, and treats every `ProofCarrying` payload as proven. The code puts a Sapling candidate in a lane by the same rule as Orchard. The pinned file of the network refuses a payload whose Sapling nullifier was revealed before NU6.3. Model payloads have no history before NU6.3, so the file answers false for each of them, and `honestRevealed` allows this. `honestRevealed` answering `false` covers a live view that is not current |
| Transaction dependencies at the node | The indexer judges each transaction alone. The TEX diversion queues both legs of a TEX payment at the hub, and one flush can offer the second leg before the first. The model does not cover the answer of a node in that case |
| The hub's verdict and ack, and the HTTP transport that waits for the verdict (`HubTransport::Http`, `--hub`) | The deployment uses the mixnet (`HTTP_SUBMIT=0`). The shim tells the wallet ok without a wait, and nothing reads an ack. Thus in every configuration, the shim's ok means only that the frame left the shim. The model does not check that an accepted ack is only for a queued payload, and a Byzantine hub's ack is truthful in the model |
| The hub's capacity and size refusals, the bound of the burn set, and denial of service in general | These are not claimed properties. The model has the shim's own too-large refusal. A free burst of junk fills the free lanes for a flush window (finding 13). A replay of published bytes can fill the per-flush budget, as it can fill a lane. Resource exhaustion in the shim or the hub (see `CHANGELOG.md`) ends in a loss already recorded: K1 for a shim that stops after it tells a wallet ok, K5 for a hub that cannot publish |
| An observer that sends payloads of its own making | This is possible, because the hub's address is public and unauthenticated. The model's observer sends only what it has learned or what the chain has published. Finding 13 shows what junk of its own making gets it |
| A different transaction with the same txid (a twin) | No configuration contains one. The pure wire test shows that the shim serves it (`servedOnlyOnMatchingTxidTest`). The shim checks a full parse and the txid, and compares nothing else |
| More than one Byzantine component at once | The trust matrix is single-fault |
| A batch mined across several blocks | This splits the batch in time. Anonymity is not a trace property here (T17) |
| Mined status in what the indexer reports | Blocks record what they include in `mined`, and G6c reads it. The indexer's view (`chain`) keeps every relayed transaction in the mempool. Thus a lookup never answers mined, and a resend never gets `AlreadyMined` |
| Block selection by fee order and byte limit | A transparent transaction has shielded cost 0. A miner that orders by fee can fill the 2 MB block with them and take no hub transaction |
| Liveness: that something eventually occurs, for example that a submitted migration is published | The network can lose everything, and nothing waits for an ack |

## Threat model

> The threats, who can cause each one, and if a property answers it.

The deployment targets the server-side and network-metadata adversaries of Taylor Hornby's [wallet app threat model][wallet-threat-model]. [`THREAT-MODEL.md`](../../THREAT-MODEL.md) states what is protected and what stays exposed. This specification models only the properties of protocol runs. The "Answers" column under [Guarantees][guarantees] and the "Threat" column under [Known gaps][known-gaps] give the threat ids.

| # | Threat | Adversary | Status |
|---|---|---|---|
| T1 | The operator sees the contents of a migration | Operator behind the shim | Answered |
| T2 | Someone gets the bytes of a queued migration and publishes it early, which breaks the batch | Unauthenticated observer; Byzantine hub or indexer | Answered, if the hub and the indexer are honest |
| T3 | The wallet gets a different transaction from the one it asked for | Byzantine hub or indexer | Answered for the txid and for trailing bytes. Open for the bytes of a twin and for the height |
| T4 | The wallet gets false information about the status of its transaction | Byzantine hub or indexer; network reordering | Answered for each answer, if the hub and the indexer are honest. Not answered across answers (T8) |
| T5 | An admitted migration expires while the hub holds it | Chain timing; a flaky tip; Byzantine hub or indexer | Answered in part for supported wallets: for the first offer of an entry that the hub held through zero stale periods (G6b'). A hub with a stale tip holds its queue until a new high (K9). On the shipped constants, for the tightest supported entry (expiry floor 120, budget 90, slack 30): the margin is lost when the flush starts more than 30 blocks after the entry's boundary (about 12.5 minutes at 25 s), and the entry is expired when the flush starts more than 42 blocks after that boundary (17.5 minutes). A silence shorter than the staleness window uses at most about 11 of the 30. Not checked for late arrivals and unsupported wallets |
| T6 | The hub silently drops entries, or admits entries outside its rules | Hub implementation error | Answered |
| T7 | The wallet is told "sent", but the hub never admits the migration | Network; the hub's own refusals; a burst of junk from an observer (finding 13) | Not prevented |
| T8 | The wallet sees the status of its transaction go backwards | Network reordering; resubmission; the flush window (after a flush empties the queue, before the indexer has the batch) | Not prevented |
| T9 | An acknowledged migration is lost to a crash, a failed final flush, or a requeue drop | None necessary | Not prevented |
| T10 | An observer that knows a txid learns that it is queued | Unauthenticated observer | Accepted. A Nym hub answers on the mixnet only. A clearnet hub with `--http-submit` also answers on `POST /transaction` |
| T11 | A lying indexer makes the hub flush early, which shrinks the batch, or stop admitting | Byzantine indexer; one endpoint is sufficient | Bounded on mainnet by the tip guard (finding 11). Possible inside the bound, and recorded. When every endpoint holds the tip still, the hub stops admitting and also holds its queue, and a held transaction can expire (K9). The hub is then visibly stale and answers `TipStale` |
| T13 | The hub acknowledges a migration that it never queued | Byzantine hub | Not modelled: nothing reads an ack |
| T14 | Linking a wallet to its migration by source IP | Observer; operator | Not modelled, except through a forwarded transaction (T19). See `THREAT-MODEL.md` |
| T15 | Linking by submission size and arrival time | Operator | Not modelled. `THREAT-MODEL.md` lists it as not protected |
| T16 | The operator recovers txid and value through transparent-pool queries | Operator | Not modelled: the queries are outside the divert protocol. `THREAT-MODEL.md` lists it as not protected. T19 covers the same txid in a forwarded `SendTransaction` |
| T17 | Batch-size and timing anonymity; a partition of the anonymity set across hubs | Observer; operator | Out of scope: timing and anonymity are not trace properties here, and there is one hub |
| T18 | A compromised shim or enclave host | Host; a malicious build | Assumed away. `THREAT-MODEL.md` delegates a compromised host to AWS and Caution. The auditor procedure in `AUDITING.md` excludes a malicious shim build |
| T19 | The operator learns the txid of a diverted transaction on the wallet's connection, from a forwarded transaction that spends its output | Operator | Answered for a transparent-only spend, the second leg of a TEX payment (G9, by the TEX diversion). Not prevented for a spend with a shielded bundle (K10) |
| T20 | A substitute hub reads migrations on the clearnet hop, because the shim checks only the certificate name for the hub address in its config | A network position on the shim-to-hub path, and a certificate for the hub's name: Caution, AWS or a BYOC parent host, with the holder of the hub's DNS zone | Assumed away by the honest-hub role. `THREAT-MODEL.md` lists it as not protected. In step 4 of `AUDITING.md`, the auditor ties the address to an attested hub. In Nym mode, the Nym client encrypts each frame to the in-enclave key of the hub |
| T21 | A second valid certificate for the wallet-facing name serves wallets, while auditors get to the enclave | The operator, who holds the wallet-facing DNS zone, from a network position on the wallet's path | Assumed away by the honest-shim role. `THREAT-MODEL.md` scopes the attestation to the auditor's own connection |
| T22 | The operator sees the txids that wallets look up, through the hub's lookup fall-through to an indexer that the operator runs | Operator, when it also runs the hub's indexers | Not modelled: here the indexer is one party, separate from the operator. `THREAT-MODEL.md` states the condition. Guard M14 checks it, and so does the auditor in step 4 |
| T23 | The indexer gives a final verdict on a transaction that it did not relay. The hub drops its only copy. A `Rejected` or `AlreadyMined` verdict also burns the txid, so the hub refuses the wallet's resend until the hub restarts | Byzantine indexer. For the drop: one endpoint, when no honest endpoint relays (the best verdict wins, `best_of` in `chain.rs`). For the burn: every endpoint that answers | Not prevented, and not checked: K5 counts a final verdict as settled |

## Guarantees

> Properties of whole runs of the system: a bad event never occurs.

| Id | Name | Statement | Answers | Checked by |
|---|---|---|---|---|
| G1 | `operatorBlind` | Every transaction that the shim forwards to the operator's indexer is a Sprout or Ironwood transaction or a coinbase. The check reads the pools of the transaction, independently of the shim's classifier | T1 | Simulation |
| G2 | `queuedBytesConfidential` | Everything that the observer has learned is on the chain, or was a Sprout or Ironwood transaction or a coinbase given to the operator's indexer. Its knowledge comes from the replies sent to it and from the operator's view | T2 | Simulation |
| G3 | `txidAuthenticity` | The whole body of a transaction served to the wallet parses, and the transaction has the txid that the wallet asked for. The bytes can differ from the bytes that the wallet sent, and the height is what the hub said. No simulated configuration holds a payload with trailing bytes, so `servedOnlyOnMatchingTxidTest` checks those | T3 | Simulation; `servedOnlyOnMatchingTxidTest` exhaustively |
| G4 | `lookupValidityPerHub` | Every lookup answer other than "unavailable" was true at the hub that gave it, at some point between request and answer. A not-found during the flush window counts as true, as the code intends (`Hub::lookup`, `hub/src/server.rs`). G4 does not cover agreement between successive answers | T4 | Simulation |
| G5 | `pendingOnlyFromQueue` | Every "pending" that the wallet gets was true at the hub that gave it: the transaction was queued there. This is G4 restricted to pending | T4 | Simulation |
| G10 | `oneAnswerPerLookup` | The wallet gets at most one answer per lookup that the shim sent. G4 reads its window from the shim's waiters, so G4 cannot see a second answer |  | Simulation |
| G9 | `forwardedSpendsNoDiverted` | No transaction that the shim forwards to the operator's indexer spends an output of a transaction that the shim diverted. This applies in either order, and before or after publication. It holds while every such spend has transparent parts only. A spend with a shielded bundle is K10 | T19 | Simulation; `texSecondLegIsDivertedTest` |
| G6b | `conformingFirstOfferBeforeExpiry` | The first time a hub offers the transaction of a supported wallet, the offer has the mining margin to spare. This is about the margin left when the flush starts, and not about acceptance. It says nothing about a later offer of a requeued entry | T5 | TLC, exhaustive |
| G6b' | `conformingFirstOfferUnlessHeldStale` | G6b for an entry that the hub held through zero stale periods. The record `heldStale` holds each payload that was queued at a moment the hub went stale. A payload stays in the record for the whole run of the process, so a later return of that payload is set apart too | T5 | TLC, exhaustive |
| G6c | `conformingMinedBeforeExpiry` | A transaction of a supported wallet that a node took is mined before it expires. This is stronger than G6b, which is about the offer | T5 | TLC, exhaustive |
| G8 | `admissionMatchesCadence` | Every queued entry, with zero or more requeues, survives the first flush that the cadence has not spent, with the mining margin to spare against the cadence boundary. G6b is the margin at the chain height | T5 | TLC, exhaustive |
| G11 | `spentAtMostBest` | The epoch that the cadence last recorded is at or below the epoch of the best height. A hub spends no epoch that its best height has yet to reach | T5 | TLC, exhaustive |
| G7 | `wellFormedTest` | Structural sanity of the hub: a queued entry is within its attempts, a down hub holds and knows nothing, and a stopped hub holds nothing. The stale flag agrees with the phase | T6 | Exhaustive test over every reachable hub state |
| A2 | `neverEvictTest` | An entry leaves the hub's queue only in one of these ways: into a flush; when a node judged an entry with its txid and the hub burned that txid; or when the hub went down, or exited after its final flush | T6 | Exhaustive test over every reachable hub state and input |
| A3 | `drainIsFinalTest` | The queue of a draining honest hub gains only what a flush gives back | T6 | Exhaustive test over every reachable hub state and input |

An unchecked corollary of G6b applies if fewer blocks arrive during a flush than the mining margin reserves. Then a node that judges the first offer of a supported wallet's transaction finds it unexpired. Nothing in the code bounds a flight in blocks (finding 4).

A2 and A3 constrain a single hub step. The others are state invariants. [How it is checked][how-it-is-checked] gives the value of each entry under "Checked by".

Each pure function also has exhaustive tests over small inputs, in `tests/*Test.qnt`.

## Trust matrix

> For each guarantee, the components whose honesty it depends on.

Single-fault. "holds" is a checked row on the named [configuration][configurations]. "required" is a scripted run in which the component is Byzantine and the guarantee fails. The run asserts the guarantee in the state just before the Byzantine step, so the lie is the cause of the failure.

| | All honest | Byzantine hub | Byzantine indexer |
|---|---|---|---|
| G1 | holds (`baseline`) | holds (`byzHub`) | holds (`byzIndexer`) |
| G2 | holds (`baseline`) | **required**: `hubServesQueuedBodyTest` | **required**: `indexerServesUnpublishedBodyTest`. One endpoint is sufficient |
| G3 | holds (`baseline`) | holds (`byzHub`) | holds (`byzIndexer`) |
| G4 | holds (`baseline`) | **required**: `hubDeniesQueuedTest`, `hubServesFalseHeightTest` | **required**: `indexerServesFalseHeightTest`. One endpoint is sufficient |
| G5 | holds (`baseline`) | **required**: `hubForgesPendingTest` | holds (`byzIndexer`); `indexerEmptyAnswerIsUnavailableTest` |
| G9 | holds (`baseline`) | holds (`byzHub`) | holds (`byzIndexer`) |
| G10 | holds (`baseline`) | holds (`byzHub`) | holds (`byzIndexer`) |
| G6b | holds (`timely`, `flakyTip`, `flakyTipBudget`) | argued, not checked: a hub that admits while it has no tip breaks it | **required**: `indexerWithholdsTipFromConformingTest`. Every endpoint is necessary |
| G6b' | holds (`staleLagWithSlack`, `flakyStaleLagWithSlack`, `staleLagBudget`) | as G6b | as G6b |
| G6c | holds (`timely`). On `flakyTipBudget` and `staleLagBudget` it holds under `patientStep`, where the final flush always waits for its holdoff. Under `step` it is K13 | argued, not checked | argued, not checked |
| G8 | holds (`timely`, `flakyTip`, `staleLagWithSlack`, `flakyStaleLagWithSlack`, `flakyTipBudget`, `staleLagBudget`) | argued, not checked | argued, not checked: admission never judges below the recorded boundary, whatever the tip. Against the cadence boundary only |
| A3 | holds | argued, not checked: draining is an admission rule | holds |

- A hub folds several indexer endpoints into one answer:
  - The tip is the maximum of the answers that the tip guard keeps (`ChainClient::tip_heights` in `chain.rs`, `TipTracker::observe` in `batcher.rs`).
  - A lookup takes the first "found".
  - A broadcast takes the best verdict.

  Thus one bad endpoint can raise the tip (on mainnet, only inside the band and climb rate of the guard), inject a lookup answer, or raise the verdict to `Accepted` or `AlreadyKnown`. To lower or freeze the tip takes every endpoint. A burn occurs when every endpoint that answered says mined or rejected. The model has one abstract indexer and does not enforce that difference. The indexer cells tell which case each one needs.
- There is no shim column: every wallet-facing guarantee assumes an honest, attested shim.
- G3 is the only wallet-facing guarantee that survives a Byzantine hub or indexer. It authenticates only a full parse and the txid.
- G1 and G9 depend on the shim alone.
- The hub specification has no Byzantine hub, so the hub column of G6b and A3 is an argument. A Byzantine hub breaks G6b if it admits while it has no tip, where an honest hub refuses everything. To admit past the expiry rule cannot break G6b, because that rule never refuses a timely transaction of a supported wallet (`conformingTimelyPayloadIsAdmissibleTest`). The Byzantine hub of the protocol specification backs the other rows.

## Known gaps

> Properties that a reader can expect to hold but that do not hold, each with an example run. Every component is honest in all of them.

"By design" means that a code comment records the behaviour as intended. "Found here" means that this specification showed it, and nobody has decided yet if it is acceptable. "Where" names a [configuration][configurations].

| Id | Threat | What is lost | Status | Where | Checked by | Scripted run |
|---|---|---|---|---|---|---|
| K1 | T7 | An ok to the wallet does not mean that the hub admits the frame: the hub can refuse it, or never receive it | By design: in `shim/src/hub.rs` the hub's verdict "is deliberately not waited for". At no cost, an observer can fill the free lanes for one flush window, and each refusal there is `Full` (finding 13) | `baseline` | scripted runs | `toldOkThenRefusedTest`, `toldOkAndNeverDeliveredTest` |
| K2 | T8 | `statusNeverRegresses`: what a wallet sees of one transaction never goes backwards | By design for the flush window: the comment on `Hub::lookup` (`hub/src/server.rs`) accepts it. Resubmission of a published transaction is finding 10, not triaged | `baseline` | simulation, violated | `repliesReorderedTest`, `walletResendsPublishedTest`, `observerResubmitsPublishedTest`, `flushWindowTest`, `rejectedAtFlushTest` |
| K3' | T5 | G6b when the expiry floor leaves no slack for the reorg allowance | Found here (finding 3). The shipped slack is 30, three times the reorg allowance, and `BatchParams::validate` checks it. `flakyTipNoSlack` keeps a floor with no slack | `flakyTipNoSlack` | TLC, violated | `conformingMissesMarginWithoutSlackTest` |
| K4 | T5 | G6b on the constants before NU7 (20, 4, 6, 40), across a tip silence shorter than the staleness window | Found here (finding 1). Closed on the shipped constants (90 + 11 = 101 <= 120), and `BatchParams::validate` checks it. `staleLag` keeps the floor from before NU7. The hub stays fresh in the counterexample, so the row checks G6b' | `staleLag` | TLC, violated (G6b') | `silenceAcrossBoundaryMissesMarginTest`; contrast `sameSilenceWithSlackKeepsMarginTest` |
| K5 | T9 | `ackedIsHeldOrSettled`: an acknowledged payload is still in the hub, on the chain, or judged by a node | By design: the queue is in memory only, and the code logs each loss (the shutdown path and `flush` in `hub/src/batcher.rs`). The size of the loss from one unjudged flush is not triaged (finding 5) | `timely` | TLC, violated three ways | `ackedThenCrashedTest`, `ackedThenLostAtDrainTest`, `requeueDropsAckedAsExpiredTest` |
| K6 | T5 | `conformingEveryOfferUnlessHeldStale`: G6b' for every offer, and not only the first. A stale hub flushes nothing, and requeue reads the height of the scheduler. What remains: a requeue keeps zero slack for tip lag. A tip silence before the next flush makes the later offer late | Found here (finding 7). Accepted: the late offer needs a flush that comes back unjudged and then a tip silence | `staleLagWithSlack` | TLC, violated | `requeueKeepsZeroSlackTest`. A requeue that drops an entry as expired: `requeueDropsAckedAsExpiredTest` |
| K9 | T5 | G6b with an expiry floor wide enough to cover a tip silence. A hub with a stale tip holds its queue until a new high. The chain moves on, and a held transaction can pass its margin or its expiry. Two flushes can then offer an entry that is past its expiry on the chain: the first scheduled flush after a stale period, and the final flush after a silent shutdown wait. The final flush drops at the best height, which stayed still during the wait. The node answers "expired", and a unanimous answer burns the keys of the entry. The indexer sees the bytes of a dead transaction, and after a scheduled flush the hub refuses a resend that reuses those proofs until a restart | Accepted in #42: the hub flushes on a height that the chain reported, and on no estimate. G6b' sets the held entries apart, and it holds | `staleLagWithSlack` | TLC, violated (G6b); G6b' holds | `staleHubHoldsItsBatchTest` |
| K10 | T19 | G9 for a spend that carries a shielded bundle. A wallet deshields Orchard or Sapling to its own address, then auto-shields that output into Ironwood. The second transaction is forwarded, and its prevout names the diverted first transaction | By design in the TEX diversion: to catch it, the shim must keep a record of what it diverted, and it keeps none. See the "Residual leaks" section of `shim/ENDPOINTS.md` | `shieldedSpend` | simulation, violated | `shieldedSpendOfDivertedIsForwardedTest` |
| K11 | T5 | G6b when the expiry floor covers the reorg allowance and the silence, each alone | Closed by #42. A report below the best height leaves a due flush due, because the schedule runs on the best height. G6b' and G8 hold on `flakyStaleLagWithSlack` | `flakyStaleLagWithSlack` | TLC, holds (G6b', G8) | |
| K12 | T5 | G6c: if a batch costs more than the blocks left before its tightest expiry can mine, a transaction of a supported wallet is lost | Found here; not triaged | `flakyTip` | TLC, violated | `batchSpillsPastExpiryTest` |
| K13 | T5 | G6c when the final flush stops waiting for the holdoff. A final flush at its deadline can run inside the holdoff, and its batch then competes with the previous batch for block space. In the counterexample, the flush at 10 relays `early` at 11. The hub drains, and the final flush at its deadline relays `late` at 11. Block 12 takes `late`, and `early` (expiry 12) is lost | Accepted: the alternative is to lose each held entry at the deadline. The host already selects the time of the final flush with its stop signal, so the deadline adds zero timing levers. The model fires the deadline zero blocks after the drain. The code waits until 900 s after the start of the holdoff first, which about 0.5% of holds exceed on a healthy chain, and on the shipped constants two batches need 2 blocks against a margin of 12 | `flakyTipBudget` | TLC, violated under `step`; holds under `patientStep` | |

K1 is not an invariant, because it is false on the usual success path too: the wallet gets ok before the hub has the frame.

Accepted or recorded behaviours:

| Behaviour | Threat | Shown by |
|---|---|---|
| **Accepted disclosure.** An observer that knows a txid learns that it is queued. The hub withholds the bytes and discloses the fact. The code leaves this open on purpose (`Hub::lookup`, `hub/src/server.rs`): "the 200-versus-NotFound distinction still discloses that a given txid is queued here. Closing that too means answering NotFound, which costs a wallet the ability to tell "pending" from "never seen"" | T10 | `observerLearnsItIsQueuedTest`; witness `wQueuedDisclosed` on `baseline` |
| **Premature flush.** A Byzantine indexer reports a tip ahead of the chain, and the hub flushes before the true boundary. The harm is to batching. Near an upgrade height the harm is also a loss: when the early flush comes back unjudged, requeue judges the branch at a height computed from the reported tip, and drops an entry signed for the branch that ends there. Finding 11 is a report far ahead of the chain, and the tip guard bounds it on mainnet | T11 | `tipAheadOfChainFlushesEarlyTest` |
| **Unparseable and refused.** The hub refuses bytes that are not one whole transaction, a transaction with bytes after it included, and queues none of them. The model's shim diverted them and told the wallet ok (divergence 1), so the wallet's lookup is told not found | none | `unparseableIsRefusedAndMissedTest`, `unparseableIsNeverQueuedTest`; `trailingBytesAreRefusedTest`; witness `wUnparseableMissed` on `baseline` |

## Findings

> Where the model disagrees with what the code or its comments assume.

The admission fix fixes findings 6 and 8, and part of finding 2. The removal of the free-running clock (#42) fixes the rest of finding 2. The tip guard fixes finding 11, and the TEX diversion fixes finding 12. Proof checks at admission and the mined-copy refusal fix part of finding 10. The parse-failure fix and proof checks at admission fix part of finding 13. `BatchParams::validate` keeps findings 1 and 3 closed on the shipped constants. The other findings are not fixed.

"Code read" means that the cited code was read and agrees with the model. Nothing was run against the Rust. The severity of a code bug is a judgement from that reading, and not from a reproduction:

- HIGH: one in-scope adversary degrades batching or availability for every user of the hub.
- MEDIUM: one wallet loses a transaction, or gets false information about one.
- LOW: a transient wrong status, or a wrong operator signal.

Only code bugs have a severity. A row with no severity can still be important: finding 5 is by design, and can matter more than any MEDIUM bug.

| # | Finding | Kind | Shown by | Against the Rust |
|---|---|---|---|---|
| 1 | **A short tip silence costs a supported wallet its mining margin.** The schedule runs on the best height seen. Thus a silence across a flush boundary delays the flush until the tip returns. Before NU7 (slack 10), the first offer was at `created + 37` against an expiry of `created + 40`: three blocks of margin where four were reserved. On the shipped constants (slack 30), it is at most at `created + 89` (18 + 60 + 11) against `created + 120`, for a silence that ends before the hub goes stale. A longer silence is K9. The failure also needs a silent tip while a broadcast still succeeds, and both use the same endpoints | Latent before NU7. Closed on the shipped constants, and `BatchParams::validate` keeps it closed | K4, `silenceAcrossBoundaryMissesMarginTest`; TLC on `staleLag` | Code read: the schedule constants, `TipTracker::adopt` and `best_height` in `batcher.rs`. Before NU7 the code read 15 minutes as exactly 12 blocks, which caused the one-block shortfall |
| 2 | **An early free-running flush spent the next epoch.** Before #42, the clock of a stale hub ran ahead, flushed an empty queue, and recorded that epoch. When the tip returned, admission counted on a flush that had already occurred, and the transaction waited a full interval. A wider expiry floor did not fix it | Code bug (MEDIUM), fixed. The admission fix fixed the admission half. #42 removed the free-running clock: a stale hub spends no epoch, and one record holds the spent epoch. K9 is what remains | G6b' and G8 on `staleLagWithSlack`; `tipReturnsToAnUnspentEpochTest` | Code read before #42: `cadence_height` and `record_flush_boundary` in `batcher.rs`, which #42 removed. The Rust test `a_stale_tip_spends_no_epoch` in `batcher.rs` covers the fix |
| 3 | **The reorg slack held by a coincidence of constants.** Before NU7, the expiry floor minus the three-term budget (flush interval, mining margin, delivery lag) was 10 blocks: exactly the reorg allowance. It is now 30 (120 minus 90), three times the allowance. Without the slack, the transaction of a supported wallet misses its margin | Closed: `BatchParams::validate` checks `shippedRelationsKept`, which includes this slack, at compile time and at startup | K3', `conformingMissesMarginWithoutSlackTest`; TLC on `flakyTipNoSlack` | Code read: the schedule constants and `BatchParams::validate` in `batcher.rs` |
| 4 | **The flight of a flush has a time bound and no block bound.** The budget leaves exactly the mining margin at the offer, so blocks that arrive during the flight come out of that margin. Each call has a bound of 10 s (`RPC_TIMEOUT`), with 24 calls in flight per endpoint (`MAX_PUBLISHES_IN_FLIGHT`). At the 1,024-entry cap, a hung endpoint holds a flush for 43 rounds, about 430 s. That is about 17 nominal blocks at 25 s, against a margin of 12. The clock does not bound block arrival, and requeue does not enforce the entry cap | Time-bounded only. Only a slow or selectively hanging indexer can cause it | Not a checked property: the corollary of G6b under [Guarantees][guarantees] assumes it away | Code read: `RPC_TIMEOUT`, `MAX_PUBLISHES_IN_FLIGHT` and `ChainClient::broadcast_batch` in `chain.rs`. The figures are an estimate, not a measurement |
| 5 | **An acknowledged payload can be lost in four ways with every component honest:** a crash; a final flush of a draining hub that finds the indexer unreachable; a requeue that gives up the entry as expired; a requeue that gives up the entry because its consensus branch ends (outside the model). A requeue drop is final when shutdown starts after it: the final flush runs at the end of the hold, where the old branch can still be live, and the entry is already gone. On the shipped constants, a requeue keeps an entry only if it was created at most 48 blocks before the flush (120 minus 60 minus 12). For wallets at the 120-block floor, one unjudged flush drops 20% to 50% of a batch, as a function of the delivery lag. Each dropped entry has 42 to 71 blocks of life left | By design. The size of the loss is not triaged | K5 and its three runs; TLC on `timely` | Code read: the code logs the loss at error level (the shutdown path and `flush` in `batcher.rs`), and a unit test covers it (`a_requeue_gives_up_on_an_entry_that_can_no_longer_be_mined` in `queue.rs`). The rule is in `FlightGuard::requeue`. A requeue also gives up an entry whose consensus branch ends before the block after the next scheduled flush (`Requeued::dropped_branch`); the consensus branch is outside the model. The percentages are arithmetic on the constants, with arrivals uniform over the interval |
| 6 | **An entry admitted while the reported tip is below a boundary already flushed waits a full interval.** Before the admission fix, admission counted on the flush at that boundary, and that flush does not occur again. An arrival that expired before the next flush was first offered after its expiry. The supported-wallet case was a resend after a crash. Now admission counts on the next unspent flush, and the hub refuses that resend | Code bug (MEDIUM), fixed by the admission fix. One root cause with finding 2 | G8 on `flakyTip`; `crashThenLateDuplicateTest` | Code read before the admission fix. Since #42, one record holds the spent epoch (`Inner.spent_boundary` in `queue.rs`) |
| 7 | **A requeued entry can be offered again with less than the mining margin.** Before #42, each requeue on a stale hub judged the entry against the same stale observed tip. The expiry rule then kept the entry, and only the attempt bound stopped the offers. Now a stale hub flushes nothing, and requeue reads the height of the scheduler. What remains: a requeue keeps zero slack for tip lag, so a tip silence before the next flush makes the later offer late | Accepted (2026-11-18): low harm, and each fix costs more. The late offer needs a flush that comes back unjudged and then a tip silence | K6, `requeueKeepsZeroSlackTest`; TLC on `staleLagWithSlack`. `requeueDropsAckedAsExpiredTest` shows a requeue that drops an entry as expired | Code read: the requeue in `flush` (`batcher.rs`) and `FlightGuard::requeue`. The shipped bound is 8 requeues (`MAX_REQUEUE_ATTEMPTS`) |
| 8 | **One indexer endpoint can make a wallet see "pending" for a transaction that nobody holds.** From an indexer, "found, height 0, no body" is byte-identical to the hub's own queue-hit reply, and the hub forwards it unchanged | Code bug (MEDIUM), fixed by the admission fix: an ambiguous wire reply, and no check on an indexer's answer | `sentinelCollisionTest`, `indexerEmptyAnswerIsUnavailableTest` | Code read before the admission fix. Now `ChainClient::get_transaction` treats an empty body as a failure of that endpoint |
| 9 | **Lookups choose a hub by apparent liveness.** A lookup starts at a rotating cursor, and moves to the next address only on a timeout. The submit path forbids this pattern. Whoever can make one hub time out chooses which hub answers | Undecided: intentional and tested, and in conflict with a rule written for submits. The rule cites a `PRODUCTION.md` that is not in the repository | Not modelled: this needs more than one hub | Code read: `NymHandle::get_transaction` and `each_target` in `shim/src/nym.rs`, against the rule in the comment on `NymHandle::submit`. `shim/tests/nym.rs` asserts the behaviour (`lookups_start_at_rotating_addresses`, `a_timed_out_address_fails_over_to_the_next`) |
| 10 | **Anyone can make the hub answer "pending" for a published transaction, and pad its batch-size signal.** The queue deduplicates only against resident entries. Thus the hub admits published bytes again if someone sends them again, and a lookup answers from the queue first. The wallet sees "pending" for a transaction that it already got, until the next flush. The flush also counts an already-known verdict toward the achieved batch size. The code calls that figure "the honest measure of the privacy". Thus free, public bytes can raise that figure and suppress the warning for a batch of one | Code bug (LOW). Proof checks at admission and the mined-copy refusal fix part of it: the hub refuses a copy of an Orchard or Sapling transaction that a node rejected or mined (`SpentProof` in the model, `Refusal::Rejected` in the code). The comment on `Hub::lookup` calls a resubmit harmless. The batch-size figure is logged and returned, but drives no decision | K2, `observerResubmitsPublishedTest`, `walletResendsPublishedTest`; the refusal in `admissionDecisionTableTest` | Code read: `Queue::contains_txid` and `Inner::screen` in `queue.rs`; `Hub::lookup` in `server.rs`; `flush` in `batcher.rs`. Not checked: that a node answers already-known for a transaction that is already mined |
| 11 | **One high tip report pinned the tip of the hub.** Before the tip guard, `observe` adopted any higher height, and ignored a later drop larger than the reorg allowance. One endpoint that reported a high height P made the hub flush once off cadence. Then admission refused every expiring transaction until the chain got to P minus the allowance. A tip that oscillated inside the allowance froze the cadence, because each step up refreshed liveness. On mainnet the tip guard drops a height outside a band around a compiled anchor, and a new high faster than the chain can climb. Only a new high refreshes liveness. When every endpoint holds the tip still, the hub stops admitting and also holds its queue. The hub is then visibly stale and answers `TipStale` | Code bug (HIGH), fixed by the tip guard. On mainnet the guard bounds the lie. Inside the band and rate, one endpoint can still shift flush timing, hold a lead of about 16 blocks, or choose the boot height. Testnet and regtest are unguarded | `observeTip` follows the tip guard: `tipRuleTest`, `staleHoldsTheScheduleTest`, `tipNearBestTest`. The Byzantine indexer reports any tip in a bounded range, an over-approximation of the guard. `tipAheadOfChainFlushesEarlyTest` shows the one early flush. The model did not show the freeze | Code read: the module comment, `TipTracker::observe_at`, `adopt` and `best_height` in `batcher.rs`; `mainnet_band` and `max_new_blocks` in `tip_guard.rs`; `ChainClient::tip_heights` in `chain.rs`. Also read before the tip guard |
| 12 | **The second leg of a TEX payment named a diverted transaction.** A ZIP 320 (TEX) payment from shielded funds is two transactions. The second spends the single-use transparent output of the first. When the first touched Orchard, the shim diverted it. The second has transparent parts only, so the shim forwarded it. Its one prevout gave the operator the txid that the hub held, on the wallet's connection. An external report found it. The model then had no inputs on a payload, so it did not show the link. A payload now carries the txids that it spends and its pool shape, and G9 states the link | Code bug (privacy), fixed by the TEX diversion. The severity scale grades batching and availability harms, so this row has no grade | G9, `texSecondLegIsDivertedTest`; K10 for what the TEX diversion leaves. One mutation run removed the transparent-only arm: the `baseline` simulation then violates G9, and `texSecondLegIsDivertedTest` fails at its second send | Code read: `classify` and `is_transparent_only_spend` in `shim/src/classify.rs` |
| 13 | **A free burst of junk shuts a free lane for a flush window. Before the parse-failure fix, it shut the queue for nine.** Junk that costs nothing fills a free lane, and the lane refuses every later submission `Full` until the next flush. Forged parseable bytes fill a lane as well, because the node is the only judge of validity. Over the mixnet each refusal is K1, and the SDK keeps the notes of a ZIP 318 migration locked until its expiry, 30 to 60 days out. Before the parse-failure fix, the hub retried a `-22` answer from a node, so one burst held the cap for 8 more flushes. `CHANGELOG.md` (v0.1.0) has the history. An external report found it. The model has no capacity, and its observer sends only what it has learned | Code bug (HIGH). The parse-failure fix and proof checks at admission fix part of it. The requeue loop is gone, and an Orchard or Sapling entry costs a proof in a lane of its own. The free lanes (transparent, 560 entries; unverified, 16 entries) stay open, as the hub's `OPERATORS.md` documents. Bytes that do not parse are refused and take no slot | Not modelled: capacity and payloads of the observer's own making, under [Not modelled][not-modelled]. The Rust test from the parse-failure fix, `hub/tests/junk_flood.rs`, failed before the fix with every junk entry held | Code read at the parse-failure fix: `queue.rs`; `classify_send_response` and `classify_publish_failure` in `chain.rs`. The relay of zaino: `submission_rejection` in `zaino-source-zebra-rpc/src/adapter.rs` |

## How it is checked

> How much to trust a green row, and how to make one.

```sh
sh spec/quint/check.sh
```

"Holds" has one of three meanings. The "Checked by" column tells which:

- **TLC, exhaustive.** The hub specification. TLC visits every reachable state of the named configuration. The configurations are small: two or three payloads, a scaled-down schedule, and heights up to 12. Thus the check is exhaustive for those parameters only.
- **Exhaustive test.** `quint test` over a small finite universe: every input of a function, or every reachable hub state.
- **Simulation.** The protocol specification. `quint run` with at most 40 or 80 steps per trace, 2000 random traces, and one seed. This is not a proof, and not exhaustive to any depth. A property that holds is one that no sampled trace violated.

Nobody has run `quint verify` on this specification. `tlc.sh` runs TLC directly, because the compiled specification is larger than the Apalache server accepts.

| Tier | What | Expectation |
|---|---|---|
| 1 | `quint typecheck` on every file | ok |
| 2 | `quint test` on every test file | all pass, and each file reports at least the count that `check.sh` gives it |
| 3 | `quint run`, invariants | "holds" rows hold; K2 and K10 are violated |
| 3b | `quint run`, witnesses | every listed state is reached at least once, and no invariant is violated on the way |
| 4 | `tlc.sh`, one row per invariant and configuration | "holds" rows hold over every reachable state. "violated" rows are violated by a counterexample no longer than the recorded one |

`check.sh` pins Quint 0.33.1. By default it runs `npx --yes @informalsystems/quint@0.33.1`. Set `QUINT=quint` to use an installed Quint. Tier 0 fails if `QUINT` reports another version. Tier 4 must have Java 21 or later and Apalache 0.62.4, whose jar contains TLC. Without either, the tier fails; it never skips.

- `CHECK_TIERS=simulation` runs tiers 1 to 3b.
- `CHECK_TIERS=tlc` runs tiers 1 and 4.
- `CHECK_SHARD=I/N` runs every N-th row, from row I.

CI (`.github/workflows/zero-indexer-guards.yml`) runs on every push and pull request, on 8-vCPU runners. The `spec-protocol` job runs tiers 1 to 3b. The `spec-protocol-tlc` job splits tier 4 into four shards. All tiers take about 14 minutes on a 16-core machine (measured 2026-12-28). On the CI runners (measured 2026-11-30), tiers 1 to 3b take about 2.5 minutes, and each tier 4 shard takes 1.5 to 3.5 minutes.

### Model-based test of the shim

`shim/tests/mbt_shim.rs` replays traces of `protocol.qnt` against the real shim, with quint-connect. Each trace comes from `quint run --mbt`. A gRPC client plays the wallet, the driver plays the hub on the channel ends of the mixnet transport, and a stub plays the operator's indexer and records what it receives. The driver runs the shim's steps: `walletSend`, `walletGet`, `shimReceive` and `shimLookupTimeoutOldest`. The hub, chain and observer steps stay the model's, and their replies reach the shim through `shimReceive`. After every step, the test compares these values between the model and the code:

- the lookups waiting for an answer;
- the transport's count of waiters;
- the number of frames sent to the hub;
- the payloads diverted and forwarded;
- the wallet's answers, in order.

G1, G3, G9 and G10 are predicates over these values, so the test binds them to the code.

The traces come from two step relations: `shimMbtStep`, and `quietStep`, which has no faults and so answers more lookups. `shimMbtStep` is `step` with timeouts in the code's order. The code gives every lookup the same timeout, so lookups time out oldest first. Each configuration runs under each relation. Each model payload is a fixture from `shim/tests/fixtures` with the model's class. `autoShield` has no fixture with a transparent input; an Ironwood-only one stands in, and the shim routes the two alike.

```sh
MBT_TRACES=25 MBT_STEPS=40 cargo test --test mbt_shim -- --ignored --nocapture   # in shim/, with quint on PATH
```

The `spec-mbt-shim` CI job runs it with a fresh seed. The seed is printed first, and again on a failure with the command that reproduces it. Two mutation runs (2026-12-20) each made the test fail: diverting only transactions over 600 bytes, and serving a lookup reply without checking its txid.

Divergences between the model and the code:

| # | Model | Code | Verdict |
|---|---|---|---|
| 1 | Bytes that do not parse are diverted (`treatAsMigration(Unparseable)`) | Refused with `SendResponse` -1, "the transaction bytes do not parse", since #72. Neither the hub nor the operator sees them | Model bug: the model predates #72. The test checks the refusal, then follows the model; `MBT_STRICT=1` fails instead. Fixing the model affects `wUnparseableMissed` (tier 3b) |
| 2 | Any waiting lookup may time out first | Lookups time out oldest first | The model over-approximates. Not a bug; the test replays `shimMbtStep` |
| 3 | An oversize transparent-only spend gets `SendTooLarge` | It is forwarded: `divertible_transparent` requires that it fit the hub frame | Model gap, found by reading the code. No configuration has an oversize payload, so the test does not reach it. The forward is a documented residual (`shim/src/classify.rs`) and breaks G9 for such a spend |

### Configurations

A configuration is a value in the state, selected by a named init. The guard of the init is the assumptions of the configuration. A false guard gives no initial state, and the gate fails.

#### Protocol specification

The wallet makes at most 3 sends and 3 lookups, and the observer makes at most 3 requests. The `baseline` transactions are:

- three Orchard migrations, one with an expiry below the supported floor
- bytes that nobody can parse
- an Ironwood payment
- the second leg of a TEX payment that one migration starts.

| Configuration | Hub | Indexer | Transactions |
|---|---|---|---|
| `baseline` | honest | honest | |
| `byzHub` | **Byzantine** | honest | |
| `byzIndexer` | honest | **Byzantine** | |
| `shieldedSpend` | honest | honest | and an auto-shield of the output of a migration into Ironwood: K10 |

#### Hub specification

The hub specification uses the shipped schedule, scaled down. The scaled schedule keeps the relations that `shippedRelationsKept` names (`hubMachine.qnt`). The shipped values are in `hub/src/batcher.rs` and `hub/src/queue.rs`.

| Parameter | Model (`timely`) | Shipped |
|---|---|---|
| Flush interval | 3 | 60 (`FLUSH_INTERVAL_BLOCKS`) |
| Mining margin | 2 | 12 (`MINING_MARGIN`) |
| Delivery lag | 1 | 18 (`MAX_DELIVERY_LAG`) |
| Reorg allowance | 1 | 10 (`REORG_ALLOWANCE`) |
| Staleness window | 3 | 12 (`TIP_STALE_BLOCKS`) |
| Expiry floor | 10 | 120 (`MIN_WALLET_EXPIRY`) |
| Requeue attempts | 2 | 8 (`MAX_REQUEUE_ATTEMPTS`) |
| Shielded cost of a block | 3 | 330 (`BLOCK_SHIELDED_BUDGET`) |
| Per-flush budget | none; 2 in `flakyTipBudget` and `staleLagBudget` | 280 (`FLUSH_BUDGET`) |

`staleLag` keeps the floor of 7 from before NU7. In `timely`, `flakyTip`, `flakyTipBudget` and `staleLagBudget`, a block holds 3 units of shielded cost. The other configurations set no block capacity and record nothing as mined. Other traffic takes 0 of the 3 units of a block, or up to 1 in `flakyTipBudget` and `staleLagBudget`. Each migration costs 2. Thus the one block left after a flight takes one of `early` and `late`.

| Configuration | Differs from `timely` by | For |
|---|---|---|
| `timely` | | G6b, G6c, K5 |
| `flakyTip` | the tip can be reported up to the reorg allowance behind | G6b under regression; G8, finding 6; K12 |
| `flakyTipBudget` | as `flakyTip`, with the flush-budget fix: a per-flush budget of 2 and a holdoff after each relay. Other traffic takes up to 1 of each block | G6b and G8 under the fix; G6c under `patientStep`; K13 |
| `staleLagBudget` | as `flakyTipBudget`, and the hub can also hear no tip, and goes stale | the shutdown deadline after a silence; G6b', G8 and `withinBudget`; G6c under `patientStep` |
| `flakyTipNoSlack` | and the expiry floor is 6, which leaves no reorg slack | K3' |
| `staleLag` | the hub can hear no tip, and goes stale. The expiry floor is 7, as before NU7 | K4 |
| `staleLagWithSlack` | and the expiry floor is 8, which is sufficient to cover the silence | G6b' and G8 (finding 2, fixed); K6; K9 |
| `flakyStaleLagWithSlack` | as `staleLagWithSlack`, and the tip can also be reported up to the reorg allowance behind | G6b' and G8 (K11, closed) |
| `byzIndexer` | a Byzantine indexer, and a payload with a tight expiry, at the expiry floor of 7 from before NU7 | the trust matrix |
| `unknownUpgrade` | an unparseable payload, and a transaction with no expiry and no proof; scripted runs only | the parse refusal; the attempt bound |

In every configuration, a due flush starts before the next block, and at most one block arrives during a flush. Under `staleLag`, a hub is stale when it has seen no new high for the staleness window. A stale hub holds its queue, and the chain goes on past it. `patientStep` is `step` with a final flush that always waits for its holdoff.

Limits of the model:

- **Scale of the stale hold.** In the model the staleness window equals the flush interval (3 and 3), so each stale hub is past a boundary. Shipped: 12 against 60. Thus `heldStale` sets apart more entries than the shipped schedule needs.
- **Adoption.** The model adopts `lastEpoch` in the step of the first tip. The code can admit in the short time before its first adoption.

<details>
<summary>What TLC visits</summary>

With 4 workers, on one development machine, on Quint 0.33.1 and Apalache 0.62.4 (measured 2026-12-28). The step relation is `step` where the row names no other:

| Configuration | Invariant | Verdict |
|---|---|---|
| `timely` | G6b; K6's predicate; G8; G6c; G11 | holds, 73 462 states, depth 43 |
| `flakyTip` | G6b; G8; G11 | holds, 372 731 states, depth 42 |
| `staleLagWithSlack` | G8; G6b'; G11 | holds, 287 013 states, depth 39 |
| `flakyStaleLagWithSlack` | G6b'; G8; G11 | holds, 866 120 states, depth 38 |
| `flakyTipBudget` | `withinBudget`; G6b; G8; G11 | holds, 335 848 states, depth 46 |
| `flakyTipBudget` | G6c, under `patientStep` | holds, 219 188 states, depth 44 |
| `staleLagBudget` | G6b'; G8; `withinBudget`; G11 | holds, 1 263 826 states, depth 43 |
| `staleLagBudget` | G6c, under `patientStep` | holds, 787 886 states, depth 42 |
| `flakyTip` | G6c (K12) | violated, 20 states |
| `flakyTipBudget` | G6c (K13) | violated, 23 states |
| `flakyTipNoSlack` | G6b (K3') | violated, 12 states |
| `staleLag` | G6b' (K4) | violated, 13 states |
| `staleLagWithSlack` | K6 with the stale hold set apart; G6b (K9) | violated, 19; 14 states |
| `timely` | K5 | violated: 5 states; 8 without a crash; 15 without a shutdown either |
| `byzIndexer` | G6b | violated, 16 states |

TLC runs with deadlock checking off, so a machine whose steps had stopped holds every invariant. Thus the gate also must find one reachable state per family of steps, and the antecedent of G6b, each as a violated `not(..)` row. `wFirstOfferNotHeldStale` is the antecedent of G6b' (6 states), on each of the three configurations where G6b' holds. The stale hold and the shutdown deadline have four such rows: `wHeldStale` (7 states), `wFinalAtDeadline` (6), `wStaleDraining` (7) and `wFinalAtDeadlineAfterSilence` (9). The last two need a silence longer than the staleness window, which is the case that the deadline is for. On `flakyTipBudget`, five witnesses run under `patientStep`: under `step` the deadline gives each one a shorter path with a different meaning.

</details>

<details>
<summary>The abstraction lemma</summary>

The hub of the protocol specification is the abstract hub in `abstractHub.qnt`. `hubTest` checks two things over every reachable state of the real hub function and every input:

- Each real step is a step of the abstract hub (`abstractionTest`).
- Each abstract move has a real step behind it (`realisesTest`).

Thus an invariant that holds over the abstract hub, and reads only queue membership and wire replies, holds over the real one. That covers G2, G3 and G4. The lemma does not transfer reachability. The abstract hub answers where the real one is down or stale, so a violation shown over it is a state of the abstract hub. The reachable set is computed at a smaller schedule than the one of the hub specification, and carried over by argument.

The reachable set has no budget, so each lemma test sees the deadline of the final flush (`DrainDeadlineHInput`) as an error. `holdoffTest` checks that input with `isAbstracted` on a hub with a budget, for a forced flush that drops nothing. A final flush that drops one entry and publishes another is outside the lemma. A due flush (`FlushDueHInput`) has the same limit.

</details>

### Layout

Only `protocol.qnt` and `hubMachine.qnt` declare variables, and no module declares a constant. Every other module is pure.

| File | Contains |
|---|---|
| `spells/basicSpells.qnt`, `spells/soup.qnt` | `Option`, set and map helpers; the message soup |
| `types.qnt` | The vocabulary: payloads with their pool shape and parents, verdicts, refusals, roles, observations |
| `wire.qnt` | The four frames; `render`, `meaning`, `interpretReply` |
| `indexer.qnt` | The chain and indexer as a relation, honest and Byzantine |
| `hub.qnt` | `hub(state, input)`: admission, the tip rule, the flush cycle, requeue, the per-flush budget and the holdoff; the Byzantine relation |
| `shim.qnt` | `shim(state, input)`: the classifier, routing and reply correlation |
| `hubMachine.qnt` | The hub specification: one hub, the chain, its configurations and invariants |
| `abstractHub.qnt` | The hub as the protocol sees it |
| `protocol.qnt` | The protocol specification: state, steps, guarantees, gaps, witnesses, configurations |
| `tests/wireTest.qnt`, `indexerTest.qnt`, `shimTest.qnt`, `hubTest.qnt` | The functional properties. `hubTest.qnt` also has G7, A2, A3 and the abstraction lemma |
| `tests/hubScenariosTest.qnt` | Scripted runs of the hub specification: one per gap and per trust-matrix cell |
| `tests/scenariosTest.qnt`, `tests/trustTest.qnt` | Scripted runs of the protocol specification: gaps and witnesses; trust-matrix cells |
| `check.sh`, `tlc.sh` | The gate; one TLC check of one invariant on one configuration |

## Future work

> What can make these results bind the code.

1. **Failing Rust tests for the findings.** Findings 2, 6 and 8 have Rust tests from the admission fix. `a_stale_tip_spends_no_epoch` in `batcher.rs` covers the part of finding 2 that the admission fix left. Findings 11, 12 and 13 have Rust tests from their fixes. The model shows the other findings, and a read of the code matches them. `BatchParams::validate` checks the relation behind finding 1, and a behaviour test for it fits the unit tests in `batcher.rs`, as for findings 2 and 6. Finding 4 is impractical to reproduce.
2. **Model-based testing with `quint-connect`.** This depends on item 1, and must have driver code in Rust. The specification has the right shape for it. Each branch of a step is a named action with its choices as named picks. Each step gives one input to one component function and applies one output. Each function maps to one seam in the Rust code.
3. **`quint verify` with Apalache for a subset of the claims.** The compiled specification is too large for the Apalache server. A subset small enough to pass gives bounded symbolic checking of the protocol guarantees. These guarantees have simulation only.
4. **A Byzantine and a leaky shim.** Privacy properties are __hyperproperties__, and Quint does not support them (see the [discussion on the Quint Telegram channel][quint-tg]).

[protocol-spec]: ./protocol.qnt
[hub-spec]: ./hubMachine.qnt
[quint]: https://quint-lang.org
[system]: #system
[assumptions]: #assumptions
[out-of-scope]: #out-of-scope
[threat-model]: #threat-model
[guarantees]: #guarantees
[trust-matrix]: #trust-matrix
[known-gaps]: #known-gaps
[findings]: #findings
[how-it-is-checked]: #how-it-is-checked
[future-work]: #future-work
[zero-indexer-readme]: ../../README.md
[configurations]: #configurations
[wallet-threat-model]: https://zcash.readthedocs.io/en/latest/rtd_pages/wallet_threat_model.html
[not-modelled]: #not-modelled
[quint-tg]: https://t.me/quint_lang/1311
