# Adversarial review of the hub batching design

This review was done before the queue and the flush were written. The flush
logic is the anonymity mechanism, so an error in it is a silent privacy loss.

Five independent attackers each used one lens: timing and cadence; an active
attacker who runs a shim; metadata in the clear; Rust pitfalls; and failure at
low volume. Then a skeptic refuted each serious finding when uncertain. This
file records the findings that survived, in the reviewers' words:

    30 raw findings -> 27 critical/high -> 14 survived refutation

Each design change has a **Status** line that compares it with the code at
this time.

## Read this first

The lead finding is a property of volume, and no code change removes it. At
the measured mainnet rate, the modal published batch is 0 or 1 transactions.
At batch size 1, the anonymity set is the transaction itself. The shuffle, the
simultaneous publish, Nym and the TEE then give that transaction no
protection.

The numbers below use the reviewed window of `N = 10` blocks at 75 s. The
shipped window is 60 blocks at 25 s, that is 25 minutes, twice the reviewed
window. This roughly doubles the expected batch and does not change the
conclusion (see finding 3). The finding limits what the product can honestly
claim. Thus it is a decision for Mark, Zooko and Taylor.

## Design changes required before implementing

### 1. Change the wire message to `SubmitMigration { ciphertext }` and nothing else. The sealed plaintext is `{ request_nonce: [u8;16], tx_bytes }`. The hub recomputes the txid with `zebra_chain::transaction::Transaction::hash()` (transaction.rs:220) and reads expiry with `tx.expiry_height() -> Option<Height>` (transaction.rs:510). The Ack echoes `request_nonce`, never a txid.

**Why.** Each cleartext field from the submitter is a control input that the
adversary writes. A cleartext `txid` is a key to poison dedup and to inflate
metrics. A cleartext `expiry_height` is a scheduling oracle. The hub can
compute both from the bytes. An Ack that echoes a computed txid breaks the
shim's correlation when the two txids disagree. A request nonce cannot
disagree.

**Status.** Implemented as `SubmitV1` and `AckV1` in `wire/src/lib.rs`. The Ack
echoes the 16-byte nonce. The Nym mixnet encrypts the frame, and the code has
no separate sealing layer. Over HTTP, the hub returns the txid that it
computes from the bytes.

### 2. Delete the early-expiry flush trigger entirely. Replace it with admission control at Ack time: admit iff `expiry.is_none() || expiry >= next_flush_height(H) + mining_margin`, where `next_flush_height(h) = ((h / N) + 1) * N`. Refuse with a typed `ExpiryTooTight` so the shim holds and retries rather than broadcasting.

**Why.** The trigger `any queued expiry <= H + margin`, with "flush ALL
pending", is a flush clock that an attacker operates with one zero-fee
transaction per block. It collapses every window on the network. Admission
control makes the trigger unreachable: if each admitted entry survives the
next scheduled flush, no entry is ever urgent. A bound against
`next_flush_height(H)` is more permissive than `H + N` and equally safe.

**Status.** Implemented in `src/queue.rs`. The flush height also waits for the
holdoff: `REORG_ALLOWANCE + MINING_MARGIN` (22) blocks after each non-empty
flush. Over the mixnet the shim does not read the Ack. Thus a refusal reaches
neither the shim nor the wallet.

### 3. Fix the parameters against the expiry ceiling explicitly: `N = 10`, `mining_margin = 4`, and enforce the invariant `N + mining_margin + max_delivery_lag <= min_wallet_expiry (20)`, which leaves 6 blocks (~7.5 min) for wallet-to-shim lag, Nym round trips (measured 9-10 s unary), Ack retries and hub failover. Write the inequality into the code as a startup assertion over the configured values.

**Why.** Each mitigation in this space spends the expiry ceiling silently. An
assertion makes a future change to N or to the margin fail at startup.

**Status.** The invariant stands, with new inputs. The review took Brave's
20-block expiry as the wallet expiry. The floor is now
`NU7_DEFAULT_TX_EXPIRY_DELTA` (120 blocks) from `zcash_primitives`, the ZIP 218
default from NU7. NU7 blocks are 25 s, so the shipped values keep the
wall-clock times of the 75-second schedule with three times the blocks:

    N (60) + mining_margin (12) + delivery_lag (18) = 90 <= 120

`BatchParams::validate` in `src/batcher.rs` checks this at compile time and at
startup, with room for the reorg allowance (10 blocks) and the staleness
window (12 blocks). A 25-minute window holds about 15 Orchard-touching
transactions on the network. This does not solve k=1 at low adoption. If a
wallet with an expiry below 120 blocks comes into scope, N must come down.

### 4. Key the queue on `sha256(decrypted tx_bytes)`, not on the txid. Keep the computed txid as a separate `Option<transaction::Hash>` field used only for confirmation tracking.

**Why.** Under ZIP 244, a v5 or v6 txid excludes authorizing data, so two
different byte strings can share a txid. A v4 txid is also malleable. Thus a
txid is the wrong key for a byte-level dedup. The submitter cannot forge a
payload-hash key, and this stops the poison-suppression variant. Honest
resends and cross-hub duplicates still collapse.

**Status.** Implemented: the queue key is the SHA-256 of the bytes. The queue
also keys each bundle on a hash of its proof's public inputs, so one proof
buys one entry (`src/admission.rs`).

### 5. The hub's re-parse and re-classification are telemetry, never a drop reason. The only permitted refusals are: AEAD authentication failure, frame not exactly `FRAME_BYTES` after unpad, byte budget exhausted (refused strictly before Ack), and the expiry admission rule. Unparseable payloads are queued with `expiry = None` and published; `sendrawtransaction` at the node is the only authority on validity.

**Why.** When this rule was written, the shim routed `Class::Unparseable` the
same as `Migration`, and its parse is stricter than the node's. Thus the
transactions most likely to fail a hub parse were the ones that the shim
diverted for that reason. A "reject malformed" rule turned that fail-safe into
a leak. The cost of publishing junk is one wasted batch slot. A shim with a hub
now refuses unparseable bytes (`send_transaction` in `shim/src/intercept.rs`).

**Amended: a failed proof is a refusal.** An external report showed the cost
of this rule: free junk filled the entry cap for a flush window. The leak
argument assumed a shim that falls back to direct broadcast on a refusal. The
shim now fails closed (finding 11), so a refusal costs only availability. The
changes are in `src/admission.rs` and `src/queue.rs`:

- A submission that touches Orchard must carry Orchard and Ironwood Halo2
  proofs and signatures that verify under the NU6.3 key.
- A submission that touches Sapling must also carry Groth16 proofs and
  signatures that verify under the Sapling keys. A Sapling-only submission
  must have one or more Sapling spends.
- A failure is the refusal `rejected`.
- A submission with transparent inputs goes to the unverified lane. Its
  sighash commits to the prevouts, and only the chain knows them.
- The anchor, the nullifiers and each other check that needs chain state stay
  with the node. Thus a proof against the sender's own tree verifies here. It
  still costs the sender a proof, and that is the purpose.
- The entry cap has three lanes, by the cost to forge an entry: proven (448),
  transparent-only (560) and unverified (16). The unverified lane holds a
  transaction from a circuit era with no key, a shielded transaction with
  transparent inputs and a class that no honest shim sends.

**Amended: a parse failure is a refusal.** The rule protected bytes that a shim
diverted because its parser failed. A shim with a hub diverts no such bytes
now, so the rule covered only bytes that reach the hub with no shim. The hub
queued them, and each flush published bytes that no node can decode. The hub
now refuses bytes that are not one whole transaction, with `unparseable`
(`Queue::admit` in `src/queue.rs`). The test is the shim's: the bytes
deserialize with `zebra-chain`, and no byte follows the transaction. The hub
differs from the shim in two ways. A shim with a hub also refuses an empty body
and a spend in a retired format (V1 to V4). The hub answers an empty HTTP body
with 400, and takes a V4 transaction that parses. The cost: a transaction
version or consensus branch newer than the hub's parser is refused until the
hub is rebuilt. A shim of the same build refuses the same bytes, and a daily
job fails when the protocol library gains a network upgrade.

The refusals at this time are these (the reason string, then the wire
refusal if it is different):

- a frame that does not decode (`bad_frame`, wire only);
- a transaction larger than the frame (`too_large`);
- bytes that are not one whole transaction (`unparseable`; `queue_full` on
  the wire);
- a full lane, byte budget, entry cap or flush budget, or busy verification
  or HTTP admission slots (`queue_full`);
- the expiry admission rule (`expiry_too_tight`);
- a stale tip (`tip_stale`, finding 8);
- a hub that drains for shutdown (`draining`; `queue_full` on the wire);
- a failed proof or signature, a proof that this hub already published to a
  verdict, a nullifier that the chain already revealed, or a verified
  candidate that spends a note a verified entry holds, resident or in flight
  (`rejected`; `queue_full` on the wire).

The nullifier check reads the indexers on the hub's own clock
(`src/spent.rs`), never per submission. It refuses an Orchard or Sapling
nullifier only when at least `min(2, configured endpoints)` current views all
report it.

### 6. Delete the primary/standby asymmetry. Every shim submits every migration to ALL hubs. Combined with the unconditional deterministic cadence, both hubs hold the same queue and publish the same set at the same height, so a duplicate is a duplicate of the whole batch rather than an intersection of two disjoint ones. `ChainClient::broadcast` already classifies already-known as success (chain.rs:141, 196-217).

**Why.** A primary hub creates the isolation oracle. A targeted outage of the
primary pushes one migration onto an idle standby, and the standby publishes
it in a batch of one. Send-to-all gives each hub the full density and makes
failover unobservable, for twice the Nym bandwidth. Do not use
height-derived hub rotation. The schedule is public, so it stops no DoS. It
also makes density depend on config agreement between operators, and makes a
batch of one at each boundary.

**Status.** Implemented: the shim submits to every hub address, with no
liveness condition (`shim/src/nym.rs`). Each hub's admission reads its own
state: the burn set, the verification slots and the lane fill. The burn set
fills from that hub's own verdicts, and a restart empties it. Thus the
published sets can differ by the entries that one hub refused.

### 7. Add a hub-to-shim `Confirmed { request_nonce, txid, height }` message over the existing Nym tunnel. The shim must never issue a txid-specific query to its backing indexer for a diverted migration, and must additionally intercept `GetTransaction`, `GetTaddressTxids` and `GetMempoolTx(Exclude)` for diverted txids and serve them from the bytes it already holds, including after confirmation.

**Why.** "Retain until confirmed", with no mechanism, leads an engineer to
`GetTransaction(txid)` against the operator's indexer. The operator already
knows that IP C sent a migration at time T, and the txid completes the link.
The risk continues after confirmation:
`TransactionDataRequest::Enhancement(txid)` in librustzcash fires when the
wallet's scan sees the transaction mined. Do not use passive compact-block
matching. It breaks the no-body-reading rules of `proxy.rs` and puts an
operator-controlled parser in the enclave.

**Status.** Implemented in a different shape. The hub has no `Confirmed`
message. The shim holds no state and sends every `GetTransaction` to the hub.
The hub answers from its queue (found, height 0, no body) or from its own
indexers (`Hub::lookup` in `src/server.rs`). The shim also sends the six
transparent-address methods to the hub, which answers them from its indexers
(`address_query` in `src/server.rs`). The shim passes other queries, for
example `GetMempoolTx`, to the operator. `THREAT-MODEL.md` lists that
exposure.

### 8. Rewrite tip acquisition: query all nodes concurrently and take the MAX of the successes; enforce monotonicity with a small reorg allowance; record `last_advance` wall-clock. Declare the tip stale only when no node has advanced for 15 minutes. On a stale tip, stop admitting (typed `Unavailable`, wired into the shim's failover predicate) and keep the cadence running off a free-running wall-clock clock at 75 s/block from the last known good height. Never flush early because the tip is stale.

**Why.** At review time, `tip_height` used the first node that answered, so
one lagging or hostile node was a lever on the flush clock. Agreement between
nodes is the wrong fix: tips differ by a block during propagation. A short
staleness threshold is also wrong, because block arrivals are Poisson. At
25-second blocks, a 3-block threshold fires about 170 times a day, and a
12-block threshold about once in 47 days. A flush on a stale tip gives the
trigger back to the adversary. The wall-clock fallback keeps batches whole,
and errs early against true expiry during a real stall.

**Status.** Implemented in `src/batcher.rs`. The tip is stale after 12 blocks,
that is 5 minutes at the 25-second NU7 target. The reorg allowance is 10
blocks. A stale tip refuses admission as `tip_stale`. The free-running clock
is gone, and #42 records why: the schedule runs on the best height, so a hub
with a stale tip holds its queue until a new high. That hold keeps batches
whole, and a held entry can miss its expiry during a real stall. On mainnet,
`src/tip_guard.rs` also drops implausible heights. The module doc of
`src/batcher.rs` lists what a lying indexer can still do.

### 9. Do not implement a k-anonymity floor as a runtime gate. Compute `achieved_batch_size` per flush, export the distribution to the hub operator, and gate LAUNCH on a measured distribution rather than gating each batch.

**Why.** A floor has three possible behaviors, and each is worse than
publishing:

- **Hold.** At 0.77 Orchard-touching transactions per 75-second block and
  single-digit adoption, k=8 takes about 100 blocks. The expiry budget gives
  one window and a fragment.
- **Pad.** This needs decoys, and decoys do not work (finding 10).
- **Refuse.** This routes the migration to a direct broadcast by the operator.
  Or it routes it to a wallet error, a total availability kill for any DoS
  attacker.

A floor met by attacker fill is worse than no floor. At k=8 an attacker
supplies 7 transactions for 7 ZIP 317 fees.

**Status.** Implemented: there is no runtime floor. Each flush logs
`flush_size` and `achieved_batch_size` to the hub operator. The hub has no
metrics endpoint.

### 10. Drop hub-generated decoys from v1 and say so in the docs, correcting the stated reason. The cheap decoy (an all-dummy Orchard bundle; orchard/src/builder.rs:1243-1246 pads a dummy spend with a zero-valued output to the dummy's own address) is not blocked by cost: it is blocked because it necessarily carries `orchard_value_balance == 0`, and orchard_vb is public on every diverted transaction.

**Why.** An observer partitions any batch by `orchard_vb`. Real exits have
`orchard_vb > 0`, and all-dummy decoys have `orchard_vb == 0`. Thus decoys
give exits, the class that most needs cover, nothing. A decoy with
`orchard_vb > 0` spends a real Orchard note, and NU6.3 makes that stock
finite. A transparent-funded decoy is linkable by its funding. The one
sustainable design, an all-dummy bundle with its fee paid from Ironwood, still
covers only the zero-balance class. It needs tree and witness state rebuilt at
each cold boot, so it is a subsystem, out of scope for v1.

**Status.** The hub makes no decoys.

### 11. Make the shim's last-resort direct broadcast off by default, behind an explicitly named config flag, and make hub REJECTION never a trigger for it (only hub unreachability, after retries and after all hubs have been tried). When enabled it must go over Nym, must not wait for a cadence boundary, and must be counted and reported.

**Why.** Almost every attack in this set ends in the same step: make the shim
broadcast directly. Fail-closed removes the whole class in one change. A
fallback that waits for a flush boundary turns a privacy loss into a lost
transaction, and during a hub outage it gives no cover.

**Status.** Implemented in a stronger form. The shim has no direct-broadcast
path. Each failure on the divert or lookup path fails closed
(`shim/src/intercept.rs`).

### 12. Pad every SubmitMigration record to a fixed 64 KiB frame at the shim, before the STEVE/AEAD layer. Emit Acks on a fixed 5 s tick per session, one fixed-ciphertext-length response per tick regardless of how many messages arrived. Correct the trust document: the hub host sees ciphertext plus its exact length and arrival time, not "only ciphertext".

**Why.** Without padding, the parent host at the Nym exit matches each inbound
record to a published transaction by size, with no decryption. Orchard
transaction sizes vary (this repository's fixtures are 11,994 and 6,010
bytes), and batches are single-digit. A shuffle changes the order and keeps
the sizes. Do not use a size ladder, because it leaks one bit. Do not pad to
2 MB, because Nym is metered and slow. With padded inbound records no join key
is left, so the outbound path must NOT be dripped out.

**Status.** The 64 KiB frame (`FRAME_BYTES`) is implemented for mixnet and
HTTP submissions. The fixed 5-second Ack tick is not implemented. Over the
mixnet, the hub gives each Ack to the driver at once, and the shim does not
wait for it. `THREAT-MODEL.md` states what the hub host sees.

## Implementation rules

- Keep expiry as `Option<Height>` end to end, and never `unwrap_or(0)`.
  `expiry_height() == None` means no expiry, that is infinitely far away. A
  `None` folded to 0 pins a naive `expiry <= H + margin` check into permanent
  early flush.

- `fn next_flush_height(h: u32, n: u32) -> u32 { ((h / n) + 1) * n }`, with
  saturating arithmetic. Admission:
  `entry.expiry.map_or(true, |e| e.0 >= next_flush_height(tip, N) + MINING_MARGIN)`.
  Unit-test the boundaries at `h % N == 0` and `h % N == N - 1`. The shipped
  flush height also waits for the holdoff (finding 2).

- A queue entry has NO channel, session or contributor identifier, and must
  never have one. An operator-to-migration map in the enclave is the linkage
  that the system exists to destroy.

- Count the budget in bytes, with variable-size entries and a per-entry cap.
  Real Orchard migrations are 2 to 16 KB, so fixed 2 MB slots waste about 99%
  of the budget. They also give the attacker a cheap occupancy attack. Do not reuse
  the shim's `MAX_SEND_TX_BYTES` (4 MiB). **Status:** `MAX_TX_BYTES` equals
  `FRAME_BYTES`, 64 KiB. A mixnet frame carries at most `MAX_NYM_TX_BYTES`,
  that is `FRAME_BYTES` less the 33-byte lookup-reply header. The lanes also
  cap the queue at 1024 entries.

- Reserve the byte budget and insert the entry BEFORE the Ack. An Ack is a
  promise. Never evict an admitted entry; refuse at admission. Oldest-first
  eviction removes the entries closest to expiry, and that is the attacker's
  selection lever.

- Give the awaiting-confirmation set its own byte budget and a hard deadline
  (`received_height + 2N`). Then drop the entry and stop resubmitting.
  **Status:** the hub has no confirmation set. It puts an entry with no verdict
  back into the next flush, at most `MAX_REQUEUE_ATTEMPTS` (8) times. It drops
  the entry when the entry can no longer be mined before its expiry.

- Resubmit an unconfirmed entry in the shuffle of the NEXT cadence flush,
  never as its own event. A publish of one transaction is a timing signal.

- Shuffle with a CSPRNG through `SliceRandom::shuffle`, on a `Vec` drained
  from the map. Do not iterate a `HashMap` and call it shuffled. Do not
  `sort_by_key`. Do not seed from anything reproducible. **Status:**
  `Queue::drain_shuffled` uses `rand::rng()`, a ChaCha CSPRNG seeded from the
  operating system.

- Make `ChainClient::broadcast` concurrent. Sequential calls with a 10 s
  `RPC_TIMEOUT`, and one hung node, overrun a block interval and bring back
  the order that the shuffle removes. Keep the total flush time well under one
  block. **Status:** `broadcast_batch` in `src/chain.rs` sends to each endpoint
  in its own window of `MAX_PUBLISHES_IN_FLIGHT` (24) calls. The 10 s timeout
  covers the whole call, the handshakes included.

- Speak TLS to the full nodes. Without it, the parent host reads the whole
  batch before publication. **Status:** the hub speaks gRPC to indexers over
  TLS. It does not start without `--indexer-tls`, unless
  `--allow-plaintext-indexer` is set.

- Never log a txid, a transaction body or a per-entry identifier at any
  level. In a Nitro enclave the tracing output reaches the parent through the
  console. Log counts, reasons and aggregate timings only.

- Add `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]` to
  the queue and flush modules. A panic in a diskless enclave destroys the
  queue, and is a fleet-wide privacy event.

- Zeroize decrypted transaction bytes on drop, the decrypt scratch buffer
  included.

- Do NOT call `testmempoolaccept`, or any per-submission node query, at
  admission. It gives the node operator each transaction at its arrival time.

- Count `achieved_batch_size` as node-accepted OR already-known. With
  send-to-all-hubs, the second hub's publish is already-known.

- Export metrics to the hub operator only, aggregated and delayed. Never
  return a batch size or a queue depth down the shim channel. That is a live
  anonymity-set-size oracle for any party that runs a shim.

- Keep the shim and hub workspaces separate. Each lockfile is authoritative
  for its own reproducible build, and a merge couples the attestation
  measurements. Pin the parse-critical crates identically across both
  lockfiles. Add a differential test that runs the classifiers of both
  binaries over one corpus and fails on a disagreement. **Status:** both
  lockfiles pin `orchard` 0.17.0, `halo2_proofs` 0.4.2 and `zebra-chain`
  20.0.0.

- Do not make attested build-id equality a runtime gate on the shim side.
  That gate is the unreachable-hub condition, and it turns a version skew into
  a fleet-wide fallback. Use a monotone compatibility epoch (hub epoch >= shim
  epoch), log mismatches, and fail closed. **Status:** the shim has no
  compatibility epoch at this time.

## Inherent limits: state these, do not paper over them

- **Batch size.** The measured rate is 0.77 Orchard-touching transactions per
  75-second block (144-block sample at tip 3,433,105, 2026-08-01). With one to
  a few operators, batch size at N=10 is Poisson with lambda well under 1
  ("Read this first"). v1 has no fix: holding needs more expiry, decoys miss
  the class that matters, and a refusal routes to a worse leak. State the
  adoption threshold below which the anonymity claim does not hold.

- **The batch is publicly identifiable.** Simultaneous submission to a small
  set of known full nodes, on a public cadence, is what an observer clusters
  on. Thus anyone can list the members and the size of a batch from public
  data. Jitter does not fix this. Simultaneity hides the order in a batch, and
  at k=1 there is no order to hide.

- **Set subtraction** has no fix without a scarce, Sybil-resistant
  contributor identity. An adversary who submits j migrations into a window
  subtracts them, so the effective anonymity set is the batch less the
  attacker's own. Over one-way STEVE on Nym, the hub cannot count
  contributors. Do not gate a privacy decision on "distinct contributors" or
  publish it.

- **The operator still learns that client IP C sent a diverted transaction at
  time T.** This is the one `SendTransaction` that the shim does not forward, so
  the absence is the signal. The system removes the txid from that link, and
  the link stays. A lookup for a diverted migration adds a second observable
  of the same kind.

- **The hub sees every migration in plaintext.** Enclave compromise, a side
  channel or legal compulsion against the hub exposes every migration in
  flight. Each shim sends each migration to every hub, so one compromised hub
  exposes all of them.

- **Nym availability is a privacy property.** A party that can degrade the
  shim-to-hub path for a migration's expiry slack chooses when that migration
  is published. It also chooses if the migration goes out in a batch at all.

- **The hub host sees ciphertext length and arrival time.** A fixed frame
  reduces this to per-session record counts: a session that sent one record
  owns one member of the batch. That residual is the intended
  anonymity-set-equals-batch property, so it is acceptable.

- **Sustainable decoys and indistinguishable decoys are disjoint** (finding
  10). The diverted population also has many shapes: deshields, Orchard to
  Sapling, Orchard to Ironwood, V5 and V6, and different action counts. A
  batch member with a unique shape has an anonymity set of 1 at any k.

- **A transaction larger than the 64 KiB frame cannot be privately batched.**
  That is the price of leaking zero bits of length. It is a rare tail: 64 KiB
  holds about 19 Orchard actions with their proofs. The shim must return an
  error to the wallet for it, and must not fall back to a direct broadcast.

## Decisions for humans

- **Widen the migration expiry.** This is the single highest-value lever, and
  the hub team does not own it. It must be an epoch-canonical change that all
  wallets in the epoch adopt, in the ZIP 318 sense. A longer expiry for
  zero-indexer alone stamps a distinguishing `expiryHeight` on chain, on the
  transactions that the system protects. **Status:** the hub uses the ZIP 218
  NU7 default of 120 blocks as its floor (finding 3).

- **Mutual STEVE and consortium-issued shim enrollment.** Only this makes
  contributor counts, per-contributor share limits or a j-distinct-channels
  floor mean anything. A Nitro attestation document attests the code, and
  every shim that runs the published image makes an equally valid one. Decide
  who gets a credential and who revokes it, as governance, or defer it
  explicitly. **Status:** STEVE is not implemented, and the hub has no
  submitter ACL.

- **Fail-closed has a real cost.** It never trades a permanent on-chain
  privacy leak for a recoverable availability failure. But it gives any DoS
  attacker a total availability kill against every operator that takes part.
  Mark and Zooko must sign this off explicitly, with the error text that the
  wallet shows. **Status:** the shim fails closed (finding 11).

- **Gate launch on a measured batch-size distribution, or on the date.** The
  engineering answer is the distribution. To ship anyway, state publicly in
  the same release the adoption threshold below which the anonymity claim does
  not hold.

- **Correct the public threat table before anything ships.** "Timing
  correlatable: No" and "does not learn which on-chain transaction or what
  amount" are false at k=1. Taylor and Anton must review the corrected
  wording. `THREAT-MODEL.md` owns that table.

- **Fund a v2 decoy subsystem, or do not.** Its ceiling is in finding 10. It
  also needs a per-hub note partition rule.

- **Chain load.** If decoys ever land, the hub adds a few thousand
  transactions per day. Cost and disclose that externality.
