# Running the zero-indexer-hub (operator guide)

> **Mode at this time: clearnet.** Deploy the hub with `--http-submit`, so that
> shims send to it over HTTPS. A lookup then takes 1.6 to 2.5 s. Nym mode is
> built and tested, but inside a Nitro enclave a Nym-mode hub answers a lookup
> in 30 to 90 s. See "Clearnet mode" below. Update this block when Nym mode
> comes back.

The hub receives diverted migrations. Shims divert Orchard-touching and
Sapling-touching `SendTransaction` calls to it, over the **Nym mixnet** or over
HTTPS. The hub holds them in a short-lived queue. Then it broadcasts them to the
Zcash network through the indexers that you configure.

**Read this first: the hub is the component that sees plaintext.** The shim's
enclave hides migrations from the indexer operator, and the hub receives them in
the clear. Thus the hub's attestation matters most. An unattested hub proves no
more than the same binary on a laptop.

**One hub, today.** The deployment runs one hub, so there is no hub directory,
and each shim has one hub address.

**The target model for more hubs is replication.** Each shim sends each
migration to every hub, always. Two hubs that broadcast the same batch cause no
problem on the network, and a lookup can go to any hub. Do not build stateful
routing, that is, a shim that selects a hub by its health. A preferred primary
is an isolation oracle (`hub/REVIEW.md` #6): a short outage of the primary during
one migration's retry isolates that migration. Thus the recovery section below
is a single-hub procedure, and failover is the wrong design.

## What the hub does, precisely

- **Receives** submissions: in Nym mode through its own mixnet client, and in
  clearnet mode at `POST /`. It drops a Nym message that has no anonymous reply
  path, because it cannot reply to it.
- **Queues** them in RAM. A byte budget of 64 MiB bounds the enclave's memory.
  The queue also holds at most 1024 entries, in three lanes: 448 for
  transactions whose proofs verified, 560 for transparent-only spends, and 16
  for transactions that the hub cannot verify.
- **Holds one verified entry per note.** The hub refuses a second verified
  candidate that spends a note that a verified entry holds. The first entry
  holds the note until it leaves the queue and its flight ends, or until a
  burn releases it. The hub checks only a candidate whose proofs it verifies.
- **Reads the Orchard, Ironwood, and Sapling nullifiers** that each indexer reports mined
  (`GetBlockRangeNullifiers`), from NU6.3 activation to the tip, then every
  30 seconds. On mainnet the first read takes about 15 s for Orchard alone.
  The request includes Ironwood, so a chunk can be larger. A body over the
  4 MiB cap, and any other error that is not a rejection of the pool, halves
  the chunk and retries that same range with Ironwood. Nothing is recorded
  until a combined read fits. At one block the hub reads Sapling and Orchard
  only, and the next round starts again at that height with Ironwood.
  gRPC status 3 or 12 means the indexer rejected `PoolType::Ironwood`. The hub
  then reads Sapling and Orchard only, and does not shrink the chunk. That
  view abstains for Ironwood until the process restarts. With two indexers,
  one abstaining view turns the Ironwood refusal off. The Orchard and Sapling
  refusal stays on once the views are current. Admission does not wait for the
  read. The Orchard and Sapling check is on when two or more views are current
  and not full. With one indexer, its single view is sufficient. The log says
  Ironwood copies pass while that check is off, and that they are refused
  while it is on. A 200 whose `ironwood_actions` are empty is a vote that
  those prefixes are absent. An empty 200, and a pool the indexer rejected,
  are not read again outside the 10-block reorg window, so an indexer that
  starts returning Ironwood later does not fill those heights in.
- **Counts each flush on chain.** From 22 blocks after a flush, once enough
  views have read those blocks, the hub logs one line for the flush. The line
  is `flush confirmed` with `confirmed` and `blocks`, or an error with
  `unconfirmed` when some proven entries were not seen mined. A view that
  abstains for Ironwood is used for each entry that has an Orchard or Sapling
  nullifier. An entry with Ironwood nullifiers only needs two views that read
  Ironwood, or the single view with one indexer. The hub waits for them up to
  44 blocks after the flush. Then such entries are counted in the line as
  `unknown`, at warn when `unconfirmed` is 0. A flush whose blocks too few
  views have read by then is logged at warn with `entries` only.
- **Carries the pinned Sapling nullifiers.** A Sapling proof from any year
  still verifies, so the hub needs the Sapling history. The binary carries the
  mainnet and testnet Sapling nullifiers from Sapling activation up to NU6.3.
  They compile in from `hub/data/sapling-nullifiers-<network>.bin`, so
  `EXPECTED_SHA256` covers them. The hub refuses a Sapling candidate whose
  nullifier is in the set of its network at all times, with no quorum. For
  the live range, Sapling follows the Orchard rule above.
- **Budgets** each flush by ZIP 218 shielded cost. From NU7 a block holds 330
  units. The hub keeps a reserve of 50, so a flush carries at most 280: 216 for
  the proven and transparent lanes, and 64 for the unverified lane. A
  transaction counts against its lane's budget from admission until the end of
  the flush that relays it.
- **Flushes** the batch every 60 blocks, to **every** configured indexer. A
  migration in only one mempool is one outage away from never being mined.
- **Holds off** after each relay. The best height is the highest tip that the
  hub has adopted. The next flush waits until the best height is
  `REORG_ALLOWANCE + MINING_MARGIN` (22) blocks past the best height at the
  start of that relay. A started hub also holds off 22 blocks from the tip that
  made it ready. When the hold ends after the next boundary, the flush runs at
  the end of the hold. Admission and requeue judge expiry at that height or at
  a later boundary.
- **Answers lookups**, so that a wallet can see its diverted transaction before
  it is mined.

The hub checks what a junk submission must pay for. A submission that touches
Orchard must carry Halo2 proofs that verify, and one that touches Sapling must
carry Groth16 proofs that verify. Both must carry signatures that verify when
they have no transparent inputs. Thus each junk entry costs its sender a proof:
about 2.6 core-seconds for the smallest Halo2 bundle. While its check is on, the
hub refuses a copy of a mined Orchard, Ironwood, or Sapling transaction. The
pinned set refuses a copy of a Sapling transaction mined before NU6.3 at all
times. The hub also refuses a proof that it already published to a verdict.
Anchors, fees and mempool double spends need chain state that the enclave does
not hold, so the network decides them. The hub refuses bytes that are not one
whole transaction, and queues none of them.

**Refusal reasons.** Over HTTP, a refusal is a JSON reply with
`"disposition": "rejected"` and one of these `reason` values:

| `reason` | Cause |
|---|---|
| `expiry_too_tight` | The transaction expires too soon for the flush that publishes it. |
| `too_large` | The transaction is larger than the 64 KiB frame. |
| `unparseable` | The bytes are not one whole transaction: this build's parser fails on them, or bytes follow the transaction. A transaction version or consensus branch newer than this build is refused in the same way until the hub is rebuilt. |
| `queue_full` | A lane, the byte budget, the entry cap or the lane's flush budget is full, or no proof-verification or HTTP admission slot is free. |
| `tip_stale` | The hub does not trust its chain tip (see "Tip guard"). |
| `draining` | The hub is shutting down. |
| `rejected` | A proof or signature did not verify, the hub already published these proofs to a verdict, every current view reports one of the transaction's Orchard, Ironwood, or Sapling nullifiers mined, or a verified entry (resident or in flight) holds a note that this verified candidate spends. |

Over Nym, `unparseable`, `draining` and `rejected` go on the wire as
`queue_full` (`hub/src/nym.rs`). A Nym shim does not wait for the answer, so no
refusal reaches a wallet.

The queue is **not persisted**. An enclave has no disk, and a persisted queue
puts plaintext migrations where the host can read them. A restart drops the
queue (see "Known failure modes").

## Prerequisites

The platform prerequisites are the same as for the shim
([`shim/deploy/caution/OPERATORS.md`](../../../shim/deploy/caution/OPERATORS.md)):
a Caution account with a FIDO2 authenticator, the `caution` CLI, a push key, and
a DNS name that you control. Also:

- **Indexers to broadcast through**, each as a literal `IPv4:port` that speaks
  gRPC over TLS 1.3, and the DNS name on their certificates.
- **Credit.** Caution refuses a fully managed deploy below a credit minimum,
  and the enforced figure can differ from the dashboard. The check runs before
  the build.

## Deploy

First, create the public repository for the assembled tree (see "Verify").
Then select the mode.

**Clearnet mode** (the mode at this time):

```bash
sh hub/deploy/caution/assemble-caution.sh \
  --name        <enclave-name> \
  --indexers    <ipv4>:<port>[,<ipv4>:<port>...] \
  --indexer-tls <name-on-indexer-cert> \
  --network     mainnet \
  --tls-domain  <hub-domain> \
  --app-source  https://github.com/ShieldedLabs/zero-hub \
  --http-submit
```

`--http-submit` opens `POST /` for shims. There is no mixnet client, and
`/nym-status` correctly reports `mixnet_connected: false`. Assemble each shim
with `--hub <ip>:443 --hub-tls <hub-domain>`. You know the hub's IP only after
its deploy, so deploy the hub first.

**Nym mode** (built and tested; use it again when the enclave network path
supports it):

```bash
sh hub/deploy/caution/assemble-caution.sh \
  --name        <enclave-name> \
  --indexers    <ipv4>:<port>[,<ipv4>:<port>...] \
  --indexer-tls <name-on-indexer-cert> \
  --network     mainnet \
  --tls-domain  <hub-domain> \
  --app-source  https://github.com/ShieldedLabs/zero-hub \
  --nym --ack-wait-ms 15000 \
  --nym-egress  <validator.nymtech.net IP>/32:443:tcp \
  --nym-egress  <cdn1.media-platform.net IP>/32:443:tcp \
  --nym-egress  0.0.0.0/0:9000:tcp
```

When you assemble, get the IPs with `dig +short validator.nymtech.net` and
`dig +short cdn1.media-platform.net`. Add one rule for each address. You can
also run either mode with the root `deploy.sh` and a `deploy.env` (see
`deploy.env.example`). The script also publishes the app source, and for a Nym
hub it reads the hub's address.

Notes for both modes:

- `--indexers` takes literal IPv4 addresses. The hub resolves **no DNS** for
  them, so there is no answer to poison. The manifest's DNS relay rule is for
  the in-enclave Caddy's certificate.
- **Use indexers from an operator other than each diverting shim's `--backend`
  operator.** On a queue miss, the hub looks up the txid on its
  indexers. A hub that uses a shim's own backend thus gives that backend each
  such txid. Compare operators: one operator can serve two addresses under two
  names.
- **A Zinder indexer must be v0.38.0 or later.** An older Zinder can drop a
  flush's publishes when many address queries arrive at once.
- **`--indexer-tls` is mandatory.** The assembler refuses to run without it.
  Without TLS, the enclave's parent host reads each batch just before it is
  public.
- The two `443` rules in Nym mode are two of the three nym-api endpoints in the
  SDK. The SDK shuffles them, and the enclave drops packets to a blocked
  address, so each blocked attempt costs a 30 s timeout. Do not add the third
  endpoint, a Fastly front door with shared CDN addresses. The IPs are DNS
  snapshots: get them again for each redeploy.
- `--nym-gateway <identity>` pins the entry gateway. The hub's address contains
  its gateway, so a pin keeps the address the same across rebuilds. It must
  have a matching `--nym-egress <gateway-ip>/32` rule. A mismatch fails closed,
  with no console. A pin does not increase throughput.
- `--ack-wait-ms 15000` increases the SDK's wait for an ack before a
  retransmit. Use it on an enclave hub. It removes most duplicate reply
  fragments. It does not fix the slow enclave path.
- **Never use `--debug` on a hub that wallets use.** Debug mode turns off
  attestation.

Then, from the directory that the assembler makes:

```bash
caution login --qr --username <name>
caution apps create           # prints the app id
  # -> create DNS: <hub-domain>  CNAME  <app-id>.apps.caution.sh   (BEFORE the push)
git push caution main         # builds, boots, health-checks (~20 min cold)
```

The DNS order, the ACME race and the certificate budget are the same as for the
shim: read the shim guide,
[`shim/deploy/caution/OPERATORS.md`](../../../shim/deploy/caution/OPERATORS.md).
Record each production certificate in [`RESTARTS.md`](RESTARTS.md).

## Verify

```bash
caution verify --attestation-url https://<hub-domain>/attestation
```

Give `--attestation-url` explicitly. Without it, verify can suggest `caution
init`, which provisions an AWS stack. Do not run `caution init`. Expect `✓
Attestation verification PASSED`, with all three PCRs reproduced and the TLS
certificate binding verified.

**Verify as an outsider does.** `caution verify` builds from the directory that
you run it in. From your own assembled tree, a PASS shows only that the enclave
matches your laptop. Verify from a **fresh clone of the public repository**:

```bash
git clone https://github.com/ShieldedLabs/zero-hub && cd zero-hub
caution verify --attestation-url https://<hub-domain>/attestation
```

The manifest pins the branch and the commit, and verify rebuilds at that
commit. Thus push the exact assembled commit to `main` of the `--app-source`
repository, and tag it, because a branch tip moves. Caution's git remote is
push-only, so this repository is an auditor's only route to what you deployed.
The first assemble into a new directory makes a new git history, so that first
push must be a force-push. A re-assemble into the same directory keeps `.git`,
so the next push is a fast-forward.

While the public tree and the enclave differ, a verifier gets a PCR mismatch
that looks the same as a compromised enclave. For a new app, publish before the
enclave push. For a redeploy, the old enclave stays live during the build, so
each order leaves a gap: keep it short. `deploy.sh` pushes `main` and a
`deploy-<app-id>` tag after the enclave push.

A PASS shows that the enclave runs the tree in `zero-hub`. Steps 3 to 5 of the
[auditor procedure](../../../AUDITING.md) tie that tree to
`ShieldedLabs/zero-indexer`, check its parameters, and check the network path.

**Check all three PCRs. Do not accept a PCR2 match alone.** A live hub and a
live shim gave the same PCR2 (`21b9efbc…`) in their signed attestations. Thus
PCR2 does not identify code. PCR0 and PCR1 change with the
application, and within one enclave they are equal: one code value, given two
times. Do not tell an auditor that the three PCRs are three independent
confirmations. PCR3 and PCR4 differ too, but under the standard Nitro layout
they are the parent's IAM role and instance ID. PCR4 changes on each redeploy,
so never put PCR3 or PCR4 in a reproducible expectation.

## Handing your address to shims

Each Nym-mode shim is built against the hub's Nym address. Read it with:

```bash
curl https://<hub-domain>/nym-address
```

An attested enclave has **no SSH**, so this endpoint is how you read the
address without a debug build. It returns `503` with an explicit message until
the mixnet client connects, so an empty answer is never a valid address. Send
the address to each shim operator, who puts it in the shim with `--hub-nym`.
There is no discovery mechanism: the handoff is a human message.

`/healthz` answers `200 ok` while the hub trusts its chain tip. It answers `503
tip stale` while the hub refuses a send as `tip_stale`: from a start until the
tip warm-up ends, and when no indexer has reported a new block for 5 minutes.
No endpoint shows the queue depth, the batch size or counts. Those values are an
oracle for the size of the anonymity set.

### Is the hub actually reachable? Check `/nym-status`, not the other two

```
curl https://<hub-domain>/nym-status
{"mixnet_connected":true,"address_published":true,"client_deaths":0,"consecutive_rebuild_failures":0,"driver_running":true,"address_generation":1,"indexer_tls_probe_group":"X25519MLKEM768"}
```

`/nym-address` and `/healthz` cannot show mixnet reception. The hub keeps its
address when the mixnet client stops, because shims use that address and a
rebuild reuses it. Thus `/nym-address` answers 200 while the hub receives
nothing, and `/healthz` follows the chain tip only. An attested hub has answered
200 on both for hours with no mixnet traffic.

| field | alert when |
|---|---|
| `mixnet_connected` | `false`: **the hub receives nothing**, and every shim's diverts fail closed |
| `address_published` | `false` after startup: the client has never connected |
| `client_deaths` | climbing: gateway churn |
| `consecutive_rebuild_failures` | growing: the client is down and does not recover. At 60 failed rebuilds, or 5 short-lived clients in a row, the hub takes a NEW identity, and every shim must get the new address |
| `driver_running` | `false`: no task tries to reconnect the client. Restart the hub |
| `address_generation` | above `1`: the address changed, and every shim with the old address is wrong |
| `indexer_tls_probe_group` | `"X25519MLKEM768"`: every indexer probe in the latest round completed with the hybrid group. `"classical"`: one or more completed handshakes chose a classical group. The log line names the address. Fix the peer. The value recovers at the next round, within 190 s. A restart clears nothing and costs one certificate of the weekly 5. `null`: a probe handshake failed in the latest round, and none completed classical. `"plaintext"`: the hop has no TLS (`ZIH_INDEXER_TLS` unset), so no probe runs |

Poll `mixnet_connected`: it shows if the system carries migrations. Poll
`/healthz` with it, because a hub with a stale tip refuses every migration.

## Clearnet mode: a documented, temporary step down (2026-08-17)

The hub can run with no mixnet client and accept submissions over HTTPS at
`POST /` (`--http-submit` on assemble sets `ZIH_HTTP_SUBMIT=true`). This mode
keeps most of the privacy:

| Property | Nym mode | Clearnet mode |
|---|---|---|
| Migrations batched, held, published on the 60-block cadence | ✅ | ✅ |
| Operator's indexer never sees the migration | ✅ | ✅ |
| Hub attested; publicly reproducible from `zero-hub` | ✅ | ✅ |
| Hub sees migration plaintext (it always must; it broadcasts) | ✅ | ✅ |
| Wallet lookups | 30 to 90 s from an enclave | 1.6 to 2.5 s |
| **Shim to hub link unlinkable** | ✅ | ❌ **the hub sees which shim sent each migration, and when** |
| **Each divert hidden on the shim host's egress** | ✅ cover traffic | ❌ **a new connection and one 64 KiB frame per divert** |

The last two rows are the mixnet's contribution. With one shim and one hub, the
shim-to-hub link is known in both modes, so that loss is small at this time. It
grows with the fleet. The egress row applies against the shim's cloud provider
and the network path to the hub. In both modes, the shim's operator learns each
divert from its own indexer, and at batch size one that identifies the
transaction (shim
[`OPERATORS.md`](../../../shim/deploy/caution/OPERATORS.md), "What this does and
does not hide").

**Cause.** A debug console showed that the nym-sdk rate controller limits an
enclave hub to about 8 packets/s. Cover traffic alone fills its buffer to the
gateway. A hub on a laptop runs at 50 packets/s. The limit is the rate
at which the enclave's egress path drains one TCP socket. Caution confirmed the
diagnosis, and their v2 enclaves with directly attached network interfaces are
the fix.

**To go back to Nym mode,** assemble the hub with `--nym` and its egress rules,
and without `--http-submit`. Assemble each shim with `--hub-nym <address>`, and
without `--hub` and `--hub-tls`. Both binaries already contain both paths.

## Tip guard: who can move the hub's chain tip

The hub schedules every flush and judges every expiry against the chain tip
that its indexers report. It takes the highest answer, so one lagging indexer
cannot slow the flush clock. The highest answer also wins when it is a lie.
Thus on mainnet (`ZIH_NETWORK=mainnet`) the hub judges each answer first:

- **Band.** An answer must be between a compiled anchor height and a ceiling:
  the anchor plus one block per 25 s, plus slack. The slack is 200 blocks at the
  anchor and grows with time (about 2,900 blocks 60 days later). The floor
  stays at the anchor, so the real tip stays in the band after a long halt.
- **Rate.** The chain must be able to reach a new high from the boot height,
  and from each high accepted in the last 24 hours. The limit for each window is
  the Poisson mean plus five standard deviations: 9 blocks in 30 s, 101 in 25
  minutes.
- **Warm-up.** After boot, the hub follows each new high without the rate check,
  and refuses submissions with `tip_stale`. The warm-up lasts at least 5
  minutes. It ends at the first later new high that passes the rate check. A new
  high that fails the check starts the anchor again. Thus the hub follows a
  syncing indexer until it reaches the tip. The log line
  `tip warm-up complete; admission open` marks the end.
- **Liveness.** Only a new high counts as the chain advancing. A tip that holds
  still or oscillates goes stale after 5 minutes. Admission then closes, and the
  hub holds its queue until a new high: it starts no flush while the tip is
  stale.
  - For a migration at the 120-block expiry floor, the mining margin is lost
    when the flush starts more than 30 blocks after its flush boundary (about
    12.5 minutes at 25 s). The migration is expired when the flush starts more
    than 42 blocks after that boundary (17.5 minutes).
  - A silence shorter than the stale limit uses at most about 11 of those 30
    blocks.
  - The first flush after a stale period offers each held migration. One that
    expired on the chain in that time gets the node's answer "expired". The hub
    then refuses a resend that reuses those proofs until a restart.

Testnet and regtest run unguarded, because their blocks follow a different rate.

**What an indexer operator can still do.** If one operator runs every indexer
that you configure, that operator has a bounded lever:

1. Shift flush timing within the plausible rate: about twice the flush rate in
   a burst, 9% faster over a day.
2. Hold a steady lead of about 16 blocks. The hub then refuses tight expiries
   for as long as the lead lasts.
3. Hold the tip still. Admission closes, and the hub holds its queue: queued
   migrations can then expire. A tip that jumps during the warm-up also closes
   admission.
4. Report low heights slowly enough to keep the hub live while the real chain
   runs ahead. Queued migrations can then expire.
5. At boot, report any height in the band. It stays until the real chain
   catches up.

In Nym mode a refusal reaches neither the shim nor the wallet, so 2 and 3 are
silent losses. Indexers from different operators close 3 and 4, because the
highest answer is then honest. To close 1, 2 and 5, a majority rule across
independent operators is necessary. That rule is future work.

One honest event also trips the guard. After the warm-up, if an indexer lags the
chain by L blocks and then catches up at once, the hub refuses submissions for
about (L/5)² blocks.

The band uses the enclave's wall clock, and the rate windows use its monotonic
clock. On mainnet the hub refuses to start with a clock that reads
earlier than the anchor.

## Known failure modes

**1. A restart changes your address and silently breaks every shim.** The
identity is in RAM. A client *reconnect* keeps it. A **process restart** makes a
new one. Each shim continues to send to the old address and to tell its wallets
that the send succeeded, so each such migration is lost. The hub also takes a
new identity after 60 failed rebuilds or 5 short-lived clients in a row, and
logs `NYM ADDRESS CHANGED`.

- **Detect:** alert when `/nym-address` or `address_generation` changes.
- **Recover:** send the new address to every shim operator. Each one
  re-assembles and redeploys. This is slow, so restart the hub only when
  necessary.

**2. A restart drops queued migrations that wallets show as sent.**
A Nym shim tells the wallet that the send succeeded when it gives the migration
to the mixnet. Your queue is in RAM until the next flush, and a restart in that
window loses those migrations with no error. Tell wallets: **send a transaction
again when it does not confirm.** A resend is safe, because the queue removes
duplicates by payload hash.

**3. Mixnet bandwidth exhaustion.** Nym's free tier meters volume, and your
client sends continuous cover traffic. When the volume runs out, reception
stops. The hub has no ticketbook (paid credential) support yet.

**4. Anyone can fill your queue's free lanes, and the proven lane for a proof per entry.**
Three doors reach the queue: the mixnet address at `/nym-address`, clearnet
`POST /` when `ZIH_HTTP_SUBMIT=true`, and the wallet port of every shim. The
first two doors take any bytes, and the hub refuses those that are not one
whole transaction (`unparseable`). A shim sends only bytes that it can parse.
The queue holds 64 MiB or 1024 entries
(`MAX_QUEUE_ENTRIES`), in three lanes:

- **Proven** (448 entries): Orchard and Sapling transactions with no
  transparent inputs, whose proofs and signatures verify. A transaction whose
  only shielded bundle is Sapling must have one or more Sapling spends. Honest
  migrations go here. Each junk entry costs a real proof, about 2.6
  core-seconds for Halo2. The flush budget fills before the entry cap: proofs
  with a total cost of 216 units close the lane for one window. The hub refuses
  a copy of a transaction that every current view reports mined, and a proof
  that it already published to a verdict.
- **Transparent** (560 entries): transparent-only spends, for example a TEX
  payment's second leg whose parent the queue does not hold. Free to fill.
- **Unverified** (16 entries), free to fill. It takes:
  - a circuit era that this build has no key for;
  - an Orchard or Sapling transaction with transparent inputs;
  - Sapling outputs with no spend and no Halo2 bundle.

A full lane refuses its own submissions with `queue_full`, and the other lanes
stay open. `queue_full` also means that the lane's flush budget is spent. A
transaction with a cost above its lane's budget gets `queue_full` on every try,
also into an empty queue. Thus a proven or transparent transaction with a cost
of 217 to 330 can go in a block, but this hub does not take it. While a lane is
full:

- A clearnet shim tells its wallet (`error_code -1`).
- Over the mixnet, the transaction is lost silently. A ZIP 318 migration
  expires 30 to 60 days later, and the wallet keeps its notes locked until then.

How long a burst lasts depends on the junk:

- **Unparseable junk** is refused at the door and holds no lane. Each refusal
  logs `submission refused at admission` with `reason=unparseable`.
- **Forged parseable junk** in the transparent or unverified lane stays. The
  hub reads each node error that is not on its permanent list as
  `Retryable`, and puts the entry back. An entry with no expiry
  (`nExpiryHeight == 0`) or a far expiry leaves only when its attempts pass
  `MAX_REQUEUE_ATTEMPTS` (8). That is nine publications, so one burst holds the
  lane for up to nine flush windows, about 225 minutes.
- **Proven-lane junk** proves against the sender's own tree, so the node refuses
  its anchor. At the first unanimous anchor refusal, the hub marks the proofs
  and puts the entry back. At the next flush with a fresh tip, it burns the
  proofs and drops the entry. Behind an indexer that relays the refusal as
  retryable, the entry stays up to nine flush windows.

- **Detect:** `submission refused at admission` with `reason=queue_full`, and a
  `flush published` line with `flush_size` near a lane's size and
  `achieved_batch_size` near zero.
- **Recover:** wait. The flush after the next one clears proven-lane junk.
  Forged parseable junk clears at the flush where `dropped_exhausted` is near
  its lane's size. Until then, each `flush
  published` line shows `requeued` near that size. That flush also logs `gave
  up on migrations that could not be placed; they exist nowhere else`. Read its
  `reason` field, a sample failure from that flush. A verification error means
  that the junk is leaving. A transport failure means that an outage dropped
  honest migrations. A small count is still lost migrations. A `dropped_branch`
  count is entries signed for a consensus branch that ends before the block
  after the next scheduled flush. Expect it near a network upgrade.

## If the hub goes down: the single-hub recovery runbook

With one hub, there is no hub to fail over to, and there is **no standby at
this time**. Recovery is manual and involves more than one party, so read this
section before you need it.

**What breaks.** A *process restart* (a crash, a redeploy or an enclave
replacement) gives a **new Nym address** (failure mode 1). Submits to the old
address are lost silently. Lookups fail closed (`UNAVAILABLE`), and this is the
visible symptom. A client *reconnect* keeps the address: it has stayed the same
for about 13 hours across gateway churn.

**Detect it:** poll `/nym-status` for `mixnet_connected` and
`address_generation`. A 200 from `/nym-address` does not show health, because
it gives the last published address after the client has stopped.

**Recover:**

1. Redeploy the hub. Re-assemble into the same directory and run `git push
   caution main`. If Caution refuses the push, destroy the app, run `caution
   apps create`, point the CNAME at the new app id, and push. A redeploy takes
   about 25 minutes, mostly the builder's dependency download. If another
   person controls DNS, tell them before you start.
2. Make sure that `/nym-status` shows `mixnet_connected: true`. A hub can boot,
   serve TLS and answer `/healthz` while it receives nothing.
3. Read the new address from `/nym-address`.
4. **Send it to every shim operator.** There is no discovery mechanism.
5. Each shim operator re-assembles with the new `--hub-nym` and redeploys,
   about 25 minutes each. The operators can do this at the same time.

Expect **more than an hour** from start to end, while migrations fail. Run
`caution verify` (about 7 minutes) after service is back.

**Why recovery is slow.** A diskless hub has no address until it runs, so shims
cannot have a standby's address in advance. A configured identity puts the
hub's Nym private key where the host operator can read it, and anyone with that
key can **receive migrations**. A running standby that also broadcasts is
acceptable under the replication rule. Its cost is a second enclave that holds
plaintext.

**A possible fix** (not built): shims get the hub SET at runtime, signed by a
key in their audited configuration. Two shims with different sets partition the
anonymity set. Thus the signed document must be the full membership list with a
version. A shim must refuse a set older than one that it has seen. Until
this exists, keep hub restarts rare.

## Operating rules

- **Never `--debug`.** It turns off attestation.
- **Never set `RUST_LOG` to debug** on a deployed enclave. The hub logs only
  counts and dispositions, never a txid or a transaction body, because the log
  goes to the parent host.
- **Turn `ZIH_HTTP_SUBMIT` on only for a clearnet pair.** The flag opens
  `POST /` for submissions and `POST /transaction` for lookups. The lookup path tells
  anyone if a txid is in the queue. When the flag is off, both paths return the
  same `404` as an unknown path.
- **Stop grace period**: set it to at least 25 minutes. On shutdown, a hub that
  holds migrations waits for the holdoff, then does a final flush.
  - The holdoff is up to 22 block times from the start of the last relay. The
    hub waits for it until 900 s after that start. A flush in progress at the
    stop signal runs inside those 900 s. The hub checks the tip every 30 s. The
    last check starts at or before the limit and can run for 10 s, so the wait
    can end 910 s after the start of the relay.
  - At the limit the hub stops the wait. It drops each migration that misses
    the mining margin at the best height, and then flushes inside the holdoff.
    That batch can compete with the previous one for block space. Two batches
    need 2 blocks, and the margin is 12.
  - A wait for 22 blocks has a mean of 550 s and a standard deviation of about
    117 s. Thus about 0.5% of full-length waits end at the limit on a healthy
    chain, short by about 2 blocks. A full-length wait occurs when the stop
    signal comes directly after a relay, or directly after the hub becomes
    ready. Before this limit, a live chain always completed the hold.
  - With every indexer silent, each wait ends at the limit. When the holdoff
    started more than 900 s before the stop signal, the final flush starts
    immediately. The best height stays still during the wait, so the final flush can then offer a migration
    that expired on the chain in that time.
  - The final flush sends each indexer 24 entries at a time
    (`MAX_PUBLISHES_IN_FLIGHT`), with a 10 s limit for each call. Against a hung
    indexer, it takes up to 10 s per 24 entries: about 430 s at the 1024-entry
    cap. Full free lanes alone, 576 entries, take about 240 s.
  - With 216 proofs and their legs as well, 1008 entries, a flush against a
    hung indexer takes about 420 s. That is above the 12-block mining margin
    and the stale limit, each about 300 s. The hub does not poll the tip during
    a flush, so after the stale limit it refuses submissions as `tip_stale`
    until a poll after the flush sees a new block. When that indexer is the
    only one, the last entries also go out after the mining margin.

  Thus the worst case against a hung indexer is about 1,340 s, more than 22
  minutes: 910 s for a flush in progress and the wait, and 430 s for the final
  flush. A 20-minute grace period is too short for it. A SIGKILL during
  the wait loses the queue, as a crash does.
- **Certificates**: each restart is a new ACME order, against 5 production
  issuances per name per week. Use throwaway names while you iterate. Record
  each issuance in [`RESTARTS.md`](RESTARTS.md).
- **Watch Certificate Transparency** for your hub domain. `RESTARTS.md` has the
  query.

## Config reference

| env var | meaning | you point it at |
|---|---|---|
| `ZIH_LISTEN` | listen address inside the enclave (default `0.0.0.0:8090`) | `0.0.0.0:8083` (the port Caution's proxy forwards to) |
| `ZIH_INDEXERS` | comma-separated literal `IPv4:port` list to broadcast and look up through | indexers whose operator differs from each diverting shim's backend operator; every batch member goes to all of them. Before you add an address, run `openssl s_client -tls1_3 -groups X25519MLKEM768 -connect <addr> -servername <ZIH_INDEXER_TLS>` with OpenSSL 3.5 or later. Older OpenSSL and LibreSSL reject the group name before they connect. Success prints `Negotiated TLS1.3 group: X25519MLKEM768`. A TLS 1.2-only address fails every handshake. |
| `ZIH_INDEXER_TLS` | DNS name the indexer certificates must carry | **mandatory**: without it the hub refuses to start, unless `ZIH_ALLOW_PLAINTEXT_INDEXER=true` |
| `ZIH_ALLOW_PLAINTEXT_INDEXER` | start with a plaintext hop to the indexers | leave off (default `false`); local tests only |
| `ZIH_NETWORK` | the network the indexers serve: `mainnet`, `testnet` or `regtest` | **mandatory**; `mainnet` bounds every tip the indexers report (see "Tip guard") |
| `ZIH_NYM` | receive submissions over the mixnet | `true` in Nym mode |
| `ZIH_NYM_GATEWAY` | pin the entry gateway by IDENTITY key (one value, so the address stays stable) | optional; must match a `--nym-egress` rule for the gateway's IP |
| `ZIH_ACK_WAIT_ADDITION_MS` | added wait for an ack before a retransmit (`--ack-wait-ms`) | `15000` on an enclave hub; unset locally |
| `ZIH_HTTP_SUBMIT` | accept clearnet `POST /` submissions and `POST /transaction` lookups | `true` only for a clearnet pair (default `false`) |
| `RUST_LOG` | log level | leave at the default `info`; never `debug` on a deployed enclave |
