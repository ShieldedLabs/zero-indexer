# Changelog

zero-indexer release notes. One `## vX.Y.Z` section per release, newest first.
Stage upcoming entries under `## Unreleased`.

Releases through v29 shipped from the zero monorepo, with their notes in its
changelog under `zero-indexer`.

## Unreleased

## v0.4.0 - 2026-12-28

### Added

- At startup the hub logs an error for each indexer whose chain is not the one `--network` names.
- The hub logs, 22 blocks or more after each flush, how many of its proven
  entries were mined and in how many blocks, and logs an error when some were
  not. It waits until enough indexer views have read those 22 blocks, and logs
  the result as unknown if they have not by 44. A view that abstains for
  Ironwood is used for each entry that has an Orchard or Sapling nullifier. An
  entry with Ironwood nullifiers only is counted as `unknown` at 44 when too
  few views have read Ironwood.
- With a hub, the shim sends `GetTaddressTxids`, `GetTaddressTransactions`,
  `GetTaddressBalance`, `GetTaddressBalanceStream`, `GetAddressUtxos` and
  `GetAddressUtxosStream` to the hub, and the operator's indexer no longer
  gets them. A wallet checks each TEX address it paid within about a day, and
  that check had tied the wallet to the TEX payment's first leg. The hub
  answers from its indexer at `POST /query/<method>`, behind
  `ZIH_HTTP_SUBMIT`, with at most 48 queries in flight and 192 MiB of replies
  waiting to be sent. These queries have slots of their own, apart from the
  transaction lookups. A shim sends at most 32 at once and holds at most 128 MiB
  of replies, apart from its request-body budget. A query past either limit
  waits for a slot, up to 5 s in the shim and 3 s in the hub, and is then
  answered `UNAVAILABLE`. At most 512 queries wait in the shim and 64 in the
  hub, and one more is answered `UNAVAILABLE` at once. These four query limits
  are provisional: they assume a mean of 0.3 s a query, which is unmeasured. A
  request over 15 KiB, about 400 addresses, is refused. A Nym shim answers the
  six `UNAVAILABLE` until the mixnet carries them. A hub whose indexer is Zinder
  needs v0.38.0 or later there: an older Zinder can drop a flush's publishes
  when many queries arrive at once. Deploy the hub first: a shim of
  this release in front of an older hub answers the six `UNAVAILABLE`.
- Known limit: a reply over 4 MiB is `RESOURCE_EXHAUSTED`. An address whose
  history passes 4 MiB gets `RESOURCE_EXHAUSTED` on every history query that
  covers it (`GetTaddressTxids`, `GetTaddressTransactions`, and the UTXO
  queries once its UTXOs pass 4 MiB), and dust payments from anyone can push
  an address there.

### Changed

- The hub refuses bytes that are not one whole transaction, with the reason
  `unparseable` (REVIEW #5, amended). It queued them in the unverified lane
  and published them at the next flush, and no node can decode them. The test
  is the shim's: the bytes deserialize, and no byte follows the transaction.
  The unverified lane still takes a transaction that parses and that the hub
  cannot price. A transaction version or consensus branch newer than the hub's
  parser is refused until the hub is rebuilt. Over HTTP the reason reaches the
  submitter. Over the mixnet the refusal goes on the wire as `queue_full`, and
  the shim answers success at dispatch, so no refusal reaches a wallet. The
  one-byte probe that `smoke.sh` posts to a clearnet hub is refused too, so a
  smoke run leaves nothing in a batch.
- A hub with a stale tip holds its batch (#42). The free-running cadence clock
  is gone: the schedule runs on the highest tip that the hub has adopted, so
  the hub starts no flush until a new high. A held migration can pass its
  mining margin or its expiry in that time. On shutdown, the final flush waits
  for the holdoff until 900 s after the start of that holdoff. On a healthy
  chain about 0.5% of full-length waits end at that limit, and the final flush
  then runs inside the holdoff.
  **Operators must review the stop grace period**: the worst case against a
  hung indexer is about 1,340 s, and `OPERATORS.md` asks for at least 25
  minutes, up from 18.
- The hub's transparent lane holds 560 entries, up from 112, and the proven
  lane 448, down from 896. The total stays 1024 entries and 64 MiB. On mainnet,
  13 of the 128 windows of 60 blocks from 3,701,100 had more than 112
  transparent-only spends, with a maximum of 282, so with every wallet behind a
  shim the hub would have refused about 740 of 8,677 (#116). A burst of free
  junk can now hold 560 entries. Against a hung indexer, a flush of full free
  lanes takes about 240 s, up from about 60 s. With a full proven flush budget
  as well it takes about 420 s, up from about 240 s, and past about 300 s the
  hub refuses submissions as `tip_stale` until the flush ends. It refuses
  address queries for the same time, and the shim answers them `UNAVAILABLE`.
- `hub/deploy/assemble.sh` stops when git-lfs is absent or a pinned nullifier
  file is a pointer, so `build.sh` and `assemble-caution.sh` stop before the
  build.
- **Breaking for shim operators.** A shim with no hub transport refuses to
  start. `--require-diversion` (`ZIS_REQUIRE_DIVERSION`) defaults to `true`,
  where it was `false`, and the startup error names the missing flags:
  `--hub <ip>:443 --hub-tls <name>` or `--hub-nym`. A public shim had run
  forward-only, adding no privacy, because it was deployed without `--hub`.
  Forward-only now has to be asked for: `ZIS_REQUIRE_DIVERSION=false` for the
  binary, `--forward-only` for `assemble-caution.sh`, and `FORWARD_ONLY=1` for
  `deploy.sh`. Each script stops with no hub and no opt-out. A manifest with a
  hub is unchanged and still carries `ZIS_REQUIRE_DIVERSION = "true"`. A
  forward-only manifest now carries `ZIS_REQUIRE_DIVERSION = "false"`.
  Operators who run the binary by hand with no hub add
  `--require-diversion false`.
- The shim's `/nym-status` gains `diversion_transport`: `"clearnet"`
  (`--hub`), `"nym"` (`--hub-nym`) or `null` (forward-only). It is
  configuration, set once at startup.

### Fixed

- The hub judges the consensus branch again when a flush puts an entry back.
  It drops an entry whose branch ends before the block after the next
  scheduled flush. The `flush published` line and the two give-up lines count
  it as `dropped_branch` (#116).
- After a flush, the hub puts back only entries that this flush took from the
  queue, with the same bundle keys and nullifiers. Before, an entry drained
  outside the flush could come back and spend the same note as an entry in
  flight. A flush that starts while another runs now publishes nothing. The hub
  runs one flush at a time and puts back only that flush's entries, so a
  deployed hub reached neither case. The two give-up lines count a refused
  entry as `dropped_foreign`, and a count there is a defect (#112).
- The hub with one endpoint reports a selective hold-back also when requeue
  drops the entries that the endpoint left unplaced. The line has a new
  `unplaced` field.
- The `sapling_nullifiers` example grows its chunk again after a good read.
- A clearnet shim (`--hub`) reports `diversion_configured: true` on
  `/nym-status`. It reported `false`, which read exactly like a forward-only
  shim, although it was diverting. Only the Nym driver set the field.
- The hub drops a transaction that Zebra refuses with "script verification
  failed" (a bad transparent signature, or a script that fails against the
  output it spends) at the first flush. It was retried for up to
  `MAX_REQUEUE_ATTEMPTS` flushes, since no rejection pattern matched Zebra's
  wording.
- The shim links the patched `nym-sphinx-chunking` in `vendor/` that the hub
  links. It drops a linked fragment, one from a set larger than 64, or one
  whose payload exceeds a regular sphinx packet, and holds at most 1024
  incomplete sets. The largest frame a hub sends fits in one such set.
- The hub refuses at admission a transaction whose consensus branch id is not
  the one the block after its flush uses, with reason `rejected`. A wallet that
  did not know NU8 signed for an earlier branch. The hub admitted the
  transaction, so the shim told the wallet it was sent. Zebra then refused the
  transaction at each flush ("transaction uses an incorrect consensus branch
  id"), and the hub requeued it until it expired. The wallet never saw the
  error. Over HTTP the shim now returns the refusal to the wallet. Over the
  mixnet the shim answers success when it dispatches, so a wallet there still
  sees no error, and the hub drops the transaction instead of holding it. On
  regtest the node alone judges the branch.

## v0.3.0 - 2026-12-15

### Changed

- The hub binary carries the mainnet and testnet Sapling nullifiers from
  Sapling activation to NU6.3. They compile in from
  `hub/data/sapling-nullifiers-<network>.bin`, which Git LFS stores. A build
  needs Git LFS. After a restart, Sapling candidates get a proven slot at
  once. The runtime Sapling backfill is gone, and so is the demotion of
  Sapling candidates to the unverified lane.
- A shim with a hub refuses `SendTransaction` bytes that do not parse as a
  transaction, with a `SendResponse` error, instead of diverting them. No node
  accepts them, so the hub only published junk through its unverified lane,
  and the wallet was told "sent". Neither the hub nor the operator sees the
  bytes. A transaction followed by more bytes is refused the same way. A shim
  without a hub still forwards everything.
- The shim and the hub parse NU8 transactions (version 7, ZIP 248). They move
  to `zebra-chain` 20. V5 and V6 stay valid. A post-quantum transparent input
  (ZIP 273) counts as a transparent input. A transparent-only spend larger
  than the mixnet frame passes through to the operator's indexer, where it
  was refused.
- The shim lane cost counts 2 for each JoinSplit, as ZIP 218 and the hub do.
  With a hub, a V1 to V4 transaction that carries Sapling data is refused at
  the shim whether or not it fits its lane, so the operator's indexer does not
  see it. A V1 to V4 the classifier would divert was already refused.

### Fixed

- The hub's indexer client limits its HTTP/2 receive windows (2 MiB for
  `GetBlockRangeNullifiers` and `GetTransaction`, 256 KiB for other calls) and
  copies each DATA frame into one buffer as it arrives. Before, an indexer that
  answered in 1-byte frames made one call hold about 400 MiB.
- The hub uses h2 0.4.21, which ends a connection that sends too many empty or
  small DATA frames (`ENHANCE_YOUR_CALM`). An operator sees this as a failed
  call to that indexer.
- The shim's mixnet driver takes no new frame while the Nym SDK holds 48 or
  more unsent packets on the lane that carries the shim's frames. Before, the
  SDK's send buffer had no cap, and it grew while wallets sent faster than the
  mixnet rate, until the enclave ran out of memory. This limits the shim's own
  send buffer; a hostile hub can still delay frames through SDK lane priority.
- The hub queue counts the batch in flight against its entry, lane and byte
  caps, as it already did for cost. Before, free transparent and unverified
  entries that the nodes did not judge came back over the caps at each flush,
  until the queue was full and refused proven entries too.
- The hub keys each Sapling spend and output description on its own proof
  inputs. Before, one key covered a whole Sapling bundle, so old descriptions
  put in a new group or order made a new key, and the same proofs took a
  proven slot again after a burn.
- The hub refuses a proven candidate that repeats a proof key or a nullifier
  within one transaction, before verifying signatures or proofs.
- The hub refuses a proven-lane candidate at admission (before proof
  verification) when it fails the ZIP 317 mempool fee rules, and burns a proof
  that every node refuses under those rules (unpaid actions, or a fee below the
  minimum rate). Before, such a refusal was retryable, so one zero-fee proof
  against an unknown anchor came back at each flush and held a proven slot for
  the life of the process.
- The hub carries a patched copy of `nym-sphinx-chunking` in `vendor/`. It
  drops a linked fragment, one from a set larger than 64, or one whose payload
  exceeds a regular sphinx packet, and holds at most 1024 incomplete sets.
  Past that cap it evicts the set that received a fragment least recently.
- The hub prices a post-quantum input (ZIP 273) by ZIP 317 Revision 3,
  `ceiling((5 * T + P) / 800)` logical actions for legacy input bytes `T` and
  PQ input bytes `P`. A single-key Bonsai spend (one input of about 7 843
  bytes) costs 10 logical actions, 4 000 zat. `zebra-chain` 19 divided all
  input bytes by 160, about 50 actions or 20 000 zat, so the hub refused
  wallets that pay the fee Zebra 8.0.0 and `zcash_primitives` 0.32.0 charge.
  The shim and the hub move to `zebra-chain` 20.0.0 and the final
  `zcash_primitives` 0.32.0, `zcash_protocol` 0.12.0, `zcash_transparent`
  0.13.0, `orchard` 0.17.0 and `sapling-crypto` 0.10.0.
- The hub refuses (`rejected`) a V7 transaction that breaks a
  transaction-local consensus rule of ZIP 248 or ZIP 219, by
  `zcash_primitives`' `check_v7_consensus_rules`, before any proof check and
  in every lane. A V7 transaction that pays into the Sapling pool, which
  ZIP 219 makes invalid from NU8, used to take a proven slot and fail at the
  node. The check reads no chain state and infers no activation height. A
  V7 transaction with a bundle type that `zcash_primitives` does not know is still
  queued. The shim is unchanged.
- From NU8 (mainnet 3,685,000, testnet 4,726,000), judged at the next
  block, the hub refuses (`rejected`) a transaction of any version that pays
  into the Sapling pool, or a coinbase with a Sapling output (ZIP 219). Before
  NU8 such a V4, V5 or V6 transaction is still taken. On regtest the node
  alone judges it.

## v0.2.0 - 2026-12-09

### Changed

- The shim diverts every transaction that carries Sapling data, the same as
  one with Orchard actions. A V4 Sapling transaction gets the retired-format
  refusal (ZIP 2003). Ship this shim with a hub from the same release.
- The hub verifies Sapling Groth16 proofs and signatures in the proven lane,
  next to the Halo2 path. A transaction whose only shielded bundle is Sapling
  must have one or more Sapling spends to get a proven slot.
- The hub refuses a submission that reuses a mined Sapling nullifier. It reads
  the Sapling nullifiers from NU6.3 to the tip with the Orchard ones, and
  backfills them from Sapling activation to NU6.3 once per indexer.
- The unverified lane's share of a flush grows from 32 to 64 units, and the
  proven and transparent lanes' share drops from 248 to 216. The shim passes
  a Sapling transaction through when its cost is over its hub lane's share.
  Such a transaction can never leave the hub queue.
- After a restart, Sapling candidates wait in the unverified lane until the
  Sapling backfill completes. The mainnet backfill time is still to be
  measured.
- The hub and the shim use hybrid post-quantum key exchange (X25519MLKEM768)
  first, and TLS 1.3 only, on every rustls config in their code. This
  includes the shim's ACME client. The TLS-ALPN-01 challenge responder comes
  from `rustls-acme`, and in the mixnet build it also accepts TLS 1.2, because
  `nym` turns on `tls12`. The provider is `aws-lc-rs` instead of `ring`. TLS
  1.2-only indexers and wallets now fail to connect. Our client configs
  disable TLS session resumption, so one classical handshake does not change
  the offer of the next. The shim's ACME account key and certificate key
  (`rcgen`) now come from `aws-lc` instead of `ring`. `nym-sdk`'s
  `reqwest 0.13` clients now use the `aws-lc-rs` process default.
- New `/nym-status` fields: `indexer_tls_probe_group` (hub) and
  `backend_tls_probe_group` (shim). Each holds the key exchange group of the
  latest probe of the peer: `null`, `"X25519MLKEM768"` or `"classical"`, or
  `"plaintext"` when the hop has no TLS. A
  probe runs at startup, then at a random time from 60 s to 180 s after the
  last one.
- The hub keeps one verified entry per note. The hub refuses a transaction
  with proofs to verify if it spends an Orchard, Ironwood or Sapling note of
  a verified entry. The rule covers entries that the hub holds and entries
  that it relays. The refusal is `rejected`, and on the mixnet wire it has the code of
  `queue_full`. Each re-proof of a note has a new bundle key. Before this
  change, it was possible to fill proven slots with copies of one note, at
  the cost of one proof per copy. A burn releases the note. The rule holds at
  each hub, and another hub can hold another copy.

### Fixed

- Hub and shim deploys get their TLS certificate again. Since its 2026-10-20
  release, Caution enforces each egress rule, with no implicit DNS or ACME
  exception. Both manifests opened egress to the indexer only. Thus a v0.1.1
  hub booted with no certificate, and every handshake failed. Both manifests
  now open egress to the parent DNS relay (`10.0.100.1:53`, UDP and TCP), and
  to TCP 443 at every address for the certificate authority. Containment on
  443 is a property of the code, and the manifests and docs say so. Operators
  who assembled with v0.1.1 must re-assemble and redeploy.
- The hub publishes at most 24 transactions of a flush at once, down from 64.
  Zinder v0.33.2 receives 32 requests at once and evicts an older request
  with `UNAVAILABLE` when a new connection arrives at a full pool. Each hub
  call is a connection of its own. At 64, the hub put evicted members back
  for the next flush, apart from their batch: on regtest, up to 25 of a
  112-member batch. At 32, no member was evicted. The 8 slots below the pool
  are for the hub's own lookups and other wallets during a flush. Each
  endpoint has a window of its own, so a hung endpoint delays only its own
  calls. With one shared window, a hung endpoint held each window for the
  10 s call timeout. A healthy endpoint then received a 112-member batch over
  about 40 s, across blocks.

## v0.1.1 - 2026-12-04

### Changed

- The hub's first read of the Orchard nullifiers since NU6.3 is about 3.5
  times faster. It now reads 5 000 blocks per `GetBlockRangeNullifiers` call,
  up from 1 000. The hub dials a new connection for each call, so the number
  of calls set the time. Against an indexer 50 ms away, the read took 53 s
  before and 15 s after. The largest response, the 5 000 blocks right after
  NU6.3 activation, is 3.1 MB, inside the 4 MiB body limit.
- The hub schedule follows the 25-second blocks of NU7 and keeps its
  pre-NU7 wall-clock times. The flush interval is 60 blocks (about 25
  minutes), the mining margin 12, the delivery lag allowance 18 and the
  holdoff 22. The supported wallet expiry is 120 blocks, the ZIP 218
  default from NU7 (`NU7_DEFAULT_TX_EXPIRY_DELTA`). Wallets must stamp an
  expiry of 120 blocks or more. Operators set a stop grace period of at
  least 15 minutes.
- The project's name is now zero-indexer in the docs, the workflow file names
  and the `PROVENANCE` file. The old name, zeronym, is still in dated records
  and earlier entries here.

### Fixed

- The shim's `assemble-caution.sh` sets `ZIS_REQUIRE_DIVERSION = "true"`
  whenever `--hub` or `--hub-nym` is set. Auditors check for this setting in
  step 4 of the auditor procedure. Shims assembled from earlier commits fail
  that step. A hub shim's PCR0 and PCR1 change on re-assembly. To pass step 4,
  re-assemble and redeploy. Then push and tag the new commit at the
  `--app-source` URL.
- The shim answers not found when a hub's transaction has bytes after its end.
  A mixnet send of such bytes gets an empty txid, as on the HTTP path.
- The hub refuses a burned proof that is still in flight as `Rejected`. Before,
  it answered `Duplicate` until the flight ended.
- The hub judges its nullifier views at the observed chain tip.
- The shim bounds its `/attestation` relay to bootproofd. The listener runs at
  most 16 relays at once, and a request over that limit gets 503. A request
  body is at most 64 KiB (413 above it) and arrives inside 30 s (408 after it).
  It draws on the shared 256 MiB budget for request bodies, and a full budget
  gives 503. The dial has 5 s and the response head has 30 s (504 after
  either). A failed relay gets 502, where it got HTTP 200 with
  `grpc-status: 14` before. A body that fails mid-read gets 400. A method
  other than GET or POST gets 405, and a
  gRPC content type gets 415. A bootproofd connection lives at most 60 s,
  response body included. The relay now buffers each
  request body before it dials. It sends the exact `Content-Length` of each
  non-empty body, so a body that arrives with no length reaches bootproofd
  complete.

## v0.1.0 - 2026-11-20

### Security

- The shim, hub and probe take `webpki-roots` 1.0.10 and
  `rustls-webpki` 0.103.16 for the eMudhra intermediate CA key compromise
  disclosed 2026-10-20. `webpki-roots` drops the emSign ECC Root CA - G3 root,
  and `rustls-webpki` rejects any chain through the eight compromised
  intermediates' public keys. Both hops build their trust store from the
  bundled roots. Thus, until now, a certificate forged with those keys for a
  hub or backend hostname passed verification. `webpki-root-certs` moves to
  1.0.10 as well. The mixnet-driver build also links nym-sdk's `rustls` 0.21
  stack, whose `webpki-roots` 0.24 and 0.25 got no fix: `vendor/` carries
  both with emSign ECC Root CA - G3 and AAA Certificate Services removed,
  bound through `[patch.crates-io]`. That stack's reqwest 0.11 also reads the
  system bundle. Thus the shim and hub images drop emSign ECC Root CA - G3
  from the pinned StageX `ca-certificates.crt`.
- It was possible for one indexer to steer the hub's batcher through the
  chain tip it reports. A jump past the next flush boundary flushed the queue
  on demand. A tip oscillating inside the reorg allowance froze the cadence.
  A height near `u32::MAX` refused every expiring migration until restart.
  Only a new high now counts as the tip advancing. The reported height is
  range-checked. On mainnet, each answer must sit between a compiled anchor
  height and a clock-driven ceiling. It must also climb at a rate the chain
  can plausibly reach. Then the hub takes the highest. One operator running
  every indexer keeps a bounded lever, listed in the hub's `OPERATORS.md`.
  Reported by [@ouicate](https://github.com/ouicate).
- The shim forwarded the second transaction of a TEX payment to
  the operator. Paying a ZIP 320 (TEX) address from shielded funds takes two
  transactions, and the second spends the first's single-use transparent
  output. When the first touched Orchard, the shim diverted it. The second
  has transparent parts only, so it reached the operator's indexer. Its
  prevout named the diverted transaction's txid and tied it to the wallet's
  connection, broadcast-only mode included. The classifier now also diverts
  every transaction that spends a transparent output and has transparent parts
  only. Every such send now waits for a hub batch, including TEX payments
  funded from Ironwood. A transparent spend that also carries a Sapling or
  Ironwood bundle still forwards; `ENDPOINTS.md` lists that residual. Reported
  by [@ouicate](https://github.com/ouicate).
- The README listed source-IP protection as volume-independent.
  That holds against the hub and the peer-to-peer network. Against the
  operator and the wallet's ISP, it is batching anonymity. Both see each
  wallet's upload. The operator also sees the `SendTransaction` missing from
  its indexer. On the clearnet hop, the shim's fresh 64 KiB dial to the hub
  inside the wallet's request is also visible. At today's batch size of one,
  the next flush names the transaction. In a larger flush the set is the
  transactions that match in size, shape, anchor and expiry. The README and
  both operator guides now state this link and which marker Nym's cover
  traffic removes, and `guards.sh` keeps the claim from returning. Reported by
  [@ouicate](https://github.com/ouicate).
- One free burst of junk held the hub's queue for hours.
  Unparseable bytes enter the queue with no expiry, and 1024 of them (64 KiB)
  fill its entry cap. A node answers such bytes with `-22`, the deserialization
  error, and the hub retried that answer. Thus each junk entry went back into
  the queue for 8 more flushes (about 3.3 hours) and reached every indexer 9
  times. The hub now reads that answer as a rejection, in two forms: the `-22`
  that lightwalletd relays, and zaino's `malformed transaction` rejection
  inside a gRPC INTERNAL. For this, the hub now percent-decodes
  `grpc-message`. A burst now lasts one flush window. Any submitter can still
  fill the cap for that window. Reported by
  [@ouicate](https://github.com/ouicate).
- The auditor procedure left the hub hop unchecked. A clearnet
  shim authenticates its hub by the certificate name alone. Thus an auditor
  must tie the shim's measured hub address to an attested hub, and the four
  component guides stopped at `caution verify`. `README.md` now holds
  the full procedure in five steps, with a new parameter check (hub address,
  Nym addresses, hub indexers, `ZIS_DIAG`). Every guide links to it. The
  README now states that the attestation covers an auditor's own connection,
  and that wallets check certificates against the public CAs only. It names
  Caution's in-enclave Caddy as trusted. It also notes that Nym mode encrypts
  each frame to the hub's in-enclave key. The hub deploy guide used one
  indexer as both a shim backend and the hub's lookup indexer. That setup
  hands that indexer every txid that misses the hub's queue. Guard M14 now
  compares addresses and certificate names across `deploy.env.example` and
  every assemble example in the docs. Reported by
  [@ouicate](https://github.com/ouicate).
- A clearnet shim read every `404` from the hub's lookup path as
  "no such transaction" and told the wallet gRPC `NOT_FOUND`. A hub with that
  path closed, a proxy, or any other server at the hub's address answers `404`
  for a path it lacks. Thus the wallet heard that every txid, mined ones
  included, was gone. Only a `404` with the hub's `transaction not found` body
  now means absence; any other `404` fails closed as `UNAVAILABLE`, as the
  mixnet path already did.
- Every hub served its clearnet lookup route, `POST /transaction`,
  to anyone. Thus it was possible for anyone with a candidate txid to ask if
  it sat in the queue. A Nym shim looks up over the mixnet, so on a Nym hub
  the route served only strangers. It now closes with the clearnet submit
  path, behind `ZIH_HTTP_SUBMIT`. A clearnet pair keeps it, and the mixnet
  lookup still answers the same question; `README.md` lists that residual.
  Deploy clearnet shims with the strict lookup `404` (above) before this hub:
  an older shim reads the closed route's `404` as "no such transaction".
  Reported by [@ouicate](https://github.com/ouicate).
- Junk now costs a Halo2 proof to put in front of a migration.
  The hub verifies the Orchard and Ironwood proofs and signatures of every
  submission that touches Orchard. It uses the NU6.3 key that it builds at
  boot, and refuses a submission that fails. The entry cap splits into lanes:
  896 entries for verified transactions, 112 for transparent-only spends, 16
  for what the hub cannot verify (unparseable bytes, an unknown circuit era,
  an Orchard transaction with transparent inputs). Free junk fills only its
  own lane, and a TEX second leg rides in the verified lane when the hub
  holds its parent. One proof buys one entry: re-signing it collapses to the
  held entry, and a proof the network rejected, or already mined, is refused
  for the life of the process. About 9 ms of CPU per migration on the
  enclave's four cores, three checks at a time. Reported by
  [@ouicate](https://github.com/ouicate).
- A copy of a mined Orchard transaction filled the hub's queue for
  free, because its proofs verify. About 1,740 such transactions were still
  unexpired at the tip on 2026-10-28, since a ZIP 318 migration expires 30 to
  60 days out. The hub now reads the Orchard nullifiers that each indexer
  reports mined since NU6.3 (`GetBlockRangeNullifiers`, 251,421 on
  2026-10-29, about a minute from cold). It updates them every 30 seconds,
  and refuses a transaction whose nullifier every indexer reports.
  Unanimity, so one lying indexer cannot block a wallet's resend; an indexer
  that is down lets copies through to the burn set. Reported by
  [@ouicate](https://github.com/ouicate).
- The hub took any number of inbound connections. Each one holds
  a descriptor for its whole life. One request every 29 seconds keeps it
  open, because hyper re-arms its 30-second header timeout on every
  keep-alive request. Enough of them took every descriptor, and the flush's
  publish dials then failed: each migration a wallet had already been told
  was sent requeued until the hub dropped it, and admission refused new ones
  as `TipStale`. The hub now holds at most 256 inbound connections, the
  shim's bound, and closes any over it. The mixnet listener sits outside the
  bound. Reported by [@ouicate](https://github.com/ouicate).
- It was possible for one HTTP/2 connection to make the shim buffer about
  800 MiB. The shim bounded connections (256) and each `SendTransaction` body
  (4 MiB for 30 seconds). But hyper serves 200 streams on each connection,
  so three connections passed the 2048 MB enclave. An out-of-memory kill
  loses every migration acknowledged but not yet sent. Request bodies now
  share one 256 MiB budget across every connection and stream. A body is
  charged as its bytes arrive, again for its decoded copy before decoding,
  and for its trailers. A request over the budget gets `UNAVAILABLE`, and a
  wallet retries it. Each chunk is copied into one buffer on arrival, because
  an h2 chunk kept its whole read buffer alive. Reported by
  [@ouicate](https://github.com/ouicate).
- A forwarded `SendTransaction` body returned its share of the
  shim's budget when the handler returned. At that point, all of its bytes
  can still be in h2. An upstream can answer and then keep its
  flow-control window shut and the stream open. Such an upstream held up to
  4 MiB per request outside the 256 MiB budget. The forwarded bytes now own
  their charge, so it is returned only when h2 drops them: once the upstream
  has taken them, or the stream or connection has ended. Found in review of
  the fix above. Reported by [@ouicate](https://github.com/ouicate).
- A wallet that never read its responses made the shim hold the
  indexer's data. That was 8 MiB for each wallet connection, so 2 GiB across
  the maximum of 256 connections: the whole 2048 MB enclave. A wallet that
  stopped reading its socket made hyper queue 400 KiB on each of 200 streams,
  about 80 MB for each connection. The indexer leg's HTTP/2 window is now
  1 MiB per connection and 256 KiB per stream. The shim queues at most
  16 KiB per stream (about 32 KiB with the frame hyper holds). A connection
  carries at most 32 streams. A connection now holds at most 2 MiB, so 256
  connections hold 512 MiB. With the 256 MiB budget for buffered request
  bodies, the total is 768 MiB. The shim serves 8,192 streams at once. The
  cost is `GetBlockRange` throughput. At a 30 ms round trip to the indexer,
  one stream measured 6 MiB/s (was 48 MiB/s). Four streams on one
  connection measured 22 MiB/s together (was 148 MiB/s). The wallet leg's
  request windows are unchanged. Found while verifying an external report on
  the shim's request buffering.

### Changed

- The shim serves gRPC-web (`application/grpc-web+proto` and
  `grpc-web-text`) beside plain gRPC on the same port, so browser and
  extension wallets can use it. Translation happens before routing, so a
  gRPC-web `SendTransaction` is classified and diverted like any other. The
  shim answers the CORS preflight. The shim strips `Origin` and `Referer`
  before the indexer.
- The shim gains a broadcast-only mode (`--broadcast-only` /
  `ZIS_BROADCAST_ONLY`, off by default). In this mode, only `SendTransaction`
  and `GetTransaction` are relayed. The shim answers every other gRPC method
  with `UNIMPLEMENTED`, and the method does not reach the indexer.
- When the boundary of the flush epoch the cadence last recorded is above the
  observed tip, the hub judges admission at that boundary. Thus the hub no
  longer accepts an entry that counts on a flush that was already spent. That
  occurred after a tip dip, or after the free-running clock ran ahead of a
  stale tip.
- The hub treats an indexer lookup answer with no transaction body as a
  failure of that endpoint. Thus the hub no longer serves it as "found,
  height 0, no bytes". That reply is reserved for a transaction the hub
  itself is holding.
- The hub must have `--network` / `ZIH_NETWORK` (`mainnet`, `testnet` or
  `regtest`). Mainnet turns on the tip guard and refuses to start with a clock
  before the compiled anchor. `assemble-caution.sh` takes `--network`, and
  `deploy.sh` reads `NETWORK`.
- The hub's `OPERATORS.md` and `README.md` document a known gap. Any
  submitter can fill the hub's queue for free, since 1024 junk payloads of 64
  bytes fill its entry cap. Over the mixnet, each refusal while it is full is
  silent. Unparseable junk holds the queue for one flush window; forged
  parseable junk is retried and holds it for up to nine. `OPERATORS.md` also
  corrects two stale claims: a hub restart makes every shim lose its diverts
  silently, and the 1024-entry cap binds before the 64 MiB byte budget.
  Reported by [@ouicate](https://github.com/ouicate).
- The shim and hub parse NU7 transactions. They move to `zebra-chain` 15.
  Before this, every transaction since NU7 failed to parse. Thus the shim
  diverted all of them, and it was not possible for the hub to verify any.
- The hub's tip guard expects NU7's 25-second blocks, anchored at the
  activation block. It expected 75 seconds before, so it dropped the honest
  tip within about half an hour of NU7 and then refused every send as
  `tip_stale`.
- The hub calls its tip stale after 12 target block times, 5 minutes at 25 s.
  It was 15 minutes. That is 36 blocks now, and a stall that long holds the
  cadence back for more than a flush interval. An honest gap that long comes
  about once in 47 days, and the hub refuses submissions until the next
  block.
- A shim with a hub refuses a V1 to V4 transparent-only spend with a
  `SendResponse` error. ZIP 2003 retired V4 at NU7. Thus the hub held such a
  transaction for a flush window and then had to drop it. By then, the wallet
  had been told it was sent.
- The hub's `/healthz` follows its chain tip. It answers `503` for as long as
  the hub refuses sends as `tip_stale`: until the tip warm-up ends, and
  whenever the tip is stale. It answered `200 ok` through NU7 while it refused
  everything.
- When a hub hands back a transaction on a consensus branch unknown to the
  shim's build, the shim answers `503` on `/healthz` from then on. That is
  what a shim built before a network upgrade sees, and until now only a log
  line said so. Nothing a wallet sends can set it.
- A shim with a hub refuses a V5 or V6 transaction on a consensus branch its
  build does not know, with a `SendResponse` error. It used to divert it like
  any other bytes it cannot parse. With that rule, a shim built before a
  network upgrade also diverts ordinary payments, into a hub lane that holds
  16 a flush window. Other bytes it cannot parse are handled as before. The
  per-send log line says `diverted_in_production=false` for it, and for a
  retired format that is refused.
- The hub budgets each flush by ZIP 218 shielded cost. From NU7 a block holds
  330 units, and a flush carries at most 280: 248 for the proven and
  transparent lanes, and 32 for the unverified lane. Admission answers
  `queue_full` when a transaction takes its lane over that budget. After
  each relay, the hub holds the queue until the tip clears the reorg allowance
  and the mining margin. Set the hub's stop grace period to at least 10
  minutes, because the final flush on shutdown waits for that hold.

### CI

- `zeronym-latest-blocks` runs daily. It reads 40 recent mainnet and testnet
  blocks through a shim and fails if the `zebra-chain` the shim pins cannot
  parse a transaction in them. NU7 was live on testnet for 32 days before it
  broke parsing here on mainnet, and nothing was looking.
- `zeronym-hub-indexers` runs daily. It runs `hub/tests/live_chain.rs`
  against two mainnet indexers, a lightwalletd and a ztreamer on a Zakura node.
  The hub's tests on each push use a mock indexer, so this run is where a
  change in an indexer's replies shows. `zeronym-latest-blocks` also reads
  mainnet through the ztreamer.
