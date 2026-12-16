# CompactTxStreamer endpoint classification

This file lists how the shim handles each gRPC method and each of its own
paths. It has two parts:

- The behaviour that the code has at this time, in `src/proxy.rs` (`route_for`,
  `handle`), `src/intercept.rs` and `src/classify.rs`.
- The planned INTERCEPT design. It is not built.

`THREAT-MODEL.md` owns what is and is not protected.

## The one distinction that matters

A method leaks a migration in one of two ways:

- **By argument.** The request names the migration: its txid, an address it
  touches, its confirmation height, or a prevout that spends one of its outputs.
  The operator reads the reference directly. The shim can recognise and route
  these requests. A `SendTransaction` that spends a migration's output is
  diverted by its shape (the transparent-only arm).
- **By timing or pattern.** The request names nothing, but the time or the
  pattern of the calls during a pending migration correlates. The shim cannot
  fix this by reading one request. Only routing of whole method classes closes
  it. Otherwise it is a residual.

The first is a recognition-and-route table. The second is a choice of routing
breadth, and the threat model must state it.

## Handling classes

- **FORWARD.** Send to the operator's indexer unchanged.
- **DIVERT.** Send to the hub, over clearnet HTTP (`--hub`) or the Nym mixnet
  (`--hub-nym`). The operator's indexer gets no connection.
- **REFUSE.** Answer the wallet with an error. Neither the operator nor the
  hub gets the request.
- **INTERCEPT** (planned, not built). Answer from the project indexer.

On every forwarded request the shim removes `Host` and these client-address
headers: `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto`,
`X-Forwarded-Port`, `X-Real-IP`, `Forwarded`, `Via`, `Origin` and `Referer`. On
every response from the indexer, the shim rewrites `grpc-accept-encoding` to
`identity`. Thus a wallet does not compress `SendTransaction` bodies.

## Built: the methods

`route_for` reads the request path only. The HTTP method has no effect. A path
whose last segment spells `sendtransaction` in a different case, or with
trailing slashes, goes to the `SendTransaction` handler too.

| method | with a hub (`--hub` or `--hub-nym`) | with no hub (forward-only) |
|---|---|---|
| `SendTransaction` | Classify, then DIVERT, REFUSE or FORWARD. See below. | Classify, log, FORWARD. |
| `GetTransaction` | Answer from the hub. The operator's indexer gets no connection. See below. | FORWARD, unbuffered. |
| The other 18 methods | FORWARD. | FORWARD. |

The other 18 methods are `GetLatestBlock`, `GetBlock`, `GetBlockNullifiers`,
`GetBlockRange`, `GetBlockRangeNullifiers`, `GetTaddressTxids`,
`GetTaddressTransactions`, `GetTaddressBalance`, `GetTaddressBalanceStream`,
`GetMempoolTx`, `GetMempoolStream`, `GetTreeState`, `GetLatestTreeState`,
`GetSubtreeRoots`, `GetAddressUtxos`, `GetAddressUtxosStream`, `GetLightdInfo`
and `Ping`. Unknown methods and other services are forwarded too.

### `SendTransaction`

The shim strips the 5-byte gRPC prefix, decodes `RawTransaction`, and runs
`classify()` on its `data`. The classifier marks a transaction if one of these
is true:

- It has an Orchard bundle (`is_orchard_touching`).
- It has Sapling data and fits its hub lane in one flush
  (`is_divertible_sapling`). The proven lane has 216 units of ZIP 218 cost, the
  unverified lane 64.
- It spends a transparent output, legacy or post-quantum, has transparent
  parts only, and fits the hub frame, `MAX_NYM_TX_BYTES`
  (`is_divertible_transparent`). This is the second leg of a ZIP 320 (TEX)
  payment, whose prevout names the first leg.

Ironwood-only, Sprout and coinbase transactions are not marked. A Sapling
transaction too large for its lane is not marked, and neither is a
transparent-only spend too large for the frame. `README.md` gives the
rationale for each arm.

| condition | with a hub | with no hub |
|---|---|---|
| Marked | DIVERT | FORWARD |
| Marked, and version V1 to V4 | REFUSE: `SendResponse` with `error_code` -1 | FORWARD |
| A consensus branch this build does not know | REFUSE: `SendResponse` with `error_code` -1 | FORWARD |
| Other bytes that do not parse as one transaction, a transaction followed by more bytes included | REFUSE: `SendResponse` with `error_code` -1 | FORWARD |
| Body cannot be unwrapped: frame under 5 bytes, compression flag set, `grpc-encoding` other than `identity`, declared length over or under the body, `RawTransaction` does not decode | REFUSE: UNAVAILABLE (14) | FORWARD |
| Empty `data` | REFUSE: INVALID_ARGUMENT (3) | FORWARD |
| Too large for the hub frame | REFUSE: RESOURCE_EXHAUSTED (8) | FORWARD |
| Hub unreachable | REFUSE: UNAVAILABLE (14) | not applicable |
| Not marked | FORWARD | FORWARD |

These refusals apply in both modes:

| condition | answer |
|---|---|
| Body over 4 MiB (`MAX_SEND_TX_BYTES`) | RESOURCE_EXHAUSTED (8) |
| The client's body stream fails | CANCELLED (1) |
| Body read takes more than 30 s (`BODY_READ_TIMEOUT`) | DEADLINE_EXCEEDED (4) |
| The shared 256 MiB request-body budget is spent | UNAVAILABLE (14) |

After a divert, the wallet gets a `SendResponse`. On acceptance, `error_code` is
0 and `error_message` is the txid, as lightwalletd answers. On a hub refusal,
`error_code` is -1 and `error_message` is the hub's reason. Over Nym, the shim
answers when the frame is dispatched, with a txid that it computes locally.

### `GetTransaction` with a hub

The shim keeps no record of what it diverted. Thus it sends every
`GetTransaction` to the hub.

| condition | answer |
|---|---|
| `TxFilter` body over 1 KiB, or the client's body stream fails | CANCELLED (1) |
| Body read takes more than 30 s | DEADLINE_EXCEEDED (4) |
| The shared request-body budget is spent | UNAVAILABLE (14) |
| Compressed, not one identity-coded frame, or does not decode | INVALID_ARGUMENT (3) |
| `hash` is empty, or its length is not 32 bytes | INVALID_ARGUMENT (3) |
| Hub has the transaction in its queue | `RawTransaction` with no bytes and `height` 0 |
| Hub returns bytes whose txid matches the query | `RawTransaction` with the bytes and height |
| Hub returns bytes whose txid does not match | NOT_FOUND (5) |
| Hub does not know the txid | NOT_FOUND (5) |
| Hub unreachable | UNAVAILABLE (14) |

The txid match accepts both byte orders of the queried hash. Bytes on a
consensus branch this build does not know also get NOT_FOUND, and `/healthz`
then answers 503.

## Built: the shim's own paths

| path | handling |
|---|---|
| `/healthz` | Answered locally. 200 `ok`. 503 when a configured mixnet client is not connected, or when the hub returned a transaction on an unknown consensus branch. |
| `/nym-status` | Answered locally, as JSON. `diversion_configured` is `true` with a hub, and `diversion_transport` is `"clearnet"`, `"nym"` or `null` (forward-only). Both are configuration, set at startup. |
| `/nym-diag` | Answered locally, as JSON, when `ZIS_DIAG=true`. Otherwise forwarded, as an unknown path is. |
| `/.well-known/caution/health` | Answered locally with 200 when `ZIS_CAUTION_ATTESTATION=true` (the default). Otherwise forwarded. |
| `/attestation` | Relayed to bootproofd at `ZIS_CAUTION_BOOTPROOFD_ADDR` (default `127.0.0.1:49502`) when `ZIS_CAUTION_ATTESTATION=true`. Otherwise forwarded. |

The `/attestation` relay answers with HTTP status codes:

- 405 for a method other than `GET` or `POST`.
- 415 for a gRPC content type.
- 413 for a body over 64 KiB.
- 400 when the client's body stream fails.
- 408 for a body read over 30 s.
- 503 when the shared body budget is spent, or when 16 relays are in flight.
- 504 when bootproofd misses a deadline.
- 502 when the relay fails.

## Wire dialects

Every method is reachable as plain gRPC or as gRPC-web (binary or
`grpc-web-text`), on the same port. The shim translates gRPC-web to gRPC before
`route_for`, so each class applies the same way in both dialects. The indexer
gets gRPC only. The shim answers the CORS preflight itself.

gRPC-web over the browser `fetch` API carries unary and server-streaming calls
only. Thus a browser wallet uses the unary `GetTaddressBalance`, because it
cannot call `GetTaddressBalanceStream`, the one client-streaming method. The
shim relays a client stream unchanged.

### Broadcast-only mode

With `--broadcast-only true` (`ZIS_BROADCAST_ONLY=true`, off by default), the
shim relays only `SendTransaction` and `GetTransaction`, with the handling
above. The shim answers every other method, in any service, with
`UNIMPLEMENTED` (gRPC status 12), and the indexer gets no connection. A path
that only spells `sendtransaction` is also refused. Over gRPC-web the status
is in the response headers.

The shim's own paths stay as above, with two exceptions. The Caution paths get
`UNIMPLEMENTED` when the relay is off, and `/nym-diag` gets `UNIMPLEMENTED`
when `ZIS_DIAG` is off.

## Planned: INTERCEPT to the project indexer

None of this section is built. At this time the shim forwards all of these
methods to the operator.

**Decision (2026-08-05).** The project runs a full lightwalletd or Zaino beside
the hub, outside the enclave. The shim sends the INTERCEPT queries to it over
Nym. This indexer has the full chain, so it answers in full: the history of a
reused address, any block, tree state, and a real confirmation.

The project indexer is not attested. Its position in the trust model is as
follows:

- The operator does not see these queries. They leave the shim over Nym.
- The project indexer operator sees the query content (address, txid). Nym
  hides the source IP. The hub has the same posture for migration content.
- The enclave (migration content) and the project indexer (queries) are
  separate services. If they share state, the project can join a migration to
  its follow-up queries.

Each INTERCEPT is conditional. The shim forwards ordinary arguments to the
operator. It routes a query to the project indexer only when the argument
refers to a diverted migration.

| method | flip predicate | leak if forwarded to the operator |
|---|---|---|
| `GetTransaction` | `TxFilter` refers to a diverted txid, by `hash` or by `block{height}+index`. | The wallet's IP asks for migration T when it checks confirmation. (Built today in a different form: with a hub, every `GetTransaction` goes to the hub.) |
| `GetTaddressTransactions`, `GetTaddressTxids` | The queried address is in `TaintedAddrs`. | The query names the migration's transparent leg. The operator joins the IP to the batched transaction after publication. |
| `GetAddressUtxos`, `GetAddressUtxosStream` | The queried address is in `TaintedAddrs`. | The wallet polls the deshield destination for the new UTXO. |
| `GetTaddressBalance`, `GetTaddressBalanceStream` | An address in the list is in `TaintedAddrs`. Split a mixed list: tainted addresses go to the project indexer, clean ones to the operator. | A balance poll before and after the flush gives the exact deshielded amount. |
| `GetMempoolTx` | An `exclude_txid_suffixes` entry matches the end of a diverted txid. Remove that entry and forward the rest. | After the hub broadcasts, a matching suffix shows that the IP already has T. |
| `GetMempoolStream` | The argument is `Empty`. Forward the stream, but supply the diverted migration from the project indexer and remove the operator's copy. | The operator sees the wallet react to its own migration. |
| `GetLatestTreeState` | All callers. Serve one shared tree state on a fixed cadence. | The tree state gives the Orchard anchor, and the anchor is public in the published transaction. A shared anchor removes the per-wallet link. |

**Planned guard on the block and tree methods.** Let H be a diverted
confirmation height for this session. A lone `GetBlock(H)`, a narrow
`GetBlockRange` around H, or `GetTreeState(H)` isolates the wallet's interest
in one block. The shim sends this isolating request to the project indexer. It
refuses the request when the project indexer is unreachable. A wide sync range
forwards unchanged.

State that the shim must keep for this design, all in RAM:

- `DivertedMigrations`: the txid, the raw bytes (a fallback before
  publication), and the hub's `Confirmed{txid, height}`.
- `TaintedAddrs`: address to migration txid, from the transaction's
  transparent outputs and inputs, parsed at divert time.
- `DivertedHeights` and `PendingMigration`, per session, from hub `Confirmed`.

This state conflicts with the stateless shim that is built at this time.

## Residual leaks

`THREAT-MODEL.md` owns these. This list gives the endpoint view only.

- **Transparent-address queries.** The shim forwards them, so the operator can
  recover a diverted transaction's txid and value.
- **A shielded transaction that spends a migration's transparent output.** Such
  a spend forwards when its only shielded bundle is Ironwood. Example: a wallet
  deshields Orchard to its own t-address, then auto-shields that output into
  Ironwood. The second transaction forwards, and its prevout names the
  migration. The stateless shim does not have the parent.
- **Tip-poll and first-fetch timing.** The `GetLatestBlock` and `GetLightdInfo`
  cadence can increase while a migration is pending. A wallet can call
  `GetSubtreeRoots` for the first time after its first Orchard note. The
  operator sees both.
- **Fresh-address pre-announcement.** A wallet that queries a new deshield
  destination before confirmation leaks the address and the send time. This is
  a wallet requirement.
- **The project indexer sees query content** (after INTERCEPT is built). This is
  a gain against the operator only while the enclave and the indexer stay
  separate.
- **Batch size.** The migrant's cover is the flush's batch size. A flush of one
  gives no cover. See `hub/REVIEW.md`.

## Open decisions for humans

- **Precise routing or broad routing.** Precise routing sends only the queries
  that the shim recognises to the project indexer. It keeps the drop-in model
  and the load low, but reused-address recognition is incomplete. Broad routing
  sends every query of the sensitive methods to the project indexer. It closes
  the recognition gap and the timing tells, at more project cost. At the far
  end, the operator serves only block sync.
- **Project-side correlation.** The enclave sees the migration and the project
  indexer sees the follow-up query, close in time. Decide if the separation of
  the two services is enforced or only intended.
- **Deprecated methods** (`GetBlockNullifiers`, `GetBlockRangeNullifiers`,
  `GetTaddressTxids`). Find out if each backend routes them. Then guard and
  route them, or block them at the shim.
- **Tunable predicates.** The narrow-range threshold and the retain window need
  sign-off in the threat-model review before the build.
