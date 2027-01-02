# zero-indexer-shim (ZIS)

The shim is a reverse proxy that an operator puts in front of an existing
light-wallet indexer (lightwalletd or Zaino). It forwards each
`CompactTxStreamer` request to the backing indexer unchanged, streams and gRPC
trailers included. Eight methods are different:

- `SendTransaction`: the shim decodes the body and classifies it with the real
  `zebra-chain` parser. With a hub configured, it diverts a marked transaction
  to the hub.
- `GetTransaction`: with a hub configured, the hub answers every call.
- The six transparent-address methods (`GetTaddressTxids`,
  `GetTaddressTransactions`, `GetTaddressBalance`, `GetTaddressBalanceStream`,
  `GetAddressUtxos` and `GetAddressUtxosStream`): with a clearnet hub, the hub
  answers them. A Nym shim refuses them.

[`ENDPOINTS.md`](ENDPOINTS.md) owns the handling of each method and path. The
design and its limits are in [`README.md`](../README.md).
[`THREAT-MODEL.md`](../THREAT-MODEL.md) owns what is and is not protected.

## Scope

- **Two modes.** With `--hub` (clearnet HTTP) or `--hub-nym` (the Nym
  mixnet), the shim diverts. With no hub and `--require-diversion false`, it is
  forward-only: it classifies, logs, and forwards every verdict. Since 0.4.0
  `--require-diversion` defaults to `true`, so a shim with no hub transport
  refuses to start unless forward-only is asked for.
- **Refusals in every mode.** A `SendTransaction` body that the shim cannot
  buffer is never forwarded: over 4 MiB, a failed client stream, a read over
  30 s, or a spent body budget. Bytes that the shim cannot read cannot be
  replayed byte for byte
  (`an_oversized_send_transaction_is_refused_and_never_forwarded`).
- **No STEVE.** The sealed-transport layer is out of scope.
- **TLS.** Each hop is optional TLS. `--tls-domain` terminates wallet TLS with
  an ACME certificate (`src/tls.rs`). `--backend-tls` and `--hub-tls` start
  TLS to the indexer and the hub. On Caution the in-enclave Caddy terminates
  wallet TLS, and the shim serves h2c. Over h2c, `curl http://...` looks
  broken. `grpcurl -plaintext` and tonic channels work, because gRPC uses
  HTTP/2 prior knowledge.
- **Enclave.** The shim runs as an attested AWS Nitro enclave on Caution
  (`deploy/caution/`). [`AUDITING.md`](../AUDITING.md) owns the procedure that
  matches the enclave to the source.
- **One upstream connection per client connection.** The shim dials the
  backing indexer on the first request that must go there. Thus a diverted
  migration opens no connection to the operator. The shim dials again after
  the indexer restarts
  (`the_shim_redials_after_the_backing_indexer_restarts`). Without the redial,
  a wallet gets UNAVAILABLE on a healthy connection, and its reconnect logic
  does not start.

## The classifier

`src/classify.rs` is the highest-stakes file. It is a pure, total function of
the raw transaction bytes: no I/O, no state, no config.

```text
is_orchard_touching(tx)       := tx has at least one Orchard action
is_divertible_sapling(tx)     := tx has Sapling data and fits its hub lane
                                 in one flush
is_transparent_only_spend(tx) := tx spends a transparent output, legacy
                                 or post-quantum, and has transparent
                                 parts only
is_divertible_transparent(tx) := is_transparent_only_spend(tx) and tx fits
                                 the hub frame (MAX_NYM_TX_BYTES)
divert(tx) := is_orchard_touching(tx)
           || is_divertible_sapling(tx)
           || is_divertible_transparent(tx)
```

There is no version guard, no destination check, no amount and no sign. The
Orchard arm detects Orchard activity by presence. This is Zooko's ruling:

> Any transaction that has any Orchard actions in it is (a) potentially
> security-sensitive, because it could leak information the user did not want to
> disclose, and (b) probably time-insensitive, because people and their tools are
> already used to the idea that doing anything with Orchard funds might take
> longer than normal. So a nice safe default would be: if there are any Orchard
> transactions in here we divert them to the batching system for added
> security/privacy, regardless of whether `orchard_value_balance` is >= the fee,
> == the fee, or is 0.

Both halves of the rationale keep the rule from growing:

- **Security-sensitive.** NU6.3 closes Orchard to new value. A
  transaction-level rule forbids value that enters the pool, so `orchard_vb >= 0`
  for every transaction after activation. Thus a holder of Orchard notes has
  held them since before activation. A touch of Orchard reveals "this IP
  controls legacy Orchard funds" in a finite, shrinking set of holders. A spend
  publishes nullifiers, whatever the balance and whatever the destination.
- **Time-insensitive.** Batching costs latency, and Orchard users already
  expect legacy-fund movement to be slow.

**The Ironwood boundary.** Ironwood is the new pool for ordinary,
time-sensitive commerce, so the second half of the rationale does not apply. An
Ironwood-only transaction reads `has_orchard_shielded_data() == false` and
passes through. Do not add an Ironwood arm
(`an_ironwood_only_transaction_is_a_pass_through` pins this for both signs of
the Ironwood balance).

**The Sapling arm.** A transaction with Sapling data (one or more Sapling
spends or outputs) is diverted by presence (`has_sapling_shielded_data()`).
Sapling is a legacy pool, and a Sapling spend identifies the sender as an
Orchard spend does. The hub verifies the Groth16 proofs, so a Sapling
transaction gets a proven slot in a batch. The arm has one size limit
(`is_divertible_sapling`). A transaction that exceeds its hub lane in one flush
can never leave the hub queue, so it passes through. The proven lane has 216
units of ZIP 218 cost, and the unverified lane has 64
(`PROVEN_FLUSH_BUDGET`, `UNVERIFIED_FLUSH_BUDGET` in `wire/src/lane.rs`, which
the hub reads too). An Ironwood-only transaction has no Sapling
data and passes through.

**The transparent-only arm.** A ZIP 320 (TEX) payment from shielded funds is two
transactions:

1. The first spends the wallet's notes into a single-use transparent output.
2. The second spends that output to the TEX address and has transparent parts
   only. Its only input is `(txid(first), 0)`.

When the first touches Orchard, the shim diverts it. If the shim forwards the
second, the operator gets the txid that the hub holds, tied to the wallet's
connection. This applies to each send or rebroadcast, before or after
publication, and in broadcast-only mode. The operator's node also rejects the
second, because it has not seen the parent.

The shim keeps no record of what it diverted, so the arm matches the shape. It
diverts every transaction that spends a transparent output, fits the hub frame
and has no Sprout, Sapling, Orchard or Ironwood data. The cost is latency: every transparent-only
send waits for a hub batch, a TEX payment funded from Ironwood included. A
transparent spend that also carries a shielded bundle (for example,
auto-shielding into Ironwood) still passes through. `ENDPOINTS.md` lists that
residual. From NU8 a post-quantum input (ZIP 273) counts as a transparent
input. A transparent-only spend larger than the hub frame (`MAX_NYM_TX_BYTES`,
about eight single-key Bonsai inputs) also passes through, because the hub
client could never send it. Its residual is a large spend of an output of a
transaction the hub still holds
(`a_transparent_only_spend_past_the_frame_passes_through`). All arms log the same `migration` label at INFO, so the log does not
show the parent host which arm applied
(`the_second_leg_of_a_tex_payment_is_a_migration`,
`a_transparent_spend_with_a_shielded_bundle_is_a_pass_through`).

**Retired formats.** ZIP 2003 retired V4 transactions at NU7, and no node
accepts V1 to V4. With a hub, the shim refuses a V1 to V4 transaction that the
rules above divert, with a `SendResponse` error. In practice this is a V4
transparent-only spend. Neither the hub nor the operator gets it. Any other V1
to V4 transaction forwards, and the operator's node rejects it. With no hub,
nothing is refused
(`a_spend_in_a_retired_format_is_refused_and_reaches_neither_hub_nor_operator`).
The shim has no network or height setting, so the rule applies on every chain.
On a regtest chain before NU7, a shim with a hub refuses a V4 spend that the
chain can still mine.

**Unknown consensus branch.** A V5, V6 or V7 transaction on a consensus branch that
this build does not know does not parse. With a hub, the shim refuses it with a
`SendResponse` error, and neither the hub nor the operator gets it. To a shim
built before a network upgrade, every transaction on the new branch looks like
this. Diverting them all puts ordinary payments in the hub's unverified lane,
which holds 16 entries. Thus a shim behind an upgrade refuses them until it is
redeployed. A wallet that cannot send here can send through another server with
no protection.

A refused send does not change `/healthz`, because a wallet chooses those
bytes. `/healthz` answers 503 after the first lookup that returns a
transaction mined on the unknown branch. On a shim that wallets use only to
send, that lookup possibly never comes. With no hub, nothing is refused
(`without_a_hub_an_unknown_branch_is_still_forwarded`).

**Other unparseable bytes.** With a hub, the shim refuses any other bytes that
do not parse as one transaction, with a `SendResponse` error. An unknown
transaction version is one example. A transaction followed by more bytes is
another: without this rule, a retired format with one more byte goes to the
hub. No node accepts these bytes, so a divert only makes the hub publish junk
from its unverified lane. Neither the hub nor the operator gets them. With no
hub, nothing is refused
(`an_unparseable_body_is_refused_and_reaches_neither_hub_nor_operator`,
`a_retired_format_with_a_trailing_byte_is_refused_and_reaches_neither_hub_nor_operator`,
`without_a_hub_an_unparseable_body_is_still_forwarded`).

**What the widening closed.** A transaction must pay a fee. Unless the fee comes
from another pool, it comes out of Orchard, so most internal shuffles have
`orchard_value_balance > 0`. The gap was a shuffle with its fee paid from a
different pool: `orchard_value_balance == 0`, with Orchard actions present and
nullifiers published
(`zero_orchard_value_balance_with_orchard_actions_is_a_migration`).

Three facts to keep in mind:

- Orchard is closed to new value, and open to activity. Same-receiver change
  still goes into the pool, and the note commitment tree grows. A presence test
  catches this activity. An exit test does not.
- V5 transactions also carry Orchard bundles, and the same line catches them.
  `has_orchard_shielded_data()` is version-agnostic and returns false for V1 to
  V4, so a transparent transaction passes by the predicate itself.
- The predicate tests for an Orchard bundle, and the action count is evidence.
  The two are equivalent: `orchard::Bundle` keeps its actions in a `NonEmpty`
  (`src/bundle.rs` in `orchard`). `presence_and_action_count_agree` pins this,
  and a `debug_assert` in `classify_with_evidence` fires in debug builds and CI
  if it stops being true.

The value balances (`orchard_vb`, `ironwood_vb`, `sapling_vb`) are evidence
only. They gate nothing, and none of them may become part of the predicate.
They are on the DEBUG line only.

The diverted class is `Class::Migration`, and the routing helper is
`treat_as_migration()`. The name is imprecise: an Orchard-to-transparent
deshield is not a migration into Ironwood, and a transparent-only spend can
have no Orchard history. Read "migration" in log lines and operator docs as the
name of the diverted class. `is_orchard_touching`, `is_divertible_sapling` and
`is_divertible_transparent` are the accurate names for its predicates.

A false negative is a privacy leak. Thus the shim treats anything it cannot
read cleanly as a migration: unparseable bytes, a compressed gRPC frame, a
truncated message, or a protobuf that does not decode. `Class::treat_as_migration()`
holds the rule. With a hub, the shim refuses each of these and never forwards
one. `ENDPOINTS.md` lists each case.

### Which requests reach the classifier

> **The interception set must be a superset of every routing predicate any
> supported backend uses, never a subset.**

A predicate narrower than the backend's fails open: the backend acts on a
request that the classifier did not see. The vendored tonic server that Zaino is
built from dispatches on `req.uri().path()` only, with no HTTP-method guard.
Thus a `GET` to the `SendTransaction` path reaches its `send_transaction`
handler. `route_for()` in `src/proxy.rs` is a function of the path only. A path
whose last segment spells `sendtransaction` in a different case, or with
trailing slashes, is classified too. No backend that we checked routes those,
but a missed classification costs more than an extra one.

The operator can also blind the classifier from the other end. If the
operator's indexer advertises compression, wallets compress their
`SendTransaction` bodies, and every send goes to the compression fail-safe.
Thus `proxy::normalize_response_encoding` rewrites the indexer's
`grpc-accept-encoding` to `identity`. The shim relays response compression
(`grpc-encoding`) unchanged.

## Layout

| Path | Content |
| --- | --- |
| `src/classify.rs` | The turnstile predicate. Pure. Audit this first. |
| `src/intercept.rs` | `SendTransaction` and `GetTransaction`: unframe, decode, classify, log, then divert, refuse or replay the original bytes. |
| `src/proxy.rs` | The HTTP/2 reverse proxy, routing, gRPC-web, and the shim's own paths. All other requests are opaque. |
| `src/hub.rs` | The clearnet HTTP client to the hub. |
| `src/nym.rs`, `../wire` (`zero-indexer-wire`) | The mixnet transport and its fixed-size frames. |
| `src/nym_driver.rs` | The Nym SDK client, behind the `mixnet-driver` feature. |
| `src/tls.rs` | Wallet-facing TLS with ACME, and backend and hub TLS. |
| `src/config.rs`, `src/main.rs` | The flags, and the binary. |
| `tests/` | See [Tests](#tests). |
| `deploy/` | The StageX reproducible build. See `deploy/README.md`. |

The `cargo build` below is for development. The audited artifact is the
static-musl binary from `deploy/`. Two independent builds of a commit give the
same hash. No attestation on this platform contains that hash. `caution verify`
rebuilds the enclave image from source and compares its PCRs (see
[`AUDITING.md`](../AUDITING.md)). The deterministic build is the precondition
for that comparison.

A code change in `src/` changes the published binary hash. `deploy/EXPECTED_SHA256`
is the one machine-readable copy, and `deploy/README.md` records the source of
each value. `deploy/assemble.sh` builds from `git archive HEAD`. Thus an edit
that is not committed is not in the build, and the scripts still confirm the
old hash.

## Running it

```sh
cargo build --release
./target/release/zero-indexer-shim --listen 127.0.0.1:9068 --backend 127.0.0.1:9067 \
  --hub <hub-ip>:443 --hub-tls <hub-domain>
```

A hub transport (`--hub` and `--hub-tls`, or `--hub-nym`) is required. To try
the shim with no hub, as a forward-only proxy that adds no privacy, replace the
hub flags with `--require-diversion false`.

The listen and backend defaults are the pair above. 9067 is the usual lightwalletd and Zaino gRPC
port, so the operator's indexer keeps its address and the shim takes a new one.
Point a wallet at the shim's address.

Each flag has an environment variable. A boolean flag takes an explicit `true`
or `false`, so an empty variable does not turn it on.

| flag | variable | default |
|---|---|---|
| `--listen` | `ZIS_LISTEN` | `127.0.0.1:9068` |
| `--backend` | `ZIS_BACKEND` | `127.0.0.1:9067` |
| `--backend-tls` | `ZIS_BACKEND_TLS` | unset: plaintext h2c to the indexer |
| `--hub` | `ZIS_HUB` | unset |
| `--hub-tls` | `ZIS_HUB_TLS` | unset: plaintext to the hub |
| `--hub-nym` | `ZIS_HUB_NYM` | unset. A comma-separated list. Do not set it with `--hub`. |
| `--require-diversion` | `ZIS_REQUIRE_DIVERSION` | `true`: no hub transport stops startup. `false` runs forward-only. Before 0.4.0 the default was `false`. |
| `--broadcast-only` | `ZIS_BROADCAST_ONLY` | `false` |
| `--nym-rotation-secs` | `ZIS_NYM_ROTATION_SECS` | unset: no rotation |
| `--nym-gateway` | `ZIS_NYM_GATEWAY` | unset: the SDK chooses. A comma-separated list of gateway identity keys. |
| `--nym-topology` | `ZIS_NYM_TOPOLOGY` | unset. Localnet tests only (`mixnet-localnet` feature). |
| `--lookup-timeout-secs` | `ZIS_LOOKUP_TIMEOUT_SECS` | 90 s, for lookups over Nym |
| `--diag` | `ZIS_DIAG` | `false` |
| `--tls-domain` | `ZIS_TLS_DOMAIN` | unset: plaintext h2c to wallets |
| `--tls-email` | `ZIS_TLS_EMAIL` | unset |
| `--tls-production` | `ZIS_TLS_PRODUCTION` | `false`: Let's Encrypt staging |
| `--caution-attestation` | `ZIS_CAUTION_ATTESTATION` | `true` |
| `--caution-bootproofd-addr` | `ZIS_CAUTION_BOOTPROOFD_ADDR` | `127.0.0.1:49502` |

`--hub-nym` needs a binary built with the `mixnet-driver` feature. The
`deploy/` build has it, and the default `cargo build` does not. With more than
one `--hub-nym` address, every migration goes to all of them. `--diag` opens
`/nym-diag`. Its data can time migrations, so use it only for diagnosis.

The default log level is `RUST_LOG=info`. Each `SendTransaction` gives one
`zis::classify` line at INFO with its class and its disposition only. The
per-transaction fields (version, balances, counts, length) are at DEBUG. The
per-request `zis::proxy` line is also at DEBUG: it names the method that each
wallet called, and it is an access log on the operator's host.
`RUST_LOG=zis::proxy=debug,info` turns it on for a demo. Never set DEBUG on a
deployed enclave, because its log goes to the parent host.

## Reproducing the demo

```sh
./demo.sh                    # offline: needs nothing but cargo
./demo.sh HOST:PORT          # live: in front of a real lightwalletd or Zaino
```

The offline demo starts a stub indexer and a forward-only shim in front of it.
It sends eight calls through, and then runs the test suite:

1. Orchard actions into Ironwood.
2. Orchard actions with no Ironwood bundle.
3. Orchard actions with an Orchard value balance of exactly zero.
4. An Ironwood-only transaction.
5. A real mainnet V4 coinbase.
6. 64 bytes of garbage.
7. A body with `grpc-encoding: gzip`.
8. One ordinary proxied method, `GetLightdInfo`.

The demo shim has no hub, so it forwards all eight. The live demo drives the
same shim with `grpcurl` against your indexer. It falls back to the offline
demo if `grpcurl` is missing or the indexer is unreachable.

The INFO lines have this shape (timestamps removed):

```text
INFO zis::classify: SendTransaction classified class="migration" diverted_in_production=true
INFO zis::classify: SendTransaction classified class="passthrough" diverted_in_production=false
INFO zis::classify: SendTransaction classified class="unparseable" diverted_in_production=false
WARN zis::classify: MIGRATION-FAILSAFE: SendTransaction body could not be classified, treating as migration reason="grpc-encoding is not identity" detail="gzip" frame_len=... diverted_in_production=true
```

Calls 1 to 3 are `migration`. Call 3 is the case that the widening added: no
Orchard value moves, and the Orchard actions are present. Calls 4 and 5 are
`passthrough`, the boundary in the other direction. Call 5 is a coinbase, and a
coinbase input spends nothing, so the transparent-only arm also passes it. An
ordinary transparent payment spends a prevout, and that arm diverts it.

The demo turns `zis::proxy=debug` on. The shipped binary does not.

```sh
cargo run --example shim_demo    # the log output above
cargo test                       # the assertions
```

## Tests

```sh
cargo test
```

| file | content |
|---|---|
| `tests/classify_vectors.rs` | The predicate against committed wire-byte fixtures, real mainnet transactions included. |
| `tests/classify_generated.rs` | The same shapes, built in memory with `zebra-chain`. It fails if the committed fixtures go stale. |
| `tests/classify_logging.rs` | The INFO verdict lines, and the per-transaction fields that INFO must never carry. |
| `tests/grpc_transparency.rs` | A real tonic indexer and wallet. Each call is made directly and through the shim, and the results must be identical. |
| `tests/proxy_transparency.rs` | Raw HTTP/2: byte-exact request frames, trailers in both directions, trailers-only responses, unknown paths, gated streaming, the oversized-body refusal, near-miss `SendTransaction` paths, and the redial. |
| `tests/divert.rs`, `tests/divert_nym.rs` | Divert and lookup over clearnet HTTP and over the mixnet transport. A connection-counting indexer must stay at zero. |
| `tests/hub_client.rs` | The clearnet hub client's verdict mapping. |
| `tests/nym.rs`, `tests/nym_lifecycle.rs` | The mixnet transport and the client supervisor, driven through their channels with no SDK. |
| `tests/broadcast_only.rs` | Broadcast-only mode. |
| `tests/grpc_web.rs` | gRPC-web replies, the CORS preflight, and removal of `Origin` and `Referer`. |
| `tests/caution_relay.rs` | The Caution control-plane paths and the `/attestation` relay limits. |
| `tests/healthz.rs` | `/healthz` after a lookup on an unknown consensus branch. |
| `tests/inbound_bound.rs`, `tests/stream_budget.rs`, `tests/replay_charge.rs`, `tests/response_buffer.rs` | The connection limit, the shared request-body budget, and the response-buffer bounds. |
| `tests/upstream_stall.rs` | An indexer that accepts a request and sends no response headers. |
| `tests/latest_blocks.rs` | Ignored by default. It parses the latest blocks from a real lightwalletd (`ZIS_TEST_BACKEND`, `ZIS_TEST_CHAIN`). |

The tests that pin the scope of the predicate:

- `zero_orchard_value_balance_with_orchard_actions_is_a_migration`: the gap
  that the widening closed.
- `an_ironwood_only_transaction_is_a_pass_through`: the Ironwood boundary.
- `orchard_actions_without_an_ironwood_bundle_are_a_migration` and
  `every_orchard_touching_transaction_is_a_migration_whatever_the_destination`:
  the destination is not part of the rule.
- `the_direction_of_the_orchard_balance_does_not_change_the_verdict` and
  `the_magnitude_of_the_orchard_balance_does_not_change_the_verdict`: the rule
  reads neither sign nor size.
- `a_v5_orchard_spend_is_a_migration`: there is no version guard.
- `presence_and_action_count_agree` and
  `the_predicate_is_the_presence_of_orchard_actions` (unit tests in
  `src/classify.rs`): the equivalence that the predicate relies on.

The fixtures in `tests/fixtures/`:

- Six generated V6 fixtures. `regenerate_fixtures` in `classify_generated.rs`
  writes them. It is `#[ignore]`d and needs `ZIS_WRITE_FIXTURES=1`. They
  round-trip through the `zebra-chain` V6 codec, but no wallet broadcast them.
  `v6_reverse.bin` is consensus-invalid after NU6.3 and is a direction probe
  only.
- The Sapling fixtures, with real proofs. The hub's `tests/sapling_fixtures.rs`
  builds them.
- Real mainnet transactions: an NU7 migration, an NU7 Ironwood-only
  transaction, and a V4 transparent spend.

## Notes for whoever picks this up

- `zebra-chain` is an exact-version crates.io pin (`=20.0.0`), fixed by the
  `Cargo.lock` checksums.
- The gRPC types come from `../proto` (`zero-indexer-proto`), a path crate with
  committed generated code and no build script. See `../proto/README.md`.
- The mixnet frames and the lane rules come from `../wire`
  (`zero-indexer-wire`), a path crate that the hub uses too.
- `deploy/assemble.sh` assembles the container build context from `shim/`,
  `vendor/`, `proto/` and `wire/`. See `deploy/README.md`.

## Settled: the predicate's scope

Zooko's second ruling (quoted under [The classifier](#the-classifier))
supersedes the first. These earlier forms are retracted:

- `is_orchard_exit(tx) := orchard_value_balance > 0`. It passed the net-zero
  shuffle to the operator.
- A gross form with an `ironwood_value_balance < 0` conjunct. NU6.3 makes
  `orchard_vb >= 0`, so a net-negative Orchard balance cannot appear on chain.
  Do not add this conjunct again: the destination is not part of the rule, and
  an Ironwood arm breaks the Ironwood boundary.

The wider rule batches more ordinary activity. This cost is accepted: a false
positive is a wasted diversion, and a false negative is a privacy leak.

The axes are the action count, the Sapling data and the transparent-only shape.
The balance is not an axis.

| `orchard_actions` | Sapling spends + outputs | `transparent_only` | Verdict | `orchard_vb` (evidence only) |
| --- | --- | --- | --- | --- |
| `> 0` | any | `false` | `Migration` | Any value. `> 0` is an exit, `== 0` is the net-zero shuffle, `< 0` is consensus-invalid after NU6.3 and a test probe only. All three divert. |
| `== 0` | `> 0`, fits its hub lane | `false` | `Migration` | Always `0`. The Sapling arm. |
| `== 0` | `> 0`, exceeds its hub lane | `false` | `PassThrough` | Always `0`. |
| `== 0` | `== 0` | `true` | `Migration` | Always `0`: transparent parts only, with a spent prevout. The second leg of a TEX payment. |
| `== 0` | `== 0` | `false` | `PassThrough` | Always `0`. Ironwood and Sprout transactions and coinbases, with or without transparent parts. |

Thus the batched set is every transaction that touches Orchard, every
transaction with Sapling data that fits its lane, and every transparent-only
spend.
