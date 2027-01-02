# Running the zero-indexer-shim (operator guide)

The shim runs as an attested Nitro enclave in front of your own lightwalletd or
Zaino. It forwards each gRPC call to your indexer with no change. The exception
is `SendTransaction`: the shim classifies each transaction and logs the
verdict. The shim routes on the request path only
(`src/proxy.rs`), so lightwalletd and Zaino are equal backends.

The shim has two modes:

- **Diversion** (`--hub` or `--hub-nym`). The shim sends each marked
  transaction to a Shielded Labs hub, and your indexer does not get it. A
  marked transaction has Orchard actions, has Sapling data that fits its hub
  lane, or is a transparent-only spend. Deploy this mode.
- **Forward-only** (`--forward-only`, no hub). The shim classifies, logs, and
  forwards each `SendTransaction` that it reads in full to your indexer. This
  mode adds no privacy. A change from forward-only to diversion is a redeploy.

Since 0.4.0, a hub transport is required. With no `--hub` and no `--hub-nym`,
`assemble-caution.sh` stops unless you pass `--forward-only`, and the shim
itself refuses to start unless `ZIS_REQUIRE_DIVERSION=false` is set. Before
0.4.0, a missing `--hub` gave a forward-only shim with no warning.

In both modes, the shim refuses a `SendTransaction` body that it cannot buffer:
one over 4 MiB, a failed client stream, a read over 30 s, or a spent body
budget. Your indexer does not get it. [`ENDPOINTS.md`](../../ENDPOINTS.md) lists
each refusal.

> Read "What this does and does not hide" before you describe the privacy of
> your shim to anyone. At today's volumes the anonymity set is one transaction.

## Why an attested enclave

You operate the enclave, but you cannot inspect it, so you cannot see the
migration traffic. Trust has two parts. `shim/deploy/reproduce.sh` shows that
the source gives the hash in `shim/deploy/EXPECTED_SHA256`. `caution verify`
shows that the enclave runs a rebuild of your published app-source tree. Step 3
of the [auditor procedure](../../../AUDITING.md) connects the two parts. The
rationale is in [README.md](README.md).

## Prerequisites

- **A Caution account.** Account creation needs an access code:
  `caution register --alpha-code <CODE>`. Get the code from Shielded Labs or
  `info@caution.co`. Registration needs a FIDO2 authenticator with
  discoverable credentials, for example a platform passkey or a YubiKey 5. A
  Ledger disables resident keys, and the failure looks like a FIDO2 fault.
  `--qr` prints a URL that any browser can open, also on the same machine.
- **The `caution` CLI**:
  `git clone https://codeberg.org/caution/platform && cd platform && make install-cli`
  (on macOS, set `CAUTION_ACCEPT_HOST_BUILD_RISK=1`). The reproducible StageX
  build of the CLI, the binary that verifies attestations, is Linux/x86_64 only.
  Thus an auditor should verify from a Linux/x86_64 machine.
- **A push key**: after login, `caution ssh-keys add --from-agent`.
- **For BYOC, a paid Caution subscription.** Without one, `git push` returns
  HTTP 402 after Caution provisions your AWS stack, and the stack bills.
- **Your indexer** at a literal `IPv4:port`, over TLS. If it serves plaintext
  gRPC (the default), put a TLS terminator in front of it that proxies **h2c**
  upstream. nginx, Caddy, Envoy and Traefik all work. On Traefik v3, use an
  `IngressRoute` with `scheme: h2c`. Traefik ignores the `serversscheme`
  annotation with no error, and every call then returns HTTP 500.
- **A DNS name that you control**, for wallets.
- A checkout of `github.com/ShieldedLabs/zero-indexer` at the commit that you deploy.

## Where the enclave runs

- **Fully managed**, in the AWS account of Caution: `caution apps create` and push.
- **BYOC**, in your own AWS account:
  `AWS_PROFILE=<profile> caution init --byoc --region <region>` provisions the
  VPC, S3 bucket, roles, launch template and ASG, and adds the `caution` git
  remote. `caution teardown --byoc` removes them.

Always pass `--region`, and select it by measured latency to your indexer. With
no flag, the CLI uses `us-west-2` silently. Do not allocate an Elastic IP for the
app by hand: `teardown --byoc` cannot see it, and it then blocks VPC deletion.

## Deploy

1. Create an empty **public** git repository for the assembled tree.
   Verification depends on it.
2. Assemble the enclave app, with the hub flags from "Diversion". Without
   them, the script stops:

   ```bash
   sh shim/deploy/caution/assemble-caution.sh \
     --name        <enclave-name> \
     --backend     <indexer-ipv4>:<port> \
     --backend-tls <name-on-indexer-cert> \
     --tls-domain  <wallet-facing-domain> \
     --app-source  <public-git-url> \
     --hub         <hub-ip>:443 \
     --hub-tls     <hub-domain>
   ```

3. From the directory that the script creates, log in and create the app:

   ```bash
   caution login --username <name> --qr
   caution apps create      # fully managed; BYOC has the remote from `caution init --byoc`
   ```

4. Create the DNS record (see "DNS and the certificate").
5. Run `git push caution main`. The push builds and boots the enclave, and
   prints its IP address.
6. Publish the same commit to your public repository on `main`, and tag it:

   ```bash
   git remote add origin <public-git-url>
   git push origin main && git tag deploy-1 && git push origin deploy-1
   ```

About the flags. The first four are mandatory.

- `--backend` is a literal IPv4 address and port. The shim resolves no DNS names.
- `--backend-tls` is the name on the certificate of your indexer. The shim dials
  the IP address and authenticates this name.
- `--tls-domain` is the name that wallets connect to. The in-enclave Caddy gets
  a Let's Encrypt certificate for it.
- `--app-source` records your public repository in the manifest. `caution
  verify` rebuilds from it. Without it, nobody can verify the deployment.

The script builds from `git archive HEAD`, and refuses uncommitted changes in
`shim/`. It writes to `../<enclave-name>` next to your checkout, or to a
`dest-dir` argument. A re-run keeps `.caution/` and the git history, so the
directory stays bound to its app. Each indexer gets its own app.

The manifest pins the branch and the commit. Thus push `main` itself, and tag
each deployed commit, because a branch tip moves. The `caution` remote is
push-only, so your public repository is the only route for an auditor to the
deployed tree.

The repository-root `deploy.sh`, with a `deploy.env` (see `deploy.env.example`),
does steps 2 to 6 in this order and sets the DNS record on Vultr.

### DNS and the certificate

On fully managed Caution, the record is a **CNAME to `<app-id>.apps.caution.sh`**.
The app id exists only after `caution apps create`. Thus the order is:

```
caution apps create      # prints the app id
  -> create the CNAME:   <tls-domain>  CNAME  <app-id>.apps.caution.sh
git push caution main    # boots the enclave AND orders the certificate
```

Create the record **before** the push, because ACME can validate only a name
that resolves. Each push spends one of the **5 weekly production issuances** for
the hostname, and this path has no staging. [RESTARTS.md](RESTARTS.md) has the
budget strategy.

The first ACME attempt usually fails with `NXDOMAIN`, and **recovers in
approximately one minute**. Caution publishes the A record on
`<app-id>.apps.caution.sh` only after the health check passes. If TLS still
fails after 5 minutes, escalate.

Set the record to **DNS-only**. A Cloudflare-proxied record (orange cloud) ends
TLS outside the enclave, and that removes the in-enclave key that the
attestation argument depends on. It also blocks the ACME challenge. Both
failures are silent.

**Select the wallet-facing name carefully.** The operator of your indexer must
not be able to get a certificate for it. If that operator can, it can
impersonate your shim to the wallets that this design protects.

Then point wallets at `<tls-domain>:443`.

## Verify

From the root of your `zero-indexer` checkout:

```bash
# transparency: the reply is the same as the reply of your indexer
grpcurl -import-path proto/proto -proto service.proto \
  <tls-domain>:443 cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLightdInfo

caution verify --attestation-url https://<tls-domain>/attestation
sh shim/deploy/reproduce.sh    # the source gives shim/deploy/EXPECTED_SHA256
```

Without `grpcurl`, use a raw gRPC probe:

```bash
printf '\x00\x00\x00\x00\x00' | curl -s --http2 \
  -H 'content-type: application/grpc' -H 'te: trailers' --data-binary @- \
  https://<tls-domain>/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLightdInfo | strings
```

On a shim with `ZIS_BROADCAST_ONLY` on, the shim does not relay
`GetLightdInfo`. The probe then returns HTTP 200 with `grpc-status: 12` and an
empty body (add `-i` to the curl to see the header). Use
`https://<tls-domain>/healthz` as the health check.

**Always pass `--attestation-url`.** `caution apps create` writes no
`.caution/deployment.json`, so without the flag verify fails with *"No
deployment found. Either run 'caution init' first or provide --url"*. Do **not**
run `caution init`: it provisions a second AWS stack. Anyone can run the same
command, with no Caution account and no checkout of yours.

`caution verify` is step 2 of the [auditor procedure](../../../AUDITING.md). A
PASS proves that the enclave runs the tree in your app-source repository. Steps
3 to 5 connect that tree to `ShieldedLabs/zero-indexer`, check its parameters
(the hub included), and check the network path.

Expect `✓ Attestation verification PASSED`, with all three PCRs and the TLS
certificate binding. PCR2 is the same for the hub and the shim, so a PCR2 match
alone proves only that *some* Caution enclave runs. Treat a PCR0 or PCR1
mismatch as a finding about the application.

For `reproduce.sh`, the result that counts is a match on independent hardware.
Two builds on one machine share the CPU, the kernel and Docker. A third-party
operator has matched a published hash on native x86_64.

## Testnet

Testnet works with no change. The classifier reads only the transaction bytes
and uses no network parameters. Point `--backend` at a testnet indexer, for
example from zec.rocks:
`--backend 199.170.132.107:443 --backend-tls na-jfk.testnet.metal.zec.rocks`.
`GetLightdInfo` through the shim then answers `chainName: "test"`.

## Diversion

The transport of your shim must agree with the hub. A `--hub-nym` shim against
a clearnet hub, or a `--hub` shim against a Nym-only hub, fails each divert
closed. Ask Shielded Labs which mode the hub runs. On
`https://<hub-domain>/nym-status`, `mixnet_connected: true` means Nym mode. A
clearnet hub, or a Nym hub with a dead client, shows `false`. At this time, a
hub in a Nitro enclave answers a Nym lookup in 30 to 90 s, and a clearnet
lookup in seconds. A clearnet shim sends the six transparent-address methods to
the hub. A Nym shim answers them `UNAVAILABLE`, because the mixnet does not
carry them yet. At most 32 of these queries are at the hub at once. Up to 512
more wait up to 5 s for their turn and are then answered `UNAVAILABLE`. Both
limits are provisional: they assume a mean of 0.3 s a query, which is
unmeasured. A reply over 4 MiB is `RESOURCE_EXHAUSTED`: an address whose history
passes 4 MiB gets it on every history query that covers it, and dust payments
from anyone can push an address there.

**Clearnet mode.** Add these flags to `assemble-caution.sh`:

```
  --hub     <hub-ip>:443 \
  --hub-tls <hub-domain>
```

The shim dials the hub by IP address and verifies its certificate by name.
Shielded Labs gives you the IP address. It is known only after the hub deploys,
and it changes when the hub moves to a new app. The script adds a `/32` egress
rule for the hub. Always pass `--hub-tls`: without it, the hop is plaintext.

**Nym mode.** Add these flags:

```
  --hub-nym    <hub-nym-address> \
  --nym-egress 92.39.63.14/32:443:tcp \
  --nym-egress 172.104.178.252/32:443:tcp \
  --nym-egress 0.0.0.0/0:9000:tcp
```

- Read the hub address from `https://<hub-domain>/nym-address`, the
  authoritative copy. `--hub-nym` takes a comma-separated list.
- The `443` rules are two of the three built-in nym-api endpoints of the SDK
  (`validator.nymtech.net`, `cdn1.media-platform.net`). The third is on Fastly,
  with shared CDN edge addresses, and is excluded. The addresses are DNS
  snapshots: get them again with `dig +short` before each redeploy.
- The `9000` rule is for the entry gateway. Nym name lookups use the parent DNS
  relay, so do not add a port `53` rule.
- `--nym-gateway <identity>` pins the entry gateway, and lets you narrow the
  `9000` rule to a `/32`. It takes the gateway IDENTITY key, and the egress rule
  takes its IP ADDRESS. A mismatch fails closed, with no console to show it.
- `--nym-rotation-secs <n>` rotates the mixnet identity of the shim every `n`
  seconds. This limits how long the hub can link your submissions. With no
  value, the identity does not rotate.

**Egress.** Caution enforces each `egress` rule since its 2026-10-20 release,
so a missing rule fails closed. The manifest also opens the parent DNS relay,
and TCP 443 to every address, for the certificate of the in-enclave Caddy. Thus
on port 443, the code of the shim is the containment.

**What clearnet mode gives up.** Both modes keep batching and attestation, and
in both modes your indexer never gets the migration. Clearnet mode loses two
properties:

- Shim-to-hub unlinkability. The hub sees which shim sent each migration, and
  when. With one shim, that link is known in all cases.
- Cover traffic. Each divert is a new connection to the hub with one 64 KiB
  frame. Thus your cloud provider, and the network path to the hub, see the
  time of each divert.

The hub operator guide has the full table, under "Clearnet mode".

**What changes for you:**

- An Orchard-touching `SendTransaction` never reaches your indexer. CI proves
  this with a connection-counting backend (`tests/divert.rs`).
- The wallet gets the usual lightwalletd reply: `errorCode 0` with the txid in
  `errorMessage`. Over clearnet, a hub refusal gives `errorCode -1` and the reason.
- The hub answers every `GetTransaction`. The shim keeps no state, so it cannot
  tell the txid of a migration from a different txid.
- If the hub is unreachable, the shim answers gRPC `UNAVAILABLE`. It never falls
  back to your indexer.

Diversion has run on mainnet over both transports, from an unmodified wallet, at
a batch size of one. These runs prove the mechanics and content privacy. They
do not prove batching anonymity.

### What this does and does not hide

Tell this to anyone who relies on a shim that you run. An overclaim is worse
than the limit itself. [THREAT-MODEL.md](../../../THREAT-MODEL.md) has the full list.

> Given a verified attestation, the code that holds your migration in plaintext
> is the published code. It broadcasts the transaction and keeps nothing
> identifying. The host of the hub sees that a migration arrived at a given
> time. The host of the shim sees which wallet IP address sent it, from the
> upload and from the `SendTransaction` that is missing at its indexer. At
> current volumes, that timing links to the on-chain transaction. **The
> anonymity set is the batch. At this time, the batch has one transaction.**
> For a **deshield**, the txid and the value of the transaction can be
> recovered from the transparent addresses that the wallet queries. With a
> clearnet hub, the indexer of the hub gets these queries, and the operator of
> the shim gets none of them. A Nym shim refuses them.

Content privacy is real today. So is IP unlinking against the hub and the
peer-to-peer network. **IP unlinking against you and the ISP of the wallet is
batching anonymity.** The anonymity set is the matching transactions in the
cross-operator batch. Thus it grows with the number of operators that run
diversion.

### What it costs to run

In Nym mode, the shim holds a persistent, shaped Nym client. It sends cover
traffic all the time, **in the order of gigabytes per day for each shim**. The
uniform traffic hides the time of each divert from an observer of the egress of
the shim. The SDK settings that reduce cover traffic
(`disable_loop_cover_traffic_stream`, `--no-cover`, `--fastmode`) are
**forbidden**, because each one removes the shaping. Clearnet mode sends no
cover traffic.

Budget for the traffic. The Nym free tier meters **volume** (at this time,
250 GB for each 30 days). See "Known failure modes", item 3.

## Config reference

Each option is a CLI flag and an environment variable (prefix `ZIS_`).
`zero-indexer-shim --help` lists all of them. On Caution, `assemble-caution.sh`
writes them into `unit.env` of the generated `caution.hcl`.

| env var | meaning | on Caution |
|---|---|---|
| `ZIS_LISTEN` | wallet-facing listen address | `0.0.0.0:8083`, the port that the in-enclave Caddy forwards to. The template sets it |
| `ZIS_BACKEND` | your indexer, a literal `SocketAddr` | `--backend` |
| `ZIS_BACKEND_TLS` | the name that the backend certificate must carry | `--backend-tls` |
| `ZIS_TLS_DOMAIN` | the ACME domain for the TLS stack in the shim | **unset**. The in-enclave Caddy holds the certificate |
| `ZIS_HUB` / `ZIS_HUB_TLS` | clearnet hub: a literal `IPv4:port`, and the name that its certificate must carry | `--hub`, `--hub-tls`. An auditor checks the address against the hub domain (auditor procedure, step 4) |
| `ZIS_HUB_NYM` | hub Nym addresses, a comma-separated list | `--hub-nym` |
| `ZIS_NYM_GATEWAY` | pinned entry gateways, by IDENTITY key. Each client rebuild rotates to the next | `--nym-gateway`, repeatable. Optional |
| `ZIS_NYM_ROTATION_SECS` | the period of mixnet identity rotation | `--nym-rotation-secs`. Unset: no rotation |
| `ZIS_REQUIRE_DIVERSION` | exit at startup if no hub transport is configured | default **`true`** since 0.4.0. The script writes `true` with `--hub` or `--hub-nym`, and `false` only with `--forward-only`. Step 4 of the auditor procedure checks it |
| `ZIS_LOOKUP_TIMEOUT_SECS` | how long a Nym `GetTransaction` waits for the hub before it fails closed | default **90 s**. A clearnet lookup has a fixed 15 s limit. The value **multiplies** by the number of `--hub-nym` addresses. No script flag |
| `ZIS_CAUTION_ATTESTATION` | the shim answers `/attestation` and `/.well-known/caution/health` itself | default **`true`**, correct on managed Caution. Under h2c the platform routes these paths to the app. A shim that forwards them to your indexer fails its health check and does not boot |
| `ZIS_BROADCAST_ONLY` | relay only `SendTransaction` and `GetTransaction`. Other gRPC methods get `UNIMPLEMENTED` | default `false`. No script flag |

For an option with no script flag, add the line to `unit.env` in the generated
`caution.hcl` by hand (for example `ZIS_BROADCAST_ONLY = "true"`), and commit it
before the push. `unit.env` is measured into PCR0 and PCR1, so each change
changes those PCRs, but `EXPECTED_SHA256` stays the same. A hand edit shows as a
difference in step 3 of the auditor procedure, so tell your auditors. The shim
reads only the `ZIS_` names that it defines: a misspelled name has no effect and
gives no error.

`ZIS_BACKEND_TLS` is also the request `:authority` that your ingress routes on.
Thus a bare `grpcurl <ip>:443` with no name fails with "certificate signed by
unknown authority": the terminator serves its default certificate to a client
that sent no SNI. That result is expected. The shim always sends the name.

## Operating

- **The enclave IP is stable across successful redeploys.** Caution allocates
  an Elastic IP for each app. Only teardown, or the rollback of a failed
  deploy, releases it. Thus a changed IP means that the previous deploy failed
  and rolled back. If your indexer ingress has an IP allowlist, update it with
  the DNS record. A stale allowlist makes the shim hang on each upstream dial.
- **Redeploy**: re-assemble, then `git push caution main`. The kept history
  makes the push a fast-forward. If Caution refuses the push (an unrelated
  history, or an app in a failed state), do the destroy cycle:
  `echo y | caution apps destroy <app-id>`, `git remote remove caution`,
  `caution apps create`, push. Then update the DNS record for the new app id
  and IP.
- **Use a new app for each shim.** `caution apps create` takes no `--name`. It
  generates a name and adds the `caution` remote. A push into the repository of
  a different app replaces that enclave.
- **Certificates**: each restart is a new Let's Encrypt order. Iterate on
  throwaway `--tls-domain` names, as [RESTARTS.md](RESTARTS.md) describes.
- **Watch Certificate Transparency** (crt.sh) for your `--tls-domain`. You are
  best placed to see a certificate that you cannot account for.
- **Session expiry**: FIDO2 sessions expire often. An expired session also gives
  "No deployment found. Either run 'caution init' first". Run
  `caution login --qr --username <name>` again. **Never** run `caution init` on
  a fully managed app.
- **Reading state**: an attested enclave has no SSH. On the shim, use
  `/attestation`, `/healthz` and `/nym-status`. On the hub, use `/healthz`,
  `/nym-status` and `/nym-address`. No endpoint shows queue depth or counts,
  because those values are an oracle for the size of the anonymity set.
- **Boots but does not serve?** Use a debug build on a separate app. The steps
  and the known causes are in [README.md](README.md). Debug mode **disables
  attestation**, so never point wallets at it.

## Known failure modes

These failures are all **quiet**: none gives an error that you see unless you
look for it.

**1. The hub's Nym address changes, and your shim has the old one.** The hub
keeps its identity in RAM, because an enclave is diskless. A hub **process
restart** makes a new address. So does a hub gateway registration that cannot
recover. A client *reconnect* keeps the address. Your shim has the old address
in its immutable configuration, so every divert fails closed.

- **Detect:** poll `https://<hub-domain>/nym-address`, and alert on each change.
- **Recover:** re-assemble with the new `--hub-nym`, and redeploy. If the app id
  changed, update the DNS record.

**2. A hub restart drops migrations that the wallets got a success for.** The
hub keeps submissions in a RAM-only queue until its next flush. A restart in
that window loses them, and **no error reaches the wallet**. In Nym mode, the
shim answers `SendTransaction` when the migration goes onto the mixnet, before
the hub acknowledges it. An acknowledgement is a full mixnet round trip: 10 s at
best, and minutes under load. In clearnet mode, the shim answers when the hub
admits the transaction to a batch.

This is by design. A persistent queue writes plaintext migrations to disk, and
the hub exists to prevent that. Tell your users: **if the transaction never
confirms, the wallet must send it again.** A resend is safe, because the hub
deduplicates on the payload hash.

**3. Mixnet bandwidth runs out, and diversion stops.** The Nym free tier meters
volume, and cover traffic uses gigabytes per day. When the allowance is spent,
the mixnet client stops, and every divert fails closed. No ticketbook (paid
credential) mechanism is in the code at this time, so the recovery is manual.

- **Detect: poll `GET /nym-status`.** The shim stays reachable, and wallets get
  a success, while the mixnet hop is dead. An end-to-end divert test cannot
  confirm arrival, because the confirming `GetTransaction` is also a mixnet
  round trip.

  ```
  curl https://<tls-domain>/nym-status
  {"diversion_configured":true,"diversion_transport":"nym","mixnet_connected":true,"client_deaths":0,"consecutive_rebuild_failures":0,"backend_tls_probe_group":"X25519MLKEM768"}
  ```

  | field | alert when |
  |---|---|
  | `diversion_configured` | `false`: the shim is forward-only and hides nothing. `true` with `--hub` or `--hub-nym`. Before 0.4.0, a clearnet (`--hub`) shim also showed `false` |
  | `diversion_transport` | not the transport that you built with: `"clearnet"` for `--hub`, `"nym"` for `--hub-nym`, `null` for forward-only |
  | `mixnet_connected` | `false` on a `"nym"` shim: **the shim drops migrations silently now**. Always `false` on a `"clearnet"` shim, which has no mixnet client |
  | `client_deaths` | increases steadily: gateway churn |
  | `consecutive_rebuild_failures` | non-zero and increasing: the client is down and does not recover |
  | `backend_tls_probe_group` | `"X25519MLKEM768"`: the latest probe completed with the hybrid group. `"classical"`: the backend chose a classical group in the latest probe. The log line names the address. Fix the peer. The value recovers at the next round, within 190 s. A restart clears nothing and costs one certificate of the weekly 5. `null`: the latest probe handshake failed. `"plaintext"`: the hop has no TLS (`ZIS_BACKEND_TLS` unset), so no probe runs |

  `GET /healthz` gives the verdict as a status code. It answers `503` in two
  cases:

  - `mixnet_connected` is `false` on a shim built with `--hub-nym`.
  - The hub returned a transaction on a consensus branch that this build does
    not know.

  The second case usually means that a network upgrade activated after this
  build. The shim then refuses each V5 and V6 send on the new branch, and
  answers `NOT_FOUND` for each lookup of a transaction mined on it. Make sure
  that an upgrade activated, then redeploy on a current build. If no upgrade
  activated, an indexer of the hub returned incorrect bytes: tell the hub
  operator. Only hub lookup replies set this state, and a wallet cannot. A shim
  that wallets use only to send gets no lookups, so also monitor the upgrade
  schedule.

  Neither endpoint shows send counts, timestamps or txids, because those values
  give the time of each migration to any observer.

**Related: in Nym mode, a lookup of a new migration is slow, and can fail.** A migration can take minutes to reach the hub, and a migration is not
time-sensitive. A `GetTransaction` waits for a full hub round trip:
approximately 101 Sphinx packets, approximately 12.6 s of emission at the
throttled send rate. The budget is **90 s** (`ZIS_LOOKUP_TIMEOUT_SECS`). At
timeout the wallet gets `UNAVAILABLE`, and it sees its transaction when the
transaction is mined.

The timing shows which failure you have:

- A lookup that fails after the full budget: the shim sent the request and got
  no reply (the mixnet).
- A lookup that fails immediately: the shim had no transport (a configuration
  or client lifecycle problem).
- A pass-through call such as `GetLightdInfo` answers in approximately 2 s, and
  is your control. A broadcast-only shim answers it locally.

## Forward-only caveat

Tell this to anyone who relies on a shim deployed with `--forward-only`, or
deployed before 0.4.0 without `--hub` or `--hub-nym`. That shim forwards
**every** request to your indexer, the
Orchard-touching `SendTransaction`s included. It diverts and hides nothing.
Privacy starts when diversion is on.
