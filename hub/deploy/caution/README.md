# zero-indexer-hub on Caution (attested Nitro enclave)

The hub receives diverted transactions in plaintext and broadcasts them to the
Zcash network. Thus it runs as an attested enclave. The operator runbook is
[`OPERATORS.md`](OPERATORS.md). This README records only what is different
from the shim deploy in `shim/deploy/caution/`.

The attestation contains no binary hash. The trust chain has two independent
halves:

1. **`EXPECTED_SHA256` shows that the build is deterministic.**
   This commit gives this binary on any machine. `reproduce.sh` and the CI
   reproduce gate check it. The enclave never sees this value.
2. **The attestation binds the enclave to a rebuild of the app-source tree.**
   `caution verify` clones the repository in the manifest's `app_sources` and
   rebuilds the EIF. It compares PCR0, PCR1 and PCR2 with the live
   attestation, and checks the TLS certificate binding.

Reproducibility makes the second check meaningful: a rebuild that lands in a
different place each time cannot be compared with anything. The auditor
procedure is in [`AUDITING.md`](../../../AUDITING.md). A `caution verify` PASS
is its step 2. It shows only that the enclave runs the tree its operator
published.

## What differs from the shim deploy

- **Egress goes to a set of indexer endpoints.** `--indexers` takes a
  comma-separated list of literal `IPv4:port`. The assembler emits one `/32`
  egress block per endpoint. The hub publishes each batch member to each
  endpoint.
- **The assembler refuses to run without `--indexer-tls`.** It names the certificate that each
  endpoint must present. Without TLS, the enclave's parent host reads each
  batch in the clear just before it is public.
- **Inbound is HTTP/1.1.** The shim sends a plain `POST` of the frame, so the
  manifest sets no `upstream_protocol`. Caddy's default HTTP/1.1 is correct.
  The hub's outbound hop to the indexers is gRPC.
- **The hub resolves no names.** It dials each endpoint by literal IP and
  verifies the certificate against `--indexer-tls`. Thus a poisoned DNS answer
  has nothing to poison, and a hijacked address cannot present a valid
  certificate. The manifest opens egress to the parent DNS relay and to TCP
  443 at any address, because the in-enclave Caddy needs them for its
  certificate. Thus containment on 443 is a property of the hub's code (see
  `caution.hcl.tmpl`).
- **The hub has two submission modes.** `--nym` (with its `--nym-egress`
  rules) runs the hub's own mixnet client. `--http-submit` opens `POST /` for
  a clearnet shim. With neither flag, the hub accepts no submissions.

## Assemble and deploy

```sh
sh hub/deploy/caution/assemble-caution.sh \
  --name zero-indexer-hub-1 \
  --indexers 203.0.113.10:443 \
  --indexer-tls indexer.example.org \
  --network mainnet \
  --tls-domain hub.example.org \
  --app-source <public git URL of the assembled tree> \
  --http-submit \
  [--debug --ssh-key "<ssh public key>"]
```

`OPERATORS.md` has the Nym-mode form. Each diverting shim's `--backend` must
belong to a different operator from these indexers. On a queue miss, the hub
looks the txid up on its indexers. Thus a hub that uses a shim's own backend
gives that backend each such txid.

Then, from the assembled directory:

```sh
caution login --username <name> --qr
caution apps create      # no --name: auto-names the app, adds the 'caution' remote
git push caution main    # builds and boots the enclave; prints its IP
```

Point the hub's DNS name at `<app-id>.apps.caution.sh` with a CNAME. Set the
shim's `ZIS_HUB` to the address that the name resolves to, with port `:443`.
Set `ZIS_HUB_TLS` to the `--tls-domain` value. The shim checks only the
certificate name. Step 4 of the auditor procedure checks the address against
the attested hub.

## Verify the attestation

Run the [auditor procedure](../../../AUDITING.md) against the hub's domain.
Its step 4 also covers each shim that diverts to this hub: the shim's
`ZIS_HUB` must be this hub's address.

## Cutover note (incremental mainnet)

Deploy the hub against your own indexers first. Then set your own shim to
divert, and send one real diverted transaction. Make sure that it went out
through the hub, and that the shim's backend never saw it. Then point a
third-party shim at this hub.
