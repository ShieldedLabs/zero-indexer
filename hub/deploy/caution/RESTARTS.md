# ACME issuance ledger (zero-indexer-hub)

Each enclave restart is a new certificate order. A Nitro enclave has no
persistent storage, so Let's Encrypt sees a redeploy as a first deploy. The
shim's `RESTARTS.md` has the full reasoning.

**The limit that matters: 5 duplicate certificates per week**, for one set of
names, on a rolling 7-day window. Past the limit, issuance fails and the
enclave starts with no certificate. Each handshake then fails until the oldest
order leaves the window. An attested enclave has no console to show the
cause.

Two habits control the budget:

- **This path has no staging.** The in-enclave Caddy always uses the
  production ACME directory, so each push spends an issuance.
- **Use throwaway names while you iterate** (`hub-test-1`, `hub-test-2` and
  so on). The budget applies per hostname set, so each name has its own
  5 per week. Move to the real name only when the deploy is green, and then
  stop redeploying it.

## Production issuances

Each row is one certificate that the **production** directory issued. Record a
restart that got no certificate too, and say so in the note.

**&lt;hub production domain&gt;**

| # | date | commit | note |
|---|---|---|---|
| - | - | - | (no production issuances recorded yet) |

## Audit property

A certificate for the hub's names that is not in this file is an unrecorded
deploy, or another party's certificate for our domain. Before each production
redeploy, compare the Certificate Transparency logs with this file:

```bash
curl -s "https://crt.sh/?q=<hub-domain>&output=json" \
  | python3 -c "import sys,json;[print(e['not_before'], e['issuer_name'][:40]) for e in json.load(sys.stdin)[:10]]"
```
