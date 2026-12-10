# ACME issuance budget

Each enclave restart is a new certificate order. A Nitro enclave has no
persistent storage, so it cannot cache a certificate. For Let's Encrypt, a
redeploy is the same as a first deploy.

**The limit that applies: 5 duplicate certificates per week** for one set of
names, on a rolling 7-day window. Above the limit, issuance fails. The enclave
starts with no certificate, and each handshake fails until the oldest order
leaves the window. An attested enclave has no console, so the only symptom is a
shim that accepts TCP and completes no TLS.

This path has no staging. The in-enclave Caddy selects the ACME directory itself
and always uses production. Thus each push spends one issuance, and
`assemble-caution.sh` prints a warning about it at each run. The
`ZIS_TLS_PRODUCTION` flag of the shim applies only to its own TLS stack. That
stack is off on Caution.

## Iteration strategy: throwaway test hostnames

The limit applies to the set of hostnames, so **each different name has its own
budget of 5 each week**. While a deploy is not yet green, use throwaway names,
for example `shim-test-1.<your-domain>`, `shim-test-2.<your-domain>`. Redeploy
to `-test-N` as many times as necessary. When its budget is spent, move to
`-test-(N+1)`. Your production name keeps its budget for launch.

When the configuration is green, promote it to the production name. That name
has its own budget. Then stop redeploying that name.

For each test name:

1. Pass `--tls-domain <test-name>` to `assemble-caution.sh`.
2. Create its DNS record before the push (OPERATORS.md, "DNS and the certificate").

A new hostname changes only the budget. It does not fix a failure that is
independent of the hostname, for example a backend ingress that returns HTTP
500 to gRPC (OPERATORS.md, "Prerequisites", the h2c item).

Two other Let's Encrypt limits are far from binding here: 300 new orders for
each account in 3 hours, and 50 certificates for each registered domain in each
week. A diskless enclave reaches the duplicate-certificate limit first.

## Rolling-window check, before any production redeploy

Count the certificates for the domain of that enclave in the last 7 days. At 4,
stop and move to the next throwaway name, unless the deploy must be on this
name. The Certificate Transparency logs are the authoritative count:

```bash
curl -s "https://crt.sh/?q=<tls-domain>&output=json" \
  | python3 -c "import sys,json;[print(e['not_before'], e['issuer_name'][:40]) for e in json.load(sys.stdin)[:10]]"
```

Keep a record of each production deploy, with its date and commit, and compare
it with the logs. This comparison is a security check. Each certificate for your
name must match a deploy in your record. A certificate with no match is an
unrecorded deploy, or a certificate that a different party got for your domain. An auditor can watch the logs for the
same event.
