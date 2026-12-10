# Taylor Hornby review: status of all 42 findings

This file has one row for each high and medium finding in Taylor Hornby's review. Each row has the name of the finding file in the review deliverable `zeronym-22aa9851caf68-high-medium/`. The deliverable is outside this repository. The status is checked against `origin/main` at `4a31cea`. Commit hashes are in this repository.

## Columns

- **Path**: `all` = any deployment, `nym` = the mixnet path only, `process` = documentation, CI or deploy tooling.
- **Status**:
  - `FIXED` (with commit).
  - `MITIGATED` (with commit): the risk is smaller, and part of it remains.
  - `CLEAR`: the fix is clear and not done.
  - `DECIDE`: a person must decide.
  - `MEASURE`: a number is necessary first.
  - `EXTERNAL`: the fix is outside this repository.
- **Test**: the harness that checks the fix.
  - `cargo`: a plain `cargo test`.
  - `cargo+f`: `cargo test --features mixnet-driver` only. A separate CI job runs it.
  - `guard`: `guards.sh`, in CI.
  - `unit`: no check yet. An easy unit test.
  - `intg`: no check yet. An easy integration test on an existing harness.
  - `hard`: no check yet. A test needs new infrastructure.
  - `none`: no machine can test it.
- **Owner**: who can close the finding.

`smoke.sh` needs a live deployed pair and never runs in CI. No finding depends on it.

## Open (9)

| #   | Finding | Path | Status | Test | Owner | Notes |
|-----|---------|------|--------|------|-------|-------|
| H2  | Core linkage survives: wallet leg unpadded, published tx self-timestamping | all | MEASURE | hard | wallet teams | Only the sender can pad. The shim adds no padding (`proxy.rs`, `intercept.rs`). Measure the batch size distribution before the severity is set or wallets are asked |
| H4  | `GetTransaction` flood starves migration diversion | nym | DECIDE | intg | us | 61 Sphinx packets for each unauthenticated request of about 100 bytes. One ingress design with H7 and M17 |
| H7  | SURB-starved lookup replies grow the SDK buffer without bound, then OOM | nym | DECIDE | hard | us | A 64-byte request makes the hub buffer a 64 KiB reply that it can never send |
| M3  | TLS binding verified once by hand, if ever | all | DECIDE | hard | us | A certificate substitution can stay undetected with no time limit. No tool checks the binding again after the audit |
| M16 | Hub Nym identity has no trust anchor | nym | DECIDE | hard | us | The address is the key, fetched over WebPKI on operator DNS |
| M17 | Nym lookup flood starves `GetTransaction` fleet-wide | nym | DECIDE | intg | us | Part of the H4 ingress design |
| M23 | Nym submit acks are never read, so every hub refusal is invisible | nym | DECIDE | intg | us | The clearnet path reads the hub's verdict (`HubClient::submit` in `shim/src/hub.rs`). The Nym path answers the wallet at dispatch (`submit` in `shim/src/nym.rs`) |
| M28 | Shim has neither retransmission bound the hub has | nym | CLEAR | hard | us | The hub has `ZIH_ACK_WAIT_ADDITION_MS`. The shim has no equivalent |
| M32 | Widening the flush window cannot raise the delivered anonymity set | all | MEASURE | none | us | A separate finding from the batch-of-one residual: the named remedies do not deliver. The second half is open: `achieved_batch_size` counts `AlreadyKnown` (`hub/src/batcher.rs`) |

## Mitigated (12)

| #   | Finding | Path | Status | Test | Owner | What remains |
|-----|---------|------|--------|------|-------|--------------|
| H1  | `caution verify` reproduces from a repo the operator nominates | all | MITIGATED `a72364d` | guard | Caution + us | AUDITING.md step 3 re-assembles from this repository and diffs. Taylor calls that step "the whole fix". `caution verify` itself has no change |
| H6  | Hub queue unauthenticated fill destroys migrations silently | all | MITIGATED `64cfd8f` | cargo | us | An Orchard or Sapling submission with no transparent inputs must carry valid proofs, and it has a lane of its own. Anyone can still fill the transparent and unverified lanes for free (`hub/tests/junk_flood.rs`). The unverified lane also takes an Orchard or Sapling transaction with transparent inputs, and its proofs are not checked. An entry carries no submitter identifier, so a quota for each submitter is not possible |
| H8  | Junk `SendTransaction` flood consumes the shim's whole mixnet egress | nym | MITIGATED `a72364d` | cargo | us | The shim refuses a zero-length transaction before it costs a frame. The broader junk flood stays open |
| H10 | Shim submits to every hub, so an operator appends their own | nym | MITIGATED `a72364d` | unit | us | The shim names each hub in a startup warning when more than one is set. Sending to all hubs is the rule. PCR0 and PCR1 measure the config, so an appended hub changes a measurement |
| M1  | Constant tip offset is a tunable expiry-keyed admission filter | all | MITIGATED `1dab855` | cargo | us | On mainnet, a compiled anchor and the clock bound the tip. A steady lead of about 16 blocks remains (`hub/src/batcher.rs` module doc, item b) |
| M2  | Attested enclave console reopenable; `debug.ssh_keys` ungated | all | MITIGATED `a72364d` / EXTERNAL | guard | Caution | Both assemblers exit 2 on `--ssh-key` without `--debug`. The gate of `debug.ssh_keys` on `debug.enabled` is Caution's |
| M15 | Automatic fresh identity permanently invalidates every shim | nym | MITIGATED `a72364d` | unit | us | `address_generation` on `/nym-status` changes only on a real change, with an error log. The fresh-identity fallback stays |
| M19 | Unbounded tip advance drives the flush clock | all | MITIGATED `1dab855` | cargo | us | On mainnet the tracker drops a height outside the band and a climb faster than the chain. One operator who answers for every endpoint keeps the levers in the `hub/src/batcher.rs` module doc |
| M20 | Tip overshoot latches the hub permanently stale | all | MITIGATED `1a6f731`, `1dab855` | cargo | us | Only a new high counts as an advance, and the band bounds an overshoot. An in-band height at boot holds until the chain catches up (item e) |
| M22 | Indexer chooses which batch members reach the chain | all | MITIGATED `a72364d`, `7855ccb` | unit | us | An alarm fires on a split verdict from one endpoint. A burn needs every endpoint to agree. One operator who answers for every endpoint still chooses |
| M24 | Operator-controlled DNS permits a layer-4 relay | all | MITIGATED `a72364d` | guard | us | AUDITING.md step 5 resolves the domain against the Caution-managed target. An auditor sees the relay at audit time only |
| M29 | Every shim teardown path destroys acknowledged submits | nym | MITIGATED `a72364d` | hard | us | Stop, rebuild and death log counts of what they abandon. The SDK has no drain before disconnect, so the loss stays |

## Fixed (21)

| #   | Finding | Path | Status | Test |
|-----|---------|------|--------|------|
| H3  | `deploy.sh` defaults to debug, turning attestation off | process | FIXED `18a45d6` | guard |
| H5  | Hub HTTP lookup path has no concurrency bound (now 64 in flight, then 503) | all | FIXED `7045868` | cargo |
| H9  | `log_verdict` logs migration value balance at INFO | all | FIXED `95707da` | cargo |
| M4  | Auditor recipe omits two checks, names a defence the platform does not use | process | FIXED `718fa6f` | guard |
| M5  | Unknown consensus branch id diverts all shielded traffic (a shim with a hub now refuses it) | all | FIXED `20a5429` | cargo |
| M6  | `deploy.sh` tells operators to expect PCR0/1 failure, accept PCR2 alone | process | FIXED `f56da34` | guard |
| M7  | Egress allowlist discarded by the platform; unrestricted outbound | all | FIXED by Caution's 2026-10-20 release, manifests in `00ad5ae` | guard |
| M8  | Hub README says the attestation binds the binary to `EXPECTED_SHA256` | process | FIXED `718fa6f` | guard |
| M9  | Unbounded indexer response body (now 4 MiB) | all | FIXED `dbab45f` | cargo |
| M10 | Zaino node rejections are never verdicts | all | FIXED `787a465` | cargo |
| M11 | Flush destroys a migration on one unverifiable verdict (a burn now needs every endpoint) | all | FIXED `7855ccb` | cargo |
| M12 | Indexer TLS optional in code, required in every document (`--allow-plaintext-indexer`) | all | FIXED `7045868` | cargo |
| M13 | Liveness probe reads its own send backlog as gateway silence | nym | FIXED `0f45ac9` | cargo+f |
| M14 | Lookup fall-through hands every wallet's txid to the operator's indexer | all | FIXED `c5c429b` | guard |
| M18 | Reorg branch resets `last_advance`, masking a stale tip | all | FIXED `8282211` | cargo |
| M21 | Unauthenticated pre-publication transaction disclosure (a queue hit now has an empty body) | all | FIXED `3f3af40` | cargo |
| M25 | Publish verdict strings are zcashd's vocabulary only (default now `Retryable`) | all | FIXED `94c20b1` | cargo |
| M26 | Reproduce gate has never run on a commit that published a hash | process | FIXED: both reproduce workflows run on push | guard |
| M27 | Shim config has no fail-closed mode (`--require-diversion`) | all | FIXED `7045868` | cargo |
| M30 | Shim proxy has unbounded inbound concurrency (now 256 connections) | all | FIXED `7045868` | cargo |
| M31 | README amount overclaim | process | FIXED `718fa6f` | guard |

Caution enforces the M7 egress rules with iptables on the parent host, outside the attestation, so a malicious parent host can change them. Attested TLS needs TCP 443 to every address, so on 443 only the code contains the traffic.

After the M21 fix, anyone can still learn if a txid is in a hub's queue. This disclosure stays on purpose: a wallet uses the answer to tell "pending" from "never seen". [`THREAT-MODEL.md`](./THREAT-MODEL.md) lists it.

## Roll-up

| Status    | High | Medium | Total |
|-----------|------|--------|-------|
| FIXED     | 3    | 18     | 21    |
| MITIGATED | 4    | 8      | 12    |
| CLEAR     | 0    | 1      | 1     |
| DECIDE    | 2    | 4      | 6     |
| MEASURE   | 1    | 1      | 2     |

By path: 25 `all`, 11 `nym`, 6 `process`.

| Test route | Findings | Runs in CI |
|------------|----------|------------|
| `cargo`    | 17       | yes |
| `cargo+f`  | 1        | yes, separate job |
| `guard`    | 11       | yes |
| `unit`     | 3        | no |
| `intg`     | 3        | no |
| `hard`     | 6        | no |
| `none`     | 1        | never |

29 of the 42 findings have a check that runs in CI. All 29 are fixed or mitigated.

H4, H7 and M17 are one design: a bound on unauthenticated mixnet ingress.
