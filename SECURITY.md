# Security policy

Report vulnerabilities in `zero-indexer` through the Shielded Labs security disclosure group on Signal. Other Shielded Labs software uses the same channel.

## Report a vulnerability

1. Join the group: <https://signal.group/#CjQKICZtmwnx-qJlNzqu9ACZno_s9hMZhELfjod-KBGXVXxUEhA-p8Ai5BgwAVVllZvDV6tb>
2. The group is a triage waiting room. After admission, say only that you have a report. Keep the details out of the waiting room.
3. Shielded Labs moves you into a private group with the relevant people. Disclose the details there.
4. Shielded Labs then removes you from the waiting room.

Keep vulnerability details out of public issues, pull requests and discussions until Shielded Labs agrees to disclosure.

## Scope

In scope:

- The shim (`shim/`).
- The hub (`hub/`).
- The protocol between the shim and the hub: the messages in `proto/` and `wire/`, and the model in `spec/`.
- The live attested endpoints: the shim and hub enclaves on Caution. This includes the build and attestation claims in the [auditor procedure](./AUDITING.md).

Out of scope:

- Wallet-local concerns. In the [wallet app threat model](https://zcash.readthedocs.io/en/latest/rtd_pages/wallet_threat_model.html), these belong to the wallet. Report them to the wallet's maintainers.
- Third-party indexers, including the indexer behind a shim. Report these to their maintainers.
- The other out-of-scope items in the [disclosure policy](./DISCLOSURE-POLICY.md#out-of-scope), for example volumetric denial of service.

[`THREAT-MODEL.md`](./THREAT-MODEL.md) has the threat model and the known limitations.

## Bounties

Shielded Labs does not operate a bug bounty program. At its sole discretion, Shielded Labs may consider a bounty for a critical vulnerability in a mission-critical system. The [disclosure policy](./DISCLOSURE-POLICY.md#bounties) has the terms.

## Embargo and response times

The [Shielded Labs security disclosure policy](./DISCLOSURE-POLICY.md) has the embargo length, response times, safe harbor and trading blackout.
