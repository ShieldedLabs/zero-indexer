# Open questions: cross-party review agenda

This file is an internal agenda. It has platform questions for Caution (Anton), design confirmations for Zooko and Nate, and a security-model checklist for Taylor and Zooko. When a question is settled, put the answer in the document that owns the subject, and remove the question from this file. [`THREAT-MODEL.md`](./THREAT-MODEL.md) owns what is protected. The [README](./README.md) owns the design and its status.

## Open questions for Caution (Anton)

### 1. STEVE wire form over Nym

STEVE is planned for the shim-to-hub channel only. Over Nym, each side's `nym-sdk` client sends fixed-size `SubmitV1` and `AckV1` frames as anonymous messages with reply SURBs. No TCP tunnel or h2 session runs over the mixnet.

**The question for Anton:** does a STEVE session wrap these fixed-size frames as records under the session key? Or must STEVE own the transport?

### 2. STEVE: mutual or one-way?

One-way STEVE is the default: the shim verifies the hub, extracts its key, and derives a session key. That is sufficient for privacy. Mutual STEVE raises the cost of abuse. But it couples every shim to attestation provisioning, and it makes it harder to add a new operator. One-way STEVE, rate limits and the hub's own checks already bound garbage.

**The question for Anton:** must the hub also verify the shim (mutual STEVE, to gate abuse)? Or must the hub accept from anyone, with rate limits (one-way)?

### 3. Egress by gateway identity

The hub serves its Nym address at `GET /nym-address`, and both sides take a gateway list. `request_gateway` takes the gateway's identity. A locked egress allowlist uses IP addresses. A mismatch between the two fails closed inside an enclave that has no console. The shim rotates through its gateways, so the allowlist must cover every gateway in the list.

**The question for Anton:** can egress be allowlisted by gateway identity? If not, can a supported tool resolve a pinned gateway's address at deploy time? Then the allowlist and the pin stay in step.

### 4. Zero ingress and attestation delivery

At this time, `/attestation` is public on the shim and on the hub. The shim relays it to the platform's `bootproofd`. An [auditor](./AUDITING.md) fetches it over HTTPS. A hub with zero ingress listens on nothing public and is reachable only over Nym. Such a hub cannot also serve a public `/attestation` behind the platform's Caddy. Thus the platform must suppress its public `/attestation` and Caddy, or deliver the attestation inline over Nym, with or near the STEVE handshake. Inline delivery needs a defined path for auditors and for the shim's STEVE check.

**The question for Anton:** can the platform suppress the public `/attestation` and Caddy for a service with zero ingress? If so, what is the supported way to deliver the attestation over Nym to the shim and to independent auditors?

### 5. The Rust STEVE SDK timeline

STEVE has a JavaScript SDK. The Rust SDK is in development. The shim's hub-channel client and the hub's STEVE server both need the handshake in Rust. These are the options:

- Wait for the Rust SDK.
- Implement the handshake from its standard primitives.
- Use RA-TLS for the attested channel if STEVE is not ready in time.

**The question for Anton:** what is the Rust STEVE SDK timeline? Which of the three options do you recommend?

### 6. Keymaker quorum walkthrough

All shims encrypt to one shared hub key. An M-of-N keymaker quorum across the consortium organizations (Caution, Nym, Shielded Labs, ZF) keeps and restores that key. The quorum is designed and still to be built. The open item is operational: how the shared key gets to more than one attested hub instance, so that any hub can decrypt for failover. A second item is how the key comes back after a cold boot or an upgrade. A KMS seal to the PCRs does not survive an upgrade.

**The question for Anton:** how does the quorum give the shared hub key to N attested instances? How does the key come back after boots and upgrades?

### 7. Which PCR measures which layer

The hub and the shim are different binaries. They gave byte-identical PCR2 values, and their PCR0 and PCR1 values followed the application. This is an observation from two applications. It is not a confirmed mapping. Caution's Caddy server is outside `EXPECTED_SHA256`, and the PCR that measures it is unknown.

**The question for Anton:** which layer does each PCR measure, and which PCR measures Caddy?

## Design confirmations for Zooko and Nate

- **Publish path.** The hub publishes each transaction to every configured indexer, through `CompactTxStreamer` `SendTransaction` over TLS. Open: must the hub also send direct Zcash P2P `tx` messages to many peers? Must the hub's own egress go over clearnet or over Nym?
- **Flush cadence and margins.** Confirm the 60-block flush (`FLUSH_INTERVAL_BLOCKS`), the 12-block mining margin (`MINING_MARGIN`) and the 18-block delivery lag (`MAX_DELIVERY_LAG`). Check them against real wallet expiry values (`MIN_WALLET_EXPIRY`, 120 blocks), real mining latency and the measured mixnet round trip.
- **JSON-RPC front ends.** The shim intercepts only gRPC `SendTransaction`. A migration sent through a JSON-RPC `sendrawtransaction` front end skips classification and leaks. Wallets use gRPC, so this is outside the near-term scope. Confirm that no operator sends migrations through JSON-RPC.
- **Hosting and funding.** Who hosts and funds the hubs at launch? Caution can cover a demo window. Shielded Labs can subsidize operators or run a donation drive. Nym can run the hub component. This is launch logistics, and it does not block the design.

## For review by Taylor and Zooko

These security claims need expert review before we rely on them.

### The attested edge

- **The threat model.** Are the protected and not-protected lists in [`THREAT-MODEL.md`](./THREAT-MODEL.md) correct and complete? On Nitro the parent host sees the wallet's source IP and can correlate timing. Are there other cross-layer paths that link an IP address to a query?
- **Certificate substitution.** Attestation and Certificate Transparency let an auditor check that a domain serves the attested shim. Do the CT logs fully close certificate substitution for the drop-in URL? (See review finding M3.)
- **TEE hardening.** The design assumes that the enclave resists state rollback and the observation of memory access patterns. Are both achievable on Nitro? What is the residual exposure if not?

### The migration path

- **Anonymity set.** The anonymity set is the cross-operator batch. At low volume a batch holds one transaction, so there is no anonymity. The 2026-08-11 mainnet run tested the mechanics and content privacy at a batch size of one. Is hub-generated cover traffic the correct backstop, and what batch size is sufficient?
- **The fail-safe set.** With a hub, the shim diverts bytes it cannot parse. It refuses an unknown consensus branch, a retired format (V1 to V4) and an empty body. It fails closed on a body it cannot read cleanly, for example a compressed one. Is this set complete? Is it correct to divert unparseable bytes now that diversion holds them for a flush window?
- **The interception set.** The shim intercepts on the gRPC path alone. Its set must contain every backend's routing predicate. One known residual is percent-decoding: the shim compares the path as received. A backend that decodes before it matches can route a request that the shim passes through. tonic and lightwalletd do not decode. The survey covers only the backends we checked.

### Trust and transport

- **STEVE.** Our understanding: one-way, X25519 ECDH with an Ed25519 signature, HKDF-SHA256, CBOR and AES-256-GCM. Is that correct? (Mutual or one-way is question 2.)
- **The trust root.** Privacy at this time depends on AWS and the hardware. Is the plan of a TEE now and PIR later, with different failure modes, the correct long-term answer?
- **Nym.** Nym carries the shim-to-hub hop through a 5-hop mixnet. The wallet-to-shim hop is plain TLS that ends in the enclave. Which transport assumptions need a challenge?

### Wallet requirements and accepted limits

- **Anchor and expiry alignment.** The protection needs wallets that choose identical anchors and expiry heights within a migration epoch, as in ZIP 318. The anchor of a wallet that uses the latest anchor links its transaction. Confirm this with wallet authors, and align the hub's batch granularity with how wallets pick anchors and expiries.
- **Accepted limits.** Two attacks are out of scope by design: active wallet tagging (a false chain or a hold-back that forces an identifiable anchor), and the transaction-size side channel. Are these acceptable, or do they need mitigations?
- **Operator errors.** A lost enclave state or an accidental certificate renewal looks the same as an attack, and gets reported as one. Confirm that operators accept this and can operate carefully, with auto-renewal off and the enclave state guarded.

### Coverage against the wallet threat model

zero-indexer targets the server-side and network-metadata concerns in Taylor's [wallet app threat model](https://zcash.readthedocs.io/en/latest/rtd_pages/wallet_threat_model.html): the surveilling lightwalletd and the compromised lightwalletd. The wallet-local concerns stay with the wallet, as that model states: key and seed storage, memo integrity, dust resilience, wallet fingerprinting and the supply chain. Is that boundary correct?
