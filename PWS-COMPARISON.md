# Shim vs Private Wallet Servers

ZODL's Private Wallet Servers (PWS) send every wallet request through an OHTTP relay to a ZODL gateway. Fastly and Cloudflare operate the relays. The ZODL app calls this mode Private connection. The zero-indexer shim is an attested enclave in front of an operator's indexer. It diverts privacy-sensitive sends to a batching hub. Each design wins on different axes.

Checked 2026-12-10 against zero-indexer v0.2.0, ZODL's Android SDK 8.3.0, the ZODL Android app 3.23.0, the `zodl-ohttp` docs and ZODL's announcement of 2026-11-09. The relay and gateway hostnames were last checked against live DNS and TLS on 2026-11-10.

## Who sees what

```mermaid
flowchart LR
  subgraph PWS["PWS (ZODL wallet only)"]
    zw[ZODL wallet] --> fr["Relay (Fastly or Cloudflare)<br/>sees IP"] --> zg["ZODL gateway<br/>sees content"]
  end
  subgraph SHIM["Shim (any wallet)"]
    aw[Any wallet] --> se
    subgraph PH["AWS Nitro parent host, run by Caution: sees IP, upload size, timing"]
      se["Shim enclave (attested)<br/>sees IP + content"]
    end
    se -->|every other RPC| oi["Operator indexer<br/>sees query content"]
    se -->|diverted sends, GetTransaction| hub["Hub enclave (attested)<br/>batches, broadcasts to P2P"]
  end
```

The wallet's TLS session ends inside the shim enclave. To the wallet, the shim is a lightwalletd. The parent host only relays encrypted bytes. The diagram shows the managed Caution deployment we recommend. In BYOC, the operator runs the parent host and sees what it sees. We advise against BYOC.

## Side by side

| | Shim | PWS |
|---|---|---|
| Requests covered | Diverted sends and `GetTransaction`. A diverted send is a transaction with Orchard actions or Sapling data, or a transparent-only spend. Every other RPC reaches the operator. | **All requests: sync, queries, sends.** |
| Trust anchor | **Attestation: reproducible build, all three PCRs checkable by anyone.** | Operator separation: the relay operators and ZODL stay separate. |
| Against an active operator | Caution's parent host sees the IP, upload size and timing. The operator sees forwarded queries, their timing, and the `SendTransaction` missing among them. With the wallet's transparent addresses, at today's batch size of one, that links the wallet to the published transaction ([threat model](THREAT-MODEL.md), Not protected). Larger batches give a conditional anonymity set. We advise against BYOC, which also hands the operator the parent host. | Linking needs a relay operator and ZODL to collude. The `zodl-ohttp` architecture doc leaves timing and size correlation by colluding operators unaddressed. |
| Wallet support | **Any wallet, zero changes.** | ZODL wallet only. On Android, Private is the default for new wallets and for wallets on Automatic since app 3.20.0. We found no iOS release with Private connection. |
| Manual server | **Protected wherever the operator runs the shim with hub diversion on (phase 2).** A forward-only shim (phase 1) only classifies and logs ([OPERATORS.md](shim/deploy/caution/OPERATORS.md)). | Private covers ZODL's gateway only. In SDK 8.0.0, any other server used direct gRPC. The app 3.20.0 notes say that a custom server "stays unchanged". |
| Where content concentrates | **Spread across operators.** | One gateway sees every PWS user's queries. |
| Broadcast | **Hub batches and publishes. P2P sees the hub as origin.** Batch size today: 1. | Sent from ZODL's backend, one at a time. The gateway does not coalesce `SendTransaction`. |
| Upload size | Unpadded from wallet to shim, so the parent host and the ISP see the transaction's length. The shim-to-hub frame has a fixed size. | **Padded. `SendTransaction` goes to 16 KiB, then to multiples of 32 KiB. Other requests go to the next 4 KiB multiple.** A request in the 16 KiB class is likely a send, and the relay sees that. |
| Relays | Not applicable. The wallet connects to the shim directly, or over Tor or Nym. | Several relays per network since SDK 8.2.0. The app shows Private as active only when every relay is independently operated. |
| Key handling | Key born in the enclave. Certificates appear in CT logs. | Signed key config, fetched through a relay and valid for 6 hours. DNS TXT is the fallback. |
| Post-quantum | Hub and shim offer X25519MLKEM768 first, over TLS 1.3 only. The wallet leg is hybrid only when the wallet's TLS stack offers it ([threat model](THREAT-MODEL.md)). | Not checked. |

Bold marks the stronger side of each row.

## Our edges

- The shim works for every wallet today. This includes ZODL users who pick a community server that runs a diverting shim.
- Anyone can check our guarantee. PWS users trust that the relay operators and ZODL stay separate.
- The hub batches broadcasts and hides the origin from P2P. PWS sends each transaction alone from ZODL's backend.

## Gaps to close

- The transparent-address RPCs reach the operator: `GetTaddressTransactions`, `GetTaddressTxids`, `GetAddressUtxos`, `GetAddressUtxosStream`, `GetTaddressBalance` and `GetTaddressBalanceStream`. From them the operator recovers a diverted send's txid and value. The plan is to route them to the project indexer. [ENDPOINTS.md](shim/ENDPOINTS.md) lists the full INTERCEPT set. That set also contains the mempool RPCs and `GetLatestTreeState`.
- The wallet's upload is unpadded, so its size matches it to a batch member. PWS pads its uploads.
- A batch of one gives no anonymity set.

## How the PWS facts were checked

Checked 2026-12-10:

- ZODL's [announcement](https://zodl.com/zodl-is-launching-new-wallet-servers-that-protect-your-privacy/) of 2026-11-09 says that ZODL operates the wallet servers and that Fastly or Cloudflare operates each relay.
- The Android SDK changelog has the configuration changes. Since 8.1.0 (2026-11-16), the app gives the relay and gateway values to the SDK at startup. Since 8.2.0 (2026-11-30), a network can have up to 8 relays. The client chooses a relay for each request and moves a request to another relay only if nothing of it was sent. The latest SDK is 8.3.0 (2026-12-08).
- The Android app's release notes have the user-facing changes: Private connection and its default in 3.20.0 (2026-11-09), and several relays in 3.22.0 (2026-11-30). The app takes its relay and gateway values from the `com.zodl.android:app-config` artifact. The public repositories hold no hostnames.
- The [`zodl-ohttp`](https://github.com/zodl-inc/zodl-ohttp) docs have the padding classes, the 6-hour signed key config and its DNS TXT fallback, and the gateway's logging rules. They say that the gateway never caches, coalesces or resends a `SendTransaction`.
- The latest iOS app tag is 3.17.1 (2026-10-15). Its changelog has no OHTTP entry.

Checked 2026-11-10, not repeated:

- SDK `zcash-android-backend 8.0.0` (published 2026-11-09) held the relay `zodl-ohttp-relay-prod.fastly-edge.com/relay` and the gateway `ohttp-gateway.zodl.com`. Its `isOhttpGateway` check sent any other server over direct gRPC.
- `fastly-edge.com` is Fastly's own domain. Fastly runs its nameservers, and Certainly (Fastly's CA) issues the relay's certificate. Only provisioned subdomains resolve. The relay accepts POST only.
- Under Fastly's [OHTTP Relay docs](https://docs.fastly.com/products/oblivious-http-relay), customers get no control-panel or API access to the service, and PII logging is forbidden. The docs contain no retention period for client IPs.
- The gateway hostname had no public DNS record. The key config was a signed TXT record at `mainnet.ohttp-keys.zodl.com`, valid for 6 hours.
