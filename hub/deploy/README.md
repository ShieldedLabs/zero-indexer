# Reproducible build: zero-indexer-hub

A StageX build that turns `hub` into one static-musl binary, designed so
that two independent builds of the same commit produce **byte-identical** output.

Sibling of `shim/deploy/`, which does the same for the shim. Read that
README first for the full determinism argument; this one records only what
differs for the hub.

## Why reproducibility is the whole point here especially

The hub is the one component that sees a migration transaction in **plaintext**.
The shim removes the transaction from the operator's link and hands the bytes to
the hub, which re-parses them (telemetry only) and broadcasts them to the
network. So the hub is exactly the party the architecture would otherwise have to
trust blindly.

The zero-indexer trust model refuses that. It hands the auditor one job: rebuild the
hub from source, get the same hash, and check that hash against the one bound
into the enclave attestation. Reproducibility + attestation together say: the
code you read is the code holding your migration in plaintext, and it does
nothing with it but broadcast it. Neither half is worth anything without the
other.

## Files

| File | What it does |
|---|---|
| `assemble.sh` | Builds the throwaway build context out of `git archive HEAD`. Never touches the working tree. |
| `Containerfile` | The build itself. StageX bases pinned by digest, static musl, export stage, busybox runtime. |
| `build.sh` | One deterministic build: extracts the binary and packages the OCI image, printing both hashes. |
| `reproduce.sh` | The proof: two cold builds, compared against each other **and** against `EXPECTED_SHA256`. |
| `SAPLING_NULLIFIERS_SHA256` | The SHA-256 pin of the Sapling nullifier file in the image. It compiles into the binary, so a change to it changes `EXPECTED_SHA256`. |
| `sapling-nullifiers.sh` | Rebuilds the Sapling nullifier file from an indexer and compares its hash with `SAPLING_NULLIFIERS_SHA256`. |
| `EXPECTED_SHA256` | The published binary hash **of the source in this repository** -- not of any deployed enclave. Re-baseline it (and this list) whenever a determinism ingredient changes, which includes any change to `src/`. |
| `caution/` | The attested Nitro-enclave deploy (see `caution/README.md`). |

## What differs from the shim recipe

- **Binary name and entrypoint** (`zero-indexer-hub`, `/zero-indexer-hub`).
- The context is the same shape as the shim's: `hub/`, `vendor/` and `proto/`
  at the context root, with `zebra-chain` (`=15.0.0`) from crates.io, pinned by
  the committed `Cargo.lock`. The hub broadcasts through an indexer's
  `CompactTxStreamer`, so it carries `zero-indexer-proto` exactly as the shim
  does.
- Everything else (StageX bases, `SOURCE_DATE_EPOCH=1`, `codegen-units=1`,
  `crt-static`, `--build-id=none`, committed lockfile, no BuildKit cache mounts,
  rustls on `aws-lc-rs` for the indexer hop, no rocksdb, no `libzcash_script`) is identical to the shim.

## Determinism ingredients (re-baseline the hash when any change)

1. The `docker/dockerfile` frontend digest pinned on line 1 of `Containerfile`.
2. The StageX base digests (`pallet-rust`, `core-busybox`).
3. `RUSTFLAGS`, `SOURCE_DATE_EPOCH`, `CARGO_HOME`, `WORKDIR`.
4. The committed `Cargo.lock`, which pins `zebra-chain` from crates.io by
   checksum, and `proto/src/`. The vendored
   `nym-upgrade-mode-check` (the crypto-common `[patch]` target) and the two
   `webpki-roots` copies (the eMudhra-distrust `[patch.crates-io]` targets) are
   archived too.
5. **Network exception, mixnet-driver build.** The default deploy build
   (`CARGO_FEATURES=mixnet-driver`) keeps the compile RUN's network on, because
   `nym-network-defaults`'s build.rs runs `cargo metadata` over the whole nym
   workspace and pulls git deps (e.g. `nymtech/smoltcp`) not in this crate's lock.
   Determinism is unaffected — every version is lock-pinned, so the network only
   fetches content already addressed by rev/hash — and the two cold builds still
   agree. A fully-offline mixnet build (pre-warm nym's workspace metadata cache in
   the fetch phase, then `CARGO_NET_OFFLINE`) is the follow-up.
6. The Sapling nullifier file: its release URL and the `ADD --checksum` in
   `Containerfile`, and `SAPLING_NULLIFIERS_SHA256`, which compiles into the
   binary. `guards.sh` checks that the two digests are equal.

## Reproduce it

```sh
sh hub/deploy/reproduce.sh
```

Two cold `linux/amd64` builds (Rosetta on an arm64 Mac is fine), compared to each
other and to `EXPECTED_SHA256`. `.github/workflows/zero-indexer-hub-reproduce.yml`
runs the same script on a native x86_64 runner as the independent second machine.

`EXPECTED_SHA256` tracks `main`, so between deploys it is AHEAD of the fleet and
is meant to be. Nothing verifies a running enclave against it: `caution verify`
rebuilds from the app-source snapshot that deploy pushed, and that snapshot's
`PROVENANCE` carries the hash of the binary actually inside the enclave. Which
deployment carries which binary is recorded per deploy, not here.

## Check the pinned file

The image carries the Sapling nullifiers of mainnet blocks 419,200 to
3,428,142 as one file. `reproduce.sh` fetches it and compares its hash with
`SAPLING_NULLIFIERS_SHA256`. To check the pin against the chain, rebuild the
file from two independent indexers:

```sh
sh hub/deploy/sapling-nullifiers.sh --indexer <ip:port> --tls <name>
```

Each run must print `MATCH`.
