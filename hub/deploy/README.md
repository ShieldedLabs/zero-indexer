# Reproducible build: zero-indexer-hub

This StageX build turns `hub` into one static-musl binary. Two independent
builds of the same commit give **byte-identical** output. The sibling
`shim/deploy/README.md` has the full determinism argument. This README records
only what is different for the hub.

## Why reproducibility is the whole point here especially

The hub sees each diverted transaction in **plaintext**. It verifies the
proofs, holds the transaction for the batch and broadcasts it. Thus the hub is
the party that the architecture must otherwise trust blindly. An auditor
rebuilds the hub, gets the same hash, and verifies the enclave's attestation
against a rebuild of the published tree. Each half is worthless without the
other. [`AUDITING.md`](../../AUDITING.md) has the procedure.

## Files

| File | What it does |
|---|---|
| `assemble.sh` | Builds the build context from `git archive HEAD`. It does not change the working tree. |
| `Containerfile` | The build: StageX bases pinned by digest, static musl, an export stage and a busybox runtime. |
| `build.sh` | One deterministic build. It extracts the binary, packages the OCI image and prints both hashes. |
| `reproduce.sh` | Two cold builds, compared with each other **and** with `EXPECTED_SHA256`. |
| `sapling-nullifiers.sh` | Rebuilds a Sapling nullifier file from an indexer and compares it with the file in `hub/data/`. |
| `EXPECTED_SHA256` | The binary hash **of the source in this repository**. A deployed enclave can run an older build. Re-baseline it when a determinism ingredient changes. Each change to `src/` is one. |
| `caution/` | The attested Nitro-enclave deploy (see `caution/README.md`). |

## What differs from the shim recipe

- The binary and the entrypoint are `zero-indexer-hub` and `/zero-indexer-hub`.
- The default build sets `CARGO_FEATURES=mixnet-driver`, so the binary
  contains the Nym client. `--build-arg CARGO_FEATURES=` (empty) gives a
  clearnet-only hub.
- The build context has `hub/`, `vendor/`, `proto/` and `wire/` at its root,
  as the shim's does. The hub broadcasts through an indexer's
  `CompactTxStreamer`, so it contains `zero-indexer-proto`. The hub reads the
  shim's frames and lane rules from `zero-indexer-wire`.

All other items are identical to the shim. Examples are `SOURCE_DATE_EPOCH=1`,
`codegen-units=1`, `crt-static`, `--build-id=none`, no BuildKit cache mounts,
and rustls on `aws-lc-rs`. The hub has no rocksdb and no `libzcash_script`.

## Determinism ingredients (re-baseline the hash when any change)

1. The `docker/dockerfile` frontend digest, pinned on line 1 of `Containerfile`.
2. The StageX base digests (`pallet-rust`, `core-busybox`).
3. `RUSTFLAGS`, `SOURCE_DATE_EPOCH`, `CARGO_HOME`, `WORKDIR`.
4. The committed `Cargo.lock` (it pins `zebra-chain` `=15.0.0` from crates.io
   by checksum), `proto/src/` and `wire/src/`. The archive also contains the vendored
   `nym-upgrade-mode-check` (the crypto-common `[patch]` target),
   `nym-sphinx-chunking` (the fragment-cap `[patch]` target), and the two
   `webpki-roots` copies (the eMudhra-distrust `[patch.crates-io]` targets).
5. **Network exception for the mixnet-driver build.** The compile `RUN` keeps
   the network on. The `build.rs` of `nym-network-defaults` runs
   `cargo metadata` over the whole nym workspace, and this fetches git
   dependencies that are not in this crate's lock. Our `--frozen` lock and
   nym's own lock pin each version, so the two cold builds still agree. A
   fully offline mixnet build is a follow-up.
6. The Sapling nullifier files `hub/data/sapling-nullifiers-<network>.bin`,
   which Git LFS stores. They compile into the binary through
   `include_bytes!`. When Git LFS is absent, the checkout holds pointer files,
   and the build stops on a length check.

## Reproduce it

```sh
sh hub/deploy/reproduce.sh
```

The script does two cold `linux/amd64` builds and compares them with each
other and with `EXPECTED_SHA256`. Rosetta on an arm64 Mac is fine.
`.github/workflows/zero-indexer-hub-reproduce.yml` runs the same script on a
native x86_64 runner as the independent second machine.

`EXPECTED_SHA256` tracks `main`, so between deploys it is ahead of the fleet.
No tool compares a running enclave with it. `caution verify` rebuilds from the
app-source tree that the deploy pushed. The `PROVENANCE` file in that tree
records the source commit and its `EXPECTED_SHA256` value.

## Check the pinned file

The binary carries the Sapling nullifiers from Sapling activation to NU6.3
for two networks:

| File | Blocks |
|---|---|
| `hub/data/sapling-nullifiers-mainnet.bin` | 419,200 to 3,428,142 |
| `hub/data/sapling-nullifiers-testnet.bin` | 280,000 to 4,133,999 |

A unit test checks the SHA-256 of each file. To check a file against the
chain, rebuild it from two independent indexers:

```sh
sh hub/deploy/sapling-nullifiers.sh <mainnet|testnet> --indexer <ip:port> --tls <name>
```

Each run must print `MATCH`.
