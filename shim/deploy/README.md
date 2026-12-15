# Reproducible build: zero-indexer-shim

This directory contains a StageX build that makes `shim` into one static-musl binary. Two independent builds of the same commit give a **byte-identical** binary.

## Why reproducibility is the whole point

An auditor of a live shim does two checks, and each check needs the other:

1. **Reproduce the build.** Two independent builds of a commit give the same binary hash. This directory and `EXPECTED_SHA256` are for this check.
2. **Verify the attestation.** `caution verify` rebuilds the enclave image and compares its PCRs with the live attestation.

An attestation contains PCR measurements of the loaded image. It does not contain a binary hash. A deterministic build is necessary for the PCR comparison to have a meaning. The full procedure is in [AUDITING.md](../../AUDITING.md).

## Files

| File | What it does |
|---|---|
| `assemble.sh` | Makes the build context from `git archive HEAD`. It does not change the working tree. |
| `Containerfile` | The build. StageX bases pinned by digest, static musl, an export stage and a busybox runtime stage. |
| `build.sh` | One build. It extracts the binary, packages the OCI image and prints the two hashes. |
| `reproduce.sh` | Two cold builds. It compares them with each other **and** with `EXPECTED_SHA256`. |
| `EXPECTED_SHA256` | The published binary hash of the source in this repository. `reproduce.sh` and CI read it. |
| `caution/` | The attested Nitro-enclave deploy. See [caution/README.md](caution/README.md). |

`.github/workflows/zero-indexer-shim-reproduce.yml` runs `reproduce.sh` on a native x86_64 runner on each push and pull request that touches `shim/`, `vendor/`, `proto/`, `wire/` or the workflow file. The workflow runs the script itself, so CI does the same command that an auditor does, with the same `EXPECTED_SHA256` comparison.

Run the three scripts from a directory in a checkout. Each script finds the repository root with `git rev-parse --show-toplevel`.

## Platform, stated plainly

The build is `linux/amd64` and targets `x86_64-unknown-linux-musl`. There is no arm64 variant.

- Each pinned StageX image is published for amd64 only. An arm64 build must use other base images, and the reproducibility argument depends on the pinned bases.
- amd64 is also the AWS Nitro enclave target.
- On an arm64 Mac, the build runs under Rosetta emulation.

Do not point `CARGO_TARGET_DIR` at a macOS bind mount. An exploratory `docker run -v` build of this crate through VirtioFS took 34 minutes. The Containerfile builds on the container's own filesystem.

## Determinism ingredients

Re-baseline the hash when you change one of these items.

- **Each image is pinned by sha256 digest.** There are three images:

  | Image | Digest | Role |
  |---|---|---|
  | `stagex/pallet-rust:1.96.0` | `sha256:abe9b95c…73dc` | builder base; **this is the toolchain pin** |
  | `stagex/core-busybox:1.38.0` | `sha256:e4a30addc…c181` | runtime base |
  | `docker/dockerfile:1.26.0` | `sha256:ecfaec9ed…fc32` | the BuildKit **frontend**, which parses this Containerfile into LLB |

  The frontend controls how each `COPY`, `RUN` and export directive becomes the build graph. The floating `docker/dockerfile:1` tag moves between releases. With a new frontend release, the LLB and thus the OCI manifest digest can change. Change a digest only with a hash re-baseline in the same change.
- `SOURCE_DATE_EPOCH=1`.
- `RUSTFLAGS`: `-C codegen-units=1`, `-C target-feature=+crt-static`, `-C linker=clang -C link-arg=-fuse-ld=mold` and `-C link-arg=-Wl,--build-id=none`. The binary is fully static musl with no dynamic loader.
- `CARGO_INCREMENTAL=0`.
- **Fixed in-image paths.** `WORKDIR /usr/src/app/shim` and `CARGO_HOME=/usr/local/cargo`. rustc embeds absolute paths, and the recipe does not use `--remap-path-prefix`. **A rebuild at a different in-image path gives a different hash.** Host paths have no effect.
- `cargo fetch --locked`, then `cargo build --frozen`. The committed `Cargo.lock` is the authority, and a drift from it stops the build.
- **The cargo features.** `CARGO_FEATURES` is `mixnet-driver` by default. This feature links `nym-sdk`. `--build-arg CARGO_FEATURES=` (empty) builds the clearnet-only shim. The two builds have different hashes. `EXPECTED_SHA256` is the hash of the default build.
- **Network exception.** The compile `RUN` has network access. The `build.rs` of `nym-network-defaults` runs `cargo metadata` over the whole nym workspace. That resolves git dependencies (for example `nymtech/smoltcp`) that are not in this crate's lockfile. Each version is pinned by this crate's lock or by nym's committed lock at its pinned tag. Thus the network gets only content that a revision or a hash identifies. The clearnet build does not need this network access.
- **No BuildKit cache mounts.** `docker build --no-cache` does not clear cache mounts, so a recipe with cache mounts cannot give a cold-build proof.
- **The context comes from `git archive HEAD`.** `git archive` sets the mtime of each file to the commit timestamp, so mtimes are the same on each machine. The Containerfile also comes from the archive. Each script builds with `-f "$CTX/shim/deploy/Containerfile"`, and never with the working-tree copy.
- **`umask 022` and `tar -xp` in `assemble.sh`.** The context file modes are the committed modes. At this time no context file gets into a shipped layer. These settings keep the OCI digest the same on all hosts if a `COPY` from the context is added to the runtime stage.
- **`assemble.sh` is POSIX sh with `set -eu` and no pipelines.** Callers run it as `sh assemble.sh`, and on Debian and Ubuntu `/bin/sh` is dash. dash has no `-o pipefail`. Each `git archive` writes a tar file, so `set -e` sees its exit status.
- **No `rust-toolchain.toml`.** The pallet-rust digest is the toolchain pin. A toolchain file with a different channel makes rustup download a toolchain. The download uses the network and breaks determinism. Do not add one.

The OCI image is a separate claim, and it is weaker than the binary claim. `build.sh` packages it with `--output type=oci,rewrite-timestamp=true,force-compression=true` and `SOURCE_DATE_EPOCH=1`. The runtime stage removes the emSign ECC Root CA - G3 root from the system CA bundle. This removal changes the OCI digest only.

The shim has no rocksdb and no `libzcash_script`, so the recipe has none of their link flags. The Containerfile comments list the flags that the zebrad and zainod recipe uses. If the link fails after a dependency change, add those flags again before other debugging.

## The build context

`assemble.sh` archives the crate and its path dependencies from `git archive HEAD`. The context root contains:

```
shim/                                  the crate, including deploy/
vendor/nym-upgrade-mode-check/         the crypto-common [patch] target
vendor/webpki-roots-0.2{4.0,5.4}/      the eMudhra-distrust [patch] targets
proto/                                 zero-indexer-proto: Cargo.toml and src/
wire/                                  zero-indexer-wire: Cargo.toml and src/
```

`shim/`, `vendor/`, `proto/` and `wire/` are siblings, as in the repository. Thus the `../vendor/*`, `../proto` and `../wire` paths in the shim's manifest resolve with no change. **No manifest is edited.** `zebra-chain` (`=15.0.0`) comes from crates.io during `cargo fetch --locked`, pinned by the checksum in `Cargo.lock`.

The gRPC code in `proto/src/` is committed generated code. `zero-indexer-proto` has no build script, and the image has no protoc. `proto/gen` makes the code again on a developer machine. The `proto` job in `zero-indexer-guards.yml` makes sure that the committed files agree with the generator.

Nothing under `shim/deploy/` is compiled. The shim has no `build.rs`. The `include_bytes!` calls in `src/` read test fixtures in `#[cfg(test)]` modules only. Thus a change to a document or a script in `deploy/` does not move the binary hash.

## Usage

```sh
# one build: binary and OCI image, prints both hashes
sh shim/deploy/build.sh

# two cold builds, compared with each other and with EXPECTED_SHA256
sh shim/deploy/reproduce.sh
```

The artifacts go outside the checkout, so `git status` stays clean:

- `build.sh` writes to `../zero-indexer-shim-build/` (`bin/zero-indexer-shim` and `zero-indexer-shim.tar`). It sends extra arguments to `docker build`, for example `--no-cache`.
- `reproduce.sh` writes to `../zero-indexer-shim-reproduce/` (`out1/` and `out2/`).

Set `OUT` and `CTX` to change the artifact and context directories. `reproduce.sh` reads `EXPECTED` too. An empty `EXPECTED` skips the comparison with the published hash for that run only.

### Re-baseline the hash

A change to `shim/src/`, `shim/Cargo.toml`, `shim/Cargo.lock`, `proto/src/`, `wire/src/`, `vendor/` or a determinism ingredient moves the binary hash. Because `assemble.sh` archives `HEAD`, measure the hash from committed source only.

1. Commit the source change.
2. From that commit, run `EXPECTED= sh shim/deploy/reproduce.sh`. Both builds must agree.
3. Write the new hash into `EXPECTED_SHA256`. Add a `| **current**` row to the table below, and change the old current row to superseded. Put the two files in one commit.
4. Run `sh shim/deploy/reproduce.sh` again, or let CI run on the push. The output must show `MATCHES PUBLISHED`.

The commit in step 3 changes no compiled input, so the hash from step 2 stays correct. `guards.sh` fails if the current row and `EXPECTED_SHA256` are different.

## Recorded hashes

Do not put a hash in this table by hand. A wrong hash in an audit document is worse than no hash. `EXPECTED_SHA256` is the machine-readable copy. If the table and the file disagree, the file is correct.

The rows describe what the **source in this repository** builds. They do not describe what a deployment runs. To verify a live shim, a verifier runs `caution verify` against the app-source snapshot of that deploy. The `PROVENANCE` file of that snapshot contains the hash of the binary in that enclave. Between deploys, the current row is ahead of the deployed shims. Where a superseded binary belongs to a deployment, its row names that deployment.

Older rows contain paths, workflow names (`zeronym-shim-reproduce`) and run numbers from the zero repository, where this crate was at `zeronym/shim`. Some commits in the rows are pull request branch commits that a squash merge removed from `main`.

| | binary sha256 | what it was built from |
|---|---|---|
| **current**, zebra-chain 20 and the final librustzcash crates | `a61634fa9df3940e0c50331503d8d65cfff6d1d8e81412335af8223be1b29ffd` | one commit, `4f01142` on `deps/zebra-chain-20`: `zebra-chain` moves from 19.0.0 to 20.0.0, and `orchard`, `sapling-crypto`, `zcash_primitives`, `zcash_protocol` and `zcash_transparent` move from their pre-releases to 0.17.0, 0.10.0, 0.32.0, 0.12.0 and 0.13.0 (lockfile also `zcash_address` 0.15.0, `zcash_script` 0.7.1, `zpq-blake2-160` 0.4.0). No `src/` change and no recipe change. Measured by `zero-indexer-shim-reproduce` across four cold builds, two runs of two (push run 49642620929 and pull_request run 49642671519) on x86_64 at `4f01142`, all agreeing. |
| superseded, a retired Sapling transaction that missed its lane is refused | `d116ced4a6e6ee15078d3ba508eeb75c976d92a7167338df4d370132ba68a085` | one commit, `3e3da05` on `refactor/wire-crate`: with a hub, `intercept.rs` refuses a V1 to V4 transaction that carries Sapling data whether or not it fits its lane. The shared ZIP 218 cost is unchanged. No recipe change. Measured by `zero-indexer-shim-reproduce` across four cold builds, two runs of two (push run 49575337838 and pull_request run 49575354255) on x86_64 at `3e3da05`, all agreeing. |
| superseded, the wire frames and lane rules from zero-indexer-wire | `2a19afc24c5cc3ff1b7a23ca84658201d610458057fd15c6576e8c0f0b213594` | three commits, `e6a8b25`, `6d716af` and `3824f08` on `refactor/wire-crate`: the shim takes the v1 wire frames and the lane rules from the path crate `zero-indexer-wire` (`wire/`), and the build context carries `wire/`. The Sapling lane cost now counts 2 for each JoinSplit, as ZIP 218 and the hub do, so a V4 transaction with Sapling data and JoinSplits near its lane cap now passes through, where before it was refused. No recipe change. Adds the path dependency `zero-indexer-wire`; no third-party crate change. Measured by two local cold builds at `01a341d` on arm64 under Rosetta, agreeing; confirmed by `zero-indexer-shim-reproduce` across four cold builds, two runs of two (push run 49363072977 and pull_request run 49363146274) on x86_64 at `de137a4`, all agreeing. |
| superseded, the divert decision as a pure function, on main after #84 | `1833fecfd8ce96a0686e517ac54e5523b41b58b6e0630d8db2489d3511082d2f` | the merge `9242fde` on `claude/kani-t1-shim-wire`: `classify.rs` moves the divert decision into `DivertFacts::divert`, a pure function over the booleans and counts it reads, with the same verdict for every transaction. No recipe change and no dependency change. Measured by `zero-indexer-shim-reproduce` across four cold builds, two runs of two (push and pull_request) on x86_64 at `9242fde`, all agreeing. |
| superseded, the mixnet driver waits on the Nym SDK's send backlog | `5d0e8204147b7d3d28d2c78998fcc70b25618fa720184e6762888ca0c0bf072f` | four commits, `83fd739`, `0b60c60`, `00af8a1` and `fae75b7` on `shim/nym-send-backlog`, merged with main at `5b01e0d`: `nym_driver.rs` takes no new frame while the Nym SDK holds 48 or more unsent packets on its general lane, makes the inbound liveness check progress-aware (deferring at most twice per silence while the backlog shrinks), and includes `sdk_queued_packets` in `report_abandoned!`. Shim code only, `mixnet-driver` feature. No recipe change and no dependency change. Measured by `zero-indexer-shim-reproduce` across four cold builds, two runs of two (push and pull_request), all agreeing. |
| superseded, zebra-chain 19 and the NU8 turnstile policy | `02e3f95b8262cdde0abc02a6d31ce050bbf311639bfe83de1f1f23bfeef59fa0` | one commit, `9fc6c53` on `claude/sleepy-kirch-e881a3`: `zebra-chain` moves from 15.0.0 to 19.0.0, which parses V7 transactions (ZIP 248), and `classify.rs` counts post-quantum inputs (ZIP 273) for the transparent-only arm and passes through a transparent-only spend too large for the hub frame. No recipe change. Measured by the shim reproduce workflow on the push (run 49184024541), two cold builds on x86_64 agreeing. |
| superseded, unparseable bytes are refused | `e22dd010002393bdf90c999f4f5e0912dfa92bce3adacd10ad3dca3e57fe2d21` | two commits, `af51974` and `e26498d` on `shim/refuse-unparseable`: `intercept.rs` refuses a `SendTransaction` whose bytes do not parse as one transaction that occupies every byte, with a `SendResponse` error in place of diverting it. No recipe change. Measured by `EXPECTED= sh shim/deploy/reproduce.sh` on arm64 under emulation at `e26498d`, two cold builds agreeing; the shim reproduce workflow on the pull request confirms it on x86_64. |
| superseded, hybrid post-quantum TLS key exchange | `ce5eca65d4146cf3fb5fa021c1826d4320e22a26d624f18b97f14a7a5419dadd` | eight commits, `0b923d8`, `a725334`, `0c0f20d`, `4746608`, `5d281c5`, `96ab14d`, `1b7ad7b` and `4c5bde0` on `feat/pq-tls-key-exchange` (issue #57), merged with main at `aaf73d0` and `0475348`: rustls moves from `ring` to `aws-lc-rs` with X25519MLKEM768 first and TLS 1.3 only, client configs disable session resumption, and a timer-driven probe publishes `backend_tls_probe_group` on `/nym-status`. `rustls-acme` moves to `aws-lc-rs`, and its ACME client uses the same TLS 1.3 client config. No recipe change. Measured by the `zero-indexer-shim-reproduce` run 48159954710 on x86_64 at `794948a`, two cold builds agreeing. |
| superseded, Sapling divert | `3e02115c2e87b45490e830f02502a15f36ebee7704019b94eeb9bad622956a5e` | two commits, `569eda0` and `c417b49`, merged with main at `214ee07`: `classify.rs` gains a third divert arm for transactions that carry Sapling data, and passes through a Sapling transaction whose cost is over its hub lane's share; `intercept.rs` gains two log fields. No recipe change and no dependency change. Measured by `zero-indexer-shim-reproduce` across four cold builds, two runs of two (push and pull_request), all agreeing. |
| superseded, the `/attestation` relay is bounded | `2d72e5aeb151024a577410274e38dd5614f4beb882078bc6cc1da7004b51a53f` | five commits, `f591cddc`, `07b71411`, `7737bfb3`, `bec7551b` and `9573ff4f`, merged with main at `ff5349ce`: `proxy.rs` bounds the `/attestation` relay to bootproofd with a 64 KiB body cap, a 30 s body deadline, the shared body budget, 16 permits per listener, a 5 s dial deadline, a 30 s response-head deadline and a 60 s connection deadline. It sends the exact `Content-Length` of each non-empty body, and it answers failures with plain HTTP status codes (400, 405, 415, 502, 504). `intercept.rs` opens `read_body` to it. No recipe change and no dependency change. Measured by `zero-indexer-shim-reproduce` across four cold builds, two runs of two (push and pull_request), all agreeing. |
| superseded, trailing bytes after a transaction are rejected | `e8f53b02192f2c8d8c8b966b4b2ae26f4555ec69bd60449064056dbe0d89759e` | one commit, `11f8dd29`: `classify.rs` gains `parse_exact`, which parses one transaction that occupies every byte, and the classifier, the lookup guard in `intercept.rs` and `local_txid` in `nym.rs` use it. No recipe change and no dependency change. Measured by `zeronym-shim-reproduce` across four cold builds, two runs of two (push and pull_request), all agreeing. |
| superseded, clippy fixes | `113d1609992a8fbbfb32ca99fbf1dfe8da7a7438c72892046fe2cb8b857c7829` | one commit, `d70fe023`: in `intercept.rs` a `Bytes::from` on a value that is already `Bytes` goes away, which shortens the file by two lines, and `nym_driver.rs` uses `is_empty()`. The hash moved because the source line numbers the binary embeds moved. No recipe change and no dependency change. Measured by `zeronym-shim-reproduce` across four cold builds, two runs of two (push and pull_request), all agreeing. |
| superseded, gRPC types from zero-indexer-proto | `20ffe736f5a15dac34970b9ce54ec3c153d7ec10678923ffc5f31d60a26f0dfd` | one commit, `d83157dc`: the gRPC types come from the path crate `zeronym/proto` (`zero-indexer-proto`) in place of crates.io `zaino-proto` 0.6.0, and the context gains `proto/`. The generated code equals the `zaino-proto` 0.6.0 output apart from the module path. `Cargo.lock` drops `zaino-proto` and its build-only packages. No change to shim behavior. Measured by `zeronym-shim-reproduce` across four cold builds, two runs of two (push and pull_request), all agreeing. |
| superseded, a transaction on an unknown consensus branch is refused | `72e57bc05534c0509c1923022157089425556bbb476c43e4639a69f9918add7a` | two commits, `f1213bbb` and `cc2f44f3`: with a hub configured, `intercept.rs` answers a V5 or V6 transaction on a consensus branch the build does not know with a `SendResponse` error and sends it nowhere, and its per-send log line says `diverted_in_production=false` for a send the shim refuses. No recipe change and no dependency change. Measured by `zeronym-shim-reproduce` across four cold builds, two runs of two (push and pull_request), all agreeing. |
| superseded, `/healthz` reports a build the chain has moved past | `19c6f804c3eca8d38e426310bf77ca350f21203e9121031cfbb683997afaa6ea` | one commit, `c6125fb8`: `/healthz` answers `503` once the hub returns a lookup reply on a consensus branch the build does not know, and `intercept.rs` logs that case once per process. No recipe change and no dependency change. Measured by `zeronym-shim-reproduce` across four cold builds, two runs of two (push and pull_request), all agreeing. |
| superseded, a diverted V1 to V4 transaction is refused | `22f84e60e097d8a56992c3a7aaaf037216b85f6fbcff33928e36fe48b0be75e1` | one commit, `1253bd5b`: `intercept.rs` answers a V1 to V4 transaction that would have been diverted with a `SendResponse` error and sends it nowhere, since ZIP 2003 retired those formats at NU7. No recipe change and no dependency change. Measured locally across two cold builds under `linux/amd64` emulation on an arm64 Mac, agreeing. |
| superseded, zebra-chain 15 for NU7 | `da854e1089eb97a5f69d744d73333b43e37d60800141c237f74236f907272565` | one commit, `db090893`: `zebra-chain` moves from `=12.0.0` to `=15.0.0` so the shim parses NU7 transactions, and `classify.rs` asks `has_orchard_shielded_data()` in its two Orchard checks. `Cargo.lock` moves with the pin. No recipe change. Measured by `zeronym-shim-reproduce` across four cold builds, two runs of two (push and pull_request), all agreeing, and matched by two local cold builds. |
| superseded, zebra-chain and zaino-proto from crates.io | `df8af3903debd383d59e4ca2d66b78792009d7ebc66f96bc6ed61996e09a94cb` | two commits, no change under `src/`. (1) `af51d850`: `zebra-chain` and `zaino-proto` move from the `zebra/` and `zaino/` path dependencies to crates.io, pinned `=12.0.0` and `=0.6.0`, and the context drops both subtrees. crates.io `zebra-chain` 12.0.0 carries the subtree's `src/`, and `zaino-proto` 0.6.0 differs only in a `build.rs` that is inert with `PROTOC` unset. `Cargo.lock` moves both crates (and the dev-only `zebra-test`) from path to registry. (2) `6a71bdcd`: the context root holds `shim/` and `vendor/`, so the in-image crate path is `/usr/src/app/shim`. The hash moved because the embedded source paths and the symbol hashes moved. On throwaway builds with a shared `--remap-path-prefix` and v0 symbol mangling, each pair has the same set of distinct normalized function bodies, and on the published binaries the absolute-path strings change only by those prefixes. Measured locally across two cold builds per commit on an arm64 Mac under Rosetta, agreeing. |
| superseded, buffered request bodies share one byte budget | `8d7f437d6f96f089f581a0242d30345a16d122f636d5c53911ea98e5471a7167` | two source files (`96dfa790`, `ef5bebb5`, `d9fd89dd`, `4fb44614`, `11cd816f`, `39d2a0fa`, merged with main at `20d4cb64`): `intercept.rs` reads `SendTransaction` bodies, and `GetTransaction` filters when a hub is configured, through `read_body`, which copies each chunk into one owned buffer and charges a 256 MiB budget shared across the listener (`BODY_BUDGET_BYTES`) before the buffer grows, again for the decoded transaction before decoding, and for request trailers; a request over the budget is answered UNAVAILABLE. A forwarded body's bytes own its charge (`Bytes::from_owner` in `ReplayBody`), and the body keeps a reference until its trailers are handed off, so the charge is returned only when h2 and the body have both dropped them. `proxy.rs` creates the budget per listener. No recipe change, and no change to the binary's dependencies: `h2`, already compiled in through hyper, becomes a dev-dependency for a test, so `Cargo.toml` and `Cargo.lock` move. Measured by `zeronym-shim-reproduce` across four cold builds, two runs of two (push and pull_request), all agreeing. |
| superseded, a wallet connection holds at most 2 MiB of indexer data | `168132372dca87794c288e9bc570fbeb289bd09518251647985c17c94c6b10dd` | one source file (`38973a90`, `aa92678d`): `proxy.rs` gives the indexer-facing HTTP/2 client its own windows, 256 KiB per stream and 1 MiB per connection (`UPSTREAM_STREAM_WINDOW`, `UPSTREAM_CONNECTION_WINDOW`), and sets `max_send_buf_size(16 KiB)` and `max_concurrent_streams(32)` on the wallet-facing HTTP/2 server; the wallet-facing windows stay 2 MiB and 8 MiB. No dependency or recipe change. Measured by `zeronym-shim-reproduce` across four cold builds, two runs of two (push and pull_request), all agreeing. |
| superseded, a hub `404` means absence only with the not-found body | `8ff163d78e9d25f1b049d1ecc06768901d33989edfece99dee8b0446aef23c7f` | one source file (`4b6bb419`): `hub.rs` maps a lookup `404` to `NotFound` only when its body is exactly `transaction not found`, the bytes every hub with a lookup route sends; any other `404` is an error and fails closed. No dependency or recipe change. Measured by `zeronym-shim-reproduce` across four cold builds, two runs of two (push and pull_request), all agreeing. |
| superseded, transparent-only spends diverted | `80ed3b24825a4957789b4f98911edf65c7328745336e8f45eac8d0afb0a16bff` | two source files (`c1d733fb`): `classify.rs` gains `is_transparent_only_spend`, a second arm of the divert predicate (a transaction that spends a prevout and has no Sprout, Sapling, Orchard or Ironwood data, the shape of the second leg of a ZIP 320 TEX payment), and a `transparent_only` evidence field; `intercept.rs` logs that field at DEBUG only. No dependency or recipe change. Measured by `zeronym-shim-reproduce` across four cold builds, two runs of two (push and pull_request), all agreeing. |
| superseded, eMudhra roots dropped from nym-sdk's old TLS stack | `54038779826ae4f27a2a3e540a5ca99e163b89d95f5e796c3b667918277408bc` | dependency and source inputs, on top of the row below. (1) `webpki-root-certs` 1.0.9 to 1.0.10 in `Cargo.lock`. (2) Two vendored crates, selected by `[patch.crates-io]` in `Cargo.toml` and archived into the context by `assemble.sh`: `zeronym/vendor/webpki-roots-0.24.0` and `zeronym/vendor/webpki-roots-0.25.4`. They replace crates.io `webpki-roots` 0.24.0 (checksum `b291546d…`) and 0.25.4 (checksum `5f20c57d…`), which the mixnet-driver build links through nym-sdk's tungstenite 0.20 under `rustls-webpki` 0.101.7. Each `src/lib.rs` is the published file with two `TrustAnchor` blocks deleted and nothing else changed: emSign ECC Root CA - G3 and AAA Certificate Services, the two roots the compromised eMudhra intermediates chain to. To reproduce, diff each against the published crate (`src/lib.rs` sha256 `d05740e2…` for 0.24.0, `499357b3…` for 0.25.4). The `Cargo.toml` of each is slimmed to package metadata, plus the `rustls-webpki` dependency for 0.24.0. No change under `src/`, no recipe change for the binary. The runtime image also drops emSign ECC Root CA - G3 from the system CA bundle (a `RUN awk` after the bundle `COPY` in `Containerfile`), which moves the OCI digest but leaves this binary untouched. Measured by `zeronym-shim-reproduce` across four cold builds, two runs of two (pull_request and push), all agreeing. |
| superseded, eMudhra intermediates distrusted | `a24052e572bc6efbe46c27880d62457c96268df6baf3918ac70ac596d9787df8` | lockfile only: `webpki-roots` 1.0.9 to 1.0.10 drops the emSign ECC Root CA - G3 root, and `rustls-webpki` 0.103.13 to 0.103.16 rejects chains through the eight eMudhra intermediates whose keys were disclosed as compromised on 2026-10-20. Both feed the backend and hub hops' `RootCertStore` in `tls.rs`. No source change, no recipe change. Measured by `zeronym-shim-reproduce` across four cold builds, two runs of two (pull_request and push), all agreeing. |
| superseded, broadcast-only mode rejects near-miss paths | `51a2cd8bf3b150fae16a0f0928f30cfd19f3cbc19f93ccbcefddabe890624064` | one source file (`c84fd52d`): in broadcast-only mode `served_when_broadcast_only` in `proxy.rs` now rejects `Route::InterceptNearMiss`, so a path that only spells `SendTransaction` answers UNIMPLEMENTED instead of being classified and relayed. With the flag off near-miss paths are still classified. No recipe change, no dependency change: `Cargo.toml` and `Cargo.lock` are untouched. Measured by `zeronym-shim-reproduce` across four cold builds, two runs of two, all agreeing. |
| superseded, broadcast-only mode | `9986b70b5611493d35a2f26c5f12721b43cedfb9188a72301be089fe8227de33` | the broadcast-only commit (`e588074a`): `config.rs` gains `--broadcast-only` / `ZIS_BROADCAST_ONLY` (off by default), `proxy.rs` threads it into `handle` and, when it is set, answers every route other than `SendTransaction`, `GetTransaction`, the shim's own endpoints and the Caution paths the relay owns with UNIMPLEMENTED before any upstream connection is taken, and `main.rs` passes it through and logs it at startup. With the flag off every request is handled as before. No recipe change, no dependency change: `Cargo.toml` and `Cargo.lock` are untouched. Measured by `zeronym-shim-reproduce` across four cold builds, two runs of two, all agreeing. |
| superseded, gRPC-web served beside gRPC | `87dfcd6fbf0bb88568e0c48f482464c47658422f60973a6c8d18ef3122368b6f` | the gRPC-web commit (`c46316e1`): `proxy.rs` and `intercept.rs` take the inbound body through `tonic_web::GrpcWebLayer` and a `tower_http::cors::CorsLayer`, and strip `Origin` and `Referer`. A dependency change: `tonic-web` 0.14.6 is the one new crate in `Cargo.lock`; `tonic`, `tower` and `tower-http` were already compiled in through `zaino-proto` and are now direct. Measured across two cold builds on a native x86_64 CI runner, agreeing, with `zebra/` and `zaino/` clean. |
| superseded, the queue-hit sentinel relayed rather than refused | `dae86efed5dbbce185539afa0bdb033ff8a61aec306e83d44c4c28ba00f132db` | one source file. `intercept::get_transaction` takes the hub's queue-hit sentinel, `Found { data: empty, height: 0 }`, in its own arm ahead of the L4 byte guard. The guard deserializes the returned bytes to check them against the queried txid; an empty body does not deserialize, so it failed every queued migration into NOT_FOUND, which is the entire pending signal a stateless shim has. No recipe change, no dependency change: `Cargo.toml` and `Cargo.lock` are untouched, and the tests and `smoke.sh` that moved with the fix are not compiled inputs. **No new strings**, because the change is control flow: `strings` cannot tell this binary from `da0b12a6...`, so unlike the rows below the distinguisher is the test suite and `smoke-local.sh` rather than inspection. `the hub returned a transaction whose txid does not match the query` is still present exactly once, as it must be, since a real mismatch is still refused. Measured across FOUR cold builds on TWO machines and TWO architectures, all agreeing: two on a native x86_64 CI runner and two locally on an arm64 Mac under Rosetta, with `zebra/` and `zaino/` clean. 27773904 bytes, `ELF 64-bit LSB pie executable, x86-64, static-pie linked`, and zero occurrences of any host path. |
| superseded, the zaino-proto 0.6.0 stack (zaino 0.10.0 re-vendor) | `da0b12a6901f19ab6e9e38846039196eccc39ea62090da172426b3e426b8babe` | the zaino 0.10.0 re-vendor moves the path-dependency `zaino-proto` 0.4.0 to 0.6.0. No source change in the shim and no recipe change: `src/` and `Cargo.toml` are untouched, `Cargo.lock` moves by exactly the one path-dep version line, and the hash moved because the compiled proto crate did. Same class as the `77fa2dc4…` row below, which was the 0.8.0 pull's 0.4.0 bump, except that one also needed two `.into()` call sites and this one needs none: the `Bytes` payload type carried over unchanged. Measured across FOUR cold builds on TWO independent x86_64 runners (two runs of two builds each), all agreeing, with `zebra/` and `zaino/` clean. |
| superseded, the Hornby-review hardening on the zaino-proto 0.4.0 stack | `7375176ddcf482ead8b726f2fff70a48fad0f61f8da22e81a3576539aae23591` | the two rows below merged, no compiled change of its own: the Hornby-review bounds and refusals (`1646a1b7…`) rebuilt against the zaino 0.8.0 subtree's zaino-proto 0.4.0 (`77fa2dc4…`). Measured across FOUR cold builds on the x86_64 runner: two independent runs of two builds each, hours apart, all agreeing. |
| superseded, the Hornby-review bounds and refusals | `1646a1b720903d6ded261641baf8d8e7743705a3123cad1c597c5ffb16e5b13d` | three commits touching `src/`, answering findings from Taylor Hornby's review. (1) `e37e2a7` bounds the inbound listener at 256 connections, the permit held for the connection's LIFE so an idle socket still costs a slot (per-stream was capped at 4 MiB and nothing capped the aggregate, which reached OOM against a 2048 MB enclave at roughly 512 concurrent requests), and adds `--require-diversion`, so a shim can refuse to start forward-only instead of silently resolving an unset `ZIS_HUB_NYM` into "No privacy". (2) `48cd321` refuses an empty transaction before it costs a mixnet frame, tells an unrecognised consensus branch id apart from garbage and reports it once per process, warns at startup when more than one hub is configured naming each, reports what each teardown path abandons, and publishes `address_generation` on `/nym-status`. (3) `e000886` changed only comments, and moved the hash anyway: Rust panic locations carry `file!()`/`line!()`, so the binary embeds `src/nym.rs` and shifting its lines shifts the binary. Two cold builds on this host agree, and `strings` finds one `zero-indexer-shim: empty transaction`, one `connection refused: every in-flight slot is held`, one `--require-diversion is set but no hub transport is configured` and three `invalid consensus branch id`, none of which the `b91fa275…` binary contains. 27772832 bytes, `ELF 64-bit LSB pie executable, x86-64, static-pie linked`, and zero occurrences of any host path. CI's native x86_64 double-build is the cross-machine check. |
| superseded, zaino-proto 0.4.0 Bytes payloads | `77fa2dc49fab22f1cbf7059d8bba819e7b4ebb45d9de36619bd977245cfded0f` | the zaino 0.8.0 subtree pull bumps the path-dependency `zaino-proto` to 0.4.0, which serves `RawTransaction.data` as prost `Bytes` instead of `Vec<u8>`; the shim's two `RawTransaction` construction sites gain `.into()` (`Vec` to `Bytes` is a zero-copy move). The classifier predicate and every route are unchanged: the hash moved because the compiled proto crate and those two sites did. `zeronym-shim-reproduce` reports SELF-CONSISTENT across two cold builds on the x86_64 runner, measured from the tree that vendors zaino 0.8.0. |
| superseded, **and the binary running as `zeronym-shim-11`** (deployed 2026-08-18), padded clearnet submissions + deadlines on every hop | `b91fa275ffbb9676b9ef07df25a88fff2bf697c9134336fdadc17355c9fe23b5` | four compiled changes. (1) Clearnet submissions are now the fixed-size `SubmitV1` frame the mixnet path already used, instead of the bare transaction: an unpadded body's LENGTH tracked the payload, and since payload sizes become public once published, length plus arrival time re-identified what timing alone could not. (2) `HubClient::submit` gained a deadline covering connect, TLS handshake, request and body. It had none, so a hub that accepted a connection and went quiet held the WALLET open indefinitely. (3) `forward()` bounds time-to-response-HEADERS (not the body, so streaming still works), closing the stalled-but-alive upstream that answers PINGs and never replies. (4) Body reads are time-bounded and fail closed. Two independent cold builds on this host agree. CI's native double-build is the cross-machine check. |
| superseded, inbound-liveness reroll + gated `/nym-diag` | `2009f9b37404ceba8846c0157d3fadb169f0595afc04fb889efb17f22c3a22c9` | two compiled changes, both answers to the same measured failure. (1) The driver now **rebuilds its mixnet client when nothing is arriving inbound**: a 60 s probe to the shim's own address, and two consecutive silent rounds tear the client down and build a fresh one, which rerolls the entry gateway and the gateway registration together. Measured 2026-08-14 across four deployed shims on identical config: two answered `GetTransaction` and two never did, one of them broken three minutes after boot and still broken hours later, because the SDK reports a death only when it gives up on its gateway and a gateway that accepts sends is never given up on. So `client_deaths` stayed 0, no rebuild was ever requested, and an immutable enclave has no restart to fall back on. (2) A **gated `/nym-diag`** (closed unless `ZIS_DIAG`, and closed it takes the same pass-through arm as any unknown path, so it is indistinguishable from a build without it) reports whether inbound replies arrive at all, plus the entry gateway the SDK chose. Neither is readable on an attested enclave, which has no console. `zeronym-shim-reproduce` reports SELF-CONSISTENT across two cold builds on the x86_64 runner with `zebra/` and `zaino/` clean. |
| superseded, `/nym-status` + 90 s lookup budget + send-to-all | `49b85803c4c80441f4776320ca1328197eaf3e779b2a93ab9f537320c304bed7` | the shim publishes its own mixnet-client health (`/nym-status`, `/healthz`), without which an attested shim whose client has died is indistinguishable from a working one: dispatch-only submit answers the wallet before the mixnet is involved. Also: the lookup budget rises 25 s → 90 s (`ZIS_LOOKUP_TIMEOUT_SECS`), and a submit now goes to EVERY `--hub-nym` address rather than one, because without an awaited ack the shim cannot discover that the address it picked is down. `zeronym-shim-reproduce` reports SELF-CONSISTENT across two cold builds with `zebra/` and `zaino/` clean. |
| superseded, best-effort submit + gateway pinning + gated Caution relay | `6985d67c5e6e09cfdbb5b35d0cf87fb7540493e9a310f619a0c1fa16e13b66e5` | four compiled changes land together. (1) `NymHandle::submit` is **dispatch-only**: it answers as soon as the migration is handed to the mixnet instead of awaiting the hub's ack, which is a full round trip and (since neither side runs a validator) only ever meant "the hub queued it". (2) The mixnet client can **pin its entry gateway**, a rotating list on the shim (`ZIS_NYM_GATEWAY`), which is the lever against the gateway backpressure that caps the send rate. (3) The `/attestation`→bootproofd relay is **gated** behind `ZIS_CAUTION_ATTESTATION` with the internal port no longer hardcoded. (4) Code-review fixes, including the hub's fresh-identity gateway-pin deadlock. `zeronym-shim-reproduce` reports SELF-CONSISTENT across two cold builds on the x86_64 runner with `zebra/` and `zaino/` clean. One host confirmed twice, not cross-machine. |
| superseded, parse-critical crates pinned to the hub's | `f1f58af730a725d116f555e1ccfdf4ce61190db661f970119d4d7a7e5b8aebcd` | `orchard` 0.15.4 to 0.15.5 and `halo2_proofs` 0.3.4 to 0.3.5, matching the hub's lockfile per `hub/REVIEW.md`'s rule that the two crates agree on what parses a transaction. Both sides compute txids and the shim's L4 verification fails closed on a mismatch, so a skew would surface as a wallet seeing `not_found` for its own migration. No source change: the hash moved because the compiled dependency stack did. `zeronym-shim-reproduce` reports SELF-CONSISTENT across two cold builds on the x86_64 runner with `zebra/` and `zaino/` clean. NOT yet built on a second architecture, so this is one host confirmed twice, not cross-machine; an arm64 local build would complete the claim the rows below make. |
| superseded, Caution control-plane paths | `8b5ec3fa2365153d78d8d16de911bc1283633bd7dcb057ac36d7b5870f782b6d` | `route_for` owns `/.well-known/caution/health` and `/attestation` instead of proxying them to the indexer, so compiled code changed. ONE build on one host (arm64 under Rosetta). Superseded before `zeronym-shim-reproduce` was ever dispatched on it, so like `418ce662` below it was never CI-confirmed. The value above is the first shim hash since `51ccefed` to be machine-checked at all. |
| superseded, mixnet driver embedded (nym-sdk) | `418ce662de99108a0335b155f6086f52141bbeecc2cc129c6989608abcb9f2f4` | built `--features mixnet-driver` (the deploy default now): links `nym-sdk` so the shim can divert over the Nym mixnet (`--hub-nym`), via the vendored `nym-upgrade-mode-check` `[patch]` and `rand` pinned to 0.9.2. Two independent cold builds agree. See the network exception under Determinism ingredients: the compile RUN keeps the network on for `nym-network-defaults`'s build.rs. Superseded without ever being CI-confirmed. |
| superseded, zebra v25 stack | `dde2ccccaa99b93ba1ef58b1f046366fb99ed7b0e85e3be7da4581569cf510df` | merged main's zebra v25 update: `zebra-chain` 11.2.0 to 11.3.0, which bumped `zcash_primitives` 0.29 to 0.30 (and `zcash_keys`, `zcash_proofs`, `zcash_transparent`). The classifier is unchanged and all 70 tests pass; the hash moved because the compiled dependency stack did, not the predicate or the recipe. |
| superseded, GetTransaction interception | `51ccefed3eda14a55261b06ad3779f3e8c57e1d9c2915ebf3353981ac0b43d5d` | added the `GetTransaction` interception path (`Route::GetTransaction`, `intercept::get_transaction`, `diverted_txid`, `grpc_unary`) plus the divert path and its config, so compiled code changed. Cross-machine confirmed: a native x86_64 CI runner and a local arm64 build under Rosetta agree. |
| superseded, hub-hop ALPN fix | `3e9e1cec7a74f55d66f1bbe7eb4d29534302a38d59310579db5fa0ea711a360c` | the hub hop now negotiates `http/1.1` instead of `h2` (`BackendTls::new_http1`). Found in production: the hub's ALPN-honouring Caddy agreed to h2 and waited for a preface our HTTP/1.1 client never sends, so every diverted migration failed closed as "hub unreachable" over a valid TLS session. |
| superseded, stateless shim (hub-served GetTransaction) | `f498f8224071187220aaffa5408f07ca80c88a44c4fdffee16bf65ad7315ba5d` | removed `DivertState` and route every `GetTransaction` to the hub's new `POST /transaction` (`HubClient::get_transaction`), so the shim holds no per-migration state. Two cold builds agree; `zebra/` and `zaino/` clean. |
| superseded, TLS on both hops | `cd72daf30956fbdbeb76d9e55c723aad7d9d928d09213c37fed8a66d55b3b5a7` | rustls (`ring`) linked in and wired into the serving path: ACME-terminated wallet TLS, WebPKI-verified backend TLS. The binary grows 4.4 MB to 7.6 MB, which is the TLS stack. |
| superseded, commit `c161012ff2` | `4143ce5fdffe396adf9937bb975971c850e6b43305a5d5ce3e36deaca3540b5a` | `is_orchard_touching(tx) := tx has at least one Orchard action`. Zooko's second ruling: every Orchard-touching transaction is diverted, whatever `orchard_value_balance` says. |
| superseded, commit `2243adbdce` | `6257764933df4e2a907f2a0d7d371d42172d5b8350ee5916610c18731bda649f` | the first 2026-08-01 predicate, `is_orchard_exit(tx) := orchard_value_balance > 0`. |
| superseded, recorded to 2026-07-31 | `a9c19f2c3c878da0e2048ff05c075e017a960b3c81c43b631be53f424462ce05` | the pre-2026-08-01 classifier, with the `V6` and `ironwood_value_balance < 0` conjuncts still in the predicate. |

## What is proven, and what is not

Each row above states how its hash was measured. These properties of the recipe were measured on earlier hashes, and no later recipe change affects them:

- **Same-host determinism.** Repeated cold builds on one host agree.
- **Cross-machine and cross-architecture determinism.** A native x86_64 CI runner and an arm64 Mac under Rosetta built the same binary hash from the same commit. This also rules out codegen that changes with runtime CPU feature detection.
- **Host context path.** Contexts at host paths of different length and depth gave identical binaries. `strings` finds no host path in the binary.
- **Context file mtimes.** A context with wall-clock mtimes and a context with each mtime set to `2000-01-01` gave identical binaries and identical OCI tars.
- **The `deploy/` directory.** Builds with and without `deploy/` in the context, and with different versions of it, gave the same binary.
- **The hash follows the source.** A change to compiled source moved the hash. A control build of the unchanged tree in the same session did not.
- **The scripts run under dash.** CI runs `sh shim/deploy/reproduce.sh` on Ubuntu, where `/bin/sh` is dash. `assemble.sh` also ran to completion under dash in a Debian container.
- **The shipped bytes are the audited bytes.** The runtime layer was unpacked from the OCI tar. Its `/zero-indexer-shim` has the same hash as the exported binary.

Not measured: OCI image digest agreement across machines. Only the binary hash was compared.

The enclave half of the chain is a different claim. [caution/README.md](caution/README.md) records the attested deploy, and [AUDITING.md](../../AUDITING.md) gives the verification procedure.

`EXPECTED_SHA256` is the hash of `HEAD`, and never of your working tree. If you have an uncommitted change to compiled source, `reproduce.sh` can pass for the old tree. `git status --porcelain shim proto wire vendor` shows such a change. A failed `reproduce.sh` after a commit that changes compiled source is the expected result until you re-baseline.

## Reproducing this yourself

You must have Docker and a checkout of this repository. The scripts run under POSIX sh. The build uses the network for the base images, for `cargo fetch` and for the nym git dependencies in the compile step. It does not use a local toolchain, protoc or bash.

```sh
git clone https://github.com/ShieldedLabs/zero-indexer && cd zero-indexer
git checkout <commit>

# Assembles the context from git archive HEAD, then builds two times from cold
# and compares both builds with each other and with shim/deploy/EXPECTED_SHA256.
sh shim/deploy/reproduce.sh
```

For a live endpoint, `<commit>` is the commit that its `PROVENANCE` names. See [AUDITING.md](../../AUDITING.md).

`reproduce.sh` exits non-zero if the two builds disagree, or if a build disagrees with `EXPECTED_SHA256`. A clean exit is the full claim.

To build by hand, without the wrapper:

```sh
CTX=$(mktemp -d)/ctx
sh shim/deploy/assemble.sh "$CTX"

# The -f path is the Containerfile INSIDE the context, from `git archive HEAD`,
# and not your working-tree copy.
SOURCE_DATE_EPOCH=1 docker build \
  -f "$CTX/shim/deploy/Containerfile" "$CTX" \
  --platform linux/amd64 --target export --no-cache \
  --output type=local,dest=out

sha256sum < out/zero-indexer-shim
# compare with shim/deploy/EXPECTED_SHA256
```

Use `sha256sum < file`, the stdin form, so the file name is not in the output and two copies with different names compare cleanly. On macOS, use `shasum -a 256 < file`.

If your hash is different, do these checks in this sequence:

1. **In-image paths.** `WORKDIR /usr/src/app/shim` and `CARGO_HOME=/usr/local/cargo` are pinned, and rustc embeds them. A change to either path changes the hash.
2. **Cache mounts.** If a `--mount=type=cache` is in the Containerfile, `--no-cache` does not clear it, and the build is not cold.
3. **A `rust-toolchain.toml`.** If one exists and its channel is different from `pallet-rust:1.96.0`, rustup gets a different compiler.
4. **An edit under `proto/src/`, `wire/src/` or `vendor/`.** These files are compiled into the binary.
5. **The frontend pin.** Line 1 of the Containerfile is `# syntax=docker/dockerfile:1.26.0@sha256:ecfaec9e…`. A different frontend can make different LLB.
6. **The commit.** `git archive HEAD` builds the source at `HEAD`. Run `git rev-parse HEAD` to confirm it. If `assemble.sh` prints `shim/deploy/ is NOT COMMITTED`, stop: the context is not pinned to a commit, and its hash cannot be compared with a published hash.
7. **Uncommitted source.** `assemble.sh` gives no warning for this case. An uncommitted edit under `src/` is not in the build, and the scripts confirm the hash of the committed code. Run `git status --porcelain shim proto wire vendor` before you trust a result. `assemble.sh` warns about a changed `Containerfile` only.

If the **binary** hash agrees and the **OCI tar** hash does not, the difference is in the packaging layer (the Docker or BuildKit version). The build is deterministic. The binary hash is the claim of this check.
