# Contributing to zero-indexer

Thank you for your help. This guide tells you how to ask a question, which checks to run, and what a pull request needs.

## Questions and bugs

Ask questions and report bugs in [GitHub issues](https://github.com/ShieldedLabs/zero-indexer/issues). Report a vulnerability through the [security policy](./SECURITY.md), and keep its details out of issues, pull requests and discussions.

## Checks

You need the stable Rust toolchain and `cargo-vet` 0.10.2, the version CI pins. The root checks also need `protoc` 36.2 and Node.js.

The hub build needs [Git LFS](https://git-lfs.com). Git LFS stores `hub/data/sapling-nullifiers-mainnet.bin` and `hub/data/sapling-nullifiers-testnet.bin`, which compile into the hub binary. When Git LFS is absent, the checkout holds short pointer files in their place, and the hub build stops with a length error. Install `git-lfs`, then run `git lfs install` and `git lfs pull`. Build from a clone: a source archive that GitHub makes can hold the pointer files.

The hub and the shim are separate Rust workspaces, in `hub/` and `shim/`. CI runs these checks on each pull request. Run them in `hub/` and again in `shim/`:

```bash
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo clippy --all-targets --locked --all-features -- -D warnings
cargo test --all-targets
cargo test --all-targets --features mixnet-driver
cargo vet --locked
```

`wire/` is a third workspace: the wire frames and lane rules that the hub and the shim share. Run these in `wire/`:

```bash
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets
```

Run these from the repository root:

```bash
sh guards.sh
cargo run --locked --manifest-path proto/gen/Cargo.toml && git diff --exit-code -- proto/src
CHECK_TIERS=simulation sh spec/quint/check.sh
```

- `guards.sh` checks the repository's own claims, so that fixed review findings stay fixed.
- The `proto/gen` command regenerates the gRPC code in `proto/src`. Change `proto/src` only through this command, with `protoc` 36.2. Another version can give output that differs from CI. See the [proto README](./proto/README.md).
- `CHECK_TIERS=simulation sh spec/quint/check.sh` runs the quick simulation tiers of the Quint spec. It runs Quint with `npx`, so it needs Node.js. On first use, Quint downloads its Rust evaluator.
- The exhaustive TLC tier needs Java. Quint downloads Apalache on first use. Apalache contains TLC. Each TLC job takes a 4 GB heap (`TLC_HEAP`), and four jobs run at once by default (`QUINT_JOBS`). Thus a full local run needs about 16 GB of memory. CI runs this tier in four shards, with `CHECK_TIERS=tlc`, `CHECK_SHARD=1/4` to `4/4`, `QUINT_JOBS=4`, `TLC_WORKERS=4`, `TLC_HEAP=4g` and `TLC_TIMEOUT=900`.

## Pull requests

- Keep one change in each pull request.
- A pull request into `main` needs one approval, all review threads resolved, and all `zero-indexer-guards` checks green.
- Pull requests are squash-merged. The title becomes the commit subject. Write it as a [conventional commit](https://www.conventionalcommits.org/): `type(scope): summary`. For example, `feat(hub): scale the schedule to NU7 blocks and the 120-block expiry`. The scope is optional. Scopes in recent titles include `hub`, `shim` and `deploy`.
- Add release notes under `## Unreleased` in the [changelog](./CHANGELOG.md), as the [release playbook](./RELEASING.md) describes.

## Reproducible builds

`hub/deploy/EXPECTED_SHA256` and `shim/deploy/EXPECTED_SHA256` hold the hash of each binary as built from `main`. The reproduce workflows build each binary two times from cold and compare the result with that hash. Their checks, `reproduce-hub` and `reproduce-shim`, report on every pull request. A check is skipped when the pull request changes none of the paths in its workflow's `push` filter.

The hash depends on `src/`, `Cargo.toml`, `Cargo.lock`, `proto/src/` and `wire/src/`. Any edit to them changes the hash, even an edit that only moves lines in `src/`. The deploy READMEs for the [hub](./hub/deploy/README.md) and the [shim](./shim/deploy/README.md) list the other inputs.

- Put a new hash in its own commit, and say so in the pull request.
- For the shim, follow the re-baseline steps in its [deploy README](./shim/deploy/README.md). In the same commit, update the current row of its "Recorded hashes" table. `guards.sh` fails if that row and `EXPECTED_SHA256` differ.

## License

Unless you state otherwise, your contribution is licensed under `MIT OR Apache-2.0`, as the [License](./README.md#license) section of the README states.
