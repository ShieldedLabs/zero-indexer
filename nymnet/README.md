# nymnet: a local Nym mixnet harness

This harness runs a complete Nym mixnet on localhost: three mixnodes and one
entry gateway. It has no nyxd chain, no nym-api and no credentials. A probe
binary drives real `nym-sdk` clients through it. The harness has two purposes:

- To measure the SDK behaviour that the shim and hub depend on.
- To test the shim and hub Nym drivers (`shim/src/nym_driver.rs`,
  `hub/src/nym_driver.rs`) on a real mixnet, with no traffic on the public network.

The nodes and the clients come from one Nym release. `PIN` in `localnet.sh` and
the git tag in `probe/Cargo.toml` must be the same release. The shim and hub pin
the same tag. The release must be 2024.12 or later, because of a gateway
handshake CVE.

## What it measures

- **SURB accounting.** One SURB carries one reply packet of about 2 KiB. The
  harness measured a full 64 KiB `LookupReplyV1` at 41 reply packets. The SDK
  keeps 10 SURBs in reserve, so the shim attaches 60 to a lookup
  (`LOOKUP_REPLY_SURBS` in `shim/src/nym.rs`). With too few SURBs, the reply
  stalls on re-request round trips. `./localnet.sh lookup <n>` measures the
  time of one lookup with `n` SURBs attached.
- **Sender-tag lifecycle.** `./localnet.sh smoke` asserts one stable
  `AnonymousSenderTag` across the submits of one session. It also asserts a
  new tag after a client rebuild.
- **Anonymous sends.** The smoke test asserts that every submit arrives with a
  sender tag and reassembles at exactly the frame size, over the real SDK.
- **Client lifecycle.** The gateway is a local process. You can stop and start
  it at known times, to test reconnect and rebuild in the drivers
  (`./localnet.sh e2e-driver`, and `hub/tests/nym_identity.rs`).

The harness cannot measure real round-trip latency, live gateway churn,
ticketbook or credential provisioning, or the StageX and musl build. For the
public mixnet, use `smoke-local.sh` at the repository root.

## Usage

```sh
./localnet.sh up          # clone+build at the pin (first run), start 4 nodes,
                          # assemble network.json, write harness.env
./localnet.sh smoke       # 64 KiB submits + 64-byte SURB acks + tag assertions
./localnet.sh lookup 13   # 64-byte request, 64 KiB anonymous reply, 13 SURBs
./localnet.sh lookup 60   # ...compare elapsed times across counts
./localnet.sh wire        # ship the committed golden-vector frames in wire/
                          # through the mixnet; verify byte-identity both ways
                          # plus an independent offset-level decode
./localnet.sh e2e         # the REAL shim transport and hub listener, glued to
                          # real Nym clients: submit + both lookup verdicts
./localnet.sh e2e-driver  # the shipped shim and hub drivers on the localnet
./localnet.sh status      # what's running
./localnet.sh env         # paths/ids for external consumers (gated tests)
./localnet.sh down        # stop the nodes
./localnet.sh clean       # also remove run dir and node configs
```

The state is outside the repository:

- The pinned Nym checkout and build: `~/.cache/zero-indexer-nymnet`. Set
  `NYMNET_HOME` to change it.
- The node configs: `~/.nym/nym-nodes/zero-indexer-ln-*`.
- The logs, pid files, `network.json` and `harness.env`:
  `~/.cache/zero-indexer-nymnet/localnet`.

The probe builds into `probe/target`. Git ignores this directory. All ports are on
loopback: 10001 to 10004 (mixnet), 20001 to 20004 (verloc), 30001 to 30004
(node HTTP) and 9000 (the gateway client websocket).

## How it works

`localnet.sh` is adapted from the upstream `scripts/localnet_start.sh` at the
pinned release, with two changes:

1. **Background processes.** Each node runs under `nohup`, with a pid file and
   a log in the run directory, so a script can drive the harness. Upstream uses
   tmux.
2. **The probe assembles the topology file.** Upstream's `build_topology.py`
   writes a format that `NymTopology::new_from_file` cannot parse at this time.
   `probe topology` builds the file with the SDK's own serde types. It reads
   each node's `/api/v1/host-information` for the identity key and the sphinx
   key of the current rotation. Sphinx keys rotate about once a day, and the
   rotation id is in the topology metadata. Thus `up` assembles the topology
   from the live nodes. After a long session, run `down` and `up` to refresh it.

Clients connect with `MixnetClientBuilder::new_ephemeral()` and a
`HardcodedTopologyProvider` over `network.json`. Gateway selection comes from
the same file, so no client contacts nym-api. Empty inbound messages are SDK
artifacts of SURB replenishment. The probe drops them, as the hub listener does.

## The dependency patch (`patched/`)

`probe/Cargo.toml` substitutes `patched/nym-upgrade-mode-check` through
`[patch]`. The real crate pulls in `jwt-simple`, and its chain
`superboring` -> `ml-dsa` needs stable `crypto-common ^0.2`. The
`zcash_primitives` releases before `zebra-chain` 15 pinned the pre-release
`crypto-common =0.2.0-rc.1`. Cargo unifies a pre-release only on an exact
match, so the two could not share one lockfile.

The patched crate keeps the `UpgradeModeAttestation` types verbatim, because
`nym-node-requests` API models embed them. It stubs the JWT half, so the whole
`jwt-simple` subtree drops out. The hub and the shim use the same slim copy,
from `vendor/nym-upgrade-mode-check` (see the `[patch]` comment in
`hub/Cargo.toml`). `zebra-chain` 15 removes the pin, but the patch stays.

## Next probes

These probes are not written yet:

- A sweep of `lookup` over SURB counts in CI, with an assertion that
  `LOOKUP_REPLY_SURBS` clears the re-request threshold.
- A malicious-hub probe that sends many `AdditionalSurbsRequest` messages, to
  test a shim-side clamp on SURB hoarding. The shim code sets no such clamp at
  this time.
- A packet-count capture at the gateway, to confirm that the packet count is
  constant for each frame.
