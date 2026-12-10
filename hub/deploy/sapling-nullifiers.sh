#!/bin/sh
# Rebuild the pinned Sapling nullifier file from one indexer, and compare it
# with hub/data/sapling-nullifiers.bin.
#
# Run it against two independent indexers. Both must print MATCH.
#
# POSIX sh, `set -eu`, and no pipelines, as assemble.sh explains.
#
# Usage (dial a literal IP and verify the TLS name, as the enclave does):
#   sh hub/deploy/sapling-nullifiers.sh --indexer <ip:port> --tls <name>

set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
PINNED="$HERE/../data/sapling-nullifiers.bin"
TMP=$(mktemp -d)
# shellcheck disable=SC2064
trap "rm -rf '$TMP'" EXIT INT TERM
OUT="$TMP/sapling-nullifiers.bin"

(cd "$HERE/.." && cargo run --release --example sapling_nullifiers -- --out "$OUT" "$@")

# Both tools print "<hex>  -"; keep only the hex.
got=$(sha256sum < "$OUT" 2>/dev/null || shasum -a 256 < "$OUT")
got=${got%% *}
pin=$(sha256sum < "$PINNED" 2>/dev/null || shasum -a 256 < "$PINNED")
pin=${pin%% *}
echo "rebuilt: $got"
echo "pinned:  $pin"
if cmp -s "$OUT" "$PINNED"; then
	echo "MATCH"
else
	echo "FAIL: the rebuilt file differs from hub/data/sapling-nullifiers.bin."
	exit 1
fi
