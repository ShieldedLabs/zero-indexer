#!/bin/sh
# Rebuild the pinned Sapling nullifier file from one indexer, and compare its
# SHA-256 with hub/deploy/SAPLING_NULLIFIERS_SHA256.
#
# Run it against two independent indexers. Both must print MATCH.
#
# POSIX sh, `set -eu`, and no pipelines, as assemble.sh explains.
#
# Usage (dial a literal IP and verify the TLS name, as the enclave does):
#   sh hub/deploy/sapling-nullifiers.sh --indexer <ip:port> --tls <name>
# Set SAPLING_NULLIFIERS_OUT to write the file to a different path.

set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${SAPLING_NULLIFIERS_OUT:-"$PWD/sapling-nullifiers.bin"}
PIN_FILE="$HERE/SAPLING_NULLIFIERS_SHA256"

(cd "$HERE/.." && cargo run --release --example sapling_nullifiers -- --out "$OUT" "$@")

# Both tools print "<hex>  -"; keep only the hex.
got=$(sha256sum < "$OUT" 2>/dev/null || shasum -a 256 < "$OUT")
got=${got%% *}
echo "file:   $OUT"
echo "sha256: $got"

if [ ! -f "$PIN_FILE" ]; then
	echo "NO PIN: $PIN_FILE does not exist yet. Record the hash above in it."
	exit 0
fi
pin=$(cat "$PIN_FILE")
echo "pin:    $pin"
if [ "$got" = "$pin" ]; then
	echo "MATCH"
else
	echo "FAIL: the file hash differs from the pin."
	exit 1
fi
