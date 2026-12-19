#!/bin/sh
# Does a newer zcash_protocol know a consensus branch that the pinned one lacks?
#
# A new network upgrade can bring a transaction version that the shim cannot
# parse. zero-indexer-latest-blocks sees that once the chain mines it. This
# check sees it earlier, when the upgrade's branch ID is first released.
#
# Usage: sh .github/scripts/check-network-upgrades.sh [pinned-version]
# The default is the version that shim/Cargo.toml pins.

set -eu

pinned=${1:-$(sed -n 's/^zcash_protocol *= *"=\([^"]*\)".*/\1/p' shim/Cargo.toml)}
[ -n "$pinned" ] || { echo "FAIL: no zcash_protocol pin in shim/Cargo.toml"; exit 1; }

work=$(mktemp -d)
# shellcheck disable=SC2064
trap "rm -rf '$work'" EXIT INT TERM

fetch() {
	curl --fail --silent --show-error --location --retry 3 -o "$2" "$1"
}

# The newest release that is not yanked and not a pre-release.
fetch https://index.crates.io/zc/as/zcash_protocol "$work/index"
jq -r 'select(.yanked | not) | .vers | select(test("-") | not)' "$work/index" >"$work/versions"
latest=$(sort -t. -k1,1n -k2,2n -k3,3n "$work/versions" | tail -n 1)
[ -n "$latest" ] || { echo "FAIL: no released version in the index"; exit 1; }

# The branch IDs that one version can read, as "0x... Name" lines.
branches() {
	fetch "https://static.crates.io/crates/zcash_protocol/zcash_protocol-$1.crate" "$work/$1.crate"
	tar -xzOf "$work/$1.crate" "zcash_protocol-$1/src/consensus.rs" >"$work/$1.rs"
	sed -n 's/^ *\(0x[0-9a-fA-F_]*\) *=> *Ok(BranchId::\([A-Za-z0-9_]*\)).*/\1 \2/p' "$work/$1.rs" |
		sort >"$work/$1.ids"
	# An empty list means the source changed shape, so the check proves nothing.
	[ -s "$work/$1.ids" ] || { echo "FAIL: found no branch IDs in zcash_protocol $1"; exit 1; }
}

branches "$pinned"
branches "$latest"

comm -13 "$work/$pinned.ids" "$work/$latest.ids" >"$work/new"
if [ -s "$work/new" ]; then
	echo "FAIL: zcash_protocol $latest has branch IDs that the pinned $pinned lacks:"
	cat "$work/new"
	exit 1
fi
echo "PASS: zcash_protocol $latest adds no branch ID to the pinned $pinned"
