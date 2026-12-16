#!/bin/sh
# Cheap assertions over the repository's own claims.
#
# These are not unit tests. They guard the class of defect that has actually
# shipped here twice: a published document drifting away from the code it
# describes, where nothing fails and nobody notices. Both incidents were found by
# a person reading carefully, months apart -- the published hash table naming a
# hash `EXPECTED_SHA256` had already moved past, and PCR advice that survived a
# documentation sweep because it lived in a `.sh` file rather than a `.md` one.
#
# Every check below corresponds to a finding that is now FIXED: from Taylor
# Hornby's 2026-08-19 review, or from the external report its comment names. The
# point is to keep it fixed.
#
# ASSERTION vs CITATION. A bare substring search flags the corrections as well as
# the errors: a document that says "the old advice was X" contains X. So where a
# phrase is being retired, the rule is that it may appear only inside quotation
# marks -- a citation -- and never as the document's own voice.
#
# Run: sh guards.sh   (from the repository root, or anywhere)

set -eu

cd "$(dirname "$0")"

fails=0
skips=0
pass() { printf '  PASS  %s\n' "$1"; }
fail() { printf '  FAIL  %s\n' "$1"; shift; [ $# -gt 0 ] && printf '        %s\n' "$@"; fails=$((fails + 1)); }

printf '\nzero-indexer guards\n\n'

# ---------------------------------------------------------------- H3
# The one-command deploy must default to the attested configuration. Debug
# zeroes the attestation PCRs, opens SSH on the parent, and turns on
# per-request wallet-method logging.
if grep -q '^DEBUG=${DEBUG:-0}' deploy.sh && grep -q '^DEBUG=0' deploy.env.example; then
	pass "H3  deploy defaults to attested"
else
	fail "H3  deploy must default to DEBUG=0" \
		"deploy.sh needs DEBUG=\${DEBUG:-0} and deploy.env.example needs DEBUG=0"
fi

# ---------------------------------------------------------------- M6
# PCR2 is byte-identical across different binaries, so advice to accept it alone
# would accept an attestation that proves nothing about the code. The phrase may
# be CITED while being corrected, but never asserted.
stale=$(grep -rn "PCR2 is the check that matters" \
	--include="*.md" --include="*.sh" --include="*.rs" --include="*.tmpl" . 2>/dev/null \
	| grep -v '"PCR2 is the check that matters"' || true)
if [ -z "$stale" ]; then
	pass "M6  no unquoted 'PCR2 alone' advice"
else
	fail "M6  PCR2-alone advice asserted, not merely quoted" "$stale"
fi

# ---------------------------------------------------------------- M7
# Caution enforces each `egress` rule since its 2026-10-20 release, with no
# implicit DNS or ACME exception. Both manifests use Attested TLS, so each must
# allow the parent DNS relay (10.0.100.1:53, UDP and TCP) and the certificate
# authority on 443. Without them the enclave boots, gets no certificate, and
# every handshake fails. The 443 rule is open to every address, so each manifest
# must also say that containment on 443 is a property of the code.
egress_bad=""
for tmpl in shim/deploy/caution/caution.hcl.tmpl hub/deploy/caution/caution.hcl.tmpl; do
	rules=$(awk '
		/^ *egress \{/ { inblock = 1; cidr = ""; port = ""; proto = ""; next }
		inblock && /cidr_ipv4/   { gsub(/[" ]/, ""); split($0, a, "="); cidr = a[2] }
		inblock && /port/        { gsub(/ /, ""); split($0, a, "="); port = a[2] }
		inblock && /ip_protocol/ { gsub(/[" ]/, ""); split($0, a, "="); proto = a[2] }
		inblock && /^ *\}/       { print cidr ":" port ":" proto; inblock = 0 }
	' "$tmpl")
	for want in 10.0.100.1/32:53:udp 10.0.100.1/32:53:tcp 0.0.0.0/0:443:tcp; do
		echo "$rules" | grep -qx "$want" || egress_bad="$egress_bad $tmpl($want)"
	done
	grep -q "NOT ENFORCED BY THE PLATFORM" "$tmpl" && egress_bad="$egress_bad $tmpl(stale 'NOT ENFORCED' note)"
	grep -q "CONTAINMENT ON 443 IS A PROPERTY OF THE CODE" "$tmpl" || egress_bad="$egress_bad $tmpl(no 443 containment note)"
done
if [ -z "$egress_bad" ]; then
	pass "M7  both manifests allow Attested TLS egress and say 443 containment is the code's"
else
	fail "M7  a manifest is missing Attested TLS egress or its 443 note:$egress_bad" \
		"Caution enforces egress with no implicit DNS or ACME exception, so the enclave gets no certificate."
fi

# ---------------------------------------------------------------- M8 / hash drift
# The hash a third-party verifier reads must be the hash the build produces.
# This exact drift shipped: the table named 2009f9b3... while EXPECTED_SHA256
# had moved to 4f60e630...
for comp in hub shim; do
	expected=$(tr -d ' \n\r\t' < "$comp/deploy/EXPECTED_SHA256")
	current=$(grep -E '^\| \*\*current\*\*' "$comp/deploy/README.md" 2>/dev/null \
		| grep -oE '[0-9a-f]{64}' | head -1)
	# `grep -c` already prints 0 when nothing matches, and exits 1 while doing it.
	# `|| echo 0` therefore appends a SECOND zero and the test never matches "0".
	published=$(grep -cE '[0-9a-f]{64}' "$comp/deploy/README.md" 2>/dev/null || true)
	if [ "$published" = "0" ]; then
		# Not every component publishes a prose table. Where none exists there is
		# nothing to drift, and `EXPECTED_SHA256` is the authority -- which is what
		# the shim's table now says explicitly. Only a table that EXISTS can lie.
		pass "HASH $comp: no published table (EXPECTED_SHA256 is the only claim)"
	elif [ -z "$current" ]; then
		fail "HASH $comp: deploy/README.md publishes hashes but has no '**current**' row" \
			"A reader cannot tell which of them is the deployed one."
	elif [ "$expected" = "$current" ]; then
		pass "HASH $comp: published table matches EXPECTED_SHA256"
	else
		fail "HASH $comp: published table disagrees with EXPECTED_SHA256" \
			"EXPECTED_SHA256: $expected" \
			"README current:  $current" \
			"A verifier reads the table. If the two disagree, believe the file."
	fi
done

# ---------------------------------------------------------------- WIRE / v1 vector pin
# The golden vectors pin the v1 bytes that the hub and the shim exchange.
# `regenerate_wire_vectors` rewrites the file from the encoder, so a changed
# encoder can carry a changed file through the encoder test. This literal is
# the pin that a reviewer reads: a diff to it is a diff to the v1 wire bytes.
wire_vectors=wire/tests/fixtures/wire_v1_vectors.bin
wire_pin=ec6bc802e958a51187b7188022dba123ddd7d8ad017a3a6f27ef8a1e4b639f85
wire_got=$(sha256sum < "$wire_vectors" 2>/dev/null || shasum -a 256 < "$wire_vectors")
wire_got=$(echo "$wire_got" | cut -d' ' -f1)
if [ "$wire_got" = "$wire_pin" ]; then
	pass "WIRE the v1 golden vectors match the pinned SHA-256"
else
	fail "WIRE the v1 golden vectors changed: $wire_got" \
		"The v1 bytes changed under the same magic. Bump the magic version, or restore the file."
fi

# ---------------------------------------------------------------- M4
# The auditor recipe must name the checks that exist and require all three PCRs.
recipe_ok=1
grep -q "caution verify" AUDITING.md || recipe_ok=0
grep -qi "all three PCRs" AUDITING.md || recipe_ok=0
grep -qi "dig\b\|Resolve the domain" AUDITING.md || recipe_ok=0
if [ "$recipe_ok" = 1 ]; then
	pass "M4  auditor recipe names caution verify, all three PCRs, and the DNS step"
else
	fail "M4  auditor recipe is missing a step" \
		"It must name 'caution verify', require all three PCRs, and check the network path."
fi

# ---------------------------------------------------------------- H1
# `caution verify` rebuilds from the repository the OPERATOR nominated, so a
# clean PASS proves the enclave runs THEIR published code. The step that closes
# the gap is re-assembling from our own repo and diffing. Taylor calls this "the
# whole fix, and it costs one paragraph" -- so losing the paragraph loses the fix.
if grep -qi "diff -r" AUDITING.md && grep -qi "assemble-caution.sh" AUDITING.md; then
	pass "H1  auditor procedure keeps the re-assemble-and-diff step"
else
	fail "H1  the re-assemble-and-diff step is gone from AUDITING.md" \
		"Without it a caution verify PASS proves only that the enclave runs the" \
		"operator's published tree, not that the tree is zero-indexer."
fi

# ---------------------------------------------------------------- AUD
# The four component guides stopped at `caution verify`, so an operator or
# auditor following one never re-assembled, diffed, checked the hub the shim
# points at, or resolved the domain (external report, @ouicate). H1 and M4 keep
# the full procedure in AUDITING.md. AUDITING.md must appear in each guide and
# in both manifest templates.
aud_missing=""
for guide in shim/deploy/caution/README.md shim/deploy/caution/OPERATORS.md \
	hub/deploy/caution/README.md hub/deploy/caution/OPERATORS.md \
	shim/deploy/caution/caution.hcl.tmpl hub/deploy/caution/caution.hcl.tmpl; do
	grep -q 'AUDITING.md' "$guide" || aud_missing="$aud_missing $guide"
done
if [ -z "$aud_missing" ]; then
	pass "AUD AUDITING.md is named in every component guide and manifest template"
else
	fail "AUD AUDITING.md is missing from a guide or manifest template:$aud_missing" \
		"A caution verify PASS alone proves only that the enclave runs the operator's" \
		"published tree. Steps 3 to 5 are in AUDITING.md."
fi

# ---------------------------------------------------------------- M2
# `debug.ssh_keys` is not gated on `debug.enabled`, and debug is a parent-side
# launch flag, so a key listed on an attested build can reopen the console. Both
# assemblers must refuse the combination rather than note it.
m2_ok=1
for asm in shim/deploy/caution/assemble-caution.sh hub/deploy/caution/assemble-caution.sh; do
	# The refusal must be an exit, not the NOTE it used to print.
	grep -q 'error: --ssh-key given without --debug' "$asm" || m2_ok=0
	# Tests what the script PRINTS, not what it mentions. Checking for the old
	# wording anywhere flagged the comment that cites it while explaining why it
	# was wrong -- the assertion-vs-citation trap this file documents, which
	# caught the author of the check as well.
	grep -q 'echo "==> NOTE: --ssh-key' "$asm" && m2_ok=0
done
if [ "$m2_ok" = 1 ]; then
	pass "M2  both assemblers refuse --ssh-key without --debug"
else
	fail "M2  an assembler no longer refuses --ssh-key without --debug" \
		"The audit bounds every log-discipline finding on attested meaning no console."
fi

# ---------------------------------------------------------------- M27
# Auditors check for ZIS_REQUIRE_DIVERSION=true in the published manifest at
# step 4. Operators build that manifest with the shim's assembler. So the
# assembler must write the flag into the env block with each hub transport.
# Since 0.4.0 the shim refuses to start with no hub unless the flag is false, so
# the assembler must refuse to assemble with no hub, and write "false" only when
# --forward-only asks for it. This runs the assembler and reads the env block of
# the manifest it writes. The
# assembler runs on committed source only. With uncommitted changes under shim/,
# this check is skipped. CI always runs it.
m27_bad=""
# <case> <expected value, or "refused"> [hub flags...]
# Signing is off for the commit the assembler makes in its output directory.
m27_check() {
	m27_case=$1 m27_want=$2
	shift 2
	if GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=commit.gpgsign GIT_CONFIG_VALUE_0=false \
		sh shim/deploy/caution/assemble-caution.sh --name m27 \
		--backend 192.0.2.10:9067 --backend-tls indexer.example \
		--tls-domain wallet.example "$@" "$m27_dir/$m27_case" \
		>/dev/null 2>"$m27_dir/$m27_case.err"; then
		# Exactly one flag line, with the expected value.
		m27_got=$(sed -n '/^    env = {$/,/^    }$/p' "$m27_dir/$m27_case/caution.hcl" \
			| sed -n 's/^ *ZIS_REQUIRE_DIVERSION = "\([a-z]*\)"$/\1/p' | tr '\n' ' ')
		[ "$m27_got" = "$m27_want " ] || m27_bad="$m27_bad $m27_case(got: ${m27_got:-none})"
	elif [ "$m27_want" != refused ]; then
		m27_bad="$m27_bad $m27_case(assembly failed: $(tail -n 1 "$m27_dir/$m27_case.err"))"
	fi
}
if [ -n "$(git status --porcelain -- shim proto wire vendor)" ]; then
	printf '  SKIP  %s\n' "M27 shim/, proto/, wire/ or vendor/ has uncommitted changes, and the assembler needs committed source"
	skips=$((skips + 1))
else
	m27_dir=$(mktemp -d)
	trap 'rm -rf "$m27_dir"' EXIT
	m27_check clearnet true --hub 192.0.2.20:443 --hub-tls hub.example
	m27_check clearnet-plaintext true --hub 192.0.2.20:443
	m27_check nym true --hub-nym m27.hub@gateway --nym-egress 192.0.2.30/32:443
	m27_check forward-only false --forward-only
	m27_check no-hub refused
	m27_check forward-only-and-hub refused --forward-only --hub 192.0.2.20:443 --hub-tls hub.example
	if [ -z "$m27_bad" ]; then
		pass "M27 the shim assembler writes ZIS_REQUIRE_DIVERSION=true with a hub, false only with --forward-only, and refuses no hub"
	else
		fail "M27 the shim assembler sets ZIS_REQUIRE_DIVERSION wrongly for:$m27_bad" \
			"Auditors check for the flag at step 4 when a hub is set. With no hub, forward-only must be asked for by name."
	fi
fi

# ---------------------------------------------------------------- M31
# "Not protected" must state the consequence, not just name the endpoints.
if grep -q "txid \*\*and its value\*\*" THREAT-MODEL.md && grep -q "txid and its value" README.md; then
	pass "M31 the operator's recovery of txid and value is stated in THREAT-MODEL.md and README.md"
else
	fail "M31 the operator's recovery of the value is missing from THREAT-MODEL.md or README.md" \
		"Naming the endpoints without the consequence is the overclaim that was corrected."
fi

# ---------------------------------------------------------------- M32
# Against the operator, source-IP protection is batching anonymity: at batch
# size one the operator links a wallet's IP to its diverted transaction.
if grep -qi "volume-independent" README.md THREAT-MODEL.md; then
	fail "M32 source-IP protection is called volume-independent again in README.md or THREAT-MODEL.md" \
		"Against the operator it depends on batch size, and the batch is size one."
elif grep -q "^- \\*\\*Which transaction a wallet's IP sent.*batch size of one" THREAT-MODEL.md \
	&& grep -q "^- At batch size one, " README.md; then
	pass "M32 the operator's batch-of-one IP link is stated in THREAT-MODEL.md and README.md"
else
	fail "M32 the operator's batch-of-one IP link is missing from THREAT-MODEL.md or README.md" \
		"Dropping it restores the overclaim that was corrected."
fi

# ---------------------------------------------------------------- M26
# The only automated gate on the attested binaries must run on push, because
# this branch takes direct pushes.
for comp in hub shim; do
	wf=".github/workflows/zero-indexer-$comp-reproduce.yml"
	if grep -qE '^  push:' "$wf"; then
		pass "M26 $comp reproduce gate runs on push"
	else
		fail "M26 $comp reproduce gate does not trigger on push" \
			"Gating only on pull_request means it never runs on a commit that publishes a hash."
	fi
done

# ---------------------------------------------------------------- M14
# On a queue miss the hub looks a txid up through its indexers, so a shim's
# backend and a hub's indexers must belong to different operators. Operators copy
# the example config and the assemble examples in the docs, so the guard reads
# all of them. It compares addresses, port dropped, AND certificate names: the
# shim authenticates its backend by name, so one name on two addresses is one
# indexer. Operator identity is beyond a string check; step 4 of the auditor
# procedure in AUDITING.md covers it. The first version compared the two IPs in
# deploy.env.example only, while its two names matched and the deploy guides
# taught one host for both (external report, @ouicate).
env_val() { grep -E "^$1=" deploy.env.example | cut -d= -f2 | awk '{print $1}'; }
# Every literal value that follows the flag in the docs. `<placeholder>` values
# are dropped, and a flag named in prose is followed by a backtick, not a value.
doc_vals() {
	find . -name '*.md' -not -path './vendor/*' -not -path '*/target/*' \
		-not -path '*/node_modules/*' -exec cat {} + \
		| grep -oE -- "$1[[:space:]]+[^[:space:]\`\\\\]+" | awk '{print $2}' | grep -v '<' || true
}
hosts() { tr ',' '\n' | sed 's/:[0-9]*$//' | tr '[:upper:]' '[:lower:]'; }
backends=$( { env_val BACKEND; doc_vals --backend; env_val BACKEND_TLS; doc_vals --backend-tls; } \
	| hosts | sort -u)
shared=""
for v in $( { env_val INDEXERS; doc_vals --indexers; env_val INDEXER_TLS; doc_vals --indexer-tls; } \
	| hosts | sort -u); do
	printf '%s\n' "$backends" | grep -qxF "$v" && shared="$shared $v"
done
if [ -n "$shared" ]; then
	fail "M14 a shim backend and a hub indexer share an address or name:$shared" \
		"Checked: deploy.env.example and every --backend/--indexers example in the docs." \
		"The hub's lookup fall-through then hands the txid to the backend's own indexer."
else
	pass "M14 example config and docs keep the backend apart from the hub's indexers"
fi

printf '\n'
if [ "$fails" -eq 0 ] && [ "$skips" -eq 0 ]; then
	printf 'all guards passed\n\n'
elif [ "$fails" -eq 0 ]; then
	printf '%s guard(s) skipped, the rest passed\n\n' "$skips"
else
	printf '%s guard(s) FAILED\n\n' "$fails"
	exit 1
fi
