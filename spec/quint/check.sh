#!/bin/sh
# Check the zero-indexer protocol specification and assert every expected outcome.
#
# "Holds" here means bounded random simulation: fixed constants, a fixed step
# bound, a fixed number of traces and one seed. It is not a proof and it is
# not exhaustive to any depth. The exception is tier 4, the hub specification,
# where TLC visits every reachable state of each configuration.
#
# Tiers:
#   1  typecheck every file.
#   2  quint test: the functional layer and the scripted runs, among them
#      `liveInitsTest`, which starts from every named init.
#   3  quint run: invariants. "holds" rows are the guarantees, on the
#      configurations where they are claimed. The "fails" rows are K2 and
#      K10, known gaps; they show polarity only, and the scripted runs in tier
#      2 carry the causes. A guarantee under the Byzantine component it
#      depends on has a scripted run and its control, and no row here.
#   3b quint run: witnesses. Every listed state must be reached in at least
#      one trace. These runs also re-check the configuration's guarantees, on
#      longer traces and under the narrower step relations, which get deeper
#      into the protocol than `step` does.
#   4  tlc.sh: the hub specification, exhaustively. "holds" rows are the
#      schedule guarantees; "violated" rows are the known gaps, the guarantees
#      under a Byzantine hub or indexer, and the states that must be reachable
#      (each as `not(..)`). Needs Java; fails, never skips, without it.
#
# A row that starts holding where it is expected to fail, or the reverse,
# means the specification or the prediction changed: read README.md before
# changing the row.
#
# QUINT defaults to `npx @informalsystems/quint@0.33.1`; any other QUINT must
# report version 0.33.1 too. QUINT_BACKEND=typescript
# skips the Rust evaluator, which is downloaded from GitHub on first use; the
# sample counts and seeds below were settled on the Rust evaluator.
# QUINT_JOBS is how many rows run at once. CHECK_TIERS picks what runs after
# tier 1: `simulation` (2 to 3b), `tlc` (4) or `all`, the default.
# CHECK_SHARD=I/N runs only every N-th row, starting at row I, so N runners
# together run every row once. Tier 1 runs on each.
set -u

cd "$(dirname "$0")"
QUINT_VERSION=0.33.1
QUINT=${QUINT:-"npx --yes @informalsystems/quint@$QUINT_VERSION"}
BACKEND=${QUINT_BACKEND:-rust}
SAMPLES=${QUINT_SAMPLES:-2000}
JOBS=${QUINT_JOBS:-4}
TIERS=${CHECK_TIERS:-all}
case $TIERS in
  all | simulation | tlc) ;;
  *) echo "CHECK_TIERS is '$TIERS', not all, simulation or tlc" >&2; exit 2 ;;
esac
SHARD=${CHECK_SHARD:-1/1}
SHARD_INDEX=${SHARD%/*} SHARD_COUNT=${SHARD#*/}
case $SHARD_INDEX$SHARD_COUNT in
  *[!0-9]* | '') echo "CHECK_SHARD is '$SHARD', not I/N" >&2; exit 2 ;;
esac
if [ "$SHARD_INDEX" -lt 1 ] || [ "$SHARD_INDEX" -gt "$SHARD_COUNT" ]; then
  echo "CHECK_SHARD is '$SHARD': I must be 1 to N" >&2
  exit 2
fi
SEED=7
failures=0

# Rows run JOBS at a time, each writing its result lines to a file of its own
# and, once it has run to the end, its exit status to a second file; `finish`
# prints them in the order the rows were written and counts the failures. A
# row with no status was killed before it finished, and one with a nonzero
# status failed; either is a failure whatever it printed. Each batch of JOBS
# rows is printed as soon as it has finished, so a run cut short shows how far
# it got.
results=$(mktemp -d)
trap 'rm -rf "$results"' EXIT
queued=0
running=0
sharded=0
tier1=1

job() {
  sharded=$((sharded + 1))
  # Tier 1 runs whole on every shard; later rows go to one shard each.
  if [ "$tier1" = 0 ] && [ $(((sharded - 1) % SHARD_COUNT + 1)) -ne "$SHARD_INDEX" ]; then
    return 0
  fi
  queued=$((queued + 1))
  row_file="$results/$(printf '%04d' "$queued")"
  ( "$@"; echo $? >"$row_file.status" ) >"$row_file" 2>&1 &
  running=$((running + 1))
  if [ "$running" -ge "$JOBS" ]; then
    wait
    running=0
    report
  fi
}

finish() {
  wait
  running=0
  report
}

# Prints the rows that have finished, in the order they were written.
report() {
  for file in "$results"/[0-9][0-9][0-9][0-9]; do
    [ -f "$file" ] || continue
    cat "$file"
    failures=$((failures + $(grep -c '^FAIL' "$file")))
    if [ ! -s "$file.status" ]; then
      echo "FAIL  row $(basename "$file"): killed before it finished"
      failures=$((failures + 1))
    elif [ "$(cat "$file.status")" != 0 ]; then
      echo "FAIL  row $(basename "$file"): exited $(cat "$file.status")"
      failures=$((failures + 1))
    fi
    rm -f "$file" "$file.status"
  done
}

# Each file with tests carries the fewest it may report, so a test that stops
# being found (renamed so it no longer ends in `Test`, say) fails the gate.
SPELLS="spells/basicSpells.qnt:6 spells/soup.qnt:4"
MODULES="types.qnt wire.qnt indexer.qnt hub.qnt abstractHub.qnt hubMachine.qnt shim.qnt protocol.qnt"
FUNCTIONAL="tests/wireTest.qnt:11 tests/indexerTest.qnt:14 tests/hubTest.qnt:28 tests/shimTest.qnt:14
  tests/hubScenariosTest.qnt:27 tests/scenariosTest.qnt:22 tests/trustTest.qnt:14"

fail() {
  echo "FAIL  $1"
}

# run_tests FILE:MIN: every test passes, and there are at least MIN.
run_tests() {
  file=${1%:*} least=${1##*:}
  out=$($QUINT test "$file" --backend="$BACKEND" 2>&1)
  status=$?
  passing=$(echo "$out" | sed -n 's/^ *\([0-9][0-9]*\) passing.*/\1/p')
  if [ "$status" -eq 0 ] && [ -n "$passing" ] && [ "$passing" -ge "$least" ]; then
    echo "ok    test $file: $passing passing"
  elif [ "$status" -eq 0 ] && [ -n "$passing" ]; then
    fail "test $file: $passing passing, expected at least $least"
  else
    echo "$out" | tail -25
    fail "test $file"
  fi
}

# simulate CONFIG STEP MAX_STEPS ARGS...: one simulation of $samples traces
# from CONFIG's named init; the output is left in $out.
samples=$SAMPLES
simulate() {
  main=$1 step=$2 steps=$3
  shift 3
  case $main in
    baseline) init=initBaseline ;;
    byzHub) init=initByzHub ;;
    byzIndexer) init=initByzIndexer ;;
    shieldedSpend) init=initShieldedSpend ;;
    *) init=none ;;
  esac
  out=$($QUINT run protocol.qnt --backend="$BACKEND" --main=protocol --init="$init" --step="$step" \
      --max-samples="$samples" --max-steps="$steps" --seed="$SEED" "$@" 2>&1)
}

# Classified by Quint's verdict line, so a crash, a download failure or a
# misspelt name fails the gate instead of passing as a counterexample.
verdict() {
  case $out in
    *"[ok] No violation found"*) got=holds ;;
    *"[violation] Found an issue"*) got=fails ;;
    *) got=none ;;
  esac
}

# holds CONFIG INVARIANT...: all of them, together, under `step`.
holds() {
  main=$1
  shift
  simulate "$main" step 40 --invariants "$@"
  verdict
  case $got in
    holds) echo "ok    $main: holds: $*" ;;
    fails)
      echo "$out" | grep -a -E '^ *❌' | sed 's/^/      /'
      fail "$main: expected to hold, violated (among: $*)"
      ;;
    *)
      echo "$out" | tail -20
      fail "$main: quint gave no verdict"
      ;;
  esac
}

# fails CONFIG STEP MAX_STEPS INVARIANT [TRACES]: violated in some trace of STEP.
fails() {
  samples=${5:-$SAMPLES}
  simulate "$1" "$2" "$3" --invariant="$4"
  verdict
  case $got in
    fails) echo "ok    $1: fails: $4 ($2, $3 steps)" ;;
    holds) fail "$1: $4 expected to fail under $2, no violation in $samples traces" ;;
    *)
      echo "$out" | tail -20
      fail "$1: $4: quint gave no verdict"
      ;;
  esac
}

# The names after `--` in "$@", and the names before it.
after_dashes() {
  seen=0
  for arg in "$@"; do
    if [ "$seen" -eq 1 ]; then printf '%s ' "$arg"; fi
    if [ "$arg" = "--" ]; then seen=1; fi
  done
}

before_dashes() {
  for arg in "$@"; do
    if [ "$arg" = "--" ]; then break; fi
    printf '%s ' "$arg"
  done
}

# reaches CONFIG STEP MAX_STEPS WITNESS... -- INVARIANT...: every witness is
# reached in at least one trace of STEP, and no invariant is violated on the
# way.
reaches() {
  main=$1 step=$2 steps=$3
  shift 3
  witnesses=$(before_dashes "$@")
  invariants=$(after_dashes "$@")
  # shellcheck disable=SC2086
  simulate "$main" "$step" "$steps" --witnesses $witnesses --invariants $invariants
  verdict
  case $got in
    holds) ;;
    fails)
      echo "$out" | grep -a -E '^ *❌' | sed 's/^/      /'
      fail "$main: an invariant was violated under $step (among: $invariants)"
      return
      ;;
    *)
      echo "$out" | tail -20
      fail "$main: witnesses under $step: quint gave no verdict"
      return
      ;;
  esac
  for witness in $witnesses; do
    count=$(echo "$out" | sed -n "s/^$witness was witnessed in \([0-9][0-9]*\) trace.*/\1/p")
    if [ -z "$count" ]; then
      fail "$main: witness $witness: no count reported"
    elif [ "$count" -eq 0 ]; then
      fail "$main: witness $witness never reached under $step in $samples traces"
    else
      echo "ok    $main: reached: $witness ($count of $samples, $step, $steps steps)"
    fi
  done
}

# tlc_holds INIT STEP INVARIANTS: TLC exhausts the configuration and finds
# every reachable state satisfies each invariant of the comma-separated list.
tlc_holds() {
  out=$(QUINT=$QUINT sh ./tlc.sh hubMachine.qnt hubMachine "$1" "$2" "$3" 2>&1)
  names=$(echo "$3" | sed 's/,/, /g')
  case $out in
    "holds "*) echo "ok    $1: holds, exhaustively: $names ($2; states and depth: ${out#holds })" ;;
    "violated "*) fail "$1: $names expected to hold under $2, TLC found a counterexample (length, then the invariant): ${out#violated }" ;;
    *)
      echo "$out" | tail -20
      fail "$1: $names: tlc.sh gave no verdict"
      ;;
  esac
}

# tlc_violated INIT STEP INVARIANT LENGTH: TLC finds a counterexample, and it
# is no longer than the recorded one. With one worker TLC searches breadth
# first and its counterexample is a shortest one, so a longer one means the
# recorded counterexample is gone.
tlc_violated() {
  out=$(QUINT=$QUINT TLC_WORKERS=1 sh ./tlc.sh hubMachine.qnt hubMachine "$1" "$2" "$3" 2>&1)
  case $out in
    "violated "*)
      length=${out#violated }
      if [ "$length" -le "$4" ]; then
        echo "ok    $1: violated: $3 ($2, $length states)"
      else
        fail "$1: $3 violated under $2 in $length states, recorded as $4"
      fi
      ;;
    "holds "*) fail "$1: $3 expected to be violated under $2, TLC found it holds" ;;
    *)
      echo "$out" | tail -20
      fail "$1: $3: tlc.sh gave no verdict"
      ;;
  esac
}

typecheck() {
  if out=$($QUINT typecheck "$1" 2>&1); then
    echo "ok    typecheck $1"
  else
    echo "$out" | tail -20
    fail "typecheck $1"
  fi
}

# Quint, through npx, and its Rust evaluator are fetched on first use, into
# caches that rows run in parallel would fill at the same time. One run here
# fetches both before any row starts.
echo "---- 0 toolchain"
version=$($QUINT --version 2>/dev/null)
if [ "$version" != "$QUINT_VERSION" ]; then
  fail "toolchain: quint is '$version', not $QUINT_VERSION"
  exit 1
fi
mkdir "$results/warm"
printf 'module warm {\n  var x: int\n  action init = x'"'"' = 0\n  action step = x'"'"' = x\n}\n' \
  >"$results/warm/warm.qnt"
if out=$($QUINT run "$results/warm/warm.qnt" --max-samples=1 --max-steps=1 --backend="$BACKEND" 2>&1); then
  echo "ok    quint $version, $BACKEND evaluator"
else
  echo "$out" | tail -25
  fail "toolchain: quint run failed"
  exit 1
fi
rm -rf "$results/warm"

echo "---- 1 typecheck"
for file in $SPELLS $MODULES $FUNCTIONAL; do
  job typecheck "${file%:*}"
done
finish
if [ "$failures" -ne 0 ]; then
  exit "$failures"
fi
tier1=0

if [ "$TIERS" != tlc ]; then
echo "---- 2 tests"
for file in $SPELLS $FUNCTIONAL; do
  job run_tests "$file"
done
finish

echo "---- 3 invariants ($SAMPLES traces, seed $SEED)"

# The guarantees, where they are claimed.
job holds baseline            operatorBlind queuedBytesConfidential txidAuthenticity lookupValidityPerHub oneAnswerPerLookup pendingOnlyFromQueue forwardedSpendsNoDiverted
job holds byzHub              operatorBlind txidAuthenticity oneAnswerPerLookup forwardedSpendsNoDiverted
job holds byzIndexer          operatorBlind txidAuthenticity oneAnswerPerLookup pendingOnlyFromQueue forwardedSpendsNoDiverted

# The known gaps, with every component honest.
job fails baseline            quietStep 40 statusNeverRegresses                    # K2
job fails shieldedSpend       quietStep 40 forwardedSpendsNoDiverted               # K10

finish

echo "---- 3b witnesses ($SAMPLES traces, seed $SEED)"

BASELINE_HOLDS="operatorBlind queuedBytesConfidential txidAuthenticity lookupValidityPerHub oneAnswerPerLookup pendingOnlyFromQueue forwardedSpendsNoDiverted"

# The accepted disclosure, an observer served a published body, and the
# antecedents of G1, G2 and G9. The served body is G2's reply-body branch, which
# `vQueuedBytesConfidential` does not reach on its own.
job reaches baseline step 40 \
  wQueuedDisclosed wObserverServedBody \
  vOperatorBlind vQueuedBytesConfidential vForwardedSpendsNoDiverted \
  -- $BASELINE_HOLDS
# G3's antecedent, and the wallet observations a quiet run reaches: pending,
# served from the mempool, served from a block, and an unparseable payload
# missed while it is still queued.
job reaches baseline quietStep 80 \
  wPending wTxInMempool wTxMined wUnparseableMissed \
  vTxidAuthenticity \
  -- $BASELINE_HOLDS
# G4's antecedent, under a step that keeps to one migration.
job reaches baseline earlyLookupStep 40 \
  vLookupValidityPerHub \
  -- $BASELINE_HOLDS

job reaches byzHub quietStep 40 \
  vOperatorBlind vTxidAuthenticity vForwardedSpendsNoDiverted \
  -- operatorBlind txidAuthenticity oneAnswerPerLookup forwardedSpendsNoDiverted
job reaches byzIndexer quietStep 40 \
  wPending vOperatorBlind vTxidAuthenticity vForwardedSpendsNoDiverted \
  -- operatorBlind txidAuthenticity oneAnswerPerLookup pendingOnlyFromQueue forwardedSpendsNoDiverted
finish
fi

if [ "$TIERS" != simulation ]; then
echo "---- 4 hub specification (TLC, exhaustive)"

# Fetched once here, not by the first rows: rows run in parallel would unpack
# it into ~/.quint at the same time.
if ! QUINT=$QUINT sh ./tlc.sh --fetch; then
  exit 1
fi

G6B=conformingFirstOfferBeforeExpiry
G6BH=conformingFirstOfferUnlessHeldStale
K5=ackedIsHeldOrSettled
K6=conformingEveryOfferBeforeExpiry
K6H=conformingEveryOfferUnlessHeldStale
G8=admissionMatchesCadence
G6C=conformingMinedBeforeExpiry
P8=spentAtMostBest

# The schedule guarantee with every component honest: under a timely tip, and
# under a tip that may be reported behind the chain.
# G8 on flakyTip is finding 6, and on staleLagWithSlack finding 2's admission
# half, both fixed by the admission fix. G6b' is G6b for an entry the hub held
# through no stale period: on staleLagWithSlack it is finding 2 fixed in full,
# and on flakyStaleLagWithSlack it is K11 closed. G6c is block capacity, and
# flakyTipBudget the flush-budget fix under a tip that may be reported behind
# the chain. staleLagBudget adds a tip that can go silent. Under patientStep
# the final flush always waits for its holdoff. The properties of one
# configuration and one step share one exploration.
job tlc_holds    initTimely             step $G6B,$K6,$G8,$G6C,$P8
job tlc_holds    initFlakyTip           step $G6B,$G8,$P8
job tlc_holds    initStaleLagWithSlack  step $G8,$G6BH,$P8
job tlc_holds    initFlakyStaleLagWithSlack step $G6BH,$G8,$P8
job tlc_holds    initFlakyTipBudget     step withinBudget,$G6B,$G8,$P8
job tlc_holds    initFlakyTipBudget     patientStep $G6C
job tlc_holds    initStaleLagBudget     step $G6BH,$G8,withinBudget,$P8
job tlc_holds    initStaleLagBudget     patientStep $G6C

# The known gaps, each on the configuration that isolates its cause. The last
# argument is the length of TLC's counterexample.
job tlc_violated initFlakyTipNoSlack    step $G6B 12                    # K3'
job tlc_violated initStaleLag           step $G6BH 13                   # K4
job tlc_violated initStaleLagWithSlack  step $K6H 19                    # K6
job tlc_violated initStaleLagWithSlack  step $G6B 14                    # K9: a stale hub holds its batch
job tlc_violated initFlakyTip           step $G6C 20                    # K12
job tlc_violated initFlakyTipBudget     step $G6C 23                    # K13: the final flush at its deadline
# K5, three causes: a crash; without one, a final flush nothing judged; with
# no shutdown either, a requeue that gives the entry up as expired.
job tlc_violated initTimely             step $K5 5
job tlc_violated initTimely             noCrashStep $K5 8
job tlc_violated initTimely             quietStep $K5 15

# The trust matrix: the schedule guarantee is violated once the indexer is
# Byzantine.
job tlc_violated initByzIndexer         step $G6B 16

# Reachability. The antecedent of G6b, so that a "holds" is not
# vacuous; and one state per family of steps, because TLC runs with deadlock
# checking off and a machine whose steps died would hold everything.
job tlc_violated initTimely             step "not(wConformingFirstOffer)" 6
job tlc_violated initTimely             step "not(wOffered)" 7
job tlc_violated initTimely             step "not(wRequeued)" 9
job tlc_violated initTimely             step "not(wDown)" 2
job tlc_violated initTimely             step "not(wRestartedOwing)" 6
job tlc_violated initTimely             step "not(wBlockInFlight)" 7
job tlc_violated initTimely             step "not(wStopped)" 4
job tlc_violated initFlakyTip           step "not(wConformingFirstOffer)" 6
job tlc_violated initFlakyTip           step "not(wOffered)" 7
job tlc_violated initFlakyTip           step "not(wRequeued)" 9
job tlc_violated initFlakyTip           step "not(wDown)" 2
job tlc_violated initFlakyTip           step "not(wRestartedOwing)" 6
job tlc_violated initFlakyTip           step "not(wBlockInFlight)" 7
job tlc_violated initFlakyTip           step "not(wStopped)" 4
job tlc_violated initFlakyTip           step "not(wTimelyQueuedBehindEpoch)" 6
job tlc_violated initStaleLag           step "not(wStale)" 6
job tlc_violated initStaleLagWithSlack  step "not(wStale)" 6
job tlc_violated initFlakyTip           step "not(wAdmittedAheadOfTip)" 6
# The antecedent of G6b', on each configuration where G6b' holds.
job tlc_violated initStaleLagWithSlack  step "not(wFirstOfferNotHeldStale)" 6
job tlc_violated initFlakyStaleLagWithSlack step "not(wFirstOfferNotHeldStale)" 6
job tlc_violated initStaleLagBudget     step "not(wFirstOfferNotHeldStale)" 6
job tlc_violated initTimely             step "not(wMined)" 8
job tlc_violated initFlakyTip           step "not(wHeldOver)" 20
# Under patientStep each of these keeps its meaning: with the deadline in the
# step, a final flush inside the holdoff gives a shorter path to each.
job tlc_violated initFlakyTipBudget     patientStep "not(wConformingFirstOffer)" 8
job tlc_violated initFlakyTipBudget     step "not(wRequeued)" 10
job tlc_violated initFlakyTipBudget     step "not(wDown)" 2
job tlc_violated initFlakyTipBudget     step "not(wRestartedOwing)" 6
job tlc_violated initFlakyTipBudget     patientStep "not(wBlockInFlight)" 9
job tlc_violated initFlakyTipBudget     patientStep "not(wStopped)" 8
job tlc_violated initFlakyTipBudget     patientStep "not(wLaggedRelay)" 12      # the tip catch-up after a relay
job tlc_violated initFlakyTipBudget     patientStep "not(wDeferred)" 18      # one supported tx mined, another waiting
# The stale hold and the shutdown deadline. The last two carry a silence past
# the staleness window: the case the deadline exists for.
job tlc_violated initFlakyTipBudget     step "not(wFinalAtDeadline)" 6
job tlc_violated initStaleLagWithSlack  step "not(wHeldStale)" 7
job tlc_violated initStaleLagBudget     step "not(wStaleDraining)" 7
job tlc_violated initStaleLagBudget     step "not(wFinalAtDeadlineAfterSilence)" 9
finish
fi

exit "$failures"
