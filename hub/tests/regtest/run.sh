#!/usr/bin/env bash
# Runs tests/regtest_send.rs: SendTransaction through Zinder v0.33.2
# (light-wallet preset) in front of one Zebra 7.1.0 regtest node, all in Docker.
#
#   hub/tests/regtest/run.sh
#
# Needs Docker and the host ports below free. Removes every container, volume
# and network it made on exit, pass or fail.
#
# The order:
#   1. Start Zebra, mine BEHIND_AT blocks to the test's key, and stop it.
#   2. Copy its state to a second container, zebra-behind, for the test's
#      node-behind case. Both answer to the network name `zebra` and to the
#      same host port, and only one runs at a time.
#   3. Start Zebra again, mine to TIP, start Zinder, wait until Zinder serves
#      TIP, and run the test.
set -euo pipefail

# Zinder v0.33.2's own release pins (zinder-personal-compose.yaml).
ZEBRA_IMAGE=docker.io/zfnd/zebra:7.1.0@sha256:4f9536c8061e407f9f2ec81b7e0dd2f1762f81deec316abb1530dca8796a33ba
ZINDER_IMAGE=ghcr.io/zcashfoundation/zinder@sha256:b154e4538f6d6cfe4b5adf0503afc9d5d2f5317e92b080f736617056b9e57040

# The test needs 2 x 20 single spends, 1 for the rejections, 112 for the batch
# and 1 for the outages: 154 coinbase outputs 100 blocks deep. The copy behind
# the tip must hold the outage spend's coin too.
BEHIND_AT=280
TIP=320

ZEBRA_PORT=28232
ZINDER_PORT=29067
ZINDER_OPS_PORT=29108

NAME=zih-regtest
HERE=$(cd "$(dirname "$0")" && pwd)
HUB=$(cd "$HERE/../.." && pwd)

cleanup() {
  docker rm -f "$NAME-zinder" "$NAME-zebra" "$NAME-zebra-behind" >/dev/null 2>&1 || true
  docker volume rm "$NAME-zebra" "$NAME-zebra-behind" "$NAME-zinder" >/dev/null 2>&1 || true
  docker network rm "$NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

rpc() {
  curl -s -m 30 -H 'content-type: application/json' \
    --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}" \
    "http://127.0.0.1:$ZEBRA_PORT"
}

wait_for_zebra() {
  for _ in $(seq 1 240); do
    if rpc getblockcount '[]' | grep -q '"result"'; then
      return 0
    fi
    sleep 0.5
  done
  echo "zebra's RPC never came up" >&2
  docker logs "$NAME-zebra" 2>&1 | tail -20 >&2
  return 1
}

# Mines to the height in $1.
mine_to() {
  local have
  have=$(height)
  rpc generate "[$(($1 - have))]" >/dev/null
  have=$(height)
  [ "$have" = "$1" ] || { echo "mined to $have, not $1" >&2; return 1; }
  wait_for_backup "$1"
}

height() {
  rpc getblockcount '[]' | sed -E 's/.*"result":([0-9]+).*/\1/'
}

# Zebra 7.1 keeps every block of this short chain in its non-finalized state,
# which a restart restores only from its backup. The backup trails the tip by
# a few seconds, one file per block, so wait for it before any stop.
wait_for_backup() {
  local n
  for _ in $(seq 1 120); do
    n=$(docker exec "$NAME-zebra" sh -c 'ls /home/zebra/.cache/zebra/non_finalized_state/regtest | wc -l')
    [ "$n" -ge "$1" ] && return 0
    sleep 0.5
  done
  echo "zebra's non-finalized backup holds $n blocks, not $1" >&2
  return 1
}

zebra_container() {
  # $1: "run -d" or "create". $2: container name. $3: state volume.
  # shellcheck disable=SC2086 # $1 is two words on purpose.
  docker $1 --name "$2" --network "$NAME" --network-alias zebra \
    -p "127.0.0.1:$ZEBRA_PORT:18232" \
    -v "$HERE/zebra.toml:/etc/zebrad/zebrad.toml:ro" \
    -e CONFIG_FILE_PATH=/etc/zebrad/zebrad.toml \
    -v "$3:/home/zebra/.cache/zebra" \
    "$ZEBRA_IMAGE" >/dev/null
}

docker network create "$NAME" >/dev/null

echo "zebra: mining to $BEHIND_AT"
zebra_container "run -d" "$NAME-zebra" "$NAME-zebra"
wait_for_zebra
mine_to "$BEHIND_AT"
docker stop "$NAME-zebra" >/dev/null

echo "zebra-behind: a copy of the state at $BEHIND_AT"
docker run --rm --entrypoint cp \
  -v "$NAME-zebra:/from:ro" -v "$NAME-zebra-behind:/to" \
  "$ZEBRA_IMAGE" -a /from/. /to/
zebra_container create "$NAME-zebra-behind" "$NAME-zebra-behind"

echo "zebra: mining to $TIP"
docker start "$NAME-zebra" >/dev/null
wait_for_zebra
[ "$(height)" = "$BEHIND_AT" ] || { echo "zebra restarted at $(height), not $BEHIND_AT" >&2; exit 1; }
mine_to "$TIP"

echo "zinder: following to $TIP"
docker run -d --name "$NAME-zinder" --network "$NAME" \
  -p "127.0.0.1:$ZINDER_PORT:9067" -p "127.0.0.1:$ZINDER_OPS_PORT:9108" \
  -v "$NAME-zinder:/var/lib/zinder" \
  -e ZINDER_DEPLOYMENT__PROFILE=light-wallet \
  -e ZINDER_NETWORK__NAME=zcash-regtest \
  -e ZINDER_NODE__JSON_RPC_ADDR=http://zebra:18232 \
  -e ZINDER_NODE__AUTH__METHOD=none \
  -e ZINDER_STORAGE__DATA_DIR=/var/lib/zinder \
  -e ZINDER_SECURITY__ALLOW_PUBLIC_BIND=true \
  -e 'ZINDER_COMPAT__LISTEN_ADDR=[::]:9067' \
  -e 'ZINDER_OPS__LISTEN_ADDR=[::]:9108' \
  "$ZINDER_IMAGE" serve >/dev/null
# Status and height from one reply, so that both describe the same moment.
ready=""
for _ in $(seq 1 240); do
  ready=$(curl -s "http://127.0.0.1:$ZINDER_OPS_PORT/readyz" || true)
  case "$ready" in
    '{"status":"ready"'*"\"current_height\":$TIP,"*) break ;;
  esac
  sleep 0.5
done
case "$ready" in
  '{"status":"ready"'*"\"current_height\":$TIP,"*) ;;
  *)
    echo "zinder never became ready at $TIP: $ready" >&2
    exit 1
    ;;
esac

echo "versions: $(docker exec "$NAME-zinder" zinder --version), zebra $(rpc getinfo '[]' | sed -E 's/.*"build":"([^"]+)".*/\1/')"

cd "$HUB"
ZIH_REGTEST_INDEXER="127.0.0.1:$ZINDER_PORT" \
ZIH_REGTEST_INDEXER_OPS="127.0.0.1:$ZINDER_OPS_PORT" \
ZIH_REGTEST_ZEBRA_RPC="127.0.0.1:$ZEBRA_PORT" \
ZIH_REGTEST_ZEBRA="$NAME-zebra" \
ZIH_REGTEST_ZEBRA_BEHIND="$NAME-zebra-behind" \
  cargo test --locked --test regtest_send -- --include-ignored --nocapture || {
  echo "zinder's last warnings and errors:" >&2
  docker logs "$NAME-zinder" 2>&1 | grep -E ' (WARN|ERROR) ' | tail -30 >&2
  exit 1
}
