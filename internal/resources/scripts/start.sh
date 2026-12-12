#!/bin/sh
# start.sh ARGS...: runs ARGS (valkey-server and its arguments), after holding
# back a primary that is coming back from a crash until one of its replicas
# has taken its shard over.
#
# A primary's container that crashes (OOM, a kill, a segfault) is restarted by
# the kubelet within seconds, from its last snapshot. Back before
# cluster-node-timeout, it would stay primary, and its replicas, which hold the
# writes since that snapshot, would resync from it and lose them. Held back,
# it is failed: a replica wins the election, and the node rejoins as its
# replica and syncs the newer data.
#
# It holds only when that can help: nodes.conf says this node was a primary
# that owned slots, one of its replicas answers, and enough other primaries
# answer to elect it (a majority of the slot owners). A clean exit through the
# preStop hook or Valkey 9's shutdown-on-sigterm failover leaves the node a
# replica, so it starts at once. The hold ends when a replica reports itself
# primary, or after three node timeouts; the node then starts as before.
# Meanwhile HOLD exists, which the liveness probe takes for alive.

# shellcheck disable=SC2086 # ${hp} is "host port", split on purpose.

HOLD=/tmp/valkey-holding
NODES=/data/nodes.conf
CONF=/valkey/etc/valkey.conf

rm -f "$HOLD"

start() {
  rm -f "$HOLD"
  exec "$@"
}

[ -s "$NODES" ] || start "$@"

if [ -n "$VALKEY_PASSWORD" ]; then export REDISCLI_AUTH="$VALKEY_PASSWORD"; fi

# cli HOST PORT ARGS... runs one valkey-cli command, bounded to 2 seconds.
cli() {
  host=$1
  port=$2
  shift 2
  if [ "$VALKEY_TLS_ENABLED" = "yes" ]; then
    timeout -s 15 2 valkey-cli -h "$host" -p "$port" --tls --cacert "$VALKEY_TLS_CA_FILE" --cert "$VALKEY_TLS_CERT_FILE" --key "$VALKEY_TLS_KEY_FILE" "$@" 2>/dev/null
  else
    timeout -s 15 2 valkey-cli -h "$host" -p "$port" "$@" 2>/dev/null
  fi
}

# node LINE prints "host port" of a nodes.conf line: the announced hostname
# when there is one, else the IP.
node() {
  echo "$1" | awk '{
    n = split($2, a, ",")
    addr = a[1]
    sub(/@.*/, "", addr)
    port = addr; sub(/.*:/, "", port)
    host = addr; sub(/:[0-9]+$/, "", host)
    if (n > 1 && a[2] != "") host = a[2]
    print host, port
  }'
}

me=$(awk '$3 ~ /myself/ { print; exit }' "$NODES")
[ -n "$me" ] || start "$@"
myid=$(echo "$me" | awk '{ print $1 }')
echo "$me" | awk '{ exit !($3 ~ /master/ && NF > 8) }' || start "$@"

replicas=$(awk -v id="$myid" '$4 == id' "$NODES")
[ -n "$replicas" ] || start "$@"

# The slot owners other than this node, and how many of them must answer for
# a replica to win an election: a majority of all the slot owners.
others=$(awk '$3 ~ /master/ && $3 !~ /myself/ && NF > 8' "$NODES")
owners=$(( $(echo "$others" | grep -c .) + 1 ))
need=$(( owners / 2 + 1 ))

up=0
while IFS= read -r line; do
  [ -n "$line" ] || continue
  hp=$(node "$line")
  if cli ${hp} PING | grep -q PONG; then up=$((up + 1)); fi
done <<EOF
$others
EOF
if [ "$up" -lt "$need" ]; then
  echo "start.sh: $up of the $need other primaries an election needs answer; starting at once"
  start "$@"
fi

answering=""
while IFS= read -r line; do
  [ -n "$line" ] || continue
  hp=$(node "$line")
  if cli ${hp} PING | grep -q PONG; then answering="$answering$hp
"; fi
done <<EOF
$replicas
EOF
if [ -z "$answering" ]; then
  echo "start.sh: no replica of this primary answers; starting at once"
  start "$@"
fi

timeout_ms=$(awk '$1 == "cluster-node-timeout" { v = $2 } END { print v + 0 }' "$CONF")
[ "$timeout_ms" -gt 0 ] || timeout_ms=15000
limit=$(( timeout_ms * 3 / 1000 ))
echo "start.sh: this node was a primary and its replicas may hold newer writes; waiting up to ${limit}s for one to take over"
touch "$HOLD"
deadline=$(( $(date +%s) + limit ))
while [ "$(date +%s)" -lt "$deadline" ]; do
  while IFS= read -r hp; do
    [ -n "$hp" ] || continue
    if cli ${hp} ROLE | head -n1 | grep -q '^master'; then
      echo "start.sh: $hp took the shard over; starting as its replica"
      start "$@"
    fi
  done <<EOF
$answering
EOF
  sleep 1
done
echo "start.sh: no replica took over within ${limit}s; starting"
start "$@"
