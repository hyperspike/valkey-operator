#!/bin/sh
# preStop hook: a primary that owns slots hands them to its most up-to-date
# online replica with a graceful CLUSTER FAILOVER before the pod stops, so a
# drain, eviction or delete costs its shard a sub-second pause rather than a
# cluster-node-timeout of failed writes. Replicas, standalone servers and
# primaries without any replica just exit. It never fails: a hook that errors
# would only delay the shutdown.
#
# A primary with replicas that is still one when the handover can't finish
# (no replica in sync, or it timed out) pauses writes, saves a snapshot and
# then leaves SAVED, so that start.sh knows the snapshot holds every write and
# starts it at once rather than holding it back for a replica. Only with save
# rules (rdb) and without the append-only file: with none, a snapshot would
# bring back data the mode promises to drop, and with the append-only file
# start.sh starts at once anyway. Whether the append-only file is on comes
# from valkey.conf, as start.sh reads it: during a persistence switch the
# running server may already differ, and the next start runs with the file.
# Having saved, it turns the save rules off, so that the shutdown doesn't
# write the same snapshot again: the hook's SAVE takes the place of the
# shutdown save in the grace period. Only when the container runs start.sh
# (STARTED): elsewhere nothing would remove SAVED, and a later crash of a
# pod that does run it would take an old SAVED for a clean stop.

SAVED=/data/.saved
STARTED=/tmp/valkey-start-sh
CONF=/valkey/etc/valkey.conf
rm -f "$SAVED" 2>/dev/null

if [ -n "$VALKEY_PASSWORD" ]; then export REDISCLI_AUTH="$VALKEY_PASSWORD"; fi
WAIT=${VALKEY_PRESTOP_FAILOVER_WAIT:-20}
# WAIT bounds the handover, not just the polling below: each valkey-cli call
# may take up to 5s, and the rest of the grace period belongs to a save,
# either save_all's or the shutdown's, never both.
DEADLINE=$(($(date +%s) + WAIT))

# cli HOST PORT ARGS... runs one valkey-cli command, bounded to 5 seconds.
cli() {
  host=$1
  port=$2
  shift 2
  if [ "$VALKEY_TLS_ENABLED" = "yes" ]; then
    timeout -s 15 5 valkey-cli -h "$host" -p "$port" --tls --cacert "$VALKEY_TLS_CA_FILE" --cert "$VALKEY_TLS_CERT_FILE" --key "$VALKEY_TLS_KEY_FILE" "$@"
  else
    timeout -s 15 5 valkey-cli -h "$host" -p "$port" "$@"
  fi
}

PORT=$VALKEY_PORT_NUMBER
if [ "$VALKEY_TLS_ENABLED" = "yes" ] && [ -n "$VALKEY_TLS_PORT_NUMBER" ]; then
  PORT=$VALKEY_TLS_PORT_NUMBER
fi

cli localhost "$PORT" INFO cluster | tr -d '\r' | grep -q '^cluster_enabled:1' || exit 0

repl=$(cli localhost "$PORT" INFO replication | tr -d '\r') || exit 0
echo "$repl" | grep -q '^role:master' || exit 0

# CLUSTER NODES fields 9 and on are the slots a node owns.
slots=$(cli localhost "$PORT" CLUSTER NODES | tr -d '\r' | awk '/myself/ { print NF - 8 }')
[ "${slots:-0}" -gt 0 ] || exit 0

# save_all pauses writes until the server exits and saves a snapshot, then
# leaves SAVED: nothing written after the snapshot, it holds every write.
# The pause outlasts the hook and the shutdown; the server's exit ends it.
save_all() {
  [ -e "$STARTED" ] || exit 0
  # Without any replica, start.sh starts at once: there is nothing to save
  # for, and the shutdown saves anyway.
  [ -n "$(cli localhost "$PORT" CLUSTER REPLICAS "$(cli localhost "$PORT" CLUSTER MYID | tr -d '\r')" | tr -d '\r')" ] || exit 0
  aof=$(awk '$1 == "appendonly" { v = $2 } END { gsub(/^"|"$/, "", v); print (v == "" ? "no" : v) }' "$CONF" 2>/dev/null)
  [ "$aof" = no ] || exit 0
  rules=$(cli localhost "$PORT" CONFIG GET save | tr -d '\r' | sed -n 2p)
  [ -n "$rules" ] || exit 0
  cli localhost "$PORT" CLIENT PAUSE 3600000 WRITE | grep -q OK || exit 0
  # SAVE may take longer than cli's 5 seconds; the grace period bounds it.
  if [ "$VALKEY_TLS_ENABLED" = "yes" ]; then
    out=$(valkey-cli -h localhost -p "$PORT" --tls --cacert "$VALKEY_TLS_CA_FILE" --cert "$VALKEY_TLS_CERT_FILE" --key "$VALKEY_TLS_KEY_FILE" SAVE)
  else
    out=$(valkey-cli -h localhost -p "$PORT" SAVE)
  fi
  if echo "$out" | grep -q OK; then
    touch "$SAVED"
    # Writes stay paused until the server exits, so the snapshot is final.
    cli localhost "$PORT" CONFIG SET save "" >/dev/null
    echo "saved a snapshot with writes paused"
  fi
  exit 0
}

# In a global Valkey, prefer a replica in this member: the ones whose
# announced hostname ends in VALKEY_LOCAL_HOST_SUFFIX. Handing the shard to a
# replica in another region works too (the home fails it back), so that is
# only the fallback.
local_ips=""
if [ -n "$VALKEY_LOCAL_HOST_SUFFIX" ]; then
  myid=$(cli localhost "$PORT" CLUSTER MYID | tr -d '\r')
  local_ips=$(cli localhost "$PORT" CLUSTER REPLICAS "$myid" | tr -d '\r' | awk -v suffix="$VALKEY_LOCAL_HOST_SUFFIX" '{
    n = split($2, a, ",")
    if (n < 2) next
    host = a[2]; addr = a[1]
    sub(/@.*/, "", addr); sub(/:[0-9]+$/, "", addr)
    if (length(host) > length(suffix) && substr(host, length(host) - length(suffix) + 1) == suffix) print addr
  }' | tr '\n' ' ')
fi

# slaveN:ip=...,port=...,state=online,offset=...,lag=...
candidates=$(echo "$repl" | sed -n 's/^slave[0-9]*://p' | awk -F, '{
  ip = ""; port = ""; state = ""; offset = 0
  for (i = 1; i <= NF; i++) {
    split($i, kv, "=")
    if (kv[1] == "ip") ip = kv[2]
    if (kv[1] == "port") port = kv[2]
    if (kv[1] == "state") state = kv[2]
    if (kv[1] == "offset") offset = kv[2]
  }
  if (state == "online" && ip != "" && port != "") print offset, ip, port
}')
best=""
if [ -n "$local_ips" ]; then
  best=$(echo "$candidates" | awk -v ips=" $local_ips " 'index(ips, " " $2 " ") > 0' | sort -rn | head -n 1)
fi
[ -n "$best" ] || best=$(echo "$candidates" | sort -rn | head -n 1)
[ -n "$best" ] || save_all

ip=$(echo "$best" | cut -d' ' -f2)
port=$(echo "$best" | cut -d' ' -f3)
echo "handing slots over to $ip:$port"
cli "$ip" "$port" CLUSTER FAILOVER || save_all

while [ "$(date +%s)" -lt "$DEADLINE" ]; do
  role=$(cli localhost "$PORT" ROLE | head -n 1 | tr -d '\r')
  if [ "$role" = "slave" ]; then
    echo "now a replica of $ip:$port"
    exit 0
  fi
  sleep 1
done
echo "failover to $ip:$port did not complete within ${WAIT}s"
save_all
