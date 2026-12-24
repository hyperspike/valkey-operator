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
# rules (rdb): with none, a snapshot would bring back data the mode promises
# to drop. With the append-only file on too, start.sh starts at once anyway,
# and the marker does no harm; it isn't asked here, as neither this
# container's valkey.conf (mounted with subPath, so from before any
# persistence switch) nor the running server (which keeps the file on until a
# switch away from it is over) says what the next start reads. A background
# save already running would make SAVE fail: it waits for that, within the
# grace period, and otherwise resumes writes and leaves the save to the
# shutdown. Having saved, it turns the save rules off, so that the shutdown
# doesn't write the same snapshot again: the hook's SAVE takes the place of
# the shutdown save in the grace period. Only when the container runs start.sh
# (STARTED): elsewhere nothing would remove SAVED, and a later crash of a
# pod that does run it would take an old SAVED for a clean stop.

SAVED=/data/.saved
STARTED=/tmp/valkey-start-sh
rm -f "$SAVED" 2>/dev/null

if [ -n "$VALKEY_PASSWORD" ]; then export REDISCLI_AUTH="$VALKEY_PASSWORD"; fi
WAIT=${VALKEY_PRESTOP_FAILOVER_WAIT:-20}
# WAIT bounds the handover, not just the polling below: each valkey-cli call
# may take up to 5s, and the rest of the grace period belongs to a save,
# either save_all's or the shutdown's, never both.
DEADLINE=$(($(date +%s) + WAIT))
# The grace period is at least twice WAIT: save_all may wait for a background
# save until half of what is left after the handover, so that its own SAVE
# keeps the other half.
SAVE_BY=$((DEADLINE + WAIT / 2))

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

# A server of a standalone Valkey the operator fails over: a primary with a
# replica in sync waits for the operator, which sees its pod terminating,
# to hand it over to that replica (FAILOVER TO, which pauses writes until the
# replica has them all) and make it a replica. It stops waiting once no
# replica is in sync (they are stopping too: the Valkey hibernates, which
# the operator hands over nothing for) or at the deadline.
if [ "$VALKEY_FAILOVER" = "operator" ]; then
  waited=no
  while [ "$(date +%s)" -lt "$DEADLINE" ]; do
    repl=$(cli localhost "$PORT" INFO replication | tr -d '\r') || exit 0
    echo "$repl" | grep -q '^role:master' || {
      [ "$waited" = no ] || echo "now a replica"
      exit 0
    }
    echo "$repl" | grep -q '^slave[0-9]*:.*state=online' || {
      [ "$waited" = no ] || echo "no replica is in sync any more"
      exit 0
    }
    [ "$waited" = yes ] || echo "waiting for the operator to hand this primary over"
    waited=yes
    sleep 1
  done
  echo "the operator did not hand this primary over within ${WAIT}s"
  exit 0
fi

# A server of a Valkey with sentinel: a primary with a replica in sync asks
# the Sentinels to fail it over (SENTINEL FAILOVER, which picks the replica
# and has this server replicate from it), and waits until it is a replica.
if [ "$VALKEY_SENTINEL" = "yes" ]; then
  # shellcheck disable=SC1091 # sentinel.env is the operator's.
  [ -r /scripts/sentinel.env ] && . /scripts/sentinel.env
  repl=$(cli localhost "$PORT" INFO replication | tr -d '\r') || exit 0
  echo "$repl" | grep -q '^role:master' || exit 0
  echo "$repl" | grep -q '^slave[0-9]*:.*state=online' || exit 0
  failed_over=no
  for s in $VALKEY_SENTINEL_HOSTS; do
    set -- -h "$s" -p "${VALKEY_SENTINEL_PORT:-26379}" SENTINEL FAILOVER "$VALKEY_SENTINEL_MASTER"
    if [ -n "$VALKEY_SENTINEL_USER" ]; then set -- --user "$VALKEY_SENTINEL_USER" "$@"; fi
    if [ "$VALKEY_TLS_ENABLED" = "yes" ]; then
      set -- --tls --cacert "$VALKEY_TLS_CA_FILE" --cert "$VALKEY_TLS_CERT_FILE" --key "$VALKEY_TLS_KEY_FILE" "$@"
    fi
    # With anonymousAuth there is no password: an empty REDISCLI_AUTH
    # would send AUTH "", which a Sentinel without one refuses.
    out=$(
      unset REDISCLI_AUTH
      if [ -n "$VALKEY_SENTINEL_PASSWORD" ]; then export REDISCLI_AUTH="$VALKEY_SENTINEL_PASSWORD"; fi
      timeout -s 15 5 valkey-cli "$@" 2>&1 | tr -d '\r'
    )
    # INPROG: a failover is under way already.
    if [ "$out" = "OK" ] || echo "$out" | grep -q INPROG; then
      echo "asked $s to fail this primary over"
      failed_over=yes
      break
    fi
    echo "$s: $out"
  done
  [ "$failed_over" = yes ] || exit 0
  while [ "$(date +%s)" -lt "$DEADLINE" ]; do
    if [ "$(cli localhost "$PORT" ROLE | head -n 1 | tr -d '\r')" = "slave" ]; then
      echo "now a replica"
      exit 0
    fi
    sleep 1
  done
  echo "the failover did not complete within ${WAIT}s"
  exit 0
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
  rules=$(cli localhost "$PORT" CONFIG GET save | tr -d '\r' | sed -n 2p)
  [ -n "$rules" ] || exit 0
  cli localhost "$PORT" CLIENT PAUSE 3600000 WRITE | grep -q OK || exit 0
  while :; do
    # SAVE may take longer than cli's 5 seconds; the grace period bounds it.
    if [ "$VALKEY_TLS_ENABLED" = "yes" ]; then
      out=$(valkey-cli -h localhost -p "$PORT" --tls --cacert "$VALKEY_TLS_CA_FILE" --cert "$VALKEY_TLS_CERT_FILE" --key "$VALKEY_TLS_KEY_FILE" SAVE 2>&1)
    else
      out=$(valkey-cli -h localhost -p "$PORT" SAVE 2>&1)
    fi
    # A save rule's or a replica's full sync's background save is running.
    echo "$out" | grep -q 'in progress' || break
    [ "$(date +%s)" -lt "$SAVE_BY" ] || break
    sleep 1
  done
  if echo "$out" | grep -q OK; then
    touch "$SAVED"
    # Writes stay paused until the server exits, so the snapshot is final.
    cli localhost "$PORT" CONFIG SET save "" >/dev/null
    echo "saved a snapshot with writes paused"
  else
    # The shutdown saves instead, and start.sh holds the node as after a
    # crash: writes go on until then.
    cli localhost "$PORT" CLIENT UNPAUSE >/dev/null
    echo "SAVE failed, leaving the save to the shutdown: $out"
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
# A replica listed at a loopback address, or at this pod's own, was seen
# through a service mesh sidecar, which connects from 127.0.0.6: its real
# address is unknown, and a failover sent there would come back to this node.
# Nodes announce their pod IP (replica-announce-ip), so this only happens
# when that is missing: say so, drop just those entries, and add the
# replicas the cluster knows that INFO replication didn't list at a usable
# address, at the address and port they announce themselves. That only finds
# a replica whose cluster-announce-ip is set, as under external LoadBalancer
# access: a node announcing neither is listed at 127.0.0.6 there too.
if echo "$candidates" | awk -v me="$POD_IP" '$2 ~ /^127\./ || $2 == "::1" || (me != "" && $2 == me) { f = 1 } END { exit !f }'; then
  echo "INFO replication lists a replica at a loopback or this pod's address; is replica-announce-ip set? Adding replicas from CLUSTER REPLICAS"
  good=$(echo "$candidates" | awk -v me="$POD_IP" '!($2 ~ /^127\./ || $2 == "::1" || (me != "" && $2 == me))')
  myid=$(cli localhost "$PORT" CLUSTER MYID | tr -d '\r')
  # Connected replicas not marked failing, and not already in good. The
  # port is the announced one (the TLS port, under tls-cluster), or a
  # tls-port field if one is shown; 0 means this node's own port.
  others=$(cli localhost "$PORT" CLUSTER REPLICAS "$myid" | tr -d '\r' | awk -v me="$POD_IP" -v myport="$PORT" -v tls="$VALKEY_TLS_ENABLED" -v known=" $(echo "$good" | awk '{ printf "%s:%s ", $2, $3 }')" '
    $3 ~ /fail/ || $8 != "connected" { next }
    {
      n = split($2, f, ",")
      addr = f[1]; sub(/@.*/, "", addr)
      port = addr; sub(/.*:/, "", port); sub(/:[0-9]+$/, "", addr)
      if (tls == "yes") for (i = 2; i <= n; i++) if (f[i] ~ /^tls-port=/) { p = f[i]; sub(/^tls-port=/, "", p); if (p != "" && p != "0") port = p }
      if (port == "" || port == "0") port = myport
      if (addr == "" || addr ~ /^127\./ || addr == "::1" || addr == me) next
      if (index(known, " " addr ":" port " ") > 0) next
      print addr, port
    }')
  # The cluster bus doesn't say whether a replica is in sync, so ask each
  # one, as INFO replication's state=online would: a replica still loading
  # its snapshot can't take a failover. Its own offset ranks it.
  extra=$(echo "$others" | while read -r addr port; do
    [ -n "$addr" ] || continue
    [ "$(date +%s)" -lt "$DEADLINE" ] || break
    cli "$addr" "$port" INFO replication | tr -d '\r' | awk -v addr="$addr" -v port="$port" -F: '
      $1 == "master_link_status" { link = $2 }
      $1 == "master_sync_in_progress" { sync = $2 }
      $1 == "slave_repl_offset" { offset = $2 }
      END { if (link == "up" && sync == "0") print (offset == "" ? 0 : offset), addr, port }'
  done)
  candidates=$(printf '%s\n%s\n' "$good" "$extra" | sed '/^$/d')
  [ -n "$candidates" ] || echo "no replica in sync announces a usable address; not handing slots over"
fi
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
