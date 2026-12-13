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
# that owned slots, it has no append-only file to restore its writes from
# (with appendonly yes, it comes back with them at once), one of its replicas
# can win an election with data newer than this node's, and enough other
# primaries answer to elect it (a majority of the slot owners). A replica can
# when it was in sync with this node until it went down (it has run since
# before its link dropped, so it didn't restart from a snapshot of its own),
# and neither cluster-replica-no-failover nor cluster-replica-validity-factor
# keeps it from an election. A clean exit through the preStop hook or Valkey
# 9's shutdown-on-sigterm failover leaves the node a replica, so it starts at
# once; one whose handover didn't finish starts at once too, when the preStop
# hook's marker shows it saved a snapshot with writes paused. The
# hold ends when a replica of this node, or another primary, reports a node
# other than this one primary of any of this node's slots, or about three node timeouts (the longest of the
# replicas' and the other primaries') after the script started; the node then
# starts as before. From the first check on, HOLD
# exists, which the liveness probe takes for alive, and SIGTERM ends the
# script, as there is no server yet to shut down.

# shellcheck disable=SC2086 # ${hp} is "host port", split on purpose.
# shellcheck disable=SC2016 # owns takes awk patterns, not shell ones.

HOLD=/tmp/valkey-holding
NODES=/data/nodes.conf
CONF=/valkey/etc/valkey.conf
# prestop.sh leaves SAVED once a primary that couldn't hand over has saved a
# snapshot with writes paused until it exited: that snapshot holds every write.
SAVED=/data/.saved
# STARTED tells prestop.sh that this pod's container runs start.sh, so a
# SAVED it leaves is read and removed by the next start. /tmp is the pod's
# emptyDir: it outlives a container restart, not the pod.
STARTED=/tmp/valkey-start-sh

rm -f "$HOLD"
touch "$STARTED"

clean=no
if [ -e "$SAVED" ]; then
  clean=yes
  rm -f "$SAVED"
fi

# A global member on network LoadBalancer announces its load balancer IP,
# which the other members reach, while its clusterset hostname may not
# resolve in every member: there, reach the nodes by their IP. Every other
# node announces its own pod IP (POD_IP), which says nothing about how to
# reach the others.
by_ip=no
next=""
for a in "$@"; do
  if [ "$next" = ip ] && [ "$a" != "$POD_IP" ]; then by_ip=yes; fi
  next=""
  if [ "$a" = "--cluster-announce-ip" ]; then next=ip; fi
done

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
# when there is one (it survives a pod's new IP), else the IP, and the IP
# when by_ip is yes. nodes.conf keeps the plaintext port in the
# address, 0 with TLS (port 0), and the TLS port in a tls-port= field.
node() {
  echo "$1" | awk -v tls="$VALKEY_TLS_ENABLED" -v dflt="${VALKEY_TLS_PORT_NUMBER:-$VALKEY_PORT_NUMBER}" -v byip="$by_ip" '{
    n = split($2, a, ",")
    addr = a[1]
    sub(/@.*/, "", addr)
    port = addr; sub(/.*:/, "", port)
    host = addr; sub(/:[0-9]+$/, "", host)
    for (i = 2; i <= n; i++) {
      if (i == 2 && a[i] !~ /=/ && a[i] != "" && byip != "yes") host = a[i]
      if (tls == "yes" && a[i] ~ /^tls-port=/) { p = a[i]; sub(/^tls-port=/, "", p); if (p + 0 > 0) port = p }
    }
    if (port + 0 == 0 && dflt != "") port = dflt
    print host, port
  }'
}

me=$(awk '$3 ~ /myself/ { print; exit }' "$NODES")
[ -n "$me" ] || start "$@"
myid=$(echo "$me" | awk '{ print $1 }')
echo "$me" | awk '{ exit !($3 ~ /master/ && NF > 8) }' || start "$@"
if [ "$clean" = yes ]; then
  echo "start.sh: this node was stopped on purpose and saved its data first; starting at once"
  start "$@"
fi

# The slot ranges this node owned, without the ones it was migrating.
myslots=$(echo "$me" | awk '{ for (i = 9; i <= NF; i++) if ($i !~ /^\[/) printf "%s ", $i }')
# Only migrating or importing entries: no slot a replica could be seen to
# take, so nothing to wait for.
[ -n "$myslots" ] || start "$@"

# took HOST PORT succeeds when that node is a primary of any of this node's
# slots, and taken HOST PORT when that node knows of any primary other than
# this node that is: one that took over need not be a replica nodes.conf
# lists, as one may have joined the shard since it was written. Ranges are
# compared slot by slot, as a migration since may have split or merged them.
took() {
  owns "$1" "$2" '$3 ~ /myself/ && $3 ~ /master/'
}
taken() {
  owns "$1" "$2" '$1 != id && $3 ~ /master/ && $3 !~ /(^|,)fail(,|$)/'
}
# owns HOST PORT MATCH succeeds when a CLUSTER NODES line of that node that
# MATCH selects owns any of this node's slots.
owns() {
  cli "$1" "$2" CLUSTER NODES | tr -d '\r' | awk -v id="$myid" -v mine="$myslots" '
    function span(r, lohi) {
      if (split(r, lohi, "-") == 2) { lo = lohi[1] + 0; hi = lohi[2] + 0 } else { lo = r + 0; hi = lo }
    }
    BEGIN {
      n = split(mine, rs, " ")
      for (j = 1; j <= n; j++) { span(rs[j]); for (s = lo; s <= hi; s++) own[s] = 1 }
    }
    '"$3"' {
      for (i = 9; i <= NF; i++) {
        if ($i ~ /^\[/) continue
        span($i)
        for (s = lo; s <= hi; s++) if (s in own) { f = 1; break }
      }
    }
    END { exit !f }'
}

replicas=$(awk -v id="$myid" '$4 == id' "$NODES")
[ -n "$replicas" ] || start "$@"

# confval NAME DEFAULT prints NAME's last value in valkey.conf (extraConfig
# comes after the defaults), unquoted.
confval() {
  awk -v k="$1" -v d="$2" '$1 == k { v = $2 } END { gsub(/^"|"$/, "", v); print (v == "" ? d : v) }' "$CONF"
}

# An append-only file holds the writes since the last snapshot.
if [ "$(confval appendonly no)" = yes ] && [ -d "$(confval dir /data)/$(confval appenddirname appendonlydir)" ]; then
  start "$@"
fi

# From here on, there is no server for the liveness probe to ask, and sh as
# PID 1 would ignore SIGTERM, so a deleted pod would sit out its grace period.
touch "$HOLD"
began=$(date +%s)
trap 'rm -f "$HOLD"; exit 0' TERM INT

# field NAME prints NAME's value from INFO output on stdin.
field() {
  tr -d '\r' | awk -F: -v k="$1" '$1 == k { print $2; exit }'
}

# conf NAME DEFAULT prints NAME's value from CONFIG GET output on stdin.
conf() {
  tr -d '\r' | awk -v k="$1" -v d="$2" 'p { v = $0; p = 0 } $0 == k { p = 1 } END { print (v == "" ? d : v) }'
}

timeout_ms=$(awk '$1 == "cluster-node-timeout" { v = $2 } END { print v + 0 }' "$CONF")
[ "$timeout_ms" -gt 0 ] || timeout_ms=15000
conf_timeout=$timeout_ms

# longest MS raises timeout_ms to MS.
longest() {
  if [ "${1:-0}" -gt "$timeout_ms" ] 2>/dev/null; then timeout_ms=$1; fi
}

# The replicas that can take the shard over with newer data than this node's.
eligible=""
while IFS= read -r line; do
  [ -n "$line" ] || continue
  hp=$(node "$line")
  info=$(cli ${hp} INFO)
  [ -n "$info" ] || continue
  role=$(echo "$info" | field role)
  if [ "$role" = "master" ]; then
    # A primary of other slots by now, as nodes.conf is behind: no help.
    took ${hp} || continue
  else
    # Still a replica of this node: nodes.conf may be behind a replica
    # migration or a manual move, and a replica of another primary that is
    # down too would look just like one of this node's.
    cli ${hp} CLUSTER NODES | tr -d '\r' | awk -v id="$myid" '$3 ~ /myself/ { f = ($4 == id) } END { exit !f }' || continue
    # Linked to no one since this node went down, and running since before.
    [ "$(echo "$info" | field master_link_status)" = "down" ] || continue
    down=$(echo "$info" | field master_link_down_since_seconds)
    uptime=$(echo "$info" | field uptime_in_seconds)
    [ "${down:--1}" -ge 0 ] 2>/dev/null || continue
    [ "${uptime:-0}" -gt "$down" ] 2>/dev/null || continue
    cfg=$(cli ${hp} CONFIG GET cluster-node-timeout cluster-replica-no-failover cluster-replica-validity-factor repl-ping-replica-period)
    t=$(echo "$cfg" | conf cluster-node-timeout "$conf_timeout")
    [ "$(echo "$cfg" | conf cluster-replica-no-failover no)" = "no" ] || continue
    factor=$(echo "$cfg" | conf cluster-replica-validity-factor 10)
    ping=$(echo "$cfg" | conf repl-ping-replica-period 10)
    # Valkey's own check at the election: the data's age, less the node
    # timeout it took to call the primary failed, within factor node
    # timeouts and a ping period. The election comes a node timeout after
    # the link dropped at the earliest, and a second or two after that.
    age=$(( down * 1000 ))
    [ "$age" -ge "$t" ] || age=$t
    age=$(( age - t + 2000 ))
    if [ "$factor" -gt 0 ] && [ "$age" -gt $(( t * factor + ping * 1000 )) ]; then continue; fi
    longest "$t"
  fi
  eligible="$eligible$hp
"
done <<EOF
$replicas
EOF
if [ -z "$eligible" ]; then
  echo "start.sh: no replica of this primary can take over with newer data; starting at once"
  start "$@"
fi

# The slot owners other than this node, and how many of them must answer for
# a replica to win an election: a majority of all the slot owners.
others=$(awk '$3 ~ /master/ && $3 !~ /myself/ && NF > 8' "$NODES")
owners=$(( $(echo "$others" | grep -c .) + 1 ))
need=$(( owners / 2 + 1 ))

up=0
while IFS= read -r line; do
  [ "$up" -lt "$need" ] || break
  [ -n "$line" ] || continue
  hp=$(node "$line")
  if cli ${hp} PING | grep -q PONG; then
    up=$((up + 1))
    # The other primaries call this node failed after their node timeout.
    longest "$(cli ${hp} CONFIG GET cluster-node-timeout | conf cluster-node-timeout 0)"
  fi
done <<EOF
$others
EOF
if [ "$up" -lt "$need" ]; then
  echo "start.sh: $up of the $need other primaries an election needs answer; starting at once"
  start "$@"
fi

limit=$(( timeout_ms * 3 / 1000 ))
deadline=$(( began + limit ))
echo "start.sh: this node was a primary and its replicas hold newer writes; waiting up to $(( deadline - $(date +%s) ))s more for one to take over"
while [ "$(date +%s)" -lt "$deadline" ]; do
  # Any of the replicas, as one ruled out above may still win, and the
  # other primaries, which see a winner nodes.conf doesn't list.
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    hp=$(node "$line")
    if taken ${hp}; then
      echo "start.sh: $hp sees another node primary of this node's slots; starting as its replica"
      start "$@"
    fi
  done <<EOF
$replicas
$others
EOF
  # In the background, so that a SIGTERM is handled at once.
  sleep 1 &
  wait $!
done
echo "start.sh: no replica took over within ${limit}s; starting"
start "$@"
