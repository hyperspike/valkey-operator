#!/bin/sh
# replication.sh ARGS...: runs ARGS (valkey-server and its arguments) on a
# server of a standalone Valkey with replicas, as a replica of the primary,
# or as that primary. With sentinel, the primary is the one the Sentinels
# name; without (VALKEY_SENTINEL_HOSTS is empty), the operator fails the
# primary over, and no Sentinel ever names one.
#
# The server's role is not kept anywhere but in the Sentinels: a server that
# restarts asks them which server is the primary, the one most of those that
# answer name, and starts as its replica, or as the primary if they name this
# server. When no Sentinel answers (on the first start, or with every Sentinel
# down, or without sentinel), a server that says it is a primary is taken,
# else the one the operator last recorded as the primary (STATE: on waking
# from hibernation, the one that had every write), else the first pod.
#
# A primary whose container crashed (OOM, a kill) is restarted by the kubelet
# within seconds, before the Sentinels find it down. Started at once, it would
# stay the primary with its last snapshot, and its replicas, which hold the
# writes since, would resync from it and lose them. So a server the Sentinels
# still name, whose container ran before in this pod (RAN, in the pod's /tmp
# emptyDir, outlives a container restart but not the pod) and has no
# append-only file to restore its writes from, waits while the Sentinels list
# a replica of it: they find it down and promote that replica, and it starts
# as its replica. It waits at most three down-after periods and some time to
# vote; from the first check on, HOLD exists, which the liveness probe takes
# for alive, and SIGTERM ends the script, as there is no server yet to shut
# down. A pod that is deleted gets a new /tmp: its preStop hook has had the
# Sentinels fail it over already, when that could be done.
#
# Without sentinel, the operator does what the Sentinels would: a server
# whose container ran before, that the operator recorded as the primary and
# that no other server replaces yet, with no append-only file, waits while
# another server lists it as its primary, until the operator, finding no
# primary for FAILOVER_AFTER, promotes one of them. It starts as its
# replica, or, three FAILOVER_AFTER periods and some on, as the primary.

# shellcheck disable=SC1090,SC1091 # sentinel.env is the operator's.

HOLD=/tmp/valkey-holding
RAN=/tmp/valkey-replication-ran
CONF=/valkey/etc/valkey.conf
ENV=/scripts/sentinel.env
STATE=/sentinel/state/primary

[ -r "$ENV" ] && . "$ENV"

rm -f "$HOLD"
restarted=no
[ -e "$RAN" ] && restarted=yes
touch "$RAN"

me="$POD_NAME.$VALKEY_SERVER_SUFFIX"
port=${VALKEY_SERVER_PORT:-6379}
sport=${VALKEY_SENTINEL_PORT:-26379}

if [ -n "$VALKEY_SENTINEL_PASSWORD" ]; then export REDISCLI_AUTH="$VALKEY_SENTINEL_PASSWORD"; fi

# cli HOST PORT ARGS... runs one valkey-cli command as _sentinel, bounded to
# 2 seconds.
cli() {
  host=$1
  port_=$2
  shift 2
  set -- -h "$host" -p "$port_" "$@"
  if [ -n "$VALKEY_SENTINEL_USER" ]; then set -- --user "$VALKEY_SENTINEL_USER" "$@"; fi
  if [ "$VALKEY_TLS_ENABLED" = "yes" ]; then
    set -- --tls --cacert "$VALKEY_TLS_CA_FILE" --cert "$VALKEY_TLS_CERT_FILE" --key "$VALKEY_TLS_KEY_FILE" "$@"
  fi
  timeout -s 15 2 valkey-cli "$@" 2>/dev/null | tr -d '\r'
}

# named prints the server at least a quorum of the Sentinels name the
# primary, or nothing: fewer, a Sentinel cut off from the rest, say, may
# name one the others have since failed over.
named() {
  for s in $VALKEY_SENTINEL_HOSTS; do
    cli "$s" "$sport" SENTINEL get-master-addr-by-name "$VALKEY_SENTINEL_MASTER" | head -n 1
  done | awk 'NF == 1 && /\./' | sort | uniq -c | sort -rn |
    awk -v need="${VALKEY_SENTINEL_QUORUM:-1}" 'NR == 1 && $1 >= need { print $2 }'
}

# replicas prints how many replicas of the primary the Sentinels list.
replicas() {
  for s in $VALKEY_SENTINEL_HOSTS; do
    n=$(cli "$s" "$sport" SENTINEL master "$VALKEY_SENTINEL_MASTER" | awk 'p { print; exit } $0 == "num-slaves" { p = 1 }')
    if [ -n "$n" ]; then
      echo "$n"
      return
    fi
  done
  echo 0
}

# recorded prints the server the operator last recorded as the primary, if it
# is still one of the servers, else the first pod.
recorded() {
  r=$(cat "$STATE" 2>/dev/null)
  for h in $VALKEY_SERVER_HOSTS; do
    if [ "$h" = "$r" ]; then
      echo "$r"
      return
    fi
  done
  echo "$VALKEY_PRIMARY_DEFAULT"
}

# confval NAME DEFAULT prints NAME's last value in valkey.conf (extraConfig
# comes after the defaults), unquoted.
confval() {
  awk -v k="$1" -v d="$2" '$1 == k { v = $2 } END { gsub(/^"|"$/, "", v); print (v == "" ? d : v) }' "$CONF"
}

primary=$(named)
by=sentinels
if [ -z "$primary" ]; then
  by=servers
  for h in $VALKEY_SERVER_HOSTS; do
    [ "$h" != "$me" ] || continue
    if [ "$(cli "$h" "$port" ROLE | head -n 1)" = "master" ]; then
      primary=$h
      break
    fi
  done
  if [ -z "$primary" ]; then
    by=record
    primary=$(recorded)
  fi
fi

aof=no
if [ "$(confval appendonly no)" = yes ] && [ -d "$(confval dir /data)/$(confval appenddirname appendonlydir)" ]; then
  aof=yes
fi

# peer prints another server that says it is the primary, if one does.
peer() {
  for h in $VALKEY_SERVER_HOSTS; do
    [ "$h" != "$me" ] || continue
    if [ "$(cli "$h" "$port" ROLE | head -n 1)" = "master" ]; then
      echo "$h"
      return
    fi
  done
}

# following prints how many other servers name this one their primary.
following() {
  n=0
  for h in $VALKEY_SERVER_HOSTS; do
    [ "$h" != "$me" ] || continue
    if [ "$(cli "$h" "$port" ROLE | sed -n 2p)" = "$me" ]; then
      n=$((n + 1))
    fi
  done
  echo "$n"
}

hold=no
if [ "$primary" = "$me" ] && [ "$restarted" = yes ] && [ "$aof" = no ]; then
  if [ -n "$VALKEY_SENTINEL_HOSTS" ]; then
    if [ "$by" = sentinels ] && [ "$(replicas)" -gt 0 ] 2>/dev/null; then
      hold=sentinels
    fi
  elif [ "$by" = record ] && [ "$(following)" -gt 0 ] 2>/dev/null; then
    hold=operator
  fi
fi

if [ "$hold" != no ]; then
  touch "$HOLD"
  trap 'rm -f "$HOLD"; exit 0' TERM INT
  if [ "$hold" = sentinels ]; then
    limit=$(( ${VALKEY_SENTINEL_DOWN_AFTER:-10000} * 3 / 1000 + 15 ))
    echo "replication.sh: this server was the primary and crashed; waiting up to ${limit}s for the Sentinels to promote a replica"
  else
    limit=$(( ${VALKEY_FAILOVER_AFTER:-10000} * 3 / 1000 + 15 ))
    echo "replication.sh: this server was the primary and crashed; waiting up to ${limit}s for the operator to promote a replica"
  fi
  deadline=$(( $(date +%s) + limit ))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    if [ "$hold" = sentinels ]; then
      p=$(named)
    else
      p=$(peer)
    fi
    if [ -n "$p" ] && [ "$p" != "$me" ]; then
      primary=$p
      break
    fi
    # In the background, so that a SIGTERM is handled at once.
    sleep 1 &
    wait $!
  done
  rm -f "$HOLD"
fi

if [ "$primary" = "$me" ]; then
  echo "replication.sh: starting as the primary (named by the $by)"
  exec "$@"
fi
echo "replication.sh: starting as a replica of $primary (named by the $by)"
exec "$@" --replicaof "$primary" "$port"
