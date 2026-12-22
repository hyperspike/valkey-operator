#!/bin/sh
# sentinel.sh: starts a Sentinel of a Valkey with sentinel.
#
# Its configuration is written afresh on every start, from the operator's
# (sentinel.conf and monitor.conf) and the primary it is to monitor: the one
# a quorum of the other Sentinels name (all of them, when there are fewer),
# else the server that says it
# is a primary with the most replicas, else the one the operator last
# recorded as the primary, else the first pod. Sentinel rewrites
# the file as it learns, so it is on the pod's emptyDir.
#
# Its ID is the same on every start (a hash of the Valkey's UID and the pod's
# name, which the operator computes too): a Sentinel that came back with a
# new one would be another Sentinel to the others, and the old one would stay
# counted in the majority a failover needs to be authorized.

# shellcheck disable=SC1091 # sentinel.env is the operator's.

. /scripts/sentinel.env

CONF=/data/sentinel.conf
me="$POD_NAME.$VALKEY_SENTINEL_SUFFIX"
port=${VALKEY_SERVER_PORT:-6379}
sport=${VALKEY_SENTINEL_PORT:-26379}
myid=$(printf '%s' "$SENTINEL_ID_SALT/$POD_NAME" | sha1sum | cut -c1-40)
# The quorum comes with the operator's config, so that a change to it
# restarts the Sentinels.
quorum=$(cat /sentinel/conf/quorum 2>/dev/null)
quorum=${quorum:-$VALKEY_SENTINEL_QUORUM}

# need is how many of the other Sentinels must name the same primary for
# this one to follow them: a quorum, or every other one when there are
# fewer.
others=0
for s in $VALKEY_SENTINEL_HOSTS; do
  [ "$s" != "$me" ] && others=$((others + 1))
done
need=$quorum
[ "$others" -lt "$need" ] && need=$others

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

primary=$(for s in $VALKEY_SENTINEL_HOSTS; do
  [ "$s" != "$me" ] || continue
  cli "$s" "$sport" SENTINEL get-master-addr-by-name "$VALKEY_SENTINEL_MASTER" | head -n 1
done | awk 'NF == 1 && /\./' | sort | uniq -c | sort -rn | awk -v need="$need" 'NR == 1 && need > 0 && $1 >= need { print $2 }')
by=sentinels

if [ -z "$primary" ]; then
  by=servers
  best=-1
  for h in $VALKEY_SERVER_HOSTS; do
    info=$(cli "$h" "$port" INFO replication)
    [ "$(echo "$info" | sed -n 's/^role://p')" = master ] || continue
    n=$(echo "$info" | sed -n 's/^connected_slaves://p')
    if [ "${n:-0}" -gt "$best" ]; then
      best=${n:-0}
      primary=$h
    fi
  done
fi
if [ -z "$primary" ]; then
  by=record
  r=$(cat /sentinel/state/primary 2>/dev/null)
  for h in $VALKEY_SERVER_HOSTS; do
    [ "$h" = "$r" ] && primary=$r
  done
fi
if [ -z "$primary" ]; then
  by=default
  primary=$VALKEY_PRIMARY_DEFAULT
fi

# Sentinel refuses to start when it can't resolve the primary's name, which
# a pod only has once it has an address.
i=0
until nslookup "$primary" >/dev/null 2>&1; do
  if [ "$i" -ge 120 ]; then
    echo "sentinel.sh: $primary does not resolve; starting anyway"
    break
  fi
  i=$((i + 1))
  sleep 1
done

echo "sentinel.sh: monitoring $primary (named by the $by)"
{
  cat /sentinel/conf/sentinel.conf
  echo "sentinel myid $myid"
  echo "sentinel announce-ip $me"
  echo "sentinel monitor $VALKEY_SENTINEL_MASTER $primary $port $quorum"
  cat /sentinel/conf/monitor.conf
} > "$CONF"
exec valkey-server "$CONF" --sentinel
