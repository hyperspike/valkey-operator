#!/bin/sh
# sentinel_ping.sh TIMEOUT: the Sentinels' liveness and readiness probe. A
# Sentinel is alive and ready while it answers PING.
wait_s=${1:-3}
if [ -n "$VALKEY_SENTINEL_PASSWORD" ]; then export REDISCLI_AUTH="$VALKEY_SENTINEL_PASSWORD"; fi
set -- -h localhost -p 26379 PING
if [ -n "$VALKEY_SENTINEL_USER" ]; then set -- --user "$VALKEY_SENTINEL_USER" "$@"; fi
if [ "$VALKEY_TLS_ENABLED" = "yes" ]; then
  set -- --tls --cacert "$VALKEY_TLS_CA_FILE" --cert "$VALKEY_TLS_CERT_FILE" --key "$VALKEY_TLS_KEY_FILE" "$@"
fi
response=$(timeout -s 15 "$wait_s" valkey-cli "$@" 2>&1 | tr -d '\r')
if [ "$response" != "PONG" ]; then
  echo "$response"
  exit 1
fi
