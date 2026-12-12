#!/bin/sh
# start.sh holds back a primary coming back from a crash: alive, not ready.
if [ -e /tmp/valkey-holding ]; then exit 0; fi
set -e
if [ ! -z "$VALKEY_PASSWORD" ]; then export REDISCLI_AUTH=$VALKEY_PASSWORD; fi;
rc=0
response=$(
  timeout -s 15 $1 \
  valkey-cli \
    -h localhost \
    -p $VALKEY_PORT_NUMBER \
    ping
) || rc=$?
# GNU timeout exits 124; BusyBox timeout exits 128+signal (143 for SIGTERM)
if [ "$rc" -eq 124 ] || [ "$rc" -eq 143 ]; then
  echo "Timed out"
  exit 1
fi
responseFirstWord=$(echo $response | head -n1 | awk '{print $1;}')
if [ "$response" != "PONG" ] && [ "$responseFirstWord" != "LOADING" ] && [ "$responseFirstWord" != "MASTERDOWN" ]; then
  echo "$response"
  exit 1
fi
