#!/bin/sh
set -e

VALKEY_STATUS_FILE=/tmp/.valkey_cluster_check
if [ ! -z "$VALKEY_PASSWORD" ]; then export REDISCLI_AUTH=$VALKEY_PASSWORD; fi;

	rc=0
	response=$(
	timeout -s 15 $1 \
	valkey-cli \
		-h localhost \
		-p $VALKEY_TLS_PORT_NUMBER \
		--tls \
		--cacert $VALKEY_TLS_CA_FILE \
		ping
		#--cert $VALKEY_TLS_CERT_FILE \
		#--key $VALKEY_TLS_KEY_FILE \
) || rc=$?

# GNU timeout exits 124; BusyBox timeout exits 128+signal (143 for SIGTERM)
if [ "$rc" -eq 124 ] || [ "$rc" -eq 143 ]; then
	echo "Timed out"
	exit 1
fi

if [ "$response" != "PONG" ]; then
	echo "$response"
	exit 1
fi
count=$(echo $VALKEY_NODES | wc -w)
if [ ! -f "$VALKEY_STATUS_FILE" ] && [ "$count" != "1" ]; then
	rc=0
	response=$(
		timeout -s 15 $1 \
		valkey-cli \
			-h localhost \
			-p $VALKEY_TLS_PORT_NUMBER \
			--tls \
			--cacert $VALKEY_TLS_CA_FILE \
			CLUSTER INFO
			#--cert $VALKEY_TLS_CERT_FILE \
			#--key $VALKEY_TLS_KEY_FILE \
	) || rc=$?
	# GNU timeout exits 124; BusyBox timeout exits 128+signal (143 for SIGTERM)
	if [ "$rc" -eq 124 ] || [ "$rc" -eq 143 ]; then
		echo "Timed out"
		exit 1
	fi
	response=$(echo "$response" | grep cluster_state | tr -d '[:space:]' || true)
	if [ "$response" != "cluster_state:ok" ]; then
		echo "$response"
		exit 1
	else
		touch "$VALKEY_STATUS_FILE"
	fi
fi
