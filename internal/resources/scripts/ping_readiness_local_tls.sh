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
		--cert $VALKEY_TLS_CERT_FILE \
		--key $VALKEY_TLS_KEY_FILE \
		ping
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
nodes=$(echo $VALKEY_NODES | wc -w)
# A standalone Valkey with replicas runs no cluster: with sentinel
# (VALKEY_SENTINEL) or with the operator's failover (VALKEY_FAILOVER).
if [ ! -f "$VALKEY_STATUS_FILE" ] && [ "$nodes" != "1" ] && [ "$VALKEY_SENTINEL" != "yes" ] && [ "$VALKEY_FAILOVER" != "operator" ]; then
	rc=0
	response=$(
		timeout -s 15 $1 \
		valkey-cli \
			-h localhost \
			-p $VALKEY_TLS_PORT_NUMBER \
			--tls \
			--cacert $VALKEY_TLS_CA_FILE \
			--cert $VALKEY_TLS_CERT_FILE \
			--key $VALKEY_TLS_KEY_FILE \
			CLUSTER INFO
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

# Once per server process (keyed on its run_id: /tmp outlives a container
# restart), a node is only Ready when it serves its share of the data: a
# primary that owns slots, or a replica whose sync with its primary has
# finished. A pod that comes back empty (on emptyDir, or a new replica) is
# then not Ready until it holds a full copy, so neither the StatefulSet nor a
# drain paced by the PodDisruptionBudget moves on while it is the shard's only
# missing copy. Liveness only pings, so a replica that cannot sync stays
# NotReady rather than being restarted.
VALKEY_SYNC_FILE=/tmp/.valkey_sync_check
if [ "$nodes" != "1" ]; then
  rc=0
  # No pipe here: POSIX sh has no pipefail, so a pipe would hide valkey-cli's
  # exit status behind tr's.
  info=$(timeout -s 15 $1 valkey-cli -h localhost -p $VALKEY_TLS_PORT_NUMBER --tls --cacert $VALKEY_TLS_CA_FILE --cert $VALKEY_TLS_CERT_FILE --key $VALKEY_TLS_KEY_FILE INFO server replication) || rc=$?
  # GNU timeout exits 124; BusyBox timeout exits 128+signal (143 for SIGTERM)
  if [ "$rc" -eq 124 ] || [ "$rc" -eq 143 ]; then
    echo "Timed out"
    exit 1
  fi
  if [ "$rc" -ne 0 ]; then
    echo "info: $rc"
    exit 1
  fi
  info=$(echo "$info" | tr -d '\r')
  run_id=$(echo "$info" | sed -n 's/^run_id://p')
  if [ ! -f "$VALKEY_SYNC_FILE" ] || [ "$(cat "$VALKEY_SYNC_FILE")" != "$run_id" ]; then
    case "$(echo "$info" | sed -n 's/^role://p')" in
      master)
        # A standalone primary owns no slots: it serves every key.
        if [ "$VALKEY_SENTINEL" != "yes" ] && [ "$VALKEY_FAILOVER" != "operator" ]; then
          # CLUSTER NODES fields 9 and on are the slots a node owns, plus
          # [slot->-node] / [slot-<-node] entries for slots in migration, which
          # are not counted: an empty primary importing slots holds no data yet.
          slots=$(timeout -s 15 $1 valkey-cli -h localhost -p $VALKEY_TLS_PORT_NUMBER --tls --cacert $VALKEY_TLS_CA_FILE --cert $VALKEY_TLS_CERT_FILE --key $VALKEY_TLS_KEY_FILE CLUSTER NODES | tr -d '\r' | awk '/myself/ { n = 0; for (i = 9; i <= NF; i++) if ($i !~ /^\[/) n++; print n }') || true
          if [ "${slots:-0}" -le 0 ]; then
            echo "primary owns no slots"
            exit 1
          fi
        fi
        ;;
      slave)
        if ! echo "$info" | grep -q '^master_link_status:up$'; then
          echo "no link to the primary"
          exit 1
        fi
        if ! echo "$info" | grep -q '^master_sync_in_progress:0$'; then
          echo "sync in progress"
          exit 1
        fi
        ;;
      *)
        echo "unknown role"
        exit 1
        ;;
    esac
    echo "$run_id" > "$VALKEY_SYNC_FILE"
  fi
fi
