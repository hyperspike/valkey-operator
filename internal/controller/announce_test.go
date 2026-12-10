package controller

import (
	"errors"
	"net"
	"testing"

	valkeyClient "github.com/valkey-io/valkey-go"
)

// A pod announceIP can't reach yet (just restarted by a rollout, no DNS
// entry) requeues quietly; an error the server answers is a real one.
func TestUnreachable(t *testing.T) {
	dns := &net.DNSError{Err: "no such host", Name: "cache-0.cache-headless.apps.svc", IsNotFound: true}
	if err := unreachable("cache-0", dns); !errors.Is(err, errClusterNotReady) {
		t.Errorf("DNS failure = %v, want errClusterNotReady", err)
	}
	if err := unreachable("cache-0", valkeyClient.ErrClosing); !errors.Is(err, errClusterNotReady) {
		t.Errorf("closed connection = %v, want errClusterNotReady", err)
	}
}
