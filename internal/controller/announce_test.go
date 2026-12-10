package controller

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"testing"

	valkeyClient "github.com/valkey-io/valkey-go"
)

// A pod announceIP can't reach yet (just restarted by a rollout, no DNS
// entry) requeues quietly; anything a retry won't fix is a real error.
func TestUnreachable(t *testing.T) {
	dns := &net.DNSError{Err: "no such host", Name: "cache-0.cache-headless.apps.svc", IsNotFound: true}
	if err := unreachable("cache-0", dns); !errors.Is(err, errClusterNotReady) {
		t.Errorf("DNS failure = %v, want errClusterNotReady", err)
	}
	if err := unreachable("cache-0", valkeyClient.ErrClosing); !errors.Is(err, errClusterNotReady) {
		t.Errorf("closed connection = %v, want errClusterNotReady", err)
	}
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	if err := unreachable("cache-0", fmt.Errorf("reading: %w", refused)); !errors.Is(err, errClusterNotReady) {
		t.Errorf("refused connection = %v, want errClusterNotReady", err)
	}

	for name, err := range map[string]error{
		"missing Secret": errors.New(`secrets "cache" not found`),
		"unverified CA":  fmt.Errorf("dial: %w", x509.UnknownAuthorityError{}),
		"cancelled":      fmt.Errorf("dial: %w", context.Canceled),
	} {
		if got := unreachable("cache-0", err); errors.Is(got, errClusterNotReady) {
			t.Errorf("%s = %v, want it returned as it is", name, got)
		}
	}
}
