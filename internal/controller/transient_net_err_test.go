package controller

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"syscall"
	"testing"
)

func TestTransientNetErr(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"refused":      {&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, true},
		"dns":          {&net.DNSError{Err: "no such host", IsNotFound: true}, true},
		"deadline":     {fmt.Errorf("ping: %w", context.DeadlineExceeded), true},
		"tls alert":    {&net.OpError{Op: "remote error", Err: errors.New("tls: bad certificate")}, false},
		"not tls":      {fmt.Errorf("dial: %w", tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"}), false},
		"cancelled":    {fmt.Errorf("dial: %w", context.Canceled), false},
		"server reply": {errors.New("WRONGPASS invalid username-password pair"), false},
	} {
		if got := transientNetErr(tc.err); got != tc.want {
			t.Errorf("%s: transientNetErr = %v, want %v", name, got, tc.want)
		}
	}
}
