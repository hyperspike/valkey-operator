package controller

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"testing"

	valkeyClient "github.com/valkey-io/valkey-go"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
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

// Each pod gets the IP of its own Service, found by the Service's index
// suffix. A hostname-only load balancer has nothing to announce and is not
// waited for; a Service with no address yet is.
func TestExternalIPs(t *testing.T) {
	svc := func(name string, ingress ...corev1.LoadBalancerIngress) corev1.Service {
		s := corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: name}}
		s.Status.LoadBalancer.Ingress = ingress
		return s
	}
	vk := &hyperv1.Valkey{ObjectMeta: metav1.ObjectMeta{Name: "my-external-cache"}}

	ips, pending := externalIPs(vk, []corev1.Service{
		svc("my-external-cache-external-0", corev1.LoadBalancerIngress{IP: "10.0.0.1"}),
		svc("my-external-cache-external-1", corev1.LoadBalancerIngress{Hostname: "abc.elb.amazonaws.com"}),
	})
	if pending != "" || len(ips) != 1 || ips["my-external-cache-0"] != "10.0.0.1" {
		t.Errorf("ips = %v, pending %q", ips, pending)
	}

	if _, pending := externalIPs(vk, []corev1.Service{
		svc("my-external-cache-external-0", corev1.LoadBalancerIngress{IP: "10.0.0.1"}),
		svc("my-external-cache-external-1"),
	}); pending != "my-external-cache-external-1" {
		t.Errorf("pending = %q, want the Service with no address", pending)
	}

	// Only hostnames: settled, nothing to announce.
	if ips, pending := externalIPs(vk, []corev1.Service{
		svc("my-external-cache-external-0", corev1.LoadBalancerIngress{Hostname: "a.elb.amazonaws.com"}),
	}); pending != "" || len(ips) != 0 {
		t.Errorf("hostname only: ips = %v, pending %q", ips, pending)
	}
}
