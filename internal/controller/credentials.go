package controller

import (
	"context"
	"sync"

	valkeyClient "github.com/valkey-io/valkey-go"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

type credentialCacheKey struct{}

// credentialCache keeps the client options (the password and the CA pool)
// for the rest of a reconcile, which dials every pod, often more than once:
// without it each dial read the password Secret, the Certificate and the CA
// Secret again. The reads of a global Valkey's home claims fan out over
// goroutines, so the cache is locked; holding the lock while it is filled
// keeps that to one read too.
type credentialCache struct {
	mu  sync.Mutex
	opt *valkeyClient.ClientOption
}

// withCredentialCache starts a credential cache for one reconcile.
func withCredentialCache(ctx context.Context) context.Context {
	return context.WithValue(ctx, credentialCacheKey{}, &credentialCache{})
}

// cachedClientOption returns clientOption, read once per reconcile. Only a
// success is kept: the Secret or certificate may appear later in the same
// reconcile. Each caller gets its own copy, and its own TLS config.
func (r *ValkeyReconciler) cachedClientOption(ctx context.Context, valkey *hyperv1.Valkey) (valkeyClient.ClientOption, error) {
	c, _ := ctx.Value(credentialCacheKey{}).(*credentialCache)
	if c == nil {
		return r.clientOption(ctx, valkey)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.opt != nil {
		return copyClientOption(*c.opt), nil
	}
	opt, err := r.clientOption(ctx, valkey)
	if err != nil {
		return opt, err
	}
	kept := copyClientOption(opt)
	c.opt = &kept
	return opt, nil
}

func copyClientOption(opt valkeyClient.ClientOption) valkeyClient.ClientOption {
	if opt.TLSConfig != nil {
		opt.TLSConfig = opt.TLSConfig.Clone()
	}
	opt.InitAddress = nil
	return opt
}
