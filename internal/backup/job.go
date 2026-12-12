package backup

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The environment of the backup Job, besides the object store's.
const (
	// EnvTargets is the JSON list of Targets.
	EnvTargets = "BACKUP_TARGETS"
	// EnvManifest is the manifest the Job writes once every shard is
	// stored, and EnvManifestKey its object key.
	EnvManifest    = "BACKUP_MANIFEST"
	EnvManifestKey = "BACKUP_MANIFEST_KEY"
	// EnvUser and EnvPassword authenticate to the nodes; both may be empty.
	EnvUser     = "VALKEY_USER"
	EnvPassword = "VALKEY_PASSWORD"
	// EnvTLSCA turns TLS on, trusting the CA in that file. EnvTLSCert and
	// EnvTLSKey give the client certificate, when the nodes ask for one.
	EnvTLSCA   = "VALKEY_TLS_CA_FILE"
	EnvTLSCert = "VALKEY_TLS_CERT_FILE"
	EnvTLSKey  = "VALKEY_TLS_KEY_FILE"
)

// Target is one shard to back up: the node to read it from and the object
// to write it to.
type Target struct {
	Index int    `json:"index"`
	Addr  string `json:"addr"`
	Key   string `json:"key"`
}

// Result is one shard backed up.
type Result struct {
	Index int   `json:"index"`
	Bytes int64 `json:"bytes"`
}

// Credentials authenticate to the nodes.
type Credentials struct {
	User, Password string
	// TLS is nil for plain TCP. Its ServerName is set per node.
	TLS *tls.Config
}

// CredentialsFromEnv reads the credentials of the backup Job.
func CredentialsFromEnv() (Credentials, error) {
	c := Credentials{User: os.Getenv(EnvUser), Password: os.Getenv(EnvPassword)}
	ca := os.Getenv(EnvTLSCA)
	if ca == "" {
		return c, nil
	}
	// The operator sets the path, to the Secret it mounts.
	pem, err := os.ReadFile(filepath.Clean(ca)) // #nosec G304 G703 -- a path from the Job spec, not user input
	if err != nil {
		return c, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return c, fmt.Errorf("no certificate in %s", ca)
	}
	c.TLS = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	if cert, key := os.Getenv(EnvTLSCert), os.Getenv(EnvTLSKey); cert != "" && key != "" {
		pair, err := tls.LoadX509KeyPair(cert, key)
		if err != nil {
			return c, err
		}
		c.TLS.Certificates = []tls.Certificate{pair}
	}
	return c, nil
}

// dialTimeout bounds connecting to a node; the transfer itself has no
// deadline, since a large dataset takes as long as it takes.
const dialTimeout = 10 * time.Second

func dial(ctx context.Context, addr string, cred Credentials) (net.Conn, error) {
	d := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	if cred.TLS == nil {
		return d.DialContext(ctx, "tcp", addr)
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	cfg := cred.TLS.Clone()
	cfg.ServerName = strings.TrimSuffix(host, ".")
	td := &tls.Dialer{NetDialer: d, Config: cfg}
	return td.DialContext(ctx, "tcp", addr)
}

// Run backs up each target in turn, streaming its RDB file to the store.
func Run(ctx context.Context, store *Store, targets []Target, cred Credentials) ([]Result, error) {
	var out []Result
	for _, t := range targets {
		n, err := backupShard(ctx, store, t, cred)
		if err != nil {
			return out, fmt.Errorf("shard %d (%s): %w", t.Index, t.Addr, err)
		}
		out = append(out, Result{Index: t.Index, Bytes: n})
	}
	return out, nil
}

func backupShard(ctx context.Context, store *Store, t Target, cred Credentials) (int64, error) {
	conn, err := dial(ctx, t.Addr, cred)
	if err != nil {
		return 0, err
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	pr, pw := io.Pipe()
	var n int64
	fetched := make(chan error, 1)
	go func() {
		var err error
		n, err = FetchRDB(conn, cred.User, cred.Password, &rdbCheck{w: pw})
		_ = pw.CloseWithError(err) // nil closes with EOF
		fetched <- err
	}()
	putErr := store.Put(ctx, t.Key, pr, -1, "application/octet-stream")
	_ = pr.CloseWithError(errors.New("upload ended")) // unblocks the fetch
	if err := <-fetched; err != nil {
		return n, err
	}
	return n, putErr
}

// rdbCheck refuses a stream that doesn't start like an RDB file.
type rdbCheck struct {
	w       io.Writer
	head    []byte
	checked bool
}

func (c *rdbCheck) Write(p []byte) (int, error) {
	if !c.checked {
		c.head = append(c.head, p[:min(len(p), 5-len(c.head))]...)
		if len(c.head) < 5 {
			return c.w.Write(p)
		}
		c.checked = true
		if !bytes.Equal(c.head, []byte("REDIS")) && !bytes.Equal(c.head, []byte("VALKE")) {
			return 0, fmt.Errorf("the node sent something other than an RDB file: %q", c.head)
		}
	}
	return c.w.Write(p)
}
