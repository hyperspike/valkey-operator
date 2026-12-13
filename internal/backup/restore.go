package backup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// EnvRestoreKeys is the JSON list of object keys a restore loads, by shard.
// It comes from a ConfigMap the operator deletes once the restored cluster
// has formed, so a pod that later starts on an empty volume doesn't load the
// backup again over the data its shard has since.
const EnvRestoreKeys = "RESTORE_KEYS"

// EnvRestoreNode is the index of the node a pod runs, where its name doesn't
// end in it: in the PerNode workload model node i's pod is <name>-i-0. Empty
// otherwise, when the pod's ordinal is its node's index.
const EnvRestoreNode = "RESTORE_NODE"

// The files a restored node starts from: the RDB file, and the same file as
// the base of an append-only file, which a node with appendonly yes loads
// instead.
const (
	rdbFile     = "dump.rdb"
	aofDir      = "appendonlydir"
	aofBase     = "appendonly.aof.1.base.rdb"
	aofManifest = "appendonly.aof.manifest"
)

// ShardOf returns the shard a pod restores: its node's index, if lower than
// the number of shards. Node i%shards is the one the operator prefers as the
// primary of shard i, and the first `shards` nodes are its first choice. The
// index is node, when set, and the pod's ordinal otherwise.
func ShardOf(pod, node string, shards int) (int, bool) {
	if node == "" {
		i := strings.LastIndexByte(pod, '-')
		if i < 0 {
			return 0, false
		}
		node = pod[i+1:]
	}
	n, err := strconv.Atoi(node)
	if err != nil || n < 0 || n >= shards {
		return 0, false
	}
	return n, true
}

// Restore downloads the RDB file of pod's shard into dir, unless dir already
// holds data. node is the index of the node pod runs, or "" (see ShardOf).
// It returns what it did, for the log.
func Restore(ctx context.Context, store *Store, keysJSON, pod, node, dir string) (string, error) {
	if keysJSON == "" {
		return "nothing to restore", nil
	}
	var keys []string
	if err := json.Unmarshal([]byte(keysJSON), &keys); err != nil {
		return "", fmt.Errorf("%s: %w", EnvRestoreKeys, err)
	}
	shard, ok := ShardOf(pod, node, len(keys))
	if !ok {
		return fmt.Sprintf("%s restores no shard: it starts empty", pod), nil
	}
	for _, f := range []string{rdbFile, aofDir, "nodes.conf"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			return fmt.Sprintf("%s already has %s: not restoring over it", dir, f), nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
	}
	tmp, err := os.CreateTemp(dir, ".restore-*")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	n, err := store.Get(ctx, keys[shard], tmp)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return "", err
	}
	// The append-only base first: a node that finds dump.rdb but no
	// appendonlydir with appendonly yes would start empty.
	aof := filepath.Join(dir, aofDir)
	if err := os.MkdirAll(aof, 0o750); err != nil {
		return "", err
	}
	if err := os.Link(tmp.Name(), filepath.Join(aof, aofBase)); err != nil {
		return "", err
	}
	manifest := fmt.Sprintf("file %s seq 1 type b\n", aofBase)
	if err := os.WriteFile(filepath.Join(aof, aofManifest), []byte(manifest), 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, rdbFile)); err != nil {
		return "", err
	}
	return fmt.Sprintf("restored shard %d (%d bytes) from %s", shard, n, keys[shard]), nil
}
