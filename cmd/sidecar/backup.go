package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"hyperspike.io/valkey-operator/internal/backup"
)

// terminationLog is where a container's last words go: the operator reads
// the backup's results from the pod's terminated state.
const terminationLog = "/dev/termination-log"

var backupCmd = &cobra.Command{
	Use:   "backup",
	Short: "Back up a Valkey's shards to an object store",
	Long: `Reads each shard's RDB file from the node BACKUP_TARGETS names, over the
replication protocol, and streams it to the S3 bucket. Run by the operator
as the Job of a ValkeyBackup.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
		defer cancel()
		err := runBackup(ctx)
		if err != nil {
			_ = os.WriteFile(terminationLog, []byte(err.Error()), 0o600)
		}
		return err
	},
	SilenceUsage: true,
}

var restoreCmd = &cobra.Command{
	Use:   "restore",
	Short: "Load a shard's backup into an empty data directory",
	Long: `Downloads the RDB file of this pod's shard, from the keys RESTORE_KEYS
lists by shard, into --dir. Does nothing when RESTORE_KEYS is empty or the
directory already holds data. Run by the operator as an init container.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		dir, _ := cmd.Flags().GetString("dir")
		keys := os.Getenv(backup.EnvRestoreKeys)
		if strings.TrimSpace(keys) == "" {
			fmt.Println("nothing to restore")
			return nil
		}
		store, err := backup.StoreFromEnv()
		if err != nil {
			return err
		}
		pod, err := os.Hostname()
		if err != nil {
			return err
		}
		ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
		defer cancel()
		msg, err := backup.Restore(ctx, store, keys, pod, os.Getenv(backup.EnvRestoreNode), dir)
		if err != nil {
			return err
		}
		fmt.Println(msg)
		return nil
	},
	SilenceUsage: true,
}

func runBackup(ctx context.Context) error {
	var targets []backup.Target
	if err := json.Unmarshal([]byte(os.Getenv(backup.EnvTargets)), &targets); err != nil {
		return fmt.Errorf("%s: %w", backup.EnvTargets, err)
	}
	store, err := backup.StoreFromEnv()
	if err != nil {
		return err
	}
	cred, err := backup.CredentialsFromEnv()
	if err != nil {
		return err
	}
	results, err := backup.Run(ctx, store, targets, cred)
	if err != nil {
		return err
	}
	if key := os.Getenv(backup.EnvManifestKey); key != "" {
		m := os.Getenv(backup.EnvManifest)
		if err := store.Put(ctx, key, strings.NewReader(m), int64(len(m)), "application/json"); err != nil {
			return err
		}
	}
	out, err := json.Marshal(results)
	if err != nil {
		return err
	}
	fmt.Println(string(out))
	return os.WriteFile(terminationLog, out, 0o600)
}

func init() {
	restoreCmd.Flags().String("dir", "/data", "the data directory")
	rootCmd.AddCommand(backupCmd, restoreCmd)
}
