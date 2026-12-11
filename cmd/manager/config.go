package main

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"hyperspike.io/valkey-operator/cfg"
)

// serviceAccountNamespaceFile holds the namespace of an in-cluster pod.
const serviceAccountNamespaceFile = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"

// operatorNamespace is the namespace the operator runs in: the service
// account's, or OPERATOR_NAMESPACE when it runs outside the cluster. Empty
// when neither is known.
func operatorNamespace() string {
	if b, err := os.ReadFile(serviceAccountNamespaceFile); err == nil {
		if ns := strings.TrimSpace(string(b)); ns != "" {
			return ns
		}
	}
	return os.Getenv("OPERATOR_NAMESPACE")
}

// watchNamespacesEnv names the only namespaces the operator works in, comma
// separated. Unset or empty is all of them.
const watchNamespacesEnv = "WATCH_NAMESPACE"

// parseNamespaces reads the value of watchNamespacesEnv.
func parseNamespaces(v string) ([]string, error) {
	var out []string
	for _, ns := range strings.Split(v, ",") {
		ns = strings.TrimSpace(ns)
		if ns == "" || slices.Contains(out, ns) {
			continue
		}
		if errs := validation.IsDNS1123Label(ns); len(errs) > 0 {
			return nil, fmt.Errorf("%s: %q is no namespace: %s", watchNamespacesEnv, ns, strings.Join(errs, "; "))
		}
		out = append(out, ns)
	}
	return out, nil
}

// configMapName is the name of the operator's own ConfigMap: the one
// CONFIG_NAME gives, as the chart does, or one after the operator's labels.
func configMapName() string {
	if name := os.Getenv("CONFIG_NAME"); name != "" {
		return name
	}
	instance := os.Getenv("INSTANCE_NAME")
	if instance == "" {
		instance = os.Getenv("APP_NAME")
	}
	if instance == "" {
		instance = "valkey-operator"
	}
	return instance + "-config"
}

// loadConfig reads the operator's ConfigMap over the defaults. A missing
// ConfigMap leaves the defaults; failing to read one, or a value that does
// not parse, is an error: an operator that silently runs with settings other
// than the ones it was given is worse than one that does not start.
func loadConfig(ctx context.Context, c client.Reader, namespace, name string) (*cfg.Config, error) {
	config := cfg.Defaults()
	config.OperatorNamespace = namespace
	if namespace == "" {
		return config, nil
	}
	cm := &corev1.ConfigMap{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, cm); err != nil {
		if apierrors.IsNotFound(err) {
			setupLog.Info("no ConfigMap, running with the default settings", "namespace", namespace, "name", name)
			return config, nil
		}
		return nil, fmt.Errorf("reading ConfigMap %s/%s: %w", namespace, name, err)
	}
	if err := applyConfigData(config, cm.Data); err != nil {
		return nil, fmt.Errorf("ConfigMap %s/%s: %w", namespace, name, err)
	}
	return config, nil
}

// applyConfigData sets the settings the ConfigMap's data names. Empty values
// keep the defaults.
func applyConfigData(config *cfg.Config, data map[string]string) error {
	if v := data["exporterImage"]; v != "" {
		config.SidecarImage = v
	}
	if v := data["valkeyImage"]; v != "" {
		config.ValkeyImage = v
	}
	if v := data["nodes"]; v != "" {
		n, err := strconv.ParseInt(v, 10, 32)
		if err != nil || n < 1 {
			return fmt.Errorf("nodes must be a positive integer, got %q", v)
		}
		config.Nodes = int32(n)
	}
	if v := data["nodeStatusRefresh"]; v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 {
			return fmt.Errorf("nodeStatusRefresh must be a non-negative duration, got %q", v)
		}
		config.NodeStatusRefresh = d
	}
	if v := data["maxConcurrentUpgrades"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return fmt.Errorf("maxConcurrentUpgrades must be a non-negative integer, got %q", v)
		}
		config.MaxConcurrentUpgrades = n
	}
	return nil
}
