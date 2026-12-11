// Command namespaced-rbac writes the Role of a namespace-scoped operator from
// the ClusterRole controller-gen generates: the same rules, without the
// cluster-scoped resources, which a Role can't grant. It reads the one and
// writes the other; make manifests runs it.
package main

import (
	"fmt"
	"io"
	"os"
	"slices"

	rbacv1 "k8s.io/api/rbac/v1"
	"sigs.k8s.io/yaml"
)

// clusterScoped are the cluster-scoped resources the operator uses, and does
// without in this mode: zones aren't known, the storage spec isn't compared
// with the default class, and the CRDs are installed by someone else.
var clusterScoped = []string{"nodes", "storageclasses", "clusterissuers", "customresourcedefinitions"}

func main() {
	in, err := io.ReadAll(os.Stdin)
	if err != nil {
		fail(err)
	}
	out, err := convert(in)
	if err != nil {
		fail(err)
	}
	if _, err := os.Stdout.Write(out); err != nil {
		fail(err)
	}
}

func convert(in []byte) ([]byte, error) {
	role := &rbacv1.ClusterRole{}
	if err := yaml.UnmarshalStrict(in, role); err != nil {
		return nil, err
	}
	var rules []rbacv1.PolicyRule
	for _, rule := range role.Rules {
		rule.Resources = slices.DeleteFunc(rule.Resources, func(r string) bool { return slices.Contains(clusterScoped, r) })
		if len(rule.Resources) > 0 {
			rules = append(rules, rule)
		}
	}
	out, err := yaml.Marshal(map[string]any{
		"apiVersion": rbacv1.SchemeGroupVersion.String(),
		"kind":       "Role",
		"metadata":   map[string]any{"name": role.Name, "namespace": "system"},
		"rules":      rules,
	})
	if err != nil {
		return nil, err
	}
	return append([]byte("# Generated from config/rbac/role.yaml by make manifests. DO NOT EDIT.\n"), out...), nil
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "namespaced-rbac:", err)
	os.Exit(1)
}
