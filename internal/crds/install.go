// Package crds installs and upgrades the operator's CustomResourceDefinitions
// from the manifests embedded in the binary.
//
// Helm installs the CRDs in a chart's crds/ directory once and never upgrades
// them, and plain manifests must be re-applied by hand, so a new operator
// often ran against an old schema that silently pruned its new fields. With
// the CRDs applied at startup, the operator's Deployment and RBAC are all a
// user has to install, and the schema always matches the binary.
package crds

import (
	"context"
	"fmt"
	"io/fs"
	"path"
	"time"

	"github.com/go-logr/logr"
	"golang.org/x/mod/semver"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/wait"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	crd "hyperspike.io/valkey-operator/config/crd"
)

// Creating can't be limited to a name; everything else is.
// +kubebuilder:rbac:groups=apiextensions.k8s.io,resources=customresourcedefinitions,verbs=create
// +kubebuilder:rbac:groups=apiextensions.k8s.io,resources=customresourcedefinitions,verbs=get;patch,resourceNames=valkeys.hyperspike.io;valkeystreamgroups.hyperspike.io;valkeyglobals.hyperspike.io;valkeybackups.hyperspike.io;valkeyscheduledbackups.hyperspike.io;valkeyusers.hyperspike.io

// VersionAnnotation records the operator version that last applied a CRD.
const VersionAnnotation = "hyperspike.io/operator-version"

// FieldManager is the server-side apply field manager the CRDs are applied as.
const FieldManager = "valkey-operator"

// Load parses the embedded CRD manifests.
func Load() ([]*unstructured.Unstructured, error) {
	files, err := fs.Glob(crd.Bases, "bases/*.yaml")
	if err != nil {
		return nil, err
	}
	out := make([]*unstructured.Unstructured, 0, len(files))
	for _, f := range files {
		data, err := fs.ReadFile(crd.Bases, f)
		if err != nil {
			return nil, err
		}
		u := &unstructured.Unstructured{}
		if err := yaml.Unmarshal(data, &u.Object); err != nil {
			return nil, fmt.Errorf("parsing %s: %w", path.Base(f), err)
		}
		if u.GetKind() != "CustomResourceDefinition" {
			return nil, fmt.Errorf("%s is a %s, not a CustomResourceDefinition", path.Base(f), u.GetKind())
		}
		out = append(out, u)
	}
	return out, nil
}

// newer reports whether the CRD in the cluster was applied by a newer
// operator than this one. Only release versions are compared: a development
// build (a bare commit) always applies its own CRDs.
func newer(installed, ours string) bool {
	return semver.IsValid(installed) && semver.IsValid(ours) && semver.Compare(installed, ours) > 0
}

// Install applies the embedded CRDs with server-side apply and waits for
// them to be established. A CRD that a newer operator applied is left alone,
// so rolling back the operator never removes fields the stored objects use.
func Install(ctx context.Context, c client.Client, version string, log logr.Logger) error {
	objs, err := Load()
	if err != nil {
		return err
	}
	for _, obj := range objs {
		existing := &apiextensionsv1.CustomResourceDefinition{}
		err := c.Get(ctx, client.ObjectKey{Name: obj.GetName()}, existing)
		if client.IgnoreNotFound(err) != nil {
			return fmt.Errorf("reading CRD %s: %w", obj.GetName(), err)
		}
		if err == nil {
			if installed := existing.Annotations[VersionAnnotation]; newer(installed, version) {
				log.Info("leaving CRD applied by a newer operator", "crd", obj.GetName(),
					"installed", installed, "version", version)
				continue
			}
		}
		annotations := obj.GetAnnotations()
		if annotations == nil {
			annotations = map[string]string{}
		}
		annotations[VersionAnnotation] = version
		obj.SetAnnotations(annotations)
		// ForceOwnership: the CRD may first have been created by kubectl,
		// kustomize or Helm; the operator's copy is the one that matches it.
		if err := c.Apply(ctx, client.ApplyConfigurationFromUnstructured(obj),
			client.FieldOwner(FieldManager), client.ForceOwnership); err != nil {
			return fmt.Errorf("applying CRD %s: %w", obj.GetName(), err)
		}
		log.Info("applied CRD", "crd", obj.GetName(), "version", version)
	}
	return waitEstablished(ctx, c, objs)
}

// waitEstablished waits until every CRD is Established, so the manager's
// caches can start watching the kinds.
func waitEstablished(ctx context.Context, c client.Client, objs []*unstructured.Unstructured) error {
	return wait.PollUntilContextTimeout(ctx, time.Second, time.Minute, true, func(ctx context.Context) (bool, error) {
		for _, obj := range objs {
			got := &apiextensionsv1.CustomResourceDefinition{}
			if err := c.Get(ctx, client.ObjectKey{Name: obj.GetName()}, got); err != nil {
				return false, client.IgnoreNotFound(err)
			}
			if !established(got) {
				return false, nil
			}
		}
		return true, nil
	})
}

func established(crd *apiextensionsv1.CustomResourceDefinition) bool {
	for _, c := range crd.Status.Conditions {
		if c.Type == apiextensionsv1.Established {
			return c.Status == apiextensionsv1.ConditionTrue
		}
	}
	return false
}
