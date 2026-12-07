// Package crd embeds the generated CustomResourceDefinitions so the operator
// can install and upgrade them itself (see internal/crds).
package crd

import "embed"

// Bases holds the CRD manifests controller-gen writes to bases/.
//
//go:embed bases/*.yaml
var Bases embed.FS
