/*
Copyright 2024.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package v1

import (
	"os"
	"path/filepath"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"sigs.k8s.io/yaml"
)

// Fields that have a default must not be required: client-side validation
// (kubeconform, dry runs, typed clients) rejects manifests that omit them,
// and adding such a field breaks every existing manifest.
func TestDefaultedSpecFieldsAreOptional(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "config", "crd", "bases", "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no CRDs found: %v", err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f) // nolint:gosec // test fixture path
		if err != nil {
			t.Fatal(err)
		}
		crd := &apiextensionsv1.CustomResourceDefinition{}
		if err := yaml.Unmarshal(raw, crd); err != nil {
			t.Fatal(err)
		}
		for _, version := range crd.Spec.Versions {
			spec := version.Schema.OpenAPIV3Schema.Properties["spec"]
			checkDefaultedFieldsOptional(t, crd.Name+"/"+version.Name, "spec", &spec)
		}
	}
}

// checkDefaultedFieldsOptional walks the whole schema, so a defaulted field
// nested in an object, array or map is caught too.
func checkDefaultedFieldsOptional(t *testing.T, version, path string, schema *apiextensionsv1.JSONSchemaProps) {
	t.Helper()
	if schema == nil {
		return
	}
	for _, field := range schema.Required {
		if schema.Properties[field].Default != nil {
			t.Errorf("%s: %s.%s has a default but is required", version, path, field)
		}
	}
	for name, prop := range schema.Properties {
		checkDefaultedFieldsOptional(t, version, path+"."+name, &prop)
	}
	if schema.Items != nil {
		checkDefaultedFieldsOptional(t, version, path+"[]", schema.Items.Schema)
		for i := range schema.Items.JSONSchemas {
			checkDefaultedFieldsOptional(t, version, path+"[]", &schema.Items.JSONSchemas[i])
		}
	}
	if schema.AdditionalProperties != nil {
		checkDefaultedFieldsOptional(t, version, path+"{}", schema.AdditionalProperties.Schema)
	}
}
