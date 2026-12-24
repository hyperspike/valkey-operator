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

package resources

import (
	"bytes"
	"embed"
	"fmt"
	"text/template"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

//go:embed scripts/*
var scripts embed.FS

// resolveEndpointType returns the effective cluster endpoint type for a Valkey CR.
// TLS always implies hostname. When not set, ip is the default.
func resolveEndpointType(valkey *hyperv1.Valkey) string {
	if valkey.Spec.TLS {
		return "hostname"
	}
	if valkey.Spec.ClusterPreferredEndpointType != "" {
		return valkey.Spec.ClusterPreferredEndpointType
	}
	return "ip"
}

// TLSAuthClients is the value of tls-auth-clients: whether a client must
// present a certificate.
func TLSAuthClients(valkey *hyperv1.Valkey) string {
	if a := valkey.Spec.TLSClientAuth; a != nil {
		if a.Mode == hyperv1.TLSClientAuthOptional {
			return "optional"
		}
		return "yes"
	}
	return "no"
}

// ValkeyConf renders valkey.conf from the embedded template.
func ValkeyConf(valkey *hyperv1.Valkey, p PersistenceConf) (string, error) {
	if err := checkModulePaths(valkey); err != nil {
		return "", err
	}
	tmpl, err := scripts.ReadFile("scripts/valkey.conf")
	if err != nil {
		return "", fmt.Errorf("reading valkey.conf: %w", err)
	}
	confTmpl, err := template.New("valkey.conf").Funcs(template.FuncMap{
		"endpointType":    resolveEndpointType,
		"tlsAuthClients":  TLSAuthClients,
		"confSave":        func() string { return p.Save },
		"confAppendOnly":  func() string { return p.AppendOnly },
		"confAppendFsync": func() string { return p.AppendFsync },
	}).Parse(string(tmpl))
	if err != nil {
		return "", fmt.Errorf("parsing valkey.conf: %w", err)
	}
	conf := &bytes.Buffer{}
	if err := confTmpl.Execute(conf, valkey); err != nil {
		return "", fmt.Errorf("executing valkey.conf: %w", err)
	}
	return conf.String(), nil
}

// ConfigMap holds valkey.conf and the scripts the probes and the preStop hook
// run.
func ConfigMap(valkey *hyperv1.Valkey, p PersistenceConf) (*corev1.ConfigMap, error) {
	conf, err := ValkeyConf(valkey, p)
	if err != nil {
		return nil, err
	}
	pingReadinessLocal, err := scripts.ReadFile("scripts/ping_readiness_local.sh")
	if err != nil {
		return nil, err
	}
	pingLivenessLocal, err := scripts.ReadFile("scripts/ping_liveness_local.sh")
	if err != nil {
		return nil, err
	}
	preStop, err := scripts.ReadFile("scripts/prestop.sh")
	if err != nil {
		return nil, err
	}
	start, err := scripts.ReadFile("scripts/start.sh")
	if err != nil {
		return nil, err
	}
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      valkey.Name,
			Namespace: valkey.Namespace,
			Labels:    Labels(valkey),
		},
		Data: map[string]string{
			"valkey.conf":             conf,
			"ping_readiness_local.sh": string(pingReadinessLocal),
			"ping_liveness_local.sh":  string(pingLivenessLocal),
			"prestop.sh":              string(preStop),
			StartScript:               string(start),
		},
	}
	if Replicated(valkey) {
		for _, name := range ReplicationScripts(valkey) {
			script, err := scripts.ReadFile("scripts/" + name)
			if err != nil {
				return nil, err
			}
			cm.Data[name] = string(script)
		}
		if Sentinel(valkey) {
			cm.Data[SentinelEnvKey] = SentinelEnv(valkey)
		} else {
			cm.Data[SentinelEnvKey] = ReplicationEnv(valkey)
		}
	}
	if valkey.Spec.TLS {
		pingReadinessLocal, err = scripts.ReadFile("scripts/ping_readiness_local_tls.sh")
		if err != nil {
			return nil, err
		}
		cm.Data["ping_readiness_local.sh"] = string(pingReadinessLocal)
		pingLivenessLocal, err = scripts.ReadFile("scripts/ping_liveness_local_tls.sh")
		if err != nil {
			return nil, err
		}
		cm.Data["ping_liveness_local.sh"] = string(pingLivenessLocal)
	}
	return cm, nil
}

// PersistenceConf is the value of valkey.conf's persistence directives.
type PersistenceConf struct {
	Save        string
	AppendOnly  string
	AppendFsync string
}
