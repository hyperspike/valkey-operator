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
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	globalcfg "hyperspike.io/valkey-operator/cfg"
)

// Exporter is the metrics container.
func Exporter(valkey *hyperv1.Valkey, cfg *globalcfg.Config) corev1.Container {
	image := cfg.SidecarImage
	if valkey.Spec.ExporterImage != "" {
		image = valkey.Spec.ExporterImage
	}

	container := corev1.Container{
		Name:            Metrics,
		Image:           image,
		ImagePullPolicy: corev1.PullIfNotPresent,
		Ports: []corev1.ContainerPort{
			{
				Name:          metricsPortName,
				ContainerPort: metricsPort,
			},
		},
		Env: []corev1.EnvVar{
			{
				Name:  "VALKEY_ADDR",
				Value: fmt.Sprintf("valkey://127.0.0.1:%d", ValkeyPort),
			},
			{
				Name:  "VALKEY_EXPORTER_WEB_LISTEN_ADDRESS",
				Value: ":9121",
			},
			{
				Name:  "VALKY_ALIAS",
				Value: valkey.Name,
			},
			{
				Name:  "BITNAMI_DEBUG",
				Value: "false",
			},
		},
		Command: []string{
			"/sidecar",
			"daemon",
		},
		Resources: getExporterResourceRequirements(valkey),
		SecurityContext: &corev1.SecurityContext{
			AllowPrivilegeEscalation: func(b bool) *bool { return &b }(false),
			Capabilities: &corev1.Capabilities{
				Drop: []corev1.Capability{
					"ALL",
				},
			},
			Privileged:             func(b bool) *bool { return &b }(false),
			ReadOnlyRootFilesystem: func(b bool) *bool { return &b }(true),
			RunAsNonRoot:           func(b bool) *bool { return &b }(true),
			RunAsUser:              getRunAsUser(valkey),
			RunAsGroup:             getRunAsGroup(valkey),
			SELinuxOptions:         getSELinuxOptions(valkey),
			SeccompProfile: &corev1.SeccompProfile{
				Type: "RuntimeDefault",
			},
		},
	}
	switch {
	case InternalUsers(valkey):
		// The exporter reads as _exporter, which may only read.
		container.Env = append(container.Env,
			corev1.EnvVar{Name: "REDIS_USER", Value: ExporterUser},
			authSecretEnv(valkey, "REDIS_PASSWORD", AuthConfExporterKey))
	case !valkey.Spec.AnonymousAuth:
		container.Env = append(container.Env,
			authPasswordEnv(valkey, "VALKEY_PASSWORD"),
			authPasswordEnv(valkey, "REDIS_PASSWORD"))
	}
	if valkey.Spec.TLS {
		container.VolumeMounts = append(container.VolumeMounts, corev1.VolumeMount{
			Name:      tlsVolumeName,
			MountPath: tlsCertsMountPath,
		})

		tlsExporterEnv := []corev1.EnvVar{
			{
				Name:  envExporterAddr,
				Value: fmt.Sprintf("rediss://localhost:%d", ValkeyPort),
			},
			{
				Name:  "REDIS_EXPORTER_SKIP_TLS_VERIFICATION",
				Value: "true",
			},
			{
				Name:  "REDIS_EXPORTER_TLS_CA_FILE",
				Value: "/etc/valkey/certs/ca.crt",
			},
		}
		if valkey.Spec.TLSClientAuth != nil {
			// The pod's own certificate, which the CA signed.
			tlsExporterEnv = append(tlsExporterEnv,
				corev1.EnvVar{Name: "REDIS_EXPORTER_TLS_CLIENT_KEY_FILE", Value: tlsCertsMountPath + "/tls.key"},
				corev1.EnvVar{Name: "REDIS_EXPORTER_TLS_CLIENT_CERT_FILE", Value: tlsCertsMountPath + "/tls.crt"})
		}
		container.Env = append(container.Env, tlsExporterEnv...)
	}
	return container
}

func getResourceRequirements(valkey *hyperv1.Valkey) corev1.ResourceRequirements {
	if valkey.Spec.Resources != nil {
		return *valkey.Spec.Resources
	}

	// Default resource requirements if not specified in the CR
	return corev1.ResourceRequirements{
		Requests: corev1.ResourceList{
			corev1.ResourceCPU:              resource.MustParse("100m"),
			corev1.ResourceEphemeralStorage: resource.MustParse("50Mi"),
			corev1.ResourceMemory:           resource.MustParse("128Mi"),
		},
		Limits: corev1.ResourceList{
			corev1.ResourceCPU:              resource.MustParse("150m"),
			corev1.ResourceEphemeralStorage: resource.MustParse("2Gi"),
			corev1.ResourceMemory:           resource.MustParse("192Mi"),
		},
	}
}

func getExporterResourceRequirements(valkey *hyperv1.Valkey) corev1.ResourceRequirements {
	if valkey.Spec.ExporterResources != nil {
		return *valkey.Spec.ExporterResources
	}
	return corev1.ResourceRequirements{
		Requests: corev1.ResourceList{
			corev1.ResourceCPU:              resource.MustParse("50m"),
			corev1.ResourceEphemeralStorage: resource.MustParse("50Mi"),
			corev1.ResourceMemory:           resource.MustParse("64Mi"),
		},
		Limits: corev1.ResourceList{
			corev1.ResourceCPU:              resource.MustParse("100m"),
			corev1.ResourceEphemeralStorage: resource.MustParse("2Gi"),
			corev1.ResourceMemory:           resource.MustParse("128Mi"),
		},
	}
}

func getInitContainerResourceRequirements() corev1.ResourceRequirements {
	return corev1.ResourceRequirements{
		Requests: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("50m"),
			corev1.ResourceMemory: resource.MustParse("64Mi"),
		},
		Limits: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("100m"),
			corev1.ResourceMemory: resource.MustParse("128Mi"),
		},
	}
}

func getRunAsUser(valkey *hyperv1.Valkey) *int64 {
	if valkey.Spec.PlatformManagedSecurityContext {
		return nil
	}
	// Default to 1001
	return func(i int64) *int64 { return &i }(1001)
}

func getRunAsGroup(valkey *hyperv1.Valkey) *int64 {
	if valkey.Spec.PlatformManagedSecurityContext {
		return nil
	}
	// Default to 1001
	return func(i int64) *int64 { return &i }(1001)
}

func getFSGroup(valkey *hyperv1.Valkey) *int64 {
	if valkey.Spec.PlatformManagedSecurityContext {
		return nil
	}
	// Default to 1001
	return func(i int64) *int64 { return &i }(1001)
}

func getFSGroupChangePolicy(valkey *hyperv1.Valkey) *corev1.PodFSGroupChangePolicy {
	if valkey.Spec.PlatformManagedSecurityContext {
		return nil
	}
	// Default to Always
	return func(s corev1.PodFSGroupChangePolicy) *corev1.PodFSGroupChangePolicy { return &s }(corev1.FSGroupChangeAlways)
}

func getSupplementalGroups(valkey *hyperv1.Valkey) []int64 {
	if valkey.Spec.PlatformManagedSecurityContext {
		return nil
	}
	// Default to empty array
	return []int64{}
}

// capabilityAll drops every Linux capability.
const capabilityAll corev1.Capability = "ALL"

func getSELinuxOptions(valkey *hyperv1.Valkey) *corev1.SELinuxOptions {
	if valkey.Spec.PlatformManagedSecurityContext {
		return nil
	}
	// Default to empty options
	return &corev1.SELinuxOptions{}
}
