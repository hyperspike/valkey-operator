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
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

// ProxySecret holds the Envoy proxy's config, which embeds the passwords:
// clients log in with password, the proxy reaches the pods with upstream.
func ProxySecret(valkey *hyperv1.Valkey, password, upstream string) *corev1.Secret {
	proxyLabels := Labels(valkey)
	proxyLabels["app.kubernetes.io/component"] = ValkeyProxy
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      valkey.Name + "-proxy",
			Namespace: valkey.Namespace,
			Labels:    proxyLabels,
		},
		Data: map[string][]byte{
			"envoy.yaml": []byte(envoyConfig(valkey, password, upstream)),
		},
	}
	if valkey.Spec.TLS {
		for name, content := range proxySDSSecrets() {
			secret.Data[name+".yaml"] = []byte(content)
		}
	}
	return secret
}

// envoyConfig renders envoy.yaml.
func envoyConfig(valkey *hyperv1.Valkey, password, upstream string) string {
	endpoints := []string{}
	for i := 0; i < int(ShardCount(valkey)); i++ {
		host := fmt.Sprintf("%s.%s-headless.%s.svc", PodName(valkey, i), valkey.Name, valkey.Namespace)
		endpoints = append(endpoints, `        - endpoint:
            address:
              socket_address:
                address: `+host+`
                port_value: `+fmt.Sprintf("%d", ValkeyPort))
	}
	tlsServer := ""
	tlsClient := ""
	if valkey.Spec.TLS {
		tlsServer = `      transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
          # Explicit: Envoy will start requiring client certs by default when a
          # validation context is set, which would break existing clients.
          require_client_certificate: false # @TODO mtls auth
          common_tls_context:
            tls_certificate_sds_secret_configs:
            - name: ` + proxySDSServerCert + `
              sds_config:
                path_config_source:
                  path: ` + proxySDSMountPath + "/" + proxySDSServerCert + `.yaml
                  watched_directory:
                    path: ` + proxySDSMountPath + `
            validation_context_sds_secret_config:
              name: ` + proxySDSServerCA + `
              sds_config:
                path_config_source:
                  path: ` + proxySDSMountPath + "/" + proxySDSServerCA + `.yaml
                  watched_directory:
                    path: ` + proxySDSMountPath
		tlsClient = `    transport_socket:
      name: envoy.transport_sockets.tls
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
        common_tls_context:
          # Inline, not SDS: Envoy loads SDS secrets only after its clusters
          # initialize, and this cluster can't initialize without it. Only a
          # new CA would change it, which renewals don't.
          validation_context:
            trusted_ca:
              filename: "` + tlsCertsMountPath + `/ca.crt"`
	}
	// The upstream password goes in the typed RedisProtocolOptions, not a
	// google.protobuf.Struct: Envoy redacts fields marked sensitive from
	// /config_dump only in typed messages, a Struct carries no annotations.
	upstreamPassword := ""
	downstreamPassword := ""
	if !valkey.Spec.AnonymousAuth {
		downstreamPassword = `          downstream_auth_passwords:
          - inline_string: "` + password + `"`
		upstreamPassword = `        auth_password:
          inline_string: "` + upstream + `"`
	}
	// envoy.clusters.redis discovers the topology with CLUSTER SLOTS, which a
	// standalone server rejects; it is reached as a plain DNS upstream instead.
	upstreamCluster := `    lb_policy: CLUSTER_PROVIDED
    load_assignment:
      cluster_name: redis_cluster
      endpoints:
      - lb_endpoints:
` + strings.Join(endpoints, "\n") + `
    cluster_type:
      name: envoy.clusters.redis
      typed_config:
        "@type": type.googleapis.com/google.protobuf.Struct
        value:
          cluster_refresh_rate: 1s
          cluster_refresh_timeout: 4s`
	if valkey.Spec.Standalone {
		upstreamCluster = `    type: STRICT_DNS
    lb_policy: ROUND_ROBIN
    load_assignment:
      cluster_name: redis_cluster
      endpoints:
      - lb_endpoints:
` + strings.Join(endpoints, "\n")
	}
	// node is required by the SDS-loaded TLS contexts.
	return `
node:
  id: ` + valkey.Name + `-proxy
  cluster: ` + valkey.Name + `-proxy
static_resources:
  listeners:
  - name: redis_listener
    address:
      socket_address:
        address: 0.0.0.0
        port_value: ` + fmt.Sprintf("%d", ValkeyPort) + `
    filter_chains:
    - filters:
      - name: envoy.filters.network.redis_proxy
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.redis_proxy.v3.RedisProxy
          stat_prefix: egress_redis
          settings:
            op_timeout: 5s
            enable_redirection: false
          prefix_routes:
            catch_all_route:
              cluster: redis_cluster
` + downstreamPassword + `
` + tlsServer + `
  clusters:
  - name: redis_cluster
    # type: STRICT_DNS  # static
` + upstreamCluster + `
    typed_extension_protocol_options:
      envoy.filters.network.redis_proxy:
        "@type": type.googleapis.com/envoy.extensions.filters.network.redis_proxy.v3.RedisProtocolOptions
` + upstreamPassword + `
` + tlsClient + `
# The admin API is unauthenticated and can dump this config, drain the
# listeners or shut Envoy down: it stays on loopback, out of the pod network,
# where kubectl port-forward still reaches it.
admin:
  address:
    socket_address:
      address: 127.0.0.1
      port_value: 8001
`
}

// Envoy reloads certificates only when they come from SDS: inline
// tls_certificates and trusted_ca filenames are read once at startup and
// would be served until the pod restarts, long after cert-manager renewed
// them. Each SDS file below points at the mounted proxy certificate Secret
// and watches its directory, where the kubelet swaps the ..data symlink on
// renewal, so Envoy loads the new files in place. The upstream CA stays
// inline (see envoyConfig).
const (
	proxyConfigVolumeName = "envoy-config"
	proxySDSMountPath     = "/etc/envoy/sds"
	proxySDSServerCert    = "server-cert"
	proxySDSServerCA      = "server-ca"
)

// proxySDSSecrets returns the SDS resource files, by secret name, that the
// proxy's TLS contexts load.
func proxySDSSecrets() map[string]string {
	resource := func(name, body string) string {
		return `resources:
- "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret
  name: ` + name + `
` + body
	}
	return map[string]string{
		proxySDSServerCert: resource(proxySDSServerCert, `  tls_certificate:
    certificate_chain:
      filename: /etc/envoy/certs/tls.crt
    private_key:
      filename: /etc/envoy/certs/tls.key
    watched_directory:
      path: /etc/envoy/certs
`),
		proxySDSServerCA: resource(proxySDSServerCA, `  validation_context:
    trusted_ca:
      filename: /etc/envoy/certs/ca.crt
    watched_directory:
      path: /etc/envoy/certs
`),
	}
}

// proxyPodMetadata is the proxy pod template's metadata: the proxy's labels
// with proxy.podMetadata's, which can't override the ones the Deployment
// selects its pods by, and proxy.podMetadata's annotations, but for the
// operator's own.
func proxyPodMetadata(valkey *hyperv1.Valkey, proxyLabels map[string]string) metav1.ObjectMeta {
	var pm *hyperv1.PodMetadata
	if p := valkey.Spec.ExternalAccess.Proxy; p != nil {
		pm = p.PodMetadata
	}
	if pm == nil {
		return metav1.ObjectMeta{Labels: proxyLabels}
	}
	om := metav1.ObjectMeta{
		Labels: MergeLabels(MergeLabels(proxyLabels, pm.Labels), ComponentSelector(valkey, ValkeyProxy)),
	}
	if a := userPodAnnotations(pm.Annotations); len(a) > 0 {
		om.Annotations = a
	}
	return om
}

// ProxyDeployment runs the Envoy proxy.
func ProxyDeployment(valkey *hyperv1.Valkey) *appsv1.Deployment {
	valkey = valkey.DeepCopy() // the object must share nothing with the CR
	proxyLabels := Labels(valkey)
	proxyLabels["app.kubernetes.io/component"] = ValkeyProxy

	proxyEnvoyConfigMap := valkey.Name + "-proxy"

	replicas := int32(1)
	if valkey.Spec.ExternalAccess.Proxy != nil && valkey.Spec.ExternalAccess.Proxy.Replicas != nil {
		replicas = *valkey.Spec.ExternalAccess.Proxy.Replicas
	}
	image := DefaultProxyImage
	if valkey.Spec.ExternalAccess.Proxy != nil && valkey.Spec.ExternalAccess.Proxy.Image != "" {
		image = valkey.Spec.ExternalAccess.Proxy.Image
	}
	proxyDeployment := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      valkey.Name + "-proxy",
			Namespace: valkey.Namespace,
			Labels:    proxyLabels,
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{
				MatchLabels: ComponentSelector(valkey, ValkeyProxy),
			},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: proxyPodMetadata(valkey, proxyLabels),
				Spec: corev1.PodSpec{
					ImagePullSecrets: imagePullSecrets(valkey),
					Containers: []corev1.Container{
						{
							Name:            "envoy",
							Image:           image,
							SecurityContext: proxySecurityContext(valkey),
							Args: []string{
								"-c", "/etc/envoy.yaml",
							},
							Ports: []corev1.ContainerPort{
								{
									Name:          PortName,
									ContainerPort: ValkeyPort,
									Protocol:      corev1.ProtocolTCP,
								},
							},
							VolumeMounts: []corev1.VolumeMount{
								{
									Name:      proxyConfigVolumeName,
									MountPath: "/etc/envoy.yaml",
									SubPath:   "envoy.yaml",
								},
							},
						},
					},
					Volumes: []corev1.Volume{
						{
							Name: proxyConfigVolumeName,
							VolumeSource: corev1.VolumeSource{
								Secret: &corev1.SecretVolumeSource{
									SecretName: proxyEnvoyConfigMap,
								},
							},
						},
					},
				},
			},
		},
	}
	if valkey.Spec.TLS {
		// The whole config Secret, not a subPath, so the SDS files live in a
		// directory the kubelet keeps up to date.
		proxyDeployment.Spec.Template.Spec.Containers[0].VolumeMounts = append(proxyDeployment.Spec.Template.Spec.Containers[0].VolumeMounts, corev1.VolumeMount{
			Name:      proxyConfigVolumeName,
			MountPath: proxySDSMountPath,
			ReadOnly:  true,
		})
		proxyDeployment.Spec.Template.Spec.Containers[0].VolumeMounts = append(proxyDeployment.Spec.Template.Spec.Containers[0].VolumeMounts, corev1.VolumeMount{
			Name:      "envoy-certs",
			MountPath: "/etc/envoy/certs",
		})
		proxyDeployment.Spec.Template.Spec.Volumes = append(proxyDeployment.Spec.Template.Spec.Volumes, corev1.Volume{
			Name: "envoy-certs",
			VolumeSource: corev1.VolumeSource{
				Secret: &corev1.SecretVolumeSource{
					SecretName: valkey.Name + "-proxy-tls",
				},
			},
		})
		proxyDeployment.Spec.Template.Spec.Containers[0].VolumeMounts = append(proxyDeployment.Spec.Template.Spec.Containers[0].VolumeMounts, corev1.VolumeMount{
			Name:      "valkey-certs",
			MountPath: tlsCertsMountPath,
		})
		proxyDeployment.Spec.Template.Spec.Volumes = append(proxyDeployment.Spec.Template.Spec.Volumes, corev1.Volume{
			Name: "valkey-certs",
			VolumeSource: corev1.VolumeSource{
				Secret: &corev1.SecretVolumeSource{
					SecretName: valkey.Name + "-tls",
				},
			},
		})
	}
	return proxyDeployment
}

// envoyUID is the envoy user in the upstream Envoy image. Running as it
// directly (rather than as root, which the image's entrypoint then drops)
// lets the proxy run under the "restricted" Pod Security Standard.
const envoyUID int64 = 101

// proxySecurityContext is the Envoy container's securityContext. With
// platformManagedSecurityContext the UID and runAsNonRoot are left to the
// platform: the Envoy image's default user is root, so forcing runAsNonRoot
// without a UID would stop the container on any platform that doesn't
// assign one.
func proxySecurityContext(valkey *hyperv1.Valkey) *corev1.SecurityContext {
	sc := &corev1.SecurityContext{
		AllowPrivilegeEscalation: func(b bool) *bool { return &b }(false),
		Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{capabilityAll}},
		SeccompProfile:           &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
	}
	if !valkey.Spec.PlatformManagedSecurityContext {
		uid := envoyUID
		sc.RunAsNonRoot = func(b bool) *bool { return &b }(true)
		sc.RunAsUser = &uid
		sc.RunAsGroup = &uid
	}
	return sc
}
