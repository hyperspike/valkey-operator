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
	certv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmetav1 "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

// Certificate is the server certificate of the Valkey's pods. domains are
// further DNS names it covers: those of every member's nodes, for a global
// Valkey.
func Certificate(valkey *hyperv1.Valkey, domains ...string) *certv1.Certificate {
	domain := ClusterDomain(valkey)
	cert := &certv1.Certificate{
		ObjectMeta: metav1.ObjectMeta{
			Name:      valkey.Name,
			Namespace: valkey.Namespace,
			Labels:    Labels(valkey),
		},
		Spec: certv1.CertificateSpec{
			CommonName: valkey.Name + "." + valkey.Namespace + ".svc",
			SecretName: valkey.Name + "-tls",
			IssuerRef:  ServerIssuerRef(valkey),
			DNSNames: []string{
				"localhost",
				valkey.Name,
				valkey.Name + "." + valkey.Namespace + ".svc",
				valkey.Name + "." + valkey.Namespace + ".svc." + domain,
				valkey.Name + "-headless",
				valkey.Name + "-headless." + valkey.Namespace + ".svc",
				valkey.Name + "-headless." + valkey.Namespace + ".svc." + domain,
				"*." + valkey.Name + "-headless." + valkey.Namespace + ".svc",
				"*." + valkey.Name + "-headless." + valkey.Namespace + ".svc." + domain,
				// The temporary pods of a surge rollout.
				"*." + SurgeName(valkey) + "-headless." + valkey.Namespace + ".svc",
				"*." + SurgeName(valkey) + "-headless." + valkey.Namespace + ".svc." + domain,
			},
			IPAddresses: []string{
				"127.0.0.1",
			},
		},
	}
	if Sentinel(valkey) {
		s, h, r := SentinelName(valkey), SentinelHeadlessName(valkey), ReplicasServiceName(valkey)
		cert.Spec.DNSNames = append(cert.Spec.DNSNames,
			s, s+"."+valkey.Namespace+".svc", s+"."+valkey.Namespace+".svc."+domain,
			r, r+"."+valkey.Namespace+".svc", r+"."+valkey.Namespace+".svc."+domain,
			"*."+h+"."+valkey.Namespace+".svc", "*."+h+"."+valkey.Namespace+".svc."+domain)
	} else if OperatorFailover(valkey) {
		r := ReplicasServiceName(valkey)
		cert.Spec.DNSNames = append(cert.Spec.DNSNames,
			r, r+"."+valkey.Namespace+".svc", r+"."+valkey.Namespace+".svc."+domain)
	}
	cert.Spec.DNSNames = append(cert.Spec.DNSNames, domains...)
	return cert
}

// OperatorClientCertificate is the certificate the operator presents to the
// pods when they ask clients for one (spec.tlsClientAuth). The server's CA
// signs it, and its CN is _operator, the operator's ACL user, so with
// userFrom: CN the certificate alone logs it in.
func OperatorClientCertificate(valkey *hyperv1.Valkey) *certv1.Certificate {
	return &certv1.Certificate{
		ObjectMeta: metav1.ObjectMeta{
			Name:      OperatorClientCertificateName(valkey),
			Namespace: valkey.Namespace,
			Labels:    Labels(valkey),
		},
		Spec: certv1.CertificateSpec{
			CommonName: OperatorUser,
			SecretName: OperatorClientCertificateName(valkey),
			IssuerRef:  ServerIssuerRef(valkey),
			Usages:     []certv1.KeyUsage{certv1.UsageDigitalSignature, certv1.UsageKeyEncipherment, certv1.UsageClientAuth},
		},
	}
}

// OperatorClientCertificateName names the operator's client certificate and
// its Secret.
func OperatorClientCertificateName(valkey *hyperv1.Valkey) string {
	return valkey.Name + "-operator-client"
}

// ProxyCertificate is the certificate the Envoy proxy serves.
func ProxyCertificate(valkey *hyperv1.Valkey) *certv1.Certificate {
	cert := &certv1.Certificate{
		ObjectMeta: metav1.ObjectMeta{
			Name:      valkey.Name + "-proxy",
			Namespace: valkey.Namespace,
			Labels:    Labels(valkey),
		},
		Spec: certv1.CertificateSpec{
			SecretName: valkey.Name + "-proxy-tls",
			IssuerRef:  proxyIssuerRef(valkey),
			CommonName: valkey.Name + "-proxy",
			DNSNames: []string{
				valkey.Name + "-proxy",
				valkey.Name + "-proxy." + valkey.Namespace,
				valkey.Name + "-proxy." + valkey.Namespace + ".svc",
				valkey.Name + "-proxy." + valkey.Namespace + ".svc." + ClusterDomain(valkey),
			},
		},
	}
	// proxy is optional: externalAccess {enabled, type: Proxy} alone is valid.
	if p := valkey.Spec.ExternalAccess.Proxy; p != nil && p.Hostname != "" {
		cert.Spec.DNSNames = append(cert.Spec.DNSNames, p.Hostname)
	}
	return cert
}

// ToIssuerReference converts the API's issuerRef to cert-manager's.
func ToIssuerReference(ref *hyperv1.IssuerRef) cmetav1.IssuerReference {
	return cmetav1.IssuerReference{Name: ref.Name, Kind: ref.Kind, Group: ref.Group}
}

// ServerIssuerRef is the issuer of the server certificate: spec.issuerRef,
// or the deprecated certIssuer and certIssuerType.
//
//nolint:staticcheck // SA1019: the deprecated issuer fields still work.
func ServerIssuerRef(valkey *hyperv1.Valkey) cmetav1.IssuerReference {
	if valkey.Spec.IssuerRef != nil {
		return ToIssuerReference(valkey.Spec.IssuerRef)
	}
	return cmetav1.IssuerReference{Name: valkey.Spec.CertIssuer, Kind: valkey.Spec.CertIssuerType}
}

// proxyIssuerRef is the issuer of the external access certificate. The
// external access settings win; without them it falls back to the server
// certificate's issuer. The deprecated fields resolve as they always have,
// name and kind separately.
//
//nolint:staticcheck // SA1019: the deprecated issuer fields still work.
func proxyIssuerRef(valkey *hyperv1.Valkey) cmetav1.IssuerReference {
	ea := valkey.Spec.ExternalAccess
	if ea != nil && ea.IssuerRef != nil {
		return ToIssuerReference(ea.IssuerRef)
	}
	if valkey.Spec.IssuerRef != nil && (ea == nil || ea.CertIssuer == "") {
		return ToIssuerReference(valkey.Spec.IssuerRef)
	}
	ref := cmetav1.IssuerReference{}
	if ea != nil {
		ref.Name = ea.CertIssuer
		ref.Kind = ea.CertIssuerType
	}
	if ref.Kind == "" {
		ref.Kind = valkey.Spec.CertIssuerType
	}
	if ref.Name == "" {
		ref.Name = valkey.Spec.CertIssuer
	}
	return ref
}
