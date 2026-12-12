package controller

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func testCA(t *testing.T, cn string) (*x509.Certificate, *ecdsa.PrivateKey, string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func testLeaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, usage x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "_operator"},
		ExtKeyUsage: []x509.ExtKeyUsage{usage}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestVerifyClientCertificate: a client certificate left over from another CA
// of the same name must be told apart from one the nodes accept.
func TestVerifyClientCertificate(t *testing.T) {
	ca, caKey, caPEM := testCA(t, "e2e-tls-ca")
	_, _, otherPEM := testCA(t, "e2e-tls-ca") // same name, another key
	if err := verifyClientCertificate(testLeaf(t, ca, caKey, x509.ExtKeyUsageClientAuth), caPEM); err != nil {
		t.Fatalf("a valid client certificate was refused: %v", err)
	}
	if err := verifyClientCertificate(testLeaf(t, ca, caKey, x509.ExtKeyUsageClientAuth), otherPEM); err == nil {
		t.Fatal("a certificate from another CA was accepted")
	}
	if err := verifyClientCertificate(testLeaf(t, ca, caKey, x509.ExtKeyUsageServerAuth), caPEM); err == nil {
		t.Fatal("a server-only certificate was accepted as a client certificate")
	}
	if err := verifyClientCertificate(testLeaf(t, ca, caKey, x509.ExtKeyUsageClientAuth), ""); err == nil {
		t.Fatal("verified without a CA")
	}
}
