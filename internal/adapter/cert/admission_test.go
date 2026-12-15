package cert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	anscrypto "github.com/agentnameservice/ans/internal/crypto"
	"github.com/agentnameservice/ans/internal/port"
)

func TestPrivateIdentityAdmissionAndRevocation(t *testing.T) {
	ctx := t.Context()
	ca, err := NewSelfCA(t.TempDir(), "identity", 365)
	require.NoError(t, err)
	name := "ans://agent.example.com"
	extra, _ := url.Parse("spiffe://other.example.com/workload")
	csr := buildCSR(t, "another.example.com", extra, []string{"agent.example.com", "other.example.com"})
	issued, err := ca.IssueIdentityCertificate(ctx, csr, name)
	require.NoError(t, err)
	leaf, err := anscrypto.ParseCertificatePEM(issued.CertPEM)
	require.NoError(t, err)
	require.Equal(t, []string{"agent.example.com"}, leaf.DNSNames)
	require.Equal(t, "agent.example.com", leaf.Subject.CommonName)
	require.Len(t, leaf.URIs, 1)
	require.Equal(t, name, leaf.URIs[0].String())
	_, err = NewX509Validator().ValidateIdentityCertificate(ctx, issued.CertPEM, issued.ChainPEM, name)
	require.ErrorIs(t, err, anscrypto.ErrChainInvalid)
	v := NewX509Validator(WithIdentityCA(ca))
	valid, err := v.ValidateIdentityCertificate(ctx, issued.CertPEM, issued.ChainPEM, name)
	require.NoError(t, err)
	require.NoError(t, anscrypto.CheckIssuedKey(csr, valid.PublicKeyHash))
	require.Error(t, anscrypto.CheckIssuedKey(buildCSR(t, "", nil, leaf.DNSNames), valid.PublicKeyHash))
	_, err = v.ValidateServerCertificate(ctx, issued.CertPEM, issued.ChainPEM, "agent.example.com")
	require.Error(t, err)
	require.NoError(t, ca.RevokeCertificate(ctx, port.RevokeCertificateRequest{SerialNumber: issued.SerialNumber}))
	_, err = v.ValidateIdentityCertificate(ctx, issued.CertPEM, issued.ChainPEM, name)
	require.ErrorContains(t, err, "revoked")
}

func TestExternalIdentityAdmission(t *testing.T) {
	ctx := t.Context()
	now := time.Now()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "External CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
	require.NoError(t, err)
	root, err = x509.ParseCertificate(der)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(root)
	v := NewX509Validator(WithTrustedRoots(pool))
	identity := "ans://v1.0.0.agent.example.com"
	leaf := x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "agent.example.com"},
		DNSNames: []string{"*.example.com", "additional.test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	sign := func(c x509.Certificate) string {
		raw, err := x509.CreateCertificate(rand.Reader, &c, root, &key.PublicKey, rootKey)
		require.NoError(t, err)
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}))
	}
	server := sign(leaf)
	valid, err := v.ValidateIdentityCertificate(ctx, server, "", identity)
	require.NoError(t, err)
	require.Equal(t, "unknown", valid.IssuerRevocationStatus)
	_, err = v.ValidateServerCertificate(ctx, server, "", "agent.example.com")
	require.NoError(t, err)
	for _, host := range []string{"api.agent.example.com", "example.com"} {
		_, err = v.ValidateIdentityCertificate(ctx, server, "", "ans://"+host)
		require.ErrorIs(t, err, anscrypto.ErrFQDNMismatch)
	}
	match, _ := url.Parse("ANS://V1.0.0.AGENT.EXAMPLE.COM")
	spiffe, _ := url.Parse("spiffe://example.com/workload")
	leaf.URIs = []*url.URL{spiffe, match}
	_, err = v.ValidateIdentityCertificate(ctx, sign(leaf), "", identity)
	require.NoError(t, err)
	for label, modify := range map[string]func(*x509.Certificate){
		"CN-only":       func(c *x509.Certificate) { c.DNSNames = nil },
		"CA":            func(c *x509.Certificate) { c.IsCA = true },
		"key-usage":     func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyEncipherment },
		"wrong-purpose": func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection} },
		"second-ANS": func(c *x509.Certificate) {
			conflict, _ := url.Parse("ans://agent.example.com")
			c.URIs = append(c.URIs, conflict)
		},
		"expired": func(c *x509.Certificate) { c.NotAfter = now.Add(-time.Minute) },
	} {
		candidate := leaf
		modify(&candidate)
		_, err = v.ValidateIdentityCertificate(ctx, sign(candidate), "", identity)
		require.Error(t, err, label)
	}
	list := &x509.RevocationList{Number: big.NewInt(3), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)}
	for _, revoked := range []bool{false, true} {
		if revoked {
			list.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: leaf.SerialNumber, RevocationTime: now.Add(-time.Hour)}}
		}
		data, err := x509.CreateRevocationList(rand.Reader, list, root, rootKey)
		require.NoError(t, err)
		crl, err := x509.ParseRevocationList(data)
		require.NoError(t, err)
		checker := NewX509Validator(WithTrustedRoots(pool), WithRevocationLists([]*x509.RevocationList{crl}))
		checked, err := checker.ValidateIdentityCertificate(ctx, server, "", identity)
		if revoked {
			require.ErrorContains(t, err, "revoked")
		} else {
			require.NoError(t, err)
			require.Equal(t, "good", checked.IssuerRevocationStatus)
		}
	}
}
