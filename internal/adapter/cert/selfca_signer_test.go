package cert

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// countingSigner is an in-memory crypto.Signer that counts its Sign
// calls, standing in for a KMS-held key the way the tests for the
// external root signer are specified: the CA must sign the root once
// at creation, never write a key file, and never re-sign on reload.
type countingSigner struct {
	priv *ecdsa.PrivateKey

	mu    sync.Mutex
	signs int
}

func newCountingSigner(t *testing.T) *countingSigner {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &countingSigner{priv: priv}
}

func (s *countingSigner) Public() crypto.PublicKey { return s.priv.Public() }

func (s *countingSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.mu.Lock()
	s.signs++
	s.mu.Unlock()
	return s.priv.Sign(r, digest, opts)
}

func (s *countingSigner) signCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.signs
}

// TestSelfCA_RootSigner_CreatesRootWithoutKeyFile — first start with
// an external signer creates the self-signed root with that signer
// and writes only root.crt; no private key ever touches disk.
func TestSelfCA_RootSigner_CreatesRootWithoutKeyFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	signer := newCountingSigner(t)

	ca, err := NewSelfCA(dir, "KMS Org", 365, WithRootSigner(signer))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "root.key")); !os.IsNotExist(err) {
		t.Errorf("root.key must not exist with an external signer (stat err: %v)", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "root.crt")); err != nil {
		t.Errorf("root.crt must exist: %v", err)
	}
	if signer.signCount() == 0 {
		t.Error("expected the signer to sign the root at creation")
	}

	rootPEM, err := ca.GetCACertificate(context.Background())
	if err != nil {
		t.Fatalf("get ca: %v", err)
	}
	block, _ := pem.Decode([]byte(rootPEM))
	if block == nil {
		t.Fatal("root PEM did not decode")
	}
	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse root: %v", err)
	}
	rootPub, ok := root.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatal("root public key is not ECDSA")
	}
	if !rootPub.Equal(signer.Public()) {
		t.Error("root cert does not carry the signer's public key")
	}
	if !root.IsCA {
		t.Error("root cert is not a CA cert")
	}
}

// TestSelfCA_RootSigner_IssuedCertChainsToRoot — an identity
// certificate issued by a signer-backed CA verifies against the
// KMS-held root.
func TestSelfCA_RootSigner_IssuedCertChainsToRoot(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	signer := newCountingSigner(t)
	ca, err := NewSelfCA(dir, "KMS Org", 365, WithRootSigner(signer))
	if err != nil {
		t.Fatalf("new: %v", err)
	}

	ansURI, _ := url.Parse("ans://v1.0.0.agent.example.com")
	csrPEM := buildCSR(t, "ignored", ansURI, nil)
	issued, err := ca.IssueIdentityCertificate(context.Background(), csrPEM, ansURI.String())
	if err != nil {
		t.Fatalf("issue: %v", err)
	}

	leafBlock, _ := pem.Decode([]byte(issued.CertPEM))
	if leafBlock == nil {
		t.Fatal("leaf PEM did not decode")
	}
	leaf, err := x509.ParseCertificate(leafBlock.Bytes)
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	rootBlock, _ := pem.Decode([]byte(issued.ChainPEM))
	if rootBlock == nil {
		t.Fatal("chain PEM did not decode")
	}
	root, err := x509.ParseCertificate(rootBlock.Bytes)
	if err != nil {
		t.Fatalf("parse root: %v", err)
	}
	if err := leaf.CheckSignatureFrom(root); err != nil {
		t.Errorf("leaf does not chain to the signer-held root: %v", err)
	}
	if leaf.Issuer.String() != root.Subject.String() {
		t.Errorf("leaf issuer %q != root subject %q", leaf.Issuer, root.Subject)
	}
}

// TestSelfCA_RootSigner_ReloadReusesRootCertWithoutResigning — a
// later start loads root.crt and reuses it: the signer is not asked
// to sign again and the root is unchanged.
func TestSelfCA_RootSigner_ReloadReusesRootCertWithoutResigning(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	signer := newCountingSigner(t)

	first, err := NewSelfCA(dir, "KMS Org", 365, WithRootSigner(signer))
	if err != nil {
		t.Fatalf("first new: %v", err)
	}
	firstPEM, err := first.GetCACertificate(context.Background())
	if err != nil {
		t.Fatalf("first get ca: %v", err)
	}
	signsAfterCreate := signer.signCount()

	second, err := NewSelfCA(dir, "KMS Org", 365, WithRootSigner(signer))
	if err != nil {
		t.Fatalf("second new: %v", err)
	}
	if got := signer.signCount(); got != signsAfterCreate {
		t.Errorf("reload re-signed: sign calls went %d -> %d", signsAfterCreate, got)
	}
	secondPEM, err := second.GetCACertificate(context.Background())
	if err != nil {
		t.Fatalf("second get ca: %v", err)
	}
	if secondPEM != firstPEM {
		t.Error("reload produced a different root cert")
	}
}

// TestSelfCA_RootSigner_RefusesFileBackedRoot — a data dir that
// already holds a file-backed root.key refuses startup with an
// external signer: changing the root stays an explicit decision.
func TestSelfCA_RootSigner_RefusesFileBackedRoot(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if _, err := NewSelfCA(dir, "org", 365); err != nil {
		t.Fatalf("create file-backed root: %v", err)
	}
	signer := newCountingSigner(t)
	if _, err := NewSelfCA(dir, "org", 365, WithRootSigner(signer)); err == nil {
		t.Error("expected refusal when root.key exists and a root signer is configured")
	}
}

// TestSelfCA_RootSigner_RefusesDifferentKey — root.crt issued for a
// different key than the configured signer's refuses startup.
func TestSelfCA_RootSigner_RefusesDifferentKey(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if _, err := NewSelfCA(dir, "org", 365, WithRootSigner(newCountingSigner(t))); err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := NewSelfCA(dir, "org", 365, WithRootSigner(newCountingSigner(t))); err == nil {
		t.Error("expected refusal when root.crt is for a different key")
	}
}

// TestSelfCA_RootSigner_RefusesCorruptRootCert — a root.crt that
// does not parse refuses startup instead of being replaced.
func TestSelfCA_RootSigner_RefusesCorruptRootCert(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeRootPEM(t, dir, "root.crt", "CERTIFICATE", []byte{0x00, 0x01, 0x02})
	if _, err := NewSelfCA(dir, "org", 365, WithRootSigner(newCountingSigner(t))); err == nil {
		t.Error("expected refusal when root.crt is corrupt")
	}
}

// TestSelfCA_RootSigner_RejectsNonP256 — the root signer must be
// ECDSA P-256; other key types refuse construction.
func TestSelfCA_RootSigner_RejectsNonP256(t *testing.T) {
	t.Parallel()
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewSelfCA(t.TempDir(), "org", 365, WithRootSigner(p384)); err == nil {
		t.Error("expected refusal for a P-384 root signer")
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewSelfCA(t.TempDir(), "org", 365, WithRootSigner(rsaKey)); err == nil {
		t.Error("expected refusal for an RSA root signer")
	}
}
