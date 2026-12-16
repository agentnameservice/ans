package handler_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"testing"
	"time"
)

// wildcardLeaf builds the certificate shape a static-hosting provider
// serves for every site under one apex: CN=apex, SANs {apex, *.apex}.
func wildcardLeaf(t *testing.T, apex string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: apex},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{apex, "*." + apex},
		BasicConstraintsValid: true,
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func (f *handlerFixture) registerBYOC(t *testing.T, owner, host, leafPEM string) (int, []byte) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"agentDisplayName": "Wildcard BYOC",
		"version":          "1.0.0",
		"agentHost":        host,
		"endpoints": []map[string]any{
			{"agentUrl": "https://" + host + "/mcp", "protocol": "MCP", "transports": []string{"SSE"}},
		},
		"identityCsrPEM":            newTestCSR(t, "ans://v1.0.0."+host),
		"serverCertificatePEM":      leafPEM,
		"serverCertificateChainPEM": leafPEM,
	})
	rec := f.request(t, http.MethodPost, "/v2/ans/agents", bytes.NewReader(body), f.asOwner(owner))
	return rec.Code, rec.Body.Bytes()
}

// TestRegister_BYOC_WildcardServerCertificate drives the real V2
// registration handler: a BYOC certificate whose only matching DNS-ID is
// *.youko.dev is accepted for yan.youko.dev (RFC 9525 §6.3), and is
// rejected for a name two labels below the wildcard.
func TestRegister_BYOC_WildcardServerCertificate(t *testing.T) {
	t.Parallel()
	fx := newHandlerFixture(t)
	leaf := wildcardLeaf(t, "youko.dev")

	if code, body := fx.registerBYOC(t, "alice", "yan.youko.dev", leaf); code != http.StatusAccepted {
		t.Fatalf("yan.youko.dev under *.youko.dev: want 202, got %d %s", code, body)
	}
	if code, body := fx.registerBYOC(t, "alice", "a.b.youko.dev", leaf); code != http.StatusUnprocessableEntity {
		t.Fatalf("a.b.youko.dev under *.youko.dev: want 422, got %d %s", code, body)
	}
}

// TestSubmitRenewal_BYOC_WildcardServerCertificate drives the real V2
// renewal handler: an ACTIVE agent moves to the wildcard certificate its
// host actually serves.
func TestSubmitRenewal_BYOC_WildcardServerCertificate(t *testing.T) {
	t.Parallel()
	fx := newHandlerFixture(t)
	agentID := fx.registerAgent(t, "alice", "yan.youko.dev", "1.0.0")
	fx.activateAgent(t, "alice", agentID)

	leaf := wildcardLeaf(t, "youko.dev")
	body, _ := json.Marshal(map[string]any{
		"serverCertificatePEM":      leaf,
		"serverCertificateChainPEM": leaf,
	})
	rec := fx.request(t, http.MethodPost,
		"/v2/ans/agents/"+agentID+"/certificates/server/renewal",
		bytes.NewReader(body), fx.asOwner("alice"))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("wildcard BYOC renewal: want 202, got %d %s", rec.Code, rec.Body)
	}
	var resp struct {
		RenewalType string `json:"renewalType"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.RenewalType != "SERVER_BYOC" {
		t.Errorf("renewalType: got %q want SERVER_BYOC", resp.RenewalType)
	}
}
