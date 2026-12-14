package handler_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"

	sqlitetl "github.com/agentnameservice/ans/internal/adapter/store/sqlitetl"
	anscrypto "github.com/agentnameservice/ans/internal/crypto"
	"github.com/agentnameservice/ans/internal/tl/handler"
	"github.com/agentnameservice/ans/internal/tl/service"
)

const pemTestOrigin = "ans-test"

type pemTestSignature struct {
	KeyHash       string `json:"keyHash"`
	RawSignature  string `json:"rawSignature"`
	SignatureType string `json:"signatureType"`
	SignerName    string `json:"signerName"`
}

type pemTestCheckpoint struct {
	CheckpointText string             `json:"checkpointText"`
	LogSize        uint64             `json:"logSize"`
	PublicKeyPem   string             `json:"publicKeyPem"`
	Signatures     []pemTestSignature `json:"signatures"`
}

// After a key change from A to B, a checkpoint signed by A reports A's
// key in publicKeyPem on both checkpoint routes, and every primary
// signature verifies against the PEM returned with it.
func TestGetCheckpoint_PublicKeyPemIsThePrimarySigner(t *testing.T) {
	ctx := context.Background()
	db, err := sqlitetl.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	cps := sqlitetl.NewCheckpointStore(db)

	a, b := newPEMTestKey(t), newPEMTestKey(t)
	storePEMTestCheckpoint(t, cps, 1, a)

	svc := service.NewCheckpointService(cps).
		WithVerifiers(&b.PublicKey).
		WithVerificationKeys(map[string]*ecdsa.PublicKey{
			keyHash(t, &a.PublicKey): &a.PublicKey,
			keyHash(t, &b.PublicKey): &b.PublicKey,
		})
	r := chi.NewRouter()
	handler.NewHandlers(nil, nil, nil, nil, nil, svc, nil, nil).Mount(r, t.TempDir())

	// The latest stored checkpoint is still A's while B signs.
	var latest pemTestCheckpoint
	getCheckpointJSON(t, r, "/v1/log/checkpoint", &latest)
	verifyPrimaryWithReturnedPEM(t, latest, &a.PublicKey)

	storePEMTestCheckpoint(t, cps, 2, b)
	var history struct {
		Checkpoints []pemTestCheckpoint `json:"checkpoints"`
	}
	getCheckpointJSON(t, r, "/v1/log/checkpoint/history?order=ASC", &history)
	if len(history.Checkpoints) != 2 {
		t.Fatalf("history: %d checkpoints, want 2", len(history.Checkpoints))
	}
	verifyPrimaryWithReturnedPEM(t, history.Checkpoints[0], &a.PublicKey)
	verifyPrimaryWithReturnedPEM(t, history.Checkpoints[1], &b.PublicKey)
}

// verifyPrimaryWithReturnedPEM decodes publicKeyPem, checks that it is
// want, and verifies the primary signature against it without relying
// on the response's valid flag.
func verifyPrimaryWithReturnedPEM(t *testing.T, cp pemTestCheckpoint, want *ecdsa.PublicKey) {
	t.Helper()
	pemBytes, err := base64.StdEncoding.DecodeString(cp.PublicKeyPem)
	if err != nil {
		t.Fatalf("tree size %d: publicKeyPem base64: %v", cp.LogSize, err)
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		t.Fatalf("tree size %d: publicKeyPem is not PEM: %q", cp.LogSize, pemBytes)
		return
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatalf("tree size %d: publicKeyPem SPKI: %v", cp.LogSize, err)
	}
	pub, ok := parsed.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(want) {
		t.Fatalf("tree size %d: publicKeyPem is not the key that signed the checkpoint", cp.LogSize)
	}

	for _, sig := range cp.Signatures {
		if sig.SignatureType != "c2sp" || sig.SignerName != pemTestOrigin {
			continue
		}
		blob, err := base64.StdEncoding.DecodeString(sig.RawSignature)
		if err != nil || len(blob) < 4 {
			t.Fatalf("tree size %d: rawSignature: %v", cp.LogSize, err)
		}
		digest := sha256.Sum256([]byte(cp.CheckpointText))
		if !ecdsa.VerifyASN1(pub, digest[:], blob[4:]) {
			t.Fatalf("tree size %d: primary signature does not verify with publicKeyPem", cp.LogSize)
		}
		return
	}
	t.Fatalf("tree size %d: no primary signature", cp.LogSize)
}

func newPEMTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func keyHash(t *testing.T, pub *ecdsa.PublicKey) string {
	t.Helper()
	h, err := anscrypto.SPKIKeyIDHex4(pub)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// storePEMTestCheckpoint stores a checkpoint for treeSize signed by key
// the way the TL's primary C2SP signer writes it.
func storePEMTestCheckpoint(t *testing.T, cps *sqlitetl.CheckpointStore, treeSize uint64, key *ecdsa.PrivateKey) {
	t.Helper()
	root := sha256.Sum256([]byte(fmt.Sprintf("root-%d", treeSize)))
	body := fmt.Sprintf("%s\n%d\n%s\n", pemTestOrigin, treeSize, base64.StdEncoding.EncodeToString(root[:]))
	digest := sha256.Sum256([]byte(body))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	kh, err := anscrypto.SPKIKeyHash4(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	blob := append(append([]byte{}, kh...), sig...)
	note := body + "\n— " + pemTestOrigin + " " + base64.StdEncoding.EncodeToString(blob) + "\n"
	if err := cps.Store(context.Background(), treeSize, root[:], []byte(note), pemTestOrigin); err != nil {
		t.Fatal(err)
	}
}

func getCheckpointJSON(t *testing.T, r http.Handler, path string, out any) {
	t.Helper()
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s: status %d; body=%s", path, rec.Code, rec.Body)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
		t.Fatalf("GET %s: decode: %v", path, err)
	}
}
