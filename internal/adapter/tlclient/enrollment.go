package tlclient

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// EnrollProducer registers the public key for this process. Never reuse a
// conflicting enrollment or follow a redirect with the admin credential.
func (c *Client) EnrollProducer(ctx context.Context, raID, keyID string, pub crypto.PublicKey) error {
	key, ok := pub.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return errors.New("producer enrollment requires an ES256 key")
	}
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	body, err := json.Marshal(map[string]any{
		"key_id": keyID, "ra_id": raID, "algorithm": "ES256",
		"public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		"valid_from":     now.Add(-time.Minute), "expires_at": now.AddDate(1, 0, 0),
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/internal/v1/producer-keys", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("Content-Type", "application/json")
	client := *c.http
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("TL producer enrollment returned HTTP %d", resp.StatusCode)
	}
	var ack struct {
		KeyID       string `json:"key_id"`
		RaID        string `json:"ra_id"`
		Fingerprint string `json:"fingerprint"`
		Status      string `json:"status"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&ack); err != nil {
		return fmt.Errorf("decode TL producer enrollment: %w", err)
	}
	if ack.Status != "active" || ack.KeyID != keyID || (ack.RaID != "" && ack.RaID != raID) ||
		ack.Fingerprint != fmt.Sprintf("SHA256:%x", sha256.Sum256(der)) {
		return errors.New("TL did not confirm the active producer key")
	}
	return nil
}
