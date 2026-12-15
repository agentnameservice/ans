// Command ans-verify is an offline verifier for SCITT COSE receipts
// served by the ANS Transparency Log. It mirrors the reference's
// `cmd/ans-verify` binary so third-party tooling written against the
// reference works unchanged against ans-tl.
//
// Typical use:
//
//	ans-verify -url http://localhost:18081 -agent <agentId>
//
// The agent can also be named by its FQDN, which is resolved through
// the `_ans-badge.<fqdn>` TXT record the RA provisions:
//
//	ans-verify -url https://tl.example.com -fqdn agent.example.com
//	ans-verify -url https://tl.example.com -ans-name ans://agent.example.com
//
// Both DNS modes use the configured log and bind the verified event
// to the exact ID, host and version selected by the badge.
//
// With either invocation the tool:
//
//  1. Fetches the TL's verification keys from /root-keys
//     in the sumdb-note verification format.
//  2. Fetches the receipt from /v1/agents/{agentId}/receipt as
//     raw CBOR.
//  3. Parses the COSE_Sign1 structure, decodes the protected header
//     (algorithm, kid, VDS, CWT issuer/iat), and extracts the
//     inclusion proof from the unprotected header (label 396 →
//     {treeSize, leafIndex, path, rootHash}).
//  4. Walks the proof from the leaf hash (RFC 6962:
//     SHA-256(0x00 || event_bytes)) to the stored root.
//  5. Verifies the ES256 signature against one of the fetched
//     verification keys.
//  6. Binds any returned status token to the receipt and displays
//     the current badge and inclusion proof.
//  7. For every metadata hash the leaf attests, fetches the
//     descriptor at the URL the attested SVCB row carries (key65400)
//     and compares its SHA-256 with the attested value. A mismatch
//     fails verification: the registration asserts something that
//     is not true. An unreachable descriptor is reported only.
//     Disable with -check-metadata=false.
//
// If -pubkey <path> is given, the tool loads that PEM public key
// instead of fetching /root-keys.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/agentnameservice/ans/internal/domain"
	"github.com/agentnameservice/ans/internal/tl/receipt"
)

func main() {
	// Subcommand dispatch: `ans-verify list ...` enumerates agents
	// under a provider via tile-walk. Any other first-arg form falls
	// through to the original single-agent verify path so existing
	// invocations (`ans-verify <uuid>` or `ans-verify -agent <uuid>`)
	// keep working unchanged.
	if len(os.Args) > 1 && os.Args[1] == "list" {
		listMain(os.Args[2:])
		return
	}

	var (
		baseURL         string
		agentID         string
		fqdn            string
		ansName         domain.AnsName
		dnsServer       string
		dnsTimeout      time.Duration
		pubKeyPEM       string
		verbose         bool
		checkMetadata   bool
		metadataTimeout time.Duration
	)

	flag.StringVar(&baseURL, "url", "http://localhost:18081",
		"Base URL of the trusted transparency log")
	flag.StringVar(&agentID, "agent", "",
		"Agent ID (UUID) to verify")
	flag.StringVar(&fqdn, "fqdn", "",
		"Agent FQDN to verify; resolves _ans-badge.<fqdn> for the agent ID (alternative to -agent)")
	flag.Func("ans-name", "Exact ANS name to locate by DNS, e.g. ans://agent.example.com or ans://v1.0.0.agent.example.com", func(raw string) error {
		var err error
		ansName, err = domain.ParseAnsName(raw)
		return err
	})
	flag.StringVar(&dnsServer, "dns", "",
		"Resolver host:port for the badge lookup (default: system resolver)")
	flag.DurationVar(&dnsTimeout, "dns-timeout", 5*time.Second,
		"Timeout for the badge lookup")
	flag.StringVar(&pubKeyPEM, "pubkey", "",
		"Path to a PEM public key file (optional; default fetches /root-keys)")
	flag.BoolVar(&verbose, "v", false,
		"Verbose output (show raw event JSON)")
	flag.BoolVar(&checkMetadata, "check-metadata", true,
		"Fetch each attested metadata descriptor and verify its hash (step 7)")
	flag.DurationVar(&metadataTimeout, "metadata-timeout", 15*time.Second,
		"Per-request timeout for step 7 descriptor fetches")
	flag.Parse()

	if flag.NArg() == 1 && agentID == "" {
		agentID = flag.Arg(0)
	} else if flag.NArg() != 0 {
		fatalf("expected a single agent ID")
	}
	baseURL = strings.TrimRight(baseURL, "/")
	fmt.Println("=== ANS SCITT Receipt Verifier ===")
	if fqdn == "" && ansName.IsZero() && agentID == "" {
		fmt.Fprintln(os.Stderr, "usage: ans-verify [flags] <agent-id> | -fqdn <fqdn> | -ans-name <name>")
		flag.PrintDefaults()
		os.Exit(1)
	}
	if !ansName.IsZero() {
		if fqdn != "" {
			fatalf("choose either -fqdn or -ans-name")
		}
		fqdn = ansName.FQDN()
	}
	locator := badge{AgentID: agentID}
	if fqdn != "" {
		if agentID != "" {
			fatalf("choose either an agent ID or a name")
		}
		q := badgeQuery{FQDN: fqdn, Exact: ansName, LogURL: baseURL}
		locator = q.lookup(dnsServer, dnsTimeout)
		agentID = locator.AgentID
	}
	fmt.Printf("TL Base URL: %s\n", baseURL)
	fmt.Printf("Agent ID:    %s\n", agentID)
	fmt.Println()

	// --- Step 1: Acquire verification keys --------------------------
	fmt.Println("── Step 1: Load verification keys ──")
	var keys []*ecdsa.PublicKey
	var keysByHash map[string]*ecdsa.PublicKey
	if pubKeyPEM != "" {
		k, err := loadPublicKeyFromFile(pubKeyPEM)
		if err != nil {
			fatalf("load %s: %v", pubKeyPEM, err)
		}
		keys = []*ecdsa.PublicKey{k}
		fmt.Printf("  ✓ Loaded 1 key from %s\n", pubKeyPEM)
	} else {
		got, byHash, err := fetchRootKeys(baseURL)
		if err != nil {
			fatalf("fetch root-keys: %v", err)
		}
		keys = got
		keysByHash = byHash
		fmt.Printf("  ✓ Fetched %d verification key(s) from %s/root-keys\n",
			len(keys), baseURL)
	}
	fmt.Println()

	// --- Step 2: Fetch the receipt ---------------------------------
	fmt.Println("── Step 2: Fetch SCITT receipt ──")
	receiptBytes, contentType, err := fetchBinary(context.Background(), baseURL+"/v1/agents/"+agentID+"/receipt")
	if err != nil {
		fatalf("fetch receipt: %v", err)
	}
	fmt.Printf("  ✓ %d bytes (Content-Type: %s)\n", len(receiptBytes), contentType)
	if len(receiptBytes) > 0 && receiptBytes[0] != 0xd2 {
		fmt.Printf("  ⚠ First byte 0x%02x (want 0xd2 for CBOR tag 18 COSE_Sign1)\n", receiptBytes[0])
	}
	fmt.Println()

	// --- Step 3: Decode + display ---------------------------------
	fmt.Println("── Step 3: Decode COSE_Sign1 + inclusion proof ──")
	printReceiptSummary(receiptBytes, verbose)
	fmt.Println()

	// --- Step 4: Cryptographic verification ------------------------
	fmt.Println("── Step 4: Cryptographic verification ──")
	verifyReceiptStep(receiptBytes, keys, keysByHash)
	payload, err := receipt.ExtractPayload(receiptBytes)
	if err != nil {
		fatalf("extract signed event: %v", err)
	}
	signed, err := locator.bind(fqdn, payload)
	if err != nil {
		fatalf("%v", err)
	}
	fmt.Printf("  ✓ signed registration matches %s (%s)\n\n", signed.AnsName, signed.AgentID)

	fmt.Println("── Step 5: Status token ──")
	statusBytes, statusCT, err := fetchBinary(context.Background(), baseURL+badgeAgentsPath+agentID+"/status-token")
	if err != nil {
		// Historical receipts remain verifiable after token issuance ends.
		fmt.Printf("  ⚠ %v\n", err)
	} else {
		fmt.Printf("  ✓ %d bytes (Content-Type: %s)\n", len(statusBytes), statusCT)
		if err := verifyStatusToken(statusBytes, keys, keysByHash, signed); err != nil {
			fatalf("status token: %v", err)
		}
	}
	fmt.Println()

	// --- Step 6: Cross-check against badge ---------------------------
	fmt.Println("── Step 6: Cross-check against badge ──")
	if err := locator.compareBadge(context.Background(), baseURL, fqdn, receiptBytes); err != nil {
		if fqdn != "" {
			fatalf("%v", err)
		}
		fmt.Printf("  ⚠ %v\n", err)
	}
	fmt.Println()

	// --- Step 7: Attested metadata hashes ---------------------------
	fmt.Println("── Step 7: Attested metadata hashes ──")
	if runMetadataStep(context.Background(), receiptBytes, checkMetadata, metadataTimeout) {
		fatalf("metadata hash mismatch: the leaf attests a hash the served descriptor does not have")
	}
}

// Try the key identified by the receipt first, then the remaining trusted keys.
func verifyReceiptStep(
	receiptBytes []byte,
	keys []*ecdsa.PublicKey,
	keysByHash map[string]*ecdsa.PublicKey,
) {
	if len(keys) == 0 {
		fatalf("no trusted verification keys")
	}
	if kidVerified(receiptBytes, keysByHash) {
		return
	}
	for i, k := range keys {
		if err := receipt.Verify(receiptBytes, k); err == nil {
			fmt.Printf("  ✓ VERIFIED (key %d/%d)\n", i+1, len(keys))
			return
		}
	}
	fatalf("no key verified the receipt (tried %d)", len(keys))
}

// kidVerified takes the COSE `kid` from the receipt's protected
// header (4 bytes of SHA-256(SPKI-DER)) and looks it up in the
// hash-indexed map the /root-keys response provided. Returns true
// only on a successful direct-key verification.
func kidVerified(receiptBytes []byte, keysByHash map[string]*ecdsa.PublicKey) bool {
	if keysByHash == nil {
		return false
	}
	kid := kidFromReceipt(receiptBytes)
	if kid == "" {
		return false
	}
	k, ok := keysByHash[kid]
	if !ok {
		return false
	}
	if err := receipt.Verify(receiptBytes, k); err != nil {
		fmt.Printf("  ⚠ kid %s matched a key but verification failed: %v\n", kid, err)
		return false
	}
	fmt.Printf("  ✓ VERIFIED (kid %s matched key directly)\n", kid)
	return true
}

// The receipt and token may use different keys from the same trusted log.
// Both artifacts must identify the same registration, including its version.
func verifyStatusToken(tokenBytes []byte, keys []*ecdsa.PublicKey, keysByHash map[string]*ecdsa.PublicKey, signed agentIdentity) error {
	var payload *receipt.StatusTokenPayload
	if key := keysByHash[kidFromReceipt(tokenBytes)]; key != nil {
		payload, _ = receipt.VerifyStatusToken(tokenBytes, key)
	}
	for _, key := range keys {
		if payload != nil {
			break
		}
		payload, _ = receipt.VerifyStatusToken(tokenBytes, key)
	}
	if payload == nil {
		return errors.New("no trusted key verified the signature")
	}
	if payload.AgentID != signed.AgentID || signed.AnsName == "" || !strings.EqualFold(payload.ANSName, signed.AnsName) {
		return fmt.Errorf("registration %s (%s) differs from receipt %s (%s)", payload.ANSName, payload.AgentID, signed.AnsName, signed.AgentID)
	}
	if now := time.Now().Unix(); now < payload.IAT || now >= payload.EXP {
		return errors.New("token is outside its validity interval")
	}
	fmt.Println("  ✓ VERIFIED (same registration as receipt)")
	fmt.Printf("    agentId:   %s\n", payload.AgentID)
	fmt.Printf("    status:    %s\n", payload.Status)
	fmt.Printf("    ansName:   %s\n", payload.ANSName)
	fmt.Printf("    iat:       %s\n", time.Unix(payload.IAT, 0).UTC().Format(time.RFC3339))
	fmt.Printf("    exp:       %s\n", time.Unix(payload.EXP, 0).UTC().Format(time.RFC3339))
	if len(payload.ValidIdentityCerts) > 0 {
		fmt.Printf("    identityCerts: %d\n", len(payload.ValidIdentityCerts))
		for _, c := range payload.ValidIdentityCerts {
			fmt.Printf("      - %s (%s)\n", c.Fingerprint, c.CertType)
		}
	}
	if len(payload.ValidServerCerts) > 0 {
		fmt.Printf("    serverCerts:   %d\n", len(payload.ValidServerCerts))
	}
	if len(payload.MetadataHashes) > 0 {
		fmt.Printf("    metadataHashes:\n")
		for proto, hash := range payload.MetadataHashes {
			fmt.Printf("      %s: %s\n", proto, hash)
		}
	}
	return nil
}

// printReceiptSummary decodes the receipt and prints a human-friendly
// summary: protected-header fields, inclusion-proof dimensions, and
// (if -v is set) a pretty-printed JSON of the attached event payload.
func printReceiptSummary(receiptBytes []byte, verbose bool) {
	// We don't re-export the full COSE parser from the internal
	// receipt package; instead extract the payload via the
	// verifier's public ExtractPayload helper. Protected-header
	// introspection is a nice-to-have but not critical for the CLI
	// to demonstrate verification succeeded.
	payload, err := receipt.ExtractPayload(receiptBytes)
	if err != nil {
		fmt.Printf("  ⚠ could not extract payload: %v\n", err)
		return
	}
	fmt.Printf("  ✓ event payload: %d bytes\n", len(payload))

	// Parse the event JSON to surface the most important fields.
	printEventSummary(payload)

	if verbose {
		pretty, err := json.MarshalIndent(json.RawMessage(payload), "    ", "  ")
		if err == nil {
			fmt.Println()
			fmt.Println("    --- event payload (verbose) ---")
			fmt.Printf("    %s\n", pretty)
		}
	}
}

// printEventSummary unmarshals the inner event JSON and surfaces the
// most useful identification fields (ansName, eventType, host,
// schemaVersion). Extracted out of printReceiptSummary so the linter
// doesn't trip on the nested type-assertion ladder, and so callers
// of -verbose still get the field-by-field readout.
func printEventSummary(payload []byte) {
	var env map[string]any
	if err := json.Unmarshal(payload, &env); err != nil {
		return
	}
	evt, ok := signedEvent(env)
	if !ok {
		return
	}
	fmt.Printf("    ansName:   %v\n", evt["ansName"])
	fmt.Printf("    eventType: %v\n", evt["eventType"])
	if agent, ok := evt["agent"].(map[string]any); ok {
		fmt.Printf("    host:      %v\n", agent["host"])
	}
	if v, ok := env["schemaVersion"]; ok {
		fmt.Printf("    schema:    %v\n", v)
	}
}

// The current badge can refer to an earlier eligible snapshot than
// the latest sealed leaf. Both must identify the same registration.
func (locator badge) compareBadge(ctx context.Context, baseURL, host string, receiptBytes []byte) error {
	raw, _, err := fetchBinary(ctx, baseURL+badgeAgentsPath+locator.AgentID)
	if err != nil {
		return fmt.Errorf("fetch badge: %w", err)
	}
	var badge map[string]any
	if err := json.Unmarshal(raw, &badge); err != nil {
		return fmt.Errorf("parse badge JSON: %w", err)
	}
	if host != "" {
		if _, err := locator.bind(host, raw); err != nil {
			return err
		}
		switch badge["status"] {
		case "ACTIVE", "WARNING", "DEPRECATED":
		default:
			return fmt.Errorf("registration %s has no eligible badge (status %v)", locator.AgentID, badge["status"])
		}
	}
	fmt.Printf("  ✓ badge status:    %v\n", badge["status"])
	if proof, ok := badge["merkleProof"].(map[string]any); ok {
		fmt.Printf("    leafIndex:       %v\n", proof["leafIndex"])
		fmt.Printf("    treeSize:        %v\n", proof["treeSize"])
		fmt.Printf("    leafHash:        %v\n", proof["leafHash"])
		rootB64, _ := proof["rootHash"].(string)
		if raw, err := base64.StdEncoding.DecodeString(rootB64); err == nil {
			fmt.Printf("    rootHash (hex):  %s\n", hex.EncodeToString(raw))
		}
	}
	payload, err := receipt.ExtractPayload(receiptBytes)
	if err == nil {
		receiptLeaf := receipt.ComputeLeafHash(payload)
		fmt.Printf("  ✓ receipt leafHash: %s (derived from attached event bytes)\n",
			hex.EncodeToString(receiptLeaf))
	}
	return nil
}

func signedEvent(env map[string]any) (map[string]any, bool) {
	p, ok := env["payload"].(map[string]any)
	if !ok {
		return nil, false
	}
	prod, ok := p["producer"].(map[string]any)
	if !ok {
		return nil, false
	}
	evt, ok := prod["event"].(map[string]any)
	return evt, ok
}

// normalizeHost puts a hostname in the one form host comparisons are
// made in: no trailing root dot, lowercased. DNS names are
// case-insensitive, and the requested name may or may not be rooted.
func normalizeHost(host string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
}

// kidFromReceipt best-effort extracts the 4-byte key ID from the
// receipt's protected header. Returns an empty string on any decode
// error — the caller falls back to trying all available keys.
func kidFromReceipt(receiptBytes []byte) string {
	kid, err := receipt.ExtractKID(receiptBytes)
	if err != nil || len(kid) != 4 {
		return ""
	}
	return hex.EncodeToString(kid)
}

// loadPublicKeyFromFile pins a PEM key independently of the log.
func loadPublicKeyFromFile(path string) (*ecdsa.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("no PEM block in %s", path)
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("PEM is not an ECDSA key (type %T)", pub)
	}
	return ec, nil
}

// fetchRootKeys GETs /root-keys and parses the sumdb-note
// verification-key format into a slice + kid-indexed map. Each line
// is `<origin>+<keyhash-hex>+<base64(0x02 || SPKI-DER)>`. The
// 8-char keyhash matches the 4-byte kid in each receipt's protected
// header, so keysByHash lets us do an O(1) kid→key lookup.
func fetchRootKeys(baseURL string) ([]*ecdsa.PublicKey, map[string]*ecdsa.PublicKey, error) {
	body, _, err := fetchBinary(context.Background(), baseURL+"/root-keys")
	if err != nil {
		return nil, nil, err
	}
	keys := []*ecdsa.PublicKey{}
	byHash := map[string]*ecdsa.PublicKey{}
	for _, line := range strings.Split(strings.TrimSpace(string(body)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "+", 3)
		if len(parts) != 3 {
			continue
		}
		keyHash := parts[1]
		raw, err := base64.StdEncoding.DecodeString(parts[2])
		if err != nil || len(raw) < 2 || raw[0] != 0x02 {
			continue
		}
		pub, err := x509.ParsePKIXPublicKey(raw[1:])
		if err != nil {
			continue
		}
		ec, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			continue
		}
		keys = append(keys, ec)
		byHash[keyHash] = ec
	}
	if len(keys) == 0 {
		return nil, nil, errors.New("no usable ECDSA keys in /root-keys response")
	}
	return keys, byHash, nil
}

// fetchBinary is a minimal HTTP GET with a 30-second timeout that
// returns raw bytes + the response Content-Type. 4xx / 5xx statuses
// become errors so the CLI's message quality stays decent.
func fetchBinary(ctx context.Context, url string) ([]byte, string, error) {
	client := &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 || !strings.EqualFold(req.URL.Host, via[0].URL.Host) || req.URL.Scheme != via[0].URL.Scheme {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, "", err
	}
	if len(b) > maxResponseBytes {
		return nil, "", errors.New("TL response exceeds size limit")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return b, resp.Header.Get("Content-Type"), nil
}

func fatalf(format string, args ...any) {
	fmt.Fprintln(os.Stderr, "ans-verify: "+fmt.Sprintf(format, args...))
	os.Exit(1)
}
