//go:build enslive

// Live, read-only smoke tests of the rpc adapter against deployed ENSv2
// contracts. They are excluded from the default build (and so from CI
// and coverage) and need network access:
//
//	ENS_LIVE_RPC_URL=https://ethereum-rpc.publicnode.com ENS_LIVE_CHAIN_ID=1 \
//	  go test -tags enslive -run Live ./internal/adapter/ensverifier/
//
// ENS_LIVE_OWNED_NAME (default nick.eth, a migrated mainnet name) must
// resolve to an owner on the selected chain. On Sepolia, VerifyControl is
// also exercised against two real recorded proofs (an EOA owner and a
// Safe owner via ERC-1271). No keys or transactions are involved: every
// call is a read (eth_chainId / eth_getBlockByNumber / eth_call / eth_getCode).

package ensverifier

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/agentnameservice/ans/internal/config"
	"github.com/agentnameservice/ans/internal/domain"
	"github.com/agentnameservice/ans/internal/port"
)

func liveVerifier(t *testing.T) (*RPC, uint64) {
	t.Helper()
	rpcURL := os.Getenv("ENS_LIVE_RPC_URL")
	if rpcURL == "" {
		t.Skip("ENS_LIVE_RPC_URL not set")
	}
	chainID, err := strconv.ParseUint(os.Getenv("ENS_LIVE_CHAIN_ID"), 10, 64)
	if err != nil {
		t.Fatalf("ENS_LIVE_CHAIN_ID: %v", err)
	}
	helper, ok := config.DefaultENSUniversalHelper(chainID)
	if !ok {
		t.Fatalf("no default UniversalHelper for chain %d", chainID)
	}
	r, err := NewRPC(rpcURL, chainID, helper, WithLogger(zerolog.New(zerolog.NewTestWriter(t))))
	if err != nil {
		t.Fatal(err)
	}
	return r, chainID
}

func TestLiveResolveOwner(t *testing.T) {
	r, chainID := liveVerifier(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := r.CheckChain(ctx); err != nil {
		t.Fatalf("CheckChain: %v", err)
	}

	name := os.Getenv("ENS_LIVE_OWNED_NAME")
	if name == "" {
		name = "nick.eth"
	}
	owner, err := r.ResolveOwner(ctx, name)
	if err != nil {
		t.Fatalf("ResolveOwner(%s): %v", name, err)
	}
	prefix := "eip155:" + strconv.FormatUint(chainID, 10) + ":0x"
	if !strings.HasPrefix(owner, prefix) {
		t.Fatalf("ResolveOwner(%s) = %q, want a %s… CAIP-10 account", name, owner, prefix)
	}
	t.Logf("%s is owned by %s", name, owner)

	// A label nobody will register resolves to no owner (not an error).
	unowned := "ans-live-test-unregistered-2b7f9c41d0e8a365.eth"
	if owner, err := r.ResolveOwner(ctx, unowned); err != nil || owner != "" {
		t.Fatalf("ResolveOwner(%s) = (%q, %v), want no owner", unowned, owner, err)
	}
}

// Real Sepolia proofs from the PoC's end-to-end run (2026-12-01): each
// is the owner's signature over the signingInput the RA served for that
// name. They re-verify for as long as the names keep these owners
// (registered until Oct 2027): sgtest-mv6mhi7a.eth is owned by an EOA,
// sgtest-mv6mmr2f.eth by a 1-of-1 Safe v1.5.0 whose owner signed a
// SafeMessage wrapping the proof digest (verified via ERC-1271).
var sepoliaLiveVectors = []struct {
	name, signingInput, signature, owner string
}{
	{
		name:         "sgtest-mv6mhi7a.eth",
		signingInput: "eyJpZGVudGlmaWVyIjoic2d0ZXN0LW12Nm1oaTdhLmV0aCIsImlkZW50aXR5SWQiOiIwMWEyMzEzYy02YmE0LTczMTgtYTAyMS05MDQwMmU4MmI0NjYiLCJub25jZSI6ImMtakNkUkEteXBQbHZMUVcyM3hBaHVneElsc2VvNGpXVUZ3OUtHQWhKSU0iLCJwdXJwb3NlIjoiYW5zOmlkZW50aXR5LXByb29mOnYxIiwicmFJZCI6ImFucy1yYS1sb2NhbCIsInNjaGVtZSI6ImVucyJ9",
		signature:    "0x5312021bc8887c4b868c7f297a0594ba846d301a7e65e58e3a3f646187e907fa53992456b3ba9b642417db93685d1a399aca6af774a2556ab48d1a7f6738375f1c",
		owner:        "eip155:11155111:0x2Ad4B525272048E95453a9740abD477e1dF9e32D",
	},
	{
		name:         "sgtest-mv6mmr2f.eth",
		signingInput: "eyJpZGVudGlmaWVyIjoic2d0ZXN0LW12Nm1tcjJmLmV0aCIsImlkZW50aXR5SWQiOiIwMWEyMzEzYy02YzFjLTc0ZjktYmI3OC02NGQ5ZDU3MTkyNTAiLCJub25jZSI6Imw1VHROSFB1aEFyWndMRVdPVjhNRGpKcjJaVTgwT0N3ZjBuYjdncWhBbXciLCJwdXJwb3NlIjoiYW5zOmlkZW50aXR5LXByb29mOnYxIiwicmFJZCI6ImFucy1yYS1sb2NhbCIsInNjaGVtZSI6ImVucyJ9",
		signature:    "0xf60e4814c09b47778bd261896ee6a341a2aa214bf783ca2b679306e346e365851e1df38bb80a20ead2c71fda7af5d11943d02e59a6bd220eea43302fed35e4af1c",
		owner:        "eip155:11155111:0xf953358f79E22F9EAC70A9491eB98362F9592bb4",
	},
}

func TestLiveVerifyControl(t *testing.T) {
	r, chainID := liveVerifier(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	if chainID == 11155111 {
		for _, v := range sepoliaLiveVectors {
			t.Run(v.name, func(t *testing.T) {
				owner, err := r.VerifyControl(ctx, v.name, v.signingInput,
					port.EthSignature{Encoding: port.EthEncodingEIP191, Signature: v.signature})
				if err != nil || owner != v.owner {
					t.Fatalf("VerifyControl = (%q, %v), want %s", owner, err, v.owner)
				}
			})
		}
	}

	// On any chain: a well-formed signature by a key that does not own
	// the name is rejected after the live owner lookup and code check.
	name := os.Getenv("ENS_LIVE_OWNED_NAME")
	if name == "" {
		name = "nick.eth"
	}
	_, err := r.VerifyControl(ctx, name, "not-the-served-input",
		port.EthSignature{Encoding: port.EthEncodingEIP191, Signature: sepoliaLiveVectors[0].signature})
	var de *domain.Error
	if !errors.As(err, &de) || de.Code != "ENS_SIGNATURE_INVALID" {
		t.Fatalf("a non-owner signature must be ENS_SIGNATURE_INVALID, got %v", err)
	}
}
