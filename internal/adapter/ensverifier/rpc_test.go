package ensverifier

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/rs/zerolog"

	anscrypto "github.com/agentnameservice/ans/internal/crypto"
	"github.com/agentnameservice/ans/internal/domain"
	"github.com/agentnameservice/ans/internal/port"
)

// testHelper is the Sepolia UniversalHelper (contracts-v2 v1.0.1).
const testHelper = "0xd453e5bdb62cc3bea84341b1e306319c8ffd7dfe"

// testContractOwner stands in for a contract-account owner (e.g. a Safe).
const testContractOwner = "0x000000000000000000000000000000000000dEaD"

const sepoliaChainIDHex = "0xaa36a7" // 11155111

// testBlockHash is the hash of the fake node's default latest block.
const testBlockHash = "0x5b1f7a2c9d3e4f60718293a4b5c6d7e8f9011223344556677889900aabbccdde"

// headBlock renders an eth_getBlockByNumber result member.
func headBlock(hash, number string) string {
	return `"result":{"hash":"` + hash + `","number":"` + number + `","parentHash":"0x00"}`
}

// pinnedTo is the EIP-1898 block parameter a read pinned to hash carries.
func pinnedTo(hash string) string {
	return `{"blockHash":"` + hash + `","requireCanonical":true}`
}

// rpcReq is a decoded JSON-RPC request as the fake node sees it.
type rpcReq struct {
	Method string            `json:"method"`
	Params []json.RawMessage `json:"params"`
}

// ethCallObject is the transaction object of an eth_call request.
type ethCallObject struct {
	To   string `json:"to"`
	Data string `json:"data"`
}

// call decodes the eth_call transaction object; other methods yield
// the zero value.
func (q rpcReq) call() ethCallObject {
	var c ethCallObject
	if q.Method == "eth_call" && len(q.Params) > 0 {
		_ = json.Unmarshal(q.Params[0], &c)
	}
	return c
}

func (q rpcReq) callTo() string { return strings.ToLower(q.call().To) }

func (q rpcReq) callData() string { return q.call().Data }

// fakeNode is a scriptable JSON-RPC endpoint. Each field is the raw
// JSON-RPC response *member* ("result":… or "error":…) for one call
// kind; empty means a default.
type fakeNode struct {
	mu        sync.Mutex
	chainID   string // eth_chainId member; default Sepolia
	block     string // eth_getBlockByNumber member; default testBlockHash at 0x10
	owner     string // findExactOwner member
	code      string // eth_getCode member; default "no code"
	erc1271   string // isValidSignature member
	reqs      []rpcReq
	statusFor func(method string) int
	// first, when set, may replace the member of a read: it receives the
	// read's kind ("owner", "code", "erc1271") and how many reads of that
	// kind came before, and returns "" to keep the scripted member.
	first func(kind string, seen int) string
	seen  map[string]int
}

// syncBuffer is a log sink safe to read while the verifier writes.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// scripted applies the first hook to one read of the given kind.
func (f *fakeNode) scripted(kind, member string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.seen == nil {
		f.seen = map[string]int{}
	}
	n := f.seen[kind]
	f.seen[kind]++
	if f.first != nil {
		if m := f.first(kind, n); m != "" {
			return m
		}
	}
	return member
}

// reads reports how many reads of the given kind the node received.
func (f *fakeNode) reads(kind string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.seen[kind]
}

func result(hexValue string) string { return `"result":"` + hexValue + `"` }

func rpcErr(code int, msg, data string) string {
	e := `"error":{"code":` + itoa(code) + `,"message":"` + msg + `"`
	if data != "" {
		e += `,"data":` + data
	}
	return e + "}"
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func (f *fakeNode) handler(t *testing.T) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		var q rpcReq
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			t.Errorf("fake node: bad request: %v", err)
			return
		}
		f.mu.Lock()
		f.reqs = append(f.reqs, q)
		f.mu.Unlock()
		if f.statusFor != nil {
			if st := f.statusFor(q.Method); st != http.StatusOK {
				w.WriteHeader(st)
				return
			}
		}
		member := ""
		switch q.Method {
		case "eth_chainId":
			member = orDefault(f.chainID, result(sepoliaChainIDHex))
		case "eth_getBlockByNumber":
			member = orDefault(f.block, headBlock(testBlockHash, "0x10"))
		case "eth_getCode":
			member = f.scripted("code", orDefault(f.code, result("0x")))
		case "eth_call":
			switch {
			case strings.HasPrefix(q.callData(), "0x"+findExactOwnerSelector):
				member = f.scripted("owner", orDefault(f.owner, result(zeroWord())))
			case strings.HasPrefix(q.callData(), "0x"+isValidSignatureSelector):
				member = f.scripted("erc1271", orDefault(f.erc1271, result(zeroWord())))
			default:
				t.Errorf("fake node: unexpected eth_call data %s", q.callData())
			}
		default:
			t.Errorf("fake node: unexpected method %s", q.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,` + member + `}`))
	}
}

func (f *fakeNode) methods() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, 0, len(f.reqs))
	for _, q := range f.reqs {
		out = append(out, q.Method)
	}
	return out
}

// blockParams returns the block parameter of every eth_call/eth_getCode
// as the raw JSON the node received.
func (f *fakeNode) blockParams() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, q := range f.reqs {
		if (q.Method == "eth_call" || q.Method == "eth_getCode") && len(q.Params) > 1 {
			out = append(out, string(q.Params[1]))
		}
	}
	return out
}

func (f *fakeNode) lastCall(selector string) rpcReq {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.reqs) - 1; i >= 0; i-- {
		if strings.HasPrefix(f.reqs[i].callData(), "0x"+selector) {
			return f.reqs[i]
		}
	}
	return rpcReq{}
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

// serve starts f and returns an RPC verifier pointed at it.
func serve(t *testing.T, f *fakeNode, opts ...RPCOption) *RPC {
	t.Helper()
	srv := httptest.NewServer(f.handler(t))
	t.Cleanup(srv.Close)
	r, err := NewRPC(srv.URL, vecChainID, testHelper, opts...)
	if err != nil {
		t.Fatalf("NewRPC: %v", err)
	}
	r.pinRetryDelay = time.Millisecond // keep the pinned-read retry fast
	return r
}

// ownerWord renders a 20-byte address as a 32-byte ABI return word.
func ownerWord(addrHex string) string {
	return "0x" + strings.Repeat("0", 24) + strings.TrimPrefix(strings.ToLower(addrHex), "0x")
}

func zeroWord() string { return "0x" + strings.Repeat("0", 64) }

func magicWord() string { return "0x1626ba7e" + strings.Repeat("0", 56) }

// resolutionError ABI-encodes ResolutionError(address registry, bytes inner).
func resolutionError(inner []byte) []byte {
	out, _ := hex.DecodeString(resolutionErrorSelector)
	out = append(out, make([]byte, abiWord)...) // registry address (zero)
	out = append(out, uint256(2*abiWord)...)
	return append(out, encodeBytesTail(inner)...)
}

func offchainLookup() []byte {
	b, _ := hex.DecodeString(offchainLookupSelector + "deadbeef")
	return b
}

func hexData(b []byte) string { return `"0x` + hex.EncodeToString(b) + `"` }

func errCode(t *testing.T, err error) string {
	t.Helper()
	var de *domain.Error
	if !errors.As(err, &de) {
		t.Fatalf("want *domain.Error, got %v", err)
	}
	return de.Code
}

func eip191() port.EthSignature {
	return port.EthSignature{Encoding: "eip191", Signature: vecEIP191Sig}
}

func TestNewRPCValidation(t *testing.T) {
	for _, tc := range []struct {
		name, url string
		chain     uint64
		helper    string
	}{
		{"zero chain", "https://rpc.example", 0, testHelper},
		{"unparseable url", "http://\x00bad", vecChainID, testHelper},
		{"non-http url", "ftp://host", vecChainID, testHelper},
		{"short helper", "https://rpc.example", vecChainID, "0x1234"},
		{"non-hex helper", "https://rpc.example", vecChainID, "0x" + strings.Repeat("z", 40)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewRPC(tc.url, tc.chain, tc.helper); err == nil {
				t.Fatal("want error")
			}
		})
	}
	if _, err := NewRPC("https://rpc.example", vecChainID, testHelper); err != nil {
		t.Fatalf("valid config: %v", err)
	}
}

func TestRPCResolveOwner(t *testing.T) {
	f := &fakeNode{owner: result(ownerWord(vecSigner))}
	r := serve(t, f)
	owner, err := r.ResolveOwner(context.Background(), "testmon.eth")
	if err != nil || owner != wantOwner() {
		t.Fatalf("owned: (%q, %v)", owner, err)
	}

	// The lookup is UniversalHelper.findExactOwner(bytes) on the helper,
	// with the DNS-encoded name as its only argument.
	q := f.lastCall(findExactOwnerSelector)
	if q.callTo() != testHelper {
		t.Fatalf("eth_call to %s, want the helper %s", q.callTo(), testHelper)
	}
	wantArg := hex.EncodeToString(encodeBytesArg([]byte("\x07testmon\x03eth\x00")))
	if q.callData() != "0x"+findExactOwnerSelector+wantArg {
		t.Fatalf("calldata = %s", q.callData())
	}

	unowned := serve(t, &fakeNode{})
	owner, err = unowned.ResolveOwner(context.Background(), "nope.eth")
	if err != nil || owner != "" {
		t.Fatalf("unowned: (%q, %v)", owner, err)
	}
}

func TestRPCVerifyControlEOA(t *testing.T) {
	for _, sig := range []port.EthSignature{
		eip191(),
		{Encoding: "eip712", Signature: vecEIP712Sig},
	} {
		t.Run(sig.Encoding, func(t *testing.T) {
			f := &fakeNode{owner: result(ownerWord(vecSigner))}
			owner, err := serve(t, f).VerifyControl(context.Background(), "testmon.eth", vecSigningInput, sig)
			if err != nil || owner != wantOwner() {
				t.Fatalf("VerifyControl = (%q, %v)", owner, err)
			}
			// An EOA proof needs no code lookup and no ERC-1271 call.
			for _, m := range f.methods() {
				if m == "eth_getCode" {
					t.Fatal("an EOA match must not query code")
				}
			}
		})
	}
}

func TestRPCVerifyControlERC1271(t *testing.T) {
	ctx := context.Background()
	contractCode := result("0x6080")

	t.Run("affirmed", func(t *testing.T) {
		f := &fakeNode{owner: result(ownerWord(testContractOwner)), code: contractCode, erc1271: result(magicWord())}
		owner, err := serve(t, f).VerifyControl(ctx, "safe.eth", vecSigningInput, eip191())
		if err != nil || owner != "eip155:11155111:"+testContractOwner {
			t.Fatalf("VerifyControl = (%q, %v)", owner, err)
		}
		// isValidSignature(bytes32 digest, bytes signature) on the owner.
		q := f.lastCall(isValidSignatureSelector)
		if q.callTo() != strings.ToLower(testContractOwner) {
			t.Fatalf("ERC-1271 call to %s, want the owner", q.callTo())
		}
		sig, _ := hex.DecodeString(strings.TrimPrefix(vecEIP191Sig, "0x"))
		var want bytes.Buffer
		want.Write(anscrypto.EIP191Digest([]byte(vecSigningInput)))
		want.Write(uint256(2 * abiWord))
		want.Write(encodeBytesTail(sig))
		if q.callData() != "0x"+isValidSignatureSelector+hex.EncodeToString(want.Bytes()) {
			t.Fatalf("ERC-1271 calldata = %s", q.callData())
		}
	})

	t.Run("eip712 digest", func(t *testing.T) {
		f := &fakeNode{owner: result(ownerWord(testContractOwner)), code: contractCode, erc1271: result(magicWord())}
		if _, err := serve(t, f).VerifyControl(ctx, "safe.eth", vecSigningInput,
			port.EthSignature{Encoding: "eip712", Signature: vecEIP712Sig}); err != nil {
			t.Fatal(err)
		}
		digest := hex.EncodeToString(anscrypto.EIP712IdentityProofDigest(vecChainID, vecSigningInput))
		if !strings.HasPrefix(f.lastCall(isValidSignatureSelector).callData(), "0x"+isValidSignatureSelector+digest) {
			t.Fatal("ERC-1271 must be asked to validate the EIP-712 digest")
		}
	})

	t.Run("empty signature", func(t *testing.T) {
		// A contract account may accept an empty signature (e.g. a Safe
		// message pre-approved on-chain): the RA must still ask the
		// owner, passing a zero-length bytes argument.
		f := &fakeNode{owner: result(ownerWord(testContractOwner)), code: contractCode, erc1271: result(magicWord())}
		owner, err := serve(t, f).VerifyControl(ctx, "safe.eth", vecSigningInput,
			port.EthSignature{Encoding: "eip191", Signature: "0x"})
		if err != nil || owner != "eip155:11155111:"+testContractOwner {
			t.Fatalf("VerifyControl = (%q, %v)", owner, err)
		}
		// isValidSignature(digest, ""): digest, offset 0x40, length 0.
		want := "0x" + isValidSignatureSelector +
			hex.EncodeToString(anscrypto.EIP191Digest([]byte(vecSigningInput))) +
			strings.Repeat("0", 62) + "40" +
			strings.Repeat("0", 64)
		if got := f.lastCall(isValidSignatureSelector).callData(); got != want {
			t.Fatalf("ERC-1271 calldata = %s, want %s", got, want)
		}
	})

	t.Run("empty signature not affirmed", func(t *testing.T) {
		f := &fakeNode{owner: result(ownerWord(testContractOwner)), code: contractCode, erc1271: result(zeroWord())}
		_, err := serve(t, f).VerifyControl(ctx, "safe.eth", vecSigningInput,
			port.EthSignature{Encoding: "eip191", Signature: "0x"})
		if got := errCode(t, err); got != "ENS_SIGNATURE_INVALID" {
			t.Fatalf("got %s, want ENS_SIGNATURE_INVALID (%v)", got, err)
		}
	})

	t.Run("multisig-length signature", func(t *testing.T) {
		long := "0x" + strings.Repeat("ab", 130) // two concatenated 65-byte signatures
		f := &fakeNode{owner: result(ownerWord(testContractOwner)), code: contractCode, erc1271: result(magicWord())}
		if _, err := serve(t, f).VerifyControl(ctx, "safe.eth", vecSigningInput,
			port.EthSignature{Encoding: "eip191", Signature: long}); err != nil {
			t.Fatalf("a non-65-byte signature must reach ERC-1271: %v", err)
		}
	})

	for _, tc := range []struct {
		name, erc1271, want string
	}{
		{"non-magic return", result(zeroWord()), "ENS_SIGNATURE_INVALID"},
		{"short return", result("0x1626ba7e"), "ENS_SIGNATURE_INVALID"},
		{"revert", rpcErr(3, "execution reverted", `"0x08c379a0"`), "ENS_SIGNATURE_INVALID"},
		{"revert without data", rpcErr(-32000, "execution reverted", ""), "ENS_SIGNATURE_INVALID"},
		{"offchain lookup", rpcErr(3, "execution reverted", hexData(offchainLookup())), "ENS_OFFCHAIN_LOOKUP_BLOCKED"},
		{"node failure", rpcErr(-32005, "rate limited", ""), "ENS_CHAIN_UNAVAILABLE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeNode{owner: result(ownerWord(testContractOwner)), code: contractCode, erc1271: tc.erc1271}
			_, err := serve(t, f).VerifyControl(ctx, "safe.eth", vecSigningInput, eip191())
			if got := errCode(t, err); got != tc.want {
				t.Fatalf("got %s, want %s (%v)", got, tc.want, err)
			}
		})
	}
}

func TestRPCVerifyControlFailures(t *testing.T) {
	ctx := context.Background()
	owned := func() *fakeNode { return &fakeNode{owner: result(ownerWord(vecSigner))} }
	for _, tc := range []struct {
		name string
		node *fakeNode
		in   string
		sig  port.EthSignature
		want string
	}{
		{"unowned", &fakeNode{}, "nope.eth", eip191(), "ENS_NAME_UNOWNED"},
		{"signer is not the owner (owner has no code)", &fakeNode{owner: result(ownerWord(testContractOwner))},
			"testmon.eth", eip191(), "ENS_SIGNATURE_INVALID"},
		{"malformed signature hex", owned(), "testmon.eth",
			port.EthSignature{Encoding: "eip191", Signature: "0xzz"}, "ENS_SIGNATURE_INVALID"},
		{"empty signature, EOA owner (no code)", owned(), "testmon.eth",
			port.EthSignature{Encoding: "eip191", Signature: "0x"}, "ENS_SIGNATURE_INVALID"},
		{"oversized signature", owned(), "testmon.eth",
			port.EthSignature{Encoding: "eip191", Signature: "0x" + strings.Repeat("00", maxSignatureBytes+1)}, "ENS_SIGNATURE_INVALID"},
		{"unsupported encoding", owned(), "testmon.eth",
			port.EthSignature{Encoding: "eip999", Signature: vecEIP191Sig}, "ENS_SIGNATURE_INVALID"},
		{"short EOA signature, owner has no code", owned(), "testmon.eth",
			port.EthSignature{Encoding: "eip191", Signature: "0xdeadbeef"}, "ENS_SIGNATURE_INVALID"},
		{"high-S twin of a valid signature", owned(), "testmon.eth",
			port.EthSignature{Encoding: "eip191", Signature: highSTwin(t, vecEIP191Sig)}, "ENS_SIGNATURE_INVALID"},
		{"empty label", owned(), "a..b", eip191(), "ENS_BAD_FORMAT"},
		{"label longer than 255 bytes", owned(), strings.Repeat("a", 256) + ".eth", eip191(), "ENS_BAD_FORMAT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := serve(t, tc.node).VerifyControl(ctx, tc.in, vecSigningInput, tc.sig)
			if got := errCode(t, err); got != tc.want {
				t.Fatalf("got %s, want %s (%v)", got, tc.want, err)
			}
		})
	}

	// ENS labels may exceed DNS's 63-byte limit.
	f := owned()
	if _, err := serve(t, f).ResolveOwner(ctx, strings.Repeat("a", 64)+".eth"); err != nil {
		t.Fatalf("a 64-byte label is a valid ENS label: %v", err)
	}
}

// highSTwin returns the malleated (r, n-s, v^1) twin of a valid signature.
func highSTwin(t *testing.T, sigHex string) string {
	t.Helper()
	sig, err := hex.DecodeString(strings.TrimPrefix(sigHex, "0x"))
	if err != nil {
		t.Fatal(err)
	}
	var s secp256k1.ModNScalar
	s.SetByteSlice(sig[32:64])
	s.Negate()
	b := s.Bytes()
	copy(sig[32:64], b[:])
	sig[64] ^= 1
	return "0x" + hex.EncodeToString(sig)
}

func TestRPCOwnerLookupReverts(t *testing.T) {
	ctx := context.Background()
	wrapped := resolutionError(offchainLookup())
	for _, tc := range []struct {
		name, owner, want string
	}{
		{"bare offchain lookup", rpcErr(3, "execution reverted", hexData(offchainLookup())), "ENS_OFFCHAIN_LOOKUP_BLOCKED"},
		{"offchain lookup wrapped in ResolutionError", rpcErr(3, "execution reverted", hexData(wrapped)), "ENS_OFFCHAIN_LOOKUP_BLOCKED"},
		{"doubly wrapped", rpcErr(3, "execution reverted", hexData(resolutionError(wrapped))), "ENS_OFFCHAIN_LOOKUP_BLOCKED"},
		{"revert data nested in an object", rpcErr(3, "execution reverted", `{"data":`+hexData(wrapped)+`}`), "ENS_OFFCHAIN_LOOKUP_BLOCKED"},
		{"revert outside the walk (misconfigured helper)", rpcErr(-32000, "execution reverted", ""), "ENS_CHAIN_UNAVAILABLE"},
		{"node failure", rpcErr(-32000, "header not found", ""), "ENS_CHAIN_UNAVAILABLE"},
		{"empty result (no contract at helper)", result("0x"), "ENS_CHAIN_UNAVAILABLE"},
		{"dirty high bytes", result("0x" + strings.Repeat("1", 64)), "ENS_CHAIN_UNAVAILABLE"},
		{"two words", result(zeroWord() + strings.Repeat("0", 64)), "ENS_CHAIN_UNAVAILABLE"},
		{"non-hex result", result("nothex"), "ENS_CHAIN_UNAVAILABLE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := serve(t, &fakeNode{owner: tc.owner}).ResolveOwner(ctx, "x.evil.eth")
			if got := errCode(t, err); got != tc.want {
				t.Fatalf("got %s, want %s (%v)", got, tc.want, err)
			}
		})
	}
}

func TestDecodeResolutionErrorDataBounds(t *testing.T) {
	sel, _ := hex.DecodeString(resolutionErrorSelector)
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"truncated head", append(append([]byte{}, sel...), make([]byte, abiWord)...)},
		{"offset past end", append(append(append([]byte{}, sel...), make([]byte, abiWord)...), uint256(1<<20)...)},
		{"huge offset word", append(append(append([]byte{}, sel...), make([]byte, abiWord)...), bytes.Repeat([]byte{0xff}, abiWord)...)},
		{"length past end", append(append(append(append([]byte{}, sel...), make([]byte, abiWord)...), uint256(2*abiWord)...), uint256(999)...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, ok := decodeResolutionErrorData(tc.data); ok {
				t.Fatal("want decode failure")
			}
			if containsOffchainLookup(tc.data, 0) {
				t.Fatal("malformed data must not match")
			}
		})
	}
	// Unwrapping stops at the depth bound.
	deep := offchainLookup()
	for range maxRevertUnwrapDepth + 1 {
		deep = resolutionError(deep)
	}
	if containsOffchainLookup(deep, 0) {
		t.Fatal("unwrapping must stop at maxRevertUnwrapDepth")
	}
}

func TestRPCChainCheck(t *testing.T) {
	ctx := context.Background()

	t.Run("mismatch is a configuration error", func(t *testing.T) {
		f := &fakeNode{chainID: result("0x1"), owner: result(ownerWord(vecSigner))}
		r := serve(t, f)
		if err := r.CheckChain(ctx); !errors.Is(err, ErrChainIDMismatch) {
			t.Fatalf("CheckChain = %v, want ErrChainIDMismatch", err)
		}
		_, err := r.ResolveOwner(ctx, "testmon.eth")
		if errCode(t, err) != "ENS_CHAIN_UNAVAILABLE" {
			t.Fatalf("got %v", err)
		}
		for _, m := range f.methods() {
			if m == "eth_call" {
				t.Fatal("no control-path read may run against the wrong chain")
			}
		}
	})

	t.Run("confirmed once, then cached", func(t *testing.T) {
		f := &fakeNode{owner: result(ownerWord(vecSigner))}
		r := serve(t, f)
		for range 3 {
			if _, err := r.ResolveOwner(ctx, "testmon.eth"); err != nil {
				t.Fatal(err)
			}
		}
		n := 0
		for _, m := range f.methods() {
			if m == "eth_chainId" {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("eth_chainId called %d times, want 1", n)
		}
	})

	for _, tc := range []struct{ name, chainID string }{
		{"rpc error", rpcErr(-32000, "boom", "")},
		{"non-string quantity", `"result":7`},
		{"unparseable quantity", result("0xzz")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := serve(t, &fakeNode{chainID: tc.chainID})
			if got := errCode(t, r.CheckChain(ctx)); got != "ENS_CHAIN_UNAVAILABLE" {
				t.Fatalf("got %s", got)
			}
		})
	}
}

func TestRPCTransportFailures(t *testing.T) {
	ctx := context.Background()
	mustBeUnavailable := func(t *testing.T, r *RPC) {
		t.Helper()
		_, err := r.ResolveOwner(ctx, "x.eth")
		if errCode(t, err) != "ENS_CHAIN_UNAVAILABLE" {
			t.Fatalf("got %v", err)
		}
	}
	t.Run("http 500", func(t *testing.T) {
		mustBeUnavailable(t, serve(t, &fakeNode{statusFor: func(string) int { return http.StatusInternalServerError }}))
	})
	t.Run("malformed json", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("not json"))
		}))
		t.Cleanup(srv.Close)
		r, _ := NewRPC(srv.URL, vecChainID, testHelper)
		mustBeUnavailable(t, r)
	})
	t.Run("truncated response body", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			// Promise more bytes than are sent, so reading the body fails.
			w.Header().Set("Content-Length", "100")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0"`))
		}))
		t.Cleanup(srv.Close)
		r, _ := NewRPC(srv.URL, vecChainID, testHelper)
		mustBeUnavailable(t, r)
	})
	t.Run("getCode rpc error", func(t *testing.T) {
		f := &fakeNode{owner: result(ownerWord(testContractOwner)), code: rpcErr(-32000, "boom", "")}
		_, err := serve(t, f).VerifyControl(ctx, "safe.eth", vecSigningInput, eip191())
		if errCode(t, err) != "ENS_CHAIN_UNAVAILABLE" {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("getCode bad result", func(t *testing.T) {
		f := &fakeNode{owner: result(ownerWord(testContractOwner)), code: result("nothex")}
		_, err := serve(t, f).VerifyControl(ctx, "safe.eth", vecSigningInput, eip191())
		if errCode(t, err) != "ENS_CHAIN_UNAVAILABLE" {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("getCode transport failure after owner lookup", func(t *testing.T) {
		f := &fakeNode{owner: result(ownerWord(testContractOwner)), statusFor: func(m string) int {
			if m == "eth_getCode" {
				return http.StatusBadGateway
			}
			return http.StatusOK
		}}
		_, err := serve(t, f).VerifyControl(ctx, "safe.eth", vecSigningInput, eip191())
		if errCode(t, err) != "ENS_CHAIN_UNAVAILABLE" {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("ERC-1271 transport failure", func(t *testing.T) {
		calls := 0
		var mu sync.Mutex
		f := &fakeNode{owner: result(ownerWord(testContractOwner)), code: result("0x60"), statusFor: func(m string) int {
			mu.Lock()
			defer mu.Unlock()
			if m == "eth_call" {
				calls++
				if calls == 2 { // the isValidSignature call
					return http.StatusBadGateway
				}
			}
			return http.StatusOK
		}}
		_, err := serve(t, f).VerifyControl(ctx, "safe.eth", vecSigningInput, eip191())
		if errCode(t, err) != "ENS_CHAIN_UNAVAILABLE" {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("redirect is not followed", func(t *testing.T) {
		hit := false
		target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
		t.Cleanup(target.Close)
		redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
		}))
		t.Cleanup(redirector.Close)
		r, _ := NewRPC(redirector.URL, vecChainID, testHelper)
		mustBeUnavailable(t, r)
		if hit {
			t.Fatal("the pinned endpoint's redirect was followed")
		}
	})
	t.Run("dead endpoint; the URL is never logged", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		var logs bytes.Buffer
		r, err := NewRPC(srv.URL+"/v3/secret-api-key", vecChainID, testHelper, WithLogger(zerolog.New(&logs)))
		if err != nil {
			t.Fatal(err)
		}
		srv.Close() // endpoint now dead
		mustBeUnavailable(t, r)
		if strings.Contains(logs.String(), "secret-api-key") {
			t.Fatalf("the RPC URL leaked into logs: %s", logs.String())
		}
		if !strings.Contains(logs.String(), "rpcHost") {
			t.Fatal("transport failures must log the endpoint host")
		}
	})
}

func TestRPCOptions(t *testing.T) {
	f := &fakeNode{owner: result(ownerWord(vecSigner))}
	srv := httptest.NewServer(f.handler(t))
	t.Cleanup(srv.Close)

	r, err := NewRPC(srv.URL, vecChainID, testHelper, WithLogger(zerolog.Nop()), WithHTTPClient(&http.Client{}))
	if err != nil {
		t.Fatal(err)
	}
	if owner, err := r.ResolveOwner(context.Background(), "testmon.eth"); err != nil || owner == "" {
		t.Fatalf("with options: (%q, %v)", owner, err)
	}

	// WithHTTPClient(nil) is a no-op — the default client stays.
	r2, err := NewRPC(srv.URL, vecChainID, testHelper, WithHTTPClient(nil))
	if err != nil || r2.client == nil {
		t.Fatalf("nil client option should keep the default: %v", err)
	}
}

func TestRPCVerifyControlChainMismatch(t *testing.T) {
	f := &fakeNode{chainID: result("0x1"), owner: result(ownerWord(vecSigner))}
	_, err := serve(t, f).VerifyControl(context.Background(), "testmon.eth", vecSigningInput, eip191())
	if errCode(t, err) != "ENS_CHAIN_UNAVAILABLE" {
		t.Fatalf("got %v", err)
	}
}

func TestExtractRevertHex(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
		want string
	}{
		{"hex string", `"0x556f1830"`, "556f1830"},
		{"nested object", `{"data":"0x01"}`, "01"},
		{"invalid hex string", `"0xzz"`, ""},
		{"non-string, non-object", `42`, ""},
		{"nesting beyond the bound", `{"data":{"data":{"data":{"data":"0x01"}}}}`, ""},
		{"absent", ``, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := hex.EncodeToString(extractRevertHex(json.RawMessage(tc.raw), 0)); got != tc.want {
				t.Fatalf("extractRevertHex(%s) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestRPCRegistryRevertIsNoOwner(t *testing.T) {
	ctx := context.Background()
	revert := rpcErr(3, "execution reverted", hexData(resolutionError([]byte{1, 2, 3, 4})))

	// Advisory: no owner, no error — the challenge is still issued.
	owner, err := serve(t, &fakeNode{owner: revert}).ResolveOwner(ctx, "x.evil.eth")
	if err != nil || owner != "" {
		t.Fatalf("ResolveOwner = (%q, %v), want no owner", owner, err)
	}
	// Binding: the proof is rejected as unowned.
	_, err = serve(t, &fakeNode{owner: revert}).VerifyControl(ctx, "x.evil.eth", vecSigningInput, eip191())
	if errCode(t, err) != "ENS_NAME_UNOWNED" {
		t.Fatalf("got %v", err)
	}
}

func TestRPCVerifyControlPinsOneBlock(t *testing.T) {
	// The node reports its latest block; every read names it by hash.
	const head = "0x00000000000000000000000000000000000000000000000000000000000000aa"
	f := &fakeNode{block: headBlock(head, "0x2b"), owner: result(ownerWord(testContractOwner)), code: result("0x60"),
		erc1271: result(magicWord())}
	var logs bytes.Buffer
	if _, err := serve(t, f, WithLogger(zerolog.New(&logs))).
		VerifyControl(context.Background(), "safe.eth", vecSigningInput, eip191()); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.methods(), ","); got != "eth_chainId,eth_getBlockByNumber,eth_call,eth_getCode,eth_call" {
		t.Fatalf("methods = %s; the block is selected once, before the reads", got)
	}
	f.mu.Lock()
	selection := f.reqs[1].Params
	f.mu.Unlock()
	if len(selection) != 2 || string(selection[0]) != `"latest"` || string(selection[1]) != "false" {
		t.Fatalf("block selection params = %s, want [\"latest\", false]", selection)
	}
	params := f.blockParams()
	if len(params) != 3 {
		t.Fatalf("want owner lookup + getCode + isValidSignature, got %d reads", len(params))
	}
	for _, p := range params {
		if p != pinnedTo(head) {
			t.Fatalf("read at %s; every read must be pinned to %s (%v)", p, pinnedTo(head), params)
		}
	}
	if !strings.Contains(logs.String(), `"block":"0x2b"`) || !strings.Contains(logs.String(), head) {
		t.Fatalf("the verified log line must name the pinned block: %s", logs.String())
	}

	// The advisory lookup makes one read, at latest, and selects no block.
	g := &fakeNode{owner: result(ownerWord(vecSigner))}
	if _, err := serve(t, g).ResolveOwner(context.Background(), "testmon.eth"); err != nil {
		t.Fatal(err)
	}
	if params := g.blockParams(); len(params) != 1 || params[0] != `"latest"` {
		t.Fatalf("advisory lookup block params = %v", params)
	}
	if got := strings.Join(g.methods(), ","); got != "eth_chainId,eth_call" {
		t.Fatalf("advisory methods = %s", got)
	}
}

func TestRPCLatestBlockFailure(t *testing.T) {
	for name, member := range map[string]string{
		"rpc error":     rpcErr(-32000, "boom", ""),
		"null block":    `"result":null`,
		"not an object": result("0x10"),
		"missing hash":  `"result":{"number":"0x10"}`,
		"short hash":    headBlock("0xabcd", "0x10"),
		"non-hex hash":  headBlock("0x"+strings.Repeat("zz", 32), "0x10"),
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeNode{block: member, owner: result(ownerWord(vecSigner))}
			_, err := serve(t, f).VerifyControl(context.Background(), "testmon.eth", vecSigningInput, eip191())
			if errCode(t, err) != "ENS_CHAIN_UNAVAILABLE" {
				t.Fatalf("got %v", err)
			}
			if n := len(f.blockParams()); n != 0 {
				t.Fatalf("no state may be read without a pinned block, got %d reads", n)
			}
		})
	}
}

func TestRPCLatestBlockTransportFailure(t *testing.T) {
	f := &fakeNode{owner: result(ownerWord(vecSigner)), statusFor: func(m string) int {
		if m == "eth_getBlockByNumber" {
			return http.StatusBadGateway
		}
		return http.StatusOK
	}}
	_, err := serve(t, f).VerifyControl(context.Background(), "testmon.eth", vecSigningInput, eip191())
	if errCode(t, err) != "ENS_CHAIN_UNAVAILABLE" {
		t.Fatalf("got %v", err)
	}
	if n := len(f.blockParams()); n != 0 {
		t.Fatalf("no state may be read without a pinned block, got %d reads", n)
	}
}

// blockNotServedAnswers are the ways a node answers a pinned read whose
// block it cannot evaluate: unknown to the answering backend, no longer
// canonical, or state not available.
var blockNotServedAnswers = map[string]string{
	"block not found (-32001)": rpcErr(-32001, "block not found: hash 0x5b1f", ""),
	"header not found":         rpcErr(-32000, "header for hash not found", ""),
	"not canonical":            rpcErr(-32000, "hash is not currently canonical", ""),
	"null result":              `"result":null`,
	// Hex diagnostics on a block error do not make it a revert.
	"block not found with a hash in data": rpcErr(-32001, "block not found",
		`"0x5b1f7a2c9d3e4f60718293a4b5c6d7e8f9011223344556677889900aabbccdde"`),
	"not canonical with nested hex data": rpcErr(-32000, "hash is not currently canonical", `{"data":"0x5b1f7a2c"}`),
}

// contractOwnerNode is a fake node whose name is owned by a contract
// account that affirms the signature.
func contractOwnerNode() *fakeNode {
	return &fakeNode{owner: result(ownerWord(testContractOwner)), code: result("0x60"), erc1271: result(magicWord())}
}

// TestRPCPinnedBlockNotServed covers the error mapping of the binding
// reads: a block the node does not serve is retryable chain
// unavailability on every read, never an ownership or signature verdict.
func TestRPCPinnedBlockNotServed(t *testing.T) {
	ctx := context.Background()
	contract := contractOwnerNode
	for name, answer := range blockNotServedAnswers {
		for _, kind := range []string{"owner", "code", "erc1271"} {
			t.Run(name+"/"+kind+"/persistent", func(t *testing.T) {
				f := contract()
				f.first = func(k string, _ int) string {
					if k == kind {
						return answer
					}
					return ""
				}
				_, err := serve(t, f).VerifyControl(ctx, "safe.eth", vecSigningInput, eip191())
				if errCode(t, err) != "ENS_CHAIN_UNAVAILABLE" {
					t.Fatalf("got %v, want the retryable chain error", err)
				}
				if !errors.Is(err, domain.ErrUnavailable) {
					t.Fatalf("got %v, want an unavailable (retryable) error", err)
				}
				if n := f.reads(kind); n != 2 {
					t.Fatalf("%s read attempted %d times, want exactly one retry", kind, n)
				}
			})
			t.Run(name+"/"+kind+"/served on retry", func(t *testing.T) {
				f := contract()
				f.first = func(k string, seen int) string {
					if k == kind && seen == 0 {
						return answer
					}
					return ""
				}
				account, err := serve(t, f).VerifyControl(ctx, "safe.eth", vecSigningInput, eip191())
				if err != nil {
					t.Fatalf("a read served on its retry must verify: %v", err)
				}
				if !strings.HasSuffix(account, testContractOwner) {
					t.Fatalf("account = %q", account)
				}
				params := f.blockParams()
				if len(params) != 4 {
					t.Fatalf("want three reads plus one retry, got %d", len(params))
				}
				for _, p := range params {
					if p != pinnedTo(testBlockHash) {
						t.Fatalf("the retry must stay on the pinned block, got %s", p)
					}
				}
				if got := strings.Count(strings.Join(f.methods(), ","), "eth_getBlockByNumber"); got != 1 {
					t.Fatalf("the block is selected once per check, got %d selections", got)
				}
			})
		}
	}
}

// TestRPCPinnedReadRetryBudget covers what the single retry is spent on.
func TestRPCPinnedReadRetryBudget(t *testing.T) {
	ctx := context.Background()
	contract := contractOwnerNode

	t.Run("one retry per check, not per read", func(t *testing.T) {
		f := contract()
		f.first = func(_ string, seen int) string {
			if seen == 0 {
				return blockNotServedAnswers["header not found"]
			}
			return ""
		}
		_, err := serve(t, f).VerifyControl(ctx, "safe.eth", vecSigningInput, eip191())
		if errCode(t, err) != "ENS_CHAIN_UNAVAILABLE" {
			t.Fatalf("got %v", err)
		}
		if o, c := f.reads("owner"), f.reads("code"); o != 2 || c != 1 {
			t.Fatalf("owner reads = %d, code reads = %d; the second unserved read must not be retried", o, c)
		}
		if n := f.reads("erc1271"); n != 0 {
			t.Fatalf("the signature must not be judged after an unserved read, got %d ERC-1271 calls", n)
		}
	})

	for name, revert := range map[string]string{
		"code 3 without data":         rpcErr(3, "execution reverted", ""),
		"code 3 with data":            rpcErr(3, "execution reverted: nope", `"0x08c379a0"`),
		"revert message, other code":  rpcErr(-32000, "Execution reverted", ""),
		"revert message, nested data": rpcErr(-32000, "execution reverted", `{"data":"0x08c379a0"}`),
	} {
		t.Run("a revert is a verdict and is not retried/"+name, func(t *testing.T) {
			f := contract()
			f.erc1271 = revert
			_, err := serve(t, f).VerifyControl(ctx, "safe.eth", vecSigningInput, eip191())
			if errCode(t, err) != "ENS_SIGNATURE_INVALID" {
				t.Fatalf("got %v", err)
			}
			if n := f.reads("erc1271"); n != 1 {
				t.Fatalf("a reverting ERC-1271 call was attempted %d times", n)
			}
		})
	}

	t.Run("an offchain lookup is blocked whatever the error code", func(t *testing.T) {
		f := contract()
		f.erc1271 = rpcErr(-32000, "boom", hexData(offchainLookup()))
		_, err := serve(t, f).VerifyControl(ctx, "safe.eth", vecSigningInput, eip191())
		if errCode(t, err) != "ENS_OFFCHAIN_LOOKUP_BLOCKED" {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("the advisory lookup is not retried", func(t *testing.T) {
		f := &fakeNode{owner: blockNotServedAnswers["header not found"]}
		if _, err := serve(t, f).ResolveOwner(ctx, "testmon.eth"); errCode(t, err) != "ENS_CHAIN_UNAVAILABLE" {
			t.Fatalf("got %v", err)
		}
		if n := f.reads("owner"); n != 1 {
			t.Fatalf("advisory owner read attempted %d times", n)
		}
	})
}

func TestRPCPinnedReadRetryCancelled(t *testing.T) {
	ctx := context.Background()
	contract := contractOwnerNode
	t.Run("cancelled while waiting to retry", func(t *testing.T) {
		f := contract()
		f.owner = blockNotServedAnswers["header not found"]
		logs := &syncBuffer{}
		r := serve(t, f, WithLogger(zerolog.New(logs)))
		r.pinRetryDelay = time.Minute
		cctx, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() {
			_, err := r.VerifyControl(cctx, "safe.eth", vecSigningInput, eip191())
			done <- err
		}()
		// The retry is announced once the first answer has been handled,
		// immediately before the wait: cancel only then.
		for deadline := time.Now().Add(10 * time.Second); !strings.Contains(logs.String(), "retrying once"); {
			if time.Now().After(deadline) {
				t.Fatal("the pinned read never reached its retry wait")
			}
			time.Sleep(time.Millisecond)
		}
		cancel()
		select {
		case err := <-done:
			if errCode(t, err) != "ENS_CHAIN_UNAVAILABLE" {
				t.Fatalf("got %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("VerifyControl did not return after its context was cancelled")
		}
		if n := f.reads("owner"); n != 1 {
			t.Fatalf("no retry may follow a cancelled wait, got %d owner reads", n)
		}
		if !strings.Contains(logs.String(), "retry wait") {
			t.Fatalf("the cancellation must be reported from the retry wait: %s", logs.String())
		}
	})
}

func TestRPCNodeErrorMessageIsTruncatedInLogs(t *testing.T) {
	var logs bytes.Buffer
	long := strings.Repeat("x", 2*maxLoggedRPCMessage)
	r := serve(t, &fakeNode{owner: rpcErr(-32000, long, "")}, WithLogger(zerolog.New(&logs)))
	if _, err := r.ResolveOwner(context.Background(), "x.eth"); errCode(t, err) != "ENS_CHAIN_UNAVAILABLE" {
		t.Fatalf("got %v", err)
	}
	if strings.Contains(logs.String(), long) {
		t.Fatal("a node error message must be truncated in logs")
	}
}

func TestRPCConcurrentFirstUse(t *testing.T) {
	f := &fakeNode{owner: result(ownerWord(vecSigner))}
	r := serve(t, f)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, err := r.ResolveOwner(context.Background(), "testmon.eth"); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if !r.chainVerified.Load() {
		t.Fatal("chain must be latched as verified")
	}
}
