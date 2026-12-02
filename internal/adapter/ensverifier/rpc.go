package ensverifier

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"

	anscrypto "github.com/agentnameservice/ans/internal/crypto"
	"github.com/agentnameservice/ans/internal/domain"
	"github.com/agentnameservice/ans/internal/port"
)

// ABI selectors and error signatures used on the control path. Each is
// keccak256(<signature>)[:4], fixed by the deployed ENSv2 contracts
// (ensdomains/contracts-v2 v1.0.1) and the ERCs they implement.
const (
	// findExactOwnerSelector — UniversalHelper.findExactOwner(bytes):
	// the pure-view top-down registry walk from the helper's root
	// registry, returning the owner of exactly the queried name, or zero.
	findExactOwnerSelector = "78b8187f"
	// isValidSignatureSelector — ERC-1271 isValidSignature(bytes32,bytes).
	// The same four bytes are the magic value an affirming account
	// returns.
	isValidSignatureSelector = "1626ba7e"
	// offchainLookupSelector — the ERC-3668
	// OffchainLookup(address,string[],bytes,bytes4,bytes) revert. On the
	// control path it can only come from a registrant-controlled
	// contract, so it is a hard, non-retryable failure that MUST NOT be
	// followed.
	offchainLookupSelector = "556f1830"
	// resolutionErrorSelector — LibResolution's
	// ResolutionError(address registry, bytes errorData): the helper
	// wraps any revert raised by a registry on the walk in it, so the
	// original revert (e.g. an OffchainLookup) sits inside errorData.
	resolutionErrorSelector = "4e8547e9"
)

const (
	maxRPCResponse = 1 << 20 // 1 MiB cap on a JSON-RPC response body
	// maxDNSLabelLen is the longest label the DNS wire format can carry
	// (one length octet). ENS labels are not limited to DNS's 63 bytes.
	maxDNSLabelLen = 255
	// maxRevertUnwrapDepth bounds ResolutionError unwrapping. One level
	// is the normal case; a nested wrap is followed a few levels deep.
	maxRevertUnwrapDepth = 4
	defaultRPCTimeout    = 10 * time.Second
	abiWord              = 32
	// rpcCodeExecutionReverted is the JSON-RPC error code of an eth_call
	// that executed and reverted.
	rpcCodeExecutionReverted = 3
	// maxLoggedRPCMessage caps a node-supplied error message in logs.
	maxLoggedRPCMessage = 256
	// blockLatest is the block tag the advisory read uses, and the tag
	// the binding check selects its pinned block with.
	blockLatest = "latest"
	// defaultPinRetryDelay is the pause before the single retry of a
	// pinned read whose block the answering backend did not serve.
	defaultPinRetryDelay = 500 * time.Millisecond
)

// ErrChainIDMismatch reports that the JSON-RPC endpoint serves a
// different chain than the configured ens.chain-id. It is a deployment
// misconfiguration, never a per-request condition: owners resolved on
// one chain must not be sealed under another chain's CAIP-10 id.
var ErrChainIDMismatch = errors.New("ensverifier: rpc endpoint chain id does not match configuration")

// RPC is the real ens control verifier. It resolves the name's owner
// on-chain via the ENSv2 UniversalHelper (findExactOwner) over a pinned
// JSON-RPC endpoint and verifies the account signature against that
// owner: EOA recovery for EIP-191 / EIP-712, ERC-1271 isValidSignature
// for a contract-account owner. It performs NO CCIP-Read: a raw
// eth_call never follows an ERC-3668 OffchainLookup, and one seen on
// the control path (bare, or wrapped in the helper's ResolutionError)
// is mapped to ENS_OFFCHAIN_LOOKUP_BLOCKED rather than fetched.
type RPC struct {
	rpcURL  string
	rpcHost string // logged instead of the URL, which may carry an API key
	chainID uint64
	helper  string
	client  *http.Client
	log     zerolog.Logger

	// pinRetryDelay is the pause before the single retry of a pinned
	// read (see stateRead).
	pinRetryDelay time.Duration

	// chainVerified latches once eth_chainId has matched chainID. The
	// probe runs outside any lock: concurrent first probes are
	// idempotent, and no request waits on another's timeout.
	chainVerified atomic.Bool
}

// RPCOption configures the rpc verifier.
type RPCOption func(*RPC)

// WithLogger sets the structured logger (tagged with a component field).
func WithLogger(l zerolog.Logger) RPCOption {
	return func(r *RPC) { r.log = l.With().Str("component", "ens-rpc-verifier").Logger() }
}

// WithHTTPClient overrides the JSON-RPC HTTP client (e.g. in tests). The
// caller owns its redirect policy; the default client refuses redirects.
func WithHTTPClient(c *http.Client) RPCOption {
	return func(r *RPC) {
		if c != nil {
			r.client = c
		}
	}
}

// NewRPC constructs the rpc verifier. rpcURL is a pinned http(s)
// JSON-RPC endpoint, chainID the deployment's chain, and helper the
// ENSv2 UniversalHelper address (0x + 20 bytes) on that chain.
func NewRPC(rpcURL string, chainID uint64, helper string, opts ...RPCOption) (*RPC, error) {
	if chainID == 0 {
		return nil, errors.New("ensverifier: chain id is required")
	}
	u, err := url.Parse(rpcURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("ensverifier: rpc url must be an http(s) URL")
	}
	if !isHexAddress(helper) {
		return nil, fmt.Errorf("ensverifier: universal helper must be a 0x-prefixed 20-byte address, got %q", helper)
	}
	r := &RPC{
		rpcURL:  rpcURL,
		rpcHost: u.Host,
		chainID: chainID,
		helper:  helper,
		client: &http.Client{
			Timeout: defaultRPCTimeout,
			// The endpoint is pinned by configuration: a redirect would
			// send the control-path read somewhere unconfigured.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		log:           zerolog.Nop(),
		pinRetryDelay: defaultPinRetryDelay,
	}
	for _, o := range opts {
		o(r)
	}
	return r, nil
}

// CheckChain confirms the endpoint serves the configured chain
// (eth_chainId). A mismatch returns an error wrapping
// ErrChainIDMismatch; a transport failure returns ENS_CHAIN_UNAVAILABLE.
// Once confirmed, the result is cached for the verifier's lifetime.
func (r *RPC) CheckChain(ctx context.Context) error {
	if r.chainVerified.Load() {
		return nil
	}
	got, err := r.quantity(ctx, "eth_chainId")
	if err != nil {
		return err
	}
	if got != r.chainID {
		r.log.Error().Str("rpcHost", r.rpcHost).Uint64("endpointChainId", got).Uint64("configuredChainId", r.chainID).
			Msg("ens rpc endpoint serves a different chain than ens.chain-id")
		return fmt.Errorf("%w: endpoint reports %d, configured %d", ErrChainIDMismatch, got, r.chainID)
	}
	if r.chainVerified.CompareAndSwap(false, true) {
		r.log.Info().Str("rpcHost", r.rpcHost).Uint64("chainId", got).Msg("ens rpc endpoint chain confirmed")
	}
	return nil
}

// quantity performs a parameterless JSON-RPC call returning a hex
// quantity (eth_chainId) and decodes it.
func (r *RPC) quantity(ctx context.Context, method string) (uint64, error) {
	raw, rerr, err := r.call(ctx, method, []any{})
	if err != nil {
		return 0, err
	}
	if rerr != nil {
		return 0, r.nodeError(method, rerr)
	}
	var q string
	if err := json.Unmarshal(raw, &q); err != nil {
		return 0, r.unavailable("decode "+method, err)
	}
	n, err := strconv.ParseUint(strings.TrimPrefix(q, "0x"), 16, 64)
	if err != nil {
		return 0, r.unavailable("parse "+method, err)
	}
	return n, nil
}

// blockPin fixes the reads of one binding check to a single canonical
// block, named by hash. A nil pin reads the latest block: the advisory
// lookup, which makes one read and binds nothing.
type blockPin struct {
	hash   string // 0x-prefixed 32-byte block hash
	number string // the node's hex quantity, logged only; reads are selected by hash
	// retried records that this check has spent its single retry of a
	// read the answering backend could not serve at the pinned block.
	retried bool
}

// param renders the block parameter of a state read: an EIP-1898 block
// object for a pin, the latest tag otherwise. requireCanonical makes
// the node refuse a block that has been reorged out instead of
// answering from a stale fork.
func (p *blockPin) param() any {
	if p == nil {
		return blockLatest
	}
	return map[string]any{"blockHash": p.hash, "requireCanonical": true}
}

// latestBlock selects the block a binding check is pinned to: the
// endpoint's current head, identified by hash.
func (r *RPC) latestBlock(ctx context.Context) (*blockPin, error) {
	const method = "eth_getBlockByNumber"
	raw, rerr, err := r.call(ctx, method, []any{blockLatest, false})
	if err != nil {
		return nil, err
	}
	if rerr != nil {
		return nil, r.nodeError(method, rerr)
	}
	// A null result (no head yet) decodes to the zero header and fails
	// the hash check below.
	var header struct {
		Hash   string `json:"hash"`
		Number string `json:"number"`
	}
	if err := json.Unmarshal(raw, &header); err != nil {
		return nil, r.unavailable("decode "+method, err)
	}
	if !isBlockHash(header.Hash) {
		return nil, r.unavailable("decode "+method+": no block hash", nil)
	}
	return &blockPin{hash: header.Hash, number: header.Number}, nil
}

// stateRead performs one state read (eth_call, eth_getCode) of subject
// at the given pin.
//
// A node may answer a pinned read with a JSON-RPC error that is not an
// execution revert, or with a null result: the block is unknown to the
// answering backend (a load-balanced endpoint whose backends are not all
// at the head yet), is no longer canonical, or the node failed. None of
// these says anything about the owner or the signature, so the read is
// retried once per binding check after a short pause, at the same pin,
// and whatever the retry returns is handed to the caller, which maps a
// remaining node error or null result to ENS_CHAIN_UNAVAILABLE. Reads
// are never moved to another block: the checks of one proof all
// describe the same chain state or the proof is not judged at all.
func (r *RPC) stateRead(ctx context.Context, method string, subject any, at *blockPin) (json.RawMessage, *rpcError, error) {
	params := []any{subject, at.param()}
	raw, rerr, err := r.call(ctx, method, params)
	if err != nil || at == nil || at.retried || !blockNotServed(raw, rerr) {
		return raw, rerr, err
	}
	at.retried = true
	r.log.Debug().Str("method", method).Str("blockHash", at.hash).Msg("pinned ens read not served; retrying once")
	timer := time.NewTimer(r.pinRetryDelay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil, nil, r.unavailable(method+" retry wait", ctx.Err())
	case <-timer.C:
	}
	return r.call(ctx, method, params)
}

// blockNotServed reports whether a pinned read's answer is neither a
// result nor an execution revert, i.e. the node did not evaluate the
// read at the pinned block.
func blockNotServed(raw json.RawMessage, rerr *rpcError) bool {
	if rerr != nil {
		_, isRevert := rerr.revertData()
		return !isRevert
	}
	return isNullResult(raw)
}

// isNullResult reports a missing or JSON-null result member.
func isNullResult(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null"))
}

// ensureChain runs CheckChain before the first control-path read and
// maps a mismatch to the generic retryable chain error (the real cause
// is logged by CheckChain; nothing about the endpoint is echoed).
func (r *RPC) ensureChain(ctx context.Context) error {
	err := r.CheckChain(ctx)
	if errors.Is(err, ErrChainIDMismatch) {
		return domain.NewUnavailableError("ENS_CHAIN_UNAVAILABLE", "chain read failed")
	}
	return err
}

// ResolveOwner resolves the name's current owner as a CAIP-10 account
// (advisory). A name with no current owner yields "" (not an error).
func (r *RPC) ResolveOwner(ctx context.Context, name string) (string, error) {
	if err := r.ensureChain(ctx); err != nil {
		return "", err
	}
	owner, err := r.findExactOwner(ctx, name, nil)
	if err != nil {
		return "", err
	}
	if owner == "" {
		r.log.Debug().Str("name", name).Msg("ens name has no current owner (advisory)")
		return "", nil
	}
	return caip10(r.chainID, owner), nil
}

// VerifyControl resolves the owner on-chain at verify time and requires
// the signature over signingInput to prove control by that owner. A
// 65-byte signature that recovers to the owner is accepted (an EOA, or
// an EIP-7702-delegated EOA signing with its own key); otherwise, if
// the owner has code, the signature is checked with ERC-1271
// isValidSignature against the framing's digest.
//
// Every read is pinned to one canonical block: the endpoint's latest
// block, selected once (eth_getBlockByNumber) and then named by hash in
// an EIP-1898 block object with requireCanonical on the owner lookup,
// the code read, and the ERC-1271 call. The owner, its code, and its
// ERC-1271 answer therefore describe the same chain state, at the head
// the endpoint reported, even behind a load-balanced endpoint and
// across a reorg. A block the answering backend does not have yet, or
// one that is no longer canonical, is ENS_CHAIN_UNAVAILABLE (retryable)
// after one bounded retry (see stateRead), never a verdict on the owner
// or the signature.
// It returns the owner CAIP-10 account to seal.
func (r *RPC) VerifyControl(ctx context.Context, name, signingInput string, sig port.EthSignature) (string, error) {
	if err := r.ensureChain(ctx); err != nil {
		return "", err
	}
	block, err := r.latestBlock(ctx)
	if err != nil {
		return "", err
	}
	owner, err := r.findExactOwner(ctx, name, block)
	if err != nil {
		return "", err
	}
	if owner == "" {
		r.log.Warn().Str("name", name).Msg("ens control proof rejected: name has no current owner")
		return "", domain.NewValidationError("ENS_NAME_UNOWNED", "the name resolves to no current owner")
	}
	path, err := r.verifyOwnerSignature(ctx, owner, signingInput, sig, block)
	if err != nil {
		r.log.Warn().Str("name", name).Str("owner", owner).Err(err).Msg("ens control proof rejected")
		return "", err
	}
	r.log.Info().Str("name", name).Str("owner", owner).Str("path", path).
		Str("block", block.number).Str("blockHash", block.hash).
		Msg("ens control proof verified")
	return caip10(r.chainID, owner), nil
}

// verifyOwnerSignature checks sig against owner and reports which path
// accepted it ("eoa" or "erc1271").
func (r *RPC) verifyOwnerSignature(ctx context.Context, owner, signingInput string, sig port.EthSignature, block *blockPin) (string, error) {
	raw, err := decodeSignature(sig.Signature)
	if err != nil {
		return "", err
	}
	digest, err := proofDigest(r.chainID, signingInput, sig.Encoding)
	if err != nil {
		return "", err
	}
	if len(raw) == 65 {
		if signer, rerr := recoverRawSigner(r.chainID, signingInput, sig.Encoding, raw); rerr == nil && signer == owner {
			return "eoa", nil
		}
	}
	isContract, err := r.hasCode(ctx, owner, block)
	if err != nil {
		return "", err
	}
	if !isContract {
		return "", domain.NewValidationError("ENS_SIGNATURE_INVALID",
			"the signature was not produced by the name's current owner")
	}
	if err := r.isValidSignature(ctx, owner, digest, raw, block); err != nil {
		return "", err
	}
	return "erc1271", nil
}

// findExactOwner performs the UniversalHelper.findExactOwner(bytes)
// eth_call at block (nil reads latest) and returns the owner as an
// EIP-55 address, or "" when the name has no current owner: a zero
// result, or a registry on the walk reverting (the canonical walk
// cannot produce an owner).
func (r *RPC) findExactOwner(ctx context.Context, name string, block *blockPin) (string, error) {
	dns, err := dnsEncode(name)
	if err != nil {
		return "", domain.NewValidationError("ENS_BAD_FORMAT", err.Error())
	}
	calldata := "0x" + findExactOwnerSelector + hex.EncodeToString(encodeBytesArg(dns))
	result, revert, err := r.ethCall(ctx, r.helper, calldata, block)
	if err != nil {
		return "", err
	}
	if revert != nil {
		if hasSelector(revert.data, resolutionErrorSelector) {
			// A registry on the walk reverted: the canonical walk cannot
			// produce an owner for this name. Deterministic for the
			// chain state, so it is "no owner", not a retryable error.
			r.log.Warn().Str("name", name).Msg("a registry on the ens owner walk reverted; treating the name as unowned")
			return "", nil
		}
		r.log.Error().Str("name", name).Str("helper", r.helper).Int("rpcCode", revert.code).
			Msg("ens owner lookup reverted; check that ens.universal-helper is the UniversalHelper on this chain")
		return "", domain.NewUnavailableError("ENS_CHAIN_UNAVAILABLE", "chain read failed")
	}
	owner, ok := decodeAddressWord(result)
	if !ok {
		r.log.Error().Str("name", name).Str("helper", r.helper).Int("resultBytes", len(result)).
			Msg("ens owner lookup returned an unexpected result shape; check ens.universal-helper")
		return "", domain.NewUnavailableError("ENS_CHAIN_UNAVAILABLE", "chain read failed")
	}
	if isZero(owner) {
		return "", nil
	}
	eip55, err := anscrypto.ChecksumAddress(owner)
	if err != nil {
		// SAFETY: decodeAddressWord returns exactly 20 bytes, so
		// ChecksumAddress cannot fail here; handled defensively.
		return "", domain.NewUnavailableError("ENS_CHAIN_UNAVAILABLE", "chain read failed")
	}
	return eip55, nil
}

// hasCode reports whether account has contract code at block
// (eth_getCode).
func (r *RPC) hasCode(ctx context.Context, account string, block *blockPin) (bool, error) {
	raw, rerr, err := r.stateRead(ctx, "eth_getCode", account, block)
	if err != nil {
		return false, err
	}
	if rerr != nil {
		return false, r.nodeError("eth_getCode", rerr)
	}
	code, ok := decodeHexResult(raw)
	if !ok {
		return false, r.unavailable("decode eth_getCode", nil)
	}
	return len(code) > 0, nil
}

// isValidSignature runs ERC-1271 isValidSignature(digest, sig) against
// the owner contract. Only the exact magic word affirms; a revert or any
// other return value is ENS_SIGNATURE_INVALID (profile §8).
func (r *RPC) isValidSignature(ctx context.Context, owner string, digest, sig []byte, block *blockPin) error {
	var buf bytes.Buffer
	buf.Write(digest)
	buf.Write(uint256(2 * abiWord)) // offset of the dynamic bytes argument
	buf.Write(encodeBytesTail(sig))
	result, revert, err := r.ethCall(ctx, owner, "0x"+isValidSignatureSelector+hex.EncodeToString(buf.Bytes()), block)
	if err != nil {
		return err
	}
	if revert != nil || len(result) < abiWord || !bytes.Equal(result[:abiWord], erc1271MagicWord()) {
		return domain.NewValidationError("ENS_SIGNATURE_INVALID",
			"the owner contract did not affirm the signature (ERC-1271)")
	}
	return nil
}

// erc1271MagicWord is the ABI-encoded bytes4 magic value 0x1626ba7e
// (left-aligned in a 32-byte word) an affirming ERC-1271 account returns.
func erc1271MagicWord() []byte {
	w := make([]byte, abiWord)
	copy(w, []byte{0x16, 0x26, 0xba, 0x7e})
	return w
}

// revertError is an eth_call that executed and reverted, with its revert
// data (possibly empty). Callers decide what a revert means on their path.
type revertError struct {
	code int
	data []byte
}

// ethCall issues one eth_call to `to` at block. It returns the decoded return
// data, or a revertError when the call reverted. Transport and node
// failures, including a pinned block the node does not serve, map to a
// retryable ENS_CHAIN_UNAVAILABLE with no endpoint detail echoed; an
// ERC-3668 OffchainLookup anywhere in the revert data maps to the
// non-retryable ENS_OFFCHAIN_LOOKUP_BLOCKED.
func (r *RPC) ethCall(ctx context.Context, to, data string, block *blockPin) ([]byte, *revertError, error) {
	raw, rerr, err := r.stateRead(ctx, "eth_call", map[string]string{"to": to, "data": data}, block)
	if err != nil {
		return nil, nil, err
	}
	if rerr != nil {
		revertData, isRevert := rerr.revertData()
		if containsOffchainLookup(revertData, 0) {
			r.log.Warn().Str("to", to).Int("rpcCode", rerr.Code).Msg("control-path offchain lookup blocked")
			return nil, nil, domain.NewValidationError("ENS_OFFCHAIN_LOOKUP_BLOCKED",
				"a control-path call attempted an ERC-3668 offchain lookup")
		}
		if isRevert {
			r.log.Debug().Str("to", to).Int("rpcCode", rerr.Code).Int("revertBytes", len(revertData)).
				Msg("eth_call reverted")
			return nil, &revertError{code: rerr.Code, data: revertData}, nil
		}
		return nil, nil, r.nodeError("eth_call", rerr)
	}
	result, ok := decodeHexResult(raw)
	if !ok {
		return nil, nil, r.unavailable("decode eth_call result", nil)
	}
	return result, nil, nil
}

// rpcError is a JSON-RPC error object.
type rpcError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

// revertData extracts revert bytes from the error and reports whether
// the error is an execution revert (as opposed to a node failure such as
// a rate limit or a block the node does not serve). Providers carry
// revert data either as a hex string or nested in an object's "data"
// member; a revert is signalled by code 3 or by an "execution reverted"
// message.
//
// Hex data alone does not make an error a revert: a node may attach
// diagnostics (a block hash, say) to a "block not found" error, and a
// revert is a verdict on the owner or the signature. An error that is
// not recognizably a revert is a node failure, which is retryable.
func (e *rpcError) revertData() ([]byte, bool) {
	data := extractRevertHex(e.Data, 0)
	isRevert := e.Code == rpcCodeExecutionReverted || strings.Contains(strings.ToLower(e.Message), "revert")
	return data, isRevert
}

func extractRevertHex(raw json.RawMessage, depth int) []byte {
	if len(raw) == 0 || depth > 2 {
		return nil
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
		if err != nil {
			return nil
		}
		return b
	}
	var obj struct {
		Data json.RawMessage `json:"data"`
	}
	if json.Unmarshal(raw, &obj) == nil {
		return extractRevertHex(obj.Data, depth+1)
	}
	return nil
}

// call performs one JSON-RPC request. It returns the raw result, or the
// JSON-RPC error object, or a domain error for transport-level failure
// (logged here with the endpoint host only).
func (r *RPC) call(ctx context.Context, method string, params []any) (json.RawMessage, *rpcError, error) {
	reqBody, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		// SAFETY: params are fixed strings, bools, and maps of them, and
		// always marshal; handled defensively.
		return nil, nil, r.unavailable("marshal "+method, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.rpcURL, bytes.NewReader(reqBody))
	if err != nil {
		// SAFETY: method is POST and rpcURL was validated http(s) in
		// NewRPC, so construction cannot fail here; handled defensively.
		return nil, nil, r.unavailable("build "+method+" request", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, nil, r.unavailable(method+" transport", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRPCResponse))
	if err != nil {
		return nil, nil, r.unavailable("read "+method+" response", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, nil, r.unavailable(fmt.Sprintf("%s http status %d", method, resp.StatusCode), nil)
	}
	var out struct {
		Result json.RawMessage `json:"result"`
		Error  *rpcError       `json:"error"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, nil, r.unavailable("decode "+method+" response", err)
	}
	if out.Error != nil {
		return nil, out.Error, nil
	}
	return out.Result, nil, nil
}

// nodeError logs a JSON-RPC error object returned by the node (a rate
// limit, a pruned block, …) and returns the generic retryable chain
// error. The node's message is logged truncated, never returned.
func (r *RPC) nodeError(method string, rerr *rpcError) error {
	msg := rerr.Message
	if len(msg) > maxLoggedRPCMessage {
		msg = msg[:maxLoggedRPCMessage] + "…"
	}
	r.log.Error().Str("rpcHost", r.rpcHost).Str("method", method).Int("rpcCode", rerr.Code).Str("rpcMessage", msg).
		Msg("ens rpc node error")
	return domain.NewUnavailableError("ENS_CHAIN_UNAVAILABLE", "chain read failed")
}

// unavailable logs a transport-level failure and returns the generic
// retryable chain error. The endpoint URL is never logged or returned
// (it may embed an API key): a *url.Error is unwrapped to its cause and
// only the host is recorded.
func (r *RPC) unavailable(op string, cause error) error {
	ev := r.log.Error().Str("op", op).Str("rpcHost", r.rpcHost)
	if cause != nil {
		var ue *url.Error
		if errors.As(cause, &ue) {
			cause = ue.Err
		}
		ev = ev.Err(cause)
	}
	ev.Msg("ens chain read failed")
	return domain.NewUnavailableError("ENS_CHAIN_UNAVAILABLE", "chain read failed")
}

// containsOffchainLookup reports whether revert data is an ERC-3668
// OffchainLookup, directly or wrapped (possibly repeatedly) in the
// helper's ResolutionError(address,bytes).
func containsOffchainLookup(data []byte, depth int) bool {
	if hasSelector(data, offchainLookupSelector) {
		return true
	}
	if depth >= maxRevertUnwrapDepth || !hasSelector(data, resolutionErrorSelector) {
		return false
	}
	inner, ok := decodeResolutionErrorData(data)
	return ok && containsOffchainLookup(inner, depth+1)
}

// decodeResolutionErrorData returns the errorData bytes of an
// ABI-encoded ResolutionError(address,bytes) revert.
func decodeResolutionErrorData(data []byte) ([]byte, bool) {
	args := data[4:]
	if len(args) < 2*abiWord {
		return nil, false
	}
	offset, ok := wordToInt(args[abiWord : 2*abiWord])
	if !ok || offset+abiWord > len(args) {
		return nil, false
	}
	length, ok := wordToInt(args[offset : offset+abiWord])
	start := offset + abiWord
	if !ok || length > len(args)-start {
		return nil, false
	}
	return args[start : start+length], true
}

// wordToInt decodes a 32-byte ABI uint that must fit comfortably in an int.
func wordToInt(w []byte) (int, bool) {
	if !isZero(w[:abiWord-4]) {
		return 0, false
	}
	return int(binary.BigEndian.Uint32(w[abiWord-4:])), true
}

func hasSelector(data []byte, selectorHex string) bool {
	return len(data) >= 4 && hex.EncodeToString(data[:4]) == selectorHex
}

// decodeAddressWord strictly decodes a single ABI address return value:
// exactly one 32-byte word whose high 12 bytes are zero.
func decodeAddressWord(result []byte) ([]byte, bool) {
	if len(result) != abiWord || !isZero(result[:12]) {
		return nil, false
	}
	return result[12:], true
}

// decodeHexResult decodes a JSON-RPC hex-string result ("0x…").
func decodeHexResult(raw json.RawMessage) ([]byte, bool) {
	var s string
	if json.Unmarshal(raw, &s) != nil || !strings.HasPrefix(s, "0x") {
		return nil, false
	}
	b, err := hex.DecodeString(s[2:])
	return b, err == nil
}

// dnsEncode returns the DNS wire-format encoding of an ENS name: each
// label length-prefixed, terminated by a zero byte.
func dnsEncode(name string) ([]byte, error) {
	var buf bytes.Buffer
	for _, label := range strings.Split(name, ".") {
		if l := len(label); l == 0 || l > maxDNSLabelLen {
			return nil, fmt.Errorf("invalid label (length %d)", l)
		}
		buf.WriteByte(byte(len(label))) //nolint:gosec // G115: label length is bounds-checked to <= 255 above
		buf.WriteString(label)
	}
	buf.WriteByte(0)
	return buf.Bytes(), nil
}

// encodeBytesArg ABI-encodes a single dynamic bytes argument:
// offset(0x20) || length || right-padded data.
func encodeBytesArg(data []byte) []byte {
	return append(uint256(abiWord), encodeBytesTail(data)...)
}

// encodeBytesTail ABI-encodes the tail of a dynamic bytes value:
// length || right-padded data.
func encodeBytesTail(data []byte) []byte {
	out := uint256(uint64(len(data)))
	padded := make([]byte, (len(data)+abiWord-1)/abiWord*abiWord)
	copy(padded, data)
	return append(out, padded...)
}

func uint256(n uint64) []byte {
	b := make([]byte, abiWord)
	binary.BigEndian.PutUint64(b[abiWord-8:], n)
	return b
}

func isZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func isHexAddress(s string) bool {
	return isHexOfLen(s, 20)
}

// isBlockHash reports whether s is a 0x-prefixed 32-byte hash.
func isBlockHash(s string) bool {
	return isHexOfLen(s, 32)
}

func isHexOfLen(s string, n int) bool {
	if len(s) != 2+2*n || !strings.HasPrefix(s, "0x") {
		return false
	}
	_, err := hex.DecodeString(s[2:])
	return err == nil
}

// compile-time conformance.
var _ port.ENSControlVerifier = (*RPC)(nil)
