// Package smoke exercises the raw generated API from a separate Go package.
package smoke

import (
	"bytes"
	"crypto/ecdh"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	syntra "example.com/syntra-uniffi-smoke/syntra"
)

const (
	// Use the same bootstrap inputs as the SDK loopback fixture.
	scope        = "fixture"
	principal    = "fixture-principal"
	method       = "/fixture.Transport/Echo"
	enrollMethod = "/fixture.Transport/Public"
	timeoutMs    = 5000
)

type callbacks struct {
	entered  chan struct{}
	release  chan struct{}
	returned chan struct{}
}

// LookupKey rejects Returning mode, which this fixture does not provision.
func (*callbacks) LookupKey(ctx *syntra.WorkContext, _ syntra.KeyLookup) (*[]byte, error) {
	defer ctx.Destroy()
	return nil, nil
}

// BindingActive reports that there is no Returning binding.
func (*callbacks) BindingActive(syntra.VerifiedChannel) (bool, error) {
	return false, nil
}

// Admit accepts only the expected loopback bootstrap credential.
func (*callbacks) Admit(ctx *syntra.WorkContext, channel syntra.VerifiedChannel, credential []byte) (*string, error) {
	defer ctx.Destroy()
	if ctx.IsCancelled() || channel.Mode != syntra.ChannelModeBootstrap || !bytes.Equal(credential, []byte("loopback")) {
		return nil, nil
	}
	value := principal
	return &value, nil
}

// Handle echoes the payload, blocking the second call until shutdown is tested.
func (cb *callbacks) Handle(ctx *syntra.WorkContext, peer syntra.BoundPeer, name string, payload []byte) (syntra.RpcReply, error) {
	if peer.Principal != principal || name != method || ctx.IsCancelled() {
		ctx.Destroy()
		return nil, syntra.NewCallbackErrorFailed()
	}
	if string(payload) == "hold" {
		defer close(cb.returned)
		close(cb.entered)
		<-cb.release
	}
	ctx.Destroy()
	return syntra.RpcReplyPayload{Bytes: payload}, nil
}

// TestTCPCallbackAndJoinedClose checks bytes across TCP and the foreign callback
// boundary, then verifies shutdown cannot succeed while Go work is still active.
func TestTCPCallbackAndJoinedClose(t *testing.T) {
	key, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	cb := &callbacks{entered: make(chan struct{}), release: make(chan struct{}), returned: make(chan struct{})}
	host, err := syntra.ListenTcp(syntra.TcpHostConfig{
		Address: "127.0.0.1:0", Scope: scope, ServerKeyId: 5, ServerPrivateKey: key.Bytes(),
		Modes: []syntra.ChannelMode{syntra.ChannelModeBootstrap}, MaxConnections: 4,
		AttemptTimeoutMs: timeoutMs,
		MethodRules: []syntra.MethodRule{{Principal: principal, Mode: syntra.ChannelModeBootstrap,
			Method: method, Admission: syntra.AdmissionAllow}},
	}, cb)
	if err != nil {
		t.Fatalf("ListenTcp: %v", err)
	}
	t.Cleanup(func() {
		defer host.Destroy()
		if err := host.Close(timeoutMs); err != nil {
			t.Errorf("cleanup host.Close: %v", err)
		}
	})
	cancel := syntra.NewCancellation()
	t.Cleanup(cancel.Destroy)
	client, err := syntra.ConnectTcp(syntra.TcpClientConfig{
		Address: host.LocalAddress(), Scope: scope, ServerKeyId: 5, ServerPublicKey: key.PublicKey().Bytes(),
		Credential: []byte("loopback"), Mode: syntra.ChannelModeBootstrap, Handle: make([]byte, 8),
		AttemptTimeoutMs: timeoutMs,
	}, cancel)
	if err != nil {
		t.Fatalf("ConnectTcp: %v", err)
	}
	t.Cleanup(func() {
		defer client.Destroy()
		if err := client.Close(); err != nil {
			t.Errorf("client.Close: %v", err)
		}
	})
	payload := []byte{0, 0xff, 42}
	if got, err := client.Call(method, payload, timeoutMs, cancel); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("echo: payload match=%t, err=%v", bytes.Equal(got, payload), err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = client.Call(method, []byte("hold"), timeoutMs, cancel)
	}()
	unblock := sync.OnceFunc(func() { close(cb.release) })
	defer func() {
		unblock()
		<-done // Do not destroy the client or cancellation handle during Call.
	}()
	select {
	case <-cb.entered:
	case <-done:
		t.Fatal("call returned without entering the blocked callback")
	case <-time.After(time.Duration(timeoutMs) * time.Millisecond):
		t.Fatal("timed out waiting for the blocked callback")
	}
	if err := host.Close(25); !errors.Is(err, syntra.ErrTransportErrorShutdownIncomplete) {
		t.Fatalf("Close with callback blocked: want ShutdownIncomplete, got %v", err)
	}
	unblock()
	if err := host.Close(timeoutMs); err != nil {
		t.Fatalf("Close after releasing callback: %v", err)
	}
	select {
	case <-cb.returned:
	default:
		t.Fatal("Close succeeded before the Go callback returned")
	}
}

// terminalCallbacks supplies exact durable evidence from the fixture's recorded mutation.
type terminalCallbacks struct {
	mu        sync.Mutex
	committed *syntra.TerminalClaim
}

// LookupKey provides a fixture key only for the configured Returning binding.
func (*terminalCallbacks) LookupKey(ctx *syntra.WorkContext, lookup syntra.KeyLookup) (*[]byte, error) {
	defer ctx.Destroy()
	if ctx.IsCancelled() || lookup.Epoch != 1 || !bytes.Equal(lookup.Handle, bytes.Repeat([]byte{1}, 8)) {
		return nil, nil
	}
	key := bytes.Repeat([]byte{7}, 32)
	return &key, nil
}

// BindingActive rejects: the opt-in listener must use typed evidence instead.
func (*terminalCallbacks) BindingActive(syntra.VerifiedChannel) (bool, error) { return false, nil }

// Admit binds the fixture credential to one Returning peer.
func (*terminalCallbacks) Admit(ctx *syntra.WorkContext, ch syntra.VerifiedChannel, credential []byte) (*string, error) {
	defer ctx.Destroy()
	if ctx.IsCancelled() || ch.Mode != syntra.ChannelModeReturning || string(credential) != "loopback" {
		return nil, nil
	}
	p := principal
	return &p, nil
}

// Handle must not run for expired or retiring requests in this smoke test.
func (*terminalCallbacks) Handle(ctx *syntra.WorkContext, _ syntra.BoundPeer, _ string, _ []byte) (syntra.RpcReply, error) {
	defer ctx.Destroy()
	return nil, syntra.NewCallbackErrorFailed()
}

// RequestCap expires only the fixture's first request.
func (*terminalCallbacks) RequestCap(ctx *syntra.WorkContext, _ syntra.BoundPeer, _ string, payload []byte) (*uint32, error) {
	defer ctx.Destroy()
	if string(payload) != "expire" {
		return nil, nil
	}
	var expired uint32
	return &expired, nil
}

// PrepareTerminal validates the opaque request without mutating fixture authority.
func (*terminalCallbacks) PrepareTerminal(ctx *syntra.WorkContext, _ syntra.BoundPeer, _ string, payload []byte) (syntra.TerminalDecision, error) {
	defer ctx.Destroy()
	if ctx.IsCancelled() || string(payload) != "retire" {
		return syntra.TerminalDecisionReject{}, nil
	}
	return syntra.TerminalDecisionRetire{ExpectedRevision: 7, Operation: []byte("recorded-op")}, nil
}

// ObserveTerminal selects the second predeclared result only after commit.
func (cb *terminalCallbacks) ObserveTerminal(ctx *syntra.WorkContext, _ syntra.VerifiedChannel, _ *syntra.TerminalClaim) (syntra.TerminalEvidence, error) {
	defer ctx.Destroy()
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if cb.committed == nil {
		return syntra.TerminalEvidenceActive{Revision: 7}, nil
	}
	return syntra.TerminalEvidenceOwnedOutcome{Reservation: cb.committed.Reservation, ExpectedRevision: 7, Revision: 8, OutcomeId: 2}, nil
}

// CommitTerminal records only the exact reservation received from Rust.
func (cb *terminalCallbacks) CommitTerminal(ctx *syntra.WorkContext, _ syntra.VerifiedChannel, claim syntra.TerminalClaim) error {
	defer ctx.Destroy()
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if ctx.IsCancelled() || cb.committed != nil || claim.ExpectedRevision != 7 || claim.Principal != principal || claim.Method != method || len(claim.Reservation) != 32 || string(claim.Operation) != "recorded-op" {
		return syntra.NewCallbackErrorFailed()
	}
	cb.committed = &claim
	return nil
}

// TestTCPRequestTimingAndTerminalReceipt exercises both new hooks over generated cgo bindings.
func TestTCPRequestTimingAndTerminalReceipt(t *testing.T) {
	key, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	cb := &terminalCallbacks{}
	mode := syntra.ChannelModeReturning
	host, err := syntra.ListenTcpWithRequestPolicy(syntra.TcpHostConfig{
		Address: "127.0.0.1:0", Scope: scope, ServerKeyId: 5, ServerPrivateKey: key.Bytes(),
		Modes: []syntra.ChannelMode{mode}, MaxConnections: 4, AttemptTimeoutMs: timeoutMs,
		MethodRules: []syntra.MethodRule{{Principal: principal, Mode: mode, Method: method, Admission: syntra.AdmissionAllow}},
	}, cb, syntra.TcpRequestPolicy{BudgetMethods: []string{method}, TerminalMethods: []syntra.TerminalMethod{{Method: method, Payloads: [][]byte{[]byte("wrong"), []byte("exact")}}}}, cb)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		defer host.Destroy()
		if err := host.Close(timeoutMs); err != nil {
			t.Error(err)
		}
	}()
	cancel := syntra.NewCancellation()
	defer cancel.Destroy()
	authorizationKey := bytes.Repeat([]byte{7}, 32)
	client, err := syntra.ConnectTcp(syntra.TcpClientConfig{
		Address: host.LocalAddress(), Scope: scope, ServerKeyId: 5, ServerPublicKey: key.PublicKey().Bytes(),
		Credential: []byte("loopback"), Mode: mode, Handle: bytes.Repeat([]byte{1}, 8), Epoch: 1,
		AuthorizationKey: &authorizationKey, AttemptTimeoutMs: timeoutMs,
	}, cancel)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		defer client.Destroy()
		if err := client.Close(); err != nil {
			t.Error(err)
		}
	}()
	var deadline *syntra.TransportErrorRemoteRpc
	if _, err := client.Call(method, []byte("expire"), timeoutMs, cancel); !errors.As(err, &deadline) || deadline.Code != 4 {
		t.Fatalf("want remote deadline, got %v", err)
	}
	if payload, err := client.Call(method, []byte("retire"), timeoutMs, cancel); err != nil || string(payload) != "exact" {
		t.Fatalf("want exact receipt, got %q, %v", payload, err)
	}
	if _, err := client.Call(method, []byte("retire"), timeoutMs, cancel); err == nil {
		t.Fatal("retirement did not close the initiating peer")
	}
}

type acceptedSocket struct {
	id     uint64
	remote string
}

// cancelFuncObserver bridges Rust WorkContext cancellation into a Go callback.
type cancelFuncObserver struct {
	fn func()
}

// OnCancel invokes the registered Go cancellation function once.
func (o cancelFuncObserver) OnCancel() error {
	o.fn()
	return nil
}

// hostPolicyCallbacks records foreign callback entry without blocking Rust workers.
type hostPolicyCallbacks struct {
	terminalCallbacks // Terminal hooks are unused when TerminalMethods is empty.
	requireCredential bool
	authorizeDelay    time.Duration
	terminalErr       bool
	holdMethod        string
	entered           chan struct{}
	cancelObserved    chan struct{}
	revoked           atomic.Bool
	acceptedMu        sync.Mutex
	accepted          map[uint64]acceptedSocket
	lastAccepted      uint64
	emptyHellos       atomic.Int32
	authorized        atomic.Int32
	classified        atomic.Int32
	handled           atomic.Int32
	closedMu          sync.Mutex
	closedPeers       []uint64
}

// recordAccepted indexes accepted socket metadata by peer ID for concurrent connections.
func (cb *hostPolicyCallbacks) recordAccepted(id uint64, remote string) {
	cb.acceptedMu.Lock()
	defer cb.acceptedMu.Unlock()
	if cb.accepted == nil {
		cb.accepted = make(map[uint64]acceptedSocket)
	}
	cb.accepted[id] = acceptedSocket{id: id, remote: remote}
	cb.lastAccepted = id
}

// lookupAccepted retrieves the accepted socket metadata for an exact peer ID.
func (cb *hostPolicyCallbacks) lookupAccepted(id uint64) (acceptedSocket, bool) {
	cb.acceptedMu.Lock()
	defer cb.acceptedMu.Unlock()
	socket, ok := cb.accepted[id]
	return socket, ok
}

// latestAccepted returns the most recently accepted socket metadata for single-peer assertions.
func (cb *hostPolicyCallbacks) latestAccepted() (acceptedSocket, bool) {
	cb.acceptedMu.Lock()
	defer cb.acceptedMu.Unlock()
	socket, ok := cb.accepted[cb.lastAccepted]
	return socket, ok
}

// AcceptPeer captures the socket endpoint before the encrypted handshake.
func (cb *hostPolicyCallbacks) AcceptPeer(ctx *syntra.WorkContext, peer *syntra.TcpPeer) (bool, error) {
	defer ctx.Destroy()
	defer peer.Destroy()
	if ctx.IsCancelled() {
		return false, nil
	}
	cb.recordAccepted(peer.PeerId(), peer.RemoteAddress())
	return true, nil
}

// LookupPeerKey provides the fixture key only for the configured Returning route.
func (*hostPolicyCallbacks) LookupPeerKey(ctx *syntra.WorkContext, peer *syntra.TcpPeer, lookup syntra.KeyLookup) (*[]byte, error) {
	defer ctx.Destroy()
	defer peer.Destroy()
	if ctx.IsCancelled() || lookup.Scope != scope || lookup.Epoch != 1 || !bytes.Equal(lookup.Handle, bytes.Repeat([]byte{1}, 8)) {
		return nil, nil
	}
	key := bytes.Repeat([]byte{7}, 32)
	return &key, nil
}

// BindingActive reports whether the Returning binding is currently active.
func (cb *hostPolicyCallbacks) BindingActive(syntra.VerifiedChannel) (bool, error) {
	return !cb.revoked.Load(), nil
}

// Admit makes an explicit decision on the empty credential after channel proof.
func (cb *hostPolicyCallbacks) Admit(ctx *syntra.WorkContext, ch syntra.VerifiedChannel, credential []byte) (*string, error) {
	defer ctx.Destroy()
	if _, ok := cb.lookupAccepted(ch.PeerId); ctx.IsCancelled() || !ok || len(credential) != 0 {
		return nil, nil
	}
	cb.emptyHellos.Add(1)
	if cb.requireCredential {
		return nil, nil
	}
	switch ch.Mode {
	case syntra.ChannelModeBootstrap:
		p := "anonymous"
		return &p, nil
	case syntra.ChannelModeReturning:
		p := principal
		return &p, nil
	default:
		return nil, nil
	}
}

// Authorize gates Bootstrap enrollment and Returning account methods independently.
func (cb *hostPolicyCallbacks) Authorize(ctx *syntra.WorkContext, peer syntra.BoundPeer, name string) (syntra.Admission, error) {
	defer ctx.Destroy()
	if ctx.IsCancelled() {
		return syntra.AdmissionDeny, syntra.NewCallbackErrorFailed()
	}
	if cb.authorizeDelay > 0 {
		time.Sleep(cb.authorizeDelay)
	}
	cb.authorized.Add(1)
	if peer.Channel.Mode == syntra.ChannelModeBootstrap && peer.Principal == "anonymous" && name == enrollMethod {
		return syntra.AdmissionAllow, nil
	}
	if peer.Channel.Mode == syntra.ChannelModeReturning && peer.Principal == principal && (name == method || name == cb.holdMethod) {
		return syntra.AdmissionAllow, nil
	}
	return syntra.AdmissionDeny, nil
}

// OnPeerClosed records listener-local peer teardown before WaitClosed or Close finishes.
func (cb *hostPolicyCallbacks) OnPeerClosed(peerId uint64) error {
	cb.acceptedMu.Lock()
	delete(cb.accepted, peerId)
	cb.acceptedMu.Unlock()
	cb.closedMu.Lock()
	cb.closedPeers = append(cb.closedPeers, peerId)
	cb.closedMu.Unlock()
	return nil
}

// PrepareTerminal returns an explicit TerminalDecisionError when configured by the test.
func (cb *hostPolicyCallbacks) PrepareTerminal(ctx *syntra.WorkContext, _ syntra.BoundPeer, _ string, payload []byte) (syntra.TerminalDecision, error) {
	defer ctx.Destroy()
	if cb.terminalErr && string(payload) == "bad-input" {
		return syntra.TerminalDecisionError{Code: 3, Message: "invalid input"}, nil
	}
	return syntra.TerminalDecisionPassThrough{}, nil
}

// ObserveTerminal reports active binding state for host-policy terminal tests.
func (cb *hostPolicyCallbacks) ObserveTerminal(ctx *syntra.WorkContext, _ syntra.VerifiedChannel, _ *syntra.TerminalClaim) (syntra.TerminalEvidence, error) {
	defer ctx.Destroy()
	if cb.revoked.Load() {
		return syntra.TerminalEvidenceHardDenied{}, nil
	}
	return syntra.TerminalEvidenceActive{Revision: 7}, nil
}

// RequestCap observes classification without changing the request budget.
func (cb *hostPolicyCallbacks) RequestCap(ctx *syntra.WorkContext, _ syntra.BoundPeer, _ string, _ []byte) (*uint32, error) {
	defer ctx.Destroy()
	cb.classified.Add(1)
	return nil, nil
}

// Handle records dispatch and echoes the opaque bytes, optionally waiting on ObserveCancel.
func (cb *hostPolicyCallbacks) Handle(ctx *syntra.WorkContext, _ syntra.BoundPeer, name string, payload []byte) (syntra.RpcReply, error) {
	defer ctx.Destroy()
	if cb.holdMethod != "" && name == cb.holdMethod {
		cancelled := make(chan struct{})
		var once sync.Once
		reg := ctx.ObserveCancel(cancelFuncObserver{fn: func() {
			once.Do(func() { close(cancelled) })
		}})
		if reg == nil || *reg == nil {
			return nil, syntra.NewCallbackErrorFailed()
		}
		cancelReg := *reg
		defer func() {
			cancelReg.Cancel()
			cancelReg.Destroy()
		}()
		close(cb.entered)
		select {
		case <-cancelled:
			close(cb.cancelObserved)
			return syntra.RpcReplyError{Code: 1, Message: "cancelled"}, nil
		case <-time.After(3 * time.Second):
			return nil, syntra.NewCallbackErrorFailed()
		}
	}
	cb.handled.Add(1)
	return syntra.RpcReplyPayload{Bytes: payload}, nil
}

// startHostPolicyListener binds a dual-mode host-policy listener and registers cleanup.
func startHostPolicyListener(t *testing.T, key *ecdh.PrivateKey, cb *hostPolicyCallbacks, reqPolicy syntra.TcpRequestPolicy) (*syntra.TcpHost, *syntra.Cancellation) {
	t.Helper()
	host, err := syntra.ListenTcpWithHostPolicy(syntra.TcpHostConfig{
		Address: "127.0.0.1:0", Scope: scope, ServerKeyId: 5, ServerPrivateKey: key.Bytes(),
		Modes:          []syntra.ChannelMode{syntra.ChannelModeBootstrap, syntra.ChannelModeReturning},
		MaxConnections: 4, AttemptTimeoutMs: timeoutMs,
	}, syntra.TcpHostLimits{
		MaxCallbacks:          32,
		AuthorizeTimeoutMs:    500,
		TerminalReadTimeoutMs: 500,
		IdleFreshnessMs:       1200,
	}, cb, reqPolicy, cb, cb)
	if err != nil {
		t.Fatalf("ListenTcpWithHostPolicy: %v", err)
	}
	t.Cleanup(func() {
		defer host.Destroy()
		if err := host.Close(timeoutMs); err != nil {
			t.Errorf("host.Close: %v", err)
		}
	})
	cancel := syntra.NewCancellation()
	t.Cleanup(cancel.Destroy)
	return host, cancel
}

// connectEmptyHello dials the listener with an empty hello credential in the given mode.
func connectEmptyHello(t *testing.T, address string, pub []byte, mode syntra.ChannelMode, cancel *syntra.Cancellation) (*syntra.TcpClient, error) {
	t.Helper()
	cfg := syntra.TcpClientConfig{
		Address: address, Scope: scope, ServerKeyId: 5, ServerPublicKey: pub,
		Mode: mode, Handle: make([]byte, 8), Credential: []byte{}, AttemptTimeoutMs: timeoutMs,
	}
	if mode == syntra.ChannelModeReturning {
		authKey := bytes.Repeat([]byte{7}, 32)
		cfg.Handle = bytes.Repeat([]byte{1}, 8)
		cfg.Epoch = 1
		cfg.AuthorizationKey = &authKey
	}
	client, err := syntra.ConnectTcp(cfg, cancel)
	if client != nil {
		t.Cleanup(func() {
			defer client.Destroy()
			if err := client.Close(); err != nil {
				t.Errorf("client.Close: %v", err)
			}
		})
	}
	return client, err
}

// TestTCPHostPolicyEmptyHello verifies that the same empty hello credential yields
// Bootstrap-only access, Returning access for an active device, pre-Ready denial for a
// revoked device, and explicit rejection when the host requires a credential.
func TestTCPHostPolicyEmptyHello(t *testing.T) {
	key, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	pub := key.PublicKey().Bytes()

	t.Run("bootstrap", func(t *testing.T) {
		cb := &hostPolicyCallbacks{}
		host, cancel := startHostPolicyListener(t, key, cb, syntra.TcpRequestPolicy{BudgetMethods: []string{method}})
		address := host.LocalAddress()
		client, err := connectEmptyHello(t, address, pub, syntra.ChannelModeBootstrap, cancel)
		if err != nil {
			t.Fatalf("ConnectTcp with explicitly admitted empty Bootstrap hello: %v", err)
		}
		socket, ok := cb.latestAccepted()
		if !ok || socket.id == 0 {
			t.Fatal("AcceptPeer did not receive a socket generation")
		}
		remote, parseErr := netip.ParseAddrPort(socket.remote)
		if parseErr != nil || remote.Addr().String() != "127.0.0.1" || remote.Port() == 0 || socket.remote == address {
			t.Fatalf("AcceptPeer remote address %q, want a loopback client endpoint distinct from %q", socket.remote, address)
		}
		if got := cb.emptyHellos.Load(); got != 1 {
			t.Fatalf("valid empty hello reached Admit %d times, want 1", got)
		}
		var denied *syntra.TransportErrorRemoteRpc
		if _, err := client.Call(method, nil, timeoutMs, cancel); !errors.As(err, &denied) || denied.Code != 7 {
			t.Fatalf("want remote PERMISSION_DENIED for anonymous account RPC, got %v", err)
		}
		if auth, cap, handle := cb.authorized.Load(), cb.classified.Load(), cb.handled.Load(); auth != 1 || cap != 0 || handle != 0 {
			t.Fatalf("denied RPC callbacks (authorize, classify, handle) = (%d, %d, %d), want (1, 0, 0)", auth, cap, handle)
		}
		payload := []byte{0, 0xff, 42}
		if got, err := client.Call(enrollMethod, payload, timeoutMs, cancel); err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("Bootstrap enrollment RPC: payload match=%t, err=%v", bytes.Equal(got, payload), err)
		}
		if auth, cap, handle := cb.authorized.Load(), cb.classified.Load(), cb.handled.Load(); auth != 2 || cap != 0 || handle != 1 {
			t.Fatalf("total Bootstrap RPC callbacks (authorize, classify, handle) = (%d, %d, %d), want (2, 0, 1)", auth, cap, handle)
		}
	})

	t.Run("returning-active", func(t *testing.T) {
		cb := &hostPolicyCallbacks{}
		host, cancel := startHostPolicyListener(t, key, cb, syntra.TcpRequestPolicy{BudgetMethods: []string{method}})
		client, err := connectEmptyHello(t, host.LocalAddress(), pub, syntra.ChannelModeReturning, cancel)
		if err != nil {
			t.Fatalf("ConnectTcp with active Returning empty hello: %v", err)
		}
		if got := cb.emptyHellos.Load(); got != 1 {
			t.Fatalf("Returning empty hello reached Admit %d times, want 1", got)
		}
		payload := []byte("active-returning")
		if got, err := client.Call(method, payload, timeoutMs, cancel); err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("Returning account RPC: payload match=%t, err=%v", bytes.Equal(got, payload), err)
		}
		var denied *syntra.TransportErrorRemoteRpc
		if _, err := client.Call(enrollMethod, nil, timeoutMs, cancel); !errors.As(err, &denied) || denied.Code != 7 {
			t.Fatalf("want remote PERMISSION_DENIED for Returning enrollment RPC, got %v", err)
		}
		if auth, cap, handle := cb.authorized.Load(), cb.classified.Load(), cb.handled.Load(); auth != 2 || cap != 1 || handle != 1 {
			t.Fatalf("total Returning RPC callbacks (authorize, classify, handle) = (%d, %d, %d), want (2, 1, 1)", auth, cap, handle)
		}
	})

	t.Run("returning-revoked", func(t *testing.T) {
		cb := &hostPolicyCallbacks{}
		cb.revoked.Store(true)
		host, cancel := startHostPolicyListener(t, key, cb, syntra.TcpRequestPolicy{BudgetMethods: []string{method}})
		if _, err := connectEmptyHello(t, host.LocalAddress(), pub, syntra.ChannelModeReturning, cancel); err == nil {
			t.Fatal("ConnectTcp reached Ready despite revoked Returning binding")
		}
		if got := cb.emptyHellos.Load(); got != 0 {
			t.Fatalf("revoked Returning connection reached Admit %d times, want 0", got)
		}
		if got := cb.handled.Load(); got != 0 {
			t.Fatalf("revoked Returning connection handled %d RPCs, want 0", got)
		}
	})

	t.Run("credential-required", func(t *testing.T) {
		cb := &hostPolicyCallbacks{requireCredential: true}
		host, cancel := startHostPolicyListener(t, key, cb, syntra.TcpRequestPolicy{BudgetMethods: []string{method}})
		address := host.LocalAddress()
		for _, mode := range []syntra.ChannelMode{syntra.ChannelModeBootstrap, syntra.ChannelModeReturning} {
			if _, err := connectEmptyHello(t, address, pub, mode, cancel); err == nil {
				t.Fatalf("ConnectTcp reached Ready in mode %v despite Admit rejecting empty credentials", mode)
			}
		}
		if got := cb.emptyHellos.Load(); got != 2 {
			t.Fatalf("empty hello reached Admit %d times, want 2", got)
		}
		if got := cb.handled.Load(); got != 0 {
			t.Fatalf("credential-required host handled %d RPCs, want 0", got)
		}
	})
}

// TestTCPHostPolicyLimitsNotifyCancelAndClose exercises configured authorize/terminal
// limits, non-blocking TryNotify, TerminalDecisionError, WorkContext.ObserveCancel,
// and OnPeerClosed across the generated Go UniFFI boundary.
func TestTCPHostPolicyLimitsNotifyCancelAndClose(t *testing.T) {
	key, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	const waitMethod = "/fixture.Transport/Wait"
	cb := &hostPolicyCallbacks{
		authorizeDelay: 50 * time.Millisecond,
		terminalErr:    true,
		holdMethod:     waitMethod,
		entered:        make(chan struct{}),
		cancelObserved: make(chan struct{}),
	}
	reqPolicy := syntra.TcpRequestPolicy{
		BudgetMethods: []string{method},
		TerminalMethods: []syntra.TerminalMethod{{
			Method:   method,
			Payloads: [][]byte{[]byte("retired")},
		}},
	}
	host, err := syntra.ListenTcpWithHostPolicy(syntra.TcpHostConfig{
		Address: "127.0.0.1:0", Scope: scope, ServerKeyId: 5, ServerPrivateKey: key.Bytes(),
		Modes:          []syntra.ChannelMode{syntra.ChannelModeBootstrap, syntra.ChannelModeReturning},
		MaxConnections: 4, AttemptTimeoutMs: timeoutMs,
	}, syntra.TcpHostLimits{
		MaxCallbacks:          32,
		AuthorizeTimeoutMs:    500,
		TerminalReadTimeoutMs: 500,
		IdleFreshnessMs:       1200,
	}, cb, reqPolicy, cb, cb)
	if err != nil {
		t.Fatalf("ListenTcpWithHostPolicy: %v", err)
	}
	defer host.Destroy()

	cancel := syntra.NewCancellation()
	defer cancel.Destroy()
	client, err := connectEmptyHello(t, host.LocalAddress(), key.PublicKey().Bytes(), syntra.ChannelModeReturning, cancel)
	if err != nil {
		t.Fatalf("ConnectTcp: %v", err)
	}
	socket, ok := cb.latestAccepted()
	if !ok || socket.id == 0 {
		t.Fatal("AcceptPeer did not record socket generation")
	}
	peerID := socket.id

	// 1. Live Authorize delay (50 ms) succeeds under AuthorizeTimeoutMs=500.
	if got, err := client.Call(method, []byte("ok"), timeoutMs, cancel); err != nil || string(got) != "ok" {
		t.Fatalf("Call with 50ms Authorize: got %q, err=%v", got, err)
	}

	// 2. TerminalDecisionError returns INVALID_ARGUMENT (code 3) without running Handle.
	beforeHandle := cb.handled.Load()
	var remoteErr *syntra.TransportErrorRemoteRpc
	if _, err := client.Call(method, []byte("bad-input"), timeoutMs, cancel); !errors.As(err, &remoteErr) || remoteErr.Code != 3 || remoteErr.Message != "invalid input" {
		t.Fatalf("TerminalDecisionError: got %v, want INVALID_ARGUMENT", err)
	}
	if cb.handled.Load() != beforeHandle {
		t.Fatalf("TerminalDecisionError invoked Handle")
	}

	// 3. Non-blocking TryNotify delivers a notification to the client.
	if err := host.TryNotify(peerID, []byte("notify-payload")); err != nil {
		t.Fatalf("TryNotify: %v", err)
	}
	note, err := client.NextNotification(timeoutMs, cancel)
	if err != nil || note.Payload == nil || string(*note.Payload) != "notify-payload" {
		t.Fatalf("NextNotification: note=%+v err=%v", note, err)
	}

	// 4. WorkContext.ObserveCancel fires promptly on client RPC cancellation.
	rpcCancel := syntra.NewCancellation()
	defer rpcCancel.Destroy()
	callDone := make(chan error, 1)
	go func() {
		_, err := client.Call(waitMethod, nil, timeoutMs, rpcCancel)
		callDone <- err
	}()
	select {
	case <-cb.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("wait RPC did not enter Handle")
	}
	rpcCancel.Cancel()
	select {
	case <-cb.cancelObserved:
	case <-time.After(2 * time.Second):
		t.Fatal("WorkContext.ObserveCancel did not fire on client cancel")
	}
	<-callDone

	// 5. OnPeerClosed runs once for the accepted peer before host.Close returns.
	if err := host.Close(timeoutMs); err != nil {
		t.Fatalf("host.Close: %v", err)
	}
	cb.closedMu.Lock()
	closed := append([]uint64(nil), cb.closedPeers...)
	cb.closedMu.Unlock()
	if len(closed) != 1 || closed[0] != peerID {
		t.Fatalf("OnPeerClosed recorded %v, want [%d]", closed, peerID)
	}
}
