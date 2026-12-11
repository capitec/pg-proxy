package proxy

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"

	"pgproxy/internal/config"
)

// cancelListener accepts connections and reports the first 16 bytes of each.
func cancelListener(t *testing.T) (string, <-chan []byte) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	got := make(chan []byte, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				b := make([]byte, 16)
				_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
				if _, err := io.ReadFull(c, b); err == nil {
					got <- b
				}
			}(c)
		}
	}()
	return ln.Addr().String(), got
}

func cancelPacket(pid, secret uint32) []byte {
	b := make([]byte, 16)
	binary.BigEndian.PutUint32(b[0:], 16)
	binary.BigEndian.PutUint32(b[4:], cancelRequestCode)
	binary.BigEndian.PutUint32(b[8:], pid)
	binary.BigEndian.PutUint32(b[12:], secret)
	return b
}

func waitCancel(t *testing.T, got <-chan []byte, want []byte) {
	t.Helper()
	select {
	case b := <-got:
		if string(b) != string(want) {
			t.Fatalf("backend got %x, want %x", b, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancel request never reached the backend")
	}
}

// A CancelRequest is forwarded to the backend before any authentication:
// in JWT mode it used to be answered with a password request, and with
// REQUIRE_CLIENT_TLS a plaintext one was refused.
func TestCancelRequestForwarded(t *testing.T) {
	for _, tt := range []struct {
		name string
		cfg  func(addr string) Config
	}{
		{"JWT mode", func(addr string) Config {
			return Config{Mode: config.ModeBlocking, BackendAddr: addr, BackendSSLMode: "disable",
				Authenticator: testAuthenticator{}, Session: SessionPolicy{AllowJWTWithoutTLS: true}}
		}},
		{"client TLS required", func(addr string) Config {
			return Config{Mode: config.ModeBlocking, BackendAddr: addr, BackendSSLMode: "disable", RequireClientTLS: true}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			addr, got := cancelListener(t)
			p := New(tt.cfg(addr))
			if tt.name == "client TLS required" {
				p.tlsConfig = &tls.Config{} //nolint:gosec // never used: the cancel is plaintext
			}
			proxyClient, peer := regTCPPair(t)
			t.Cleanup(func() { _ = peer.Close() })
			go p.handleConnection(proxyClient)
			pkt := cancelPacket(1234, 5678)
			if _, err := peer.Write(pkt); err != nil {
				t.Fatal(err)
			}
			waitCancel(t, got, pkt)
		})
	}
}

// In shunt mode a cancel also reaches the session's shunt connection, under
// the shunt node's own key.
func TestCancelRequestRoutedToShuntNode(t *testing.T) {
	fastAddr, fastGot := cancelListener(t)
	shuntAddr, shuntGot := cancelListener(t)
	p := New(Config{Mode: config.ModeShunt, BackendAddr: fastAddr, BackendSSLMode: "disable", ShuntAddr: shuntAddr, ShuntSSLMode: "disable"})
	client, _ := net.Pipe()
	fastKey := cancelPacket(1, 2)[8:]
	shuntKey := cancelPacket(3, 4)[8:]
	p.noteBackendKey(client, fastKey)
	unregister := p.registerCancelRoute(client)
	p.noteShuntKey(client, shuntKey)

	p.forwardCancel(fastKey)
	waitCancel(t, fastGot, cancelPacket(1, 2))
	waitCancel(t, shuntGot, cancelPacket(3, 4))

	unregister()
	p.forwardCancel(fastKey)
	waitCancel(t, fastGot, cancelPacket(1, 2))
	select {
	case b := <-shuntGot:
		t.Fatalf("ended session's shunt node got %x", b)
	case <-time.After(200 * time.Millisecond):
	}
}

// The key the backend gives the client at startup is recorded for routing.
func TestStartupRecordsBackendKey(t *testing.T) {
	p := New(Config{})
	proxyClient, peer := regTCPPair(t)
	proxyServer, backend := regTCPPair(t)
	t.Cleanup(func() { _ = peer.Close(); _ = backend.Close() })
	go func() { _, _ = io.Copy(io.Discard, peer) }()
	go func() {
		_, _ = io.ReadFull(backend, make([]byte, 8))
		_, _ = backend.Write(append(append(regMsg(&pgproto3.AuthenticationOk{}),
			regMsg(&pgproto3.BackendKeyData{ProcessID: 7, SecretKey: []byte{0, 0, 0, 9}})...),
			regMsg(&pgproto3.ReadyForQuery{TxStatus: 'I'})...))
	}()
	body := []byte{0, 3, 0, 0, 0}
	if _, err := p.forwardStartupPhase(proxyClient, proxyServer, []byte{0, 0, 0, 9}, body); err != nil {
		t.Fatal(err)
	}
	v, ok := p.backendKeys.Load(proxyClient)
	if !ok || v.(backendKey) != backendKey(cancelPacket(7, 9)[8:]) {
		t.Fatalf("recorded key %v", v)
	}
}
