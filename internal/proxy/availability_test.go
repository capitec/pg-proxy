package proxy

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"pgproxy/internal/agent"
	"pgproxy/internal/config"

	"github.com/jackc/pgx/v5/pgproto3"
)

// countingListener accepts connections, counts them and holds them open
// without ever answering, like a stalled backend.
func countingListener(t *testing.T) (addr string, accepted *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	accepted = &atomic.Int32{}
	conns := make(chan net.Conn, 16)
	t.Cleanup(func() {
		_ = ln.Close()
		close(conns)
		for c := range conns {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			select {
			case conns <- c:
			default:
				_ = c.Close()
			}
		}
	}()
	return ln.Addr().String(), accepted
}

func testStartupMessage(user, database string) []byte {
	params := []byte("user\x00" + user + "\x00database\x00" + database + "\x00\x00")
	msg := make([]byte, 8+len(params))
	binary.BigEndian.PutUint32(msg[0:4], uint32(len(msg)))
	binary.BigEndian.PutUint32(msg[4:8], 196608)
	copy(msg[8:], params)
	return msg
}

func drain(c net.Conn) {
	b := make([]byte, 512)
	for {
		if _, err := c.Read(b); err != nil {
			return
		}
	}
}

// A client whose startup is invalid (or never arrives) must not cause a
// backend connection: the startup is read and validated before dialling.
func TestHandleConnection_NoBackendDialBeforeValidStartup(t *testing.T) {
	addr, accepted := countingListener(t)
	p := New(Config{BackendAddr: addr, BackendSSLMode: "disable"})

	client, peer := net.Pipe()
	done := make(chan struct{})
	go func() { p.handleConnection(client); close(done) }()
	bad := make([]byte, 4)
	binary.BigEndian.PutUint32(bad, 3) // shorter than any valid startup
	_, _ = peer.Write(bad)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handleConnection did not return")
	}
	_ = peer.Close()
	time.Sleep(50 * time.Millisecond)
	if n := accepted.Load(); n != 0 {
		t.Fatalf("backend dialled %d times for an invalid startup, want 0", n)
	}

	// A valid startup does reach the backend, and a backend that never
	// answers is given up on after the startup timeout.
	p2 := New(Config{BackendAddr: addr, BackendSSLMode: "disable", BackendStartupTimeout: 200 * time.Millisecond})
	client2, peer2 := net.Pipe()
	defer func() { _ = peer2.Close() }()
	done2 := make(chan struct{})
	go func() { p2.handleConnection(client2); close(done2) }()
	go func() { _, _ = peer2.Write(testStartupMessage("u", "db")) }()
	go drain(peer2)
	select {
	case <-done2:
	case <-time.After(5 * time.Second):
		t.Fatal("handleConnection did not give up on a silent backend within the startup timeout")
	}
	if n := accepted.Load(); n != 1 {
		t.Fatalf("backend dialled %d times for a valid startup, want 1", n)
	}
}

// A backend that accepts TCP but never answers the SSL request must not pin
// the connection: the startup deadline ends it.
func TestConnectBackend_StartupDeadline(t *testing.T) {
	addr, _ := countingListener(t)
	p := New(Config{BackendStartupTimeout: 150 * time.Millisecond})
	start := time.Now()
	if _, err := p.connectBackend(addr, "require", nil); err == nil {
		t.Fatal("expected an error from a silent backend")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("connectBackend took %s, want about the startup timeout", d)
	}
}

func TestConnectBackend_DialTimeoutApplied(t *testing.T) {
	addr, _ := countingListener(t)
	p := New(Config{BackendDialTimeout: time.Nanosecond})
	if _, err := p.connectBackend(addr, "disable", nil); err == nil {
		t.Fatal("expected the 1ns dial timeout to fail the dial")
	}
	if New(Config{}).dialTimeout() != defaultBackendDialTimeout || New(Config{}).startupTimeout() != defaultBackendStartupTimeout {
		t.Fatal("zero config must use the defaults")
	}
}

type panicAgent struct{}

func (panicAgent) AnalyzeQuery(context.Context, string, string) (*agent.QueryDecision, error) {
	panic("analyzer bug")
}
func (panicAgent) WarmupDatabase(context.Context, string) error { return nil }
func (panicAgent) Close() error                                 { return nil }

// A panic in a query-phase goroutine used to kill the whole process (only
// handleConnection recovered). It must end that session only.
func TestQueryPhaseGoroutinePanicEndsSessionOnly(t *testing.T) {
	for _, mode := range []config.ProxyMode{config.ModeBlocking, config.ModeShunt} {
		t.Run(string(mode), func(t *testing.T) {
			p := New(Config{Mode: mode, Analyzer: panicAgent{}})
			cs, cc := net.Pipe()
			ss, sc := net.Pipe()
			go drain(cc)
			go drain(sc)
			done := make(chan string, 1)
			go func() {
				if mode == config.ModeShunt {
					done <- p.proxyQueryPhaseShunt(cs, ss, "db")
				} else {
					done <- p.proxyQueryPhase(cs, ss, "db")
				}
			}()
			_, _ = cc.Write(regMsg(&pgproto3.Query{String: "SELECT * FROM t"}))
			select {
			case reason := <-done:
				if !strings.Contains(reason, "panic") {
					t.Fatalf("close reason %q, want a panic reason", reason)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("session did not end after a goroutine panic")
			}
			_ = cc.Close()
			_ = sc.Close()
		})
	}
}

func TestRecoverSessionWithoutCloseDone(t *testing.T) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer recoverSession("metrics report", nil)
		panic("boom")
	}()
	<-done
}
