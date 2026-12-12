package proxy

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"
)

// rejectedWith reads the proxy's answer on conn and reports whether it is
// an ErrorResponse containing want, with SQLSTATE 53300
// (too_many_connections), not a login failure.
func rejectedWith(t *testing.T, conn net.Conn, want string) bool {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	m, err := pgproto3.NewFrontend(conn, conn).Receive()
	if err != nil {
		return false
	}
	e, ok := m.(*pgproto3.ErrorResponse)
	return ok && e.Code == "53300" && strings.Contains(e.Message+" "+e.Detail+" "+e.Hint, want)
}

// Silent clients that never log in can hold only the pre-auth share of the
// slots, and MAX_CONNS_PER_IP caps open connections per address.
func TestConnectionAdmissionLimits(t *testing.T) {
	for _, tt := range []struct {
		name string
		cfg  Config
		want string
	}{
		{"pre-auth cap", Config{MaxPreAuthConns: 1}, "logging in"},
		{"per-IP cap", Config{MaxConnsPerIP: 1, MaxPreAuthConns: 10}, "from your IP"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := New(tt.cfg)
			first, peer1 := regTCPPair(t)
			second, peer2 := regTCPPair(t)
			t.Cleanup(func() { _ = peer1.Close(); _ = peer2.Close() })
			done := make(chan struct{})
			go func() { p.handleConnection(first); close(done) }()
			for {
				p.connMu.Lock()
				admitted := p.preAuthConns == 1
				p.connMu.Unlock()
				if admitted {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			go p.handleConnection(second)
			if !rejectedWith(t, peer2, tt.want) {
				t.Fatalf("second connection not refused with %q", tt.want)
			}
			_ = peer1.Close()
			<-done
			p.connMu.Lock()
			defer p.connMu.Unlock()
			if p.preAuthConns != 0 || len(p.connsPerIP) != 0 {
				t.Fatalf("slots not released: preauth=%d perIP=%v", p.preAuthConns, p.connsPerIP)
			}
		})
	}
}

func TestPreAuthLimitDefault(t *testing.T) {
	if got := New(Config{}).preAuthLimit(); got != maxConcurrentConnections/2 {
		t.Fatalf("default pre-auth limit %d, want %d", got, maxConcurrentConnections/2)
	}
}
