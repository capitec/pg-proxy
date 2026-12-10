package proxy

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"

	"pgproxy/internal/config"
)

// A client that pipelines without reading, to a backend that streams results
// without reading, leaves the client reader blocked writing to the backend.
// When the client drops, the session must still end: otherwise its
// goroutines, connection slot and backend connection are held for ever.
func TestQueryPhase_TeardownUnblocksBackendWrite(t *testing.T) {
	for _, mode := range []config.ProxyMode{config.ModeBlocking, config.ModeShunt} {
		t.Run(string(mode), func(t *testing.T) {
			p := New(Config{Mode: mode}) // passthrough, no analyzer
			proxyClient, peerClient := regTCPPair(t)
			proxyServer, peerServer := regTCPPair(t)
			t.Cleanup(func() { _ = peerServer.Close() })
			go func() {
				row := regMsg(&pgproto3.DataRow{Values: [][]byte{[]byte(strings.Repeat("x", 64<<10))}})
				for {
					if _, err := peerServer.Write(row); err != nil {
						return
					}
				}
			}()
			go func() {
				q := regMsg(&pgproto3.Query{String: "SELECT '" + strings.Repeat("y", 1<<20) + "'"})
				for {
					if _, err := peerClient.Write(q); err != nil {
						return
					}
				}
			}()
			reason := make(chan string, 1)
			go func() {
				if mode == config.ModeShunt {
					reason <- p.proxyQueryPhaseShunt(proxyClient, proxyServer, "db")
				} else {
					reason <- p.proxyQueryPhase(proxyClient, proxyServer, "db")
				}
			}()
			time.Sleep(500 * time.Millisecond) // both socket buffers fill
			_ = peerClient.(*net.TCPConn).SetLinger(0)
			_ = peerClient.Close()
			select {
			case <-reason:
			case <-time.After(10 * time.Second):
				t.Fatal("session still running 10s after the client disconnected")
			}
		})
	}
}
