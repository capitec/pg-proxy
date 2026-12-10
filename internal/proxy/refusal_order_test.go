package proxy

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"

	"pgproxy/internal/config"
)

// answerSyncs plays a minimal backend: it reads frontend messages and answers
// every Sync with ReadyForQuery, as Postgres does. A refusal is delivered with
// the ReadyForQuery of a Sync, so fake backends must answer them, and in
// place of a sentinel Describe (see replyOrder), which they must refuse.
func answerSyncs(c net.Conn) {
	be := pgproto3.NewBackend(c, c)
	for {
		m, err := be.Receive()
		if err != nil {
			return
		}
		switch v := m.(type) {
		case *pgproto3.Sync:
			_, _ = c.Write(regMsg(&pgproto3.ReadyForQuery{TxStatus: 'I'}))
		case *pgproto3.Describe:
			if b := sentinelReply(v); b != nil {
				_, _ = c.Write(b)
			}
		}
	}
}

// sentinelReply is a fake backend's answer to a Describe of a sentinel
// portal: Postgres's "portal does not exist" error. Nil for other messages.
func sentinelReply(d *pgproto3.Describe) []byte {
	if d.ObjectType != 'P' || !strings.HasPrefix(d.Name, "pgproxy_refused_") {
		return nil
	}
	return regMsg(&pgproto3.ErrorResponse{Severity: "ERROR", Code: "34000", Message: "portal \"" + d.Name + "\" does not exist"})
}

func TestReplyOrderDefersRefusalToItsReadyForQuery(t *testing.T) {
	var o replyOrder
	refusal := []byte("E-refused")
	o.expect(nil)     // client's first statement
	o.expect(refusal) // refused second statement
	if b, _ := o.beforeBackendMessage(&pgproto3.DataRow{}); b != nil {
		t.Fatal("refusal emitted before the earlier statement finished")
	}
	if b, _ := o.beforeBackendMessage(&pgproto3.ReadyForQuery{TxStatus: 'I'}); b != nil {
		t.Fatal("refusal attached to the wrong ReadyForQuery")
	}
	if b, _ := o.beforeBackendMessage(&pgproto3.ReadyForQuery{TxStatus: 'I'}); string(b) != "E-refused" {
		t.Fatalf("refusal not delivered with its own ReadyForQuery: %q", b)
	}
	if b, _ := o.beforeBackendMessage(&pgproto3.ReadyForQuery{TxStatus: 'I'}); b != nil {
		t.Fatal("unexpected refusal for an untracked ReadyForQuery")
	}
}

func TestReplyOrderDropsRefusalAfterBackendError(t *testing.T) {
	var o replyOrder
	o.expect([]byte("E-refused"))
	o.beforeBackendMessage(&pgproto3.ErrorResponse{Message: "earlier statement failed"})
	if b, _ := o.beforeBackendMessage(&pgproto3.ReadyForQuery{TxStatus: 'I'}); b != nil {
		t.Fatal("client would see two errors in one cycle")
	}
}

// A pipelined extended batch whose second Parse is refused: the first
// statement's results come first, then the refusal, then ReadyForQuery.
func TestPipelinedRefusalKeepsReplyOrder(t *testing.T) {
	p := New(Config{Mode: config.ModeShunt})
	proxyClient, peerClient := regTCPPair(t)
	proxyServer, peerServer := regTCPPair(t)
	defer func() { _ = peerClient.Close(); _ = peerServer.Close() }()

	// Backend: answers the first statement, then ReadyForQuery on Sync.
	go func() {
		be := pgproto3.NewBackend(peerServer, peerServer)
		for {
			m, err := be.Receive()
			if err != nil {
				return
			}
			switch v := m.(type) {
			case *pgproto3.Describe:
				if b := sentinelReply(v); b != nil {
					_, _ = peerServer.Write(b)
				}
			case *pgproto3.Parse:
				_, _ = peerServer.Write(regMsg(&pgproto3.ParseComplete{}))
			case *pgproto3.Bind:
				_, _ = peerServer.Write(regMsg(&pgproto3.BindComplete{}))
			case *pgproto3.Execute:
				time.Sleep(50 * time.Millisecond) // the backend is slower than the proxy's refusal
				_, _ = peerServer.Write(regMsg(&pgproto3.DataRow{Values: [][]byte{[]byte("42")}}))
				_, _ = peerServer.Write(regMsg(&pgproto3.CommandComplete{CommandTag: []byte("SELECT 1")}))
			case *pgproto3.Sync:
				_, _ = peerServer.Write(regMsg(&pgproto3.ReadyForQuery{TxStatus: 'I'}))
			}
		}
	}()
	done := make(chan string, 1)
	go func() { done <- p.proxyQueryPhaseShunt(proxyClient, proxyServer, "db") }()

	var batch []byte
	for _, m := range []pgproto3.FrontendMessage{
		&pgproto3.Parse{Name: "g", Query: "SELECT 42"},
		&pgproto3.Bind{PreparedStatement: "g"},
		&pgproto3.Execute{},
		&pgproto3.Parse{Query: "DELETE FROM t"}, // refused in shunt mode
		&pgproto3.Bind{},
		&pgproto3.Execute{},
		&pgproto3.Sync{},
	} {
		batch = append(batch, regMsg(m)...)
	}
	_, _ = peerClient.Write(batch)

	fe := pgproto3.NewFrontend(peerClient, peerClient)
	var got []string
	_ = peerClient.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		m, err := fe.Receive()
		if err != nil {
			t.Fatalf("receive: %v (got %v)", err, got)
		}
		switch m.(type) {
		case *pgproto3.ParseComplete:
			got = append(got, "1")
		case *pgproto3.BindComplete:
			got = append(got, "2")
		case *pgproto3.DataRow:
			got = append(got, "D")
		case *pgproto3.CommandComplete:
			got = append(got, "C")
		case *pgproto3.ErrorResponse:
			got = append(got, "E")
		case *pgproto3.ReadyForQuery:
			got = append(got, "Z")
		}
		if got[len(got)-1] == "Z" {
			break
		}
	}
	if want := "1 2 D C E Z"; joinSp(got) != want {
		t.Fatalf("reply order = %q, want %q", joinSp(got), want)
	}
	_, _ = peerClient.Write(regTerminate)
	<-done
}

func joinSp(s []string) string {
	out := ""
	for i, v := range s {
		if i > 0 {
			out += " "
		}
		out += v
	}
	return out
}
