package proxy

import (
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgproto3"
)

// Shunt mode: st.parse aliases pgproto3.Backend's reused Parse struct, so a
// later (even refused) Parse overwrites the text that ensure() copies.
func TestRepro_ShuntParseAliasing(t *testing.T) {
	s := startShuntSession(t, 0)
	q := "SELECT * FROM t LIMIT $1"
	s.client.send(&pgproto3.Parse{Name: "q", Query: q}, &pgproto3.Sync{})
	t.Logf("parse q: %q", s.client.until())
	// A write: refused by shunt mode, never forwarded.
	s.client.send(&pgproto3.Parse{Name: "x", Query: "DELETE FROM accounts"}, &pgproto3.Sync{})
	t.Logf("parse x (refused): %q", s.client.until())
	// Bind q with a large LIMIT: analysed as q, routed to shunt, copied there.
	s.client.send(execBatch("q", []byte("5000000"))...)
	t.Logf("bind q large: %q", s.client.until())
	for _, m := range s.shunt.seen() {
		t.Logf("shunt saw %s", m)
		if strings.Contains(m, "DELETE") {
			t.Errorf("shunt node was sent refused write: %s", m)
		}
	}
	s.end(t)
}
