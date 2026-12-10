package proxy

import (
	"reflect"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgproto3"
)

func TestSQLStatementOps(t *testing.T) {
	for q, want := range map[string][]sqlStmtOp{
		"PREPARE p1(int) AS SELECT $1":          {{sqlPrepare, "p1"}},
		"EXECUTE p1(3)":                         {{sqlExecute, "p1"}},
		"EXPLAIN EXECUTE \"P1\"":                {{sqlExecute, "P1"}},
		"DEALLOCATE p1; PREPARE p1 AS SELECT 1": {{sqlDeallocate, "p1"}, {sqlPrepare, "p1"}},
		"DEALLOCATE PREPARE ALL":                {{kind: sqlDropAll}},
		"DISCARD ALL":                           {{kind: sqlDropAll}},
		"DISCARD PLANS":                         nil,
		"SELECT 'EXECUTE p1'":                   nil,
		"not sql (":                             nil,
	} {
		if got := sqlStatementOps(q); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: got %v, want %v", q, got, want)
		}
	}
}

// A statement prepared with SQL PREPARE on the shunt node is executed
// there, by EXECUTE and by Bind, and DEALLOCATE goes there too. Before, the
// EXECUTE was analysed on its own text and sent to the fast node, where the
// statement does not exist.
func TestShuntSQLPrepare_FollowsStatement(t *testing.T) {
	s := startShuntSession(t, 0)
	s.client.send(&pgproto3.Query{String: "PREPARE p1 AS SELECT * FROM big"})
	wantReplies(t, "prepare", s.client.until(), "C:SHUNT:PREPARE p1 AS SELECT * FROM big", "Z:I")
	s.client.send(&pgproto3.Query{String: "EXECUTE p1"})
	wantReplies(t, "execute", s.client.until(), "C:SHUNT:SELECT * FROM big", "Z:I")
	s.client.send(execBatch("p1")...)
	wantReplies(t, "bind", s.client.until(), "*pgproto3.BindComplete", "C:SHUNT:SELECT * FROM big", "Z:I")
	s.client.send(&pgproto3.Query{String: "DEALLOCATE p1"})
	wantReplies(t, "deallocate", s.client.until(), "C:SHUNT:DEALLOCATE p1", "Z:I")
	// Gone: the next EXECUTE is routed by its analysis and fails there.
	s.client.send(&pgproto3.Query{String: "EXECUTE p1"})
	got := s.client.until()
	if len(got) != 2 || !strings.Contains(got[0], "does not exist") {
		t.Fatalf("execute after deallocate: client got %q", got)
	}
	s.end(t)
	for _, m := range s.fast.seen() {
		if strings.Contains(m, "big") || m == "B:p1" {
			t.Fatalf("fast node got %q", s.fast.seen())
		}
	}
}

// A batch already on the fast node cannot use a statement held on the shunt
// node; a Parse cannot reuse a name SQL PREPARE holds on the other node.
func TestShuntSQLPrepare_Refusals(t *testing.T) {
	s := startShuntSession(t, 0)
	s.client.send(&pgproto3.Query{String: "PREPARE p1 AS SELECT * FROM big"})
	wantReplies(t, "prepare", s.client.until(), "C:SHUNT:PREPARE p1 AS SELECT * FROM big", "Z:I")

	s.client.send(&pgproto3.Parse{Name: "f", Query: "SELECT 1 FROM small"},
		&pgproto3.Bind{PreparedStatement: "f"}, &pgproto3.Execute{},
		&pgproto3.Bind{PreparedStatement: "p1"}, &pgproto3.Execute{}, &pgproto3.Sync{})
	got := s.client.until()
	if len(got) != 5 || got[2] != "C:FAST:SELECT 1 FROM small" || !strings.Contains(got[3], "on the other node") || got[4] != "Z:I" {
		t.Fatalf("mixed batch: client got %q", got)
	}

	s.client.send(&pgproto3.Parse{Name: "p1", Query: "SELECT 1 FROM small"}, &pgproto3.Sync{})
	got = s.client.until()
	if len(got) != 2 || !strings.Contains(got[0], `"p1" already exists`) {
		t.Fatalf("duplicate name: client got %q", got)
	}
	s.end(t)
}

// DEALLOCATE ALL on the fast node also removes the client's statements on
// the shunt node, at its next batch.
func TestShuntSQLPrepare_DeallocateAll(t *testing.T) {
	s := startShuntSession(t, 0)
	s.client.send(prepareExec("s1", "SELECT * FROM big")...)
	wantReplies(t, "prepare", s.client.until(),
		"*pgproto3.ParseComplete", "*pgproto3.BindComplete", "C:SHUNT:SELECT * FROM big", "Z:I")
	s.client.send(&pgproto3.Query{String: "DEALLOCATE ALL"})
	wantReplies(t, "deallocate all", s.client.until(), "C:FAST:DEALLOCATE ALL", "Z:I")
	// s1 can be prepared again on the shunt node: the old one was closed.
	s.client.send(prepareExec("s1", "SELECT * FROM big")...)
	wantReplies(t, "prepare again", s.client.until(),
		"*pgproto3.ParseComplete", "*pgproto3.BindComplete", "C:SHUNT:SELECT * FROM big", "Z:I")
	s.end(t)
}

// An EXECUTE is analysed with its values. When that sends it to the node
// that does not hold the statement, the statement's query with the values
// runs there instead.
func TestShuntSQLPrepare_ExecuteAnalysedWithValues(t *testing.T) {
	s := startShuntSession(t, 0)
	s.client.send(&pgproto3.Query{String: "PREPARE p2 AS SELECT * FROM t LIMIT $1"})
	wantReplies(t, "prepare", s.client.until(), "C:FAST:PREPARE p2 AS SELECT * FROM t LIMIT $1", "Z:I")
	s.client.send(&pgproto3.Query{String: "EXECUTE p2(5)"})
	wantReplies(t, "small", s.client.until(), "C:FAST:SELECT * FROM t LIMIT $1", "Z:I")
	s.client.send(&pgproto3.Query{String: "EXECUTE p2(1000000)"})
	wantReplies(t, "large", s.client.until(), "C:SHUNT:SELECT * FROM t LIMIT 1000000", "Z:I")
	s.end(t)
}
