package proxy

import (
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgproto3"

	"pgproxy/internal/cache"
	"pgproxy/internal/config"
)

func TestPreparedSet_Expand(t *testing.T) {
	s := newPreparedSet()
	s.applyQuery("PREPARE p1(int) AS SELECT * FROM t WHERE id = $1 LIMIT $2; PREPARE p2 AS SELECT * FROM big")
	s.recordParse("s1", "SELECT * FROM u OFFSET $1")
	for q, want := range map[string]string{
		"EXECUTE p1(5, 1000000)":     "SELECT * FROM t WHERE id = 5::int LIMIT 1000000",
		"EXECUTE p1('5', 10)":        "SELECT * FROM t WHERE id = '5'::int LIMIT 10",
		"EXPLAIN ANALYZE EXECUTE p2": "EXPLAIN (ANALYZE) SELECT * FROM big",
		"EXECUTE s1(1000000)":        "SELECT * FROM u OFFSET 1000000",
		"SELECT 1; EXECUTE p2":       "SELECT 1; SELECT * FROM big",
	} {
		got, expanded, complete := s.expand(q)
		if got != want || !expanded || !complete {
			t.Errorf("%q: got %q expanded=%v complete=%v, want %q", q, got, expanded, complete, want)
		}
	}
	if got, expanded, complete := s.expand("EXECUTE nope; EXECUTE p2"); !expanded || complete || got != "EXECUTE nope; SELECT * FROM big" {
		t.Errorf("unknown name: %q %v %v", got, expanded, complete)
	}
	if got, _, complete := s.expand("PREPARE p3 AS SELECT 3 FROM big; EXECUTE p3"); !complete || got != "PREPARE p3 AS SELECT 3 FROM big; SELECT 3 FROM big" {
		t.Errorf("same-query prepare: %q %v", got, complete)
	}
	if _, ok := s.m["p3"]; ok {
		t.Error("expand recorded a statement")
	}
	if _, expanded, _ := s.expand("SELECT 'EXECUTE p2'"); expanded {
		t.Error("a string literal was expanded")
	}
	s.applyQuery("DEALLOCATE p2")
	if _, expanded, complete := s.expand("EXECUTE p2"); expanded || complete {
		t.Error("deallocated statement still expanded")
	}
	s.applyQuery("DISCARD ALL")
	if len(s.m) != 0 {
		t.Errorf("DISCARD ALL left %d statements", len(s.m))
	}
}

// In blocking mode an SQL EXECUTE is analysed as its statement's query with
// the EXECUTE's values, so a value the analysis refuses is refused, as it
// would be in a Bind or in the query sent directly.
func TestSQLExecuteAnalysedWithValues(t *testing.T) {
	a := &limitAgent{}
	p := New(Config{Mode: config.ModeBlocking, Analyzer: a, Cache: cache.NewMemoryApprovalCache()})
	s := startQueryPhase(t, p, 'I')
	q := func(sql string) []string {
		s.client.send(&pgproto3.Query{String: sql})
		return s.client.until()
	}
	if got := q("PREPARE p(int) AS SELECT * FROM t LIMIT $1"); len(got) != 2 || strings.HasPrefix(got[0], "Error") {
		t.Fatalf("prepare: %q", got)
	}
	if got := q("EXECUTE p(10)"); len(got) != 2 || strings.HasPrefix(got[0], "Error") {
		t.Fatalf("EXECUTE p(10): %q", got)
	}
	if got := q("EXECUTE p(1000000)"); len(got) != 2 || !strings.Contains(got[0], "returns too many rows") {
		t.Fatalf("EXECUTE p(1000000): %q, want the refusal", got)
	}
	// Parse-prepared statements can be executed by SQL too.
	s.client.send(&pgproto3.Parse{Name: "s", Query: "SELECT * FROM u LIMIT $1"}, &pgproto3.Sync{})
	s.client.until()
	if got := q("EXECUTE s(1000000)"); len(got) != 2 || !strings.Contains(got[0], "returns too many rows") {
		t.Fatalf("EXECUTE s(1000000): %q, want the refusal", got)
	}
	// After DEALLOCATE the name is unknown: analysed on its own text.
	q("DEALLOCATE p")
	q("EXECUTE p(1000000)")
	want := []string{
		"PREPARE p(int) AS SELECT * FROM t LIMIT $1",
		"SELECT * FROM t LIMIT 10::int",
		"SELECT * FROM t LIMIT 1000000::int",
		"SELECT * FROM u LIMIT 1000000",
		"EXECUTE p(1000000)",
	}
	if got := a.seen(); !equalStrings(got, want) {
		t.Fatalf("analysed %q, want %q", got, want)
	}
	s.terminate(t)
}
