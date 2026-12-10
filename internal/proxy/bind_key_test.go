package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgproto3"

	"pgproxy/internal/agent"
	"pgproxy/internal/cache"
	"pgproxy/internal/config"
)

func TestApprovalKeyParams(t *testing.T) {
	cases := []struct {
		query string
		want  []keyParam // location is checked against the text, not here
	}{
		{"SELECT * FROM t LIMIT $1", []keyParam{{number: 1, rowCount: true}}},
		{"SELECT * FROM t LIMIT $1::int OFFSET $2", []keyParam{{number: 1, rowCount: true}, {number: 2, rowCount: true}}},
		{"SELECT * FROM t FETCH FIRST $1 ROWS ONLY", []keyParam{{number: 1, rowCount: true}}},
		{"SELECT * FROM t LIMIT $1 + 1", []keyParam{{number: 1}}},
		{"SELECT * FROM generate_series(1, $1)", []keyParam{{number: 1}}},
		{"SELECT generate_series(1, $2) FROM t WHERE id = $1", []keyParam{{number: 2}}},
		{"SELECT * FROM t WHERE id = $1", nil},
		{"SELECT (SELECT count(*) FROM t WHERE id = $1)", nil},
		{"SELEC $1", nil},
		// pg_query omits the zero "number" of $0; reading it used to panic.
		{"SELECT 1 LIMIT $0", []keyParam{{number: 0, rowCount: true}}},
	}
	for _, c := range cases {
		got := approvalKeyParams(c.query)
		if len(got) != len(c.want) {
			t.Errorf("%s: params %+v, want %+v", c.query, got, c.want)
			continue
		}
		for i, p := range got {
			w := c.want[i]
			if p.number != w.number || p.rowCount != w.rowCount {
				t.Errorf("%s: param %d = %+v, want %+v", c.query, i, p, w)
			}
			if ref := c.query[p.location:]; !strings.HasPrefix(ref, "$") {
				t.Errorf("%s: location %d does not point at $n", c.query, p.location)
			}
		}
	}
}

func int4Bytes(n int32) []byte { return binary.BigEndian.AppendUint32(nil, uint32(n)) }
func int8Bytes(n int64) []byte { return binary.BigEndian.AppendUint64(nil, uint64(n)) }

func TestBoundAnalysisText(t *testing.T) {
	st := func(q string, oids ...uint32) *boundStatement {
		return &boundStatement{query: q, paramOIDs: oids, params: approvalKeyParams(q)}
	}
	cases := []struct {
		name      string
		st        *boundStatement
		bind      *pgproto3.Bind
		want      string
		cacheable bool
	}{
		{"text, rounded up", st("SELECT * FROM t LIMIT $1"),
			&pgproto3.Bind{Parameters: [][]byte{[]byte("37")}}, "SELECT * FROM t LIMIT 100", true},
		{"exact power of ten kept", st("SELECT * FROM t LIMIT $1"),
			&pgproto3.Bind{Parameters: [][]byte{[]byte("10")}}, "SELECT * FROM t LIMIT 10", true},
		{"zero and NULL", st("SELECT * FROM t LIMIT $1 OFFSET $2"),
			&pgproto3.Bind{Parameters: [][]byte{nil, []byte("0")}}, "SELECT * FROM t LIMIT NULL OFFSET 0", true},
		{"binary int8, type inferred", st("SELECT * FROM t LIMIT $1"),
			&pgproto3.Bind{ParameterFormatCodes: []int16{1}, Parameters: [][]byte{int8Bytes(100000000)}}, "SELECT * FROM t LIMIT 100000000", true},
		{"binary int4, typed", st("SELECT * FROM t LIMIT $1", int4OID),
			&pgproto3.Bind{ParameterFormatCodes: []int16{1}, Parameters: [][]byte{int4Bytes(5)}}, "SELECT * FROM t LIMIT 10", true},
		{"per-parameter formats", st("SELECT * FROM t WHERE id = $1 LIMIT $2"),
			&pgproto3.Bind{ParameterFormatCodes: []int16{1, 0}, Parameters: [][]byte{int4Bytes(7), []byte("1000")}}, "SELECT * FROM t WHERE id = $1 LIMIT 1000", true},
		{"binary numeric in LIMIT is not read", st("SELECT * FROM t LIMIT $1", 1700),
			&pgproto3.Bind{ParameterFormatCodes: []int16{1}, Parameters: [][]byte{{0, 1, 0, 0, 0, 0, 0, 0}}}, "SELECT * FROM t LIMIT $1", false},
		{"non-integer text in LIMIT", st("SELECT * FROM t LIMIT $1"),
			&pgproto3.Bind{Parameters: [][]byte{[]byte("1e9")}}, "SELECT * FROM t LIMIT $1", false},
		{"missing value", st("SELECT * FROM t LIMIT $1"),
			&pgproto3.Bind{}, "SELECT * FROM t LIMIT $1", false},
		{"function argument exact", st("SELECT * FROM generate_series(1, $1)"),
			&pgproto3.Bind{Parameters: [][]byte{[]byte("1000000001")}}, "SELECT * FROM generate_series(1, 1000000001)", true},
		{"select-list function argument", st("SELECT generate_series(1, $1)"),
			&pgproto3.Bind{Parameters: [][]byte{[]byte("12")}}, "SELECT generate_series(1, 12)", true},
		{"non-integer function argument left as is", st("SELECT * FROM unnest($1::text[])"),
			&pgproto3.Bind{Parameters: [][]byte{[]byte("{a,b}")}}, "SELECT * FROM unnest($1::text[])", true},
		{"$1 does not match $10", st("SELECT * FROM t WHERE a=$1 OR a=$2 OR a=$3 OR a=$4 OR a=$5 OR a=$6 OR a=$7 OR a=$8 OR a=$9 LIMIT $10"),
			&pgproto3.Bind{Parameters: [][]byte{nil, nil, nil, nil, nil, nil, nil, nil, nil, []byte("3")}},
			"SELECT * FROM t WHERE a=$1 OR a=$2 OR a=$3 OR a=$4 OR a=$5 OR a=$6 OR a=$7 OR a=$8 OR a=$9 LIMIT 10", true},
	}
	for _, c := range cases {
		got, cacheable := boundAnalysisText(c.st, c.bind)
		if got != c.want || cacheable != c.cacheable {
			t.Errorf("%s: got %q cacheable=%v, want %q cacheable=%v", c.name, got, cacheable, c.want, c.cacheable)
		}
	}
}

func TestRoundUpPow10(t *testing.T) {
	for in, want := range map[int64]int64{-5: -5, 0: 0, 1: 1, 2: 10, 10: 10, 11: 100, 999: 1000, 1e18: 1e18, 1e18 + 1: 1e18 + 1} {
		if got := roundUpPow10(in); got != want {
			t.Errorf("roundUpPow10(%d) = %d, want %d", in, got, want)
		}
	}
}

// limitAgent approves a query unless its LIMIT is above 1000, and records
// what it was asked to analyse.
type limitAgent struct {
	mu      sync.Mutex
	queries []string
	err     error
}

func (a *limitAgent) AnalyzeQuery(_ context.Context, _, q string) (*agent.QueryDecision, error) {
	a.mu.Lock()
	a.queries = append(a.queries, q)
	a.mu.Unlock()
	if a.err != nil {
		return nil, a.err
	}
	if strings.Contains(q, "LIMIT 1000000") || strings.Contains(q, "LIMIT NULL") {
		return &agent.QueryDecision{Approved: false, Reason: "returns too many rows"}, nil
	}
	return &agent.QueryDecision{Approved: true, Reason: "ok"}, nil
}
func (*limitAgent) WarmupDatabase(context.Context, string) error { return nil }
func (*limitAgent) Close() error                                 { return nil }

func (a *limitAgent) seen() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.queries...)
}

func textBind(name, v string) *pgproto3.Bind {
	return &pgproto3.Bind{PreparedStatement: name, Parameters: [][]byte{[]byte(v)}}
}

// An approval of LIMIT $1 bound to 10 does not cover the same statement
// bound to 100000000: each Bind is analysed with its value, and a refused
// Bind is answered like Postgres answers a failed one, its Execute discarded.
func TestBindTimeAnalysisSeparatesLimitValues(t *testing.T) {
	a := &limitAgent{}
	p := New(Config{Mode: config.ModeBlocking, Analyzer: a, Cache: cache.NewMemoryApprovalCache()})
	s := startQueryPhase(t, p, 'I')

	s.client.send(&pgproto3.Parse{Name: "s", Query: "SELECT * FROM t LIMIT $1"},
		textBind("s", "10"), &pgproto3.Execute{}, &pgproto3.Sync{})
	if got := s.client.until(); !equalStrings(got, []string{"Z:I"}) {
		t.Fatalf("LIMIT 10: client got %q", got)
	}
	s.client.send(textBind("s", "100000000"), &pgproto3.Execute{}, &pgproto3.Sync{})
	got := s.client.until()
	if len(got) != 2 || !strings.Contains(got[0], "returns too many rows") || got[1] != "Z:I" {
		t.Fatalf("LIMIT 100000000: client got %q, want the refusal", got)
	}
	// The same small value again is a cache hit.
	s.client.send(textBind("s", "7"), &pgproto3.Execute{}, &pgproto3.Sync{})
	if got := s.client.until(); !equalStrings(got, []string{"Z:I"}) {
		t.Fatalf("LIMIT 7: client got %q", got)
	}
	want := []string{"P:SELECT * FROM t LIMIT $1", "B", "E", "S", "S", "B", "E", "S"}
	if got := waitSeen(t, s.backend, len(want)); !equalStrings(got, want) {
		t.Fatalf("backend got %q, want %q", got, want)
	}
	if q := a.seen(); !equalStrings(q, []string{"SELECT * FROM t LIMIT 10", "SELECT * FROM t LIMIT 100000000"}) {
		t.Fatalf("analysed %q", q)
	}
	s.terminate(t)
}

// A value that cannot be read is analysed every time, never from the cache;
// an analysis failure lets the Bind through (fail-open).
func TestBindTimeAnalysisUnreadableValueAndFailOpen(t *testing.T) {
	a := &limitAgent{}
	p := New(Config{Mode: config.ModeBlocking, Analyzer: a, Cache: cache.NewMemoryApprovalCache()})
	s := startQueryPhase(t, p, 'I')

	numeric := &pgproto3.Bind{ParameterFormatCodes: []int16{1}, Parameters: [][]byte{{0, 1, 0, 0, 0, 0, 0, 0}}}
	s.client.send(&pgproto3.Parse{Query: "SELECT * FROM t LIMIT $1", ParameterOIDs: []uint32{1700}},
		numeric, &pgproto3.Execute{}, &pgproto3.Sync{})
	s.client.until()
	s.client.send(numeric, &pgproto3.Execute{}, &pgproto3.Sync{})
	s.client.until()
	if n := len(a.seen()); n != 2 {
		t.Fatalf("%d analyses, want one per Bind", n)
	}

	a.mu.Lock()
	a.err = errors.New("llm down")
	a.mu.Unlock()
	s.client.send(textBind("", "100000000"), &pgproto3.Execute{}, &pgproto3.Sync{})
	if got := s.client.until(); !equalStrings(got, []string{"Z:I"}) {
		t.Fatalf("analysis failure: client got %q, want the Bind let through", got)
	}
	if got := waitSeen(t, s.backend, 10); got[len(got)-3] != "B" {
		t.Fatalf("backend got %q, want the last Bind forwarded", got)
	}
	s.terminate(t)
}

// The statement a Bind runs is the one last prepared under its name: a Parse
// that needs no Bind-time analysis replaces one that did, and Close removes it.
func TestBindTimeAnalysisFollowsStatementNames(t *testing.T) {
	a := &limitAgent{}
	p := New(Config{Mode: config.ModeBlocking, Analyzer: a})
	s := startQueryPhase(t, p, 'I')

	s.client.send(&pgproto3.Parse{Query: "SELECT * FROM t LIMIT $1"},
		&pgproto3.Parse{Query: "SELECT * FROM t WHERE id = $1"},
		textBind("", "100000000"), &pgproto3.Execute{}, &pgproto3.Sync{})
	if got := s.client.until(); !equalStrings(got, []string{"Z:I"}) {
		t.Fatalf("replaced unnamed statement: client got %q", got)
	}

	s.client.send(&pgproto3.Parse{Name: "n", Query: "SELECT * FROM t LIMIT $1"},
		&pgproto3.Close{ObjectType: 'S', Name: "n"},
		textBind("n", "100000000"), &pgproto3.Execute{}, &pgproto3.Sync{})
	if got := s.client.until(); !equalStrings(got, []string{"Z:I"}) {
		t.Fatalf("closed statement: client got %q", got)
	}
	if q := a.seen(); !equalStrings(q, []string{"SELECT * FROM t WHERE id = $1"}) {
		t.Fatalf("analysed %q, want only the WHERE statement at Parse", q)
	}
	s.terminate(t)
}
