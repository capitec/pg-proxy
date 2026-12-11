package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"strconv"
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
		{"text array, type left to the server, cast", st("SELECT * FROM unnest($1::text[])"),
			&pgproto3.Bind{Parameters: [][]byte{[]byte("{a,b}")}}, "SELECT * FROM unnest((array_fill(NULL::text, ARRAY[10]))::text[])", true},
		{"text array, typed", st("SELECT * FROM unnest($1)", 1007),
			&pgproto3.Bind{Parameters: [][]byte{[]byte("{1,2,3,4,5,6,7,8,9,10,11}")}}, "SELECT * FROM unnest((array_fill(NULL::int4, ARRAY[100])))", true},
		{"empty array", st("SELECT * FROM unnest($1)", 1009),
			&pgproto3.Bind{Parameters: [][]byte{[]byte("{}")}}, "SELECT * FROM unnest((array_fill(NULL::text, ARRAY[0])))", true},
		{"binary int8 array", st("SELECT * FROM unnest($1)"),
			&pgproto3.Bind{ParameterFormatCodes: []int16{1}, Parameters: [][]byte{binaryArray(20, int8Bytes(1), nil, int8Bytes(3))}},
			"SELECT * FROM unnest((array_fill(NULL::int8, ARRAY[10])))", true},
		{"select-list array argument", st("SELECT unnest($1::int[]) FROM t WHERE id = $2"),
			&pgproto3.Bind{Parameters: [][]byte{[]byte("{1,2}"), []byte("x")}}, "SELECT unnest((array_fill(NULL::text, ARRAY[10]))::int[]) FROM t WHERE id = $2", true},
		{"untyped, uncast text is not taken for an array", st("SELECT * FROM jsonb_each($1)"),
			&pgproto3.Bind{Parameters: [][]byte{[]byte(`{}`)}}, "SELECT * FROM jsonb_each($1)", true},
		{"array of an unknown type left as is", st("SELECT * FROM unnest($1)", 99999),
			&pgproto3.Bind{Parameters: [][]byte{[]byte("{a,b}")}}, "SELECT * FROM unnest($1)", true},
		{"timestamp argument left as is", st("SELECT * FROM generate_series($1::timestamp, now(), '1 day')"),
			&pgproto3.Bind{Parameters: [][]byte{[]byte("2020-01-01")}}, "SELECT * FROM generate_series($1::timestamp, now(), '1 day')", true},
		{"array in LIMIT is unreadable", st("SELECT * FROM t LIMIT $1"),
			&pgproto3.Bind{Parameters: [][]byte{[]byte("{1}")}}, "SELECT * FROM t LIMIT $1", false},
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

// binaryArray encodes a one-dimensional binary array; a nil element is NULL.
func binaryArray(elemOID uint32, elems ...[]byte) []byte {
	b := binary.BigEndian.AppendUint32(nil, 1)
	b = binary.BigEndian.AppendUint32(b, 1)
	b = binary.BigEndian.AppendUint32(b, elemOID)
	b = binary.BigEndian.AppendUint32(b, uint32(len(elems)))
	b = binary.BigEndian.AppendUint32(b, 1)
	for _, e := range elems {
		if e == nil {
			b = binary.BigEndian.AppendUint32(b, 0xFFFFFFFF)
			continue
		}
		b = binary.BigEndian.AppendUint32(b, uint32(len(e)))
		b = append(b, e...)
	}
	return b
}

func TestTextArrayLen(t *testing.T) {
	for in, want := range map[string]int64{
		"{}": 0, " { } ": 0, "{1}": 1, "{1,2,3}": 3, "{ a , b }": 2, "{NULL,NULL}": 2,
		`{"a,b","c}"}`: 2, `{"x\"y",z}`: 2, `{a\,b}`: 1, "{{1,2},{3,4}}": 4, "[0:1]={1,2}": 2,
		"{{{{{{1}}}}}}": 1,
	} {
		if got, ok := textArrayLen(in); !ok || got != want {
			t.Errorf("textArrayLen(%q) = %d, %v; want %d", in, got, ok, want)
		}
	}
	for _, in := range []string{
		"", "1", "{", "{1", "{1,}", "{,1}", "{1}x", `{"a":1}`, `{"a"`, "{1 {2}}", "{{1}{2}}",
		"{{{{{{{1}}}}}}}", "[x]={1}", `{"a\`,
	} {
		if n, ok := textArrayLen(in); ok {
			t.Errorf("textArrayLen(%q) = %d, accepted", in, n)
		}
	}
}

func TestBinaryArrayLen(t *testing.T) {
	good := binaryArray(23, int4Bytes(1), nil, int4Bytes(2))
	if n, oid, ok := binaryArrayLen(good); !ok || n != 3 || oid != 23 {
		t.Errorf("binaryArrayLen = %d, %d, %v", n, oid, ok)
	}
	empty := binary.BigEndian.AppendUint32(make([]byte, 8), 25)
	if n, _, ok := binaryArrayLen(empty); !ok || n != 0 {
		t.Errorf("empty array: %d, %v", n, ok)
	}
	huge := binaryArray(23)
	binary.BigEndian.PutUint32(huge[12:], 1<<30) // claims 2^30 elements in 20 bytes
	for name, v := range map[string][]byte{
		"short":     good[:len(good)-1],
		"trailing":  append(append([]byte(nil), good...), 0),
		"huge":      huge,
		"too short": {0, 0, 0, 1},
		"int4":      int4Bytes(7),
	} {
		if n, _, ok := binaryArrayLen(v); ok {
			t.Errorf("%s: accepted, %d elements", name, n)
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
	if strings.Contains(q, "LIMIT 1000000") || strings.Contains(q, "LIMIT NULL") || strings.Contains(q, "ARRAY[1000000]") {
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
	// A closed statement is unknown: refused as Postgres would, never
	// forwarded unanalysed.
	if got := s.client.until(); !equalStrings(got, []string{"Error:prepared statement \"n\" does not exist", "Z:I"}) {
		t.Fatalf("closed statement: client got %q", got)
	}
	if q := a.seen(); !equalStrings(q, []string{"SELECT * FROM t WHERE id = $1"}) {
		t.Fatalf("analysed %q, want only the WHERE statement at Parse", q)
	}
	s.terminate(t)
}

// An approval of unnest($1) bound to a small array does not cover the same
// statement bound to a large one; arrays of sizes that round alike share one.
func TestBindTimeAnalysisSeparatesArraySizes(t *testing.T) {
	a := &limitAgent{}
	p := New(Config{Mode: config.ModeBlocking, Analyzer: a, Cache: cache.NewMemoryApprovalCache()})
	s := startQueryPhase(t, p, 'I')

	arr := func(n int) string {
		parts := make([]string, n)
		for i := range parts {
			parts[i] = strconv.Itoa(i)
		}
		return "{" + strings.Join(parts, ",") + "}"
	}
	s.client.send(&pgproto3.Parse{Name: "s", Query: "SELECT * FROM unnest($1::int[])"},
		textBind("s", arr(3)), &pgproto3.Execute{}, &pgproto3.Sync{})
	if got := s.client.until(); !equalStrings(got, []string{"Z:I"}) {
		t.Fatalf("3 elements: client got %q", got)
	}
	s.client.send(textBind("s", arr(200000)), &pgproto3.Execute{}, &pgproto3.Sync{})
	got := s.client.until()
	if len(got) != 2 || !strings.Contains(got[0], "returns too many rows") || got[1] != "Z:I" {
		t.Fatalf("200000 elements: client got %q, want the refusal", got)
	}
	s.client.send(textBind("s", arr(8)), &pgproto3.Execute{}, &pgproto3.Sync{})
	if got := s.client.until(); !equalStrings(got, []string{"Z:I"}) {
		t.Fatalf("8 elements: client got %q", got)
	}
	want := []string{
		"SELECT * FROM unnest((array_fill(NULL::text, ARRAY[10]))::int[])",
		"SELECT * FROM unnest((array_fill(NULL::text, ARRAY[1000000]))::int[])",
	}
	if q := a.seen(); !equalStrings(q, want) {
		t.Fatalf("analysed %q, want %q", q, want)
	}
	s.terminate(t)
}
