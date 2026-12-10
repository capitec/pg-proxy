package proxy

import (
	"strings"
	"testing"
)

func TestApprovalCacheKeySeparatesWhatTheFingerprintMerges(t *testing.T) {
	distinct := [][2]string{
		{"SELECT * FROM t LIMIT 10", "SELECT * FROM t LIMIT 1000000000"},
		{"SELECT * FROM t OFFSET 10", "SELECT * FROM t OFFSET 100000000"},
		{"SELECT * FROM t FETCH FIRST 10 ROWS ONLY", "SELECT * FROM t FETCH FIRST 1000000000 ROWS ONLY"},
		{"SELECT * FROM t LIMIT 10 OFFSET 5", "SELECT * FROM t LIMIT 5 OFFSET 10"},
		{"SELECT * FROM generate_series(1,10)", "SELECT * FROM generate_series(1,1e11)"},
		{"SELECT * FROM generate_series(1,10) g", "SELECT * FROM generate_series(1,'1e11'::bigint) g"},
		{"SELECT * FROM t, LATERAL unnest(array_fill(0, ARRAY[3])) u", "SELECT * FROM t, LATERAL unnest(array_fill(0, ARRAY[3000000000])) u"},
		{`SELECT * FROM "small"`, `SELECT * FROM "SMALL"`},
		{"SELECT * FROM (SELECT * FROM t LIMIT 1) s", "SELECT * FROM (SELECT * FROM t LIMIT 100000000) s"},
		// Set-returning functions in the select list, not only in FROM.
		{"SELECT generate_series(1, 10)", "SELECT generate_series(1, 1000000000)"},
		{"SELECT unnest(array_fill(0, ARRAY[3]))", "SELECT unnest(array_fill(0, ARRAY[3000000000]))"},
		{"SELECT id, generate_series(1, 10) + 1 FROM t", "SELECT id, generate_series(1, 1000000000) + 1 FROM t"},
		{"SELECT (SELECT max(x) FROM generate_series(1, 10) x)", "SELECT (SELECT max(x) FROM generate_series(1, 1000000000) x)"},
	}
	for _, d := range distinct {
		if approvalCacheKey("db", d[0]) == approvalCacheKey("db", d[1]) {
			t.Errorf("share an approval key:\n  %s\n  %s", d[0], d[1])
		}
	}

	same := [][2]string{
		{"SELECT * FROM t WHERE id = 1", "SELECT * FROM t WHERE id = 2"},
		{"SELECT * FROM t WHERE id IN (1, 2)", "SELECT * FROM t WHERE id IN (1, 2, 3, 4)"},
		{"SELECT * FROM t WHERE name = 'a' LIMIT 10", "SELECT * FROM t WHERE name = 'b' LIMIT 10"},
		{"SELECT * FROM generate_series(1,10) WHERE 1 = 1", "SELECT * FROM generate_series(1,10) WHERE 2 = 2"},
		{"  SELECT 1 ", "SELECT 1"},
		// Only function arguments in the select list count, not WHERE literals
		// of a subquery there.
		{"SELECT (SELECT count(*) FROM t WHERE id = 1)", "SELECT (SELECT count(*) FROM t WHERE id = 2)"},
		{"SELECT generate_series(1, 10) FROM t WHERE id = 1", "SELECT generate_series(1, 10) FROM t WHERE id = 2"},
	}
	for _, s := range same {
		if approvalCacheKey("db", s[0]) != approvalCacheKey("db", s[1]) {
			t.Errorf("should share an approval key:\n  %s\n  %s", s[0], s[1])
		}
	}
}

func TestApprovalCacheKeyShape(t *testing.T) {
	k := approvalCacheKey("db", "SELECT 1")
	if !strings.HasPrefix(k, "v4:") || len(k) != len("v4:")+32 {
		t.Fatalf("key %q, want v4: + 32 hex chars", k)
	}
	if approvalCacheKey("db", "SELECT 1") != k {
		t.Fatal("key is not deterministic")
	}
	if approvalCacheKey("other", "SELECT 1") == k {
		t.Fatal("key is not scoped to the database")
	}
	// Unparseable queries are keyed by their full text, literals included.
	if approvalCacheKey("db", "SELEC 1 FROM x LIMIT 1") == approvalCacheKey("db", "SELEC 1 FROM x LIMIT 2") {
		t.Fatal("unparseable queries with different literals share a key")
	}
}

// fingerprintQuery (logs, grouping) is unchanged: it still groups these.
func TestFingerprintQueryUnchangedForLogs(t *testing.T) {
	if fingerprintQuery("SELECT * FROM t LIMIT 10") != fingerprintQuery("select * from t limit 99") {
		t.Fatal("fingerprintQuery changed behaviour")
	}
}
