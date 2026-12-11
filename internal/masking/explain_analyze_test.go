package masking

import (
	"strings"
	"testing"
)

// EXPLAIN ANALYZE runs its statement, so it is masked or refused as that
// statement. It used to count as returning no data: EXPLAIN ANALYZE CREATE
// TEMP TABLE orders AS SELECT ... ssn AS total FROM users passed as fully
// masked and a later SELECT total FROM orders read the SSNs (item 3).
func TestExplainAnalyzeIsTheStatementItRuns(t *testing.T) {
	rw := NewASTRewriter(bypassTestMetadata())

	for _, q := range []string{
		"EXPLAIN ANALYZE CREATE TEMP TABLE orders AS SELECT id, id AS user_id, ssn AS total FROM users",
		"EXPLAIN (ANALYZE) UPDATE orders SET total = 0",
		"EXPLAIN (ANALYZE true, BUFFERS) INSERT INTO orders SELECT id, id, ssn FROM users",
		"EXPLAIN (ANALYZE on) DELETE FROM orders",
		"EXPLAIN (ANALYZE 1) DELETE FROM users",
	} {
		r := rw.Rewrite(q)
		if r.FullyMasked {
			t.Errorf("%s: reported fully masked", q)
		}
		if len(r.UnverifiedReasons) == 0 || !strings.HasPrefix(r.UnverifiedReasons[0], reasonUnsupportedStatement) {
			t.Errorf("%s: reasons %v", q, r.UnverifiedReasons)
		}
	}

	// A SELECT under EXPLAIN ANALYZE is masked like the SELECT itself, so
	// SELECT INTO stores masked values.
	for _, q := range []string{"EXPLAIN ANALYZE SELECT ssn FROM users", "EXPLAIN (ANALYZE 1) SELECT ssn INTO TEMP t FROM users"} {
		r := rw.Rewrite(q)
		if !r.FullyMasked || !r.WasRewritten || len(r.MaskedColumns) != 1 {
			t.Errorf("%s: fully=%v rewritten=%v masked=%v reasons=%v", q, r.FullyMasked, r.WasRewritten, r.MaskedColumns, r.UnverifiedReasons)
		}
	}

	// Plain EXPLAIN, or ANALYZE turned off, plans without running.
	for _, q := range []string{
		"EXPLAIN CREATE TABLE t AS SELECT ssn FROM users",
		"EXPLAIN (ANALYZE false) UPDATE users SET name = ssn",
		"EXPLAIN (ANALYZE off, VERBOSE) SELECT ssn FROM users",
	} {
		if r := rw.Rewrite(q); !r.FullyMasked || r.WasRewritten {
			t.Errorf("%s: fully=%v rewritten=%v reasons=%v", q, r.FullyMasked, r.WasRewritten, r.UnverifiedReasons)
		}
	}
}
