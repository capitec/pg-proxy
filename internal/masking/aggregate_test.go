package masking

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// sum(ssn) WHERE id = 5 is the stored value of one row. Value aggregates over
// a sensitive column are not masked but go to the unverified path.
func TestASTRewriter_ValueAggregateOnSensitiveIsUnverified(t *testing.T) {
	rw := NewASTRewriter(bypassTestMetadata())
	for _, q := range []string{
		"SELECT sum(ssn) FROM users WHERE id = 5",
		"SELECT avg(ssn::numeric) FROM users",
		"SELECT stddev(ssn::numeric) + 1 FROM users",
		"SELECT variance(u.ssn::numeric) FROM users u",
		"SELECT sum(ssn) OVER () FROM users",
		"SELECT x FROM (SELECT sum(ssn) AS x FROM users) s",
	} {
		res := rw.Rewrite(q)
		if res.Error != nil {
			t.Fatalf("%s: %v", q, res.Error)
		}
		if !containsReason(res.UnverifiedReasons, reasonAggregateOnSensitive) {
			t.Errorf("%s: reasons %v, want %s", q, res.UnverifiedReasons, reasonAggregateOnSensitive)
		}
		if res.FullyMasked {
			t.Errorf("%s: reported fully masked", q)
		}
		if strings.Contains(res.RewrittenQuery, "***") {
			t.Errorf("%s: aggregate was masked: %s", q, res.RewrittenQuery)
		}
	}

	// count, and aggregates over non-sensitive columns, stay verified.
	for _, q := range []string{
		"SELECT count(ssn) FROM users",
		"SELECT sum(total) FROM orders",
		"SELECT avg(id) FROM users",
	} {
		res := rw.Rewrite(q)
		if len(res.UnverifiedReasons) != 0 || !res.FullyMasked {
			t.Errorf("%s: reasons %v fully=%v, want verified", q, res.UnverifiedReasons, res.FullyMasked)
		}
	}
}

// A subquery inside an aggregate's arguments is masked at its source.
func TestASTRewriter_SubqueryInsideAggregateIsMasked(t *testing.T) {
	res := NewASTRewriter(bypassTestMetadata()).Rewrite("SELECT count((SELECT ssn FROM users LIMIT 1)) FROM orders")
	if res.Error != nil {
		t.Fatal(res.Error)
	}
	if !res.WasRewritten || !strings.Contains(res.RewrittenQuery, "concat('***'") {
		t.Errorf("subquery in aggregate not masked: %s", res.RewrittenQuery)
	}
}

func TestService_AggregateOnSensitive_AllowLogsAndRefuseRefuses(t *testing.T) {
	q := "SELECT sum(ssn) FROM users WHERE id = 5"

	logs := captureLogs(t)
	svc, cache := newTestService(t, bypassTestMetadata(), "", nil)
	out, err := svc.RewriteQuery(context.Background(), q)
	if err != nil || out != q {
		t.Fatalf("allow mode: out=%q err=%v", out, err)
	}
	if cache.Len() != 0 {
		t.Error("unverified result was cached")
	}
	l := logs.String()
	if !strings.Contains(l, `"masking_unverified":true`) || !strings.Contains(l, `"reason":"aggregate_on_sensitive"`) {
		t.Errorf("missing unverified log fields: %s", l)
	}

	refuse, _ := newTestService(t, bypassTestMetadata(), UnsafeModeRefuse, nil)
	if _, err := refuse.RewriteQuery(context.Background(), q); !errors.Is(err, ErrUnverifiedQuery) {
		t.Errorf("refuse mode: err = %v, want ErrUnverifiedQuery", err)
	}
}

func containsReason(reasons []string, want string) bool {
	for _, r := range reasons {
		if r == want {
			return true
		}
	}
	return false
}
