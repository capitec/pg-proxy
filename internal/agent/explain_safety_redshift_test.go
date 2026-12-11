package agent

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// codeTrusted on Redshift asks one catalog question with the statement's
// function and relation names, and refuses when the catalog reports a
// function or view owned by an untrusted user.
func TestRedshiftCodeTrusted(t *testing.T) {
	cases := []struct {
		query       string
		funcs, rels string
		untrusted   bool
		wantRefused bool
	}{
		{"SELECT count(*) FROM public.t00", "'count'", "'t00'", false, false},
		{"SELECT my_udf(a) FROM t00", "'my_udf'", "'t00'", true, true},
		{"SELECT TOP 5 * FROM v_report", "NULL", "'v_report'", true, true},
		{"SELECT 1", "", "", false, false},
	}
	for _, c := range cases {
		f := &fakeGrants{answers: map[string]bool{}}
		if c.funcs != "" {
			f.answers[fmt.Sprintf(redshiftUntrustedCodeSQL, c.funcs, c.rels)] = c.untrusted
		}
		a := &redshiftAccess{role: "analyst", ask: f.ask, tablePriv: map[string]bool{}, colPriv: map[string]bool{}}
		err := a.codeTrusted(context.Background(), c.query)
		if c.wantRefused != errors.Is(err, errUntrustedCode) || (!c.wantRefused && err != nil) {
			t.Errorf("%s: err = %v (asked %q)", c.query, err, f.asked)
		}
	}
}

// A query PostgreSQL's grammar cannot parse is checked by its scanned names,
// each as both a function and a relation name.
func TestRedshiftCodeTrustedUnparsable(t *testing.T) {
	f := &fakeGrants{answers: map[string]bool{}}
	a := &redshiftAccess{role: "analyst", ask: f.ask, tablePriv: map[string]bool{}, colPriv: map[string]bool{}}
	q := "SELECT APPROXIMATE COUNT(DISTINCT x) FROM evil_udf_view"
	_ = a.codeTrusted(context.Background(), q)
	if len(f.asked) != 1 || !strings.Contains(f.asked[0], "'evil_udf_view'") {
		t.Fatalf("asked %q, want the scanned names checked", f.asked)
	}
}
