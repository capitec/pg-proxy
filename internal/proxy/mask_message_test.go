package proxy

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgproto3"
)

type stubMasker struct {
	out string
	err error
}

func (s stubMasker) RewriteQuery(_ context.Context, _ string) (string, error) { return s.out, s.err }
func (s stubMasker) IsEnabled() bool                                          { return true }

func TestMaskMessage(t *testing.T) {
	p := &Proxy{masker: stubMasker{out: "SELECT '***' AS ssn FROM t"}}
	got, err := p.maskMessage(&pgproto3.Parse{Name: "s1", Query: "SELECT ssn FROM t"}, "SELECT ssn FROM t")
	if err != nil {
		t.Fatal(err)
	}
	if pm, ok := got.(*pgproto3.Parse); !ok || pm.Name != "s1" || pm.Query != "SELECT '***' AS ssn FROM t" {
		t.Fatalf("Parse not rewritten: %#v", got)
	}

	p.masker = stubMasker{err: errors.New("parse error")}
	if _, err := p.maskMessage(&pgproto3.Query{String: "SELECT ssn FROM t"}, "SELECT ssn FROM t"); err == nil {
		t.Fatal("masking failure must be reported so the query is refused")
	}
}
