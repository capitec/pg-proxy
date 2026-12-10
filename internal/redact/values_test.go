package redact

import (
	"reflect"
	"testing"
)

func TestQueryValues(t *testing.T) {
	got := QueryValues(`SELECT 1 FROM t WHERE a = 'bob@example.com' AND b = 'it''s' AND c = E'x\ty' AND d = $q$dollar$q$ AND e = 'ab' AND f = 'bob@example.com' AND g = 12345`)
	want := []string{"bob@example.com", "it's", `x\ty`, "dollar"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("QueryValues = %q, want %q", got, want)
	}
	if v := QueryValues("SELECT 'unterminated"); v != nil {
		t.Errorf("unscannable query: %q", v)
	}
}

func TestValues(t *testing.T) {
	got := Values("scan for bob@example.com (bob) in it's place", []string{"bob", "bob@example.com", "it's"})
	if want := "scan for ? (?) in ? place"; got != want {
		t.Errorf("Values = %q, want %q", got, want)
	}
	if Values("unchanged", nil) != "unchanged" {
		t.Error("no values must leave the text unchanged")
	}
}
