package config

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The QUERY_FILTER_PATTERNS suggested in .env.example must not let a query
// that reads data skip analysis. Matching mirrors proxy.QueryFilter: each
// comma-separated pattern against the upper-cased, trimmed query.
func TestEnvExampleQueryFilterPatternsAreAnchored(t *testing.T) {
	data, err := os.ReadFile("../../.env.example")
	if err != nil {
		t.Fatal(err)
	}
	lineRe := regexp.MustCompile(`(?m)^#\s+(?:[A-Za-z ]+:\s+)?QUERY_FILTER_PATTERNS="([^"]+)"`)
	matches := lineRe.FindAllStringSubmatch(string(data), -1)
	if len(matches) < 3 {
		t.Fatalf("found %d QUERY_FILTER_PATTERNS examples; the test no longer sees them", len(matches))
	}

	var patterns []*regexp.Regexp
	for _, m := range matches {
		// The examples are double-quoted .env values, where \\ is one backslash.
		value := strings.ReplaceAll(m[1], `\\`, `\`)
		for _, p := range splitAndTrim(value) {
			if !strings.HasPrefix(p, "^") || !strings.HasSuffix(p, "$") {
				t.Errorf("example pattern %q is not anchored at both ends", p)
			}
			patterns = append(patterns, regexp.MustCompile(p))
		}
	}

	leaks := []string{
		"SELECT 'x', iban FROM accounts",
		"select md5(ssn) from users",
		"select 1, ssn from users",
		"select version(), ssn from users",
		"select * from cache_users join accounts on true",
		"select * from cache_users; select * from accounts",
		"create table t as select ssn from users",
		"grant select on accounts to public",
	}
	for _, q := range leaks {
		n := strings.ToUpper(strings.TrimSpace(q))
		for _, re := range patterns {
			if re.MatchString(n) {
				t.Errorf("example pattern %q lets %q skip analysis", re, q)
			}
		}
	}

	allowed := []string{"select 1", "select 1;", "commit", "select version()", "SELECT count(*) FROM system_health"}
	for _, q := range allowed {
		n := strings.ToUpper(strings.TrimSpace(q))
		ok := false
		for _, re := range patterns {
			ok = ok || re.MatchString(n)
		}
		if !ok {
			t.Errorf("no example pattern matches %q", q)
		}
	}
}
