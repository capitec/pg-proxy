package agent

import (
	"context"
	"strings"
	"testing"
)

// With LLM_SEND_RAW_QUERY on and STORE_RAW_QUERY off, the query's values the
// LLM echoes in its verdict, quoted or not, are removed before the verdict is
// logged, cached or stored; the reason was passed through untouched (item 8).
func TestVerdictDropsQueryValuesWhenRawSent(t *testing.T) {
	query := "SELECT * FROM users WHERE email = 'bob@example.com' AND ssn = '123-45-6789' AND id = 424242"
	answer := `{"approved": false, "reason": "Full scan looking for bob@example.com and id 424242", ` +
		`"details": "the filter email = bob@example.com and ssn '123-45-6789' has no index", ` +
		`"suggested_fix": "CREATE INDEX ON users (email) -- for bob@example.com"}`
	run := func(a *PostgreSQLAgent) *QueryDecision {
		a.llm = &mockConverser{responses: []*ConverseResponse{{TextContent: answer}}}
		d, err := a.AnalyzeQuery(context.Background(), "db", query)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}

	d := run(NewPostgreSQLAgentWithDeps(nil, nil, nil).WithRawQuery(true))
	for _, text := range []string{d.Reason, d.Details, d.SuggestedFix} {
		for _, v := range []string{"bob@example.com", "123-45-6789", "424242"} {
			if v == "424242" && text != d.Reason {
				continue // numbers in details and fix are redacted by the proxy (StorableLLMText)
			}
			if strings.Contains(text, v) {
				t.Errorf("verdict kept %q: %q", v, text)
			}
		}
	}
	if !strings.Contains(d.Reason, "Full scan") || !strings.Contains(d.Details, "has no index") {
		t.Errorf("verdict prose lost: %+v", d)
	}

	// STORE_RAW_QUERY on: kept as written.
	a := NewPostgreSQLAgentWithDeps(nil, nil, nil).WithRawQuery(true)
	a.storeRawQuery = true
	if d := run(a); !strings.Contains(d.Reason, "bob@example.com") {
		t.Errorf("raw storage allowed, reason changed: %q", d.Reason)
	}

	// Normalized query sent: the LLM never saw the values; nothing changes.
	if d := run(NewPostgreSQLAgentWithDeps(nil, nil, nil)); !strings.Contains(d.Reason, "424242") {
		t.Errorf("reason changed although the LLM saw no values: %q", d.Reason)
	}
}
