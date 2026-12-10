package masking

import (
	"context"
	"database/sql/driver"
	"fmt"
	"strings"
	"testing"
)

// Values in the customers table that must never reach the LLM by default.
const (
	sampleEmail = "jane.doe-4711@example.org"
	sampleSSN   = "078-05-1120"
)

// generatorCatalogHandler answers the generator's catalog queries for one
// table, public.customers, and serves one data row for its SELECT *.
func generatorCatalogHandler() fakeHandler {
	return func(q string, args []driver.Value) fakeResult {
		switch {
		case strings.Contains(q, "information_schema.tables"):
			return fakeResult{
				cols: []string{"table_schema", "table_name", "table_type"},
				rows: [][]driver.Value{{"public", "customers", "BASE TABLE"}},
			}
		case strings.Contains(q, "information_schema.columns"):
			return fakeResult{
				cols: []string{"column_name", "data_type", "nullable"},
				rows: [][]driver.Value{
					{"id", "integer", false},
					{"email", "text", false},
					{"ssn", "character varying", true},
				},
			}
		case strings.Contains(q, "information_schema.table_constraints"):
			return fakeResult{
				cols: []string{"column_name", "constraint_type"},
				rows: [][]driver.Value{
					{"email", "UNIQUE"},
					{"id", "PRIMARY KEY"},
				},
			}
		case strings.HasPrefix(q, "SELECT * FROM "):
			return fakeResult{
				cols: []string{"id", "email", "ssn"},
				rows: [][]driver.Value{{int64(1), sampleEmail, sampleSSN}},
			}
		}
		return fakeResult{err: fmt.Errorf("unexpected query %q", q)}
	}
}

const generatorLLMAnswer = `{"columns":[
	{"name":"id","sensitive":false,"confidence":"high"},
	{"name":"email","sensitive":true,"mask_type":"email","confidence":"high"},
	{"name":"ssn","sensitive":true,"mask_type":"last_n_chars","params":{"n":4},"confidence":"high"}]}`

func runGenerator(t *testing.T, allowSampleData bool) (*promptLLM, *fakeSQL, *GeneratedConfig, string) {
	t.Helper()
	db, f := newFakeSQL(t, generatorCatalogHandler())
	llm := &promptLLM{text: generatorLLMAnswer}
	logs := captureLogs(t)
	g := &Generator{db: db, llm: llm, allowSampleData: allowSampleData}
	cfg, err := g.Generate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Tables) != 1 {
		t.Fatalf("tables = %d, want 1", len(cfg.Tables))
	}
	return llm, f, cfg, logs.String()
}

// By default the generator sends the schema only: no row is read from the
// table and no value appears in the prompt.
func TestGenerator_DefaultSendsSchemaOnly(t *testing.T) {
	llm, f, cfg, logs := runGenerator(t, false)
	prompt := llm.sent()

	for _, v := range []string{sampleEmail, sampleSSN, "Sample row"} {
		if strings.Contains(prompt, v) {
			t.Errorf("prompt contains %q:\n%s", v, prompt)
		}
	}
	for _, q := range f.seen() {
		if strings.Contains(q, "SELECT * FROM") {
			t.Errorf("table data was read: %q", q)
		}
	}
	for _, want := range []string{
		"public.customers",
		"id: integer [PRIMARY KEY]",
		"email: text [UNIQUE]",
		"ssn: character varying (nullable)",
		"No sample data is provided",
	} {
		if !strings.Contains(prompt, want) {
			t.Errorf("prompt missing %q:\n%s", want, prompt)
		}
	}
	if strings.Contains(logs, "CONFIG_GENERATOR_ALLOW_SAMPLE_DATA is enabled") {
		t.Errorf("sample data warning logged without opt-in: %s", logs)
	}
	if c := cfg.Tables[0].Comments; len(c) == 0 || !strings.Contains(c[len(c)-1], "schema only") {
		t.Errorf("comments = %q, want a schema-only review note", c)
	}
	if !cfg.Tables[0].Columns[1].Sensitive {
		t.Errorf("LLM classification not applied: %+v", cfg.Tables[0].Columns)
	}
}

// With CONFIG_GENERATOR_ALLOW_SAMPLE_DATA the previous behaviour returns:
// one row is read and its values are sent, with a warning in the log.
func TestGenerator_SampleDataOptIn(t *testing.T) {
	llm, f, _, logs := runGenerator(t, true)
	prompt := llm.sent()

	for _, v := range []string{"Sample row", sampleEmail, sampleSSN} {
		if !strings.Contains(prompt, v) {
			t.Errorf("prompt missing %q with opt-in:\n%s", v, prompt)
		}
	}
	read := false
	for _, q := range f.seen() {
		read = read || q == `SELECT * FROM "public"."customers" LIMIT 1`
	}
	if !read {
		t.Errorf("sample row not read: %q", f.seen())
	}
	if !strings.Contains(logs, `"level":"WARN"`) || !strings.Contains(logs, "CONFIG_GENERATOR_ALLOW_SAMPLE_DATA is enabled") {
		t.Errorf("no warning for sample data opt-in: %s", logs)
	}
}

// A failing constraint lookup does not stop the table being analyzed.
func TestGenerator_ConstraintLookupFailureIsNotFatal(t *testing.T) {
	base := generatorCatalogHandler()
	db, _ := newFakeSQL(t, func(q string, args []driver.Value) fakeResult {
		if strings.Contains(q, "information_schema.table_constraints") {
			return fakeResult{err: fmt.Errorf("permission denied")}
		}
		return base(q, args)
	})
	llm := &promptLLM{text: generatorLLMAnswer}
	g := &Generator{db: db, llm: llm}
	cfg, err := g.Generate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Tables) != 1 || strings.Contains(llm.sent(), "[PRIMARY KEY]") {
		t.Errorf("tables = %d, prompt:\n%s", len(cfg.Tables), llm.sent())
	}
}
