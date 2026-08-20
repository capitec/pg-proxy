package agent

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"testing"

	_ "github.com/microsoft/go-mssqldb"
)

// Requires a running SQL Server / Azure SQL Edge:
//
//	TSQL_IT_DSN='sqlserver://sa:pass@localhost:11433?encrypt=disable' go test ./internal/agent/ -run TSQLTools -v
func TestTSQLToolsAgainstRealBackend(t *testing.T) {
	dsn := os.Getenv("TSQL_IT_DSN")
	if dsn == "" {
		t.Skip("TSQL_IT_DSN not set; skipping live T-SQL tools test")
	}
	db, err := sql.Open("sqlserver", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()

	db.ExecContext(ctx, "DROP TABLE IF EXISTS dbo.guardian_it")
	if _, err := db.ExecContext(ctx, "CREATE TABLE dbo.guardian_it (id INT PRIMARY KEY, email NVARCHAR(200))"); err != nil {
		t.Fatal(err)
	}
	defer db.ExecContext(ctx, "DROP TABLE IF EXISTS dbo.guardian_it")
	for i := 0; i < 5; i++ {
		db.ExecContext(ctx, fmt.Sprintf("INSERT INTO dbo.guardian_it VALUES (%d, 'u%d@example.com')", i, i))
	}

	tools := NewTSQLTools(db)

	schema, err := tools.CallTool(ctx, "get_schema", map[string]any{"table": "guardian_it"})
	if err != nil || !strings.Contains(schema, "email") {
		t.Fatalf("get_schema: %v %s", err, schema)
	}
	stats, err := tools.CallTool(ctx, "get_table_stats", map[string]any{"table": "guardian_it"})
	if err != nil || !strings.Contains(stats, "row_count") {
		t.Fatalf("get_table_stats: %v %s", err, stats)
	}
	idx, err := tools.CallTool(ctx, "get_indexes", map[string]any{"table": "guardian_it"})
	if err != nil {
		t.Fatalf("get_indexes: %v", err)
	}
	t.Logf("indexes: %.120s", idx)

	tools.PinQuery("SELECT * FROM dbo.guardian_it WHERE email = 'u1@example.com'")
	plan, err := tools.CallTool(ctx, "explain_query", nil)
	if err != nil {
		t.Fatalf("explain_query: %v", err)
	}
	if !strings.Contains(plan, "ShowPlanXML") {
		t.Fatalf("expected ShowPlanXML, got: %.200s", plan)
	}
	t.Logf("plan head: %.150s", plan)
}
