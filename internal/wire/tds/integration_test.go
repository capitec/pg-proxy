package tds

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/microsoft/go-mssqldb"

	"pgproxy/internal/pipeline"
)

// TestInterceptionAgainstRealBackend drives a real SQL Server client
// through the TDS frontend to a real backend, with a fake decider:
// approved queries return rows; rejected queries surface as native SQL
// errors carrying the guardian's reason and fix.
//
// Requires a running SQL Server/Azure SQL Edge; enable with:
//
//	TDS_IT_BACKEND=localhost:11433 TDS_IT_PASSWORD='...' go test ./internal/wire/tds/ -run Interception -v
func TestInterceptionAgainstRealBackend(t *testing.T) {
	backend := os.Getenv("TDS_IT_BACKEND")
	if backend == "" {
		t.Skip("TDS_IT_BACKEND not set; skipping live TDS integration test")
	}
	password := os.Getenv("TDS_IT_PASSWORD")

	decide := func(ctx context.Context, q string) pipeline.Verdict {
		if strings.Contains(strings.ToLower(q), "forbidden_table") {
			return pipeline.Verdict{
				Approved:     false,
				Reason:       "cartesian product across 26M rows",
				SuggestedFix: "SELECT c.* FROM client c JOIN transaction t ON c.client_id = t.client_id",
			}
		}
		return pipeline.Verdict{Approved: true, Reason: "fine"}
	}

	// Free port for the frontend.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()

	srv := &Server{ListenAddr: addr, BackendAddr: backend, Decide: decide}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.ListenAndServe(ctx)
	time.Sleep(200 * time.Millisecond)

	host, port, _ := net.SplitHostPort(addr)
	dsn := fmt.Sprintf("server=%s;port=%s;user id=sa;password=%s;encrypt=disable", host, port, password)
	db, err := sql.Open("sqlserver", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// Approved query flows to the backend and returns data.
	var two int
	if err := db.QueryRow("SELECT 1+1").Scan(&two); err != nil {
		t.Fatalf("approved query failed: %v", err)
	}
	if two != 2 {
		t.Fatalf("approved query returned %d", two)
	}

	// Rejected query is blocked with the guardian's error.
	_, err = db.Query("SELECT * FROM forbidden_table, other_table")
	if err == nil {
		t.Fatal("expected rejected query to error")
	}
	msg := err.Error()
	for _, want := range []string{"Query blocked by SQL Engineer", "cartesian product", "Fix:", "JOIN transaction t"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error message missing %q: %s", want, msg)
		}
	}

	// The connection survives a rejection: next query still works.
	if err := db.QueryRow("SELECT 40+2").Scan(&two); err != nil {
		t.Fatalf("post-rejection query failed: %v", err)
	}
	if two != 42 {
		t.Fatalf("post-rejection query returned %d", two)
	}
}
