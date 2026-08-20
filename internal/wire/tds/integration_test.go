package tds

import (
	"context"
	"database/sql"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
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

// TestStrictTLSInterception repeats the interception flow with TDS 8.0
// strict encryption: the client opens with a TLS ClientHello, the
// frontend terminates it (ALPN tds/8.0) and speaks plain TDS to the
// backend. Requires TDS_IT_BACKEND as above.
func TestStrictTLSInterception(t *testing.T) {
	backend := os.Getenv("TDS_IT_BACKEND")
	if backend == "" {
		t.Skip("TDS_IT_BACKEND not set; skipping live TDS integration test")
	}
	password := os.Getenv("TDS_IT_PASSWORD")

	tlsCfg, err := SelfSignedTLSConfig("localhost", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	// Strict mode mandates certificate validation (trustservercertificate
	// is ignored, per TDS 8.0); pin the server certificate like a real
	// client would.
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsCfg.Certificates[0].Certificate[0]})
	certFile := filepath.Join(t.TempDir(), "guardian.pem")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	decide := func(ctx context.Context, q string) pipeline.Verdict {
		if strings.Contains(strings.ToLower(q), "forbidden_table") {
			return pipeline.Verdict{Approved: false, Reason: "cartesian product", SuggestedFix: "add a JOIN condition"}
		}
		return pipeline.Verdict{Approved: true, Reason: "fine"}
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()

	srv := &Server{ListenAddr: addr, BackendAddr: backend, Decide: decide, TLSConfig: tlsCfg}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.ListenAndServe(ctx)
	time.Sleep(200 * time.Millisecond)

	host, port, _ := net.SplitHostPort(addr)
	dsn := fmt.Sprintf("server=%s;port=%s;user id=sa;password=%s;encrypt=strict;certificate=%s;hostnameincertificate=localhost", host, port, password, certFile)
	db, err := sql.Open("sqlserver", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var two int
	if err := db.QueryRow("SELECT 1+1").Scan(&two); err != nil {
		t.Fatalf("strict-TLS approved query failed: %v", err)
	}
	if two != 2 {
		t.Fatalf("got %d", two)
	}

	_, err = db.Query("SELECT * FROM forbidden_table, other_table")
	if err == nil || !strings.Contains(err.Error(), "Query blocked by SQL Engineer") {
		t.Fatalf("expected guardian block over strict TLS, got: %v", err)
	}
}
