package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHealthcheckURL(t *testing.T) {
	tests := map[string]string{
		":8080":          "http://127.0.0.1:8080/ready",
		"0.0.0.0:9000":   "http://127.0.0.1:9000/ready",
		"[::]:9000":      "http://127.0.0.1:9000/ready",
		"10.0.0.5:8080":  "http://10.0.0.5:8080/ready",
		"localhost:8081": "http://localhost:8081/ready",
	}
	for addr, want := range tests {
		got, err := healthcheckURL(addr)
		if err != nil || got != want {
			t.Errorf("healthcheckURL(%q) = %q, %v; want %q", addr, got, err, want)
		}
	}
	if _, err := healthcheckURL("8080"); err == nil {
		t.Error("expected an error for an address without a port separator")
	}
}

func TestRunHealthcheck(t *testing.T) {
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ready" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	t.Setenv("HEALTH_CHECK_ADDR", ":"+port)

	if code := runHealthcheck(); code != 0 {
		t.Fatalf("ready server: exit %d, want 0", code)
	}
	status = http.StatusServiceUnavailable
	if code := runHealthcheck(); code != 1 {
		t.Fatalf("unready server: exit %d, want 1", code)
	}
	srv.Close()
	if code := runHealthcheck(); code != 1 {
		t.Fatalf("no server: exit %d, want 1", code)
	}
}
