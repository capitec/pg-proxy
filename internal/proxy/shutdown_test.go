package proxy

import (
	"context"
	"net"
	"testing"
	"time"
)

// Shutdown closes the listener and waits for open sessions, up to its
// deadline, so SIGTERM no longer cuts every session at once.
func TestShutdownDrainsSessions(t *testing.T) {
	// Reserve a free port, then serve on it.
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	p := New(Config{ListenAddr: addr, BackendAddr: "127.0.0.1:1", BackendSSLMode: "disable"})
	served := make(chan error, 1)
	go func() { served <- p.ListenAndServe() }()

	var client net.Conn
	for i := 0; i < 50; i++ {
		if client, err = (&net.Dialer{}).DialContext(t.Context(), "tcp", addr); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	// The client holds a session open by not finishing its startup.
	for p.ActiveConnections() != 1 {
		time.Sleep(10 * time.Millisecond)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	left := p.Shutdown(ctx)
	cancel()
	if left != 1 {
		t.Fatalf("Shutdown returned %d open sessions, want 1", left)
	}
	if err := <-served; err != nil {
		t.Fatalf("ListenAndServe: %v", err)
	}
	if c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", addr); err == nil {
		_ = c.Close()
		t.Fatal("new connection accepted after Shutdown")
	}

	_ = client.Close()
	ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if left := p.Shutdown(ctx); left != 0 {
		t.Fatalf("%d sessions left after the client closed", left)
	}
}
