package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"
)

// runHealthcheck implements `pgproxy healthcheck`: it asks this container's
// own health server for /ready and returns the process exit code (0 ready,
// 1 not). The runtime image has no shell or curl, so the Docker HEALTHCHECK
// and docker-compose call the binary itself.
func runHealthcheck() int {
	addr := os.Getenv("HEALTH_CHECK_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	url, err := healthcheckURL(addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "healthcheck:", err)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil) //nolint:gosec // G704: URL is this container's own health server, built from the operator's HEALTH_CHECK_ADDR
	if err != nil {
		fmt.Fprintln(os.Stderr, "healthcheck:", err)
		return 1
	}
	resp, err := http.DefaultClient.Do(req) //nolint:gosec // G704: same operator-configured local health URL as above
	if err != nil {
		fmt.Fprintln(os.Stderr, "healthcheck:", err)
		return 1
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, "healthcheck:", resp.Status)
		return 1
	}
	return 0
}

// healthcheckURL turns HEALTH_CHECK_ADDR into the /ready URL to probe from
// inside the container: an empty or wildcard host becomes loopback.
func healthcheckURL(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("invalid HEALTH_CHECK_ADDR %q: %w", addr, err)
	}
	switch host {
	case "", "0.0.0.0", "::":
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/ready", nil
}
