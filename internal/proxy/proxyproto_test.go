package proxy

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestRateLimitKeyGroupsIPv6By64(t *testing.T) {
	tests := []struct{ a, b string }{
		{"2001:db8:1:2::1", "2001:db8:1:2:ffff:ffff:ffff:ffff"},
		{"203.0.113.7", "203.0.113.7"},
		{"::ffff:203.0.113.7", "203.0.113.7"},
		{"fe80::1%eth0", "fe80::2"},
	}
	for _, tt := range tests {
		if rateLimitKey(tt.a) != rateLimitKey(tt.b) {
			t.Errorf("rateLimitKey(%q)=%q, rateLimitKey(%q)=%q: want same bucket", tt.a, rateLimitKey(tt.a), tt.b, rateLimitKey(tt.b))
		}
	}
	if rateLimitKey("2001:db8:1:2::1") == rateLimitKey("2001:db8:1:3::1") {
		t.Error("different /64s must not share a bucket")
	}
	if rateLimitKey("203.0.113.7") == rateLimitKey("203.0.113.8") {
		t.Error("different IPv4 addresses must not share a bucket")
	}
}

func proxyV2Header(cmd byte, fam byte, payload []byte) []byte {
	h := append([]byte{}, proxyV2Sig...)
	h = append(h, 0x20|cmd, fam, 0, 0)
	binary.BigEndian.PutUint16(h[14:16], uint16(len(payload)))
	return append(h, payload...)
}

func v2TCP4(src, dst string, sport, dport uint16) []byte { //nolint:unparam // src is spelled out at each call so it sits beside the address the test expects
	p := make([]byte, 12)
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(p[0:4], s[:])
	copy(p[4:8], d[:])
	binary.BigEndian.PutUint16(p[8:10], sport)
	binary.BigEndian.PutUint16(p[10:12], dport)
	return p
}

func v2TCP6(src, dst string, sport, dport uint16) []byte {
	p := make([]byte, 36)
	s, d := netip.MustParseAddr(src).As16(), netip.MustParseAddr(dst).As16()
	copy(p[0:16], s[:])
	copy(p[16:32], d[:])
	binary.BigEndian.PutUint16(p[32:34], sport)
	binary.BigEndian.PutUint16(p[34:36], dport)
	return p
}

func TestAcceptProxyHeader(t *testing.T) {
	tlv := []byte{0xEA, 0x00, 0x03, 'v', 'p', 'c'} // NLB-style TLV after the addresses
	tests := []struct {
		name    string
		header  []byte
		want    string // "" = peer address kept
		wantErr bool
	}{
		{"v2 tcp4", proxyV2Header(1, 0x11, v2TCP4("203.0.113.7", "10.0.0.1", 40000, 5432)), "203.0.113.7:40000", false},
		{"v2 tcp4 with TLV", proxyV2Header(1, 0x11, append(v2TCP4("203.0.113.7", "10.0.0.1", 1, 5432), tlv...)), "203.0.113.7:1", false},
		{"v2 tcp6", proxyV2Header(1, 0x21, v2TCP6("2001:db8::7", "2001:db8::1", 40000, 5432)), "[2001:db8::7]:40000", false},
		{"v2 local (health check)", proxyV2Header(0, 0x00, nil), "", false},
		{"v2 unix", proxyV2Header(1, 0x31, make([]byte, 216)), "", false},
		{"v2 short address block", proxyV2Header(1, 0x11, []byte{1, 2, 3}), "", true},
		{"v2 bad command", proxyV2Header(7, 0x11, v2TCP4("203.0.113.7", "10.0.0.1", 1, 2)), "", true},
		{"v1 tcp4", []byte("PROXY TCP4 198.51.100.9 10.0.0.1 51000 5432\r\n"), "198.51.100.9:51000", false},
		{"v1 tcp6", []byte("PROXY TCP6 2001:db8::9 2001:db8::1 51000 5432\r\n"), "[2001:db8::9]:51000", false},
		{"v1 unknown", []byte("PROXY UNKNOWN\r\n"), "", false},
		{"v1 family mismatch", []byte("PROXY TCP4 2001:db8::9 10.0.0.1 1 2\r\n"), "", true},
		{"v1 garbage", []byte("PROXY TCP4 x y z w\r\n"), "", true},
		{"v1 too long", append([]byte("PROXY TCP4 "), make([]byte, 200)...), "", true},
		{"no header (postgres startup)", testStartupMessage("u", "db"), "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, b := net.Pipe()
			defer func() { _ = a.Close(); _ = b.Close() }()
			go func() { _, _ = b.Write(append(tt.header, 'X')) }()
			conn, err := acceptProxyHeader(a)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil {
				return
			}
			want := tt.want
			if want == "" {
				want = a.RemoteAddr().String()
			}
			if got := conn.RemoteAddr().String(); got != want {
				t.Fatalf("RemoteAddr = %q, want %q", got, want)
			}
			// The header is consumed exactly: the next byte is the payload.
			next := make([]byte, 1)
			if _, err := conn.Read(next); err != nil || next[0] != 'X' {
				t.Fatalf("next byte = %q, %v; want 'X'", next, err)
			}
		})
	}
}

// runHandle runs one connection through handleConnection from a TCP peer
// (127.0.0.1) and returns once it has finished.
func runHandle(t *testing.T, p *Proxy, send []byte) {
	t.Helper()
	proxySide, peer := regTCPPair(t)
	done := make(chan struct{})
	go func() { p.handleConnection(proxySide); close(done) }()
	go drain(peer)
	_, _ = peer.Write(send)
	_ = peer.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handleConnection did not return")
	}
}

func limiterKeys(p *Proxy) map[string]bool {
	p.ipLimiterMu.Lock()
	defer p.ipLimiterMu.Unlock()
	keys := map[string]bool{}
	for k := range p.ipLimiters {
		keys[k] = true
	}
	return keys
}

func TestHandleConnection_ProxyProtocolClientAddress(t *testing.T) {
	addr, accepted := countingListener(t)
	badStartup := []byte{0, 0, 0, 3}

	// Off (default): the TCP peer is the client; a header is just bad bytes.
	p := New(Config{BackendAddr: addr, MaxConnsPerIPPerMin: 60})
	runHandle(t, p, append(proxyV2Header(1, 0x11, v2TCP4("203.0.113.7", "10.0.0.1", 1, 5432)), badStartup...))
	if keys := limiterKeys(p); !keys["127.0.0.1"] || keys["203.0.113.7"] {
		t.Fatalf("PROXY protocol off: limiter keys %v, want only 127.0.0.1", keys)
	}

	// Trusted peer: the header's client address is used.
	trusted := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	p = New(Config{BackendAddr: addr, MaxConnsPerIPPerMin: 60, ProxyProtocolTrustedCIDRs: trusted})
	runHandle(t, p, append(proxyV2Header(1, 0x21, v2TCP6("2001:db8:5:6::7", "2001:db8::1", 1, 5432)), badStartup...))
	if keys := limiterKeys(p); !keys["2001:db8:5:6::/64"] || keys["127.0.0.1"] {
		t.Fatalf("trusted peer: limiter keys %v, want the header's /64 only", keys)
	}

	// Trusted peer without a header is refused before rate limiting or dialling.
	p = New(Config{BackendAddr: addr, MaxConnsPerIPPerMin: 60, ProxyProtocolTrustedCIDRs: trusted})
	runHandle(t, p, testStartupMessage("u", "db"))
	if keys := limiterKeys(p); len(keys) != 0 {
		t.Fatalf("headerless trusted peer reached rate limiting: %v", keys)
	}

	// A peer outside the trusted CIDRs cannot choose its address.
	p = New(Config{BackendAddr: addr, MaxConnsPerIPPerMin: 60, ProxyProtocolTrustedCIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}})
	runHandle(t, p, append(proxyV2Header(1, 0x11, v2TCP4("203.0.113.7", "10.0.0.1", 1, 5432)), badStartup...))
	if keys := limiterKeys(p); !keys["127.0.0.1"] || keys["203.0.113.7"] {
		t.Fatalf("untrusted peer: limiter keys %v, want only 127.0.0.1", keys)
	}
	if n := accepted.Load(); n != 0 {
		t.Fatalf("backend dialled %d times, want 0", n)
	}
}

func TestIPLimiterMapIsBounded(t *testing.T) {
	p := New(Config{MaxConnsPerIPPerMin: 60})
	for i := 0; i < maxIPLimiters+5000; i++ {
		p.getIPLimiter(fmt.Sprintf("k%d", i))
	}
	if n := len(limiterKeys(p)); n > maxIPLimiters {
		t.Fatalf("limiter map has %d entries, cap %d", n, maxIPLimiters)
	}
}
