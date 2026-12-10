package proxy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"
)

// Queries pg_query cannot parse fall back to conservative keyword checks:
// never skipped, and treated as writes or transactions by their first word.
func TestUnparsableQueriesUseConservativeChecks(t *testing.T) {
	tests := []struct {
		query        string
		write, txn   bool
		skipAnalysis bool
	}{
		{"INSERT INTO (", true, false, false},
		{"with x as (delete", true, false, false},
		{"BEGIN TRANSACTION ((", false, true, false},
		{"ROLLBACK ((", false, true, false},
		{"SELECT FROM pg_catalog.pg_class WHERE (", false, false, false},
		{"", false, false, false},
	}
	for _, tt := range tests {
		if _, ok := classifyQuery(tt.query); ok {
			t.Errorf("%q: expected the parser to fail", tt.query)
		}
		if got := isWriteQuery(tt.query); got != tt.write {
			t.Errorf("isWriteQuery(%q) = %v, want %v", tt.query, got, tt.write)
		}
		if got := isTransactionQuery(tt.query); got != tt.txn {
			t.Errorf("isTransactionQuery(%q) = %v, want %v", tt.query, got, tt.txn)
		}
		if got := shouldSkipAnalysis(tt.query); got != tt.skipAnalysis {
			t.Errorf("shouldSkipAnalysis(%q) = %v, want %v", tt.query, got, tt.skipAnalysis)
		}
	}
	if _, ok := classifySessionRisks("SELEC 1"); ok {
		t.Error("classifySessionRisks parsed invalid SQL")
	}
	if _, err := approvalKeyLiterals("SELEC 1"); err == nil {
		t.Error("approvalKeyLiterals parsed invalid SQL")
	}
	// An unparsable query is keyed by its text: different text, different key.
	if approvalCacheKey("db", "SELEC 1") == approvalCacheKey("db", "SELEC 2") {
		t.Error("unparsable queries share an approval key")
	}
}

func TestParseTreeHelpersOnEmptyInput(t *testing.T) {
	if got := lastNamePart(nil); got != "" {
		t.Errorf("lastNamePart(nil) = %q", got)
	}
	if _, ok := constStringArg(nil); ok {
		t.Error("constStringArg(nil) reported a constant")
	}
}

func TestCreateReadyForQueryStatusRejectsUnknownStatus(t *testing.T) {
	for _, in := range []byte{'I', 'T', 'E', 'x', 0} {
		want := in
		if in != 'I' && in != 'T' && in != 'E' {
			want = 'I'
		}
		if got := createReadyForQueryStatus(in); got[5] != want {
			t.Errorf("status %q encoded as %q, want %q", in, got[5], want)
		}
	}
}

func TestAcceptProxyHeader_Malformed(t *testing.T) {
	v2 := func(verCmd, fam byte, declared uint16, payload []byte) []byte {
		h := append([]byte{}, proxyV2Sig...)
		h = append(h, verCmd, fam, 0, 0)
		binary.BigEndian.PutUint16(h[14:16], declared)
		return append(h, payload...)
	}
	tests := []struct {
		name string
		send []byte
		want string
	}{
		{"nothing sent", nil, "reading PROXY header"},
		{"v2 header cut short", proxyV2Sig[:8], "reading PROXY v2 header"},
		{"v2 bad signature", append([]byte("\r\n\r\nXXXXXXXX"), 0x21, 0x11, 0, 0), "invalid PROXY v2 signature"},
		{"v2 wrong version", v2(0x11, 0x11, 0, nil), "unsupported PROXY version 1"},
		{"v2 addresses cut short", v2(0x21, 0x11, 12, []byte{1, 2, 3}), "reading PROXY v2 addresses"},
		{"v2 short IPv6 block", v2(0x21, 0x21, 12, make([]byte, 12)), "short PROXY v2 IPv6 address block"},
		{"v1 cut short", []byte("PROXY TCP4 1.2.3.4"), "reading PROXY v1 header"},
		{"v1 too long", append([]byte("PROXY TCP4 "), bytes.Repeat([]byte("1"), 120)...), "PROXY v1 header too long"},
		{"v1 no protocol", []byte("PROXY\r\n"), "invalid PROXY v1 header"},
		{"v1 missing fields", []byte("PROXY TCP4 1.2.3.4\r\n"), "invalid PROXY v1 header"},
		{"v1 bad port", []byte("PROXY TCP4 1.2.3.4 5.6.7.8 99999 5432\r\n"), "invalid PROXY v1 source port"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			proxySide, peer := net.Pipe()
			go func() { _, _ = peer.Write(tt.send); _ = peer.Close() }()
			_, err := acceptProxyHeader(proxySide)
			_ = proxySide.Close()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestProxyProtoTrustAndRateKeyOnNonIPAddresses(t *testing.T) {
	p := New(Config{ProxyProtocolTrustedCIDRs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}})
	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()
	if p.proxyProtoTrusted(a.RemoteAddr()) {
		t.Error("a non-IP peer address was trusted")
	}
	if got := rateLimitKey("not-an-ip"); got != "not-an-ip" {
		t.Errorf("rateLimitKey = %q", got)
	}
}

type noClaimSession struct{}

func (noClaimSession) GetUser() string    { return "u" }
func (noClaimSession) GetEmail() string   { return "" }
func (noClaimSession) GetRoles() []string { return nil }

func TestResolvePGRole_ClaimShapes(t *testing.T) {
	p := &Proxy{authenticator: testAuthenticator{}, session: SessionPolicy{RoleClaim: "groups", AllowedPGRoles: []string{"reader"}}}
	if _, err := p.resolvePGRole(noClaimSession{}); !errors.Is(err, errNoAllowedRole) {
		t.Errorf("a session without claims: err = %v, want errNoAllowedRole", err)
	}
	if r, err := p.resolvePGRole(testSession{claims: map[string]interface{}{"groups": []string{"x", "reader"}}}); err != nil || r != "reader" {
		t.Errorf("[]string claim: %q, %v", r, err)
	}
}

// scriptedConn returns canned reads and records writes.
type scriptedConn struct {
	net.Conn
	r        *bytes.Reader
	writeErr error
	mu       sync.Mutex
	written  bytes.Buffer
}

func (c *scriptedConn) Read(b []byte) (int, error) { return c.r.Read(b) }
func (c *scriptedConn) Write(b []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.written.Write(b)
}

func TestApplySessionRole_Failures(t *testing.T) {
	p := New(Config{})
	rfq := regMsg(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	status := regMsg(&pgproto3.ParameterStatus{Name: "role", Value: "reader"})
	tests := []struct {
		name      string
		conn      *scriptedConn
		role      string
		forwardTo net.Conn
		want      string
	}{
		{"NUL in role", &scriptedConn{r: bytes.NewReader(nil)}, "a\x00b", nil, "invalid role name"},
		{"write fails", &scriptedConn{r: bytes.NewReader(nil), writeErr: errors.New("broken pipe")}, "r", nil, "failed to send SET ROLE"},
		{"no reply", &scriptedConn{r: bytes.NewReader(nil)}, "r", nil, "failed to read SET ROLE reply"},
		{"bad length", &scriptedConn{r: bytes.NewReader([]byte{'C', 0, 0, 0, 2})}, "r", nil, "invalid server message size"},
		{"truncated body", &scriptedConn{r: bytes.NewReader([]byte{'C', 0, 0, 0, 20, 'S'})}, "r", nil, "failed to read SET ROLE reply"},
		{"forward fails", &scriptedConn{r: bytes.NewReader(append(append([]byte{}, status...), rfq...))}, "r",
			&scriptedConn{r: bytes.NewReader(nil), writeErr: errors.New("client gone")}, "client gone"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := p.applySessionRole(tt.conn, tt.role, tt.forwardTo)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}
	// ParameterStatus is forwarded to the client verbatim.
	client := &scriptedConn{r: bytes.NewReader(nil)}
	backend := &scriptedConn{r: bytes.NewReader(append(append([]byte{}, status...), rfq...))}
	if err := p.applySessionRole(backend, "reader", client); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(client.written.Bytes(), status) {
		t.Fatalf("forwarded %q, want the ParameterStatus", client.written.Bytes())
	}
}

func TestStartSessionExpiryWithoutDeadline(t *testing.T) {
	p := New(Config{})
	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()
	p.connContexts.Store(a, &connContext{}) // JWT off: no expiry
	var wg sync.WaitGroup
	done := make(chan struct{})
	p.startSessionExpiry(a, make(chan []byte, 1), done, func(string) { t.Error("session closed without a deadline") }, &wg)
	close(done)
	waited := make(chan struct{})
	go func() { wg.Wait(); close(waited) }()
	select {
	case <-waited:
	case <-time.After(time.Second):
		t.Fatal("an expiry goroutine was started without a deadline")
	}
}

// Postgres rejects what pg_query cannot parse, so the session policy lets it
// through rather than guessing.
func TestSessionPolicyIgnoresUnparsableQuery(t *testing.T) {
	p := &Proxy{authenticator: testAuthenticator{}}
	if p.sessionPolicyRefusal(&pgproto3.Query{String: "SELEC pg_terminate_backend(1"}) != nil {
		t.Error("unparsable query refused by the session policy")
	}
}
