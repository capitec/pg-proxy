package proxy

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"
	"golang.org/x/crypto/pbkdf2"
)

// scramClientStart runs forwardStartupPhase for a TLS-terminating proxy
// between serverConn and a client, sends the client's startup and returns
// the client side and the phase's result.
func scramClientStart(t *testing.T, serverConn net.Conn) (*pgproto3.Frontend, <-chan error) {
	t.Helper()
	p := New(Config{})
	p.tlsConfig = &tls.Config{} // only its presence matters to forwardStartupPhase
	proxyClient, peer := regTCPPair(t)
	t.Cleanup(func() { _ = proxyClient.Close(); _ = peer.Close() })
	res := make(chan error, 1)
	go func() {
		lenBuf, body, err := readClientStartup(proxyClient)
		if err == nil {
			_, err = p.forwardStartupPhase(proxyClient, serverConn, lenBuf, body)
		}
		res <- err
	}()
	fe := pgproto3.NewFrontend(peer, peer)
	fe.Send(&pgproto3.StartupMessage{ProtocolVersion: pgproto3.ProtocolVersionNumber,
		Parameters: map[string]string{"user": "testuser", "database": "testdb"}})
	if err := fe.Flush(); err != nil {
		t.Fatal(err)
	}
	return fe, res
}

// The client's channel-binding flag (gs2 header "y,,", c=eSws) is rewritten
// only when the proxy removed SCRAM-SHA-256-PLUS from the backend's offer.
// When the backend never offered it, the flag is what the backend expects
// and the client's proof covers it: a rewrite made every libpq login over
// TLS (channel_binding=prefer) fail.
func TestSCRAMChannelBindingRewrittenOnlyWhenPLUSFiltered(t *testing.T) {
	for _, tt := range []struct {
		name      string
		offer     []string
		wantFirst string
		wantFinal string
	}{
		{"PLUS not offered", []string{"SCRAM-SHA-256"}, "y,,n=,r=abc", "c=eSws,r=abcdef,p=x"},
		{"PLUS filtered", []string{"SCRAM-SHA-256-PLUS", "SCRAM-SHA-256"}, "n,,n=,r=abc", "c=biws,r=abcdef,p=x"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			proxySide, backend := regTCPPair(t)
			t.Cleanup(func() { _ = proxySide.Close(); _ = backend.Close() })
			got := make(chan []string, 1)
			go func() {
				be := pgproto3.NewBackend(backend, backend)
				if _, err := be.ReceiveStartupMessage(); err != nil {
					got <- nil
					return
				}
				_, _ = backend.Write(regMsg(&pgproto3.AuthenticationSASL{AuthMechanisms: tt.offer}))
				_ = be.SetAuthType(pgproto3.AuthTypeSASL)
				m1, err := be.Receive()
				if err != nil {
					got <- nil
					return
				}
				first := string(m1.(*pgproto3.SASLInitialResponse).Data)
				_, _ = backend.Write(regMsg(&pgproto3.AuthenticationSASLContinue{Data: []byte("r=abcdef,s=c2FsdA==,i=4096")}))
				_ = be.SetAuthType(pgproto3.AuthTypeSASLContinue)
				m2, err := be.Receive()
				if err != nil {
					got <- nil
					return
				}
				got <- []string{first, string(m2.(*pgproto3.SASLResponse).Data)}
				_, _ = backend.Write(regMsg(&pgproto3.ErrorResponse{Severity: "FATAL", Code: "28P01", Message: "done"}))
			}()
			fe, res := scramClientStart(t, proxySide)
			if _, err := fe.Receive(); err != nil {
				t.Fatal(err)
			}
			fe.Send(&pgproto3.SASLInitialResponse{AuthMechanism: "SCRAM-SHA-256", Data: []byte("y,,n=,r=abc")})
			_ = fe.Flush()
			if _, err := fe.Receive(); err != nil {
				t.Fatal(err)
			}
			fe.Send(&pgproto3.SASLResponse{Data: []byte("c=eSws,r=abcdef,p=x")})
			_ = fe.Flush()
			msgs := <-got
			<-res
			if len(msgs) != 2 || msgs[0] != tt.wantFirst || msgs[1] != tt.wantFinal {
				t.Fatalf("backend got %q, want %q and %q", msgs, tt.wantFirst, tt.wantFinal)
			}
		})
	}
}

// Against a real Postgres (PGPROXY_TEST_PG_URL, a password user, no TLS on
// the backend), a SCRAM login with the "y" flag through a TLS-terminating
// proxy succeeds.
func TestSCRAMLoginWithChannelBindingFlagLive(t *testing.T) {
	raw := os.Getenv("PGPROXY_TEST_PG_URL")
	if raw == "" {
		t.Skip("PGPROXY_TEST_PG_URL not set")
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	password, _ := u.User.Password()
	serverConn, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(t.Context(), "tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = serverConn.Close() })
	fe, res := scramClientStart(t, serverConn)
	m, err := fe.Receive()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := m.(*pgproto3.AuthenticationSASL); !ok {
		t.Skipf("backend did not ask for SASL: %T", m)
	}
	first := "y,,n=,r=rOprNGfwEbeRWgbNEkqO"
	fe.Send(&pgproto3.SASLInitialResponse{AuthMechanism: "SCRAM-SHA-256", Data: []byte(first)})
	_ = fe.Flush()
	m, err = fe.Receive()
	if err != nil {
		t.Fatal(err)
	}
	cont := m.(*pgproto3.AuthenticationSASLContinue)
	sNonce, salt, iters, err := parseServerFirstMessage(string(cont.Data))
	if err != nil {
		t.Fatal(err)
	}
	ck := hmacSHA256(pbkdf2.Key([]byte(password), salt, iters, 32, sha256.New), []byte("Client Key"))
	without := "c=eSws,r=" + sNonce
	auth := strings.TrimPrefix(first, "y,,") + "," + string(cont.Data) + "," + without
	proof := xorBytes(ck, hmacSHA256(sha256Sum(ck), []byte(auth)))
	fe.Send(&pgproto3.SASLResponse{Data: []byte(without + ",p=" + base64.StdEncoding.EncodeToString(proof))})
	_ = fe.Flush()
	if m, err = fe.Receive(); err != nil {
		t.Fatal(err)
	}
	if e, ok := m.(*pgproto3.ErrorResponse); ok {
		t.Fatalf("login failed: %s", e.Message)
	}
	_ = serverConn.Close()
	<-res
}
