package proxy

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgproto3"
	"golang.org/x/crypto/pbkdf2"
)

// fakeSCRAMServer plays the backend side of SCRAM-SHA-256 on conn.
// final decides what is sent after the client-final-message: given the
// correct server signature it returns the authentication message to send.
func fakeSCRAMServer(t *testing.T, conn net.Conn, password string, iter int, final func(sig []byte) []byte) {
	t.Helper()
	defer func() { _ = conn.Close() }()
	readMsg := func() []byte {
		h := make([]byte, 5)
		if _, err := io.ReadFull(conn, h); err != nil {
			return nil
		}
		b := make([]byte, binary.BigEndian.Uint32(h[1:5])-4)
		if _, err := io.ReadFull(conn, b); err != nil {
			return nil
		}
		return b
	}
	authMsg := func(kind uint32, data string) []byte {
		buf := make([]byte, 9+len(data))
		buf[0] = 'R'
		binary.BigEndian.PutUint32(buf[1:5], uint32(8+len(data)))
		binary.BigEndian.PutUint32(buf[5:9], kind)
		copy(buf[9:], data)
		return buf
	}

	first := readMsg() // mechanism\0 len(int32) "n,,n=...,r=..."
	if first == nil {
		return
	}
	i := bytes.IndexByte(first, 0)
	clientFirstBare := strings.TrimPrefix(string(first[i+5:]), "n,,")
	clientNonce := clientFirstBare[strings.Index(clientFirstBare, ",r=")+3:]

	salt := []byte("0123456789abcdef")
	serverFirst := "r=" + clientNonce + "srv,s=" + base64.StdEncoding.EncodeToString(salt) + ",i=" + itoa(iter)
	if _, err := conn.Write(authMsg(11, serverFirst)); err != nil {
		return
	}

	clientFinal := string(readMsg())
	withoutProof := clientFinal[:strings.Index(clientFinal, ",p=")]
	salted := pbkdf2.Key([]byte(password), salt, 4096, 32, sha256.New)
	serverKey := hmacSHA256(salted, []byte("Server Key"))
	sig := hmacSHA256(serverKey, []byte(clientFirstBare+","+serverFirst+","+withoutProof))
	_, _ = conn.Write(final(sig))
}

func itoa(n int) string {
	var b [20]byte
	i := len(b)
	for {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
		if n == 0 {
			return string(b[i:])
		}
	}
}

func saslFinal(v string) []byte {
	buf := make([]byte, 9+len(v))
	buf[0] = 'R'
	binary.BigEndian.PutUint32(buf[1:5], uint32(8+len(v)))
	binary.BigEndian.PutUint32(buf[5:9], 12)
	copy(buf[9:], v)
	return buf
}

func TestSCRAMRequiresValidServerSignature(t *testing.T) {
	authOK := []byte{'R', 0, 0, 0, 8, 0, 0, 0, 0}
	cases := []struct {
		name    string
		final   func(sig []byte) []byte
		wantErr bool
	}{
		{"correct signature", func(sig []byte) []byte { return saslFinal("v=" + base64.StdEncoding.EncodeToString(sig)) }, false},
		{"forged signature", func([]byte) []byte { return saslFinal("v=" + base64.StdEncoding.EncodeToString(make([]byte, 32))) }, true},
		{"AuthenticationOk without SASLFinal", func([]byte) []byte { return authOK }, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			go fakeSCRAMServer(t, server, "secret", 4096, tc.final)
			err := (&Proxy{}).performSCRAMAuth(client, "svc", "secret")
			_ = client.Close()
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestSCRAMRejectsExcessiveIterations(t *testing.T) {
	if _, _, _, err := parseServerFirstMessage("r=abc,s=c2FsdA==,i=100000000"); err == nil {
		t.Fatal("expected an error for an iteration count above the cap")
	}
	if _, _, _, err := parseServerFirstMessage("r=abc,s=c2FsdA==,i=-1"); err == nil {
		t.Fatal("expected an error for a negative iteration count")
	}
}

func TestGenerateNonceIsRandom(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		n := generateNonce()
		if strings.ContainsRune(n, ',') || len(n) < 24 {
			t.Fatalf("bad nonce %q", n)
		}
		if seen[n] {
			t.Fatalf("duplicate nonce %q", n)
		}
		seen[n] = true
	}
}

func TestReadBackendBodyRejectsBadLengths(t *testing.T) {
	p := &Proxy{}
	for _, l := range []uint32{0, 3, defaultMaxMessageSize + 1} {
		h := []byte{'R', 0, 0, 0, 0}
		binary.BigEndian.PutUint32(h[1:5], l)
		client, server := net.Pipe()
		if _, err := p.readBackendBody(client, h); err == nil {
			t.Errorf("length %d accepted", l)
		}
		_ = client.Close()
		_ = server.Close()
	}
}

// A stored password goes in cleartext only over TLS (or with the opt-in);
// MD5 over plaintext and either over TLS that does not verify the
// certificate are warned about, and refused with BACKEND_AUTH_STRICT.
func TestPasswordTransportRules(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()
	encryptOnly := &tls.Config{InsecureSkipVerify: true} //nolint:gosec // test of the encrypt-only case
	verified := &tls.Config{ServerName: "db"}
	tlsConn := tls.Client(client, encryptOnly)
	for _, tt := range []struct {
		name             string
		p                *Proxy
		conn             net.Conn
		cfg              *tls.Config
		plaintextRefused bool
		wantErr          string
	}{
		{"cleartext over plaintext", &Proxy{}, client, nil, true, "non-TLS"},
		{"cleartext over plaintext, opt-in", &Proxy{allowInsecureBackendPassword: true}, client, nil, true, ""},
		{"MD5 over plaintext warns", &Proxy{}, client, nil, false, ""},
		{"MD5 over plaintext, strict", &Proxy{backendAuthStrict: true}, client, nil, false, "non-TLS"},
		{"unverified TLS warns", &Proxy{}, tlsConn, encryptOnly, true, ""},
		{"unverified TLS, strict", &Proxy{backendAuthStrict: true}, tlsConn, encryptOnly, true, "not verified"},
		{"connectBackend default TLS, strict", &Proxy{backendAuthStrict: true}, tlsConn, nil, true, "not verified"},
		{"verified TLS, strict", &Proxy{backendAuthStrict: true}, tlsConn, verified, true, ""},
	} {
		err := tt.p.passwordTransportAllowed(tt.conn, tt.cfg, "a password", "backend", tt.plaintextRefused)
		if (err == nil) != (tt.wantErr == "") || (err != nil && !strings.Contains(err.Error(), tt.wantErr)) {
			t.Errorf("%s: err = %v, want %q", tt.name, err, tt.wantErr)
		}
	}
}

// The JWT and shunt logins answer MD5 only with ALLOW_MD5_AUTH in strict
// mode, and refuse a truncated MD5 request instead of waiting for ever.
func TestAnswerBackendAuthMD5(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()
	go func() { _, _ = io.Copy(io.Discard, server) }()
	md5Req := []byte{0, 0, 0, 5, 1, 2, 3, 4}
	if err := (&Proxy{}).answerBackendAuth(client, nil, "u", "pw", md5Req[:6], "shunt node"); err == nil || !strings.Contains(err.Error(), "malformed MD5") {
		t.Fatalf("short MD5 request: err = %v", err)
	}
	strict := &Proxy{backendAuthStrict: true, allowInsecureBackendPassword: true}
	if err := strict.answerBackendAuth(client, nil, "u", "pw", md5Req, "backend"); err == nil || !strings.Contains(err.Error(), "ALLOW_MD5_AUTH") {
		t.Fatalf("strict MD5 without ALLOW_MD5_AUTH: err = %v", err)
	}
	strict.allowMD5Auth = true
	if err := strict.answerBackendAuth(client, nil, "u", "pw", md5Req, "backend"); err != nil {
		t.Fatalf("strict MD5 with ALLOW_MD5_AUTH: %v", err)
	}
}

// The shunt node login supports SCRAM-SHA-256, Postgres' default since 14:
// it used to fail with "unsupported authentication type 10", so every
// shunted query was refused.
func TestShuntLoginWithSCRAM(t *testing.T) {
	proxySide, node := net.Pipe()
	defer func() { _ = proxySide.Close() }()
	go func() {
		be := pgproto3.NewBackend(node, node)
		if _, err := be.ReceiveStartupMessage(); err != nil {
			return
		}
		_, _ = node.Write(regMsg(&pgproto3.AuthenticationSASL{AuthMechanisms: []string{"SCRAM-SHA-256"}}))
		fakeSCRAMServer(t, scramThenReady{node}, "shpw", 4096, func(sig []byte) []byte {
			return saslFinal("v=" + base64.StdEncoding.EncodeToString(sig))
		})
	}()
	p := New(Config{ShuntUser: "shunt_svc", ShuntPassword: "shpw", ShuntDatabase: "db"})
	if err := p.proxyStartupPhaseForShunt(nil, proxySide); err != nil {
		t.Fatal(err)
	}
}

// scramThenReady completes the login after fakeSCRAMServer's final message.
type scramThenReady struct{ net.Conn }

func (c scramThenReady) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if err == nil && len(b) > 8 && b[0] == 'R' && binary.BigEndian.Uint32(b[5:9]) == 12 {
		_, err = c.Conn.Write(append(regMsg(&pgproto3.AuthenticationOk{}), regMsg(&pgproto3.ReadyForQuery{TxStatus: 'I'})...))
	}
	return n, err
}
