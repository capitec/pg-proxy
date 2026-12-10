package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"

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

func TestCleartextPasswordOnlyOverTLS(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()
	if (&Proxy{}).cleartextPasswordAllowed(client) {
		t.Error("cleartext password allowed on a plain connection")
	}
	if !(&Proxy{allowInsecureBackendPassword: true}).cleartextPasswordAllowed(client) {
		t.Error("explicit opt-in ignored")
	}
}
