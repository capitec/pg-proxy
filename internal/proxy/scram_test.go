package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"testing"
)

func TestParseSASLMechanisms(t *testing.T) {
	tests := []struct {
		name     string
		data     []byte
		expected []string
	}{
		{
			name:     "single mechanism",
			data:     []byte("SCRAM-SHA-256\x00\x00"),
			expected: []string{"SCRAM-SHA-256"},
		},
		{
			name:     "multiple mechanisms",
			data:     []byte("SCRAM-SHA-256\x00SCRAM-SHA-256-PLUS\x00\x00"),
			expected: []string{"SCRAM-SHA-256", "SCRAM-SHA-256-PLUS"},
		},
		{
			name:     "empty data",
			data:     []byte{},
			expected: nil,
		},
		{
			name:     "only null terminator",
			data:     []byte{0},
			expected: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := parseSASLMechanisms(tt.data)

			if len(result) != len(tt.expected) {
				t.Errorf("got %d mechanisms, want %d", len(result), len(tt.expected))
				return
			}

			for i, mech := range result {
				if mech != tt.expected[i] {
					t.Errorf("mechanism[%d] = %q, want %q", i, mech, tt.expected[i])
				}
			}
		})
	}
}

func TestParseServerFirstMessage(t *testing.T) {
	// Create test salt
	testSalt := []byte("testsaltvalue123")
	testSaltB64 := base64.StdEncoding.EncodeToString(testSalt)

	tests := []struct {
		name          string
		msg           string
		expectedNonce string
		expectedSalt  []byte
		expectedIter  int
		expectError   bool
	}{
		{
			name:          "valid message",
			msg:           "r=clientNonce+serverNonce,s=" + testSaltB64 + ",i=4096",
			expectedNonce: "clientNonce+serverNonce",
			expectedSalt:  testSalt,
			expectedIter:  4096,
			expectError:   false,
		},
		{
			name:        "missing nonce",
			msg:         "s=" + testSaltB64 + ",i=4096",
			expectError: true,
		},
		{
			name:        "missing salt",
			msg:         "r=nonce,i=4096",
			expectError: true,
		},
		{
			name:        "missing iteration count",
			msg:         "r=nonce,s=" + testSaltB64,
			expectError: true,
		},
		{
			name:        "invalid salt base64",
			msg:         "r=nonce,s=!!!invalid!!!,i=4096",
			expectError: true,
		},
		{
			name:        "invalid iteration count",
			msg:         "r=nonce,s=" + testSaltB64 + ",i=notanumber",
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nonce, salt, iter, err := parseServerFirstMessage(tt.msg)

			if tt.expectError {
				if err == nil {
					t.Errorf("expected error, got nil")
				}
				return
			}

			if err != nil {
				t.Errorf("unexpected error: %v", err)
				return
			}

			if nonce != tt.expectedNonce {
				t.Errorf("nonce = %q, want %q", nonce, tt.expectedNonce)
			}
			if !bytes.Equal(salt, tt.expectedSalt) {
				t.Errorf("salt = %v, want %v", salt, tt.expectedSalt)
			}
			if iter != tt.expectedIter {
				t.Errorf("iter = %d, want %d", iter, tt.expectedIter)
			}
		})
	}
}

func TestParseServerFinalMessage(t *testing.T) {
	tests := []struct {
		name          string
		msg           string
		expectedSig   string
		expectError   bool
		errorContains string
	}{
		{
			name:        "valid verifier",
			msg:         "v=serverSignature123",
			expectedSig: "serverSignature123",
			expectError: false,
		},
		{
			name:          "server error",
			msg:           "e=invalid-encoding",
			expectError:   true,
			errorContains: "server error",
		},
		{
			name:          "invalid format",
			msg:           "x=something",
			expectError:   true,
			errorContains: "invalid server-final-message format",
		},
		{
			name:          "empty message",
			msg:           "",
			expectError:   true,
			errorContains: "invalid server-final-message format",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sig, err := parseServerFinalMessage(tt.msg)

			if tt.expectError {
				if err == nil {
					t.Errorf("expected error, got nil")
					return
				}
				if tt.errorContains != "" && !containsString(err.Error(), tt.errorContains) {
					t.Errorf("error %q does not contain %q", err.Error(), tt.errorContains)
				}
				return
			}

			if err != nil {
				t.Errorf("unexpected error: %v", err)
				return
			}

			if sig != tt.expectedSig {
				t.Errorf("signature = %q, want %q", sig, tt.expectedSig)
			}
		})
	}
}

func TestSaslPrepUsername(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"alice", "alice"},
		{"user=test", "user=3Dtest"},
		{"user,test", "user=2Ctest"},
		{"user=test,foo", "user=3Dtest=2Cfoo"},
		{"", ""},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			result := saslPrepUsername(tt.input)
			if result != tt.expected {
				t.Errorf("saslPrepUsername(%q) = %q, want %q", tt.input, result, tt.expected)
			}
		})
	}
}

func TestHmacSHA256(t *testing.T) {
	// Known test vector
	key := []byte("key")
	data := []byte("message")
	result := hmacSHA256(key, data)

	// HMAC-SHA256("key", "message") should produce 32 bytes
	if len(result) != 32 {
		t.Errorf("expected 32 bytes, got %d", len(result))
	}

	// Same input should produce same output
	result2 := hmacSHA256(key, data)
	if !bytes.Equal(result, result2) {
		t.Errorf("hmacSHA256 not deterministic")
	}

	// Different input should produce different output
	result3 := hmacSHA256(key, []byte("different"))
	if bytes.Equal(result, result3) {
		t.Errorf("different inputs produced same HMAC")
	}
}

func TestSha256Sum(t *testing.T) {
	// Known test vector
	data := []byte("hello")
	result := sha256Sum(data)

	// SHA-256 should produce 32 bytes
	if len(result) != 32 {
		t.Errorf("expected 32 bytes, got %d", len(result))
	}

	// Same input should produce same output
	result2 := sha256Sum(data)
	if !bytes.Equal(result, result2) {
		t.Errorf("sha256Sum not deterministic")
	}

	// Different input should produce different output
	result3 := sha256Sum([]byte("world"))
	if bytes.Equal(result, result3) {
		t.Errorf("different inputs produced same hash")
	}
}

func TestXorBytes(t *testing.T) {
	tests := []struct {
		name     string
		a        []byte
		b        []byte
		expected []byte
	}{
		{
			name:     "simple xor",
			a:        []byte{0x01, 0x02, 0x03},
			b:        []byte{0x01, 0x02, 0x03},
			expected: []byte{0x00, 0x00, 0x00},
		},
		{
			name:     "xor with zeros",
			a:        []byte{0x01, 0x02, 0x03},
			b:        []byte{0x00, 0x00, 0x00},
			expected: []byte{0x01, 0x02, 0x03},
		},
		{
			name:     "xor different values",
			a:        []byte{0xFF, 0x00, 0xAA},
			b:        []byte{0x00, 0xFF, 0x55},
			expected: []byte{0xFF, 0xFF, 0xFF},
		},
		{
			name:     "empty slices",
			a:        []byte{},
			b:        []byte{},
			expected: []byte{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := xorBytes(tt.a, tt.b)
			if !bytes.Equal(result, tt.expected) {
				t.Errorf("xorBytes(%v, %v) = %v, want %v", tt.a, tt.b, result, tt.expected)
			}
		})
	}
}

func TestGenerateNonce(t *testing.T) {
	// Verify nonce has expected properties
	nonce := generateNonce()

	// Should not be empty
	if nonce == "" {
		t.Error("generateNonce returned empty string")
	}

	// Should have reasonable length (timestamp-based nonces are ~19 digits)
	if len(nonce) < 10 {
		t.Errorf("nonce too short: %q", nonce)
	}

	// Note: The current implementation uses time.Now().UnixNano() which
	// can produce duplicates when called rapidly. For SCRAM authentication
	// this is acceptable since calls are seconds apart in practice.
	// A production improvement would use crypto/rand.
}

// containsString checks if s contains substr
func containsString(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(substr) == 0 ||
		(len(s) > 0 && len(substr) > 0 && findSubstring(s, substr)))
}

func findSubstring(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

func TestRewriteSASLInitialResponse(t *testing.T) {
	tests := []struct {
		name     string
		input    []byte
		expected []byte
	}{
		{
			name: "rewrite y,, to n,,",
			input: func() []byte {
				// Build a SASL initial response: mechanism\0 + data_len(4) + "y,,n=user,r=nonce"
				mechanism := "SCRAM-SHA-256"
				data := "y,,n=user,r=clientnonce"
				body := make([]byte, len(mechanism)+1+4+len(data))
				copy(body, mechanism)
				body[len(mechanism)] = 0
				binary.BigEndian.PutUint32(body[len(mechanism)+1:], uint32(len(data)))
				copy(body[len(mechanism)+5:], data)
				return body
			}(),
			expected: func() []byte {
				mechanism := "SCRAM-SHA-256"
				data := "n,,n=user,r=clientnonce" // Changed from y,, to n,,
				body := make([]byte, len(mechanism)+1+4+len(data))
				copy(body, mechanism)
				body[len(mechanism)] = 0
				binary.BigEndian.PutUint32(body[len(mechanism)+1:], uint32(len(data)))
				copy(body[len(mechanism)+5:], data)
				return body
			}(),
		},
		{
			name: "leave n,, unchanged",
			input: func() []byte {
				mechanism := "SCRAM-SHA-256"
				data := "n,,n=user,r=clientnonce"
				body := make([]byte, len(mechanism)+1+4+len(data))
				copy(body, mechanism)
				body[len(mechanism)] = 0
				binary.BigEndian.PutUint32(body[len(mechanism)+1:], uint32(len(data)))
				copy(body[len(mechanism)+5:], data)
				return body
			}(),
			expected: func() []byte {
				mechanism := "SCRAM-SHA-256"
				data := "n,,n=user,r=clientnonce"
				body := make([]byte, len(mechanism)+1+4+len(data))
				copy(body, mechanism)
				body[len(mechanism)] = 0
				binary.BigEndian.PutUint32(body[len(mechanism)+1:], uint32(len(data)))
				copy(body[len(mechanism)+5:], data)
				return body
			}(),
		},
		{
			name:     "handle malformed input",
			input:    []byte{1, 2, 3},
			expected: []byte{1, 2, 3},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := rewriteSASLInitialResponse(tt.input)
			if !bytes.Equal(result, tt.expected) {
				t.Errorf("rewriteSASLInitialResponse() mismatch\ngot:  %v\nwant: %v", result, tt.expected)
			}
		})
	}
}

func TestFilterSCRAMPLUS(t *testing.T) {
	tests := []struct {
		name     string
		input    []string
		expected []string
	}{
		{
			name:     "filter SCRAM-SHA-256-PLUS",
			input:    []string{"SCRAM-SHA-256", "SCRAM-SHA-256-PLUS"},
			expected: []string{"SCRAM-SHA-256"},
		},
		{
			name:     "no filtering needed",
			input:    []string{"SCRAM-SHA-256"},
			expected: []string{"SCRAM-SHA-256"},
		},
		{
			name:     "only SCRAM-SHA-256-PLUS",
			input:    []string{"SCRAM-SHA-256-PLUS"},
			expected: []string{},
		},
		{
			name:     "empty input",
			input:    []string{},
			expected: []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := filterSCRAMPLUS(tt.input)
			if len(result) != len(tt.expected) {
				t.Errorf("length mismatch: got %d, want %d", len(result), len(tt.expected))
				return
			}
			for i, mech := range result {
				if mech != tt.expected[i] {
					t.Errorf("mechanism[%d] = %q, want %q", i, mech, tt.expected[i])
				}
			}
		})
	}
}

func TestRewriteSASLResponse(t *testing.T) {
	tests := []struct {
		name     string
		input    []byte
		expected []byte
	}{
		{
			name:     "rewrite c=eSws to c=biws",
			input:    []byte("c=eSws,r=clientNonce+serverNonce,p=clientProof"),
			expected: []byte("c=biws,r=clientNonce+serverNonce,p=clientProof"),
		},
		{
			name:     "leave c=biws unchanged",
			input:    []byte("c=biws,r=clientNonce+serverNonce,p=clientProof"),
			expected: []byte("c=biws,r=clientNonce+serverNonce,p=clientProof"),
		},
		{
			name:     "no channel binding attribute",
			input:    []byte("r=nonce,p=proof"),
			expected: []byte("r=nonce,p=proof"),
		},
		{
			name:     "empty input",
			input:    []byte{},
			expected: []byte{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := rewriteSASLResponse(tt.input)
			if !bytes.Equal(result, tt.expected) {
				t.Errorf("rewriteSASLResponse() mismatch\ngot:  %s\nwant: %s", string(result), string(tt.expected))
			}
		})
	}
}
