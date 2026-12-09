package vstore

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

var testKey = []byte("0123456789abcdef0123456789abcdef")

func newStore(t *testing.T, opts Options) (*Store, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	return New(client, opts), mr
}

// captureWarnings routes slog to a buffer for the test and returns it.
func captureWarnings(t *testing.T) *syncBuffer {
	t.Helper()
	buf := &syncBuffer{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(old) })
	return buf
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestDefaults(t *testing.T) {
	s := New(nil, Options{})
	if s.Prefix() != DefaultPrefix {
		t.Errorf("Prefix() = %q, want %q", s.Prefix(), DefaultPrefix)
	}
	if s.MaxValueBytes() != DefaultMaxValueBytes {
		t.Errorf("MaxValueBytes() = %d, want %d", s.MaxValueBytes(), DefaultMaxValueBytes)
	}
	if s.Signed() {
		t.Error("Signed() = true without a key")
	}
	if got := s.Key("approval:x"); got != "pgproxy:approval:x" {
		t.Errorf("Key() = %q", got)
	}
}

func TestSignedRoundTrip(t *testing.T) {
	s, mr := newStore(t, Options{Prefix: "env:", HMACKey: testKey})
	ctx := context.Background()
	key := s.Key("approval:abc")

	if err := s.Set(ctx, key, []byte(`{"status":"approved"}`), time.Minute); err != nil {
		t.Fatal(err)
	}
	stored, _ := mr.Get(key)
	if !strings.HasPrefix(stored, signedMagic) {
		t.Fatalf("stored value is not signed: %q", stored)
	}

	got, found, err := s.Get(ctx, key)
	if err != nil || !found || string(got) != `{"status":"approved"}` {
		t.Fatalf("Get() = %q, %v, %v", got, found, err)
	}
}

func TestSignedRejectsTamperedUnsignedAndMovedValues(t *testing.T) {
	s, mr := newStore(t, Options{HMACKey: testKey})
	ctx := context.Background()
	logs := captureWarnings(t)

	key := s.Key("approval:benign")
	if err := s.Set(ctx, key, []byte(`{"status":"approved"}`), 0); err != nil {
		t.Fatal(err)
	}
	signed, _ := mr.Get(key)

	cases := map[string]struct {
		key, value string
	}{
		"unsigned value":        {s.Key("approval:a"), `{"status":"approved"}`},
		"flipped payload":       {key, strings.Replace(signed, "approved", "rejected", 1)},
		"truncated header":      {key, signed[:len(signedMagic)+5]},
		"signed for other key":  {s.Key("approval:malicious"), signed},
		"signed with other key": {key, string(New(nil, Options{HMACKey: bytes.Repeat([]byte("x"), 32)}).Seal(key, []byte(`{}`)))},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_ = mr.Set(tc.key, tc.value)
			got, found, err := s.Get(ctx, tc.key)
			if err != nil {
				t.Fatalf("Get() error = %v; a bad value must be a miss, not an error", err)
			}
			if found || got != nil {
				t.Fatalf("Get() = %q, found; want a miss", got)
			}
		})
	}
	if !strings.Contains(logs.String(), "level=WARN") {
		t.Errorf("expected a Warn log, got %q", logs.String())
	}
}

func TestUnsignedStore(t *testing.T) {
	s, mr := newStore(t, Options{})
	ctx := context.Background()

	if err := s.Set(ctx, "pgproxy:k", []byte("v1"), 0); err != nil {
		t.Fatal(err)
	}
	if raw, _ := mr.Get("pgproxy:k"); raw != "v1" {
		t.Fatalf("unsigned store wrote %q", raw)
	}
	if got, found, err := s.Get(ctx, "pgproxy:k"); err != nil || !found || string(got) != "v1" {
		t.Fatalf("Get() = %q, %v, %v", got, found, err)
	}

	// A value signed by a proxy that has VALKEY_HMAC_KEY cannot be used here.
	signed := New(nil, Options{HMACKey: testKey}).Seal("pgproxy:k", []byte("v1"))
	_ = mr.Set("pgproxy:k", string(signed))
	if _, found, err := s.Get(ctx, "pgproxy:k"); err != nil || found {
		t.Fatalf("signed value in unsigned store: found=%v err=%v", found, err)
	}
}

func TestMissingKeyIsMiss(t *testing.T) {
	s, _ := newStore(t, Options{HMACKey: testKey})
	got, found, err := s.Get(context.Background(), s.Key("absent"))
	if err != nil || found || got != nil {
		t.Fatalf("Get() = %q, %v, %v", got, found, err)
	}
}

func TestMaxValueBytes(t *testing.T) {
	for _, signed := range []bool{false, true} {
		opts := Options{MaxValueBytes: 1024}
		if signed {
			opts.HMACKey = testKey
		}
		s, mr := newStore(t, opts)
		ctx := context.Background()
		logs := captureWarnings(t)

		// A stored value exactly at the cap is read.
		atCap := bytes.Repeat([]byte("a"), 1024-len(s.Seal("k", nil)))
		if err := s.Set(ctx, "k", atCap, 0); err != nil {
			t.Fatal(err)
		}
		if got, found, err := s.Get(ctx, "k"); err != nil || !found || !bytes.Equal(got, atCap) {
			t.Fatalf("signed=%v: value at the cap: found=%v err=%v len=%d", signed, found, err, len(got))
		}

		// One byte over is a miss, not an error.
		if err := s.Set(ctx, "k", append(atCap, 'a'), 0); err != nil {
			t.Fatal(err)
		}
		if _, found, err := s.Get(ctx, "k"); err != nil || found {
			t.Fatalf("signed=%v: value over the cap: found=%v err=%v", signed, found, err)
		}
		if !strings.Contains(logs.String(), "VALKEY_MAX_VALUE_BYTES") {
			t.Errorf("signed=%v: expected a size warning, got %q", signed, logs.String())
		}

		// A much larger value is not transferred in full: GETRANGE stops at
		// the cap.
		_ = mr.Set("big", strings.Repeat("b", 1<<20))
		cmd := s.Client().GetRange(ctx, "big", 0, s.MaxValueBytes())
		if n := len(cmd.Val()); n != 1025 {
			t.Fatalf("bounded read returned %d bytes, want 1025", n)
		}
	}
}

func TestPipelinedRead(t *testing.T) {
	s, _ := newStore(t, Options{HMACKey: testKey})
	ctx := context.Background()
	if err := s.Set(ctx, "k", []byte("v"), time.Minute); err != nil {
		t.Fatal(err)
	}
	pipe := s.Client().Pipeline()
	cmd := s.GetCmd(ctx, pipe, "k")
	missing := s.GetCmd(ctx, pipe, "absent")
	_, _ = pipe.Exec(ctx)
	if got, found, err := s.Result("k", cmd); err != nil || !found || string(got) != "v" {
		t.Fatalf("Result() = %q, %v, %v", got, found, err)
	}
	if _, found, err := s.Result("absent", missing); err != nil || found {
		t.Fatalf("missing key: found=%v err=%v", found, err)
	}
}

func TestValkeyErrorIsReturned(t *testing.T) {
	s, mr := newStore(t, Options{})
	mr.Close()
	if _, _, err := s.Get(context.Background(), "k"); err == nil {
		t.Fatal("expected an error when Valkey is down")
	}
}

func TestWarningsAreRateLimited(t *testing.T) {
	s := New(nil, Options{HMACKey: testKey})
	logs := captureWarnings(t)
	now := time.Unix(1_000_000, 0)
	s.now = func() time.Time { return now }

	for i := 0; i < 100; i++ {
		s.Open("k", []byte("unsigned"))
	}
	if n := strings.Count(logs.String(), "level=WARN"); n != 1 {
		t.Fatalf("got %d warnings in one interval, want 1", n)
	}

	now = now.Add(warnInterval)
	s.Open("k", []byte("unsigned"))
	out := logs.String()
	if n := strings.Count(out, "level=WARN"); n != 2 {
		t.Fatalf("got %d warnings after the interval, want 2", n)
	}
	if !strings.Contains(out, "suppressed_since_last_warning=99") {
		t.Errorf("expected the suppressed count, got %q", out)
	}
}
