package cache

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
)

var integrityTestKey = []byte("0123456789abcdef0123456789abcdef")

func newSignedApprovalCache(t *testing.T, mr *miniredis.Miniredis, prefix string, key []byte) *ValkeyApprovalCache {
	t.Helper()
	vc, err := NewValkeyApprovalCache(context.Background(), ValkeyConfig{
		URL:         "redis://" + mr.Addr(),
		KeyPrefix:   prefix,
		ClusterMode: false,
		HMACKey:     key,
	})
	if err != nil {
		t.Fatalf("NewValkeyApprovalCache: %v", err)
	}
	t.Cleanup(func() { _ = vc.Close() })
	return vc
}

// With VALKEY_HMAC_KEY, approvals round-trip, and a value written to Valkey
// by anything else is a cache miss rather than an approval or an error.
func TestValkeyApprovalCache_SignedValues(t *testing.T) {
	mr := miniredis.RunT(t)
	vc := newSignedApprovalCache(t, mr, "env-a:", integrityTestKey)
	ctx := context.Background()

	approved := &ApprovedQuery{Fingerprint: "good", Status: StatusApproved, Reason: "ok"}
	if err := vc.Set(ctx, "good", approved, time.Hour); err != nil {
		t.Fatal(err)
	}
	got, err := vc.Get(ctx, "good")
	if err != nil || got == nil || got.Status != StatusApproved {
		t.Fatalf("Get(good) = %+v, %v", got, err)
	}

	// Forged approval for a query that was never analysed.
	_ = mr.Set("env-a:approval:evil", `{"fingerprint":"evil","status":"approved"}`)
	// A genuine signed approval copied onto another fingerprint's key.
	signed, _ := mr.Get("env-a:approval:good")
	_ = mr.Set("env-a:approval:copied", signed)
	// Garbage that is not JSON at all, signed correctly.
	_ = mr.Set("env-a:approval:garbage", string(vc.Store().Seal("env-a:approval:garbage", []byte("not json"))))

	for _, fp := range []string{"evil", "copied", "garbage"} {
		got, err := vc.Get(ctx, fp)
		if err != nil {
			t.Errorf("Get(%s) error = %v; want a miss, never an error", fp, err)
		}
		if got != nil {
			t.Errorf("Get(%s) = %+v; want a miss", fp, got)
		}
	}
}

// Two proxies with different prefixes on one Valkey never see each other's
// approvals, even for the same fingerprint.
func TestValkeyApprovalCache_PrefixIsolation(t *testing.T) {
	mr := miniredis.RunT(t)
	dev := newSignedApprovalCache(t, mr, "pgproxy:dev-db:5432:", nil)
	prod := newSignedApprovalCache(t, mr, "pgproxy:prod-db:5432:", nil)
	ctx := context.Background()

	if err := dev.Set(ctx, "fp", &ApprovedQuery{Fingerprint: "fp", Status: StatusApproved}, time.Hour); err != nil {
		t.Fatal(err)
	}
	if got, err := prod.Get(ctx, "fp"); err != nil || got != nil {
		t.Fatalf("prod saw dev's approval: %+v, %v", got, err)
	}
	if !mr.Exists("pgproxy:dev-db:5432:approval:fp") {
		t.Errorf("dev approval not stored under its prefix; keys: %v", mr.Keys())
	}
	if mr.Exists("pgproxy:prod-db:5432:approval:fp") {
		t.Error("prod has an approval it never wrote")
	}
}

// A value over VALKEY_MAX_VALUE_BYTES is a miss.
func TestValkeyApprovalCache_OversizedValueIsMiss(t *testing.T) {
	mr := miniredis.RunT(t)
	vc, err := NewValkeyApprovalCache(context.Background(), ValkeyConfig{
		URL:           "redis://" + mr.Addr(),
		KeyPrefix:     "t:",
		MaxValueBytes: 1024,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = vc.Close() }()

	_ = mr.Set("t:approval:big", `{"status":"approved","reason":"`+strings.Repeat("x", 2048)+`"}`)
	got, err := vc.Get(context.Background(), "big")
	if err != nil || got != nil {
		t.Fatalf("Get(big) = %+v, %v; want a miss", got, err)
	}
}
