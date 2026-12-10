package vstore

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"strings"
	"testing"
	"time"
)

var (
	oldKey   = bytes.Repeat([]byte("o"), 32)
	olderKey = bytes.Repeat([]byte("p"), 32)
	otherKey = bytes.Repeat([]byte("x"), 32)
)

// legacySeal builds a signed value the way the code before key rotation
// did, independently of Seal, so a format change that breaks values already
// in Valkey fails here.
func legacySeal(hmacKey []byte, key string, value []byte) []byte {
	m := hmac.New(sha256.New, hmacKey)
	m.Write([]byte("pgproxy-valkey-value-v1\x00"))
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(key)))
	m.Write(n[:])
	m.Write([]byte(key))
	m.Write(value)
	return append(append([]byte("pgpxs1:"), m.Sum(nil)...), value...)
}

func TestSealFormatUnchanged(t *testing.T) {
	s := New(nil, Options{HMACKey: testKey, PreviousHMACKeys: [][]byte{oldKey}})
	got := s.Seal("pgproxy:k", []byte(`{"a":1}`))
	want := legacySeal(testKey, "pgproxy:k", []byte(`{"a":1}`))
	if !bytes.Equal(got, want) {
		t.Fatal("Seal output differs from the pre-rotation format")
	}
	if v, ok := s.Open("pgproxy:k", want); !ok || string(v) != `{"a":1}` {
		t.Fatalf("pre-rotation value did not verify: ok=%v v=%q", ok, v)
	}
}

func TestRotationReadsPreviousKeyValues(t *testing.T) {
	ctx := context.Background()
	s, mr := newStore(t, Options{HMACKey: testKey, PreviousHMACKeys: [][]byte{oldKey, olderKey}})
	if s.PreviousKeyCount() != 2 {
		t.Fatalf("PreviousKeyCount() = %d, want 2", s.PreviousKeyCount())
	}
	for name, k := range map[string][]byte{"old": oldKey, "older": olderKey} {
		key := s.Key("approval:" + name)
		if err := mr.Set(key, string(legacySeal(k, key, []byte("v-"+name)))); err != nil {
			t.Fatal(err)
		}
		v, found, err := s.Get(ctx, key)
		if err != nil || !found || string(v) != "v-"+name {
			t.Errorf("%s key: v=%q found=%v err=%v", name, v, found, err)
		}
	}
}

func TestRotationWritesWithCurrentKey(t *testing.T) {
	ctx := context.Background()
	s, mr := newStore(t, Options{HMACKey: testKey, PreviousHMACKeys: [][]byte{oldKey}})
	key := s.Key("approval:new")
	if err := s.Set(ctx, key, []byte("fresh"), time.Minute); err != nil {
		t.Fatal(err)
	}
	stored, _ := mr.Get(key)
	if !bytes.Equal([]byte(stored), legacySeal(testKey, key, []byte("fresh"))) {
		t.Error("value was not signed with the current key")
	}
	if bytes.Equal([]byte(stored), legacySeal(oldKey, key, []byte("fresh"))) {
		t.Error("value was signed with a previous key")
	}
	// A proxy that only has the current key (rotation finished) reads it.
	cur := New(s.Client(), Options{HMACKey: testKey})
	if v, found, err := cur.Get(ctx, key); err != nil || !found || string(v) != "fresh" {
		t.Errorf("current-key-only store: v=%q found=%v err=%v", v, found, err)
	}
}

func TestRotationUnknownKeyIsMiss(t *testing.T) {
	ctx := context.Background()
	logs := captureWarnings(t)
	s, mr := newStore(t, Options{HMACKey: testKey, PreviousHMACKeys: [][]byte{oldKey}})
	key := s.Key("approval:forged")
	if err := mr.Set(key, string(legacySeal(otherKey, key, []byte("forged")))); err != nil {
		t.Fatal(err)
	}
	v, found, err := s.Get(ctx, key)
	if err != nil {
		t.Fatalf("unknown key returned an error: %v", err)
	}
	if found || v != nil {
		t.Errorf("unknown key accepted: v=%q", v)
	}
	if !strings.Contains(logs.String(), "failed integrity check") {
		t.Error("no warning for a value signed with an unknown key")
	}

	// Once the old key is dropped from the previous list, its values are
	// misses too.
	retired := s.Key("approval:retired")
	if err := mr.Set(retired, string(legacySeal(oldKey, retired, []byte("x")))); err != nil {
		t.Fatal(err)
	}
	cur := New(s.Client(), Options{HMACKey: testKey})
	if _, found, err := cur.Get(ctx, retired); found || err != nil {
		t.Errorf("retired key accepted: found=%v err=%v", found, err)
	}
}

func TestPreviousKeysNeedCurrentKey(t *testing.T) {
	// Previous keys alone never turn signing on.
	s := New(nil, Options{PreviousHMACKeys: [][]byte{oldKey}})
	if s.Signed() || s.PreviousKeyCount() != 0 {
		t.Errorf("Signed()=%v PreviousKeyCount()=%d without a current key", s.Signed(), s.PreviousKeyCount())
	}
}

func TestPreviousKeysFilteredAndBounded(t *testing.T) {
	prev := [][]byte{nil, testKey} // empty and duplicate-of-current are skipped
	for i := 0; i < MaxPreviousHMACKeys+3; i++ {
		prev = append(prev, bytes.Repeat([]byte{byte('a' + i)}, 32))
	}
	s := New(nil, Options{HMACKey: testKey, PreviousHMACKeys: prev})
	if s.PreviousKeyCount() != MaxPreviousHMACKeys {
		t.Errorf("PreviousKeyCount() = %d, want %d", s.PreviousKeyCount(), MaxPreviousHMACKeys)
	}
	// The option slice is copied: mutating it later changes nothing.
	k := bytes.Repeat([]byte("q"), 32)
	s2 := New(nil, Options{HMACKey: testKey, PreviousHMACKeys: [][]byte{k}})
	sealed := legacySeal(bytes.Clone(k), "pgproxy:k", []byte("v"))
	k[0] = 'z'
	if _, ok := s2.Open("pgproxy:k", sealed); !ok {
		t.Error("previous key was not copied")
	}
}
