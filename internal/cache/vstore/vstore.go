// Package vstore reads and writes pgproxy's values in Valkey.
//
// It owns the three properties every cached value shares:
//
//   - Namespace: every key starts with one prefix (VALKEY_KEY_PREFIX), so
//     two environments that share a Valkey cluster never read each other's
//     entries.
//   - Integrity: with an HMAC key (VALKEY_HMAC_KEY), every value is written
//     with an HMAC-SHA256 tag over the full key and the value, and a value
//     whose tag is missing or wrong is a cache miss. The key is part of the
//     tag, so a signed value cannot be copied to another key either.
//     Keys rotate: values are always signed with the current key, and a
//     value signed with one of the previous keys (VALKEY_HMAC_PREVIOUS_KEYS)
//     still verifies, so a rotation does not empty the cache. The stored
//     format carries no key identifier, so values written before rotation
//     support existed verify unchanged.
//   - Size: a read returns at most MaxValueBytes; a larger value is a miss.
//
// A value that fails any of these checks is never an error: the caller
// treats it as a miss and loads the data live, as it would for an absent
// key. Errors are returned only for Valkey itself failing, and callers
// already fall back on those.
package vstore

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"log/slog"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	// DefaultPrefix is the key prefix used when none is configured.
	DefaultPrefix = "pgproxy:"

	// DefaultMaxValueBytes caps the size of a value read from Valkey.
	DefaultMaxValueBytes int64 = 64 << 20

	// MinHMACKeyBytes is the shortest HMAC key accepted.
	MinHMACKeyBytes = 32

	// MaxPreviousHMACKeys bounds how many previous keys a read tries, so a
	// value that fails verification costs a bounded number of HMACs.
	MaxPreviousHMACKeys = 8

	// signedMagic starts every signed value. JSON values start with '{',
	// '[' or 'n', and gzip with 0x1f 0x8b, so it cannot be mistaken for an
	// unsigned value.
	signedMagic = "pgpxs1:"
	macLen      = sha256.Size
	headerLen   = len(signedMagic) + macLen

	// macDomain separates these tags from any other use of the same key.
	macDomain = "pgproxy-valkey-value-v1\x00"

	warnInterval = time.Minute
)

// Options configures a Store.
type Options struct {
	// Prefix starts every key. Empty means DefaultPrefix.
	Prefix string
	// HMACKey signs and verifies values. Empty disables signing: values
	// are written as they are and trusted on read.
	HMACKey []byte
	// PreviousHMACKeys are keys that values may still be signed with from
	// before a rotation. They verify values on read and never sign. They
	// are ignored when HMACKey is empty, and at most MaxPreviousHMACKeys
	// are used.
	PreviousHMACKeys [][]byte
	// MaxValueBytes caps the size of a value read. Zero or negative means
	// DefaultMaxValueBytes.
	MaxValueBytes int64
}

// Store wraps a Valkey client with pgproxy's key namespace, value signing
// and read size cap. It is safe for concurrent use.
type Store struct {
	client   redis.UniversalClient
	prefix   string
	hmacKey  []byte
	prevKeys [][]byte
	maxBytes int64

	warnMu         sync.Mutex
	lastWarn       time.Time
	suppressedWarn int
	now            func() time.Time
}

// New returns a Store over client.
func New(client redis.UniversalClient, opts Options) *Store {
	prefix := opts.Prefix
	if prefix == "" {
		prefix = DefaultPrefix
	}
	maxBytes := opts.MaxValueBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxValueBytes
	}
	var key []byte
	var prev [][]byte
	if len(opts.HMACKey) > 0 {
		key = append([]byte(nil), opts.HMACKey...)
		for _, k := range opts.PreviousHMACKeys {
			if len(prev) == MaxPreviousHMACKeys {
				break
			}
			if len(k) == 0 || hmac.Equal(k, key) {
				continue
			}
			prev = append(prev, append([]byte(nil), k...))
		}
	}
	return &Store{
		client:   client,
		prefix:   prefix,
		hmacKey:  key,
		prevKeys: prev,
		maxBytes: maxBytes,
		now:      time.Now,
	}
}

// Client returns the underlying Valkey client.
func (s *Store) Client() redis.UniversalClient { return s.client }

// Prefix returns the namespace every key starts with.
func (s *Store) Prefix() string { return s.prefix }

// Key returns the full key for name: the prefix followed by name.
func (s *Store) Key(name string) string { return s.prefix + name }

// Signed reports whether values are signed and verified.
func (s *Store) Signed() bool { return len(s.hmacKey) > 0 }

// MaxValueBytes returns the read size cap.
func (s *Store) MaxValueBytes() int64 { return s.maxBytes }

// PreviousKeyCount returns how many previous keys are accepted on read.
func (s *Store) PreviousKeyCount() int { return len(s.prevKeys) }

func mac(hmacKey []byte, key string, value []byte) []byte {
	m := hmac.New(sha256.New, hmacKey)
	m.Write([]byte(macDomain))
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(key)))
	m.Write(n[:])
	m.Write([]byte(key))
	m.Write(value)
	return m.Sum(nil)
}

// Seal returns the bytes to store for value under key: value itself when
// signing is off, otherwise a header carrying the tag followed by value.
func (s *Store) Seal(key string, value []byte) []byte {
	if !s.Signed() {
		return value
	}
	out := make([]byte, 0, headerLen+len(value))
	out = append(out, signedMagic...)
	out = append(out, mac(s.hmacKey, key, value)...)
	out = append(out, value...)
	return out
}

// Open checks stored bytes read from key and returns the value. ok is false
// when the value must be treated as a miss: it is larger than the cap, or
// signing is on and its tag is missing or wrong. Such values are logged at
// Warn, rate-limited.
func (s *Store) Open(key string, stored []byte) (value []byte, ok bool) {
	if int64(len(stored)) > s.maxBytes {
		s.warn("valkey value exceeds VALKEY_MAX_VALUE_BYTES; treating as a cache miss",
			"key", key, "limit_bytes", s.maxBytes)
		return nil, false
	}
	signed := bytes.HasPrefix(stored, []byte(signedMagic))
	if !s.Signed() {
		if signed {
			// Written by a proxy with VALKEY_HMAC_KEY set. It cannot be
			// checked here; it is replaced on the next write.
			slog.Debug("valkey value is signed but VALKEY_HMAC_KEY is not set; treating as a cache miss", "key", key)
			return nil, false
		}
		return stored, true
	}
	if !signed || len(stored) < headerLen {
		s.warn("valkey value has no integrity tag; treating as a cache miss", "key", key)
		return nil, false
	}
	tag := stored[len(signedMagic):headerLen]
	value = stored[headerLen:]
	if !s.verify(key, tag, value) {
		s.warn("valkey value failed integrity check; treating as a cache miss", "key", key)
		return nil, false
	}
	return value, true
}

// verify reports whether tag is the tag of value under key with the current
// key or any previous key. Every comparison is constant-time.
func (s *Store) verify(key string, tag, value []byte) bool {
	if hmac.Equal(tag, mac(s.hmacKey, key, value)) {
		return true
	}
	for _, k := range s.prevKeys {
		if hmac.Equal(tag, mac(k, key, value)) {
			return true
		}
	}
	return false
}

// GetCmd queues a size-bounded read of key on pipe. Pass the result to
// Result. A missing key reads as empty, which Result reports as a miss.
func (s *Store) GetCmd(ctx context.Context, pipe redis.Pipeliner, key string) *redis.StringCmd {
	// GETRANGE's end is inclusive, so this returns at most maxBytes+1
	// bytes: enough to tell an over-size value from one exactly at the cap,
	// without ever transferring the rest of it.
	return pipe.GetRange(ctx, key, 0, s.maxBytes)
}

// Result interprets a command queued by GetCmd. found is false for a missing
// key and for any value Open rejects; err is set only when Valkey failed.
func (s *Store) Result(key string, cmd *redis.StringCmd) (value []byte, found bool, err error) {
	data, err := cmd.Bytes()
	if err == redis.Nil {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if len(data) == 0 {
		// Missing key (GETRANGE returns an empty string), or an empty value,
		// which no writer here produces.
		return nil, false, nil
	}
	value, ok := s.Open(key, data)
	return value, ok, nil
}

// Get reads key. found is false for a missing key and for a value that is
// over the size cap or fails verification; err is set only when Valkey
// failed.
func (s *Store) Get(ctx context.Context, key string) (value []byte, found bool, err error) {
	cmd := s.client.GetRange(ctx, key, 0, s.maxBytes)
	return s.Result(key, cmd)
}

// Set writes value under key, signed when signing is on.
func (s *Store) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	return s.client.Set(ctx, key, s.Seal(key, value), ttl).Err()
}

// warn logs at Warn at most once per warnInterval, reporting how many
// warnings were suppressed since the last one. A writable Valkey could
// otherwise flood the log with one line per lookup.
func (s *Store) warn(msg string, args ...any) {
	s.warnMu.Lock()
	now := s.now()
	if !s.lastWarn.IsZero() && now.Sub(s.lastWarn) < warnInterval {
		s.suppressedWarn++
		s.warnMu.Unlock()
		return
	}
	suppressed := s.suppressedWarn
	s.suppressedWarn = 0
	s.lastWarn = now
	s.warnMu.Unlock()
	if suppressed > 0 {
		args = append(args, "suppressed_since_last_warning", suppressed)
	}
	slog.Warn(msg, args...)
}
