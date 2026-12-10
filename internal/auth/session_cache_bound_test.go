package auth

import (
	"fmt"
	"testing"
	"time"
)

// Expired session-cache entries were only removed when the same token was
// presented again, and nothing called CleanupExpiredSessions, so every
// token refresh grew the cache for good. They are now swept as it grows,
// and the cache is capped.
func TestSessionCacheIsBounded(t *testing.T) {
	k, err := NewKeycloakAuth(KeycloakConfig{DiscoveryURL: "https://idp.example/.well-known/openid-configuration"})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 50000 {
		k.cacheSession(hashToken(fmt.Sprint("expired", i)), &Session{ExpiresAt: time.Now().Add(-time.Second)})
	}
	if n := k.SessionCacheSize(); n > 2*minSessionSweep {
		t.Fatalf("%d entries after 50000 expired sessions, want at most %d", n, 2*minSessionSweep)
	}

	for i := range maxCachedSessions + 10 {
		k.cacheSession(hashToken(fmt.Sprint("live", i)), &Session{ExpiresAt: time.Now().Add(time.Hour)})
	}
	if n := k.SessionCacheSize(); n > maxCachedSessions {
		t.Fatalf("%d live entries, want at most %d", n, maxCachedSessions)
	}
}
