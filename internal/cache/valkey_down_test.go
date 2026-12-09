package cache

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A Valkey outage on read is an error, not a cache miss. The first read
// fails on the pooled connection the server closed; later reads cannot
// connect at all, and go-redis then reports the error from the pipeline
// only, which Get used to discard.
func TestValkeyApprovalCache_GetFailsWhenValkeyDown(t *testing.T) {
	c, mr := setupTestValkey(t)
	defer func() { _ = c.Close() }()
	mr.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for i := 0; i < 2; i++ {
		got, err := c.Get(ctx, "fp")
		if err == nil || !strings.Contains(err.Error(), "valkey get failed") || got != nil {
			t.Errorf("read %d: got=%v err=%v, want an error", i+1, got, err)
		}
	}
}
