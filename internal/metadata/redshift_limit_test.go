package metadata

import (
	"bytes"
	"compress/gzip"
	"context"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

// An oversized (e.g. gzip-bomb) value in Valkey is ignored, not decompressed
// without limit.
func TestLoadFromValkeyBoundsDecompression(t *testing.T) {
	old := maxRedshiftMetadataBytes
	maxRedshiftMetadataBytes = 1 << 20
	defer func() { maxRedshiftMetadataBytes = old }()

	mr := miniredis.RunT(t)
	cl := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer func() { _ = cl.Close() }()

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_, _ = gz.Write(make([]byte, 8<<20))
	_ = gz.Close()
	_ = mr.Set("pgproxy:redshift-metadata:dev", buf.String())

	c := &RedshiftCache{valkeyClient: cl, dbName: "dev"}
	err := c.loadFromValkey(context.Background())
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected size-limit error, got %v", err)
	}
}
