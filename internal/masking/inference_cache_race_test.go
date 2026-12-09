package masking

import (
	"context"
	"fmt"
	"sync"
	"testing"
)

// The in-memory inference cache was a plain map; concurrent use crashed the
// process with "fatal error: concurrent map writes" (CODE-REVIEW Part 2, C3).
func TestMemoryInferenceCacheConcurrentUse(t *testing.T) {
	ctx := context.Background()
	c := NewMemoryInferenceCache()
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				tbl := fmt.Sprintf("t%d", i%50)
				_ = c.Set(ctx, "db", "public", tbl, fmt.Sprintf("%064d", g), &InferredTableMasking{}, 0)
				_, _ = c.Get(ctx, "db", "public", tbl, fmt.Sprintf("%064d", g+1))
				if i%500 == 0 {
					_ = c.FlushDatabase(ctx, "db")
				}
			}
		}(g)
	}
	wg.Wait()
}
