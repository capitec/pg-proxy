package metadata

import (
	"strings"
	"testing"
)

// pg_stats most-common-value lists and histograms are samples of stored
// data. The metadata cache never uses them, so it must not fetch them.
func TestColumnStatsQueryDoesNotFetchValueSamples(t *testing.T) {
	for _, col := range []string{"most_common_vals", "most_common_freqs", "histogram_bounds", "most_common_elems"} {
		if strings.Contains(columnStatsQuery, col) {
			t.Errorf("columnStatsQuery selects %s", col)
		}
	}
}
