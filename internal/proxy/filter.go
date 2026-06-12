package proxy

import (
	"fmt"
	"log/slog"
	"regexp"
	"strings"
)

// QueryFilter checks if queries match configured filter patterns.
// Queries matching any pattern bypass AI analysis and are allowed through.
type QueryFilter struct {
	patterns []*regexp.Regexp
	enabled  bool
}

// NewQueryFilter creates a filter from pattern strings.
// Returns an error if any pattern is invalid — callers must abort startup on error
// to prevent a misconfigured filter from silently bypassing analysis (IPT-007).
// Returns nil, nil if no patterns are configured.
func NewQueryFilter(patternStrings []string) (*QueryFilter, error) {
	if len(patternStrings) == 0 {
		return nil, nil
	}

	filter := &QueryFilter{
		patterns: make([]*regexp.Regexp, 0, len(patternStrings)),
	}

	for i, pattern := range patternStrings {
		re, err := regexp.Compile(pattern)
		if err != nil {
			return nil, fmt.Errorf("invalid query filter pattern %d %q: %w", i, pattern, err)
		}
		filter.patterns = append(filter.patterns, re)
		slog.Info("query filter pattern loaded", "index", i, "pattern", pattern)
	}

	filter.enabled = true
	return filter, nil
}

// ShouldFilter returns true if the query matches any filter pattern.
// Matched queries should skip analysis and be allowed through.
func (f *QueryFilter) ShouldFilter(query string) bool {
	if f == nil || !f.enabled {
		return false
	}

	// Normalize query for matching (same as shouldSkipAnalysis)
	normalized := strings.ToUpper(strings.TrimSpace(query))

	for _, pattern := range f.patterns {
		if pattern.MatchString(normalized) {
			slog.Debug("query matched filter pattern",
				"pattern", pattern.String(),
				"query_prefix", truncateForLog(query, 100))
			return true
		}
	}

	return false
}

// IsEnabled returns true if the filter has patterns configured.
func (f *QueryFilter) IsEnabled() bool {
	return f != nil && f.enabled
}

// truncateForLog returns the first n characters of a string for logging.
func truncateForLog(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
