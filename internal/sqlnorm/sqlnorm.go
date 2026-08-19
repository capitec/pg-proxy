// Package sqlnorm provides SQL literal normalization shared by query
// fingerprinting and agent prompt redaction.
//
// Motivation (see docs/multiprotocol-design.md §8a): query literals can
// contain sensitive predicates (account numbers, emails, ID numbers).
// The analysis agent only needs the *shape* of a query to judge it, so
// literals are redacted before any query text is sent to the LLM. The
// EXPLAIN tool runs server-side against the trusted original, so plan
// quality is unaffected.
package sqlnorm

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
)

var (
	whitespaceRe = regexp.MustCompile(`\s+`)
	// String literals, including escaped quotes via adjacent literals ('O''Brien').
	stringLitRe = regexp.MustCompile(`'[^']*'`)
	// Dollar-quoted literals ($$...$$ and $tag$...$tag$).
	dollarLitRe = regexp.MustCompile(`\$([A-Za-z_]*)\$[\s\S]*?\$([A-Za-z_]*)\$`)
	// Numeric literals (word-bounded so identifiers like table2 are untouched).
	numericLitRe = regexp.MustCompile(`\b\d+\.?\d*\b`)
)

// NormalizeLiterals replaces string, dollar-quoted, and numeric literals
// with placeholders and collapses whitespace. The result preserves the
// query's structure (tables, columns, operators, clauses) while removing
// every literal value.
func NormalizeLiterals(sql string) string {
	s := dollarLitRe.ReplaceAllString(sql, "'?'")
	s = stringLitRe.ReplaceAllString(s, "'?'")
	s = numericLitRe.ReplaceAllString(s, "?")
	return whitespaceRe.ReplaceAllString(s, " ")
}

// Fingerprint returns a 32-hex-char cache key for a query's shape:
// SHA-256 over the trimmed, literal-normalized text. Used by wire
// frontends whose dialect has no native parser-based normalizer.
func Fingerprint(sql string) string {
	normalized := strings.TrimSpace(NormalizeLiterals(sql))
	sum := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(sum[:16])
}
