package masking

import (
	"fmt"
	"strings"
)

// GenerateMaskExpression generates a PostgreSQL expression to mask a column value.
// The columnExpr can be a simple column name or a complex expression.
func GenerateMaskExpression(columnExpr string, maskType MaskType, params map[string]any) string {
	switch maskType {
	case MaskFull:
		return "'***'"

	case MaskLastNChars:
		n := revealParam(params, "n", 3)
		// CONCAT('***', RIGHT(column, n)) - handles NULL gracefully
		return fmt.Sprintf("CASE WHEN %s IS NULL THEN NULL ELSE CONCAT('***', RIGHT(%s::TEXT, %d)) END",
			columnExpr, columnExpr, n)

	case MaskFirstNChars:
		n := revealParam(params, "n", 3)
		// CONCAT(LEFT(column, n), '***')
		return fmt.Sprintf("CASE WHEN %s IS NULL THEN NULL ELSE CONCAT(LEFT(%s::TEXT, %d), '***') END",
			columnExpr, columnExpr, n)

	case MaskEmail:
		// j***@e***.com format
		// Shows first char of local part, first char of domain, and TLD
		return fmt.Sprintf(`CASE
			WHEN %s IS NULL THEN NULL
			WHEN POSITION('@' IN %s::TEXT) = 0 THEN '***'
			ELSE CONCAT(
				LEFT(SPLIT_PART(%s::TEXT, '@', 1), 1),
				'***@',
				LEFT(SPLIT_PART(%s::TEXT, '@', 2), 1),
				'***.',
				REVERSE(SPLIT_PART(REVERSE(SPLIT_PART(%s::TEXT, '@', 2)), '.', 1))
			)
		END`, columnExpr, columnExpr, columnExpr, columnExpr, columnExpr)

	case MaskPhone:
		showLast := revealParam(params, "show_last", 4)
		// Show only last N digits, mask the rest with *
		return fmt.Sprintf(`CASE
			WHEN %s IS NULL THEN NULL
			ELSE CONCAT(
				REPEAT('*', GREATEST(0, LENGTH(REGEXP_REPLACE(%s::TEXT, '[^0-9]', '', 'g')) - %d)),
				RIGHT(REGEXP_REPLACE(%s::TEXT, '[^0-9]', '', 'g'), %d)
			)
		END`, columnExpr, columnExpr, showLast, columnExpr, showLast)

	case MaskHash:
		// MD5 hash truncated to 8 chars for readability
		return fmt.Sprintf("CASE WHEN %s IS NULL THEN NULL ELSE LEFT(MD5(%s::TEXT), 8) END",
			columnExpr, columnExpr)

	default:
		// Unknown mask type - full mask as fallback
		return "'***'"
	}
}

// GenerateMaskExpressionWithAlias generates the mask expression with an AS clause
func GenerateMaskExpressionWithAlias(columnExpr, alias string, maskType MaskType, params map[string]any) string {
	expr := GenerateMaskExpression(columnExpr, maskType, params)
	if alias != "" {
		return fmt.Sprintf("%s AS %s", expr, quoteIdentifier(alias))
	}
	return expr
}

// Bounds on how many characters a partial mask may reveal. RIGHT(x, -n) and
// LEFT(x, -n) return all but n characters, and a large n returns the whole
// value, so an unchecked parameter turns a partial mask into no mask.
const (
	minRevealChars = 1
	maxRevealChars = 4
)

// revealParam returns the number of characters a partial mask reveals,
// clamped to [minRevealChars, maxRevealChars]. Values come from the masking
// YAML, the inference cache and LLM output, so none of them is trusted.
func revealParam(params map[string]any, key string, defaultVal int) int {
	return clampReveal(getIntParam(params, key, defaultVal))
}

func clampReveal(n int) int {
	if n < minRevealChars {
		return minRevealChars
	}
	if n > maxRevealChars {
		return maxRevealChars
	}
	return n
}

// revealParamKeys are the integer parameters each partial mask type reads.
var revealParamKeys = map[MaskType]string{
	MaskLastNChars:  "n",
	MaskFirstNChars: "n",
	MaskPhone:       "show_last",
}

// invalidRevealParam reports why a mask's reveal parameter is out of range,
// or "" when it is absent or valid.
func invalidRevealParam(maskType MaskType, params map[string]any) string {
	key, ok := revealParamKeys[maskType]
	if !ok || params == nil {
		return ""
	}
	v, present := params[key]
	if !present {
		return ""
	}
	n, isInt := intValue(v)
	if !isInt {
		return fmt.Sprintf("%s=%v is not an integer", key, v)
	}
	if n < minRevealChars || n > maxRevealChars {
		return fmt.Sprintf("%s=%d is outside %d..%d", key, n, minRevealChars, maxRevealChars)
	}
	return ""
}

// SanitizeMaskParams returns params reduced to the reveal parameter of
// maskType, clamped into range; every other key is dropped. It is applied to
// mask parameters an LLM chose before they are stored or used.
func SanitizeMaskParams(maskType MaskType, params map[string]any) map[string]any {
	key, ok := revealParamKeys[maskType]
	if !ok || params == nil {
		return nil
	}
	if _, present := params[key]; !present {
		return nil
	}
	def := 3
	if maskType == MaskPhone {
		def = 4
	}
	return map[string]any{key: revealParam(params, key, def)}
}

func intValue(v any) (int, bool) {
	switch val := v.(type) {
	case int:
		return val, true
	case int64:
		return int(val), true
	case float64:
		if val != float64(int64(val)) {
			return 0, false
		}
		return int(val), true
	}
	return 0, false
}

// getIntParam safely extracts an int parameter with a default value
func getIntParam(params map[string]any, key string, defaultVal int) int {
	if params == nil {
		return defaultVal
	}
	if v, ok := params[key]; ok {
		switch val := v.(type) {
		case int:
			return val
		case float64:
			return int(val)
		case int64:
			return int(val)
		}
	}
	return defaultVal
}

// quoteIdentifier quotes a PostgreSQL identifier when it is not a plain
// lowercase identifier or is a reserved keyword. Embedded double quotes are
// doubled, so the result is always exactly one identifier token whatever the
// input contains.
func quoteIdentifier(name string) string {
	if name == "" {
		return name
	}
	plain := true
	for i, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c == '_':
		case c >= '0' && c <= '9':
			if i == 0 {
				plain = false
			}
		default:
			plain = false
		}
	}
	if plain && !reservedKeywords[name] {
		return name
	}
	return quoteIdentifierAlways(name)
}

// quoteIdentifierAlways wraps name in double quotes, doubling embedded ones.
func quoteIdentifierAlways(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

// reservedKeywords are PostgreSQL keywords that cannot be used as a bare
// identifier in every position (reserved, and reserved-but-function/type).
var reservedKeywords = map[string]bool{
	"all": true, "analyse": true, "analyze": true, "and": true, "any": true,
	"array": true, "as": true, "asc": true, "asymmetric": true, "both": true,
	"case": true, "cast": true, "check": true, "collate": true, "column": true,
	"constraint": true, "create": true, "current_catalog": true,
	"current_date": true, "current_role": true, "current_time": true,
	"current_timestamp": true, "current_user": true, "default": true,
	"deferrable": true, "desc": true, "distinct": true, "do": true,
	"else": true, "end": true, "except": true, "false": true, "fetch": true,
	"for": true, "foreign": true, "from": true, "grant": true, "group": true,
	"having": true, "in": true, "initially": true, "intersect": true,
	"into": true, "lateral": true, "leading": true, "limit": true,
	"localtime": true, "localtimestamp": true, "not": true, "null": true,
	"offset": true, "on": true, "only": true, "or": true, "order": true,
	"placing": true, "primary": true, "references": true, "returning": true,
	"select": true, "session_user": true, "some": true, "symmetric": true,
	"system_user": true, "table": true, "then": true, "to": true,
	"trailing": true, "true": true, "union": true, "unique": true,
	"user": true, "using": true, "variadic": true, "when": true,
	"where": true, "window": true, "with": true,
	"authorization": true, "binary": true, "collation": true,
	"concurrently": true, "cross": true, "current_schema": true,
	"freeze": true, "full": true, "ilike": true, "inner": true, "is": true,
	"isnull": true, "join": true, "left": true, "like": true,
	"natural": true, "notnull": true, "outer": true, "overlaps": true,
	"right": true, "similar": true, "tablesample": true, "verbose": true,
}
