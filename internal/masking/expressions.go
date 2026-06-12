package masking

import (
	"fmt"
)

// GenerateMaskExpression generates a PostgreSQL expression to mask a column value.
// The columnExpr can be a simple column name or a complex expression.
func GenerateMaskExpression(columnExpr string, maskType MaskType, params map[string]any) string {
	switch maskType {
	case MaskFull:
		return "'***'"

	case MaskLastNChars:
		n := getIntParam(params, "n", 3)
		// CONCAT('***', RIGHT(column, n)) - handles NULL gracefully
		return fmt.Sprintf("CASE WHEN %s IS NULL THEN NULL ELSE CONCAT('***', RIGHT(%s::TEXT, %d)) END",
			columnExpr, columnExpr, n)

	case MaskFirstNChars:
		n := getIntParam(params, "n", 3)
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
		showLast := getIntParam(params, "show_last", 4)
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

// quoteIdentifier quotes a PostgreSQL identifier if needed
func quoteIdentifier(name string) string {
	// Simple check - if it's alphanumeric and lowercase, no quotes needed
	for _, c := range name {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return fmt.Sprintf("\"%s\"", name)
		}
	}
	return name
}
