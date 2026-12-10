// Package redact removes literal values from SQL and SQL-derived text (EXPLAIN
// output, catalog expressions, LLM explanations) before it leaves the proxy:
// to the LLM, to the audit trail, or to logs.
package redact

import (
	"fmt"
	"sort"
	"strings"

	pg_query "github.com/pganalyze/pg_query_go/v6"
)

// Placeholder replaces a redacted string literal.
const Placeholder = "'?'"

// NormalizeQuery returns query with every constant replaced by a $n
// placeholder (pg_query.Normalize). An error means the query could not be
// parsed; callers must then send nothing rather than the raw text.
func NormalizeQuery(query string) (string, error) {
	n, err := pg_query.Normalize(query)
	if err != nil {
		return "", fmt.Errorf("normalize query: %w", err)
	}
	return n, nil
}

// SQLOrDrop normalizes s when it parses as SQL and otherwise redacts the
// literals it can recognise in it. It is meant for SQL written by an LLM
// (a suggested fix), which may or may not parse.
func SQLOrDrop(s string) string {
	if strings.TrimSpace(s) == "" {
		return s
	}
	if n, err := pg_query.Normalize(s); err == nil {
		return n
	}
	return Literals(s)
}

// planKeys are EXPLAIN annotations whose numeric values are planner
// estimates, not constants from the query. Their numbers are kept.
var planKeys = map[string]bool{
	"cost": true, "rows": true, "width": true, "loops": true, "time": true,
	"buckets": true, "batches": true, "memory": true, "workers": true,
}

// numberKeepWords are words after which a number is a plan node label
// (SubPlan 1, InitPlan 2), not a constant.
var numberKeepWords = map[string]bool{"subplan": true, "initplan": true, "cte": true}

// Literals replaces the literal values in SQL-like text: quoted strings
// ('...', E'...', $$...$$, $tag$...$tag$) become '?', and standalone numbers
// become ?. $n parameters, digits inside identifiers and EXPLAIN estimates
// (cost=, rows=, width=, ...) are kept. It does not need the text to parse,
// so it also works on prose, JSON and plan output. Double quotes get no
// special treatment: in prose or JSON they enclose literals as often as
// identifiers, so a number in a quoted identifier is redacted too.
func Literals(s string) string {
	var out strings.Builder
	out.Grow(len(s))
	i := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == '\'':
			out.WriteString(Placeholder)
			i = skipQuoted(s, i, '\'')
		case c == '$':
			if end, ok := dollarQuoteEnd(s, i); ok {
				out.WriteString(Placeholder)
				i = end
				continue
			}
			// $n parameter or a lone '$': copy it and any digits after it.
			j := i + 1
			for j < len(s) && isDigit(s[j]) {
				j++
			}
			out.WriteString(s[i:j])
			i = j
		case isDigit(c) && numberStart(s, i):
			j := scanNumber(s, i)
			if keepNumber(s, i) {
				out.WriteString(s[i:j])
			} else {
				out.WriteByte('?')
			}
			i = j
		default:
			out.WriteByte(c)
			i++
		}
	}
	return out.String()
}

// skipQuoted returns the index just past the quoted run starting at s[i],
// treating a doubled quote as an escaped one. An unterminated quote runs to
// the end of s.
func skipQuoted(s string, i int, q byte) int {
	j := i + 1
	for j < len(s) {
		if s[j] == '\\' && q == '\'' && j+1 < len(s) {
			j += 2
			continue
		}
		if s[j] == q {
			if j+1 < len(s) && s[j+1] == q {
				j += 2
				continue
			}
			return j + 1
		}
		j++
	}
	return len(s)
}

// dollarQuoteEnd recognises $tag$...$tag$ at s[i] and returns the index past
// it. An unterminated dollar quote runs to the end of s.
func dollarQuoteEnd(s string, i int) (int, bool) {
	j := i + 1
	for j < len(s) && (isIdentChar(s[j]) && (j != i+1 || !isDigit(s[j]))) {
		j++
	}
	if j >= len(s) || s[j] != '$' {
		return 0, false
	}
	tag := s[i : j+1]
	if end := strings.Index(s[j+1:], tag); end >= 0 {
		return j + 1 + end + len(tag), true
	}
	return len(s), true
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isIdentChar(c byte) bool {
	return c == '_' || isDigit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80
}

// numberStart reports whether the digit at s[i] begins a number token rather
// than continuing an identifier (t1, col_2) or a number already copied.
func numberStart(s string, i int) bool {
	if i == 0 {
		return true
	}
	p := s[i-1]
	return !isIdentChar(p) && p != '.' && p != '$'
}

func scanNumber(s string, i int) int {
	j := i
	for j < len(s) && isDigit(s[j]) {
		j++
	}
	if j+1 < len(s) && s[j] == '.' && isDigit(s[j+1]) {
		j++
		for j < len(s) && isDigit(s[j]) {
			j++
		}
	}
	if j < len(s) && (s[j] == 'e' || s[j] == 'E') {
		k := j + 1
		if k < len(s) && (s[k] == '+' || s[k] == '-') {
			k++
		}
		if k < len(s) && isDigit(s[k]) {
			for k < len(s) && isDigit(s[k]) {
				k++
			}
			j = k
		}
	}
	return j
}

// keepNumber reports whether the number at s[i] is a planner estimate
// (key=number) or a plan node label (SubPlan 1).
func keepNumber(s string, i int) bool {
	j := i
	if j > 0 && s[j-1] == '=' {
		return planKeys[strings.ToLower(wordBefore(s, j-1))]
	}
	if j > 0 && s[j-1] == ' ' {
		return numberKeepWords[strings.ToLower(wordBefore(s, j-1))]
	}
	return false
}

func wordBefore(s string, end int) string {
	k := end
	for k > 0 && isIdentChar(s[k-1]) {
		k--
	}
	return s[k:end]
}

// minValueLen is the shortest query value Values replaces: shorter strings
// ("a", "ok") are too likely to occur in prose by chance.
const minValueLen = 3

// QueryValues returns the string constants written in query, without their
// quotes, of at least minValueLen characters. They are what an LLM that saw
// the raw query may echo without quoting (an e-mail address in its prose),
// which Literals cannot recognise. A query that does not scan has none.
func QueryValues(query string) []string {
	res, err := pg_query.Scan(query)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, tok := range res.Tokens {
		if tok.Token != pg_query.Token_SCONST && tok.Token != pg_query.Token_USCONST {
			continue
		}
		start, end := int(tok.Start), int(tok.End)
		if start < 0 || end > len(query) || start >= end {
			continue
		}
		v := unquoteConst(query[start:end])
		if len(v) >= minValueLen && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// unquoteConst strips the quoting of a string constant token: '...',
// E'...', U&'...', B'...', X'...' and $tag$...$tag$.
func unquoteConst(t string) string {
	if strings.HasPrefix(t, "$") {
		if i := strings.IndexByte(t[1:], '$'); i >= 0 {
			tag := t[:i+2]
			if len(t) >= 2*len(tag) && strings.HasSuffix(t, tag) {
				return t[len(tag) : len(t)-len(tag)]
			}
		}
		return t
	}
	if i := strings.IndexByte(t, '\''); i >= 0 && len(t) >= i+2 && strings.HasSuffix(t, "'") {
		return strings.ReplaceAll(t[i+1:len(t)-1], "''", "'")
	}
	return t
}

// Values replaces every occurrence of each value in s with ?, longest
// value first.
func Values(s string, values []string) string {
	if len(values) == 0 || s == "" {
		return s
	}
	sorted := append([]string(nil), values...)
	sort.Slice(sorted, func(i, j int) bool { return len(sorted[i]) > len(sorted[j]) })
	pairs := make([]string, 0, 2*len(sorted))
	for _, v := range sorted {
		pairs = append(pairs, v, "?")
	}
	return strings.NewReplacer(pairs...).Replace(s)
}
