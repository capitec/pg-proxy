package masking

import (
	"strings"
	"unicode"
)

// knownMaskTypes are the mask types GenerateMaskExpression implements.
var knownMaskTypes = map[MaskType]bool{
	MaskFull:        true,
	MaskLastNChars:  true,
	MaskFirstNChars: true,
	MaskEmail:       true,
	MaskPhone:       true,
	MaskHash:        true,
}

// singleLine makes LLM-written text safe to place on one line of a generated
// file or log: control and bidi formatting characters become spaces, so a
// newline cannot start a new YAML key, and the result is cut to maxRunes.
func singleLine(s string, maxRunes int) string {
	var sb strings.Builder
	n := 0
	for _, r := range s {
		if n >= maxRunes {
			break
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			r = ' '
		}
		sb.WriteRune(r)
		n++
	}
	return strings.TrimSpace(sb.String())
}

// catalogName renders a table or column name for an LLM prompt: as one
// quoted identifier when it is not a plain lowercase name, with control and
// formatting characters removed, so a crafted name reads as data and cannot
// open a new line or a code fence in the prompt.
func catalogName(name string) string {
	var sb strings.Builder
	for _, r := range name {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		sb.WriteRune(r)
	}
	cleaned := strings.ReplaceAll(sb.String(), "`", "'")
	return quoteIdentifier(cleaned)
}

// unquoteLLMName undoes catalogName for a name the LLM echoes back, so a
// quoted identifier in its answer matches the catalog name it stands for.
func unquoteLLMName(name string) string {
	return strings.ReplaceAll(name, `"`, "")
}
