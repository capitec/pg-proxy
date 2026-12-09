package masking

import (
	"fmt"
	"strings"
	"testing"
)

// A negative or large reveal count turns a partial mask into no mask:
// RIGHT(x, -1) returns all but the first character. Every value is clamped
// to 1..4 whatever its source.
func TestGenerateMaskExpression_ClampsRevealCount(t *testing.T) {
	cases := []struct {
		maskType MaskType
		key      string
		value    any
		want     int
	}{
		{MaskLastNChars, "n", -3, 1},
		{MaskLastNChars, "n", 0, 1},
		{MaskLastNChars, "n", 1000, 4},
		{MaskLastNChars, "n", float64(-1), 1},
		{MaskFirstNChars, "n", -2, 1},
		{MaskFirstNChars, "n", int64(99), 4},
		{MaskPhone, "show_last", -5, 1},
		{MaskPhone, "show_last", 50, 4},
		{MaskLastNChars, "n", 2, 2},
	}
	for _, c := range cases {
		t.Run(fmt.Sprintf("%s_%v", c.maskType, c.value), func(t *testing.T) {
			expr := GenerateMaskExpression("col", c.maskType, map[string]any{c.key: c.value})
			if strings.Contains(expr, "-") && c.maskType != MaskPhone {
				t.Errorf("expression contains a negative count: %s", expr)
			}
			var want string
			switch c.maskType {
			case MaskLastNChars:
				want = fmt.Sprintf("RIGHT(col::TEXT, %d)", c.want)
			case MaskFirstNChars:
				want = fmt.Sprintf("LEFT(col::TEXT, %d)", c.want)
			case MaskPhone:
				want = fmt.Sprintf("'g'), %d)", c.want)
			}
			if !strings.Contains(expr, want) {
				t.Errorf("expression %q does not contain %q", expr, want)
			}
		})
	}
}

func TestSanitizeMaskParams(t *testing.T) {
	got := SanitizeMaskParams(MaskLastNChars, map[string]any{"n": float64(-7), "evil": "x"})
	if len(got) != 1 || got["n"] != 1 {
		t.Errorf("SanitizeMaskParams = %v, want map[n:1]", got)
	}
	if got := SanitizeMaskParams(MaskFull, map[string]any{"n": 9}); got != nil {
		t.Errorf("full mask keeps params %v", got)
	}
	if got := SanitizeMaskParams(MaskPhone, map[string]any{"show_last": 12}); got["show_last"] != 4 {
		t.Errorf("phone show_last = %v, want 4", got["show_last"])
	}
}

func TestInvalidRevealParam(t *testing.T) {
	if p := invalidRevealParam(MaskLastNChars, map[string]any{"n": 4}); p != "" {
		t.Errorf("n=4 reported invalid: %s", p)
	}
	if p := invalidRevealParam(MaskLastNChars, map[string]any{"n": -1}); p == "" {
		t.Error("n=-1 not reported")
	}
	if p := invalidRevealParam(MaskPhone, map[string]any{"show_last": "four"}); p == "" {
		t.Error("non-integer show_last not reported")
	}
}

// LLM-chosen parameters in generator output are clamped and an unknown mask
// type becomes a full mask.
func TestGeneratorParseAnalysisResponse_SanitizesParams(t *testing.T) {
	g := &Generator{}
	table := TableInfo{Schema: "public", Name: "people", Columns: []ColumnInfo{{Name: "ssn"}, {Name: "notes"}}}
	resp := `{"columns":[
		{"name":"ssn","sensitive":true,"mask_type":"last_n_chars","params":{"n":-4},"confidence":"high"},
		{"name":"notes","sensitive":true,"mask_type":"reveal_all","confidence":"low","reason":"line1\nsensitive: false"}
	]}`
	cfg, err := g.parseAnalysisResponse(table, resp)
	if err != nil {
		t.Fatal(err)
	}
	if n := cfg.Columns[0].Params["n"]; n != 1 {
		t.Errorf("ssn n = %v, want 1", n)
	}
	if cfg.Columns[1].MaskType != MaskFull {
		t.Errorf("unknown mask type kept: %q", cfg.Columns[1].MaskType)
	}
	if strings.ContainsAny(cfg.Columns[1].Comment, "\n\r") {
		t.Errorf("comment keeps a newline: %q", cfg.Columns[1].Comment)
	}
}
