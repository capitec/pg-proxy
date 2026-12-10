package proxy

import (
	"encoding/binary"
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5/pgproto3"
)

// A prepared statement whose LIMIT, OFFSET or set-returning function
// arguments are parameters ("SELECT * FROM t LIMIT $1") cannot be judged at
// Parse: the approval would cover every value bound later, LIMIT 10 and
// LIMIT 100000000 alike. Such a statement is analysed at each Bind instead,
// on its text with those parameters replaced by the bound values, so the
// analysis (and the EXPLAIN it runs) sees the real values and the approval
// key separates them like it separates literals.

// Type OIDs of the binary parameter formats decoded here.
const (
	int8OID = 20
	int2OID = 21
	int4OID = 23
)

// boundStatement is a prepared statement analysed at Bind.
type boundStatement struct {
	query     string
	paramOIDs []uint32
	params    []keyParam
}

// boundAnalysisText returns st's query with each key parameter replaced by
// the value bind carries for it. A LIMIT or OFFSET value is rounded up to a
// power of ten (37 is analysed as 100), so paging through OFFSET values does
// not need one analysis per page: a larger value is never cheaper, so the
// approval of the rounded value covers the smaller one.
//
// cacheable is false when a LIMIT or OFFSET value could not be read (an
// unknown binary format, text that is not an integer): it is left as $n, and
// the caller analyses without the cache, which would otherwise hold a verdict
// made without the value. Function arguments that are not integers (arrays,
// timestamps) are also left as $n but stay cacheable: keying by such values
// would analyse nearly every execution, and they are approved as they were
// at Parse before.
func boundAnalysisText(st *boundStatement, bind *pgproto3.Bind) (text string, cacheable bool) {
	params := append([]keyParam(nil), st.params...)
	// Replace from the end so earlier locations stay valid.
	sort.Slice(params, func(i, j int) bool { return params[i].location > params[j].location })
	text, cacheable = st.query, true
	for _, p := range params {
		ref := "$" + strconv.Itoa(p.number)
		end := p.location + len(ref)
		if p.location < 0 || end > len(text) || text[p.location:end] != ref ||
			(end < len(text) && text[end] >= '0' && text[end] <= '9') {
			cacheable = false
			continue
		}
		lit, ok := boundLiteral(p, st.paramOIDs, bind)
		if !ok {
			if p.rowCount {
				cacheable = false
			}
			continue
		}
		text = text[:p.location] + lit + text[end:]
	}
	return text, cacheable
}

// boundLiteral renders the value bound to p as SQL: an integer, or NULL.
// Only digits and NULL are ever written into the text, which the analysis
// passes to EXPLAIN.
func boundLiteral(p keyParam, oids []uint32, bind *pgproto3.Bind) (string, bool) {
	i := p.number - 1
	if i < 0 || i >= len(bind.Parameters) {
		return "", false
	}
	v := bind.Parameters[i]
	if v == nil {
		return "NULL", true
	}
	var format int16
	switch {
	case len(bind.ParameterFormatCodes) == 1:
		format = bind.ParameterFormatCodes[0]
	case i < len(bind.ParameterFormatCodes):
		format = bind.ParameterFormatCodes[i]
	case len(bind.ParameterFormatCodes) > 1:
		return "", false // malformed Bind; Postgres rejects it
	}
	var oid uint32
	if i < len(oids) {
		oid = oids[i]
	}
	var n int64
	switch format {
	case 0:
		var err error
		if n, err = strconv.ParseInt(strings.TrimSpace(string(v)), 10, 64); err != nil {
			return "", false
		}
	case 1:
		var ok bool
		if n, ok = binaryInt(v, oid, p.rowCount); !ok {
			return "", false
		}
	default:
		return "", false
	}
	if p.rowCount {
		n = roundUpPow10(n)
	}
	return strconv.FormatInt(n, 10), true
}

// binaryInt decodes a binary int2, int4 or int8. With no type given at
// Parse (OID 0), Postgres infers one; for a LIMIT or OFFSET that is an
// integer type, whose width is the value's length.
func binaryInt(v []byte, oid uint32, rowCount bool) (int64, bool) {
	switch {
	case oid == int2OID && len(v) == 2, oid == 0 && rowCount && len(v) == 2:
		return int64(int16(binary.BigEndian.Uint16(v))), true //nolint:gosec // G115: deliberate two's-complement reading of a wire int2
	case oid == int4OID && len(v) == 4, oid == 0 && rowCount && len(v) == 4:
		return int64(int32(binary.BigEndian.Uint32(v))), true //nolint:gosec // G115: deliberate two's-complement reading of a wire int4
	case oid == int8OID && len(v) == 8, oid == 0 && rowCount && len(v) == 8:
		return int64(binary.BigEndian.Uint64(v)), true //nolint:gosec // G115: deliberate two's-complement reading of a wire int8
	}
	return 0, false
}

// roundUpPow10 returns the smallest power of ten not below n, for n > 0.
func roundUpPow10(n int64) int64 {
	if n <= 0 {
		return n
	}
	p := int64(1)
	for p < n && p <= math.MaxInt64/10 {
		p *= 10
	}
	if p < n {
		return n
	}
	return p
}
