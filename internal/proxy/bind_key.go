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
// An array bound to a function argument (unnest($1)) is analysed as an
// array of NULLs with its element count rounded up the same way, so the
// approval of 1,000 elements does not cover 1,000,000.
//
// cacheable is false when a LIMIT or OFFSET value could not be read (an
// unknown binary format, text that is not an integer): it is left as $n, and
// the caller analyses without the cache, which would otherwise hold a verdict
// made without the value. Function arguments that are neither integers nor
// arrays (timestamps, text) are also left as $n but stay cacheable: keying by
// such values would analyse nearly every execution, and they are approved as
// they were at Parse before. So is an array whose type is not one of the
// built-in types named in arrayElemTypes.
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

// boundLiteral renders the value bound to p as SQL: an integer, NULL, or
// for an array bound to a function argument an array of NULLs of the same
// size (see boundArray). Only digits, NULL and fixed text are ever written
// into the text, which the analysis passes to EXPLAIN.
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
			if p.rowCount {
				return "", false
			}
			return boundArray(v, false, oid, p.castToArray)
		}
	case 1:
		var ok bool
		if n, ok = binaryInt(v, oid, p.rowCount); !ok {
			if p.rowCount {
				return "", false
			}
			return boundArray(v, true, oid, p.castToArray)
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

// arrayElemTypes names the element type of each built-in array type, by
// the array type's OID and by the element type's OID (as a binary array's
// header gives it). Only these names are written into the analysis text.
var arrayElemTypes = map[uint32]string{
	1000: "bool", 1001: "bytea", 1005: "int2", 1007: "int4", 1016: "int8",
	1009: "text", 1028: "oid", 199: "json", 1021: "float4", 1022: "float8",
	1015: "varchar", 1014: "bpchar", 1182: "date", 1183: "time",
	1115: "timestamp", 1185: "timestamptz", 1187: "interval", 1231: "numeric",
	2951: "uuid", 3807: "jsonb", 1041: "inet",
}

var scalarTypes = map[uint32]string{
	16: "bool", 17: "bytea", 21: "int2", 23: "int4", 20: "int8",
	25: "text", 26: "oid", 114: "json", 700: "float4", 701: "float8",
	1043: "varchar", 1042: "bpchar", 1082: "date", 1083: "time",
	1114: "timestamp", 1184: "timestamptz", 1186: "interval", 1700: "numeric",
	2950: "uuid", 3802: "jsonb", 869: "inet",
}

// maxArrayDims is PostgreSQL's MAXDIM.
const maxArrayDims = 6

// boundArray renders an array bound to a function argument as an array of
// NULLs with as many elements, rounded up to a power of ten:
// (array_fill(NULL::int4, ARRAY[1000])). The planner reads its size like the
// bound array's (unnest estimates one row per element), and a cast written
// after $n still applies. The element type comes from the parameter's array
// type, a binary array's header, or, when the statement left the type to the
// server and casts $n to an array (castToArray), is text. Anything else, or
// a value that is not a well-formed array, is not rendered.
func boundArray(v []byte, binaryFormat bool, oid uint32, castToArray bool) (string, bool) {
	var (
		n    int64
		elem string
		ok   bool
	)
	if binaryFormat {
		var elemOID uint32
		if n, elemOID, ok = binaryArrayLen(v); !ok {
			return "", false
		}
		elem = scalarTypes[elemOID]
		if oid != 0 && arrayElemTypes[oid] != elem {
			return "", false
		}
	} else {
		if n, ok = textArrayLen(string(v)); !ok {
			return "", false
		}
		switch {
		case oid != 0:
			elem = arrayElemTypes[oid]
		case castToArray:
			elem = "text"
		}
	}
	if elem == "" {
		return "", false
	}
	return "(array_fill(NULL::" + elem + ", ARRAY[" + strconv.FormatInt(roundUpPow10(n), 10) + "]))", true
}

// binaryArrayLen reads a binary array's element count and element type,
// checking that the value is exactly a well-formed array.
func binaryArrayLen(v []byte) (n int64, elemOID uint32, ok bool) {
	if len(v) < 12 {
		return 0, 0, false
	}
	ndim := int32(binary.BigEndian.Uint32(v))      //nolint:gosec // G115: wire int4
	flags := int32(binary.BigEndian.Uint32(v[4:])) //nolint:gosec // G115: wire int4
	elemOID = binary.BigEndian.Uint32(v[8:])
	if ndim < 0 || ndim > maxArrayDims || (flags != 0 && flags != 1) {
		return 0, 0, false
	}
	rest := v[12:]
	if len(rest) < int(ndim)*8 {
		return 0, 0, false
	}
	if ndim > 0 {
		n = 1
	}
	for d := range int(ndim) {
		dim := int32(binary.BigEndian.Uint32(rest[d*8:])) //nolint:gosec // G115: wire int4
		if dim < 0 {
			return 0, 0, false
		}
		n *= int64(dim)
		// Each element takes at least its four-byte length.
		if n > int64(len(v)/4) {
			return 0, 0, false
		}
	}
	rest = rest[int(ndim)*8:]
	for range n {
		if len(rest) < 4 {
			return 0, 0, false
		}
		l := int32(binary.BigEndian.Uint32(rest)) //nolint:gosec // G115: wire int4
		rest = rest[4:]
		if l == -1 {
			continue
		}
		if l < 0 || int(l) > len(rest) {
			return 0, 0, false
		}
		rest = rest[l:]
	}
	return n, elemOID, len(rest) == 0
}

// textArrayLen counts the elements of an array in PostgreSQL's text form
// ({1,2,3}, {{1,2},{3,4}}, {"a,b",NULL}, [0:1]={1,2}), checking its syntax
// closely enough that JSON or other text starting with a brace is refused.
func textArrayLen(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "[") {
		eq := strings.IndexByte(s, '=')
		if eq < 0 || strings.Trim(s[:eq], "[]:-0123456789 ") != "" {
			return 0, false
		}
		s = strings.TrimSpace(s[eq+1:])
	}
	if !strings.HasPrefix(s, "{") {
		return 0, false
	}
	var (
		n     int64
		depth int
		// prev is the last thing read: '{', ',', '}' or 'e' (an element).
		prev byte
	)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case ' ', '\t', '\n', '\r':
		case '{':
			if prev == 'e' || prev == '}' || depth == maxArrayDims {
				return 0, false
			}
			depth++
			prev = '{'
		case '}':
			if depth == 0 || prev == ',' {
				return 0, false
			}
			depth--
			prev = '}'
			if depth == 0 && strings.TrimSpace(s[i+1:]) != "" {
				return 0, false
			}
		case ',':
			if prev != 'e' && prev != '}' {
				return 0, false
			}
			prev = ','
		default:
			if prev != '{' && prev != ',' {
				return 0, false
			}
			if c == '"' {
				for i++; i < len(s) && s[i] != '"'; i++ {
					if s[i] == '\\' {
						i++
					}
				}
				if i >= len(s) {
					return 0, false
				}
			} else {
				j := i
				for j < len(s) && !strings.ContainsRune(",{}\"", rune(s[j])) {
					if s[j] == '\\' {
						j++
					}
					j++
				}
				i = j - 1
			}
			n++
			prev = 'e'
		}
	}
	return n, depth == 0 && prev == '}'
}
