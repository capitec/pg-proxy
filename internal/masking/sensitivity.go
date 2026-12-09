// Package masking provides data obfuscation via SQL query rewriting.
package masking

import (
	"strings"

	pg_query "github.com/pganalyze/pg_query_go/v6"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// This file holds the name-resolution and sensitivity analysis used by the AST
// rewriter. The model is "mask at the source": every SELECT whose output can
// reach the client masks the sensitive columns of the base tables it reads.
// Relations derived from another SELECT (CTEs, subqueries in FROM, set
// operation arms) therefore only ever expose already-masked values, so a
// reference to one of their columns is not itself sensitive.

// relKind classifies a relation visible in a FROM clause.
type relKind int

const (
	// relBase is a real table or view (known, unknown or system).
	relBase relKind = iota
	// relDerived is a CTE reference, subquery, function or VALUES list.
	// Its output was produced by a SELECT that this rewriter masked at source.
	relDerived
	// relJoin groups the relations of a JOIN. Unaliased joins are not
	// addressable by name; aliased ones hide their children's names.
	relJoin
)

// relation describes one entry of a FROM clause.
type relation struct {
	kind    relKind
	refname string // name usable as a qualifier ("" when not addressable)
	aliased bool   // true when refname came from an explicit alias
	schema  string // base tables: schema as written ("" when unqualified)
	table   string // base tables: relation name

	info *TableMaskingInfo // base tables present in the masking metadata

	// colMap maps output column name -> underlying table column for base
	// tables renamed with an alias column list (FROM users u(a, b)).
	colMap map[string]string

	columns  []string // output column names, nil when not known
	children []*relation
	using    []string // merged USING/NATURAL columns of a join

	// naturalUnknown marks a NATURAL join whose merged columns are unknown.
	naturalUnknown bool
}

// sensitiveColumn returns masking info when col (an output column name of
// this relation) is a sensitive column of a base table.
func (r *relation) sensitiveColumn(col string) *sensitiveCol {
	switch r.kind {
	case relBase:
		if r.info == nil {
			return nil
		}
		name := col
		if mapped, ok := r.colMap[col]; ok {
			name = mapped
		}
		ci := r.info.Columns[name]
		if ci == nil || !ci.Sensitive {
			return nil
		}
		return &sensitiveCol{
			schema:   r.info.Schema,
			table:    r.info.Name,
			column:   name,
			maskType: ci.MaskType,
			params:   ci.Params,
		}
	case relJoin:
		for _, c := range r.children {
			if sc := c.sensitiveColumn(col); sc != nil {
				return sc
			}
		}
	}
	return nil
}

// hasSensitive reports whether any column of the relation is sensitive.
func (r *relation) hasSensitive() bool {
	switch r.kind {
	case relBase:
		if r.info == nil {
			return false
		}
		for _, ci := range r.info.Columns {
			if ci.Sensitive {
				return true
			}
		}
	case relJoin:
		for _, c := range r.children {
			if c.hasSensitive() {
				return true
			}
		}
	}
	return false
}

// hasColumn reports whether the relation definitely has an output column
// with this name.
func (r *relation) hasColumn(col string) bool {
	for _, c := range r.columns {
		if c == col {
			return true
		}
	}
	return false
}

// sensitiveCol identifies a sensitive base-table column and how to mask it.
type sensitiveCol struct {
	schema   string
	table    string
	column   string
	maskType MaskType
	params   map[string]any
}

func (c *sensitiveCol) key() string {
	return c.schema + "." + c.table + "." + c.column
}

// cteScope is the set of CTE names visible at some point of a query.
type cteScope struct {
	names  map[string]*cteDef
	parent *cteScope
}

type cteDef struct {
	columns []string
}

func (s *cteScope) lookup(name string) *cteDef {
	for sc := s; sc != nil; sc = sc.parent {
		if d, ok := sc.names[name]; ok {
			return d
		}
	}
	return nil
}

// scopeLevel is one query level's FROM clause, linked to the enclosing levels
// (for correlated references) and to the CTEs visible at that level.
type scopeLevel struct {
	items  []*relation
	parent *scopeLevel
	ctes   *cteScope
}

// leaves returns every non-join relation of the level, including those under
// aliased joins (their columns stay visible unqualified).
func (l *scopeLevel) leaves() []*relation {
	var out []*relation
	var walk func(r *relation)
	walk = func(r *relation) {
		if r.kind == relJoin {
			for _, c := range r.children {
				walk(c)
			}
			return
		}
		out = append(out, r)
	}
	for _, it := range l.items {
		walk(it)
	}
	return out
}

// findAddressable finds a relation that can be referenced by name at this level.
func (l *scopeLevel) findAddressable(name, schema string) *relation {
	var found *relation
	var walk func(r *relation)
	walk = func(r *relation) {
		if found != nil {
			return
		}
		if r.kind == relJoin && !r.aliased {
			for _, c := range r.children {
				walk(c)
			}
			return
		}
		if r.refname != name {
			return
		}
		if schema != "" {
			// A schema-qualified reference only matches an unaliased base table.
			if r.kind != relBase || r.aliased || normalizeSchema(r.schema) != schema {
				return
			}
		}
		found = r
	}
	for _, it := range l.items {
		walk(it)
	}
	return found
}

func normalizeSchema(s string) string {
	if s == "" {
		return "public"
	}
	return s
}

// colResolution is the result of resolving a column reference.
type colResolution struct {
	col      *sensitiveCol // plain sensitive column
	wholeRow bool          // whole-row (or composite field) reference to a sensitive table
}

func (c colResolution) sensitive() bool { return c.col != nil || c.wholeRow }

// resolveColumnRef resolves a ColumnRef against the scope chain.
// Resolution errs towards "sensitive" whenever it is ambiguous.
func resolveColumnRef(cr *pg_query.ColumnRef, lvl *scopeLevel) colResolution {
	var fields []string
	star := false
	for _, f := range cr.Fields {
		switch v := f.Node.(type) {
		case *pg_query.Node_String_:
			fields = append(fields, v.String_.Sval)
		case *pg_query.Node_AStar:
			star = true
		}
	}

	if star {
		if len(fields) == 0 {
			// Bare * inside an expression: any sensitive table at this level.
			for _, r := range lvl.leaves() {
				if r.hasSensitive() {
					return colResolution{wholeRow: true}
				}
			}
			return colResolution{}
		}
		qual := fields[len(fields)-1]
		schema := ""
		if len(fields) >= 2 {
			schema = fields[len(fields)-2]
		}
		for l := lvl; l != nil; l = l.parent {
			if r := l.findAddressable(qual, schema); r != nil {
				return colResolution{wholeRow: r.hasSensitive()}
			}
		}
		return colResolution{}
	}

	switch len(fields) {
	case 0:
		return colResolution{}
	case 1:
		name := fields[0]
		for l := lvl; l != nil; l = l.parent {
			definite := false
			for _, r := range l.leaves() {
				if sc := r.sensitiveColumn(name); sc != nil {
					return colResolution{col: sc}
				}
				if r.hasColumn(name) {
					definite = true
				}
			}
			if definite {
				return colResolution{}
			}
			// Not a column at this level: PostgreSQL then tries a whole-row
			// reference to a relation with that name.
			if r := l.findAddressable(name, ""); r != nil {
				return colResolution{wholeRow: r.hasSensitive()}
			}
		}
		return colResolution{}
	default:
		col := fields[len(fields)-1]
		qual := fields[len(fields)-2]
		schema := ""
		if len(fields) >= 3 {
			schema = fields[len(fields)-3]
		}
		for l := lvl; l != nil; l = l.parent {
			if r := l.findAddressable(qual, schema); r != nil {
				if sc := r.sensitiveColumn(col); sc != nil {
					return colResolution{col: sc}
				}
				return colResolution{}
			}
		}
		// rel.col.field: composite field selection from a column.
		if len(fields) >= 3 {
			for l := lvl; l != nil; l = l.parent {
				if r := l.findAddressable(fields[0], ""); r != nil {
					if r.sensitiveColumn(fields[1]) != nil {
						return colResolution{wholeRow: true}
					}
					return colResolution{}
				}
			}
		}
		return colResolution{}
	}
}

// safeAggregates return a statistic rather than a stored value, so their
// result is not masked. min and max are deliberately absent: they return one
// of the input values verbatim.
//
// Only count is unconditionally safe. Every other entry is in
// valueAggregates: over a group of one row (sum(salary) WHERE id = 5) it
// returns the stored value itself, so applied to a sensitive column it puts
// the query on the unverified path (reasonAggregateOnSensitive).
var safeAggregates = map[string]bool{
	"count":       true,
	"sum":         true,
	"avg":         true,
	"stddev":      true,
	"stddev_pop":  true,
	"stddev_samp": true,
	"variance":    true,
	"var_pop":     true,
	"var_samp":    true,
}

// valueAggregates are the safeAggregates whose result can equal a stored
// value. See safeAggregates.
var valueAggregates = map[string]bool{
	"sum":         true,
	"avg":         true,
	"stddev":      true,
	"stddev_pop":  true,
	"stddev_samp": true,
	"variance":    true,
	"var_pop":     true,
	"var_samp":    true,
}

// funcName returns the unqualified function name and whether the call is
// either unqualified or qualified with pg_catalog.
func funcName(fc *pg_query.FuncCall) (string, bool) {
	var parts []string
	for _, n := range fc.Funcname {
		if s := n.GetString_(); s != nil {
			parts = append(parts, s.Sval)
		}
	}
	if len(parts) == 0 {
		return "", false
	}
	name := strings.ToLower(parts[len(parts)-1])
	builtin := len(parts) == 1 || (len(parts) == 2 && parts[0] == "pg_catalog")
	return name, builtin
}

// exprAnalysis is the sensitivity of one expression.
type exprAnalysis struct {
	cols     map[string]*sensitiveCol
	wholeRow bool
	sublinks []*pg_query.SubLink // sublinks whose output can reach the result

	// aggregateOnSensitive is set when a value aggregate (sum, avg, ...)
	// reads a sensitive column. The result is not masked, but it cannot be
	// proven safe either.
	aggregateOnSensitive bool
}

func (a *exprAnalysis) sensitive() bool { return len(a.cols) > 0 || a.wholeRow }

// singleCol returns the only sensitive column referenced, or nil.
func (a *exprAnalysis) singleCol() *sensitiveCol {
	if a.wholeRow || len(a.cols) != 1 {
		return nil
	}
	for _, c := range a.cols {
		return c
	}
	return nil
}

// analyzeExpr determines whether an expression exposes a sensitive value.
// Every node type is walked generically, so an expression type this code does
// not know about is sensitive as soon as it contains a sensitive reference.
func analyzeExpr(node *pg_query.Node, lvl *scopeLevel) *exprAnalysis {
	a := &exprAnalysis{cols: make(map[string]*sensitiveCol)}
	var visit func(n *pg_query.Node) bool
	visit = func(n *pg_query.Node) bool {
		switch v := n.Node.(type) {
		case *pg_query.Node_ColumnRef:
			res := resolveColumnRef(v.ColumnRef, lvl)
			if res.wholeRow {
				a.wholeRow = true
			}
			if res.col != nil {
				a.cols[res.col.key()] = res.col
			}
			return false
		case *pg_query.Node_SubLink:
			// The subselect is masked at its own source; only the test
			// expression (x IN (...), x = ANY(...)) belongs to this level.
			a.sublinks = append(a.sublinks, v.SubLink)
			if v.SubLink.Testexpr != nil {
				walkNode(v.SubLink.Testexpr, visit)
			}
			return false
		case *pg_query.Node_FuncCall:
			if name, builtin := funcName(v.FuncCall); builtin && safeAggregates[name] {
				// The aggregate's result is not masked, but its arguments
				// are still examined: a subquery among them is masked at
				// its source, and a value aggregate over a sensitive
				// column is reported.
				for _, arg := range v.FuncCall.Args {
					inner := analyzeExpr(arg, lvl)
					a.sublinks = append(a.sublinks, inner.sublinks...)
					if valueAggregates[name] && (inner.sensitive() || inner.aggregateOnSensitive) {
						a.aggregateOnSensitive = true
					}
				}
				return false
			}
		case *pg_query.Node_NullTest:
			// IS [NOT] NULL only reveals presence.
			return false
		}
		return true
	}
	walkNode(node, visit)
	return a
}

// walkNode visits node and, while fn returns true, its descendants.
// It traverses every protobuf field, so it covers all node types.
func walkNode(node *pg_query.Node, fn func(*pg_query.Node) bool) {
	if node == nil || node.Node == nil {
		return
	}
	if !fn(node) {
		return
	}
	walkMessage(node.ProtoReflect(), fn)
}

func walkMessage(m protoreflect.Message, fn func(*pg_query.Node) bool) {
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if fd.Kind() != protoreflect.MessageKind && fd.Kind() != protoreflect.GroupKind {
			return true
		}
		if fd.IsMap() {
			return true
		}
		if fd.IsList() {
			l := v.List()
			for i := 0; i < l.Len(); i++ {
				visitMessage(l.Get(i).Message(), fn)
			}
			return true
		}
		visitMessage(v.Message(), fn)
		return true
	})
}

func visitMessage(m protoreflect.Message, fn func(*pg_query.Node) bool) {
	if n, ok := m.Interface().(*pg_query.Node); ok {
		walkNode(n, fn)
		return
	}
	walkMessage(m, fn)
}

// isIdentityWrapper reports whether node returns its single column argument's
// value unchanged (so a partial mask of the result reveals no more than the
// same mask of the column). Anything else gets a constant mask, because a
// partial mask applied to a transformed value (reverse, substr, ...) could
// reveal characters the column mask hides.
func isIdentityWrapper(node *pg_query.Node) bool {
	switch v := node.Node.(type) {
	case *pg_query.Node_ColumnRef:
		for _, f := range v.ColumnRef.Fields {
			if f.GetAStar() != nil {
				return false
			}
		}
		return true
	case *pg_query.Node_TypeCast:
		tn := v.TypeCast.TypeName
		if tn == nil || len(tn.Typmods) > 0 || len(tn.ArrayBounds) > 0 || len(tn.Names) == 0 {
			return false
		}
		last := tn.Names[len(tn.Names)-1].GetString_()
		if last == nil {
			return false
		}
		switch last.Sval {
		case "text", "varchar":
			return isIdentityWrapper(v.TypeCast.Arg)
		}
		return false
	case *pg_query.Node_FuncCall:
		fc := v.FuncCall
		name, builtin := funcName(fc)
		if !builtin || (name != "min" && name != "max") || len(fc.Args) != 1 || fc.AggStar {
			return false
		}
		return isIdentityWrapper(fc.Args[0])
	case *pg_query.Node_CoalesceExpr:
		nonConst := 0
		ok := true
		for _, arg := range v.CoalesceExpr.Args {
			if arg.GetAConst() != nil {
				continue
			}
			nonConst++
			ok = ok && isIdentityWrapper(arg)
		}
		return ok && nonConst == 1
	}
	return false
}

// figureColname mirrors PostgreSQL's FigureColname: the output column name
// PostgreSQL gives an unaliased target expression.
func figureColname(node *pg_query.Node) string {
	name, strength := figureColnameInternal(node)
	if strength == 0 || name == "" {
		return "?column?"
	}
	return name
}

func figureColnameInternal(node *pg_query.Node) (string, int) {
	if node == nil {
		return "", 0
	}
	switch v := node.Node.(type) {
	case *pg_query.Node_ColumnRef:
		name := ""
		for _, f := range v.ColumnRef.Fields {
			if s := f.GetString_(); s != nil {
				name = s.Sval
			}
		}
		if name != "" {
			return name, 2
		}
	case *pg_query.Node_AIndirection:
		name := ""
		for _, ind := range v.AIndirection.Indirection {
			if s := ind.GetString_(); s != nil {
				name = s.Sval
			}
		}
		if name != "" {
			return name, 2
		}
		return figureColnameInternal(v.AIndirection.Arg)
	case *pg_query.Node_FuncCall:
		if n, _ := funcName(v.FuncCall); n != "" {
			// funcName lower-cases; the raw last name is what PostgreSQL uses.
			last := v.FuncCall.Funcname[len(v.FuncCall.Funcname)-1].GetString_()
			if last != nil {
				return last.Sval, 2
			}
		}
	case *pg_query.Node_AExpr:
		if v.AExpr.Kind == pg_query.A_Expr_Kind_AEXPR_NULLIF {
			return "nullif", 2
		}
	case *pg_query.Node_TypeCast:
		name, strength := figureColnameInternal(v.TypeCast.Arg)
		if strength <= 1 && v.TypeCast.TypeName != nil && len(v.TypeCast.TypeName.Names) > 0 {
			if s := v.TypeCast.TypeName.Names[len(v.TypeCast.TypeName.Names)-1].GetString_(); s != nil {
				return s.Sval, 1
			}
		}
		return name, strength
	case *pg_query.Node_CollateClause:
		return figureColnameInternal(v.CollateClause.Arg)
	case *pg_query.Node_SubLink:
		switch v.SubLink.SubLinkType {
		case pg_query.SubLinkType_EXISTS_SUBLINK:
			return "exists", 2
		case pg_query.SubLinkType_ARRAY_SUBLINK:
			return "array", 2
		case pg_query.SubLinkType_EXPR_SUBLINK:
			if sel := v.SubLink.Subselect.GetSelectStmt(); sel != nil {
				for sel.Op != pg_query.SetOperation_SETOP_NONE && sel.Larg != nil {
					sel = sel.Larg
				}
				if len(sel.TargetList) > 0 {
					if rt := sel.TargetList[0].GetResTarget(); rt != nil {
						if rt.Name != "" {
							return rt.Name, 2
						}
						return figureColnameInternal(rt.Val)
					}
				}
			}
		}
	case *pg_query.Node_CaseExpr:
		return "case", 1
	case *pg_query.Node_AArrayExpr:
		return "array", 2
	case *pg_query.Node_RowExpr:
		return "row", 2
	case *pg_query.Node_CoalesceExpr:
		return "coalesce", 2
	case *pg_query.Node_MinMaxExpr:
		if v.MinMaxExpr.Op == pg_query.MinMaxOp_IS_GREATEST {
			return "greatest", 2
		}
		return "least", 2
	}
	return "", 0
}
