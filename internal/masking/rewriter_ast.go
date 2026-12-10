// Package masking provides data obfuscation via SQL query rewriting.
package masking

import (
	"fmt"
	"strings"

	pg_query "github.com/pganalyze/pg_query_go/v6"
	"google.golang.org/protobuf/proto"
)

// ASTRewriter transforms queries by walking and modifying the parse tree.
//
// Masking is applied at the source: every SELECT whose output can reach the
// client (the top-level query, CTE bodies, subqueries in FROM, set operation
// arms, and subqueries inside output expressions) masks the sensitive columns
// of the base tables it reads. Outer queries can then only ever see masked
// values, however the inner results are renamed, combined or nested.
//
// Anything the rewriter cannot prove safe is reported in
// RewriteResult.UnverifiedReasons instead of being silently passed through.
type ASTRewriter struct {
	metadata *MaskingMetadata
}

// NewASTRewriter creates a new AST-based query rewriter
func NewASTRewriter(metadata *MaskingMetadata) *ASTRewriter {
	return &ASTRewriter{
		metadata: metadata,
	}
}

// Unverified reason codes. They are stable so that logs can be alerted on;
// they never contain literals or values from the query.
const (
	reasonUnsupportedStatement = "unsupported_statement"
	reasonDataModifyingCTE     = "data_modifying_cte"
	reasonUnsupportedFromItem  = "unsupported_from_item"
	reasonFromFunctionValue    = "sensitive_value_in_from_function"
	reasonStarUnknownColumns   = "star_expansion_unknown_columns"
	reasonStarUnaddressable    = "star_expansion_unaddressable"
	reasonAliasColumnList      = "alias_column_list_unknown_columns"
	reasonDynamicSQLFunction   = "dynamic_sql_function"
	// reasonAggregateOnSensitive: sum/avg/stddev/variance over a sensitive
	// column. Over a group of one row the result is the stored value. It is
	// not masked (that would break legitimate reporting), only reported.
	reasonAggregateOnSensitive = "aggregate_on_sensitive"
)

// noDataStatements are statement types that cannot return table data.
// ExplainStmt is handled in statement: plain EXPLAIN returns no data, but
// EXPLAIN ANALYZE runs its statement.
var noDataStatements = map[string]bool{
	"TransactionStmt":  true,
	"VariableSetStmt":  true,
	"VariableShowStmt": true,
	"DiscardStmt":      true,
	"DeallocateStmt":   true,
	"ListenStmt":       true,
	"UnlistenStmt":     true,
	"NotifyStmt":       true,
	"ClosePortalStmt":  true,
	"CheckPointStmt":   true,
}

// dynamicSQLFunctions run SQL (or read data) given as a string argument, which
// the rewriter cannot see into.
var dynamicSQLFunctions = map[string]bool{
	"query_to_xml":                  true,
	"query_to_xmlschema":            true,
	"query_to_xml_and_xmlschema":    true,
	"cursor_to_xml":                 true,
	"cursor_to_xmlschema":           true,
	"table_to_xml":                  true,
	"table_to_xmlschema":            true,
	"table_to_xml_and_xmlschema":    true,
	"schema_to_xml":                 true,
	"schema_to_xmlschema":           true,
	"schema_to_xml_and_xmlschema":   true,
	"database_to_xml":               true,
	"database_to_xmlschema":         true,
	"database_to_xml_and_xmlschema": true,
	"ts_stat":                       true,
	"dblink":                        true,
	"dblink_exec":                   true,
	"dblink_send_query":             true,
	"dblink_get_result":             true,
	"pg_read_file":                  true,
	"pg_read_binary_file":           true,
	"lo_get":                        true,
}

// Rewrite transforms a query using AST manipulation
func (r *ASTRewriter) Rewrite(sql string) *RewriteResult {
	result := &RewriteResult{
		OriginalQuery:  sql,
		RewrittenQuery: sql,
	}

	parseResult, err := pg_query.Parse(sql)
	if err != nil {
		result.Error = fmt.Errorf("parse error: %w", err)
		return result
	}

	rw := &astRewrite{
		metadata: r.metadata,
		unknown:  make(map[string]bool),
		reasons:  make(map[string]bool),
	}

	for _, raw := range parseResult.Stmts {
		rw.statement(raw.Stmt)
		rw.checkDynamicSQL(raw.Stmt)
	}

	result.UnknownTables = rw.unknownTables
	result.UnverifiedReasons = rw.reasonList
	result.MaskedColumns = rw.masked

	if rw.modified {
		newSQL, err := pg_query.Deparse(parseResult)
		if err != nil {
			result.Error = fmt.Errorf("deparse error: %w", err)
			return result
		}
		result.RewrittenQuery = newSQL
		result.WasRewritten = true
	}

	result.FullyMasked = len(result.UnknownTables) == 0 && len(result.UnverifiedReasons) == 0
	return result
}

// astRewrite carries the state of one Rewrite call.
type astRewrite struct {
	metadata      *MaskingMetadata
	unknown       map[string]bool
	unknownTables []UnknownTableInfo
	reasons       map[string]bool
	reasonList    []string
	masked        []MaskedColumnInfo
	modified      bool
}

func (rw *astRewrite) unverify(reason string) {
	if !rw.reasons[reason] {
		rw.reasons[reason] = true
		rw.reasonList = append(rw.reasonList, reason)
	}
}

func (rw *astRewrite) recordUnknown(schema, table string) {
	key := schema + "." + table
	if rw.unknown[key] {
		return
	}
	rw.unknown[key] = true
	rw.unknownTables = append(rw.unknownTables, UnknownTableInfo{Schema: schema, Name: table})
}

// nodeTypeName returns the parse node type name, e.g. "UpdateStmt".
func nodeTypeName(n *pg_query.Node) string {
	if n == nil || n.Node == nil {
		return "nil"
	}
	name := fmt.Sprintf("%T", n.Node)
	name = strings.TrimPrefix(name, "*pg_query.Node_")
	return name
}

// statement handles one top-level statement.
func (rw *astRewrite) statement(stmt *pg_query.Node) {
	switch s := stmt.Node.(type) {
	case *pg_query.Node_SelectStmt:
		rw.processSelect(s.SelectStmt, nil, nil)
	case *pg_query.Node_PrepareStmt:
		if sel := s.PrepareStmt.Query.GetSelectStmt(); sel != nil {
			rw.processSelect(sel, nil, nil)
			return
		}
		rw.unverify(reasonUnsupportedStatement + ":PrepareStmt")
	case *pg_query.Node_DeclareCursorStmt:
		if sel := s.DeclareCursorStmt.Query.GetSelectStmt(); sel != nil {
			rw.processSelect(sel, nil, nil)
			return
		}
		rw.unverify(reasonUnsupportedStatement + ":DeclareCursorStmt")
	case *pg_query.Node_ExplainStmt:
		// EXPLAIN ANALYZE executes the statement: CREATE TABLE AS, INSERT
		// or UPDATE copying sensitive values into a table read later
		// unmasked. It is handled as the statement itself.
		if explainAnalyzes(s.ExplainStmt) {
			rw.statement(s.ExplainStmt.Query)
		}
	default:
		name := nodeTypeName(stmt)
		if noDataStatements[name] {
			return
		}
		rw.unverify(reasonUnsupportedStatement + ":" + name)
	}
}

// explainAnalyzes reports whether an EXPLAIN runs its statement: the
// ANALYZE option given and not explicitly false.
func explainAnalyzes(e *pg_query.ExplainStmt) bool {
	for _, opt := range e.Options {
		d := opt.GetDefElem()
		if d == nil || !strings.EqualFold(d.Defname, "analyze") {
			continue
		}
		if d.Arg == nil {
			return true
		}
		switch v := d.Arg.Node.(type) {
		case *pg_query.Node_Boolean:
			return v.Boolean.Boolval
		case *pg_query.Node_Integer:
			return v.Integer.Ival != 0
		case *pg_query.Node_String_:
			switch strings.ToLower(v.String_.Sval) {
			case "false", "off", "no", "0":
				return false
			}
			return true
		default:
			return true
		}
	}
	return false
}

// checkDynamicSQL flags calls to functions that execute SQL passed as text.
func (rw *astRewrite) checkDynamicSQL(stmt *pg_query.Node) {
	walkNode(stmt, func(n *pg_query.Node) bool {
		if fc := n.GetFuncCall(); fc != nil {
			if name, _ := funcName(fc); dynamicSQLFunctions[name] {
				rw.unverify(reasonDynamicSQLFunction)
			}
		}
		return true
	})
}

// processSelect masks one SELECT (and everything nested in it whose output can
// reach the result) and returns its output column names, or nil if unknown.
func (rw *astRewrite) processSelect(sel *pg_query.SelectStmt, outer *scopeLevel, ctes *cteScope) []string {
	if sel == nil {
		return nil
	}
	if sel.WithClause != nil {
		ctes = rw.processWith(sel.WithClause, outer, ctes)
	}

	if sel.Op != pg_query.SetOperation_SETOP_NONE {
		cols := rw.processSelect(sel.Larg, outer, ctes)
		rw.processSelect(sel.Rarg, outer, ctes)
		return cols
	}

	if len(sel.ValuesLists) > 0 {
		return rw.processValues(sel.ValuesLists, &scopeLevel{parent: outer, ctes: ctes})
	}

	lvl := &scopeLevel{parent: outer, ctes: ctes}
	for _, item := range sel.FromClause {
		rel := rw.fromItem(item, lvl.items, outer, ctes)
		lvl.items = append(lvl.items, rel)
	}

	rw.expandStars(sel, lvl)

	for _, t := range sel.TargetList {
		rt := t.GetResTarget()
		if rt == nil || rt.Val == nil || isStarRef(rt.Val) {
			continue
		}
		a := analyzeExpr(rt.Val, lvl)
		if a.aggregateOnSensitive && !a.sensitive() {
			rw.unverify(reasonAggregateOnSensitive)
		}
		if a.sensitive() {
			name := rt.Name
			if name == "" {
				name = figureColname(rt.Val)
			}
			newVal, info := rw.maskExpr(rt.Val, a, name)
			rt.Val = newVal
			rt.Name = name
			rw.masked = append(rw.masked, info)
			rw.modified = true
			continue
		}
		for _, sl := range a.sublinks {
			rw.processSublink(sl, lvl)
		}
	}

	return outputColumns(sel, lvl)
}

// processValues masks a VALUES list. Its expressions can be correlated to
// enclosing levels (LATERAL (VALUES (u.ssn))).
func (rw *astRewrite) processValues(lists []*pg_query.Node, lvl *scopeLevel) []string {
	width := 0
	for _, ln := range lists {
		list := ln.GetList()
		if list == nil {
			continue
		}
		if len(list.Items) > width {
			width = len(list.Items)
		}
		for i, item := range list.Items {
			a := analyzeExpr(item, lvl)
			if a.aggregateOnSensitive && !a.sensitive() {
				rw.unverify(reasonAggregateOnSensitive)
			}
			if a.sensitive() {
				newVal, info := rw.maskExpr(item, a, fmt.Sprintf("column%d", i+1))
				list.Items[i] = newVal
				rw.masked = append(rw.masked, info)
				rw.modified = true
				continue
			}
			for _, sl := range a.sublinks {
				rw.processSublink(sl, lvl)
			}
		}
	}
	cols := make([]string, width)
	for i := range cols {
		cols[i] = fmt.Sprintf("column%d", i+1)
	}
	return cols
}

func (rw *astRewrite) processSublink(sl *pg_query.SubLink, lvl *scopeLevel) {
	if sel := sl.Subselect.GetSelectStmt(); sel != nil {
		rw.processSelect(sel, lvl, lvl.ctes)
	}
}

// processWith masks every CTE body and returns the CTE scope for the query.
func (rw *astRewrite) processWith(with *pg_query.WithClause, outer *scopeLevel, ctes *cteScope) *cteScope {
	scope := &cteScope{names: make(map[string]*cteDef), parent: ctes}

	if with.Recursive {
		// Every CTE of a recursive WITH is visible in all of its bodies.
		for _, n := range with.Ctes {
			if cte := n.GetCommonTableExpr(); cte != nil {
				scope.names[cte.Ctename] = &cteDef{columns: stringList(cte.Aliascolnames)}
			}
		}
	}

	for _, n := range with.Ctes {
		cte := n.GetCommonTableExpr()
		if cte == nil {
			continue
		}
		var cols []string
		if sel := cte.Ctequery.GetSelectStmt(); sel != nil {
			// A non-recursive CTE sees only the CTEs before it, which is
			// exactly what scope holds at this point.
			cols = rw.processSelect(sel, outer, scope)
		} else {
			rw.unverify(reasonDataModifyingCTE)
		}
		if aliases := stringList(cte.Aliascolnames); len(aliases) > 0 {
			cols = applyColumnAliases(cols, aliases)
		}
		scope.names[cte.Ctename] = &cteDef{columns: cols}
	}
	return scope
}

// fromItem builds the relation for one FROM clause entry, masking any SELECT
// nested in it. visible holds the entries to its left (for LATERAL).
func (rw *astRewrite) fromItem(node *pg_query.Node, visible []*relation, outer *scopeLevel, ctes *cteScope) *relation {
	switch n := node.Node.(type) {
	case *pg_query.Node_RangeVar:
		return rw.rangeVar(n.RangeVar, ctes)

	case *pg_query.Node_RangeTableSample:
		if rv := n.RangeTableSample.Relation.GetRangeVar(); rv != nil {
			return rw.rangeVar(rv, ctes)
		}

	case *pg_query.Node_JoinExpr:
		return rw.joinExpr(n.JoinExpr, visible, outer, ctes)

	case *pg_query.Node_RangeSubselect:
		rs := n.RangeSubselect
		sel := rs.Subquery.GetSelectStmt()
		if sel == nil {
			break
		}
		parent := outer
		if rs.Lateral {
			parent = &scopeLevel{items: visible, parent: outer, ctes: ctes}
		}
		cols := rw.processSelect(sel, parent, ctes)
		rel := &relation{kind: relDerived, columns: cols}
		if rs.Alias != nil {
			rel.refname = rs.Alias.Aliasname
			rel.aliased = true
			rel.columns = applyColumnAliases(cols, stringList(rs.Alias.Colnames))
		}
		return rel

	case *pg_query.Node_RangeFunction:
		rf := n.RangeFunction
		rw.checkFromExpression(node, visible, outer, ctes)
		rel := &relation{kind: relDerived}
		if rf.Alias != nil {
			rel.refname = rf.Alias.Aliasname
			rel.aliased = true
			if aliases := stringList(rf.Alias.Colnames); len(aliases) > 0 {
				rel.columns = aliases
			}
		} else if len(rf.Functions) == 1 {
			if l := rf.Functions[0].GetList(); l != nil && len(l.Items) > 0 {
				if fc := l.Items[0].GetFuncCall(); fc != nil {
					last := fc.Funcname[len(fc.Funcname)-1].GetString_()
					if last != nil {
						rel.refname = last.Sval
					}
				}
			}
		}
		return rel

	case *pg_query.Node_RangeTableFunc:
		rw.checkFromExpression(node, visible, outer, ctes)
		rel := &relation{kind: relDerived}
		if a := n.RangeTableFunc.Alias; a != nil {
			rel.refname, rel.aliased = a.Aliasname, true
		}
		return rel

	case *pg_query.Node_JsonTable:
		rw.checkFromExpression(node, visible, outer, ctes)
		rel := &relation{kind: relDerived}
		if a := n.JsonTable.Alias; a != nil {
			rel.refname, rel.aliased = a.Aliasname, true
		}
		return rel
	}

	rw.unverify(reasonUnsupportedFromItem + ":" + nodeTypeName(node))
	return &relation{kind: relDerived}
}

// checkFromExpression handles table functions in FROM. Their arguments are
// evaluated against the entries to their left; a sensitive value passed in
// comes back out as rows the rewriter cannot mask column by column.
func (rw *astRewrite) checkFromExpression(node *pg_query.Node, visible []*relation, outer *scopeLevel, ctes *cteScope) {
	scope := &scopeLevel{items: visible, parent: outer, ctes: ctes}
	a := analyzeExpr(node, scope)
	if a.sensitive() || a.aggregateOnSensitive {
		rw.unverify(reasonFromFunctionValue)
	}
	for _, sl := range a.sublinks {
		rw.processSublink(sl, scope)
	}
}

func (rw *astRewrite) rangeVar(rv *pg_query.RangeVar, ctes *cteScope) *relation {
	alias := ""
	var aliasCols []string
	if rv.Alias != nil {
		alias = rv.Alias.Aliasname
		aliasCols = stringList(rv.Alias.Colnames)
	}

	// Only an unqualified name can refer to a CTE.
	if rv.Schemaname == "" && rv.Catalogname == "" {
		if d := ctes.lookup(rv.Relname); d != nil {
			rel := &relation{kind: relDerived, refname: rv.Relname, columns: d.columns}
			if alias != "" {
				rel.refname, rel.aliased = alias, true
			}
			if len(aliasCols) > 0 {
				rel.columns = applyColumnAliases(d.columns, aliasCols)
			}
			return rel
		}
	}

	rel := &relation{
		kind:    relBase,
		refname: rv.Relname,
		schema:  rv.Schemaname,
		table:   rv.Relname,
	}
	if alias != "" {
		rel.refname, rel.aliased = alias, true
	}

	info := rw.metadata.GetTableInfo(rv.Schemaname, rv.Relname)
	if info == nil {
		if !isSystemRelation(rv.Schemaname, rv.Relname) {
			rw.recordUnknown(normalizeSchema(rv.Schemaname), rv.Relname)
		}
		return rel
	}
	rel.info = info
	if len(info.AllColumns) > 0 {
		rel.columns = info.AllColumns
	}

	if len(aliasCols) > 0 {
		if len(info.AllColumns) == 0 {
			// Cannot tell which renamed column is which.
			if rel.hasSensitive() {
				rw.unverify(reasonAliasColumnList)
				rel.colMap = map[string]string{}
				for _, a := range aliasCols {
					// Treat every renamed column as the most sensitive one.
					rel.colMap[a] = firstSensitiveColumn(info)
				}
			}
			rel.columns = nil
			return rel
		}
		rel.colMap = make(map[string]string, len(info.AllColumns))
		rel.columns = applyColumnAliases(info.AllColumns, aliasCols)
		for i, c := range info.AllColumns {
			rel.colMap[rel.columns[i]] = c
		}
	}
	return rel
}

func firstSensitiveColumn(info *TableMaskingInfo) string {
	for name, ci := range info.Columns {
		if ci.Sensitive {
			return name
		}
	}
	return ""
}

func (rw *astRewrite) joinExpr(je *pg_query.JoinExpr, visible []*relation, outer *scopeLevel, ctes *cteScope) *relation {
	left := rw.fromItem(je.Larg, visible, outer, ctes)
	rightVisible := append(append([]*relation{}, visible...), left)
	right := rw.fromItem(je.Rarg, rightVisible, outer, ctes)

	j := &relation{kind: relJoin, children: []*relation{left, right}}
	j.using = stringList(je.UsingClause)
	naturalUnknown := false
	if je.IsNatural {
		if left.columns != nil && right.columns != nil {
			for _, c := range left.columns {
				if right.hasColumn(c) {
					j.using = append(j.using, c)
				}
			}
		} else {
			naturalUnknown = true
		}
	}
	if !naturalUnknown && left.columns != nil && right.columns != nil {
		j.columns = append(j.columns, j.using...)
		j.columns = append(j.columns, without(left.columns, j.using)...)
		j.columns = append(j.columns, without(right.columns, j.using)...)
	}
	if naturalUnknown {
		// The merged columns are unknown, so star expansion must refuse.
		j.naturalUnknown = true
	}

	if je.JoinUsingAlias != nil {
		// USING (...) AS x exposes the merged columns as x.col.
		j.children = append(j.children, &relation{
			kind:     relJoin,
			refname:  je.JoinUsingAlias.Aliasname,
			aliased:  true,
			children: []*relation{left, right},
			columns:  j.using,
		})
	}

	if je.Alias != nil {
		j.refname = je.Alias.Aliasname
		j.aliased = true
		if aliases := stringList(je.Alias.Colnames); len(aliases) > 0 {
			if j.hasSensitive() {
				rw.unverify(reasonAliasColumnList)
			}
			j.columns = applyColumnAliases(j.columns, aliases)
		}
	}
	return j
}

// expandStars replaces * and t.* with explicit columns wherever a sensitive
// table would otherwise be expanded by PostgreSQL itself.
func (rw *astRewrite) expandStars(sel *pg_query.SelectStmt, lvl *scopeLevel) {
	var out []*pg_query.Node
	changed := false
	for _, t := range sel.TargetList {
		rt := t.GetResTarget()
		if rt == nil || rt.Val == nil || !isStarRef(rt.Val) {
			out = append(out, t)
			continue
		}
		quals := stringList(rt.Val.GetColumnRef().Fields)

		var expanded []*pg_query.Node
		ok := false
		if len(quals) == 0 {
			need := false
			for _, r := range lvl.leaves() {
				if r.hasSensitive() {
					need = true
					break
				}
			}
			if !need {
				out = append(out, t)
				continue
			}
			for _, item := range lvl.items {
				part, good := rw.expandRel(item, nil)
				if !good {
					expanded, ok = nil, false
					break
				}
				expanded = append(expanded, part...)
				ok = true
			}
		} else {
			qual := quals[len(quals)-1]
			schema := ""
			if len(quals) >= 2 {
				schema = quals[len(quals)-2]
			}
			var rel *relation
			for l := lvl; l != nil && rel == nil; l = l.parent {
				rel = l.findAddressable(qual, schema)
			}
			if rel == nil || !rel.hasSensitive() {
				out = append(out, t)
				continue
			}
			expanded, ok = rw.expandRel(rel, nil)
		}

		if !ok {
			out = append(out, t)
			continue
		}
		out = append(out, expanded...)
		changed = true
	}
	if changed {
		sel.TargetList = out
		rw.modified = true
	}
}

// expandRel returns target entries equivalent to "rel.*", skipping excluded
// (USING-merged) columns.
func (rw *astRewrite) expandRel(rel *relation, exclude []string) ([]*pg_query.Node, bool) {
	if rel.kind == relJoin && !rel.aliased {
		if rel.naturalUnknown {
			rw.unverify(reasonStarUnknownColumns)
			return nil, false
		}
		var out []*pg_query.Node
		for _, u := range without(rel.using, exclude) {
			out = append(out, columnTarget("", u))
		}
		ex := append(append([]string{}, exclude...), rel.using...)
		for _, c := range rel.children[:2] {
			part, ok := rw.expandRel(c, ex)
			if !ok {
				return nil, false
			}
			out = append(out, part...)
		}
		return out, true
	}

	if len(exclude) == 0 && !rel.hasSensitive() {
		if rel.refname == "" {
			rw.unverify(reasonStarUnaddressable)
			return nil, false
		}
		return []*pg_query.Node{starTarget(rel.refname)}, true
	}
	if rel.columns == nil {
		rw.unverify(reasonStarUnknownColumns)
		return nil, false
	}
	if rel.refname == "" {
		rw.unverify(reasonStarUnaddressable)
		return nil, false
	}
	var out []*pg_query.Node
	for _, c := range without(rel.columns, exclude) {
		out = append(out, columnTarget(rel.refname, c))
	}
	return out, true
}

// maskExpr returns the masked replacement for a sensitive expression.
// A column (or a value-preserving wrapper of exactly one column, such as a
// text cast or max()) gets that column's configured mask; any other
// expression is replaced by the constant full mask.
func (rw *astRewrite) maskExpr(expr *pg_query.Node, a *exprAnalysis, outputName string) (*pg_query.Node, MaskedColumnInfo) {
	if sc := a.singleCol(); sc != nil && isIdentityWrapper(expr) {
		if node, err := buildMaskNode(expr, sc.maskType, sc.params); err == nil {
			return node, MaskedColumnInfo{Schema: sc.schema, Table: sc.table, Column: sc.column, MaskType: sc.maskType}
		}
	}
	info := MaskedColumnInfo{Column: outputName, MaskType: MaskFull}
	for _, sc := range a.cols {
		info.Schema, info.Table, info.Column = sc.schema, sc.table, sc.column
		break
	}
	return constMaskNode(), info
}

// maskPlaceholder stands for the masked expression inside a mask template.
const maskPlaceholder = "__pgproxy_mask_arg__"

// buildMaskNode builds the mask expression as a parse tree, splicing in a copy
// of expr. No SQL text from the query is ever re-parsed, so names in the
// query cannot change the structure of the mask.
func buildMaskNode(expr *pg_query.Node, mt MaskType, params map[string]any) (*pg_query.Node, error) {
	tmpl := GenerateMaskExpression(maskPlaceholder, mt, params)
	parsed, err := pg_query.Parse("SELECT " + tmpl)
	if err != nil {
		return nil, err
	}
	if len(parsed.Stmts) != 1 {
		return nil, fmt.Errorf("unexpected mask template")
	}
	sel := parsed.Stmts[0].Stmt.GetSelectStmt()
	if sel == nil || len(sel.TargetList) != 1 || sel.TargetList[0].GetResTarget() == nil {
		return nil, fmt.Errorf("unexpected mask template")
	}
	val := sel.TargetList[0].GetResTarget().Val
	walkNode(val, func(n *pg_query.Node) bool {
		if cr := n.GetColumnRef(); cr != nil && len(cr.Fields) == 1 {
			if s := cr.Fields[0].GetString_(); s != nil && s.Sval == maskPlaceholder {
				n.Node = proto.Clone(expr).(*pg_query.Node).Node //nolint:errcheck // proto.Clone returns the dynamic type of its argument, *pg_query.Node
				return false
			}
		}
		return true
	})
	return val, nil
}

func constMaskNode() *pg_query.Node {
	return pg_query.MakeAConstStrNode("***", -1)
}

func columnTarget(qualifier, column string) *pg_query.Node {
	var fields []*pg_query.Node
	if qualifier != "" {
		fields = append(fields, pg_query.MakeStrNode(qualifier))
	}
	fields = append(fields, pg_query.MakeStrNode(column))
	return pg_query.MakeResTargetNodeWithVal(pg_query.MakeColumnRefNode(fields, -1), -1)
}

func starTarget(qualifier string) *pg_query.Node {
	fields := []*pg_query.Node{pg_query.MakeStrNode(qualifier), pg_query.MakeAStarNode()}
	return pg_query.MakeResTargetNodeWithVal(pg_query.MakeColumnRefNode(fields, -1), -1)
}

// isStarRef reports whether node is * or qualifier.*
func isStarRef(node *pg_query.Node) bool {
	cr := node.GetColumnRef()
	if cr == nil || len(cr.Fields) == 0 {
		return false
	}
	return cr.Fields[len(cr.Fields)-1].GetAStar() != nil
}

// outputColumns returns the output column names of a processed SELECT, or nil
// when they cannot be determined.
func outputColumns(sel *pg_query.SelectStmt, lvl *scopeLevel) []string {
	var cols []string
	for _, t := range sel.TargetList {
		rt := t.GetResTarget()
		if rt == nil || rt.Val == nil {
			return nil
		}
		if isStarRef(rt.Val) {
			quals := stringList(rt.Val.GetColumnRef().Fields)
			if len(quals) == 0 {
				for _, item := range lvl.items {
					if item.columns == nil {
						return nil
					}
					cols = append(cols, item.columns...)
				}
				continue
			}
			rel := lvl.findAddressable(quals[len(quals)-1], "")
			if rel == nil || rel.columns == nil {
				return nil
			}
			cols = append(cols, rel.columns...)
			continue
		}
		name := rt.Name
		if name == "" {
			name = figureColname(rt.Val)
		}
		cols = append(cols, name)
	}
	return cols
}

// stringList extracts the String values of a node list.
func stringList(nodes []*pg_query.Node) []string {
	var out []string
	for _, n := range nodes {
		if s := n.GetString_(); s != nil {
			out = append(out, s.Sval)
		}
	}
	return out
}

// applyColumnAliases renames the leading columns as PostgreSQL does for an
// alias column list. With unknown columns only the aliased prefix is known,
// which is not the full list, so the result is nil.
func applyColumnAliases(cols, aliases []string) []string {
	if len(aliases) == 0 {
		return cols
	}
	if cols == nil {
		return nil
	}
	out := append([]string{}, cols...)
	for i, a := range aliases {
		if i < len(out) {
			out[i] = a
		}
	}
	return out
}

func without(cols, exclude []string) []string {
	if len(exclude) == 0 {
		return cols
	}
	var out []string
	for _, c := range cols {
		skip := false
		for _, e := range exclude {
			if c == e {
				skip = true
				break
			}
		}
		if !skip {
			out = append(out, c)
		}
	}
	return out
}
