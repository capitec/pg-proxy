package proxy

import (
	"strings"
)

// queryClass is what the proxy needs to know about a query before deciding
// whether to analyse, route or block it. It is derived from the parsed SQL,
// never from substring matches: a comment or string literal containing
// "pg_catalog" or a leading "SET x=1;" must not change the decision.
type queryClass struct {
	// skipAnalysis is true when every statement is session/utility control
	// (SET, SHOW, transaction control, DEALLOCATE), a constant SELECT with no
	// table, subquery or set-returning FROM item, or reads one system catalog
	// relation. Either kind of SELECT may call only functions known to be
	// cheap (cheapFunctions) and may have no WITH clause: pg_sleep(3600),
	// generate_series(1, 1e11), a user function or a recursive CTE can each
	// run for as long as they like, and a join of catalogs can be a cartesian
	// product, so they are analysed.
	skipAnalysis bool
	// write is true when any statement can modify data or schema, including a
	// data-modifying CTE inside a SELECT, SELECT INTO, MERGE, CALL and DO.
	write bool
	// transaction is true when any statement is transaction control.
	transaction bool
}

// Statement node types that never read user data and need no analysis.
var utilityStmtTypes = map[string]bool{
	"VariableSetStmt":  true, // SET, RESET
	"VariableShowStmt": true, // SHOW
	"TransactionStmt":  true, // BEGIN, COMMIT, ROLLBACK, SAVEPOINT, ...
	"DeallocateStmt":   true,
	"DiscardStmt":      true,
}

// Statement node types that only read. Anything else counts as a write.
var readOnlyStmtTypes = map[string]bool{
	"SelectStmt":        true,
	"VariableSetStmt":   true,
	"VariableShowStmt":  true,
	"TransactionStmt":   true,
	"DeallocateStmt":    true,
	"DiscardStmt":       true,
	"ExplainStmt":       true, // checked for nested writes below (EXPLAIN ANALYZE runs the query)
	"PrepareStmt":       true, // checked for nested writes below
	"ExecuteStmt":       true,
	"DeclareCursorStmt": true,
	"FetchStmt":         true,
	"ClosePortalStmt":   true,
	"ListenStmt":        true,
	"UnlistenStmt":      true,
}

// Node types that modify data wherever they appear (e.g. inside a CTE).
var writeNodeTypes = map[string]bool{
	"InsertStmt": true,
	"UpdateStmt": true,
	"DeleteStmt": true,
	"MergeStmt":  true,
}

var systemSchemas = map[string]bool{
	"pg_catalog":         true,
	"information_schema": true,
}

// classifyQuery parses query and classifies it. ok is false when the query
// cannot be parsed; callers then fall back to the conservative string checks.
func classifyQuery(query string) (qc queryClass, ok bool) {
	return newParsedQuery(query).classify()
}

// classify is classifyQuery, kept with the query.
func (pq *parsedQuery) classify() (queryClass, bool) {
	if !pq.classDone {
		pq.classDone = true
		pq.class, pq.classOK = classifyTree(pq.json())
	}
	return pq.class, pq.classOK
}

// classifyTree classifies a decoded JSON parse tree.
func classifyTree(tree any, err error) (qc queryClass, ok bool) {
	if err != nil {
		return queryClass{}, false
	}
	stmts := jsonArray(jsonObject(tree)["stmts"])
	if len(stmts) == 0 {
		return queryClass{}, false
	}

	qc.skipAnalysis = true
	for _, s := range stmts {
		for stmtType, node := range jsonObject(jsonObject(s)["stmt"]) {
			f := scanNode(node)

			if stmtType == "TransactionStmt" {
				qc.transaction = true
			}
			if !readOnlyStmtTypes[stmtType] || f.write || f.selectInto {
				qc.write = true
			}

			switch {
			case utilityStmtTypes[stmtType]:
				// skippable
			case stmtType == "SelectStmt" && !f.write && !f.selectInto && !f.subquery &&
				!f.cte && !f.costlyCall && f.tables <= 1 && f.tables == f.systemTables:
				// constant SELECT, or reads one system catalog
			default:
				qc.skipAnalysis = false
			}
		}
	}
	return qc, true
}

type nodeFacts struct {
	tables       int  // RangeVar references (includes CTE names)
	systemTables int  // RangeVar references in pg_catalog / information_schema
	subquery     bool // SubLink, RangeSubselect or RangeFunction present
	write        bool // a data-modifying node anywhere in the tree
	selectInto   bool // SELECT ... INTO creates a table
	cte          bool // a WITH clause (a CTE can recurse without bound)
	costlyCall   bool // a function call not in cheapFunctions
}

// cheapFunctions are the functions a SELECT may call and still skip
// analysis: constant-time lookups that drivers, ORMs and tools run on every
// connection. Anything else (pg_sleep, generate_series, a user function) can
// take unbounded time, so a query calling it is analysed.
var cheapFunctions = map[string]bool{
	"version": true, "current_database": true, "current_schema": true, "current_schemas": true,
	"current_setting": true, "pg_backend_pid": true, "now": true, "timeofday": true,
	"statement_timestamp": true, "transaction_timestamp": true, "clock_timestamp": true,
	"pg_is_in_recovery": true, "pg_postmaster_start_time": true,
	"inet_server_addr": true, "inet_server_port": true, "inet_client_addr": true, "inet_client_port": true,
	"pg_encoding_to_char": true, "pg_client_encoding": true, "format_type": true,
	"pg_get_expr": true, "pg_get_indexdef": true, "pg_get_constraintdef": true, "pg_get_userbyid": true,
	"pg_get_viewdef": true, "pg_get_functiondef": true, "pg_get_triggerdef": true, "pg_get_serial_sequence": true,
	"pg_table_is_visible": true, "pg_type_is_visible": true, "pg_function_is_visible": true,
	"obj_description": true, "col_description": true, "shobj_description": true,
	"has_table_privilege": true, "has_schema_privilege": true, "has_database_privilege": true,
	"to_regclass": true, "to_regtype": true, "to_regproc": true, "quote_ident": true,
	"count": true, "min": true, "max": true, "lower": true, "upper": true, "length": true,
}

// isCheapFuncCall reports whether a FuncCall node calls a cheapFunctions
// entry, unqualified or in pg_catalog.
func isCheapFuncCall(node map[string]any) bool {
	parts := jsonArray(node["funcname"])
	if len(parts) == 0 || len(parts) > 2 {
		return false
	}
	if len(parts) == 2 {
		schema := jsonString(jsonObject(jsonObject(parts[0])["String"])["sval"])
		if !strings.EqualFold(schema, "pg_catalog") {
			return false
		}
	}
	return cheapFunctions[lastNamePart(node["funcname"])]
}

// scanNode walks the generic JSON form of a parse tree.
func scanNode(n any) nodeFacts {
	var f nodeFacts
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			for k, child := range t {
				switch {
				case k == "RangeVar":
					f.tables++
					if rv, ok := child.(map[string]any); ok && isSystemRangeVar(rv) {
						f.systemTables++
					}
				case k == "SubLink" || k == "RangeSubselect" || k == "RangeFunction":
					f.subquery = true
				case k == "withClause" || k == "CommonTableExpr":
					f.cte = true
				case k == "FuncCall":
					if fc, ok := child.(map[string]any); !ok || !isCheapFuncCall(fc) {
						f.costlyCall = true
					}
				case k == "intoClause":
					f.selectInto = true
				case writeNodeTypes[k]:
					f.write = true
				}
				walk(child)
			}
		case []any:
			for _, child := range t {
				walk(child)
			}
		}
	}
	walk(n)
	return f
}

// sessionRisks are the statements that matter when every JWT user shares one
// backend role, or runs as a role the proxy assigned.
type sessionRisks struct {
	// serverActivity: reads pg_stat_activity, pg_stat_statements or the
	// pg_stat_get_activity / pg_stat_get_backend_* functions, or signals a
	// backend (pg_terminate_backend, pg_cancel_backend, pg_signal_backend).
	serverActivity bool
	// changesRole: SET/RESET ROLE, SET/RESET SESSION AUTHORIZATION,
	// set_config('role'|'session_authorization', ...), or DISCARD ALL
	// (which resets the session authorization).
	changesRole bool
	// opaqueCode: a DO block, whose body is not parsed here and could do
	// any of the above.
	opaqueCode bool
	// changesAppName: SET/RESET application_name or set_config of it.
	changesAppName bool
	// changesSearchPath: SET/RESET search_path (including SET SCHEMA) or
	// set_config of it.
	changesSearchPath bool
}

// Relations and functions that expose or act on other sessions.
var serverActivityRelations = map[string]bool{
	"pg_stat_activity":   true,
	"pg_stat_statements": true,
}

func isServerActivityFunction(name string) bool {
	switch name {
	case "pg_stat_activity", "pg_stat_statements", "pg_stat_get_activity",
		"pg_terminate_backend", "pg_cancel_backend", "pg_signal_backend":
		return true
	}
	return strings.HasPrefix(name, "pg_stat_get_backend_")
}

// classifySessionRisks parses query and reports the session risks it
// carries. ok is false when the query cannot be parsed. Names are compared
// after parsing, so schema qualification, quoting and case do not matter.
func classifySessionRisks(query string) (r sessionRisks, ok bool) {
	return newParsedQuery(query).sessionRisks()
}

// sessionRisks is classifySessionRisks, kept with the query.
func (pq *parsedQuery) sessionRisks() (sessionRisks, bool) {
	if !pq.risksDone {
		pq.risksDone = true
		pq.risks, pq.risksOK = sessionRisksOf(pq.json())
	}
	return pq.risks, pq.risksOK
}

// sessionRisksOf reports the session risks in a decoded JSON parse tree.
func sessionRisksOf(tree any, err error) (r sessionRisks, ok bool) {
	if err != nil {
		return sessionRisks{}, false
	}
	setting := func(name string) {
		switch strings.ToLower(name) {
		case "role", "session_authorization":
			r.changesRole = true
		case "application_name":
			r.changesAppName = true
		case "search_path":
			r.changesSearchPath = true
		}
	}
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			for k, child := range t {
				node := jsonObject(child)
				switch k {
				case "RangeVar":
					if node != nil {
						name := jsonString(node["relname"])
						if serverActivityRelations[strings.ToLower(name)] {
							r.serverActivity = true
						}
					}
				case "FuncCall":
					if node != nil {
						name := lastNamePart(node["funcname"])
						if isServerActivityFunction(name) {
							r.serverActivity = true
						}
						if name == "set_config" {
							if arg, ok := constStringArg(node["args"]); ok {
								setting(arg)
							} else {
								// The setting name is computed at run time.
								r.changesRole, r.changesAppName, r.changesSearchPath = true, true, true
							}
						}
					}
				case "VariableSetStmt":
					if node != nil {
						if name := jsonString(node["name"]); name != "" {
							setting(name)
						}
					}
				case "DiscardStmt":
					if node != nil {
						if jsonString(node["target"]) == "DISCARD_ALL" {
							r.changesRole = true
						}
					}
				case "DoStmt":
					r.opaqueCode = true
				}
				walk(child)
			}
		case []any:
			for _, child := range t {
				walk(child)
			}
		}
	}
	walk(tree)
	return r, true
}

// lastNamePart returns the final element of a parse-tree name list such as
// FuncCall.funcname, lower-cased.
func lastNamePart(v any) string {
	parts := jsonArray(v)
	if len(parts) == 0 {
		return ""
	}
	last := jsonObject(parts[len(parts)-1])
	str := jsonObject(last["String"])
	name := jsonString(str["sval"])
	return strings.ToLower(name)
}

// constStringArg returns the first argument of a function call when it is a
// string constant, possibly cast (set_config('role'::text, ...)).
func constStringArg(v any) (string, bool) {
	args := jsonArray(v)
	if len(args) == 0 {
		return "", false
	}
	arg := jsonObject(args[0])
	for {
		tc, ok := arg["TypeCast"].(map[string]any)
		if !ok {
			break
		}
		arg = jsonObject(tc["arg"])
	}
	c := jsonObject(arg["A_Const"])
	sv := jsonObject(c["sval"])
	s, ok := sv["sval"].(string)
	return s, ok
}

func isSystemRangeVar(rv map[string]any) bool {
	schema := jsonString(rv["schemaname"])
	if schema != "" {
		return systemSchemas[strings.ToLower(schema)]
	}
	// pg_catalog is searched first unless search_path names it later, so an
	// unqualified catalog name resolves there. Any other pg_ name can be a
	// user's table (pg_orders), so only the catalog's own names count.
	return catalogRelations[strings.ToLower(jsonString(rv["relname"]))]
}

// catalogRelations are the pg_catalog tables and views that drivers, ORMs
// and admin tools commonly name without a schema.
var catalogRelations = map[string]bool{
	"pg_class": true, "pg_attribute": true, "pg_namespace": true, "pg_type": true, "pg_index": true,
	"pg_proc": true, "pg_database": true, "pg_roles": true, "pg_user": true, "pg_settings": true,
	"pg_tables": true, "pg_views": true, "pg_indexes": true, "pg_matviews": true, "pg_sequences": true,
	"pg_constraint": true, "pg_description": true, "pg_am": true, "pg_attrdef": true, "pg_inherits": true,
	"pg_extension": true, "pg_enum": true, "pg_range": true, "pg_collation": true, "pg_trigger": true,
	"pg_depend": true, "pg_sequence": true, "pg_tablespace": true, "pg_language": true, "pg_operator": true,
	"pg_cast": true, "pg_auth_members": true, "pg_stat_activity": true, "pg_stat_database": true,
	"pg_stat_user_tables": true, "pg_stat_user_indexes": true, "pg_statio_user_tables": true,
	"pg_stat_replication": true, "pg_locks": true, "pg_timezone_names": true, "pg_available_extensions": true,
}
