package proxy

import (
	"encoding/json"
	"strings"

	pg_query "github.com/pganalyze/pg_query_go/v6"
)

// queryClass is what the proxy needs to know about a query before deciding
// whether to analyse, route or block it. It is derived from the parsed SQL,
// never from substring matches: a comment or string literal containing
// "pg_catalog" or a leading "SET x=1;" must not change the decision.
type queryClass struct {
	// skipAnalysis is true when every statement is session/utility control
	// (SET, SHOW, transaction control, DEALLOCATE), a constant SELECT with no
	// table, subquery or set-returning FROM item, or reads only system catalogs.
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
	raw, err := pg_query.ParseToJSON(query)
	if err != nil {
		return queryClass{}, false
	}
	var tree struct {
		Stmts []struct {
			Stmt map[string]json.RawMessage `json:"stmt"`
		} `json:"stmts"`
	}
	if err := json.Unmarshal([]byte(raw), &tree); err != nil || len(tree.Stmts) == 0 {
		return queryClass{}, false
	}

	qc.skipAnalysis = true
	for _, s := range tree.Stmts {
		for stmtType, body := range s.Stmt {
			var node any
			if err := json.Unmarshal(body, &node); err != nil {
				return queryClass{}, false
			}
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
				(f.tables == 0 || f.tables == f.systemTables):
				// constant SELECT, or reads only system catalogs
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
	raw, err := pg_query.ParseToJSON(query)
	if err != nil {
		return sessionRisks{}, false
	}
	var tree any
	if err := json.Unmarshal([]byte(raw), &tree); err != nil {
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
				node, _ := child.(map[string]any)
				switch k {
				case "RangeVar":
					if node != nil {
						name, _ := node["relname"].(string)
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
						if name, _ := node["name"].(string); name != "" {
							setting(name)
						}
					}
				case "DiscardStmt":
					if node != nil {
						if target, _ := node["target"].(string); target == "DISCARD_ALL" {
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
	parts, _ := v.([]any)
	if len(parts) == 0 {
		return ""
	}
	last, _ := parts[len(parts)-1].(map[string]any)
	str, _ := last["String"].(map[string]any)
	name, _ := str["sval"].(string)
	return strings.ToLower(name)
}

// constStringArg returns the first argument of a function call when it is a
// string constant, possibly cast (set_config('role'::text, ...)).
func constStringArg(v any) (string, bool) {
	args, _ := v.([]any)
	if len(args) == 0 {
		return "", false
	}
	arg, _ := args[0].(map[string]any)
	for {
		tc, ok := arg["TypeCast"].(map[string]any)
		if !ok {
			break
		}
		arg, _ = tc["arg"].(map[string]any)
	}
	c, _ := arg["A_Const"].(map[string]any)
	sv, _ := c["sval"].(map[string]any)
	s, ok := sv["sval"].(string)
	return s, ok
}

func isSystemRangeVar(rv map[string]any) bool {
	schema, _ := rv["schemaname"].(string)
	if schema != "" {
		return systemSchemas[strings.ToLower(schema)]
	}
	// Unqualified pg_* relations resolve to pg_catalog first by default.
	name, _ := rv["relname"].(string)
	return strings.HasPrefix(strings.ToLower(name), "pg_")
}
