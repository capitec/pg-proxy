package proxy

import (
	"log/slog"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5/pgproto3"
	pg_query "github.com/pganalyze/pg_query_go/v6"
)

// Statements prepared with SQL (PREPARE name AS ...) in a simple Query live
// on the node the Query ran on, like those prepared with Parse. The router
// records which node that was, and sends what uses the name there: EXECUTE
// and DEALLOCATE in a later Query, and Bind, Describe and Close messages.
// The proxy cannot copy such a statement to the other node (it would need
// the PREPARE's parameter types), so a batch already on the other node is
// refused rather than sent where the name does not exist.

// sqlStmtOpKind is what a Query does to an SQL-level prepared statement.
type sqlStmtOpKind int

const (
	sqlPrepare    sqlStmtOpKind = iota // PREPARE name
	sqlExecute                         // EXECUTE name, also inside EXPLAIN
	sqlDeallocate                      // DEALLOCATE name
	sqlDropAll                         // DEALLOCATE ALL, DISCARD ALL
)

type sqlStmtOp struct {
	kind sqlStmtOpKind
	name string
}

// sqlStatementOps lists, in order, the prepared-statement operations in
// query. A query that does not parse has none and is routed as before.
func sqlStatementOps(query string) []sqlStmtOp {
	return newParsedQuery(query).statementOps()
}

// statementOps is sqlStatementOps for pq.
func (pq *parsedQuery) statementOps() []sqlStmtOp {
	if !pq.opsDone {
		pq.opsDone = true
		pq.ops = statementOpsOf(pq.json())
	}
	return pq.ops
}

// statementOpsOf lists the operations in a decoded JSON parse tree.
func statementOpsOf(tree any, err error) []sqlStmtOp {
	if err != nil {
		return nil
	}
	var ops []sqlStmtOp
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case []any:
			for _, e := range x {
				walk(e)
			}
		case map[string]any:
			for k, e := range x {
				node, isNode := e.(map[string]any)
				if !isNode {
					walk(e)
					continue
				}
				name, hasName := node["name"].(string)
				if !hasName {
					name = ""
				}
				switch k {
				case "PrepareStmt":
					ops = append(ops, sqlStmtOp{sqlPrepare, name})
				case "ExecuteStmt":
					ops = append(ops, sqlStmtOp{sqlExecute, name})
				case "DeallocateStmt":
					if all, isBool := node["isall"].(bool); isBool && all {
						ops = append(ops, sqlStmtOp{kind: sqlDropAll})
					} else {
						ops = append(ops, sqlStmtOp{sqlDeallocate, name})
					}
				case "DiscardStmt":
					if t, isStr := node["target"].(string); isStr && t == "DISCARD_ALL" {
						ops = append(ops, sqlStmtOp{kind: sqlDropAll})
					}
				}
				walk(e)
			}
		}
	}
	// Statements in order; map keys within one statement hold at most one
	// of these, so their order does not matter.
	if m, ok := tree.(map[string]any); ok {
		walk(m["stmts"])
	}
	return ops
}

// statementNode is the node holding the client's statement name, by either
// kind of prepare.
func (r *shuntRouter) statementNode(name string) (shuntNode, bool) {
	if st := r.stmts[name]; st != nil && name != "" {
		return st.home, true
	}
	n, ok := r.sqlStmts[name]
	return n, ok
}

// sqlQueryNode is the node a Query using prepared statements must run on.
// conflict is true when it uses statements held on both nodes.
func (r *shuntRouter) sqlQueryNode(ops []sqlStmtOp) (n shuntNode, found, conflict bool) {
	prepared := map[string]bool{}
	for _, op := range ops {
		switch op.kind {
		case sqlPrepare:
			prepared[op.name] = true
		case sqlExecute, sqlDeallocate:
			if prepared[op.name] {
				continue // prepared earlier in this Query, on its node
			}
			sn, ok := r.statementNode(op.name)
			if !ok {
				continue
			}
			if found && sn != n {
				return 0, false, true
			}
			n, found = sn, true
		}
	}
	return n, found, false
}

// sqlNameTaken reports whether a PREPARE of name on node n would succeed
// on n but clash with a statement of that name the client holds on the
// other node, where Postgres would have refused it.
func (r *shuntRouter) sqlNameTaken(ops []sqlStmtOp, n shuntNode) (string, bool) {
	for _, op := range ops {
		switch op.kind {
		case sqlDropAll:
			return "", false
		case sqlDeallocate:
			// A later PREPARE of the same name is fine; checked in order.
			if sn, ok := r.statementNode(op.name); ok && sn == n {
				continue
			}
		case sqlPrepare:
			if sn, ok := r.statementNode(op.name); ok && sn != n {
				return op.name, true
			}
		}
	}
	return "", false
}

// applySQLOps records what a Query sent to node n did.
func (r *shuntRouter) applySQLOps(ops []sqlStmtOp, n shuntNode) {
	for _, op := range ops {
		switch op.kind {
		case sqlPrepare:
			if _, ok := r.statementNode(op.name); !ok {
				r.sqlStmts[op.name] = n
			}
		case sqlDeallocate:
			if st := r.stmts[op.name]; st != nil && op.name != "" {
				r.forget(op.name, st.home, op.name)
			}
			delete(r.sqlStmts, op.name)
		case sqlDropAll:
			r.dropAllStatements(n)
		}
	}
}

// dropAllStatements records a DEALLOCATE ALL run on node n: every named
// statement there is gone, and the client's statements and the proxy's
// copies on the other node are closed at its next batch, as the client
// expects all of them gone.
func (r *shuntRouter) dropAllStatements(n shuntNode) {
	other := n.other()
	for name, st := range r.stmts {
		if name == "" {
			continue
		}
		if local, ok := st.local[other]; ok && local != "" {
			r.lazyClose[other] = append(r.lazyClose[other], local)
		}
		delete(r.stmts, name)
	}
	for name, sn := range r.sqlStmts {
		if sn == other {
			r.lazyClose[other] = append(r.lazyClose[other], name)
		}
		delete(r.sqlStmts, name)
	}
	r.lazyClose[n] = nil
}

// sqlStatementAt sends a Bind or Describe for an SQL-prepared statement to
// the node holding it, refusing it in a batch already on the other node.
func (r *shuntRouter) sqlStatementAt(msg pgproto3.FrontendMessage, sn shuntNode) bool {
	// A Bind of a statement whose LIMIT, OFFSET or function arguments are
	// parameters is analysed with its values, like one prepared with Parse.
	// The statement cannot move, so a Bind the analysis sends to the shunt
	// node is refused when the statement is on the fast node.
	if b, ok := msg.(*pgproto3.Bind); ok {
		if st := r.prepared.get(b.PreparedStatement); st != nil && st.bound != nil {
			text, cacheable := boundAnalysisText(st.bound, b)
			approvals := r.p.cache
			if !cacheable {
				approvals = nil
			}
			approved, shunted, reason := r.p.analyzeQueryShuntUsing(approvals, r.database, text, r.clientIP, r.username, r.analysisRole)
			switch {
			case !approved && !shunted:
				return r.refuse(msg, createErrorResponse(reason, "", ""))
			case shunted && sn == fastNode:
				return r.refuse(msg, createErrorResponse("query needs the shunt node, but its statement is on the fast node",
					"In shunt mode, a statement prepared with SQL PREPARE runs only on the node it was prepared on.",
					"Prepare the statement with a Parse message, or run the query directly"))
			}
		}
	}
	if r.pinned && r.batchNode != sn {
		slog.Warn("refusing SQL-prepared statement in a batch on the other node", "node", sn.String())
		return r.refuse(msg, preparedElsewhereError())
	}
	if ok, refused := r.start(sn, msg); !ok {
		return refused
	}
	return r.write(sn, msg)
}

func preparedElsewhereError() []byte {
	return createErrorResponse("prepared statement is on the other node",
		"In shunt mode, a statement prepared with SQL PREPARE runs only on the node it was prepared on, and every statement between two Sync messages runs on one node.",
		"Send a Sync before using this statement")
}

func duplicateStatementError(name string) []byte {
	return encodeMessage(&pgproto3.ErrorResponse{
		Severity: "ERROR", SeverityUnlocalized: "ERROR", Code: "42P05",
		Message: "prepared statement \"" + name + "\" already exists",
	})
}

// sessionSettings are a session's SET and RESET statements, one per
// setting, in order.
type sessionSettings struct {
	list []sessionSetting
	full bool
}

type sessionSetting struct{ name, text string }

// maxSessionSettings bounds the settings replayed per session.
const maxSessionSettings = 256

// note records the settings in query, when every statement in it is a
// session SET or RESET (not SET LOCAL, which ends with its transaction, nor
// SET ROLE, whose shunt-node role is the proxy's). It reports whether
// anything changed.
func (s *sessionSettings) note(pq *parsedQuery) bool {
	query := pq.sql
	q := strings.ToLower(query)
	if !strings.Contains(q, "set") {
		return false
	}
	tree, err := pq.protoTree()
	if err != nil || len(tree.GetStmts()) == 0 {
		return false
	}
	var found []sessionSetting
	for _, raw := range tree.GetStmts() {
		vs := raw.GetStmt().GetVariableSetStmt()
		if vs == nil || vs.GetIsLocal() {
			return false
		}
		name := strings.ToLower(vs.GetName())
		if name == "role" || name == "session_authorization" {
			return false
		}
		if vs.GetKind() == pg_query.VariableSetKind_VAR_RESET_ALL {
			name = "*"
		}
		// The statement's own text: deparsing would requote values.
		start, end := int(raw.GetStmtLocation()), len(query)
		if raw.GetStmtLen() > 0 {
			end = start + int(raw.GetStmtLen())
		}
		if start < 0 || end > len(query) || start > end {
			return false
		}
		found = append(found, sessionSetting{name: name, text: strings.TrimSpace(query[start:end])})
	}
	for _, f := range found {
		if f.name == "*" {
			s.list = s.list[:0]
		}
		s.list = slices.DeleteFunc(s.list, func(e sessionSetting) bool { return e.name == f.name })
		if len(s.list) >= maxSessionSettings {
			if !s.full {
				s.full = true
				slog.Warn("too many session settings to replay on the shunt node", "limit", maxSessionSettings)
			}
			continue
		}
		s.list = append(s.list, f)
	}
	return true
}

// text is the settings as one query ("" for none).
func (s *sessionSettings) text() string {
	parts := make([]string, len(s.list))
	for i, e := range s.list {
		parts[i] = e.text
	}
	return strings.Join(parts, "; ")
}

// noteSettings records a forwarded query's session settings, to be
// replayed on the shunt connection.
func (r *shuntRouter) noteSettings(pq *parsedQuery) {
	if r.settings.note(pq) {
		r.settingsStale = true
	}
}

// onlyExecutes reports whether ops has EXECUTEs and nothing else.
func onlyExecutes(ops []sqlStmtOp) bool {
	for _, op := range ops {
		if op.kind != sqlExecute {
			return false
		}
	}
	return len(ops) > 0
}
