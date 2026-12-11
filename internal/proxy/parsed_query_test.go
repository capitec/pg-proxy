package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	pg_query "github.com/pganalyze/pg_query_go/v6"
)

// The legacy* functions are the code parsedQuery replaced, as it was
// (release 1.7.0, 179e93b), each parsing its own text: the oracle that the
// shared, memoised results are the same function of the text.

func legacyClassifyQuery(query string) (qc queryClass, ok bool) {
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
			case stmtType == "SelectStmt" && !f.write && !f.selectInto && !f.subquery &&
				!f.cte && !f.costlyCall && f.tables <= 1 && f.tables == f.systemTables:
			default:
				qc.skipAnalysis = false
			}
		}
	}
	return qc, true
}

// legacyTree is the plain json.Unmarshal decoding that classifySessionRisks
// and sqlStatementOps used (numbers as float64; now json.Number).
func legacyTree(query string) (any, error) {
	raw, err := pg_query.ParseToJSON(query)
	if err != nil {
		return nil, err
	}
	var tree any
	if err := json.Unmarshal([]byte(raw), &tree); err != nil {
		return nil, err
	}
	return tree, nil
}

func legacyKeyWalk(query string) (*keyWalk, error) {
	tree, err := pg_query.ParseToJSON(query)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(strings.NewReader(tree))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, err
	}
	w := &keyWalk{}
	w.walk(root, false, false)
	return w, nil
}

func legacyFingerprintQuery(query string) string {
	normalized, err := pg_query.Normalize(query)
	if err != nil {
		normalized = fallbackFingerprintQuery(query)
	} else {
		normalized = strings.TrimSpace(normalized)
		normalized = whitespaceRe.ReplaceAllString(normalized, " ")
		normalized = strings.ToUpper(normalized)
		normalized = normalizeInClauses(normalized)
	}
	hash := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(hash[:16])
}

func legacyApprovalCacheKey(database, query string) string {
	material := strings.TrimSpace(query)
	if normalized, err := pg_query.Normalize(query); err == nil {
		material = normalizeInClauses(strings.TrimSpace(normalized))
		if w, err := legacyKeyWalk(query); err == nil {
			material += "\x00" + strings.Join(w.literals, "\x00")
		} else {
			material = strings.TrimSpace(query)
		}
	}
	h := sha256.Sum256([]byte("v4\x00" + database + "\x00" + material))
	return "v4:" + hex.EncodeToString(h[:16])
}

func legacyQueryChanges(query string, analyseAtBind bool) []preparedChange {
	tree, err := pg_query.Parse(query)
	if err != nil {
		return nil
	}
	var changes []preparedChange
	for _, raw := range tree.GetStmts() {
		var c preparedChange
		n := raw.GetStmt()
		switch {
		case n.GetPrepareStmt() != nil:
			c.name, c.add = n.GetPrepareStmt().GetName(), sqlPrepared(n.GetPrepareStmt(), analyseAtBind)
		case n.GetDeallocateStmt() != nil:
			if d := n.GetDeallocateStmt(); d.GetIsall() {
				c.dropAll = true
			} else {
				c.name, c.drop = d.GetName(), true
			}
		case n.GetDiscardStmt() != nil:
			c.dropAll = n.GetDiscardStmt().GetTarget() == pg_query.DiscardMode_DISCARD_ALL
		}
		changes = append(changes, c)
	}
	return changes
}

func legacyExpand(s *preparedSet, query string) (text string, expanded, complete bool) {
	tree, err := pg_query.Parse(query)
	if err != nil {
		return query, false, true
	}
	cur := &preparedSet{m: make(map[string]*preparedSQL, len(s.m))}
	for k, v := range s.m {
		cur.m[k] = v
	}
	complete = true
	for _, raw := range tree.GetStmts() {
		rewriteNodes(raw.ProtoReflect(), func(n *pg_query.Node) *pg_query.Node {
			ex := n.GetExecuteStmt()
			if ex == nil {
				return nil
			}
			p := cur.m[ex.GetName()]
			if p == nil || p.query == nil {
				complete = false
				return nil
			}
			expanded = true
			return substituteParams(p, ex.GetParams())
		})
		cur.apply(raw.GetStmt())
	}
	if !expanded {
		return query, false, complete
	}
	out, err := pg_query.Deparse(tree)
	if err != nil {
		return query, false, false
	}
	return out, true, complete
}

func legacyNote(query string) (sessionSettings, bool) {
	var s sessionSettings
	q := strings.ToLower(query)
	if !strings.Contains(q, "set") {
		return s, false
	}
	tree, err := pg_query.Parse(query)
	if err != nil || len(tree.GetStmts()) == 0 {
		return s, false
	}
	// The rest of note works on the tree; feed it the fresh one.
	pq := &parsedQuery{sql: query, treeDone: true, tree: tree}
	return s, s.note(pq)
}

// corpus is every string literal in this package's tests, which hold the
// queries the proxy's behaviour is specified by (and plenty of text that
// is not SQL, which exercises the parse-failure paths), plus some written
// for the paths parsedQuery changed.
func corpus(t *testing.T) []string {
	t.Helper()
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(fset, f, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if s, err := strconv.Unquote(lit.Value); err == nil {
					add(s)
				}
			}
			return true
		})
	}
	for _, s := range []string{
		"", ";", " ; ; ", "SELECT 1;;SELECT 2", "EXECUTE q1(1); EXECUTE q2(2)", "EXECUTE q1(1); DEALLOCATE q1; EXECUTE q1(2)",
		"PREPARE p(int) AS SELECT * FROM t WHERE a = $1 LIMIT $1; EXECUTE p(5)", "EXPLAIN EXECUTE q1(7)",
		"SELECT 'execute' AS x", "SELECT 'prepare' FROM t LIMIT 5", "DISCARD ALL", "DEALLOCATE ALL", "DEALLOCATE PREPARE q1",
		"execUTE Q1 (1)", "EXECUTE \"Q1\"(1)", "CREATE TABLE x AS EXECUTE q1(3)", "SET search_path = a; SET LOCAL x = 1",
		"SELECT 1.5e10, 18446744073709551616, -0.0 LIMIT 1e3 OFFSET 99999999999999999999",
		"SELECT * FROM generate_series(1, 1e11) LIMIT 1.0", "SELECT x FROM t WHERE a IN (1,2,3) AND b IN ($1, $2)",
		pathQuery, pathParam, pathBound, "PREPARE q1 AS " + pathParam, "EXECUTE q1(42)",
	} {
		add(s)
	}
	return out
}

// Every result parsedQuery shares is the one the replaced code computed
// from its own parse, for every query in the corpus, in whatever order the
// results are asked for.
func TestParsedQueryMatchesLegacy(t *testing.T) {
	queries := corpus(t)
	if len(queries) < 500 {
		t.Fatalf("corpus has %d strings; expected the package's test literals", len(queries))
	}
	prepared := newPreparedSet()
	for _, q := range []string{
		"PREPARE q1 AS " + pathParam,
		"PREPARE q2(int8, text) AS SELECT * FROM t WHERE a = $1 AND b = $2 LIMIT $1",
		"PREPARE p AS SELECT generate_series(1, $1)",
	} {
		prepared.applyQuery(q)
	}
	prepared.recordParse("", pathBound)
	for i, q := range queries {
		pq := newParsedQuery(q)
		// Vary which result is computed first: each fills the shared forms.
		first := []func(){
			func() { pq.fingerprint() },
			func() { pq.approvalCacheKey("db") },
			func() { pq.classify() },
			func() { pq.sessionRisks() },
			func() { pq.statementOps() },
			func() { queryChanges(pq, true) },
			func() { prepared.expandParsed(pq) },
		}
		first[i%len(first)]()

		wantQC, wantOK := legacyClassifyQuery(q)
		if qc, ok := pq.classify(); qc != wantQC || ok != wantOK {
			t.Errorf("classify(%q) = %+v %v, legacy %+v %v", q, qc, ok, wantQC, wantOK)
		}
		if got, want := pq.skipAnalysis(), wantOK && wantQC.skipAnalysis; got != want {
			t.Errorf("skipAnalysis(%q) = %v, legacy %v", q, got, want)
		}
		wantWrite, wantTxn := isWriteQueryPrefix(q), isTransactionQueryPrefix(q)
		if wantOK {
			wantWrite, wantTxn = wantQC.write, wantQC.transaction
		}
		if pq.isWrite() != wantWrite || pq.isTransaction() != wantTxn {
			t.Errorf("isWrite/isTransaction(%q) = %v %v, legacy %v %v", q, pq.isWrite(), pq.isTransaction(), wantWrite, wantTxn)
		}

		lt, lerr := legacyTree(q)
		wantR, wantROK := sessionRisksOf(lt, lerr)
		if r, ok := pq.sessionRisks(); r != wantR || ok != wantROK {
			t.Errorf("sessionRisks(%q) = %+v %v, legacy %+v %v", q, r, ok, wantR, wantROK)
		}
		if got, want := pq.statementOps(), statementOpsOf(lt, lerr); !reflect.DeepEqual(got, want) {
			t.Errorf("statementOps(%q) = %v, legacy %v", q, got, want)
		}

		if got, want := pq.fingerprint(), legacyFingerprintQuery(q); got != want {
			t.Errorf("fingerprint(%q) = %s, legacy %s", q, got, want)
		}
		for _, db := range []string{"db", "other"} {
			if got, want := pq.approvalCacheKey(db), legacyApprovalCacheKey(db, q); got != want {
				t.Errorf("approvalCacheKey(%q, %q) = %s, legacy %s", db, q, got, want)
			}
		}
		w, err := pq.keyWalk()
		lw, lerr2 := legacyKeyWalk(q)
		if (err == nil) != (lerr2 == nil) || (err == nil && (!slices.Equal(w.literals, lw.literals) || !slices.Equal(w.params, lw.params))) {
			t.Errorf("keyWalk(%q) differs from legacy", q)
		}

		checkChanges(t, q, queryChanges(pq, true), legacyQueryChanges(q, true))

		text, expanded, complete := prepared.expandParsed(pq)
		lText, lExpanded, lComplete := legacyExpand(prepared, q)
		if text != lText || expanded != lExpanded || complete != lComplete {
			t.Errorf("expand(%q) = %q %v %v, legacy %q %v %v", q, text, expanded, complete, lText, lExpanded, lComplete)
		}
		// Expanding twice gives the same: the shared tree was not rewritten.
		if again, _, _ := prepared.expandParsed(pq); again != text {
			t.Errorf("expand(%q) changed on a second call: %q, then %q", q, text, again)
		}

		var s sessionSettings
		changed := s.note(pq)
		ls, lChanged := legacyNote(q)
		if changed != lChanged || s.text() != ls.text() {
			t.Errorf("note(%q) = %v %q, legacy %v %q", q, changed, s.text(), lChanged, ls.text())
		}
	}
	t.Logf("%d strings compared", len(queries))
}

// checkChanges compares queryChanges with the legacy result by their effect,
// which is all any caller uses: the legacy code returned one empty change per
// statement of a query that prepares, deallocates and discards nothing, and
// queryChanges now returns none for one without those words.
func checkChanges(t *testing.T, q string, got, want []preparedChange) {
	t.Helper()
	if len(got) == 0 {
		for _, c := range want {
			if c != (preparedChange{}) {
				t.Errorf("queryChanges(%q) = none, legacy %+v", q, want)
				return
			}
		}
		return
	}
	if len(got) != len(want) {
		t.Errorf("queryChanges(%q): %d changes, legacy %d", q, len(got), len(want))
		return
	}
	for i := range got {
		g, w := got[i], want[i]
		if g.name != w.name || g.drop != w.drop || g.dropAll != w.dropAll || (g.add == nil) != (w.add == nil) {
			t.Errorf("queryChanges(%q)[%d] = %+v, legacy %+v", q, i, g, w)
			continue
		}
		if g.add != nil && (g.add.size != w.add.size || (g.add.bound == nil) != (w.add.bound == nil) ||
			!reflect.DeepEqual(g.add.argTypes, w.add.argTypes) || !reflect.DeepEqual(g.add.query, w.add.query)) {
			t.Errorf("queryChanges(%q)[%d]: prepared statement differs from legacy", q, i)
		}
	}
}

// Only parsedQuery calls the parser, through the counting wrappers, so the
// count TestParsesPerMessage holds down is every parse the proxy makes.
func TestOnlyParsedQueryParses(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	wrappers := map[string]bool{"pgParse": true, "pgParseToJSON": true, "pgNormalize": true}
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CallExpr:
				switch c := x.Fun.(type) {
				case *ast.SelectorExpr:
					if id, ok := c.X.(*ast.Ident); ok && id.Name == "pg_query" && c.Sel.Name != "Deparse" &&
						f != "pgquery_calls.go" {
						t.Errorf("%s: pg_query.%s called outside pgquery_calls.go", fset.Position(x.Pos()), c.Sel.Name)
					}
				case *ast.Ident:
					// pgQueryTreeVersion parses "SELECT 1" once, at start-up.
					startup := len(x.Args) == 1 && f == "sql_execute.go" && literalText(x.Args[0]) == `"SELECT 1"`
					if wrappers[c.Name] && f != "parsed_query.go" && !startup {
						t.Errorf("%s: %s called outside parsedQuery", fset.Position(x.Pos()), c.Name)
					}
				}
			}
			return true
		})
	}
}

// literalText returns a basic literal's source text, or "".
func literalText(e ast.Expr) string {
	if lit, ok := e.(*ast.BasicLit); ok {
		return lit.Value
	}
	return ""
}
