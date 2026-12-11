package proxy

import (
	pg_query "github.com/pganalyze/pg_query_go/v6"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// An SQL EXECUTE names a prepared statement; its own text says nothing about
// what it runs. preparedSet keeps the query behind each statement name the
// session prepared, by SQL PREPARE or by a Parse message, so that a Query
// with EXECUTE name(values) is analysed as the statement's query with those
// values in place of its parameters: the same text a client sending the
// query directly would have had analysed.

// Limits on the statements kept per session, by count and by total query
// text. A Parse or PREPARE past them is refused: a statement the proxy does
// not keep could not be analysed when it is bound, and keeping every one
// let a client grow the proxy's memory while the backend's stayed flat.
const (
	maxTrackedPrepared      = 10000
	maxTrackedPreparedBytes = 16 << 20
)

type preparedSQL struct {
	query    *pg_query.Node   // the statement, with $n parameters; nil if not one parseable statement
	argTypes []*pg_query.Node // PREPARE name(types): TypeName nodes, if given
	// bound is set when the statement is analysed at each Bind (see
	// boundStatement), nil when it was analysed when prepared.
	bound *boundStatement
	// opaque: prepared by an SQL PREPARE sent in a Parse message, which
	// runs at some later Execute. Its text is not followed, so a Bind of it
	// is refused rather than run unanalysed.
	opaque bool
	size   int // bytes of query text, counted against maxTrackedPreparedBytes
}

type preparedSet struct {
	m     map[string]*preparedSQL
	bytes int
}

func newPreparedSet() *preparedSet { return &preparedSet{m: map[string]*preparedSQL{}} }

func (s *preparedSet) get(name string) *preparedSQL { return s.m[name] }

// fits reports whether name can be set to a statement of size bytes
// without passing the limits.
func (s *preparedSet) fits(name string, size int) bool {
	count, bytes := len(s.m), s.bytes+size
	if old, ok := s.m[name]; ok {
		count--
		bytes -= old.size
	}
	return count < maxTrackedPrepared && bytes <= maxTrackedPreparedBytes
}

// put sets name, replacing any statement of that name.
func (s *preparedSet) put(name string, p *preparedSQL) {
	s.forget(name)
	s.m[name] = p
	s.bytes += p.size
}

func (s *preparedSet) forget(name string) {
	if old, ok := s.m[name]; ok {
		s.bytes -= old.size
		delete(s.m, name)
	}
}

// forgetIf forgets name only if it is still p (the undo of an addition).
func (s *preparedSet) forgetIf(name string, p *preparedSQL) {
	if s.m[name] == p {
		s.forget(name)
	}
}

func (s *preparedSet) clear() {
	s.m = map[string]*preparedSQL{}
	s.bytes = 0
}

// clearNamed forgets every named statement, as DEALLOCATE ALL does; the
// unnamed statement is not one of them.
func (s *preparedSet) clearNamed() {
	unnamed, ok := s.m[""]
	s.clear()
	if ok {
		s.put("", unnamed)
	}
}

// parsedStatement is the record of a statement prepared with a Parse
// message. bound is nil unless it is analysed at Bind.
func parsedStatement(pq *parsedQuery, bound *boundStatement) *preparedSQL {
	p := &preparedSQL{bound: bound, size: len(pq.sql)}
	if tree, err := pq.protoTree(); err == nil && len(tree.GetStmts()) == 1 {
		p.query = tree.GetStmts()[0].GetStmt()
	}
	return p
}

// recordParse keeps a statement prepared with a Parse message.
func (s *preparedSet) recordParse(name, query string) {
	s.put(name, parsedStatement(newParsedQuery(query), nil))
}

// pgQueryTreeVersion is the parse-tree version of the linked libpg_query.
// Deparse refuses a tree built here without it (pg_query_go 6.2.5 and later).
var pgQueryTreeVersion = func() int32 {
	r, err := pgParse("SELECT 1")
	if err != nil {
		return 0
	}
	return r.GetVersion()
}()

// sqlPrepared is the record of an SQL PREPARE. With analyseAtBind, a
// statement whose LIMIT, OFFSET or function arguments are parameters is
// analysed at each Bind of it, like one prepared with Parse.
func sqlPrepared(ps *pg_query.PrepareStmt, analyseAtBind bool) *preparedSQL {
	p := &preparedSQL{query: ps.GetQuery(), argTypes: ps.GetArgtypes()}
	text, err := pg_query.Deparse(&pg_query.ParseResult{Version: pgQueryTreeVersion, Stmts: []*pg_query.RawStmt{{Stmt: ps.GetQuery()}}})
	if err != nil {
		return p
	}
	p.size = len(text)
	if analyseAtBind {
		if params := approvalKeyParams(text); len(params) > 0 {
			p.bound = &boundStatement{query: text, paramOIDs: argTypeOIDs(ps.GetArgtypes()), params: params}
		}
	}
	return p
}

// argTypeOIDs maps PREPARE parameter types to the integer type OIDs a
// binary Bind value is decoded by; other types are 0 (unspecified).
func argTypeOIDs(types []*pg_query.Node) []uint32 {
	oids := make([]uint32, len(types))
	for i, t := range types {
		names := t.GetTypeName().GetNames()
		if len(names) == 0 || len(t.GetTypeName().GetArrayBounds()) > 0 {
			continue
		}
		switch names[len(names)-1].GetString_().GetSval() {
		case "int8":
			oids[i] = int8OID
		case "int4":
			oids[i] = int4OID
		case "int2":
			oids[i] = int2OID
		}
	}
	return oids
}

// preparedChange is what one statement of a simple Query does to the
// session's prepared statements.
type preparedChange struct {
	add     *preparedSQL // PREPARE name: the statement
	name    string       // PREPARE or DEALLOCATE name
	drop    bool         // DEALLOCATE name
	dropAll bool         // DEALLOCATE ALL, DISCARD ALL
}

// queryChanges returns one change per statement of query, in order; none
// when query does not parse (Postgres then rejects it).
//
// A query with no PREPARE, DEALLOCATE or DISCARD gets none either, without
// being parsed: one empty change per statement changes nothing, and every
// caller treats it as it does none.
func queryChanges(pq *parsedQuery, analyseAtBind bool) []preparedChange {
	if !mayNameStatements(pq.sql) {
		return nil
	}
	tree, err := pq.protoTree()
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

// applyChange applies c, without limits or undo.
func (s *preparedSet) applyChange(c preparedChange) {
	switch {
	case c.add != nil:
		s.put(c.name, c.add)
	case c.drop:
		s.forget(c.name)
	case c.dropAll:
		s.clear()
	}
}

// applyQuery records what a Query sent to the server does to prepared
// statements: PREPARE, DEALLOCATE, DEALLOCATE ALL and DISCARD ALL, in order.
func (s *preparedSet) applyQuery(query string) {
	changes := queryChanges(newParsedQuery(query), false)
	for _, c := range changes {
		s.applyChange(c)
	}
}

func (s *preparedSet) apply(n *pg_query.Node) {
	switch {
	case n.GetPrepareStmt() != nil:
		ps := n.GetPrepareStmt()
		s.put(ps.GetName(), &preparedSQL{query: ps.GetQuery(), argTypes: ps.GetArgtypes()})
	case n.GetDeallocateStmt() != nil:
		if d := n.GetDeallocateStmt(); d.GetIsall() {
			s.clear()
		} else {
			s.forget(d.GetName())
		}
	case n.GetDiscardStmt() != nil:
		if n.GetDiscardStmt().GetTarget() == pg_query.DiscardMode_DISCARD_ALL {
			s.clear()
		}
	}
}

// expand returns query with every EXECUTE of a known statement replaced by
// the statement's query, its parameters replaced by the EXECUTE's values
// (cast to the PREPARE's parameter types). expanded is false when there was
// nothing to replace; complete is false when some EXECUTE names a statement
// this session does not know. A statement prepared or deallocated earlier in
// the same query counts from there on.
func (s *preparedSet) expand(query string) (text string, expanded, complete bool) {
	return s.expandParsed(newParsedQuery(query))
}

// expandParsed is expand for pq. A query that cannot contain an EXECUTE is
// returned as it is without being parsed, as expand would return it after
// parsing. The rewrite is made on a copy of pq's shared tree.
func (s *preparedSet) expandParsed(pq *parsedQuery) (text string, expanded, complete bool) {
	query := pq.sql
	if !mayNameStatements(query) {
		return query, false, true
	}
	shared, err := pq.protoTree()
	if err != nil {
		return query, false, true
	}
	tree, ok := proto.Clone(shared).(*pg_query.ParseResult)
	if !ok {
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

// substituteParams returns a copy of p's query with $n replaced by values[n-1].
func substituteParams(p *preparedSQL, values []*pg_query.Node) *pg_query.Node {
	q, ok := proto.Clone(p.query).(*pg_query.Node)
	if !ok {
		return nil
	}
	rewriteNodes(q.ProtoReflect(), func(n *pg_query.Node) *pg_query.Node {
		ref := n.GetParamRef()
		if ref == nil {
			return nil
		}
		i := int(ref.GetNumber()) - 1
		if i < 0 || i >= len(values) {
			return nil
		}
		v, ok := proto.Clone(values[i]).(*pg_query.Node)
		if !ok {
			return nil
		}
		if i < len(p.argTypes) {
			if tn := p.argTypes[i].GetTypeName(); tn != nil {
				return &pg_query.Node{Node: &pg_query.Node_TypeCast{TypeCast: &pg_query.TypeCast{Arg: v, TypeName: tn, Location: -1}}}
			}
		}
		return v
	})
	return q
}

var nodeDescriptor = (&pg_query.Node{}).ProtoReflect().Descriptor()

// rewriteNodes walks m and replaces each Node for which f returns non-nil.
// A replacement is not walked again.
func rewriteNodes(m protoreflect.Message, f func(*pg_query.Node) *pg_query.Node) {
	type field struct {
		fd protoreflect.FieldDescriptor
		v  protoreflect.Value
	}
	var fields []field
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if fd.Kind() == protoreflect.MessageKind && !fd.IsMap() {
			fields = append(fields, field{fd, v})
		}
		return true
	})
	visit := func(sub protoreflect.Message, set func(protoreflect.Message)) {
		if sub.Descriptor() == nodeDescriptor {
			if n, ok := sub.Interface().(*pg_query.Node); ok {
				if r := f(n); r != nil {
					set(r.ProtoReflect())
					return
				}
			}
		}
		rewriteNodes(sub, f)
	}
	for _, x := range fields {
		if x.fd.IsList() {
			l := x.v.List()
			for i := 0; i < l.Len(); i++ {
				visit(l.Get(i).Message(), func(r protoreflect.Message) { l.Set(i, protoreflect.ValueOfMessage(r)) })
			}
			continue
		}
		fd := x.fd
		visit(x.v.Message(), func(r protoreflect.Message) { m.Set(fd, protoreflect.ValueOfMessage(r)) })
	}
}
