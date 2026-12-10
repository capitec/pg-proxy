package proxy

import (
	"log/slog"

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

// maxTrackedPrepared bounds the statements kept per session. Past it, a new
// statement is not kept and its EXECUTE is analysed on its own text.
const maxTrackedPrepared = 10000

type preparedSQL struct {
	query    *pg_query.Node   // the statement, with $n parameters
	argTypes []*pg_query.Node // PREPARE name(types): TypeName nodes, if given
}

type preparedSet struct {
	m    map[string]*preparedSQL
	full bool // a statement was not kept: logged once
}

func newPreparedSet() *preparedSet { return &preparedSet{m: map[string]*preparedSQL{}} }

func (s *preparedSet) add(name string, p *preparedSQL) {
	if _, ok := s.m[name]; !ok && len(s.m) >= maxTrackedPrepared {
		if !s.full {
			s.full = true
			slog.Warn("too many prepared statements in one session; EXECUTE of further ones is analysed on its own text",
				"limit", maxTrackedPrepared)
		}
		return
	}
	s.m[name] = p
}

// recordParse keeps a named statement prepared with a Parse message.
func (s *preparedSet) recordParse(name, query string) {
	if name == "" {
		return
	}
	delete(s.m, name)
	tree, err := pg_query.Parse(query)
	if err != nil || len(tree.GetStmts()) != 1 {
		return
	}
	s.add(name, &preparedSQL{query: tree.GetStmts()[0].GetStmt()})
}

func (s *preparedSet) forget(name string) { delete(s.m, name) }

// applyQuery records what a Query sent to the server does to prepared
// statements: PREPARE, DEALLOCATE, DEALLOCATE ALL and DISCARD ALL, in order.
func (s *preparedSet) applyQuery(query string) {
	tree, err := pg_query.Parse(query)
	if err != nil {
		return
	}
	for _, raw := range tree.GetStmts() {
		s.apply(raw.GetStmt())
	}
}

func (s *preparedSet) apply(n *pg_query.Node) {
	switch {
	case n.GetPrepareStmt() != nil:
		ps := n.GetPrepareStmt()
		s.add(ps.GetName(), &preparedSQL{query: ps.GetQuery(), argTypes: ps.GetArgtypes()})
	case n.GetDeallocateStmt() != nil:
		if d := n.GetDeallocateStmt(); d.GetIsall() {
			s.m = map[string]*preparedSQL{}
		} else {
			delete(s.m, d.GetName())
		}
	case n.GetDiscardStmt() != nil:
		if n.GetDiscardStmt().GetTarget() == pg_query.DiscardMode_DISCARD_ALL {
			s.m = map[string]*preparedSQL{}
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
	tree, err := pg_query.Parse(query)
	if err != nil {
		return query, false, true
	}
	cur := &preparedSet{m: make(map[string]*preparedSQL, len(s.m)), full: true}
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
			if p == nil {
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
