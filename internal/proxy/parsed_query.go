package proxy

import (
	"encoding/json"
	"strings"

	"github.com/jackc/pgx/v5/pgproto3"
	pg_query "github.com/pganalyze/pg_query_go/v6"
)

// parsedQuery is one query text and what the proxy derives from parsing it,
// each computed on first use and then kept, so that a client message is
// parsed once however many checks look at it. A message used to be parsed
// seven to eleven times: classification, the fingerprint (twice), the
// approval cache key, the session policy, the prepared-statement records
// and EXECUTE expansion each parsed it again, and each decoded the JSON
// tree again, which costs more than the parse itself.
//
// Every result is the same function of sql as the code that computed it
// before, so sharing them changes nothing but the work done. The forms:
//
//   - the JSON tree (pgParseToJSON, decoded with UseNumber) is read by
//     classify, sessionRisks, statementOps and the approval key walk, none of
//     which modifies it or looks at a number's Go type;
//   - the protobuf tree (pgParse) is read by queryChanges, parsedStatement,
//     sessionSettings.note and expand. It is shared and must not be modified:
//     expand rewrites a copy;
//   - the normalized text (pgNormalize) feeds the fingerprint and the
//     approval cache key.
//
// libpg_query offers no way to get one form from another, so a message that
// needs all three is parsed three times; most need two (see
// TestParsesPerMessage).
//
// A parsedQuery belongs to the goroutine handling the message; it is not
// safe for concurrent use. Text that is rewritten (an EXECUTE expanded, a
// bound statement with its values, a masked query) is new text and gets its
// own parsedQuery.
type parsedQuery struct {
	sql string

	jsonDone bool
	jsonTree any
	jsonErr  error

	treeDone bool
	tree     *pg_query.ParseResult
	treeErr  error

	normDone bool
	norm     string
	normErr  error

	fp string // fingerprint; "" until computed

	classDone bool
	class     queryClass
	classOK   bool

	risksDone bool
	risks     sessionRisks
	risksOK   bool

	keyDone bool
	key     *keyWalk
	keyErr  error

	opsDone bool
	ops     []sqlStmtOp
}

func newParsedQuery(sql string) *parsedQuery { return &parsedQuery{sql: sql} }

// messageQuery returns the parsedQuery of a Query or Parse message's text,
// and nil for any other message.
func messageQuery(msg pgproto3.FrontendMessage) *parsedQuery {
	switch m := msg.(type) {
	case *pgproto3.Query:
		return newParsedQuery(m.String)
	case *pgproto3.Parse:
		return newParsedQuery(m.Query)
	}
	return nil
}

// json returns the JSON parse tree, decoded with UseNumber.
func (pq *parsedQuery) json() (any, error) {
	if !pq.jsonDone {
		pq.jsonDone = true
		raw, err := pgParseToJSON(pq.sql)
		if err != nil {
			pq.jsonErr = err
			return nil, err
		}
		dec := json.NewDecoder(strings.NewReader(raw))
		dec.UseNumber()
		var root any
		if err := dec.Decode(&root); err != nil {
			pq.jsonErr = err
			return nil, err
		}
		pq.jsonTree = root
	}
	return pq.jsonTree, pq.jsonErr
}

// protoTree returns the protobuf parse tree. Callers must not modify it.
func (pq *parsedQuery) protoTree() (*pg_query.ParseResult, error) {
	if !pq.treeDone {
		pq.treeDone = true
		pq.tree, pq.treeErr = pgParse(pq.sql)
	}
	return pq.tree, pq.treeErr
}

// normalized returns pg_query's normalized text (constants as $n).
func (pq *parsedQuery) normalized() (string, error) {
	if !pq.normDone {
		pq.normDone = true
		pq.norm, pq.normErr = pgNormalize(pq.sql)
	}
	return pq.norm, pq.normErr
}
