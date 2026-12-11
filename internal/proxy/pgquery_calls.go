package proxy

import (
	"sync/atomic"

	pg_query "github.com/pganalyze/pg_query_go/v6"
)

// Every call this package makes into libpg_query's parser goes through these
// wrappers, so that the number of parses per client message can be measured
// and held down by a test (TestParsesPerMessage). Each one parses the whole
// query text in C, which costs far more than anything else the proxy does
// with a message before it reaches the analyzer.
//
// pgQueryCalls counts them, process-wide.
var pgQueryCalls atomic.Int64

func pgParse(sql string) (*pg_query.ParseResult, error) {
	pgQueryCalls.Add(1)
	return pg_query.Parse(sql)
}

func pgParseToJSON(sql string) (string, error) {
	pgQueryCalls.Add(1)
	return pg_query.ParseToJSON(sql)
}

func pgNormalize(sql string) (string, error) {
	pgQueryCalls.Add(1)
	return pg_query.Normalize(sql)
}
