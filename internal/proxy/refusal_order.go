package proxy

import (
	"sync"

	"github.com/jackc/pgx/v5/pgproto3"
)

// replyOrder keeps the proxy's own refusals in their place among the
// backend's replies.
//
// A client may pipeline: send several statements, or a whole extended-
// protocol batch, before reading any reply. When the proxy refuses one of
// them, the backend has not yet answered the ones before it, so writing the
// refusal straight away would put it ahead of their results and the client
// would attribute it to the wrong statement.
//
// Every message that makes the backend send ReadyForQuery (Query, Sync,
// FunctionCall) is recorded in order. A refusal rides on one of those: the
// client's own Sync for a refused extended-protocol message, or a Sync the
// proxy sends itself for a refused simple Query or FunctionCall. When that
// ReadyForQuery arrives, the refusal is written just before it — unless the
// backend already reported an error in the same cycle, in which case
// Postgres would have skipped the refused message too and the client must
// see exactly one error.
type replyOrder struct {
	mu      sync.Mutex
	pending [][]byte // one entry per expected ReadyForQuery; nil = no refusal
	sawErr  bool     // backend sent ErrorResponse since its last ReadyForQuery
}

// expect records that the backend will answer with one ReadyForQuery,
// preceded by refusal if refusal is not nil. Call it before the message is
// written to the backend.
func (r *replyOrder) expect(refusal []byte) {
	r.mu.Lock()
	r.pending = append(r.pending, refusal)
	r.mu.Unlock()
}

// beforeBackendMessage returns what must be written to the client ahead of
// msg (nil for nothing).
func (r *replyOrder) beforeBackendMessage(msg pgproto3.BackendMessage) []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch msg.(type) {
	case *pgproto3.ErrorResponse:
		r.sawErr = true
	case *pgproto3.ReadyForQuery:
		sawErr := r.sawErr
		r.sawErr = false
		if len(r.pending) == 0 {
			return nil
		}
		refusal := r.pending[0]
		r.pending[0] = nil
		r.pending = r.pending[1:]
		if sawErr {
			return nil
		}
		return refusal
	}
	return nil
}

// producesReadyForQuery reports whether the backend answers msg with
// ReadyForQuery.
func producesReadyForQuery(msg pgproto3.FrontendMessage) bool {
	switch msg.(type) {
	case *pgproto3.Query, *pgproto3.Sync, *pgproto3.FunctionCall:
		return true
	}
	return false
}

// syncMessage is an encoded Sync, which the backend answers with
// ReadyForQuery in any state.
var syncMessage = []byte{'S', 0, 0, 0, 4}
