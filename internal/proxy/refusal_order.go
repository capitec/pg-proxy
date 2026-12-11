package proxy

import (
	"strconv"
	"strings"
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
// FunctionCall) is recorded in order. A refused simple Query or
// FunctionCall rides on a Sync the proxy sends itself: when its
// ReadyForQuery arrives, the refusal is written just before it — unless the
// backend already reported an error in the same cycle, in which case
// Postgres would have skipped the refused message too and the client must
// see exactly one error.
//
// A refused extended-protocol message (Parse, Bind) is answered the way
// Postgres answers a failing one: at once, without waiting for the client's
// Sync or Flush (a client reading after Flush would otherwise wait for
// ever), and with the rest of the batch skipped and an implicit transaction
// rolled back. The proxy sends the backend a Describe of a portal that does
// not exist (sentinelPortal), which the backend answers in its place with
// an ErrorResponse, after everything sent before it, and then skips to the
// Sync. That error is replaced with the refusal. If an earlier message in the
// batch already failed, the backend skips the Describe too and the client
// sees that one error, as from Postgres.
type replyOrder struct {
	mu      sync.Mutex
	pending [][]byte // one entry per expected ReadyForQuery; nil = no refusal
	sawErr  bool     // backend sent ErrorResponse since its last ReadyForQuery

	sent, answered uint64 // ReadyForQuery messages expected, and received
	seq            uint64
	sentinels      []sentinelRefusal
}

// sentinelRefusal is a refusal waiting for its sentinel's ErrorResponse.
type sentinelRefusal struct {
	name    string
	cycle   uint64 // the ReadyForQuery (counted from 0) ending its batch
	refusal []byte
}

// sentinelPortal names the n-th sentinel portal of a session.
func sentinelPortal(n uint64) string { return "pgproxy_refused_" + strconv.FormatUint(n, 10) }

// isSentinelError reports whether e is the backend's answer to a Describe of
// the sentinel portal name.
func isSentinelError(e *pgproto3.ErrorResponse, name string) bool {
	return e.Code == "34000" && strings.Contains(e.Message, `"`+name+`"`)
}

// sentinelMessages is what the proxy sends the backend for a refusal in an
// extended-protocol batch: the Describe, and a Flush for backends that do
// not send errors at once.
func sentinelMessages(name string) []byte {
	return append(encodeMessage(&pgproto3.Describe{ObjectType: 'P', Name: name}), encodeMessage(&pgproto3.Flush{})...)
}

// expect records that the backend will answer with one ReadyForQuery,
// preceded by refusal if refusal is not nil. Call it before the message is
// written to the backend.
func (r *replyOrder) expect(refusal []byte) {
	r.mu.Lock()
	r.pending = append(r.pending, refusal)
	r.sent++
	r.mu.Unlock()
}

// refuseInBatch records refusal for the open extended-protocol batch and
// returns the sentinel portal to Describe in its place. Call it before the
// Describe is written.
func (r *replyOrder) refuseInBatch(refusal []byte) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seq++
	name := sentinelPortal(r.seq)
	r.sentinels = append(r.sentinels, sentinelRefusal{name: name, cycle: r.sent, refusal: refusal})
	return name
}

// beforeBackendMessage returns what must be written to the client ahead of
// msg (nil for nothing), and whether msg itself is replaced by it.
func (r *replyOrder) beforeBackendMessage(msg pgproto3.BackendMessage) (before []byte, drop bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch m := msg.(type) {
	case *pgproto3.ErrorResponse:
		r.sawErr = true
		for i, s := range r.sentinels {
			if isSentinelError(m, s.name) {
				r.sentinels = r.sentinels[i+1:]
				return s.refusal, true
			}
		}
	case *pgproto3.ReadyForQuery:
		sawErr := r.sawErr
		r.sawErr = false
		r.answered++
		// A sentinel its batch skipped will not be answered.
		for len(r.sentinels) > 0 && r.sentinels[0].cycle < r.answered {
			r.sentinels = r.sentinels[1:]
		}
		if len(r.pending) == 0 {
			return nil, false
		}
		refusal := r.pending[0]
		r.pending[0] = nil
		r.pending = r.pending[1:]
		if sawErr {
			return nil, false
		}
		return refusal, false
	}
	return nil, false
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
