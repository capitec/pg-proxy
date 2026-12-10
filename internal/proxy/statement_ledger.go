package proxy

import (
	"sync"

	"github.com/jackc/pgx/v5/pgproto3"
)

// The proxy keeps its own record of the statements prepared on a backend
// connection, so it can analyse what a Bind or an SQL EXECUTE will run. The
// record changes when a message is forwarded, but the backend may not carry
// the message out: it fails (a duplicate name, a missing table), or is
// skipped because an earlier message in its batch failed. A record the
// backend does not share is how a Bind ran one statement while the proxy
// analysed another.
//
// stmtLedger follows the backend's answers to the forwarded messages. A
// message that adds a statement is entered with an undo, which runs when
// the backend reports an error before carrying the message out. Removing a
// statement needs no undo: a statement the proxy has forgotten is refused
// at Bind, never run unanalysed. A message naming a statement whose addition
// in an earlier batch is still unanswered waits for that answer, so a
// pipelined Bind is not analysed against a record that is about to be undone.

// ledgerKind is the reply that answers a ledger entry.
type ledgerKind uint8

const (
	ledgerParse     ledgerKind = iota // ParseComplete
	ledgerClose                       // CloseComplete
	ledgerExecute                     // CommandComplete, EmptyQueryResponse or PortalSuspended
	ledgerStatement                   // one statement of a simple Query: CommandComplete
	ledgerEnd                         // ReadyForQuery: a Sync, a Query or a FunctionCall
)

type ledgerEntry struct {
	kind ledgerKind
	name string // the statement an addition adds
	undo func() // nil: nothing to undo
}

// stmtLedger is shared by the goroutine that forwards client messages (which
// enters them and runs the undos) and the one reading the backend (which
// records the answers).
type stmtLedger struct {
	mu      sync.Mutex
	entries []ledgerEntry
	open    int // trailing entries of the batch not yet ended
	// closedUndos counts additions in ended batches, so the common case
	// (nothing pending from an earlier batch) is answered without a scan.
	closedUndos int
	undos       []func()      // failed additions, in the order they were entered
	changed     chan struct{} // closed when an entry is answered
}

func newStmtLedger() *stmtLedger {
	return &stmtLedger{changed: make(chan struct{})}
}

// enter records a message about to be forwarded. Call it before the write,
// so the answer cannot arrive first.
func (l *stmtLedger) enter(kind ledgerKind, name string, undo func()) {
	l.mu.Lock()
	l.entries = append(l.entries, ledgerEntry{kind: kind, name: name, undo: undo})
	if kind == ledgerEnd {
		for _, e := range l.entries[len(l.entries)-1-l.open:] {
			if e.undo != nil {
				l.closedUndos++
			}
		}
		l.open = 0
	} else {
		l.open++
	}
	l.mu.Unlock()
}

// enterMessage enters a forwarded frontend message by its type; messages
// with no answer the ledger follows are ignored.
func (l *stmtLedger) enterMessage(msg pgproto3.FrontendMessage) {
	switch msg.(type) {
	case *pgproto3.Parse:
		l.enter(ledgerParse, "", nil)
	case *pgproto3.Close:
		l.enter(ledgerClose, "", nil)
	case *pgproto3.Execute:
		l.enter(ledgerExecute, "", nil)
	case *pgproto3.Sync, *pgproto3.FunctionCall, *pgproto3.Query:
		l.enter(ledgerEnd, "", nil)
	}
}

// observe records a backend message.
func (l *stmtLedger) observe(msg pgproto3.BackendMessage) {
	l.mu.Lock()
	defer l.mu.Unlock()
	answered := false
	switch msg.(type) {
	case *pgproto3.ParseComplete:
		answered = l.answerLocked(ledgerParse)
	case *pgproto3.CloseComplete:
		answered = l.answerLocked(ledgerClose)
	case *pgproto3.CommandComplete, *pgproto3.EmptyQueryResponse, *pgproto3.PortalSuspended:
		answered = l.answerLocked(ledgerExecute) || l.answerLocked(ledgerStatement)
	case *pgproto3.ErrorResponse:
		// Everything up to the end of the batch is skipped by the backend.
		for len(l.entries) > 0 && l.entries[0].kind != ledgerEnd {
			if u := l.entries[0].undo; u != nil {
				l.undos = append(l.undos, u)
			}
			l.popLocked()
			answered = true
		}
	case *pgproto3.ReadyForQuery:
		// Entries still open here were answered by something not followed
		// (or not at all): they are kept. Forgetting a statement the backend
		// has would be the unsafe direction.
		for len(l.entries) > 0 {
			k := l.entries[0].kind
			l.popLocked()
			answered = true
			if k == ledgerEnd {
				break
			}
		}
	}
	if answered {
		close(l.changed)
		l.changed = make(chan struct{})
	}
}

func (l *stmtLedger) answerLocked(k ledgerKind) bool {
	if len(l.entries) == 0 || l.entries[0].kind != k {
		return false
	}
	l.popLocked()
	return true
}

func (l *stmtLedger) popLocked() {
	if l.open == len(l.entries) {
		l.open--
	} else if l.entries[0].undo != nil {
		l.closedUndos--
	}
	l.entries[0] = ledgerEntry{}
	l.entries = l.entries[1:]
}

// takeUndos returns the undos of failed additions, to run in reverse order.
func (l *stmtLedger) takeUndos() []func() {
	l.mu.Lock()
	defer l.mu.Unlock()
	u := l.undos
	l.undos = nil
	return u
}

// runUndos runs the undos of failed additions, newest first.
func (l *stmtLedger) runUndos() {
	u := l.takeUndos()
	for i := len(u) - 1; i >= 0; i-- {
		u[i]()
	}
}

// unansweredBefore reports whether an addition of one of names (any name if
// all), entered in a batch that has ended, is still unanswered.
func (l *stmtLedger) unansweredBefore(names []string, all bool) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closedUndos == 0 {
		return false
	}
	for _, e := range l.entries[:len(l.entries)-l.open] {
		if e.undo == nil {
			continue
		}
		if all {
			return true
		}
		for _, n := range names {
			if e.name == n {
				return true
			}
		}
	}
	return false
}

// settle waits until no addition of names (any name if all) from an ended
// batch is unanswered, then runs the undos of failed additions. False means
// done closed first.
func (l *stmtLedger) settle(names []string, all bool, done <-chan struct{}) bool {
	for {
		l.mu.Lock()
		changed := l.changed
		l.mu.Unlock()
		if !l.unansweredBefore(names, all) {
			l.runUndos()
			return true
		}
		select {
		case <-changed:
		case <-done:
			return false
		}
	}
}
