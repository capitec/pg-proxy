package proxy

import (
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgproto3"
)

func TestStmtLedger(t *testing.T) {
	l := newStmtLedger()
	var undone []string
	undo := func(n string) func() { return func() { undone = append(undone, n) } }

	l.enter(ledgerParse, "a", undo("a"))
	if l.unansweredBefore([]string{"a"}, false) {
		t.Fatal("an addition in the open batch counts as earlier")
	}
	l.enter(ledgerParse, "b", undo("b"))
	l.enter(ledgerEnd, "", nil)
	if !l.unansweredBefore([]string{"b"}, false) || l.unansweredBefore([]string{"c"}, false) {
		t.Fatal("ended batch's additions not found by name")
	}
	l.observe(&pgproto3.ParseComplete{}) // a done
	l.observe(&pgproto3.ErrorResponse{}) // b failed
	if l.unansweredBefore([]string{"a", "b"}, false) {
		t.Fatal("answered additions still pending")
	}
	l.runUndos()
	if strings.Join(undone, ",") != "b" {
		t.Fatalf("undone %q, want only b", undone)
	}
	l.observe(&pgproto3.ReadyForQuery{TxStatus: 'I'})

	// Entries a ReadyForQuery arrives before are kept, never undone.
	l.enter(ledgerParse, "c", undo("c"))
	l.enter(ledgerEnd, "", nil)
	l.observe(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	l.runUndos()
	if len(l.entries) != 0 || l.closedUndos != 0 || l.open != 0 || strings.Join(undone, ",") != "b" {
		t.Fatalf("ledger not settled: %d entries, %d closed, %d open, undone %q", len(l.entries), l.closedUndos, l.open, undone)
	}

	// A simple Query's statements: those answered before the error stay.
	l.enter(ledgerStatement, "p1", undo("p1"))
	l.enter(ledgerStatement, "", nil)
	l.enter(ledgerStatement, "p2", undo("p2"))
	l.enter(ledgerEnd, "", nil)
	l.observe(&pgproto3.CommandComplete{})
	l.observe(&pgproto3.ErrorResponse{})
	l.observe(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	l.runUndos()
	if strings.Join(undone, ",") != "b,p2" {
		t.Fatalf("undone %q, want b,p2", undone)
	}
}
