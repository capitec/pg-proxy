package proxy

import (
	"strings"

	"github.com/jackc/pgx/v5/pgproto3"

	"pgproxy/internal/config"
)

// statementNames returns the statements whose records a client message is
// checked or analysed against (see stmtLedger.settle). pq is a Query's or
// Parse's text (messageQuery).
func statementNames(msg pgproto3.FrontendMessage, pq *parsedQuery) []string {
	switch m := msg.(type) {
	case *pgproto3.Parse:
		return []string{m.Name}
	case *pgproto3.Bind:
		return []string{m.PreparedStatement}
	case *pgproto3.Query:
		if !mayNameStatements(m.String) {
			return nil
		}
		var names []string
		for _, op := range pq.statementOps() {
			if op.kind == sqlPrepare || op.kind == sqlExecute {
				names = append(names, op.name)
			}
		}
		return names
	}
	return nil
}

// mayNameStatements is a cheap test that query might PREPARE, EXECUTE,
// DEALLOCATE or DISCARD, before it is parsed for them.
func mayNameStatements(query string) bool {
	q := strings.ToLower(query)
	return strings.Contains(q, "prepare") || strings.Contains(q, "execute") ||
		strings.Contains(q, "deallocate") || strings.Contains(q, "discard")
}

// statementRefusal returns the refusal for a message the statement records
// say cannot run as analysed, or nil. changes are a Query's (queryChanges).
func (p *Proxy) statementRefusal(msg pgproto3.FrontendMessage, prepared *preparedSet, changes []preparedChange) []byte {
	switch m := msg.(type) {
	case *pgproto3.Parse, *pgproto3.Query:
		return checkStatementChanges(msg, prepared, changes)
	case *pgproto3.Bind:
		if p.mode != config.ModeBlocking {
			return nil
		}
		st := prepared.get(m.PreparedStatement)
		switch {
		case st == nil:
			// Not on the backend either, unless prepared a way the proxy does
			// not follow: either way it cannot be analysed.
			return statementMissingError(m.PreparedStatement)
		case st.opaque:
			return opaqueStatementError(m.PreparedStatement)
		}
	}
	return nil
}

// checkStatementChanges refuses a Parse or a Query's PREPARE (changes) of a
// name the session holds, as Postgres does: forwarding it would have the
// backend keep the old statement while the record said the new one. It
// also refuses one past the limits on the records.
func checkStatementChanges(msg pgproto3.FrontendMessage, prepared *preparedSet, changes []preparedChange) []byte {
	switch m := msg.(type) {
	case *pgproto3.Parse:
		if m.Name != "" && prepared.get(m.Name) != nil {
			return duplicateStatementError(m.Name)
		}
		if !prepared.fits(m.Name, len(m.Query)) {
			return tooManyStatementsError()
		}
	case *pgproto3.Query:
		// Check the PREPAREs against the records as they will be when each
		// one runs.
		sim := &preparedSet{m: make(map[string]*preparedSQL, len(prepared.m)), bytes: prepared.bytes}
		for k, v := range prepared.m {
			sim.m[k] = v
		}
		for _, c := range changes {
			if c.add != nil {
				if sim.get(c.name) != nil {
					return duplicateStatementError(c.name)
				}
				if !sim.fits(c.name, c.add.size) {
					return tooManyStatementsError()
				}
			}
			sim.applyChange(c)
		}
	}
	return nil
}

// recordStatements updates the statement records for a message about to be
// forwarded, and enters it in the ledger with the undo of what it adds.
// pq is a Query's or Parse's text (messageQuery); parsed is a Parse's
// statement to analyse at Bind, or nil.
func recordStatements(msg pgproto3.FrontendMessage, pq *parsedQuery, prepared *preparedSet, ledger *stmtLedger, changes []preparedChange, parsed *boundStatement) {
	switch m := msg.(type) {
	case *pgproto3.Parse:
		name := m.Name
		// An SQL PREPARE, DEALLOCATE or DISCARD in the text runs at some
		// later Execute, or never: what it adds is opaque (refused at Bind)
		// and what it drops is dropped now.
		if mayNameStatements(m.Query) {
			for _, op := range pq.statementOps() {
				switch op.kind {
				case sqlPrepare:
					if op.name != name && prepared.fits(op.name, 0) {
						prepared.put(op.name, &preparedSQL{opaque: true})
					}
				case sqlDeallocate:
					prepared.forget(op.name)
				case sqlDropAll:
					prepared.clearNamed()
				}
			}
		}
		entry := parsedStatement(pq, parsed)
		prepared.put(name, entry)
		ledger.enter(ledgerParse, name, func() { prepared.forgetIf(name, entry) })
	case *pgproto3.Query:
		// A simple Query destroys the unnamed statement.
		prepared.forget("")
		adds := false
		for _, c := range changes {
			adds = adds || c.add != nil
		}
		for _, c := range changes {
			prepared.applyChange(c)
			if !adds {
				continue
			}
			var undo func()
			if c.add != nil {
				name, add := c.name, c.add
				undo = func() { prepared.forgetIf(name, add) }
			}
			ledger.enter(ledgerStatement, c.name, undo)
		}
		ledger.enter(ledgerEnd, "", nil)
	case *pgproto3.Close:
		if m.ObjectType == 'S' {
			prepared.forget(m.Name)
		}
		ledger.enterMessage(msg)
	default:
		ledger.enterMessage(msg)
	}
}

func tooManyStatementsError() []byte {
	return encodeMessage(&pgproto3.ErrorResponse{
		Severity: "ERROR", SeverityUnlocalized: "ERROR", Code: "54000",
		Message: "too many prepared statements in this session",
		Detail:  "The proxy keeps every prepared statement to analyse it when it is bound, up to a limit per session.",
		Hint:    "Close (DEALLOCATE) statements that are no longer used.",
	})
}

func statementMissingError(name string) []byte {
	msg := "prepared statement \"" + name + "\" does not exist"
	if name == "" {
		msg = "unnamed prepared statement does not exist"
	}
	return encodeMessage(&pgproto3.ErrorResponse{
		Severity: "ERROR", SeverityUnlocalized: "ERROR", Code: "26000", Message: msg,
	})
}

func opaqueStatementError(name string) []byte {
	return encodeMessage(&pgproto3.ErrorResponse{
		Severity: "ERROR", SeverityUnlocalized: "ERROR", Code: "0A000",
		Message: "prepared statement \"" + name + "\" cannot be analysed",
		Detail:  "It was prepared by an SQL PREPARE sent in an extended-protocol message, whose effect the proxy does not follow.",
		Hint:    "Send PREPARE as a simple query, or prepare the statement with a Parse message.",
	})
}
