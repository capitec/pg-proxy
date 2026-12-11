package proxy

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"sync"

	"github.com/jackc/pgx/v5/pgproto3"
)

// Shunt mode talks to two backends, the fast node and the shunt node, over
// one client connection. Prepared statements and portals live on one
// backend, and the client reads all replies as one ordered stream, so the
// routing keeps three rules:
//
//   - A batch (the extended-protocol messages up to and including Sync, or a
//     single Query) runs on one node. A Bind, Describe or Execute goes where
//     its batch went, never on its own to the other node, where the statement
//     does not exist or, for the unnamed statement, is an older one.
//   - A statement is copied to the node a batch needs it on. The copy is
//     prepared by the proxy under its own name and its ParseComplete is not
//     shown to the client.
//   - A batch starts on a node only when the other node has answered
//     everything sent to it, so replies reach the client in the order sent.
//
// A statement whose LIMIT, OFFSET or function arguments are parameters is
// analysed at each Bind with the bound values (see boundStatement), and the
// Bind's batch goes to the node that analysis chooses.

type shuntNode int

const (
	fastNode shuntNode = iota
	slowNode
)

func (n shuntNode) String() string {
	if n == slowNode {
		return "shunt"
	}
	return "fast"
}

func (n shuntNode) other() shuntNode { return 1 - n }

// pendingReply is one ReadyForQuery a node owes: the end of one batch. The
// refusal is written to the client ahead of it (unless the node reported an
// error of its own in the batch), and the counts are replies to messages the
// proxy added, which the client must not see.
type pendingReply struct {
	refusal   []byte
	dropParse int
	dropClose int
	// A refusal in the batch is sent to the node as a Describe of this
	// sentinel portal; its ErrorResponse is replaced by sentinelRefusal
	// (see replyOrder).
	sentinel        string
	sentinelRefusal []byte
	// silent: a batch the proxy sent on its own (replayed SETs), none of
	// whose replies the client sees.
	silent bool
}

// nodeReplies follows one node's reply stream.
type nodeReplies struct {
	mu      sync.Mutex
	pending []*pendingReply
	sawErr  bool
	idle    chan struct{} // closed while nothing is pending
}

func newNodeReplies() *nodeReplies {
	idle := make(chan struct{})
	close(idle)
	return &nodeReplies{idle: idle}
}

// begin records that a batch is starting on the node.
func (r *nodeReplies) begin() *pendingReply {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.pending) == 0 {
		r.idle = make(chan struct{})
	}
	e := &pendingReply{}
	r.pending = append(r.pending, e)
	return e
}

// change applies fn to e under the lock the reader uses.
func (r *nodeReplies) change(fn func()) {
	r.mu.Lock()
	fn()
	r.mu.Unlock()
}

// filter is called by the node's reader for each message: it returns what to
// write to the client first, and whether msg itself is the reply to a
// message the proxy added.
func (r *nodeReplies) filter(msg pgproto3.BackendMessage) (before []byte, drop bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var head *pendingReply
	if len(r.pending) > 0 {
		head = r.pending[0]
	}
	if head != nil && head.silent {
		switch m := msg.(type) {
		case *pgproto3.ErrorResponse:
			slog.Warn("replaying the client's settings on the shunt node failed", "error", m.Message)
		case *pgproto3.ReadyForQuery:
			r.sawErr = false
			r.pending[0] = nil
			r.pending = r.pending[1:]
			if len(r.pending) == 0 {
				close(r.idle)
			}
		}
		return nil, true
	}
	switch m := msg.(type) {
	case *pgproto3.ErrorResponse:
		r.sawErr = true
		if head != nil && head.sentinel != "" && isSentinelError(m, head.sentinel) {
			head.sentinel = ""
			return head.sentinelRefusal, true
		}
	case *pgproto3.ParseComplete:
		if head != nil && head.dropParse > 0 {
			head.dropParse--
			return nil, true
		}
	case *pgproto3.CloseComplete:
		if head != nil && head.dropClose > 0 {
			head.dropClose--
			return nil, true
		}
	case *pgproto3.ReadyForQuery:
		sawErr := r.sawErr
		r.sawErr = false
		if head == nil {
			return nil, false
		}
		r.pending[0] = nil
		r.pending = r.pending[1:]
		if len(r.pending) == 0 {
			close(r.idle)
		}
		if !sawErr {
			return head.refusal, false
		}
	}
	return nil, false
}

// busy reports whether the node owes replies.
func (r *nodeReplies) busy() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.pending) > 0
}

// waitIdle waits until the node owes nothing; false if done closes first.
func (r *nodeReplies) waitIdle(done <-chan struct{}) bool {
	r.mu.Lock()
	idle := r.idle
	r.mu.Unlock()
	select {
	case <-idle:
		return true
	case <-done:
		return false
	}
}

// shuntStatement is a statement the client prepared.
type shuntStatement struct {
	parse *pgproto3.Parse      // as forwarded (masked)
	bound *boundStatement      // analysed at Bind; nil when analysed at Parse
	home  shuntNode            // node the client's Parse went to
	local map[shuntNode]string // the statement's name on each node holding it
}

// errShuntUnavailable means the shunt node could not be reached.
var errShuntUnavailable = errors.New("shunt node unavailable")

// shuntRouter is the client reader's routing state. It is used by that
// goroutine only; nodeReplies is what it shares with the node readers.
type shuntRouter struct {
	p                                          *Proxy
	database, clientIP, username, analysisRole string

	fastConn   net.Conn
	fastLedger *stmtLedger
	getShunt   func() (net.Conn, *stmtLedger, error)
	replies    [2]*nodeReplies
	done       <-chan struct{}
	closeDone  func(string)

	stmts      map[string]*shuntStatement
	sqlStmts   map[string]shuntNode // statements prepared with SQL PREPARE, by node
	prepared   *preparedSet         // statement texts, for analysing EXECUTE
	pinned     bool
	batchNode  shuntNode
	batchEntry *pendingReply

	skipUntilSync bool
	sentinelSeq   uint64

	lazyClose   [2][]string // proxy copies to close at the node's next batch
	shuntConn   net.Conn    // connection the shunt-node copies were made on
	shuntLedger *stmtLedger // that connection's ledger
	copySeq     int

	// The client's session settings (SET, RESET), replayed on the shunt
	// connection before a batch when they changed since it last had them.
	settings      sessionSettings
	settingsStale bool
}

// conn returns the node's connection. A new shunt connection has none of
// the statements the old one had.
func (r *shuntRouter) conn(n shuntNode) (net.Conn, *stmtLedger, error) {
	if n == fastNode {
		return r.fastConn, r.fastLedger, nil
	}
	c, l, err := r.getShunt()
	if err != nil {
		return nil, nil, err
	}
	if c != r.shuntConn {
		r.shuntConn, r.shuntLedger = c, l
		r.settingsStale = true
		r.lazyClose[slowNode] = nil
		for name, st := range r.stmts {
			delete(st.local, slowNode)
			if st.home == slowNode && len(st.local) == 0 {
				// It existed only on the lost connection.
				delete(r.stmts, name)
				r.prepared.forget(name)
			}
		}
		for name, sn := range r.sqlStmts {
			if sn == slowNode {
				delete(r.sqlStmts, name)
				r.prepared.forget(name)
			}
		}
	}
	return c, l, nil
}

// ledgers are the nodes' statement ledgers; the shunt node's is nil before
// it is first used.
func (r *shuntRouter) ledgers() []*stmtLedger {
	if r.shuntLedger == nil {
		return []*stmtLedger{r.fastLedger}
	}
	return []*stmtLedger{r.fastLedger, r.shuntLedger}
}

// settle brings the statement records up to date on both nodes before
// names are used (see stmtLedger.settle).
func (r *shuntRouter) settle(names []string) bool {
	for _, l := range r.ledgers() {
		if !l.settle(names, false, r.done) {
			return false
		}
	}
	return true
}

// write sends msg to the node, entering it in the node's ledger.
func (r *shuntRouter) write(n shuntNode, msg pgproto3.FrontendMessage) bool {
	return r.writeWith(n, msg, nil)
}

// writeWith is write with the ledger entries made by enter, when not nil.
// A failed write ends the session: the node owes replies that will not come.
func (r *shuntRouter) writeWith(n shuntNode, msg pgproto3.FrontendMessage, enter func(*stmtLedger)) bool {
	c, l, err := r.conn(n)
	if err == nil {
		var b []byte
		if b, err = msg.Encode(nil); err == nil {
			if enter != nil {
				enter(l)
			} else {
				l.enterMessage(msg)
			}
			_, err = c.Write(b)
		}
	}
	if err != nil {
		slog.Error("error writing to backend (shunt mode)", "node", n.String(), "error", err)
		r.closeDone(n.String() + " node write error: " + err.Error())
		return false
	}
	return true
}

// begin starts a batch on n, after the other node has answered everything.
// Copies closed by the client are closed first.
func (r *shuntRouter) begin(n shuntNode) error {
	if r.pinned {
		return nil
	}
	if !r.replies[n.other()].waitIdle(r.done) {
		return errors.New("session closed")
	}
	if _, _, err := r.conn(n); err != nil {
		slog.Error("failed to get shunt connection", "error", err)
		return errShuntUnavailable
	}
	if n == slowNode && r.settingsStale {
		r.settingsStale = false
		if sets := r.settings.text(); sets != "" {
			se := r.replies[n].begin()
			r.replies[n].change(func() { se.silent = true })
			if !r.write(n, &pgproto3.Query{String: sets}) {
				return errors.New("session closed")
			}
		}
	}
	e := r.replies[n].begin()
	r.pinned, r.batchNode, r.batchEntry = true, n, e
	closes := r.lazyClose[n]
	r.lazyClose[n] = nil
	for _, name := range closes {
		r.replies[n].change(func() { e.dropClose++ })
		if !r.write(n, &pgproto3.Close{ObjectType: 'S', Name: name}) {
			return errors.New("session closed")
		}
	}
	return nil
}

// end finishes the batch with the message about to be written (a Sync, or a
// message answered by ReadyForQuery), carrying refusal if not nil.
func (r *shuntRouter) end(refusal []byte) {
	e := r.batchEntry
	r.replies[r.batchNode].change(func() { e.refusal = refusal })
	r.pinned, r.batchEntry = false, nil
}

// current is the node the open batch runs on, or the fast node.
func (r *shuntRouter) current() shuntNode {
	if r.pinned {
		return r.batchNode
	}
	return fastNode
}

// refuse answers msg with errResp in its place among the replies. A Query
// or FunctionCall is answered at once (a Sync the proxy sends gets the
// ReadyForQuery). Any other message is answered at once too, through a
// sentinel Describe (see replyOrder), and its batch is discarded up to the
// client's Sync, as Postgres does after an error. False means the session
// ended.
func (r *shuntRouter) refuse(msg pgproto3.FrontendMessage, errResp []byte) bool {
	n := r.current()
	if err := r.begin(n); err != nil {
		r.closeDone("shunt refusal: " + err.Error())
		return false
	}
	switch msg.(type) {
	case *pgproto3.Query, *pgproto3.FunctionCall:
		r.end(errResp)
		return r.write(n, &pgproto3.Sync{})
	}
	r.skipUntilSync = true
	r.sentinelSeq++
	name := sentinelPortal(r.sentinelSeq)
	e := r.batchEntry
	r.replies[n].change(func() { e.sentinel, e.sentinelRefusal = name, errResp })
	return r.write(n, &pgproto3.Describe{ObjectType: 'P', Name: name}) && r.write(n, &pgproto3.Flush{})
}

func mixedBatchError() []byte {
	return createErrorResponse("one batch has queries for both the fast and the shunt node",
		"In shunt mode, every statement between two Sync messages runs on one node.",
		"Send a Sync after each statement, or run this one separately")
}

func unnamedStatementMissing() []byte {
	return encodeMessage(&pgproto3.ErrorResponse{
		Severity: "ERROR", SeverityUnlocalized: "ERROR", Code: "26000",
		Message: "unnamed prepared statement does not exist",
	})
}

// place decides the node for a message that wants node want, given the open
// batch. A batch on the shunt node takes everything (slower, never more
// load on the fast node); a batch on the fast node cannot take a shunted one.
func (r *shuntRouter) place(want shuntNode) (shuntNode, bool) {
	if !r.pinned || r.batchNode == want || r.batchNode == slowNode {
		return r.nodeFor(want), true
	}
	return 0, false
}

// nodeFor is the open batch's node, or want when no batch is open.
func (r *shuntRouter) nodeFor(want shuntNode) shuntNode {
	if r.pinned {
		return r.batchNode
	}
	return want
}

// start begins a batch on n for msg, refusing msg if n is unreachable.
func (r *shuntRouter) start(n shuntNode, msg pgproto3.FrontendMessage) (ok, refused bool) {
	err := r.begin(n)
	if err == nil {
		return true, false
	}
	if errors.Is(err, errShuntUnavailable) {
		errID := newErrorID()
		slog.Error("shunt node unavailable, refusing query", "error_id", errID)
		return false, r.refuse(msg, createErrorResponse("shunt node unavailable", errorReference(errID), ""))
	}
	return false, false
}

// route decides where a query goes: write and transaction statements are
// refused, then the analysis picks the node, unless force names the node
// holding a prepared statement the query uses. ok is false when the message
// was refused (or the session ended: alive false). pq is the query routed.
func (r *shuntRouter) route(msg pgproto3.FrontendMessage, pq *parsedQuery, analyse func() (bool, bool, string), force *shuntNode) (n shuntNode, ok, alive bool) {
	if pq.isWrite() {
		slog.Warn("blocking write query in shunt mode", "fingerprint", pq.fingerprint())
		return 0, false, r.refuse(msg, createShuntBlockedError("write operations not allowed"))
	}
	if pq.isTransaction() {
		slog.Warn("blocking transaction in shunt mode", "fingerprint", pq.fingerprint())
		return 0, false, r.refuse(msg, createShuntBlockedError("transactions not allowed"))
	}
	if analyse == nil {
		return r.current(), true, true
	}
	approved, shunted, reason := analyse()
	if !approved && !shunted {
		slog.Warn("query rejected but not shunted, blocking", "fingerprint", pq.fingerprint(), "reason", reason)
		return 0, false, r.refuse(msg, createErrorResponse(reason, "", ""))
	}
	want := fastNode
	if shunted {
		want = slowNode
		slog.Info("routing query to shunt node", "fingerprint", pq.fingerprint(), "reason", reason)
	}
	if force != nil {
		// The statement exists only there; its PREPARE was analysed.
		want = *force
	}
	n, fits := r.place(want)
	if !fits {
		slog.Warn("refusing shunted query in a batch already on the fast node", "fingerprint", pq.fingerprint())
		return 0, false, r.refuse(msg, mixedBatchError())
	}
	if n == slowNode && r.p.changesShuntRole(pq) {
		return 0, false, r.refuse(msg, shuntRoleChangeError())
	}
	return n, true, true
}

func (r *shuntRouter) analyse(pq *parsedQuery) func() (bool, bool, string) {
	return func() (bool, bool, string) {
		return r.p.analyzeShuntParsed(r.p.cache, r.database, pq, r.clientIP, r.username, r.analysisRole)
	}
}

// ensure makes sure st exists on n, preparing a copy there if needed, and
// returns its name on n.
func (r *shuntRouter) ensure(st *shuntStatement, n shuntNode) (string, bool) {
	if name, ok := st.local[n]; ok {
		return name, true
	}
	name := ""
	if st.parse.Name != "" {
		r.copySeq++
		name = "pgproxy_shunt_" + strconv.Itoa(r.copySeq)
	}
	e := r.batchEntry
	r.replies[n].change(func() { e.dropParse++ })
	if !r.write(n, &pgproto3.Parse{Name: name, Query: st.parse.Query, ParameterOIDs: st.parse.ParameterOIDs}) {
		return "", false
	}
	st.local[n] = name
	return name, true
}

// forget drops the client's statement name. Its named copies are closed at
// each node's next batch, except the one on node keep called keepName,
// which the caller deals with.
func (r *shuntRouter) forget(name string, keep shuntNode, keepName string) {
	st := r.stmts[name]
	if st == nil {
		return
	}
	for n, local := range st.local {
		if local == "" || (n == keep && local == keepName) {
			continue
		}
		r.lazyClose[n] = append(r.lazyClose[n], local)
	}
	delete(r.stmts, name)
}

// handle routes one client message. False means the session ended. pq is
// a Query's or Parse's text (messageQuery).
func (r *shuntRouter) handle(msg pgproto3.FrontendMessage, pq *parsedQuery) bool {
	switch m := msg.(type) {
	case *pgproto3.Query:
		slog.Debug("client query (shunt mode)", "query", m.String)
		changes := queryChanges(pq, r.p.analyzer != nil)
		if errResp := checkStatementChanges(msg, r.prepared, changes); errResp != nil {
			return r.refuse(msg, errResp)
		}
		ops := pq.statementOps()
		// An EXECUTE is analysed as its statement's query with its values.
		analysed, expanded, complete := r.prepared.expandParsed(pq)
		apq := pq
		if expanded {
			apq = newParsedQuery(analysed)
		}
		// A query whose only statement operations are EXECUTEs of known
		// statements can run as that text on any node: the node its
		// analysis chooses. Anything else runs where its statements are.
		rewritable := expanded && complete && onlyExecutes(ops)
		var force *shuntNode
		if !rewritable {
			if sn, found, conflict := r.sqlQueryNode(ops); conflict {
				return r.refuse(msg, createErrorResponse("query uses prepared statements on both nodes",
					"In shunt mode, a prepared statement runs only on the node it was prepared on.",
					"Use the statements in separate queries"))
			} else if found {
				force = &sn
			}
		}
		n, ok, alive := r.route(msg, apq, r.analyse(apq), force)
		if !ok {
			return alive
		}
		if name, taken := r.sqlNameTaken(ops, n); taken {
			return r.refuse(msg, duplicateStatementError(name))
		}
		send, spq := m, pq
		if rewritable {
			if held, found, conflict := r.sqlQueryNode(ops); conflict || !found || held != n {
				slog.Info("running EXECUTE as its statement's query on the node its analysis chose",
					"node", n.String(), "fingerprint", apq.fingerprint())
				send, spq = &pgproto3.Query{String: analysed}, apq
			}
		}
		fwd, maskErr := r.p.maskParsed(send, spq)
		if maskErr != nil {
			return r.refuse(msg, maskingErrorResponse(maskErr))
		}
		if ok, refused := r.start(n, msg); !ok {
			return refused
		}
		// A simple Query destroys the unnamed statement.
		r.forget("", fastNode, "")
		r.prepared.forget("")
		r.applySQLOps(ops, n)
		undos := r.applyPrepared(changes, n)
		r.noteSettings(pq)
		r.end(nil)
		return r.writeWith(n, fwd, func(l *stmtLedger) {
			if len(undos) > 0 {
				for i, c := range changes {
					l.enter(ledgerStatement, c.name, undos[i])
				}
			}
			l.enter(ledgerEnd, "", nil)
		})

	case *pgproto3.Parse:
		slog.Debug("client parse (shunt mode)", "name", m.Name, "query", m.Query)
		if errResp := checkStatementChanges(msg, r.prepared, nil); errResp != nil {
			return r.refuse(msg, errResp)
		}
		var bound *boundStatement
		analyse := r.analyse(pq)
		if r.p.analyzer != nil {
			if params := pq.keyParams(); len(params) > 0 {
				// Analysed at each Bind; prepared where the batch runs.
				bound = &boundStatement{query: m.Query, paramOIDs: m.ParameterOIDs, params: params}
				analyse = nil
			}
		}
		n, ok, alive := r.route(msg, pq, analyse, nil)
		if !ok {
			return alive
		}
		if sn, held := r.sqlStmts[m.Name]; held && sn != n && m.Name != "" {
			return r.refuse(msg, duplicateStatementError(m.Name))
		}
		fwd, maskErr := r.p.maskParsed(msg, pq)
		if maskErr != nil {
			return r.refuse(msg, maskingErrorResponse(maskErr))
		}
		if ok, refused := r.start(n, msg); !ok {
			return refused
		}
		parse, isParse := fwd.(*pgproto3.Parse)
		if !isParse || parse == m {
			// pgproto3 reuses its Parse struct for every message it decodes,
			// so a later Parse would overwrite the statement held here.
			parse = &pgproto3.Parse{Name: m.Name, Query: m.Query, ParameterOIDs: slices.Clone(m.ParameterOIDs)}
		}
		r.forget(m.Name, n, m.Name)
		name := m.Name
		entry := parsedStatement(pq, bound)
		r.prepared.put(name, entry)
		st := &shuntStatement{
			parse: parse,
			bound: bound,
			home:  n,
			local: map[shuntNode]string{n: name},
		}
		r.stmts[name] = st
		r.noteSettings(pq)
		// Undone if the node does not prepare it (see stmtLedger).
		return r.writeWith(n, parse, func(l *stmtLedger) {
			l.enter(ledgerParse, name, func() {
				if r.stmts[name] == st {
					delete(r.stmts, name)
				}
				r.prepared.forgetIf(name, entry)
			})
		})

	case *pgproto3.Bind:
		st := r.stmts[m.PreparedStatement]
		if st == nil {
			if m.PreparedStatement == "" {
				return r.refuse(msg, unnamedStatementMissing())
			}
			if sn, held := r.sqlStmts[m.PreparedStatement]; held {
				return r.sqlStatementAt(msg, sn)
			}
			if r.p.analyzer != nil {
				// Not on either node, unless prepared a way the proxy does not
				// follow: either way it cannot be analysed or routed.
				return r.refuse(msg, statementMissingError(m.PreparedStatement))
			}
			return r.forward(msg)
		}
		want := st.home
		if st.bound != nil {
			text, cacheable := boundAnalysisText(st.bound, m)
			approvals := r.p.cache
			if !cacheable {
				approvals = nil
			}
			approved, shunted, reason := r.p.analyzeQueryShuntUsing(approvals, r.database, text, r.clientIP, r.username, r.analysisRole)
			switch {
			case shunted:
				want = slowNode
				slog.Info("routing bound statement to shunt node", "fingerprint", fingerprintQuery(st.bound.query), "reason", reason)
			case approved:
				want = fastNode
			default:
				return r.refuse(msg, createErrorResponse(reason, "", ""))
			}
		}
		n, fits := r.place(want)
		if !fits {
			slog.Warn("refusing shunted statement in a batch already on the fast node", "statement", m.PreparedStatement)
			return r.refuse(msg, mixedBatchError())
		}
		if n == slowNode && r.p.changesShuntRole(newParsedQuery(st.parse.Query)) {
			return r.refuse(msg, shuntRoleChangeError())
		}
		if ok, refused := r.start(n, msg); !ok {
			return refused
		}
		name, ok := r.ensure(st, n)
		if !ok {
			return false
		}
		b := *m
		b.PreparedStatement = name
		return r.write(n, &b)

	case *pgproto3.Describe:
		if m.ObjectType != 'S' {
			return r.forward(msg)
		}
		st := r.stmts[m.Name]
		if st == nil {
			if m.Name == "" {
				return r.refuse(msg, unnamedStatementMissing())
			}
			if sn, held := r.sqlStmts[m.Name]; held {
				return r.sqlStatementAt(msg, sn)
			}
			return r.forward(msg)
		}
		// Describing runs nothing, so any node will do.
		n := r.nodeFor(st.home)
		if ok, refused := r.start(n, msg); !ok {
			return refused
		}
		name, ok := r.ensure(st, n)
		if !ok {
			return false
		}
		return r.write(n, &pgproto3.Describe{ObjectType: 'S', Name: name})

	case *pgproto3.Close:
		if m.ObjectType != 'S' {
			return r.forward(msg)
		}
		n := fastNode
		if st := r.stmts[m.Name]; st != nil {
			n = st.home
		}
		sqlNode, sqlHeld := r.sqlStmts[m.Name]
		if sqlHeld {
			n = sqlNode
		}
		n = r.nodeFor(n)
		if ok, refused := r.start(n, msg); !ok {
			return refused
		}
		if sqlHeld {
			if n != sqlNode {
				r.lazyClose[sqlNode] = append(r.lazyClose[sqlNode], m.Name)
			}
			delete(r.sqlStmts, m.Name)
		}
		name := m.Name
		if st := r.stmts[m.Name]; st != nil {
			if local, ok := st.local[n]; ok {
				name = local
			}
		}
		r.forget(m.Name, n, name)
		r.prepared.forget(m.Name)
		return r.write(n, &pgproto3.Close{ObjectType: 'S', Name: name})

	case *pgproto3.Sync:
		n := r.current()
		if ok, _ := r.start(n, msg); !ok {
			return false
		}
		r.end(nil)
		return r.write(n, msg)

	case *pgproto3.FunctionCall:
		n := r.current()
		if ok, _ := r.start(n, msg); !ok {
			return false
		}
		r.end(nil)
		return r.write(n, msg)
	}
	logClientMessageType(msg)
	return r.forward(msg)
}

// forward sends msg to the open batch's node, or starts one on the fast node.
func (r *shuntRouter) forward(msg pgproto3.FrontendMessage) bool {
	n := r.current()
	if ok, refused := r.start(n, msg); !ok {
		return refused
	}
	return r.write(n, msg)
}

// shuntReaderMessage handles one message from a node's reader: it returns
// what to send the client, in order. errorWrap, when set, rewrites errors.
func shuntReaderMessage(rep *nodeReplies, msg pgproto3.BackendMessage, errorWrap func(*pgproto3.ErrorResponse) []byte) ([][]byte, error) {
	before, drop := rep.filter(msg)
	var out [][]byte
	if before != nil {
		out = append(out, before)
	}
	if drop {
		return out, nil
	}
	if e, ok := msg.(*pgproto3.ErrorResponse); ok && errorWrap != nil {
		return append(out, errorWrap(e)), nil
	}
	b, err := msg.Encode(nil)
	if err != nil {
		return out, fmt.Errorf("encode %T: %w", msg, err)
	}
	return append(out, b), nil
}

// applyPrepared applies a Query's statement changes (queryChanges) to the
// records, and returns one undo per statement (nil when none adds a
// statement): a PREPARE the node does not carry out is forgotten.
func (r *shuntRouter) applyPrepared(changes []preparedChange, n shuntNode) []func() {
	var undos []func()
	for i, c := range changes {
		r.prepared.applyChange(c)
		if c.add == nil {
			continue
		}
		if undos == nil {
			undos = make([]func(), len(changes))
		}
		name, add := c.name, c.add
		undos[i] = func() {
			if r.prepared.get(name) == add {
				r.prepared.forget(name)
				if sn, ok := r.sqlStmts[name]; ok && sn == n {
					delete(r.sqlStmts, name)
				}
			}
		}
	}
	return undos
}
