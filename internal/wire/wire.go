// Package wire defines the contract between protocol frontends and the
// protocol-neutral decision pipeline. See docs/multiprotocol-design.md.
//
// A frontend owns one client connection end-to-end: it runs the
// protocol's startup/auth phase, surfaces interceptable statements to
// the pipeline, and delivers verdicts in protocol-native form (a
// PostgreSQL ErrorResponse with the fix in Hint; a TDS ERROR token with
// the fix in the message text).
//
// The PostgreSQL frontend (internal/proxy) predates this contract and
// will be adapted to it as part of the TDS milestone; new frontends
// implement it directly.
package wire

import (
	"context"

	"pgproxy/internal/pipeline"
)

// StatementKind distinguishes ad-hoc from prepared traffic.
type StatementKind int

const (
	KindBatch        StatementKind = iota // pgwire Query / TDS SQLBatch
	KindPrepare                           // pgwire Parse / TDS sp_prepare
	KindExecPrepared                      // pgwire Bind+Execute / TDS sp_execute
)

// Statement is a wire-level statement awaiting a verdict.
type Statement struct {
	pipeline.Statement
	Kind StatementKind
}

// Identity is the authenticated principal for a session, as established
// during the protocol handshake (JWT, FedAuth token, or passthrough).
type Identity struct {
	Username string // verified subject (email / UPN), never client-claimed
	Method   string // e.g. "jwt", "fedauth", "passthrough"
}

// Frontend owns one client connection end-to-end.
type Frontend interface {
	// Handshake runs the protocol's startup and auth phase, returning
	// the authenticated identity once the session is established.
	Handshake(ctx context.Context) (Identity, error)

	// Next blocks until the client sends an interceptable statement.
	// Non-statement traffic is relayed transparently inside Next.
	Next(ctx context.Context) (Statement, error)

	// Deliver applies a verdict in protocol-native form: forward the
	// (possibly rewritten) statement, or reject with reason/detail/fix.
	Deliver(ctx context.Context, s Statement, v pipeline.Verdict) error

	// Close releases the connection pair.
	Close() error
}
